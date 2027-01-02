/*
 * National language support on the host's ICU: locales (LCIDs, names, GetLocaleInfo), linguistic
 * collation (CompareString, LCMAP_SORTKEY, lstrcmp, FindNLSString), LCMapString and the locale
 * enumeration. The C runtime and msvcp use the same locale objects through include/nls.h.
 *
 * Locales are immortal objects in an append-only registry. Their GetLocaleInfo strings are
 * computed from ICU on first use and cached; collators are cached per (locale, flags) and only
 * read after they are published, which ICU allows from any number of threads.
 *
 * Sort keys and CompareString agree by construction: both work on the same preprocessed string
 * (width/kana folding, word-sort removal of hyphens and apostrophes) with the same collator, and
 * the removed characters break ties after the ICU key (a "special weights" section, as in the
 * Windows key format), so memcmp of two keys orders like CompareString.
 *
 * The code-page fields of a locale are Windows' (codepage.cpp has the table); the process's ANSI
 * code page comes from the system locale (codepage.cpp's tt_codepage_init).
 */
#include "nls.h"
#include "util/cache_file.h"
#include "util/code_ptr.h"
#include "util/fnv1a.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/tls_pointer.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/wow64_mirror.h"
#include <initializer_list>
#include <unordered_map>
#define U_SHOW_CPLUSPLUS_API 0
#define U_HIDE_OBSOLETE_UTF_OLD_H 1
#include <unicode/ubrk.h>
#include <unicode/ucal.h>
#include <unicode/ucasemap.h>
#include <unicode/uchar.h>
#include <unicode/uscript.h>
#include <unicode/ucol.h>
#include <unicode/ucurr.h>
#include <unicode/udat.h>
#include <unicode/udatpg.h>
#include <unicode/uloc.h>
#include <unicode/ulocdata.h>
#include <unicode/unorm2.h>
#include <unicode/unum.h>
#include <unicode/usearch.h>
#include <unicode/ustring.h>
#include <unicode/utrans.h>
#include <atomic>
#include <climits>
#include <limits>
#include <memory>
#include <new>
#include <string>
#include <vector>
#include <algorithm>

namespace {
typedef std::u16string ustr;
inline const UChar *U(const WCHAR *s) { return (const UChar *)s; }
inline UChar *U(WCHAR *s) { return (UChar *)s; }

constexpr DWORD NOUSEROVERRIDE = 0x80000000, USE_CP_ACP = 0x40000000, RETURN_NUMBER = 0x20000000,
                RETURN_GENITIVE = 0x10000000, ALLOW_NEUTRAL = 0x08000000;
constexpr DWORD NORM_IGNORECASE = 1, NORM_IGNORENONSPACE = 2, NORM_IGNORESYMBOLS = 4, SORT_DIGITSASNUMBERS = 8,
                LINGUISTIC_IGNORECASE = 0x10, LINGUISTIC_IGNOREDIACRITIC = 0x20, LCMAP_LOWERCASE = 0x100,
                LCMAP_UPPERCASE = 0x200, LCMAP_SORTKEY = 0x400, LCMAP_BYTEREV = 0x800, SORT_STRINGSORT = 0x1000,
                NORM_IGNOREKANATYPE = 0x10000, NORM_IGNOREWIDTH = 0x20000, LCMAP_HASH = 0x40000,
                LCMAP_HIRAGANA = 0x100000, LCMAP_KATAKANA = 0x200000, LCMAP_HALFWIDTH = 0x400000,
                LCMAP_FULLWIDTH = 0x800000, LCMAP_LINGUISTIC_CASING = 0x1000000, LCMAP_SIMPLIFIED = 0x2000000,
                LCMAP_TRADITIONAL = 0x4000000, NORM_LINGUISTIC_CASING = 0x8000000, LCMAP_SORTHANDLE = 0x20000000;
constexpr DWORD COMPARE_FLAGS = NORM_IGNORECASE | NORM_IGNORENONSPACE | NORM_IGNORESYMBOLS | SORT_STRINGSORT |
                                NORM_IGNOREKANATYPE | NORM_IGNOREWIDTH | NORM_LINGUISTIC_CASING | LINGUISTIC_IGNORECASE |
                                LINGUISTIC_IGNOREDIACRITIC | SORT_DIGITSASNUMBERS | 0x10000000 | USE_CP_ACP;
constexpr int INFO_SLOTS = 0xA0;
inline int info_slot(DWORD t) { return t < 0x80 ? (int)t : t >= 0x1000 && t < 0x1020 ? 0x80 + (int)(t - 0x1000) : -1; }
}

struct tt_nls_locale {
    DWORD lcid;                     /* 0x1000 (LOCALE_CUSTOM_UNSPECIFIED) when the name has none */
    bool neutral, invariant, transient, ascii_std_order;
    char icu[100];                  /* the ICU id the data comes from */
    std::atomic<char *> likely;
    const char *full() const;       /* with likely script and region, for region data: worked out when asked for (ICU reads a table of 30 million instructions for it) */
    WCHAR name[86];
    std::atomic<WCHAR *> info[INFO_SLOTS];
    std::atomic<WCHAR *> genitive[13];
    std::atomic<const tt_nls_locale *> specific_loc;
    std::atomic<uint32_t> ansi_cp;  /* 0 = uncached, 1 = tt_acp, >1 = CP */
    std::atomic<WCHAR *> cal_name, era_str, era_abbrev;
    std::atomic<int> ncoll;
    struct { DWORD key; UCollator *c; } coll[64];
};
const char *tt_nls_locale::full() const
{
    if (const char *p = likely.load(std::memory_order_acquire)) return p;
    char b[100]; UErrorCode e = U_ZERO_ERROR;
    if (uloc_addLikelySubtags(icu, b, sizeof b, &e) <= 0 || U_FAILURE(e)) snprintf(b, sizeof b, "%s", icu);
    char *n = strdup(b), *was = nullptr;
    if (!n) return icu;
    if (const_cast<tt_nls_locale *>(this)->likely.compare_exchange_strong(was, n)) return n;
    free(n);
    return was;
}

namespace {
pthread_mutex_t reg_lock = PTHREAD_MUTEX_INITIALIZER;
struct LocChunk {
    static constexpr int CAP = 512;
    tt_nls_locale *items[CAP];
    std::atomic<int> count{0};
    std::atomic<LocChunk *> next{nullptr};
};
LocChunk locs_head;
LocChunk *locs_tail = &locs_head;
std::atomic<const tt_nls_locale *> user_loc, invariant_loc, mathan_loc, ui_loc;

bool ieq(const WCHAR *a, const WCHAR *b)
{
    for (;; a++, b++) {
        WCHAR x = *a, y = *b;
        if (x >= 'A' && x <= 'Z') x += 32;
        if (y >= 'A' && y <= 'Z') y += 32;
        if (x != y) return false;
        if (!x) return true;
    }
}
void widen(const char *s, WCHAR *w, size_t cap) { size_t i = 0; for (; s[i] && i + 1 < cap; i++) w[i] = (WCHAR)(unsigned char)s[i]; w[i] = 0; }
ustr widen(const char *s) { ustr r; for (; *s; s++) r += (char16_t)(unsigned char)*s; return r; }

static constexpr int NAME_CACHE_SZ = 8;
__thread tt_nls_locale *name_cache[NAME_CACHE_SZ];
static constexpr int NEG_NAME_CACHE_SZ = 8;
struct NegNameSlot { WCHAR key[86]; };
__thread NegNameSlot neg_name_cache[NEG_NAME_CACHE_SZ];
__thread uint8_t neg_name_next;

static constexpr int NAME_ALIAS_CAP = 64;
struct NameAlias {
    WCHAR key[86];
    const tt_nls_locale *loc;
};
NameAlias name_aliases[NAME_ALIAS_CAP];
std::atomic<int> name_alias_count{0};
/* TLS 4-entry MRU fast-match cache for nls_loc_fast() (scalar TLS loads, no %fs:0/%gs:0 address-of):
 * each fast_loc_nameN points to an immortal NUL-terminated WCHAR name (l->name, name_aliases[k].key,
 * or static special-alias literal), and fast_loc_ptrN is the corresponding immortal tt_nls_locale*. */
__thread const WCHAR *fast_loc_name0, *fast_loc_name1, *fast_loc_name2, *fast_loc_name3;
__thread const tt_nls_locale *fast_loc_ptr0, *fast_loc_ptr1, *fast_loc_ptr2, *fast_loc_ptr3;

static inline void fast_loc_remember(const WCHAR *key, const tt_nls_locale *l)
{
    if (!key || !key[0] || !l) return;
    if (fast_loc_name0 == key && fast_loc_ptr0 == l) return;
    if (fast_loc_name1 == key && fast_loc_ptr1 == l) {
        fast_loc_name1 = fast_loc_name0; fast_loc_ptr1 = fast_loc_ptr0;
    } else if (fast_loc_name2 == key && fast_loc_ptr2 == l) {
        fast_loc_name2 = fast_loc_name1; fast_loc_ptr2 = fast_loc_ptr1;
        fast_loc_name1 = fast_loc_name0; fast_loc_ptr1 = fast_loc_ptr0;
    } else {
        fast_loc_name3 = fast_loc_name2; fast_loc_ptr3 = fast_loc_ptr2;
        fast_loc_name2 = fast_loc_name1; fast_loc_ptr2 = fast_loc_ptr1;
        fast_loc_name1 = fast_loc_name0; fast_loc_ptr1 = fast_loc_ptr0;
    }
    fast_loc_name0 = key;
    fast_loc_ptr0 = l;
}
static void name_cache_promote_inner(tt_nls_locale *r)
{
    if (!r || !r->name[0] || name_cache[0] == r) return;
    int pos = NAME_CACHE_SZ - 1;
    for (int i = 1; i < NAME_CACHE_SZ; i++)
        if (name_cache[i] == r) { pos = i; break; }
    for (int i = pos; i > 0; i--) name_cache[i] = name_cache[i - 1];
    name_cache[0] = r;
}
__attribute__((noinline)) void name_cache_promote_do(tt_nls_locale *r) { name_cache_promote_inner(r); }
static void name_cache_promote(tt_nls_locale *r) { tt_tls_pointer_check(); name_cache_promote_do(r); }

static const NameAlias *lookup_name_alias(const WCHAR *name)
{
    int n = name_alias_count.load(std::memory_order_acquire);
    for (int i = 0; i < n; i++)
        if (ieq(name_aliases[i].key, name)) return &name_aliases[i];
    return nullptr;
}
static const NameAlias *record_name_alias(const WCHAR *name, const tt_nls_locale *l)
{
    size_t len = 0;
    while (name[len] && len < 86) len++;
    if (!len || len >= 86) return nullptr;
    tt::ScopedLock lk(reg_lock);
    int n = name_alias_count.load(std::memory_order_relaxed);
    for (int i = 0; i < n; i++)
        if (ieq(name_aliases[i].key, name)) return &name_aliases[i];
    if (n >= NAME_ALIAS_CAP) return nullptr;
    for (size_t i = 0; i < len; i++) name_aliases[n].key[i] = name[i];
    name_aliases[n].key[len] = 0;
    name_aliases[n].loc = l;
    name_alias_count.store(n + 1, std::memory_order_release);
    return &name_aliases[n];
}

__attribute__((noinline)) tt_nls_locale *lookup_name_do(const WCHAR *name, bool allow_transient)
{
    for (int i = 0; i < NAME_CACHE_SZ; i++)
        if (name_cache[i] && (allow_transient || !name_cache[i]->transient) && ieq(name_cache[i]->name, name)) {
            tt_nls_locale *r = name_cache[i];
            if (i > 0) name_cache_promote_inner(r);
            return r;
        }
    for (LocChunk *c = &locs_head; c; c = c->next.load(std::memory_order_acquire)) {
        int n = c->count.load(std::memory_order_acquire);
        for (int i = 0; i < n; i++) {
            if ((allow_transient || !c->items[i]->transient) && ieq(c->items[i]->name, name)) {
                tt_nls_locale *r = c->items[i];
                name_cache_promote_inner(r);
                return r;
            }
        }
    }
    return nullptr;
}
tt_nls_locale *lookup_name(const WCHAR *name, bool allow_transient = false) { tt_tls_pointer_check(); return lookup_name_do(name, allow_transient); }
__attribute__((noinline)) bool lookup_neg_name_do(const WCHAR *name)
{
    for (int i = 0; i < NEG_NAME_CACHE_SZ; i++)
        if (neg_name_cache[i].key[0] && ieq(neg_name_cache[i].key, name)) return true;
    return false;
}
static bool lookup_neg_name(const WCHAR *name) { tt_tls_pointer_check(); return lookup_neg_name_do(name); }
__attribute__((noinline)) void record_neg_name_do(const WCHAR *name)
{
    size_t len = 0;
    while (name[len] && len < 86) len++;
    if (!len || len >= 86) return;
    for (int i = 0; i < NEG_NAME_CACHE_SZ; i++)
        if (neg_name_cache[i].key[0] && ieq(neg_name_cache[i].key, name)) return;
    uint8_t idx = (uint8_t)(neg_name_next++ & (NEG_NAME_CACHE_SZ - 1));
    for (size_t i = 0; i < len; i++) neg_name_cache[idx].key[i] = name[i];
    neg_name_cache[idx].key[len] = 0;
}
static void record_neg_name(const WCHAR *name) { tt_tls_pointer_check(); record_neg_name_do(name); }
tt_nls_locale *lookup_lcid(DWORD lcid)
{
    for (LocChunk *c = &locs_head; c; c = c->next.load(std::memory_order_acquire)) {
        int n = c->count.load(std::memory_order_acquire);
        for (int i = 0; i < n; i++) if (!c->items[i]->transient && c->items[i]->lcid == lcid) return c->items[i];
    }
    return nullptr;
}
/* Languages verified against ICU windows_collator to have identical ASCII order (0x09..0x0D, 0x20..0x7E),
 * rules <= 8192, no ASCII contractions, and lowercase-first (tr is excluded dynamically with NORM_LINGUISTIC_CASING). */
bool compute_ascii_std_order(const char *icu, bool invariant)
{
    if (invariant) return true;
    if (!icu || !icu[0] || !icu[1] || (icu[2] && icu[2] != '_' && icu[2] != '-') || strchr(icu, '@')) return false;
    static const char std_langs[][3] = {
        "en", "de", "fr", "es", "it", "pt", "nl", "pl", "ru", "uk", "ro", "bg",
        "el", "sv", "fi", "ja", "id", "vi", "tr", "ar", "he", "ms", "af", "ca",
        "eu", "gl", "sl", "is",
    };
    char c0 = (icu[0] >= 'A' && icu[0] <= 'Z') ? (char)(icu[0] + 32) : icu[0];
    char c1 = (icu[1] >= 'A' && icu[1] <= 'Z') ? (char)(icu[1] + 32) : icu[1];
    for (const auto &l : std_langs)
        if (l[0] == c0 && l[1] == c1) return true;
    return false;
}
tt_nls_locale *add_locale(const char *icu, const WCHAR *name, DWORD lcid, bool neutral, bool invariant, bool transient = false)
{
    tt::ScopedLock l(reg_lock);
    if (tt_nls_locale *e = lookup_name(name, transient)) return e;
    LocChunk *tail = locs_tail;
    int n = tail->count.load(std::memory_order_relaxed);
    LocChunk *next_chunk = nullptr;
    if (n >= LocChunk::CAP) {
        next_chunk = new (std::nothrow) LocChunk();
        if (!next_chunk) return nullptr;
    }
    tt_nls_locale *L = new (std::nothrow) tt_nls_locale();
    if (!L) { delete next_chunk; return nullptr; }
    L->lcid = lcid; L->neutral = neutral; L->invariant = invariant; L->transient = transient;
    L->ascii_std_order = compute_ascii_std_order(icu, invariant);
    snprintf(L->icu, sizeof L->icu, "%s", icu);
    /* up to the terminator: the caller's name may be shorter than the field (bug: the whole field was copied, a
     * read past the invariant locale's 1-character name on the stack; make asan) */
    for (size_t i = 0; i + 1 < sizeof L->name / sizeof *L->name && name[i]; i++) L->name[i] = name[i];
    if (next_chunk) {
        next_chunk->items[0] = L;
        next_chunk->count.store(1, std::memory_order_release);
        tail->next.store(next_chunk, std::memory_order_release);
        locs_tail = next_chunk;
    } else {
        tail->items[n] = L;
        tail->count.store(n + 1, std::memory_order_release);
    }
    return L;
}

/* Windows sort-order suffixes and the ICU collation types they select */
const struct { const char *suffix, *coll; } sort_names[] = {
    { "_phoneb", "phonebook" }, { "_tradnl", "traditional" }, { "_stroke", "stroke" }, { "_radstr", "unihan" },
    { "_pronun", "zhuyin" }, { "_unicod", "standard" }, { "_technl", "standard" }, { "_modern", "standard" },
};

/* the Windows name of an ICU id: BCP 47 without extensions, Chinese without its script, a sort suffix */
bool windows_name(const char *icu, WCHAR *out, size_t cap)
{
    char base[100], tag[100], coll[32] = "";
    UErrorCode e = U_ZERO_ERROR;
    uloc_getBaseName(icu, base, sizeof base, &e);
    if (U_FAILURE(e)) return false;
    e = U_ZERO_ERROR;
    uloc_getKeywordValue(icu, "collation", coll, sizeof coll, &e);
    char lang[16], script[16], region[16];
    e = U_ZERO_ERROR; uloc_getLanguage(base, lang, sizeof lang, &e);
    e = U_ZERO_ERROR; uloc_getScript(base, script, sizeof script, &e);
    e = U_ZERO_ERROR; uloc_getCountry(base, region, sizeof region, &e);
    if (script[0] && region[0]) {
        /* the script stays only where it is not the region's default, or the language always names it */
        static const char *const keep[] = { "sr", "bs", "az", "uz", "ha", "iu", "tzm", "tg", "ff", "ku", "mn", "sd", "pa" };
        bool always = false;
        for (const char *k : keep) if (!strcmp(k, lang)) always = true;
        char lr[40], max[100]; snprintf(lr, sizeof lr, "%s_%s", lang, region);
        e = U_ZERO_ERROR;
        if (uloc_addLikelySubtags(lr, max, sizeof max, &e) > 0 && U_SUCCESS(e)) {
            char ms[16]; e = U_ZERO_ERROR; uloc_getScript(max, ms, sizeof ms, &e);
            if (!strcmp(ms, script) && (!always || (!strcmp(lang, "mn") && !strcmp(script, "Cyrl")) || (!strcmp(lang, "pa") && !strcmp(script, "Guru")))) script[0] = 0;
        }
    }
    char tmp[100];
    snprintf(tmp, sizeof tmp, "%s%s%s%s%s", lang, script[0] ? "_" : "", script, region[0] ? "_" : "", region);
    e = U_ZERO_ERROR;
    if (uloc_toLanguageTag(tmp, tag, sizeof tag, false, &e) <= 0 || U_FAILURE(e)) return false;
    if (!strcmp(tag, "und")) return false;
    if (coll[0]) for (const auto &s : sort_names) if (!strcmp(s.coll, coll) && strcmp(coll, "standard")) { strncat(tag, s.suffix, sizeof tag - strlen(tag) - 1); break; }
    widen(tag, out, cap);
    return true;
}

/* the ICU locale list, sorted, for validating names (nothrow flat array of ICU static strings) */
struct avail_vec {
    const char **items;
    size_t count;
    const char *const *begin() const { return items; }
    const char *const *end() const { return items + count; }
};
std::atomic<avail_vec *> avail_list;
const avail_vec &available()
{
    if (auto *v = avail_list.load(std::memory_order_acquire)) return *v;
    static const avail_vec empty = { nullptr, 0 };
    int32_t n = uloc_countAvailable();
    if (n <= 0) return empty;
    auto *v = (avail_vec *)malloc(sizeof(avail_vec));
    const char **items = (const char **)malloc((size_t)n * sizeof(const char *));
    if (!v || !items) { free(v); free(items); return empty; }
    for (int32_t i = 0; i < n; i++) items[i] = uloc_getAvailable(i);
    std::sort(items, items + n, [](const char *a, const char *b) { return strcmp(a, b) < 0; });
    v->items = items;
    v->count = (size_t)n;
    avail_vec *exp = nullptr;
    if (!avail_list.compare_exchange_strong(exp, v, std::memory_order_acq_rel)) { free(items); free(v); return *exp; }
    return *v;
}
bool is_available(const char *id)
{
    const auto &v = available();
    return std::binary_search(v.begin(), v.end(), id, [](const char *a, const char *b) { return strcmp(a, b) < 0; });
}
bool known_language(const tt_nls_locale *L)
{
    char lang[16]; UErrorCode e = U_ZERO_ERROR;
    uloc_getLanguage(L->icu, lang, sizeof lang, &e);
    return U_SUCCESS(e) && is_available(lang);
}

const tt_nls_locale *make_invariant()
{
    WCHAR empty[1] = { 0 };
    return add_locale("en_US_POSIX", empty, 0x7F, false, true);
}
const tt_nls_locale *make_invariant_mathan()
{
    static const WCHAR nm[] = { 'x', '-', 'i', 'v', '_', 'm', 'a', 't', 'h', 'a', 'n', 0 };
    return add_locale("en_US_POSIX", nm, 0x0001007F, false, true);
}

const tt_nls_locale *from_icu(const char *icu, DWORD lcid_hint)
{
    WCHAR name[86];
    if (!windows_name(icu, name, 86)) return nullptr;
    if (tt_nls_locale *e = lookup_name(name)) return e;
    char region[16]; UErrorCode e = U_ZERO_ERROR;
    uloc_getCountry(icu, region, sizeof region, &e);
    DWORD lcid = lcid_hint;
    if (!lcid) {
        /* ICU falls back to the language's LCID ("en_DE" -> en-US's): keep it only if it maps back */
        lcid = uloc_getLCID(icu);
        char back[100]; WCHAR bn[86]; e = U_ZERO_ERROR;
        if (lcid && (uloc_getLocaleForLCID(lcid, back, sizeof back, &e) <= 0 || U_FAILURE(e) || !windows_name(back, bn, 86) || !ieq(bn, name))) lcid = 0;
    }
    if (!lcid) lcid = 0x1000;
    return add_locale(icu, name, lcid, !region[0], false);
}

/* a locale from the environment: the first variable set, as POSIX "de_DE.UTF-8" or a name "de-DE" */
const tt_nls_locale *env_locale(std::initializer_list<const char *> vars)
{
    const char *v = nullptr;
    for (const char *var : vars) { v = getenv(var); if (v && *v) break; v = nullptr; }
    char buf[86];
    if (!v || !strcmp(v, "C") || !strcmp(v, "POSIX") || !strncmp(v, "C.", 2)) v = "en-US";
    size_t n = 0;
    for (; v[n] && v[n] != '.' && v[n] != '@' && n + 1 < sizeof buf; n++) buf[n] = v[n] == '_' ? '-' : v[n];
    buf[n] = 0;
    WCHAR w[86]; widen(buf, w, 86);
    /* What from_icu finds for the usual ones, so that a program start does not load ICU for it (libicuuc, libicudata, libstdc++:
     * a tenth of the start of a small program). test_start_cost_1440 locales compares the two.
     * Enabled on both x64 and i386 now that ST2-6 makes lazy hostlib open failure graceful. */
    static const struct { char name[6]; WORD lcid; } usual[] = {
        { "en-US", 0x409 }, { "en-GB", 0x809 }, { "en-CA", 0x1009 }, { "en-AU", 0xC09 }, { "de-DE", 0x407 }, { "de-AT", 0xC07 }, { "de-CH", 0x807 },
        { "fr-FR", 0x40C }, { "fr-CA", 0xC0C }, { "fr-BE", 0x80C }, { "fr-CH", 0x100C }, { "es-ES", 0xC0A }, { "es-MX", 0x80A }, { "es-AR", 0x2C0A },
        { "it-IT", 0x410 }, { "pt-BR", 0x416 }, { "pt-PT", 0x816 }, { "nl-NL", 0x413 }, { "nl-BE", 0x813 }, { "pl-PL", 0x415 }, { "ru-RU", 0x419 },
        { "uk-UA", 0x422 }, { "cs-CZ", 0x405 }, { "sk-SK", 0x41B }, { "hu-HU", 0x40E }, { "ro-RO", 0x418 }, { "bg-BG", 0x402 }, { "el-GR", 0x408 },
        { "tr-TR", 0x41F }, { "sv-SE", 0x41D }, { "da-DK", 0x406 }, { "fi-FI", 0x40B }, { "nb-NO", 0x414 }, { "ja-JP", 0x411 }, { "ko-KR", 0x412 },
        { "zh-CN", 0x804 }, { "zh-TW", 0x404 }, { "th-TH", 0x41E }, { "vi-VN", 0x42A }, { "id-ID", 0x421 },
    };
    for (const auto &u : usual)
        if (!strcmp(u.name, buf)) { buf[2] = '_'; if (const tt_nls_locale *l = add_locale(buf, w, u.lcid, false, false)) return l; break; }
    const tt_nls_locale *l = tt_nls_from_name(w);
    if (!l || l->invariant) {
        static const WCHAR us[] = { 'e', 'n', '-', 'U', 'S', 0 };
        l = add_locale("en_US", us, 0x409, false, false);
    }
    if (!l) {
        static tt_nls_locale fallback_us = { 0x409, false, false, false, true, "en_US", { nullptr }, { 'e', 'n', '-', 'U', 'S', 0 }, {}, {}, { nullptr }, { 0 }, { nullptr }, { nullptr }, { nullptr }, { 0 }, {} };
        l = &fallback_us;
    }
    return l;
}

__thread DWORD thread_lcid;
__thread unsigned thread_acp_cache;
static constexpr int LCID_CACHE_SZ = 8;
struct LcidCacheSlot { DWORD lcid; const tt_nls_locale *l; };
__thread LcidCacheSlot lcid_cache[LCID_CACHE_SZ];

WINAPI __attribute__((noinline)) const tt_nls_locale *lcid_cache_lookup_do(DWORD lcid)
{
    for (int i = 0; i < LCID_CACHE_SZ; i++) {
        if (lcid_cache[i].lcid == lcid && lcid_cache[i].l) {
            const tt_nls_locale *r = lcid_cache[i].l;
            if (i > 0) {
                for (int j = i; j > 0; j--) lcid_cache[j] = lcid_cache[j - 1];
                lcid_cache[0] = { lcid, r };
            }
            return r;
        }
    }
    return nullptr;
}
static const tt_nls_locale *lcid_cache_lookup(DWORD lcid) { tt_tls_pointer_check(); return lcid_cache_lookup_do(lcid); }
__attribute__((noinline)) void lcid_cache_put_do(DWORD lcid, const tt_nls_locale *l)
{
    if (!l || (lcid_cache[0].lcid == lcid && lcid_cache[0].l == l)) return;
    int pos = LCID_CACHE_SZ - 1;
    for (int i = 1; i < LCID_CACHE_SZ; i++)
        if (lcid_cache[i].lcid == lcid) { pos = i; break; }
    for (int i = pos; i > 0; i--) lcid_cache[i] = lcid_cache[i - 1];
    lcid_cache[0] = { lcid, l };
}
static void lcid_cache_put(DWORD lcid, const tt_nls_locale *l) { tt_tls_pointer_check(); lcid_cache_put_do(lcid, l); }
}

static WINAPI __attribute__((noinline, cold)) const tt_nls_locale *nls_user_slow(void)
{
    const tt_nls_locale *l = env_locale({ "TITANIA_LOCALE", "LC_ALL", "LC_TIME", "LANG" });
    user_loc.store(l, std::memory_order_release);
    return l;
}
static inline const tt_nls_locale *nls_user_fast(void)
{
    const tt_nls_locale *l = user_loc.load(std::memory_order_acquire);
    return __builtin_expect(l != nullptr, 1) ? l : nls_user_slow();
}
const tt_nls_locale *tt_nls_user(void) { return nls_user_fast(); }
/* the display (UI) language: TITANIA_UI_LANGUAGE, then LC_ALL, LC_MESSAGES and LANG, as a Linux desktop
 * picks its message language (an English desktop with German formats: en-US UI, de-AT user locale) */
static WINAPI __attribute__((noinline, cold)) const tt_nls_locale *nls_ui_slow(void)
{
    const tt_nls_locale *l = env_locale({ "TITANIA_UI_LANGUAGE", "TITANIA_LOCALE", "LC_ALL", "LC_MESSAGES", "LANG" });
    ui_loc.store(l, std::memory_order_release);
    return l;
}
WINAPI __attribute__((no_stack_protector)) const tt_nls_locale *tt_nls_ui(void)
{
    const tt_nls_locale *l = ui_loc.load(std::memory_order_acquire);
    return __builtin_expect(l != nullptr, 1) ? l : nls_ui_slow();
}
static WINAPI __attribute__((noinline, cold)) const tt_nls_locale *nls_invariant_slow(void)
{
    const tt_nls_locale *l = make_invariant();
    invariant_loc.store(l, std::memory_order_release);
    return l;
}
const tt_nls_locale *tt_nls_invariant(void)
{
    const tt_nls_locale *l = invariant_loc.load(std::memory_order_acquire);
    return __builtin_expect(l != nullptr, 1) ? l : nls_invariant_slow();
}
static WINAPI __attribute__((noinline, cold)) const tt_nls_locale *nls_mathan_slow(void)
{
    const tt_nls_locale *l = make_invariant_mathan();
    mathan_loc.store(l, std::memory_order_release);
    return l;
}
static const tt_nls_locale *tt_nls_invariant_mathan(void)
{
    const tt_nls_locale *l = mathan_loc.load(std::memory_order_acquire);
    return __builtin_expect(l != nullptr, 1) ? l : nls_mathan_slow();
}

static WINAPI __attribute__((noinline, cold)) const tt_nls_locale *nls_from_lcid_slow(DWORD lcid)
{
    const tt_nls_locale *l = lookup_lcid(lcid);
    if (!l) {
        if (lcid >> 20) return nullptr;    /* reserved bits */
        char icu[100]; UErrorCode e = U_ZERO_ERROR;
        int n = uloc_getLocaleForLCID(lcid, icu, sizeof icu, &e);
        if (U_FAILURE(e) || n <= 0 || uloc_getLCID(icu) != lcid) return nullptr;
        l = from_icu(icu, lcid);
        if (!l) return nullptr;
    }
    lcid_cache_put(lcid, l);
    return l;
}

WINAPI __attribute__((no_stack_protector)) const tt_nls_locale *tt_nls_from_lcid(DWORD lcid)
{
    switch (lcid) {
    case 0: case 0x400: case 0x800: case 0xC00: case 0x1400: return tt_nls_user();
    case 0x7F: return tt_nls_invariant();
    case 0x0001007F: return tt_nls_invariant_mathan();
    case 0x1000: return nullptr;
    }
    if (const tt_nls_locale *c = lcid_cache_lookup(lcid)) return c;
    return nls_from_lcid_slow(lcid);
}

const tt_nls_locale *tt_nls_from_name(const WCHAR *name)
{
    if (!name) return tt_nls_user();
    if (!name[0]) return tt_nls_invariant();
    if (fast_loc_name0 && !fast_loc_ptr0->transient && ieq(fast_loc_name0, name)) return fast_loc_ptr0;
    if (fast_loc_name1 && !fast_loc_ptr1->transient && ieq(fast_loc_name1, name)) {
        const tt_nls_locale *hit = fast_loc_ptr1;
        fast_loc_remember(fast_loc_name1, hit);
        return hit;
    }
    if (fast_loc_name2 && !fast_loc_ptr2->transient && ieq(fast_loc_name2, name)) {
        const tt_nls_locale *hit = fast_loc_ptr2;
        fast_loc_remember(fast_loc_name2, hit);
        return hit;
    }
    if (fast_loc_name3 && !fast_loc_ptr3->transient && ieq(fast_loc_name3, name)) {
        const tt_nls_locale *hit = fast_loc_ptr3;
        fast_loc_remember(fast_loc_name3, hit);
        return hit;
    }
    if (tt_nls_locale *l = lookup_name(name)) { fast_loc_remember(l->name, l); return l; }
    if (const NameAlias *a = lookup_name_alias(name)) { fast_loc_remember(a->key, a->loc); return a->loc; }
    if (name[0] == 'x' || name[0] == 'X' || name[0] == '!') {
        static const WCHAR iv_mathan[] = { 'x', '-', 'i', 'v', '_', 'm', 'a', 't', 'h', 'a', 'n', 0 };
        static const WCHAR iv_mathan_h[] = { 'x', '-', 'i', 'v', '-', 'm', 'a', 't', 'h', 'a', 'n', 0 };
        if (ieq(name, iv_mathan)) { const tt_nls_locale *m = tt_nls_invariant_mathan(); fast_loc_remember(iv_mathan, m); return m; }
        if (ieq(name, iv_mathan_h)) { const tt_nls_locale *m = tt_nls_invariant_mathan(); fast_loc_remember(iv_mathan_h, m); return m; }
        static const WCHAR sysdef[] = { '!', 'x', '-', 's', 'y', 's', '-', 'd', 'e', 'f', 'a', 'u', 'l', 't', '-', 'l', 'o', 'c', 'a', 'l', 'e', 0 };
        if (ieq(name, sysdef)) { const tt_nls_locale *u = tt_nls_user(); fast_loc_remember(sysdef, u); return u; }
    }
    if (lookup_neg_name(name)) return nullptr;
    auto fail = [&]() -> const tt_nls_locale * { record_neg_name(name); return nullptr; };
    char tag[100]; WCHAR orig[86]; size_t n = 0;
    for (; name[n]; n++) {
        WCHAR c = name[n];
        if (c > 0x7F || n + 1 >= sizeof tag) return fail();
        tag[n] = (char)c;
        if (n < 85) orig[n] = c;
    }
    tag[n] = 0;
    bool orig_ok = (n < 86);
    if (orig_ok) orig[n] = 0;
    const char *coll = nullptr;
    size_t len = n;
    for (size_t k = len; k > 0; k--) {
        if (tag[k - 1] == '_' || tag[k - 1] == '-') {
            for (const auto &s : sort_names)
                if (!strcasecmp(tag + k, s.suffix + 1)) { coll = s.coll; tag[k - 1] = 0; len = k - 1; break; }
            break;
        }
    }
    if (strchr(tag, '_')) return fail();
    char icu[100]; int32_t parsed = 0; UErrorCode e = U_ZERO_ERROR;
    uloc_forLanguageTag(tag, icu, sizeof icu, &parsed, &e);
    if (U_FAILURE(e) || parsed != (int32_t)len || !icu[0]) return fail();
    char lang[16], script[16], region[16], base[64];
    e = U_ZERO_ERROR; uloc_getLanguage(icu, lang, sizeof lang, &e);
    e = U_ZERO_ERROR; uloc_getScript(icu, script, sizeof script, &e);
    e = U_ZERO_ERROR; uloc_getCountry(icu, region, sizeof region, &e);
    if (!lang[0] || strchr(icu, '@')) return fail();          /* no extensions in Windows names */
    snprintf(base, sizeof base, "%s%s%s", lang, script[0] ? "_" : "", script);
    if (script[0] && u_getPropertyValueEnum(UCHAR_SCRIPT, script) == UCHAR_INVALID_CODE) return fail();
    if (!is_available(base) && !is_available(lang)) return fail();
    if (region[0]) {
        bool m49_ok = strlen(region) == 3 && (!strcmp(region, "001") || !strcmp(region, "029") || !strcmp(region, "150") || !strcmp(region, "419"));
        if (!m49_ok && (!uloc_getISO3Country(icu)[0] || strlen(region) != 2)) return fail();
    }
    if (coll) { size_t l = strlen(icu); snprintf(icu + l, sizeof icu - l, "@collation=%s", coll); }
    const tt_nls_locale *r = from_icu(icu, 0);
    if (!r) return fail();
    if (orig_ok) {
        if (ieq(r->name, orig)) {
            name_cache_promote(const_cast<tt_nls_locale *>(r));
            fast_loc_remember(r->name, r);
        } else if (const NameAlias *a = record_name_alias(orig, r)) {
            fast_loc_remember(a->key, a->loc);
        }
    }
    return r;
}

WINAPI DWORD tt_nls_lcid(const tt_nls_locale *l) { return l->lcid; }
const WCHAR *tt_nls_name(const tt_nls_locale *l) { return l->name; }

/* ================================================================== locale data */
namespace {

ustr icu_str(int32_t (*f)(const char *, const char *, UChar *, int32_t, UErrorCode *), const char *id, const char *in)
{
    UChar b[256]; UErrorCode e = U_ZERO_ERROR;
    int32_t n = f(id, in, b, 256, &e);
    return U_FAILURE(e) || n <= 0 ? ustr() : ustr((const char16_t *)b, (size_t)std::min(n, 255));
}
ustr num_symbol(const char *loc, UNumberFormatStyle style, UNumberFormatSymbol sym)
{
    UErrorCode e = U_ZERO_ERROR;
    UNumberFormat *f = unum_open(style, nullptr, 0, loc, nullptr, &e);
    if (U_FAILURE(e)) return ustr();
    UChar b[64]; int32_t n = unum_getSymbol(f, sym, b, 64, &e);
    unum_close(f);
    if (U_FAILURE(e)) return ustr();
    return ustr((const char16_t *)b, (size_t)std::min(n, 63));
}
ustr num_pattern(const char *loc, UNumberFormatStyle style)
{
    UErrorCode e = U_ZERO_ERROR;
    UNumberFormat *f = unum_open(style, nullptr, 0, loc, nullptr, &e);
    if (U_FAILURE(e)) return ustr();
    UChar b[128]; int32_t n = unum_toPattern(f, false, b, 128, &e);
    unum_close(f);
    return U_FAILURE(e) ? ustr() : ustr((const char16_t *)b, (size_t)std::min(n, 127));
}
int num_attr(const char *loc, UNumberFormatStyle style, UNumberFormatAttribute a)
{
    UErrorCode e = U_ZERO_ERROR;
    UNumberFormat *f = unum_open(style, nullptr, 0, loc, nullptr, &e);
    if (U_FAILURE(e)) return 0;
    int v = unum_getAttribute(f, a);
    unum_close(f);
    return v;
}
ustr grouping(const char *loc, UNumberFormatStyle style)
{
    int g1 = num_attr(loc, style, UNUM_GROUPING_SIZE), g2 = num_attr(loc, style, UNUM_SECONDARY_GROUPING_SIZE);
    char b[32];
    if (g1 <= 0) snprintf(b, sizeof b, "0");
    else if (g2 > 0 && g2 != g1) snprintf(b, sizeof b, "%d;%d;0", g1, g2);
    else snprintf(b, sizeof b, "%d;0", g1);
    return widen(b);
}
/* Windows' currency/percent orders from an ICU pattern: tokens S (symbol), N (number), - and spaces */
ustr order_tokens(const ustr &pat, char16_t symch)
{
    ustr t; bool num = false;
    for (char16_t c : pat) {
        char16_t k = 0;
        if (c == symch) k = 'S';
        else if (c == '#' || c == '0' || c == ',' || c == '.') { if (num) continue; k = 'N'; num = true; }
        else if (c == '-') k = '-';
        else if (c == ' ' || c == 0xA0 || c == 0x202F) k = ' ';
        else if (c == '(' || c == ')') k = c;
        else continue;
        if (k != 'N' && num && t.size() && t.back() == 'N') {}
        t += k;
    }
    return t;
}
int order_index(const ustr &tok, const char *const *table, int n, int dflt)
{
    for (int i = 0; i < n; i++) if (tok == widen(table[i])) return i;
    return dflt;
}
const char *const curr_pos[] = { "SN", "NS", "S N", "N S" };
const char *const curr_neg[] = { "(SN)", "-SN", "S-N", "SN-", "(NS)", "-NS", "N-S", "NS-", "-N S", "-S N", "N S-", "S N-", "S -N", "N- S", "(S N)", "(N S)" };
const char *const pct_pos[] = { "N S", "NS", "SN", "S N" };
const char *const pct_neg[] = { "-N S", "-NS", "-SN", "S-N", "SN-", "N-S", "NS-", "-S N", "N S-", "S N-", "S -N", "N- S" };
ustr pos_part(const ustr &p) { size_t s = p.find(u';'); return s == ustr::npos ? p : p.substr(0, s); }
ustr neg_part(const ustr &p) { size_t s = p.find(u';'); return s == ustr::npos ? u"-" + p : p.substr(s + 1); }
int curr_order(const tt_nls_locale *L, bool neg)
{
    ustr p = num_pattern(L->full(), UNUM_CURRENCY);
    if (neg && !strncmp(L->full(), "en_Latn_US", 10)) return 0;    /* Windows' en-US keeps "($1.1)" */
    return neg ? order_index(order_tokens(neg_part(p), 0xA4), curr_neg, 16, 1) : order_index(order_tokens(pos_part(p), 0xA4), curr_pos, 4, 0);
}
int pct_order(const tt_nls_locale *L, bool neg)
{
    ustr p = num_pattern(L->icu, UNUM_PERCENT);
    return neg ? order_index(order_tokens(neg_part(p), '%'), pct_neg, 12, 1) : order_index(order_tokens(pos_part(p), '%'), pct_pos, 4, 1);
}

/* ICU date pattern -> Windows picture string */
ustr win_pattern(const ustr &p, bool expand_year)
{
    ustr o;
    for (size_t i = 0; i < p.size();) {
        char16_t c = p[i];
        if (c == '\'') {
            size_t j = i + 1;
            if (j < p.size() && p[j] == '\'') { o += u"''"; i += 2; continue; }
            o += c;
            for (; j < p.size(); j++) { if (p[j] == '\'') { if (j + 1 < p.size() && p[j + 1] == '\'') { o += u"''"; j++; continue; } break; } o += p[j] == 0x202F ? u' ' : p[j]; }
            o += '\''; i = j + 1;
            continue;
        }
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))) {
            o += (c == 0x202F || c == 0xA0) ? u' ' : c;
            i++;
            continue;
        }
        size_t run = 1; while (i + run < p.size() && p[i + run] == c) run++;
        i += run;
        auto rep = [&](char16_t ch, size_t n) { o.append(n, ch); };
        switch (c) {
        case 'G': rep('g', 2); break;
        case 'y': case 'Y': case 'u': rep('y', run == 2 && !expand_year ? 2 : 4); break;
        case 'M': case 'L': rep('M', std::min<size_t>(run, 4)); break;
        case 'd': rep('d', std::min<size_t>(run, 2)); break;
        case 'E': case 'c': case 'e': rep('d', run == 4 ? 4 : 3); break;
        case 'h': case 'K': rep('h', std::min<size_t>(run, 2)); break;
        case 'H': case 'k': rep('H', std::min<size_t>(run, 2)); break;
        case 'm': rep('m', std::min<size_t>(run, 2)); break;
        case 's': rep('s', std::min<size_t>(run, 2)); break;
        case 'a': case 'b': case 'B': rep('t', 2); break;
        default:   /* zones, fractions, weeks: drop with the separator before them */
            while (!o.empty() && (o.back() == ' ' || o.back() == '.' || o.back() == ',' || o.back() == ':')) o.pop_back();
            break;
        }
    }
    while (!o.empty() && o.back() == ' ') o.pop_back();
    return o;
}
ustr date_pattern(const char *loc, UDateFormatStyle t, UDateFormatStyle d)
{
    UErrorCode e = U_ZERO_ERROR;
    UDateFormat *f = udat_open(t, d, loc, u"UTC", 3, nullptr, 0, &e);
    if (U_FAILURE(e)) return ustr();
    UChar b[128]; int32_t n = udat_toPattern(f, false, b, 128, &e);
    udat_close(f);
    return U_FAILURE(e) ? ustr() : ustr((const char16_t *)b, (size_t)std::min(n, 127));
}
ustr skeleton_pattern(const char *loc, const char16_t *skel)
{
    UErrorCode e = U_ZERO_ERROR;
    UDateTimePatternGenerator *g = udatpg_open(loc, &e);
    if (U_FAILURE(e)) return ustr();
    UChar b[128]; int32_t n = udatpg_getBestPattern(g, (const UChar *)skel, -1, b, 128, &e);
    udatpg_close(g);
    return U_FAILURE(e) ? ustr() : ustr((const char16_t *)b, (size_t)std::min(n, 127));
}
ustr date_symbol(const char *loc, UDateFormatSymbolType type, int idx)
{
    UErrorCode e = U_ZERO_ERROR;
    UDateFormat *f = udat_open(UDAT_DEFAULT, UDAT_DEFAULT, loc, u"UTC", 3, nullptr, 0, &e);
    if (U_FAILURE(e)) return ustr();
    UChar b[64]; int32_t n = udat_getSymbols(f, type, idx, b, 64, &e);
    udat_close(f);
    if (U_FAILURE(e)) return ustr();
    ustr r((const char16_t *)b, (size_t)std::min(n, 63));
    for (char16_t &c : r) if (c == 0x202F) c = 0x00A0;   /* ICU 72+ NNBSP (es "a.\u202Fm."): Win11's NBSP, in every ANSI page */
    return r;
}
int cal_attr(const char *loc, UCalendarAttribute a)
{
    UErrorCode e = U_ZERO_ERROR;
    UCalendar *c = ucal_open(u"UTC", 3, loc, UCAL_GREGORIAN, &e);
    if (U_FAILURE(e)) return 0;
    int v = ucal_getAttribute(c, a);
    ucal_close(c);
    return v;
}
ustr num(long v) { char b[24]; snprintf(b, sizeof b, "%ld", v); return widen(b); }
ustr hex4(DWORD v) { char b[16]; snprintf(b, sizeof b, "%04x", (unsigned)v); return widen(b); }

/* fields Windows has and CLDR lacks: the 3-letter abbreviation (the dialing code and GeoID: nls_geo.cpp) */
const struct { const char *name, *abbr; } abbrevs[] = {
    { "en-US", "ENU" }, { "en-GB", "ENG" }, { "en-AU", "ENA" }, { "en-CA", "ENC" }, { "en-NZ", "ENZ" }, { "en-IE", "ENI" },
    { "en-ZA", "ENS" }, { "en-IN", "ENN" }, { "de-DE", "DEU" }, { "de-AT", "DEA" }, { "de-CH", "DES" }, { "fr-FR", "FRA" },
    { "fr-BE", "FRB" }, { "fr-CA", "FRC" }, { "fr-CH", "FRS" }, { "es-ES", "ESN" }, { "es-MX", "ESM" }, { "es-ES_tradnl", "ESP" },
    { "it-IT", "ITA" }, { "nl-NL", "NLD" }, { "nl-BE", "NLB" }, { "pt-BR", "PTB" }, { "pt-PT", "PTG" }, { "pl-PL", "PLK" },
    { "ru-RU", "RUS" }, { "sv-SE", "SVE" }, { "tr-TR", "TRK" }, { "ja-JP", "JPN" }, { "ko-KR", "KOR" }, { "zh-CN", "CHS" },
    { "zh-TW", "CHT" }, { "zh-HK", "ZHH" }, { "zh-SG", "ZHI" }, { "cs-CZ", "CSY" }, { "da-DK", "DAN" }, { "fi-FI", "FIN" },
    { "nb-NO", "NOR" }, { "hu-HU", "HUN" }, { "el-GR", "ELL" }, { "uk-UA", "UKR" }, { "ar-SA", "ARA" }, { "he-IL", "HEB" },
    { "th-TH", "THA" }, { "ro-RO", "ROM" }, { "sk-SK", "SKY" }, { "sl-SI", "SLV" }, { "hr-HR", "HRV" }, { "bg-BG", "BGR" },
    { "lt-LT", "LTH" }, { "lv-LV", "LVI" }, { "et-EE", "ETI" }, { "vi-VN", "VIT" }, { "id-ID", "IND" }, { "hi-IN", "HIN" },
};
const char *region_of(const tt_nls_locale *L, char *buf, size_t n)
{
    UErrorCode e = U_ZERO_ERROR;
    uloc_getCountry(L->full(), buf, (int32_t)n, &e);
    if (U_FAILURE(e)) buf[0] = 0;
    return buf;
}
const char *lang_of(const tt_nls_locale *L, char *buf, size_t n)
{
    UErrorCode e = U_ZERO_ERROR;
    uloc_getLanguage(L->icu, buf, (int32_t)n, &e);
    if (U_FAILURE(e)) buf[0] = 0;
    return buf;
}
ustr upper_ascii(const char *s) { ustr r; for (; *s; s++) r += (char16_t)(*s >= 'a' && *s <= 'z' ? *s - 32 : *s); return r; }

/* the invariant locale's own values */
const char16_t *invariant_value(DWORD t)
{
    switch (t) {
    case 0x01: return u"007f";
    case 0x09: return u"0409";                  /* IDEFAULTLANGUAGE */
    case 0x50: return u"+";                     /* SPOSITIVESIGN */
    case 0x02: case 0x72: case 0x73: return u"Invariant Language (Invariant Country)";
    case 0x03: return u"IVL";
    case 0x04: case 0x6f: case 0x1001: return u"Invariant Language";
    case 0x06: case 0x08: case 0x1002: return u"Invariant Country";
    case 0x07: return u"IVC";
    case 0x14: return u"¤";
    case 0x15: return u"XDR";
    case 0x1007: return u"International Monetary Fund";
    case 0x1008: return u"International Monetary Fund";
    case 0x1b: case 0x1c: return u"0";
    case 0x1f: return u"MM/dd/yyyy";
    case 0x20: return u"dddd, dd MMMM yyyy";
    case 0x1003: return u"HH:mm:ss";
    case 0x79: return u"HH:mm";
    case 0x1006: return u"yyyy MMMM";
    case 0x23: case 0x25: return u"1";
    case 0x0d: return u"0";
    case 0x100a: return u"9";
    case 0x100c: return u"6";
    case 0x59: return u"iv";
    case 0x67: return u"ivl";
    case 0x5a: return u"IV";
    case 0x68: return u"ivc";
    case 0x5c: case 0x6d: case 0x7b: return u"";
    case 0x5b: return u"39070";
    case 0x05: return u"1";
    case 0x10: case 0x18: return u"3;0";
    case 0x6a: return u"Infinity";
    case 0x6b: return u"-Infinity";
    }
    return nullptr;
}

inline __attribute__((always_inline)) bool is_numeric_type(DWORD t)
{
    switch (t) {
    case 0x01: case 0x05: case 0x09: case 0x0A: case 0x0B: case 0x0D: case 0x11: case 0x12: case 0x19: case 0x1A: case 0x1B: case 0x1C:
    case 0x21: case 0x22: case 0x23: case 0x24: case 0x25: case 0x26: case 0x27: case 0x52: case 0x53: case 0x54: case 0x55: case 0x56:
    case 0x57: case 0x5B: case 0x70: case 0x71: case 0x74: case 0x75: case 0x1004: case 0x1005: case 0x1009: case 0x100A: case 0x100B:
    case 0x100C: case 0x100D: case 0x1010: case 0x1011: case 0x1012: case 0x1014: return true;
    }
    return false;
}

/* the value of one LCTYPE; *ok = false when the type is unknown */
ustr compute(const tt_nls_locale *L, DWORD t, bool gen, bool *ok);
ustr cached(const tt_nls_locale *L, DWORD t)
{
    int s = info_slot(t);
    if (s >= 0) if (WCHAR *v = L->info[s].load(std::memory_order_acquire)) return ustr((const char16_t *)v);
    bool ok; return compute(L, t, false, &ok);
}

ustr compute(const tt_nls_locale *L, DWORD t, bool gen, bool *ok)
{
    *ok = true;
    if (L->invariant) {
        if (t == 0x5c) return ustr((const char16_t *)L->name);
        if (const char16_t *v = invariant_value(t)) return v;
    }
    /* a transient locale of a language ICU does not know ("xx-XX") formats dates and times like the invariant one (Win11 26100) */
    if (L->transient && (t == 0x1f || t == 0x20 || t == 0x1003 || t == 0x79 || t == 0x1006) && !known_language(L)) return invariant_value(t);
    const char *icu = L->icu;
    char lang[16], region[16];
    switch (t) {
    case 0x01: return hex4(L->lcid & 0xFFFF);                                    /* ILANGUAGE */
    case 0x02: case 0x72: return icu_str(uloc_getDisplayName, icu, "en");        /* SLOCALIZEDDISPLAYNAME / SENGLISHDISPLAYNAME */
    case 0x73: return icu_str(uloc_getDisplayName, icu, icu);                    /* SNATIVEDISPLAYNAME */
    case 0x03: {                                                                 /* SABBREVLANGNAME */
        char n[90]; WCHAR sn[86];
        tt_utf16_to_utf8(L->neutral && windows_name(L->full(), sn, 86) ? sn : L->name, -1, n, sizeof n);
        for (const auto &a : abbrevs) if (!strcasecmp(a.name, n)) return widen(a.abbr);
        ustr r = upper_ascii(lang_of(L, lang, sizeof lang)).substr(0, 2);
        r += region_of(L, region, sizeof region)[0] ? (char16_t)region[0] : u'X';
        return r;
    }
    case 0x04: return icu_str(uloc_getDisplayLanguage, icu, icu);                /* SNATIVELANGNAME */
    case 0x6f: case 0x1001: return icu_str(uloc_getDisplayLanguage, icu, "en");  /* SLOCALIZED/SENGLISH LANGUAGENAME */
    case 0x06: case 0x1002: return icu_str(uloc_getDisplayCountry, L->full(), "en");  /* SLOCALIZED/SENGLISH COUNTRYNAME */
    case 0x08: return icu_str(uloc_getDisplayCountry, L->full(), icu);                /* SNATIVECTRYNAME */
    case 0x05: case 0x0A: case 0x5B: {                                           /* ICOUNTRY / IDEFAULTCOUNTRY / IGEOID */
        int dial = 1;
        LONG geo = tt_geo_of_region(region_of(L, region, sizeof region), &dial);
        if (t == 0x5B) return num(geo ? geo : 39070);
        return num(!strcmp(region, "CA") ? 2 : geo ? dial : 1);   /* Windows' ICOUNTRY for Canada is 2, not its dialing code */
    }
    case 0x07: return upper_ascii(uloc_getISO3Country(L->full()));                    /* SABBREVCTRYNAME */
    case 0x09: return hex4(L->lcid & 0x3FF ? L->lcid & 0xFFFF : 0x409);          /* IDEFAULTLANGUAGE */
    case 0x0B: case 0x1004: case 0x1011: case 0x1012: {                          /* IDEFAULT(ANSI/MAC/EBCDIC)CODEPAGE */
        /* Windows' pairs (codepage.cpp); a Unicode-only locale says CP_ACP / CP_OEMCP / CP_MACCP */
        char n[90];
        tt_utf16_to_utf8(L->name, -1, n, sizeof n);
        unsigned oem = tt_locale_oem_cp(n), r = oem;
        if (t == 0x1004) {
            r = oem == 65001 ? 0 : tt_locale_ansi_cp(n);
        } else if (t == 0x0B) r = oem == 65001 ? 1 : oem;
        else if (t == 0x1011) {
            static const unsigned short mac[][2] = { { 437, 10000 }, { 720, 10004 }, { 737, 10006 }, { 775, 10029 }, { 850, 10000 },
                { 852, 10029 }, { 855, 10007 }, { 857, 10081 }, { 862, 10005 }, { 866, 10007 }, { 874, 10021 }, { 932, 10001 },
                { 936, 10008 }, { 949, 10003 }, { 950, 10002 }, { 1258, 10000 } };
            r = 2;
            for (const auto &m : mac) if (m[0] == oem) r = m[1];
        } else {
            static const unsigned short ebcdic[][2] = { { 437, 37 }, { 720, 20420 }, { 737, 20273 }, { 866, 20880 }, { 932, 20290 } };
            r = 500;
            for (const auto &m : ebcdic) if (m[0] == oem) r = m[1];
            char e[16]; snprintf(e, sizeof e, "%03u", r);   /* Windows: at least three digits ("037") */
            return widen(e);
        }
        return num(r);
    }
    case 0x0C: return cached(L, 0x0E) == u"," ? u";" : u",";                     /* SLIST */
    case 0x0D: { UErrorCode e = U_ZERO_ERROR; return ulocdata_getMeasurementSystem(L->full(), &e) == UMS_US ? u"1" : u"0"; }
    case 0x100A: { UErrorCode e = U_ZERO_ERROR; int32_t h = 0, w = 0; ulocdata_getPaperSize(L->full(), &h, &w, &e); return h == 279 ? u"1" : u"9"; }
    case 0x0E: case 0x0F:                                                        /* SDECIMAL / STHOUSAND */
        /* ICU's signs belong to the native digits (U+066B, U+066C), Windows' to ASCII ones; recorded for these two (Win11 26100) */
        if (!strcmp(L->full(), "ar_Arab_EG")) return t == 0x0E ? u"." : u",";
        if (!strcmp(L->full(), "fa_Arab_IR")) return t == 0x0E ? u"/" : u",";
        return num_symbol(icu, UNUM_DECIMAL, t == 0x0E ? UNUM_DECIMAL_SEPARATOR_SYMBOL : UNUM_GROUPING_SEPARATOR_SYMBOL);
    case 0x10: return grouping(icu, UNUM_DECIMAL);
    case 0x11: return u"2";                                                      /* IDIGITS */
    case 0x12: return u"1";                                                      /* ILZERO */
    case 0x1010: return u"1";                                                    /* INEGNUMBER: -1.1 */
    case 0x13: {                                                                 /* SNATIVEDIGITS */
        ustr z = num_symbol(icu, UNUM_DECIMAL, UNUM_ZERO_DIGIT_SYMBOL), r;
        char16_t c0 = z.size() == 1 ? z[0] : u'0';
        for (int i = 0; i < 10; i++) r += (char16_t)(c0 + i);
        return r;
    }
    case 0x1014: return u"1";                                                    /* IDIGITSUBSTITUTION: none */
    case 0x14: return num_symbol(L->full(), UNUM_CURRENCY, UNUM_CURRENCY_SYMBOL);
    case 0x15: return num_symbol(L->full(), UNUM_CURRENCY, UNUM_INTL_CURRENCY_SYMBOL);
    case 0x16: return num_symbol(L->full(), UNUM_CURRENCY, UNUM_MONETARY_SEPARATOR_SYMBOL);
    case 0x17: return num_symbol(L->full(), UNUM_CURRENCY, UNUM_MONETARY_GROUPING_SEPARATOR_SYMBOL);
    case 0x18: return grouping(L->full(), UNUM_CURRENCY);
    case 0x19: case 0x1A: return num(num_attr(L->full(), UNUM_CURRENCY, UNUM_MAX_FRACTION_DIGITS));
    case 0x1B: return num(curr_order(L, false));
    case 0x1C: return num(curr_order(L, true));
    case 0x1007: case 0x1008: {                                                  /* SENGCURRNAME / SNATIVECURRNAME */
        ustr code = cached(L, 0x15);
        UErrorCode e = U_ZERO_ERROR; UBool choice; int32_t n = 0;
        const UChar *s = ucurr_getName((const UChar *)code.c_str(), t == 0x1007 ? "en" : icu, UCURR_LONG_NAME, &choice, &n, &e);
        return U_FAILURE(e) || !s ? code : ustr((const char16_t *)s, (size_t)n);
    }
    case 0x52: return u"3";                                                      /* IPOSSIGNPOSN */
    case 0x53: case 0x56: case 0x57: {                                           /* INEGSIGNPOSN / INEGSYMPRECEDES / INEGSEPBYSPACE */
        static const unsigned char tab[16][3] = { { 0, 1, 0 }, { 1, 1, 0 }, { 4, 1, 0 }, { 2, 1, 0 }, { 0, 0, 0 }, { 1, 0, 0 }, { 3, 0, 0 }, { 2, 0, 0 },
                                                  { 1, 0, 1 }, { 1, 1, 1 }, { 2, 0, 1 }, { 2, 1, 1 }, { 4, 1, 1 }, { 3, 0, 1 }, { 0, 1, 1 }, { 0, 0, 1 } };
        int o = curr_order(L, true);
        return num(tab[o][t == 0x53 ? 0 : t == 0x56 ? 1 : 2]);
    }
    case 0x54: { int o = curr_order(L, false); return num(o == 0 || o == 2); }   /* IPOSSYMPRECEDES */
    case 0x55: { int o = curr_order(L, false); return num(o >= 2); }             /* IPOSSEPBYSPACE */
    case 0x50: return u"";                                                       /* SPOSITIVESIGN */
    case 0x51: { ustr s = num_symbol(icu, UNUM_DECIMAL, UNUM_MINUS_SIGN_SYMBOL); for (auto &c : s) if (c == 0x2212) c = '-'; return s.size() == 1 ? s : u"-"; }
    case 0x69: return num_symbol(icu, UNUM_DECIMAL, UNUM_NAN_SYMBOL);
    case 0x6a: return num_symbol(icu, UNUM_DECIMAL, UNUM_INFINITY_SYMBOL);
    case 0x6b: return cached(L, 0x51) + num_symbol(icu, UNUM_DECIMAL, UNUM_INFINITY_SYMBOL);
    case 0x76: return num_symbol(icu, UNUM_DECIMAL, UNUM_PERCENT_SYMBOL);
    case 0x77: return num_symbol(icu, UNUM_DECIMAL, UNUM_PERMILL_SYMBOL);
    case 0x74: return num(pct_order(L, true));
    case 0x75: return num(pct_order(L, false));
    case 0x1D: case 0x21: case 0x24: case 0x26: case 0x27: {                     /* SDATE / IDATE / ICENTURY / IDAYLZERO / IMONLZERO */
        ustr p = cached(L, 0x1F);
        if (t == 0x24) return p.find(u"yyy") != ustr::npos ? u"1" : u"0";
        if (t == 0x26) return p.find(u"dd") != ustr::npos ? u"1" : u"0";
        if (t == 0x27) return p.find(u"MM") != ustr::npos ? u"1" : u"0";
        size_t d = p.find(u'd'), m = p.find(u'M'), y = p.find(u'y');
        if (t == 0x21) return y < m && y < d ? u"2" : d < m ? u"1" : u"0";
        size_t i = std::min({ d, m, y });
        if (i == ustr::npos) return u"/";
        while (i < p.size() && (p[i] == 'd' || p[i] == 'M' || p[i] == 'y')) i++;
        ustr sep; while (i < p.size() && p[i] != 'd' && p[i] != 'M' && p[i] != 'y') sep += p[i++];
        return sep.empty() ? u"/" : sep;
    }
    case 0x22: {                                                                 /* ILDATE: the day number, not the weekday name */
        ustr p = cached(L, 0x20);
        size_t d = ustr::npos;
        for (size_t i = 0; i < p.size();) { if (p[i] != 'd') { i++; continue; } size_t r = 0; while (i + r < p.size() && p[i + r] == 'd') r++; if (r <= 2) { d = i; break; } i += r; }
        size_t m = p.find(u'M'), y = p.find(u'y');
        return y < m && y < d ? u"2" : d < m ? u"1" : u"0";
    }
    case 0x1E: case 0x23: case 0x25: case 0x1005: {                              /* STIME / ITIME / ITLZERO / ITIMEMARKPOSN */
        ustr p = cached(L, 0x1003);
        if (t == 0x23) return p.find(u'H') != ustr::npos ? u"1" : u"0";
        if (t == 0x25) return p.find(u"HH") != ustr::npos || p.find(u"hh") != ustr::npos ? u"1" : u"0";
        if (t == 0x1005) { size_t tt = p.find(u't'), h = p.find_first_of(u"hH"); return tt < h ? u"1" : u"0"; }
        size_t h = p.find_first_of(u"hH");
        if (h == ustr::npos) return u":";
        while (h < p.size() && (p[h] == 'h' || p[h] == 'H')) h++;
        ustr sep; while (h < p.size() && p[h] != 'm') sep += p[h++];
        return sep.empty() ? u":" : sep;
    }
    case 0x1F: return win_pattern(date_pattern(icu, UDAT_NONE, UDAT_SHORT), true);   /* SSHORTDATE */
    case 0x20: return win_pattern(date_pattern(icu, UDAT_NONE, UDAT_FULL), true);    /* SLONGDATE */
    case 0x1003: return win_pattern(date_pattern(icu, UDAT_MEDIUM, UDAT_NONE), false); /* STIMEFORMAT */
    case 0x79: return win_pattern(date_pattern(icu, UDAT_SHORT, UDAT_NONE), false);  /* SSHORTTIME */
    case 0x1006: return win_pattern(skeleton_pattern(icu, u"yMMMM"), true);          /* SYEARMONTH */
    case 0x78: return win_pattern(skeleton_pattern(icu, u"MMMMd"), true);            /* SMONTHDAY */
    case 0x7c: return win_pattern(skeleton_pattern(icu, u"MMMMEEEEd"), true);        /* SRELATIVELONGDATE */
    case 0x5d: return u"h:mm:ss";                                                    /* SDURATION */
    case 0x28: return date_symbol(icu, UDAT_AM_PMS, 0);
    case 0x29: return date_symbol(icu, UDAT_AM_PMS, 1);
    case 0x7e: return date_symbol(icu, UDAT_AM_PMS, 0).substr(0, 1);
    case 0x7f: return date_symbol(icu, UDAT_AM_PMS, 1).substr(0, 1);
    case 0x1009: return u"1";                                                        /* ICALENDARTYPE: Gregorian */
    case 0x100B: return u"0";
    case 0x100C: return num((cal_attr(L->full(), UCAL_FIRST_DAY_OF_WEEK) + 5) % 7);      /* 0 = Monday */
    case 0x100D: { int m = cal_attr(L->full(), UCAL_MINIMAL_DAYS_IN_FIRST_WEEK); return m >= 7 ? u"1" : m >= 4 ? u"2" : u"0"; }
    case 0x100E: case 0x100F: return u"";                                            /* the 13th month */
    case 0x59: return widen(lang_of(L, lang, sizeof lang));
    case 0x67: return widen(uloc_getISO3Language(icu));
    case 0x5a: return widen(region_of(L, region, sizeof region));
    case 0x68: { ustr r = widen(uloc_getISO3Country(L->full())); return r; }
    case 0x5c: case 0x6e: case 0x7b: return (const char16_t *)L->name;              /* SNAME / SCONSOLEFALLBACKNAME / SSORTLOCALE */
    case 0x6d: {                                                                     /* SPARENT */
        if (L->neutral) return u"";
        ustr n = (const char16_t *)L->name;
        size_t d = n.rfind(u'-');
        return d == ustr::npos ? ustr() : n.substr(0, d);
    }
    case 0x6c: { char s[16]; UErrorCode e = U_ZERO_ERROR; uloc_getScript(L->full(), s, sizeof s, &e); return widen(s) + u";"; }
    case 0x70: return uloc_isRightToLeft(icu) ? u"1" : u"0";                         /* IREADINGLAYOUT */
    case 0x71: return L->neutral ? u"1" : u"0";                                      /* INEUTRAL */
    case 0x7a: return u"";                                                           /* SOPENTYPELANGUAGETAG */
    case 0x1013: return u"Default";                                                  /* SSORTNAME */
    case 0x5e: { char b[32]; snprintf(b, sizeof b, "%04x:%08x", (unsigned)(L->lcid & 0xFFFF), (unsigned)(L->lcid & 0xFFFF)); return widen(b); }
    case 0x58: return ustr(16, u'\0');                                               /* FONTSIGNATURE */
    }
    if (t >= 0x2A && t <= 0x30) return date_symbol(icu, UDAT_WEEKDAYS, (int)(t - 0x2A + 1) % 7 + 1);        /* Monday first */
    if (t >= 0x31 && t <= 0x37) return date_symbol(icu, UDAT_SHORT_WEEKDAYS, (int)(t - 0x31 + 1) % 7 + 1);
    if (t >= 0x60 && t <= 0x66) return date_symbol(icu, UDAT_SHORTER_WEEKDAYS, (int)(t - 0x60 + 1) % 7 + 1);
    if (t >= 0x38 && t <= 0x43) return date_symbol(icu, gen ? UDAT_MONTHS : UDAT_STANDALONE_MONTHS, (int)(t - 0x38));
    if (t >= 0x44 && t <= 0x4F) return date_symbol(icu, gen ? UDAT_SHORT_MONTHS : UDAT_STANDALONE_SHORT_MONTHS, (int)(t - 0x44));
    *ok = false;
    return ustr();
}

WCHAR *dup16(const ustr &s)
{
    WCHAR *w = (WCHAR *)malloc((s.size() + 1) * sizeof(WCHAR));
    if (!w) return nullptr;
    memcpy(w, s.data(), s.size() * sizeof(WCHAR)); w[s.size()] = 0;
    return w;
}
/* the cached value of a type, NULL when unknown */
const WCHAR *info_value(const tt_nls_locale *Lc, DWORD t, bool gen)
{
    tt_nls_locale *L = const_cast<tt_nls_locale *>(Lc);
    bool g = gen && t >= 0x38 && t <= 0x43;
    int s = g ? -1 : info_slot(t);
    std::atomic<WCHAR *> *slot = g ? &L->genitive[t - 0x38] : s >= 0 ? &L->info[s] : nullptr;
    if (!slot) return nullptr;
    if (WCHAR *v = slot->load(std::memory_order_acquire)) return v;
    bool ok; ustr v = compute(L, t, g, &ok);
    if (!ok) return nullptr;
    WCHAR *w = dup16(v), *exp = nullptr;
    if (!w) return nullptr;   /* OOM: unknown for now, the slot stays empty for a later retry */
    if (!slot->compare_exchange_strong(exp, w, std::memory_order_acq_rel)) { free(w); return exp; }
    return w;
}
} // namespace

const WCHAR *tt_nls_str(const tt_nls_locale *l, DWORD type)
{
    static const WCHAR empty[1] = { 0 };
    const WCHAR *v = info_value(l, type & 0xFFFF, false);
    return v ? v : empty;
}
const WCHAR *tt_nls_day(const tt_nls_locale *l, int day, bool abbrev) { return tt_nls_str(l, (abbrev ? 0x31 : 0x2A) + (day + 6) % 7); }
const WCHAR *tt_nls_month(const tt_nls_locale *l, int month, bool abbrev) { return tt_nls_str(l, (abbrev ? 0x44 : 0x38) + month); }

/* Exact set of LCTYPEs in kernelbase_p3_ext.cpp kIntlRegMap that SetLocaleInfo/registry can override. */
static inline bool is_overridable_lctype(DWORD t)
{
    return (t >= 0x0Cu && t <= 0x19u) || (t >= 0x1Bu && t <= 0x20u) ||
           t == 0x23u || t == 0x28u || t == 0x29u || t == 0x50u || t == 0x51u || t == 0x79u ||
           t == 0x1003u || t == 0x1006u || t == 0x1009u || t == 0x100Au ||
           t == 0x100Cu || t == 0x100Du || t == 0x1010u || t == 0x1014u;
}
static inline DWORD parse_w_uint(const WCHAR *v, bool hex)
{
    while (*v == ' ' || *v == '\t') v++;
    bool neg = false;
    if (*v == '-') { neg = true; v++; }
    else if (*v == '+') v++;
    DWORD val = 0;
    for (; *v; v++) {
        WCHAR c = *v;
        DWORD d;
        if (c >= '0' && c <= '9') d = (DWORD)(c - '0');
        else if (hex && c >= 'a' && c <= 'f') d = (DWORD)(c - 'a' + 10);
        else if (hex && c >= 'A' && c <= 'F') d = (DWORD)(c - 'A' + 10);
        else break;
        val = val * (hex ? 16u : 10u) + d;
    }
    return neg ? (DWORD)(0u - val) : val;
}
extern "C" int tt_nls_get_locale_override(DWORD lcid, DWORD user_lcid, DWORD lctype, WCHAR *buf, int cap);
int tt_nls_info(const tt_nls_locale *l, DWORD type, WCHAR *buf, int len)
{
    if (len < 0 || (len && !buf)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    DWORD t = type & 0xFFFF;
    if ((type & RETURN_NUMBER) && !is_numeric_type(t)) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
    WCHAR ov[256];
    const WCHAR *v = nullptr;
    if (!(type & 0x80000000u /* LOCALE_NOUSEROVERRIDE */) && l && is_overridable_lctype(t) &&
        tt_nls_get_locale_override(l->lcid, tt_nls_user()->lcid, t, ov, 256) >= 0) {
        v = ov;
    } else {
        v = info_value(l, t, (type & RETURN_GENITIVE) != 0);
    }
    if (!v) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
    if (type & RETURN_NUMBER) {
        int need = (int)(sizeof(DWORD) / sizeof(WCHAR));
        if (!len) return need;
        if (len < need) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
        DWORD n = parse_w_uint(v, t == 0x01 || t == 0x09);
        if (!tt_poke_copy(buf, &n, sizeof n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        return need;
    }
    if (t == 0x58) {   /* LOCALE_FONTSIGNATURE: 16-WCHAR binary LOCALESIGNATURE (no NUL terminator) */
        if (!len) return 16;
        if (len < 16) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
        if (!tt_poke_copy(buf, v, 16 * sizeof(WCHAR))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        return 16;
    }
    size_t n = tt_wcslen(v);
    if (!len) return (int)n + 1;
    if ((size_t)len < n + 1) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (!tt_poke_copy(buf, v, (n + 1) * sizeof(WCHAR))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return (int)n + 1;
}

void tt_nls_crt_name(const tt_nls_locale *l, char *buf, size_t n)
{
    if (l->invariant) { snprintf(buf, n, "Invariant Language_Invariant Country"); return; }
    char lang[128], ctry[128];
    tt_utf16_to_utf8(tt_nls_str(l, 0x1001), -1, lang, sizeof lang);
    tt_utf16_to_utf8(tt_nls_str(l, 0x1002), -1, ctry, sizeof ctry);
    snprintf(buf, n, "%s_%s", lang, ctry);
}

static const tt_nls_locale *from_crt(const char *s, UINT *cp, bool *ok);
/* "German_Germany.1252", "german", "deu", "de-DE", ".utf8", "". Without a code page: "" the process's
 * ANSI code page, a named locale its own ANSI code page (UTF-8 for a Unicode-only one), as Windows'
 * CRT (bug: always UTF-8) */
const tt_nls_locale *tt_nls_from_crt(const char *s, UINT *cp, bool *ok)
{
    const tt_nls_locale *l = from_crt(s, cp, ok);
    if (l && *ok && !strchr(s, '.')) {
        if (!*s) *cp = tt_acp;
        else {
            char n[90]; tt_utf16_to_utf8(l->name, -1, n, sizeof n);
            unsigned a = tt_locale_oem_cp(n) == 65001 ? 65001 : tt_locale_ansi_cp(n);
            *cp = a ? a : 65001;
        }
    }
    return l;
}
static const tt_nls_locale *from_crt(const char *s, UINT *cp, bool *ok)
{
    *ok = true; *cp = 65001;
    if (!strcmp(s, "C")) { *cp = 0; return nullptr; }
    char ls[128]; snprintf(ls, sizeof ls, "%s", s);
    const tt_nls_locale *loc = nullptr;
    if (char *dot = strrchr(ls, '.')) {
        const char *c = dot + 1;
        if (!strcasecmp(c, "utf8") || !strcasecmp(c, "utf-8")) *cp = 65001;
        else if (!strcasecmp(c, "acp")) *cp = tt_acp;     /* bug: UTF-8 whatever GetACP said */
        else if (!strcasecmp(c, "ocp")) *cp = tt_oemcp;
        else { char *e; unsigned long v = strtoul(c, &e, 10); if (*e || !v || v > 65535) { *ok = false; return nullptr; } *cp = (UINT)v; }
        *dot = 0;
    }
    if (!ls[0]) return tt_nls_user();
    /* the POSIX form of a locale name, "en_US": the UCRT takes it as "en-US" (Windows 26100, oracle
     * p13.crt.setlocale.posix_style) */
    if (char *us = strchr(ls, '_'); us && (us - ls == 2 || us - ls == 3) && ls[0] >= 'a' && ls[0] <= 'z' &&
        us[1] >= 'A' && us[1] <= 'Z' && us[2] >= 'A' && us[2] <= 'Z' && !us[3]) {   /* not "deu_deu" (a legacy name) */
        char bcp[128]; snprintf(bcp, sizeof bcp, "%s", ls); bcp[us - ls] = '-';
        WCHAR w[100]; widen(bcp, w, 100);
        if ((loc = tt_nls_from_name(w)) && !loc->invariant && !loc->neutral) return loc;
    }
    /* a locale name */
    if (strchr(ls, '-') || (strlen(ls) == 2)) {
        WCHAR w[100]; widen(ls, w, 100);
        if ((loc = tt_nls_from_name(w)) && !loc->invariant) {
            if (loc->neutral) { char full[100]; WCHAR n2[86]; if (windows_name(loc->full(), n2, 86)) { const tt_nls_locale *s2 = tt_nls_from_name(n2); if (s2) loc = s2; } (void)full; }
            return loc;
        }
    }
    static const struct { const char *alias, *name; } aliases[] = {
        { "american", "en-US" }, { "american english", "en-US" }, { "american-english", "en-US" }, { "english-american", "en-US" },
        { "english-us", "en-US" }, { "english-usa", "en-US" }, { "english-uk", "en-GB" }, { "english-can", "en-CA" },
        { "english-aus", "en-AU" }, { "english-nz", "en-NZ" }, { "british", "en-GB" }, { "english", "en-US" },
        { "chinese", "zh-CN" }, { "chinese-simplified", "zh-CN" }, { "chs", "zh-CN" }, { "chinese-traditional", "zh-TW" }, { "cht", "zh-TW" },
        { "dutch-belgian", "nl-BE" }, { "french-belgian", "fr-BE" }, { "french-canadian", "fr-CA" }, { "french-swiss", "fr-CH" },
        { "german-swiss", "de-CH" }, { "swiss", "de-CH" }, { "german-austrian", "de-AT" }, { "italian-swiss", "it-CH" },
        { "norwegian", "nb-NO" }, { "norwegian-bokmal", "nb-NO" }, { "norwegian-nynorsk", "nn-NO" }, { "portuguese-brazilian", "pt-BR" },
        { "spanish-mexican", "es-MX" }, { "spanish-modern", "es-ES" }, { "spanish", "es-ES" },
    };
    char lang[64] = "", ctry[64] = "";
    if (char *us = strchr(ls, '_')) { *us = 0; snprintf(ctry, sizeof ctry, "%s", us + 1); }
    snprintf(lang, sizeof lang, "%s", ls);
    const char *name = nullptr;
    if (!ctry[0]) for (const auto &a : aliases) if (!strcasecmp(a.alias, lang)) name = a.name;
    if (name) { WCHAR w[16]; widen(name, w, 16); return tt_nls_from_name(w); }
    /* Static cache for non-aliased CRT locale names so repeated setlocale() avoids scanning 800+ ICU locales. */
    static pthread_mutex_t crt_cache_lock = PTHREAD_MUTEX_INITIALIZER;
    static std::unordered_map<std::string, const tt_nls_locale *> crt_cache;
    std::string ckey;
    if (tt::try_str_reserve(ckey, strlen(lang) + strlen(ctry) + 1)) {
        for (const char *p = lang; *p; p++) ckey.push_back((char)tolower((unsigned char)*p));
        ckey.push_back('|');
        for (const char *p = ctry; *p; p++) ckey.push_back((char)tolower((unsigned char)*p));
        tt::ScopedLock l(crt_cache_lock);
        auto it = crt_cache.find(ckey);
        if (it != crt_cache.end()) {
            if (!it->second) *ok = false;
            return it->second;
        }
    }
    auto cache_put = [&](const tt_nls_locale *res) -> const tt_nls_locale * {
        if (!ckey.empty()) {
            tt::ScopedLock l(crt_cache_lock);
            if (crt_cache.size() < 256 && crt_cache.find(ckey) == crt_cache.end() &&
                tt::try_hash_insert_probe(crt_cache))
                crt_cache.emplace(std::move(ckey), res);
        }
        if (!res) *ok = false;
        return res;
    };
    /* English names and 3-letter abbreviations, matched against ICU's locales */
    static const struct { const char *alias, *region; } ctry_aliases[] = {
        { "america", "US" }, { "usa", "US" }, { "us", "US" }, { "united-states", "US" }, { "britain", "GB" }, { "great britain", "GB" },
        { "uk", "GB" }, { "united-kingdom", "GB" }, { "england", "GB" }, { "holland", "NL" }, { "pr china", "CN" }, { "pr-china", "CN" },
    };
    const char *want_region = nullptr;
    for (const auto &a : ctry_aliases) if (ctry[0] && !strcasecmp(a.alias, ctry)) want_region = a.region;
    const auto &av = available();
    const tt_nls_locale *lang_only = nullptr;
    for (const char *id : av) {
        char base_lang[16], reg[16]; UErrorCode e = U_ZERO_ERROR;
        uloc_getLanguage(id, base_lang, sizeof base_lang, &e);
        e = U_ZERO_ERROR; uloc_getCountry(id, reg, sizeof reg, &e);
        char script[16]; e = U_ZERO_ERROR; uloc_getScript(id, script, sizeof script, &e);
        if (script[0] && strcmp(base_lang, "zh") && strcmp(base_lang, "sr")) continue;
        char eng[256]; UChar u[128]; e = U_ZERO_ERROR;
        int32_t n = uloc_getDisplayLanguage(id, "en", u, 128, &e);
        if (U_FAILURE(e) || n <= 0) continue;
        int u8n = tt_utf16_to_utf8((const WCHAR *)u, n, eng, (int)sizeof eng - 1);
        if (u8n < 0) continue;
        eng[u8n] = 0;
        const char *iso3 = uloc_getISO3Language(id);
        bool lang_match = !strcasecmp(eng, lang) || (strlen(lang) == 3 && (!strcasecmp(iso3, lang)));
        if (!lang_match && strlen(lang) == 3) {
            /* Windows' own abbreviations ("deu", "enu", "esn") */
            WCHAR wn[86]; if (reg[0] && windows_name(id, wn, 86)) {
                char nn[90]; tt_utf16_to_utf8(wn, -1, nn, sizeof nn);
                for (const auto &a : abbrevs) if (!strcasecmp(a.abbr, lang) && !strcasecmp(a.name, nn)) lang_match = true;
            }
        }
        if (!lang_match) continue;
        if (!ctry[0]) {
            if (!reg[0]) {
                char full[100]; e = U_ZERO_ERROR; uloc_addLikelySubtags(id, full, sizeof full, &e);
                WCHAR wn[86]; if (windows_name(full, wn, 86)) if ((loc = tt_nls_from_name(wn))) return cache_put(loc);
            }
            continue;
        }
        if (!reg[0]) continue;
        bool rmatch = want_region ? !strcmp(reg, want_region) : false;
        if (!rmatch) {
            UChar cu[128]; e = U_ZERO_ERROR;
            int32_t cn = uloc_getDisplayCountry(id, "en", cu, 128, &e);
            char ce[256];
            if (!U_FAILURE(e) && cn > 0) {
                int cu8 = tt_utf16_to_utf8((const WCHAR *)cu, cn, ce, (int)sizeof ce - 1);
                if (cu8 >= 0) { ce[cu8] = 0; rmatch = !strcasecmp(ce, ctry); }
            }
            if (!rmatch && strlen(ctry) == 3) rmatch = !strcasecmp(uloc_getISO3Country(id), ctry);
            if (!rmatch && strlen(ctry) == 2) rmatch = !strcasecmp(reg, ctry);
        }
        if (rmatch) { WCHAR wn[86]; if (windows_name(id, wn, 86)) if ((loc = tt_nls_from_name(wn))) return cache_put(loc); }
    }
    (void)lang_only;
    return cache_put(nullptr);
}

/* ================================================================== collation */
namespace {
/* word sort: hyphens and apostrophes only break ties */
inline bool is_special(WCHAR c) { return c == '-' || c == '\'' || c == 0xFF0D || c == 0xFF07 || c == 0x07F4 || c == 0x07F5; }
inline bool is_ctrl_tie(WCHAR c) { return (c > 0 && c <= 0x08) || (c >= 0x0E && c <= 0x1F) || (c >= 0x7F && c <= 0x9F && c != 0x85); }
inline bool turkic(const tt_nls_locale *l) { return (l->name[0] == 't' && l->name[1] == 'r') || (l->name[0] == 'a' && l->name[1] == 'z'); }
bool word_sort(DWORD flags) { return !(flags & (SORT_STRINGSORT | NORM_IGNORESYMBOLS)); }
DWORD coll_key(DWORD flags)
{
    DWORD k = 0;
    if (flags & (NORM_IGNORECASE | LINGUISTIC_IGNORECASE)) k |= 1;
    if (flags & (NORM_IGNORENONSPACE | LINGUISTIC_IGNOREDIACRITIC)) k |= 2;
    if (flags & NORM_IGNORESYMBOLS) k |= 4;
    if (flags & SORT_DIGITSASNUMBERS) k |= 8;
    if (word_sort(flags)) k |= 16;
    if (flags & NORM_LINGUISTIC_CASING) k |= 32;
    return k;
}
/* key bit 64 in the cache: the collator itself ignores the word-sort characters */
constexpr DWORD NATIVE_WS = 64;
pthread_mutex_t coll_lock = PTHREAD_MUTEX_INITIALIZER;
/* the locale's collator with ASCII punctuation in Windows' order (' and -, the space, then by code, all before + < = >
 * and the digits: ICU has "$" behind "@" and "|"), each with its full-width form behind it, and, for a word sort, its
 * characters made completely ignorable, so CompareString can hand both strings to ICU as they are.
 * shortcut: NULL (ICU's own punctuation order) when the locale's rules are too large to recompile at first use (ja, zh, ko);
 * a tailoring compiled at build time if their punctuation order matters. */
UCollator *windows_collator(UCollator *base, bool word, bool non_ling_turkic, bool romansh, uint8_t **bin_out)
{
    *bin_out = nullptr;
    int32_t n = 0;
    const UChar *rules = ucol_getRules(base, &n);
    if (n < 0 || (n > 0 && !rules)) return nullptr;
    static const char16_t ignored[] = u"&[last tertiary ignorable]=\\-=\\'=\uFF0D=\uFF07=\u07F4=\u07F5";
    std::u16string r;
    size_t rcap = 0;
    if (!tt::checked_add((size_t)n, (size_t)512u, &rcap) || !tt::try_str_reserve(r, rcap)) return nullptr;
    if (n > 0) r.assign((const char16_t *)rules, (size_t)n);
    bool expand_ae = r.find(u'\u00E6') == std::u16string::npos && r.find(u'\u00C6') == std::u16string::npos;
    if (r.find(u"[reorder") == std::u16string::npos)
        r.insert(0, u"[reorder space punct symbol currency digit Latn Grek Copt Cyrl Kana Hebr]");
    auto put = [&](const char16_t *at, const char16_t *chars) {
        r += at;
        for (; *chars; chars++) { const char16_t w[] = { u'<', u'\\', *chars, u'<', u'<', u'<', (char16_t)(*chars + 0xFEE0) }; r.append(w, 7); }
    };
    put(u"&[before 1]\\ ", u"'-");
    put(u"&\\ ", u"!\"#$%&()*,./:;?@[\\]^_`{|}~");
    r += u"&ss=\u00DF&\u05D5\u05D5=\u05F0";
    if (expand_ae) r += u"&AE=\u00C6&ae=\u00E6";
    if (word) r += ignored;
    /* Win11 keeps Turkish Ö/Ü tailoring without NORM_LINGUISTIC_CASING, but orders Latin i/I normally before ı << İ. */
    if (non_ling_turkic) r += u"&i<<<I<<\u0131<<\u0130";
    /* Win11 Romansh (rm-CH) sorts È/è after F. */
    if (romansh) r += u"&F<\u00E8<<<\u00C8";
    if (r.size() > (size_t)INT32_MAX) return nullptr;
    /* Compiling the rules takes 50 million instructions: ICU's compiled form is kept for the next process. The rules themselves
     * and the ICU that compiled them are the file's name (the two architectures may have different ones); a damaged file is
     * none (tt_cache_read). */
    struct { UVersionInfo icu, uca; } v;
    u_getVersion(v.icu); ucol_getUCAVersion(base, v.uca);
    const uint32_t version = tt_crc32(&v, sizeof v);
    char name[40]; snprintf(name, sizeof name, "sort-%08x-%016llx", version, (unsigned long long)tt_fnv1a_64(r.data(), r.size() * sizeof r[0]));
    UErrorCode e = U_ZERO_ERROR;
    std::vector<uint8_t> file;
    if (tt_cache_read(name, version, file)) {
        static UCollator *const root = [] { UErrorCode re = U_ZERO_ERROR; return ucol_open("", &re); }();
        const size_t size = file.size() - sizeof(tt_cache_head);
        if (uint8_t *bin = root ? (uint8_t *)malloc(size) : nullptr) {   /* the collator goes on reading it: never freed, as the collator */
            memcpy(bin, file.data() + sizeof(tt_cache_head), size);
            UCollator *c = ucol_openBinary(bin, (int32_t)size, root, &e);
            if (U_SUCCESS(e)) { *bin_out = bin; return c; }
            free(bin);
            e = U_ZERO_ERROR;
        }
    }
    UParseError pe;
    UCollator *c = ucol_openRules(U((const WCHAR *)r.c_str()), (int32_t)r.size(), UCOL_DEFAULT, UCOL_DEFAULT, &pe, &e);
    if (U_FAILURE(e)) return nullptr;
    const int32_t size = ucol_cloneBinary(c, nullptr, 0, &e);
    if (size > 0) {
        std::string bin;
        if (tt::try_str_reset_resize(bin, (size_t)size)) {
            e = U_ZERO_ERROR;
            if (ucol_cloneBinary(c, (uint8_t *)bin.data(), size, &e) == size && U_SUCCESS(e)) tt_cache_write(name, version, bin);
        }
    }
    return c;
}
inline bool is_french(const tt_nls_locale *l)
{
    return l->name[0] == 'f' && l->name[1] == 'r' && (!l->name[2] || l->name[2] == '-');
}
inline bool is_romansh(const tt_nls_locale *l)
{
    return l->name[0] == 'r' && l->name[1] == 'm' && (!l->name[2] || l->name[2] == '-');
}
UCollator *collator(const tt_nls_locale *Lc, DWORD flags, bool *native_ws)
{
    tt_nls_locale *L = const_cast<tt_nls_locale *>(Lc);
    DWORD key = coll_key(flags);
    int n = L->ncoll.load(std::memory_order_acquire);
    for (int i = 0; i < n; i++) if ((L->coll[i].key & ~NATIVE_WS) == key) { *native_ws = (L->coll[i].key & NATIVE_WS) != 0; return L->coll[i].c; }
    UErrorCode e = U_ZERO_ERROR;
    /* Turkic dotted/dotless-I collation applies on Windows only with NORM_LINGUISTIC_CASING, while Ö/Ü stay tailored. */
    bool non_ling_turkic = turkic(L) && !(key & 32);
    const char *icu_id = L->invariant ? "" : L->icu;
    UCollator *c = ucol_open(icu_id, &e);
    if (U_FAILURE(e)) return nullptr;
    bool nws = false;
    uint8_t *bin_owned = nullptr;
    if (UCollator *w = windows_collator(c, key & 16, non_ling_turkic, is_romansh(L), &bin_owned)) {
        ucol_close(c); c = w; nws = (key & 16) != 0;
    }
    e = U_ZERO_ERROR;
    ucol_setAttribute(c, UCOL_NORMALIZATION_MODE, UCOL_ON, &e);
    if (is_french(L)) ucol_setAttribute(c, UCOL_FRENCH_COLLATION, UCOL_ON, &e);
    UColAttributeValue strength = (key & 2) ? UCOL_PRIMARY : (key & 1) ? UCOL_SECONDARY : UCOL_TERTIARY;
    ucol_setAttribute(c, UCOL_STRENGTH, strength, &e);
    if ((key & 3) == 2) ucol_setAttribute(c, UCOL_CASE_LEVEL, UCOL_ON, &e);
    if (key & 4) { ucol_setAttribute(c, UCOL_ALTERNATE_HANDLING, UCOL_SHIFTED, &e); ucol_setMaxVariable(c, UCOL_REORDER_CODE_CURRENCY, &e); }
    if (key & 8) ucol_setAttribute(c, UCOL_NUMERIC_COLLATION, UCOL_ON, &e);
    UCollator *pub = nullptr;
    {
        tt::ScopedLock l(coll_lock);
        n = L->ncoll.load(std::memory_order_relaxed);
        for (int i = 0; i < n; i++) {
            if ((L->coll[i].key & ~NATIVE_WS) == key) {
                *native_ws = (L->coll[i].key & NATIVE_WS) != 0;
                pub = L->coll[i].c;
                break;
            }
        }
        if (!pub) {
            if (n < (int)(sizeof L->coll / sizeof L->coll[0])) {
                L->coll[n].key = key | (nws ? NATIVE_WS : 0);
                L->coll[n].c = c;
                L->ncoll.store(n + 1, std::memory_order_release);
            }
            *native_ws = nws;
            return c;
        }
    }
    ucol_close(c);
    free(bin_owned);
    return pub;
}

/* Fold half-width katakana/Hangul and full-width katakana -> canonical form so Windows' kana/width tie-breakers
 * (katakana < hiragana, half-width < full-width) win over ICU's reversed tertiary weights. */
inline WCHAR fold_hw_hangul(WCHAR c)
{
    if (c == 0xFFA0) return 0x3164;
    if (c >= 0xFFA1 && c <= 0xFFBE) return (WCHAR)(c - 0xFFA1 + 0x3131);
    if (c >= 0xFFC2 && c <= 0xFFC7) return (WCHAR)(c - 0xFFC2 + 0x314F);
    if (c >= 0xFFCA && c <= 0xFFCF) return (WCHAR)(c - 0xFFCA + 0x3155);
    if (c >= 0xFFD2 && c <= 0xFFD7) return (WCHAR)(c - 0xFFD2 + 0x315B);
    if (c >= 0xFFDA && c <= 0xFFDC) return (WCHAR)(c - 0xFFDA + 0x3161);
    return c;
}
inline WCHAR fold_hw_kana(WCHAR c)
{
    if (c < 0xFF66 || c > 0xFF9D) return c;
    static const WCHAR hwk[56] = {
        0x30F2, 0x30A1, 0x30A3, 0x30A5, 0x30A7, 0x30A9, 0x30E3, 0x30E5,
        0x30E7, 0x30C3, 0x30FC, 0x30A2, 0x30A4, 0x30A6, 0x30A8, 0x30AA,
        0x30AB, 0x30AD, 0x30AF, 0x30B1, 0x30B3, 0x30B5, 0x30B7, 0x30B9,
        0x30BB, 0x30BD, 0x30BF, 0x30C1, 0x30C4, 0x30C6, 0x30C8, 0x30CA,
        0x30CB, 0x30CC, 0x30CD, 0x30CE, 0x30CF, 0x30D2, 0x30D5, 0x30D8,
        0x30DB, 0x30DE, 0x30DF, 0x30E0, 0x30E1, 0x30E2, 0x30E4, 0x30E6,
        0x30E8, 0x30E9, 0x30EA, 0x30EB, 0x30EC, 0x30ED, 0x30EF, 0x30F3
    };
    return hwk[c - 0xFF66];
}
inline bool is_unsortable(WCHAR c)
{
    return c == 0xFFFD || (c >= 0x80 && u_charType(c) == U_UNASSIGNED);
}
inline WCHAR fold_small_kana(WCHAR c)
{
    if (c >= 0x31F0 && c <= 0x31FF) {
        static const WCHAR ext[16] = {
            0x30AF, 0x30B7, 0x30B9, 0x30C8, 0x30CC, 0x30CF, 0x30D2, 0x30D5,
            0x30D8, 0x30DB, 0x30E0, 0x30E9, 0x30EA, 0x30EB, 0x30EC, 0x30ED
        };
        return ext[c - 0x31F0];
    }
    switch (c) {
    case 0x30A1: case 0x30A3: case 0x30A5: case 0x30A7: case 0x30A9:
    case 0x30C3: case 0x30E3: case 0x30E5: case 0x30E7: case 0x30EE:
        return (WCHAR)(c + 1);
    case 0x30F5: return 0x30AB;
    case 0x30F6: return 0x30B1;
    default: return c;
    }
}
inline WCHAR fold_hw_forms(WCHAR c)
{
    if (c < 0xFFE8 || c > 0xFFEE) return c;
    static const WCHAR hwf[7] = { 0x2502, 0x2190, 0x2191, 0x2192, 0x2193, 0x25A0, 0x25CB };
    return hwf[c - 0xFFE8];
}
inline bool is_fullwidth_form_base(WCHAR c)
{
    return c == 0x2502 || (c >= 0x2190 && c <= 0x2193) || c == 0x25A0 || c == 0x25CB;
}
inline bool is_kana_or_hw_cjk(WCHAR c)
{
    return (c >= 0x3041 && c <= 0x3096) || (c >= 0x31F0 && c <= 0x31FF) ||
           fold_small_kana(c) != c ||
           (c >= 0xFF66 && c <= 0xFF9D) || (c >= 0xFFA0 && c <= 0xFFDC) ||
           (c >= 0xFFE8 && c <= 0xFFEE);
}
/* NORM_IGNOREWIDTH / NORM_IGNOREKANATYPE folding where ICU's strength keeps them apart */
bool needs_fold(DWORD flags) { return (flags & (NORM_IGNOREWIDTH | NORM_IGNOREKANATYPE)) && !(coll_key(flags) & 3); }
WCHAR fold_char(DWORD flags, WCHAR c)
{
    if (flags & NORM_IGNOREWIDTH) {
        if (c >= 0xFF01 && c <= 0xFF5E) c = (WCHAR)(c - 0xFEE0);
        else if (c == 0x3000) c = ' ';
        else if (c >= 0xFFE0 && c <= 0xFFE6) {
            static const WCHAR ffe[7] = { 0x00A2, 0x00A3, 0x00AC, 0x00AF, 0x00A6, 0x00A5, 0x20A9 };
            c = ffe[c - 0xFFE0];
        } else {
            c = fold_hw_kana(c);
            c = fold_hw_hangul(c);
            c = fold_hw_forms(c);
        }
    } else {
        c = fold_hw_kana(c);
        c = fold_hw_hangul(c);
        c = fold_hw_forms(c);
    }
    /* Map hiragana -> katakana and small kana -> full kana so Win11 extra weights (small < kana < width) apply after case. */
    if (c >= 0x3041 && c <= 0x3096) c = (WCHAR)(c + 0x60);
    c = fold_small_kana(c);
    return c;
}

/* the weights ICU does not give: all bytes non-zero so keys stay strcmp-safe */
struct specials {
    BYTE b[96]; int n = 0; std::vector<BYTE> heap; bool big = false;
    const BYTE *data() const { return big ? heap.data() : b; }
    void add(BYTE x) {
        if (!big && n < (int)sizeof b) { b[n++] = x; return; }
        if (!big) { heap.assign(b, b + n); big = true; }
        heap.push_back(x); n++;
    }
    /* a character of the word sort: its position in the kept text and which one it is */
    void add_char(int pos, WCHAR c, bool ign_w) {
        add((BYTE)(pos / 255 % 255 + 1)); add((BYTE)(pos % 255 + 1));
        BYTE k = (c == 0x07F4) ? 6 : (c == 0x07F5) ? 7
               : (c == '-' || c == 0xFF0D) ? (c == 0xFF0D && !ign_w ? 5 : 4)
                                           : (c == 0xFF07 && !ign_w ? 3 : 2);
        add(k);
    }
    /* control char tie-breaker (C0/C1 ignored by ICU primary/secondary/tertiary): ordered by codepoint before ' and - */
    void add_ctrl(int pos, WCHAR c) { add((BYTE)(pos / 255 % 255 + 1)); add((BYTE)(pos % 255 + 1)); add(1); add((BYTE)((c >> 4) + 1)); add((BYTE)((c & 0xF) + 1)); }
    /* a kept character's extra weight (2: the usual one, left out at the end) */
    void add_width(int pos, BYTE w) { if (w == 2) return; while (n < pos) add(2); add(w); }
    int cmp(const specials &o) const { int m = std::min(n, o.n), d = memcmp(data(), o.data(), (size_t)m); return d ? d : n - o.n; }
};
/* Kana small (small < full, priority over kana type & width), kana type (katakana < hiragana), and width (half < full). */
BYTE small_of(DWORD flags, WCHAR c)
{
    if (flags & NORM_IGNORENONSPACE) return 2;
    WCHAR k = fold_hw_kana(c);
    if (k >= 0x3041 && k <= 0x3096) k = (WCHAR)(k + 0x60);
    if (fold_small_kana(k) != k) return 2;
    return (k >= 0x30A1 && k <= 0x30F6) ? 3 : 2;
}
BYTE kana_of(DWORD flags, WCHAR c)
{
    if (flags & NORM_IGNOREKANATYPE) return 2;
    return (c >= 0x3041 && c <= 0x3096) ? 3 : 2;
}
BYTE width_of(DWORD flags, WCHAR c)
{
    if (flags & NORM_IGNOREWIDTH) return 2;
    if (is_fullwidth_form_base(c)) return 3;
    if (c < 0x3000) return 2;
    bool wide = (c <= 0x3002) || c == 0x300C || c == 0x300D || (c >= 0x3041 && c <= 0x3096) ||
                (c >= 0x30A1 && c <= 0x30FC) || (c >= 0x3131 && c <= 0x3164) ||
                (c >= 0x31F0 && c <= 0x31FF) ||
                (c >= 0xFF01 && c <= 0xFF5E) || (c >= 0xFFE0 && c <= 0xFFE6);
    return wide ? 3 : 2;
}
/* NORM_IGNOREWIDTH: a Latin ligature is its letters (Win11 26100: U+FB01 == "fi"); nullptr for any other character */
const char16_t *width_ligature(DWORD flags, WCHAR c)
{
    static const char16_t lig[7][4] = { u"ff", u"fi", u"fl", u"ffi", u"ffl", u"\u017Ft", u"st" };
    return (flags & NORM_IGNOREWIDTH) && c >= 0xFB00 && c <= 0xFB06 ? lig[c - 0xFB00] : nullptr;
}
/* sm: small < full kana; kana: katakana < hiragana; width: half-width < full-width; sp: word-sort & ctrl specials */
void collect_specials(DWORD flags, const WCHAR *s, int n, specials &sm, specials &kana, specials &width, specials &sp)
{
    bool word = word_sort(flags), ign_sym = (flags & NORM_IGNORESYMBOLS) != 0, fold = needs_fold(flags);
    bool want_sm = !(flags & NORM_IGNORENONSPACE);
    bool want_kana = !(flags & NORM_IGNOREKANATYPE), want_width = !(flags & NORM_IGNOREWIDTH);
    int kept = 0;
    for (int i = 0; n < 0 ? s[i] != 0 : i < n; i++) {
        WCHAR orig = s[i];
        if (is_unsortable(orig)) continue;
        WCHAR c = fold ? fold_char(flags, orig) : orig;
        if (word && is_special(c)) { sp.add_char(kept, c, (flags & NORM_IGNOREWIDTH) != 0); continue; }
        if (is_ctrl_tie(orig)) { if (!ign_sym) sp.add_ctrl(kept, orig); continue; }
        if (want_sm) sm.add_width(kept, small_of(flags, orig));
        if (want_kana) kana.add_width(kept, kana_of(flags, orig));
        if (want_width) width.add_width(kept, width_of(flags, orig));
        const char16_t *lig = fold ? width_ligature(flags, orig) : nullptr;
        kept += lig ? (lig[2] ? 3 : 2) : 1;   /* positions in the folded text prepare() hands the collator */
    }
}
/* nothing for collect_specials in it, as in nearly every string */
bool plain(const WCHAR *s, int n)
{
    for (int i = 0; n < 0 ? s[i] != 0 : i < n; i++) if (s[i] >= 0x3000 || is_special(s[i]) || is_ctrl_tie(s[i]) || is_unsortable(s[i]) || is_fullwidth_form_base(s[i])) return false;
    return true;
}
/* the string the collator sees when it cannot take the original: folded, word-sort characters removed */
struct prepared {
    const WCHAR *s; int n;
    WCHAR sbuf[256]; std::vector<WCHAR> heap;
};
bool prepare(DWORD flags, bool native_ws, const WCHAR *s, int n, prepared &p)
{
    bool fold = needs_fold(flags), strip = word_sort(flags) && !native_ws, any = fold;
    if (!any) {
        for (int i = 0; n < 0 ? s[i] != 0 : i < n; i++) {
            if ((strip && is_special(s[i])) || is_kana_or_hw_cjk(s[i]) || is_unsortable(s[i])) { any = true; break; }
        }
    }
    if (!any) { p.s = s; p.n = n; return true; }
    if (n < 0) n = (int)tt_wcslen(s);
    size_t cap = 0;
    const size_t mult = (fold && (flags & NORM_IGNOREWIDTH)) ? 3u : 1u;
    if (!tt::checked_mul((size_t)n, mult, &cap)) return false;
    WCHAR *out = p.sbuf;
    if (cap > 256) {
        if (!tt::try_vec_grow(p.heap, cap)) return false;
        p.heap.resize(cap);
        out = p.heap.data();
    }
    int o = 0;
    for (int i = 0; i < n; i++) {
        WCHAR orig = s[i];
        if (is_unsortable(orig)) continue;
        WCHAR c = fold_char(fold ? flags : 0, orig);
        if (strip && is_special(c)) continue;
        if (fold) {
            if (const char16_t *lig = width_ligature(flags, orig)) {
                for (; *lig; lig++) out[o++] = (WCHAR)*lig;
                continue;
            }
        }
        out[o++] = c;
    }
    p.s = out; p.n = o;
    return true;
}
/* Page-aware readable prefix probe for UTF-16 strings.
 * Returns readable WCHAR count (>= 0), or -1 if s is NULL or unreadable before first char (or before NUL when len < 0).
 * Sets *truncated = true when len > 0 and an unreadable guard page is hit after k > 0 readable WCHARs (e.g. CompareStringW page-edge tests). */
int nls_probe_w(const WCHAR *s, int len, bool *truncated)
{
    if (truncated) *truncated = false;
    if (!s) return -1;
    if (len == 0) return 0;
    uintptr_t base = (uintptr_t)s;
    if (len > 0) {
        int n = 0;
        while (n < len) {
            size_t off = (size_t)n * sizeof(WCHAR);
            if (off > UINTPTR_MAX - base || base + off > UINTPTR_MAX - (sizeof(WCHAR) - 1)) {
                if (n == 0) return -1;
                if (truncated) *truncated = true;
                return n;
            }
            uintptr_t cur = base + off;
            WCHAR c = 0;
            if (!tt_peek_u16((const void *)cur, &c)) {
                if (n == 0) return -1;
                if (truncated) *truncated = true;
                return n;
            }
            size_t room = (4096u - (cur & 4095u)) / sizeof(WCHAR);
            size_t left = (size_t)(len - n);
            if (room == 0) { n++; continue; }
            if (room > left) room = left;
            n += (int)room;
        }
        return n;
    }
    int n = 0;
    while (n < 0x3fffffff) {
        size_t off = (size_t)n * sizeof(WCHAR);
        if (off > UINTPTR_MAX - base || base + off > UINTPTR_MAX - (sizeof(WCHAR) - 1)) return -1;
        uintptr_t cur = base + off;
        WCHAR c = 0;
        if (!tt_peek_u16((const void *)cur, &c)) return -1;
        if (!c) return n;
        size_t room = (4096u - (cur & 4095u)) / sizeof(WCHAR);
        if (room == 0) { n++; continue; }
        const WCHAR *p = (const WCHAR *)cur;
        size_t i = 0;
        while (i < room && p[i]) i++;
        n += (int)i;
        if (i < room) return n;
    }
    return n;
}
int nls_probe_a(const char *s, int len)
{
    if (!s) return -1;
    if (len == 0) return 0;
    uintptr_t base = (uintptr_t)s;
    if (len > 0) {
        int n = 0;
        while (n < len) {
            size_t off = (size_t)n;
            if (off > UINTPTR_MAX - base) return -1;
            uintptr_t cur = base + off;
            uint8_t c = 0;
            if (!tt_peek_u8((const void *)cur, &c)) return -1;
            size_t room = 4096u - (cur & 4095u);
            size_t left = (size_t)(len - n);
            if (room > left) room = left;
            n += (int)room;
        }
        return n;
    }
    int n = 0;
    while (n < 0x3fffffff) {
        size_t off = (size_t)n;
        if (off > UINTPTR_MAX - base) return -1;
        uintptr_t cur = base + off;
        uint8_t c = 0;
        if (!tt_peek_u8((const void *)cur, &c)) return -1;
        if (!c) return n;
        size_t room = 4096u - (cur & 4095u);
        size_t k = strnlen((const char *)cur, room);
        n += (int)k;
        if (k < room) return n;
    }
    return n;
}
int validate_compare(DWORD flags)
{
    if (flags & ~COMPARE_FLAGS) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
    return 1;
}
/* Windows collation primary weights for ASCII matching windows_collator (0 = control/ignorable,
 * 1..5 = \t..\r, 6 = ', 7 = -, 8 = space, 9..34 = punct, 35..38 = +<=>, 39..48 = 0..9, 49..74 = a..z/A..Z). */
static const uint8_t win_ascii_weight[128] = {
     0,  0,  0,  0,  0,  0,  0,  0,  0,  1,  2,  3,  4,  5,  0,  0,
     0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
     8,  9, 10, 11, 12, 13, 14,  6, 15, 16, 17, 35, 18,  7, 19, 20,
    39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 21, 22, 36, 37, 38, 23,
    24, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
    64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 25, 26, 27, 28, 29,
    30, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
    64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 31, 32, 33, 34,  0,
};
static inline __attribute__((always_inline)) bool nls_is_ascii_alnum(uint32_t c)
{
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}
static inline __attribute__((always_inline)) bool nls_ascii_weight_ok(uint8_t w, bool word, bool ign_sym)
{
    if (!w) return false;
    if (ign_sym) return w >= 39u;
    if (word && (w == 6u || w == 7u)) return false;
    return true;
}
static inline __attribute__((always_inline)) bool nls_peek_w_page(const WCHAR *s, int idx, uintptr_t &page, WCHAR &out)
{
    uintptr_t addr = (uintptr_t)(s + idx);
    if (__builtin_expect(addr < (uintptr_t)s || addr > UINTPTR_MAX - 1u, 0)) return false;
    if ((addr >> 12) != page || ((addr + 1u) >> 12) != page) {
        if (__builtin_expect(!tt_peek_u16((const void *)addr, &out), 0)) return false;
        page = (addr + 1u) >> 12;
    } else {
        out = s[idx];
    }
    return true;
}
static inline __attribute__((always_inline)) bool nls_peek_a_page(const char *s, int idx, uintptr_t &page, uint8_t &out)
{
    uintptr_t addr = (uintptr_t)(s + idx);
    if (__builtin_expect(addr < (uintptr_t)s, 0)) return false;
    if ((addr >> 12) != page) {
        if (__builtin_expect(!tt_peek_u8((const void *)addr, &out), 0)) return false;
        page = addr >> 12;
    } else {
        out = (uint8_t)s[idx];
    }
    return true;
}
/* Zero-spill page-safe UTF-16 compare fast path: returns 1/2/3 on hit, 0 to fall back to ICU/slow path. */
static inline __attribute__((always_inline)) int nls_compare_w_fast(const tt_nls_locale *l, DWORD flags, const WCHAR *a, int la, const WCHAR *b, int lb)
{
    if (__builtin_expect((flags & ~COMPARE_FLAGS) != 0, 0)) return 0;
    if (la == 0 && lb == 0) return 2;
    if (la < -1) la = -1;
    if (lb < -1) lb = -1;
    bool std_ord = l->ascii_std_order && !((flags & NORM_LINGUISTIC_CASING) && turkic(l));
    bool digits_num = (flags & SORT_DIGITSASNUMBERS) != 0;
    bool ign_sym = (flags & NORM_IGNORESYMBOLS) != 0;
    bool word = !(flags & (SORT_STRINGSORT | NORM_IGNORESYMBOLS));
    bool nocase = (flags & (NORM_IGNORECASE | LINGUISTIC_IGNORECASE)) != 0;
    uintptr_t pa = ~(uintptr_t)0, pb = ~(uintptr_t)0;
    int ia = 0, ib = 0, prim_diff = 0, len_diff = 0, case_diff = 0, num_len_diff = 0;
    bool all_eq = true, all_fast = std_ord;
    for (;;) {
        bool ha = (la < 0) ? true : (ia < la);
        bool hb = (lb < 0) ? true : (ib < lb);
        WCHAR ca = 0, cb = 0;
        if (ha) {
            if (__builtin_expect(!nls_peek_w_page(a, ia, pa, ca), 0)) return 0;
            if (la < 0 && ca == 0) ha = false;
        }
        if (hb) {
            if (__builtin_expect(!nls_peek_w_page(b, ib, pb, cb), 0)) return 0;
            if (lb < 0 && cb == 0) hb = false;
        }
        if (!ha && !hb) break;
        if (ha != hb) {
            all_eq = false;
            if (!all_fast) return 0;
            WCHAR c = ha ? ca : cb;
            if (c >= 0x80u || !nls_ascii_weight_ok(win_ascii_weight[c], word, ign_sym)) return 0;
            if (!len_diff) len_diff = ha ? 1 : -1;
            if (ha) ia++; else ib++;
            continue;
        }
        if (ca != cb) all_eq = false;
        if (all_fast) {
            if (ca >= 0x80u || cb >= 0x80u) {
                all_fast = false;
                if (!all_eq) return 0;
            } else {
                uint8_t wa = win_ascii_weight[ca], wb = win_ascii_weight[cb];
                if (!nls_ascii_weight_ok(wa, word, ign_sym) || !nls_ascii_weight_ok(wb, word, ign_sym)) {
                    all_fast = false;
                    if (!all_eq) return 0;
                } else if (digits_num && !prim_diff && ca >= '0' && ca <= '9' && cb >= '0' && cb <= '9') {
                    /* Inline SORT_DIGITSASNUMBERS comparison of two ASCII digit runs (arbitrary length, zero overflow). */
                    int sa = ia, sb = ib;
                    int ea = ia + 1, eb = ib + 1;
                    while (la < 0 || ea < la) {
                        WCHAR d = 0;
                        if (__builtin_expect(!nls_peek_w_page(a, ea, pa, d), 0)) return 0;
                        if (d < '0' || d > '9') break;
                        ea++;
                    }
                    while (lb < 0 || eb < lb) {
                        WCHAR d = 0;
                        if (__builtin_expect(!nls_peek_w_page(b, eb, pb, d), 0)) return 0;
                        if (d < '0' || d > '9') break;
                        eb++;
                    }
                    int za = sa, zb = sb;
                    while (za < ea && a[za] == '0') za++;
                    while (zb < eb && b[zb] == '0') zb++;
                    int na = ea - za, nb = eb - zb;
                    if (na != nb) {
                        all_eq = false;
                        prim_diff = (na < nb) ? -1 : 1;
                    } else {
                        for (int k = 0; k < na; k++) {
                            if (a[za + k] != b[zb + k]) {
                                all_eq = false;
                                prim_diff = (a[za + k] < b[zb + k]) ? -1 : 1;
                                break;
                            }
                        }
                        if (!prim_diff && (ea - sa) != (eb - sb)) {
                            all_eq = false;
                            if (!num_len_diff) num_len_diff = ((ea - sa) > (eb - sb)) ? -1 : 1;
                        }
                    }
                    ia = ea;
                    ib = eb;
                    continue;
                } else {
                    if (!prim_diff && wa != wb) prim_diff = (wa < wb) ? -1 : 1;
                    if (!case_diff && ca != cb) case_diff = (ca > cb) ? -1 : 1;
                }
            }
        } else if (!all_eq) {
            return 0;
        }
        ia++; ib++;
    }
    if (all_eq) return 2;
    if (!all_fast) return 0;
    if (prim_diff) return prim_diff < 0 ? 1 : 3;
    if (len_diff) return len_diff < 0 ? 1 : 3;
    if (!nocase && case_diff) return case_diff < 0 ? 1 : 3;
    if (num_len_diff) return num_len_diff < 0 ? 1 : 3;
    return 2;
}
} // namespace

int tt_nls_compare(const tt_nls_locale *l, DWORD flags, const WCHAR *a, int la, const WCHAR *b, int lb)
{
    if (!validate_compare(flags)) return 0;
    if (!l || !a || !b) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (int fast = nls_compare_w_fast(l, flags, a, la, b, lb)) return fast;
    if (la < -1) la = -1;
    if (lb < -1) lb = -1;
    bool ta = false, tb = false;
    int ra = nls_probe_w(a, la, &ta);
    int rb = nls_probe_w(b, lb, &tb);
    if (ra < 0 || rb < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (ta || tb) {
        int m = ra < rb ? ra : rb;
        if (m > 0) {
            bool native;
            UCollator *c = collator(l, flags, &native);
            if (!c) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
            UCollationResult r;
            if (native && !needs_fold(flags) && plain(a, m) && plain(b, m)) r = ucol_strcoll(c, U(a), m, U(b), m);
            else {
                prepared pa, pb;
                if (!prepare(flags, native, a, m, pa) || !prepare(flags, native, b, m, pb)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return 0;
                }
                r = ucol_strcoll(c, U(pa.s), pa.n, U(pb.s), pb.n);
            }
            if (r != UCOL_EQUAL) return r == UCOL_LESS ? 1 : 3;
        }
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    la = ra;
    lb = rb;
    static const WCHAR empty_w = 0;
    if (!la) a = &empty_w;
    if (!lb) b = &empty_w;
    if (la == lb) {
        if (la == 0 || a == b) return 2;
        if (!memcmp(a, b, (size_t)la * sizeof(WCHAR))) return 2;
    }
    bool native;
    UCollator *c = collator(l, flags, &native);
    if (!c) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    bool both_plain = plain(a, la) && plain(b, lb);
    UCollationResult r;
    if (native && !needs_fold(flags) && both_plain) r = ucol_strcoll(c, U(a), la, U(b), lb);
    else {
        prepared pa, pb;
        if (!prepare(flags, native, a, la, pa) || !prepare(flags, native, b, lb, pb)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        r = ucol_strcoll(c, U(pa.s), pa.n, U(pb.s), pb.n);
    }
    if (r == UCOL_EQUAL && (flags & SORT_DIGITSASNUMBERS)) {
        auto is_d = [](WCHAR ch) { return (ch >= '0' && ch <= '9') || (ch >= 0x80 && u_isdigit(ch)); };
        int i = 0, j = 0;
        while (i < la && j < lb) {
            while (i < la && !is_d(a[i])) i++;
            while (j < lb && !is_d(b[j])) j++;
            if (i >= la || j >= lb) break;
            int ia = i, jb = j;
            while (i < la && is_d(a[i])) i++;
            while (j < lb && is_d(b[j])) j++;
            if (i - ia != j - jb) { r = (i - ia) > (j - jb) ? UCOL_LESS : UCOL_GREATER; break; }
        }
    }
    if (r == UCOL_EQUAL && !both_plain) {
        specials sma, smb, ka, kb, wa, wb, sa, sb;
        collect_specials(flags, a, la, sma, ka, wa, sa);
        collect_specials(flags, b, lb, smb, kb, wb, sb);
        int d = sma.cmp(smb);
        if (!d) d = ka.cmp(kb);
        if (!d) d = wa.cmp(wb);
        if (!d) d = sa.cmp(sb);
        r = d < 0 ? UCOL_LESS : d > 0 ? UCOL_GREATER : UCOL_EQUAL;
    }
    return r == UCOL_LESS ? 1 : r == UCOL_GREATER ? 3 : 2;
}

int tt_nls_sortkey(const tt_nls_locale *l, DWORD flags, const WCHAR *s, int len, BYTE *out, int outlen)
{
    if (!validate_compare(flags)) return 0;
    if (!s || outlen < 0 || (outlen && !out)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    bool ts = false;
    int rs = nls_probe_w(s, len < 0 ? -1 : len, &ts);
    if (rs < 0 || ts) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    len = rs;
    /* Win11 omits default lowercase case weights so LCMAP_SORTKEY|NORM_IGNORECASE on uppercase
     * equals LCMAP_SORTKEY on lowercase. Lowercase into the tertiary collator when ignoring case only. */
    WCHAR lc_stack[256];
    std::vector<WCHAR> lc_buf;
    DWORD eff_flags = flags;
    if ((flags & (NORM_IGNORECASE | LINGUISTIC_IGNORECASE)) && !(flags & (NORM_IGNORENONSPACE | LINGUISTIC_IGNOREDIACRITIC))) {
        WCHAR *dst = lc_stack;
        if (len > 256) {
            if (!tt::try_vec_grow(lc_buf, (size_t)len)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
            lc_buf.resize((size_t)len);
            dst = lc_buf.data();
        }
        const bool tr = l && turkic(l) && (flags & NORM_LINGUISTIC_CASING);
        int o = 0;
        for (int i = 0; i < len; ) {
            WCHAR c0 = s[i];
            if (__builtin_expect(c0 < 0x80u, 1)) {
                if (c0 >= 'A' && c0 <= 'Z') dst[o++] = (tr && c0 == 'I') ? 0x131 : (WCHAR)(c0 + 32);
                else dst[o++] = c0;
                i++;
                continue;
            }
            if (!U16_IS_SURROGATE(c0)) {
                if (tr && c0 == 0x130) { dst[o++] = 'i'; i++; continue; }
                WCHAR lo = tt_downcase16_hot(c0);
                if (lo != c0) { dst[o++] = lo; i++; continue; }
                UChar32 ul = u_tolower((UChar32)c0);
                if (ul != (UChar32)c0 && (u_toupper(ul) == (UChar32)c0 || u_totitle(ul) == (UChar32)c0) && ul <= 0xFFFF)
                    dst[o++] = (WCHAR)ul;
                else
                    dst[o++] = c0;
                i++;
                continue;
            }
            UChar32 cp;
            U16_NEXT(s, i, len, cp);
            UChar32 lo = u_tolower(cp);
            if (lo != cp && (u_toupper(lo) == cp || u_totitle(lo) == cp)) cp = lo;
            if (cp <= 0xFFFF) {
                dst[o++] = (WCHAR)cp;
            } else {
                UChar pair[2]; int32_t pn = 0; UBool err = false;
                U16_APPEND(pair, pn, 2, cp, err);
                if (!err) for (int32_t j = 0; j < pn && o < len; j++) dst[o++] = (WCHAR)pair[j];
            }
        }
        s = dst;
        len = o;
        eff_flags &= ~(NORM_IGNORECASE | LINGUISTIC_IGNORECASE);
    }
    bool native;
    UCollator *c = collator(l, eff_flags, &native);
    if (!c) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    prepared p;
    if (!prepare(eff_flags, native, s, len, p)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    specials sm, ka, w, sp;
    if (!plain(s, len)) collect_specials(eff_flags, s, len, sm, ka, w, sp);
    uint8_t kbuf[512];
    int32_t kn = ucol_getSortKey(c, U(p.s), p.n, kbuf, sizeof kbuf);
    if (kn <= 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    std::unique_ptr<uint8_t[]> big;
    const uint8_t *k = kbuf;
    if (kn > (int32_t)sizeof kbuf) {
        big.reset(new (std::nothrow) uint8_t[(size_t)kn]);
        if (!big) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        ucol_getSortKey(c, U(p.s), p.n, big.get(), kn);
        k = big.get();
    }
    /* ICU's key, then 1+small, 1+kana, 1+widths, 1+word-sort specials (emit earlier 1s so later tiers never shift levels). */
    bool has_w = w.n || sp.n;
    bool has_k = ka.n || has_w;
    bool has_sm = sm.n || has_k;
    int need = kn;
    auto add_need = [&](int delta) -> bool { return tt::checked_add(need, delta, &need); };
    if ((has_sm && (!add_need(1) || !add_need(sm.n))) ||
        (has_k  && (!add_need(1) || !add_need(ka.n))) ||
        (has_w  && (!add_need(1) || !add_need(w.n)))  ||
        (sp.n   && (!add_need(1) || !add_need(sp.n)))) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    if (!outlen) return need;
    if (outlen < need) {
        /* Win11 fills the short buffer with the prefix of the sort key capped by a 0x01 sentinel. */
        std::unique_ptr<BYTE[]> full(new (std::nothrow) BYTE[(size_t)need]);
        if (!full) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        memcpy(full.get(), k, (size_t)kn);
        BYTE *fo = full.get() + kn - 1;
        if (has_sm) { *fo++ = 1; if (sm.n) { memcpy(fo, sm.data(), (size_t)sm.n); fo += sm.n; } }
        if (has_k) { *fo++ = 1; if (ka.n) { memcpy(fo, ka.data(), (size_t)ka.n); fo += ka.n; } }
        if (has_w) { *fo++ = 1; if (w.n) { memcpy(fo, w.data(), (size_t)w.n); fo += w.n; } }
        if (sp.n) { *fo++ = 1; memcpy(fo, sp.data(), (size_t)sp.n); fo += sp.n; }
        *fo = 0;
        if (outlen > 1) memcpy(out, full.get(), (size_t)(outlen - 1));
        out[outlen - 1] = 0x01;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    memcpy(out, k, (size_t)kn);
    BYTE *o = out + kn - 1;
    if (has_sm) { *o++ = 1; if (sm.n) { memcpy(o, sm.data(), (size_t)sm.n); o += sm.n; } }
    if (has_k) { *o++ = 1; if (ka.n) { memcpy(o, ka.data(), (size_t)ka.n); o += ka.n; } }
    if (has_w) { *o++ = 1; if (w.n) { memcpy(o, w.data(), (size_t)w.n); o += w.n; } }
    if (sp.n) { *o++ = 1; memcpy(o, sp.data(), (size_t)sp.n); o += sp.n; }
    *o = 0;
    return need;
}

namespace {
UChar32 map_case(const tt_nls_locale *l, bool upper, UChar32 c)
{
    if (l && turkic(l)) {
        if (upper && c == 'i') return 0x130;
        if (!upper && c == 'I') return 0x131;
    }
    UChar32 r = upper ? u_toupper(c) : u_tolower(c);
    /* Windows' non-linguistic tables (l_intl.nls) hold only the mappings that lead back: U+00B5, U+0131, U+03C2 and
     * their like have none. Bug: they were folded, so a final sigma equalled a sigma in object names and CompareStringOrdinal. */
    if (!l && r != c && (upper ? u_tolower(r) : u_toupper(r)) != c) return c;
    return r;
}
/* the non-linguistic mapping of one UTF-16 unit, from tables filled 256 units at a time on first use (two threads that
 * fill the same ones store the same values): name compares run it per character */
WCHAR case_tab[2][0x10000];
uint8_t case_filled[2][256];
/* ms_abi: a WINAPI caller that calls a SysV function saves xmm6-15 on every call */
WINAPI __attribute__((noinline, cold)) void fill_case_tab(bool upper, unsigned page)
{
    for (unsigned c = page << 8; c < (page + 1) << 8; c++) {
        UChar32 m = map_case(nullptr, upper, (UChar32)c);
        __atomic_store_n(&case_tab[upper][c], (WCHAR)(m <= 0xFFFF ? m : c), __ATOMIC_RELAXED);
    }
    __atomic_store_n(&case_filled[upper][page], 1, __ATOMIC_RELEASE);
}
inline WCHAR case_unit(bool upper, WCHAR c)
{
    if (__builtin_expect(!__atomic_load_n(&case_filled[upper][c >> 8], __ATOMIC_ACQUIRE), 0)) fill_case_tab(upper, c >> 8);
    return case_tab[upper][c];
}
/* Non-Turkic LCMAP_LINGUISTIC_CASING BMP table (skips round-trip filter, matching map_case for non-Turkic l). */
WCHAR ling_case_tab[2][0x10000];
uint8_t ling_case_filled[2][256];
WINAPI __attribute__((noinline, cold)) void fill_ling_case_tab(bool upper, unsigned page)
{
    for (unsigned c = page << 8; c < (page + 1) << 8; c++) {
        UChar32 m = upper ? u_toupper((UChar32)c) : u_tolower((UChar32)c);
        __atomic_store_n(&ling_case_tab[upper][c], (WCHAR)(m <= 0xFFFF ? m : c), __ATOMIC_RELAXED);
    }
    __atomic_store_n(&ling_case_filled[upper][page], 1, __ATOMIC_RELEASE);
}
inline WCHAR ling_case_unit(bool upper, WCHAR c)
{
    if (__builtin_expect(!__atomic_load_n(&ling_case_filled[upper][c >> 8], __ATOMIC_ACQUIRE), 0)) fill_ling_case_tab(upper, c >> 8);
    return ling_case_tab[upper][c];
}
/* per-character case mapping: lengths never change, as on Windows */
void case_map(const tt_nls_locale *l, bool upper, WCHAR *s, int n)
{
    const bool is_tr = l && turkic(l);
    for (int i = 0; i < n; i++) {
        WCHAR c = s[i];
        if (c < 0x80) { if (upper ? (c >= 'a' && c <= 'z') : (c >= 'A' && c <= 'Z')) { if (!(is_tr && (c == 'i' || c == 'I'))) { s[i] = (WCHAR)(c ^ 0x20); continue; } } else continue; }
        if (U16_IS_LEAD(c) && i + 1 < n && U16_IS_TRAIL(s[i + 1])) {
            UChar32 cp = U16_GET_SUPPLEMENTARY(c, s[i + 1]), m = map_case(l, upper, cp);
            if (m > 0xFFFF) { s[i] = U16_LEAD(m); s[i + 1] = U16_TRAIL(m); }
            i++;
            continue;
        }
        if (!l) { s[i] = case_unit(upper, c); continue; }
        if (!is_tr) { s[i] = ling_case_unit(upper, c); continue; }
        UChar32 m = map_case(l, upper, c);
        if (m <= 0xFFFF) s[i] = (WCHAR)m;
    }
}
/* Per-thread reusable ICU handles (cleaned up automatically at thread exit via pthread_key destructor). */
struct NlsThreadIcuCache {
    UCollator *search_coll = nullptr;
    UStringSearch *search = nullptr;
    char title_icu[100] = {};
    UBreakIterator *title_bi = nullptr;
    UCaseMap *title_csm = nullptr;
    UTransliterator *trans[4] = {};
    ~NlsThreadIcuCache() {
        if (search) usearch_close(search);
        if (title_bi) ubrk_close(title_bi);
        if (title_csm) ucasemap_close(title_csm);
        for (auto *t : trans) if (t) utrans_close(t);
    }
};
pthread_once_t nls_tls_key_once = PTHREAD_ONCE_INIT;
pthread_key_t nls_tls_key;
bool nls_tls_key_ok;
void nls_tls_dtor(void *p) { delete (NlsThreadIcuCache *)p; }
void nls_tls_init(void) { nls_tls_key_ok = (pthread_key_create(&nls_tls_key, nls_tls_dtor) == 0); }
NlsThreadIcuCache *nls_thread_icu_cache(void)
{
    pthread_once(&nls_tls_key_once, nls_tls_init);
    if (!nls_tls_key_ok) return nullptr;
    auto *c = (NlsThreadIcuCache *)pthread_getspecific(nls_tls_key);
    if (!c) {
        c = new (std::nothrow) NlsThreadIcuCache();
        if (c && pthread_setspecific(nls_tls_key, c) != 0) { delete c; return nullptr; }
    }
    return c;
}
std::atomic<const UNormalizer2 *> g_nfd_norm{nullptr}, g_nfc_norm{nullptr}, g_nfkc_norm{nullptr};
const UNormalizer2 *get_nfd_norm()
{
    if (const UNormalizer2 *p = g_nfd_norm.load(std::memory_order_acquire)) return p;
    UErrorCode e = U_ZERO_ERROR;
    const UNormalizer2 *p = unorm2_getNFDInstance(&e);
    if (U_SUCCESS(e) && p) g_nfd_norm.store(p, std::memory_order_release);
    return U_SUCCESS(e) ? p : nullptr;
}
const UNormalizer2 *get_nfc_norm()
{
    if (const UNormalizer2 *p = g_nfc_norm.load(std::memory_order_acquire)) return p;
    UErrorCode e = U_ZERO_ERROR;
    const UNormalizer2 *p = unorm2_getNFCInstance(&e);
    if (U_SUCCESS(e) && p) g_nfc_norm.store(p, std::memory_order_release);
    return U_SUCCESS(e) ? p : nullptr;
}
const UNormalizer2 *get_nfkc_norm()
{
    if (const UNormalizer2 *p = g_nfkc_norm.load(std::memory_order_acquire)) return p;
    UErrorCode e = U_ZERO_ERROR;
    const UNormalizer2 *p = unorm2_getNFKCInstance(&e);
    if (U_SUCCESS(e) && p) g_nfkc_norm.store(p, std::memory_order_release);
    return U_SUCCESS(e) ? p : nullptr;
}
pthread_mutex_t trans_lock = PTHREAD_MUTEX_INITIALIZER;
UTransliterator *trans[4];
bool transliterate(int which, ustr &s)
{
    if (which != 1) {
        bool ascii = true;
        for (char16_t c : s) if (c >= 0x80) { ascii = false; break; }
        if (ascii) return true;
    }
    /* Windows' width maps leave the arrows and shapes alone that ICU pairs with U+FFE9..FFEE (bug: U+2190 became U+FFE9) */
    static const char16_t *const ids[4] = { u"[^\\u2190-\\u2193\\u25A0\\u25CB];Fullwidth-Halfwidth",
                                            u"[^\\uFFE9-\\uFFEE];Halfwidth-Fullwidth", u"Hant-Hans", u"Hans-Hant" };
    NlsThreadIcuCache *tc = nls_thread_icu_cache();
    UTransliterator *t = tc ? tc->trans[which] : nullptr;
    if (!t) {
        tt::ScopedLock l(trans_lock);
        UErrorCode e = U_ZERO_ERROR;
        if (!trans[which]) {
            trans[which] = utrans_openU((const UChar *)ids[which], -1, UTRANS_FORWARD, nullptr, 0, nullptr, &e);
            if (U_FAILURE(e)) { trans[which] = nullptr; return false; }
        }
        if (tc) {
            e = U_ZERO_ERROR;
            t = utrans_clone(trans[which], &e);
            if (U_SUCCESS(e) && t) tc->trans[which] = t;
            else t = nullptr;
        }
        if (!t) {
            int32_t len = (int32_t)s.size(), limit = len;
            size_t cap = 0;
            if (s.size() > (size_t)(INT32_MAX / 2 - 16) ||
                !tt::checked_mul(s.size(), (size_t)2, &cap) ||
                !tt::checked_add(cap, (size_t)16, &cap) ||
                !tt::try_str_reserve(s, cap))
                return false;
            s.resize(cap);
            e = U_ZERO_ERROR;
            utrans_transUChars(trans[which], (UChar *)s.data(), &len, (int32_t)cap, 0, &limit, &e);
            if (U_FAILURE(e)) return false;
            s.resize((size_t)len);
            return true;
        }
    }
    int32_t len = (int32_t)s.size(), limit = len, cap = len * 2 + 16;
    s.resize((size_t)cap);
    UErrorCode e = U_ZERO_ERROR;
    utrans_transUChars(t, (UChar *)s.data(), &len, cap, 0, &limit, &e);
    if (U_FAILURE(e)) return false;
    s.resize((size_t)len);
    return true;
}
int put_out(const ustr &s, WCHAR *d, int dl)
{
    if (!dl) return (int)s.size();
    if (dl < (int)s.size()) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    memcpy(d, s.data(), s.size() * sizeof(WCHAR));
    return (int)s.size();
}
} // namespace

WCHAR tt_upcase16(WCHAR c) { return tt_upcase16_hot(c); }
WINAPI WCHAR tt_upcase16_ms(WCHAR c) { return case_unit(true, c); }
WINAPI WCHAR tt_downcase16_ms(WCHAR c) { return case_unit(false, c); }
std::string tt_name_fold(const char *s, size_t n)
{
    std::string out(s, n);
    bool ascii = true;
    for (char &c : out) {
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        ascii &= (signed char)c >= 0;
    }
    if (ascii) return out;
    std::u16string w;
    if (WCHAR *u = tt_u2w(out.data(), (int)n)) { for (WCHAR *p = u; *p; p++) w.push_back((char16_t)tt_downcase16_hot(tt_upcase16_hot(*p))); free(u); }
    if (char *u = tt_w2u((const WCHAR *)w.data(), (int)w.size())) { out = u; free(u); }
    return out;
}
bool tt_name_eq(const char *a, size_t na, const char *b, size_t nb)
{
    if (na == nb && !strncasecmp(a, b, na)) return true;
    bool non_ascii = false;
    for (size_t i = 0; i < na; i++) if ((signed char)a[i] < 0) { non_ascii = true; break; }
    if (!non_ascii) for (size_t i = 0; i < nb; i++) if ((signed char)b[i] < 0) { non_ascii = true; break; }
    return non_ascii && tt_name_fold(a, na) == tt_name_fold(b, nb);
}
int tt_nls_case(const tt_nls_locale *l, bool upper, const WCHAR *s, int len, WCHAR *out, int outlen)
{
    if (len < 0) len = (int)tt_wcslen(s);
    if (outlen < len) return -1;
    if (out != s) memcpy(out, s, (size_t)len * sizeof(WCHAR));
    case_map(l, upper, out, len);
    return len;
}

/* LCMapStringEx without its validation of the locale */
static int lcmap(const tt_nls_locale *L, DWORD flags, const WCHAR *s, int sl, WCHAR *d, int dl)
{
    if (!s || !sl || dl < 0 || (dl && !d)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    bool trunc = false;
    int pr = nls_probe_w(s, sl < 0 ? -1 : sl, &trunc);
    if (pr < 0 || trunc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    sl = sl < 0 ? pr + 1 : pr;
    flags &= ~USE_CP_ACP;
    if (flags & LCMAP_SORTKEY) {
        if (dl && (const void *)s == (const void *)d) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (flags & ~(COMPARE_FLAGS | LCMAP_SORTKEY | LCMAP_BYTEREV)) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
        int kn = tt_nls_sortkey(L, flags & ~(LCMAP_SORTKEY | LCMAP_BYTEREV), s, sl, (BYTE *)d, dl);
        if (kn > 0 && dl && (flags & LCMAP_BYTEREV)) {
            BYTE *b = (BYTE *)d;
            for (int i = 0; i + 1 < kn; i += 2) { BYTE t = b[i]; b[i] = b[i + 1]; b[i + 1] = t; }
        }
        return kn;
    }
    if ((flags & (LCMAP_HASH | LCMAP_SORTHANDLE)) || (s == d && (flags & ~(LCMAP_LOWERCASE | LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING)))) {
        tt_set_last_error(ERROR_INVALID_FLAGS); return 0;
    }
    DWORD casef = flags & (LCMAP_LOWERCASE | LCMAP_UPPERCASE);
    DWORD base = flags & ~(LCMAP_BYTEREV | LCMAP_LOWERCASE | LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING);
    /* Stack fast path (<= 256 WCHAR) for length-preserving case / byte-rev mappings: zero heap allocations. */
    if (base == 0 && casef != (LCMAP_LOWERCASE | LCMAP_UPPERCASE)) {
        if (!casef && !(flags & LCMAP_BYTEREV)) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
        if (!dl) return sl;
        if (dl < sl) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
        if (sl <= 256) {
            WCHAR sb[256];
            memcpy(sb, s, (size_t)sl * sizeof(WCHAR));
            if (casef) case_map((flags & LCMAP_LINGUISTIC_CASING) ? L : nullptr, casef == LCMAP_UPPERCASE, sb, sl);
            if (flags & LCMAP_BYTEREV) for (int i = 0; i < sl; i++) sb[i] = (WCHAR)((sb[i] >> 8) | (sb[i] << 8));
            memcpy(d, sb, (size_t)sl * sizeof(WCHAR));
            return sl;
        }
    }
    ustr r((const char16_t *)s, (size_t)sl);
    switch (base) {
    case 0:
        if (!casef && !(flags & LCMAP_BYTEREV)) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
        break;
    case LCMAP_HIRAGANA: case LCMAP_KATAKANA:
    case LCMAP_HIRAGANA | LCMAP_HALFWIDTH: case LCMAP_KATAKANA | LCMAP_HALFWIDTH:
    case LCMAP_HIRAGANA | LCMAP_FULLWIDTH: case LCMAP_KATAKANA | LCMAP_FULLWIDTH:
    case LCMAP_HALFWIDTH: case LCMAP_FULLWIDTH:
        if (base & LCMAP_FULLWIDTH) {
            transliterate(1, r);
            /* Win11 LCMAP_FULLWIDTH also maps Mathematical Alphanumeric (U+1D400..1D7FF)
             * and Arabic Mathematical Alphabetic (U+1EE00..1EEFF) surrogates via NFKC. */
            bool has_math = false;
            for (size_t i = 0; i + 1 < r.size(); i++)
                if (r[i] == 0xD835 || r[i] == 0xD83B) { has_math = true; break; }
            if (has_math) {
                const UNormalizer2 *nfkc = get_nfkc_norm();
                if (nfkc) {
                    ustr out;
                    out.reserve(r.size());
                    for (size_t i = 0; i < r.size(); ) {
                        if (i + 1 < r.size() && (r[i] == 0xD835 || r[i] == 0xD83B) && r[i + 1] >= 0xDC00 && r[i + 1] <= 0xDFFF) {
                            UChar tmp[8];
                            UErrorCode e = U_ZERO_ERROR;
                            int32_t dn = unorm2_normalize(nfkc, (const UChar *)&r[i], 2, tmp, 8, &e);
                            if (U_SUCCESS(e) && dn > 0) out.append((const char16_t *)tmp, (size_t)dn);
                            else out.append(&r[i], 2);
                            i += 2;
                        } else {
                            out += r[i++];
                        }
                    }
                    r = std::move(out);
                }
            }
        }
        if (base & (LCMAP_HIRAGANA | LCMAP_KATAKANA)) for (auto &c : r) {
            if (base & LCMAP_HIRAGANA) { if (c >= 0x30A1 && c <= 0x30F6) c -= 0x60; else if (c == 0x30FD || c == 0x30FE) c -= 0x60; }
            else { if (c >= 0x3041 && c <= 0x3096) c += 0x60; else if (c == 0x309D || c == 0x309E) c += 0x60; }
        }
        if (base & LCMAP_HALFWIDTH) transliterate(0, r);
        break;
    case LCMAP_SIMPLIFIED: transliterate(2, r); break;
    case LCMAP_TRADITIONAL: transliterate(3, r); break;
    case NORM_IGNORENONSPACE: case NORM_IGNORESYMBOLS: case NORM_IGNORENONSPACE | NORM_IGNORESYMBOLS: {
        if (casef) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
        ustr o;
        const UNormalizer2 *nfd = get_nfd_norm(), *nfc = get_nfc_norm();
        UErrorCode e = U_ZERO_ERROR;
        if (base & NORM_IGNORENONSPACE) {
            size_t tcap = 0;
            if (r.size() > (size_t)INT32_MAX || !tt::checked_mul((size_t)sl, (size_t)4, &tcap) ||
                !tt::checked_add(tcap, (size_t)4, &tcap) || tcap > (size_t)INT32_MAX) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0;
            }
            std::unique_ptr<UChar[]> t(new (std::nothrow) UChar[tcap]);
            if (!t) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
            int32_t n = unorm2_normalize(nfd, (const UChar *)r.data(), (int32_t)r.size(), t.get(), (int32_t)tcap, &e);
            if (U_SUCCESS(e)) { ustr k; for (int32_t i = 0; i < n; i++) if (u_charType(t[i]) != U_NON_SPACING_MARK) k += (char16_t)t[i]; r = k; }
            e = U_ZERO_ERROR;
            size_t c2cap = 0;
            if (r.size() > (size_t)INT32_MAX || !tt::checked_mul(r.size(), (size_t)2, &c2cap) ||
                !tt::checked_add(c2cap, (size_t)4, &c2cap) || c2cap > (size_t)INT32_MAX) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0;
            }
            std::unique_ptr<UChar[]> c2(new (std::nothrow) UChar[c2cap]);
            if (!c2) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
            n = unorm2_normalize(nfc, (const UChar *)r.data(), (int32_t)r.size(), c2.get(), (int32_t)c2cap, &e);
            if (U_SUCCESS(e)) r.assign((const char16_t *)c2.get(), (size_t)n);
        }
        if (base & NORM_IGNORESYMBOLS) {
            /* by code point: a surrogate pair is one character (an emoji is a symbol; bug: each half was kept) */
            for (int32_t i = 0, n = (int32_t)r.size(); i < n;) {
                int32_t at = i; UChar32 c;
                U16_NEXT(r.data(), i, n, c);
                int8_t ty = u_charType(c);
                /* controls too: Windows drops "\t\r\n" (bug: kept) */
                bool sym = (ty >= U_DASH_PUNCTUATION && ty <= U_OTHER_SYMBOL) || ty == U_SPACE_SEPARATOR || ty == U_INITIAL_PUNCTUATION ||
                           ty == U_FINAL_PUNCTUATION || (ty == U_CONTROL_CHAR && c);
                if (!sym) o.append(r, (size_t)at, (size_t)(i - at));
            }
            r = o;
        }
        break;
    }
    default:
        tt_set_last_error(ERROR_INVALID_FLAGS); return 0;
    }
    if (casef == (LCMAP_LOWERCASE | LCMAP_UPPERCASE)) {      /* LCMAP_TITLECASE (Win11 26100: preserve all-uppercase acronyms like "WORLD", title-case mixed/lower words like "hELLO"->"Hello") */
        if (r.size() > (size_t)INT32_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        NlsThreadIcuCache *tc = nls_thread_icu_cache();
        UBreakIterator *bi = nullptr;
        UCaseMap *csm = nullptr;
        bool owned = false;
        UErrorCode e = U_ZERO_ERROR;
        if (tc) {
            if (!tc->title_bi || !tc->title_csm || strcmp(tc->title_icu, L->icu) != 0) {
                if (tc->title_bi) { ubrk_close(tc->title_bi); tc->title_bi = nullptr; }
                if (tc->title_csm) { ucasemap_close(tc->title_csm); tc->title_csm = nullptr; }
                UErrorCode be = U_ZERO_ERROR, ce = U_ZERO_ERROR;
                UBreakIterator *nbi = ubrk_open(UBRK_WORD, L->icu, nullptr, 0, &be);
                UCaseMap *ncsm = ucasemap_open(L->icu, U_TITLECASE_WHOLE_STRING, &ce);
                if (U_SUCCESS(be) && nbi && U_SUCCESS(ce) && ncsm) {
                    tc->title_bi = nbi;
                    tc->title_csm = ncsm;
                    snprintf(tc->title_icu, sizeof tc->title_icu, "%s", L->icu);
                } else {
                    if (nbi) ubrk_close(nbi);
                    if (ncsm) ucasemap_close(ncsm);
                }
            }
            bi = tc->title_bi;
            csm = tc->title_csm;
            if (bi) ubrk_setText(bi, (const UChar *)r.data(), (int32_t)r.size(), &e);
        } else {
            UErrorCode ce = U_ZERO_ERROR;
            bi = ubrk_open(UBRK_WORD, L->icu, (const UChar *)r.data(), (int32_t)r.size(), &e);
            csm = ucasemap_open(L->icu, U_TITLECASE_WHOLE_STRING, &ce);
            if (U_FAILURE(ce)) { if (csm) ucasemap_close(csm); csm = nullptr; }
            owned = true;
        }
        auto cleanup_tc = [&] {
            if (owned) { if (bi) ubrk_close(bi); if (csm) ucasemap_close(csm); }
        };
        if (U_SUCCESS(e) && bi && csm) {
            std::u16string out_tc;
            if (!tt::try_str_reserve(out_tc, r.size())) {
                cleanup_tc();
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0;
            }
            UChar stmp[256];
            std::unique_ptr<UChar[]> tmp;
            size_t tmp_cap = 0;
            int32_t pos = ubrk_first(bi);
            while (pos != UBRK_DONE) {
                int32_t next = ubrk_next(bi);
                if (next == UBRK_DONE) break;
                bool has_lower = false;
                for (int32_t k = pos; k < next; ) {
                    WCHAR c0 = (WCHAR)r[(size_t)k];
                    if (c0 < 0x80u) { if (c0 >= 'a' && c0 <= 'z') { has_lower = true; break; } k++; continue; }
                    UChar32 cp;
                    U16_NEXT(r.data(), k, next, cp);
                    if (u_isULowercase(cp)) { has_lower = true; break; }
                }
                size_t seg_len = (size_t)(next - pos);
                if (!has_lower) {
                    /* All-uppercase acronym ("WORLD") or non-cased segment: keep verbatim */
                    size_t need = 0;
                    if (!tt::checked_add(out_tc.size(), seg_len, &need) || !tt::try_str_reserve(out_tc, need)) {
                        cleanup_tc();
                        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0;
                    }
                    out_tc.append(r.data() + pos, seg_len);
                } else {
                    size_t want = (seg_len <= (size_t)INT32_MAX - 8u) ? (seg_len + 8u) : (size_t)INT32_MAX;
                    UChar *tbuf = stmp;
                    size_t tcap = 256;
                    if (want > 256) {
                        if (want > tmp_cap) {
                            tmp.reset(new (std::nothrow) UChar[want]);
                            if (!tmp) {
                                cleanup_tc();
                                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0;
                            }
                            tmp_cap = want;
                        }
                        tbuf = tmp.get();
                        tcap = tmp_cap;
                    }
                    UErrorCode te = U_ZERO_ERROR;
                    int32_t n = ucasemap_toTitle(csm, tbuf, (int32_t)tcap,
                                                 (const UChar *)(r.data() + pos), (int32_t)seg_len, &te);
                    if (te == U_BUFFER_OVERFLOW_ERROR && n > 0) {
                        if (n >= INT32_MAX) {
                            cleanup_tc();
                            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0;
                        }
                        size_t grow = (size_t)n + 1u;
                        tmp.reset(new (std::nothrow) UChar[grow]);
                        if (!tmp) {
                            cleanup_tc();
                            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0;
                        }
                        tmp_cap = grow;
                        tbuf = tmp.get();
                        tcap = tmp_cap;
                        te = U_ZERO_ERROR;
                        n = ucasemap_toTitle(csm, tbuf, (int32_t)tcap,
                                             (const UChar *)(r.data() + pos), (int32_t)seg_len, &te);
                    }
                    const char16_t *src_p = (U_SUCCESS(te) && n >= 0) ? (const char16_t *)tbuf : (r.data() + pos);
                    size_t src_n = (U_SUCCESS(te) && n >= 0) ? (size_t)n : seg_len;
                    size_t need = 0;
                    if (!tt::checked_add(out_tc.size(), src_n, &need) || !tt::try_str_reserve(out_tc, need)) {
                        cleanup_tc();
                        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0;
                    }
                    out_tc.append(src_p, src_n);
                }
                pos = next;
            }
            r = std::move(out_tc);
        }
        cleanup_tc();
    } else if (casef) case_map((flags & LCMAP_LINGUISTIC_CASING) ? L : nullptr, casef == LCMAP_UPPERCASE, (WCHAR *)r.data(), (int)r.size());
    if (flags & LCMAP_BYTEREV) for (auto &c : r) c = (char16_t)((c >> 8) | (c << 8));
    int ret = put_out(r, d, dl);
    if (ret > 0 && L->invariant && casef == (LCMAP_LOWERCASE | LCMAP_UPPERCASE)) tt_set_last_error(0);   /* Win11 26100: invariant clears LastError (S131-WO-40), en-US keeps it (S136-WO-27) */
    return ret;
}

/* ================================================================== exports */

static const tt_nls_locale *lcid_or_fail(DWORD lcid)
{
    const tt_nls_locale *l = tt_nls_from_lcid(lcid);
    if (!l) tt_set_last_error(ERROR_INVALID_PARAMETER);
    return l;
}
/* Windows 10+ synthesizes transient custom locales (LCID 0x1000) for syntactically valid BCP-47 tags
 * lang[-script][-region][-variant] (e.g. "zz-ZZ-bogus", "xx-YY") while rejecting malformed tags
 * ("zz-INVALID-LOCALE", "zz-INVALID-999", "zzz-ZZZ", "zzzz"). */
static bool bcp47_icu(const WCHAR *name, char (&icu)[100], bool *has_region_out)
{
    if (!name || !name[0]) return false;
    char tag[86]; size_t n = 0;
    for (; name[n]; n++) { if (name[n] > 0x7F || n + 1 >= sizeof tag) return false; tag[n] = (char)name[n]; }
    tag[n] = 0;
    auto is_alpha = [](char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); };
    auto is_digit = [](char c) { return c >= '0' && c <= '9'; };
    auto all_alpha = [&](const char *s, size_t k) { for (size_t i = 0; i < k; i++) if (!is_alpha(s[i])) return false; return true; };
    auto all_digit = [&](const char *s, size_t k) { for (size_t i = 0; i < k; i++) if (!is_digit(s[i])) return false; return true; };
    auto all_alnum = [&](const char *s, size_t k) { for (size_t i = 0; i < k; i++) if (!is_alpha(s[i]) && !is_digit(s[i])) return false; return true; };
    /* BCP-47 private-use tags: x-<1..8 alnum>(-<1..8 alnum>)* (Win11 26100: valid, LCID 0x1000) */
    if ((tag[0] == 'x' || tag[0] == 'X') && tag[1] == '-') {
        for (const char *p = tag + 2; ; ) {
            const char *q = strchr(p, '-');
            size_t len = q ? (size_t)(q - p) : strlen(p);
            if (len < 1 || len > 8 || !all_alnum(p, len)) return false;
            if (!q) break;
            p = q + 1;
        }
        icu[0] = 0;
        int32_t parsed = 0; UErrorCode e = U_ZERO_ERROR;
        uloc_forLanguageTag(tag, icu, sizeof icu, &parsed, &e);
        if (U_FAILURE(e) || parsed != (int32_t)n || !icu[0]) return false;
        *has_region_out = true;
        return true;
    }
    const char *parts[5]; size_t lens[5]; int np = 0;
    for (const char *p = tag; ; ) {
        if (np >= 4) return false;
        const char *q = strchr(p, '-');
        size_t len = q ? (size_t)(q - p) : strlen(p);
        if (!len) return false;
        parts[np] = p; lens[np] = len; np++;
        if (!q) break;
        p = q + 1;
    }
    if ((lens[0] != 2 && lens[0] != 3) || !all_alpha(parts[0], lens[0])) return false;
    int idx = 1;
    bool has_region = false;
    if (idx < np && lens[idx] == 4 && all_alpha(parts[idx], 4)) idx++;
    if (idx < np && ((lens[idx] == 2 && all_alpha(parts[idx], 2)) || (lens[idx] == 3 && all_digit(parts[idx], 3)))) { has_region = true; idx++; }
    if (idx < np) {
        if (!has_region) return false;   /* Win11 26100 rejects lang-script-variant without region (e.g. "zz-ZZZZ-invalid") */
        size_t vl = lens[idx];
        bool ok_var = (vl >= 5 && vl <= 8 && all_alnum(parts[idx], vl)) ||
                      (vl == 4 && is_digit(parts[idx][0]) && all_alnum(parts[idx], 4));
        if (!ok_var || idx + 1 != np) return false;
    }
    icu[0] = 0;
    int32_t parsed = 0; UErrorCode e = U_ZERO_ERROR;
    uloc_forLanguageTag(tag, icu, sizeof icu, &parsed, &e);
    if (U_FAILURE(e) || parsed != (int32_t)n || !icu[0]) return false;
    *has_region_out = has_region;
    return true;
}
/* the table keeps a bounded number of them: unknown tags (often untrusted input) must not starve real locales */
static const tt_nls_locale *from_bcp47_transient(const WCHAR *name)
{
    if (!name || !name[0]) return nullptr;
    WCHAR snap[100]; size_t n = 0;
    for (; name[n]; n++) {
        WCHAR c = name[n];
        if (c > 0x7F || n + 1 >= sizeof snap / sizeof *snap) return nullptr;
        snap[n] = c;
    }
    snap[n] = 0;
    if (tt_nls_locale *e = lookup_name(snap, true)) { fast_loc_remember(e->name, e); return e; }
    char icu[100]; bool has_region;
    if (!bcp47_icu(snap, icu, &has_region)) return nullptr;
    tt_nls_locale *r = add_locale(icu, snap, 0x1000, !has_region, false, true);   /* all-ASCII: snap is the tag */
    if (r) { name_cache_promote(r); fast_loc_remember(r->name, r); }
    return r;
}
static bool valid_tag(const WCHAR *name) { char icu[100]; bool r; return bcp47_icu(name, icu, &r); }
const tt_nls_locale *tt_nls_from_name_any(const WCHAR *name)
{
    const tt_nls_locale *l = tt_nls_from_name(name);
    return l ? l : from_bcp47_transient(name);
}
static const tt_nls_locale *name_or_transient(const WCHAR *name)
{
    const tt_nls_locale *l = tt_nls_from_name_any(name);
    if (!l) tt_set_last_error(ERROR_INVALID_PARAMETER);
    return l;
}

extern "C" WINAPI bool tt_thread_has_teb_ms(void);   /* process_thread.cpp: 0-spill ms_abi leaf */
static WINAPI __attribute__((noinline, cold)) const tt_nls_locale *nls_from_lcid_ms(DWORD lcid)
{
    return tt_nls_from_lcid(lcid);
}
extern "C" DWORD tt_nls_user_lcid(void) { return nls_user_fast()->lcid; }
static WINAPI DWORD tt_GetUserDefaultLCID(void) { return nls_user_fast()->lcid; }
static WINAPI DWORD tt_GetSystemDefaultLCID(void) { return nls_user_fast()->lcid; }
static WINAPI WORD tt_GetUserDefaultLangID(void) { return (WORD)nls_user_fast()->lcid; }
static WINAPI WORD tt_GetSystemDefaultLangID(void) { return (WORD)nls_user_fast()->lcid; }
static WINAPI DWORD tt_GetThreadLocale(void)
{
    if (__builtin_expect(tt_thread_has_teb_ms(), 1))
        return *(const volatile ULONG *)(tt_teb() + (TT_64 ? 0x108 : 0xC4));
    return thread_lcid ? thread_lcid : nls_user_fast()->lcid;
}
static WINAPI BOOL tt_SetThreadLocale(DWORD lcid)
{
    if (lcid == 0x7F) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (lcid != 0 && lcid != 0x400 && lcid != 0x800 &&
        !(lcid_cache[0].lcid == lcid && lcid_cache[0].l) &&
        !(lcid_cache[1].lcid == lcid && lcid_cache[1].l) &&
        !(lcid_cache[2].lcid == lcid && lcid_cache[2].l) &&
        !(lcid_cache[3].lcid == lcid && lcid_cache[3].l) &&
        !(lcid_cache[4].lcid == lcid && lcid_cache[4].l) &&
        !(lcid_cache[5].lcid == lcid && lcid_cache[5].l) &&
        !(lcid_cache[6].lcid == lcid && lcid_cache[6].l) &&
        !(lcid_cache[7].lcid == lcid && lcid_cache[7].l)) {
        if (!nls_from_lcid_ms(lcid)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    thread_lcid = (lcid == 0x400 || lcid == 0x800 || lcid == 0) ? 0 : lcid;
    thread_acp_cache = 0;
    if (__builtin_expect(tt_thread_has_teb_ms(), 1)) {
        ULONG eff = thread_lcid ? thread_lcid : nls_user_fast()->lcid;
        uint8_t *teb = tt_teb();
        *(ULONG *)(teb + (TT_64 ? 0x108 : 0xC4)) = eff;
#if !TT_64
        if (uint8_t *teb64 = tt_teb64_of(teb))
            *(ULONG *)(teb64 + TEB64_CurrentLocale) = eff;
#endif
    }
    return TRUE;
}
/* the ANSI code page of a locale's A-function strings: its own, the process's for the system locale, a Unicode-only
 * locale or LOCALE_USE_CP_ACP (Windows; bug: always the process's, so CompareStringA(pl-PL, "\xB9") was not 'ą') */
static unsigned locale_acp(const tt_nls_locale *L, DWORD flags)
{
    if ((flags & USE_CP_ACP) || L->lcid == tt_nls_user()->lcid) return tt_acp;
    uint32_t cached = L->ansi_cp.load(std::memory_order_acquire);
    if (__builtin_expect(cached != 0, 1)) return cached == 1u ? tt_acp : cached;
    char n[90];
    tt_utf16_to_utf8(L->name, -1, n, sizeof n);
    unsigned cp = (tt_locale_oem_cp(n) == 65001) ? 0u : tt_locale_ansi_cp(n);
    const_cast<tt_nls_locale *>(L)->ansi_cp.store(cp ? cp : 1u, std::memory_order_release);
    return cp ? cp : tt_acp;
}
extern unsigned tt_nls_ansi_cp(const tt_nls_locale *L, DWORD flags);
unsigned tt_nls_ansi_cp(const tt_nls_locale *L, DWORD flags) { return L ? locale_acp(L, flags) : tt_acp; }
static WINAPI __attribute__((noinline)) unsigned compute_thread_acp(DWORD lcid)
{
    const tt_nls_locale *L = tt_nls_from_lcid(lcid);
    return thread_acp_cache = L ? locale_acp(L, 0) : tt_acp;
}
static __thread DWORD thread_acp_lcid;
WINAPI __attribute__((noinline)) unsigned tt_thread_acp(void)
{
    DWORD lcid = tt_GetThreadLocale();
    if (!lcid || lcid == nls_user_fast()->lcid) return tt_acp;
    if (thread_acp_cache && thread_acp_lcid == lcid) return thread_acp_cache;
    thread_acp_lcid = lcid;
    return compute_thread_acp(lcid);
}
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
static WINAPI __attribute__((noinline, cold)) int nls_err_zero(DWORD err)
{
    tt_set_last_error(err);
    return 0;
}
static WINAPI TT_NOSP int give_name(const tt_nls_locale *l, WCHAR *b, int n)
{
    size_t len = 0;
    while (l->name[len]) len++;
    if (n < 0 || (n && !b)) return nls_err_zero(ERROR_INVALID_PARAMETER);
    if (!n) return (int)len + 1;
    if ((size_t)n < len + 1) {
        if (__builtin_expect(!tt_touch_write_byte(b) || !tt_touch_write_byte((char *)(b + n - 1) + 1), 0))
            return nls_err_zero(ERROR_INVALID_PARAMETER);
        for (int i = 0; i < n - 1; i++) b[i] = l->name[i];
        b[n - 1] = 0;
        return nls_err_zero(ERROR_INSUFFICIENT_BUFFER);
    }
    if (__builtin_expect(!tt_touch_write_byte(b) || !tt_touch_write_byte((char *)(b + len) + 1), 0))
        return nls_err_zero(ERROR_INVALID_PARAMETER);
    for (size_t i = 0; i <= len; i++) b[i] = l->name[i];
    return (int)len + 1;
}
static inline __attribute__((always_inline)) const tt_nls_locale *nls_lcid_fast(DWORD lcid)
{
    if (lcid == 0 || lcid == 0x400 || lcid == 0x800 || lcid == 0xC00 || lcid == 0x1400)
        return user_loc.load(std::memory_order_acquire);
    if (lcid == 0x7F) return invariant_loc.load(std::memory_order_acquire);
    if (lcid_cache[0].lcid == lcid && lcid_cache[0].l) return lcid_cache[0].l;
    if (lcid_cache[1].lcid == lcid && lcid_cache[1].l) return lcid_cache[1].l;
    if (lcid_cache[2].lcid == lcid && lcid_cache[2].l) return lcid_cache[2].l;
    if (lcid_cache[3].lcid == lcid && lcid_cache[3].l) return lcid_cache[3].l;
    if (lcid_cache[4].lcid == lcid && lcid_cache[4].l) return lcid_cache[4].l;
    if (lcid_cache[5].lcid == lcid && lcid_cache[5].l) return lcid_cache[5].l;
    if (lcid_cache[6].lcid == lcid && lcid_cache[6].l) return lcid_cache[6].l;
    if (lcid_cache[7].lcid == lcid && lcid_cache[7].l) return lcid_cache[7].l;
    return nullptr;
}
static inline __attribute__((always_inline)) bool nls_loc_match_one(const WCHAR *loc, uint16_t c0, const WCHAR *cname)
{
    uintptr_t pl = ((uintptr_t)loc + 1u) >> 12;
    uint16_t x = c0, y = cname[0];
    for (size_t i = 0; ; ) {
        if (x >= 'A' && x <= 'Z') x = (uint16_t)(x + 32u);
        if (y >= 'A' && y <= 'Z') y = (uint16_t)(y + 32u);
        if (x != y) return false;
        if (!x) return true;
        i++;
        uintptr_t addr = (uintptr_t)(loc + i);
        if (__builtin_expect(addr < (uintptr_t)loc || addr > UINTPTR_MAX - 1u, 0)) return false;
        if (__builtin_expect((addr >> 12) != pl || ((addr + 1u) >> 12) != pl, 0)) {
            if (__builtin_expect(!tt_peek_u16((const void *)addr, &x), 0)) return false;
            pl = (addr + 1u) >> 12;
        } else {
            x = loc[i];
        }
        y = cname[i];
    }
}
static inline __attribute__((always_inline)) const tt_nls_locale *nls_loc_fast(const WCHAR *loc)
{
    if (!loc) return user_loc.load(std::memory_order_acquire);
    uint16_t c0 = 0;
    if (__builtin_expect(!tt_peek_u16(loc, &c0), 0)) return nullptr;
    if (!c0) return invariant_loc.load(std::memory_order_acquire);
    const WCHAR *n0 = fast_loc_name0;
    const tt_nls_locale *p0 = fast_loc_ptr0;
    if (__builtin_expect(!n0, 0)) {
        p0 = user_loc.load(std::memory_order_acquire);
        if (!p0) return nullptr;
        n0 = p0->name;
    }
    if (nls_loc_match_one(loc, c0, n0)) return p0;
    if (const WCHAR *n1 = fast_loc_name1; n1 && nls_loc_match_one(loc, c0, n1)) return fast_loc_ptr1;
    if (const WCHAR *n2 = fast_loc_name2; n2 && nls_loc_match_one(loc, c0, n2)) return fast_loc_ptr2;
    if (const WCHAR *n3 = fast_loc_name3; n3 && nls_loc_match_one(loc, c0, n3)) return fast_loc_ptr3;
    return nullptr;
}
static inline __attribute__((always_inline)) const tt_nls_locale *nls_specific_fast(const tt_nls_locale *l)
{
    return !l->neutral ? l : l->specific_loc.load(std::memory_order_acquire);
}
static inline __attribute__((always_inline)) int nls_info_fast(const tt_nls_locale *l, DWORD type, WCHAR *buf, int len)
{
    if (__builtin_expect(len < 0 || (len && !buf), 0)) return nls_err_zero(ERROR_INVALID_PARAMETER);
    DWORD t = type & 0xFFFFu;
    if ((type & RETURN_GENITIVE) || (!(type & NOUSEROVERRIDE) && is_overridable_lctype(t)) || t == 0x58u) return -1;
    int s = info_slot(t);
    if (__builtin_expect(s < 0, 0)) return -1;
    const WCHAR *v = l->info[s].load(std::memory_order_acquire);
    if (__builtin_expect(!v, 0)) return -1;
    if (type & RETURN_NUMBER) {
        if (__builtin_expect(!is_numeric_type(t), 0)) return nls_err_zero(ERROR_INVALID_FLAGS);
        if (!len) return 2;
        if (__builtin_expect(len < 2, 0)) return nls_err_zero(ERROR_INSUFFICIENT_BUFFER);
        DWORD num = parse_w_uint(v, t == 0x01u || t == 0x09u);
        if (__builtin_expect(!tt_poke<false>((uint32_t *)buf, num), 0)) return nls_err_zero(ERROR_INVALID_PARAMETER);
        return 2;
    }
    size_t n = 0;
    while (v[n]) n++;
    if (__builtin_expect(n >= 2048u, 0)) return -1;
    if (!len) return (int)n + 1;
    if (__builtin_expect((size_t)len < n + 1, 0)) return nls_err_zero(ERROR_INSUFFICIENT_BUFFER);
    if (__builtin_expect(!tt_touch_write_byte(buf) || !tt_touch_write_byte((char *)(buf + n) + 1), 0))
        return nls_err_zero(ERROR_INVALID_PARAMETER);
    for (size_t i = 0; i <= n; i++) buf[i] = v[i];
    return (int)n + 1;
}
static WINAPI TT_NOSP int tt_GetUserDefaultLocaleName(WCHAR *b, int n) { return give_name(nls_user_fast(), b, n); }
static WINAPI TT_NOSP int tt_GetSystemDefaultLocaleName(WCHAR *b, int n) { return give_name(nls_user_fast(), b, n); }
/* LCID_INSTALLED (1) and LCID_SUPPORTED (2): every locale ICU has */
static WINAPI BOOL tt_IsValidLocale(DWORD lcid, DWORD flags)
{
    if (flags & ~3u) return FALSE;
    if (lcid == 0x400 || lcid == 0x800 || lcid == 0) return FALSE;
    return tt_nls_from_lcid(lcid) != nullptr;
}
static bool normalize_locale_us(const WCHAR *name, WCHAR (&norm)[100])
{
    size_t i = 0; bool had_us = false;
    for (; name[i] && i + 1 < 100; i++) {
        WCHAR c = name[i];
        if (c == '_') { c = '-'; had_us = true; }
        norm[i] = c;
    }
    if (!had_us || name[i]) return false;
    norm[i] = 0;
    return true;
}
/* LOCALE_NAME_SYSTEM_DEFAULT is an alias, not a locale name (Windows: FALSE).
 * IsValidLocaleName normalizes '_' separators to '-' (e.g. "DE_de_PHONEB", "DE_de-phoneb"). */
static WINAPI __attribute__((noinline, cold)) BOOL is_valid_locale_name_slow(const WCHAR *name)
{
    if (nls_probe_w(name, -1, nullptr) < 0) return FALSE;
    if (ieq(name, (const WCHAR *)u"!x-sys-default-locale")) return FALSE;
    if (tt_nls_from_name_any(name) || valid_tag(name)) return TRUE;
    WCHAR norm[100];
    return normalize_locale_us(name, norm) && tt_nls_from_name(norm) != nullptr;
}
static WINAPI TT_NOSP BOOL tt_IsValidLocaleName(const WCHAR *name)
{
    if (__builtin_expect(!name, 0)) return FALSE;
    uint16_t c0 = 0;
    if (__builtin_expect(!tt_peek_u16(name, &c0), 0)) return FALSE;
    if (!c0) return TRUE;
    if (__builtin_expect(c0 != '!', 1)) {
        if (__builtin_expect(nls_loc_fast(name) != nullptr, 1)) return TRUE;
    }
    return is_valid_locale_name_slow(name);
}

static const tt_nls_locale *specific(const tt_nls_locale *l);
/* GetLocaleInfoA/W take LOCALE_CUSTOM_UNSPECIFIED as the user's locale (Win10+) */
static const tt_nls_locale *info_lcid_or_fail(DWORD lcid) { return lcid_or_fail(lcid == 0x1000 ? 0x400 : lcid); }
static WINAPI __attribute__((noinline, cold)) int get_locale_info_w_slow(DWORD lcid, DWORD type, WCHAR *b, int n)
{
    const tt_nls_locale *l = info_lcid_or_fail(lcid);
    if (l && l->neutral) l = specific(l);
    return l ? tt_nls_info(l, type, b, n) : 0;
}
static WINAPI TT_NOSP int tt_GetLocaleInfoW(DWORD lcid, DWORD type, WCHAR *b, int n)
{
    const tt_nls_locale *l = nls_lcid_fast(lcid == 0x1000 ? 0x400 : lcid);
    if (__builtin_expect(l != nullptr, 1)) {
        l = nls_specific_fast(l);
        if (__builtin_expect(l != nullptr, 1)) {
            int res = nls_info_fast(l, type, b, n);
            if (__builtin_expect(res >= 0, 1)) return res;
        }
    }
    return get_locale_info_w_slow(lcid, type, b, n);
}
static WINAPI __attribute__((noinline, cold)) int get_locale_info_ex_slow(const WCHAR *name, DWORD type, WCHAR *b, int n)
{
    if (name && nls_probe_w(name, -1, nullptr) < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    const tt_nls_locale *l = name_or_transient(name);
    if (l && l->neutral && (type & 0xFFFF) == 0x0001 /* LOCALE_ILANGUAGE */) l = specific(l);
    return l ? tt_nls_info(l, type, b, n) : 0;
}
static WINAPI TT_NOSP int tt_GetLocaleInfoEx(const WCHAR *name, DWORD type, WCHAR *b, int n)
{
    const tt_nls_locale *l = nls_loc_fast(name);
    if (__builtin_expect(l != nullptr, 1)) {
        if (l->neutral && (type & 0xFFFF) == 0x0001u) l = nls_specific_fast(l);
        if (__builtin_expect(l != nullptr, 1)) {
            int res = nls_info_fast(l, type, b, n);
            if (__builtin_expect(res >= 0, 1)) return res;
        }
    }
    return get_locale_info_ex_slow(name, type, b, n);
}
static WINAPI __attribute__((noinline, cold)) int get_locale_info_a_slow(DWORD lcid, DWORD type, char *b, int n)
{
    const tt_nls_locale *l = info_lcid_or_fail(lcid);
    if (!l) return 0;
    if (l->neutral) l = specific(l);
    if (n < 0 || (n && !b)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    /* the A form has no LOCALE_SSHORTTIME and no genitive names (Windows: ERROR_INVALID_FLAGS, buffer untouched) */
    if ((type & 0xFFFF) == 0x79 || (type & RETURN_GENITIVE)) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
    if (type & RETURN_NUMBER) {
        DWORD v; if (!tt_nls_info(l, type, (WCHAR *)&v, 2)) return 0;
        if (!n) return 4;
        if (n < 4) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
        if (!tt_poke_copy(b, &v, 4)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        return 4;
    }
    WCHAR wstack[256];
    std::vector<WCHAR> wheap;
    WCHAR *wp = wstack;
    int wn = tt_nls_info(l, type, wstack, 256);
    if (!wn) {
        if (tt_get_last_error() != ERROR_INSUFFICIENT_BUFFER) return 0;
        wn = tt_nls_info(l, type, nullptr, 0);
        if (!wn) return 0;
        if (!tt::try_vec_grow(wheap, (size_t)wn)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        wheap.resize((size_t)wn);
        wp = wheap.data();
        wn = tt_nls_info(l, type, wp, wn);
        if (!wn) return 0;
    }
    char astack[512];
    std::vector<char> aheap;
    const char *ap = astack;
    int an = 0;
    if ((type & 0xFFFF) == 0x58) {   /* LOCALE_FONTSIGNATURE: the binary LOCALESIGNATURE as it is (32 bytes), no conversion */
        an = wn * (int)sizeof(WCHAR);
        ap = (const char *)wp;
    } else {
        bool ascii = true;
        for (int i = 0; i < wn; i++) if (wp[i] >= 0x80u) { ascii = false; break; }
        if (ascii && wn <= (int)sizeof astack) {
            for (int i = 0; i < wn; i++) astack[i] = (char)wp[i];
            an = wn;
        } else {
            unsigned cp = locale_acp(l, type);
            if (tt_cp_resolve(cp) != 65001)
                for (int i = 0; i < wn; i++) if (wp[i] == 0x202F) wp[i] = 0x00A0;   /* Win11 ANSI narrow: U+202F (NNBSP) -> NBSP (0xA0 in CP1252) */
            an = tt_utf16_to_mb(cp, wp, wn, astack, (int)sizeof astack);
            if (an <= 0) {
                an = tt_utf16_to_mb(cp, wp, wn, nullptr, 0);
                if (an <= 0) return 0;
                if (!tt::try_vec_grow(aheap, (size_t)an)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
                aheap.resize((size_t)an);
                an = tt_utf16_to_mb(cp, wp, wn, aheap.data(), an);
                ap = aheap.data();
            }
        }
    }
    if (an <= 0) return 0;
    if (!n) return an;
    if (n < an) {
        if (b && n > 0) (void)tt_poke_copy(b, ap, (size_t)n);
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    if (!tt_poke_copy(b, ap, (size_t)an)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return an;
}
static WINAPI TT_NOSP int tt_GetLocaleInfoA(DWORD lcid, DWORD type, char *b, int n)
{
    if (__builtin_expect(n < 0 || (n && !b), 0)) return nls_err_zero(ERROR_INVALID_PARAMETER);
    DWORD t = type & 0xFFFFu;
    const tt_nls_locale *l = nls_lcid_fast(lcid == 0x1000 ? 0x400 : lcid);
    if (__builtin_expect(l != nullptr, 1)) {
        if (__builtin_expect(t == 0x79u || (type & RETURN_GENITIVE), 0)) return nls_err_zero(ERROR_INVALID_FLAGS);
        l = nls_specific_fast(l);
        if (__builtin_expect(l != nullptr && ((type & NOUSEROVERRIDE) || !is_overridable_lctype(t)) && t != 0x58u, 1)) {
            int s = info_slot(t);
            const WCHAR *v = (s >= 0) ? l->info[s].load(std::memory_order_acquire) : nullptr;
            if (__builtin_expect(v != nullptr, 1)) {
                if (type & RETURN_NUMBER) {
                    if (__builtin_expect(!is_numeric_type(t), 0)) return nls_err_zero(ERROR_INVALID_FLAGS);
                    if (!n) return 4;
                    if (__builtin_expect(n < 4, 0)) return nls_err_zero(ERROR_INSUFFICIENT_BUFFER);
                    DWORD num = parse_w_uint(v, t == 0x01u || t == 0x09u);
                    if (__builtin_expect(!tt_poke<false>((uint32_t *)b, num), 0)) return nls_err_zero(ERROR_INVALID_PARAMETER);
                    return 4;
                }
                size_t len = 0;
                bool ascii = true;
                for (; v[len]; len++) if (v[len] >= 0x80u || len >= 2047u) { ascii = false; break; }
                if (__builtin_expect(ascii, 1)) {
                    if (!n) return (int)len + 1;
                    if (__builtin_expect((size_t)n < len + 1, 0)) {
                        if (tt_touch_write_byte(b) && tt_touch_write_byte(b + n - 1))
                            for (int i = 0; i < n; i++) b[i] = (char)v[i];
                        return nls_err_zero(ERROR_INSUFFICIENT_BUFFER);
                    }
                    if (__builtin_expect(!tt_touch_write_byte(b) || !tt_touch_write_byte(b + len), 0))
                        return nls_err_zero(ERROR_INVALID_PARAMETER);
                    for (size_t i = 0; i <= len; i++) b[i] = (char)v[i];
                    return (int)len + 1;
                }
            }
        }
    }
    return get_locale_info_a_slow(lcid, type, b, n);
}
/* neutral names map to their specific locale unless LOCALE_ALLOW_NEUTRAL_NAMES */
/* a neutral locale's specific one: ICU's likely region, except where Windows picks another (Win11: LANG_ARABIC is
 * ar-SA, "sr" sr-Latn-RS, "zh-Hant"/0x7C04 zh-HK; bug: ar-EG, sr-Cyrl-RS, zh-TW) */
static const tt_nls_locale *specific(const tt_nls_locale *l)
{
    if (!l->neutral) return l;
    if (const tt_nls_locale *cached = l->specific_loc.load(std::memory_order_acquire)) return cached;
    const tt_nls_locale *res = nullptr;
    static const struct { const char16_t *neutral, *specific; } win_default[] = {
        { u"ar", u"ar-SA" }, { u"sr", u"sr-Latn-RS" }, { u"zh-Hant", u"zh-HK" }, { u"iu", u"iu-Latn-CA" },
        { u"tzm", u"tzm-Latn-DZ" }, { u"ti", u"ti-ER" }, { u"ia", u"ia-001" } };
    for (const auto &d : win_default)
        if (ieq(l->name, (const WCHAR *)d.neutral)) { res = tt_nls_from_name((const WCHAR *)d.specific); break; }
    if (!res) {
        WCHAR n[86];
        if (windows_name(l->full(), n, 86)) res = tt_nls_from_name(n);
    }
    if (!res) res = l;
    const_cast<tt_nls_locale *>(l)->specific_loc.store(res, std::memory_order_release);
    return res;
}
static WINAPI __attribute__((noinline, cold)) DWORD locale_name_to_lcid_slow(const WCHAR *name, DWORD flags)
{
    if (name && nls_probe_w(name, -1, nullptr) < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    const tt_nls_locale *l = tt_nls_from_name_any(name);
    if (!l && name) {
        WCHAR norm[100];
        if (normalize_locale_us(name, norm)) l = tt_nls_from_name(norm);
    }
    if (!l && valid_tag(name)) return 0x1000;   /* "xx-XX": LOCALE_CUSTOM_UNSPECIFIED (Win11 26100), also past the cap */
    if (!l) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (l->neutral && !(flags & ALLOW_NEUTRAL)) l = specific(l);
    return l->lcid;
}
static WINAPI TT_NOSP DWORD tt_LocaleNameToLCID(const WCHAR *name, DWORD flags)
{
    if (__builtin_expect(flags & ~ALLOW_NEUTRAL, 0)) return (DWORD)nls_err_zero(ERROR_INVALID_PARAMETER);
    const tt_nls_locale *l = nls_loc_fast(name);
    if (__builtin_expect(l != nullptr, 1)) {
        if (l->neutral && !(flags & ALLOW_NEUTRAL)) l = nls_specific_fast(l);
        if (__builtin_expect(l != nullptr, 1)) return l->lcid;
    }
    return locale_name_to_lcid_slow(name, flags);
}
static WINAPI __attribute__((noinline, cold)) int lcid_to_locale_name_slow(DWORD lcid, WCHAR *b, int n, DWORD flags)
{
    const tt_nls_locale *l = lcid_or_fail(lcid == 0x1000 ? 0x400 : lcid);
    if (!l) return 0;
    if (l->neutral && !(flags & ALLOW_NEUTRAL)) l = specific(l);
    return give_name(l, b, n);
}
static WINAPI TT_NOSP int tt_LCIDToLocaleName(DWORD lcid, WCHAR *b, int n, DWORD flags)
{
    if (__builtin_expect(flags & ~ALLOW_NEUTRAL, 0)) return nls_err_zero(ERROR_INVALID_PARAMETER);
    const tt_nls_locale *l = nls_lcid_fast(lcid == 0x1000 ? 0x400 : lcid);
    if (__builtin_expect(l != nullptr, 1)) {
        if (l->neutral && !(flags & ALLOW_NEUTRAL)) l = nls_specific_fast(l);
        if (__builtin_expect(l != nullptr, 1)) return give_name(l, b, n);
    }
    return lcid_to_locale_name_slow(lcid, b, n, flags);
}
static WINAPI __attribute__((noinline, cold)) int resolve_locale_name_slow(const WCHAR *name, WCHAR *b, int n)
{
    if (name && nls_probe_w(name, -1, nullptr) < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (name && name[0]) {
        static const WCHAR sysdef[] = { '!', 'x', '-', 's', 'y', 's', '-', 'd', 'e', 'f', 'a', 'u', 'l', 't', '-', 'l', 'o', 'c', 'a', 'l', 'e', 0 };
        if (!ieq(name, sysdef)) {
            for (const WCHAR *p = name; *p; p++) {
                WCHAR c = *p;
                bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
                if (!ok) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
            }
        }
    }
    const tt_nls_locale *l = tt_nls_from_name(name);
    if (!l && name && name[0]) {
        /* Try stripping trailing subtags separated by '_' or '-' (e.g. "fr-CH_XX" -> "fr-CH", "en-RR" -> "en") */
        WCHAR tmp[100]; size_t tlen = 0;
        for (; name[tlen] && tlen + 1 < 100; tlen++) tmp[tlen] = name[tlen];
        tmp[tlen] = 0;
        while (tlen > 0 && !l) {
            size_t cut = tlen;
            while (cut > 0 && tmp[cut - 1] != '-' && tmp[cut - 1] != '_') cut--;
            if (cut == 0) break;
            tmp[cut - 1] = 0;
            tlen = cut - 1;
            l = tt_nls_from_name(tmp);
        }
    }
    if (l && l->name[0]) {
        /* ResolveLocaleName strips alternate-sort suffixes ("de-DE_phoneb" -> "de-DE") */
        const WCHAR *us = nullptr;
        for (const WCHAR *p = l->name; *p; p++) if (*p == '_') { us = p; break; }
        if (us) {
            WCHAR base[100]; size_t bl = (size_t)(us - l->name);
            if (bl < 100) {
                memcpy(base, l->name, bl * sizeof(WCHAR));
                base[bl] = 0;
                if (const tt_nls_locale *bl_loc = tt_nls_from_name(base)) l = bl_loc;
            }
        }
    }
    if (!l) {
        if (b && n < 1) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
        if (b && n) {
            WCHAR z = 0;
            if (!tt_poke_copy(b, &z, sizeof z)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        }
        return 1;
    }
    return give_name(specific(l), b, b ? n : 0);
}
static WINAPI TT_NOSP int tt_ResolveLocaleName(const WCHAR *name, WCHAR *b, int n)
{
    const tt_nls_locale *l = nls_loc_fast(name);
    if (__builtin_expect(l != nullptr && !l->transient, 1)) {
        bool has_us = false;
        for (size_t i = 0; l->name[i]; i++) if (l->name[i] == '_') { has_us = true; break; }
        if (__builtin_expect(!has_us, 1)) {
            l = nls_specific_fast(l);
            if (__builtin_expect(l != nullptr, 1)) return give_name(l, b, b ? n : 0);
        }
    }
    return resolve_locale_name_slow(name, b, n);
}
static WINAPI __attribute__((noinline, cold)) DWORD convert_default_locale_slow(DWORD lcid)
{
    const tt_nls_locale *l = tt_nls_from_lcid(lcid);
    if (l && l->neutral) l = specific(l);
    return l ? l->lcid : lcid;
}
static WINAPI TT_NOSP DWORD tt_ConvertDefaultLocale(DWORD lcid)
{
    if (lcid == 0x400 || lcid == 0x800 || lcid == 0 || lcid == 0x1000 /* LOCALE_CUSTOM_UNSPECIFIED, Win10+ */) return nls_user_fast()->lcid;
    if (lcid == 0x005Du) return 0x085Du;   /* LANG_INUKTITUT neutral -> iu-Latn-CA (Win11 26100) */
    return convert_default_locale_slow(lcid);
}

static inline __attribute__((always_inline)) int nls_compare_a_fast(const tt_nls_locale *l, DWORD flags, const char *a, int la, const char *b, int lb)
{
    if (__builtin_expect((flags & SORT_DIGITSASNUMBERS) || (flags & ~COMPARE_FLAGS), 0)) return 0;
    unsigned cp = tt_acp;
    if (!((cp >= 1250 && cp <= 1258) || cp == 65001 || cp == 874 || cp == 932 || cp == 936 || cp == 949 || cp == 950 || cp == 437 || cp == 850)) return 0;
    if (la == 0 && lb == 0) return 2;
    if (la < -1) la = -1;
    if (lb < -1) lb = -1;
    bool std_ord = l->ascii_std_order && !((flags & NORM_LINGUISTIC_CASING) && turkic(l));
    bool ign_sym = (flags & NORM_IGNORESYMBOLS) != 0;
    bool word = !(flags & (SORT_STRINGSORT | NORM_IGNORESYMBOLS));
    bool nocase = (flags & (NORM_IGNORECASE | LINGUISTIC_IGNORECASE)) != 0;
    uintptr_t pa = ~(uintptr_t)0, pb = ~(uintptr_t)0;
    int ia = 0, ib = 0, prim_diff = 0, len_diff = 0, case_diff = 0;
    bool all_eq = true, all_fast = std_ord;
    for (;;) {
        bool ha = (la < 0) ? true : (ia < la);
        bool hb = (lb < 0) ? true : (ib < lb);
        uint8_t ca = 0, cb = 0;
        if (ha) {
            if (__builtin_expect(!nls_peek_a_page(a, ia, pa, ca), 0)) return 0;
            if (la < 0 && ca == 0) ha = false;
        }
        if (hb) {
            if (__builtin_expect(!nls_peek_a_page(b, ib, pb, cb), 0)) return 0;
            if (lb < 0 && cb == 0) hb = false;
        }
        if (!ha && !hb) break;
        if ((ca | cb) >= 0x80u) return 0;
        if (ha != hb) {
            all_eq = false;
            if (!all_fast) return 0;
            uint8_t c = ha ? ca : cb;
            if (!nls_ascii_weight_ok(win_ascii_weight[c], word, ign_sym)) return 0;
            if (!len_diff) len_diff = ha ? 1 : -1;
            if (ha) ia++; else ib++;
            continue;
        }
        if (ca != cb) all_eq = false;
        if (all_fast) {
            uint8_t wa = win_ascii_weight[ca], wb = win_ascii_weight[cb];
            if (!nls_ascii_weight_ok(wa, word, ign_sym) || !nls_ascii_weight_ok(wb, word, ign_sym)) {
                all_fast = false;
                if (!all_eq) return 0;
            } else {
                if (!prim_diff && wa != wb) prim_diff = (wa < wb) ? -1 : 1;
                if (!case_diff && ca != cb) case_diff = (ca > cb) ? -1 : 1;
            }
        } else if (!all_eq) {
            return 0;
        }
        ia++; ib++;
    }
    if (all_eq) return 2;
    if (!all_fast) return 0;
    if (prim_diff) return prim_diff < 0 ? 1 : 3;
    if (len_diff) return len_diff < 0 ? 1 : 3;
    if (!nocase && case_diff) return case_diff < 0 ? 1 : 3;
    return 2;
}
/* Zero-spill UTF-16 case/byterev fast path: returns >0 on completion, -1 to fall back to slow path. */
static inline __attribute__((always_inline)) int nls_lcmap_w_fast(const tt_nls_locale *l, DWORD flags, const WCHAR *s, int sl, WCHAR *d, int dl)
{
    if (__builtin_expect(!s || !sl || dl < 0 || (dl && !d), 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    DWORD f = flags & ~USE_CP_ACP;
    DWORD casef = f & (LCMAP_LOWERCASE | LCMAP_UPPERCASE);
    DWORD base = f & ~(LCMAP_BYTEREV | LCMAP_LOWERCASE | LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING);
    if (__builtin_expect(base != 0 || casef == (LCMAP_LOWERCASE | LCMAP_UPPERCASE) || (!casef && !(f & LCMAP_BYTEREV)), 0))
        return -1;
    bool ling = (f & LCMAP_LINGUISTIC_CASING) != 0;
    if (__builtin_expect(ling && turkic(l), 0)) return -1;
    uintptr_t ps = ~(uintptr_t)0;
    int n = 0;
    bool has_surr = false;
    if (sl < 0) {
        for (;;) {
            if (__builtin_expect(n >= 0x3fffffff, 0)) return -1;
            WCHAR c = 0;
            if (__builtin_expect(!nls_peek_w_page(s, n, ps, c), 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
            if (c >= 0xD800 && c <= 0xDBFF) has_surr = true;
            n++;
            if (c == 0) break;
        }
    } else {
        for (; n < sl; n++) {
            WCHAR c = 0;
            if (__builtin_expect(!nls_peek_w_page(s, n, ps, c), 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
            if (c >= 0xD800 && c <= 0xDBFF) has_surr = true;
        }
    }
    if (__builtin_expect(s == d && (f & LCMAP_BYTEREV), 0)) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
    if (__builtin_expect(has_surr && casef, 0)) return -1;
    if (!dl) return n;
    if (__builtin_expect(dl < n, 0)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (__builtin_expect(s != d && (uintptr_t)d > (uintptr_t)s && (uintptr_t)d < (uintptr_t)(s + n), 0)) return -1;
    bool upper = (casef == LCMAP_UPPERCASE);
    bool byterev = (f & LCMAP_BYTEREV) != 0;
    for (int i = 0; i < n; i++) {
        WCHAR c = s[i];
        if (casef) {
            if (c < 0x80) {
                if (upper ? (c >= 'a' && c <= 'z') : (c >= 'A' && c <= 'Z')) c = (WCHAR)(c ^ 0x20u);
            } else {
                c = ling ? ling_case_unit(upper, c) : case_unit(upper, c);
            }
        }
        if (byterev) c = (WCHAR)((c >> 8) | (c << 8));
        d[i] = c;
    }
    return n;
}
static WINAPI TT_NOSP __attribute__((noinline)) void nls_ascii_case_copy(char *d, const char *s, int n, bool upper)
{
    for (int i = 0; i < n; i++) {
        uint8_t c = (uint8_t)s[i];
        if (upper ? (c >= 'a' && c <= 'z') : (c >= 'A' && c <= 'Z')) c ^= 0x20u;
        d[i] = (char)c;
    }
}
static inline __attribute__((always_inline)) int nls_lcmap_a_fast(const tt_nls_locale *l, DWORD flags, const char *s, int sl, char *d, int dl)
{
    DWORD f = flags & ~USE_CP_ACP;
    DWORD casef = f & (LCMAP_LOWERCASE | LCMAP_UPPERCASE);
    DWORD base = f & ~(LCMAP_LOWERCASE | LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING);
    if (__builtin_expect(base != 0 || casef == 0 || casef == (LCMAP_LOWERCASE | LCMAP_UPPERCASE), 0)) return -1;
    if (__builtin_expect((f & LCMAP_LINGUISTIC_CASING) && turkic(l), 0)) return -1;
    unsigned cp = tt_acp;
    if (!((cp >= 1250 && cp <= 1258) || cp == 65001 || cp == 874 || cp == 932 || cp == 936 || cp == 949 || cp == 950 || cp == 437 || cp == 850)) return -1;
    uintptr_t ps = ~(uintptr_t)0;
    int n = 0;
    if (sl < 0) {
        for (;;) {
            if (__builtin_expect(n >= 0x3fffffff, 0)) return -1;
            uint8_t c = 0;
            if (__builtin_expect(!nls_peek_a_page(s, n, ps, c), 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
            if (c >= 0x80u) return -1;
            n++;
            if (c == 0) break;
        }
    } else {
        for (; n < sl; n++) {
            uint8_t c = 0;
            if (__builtin_expect(!nls_peek_a_page(s, n, ps, c), 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
            if (c >= 0x80u) return -1;
        }
    }
    if (!dl) return n;
    if (__builtin_expect(dl < n, 0)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (__builtin_expect(s != d && (uintptr_t)d > (uintptr_t)s && (uintptr_t)d < (uintptr_t)(s + n), 0)) return -1;
    nls_ascii_case_copy(d, s, n, casef == LCMAP_UPPERCASE);
    return n;
}

static WINAPI __attribute__((noinline, cold)) int compare_ex_slow(const WCHAR *loc, DWORD flags, const WCHAR *a, int la, const WCHAR *b, int lb, void *v, void *r, LPARAM p)
{
    (void)r;
    if (p) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (v) {
        uint32_t sz = 0;
        if (!tt_peek_u32(v, &sz)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (sz != 12 && sz != 32) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    }
    uint16_t u0;
    if (loc && nls_probe_w(loc, -1, nullptr) < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (!a || !b || (la != 0 && !tt_peek_u16(a, &u0)) || (lb != 0 && !tt_peek_u16(b, &u0))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    const tt_nls_locale *l = name_or_transient(loc);   /* the locale before the flags (Win11 26100) */
    return l ? tt_nls_compare(l, flags, a, la, b, lb) : 0;
}
static WINAPI TT_NOSP int tt_CompareStringEx(const WCHAR *loc, DWORD flags, const WCHAR *a, int la, const WCHAR *b, int lb, void *v, void *r, LPARAM p)
{
    (void)r;
    if (__builtin_expect(p != 0, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (__builtin_expect(v != nullptr, 0)) {
        uint32_t sz = 0;
        if (!tt_peek_u32(v, &sz)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (sz != 12 && sz != 32) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    }
    if (__builtin_expect(!a || !b, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    const tt_nls_locale *l = nls_loc_fast(loc);
    if (__builtin_expect(l != nullptr, 1)) {
        int res = nls_compare_w_fast(l, flags, a, la, b, lb);
        if (__builtin_expect(res != 0, 1)) return res;
    }
    return compare_ex_slow(loc, flags, a, la, b, lb, v, r, p);
}
static WINAPI __attribute__((noinline, cold)) int compare_w_slow(DWORD lcid, DWORD flags, const WCHAR *a, int la, const WCHAR *b, int lb)
{
    uint16_t u0;
    if (!a || !b || (la != 0 && !tt_peek_u16(a, &u0)) || (lb != 0 && !tt_peek_u16(b, &u0))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (!validate_compare(flags)) return 0;
    const tt_nls_locale *l = lcid_or_fail(lcid);
    return l ? tt_nls_compare(l, flags, a, la, b, lb) : 0;
}
static WINAPI TT_NOSP int tt_CompareStringW(DWORD lcid, DWORD flags, const WCHAR *a, int la, const WCHAR *b, int lb)
{
    if (__builtin_expect(!a || !b, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    const tt_nls_locale *l = nls_lcid_fast(lcid);
    if (__builtin_expect(l != nullptr, 1)) {
        int res = nls_compare_w_fast(l, flags, a, la, b, lb);
        if (__builtin_expect(res != 0, 1)) return res;
    }
    return compare_w_slow(lcid, flags, a, la, b, lb);
}
/* an A function's string in code page cp (the locale's, see locale_acp) */
namespace {
struct wide_tmp {
    WCHAR sbuf[256]; std::vector<WCHAR> heap; WCHAR *p = nullptr; int n = 0; bool oom = false;
    bool set(const char *s, int len, unsigned cp, bool include_nul = false) {
        oom = false;
        int r = nls_probe_a(s, len < 0 ? -1 : len);
        if (r < 0) return false;
        len = (len < 0 && include_nul) ? r + 1 : r;
        int need = tt_mb_to_utf16(cp, s, len, nullptr, 0);
        if (need < 0) return false;
        if (need <= 256) {
            p = sbuf;
        } else {
            size_t want = (size_t)need + 1;
            if (!tt::try_vec_grow(heap, want)) { oom = true; return false; }
            heap.resize(want);
            p = heap.data();
        }
        n = len ? tt_mb_to_utf16(cp, s, len, p, need) : 0;
        return n >= 0;
    }
};
}
static WINAPI __attribute__((noinline, cold)) int compare_a_slow(DWORD lcid, DWORD flags, const char *a, int la, const char *b, int lb)
{
    if ((flags & SORT_DIGITSASNUMBERS) || !validate_compare(flags)) {
        if (flags & SORT_DIGITSASNUMBERS) tt_set_last_error(ERROR_INVALID_FLAGS);
        return 0;
    }
    if (!a || !b) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    const tt_nls_locale *l = lcid_or_fail(lcid);
    if (!l) return 0;
    wide_tmp wa, wb;
    unsigned cp = locale_acp(l, flags);
    if (!wa.set(a, la, cp) || !wb.set(b, lb, cp)) { tt_set_last_error((wa.oom || wb.oom) ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return 0; }
    return tt_nls_compare(l, flags, wa.p, wa.n, wb.p, wb.n);
}
static WINAPI TT_NOSP int tt_CompareStringA(DWORD lcid, DWORD flags, const char *a, int la, const char *b, int lb)
{
    if (__builtin_expect((flags & SORT_DIGITSASNUMBERS) || (flags & ~COMPARE_FLAGS), 0)) {
        tt_set_last_error(ERROR_INVALID_FLAGS);
        return 0;
    }
    if (__builtin_expect(!a || !b, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    const tt_nls_locale *l = nls_lcid_fast(lcid);
    if (__builtin_expect(l != nullptr, 1)) {
        int res = nls_compare_a_fast(l, flags, a, la, b, lb);
        if (__builtin_expect(res != 0, 1)) return res;
    }
    return compare_a_slow(lcid, flags, a, la, b, lb);
}
static WINAPI __attribute__((noinline, cold)) int lcmap_ex_slow(const WCHAR *loc, DWORD flags, const WCHAR *s, int sl, WCHAR *d, int dl, void *v, void *r, LPARAM p)
{
    (void)r;
    /* Win11 26100: non-zero sortHandle is rejected when an explicit locale name is given, ignored for LOCALE_NAME_USER_DEFAULT (NULL) */
    if (loc && p) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (v) {
        uint32_t sz = 0;
        if (!tt_peek_u32(v, &sz)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (sz != 12 && sz != 32) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    }
    /* Windows 11: kana and width mappings are locale-independent and accept any locale name */
    if (loc && nls_probe_w(loc, -1, nullptr) < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    constexpr DWORD kana_width = LCMAP_HIRAGANA | LCMAP_KATAKANA | LCMAP_HALFWIDTH | LCMAP_FULLWIDTH;
    const tt_nls_locale *l = tt_nls_from_name(loc);
    if (!l) l = from_bcp47_transient(loc);
    if (!l && flags && !(flags & ~kana_width)) l = tt_nls_invariant();
    if (!l) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return lcmap(l, flags, s, sl, d, dl);
}
static WINAPI TT_NOSP int tt_LCMapStringEx(const WCHAR *loc, DWORD flags, const WCHAR *s, int sl, WCHAR *d, int dl, void *v, void *r, LPARAM p)
{
    (void)r;
    if (__builtin_expect(loc && p, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (__builtin_expect(v != nullptr, 0)) {
        uint32_t sz = 0;
        if (!tt_peek_u32(v, &sz)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (sz != 12 && sz != 32) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    }
    const tt_nls_locale *l = nls_loc_fast(loc);
    if (__builtin_expect(l != nullptr, 1)) {
        int res = nls_lcmap_w_fast(l, flags, s, sl, d, dl);
        if (__builtin_expect(res >= 0, 1)) return res;
    }
    return lcmap_ex_slow(loc, flags, s, sl, d, dl, v, r, p);
}
static WINAPI __attribute__((noinline, cold)) int lcmap_w_slow(DWORD lcid, DWORD flags, const WCHAR *s, int sl, WCHAR *d, int dl)
{
    const tt_nls_locale *l = lcid_or_fail(lcid);
    return l ? lcmap(l, flags, s, sl, d, dl) : 0;
}
static WINAPI TT_NOSP int tt_LCMapStringW(DWORD lcid, DWORD flags, const WCHAR *s, int sl, WCHAR *d, int dl)
{
    const tt_nls_locale *l = nls_lcid_fast(lcid);
    if (__builtin_expect(l != nullptr, 1)) {
        int res = nls_lcmap_w_fast(l, flags, s, sl, d, dl);
        if (__builtin_expect(res >= 0, 1)) return res;
    }
    return lcmap_w_slow(lcid, flags, s, sl, d, dl);
}
static WINAPI __attribute__((noinline, cold)) int lcmap_a_slow(DWORD lcid, DWORD flags, const char *s, int sl, char *d, int dl)
{
    if (!s || !sl || dl < 0 || (dl && !d)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if ((flags & (LCMAP_LOWERCASE | LCMAP_UPPERCASE)) == (LCMAP_LOWERCASE | LCMAP_UPPERCASE)) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
    const tt_nls_locale *l = lcid_or_fail(lcid);
    if (!l) return 0;
    if (dl && s == d && (flags & LCMAP_SORTKEY)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    wide_tmp w;
    unsigned cp = locale_acp(l, flags);
    if (!w.set(s, sl, cp, true)) { tt_set_last_error(w.oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return 0; }
    if (flags & LCMAP_SORTKEY) return lcmap(l, flags, w.p, w.n, (WCHAR *)d, dl);
    WCHAR ostack[256];
    std::vector<WCHAR> oheap;
    WCHAR *op = ostack;
    int n = lcmap(l, flags, w.p, w.n, ostack, 256);
    if (!n) {
        if (tt_get_last_error() != ERROR_INSUFFICIENT_BUFFER) return 0;
        n = lcmap(l, flags, w.p, w.n, nullptr, 0);
        if (!n) return 0;
        if (!tt::try_vec_grow(oheap, (size_t)n)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        oheap.resize((size_t)n);
        op = oheap.data();
        if (!lcmap(l, flags, w.p, w.n, op, n)) return 0;
    }
    char astack[512];
    int an = tt_utf16_to_mb(cp, op, n, astack, (int)sizeof astack);
    if (an > 0) {
        if (!dl) return an;
        if (dl < an) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
        if (!tt_poke_copy(d, astack, (size_t)an)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        return an;
    }
    an = tt_utf16_to_mb(cp, op, n, nullptr, 0);
    if (!dl) return an;
    if (dl < an) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (!tt_mem_writable(d, (size_t)an)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return tt_utf16_to_mb(cp, op, n, d, dl);
}
static WINAPI TT_NOSP int tt_LCMapStringA(DWORD lcid, DWORD flags, const char *s, int sl, char *d, int dl)
{
    if (__builtin_expect(!s || !sl || dl < 0 || (dl && !d), 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (__builtin_expect((flags & (LCMAP_LOWERCASE | LCMAP_UPPERCASE)) == (LCMAP_LOWERCASE | LCMAP_UPPERCASE), 0)) {
        tt_set_last_error(ERROR_INVALID_FLAGS);
        return 0;
    }
    const tt_nls_locale *l = nls_lcid_fast(lcid);
    if (__builtin_expect(l != nullptr, 1)) {
        int res = nls_lcmap_a_fast(l, flags, s, sl, d, dl);
        if (__builtin_expect(res >= 0, 1)) return res;
    }
    return lcmap_a_slow(lcid, flags, s, sl, d, dl);
}

/* lstrcmp: CompareString in the thread locale (word sort); NULL sorts first; unreadable pointers return 0 (SEH-safe on Windows) */
static WINAPI __attribute__((noinline, cold)) int lstrcmp_w_slow(const WCHAR *a, const WCHAR *b, DWORD flags)
{
    DWORD lcid = tt_GetThreadLocale();
    const tt_nls_locale *l = tt_nls_from_lcid(lcid ? lcid : 0x400);
    if (!l) l = tt_nls_user();
    int r = tt_nls_compare(l, flags, a, -1, b, -1);
    return r ? r - 2 : 0;
}
static WINAPI __attribute__((noinline)) TT_NOSP int lstrcmp_w(const WCHAR *a, const WCHAR *b, DWORD flags)
{
    if (__builtin_expect(!a || !b, 0)) return a ? 1 : b ? -1 : 0;
    DWORD lcid = tt_GetThreadLocale();
    const tt_nls_locale *l = nls_lcid_fast(lcid ? lcid : 0x400);
    if (__builtin_expect(l != nullptr, 1)) {
        int r = nls_compare_w_fast(l, flags, a, -1, b, -1);
        if (__builtin_expect(r != 0, 1)) return r - 2;
    }
    return lstrcmp_w_slow(a, b, flags);
}
static WINAPI __attribute__((noinline, cold)) int lstrcmp_a_slow(const char *a, const char *b, DWORD flags)
{
    wide_tmp wa, wb;
    if (!wa.set(a, -1, tt_acp) || !wb.set(b, -1, tt_acp)) return 0;   /* lstrcmpA: LOCALE_USE_CP_ACP */
    DWORD lcid = tt_GetThreadLocale();
    const tt_nls_locale *l = tt_nls_from_lcid(lcid ? lcid : 0x400);
    if (!l) l = tt_nls_user();
    int r = tt_nls_compare(l, flags, wa.p, wa.n, wb.p, wb.n);
    return r ? r - 2 : 0;
}
static WINAPI __attribute__((noinline)) TT_NOSP int lstrcmp_a(const char *a, const char *b, DWORD flags)
{
    if (__builtin_expect(!a || !b, 0)) return a ? 1 : b ? -1 : 0;
    DWORD lcid = tt_GetThreadLocale();
    const tt_nls_locale *l = nls_lcid_fast(lcid ? lcid : 0x400);
    if (__builtin_expect(l != nullptr, 1)) {
        int r = nls_compare_a_fast(l, flags | USE_CP_ACP, a, -1, b, -1);
        if (__builtin_expect(r != 0, 1)) return r - 2;
    }
    return lstrcmp_a_slow(a, b, flags);
}
static WINAPI TT_NOSP int tt_lstrcmpW(const WCHAR *a, const WCHAR *b) { return lstrcmp_w(a, b, 0); }
static WINAPI TT_NOSP int tt_lstrcmpiW(const WCHAR *a, const WCHAR *b) { return lstrcmp_w(a, b, NORM_IGNORECASE); }
static WINAPI TT_NOSP int tt_lstrcmpA(const char *a, const char *b) { return lstrcmp_a(a, b, 0); }
static WINAPI TT_NOSP int tt_lstrcmpiA(const char *a, const char *b) { return lstrcmp_a(a, b, NORM_IGNORECASE); }

/* FindNLSString: linguistic substring search (ASCII fast path + cached per-thread ICU UStringSearch) */
static WINAPI __attribute__((noinline, cold)) int nls_find_err(DWORD err)
{
    tt_set_last_error(err);
    return -1;
}
/* Zero-spill page-safe printable-ASCII FindNLSString fast path: returns >= -1 on completion/error, -2 to fall back to ICU. */
static inline __attribute__((always_inline)) int nls_find_w_fast(const tt_nls_locale *l, DWORD flags, const WCHAR *src, int sl, const WCHAR *val, int vl, int *found)
{
    constexpr DWORD STARTS = 0x100000, ENDS = 0x200000, FROMSTART = 0x400000, FROMEND = 0x800000;
    DWORD mode = flags & (STARTS | ENDS | FROMSTART | FROMEND);
    if (__builtin_expect(!src || !val || !sl || sl < -1 || vl < -1, 0)) return nls_find_err(ERROR_INVALID_PARAMETER);
    if (__builtin_expect((mode & (mode - 1)) || (flags & ~(COMPARE_FLAGS | STARTS | ENDS | FROMSTART | FROMEND)), 0))
        return nls_find_err(ERROR_INVALID_FLAGS);
    DWORD cflags = flags & ~(STARTS | ENDS | FROMSTART | FROMEND);
    if (cflags & ~(NORM_IGNORECASE | LINGUISTIC_IGNORECASE | SORT_STRINGSORT | NORM_LINGUISTIC_CASING | USE_CP_ACP)) return -2;
    if (!l->ascii_std_order || ((cflags & NORM_LINGUISTIC_CASING) && turkic(l))) return -2;
    uintptr_t ps = ~(uintptr_t)0, pv = ~(uintptr_t)0;
    int s_len = 0, v_len = 0;
    if (sl < 0) {
        for (;;) {
            if (__builtin_expect(s_len >= 0x3fffffff, 0)) return -2;
            WCHAR c = 0;
            if (__builtin_expect(!nls_peek_w_page(src, s_len, ps, c), 0)) return nls_find_err(ERROR_INVALID_PARAMETER);
            if (!c) break;
            if (c < 0x20u || c > 0x7Eu) return -2;
            s_len++;
        }
    } else {
        for (; s_len < sl; s_len++) {
            WCHAR c = 0;
            if (__builtin_expect(!nls_peek_w_page(src, s_len, ps, c), 0)) return nls_find_err(ERROR_INVALID_PARAMETER);
            if (c < 0x20u || c > 0x7Eu) return -2;
        }
    }
    if (vl < 0) {
        for (;;) {
            if (__builtin_expect(v_len >= 0x3fffffff, 0)) return -2;
            WCHAR c = 0;
            if (__builtin_expect(!nls_peek_w_page(val, v_len, pv, c), 0)) return nls_find_err(ERROR_INVALID_PARAMETER);
            if (!c) break;
            if (c < 0x20u || c > 0x7Eu) return -2;
            v_len++;
        }
    } else {
        for (; v_len < vl; v_len++) {
            WCHAR c = 0;
            if (__builtin_expect(!nls_peek_w_page(val, v_len, pv, c), 0)) return nls_find_err(ERROR_INVALID_PARAMETER);
            if (c < 0x20u || c > 0x7Eu) return -2;
        }
    }
    if (v_len == 0) {
        if (found && !tt_poke<false>((uint32_t *)found, 0u)) return nls_find_err(ERROR_INVALID_PARAMETER);
        return (mode == ENDS || mode == FROMEND) ? s_len : 0;
    }
    if (s_len == 0 || v_len > s_len) return nls_find_err(0);
    bool nocase = (cflags & (NORM_IGNORECASE | LINGUISTIC_IGNORECASE)) != 0;
    int start_i = 0, end_i = s_len - v_len, step = 1;
    if (mode == STARTS) { end_i = 0; }
    else if (mode == ENDS) { start_i = s_len - v_len; }
    else if (mode == FROMEND) { start_i = s_len - v_len; end_i = 0; step = -1; }
    WCHAR v0 = val[0];
    WCHAR v0_lo = (nocase && v0 >= 'A' && v0 <= 'Z') ? (WCHAR)(v0 | 0x20u) : v0;
    for (int i = start_i; ; i += step) {
        WCHAR sc = src[i];
        WCHAR sc_lo = (nocase && sc >= 'A' && sc <= 'Z') ? (WCHAR)(sc | 0x20u) : sc;
        if (sc_lo == v0_lo) {
            int j = 1;
            for (; j < v_len; j++) {
                WCHAR a = src[i + j], b = val[j];
                if (a != b) {
                    if (!nocase) break;
                    if (a >= 'A' && a <= 'Z') a = (WCHAR)(a | 0x20u);
                    if (b >= 'A' && b <= 'Z') b = (WCHAR)(b | 0x20u);
                    if (a != b) break;
                }
            }
            if (j == v_len) {
                if (found && !tt_poke<false>((uint32_t *)found, (uint32_t)v_len)) return nls_find_err(ERROR_INVALID_PARAMETER);
                return i;
            }
        }
        if (i == end_i) break;
    }
    return nls_find_err(0);
}
static int find_nls(const tt_nls_locale *l, DWORD flags, const WCHAR *src, int sl, const WCHAR *val, int vl, int *found)
{
    constexpr DWORD STARTS = 0x100000, ENDS = 0x200000, FROMSTART = 0x400000, FROMEND = 0x800000;
    DWORD mode = flags & (STARTS | ENDS | FROMSTART | FROMEND);
    if (!src || !val || !sl || sl < -1 || vl < -1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return -1; }
    if ((mode & (mode - 1)) || (flags & ~(COMPARE_FLAGS | STARTS | ENDS | FROMSTART | FROMEND))) { tt_set_last_error(ERROR_INVALID_FLAGS); return -1; }
    bool ts = false, tv = false;
    int rsl = nls_probe_w(src, sl < 0 ? -1 : sl, &ts);
    int rvl = nls_probe_w(val, vl < 0 ? -1 : vl, &tv);
    if (rsl < 0 || ts || rvl < 0 || tv) { tt_set_last_error(ERROR_INVALID_PARAMETER); return -1; }
    sl = rsl;
    vl = rvl;
    bool native;
    /* Windows FindNLSString(Ex) treats hyphens/apostrophes as significant (string sort) unless NORM_IGNORESYMBOLS */
    DWORD cflags = flags | ((flags & NORM_IGNORESYMBOLS) ? 0u : SORT_STRINGSORT);
    UCollator *c = collator(l, cflags, &native);
    if (!c) { tt_set_last_error(ERROR_INVALID_PARAMETER); return -1; }
    /* an empty or all-ignorable search value matches the empty prefix/suffix without touching LastError */
    bool has_alnum = false;
    for (int i = 0; i < vl; i++) if (nls_is_ascii_alnum(val[i])) { has_alnum = true; break; }
    if (vl == 0 || (!has_alnum && ucol_strcoll(c, U(src), 0, U(val), vl) == UCOL_EQUAL)) {
        if (found && !tt_poke<false>((uint32_t *)found, 0u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return -1; }
        return (mode == ENDS || mode == FROMEND) ? sl : 0;
    }
    if (sl == 0) { tt_set_last_error(0); return -1; }   /* (-1 lengths of empty strings) ICU searches no empty text */
    NlsThreadIcuCache *tc = nls_thread_icu_cache();
    UErrorCode e = U_ZERO_ERROR;
    UStringSearch *ss = nullptr;
    bool owned = false;
    if (tc && tc->search && tc->search_coll == c) {
        ss = tc->search;
        usearch_setPattern(ss, U(val), vl, &e);
        if (U_SUCCESS(e)) usearch_setText(ss, U(src), sl, &e);
        if (U_FAILURE(e)) {
            usearch_close(tc->search);
            tc->search = nullptr;
            tc->search_coll = nullptr;
            ss = nullptr;
            e = U_ZERO_ERROR;
        }
    }
    if (!ss) {
        ss = usearch_openFromCollator(U(val), vl, U(src), sl, c, nullptr, &e);
        if (U_FAILURE(e) || !ss) { tt_set_last_error(ERROR_INVALID_PARAMETER); return -1; }
        if (tc) {
            if (tc->search) usearch_close(tc->search);
            tc->search = ss;
            tc->search_coll = c;
        } else {
            owned = true;
        }
    }
    int32_t res = -1, mlen = 0;
    if (mode == STARTS || mode == ENDS) {
        if (mode == STARTS) {
            int32_t at = usearch_first(ss, &e);
            if (U_SUCCESS(e) && at == 0) {
                res = 0;
                mlen = usearch_getMatchedLength(ss);
            } else if (U_SUCCESS(e) && at > 0 && ucol_strcoll(c, U(src), at, U(src), 0) == UCOL_EQUAL) {
                res = 0;
                mlen = at + usearch_getMatchedLength(ss);
            }
        } else {
            int32_t at = usearch_last(ss, &e);
            if (U_SUCCESS(e) && at >= 0) {
                int32_t len = usearch_getMatchedLength(ss);
                if (at + len == sl) {
                    res = at;
                    mlen = len;
                } else if (at + len < sl && ucol_strcoll(c, U(src + at + len), sl - (at + len), U(src), 0) == UCOL_EQUAL) {
                    res = at;
                    mlen = sl - at;
                }
            }
        }
    } else {
        int32_t at = mode == FROMEND ? usearch_last(ss, &e) : usearch_first(ss, &e);
        if (U_SUCCESS(e) && at >= 0) {
            res = at;
            mlen = usearch_getMatchedLength(ss);
        }
    }
    if (owned) usearch_close(ss);
    if (res < 0 || U_FAILURE(e)) { tt_set_last_error(0); return -1; }
    if (found && !tt_poke<false>((uint32_t *)found, (uint32_t)mlen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return -1; }
    return res;
}
static WINAPI __attribute__((noinline, cold)) int find_nls_ex_slow(const WCHAR *loc, DWORD flags, const WCHAR *src, int sl, const WCHAR *val, int vl, int *found, void *v, void *r, LPARAM p)
{
    (void)r;
    if (p) { tt_set_last_error(ERROR_INVALID_PARAMETER); return -1; }
    if (v) {
        uint32_t sz = 0;
        if (!tt_peek_u32(v, &sz)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return -1; }
        if (sz != 12 && sz != 32) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return -1; }
    }
    if (loc && nls_probe_w(loc, -1, nullptr) < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return -1; }
    uint16_t u0;
    if (!src || !val || !tt_peek_u16(src, &u0) || (vl != 0 && !tt_peek_u16(val, &u0))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return -1;
    }
    const tt_nls_locale *l = name_or_transient(loc);
    return l ? find_nls(l, flags, src, sl, val, vl, found) : -1;
}
static WINAPI TT_NOSP int tt_FindNLSStringEx(const WCHAR *loc, DWORD flags, const WCHAR *src, int sl, const WCHAR *val, int vl, int *found, void *v, void *r, LPARAM p)
{
    (void)r;
    if (__builtin_expect(p != 0, 0)) return nls_find_err(ERROR_INVALID_PARAMETER);
    if (__builtin_expect(v != nullptr, 0)) {
        uint32_t sz = 0;
        if (!tt_peek_u32(v, &sz)) return nls_find_err(ERROR_INVALID_PARAMETER);
        if (sz != 12 && sz != 32) return nls_find_err(ERROR_INSUFFICIENT_BUFFER);
    }
    const tt_nls_locale *l = nls_loc_fast(loc);
    if (__builtin_expect(l != nullptr, 1)) {
        int res = nls_find_w_fast(l, flags, src, sl, val, vl, found);
        if (__builtin_expect(res != -2, 1)) return res;
    }
    return find_nls_ex_slow(loc, flags, src, sl, val, vl, found, v, r, p);
}
static WINAPI __attribute__((noinline, cold)) int find_nls_slow(DWORD lcid, DWORD flags, const WCHAR *src, int sl, const WCHAR *val, int vl, int *found)
{
    const tt_nls_locale *l = lcid_or_fail(lcid);
    return l ? find_nls(l, flags, src, sl, val, vl, found) : -1;
}
static WINAPI TT_NOSP int tt_FindNLSString(DWORD lcid, DWORD flags, const WCHAR *src, int sl, const WCHAR *val, int vl, int *found)
{
    const tt_nls_locale *l = nls_lcid_fast(lcid);
    if (__builtin_expect(l != nullptr, 1)) {
        int res = nls_find_w_fast(l, flags, src, sl, val, vl, found);
        if (__builtin_expect(res != -2, 1)) return res;
    }
    return find_nls_slow(lcid, flags, src, sl, val, vl, found);
}

/* NLS versions: the ICU collation version of the locale */
struct NLSVERSIONINFOEX_ { DWORD dwNLSVersionInfoSize, dwNLSVersion, dwDefinedVersion, dwEffectiveId; BYTE guidCustomVersion[16]; };
static void nls_version_fill(const tt_nls_locale *l, DWORD sz, NLSVERSIONINFOEX_ &out)
{
    bool native;
    UCollator *c = collator(l, 0, &native);
    UVersionInfo ver = { 0 };
    if (c) ucol_getVersion(c, ver);
    /* Put shared UCA/ICU version in upper 24 bits and locale tailoring byte ver[2] in the low byte
     * so IsValidNLSVersion matches (dwNLSVersion & ~0xFFu) across locales (Win11 26100). */
    DWORD packed = (DWORD)ver[0] << 24 | (DWORD)ver[1] << 16 | (DWORD)ver[3] << 8 | ver[2];
    out = {};
    out.dwNLSVersionInfoSize = sz;
    out.dwNLSVersion = packed;
    out.dwDefinedVersion = packed;
    if (sz >= sizeof out) {
        const tt_nls_locale *eff = l->neutral ? specific(l) : l;
        out.dwEffectiveId = eff->lcid;
        /* Windows NLS sort GUID: { sort_id, 0x57ee, 0x1e5c, {0x00,0xb4,0xd0,0x00,0x0b,0xb1,0xe1,0x1e} } */
        static const BYTE nls_guid_tail[12] = { 0xEE, 0x57, 0x5C, 0x1E, 0x00, 0xB4, 0xD0, 0x00, 0x0B, 0xB1, 0xE1, 0x1E };
        DWORD sort_id = 1;
        WORD primary = (WORD)(eff->lcid & 0x3FFu);
        if (primary == 0x0C /* LANG_FRENCH */) sort_id = 3;
        else if (primary == 0x11 /* LANG_JAPANESE */) sort_id = 0x46;
        memcpy(out.guidCustomVersion, &sort_id, 4);
        memcpy(out.guidCustomVersion + 4, nls_guid_tail, 12);
    }
}
static BOOL nls_version(const tt_nls_locale *l, DWORD func, NLSVERSIONINFOEX_ *v)
{
    if (!v) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    uint32_t sz = 0;
    if (!tt_peek_u32(v, &sz)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (sz != 12 && sz != sizeof *v) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(v, sz)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (func != 1 /* COMPARE_STRING */) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    NLSVERSIONINFOEX_ out;
    nls_version_fill(l, sz, out);
    if (!tt_poke_copy(v, &out, sz)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetNLSVersionEx(DWORD func, const WCHAR *loc, NLSVERSIONINFOEX_ *v)
{
    const tt_nls_locale *l = name_or_transient(loc);
    return l && nls_version(l, func, v);
}
static WINAPI BOOL tt_GetNLSVersion(DWORD func, DWORD lcid, NLSVERSIONINFOEX_ *v)
{
    const tt_nls_locale *l = lcid_or_fail(lcid);
    return l && nls_version(l, func, v);
}
static WINAPI DWORD tt_IsValidNLSVersion(DWORD func, const WCHAR *loc, NLSVERSIONINFOEX_ *v)
{
    uint16_t u0;
    if (loc && !tt_peek_u16(loc, &u0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    const tt_nls_locale *l = tt_nls_from_name(loc);
    if (!l || !v || func != 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    uint32_t sz = 0;
    if (!tt_peek_u32(v, &sz) || sz < 12 || sz > sizeof(NLSVERSIONINFOEX_)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    NLSVERSIONINFOEX_ in{};
    if (!tt_peek_copy(&in, v, sz)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    NLSVERSIONINFOEX_ mine;
    nls_version_fill(l, sizeof mine, mine);
    if ((in.dwNLSVersion & ~0xFFu) != (mine.dwNLSVersion & ~0xFFu)) { tt_set_last_error(0); return 0; }
    if (sz >= sizeof(NLSVERSIONINFOEX_)) {
        static const BYTE z[16] = {};
        static const BYTE def[16] = { 1, 0, 0, 0, 0xEE, 0x57, 0x5C, 0x1E, 0x00, 0xB4, 0xD0, 0x00, 0x0B, 0xB1, 0xE1, 0x1E };
        if (memcmp(in.guidCustomVersion, z, 16) != 0 &&
            memcmp(in.guidCustomVersion, def, 16) != 0 &&
            memcmp(in.guidCustomVersion, mine.guidCustomVersion, 16) != 0) {
            tt_set_last_error(0);
            return 0;
        }
    }
    return 1;
}
/* every code point assigned, no unpaired surrogate */
static WINAPI __attribute__((noinline, cold)) BOOL nls_cp_defined(UChar32 c)
{
    return (u_isdefined(c) && u_charType(c) != U_PRIVATE_USE_CHAR) ? TRUE : FALSE;
}
static WINAPI __attribute__((noinline, cold)) BOOL is_nls_defined_slow_len(const WCHAR *s, int n, size_t *len_out)
{
    if (n < 0) return tt_safe_cwcsnlen(s, (size_t)INT32_MAX, len_out) ? TRUE : FALSE;
    size_t len = (size_t)n, bytes = 0;
    if (!tt::checked_mul(len, sizeof(WCHAR), &bytes) || !tt_mem_readable(s, bytes)) return FALSE;
    *len_out = len;
    return TRUE;
}
static WINAPI BOOL tt_IsNLSDefinedString(DWORD func, DWORD flags, void *ver, const WCHAR *s, int n)
{
    if (func != 1 || flags) return nls_err_zero(ERROR_INVALID_FLAGS);
    if (ver) {
        uint32_t sz = 0;
        if (!tt_peek_u32(ver, &sz)) return nls_err_zero(ERROR_INVALID_PARAMETER);
        if (sz < 12 || sz > sizeof(NLSVERSIONINFOEX_)) return nls_err_zero(ERROR_INSUFFICIENT_BUFFER);
    }
    if (!s || !n) return nls_err_zero(ERROR_INVALID_PARAMETER);
    size_t len = 0;
    if (!is_nls_defined_slow_len(s, n, &len)) return nls_err_zero(ERROR_INVALID_PARAMETER);
    bool have_lead = false;
    WCHAR lead = 0;
    size_t pos = 0;
    WCHAR buf[256];
    while (pos < len) {
        size_t take = len - pos;
        if (take > 256) take = 256;
        if (!tt_peek_copy(buf, s + pos, take * sizeof(WCHAR))) return nls_err_zero(ERROR_INVALID_PARAMETER);
        for (size_t i = 0; i < take; i++) {
            WCHAR w = buf[i];
            if (have_lead) {
                if (!U16_IS_TRAIL(w)) return FALSE;
                UChar32 c = U16_GET_SUPPLEMENTARY(lead, w);
                have_lead = false;
                if (!nls_cp_defined(c)) return FALSE;
            } else if (__builtin_expect(w < 0x80u, 1)) {
                continue;
            } else if (U16_IS_LEAD(w)) {
                lead = w;
                have_lead = true;
            } else if (U16_IS_TRAIL(w)) {
                return FALSE;
            } else if (!nls_cp_defined((UChar32)w)) {
                return FALSE;
            }
        }
        pos += take;
    }
    return have_lead ? FALSE : TRUE;
}

/* the locales ICU has, in the order of its names; the list is made once (19 million instructions, nothrow flat array) */
struct listed_locale { const tt_nls_locale *l; bool region; };
struct listed_vec {
    listed_locale *items;
    size_t count;
    const listed_locale *begin() const { return items; }
    const listed_locale *end() const { return items + count; }
};
static std::atomic<listed_vec *> locale_list;
static const listed_vec &listed_locales()
{
    if (auto *v = locale_list.load(std::memory_order_acquire)) return *v;
    static const listed_vec empty = { nullptr, 0 };
    const auto &av = available();
    if (!av.count) return empty;
    auto *v = (listed_vec *)malloc(sizeof(listed_vec));
    auto *items = (listed_locale *)malloc(av.count * sizeof(listed_locale));
    if (!v || !items) { free(v); free(items); return empty; }
    size_t cnt = 0;
    for (const char *id : av) {
        if (strchr(id, '@')) continue;
        char region[16]; UErrorCode e = U_ZERO_ERROR;
        uloc_getCountry(id, region, sizeof region, &e);
        WCHAR n[86];
        if (!windows_name(id, n, 86)) continue;
        if (const tt_nls_locale *l = tt_nls_from_name(n)) items[cnt++] = { l, region[0] != 0 };
    }
    v->items = items;
    v->count = cnt;
    listed_vec *was = nullptr;
    if (!locale_list.compare_exchange_strong(was, v, std::memory_order_acq_rel)) { free(items); free(v); return *was; }
    return *v;
}
static void each_locale(bool neutrals, bool specifics, bool (*fn)(const tt_nls_locale *, void *), void *ctx)
{
    for (const listed_locale &e : listed_locales())
        if ((e.region ? specifics : neutrals) && !fn(e.l, ctx)) return;
}
typedef BOOL (WINAPI *LOCALE_ENUMPROCW_)(WCHAR *);
typedef BOOL (WINAPI *LOCALE_ENUMPROCA_)(char *);
typedef BOOL (WINAPI *LOCALE_ENUMPROCEX_)(WCHAR *, DWORD, LPARAM);
/* Windows' alternate sort orders (SORTIDFROMLCID != 0, MS-LCID); listed when ICU has the collation */
const DWORD alt_sort_lcids[] = { 0x10407, 0x1040E, 0x10437, 0x20804, 0x21004, 0x21404, 0x30404, 0x40404, 0x40411,
                                 0x40C04, 0x41404, 0x50804, 0x51004 };
/* EnumSystemLocalesA/W: LCID_INSTALLED 1 / LCID_SUPPORTED 2 (or 0) list the default sorts, LCID_ALTERNATE_SORTS 4
 * the alternate ones, both bits both (Win11; bug: 0 and 5/6 failed with ERROR_INVALID_FLAGS, 4 listed default sorts) */
struct LcidSeen { DWORD *p; size_t n, cap; };
static void lcid_seen_free(void *x)
{
    auto *s = (LcidSeen *)x;
    if (!s) return;
    free(s->p);
    free(s);
}
template <class F> static BOOL enum_lcids(bool proc, DWORD flags, F fn)
{
    if (!proc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if ((flags & ~7u) || (flags & 3) == 3) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    struct C { F *fn; LcidSeen *seen; bool stop, oom; } c = { &fn, nullptr, false, false };
    if (flags != 4) {
        c.seen = (LcidSeen *)calloc(1, sizeof(LcidSeen));
        if (!c.seen) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        tt::UnwindUndo seen_u(c.seen, lcid_seen_free);
        each_locale(false, true, [](const tt_nls_locale *l, void *x) -> bool {
            C *c = (C *)x;
            if (l->lcid == 0x1000) return true;
            LcidSeen *s = c->seen;
            for (size_t i = 0; i < s->n; i++) if (s->p[i] == l->lcid) return true;
            if (s->n == s->cap) {
                size_t nc = s->cap ? s->cap * 2 : 64;
                if (nc < s->n || nc > SIZE_MAX / sizeof(DWORD)) { c->oom = true; c->stop = true; return false; }
                DWORD *np = (DWORD *)realloc(s->p, nc * sizeof(DWORD));
                if (!np) { c->oom = true; c->stop = true; return false; }
                s->p = np;
                s->cap = nc;
            }
            s->p[s->n++] = l->lcid;
            c->stop = !(*c->fn)(l->lcid);
            return !c->stop;
        }, &c);
        seen_u.end();
        lcid_seen_free(c.seen);
        c.seen = nullptr;
        if (c.oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    if (flags & 4) for (DWORD id : alt_sort_lcids) if (!c.stop && tt_nls_from_lcid(id)) c.stop = !fn(id);
    return TRUE;
}
static WINAPI BOOL tt_EnumSystemLocalesW(LOCALE_ENUMPROCW_ proc, DWORD flags)
{
    if (!tt_code_callable((const void *)proc)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    struct WBuf16 { WCHAR w[16]; };
    tt::GuestScratch<WBuf16> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo sc_u(sc.heap ? (void *)sc.ptr : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    return enum_lcids(true, flags, [&](DWORD id) {
        char a[16]; snprintf(a, sizeof a, "%08x", (unsigned)id); widen(a, sc->w, 16);
        tt::AppCall app;
        return proc(sc->w) != 0;
    });
}
static WINAPI BOOL tt_EnumSystemLocalesA(LOCALE_ENUMPROCA_ proc, DWORD flags)
{
    if (!tt_code_callable((const void *)proc)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    struct ABuf16 { char a[16]; };
    tt::GuestScratch<ABuf16> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo sc_u(sc.heap ? (void *)sc.ptr : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    return enum_lcids(true, flags, [&](DWORD id) {
        snprintf(sc->a, sizeof sc->a, "%08x", (unsigned)id);
        tt::AppCall app;
        return proc(sc->a) != 0;
    });
}
/* LOCALE_ALL 0, LOCALE_WINDOWS 1, LOCALE_SUPPLEMENTAL 2, LOCALE_ALTERNATE_SORTS 4, LOCALE_NEUTRALDATA 0x10, LOCALE_SPECIFICDATA 0x20;
 * alternate sorts ("de-DE_phoneb") come with LOCALE_ALTERNATE_SORTS alone, in LOCALE_ALL too */
static WINAPI BOOL tt_EnumSystemLocalesEx(LOCALE_ENUMPROCEX_ proc, DWORD flags, LPARAM lp, void *reserved)
{
    if (!tt_code_callable((const void *)proc) || reserved) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags & ~0x3Fu) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    struct NameBuf { WCHAR n[86]; };
    tt::GuestScratch<NameBuf> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo sc_u(sc.heap ? (void *)sc.ptr : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    bool neutrals = !(flags & 0x30) || (flags & 0x10), specifics = !(flags & 0x30) || (flags & 0x20);
    struct C { LOCALE_ENUMPROCEX_ p; LPARAM lp; WCHAR *buf; bool stop; } c = { proc, lp, sc->n, false };
    if (flags != 4) each_locale(neutrals, specifics, [](const tt_nls_locale *l, void *x) -> bool {
        C *c = (C *)x;
        memcpy(c->buf, l->name, sizeof(l->name));
        BOOL cont;
        { tt::AppCall app; cont = c->p(c->buf, 1 | (l->neutral ? 0x10 : 0x20), c->lp); }
        c->stop = !cont;
        return !c->stop;
    }, &c);
    if (!flags || (flags & 4)) for (DWORD id : alt_sort_lcids) {
        const tt_nls_locale *l = c.stop ? nullptr : tt_nls_from_lcid(id);
        if (!l) continue;
        memcpy(sc->n, l->name, sizeof(l->name));
        BOOL cont;
        { tt::AppCall app; cont = proc(sc->n, 4, lp); }
        c.stop = !cont;
    }
    return TRUE;
}

/* GetStringType: CT_CTYPE1 (C1_*), CT_CTYPE2 (bidi classes), CT_CTYPE3 (C3_*) from the Unicode data,
 * independent of the locale as on Windows */
/* CT_CTYPE1 as Windows (Wine's locale test, Windows-verified): titlecase letters are upper and lower,
 * Lowercase-property modifiers (U+2071, U+207F) lower; format characters (Cf) are controls; symbols are
 * punctuation only in Latin-1 (where every graphic non-alphanumeric is, U+00BE and U+00D7 too) -- elsewhere
 * they and marks are just defined; the superscript digits are digits. (Bugs: Lt lacked C1_LOWER, Cf was not a
 * control, every symbol was punctuation, superscripts were not digits.) */
static WORD ctype1(UChar32 c)
{
    WORD t = 0;
    int8_t cat = u_charType(c);
    if (u_isupper(c) || cat == U_TITLECASE_LETTER) t |= 0x001;
    if (cat == U_LOWERCASE_LETTER || cat == U_TITLECASE_LETTER || (cat == U_MODIFIER_LETTER && c >= 0x2070 && c <= 0x209F && u_hasBinaryProperty(c, UCHAR_LOWERCASE))) t |= 0x002;
    if (u_isdigit(c) || c == 0xB2 || c == 0xB3 || c == 0xB9) t |= 0x004;
    if (u_isspace(c) || (c >= 0x09 && c <= 0x0D) || c == 0x85) t |= 0x008;
    bool punct_cat = cat == U_DASH_PUNCTUATION || cat == U_START_PUNCTUATION || cat == U_END_PUNCTUATION || cat == U_OTHER_PUNCTUATION ||
                     cat == U_INITIAL_PUNCTUATION || cat == U_FINAL_PUNCTUATION || cat == U_CONNECTOR_PUNCTUATION;
    bool symbol = cat == U_MATH_SYMBOL || cat == U_CURRENCY_SYMBOL || cat == U_MODIFIER_SYMBOL || cat == U_OTHER_SYMBOL;
    if (punct_cat || (c < 0x100 && (symbol || cat == U_OTHER_NUMBER || cat == U_FORMAT_CHAR) && !(t & 0x004))) t |= 0x010;
    if (cat == U_CONTROL_CHAR || cat == U_FORMAT_CHAR) t |= 0x020;
    if (u_isblank(c) || c == 0xFEFF) t |= 0x040;
    if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || (c >= 0xFF10 && c <= 0xFF19) || (c >= 0xFF21 && c <= 0xFF26) || (c >= 0xFF41 && c <= 0xFF46)) t |= 0x080;
    bool mark = cat == U_COMBINING_SPACING_MARK || cat == U_ENCLOSING_MARK || cat == U_NON_SPACING_MARK;
    if ((u_hasBinaryProperty(c, UCHAR_ALPHABETIC) && !(t & 0x004) && !mark) || (mark && ((c >= 0x0E00 && c <= 0x0E7F) || (c >= 0x1800 && c <= 0x18AF)))) t |= 0x100;
    if (u_isdefined(c) && cat != U_UNASSIGNED && cat != U_PRIVATE_USE_CHAR && !(c >= 0xFFF8 && c <= 0xFFFF && c != 0xFFF9 && c != 0xFFFA && c != 0xFFFB && c != 0xFFFC && c != 0xFFFD)) t |= 0x200;
    return t;
}
static WORD ctype2(UChar32 c)
{
    switch (u_charDirection(c)) {
    case U_LEFT_TO_RIGHT: return 1;
    case U_RIGHT_TO_LEFT: case U_RIGHT_TO_LEFT_ARABIC: return 2;
    case U_EUROPEAN_NUMBER: return 3;
    case U_EUROPEAN_NUMBER_SEPARATOR: return 4;
    case U_EUROPEAN_NUMBER_TERMINATOR: return 5;
    case U_ARABIC_NUMBER: return 6;
    case U_COMMON_NUMBER_SEPARATOR: return 7;
    case U_BLOCK_SEPARATOR: return 8;
    case U_SEGMENT_SEPARATOR: return 9;
    case U_WHITE_SPACE_NEUTRAL: return 10;
    case U_OTHER_NEUTRAL: case U_DIR_NON_SPACING_MARK: return 11;
    default: return 0;
    }
}
static WORD ctype3(UChar32 c, WCHAR unit)
{
    WORD t = 0;
    int8_t cat = u_charType(c);
    if (cat == U_NON_SPACING_MARK) t |= 0x0001;
    if (u_hasBinaryProperty(c, UCHAR_DIACRITIC)) t |= 0x0002;
    if (cat == U_COMBINING_SPACING_MARK) t |= 0x0004;
    if (!(t & 0x0003) && c >= 0xC0 && !(c >= 0xAC00 && c <= 0xD7A3)) {
        const UNormalizer2 *nfd = get_nfd_norm();
        UErrorCode ne = U_ZERO_ERROR;
        UChar dec[8];
        int32_t dn = nfd ? unorm2_getDecomposition(nfd, c, dec, 8, &ne) : -1;
        if (U_SUCCESS(ne) && dn > 1) {
            for (int32_t k = 0; k < dn; k++) {
                if (u_charType(dec[k]) == U_NON_SPACING_MARK) t |= 0x0001;
                if (u_hasBinaryProperty(dec[k], UCHAR_DIACRITIC)) t |= 0x0002;
            }
        }
    }
    bool punct = cat == U_DASH_PUNCTUATION || cat == U_START_PUNCTUATION || cat == U_END_PUNCTUATION ||
                 cat == U_CONNECTOR_PUNCTUATION || cat == U_OTHER_PUNCTUATION ||
                 cat == U_INITIAL_PUNCTUATION || cat == U_FINAL_PUNCTUATION;
    if ((cat >= U_MATH_SYMBOL && cat <= U_OTHER_SYMBOL) || punct || cat == U_SPACE_SEPARATOR) t |= 0x0008;
    UErrorCode e = U_ZERO_ERROR;
    UScriptCode sc = uscript_getScript(c, &e);
    if (sc == USCRIPT_KATAKANA) t |= 0x0010;
    if (sc == USCRIPT_HIRAGANA) t |= 0x0020;
    int w = u_getIntPropertyValue(c, UCHAR_EAST_ASIAN_WIDTH);
    if (w == U_EA_HALFWIDTH || w == U_EA_NARROW) t |= 0x0040;
    if (w == U_EA_FULLWIDTH) t |= 0x0080;
    if (u_hasBinaryProperty(c, UCHAR_IDEOGRAPHIC)) t |= 0x0100;
    if (c == 0x0640) t |= 0x0200;
    if (U16_IS_LEAD(unit)) t |= 0x0800;
    if (U16_IS_TRAIL(unit)) t |= 0x1000;
    if (u_hasBinaryProperty(c, UCHAR_ALPHABETIC)) t |= 0x8000;
    return t;
}
static const WORD ascii_ctype1[128] = {
    0x220, 0x220, 0x220, 0x220, 0x220, 0x220, 0x220, 0x220, 0x220, 0x268, 0x228, 0x228, 0x228, 0x228, 0x220, 0x220,
    0x220, 0x220, 0x220, 0x220, 0x220, 0x220, 0x220, 0x220, 0x220, 0x220, 0x220, 0x220, 0x220, 0x220, 0x220, 0x220,
    0x248, 0x210, 0x210, 0x210, 0x210, 0x210, 0x210, 0x210, 0x210, 0x210, 0x210, 0x210, 0x210, 0x210, 0x210, 0x210,
    0x284, 0x284, 0x284, 0x284, 0x284, 0x284, 0x284, 0x284, 0x284, 0x284, 0x210, 0x210, 0x210, 0x210, 0x210, 0x210,
    0x210, 0x381, 0x381, 0x381, 0x381, 0x381, 0x381, 0x301, 0x301, 0x301, 0x301, 0x301, 0x301, 0x301, 0x301, 0x301,
    0x301, 0x301, 0x301, 0x301, 0x301, 0x301, 0x301, 0x301, 0x301, 0x301, 0x301, 0x210, 0x210, 0x210, 0x210, 0x210,
    0x210, 0x382, 0x382, 0x382, 0x382, 0x382, 0x382, 0x302, 0x302, 0x302, 0x302, 0x302, 0x302, 0x302, 0x302, 0x302,
    0x302, 0x302, 0x302, 0x302, 0x302, 0x302, 0x302, 0x302, 0x302, 0x302, 0x302, 0x210, 0x210, 0x210, 0x210, 0x220 };
static const WORD ascii_ctype2[128] = {
     0,  0,  0,  0,  0,  0,  0,  0,  0,  9,  8,  9, 10,  8,  0,  0,
     0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  8,  8,  8,  9,
    10, 11, 11,  5,  5,  5, 11, 11, 11, 11, 11,  4,  7,  4,  7,  7,
     3,  3,  3,  3,  3,  3,  3,  3,  3,  3,  7, 11, 11, 11, 11, 11,
    11,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,
     1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1, 11, 11, 11, 11, 11,
    11,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,
     1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1, 11, 11, 11, 11,  0 };
static const WORD ascii_ctype3[128] = {
    0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
    0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
    0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
    0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
    0x0048, 0x0048, 0x0048, 0x0048, 0x0048, 0x0048, 0x0048, 0x0048,
    0x0048, 0x0048, 0x0048, 0x0048, 0x0048, 0x0048, 0x0048, 0x0048,
    0x0040, 0x0040, 0x0040, 0x0040, 0x0040, 0x0040, 0x0040, 0x0040,
    0x0040, 0x0040, 0x0048, 0x0048, 0x0048, 0x0048, 0x0048, 0x0048,
    0x0048, 0x8040, 0x8040, 0x8040, 0x8040, 0x8040, 0x8040, 0x8040,
    0x8040, 0x8040, 0x8040, 0x8040, 0x8040, 0x8040, 0x8040, 0x8040,
    0x8040, 0x8040, 0x8040, 0x8040, 0x8040, 0x8040, 0x8040, 0x8040,
    0x8040, 0x8040, 0x8040, 0x0048, 0x0048, 0x0048, 0x004a, 0x0048,
    0x004a, 0x8040, 0x8040, 0x8040, 0x8040, 0x8040, 0x8040, 0x8040,
    0x8040, 0x8040, 0x8040, 0x8040, 0x8040, 0x8040, 0x8040, 0x8040,
    0x8040, 0x8040, 0x8040, 0x8040, 0x8040, 0x8040, 0x8040, 0x8040,
    0x8040, 0x8040, 0x8040, 0x0048, 0x0048, 0x0048, 0x0048, 0x0000 };
static WORD ctype1_tab[0x10000];
static uint8_t ctype1_filled[256];
static WINAPI __attribute__((noinline, cold)) void fill_ctype1_tab(unsigned page)
{
    for (unsigned c = page << 8; c < (page + 1) << 8; c++) {
        WORD v = (c < 0x80u) ? ascii_ctype1[c] : U16_IS_SURROGATE(c) ? 0 : ctype1((UChar32)c);
        __atomic_store_n(&ctype1_tab[c], v, __ATOMIC_RELAXED);
    }
    __atomic_store_n(&ctype1_filled[page], 1, __ATOMIC_RELEASE);
}
static inline WORD ctype1_unit(WCHAR c)
{
    if (__builtin_expect(!__atomic_load_n(&ctype1_filled[c >> 8], __ATOMIC_ACQUIRE), 0))
        fill_ctype1_tab(c >> 8);
    return ctype1_tab[c];
}
static WINAPI __attribute__((noinline, cold)) BOOL get_string_type_w_err(DWORD err)
{
    tt_set_last_error(err);
    return FALSE;
}
static WINAPI __attribute__((noinline)) BOOL get_string_type_w_slow(DWORD type, const WCHAR *s, int n, int start, WORD *out)
{
    if (n < 0) n = (int)tt_wcslen(s) + 1;
    for (int i = start; i < n; i++) {
        WCHAR u = s[i];
        if (type == 1) {
            out[i] = u < 0x80u ? ascii_ctype1[u] : ctype1_unit(u);
            continue;
        }
        if (u < 0x80u) {
            out[i] = type == 2 ? ascii_ctype2[u] : ascii_ctype3[u];
            continue;
        }
        UChar32 c = u;
        if (U16_IS_LEAD(u) && i + 1 < n && U16_IS_TRAIL(s[i + 1])) c = U16_GET_SUPPLEMENTARY(u, s[i + 1]);
        else if (U16_IS_TRAIL(u) && i > 0 && U16_IS_LEAD(s[i - 1])) c = U16_GET_SUPPLEMENTARY(s[i - 1], u);
        out[i] = type == 2 ? ctype2(c) : ctype3(c, u);
    }
    return TRUE;
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_GetStringTypeW(DWORD type, const WCHAR *s, int n, WORD *out)
{
    uint16_t u0;
    if (__builtin_expect(!s || !out || !n || (const void *)s == (const void *)out ||
                         !tt_peek_u16(s, &u0) || !tt_touch_write_byte(out) || !tt_touch_write_byte((char *)out + 1), 0))
        return get_string_type_w_err(ERROR_INVALID_PARAMETER);
    const WORD *tab;
    if (__builtin_expect(type == 1, 1)) tab = ascii_ctype1;
    else if (type == 2) tab = ascii_ctype2;
    else if (type == 4) tab = ascii_ctype3;
    else return get_string_type_w_err(ERROR_INVALID_FLAGS);
    if (n < 0) {
        for (int i = 0;; i++) {
            WCHAR u = s[i];
            if (__builtin_expect(u >= 0x80, 0))
                return get_string_type_w_slow(type, s, n, i, out);
            out[i] = tab[u];
            if (!u) return TRUE;
        }
    }
    for (int i = 0; i < n; i++) {
        WCHAR u = s[i];
        if (__builtin_expect(u >= 0x80, 0))
            return get_string_type_w_slow(type, s, n, i, out);
        out[i] = tab[u];
    }
    return TRUE;
}
WORD tt_ctype1(WCHAR c) { return c < 0x80u ? ascii_ctype1[c] : ctype1_unit(c); }
WINAPI WORD tt_ctype1_ms(WCHAR c) { return c < 0x80u ? ascii_ctype1[c] : ctype1_unit(c); }
static WINAPI __attribute__((noinline, cold)) BOOL get_string_type_ex_w_lcid_ms(DWORD lcid)
{
    return lcid_or_fail(lcid) != nullptr;
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_GetStringTypeExW(DWORD lcid, DWORD type, const WCHAR *s, int n, WORD *out)
{
    if (__builtin_expect(!nls_lcid_fast(lcid), 0)) {
        if (!get_string_type_ex_w_lcid_ms(lcid)) return FALSE;
    }
    return tt_GetStringTypeW(type, s, n, out);
}

/* GetStringTypeA / GetStringTypeExA: ASCII zero-spill fast path; non-ASCII converts from lcid's ANSI code page to UTF-16
 * and delegates to GetStringTypeW (1 WORD per UTF-16 code unit / character, never per input byte) */
static unsigned lcid_ansi_cp(DWORD lcid, bool *ok)
{
    const tt_nls_locale *L = lcid_or_fail(lcid);
    *ok = L != nullptr;
    return L ? locale_acp(L, 0) : 0;
}
static WINAPI __attribute__((noinline, cold)) BOOL get_string_type_ex_a_slow(DWORD lcid, DWORD type, const char *s, int n, WORD *out)
{
    bool ok = false;
    unsigned cp = lcid_ansi_cp(lcid, &ok);
    if (!ok) return FALSE;
    std::string snap;
    const char *src = s;
    if (n < 0) {
        bool oom = false;
        if (!tt_peek_guest_astr(s, snap, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (snap.size() >= (size_t)INT_MAX) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        src = snap.c_str();
        n = (int)snap.size() + 1;
    } else if (nls_probe_a(s, n) < 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    int wn = tt_mb_to_utf16(cp, src, n, nullptr, 0);
    if (wn <= 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    WCHAR wstack[256];
    std::vector<WCHAR> wheap;
    WCHAR *wbuf = wstack;
    if (wn > 256) {
        if (!tt::try_vec_grow(wheap, (size_t)wn)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        wheap.resize((size_t)wn);
        wbuf = wheap.data();
    }
    int got = tt_mb_to_utf16(cp, src, n, wbuf, wn);
    if (got <= 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return tt_GetStringTypeW(type, wbuf, got, out);
}
static WINAPI TT_NOSP BOOL tt_GetStringTypeExA(DWORD lcid, DWORD type, const char *s, int n, WORD *out)
{
    uint8_t b0;
    if (__builtin_expect(!s || !out || !n || (const void *)s == (const void *)out ||
                         !tt_peek_u8(s, &b0) || !tt_touch_write_byte(out) || !tt_touch_write_byte((char *)out + 1), 0))
        return get_string_type_w_err(ERROR_INVALID_PARAMETER);
    const WORD *tab;
    if (__builtin_expect(type == 1, 1)) tab = ascii_ctype1;
    else if (type == 2) tab = ascii_ctype2;
    else if (type == 4) tab = ascii_ctype3;
    else return get_string_type_w_err(ERROR_INVALID_FLAGS);
    if (__builtin_expect(nls_lcid_fast(lcid) != nullptr && b0 < 0x80u, 1)) {
        uintptr_t ps = (uintptr_t)s >> 12;
        uintptr_t po = ((uintptr_t)out + 1u) >> 12;
        if (n < 0) {
            for (int i = 0; ; i++) {
                uint8_t c = 0;
                if (__builtin_expect(!nls_peek_a_page(s, i, ps, c), 0)) return get_string_type_w_err(ERROR_INVALID_PARAMETER);
                if (__builtin_expect(c >= 0x80u, 0)) return get_string_type_ex_a_slow(lcid, type, s, n, out);
                uintptr_t oa = (uintptr_t)(out + i);
                if (__builtin_expect((oa >> 12) != po || ((oa + 1u) >> 12) != po, 0)) {
                    if (!tt_touch_write_byte((void *)oa) || !tt_touch_write_byte((void *)(oa + 1u)))
                        return get_string_type_w_err(ERROR_INVALID_PARAMETER);
                    po = (oa + 1u) >> 12;
                }
                out[i] = tab[c];
                if (!c) return TRUE;
            }
        }
        for (int i = 0; i < n; i++) {
            uint8_t c = 0;
            if (__builtin_expect(!nls_peek_a_page(s, i, ps, c), 0)) return get_string_type_w_err(ERROR_INVALID_PARAMETER);
            if (__builtin_expect(c >= 0x80u, 0)) return get_string_type_ex_a_slow(lcid, type, s, n, out);
            uintptr_t oa = (uintptr_t)(out + i);
            if (__builtin_expect((oa >> 12) != po || ((oa + 1u) >> 12) != po, 0)) {
                if (!tt_touch_write_byte((void *)oa) || !tt_touch_write_byte((void *)(oa + 1u)))
                    return get_string_type_w_err(ERROR_INVALID_PARAMETER);
                po = (oa + 1u) >> 12;
            }
            out[i] = tab[c];
        }
        return TRUE;
    }
    return get_string_type_ex_a_slow(lcid, type, s, n, out);
}
static WINAPI TT_NOSP BOOL tt_GetStringTypeA(DWORD lcid, DWORD type, const char *s, int n, WORD *out) { return tt_GetStringTypeExA(lcid, type, s, n, out); }

TT_EXPORTS("kernel32", nls,
    TT_X(GetUserDefaultLCID), TT_X(GetSystemDefaultLCID), TT_X(GetThreadLocale), TT_X(SetThreadLocale), TT_X(GetUserDefaultLangID),
    TT_X(GetSystemDefaultLangID), TT_X(GetUserDefaultLocaleName), TT_X(GetSystemDefaultLocaleName), TT_X(IsValidLocale),
    TT_X(IsValidLocaleName), TT_X(GetLocaleInfoA), TT_X(GetLocaleInfoW), TT_X(GetLocaleInfoEx), TT_X(LocaleNameToLCID),
    TT_X(LCIDToLocaleName), TT_X(ResolveLocaleName), TT_X(ConvertDefaultLocale), TT_X(CompareStringW), TT_X(CompareStringEx),
    TT_X(CompareStringA), TT_X(LCMapStringW), TT_X(LCMapStringEx), TT_X(LCMapStringA), TT_X(lstrcmpA), TT_X(lstrcmpiA), TT_X(lstrcmpW),
    TT_X(lstrcmpiW), TT_X(FindNLSString), TT_X(FindNLSStringEx), TT_X(GetNLSVersion), TT_X(GetNLSVersionEx), TT_X(IsValidNLSVersion),
    TT_X(IsNLSDefinedString), TT_X(EnumSystemLocalesW), TT_X(EnumSystemLocalesA), TT_X(EnumSystemLocalesEx), TT_X(GetStringTypeA),
    TT_X(GetStringTypeExA), TT_X(GetStringTypeW), TT_X(GetStringTypeExW))

/* ------------------------------------------------------------------ calendars, date/time format
 * enumeration, language groups. Every locale's calendar is Gregorian (CAL_GREGORIAN 1); the
 * English-names variant CAL_GREGORIAN_US (2) answers with en-US data. The per-calendar strings are
 * the locale's GetLocaleInfo day/month names and date patterns. */
namespace {
constexpr DWORD CAL_GREGORIAN = 1, CAL_GREGORIAN_US = 2, ENUM_ALL_CALENDARS = 0xFFFFFFFF;

const WCHAR *era_string_cached(const tt_nls_locale *Lc, bool abbrev)
{
    tt_nls_locale *L = const_cast<tt_nls_locale *>(Lc);
    std::atomic<WCHAR *> &slot = abbrev ? L->era_abbrev : L->era_str;
    if (const WCHAR *p = slot.load(std::memory_order_acquire)) return p;
    static const WCHAR en_full[] = { 'A', '.', 'D', '.', 0 };
    static const WCHAR en_abbr[] = { 'A', 'D', 0 };
    char lang[16]; UErrorCode e = U_ZERO_ERROR;
    uloc_getLanguage(L->icu, lang, sizeof lang, &e);
    ustr v;
    if (L->invariant || !strcmp(lang, "en")) {
        const WCHAR *lit = abbrev ? en_abbr : en_full;
        WCHAR *exp = nullptr;
        slot.compare_exchange_strong(exp, const_cast<WCHAR *>(lit), std::memory_order_acq_rel);
        return lit;
    }
    e = U_ZERO_ERROR;
    UDateFormat *f = udat_open(UDAT_DEFAULT, UDAT_DEFAULT, L->icu, nullptr, 0, nullptr, 0, &e);
    if (U_FAILURE(e)) {
        v = u"AD";
    } else {
        UChar b[64]; int32_t n = udat_getSymbols(f, UDAT_ERAS, 1, b, 64, &e);
        udat_close(f);
        v = (U_FAILURE(e) || n <= 0) ? ustr(u"AD") : ustr((const char16_t *)b, (size_t)std::min(n, 63));
    }
    WCHAR *w = dup16(v), *exp = nullptr;
    if (!w) return en_abbr;
    if (!slot.compare_exchange_strong(exp, w, std::memory_order_acq_rel)) { free(w); return exp; }
    return w;
}
const WCHAR *calendar_name_cached(const tt_nls_locale *Lc)
{
    tt_nls_locale *L = const_cast<tt_nls_locale *>(Lc);
    if (const WCHAR *p = L->cal_name.load(std::memory_order_acquire)) return p;
    static const WCHAR def_cal[] = { 'G','r','e','g','o','r','i','a','n',' ','C','a','l','e','n','d','a','r', 0 };
    UChar b[128]; UErrorCode e = U_ZERO_ERROR;
    int32_t n = uloc_getDisplayKeywordValue("und@calendar=gregorian", "calendar", L->invariant ? "en" : L->icu, b, 128, &e);
    ustr v = (U_FAILURE(e) || n <= 0) ? ustr(u"Gregorian Calendar") : ustr((const char16_t *)b, (size_t)std::min(n, 127));
    WCHAR *w = dup16(v), *exp = nullptr;
    if (!w) return def_cal;
    if (!L->cal_name.compare_exchange_strong(exp, w, std::memory_order_acq_rel)) { free(w); return exp; }
    return w;
}
std::atomic<const tt_nls_locale *> cal_en_us_loc{nullptr};
const tt_nls_locale *cal_en_us(void)
{
    if (const tt_nls_locale *p = cal_en_us_loc.load(std::memory_order_acquire)) return p;
    const tt_nls_locale *p = tt_nls_from_name((const WCHAR *)u"en-US");
    if (p) cal_en_us_loc.store(p, std::memory_order_release);
    return p;
}
/* the value of a CALTYPE (without flags) as an immortal const WCHAR*; *num set for numeric ones. false: unknown type */
bool cal_value_ptr(const tt_nls_locale *L, DWORD calid, DWORD t, bool genitive, const WCHAR **out, DWORD *num, bool *numeric)
{
    if (calid == CAL_GREGORIAN_US) { L = cal_en_us(); if (!L) return false; }
    *numeric = false;
    static const WCHAR s_1[] = { '1', 0 }, s_2[] = { '2', 0 }, s_0[] = { '0', 0 }, s_2049[] = { '2','0','4','9', 0 };
    static const WCHAR s_greg[] = { 'G','r','e','g','o','r','i','a','n',' ','C','a','l','e','n','d','a','r', 0 };
    static const WCHAR s_ad_dot[] = { 'A','.','D','.', 0 }, s_ad[] = { 'A','D', 0 };
    auto info = [&](DWORD lt) { const WCHAR *v = info_value(L, lt, genitive); *out = v; return v != nullptr; };
    switch (t) {
    case 0x01: *numeric = true; *num = calid; *out = calid == 1 ? s_1 : s_2; return true;       /* CAL_ICALINTVALUE */
    case 0x02: *out = calid == CAL_GREGORIAN_US ? s_greg : calendar_name_cached(L); return true; /* CAL_SCALNAME */
    case 0x03: *numeric = true; *num = 0; *out = s_0; return true;                               /* CAL_IYEAROFFSETRANGE */
    case 0x04: *out = era_string_cached(L, false); return true;                                  /* CAL_SERASTRING */
    case 0x05: return info(0x1F);                                                                /* CAL_SSHORTDATE */
    case 0x06: return info(0x20);                                                                /* CAL_SLONGDATE */
    case 0x2F: return info(0x1006);                                                              /* CAL_SYEARMONTH */
    case 0x30: *numeric = true; *num = 2049; *out = s_2049; return true;                         /* CAL_ITWODIGITYEARMAX */
    case 0x38: return info(0x78);                                                                /* CAL_SMONTHDAY */
    case 0x39: *out = era_string_cached(L, true); return true;                                   /* CAL_SABBREVERASTRING */
    case 0x3A: return info(0x78);                                                                /* CAL_SRELATIVELONGDATE (Win10/11) */
    case 0x3B: *out = s_ad_dot; return true;                                                     /* CAL_SENGLISHERANAME */
    case 0x3C: *out = s_ad; return true;                                                         /* CAL_SENGLISHABBREVERANAME */
    }
    if (t >= 0x07 && t <= 0x0D) return info(0x2A + (t - 0x07));            /* CAL_SDAYNAME1..7 */
    if (t >= 0x0E && t <= 0x14) return info(0x31 + (t - 0x0E));            /* CAL_SABBREVDAYNAME1..7 */
    if (t >= 0x15 && t <= 0x20) return info(0x38 + (t - 0x15));            /* CAL_SMONTHNAME1..12 */
    if (t == 0x21) return info(0x100E);                                    /* CAL_SMONTHNAME13 */
    if (t >= 0x22 && t <= 0x2D) return info(0x44 + (t - 0x22));            /* CAL_SABBREVMONTHNAME1..12 */
    if (t == 0x2E) return info(0x100F);                                    /* CAL_SABBREVMONTHNAME13 */
    if (t >= 0x31 && t <= 0x37) return info(0x60 + (t - 0x31));            /* CAL_SSHORTESTDAYNAME1..7 */
    return false;
}
bool cal_value(const tt_nls_locale *L, DWORD calid, DWORD t, bool genitive, ustr *out, DWORD *num, bool *numeric)
{
    const WCHAR *p = nullptr;
    if (!cal_value_ptr(L, calid, t, genitive, &p, num, numeric)) return false;
    *out = p ? ustr((const char16_t *)p) : ustr();
    return true;
}
bool valid_calid(DWORD c) { return c == CAL_GREGORIAN || c == CAL_GREGORIAN_US; }

/* GetCalendarInfo core: the string in buf (len WCHARs) or, with CAL_RETURN_NUMBER, the number in *value */
int calendar_info(const tt_nls_locale *L, DWORD calid, DWORD type, WCHAR *buf, int len, DWORD *value)
{
    if (!L) return 0;
    bool two_digit_any = calid >= 1 && calid <= 23 && (type & 0xFFFF) == 0x30 /* CAL_ITWODIGITYEARMAX */;
    if ((!valid_calid(calid) && !two_digit_any) || len < 0 || (len && !buf)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    const WCHAR *v = nullptr; DWORD num = 0; bool numeric;
    if (!cal_value_ptr(L, calid, type & 0xFFFF, (type & RETURN_GENITIVE) != 0, &v, &num, &numeric)) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
    if (type & RETURN_NUMBER) {
        if (!numeric) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
        if (buf || len || !value) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (!tt_poke<false>((uint32_t *)value, num)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        return (int)(sizeof(DWORD) / sizeof(WCHAR));
    }
    size_t vlen = tt_wcslen(v);
    if (!len) return (int)vlen + 1;
    if ((size_t)len < vlen + 1) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (!tt_poke_copy(buf, v, (vlen + 1) * sizeof(WCHAR))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return (int)vlen + 1;
}
int calendar_info_a(const tt_nls_locale *L, DWORD calid, DWORD type, char *buf, int len, DWORD *value)
{
    if (!L) return 0;
    if (type & RETURN_NUMBER) return calendar_info(L, calid, type, (WCHAR *)buf, len, value) ? (int)sizeof(DWORD) : 0;
    bool two_digit_any = calid >= 1 && calid <= 23 && (type & 0xFFFF) == 0x30;
    if ((!valid_calid(calid) && !two_digit_any) || len < 0 || (len && !buf)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    const WCHAR *v = nullptr; DWORD num = 0; bool numeric;
    if (!cal_value_ptr(L, calid, type & 0xFFFF, (type & RETURN_GENITIVE) != 0, &v, &num, &numeric)) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
    size_t vlen = 0;
    bool ascii = true;
    for (; v[vlen]; vlen++) if (v[vlen] >= 0x80u) { ascii = false; break; }
    if (ascii) {
        int an = (int)vlen + 1;
        if (!len) return an;
        if (len < an) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
        char tmp[512];
        if (vlen < sizeof tmp) {
            for (size_t i = 0; i <= vlen; i++) tmp[i] = (char)v[i];
            if (!tt_poke_copy(buf, tmp, (size_t)an)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
            return an;
        }
    }
    int wn = (int)tt_wcslen(v) + 1;
    char tmp[1024];
    int an = tt_utf16_to_mb(locale_acp(L, type), v, wn, tmp, sizeof tmp);
    if (an <= 0) return 0;
    if (!len) return an;
    if (len < an) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (!tt_poke_copy(buf, tmp, (size_t)an)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return an;
}
/* the calendars a locale offers (LOCALE_IOPTIONALCALENDAR): Gregorian; en-US also Gregorian US English */
int locale_calendars(const tt_nls_locale *L, DWORD *ids)
{
    int n = 0;
    ids[n++] = CAL_GREGORIAN;
    if (!L->invariant && ieq(L->name, (const WCHAR *)u"en-US")) ids[n++] = CAL_GREGORIAN_US;
    return n;
}
struct WBuf512 { WCHAR s[512]; };
struct ABuf512 { char s[512]; };
static inline void fill_a_buf(char (&s)[512], const WCHAR *w, unsigned cp)
{
    if (tt_utf16_to_mb(cp, w, -1, s, sizeof s) <= 0) s[0] = 0;
    s[sizeof s - 1] = 0;
}

/* walks (value, calendar) pairs; fn returns false to stop */
template <class F> BOOL enum_calendar(const tt_nls_locale *L, DWORD calid, DWORD type, F fn)
{
    if (!L) return FALSE;
    DWORD ids[4]; int n;
    if (calid == ENUM_ALL_CALENDARS) n = locale_calendars(L, ids);
    else if (valid_calid(calid)) { ids[0] = calid; n = 1; }
    else { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    for (int i = 0; i < n; i++) {
        tt::GuestScratch<WBuf512> sc;
        WCHAR *dyn = nullptr, *dst = nullptr;
        {
            /* Drop host ustr before calling into guest callback (SEH unwind safety). */
            ustr v; DWORD num = 0; bool numeric;
            if (!cal_value(L, ids[i], type & 0xFFFF, (type & RETURN_GENITIVE) != 0, &v, &num, &numeric)) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
            if ((type & RETURN_NUMBER) && !numeric) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
            if (v.size() < 512) {
                if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                dst = sc->s;
            } else {
                if (sc.heap) { tt_heap_free(sc.ptr); sc.ptr = nullptr; sc.heap = false; }
                dyn = (WCHAR *)tt_heap_alloc((v.size() + 1) * sizeof(WCHAR), false);
                if (!dyn) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                dst = dyn;
            }
            memcpy(dst, v.data(), v.size() * sizeof(WCHAR));
            dst[v.size()] = 0;
        }
        void *heap_p = dyn ? (void *)dyn : (sc.heap ? (void *)sc.ptr : nullptr);
        tt::UnwindUndo sc_u(heap_p, [](void *p) { if (p) tt_heap_free(p); });
        bool cont = fn(dst, ids[i]);
        sc_u.end();
        if (dyn) tt_heap_free(dyn);
        if (!cont) break;
    }
    return TRUE;
}
/* the formats EnumDateFormats/EnumTimeFormats list: the locale's own */
constexpr DWORD DATE_SHORTDATE = 1, DATE_LONGDATE = 2, DATE_YEARMONTH = 8, DATE_MONTHDAY = 0x80, DATE_AUTOLAYOUT = 0x40,
                DATE_LTRREADING = 0x10, DATE_RTLREADING = 0x20, TIME_NOSECONDS = 2;
bool date_format_type(DWORD flags, DWORD *lt)
{
    if ((flags & (DATE_LTRREADING | DATE_RTLREADING | DATE_AUTOLAYOUT)) &&
        !(flags & (DATE_SHORTDATE | DATE_LONGDATE | DATE_YEARMONTH | DATE_MONTHDAY)))
        return false;
    switch (flags & ~(DATE_LTRREADING | DATE_RTLREADING | DATE_AUTOLAYOUT | USE_CP_ACP)) {
    case 0: case DATE_SHORTDATE: *lt = 0x1F; return true;
    case DATE_LONGDATE: *lt = 0x20; return true;
    case DATE_YEARMONTH: *lt = 0x1006; return true;
    case DATE_MONTHDAY: *lt = 0x78; return true;
    }
    return false;
}
template <class F> BOOL enum_formats(const tt_nls_locale *L, bool proc, bool time, DWORD flags, F fn)
{
    if (!proc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!L) return FALSE;
    DWORD lt;
    if (time) {
        if (flags & ~(TIME_NOSECONDS | USE_CP_ACP)) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
        lt = (flags & TIME_NOSECONDS) ? 0x79 : 0x1003;
    } else if (!date_format_type(flags, &lt)) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    tt::GuestScratch<WBuf512> sc;
    WCHAR *dyn = nullptr, *dst = nullptr;
    if (sc && tt_nls_info(L, lt, sc->s, 256) > 0) {
        dst = sc->s;
    } else {
        const WCHAR *v = info_value(L, lt, false);
        if (!v) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
        size_t n = tt_wcslen(v);
        if (n < 512) {
            if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            dst = sc->s;
        } else {
            if (sc.heap) { tt_heap_free(sc.ptr); sc.ptr = nullptr; sc.heap = false; }
            dyn = (WCHAR *)tt_heap_alloc((n + 1) * sizeof(WCHAR), false);
            if (!dyn) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            dst = dyn;
        }
        memcpy(dst, v, (n + 1) * sizeof(WCHAR));
    }
    void *heap_p = dyn ? (void *)dyn : (sc.heap ? (void *)sc.ptr : nullptr);
    tt::UnwindUndo sc_u(heap_p, [](void *p) { if (p) tt_heap_free(p); });
    WCHAR primary_copy[32] = {};
    size_t primary_len = (!time && lt == 0x1F) ? tt_wcslen(dst) : 0;
    if (primary_len > 0 && primary_len < 32) memcpy(primary_copy, dst, (primary_len + 1) * sizeof(WCHAR));
    bool cont = fn(dst);
    if (cont && !time && lt == 0x1F /* DATE_SHORTDATE */ && sc) {
        static constexpr const char16_t *k_short_dates[] = {
            u"M/d/yyyy", u"M/d/yy", u"MM/dd/yy", u"MM/dd/yyyy",
            u"yy/MM/dd", u"yyyy-MM-dd", u"dd-MMM-yy",
        };
        for (const char16_t *cand : k_short_dates) {
            size_t clen = std::char_traits<char16_t>::length(cand);
            if (primary_len == clen && primary_len < 32 && memcmp(primary_copy, cand, clen * sizeof(WCHAR)) == 0)
                continue;
            memcpy(sc->s, cand, (clen + 1) * sizeof(WCHAR));
            if (!fn(sc->s)) break;
        }
    }
    sc_u.end();
    if (dyn) tt_heap_free(dyn);
    return TRUE;
}

/* language groups (LGRPID_*): current Windows has all of them installed */
const char *const lgrp_names[] = { nullptr, "Western Europe and United States", "Central Europe", "Baltic", "Greek", "Cyrillic",
    "Turkic", "Japanese", "Korean", "Traditional Chinese", "Simplified Chinese", "Thai", "Hebrew", "Arabic", "Vietnamese",
    "Indic", "Georgian", "Armenian" };
constexpr DWORD LGRPID_INSTALLED = 1, LGRPID_SUPPORTED = 2;
} // namespace

typedef BOOL (WINAPI *CALINFO_ENUMPROCW_)(WCHAR *);
typedef BOOL (WINAPI *CALINFO_ENUMPROCA_)(char *);
typedef BOOL (WINAPI *CALINFO_ENUMPROCEXW_)(WCHAR *, DWORD);
typedef BOOL (WINAPI *CALINFO_ENUMPROCEXA_)(char *, DWORD);
typedef BOOL (WINAPI *CALINFO_ENUMPROCEXEX_)(WCHAR *, DWORD, WCHAR *, LPARAM);
static WINAPI int tt_GetCalendarInfoW(DWORD lcid, DWORD calid, DWORD type, WCHAR *buf, int len, DWORD *value)
{ return calendar_info(lcid_or_fail(lcid), calid, type, buf, len, value); }
static WINAPI int tt_GetCalendarInfoEx(const WCHAR *loc, DWORD calid, const WCHAR *reserved, DWORD type, WCHAR *buf, int len, DWORD *value)
{
    (void)reserved;
    if (loc && nls_probe_w(loc, -1, nullptr) < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return calendar_info(name_or_transient(loc), calid, type, buf, len, value);
}
static WINAPI int tt_GetCalendarInfoA(DWORD lcid, DWORD calid, DWORD type, char *buf, int len, DWORD *value)
{ return calendar_info_a(lcid_or_fail(lcid), calid, type, buf, len, value); }
static WINAPI BOOL tt_EnumCalendarInfoW(CALINFO_ENUMPROCW_ p, DWORD lcid, DWORD calid, DWORD type)
{
    if (!tt_code_callable((const void *)p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return enum_calendar(lcid_or_fail(lcid), calid, type, [&](WCHAR *s, DWORD) { tt::AppCall app; return p(s) != 0; });
}
static WINAPI BOOL tt_EnumCalendarInfoA(CALINFO_ENUMPROCA_ p, DWORD lcid, DWORD calid, DWORD type)
{
    if (!tt_code_callable((const void *)p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const tt_nls_locale *L = lcid_or_fail(lcid);
    if (!L) return FALSE;
    tt::GuestScratch<ABuf512> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo sc_u(sc.heap ? (void *)sc.ptr : nullptr, [](void *x) { if (x) tt_heap_free(x); });
    unsigned cp = locale_acp(L, type);
    return enum_calendar(L, calid, type, [&](WCHAR *s, DWORD) {
        fill_a_buf(sc->s, s, cp);
        tt::AppCall app;
        return p(sc->s) != 0;
    });
}
static WINAPI BOOL tt_EnumCalendarInfoExW(CALINFO_ENUMPROCEXW_ p, DWORD lcid, DWORD calid, DWORD type)
{
    if (!tt_code_callable((const void *)p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return enum_calendar(lcid_or_fail(lcid), calid, type, [&](WCHAR *s, DWORD c) { tt::AppCall app; return p(s, c) != 0; });
}
static WINAPI BOOL tt_EnumCalendarInfoExA(CALINFO_ENUMPROCEXA_ p, DWORD lcid, DWORD calid, DWORD type)
{
    if (!tt_code_callable((const void *)p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const tt_nls_locale *L = lcid_or_fail(lcid);
    if (!L) return FALSE;
    tt::GuestScratch<ABuf512> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo sc_u(sc.heap ? (void *)sc.ptr : nullptr, [](void *x) { if (x) tt_heap_free(x); });
    unsigned cp = locale_acp(L, type);
    return enum_calendar(L, calid, type, [&](WCHAR *s, DWORD c) {
        fill_a_buf(sc->s, s, cp);
        tt::AppCall app;
        return p(sc->s, c) != 0;
    });
}
static WINAPI BOOL tt_EnumCalendarInfoExEx(CALINFO_ENUMPROCEXEX_ p, const WCHAR *loc, DWORD calid, const WCHAR *reserved, DWORD type, LPARAM lp)
{
    (void)reserved;
    if (!tt_code_callable((const void *)p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return enum_calendar(name_or_transient(loc), calid, type, [&](WCHAR *s, DWORD c) { tt::AppCall app; return p(s, c, nullptr, lp) != 0; });
}

typedef BOOL (WINAPI *DATEFMT_ENUMPROCW_)(WCHAR *);
typedef BOOL (WINAPI *DATEFMT_ENUMPROCA_)(char *);
typedef BOOL (WINAPI *DATEFMT_ENUMPROCEXW_)(WCHAR *, DWORD);
typedef BOOL (WINAPI *DATEFMT_ENUMPROCEXA_)(char *, DWORD);
typedef BOOL (WINAPI *DATEFMT_ENUMPROCEXEX_)(WCHAR *, DWORD, LPARAM);
typedef BOOL (WINAPI *TIMEFMT_ENUMPROCEX_)(WCHAR *, LPARAM);
static WINAPI BOOL tt_EnumDateFormatsW(DATEFMT_ENUMPROCW_ p, DWORD lcid, DWORD flags)
{
    if (!tt_code_callable((const void *)p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return enum_formats(lcid_or_fail(lcid), true, false, flags, [&](WCHAR *s) { tt::AppCall app; return p(s) != 0; });
}
static WINAPI BOOL tt_EnumDateFormatsA(DATEFMT_ENUMPROCA_ p, DWORD lcid, DWORD flags)
{
    if (!tt_code_callable((const void *)p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const tt_nls_locale *L = lcid_or_fail(lcid);
    if (!L) return FALSE;
    tt::GuestScratch<ABuf512> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo sc_u(sc.heap ? (void *)sc.ptr : nullptr, [](void *x) { if (x) tt_heap_free(x); });
    unsigned cp = locale_acp(L, flags);
    return enum_formats(L, true, false, flags, [&](WCHAR *s) { fill_a_buf(sc->s, s, cp); tt::AppCall app; return p(sc->s) != 0; });
}
static WINAPI BOOL tt_EnumDateFormatsExW(DATEFMT_ENUMPROCEXW_ p, DWORD lcid, DWORD flags)
{
    if (!tt_code_callable((const void *)p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return enum_formats(lcid_or_fail(lcid), true, false, flags, [&](WCHAR *s) { tt::AppCall app; return p(s, CAL_GREGORIAN) != 0; });
}
static WINAPI BOOL tt_EnumDateFormatsExA(DATEFMT_ENUMPROCEXA_ p, DWORD lcid, DWORD flags)
{
    if (!tt_code_callable((const void *)p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const tt_nls_locale *L = lcid_or_fail(lcid);
    if (!L) return FALSE;
    tt::GuestScratch<ABuf512> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo sc_u(sc.heap ? (void *)sc.ptr : nullptr, [](void *x) { if (x) tt_heap_free(x); });
    unsigned cp = locale_acp(L, flags);
    return enum_formats(L, true, false, flags, [&](WCHAR *s) { fill_a_buf(sc->s, s, cp); tt::AppCall app; return p(sc->s, CAL_GREGORIAN) != 0; });
}
static WINAPI BOOL tt_EnumDateFormatsExEx(DATEFMT_ENUMPROCEXEX_ p, const WCHAR *loc, DWORD flags, LPARAM lp)
{
    if (!tt_code_callable((const void *)p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return enum_formats(name_or_transient(loc), true, false, flags, [&](WCHAR *s) { tt::AppCall app; return p(s, CAL_GREGORIAN, lp) != 0; });
}
static WINAPI BOOL tt_EnumTimeFormatsW(DATEFMT_ENUMPROCW_ p, DWORD lcid, DWORD flags)
{
    if (!tt_code_callable((const void *)p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return enum_formats(lcid_or_fail(lcid), true, true, flags, [&](WCHAR *s) { tt::AppCall app; return p(s) != 0; });
}
static WINAPI BOOL tt_EnumTimeFormatsA(DATEFMT_ENUMPROCA_ p, DWORD lcid, DWORD flags)
{
    /* the A form has no TIME_NOSECONDS: ERROR_INVALID_FLAGS, before the callback check (Windows) */
    if (flags & ~USE_CP_ACP) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    if (!tt_code_callable((const void *)p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const tt_nls_locale *L = lcid_or_fail(lcid);
    if (!L) return FALSE;
    tt::GuestScratch<ABuf512> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo sc_u(sc.heap ? (void *)sc.ptr : nullptr, [](void *x) { if (x) tt_heap_free(x); });
    unsigned cp = locale_acp(L, flags);
    return enum_formats(L, true, true, flags, [&](WCHAR *s) { fill_a_buf(sc->s, s, cp); tt::AppCall app; return p(sc->s) != 0; });
}
static WINAPI BOOL tt_EnumTimeFormatsEx(TIMEFMT_ENUMPROCEX_ p, const WCHAR *loc, DWORD flags, LPARAM lp)
{
    if (!tt_code_callable((const void *)p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return enum_formats(name_or_transient(loc), true, true, flags, [&](WCHAR *s) { tt::AppCall app; return p(s, lp) != 0; });
}

static WINAPI BOOL tt_IsValidLanguageGroup(DWORD id, DWORD flags)
{
    if (flags != LGRPID_INSTALLED && flags != LGRPID_SUPPORTED) return FALSE;
    return id >= 1 && id <= 17;
}
typedef BOOL (WINAPI *LANGUAGEGROUP_ENUMPROCW_)(DWORD, WCHAR *, WCHAR *, DWORD, LONG_PTR);
typedef BOOL (WINAPI *LANGUAGEGROUP_ENUMPROCA_)(DWORD, char *, char *, DWORD, LONG_PTR);
template <class F> static BOOL enum_lgrps(bool proc, DWORD flags, F fn)
{
    if (!proc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags && flags != LGRPID_INSTALLED && flags != LGRPID_SUPPORTED) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    for (DWORD i = 1; i <= 17; i++) {
        char id[8]; snprintf(id, sizeof id, "%u", (unsigned)i);
        if (!fn(i, id, lgrp_names[i])) break;
    }
    return TRUE;
}
static WINAPI BOOL tt_EnumSystemLanguageGroupsW(LANGUAGEGROUP_ENUMPROCW_ p, DWORD flags, LONG_PTR lp)
{
    if (!tt_code_callable((const void *)p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    struct LGrpW { WCHAR wid[8], wn[64]; };
    tt::GuestScratch<LGrpW> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo sc_u(sc.heap ? (void *)sc.ptr : nullptr, [](void *x) { if (x) tt_heap_free(x); });
    return enum_lgrps(true, flags, [&](DWORD i, const char *id, const char *name) {
        widen(id, sc->wid, 8); widen(name, sc->wn, 64);
        tt::AppCall app;
        return p(i, sc->wid, sc->wn, LGRPID_INSTALLED, lp) != 0;
    });
}
static WINAPI BOOL tt_EnumSystemLanguageGroupsA(LANGUAGEGROUP_ENUMPROCA_ p, DWORD flags, LONG_PTR lp)
{
    if (!tt_code_callable((const void *)p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    struct LGrpA { char aid[8], an[64]; };
    tt::GuestScratch<LGrpA> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo sc_u(sc.heap ? (void *)sc.ptr : nullptr, [](void *x) { if (x) tt_heap_free(x); });
    return enum_lgrps(true, flags, [&](DWORD i, const char *id, const char *name) {
        snprintf(sc->aid, sizeof sc->aid, "%s", id); snprintf(sc->an, sizeof sc->an, "%s", name);
        tt::AppCall app;
        return p(i, sc->aid, sc->an, LGRPID_INSTALLED, lp) != 0;
    });
}

TT_EXPORTS("kernel32", nls_calendar,
    TT_X(GetCalendarInfoW), TT_X(GetCalendarInfoA), TT_X(GetCalendarInfoEx), TT_X(EnumCalendarInfoW), TT_X(EnumCalendarInfoA),
    TT_X(EnumCalendarInfoExW), TT_X(EnumCalendarInfoExA), TT_X(EnumCalendarInfoExEx), TT_X(EnumDateFormatsW), TT_X(EnumDateFormatsA),
    TT_X(EnumDateFormatsExW), TT_X(EnumDateFormatsExA), TT_X(EnumDateFormatsExEx), TT_X(EnumTimeFormatsW), TT_X(EnumTimeFormatsA),
    TT_X(EnumTimeFormatsEx), TT_X(IsValidLanguageGroup), TT_X(EnumSystemLanguageGroupsW), TT_X(EnumSystemLanguageGroupsA))

/* the Windows time zone key ("W. Europe Standard Time") of the host's zone, from ICU's
 * IANA-to-Windows map; 0 when the zone has none */
int tt_nls_tz_key(WCHAR *buf, int n)
{
    UChar iana[128], win[128]; UErrorCode e = U_ZERO_ERROR;
    /* ICU keeps the default zone from its first call on. It is told of a new one, once: to find the host's takes 4 ms where
     * /etc/localtime is a copy (all zone files are compared with it) */
    extern uint32_t tt_zone_changes;   /* kernel32.cpp */
    static uint32_t told;
    const uint32_t changes = __atomic_load_n(&tt_zone_changes, __ATOMIC_ACQUIRE);
    int32_t il;
    if (__atomic_load_n(&told, __ATOMIC_ACQUIRE) != changes) {
        il = ucal_getHostTimeZone(iana, 128, &e);
        if (U_FAILURE(e) || il <= 0 || il >= 128) return 0;
        ucal_setDefaultTimeZone(iana, &e);
        if (U_SUCCESS(e)) __atomic_store_n(&told, changes, __ATOMIC_RELEASE);
    } else il = ucal_getDefaultTimeZone(iana, 128, &e);
    if (U_FAILURE(e) || il <= 0) return 0;
    int32_t wl = ucal_getWindowsTimeZoneID(iana, il, win, 128, &e);
    if (U_FAILURE(e) || wl <= 0 || wl >= n) return 0;
    memcpy(buf, win, (size_t)wl * sizeof(WCHAR)); buf[wl] = 0;
    return wl;
}
