/*
 * Windows code pages: the tables (generated from Microsoft's best-fit data by
 * gen/gen_codepages.py), MultiByteToWideChar / WideCharToMultiByte on them, and the code page
 * queries (GetCPInfo(Ex), IsValidCodePage, IsDBCSLeadByte(Ex)).
 *
 * Behaviour follows Windows as Wine's kernel32 codepage tests pin it down:
 *  - an undefined byte decodes to the table's Unicode default char (a private-use character on
 *    some pages); MB_ERR_INVALID_CHARS rejects undefined sequences, private-use results and a lead
 *    byte without a trail byte (at the end, or before a NUL, which is not consumed);
 *  - WideCharToMultiByte uses Windows' best-fit mappings unless WC_NO_BEST_FIT_CHARS, which only
 *    allows characters that round-trip; lpUsedDefaultChar reports characters without a mapping;
 *    WC_COMPOSITECHECK tries the precomposed form of a base + combining pair first and then
 *    WC_DEFAULTCHAR / WC_DISCARDNS / WC_SEPCHARS decide about the pair;
 *  - a too-small buffer gets what fits (never half a double-byte character).
 * The Unicode -> code page tables are built on first use of a code page (flat, 64 KiB per
 * single-byte page, 128 KiB per double-byte one): the binary only carries the decoding tables and
 * the best-fit differences.
 */
#include "codepage.h"
#include "nls.h"
#include "util/ascii.h"
#include "util/base64.h"
#include <atomic>
#include <ctype.h>
#include <strings.h>
#include <emmintrin.h>
#define U_SHOW_CPLUSPLUS_API 0
#include <unicode/unorm2.h>
#include <unicode/uchar.h>

#include "codepage_tables.inc"

static constexpr DWORD MB_COMPOSITE = 2, MB_USEGLYPHCHARS = 4, MB_ERR_INVALID_CHARS = 8;
static constexpr DWORD WC_DISCARDNS = 0x10, WC_SEPCHARS = 0x20, WC_DEFAULTCHAR = 0x40, WC_COMPOSITECHECK = 0x200,
                       WC_NO_BEST_FIT_CHARS = 0x400;
static constexpr int NTABLES = sizeof cp_tables / sizeof cp_tables[0];

/* the last code page looked up: programs convert with one or two explicit code pages over and over */
static std::atomic<const cp_table *> last_table{&cp_tables[0]};
static __attribute__((noinline)) WINAPI const cp_table *cp_search(unsigned cp)
{
    int lo = 0, hi = NTABLES - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (cp_tables[mid].cp == cp) { last_table.store(&cp_tables[mid], std::memory_order_relaxed); return &cp_tables[mid]; }
        if (cp_tables[mid].cp < cp) lo = mid + 1; else hi = mid - 1;
    }
    return nullptr;
}
WINAPI const cp_table *tt_cp_find(unsigned cp)
{
    const cp_table *t = last_table.load(std::memory_order_relaxed);
    return t->cp == cp ? t : cp_search(cp);
}

unsigned tt_acp = 65001, tt_oemcp = 65001;
const cp_table *tt_acp_table;
bool tt_acp_ascii = true;
bool tt_cp_ascii(unsigned cp)
{
    if (cp <= 3) cp = tt_cp_resolve(cp);
    if (cp == tt_acp) return tt_acp_ascii;
    if (cp == 65001) return true;
    const cp_table *t = tt_cp_find(cp);
    return t && t->ascii;
}
/* no_sanitize_address/thread: the aligned loads read past the terminator on purpose (make asan/tsan) */
__attribute__((no_sanitize_address, no_sanitize_thread)) bool tt_str_ascii(const char *s)
{
    /* aligned 16-byte loads never cross into an unmapped page; bytes before s are masked off */
    uintptr_t a = (uintptr_t)s & ~(uintptr_t)15;
    unsigned mask = ~0u << (unsigned)((uintptr_t)s - a);
    for (const __m128i *p = (const __m128i *)a;; p++, mask = ~0u) {
        __m128i v = _mm_load_si128(p);
        unsigned hi = (unsigned)_mm_movemask_epi8(v) & mask, zero = (unsigned)_mm_movemask_epi8(_mm_cmpeq_epi8(v, _mm_setzero_si128())) & mask;
        if (zero) return !(hi & ((zero & -zero) - 1));
        if (hi) return false;
    }
}
bool tt_file_apis_oem;
static unsigned console_cp = 65001, console_out_cp = 65001;


/* ---------------------------------------------------------------- Unicode -> code page tables */

static std::atomic<void *> wc_tables[NTABLES];

static inline uint16_t dbcs_char(const cp_table *t, unsigned lead, unsigned trail)
{
    return cp_pool16[(unsigned)t->dbcs_idx[lead << 2 | trail >> 6] << 6 | (trail & 63)];
}

/* the inversion gen_codepages.py's invert() describes, plus the runs on top */
static __attribute__((noinline)) void *build_wc_table(const cp_table *t)
{
    void *p;
    if (t->maxchar == 1) {
        uint8_t *m = (uint8_t *)malloc(0x10000);
        if (!m) return nullptr;
        memset(m, t->defmb, 0x10000);
        for (int b = 255; b >= 0; b--) m[t->mb[b]] = (uint8_t)b;
        for (unsigned i = 0; i < t->nover; i++)
            for (unsigned k = 0; k < t->over[i].n; k++) m[t->over[i].wc + k] = (uint8_t)(t->over[i].mb + k);
        p = m;
    } else {
        uint16_t *m = (uint16_t *)malloc(0x20000);
        if (!m) return nullptr;
        for (unsigned i = 0; i < 0x10000; i++) m[i] = t->defmb;
        for (int lead = 255; lead >= 0; lead--) {
            if (!tt_cp_lead(t, (unsigned char)lead)) continue;
            for (int trail = 255; trail >= 0; trail--) m[dbcs_char(t, lead, trail)] = (uint16_t)(lead << 8 | trail);
        }
        for (int b = 255; b >= 0; b--) if (!tt_cp_lead(t, (unsigned char)b)) m[t->mb[b]] = (uint16_t)b;
        for (unsigned i = 0; i < t->nover; i++)
            for (unsigned k = 0; k < t->over[i].n; k++) m[t->over[i].wc + k] = (uint16_t)(t->over[i].mb + k);
        p = m;
    }
    void *expected = nullptr;
    if (!wc_tables[t - cp_tables].compare_exchange_strong(expected, p, std::memory_order_acq_rel)) { free(p); p = expected; }
    return p;
}
/* the first use goes through an ms_abi trampoline: malloc is SysV */
static WINAPI __attribute__((noinline)) void *build_wc_table_tramp(const cp_table *t) { return build_wc_table(t); }
static inline const void *wc_table(const cp_table *t)
{
    void *p = wc_tables[t - cp_tables].load(std::memory_order_acquire);
    return p ? p : build_wc_table_tramp(t);
}

/* ---------------------------------------------------------------- normalization helpers */

static const UNormalizer2 *nfd_norm()
{
    static std::atomic<const UNormalizer2 *> n;
    const UNormalizer2 *r = n.load(std::memory_order_acquire);
    if (!r) { UErrorCode e = U_ZERO_ERROR; r = unorm2_getNFDInstance(&e); if (U_FAILURE(e)) r = nullptr; n.store(r, std::memory_order_release); }
    return r;
}
static const UNormalizer2 *nfc_norm()
{
    static std::atomic<const UNormalizer2 *> n;
    const UNormalizer2 *r = n.load(std::memory_order_acquire);
    if (!r) { UErrorCode e = U_ZERO_ERROR; r = unorm2_getNFCInstance(&e); if (U_FAILURE(e)) r = nullptr; n.store(r, std::memory_order_release); }
    return r;
}
/* the canonical decomposition of a character (MB_COMPOSITE): its length, the character itself if none */
static int decompose(WCHAR ch, WCHAR *out)
{
    const UNormalizer2 *n = nfd_norm();
    if (n && !(ch >= 0xAC00 && ch <= 0xD7A3)) {   /* Hangul syllables stay whole */
        UErrorCode e = U_ZERO_ERROR;
        int32_t k = unorm2_getDecomposition(n, ch, (UChar *)out, 8, &e);
        if (U_SUCCESS(e) && k > 0 && k <= 8) return k;
    }
    out[0] = ch;
    return 1;
}
/* the precomposed form of base + combining character (WC_COMPOSITECHECK), 0 if none in the BMP */
static unsigned compose(WCHAR a, WCHAR b)
{
    if (b < 0x300) return 0;   /* combining marks start at U+0300 */
    const UNormalizer2 *n = nfc_norm();
    if (!n) return 0;
    UChar32 c = unorm2_composePair(n, a, b);
    return c > 0 && c < 0x10000 ? (unsigned)c : 0;
}

/* ---------------------------------------------------------------- code page -> Unicode */

static inline bool is_pua(WCHAR c) { return c >= 0xE000 && c <= 0xF8FF; }

/* MB_ERR_INVALID_CHARS: an undefined sequence (it decodes to the default char without being its
 * real code), a private-use result, a lead byte without a trail byte */
static WINAPI bool has_invalid(const cp_table *t, const uint16_t *mb, const unsigned char *s, int n)
{
    for (int i = 0; i < n; i++) {
        unsigned char b = s[i];
        if (t->maxchar == 2 && tt_cp_lead(t, b)) {
            if (i + 1 >= n) return true;
            WCHAR c = dbcs_char(t, b, s[i + 1]);
            if (c == t->defwc && (unsigned)(b << 8 | s[i + 1]) != t->trans_defwc) return true;
            i++;
            continue;
        }
        WCHAR c = mb[b];
        if (c == t->defwc && b != t->trans_defwc) return true;
        if (is_pua(c)) return true;
    }
    return false;
}

/* ASCII runs 8 characters at a time with SSE2 (the common case of every A function's conversion;
 * 8 at a time like the UTF-8 code: a destination just before the source still works) */
static inline bool widen8(const unsigned char *s, WCHAR *d)
{
    __m128i v = _mm_loadl_epi64((const __m128i *)s);
    if (_mm_movemask_epi8(v) & 0xFF) return false;
    _mm_storeu_si128((__m128i *)d, _mm_unpacklo_epi8(v, _mm_setzero_si128()));
    return true;
}
static inline bool narrow8(const WCHAR *s, char *d)
{
    __m128i v = _mm_loadu_si128((const __m128i *)s);
    __m128i hi = _mm_and_si128(v, _mm_set1_epi16((short)0xFF80));
    if (_mm_movemask_epi8(_mm_cmpeq_epi16(hi, _mm_setzero_si128())) != 0xFFFF) return false;
    _mm_storel_epi64((__m128i *)d, _mm_packus_epi16(v, v));
    return true;
}
static inline bool ascii8(const unsigned char *s) { return !(_mm_movemask_epi8(_mm_loadl_epi64((const __m128i *)s)) & 0xFF); }

static WINAPI int mbstowcs_sbcs(const cp_table *t, const uint16_t *mb, const unsigned char *s, int n, WCHAR *d, int dl)
{
    if (!dl) return n;
    int k = n <= dl ? n : dl, i = 0;
    if (t->ascii && mb == t->mb)
        for (; k - i >= 8; i += 8)
            if (!widen8(s + i, d + i)) for (int j = 0; j < 8; j++) d[i + j] = mb[s[i + j]];
    for (; i < k; i++) d[i] = mb[s[i]];
    return n <= dl ? n : -1;
}

static WINAPI int mbstowcs_dbcs(const cp_table *t, const uint16_t *mb, const unsigned char *s, int n, WCHAR *d, int dl, bool err)
{
    int i = 0, k = 0;
    bool fast = t->ascii && mb == t->mb;   /* ASCII bytes are never lead bytes */
    if (!dl) {
        if (err && has_invalid(t, mb, s, n)) return -2;
        while (i < n) {
            if (fast && n - i >= 8 && ascii8(s + i)) { i += 8; k += 8; continue; }
            if (tt_cp_lead(t, s[i]) && i + 1 < n && s[i + 1]) i += 2; else i++;
            k++;
        }
        return k;
    }
    while (i < n) {
        if (fast && n - i >= 8 && dl - k >= 8 && widen8(s + i, d + k)) { i += 8; k += 8; continue; }
        if (k >= dl) return (err && has_invalid(t, mb, s + i, n - i)) ? -2 : -1;
        unsigned char b = s[i];
        if (tt_cp_lead(t, b)) {
            /* a lead byte at the end or before a NUL: the default char, the NUL stays; with MB_ERR_INVALID_CHARS
             * Windows writes the decoded char for a 2-byte bad sequence before failing, but not for a trailing lead */
            if (i + 1 < n && s[i + 1]) {
                WCHAR c = dbcs_char(t, b, s[i + 1]);
                d[k++] = c;
                if (err && c == t->defwc && (unsigned)(b << 8 | s[i + 1]) != t->trans_defwc) return -2;
                i += 2;
            } else {
                if (err) return -2;
                d[k++] = t->defwc;
                i++;
            }
        } else {
            WCHAR c = mb[b];
            d[k++] = c;
            if (err && ((c == t->defwc && b != t->trans_defwc) || is_pua(c))) return -2;
            i++;
        }
    }
    return k;
}

static WINAPI __attribute__((noinline)) int mbstowcs_decompose(const cp_table *t, const uint16_t *mb, const unsigned char *s, int n, WCHAR *d, int dl)
{
    int k = 0;
    for (int i = 0; i < n; i++) {
        WCHAR ch;
        unsigned char b = s[i];
        if (t->maxchar == 2 && tt_cp_lead(t, b)) {
            if (i + 1 < n && s[i + 1]) { ch = dbcs_char(t, b, s[i + 1]); i++; }
            else ch = t->defwc;
        } else ch = mb[b];
        WCHAR buf[8];
        int m = decompose(ch, buf);
        if (dl) {
            if (dl - k < m) return -1;
            memcpy(d + k, buf, m * sizeof(WCHAR));
        }
        k += m;
    }
    return k;
}

WINAPI int tt_cp_mbstowcs(const cp_table *t, DWORD flags, const char *src, int srclen, WCHAR *dst, int dstlen)
{
    const unsigned char *s = (const unsigned char *)src;
    const uint16_t *mb = (flags & MB_USEGLYPHCHARS) ? t->glyph : t->mb;
    bool err = (flags & MB_ERR_INVALID_CHARS) != 0;
    if (t->maxchar == 2 && !(flags & MB_COMPOSITE)) return mbstowcs_dbcs(t, mb, s, srclen, dst, dstlen, err);
    if (err && has_invalid(t, mb, s, srclen)) return -2;
    if (flags & MB_COMPOSITE) return mbstowcs_decompose(t, mb, s, srclen, dst, dstlen);
    return mbstowcs_sbcs(t, mb, s, srclen, dst, dstlen);
}

/* ---------------------------------------------------------------- Unicode -> code page */

static WINAPI int wcstombs_sbcs_fast(const cp_table *t, const uint8_t *wt, const WCHAR *s, int n, char *d, int dl)
{
    if (!dl) return n;
    int k = n <= dl ? n : dl, i = 0;
    if (t->ascii)
        for (; k - i >= 8; i += 8)
            if (!narrow8(s + i, d + i)) for (int j = 0; j < 8; j++) d[i + j] = (char)wt[s[i + j]];
    for (; i < k; i++) d[i] = (char)wt[s[i]];
    return n <= dl ? n : -1;
}

static WINAPI int wcstombs_dbcs_fast(const cp_table *t, const uint16_t *wt, const WCHAR *s, int n, char *d, int dl)
{
    int i = 0, k = 0;
    if (!dl) {
        for (; i < n; i++) k += (wt[s[i]] >> 8) ? 2 : 1;
        return k;
    }
    while (i < n) {
        if (t->ascii && n - i >= 8 && dl - k >= 8 && narrow8(s + i, d + k)) { i += 8; k += 8; continue; }
        uint16_t c = wt[s[i]];
        if (c >> 8) {
            if (dl - k < 2) return -1;   /* never half a character */
            d[k++] = (char)(c >> 8);
        } else if (k >= dl) return -1;
        d[k++] = (char)c;
        i++;
    }
    return k;
}

/* the code of a character, or -1 if it has none acceptable under these flags (best fit allowed
 * unless WC_NO_BEST_FIT_CHARS; the default char is only a mapping for the character it decodes to) */
static inline int map_char(const cp_table *t, const void *wt, DWORD flags, unsigned wc)
{
    unsigned c = t->maxchar == 1 ? ((const uint8_t *)wt)[wc] : ((const uint16_t *)wt)[wc];
    if ((flags & WC_NO_BEST_FIT_CHARS) || c == t->defmb) {
        WCHAR back = c >> 8 ? dbcs_char(t, c >> 8, c & 0xFF) : t->mb[c];
        if (back != wc || (t->maxchar == 2 && !(c >> 8) && tt_cp_lead(t, (unsigned char)c))) return -1;
    }
    return (int)c;
}

static WINAPI __attribute__((noinline)) int wcstombs_slow(const cp_table *t, const void *wt, DWORD flags, const WCHAR *s, int n, char *d, int dl,
                         const char *defchar, BOOL *used)
{
    unsigned def;
    if (!defchar) def = t->defmb;
    else if (t->maxchar == 2 && defchar[0] && defchar[1]) def = (unsigned char)defchar[0] << 8 | (unsigned char)defchar[1];
    else def = (unsigned char)defchar[0];
    bool u = false;
    int k = 0;
    for (int i = 0; i < n; i++) {
        unsigned wc = s[i];
        int c = -2, skip = 0;
        bool cu = false;   /* this character uses the default char: counted only once it is written */
        if ((flags & WC_COMPOSITECHECK) && i + 1 < n) {
            if (unsigned comp = compose(s[i], s[i + 1])) {
                int cc = map_char(t, wt, flags, comp);
                if (cc >= 0) { c = cc; skip = 1; }                                  /* the precomposed character has a mapping */
                else if (flags & WC_DEFAULTCHAR) { c = (int)def; cu = true; skip = 1; }   /* the pair becomes the default char */
                else if (flags & WC_DISCARDNS) skip = 1;                             /* drop the mark; WC_SEPCHARS keeps both */
            }
        }
        if (c == -2) {
            c = map_char(t, wt, flags, wc);
            if (c < 0) { c = (int)def; cu = true; }
        }
        int m = (c >> 8) ? 2 : 1;
        if (dl) {
            if (dl - k < m) { if (used) *used = u; return -1; }   /* never half a character */
            if (m == 2) d[k] = (char)(c >> 8);
            d[k + m - 1] = (char)c;
        }
        k += m;
        u |= cu;
        i += skip;
    }
    if (used) *used = u;
    return k;
}

WINAPI int tt_cp_wcstombs(const cp_table *t, DWORD flags, const WCHAR *src, int srclen, char *dst, int dstlen,
                   const char *defchar, BOOL *used)
{
    const void *wt = wc_table(t);
    if (!wt) return -3;   /* the reverse table could not be built: out of memory */
    if (flags & ~(DWORD)WC_SEPCHARS || defchar || used)
        return wcstombs_slow(t, wt, flags, src, srclen, dst, dstlen, defchar, used);
    return t->maxchar == 1 ? wcstombs_sbcs_fast(t, (const uint8_t *)wt, src, srclen, dst, dstlen)
                           : wcstombs_dbcs_fast(t, (const uint16_t *)wt, src, srclen, dst, dstlen);
}

/* ---------------------------------------------------------------- UTF-7 (RFC 2152) as Windows does it */

/* Windows writes only RFC 2152's set D, space, tab, CR, LF and NUL as themselves; the optional
 * characters (set O: !"#$%&*;<=>@[]^_`{|}) and everything else are base64-encoded */
static bool utf7_direct(WCHAR c)
{
    static const uint8_t direct[0x7B] = {
        1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 1, 0, 0,  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0, 0, 0, 0, 1, 1, 1, 0, 0, 1, 1, 1, 1,  1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1,
        0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,  1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0,
        0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,  1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 };
    return c < 0x7B && direct[c];
}
static int utf7_sextet(unsigned char c)
{
    return c >= 'A' && c <= 'Z' ? c - 'A' : c >= 'a' && c <= 'z' ? c - 'a' + 26 : c >= '0' && c <= '9' ? c - '0' + 52
         : c == '+' ? 62 : c == '/' ? 63 : -1;
}
/* Decoding, with Windows' quirks: "+-" is '+'; a '+' at the very end is dropped; a base64 run ends at
 * '-' (taken) or at any other non-base64 character (kept), and the bits of an unfinished UTF-16 unit
 * are dropped; but a byte >= 0x80 ends the run keeping those bits, so the next run continues them.
 * Bytes outside base64 runs become U+0000..U+00FF unchanged (no MB_ERR_INVALID_CHARS: flags are 0). */
int tt_utf7_mbstowcs(const char *src, int srclen, WCHAR *dst, int dstlen)
{
    const unsigned char *s = (const unsigned char *)src, *e = s + srclen;
    int k = 0;
    uint32_t bits = 0; int nbits = 0;
    auto put = [&](WCHAR c) { if (dstlen) { if (k >= dstlen) return false; dst[k] = c; } k++; return true; };
    while (s < e) {
        if (*s != '+') { if (!put(*s++)) return -1; continue; }
        if (++s >= e) break;
        if (*s == '-') { if (!put('+')) return -1; s++; continue; }
        while (s < e) {
            unsigned char c = *s;
            if (c == '-') { s++; nbits = 0; break; }
            if (c >= 0x80) break;                       /* Windows keeps the unfinished unit here */
            int v = utf7_sextet(c);
            if (v < 0) { nbits = 0; break; }
            bits = bits << 6 | (uint32_t)v; nbits += 6;
            if (nbits >= 16) { nbits -= 16; if (!put((WCHAR)(bits >> nbits))) return -1; }
            s++;
        }
    }
    return k;
}
/* Encoding: '+' alone is "+-"; a run of other characters is one base64 run (a '+' inside it too),
 * always closed with '-' even where RFC 2152 lets it out. Windows writes the last, padded sextet
 * only when the '-' fits as well. */
int tt_utf7_wcstombs(const WCHAR *src, int srclen, char *dst, int dstlen)
{
    const WCHAR *s = src, *e = src + srclen;
    int k = 0;
    auto put = [&](char c) { if (dstlen) { if (k >= dstlen) return false; dst[k] = c; } k++; return true; };
    while (s < e) {
        if (*s == '+') { if (!put('+') || !put('-')) return -1; s++; continue; }
        if (utf7_direct(*s)) { if (!put((char)*s++)) return -1; continue; }
        if (!put('+')) return -1;
        uint32_t bits = 0; int nbits = 0;
        for (; s < e && *s != '+' && !utf7_direct(*s); s++) {
            bits = bits << 16 | *s; nbits += 16;
            while (nbits >= 6) { nbits -= 6; if (!put(TT_BASE64_TABLE[(bits >> nbits) & 0x3F])) return -1; }
        }
        if (nbits) {
            if (dstlen && k + 1 >= dstlen) return -1;
            if (!put(TT_BASE64_TABLE[(bits << (6 - nbits)) & 0x3F])) return -1;
        }
        if (!put('-')) return -1;
    }
    return k;
}

/* ---------------------------------------------------------------- Titania's "A" conversions */

static inline const cp_table *conv_table(unsigned cp)
{
    if (cp <= 3) cp = tt_cp_resolve(cp);
    if (cp == tt_acp) return tt_acp_table;
    return cp == 65001 ? nullptr : tt_cp_find(cp);
}
int tt_mb_to_utf16(unsigned cp, const char *s, int slen, WCHAR *out, int outlen)
{
    if (cp <= 3) cp = tt_cp_resolve(cp);
    if (cp == 65000) {
        int n = slen < 0 ? (int)strlen(s) + 1 : slen;
        if (!n) return 0;
        if (out && outlen <= 0) return -1;
        return tt_utf7_mbstowcs(s, n, out, out ? outlen : 0);
    }
    if (cp == 42) {
        int n = slen < 0 ? (int)strlen(s) + 1 : slen;
        if (!out) return n;
        if (!n) return 0;
        if (outlen <= 0) return -1;
        int k = n < outlen ? n : outlen;
        for (int i = 0; i < k; i++) { unsigned char c = (unsigned char)s[i]; out[i] = c < 0x20 ? c : (WCHAR)(c + 0xF000); }
        return k < n ? -1 : k;
    }
    const cp_table *t = conv_table(cp);
    if (!t) return tt_utf8_to_utf16(s, slen, out, outlen);
    int n = slen < 0 ? (int)strlen(s) + 1 : slen;
    if (!out) return tt_cp_mbstowcs(t, 0, s, n, nullptr, 0);
    if (!n) return 0;
    if (outlen <= 0) return -1;
    return tt_cp_mbstowcs(t, 0, s, n, out, outlen);
}
int tt_utf16_to_mb(unsigned cp, const WCHAR *w, int wlen, char *out, int outlen)
{
    if (cp <= 3) cp = tt_cp_resolve(cp);
    if (cp == 65000) {
        int n = wlen < 0 ? (int)tt_wcslen(w) + 1 : wlen;
        if (!n) return 0;
        if (out && outlen <= 0) return -1;
        return tt_utf7_wcstombs(w, n, out, out ? outlen : 0);
    }
    if (cp == 42) {
        int n = wlen < 0 ? (int)tt_wcslen(w) + 1 : wlen;
        if (!n) return 0;
        if (out && outlen <= 0) return -1;
        for (int i = 0; i < n; i++) {
            if (w[i] >= 0x20 && (w[i] < 0xF020 || w[i] >= 0xF100)) return -1;
        }
        if (!out) return n;
        int k = n < outlen ? n : outlen;
        for (int i = 0; i < k; i++) out[i] = w[i] < 0x20 ? (char)w[i] : (char)(w[i] - 0xF000);
        return k < n ? -1 : k;
    }
    const cp_table *t = conv_table(cp);
    if (!t) return tt_utf16_to_utf8(w, wlen, out, outlen);
    int n = wlen < 0 ? (int)tt_wcslen(w) + 1 : wlen;
    if (!n) return 0;
    if (out && outlen <= 0) return -1;
    int k = tt_cp_wcstombs(t, 0, w, n, out, out ? outlen : 0, nullptr, nullptr);
    return k < 0 ? -1 : k;
}
WCHAR *tt_a2w(const char *s, int len, unsigned cp)
{
    if (!s) return nullptr;
    int sl = len < 0 ? (int)strlen(s) : len;
    int n = tt_mb_to_utf16(cp, s, sl, nullptr, 0);
    if (n < 0 || (size_t)n > (SIZE_MAX / 2) - 1) return nullptr;
    WCHAR *w = (WCHAR *)malloc(((size_t)n + 1) * 2);
    if (!w) return nullptr;
    /* another count than before: another thread changes the program's string. From a copy then, one state and one length */
    if (n && __builtin_expect(tt_mb_to_utf16(cp, s, sl, w, n) != n, 0)) {
        free(w); w = nullptr;
        char *c = (char *)malloc((size_t)sl + 1);
        if (!c) return nullptr;
        memcpy(c, s, (size_t)sl);
        n = tt_mb_to_utf16(cp, c, sl, nullptr, 0);
        if (n >= 0 && (w = (WCHAR *)calloc((size_t)n + 1, 2)) && n) tt_mb_to_utf16(cp, c, sl, w, n);
        free(c);
        if (!w) return nullptr;
    }
    w[n] = 0;
    return w;
}
char *tt_w2a(const WCHAR *w, int len, unsigned cp)
{
    if (!w) return nullptr;
    int wl = len < 0 ? (int)tt_wcslen(w) : len;
    int n = tt_utf16_to_mb(cp, w, wl, nullptr, 0);
    if (n < 0) return nullptr;
    char *s = (char *)malloc((size_t)n + 1);
    if (!s) return nullptr;
    if (n && __builtin_expect(tt_utf16_to_mb(cp, w, wl, s, n) != n, 0)) {   /* as in tt_a2w */
        free(s); s = nullptr;
        WCHAR *c = (WCHAR *)malloc(((size_t)wl + 1) * 2);
        if (!c) return nullptr;
        for (int i = 0; i < wl; i++) c[i] = ((const volatile WCHAR *)w)[i];   /* (memcpy can go by bytes: a half of each of two characters, a 0 even) */
        n = tt_utf16_to_mb(cp, c, wl, nullptr, 0);
        if (n >= 0 && (s = (char *)calloc((size_t)n + 1, 1)) && n) tt_utf16_to_mb(cp, c, wl, s, n);
        free(c);
        if (!s) return nullptr;
    }
    s[n] = 0;
    return s;
}
char *tt_a2u(const char *s, int len, unsigned cp)
{
    if (!s) return nullptr;
    if (cp <= 3) cp = tt_cp_resolve(cp);
    if (!conv_table(cp) && cp != 65000 && cp != 42) { size_t n = len < 0 ? strlen(s) : (size_t)len; char *r = (char *)malloc(n + 1); if (r) { memcpy(r, s, n); r[n] = 0; } return r; }
    size_t n = len < 0 ? strlen(s) : (size_t)len;
    if (n < 256) {   /* one allocation: the UTF-16 step on the stack */
        WCHAR w[256];
        int k = n ? tt_mb_to_utf16(cp, s, (int)n, w, 256) : 0;
        if (k >= 0) return tt_w2u(w, k);
    }
    WCHAR *w = tt_a2w(s, len, cp);
    char *r = w ? tt_w2u(w, -1) : nullptr;
    free(w);
    return r;
}
char *tt_u2a(const char *s, int len, unsigned cp)
{
    if (!s) return nullptr;
    if (cp <= 3) cp = tt_cp_resolve(cp);
    if (!conv_table(cp) && cp != 65000 && cp != 42) { size_t n = len < 0 ? strlen(s) : (size_t)len; char *r = (char *)malloc(n + 1); if (r) { memcpy(r, s, n); r[n] = 0; } return r; }
    WCHAR *w = tt_u2w(s, len);
    char *r = w ? tt_w2a(w, -1, cp) : nullptr;
    free(w);
    return r;
}

/* the ANSI code page's single-byte characters for user32's CharUpperA / IsCharAlphaA family: case
 * pairs that exist in the code page, classes of the Unicode character a byte decodes to; DBCS lead
 * bytes are none of them */
namespace { struct acp_ctype { uint8_t up[256], lo[256], cls[256]; }; }
static std::atomic<acp_ctype *> acp_ctype_tab;
static __attribute__((noinline)) acp_ctype *build_acp_ctype()
{
    acp_ctype *c = (acp_ctype *)calloc(1, sizeof *c);
    if (!c) return nullptr;
    for (int b = 0; b < 256; b++) {
        c->up[b] = c->lo[b] = (uint8_t)b;
        char in = (char)b; WCHAR w;
        if (tt_acp_lead((unsigned char)b) || (b >= 0x80 && !tt_acp_table) || tt_mb_to_utf16(tt_acp, &in, 1, &w, 1) != 1) continue;
        if (b < 0x80) w = (WCHAR)b;   /* UTF-8: ASCII only */
        c->cls[b] = (u_isalpha(w) ? 1 : 0) | (u_isupper(w) ? 2 : 0) | (u_islower(w) ? 4 : 0) | (u_isdigit(w) ? 8 : 0);
        for (int k = 0; k < 2; k++) {
            WCHAR m = k ? tt_downcase16_hot(w) : tt_upcase16(w), back; char o[4];
            if (m == w || tt_utf16_to_mb(tt_acp, &m, 1, o, 4) != 1) continue;
            if (tt_mb_to_utf16(tt_acp, o, 1, &back, 1) != 1 || back != m) continue;   /* only a real mapping, no best fit */
            (k ? c->lo : c->up)[b] = (uint8_t)o[0];
        }
    }
    acp_ctype *expected = nullptr;
    if (!acp_ctype_tab.compare_exchange_strong(expected, c, std::memory_order_acq_rel)) { free(c); c = expected; }
    return c;
}
static inline acp_ctype *acp_ct() { acp_ctype *c = acp_ctype_tab.load(std::memory_order_acquire); return c ? c : build_acp_ctype(); }
unsigned char tt_acp_upper(unsigned char b) { acp_ctype *c = acp_ct(); return c ? c->up[b] : (unsigned char)tt_ascii_toupper(b); }
unsigned char tt_acp_lower(unsigned char b) { acp_ctype *c = acp_ct(); return c ? c->lo[b] : (unsigned char)tt_ascii_tolower(b); }
unsigned tt_acp_class(unsigned char b) { acp_ctype *c = acp_ct(); return c ? c->cls[b] : 0; }
/* CharUpperA / CharLowerA / CharUpperBuffA / CharLowerBuffA on an ANSI string: double-byte characters stay */
void tt_acp_case(char *s, size_t n, bool upper)
{
    for (size_t i = 0; i < n; i++) {
        unsigned char b = (unsigned char)s[i];
        if (tt_acp_lead(b)) { i++; continue; }
        s[i] = (char)(upper ? tt_acp_upper(b) : tt_acp_lower(b));
    }
}

/* ---------------------------------------------------------------- the process's code pages */

/* the OEM code page of a locale name ("ja-JP", "de_DE.UTF-8", "sr_RS@latin"): Windows' locale data,
 * falling back to shorter names; 65001 for Unicode-only and unknown locales */
static unsigned locale_oemcp(const char *v)
{
    if (!v || !*v || !strcmp(v, "C") || !strcmp(v, "POSIX") || !strncmp(v, "C.", 2)) v = "en-US";
    char name[64];
    size_t n = 0;
    for (; v[n] && v[n] != '.' && v[n] != '@' && n + 1 < sizeof name; n++) name[n] = v[n] == '_' ? '-' : (char)tt_ascii_tolower((unsigned char)v[n]);
    name[n] = 0;
    const char *at = strchr(v, '@');
    if (at && !strncmp(at, "@latin", 6) && n + 6 < sizeof name) {   /* sr_RS@latin: sr-Latn-RS */
        char *dash = strchr(name, '-');
        char tmp[64];
        if (dash) snprintf(tmp, sizeof tmp, "%.*s-latn%s", (int)(dash - name), name, dash);
        else snprintf(tmp, sizeof tmp, "%s-latn", name);
        snprintf(name, sizeof name, "%s", tmp);
    }
    for (;;) {
        int lo = 0, hi = (int)(sizeof cp_locales / sizeof cp_locales[0]) - 1;
        while (lo <= hi) {
            int mid = (lo + hi) / 2, c = strcmp(cp_locales[mid].name, name);
            if (!c) return cp_locales[mid].oemcp;
            if (c < 0) lo = mid + 1; else hi = mid - 1;
        }
        char *dash = strrchr(name, '-');
        if (!dash) return 65001;
        *dash = 0;
    }
}
/* the ANSI code page of a locale's OEM code page (Windows' locale data pairs them) */
static unsigned ansi_of_oem(unsigned oem)
{
    switch (oem) {
    case 437: case 850: return 1252;
    case 720: return 1256;
    case 737: return 1253;
    case 775: return 1257;
    case 852: return 1250;
    case 855: case 866: return 1251;
    case 857: return 1254;
    case 862: return 1255;
    }
    return oem;   /* 874, 932, 936, 949, 950, 1258, 65001 */
}
static unsigned oem_of_ansi(unsigned acp)
{
    switch (acp) {
    case 1250: return 852;
    case 1251: return 866;
    case 1252: return 850;
    case 1253: return 737;
    case 1254: return 857;
    case 1255: return 862;
    case 1256: return 720;
    case 1257: return 775;
    }
    return acp;
}
unsigned tt_locale_ansi_cp(const char *locale) { return ansi_of_oem(locale_oemcp(locale)); }
unsigned tt_locale_oem_cp(const char *locale) { return locale_oemcp(locale); }

/* <activeCodePage>UTF-8</activeCodePage> in the program's manifest (Windows 10 1903+) */
static bool manifest_wants_utf8(const char *m, size_t n)
{
    static const char tag[] = "activeCodePage";
    for (size_t i = 0; i + sizeof tag < n; i++) {
        if (memcmp(m + i, tag, sizeof tag - 1)) continue;
        size_t j = i + sizeof tag - 1;
        while (j < n && m[j] != '>' && m[j] != '<') j++;
        if (j >= n || m[j] != '>' || m[j - 1] == '/') continue;   /* a closing tag or an empty element */
        j++;
        while (j < n && (m[j] == ' ' || m[j] == '\t' || m[j] == '\r' || m[j] == '\n')) j++;
        if (n - j >= 5 && !tt_ascii_strncasecmp(m + j, "UTF-8", 5)) {
            size_t k = j + 5;
            while (k < n && (m[k] == ' ' || m[k] == '\t' || m[k] == '\r' || m[k] == '\n')) k++;
            if (k < n && m[k] == '<') return true;
        }
    }
    return false;
}

/* once, before the program's code runs: the system locale's code pages (TITANIA_LOCALE, else the
 * host's LC_ALL / LC_CTYPE / LANG), UTF-8 for a program whose manifest asks for it; TITANIA_CODEPAGE
 * or TITANIA_ACP (a code page number, or "utf8") overrides both */
static void code_pages(bool utf8_manifest, bool log, unsigned *acp_out, unsigned *oem_out)
{
    const char *loc = nullptr;
    for (const char *var : { "TITANIA_LOCALE", "LC_ALL", "LC_CTYPE", "LANG" }) { loc = getenv(var); if (loc && *loc) break; loc = nullptr; }
    unsigned oem = locale_oemcp(loc), acp = ansi_of_oem(oem);
    if (utf8_manifest) acp = oem = 65001;
    const char *vname = "TITANIA_CODEPAGE";
    const char *v = getenv(vname);
    if (!v || !*v) { vname = "TITANIA_ACP"; v = getenv(vname); }
    if (v && *v) {
        if (!tt_ascii_strcasecmp(v, "utf8") || !tt_ascii_strcasecmp(v, "utf-8")) acp = oem = 65001;
        else {
            errno = 0;
            char *end = nullptr;
            bool digit = v[0] >= '0' && v[0] <= '9';
            unsigned long c = digit ? strtoul(v, &end, 10) : 0;
            if (digit && errno == 0 && end && !*end && c <= 0xFFFFul && (c == 65001 || tt_cp_find((unsigned)c))) {
                acp = (unsigned)c;
                if (ansi_of_oem(oem) != acp) oem = acp == 65001 ? 65001 : oem_of_ansi(acp);
            }
            else if (log) tt_log("%s=%s: not a code page Titania knows, ignored\n", vname, v);
        }
    }
    *acp_out = acp; *oem_out = oem;
}
/* the system's code pages without a program's manifest (HKLM\...\Nls\CodePage: src/registry.cpp seed_locale) */
void tt_system_code_pages(unsigned *acp, unsigned *oem) { code_pages(false, false, acp, oem); }
void tt_codepage_init(const char *manifest, size_t manifest_len)
{
    unsigned acp, oem;
    code_pages(manifest && manifest_wants_utf8(manifest, manifest_len), true, &acp, &oem);
    tt_acp = acp;
    tt_oemcp = oem;
    tt_acp_table = acp == 65001 ? nullptr : tt_cp_find(acp);
    tt_acp_ascii = !tt_acp_table || tt_acp_table->ascii;
    console_cp = console_out_cp = oem;
    extern void tt_crt_mbcs_startup(void);   /* msvcrt_mbcs.cpp: _mbctype follows the ANSI code page */
    tt_crt_mbcs_startup();
    extern void tt_nls_codepage_sync(void);  /* ntdll_nls_ext.cpp: NlsAnsiCodePage / NlsMb*CodePageTag */
    tt_nls_codepage_sync();
}

/* ---------------------------------------------------------------- queries */

typedef struct { UINT MaxCharSize; BYTE DefaultChar[2]; BYTE LeadByte[12]; } CPINFO_;
struct CPINFOEXW_ { UINT MaxCharSize; BYTE DefaultChar[2], LeadByte[12]; WCHAR UnicodeDefaultChar; UINT CodePage; WCHAR CodePageName[260]; };
struct CPINFOEXA_ { UINT MaxCharSize; BYTE DefaultChar[2], LeadByte[12]; WCHAR UnicodeDefaultChar; UINT CodePage; char CodePageName[260]; };

/* the CPINFOEX fields of a code page: false if unknown */
static bool cp_info(UINT cp, CPINFOEXW_ *ci)
{
    cp = tt_cp_resolve(cp);
    memset(ci, 0, sizeof *ci);
    const char *name;
    if (cp == 65001 || cp == 65000) {
        ci->MaxCharSize = cp == 65001 ? 4 : 5;
        ci->DefaultChar[0] = '?';
        ci->UnicodeDefaultChar = 0xFFFD;
        name = cp == 65001 ? "65001 (UTF-8)" : "65000 (UTF-7)";
    } else if (const cp_table *t = tt_cp_find(cp)) {
        ci->MaxCharSize = t->maxchar;
        ci->DefaultChar[0] = (BYTE)(t->defmb >> 8 ? t->defmb >> 8 : t->defmb);
        ci->DefaultChar[1] = (BYTE)(t->defmb >> 8 ? t->defmb : 0);
        memcpy(ci->LeadByte, t->lead, 12);
        ci->UnicodeDefaultChar = t->defwc;
        name = t->name;
    } else return false;
    ci->CodePage = cp;
    for (int i = 0; name[i]; i++) ci->CodePageName[i] = (WCHAR)(unsigned char)name[i];
    return true;
}

static WINAPI UINT tt_GetACP(void) { return tt_acp; }
static WINAPI UINT tt_GetOEMCP(void) { return tt_oemcp; }
static WINAPI BOOL tt_AreFileApisANSI(void) { return !tt_file_apis_oem; }
static WINAPI void tt_SetFileApisToANSI(void) { tt_file_apis_oem = false; }
static WINAPI void tt_SetFileApisToOEM(void) { tt_file_apis_oem = true; }
/* the console's code pages start as the OEM code page; only valid code pages can be set. A process without a console
 * (DETACHED_PROCESS, a GUI program that allocated none) has none: 0, and setting one fails with ERROR_INVALID_HANDLE */
bool tt_console_attached(void);   /* kernel32.cpp */
bool tt_console_cp_io(bool output, UINT *get, const UINT *set);   /* console_output.cpp */
static WINAPI UINT tt_GetConsoleCP(void)
{
    if (!tt_console_attached()) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    UINT cp = console_cp;
    if (tt_console_cp_io(false, &cp, nullptr) && cp) return cp;
    return console_cp;
}
static WINAPI UINT tt_GetConsoleOutputCP(void)
{
    if (!tt_console_attached()) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    UINT cp = console_out_cp;
    if (tt_console_cp_io(true, &cp, nullptr) && cp) return cp;
    return console_out_cp;
}
static WINAPI BOOL tt_SetConsoleCP(UINT cp)
{
    if (cp != 65001 && !tt_cp_find(cp)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_console_attached()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    console_cp = cp;
    tt_console_cp_io(false, nullptr, &cp);
    return TRUE;
}
static WINAPI BOOL tt_SetConsoleOutputCP(UINT cp)
{
    if (cp != 65001 && !tt_cp_find(cp)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_console_attached()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    console_out_cp = cp;
    tt_console_cp_io(true, nullptr, &cp);
    return TRUE;
}
unsigned tt_console_cp(bool output)
{
    UINT cp = 0;
    if (tt_console_cp_io(output, &cp, nullptr) && cp) return cp;
    return output ? console_out_cp : console_cp;
}
static WINAPI BOOL tt_IsValidCodePage(UINT cp)
{
    /* the pseudo code pages CP_ACP etc. are not code pages */
    return cp == 65001 || cp == 65000 || tt_cp_find(cp) != nullptr;   /* CP_SYMBOL converts but is no installed code page (bug: TRUE) */
}
static WINAPI BOOL tt_GetCPInfo(UINT cp, CPINFO_ *out)
{
    CPINFOEXW_ ci;
    if (!out || !cp_info(cp, &ci)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    out->MaxCharSize = ci.MaxCharSize;
    memcpy(out->DefaultChar, ci.DefaultChar, 2);
    memcpy(out->LeadByte, ci.LeadByte, 12);
    return TRUE;
}
static WINAPI BOOL tt_GetCPInfoExW(UINT cp, DWORD flags, CPINFOEXW_ *out)
{
    CPINFOEXW_ ci;
    if (!out || !cp_info(cp, &ci)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    /* Win11 26100 ignores dwFlags on UTF-8 / UTF-7 fast path (GetCPInfoExW(CP_UTF8, 1, &ci) -> TRUE). */
    if (flags && ci.CodePage != 65001 && ci.CodePage != 65000) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    *out = ci;
    return TRUE;
}
static WINAPI BOOL tt_GetCPInfoExA(UINT cp, DWORD flags, CPINFOEXA_ *out)
{
    CPINFOEXW_ ci;
    if (!out || !cp_info(cp, &ci)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags && ci.CodePage != 65001 && ci.CodePage != 65000) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    memcpy(out, &ci, offsetof(CPINFOEXA_, CodePageName));
    for (int i = 0; i < 260; i++) out->CodePageName[i] = (char)ci.CodePageName[i];   /* the names are ASCII */
    return TRUE;
}
static WINAPI BOOL tt_IsDBCSLeadByteEx(UINT cp, BYTE b)
{
    const cp_table *t = tt_cp_find(tt_cp_resolve(cp));
    return t && t->maxchar == 2 && tt_cp_lead(t, b);
}
bool tt_acp_lead(unsigned char b) { const cp_table *t = tt_acp_table; return t && t->maxchar == 2 && tt_cp_lead(t, b); }
bool tt_acp_dbcs(void) { const cp_table *t = tt_acp_table; return t && t->maxchar == 2; }
static WINAPI BOOL tt_IsDBCSLeadByte(BYTE b)
{
    const cp_table *t = tt_acp_table;
    return t && t->maxchar == 2 && tt_cp_lead(t, b);
}

/* user32's character stepping: a lead byte and its trail byte are one character (never a NUL trail) */
static inline const char *cp_next(const cp_table *t, const char *s)
{
    if (!s || !*s) return s;
    return t && t->maxchar == 2 && tt_cp_lead(t, (unsigned char)s[0]) && s[1] ? s + 2 : s + 1;
}
static inline const char *cp_prev(const cp_table *t, const char *start, const char *ptr)
{
    /* Looks backwards only and never reads from start (Wine user32:wsprintf test_CharPrevA: a NULL or wild start
     * gives ptr - 1, a NUL before ptr is no stop, ptr <= start gives ptr). Most trail bytes are in the lead range
     * too, so the bytes before ptr - 1 decide by their run of lead range bytes: an odd run makes the last one a
     * lead byte and the previous character two bytes */
    if (ptr <= start) return ptr;
    const char *p = ptr - 1;
    bool two = false;
    if (t && t->maxchar == 2) for (const char *q = p; q > start && tt_cp_lead(t, (unsigned char)q[-1]); q--) two = !two;
    return two ? p - 1 : p;
}
const char *tt_cp_next_char(unsigned cp, const char *s) { return cp_next(conv_table(cp), s); }
static WINAPI LPSTR tt_CharNextA(LPCSTR s) { return (LPSTR)cp_next(tt_acp_table, s); }
static WINAPI LPSTR tt_CharPrevA(LPCSTR start, LPCSTR ptr) { return (LPSTR)cp_prev(tt_acp_table, start, ptr); }
static WINAPI LPSTR tt_CharNextExA(WORD cp, LPCSTR s, DWORD flags) { (void)flags; return (LPSTR)cp_next(tt_cp_find(tt_cp_resolve(cp)), s); }
static WINAPI LPSTR tt_CharPrevExA(WORD cp, LPCSTR start, LPCSTR ptr, DWORD flags) { (void)flags; return (LPSTR)cp_prev(tt_cp_find(tt_cp_resolve(cp)), start, ptr); }

/* CharToOem / OemToChar: ANSI (or UTF-16) <-> OEM code page, with best fit; n bytes or characters,
 * in place allowed */
static BOOL oem_conv(const void *s, void *d, DWORD n, bool to_oem, bool wide)
{
    if (!s || !d) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!n) return TRUE;
    size_t wbytes = 0;
    if (n > (DWORD)(INT32_MAX / 3) || !tt::checked_mul((size_t)n, sizeof(WCHAR), &wbytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS pst = 0;
    size_t src_bytes = (to_oem && wide) ? wbytes : (size_t)n;
    size_t dst_bytes = (!to_oem && wide) ? wbytes : (size_t)n;
    if (!tt_probe_read_range(s, src_bytes, &pst) || !tt_probe_write_range(d, dst_bytes, &pst))
        return FALSE;
    WCHAR *w = (WCHAR *)malloc(wbytes);
    if (!w) return FALSE;
    int wn;
    if (to_oem) {
        if (wide) { memcpy(w, s, wbytes); wn = (int)n; }
        else wn = tt_mb_to_utf16(tt_acp, (const char *)s, (int)n, w, (int)n);
        /* from UTF-16 a character may take two bytes (DBCS) or three (UTF-8): the whole conversion, as
         * Windows writes it (bug: cut at n bytes, the second character and the NUL missing) */
        int lim = (int)n;
        if (wide) { const cp_table *ot = tt_cp_is_utf8(tt_oemcp) ? nullptr : tt_cp_find(tt_oemcp); lim = (int)n * (ot ? ot->maxchar : 3); }
        /* CharToOem*W writes '_' for what the OEM code page lacks (Wine user32:text test_CharToOem_OemToChar) */
        const cp_table *ot = wide ? conv_table(tt_oemcp) : nullptr;
        if (wn > 0 && ot) tt_cp_wcstombs(ot, 0, w, wn, (char *)d, lim, "_", nullptr);
        else if (wn > 0) tt_utf16_to_mb(tt_oemcp, w, wn, (char *)d, lim);
    } else {
        /* OemToChar*W gives the glyphs of the control codes (01 is U+263A), the A functions do not */
        const cp_table *ot = wide ? conv_table(tt_oemcp) : nullptr;
        wn = ot ? tt_cp_mbstowcs(ot, MB_USEGLYPHCHARS, (const char *)s, (int)n, w, (int)n)
                : tt_mb_to_utf16(tt_oemcp, (const char *)s, (int)n, w, (int)n);
        if (wn > 0) {
            if (wide) memcpy(d, w, (size_t)wn * sizeof(WCHAR));
            else tt_utf16_to_mb(tt_acp, w, wn, (char *)d, (int)n);
        }
    }
    free(w);
    return TRUE;
}
static WINAPI BOOL tt_CharToOemBuffA(LPCSTR s, LPSTR d, DWORD n) { return oem_conv(s, d, n, true, false); }
static WINAPI BOOL tt_CharToOemA(LPCSTR s, LPSTR d)
{
    size_t len = 0;
    if (!s || !tt_safe_cstrnlen(s, 0x1000000, &len)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return oem_conv(s, d, (DWORD)len + 1, true, false);
}
static WINAPI BOOL tt_CharToOemBuffW(LPCWSTR s, LPSTR d, DWORD n) { return oem_conv(s, d, n, true, true); }
static WINAPI BOOL tt_CharToOemW(LPCWSTR s, LPSTR d)
{
    size_t len = 0;
    if (!s || !tt_safe_cwcsnlen(s, 0x1000000, &len)) return FALSE;
    return oem_conv(s, d, (DWORD)len + 1, true, true);
}
static WINAPI BOOL tt_OemToCharBuffA(LPCSTR s, LPSTR d, DWORD n) { return oem_conv(s, d, n, false, false); }
static WINAPI BOOL tt_OemToCharA(LPCSTR s, LPSTR d)
{
    size_t len = 0;
    if (!s || !tt_safe_cstrnlen(s, 0x1000000, &len)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return oem_conv(s, d, (DWORD)len + 1, false, false);
}
static WINAPI BOOL tt_OemToCharBuffW(LPCSTR s, LPWSTR d, DWORD n) { return oem_conv(s, d, n, false, true); }
static WINAPI BOOL tt_OemToCharW(LPCSTR s, LPWSTR d)
{
    size_t len = 0;
    if (!s || !tt_safe_cstrnlen(s, 0x1000000, &len)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return oem_conv(s, d, (DWORD)len + 1, false, true);
}

TT_EXPORTS("user32", codepage_user32, TT_X(CharNextA), TT_X(CharPrevA), TT_X(CharNextExA), TT_X(CharPrevExA),
    TT_X(CharToOemBuffA), TT_X(CharToOemA), TT_X(CharToOemBuffW), TT_X(CharToOemW), TT_X(OemToCharBuffA), TT_X(OemToCharA),
    TT_X(OemToCharBuffW), TT_X(OemToCharW))
TT_EXPORTS("kernel32", codepage,
    TT_X(GetACP), TT_X(GetOEMCP), TT_X(IsValidCodePage), TT_X(GetCPInfo), TT_X(GetCPInfoExW), TT_X(GetCPInfoExA),
    TT_X(IsDBCSLeadByte), TT_X(IsDBCSLeadByteEx), TT_X(AreFileApisANSI), TT_X(SetFileApisToANSI), TT_X(SetFileApisToOEM),
    TT_X(GetConsoleCP), TT_X(GetConsoleOutputCP), TT_X(SetConsoleCP), TT_X(SetConsoleOutputCP))
