/*
 * shlwapi Str* string functions and the small SH* string helpers, ANSI and Unicode from one
 * template each (kernelbase exports most of them on Windows 8+; the loader's kernelbase fallback
 * finds them here). Locale-aware comparisons go through CompareString (StrCmp, StrCmpI,
 * StrIsIntlEqual); the "C" variants compare code units. Expected values come from Microsoft's
 * documentation and Wine's shlwapi conformance tests (string.c, clsid.c, ordinal.c).
 * StrFormat*, wnsprintf and StrCmpLogicalW stay in src/shlwapi.cpp.
 */
#include "shlwapi_int.h"
#include "util/com_alloc.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/oleaut_decl.h"
#include "util/peek_len.h"
#include <limits.h>
#include <vector>

#define TT_NOSP __attribute__((no_stack_protector))

using namespace shl;

namespace {
constexpr DWORD NORM_IGNORECASE_ = 1, LOCALE_USER_DEFAULT_ = 0x400;
constexpr HRESULT E_NOT_SUFFICIENT_BUFFER_ = (HRESULT)0x8007007A;
/* pointers in the first 64 KB never point at a string: Windows' Str* functions survive them under
 * an exception handler, these check up front */
inline bool bad_ptr(const void *p) { return (ULONG_PTR)p < 0x10000; }

int WINAPI compare_w(DWORD flags, const WCHAR *a, int la, const WCHAR *b, int lb)
{
    return SHL_API("kernel32", CompareStringW, int, DWORD, DWORD, const WCHAR *, int, const WCHAR *, int)(LOCALE_USER_DEFAULT_, flags, a, la, b, lb);
}
int WINAPI compare_a(DWORD flags, const char *a, int la, const char *b, int lb)
{
    return SHL_API("kernel32", CompareStringA, int, DWORD, DWORD, const char *, int, const char *, int)(LOCALE_USER_DEFAULT_, flags, a, la, b, lb);
}
/* CompareString on at most n characters of each NUL-terminated string (n < 0: all) */
template <class C> int WINAPI locale_cmp(const C *a, const C *b, int n, bool ci)
{
    if (!a || !b) return a ? 1 : b ? -1 : 0;
    int la, lb;
    if (n < 0) {
        la = -1;
        lb = -1;
    } else {
        size_t max = (size_t)n, na = 0, nb = 0;   /* nothing behind the n characters is read */
        while (na < max && a[na]) na++;
        while (nb < max && b[nb]) nb++;
        la = (int)na;
        lb = (int)nb;
    }
    int r;
    if constexpr (sizeof(C) == 1)
        r = compare_a(ci ? NORM_IGNORECASE_ : 0, a, la, b, lb);
    else
        r = compare_w(ci ? NORM_IGNORECASE_ : 0, a, la, b, lb);
    return r ? r - 2 : 0;
}
/* StrCmpN*: a missing string is an invalid parameter (CompareString's 0, less 2) */
template <class C> int WINAPI bounded_cmp(const C *a, const C *b, int n, bool ci)
{
    if (a && b) return locale_cmp(a, b, n, ci);
    tt_set_last_error(87 /* ERROR_INVALID_PARAMETER */);
    return -2;
}
template <class C> BOOL WINAPI intl_equal(bool cs, const C *a, const C *b, int n)
{
    if (a && b) return !locale_cmp(a, b, n, !cs);
    tt_set_last_error(87 /* ERROR_INVALID_PARAMETER */);
    return FALSE;
}
/* code-unit comparison ("C" collation); ci: ASCII letters compare as lower case ('_' < 'a') and the result is the
 * difference of the characters, as on Windows 11 */
template <class C> int WINAPI ordinal_cmp(const C *a, const C *b, int n, bool ci)
{
    if (!a || !b) return a ? 1 : b ? -1 : 0;
    for (int i = 0; n < 0 || i < n; i++, a++, b++) {
        unsigned x = (std::make_unsigned_t<C>)(ci ? upc(*a) : *a), y = (std::make_unsigned_t<C>)(ci ? upc(*b) : *b);
        if (x != y) {
            if (!ci) return x < y ? -1 : 1;
            auto low = [](unsigned c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; };
            return (int)low(x) - (int)low(y);
        }
        if (!x) break;
    }
    return 0;
}
template <class C> inline bool ceq(C a, C b, bool ci) { return ci ? upc(a) == upc(b) : a == b; }
/* StrChrA & co. walk ANSI strings by character: a DBCS lead byte and its trail are one character,
 * read as a WORD (lead | trail << 8, the bytes as they lie in memory) as Windows' shlwapi does. The
 * WORD a caller passes is a double-byte character when its low byte is a lead byte, otherwise only
 * the low byte counts (a sign-extended char, (char)0xE9 -> 0xFFE9, still matches). Case-insensitive
 * forms fold single-byte characters with the ANSI code page's case pairs (CompareStringA with
 * NORM_IGNORECASE: 1252 a-umlaut matches A-umlaut); double-byte characters compare exactly.
 * (bug: the bytes were compared one by one: a trail byte matched a single-byte character, 0x5C in
 * Shift-JIS "SO" (83 5C) was found as a backslash.) */
inline unsigned ansi_char(unsigned c) { return acp_lead_fast((unsigned char)c) ? c & 0xFFFF : c & 0xFF; }
template <class C> C *WINAPI chr(const C *s, unsigned c, bool ci, size_t max = (size_t)-1)
{
    if (!s || bad_ptr(s)) return nullptr;
    if (sizeof(C) == 1) c = ansi_char(c);
    c = fold<C>(c, ci);
    int n;
    for (size_t i = 0; i < max && s[i]; i += (size_t)n) if (fold<C>(ch_at(s + i, &n), ci) == c) return (C *)s + i;
    return nullptr;
}
template <class C> C *WINAPI rchr(const C *s, const C *end, unsigned c, bool ci)
{
    if (!s || bad_ptr(s)) return nullptr;
    if (sizeof(C) == 1) c = ansi_char(c);
    c = fold<C>(c, ci);
    if (!end) end = s + slen(s);
    C *r = nullptr; int n;
    for (; s < end && *s; s += n) if (fold<C>(ch_at(s, &n), ci) == c) r = (C *)s;
    return r;
}
/* find matches at p (character by character) */
template <class C> bool WINAPI match_at(const C *p, const C *find, bool ci)
{
    while (*find) {
        int a, b;
        if (!*p || fold<C>(ch_at(p, &a), ci) != fold<C>(ch_at(find, &b), ci)) return false;
        p += a; find += b;
    }
    return true;
}
template <class C> C *WINAPI str_str(const C *s, const C *find, bool ci, size_t max = (size_t)-1)
{
    if (!s || !find || !*find || bad_ptr(s) || bad_ptr(find)) return nullptr;
    if (max != (size_t)-1 && max < slen(find)) return nullptr;
    int n;
    for (size_t i = 0; i < max && s[i]; i += (size_t)n) {   /* max bounds the start only */
        ch_at(s + i, &n);
        if (match_at(s + i, find, ci)) return (C *)s + i;
    }
    return nullptr;
}
/* StrRStrI: the last match that starts before end (it may run past end) */
template <class C> C *WINAPI rstr(const C *s, const C *end, const C *find)
{
    if (!s || !find || !*find) return nullptr;
    if (!end) end = s + slen(s);
    C *r = nullptr; int n;
    for (const C *p = s; p < end && *p; p += n) { ch_at(p, &n); if (match_at(p, find, true)) r = (C *)p; }
    return r;
}
/* the character at p is one of set's */
template <class C> bool WINAPI in_set(const C *p, const C *set, bool ci)
{
    int n; unsigned c = fold<C>(ch_at(p, &n), ci);
    for (const C *t = set; *t; t += n) if (fold<C>(ch_at(t, &n), ci) == c) return true;
    return false;
}
template <class C> int WINAPI spn(const C *s, const C *set, bool ci, bool in)
{
    if (!s || !set) return 0;
    const C *p = s; int n;
    for (; *p; p += n) { ch_at(p, &n); if (in_set(p, set, ci) != in) break; }
    return (int)(p - s);
}
template <class C> C *WINAPI pbrk(const C *s, const C *set)
{
    if (!s || !set) return nullptr;
    int n;
    for (; *s; s += n) { ch_at(s, &n); if (in_set(s, set, false)) return (C *)s; }
    return nullptr;
}
/* StrCpyN: at most n-1 characters and a NUL; StrCpyNX returns the NUL's address */
template <class C> C *WINAPI cpyn(C *d, const C *s, int n)
{
    if (!d || bad_ptr(d) || n <= 0) return d;
    if (s && !bad_ptr(s)) while (--n && *s) *d++ = *s++;
    *d = 0;
    return d;
}
template <class C> C *WINAPI dup(const C *s)
{
    if (!s) return nullptr;
    size_t n = slen(s);
    C *d = (C *)tt_local_alloc((n + 1) * sizeof(C), false);
    if (!d) return nullptr;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    d[n] = 0;
    return d;
}
template <class C> BOOL WINAPI trim(C *s, const C *set)
{
    if (!s || !set || !*set) return FALSE;
    size_t n = slen(s), b = 0, e;
    int k;
    while (b < n && in_set(s + b, set, false)) { ch_at(s + b, &k); b += (size_t)k; }
    e = b;   /* the end of the last character not in set (by character: a trail byte is no match) */
    for (size_t i = b; i < n; i += (size_t)k) { ch_at(s + i, &k); if (!in_set(s + i, set, false)) e = i + (size_t)k; }
    if (b == 0 && e == n) return FALSE;
    for (size_t i = 0; i < e - b; i++) s[i] = s[b + i];
    s[e - b] = 0;
    return TRUE;
}
/* StrToInt: an optional '-' and decimal digits, nothing else */
template <class C> int WINAPI to_int(const C *s)
{
    if (!s) return 0;
    bool neg = *s == '-'; if (neg) s++;
    unsigned v = 0;
    for (; *s >= '0' && *s <= '9'; s++) v = v * 10 + (unsigned)(*s - '0');
    return neg ? -(int)v : (int)v;
}
/* StrToInt(64)Ex: spaces, tabs and newlines, a sign, decimal digits or with STIF_SUPPORT_HEX "0x" and
 * hex digits (the sign does not apply to hex) */
template <class C> BOOL WINAPI TT_NOSP to_int64_ex(const C *s, DWORD flags, LONGLONG *out)
{
    if (!s) return FALSE;   /* Win11 26100: a NULL string leaves the output alone (StrToIntEx still zeroes it) */
    if (out) *out = 0;      /* ...but a parse failure zeroes it */
    while (*s == ' ' || *s == '\t' || *s == '\n') s++;
    bool neg = false;
    if (*s == '-' || *s == '+') { neg = *s == '-'; s++; }
    if (flags & 1 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        auto hex = [](C c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; };
        if (hex(s[2]) < 0) return FALSE;   /* "0x" without a hex digit (not "0" and a stray 'x') */
        ULONGLONG v = 0;
        for (s += 2; hex(*s) >= 0; s++) v = v << 4 | (ULONGLONG)hex(*s);
        if (out) *out = (LONGLONG)v;
        return TRUE;
    }
    if (*s < '0' || *s > '9') return FALSE;
    ULONGLONG v = 0;
    for (; *s >= '0' && *s <= '9'; s++) v = v * 10 + (ULONGLONG)(*s - '0');
    if (out) *out = neg ? -(LONGLONG)v : (LONGLONG)v;
    return TRUE;
}
template <class C> BOOL WINAPI TT_NOSP to_int_ex(const C *s, DWORD flags, int *out)
{
    if (out) *out = 0;
    LONGLONG v;
    if (!out || !to_int64_ex(s, flags, &v)) return FALSE;
    *out = (int)v;
    return TRUE;
}
/* StrCatChainW: append at 'at' (-1: the end), stop one short of cch, return the new end */
DWORD WINAPI cat_chain(WCHAR *d, DWORD cch, DWORD at, const WCHAR *s)
{
    if (at == (DWORD)-1) at = d ? (DWORD)slen(d) : 0;
    if (!cch || !d) return at;
    if (at == cch) at--;
    else if (at > cch) return at;
    if (s) while (at < cch - 1 && *s) d[at++] = *s++;
    d[at] = 0;
    return at;
}
/* StrFromTimeInterval: " 1 hr 6 min 40 sec" with at most 'digits' significant digits in all */
wstr time_interval(DWORD ms, int digits)
{
    DWORD secs = (DWORD)(((ULONGLONG)ms + 500) / 1000);
    DWORD v[3] = { secs / 3600, secs / 60 % 60, secs % 60 };
    static const char *const unit[3] = { " hr", " min", " sec" };
    wstr r;
    int first = v[0] ? 0 : v[1] ? 1 : 2;
    for (int i = first; i < 3 && digits > 0; i++) {
        char num[16]; int nd = snprintf(num, sizeof num, "%u", v[i]);
        for (int k = digits; k < nd; k++) num[k] = '0';   /* beyond the significant digits */
        digits -= nd;
        r += ' ';
        for (const char *c = num; *c; c++) r += (WCHAR)*c;
        for (const char *c = unit[i]; *c; c++) r += (WCHAR)*c;
    }
    return r;
}
/* SHStripMneumonic: drop the first '&' that marks a mnemonic ("&&" is a literal '&'); a CJK-style
 * "(&X)" goes as a whole. Returns the mnemonic character. */
template <class C> C WINAPI strip_mnemonic(C *s)
{
    if (!s) return 0;
    for (C *p = s; *p; p++) {
        if (*p != '&') continue;
        if (p[1] == '&') { p++; continue; }
        C ch = p[1];
        if (!ch) return 0;
        C *from = p + 1, *to = p;
        if (p > s && p[-1] == '(' && p[2] == ')') { to = p - 1; from = p + 3; }
        size_t n = slen(from);
        for (size_t i = 0; i <= n; i++) to[i] = from[i];
        return ch;
    }
    return s[0];
}
/* "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}" exactly */
template <class C> BOOL WINAPI TT_NOSP guid_from_string(const C *s, GUID *g)
{
    if (!s || !g) return FALSE;
    static const char pat[] = "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}";
    BYTE b[16]; int nb = 0, hi = -1;
    for (int i = 0; pat[i]; i++) {
        C c = s[i];
        if (pat[i] != 'x') { if (c != (C)pat[i]) return FALSE; continue; }
        int h = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        if (h < 0) return FALSE;
        if (hi < 0) hi = h; else { b[nb++] = (BYTE)(hi << 4 | h); hi = -1; }
    }
    if (s[38]) return FALSE;
    g->d1 = (DWORD)b[0] << 24 | (DWORD)b[1] << 16 | (DWORD)b[2] << 8 | b[3];
    g->d2 = (WORD)(b[4] << 8 | b[5]);
    g->d3 = (WORD)(b[6] << 8 | b[7]);
    for (int i = 0; i < 8; i++) g->d4[i] = b[8 + i];
    return TRUE;
}
/* SHStringFromGUID: 39 (the length with the NUL), or 0 when the buffer is shorter */
template <class C> int WINAPI TT_NOSP string_from_guid(const GUID *g, C *out, int cch)
{
    if (!g || !out || cch < 39) return 0;
    tt_guid_format_impl(*g, out, (size_t)cch, true, true);
    return 39;
}

struct FILETIME_ { DWORD lo, hi; };
/* STRRET (shtypes.h) */
struct STRRET_ { UINT type; union { WCHAR *ole; UINT offset; char cstr[260]; }; };
enum { STRRET_WSTR_ = 0, STRRET_OFFSET_ = 1, STRRET_CSTR_ = 2 };
void co_free(void *p) { tt_CoTaskMemFree(p); }
void *co_alloc(size_t n) { return tt_CoTaskMemAlloc(n); }
bool try_to_w(const char *s, wstr &out)
{
    out.clear();
    if (!s || !*s) return true;
    int n = tt_acp_to_utf16(s, -1, nullptr, 0);
    if (n <= 0) return n == 0;
    if (!tt::try_str_reserve(out, (size_t)n)) return false;
    out.resize((size_t)n);
    tt_acp_to_utf16(s, -1, &out[0], n);
    while (!out.empty() && !out.back()) out.pop_back();
    return true;
}
bool try_to_a(const WCHAR *w, size_t wlen, std::string &out)
{
    out.clear();
    if (!w || !wlen) return true;
    if (wlen > (size_t)INT_MAX) return false;
    int n = tt_utf16_to_acp(w, (int)wlen, nullptr, 0);
    if (n <= 0) return n == 0;
    if (!tt::try_str_reserve(out, (size_t)n)) return false;
    out.resize((size_t)n);
    tt_utf16_to_acp(w, (int)wlen, &out[0], n);
    while (!out.empty() && !out.back()) out.pop_back();
    return true;
}
/* the STRRET's text as UTF-16 (taking ownership of a WSTR); false: no string */
bool strret_text(STRRET_ *sr, const void *pidl, wstr &out, bool &wide)
{
    wide = false;
    STRRET_ local{};
    if (!sr || !tt_peek_copy(&local, sr, sizeof local)) return false;
    switch (local.type) {
    case STRRET_WSTR_: {
        wide = true;
        if (!tt_mem_writable(sr, sizeof(*sr)) || !local.ole) return false;
        std::u16string snap;
        if (!tt_peek_guest_wstr(local.ole, snap)) return false;
        if (!tt::try_str_reserve(out, snap.size())) return false;
        out.assign((const WCHAR *)snap.data(), snap.size());
        WCHAR *nil = nullptr;
        if (!tt_poke_copy(&sr->ole, &nil, sizeof nil)) return false;
        co_free(local.ole);
        return true;
    }
    case STRRET_CSTR_: {
        char tmp[sizeof(local.cstr) + 1];
        size_t n = strnlen(local.cstr, sizeof(local.cstr));
        memcpy(tmp, local.cstr, n);
        tmp[n] = '\0';
        return try_to_w(tmp, out);
    }
    case STRRET_OFFSET_: {
        const UINT off = local.offset;
        uint16_t cb = 0;
        if (!pidl || !tt_peek_copy(&cb, pidl, sizeof cb)) return false;
        std::string snap;
        if (cb) {
            if (cb < 2 || off >= cb || (uintptr_t)pidl > UINTPTR_MAX - off) return false;
            const char *s = (const char *)pidl + off;
            size_t rem = (size_t)(cb - off);
            tt_probe_str_status st = tt_peek_cstr_u8(s, snap, rem, false);
            if (st == TT_PROBE_STR_TOO_LONG) {
                if (!tt::try_str_reset_resize(snap, rem) || !tt_peek_copy(&snap[0], s, rem)) return false;
            } else if (st != TT_PROBE_STR_OK) {
                return false;
            }
            return try_to_w(snap.c_str(), out);
        }
        /* cb == 0: synthetic/zero-header PIDL (as Windows allows); fault-safe single-pass peek */
        if ((uintptr_t)pidl > UINTPTR_MAX - off) return false;
        const char *s = (const char *)pidl + off;
        if (!tt_peek_guest_astr(s, snap)) return false;
        return try_to_w(snap.c_str(), out);
    }
    }
    return false;
}

int WINAPI TT_NOSP char_type(WCHAR c)
{
    WORD t = 0;
    SHL_API("kernel32", GetStringTypeW, BOOL, DWORD, const WCHAR *, int, WORD *)(1 /* CT_CTYPE1 */, &c, 1, &t);
    return t;
}
enum { C1_SPACE_ = 8, C1_PUNCT_ = 0x10, C1_CNTRL_ = 0x20, C1_BLANK_ = 0x40, C1_XDIGIT_ = 0x80, C1_DIGIT_ = 4 };
} // namespace

/* ------------------------------------------------------------------ exports */

static WINAPI int tt_StrCmpA(const char *a, const char *b) { return locale_cmp(a, b, -1, false); }
static WINAPI int tt_StrCmpW(const WCHAR *a, const WCHAR *b) { return bounded_cmp(a, b, -1, false); }
static WINAPI int tt_StrCmpIA(const char *a, const char *b) { return locale_cmp(a, b, -1, true); }
static WINAPI int tt_StrCmpIW(const WCHAR *a, const WCHAR *b) { return bounded_cmp(a, b, -1, true); }
static WINAPI int tt_StrCmpNA(const char *a, const char *b, int n)
{
    if (!a || !b || n <= 0) return 0;
    size_t lim = (size_t)(n - 1);
    size_t la = 0;
    while (la < lim && a[la]) la++;
    size_t len = la + 1;
    size_t lb = 0;
    while (lb < len - 1 && b[lb]) lb++;
    len = lb + 1;
    /* preserve embedded NULs inside the len-byte slice so CompareStringA sees exact byte count */
    int r = compare_a(0, a, (int)len, b, (int)len);
    return r ? r - 2 : 0;
}
static WINAPI int tt_StrCmpNW(const WCHAR *a, const WCHAR *b, int n) { return bounded_cmp(a, b, n, false); }
static WINAPI int tt_StrCmpNIA(const char *a, const char *b, int n) { return bounded_cmp(a, b, n, true); }
static WINAPI int tt_StrCmpNIW(const WCHAR *a, const WCHAR *b, int n) { return bounded_cmp(a, b, n, true); }
static WINAPI int tt_StrCmpCA(const char *a, const char *b) { return ordinal_cmp(a, b, -1, false); }
static WINAPI int tt_StrCmpCW(const WCHAR *a, const WCHAR *b) { return ordinal_cmp(a, b, -1, false); }
static WINAPI int tt_StrCmpICA(const char *a, const char *b) { return ordinal_cmp(a, b, -1, true); }
static WINAPI int tt_StrCmpICW(const WCHAR *a, const WCHAR *b) { return ordinal_cmp(a, b, -1, true); }
static WINAPI int tt_StrCmpNCA(const char *a, const char *b, int n) { return n <= 0 ? 0 : ordinal_cmp(a, b, n, false); }
static WINAPI int tt_StrCmpNCW(const WCHAR *a, const WCHAR *b, int n) { return n <= 0 ? 0 : ordinal_cmp(a, b, n, false); }
static WINAPI int tt_StrCmpNICA(const char *a, const char *b, int n) { return n <= 0 ? 0 : ordinal_cmp(a, b, n, true); }
static WINAPI int tt_StrCmpNICW(const WCHAR *a, const WCHAR *b, int n) { return n <= 0 ? 0 : ordinal_cmp(a, b, n, true); }
static WINAPI BOOL tt_StrIsIntlEqualA(BOOL cs, const char *a, const char *b, int n) { return intl_equal(cs, a, b, n); }
static WINAPI BOOL tt_StrIsIntlEqualW(BOOL cs, const WCHAR *a, const WCHAR *b, int n) { return intl_equal(cs, a, b, n); }
/* ChrCmpI: 0 when the characters match, else their order (-1, 1), CompareString's as StrCmpI's */
static WINAPI TT_NOSP BOOL tt_ChrCmpIA(WORD a, WORD b) {
    unsigned ca = ansi_char(a), cb = ansi_char(b);
    if (ca == cb) return 0;
    char sa[3] = { (char)ca, (char)(ca >> 8), 0 };
    char sb[3] = { (char)cb, (char)(cb >> 8), 0 };
    int r = compare_a(NORM_IGNORECASE_, sa, -1, sb, -1);
    return r ? r - 2 : 0;
}
static WINAPI BOOL tt_ChrCmpIW(WCHAR a, WCHAR b) { return compare_w(NORM_IGNORECASE_, &a, 1, &b, 1) - 2; }

static WINAPI char *tt_StrChrA(const char *s, WORD c) { return chr(s, c, false); }
static WINAPI WCHAR *tt_StrChrW(const WCHAR *s, WCHAR c) { return chr(s, c, false); }
static WINAPI char *tt_StrChrIA(const char *s, WORD c) { return chr(s, c, true); }
static WINAPI WCHAR *tt_StrChrIW(const WCHAR *s, WCHAR c) { return chr(s, c, true); }
static WINAPI WCHAR *tt_StrChrNW(const WCHAR *s, WCHAR c, UINT max) { return chr(s, c, false, max); }
static WINAPI char *tt_StrRChrA(const char *s, const char *e, WORD c) { return rchr(s, e, c, false); }
static WINAPI WCHAR *tt_StrRChrW(const WCHAR *s, const WCHAR *e, WCHAR c) { return rchr(s, e, c, false); }
static WINAPI char *tt_StrRChrIA(const char *s, const char *e, WORD c) { return rchr(s, e, c, true); }
static WINAPI WCHAR *tt_StrRChrIW(const WCHAR *s, const WCHAR *e, WCHAR c) { return rchr(s, e, c, true); }
static WINAPI char *tt_StrStrA(const char *s, const char *f) { return str_str(s, f, false); }
static WINAPI WCHAR *tt_StrStrW(const WCHAR *s, const WCHAR *f) { return str_str(s, f, false); }
static WINAPI char *tt_StrStrIA(const char *s, const char *f) { return str_str(s, f, true); }
static WINAPI WCHAR *tt_StrStrIW(const WCHAR *s, const WCHAR *f) { return str_str(s, f, true); }
static WINAPI WCHAR *tt_StrStrNW(const WCHAR *s, const WCHAR *f, UINT max) { return str_str(s, f, false, max); }
static WINAPI WCHAR *tt_StrStrNIW(const WCHAR *s, const WCHAR *f, UINT max) { return str_str(s, f, true, max); }
static WINAPI char *tt_StrRStrIA(const char *s, const char *e, const char *f) { return rstr(s, e, f); }
static WINAPI WCHAR *tt_StrRStrIW(const WCHAR *s, const WCHAR *e, const WCHAR *f) { return rstr(s, e, f); }
static WINAPI int tt_StrSpnA(const char *s, const char *set) { return spn(s, set, false, true); }
static WINAPI int tt_StrSpnW(const WCHAR *s, const WCHAR *set) { return spn(s, set, false, true); }
static WINAPI int tt_StrCSpnA(const char *s, const char *set) { return spn(s, set, false, false); }
static WINAPI int tt_StrCSpnW(const WCHAR *s, const WCHAR *set) { return spn(s, set, false, false); }
static WINAPI int tt_StrCSpnIA(const char *s, const char *set) { return spn(s, set, true, false); }
static WINAPI int tt_StrCSpnIW(const WCHAR *s, const WCHAR *set) { return spn(s, set, true, false); }
static WINAPI char *tt_StrPBrkA(const char *s, const char *set) { return pbrk(s, set); }
static WINAPI WCHAR *tt_StrPBrkW(const WCHAR *s, const WCHAR *set) { return pbrk(s, set); }

static WINAPI char *tt_StrCpyNA(char *d, const char *s, int n) { cpyn(d, s, n); return d; }
static WINAPI WCHAR *tt_StrCpyNW(WCHAR *d, const WCHAR *s, int n) { cpyn(d, s, n); return d; }
static WINAPI char *tt_StrCpyNXA(char *d, const char *s, int n) { return cpyn(d, s, n); }
static WINAPI WCHAR *tt_StrCpyNXW(WCHAR *d, const WCHAR *s, int n) { return cpyn(d, s, n); }
static WINAPI WCHAR *tt_StrCpyW(WCHAR *d, const WCHAR *s)
{
    if (d && s) { size_t n = slen(s); for (size_t i = 0; i <= n; i++) d[i] = s[i]; }
    return d;
}
static WINAPI WCHAR *tt_StrCatW(WCHAR *d, const WCHAR *s) { if (d && s) tt_StrCpyW(d + slen(d), s); return d; }
template <class C> static C *cat_buff(C *d, const C *s, int cch)
{
    if (!d) return nullptr;
    int n = (int)slen(d);
    if (cch - n > 0) cpyn(d + n, s, cch - n);
    return d;
}
static WINAPI char *tt_StrCatBuffA(char *d, const char *s, int cch) { return cat_buff(d, s, cch); }
static WINAPI WCHAR *tt_StrCatBuffW(WCHAR *d, const WCHAR *s, int cch) { return cat_buff(d, s, cch); }
/* StrNCat: at most n-1 characters of the source */
static WINAPI char *tt_StrNCatA(char *d, const char *s, int n) { if (d) cpyn(d + slen(d), s, n); return d; }
static WINAPI WCHAR *tt_StrNCatW(WCHAR *d, const WCHAR *s, int n) { if (d) cpyn(d + slen(d), s, n); return d; }
static WINAPI DWORD tt_StrCatChainW(WCHAR *d, DWORD cch, DWORD at, const WCHAR *s) { return cat_chain(d, cch, at, s); }
static WINAPI char *tt_StrDupA(const char *s) { return dup(s); }
static WINAPI WCHAR *tt_StrDupW(const WCHAR *s) { return dup(s); }
static WINAPI BOOL tt_StrTrimA(char *s, const char *set) { return trim(s, set); }
static WINAPI BOOL tt_StrTrimW(WCHAR *s, const WCHAR *set) { return trim(s, set); }

static WINAPI int tt_StrToIntA(const char *s) { return to_int(s); }
static WINAPI int tt_StrToIntW(const WCHAR *s) { return to_int(s); }
static WINAPI TT_NOSP BOOL tt_StrToIntExA(const char *s, DWORD f, int *o) { return to_int_ex(s, f, o); }
static WINAPI TT_NOSP BOOL tt_StrToIntExW(const WCHAR *s, DWORD f, int *o) { return to_int_ex(s, f, o); }
static WINAPI TT_NOSP BOOL tt_StrToInt64ExA(const char *s, DWORD f, LONGLONG *o) { return to_int64_ex(s, f, o); }
static WINAPI TT_NOSP BOOL tt_StrToInt64ExW(const WCHAR *s, DWORD f, LONGLONG *o) { return to_int64_ex(s, f, o); }

static WINAPI int tt_StrFromTimeIntervalW(WCHAR *buf, UINT cch, DWORD ms, int digits)
{
    if (!buf || bad_ptr(buf)) return 0;
    if (!cch) { size_t n = 0; return tt_peek_len(buf, &n) ? (int)n : 0; }
    wstr r = time_interval(ms, digits);
    size_t n = r.size() < cch ? r.size() : (size_t)cch - 1;
    if (!tt_mem_writable(buf, (n + 1) * sizeof(WCHAR))) return 0;
    put(buf, r.c_str(), r.size(), cch);
    return (int)slen(buf);
}
static WINAPI int tt_StrFromTimeIntervalA(char *buf, UINT cch, DWORD ms, int digits)
{
    if (!buf || bad_ptr(buf)) return 0;
    if (!cch) { size_t n = 0; return tt_peek_len(buf, &n) ? (int)n : 0; }
    std::string r = to_a(time_interval(ms, digits).c_str());
    size_t n = r.size() < cch ? r.size() : (size_t)cch - 1;
    if (!tt_mem_writable(buf, n + 1)) return 0;
    put(buf, r.c_str(), r.size(), cch);
    return (int)slen(buf);
}

/* StrRetToBuf: a WSTR that does not fit gives E_NOT_SUFFICIENT_BUFFER and an empty buffer; CSTR and
 * OFFSET strings are cut to the buffer (S_OK for W, as Windows does) */
static WINAPI HRESULT tt_StrRetToBufW(STRRET_ *sr, const void *pidl, WCHAR *buf, UINT cch)
{
    if (!sr || !buf || !cch) return E_INVALIDARG;
    WCHAR z = 0;
    if (!tt_probe_poke_copy(buf, &z, sizeof z)) return E_POINTER;
    wstr t; bool wide;
    if (!strret_text(sr, pidl, t, wide)) return E_FAIL;
    size_t n = t.size() < (size_t)cch - 1 ? t.size() : (size_t)cch - 1;
    if ((n && !tt_probe_poke_copy(buf, t.c_str(), n * sizeof(WCHAR))) ||
        !tt_probe_poke_copy(buf + n, &z, sizeof z))
        return E_POINTER;
    if (wide && t.size() >= cch) {
        if (!tt_probe_poke_copy(buf, &z, sizeof z)) return E_POINTER;
        return E_NOT_SUFFICIENT_BUFFER_;
    }
    return S_OK;
}
static WINAPI HRESULT tt_StrRetToBufA(STRRET_ *sr, const void *pidl, char *buf, UINT cch)
{
    if (!sr || !buf || !cch) return E_INVALIDARG;
    char z = 0;
    if (!tt_probe_poke_copy(buf, &z, sizeof z)) return E_POINTER;
    wstr t; bool wide;
    if (!strret_text(sr, pidl, t, wide)) return E_FAIL;
    std::string a;
    if (!try_to_a(t.data(), t.size(), a)) return E_OUTOFMEMORY;
    size_t n = a.size() < (size_t)cch - 1 ? a.size() : (size_t)cch - 1;
    if ((n && !tt_probe_poke_copy(buf, a.c_str(), n)) ||
        !tt_probe_poke_copy(buf + n, &z, sizeof z))
        return E_POINTER;
    return a.size() >= cch ? E_NOT_SUFFICIENT_BUFFER_ : S_OK;
}
static WINAPI HRESULT tt_StrRetToStrW(STRRET_ *sr, const void *pidl, WCHAR **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_poke(out, (WCHAR *)nullptr)) return E_POINTER;
    if (!sr) return E_INVALIDARG;
    wstr t; bool wide;
    if (!strret_text(sr, pidl, t, wide)) return E_FAIL;
    WCHAR *r = (WCHAR *)co_alloc((t.size() + 1) * sizeof(WCHAR));
    if (!r) return E_OUTOFMEMORY;
    put(r, t.c_str(), t.size(), t.size() + 1);
    if (!tt_poke(out, r)) { tt_CoTaskMemFree(r); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_StrRetToStrA(STRRET_ *sr, const void *pidl, char **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_poke(out, (char *)nullptr)) return E_POINTER;
    if (!sr) return E_INVALIDARG;
    wstr t; bool wide;
    if (!strret_text(sr, pidl, t, wide)) return E_FAIL;
    std::string a;
    if (!try_to_a(t.data(), t.size(), a)) return E_OUTOFMEMORY;
    char *r = (char *)co_alloc(a.size() + 1);
    if (!r) return E_OUTOFMEMORY;
    put(r, a.c_str(), a.size(), a.size() + 1);
    if (!tt_poke(out, r)) { tt_CoTaskMemFree(r); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_StrRetToBSTR(STRRET_ *sr, const void *pidl, WCHAR **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_poke(out, (WCHAR *)nullptr)) return E_POINTER;
    if (!sr) return E_INVALIDARG;
    wstr t; bool wide;
    if (!strret_text(sr, pidl, t, wide)) return E_FAIL;
    WCHAR *b = tt_alloc_bstr(t.c_str(), t.size());
    if (!b) return E_OUTOFMEMORY;
    if (!tt_poke(out, b)) { tt_SysFreeString(b); return E_POINTER; }
    return S_OK;
}

/* SHAnsiToAnsi / SHUnicodeToUnicode: StrCpyN, returning chars written with NUL, or 0 on truncation */
static WINAPI TT_NOSP DWORD tt_SHAnsiToAnsi(const char *s, char *d, int n)
{
    if (!d || n <= 0) return 0;
    char z = 0;
    if (!s) return tt_poke_copy(d, &z, 1) ? 1 : 0;
    size_t len = 0;
    uint8_t ch = 0;
    while (len < (size_t)n) {
        if (!tt_peek_u8(s + len, &ch)) return 0;
        if (!ch) break;
        len++;
    }
    size_t copy = len < (size_t)n ? len : (size_t)(n - 1);
    if ((copy && !tt_copy_guest(d, s, copy)) || !tt_poke_copy(d + copy, &z, 1)) return 0;
    return len >= (size_t)n ? 0 : (DWORD)(len + 1);
}
static WINAPI TT_NOSP DWORD tt_SHUnicodeToUnicode(const WCHAR *s, WCHAR *d, int n)
{
    if (!d || n <= 0) return 0;
    WCHAR z = 0;
    if (!s) return tt_poke_copy(d, &z, sizeof z) ? 1 : 0;
    size_t len = 0;
    uint16_t ch = 0;
    while (len < (size_t)n) {
        if (!tt_peek_u16(s + len, &ch)) return 0;
        if (!ch) break;
        len++;
    }
    size_t copy = len < (size_t)n ? len : (size_t)(n - 1);
    if ((copy && !tt_copy_guest(d, s, copy * sizeof(WCHAR))) || !tt_poke_copy(d + copy, &z, sizeof z)) return 0;
    return len >= (size_t)n ? 0 : (DWORD)(len + 1);
}
/* SHAnsiToUnicode(CP) / SHUnicodeToAnsi(CP): converted and cut to the buffer at a character
 * boundary; the characters written with the NUL */
static WINAPI int tt_SHAnsiToUnicodeCP(UINT cp, const char *s, WCHAR *d, int n)
{
    if (!d || n <= 0) return 0;
    WCHAR z = 0;
    if (!tt_poke_copy(d, &z, sizeof z)) return 0;
    if (!s) return 1;
    std::string in;
    if (!tt_peek_guest_astr(s, in)) return 0;
    auto mb2wc = SHL_API("kernel32", MultiByteToWideChar, int, UINT, DWORD, const char *, int, WCHAR *, int);
    int need = mb2wc(cp, 0, in.c_str(), -1, nullptr, 0);
    if (need <= 0) return 0;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &bytes)) return 0;
    WCHAR *t = (WCHAR *)malloc(bytes);
    if (!t) return 0;
    int got = mb2wc(cp, 0, in.c_str(), -1, t, need);
    if (got <= 0) { free(t); return 0; }
    if (got > need) got = need;
    if (got <= n) {
        bool ok = tt_poke_copy(d, t, (size_t)got * sizeof(WCHAR));
        free(t);
        return ok ? got : 0;
    }
    int k = n - 1;
    if (got - 1 < k) k = got - 1;
    if (k > 0 && k < got - 1 && t[(size_t)k - 1] >= 0xD800 && t[(size_t)k - 1] <= 0xDBFF) k--;   /* keep surrogate pairs whole */
    bool ok = (!k || tt_poke_copy(d, t, (size_t)k * sizeof(WCHAR))) && tt_poke_copy(d + k, &z, sizeof z);
    free(t);
    return ok ? k + 1 : 0;
}
static WINAPI int tt_SHAnsiToUnicode(const char *s, WCHAR *d, int n) { return tt_SHAnsiToUnicodeCP(0 /* CP_ACP */, s, d, n); }
static WINAPI TT_NOSP int tt_SHUnicodeToAnsiCP(UINT cp, const WCHAR *s, char *d, int n)
{
    if (!d || n <= 0) return 0;
    char z = 0;
    if (!tt_poke_copy(d, &z, 1)) return 0;
    if (!s) return 1;
    size_t slen_w = 0;
    uint16_t ch = 0;
    for (;;) {
        if (!tt_peek_u16(s + slen_w, &ch)) return 0;
        if (!ch) break;
        slen_w++;
    }
    auto lalloc = SHL_API("kernel32", LocalAlloc, void *, UINT, SIZE_T);
    auto lfree  = SHL_API("kernel32", LocalFree, void *, void *);
    WCHAR sstack[256];
    WCHAR *sw = sstack;
    if (slen_w >= 256) {
        size_t sbytes = 0;
        if (!tt::checked_mul(slen_w + 1, sizeof(WCHAR), &sbytes) || !lalloc) return 0;
        sw = (WCHAR *)lalloc(0, sbytes);
        if (!sw) return 0;
    }
    if (slen_w && !tt_peek_copy(sw, s, slen_w * sizeof(WCHAR))) {
        if (sw != sstack && lfree) lfree(sw);
        return 0;
    }
    sw[slen_w] = 0;
    slen_w = slen(sw);

    auto wc2mb = SHL_API("kernel32", WideCharToMultiByte, int, UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    int need = wc2mb(cp, 0, sw, -1, nullptr, 0, nullptr, nullptr);
    char dstack[512];
    if (need > 0 && need <= n) {
        char *tmp = need <= 512 ? dstack : (lalloc ? (char *)lalloc(0, (SIZE_T)need) : nullptr);
        int ret = 0;
        if (tmp) {
            int r = wc2mb(cp, 0, sw, -1, tmp, need, nullptr, nullptr);
            if (r > 0 && tt_poke_copy(d, tmp, (size_t)r)) ret = r;
            if (tmp != dstack && lfree) lfree(tmp);
        }
        if (sw != sstack && lfree) lfree(sw);
        return ret;
    }
    /* the longest prefix of whole characters (surrogate pairs together) that fits with the NUL */
    size_t k = 0;
    int bytes = 0;
    while (k < slen_w) {
        int units = sw[k] >= 0xD800 && sw[k] <= 0xDBFF && k + 1 < slen_w && sw[k + 1] >= 0xDC00 && sw[k + 1] <= 0xDFFF ? 2 : 1;
        int b = wc2mb(cp, 0, sw + k, units, nullptr, 0, nullptr, nullptr);
        if (b <= 0 || bytes + b > n - 1) break;
        bytes += b; k += (size_t)units;
    }
    bool ok = true;
    if (bytes) {
        char *tmp = bytes <= 512 ? dstack : (lalloc ? (char *)lalloc(0, (SIZE_T)bytes) : nullptr);
        if (!tmp || wc2mb(cp, 0, sw, (int)k, tmp, bytes, nullptr, nullptr) <= 0 || !tt_poke_copy(d, tmp, (size_t)bytes))
            ok = false;
        if (tmp && tmp != dstack && lfree) lfree(tmp);
    }
    if (sw != sstack && lfree) lfree(sw);
    return ok && tt_poke_copy(d + bytes, &z, 1) ? bytes + 1 : 0;
}
static WINAPI int tt_SHUnicodeToAnsi(const WCHAR *s, char *d, int n) { return tt_SHUnicodeToAnsiCP(0, s, d, n); }
/* DoesStringRoundTrip: whether the text survives the trip through the ANSI code page */
static WINAPI BOOL tt_DoesStringRoundTripW(const WCHAR *s, char *d, int n)
{
    if (!s || !d || n <= 0) return FALSE;
    tt_SHUnicodeToAnsi(s, d, n);
    wstr back = to_w(d);
    return back == wstr(s);
}
static WINAPI BOOL tt_DoesStringRoundTripA(const char *s, char *d, int n)
{
    if (!s || !d || n <= 0) return FALSE;
    cpyn(d, s, n);
    return slen(s) < (size_t)n;
}
static WINAPI int tt_SHStripMneumonicA(char *s) { return (unsigned char)strip_mnemonic(s); }
static WINAPI DWORD tt_SHStripMneumonicW(WCHAR *s) { return (WCHAR)strip_mnemonic(s); }
static WINAPI TT_NOSP BOOL tt_GUIDFromStringA(const char *s, GUID *g) { return guid_from_string(s, g); }
static WINAPI TT_NOSP BOOL tt_GUIDFromStringW(const WCHAR *s, GUID *g) { return guid_from_string(s, g); }
static WINAPI TT_NOSP int tt_SHStringFromGUIDA(const GUID *g, char *s, int n) { return string_from_guid(g, s, n); }
static WINAPI TT_NOSP int tt_SHStringFromGUIDW(const GUID *g, WCHAR *s, int n) { return string_from_guid(g, s, n); }

/* IsChar*: the character's CT_CTYPE1 class */
static WINAPI TT_NOSP BOOL tt_IsCharBlankW(WCHAR c) { return (char_type(c) & C1_BLANK_) != 0; }
static WINAPI TT_NOSP BOOL tt_IsCharCntrlW(WCHAR c) { return (char_type(c) & C1_CNTRL_) != 0; }
static WINAPI TT_NOSP BOOL tt_IsCharDigitW(WCHAR c) { return (char_type(c) & C1_DIGIT_) != 0; }
static WINAPI TT_NOSP BOOL tt_IsCharPunctW(WCHAR c) { return (char_type(c) & C1_PUNCT_) != 0; }
static WINAPI TT_NOSP BOOL tt_IsCharSpaceW(WCHAR c) { return (char_type(c) & C1_SPACE_) != 0; }
static WINAPI TT_NOSP BOOL tt_IsCharXDigitW(WCHAR c) { return (char_type(c) & C1_XDIGIT_) != 0; }
static WINAPI TT_NOSP BOOL tt_IsCharSpaceA(char c) { return (unsigned char)c < 0x80 && tt_IsCharSpaceW((WCHAR)(unsigned char)c); }

/* SHFormatDateTime: the local date and/or time of a UTC FILETIME, GetDateFormat/GetTimeFormat style.
 * FDTF_SHORTTIME 1, SHORTDATE 2, LONGDATE 4, LONGTIME 8 (the long forms win); the reading-order
 * marks Windows adds without FDTF_NOAUTOREADINGORDER are left out. */
static int format_date_time(const FILETIME_ *ft, const DWORD *pflags, WCHAR *buf, UINT cch)
{
    if (!buf || !cch || !ft) return 0;
    DWORD f = pflags ? *pflags : 3;
    typedef struct { WORD y, m, dow, d, h, mi, s, ms; } ST;
    FILETIME_ lt; ST st;
    if (!SHL_API("kernel32", FileTimeToLocalFileTime, BOOL, const FILETIME_ *, FILETIME_ *)(ft, &lt) ||
        !SHL_API("kernel32", FileTimeToSystemTime, BOOL, const FILETIME_ *, ST *)(&lt, &st)) return 0;
    auto gdf = SHL_API("kernel32", GetDateFormatW, int, DWORD, DWORD, const ST *, const WCHAR *, WCHAR *, int);
    auto gtf = SHL_API("kernel32", GetTimeFormatW, int, DWORD, DWORD, const ST *, const WCHAR *, WCHAR *, int);
    wstr r;
    WCHAR t[128];
    if (f & 6) {
        if (gdf(LOCALE_USER_DEFAULT_, f & 4 ? 2 /* DATE_LONGDATE */ : 1 /* DATE_SHORTDATE */, &st, nullptr, t, 128) > 0) r += t;
    }
    if (f & 9) {
        if (gtf(LOCALE_USER_DEFAULT_, f & 8 ? 0 : 2 /* TIME_NOSECONDS */, &st, nullptr, t, 128) > 0) { if (!r.empty()) r += ' '; r += t; }
    }
    if (r.empty()) return 0;
    put(buf, r.c_str(), r.size(), cch);
    return (int)slen(buf) + 1;
}
static WINAPI int tt_SHFormatDateTimeW(const FILETIME_ *ft, DWORD *flags, WCHAR *buf, UINT cch) { return format_date_time(ft, flags, buf, cch); }
static WINAPI int tt_SHFormatDateTimeA(const FILETIME_ *ft, DWORD *flags, char *buf, UINT cch)
{
    if (!buf || !cch) return 0;
    WCHAR w[256];
    if (!format_date_time(ft, flags, w, 256)) return 0;
    put_a(buf, w, cch);
    return (int)slen(buf) + 1;
}

TT_EXPORTS("shlwapi", shlwapi_str,
    TT_X(StrCmpA), TT_X(StrCmpW), TT_X(StrCmpIA), TT_X(StrCmpIW), TT_X(StrCmpNA), TT_X(StrCmpNW),
    TT_X(StrCmpNIA), TT_X(StrCmpNIW), TT_X(StrCmpCA), TT_X(StrCmpCW), TT_X(StrCmpICA), TT_X(StrCmpICW),
    TT_X(StrCmpNCA), TT_X(StrCmpNCW), TT_X(StrCmpNICA), TT_X(StrCmpNICW),
    TT_X(StrIsIntlEqualA), TT_X(StrIsIntlEqualW),
    { "IntlStrEqWorkerA", (void *)tt_StrIsIntlEqualA }, { "IntlStrEqWorkerW", (void *)tt_StrIsIntlEqualW },
    TT_X(ChrCmpIA), TT_X(ChrCmpIW),
    TT_X(StrChrA), TT_X(StrChrW), TT_X(StrChrIA), TT_X(StrChrIW), TT_X(StrChrNW),
    TT_X(StrRChrA), TT_X(StrRChrW), TT_X(StrRChrIA), TT_X(StrRChrIW),
    TT_X(StrStrA), TT_X(StrStrW), TT_X(StrStrIA), TT_X(StrStrIW), TT_X(StrStrNW), TT_X(StrStrNIW),
    TT_X(StrRStrIA), TT_X(StrRStrIW), TT_X(StrSpnA), TT_X(StrSpnW), TT_X(StrCSpnA), TT_X(StrCSpnW),
    TT_X(StrCSpnIA), TT_X(StrCSpnIW), TT_X(StrPBrkA), TT_X(StrPBrkW),
    TT_X(StrCpyNA), TT_X(StrCpyNW), { "StrNCpyW", (void *)tt_StrCpyNW },
    TT_X(StrCpyNXA), TT_X(StrCpyNXW), TT_X(StrCpyW), TT_X(StrCatW),
    TT_X(StrCatBuffA), TT_X(StrCatBuffW), TT_X(StrNCatA), TT_X(StrNCatW), TT_X(StrCatChainW),
    TT_X(StrDupA), TT_X(StrDupW), TT_X(StrTrimA), TT_X(StrTrimW),
    TT_X(StrToIntA), TT_X(StrToIntW), TT_X(StrToIntExA), TT_X(StrToIntExW),
    TT_X(StrToInt64ExA), TT_X(StrToInt64ExW), TT_X(StrFromTimeIntervalA), TT_X(StrFromTimeIntervalW),
    TT_X(StrRetToBufA), TT_X(StrRetToBufW), TT_X(StrRetToStrA), TT_X(StrRetToStrW), TT_X(StrRetToBSTR),
    TT_X(SHAnsiToAnsi), TT_X(SHUnicodeToUnicode), TT_X(SHAnsiToUnicode), TT_X(SHAnsiToUnicodeCP),
    TT_X(SHUnicodeToAnsi), TT_X(SHUnicodeToAnsiCP),
    TT_X(DoesStringRoundTripA), TT_X(DoesStringRoundTripW), TT_X(SHStripMneumonicA), TT_X(SHStripMneumonicW),
    TT_X(GUIDFromStringA), TT_X(GUIDFromStringW), TT_X(SHStringFromGUIDA), TT_X(SHStringFromGUIDW),
    TT_X(IsCharBlankW), TT_X(IsCharCntrlW), TT_X(IsCharDigitW), TT_X(IsCharPunctW),
    TT_X(IsCharSpaceA), TT_X(IsCharSpaceW), TT_X(IsCharXDigitW),
    TT_X(SHFormatDateTimeA), TT_X(SHFormatDateTimeW))
/* shell32 also exports a few of them (forwarding to shlwapi / kernel32 on Windows) */
TT_EXPORTS("shell32", shell32_str,
    TT_X(StrChrA), TT_X(StrChrW), TT_X(StrChrIA), TT_X(StrChrIW),
    TT_X(StrRChrA), TT_X(StrRChrW), TT_X(StrRChrIA), TT_X(StrRChrIW),
    TT_X(StrStrA), TT_X(StrStrW), TT_X(StrStrIA), TT_X(StrStrIW),
    TT_X(StrRStrIA), TT_X(StrRStrIW),
    TT_X(StrCmpNA), TT_X(StrCmpNW), TT_X(StrCmpNIA), TT_X(StrCmpNIW),
    TT_X(StrCpyNW),
    { "StrNCpyA", (void *)tt_StrCpyNA }, { "StrNCmpA", (void *)tt_StrCmpNA }, { "StrNCmpW", (void *)tt_StrCmpNW },
    { "StrNCmpIA", (void *)tt_StrCmpNIA }, { "StrNCmpIW", (void *)tt_StrCmpNIW })
