/*
 * The scanf family (msvcrt, UCRT) with MSVC's rules, for char and WCHAR input from strings and streams:
 *   - size prefixes hh h l ll L I I32 I64 j z t w; "l" is 32-bit (LLP64); long double is double;
 *   - %s %c %[ store narrow or wide text by prefix and function width: in narrow functions %S/%C and
 *     %ls are wide; in wide functions %s is wide unless the UCRT caller asked for ISO behaviour
 *     (no _CRT_INTERNAL_SCANF_LEGACY_WIDE_SPECIFIERS), then %s is narrow and %ls wide;
 *   - the secure variants (_s, _CRT_INTERNAL_SCANF_SECURECRT) take a buffer size in characters after
 *     each %s %c %[ pointer; a too-small buffer gets an empty string and ends the scan;
 *   - %n stores the characters read so far; %p reads a pointer in hex; %i detects 0x and 0;
 *   - the result counts assignments; EOF if the input ends before the first conversion;
 *   - the decimal point is that of the _l functions' locale, else the current one's; errno stays as it is, but for a character
 *     that has no counterpart in the other width: EILSEQ (Win11 26100).
 * Arguments are read in pointer-sized slots, which matches the variadic ABI of both architectures.
 */
#include "titania.h"
#include "crt_locale.h"
#include "crt_x87.h"
#include "crt_refuse.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include <math.h>
#include <string>
#include <type_traits>

extern "C" TT_CRT_WINAPI int tt_crt_with_stream(void *fp, int (TT_CRT_WINAPI *fn)(void *), void *arg);   /* msvcrt_io.cpp */

namespace {

constexpr int EOF_ = -1, EILSEQ_ = 42;
constexpr uint64_t SCANF_SECURECRT = 1, SCANF_LEGACY_WIDE = 2;
constexpr uint64_t SCANF_MSVCRT = 1ull << 40;   /* Titania's: msvcrt.dll's own exports (hh is int, %p takes no 0x) */
constexpr uint64_t SCANF_NO_FLOAT = 1ull << 41; /* Titania's: ntdll.dll's sscanf rejects floating-point specifiers */

template <class F> F crt(const char *n) { return (F)tt_builtin_lookup("msvcrt", n); }

struct args_cursor {
    const uint8_t *p;
    void *ptr() { void *v; memcpy(&v, p, sizeof v); p += sizeof(void *); return v; }
    unsigned size() { ULONG_PTR v; memcpy(&v, p, sizeof v); p += sizeof(void *); return (unsigned)v; }
};

/* input sources: a counted string, or a CRT stream (fgetc/ungetc; scan_stream has its lock) */
template <class C> struct str_src {
    const C *s; size_t n, pos = 0;
    /* the end stays the end (bug: after the terminator had been read once, the next read went past it) */
    int get() { if (pos >= n) { pos++; return EOF_; } if (!s[pos]) { n = pos; pos++; return EOF_; } return (int)(unsigned)(typename std::make_unsigned<C>::type)s[pos++]; }
    void unget(int c) { pos--; (void)c; }
};
struct file_src {
    void *f; size_t pos = 0;
    int get() { static int (CDECL *g)(void *) = crt<int (CDECL *)(void *)>("_fgetc_nolock"); int c = g(f); pos++; return c; }
    void unget(int c) { static int (CDECL *u)(int, void *) = crt<int (CDECL *)(int, void *)>("_ungetc_nolock"); pos--; if (c != EOF_) u(c, f); }
};
struct wfile_src {
    void *f; size_t pos = 0;
    int get() { static unsigned short (CDECL *g)(void *) = crt<unsigned short (CDECL *)(void *)>("_fgetwc_nolock"); unsigned short c = g(f); pos++; return c == 0xFFFF ? EOF_ : c; }
    void unget(int c) { static unsigned short (CDECL *u)(unsigned short, void *) = crt<unsigned short (CDECL *)(unsigned short, void *)>("_ungetwc_nolock"); pos--; if (c != EOF_) u((unsigned short)c, f); }
};
struct con_src {
    size_t pos = 0;
    int get() { static int (CDECL *g)(void) = crt<int (CDECL *)(void)>("_getche"); int c = g(); pos++; return c; }
    void unget(int c) { static int (CDECL *u)(int) = crt<int (CDECL *)(int)>("_ungetch"); pos--; if (c != EOF_) u(c); }
};
struct wcon_src {
    size_t pos = 0;
    int get() { static unsigned short (CDECL *g)(void) = crt<unsigned short (CDECL *)(void)>("_getwche"); unsigned short c = g(); pos++; return c == 0xFFFF ? EOF_ : c; }
    void unget(int c) { static unsigned short (CDECL *u)(unsigned short) = crt<unsigned short (CDECL *)(unsigned short)>("_ungetwch"); pos--; if (c != EOF_) u((unsigned short)c); }
};

bool is_space(int c) { return c == ' ' || (c >= 9 && c <= 13); }
int digit_val(int c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'z' ? c - 'a' + 10 : c >= 'A' && c <= 'Z' ? c - 'A' + 10 : 99; }

/* text converted between widths for %s/%c/%[ stores (Win11 26100, sweep221 chars.*). To wide: msvcrt.dll by the _l
 * functions' locale, else the current one; ucrtbase.dll makes each signed char a unit (0x80 is U+FF80), whatever the locale,
 * and never decodes a sequence (sweep280 sscanf_%ls.*) */
std::u16string to_wide(const std::string &s, void *loc, bool ms)
{
    if (ms) return crt_to_wide(crt_ctype_cp(loc), s.data(), s.size());
    std::u16string r;
    for (char c : s) r += (char16_t)(signed char)c;
    return r;
}
/* ucrtbase.dll storing wide text takes the byte behind a lead byte of the current locale along, whatever it is, and drops it. In
 * UTF-8 the two (or a byte that is no lead byte) are EILSEQ if they are no character; in 932 nothing is (sweeps 241 and 280) */
template <class Src> [[gnu::noinline]] void take_trail(Src &in, int c)
{
    unsigned cp = crt_ctype_cp(nullptr, true);
    char b[2] = { (char)c, 0 }; WCHAR w; size_t n = 1;
    if (crt_mb_char(cp, b, 1, &w) == -2) { int t = in.get(); if (t == EOF_) in.unget(t); else { b[1] = (char)t; n = 2; } }
    if (cp == 65001 && crt_mb_char(cp, b, n, &w) < 0) errno = EILSEQ_;
}
/* to narrow: by the current locale, even in the _l functions; what has no bytes there is nothing, and ok gets false */
std::string to_narrow(const std::u16string &w, bool &ok, bool ucrt)
{
    unsigned cp = crt_ctype_cp(nullptr, ucrt);
    if (cp == 65001) return crt_to_narrow(cp, (const WCHAR *)w.data(), w.size());
    std::string r;
    for (char16_t c : w) { char b[4]; int n = crt_wc_char(cp, (WCHAR)c, b); if (n > 0) r.append(b, (size_t)n); else { ok = false; errno = EILSEQ_; } }
    return r;
}

struct set_t { bool neg = false; std::u16string ranges; };   /* pairs lo,hi */
bool in_set(const set_t &s, int c)
{
    bool hit = false;
    for (size_t i = 0; i + 1 < s.ranges.size(); i += 2) if (c >= s.ranges[i] && c <= s.ranges[i + 1]) { hit = true; break; }
    return hit != s.neg;
}

/* integer conversions and %n store through the size their prefix names */
void store_int(void *dst, int size, uint64_t v)
{
    switch (size) {
    case 1: *(short *)dst = (short)v; break;
    case 2: *(char *)dst = (char)v; break;
    case 4: *(uint64_t *)dst = v; break;
    case 5: *(ULONG_PTR *)dst = (ULONG_PTR)v; break;
    default: *(int *)dst = (int)v; break;                /* int and long are 32-bit */
    }
}

/* twice the room for a number's len characters, and its terminator, in big */
[[gnu::noinline, gnu::cold]] char *grow(std::string &big, const char *num, size_t len)
{
    bool first = big.empty();
    big.resize(2 * len + 1);
    if (first) memcpy(big.data(), num, len);
    return big.data();
}

template <class C, class Src>
WINAPI int scan(Src &in, const C *fmt, args_cursor &ap, bool wide_fn, uint64_t opt, void *loc)
{
    int assigned = 0, conversions = 0;
    bool secure = opt & SCANF_SECURECRT, legacy = !wide_fn || (opt & SCANF_LEGACY_WIDE);
    /* msvcrt.dll's swscanf: empty or whitespace-only input is 0, not WEOF (Win11 26100) */
    auto at_eof_failure = [&]() { return conversions == 0 && assigned == 0 ? ((opt & SCANF_MSVCRT) && wide_fn ? 0 : EOF_) : assigned; };
    auto null_dst = [&]() {
        if (opt & SCANF_MSVCRT) crt_refuse<CRT_SHARED>();
        else crt_refuse<CRT_UCRT>();
        return EOF_;
    };
    auto uch = [](C ch) { return (int)(unsigned)(typename std::make_unsigned<C>::type)ch; };   /* bug: format bytes >= 0x80 were negative */
    for (const C *f = fmt; *f; f++) {
        if (is_space(*f)) {                                  /* whitespace matches any amount */
            int c; while ((c = in.get()) != EOF_ && is_space(c)) {}
            in.unget(c);
            continue;
        }
        if (*f != '%') {
            int c = in.get();
            if (c == EOF_) return at_eof_failure();
            if (c != uch(*f)) { in.unget(c); return assigned; }
            continue;
        }
        f++;
        if (*f == '%') {
            int c; while ((c = in.get()) != EOF_ && is_space(c)) {}
            if (c == EOF_) return at_eof_failure();
            if (c != '%') { in.unget(c); return assigned; }
            continue;
        }
        bool suppress = false;
        if (*f == '*') { suppress = true; f++; }
        size_t width = 0;
        /* width digits and size prefixes in any order, as Microsoft's parser takes them ("%h02d" and
         * "%2h0d" are widths 2 and 20; bug: only width-then-size was understood) */
        int size = 0;                                      /* 0 int, 1 short, 2 char, 3 long(32), 4 64-bit, 5 ptr-size, 6 long double */
        int text_w = 0;                                    /* 0: by specifier, 1: narrow, 2: wide */
        for (;;) {
            if (*f >= '0' && *f <= '9') { size_t d = (size_t)(*f++ - '0'); width = width > (SIZE_MAX - d) / 10 ? SIZE_MAX - 1 : width * 10 + d; continue; }
            if (*f == 'h') { f++; if (*f == 'h') { size = (opt & SCANF_MSVCRT) ? 0 : 2; f++; } else { size = 1; text_w = 1; } }
            else if (*f == 'l') { f++; if (*f == 'l') { size = 4; f++; } else { size = 3; text_w = 2; } }
            else if (*f == 'L') { size = 6; f++; }
            else if (*f == 'w') { text_w = 2; f++; }
            else if (*f == 'j' || *f == 'z' || *f == 't') { size = (*f == 'j') ? 4 : 5; f++; }
            else if (*f == 'I') {
                if (f[1] == '6' && f[2] == '4') { size = 4; f += 3; }
                else if (f[1] == '3' && f[2] == '2') { size = 0; f += 3; }
                else { size = 5; f++; }
            }
            else break;
        }
        int type = uch(*f);
        if (!type) break;
        if (type == 'n') {
            if (!suppress) {
                void *dst = ap.ptr();
                if (secure && !dst) return null_dst();
                store_int(dst, size, in.pos);
            }
            continue;
        }
        int low = type | 0x20;                              /* (a wide format char above 0xFF is no float, bug: truncated) */
        bool flt = low == 'f' || low == 'g' || low == 'e' || low == 'a';
        if ((opt & SCANF_NO_FLOAT) && flt) return assigned;
        /* text conversions */
        if (type == 's' || type == 'c' || type == '[' || type == 'S' || type == 'C') {
            bool wide_store;
            if (text_w) wide_store = text_w == 2;
            else if (type == 'S' || type == 'C') wide_store = !(wide_fn && legacy);
            else wide_store = wide_fn && legacy;
            set_t set;
            if (type == '[') {
                if (size == 1 && !(opt & SCANF_MSVCRT)) {   /* the UCRT has no %h[ (Win11 26100, sweep341) */
                    if (secure) crt_refuse<CRT_UCRT>();
                    return assigned;
                }
                f++;
                if (*f == '^') { set.neg = true; f++; }
                if (*f == ']') { set.ranges += u']'; set.ranges += u']'; f++; }
                while (*f && *f != ']') {
                    int lo = uch(*f);
                    if (f[1] == '-' && f[2] && f[2] != ']') { int hi = uch(f[2]); if (hi < lo) { int t = lo; lo = hi; hi = t; } set.ranges += (char16_t)lo; set.ranges += (char16_t)hi; f += 3; }
                    else { set.ranges += (char16_t)lo; set.ranges += (char16_t)lo; f++; }
                }
                if (!*f) return assigned;
            }
            bool is_c = type == 'c' || type == 'C';
            if (!width) width = is_c ? 1 : (size_t)-1;
            int c = 0;
            if (!is_c && type != '[') { while ((c = in.get()) != EOF_ && is_space(c)) {} in.unget(c); }
            std::u16string token;
            auto collect = [&](auto trails) __attribute__((always_inline)) {
                while (token.size() < width) {
                    c = in.get();
                    if (c == EOF_) { if (!token.empty()) in.unget(c); break; }
                    bool ok = is_c ? true : type == '[' ? in_set(set, c) : !is_space(c);
                    if (!ok) { in.unget(c); break; }
                    token += (char16_t)c;
                    if (trails() && c >= 0x80) take_trail(in, c);
                }
            };
            if (sizeof(C) == 1 && wide_store && !suppress && !(opt & SCANF_MSVCRT)) collect(std::true_type()); else collect(std::false_type());
            if (token.empty()) return c == EOF_ ? at_eof_failure() : assigned;
            conversions++;
            if (suppress) continue;
            void *dst = ap.ptr();
            unsigned cap = secure ? ap.size() : 0xFFFFFFFFu;
            if (secure && !dst) return null_dst();
            /* the token's characters are input characters */
            std::u16string wtok; std::string ntok; bool ok = true;
            if (sizeof(C) == 1) { ntok.assign(token.begin(), token.end()); if (wide_store) wtok = to_wide(ntok, loc, opt & SCANF_MSVCRT); }
            else { wtok = token; if (!wide_store) ntok = to_narrow(token, ok, !(opt & SCANF_MSVCRT)); }
            size_t len = wide_store ? wtok.size() : ntok.size(), need = len + (is_c ? 0 : 1);
            if (need > cap) {   /* too small: what fits is written, then the first character cleared (as Windows leaves it) */
                if (cap) {
                    size_t k = len < cap ? len : cap;
                    if (wide_store) { memcpy(dst, wtok.data(), k * 2); *(WCHAR *)dst = 0; } else { memcpy(dst, ntok.data(), k); *(char *)dst = 0; }
                }
                return assigned;
            }
            if (wide_store) { memcpy(dst, wtok.data(), len * 2); if (!is_c) ((WCHAR *)dst)[len] = 0; }
            else { memcpy(dst, ntok.data(), len); if (!is_c) ((char *)dst)[len] = 0; }
            if (!ok && ntok.empty() && (opt & SCANF_MSVCRT)) return assigned;    /* characters without bytes alone end msvcrt.dll's scan */
            assigned++;
            continue;
        }
        /* numbers: skip whitespace, then collect the longest valid prefix within the width */
        int c;
        while ((c = in.get()) != EOF_ && is_space(c)) {}
        if (c == EOF_) return at_eof_failure();
        if (!width) width = (size_t)-1;
        char room[128], *num = room; size_t len = 0, last = sizeof room - 1;   /* the characters taken; more than fit there: in big */
        std::string big;
        auto take = [&](int ch) __attribute__((always_inline)) {
            if (__builtin_expect(len == last, 0)) { num = grow(big, num, len); last = big.size() - 1; }
            num[len++] = (char)ch;
            c = len < width ? in.get() : EOF_;
        };
        auto done = [&]() __attribute__((always_inline)) { if (c != EOF_ || len < width) in.unget(c); };
        if (flt) {
            if (c == '+' || c == '-') take(c);
            int hexf = 0;
            if (!(opt & SCANF_MSVCRT) && c == '0' && len < width) { take(c); if ((c == 'x' || c == 'X') && len < width) { take(c); hexf = 1; } }
            bool digits = len && num[len - 1] == '0', whole = true;
            const C *dp;                                         /* what printf writes and strtod reads; narrow it may be several bytes */
            bool ucrt = !(opt & SCANF_MSVCRT);
            if constexpr (sizeof(C) == 1) dp = crt_decimal_point(loc, ucrt); else dp = crt_decimal_point_w(loc, ucrt);
            size_t at = 0, dl = 0;                               /* where num has it: dl characters, '.' for the host's strtod */
            auto isd = [&](int ch) { return hexf ? digit_val(ch) < 16 : (ch >= '0' && ch <= '9'); };
            if (!digits && !hexf && ((c | 0x20) == 'i' || (c | 0x20) == 'n')) {        /* "inf", "infinity", "nan": the longest complete one */
                const char *word = (c | 0x20) == 'i' ? "infinity" : "nan";
                size_t k = 0;
                while (word[k] && c != EOF_ && (c | 0x20) == word[k] && len < width) { take(c); k++; }
                bool ok = word[k] == 0 || (word[0] == 'i' && k == 3);   /* stopped right after "inf" */
                if (!ok) { if (c == EOF_ && len < width) return at_eof_failure(); done(); return assigned; }
            } else {
                while (c != EOF_ && isd(c)) { digits = true; take(c); }
                if (*dp && c == uch(*dp)) {
                    at = len;
                    while (dp[dl] && c == uch(dp[dl])) { take(c); dl++; }
                    whole = !dp[dl];                             /* a part of it ends the number */
                    while (whole && c != EOF_ && isd(c)) { digits = true; take(c); }
                }
                if (!digits) { done(); return assigned; }
                if (whole && ((!hexf && (c == 'e' || c == 'E')) || (hexf && (c == 'p' || c == 'P')))) {
                    take(c);
                    if (c == '+' || c == '-') take(c);
                    bool expdigits = false;
                    while (c != EOF_ && c >= '0' && c <= '9') { take(c); expdigits = true; }
                    /* "1e" and "1e+" are no number: the characters are consumed (bug: read as 1) */
                    if (!expdigits) { if (c == EOF_ && len < width) return at_eof_failure(); done(); return assigned; }
                }
            }
            done();
            conversions++;
            if (suppress) continue;
            num[len] = 0;
            if (dl) { num[at] = '.'; if (dl > 1) memmove(num + at + 1, num + at + dl, len + 1 - at - dl); }
            void *dst = ap.ptr();
            if (secure && !dst) return null_dst();
            int *err = &errno, saved = *err;
            unsigned rounding = opt & SCANF_MSVCRT ? 0 : X87ReadRounding::ucrt();
            *err = 0;
            if (size == 3 || size == 6) {
                double v;
                if (__builtin_expect(len > 19, 0)) crt_cut_digits(num, opt & SCANF_MSVCRT ? 19 : 768);
                { X87ReadRounding mode(rounding); v = strtod(num, nullptr); }
                *(double *)dst = __builtin_expect(*err, 0) ? crt_out_of_range(v, num, rounding) : v;
            } else {   /* rounded once (bug: through double) */
                float v;
                if (__builtin_expect(len > 20, 0)) crt_cut_digits(num, opt & SCANF_MSVCRT ? 20 : 768);
                { X87ReadRounding mode(rounding); v = strtof(num, nullptr); }
                *(float *)dst = __builtin_expect(*err, 0) ? crt_out_of_range(v, num, rounding) : v;
            }
            *err = saved;
            assigned++;
            continue;
        }
        if (type == 'P' && (opt & SCANF_MSVCRT)) type = 'p';
        int base = type == 'd' || type == 'u' ? 10 : type == 'o' ? 8 : type == 'x' || type == 'X' || type == 'p' ? 16 : type == 'i' ? 0 : -1;
        if (base < 0) {
            /* msvcrt.dll: '%' and any other character matches that character; the UCRT stops there */
            if (!(opt & SCANF_MSVCRT) || c != type) { in.unget(c); return assigned; }
            continue;
        }
        bool neg = false;
        if (c == '+' || c == '-') { neg = c == '-'; take(c); }
        if ((base == 0 || (base == 16 && !(type == 'p' && (opt & SCANF_MSVCRT)))) && c == '0' && len < width) {
            take(c);
            if ((c == 'x' || c == 'X') && len < width) { take(c); base = 16; }
            else if (base == 0) base = 8;
        }
        if (base == 0) base = 10;
        bool digits = len && num[len - 1] == '0';
        uint64_t v = 0;
        while (c != EOF_ && digit_val(c) < base) { v = v * (uint64_t)base + (uint64_t)digit_val(c); digits = true; take(c); }
        done();
        if (!digits) return assigned;
        conversions++;
        if (suppress) continue;
        if (neg) v = (uint64_t)(-(int64_t)v);
        void *dst = ap.ptr();
        if (secure && !dst) return null_dst();
        store_int(dst, type == 'p' ? 5 : size, v);
        assigned++;
    }
    return assigned;
}

WINAPI __attribute__((noinline, cold)) int refuse_null(uint64_t opt)
{
    if (opt & SCANF_NO_FLOAT) { errno = EINVAL; return EOF_; }
    crt_refuse<CRT_SHARED>();
    return EOF_;
}

template <class C> int scan_string(const C *s, size_t n, const C *fmt, const void *va, bool wide_fn, uint64_t opt, void *loc = nullptr)
{
    if (!s || !fmt) return refuse_null(opt);
    str_src<C> in{ s, n };
    args_cursor ap{ (const uint8_t *)va };
    return scan(in, fmt, ap, wide_fn, opt, loc);
}
/* one lock for the whole scan, as the UCRT (bug: one for each character, so two threads got each other's digits) */
template <class Src, class C> int scan_stream(void *f, const C *fmt, const void *va, bool wide_fn, uint64_t opt, void *loc)
{
    if (!f || !fmt) return refuse_null(opt);
    auto run = [&]() { Src in{ f }; args_cursor ap{ (const uint8_t *)va }; return scan(in, fmt, ap, wide_fn, opt, loc); };
    struct thunk { decltype(run) &fn; static TT_CRT_WINAPI int call(void *r) { return ((thunk *)r)->fn(); } } t{ run };
    return tt_crt_with_stream(f, &thunk::call, &t);
}

} // namespace

/* ---- UCRT entry points ---- */
static CDECL TT_NOSP int tt___stdio_common_vsscanf(uint64_t opt, const char *s, size_t n, const char *fmt, void *loc, const void *va)
{ return scan_string(s, n, fmt, va, false, opt, loc); }
static CDECL TT_NOSP int tt___stdio_common_vswscanf(uint64_t opt, const WCHAR *s, size_t n, const WCHAR *fmt, void *loc, const void *va)
{ return scan_string(s, n, fmt, va, true, opt, loc); }
static CDECL TT_NOSP __attribute__((noinline)) int tt___stdio_common_vfscanf(uint64_t opt, void *f, const char *fmt, void *loc, const void *va)
{ return scan_stream<file_src>(f, fmt, va, false, opt, loc); }
static CDECL TT_NOSP __attribute__((noinline)) int tt___stdio_common_vfwscanf(uint64_t opt, void *f, const WCHAR *fmt, void *loc, const void *va)
{ return scan_stream<wfile_src>(f, fmt, va, true, opt, loc); }

/* ---- msvcrt entry points (legacy wide specifiers) ---- */
#define VARIADIC(name, C, wide, opt, srcparams, call) \
    static CDECL TT_NOSP int tt_##name srcparams { tt_va_list ap; tt_va_start(ap, fmt); int r = call; tt_va_end(ap); return r; }
VARIADIC(sscanf, char, false, 0, (const char *s, const char *fmt, ...), scan_string(s, (size_t)-1, fmt, (const void *)ap, false, SCANF_MSVCRT))
static CDECL TT_NOSP int ntdll_sscanf(const char *s, const char *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = scan_string(s, (size_t)-1, fmt, (const void *)ap, false, SCANF_MSVCRT | SCANF_NO_FLOAT); tt_va_end(ap); return r; }
VARIADIC(sscanf_s, char, false, 1, (const char *s, const char *fmt, ...), scan_string(s, (size_t)-1, fmt, (const void *)ap, false, SCANF_SECURECRT | SCANF_MSVCRT))
VARIADIC(swscanf, WCHAR, true, 2, (const WCHAR *s, const WCHAR *fmt, ...), scan_string(s, (size_t)-1, fmt, (const void *)ap, true, SCANF_LEGACY_WIDE | SCANF_MSVCRT))
VARIADIC(swscanf_s, WCHAR, true, 3, (const WCHAR *s, const WCHAR *fmt, ...), scan_string(s, (size_t)-1, fmt, (const void *)ap, true, SCANF_LEGACY_WIDE | SCANF_SECURECRT | SCANF_MSVCRT))
static CDECL TT_NOSP int tt__sscanf_l(const char *s, const char *fmt, void *loc, ...) { tt_va_list ap; tt_va_start(ap, loc); int r = scan_string(s, (size_t)-1, fmt, (const void *)ap, false, SCANF_MSVCRT, loc); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__swscanf_l(const WCHAR *s, const WCHAR *fmt, void *loc, ...) { tt_va_list ap; tt_va_start(ap, loc); int r = scan_string(s, (size_t)-1, fmt, (const void *)ap, true, SCANF_LEGACY_WIDE | SCANF_MSVCRT, loc); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__sscanf_s_l(const char *s, const char *fmt, void *loc, ...) { tt_va_list ap; tt_va_start(ap, loc); int r = scan_string(s, (size_t)-1, fmt, (const void *)ap, false, SCANF_SECURECRT | SCANF_MSVCRT, loc); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__swscanf_s_l(const WCHAR *s, const WCHAR *fmt, void *loc, ...) { tt_va_list ap; tt_va_start(ap, loc); int r = scan_string(s, (size_t)-1, fmt, (const void *)ap, true, SCANF_LEGACY_WIDE | SCANF_SECURECRT | SCANF_MSVCRT, loc); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__snscanf(const char *s, size_t n, const char *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = scan_string(s, n, fmt, (const void *)ap, false, SCANF_MSVCRT); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__snscanf_l(const char *s, size_t n, const char *fmt, void *loc, ...) { tt_va_list ap; tt_va_start(ap, loc); int r = scan_string(s, n, fmt, (const void *)ap, false, SCANF_MSVCRT, loc); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__snwscanf(const WCHAR *s, size_t n, const WCHAR *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = scan_string(s, n, fmt, (const void *)ap, true, SCANF_LEGACY_WIDE | SCANF_MSVCRT); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__snwscanf_l(const WCHAR *s, size_t n, const WCHAR *fmt, void *loc, ...) { tt_va_list ap; tt_va_start(ap, loc); int r = scan_string(s, n, fmt, (const void *)ap, true, SCANF_LEGACY_WIDE | SCANF_MSVCRT, loc); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__snscanf_s(const char *s, size_t n, const char *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = scan_string(s, n, fmt, (const void *)ap, false, SCANF_SECURECRT | SCANF_MSVCRT); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__snscanf_s_l(const char *s, size_t n, const char *fmt, void *loc, ...) { tt_va_list ap; tt_va_start(ap, loc); int r = scan_string(s, n, fmt, (const void *)ap, false, SCANF_SECURECRT | SCANF_MSVCRT, loc); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__snwscanf_s(const WCHAR *s, size_t n, const WCHAR *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = scan_string(s, n, fmt, (const void *)ap, true, SCANF_LEGACY_WIDE | SCANF_SECURECRT | SCANF_MSVCRT); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__snwscanf_s_l(const WCHAR *s, size_t n, const WCHAR *fmt, void *loc, ...) { tt_va_list ap; tt_va_start(ap, loc); int r = scan_string(s, n, fmt, (const void *)ap, true, SCANF_LEGACY_WIDE | SCANF_SECURECRT | SCANF_MSVCRT, loc); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt_vsscanf(const char *s, const char *fmt, const void *va) { return scan_string(s, (size_t)-1, fmt, va, false, SCANF_MSVCRT); }
static CDECL TT_NOSP int tt_vswscanf(const WCHAR *s, const WCHAR *fmt, const void *va) { return scan_string(s, (size_t)-1, fmt, va, true, SCANF_LEGACY_WIDE | SCANF_MSVCRT); }
static CDECL TT_NOSP int tt_fscanf(void *f, const char *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = tt___stdio_common_vfscanf(SCANF_MSVCRT, f, fmt, nullptr, (const void *)ap); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__fscanf_l(void *f, const char *fmt, void *loc, ...) { tt_va_list ap; tt_va_start(ap, loc); int r = tt___stdio_common_vfscanf(SCANF_MSVCRT, f, fmt, loc, (const void *)ap); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt_fscanf_s(void *f, const char *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = tt___stdio_common_vfscanf(SCANF_SECURECRT | SCANF_MSVCRT, f, fmt, nullptr, (const void *)ap); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__fscanf_s_l(void *f, const char *fmt, void *loc, ...) { tt_va_list ap; tt_va_start(ap, loc); int r = tt___stdio_common_vfscanf(SCANF_SECURECRT | SCANF_MSVCRT, f, fmt, loc, (const void *)ap); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt_fwscanf(void *f, const WCHAR *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = tt___stdio_common_vfwscanf(SCANF_LEGACY_WIDE | SCANF_MSVCRT, f, fmt, nullptr, (const void *)ap); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__fwscanf_l(void *f, const WCHAR *fmt, void *loc, ...) { tt_va_list ap; tt_va_start(ap, loc); int r = tt___stdio_common_vfwscanf(SCANF_LEGACY_WIDE | SCANF_MSVCRT, f, fmt, loc, (const void *)ap); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt_fwscanf_s(void *f, const WCHAR *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = tt___stdio_common_vfwscanf(SCANF_LEGACY_WIDE | SCANF_SECURECRT | SCANF_MSVCRT, f, fmt, nullptr, (const void *)ap); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__fwscanf_s_l(void *f, const WCHAR *fmt, void *loc, ...) { tt_va_list ap; tt_va_start(ap, loc); int r = tt___stdio_common_vfwscanf(SCANF_LEGACY_WIDE | SCANF_SECURECRT | SCANF_MSVCRT, f, fmt, loc, (const void *)ap); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt_vfscanf(void *f, const char *fmt, const void *va) { return tt___stdio_common_vfscanf(0, f, fmt, nullptr, va); }
static WINAPI __attribute__((noinline)) void *crt_stdin() { return crt<void *(CDECL *)(unsigned)>("__acrt_iob_func")(0); }
static CDECL TT_NOSP int tt_scanf(const char *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = tt___stdio_common_vfscanf(SCANF_MSVCRT, crt_stdin(), fmt, nullptr, (const void *)ap); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt_scanf_s(const char *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = tt___stdio_common_vfscanf(SCANF_SECURECRT | SCANF_MSVCRT, crt_stdin(), fmt, nullptr, (const void *)ap); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__scanf_l(const char *fmt, void *loc, ...) { tt_va_list ap; tt_va_start(ap, loc); int r = tt___stdio_common_vfscanf(SCANF_MSVCRT, crt_stdin(), fmt, loc, (const void *)ap); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__scanf_s_l(const char *fmt, void *loc, ...) { tt_va_list ap; tt_va_start(ap, loc); int r = tt___stdio_common_vfscanf(SCANF_SECURECRT | SCANF_MSVCRT, crt_stdin(), fmt, loc, (const void *)ap); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt_wscanf(const WCHAR *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = tt___stdio_common_vfwscanf(SCANF_LEGACY_WIDE | SCANF_MSVCRT, crt_stdin(), fmt, nullptr, (const void *)ap); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt_wscanf_s(const WCHAR *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = tt___stdio_common_vfwscanf(SCANF_LEGACY_WIDE | SCANF_SECURECRT | SCANF_MSVCRT, crt_stdin(), fmt, nullptr, (const void *)ap); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__wscanf_l(const WCHAR *fmt, void *loc, ...) { tt_va_list ap; tt_va_start(ap, loc); int r = tt___stdio_common_vfwscanf(SCANF_LEGACY_WIDE | SCANF_MSVCRT, crt_stdin(), fmt, loc, (const void *)ap); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__wscanf_s_l(const WCHAR *fmt, void *loc, ...) { tt_va_list ap; tt_va_start(ap, loc); int r = tt___stdio_common_vfwscanf(SCANF_LEGACY_WIDE | SCANF_SECURECRT | SCANF_MSVCRT, crt_stdin(), fmt, loc, (const void *)ap); tt_va_end(ap); return r; }
static int scan_con(const char *fmt, const void *va, uint64_t opt, void *loc = nullptr)
{
    if (!fmt) return refuse_null(opt);
    con_src in{};
    args_cursor ap{ (const uint8_t *)va };
    return scan(in, fmt, ap, false, opt, loc);
}
static int scan_wcon(const WCHAR *fmt, const void *va, uint64_t opt, void *loc = nullptr)
{
    if (!fmt) return refuse_null(opt);
    wcon_src in{};
    args_cursor ap{ (const uint8_t *)va };
    return scan(in, fmt, ap, true, opt | SCANF_LEGACY_WIDE, loc);
}
static CDECL TT_NOSP int tt__cscanf(const char *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = scan_con(fmt, (const void *)ap, SCANF_MSVCRT); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__cscanf_l(const char *fmt, void *loc, ...) { tt_va_list ap; tt_va_start(ap, loc); int r = scan_con(fmt, (const void *)ap, SCANF_MSVCRT, loc); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__cscanf_s(const char *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = scan_con(fmt, (const void *)ap, SCANF_SECURECRT | SCANF_MSVCRT); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__cscanf_s_l(const char *fmt, void *loc, ...) { tt_va_list ap; tt_va_start(ap, loc); int r = scan_con(fmt, (const void *)ap, SCANF_SECURECRT | SCANF_MSVCRT, loc); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__cwscanf(const WCHAR *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = scan_wcon(fmt, (const void *)ap, SCANF_MSVCRT); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__cwscanf_l(const WCHAR *fmt, void *loc, ...) { tt_va_list ap; tt_va_start(ap, loc); int r = scan_wcon(fmt, (const void *)ap, SCANF_MSVCRT, loc); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__cwscanf_s(const WCHAR *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = scan_wcon(fmt, (const void *)ap, SCANF_SECURECRT | SCANF_MSVCRT); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt__cwscanf_s_l(const WCHAR *fmt, void *loc, ...) { tt_va_list ap; tt_va_start(ap, loc); int r = scan_wcon(fmt, (const void *)ap, SCANF_SECURECRT | SCANF_MSVCRT, loc); tt_va_end(ap); return r; }

static CDECL TT_NOSP int tt___conio_common_vcscanf(uint64_t opt, const char *fmt, void *loc, const void *va)
{
    return scan_con(fmt, va, opt, loc);
}
static CDECL TT_NOSP int tt___conio_common_vcwscanf(uint64_t opt, const WCHAR *fmt, void *loc, const void *va)
{
    if (!fmt) return refuse_null(opt);
    wcon_src in{};
    args_cursor ap{ (const uint8_t *)va };
    return scan(in, fmt, ap, true, opt, loc);
}

TT_EXPORTS("ucrtbase", ucrt_con_scanf,
    TT_X(__conio_common_vcscanf), TT_X(__conio_common_vcwscanf),
    { "_o___conio_common_vcscanf", (void *)tt___conio_common_vcscanf },
    { "_o___conio_common_vcwscanf", (void *)tt___conio_common_vcwscanf })

TT_EXPORTS("msvcrt", msvcrt_scanf,
    TT_X(__stdio_common_vsscanf), TT_X(__stdio_common_vswscanf), TT_X(__stdio_common_vfscanf), TT_X(__stdio_common_vfwscanf),
    TT_X(sscanf), TT_X(sscanf_s), TT_X(swscanf), TT_X(swscanf_s), TT_X(_sscanf_l), TT_X(_swscanf_l), TT_X(_sscanf_s_l), TT_X(_swscanf_s_l),
    TT_X(_snscanf), TT_X(_snscanf_l), TT_X(_snwscanf), TT_X(_snwscanf_l), TT_X(_snscanf_s), TT_X(_snscanf_s_l), TT_X(_snwscanf_s), TT_X(_snwscanf_s_l),
    TT_X(vsscanf), TT_X(vswscanf), TT_X(fscanf), TT_X(_fscanf_l), TT_X(fscanf_s), TT_X(_fscanf_s_l),
    TT_X(fwscanf), TT_X(_fwscanf_l), TT_X(fwscanf_s), TT_X(_fwscanf_s_l), TT_X(vfscanf),
    TT_X(scanf), TT_X(scanf_s), TT_X(_scanf_l), TT_X(_scanf_s_l), TT_X(wscanf), TT_X(wscanf_s), TT_X(_wscanf_l), TT_X(_wscanf_s_l),
    TT_X(_cscanf), TT_X(_cscanf_l), TT_X(_cscanf_s), TT_X(_cscanf_s_l), TT_X(_cwscanf), TT_X(_cwscanf_l), TT_X(_cwscanf_s), TT_X(_cwscanf_s_l))

TT_EXPORTS("ntdll", ntdll_scanf, { "sscanf", (void *)ntdll_sscanf })
