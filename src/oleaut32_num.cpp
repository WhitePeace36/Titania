/*
 * oleaut32: exact DECIMAL and CURRENCY conversions and date text.
 *
 * DECIMAL is a 96-bit magnitude with a power-of-ten scale (0..28) and a sign; CURRENCY a 64-bit
 * count of 1/10000. Both convert through text and each other without going through double: strings
 * are parsed digit by digit and rounded half to even (Automation's rule) when they carry more
 * digits than fit. Number and date text use the locale's separators, month names, AM/PM symbols
 * and date order (GetLocaleInfo), so "1.234,5" parses in de-DE as on Windows.
 */
#include "oleauto.h"
#include "nls.h"
#include "util/oleaut_decl.h"
#include "util/filetime.h"
#include <locale.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <string>
#include <wctype.h>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace {
static TT_COLD_FN uintptr_t oa_num_resolve_cold(uintptr_t dll, uintptr_t name)
{
    if (!dll || !name) return 0;
    return (uintptr_t)tt_builtin_lookup((const char *)dll, (const char *)name);
}
template <class F> static inline __attribute__((always_inline)) F oa_num_cached(void **slot, const char *dll, const char *name)
{
    void *p = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!p, 0)) {
        p = (void *)TT_COLD_CALL(oa_num_resolve_cold, (uintptr_t)dll, (uintptr_t)name);
        if (p) __atomic_store_n(slot, p, __ATOMIC_RELEASE);
    }
    return (F)p;
}
static TT_COLD_FN uintptr_t oa_num_set_gle_cold(uintptr_t err, uintptr_t)
{
    tt_set_last_error((DWORD)err);
    return 0;
}
__attribute__((format(printf, 3, 4)))
static int oa_num_c_snprintf(char *buf, size_t sz, const char *fmt, ...) noexcept
{
    static const locale_t loc = newlocale(LC_NUMERIC_MASK, "C", (locale_t)0);
    locale_t prev = loc ? uselocale(loc) : (locale_t)0;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sz, fmt, ap);
    va_end(ap);
    if (loc && prev) uselocale(prev);
    return n;
}
struct SYSTEMTIME_ { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; };
/* a 128-bit unsigned integer with what decimal arithmetic needs (i386 GCC has no __int128):
 * multiply by a small factor, add, divide by 10, compare */
struct u128 {
    uint64_t hi = 0, lo = 0;
    u128(uint64_t v = 0) : lo(v) {}
    static u128 make(uint64_t h, uint64_t l) { u128 r; r.hi = h; r.lo = l; return r; }
    u128 operator*(unsigned k) const
    {
        uint64_t a = (lo & 0xFFFFFFFFu) * k, b = (lo >> 32) * k + (a >> 32);
        return make(hi * k + (b >> 32), (b << 32) | (a & 0xFFFFFFFFu));
    }
    u128 operator+(uint64_t v) const { u128 r = *this; r.lo += v; if (r.lo < v) r.hi++; return r; }
    u128 &operator*=(unsigned k) { return *this = *this * k; }
    u128 &operator++(int) { *this = *this + 1; return *this; }
    unsigned divmod(unsigned k)              /* *this /= k, returns the remainder */
    {
        uint64_t r = 0, cur;
        cur = (uint32_t)(hi >> 32); uint32_t l0 = (uint32_t)(cur / k); r = cur % k;
        cur = (r << 32) | (uint32_t)hi; uint32_t l1 = (uint32_t)(cur / k); r = cur % k;
        cur = (r << 32) | (uint32_t)(lo >> 32); uint32_t l2 = (uint32_t)(cur / k); r = cur % k;
        cur = (r << 32) | (uint32_t)lo; uint32_t l3 = (uint32_t)(cur / k); r = cur % k;
        hi = ((uint64_t)l0 << 32) | l1; lo = ((uint64_t)l2 << 32) | l3;
        return (unsigned)r;
    }
    bool odd() const { return lo & 1; }
    bool zero() const { return !hi && !lo; }
    bool operator>(const u128 &o) const { return hi != o.hi ? hi > o.hi : lo > o.lo; }
};
const u128 MAX96 = u128::make(0xFFFFFFFFu, ~0ULL);
/* p >> s rounded half to even */
u128 shr_round(u128 p, int s)
{
    if (s <= 0) return p;
    if (s > 127) return u128();                          /* callers' p < 2^68: under one half */
    u128 q = s >= 64 ? u128(p.hi >> (s - 64)) : u128::make(p.hi >> s, (p.lo >> s) | (p.hi << (64 - s)));
    int k = s - 1;                                       /* the half bit; below it the rest */
    bool half = k >= 64 ? p.hi >> (k - 64) & 1 : p.lo >> k & 1;
    bool rest = k >= 64 ? (p.lo || (p.hi & ((1ull << (k - 64)) - 1))) : (p.lo & ((1ull << k) - 1)) != 0;
    return half && (rest || q.odd()) ? q + 1 : q;
}
struct dec { u128 m; int scale = 0; bool neg = false; };

WINAPI TT_NOSP WCHAR locale_char(LCID lcid, DWORD type, WCHAR dflt)
{
    WCHAR b[8];
    b[0] = 0;
    static void *s_gli;
    auto gli = oa_num_cached<int (WINAPI *)(LCID, DWORD, WCHAR *, int)>(&s_gli, "kernel32", "GetLocaleInfoW");
    return gli && gli(lcid, type, b, 8) > 1 ? b[0] : dflt;
}
WINAPI TT_NOSP WCHAR dec_sep(LCID l) { return locale_char(l, 0x0E /* LOCALE_SDECIMAL */, '.'); }
WINAPI TT_NOSP WCHAR thou_sep(LCID l) { return locale_char(l, 0x0F /* LOCALE_STHOUSAND */, ','); }
bool space(WCHAR c) { return c == ' ' || c == '\t' || c == 0xA0 || c == 0x202F || c == 0x3000; }

/* digits (no leading zeros) times 10^exp10 -> dec, rounding half to even to fit 96 bits / scale 28 */
HRESULT from_digits(const char *digits, size_t len, int exp10, bool neg, dec *out)
{
    while (len && *digits == '0') { digits++; len--; }
    out->neg = neg; out->m = u128(); out->scale = 0;
    if (!len) { out->neg = false; return S_OK; }
    int pad = 0;
    if (exp10 > 0) {
        if (len + (size_t)exp10 > 29) return DISP_E_OVERFLOW;
        pad = exp10; exp10 = 0;
    }
    int scale = -exp10;
    /* drop digits from the right while too precise for the type */
    size_t keep = len;
    while (keep > 0 && scale > 0 && (keep > 29 || scale > 28)) { keep--; scale--; }
    if (keep == 0) { out->neg = false; return S_OK; }      /* far below the smallest step: rounds to zero */
    u128 m;
    for (size_t i = 0; i < keep; i++) m = m * 10 + (uint64_t)(digits[i] - '0');
    for (int i = 0; i < pad; i++) m *= 10;
    if (keep < len) {
        int first = digits[keep] - '0';
        bool rest = false;
        for (size_t i = keep + 1; i < len; i++) if (digits[i] != '0') { rest = true; break; }
        if (first > 5 || (first == 5 && (rest || m.odd()))) m++;
    }
    while (m > MAX96) {
        if (!scale) return DISP_E_OVERFLOW;
        unsigned d = m.divmod(10); scale--;
        if (d > 5 || (d == 5 && m.odd())) m++;
    }
    out->m = m; out->scale = scale;
    if (m.zero()) out->neg = false;
    return S_OK;
}
/* Automation number text: [ws][+|-]digits with thousands separators[.digits][e[+|-]n][ws], or
 * the sign in parentheses */
HRESULT parse_number(const WCHAR *s, LCID lcid, dec *out, bool c_locale = false)
{
    if (!s) return E_INVALIDARG;
    WCHAR ds = c_locale ? (WCHAR)'.' : dec_sep(lcid);
    WCHAR ts = c_locale ? (WCHAR)0 : thou_sep(lcid);
    while (space(*s)) s++;
    bool neg = false, paren = false;
    if (*s == '-' || *s == '+') neg = *s++ == '-';
    else if (*s == '(') { paren = neg = true; s++; }
    char dbuf[64]; size_t nd = 0;
    std::string heap_d;
    int exp10 = 0; bool any = false, point = false;
    for (;; s++) {
        if (*s >= '0' && *s <= '9') {
            char ch = (char)*s;
            if (heap_d.empty() && nd < sizeof dbuf) dbuf[nd++] = ch;
            else {
                if (heap_d.empty()) heap_d.assign(dbuf, nd);
                heap_d += ch;
            }
            any = true; if (point) exp10--;
        }
        else if (*s == ds && !point) point = true;
        else if (ts && *s == ts && !point && any) continue;
        else break;
    }
    if (!any) return DISP_E_TYPEMISMATCH;
    if (*s == 'e' || *s == 'E') {
        s++;
        bool eneg = false;
        if (*s == '-' || *s == '+') eneg = *s++ == '-';
        if (!(*s >= '0' && *s <= '9')) return DISP_E_TYPEMISMATCH;
        long e = 0;
        for (; *s >= '0' && *s <= '9'; s++) if (e < 100000) e = e * 10 + (*s - '0');
        exp10 += (int)(eneg ? -e : e);
    }
    if (paren) { if (*s != ')') return DISP_E_TYPEMISMATCH; s++; }
    while (space(*s)) s++;
    if (*s) return DISP_E_TYPEMISMATCH;
    if (exp10 < -1000) { out->m = u128(); out->scale = 0; out->neg = false; return S_OK; }
    return heap_d.empty() ? from_digits(dbuf, nd, exp10, neg, out)
                          : from_digits(heap_d.data(), heap_d.size(), exp10, neg, out);
}
WINAPI TT_NOSP BSTR dec_to_bstr(const dec &d, LCID lcid)
{
    char buf[40]; int n = 0; u128 m = d.m;
    do { buf[n++] = (char)('0' + m.divmod(10)); } while (!m.zero());
    while (n <= d.scale) { buf[n++] = '0'; __asm__ volatile("" : "+r"(n)); }
    WCHAR out[48]; int out_n = 0;
    if (d.neg && !d.m.zero()) out[out_n++] = '-';
    for (int i = n - 1; i >= d.scale; i--) out[out_n++] = (WCHAR)(unsigned char)buf[i];
    int last = 0; while (last < d.scale && buf[last] == '0') last++;   /* trailing zeros are not printed */
    if (last < d.scale) {
        out[out_n++] = dec_sep(lcid);
        for (int i = d.scale - 1; i >= last; i--) out[out_n++] = (WCHAR)(unsigned char)buf[i];
    }
    return tt_alloc_bstr(out, (size_t)out_n);
}
dec from_decimal(const DECIMAL_ &x) { dec d; d.m = u128::make(x.Hi32, x.Lo64); d.scale = x.scale; d.neg = (x.sign & 0x80) != 0; return d; }
HRESULT to_decimal(const dec &d, DECIMAL_ *x)
{
    if (d.m > MAX96 || d.scale > 28) return DISP_E_OVERFLOW;
    x->scale = (BYTE)d.scale; x->sign = d.neg ? 0x80 : 0;
    x->Hi32 = (ULONG)d.m.hi; x->Lo64 = d.m.lo;
    return S_OK;
}
/* to an integer count of 10^-k units, half to even */
WINAPI TT_NOSP HRESULT to_scaled_int(const dec &d, int k, int64_t *out)
{
    u128 m = d.m;
    for (int s = d.scale; s < k; s++) m *= 10;                  /* < 2^96 * 10^4: fits */
    if (d.scale > k) {
        /* divide by 10 per dropped digit; the last one dropped is the most significant: with the
         * "anything nonzero below it" flag that decides half to even */
        unsigned first = 0; bool sticky = false;
        for (int i = d.scale; i > k; i--) { sticky |= first != 0; first = m.divmod(10); }
        if (first > 5 || (first == 5 && (sticky || m.odd()))) m++;
    }
    if (m.hi || m.lo > (uint64_t)INT64_MAX + (d.neg ? 1 : 0)) return DISP_E_OVERFLOW;
    *out = d.neg ? (int64_t)(0 - m.lo) : (int64_t)m.lo;
    return S_OK;
}
dec from_cy(int64_t c) { dec d; d.neg = c < 0; d.m = c < 0 ? u128(0 - (uint64_t)c) : u128((uint64_t)c); d.scale = 4; if (!c) d.neg = false; return d; }
dec from_double(double v)
{
    char b[64]; oa_num_c_snprintf(b, sizeof b, "%.14E", v);      /* 15 significant digits, as Windows converts */
    bool neg = b[0] == '-';
    const char *p = b + (neg ? 1 : 0);
    char digits[32]; size_t nd = 0; int exp10 = 0;
    for (; *p && *p != 'E'; p++) if (*p >= '0' && *p <= '9' && nd < sizeof digits) digits[nd++] = *p;
    if (*p == 'E') exp10 = atoi(p + 1);
    exp10 -= (int)nd - 1;
    while (nd > 1 && digits[nd - 1] == '0') { nd--; exp10++; }   /* 0.1 -> 1e-1, not 1000...e-15 */
    dec d;
    if (from_digits(digits, nd, exp10, neg, &d) < 0) d.m = u128::make(~0ULL, ~0ULL);   /* overflow marker: to_decimal fails */
    return d;
}
__attribute__((noinline)) HRESULT from_double_slow(double v, DECIMAL_ *out)
{
    return to_decimal(from_double(v), out);
}
__attribute__((noinline)) HRESULT from_float_slow(float v, DECIMAL_ *out)
{
    char b[32]; oa_num_c_snprintf(b, sizeof b, "%.7G", (double)v);
    WCHAR w[32]; for (int i = 0; ; i++) { w[i] = (WCHAR)(unsigned char)b[i]; if (!b[i]) break; }
    dec d; HRESULT hr = parse_number(w, 0x409, &d, true);
    return hr < 0 ? hr : to_decimal(d, out);
}
double to_double(const dec &d)
{
    double m = (double)d.m.hi * 18446744073709551616.0 + (double)d.m.lo;
    return (d.neg ? -m : m) / pow(10.0, d.scale);
}

/* ---- dates ---- */
long days_from_civil(long y, unsigned m, unsigned d)
{
    return (long)tt_days_from_civil(y, (int)m, (int)d);
}
bool leap(long y) { return tt_is_leap_year(y); }
unsigned month_days(long y, unsigned m) { return (unsigned)tt_days_in_month(y, (int)m); }
WINAPI TT_NOSP bool ieq_prefix(const WCHAR *s, size_t n, const WCHAR *name)
{
    size_t k = 0;
    while (name[k]) k++;
    if (!k || k != n) return false;
    for (size_t i = 0; i < n; i++) if (tt_downcase16_hot(s[i]) != tt_downcase16_hot(name[i])) return false;
    return true;
}
struct tok { int kind; int64_t num; int digits; WCHAR sep; };     /* kind: 0 number, 1 month (num 1-12), 2 AM, 3 PM */
}

/* VAR_TIMEVALUEONLY 1, VAR_DATEVALUEONLY 2 */
static WINAPI TT_NOSP HRESULT tt_VarDateFromStr(const WCHAR *s, LCID lcid, ULONG flags, DATE *out)
{
    if (!s) return DISP_E_TYPEMISMATCH;
    if (!out) return E_INVALIDARG;
    static void *s_gli, *s_glt;
    auto gli = oa_num_cached<int (WINAPI *)(LCID, DWORD, WCHAR *, int)>(&s_gli, "kernel32", "GetLocaleInfoW");
    WCHAR names[24][64], am[16], pm[16];
    bool words_loaded = false;
    WCHAR date_sep = locale_char(lcid, 0x1D /* LOCALE_SDATE */, '/');
    WCHAR time_sep = locale_char(lcid, 0x1E /* LOCALE_STIME */, ':');
    bool dot_is_date = (date_sep == '.');
    static const WCHAR en_am[] = { 'A', 'M', 0 }, en_pm[] = { 'P', 'M', 0 }, en_a[] = { 'A', 0 }, en_p[] = { 'P', 0 };
    /* Tokenize into numbers, month names, AM/PM, and separators (time sep vs date sep vs space) */
    struct DTok { int kind; int64_t num; int digits; WCHAR sep; }; /* kind: 0 num, 1 month, 2 AM, 3 PM */
    DTok t[16]; int nt = 0;
    for (const WCHAR *p = s; *p;) {
        if (space(*p) || *p == ',') { p++; continue; }
        if (nt == 16) return DISP_E_TYPEMISMATCH;
        if (*p >= '0' && *p <= '9') {
            int64_t v = 0; int nd = 0;
            for (; *p >= '0' && *p <= '9'; p++, nd++) { if (nd > 9) return DISP_E_TYPEMISMATCH; v = v * 10 + (*p - '0'); }
            WCHAR sep = 0;
            if (*p == '/' || *p == '-' || *p == ':' || *p == '.' || *p == date_sep || *p == time_sep) {
                sep = *p++;
                /* Trailing/dangling separator at end or before space/non-alnum is invalid ("0.", "1.1-") */
                if (!*p || space(*p)) return DISP_E_TYPEMISMATCH;
            }
            t[nt++] = { 0, v, nd, sep };
            continue;
        }
        if (*p == '.' || *p == '/' || *p == '-' || *p == ':') return DISP_E_TYPEMISMATCH; /* leading sep like ".0", "-1.1" */
        const WCHAR *w = p;
        while (*p && !space(*p) && !(*p >= '0' && *p <= '9') && *p != ',' && *p != '/' && *p != '-' && *p != '.' && *p != ':') p++;
        size_t n = (size_t)(p - w);
        if (!n) return DISP_E_TYPEMISMATCH;
        if (*p == '.') p++;                                   /* "Jan." */
        else if (*p == '/' || *p == '-') p++;                 /* "Jan-35", "Jan/35" */
        if (!words_loaded) {
            words_loaded = true;
            am[0] = 0; pm[0] = 0;
            for (int i = 0; i < 12; i++) {
                names[i][0] = 0; names[12 + i][0] = 0;
                if (gli) { gli(lcid, 0x38 + i, names[i], 64); gli(lcid, 0x44 + i, names[12 + i], 64); }
            }
            if (gli) {
                gli(lcid, 0x28 /* LOCALE_S1159 */, am, 16);
                gli(lcid, 0x29 /* LOCALE_S2359 */, pm, 16);
            }
        }
        int k = -1;
        for (int i = 0; i < 24 && k < 0; i++) if (ieq_prefix(w, n, names[i])) k = i % 12;
        if (k >= 0) { t[nt++] = { 1, k + 1, 0, 0 }; continue; }
        if (ieq_prefix(w, n, am) || ieq_prefix(w, n, en_am) || ieq_prefix(w, n, en_a)) { t[nt++] = { 2, 0, 0, 0 }; continue; }
        if (ieq_prefix(w, n, pm) || ieq_prefix(w, n, en_pm) || ieq_prefix(w, n, en_p)) { t[nt++] = { 3, 0, 0, 0 }; continue; }
        return DISP_E_TYPEMISMATCH;
    }
    auto is_tsep = [&](WCHAR c) { return c == ':' || c == time_sep || (!dot_is_date && c == '.'); };
    auto is_dsep = [&](WCHAR c) { return c == '/' || c == '-' || c == date_sep; };
    int64_t hh = 0, mi = 0, ss = 0; bool have_time = false, have_date = false;
    int64_t dn[3]; int dd[3]; int ndate = 0, month_name = 0, ampm = 0, time_end = -1;
    bool date_open = false, date_closed = false;
    for (int i = 0; i < nt; i++) {
        if (t[i].kind == 0 && is_tsep(t[i].sep)) {
            if (have_time) return DISP_E_TYPEMISMATCH;
            if (date_open) date_closed = true;
            have_time = true; hh = t[i].num;
            if (i + 1 >= nt || t[i + 1].kind) return DISP_E_TYPEMISMATCH;
            mi = t[++i].num;
            if (is_tsep(t[i].sep)) {
                if (i + 1 >= nt || t[i + 1].kind) return DISP_E_TYPEMISMATCH;
                ss = t[++i].num;
                if (is_tsep(t[i].sep) || is_dsep(t[i].sep)) return DISP_E_TYPEMISMATCH;
            } else if (is_dsep(t[i].sep)) return DISP_E_TYPEMISMATCH;
            time_end = i;
            continue;
        }
        if (t[i].kind == 2 || t[i].kind == 3) {
            if (ampm) return DISP_E_TYPEMISMATCH;
            ampm = t[i].kind;
            if (have_time) {
                /* AM/PM must immediately follow the time group (rejects "1.2 3 4 am", "1.2 3 am 4") */
                if (i != time_end + 1) return DISP_E_TYPEMISMATCH;
            } else {
                /* Standalone "N am/pm": must follow a single number NOT separated by date sep, and cannot split a date */
                if (i == 0 || t[i - 1].kind != 0 || ndate <= 0 || ndate > 3) return DISP_E_TYPEMISMATCH;
                if (ndate == 2 && i + 1 == nt) return DISP_E_TYPEMISMATCH; /* "1 2 am" */
                if (ndate == 1 && i + 1 < nt && t[i + 1].kind == 0 && (i + 2 == nt)) return DISP_E_TYPEMISMATCH; /* "1 am 2" */
                if (ndate >= 2 && i + 1 < nt) return DISP_E_TYPEMISMATCH; /* "1 2 am 3" */
                hh = dn[--ndate]; have_time = true;
                if (ndate == 0) date_open = false;
                else date_closed = true;
            }
            continue;
        }
        if (date_closed) return DISP_E_TYPEMISMATCH;
        if (t[i].kind == 1) { if (month_name) return DISP_E_TYPEMISMATCH; month_name = (int)t[i].num; date_open = true; continue; }
        if (ndate == 3) return DISP_E_TYPEMISMATCH;
        dd[ndate] = t[i].digits; dn[ndate++] = t[i].num;
        date_open = true;
    }
    if (ampm) {
        if (!have_time) return DISP_E_TYPEMISMATCH;
        if (hh == 0) hh = (ampm == 3) ? 12 : 0;
        else if (hh <= 12) hh = ampm == 3 ? (hh == 12 ? 12 : hh + 12) : (hh == 12 ? 0 : hh);
        /* hh > 12: Windows ignores AM/PM ("13:00 AM" -> 13:00) */
    }
    if (have_time && (hh > 23 || mi > 59 || ss > 59)) return DISP_E_TYPEMISMATCH;
    int64_t y = 1899, m = 12, d = 30;
    auto year = [](int64_t v, int digits) { return digits <= 2 ? (v <= 49 ? 2000 + v : 1900 + v) : v; };
    auto valid_ymd = [](int64_t yy, int64_t mm, int64_t dd_) {
        return yy >= 100 && yy <= 9999 && mm >= 1 && mm <= 12 && dd_ >= 1 && dd_ <= (int64_t)month_days((long)yy, (unsigned)mm);
    };
    int ord = 0;
    if (!month_name && (ndate == 3 || ndate == 2)) {
        WCHAR order[4]; order[0] = 0;
        if (gli) gli(lcid, 0x21 /* LOCALE_IDATE: 0 MDY, 1 DMY, 2 YMD */, order, 4);
        ord = order[0] == '1' ? 1 : order[0] == '2' ? 2 : 0;
    }
    SYSTEMTIME_ now_st = {};
    if ((month_name && ndate == 1) || (!month_name && ndate == 2)) {
        if (auto glt = oa_num_cached<void (WINAPI *)(SYSTEMTIME_ *)>(&s_glt, "kernel32", "GetLocalTime")) glt(&now_st);
    }
    if (month_name) {
        have_date = true; m = month_name;
        if (ndate == 2) {               /* "January 5, 2024", "5 January 2024", "2024 January 5" */
            if (dd[0] >= 3) { y = dn[0]; d = dn[1]; }
            else { d = dn[0]; y = year(dn[1], dd[1]); }
        } else if (ndate == 1) {        /* "January 5" (this year), "Jan 35" (year 2035), "January 2024" */
            if (dd[0] <= 2 && dn[0] >= 1 && dn[0] <= (int64_t)month_days(now_st.wYear, (unsigned)m)) { d = dn[0]; y = now_st.wYear; }
            else { y = year(dn[0], dd[0]); d = 1; }
        } else return DISP_E_TYPEMISMATCH;
    } else if (ndate == 3) {
        have_date = true;
        int64_t a = dn[0], b = dn[1], c = dn[2];
        bool ok = false;
        auto try_ymd = [&](int64_t yy, int ydig, int64_t mm, int mdig, int64_t dd_, int ddig) {
            if (ok || mdig > 2 || ddig > 2) return;
            int64_t ry = year(yy, ydig);
            if (valid_ymd(ry, mm, dd_)) { y = ry; m = mm; d = dd_; ok = true; }
        };
        if (ord == 2) {
            try_ymd(a, dd[0], b, dd[1], c, dd[2]);
            try_ymd(c, dd[2], a, dd[0], b, dd[1]);
            try_ymd(c, dd[2], b, dd[1], a, dd[0]);
        } else if (ord == 1) {
            try_ymd(c, dd[2], b, dd[1], a, dd[0]);
            try_ymd(c, dd[2], a, dd[0], b, dd[1]);
            try_ymd(a, dd[0], b, dd[1], c, dd[2]);
        } else {
            try_ymd(c, dd[2], a, dd[0], b, dd[1]);
            try_ymd(a, dd[0], b, dd[1], c, dd[2]);
            try_ymd(c, dd[2], b, dd[1], a, dd[0]);
        }
        if (!ok) { TT_COLD_CALL(oa_num_set_gle_cold, 0, 0); return DISP_E_TYPEMISMATCH; }
    } else if (ndate == 2) {
        have_date = true;
        int64_t a = dn[0], b = dn[1];
        bool ok = false;
        if (ord == 1) {
            if (dd[0] <= 2 && dd[1] <= 2 && valid_ymd(now_st.wYear, b, a)) { y = now_st.wYear; m = b; d = a; ok = true; }
            else if (dd[0] <= 2 && dd[1] <= 2 && valid_ymd(now_st.wYear, a, b)) { y = now_st.wYear; m = a; d = b; ok = true; }
        } else {
            if (dd[0] <= 2 && dd[1] <= 2 && valid_ymd(now_st.wYear, a, b)) { y = now_st.wYear; m = a; d = b; ok = true; }
            else if (dd[0] <= 2 && dd[1] <= 2 && valid_ymd(now_st.wYear, b, a)) { y = now_st.wYear; m = b; d = a; ok = true; }
        }
        if (!ok) {
            /* Year + month ("30 2", "2 30" -> Feb 1, 2030) */
            if (b >= 1 && b <= 12 && dd[1] <= 2 && a > 0 && valid_ymd(year(a, dd[0]), b, 1)) { y = year(a, dd[0]); m = b; d = 1; ok = true; }
            else if (a >= 1 && a <= 12 && dd[0] <= 2 && b > 0 && valid_ymd(year(b, dd[1]), a, 1)) { y = year(b, dd[1]); m = a; d = 1; ok = true; }
        }
        if (!ok) { TT_COLD_CALL(oa_num_set_gle_cold, 0, 0); return DISP_E_TYPEMISMATCH; }
    } else if (ndate == 1) { TT_COLD_CALL(oa_num_set_gle_cold, 0, 0); return DISP_E_TYPEMISMATCH; }
    if (!have_date && !have_time) { TT_COLD_CALL(oa_num_set_gle_cold, 0, 0); return DISP_E_TYPEMISMATCH; }
    if (have_date && !valid_ymd(y, m, d)) { TT_COLD_CALL(oa_num_set_gle_cold, 0, 0); return DISP_E_TYPEMISMATCH; }
    double days = have_date && !(flags & 1) ? (double)(days_from_civil((long)y, (unsigned)m, (unsigned)d) - days_from_civil(1899, 12, 30)) : 0;
    double frac = (flags & 2) ? 0 : (hh * 3600.0 + mi * 60.0 + ss) / 86400.0;
    *out = days >= 0 ? days + frac : days - frac;
    return S_OK;
}
/* the locale's short date and long time, without the part that is zero (a time alone, a date alone) */
static WINAPI TT_NOSP HRESULT tt_VarBstrFromDate(DATE v, LCID lcid, ULONG flags, BSTR *out)
{
    if (!out) return E_INVALIDARG;
    BSTR z = nullptr;
    if (!tt_probe_poke_copy(out, &z, sizeof z)) return E_POINTER;
    bool nz_int = !(v > -1.0 && v < 1.0);
    static void *s_vtst, *s_gdf, *s_gtf;
    auto vtst = oa_num_cached<INT (WINAPI *)(DATE, SYSTEMTIME_ *)>(&s_vtst, "oleaut32", "VariantTimeToSystemTime");
    SYSTEMTIME_ st;
    if (!vtst || !vtst(v, &st)) return E_INVALIDARG;
    bool use_nls = (flags & 0x80 /* VARIANT_USE_NLS */) != 0;
    bool date = (flags & 2) || !(flags & 1), time = (flags & 1) || !(flags & 2);
    if (!(flags & 3) && !use_nls) {
        date = nz_int;
        time = st.wHour || st.wMinute || st.wSecond || !date;
    }
    auto gdf = oa_num_cached<int (WINAPI *)(LCID, DWORD, const SYSTEMTIME_ *, const WCHAR *, WCHAR *, int)>(&s_gdf, "kernel32", "GetDateFormatW");
    auto gtf = oa_num_cached<int (WINAPI *)(LCID, DWORD, const SYSTEMTIME_ *, const WCHAR *, WCHAR *, int)>(&s_gtf, "kernel32", "GetTimeFormatW");
    WCHAR b[160]; int n = 0;
    if (date) {
        SYSTEMTIME_ fmt_st = st;
        bool pre1601 = fmt_st.wYear < 1601;
        if (pre1601) fmt_st.wYear = leap(fmt_st.wYear) ? 2000 : 1901;
        int k = gdf ? gdf(lcid, 1 /* DATE_SHORTDATE */, &fmt_st, nullptr, b, 80) : 0;
        if (k <= 0) return E_INVALIDARG;
        n = k - 1;
        if (pre1601) {
            auto u16_to_w = [](unsigned u, WCHAR dst[8]) -> int {
                WCHAR tmp[8]; int len = 0;
                do { tmp[len++] = (WCHAR)('0' + (u % 10u)); u /= 10u; } while (u);
                for (int i = 0; i < len; i++) dst[i] = tmp[len - 1 - i];
                return len;
            };
            WCHAR ws[8], wd[8];
            int sl = u16_to_w((unsigned)fmt_st.wYear, ws);
            int dl = u16_to_w((unsigned)st.wYear, wd);
            for (int i = 0; i + sl <= n; i++) {
                bool match = true;
                for (int j = 0; j < sl; j++) if (b[i + j] != ws[j]) { match = false; break; }
                if (match) {
                    int tail = n - i - sl;
                    if (dl > sl) {
                        for (int j = tail - 1; j >= 0; j--) b[i + dl + j] = b[i + sl + j];
                    } else if (dl < sl) {
                        for (int j = 0; j < tail; j++) b[i + dl + j] = b[i + sl + j];
                    }
                    for (int j = 0; j < dl; j++) b[i + j] = wd[j];
                    n += dl - sl;
                    break;
                }
            }
        }
    }
    if (time) {
        if (n) b[n++] = ' ';
        int k = gtf ? gtf(lcid, 0, &st, nullptr, b + n, 80) : 0;
        if (k <= 0) return E_INVALIDARG;
        n += k - 1;
    }
    BSTR res = tt_alloc_bstr(b, (size_t)n);
    if (!res) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(out, &res, sizeof res)) { tt_SysFreeString(res); return E_POINTER; }
    return S_OK;
}

/* as Windows: VarParseNumFromStr (currency, &H/&O, parentheses, ...) + VarNumFromParseNum (oleaut32_var.cpp) */
WINAPI HRESULT tt_ole_num_from_str_ms(const WCHAR *s, LCID lcid, ULONG flags, VARTYPE vt, VARIANT *out);
static WINAPI TT_NOSP HRESULT tt_VarDecFromStr(const WCHAR *s, LCID lcid, ULONG flags, DECIMAL_ *out)
{
    if (!s) return DISP_E_TYPEMISMATCH;
    if (!out) return E_INVALIDARG;
    VARIANT v;
    HRESULT hr = tt_ole_num_from_str_ms(s, lcid, flags, VT_DECIMAL, &v);
    if (hr >= 0) { *out = v.decVal; out->wReserved = 0; }   /* the VARIANT's vt shares that WORD */
    return hr;
}
static WINAPI TT_NOSP HRESULT tt_VarCyFromStr(const WCHAR *s, LCID lcid, ULONG flags, CY_ *out)
{
    if (!s) return DISP_E_TYPEMISMATCH;
    if (!out) return E_INVALIDARG;
    VARIANT v;
    HRESULT hr = tt_ole_num_from_str_ms(s, lcid, flags, VT_CY, &v);
    if (hr >= 0) *out = v.cyVal;
    return hr;
}
static WINAPI TT_NOSP HRESULT tt_VarBstrFromDec(const DECIMAL_ *x, LCID lcid, ULONG flags, BSTR *out)
{
    (void)flags;
    if (!x || !out) return E_INVALIDARG;
    if (x->scale > 28 || (x->sign & 0x7F)) return E_INVALIDARG;
    BSTR res = dec_to_bstr(from_decimal(*x), lcid);
    if (!res) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(out, &res, sizeof res)) { tt_SysFreeString(res); return E_POINTER; }
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_VarBstrFromCy(CY_ c, LCID lcid, ULONG flags, BSTR *out)
{
    if (flags & ~0xD00003FFu) { TT_COLD_CALL(oa_num_set_gle_cold, ERROR_INVALID_PARAMETER, 0); return E_INVALIDARG; }
    if (!out) return E_INVALIDARG;
    BSTR res = dec_to_bstr(from_cy(c.int64), lcid);
    if (!res) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(out, &res, sizeof res)) { tt_SysFreeString(res); return E_POINTER; }
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_VarCyFromDec(const DECIMAL_ *x, CY_ *out)
{
    if (!x || !out) return E_INVALIDARG;
    if (x->scale > 28 || (x->sign & 0x7F)) return E_INVALIDARG;
    int64_t v; HRESULT hr = to_scaled_int(from_decimal(*x), 4, &v);
    if (hr >= 0) out->int64 = v;
    return hr;
}
static WINAPI HRESULT tt_VarDecFromCy(CY_ c, DECIMAL_ *out) { if (!out) return E_INVALIDARG; return to_decimal(from_cy(c.int64), out); }
static WINAPI HRESULT tt_VarDecFromI4(LONG v, DECIMAL_ *out) { if (!out) return E_INVALIDARG; dec d; d.neg = v < 0; d.m = u128(v < 0 ? (uint64_t)(-(int64_t)v) : (uint64_t)v); return to_decimal(d, out); }
static WINAPI HRESULT tt_VarDecFromI8(LONGLONG v, DECIMAL_ *out) { if (!out) return E_INVALIDARG; dec d; d.neg = v < 0; d.m = u128(v < 0 ? 0 - (uint64_t)v : (uint64_t)v); return to_decimal(d, out); }
static WINAPI HRESULT tt_VarDecFromUI8(ULONGLONG v, DECIMAL_ *out) { if (!out) return E_INVALIDARG; dec d; d.m = u128(v); return to_decimal(d, out); }
static WINAPI TT_NOSP HRESULT tt_VarDecFromR8(double v, DECIMAL_ *out)
{
    if (!out) return E_INVALIDARG;
    if (!isfinite(v)) return DISP_E_OVERFLOW;
    if (v >= -999999999999999.0 && v <= 999999999999999.0) {
        int64_t iv = (int64_t)v;
        if ((double)iv == v) {
            out->scale = 0;
            out->sign = iv < 0 ? 0x80 : 0;
            out->Hi32 = 0;
            out->Lo64 = iv < 0 ? (0ull - (uint64_t)iv) : (uint64_t)iv;
            return S_OK;
        }
    }
    return from_double_slow(v, out);
}
static WINAPI TT_NOSP HRESULT tt_VarDecFromR4(float v, DECIMAL_ *out)
{
    if (!out) return E_INVALIDARG;
    if (!isfinite(v)) return DISP_E_OVERFLOW;
    if (v >= -9999999.0f && v <= 9999999.0f) {
        int32_t iv = (int32_t)v;
        if ((float)iv == v) {
            out->scale = 0;
            out->sign = iv < 0 ? 0x80 : 0;
            out->Hi32 = 0;
            out->Lo64 = iv < 0 ? (uint64_t)(-(int64_t)iv) : (uint64_t)iv;
            return S_OK;
        }
    }
    return from_float_slow(v, out);
}
static WINAPI HRESULT tt_VarR8FromDec(const DECIMAL_ *x, double *out)
{
    if (!x || !out) return E_INVALIDARG;
    if (x->scale > 28 || (x->sign & 0x7F)) return E_INVALIDARG;
    *out = to_double(from_decimal(*x));
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_VarI8FromDec(const DECIMAL_ *x, LONGLONG *out)
{
    if (!x || !out) return E_INVALIDARG;
    if (x->scale > 28 || (x->sign & 0x7F)) return E_INVALIDARG;
    int64_t v; HRESULT hr = to_scaled_int(from_decimal(*x), 0, &v);
    if (hr >= 0) *out = v;
    return hr;
}
static WINAPI TT_NOSP HRESULT tt_VarI4FromDec(const DECIMAL_ *x, LONG *out)
{
    if (!out) return E_INVALIDARG;
    LONGLONG v; HRESULT hr = tt_VarI8FromDec(x, &v);
    if (hr < 0) return hr;
    if (v < INT32_MIN || v > INT32_MAX) return DISP_E_OVERFLOW;
    *out = (LONG)v;
    return S_OK;
}
/* v * 10000 as Windows' x87 fmul + fistp computes it (64-bit mantissa, then round half to even), in integers:
 * host long double math would run at the program's x87 precision (53 bits from 0x27F, 24 under Direct3D). */
WINAPI HRESULT tt_ole_cy_from_r8(double v, CY_ *out)
{
    if (!out) return E_INVALIDARG;
    if (!isfinite(v)) return DISP_E_OVERFLOW;
    uint64_t bits; memcpy(&bits, &v, sizeof bits);
    bool neg = bits >> 63;
    int e = (int)(bits >> 52 & 0x7FF);
    uint64_t m = bits & ((1ull << 52) - 1);
    if (e) m |= 1ull << 52; else e = 1;
    e -= 1075;                                           /* |v| = m * 2^e */
    u128 p = u128(m) * 10000u;                           /* < 2^67 */
    if (p.hi) { int x = 64 - __builtin_clzll(p.hi); p = shr_round(p, x); e += x; }   /* to the x87's 64-bit mantissa */
    if (e < 0) { p = shr_round(p, -e); e = 0; }                                       /* to an integer */
    const uint64_t lim = neg ? 1ull << 63 : (uint64_t)INT64_MAX;
    if (p.hi || e >= 64 || p.lo > lim >> e) return DISP_E_OVERFLOW;
    uint64_t q = p.lo << e;
    out->int64 = neg ? (LONGLONG)(0ull - q) : (LONGLONG)q;
    return S_OK;
}
static WINAPI HRESULT tt_VarCyFromR8(double v, CY_ *out) { return tt_ole_cy_from_r8(v, out); }
static WINAPI HRESULT tt_VarR8FromCy(CY_ c, double *out) { if (!out) return E_INVALIDARG; *out = (double)c.int64 / 10000.0; return S_OK; }

/* hooks for VariantChangeType (src/oleaut32.cpp): the exact paths for DECIMAL, CY and DATE text */
HRESULT tt_ole_dec_from_str(const WCHAR *s, LCID l, DECIMAL_ *o) { return tt_VarDecFromStr(s, l, 0, o); }
HRESULT tt_ole_cy_from_str(const WCHAR *s, LCID l, CY_ *o) { return tt_VarCyFromStr(s, l, 0, o); }
HRESULT tt_ole_date_from_str(const WCHAR *s, LCID l, DATE *o) { return tt_VarDateFromStr(s, l, 0, o); }
HRESULT tt_ole_bstr_from_date(DATE v, LCID l, ULONG flags, BSTR *o) { return tt_VarBstrFromDate(v, l, flags, o); }
HRESULT tt_ole_bstr_from_dec(const DECIMAL_ *x, LCID l, BSTR *o) { return tt_VarBstrFromDec(x, l, 0, o); }
HRESULT tt_ole_bstr_from_cy(CY_ c, LCID l, BSTR *o) { return tt_VarBstrFromCy(c, l, 0, o); }
WINAPI TT_NOSP HRESULT tt_ole_dec_from_r8(double v, DECIMAL_ *o) { return tt_VarDecFromR8(v, o); }
HRESULT tt_ole_dec_from_i8(LONGLONG v, DECIMAL_ *o) { return tt_VarDecFromI8(v, o); }
HRESULT tt_ole_dec_from_cy(CY_ c, DECIMAL_ *o) { return tt_VarDecFromCy(c, o); }

/* OleTranslateColor: OLE_COLOR -> COLORREF. 0x80000000|n is system color n, 0x01xxxxxx a palette
 * index (needs the palette), 0x02xxxxxx a palette-relative RGB, 0x00xxxxxx plain RGB */
static WINAPI TT_NOSP HRESULT tt_OleTranslateColor(DWORD clr, HANDLE hpal, DWORD *out)
{
    DWORD r;
    switch (clr >> 24) {
    case 0x00: r = clr; break;
    case 0x01: {
        r = clr;
        if (!hpal) break;   /* no palette: the index is not checked */
        BYTE e[4];
        static void *s_gpe;
        auto gpe = oa_num_cached<UINT (WINAPI *)(HANDLE, UINT, UINT, BYTE *)>(&s_gpe, "gdi32", "GetPaletteEntries");
        if (!gpe || gpe(hpal, clr & 0xFFFF, 1, e) != 1) return E_INVALIDARG;
        break;
    }
    case 0x02: r = clr; break;
    case 0x80: {
        if ((clr & 0xFFFFFF) > 30) return E_INVALIDARG;     /* COLOR_* range */
        static void *s_gsc;
        auto gsc = oa_num_cached<DWORD (WINAPI *)(int)>(&s_gsc, "user32", "GetSysColor");
        r = gsc ? gsc((int)(clr & 0xFFFFFF)) : 0;
        break;
    }
    default: return E_INVALIDARG;
    }
    if (out) *out = r;
    return S_OK;
}

TT_EXPORTS("oleaut32", oleaut32_num,
    TT_X(VarDateFromStr), TT_X(VarBstrFromDate), TT_X(VarDecFromStr), TT_X(VarCyFromStr), TT_X(VarBstrFromDec), TT_X(VarBstrFromCy),
    TT_X(VarCyFromDec), TT_X(VarDecFromCy), TT_X(VarDecFromI4), TT_X(VarDecFromI8), TT_X(VarDecFromUI8), TT_X(VarDecFromR8),
    TT_X(VarDecFromR4), TT_X(VarR8FromDec), TT_X(VarI8FromDec), TT_X(VarI4FromDec), TT_X(VarCyFromR8), TT_X(VarR8FromCy),
    TT_X(OleTranslateColor))
