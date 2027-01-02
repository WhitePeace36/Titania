/*
 * shlwapi: Path*, Str*, SH* registry helpers, color conversion, IsOS, SHStrDup, QISearch,
 * file and memory IStreams; plus user32's wsprintf family (same formatting engine).
 * Path functions keep the classic MAX_PATH contracts (buffers of 260 characters).
 */
#include "titania.h"
#include "com.h"
#include "util/com_cold.h"
#include "istream.h"
#include "shlwapi_int.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/guest_array.h"
#include "util/sized_read.h"
#include "util/call_refs.h"
#include "util/istream_read.h"
#include "util/peek_len.h"
#include "util/stream_copy.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <wctype.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <dirent.h>
#include <stdarg.h>
#include <string>
#include <unordered_set>
#include <vector>
#include <new>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

#define SHLWAPI_CACHED_BUILTIN_(dll, name) \
    ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })

namespace {
constexpr size_t MAXP = 260;
typedef std::u16string ws;
ws W(const WCHAR *s) { return s ? ws((const char16_t *)s) : ws(); }
void put(WCHAR *dst, const ws &s, size_t cap = MAXP) { size_t n = s.size() < cap ? s.size() : cap - 1; memcpy(dst, s.data(), n * 2); dst[n] = 0; }
} // namespace

/* ------------------------------------------------------------------ Path* */

/* ------------------------------------------------------------------ Str* */

inline bool digit(WCHAR c) { return c >= '0' && c <= '9'; }
/* where the run of digits at or after i starts and ends */
static bool next_digits(const WCHAR *s, size_t i, size_t *from, size_t *to)
{
    while (s[i] && !digit(s[i])) i++;
    for (*from = i; digit(s[i]); i++) {}
    *to = i;
    return i > *from;
}
/* Explorer's order is CompareStringEx's by numbers, with two rules of its own: of two equal numbers the one with more leading
 * zeros comes first, whatever follows ("02a" < "2"), and a run of digits is cut into groups of 19 */
static WINAPI int tt_StrCmpLogicalW(const WCHAR *a, const WCHAR *b)
{
    typedef int (WINAPI *cmp_t)(const WCHAR *, DWORD, const WCHAR *, int, const WCHAR *, int, void *, void *, LPARAM);
    static void *slot; cmp_t const cmp = (cmp_t)tt_cached_builtin(&slot, "kernel32", "CompareStringEx");
    const DWORD flags = 0x8 | 0x1;   /* SORT_DIGITSASNUMBERS, NORM_IGNORECASE */
    if (!a || !b) return cmp(nullptr, flags, a, -1, b, -1, nullptr, nullptr, 0) - 2;   /* its error 0 (Windows) */
    auto is_surr = [](WCHAR c) { return c >= 0xD800u && c <= 0xDFFFu; };
    bool zeros = false, has_long = false, has_surr = false;
    for (int i = 0; i < 2; i++) {
        const WCHAR *s = i ? b : a;
        for (size_t k = 0; s[k]; ) {
            WCHAR c = s[k];
            if (is_surr(c)) { has_surr = true; k++; continue; }
            if (digit(c)) {
                size_t start = k++;
                while (digit(s[k])) k++;
                size_t rlen = k - start;
                if (c == '0' && rlen > 1) zeros = true;
                if (rlen > 19) has_long = true;
            } else {
                k++;
            }
        }
    }
    if (__builtin_expect(!has_long && !zeros && !has_surr, 1))
        return cmp(nullptr, flags, a, -1, b, -1, nullptr, nullptr, 0) - 2;
    ws cut[2];
    if (has_long) {
        for (int i = 0; i < 2; i++) {
            const WCHAR *&s = i ? b : a;
            bool longer = false;
            for (size_t at = 0, from, to; next_digits(s, at, &from, &to); at = to)
                if (to - from > 19) { longer = true; break; }
            if (!longer) continue;
            size_t at = 0, from, to;
            for (; next_digits(s, at, &from, &to); at = to) {
                cut[i].append((const char16_t *)s + at, from - at);
                for (; to - from > 19; from += 19) { cut[i].append((const char16_t *)s + from, 19); cut[i] += u' '; }
                cut[i].append((const char16_t *)s + from, to - from);
            }
            cut[i] += (const char16_t *)s + at;
            s = (const WCHAR *)cut[i].c_str();
        }
    }
    for (size_t i = 0, j = 0, fa, ta, fb, tb; zeros && next_digits(a, i, &fa, &ta) && next_digits(b, j, &fb, &tb); i = ta, j = tb) {
        size_t za = 0, zb = 0;
        while (a[fa + za] == '0') za++;
        while (b[fb + zb] == '0') zb++;
        if (za == zb) continue;
        size_t na = ta - (fa + za), nb = tb - (fb + zb);
        if (((fa || fb) && cmp(nullptr, flags, a, (int)fa, b, (int)fb, nullptr, nullptr, 0) != 2) ||
            na != nb || (na && memcmp(a + fa + za, b + fb + zb, na * sizeof(WCHAR)) != 0)) break;   /* they differ before: the usual order */
        return za > zb ? -1 : 1;
    }
    /* Windows collation sorts UTF-16 surrogates (e.g. supplementary emoji) after BMP digits/letters */
    if (has_surr) {
        for (size_t k = 0; a[k] || b[k]; k++) {
            if (a[k] == b[k]) continue;
            bool sa = is_surr(a[k]), sb = is_surr(b[k]);
            if (sa != sb && a[k] && b[k]) return sa ? 1 : -1;
            break;
        }
    }
    return cmp(nullptr, flags, a, -1, b, -1, nullptr, nullptr, 0) - 2;
}
/* StrFormatByteSize / StrFormatKBSize as Explorer shows sizes: below 1024 "N bytes"; otherwise three
 * significant digits of KB/MB/GB/TB/PB/EB ("1.50 KB", "12.3 MB", "976 KB"), cut off (or rounded with
 * SFBS_FLAGS_ROUND_TO_NEAREST_DISPLAYED_DIGIT), with the user locale's decimal separator; KB sizes are
 * rounded up whole kilobytes with the thousands separator ("1,234 KB"). Exact integer arithmetic: the
 * old double version printed 1.14 KB for 1178 bytes (1.150390625). */
static std::u16string u8to16(const char *s) { std::u16string r; for (; *s; s++) r += (char16_t)(unsigned char)*s; return r; }
static WCHAR locale_sep(DWORD type, WCHAR dflt)
{
    typedef int (WINAPI *gli_t)(DWORD, DWORD, WCHAR *, int);
    static void *gli_slot_; gli_t const gli = (gli_t)tt_cached_builtin(&gli_slot_, "kernel32", "GetLocaleInfoW");
    WCHAR b[8] = {};
    return gli && gli(0x400 /* LOCALE_USER_DEFAULT */, type, b, 8) > 1 ? b[0] : dflt;
}
static std::u16string byte_size_text(ULONGLONG n, bool round, bool is_signed = false)
{
    char tmp[64];
    /* the LONGLONG functions print negative sizes as bytes ("-1023 bytes") */
    if (is_signed && (LONGLONG)n < 0) { snprintf(tmp, sizeof tmp, "%lld bytes", (long long)n); return u8to16(tmp); }
    if (n < 1024) { snprintf(tmp, sizeof tmp, "%llu bytes", (unsigned long long)n); return u8to16(tmp); }
    static const char *const units[] = { "KB", "MB", "GB", "TB", "PB", "EB" };
    int i = 0, shift = 10;
    while (i < 5 && (n >> shift) >= 1000) { i++; shift += 10; }   /* "0.99 MB", not "1022 KB" */
    ULONGLONG whole = n >> shift, rem = n & ((1ULL << shift) - 1);
    int decimals = whole >= 100 ? 0 : whole >= 10 ? 1 : 2;
    ULONGLONG scale = decimals == 2 ? 100 : decimals == 1 ? 10 : 1;
    /* fraction * scale, exactly: rem < 2^shift; drop low bits first where the product could overflow */
    int pre = shift > 56 ? shift - 56 : 0;
    ULONGLONG frac_num = (rem >> pre) * scale, frac = frac_num >> (shift - pre);
    ULONGLONG value = whole * scale + frac;
    if (round && ((frac_num >> (shift - pre - 1)) & 1)) value++;     /* the first dropped bit: >= one half */
    if (value >= 1000 && decimals) { decimals--; scale /= 10; value /= 10; }   /* rounded up to a new digit: 9.995 -> 10.0 */
    std::u16string s = u8to16(std::to_string(value / scale).c_str());
    if (decimals) {
        char d[8]; snprintf(d, sizeof d, "%0*llu", decimals, (unsigned long long)(value % scale));
        s += (char16_t)locale_sep(0x0E /* LOCALE_SDECIMAL */, '.');
        s += u8to16(d);
    }
    s += u' '; s += u8to16(units[i]);
    return s;
}
static WCHAR *put_text(const std::u16string &s, WCHAR *buf, UINT cap, bool all_or_nothing)
{
    if (!buf) return nullptr;
    if (!cap) return buf;
    if (all_or_nothing && s.size() + 1 > cap) return nullptr;
    size_t k = s.size() < cap - 1 ? s.size() : cap - 1;
    memcpy(buf, s.data(), k * sizeof(WCHAR)); buf[k] = 0;
    return buf;
}
static WINAPI WCHAR *tt_StrFormatByteSizeW(LONGLONG n, WCHAR *buf, UINT cap) { return put_text(byte_size_text((ULONGLONG)n, false, true), buf, cap, false); }
/* SFBS_FLAGS_ROUND_TO_NEAREST_DISPLAYED_DIGIT 1, SFBS_FLAGS_TRUNCATE_UNDISPLAYED_DECIMAL_DIGITS 2 */
static WINAPI LONG tt_StrFormatByteSizeEx(ULONGLONG n, int flags, WCHAR *buf, UINT cap)
{
    if (!buf) return E_INVALIDARG;
    if (tt_mem_writable(buf, sizeof(WCHAR))) buf[0] = 0;
    if ((flags != 1 && flags != 2) || !cap) return E_INVALIDARG;
    std::u16string s = byte_size_text(n, flags == 1);
    if (s.size() + 1 > cap) return (LONG)0x8007007A; /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */
    put_text(s, buf, cap, true);
    return S_OK;
}
static char *to_ansi_size(const std::u16string &s, char *buf, UINT cap)
{
    if (!buf) return nullptr;
    if (!cap) return buf;
    std::string a(s.size() * 3 + 1, 0);
    int n = tt_utf16_to_acp((const WCHAR *)s.c_str(), -1, a.data(), (int)a.size());
    size_t k = n > 0 ? (size_t)n - 1 : 0;
    if (k > cap - 1) { k = cap - 1; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); }
    memcpy(buf, a.data(), k); buf[k] = 0;
    return buf;
}
static WINAPI char *tt_StrFormatByteSize64A(LONGLONG n, char *buf, UINT cap) { return to_ansi_size(byte_size_text((ULONGLONG)n, false, true), buf, cap); }
/* StrFormatByteSizeA takes a DWORD (bug: it was the 64-bit function, which read the buffer pointer
 * as the size's high half on x86) */
static WINAPI char *tt_StrFormatByteSizeA(DWORD n, char *buf, UINT cap) { return to_ansi_size(byte_size_text(n, false), buf, cap); }
static WINAPI WCHAR *tt_StrFormatKBSizeW(LONGLONG n, WCHAR *buf, UINT cap)
{
    /* Windows: signed (n + 1023) / 1024, wrapping near LLONG_MAX; a negative result is shown in parentheses */
    long long k = (long long)((unsigned long long)n + 1023) / 1024;
    std::string digits = std::to_string(k < 0 ? 0 - (unsigned long long)k : (unsigned long long)k);
    WCHAR sep = locale_sep(0x0F /* LOCALE_STHOUSAND */, ',');
    std::u16string s;
    if (k < 0) s += u'(';
    for (size_t i = 0; i < digits.size(); i++) { s += (char16_t)digits[i]; if ((digits.size() - i - 1) % 3 == 0 && i + 1 < digits.size()) s += (char16_t)sep; }
    s += k < 0 ? u") KB" : u" KB";
    return put_text(s, buf, cap, false);
}

/* wnsprintf / wsprintf: the CRT formatter with a size limit (wsprintf: 1024 characters) */
typedef int (CDECL *vsnw_t)(WCHAR *, size_t, const WCHAR *, uint64_t *);   /* a Windows va_list points at the arguments */
typedef int (CDECL *vsna_t)(char *, size_t, const char *, uint64_t *);
static WCHAR acp_byte_to_wchar(unsigned char b)
{
    typedef BOOL (WINAPI *lead_t)(BYTE);
    typedef int (WINAPI *mb2wc_t)(UINT, DWORD, const char *, int, WCHAR *, int);
    static void *lead_slot_, *mb_slot_;
    lead_t const is_lead = (lead_t)tt_cached_builtin(&lead_slot_, "kernel32", "IsDBCSLeadByte");
    mb2wc_t const mb2wc = (mb2wc_t)tt_cached_builtin(&mb_slot_, "kernel32", "MultiByteToWideChar");
    if (is_lead && is_lead(b)) return 0;
    WCHAR wc = 0;
    char ch = (char)b;
    if (mb2wc && mb2wc(0 /* CP_ACP */, 0, &ch, 1, &wc, 1) > 0) return wc;
    return (WCHAR)b;
}
static inline bool is_float_conv(uint32_t c)
{
    return c == 'e' || c == 'E' || c == 'f' || c == 'F' ||
           c == 'g' || c == 'G' || c == 'a' || c == 'A';
}
struct FmtSpec {
    int stars, lcount;
    bool is_h, is_w, is_lw, is_64, has_hash, has_minus, has_zero, has_width, has_prec, wstar, pstar;
    uint32_t conv;
};
template <class C> static inline const C *parse_fmt_spec(const C *q, std::type_identity_t<const C **> len_start, FmtSpec &s)
{
    s = {};
    while (*q == '-' || *q == '+' || *q == ' ' || *q == '#' || *q == '0') {
        if (*q == '#') s.has_hash = true;
        else if (*q == '-') s.has_minus = true;
        else if (*q == '0') s.has_zero = true;
        q++;
    }
    bool wstar = false, pstar = false;
    const C *w_start = q;
    while (*q == '*' || (*q >= '0' && *q <= '9')) { if (*q == '*') wstar = true; q++; }
    s.has_width = (q != w_start);
    s.wstar = wstar;
    if (*q == '.') {
        s.has_prec = true;
        q++;
        while (*q == '*' || (*q >= '0' && *q <= '9')) { if (*q == '*') pstar = true; q++; }
    }
    s.pstar = pstar;
    s.stars = (int)wstar + (int)pstar;
    if (len_start) *len_start = q;
    for (;;) {
        uint32_t c = sizeof(C) == 1 ? (uint32_t)(unsigned char)*q : (uint32_t)*q;
        if (c == 'h') { s.is_h = true; q++; }
        else if (c == 'l') {
            if (q[1] == 'l') { s.is_64 = true; s.is_lw = false; s.lcount += 2; q += 2; }
            else { s.is_lw = true; s.lcount++; q++; }
        } else if (c == 'w') { s.is_w = s.is_lw = true; q++; }
        else if (c == 'j') { s.is_64 = true; q++; }
        else if (c == 'L' || c == 'N') { q++; }
        else if (c == 'I' || c == 'z' || c == 't') {
            if (c == 'I' && q[1] == '6' && q[2] == '4') { s.is_64 = true; q += 3; }
            else if (c == 'I' && q[1] == '3' && q[2] == '2') { s.is_64 = false; q += 3; }
            else {
                uint32_t n = sizeof(C) == 1 ? (uint32_t)(unsigned char)q[1] : (uint32_t)q[1];
                if (n == 'd' || n == 'i' || n == 'o' || n == 'u' || n == 'x' || n == 'X' || (c != 'I' && n == 'n')) {
                    s.is_64 = TT_64;
                    q++;
                } else break;
            }
        } else break;
    }
    s.conv = sizeof(C) == 1 ? (uint32_t)(unsigned char)*q : (uint32_t)*q;
    return q;
}
static inline size_t spec_arg_bytes(const FmtSpec &s)
{
    bool is_int = (s.conv == 'd' || s.conv == 'i' || s.conv == 'u' || s.conv == 'o' || s.conv == 'x' || s.conv == 'X');
    bool takes = is_int || s.conv == 'c' || s.conv == 'C' || s.conv == 's' || s.conv == 'S' || s.conv == 'p' || s.conv == 'n' || s.conv == 'Z';
    return takes ? ((TT_64 || (is_int && s.is_64)) ? 8u : 4u) : 0u;
}
static const WCHAR kEmptyFmtStr[1] = { 0 };
static const WCHAR kHex0LowerW[] = { '0', 'x', '0', 0 };
static const WCHAR kHex0UpperW[] = { '0', 'X', '0', 0 };
static const char  kHex0LowerA[] = "0x0";
static const char  kHex0UpperA[] = "0X0";
static inline bool fmt_hex_is_zero(const uint8_t *vsrc, const FmtSpec &s)
{
    if (s.is_64) {
        uint64_t v = 0;
        return tt_peek_copy(&v, vsrc, sizeof(v)) && v == 0;
    }
    uint32_t v = 0;
    if (!tt_peek_copy(&v, vsrc, sizeof(v))) return false;
    return s.is_h ? ((uint16_t)v == 0) : (v == 0);
}
template <class C> static bool fmt_append_checked(std::basic_string<C> &dst, const C *s, size_t n)
{
    if (!n) return true;
    size_t need = 0;
    if (__builtin_add_overflow(dst.size(), n, &need)) return false;
    if (need > dst.capacity()) {
        size_t grow = dst.capacity() + dst.capacity() / 2;
        if (grow < need) grow = need;
        if (!tt::try_str_reserve(dst, grow) && !tt::try_str_reserve(dst, need)) return false;
    }
    dst.append(s, n);
    return true;
}
/* Rewrite %#x/%#X with value 0 to emit "0x0"/"0X0" (Win11 26100 S132-WO-59, unlike C99 snprintf's "0"). */
template <class C>
static bool fmt_emit_hash_zero(std::basic_string<C> &fmt2, tt::TryBuf &args2,
                               const C *p, const FmtSpec &s,
                               const uint8_t *&src, size_t arg_sz)
{
    constexpr size_t kSlot = sizeof(void *);
    const bool upper = (s.conv == 'X');
    const C pre[2] = { (C)'0', (C)(upper ? 'X' : 'x') };
    const C lit[3] = { (C)'0', (C)(upper ? 'X' : 'x'), (C)'0' };
    auto push_i32 = [&](int v) -> bool {
        uint64_t slot = (uint64_t)(uint32_t)v;
        return args2.append(&slot, kSlot);
    };
    auto push_ptr = [&](const void *ptr) -> bool {
        uintptr_t v = (uintptr_t)ptr;
        return args2.append(&v, kSlot);
    };
    const C *cur = p + 1;
    while (*cur == '-' || *cur == '+' || *cur == ' ' || *cur == '#' || *cur == '0') cur++;
    int64_t width = 0;
    bool left = s.has_minus;
    if (s.wstar) {
        int32_t wv = 0;
        if (!tt_peek_copy(&wv, src, sizeof(wv))) return false;
        src += kSlot;
        width = wv;
        if (width < 0) { left = true; width = -width; }
        while (*cur == '*' || (*cur >= '0' && *cur <= '9')) cur++;
    } else if (s.has_width) {
        while (*cur >= '0' && *cur <= '9') {
            width = width * 10 + (int)(*cur - '0');
            if (width > INT32_MAX) width = INT32_MAX;
            cur++;
        }
    }
    bool has_prec = s.has_prec;
    int64_t prec = 0;
    if (has_prec) {
        if (*cur == '.') cur++;
        if (s.pstar) {
            int32_t pv = 0;
            if (!tt_peek_copy(&pv, src, sizeof(pv))) return false;
            src += kSlot;
            if (pv < 0) has_prec = false;
            else prec = pv;
        } else {
            while (*cur >= '0' && *cur <= '9') {
                prec = prec * 10 + (int)(*cur - '0');
                if (prec > INT32_MAX) prec = INT32_MAX;
                cur++;
            }
        }
    }
    src += arg_sz;

    if (!has_prec) {
        if (width <= 3) return fmt_append_checked(fmt2, lit, 3);
        if (s.has_zero && !left) {
            int rem = (width - 2 > INT32_MAX) ? INT32_MAX : (int)(width - 2);
            if (!push_i32(rem) || !push_i32(0)) return false;
            const C sp[6] = { pre[0], pre[1], (C)'%', (C)'0', (C)'*', (C)s.conv };
            return fmt_append_checked(fmt2, sp, 6);
        }
        int w = (width > INT32_MAX) ? INT32_MAX : (int)width;
        const void *hs = sizeof(C) == 1
            ? (const void *)(upper ? kHex0UpperA : kHex0LowerA)
            : (const void *)(upper ? kHex0UpperW : kHex0LowerW);
        if (!push_i32(w) || !push_ptr(hs)) return false;
        if (left) {
            const C sp[4] = { (C)'%', (C)'-', (C)'*', (C)'s' };
            return fmt_append_checked(fmt2, sp, 4);
        }
        const C sp[3] = { (C)'%', (C)'*', (C)'s' };
        return fmt_append_checked(fmt2, sp, 3);
    }

    int64_t body = 2 + prec;
    int64_t pad64 = width > body ? (width - body) : 0;
    int pad = (pad64 > INT32_MAX) ? INT32_MAX : (int)pad64;
    int pr = (prec > INT32_MAX) ? INT32_MAX : (int)prec;
    const C pad_sp[3] = { (C)'%', (C)'*', (C)'s' };
    const C hex_sp[6] = { pre[0], pre[1], (C)'%', (C)'.', (C)'*', (C)s.conv };
    if (pad > 0 && !left) {
        if (!push_i32(pad) || !push_ptr(kEmptyFmtStr) || !fmt_append_checked(fmt2, pad_sp, 3)) return false;
    }
    if (!push_i32(pr) || !push_i32(0) || !fmt_append_checked(fmt2, hex_sp, 6)) return false;
    if (pad > 0 && left) {
        if (!push_i32(pad) || !push_ptr(kEmptyFmtStr) || !fmt_append_checked(fmt2, pad_sp, 3)) return false;
    }
    return true;
}
template <class C, class Fn>
static WINAPI __attribute__((noinline, cold)) int wvnsprintf_rewrite_slow(C *buf, int cap, const C *fmt, uint64_t *ap, Fn f, bool need_fmt, bool need_args)
{
    constexpr size_t kSlot = sizeof(void *);
    /* Win11 26100 wsprintf/wnsprintf: CP_ACP narrow %C/%hc (W), paired 'l' on %s/%S (A),
     * literal float specifiers, "" for NULL %s/%S, and "0x0"/"0X0" for %#x/%#X(0). */
    std::basic_string<C> fmt2;
    if (need_fmt) {
        size_t len = 0;
        if (!tt_peek_len(fmt, &len)) { buf[0] = 0; return -1; }
        size_t max_len = 0;
        if (__builtin_add_overflow(len, len / 2 + 16, &max_len) ||
            !tt::try_str_reserve(fmt2, max_len)) { buf[0] = 0; return -1; }
    }
    tt::TryBuf args2;
    const C *done = fmt;
    const uint8_t *src = (const uint8_t *)ap;
    bool oom = false;
    auto copy_arg = [&](size_t bytes) {
        uint8_t tmp[8];
        if (!tt_peek_copy(tmp, src, bytes) || !args2.append(tmp, bytes)) oom = true;
        src += bytes;
    };
    for (const C *p = fmt; *p && !oom; ) {
        if (*p != (C)'%') { p++; continue; }
        if (p[1] == (C)'%') { p += 2; continue; }
        const C *len_start = nullptr;
        FmtSpec s;
        const C *q = parse_fmt_spec(p + 1, &len_start, s);
        if (!s.conv) break;
        if (is_float_conv(s.conv)) {
            if (need_args) src += (size_t)s.stars * kSlot;
            C fc = (C)s.conv;
            if (!fmt_append_checked(fmt2, done, (size_t)(p - done)) ||
                !fmt_append_checked(fmt2, &fc, 1)) oom = true;
            done = q + 1;
        } else if (sizeof(C) == 2 && need_fmt && need_args && ((s.conv == 'C' && !s.is_lw) || (s.conv == 'c' && s.is_h))) {
            for (int i = 0; i < s.stars && !oom; i++) copy_arg(kSlot);
            if (!oom) {
                if (!s.is_lw) {
                    uint32_t raw = 0;
                    if (!tt_peek_copy(&raw, src, sizeof(raw))) { oom = true; break; }
                    src += kSlot;
                    uint64_t wval = acp_byte_to_wchar((unsigned char)(raw & 0xFFu));
                    if (!args2.append(&wval, kSlot)) oom = true;
                } else {
                    copy_arg(kSlot);
                }
            }
            const C lc[2] = { (C)'l', (C)'c' };
            if (!oom && (!fmt_append_checked(fmt2, done, (size_t)(len_start - done)) ||
                         !fmt_append_checked(fmt2, lc, 2))) oom = true;
            done = q + 1;
        } else if (s.conv == 's' || s.conv == 'S') {
            if (sizeof(C) == 1 && !s.is_h && !s.is_w && s.lcount >= 2) {
                if (!fmt_append_checked(fmt2, done, (size_t)(len_start - done))) oom = true;
                if (!oom && (s.lcount & 1)) { C lc = (C)'l'; if (!fmt_append_checked(fmt2, &lc, 1)) oom = true; }
                done = q;
            }
            if (need_args && !oom) {
                for (int i = 0; i < s.stars && !oom; i++) copy_arg(kSlot);
                if (!oom) {
                    uintptr_t ptr = 0;
                    if (!tt_peek_copy(&ptr, src, sizeof(ptr))) { oom = true; break; }
                    src += kSlot;
                    if (!ptr) ptr = (uintptr_t)kEmptyFmtStr;
                    if (!args2.append(&ptr, kSlot)) oom = true;
                }
            }
        } else if (need_fmt && need_args && s.has_hash && (s.conv == 'x' || s.conv == 'X') &&
                   fmt_hex_is_zero(src + (size_t)s.stars * kSlot, s)) {
            size_t arg_sz = spec_arg_bytes(s);
            if (!fmt_append_checked(fmt2, done, (size_t)(p - done)) ||
                !fmt_emit_hash_zero(fmt2, args2, p, s, src, arg_sz)) oom = true;
            done = q + 1;
        } else if (need_args) {
            if (size_t arg_sz = spec_arg_bytes(s)) {
                for (int i = 0; i < s.stars && !oom; i++) copy_arg(kSlot);
                if (!oom) copy_arg(arg_sz);
            }
        }
        p = q + 1;
    }
    if (need_fmt && !oom) {
        size_t tail = 0;
        if (!tt_peek_len(done, &tail) || !fmt_append_checked(fmt2, done, tail)) oom = true;
    }
    if (oom) { buf[0] = 0; return -1; }
    int r = f(buf, (size_t)cap, need_fmt ? fmt2.c_str() : fmt,
              need_args ? (args2.size() ? (uint64_t *)args2.data() : ap) : ap);
    if (r < 0 || r >= cap) { buf[cap - 1] = 0; return -1; }
    return r;
}
template <class C, class Fn>
static WINAPI TT_NOSP __attribute__((noinline)) int wvnsprintf_impl(C *buf, int cap, const C *fmt, uint64_t *ap, Fn f)
{
    if (!buf || !fmt) return -1;
    if (cap < 0) { if (tt_mem_writable(buf, sizeof(C))) buf[0] = 0; return -1; }
    if (cap == 0) return -1;
    constexpr size_t kSlot = sizeof(void *);
    bool need_fmt = false, need_args = false;
    {
        const uint8_t *src = (const uint8_t *)ap;
        bool ap_ok = (ap != nullptr);
        for (const C *p = fmt; *p; p++) {
            if (*p != (C)'%') continue;
            if (p[1] == (C)'%') { p++; continue; }
            FmtSpec s;
            const C *q = parse_fmt_spec(p + 1, nullptr, s);
            if (!s.conv) break;
            if (is_float_conv(s.conv)) {
                need_fmt = true;
                if (ap_ok) { if (s.stars) need_args = true; src += (size_t)s.stars * kSlot; }
            } else if (sizeof(C) == 2 && ap_ok && ((s.conv == 'C' && !s.is_lw) || (s.conv == 'c' && s.is_h))) {
                need_fmt = need_args = true;
                src += ((size_t)s.stars + 1) * kSlot;
            } else if (s.conv == 's' || s.conv == 'S') {
                if (sizeof(C) == 1 && !s.is_h && !s.is_w && s.lcount >= 2) need_fmt = true;
                if (ap_ok) {
                    src += (size_t)s.stars * kSlot;
                    uintptr_t ptr = 0;
                    if (!tt_peek_copy(&ptr, src, sizeof(ptr))) ap_ok = false;
                    else if (!ptr) need_args = true;
                    src += kSlot;
                }
            } else if (ap_ok && s.has_hash && (s.conv == 'x' || s.conv == 'X')) {
                size_t arg_sz = spec_arg_bytes(s);
                src += (size_t)s.stars * kSlot;
                if (fmt_hex_is_zero(src, s)) need_fmt = need_args = true;
                src += arg_sz;
            } else if (ap_ok) {
                if (size_t arg_sz = spec_arg_bytes(s)) src += (size_t)s.stars * kSlot + arg_sz;
            }
            p = q;
        }
    }
    if (__builtin_expect(need_fmt || need_args, 0))
        return wvnsprintf_rewrite_slow(buf, cap, fmt, ap, f, need_fmt, need_args);
    int r = f(buf, (size_t)cap, fmt, ap);
    if (r < 0 || r >= cap) { buf[cap - 1] = 0; return -1; }
    return r;
}
static WINAPI TT_NOSP int tt_wvnsprintfW(WCHAR *buf, int cap, const WCHAR *fmt, uint64_t *ap)
{
    static void *f_slot_; vsnw_t const f = (vsnw_t)tt_cached_builtin(&f_slot_, "msvcrt", "_vsnwprintf");
    return wvnsprintf_impl(buf, cap, fmt, ap, f);
}
static WINAPI TT_NOSP int tt_wvnsprintfA(char *buf, int cap, const char *fmt, uint64_t *ap)
{
    static void *f_slot_; vsna_t const f = (vsna_t)tt_cached_builtin(&f_slot_, "msvcrt", "_vsnprintf");
    return wvnsprintf_impl(buf, cap, fmt, ap, f);
}
static CDECL TT_NOSP int tt_wnsprintfW(WCHAR *buf, int cap, const WCHAR *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = tt_wvnsprintfW(buf, cap, fmt, (uint64_t *)ap); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt_wnsprintfA(char *buf, int cap, const char *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = tt_wvnsprintfA(buf, cap, fmt, (uint64_t *)ap); tt_va_end(ap); return r; }
static WINAPI TT_NOSP int tt_wvsprintfW(WCHAR *buf, const WCHAR *fmt, uint64_t *ap) { if (!buf || !fmt) return 0; int r = tt_wvnsprintfW(buf, 1025, fmt, ap); return r < 0 ? (int)tt_wcslen(buf) : r; }
static WINAPI TT_NOSP int tt_wvsprintfA(char *buf, const char *fmt, uint64_t *ap) { if (!buf || !fmt) return 0; int r = tt_wvnsprintfA(buf, 1025, fmt, ap); if (r >= 0) return r; size_t len = 0; tt_safe_strnlen(buf, 1, 1025, &len); return (int)len; }
static CDECL TT_NOSP int tt_wsprintfW(WCHAR *buf, const WCHAR *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = tt_wvsprintfW(buf, fmt, (uint64_t *)ap); tt_va_end(ap); return r; }
static CDECL TT_NOSP int tt_wsprintfA(char *buf, const char *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = tt_wvsprintfA(buf, fmt, (uint64_t *)ap); tt_va_end(ap); return r; }

/* ------------------------------------------------------------------ SH* registry helpers */

/* ------------------------------------------------------------------ colors, misc */

static WORD hue_to_rgb(WORD m1, WORD m2, int h)
{
    if (h > 240) h -= 240; if (h < 0) h += 240;
    if (h < 40) return (WORD)(m1 + ((m2 - m1) * h + 20) / 40);
    if (h < 120) return m2;
    if (h < 160) return (WORD)(m1 + ((m2 - m1) * (160 - h) + 20) / 40);
    return m1;
}
static WINAPI DWORD tt_ColorHLSToRGB(WORD h, WORD l, WORD s)
{
    WORD r, g, b;
    if (!s) r = g = b = (WORD)(l * 255 / 240);
    else {
        WORD m2 = l <= 120 ? (WORD)(((uint32_t)l * (240u + s) + 120u) / 240u)
                           : (WORD)((uint32_t)l + s - ((uint32_t)l * s + 120u) / 240u);
        WORD m1 = (WORD)(2 * l - m2);
        r = (WORD)((hue_to_rgb(m1, m2, h + 80) * 255 + 120) / 240);
        g = (WORD)((hue_to_rgb(m1, m2, h) * 255 + 120) / 240);
        b = (WORD)((hue_to_rgb(m1, m2, h - 80) * 255 + 120) / 240);
    }
    return (DWORD)(r & 0xFF) | ((DWORD)(g & 0xFF) << 8) | ((DWORD)(b & 0xFF) << 16);
}
static WINAPI void tt_ColorRGBToHLS(DWORD rgb, WORD *h, WORD *l, WORD *s)
{
    int r = rgb & 0xff, g = (rgb >> 8) & 0xff, b = (rgb >> 16) & 0xff;
    int mx = r > g ? (r > b ? r : b) : (g > b ? g : b), mn = r < g ? (r < b ? r : b) : (g < b ? g : b);
    int L = ((mx + mn) * 240 + 255) / 510, H = 160, S = 0;
    if (mx != mn) {
        S = L <= 120 ? ((mx - mn) * 240 + (mx + mn) / 2) / (mx + mn) : ((mx - mn) * 240 + (510 - mx - mn) / 2) / (510 - mx - mn);
        int rd = ((mx - r) * 40 + (mx - mn) / 2) / (mx - mn), gd = ((mx - g) * 40 + (mx - mn) / 2) / (mx - mn), bd = ((mx - b) * 40 + (mx - mn) / 2) / (mx - mn);
        H = r == mx ? bd - gd : g == mx ? 80 + rd - bd : 160 + gd - rd;
        if (H < 0) H += 240; if (H > 240) H -= 240;
    }
    if (h) *h = (WORD)H; if (l) *l = (WORD)L; if (s) *s = (WORD)S;
}
static WINAPI TT_NOSP DWORD tt_ColorAdjustLuma(DWORD rgb, int n, BOOL scale)
{
    if (!n) return rgb;
    WORD h, l, s; tt_ColorRGBToHLS(rgb, &h, &l, &s);
    /* Windows: the scale branch blends towards 241 (HLSMAX + 1) or 0 unclamped; the absolute branch adds n/1000 of 240 and clamps */
    if (scale) return tt_ColorHLSToRGB(h, (WORD)(n > 0 ? ((int64_t)l * (1000 - (int64_t)n) + 241 * (int64_t)n) / 1000
                                                       : (int64_t)l * ((int64_t)n + 1000) / 1000), s);
    int64_t nl = l + (int64_t)n * 240 / 1000;
    if (nl < 0) nl = 0; if (nl > 240) nl = 240;
    return tt_ColorHLSToRGB(h, (WORD)nl, s);
}
/* IsOS: a Windows 10 desktop (workstation), not a server, not a domain member */
static WINAPI BOOL tt_IsOS(DWORD os)
{
    switch (os) {
    case 1 /* OS_NT */: case 3 /* OS_NT4ORGREATER */: case 4 /* OS_WIN2000ORGREATER_ALT */:
    case 7 /* OS_WIN2000ORGREATER */: case 8 /* OS_WIN2000PRO */:
    case 18 /* OS_XPORGREATER */: case 20 /* OS_PROFESSIONAL */:
    case 25 /* OS_PERSONALTERMINALSERVER */: case 26 /* OS_FASTUSERSWITCHING */:
    case 37 /* OS_VISTAORGREATER */:
        return TRUE;
    case 30 /* OS_WOW6432 */:
        return !TT_64;
    default:
        return FALSE;
    }
}
static WINAPI TT_NOSP LONG tt_SHStrDupW(const WCHAR *s, WCHAR **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (WCHAR *)nullptr)) return E_POINTER;
    if (!s) return E_INVALIDARG;   /* the output is cleared (bug: left as it was) */
    size_t n = 0;
    if (!tt_safe_cwcsnlen(s, SIZE_MAX / sizeof(WCHAR), &n)) return E_INVALIDARG;
    size_t bytes = 0;
    if (!tt::checked_mul(n + 1, sizeof(WCHAR), &bytes)) return E_OUTOFMEMORY;
    WCHAR *p = (WCHAR *)tt_CoTaskMemAlloc(bytes);   /* CoTaskMemFree */
    if (!p) return E_OUTOFMEMORY;
    if (n && !tt_peek_copy(p, s, n * sizeof(WCHAR))) { tt_CoTaskMemFree(p); return E_INVALIDARG; }
    p[n] = 0;
    if (!tt_poke(out, p)) { tt_CoTaskMemFree(p); return E_POINTER; }
    return S_OK;
}
static WINAPI LONG tt_SHStrDupA(const char *s, WCHAR **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (WCHAR *)nullptr)) return E_POINTER;
    if (!s) return E_INVALIDARG;
    size_t n = 0;
    if (!tt_safe_cstrnlen(s, SIZE_MAX, &n)) return E_INVALIDARG;
    char *tmp = (char *)malloc(n + 1);
    if (!tmp) return E_OUTOFMEMORY;
    if (n && !tt_peek_copy(tmp, s, n)) { free(tmp); return E_INVALIDARG; }
    tmp[n] = 0;
    WCHAR *w = tt_acp2w(tmp, -1);
    free(tmp);
    if (!w) return E_OUTOFMEMORY;
    LONG r = tt_SHStrDupW(w, out);
    free(w);
    return r;
}
struct QITAB_ { const GUID *piid; DWORD dwOffset; };
static WINAPI TT_NOSP LONG tt_QISearch(void *self, const QITAB_ *tab, const GUID *iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = NULL;
    GUID want{};
    if (!self || !tt_probe_read_guid(iid, &want)) return E_INVALIDARG;
    if (!tab) return E_NOINTERFACE;
    static const GUID iunk = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    bool have_first = false;
    DWORD first_off = 0;
    for (size_t i = 0; i < 4096; i++) {
        const QITAB_ *t = tab + i;
        if (!tt_mem_readable(t, sizeof(*t))) return E_INVALIDARG;
        QITAB_ ent{};
        memcpy(&ent, t, sizeof(ent));
        if (!ent.piid) break;
        GUID entry_iid{};
        if (!tt_probe_read_guid(ent.piid, &entry_iid)) return E_INVALIDARG;
        if (!have_first) { have_first = true; first_off = ent.dwOffset; }
        if (entry_iid == want) {
            tt::IUnknown *u = (tt::IUnknown *)((BYTE *)self + ent.dwOffset);
            if (!tt_probe_com_slots(u, {1}, false)) return E_INVALIDARG;
            { tt::AppCall app; u->AddRef(); }
            if (!tt_probe_poke_copy(out, &u, sizeof(u))) {
                tt::com_release_safe(u);
                return E_POINTER;
            }
            return S_OK;
        }
    }
    if (want == iunk && have_first) {
        tt::IUnknown *u = (tt::IUnknown *)((BYTE *)self + first_off);
        if (!tt_probe_com_slots(u, {1}, false)) return E_INVALIDARG;
        { tt::AppCall app; u->AddRef(); }
        if (!tt_probe_poke_copy(out, &u, sizeof(u))) {
            tt::com_release_safe(u);
            return E_POINTER;
        }
        return S_OK;
    }
    return E_NOINTERFACE;
}
/* "@dll,-id" resource strings are not loaded; plain strings are copied */
static WINAPI LONG tt_SHLoadIndirectString(const WCHAR *src, WCHAR *out, UINT cap, void **reserved)
{
    (void)reserved;
    if (!src || !out) return E_INVALIDARG;
    if (!cap) return src[0] ? E_INVALIDARG : S_OK;
    if (src[0] == '@') {
        out[0] = 0;
        shl::wstr s(src + 1);
        size_t comma = s.rfind(u',');
        if (comma == shl::wstr::npos || comma == 0) return E_FAIL;
        shl::wstr mod = s.substr(0, comma);
        shl::wstr id_s = s.substr(comma + 1);
        uint64_t res_id = 0;
        bool neg = false;
        size_t i = 0;
        if (i < id_s.size() && id_s[i] == u'-') { neg = true; i++; }
        if (i >= id_s.size() || id_s[i] < u'0' || id_s[i] > u'9') return E_FAIL;
        for (; i < id_s.size() && id_s[i] >= u'0' && id_s[i] <= u'9'; i++) {
            res_id = res_id * 10 + (uint64_t)(id_s[i] - u'0');
            if (res_id > 0xFFFFu) return E_FAIL;
        }
        if (!neg || res_id == 0) return E_FAIL;
        if (mod.find(u'%') != shl::wstr::npos) {
            auto ees = SHL_API("kernel32", ExpandEnvironmentStringsW, DWORD, const WCHAR *, WCHAR *, DWORD);
            DWORD need = ees ? ees(mod.c_str(), nullptr, 0) : 0;
            shl::wstr exp;
            if (need && tt::try_str_reserve(exp, need)) {
                exp.assign(need, 0);
                DWORD got = ees(mod.c_str(), exp.data(), need);
                if (got > 0 && got <= need) { exp.resize(got - 1); mod = std::move(exp); }
            }
        }
        auto lle = SHL_API("kernel32", LoadLibraryExW, HANDLE, const WCHAR *, HANDLE, DWORD);
        auto fl  = SHL_API("kernel32", FreeLibrary, BOOL, HANDLE);
        auto ls  = SHL_API("user32", LoadStringW, int, HANDLE, UINT, WCHAR *, int);
        HANDLE hmod = lle ? lle(mod.c_str(), nullptr, 0x00000022u /* LOAD_LIBRARY_AS_DATAFILE|LOAD_LIBRARY_AS_IMAGE_RESOURCE */) : nullptr;
        if (!hmod) return E_FAIL;
        int n = ls ? ls(hmod, (UINT)res_id, out, (int)cap) : 0;
        if (fl) fl(hmod);
        return n > 0 ? S_OK : E_FAIL;
    }
    put(out, W(src), cap);
    return S_OK;
}
static WINAPI LONG tt_SHAutoComplete(HWND h, DWORD f)
{
    if (!h) return E_INVALIDARG;
    auto is_win = (BOOL (WINAPI *)(HWND))SHLWAPI_CACHED_BUILTIN_("user32", "IsWindow");
    if (!is_win || !is_win(h)) return E_INVALIDARG;
    constexpr DWORD SHACF_AUTOSUGGEST_FORCE_ON_ = 0x10000000u;
    constexpr DWORD SHACF_AUTOSUGGEST_FORCE_OFF_ = 0x20000000u;
    constexpr DWORD SHACF_AUTOAPPEND_FORCE_ON_ = 0x40000000u;
    constexpr DWORD SHACF_AUTOAPPEND_FORCE_OFF_ = 0x80000000u;
    constexpr DWORD SHACF_SOURCES_MASK_ = 0x00000077u; /* FILESYSTEM|URLHISTORY|URLMRU|FILESYS_ONLY|FILESYS_DIRS|VIRTUAL_NAMESPACE */
    if (((f & SHACF_AUTOSUGGEST_FORCE_ON_) && (f & SHACF_AUTOSUGGEST_FORCE_OFF_)) ||
        ((f & SHACF_AUTOAPPEND_FORCE_ON_) && (f & SHACF_AUTOAPPEND_FORCE_OFF_)))
        return E_INVALIDARG;
    DWORD eff = f;
    if ((eff & SHACF_SOURCES_MASK_) == 0) eff |= 0x00000007u; /* SHACF_FILESYSTEM | SHACF_URLALL */
    auto set_prop = (BOOL (WINAPI *)(HWND, const WCHAR *, HANDLE))SHLWAPI_CACHED_BUILTIN_("user32", "SetPropW");
    if (set_prop) {
        static const WCHAR prop_name[] = { 'T','i','t','a','n','i','a','A','u','t','o','C','o','m','p','l','e','t','e','F','l','a','g','s',0 };
        set_prop(h, prop_name, (HANDLE)(uintptr_t)eff);
    }
    return S_OK;
}

/* ------------------------------------------------------------------ IStream on files and memory */

namespace {
const GUID IID_IUnknown_ = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
const GUID IID_ISequentialStream_ = { 0x0c733a30, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };
/* a growable memory buffer (file streams: src/shlwapi_stream.cpp) */
struct Stream final : IStream_ {
    /* the memory is shared by the stream and its clones, as on Windows: what a clone writes, the
     * original reads. HGLOBAL streams (CreateStreamOnHGlobal) keep their bytes in the HGLOBAL itself:
     * every access locks the handle (GlobalLock) and growth is a GlobalReAlloc(GMEM_MOVEABLE), which
     * keeps a moveable handle's value, so the caller's handle sees every write. A handle the caller
     * freed no longer locks: reads return nothing and growth fails. SHCreateMemStream streams use a
     * private buffer. */
    struct membuf {
        LONG refs = 1;
        pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;      /* guards buf/size/cap/hg/hsize across cloned streams */
        BYTE small_buf[128];
        BYTE *buf = small_buf; size_t size = 0, cap = sizeof(small_buf);   /* private buffer (inline <= 128B; also a small HGLOBAL stream's until GetHGlobalFromStream) */
        void *hg = NULL; size_t hsize = 0; bool hg_delete = false; bool is_hglobal = false;   /* or the HGLOBAL and the stream size on it */
        HANDLE reg = NULL; std::u16string regval; bool reg_write = false;   /* SHOpenRegStream2: the value it came from */
        membuf() = default;
        membuf(const membuf &) = delete;
        membuf &operator=(const membuf &) = delete;
        ~membuf()
        {
            if (reg) {
                /* the bytes go back to the value when the last reference goes; an empty stream deletes it */
                if (reg_write) {
                    if (size) SHL_API("advapi32", RegSetValueExW, LONG, HANDLE, const char16_t *, DWORD, DWORD, const BYTE *, DWORD)(reg, regval.c_str(), 0, 3 /* REG_BINARY */, buf, (DWORD)size);
                    else SHL_API("advapi32", RegDeleteValueW, LONG, HANDLE, const char16_t *)(reg, regval.c_str());
                }
                SHL_API("advapi32", RegCloseKey, LONG, HANDLE)(reg);
            }
            if (buf && buf != small_buf) free(buf);
            pthread_mutex_destroy(&m);
        }
        size_t len() const { return hg ? hsize : size; }
        void *handle() { tt::SysvScopedLock l(m); return hg; }
        /* Materialize a real GMEM_MOVEABLE HGLOBAL for a stream created with CreateStreamOnHGlobal(NULL, ...), at the
         * first GetHGlobalFromStream or when it grows big (resize); caller holds m. */
        void *ensure_hglobal()
        {
            if (!is_hglobal) return NULL;
            if (hg) return hg;
            void *h = tt_global_alloc(0x2022 /* GMEM_MOVEABLE | GMEM_NODISCARD | GMEM_SHARE */, size);
            if (!h) return NULL;
            if (size) {
                void *p = tt_global_lock(h);
                if (!p) { tt_global_free(h); return NULL; }
                memcpy(p, buf, size);
                tt_global_unlock(h);
            }
            if (buf && buf != small_buf) free(buf);
            buf = NULL; cap = 0;
            hg = h; hsize = size; size = 0;
            return hg;
        }
        /* the stream's bytes for [0, *avail): the locked HGLOBAL (unlock() afterwards), never more than
         * the block really has (the caller may have shrunk it); NULL when the handle is gone */
        BYTE *lock(size_t *avail)
        {
            if (!hg) { *avail = size; return buf; }
            DWORD saved = tt_get_last_error();
            size_t real = 0;
            BYTE *p = tt_global_size(hg, &real) ? (BYTE *)tt_global_lock(hg) : NULL;
            tt_set_last_error(saved);
            *avail = p ? (real < hsize ? real : hsize) : 0;
            return p;
        }
        void unlock(BYTE *p)
        {
            if (hg && p) {
                DWORD saved = tt_get_last_error();
                tt_global_unlock(hg);
                tt_set_last_error(saved);
            }
        }
        bool resize(uint64_t n)
        {
            if (n > (uint64_t)PTRDIFF_MAX - 64) return false;
            /* only a small stream stays private: a big one is untouched zero pages in its HGLOBAL, and never exists twice */
            if (!hg && is_hglobal && n > 4096 && !ensure_hglobal()) return false;
            if (!hg) {
                if (n > cap) {
                    /* (bug: std::vector::resize aborted the process when the allocation failed) */
                    size_t grow = cap <= ((size_t)PTRDIFF_MAX - 64) - cap / 2 ? cap + cap / 2 : (size_t)n;
                    size_t want = grow > (size_t)n ? grow : (size_t)n;
                    BYTE *q = nullptr;
                    if (buf == small_buf) {
                        q = (BYTE *)malloc(want);
                        if (!q) { want = (size_t)n; q = (BYTE *)malloc(want); }
                        if (!q) return false;
                        if (size) memcpy(q, small_buf, size);
                    } else {
                        q = (BYTE *)realloc(buf, want);
                        if (!q) { want = (size_t)n; q = (BYTE *)realloc(buf, want); }
                        if (!q) return false;
                    }
                    buf = q; cap = want;
                }
                if (n > size) memset(buf + size, 0, (size_t)n - size);
                size = (size_t)n;
                return true;
            }
            size_t real = 0;
            if (!tt_global_size(hg, &real)) return false;   /* freed by the caller */
            if (n == hsize && real >= n) return true;
            /* GMEM_MOVEABLE: the block may move; a moveable handle stays, a fixed one (the pointer)
             * is replaced, as on Windows */
            void *h = tt_global_realloc(hg, (size_t)n, 0x0042 /* GMEM_MOVEABLE | GMEM_ZEROINIT */);
            if (!h) return false;
            hg = h; hsize = (size_t)n;
            return true;
        }
    };
    static constexpr size_t LIVE_SHARDS = 64;
    struct alignas(64) LiveShard {
        pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
        Stream *head = nullptr;
    };
    static LiveShard *live_shards()
    {
        static LiveShard shards[LIVE_SHARDS];
        return shards;
    }
    static size_t live_shard_idx(const void *p)
    {
        uintptr_t v = (uintptr_t)p >> 4;
        v ^= v >> 11;
        return (size_t)((v * 0x9E3779B1u) >> 26) & (LIVE_SHARDS - 1);
    }
    LONG refs = 1; membuf *mb; uint64_t pos = 0; std::u16string name;
    Stream *live_prev = nullptr, *live_next = nullptr;
    bool published = false;
    explicit Stream(membuf *m) : mb(m) {}
    ~Stream() { unpublish(); }
    void publish()
    {
        LiveShard &sh = live_shards()[live_shard_idx(static_cast<const IStream_ *>(this))];
        tt::SysvScopedLock l(sh.m);
        live_prev = nullptr;
        live_next = sh.head;
        if (sh.head) sh.head->live_prev = this;
        sh.head = this;
        published = true;
    }
    void unpublish()
    {
        if (!published) return;
        LiveShard &sh = live_shards()[live_shard_idx(static_cast<const IStream_ *>(this))];
        tt::SysvScopedLock l(sh.m);
        if (!published) return;
        if (live_prev) live_prev->live_next = live_next;
        else sh.head = live_next;
        if (live_next) live_next->live_prev = live_prev;
        live_prev = live_next = nullptr;
        published = false;
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    static Stream *try_acquire(IStream_ *st)
    {
        if (!st) return nullptr;
        LiveShard &sh = live_shards()[live_shard_idx(static_cast<const void *>(st))];
        tt::SysvScopedLock l(sh.m);
        for (Stream *cur = sh.head; cur; cur = cur->live_next) {
            if (static_cast<IStream_ *>(cur) == st)
                return cur->try_addref() ? cur : nullptr;
        }
        return nullptr;
    }
    static Stream *create()
    {
        membuf *m = new (std::nothrow) membuf();
        if (!m) return nullptr;
        Stream *s = new (std::nothrow) Stream(m);
        if (!s) { delete m; return nullptr; }
        return s;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) {
            tt::ScopedLock l(mb->m);
            return mb->is_hglobal ? E_INVALIDARG : E_POINTER;
        }
        if (!tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(g))) return E_POINTER;
        if (g == IID_IUnknown_ || g == IID_ISequentialStream_ || g == IID_IStream_) {
            AddRef();
            void *self = this;
            if (!tt_probe_poke_copy(out, &self, sizeof(self))) { Release(); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(
            unpublish();
            if (!__atomic_sub_fetch(&mb->refs, 1, __ATOMIC_ACQ_REL)) { if (mb->hg && mb->hg_delete) tt_global_free(mb->hg); delete mb; }
            delete this);
        return (ULONG)r;
    }
    /* a short read is S_FALSE on a SHCreateMemStream stream and S_OK on an HGLOBAL stream (Windows;
     * Wine's hglobalstream.c tests), which reads nothing once its handle is gone */
    [[gnu::noinline]] HRESULT WINAPI Read(void *b, ULONG n, ULONG *got) override
    {
        if (got && !tt_mem_writable(got, sizeof(*got))) return (HRESULT)0x80030009;
        if (!b && n) {
            bool is_hg = false;
            { tt::SysvScopedLock l(mb->m); is_hg = mb->is_hglobal; }
            if (is_hg) return E_INVALIDARG;   /* HGLOBAL stream leaves *pcbRead untouched (Win11 26100) */
            if (got && !tt_poke(got, (ULONG)0)) return (HRESULT)0x80030009;
            return (HRESULT)0x80030009;
        }
        if (got && !tt_poke(got, (ULONG)0)) return (HRESULT)0x80030009;
        BYTE stack_tmp[1024];
        BYTE *heap_tmp = nullptr;
        BYTE *tmp = stack_tmp;
        ULONG r = 0;
        bool is_hg = false;
        {
            tt::SysvScopedLock l(mb->m);
            is_hg = mb->is_hglobal;
            size_t sz = 0;
            BYTE *p = mb->lock(&sz);
            if (p && pos < sz) {
                r = (ULONG)(sz - pos < n ? sz - pos : n);
                if (r) {
                    if (!tt_mem_writable(b, r)) { mb->unlock(p); return (HRESULT)0x80030009; }
                    if (r > sizeof(stack_tmp)) {
                        heap_tmp = (BYTE *)malloc(r);
                        if (!heap_tmp) { mb->unlock(p); return E_OUTOFMEMORY; }
                        tmp = heap_tmp;
                    }
                    memcpy(tmp, p + pos, r);
                    pos += r;
                }
            }
            mb->unlock(p);
        }
        if (r) {
            bool copied = tt_poke_copy(b, tmp, r);
            free(heap_tmp);
            if (!copied) return (HRESULT)0x80030009;
        }
        if (got && !tt_poke(got, r)) return (HRESULT)0x80030009;
        return r == 0 && n > 0 && !is_hg ? S_FALSE : S_OK;
    }
    /* nothing is written for a zero-length write, but an HGLOBAL stream grows to a seek position past its end
     * (Win11 26100); a stream that cannot grow (no memory, HGLOBAL freed by its owner) is E_OUTOFMEMORY with
     * nothing written */
    [[gnu::noinline]] HRESULT WINAPI Write(const void *b, ULONG n, ULONG *put_) override
    {
        if (put_ && !tt_mem_writable(put_, sizeof(*put_))) return (HRESULT)0x80030009;
        if (put_ && !tt_poke(put_, (ULONG)0)) return (HRESULT)0x80030009;
        if (!n) {
            tt::SysvScopedLock l(mb->m);
            return mb->is_hglobal && pos > mb->len() && !mb->resize(pos) ? E_OUTOFMEMORY : S_OK;
        }
        if (!b || !tt_mem_readable(b, n)) return (HRESULT)0x80030009;   /* STG_E_INVALIDPOINTER */
        tt::guest_array<BYTE, 1024> tmp(n);
        if (!tmp.p) return E_OUTOFMEMORY;
        if (!tmp.read(b, n)) return (HRESULT)0x80030009;
        bool is_hg = false;
        {
            tt::SysvScopedLock l(mb->m);
            if (n > UINT64_MAX - pos) return E_OUTOFMEMORY;
            is_hg = mb->is_hglobal;
            if (pos + n > mb->len() && !mb->resize(pos + n)) return E_OUTOFMEMORY;
            size_t sz = 0;
            BYTE *p = mb->lock(&sz);
            if (!p || pos + n > sz) {
                mb->unlock(p);
                /* the block is smaller than the stream (shrunk behind its back): grow it back */
                if (!mb->hg || !mb->resize(mb->len())) return E_OUTOFMEMORY;
                p = mb->lock(&sz);
                if (!p || pos + n > sz) { mb->unlock(p); return E_OUTOFMEMORY; }
            }
            memcpy(p + pos, tmp.p, n);
            pos += n;
            mb->unlock(p);
        }
        if (is_hg) tt_set_last_error(0);
        if (put_ && !tt_poke(put_, n)) return (HRESULT)0x80030009;
        return S_OK;
    }
    uint64_t size() { tt::SysvScopedLock l(mb->m); return mb->len(); }
    HRESULT WINAPI TT_NOSP Seek(int64_t off, DWORD origin, uint64_t *newpos) override
    {
        if (newpos && !tt_mem_writable(newpos, sizeof(*newpos))) return (HRESULT)0x80030009;
        uint64_t out_pos = 0;
        HRESULT hr = S_OK;
        {
            tt::ScopedLock l(mb->m);
            if (mb->is_hglobal) {
                /* HGLOBAL streams are 32-bit: the high parts are ignored and a backward move past the
                 * start fails with the position unchanged (Windows; Wine's hglobalstream.c tests) */
                hr = (HRESULT)0x80030019;   /* STG_E_SEEKERROR */
                if (origin <= 2) {
                    uint32_t p = origin == 0 ? 0u : origin == 1 ? (uint32_t)pos : (uint32_t)mb->len();
                    uint32_t mv = (uint32_t)off;
                    p += mv;
                    if (!(mv >= 0x80000000u && p >= mv)) { pos = p; hr = S_OK; }
                }
                out_pos = pos;
            } else {
                if (origin > 2) return (HRESULT)0x80030057;   /* STG_E_INVALIDPARAMETER */
                uint64_t base = origin == 0 ? 0ULL : origin == 1 ? pos : mb->len();
                uint64_t np = 0;
                if (off < 0) {
                    uint64_t neg = 0ULL - (uint64_t)off;
                    if (neg > base) return (HRESULT)0x80030001;   /* STG_E_INVALIDFUNCTION */
                    np = base - neg;
                } else {
                    np = base + (uint64_t)off;
                }
                /* SHCreateMemStream positions are 32-bit: the high part is cut off (Windows; a 32-bit caller's
                 * "-sizeof(x)" offset arrives as +4G-n and must land n bytes back; bug: it seeked 4 GB ahead) */
                pos = (uint32_t)np;
                out_pos = pos;
            }
        }
        if (newpos && !tt_poke_copy(newpos, &out_pos, sizeof out_pos)) return (HRESULT)0x80030009;
        return hr;
    }
    HRESULT WINAPI SetSize(uint64_t n) override
    {
        tt::SysvScopedLock l(mb->m);
        if (mb->is_hglobal) n = (uint32_t)n;   /* HGLOBAL streams ignore HighPart (Windows) */
        return mb->resize(n) ? S_OK : E_OUTOFMEMORY;
    }
    bool same_memory(Stream *o)
    {
        void *h = o->mb == mb ? nullptr : mb->handle();
        return o->mb == mb || (h && o->mb->handle() == h);
    }
    HRESULT WINAPI CopyTo(IStream_ *dst, uint64_t n, uint64_t *rd, uint64_t *wr) override
    {
        if ((rd && !tt_mem_writable(rd, sizeof(*rd))) || (wr && !tt_mem_writable(wr, sizeof(*wr))))
            return (HRESULT)0x80030009;
        {
            bool early = false, past_end = false;
            {
                tt::SysvScopedLock l(mb->m);
                if (mb->is_hglobal && (!n || pos >= mb->len())) {
                    early = true;
                    past_end = pos > mb->len();
                }
            }
            if (early) {
                uint64_t zero = 0;
                if (rd && !tt_poke_copy(rd, &zero, sizeof zero)) return (HRESULT)0x80030009;
                if (wr && !tt_poke_copy(wr, &zero, sizeof zero)) return (HRESULT)0x80030009;
                return past_end ? (HRESULT)0x80030019 : S_OK;   /* STG_E_SEEKERROR: past the end (Win11 26100) */
            }
        }
        if (!dst) return (HRESULT)0x80030009; /* STG_E_INVALIDPOINTER */
        if (dst == this) {   /* moves behind both the bytes read and those written, but changes none (Win11 26100) */
            {
                tt::SysvScopedLock l(mb->m);
                n = std::min<uint64_t>(n, pos < mb->len() ? mb->len() - pos : 0);
                pos += 2 * n;
            }
            if (rd && !tt_poke_copy(rd, &n, sizeof n)) return (HRESULT)0x80030009;
            if (wr && !tt_poke_copy(wr, &n, sizeof n)) return (HRESULT)0x80030009;
            return S_OK;
        }
        if (!tt_probe_com_slots(dst, {4}, false)) return (HRESULT)0x80030009;
        tt::CallRefs refs;
        AddRef(); refs.hold(this);   /* the target or an inner stream can drop the last reference */
        if (Stream *peer = Stream::try_acquire(dst)) {   /* one of ours on the same memory? A clone or a second one on the HGLOBAL */
            bool same = same_memory(peer);
            peer->Release();
            if (same) return tt_copy_in_stream<IStream_>(this, dst, n, rd, wr);
        } else if (IStream_ *in = tt_stream_inside(dst)) {   /* or a stream over a random access stream on it */
            bool same = tt_same_memory(this, in);
            { tt::AppCall app; in->Release(); }
            if (same) return tt_copy_in_stream<IStream_>(this, dst, n, rd, wr);
        }
        uint64_t total = 0, written = 0;
        constexpr size_t CHUNK = 65536;
        BYTE *buf = (BYTE *)tt_heap_alloc(CHUNK, false);
        if (!buf) return E_OUTOFMEMORY;
        HRESULT hr = S_OK;
        refs.hold(buf, tt_heap_free);
        while (total < n) {
            ULONG want = (ULONG)(n - total < CHUNK ? n - total : CHUNK), got = 0;
            Read(buf, want, &got);
            if (!got) break;
            size_t put_ = 0;
            hr = tt_istream_write_exact(dst, buf, got, &put_, E_FAIL, false, false);
            total += got;
            written += put_;
            if (hr < 0 || got < want) break;
        }
        if (rd && !tt_poke_copy(rd, &total, sizeof total)) return (HRESULT)0x80030009;
        if (wr && !tt_poke_copy(wr, &written, sizeof written)) return (HRESULT)0x80030009;
        return hr < 0 ? hr : S_OK;
    }
    HRESULT WINAPI Commit(DWORD) override { return S_OK; }
    HRESULT WINAPI Revert() override { return mb->is_hglobal ? S_OK : E_NOTIMPL; }
    HRESULT WINAPI LockRegion(uint64_t, uint64_t, DWORD) override { return mb->is_hglobal ? (HRESULT)0x80030001 : E_NOTIMPL; }
    HRESULT WINAPI UnlockRegion(uint64_t, uint64_t, DWORD) override { return mb->is_hglobal ? (HRESULT)0x80030001 : E_NOTIMPL; }
    HRESULT WINAPI Stat(STATSTG_ *st, DWORD flags) override
    {
        if (!st || !tt_mem_writable(st, sizeof *st)) return E_INVALIDARG;
        memset(st, 0, sizeof *st);
        st->type = 2 /* STGTY_STREAM */; st->cbSize = size();
        if (!mb->is_hglobal) st->grfMode = 2 /* STGM_READWRITE */;
        if (!(flags & 1 /* STATFLAG_NONAME */) && !name.empty()) {
            WCHAR *n = (WCHAR *)tt_CoTaskMemAlloc((name.size() + 1) * 2);
            if (!n) { memset(st, 0, sizeof *st); return E_OUTOFMEMORY; }
            memcpy(n, name.c_str(), (name.size() + 1) * 2); st->pwcsName = n;
        }
        return S_OK;
    }
    HRESULT WINAPI Clone(IStream_ **out) override
    {
        IStream_ *null_p = NULL;
        if (!out || !tt_mem_writable(out, sizeof *out) || !tt_probe_poke_copy(out, &null_p, sizeof null_p)) return E_INVALIDARG;
        Stream *c = new (std::nothrow) Stream(mb);
        if (!c) return E_OUTOFMEMORY;
        { tt::SysvScopedLock l(mb->m); c->pos = pos; }
        c->name = name;
        __atomic_add_fetch(&mb->refs, 1, __ATOMIC_ACQ_REL);
        c->publish();
        IStream_ *res = c;
        if (!tt_probe_poke_copy(out, &res, sizeof res)) { c->Release(); return E_INVALIDARG; }
        return S_OK;
    }
};
}
bool tt_same_memory(IStream_ *a, IStream_ *b)
{
    Stream *x = Stream::try_acquire(a), *y = Stream::try_acquire(b);
    bool same = x && y && x->same_memory(y);
    if (x) x->Release();
    if (y) y->Release();
    return same;
}
/* grfMode: STGM_READ 0, STGM_WRITE 1, STGM_READWRITE 2, STGM_CREATE 0x1000 */
static WINAPI LONG tt_CreateStreamOnHGlobal(void *hg, BOOL del, IStream_ **out);
/* CoMarshalInterThreadInterfaceInStream & co.: an HGLOBAL stream, as on Windows */
IStream_ *tt_create_memory_stream(void) { IStream_ *s = NULL; tt_CreateStreamOnHGlobal(NULL, TRUE, &s); return s; }

static WINAPI IStream_ *tt_SHCreateMemStream(const BYTE *init, UINT n)
{
    if (init && n && !tt_mem_readable(init, n)) return NULL;
    Stream *s = Stream::create();
    if (!s) return NULL;
    if (init && n) {
        if (!s->mb->resize(n)) { s->Release(); return NULL; }
        memcpy(s->mb->buf, init, n);
    }
    s->publish();
    return s;
}

/* SHOpenRegStream2: a memory stream on a registry value (the key is created unless the stream is
 * read-only; the value's bytes are read unless it is write-only), written back as REG_BINARY at the
 * final Release (an empty stream deletes the value); NULL when the key cannot be opened. */
static WINAPI IStream_ *tt_SHOpenRegStream2W(HANDLE key, const WCHAR *sub, const WCHAR *value, DWORD mode)
{
    HANDLE k = NULL;
    LONG e;
    DWORD access = mode & 3;
    if (access == 0 /* STGM_READ */)
        e = SHL_API("advapi32", RegOpenKeyExW, LONG, HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *)(key, sub, 0, 0x20019 /* KEY_READ */, &k);
    else
        e = SHL_API("advapi32", RegCreateKeyExW, LONG, HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *)(
            key, sub, 0, NULL, 0, 0x2001F /* KEY_READ | KEY_WRITE */, NULL, &k, NULL);
    if (e) return NULL;
    Stream *s = Stream::create();
    if (!s) {
        SHL_API("advapi32", RegCloseKey, LONG, HANDLE)(k);
        return NULL;
    }
    if (access != 1 /* STGM_WRITE */) {
        DWORD n = 0;
        auto query = SHL_API("advapi32", RegQueryValueExW, LONG, HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
        if (!query(k, value, NULL, NULL, NULL, &n) && n) {
            LONG r = tt_sized_read(n, ERROR_MORE_DATA, [&](DWORD &len) { return s->mb->resize(len) ? query(k, value, NULL, NULL, s->mb->buf, &len) : (LONG)ERROR_NOT_ENOUGH_MEMORY; });
            if (r || !s->mb->resize(n)) s->mb->resize(0);
        }
    }
    s->mb->reg = k;
    s->mb->regval = W(value);
    s->mb->reg_write = access != 0;
    s->publish();
    return s;
}
static WINAPI IStream_ *tt_SHOpenRegStream2A(HANDLE key, const char *sub, const char *value, DWORD mode)
{
    shl::wstr ws = shl::to_w(sub), wv = shl::to_w(value);
    return tt_SHOpenRegStream2W(key, sub ? ws.c_str() : NULL, value ? wv.c_str() : NULL, mode);
}
/* SHOpenRegStream: the same, but a failure gives an empty dummy stream instead of NULL (the
 * pre-Vista contract that SHOpenRegStream callers rely on; the dummy is static: AddRef/Release
 * do nothing, Read is E_NOTIMPL) */
namespace {
struct DummyStream final : IStream_ {
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown_ || g == IID_ISequentialStream_ || g == IID_IStream_)
            return tt_com_qi_publish(out, this) ? S_OK : E_POINTER;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return 2; }
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI Read(void *, ULONG, ULONG *got) override { if (got) *got = 0; return E_NOTIMPL; }
    HRESULT WINAPI Write(const void *, ULONG, ULONG *put_) override { if (put_) *put_ = 0; return E_NOTIMPL; }
    HRESULT WINAPI Seek(int64_t, DWORD origin, uint64_t *newpos) override { if (origin > 2) return (HRESULT)0x80030001; if (newpos) *newpos = 0; return S_OK; }
    HRESULT WINAPI SetSize(uint64_t) override { return E_NOTIMPL; }
    HRESULT WINAPI CopyTo(IStream_ *, uint64_t, uint64_t *rd, uint64_t *wr) override { if (rd) *rd = 0; if (wr) *wr = 0; return E_NOTIMPL; }
    HRESULT WINAPI Commit(DWORD) override { return S_OK; }
    HRESULT WINAPI Revert() override { return E_NOTIMPL; }
    HRESULT WINAPI LockRegion(uint64_t, uint64_t, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI UnlockRegion(uint64_t, uint64_t, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI Stat(STATSTG_ *, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI Clone(IStream_ **out) override { if (out) *out = NULL; return E_NOTIMPL; }
};
DummyStream dummy_reg_stream;
} // namespace
static WINAPI IStream_ *tt_SHOpenRegStreamW(HANDLE key, const WCHAR *sub, const WCHAR *value, DWORD mode)
{
    IStream_ *s = tt_SHOpenRegStream2W(key, sub, value, mode);
    return s ? s : &dummy_reg_stream;
}
static WINAPI IStream_ *tt_SHOpenRegStreamA(HANDLE key, const char *sub, const char *value, DWORD mode)
{
    IStream_ *s = tt_SHOpenRegStream2A(key, sub, value, mode);
    return s ? s : &dummy_reg_stream;
}

/* ole32: streams on HGLOBALs. The stream's size is the HGLOBAL's (GlobalSize), and writes grow the
 * HGLOBAL itself, so with fDeleteOnRelease FALSE the caller's handle keeps the data after the
 * stream is gone (bug: the bytes went to a private buffer and GetHGlobalFromStream handed out a
 * second block the stream freed on Release). NULL: a new zero-sized HGLOBAL. */
static WINAPI LONG tt_CreateStreamOnHGlobal(void *hg, BOOL del, IStream_ **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof *out) || !tt_poke(out, (IStream_ *)nullptr)) return E_POINTER;
    Stream *s = Stream::create();
    if (!s) return E_OUTOFMEMORY;
    s->mb->is_hglobal = true;
    s->mb->hg_delete = del;
    if (hg) {
        s->mb->hg = hg;
        tt_global_size(hg, &s->mb->hsize);
    }
    s->publish();
    if (!tt_poke(out, static_cast<IStream_ *>(s))) { s->mb->hg_delete = FALSE; s->Release(); return E_POINTER; }
    tt_set_last_error(0);
    return S_OK;
}
static WINAPI LONG tt_GetHGlobalFromStream(IStream_ *st, void **out)
{
    if (!st || !out) return E_INVALIDARG;
    /* only live HGLOBAL streams (live-set + atomic CAS owning ref; immune to spoofed magic/UAF) */
    Stream *s = Stream::try_acquire(st);
    if (!s) return E_INVALIDARG;
    bool is_hg = false;
    {
        tt::SysvScopedLock l(s->mb->m);
        is_hg = s->mb->is_hglobal;
    }
    if (!is_hg) { s->Release(); return E_INVALIDARG; }   /* SHCreateMemStream: not an HGLOBAL stream */
    if (!tt_mem_writable(out, sizeof *out)) { s->Release(); return E_POINTER; }
    void *hg = nullptr;
    {
        tt::SysvScopedLock l(s->mb->m);
        hg = s->mb->ensure_hglobal();
    }
    s->Release();
    if (!hg) { (void)tt_poke(out, (void *)nullptr); return E_OUTOFMEMORY; }
    if (!tt_poke(out, hg)) return E_POINTER;
    return S_OK;
}
TT_EXPORTS("ole32", ole32_streams, TT_X(CreateStreamOnHGlobal), TT_X(GetHGlobalFromStream))

TT_EXPORTS("shlwapi", shlwapi,
    TT_X(StrCmpLogicalW),
    TT_X(StrFormatByteSizeW), TT_X(StrFormatByteSizeEx), TT_X(StrFormatByteSize64A), TT_X(StrFormatByteSizeA),
    TT_X(StrFormatKBSizeW), TT_X(wvnsprintfW), TT_X(wvnsprintfA), TT_X(wnsprintfW), TT_X(wnsprintfA), { "wvsprintfWrapW", (void *)tt_wvsprintfW },
    TT_X(ColorHLSToRGB), TT_X(ColorRGBToHLS), TT_X(ColorAdjustLuma), TT_X(IsOS), TT_X(SHStrDupW), TT_X(SHStrDupA), TT_X(QISearch),
    TT_X(SHLoadIndirectString), TT_X(SHAutoComplete),
    TT_X(SHCreateMemStream), TT_X(SHOpenRegStream2W), TT_X(SHOpenRegStream2A), TT_X(SHOpenRegStreamW), TT_X(SHOpenRegStreamA))
/* shell32 #85 */
TT_EXPORTS("shell32", shell32_regstream, { "OpenRegStream", (void *)tt_SHOpenRegStream2A })
/* user32 the wsprintf family */
TT_EXPORTS("user32", user32_wsprintf, TT_X(wsprintfW), TT_X(wsprintfA), TT_X(wvsprintfW), TT_X(wvsprintfA))
