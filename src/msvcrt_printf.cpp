/*
 * The printf family of msvcrt.dll and the UCRT: one formatter for both, with the rules of each.
 *
 * msvcrt.dll (and msvcr*) behave as the UCRT with every legacy option: three-digit exponents (until
 * _set_output_format(_TWO_DIGIT_EXPONENT)), "1.#INF00"-style infinities and NaNs, %s in wide functions
 * meaning a wide string, F and N as (ignored) size modifiers, hh meaning h, %n allowed, and at most 17
 * significant digits before zeros. The UCRT's __stdio_common_* entry points take those as option bits.
 * Both round halfway cases away from zero unless _CRT_INTERNAL_PRINTF_STANDARD_ROUNDING asks for the
 * C rule (ties to even, on the exact binary value).
 *
 * The format is parsed the way Microsoft's state machine does it: a character that is not valid where
 * it stands is printed as ordinary text ("%b" prints "b", "%Iq" prints "Iq"), a format that ends inside
 * a conversion prints nothing for it. Positional arguments (%2$d) are only accepted by the _p
 * variants; there every conversion must name its argument.
 *
 * Floating-point digits are the exact ones of the binary value (util/decimal_digits.h), as many as the
 * rounding looks at; rounding, layout, special values and the locale's decimal point are done here.
 *
 * Variadic arguments are walked as the caller laid them out: 8-byte slots on x64; on x86 4 bytes for
 * int and pointers, 8 for 64-bit integers and doubles.
 */
#include "titania.h"
#include "crt_locale.h"
#include "crt_x87.h"
#include "util/decimal_digits.h"
#include "util/mem_block.h"
#include "util/unwind_undo.h"
#include <math.h>
#include <string>
#include <vector>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#define TT_PRINTF_FN __attribute__((no_stack_protector, optimize("no-tree-loop-distribute-patterns")))

extern "C" int tt_crt_write_file(void *f, const char *s, size_t n);            /* msvcrt_io.cpp */
extern "C" int tt_crt_write_file_w(void *f, const WCHAR *s, size_t n);        /* as fputwc writes them */
extern "C" WINAPI void tt_crt_invalid_parameter(void) __attribute__((cold));                                /* msvcrt.cpp: calls the handler */

namespace {
constexpr int ENOMEM_ = 12, EINVAL_ = 22, ERANGE_ = 34;
constexpr size_t MAX_FMT_INT = (size_t)0x7FFFFFFFu;   /* printf family returns int (INT_MAX chars max) */
WINAPI int *crt_errno() { static void *slot; return tt::builtin_fn<int *(CDECL *)(void)>(slot, "msvcrt", "_errno")(); }
static CDECL __attribute__((noinline, cold)) void set_errno(int e) { *crt_errno() = e; }
static CDECL __attribute__((noinline, cold)) void fail_invalid_param(int e) { tt_crt_invalid_parameter(); *crt_errno() = e; }
static CDECL __attribute__((noinline, cold)) void out_buf_free_cold(void *p) { free(p); }
TT_BLOCK_LONG void printf_copy_long(void *d, const void *s, size_t n) { memmove(d, s, n); }
TT_BLOCK_LONG void printf_fill_long(void *d, uint8_t c, size_t n) { memset(d, c, n); }
static inline __attribute__((always_inline)) void printf_copy(void *d, const void *s, size_t n)
{
    if (__builtin_expect(n <= TT_BLOCK_MAX, 1)) tt_block_move(d, s, n);
    else printf_copy_long(d, s, n);
}
static inline __attribute__((always_inline)) void printf_fill_char(char *d, char c, size_t n)
{
    if (__builtin_expect(n <= TT_BLOCK_MAX, 1)) tt_block_fill(d, (uint8_t)c, n);
    else printf_fill_long(d, (uint8_t)c, n);
}

enum : uint64_t {
    O_LEGACY_VSPRINTF_NULL = 0x1, O_STANDARD_SNPRINTF = 0x2, O_LEGACY_WIDE = 0x4, O_LEGACY_MSVCRT = 0x8,
    O_THREE_DIGIT_EXP = 0x10, O_STANDARD_ROUNDING = 0x20,
    O_MSVCRT_DLL = 1ull << 40,       /* Titania's: msvcrt.dll's own exports (17 digits, hh = h, %n allowed) */
    O_POSITIONAL = 1ull << 41,       /* Titania's: the _p variants */
    O_SAFE_PTRS = 1ull << 42,        /* Titania's: ntdll's DbgPrint, strings and %n probed, a bad pointer is out_buf::fault */
    O_MSVCRT_S = 1ull << 43,         /* Titania's: msvcrt.dll's _s forms, whose format check has no %a (Win11 26100: EINVAL) */
};
/* msvcrt.dll: _set_output_format(_TWO_DIGIT_EXPONENT); the UCRT: _set_printf_count_output */
unsigned output_format;
int count_output;
uint64_t msvcrt_options()
{
    return O_LEGACY_WIDE | O_LEGACY_MSVCRT | O_MSVCRT_DLL | ((__atomic_load_n(&output_format, __ATOMIC_RELAXED) & 1) ? (uint64_t)0 : (uint64_t)O_THREE_DIGIT_EXP);
}

/* ---------------------------------------------------------------- arguments */
enum argkind : uint8_t { A_NONE, A_INT, A_I64, A_DBL, A_PTR };
struct argval { uint64_t u; double d; };
int kind_bytes(argkind k) { return k == A_I64 || k == A_DBL ? 8 : k == A_PTR ? (int)sizeof(void *) : 4; }
argval fetch(const uint8_t *&ap, argkind k)
{
    argval v = { 0, 0 };
#ifdef __x86_64__
    memcpy(&v.u, ap, 8); ap += 8;
#else
    if (kind_bytes(k) == 8) { memcpy(&v.u, ap, 8); ap += 8; } else { uint32_t w; memcpy(&w, ap, 4); v.u = w; ap += 4; }
#endif
    if (k == A_DBL) memcpy(&v.d, &v.u, 8);
    return v;
}

/* ---------------------------------------------------------------- conversion specifications */
struct spec {
    bool minus = false, plus = false, space = false, hash = false, zero = false;
    int width = -1, prec = -1;
    int width_arg = -1, prec_arg = -1;   /* -1: none; 0: the next argument; n: argument n ('*' / '*n$') */
    int width_digits = -1, prec_digits = -1, width_ndig = 0, prec_ndig = 0;   /* digits after a '*' */
    int pos = 0;                         /* the argument (1-based) for positional formats */
    bool h = false, hh = false, l = false, ll = false, w = false, T = false;
    int isize = 0;                       /* integer argument bytes from I/I32/I64/ll/j/z/t (0: int) */
    char conv = 0;
    argval val = { 0, 0 }, wval = { 0, 0 }, pval = { 0, 0 };   /* the value, the width and precision arguments */
    argkind kind() const
    {
        switch (conv) {
        case 'd': case 'i': case 'o': case 'u': case 'x': case 'X': return isize == 8 ? A_I64 : isize == (int)sizeof(void *) ? A_PTR : A_INT;
        case 'c': case 'C': return A_INT;
        case 'e': case 'E': case 'f': case 'F': case 'g': case 'G': case 'a': case 'A': return A_DBL;
        default: return A_PTR;          /* s S Z p n */
        }
    }
};
template <class C> bool is_digit(C c) { return c >= '0' && c <= '9'; }
template <class C> int read_num(const C *&p) { int64_t n = 0; while (is_digit(*p)) { if (n < 0x7fffffff) n = n * 10 + (*p - '0'); p++; } return (int)(n > 0x7fffffff ? 0x7fffffff : n); }

/* one parsed piece of the format: text to copy, or a conversion */
template <class C> struct piece { const C *text = nullptr; size_t len = 0; bool is_spec = false; spec s; };
/* the pieces of a format in order: the first four lie on the stack (about 550 bytes), so that the usual format needs no allocation */
template <class C> struct piece_list {
    alignas(piece<C>) unsigned char few[4 * sizeof(piece<C>)];
    size_t n = 0;   /* of those in few */
    std::vector<piece<C>> many;
    piece<C> *begin() { return many.empty() ? (piece<C> *)few : many.data(); }
    piece<C> *end() { return begin() + (many.empty() ? n : many.size()); }
    piece<C> &add()
    {
        if (many.empty()) {
            if (n < 4) return *new ((piece<C> *)few + n++) piece<C>();
            many.reserve(16); many.assign((piece<C> *)few, (piece<C> *)few + n);
        }
        return many.emplace_back();
    }
    void add_text(const C *t, size_t len) { piece<C> &p = add(); p.text = t; p.len = len; }
};

/* Parse from just after '%'. Returns where parsing continues. On a complete conversion sets *ok;
 * otherwise lit/litlen is text to print (the character that was not valid there) or nothing (the
 * format ended). bad_positional: a positional format broke its rules. */
template <class C> static CDECL TT_PRINTF_FN const C *parse_spec(const C *p, spec &s, uint64_t o, bool &ok, const C *&lit, size_t &litlen, bool &bad_positional)
{
    ok = false; lit = nullptr; litlen = 0;
    bool positional = o & O_POSITIONAL, msvcrt_compat = o & O_LEGACY_MSVCRT;
    auto star = [&](int &arg) {   /* '*' or '*n$' */
        p++;
        if (positional) {
            const C *q = p; int n = read_num(q);
            if (n > 0 && *q == '$') { arg = n; p = q + 1; return; }
            bad_positional = true;
        }
        arg = 0;
    };
    if (positional) {
        const C *q = p; int n = read_num(q);
        if (n > 0 && *q == '$') { s.pos = n; p = q + 1; }
        else bad_positional = true;
    }
    for (;; p++) {
        if (*p == '-') s.minus = true; else if (*p == '+') s.plus = true; else if (*p == ' ') s.space = true;
        else if (*p == '#') s.hash = true; else if (*p == '0') s.zero = true; else break;
    }
    /* width: '*' and digits. Digits after a '*' (the argument is still taken): the UCRT starts a new
     * number ("%0*2d" is width 2), msvcrt.dll appends them to the argument ("%*1d" with 1 is 11) */
    auto digits = [&](int &val, int &ndig) { const C *q = p; val = read_num(p); ndig = (int)(p - q); };
    while (*p == '*' || is_digit(*p)) {
        if (*p == '*') { star(s.width_arg); s.width = -1; s.width_digits = -1; }
        else if (s.width_arg >= 0) digits(s.width_digits, s.width_ndig);
        else s.width = read_num(p);
    }
    if (*p == '.') {
        p++; s.prec = 0;
        while (*p == '*' || is_digit(*p)) {
            if (*p == '*') { star(s.prec_arg); s.prec = 0; s.prec_digits = -1; }
            else if (s.prec_arg >= 0) digits(s.prec_digits, s.prec_ndig);
            else s.prec = read_num(p);
        }
    }
    /* size modifiers */
    for (;;) {
        C c = *p;
        if (c == 'h') { if (s.h && !(o & O_MSVCRT_DLL)) s.hh = true; s.h = true; p++; }
        else if (c == 'l') { if (s.l) { s.ll = true; s.isize = 8; s.l = false; } else { s.l = true; } p++; }
        else if (c == 'L') { p++; }                                     /* long double is double */
        else if (c == 'w') { s.w = true; p++; }
        else if (c == 'j') { s.isize = 8; p++; }
        else if (c == 'T' && !(o & O_MSVCRT_DLL)) { s.T = true; p++; }
        else if ((c == 'F' || c == 'N') && msvcrt_compat) { p++; }      /* far/near pointers */
        else if (c == 'I' || c == 'z' || c == 't') {
            if (c == 'I' && p[1] == '6' && p[2] == '4') { s.isize = 8; p += 3; continue; }
            if (c == 'I' && p[1] == '3' && p[2] == '2') { s.isize = 4; p += 3; continue; }
            /* a bare I, z or t sizes only an integer conversion that follows; otherwise it is text */
            C n = p[1];
            if (n == 'd' || n == 'i' || n == 'o' || n == 'u' || n == 'x' || n == 'X' || (c != 'I' && n == 'n')) { s.isize = (int)sizeof(void *); p++; continue; }
            lit = p; litlen = 1; return p + 1;
        }
        else break;
    }
    C c = *p;
    if (!c) return p;                                                   /* the format ended inside the conversion */
    switch (c) {
    case 'd': case 'i': case 'o': case 'u': case 'x': case 'X': case 'c': case 'C': case 's': case 'S': case 'Z':
    case 'p': case 'n': case 'e': case 'E': case 'f': case 'g': case 'G': case 'a': case 'A':
        s.conv = (char)c; ok = true; return p + 1;
    case 'F':
        if (!msvcrt_compat) { s.conv = 'F'; ok = true; return p + 1; }
        return p;   /* unreachable: F was taken as a modifier */
    default:
        lit = p; litlen = 1; return p + 1;
    }
}

/* ---------------------------------------------------------------- output */
template <class C> struct out_buf {
    C *buf = nullptr;                /* active write target: caller buf (direct), inline storage, or heap */
    C *heap = nullptr;               /* non-null only if malloc/realloc'd in buffered mode */
    size_t len = 0;
    size_t cap = 0;
    size_t store_limit = SIZE_MAX;   /* cap stored buffer at caller's output bound while counting full len */
    bool direct = false;             /* true: writing directly to caller buf (or counting if buf == nullptr) */
    bool fault = false;              /* O_SAFE_PTRS: an unreadable string or unwritable %n pointer (STATUS_ACCESS_VIOLATION) */
    bool encoding_err = false;
    bool oom = false;

    out_buf(C *direct_buf, size_t direct_cap) noexcept
        : buf(direct_buf), cap(direct_buf ? direct_cap : 0),
          store_limit(direct_buf ? direct_cap : 0), direct(true) {}
    out_buf(C *storage, size_t storage_cap, size_t limit) noexcept
        : buf(storage), cap(storage_cap), store_limit(limit), direct(false) {}
    out_buf(const out_buf &) = delete;
    out_buf &operator=(const out_buf &) = delete;
    ~out_buf() { if (__builtin_expect(heap != nullptr, 0)) out_buf_free_cold(heap); }

    const C *data() const { return buf; }
    size_t size() const { return len; }
    C *buf_ptr() { return buf; }
    inline __attribute__((always_inline)) bool can_add(size_t n)
    {
        size_t sum = 0;
        if (oom || __builtin_add_overflow(len, n, &sum) || sum > MAX_FMT_INT) { oom = true; return false; }
        return true;
    }
    static CDECL __attribute__((noinline, cold)) bool grow_cold(out_buf<C> *self, size_t need)
    {
        if (self->direct || need > SIZE_MAX / sizeof(C) || need > MAX_FMT_INT) { self->oom = true; return false; }
        size_t ncap = self->cap;
        while (ncap < need) {
            if (ncap > SIZE_MAX / (2u * sizeof(C)) || ncap > MAX_FMT_INT / 2u) { ncap = need; break; }
            ncap *= 2u;
        }
        if (ncap > self->store_limit) ncap = self->store_limit;
        C *p = self->heap ? (C *)realloc(self->heap, ncap * sizeof(C)) : (C *)malloc(ncap * sizeof(C));
        if (!p && ncap > need) {
            ncap = need;
            p = self->heap ? (C *)realloc(self->heap, ncap * sizeof(C)) : (C *)malloc(ncap * sizeof(C));
        }
        if (!p) { self->oom = true; return false; }
        if (!self->heap && self->len) memcpy(p, self->buf, self->len * sizeof(C));
        self->heap = p;
        self->buf = p;
        self->cap = ncap;
        return true;
    }
    inline __attribute__((always_inline)) bool ensure(size_t add)
    {
        if (!can_add(add)) return false;
        if (len >= store_limit) return true;
        size_t keep = store_limit - len;
        if (keep > add) keep = add;
        size_t need = len + keep;
        return __builtin_expect(need <= cap, 1) ? true : grow_cold(this, need);
    }
    CDECL TT_PRINTF_FN void put(C c, size_t n = 1)
    {
        if (!n || !ensure(n)) return;
        if (len < store_limit) {
            size_t keep = store_limit - len;
            if (keep > n) keep = n;
            C *dst = buf + len;
            if constexpr (sizeof(C) == 1) printf_fill_char(dst, c, keep);
            else for (size_t i = 0; i < keep; i++) dst[i] = c;
        }
        len += n;
    }
    CDECL TT_PRINTF_FN void append(const C *p, size_t n)
    {
        if (!n || !ensure(n)) return;
        if (len < store_limit) {
            size_t keep = store_limit - len;
            if (keep > n) keep = n;
            C *dst = buf + len;
            if (__builtin_expect(dst != p, 1)) printf_copy(dst, p, keep * sizeof(C));
        }
        len += n;
    }
    CDECL TT_PRINTF_FN void put_ascii(const char *a, size_t n)
    {
        if (!n || !ensure(n)) return;
        if (len < store_limit) {
            size_t keep = store_limit - len;
            if (keep > n) keep = n;
            C *dst = buf + len;
            if constexpr (sizeof(C) == 1) {
                if (__builtin_expect(dst != a, 1)) printf_copy(dst, a, keep);
            } else {
                for (size_t i = 0; i < keep; i++) dst[i] = (C)(unsigned char)a[i];
            }
        }
        len += n;
    }
};
template <class C> struct buffered_out_buf {
    static constexpr size_t INLINE_CAP = sizeof(C) == 1 ? 512 : 256;
    C inline_buf[INLINE_CAP];
    out_buf<C> o;
    explicit buffered_out_buf(size_t limit = SIZE_MAX) noexcept : o(inline_buf, INLINE_CAP, limit) {}
};
/* pad 'body' (with an optional sign/prefix kept left of zero padding) to the width */
template <class C> static CDECL TT_PRINTF_FN void emit_padded_raw(out_buf<C> &o, const spec &s, const C *prefix, size_t plen, const C *body, size_t blen, bool zero_pad)
{
    size_t len = 0, total = 0;
    if (__builtin_add_overflow(plen, blen, &len) || len > MAX_FMT_INT) { o.oom = true; return; }
    size_t pad = s.width > 0 && (size_t)s.width > len ? (size_t)s.width - len : 0;
    if (__builtin_add_overflow(len, pad, &total) || !o.ensure(total)) { o.oom = true; return; }
    if (s.minus) { o.append(prefix, plen); o.append(body, blen); o.put(' ', pad); }
    else if (zero_pad) { o.append(prefix, plen); o.put('0', pad); o.append(body, blen); }
    else { o.put(' ', pad); o.append(prefix, plen); o.append(body, blen); }
}
template <class C> static CDECL TT_PRINTF_FN void emit_padded_ascii(out_buf<C> &o, const spec &s, const char *prefix, size_t plen, const char *body, size_t blen, bool zero_pad)
{
    size_t len = 0, total = 0;
    if (__builtin_add_overflow(plen, blen, &len) || len > MAX_FMT_INT) { o.oom = true; return; }
    size_t pad = s.width > 0 && (size_t)s.width > len ? (size_t)s.width - len : 0;
    if (__builtin_add_overflow(len, pad, &total) || !o.ensure(total)) { o.oom = true; return; }
    if (s.minus) { o.put_ascii(prefix, plen); o.put_ascii(body, blen); o.put(' ', pad); }
    else if (zero_pad) { o.put_ascii(prefix, plen); o.put('0', pad); o.put_ascii(body, blen); }
    else { o.put(' ', pad); o.put_ascii(prefix, plen); o.put_ascii(body, blen); }
}

/* ---------------------------------------------------------------- integers */
template <class C> static CDECL TT_PRINTF_FN void fmt_int(out_buf<C> &o, const spec &s, uint64_t raw, uint64_t opt)
{
    bool is_signed = s.conv == 'd' || s.conv == 'i';
    int bytes = s.isize ? s.isize : 4;
    if (s.hh && (bytes == 4)) bytes = 1;
    else if (s.h && !s.isize) bytes = 2;
    uint64_t v = raw; bool neg = false;
    switch (bytes) {
    case 1: v = is_signed ? (uint64_t)(int64_t)(int8_t)raw : (uint8_t)raw; break;
    case 2: v = is_signed ? (uint64_t)(int64_t)(int16_t)raw : (uint16_t)raw; break;
    case 4: v = is_signed ? (uint64_t)(int64_t)(int32_t)raw : (uint32_t)raw; break;
    default: break;
    }
    if (is_signed && (int64_t)v < 0) { neg = true; v = (uint64_t)0 - v; }
    char digits[24];
    char *dp = digits + sizeof(digits);
    if (s.conv == 'd' || s.conv == 'i' || s.conv == 'u') {
        if (v <= 0xffffffffu) {
            for (uint32_t t = (uint32_t)v; t; t /= 10u) *--dp = (char)('0' + (t % 10u));
        } else {
            for (uint64_t t = v; t; t /= 10u) *--dp = (char)('0' + (t % 10u));
        }
    } else if (s.conv == 'x' || s.conv == 'X') {
        const char *dig = s.conv == 'X' ? "0123456789ABCDEF" : "0123456789abcdef";
        for (uint64_t t = v; t; t >>= 4) *--dp = dig[t & 15u];
    } else {
        for (uint64_t t = v; t; t >>= 3) *--dp = (char)('0' + (t & 7u));
    }
    size_t ndig = (size_t)((digits + sizeof(digits)) - dp);
    int prec = s.prec >= 0 ? s.prec : 1;
    size_t prec_zeros = (size_t)prec > ndig ? (size_t)prec - ndig : 0;
    if (s.conv == 'o' && s.hash && prec_zeros == 0) prec_zeros = 1;
    char prefix[4];
    size_t plen = 0;
    if (neg) prefix[plen++] = '-';
    else if (is_signed && s.plus) prefix[plen++] = '+';
    else if (is_signed && s.space) prefix[plen++] = ' ';
    if ((s.conv == 'x' || s.conv == 'X') && s.hash && v) { prefix[plen++] = '0'; prefix[plen++] = s.conv; }
    (void)opt;
    size_t len = 0, total = 0;
    if (__builtin_add_overflow(prec_zeros, ndig, &len) || __builtin_add_overflow(len, plen, &len) || len > MAX_FMT_INT) { o.oom = true; return; }
    size_t pad = s.width > 0 && (size_t)s.width > len ? (size_t)s.width - len : 0;
    if (__builtin_add_overflow(len, pad, &total) || !o.ensure(total)) { o.oom = true; return; }
    bool zero_pad = s.zero && !s.minus && s.prec < 0;
    if (s.minus) { o.put_ascii(prefix, plen); o.put('0', prec_zeros); o.put_ascii(dp, ndig); o.put(' ', pad); }
    else if (zero_pad) { o.put_ascii(prefix, plen); o.put('0', pad + prec_zeros); o.put_ascii(dp, ndig); }
    else { o.put(' ', pad); o.put_ascii(prefix, plen); o.put('0', prec_zeros); o.put_ascii(dp, ndig); }
}

/* ---------------------------------------------------------------- floating point */
__thread unsigned digits_worked;   /* msvcrt!TitaniaDecimalDigits: the cost of this thread's %e %f %g, in digits */
/* The rounding: HALF_AWAY, whatever fesetround says, or with _CRT_INTERNAL_PRINTF_STANDARD_ROUNDING fesetround's mode (Win11 26100,
 * sweep280 round.printf_%.0f.*), which is the readers' mode: cut where two control words of a 32-bit program disagree (sweep315 print.*) */
enum { NEAREST, DOWN, UP, CHOP, HALF_AWAY };
unsigned rounding_of(bool standard)
{
    return standard ? X87ReadRounding::ucrt() : (unsigned)HALF_AWAY;
}
/* round to 'keep' significant digits (keep >= 0; 0 keeps nothing and may round up to a new digit) */
void round_digits(tt_decimal &x, int keep, unsigned how, bool neg)
{
    if (keep < 0) { x.d[0] = '0'; x.n = 1; return; }
    if (keep >= x.n) return;
    char c = x.d[keep];
    bool up = c >= '5';
    if (how == NEAREST) { if (c == '5' && keep + 1 == x.n) up = keep > 0 && ((x.d[keep - 1] - '0') & 1); }   /* a tie: D ends in no zeros */
    else if (how != HALF_AWAY) up = how == (neg ? DOWN : UP);
    x.n = keep;
    if (up) {
        while (x.n > 0 && x.d[x.n - 1] == '9') x.n--;
        if (x.n) x.d[x.n - 1]++;
        else { x.d[0] = '1'; x.n = 1; x.e10++; }
        return;
    }
    while (x.n > 1 && x.d[x.n - 1] == '0') x.n--;
    if (!x.n) { x.d[0] = '0'; x.n = 1; }
}
bool is_zero(const tt_decimal &x) { return x.n == 1 && x.d[0] == '0'; }

/* msvcrt.dll's legacy specials: "1.#INF", "1.#QNAN", "1.#SNAN", "-1.#IND" are a digit string like any
 * other: precision cuts it and the next character rounds the last one ('I' + 1 = 'J') */
void special_frac(const char *frac, int n, bool keep_trailing_zeros, char out[8], size_t &head_len, size_t &trail_zeros)
{
    size_t len = strlen(frac);
    if (n < 0) n = 0;
    if ((size_t)n < len) {
        memcpy(out, frac, (size_t)n);
        if (n > 0 && frac[n] >= '5') out[n - 1]++;
        head_len = (size_t)n;
        trail_zeros = 0;
    } else {
        memcpy(out, frac, len);
        head_len = len;
        trail_zeros = keep_trailing_zeros ? (size_t)n - len : 0;
    }
    if (!keep_trailing_zeros) while (head_len > 0 && out[head_len - 1] == '0') head_len--;
}
size_t fmt_exp(char eb[16], char letter, int e, int min_digits)
{
    size_t elen = 0;
    eb[elen++] = letter;
    eb[elen++] = e < 0 ? '-' : '+';
    unsigned a = e < 0 ? (unsigned)0 - (unsigned)e : (unsigned)e;
    char ed[12];
    int en = 0;
    for (; a; a /= 10u) ed[en++] = (char)('0' + (a % 10u));
    while (en < min_digits) ed[en++] = '0';
    while (en > 0) eb[elen++] = ed[--en];
    return elen;
}
template <class C> void emit_float_parts(out_buf<C> &o, const spec &s,
    const char *prefix, size_t plen,
    const char *int_str, size_t int_len, size_t int_zeros,
    const C *dp, size_t dplen,
    size_t frac_lead_zeros, const char *frac_str, size_t frac_len, size_t frac_trail_zeros,
    const char *exp_str, size_t elen, bool zero_pad)
{
    size_t body_len = 0, len = 0, total = 0;
    if (__builtin_add_overflow(int_len, int_zeros, &body_len) ||
        __builtin_add_overflow(body_len, dplen, &body_len) ||
        __builtin_add_overflow(body_len, frac_lead_zeros, &body_len) ||
        __builtin_add_overflow(body_len, frac_len, &body_len) ||
        __builtin_add_overflow(body_len, frac_trail_zeros, &body_len) ||
        __builtin_add_overflow(body_len, elen, &body_len) ||
        __builtin_add_overflow(plen, body_len, &len) || len > MAX_FMT_INT) { o.oom = true; return; }
    size_t pad = s.width > 0 && (size_t)s.width > len ? (size_t)s.width - len : 0;
    if (__builtin_add_overflow(len, pad, &total) || !o.ensure(total)) { o.oom = true; return; }
    if (!s.minus && !zero_pad) o.put(' ', pad);
    o.put_ascii(prefix, plen);
    if (!s.minus && zero_pad) o.put('0', pad);
    o.put_ascii(int_str, int_len);
    o.put('0', int_zeros);
    o.append(dp, dplen);
    o.put('0', frac_lead_zeros);
    o.put_ascii(frac_str, frac_len);
    o.put('0', frac_trail_zeros);
    o.put_ascii(exp_str, elen);
    if (s.minus) o.put(' ', pad);
}

template <class C> static CDECL [[gnu::noinline, gnu::cold]] void fmt_float(out_buf<C> &o, const spec &sp, double v, uint64_t opt, void *loc)
{
    spec s = sp;
    char conv = s.conv;
    bool upper = conv == 'E' || conv == 'F' || conv == 'G' || conv == 'A';
    char lc = (char)(conv | 0x20);
    bool neg = signbit(v);
    char prefix[4];
    size_t plen = 0;
    if (neg) prefix[plen++] = '-';
    else if (s.plus) prefix[plen++] = '+';
    else if (s.space) prefix[plen++] = ' ';
    bool three = opt & O_THREE_DIGIT_EXP, standard = opt & O_STANDARD_ROUNDING;
    static constexpr C dot = '.';
    auto get_dp = [&](const C *&dp, size_t &dplen) {
        const C *p;
        if constexpr (sizeof(C) == 1) p = crt_decimal_point(loc, !(opt & O_MSVCRT_DLL));
        else p = crt_decimal_point_w(loc, !(opt & O_MSVCRT_DLL));
        if (p && *p) { dp = p; dplen = 0; while (dp[dplen]) dplen++; }
        else { dp = &dot; dplen = 1; }
    };
    if (!tt_fp_finite(v)) {
        uint64_t bits; memcpy(&bits, &v, 8);
        bool ind = tt_fp_nan(v) && bits == 0xFFF8000000000000ull, snan = tt_fp_nan(v) && !(bits & 0x0008000000000000ull);
        if (opt & O_LEGACY_MSVCRT) {
            const char *frac = !tt_fp_nan(v) ? "#INF" : ind ? "#IND" : snan ? "#SNAN" : "#QNAN";
            int prec = s.prec >= 0 ? s.prec : 6;
            char fbuf[8]; size_t flen = 0, fzeros = 0;
            if (lc == 'a') {
                special_frac(frac, s.prec >= 0 ? s.prec : 13, true, fbuf, flen, fzeros);
                emit_float_parts(o, s, prefix, plen, upper ? "0X1" : "0x1", 3, 0, &dot, 1,
                                 0, fbuf, flen, fzeros, upper ? "P+0" : "p+0", 3, s.zero && !s.minus);
                return;
            }
            if (lc == 'g') special_frac(frac, (prec ? prec : 1) - 1, s.hash, fbuf, flen, fzeros);
            else special_frac(frac, prec, true, fbuf, flen, fzeros);
            const C *dp = nullptr; size_t dplen = 0;
            if (flen + fzeros > 0 || s.hash) get_dp(dp, dplen);
            const char *eb = ""; size_t elen = 0;
            if (lc == 'e') { eb = upper ? (three ? "E+000" : "E+00") : (three ? "e+000" : "e+00"); elen = three ? 5 : 4; }
            emit_float_parts(o, s, prefix, plen, "1", 1, 0, dp, dplen, 0, fbuf, flen, fzeros, eb, elen, s.zero && !s.minus);
            return;
        }
        const char *body = !tt_fp_nan(v) ? (upper ? "INF" : "inf")
            : ind ? (upper ? "NAN(IND)" : "nan(ind)")
            : snan ? (upper ? "NAN(SNAN)" : "nan(snan)")
            : (upper ? "NAN" : "nan");
        emit_padded_ascii(o, s, prefix, plen, body, strlen(body), false);
        return;
    }
    if (lc == 'a') {
        uint64_t bits; memcpy(&bits, &v, 8);
        int bexp = (int)((bits >> 52) & 0x7ff);
        uint64_t mant = bits & 0xFFFFFFFFFFFFFull;
        int lead = bexp ? 1 : 0, e2 = bexp ? bexp - 1023 : (mant ? -1022 : 0);
        int prec = s.prec >= 0 ? s.prec : (opt & O_MSVCRT_DLL) ? 6 : 13;
        if (prec < 13) {   /* round the 52-bit fraction to prec hex digits */
            int drop = (13 - prec) * 4;
            uint64_t rem = mant & ((1ull << drop) - 1), half = 1ull << (drop - 1);
            mant >>= drop;
            unsigned how = rounding_of(standard);          /* (sweep315 print.*: %.0a of 1.5, %.1a of 1.03125) */
            bool up = how == NEAREST ? rem > half || (rem == half && (mant & 1 || (prec == 0 && (lead & 1)))) : how != HALF_AWAY ? rem && how == (neg ? DOWN : UP)
                : opt & O_MSVCRT_DLL ? rem > half : rem >= half;
            if (up) { mant++; if (prec == 0 || mant >> (prec * 4)) { mant &= prec ? (1ull << (prec * 4)) - 1 : 0; lead++; } }
        }
        const char *hex = upper ? "0123456789ABCDEF" : "0123456789abcdef";
        char lead_c = hex[lead];
        char frac[16];
        int nhex = prec < 13 ? prec : 13;
        for (int i = 0; i < nhex; i++) frac[i] = hex[(mant >> ((nhex - 1 - i) * 4)) & 15];
        size_t fzeros = prec > 13 ? (size_t)(prec - 13) : 0;
        const C *dp = nullptr; size_t dplen = 0;
        if (nhex > 0 || fzeros > 0 || s.hash) get_dp(dp, dplen);
        char eb[16];
        size_t elen = fmt_exp(eb, upper ? 'P' : 'p', e2, 1);
        prefix[plen++] = '0'; prefix[plen++] = upper ? 'X' : 'x';
        emit_float_parts(o, s, prefix, plen, &lead_c, 1, 0, dp, dplen, 0, frac, (size_t)nhex, fzeros, eb, elen, s.zero && !s.minus);
        return;
    }
    int prec = s.prec >= 0 ? s.prec : 6;
    int P = prec ? prec : 1;   /* %g's significant digits */
    tt_decimal x;
    /* msvcrt.dll keeps 17 significant digits; a binary64 has <= 1077 exact decimal digits so clamping
     * tt_decimal_digits's limit at 2000 avoids int overflow on huge prec while trailing zeros fill the rest. */
    int dec_prec = prec > 2000 ? 2000 : prec;
    int dec_P = P > 2000 ? 2000 : P;
    tt_decimal_digits(x, v, opt & O_MSVCRT_DLL ? 18 : lc == 'f' ? 0 : lc == 'e' ? dec_prec + 2 : dec_P + 1, lc == 'f' ? dec_prec + 1 : 2000);
    digits_worked += (unsigned)x.worked;
    if (opt & O_MSVCRT_DLL) round_digits(x, 17, HALF_AWAY, neg);
    unsigned how = rounding_of(standard);
    auto emit_fixed = [&](tt_decimal &y, int p, bool strip) {
        int64_t keep64 = (int64_t)y.e10 + 1 + p;
        if (keep64 < y.n) round_digits(y, (int)keep64, how, neg);
        size_t int_len, int_zeros;
        if (is_zero(y) || y.e10 < 0) { int_len = 0; int_zeros = 1; }
        else {
            size_t total_int = (size_t)y.e10 + 1;
            int_len = (size_t)y.n < total_int ? (size_t)y.n : total_int;
            int_zeros = total_int - int_len;
        }
        size_t flz = 0, flen = 0, ftz = 0;
        const char *fstr = y.d;
        if (p > 0) {
            if (is_zero(y)) {
                ftz = strip ? 0 : (size_t)p;
            } else {
                int64_t lo = (int64_t)y.e10 + 1, hi = lo + p;
                int64_t s0 = lo > 0 ? lo : 0, s1 = hi < y.n ? hi : y.n;
                if (s0 >= s1) {
                    ftz = strip ? 0 : (size_t)p;
                } else {
                    if (strip) while (s1 > s0 && y.d[s1 - 1] == '0') s1--;
                    if (s0 < s1) {
                        flz = (size_t)(s0 - lo);
                        fstr = y.d + s0;
                        flen = (size_t)(s1 - s0);
                        ftz = strip ? 0 : (size_t)(hi - s1);
                    }
                }
            }
        }
        const C *dp = nullptr; size_t dplen = 0;
        if (flz + flen + ftz > 0 || s.hash) get_dp(dp, dplen);
        emit_float_parts(o, s, prefix, plen, y.d, int_len, int_zeros, dp, dplen, flz, fstr, flen, ftz, nullptr, 0, s.zero && !s.minus);
    };
    auto emit_expo = [&](tt_decimal &y, int p, bool strip) {
        if (p < y.n - 1) round_digits(y, p + 1, how, neg);
        int e = is_zero(y) ? 0 : y.e10;
        int64_t p1 = (int64_t)p + 1;
        int sig_end = p1 < y.n ? (int)p1 : y.n;
        if (sig_end < 1) sig_end = 1;
        if (strip) while (sig_end > 1 && y.d[sig_end - 1] == '0') sig_end--;
        size_t flen = (size_t)(sig_end - 1);
        size_t ftz = (strip || p1 <= sig_end) ? 0 : (size_t)(p1 - sig_end);
        const C *dp = nullptr; size_t dplen = 0;
        if (flen + ftz > 0 || s.hash) get_dp(dp, dplen);
        char eb[16];
        size_t elen = fmt_exp(eb, upper ? 'E' : 'e', e, three ? 3 : 2);
        emit_float_parts(o, s, prefix, plen, y.d, 1, 0, dp, dplen, 0, y.d + 1, flen, ftz, eb, elen, s.zero && !s.minus);
    };
    if (lc == 'f') emit_fixed(x, prec, false);
    else if (lc == 'e') emit_expo(x, prec, false);
    else {   /* %g: the exponent after rounding to P significant digits picks the style */
        round_digits(x, P, how, neg);   /* the style's own rounding finds these P digits and changes nothing */
        int X = is_zero(x) ? 0 : x.e10;
        if (X < -4 || X >= P) emit_expo(x, P - 1, !s.hash);
        else emit_fixed(x, P - 1 - X, !s.hash);
    }
}

/* ---------------------------------------------------------------- strings and characters */
/* narrow text (LC_CTYPE's encoding, bug: always UTF-8) into C */
template <class C> std::basic_string<C> from_narrow(const char *a, size_t n, void *loc, bool ucrt);
template <> std::string from_narrow<char>(const char *a, size_t n, void *, bool) { return std::string(a, n); }
template <> std::basic_string<WCHAR> from_narrow<WCHAR>(const char *a, size_t n, void *loc, bool ucrt)
{
    std::u16string u = crt_to_wide(crt_ctype_cp(loc, ucrt), a, n);
    return std::basic_string<WCHAR>((const WCHAR *)u.data(), u.size());
}
/* Decode narrow input incrementally into WCHARs without reading past the bytes that form
 * max_wchars output WCHARs (used for wide %.*hs / %.*S with positive precision). */
static std::basic_string<WCHAR> from_narrow_bounded_wide(const char *a, size_t max_wchars, bool safe_ptrs, bool &fault, void *loc, bool ucrt)
{
    std::basic_string<WCHAR> out;
    if (!max_wchars) return out;
    unsigned cp = crt_ctype_cp(loc, ucrt);
    const char *p = a;
    auto read_byte = [&](const char *q, unsigned char &b) -> bool {
        if (safe_ptrs && !tt_mem_readable(q, 1)) { fault = true; return false; }
        b = (unsigned char)*q;
        return true;
    };
    while (out.size() < max_wchars) {
        unsigned char b0 = 0;
        if (!read_byte(p, b0)) return {};
        if (!b0) break;
        if (cp == 65001) {
            if (b0 < 0x80) {
                out.push_back((WCHAR)b0);
                p += 1;
                continue;
            }
            size_t seq_len = b0 < 0xC2 ? 1 : b0 < 0xE0 ? 2 : b0 < 0xF0 ? 3 : b0 < 0xF5 ? 4 : 1;
            char seq[4];
            seq[0] = (char)b0;
            size_t k = 1;
            for (; k < seq_len; k++) {
                unsigned char bi = 0;
                if (!read_byte(p + k, bi)) return {};
                if (!bi || (bi & 0xC0) != 0x80) break;
                seq[k] = (char)bi;
            }
            WCHAR u[2];
            int nw = tt_utf8_to_utf16(seq, (int)k, u, 2);
            if (nw > 0) {
                for (int i = 0; i < nw; i++) out.push_back(u[i]);
            } else {
                out.push_back(0xFFFD);
            }
            p += k;
        } else {
            char c0 = (char)b0;
            WCHAR w = 0;
            int r = crt_mb_char(cp, &c0, 1, &w);
            if (r == 1) {
                out.push_back(w);
                p += 1;
            } else if (r == -2) {
                unsigned char b1 = 0;
                if (!read_byte(p + 1, b1)) return {};
                if (!b1) {
                    std::u16string u = crt_to_wide(cp, &c0, 1);
                    if (!u.empty()) out.append((const WCHAR *)u.data(), u.size());
                    else out.push_back((WCHAR)b0);
                    p += 1;
                } else {
                    char pair[2] = { c0, (char)b1 };
                    std::u16string u = crt_to_wide(cp, pair, 2);
                    if (!u.empty()) out.append((const WCHAR *)u.data(), u.size());
                    else out.push_back(0xFFFD);
                    p += 2;
                }
            } else {
                std::u16string u = crt_to_wide(cp, &c0, 1);
                if (!u.empty()) out.append((const WCHAR *)u.data(), u.size());
                else out.push_back((WCHAR)b0);
                p += 1;
            }
        }
    }
    return out;
}
template <class C> std::basic_string<C> from_wide(const WCHAR *w, size_t n, void *loc, bool ucrt);
template <> std::basic_string<WCHAR> from_wide<WCHAR>(const WCHAR *w, size_t n, void *, bool) { return std::basic_string<WCHAR>(w, n); }
template <> std::string from_wide<char>(const WCHAR *w, size_t n, void *loc, bool ucrt) { return crt_to_narrow(crt_ctype_cp(loc, ucrt), w, n); }
/* cut to a precision without splitting a UTF-8 sequence or a surrogate pair */
template <class C> size_t cut_len(const C *p, size_t len, int prec)
{
    if (prec < 0 || (size_t)prec >= len) return len;
    size_t n = (size_t)prec;
    if constexpr (sizeof(C) == 1) { while (n > 0 && ((unsigned char)p[n] & 0xC0) == 0x80) n--; }
    else if (n > 0 && p[n - 1] >= 0xD800 && p[n - 1] < 0xDC00) n--;
    return n;
}
/* which string/char width a conversion means for output type C */
template <class C> static inline __attribute__((always_inline)) bool wants_wide(const spec &s, uint64_t opt)
{
    bool out_wide = sizeof(C) == 2;
    if (s.l || s.w) return true;                                        /* "%whs" is wide */
    if (s.h || s.hh) return false;
    if (s.conv == 'Z' && (opt & O_MSVCRT_DLL)) return false;            /* msvcrt.dll: %Z is an ANSI_STRING */
    bool upper = s.conv == 'S' || s.conv == 'C' || s.conv == 'Z';
    if (s.T) return out_wide;
    bool natural = out_wide && (opt & O_LEGACY_WIDE);                   /* what %s means here */
    if (!upper) return natural;
    if (!out_wide) return true;
    return !natural;
}
template <class C> static CDECL [[gnu::noinline, gnu::cold]] bool fmt_string_slow(out_buf<C> &o, const spec &s, const void *ptr, uint64_t opt, void *loc)
{
    bool wide = wants_wide<C>(s, opt);
    bool narrow_to_wide_prec = !wide && sizeof(C) == 2 && s.prec > 0;
    size_t limit = (s.prec == 0) ? 0 : (s.prec < 0 || narrow_to_wide_prec) ? (MAX_FMT_INT + 1u) : (size_t)s.prec;
    if (limit > MAX_FMT_INT + 1u) limit = MAX_FMT_INT + 1u;
    size_t probed_n = 0;
    bool have_probed_n = false;
    USHORT zlen = 0;
    const void *zb = nullptr;
    if ((opt & O_SAFE_PTRS) && ptr) {   /* exactly what the plain loads below read, probed first */
        if (s.conv == 'Z') {
            if (!tt_mem_readable(ptr, 2 * sizeof(void *))) { o.fault = true; return false; }
            memcpy(&zlen, ptr, 2); memcpy(&zb, (const uint8_t *)ptr + sizeof(void *), sizeof zb);
            if (zb && !(wide && (zlen & 1)) && !tt_mem_readable(zb, zlen)) { o.fault = true; return false; }
        } else if (!narrow_to_wide_prec) {
            if (!tt_safe_strnlen(ptr, wide ? 2 : 1, limit, &probed_n)) { o.fault = true; return false; }
            have_probed_n = true;
        }
    }
    bool ucrt = !(opt & O_MSVCRT_DLL);
    const C *raw = nullptr;
    size_t rlen = 0;
    std::basic_string<C> tmp;
    if (s.conv == 'Z' && ptr) {   /* ANSI_STRING / UNICODE_STRING: Length in bytes, then the buffer */
        if (!(opt & O_SAFE_PTRS)) {
            memcpy(&zlen, ptr, 2);
            memcpy(&zb, (const uint8_t *)ptr + sizeof(void *), sizeof zb);
        }
        if (wide && (zlen & 1)) return false;                            /* half a character */
        if (!zb) ptr = nullptr;
        else if (wide == (sizeof(C) == 2)) { raw = (const C *)zb; rlen = wide ? (size_t)zlen / 2 : (size_t)zlen; }
        else { tmp = wide ? from_wide<C>((const WCHAR *)zb, zlen / 2, loc, ucrt) : from_narrow<C>((const char *)zb, zlen, loc, ucrt); raw = tmp.data(); rlen = tmp.size(); }
    }
    if (!ptr) {
        static constexpr C null_str[] = { '(', 'n', 'u', 'l', 'l', ')' };
        raw = null_str; rlen = 6;
    } else if (s.conv != 'Z') {
        if constexpr (sizeof(C) == 2) {
            if (narrow_to_wide_prec) {
                size_t mw = (size_t)s.prec > MAX_FMT_INT + 1u ? MAX_FMT_INT + 1u : (size_t)s.prec;
                tmp = from_narrow_bounded_wide((const char *)ptr, mw, (opt & O_SAFE_PTRS) != 0, o.fault, loc, ucrt);
                if (o.fault) return false;
                if (tmp.size() > MAX_FMT_INT) { o.oom = true; return false; }
                raw = tmp.data(); rlen = tmp.size();
            } else if (wide) {
                const WCHAR *w = (const WCHAR *)ptr;
                size_t n = 0;
                if (have_probed_n) n = probed_n;
                else while (n < limit && w[n]) n++;
                if (n > MAX_FMT_INT) { o.oom = true; return false; }
                raw = (const C *)w; rlen = n;
            } else {
                const char *a = (const char *)ptr;
                size_t n = 0;
                if (have_probed_n) n = probed_n;
                else while (n < limit && a[n]) n++;
                if (n > MAX_FMT_INT) { o.oom = true; return false; }
                tmp = from_narrow<C>(a, n, loc, ucrt);
                raw = tmp.data(); rlen = tmp.size();
            }
        } else {
            if (wide) {
                const WCHAR *w = (const WCHAR *)ptr;
                size_t n = 0;
                if (have_probed_n) n = probed_n;
                else while (n < limit && w[n]) n++;
                if (n > MAX_FMT_INT) { o.oom = true; return false; }
                if (crt_ctype_cp(loc, ucrt) == 0) {   /* the "C" locale's wctomb: U+0000-U+00FF are their byte, beyond: EILSEQ */
                    for (size_t i = 0; i < n; i++) {
                        if (w[i] > 0xff) { o.encoding_err = true; return false; }
                    }
                }
                tmp = from_wide<C>(w, n, loc, ucrt);
                raw = tmp.data(); rlen = tmp.size();
            } else {
                const char *a = (const char *)ptr;
                size_t n = 0;
                if (have_probed_n) n = probed_n;
                else while (n < limit && a[n]) n++;
                if (n > MAX_FMT_INT) { o.oom = true; return false; }
                raw = (const C *)a; rlen = n;
            }
        }
    }
    rlen = cut_len(raw, rlen, s.prec);
    emit_padded_raw(o, s, (const C *)nullptr, 0, raw, rlen, s.zero && !s.minus);
    return true;
}
template <class C> static CDECL TT_PRINTF_FN bool fmt_string(out_buf<C> &o, const spec &s, const void *ptr, uint64_t opt, void *loc)
{
    bool wide = wants_wide<C>(s, opt);
    if (__builtin_expect((opt & O_SAFE_PTRS) != 0 || s.conv == 'Z' || (ptr != nullptr && wide != (sizeof(C) == 2)), 0))
        return fmt_string_slow(o, s, ptr, opt, loc);
    const C *raw;
    size_t rlen;
    if (!ptr) {
        static constexpr C null_str[] = { '(', 'n', 'u', 'l', 'l', ')' };
        raw = null_str; rlen = 6;
    } else {
        size_t limit = (s.prec == 0) ? 0 : (s.prec < 0) ? (MAX_FMT_INT + 1u) : (size_t)s.prec;
        if (limit > MAX_FMT_INT + 1u) limit = MAX_FMT_INT + 1u;
        raw = (const C *)ptr;
        size_t n = 0;
        while (n < limit && raw[n]) n++;
        if (n > MAX_FMT_INT) { o.oom = true; return false; }
        rlen = n;
    }
    rlen = cut_len(raw, rlen, s.prec);
    emit_padded_raw(o, s, (const C *)nullptr, 0, raw, rlen, s.zero && !s.minus);
    return true;
}
static CDECL [[gnu::noinline, gnu::cold]] void fmt_char_wide_cold(out_buf<char> &o, const spec &t, WCHAR w, void *loc, bool ucrt, bool zero_pad)
{
    if (crt_ctype_cp(loc, ucrt) == 0 && w > 0xff) { emit_padded_raw(o, t, (const char *)nullptr, 0, (const char *)nullptr, 0, zero_pad); return; }
    std::string body = from_wide<char>(&w, 1, loc, ucrt);
    emit_padded_raw(o, t, (const char *)nullptr, 0, body.data(), body.size(), zero_pad);
}
template <class C> static CDECL TT_PRINTF_FN void fmt_char(out_buf<C> &o, const spec &s, uint32_t v, uint64_t opt, void *loc)
{
    bool wide = wants_wide<C>(s, opt), ucrt = !(opt & O_MSVCRT_DLL);
    spec t = s; t.prec = -1;
    C single;
    if (wide) {
        WCHAR w = (WCHAR)v;
        if constexpr (sizeof(C) == 2) { single = (C)w; emit_padded_raw(o, t, (const C *)nullptr, 0, &single, 1, s.zero && !s.minus); return; }
        else if (w <= 0x7f) { single = (C)w; emit_padded_raw(o, t, (const C *)nullptr, 0, &single, 1, s.zero && !s.minus); return; }
        else { fmt_char_wide_cold(o, t, w, loc, ucrt, s.zero && !s.minus); return; }
    }
    single = (C)(unsigned char)v;
    emit_padded_raw(o, t, (const C *)nullptr, 0, &single, 1, s.zero && !s.minus);
}
static CDECL [[gnu::noinline, gnu::cold]] bool safe_writable_cold(void *ptr, size_t n) { return tt_mem_writable(ptr, n); }

/* ---------------------------------------------------------------- the formatter */
template <class C> static CDECL TT_PRINTF_FN bool emit_spec(out_buf<C> &o, spec &s, uint64_t opt, void *loc)
{
    auto after_star = [&](int64_t v, int dig, int ndig) {
        if (dig < 0) return v;
        if (!(opt & O_MSVCRT_DLL)) return (int64_t)dig;
        for (int i = 0; i < ndig && v > -0x7fffffff && v < 0x7fffffff; i++) v *= 10;
        return v + dig;
    };
    if (s.width_arg >= 0) {
        int64_t w = after_star((int32_t)s.wval.u, s.width_digits, s.width_ndig);
        if (w < 0) { s.minus = true; w = -w; }
        s.width = (int)(w > 0x7fffffff ? 0x7fffffff : w);
    }
    if (s.prec_arg >= 0) { int64_t pr = after_star((int32_t)s.pval.u, s.prec_digits, s.prec_ndig); s.prec = pr < 0 ? -1 : (int)(pr > 0x7fffffff ? 0x7fffffff : pr); }
    if ((opt & O_MSVCRT_S) && (s.conv == 'a' || s.conv == 'A')) return false;
    switch (s.conv) {
    case 'd': case 'i': case 'o': case 'u': case 'x': case 'X': fmt_int(o, s, s.val.u, opt); break;
    case 'c': case 'C': fmt_char(o, s, (uint32_t)s.val.u, opt, loc); break;
    case 's': case 'S': case 'Z': if (!fmt_string(o, s, (const void *)(uintptr_t)s.val.u, opt, loc)) return false; break;
    case 'p': {
        spec t = s; t.conv = 'X'; t.isize = (int)sizeof(void *); t.prec = 2 * (int)sizeof(void *); t.zero = t.hash = t.plus = t.space = false;
        fmt_int(o, t, s.val.u, opt);
        break;
    }
    case 'n': {
        if (!__atomic_load_n(&count_output, __ATOMIC_RELAXED)) return false;
        void *ptr = (void *)(uintptr_t)s.val.u;
        int64_t cnt = (int64_t)o.size();
        if (!ptr) return false;
        if ((opt & O_SAFE_PTRS) && !safe_writable_cold(ptr, s.isize == 8 ? 8 : s.hh ? 1 : s.h ? 2 : s.isize == (int)sizeof(void *) ? sizeof(void *) : 4)) { o.fault = true; return false; }
        if (s.isize == 8) *(int64_t *)ptr = cnt;
        else if (s.hh) *(int8_t *)ptr = (int8_t)cnt;
        else if (s.h) *(int16_t *)ptr = (int16_t)cnt;
        else if (s.isize == (int)sizeof(void *)) *(intptr_t *)ptr = (intptr_t)cnt;
        else *(int32_t *)ptr = (int32_t)cnt;
        break;
    }
    default: fmt_float(o, s, s.val.d, opt, loc); break;
    }
    return !o.oom;
}
template <class C> static CDECL [[gnu::noinline, gnu::cold]] bool format_positional(out_buf<C> &o, const C *fmt, const uint8_t *ap, uint64_t opt, void *loc)
{
    piece_list<C> pieces;
    bool bad_pos = false, any_pos = false;
    for (const C *p = fmt; *p; ) {
        if (*p != '%') { const C *q = p; while (*q && *q != '%') q++; pieces.add_text(p, (size_t)(q - p)); p = q; continue; }
        if (p[1] == '%') { pieces.add_text(p + 1, 1); p += 2; continue; }
        spec s; bool ok; const C *lit; size_t litlen;
        p = parse_spec(p + 1, s, opt, ok, lit, litlen, bad_pos);
        if (ok) { piece<C> &x = pieces.add(); x.is_spec = true; x.s = s; any_pos |= s.pos > 0; }
        else if (lit) {
            if (!(opt & O_MSVCRT_DLL)) return false;
            pieces.add_text(lit, litlen);
        }
    }
    bool none = true;
    for (auto &pc : pieces) if (pc.is_spec) none = false;
    if (!none && (bad_pos || !any_pos)) {
        /* "%s %d" without numbers is fine when no conversion names an argument */
        bool all_plain = true;
        for (auto &pc : pieces) if (pc.is_spec && (pc.s.pos || pc.s.width_arg > 0 || pc.s.prec_arg > 0)) all_plain = false;
        if (!all_plain) return false;
        opt &= ~(uint64_t)O_POSITIONAL;
    }
    if (opt & O_POSITIONAL) {
        std::vector<argkind> kinds;
        auto need = [&](int n, argkind k) { if (n <= 0 || n > 100) return false; if ((size_t)n > kinds.size()) kinds.resize((size_t)n, A_NONE); if (kinds[n - 1] != A_NONE && kinds[n - 1] != k && kind_bytes(kinds[n - 1]) != kind_bytes(k)) return false; kinds[n - 1] = k; return true; };
        for (auto &pc : pieces) if (pc.is_spec) {
            if (!pc.s.pos || pc.s.width_arg == 0 || pc.s.prec_arg == 0) return false;
            if (!need(pc.s.pos, pc.s.kind())) return false;
            if (pc.s.width_arg > 0 && !need(pc.s.width_arg, A_INT)) return false;
            if (pc.s.prec_arg > 0 && !need(pc.s.prec_arg, A_INT)) return false;
        }
        std::vector<argval> vals(kinds.size());
        for (size_t i = 0; i < kinds.size(); i++) { if (kinds[i] == A_NONE) return false; vals[i] = fetch(ap, kinds[i]); }
        for (auto &pc : pieces) if (pc.is_spec) {
            pc.s.val = vals[pc.s.pos - 1];
            if (pc.s.width_arg > 0) pc.s.wval = vals[pc.s.width_arg - 1];
            if (pc.s.prec_arg > 0) pc.s.pval = vals[pc.s.prec_arg - 1];
        }
    }
    for (auto &pc : pieces) {
        if (!pc.is_spec) { o.append(pc.text, pc.len); if (o.oom) return false; continue; }
        if (!(opt & O_POSITIONAL)) {
            if (pc.s.width_arg == 0) pc.s.wval = fetch(ap, A_INT);
            if (pc.s.prec_arg == 0) pc.s.pval = fetch(ap, A_INT);
            pc.s.val = fetch(ap, pc.s.kind());
        }
        if (!emit_spec(o, pc.s, opt, loc)) return false;
    }
    return true;
}
/* false: an invalid parameter (NULL format, a broken positional format, %n where it is not allowed);
 * the caller reports it */
template <class C> static CDECL TT_PRINTF_FN bool format(out_buf<C> &o, const C *fmt, const uint8_t *ap, uint64_t opt, void *loc)
{
    if (!fmt) return false;
    if (__builtin_expect((opt & O_POSITIONAL) != 0, 0)) return format_positional(o, fmt, ap, opt, loc);
    bool bad_pos = false;
    for (const C *p = fmt; *p; ) {
        if (*p != '%') { const C *q = p; while (*q && *q != '%') q++; o.append(p, (size_t)(q - p)); if (o.oom) return false; p = q; continue; }
        if (p[1] == '%') { o.put('%'); if (o.oom) return false; p += 2; continue; }
        spec s; bool ok; const C *lit; size_t litlen;
        p = parse_spec(p + 1, s, opt, ok, lit, litlen, bad_pos);
        if (ok) {
            if (s.width_arg == 0) s.wval = fetch(ap, A_INT);
            if (s.prec_arg == 0) s.pval = fetch(ap, A_INT);
            s.val = fetch(ap, s.kind());
            if (!emit_spec(o, s, opt, loc)) return false;
        } else if (lit) {
            if (!(opt & O_MSVCRT_DLL)) return false;   /* the UCRT validates: "%y" is an invalid parameter; msvcrt.dll prints it */
            o.append(lit, litlen);
            if (o.oom) return false;
        }
    }
    return true;
}
} /* namespace */

/* ================================================================ entry points */
/* the formatted text, or false after reporting an invalid parameter (handler, EINVAL) */
template <class C> static CDECL TT_NOSP bool run(out_buf<C> &o, const C *fmt, const void *args, uint64_t opt, void *loc)
{
    if (!format(o, fmt, (const uint8_t *)args, opt, loc)) {
        if (o.oom) set_errno(ENOMEM_);
        else if (o.encoding_err) set_errno(42 /* EILSEQ */);
        else fail_invalid_param(EINVAL_);
        return false;
    }
    return true;
}
template <class C> static inline bool fmt_overlaps_buf(const C *buf, size_t n, const C *fmt)
{
    return fmt != nullptr && ((uintptr_t)fmt - (uintptr_t)buf) / sizeof(C) < n;
}
template <class C> static CDECL TT_NOSP int bounded_finish(C *buf, size_t size, size_t n, uint64_t opt)
{
    if (!buf && !size) return (int)n;                                   /* just counting */
    if (!buf) { fail_invalid_param(EINVAL_); return -1; }
    if (opt & O_STANDARD_SNPRINTF) {                                    /* C99 snprintf */
        if (size) { size_t k = n < size ? n : size - 1; buf[k] = 0; }
        return (int)n;
    }
    if (opt & O_LEGACY_VSPRINTF_NULL) {                                 /* _snprintf: no terminator when it just fits */
        if (n < size) { buf[n] = 0; return (int)n; }
        return n == size ? (int)n : -1;
    }
    /* the UCRT default (swprintf): truncated and terminated, -2; nothing fits in 0, -1 */
    if (n < size) { buf[n] = 0; return (int)n; }
    if (!size) return -1;
    buf[size - 1] = 0;
    return -2;
}
template <class C> static CDECL __attribute__((noinline, cold)) int bounded_copy(C *buf, size_t size, const out_buf<C> &s, uint64_t opt)
{
    size_t n = s.size();
    if (!buf && !size) return (int)n;
    if (!buf) { fail_invalid_param(EINVAL_); return -1; }
    if (opt & O_STANDARD_SNPRINTF) {
        if (size) { size_t k = n < size ? n : size - 1; memcpy(buf, s.data(), k * sizeof(C)); buf[k] = 0; }
        return (int)n;
    }
    if (opt & O_LEGACY_VSPRINTF_NULL) {
        if (n < size) { memcpy(buf, s.data(), n * sizeof(C)); buf[n] = 0; return (int)n; }
        if (size) memcpy(buf, s.data(), (n == size ? n : size) * sizeof(C));
        return n == size ? (int)n : -1;
    }
    if (n < size) { memcpy(buf, s.data(), n * sizeof(C)); buf[n] = 0; return (int)n; }
    if (!size) return -1;
    memcpy(buf, s.data(), (size - 1) * sizeof(C)); buf[size - 1] = 0;
    return -2;
}
template <class C> static CDECL __attribute__((noinline, cold)) int bounded_overlap_cold(C *buf, size_t n, const C *fmt, void *loc, void *args, uint64_t run_opt, uint64_t finish_opt, bool clear_on_fail)
{
    buffered_out_buf<C> b(buf ? n : 0);
    if (!run(b.o, fmt, args, run_opt, loc)) { if (clear_on_fail && buf && n) buf[0] = 0; return -1; }
    int r = bounded_copy(buf, n, b.o, finish_opt);
    if (clear_on_fail && (finish_opt & O_LEGACY_VSPRINTF_NULL) && buf && b.o.size() >= n) set_errno(ERANGE_);
    return r;
}
/* the _s functions: a buffer too small is an invalid parameter (ERANGE), the buffer emptied */
template <class C> static CDECL TT_NOSP int secure_finish(C *buf, size_t size, size_t n)
{
    if (!buf || !size) { fail_invalid_param(EINVAL_); return -1; }
    if (n >= size) { buf[0] = 0; fail_invalid_param(ERANGE_); return -1; }
    buf[n] = 0;
    return (int)n;
}
template <class C> static CDECL __attribute__((noinline, cold)) int secure_overlap_cold(C *buf, size_t n, const C *fmt, void *loc, void *args, uint64_t opt)
{
    buffered_out_buf<C> b(buf ? n : 0);
    if (!run(b.o, fmt, args, opt, loc)) { if (fmt && buf && n) buf[0] = 0; return -1; }
    if (!buf || !n) { fail_invalid_param(EINVAL_); return -1; }
    if (b.o.size() >= n) { buf[0] = 0; fail_invalid_param(ERANGE_); return -1; }
    memcpy(buf, b.o.data(), b.o.size() * sizeof(C)); buf[b.o.size()] = 0;
    return (int)b.o.size();
}
/* _snprintf_s / __stdio_common_vsn(w)printf_s: formats into count + 1 characters (count below size) or
 * size characters by bounded_finish()'s rules for opt, then terminates that area's last character (the
 * UCRT only for size). A cut at count is -1; at size, -1 for _TRUNCATE, else an invalid parameter (ERANGE); any failure
 * empties the buffer. msvcrt.dll also terminates at count, and its narrow form leaves ERANGE for a cut at count
 * (Win11 26100: _snprintf_s(b, 8, _TRUNCATE, "%.0f", 2.5) "3\0#####\0"; UCRT LEGACY_VSPRINTF_NULL "0xff" in 4 is 4) */
template <class C> static CDECL TT_NOSP int secure_count_finish(C *buf, size_t size, size_t count, bool ok, size_t n, uint64_t opt)
{
    if (!buf || !size) { if (ok) fail_invalid_param(EINVAL_); return -1; }
    const size_t TRUNC = (size_t)-1;
    bool at_count = count < size;                      /* never for _TRUNCATE */
    size_t area = at_count ? count + 1 : size;
    int r = ok ? bounded_finish(buf, area, n, opt) : -1;
    if (!at_count || (opt & O_MSVCRT_DLL)) buf[area - 1] = 0;
    if (r == -2 && at_count) { if (sizeof(C) == 1 && (opt & O_MSVCRT_DLL)) set_errno(ERANGE_); return -1; }
    if (r == -2 && count == TRUNC) return -1;
    if (r >= 0) return r;
    buf[0] = 0;
    if (r == -2) fail_invalid_param(ERANGE_);
    return -1;
}
template <class C> static CDECL __attribute__((noinline, cold)) int secure_count_overlap_cold(C *buf, size_t n, size_t count, const C *fmt, void *loc, void *args, uint64_t run_opt, uint64_t finish_opt)
{
    buffered_out_buf<C> b(buf ? (count < n ? count + 1 : n) : 0);
    bool ok = run(b.o, fmt, args, run_opt, loc);
    if (!fmt) return -1;
    if (!buf || !n) { if (ok) fail_invalid_param(EINVAL_); return -1; }
    bool at_count = count < n;
    size_t area = at_count ? count + 1 : n;
    int r = ok ? bounded_copy(buf, area, b.o, finish_opt) : -1;
    if (!at_count || (finish_opt & O_MSVCRT_DLL)) buf[area - 1] = 0;
    if (r == -2 && at_count) { if (sizeof(C) == 1 && (finish_opt & O_MSVCRT_DLL)) set_errno(ERANGE_); return -1; }
    if (r == -2 && count == (size_t)-1) return -1;
    if (r >= 0) return r;
    buf[0] = 0;
    if (r == -2) fail_invalid_param(ERANGE_);
    return -1;
}
static CDECL __attribute__((noinline)) int to_file(void *f, const out_buf<char> &s)
{
    if (!f) { fail_invalid_param(EINVAL_); return -1; }
    return tt_crt_write_file(f, s.data(), s.size()) < 0 ? -1 : (int)s.size();
}
static CDECL __attribute__((noinline)) int to_file(void *f, const out_buf<WCHAR> &w)
{
    if (!f) { fail_invalid_param(EINVAL_); return -1; }
    return tt_crt_write_file_w(f, w.data(), w.size()) < 0 ? -1 : (int)w.size();
}
static inline void *stdout_file(void) { static void *slot; return tt::builtin_fn<void *(CDECL *)(unsigned)>(slot, "msvcrt", "__acrt_iob_func")(1); }
/* console output for _cprintf: CONOUT$ through the kernel32 console */
static CDECL __attribute__((noinline)) int to_console_raw(const char *data, size_t len)
{
    static void *gsh_slot, *wf_slot;
    auto gsh = tt::builtin_fn<HANDLE (WINAPI *)(DWORD)>(gsh_slot, "kernel32", "GetStdHandle");
    auto wf = tt::builtin_fn<BOOL (WINAPI *)(HANDLE, const void *, DWORD, DWORD *, void *)>(wf_slot, "kernel32", "WriteFile");
    HANDLE h = gsh((DWORD)-11);
    struct ConsoleScratch { DWORD done; char buf[2048]; };
    tt::GuestScratch<ConsoleScratch> sc;
    if (!sc) return -1;
    tt::UnwindUndo sc_undo(sc.heap ? (void *)sc.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    int ret = (int)len;
    if (!len) {
        sc->done = 0;
        ret = wf(h, sc->buf, 0, &sc->done, nullptr) ? 0 : -1;
    } else {
        /* Non-LAA i386 clamps WriteFile to tt_probe_user_max() (2 GiB): stream host-heap buffers through guest-low scratch. */
        const uintptr_t umax = tt_probe_user_max();
        const uintptr_t dp = (uintptr_t)data;
        if (dp && dp <= umax && len - 1u <= umax - dp) {
            for (size_t off = 0; off < len; ) {
                DWORD chunk = (len - off > 0x40000000u) ? 0x40000000u : (DWORD)(len - off);
                sc->done = 0;
                if (!wf(h, data + off, chunk, &sc->done, nullptr)) { ret = -1; break; }
                off += sc->done ? sc->done : chunk;
            }
        } else {
            for (size_t off = 0; off < len; ) {
                DWORD chunk = (len - off > sizeof(sc->buf)) ? (DWORD)sizeof(sc->buf) : (DWORD)(len - off);
                memcpy(sc->buf, data + off, chunk);
                sc->done = 0;
                if (!wf(h, sc->buf, chunk, &sc->done, nullptr)) { ret = -1; break; }
                off += sc->done ? sc->done : chunk;
            }
        }
    }
    sc_undo.end();
    return ret;
}
static CDECL __attribute__((noinline)) int to_console(const out_buf<char> &s, bool = false) { return to_console_raw(s.data(), s.size()); }
static CDECL __attribute__((noinline)) int to_console(const out_buf<WCHAR> &w, bool ucrt = false) { std::string a = from_wide<char>(w.data(), w.size(), nullptr, ucrt); return to_console_raw(a.data(), a.size()) < 0 ? -1 : (int)w.size(); }

/* ---- the UCRT ---- */
static CDECL TT_NOSP int tt___stdio_common_vfprintf(uint64_t opt, void *f, const char *fmt, void *loc, void *args)
{ if (!f) { fail_invalid_param(EINVAL_); return -1; } buffered_out_buf<char> b; return run(b.o, fmt, args, opt, loc) ? to_file(f, b.o) : -1; }
static CDECL TT_NOSP int tt___stdio_common_vfwprintf(uint64_t opt, void *f, const WCHAR *fmt, void *loc, void *args)
{ if (!f) { fail_invalid_param(EINVAL_); return -1; } buffered_out_buf<WCHAR> b; return run(b.o, fmt, args, opt, loc) ? to_file(f, b.o) : -1; }
static CDECL TT_NOSP int tt___stdio_common_vfprintf_s(uint64_t opt, void *f, const char *fmt, void *loc, void *args) { return tt___stdio_common_vfprintf(opt, f, fmt, loc, args); }
static CDECL TT_NOSP int tt___stdio_common_vfwprintf_s(uint64_t opt, void *f, const WCHAR *fmt, void *loc, void *args) { return tt___stdio_common_vfwprintf(opt, f, fmt, loc, args); }
static CDECL TT_NOSP int tt___stdio_common_vfprintf_p(uint64_t opt, void *f, const char *fmt, void *loc, void *args) { return tt___stdio_common_vfprintf(opt | O_POSITIONAL, f, fmt, loc, args); }
static CDECL TT_NOSP int tt___stdio_common_vfwprintf_p(uint64_t opt, void *f, const WCHAR *fmt, void *loc, void *args) { return tt___stdio_common_vfwprintf(opt | O_POSITIONAL, f, fmt, loc, args); }
template <class C> static CDECL TT_NOSP int common_vsprintf_impl(uint64_t opt, C *buf, size_t n, const C *fmt, void *loc, void *args)
{
    if (__builtin_expect(buf != nullptr && n > 0 && fmt_overlaps_buf(buf, n, fmt), 0))
        return bounded_overlap_cold(buf, n, fmt, loc, args, opt, opt, false);
    size_t dcap = (!buf || !n) ? 0 : ((opt & O_LEGACY_VSPRINTF_NULL) ? n : (n - 1));
    out_buf<C> o(buf && n ? buf : nullptr, dcap);
    return run(o, fmt, args, opt, loc) ? bounded_finish(buf, n, o.size(), opt) : -1;
}
static CDECL TT_NOSP int tt___stdio_common_vsprintf(uint64_t opt, char *buf, size_t n, const char *fmt, void *loc, void *args)
{ return common_vsprintf_impl(opt, buf, n, fmt, loc, args); }
static CDECL TT_NOSP int tt___stdio_common_vswprintf(uint64_t opt, WCHAR *buf, size_t n, const WCHAR *fmt, void *loc, void *args)
{ return common_vsprintf_impl(opt, buf, n, fmt, loc, args); }
/* the UCRT's _s and _p functions: a bad conversion (not a NULL format) empties the buffer (Windows 26100, oracle
 * p13.crt.fmt.bad_spec / pct_n) */
template <class C> static inline int failed_s(C *buf, size_t n, const C *fmt) { if (fmt && buf && n) buf[0] = 0; return -1; }
template <class C> static CDECL TT_NOSP int common_vsprintf_s_impl(uint64_t opt, C *buf, size_t n, const C *fmt, void *loc, void *args)
{
    if (__builtin_expect(buf != nullptr && n > 0 && fmt_overlaps_buf(buf, n, fmt), 0))
        return secure_overlap_cold(buf, n, fmt, loc, args, opt);
    out_buf<C> o(buf && n ? buf : nullptr, buf && n ? n - 1 : 0);
    return run(o, fmt, args, opt, loc) ? secure_finish(buf, n, o.size()) : failed_s(buf, n, fmt);
}
static CDECL TT_NOSP int tt___stdio_common_vsprintf_s(uint64_t opt, char *buf, size_t n, const char *fmt, void *loc, void *args)
{ return common_vsprintf_s_impl(opt, buf, n, fmt, loc, args); }
static CDECL TT_NOSP int tt___stdio_common_vswprintf_s(uint64_t opt, WCHAR *buf, size_t n, const WCHAR *fmt, void *loc, void *args)
{ return common_vsprintf_s_impl(opt, buf, n, fmt, loc, args); }
/* NULL buffer, size 0 and count 0: nothing to do, 0 (the UCRT checks it before the buffer) */
template <class C> static CDECL TT_NOSP int common_vsnprintf_s_impl(uint64_t opt, C *buf, size_t n, size_t count, const C *fmt, void *loc, void *args)
{
    if (fmt && !buf && !n && !count) return 0;
    size_t area = count < n ? count + 1 : n;
    if (__builtin_expect(buf != nullptr && n > 0 && fmt_overlaps_buf(buf, area, fmt), 0))
        return secure_count_overlap_cold(buf, n, count, fmt, loc, args, opt, opt);
    size_t dcap = (!buf || !n) ? 0 : ((opt & O_LEGACY_VSPRINTF_NULL) ? area : (area - 1));
    out_buf<C> o(buf && n ? buf : nullptr, dcap);
    bool ok = run(o, fmt, args, opt, loc);
    return fmt ? secure_count_finish(buf, n, count, ok, o.size(), opt) : -1;
}
static CDECL TT_NOSP int tt___stdio_common_vsnprintf_s(uint64_t opt, char *buf, size_t n, size_t count, const char *fmt, void *loc, void *args)
{ return common_vsnprintf_s_impl(opt, buf, n, count, fmt, loc, args); }
static CDECL TT_NOSP int tt___stdio_common_vsnwprintf_s(uint64_t opt, WCHAR *buf, size_t n, size_t count, const WCHAR *fmt, void *loc, void *args)
{ return common_vsnprintf_s_impl(opt, buf, n, count, fmt, loc, args); }
static CDECL TT_NOSP int tt___stdio_common_vsprintf_p(uint64_t opt, char *buf, size_t n, const char *fmt, void *loc, void *args)
{ return common_vsprintf_s_impl(opt | O_POSITIONAL, buf, n, fmt, loc, args); }
static CDECL TT_NOSP int tt___stdio_common_vswprintf_p(uint64_t opt, WCHAR *buf, size_t n, const WCHAR *fmt, void *loc, void *args)
{ return common_vsprintf_s_impl(opt | O_POSITIONAL, buf, n, fmt, loc, args); }
static CDECL TT_NOSP int tt__set_printf_count_output(int v) { return __atomic_exchange_n(&count_output, v ? 1 : 0, __ATOMIC_RELAXED); }
static CDECL TT_NOSP int tt__get_printf_count_output(void) { return __atomic_load_n(&count_output, __ATOMIC_RELAXED); }

/* ---- ntdll's _vsnprintf for DbgPrint (kernel32_more.cpp): msvcrt.dll's conversions, Windows varargs (a
 * va_list is a pointer to the arguments), no invalid-parameter handler, the format and string arguments probed;
 * _vsnprintf's cut: the length (terminated below size, not at size), -1 when cut (size bytes, no terminator);
 * -2 for a broken format, -3 for a bad pointer (Windows: STATUS_ACCESS_VIOLATION from its __try) ---- */
int tt_dbg_vsnprintf(char *buf, size_t size, const char *fmt, const void *args)
{
    size_t fl;
    if (fmt && !tt_safe_strnlen(fmt, 1, (size_t)-1, &fl)) return -3;
    buffered_out_buf<char> b(buf ? size : 0);
    if (!format(b.o, fmt, (const uint8_t *)args, O_LEGACY_WIDE | O_LEGACY_MSVCRT | O_MSVCRT_DLL | O_THREE_DIGIT_EXP | O_SAFE_PTRS, nullptr)) return b.o.fault ? -3 : -2;
    size_t n = b.o.size();
    if (n > size) { if (size) memcpy(buf, b.o.data(), size); return -1; }
    if (n) memcpy(buf, b.o.data(), n);
    if (n < size) buf[n] = 0;
    return (int)n;
}
/* ---- msvcrt.dll: the legacy options; locale-less, _l, _p and _s forms ---- */
#define VA_BEGIN(last) tt_va_list ap_; tt_va_start(ap_, last); void *args = (void *)ap_
#define VA_END() tt_va_end(ap_)
static inline uint64_t M() { return msvcrt_options(); }
template <class C> static CDECL TT_NOSP int m_count(const C *fmt, void *loc, void *args, uint64_t extra)
{ out_buf<C> o(nullptr, 0); return run(o, fmt, args, M() | extra, loc) ? (int)o.size() : -1; }
template <class C> static CDECL TT_NOSP int m_file(void *f, const C *fmt, void *loc, void *args, uint64_t extra)
{ if (!f) { fail_invalid_param(EINVAL_); return -1; } buffered_out_buf<C> b; return run(b.o, fmt, args, M() | extra, loc) ? to_file(f, b.o) : -1; }
template <class C> static CDECL TT_NOSP int m_cons(const C *fmt, void *loc, void *args, uint64_t extra)
{ buffered_out_buf<C> b; return run(b.o, fmt, args, M() | extra, loc) ? to_console(b.o) : -1; }
template <class C> static CDECL __attribute__((noinline, cold)) int m_unbounded_overlap_cold(C *buf, const C *fmt, void *loc, void *args, uint64_t extra)
{
    buffered_out_buf<C> b;
    if (!run(b.o, fmt, args, M() | extra, loc)) return -1;
    memcpy(buf, b.o.data(), b.o.size() * sizeof(C)); buf[b.o.size()] = 0;
    return (int)b.o.size();
}
template <class C> static CDECL TT_NOSP int m_unbounded(C *buf, const C *fmt, void *loc, void *args, uint64_t extra)
{
    if (__builtin_expect(!buf, 0)) { fail_invalid_param(EINVAL_); return -1; }
    if (__builtin_expect(fmt != nullptr && ((uintptr_t)fmt - (uintptr_t)buf) < 4096u, 0))
        return m_unbounded_overlap_cold(buf, fmt, loc, args, extra);
    out_buf<C> o(buf, MAX_FMT_INT);
    if (!run(o, fmt, args, M() | extra, loc)) return -1;
    buf[o.size()] = 0;
    return (int)o.size();
}
/* _snprintf/_snwprintf: output with no room for its terminator sets ERANGE (Win11 26100);
 * format failure (e.g. disabled %n) empties the buffer */
template <class C> static CDECL TT_NOSP int m_counted(C *buf, size_t n, const C *fmt, void *loc, void *args, uint64_t mode)
{
    if (__builtin_expect(buf != nullptr && n > 0 && fmt_overlaps_buf(buf, n, fmt), 0))
        return bounded_overlap_cold(buf, n, fmt, loc, args, M(), mode, true);
    size_t dcap = (!buf || !n) ? 0 : ((mode & O_LEGACY_VSPRINTF_NULL) ? n : (n - 1));
    out_buf<C> o(buf && n ? buf : nullptr, dcap);
    if (!run(o, fmt, args, M(), loc)) { if (buf && n) buf[0] = 0; return -1; }
    int r = bounded_finish(buf, n, o.size(), mode);
    if ((mode & O_LEGACY_VSPRINTF_NULL) && buf && o.size() >= n) set_errno(ERANGE_);
    return r;
}
template <class C> static CDECL TT_NOSP int m_secure(C *buf, size_t n, const C *fmt, void *loc, void *args, uint64_t extra)
{ return common_vsprintf_s_impl(M() | extra, buf, n, fmt, loc, args); }
template <class C> static CDECL TT_NOSP int m_secure_count(C *buf, size_t n, size_t count, const C *fmt, void *loc, void *args)
{
    uint64_t m = M();
    size_t area = count < n ? count + 1 : n;
    if (__builtin_expect(buf != nullptr && n > 0 && fmt_overlaps_buf(buf, area, fmt), 0))
        return secure_count_overlap_cold(buf, n, count, fmt, loc, args, m | O_MSVCRT_S, m);
    size_t dcap = (!buf || !n) ? 0 : (area - 1);
    out_buf<C> o(buf && n ? buf : nullptr, dcap);
    bool ok = run(o, fmt, args, m | O_MSVCRT_S, loc);
    return fmt ? secure_count_finish(buf, n, count, ok, o.size(), m) : -1;
}
/* _snprintf_c / _vsnwprintf_c: writes up to n chars (no terminator when s.size() >= n, returning -1) */
template <class C> static CDECL __attribute__((noinline, cold)) int m_c_overlap_cold(C *buf, size_t n, const C *fmt, void *loc, void *args)
{
    buffered_out_buf<C> b(buf ? n : 0);
    if (!run(b.o, fmt, args, M(), loc)) return -1;
    if (b.o.size() < n) { memcpy(buf, b.o.data(), b.o.size() * sizeof(C)); buf[b.o.size()] = 0; return (int)b.o.size(); }
    memcpy(buf, b.o.data(), n * sizeof(C));
    return -1;
}
template <class C> static CDECL TT_NOSP int m_c(C *buf, size_t n, const C *fmt, void *loc, void *args)
{
    if (__builtin_expect(buf != nullptr && n > 0 && fmt_overlaps_buf(buf, n, fmt), 0))
        return m_c_overlap_cold(buf, n, fmt, loc, args);
    out_buf<C> o(buf && n ? buf : nullptr, buf && n ? n : 0);
    if (!run(o, fmt, args, M(), loc)) return -1;
    if (!buf || !n) { if (!buf && n) { fail_invalid_param(EINVAL_); return -1; } return (int)o.size(); }
    if (o.size() < n) { buf[o.size()] = 0; return (int)o.size(); }
    return -1;
}
typedef WCHAR W;
/* stdout */
static CDECL TT_NOSP int tt_vprintf(const char *f, void *a) { return m_file(stdout_file(), f, nullptr, a, 0); }
static CDECL TT_NOSP int tt_printf(const char *f, ...) { VA_BEGIN(f); int r = tt_vprintf(f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt_vwprintf(const W *f, void *a) { return m_file(stdout_file(), f, nullptr, a, 0); }
static CDECL TT_NOSP int tt_wprintf(const W *f, ...) { VA_BEGIN(f); int r = tt_vwprintf(f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vprintf_l(const char *f, void *l, void *a) { return m_file(stdout_file(), f, l, a, 0); }
static CDECL TT_NOSP int tt__printf_l(const char *f, void *l, ...) { VA_BEGIN(l); int r = tt__vprintf_l(f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vwprintf_l(const W *f, void *l, void *a) { return m_file(stdout_file(), f, l, a, 0); }
static CDECL TT_NOSP int tt__wprintf_l(const W *f, void *l, ...) { VA_BEGIN(l); int r = tt__vwprintf_l(f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vprintf_p(const char *f, void *a) { return m_file(stdout_file(), f, nullptr, a, O_POSITIONAL); }
static CDECL TT_NOSP int tt__printf_p(const char *f, ...) { VA_BEGIN(f); int r = tt__vprintf_p(f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vwprintf_p(const W *f, void *a) { return m_file(stdout_file(), f, nullptr, a, O_POSITIONAL); }
static CDECL TT_NOSP int tt__wprintf_p(const W *f, ...) { VA_BEGIN(f); int r = tt__vwprintf_p(f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vprintf_p_l(const char *f, void *l, void *a) { return m_file(stdout_file(), f, l, a, O_POSITIONAL); }
static CDECL TT_NOSP int tt__printf_p_l(const char *f, void *l, ...) { VA_BEGIN(l); int r = tt__vprintf_p_l(f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vwprintf_p_l(const W *f, void *l, void *a) { return m_file(stdout_file(), f, l, a, O_POSITIONAL); }
static CDECL TT_NOSP int tt__wprintf_p_l(const W *f, void *l, ...) { VA_BEGIN(l); int r = tt__vwprintf_p_l(f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vprintf_s_l(const char *f, void *l, void *a) { return m_file(stdout_file(), f, l, a, O_MSVCRT_S); }
static CDECL TT_NOSP int tt__printf_s_l(const char *f, void *l, ...) { VA_BEGIN(l); int r = tt__vprintf_s_l(f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vwprintf_s_l(const W *f, void *l, void *a) { return m_file(stdout_file(), f, l, a, O_MSVCRT_S); }
static CDECL TT_NOSP int tt__wprintf_s_l(const W *f, void *l, ...) { VA_BEGIN(l); int r = tt__vwprintf_s_l(f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt_vprintf_s(const char *f, void *a) { return m_file(stdout_file(), f, nullptr, a, O_MSVCRT_S); }
static CDECL TT_NOSP int tt_printf_s(const char *f, ...) { VA_BEGIN(f); int r = tt_vprintf_s(f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt_vwprintf_s(const W *f, void *a) { return m_file(stdout_file(), f, nullptr, a, O_MSVCRT_S); }
static CDECL TT_NOSP int tt_wprintf_s(const W *f, ...) { VA_BEGIN(f); int r = tt_vwprintf_s(f, args); VA_END(); return r; }
/* files */
static CDECL TT_NOSP int tt_vfprintf(void *fp, const char *f, void *a) { return m_file(fp, f, nullptr, a, 0); }
static CDECL TT_NOSP int tt_fprintf(void *fp, const char *f, ...) { VA_BEGIN(f); int r = tt_vfprintf(fp, f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt_vfwprintf(void *fp, const W *f, void *a) { return m_file(fp, f, nullptr, a, 0); }
static CDECL TT_NOSP int tt_fwprintf(void *fp, const W *f, ...) { VA_BEGIN(f); int r = tt_vfwprintf(fp, f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vfprintf_l(void *fp, const char *f, void *l, void *a) { return m_file(fp, f, l, a, 0); }
static CDECL TT_NOSP int tt__fprintf_l(void *fp, const char *f, void *l, ...) { VA_BEGIN(l); int r = tt__vfprintf_l(fp, f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vfwprintf_l(void *fp, const W *f, void *l, void *a) { return m_file(fp, f, l, a, 0); }
static CDECL TT_NOSP int tt__fwprintf_l(void *fp, const W *f, void *l, ...) { VA_BEGIN(l); int r = tt__vfwprintf_l(fp, f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vfprintf_p(void *fp, const char *f, void *a) { return m_file(fp, f, nullptr, a, O_POSITIONAL); }
static CDECL TT_NOSP int tt__fprintf_p(void *fp, const char *f, ...) { VA_BEGIN(f); int r = tt__vfprintf_p(fp, f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vfwprintf_p(void *fp, const W *f, void *a) { return m_file(fp, f, nullptr, a, O_POSITIONAL); }
static CDECL TT_NOSP int tt__fwprintf_p(void *fp, const W *f, ...) { VA_BEGIN(f); int r = tt__vfwprintf_p(fp, f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vfprintf_p_l(void *fp, const char *f, void *l, void *a) { return m_file(fp, f, l, a, O_POSITIONAL); }
static CDECL TT_NOSP int tt__fprintf_p_l(void *fp, const char *f, void *l, ...) { VA_BEGIN(l); int r = tt__vfprintf_p_l(fp, f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vfwprintf_p_l(void *fp, const W *f, void *l, void *a) { return m_file(fp, f, l, a, O_POSITIONAL); }
static CDECL TT_NOSP int tt__fwprintf_p_l(void *fp, const W *f, void *l, ...) { VA_BEGIN(l); int r = tt__vfwprintf_p_l(fp, f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt_vfprintf_s(void *fp, const char *f, void *a) { return m_file(fp, f, nullptr, a, O_MSVCRT_S); }
static CDECL TT_NOSP int tt_fprintf_s(void *fp, const char *f, ...) { VA_BEGIN(f); int r = tt_vfprintf_s(fp, f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt_vfwprintf_s(void *fp, const W *f, void *a) { return m_file(fp, f, nullptr, a, O_MSVCRT_S); }
static CDECL TT_NOSP int tt_fwprintf_s(void *fp, const W *f, ...) { VA_BEGIN(f); int r = tt_vfwprintf_s(fp, f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vfprintf_s_l(void *fp, const char *f, void *l, void *a) { return m_file(fp, f, l, a, O_MSVCRT_S); }
static CDECL TT_NOSP int tt__fprintf_s_l(void *fp, const char *f, void *l, ...) { VA_BEGIN(l); int r = tt__vfprintf_s_l(fp, f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vfwprintf_s_l(void *fp, const W *f, void *l, void *a) { return m_file(fp, f, l, a, O_MSVCRT_S); }
static CDECL TT_NOSP int tt__fwprintf_s_l(void *fp, const W *f, void *l, ...) { VA_BEGIN(l); int r = tt__vfwprintf_s_l(fp, f, l, args); VA_END(); return r; }
/* the console */
static CDECL TT_NOSP int tt__vcprintf(const char *f, void *a) { return m_cons(f, nullptr, a, 0); }
static CDECL TT_NOSP int tt__cprintf(const char *f, ...) { VA_BEGIN(f); int r = tt__vcprintf(f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vcwprintf(const W *f, void *a) { return m_cons(f, nullptr, a, 0); }
static CDECL TT_NOSP int tt__cwprintf(const W *f, ...) { VA_BEGIN(f); int r = tt__vcwprintf(f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vcprintf_l(const char *f, void *l, void *a) { return m_cons(f, l, a, 0); }
static CDECL TT_NOSP int tt__cprintf_l(const char *f, void *l, ...) { VA_BEGIN(l); int r = tt__vcprintf_l(f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vcwprintf_l(const W *f, void *l, void *a) { return m_cons(f, l, a, 0); }
static CDECL TT_NOSP int tt__cwprintf_l(const W *f, void *l, ...) { VA_BEGIN(l); int r = tt__vcwprintf_l(f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vcprintf_p(const char *f, void *a) { return m_cons(f, nullptr, a, O_POSITIONAL); }
static CDECL TT_NOSP int tt__cprintf_p(const char *f, ...) { VA_BEGIN(f); int r = tt__vcprintf_p(f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vcwprintf_p(const W *f, void *a) { return m_cons(f, nullptr, a, O_POSITIONAL); }
static CDECL TT_NOSP int tt__cwprintf_p(const W *f, ...) { VA_BEGIN(f); int r = tt__vcwprintf_p(f, args); VA_END(); return r; }
/* the UCRT's console entry points */
static CDECL TT_NOSP int tt___conio_common_vcprintf(uint64_t opt, const char *f, void *l, void *a) { buffered_out_buf<char> b; return run(b.o, f, a, opt, l) ? to_console(b.o) : -1; }
static CDECL TT_NOSP int tt___conio_common_vcwprintf(uint64_t opt, const W *f, void *l, void *a) { buffered_out_buf<W> b; return run(b.o, f, a, opt, l) ? to_console(b.o, !(opt & O_MSVCRT_DLL)) : -1; }
static CDECL TT_NOSP int tt___conio_common_vcprintf_p(uint64_t opt, const char *f, void *l, void *a) { return tt___conio_common_vcprintf(opt | O_POSITIONAL, f, l, a); }
static CDECL TT_NOSP int tt___conio_common_vcwprintf_p(uint64_t opt, const W *f, void *l, void *a) { return tt___conio_common_vcwprintf(opt | O_POSITIONAL, f, l, a); }
static CDECL TT_NOSP int tt___conio_common_vcprintf_s(uint64_t opt, const char *f, void *l, void *a) { return tt___conio_common_vcprintf(opt | ((opt & O_MSVCRT_DLL) ? (uint64_t)O_MSVCRT_S : 0ull), f, l, a); }
static CDECL TT_NOSP int tt___conio_common_vcwprintf_s(uint64_t opt, const W *f, void *l, void *a) { return tt___conio_common_vcwprintf(opt | ((opt & O_MSVCRT_DLL) ? (uint64_t)O_MSVCRT_S : 0ull), f, l, a); }
/* counting */
static CDECL TT_NOSP int tt__vscprintf(const char *f, void *a) { return m_count(f, nullptr, a, 0); }
static CDECL TT_NOSP int tt__scprintf(const char *f, ...) { VA_BEGIN(f); int r = tt__vscprintf(f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vscwprintf(const W *f, void *a) { return m_count(f, nullptr, a, 0); }
static CDECL TT_NOSP int tt__scwprintf(const W *f, ...) { VA_BEGIN(f); int r = tt__vscwprintf(f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vscprintf_l(const char *f, void *l, void *a) { return m_count(f, l, a, 0); }
static CDECL TT_NOSP int tt__scprintf_l(const char *f, void *l, ...) { VA_BEGIN(l); int r = tt__vscprintf_l(f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vscwprintf_l(const W *f, void *l, void *a) { return m_count(f, l, a, 0); }
static CDECL TT_NOSP int tt__scwprintf_l(const W *f, void *l, ...) { VA_BEGIN(l); int r = tt__vscwprintf_l(f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vscprintf_p(const char *f, void *a) { return m_count(f, nullptr, a, O_POSITIONAL); }
static CDECL TT_NOSP int tt__scprintf_p(const char *f, ...) { VA_BEGIN(f); int r = tt__vscprintf_p(f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vscwprintf_p(const W *f, void *a) { return m_count(f, nullptr, a, O_POSITIONAL); }
static CDECL TT_NOSP int tt__scwprintf_p(const W *f, ...) { VA_BEGIN(f); int r = tt__vscwprintf_p(f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vscprintf_p_l(const char *f, void *l, void *a) { return m_count(f, l, a, O_POSITIONAL); }
static CDECL TT_NOSP int tt__scprintf_p_l(const char *f, void *l, ...) { VA_BEGIN(l); int r = tt__vscprintf_p_l(f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vscwprintf_p_l(const W *f, void *l, void *a) { return m_count(f, l, a, O_POSITIONAL); }
static CDECL TT_NOSP int tt__scwprintf_p_l(const W *f, void *l, ...) { VA_BEGIN(l); int r = tt__vscwprintf_p_l(f, l, args); VA_END(); return r; }
/* unbounded buffers: sprintf, msvcrt.dll's two-argument swprintf/_swprintf */
static CDECL TT_NOSP int tt_vsprintf(char *b, const char *f, void *a) { return m_unbounded(b, f, nullptr, a, 0); }
static CDECL TT_NOSP int tt_sprintf(char *b, const char *f, ...) { VA_BEGIN(f); int r = tt_vsprintf(b, f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vswprintf(W *b, const W *f, void *a) { return m_unbounded(b, f, nullptr, a, 0); }
static CDECL TT_NOSP int tt__swprintf(W *b, const W *f, ...) { VA_BEGIN(f); int r = tt__vswprintf(b, f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vsprintf_l(char *b, const char *f, void *l, void *a) { return m_unbounded(b, f, l, a, 0); }
static CDECL TT_NOSP int tt__sprintf_l(char *b, const char *f, void *l, ...) { VA_BEGIN(l); int r = tt__vsprintf_l(b, f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vswprintf_l(W *b, const W *f, void *l, void *a) { return m_unbounded(b, f, l, a, 0); }
static CDECL TT_NOSP int tt___swprintf_l(W *b, const W *f, void *l, ...) { VA_BEGIN(l); int r = tt__vswprintf_l(b, f, l, args); VA_END(); return r; }
/* counted: _snprintf (no terminator when it just fits, -1 when cut), C99 snprintf */
static CDECL TT_NOSP int tt__vsnprintf(char *b, size_t n, const char *f, void *a) { return m_counted(b, n, f, nullptr, a, O_LEGACY_VSPRINTF_NULL); }
static CDECL TT_NOSP int tt__snprintf(char *b, size_t n, const char *f, ...) { VA_BEGIN(f); int r = tt__vsnprintf(b, n, f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vsnwprintf(W *b, size_t n, const W *f, void *a) { return m_counted(b, n, f, nullptr, a, O_LEGACY_VSPRINTF_NULL); }
static CDECL TT_NOSP int tt__snwprintf(W *b, size_t n, const W *f, ...) { VA_BEGIN(f); int r = tt__vsnwprintf(b, n, f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vsnprintf_l(char *b, size_t n, const char *f, void *l, void *a) { return m_counted(b, n, f, l, a, O_LEGACY_VSPRINTF_NULL); }
static CDECL TT_NOSP int tt__snprintf_l(char *b, size_t n, const char *f, void *l, ...) { VA_BEGIN(l); int r = tt__vsnprintf_l(b, n, f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vsnwprintf_l(W *b, size_t n, const W *f, void *l, void *a) { return m_counted(b, n, f, l, a, O_LEGACY_VSPRINTF_NULL); }
static CDECL TT_NOSP int tt__snwprintf_l(W *b, size_t n, const W *f, void *l, ...) { VA_BEGIN(l); int r = tt__vsnwprintf_l(b, n, f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt_vsnprintf(char *b, size_t n, const char *f, void *a) { return m_counted(b, n, f, nullptr, a, O_STANDARD_SNPRINTF); }
static CDECL TT_NOSP int tt_snprintf(char *b, size_t n, const char *f, ...) { VA_BEGIN(f); int r = tt_vsnprintf(b, n, f, args); VA_END(); return r; }
/* vswprintf/swprintf with a count (msvcr80 and later): C99-like, -1 when it does not fit */
static CDECL TT_NOSP int tt__vswprintf_c(W *b, size_t n, const W *f, void *a) { return m_c(b, n, f, nullptr, a); }
static CDECL TT_NOSP int tt__swprintf_c(W *b, size_t n, const W *f, ...) { VA_BEGIN(f); int r = tt__vswprintf_c(b, n, f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vswprintf_c_l(W *b, size_t n, const W *f, void *l, void *a) { return m_c(b, n, f, l, a); }
static CDECL TT_NOSP int tt__swprintf_c_l(W *b, size_t n, const W *f, void *l, ...) { VA_BEGIN(l); int r = tt__vswprintf_c_l(b, n, f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vsnprintf_c(char *b, size_t n, const char *f, void *a) { return m_c(b, n, f, nullptr, a); }
static CDECL TT_NOSP int tt__snprintf_c(char *b, size_t n, const char *f, ...) { VA_BEGIN(f); int r = tt__vsnprintf_c(b, n, f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vsnprintf_c_l(char *b, size_t n, const char *f, void *l, void *a) { return m_c(b, n, f, l, a); }
static CDECL TT_NOSP int tt__snprintf_c_l(char *b, size_t n, const char *f, void *l, ...) { VA_BEGIN(l); int r = tt__vsnprintf_c_l(b, n, f, l, args); VA_END(); return r; }
/* the _s and _p forms of buffers */
static CDECL TT_NOSP int tt_vsprintf_s(char *b, size_t n, const char *f, void *a) { return m_secure(b, n, f, nullptr, a, O_MSVCRT_S); }
static CDECL TT_NOSP int tt_sprintf_s(char *b, size_t n, const char *f, ...) { VA_BEGIN(f); int r = tt_vsprintf_s(b, n, f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt_vswprintf_s(W *b, size_t n, const W *f, void *a) { return m_secure(b, n, f, nullptr, a, O_MSVCRT_S); }
static CDECL TT_NOSP int tt_swprintf_s(W *b, size_t n, const W *f, ...) { VA_BEGIN(f); int r = tt_vswprintf_s(b, n, f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vsprintf_s_l(char *b, size_t n, const char *f, void *l, void *a) { return m_secure(b, n, f, l, a, O_MSVCRT_S); }
static CDECL TT_NOSP int tt__sprintf_s_l(char *b, size_t n, const char *f, void *l, ...) { VA_BEGIN(l); int r = tt__vsprintf_s_l(b, n, f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vswprintf_s_l(W *b, size_t n, const W *f, void *l, void *a) { return m_secure(b, n, f, l, a, O_MSVCRT_S); }
static CDECL TT_NOSP int tt__swprintf_s_l(W *b, size_t n, const W *f, void *l, ...) { VA_BEGIN(l); int r = tt__vswprintf_s_l(b, n, f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vsprintf_p(char *b, size_t n, const char *f, void *a) { return m_secure(b, n, f, nullptr, a, O_POSITIONAL); }
static CDECL TT_NOSP int tt__sprintf_p(char *b, size_t n, const char *f, ...) { VA_BEGIN(f); int r = tt__vsprintf_p(b, n, f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vswprintf_p(W *b, size_t n, const W *f, void *a) { return m_secure(b, n, f, nullptr, a, O_POSITIONAL); }
static CDECL TT_NOSP int tt__swprintf_p(W *b, size_t n, const W *f, ...) { VA_BEGIN(f); int r = tt__vswprintf_p(b, n, f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vsprintf_p_l(char *b, size_t n, const char *f, void *l, void *a) { return m_secure(b, n, f, l, a, O_POSITIONAL); }
static CDECL TT_NOSP int tt__sprintf_p_l(char *b, size_t n, const char *f, void *l, ...) { VA_BEGIN(l); int r = tt__vsprintf_p_l(b, n, f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vswprintf_p_l(W *b, size_t n, const W *f, void *l, void *a) { return m_secure(b, n, f, l, a, O_POSITIONAL); }
static CDECL TT_NOSP int tt__swprintf_p_l(W *b, size_t n, const W *f, void *l, ...) { VA_BEGIN(l); int r = tt__vswprintf_p_l(b, n, f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vsnprintf_s(char *b, size_t n, size_t c, const char *f, void *a) { return m_secure_count(b, n, c, f, nullptr, a); }
static CDECL TT_NOSP int tt__snprintf_s(char *b, size_t n, size_t c, const char *f, ...) { VA_BEGIN(f); int r = tt__vsnprintf_s(b, n, c, f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vsnwprintf_s(W *b, size_t n, size_t c, const W *f, void *a) { return m_secure_count(b, n, c, f, nullptr, a); }
static CDECL TT_NOSP int tt__snwprintf_s(W *b, size_t n, size_t c, const W *f, ...) { VA_BEGIN(f); int r = tt__vsnwprintf_s(b, n, c, f, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vsnprintf_s_l(char *b, size_t n, size_t c, const char *f, void *l, void *a) { return m_secure_count(b, n, c, f, l, a); }
static CDECL TT_NOSP int tt__snprintf_s_l(char *b, size_t n, size_t c, const char *f, void *l, ...) { VA_BEGIN(l); int r = tt__vsnprintf_s_l(b, n, c, f, l, args); VA_END(); return r; }
static CDECL TT_NOSP int tt__vsnwprintf_s_l(W *b, size_t n, size_t c, const W *f, void *l, void *a) { return m_secure_count(b, n, c, f, l, a); }
static CDECL TT_NOSP int tt__snwprintf_s_l(W *b, size_t n, size_t c, const W *f, void *l, ...) { VA_BEGIN(l); int r = tt__vsnwprintf_s_l(b, n, c, f, l, args); VA_END(); return r; }
/* test hook (TITANIA_TEST_HOOKS=1): the digits this thread's conversions have worked out so far */
static CDECL TT_NOSP unsigned tt_TitaniaDecimalDigits(void) { return digits_worked; }
/* _set_output_format: _TWO_DIGIT_EXPONENT (1) is the only format */
static CDECL TT_NOSP unsigned tt__get_output_format(void) { return __atomic_load_n(&output_format, __ATOMIC_RELAXED); }
static CDECL TT_NOSP unsigned tt__set_output_format(unsigned f) { return __atomic_exchange_n(&output_format, f & 1, __ATOMIC_RELAXED); }

TT_EXPORTS("msvcrt", crt_printf,
    TT_X(__stdio_common_vfprintf), TT_X(__stdio_common_vfwprintf), TT_X(__stdio_common_vfprintf_s), TT_X(__stdio_common_vfwprintf_s),
    TT_X(__stdio_common_vfprintf_p), TT_X(__stdio_common_vfwprintf_p), TT_X(__stdio_common_vsprintf), TT_X(__stdio_common_vswprintf),
    TT_X(__stdio_common_vsprintf_s), TT_X(__stdio_common_vswprintf_s), TT_X(__stdio_common_vsnprintf_s), TT_X(__stdio_common_vsnwprintf_s),
    TT_X(__stdio_common_vsprintf_p), TT_X(__stdio_common_vswprintf_p), TT_X(_set_printf_count_output), TT_X(_get_printf_count_output),
    TT_X(__conio_common_vcprintf), TT_X(__conio_common_vcwprintf), TT_X(__conio_common_vcprintf_p), TT_X(__conio_common_vcwprintf_p),
    TT_X(__conio_common_vcprintf_s), TT_X(__conio_common_vcwprintf_s),
    TT_X(vprintf), TT_X(printf), TT_X(vwprintf), TT_X(wprintf), TT_X(_vprintf_l), TT_X(_printf_l), TT_X(_vwprintf_l), TT_X(_wprintf_l),
    TT_X(_vprintf_p), TT_X(_printf_p), TT_X(_vwprintf_p), TT_X(_wprintf_p), TT_X(_vprintf_p_l), TT_X(_printf_p_l), TT_X(_vwprintf_p_l),
    TT_X(_wprintf_p_l), TT_X(_vprintf_s_l), TT_X(_printf_s_l), TT_X(_vwprintf_s_l), TT_X(_wprintf_s_l), TT_X(vprintf_s), TT_X(printf_s),
    TT_X(vwprintf_s), TT_X(wprintf_s),
    TT_X(vfprintf), TT_X(fprintf), TT_X(vfwprintf), TT_X(fwprintf), TT_X(_vfprintf_l), TT_X(_fprintf_l), TT_X(_vfwprintf_l), TT_X(_fwprintf_l),
    TT_X(_vfprintf_p), TT_X(_fprintf_p), TT_X(_vfwprintf_p), TT_X(_fwprintf_p), TT_X(_vfprintf_p_l), TT_X(_fprintf_p_l), TT_X(_vfwprintf_p_l),
    TT_X(_fwprintf_p_l), TT_X(vfprintf_s), TT_X(fprintf_s), TT_X(vfwprintf_s), TT_X(fwprintf_s), TT_X(_vfprintf_s_l), TT_X(_fprintf_s_l),
    TT_X(_vfwprintf_s_l), TT_X(_fwprintf_s_l),
    TT_X(_vcprintf), TT_X(_cprintf), TT_X(_vcwprintf), TT_X(_cwprintf), TT_X(_vcprintf_l), TT_X(_cprintf_l), TT_X(_vcwprintf_l), TT_X(_cwprintf_l),
    TT_X(_vcprintf_p), TT_X(_cprintf_p), TT_X(_vcwprintf_p), TT_X(_cwprintf_p),
    TT_X(_vscprintf), TT_X(_scprintf), TT_X(_vscwprintf), TT_X(_scwprintf), TT_X(_vscprintf_l), TT_X(_scprintf_l), TT_X(_vscwprintf_l),
    TT_X(_scwprintf_l), TT_X(_vscprintf_p), TT_X(_scprintf_p), TT_X(_vscwprintf_p), TT_X(_scwprintf_p), TT_X(_vscprintf_p_l), TT_X(_scprintf_p_l),
    TT_X(_vscwprintf_p_l), TT_X(_scwprintf_p_l),
    TT_X(vsprintf), TT_X(sprintf), { "vswprintf", (void *)tt__vswprintf }, { "swprintf", (void *)tt__swprintf }, TT_X(_vswprintf), TT_X(_swprintf),
    TT_X(_vsprintf_l), TT_X(_sprintf_l), TT_X(_vswprintf_l), { "__vswprintf_l", (void *)tt__vswprintf_l }, TT_X(__swprintf_l),
    TT_X(_vsnprintf), TT_X(_snprintf), TT_X(_vsnwprintf), TT_X(_snwprintf), TT_X(_vsnprintf_l), TT_X(_snprintf_l), TT_X(_vsnwprintf_l),
    TT_X(_snwprintf_l), TT_X(vsnprintf), TT_X(snprintf),
    TT_X(_vswprintf_c), TT_X(_swprintf_c), TT_X(_vswprintf_c_l), TT_X(_swprintf_c_l), TT_X(_vsnprintf_c), TT_X(_snprintf_c), TT_X(_vsnprintf_c_l),
    TT_X(_snprintf_c_l),
    TT_X(vsprintf_s), TT_X(sprintf_s), TT_X(vswprintf_s), TT_X(swprintf_s), TT_X(_vsprintf_s_l), TT_X(_sprintf_s_l), TT_X(_vswprintf_s_l),
    TT_X(_swprintf_s_l), TT_X(_vsprintf_p), TT_X(_sprintf_p), TT_X(_vswprintf_p), TT_X(_swprintf_p), TT_X(_vsprintf_p_l), TT_X(_sprintf_p_l),
    TT_X(_vswprintf_p_l), TT_X(_swprintf_p_l), TT_X(_vsnprintf_s), TT_X(_snprintf_s), TT_X(_vsnwprintf_s), TT_X(_snwprintf_s),
    TT_X(_vsnprintf_s_l), TT_X(_snprintf_s_l), TT_X(_vsnwprintf_s_l), TT_X(_snwprintf_s_l), TT_X(_get_output_format), TT_X(_set_output_format),
    TT_X(TitaniaDecimalDigits))
/* The UCRT has no _snprintf export (its header inlines one over __stdio_common_vsprintf); this is that
 * inline, so a lookup of ucrtbase!_snprintf prints as the UCRT does (two exponent digits, "inf"), not
 * as msvcrt.dll's export in the shared group would */
static CDECL TT_NOSP int ucrt__snprintf(char *b, size_t n, const char *f, ...)
{ VA_BEGIN(f); int r = tt___stdio_common_vsprintf(O_LEGACY_VSPRINTF_NULL, b, n, f, nullptr, args); VA_END(); return r; }
/* ucrtbase has no _snprintf_s/_snwprintf_s either (inlined over __stdio_common_vsn(w)printf_s; Windows 26100,
 * oracle p13.crt.export.*): tombstones hide msvcrt's */
TT_EXPORTS("ucrtbase", ucrt_printf, { "_snprintf", (void *)ucrt__snprintf }, { "_snprintf_s", nullptr }, { "_snwprintf_s", nullptr })
