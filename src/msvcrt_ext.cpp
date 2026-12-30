/*
 * Additional msvcrt / UCRT exports:
 *   - Floating-point string conversion: _ecvt, _ecvt_s, _fcvt, _fcvt_s, _gcvt, _gcvt_s, $I10_OUTPUT
 *   - Dynamic loading helpers: _loaddll, _unloaddll, _getdllprocaddr
 *   - Heap diagnostics: _heapwalk, _heapadd, _heapset, _get_sbh_threshold, _set_sbh_threshold
 */
#include "msvcrt_internal.h"
#include "crt_refuse.h"
#include "util/decimal_digits.h"
#include "util/fp_mask.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <limits.h>

namespace {

/* ------------------------------------------------------------------ _ecvt / _fcvt / _gcvt */

constexpr size_t EFCVT_TLS_CAP = 1024;

/* infinity and NaN: the CRT takes their names for digits, rounds them at n characters ("1#QNAN" at 2: "1$") and
   pads them with zeros */
int cvt_special(char *buf, size_t bufsz, double number, int n, int *decpt)
{
    uint64_t bits = 0;
    memcpy(&bits, &number, sizeof bits);
    /* Only exact IEEE-754 real indefinite (0xFFF8000000000000) is "1#IND"; other negative qNaNs are "1#QNAN". */
    const char *name = !tt_fp_nan(number) ? "1#INF"
        : bits == 0xFFF8000000000000ull ? "1#IND"
        : (bits & 0x0008000000000000ull) ? "1#QNAN" : "1#SNAN";
    size_t len = strlen(name), want = n > 0 ? (size_t)n : 0;
    if (want >= bufsz) { buf[0] = 0; tt_crt_invalid_parameter(); errno = ERANGE; return ERANGE; }
    *decpt = 1;
    for (size_t i = 0; i < want; i++) buf[i] = i < len ? name[i] : '0';
    buf[want] = 0;
    if (want && want < len && name[want] >= '5') buf[want - 1]++;
    return 0;
}

/* the digits of mag > 0 as these three round, whatever rounding mode is set: on the exact value, a tie away from zero (Win11
 * 26100, sweep250: 0.25 gives 0.3; printf rounds that to 0.2 or 0.3 by its own rules). count significant ones or, with places,
 * those down to count places behind the point, before it if count is negative (none at all if everything rounds away). e10: the
 * first one's power of ten; before: the same before the rounding */
std::string cvt_digits(double mag, int count, bool places, int *e10, int *before = nullptr)
{
    tt_decimal x;
    /* 2000 places: a small number has its digits far behind the point (bug: _gcvt(1e-10, 5) ended the program, _ecvt gave zeros) */
    tt_decimal_digits(x, mag, places ? 0 : count + 1, places ? count + 1 : 2000);
    int keep = places ? x.e10 + 1 + count : count;
    *e10 = x.e10;
    if (before) *before = x.e10;
    if (keep < 0 || x.d[0] == '0') return {};
    bool up = keep < x.n && x.d[keep] >= '5';
    std::string s(x.d, (size_t)(keep < x.n ? keep : x.n));
    s.resize((size_t)keep, '0');
    if (!up) return s;
    size_t i = s.size();
    while (i && s[i - 1] == '9') s[--i] = '0';
    if (i) s[i - 1]++;
    else { s.insert(s.begin(), '1'); ++*e10; if (!places) s.pop_back(); }
    return s;
}

template <crt_dll D = CRT_SHARED> int ecvt_impl(char *buf, size_t bufsz, double number, int ndigits, int *decpt, int *sign)
{
    if (!buf || !decpt || !sign || bufsz == 0) {
        if (D != CRT_SHARED && buf && bufsz) buf[0] = 0;                        /* (sweep368 *._ecvt_s(b,10,dec_NULL)) */
        return crt_refuse<D>();
    }
    /* Windows _ecvt_s requires ndigits < (int)bufsz (leaves room for NUL; bufsz == 1 is valid when ndigits <= 0) */
    int want = ndigits < 0 ? 0 : ndigits;
    if ((size_t)want >= bufsz) {
        buf[0] = 0; if (D != CRT_SHARED && bufsz > 1) buf[1] = 0;               /* (sweep324 p3._ecvt_s short) */
        return crt_refuse<D>(ERANGE);
    }
    *sign = signbit(number) ? 1 : 0;
    if (!tt_fp_finite(number)) return cvt_special(buf, bufsz, number, want, decpt);
    double mag = fabs(number);
    if (tt_fp_zero(mag)) {
        *decpt = 0;
        if (want > 0) memset(buf, '0', (size_t)want);
        buf[want] = 0;
        return 0;
    }
    if (want == 0) {
        /* Format at full double precision to avoid double-rounding when deciding whether leading digit >= 5 */
        char ebuf[64];
        tt_fp_mask mask;
        int len = snprintf(ebuf, sizeof ebuf, "%.16e", mag);
        if (len <= 0) { buf[0] = 0; errno = EINVAL; return EINVAL; }
        const char *ep = strchr(ebuf, 'e');
        if (!ep) ep = strchr(ebuf, 'E');
        int exp_val = ep ? atoi(ep + 1) : 0;
        *decpt = exp_val + 1 + (ebuf[0] >= '5' ? 1 : 0);
        buf[0] = 0; if (D != CRT_SHARED && bufsz > 1) buf[1] = 0;               /* (sweep324 p3._ecvt_s neg) */
        return 0;
    }
    /* limit internal snprintf precision to avoid absurd allocations while preserving exact requested digits */
    int fmt_prec = want > 350 ? 350 : want;
    char d[352];
    size_t have;
    int exp_val;
    {
        std::string digits = cvt_digits(mag, fmt_prec, false, &exp_val);
        have = digits.size() < (size_t)want ? digits.size() : (size_t)want;
        if (have > sizeof d) have = sizeof d;
        if (have) memcpy(d, digits.data(), have);
    }

    *decpt = exp_val + 1;
    if (have) memcpy(buf, d, have);
    if (have < (size_t)want) memset(buf + have, '0', (size_t)want - have);
    buf[want] = 0;
    return 0;
}

template <crt_dll D = CRT_SHARED> int fcvt_impl(char *buf, size_t bufsz, double number, int ndigits, int *decpt, int *sign, bool secure)
{
    if (!buf || !decpt || !sign || bufsz == 0) {
        if (buf && bufsz) buf[0] = 0;
        return crt_refuse<D>(EINVAL);
    }
    if (!secure || !tt_fp_finite(number)) *sign = signbit(number) ? 1 : 0;
    if (!tt_fp_finite(number)) return cvt_special(buf, bufsz, number, ndigits > 1000 ? 1000 : ndigits + 1, decpt);
    double mag = fabs(number);
    int frac = ndigits > 350 ? 350 : ndigits < -350 ? -350 : ndigits;   /* below 0: tens, hundreds ... (Win11 26100: 25 at -1 is "3", 2) */
    int e10 = 0;
    std::string out = !tt_fp_zero(mag) ? cvt_digits(mag, frac, true, &e10) : std::string((size_t)(frac < 0 ? 0 : frac), '0');
    int dp = !tt_fp_zero(mag) ? e10 + 1 : 0;
    if (!tt_fp_zero(mag) && out.empty()) {   /* rounded away: no digits, the number's own exponent */
        char ebuf[64];
        tt_fp_mask mask;
        snprintf(ebuf, sizeof ebuf, "%.17e", mag);
        dp = atoi(strchr(ebuf, 'e') + 1) + 1;
    }
    if (out.size() >= bufsz) {
        if (secure) {
            buf[0] = 0;
            return crt_refuse<D>(ERANGE);                                   /* *sign is left alone (sweep324 p3._fcvt_s short) */
        }
        memcpy(buf, out.data(), bufsz - 1);
        buf[bufsz - 1] = 0;
        *decpt = dp;
        return 0;
    }
    memcpy(buf, out.data(), out.size() + 1);
    if (secure && out.empty() && bufsz > 1) buf[1] = 0;                /* (sweep368 *._fcvt_s(b,10,count_-1)) */
    *sign = signbit(number) ? 1 : 0;
    *decpt = dp;
    return 0;
}

} // namespace

struct efcvt_tls { char e[EFCVT_TLS_CAP]; char f[EFCVT_TLS_CAP]; };
static pthread_key_t efcvt_key;
static pthread_once_t efcvt_key_once = PTHREAD_ONCE_INIT;
static void efcvt_key_init(void) { pthread_key_create(&efcvt_key, free); }
static efcvt_tls *efcvt_get(void)
{
    pthread_once(&efcvt_key_once, efcvt_key_init);
    efcvt_tls *t = (efcvt_tls *)pthread_getspecific(efcvt_key);
    if (!t) {
        t = (efcvt_tls *)calloc(1, sizeof *t);
        if (t && pthread_setspecific(efcvt_key, t) != 0) { free(t); return nullptr; }
    }
    return t;
}
template <crt_dll D> static CDECL int tt__ecvt_s(char *buf, size_t size, double number, int ndigits, int *decpt, int *sign)
{
    return ecvt_impl<D>(buf, size, number, ndigits, decpt, sign);
}
static CDECL char *tt__ecvt(double number, int ndigits, int *decpt, int *sign)
{
    if (!decpt || !sign) { tt_crt_invalid_parameter(); errno = EINVAL; return nullptr; }
    efcvt_tls *t = efcvt_get();
    if (!t) { errno = ENOMEM; return nullptr; }
    int clamped = ndigits;
    if (clamped > (int)EFCVT_TLS_CAP - 2) clamped = (int)EFCVT_TLS_CAP - 2;
    if (ecvt_impl(t->e, sizeof t->e, number, clamped, decpt, sign) != 0) return nullptr;
    return t->e;
}
template <crt_dll D> static CDECL int tt__fcvt_s(char *buf, size_t size, double number, int ndigits, int *decpt, int *sign)
{
    return fcvt_impl<D>(buf, size, number, ndigits, decpt, sign, true);
}
static CDECL char *tt__fcvt(double number, int ndigits, int *decpt, int *sign)
{
    if (!decpt || !sign) { tt_crt_invalid_parameter(); errno = EINVAL; return nullptr; }
    efcvt_tls *t = efcvt_get();
    if (!t) { errno = ENOMEM; return nullptr; }
    if (fcvt_impl(t->f, sizeof t->f, number, ndigits, decpt, sign, false) != 0) return nullptr;
    return t->f;
}
/* Fortran's G format, as the CRT writes it (Win11 26100, both DLLs: sweeps 241 and 280): F between 0.1 and 10^digits, by the
 * value before it is rounded (99999.5 at 5 is 100000), else E with three digits of exponent. No digit behind the point: no point.
 * need: the characters _gcvt_s asks for beside the end, one too few for "0.10000", which it takes at size 7 */
static std::string gcvt_text(double number, int digits, size_t &need)
{
    if (!tt_fp_finite(number)) { std::string name = signbit(number) ? "-" : ""; name += tt_fp_nan(number) ? "nan" : "inf"; need = name.size(); return name; }
    int e = -1, first = -1;                                  /* zero: "0.0000" */
    std::string s = !tt_fp_zero(number) ? cvt_digits(fabs(number), digits, false, &e, &first) : std::string((size_t)digits, '0');
    bool below = first == -1;
    if (first < -1 || first >= digits) {
        if (digits > 1) s.insert(1, ".");
        char tail[8];
        snprintf(tail, sizeof tail, "e%+04d", digits ? e : first);
        s += tail;
    } else if (!digits) s = e > first ? "1" : "0";
    else {
        if (e > first) s += '0';                             /* 99999.5 at 5: one digit more */
        if (e < 0) s.insert(0, "0.");
        else if ((size_t)e + 1 < s.size()) s.insert((size_t)e + 1, ".");
    }
    if (signbit(number)) s.insert(0, 1, '-');
    need = s.size() - below;
    return s;
}
/* Windows writes every digit ("1.5000"), which is the room _gcvt_s asks for, and then closes up over the zeros at the end,
 * which stay behind the terminator, the point too (Win11 26100: 1e10 at 5 is "1.e+010"). buf: the len characters gcvt_text wrote */
static void gcvt_close_up(char *buf, int len, bool ucrt)
{
    char *point = buf, *end = buf + len, *tail = end;
    while ((*point >= '0' && *point <= '9') || *point == '-') point++;
    if (*point != '.') return;                               /* inf, nan */
    if (len > 5 && end[-5] == 'e') tail = end - 5;            /* e+010 */
    char *p = tail;
    while (p[-1] == '0') p--;
    *point = *crt_decimal_point(nullptr, ucrt);
    while (tail < end) *p++ = *tail++;
    *p = 0;
}
/* no_room: what a text too long for buf does beside ERANGE; ucrtbase.dll ends a program without a handler (Win11 26100, sweep241 gcvt.*,
 * sweep280 _gcvt_in_locale) */
static int gcvt_s(char *buf, size_t size, double number, int digits, void (WINAPI *no_room)(void), bool ucrt)
{
    if (!buf || size == 0) {
        no_room();
        errno = EINVAL;
        return EINVAL;
    }
    if (digits < 0 || (size_t)digits >= size) {
        buf[0] = 0;
        if (digits < 0) tt_crt_invalid_parameter(); else no_room();
        errno = ERANGE;
        return ERANGE;
    }
    int fmt_digits = digits > 350 ? 350 : digits;
    size_t need;
    std::string text = gcvt_text(number, fmt_digits, need);
    gcvt_close_up(text.data(), (int)text.size(), ucrt);
    if (need >= size || strlen(text.c_str()) >= size) {
        buf[0] = 0;
        no_room();
        errno = ERANGE;
        return ERANGE;
    }
    memcpy(buf, text.c_str(), text.size() < size ? text.size() + 1 : size);   /* (Windows writes one byte behind that size 7) */
    return 0;
}
static WINAPI void gcvt_noop(void) {}
static CDECL int tt__gcvt_s(char *buf, size_t size, double number, int digits) { return gcvt_s(buf, size, number, digits, gcvt_noop, false); }
static CDECL int ucrt__gcvt_s(char *buf, size_t size, double number, int digits) { return gcvt_s(buf, size, number, digits, tt_crt_invalid_or_end, true); }
/* the "_o_" one: no recording of a missing buffer */
static CDECL int o__gcvt_s(char *buf, size_t size, double number, int digits) { return gcvt_s(buf, size, number, digits, buf && size ? tt_crt_invalid_or_end : tt_crt_invalid_parameter, true); }
template <bool U> static CDECL char *gcvt_(double number, int digits, char *buf)
{
    if (!buf) { tt_crt_invalid_parameter(); errno = EINVAL; return nullptr; }
    if (digits < 0 || digits >= 349) { tt_crt_invalid_parameter(); errno = ERANGE; return nullptr; }
    size_t need;
    std::string text = gcvt_text(number, digits, need);
    memcpy(buf, text.c_str(), text.size() + 1);
    gcvt_close_up(buf, (int)text.size(), U);
    return buf;
}

/* ------------------------------------------------------------------ $I10_OUTPUT */
struct ms_ldouble { unsigned char ld[10]; };
static_assert(sizeof(ms_ldouble) == 10);
struct ms_i10_output_data {
    short pos;
    char sign;
    BYTE len;
    char str[22]; /* up to 21 digits + NUL */
};
static_assert(sizeof(ms_i10_output_data) == 26);

/* 80-bit mantissa + signed exponent (_LDBL12): matches MSVC $I10_OUTPUT scaling/rounding */
struct ld12 { uint64_t hi; uint16_t lo; int32_t exp; };

static ld12 ld12_mul(ld12 x, ld12 y)
{
    uint32_t a[5] = { x.lo, (uint32_t)(x.hi & 0xffffu), (uint32_t)((x.hi >> 16) & 0xffffu),
                      (uint32_t)((x.hi >> 32) & 0xffffu), (uint32_t)(x.hi >> 48) };
    uint32_t b[5] = { y.lo, (uint32_t)(y.hi & 0xffffu), (uint32_t)((y.hi >> 16) & 0xffffu),
                      (uint32_t)((y.hi >> 32) & 0xffffu), (uint32_t)(y.hi >> 48) };
    uint32_t p[10] = {};
    for (int i = 0; i < 5; i++) {
        uint32_t carry = 0;
        for (int j = 0; j < 5; j++) {
            uint32_t v = p[i + j] + a[i] * b[j] + carry;
            p[i + j] = v & 0xffffu;
            carry = v >> 16;
        }
        p[i + 5] += carry;
    }
    int32_t exp = x.exp + y.exp + 80;
    if (p[9] < 0x8000u) {
        uint32_t c = 0;
        for (int i = 0; i < 10; i++) {
            uint32_t v = (p[i] << 1) | c;
            p[i] = v & 0xffffu;
            c = v >> 16;
        }
        exp--;
    }
    uint32_t rbit = p[4] & 0x8000u;
    uint32_t sticky = (p[4] & 0x7fffu) | p[3] | p[2] | p[1] | p[0];
    if (rbit && (sticky || (p[5] & 1u))) {
        uint32_t c = 1;
        for (int i = 5; i < 10 && c; i++) {
            uint32_t v = p[i] + c;
            p[i] = v & 0xffffu;
            c = v >> 16;
        }
        if (c) {
            p[9] = 0x8000u;
            p[8] = p[7] = p[6] = p[5] = 0;
            exp++;
        }
    }
    uint64_t hi = ((uint64_t)p[9] << 48) | ((uint64_t)p[8] << 32) | ((uint64_t)p[7] << 16) | p[6];
    return { hi, (uint16_t)p[5], exp };
}

static ld12 ld12_mul_pow10(ld12 x, int p)
{
    static const ld12 pow10_pos_small[] = {
        { 0xa000000000000000ull, 0x0000u,    -76 }, /* 10^1 */
        { 0xc800000000000000ull, 0x0000u,    -73 }, /* 10^2 */
        { 0xfa00000000000000ull, 0x0000u,    -70 }, /* 10^3 */
        { 0x9c40000000000000ull, 0x0000u,    -66 }, /* 10^4 */
        { 0xc350000000000000ull, 0x0000u,    -63 }, /* 10^5 */
        { 0xf424000000000000ull, 0x0000u,    -60 }, /* 10^6 */
        { 0x9896800000000000ull, 0x0000u,    -56 }, /* 10^7 */
    };
    static const ld12 pow10_neg_small[] = {
        { 0xccccccccccccccccull, 0xccccu,    -83 }, /* 10^-1 */
        { 0xa3d70a3d70a3d70aull, 0x3d70u,    -86 }, /* 10^-2 */
        { 0x83126e978d4fdf3bull, 0x645au,    -89 }, /* 10^-3 */
        { 0xd1b71758e219652bull, 0xd3c3u,    -93 }, /* 10^-4 */
        { 0xa7c5ac471b478423ull, 0x0fcfu,    -96 }, /* 10^-5 */
        { 0x8637bd05af6c69b5ull, 0xa63fu,    -99 }, /* 10^-6 */
        { 0xd6bf94d5e57a42bcull, 0x3d32u,   -103 }, /* 10^-7 */
    };
    static const ld12 pow10_pos_big[] = {
        { 0xbebc200000000000ull, 0x0000u,    -53 }, /* 10^8 */
        { 0x8e1bc9bf04000000ull, 0x0000u,    -26 }, /* 10^16 */
        { 0x9dc5ada82b70b59dull, 0xf020u,     27 }, /* 10^32 */
        { 0xc2781f49ffcfa6d5ull, 0x3cbfu,    133 }, /* 10^64 */
        { 0x93ba47c980e98cdfull, 0xc66fu,    346 }, /* 10^128 */
        { 0xaa7eebfb9df9de8dull, 0xddbbu,    771 }, /* 10^256 */
        { 0xe319a0aea60e91c6ull, 0xcc65u,   1621 }, /* 10^512 */
        { 0xc976758681750c17ull, 0x650du,   3322 }, /* 10^1024 */
        { 0x9e8b3b5dc53d5de4ull, 0xa74du,   6724 }, /* 10^2048 */
        { 0xc46052028a20979aull, 0xc94cu,  13527 }, /* 10^4096 */
    };
    static const ld12 pow10_neg_big[] = {
        { 0xabcc77118461cefcull, 0xfdc2u,   -106 }, /* 10^-8 */
        { 0xe69594bec44de15bull, 0x4c2eu,   -133 }, /* 10^-16 */
        { 0xcfb11ead453994baull, 0x67deu,   -186 }, /* 10^-32 */
        { 0xa87fea27a539e9a5ull, 0x3f23u,   -292 }, /* 10^-64 */
        { 0xddd0467c64bce4a0ull, 0xac7cu,   -505 }, /* 10^-128 */
        { 0xc0314325637a1939ull, 0xfa91u,   -930 }, /* 10^-256 */
        { 0x9049ee32db23d21cull, 0x7132u,  -1780 }, /* 10^-512 */
        { 0xa2a682a5da57c0bdull, 0x87a6u,  -3481 }, /* 10^-1024 */
        { 0xceae534f34362de4ull, 0x4925u,  -6883 }, /* 10^-2048 */
        { 0xa6dd04c8d2ce9fdeull, 0x2de3u, -13686 }, /* 10^-4096 */
    };
    if (!p) return x;
    bool neg = p < 0;
    unsigned s = neg ? (unsigned)(-p) : (unsigned)p;
    if (s & 7u) x = ld12_mul(x, neg ? pow10_neg_small[(s & 7u) - 1] : pow10_pos_small[(s & 7u) - 1]);
    s >>= 3;
    for (int i = 0; s && i < 10; i++, s >>= 1)
        if (s & 1u) x = ld12_mul(x, neg ? pow10_neg_big[i] : pow10_pos_big[i]);
    return x;
}

static CDECL int tt_I10_OUTPUT(ms_ldouble ld80, int prec, int flag, ms_i10_output_data *data)
{
    if (!data) { tt_crt_invalid_parameter(); errno = EINVAL; return 0; }
    uint64_t mant = 0;
    uint16_t exp = 0;
    memcpy(&mant, ld80.ld, 8);
    memcpy(&exp, ld80.ld + 8, 2);

    data->sign = (exp & 0x8000u) ? '-' : ' ';
    uint16_t uexp = exp & 0x7fffu;
    if (uexp == 0x7fffu) {
        if (mant == 0x8000000000000000ull) strcpy(data->str, "1#INF");
        else strcpy(data->str, (mant & 0x4000000000000000ull) ? "1#QNAN" : "1#SNAN");
        data->pos = 1;
        data->len = (BYTE)strlen(data->str);
        return 0;
    }
    if (mant == 0) {
        data->pos = 0;
        data->len = 1;
        strcpy(data->str, "0");
        return 1;
    }

    int exp2 = (uexp == 0) ? -16382 : ((int)uexp - 16383);
    while ((mant & 0x8000000000000000ull) == 0) { mant <<= 1; exp2--; }

    ld12 x = { mant, 0, exp2 - 79 };
    /* floor(exp2 * log10(2)) + 1 never overestimates true decimal exponent */
    int dexp = (int)floor((double)exp2 * 0.30102999566398119521) + 1;
    ld12 y = ld12_mul_pow10(x, -dexp);
    while (y.exp >= -79) { y = ld12_mul_pow10(y, -1); dexp++; }
    while (y.exp <= -84 || (y.exp == -83 && y.hi < 0xcccccccccccccc00ull)) { y = ld12_mul_pow10(y, 1); dexp--; }

    int64_t ndig64 = (flag & 1) ? ((int64_t)prec + dexp) : (int64_t)prec;
    if (ndig64 > 21) ndig64 = 21;
    if (ndig64 < 0) {
        data->pos = 0;
        data->len = 1;
        strcpy(data->str, "0");
        return 1;
    }
    int ndig = (int)ndig64;

    /* Extract ndig + 1 digits directly into data->str[0..ndig] (preserves untouched guard digit after NUL) */
    int shift = -80 - y.exp; /* 0..3 */
    uint32_t w[3] = {
        (uint32_t)y.lo | ((uint32_t)(y.hi & 0xffffu) << 16),
        (uint32_t)((y.hi >> 16) & 0xffffffffu),
        (uint32_t)(y.hi >> 48)
    };
    uint32_t mask = (1u << (16 + shift)) - 1u;
    for (int i = 0; i <= ndig; i++) {
        uint64_t t0 = (uint64_t)w[0] * 10u;
        w[0] = (uint32_t)t0;
        uint64_t t1 = (uint64_t)w[1] * 10u + (t0 >> 32);
        w[1] = (uint32_t)t1;
        uint64_t t2 = (uint64_t)w[2] * 10u + (t1 >> 32);
        uint32_t dig = (uint32_t)(t2 >> (16 + shift));
        w[2] = (uint32_t)(t2 & mask);
        data->str[i] = (char)('0' + dig);
    }

    if (ndig == 0) {
        if (data->str[0] >= '5') {
            data->pos = (short)(dexp + 1);
            data->len = 1;
            strcpy(data->str, "1");
        } else {
            data->pos = 0;
            data->len = 1;
            strcpy(data->str, "0");
        }
        return 1;
    }

    if (data->str[ndig] >= '5') {
        int k = ndig - 1;
        while (k >= 0 && data->str[k] == '9') { data->str[k] = '0'; k--; }
        if (k < 0) {
            data->str[0] = '1';
            dexp++;
        } else {
            data->str[k]++;
        }
    }

    int dlen = ndig;
    while (dlen > 1 && data->str[dlen - 1] == '0') dlen--;
    data->str[dlen] = 0;
    data->pos = (short)(data->str[0] != '0' ? dexp : 0);
    data->len = (BYTE)dlen;
    return 1;
}

/* ------------------------------------------------------------------ _loaddll / _unloaddll / _getdllprocaddr */
static CDECL intptr_t tt__loaddll(const char *name)
{
    if (!name) return 0;
    WCHAR *w = tt_acp2w(name, -1);
    if (!w) return 0;
    auto fn = TT_BUILTIN_FN("kernel32", LoadLibraryW, HMODULE, const WCHAR *);
    HMODULE h = fn ? fn(w) : nullptr;
    free(w);
    return (intptr_t)h;
}
static CDECL int tt__unloaddll(intptr_t dll)
{
    auto fl = TT_BUILTIN_FN("kernel32", FreeLibrary, BOOL, HMODULE);
    if (fl && fl((HMODULE)dll)) return 0;
    auto gle = TT_BUILTIN_FN("kernel32", GetLastError, DWORD, void);
    DWORD err = gle ? gle() : 6;
    crt_dosmaperr(err);
    return (int)err;
}
static CDECL void *tt__getdllprocaddr(intptr_t dll, const char *name, intptr_t ordinal)
{
    auto gpa = TT_BUILTIN_FN("kernel32", GetProcAddress, void *, HMODULE, const char *);
    if (!gpa) return nullptr;
    if (name) {
        if (ordinal != -1) return nullptr;
        return gpa((HMODULE)dll, name);
    }
    if (ordinal < 0 || ordinal > 0xFFFF) return nullptr;
    return gpa((HMODULE)dll, (const char *)(uintptr_t)(unsigned short)ordinal);
}

/* ------------------------------------------------------------------ heap diagnostics */
struct ms_heapinfo { int *_pentry; size_t _size; int _useflag; };
struct win_phe {
    void *lpData;
    DWORD cbData;
    BYTE cbOverhead;
    BYTE iRegionIndex;
    WORD wFlags;
    union {
        struct { HANDLE hMem; DWORD dwReserved[3]; } Block;
        struct { DWORD dwCommittedSize, dwUnCommittedSize; void *lpFirstBlock, *lpLastBlock; } Region;
    };
};

extern "C" BOOL tt_heap_walk_internal(HANDLE heap, void *e);   /* kernel32_heap.cpp */

static CDECL int tt__heapwalk(ms_heapinfo *next)
{
    if (!next) { tt_crt_invalid_parameter(); errno = EINVAL; return -1 /* _HEAPBADBEGIN */; }
    auto gph = TT_BUILTIN_FN("kernel32", GetProcessHeap, HANDLE, void);
    HANDLE heap = gph ? gph() : nullptr;
    auto hv = TT_BUILTIN_FN("kernel32", HeapValidate, BOOL, HANDLE, DWORD, const void *);
    auto gle = TT_BUILTIN_FN("kernel32", GetLastError, DWORD, void);

    win_phe phe = {};
    phe.lpData = next->_pentry;
    phe.cbData = (DWORD)next->_size;
    phe.wFlags = (next->_useflag == 1 /* _USEDENTRY */) ? 0x0004 /* PROCESS_HEAP_ENTRY_BUSY */ : 0;

    if (phe.lpData && (phe.wFlags & 0x0004) && hv && !hv(heap, 0, phe.lpData)) {
        crt_dosmaperr(gle ? gle() : 87);
        return -4 /* _HEAPBADNODE */;
    }
    for (;;) {
        if (!tt_heap_walk_internal(heap, &phe)) {
            DWORD err = gle ? gle() : 259;
            if (err == 259 /* ERROR_NO_MORE_ITEMS */) return -5 /* _HEAPEND */;
            crt_dosmaperr(err);
            return -4 /* _HEAPBADNODE */;
        }
        if (phe.wFlags & (0x0001 /* REGION */ | 0x0002 /* UNCOMMITTED */)) continue;
        next->_pentry = (int *)phe.lpData;
        next->_size = phe.cbData;
        next->_useflag = (phe.wFlags & 0x0004) ? 1 /* _USEDENTRY */ : 0 /* _FREEENTRY */;
        return -2 /* _HEAPOK */;
    }
}
static CDECL int tt__heapset(unsigned value)
{
    (void)value;
    auto gph = TT_BUILTIN_FN("kernel32", GetProcessHeap, HANDLE, void);
    HANDLE heap = gph ? gph() : nullptr;
    auto hl = TT_BUILTIN_FN("kernel32", HeapLock, BOOL, HANDLE);
    auto hu = TT_BUILTIN_FN("kernel32", HeapUnlock, BOOL, HANDLE);
    if (hl && !hl(heap)) return -1 /* _HEAPBADBEGIN */;
    ms_heapinfo hi = {};
    int r;
    while ((r = tt__heapwalk(&hi)) == -2 /* _HEAPOK */) {
        /* Validate walked heap entries under HeapLock; never overwrite intrusive free-list metadata */
    }
    if (hu) hu(heap);
    return r == -5 /* _HEAPEND */ ? -2 /* _HEAPOK */ : r;
}
static CDECL int tt__heapadd(void *mem, size_t size)
{
    (void)mem; (void)size;
    errno = 40 /* ENOSYS */;
    return -1;
}
static size_t crt_sbh_threshold;
static CDECL size_t tt__get_sbh_threshold(void) { return __atomic_load_n(&crt_sbh_threshold, __ATOMIC_ACQUIRE); }
static CDECL int tt__set_sbh_threshold(size_t threshold)
{
#ifdef __x86_64__
    (void)threshold;
    return 0;
#else
    if (threshold > 1016) return 0;
    size_t aligned = (threshold + 0xfu) & ~(size_t)0xfu;
    __atomic_store_n(&crt_sbh_threshold, aligned, __ATOMIC_RELEASE);
    return 1;
#endif
}

/* ---- Console _cgets_s / _cgetws_s / _cprintf_s / _cprintf_p_l / __conio_common_vc*scanf / _winput_s / _woutput_s ---- */
static CDECL int tt__cgets_s(char *buf, size_t size, size_t *read_out)
{
    if (!read_out || !buf || size == 0) {
        if (buf && size > 0) buf[0] = 0;
        if (read_out) *read_out = 0;
        tt_crt_invalid_parameter();
        errno = EINVAL;
        return EINVAL;
    }
    *read_out = 0;
    auto pGch = TT_BUILTIN_CDECL("msvcrt", _getche, int, void);
    size_t n = 0;
    while (n + 1 < size) {
        int ch = pGch ? pGch() : -1;
        if (ch < 0 || ch == '\r' || ch == '\n') break;
        buf[n++] = (char)ch;
    }
    buf[n] = 0;
    *read_out = n;
    return 0;
}

static CDECL int tt__cgetws_s(WCHAR *buf, size_t size, size_t *read_out)
{
    if (!read_out || !buf || size == 0) {
        if (buf && size > 0) buf[0] = 0;
        if (read_out) *read_out = 0;
        tt_crt_invalid_parameter();
        errno = EINVAL;
        return EINVAL;
    }
    *read_out = 0;
    auto pGch = TT_BUILTIN_CDECL("msvcrt", _getwche, unsigned short, void);
    size_t n = 0;
    while (n + 1 < size) {
        if (!pGch) break;
        unsigned short ch = pGch();
        if (ch == 0xFFFFu /* WEOF */ || ch == '\r' || ch == '\n') break;
        buf[n++] = (WCHAR)ch;
    }
    buf[n] = 0;
    *read_out = n;
    return 0;
}

/* Match m_cons() in src/msvcrt_printf.cpp: O_LEGACY_WIDE | O_LEGACY_MSVCRT | O_MSVCRT_DLL */
static constexpr uint64_t MSVCRT_CONS_OPT_ = 0x4ull | 0x8ull | (1ull << 40);

static CDECL int tt__vcprintf_s_l(const char *fmt, void *loc, void *ap)
{
    auto fn = TT_BUILTIN_CDECL("ucrtbase", __conio_common_vcprintf_s, int, uint64_t, const char *, void *, void *);
    return fn ? fn(MSVCRT_CONS_OPT_, fmt, loc, ap) : -1;
}
static CDECL int tt__vcprintf_s(const char *fmt, void *ap) { return tt__vcprintf_s_l(fmt, nullptr, ap); }
static CDECL int tt__cprintf_s_l(const char *fmt, void *loc, ...)
{
    tt_va_list ap; tt_va_start(ap, loc);
    int r = tt__vcprintf_s_l(fmt, loc, (void *)ap);
    tt_va_end(ap);
    return r;
}
static CDECL int tt__cprintf_s(const char *fmt, ...)
{
    tt_va_list ap; tt_va_start(ap, fmt);
    int r = tt__vcprintf_s_l(fmt, nullptr, (void *)ap);
    tt_va_end(ap);
    return r;
}
static CDECL int tt__vcprintf_p_l(const char *fmt, void *loc, void *ap)
{
    auto fn = TT_BUILTIN_CDECL("ucrtbase", __conio_common_vcprintf_p, int, uint64_t, const char *, void *, void *);
    return fn ? fn(MSVCRT_CONS_OPT_, fmt, loc, ap) : -1;
}
static CDECL int tt__cprintf_p_l(const char *fmt, void *loc, ...)
{
    tt_va_list ap; tt_va_start(ap, loc);
    int r = tt__vcprintf_p_l(fmt, loc, (void *)ap);
    tt_va_end(ap);
    return r;
}

static CDECL int tt__vcwprintf_s_l(const WCHAR *fmt, void *loc, void *ap)
{
    auto fn = TT_BUILTIN_CDECL("ucrtbase", __conio_common_vcwprintf_s, int, uint64_t, const WCHAR *, void *, void *);
    return fn ? fn(MSVCRT_CONS_OPT_, fmt, loc, ap) : -1;
}
static CDECL int tt__vcwprintf_s(const WCHAR *fmt, void *ap) { return tt__vcwprintf_s_l(fmt, nullptr, ap); }
static CDECL int tt__cwprintf_s_l(const WCHAR *fmt, void *loc, ...)
{
    tt_va_list ap; tt_va_start(ap, loc);
    int r = tt__vcwprintf_s_l(fmt, loc, (void *)ap);
    tt_va_end(ap);
    return r;
}
static CDECL int tt__cwprintf_s(const WCHAR *fmt, ...)
{
    tt_va_list ap; tt_va_start(ap, fmt);
    int r = tt__vcwprintf_s_l(fmt, nullptr, (void *)ap);
    tt_va_end(ap);
    return r;
}
static CDECL int tt__vcwprintf_p_l(const WCHAR *fmt, void *loc, void *ap)
{
    auto fn = TT_BUILTIN_CDECL("ucrtbase", __conio_common_vcwprintf_p, int, uint64_t, const WCHAR *, void *, void *);
    return fn ? fn(MSVCRT_CONS_OPT_, fmt, loc, ap) : -1;
}
static CDECL int tt__cwprintf_p_l(const WCHAR *fmt, void *loc, ...)
{
    tt_va_list ap; tt_va_start(ap, loc);
    int r = tt__vcwprintf_p_l(fmt, loc, (void *)ap);
    tt_va_end(ap);
    return r;
}

static CDECL int tt__woutput_s(void *stream, const WCHAR *fmt, void *ap)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", vfwprintf_s, int, void *, const WCHAR *, void *);
    return fn ? fn(stream, fmt, ap) : -1;
}

static CDECL int tt__winput_s(void *stream, const WCHAR *fmt, void *ap)
{
    auto fn = TT_BUILTIN_CDECL("ucrtbase", __stdio_common_vfwscanf, int, uint64_t, void *, const WCHAR *, void *, void *);
    return fn ? fn(3ull /* _CRT_INTERNAL_SCANF_SECURECRT | _CRT_INTERNAL_SCANF_LEGACY_WIDE_SPECIFIERS */, stream, fmt, nullptr, ap) : -1;
}

static CDECL WCHAR *tt_cgetws_fwd(WCHAR *s)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _cgetws, WCHAR *, WCHAR *);
    return fn ? fn(s) : nullptr;
}

TT_EXPORTS("ucrtbase", ucrt_conio_ext,
    { "_gcvt", (void *)gcvt_<true> }, { "_gcvt_s", (void *)ucrt__gcvt_s }, TT_UCRT(_ecvt_s), TT_UCRT(_fcvt_s), TT_O(_ecvt_s), { "_o__gcvt_s", (void *)o__gcvt_s },
    { "_o__cgets_s", (void *)tt__cgets_s },
    { "_o__cgetws", (void *)tt_cgetws_fwd },
    { "_o__cgetws_s", (void *)tt__cgetws_s })

TT_EXPORTS("msvcrt", msvcrt_ext,
    TT_X(_ecvt), TT_MSVCRT(_ecvt_s), TT_X(_fcvt), TT_MSVCRT(_fcvt_s), { "_gcvt", (void *)gcvt_<false> }, TT_X(_gcvt_s),
    { "$I10_OUTPUT", (void *)tt_I10_OUTPUT },
    TT_X(_loaddll), TT_X(_unloaddll), TT_X(_getdllprocaddr),
    TT_X(_heapwalk), TT_X(_heapset), TT_X(_heapadd), TT_X(_get_sbh_threshold), TT_X(_set_sbh_threshold),
    TT_X(_cgets_s), TT_X(_cgetws_s),
    TT_X(_cprintf_p_l), TT_X(_cprintf_s), TT_X(_cprintf_s_l),
    TT_X(_vcprintf_p_l), TT_X(_vcprintf_s), TT_X(_vcprintf_s_l),
    TT_X(_cwprintf_p_l), TT_X(_cwprintf_s), TT_X(_cwprintf_s_l),
    TT_X(_vcwprintf_p_l), TT_X(_vcwprintf_s), TT_X(_vcwprintf_s_l),
    TT_X(_winput_s), TT_X(_woutput_s))
