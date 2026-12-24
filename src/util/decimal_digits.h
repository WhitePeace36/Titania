/* decimal_digits.h: the decimal digits of a double, exact, and only as many as the caller's rounding looks at */
#pragma once
#include <stdint.h>
#include <string.h>

/* What kind a number is, by its bits: isnan, isfinite and == 0 raise the program's unmasked exceptions, of a signalling NaN and of a
 * denormal (util/fp_mask.h) */
static inline uint64_t tt_double_bits(double v) { uint64_t u; memcpy(&u, &v, 8); return u << 1; }   /* without the sign */
static inline bool tt_fp_finite(double v) { return tt_double_bits(v) < 0xFFE0000000000000ull; }
static inline bool tt_fp_nan(double v) { return tt_double_bits(v) > 0xFFE0000000000000ull; }
static inline bool tt_fp_nan(float v) { uint32_t u; memcpy(&u, &v, 4); return u << 1 > 0xFF000000u; }
static inline bool tt_fp_zero(double v) { return !tt_double_bits(v); }

/* |v| = 0.D * 10^(e10 + 1), D = d[0..n) without zeros at its ends; zero is "0" with e10 0. No double has more than 767
 * significant digits; they come nine at a time. worked: the digits worked out, zeros before and behind D too. */
struct tt_decimal { int n, e10, worked; char d[800]; };

/* (hi:lo) / 10^9 for hi < 10^9 */
static inline uint32_t tt_div1e9(uint32_t hi, uint32_t lo, uint32_t *rem)
{
#ifdef __i386__
    uint32_t q;
    __asm__("divl %4" : "=a"(q), "=d"(*rem) : "0"(lo), "1"(hi), "rm"(1000000000u) : "cc");   /* no call of __udivdi3 */
    return q;
#else
    uint64_t t = (uint64_t)hi << 32 | lo;
    *rem = (uint32_t)(t % 1000000000u);
    return (uint32_t)(t / 1000000000u);
#endif
}

/* The digits of a finite v: at least the first `sig` significant ones or, with sig 0, those down to `places` places behind
 * the point. They are cut off, not rounded, and a '1' stands behind them when more follow: a rounding that looks at them
 * sees "above", never a false tie. A value with nothing but zeros down to `places` is given as "0". */
static inline void tt_decimal_digits(tt_decimal &x, double v, int sig, int places)
{
    uint64_t m; memcpy(&m, &v, 8);
    int e = (int)(m >> 52 & 0x7ff);
    m &= 0xFFFFFFFFFFFFFull;
    if (e) m |= 1ull << 52; else e = 1;
    e -= 1075;                                             /* |v| = m * 2^e */
    x.n = x.e10 = x.worked = 0;
    if (!m) { x.d[0] = '0'; x.n = 1; return; }
    int top;                                               /* the power of ten of the next digit */
    auto put = [&](uint32_t nine) {
        x.worked += 9; top -= 9;
        if (!x.n && !nine) return;
        char *p = x.d + x.n;
        for (int i = 8; i >= 0; i--) { p[i] = (char)('0' + nine % 10); nine /= 10; }
        int zeros = 0;
        if (!x.n) {
            while (p[zeros] == '0') zeros++;
            if (zeros) memmove(p, p + zeros, (size_t)(9 - zeros));
            x.e10 = top + 9 - zeros;
        }
        x.n += 9 - zeros;
    };
    auto spread = [&](uint32_t *w, int shift) {            /* m << shift over three words, the lowest first */
        uint64_t lo = (m & 0xffffffffu) << shift, hi = ((m >> 32) << shift) + (lo >> 32);
        w[0] = (uint32_t)lo; w[1] = (uint32_t)hi; w[2] = (uint32_t)(hi >> 32);
    };
    /* the integer part, lowest word first: every division by 10^9 gives its next nine digits from below */
    uint32_t w[36]; int count = 0;
    if (e >= 0) { memset(w, 0, (size_t)(e / 32) * 4); spread(w + e / 32, e % 32); count = e / 32 + 3; }
    else if (e > -53) { uint64_t ip = m >> -e; w[0] = (uint32_t)ip; w[1] = (uint32_t)(ip >> 32); count = 2; m &= (1ull << -e) - 1; }
    while (count && !w[count - 1]) count--;
    uint32_t nines[36]; int k = 0;
    while (count) {
        uint32_t rem = 0;
        for (int i = count - 1; i >= 0; i--) w[i] = tt_div1e9(rem, w[i], &rem);
        nines[k++] = rem;
        if (!w[count - 1]) count--;
    }
    top = 9 * k - 1;
    while (k) put(nines[--k]);
    /* the fraction, highest word first: every multiplication by 10^9 pushes its next nine digits out at the top */
    int a = 0, b = 0;
    if (e < 0 && m) {
        b = (-e + 31) / 32;
        uint32_t low[3]; spread(low, 32 * b + e);
        a = b > 3 ? b - 3 : 0;
        for (int i = a; i < b; i++) w[i] = low[b - 1 - i];
        while (!w[a]) a++;
        while (!w[b - 1]) b--;
    }
    while (a < b && (x.n ? x.n < (sig ? sig : x.e10 + 1 + places) : top >= -places)) {
        uint32_t carry = 0;
        for (int i = b - 1; i >= a; i--) { uint64_t t = (uint64_t)w[i] * 1000000000u + carry; w[i] = (uint32_t)t; carry = (uint32_t)(t >> 32); }
        if (a) { if (carry) w[--a] = carry; carry = 0; }   /* the words above a are still zero */
        put(carry);
        while (a < b && !w[a]) a++;
        while (a < b && !w[b - 1]) b--;
    }
    if (!x.n) { x.d[0] = '0'; x.n = 1; x.e10 = 0; }
    else if (a < b) x.d[x.n++] = '1';
    else while (x.n > 1 && x.d[x.n - 1] == '0') x.n--;
}
