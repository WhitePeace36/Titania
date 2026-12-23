#pragma once
/* 64-bit divisions and 96-bit products for code that runs thousands of times per frame. On i386 the compiler calls libgcc
 * for each 64-bit division (__udivdi3, 40 to 90 instructions) and has no 128-bit type. */
#include <stdint.h>

/* n / d, the remainder in *rem; d a constant */
static inline __attribute__((always_inline)) uint64_t tt_div64_32(uint64_t n, uint32_t d, uint32_t *rem)
{
#ifdef __i386__
    uint32_t hi = (uint32_t)(n >> 32), lo = (uint32_t)n, r = hi % d;
    __asm__("divl %4" : "=a"(lo), "=d"(r) : "0"(lo), "1"(r), "rm"(d) : "cc");   /* r < d: the quotient fits */
    *rem = r;
    return (uint64_t)(hi / d) << 32 | lo;
#else
    *rem = (uint32_t)(n % d);
    return n / d;
#endif
}

/* a * mul in 1/2^32 (mul: a factor in Q32.32), plus the fraction in *frac, which gets the new one */
static inline __attribute__((always_inline)) uint64_t tt_mul_q32(uint64_t a, uint64_t mul, uint32_t *frac)
{
#ifdef __SIZEOF_INT128__
    __uint128_t p = (__uint128_t)a * mul + *frac;
    *frac = (uint32_t)p;
    return (uint64_t)(p >> 32);
#else
    uint32_t al = (uint32_t)a, ah = (uint32_t)(a >> 32), ml = (uint32_t)mul, mh = (uint32_t)(mul >> 32);
    uint64_t p = (uint64_t)al * ml + *frac;
    *frac = (uint32_t)p;
    return (p >> 32) + (uint64_t)ah * ml + (uint64_t)al * mh + ((uint64_t)(ah * mh) << 32);
#endif
}
