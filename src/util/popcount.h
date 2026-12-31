#pragma once
/* Inline SWAR popcount so baseline x86-64 builds (without -mpopcnt) never emit SysV libgcc
 * __popcountdi2/__popcountsi2 calls inside WINAPI leaf exports (which would spill XMM6-15). */
#include <stdint.h>

static inline unsigned tt_popcount32(uint32_t x)
{
#ifdef __POPCNT__
    return (unsigned)__builtin_popcount(x);
#else
    x -= (x >> 1) & 0x55555555u;
    x = (x & 0x33333333u) + ((x >> 2) & 0x33333333u);
    return (unsigned)((((x + (x >> 4)) & 0x0F0F0F0Fu) * 0x01010101u) >> 24);
#endif
}

static inline unsigned tt_popcount64(uint64_t x)
{
#ifdef __POPCNT__
    return (unsigned)__builtin_popcountll(x);
#elif defined(__i386__)
    return tt_popcount32((uint32_t)x) + tt_popcount32((uint32_t)(x >> 32));
#else
    x -= (x >> 1) & 0x5555555555555555ULL;
    x = (x & 0x3333333333333333ULL) + ((x >> 2) & 0x3333333333333333ULL);
    return (unsigned)((((x + (x >> 4)) & 0x0F0F0F0F0F0F0F0FULL) * 0x0101010101010101ULL) >> 56);
#endif
}
