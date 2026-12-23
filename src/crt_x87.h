/* crt_x87.h: the x87 state the host needs around the CRT's calls into it: libm's precision (i386), strtod's rounding (x64) */
#pragma once
#include <xmmintrin.h>
#include <type_traits>

/* Windows starts i386 programs with the x87 at 53-bit precision (control word 0x27F; Direct3D sets 24 bits),
 * but the host's i386 libm computes exp, pow, cbrt, asin, hypot, j0, the float functions and more with x87
 * code that needs the full 64: at 53 bits they are hundreds of ULPs off and exp(709.78) is inf (Windows'
 * libm is SSE2 and does not depend on it). Hold one of these around the libm call, and give the result to
 * the program (matherr callbacks too) only after it is gone: the program's control word comes back with
 * the flags libm raised. Costs nothing on x64 and with the precision already at 64 bits.
 * GCC knows libm functions do not touch memory, so the "memory" clobbers alone let it move the call out
 * past either fldcw: take every argument through in() and the result through out(), e.g.
 * r = p.out(sin(p.in(x))). */
struct __attribute__((unused)) X87LibmPrecision {   /* empty on x64: no unused-variable warnings */
#ifdef __i386__
    unsigned short cw;
    X87LibmPrecision()
    {
        __asm__ volatile("fnstcw %0" : "=m"(cw) : : "memory");
        if ((cw & 0x300) != 0x300) { unsigned short full = (unsigned short)(cw | 0x300); __asm__ volatile("fldcw %0" : : "m"(full) : "memory"); }
    }
    ~X87LibmPrecision() { if ((cw & 0x300) != 0x300) __asm__ volatile("fldcw %0" : : "m"(cw) : "memory"); }
    template <class T> static T in(T v) { pin(v); return v; }
    template <class T> static T out(T v) { pin(v); return v; }
private:
    /* the value comes out of an asm ordered against the fldcw: a data dependency GCC cannot see through */
    template <class T> static void pin(T &v)
    {
        if constexpr (std::is_floating_point_v<T> && sizeof(T) <= 8) __asm__ volatile("" : "+x"(v) : : "memory");
        else __asm__ volatile("" : "+m"(v) : : "memory");
    }
#else
    template <class T> static T in(T v) { return v; }
    template <class T> static T out(T v) { return v; }
#endif
};

/* The host's strtof, strtod and strtold take the rounding mode from the x87 control word, but a 64-bit program sets it in
 * MXCSR alone (_controlfp): hold one of these around the call. With "nearest" it costs the look at MXCSR. Empty on i386,
 * where _controlfp sets both. No access to the program's memory meanwhile: a fault there would leave the word changed. */
struct __attribute__((unused)) X87RoundingOfSse {
#ifdef __x86_64__
    unsigned mode;                                           /* 0: nearest, nothing to do */
    unsigned short cw;
    static unsigned now() { return _mm_getcsr() & _MM_ROUND_MASK; }
    X87RoundingOfSse(unsigned m = now()) : mode(m)
    {
        if (__builtin_expect(!mode, 1)) return;
        __asm__ volatile("fnstcw %0" : "=m"(cw) : : "memory");
        unsigned short as_sse = (unsigned short)((cw & ~0xC00) | mode >> 3);   /* the same two bits, at 13 there and at 10 here */
        __asm__ volatile("fldcw %0" : : "m"(as_sse) : "memory");
    }
    ~X87RoundingOfSse() { if (__builtin_expect(mode != 0, 0)) __asm__ volatile("fldcw %0" : : "m"(cw) : "memory"); }
#else
    static unsigned now() { return 0; }
    X87RoundingOfSse(unsigned = 0) {}
#endif
};
