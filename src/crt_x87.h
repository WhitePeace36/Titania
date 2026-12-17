/* crt_x87.h: runs the CRT's calls into the host libm at the x87 precision that libm is written for (i386) */
#pragma once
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
