/* crt_x87.h: the x87 state the host needs around the CRT's calls into it: libm's precision (i386), strtod's rounding */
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

/* The host's strtof, strtod and strtold round as the x87 control word says, Windows' readers do not: msvcrt.dll's round to
 * nearest whatever the program has set; ucrtbase.dll's follow MXCSR in a 64-bit program and both words in a 32-bit one, which
 * cuts where they disagree (Win11 26100, sweep250). Hold one of these around the call. No access to the program's memory
 * meanwhile: a fault there would leave the word changed. */
struct __attribute__((unused)) X87ReadRounding {
    unsigned short cw;
    bool changed;
    static unsigned word() { unsigned short w; __asm__ volatile("fnstcw %0" : "=m"(w) : : "memory"); return w >> 10 & 3u; }
    /* ucrtbase.dll's mode for the words as they are: 0 nearest, 1 down, 2 up, 3 cut */
    static unsigned ucrt()
    {
        unsigned sse = (_mm_getcsr() & _MM_ROUND_MASK) >> 13;
#ifdef __i386__
        if (sse != word()) return 3;
#endif
        return sse;
    }
    /* ucrtbase.dll's _atodbl: as recorded (sweep280) where _controlfp has set the mode; for other pairs of words, which are not
     * recorded, what the host's strtod does: in a 64-bit program MXCSR's mode if that is not "nearest", else the x87 word's */
    static unsigned host()
    {
#ifdef __x86_64__
        if (unsigned sse = (_mm_getcsr() & _MM_ROUND_MASK) >> 13) return sse;
#endif
        return word();
    }
    /* msvcrt.dll's _atodbl, _atoldbl, __STRINGTOLD and ucrtbase.dll's _atoldbl: nearest where recorded (sweep280, set by _controlfp:
     * MXCSR alone in a 64-bit program, both words alike in a 32-bit one), host()'s for every other pair of words */
    static unsigned unmoved()
    {
        unsigned x87 = word();
#ifdef __x86_64__
        return x87 ? host() : 0;
#else
        return x87 == (_mm_getcsr() & _MM_ROUND_MASK) >> 13 ? 0 : x87;
#endif
    }
    X87ReadRounding(unsigned mode)
    {
        __asm__ volatile("fnstcw %0" : "=m"(cw) : : "memory");
        changed = (cw >> 10 & 3u) != mode;
        if (__builtin_expect(!changed, 1)) return;
        unsigned short as_mode = (unsigned short)((cw & ~0xC00) | mode << 10);
        __asm__ volatile("fldcw %0" : : "m"(as_mode) : "memory");
    }
    ~X87ReadRounding() { if (__builtin_expect(changed, 0)) __asm__ volatile("fldcw %0" : : "m"(cw) : "memory"); }
};

/* msvcrt.dll reads the first digits of a number only, 20 for sscanf's %f and 19 for everything else, ucrtbase.dll 768; those behind
 * them are zeros (Win11 26100, sweep280 last_digit_that_counts.*). num: a decimal number as the host's strtod takes it */
[[gnu::noinline, gnu::cold, maybe_unused]] static void crt_cut_digits(char *num, int keep)
{
    int seen = 0;
    for (; *num && (*num | 0x20) != 'e' && (*num | 0x20) != 'x'; num++)
        if (*num >= '0' && *num <= '9' && (seen || *num != '0') && ++seen > keep) *num = '0';
}
