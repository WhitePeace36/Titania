/* crt_x87.h: the x87 state the host needs around the CRT's calls into it: libm's precision (i386), strtod's rounding */
#pragma once
#include <xmmintrin.h>
#include "util/fp_mask.h"
#include <type_traits>
#include <limits>
#include <math.h>
#include <stdlib.h>

/* Windows starts i386 programs with the x87 at 53-bit precision (control word 0x27F; Direct3D sets 24 bits),
 * but the host's i386 libm computes exp, pow, cbrt, asin, hypot, j0, the float functions and more with x87
 * code that needs the full 64: at 53 bits they are hundreds of ULPs off and exp(709.78) is inf (Windows'
 * libm is SSE2 and does not depend on it). Hold one of these around the libm call, and give the result to
 * the program (matherr callbacks too) only after it is gone: the program's control word comes back with
 * the flags libm raised. Costs nothing on x64 and with the precision already at 64 bits.
 * GCC knows libm functions do not touch memory, so the "memory" clobbers alone let it move the call out
 * past either fldcw: take every argument through in() and the result through out(), e.g.
 * r = p.out(sin(p.in(x))).
 * The exceptions the program has unmasked are raised at the end, under its own control word: an x87 instruction that raises one leaves
 * no result, so a handler that masks it and goes on would get garbage. One of an SSE instruction comes from the middle (seh32.cpp
 * gives it to the program), and the handler may leave: tt_x87_libm_word is the program's control word for that, 0 outside. */
#ifdef __i386__
extern __thread unsigned short tt_x87_libm_word;   /* seh32.cpp */
#endif
struct __attribute__((unused)) X87LibmPrecision {   /* empty on x64: no unused-variable warnings */
#ifdef __i386__
    unsigned short cw;
    X87LibmPrecision()
    {
        __asm__ volatile("fnstcw %0" : "=m"(cw) : : "memory");
        if ((cw & 0x33f) != 0x33f) { unsigned short full = (unsigned short)(cw | 0x33f); tt_x87_libm_word = cw | 0x40; __asm__ volatile("fldcw %0" : : "m"(full) : "memory"); }
    }
    ~X87LibmPrecision() { if ((cw & 0x33f) != 0x33f) { tt_x87_libm_word = 0; __asm__ volatile("fldcw %0\n\tfwait" : : "m"(cw) : "memory"); } }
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

struct x87_words {
    unsigned mxcsr = _mm_getcsr();
    unsigned short cw;
    [[gnu::always_inline]] x87_words() { __asm__ volatile("fnstcw %0" : "=m"(cw) : : "memory"); }
    /* ucrtbase.dll's mode for these words: 0 nearest, 1 down, 2 up, 3 cut */
    unsigned ucrt() const
    {
        unsigned sse = (mxcsr & _MM_ROUND_MASK) >> 13;
#ifdef __i386__
        if (sse != (cw >> 10 & 3u)) return 3;
#endif
        return sse;
    }
    /* that mode with all masked needs other words; if not, the call may read the program's memory */
    bool other(unsigned mode) const { return ((cw ^ (mode << 10 | 0x3f)) & 0xc3f) | (~mxcsr & 0x1f80); }
};
/* The host's strtof, strtod and strtold round as the x87 control word says, Windows' readers do not: msvcrt.dll's round to
 * nearest whatever the program has set, as ucrtbase.dll's _atoldbl does; ucrtbase.dll's others follow MXCSR in a 64-bit program and
 * both words in a 32-bit one, which cuts where they disagree (Win11 26100, sweep250; every pair of words: sweep315). Hold one of
 * these around the call. No access to the program's memory meanwhile: a fault there would leave the word changed.
 * The program's unmasked exceptions are masked meanwhile (bug: atof("1e400") ended a Delphi program). */
struct __attribute__((unused)) X87ReadRounding {
    const x87_words was;
    const bool other;
    static unsigned ucrt() { return x87_words().ucrt(); }
    [[gnu::always_inline]] X87ReadRounding(unsigned mode, x87_words now = {}) : was(now), other(now.other(mode)) { if (__builtin_expect(other, 0)) enter(mode); }
    [[gnu::always_inline]] ~X87ReadRounding()
    {
        if (__builtin_expect(other, 0)) leave();
        else if (_mm_getcsr() != was.mxcsr) _mm_setcsr(was.mxcsr);
    }
    X87ReadRounding(const X87ReadRounding &) = delete;
private:
    fenv_t env;
    [[gnu::noinline, gnu::cold]] void enter(unsigned mode)
    {
        feholdexcept(&env);
        unsigned short w = (unsigned short)((was.cw & ~0xC00) | 0x3f | mode << 10);
        __asm__ volatile("fldcw %0" : : "m"(w) : "memory");
    }
    [[gnu::noinline, gnu::cold]] void leave() { fesetenv(&env); }
};

/* The host said ERANGE for num and gave r: what Windows gives in that rounding mode (Win11 26100, sweep315 read.*). Too large is
 * infinity in every mode (the host: the largest value where it rounds down). What is far below the smallest denormal is 0, also
 * where the mode rounds away from 0: the UCRT's source shifts its digits, one bit more than T has, out of 64 bits. To nearest that
 * is half the smallest denormal; asked here, because the host rounds such a result by MXCSR. (Not "v <= low": strtold rounds a
 * text just above the half to the half, and for the half itself the host gives 0.) */
template <class T> [[gnu::noinline, gnu::cold, maybe_unused]] static T crt_out_of_range(T r, const char *num, unsigned mode)
{
    tt_fp_mask mask;
    r = mask.pin(r);
    if (r > 1 || r < -1) return copysign(std::numeric_limits<T>::infinity(), r);
    if constexpr (sizeof(T) <= 8) {
        constexpr T least = std::numeric_limits<T>::denorm_min();
        if (r != least && r != -least) return r;
        long double v = fabsl(strtold(num, nullptr)), low = mode ? ldexpl(least, std::numeric_limits<T>::digits - 63) : (long double)least / 2;
        if (v < low) return copysign((T)0, r);
    }
    return r;
}

/* msvcrt.dll reads the first digits of a number only, 20 for sscanf's %f and 19 for everything else, ucrtbase.dll 768; those behind
 * them are zeros (Win11 26100, sweep280 last_digit_that_counts.*). num: a decimal number as the host's strtod takes it */
[[gnu::noinline, gnu::cold, maybe_unused]] static void crt_cut_digits(char *num, int keep)
{
    int seen = 0;
    for (; *num && (*num | 0x20) != 'e' && (*num | 0x20) != 'x'; num++)
        if (*num >= '0' && *num <= '9' && (seen || *num != '0') && ++seen > keep) *num = '0';
}
