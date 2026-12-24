#pragma once
/* A program may have floating-point exceptions unmasked (every Delphi program does: x87 word 1332h), and the host's strtod, geometry
 * or conversions raise some on purpose: the program was ended by "signal 8 in host code". Hold one of these around host code whose
 * exceptions are not the program's business: all are masked meanwhile, and the control words and sticky flags are back afterwards
 * (with nothing unmasked: MXCSR's; the x87 status word keeps what the host left in it). No call of the program inside: it would run
 * with the wrong words, and a handler that leaves would keep them. Not for the CRT's math functions, whose exceptions the program
 * gets (tt_program_fault, seh_diag.h).
 * GCC moves calculations over this freely (not calls): what is compared or computed inside goes in and out through pin(). */
#include <fenv.h>
#include <xmmintrin.h>

struct __attribute__((unused)) tt_fp_mask {
    unsigned mxcsr = _mm_getcsr();
    unsigned short cw;
    bool held;
    [[gnu::always_inline]] tt_fp_mask()
    {
        __asm__ volatile("fnstcw %0" : "=m"(cw) : : "memory");
        held = (~(cw & mxcsr >> 7) & 0x3f) != 0;
        if (__builtin_expect(held, 0)) hold();
    }
    [[gnu::always_inline]] ~tt_fp_mask()
    {
        if (__builtin_expect(held, 0)) release();
        else if (_mm_getcsr() != mxcsr) _mm_setcsr(mxcsr);
    }
    tt_fp_mask(const tt_fp_mask &) = delete;
    template <class T> static T pin(T v) { __asm__ volatile("" : "+m"(v) : : "memory"); return v; }
private:
    fenv_t env;
    [[gnu::noinline, gnu::cold]] void hold() { feholdexcept(&env); }
    [[gnu::noinline, gnu::cold]] void release() { fesetenv(&env); }
};
