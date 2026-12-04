/*
 * The floating-point environment of the C runtime: _controlfp(_s), _control87, __control87_2,
 * _statusfp(2), _clearfp, _fpreset, _set_controlfp and the UCRT's <fenv.h> functions, on the real
 * x87 control/status words and MXCSR (they were fakes that changed nothing and always reported
 * 0x9001F and a clear status).
 *
 * Microsoft's abstract control word: _EM_* exception masks (1 = masked) 0x8001F, rounding _RC_* 0x300,
 * precision _PC_* 0x30000 (x87 only), _IC_AFFINE 0x40000, denormal control _DN_* 0x03000000 (SSE).
 * On x64 the CRT works on MXCSR only (precision and infinity control are not supported there); on x86
 * _controlfp sets the x87 unit and SSE2 together and _control87 reports both (_EM_AMBIGUOUS when
 * they differ). Unmasked exceptions trap as on Windows (SIGFPE becomes the STATUS_FLOAT_* exception).
 */
#include "titania.h"

extern "C" void tt_crt_invalid_parameter(void);

namespace {
constexpr unsigned EM_INEXACT = 0x1, EM_UNDERFLOW = 0x2, EM_OVERFLOW = 0x4, EM_ZERODIVIDE = 0x8, EM_INVALID = 0x10, EM_DENORMAL = 0x80000;
constexpr unsigned MCW_EM = 0x8001F, MCW_RC = 0x300, MCW_PC = 0x30000, MCW_IC = 0x40000, MCW_DN = 0x03000000;
constexpr unsigned RC_DOWN = 0x100, RC_UP = 0x200, RC_CHOP = 0x300;
constexpr unsigned PC_24 = 0x20000, PC_53 = 0x10000;
constexpr unsigned IC_AFFINE = 0x40000;
constexpr unsigned DN_FLUSH = 0x01000000, DN_FLUSH_OPERANDS_SAVE_RESULTS = 0x03000000, DN_SAVE_OPERANDS_FLUSH_RESULTS = 0x02000000;
constexpr unsigned EM_AMBIGUOUS = 0x80000000;
constexpr unsigned SW_INEXACT = 0x1, SW_UNDERFLOW = 0x2, SW_OVERFLOW = 0x4, SW_ZERODIVIDE = 0x8, SW_INVALID = 0x10, SW_DENORMAL = 0x80000;

unsigned get_mxcsr() { unsigned v; __asm__ __volatile__("stmxcsr %0" : "=m"(v)); return v; }
void set_mxcsr(unsigned v) { __asm__ __volatile__("ldmxcsr %0" : : "m"(v)); }
/* the x87 and SSE exception bits share an order: invalid, denormal, zero divide, overflow, underflow, precision */
unsigned ms_em_from_hw(unsigned m /* 6 mask bits, invalid first */)
{
    unsigned r = 0;
    if (m & 0x01) r |= EM_INVALID; if (m & 0x02) r |= EM_DENORMAL; if (m & 0x04) r |= EM_ZERODIVIDE;
    if (m & 0x08) r |= EM_OVERFLOW; if (m & 0x10) r |= EM_UNDERFLOW; if (m & 0x20) r |= EM_INEXACT;
    return r;
}
unsigned hw_from_ms_em(unsigned w)
{
    unsigned m = 0;
    if (w & EM_INVALID) m |= 0x01; if (w & EM_DENORMAL) m |= 0x02; if (w & EM_ZERODIVIDE) m |= 0x04;
    if (w & EM_OVERFLOW) m |= 0x08; if (w & EM_UNDERFLOW) m |= 0x10; if (w & EM_INEXACT) m |= 0x20;
    return m;
}
unsigned ms_sw_from_hw(unsigned f) { unsigned em = ms_em_from_hw(f); return em; }   /* _SW_* use the _EM_* values */
unsigned hw_rc_to_ms(unsigned rc) { return rc == 1 ? RC_DOWN : rc == 2 ? RC_UP : rc == 3 ? RC_CHOP : 0; }
unsigned ms_rc_to_hw(unsigned w) { unsigned rc = w & MCW_RC; return rc == RC_DOWN ? 1 : rc == RC_UP ? 2 : rc == RC_CHOP ? 3 : 0; }

unsigned sse_to_ms(unsigned x)
{
    unsigned w = ms_em_from_hw((x >> 7) & 0x3f) | hw_rc_to_ms((x >> 13) & 3);
    bool ftz = x & 0x8000, daz = x & 0x40;
    if (ftz && daz) w |= DN_FLUSH; else if (daz) w |= DN_FLUSH_OPERANDS_SAVE_RESULTS; else if (ftz) w |= DN_SAVE_OPERANDS_FLUSH_RESULTS;
    return w;
}
unsigned ms_to_sse(unsigned w, unsigned x)
{
    x &= ~(0x3fu << 7) & ~(3u << 13) & ~0x8040u;
    x |= hw_from_ms_em(w) << 7 | ms_rc_to_hw(w) << 13;
    unsigned dn = w & MCW_DN;
    if (dn == DN_FLUSH) x |= 0x8040; else if (dn == DN_FLUSH_OPERANDS_SAVE_RESULTS) x |= 0x40; else if (dn == DN_SAVE_OPERANDS_FLUSH_RESULTS) x |= 0x8000;
    return x;
}
#ifndef __x86_64__
unsigned short get_x87_cw() { unsigned short v; __asm__ __volatile__("fnstcw %0" : "=m"(v)); return v; }
void set_x87_cw(unsigned short v) { __asm__ __volatile__("fldcw %0" : : "m"(v)); }
unsigned short get_x87_sw() { unsigned short v; __asm__ __volatile__("fnstsw %0" : "=m"(v)); return v; }
unsigned x87_to_ms(unsigned short cw)
{
    unsigned w = ms_em_from_hw(cw & 0x3f) | hw_rc_to_ms((cw >> 10) & 3);
    unsigned pc = (cw >> 8) & 3;
    w |= pc == 0 ? PC_24 : pc == 2 ? PC_53 : 0;
    if (cw & 0x1000) w |= IC_AFFINE;
    return w;
}
unsigned short ms_to_x87(unsigned w, unsigned short cw)
{
    cw &= ~0x1f3f;
    cw |= (unsigned short)(hw_from_ms_em(w) | ms_rc_to_hw(w) << 10);
    unsigned pc = w & MCW_PC;
    cw |= (unsigned short)((pc == PC_24 ? 0 : pc == PC_53 ? 2 : 3) << 8);
    if (w & IC_AFFINE) cw |= 0x1000;
    return cw;
}
#endif

/* __control87_2's core: change the masked bits of the x87 word and/or the SSE word */
void control_both(unsigned nw, unsigned mask, unsigned *x87, unsigned *sse)
{
#ifndef __x86_64__
    if (x87) {
        unsigned short cw = get_x87_cw();
        unsigned cur = x87_to_ms(cw);
        if (mask) { cur = (cur & ~mask) | (nw & mask); set_x87_cw(ms_to_x87(cur, cw)); cur = x87_to_ms(get_x87_cw()); }
        *x87 = cur;
    }
#else
    (void)x87;
#endif
    if (sse) {
        unsigned x = get_mxcsr();
        unsigned cur = sse_to_ms(x);
        unsigned m = mask & ~(MCW_PC | MCW_IC);   /* SSE has neither */
        if (m) { cur = (cur & ~m) | (nw & m); set_mxcsr(ms_to_sse(cur, x)); cur = sse_to_ms(get_mxcsr()); }
        *sse = cur;
    }
}
unsigned control87(unsigned nw, unsigned mask)
{
#ifdef __x86_64__
    unsigned s;
    control_both(nw, mask & ~(MCW_PC | MCW_IC), nullptr, &s);
    return s;
#else
    unsigned x, s;
    control_both(nw, mask, &x, &s);
    /* the SSE word has no precision/infinity bits; differing masks/rounding are ambiguous */
    if ((x & (MCW_EM | MCW_RC)) != (s & (MCW_EM | MCW_RC))) x |= EM_AMBIGUOUS;
    return x | (s & MCW_DN);
#endif
}
unsigned status_hw(unsigned *x87, unsigned *sse)
{
    unsigned s = get_mxcsr() & 0x3f;
    if (sse) *sse = ms_sw_from_hw(s);
#ifndef __x86_64__
    unsigned x = get_x87_sw() & 0x3f;
    if (x87) *x87 = ms_sw_from_hw(x);
    return ms_sw_from_hw(s | x);
#else
    if (x87) *x87 = 0;
    return ms_sw_from_hw(s);
#endif
}
void clear_hw()
{
    set_mxcsr(get_mxcsr() & ~0x3fu);
#ifndef __x86_64__
    __asm__ __volatile__("fnclex");
#endif
}
} /* namespace */

/* _control87: everything, denormal-exception mask included */
static CDECL unsigned tt__control87(unsigned nw, unsigned mask) { return control87(nw, mask); }
/* _controlfp: as _control87 without the denormal-exception mask */
static CDECL unsigned tt__controlfp(unsigned nw, unsigned mask) { return control87(nw, mask & ~EM_DENORMAL); }
static CDECL void tt__set_controlfp(unsigned nw, unsigned mask) { control87(nw, mask & ~EM_DENORMAL); }
/* _controlfp_s: invalid bits in the mask (and precision/infinity control on x64) are an invalid
 * parameter; *cur gets the word in any case */
static CDECL int tt__controlfp_s(unsigned *cur, unsigned nw, unsigned mask)
{
    unsigned valid = MCW_EM | MCW_RC | MCW_DN | (TT_64 ? 0 : MCW_PC | MCW_IC);
    if (mask & ~valid & ~EM_DENORMAL) {
        if (cur) *cur = tt__controlfp(0, 0);
        tt_crt_invalid_parameter();
        *((int *(CDECL *)(void))tt_builtin_lookup("msvcrt", "_errno"))() = 22;
        return 22;
    }
    unsigned v = tt__controlfp(nw, mask);
    if (cur) *cur = v;
    return 0;
}
#ifndef __x86_64__
/* __control87_2 (x86): the x87 and SSE2 words separately; either pointer may be NULL */
static CDECL int tt___control87_2(unsigned nw, unsigned mask, unsigned *x87, unsigned *sse)
{
    control_both(nw, mask, x87, sse);
    return 1;
}
#endif
static CDECL unsigned tt__statusfp(void) { return status_hw(nullptr, nullptr); }
#ifndef __x86_64__
static CDECL void tt__statusfp2(unsigned *x87, unsigned *sse) { status_hw(x87, sse); }
#endif
static CDECL unsigned tt__clearfp(void) { unsigned s = status_hw(nullptr, nullptr); clear_hw(); return s; }
/* _fpreset: the state a Windows thread starts in (x87: all masked, 53-bit precision, 0x27F; MXCSR 0x1F80) */
static CDECL void tt__fpreset(void)
{
#ifndef __x86_64__
    __asm__ __volatile__("fninit");
    set_x87_cw(0x27f);
#endif
    set_mxcsr(0x1f80);
}

/* ---- the UCRT's <fenv.h>: FE_* use the _SW_/_RC_ values; fenv_t is { control, status } ---- */
struct ms_fenv { unsigned long ctl, stat; };
static const unsigned FE_ALL = SW_INEXACT | SW_UNDERFLOW | SW_OVERFLOW | SW_ZERODIVIDE | SW_INVALID;
static CDECL int tt_fegetround(void) { return (int)(tt__controlfp(0, 0) & MCW_RC); }
static CDECL int tt_fesetround(int r) { if ((unsigned)r & ~MCW_RC) return 1; tt__controlfp((unsigned)r, MCW_RC); return 0; }
static CDECL int tt_fegetenv(ms_fenv *e) { if (!e) return 1; e->ctl = tt__controlfp(0, 0); e->stat = tt__statusfp(); return 0; }
static CDECL int tt_fesetenv(const ms_fenv *e)
{
    if (!e) return 1;
    tt__controlfp((unsigned)e->ctl, MCW_EM | MCW_RC | MCW_DN);
    clear_hw();
    unsigned s = (unsigned)e->stat & FE_ALL;
    if (s) {   /* set the flags without trapping: MXCSR flags are plain bits */
        set_mxcsr(get_mxcsr() | hw_from_ms_em(s));
    }
    return 0;
}
static CDECL int tt_fetestexcept(int ex) { return (int)(tt__statusfp() & (unsigned)ex & FE_ALL); }
static CDECL int tt_feclearexcept(int ex)
{
    unsigned m = hw_from_ms_em((unsigned)ex & FE_ALL);
    set_mxcsr(get_mxcsr() & ~m);
#ifndef __x86_64__
    struct { unsigned short cw, r0, sw, r1, tw, r2; unsigned ip, cs, dp, ds; } env;
    __asm__ __volatile__("fnstenv %0" : "=m"(env));
    env.sw &= (unsigned short)~m;
    __asm__ __volatile__("fldenv %0" : : "m"(env));
#endif
    return 0;
}
static CDECL int tt_fegetexceptflag(unsigned long *f, int ex) { if (!f) return 1; *f = tt__statusfp() & (unsigned)ex & FE_ALL; return 0; }
static CDECL int tt_fesetexceptflag(const unsigned long *f, int ex)
{
    if (!f) return 1;
    unsigned want = (unsigned)*f & (unsigned)ex & FE_ALL;
    tt_feclearexcept(ex);
    set_mxcsr(get_mxcsr() | hw_from_ms_em(want));
    return 0;
}
/* feraiseexcept: an operation that raises each, so unmasked ones trap as on Windows */
static CDECL int tt_feraiseexcept(int ex)
{
    volatile double zero = 0.0, one = 1.0, big = 1e308, tiny = 1e-308, r;
    if (ex & (int)SW_INVALID) r = zero / zero;
    if (ex & (int)SW_ZERODIVIDE) r = one / zero;
    if (ex & (int)SW_OVERFLOW) r = big * big;
    if (ex & (int)SW_UNDERFLOW) r = tiny * tiny;
    if (ex & (int)SW_INEXACT) r = one / 3.0;
    (void)r;
    return 0;
}
static CDECL int tt_feholdexcept(ms_fenv *e)
{
    if (tt_fegetenv(e)) return 1;
    clear_hw();
    tt__controlfp(MCW_EM & ~EM_DENORMAL, MCW_EM & ~EM_DENORMAL);   /* non-stop: everything masked */
    return 0;
}
static CDECL int tt_feupdateenv(const ms_fenv *e)
{
    unsigned raised = tt__statusfp() & FE_ALL;
    if (tt_fesetenv(e)) return 1;
    return tt_feraiseexcept((int)raised);
}

/* _except1 (msvcr120, the UCRT): the error path of MSVC's math helpers. `fpe` names the exception(s) the operation
 * hit (1 overflow, 2 underflow, 4 zero divide, 8 invalid, 0x10 inexact, which may come with the first three); `cw` is
 * the caller's control word, x87 layout on x86 and MXCSR on x64. Masked in `cw`: the status flag is set and an
 * overflow/underflow result becomes infinity/zero of its sign; unmasked: the STATUS_FLOAT_* exception is raised with
 * the operation code as its argument. Then `cw` becomes the control word and the (adjusted) result is returned. */
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
static CDECL double tt__except1(DWORD fpe, int op, double arg, double res, DWORD cw, void *unk)
{
    (void)arg; (void)unk;
#ifdef __x86_64__
    cw = ((cw >> 7) & 0x3f) | ((cw >> 3) & 0xc00);   /* MXCSR masks and rounding into the x87 positions */
#endif
    unsigned raise = 0; DWORD code = 0;
    if (fpe & 0x1) {
        if ((fpe == 0x1 && (cw & 0x8)) || (fpe == 0x11 && (cw & 0x28))) { raise = SW_OVERFLOW | (fpe & 0x10 ? SW_INEXACT : 0); res = __builtin_signbit(res) ? -__builtin_inf() : __builtin_inf(); }
        else code = 0xC0000091;   /* STATUS_FLOAT_OVERFLOW */
    } else if (fpe & 0x2) {
        if ((fpe == 0x2 && (cw & 0x10)) || (fpe == 0x12 && (cw & 0x30))) { raise = SW_UNDERFLOW | (fpe & 0x10 ? SW_INEXACT : 0); res = __builtin_signbit(res) ? -0.0 : 0.0; }
        else code = 0xC0000093;   /* STATUS_FLOAT_UNDERFLOW */
    } else if (fpe & 0x4) {
        if ((fpe == 0x4 && (cw & 0x4)) || (fpe == 0x14 && (cw & 0x24))) raise = SW_ZERODIVIDE | (fpe & 0x10 ? SW_INEXACT : 0);
        else code = 0xC000008E;   /* STATUS_FLOAT_DIVIDE_BY_ZERO */
    } else if (fpe & 0x8) {
        if (fpe == 0x8 && (cw & 0x1)) raise = SW_INVALID;
        else code = 0xC0000090;   /* STATUS_FLOAT_INVALID_OPERATION */
    } else if (fpe & 0x10) {
        if (fpe == 0x10 && (cw & 0x20)) raise = SW_INEXACT;
        else code = 0xC000008F;   /* STATUS_FLOAT_INEXACT_RESULT */
    }
    /* the flags directly: an operation that produced them would trap on the current, maybe unmasked, word */
    if (!code && raise) set_mxcsr(get_mxcsr() | hw_from_ms_em(raise));
    if (code) { WORD operation = (WORD)(op << 5); ULONG_PTR a = (ULONG_PTR)&operation; tt_RaiseException(code, 0, 1, &a); }
    unsigned rc = (cw >> 10) & 3, pc = cw & 0x300;
    unsigned w = ms_em_from_hw(cw & 0x3f) | hw_rc_to_ms(rc) | (pc == 0 ? PC_24 : pc == 0x200 ? PC_53 : 0) | (cw & 0x1000 ? IC_AFFINE : 0);
    control87(w, MCW_EM | MCW_RC | MCW_PC | MCW_IC);
    return res;
}
TT_EXPORTS("ucrtbase", ucrt_fenv, TT_X(_except1))

TT_EXPORTS("msvcrt", crt_fenv,
    TT_X(_control87), TT_X(_controlfp), TT_X(_set_controlfp), TT_X(_controlfp_s), TT_X(_statusfp), TT_X(_clearfp), TT_X(_fpreset),
    TT_X(fegetround), TT_X(fesetround), TT_X(fegetenv), TT_X(fesetenv), TT_X(fetestexcept), TT_X(feclearexcept), TT_X(fegetexceptflag),
    TT_X(fesetexceptflag), TT_X(feraiseexcept), TT_X(feholdexcept), TT_X(feupdateenv)
#ifndef __x86_64__
    , TT_X(__control87_2), TT_X(_statusfp2)
#endif
)
