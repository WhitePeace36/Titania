/*
 * trap_oracle.c - Blueprint #4: hardware trap / SEH / VEH / CONTEXT / unwind differential oracle.
 *
 * Pairs with trap_x64.asm (ml64) or trap_x86.asm (ml); build with build_msvc.cmd. Output is
 * oracle-TSV v2 (`<case-key>\t<status>\t<ret>\t<err>\t<detail>`), normalised inside the oracle:
 * code addresses relative to the case's trap label (`lbl+N`), stack relative to the rsp/esp right
 * before the trap (`+N`), the test page as `pg+N`, other pointers as `exe+rva` / `<module>!`.
 *
 *   trap.<case>.veh[N]  every exception the VEH saw: code, flags, address, parameters, ContextFlags,
 *                       pc, sp, EFlags & 0x40DD5, MXCSR, Dr6/Dr7, segments, and each seeded GPR/xmm
 *                       compared with its seed (`gpr==` when all match, else `reg:value`)
 *   trap.<case>.cont    registers at the continuation label after EXCEPTION_CONTINUE_EXECUTION
 *   trap.<case>.seh     the same trap seen by an __except filter (MSVC builds only)
 *   raise.* veh.* seh.* RaiseException parameter clamping/flags, VEH/VCH order, noncontinuable
 *   unw.<fn>.<off>      RtlVirtualUnwind from every byte offset on a tagged fake stack (x64)
 *   unwlive.<fn>.<off>  RtlVirtualUnwind at every single-stepped instruction of a live call (x64)
 *   ftab.*              RtlAddFunctionTable/RtlDeleteFunctionTable with chained unwind info (x64)
 *   child.<case>.*      fatal cases in a child (`--case NAME`): exit code plus the child's rows
 *
 * Static imports: kernel32 + CRT only. Single-threaded; no randomness (seed=0).
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <fcntl.h>
#include <io.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <xmmintrin.h>

#ifdef _WIN64
#define ARCH "x64"
#define NGPR 16
#define NXMM 16
#define PC(c) ((c)->Rip)
#define SP(c) ((c)->Rsp)
#define FXAREA(c) ((unsigned char *)&(c)->FltSave)
#define XMM_FLAG CONTEXT_FLOATING_POINT
#define VOL_GPR 0x0F07u /* rax rcx rdx r8-r11 */
#define VOL_XMM 0x003Fu /* xmm0-5 */
static const char *const gpr_name[NGPR] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                            "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15" };
static const unsigned short gpr_off[NGPR] = {
    offsetof(CONTEXT, Rax), offsetof(CONTEXT, Rcx), offsetof(CONTEXT, Rdx), offsetof(CONTEXT, Rbx),
    offsetof(CONTEXT, Rsp), offsetof(CONTEXT, Rbp), offsetof(CONTEXT, Rsi), offsetof(CONTEXT, Rdi),
    offsetof(CONTEXT, R8),  offsetof(CONTEXT, R9),  offsetof(CONTEXT, R10), offsetof(CONTEXT, R11),
    offsetof(CONTEXT, R12), offsetof(CONTEXT, R13), offsetof(CONTEXT, R14), offsetof(CONTEXT, R15)
};
#else
#define ARCH "x86"
#define NGPR 8
#define NXMM 8
#define PC(c) ((c)->Eip)
#define SP(c) ((c)->Esp)
#define FXAREA(c) ((unsigned char *)(c)->ExtendedRegisters)
#define XMM_FLAG CONTEXT_EXTENDED_REGISTERS
#define VOL_GPR 0x0007u /* eax ecx edx */
#define VOL_XMM 0x00FFu
static const char *const gpr_name[NGPR] = { "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi" };
static const unsigned short gpr_off[NGPR] = {
    offsetof(CONTEXT, Eax), offsetof(CONTEXT, Ecx), offsetof(CONTEXT, Edx), offsetof(CONTEXT, Ebx),
    offsetof(CONTEXT, Esp), offsetof(CONTEXT, Ebp), offsetof(CONTEXT, Esi), offsetof(CONTEXT, Edi)
};
#endif
#define R_SP 4
#define R_SI 6
#define EF_MASK 0x40DD5u /* CF PF AF ZF SF TF DF OF AC */
#define EF_TF 0x100u
#define SEED_FLAGS 0x293u  /* CF AF SF + IF + reserved bit 1 */
#define SEED_MXCSR 0x1F80u
#define CODE_RAISE 0xE0007001u
#define CODE_ORDER 0xE0007002u
#define CODE_NCVEH 0xE0007003u
#define CODE_NCSEH 0xE0007004u
#define CODE_VCHSEH 0xE0007005u
#define MAXREC 4

/* Shared with the asm; field offsets are the B_* constants there. */
struct trap_blk_s {
    uint64_t seed[16];
    uint64_t out[16];
    unsigned char xseed[16][16];
    unsigned char xout[16][16];
    uint64_t pre, frame, oflags, fn, sflags;
    uint32_t omxcsr, smxcsr, cmxcsr, pad;
};
_Static_assert(offsetof(struct trap_blk_s, out) == 0x080, "B_OUT");
_Static_assert(offsetof(struct trap_blk_s, xseed) == 0x100, "B_XSEED");
_Static_assert(offsetof(struct trap_blk_s, xout) == 0x200, "B_XOUT");
_Static_assert(offsetof(struct trap_blk_s, pre) == 0x300, "B_PRE");
_Static_assert(offsetof(struct trap_blk_s, frame) == 0x308, "B_FRAME");
_Static_assert(offsetof(struct trap_blk_s, oflags) == 0x310, "B_OFLAGS");
_Static_assert(offsetof(struct trap_blk_s, fn) == 0x318, "B_FN");
_Static_assert(offsetof(struct trap_blk_s, sflags) == 0x320, "B_SFLAGS");
_Static_assert(offsetof(struct trap_blk_s, omxcsr) == 0x328, "B_OMXCSR");
_Static_assert(offsetof(struct trap_blk_s, smxcsr) == 0x32C, "B_SMXCSR");
_Static_assert(offsetof(struct trap_blk_s, cmxcsr) == 0x330, "B_CMXCSR");
struct trap_blk_s trap_blk;

/* Code labels are declared as data so references never go through an incremental-link thunk. */
#define TRAP_SYMS(n) \
    extern void trap_##n(void); \
    extern const unsigned char trap_##n##_ip[], trap_##n##_cont[];
TRAP_SYMS(av_read) TRAP_SYMS(av_write) TRAP_SYMS(av_exec) TRAP_SYMS(guard_read)
TRAP_SYMS(guard_write) TRAP_SYMS(ud2) TRAP_SYMS(int3) TRAP_SYMS(int3_cd) TRAP_SYMS(div0)
TRAP_SYMS(int_min_div) TRAP_SYMS(hlt) TRAP_SYMS(cli) TRAP_SYMS(sse_xm) TRAP_SYMS(tf_step)
TRAP_SYMS(ctx_restore) TRAP_SYMS(capture) TRAP_SYMS(fastfail)
#ifdef _WIN64
TRAP_SYMS(unwlive)
extern const unsigned char unw_handler_at[], unw_small_at[], unw_large_at[], unw_frame_at[],
    unw_xmm_at[], unw_huge_at[], unw_mframe_at[], unw_mframe_code_at[];
#endif

enum { K_PLAIN, K_GUARD, K_TF, K_CTXMOD, K_CAPTURE, K_DIV0, K_INTMIN, K_SSE, K_UNWLIVE, K_CHILD };
enum { P_NONE, P_NOACCESS, P_READONLY, P_EXEC, P_GUARD };

typedef struct {
    const char *name;
    void (*fn)(void);
    const unsigned char *ip, *cont;
    unsigned char kind, page, seh;
    unsigned short poff; /* page offset loaded into rsi/esi */
} tcase;

#define TC(n, kind, page, poff, seh) { #n, trap_##n, trap_##n##_ip, trap_##n##_cont, kind, page, seh, poff }
static const tcase cases[] = {
    TC(av_read, K_PLAIN, P_NOACCESS, 0x10, 1),
    TC(av_write, K_PLAIN, P_READONLY, 0x18, 1),
    TC(av_exec, K_PLAIN, P_EXEC, 0, 1),
    TC(guard_read, K_GUARD, P_GUARD, 0x20, 1),
    TC(guard_write, K_GUARD, P_GUARD, 0x28, 1),
    TC(ud2, K_PLAIN, P_NONE, 0, 1),
    TC(int3, K_PLAIN, P_NONE, 0, 1),
    TC(int3_cd, K_PLAIN, P_NONE, 0, 1),
    TC(div0, K_DIV0, P_NONE, 0, 1),
    TC(int_min_div, K_INTMIN, P_NONE, 0, 1),
    TC(hlt, K_PLAIN, P_NONE, 0, 1),
    TC(cli, K_PLAIN, P_NONE, 0, 1),
    TC(sse_xm, K_SSE, P_NONE, 0, 1),
    TC(tf_step, K_TF, P_NONE, 0, 0),
    TC(ctx_restore, K_CTXMOD, P_NONE, 0, 0),
    TC(capture, K_CAPTURE, P_NONE, 0, 0),
#ifdef _WIN64
    TC(unwlive, K_UNWLIVE, P_NONE, 0, 0),
#endif
    TC(fastfail, K_CHILD, P_NONE, 0, 0),
};
#define NCASES (sizeof(cases) / sizeof(cases[0]))

enum { M_VEH, M_SEH, M_RAISE };
static struct {
    CONTEXT ctx[MAXREC]; /* first MAXREC exceptions of the current run, as the VEH saw them */
    CONTEXT fctx;        /* what the __except filter saw */
    CONTEXT cap;         /* RtlCaptureContext target */
    EXCEPTION_RECORD rec[MAXREC];
    const tcase *c;
    int mode;
    volatile LONG armed;
    DWORD tid, fcode;
    unsigned n, nrec, fhit;
    uint64_t lbl, cont, page, pre, tf_img;
} g;

static uint64_t gseed(int i)
{
#ifdef _WIN64
    return 0x8000A5A55A5A0000ull | ((uint64_t)i << 48) | (uint64_t)(i * 0x11);
#else
    return 0x80A50000u | (uint32_t)(i << 8) | (uint32_t)(i * 0x11);
#endif
}

/* value ctx_restore writes into GPR i (pointer-sized) */
static uint64_t gmod(int i)
{
    return (ULONG_PTR)~gseed(i);
}

static uint64_t ctx_gpr(const CONTEXT *c, int i)
{
    const unsigned char *p = (const unsigned char *)c + gpr_off[i];
    ULONG_PTR v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static void ctx_set_gpr(CONTEXT *c, int i, uint64_t v)
{
    ULONG_PTR w = (ULONG_PTR)v;
    memcpy((unsigned char *)c + gpr_off[i], &w, sizeof(w));
}

static int ctx_has_xmm(const CONTEXT *c)
{
    return (c->ContextFlags & XMM_FLAG) == XMM_FLAG;
}

/* ---- output ---- */

static char D[4096];
static size_t DL;

static void ap(const char *fmt, ...)
{
    va_list va;
    int n;
    if (DL >= sizeof(D) - 1)
        return;
    va_start(va, fmt);
    n = vsnprintf(D + DL, sizeof(D) - DL, fmt, va);
    va_end(va);
    if (n > 0)
        DL = (DL + (size_t)n < sizeof(D)) ? DL + (size_t)n : sizeof(D) - 1;
}

static void row(const char *key, const char *status, const char *ret, const char *err)
{
    printf("%s\t%s\t%s\t%s\t%s\n", key, status, ret, err, DL ? D + (D[0] == ' ') : "-");
    DL = 0;
    D[0] = 0;
}

static char nvb[16][64];
static unsigned nvi;

static char *nvbuf(void)
{
    return nvb[nvi++ & 15];
}

static const char *rel(const char *tag, int64_t d)
{
    char *b = nvbuf();
    sprintf(b, "%s%s0x%" PRIx64, tag, d < 0 ? "-" : "+", (uint64_t)(d < 0 ? -d : d));
    return b;
}

/* Normalises a value that may be a pointer (see the header comment). */
static const char *nv(uint64_t v)
{
    char *b;
    HMODULE h;
    MEMORY_BASIC_INFORMATION mbi;
    if (!v)
        return "0";
    if (g.page && v - g.page < 0x1000)
        return rel("pg", (int64_t)(v - g.page));
    if (g.lbl && v + 0x1000 - g.lbl < 0x2000)
        return rel("lbl", (int64_t)(v - g.lbl));
    if (g.pre && v + 0x1000 - g.pre < 0x2000)
        return rel("stk", (int64_t)(v - g.pre));
    b = nvbuf();
    if (v < 0x10000) {
        sprintf(b, "0x%" PRIx64, v);
        return b;
    }
    if ((ULONG_PTR)v == v &&
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCWSTR)(ULONG_PTR)v, &h)) {
        char path[MAX_PATH], *base, *p;
        if (h == GetModuleHandleW(NULL))
            return rel("exe", (int64_t)(v - (ULONG_PTR)h));
        if (!GetModuleFileNameA(h, path, sizeof(path)))
            return "mod!";
        base = strrchr(path, '\\') ? strrchr(path, '\\') + 1 : path;
        for (p = base; *p; p++)
            if (*p >= 'A' && *p <= 'Z')
                *p = (char)(*p + 32);
        snprintf(b, 64, "%.60s!", base);
        return b;
    }
    if ((ULONG_PTR)v == v && VirtualQuery((LPCVOID)(ULONG_PTR)v, &mbi, sizeof(mbi)) && mbi.State == MEM_COMMIT)
        return "ptr";
    sprintf(b, "0x%" PRIx64, v);
    return b;
}

static const char *dsp(uint64_t sp)
{
    return g.pre && sp + 0x10000 - g.pre < 0x20000 ? rel("", (int64_t)(sp - g.pre)) : nv(sp);
}

static void ap_gprs(const uint64_t *act, const uint64_t *exp, unsigned skip)
{
    int i, any = 0;
    for (i = 0; i < NGPR; i++) {
        if (i == R_SP || (skip >> i & 1) || act[i] == exp[i])
            continue;
        ap("%s%s:%s", any ? "," : " gpr=", gpr_name[i], nv(act[i]));
        any = 1;
    }
    if (!any)
        ap(" gpr==");
}

static void ap_xmms(const unsigned char *act, const unsigned char (*exp)[16], unsigned skip)
{
    int i, any = 0;
    for (i = 0; i < NXMM; i++) {
        uint64_t lo, hi;
        if ((skip >> i & 1) || !memcmp(act + 16 * i, exp[i], 16))
            continue;
        memcpy(&lo, act + 16 * i, 8);
        memcpy(&hi, act + 16 * i + 8, 8);
        ap("%sx%d:%016" PRIx64 "%016" PRIx64, any ? "," : " xmm=", i, hi, lo);
        any = 1;
    }
    if (!any)
        ap(" xmm==");
}

static DWORD fx_mxcsr(const CONTEXT *c)
{
    DWORD m;
    memcpy(&m, FXAREA((CONTEXT *)c) + 24, 4);
    return m;
}

/* Register-state part of a row; cmp compares every GPR/xmm with the seeds. */
static void ap_ctx(const CONTEXT *c, int cmp)
{
    uint64_t act[NGPR];
    int i;
    ap(" cf=0x%lx pc=%s sp=%s ef=0x%lx", (unsigned long)c->ContextFlags, nv(PC(c)), dsp(SP(c)),
       (unsigned long)(c->EFlags & EF_MASK));
    if (ctx_has_xmm(c)) {
#ifdef _WIN64
        ap(" mx=%lx/%lx", (unsigned long)c->MxCsr, (unsigned long)fx_mxcsr(c));
#else
        ap(" mx=%lx", (unsigned long)fx_mxcsr(c));
#endif
    } else {
        ap(" mx=na");
    }
    if ((c->ContextFlags & CONTEXT_DEBUG_REGISTERS) == CONTEXT_DEBUG_REGISTERS)
        ap(" dr=%lx/%lx", (unsigned long)c->Dr6, (unsigned long)c->Dr7);
    else
        ap(" dr=na");
    if ((c->ContextFlags & CONTEXT_SEGMENTS) == CONTEXT_SEGMENTS)
        ap(" seg=%lx/%lx/%lx/%lx/%lx/%lx", (unsigned long)c->SegCs, (unsigned long)c->SegSs,
           (unsigned long)c->SegDs, (unsigned long)c->SegEs, (unsigned long)c->SegFs, (unsigned long)c->SegGs);
    else
        ap(" seg=%lx/%lx", (unsigned long)c->SegCs, (unsigned long)c->SegSs);
    if (!cmp)
        return;
    for (i = 0; i < NGPR; i++)
        act[i] = ctx_gpr(c, i);
    ap_gprs(act, trap_blk.seed, 0);
    if (ctx_has_xmm(c))
        ap_xmms(FXAREA((CONTEXT *)c) + 160, (const unsigned char (*)[16])trap_blk.xseed, 0);
    else
        ap(" xmm=na");
}

static void ap_rec(const EXCEPTION_RECORD *r)
{
    DWORD i, np = r->NumberParameters < EXCEPTION_MAXIMUM_PARAMETERS ? r->NumberParameters : EXCEPTION_MAXIMUM_PARAMETERS;
    ap("fl=0x%lx ea=%s np=%lu", (unsigned long)r->ExceptionFlags, nv((ULONG_PTR)r->ExceptionAddress),
       (unsigned long)r->NumberParameters);
    for (i = 0; i < np; i++)
        ap("%s%s", i ? "," : " i=", nv(r->ExceptionInformation[i]));
    if (r->ExceptionRecord)
        ap(" nest=%08lX/0x%lx", (unsigned long)r->ExceptionRecord->ExceptionCode,
           (unsigned long)r->ExceptionRecord->ExceptionFlags);
    else
        ap(" nest=0");
}

static const char *exc_status(DWORD code)
{
    char *b = nvbuf();
    sprintf(b, "EXC:%08lX", (unsigned long)code);
    return b;
}

/* ---- trap runner ---- */

static void seed_default(void)
{
    int i, j;
    memset(&trap_blk, 0, sizeof(trap_blk));
    for (i = 0; i < 16; i++) {
        trap_blk.seed[i] = i < NGPR ? gseed(i) : 0;
        for (j = 0; j < 16; j++)
            trap_blk.xseed[i][j] = (unsigned char)(j < 8 ? 0x58 + j + i * 0x10 : 0xF0 - i - (j - 8) * 0x11);
    }
    trap_blk.sflags = SEED_FLAGS;
    trap_blk.smxcsr = SEED_MXCSR;
}

static void prep(const tcase *c, unsigned char *pg)
{
    seed_default();
    if (pg)
        trap_blk.seed[R_SI] = (ULONG_PTR)(pg + c->poff);
    switch (c->kind) {
    case K_DIV0:
        trap_blk.seed[1] = 0;
        break;
    case K_INTMIN:
#ifdef _WIN64
        trap_blk.seed[0] = 0x8000000000000000ull;
        trap_blk.seed[1] = trap_blk.seed[2] = ~0ull;
#else
        trap_blk.seed[0] = 0x80000000u;
        trap_blk.seed[1] = trap_blk.seed[2] = 0xFFFFFFFFu;
#endif
        break;
    case K_SSE: {
        static const uint32_t one = 0x3F800000u, zero = 0;
        trap_blk.smxcsr = SEED_MXCSR & ~0x200u; /* unmask ZM */
        memcpy(trap_blk.xseed[0], &one, 4);
        memcpy(trap_blk.xseed[1], &zero, 4);
        break;
    }
    case K_CAPTURE: {
#ifndef _WIN64
        /* x86 RtlCaptureContext reports the caller's caller through the EBP chain */
        static ULONG_PTR frame[2] = { 0x8EB00000u, 0x8E100000u };
        trap_blk.seed[5] = (ULONG_PTR)frame;
#endif
        memset(&g.cap, 0, sizeof(g.cap));
        trap_blk.seed[1] = (ULONG_PTR)&g.cap;
        trap_blk.fn = (ULONG_PTR)RtlCaptureContext;
        break;
    }
    }
    g.c = c;
    g.lbl = (ULONG_PTR)c->ip;
    g.cont = (ULONG_PTR)c->cont;
    g.page = (ULONG_PTR)pg;
    g.pre = 0;
    g.n = g.nrec = g.fhit = 0;
    g.fcode = 0;
    g.tf_img = 0;
}

static unsigned char *page_make(int kind)
{
    unsigned char *p;
    DWORD old, prot = 0;
    size_t i;
    if (kind == P_NONE)
        return NULL;
    p = (unsigned char *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p)
        return NULL;
    for (i = 0; i < 0x1000; i += 8) {
        uint64_t v = 0x4755415244000000ull | i; /* "GUARD" + offset */
        memcpy(p + i, &v, 8);
    }
    if (kind == P_EXEC)
        for (i = 0; i < 0x1000; i += 2) {
            p[i] = 0x0F; /* ud2, in case NX is off */
            p[i + 1] = 0x0B;
        }
    switch (kind) {
    case P_NOACCESS: prot = PAGE_NOACCESS; break;
    case P_READONLY: prot = PAGE_READONLY; break;
    case P_GUARD: prot = PAGE_READWRITE | PAGE_GUARD; break;
    default: return p;
    }
    if (!VirtualProtect(p, 0x1000, prot, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

#ifdef _WIN64
static void unwlive_step(CONTEXT *c);
#endif

static LONG CALLBACK trap_veh(PEXCEPTION_POINTERS ep)
{
    CONTEXT *c = ep->ContextRecord;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    unsigned n;
    int i;
    if (!g.armed || GetCurrentThreadId() != g.tid)
        return EXCEPTION_CONTINUE_SEARCH;
    if (g.mode == M_RAISE && code != CODE_RAISE)
        return EXCEPTION_CONTINUE_SEARCH;
    n = g.n++;
    if (n < MAXREC) {
        g.rec[n] = *ep->ExceptionRecord;
        g.ctx[n] = *c;
        g.nrec = n + 1;
    }
    if (g.mode == M_RAISE)
        return EXCEPTION_CONTINUE_EXECUTION;
    if (g.mode == M_SEH)
        return EXCEPTION_CONTINUE_SEARCH;
#ifdef _WIN64
    if (g.c->kind == K_UNWLIVE && code == STATUS_SINGLE_STEP && n < 4096) {
        unwlive_step(c);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
#endif
    if (n >= 8) /* runaway: get out */
        goto redirect;
    switch (g.c->kind) {
    case K_GUARD: /* the guard bit is one-shot: retrying must succeed */
        if (n < 2)
            return EXCEPTION_CONTINUE_EXECUTION;
        break;
    case K_TF:
        if (code != STATUS_SINGLE_STEP)
            break;
        if (n == 0) {
            c->EFlags |= EF_TF;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if (n == 1) { /* after pushf: drop TF from the image and the context */
            ULONG_PTR *img = (ULONG_PTR *)(ULONG_PTR)SP(c);
            g.tf_img = *img;
            *img &= ~(ULONG_PTR)EF_TF;
            c->EFlags &= ~EF_TF;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        break;
    case K_CTXMOD:
        for (i = 0; i < NGPR; i++)
            if (i != R_SP)
                ctx_set_gpr(c, i, gmod(i));
        c->EFlags ^= 0x8D5; /* CF PF AF ZF SF OF */
        if (ctx_has_xmm(c)) {
            unsigned char *x = FXAREA(c) + 160;
            DWORD mx = 0x7FA0; /* round toward zero, all masked, PE flag set */
            for (i = 0; i < 16; i++) {
                x[i] = (unsigned char)~trap_blk.xseed[0][i];
                x[6 * 16 + i] = (unsigned char)~trap_blk.xseed[6][i];
            }
            memcpy(FXAREA(c) + 24, &mx, 4);
#ifdef _WIN64
            c->MxCsr = mx;
#endif
        }
        break;
    }
redirect:
    PC(c) = (ULONG_PTR)g.cont;
    c->EFlags &= ~EF_TF;
    return EXCEPTION_CONTINUE_EXECUTION;
}

#ifdef _MSC_VER
static int seh_filter(PEXCEPTION_POINTERS ep)
{
    g.fhit = 1;
    g.fcode = ep->ExceptionRecord->ExceptionCode;
    g.fctx = *ep->ContextRecord;
    return EXCEPTION_EXECUTE_HANDLER;
}
#endif

/* Runs one case; an exception nobody handled lands in the __except (MSVC) instead of killing us. */
static int call_guarded(void (*fn)(void))
{
#ifdef _MSC_VER
    __try {
        fn();
    } __except (seh_filter(GetExceptionInformation())) {
        _mm_setcsr(trap_blk.cmxcsr); /* unwound past the asm epilogue */
        return 1;
    }
    return 0;
#else
    fn();
    return 0;
#endif
}

static void run(const tcase *c, int mode)
{
    g.mode = mode;
    g.tid = GetCurrentThreadId();
    g.armed = 1;
    call_guarded(c->fn);
    g.armed = 0;
    g.pre = trap_blk.pre;
}

static void key3(char *k, size_t n, const tcase *c, const char *suffix)
{
    snprintf(k, n, "trap.%s.%s", c->name, suffix);
}

static void emit_veh(const tcase *c, const char *suffix)
{
    char k[96], ret[32];
    unsigned i;
    if (!g.nrec) {
        key3(k, sizeof(k), c, suffix);
        row(k, "OK", "n=0", "-");
        return;
    }
    for (i = 0; i < g.nrec; i++) {
        char sfx[32];
        if (i)
            snprintf(sfx, sizeof(sfx), "%s%u", suffix, i + 1);
        else
            snprintf(sfx, sizeof(sfx), "%s", suffix);
        key3(k, sizeof(k), c, sfx);
        snprintf(ret, sizeof(ret), "n=%u", i ? 0 : g.n);
        ap_rec(&g.rec[i]);
        ap_ctx(&g.ctx[i], 1);
        row(k, exc_status(g.rec[i].ExceptionCode), i ? "-" : ret, "-");
    }
    if (g.fhit) { /* VEH did not handle it */
        key3(k, sizeof(k), c, "leak");
        row(k, exc_status(g.fcode), "filter", "-");
    }
}

/* Registers at <case>_cont versus what the case should leave there. */
static void emit_cont(const tcase *c, const char *suffix, const unsigned char *pg)
{
    uint64_t exp[16];
    unsigned char xexp[16][16];
    unsigned gskip = 0, xskip = 0;
    char k[96];
    int i;
    memcpy(exp, trap_blk.seed, sizeof(exp));
    memcpy(xexp, trap_blk.xseed, sizeof(xexp));
    if (c->kind == K_CTXMOD) {
        for (i = 0; i < NGPR; i++)
            exp[i] = gmod(i);
        for (i = 0; i < 16; i++) {
            xexp[0][i] = (unsigned char)~xexp[0][i];
            xexp[6][i] = (unsigned char)~xexp[6][i];
        }
    }
    if (!strcmp(c->name, "guard_read")) /* retried: rax got the page qword */
        exp[0] = (ULONG_PTR)(0x4755415244000000ull | c->poff);
    if (c->kind == K_CAPTURE) {
        gskip = VOL_GPR;
        xskip = VOL_XMM;
    }
    key3(k, sizeof(k), c, suffix);
    if (g.fhit) {
        row(k, "SKIP:unwound", "-", "-");
        return;
    }
    ap("sp=%s ef=0x%lx mx=%lx", dsp(trap_blk.out[R_SP]), (unsigned long)(trap_blk.oflags & EF_MASK),
       (unsigned long)trap_blk.omxcsr);
    ap_gprs(trap_blk.out, exp, gskip);
    ap_xmms(&trap_blk.xout[0][0], (const unsigned char (*)[16])xexp, xskip);
    if (c->kind == K_GUARD && pg) {
        uint64_t m;
        memcpy(&m, pg + c->poff, sizeof(m));
        ap(" mem=%s", m == (0x4755415244000000ull | c->poff) ? "page" : nv(m));
    }
    if (c->kind == K_TF)
        ap(" img=0x%lx", (unsigned long)(g.tf_img & EF_MASK));
    row(k, "OK", "reached", "-");
}

static void guard_extra(const tcase *c, unsigned char *pg)
{
    MEMORY_BASIC_INFORMATION mbi;
    DWORD old = 0;
    char k[96];
    BOOL ok;
    key3(k, sizeof(k), c, "query");
    if (VirtualQuery(pg, &mbi, sizeof(mbi)))
        ap("prot=0x%lx", (unsigned long)mbi.Protect);
    row(k, "OK", "-", "-");
    prep(c, pg); /* the guard bit is gone: the same access must not trap */
    run(c, M_VEH);
    emit_veh(c, "second");
    emit_cont(c, "second_cont", pg);
    SetLastError(0xDEADBEEF);
    ok = VirtualProtect(pg, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old);
    key3(k, sizeof(k), c, "rearm");
    ap("old=0x%lx", (unsigned long)old);
    if (VirtualQuery(pg, &mbi, sizeof(mbi)))
        ap(" prot=0x%lx", (unsigned long)mbi.Protect);
    row(k, "OK", ok ? "1" : "0", ok ? "-" : "GLE");
    prep(c, pg);
    run(c, M_VEH);
    emit_veh(c, "third");
}

static void capture_extra(const tcase *c)
{
    char k[96];
    key3(k, sizeof(k), c, "ctx");
    ap_ctx(&g.cap, 1);
    row(k, "OK", "-", "-");
}

static void run_case(const tcase *c)
{
    unsigned char *pg = page_make(c->page);
    char k[96];
    if (c->page && !pg) {
        key3(k, sizeof(k), c, "veh");
        row(k, "SKIP:page", "-", "-");
        return;
    }
    prep(c, pg);
    run(c, M_VEH);
    emit_veh(c, "veh");
    emit_cont(c, "cont", pg);
    if (c->kind == K_GUARD)
        guard_extra(c, pg);
    if (c->kind == K_CAPTURE)
        capture_extra(c);
    if (pg)
        VirtualFree(pg, 0, MEM_RELEASE);
    if (!c->seh)
        return;
    key3(k, sizeof(k), c, "seh");
#ifdef _MSC_VER
    pg = page_make(c->page);
    prep(c, pg);
    run(c, M_SEH);
    if (g.fhit) {
        int same = g.nrec && PC(&g.fctx) == PC(&g.ctx[0]) && SP(&g.fctx) == SP(&g.ctx[0]) &&
                   g.fctx.EFlags == g.ctx[0].EFlags;
        int i;
        for (i = 0; same && i < NGPR; i++)
            same = ctx_gpr(&g.fctx, i) == ctx_gpr(&g.ctx[0], i);
        ap("pc=%s sp=%s same=%d", nv(PC(&g.fctx)), dsp(SP(&g.fctx)), same);
        row(k, exc_status(g.fcode), "filter", "-");
    } else {
        row(k, "OK", "nofilter", "-");
    }
    if (pg)
        VirtualFree(pg, 0, MEM_RELEASE);
#else
    row(k, "SKIP:no_msvc_seh", "-", "-");
#endif
}

/* ---- RaiseException ---- */

static const char *ea_name(ULONG_PTR a)
{
    static const char *const mods[] = { "kernelbase.dll", "kernel32.dll", "ntdll.dll" };
    size_t i;
    for (i = 0; i < 3; i++) {
        HMODULE h = GetModuleHandleA(mods[i]);
        if (h && (ULONG_PTR)GetProcAddress(h, "RaiseException") == a) {
            char *b = nvbuf();
            snprintf(b, 64, "%s!RaiseException", mods[i]);
            return b;
        }
    }
    return nv(a);
}

static void raise_case(const char *key, DWORD flags, DWORD n, int nullargs)
{
    ULONG_PTR args[20];
    DWORD i, np;
    int bad = 0;
    for (i = 0; i < 20; i++)
        args[i] = 0x1000 + i;
    g.c = NULL;
    g.lbl = g.page = g.pre = 0;
    g.n = g.nrec = 0;
    g.mode = M_RAISE;
    g.tid = GetCurrentThreadId();
    g.armed = 1;
    RaiseException(CODE_RAISE, flags, n, nullargs ? NULL : args);
    g.armed = 0;
    if (!g.nrec) {
        row(key, "OK", "n=0", "-");
        return;
    }
    np = g.rec[0].NumberParameters;
    ap("fl=0x%lx np=%lu ea=%s", (unsigned long)g.rec[0].ExceptionFlags, (unsigned long)np,
       ea_name((ULONG_PTR)g.rec[0].ExceptionAddress));
    for (i = 0; i < np && i < EXCEPTION_MAXIMUM_PARAMETERS; i++)
        bad |= g.rec[0].ExceptionInformation[i] != 0x1000 + i;
    ap(" info=%s nest=%d cf=0x%lx pc=%s", bad ? "bad" : "ok", g.rec[0].ExceptionRecord != NULL,
       (unsigned long)g.ctx[0].ContextFlags, nv(PC(&g.ctx[0])));
    row(key, exc_status(g.rec[0].ExceptionCode), "returned", "-");
}

/* ---- vectored handler order ---- */

static char olog[32];
static unsigned ologn;
static LONG oret[5];

static LONG olog_hit(PEXCEPTION_POINTERS ep, int idx, char ch)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != CODE_ORDER && code != CODE_VCHSEH)
        return EXCEPTION_CONTINUE_SEARCH;
    if (ologn < sizeof(olog) - 1)
        olog[ologn++] = ch;
    return oret[idx];
}
static LONG CALLBACK veh_a(PEXCEPTION_POINTERS ep) { return olog_hit(ep, 0, 'A'); }
static LONG CALLBACK veh_b(PEXCEPTION_POINTERS ep) { return olog_hit(ep, 1, 'B'); }
static LONG CALLBACK veh_c(PEXCEPTION_POINTERS ep) { return olog_hit(ep, 2, 'C'); }
static LONG CALLBACK vch_x(PEXCEPTION_POINTERS ep) { return olog_hit(ep, 3, 'x'); }
static LONG CALLBACK vch_y(PEXCEPTION_POINTERS ep) { return olog_hit(ep, 4, 'y'); }

/* A first=1, B first=0, C first=2; continue handlers x first=0, y first=1. */
static void order_case(const char *key, LONG ra, LONG rb, LONG rc, LONG rx, LONG ry, int report_remove)
{
    PVOID ha, hb, hc, hx, hy;
    oret[0] = ra; oret[1] = rb; oret[2] = rc; oret[3] = rx; oret[4] = ry;
    ologn = 0;
    ha = AddVectoredExceptionHandler(1, veh_a);
    hb = AddVectoredExceptionHandler(0, veh_b);
    hc = AddVectoredExceptionHandler(2, veh_c);
    hx = AddVectoredContinueHandler(0, vch_x);
    hy = AddVectoredContinueHandler(1, vch_y);
    if (!ha || !hb || !hc || !hx || !hy) {
        row(key, "SKIP:add_failed", "-", "-");
    } else {
        RaiseException(CODE_ORDER, 0, 0, NULL);
        olog[ologn] = 0;
        row(key, "OK", olog, "-");
    }
    if (report_remove) {
        ULONG r1 = ha ? RemoveVectoredExceptionHandler(ha) : 0, r2 = ha ? RemoveVectoredExceptionHandler(ha) : 0;
        ULONG r3 = hx ? RemoveVectoredContinueHandler(hx) : 0, r4 = hx ? RemoveVectoredContinueHandler(hx) : 0;
        ap("veh=%d/%d vch=%d/%d", r1 != 0, r2 != 0, r3 != 0, r4 != 0);
        row("veh.remove", "OK", "-", "-");
    } else {
        if (ha) RemoveVectoredExceptionHandler(ha);
        if (hx) RemoveVectoredContinueHandler(hx);
    }
    if (hb) RemoveVectoredExceptionHandler(hb);
    if (hc) RemoveVectoredExceptionHandler(hc);
    if (hy) RemoveVectoredContinueHandler(hy);
}

#ifdef _MSC_VER
static int vch_seh_filter(PEXCEPTION_POINTERS ep)
{
    if (ologn < sizeof(olog) - 1)
        olog[ologn++] = 'f';
    return ep->ExceptionRecord->ExceptionCode == CODE_VCHSEH ? EXCEPTION_CONTINUE_EXECUTION
                                                             : EXCEPTION_EXECUTE_HANDLER;
}

static DWORD nc_code[2], nc_flags[2], nc_nest[2];
static unsigned nc_n;

static int nc_filter(PEXCEPTION_POINTERS ep)
{
    const EXCEPTION_RECORD *r = ep->ExceptionRecord;
    unsigned n = nc_n++;
    if (n < 2) {
        nc_code[n] = r->ExceptionCode;
        nc_flags[n] = r->ExceptionFlags;
        nc_nest[n] = r->ExceptionRecord ? r->ExceptionRecord->ExceptionCode : 0;
    }
    return n == 0 && r->ExceptionCode == CODE_NCSEH ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_EXECUTE_HANDLER;
}
#endif

static void seh_misc(void)
{
#ifdef _MSC_VER
    PVOID hx = AddVectoredContinueHandler(0, vch_x), hy = AddVectoredContinueHandler(1, vch_y);
    unsigned i;
    volatile int returned = 0;
    oret[3] = oret[4] = EXCEPTION_CONTINUE_SEARCH;
    ologn = 0;
    __try {
        RaiseException(CODE_VCHSEH, 0, 0, NULL);
    } __except (vch_seh_filter(GetExceptionInformation())) {
    }
    olog[ologn] = 0;
    if (hx) RemoveVectoredContinueHandler(hx);
    if (hy) RemoveVectoredContinueHandler(hy);
    row("veh.order.seh_vch", "OK", olog, "-");

    nc_n = 0;
    __try {
        RaiseException(CODE_NCSEH, EXCEPTION_NONCONTINUABLE, 0, NULL);
        returned = 1;
    } __except (nc_filter(GetExceptionInformation())) {
    }
    for (i = 0; i < 2 && i < nc_n; i++) {
        char k[48];
        snprintf(k, sizeof(k), "seh.noncont.%u", i + 1);
        ap("fl=0x%lx nest=%08lX", (unsigned long)nc_flags[i], (unsigned long)nc_nest[i]);
        row(k, exc_status(nc_code[i]), returned ? "returned" : "-", "-");
    }
#else
    row("veh.order.seh_vch", "SKIP:no_msvc_seh", "-", "-");
    row("seh.noncont", "SKIP:no_msvc_seh", "-", "-");
#endif
}

/* ---- unwind (x64) ---- */

#ifdef _WIN64
#define FS_BYTES 0x200000u
#define FS_S 0x2000u /* S = fake stack base + FS_S qwords */
#define CUR_GPR(i) (0xC0C0000000000000ull | (uint64_t)(i))
#define CUR_XLO(i) (0xC1C1000000000000ull | (uint64_t)(i))
#define CUR_XHI(i) (0xC2C2000000000000ull | (uint64_t)(i))
static uint64_t *fstk;
static const int nv_gpr[8] = { 3, 5, 6, 7, 12, 13, 14, 15 };

static const char *fsv(uint64_t v)
{
    uint64_t s = (ULONG_PTR)(fstk + FS_S);
    char *b;
    if ((v >> 48) == 0x5354) {
        b = nvbuf();
        sprintf(b, "s%+d", (int)((int64_t)(v & 0xFFFFFFFFull) - FS_S));
        return b;
    }
    if (v - (ULONG_PTR)fstk < FS_BYTES)
        return rel("S", (int64_t)(v - s));
    return nv(v);
}

static void ap_unwound(const CONTEXT *u, const CONTEXT *init, const KNONVOLATILE_CONTEXT_POINTERS *p)
{
    unsigned i, any = 0, mi = 0, mf = 0;
    for (i = 0; i < 8; i++) {
        int r = nv_gpr[i];
        if (ctx_gpr(u, r) != ctx_gpr(init, r)) {
            ap("%s%s:%s", any ? "," : " chg=", gpr_name[r], fsv(ctx_gpr(u, r)));
            any = 1;
        }
    }
    for (i = 6; i < 16; i++) {
        const M128A *a = &u->FltSave.XmmRegisters[i], *b = &init->FltSave.XmmRegisters[i];
        if (a->Low != b->Low || a->High != b->High) {
            ap("%sx%u:%s/%s", any ? "," : " chg=", i, fsv(a->Low), fsv((uint64_t)a->High));
            any = 1;
        }
    }
    if (!any)
        ap(" chg=0");
    for (i = 0; i < 16; i++) {
        mi |= (p->IntegerContext[i] != NULL) << i;
        mf |= (p->FloatingContext[i] != NULL) << i;
    }
    ap(" nvp=%x/%x", mi, mf);
}

static const char *handler_name(PEXCEPTION_ROUTINE h)
{
    if (!h)
        return "0";
    if ((ULONG_PTR)h == (ULONG_PTR)unw_handler_at)
        return "unw_handler";
    return nv((ULONG_PTR)h);
}

/* RtlVirtualUnwind from every byte offset of [start, end) with nonvolatiles at CUR patterns,
   rsp = S and rbp = S+0x100 on a stack whose every qword is tagged with its index. */
static void unw_synth(const char *name, ULONG_PTR start, ULONG_PTR end)
{
    uint64_t *s = fstk + FS_S;
    ULONG_PTR pc;
    for (pc = start; pc < end; pc++) {
        CONTEXT init, u;
        KNONVOLATILE_CONTEXT_POINTERS nvp;
        DWORD64 base = 0, est = 0;
        PVOID hd = NULL;
        PRUNTIME_FUNCTION fe;
        PEXCEPTION_ROUTINE h = NULL;
        char k[64];
        int i, faulted = 0;
        snprintf(k, sizeof(k), "unw.%s.%02x", name, (unsigned)(pc - start));
        memset(&init, 0, sizeof(init));
        init.ContextFlags = CONTEXT_FULL;
        for (i = 0; i < 16; i++) {
            ctx_set_gpr(&init, i, CUR_GPR(i));
            init.FltSave.XmmRegisters[i].Low = CUR_XLO(i);
            init.FltSave.XmmRegisters[i].High = (LONGLONG)CUR_XHI(i);
        }
        init.Rsp = (ULONG_PTR)s;
        init.Rbp = (ULONG_PTR)(s + 0x20);
        init.Rip = pc;
        init.EFlags = 0x202;
        u = init;
        memset(&nvp, 0, sizeof(nvp));
        fe = RtlLookupFunctionEntry(pc, &base, NULL);
        if (!fe) {
            row(k, "OK", "nofe", "-");
            continue;
        }
#ifdef _MSC_VER
        __try {
            h = RtlVirtualUnwind(UNW_FLAG_EHANDLER, base, pc, fe, &u, &hd, &est, &nvp);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            faulted = 1;
        }
#else
        h = RtlVirtualUnwind(UNW_FLAG_EHANDLER, base, pc, fe, &u, &hd, &est, &nvp);
#endif
        if (faulted) {
            row(k, "CRASH:RtlVirtualUnwind", "-", "-");
            continue;
        }
        ap("fe=%s/%s rip=%s rsp=%s est=%s", rel("", (int64_t)(base + fe->BeginAddress - start)),
           rel("", (int64_t)(base + fe->EndAddress - start)), fsv(u.Rip), fsv(u.Rsp), fsv(est));
        if (h)
            ap(" hd=%s", rel("ui", (int64_t)((ULONG_PTR)hd - (base + fe->UnwindData))));
        ap_unwound(&u, &init, &nvp);
        row(k, "OK", handler_name(h), "-");
    }
}

static const struct { const char *name; const unsigned char *at; } unw_fns[] = {
    { "small", unw_small_at }, { "large", unw_large_at }, { "frame", unw_frame_at }, { "xmm", unw_xmm_at },
    { "huge", unw_huge_at }, { "mframe", unw_mframe_at }, { "mframe_code", unw_mframe_code_at },
};
#define NLIVE 4 /* the first four are executed by trap_unwlive */

static void unw_asm(void)
{
    size_t i;
    for (i = 0; i < sizeof(unw_fns) / sizeof(unw_fns[0]); i++) {
        DWORD64 base = 0;
        PRUNTIME_FUNCTION fe = RtlLookupFunctionEntry((ULONG_PTR)unw_fns[i].at, &base, NULL);
        char k[64];
        snprintf(k, sizeof(k), "unw.%s.lookup", unw_fns[i].name);
        if (!fe) {
            row(k, "OK", "nofe", "-");
            continue;
        }
        ap("base=%s begin=%s len=0x%lx", base == (ULONG_PTR)GetModuleHandleW(NULL) ? "exe" : nv(base),
           rel("", (int64_t)(base + fe->BeginAddress - (ULONG_PTR)unw_fns[i].at)),
           (unsigned long)(fe->EndAddress - fe->BeginAddress));
        row(k, "OK", "fe", "-");
        unw_synth(unw_fns[i].name, base + fe->BeginAddress, base + fe->EndAddress);
    }
}

/* Live walk: the VEH stores one record per single-step inside a torture function. */
typedef struct {
    unsigned char fn;
    unsigned short off;
    PEXCEPTION_ROUTINE h;
    uint64_t rip, rsp, est;
    uint64_t gpr[8], xlo[10], xhi[10];
    unsigned nvi, nvf;
} urec;
static urec ul[256];
static unsigned uln;

static void unwlive_step(CONTEXT *c)
{
    ULONG_PTR pc = c->Rip;
    DWORD64 base = 0;
    PRUNTIME_FUNCTION fe = RtlLookupFunctionEntry(pc, &base, NULL);
    int fi = -1, i;
    if (fe)
        for (i = 0; i < NLIVE; i++)
            if (base + fe->BeginAddress == (ULONG_PTR)unw_fns[i].at)
                fi = i;
    if (fi >= 0 && uln < sizeof(ul) / sizeof(ul[0])) {
        CONTEXT u = *c;
        KNONVOLATILE_CONTEXT_POINTERS nvp;
        DWORD64 est = 0;
        PVOID hd = NULL;
        urec *r = &ul[uln++];
        memset(&nvp, 0, sizeof(nvp));
        r->h = RtlVirtualUnwind(UNW_FLAG_EHANDLER, base, pc, fe, &u, &hd, &est, &nvp);
        r->fn = (unsigned char)fi;
        r->off = (unsigned short)(pc - (ULONG_PTR)unw_fns[fi].at);
        r->rip = u.Rip;
        r->rsp = u.Rsp;
        r->est = est;
        for (i = 0; i < 8; i++)
            r->gpr[i] = ctx_gpr(&u, nv_gpr[i]);
        for (i = 0; i < 10; i++) {
            r->xlo[i] = u.FltSave.XmmRegisters[6 + i].Low;
            r->xhi[i] = (uint64_t)u.FltSave.XmmRegisters[6 + i].High;
        }
        r->nvi = r->nvf = 0;
        for (i = 0; i < 16; i++) {
            r->nvi |= (unsigned)(nvp.IntegerContext[i] != NULL) << i;
            r->nvf |= (unsigned)(nvp.FloatingContext[i] != NULL) << i;
        }
    }
    if (fi >= 0 || (pc >= g.lbl && pc < g.cont)) {
        c->EFlags |= EF_TF;
    } else {
        c->EFlags &= ~EF_TF;
        c->Rip = (ULONG_PTR)g.cont;
    }
}

/* Every live unwind must land back in trap_unwlive with the caller's (seeded) nonvolatiles. */
static void emit_unwlive(void)
{
    unsigned i, j;
    for (i = 0; i < uln; i++) {
        const urec *r = &ul[i];
        char k[64];
        int ok = r->rsp == g.pre && r->rip >= g.lbl && r->rip <= g.cont, any = 0;
        snprintf(k, sizeof(k), "unwlive.%s.%02x", unw_fns[r->fn].name, r->off);
        ap("rip=%s rsp=%s est=%s", nv(r->rip), dsp(r->rsp), dsp(r->est));
        for (j = 0; j < 8; j++) {
            if (r->gpr[j] == trap_blk.seed[nv_gpr[j]])
                continue;
            ap("%s%s:%s", any ? "," : " nv=", gpr_name[nv_gpr[j]], nv(r->gpr[j]));
            any = 1;
            ok = 0;
        }
        for (j = 0; j < 10; j++) {
            if (!memcmp(&r->xlo[j], trap_blk.xseed[6 + j], 8) && !memcmp(&r->xhi[j], trap_blk.xseed[6 + j] + 8, 8))
                continue;
            ap("%sx%u:%016" PRIx64 "%016" PRIx64, any ? "," : " nv=", 6 + j, r->xhi[j], r->xlo[j]);
            any = 1;
            ok = 0;
        }
        if (!any)
            ap(" nv==");
        ap(" h=%s nvp=%x/%x", handler_name(r->h), r->nvi, r->nvf);
        row(k, "OK", ok ? "ok" : "bad", "-");
    }
    ap("steps=%u", uln);
    row("unwlive.count", "INFO", "-", "-");
}

/* RtlAddFunctionTable with a primary entry and a chained fragment (UNW_FLAG_CHAININFO). */
static void ftab_test(void)
{
    static const unsigned char code[] = {
        0x53, 0x48, 0x83, 0xEC, 0x20,                                     /* 100: push rbx; sub rsp,20h */
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, /* 105: nops */
        0x56,                                                             /* 110: push rsi (fragment) */
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,             /* 111: nops */
        0x5E,                                                             /* 11a: pop rsi */
        0x48, 0x83, 0xC4, 0x20, 0x5B, 0xC3,                               /* 11b: add rsp,20h; pop rbx; ret */
    };
    static const unsigned char ui_main[] = { 0x01, 0x05, 0x02, 0x00, 0x05, 0x32, 0x01, 0x30 };
    static const unsigned char ui_frag[] = { 0x21, 0x01, 0x01, 0x00, 0x01, 0x60, 0x00, 0x00,
                                             0x00, 0x01, 0x00, 0x00, 0x10, 0x01, 0x00, 0x00,
                                             0x00, 0x02, 0x00, 0x00 };
    unsigned char *m = (unsigned char *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    RUNTIME_FUNCTION *tbl;
    DWORD64 base;
    BOOLEAN r1, r2, r3;
    PRUNTIME_FUNCTION fe;
    if (!m) {
        row("ftab.add", "SKIP:alloc", "-", "-");
        return;
    }
    memcpy(m + 0x100, code, sizeof(code));
    memcpy(m + 0x200, ui_main, sizeof(ui_main));
    memcpy(m + 0x220, ui_frag, sizeof(ui_frag));
    tbl = (RUNTIME_FUNCTION *)(m + 0x300);
    tbl[0].BeginAddress = 0x100; tbl[0].EndAddress = 0x110; tbl[0].UnwindData = 0x200;
    tbl[1].BeginAddress = 0x110; tbl[1].EndAddress = 0x100 + sizeof(code); tbl[1].UnwindData = 0x220;

    base = 1;
    fe = RtlLookupFunctionEntry((ULONG_PTR)m + 0x104, &base, NULL);
    ap("base=%s", base == (ULONG_PTR)m ? "m" : nv(base));
    row("ftab.lookup_before", "OK", fe ? "fe" : "0", "-");
    r1 = RtlAddFunctionTable(tbl, 2, (ULONG_PTR)m);
    row("ftab.add", "OK", r1 ? "1" : "0", "-");
    if (r1) {
        static const unsigned short probe[] = { 0xFF, 0x100, 0x10F, 0x110, 0x120, 0x121 };
        size_t i;
        for (i = 0; i < sizeof(probe) / sizeof(probe[0]); i++) {
            char k[48];
            base = 1;
            fe = RtlLookupFunctionEntry((ULONG_PTR)m + probe[i], &base, NULL);
            snprintf(k, sizeof(k), "ftab.lookup.%03x", probe[i]);
            ap("base=%s", base == (ULONG_PTR)m ? "m" : nv(base));
            row(k, "OK", !fe ? "0" : fe == &tbl[0] ? "tbl0" : fe == &tbl[1] ? "tbl1" : "other", "-");
        }
        unw_synth("dyn", (ULONG_PTR)m + 0x100, (ULONG_PTR)m + 0x100 + sizeof(code));
        r2 = RtlDeleteFunctionTable(tbl);
        r3 = RtlDeleteFunctionTable(tbl);
        ap("again=%d", r3 != 0);
        row("ftab.delete", "OK", r2 ? "1" : "0", "-");
        fe = RtlLookupFunctionEntry((ULONG_PTR)m + 0x104, &base, NULL);
        row("ftab.lookup_after", "OK", fe ? "fe" : "0", "-");
    }
    VirtualFree(m, 0, MEM_RELEASE);
}

static void unwind_tests(void)
{
    size_t i;
    fstk = (uint64_t *)VirtualAlloc(NULL, FS_BYTES, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!fstk) {
        row("unw.stack", "SKIP:alloc", "-", "-");
        return;
    }
    for (i = 0; i < FS_BYTES / 8; i++)
        fstk[i] = 0x5354000000000000ull | i;
    unw_asm();
    ftab_test();
    VirtualFree(fstk, 0, MEM_RELEASE);
}
#endif /* _WIN64 */

/* ---- children ---- */

static const tcase *case_by_name(const char *name)
{
    size_t i;
    for (i = 0; i < NCASES; i++)
        if (!strcmp(cases[i].name, name))
            return &cases[i];
    return NULL;
}

static LONG WINAPI child_uef(PEXCEPTION_POINTERS ep)
{
    g.pre = trap_blk.pre;
    ap_rec(ep->ExceptionRecord);
    ap_ctx(ep->ContextRecord, 1);
    row("child.uef_av.filter", exc_status(ep->ExceptionRecord->ExceptionCode), "-", "-");
    return EXCEPTION_EXECUTE_HANDLER;
}

static LONG CALLBACK nc_veh(PEXCEPTION_POINTERS ep)
{
    static unsigned n;
    const EXCEPTION_RECORD *r = ep->ExceptionRecord;
    char k[48];
    snprintf(k, sizeof(k), "child.noncont_veh.%u", ++n);
    ap_rec(r);
    row(k, exc_status(r->ExceptionCode), "-", "-");
    if (n == 1 && r->ExceptionCode == CODE_NCVEH)
        return EXCEPTION_CONTINUE_EXECUTION;
    TerminateProcess(GetCurrentProcess(), r->ExceptionCode);
    return EXCEPTION_CONTINUE_SEARCH;
}

/* Runs inside the child; the parent records the exit code. */
static int child_main(const char *name)
{
    const char *trap = NULL;
    const tcase *c;
    unsigned char *pg;
    if (!strcmp(name, "noncont_veh")) {
        ULONG_PTR arg = 0x1000;
        AddVectoredExceptionHandler(1, nc_veh);
        RaiseException(CODE_NCVEH, EXCEPTION_NONCONTINUABLE, 1, &arg);
        row("child.noncont_veh.returned", "OK", "-", "-");
        return 0;
    }
    if (!strcmp(name, "fastfail"))
        trap = "fastfail";
    else if (!strcmp(name, "unhand_av") || !strcmp(name, "uef_av"))
        trap = "av_read";
    else if (!strcmp(name, "unhand_ud2"))
        trap = "ud2";
    c = trap ? case_by_name(trap) : NULL;
    if (!c)
        return 2;
    if (!strcmp(name, "uef_av"))
        SetUnhandledExceptionFilter(child_uef);
    pg = page_make(c->page);
    prep(c, pg);
    c->fn();
    row("child.survived", "OK", "-", "-");
    return 1;
}

static void child_run(const char *name)
{
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE rd, wr;
    DWORD w, code = 0, avail, got;
    char buf[4096], k[64], ret[32];
    snprintf(k, sizeof(k), "child.%s.exit", name);
    if (!GetModuleFileNameW(NULL, exe, MAX_PATH) || !CreatePipe(&rd, &wr, &sa, 0x10000)) {
        row(k, "SKIP:setup", "-", "-");
        return;
    }
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    _snwprintf(cmd, sizeof(cmd) / sizeof(cmd[0]), L"\"%ls\" --case %hs", exe, name);
    cmd[sizeof(cmd) / sizeof(cmd[0]) - 1] = 0;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = si.hStdError = wr;
    if (!CreateProcessW(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        CloseHandle(rd);
        CloseHandle(wr);
        row(k, "SKIP:create", "-", "-");
        return;
    }
    CloseHandle(wr);
    w = WaitForSingleObject(pi.hProcess, 15000); /* 5 children must fit the 90 s CI cap */
    if (w != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 0xDEAD);
        WaitForSingleObject(pi.hProcess, 5000);
    }
    /* never block: the child is gone, only drain what it wrote */
    while (PeekNamedPipe(rd, NULL, 0, NULL, &avail, NULL) && avail &&
           ReadFile(rd, buf, avail < sizeof(buf) ? avail : sizeof(buf), &got, NULL) && got)
        fwrite(buf, 1, got, stdout);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(rd);
    snprintf(ret, sizeof(ret), "exit=%08lX", (unsigned long)code);
    row(k, w == WAIT_OBJECT_0 ? "OK" : "TIMEOUT", ret, "-");
}

/* ---- main ---- */

static void header(void)
{
    typedef LONG(WINAPI * get_version_fn)(OSVERSIONINFOEXW *);
    OSVERSIONINFOEXW v;
    get_version_fn gv = (get_version_fn)(void (*)(void))GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion");
    BOOL wow = FALSE;
    const char *flavor =
#if defined(_MSC_VER) && defined(_DLL)
        "md";
#elif defined(_MSC_VER)
        "mt";
#else
        "gnu";
#endif
    memset(&v, 0, sizeof(v));
    v.dwOSVersionInfoSize = sizeof(v);
    if (gv)
        gv(&v);
    IsWow64Process(GetCurrentProcess(), &wow);
    printf("#oracle v2 suite=trap arch=%s flavor=%s os=%lu.%lu.%lu product=%u wow64=%d seed=0\n", ARCH, flavor,
           (unsigned long)v.dwMajorVersion, (unsigned long)v.dwMinorVersion, (unsigned long)v.dwBuildNumber,
           (unsigned)v.wProductType, wow ? 1 : 0);
}

int main(int argc, char **argv)
{
    static const char *const children[] = { "fastfail", "unhand_av", "unhand_ud2", "uef_av", "noncont_veh" };
    PVOID veh;
    size_t i;
    setvbuf(stdout, NULL, _IONBF, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    /* __fastfail goes straight to WER and skips SetErrorMode. */
    typedef HRESULT(WINAPI * wsf_t)(DWORD);
    wsf_t wsf = (wsf_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "WerSetFlags");
    if (wsf)
        wsf(0x00000020 /* WER_FAULT_REPORTING_NO_UI */);
    if (argc >= 3 && !strcmp(argv[1], "--case")) {
        _setmode(_fileno(stdout), _O_BINARY); /* the parent's text-mode relay adds the \r */
        return child_main(argv[2]);
    }
    header();
    veh = AddVectoredExceptionHandler(1, trap_veh);
    if (!veh) {
        row("trap.veh", "SKIP:add_failed", "-", "-");
        return 1;
    }
    for (i = 0; i < NCASES; i++) {
        if (cases[i].kind == K_CHILD)
            continue;
        run_case(&cases[i]);
#ifdef _WIN64
        if (cases[i].kind == K_UNWLIVE)
            emit_unwlive();
#endif
    }

    raise_case("raise.n0", 0, 0, 0);
    raise_case("raise.n1", 0, 1, 0);
    raise_case("raise.n15", 0, 15, 0);
    raise_case("raise.n16", 0, 16, 0);
    raise_case("raise.nullargs", 0, 3, 1);
    raise_case("raise.flags6", 6, 2, 0);

    order_case("veh.order.basic", EXCEPTION_CONTINUE_SEARCH, EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_CONTINUE_SEARCH,
               EXCEPTION_CONTINUE_SEARCH, EXCEPTION_CONTINUE_SEARCH, 1);
    order_case("veh.order.a_cont", EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_CONTINUE_EXECUTION,
               EXCEPTION_CONTINUE_SEARCH, EXCEPTION_CONTINUE_SEARCH, EXCEPTION_CONTINUE_SEARCH, 0);
    order_case("veh.order.vch_cont", EXCEPTION_CONTINUE_SEARCH, EXCEPTION_CONTINUE_EXECUTION,
               EXCEPTION_CONTINUE_SEARCH, EXCEPTION_CONTINUE_SEARCH, EXCEPTION_CONTINUE_EXECUTION, 0);
    seh_misc();

#ifdef _WIN64
    unwind_tests();
#endif
    RemoveVectoredExceptionHandler(veh);
    for (i = 0; i < sizeof(children) / sizeof(children[0]); i++)
        child_run(children[i]);
    return 0;
}
