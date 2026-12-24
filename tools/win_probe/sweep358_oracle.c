/*
 * sweep358_oracle.c - suite "q1440exc2": exceptions and unwinding.
 *   unwind   x64: RtlVirtualUnwind through generated code with a chained part, at jumps behind calls and epilogues; a raise below such a place
 *   walk     x64: StackWalk64 through generated code that has a function table
 *   insn     code, parameters, address and instruction pointer of single instructions, x64 and x86; the CONTEXT of a fault with YMM and ZMM state
 *   exit     exit codes of RaiseFailFastException, of a vectored handler that always faults, of a fault with a stack pointer of 0
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include "bytes_run.inc"
#include <dbghelp.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "dbghelp.lib")
#include <intrin.h>
#else
#include <cpuid.h>
#endif
static void sv_work(int m) { (void)m; }
#define B64 (sizeof(void *) == 8)
static BYTE *cb_;                       /* the page of generated code */
static __inline void put4(int at, DWORD v) { memcpy(cb_ + at, &v, 4); }
static __inline void bytes(int at, const void *p, size_t n) { memcpy(cb_ + at, p, n); }

#if defined(_M_X64) || defined(__x86_64__)
/* ==== generated functions: P (100h) with a chained part C (200h), H (400h) that calls P and has a handler, Q (300h) ==== */
static int hits, raise_in; static ULONG_PTR ret_in_p, ret_in_c;
static void jmp4(int at, int to) { cb_[at] = 0xE9; put4(at + 1, (DWORD)(to - (at + 5))); }
static void call8(int at, void *f) { cb_[at] = 0x48; cb_[at + 1] = 0xB8; memcpy(cb_ + at + 2, &f, 8); cb_[at + 10] = 0xFF; cb_[at + 11] = 0xD0; }
static const char *place(DWORD64 a) { static char b[4][40]; static int n; char *s = b[n++ & 3]; DWORD64 o = a - (DWORD64)(ULONG_PTR)cb_; HMODULE m = NULL; if (o < 0x1000) { snprintf(s, 40, "%s+%d", o < 0x200 ? "P" : o < 0x300 ? "C" : o < 0x400 ? "Q" : "H", (int)(o & 0xFF)); return s; } if (a - 0xA000 < 0x100) { snprintf(s, 40, "word_%d_of_the_stack", (int)(a - 0xA000)); return s; } if (GetModuleHandleExW(6, (const WCHAR *)(ULONG_PTR)a, &m) && m) return m == GetModuleHandleW(NULL) ? "program" : m == g_nt ? "ntdll" : m == g_k32 ? "kernel32" : "another module"; return a ? "elsewhere" : "0"; }
static EXCEPTION_DISPOSITION handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, void *d) { (void)frame; (void)c; (void)d; hits++; SAY(" [handler of H: code=%08lX flags=%lX hits=%d]", r->ExceptionCode, r->ExceptionFlags, hits); if (raise_in < 10 && !(r->ExceptionFlags & 6)) { put_row(); NEXT_PROCESS(); } return ExceptionContinueExecution; }
static void in_p(void); static void in_c(void);
static void build(void)
{
    static const BYTE p[] = { 0x53, 0x48, 0x83, 0xEC, 0x30 }, c[] = { 0x48, 0x89, 0x74, 0x24, 0x20 }, epi[] = { 0x48, 0x83, 0xC4, 0x30, 0x5B }, h[] = { 0x48, 0x83, 0xEC, 0x28 }, hx[] = { 0x48, 0x83, 0xC4, 0x28, 0xC3 }, th[] = { 0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0 };
    static const BYTE up[] = { 1, 5, 2, 0, 5, 0x52, 1, 0x30 }, uc[] = { 0x21, 5, 2, 0, 5, 0x64, 4, 0 }, uh[] = { 9, 4, 1, 0, 4, 0x42, 0, 0 }; void *f = (void *)handler; DWORD t[9];
    if (cb_) return; cb_ = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE); memset(cb_, 0xCC, 0x1000);
    bytes(0x100, p, 5); call8(0x105, (void *)in_p); jmp4(0x111, 0x200); /* +22 */ bytes(0x116, epi, 5); cb_[0x11B] = 0xC3; bytes(0x11C, epi, 5); jmp4(0x121, 0x100); bytes(0x126, epi, 5); jmp4(0x12B, 0x300); jmp4(0x130, 0x116);
    bytes(0x200, c, 5); call8(0x205, (void *)in_c); jmp4(0x211, 0x116); bytes(0x216, epi, 5); jmp4(0x21B, 0x100); bytes(0x220, epi, 5); jmp4(0x225, 0x300);
    cb_[0x300] = 0xC3; bytes(0x400, h, 4); call8(0x404, cb_ + 0x100); cb_[0x410] = 0x90; /* else the return address is an epilogue and H's handler is not asked */ bytes(0x411, hx, 5); bytes(0x500, th, 12); memcpy(cb_ + 0x502, &f, 8);
    bytes(0x600, up, 8); bytes(0x620, uc, 8); put4(0x628, 0x100); put4(0x62C, 0x135); put4(0x630, 0x600); bytes(0x640, uh, 8); put4(0x648, 0x500);
    t[0] = 0x100; t[1] = 0x135; t[2] = 0x600; t[3] = 0x200; t[4] = 0x22A; t[5] = 0x620; t[6] = 0x400; t[7] = 0x416; t[8] = 0x640; bytes(0x700, t, sizeof t);
    ret_in_p = (ULONG_PTR)cb_ + 0x111; ret_in_c = (ULONG_PTR)cb_ + 0x211; if (!RtlAddFunctionTable((RUNTIME_FUNCTION *)(cb_ + 0x700), 3, (DWORD64)(ULONG_PTR)cb_)) SAY(" no function table");
}
static void grp_unwind(int arg)
{
    static const struct { const char *n; int at, sp; } c[] = { { "P.body.jmp_C_behind_a_call", 0x111, 0 }, { "C.jmp_P_behind_a_call", 0x211, 0 }, { "P.after_the_epilogue.jmp_P", 0x121, 7 }, { "P.after_the_epilogue.jmp_Q", 0x12B, 7 }, { "C.after_the_epilogue.jmp_P", 0x21B, 7 }, { "C.after_the_epilogue.jmp_Q", 0x225, 7 }, { "P.body.jmp_inside_P", 0x130, 0 },
        { "P.epilogue.add_rsp.then_jmp_P", 0x11C, 0 }, { "P.epilogue.pop_rbx.then_jmp_P", 0x120, 6 }, { "P.epilogue.add_rsp.then_jmp_Q", 0x126, 0 }, { "P.epilogue.pop_rbx.then_jmp_Q", 0x12A, 6 }, { "P.epilogue.add_rsp.then_ret", 0x116, 0 }, { "C.epilogue.add_rsp.then_jmp_P", 0x216, 0 }, { "C.epilogue.pop_rbx.then_jmp_P", 0x21A, 6 }, { "C.first_byte", 0x200, 0 }, { "P.first_byte", 0x100, 7 }, { "P.behind_push_rbx", 0x101, 6 } }; int i; (void)arg;
    for (i = 0; i < 17; i++) if (CASE("%s", c[i].n)) { CONTEXT x; DWORD64 stk[16], base = 0, est = 0; void *hd = NULL; RUNTIME_FUNCTION *f; int j; void *r; o_[0] = 0; build(); for (j = 0; j < 16; j++) stk[j] = 0xA000 + (DWORD64)j; memset(&x, 0, sizeof x); x.ContextFlags = CONTEXT_FULL; x.Rip = (DWORD64)(ULONG_PTR)cb_ + (DWORD64)c[i].at; x.Rsp = (DWORD64)(ULONG_PTR)(stk + c[i].sp); x.Rbx = 0x3333; x.Rsi = 0x6666; f = RtlLookupFunctionEntry(x.Rip, &base, NULL); if (!f) { SAY("no entry"); put_row(); continue; }
        TRY r = (void *)RtlVirtualUnwind(0, base, x.Rip, f, &x, &hd, &est, NULL); SAY("Rip=%s Rsp=+%d words", place(x.Rip), (int)((x.Rsp - (DWORD64)(ULONG_PTR)stk) / 8)); SAY(" Rbx=%s", x.Rbx == 0x3333 ? "kept" : place(x.Rbx)); SAY(" Rsi=%s frame=+%d%s", x.Rsi == 0x6666 ? "kept" : place(x.Rsi), (int)((est - (DWORD64)(ULONG_PTR)stk) / 8), r ? " with a handler" : ""); CATCH if (g_exc) SAY("exception=%08lX", g_exc); put_row(); }
    for (i = 0; i < 4; i++) if (CASE("raise.%s", i == 3 ? "in_a_function_called_by_H_itself" : i == 0 ? "in_the_callee_of_P_before_jmp_C" : i == 1 ? "in_the_callee_of_C_before_jmp_P" : "in_neither")) { o_[0] = 0; hits = 0; build(); raise_in = i + 1; if (i == 3) { raise_in = 1; call8(0x404, (void *)in_p); } ((void (*)(void))(void *)(cb_ + 0x400))(); SAY(" returned"); SAY(" handler called %d times", hits); put_row(); NEXT_PROCESS(); }
}
static int walk_kind;
static void *CALLBACK own_table(HANDLE p, DWORD64 a) { DWORD64 b; (void)p; return RtlLookupFunctionEntry(a, &b, NULL); }
static DWORD64 CALLBACK own_base(HANDLE p, DWORD64 a) { DWORD64 b = 0; (void)p; return RtlLookupFunctionEntry(a, &b, NULL) ? b : 0; }
static void walk(void)
{
    CONTEXT x; STACKFRAME64 s; int i, prog = 0; char b[8]; (void)b; RtlCaptureContext(&x); memset(&s, 0, sizeof s); s.AddrPC.Offset = x.Rip; s.AddrFrame.Offset = x.Rbp; s.AddrStack.Offset = x.Rsp; s.AddrPC.Mode = s.AddrFrame.Mode = s.AddrStack.Mode = AddrModeFlat;
    for (i = 0; i < 30; i++) { const char *p; BOOL k; SetLastError(0); k = StackWalk64(IMAGE_FILE_MACHINE_AMD64, GetCurrentProcess(), GetCurrentThread(), &s, &x, NULL, walk_kind & 4 ? own_table : walk_kind & 2 ? NULL : SymFunctionTableAccess64, walk_kind & 4 ? own_base : walk_kind & 2 ? NULL : SymGetModuleBase64, NULL); if (!k) { SAY(" end/%lu", GetLastError()); return; } p = place(s.AddrPC.Offset); if (!strcmp(p, "program")) { if (!prog) SAY(" program"); prog = 1; } else { SAY(" %s", p); prog = 0; } if (!s.AddrPC.Offset) return; }
}
static __declspec(noinline) void in_p(void) { if (raise_in == 1) RaiseException(0xE0001440, 0, 0, NULL); if (raise_in == 11) walk(); hits += 0; }
static __declspec(noinline) void in_c(void) { if (raise_in == 2) RaiseException(0xE0001440, 0, 0, NULL); if (raise_in == 12) walk(); hits += 0; }
static void grp_walk(int arg)
{
    int i, k; (void)arg;
    for (k = 0; k < 6; k++) for (i = 0; i < 2; i++) if (CASE("%s%s.from_the_callee_of_%s", k & 1 ? "SymInitialize_with_modules" : "SymInitialize_without_modules", k & 4 ? ".own_callbacks" : k & 2 ? ".no_callbacks" : "", i ? "C" : "P")) { o_[0] = 0; build(); SetEnvironmentVariableA("_NT_SYMBOL_PATH", "."); SymSetOptions(SYMOPT_DEFERRED_LOADS); if (!SymInitialize(GetCurrentProcess(), ".", k & 1)) SAY(" SymInitialize=0/%lu", GetLastError()); SAY(" SymFunctionTableAccess64(P)=%s", SymFunctionTableAccess64(GetCurrentProcess(), (DWORD64)(ULONG_PTR)cb_ + 0x111) ? "an entry" : "NULL"); SAY(" SymGetModuleBase64(P)=%s;", SymGetModuleBase64(GetCurrentProcess(), (DWORD64)(ULONG_PTR)cb_ + 0x111) == (DWORD64)(ULONG_PTR)cb_ ? "the table's base" : SymGetModuleBase64(GetCurrentProcess(), (DWORD64)(ULONG_PTR)cb_ + 0x111) ? "another" : "0"); walk_kind = k; raise_in = 11 + i; ((void (*)(void))(void *)(cb_ + 0x400))(); put_row(); NEXT_PROCESS(); }
}
#define IPR Rip
#else
static void grp_unwind(int arg) { (void)arg; if (CASE("x64_only")) { o_[0] = 0; SKIPROW("x64 only"); } }
static void grp_walk(int arg) { (void)arg; if (CASE("x64_only")) { o_[0] = 0; SKIPROW("x64 only"); } }
#define IPR Eip
#endif

/* ==== insn ==== */
static int in_ = 0, seen_, ctx_wanted; static BYTE *dat;
static DWORD mx(const CONTEXT *c) {
#if defined(_M_X64) || defined(__x86_64__)
    return c->MxCsr;
#else
    DWORD v; memcpy(&v, c->ExtendedRegisters + 24, 4); return v;
#endif
}
static LONG CALLBACK insn_veh(EXCEPTION_POINTERS *e)
{
    EXCEPTION_RECORD *r = e->ExceptionRecord; CONTEXT *c = e->ContextRecord; ULONG_PTR ip = c->IPR; DWORD i, v = 0x1F80;
    if (!in_ || ip - (ULONG_PTR)cb_ >= 0x100000) return EXCEPTION_CONTINUE_SEARCH;
    if (seen_++ > 3) TerminateProcess(GetCurrentProcess(), 0x77);
    SAY(" code=%08lX flags=%lX parameters=%lu", r->ExceptionCode, r->ExceptionFlags, r->NumberParameters); for (i = 0; i < r->NumberParameters && i < 4; i++) SAY(" %llX", (unsigned long long)r->ExceptionInformation[i]);
    SAY(" address=%+d ip=%+d", (int)((ULONG_PTR)r->ExceptionAddress - (ULONG_PTR)cb_), (int)(ip - (ULONG_PTR)cb_));
    if (ctx_wanted == 1) SAY(" mxcsr=%lX", mx(c));
    if (ctx_wanted == 2) {
#if defined(_M_X64) || defined(__x86_64__)
        SAY(" x87 status=%X control=%X", c->FltSave.StatusWord, c->FltSave.ControlWord);
#else
        SAY(" x87 status=%lX control=%lX", c->FloatSave.StatusWord & 0xFFFF, c->FloatSave.ControlWord & 0xFFFF);
#endif
    }
    if (ctx_wanted == 3) { LONG *x = (LONG *)(c + 1); SAY(" ContextFlags=%lX", c->ContextFlags); if (c->ContextFlags & 0x40) { ULONGLONG m[2]; memcpy(m, (BYTE *)x + x[4], 16); SAY(" CONTEXT_EX all=%ld/%ld legacy=%ld/%ld xstate=%ld/%ld mask=%llX compaction=%llX", x[0], x[1], x[2], x[3], x[4], x[5], m[0], m[1]); } c->IPR = ip + 2; return EXCEPTION_CONTINUE_EXECUTION; }
    c->IPR = (ULONG_PTR)cb_ + 0xF00; (void)v;
#if defined(_M_X64) || defined(__x86_64__)
    c->MxCsr = 0x1F80; c->FltSave.MxCsr = 0x1F80;
#else
    memcpy(c->ExtendedRegisters + 24, &v, 4);
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
static DWORD run_code(const BYTE *b, int n)
{
    static const BYTE res[] = { 0xDB, 0xE3, 0xC3 }, ld[] = { 0x8B, 0x4C, 0x24, 0x04 }; int at = 0; DWORD r;
    if (!cb_) { cb_ = VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE); dat = cb_ + 0x1000; AddVectoredExceptionHandler(1, insn_veh); }
    memset(cb_, 0x90, 0xF00); bytes(0xF00, res, 3); if (!B64) { bytes(0x20, ld, 4); at = 0x24; } else at = 0x20; bytes(at, b, (size_t)n); cb_[at + n] = 0xC3; SAY("(code at +%d)", at); in_ = 1; seen_ = 0; FlushInstructionCache(GetCurrentProcess(), cb_, 0x1000); r = ((DWORD (*)(void *))(void *)(cb_ + 0x20))(dat); in_ = 0; if (!seen_) SAY(" no exception"); return r;
}
static void cpu(int l, int s, unsigned *r) {
#ifdef _MSC_VER
    __cpuidex((int *)r, l, s);
#else
    __cpuid_count(l, s, r[0], r[1], r[2], r[3]);
#endif
}
static void grp_insn(int arg)
{
    static const BYTE mulss[] = { 0x0F, 0xAE, 0x11, 0xF3, 0x0F, 0x10, 0x41, 0x08, 0xF3, 0x0F, 0x59, 0x41, 0x04 }, divss[] = { 0x0F, 0xAE, 0x11, 0xF3, 0x0F, 0x10, 0x41, 0x08, 0x0F, 0x57, 0xC9, 0xF3, 0x0F, 0x5E, 0xC1 }, mulsd[] = { 0x0F, 0xAE, 0x11, 0xF2, 0x0F, 0x10, 0x41, 0x18, 0xF2, 0x0F, 0x59, 0x41, 0x10 };
    static const BYTE fmul[] = { 0xD9, 0x69, 0x0C, 0xDD, 0x41, 0x18, 0xDC, 0x49, 0x10, 0x9B }, fld[] = { 0xD9, 0x69, 0x0C, 0xDD, 0x41, 0x10, 0x9B }, fdiv[] = { 0xD9, 0x69, 0x0C, 0xDD, 0x41, 0x18, 0xDC, 0x71, 0x20, 0x9B }, fdivn[] = { 0xD9, 0x69, 0x0C, 0xDD, 0x41, 0x18, 0xDC, 0x71, 0x20, 0x90, 0x90, 0x9B }, fdivf[] = { 0xD9, 0x69, 0x0C, 0xDD, 0x41, 0x18, 0xDC, 0x71, 0x20, 0x90, 0xD9, 0xE8 }, finv[] = { 0xD9, 0x69, 0x0C, 0xD9, 0xEE, 0xDC, 0x71, 0x20, 0x9B };
    static const BYTE l1[] = { 0xF0, 0x0F, 0x0B }, l2[] = { 0xF0, 0x90 }, l3[] = { 0xF0, 0x89, 0xC0 }, l4[] = { 0xF0, 0x01, 0xC0 }, l5[] = { 0xF0, 0xF3, 0x90 }, i3[] = { 0xCD, 0x03 }, i4[] = { 0xCC }, ud[] = { 0x0F, 0x0B }, pmc[] = { 0x31, 0xC9, 0x0F, 0x33 }, xg[] = { 0xB9, 5, 0, 0, 0, 0x0F, 0x01, 0xD0 }, xg1[] = { 0xB9, 1, 0, 0, 0, 0x0F, 0x01, 0xD0 }, i80[] = { 0xCD, 0x80 }, i21[] = { 0xCD, 0x21 }, xs[] = { 0x31, 0xC9, 0x31, 0xC0, 0x31, 0xD2, 0x0F, 0x01, 0xD1 };
    static const BYTE rk[] = { 0x48, 0xA1, 0, 0x10, 0, 0, 0x80, 0xF7, 0xFF, 0xFF }, rk0[] = { 0x48, 0xA1, 0, 0, 0, 0, 0x80, 0xF7, 0xFF, 0xFF }, rk1[] = { 0x48, 0xA1, 0, 0, 0, 0, 0, 0x80, 0xFF, 0xFF }, rn[] = { 0x48, 0xA1, 0x78, 0x56, 0x34, 0x12, 0x78, 0x56, 0x34, 0x12 }, wk[] = { 0x48, 0xA3, 0, 0x10, 0, 0, 0x80, 0xF7, 0xFF, 0xFF }, r32[] = { 0xA1, 0, 0x10, 0xFE, 0x7F }, r33[] = { 0xA1, 0, 0, 0, 0xC0 };
#define C(n, b, mxc, cw, w, only) { n, b, sizeof b, mxc, cw, w, only }
    static const struct { const char *n; const BYTE *b; int len; DWORD mx; WORD cw; int w, only; } c[] = { C("denormal.mulss.all_unmasked", mulss, 0, 0x37F, 1, 0), C("denormal.mulss.only_denormal_unmasked", mulss, 0x1E80, 0x37F, 1, 0), C("denormal.mulsd.all_unmasked", mulsd, 0, 0x37F, 1, 0), C("denormal.fmul.all_unmasked", fmul, 0x1F80, 0x340, 2, 0), C("denormal.fmul.only_denormal_unmasked", fmul, 0x1F80, 0x37D, 2, 0), C("denormal.fld", fld, 0x1F80, 0x340, 2, 0),
        C("zero_divide.divss", divss, 0, 0x37F, 1, 0), C("zero_divide.fdiv_fwait", fdiv, 0x1F80, 0x340, 2, 0), C("zero_divide.fdiv_nop_nop_fwait", fdivn, 0x1F80, 0x340, 2, 0), C("zero_divide.fdiv_nop_fld1", fdivf, 0x1F80, 0x340, 2, 0), C("invalid.fldz_fdiv_fwait", finv, 0x1F80, 0x340, 2, 0),
        C("lock_ud2", l1, 0x1F80, 0x37F, 0, 0), C("lock_nop", l2, 0x1F80, 0x37F, 0, 0), C("lock_mov_eax_eax", l3, 0x1F80, 0x37F, 0, 0), C("lock_add_eax_eax", l4, 0x1F80, 0x37F, 0, 0), C("lock_pause", l5, 0x1F80, 0x37F, 0, 0), C("int_3_two_bytes", i3, 0x1F80, 0x37F, 0, 0), C("int3_one_byte", i4, 0x1F80, 0x37F, 0, 0), C("ud2", ud, 0x1F80, 0x37F, 0, 0), C("rdpmc", pmc, 0x1F80, 0x37F, 0, 0), C("xgetbv_5", xg, 0x1F80, 0x37F, 0, 0), C("xgetbv_1", xg1, 0x1F80, 0x37F, 0, 0), C("xsetbv_0", xs, 0x1F80, 0x37F, 0, 0), C("int_80h", i80, 0x1F80, 0x37F, 0, 0), C("int_21h", i21, 0x1F80, 0x37F, 0, 0),
        C("read_FFFFF78000001000", rk, 0x1F80, 0x37F, 0, 1), C("read_FFFFF78000000000", rk0, 0x1F80, 0x37F, 0, 1), C("read_FFFF800000000000", rk1, 0x1F80, 0x37F, 0, 1), C("read_not_canonical", rn, 0x1F80, 0x37F, 0, 1), C("write_FFFFF78000001000", wk, 0x1F80, 0x37F, 0, 1), C("read_7FFE1000", r32, 0x1F80, 0x37F, 0, 2), C("read_C0000000", r33, 0x1F80, 0x37F, 0, 2) };
    static const BYTE y[] = { 0xC5, 0xFD, 0x76, 0xC0, 0x0F, 0x0B, 0xC4, 0xE3, 0x7D, 0x39, 0xC1, 0x01, 0xC5, 0xF9, 0x7E, 0xC8, 0xC5, 0xF8, 0x77 }, z3[] = { 0xB8, 0x40, 0x14, 0, 0, 0x62, 0xF2, 0x7D, 0x48, 0x7C, 0xD8, 0x0F, 0x0B, 0x62, 0xF3, 0x7D, 0x48, 0x39, 0xD9, 0x03, 0xC5, 0xF9, 0x7E, 0xC8, 0xC5, 0xF8, 0x77 }, z16[] = { 0xB8, 0x40, 0x14, 0, 0, 0x62, 0xE2, 0x7D, 0x48, 0x7C, 0xC0, 0xC5, 0xF8, 0x92, 0xC8, 0x0F, 0x0B, 0x62, 0xE1, 0x7D, 0x08, 0x7E, 0xC0, 0xC5, 0xF8, 0x93, 0xD1, 0xC1, 0xE2, 0x10, 0x09, 0xD0, 0xC5, 0xF8, 0x77 }, vz[] = { 0xC5, 0xF8, 0x77, 0x0F, 0x0B };
    int i; unsigned r[4]; DWORD64 (WINAPI *xf)(void) = (void *)GET(g_k32, "GetEnabledXStateFeatures"); DWORD64 en = xf ? xf() : 0; int a2, a5; (void)arg; cpu(7, 0, r); a2 = (r[1] >> 5 & 1) && (en & 4); a5 = (r[1] >> 16 & 1) && (en & 0xE0) == 0xE0;
    if (CASE("processor")) { o_[0] = 0; SAY("AVX2=%d AVX512F=%d enabled features=%llX", r[1] >> 5 & 1, r[1] >> 16 & 1, en); put_row(); }
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) if (CASE("%s", c[i].n)) { static const DWORD dn = 1; static const float one = 1; static const ULONGLONG dd = 1; static const double d1 = 1, d0 = 0; o_[0] = 0; if (c[i].only && c[i].only != (B64 ? 1 : 2)) { SKIPROW("the other architecture"); continue; } if (!cb_) { run_code((const BYTE *)"\x90", 1); o_[0] = 0; } memcpy(dat, &c[i].mx, 4); memcpy(dat + 4, &dn, 4); memcpy(dat + 8, &one, 4); memcpy(dat + 12, &c[i].cw, 2); memcpy(dat + 16, &dd, 8); memcpy(dat + 24, &d1, 8); memcpy(dat + 32, &d0, 8); ctx_wanted = c[i].w; run_code(c[i].b, c[i].len); put_row(); NEXT_PROCESS(); }
    for (i = 0; i < 4; i++) if (CASE("context.%s", i == 0 ? "upper_halves_empty" : i == 1 ? "ymm0" : i == 2 ? "zmm3" : "zmm16_and_k1")) { DWORD v; o_[0] = 0; if (i == 3 && !B64) { SKIPROW("x64 only"); continue; } if (i < 2 ? !a2 : !a5) { SKIPROW(i < 2 ? "the processor has no AVX2" : "the processor has no AVX-512"); continue; } ctx_wanted = 3; v = i == 0 ? run_code(vz, sizeof vz) : i == 1 ? run_code(y, sizeof y) : i == 2 ? run_code(z3, sizeof z3) : run_code(z16, sizeof z16); if (i) SAY(" afterwards=%08lX", v); put_row(); NEXT_PROCESS(); }
}

/* ==== exit ==== */
static volatile LONG vh; static LONG CALLBACK bad_veh(EXCEPTION_POINTERS *e) { (void)e; InterlockedIncrement(&vh); *(volatile int *)(ULONG_PTR)8 = 1; return 0; }
static int kid(int k)
{
    EXCEPTION_RECORD r; CONTEXT c; static const BYTE sp0[] = { 0x31, 0xE4, 0x0F, 0x0B }, sp1[] = { 0x31, 0xE4, 0xCC }, sp2[] = { 0x31, 0xE4, 0x50 }, sp3[] = { 0x31, 0xE4, 0x31, 0xC0, 0x8B, 0x00 }; BYTE *p; SetErrorMode(3 | 0x8000); memset(&r, 0, sizeof r); r.ExceptionCode = 0xE0001234; r.ExceptionAddress = (void *)kid; memset(&c, 0, sizeof c); RtlCaptureContext(&c);
    switch (k) { case 0: RaiseFailFastException(NULL, NULL, 0); break; case 1: RaiseFailFastException(&r, NULL, 0); break; case 2: RaiseFailFastException(&r, NULL, 1); break; case 3: RaiseFailFastException(NULL, NULL, 1); break; case 4: RaiseFailFastException(NULL, &c, 0); break; case 5: RaiseFailFastException(&r, &c, 0); break; case 6: r.ExceptionCode = 0; RaiseFailFastException(&r, &c, 0); break; case 7: r.ExceptionCode = 0xC0000005; r.ExceptionFlags = 1; RaiseFailFastException(&r, &c, 0); break;
        case 8: AddVectoredExceptionHandler(1, bad_veh); *(volatile int *)(ULONG_PTR)4 = 1; break; case 9: AddVectoredExceptionHandler(1, bad_veh); RaiseException(0xE0001440, 0, 0, NULL); break; case 10: case 11: case 12: case 13: p = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE); if (k == 10) memcpy(p, sp0, 4); else if (k == 11) memcpy(p, sp1, 3); else if (k == 12) memcpy(p, sp2, 3); else memcpy(p, sp3, 6); ((void (*)(void))(void *)p)(); break; case 14: TerminateProcess(GetCurrentProcess(), 0xC0000602); break; case 15: *(volatile int *)(ULONG_PTR)4 = 1; break; case 16: RaiseFailFastException((EXCEPTION_RECORD *)(ULONG_PTR)0x1234, NULL, 0); break; case 17: r.ExceptionCode = 0xC06D007F; RaiseFailFastException(&r, NULL, 0); break; }
    return 5;
}
static void grp_exit(int arg)
{
    static const char *const n[] = { "RaiseFailFastException.NULL_NULL_0", "RaiseFailFastException.record_E0001234", "RaiseFailFastException.record_E0001234.flag_1", "RaiseFailFastException.NULL_NULL_1", "RaiseFailFastException.context_only", "RaiseFailFastException.record_and_context", "RaiseFailFastException.record_with_code_0", "RaiseFailFastException.record_C0000005_noncontinuable", "vectored_handler_always_faults.access_violation", "vectored_handler_always_faults.RaiseException", "stack_pointer_0.ud2", "stack_pointer_0.int3", "stack_pointer_0.push", "stack_pointer_0.read_of_0", "control.TerminateProcess_C0000602", "control.access_violation", "RaiseFailFastException.record_1234h_not_readable", "RaiseFailFastException.record_C06D007F" }; int i; (void)arg;
    for (i = 0; i < 18; i++) if (CASE("%s", n[i])) { WCHAR a[30], me[MAX_PATH]; HANDLE p; DWORD code = 0, w; o_[0] = 0; GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(a, 30, L"kid %d", i); p = start(me, a, NULL); if (!p) { SAY("not started %lu", GetLastError()); put_row(); continue; } w = WaitForSingleObject(p, 10000); if (w) TerminateProcess(p, 0xDEAD); WaitForSingleObject(p, 1000); GetExitCodeProcess(p, &code); CloseHandle(p); SAY("exit code=%08lX%s", code, w ? " (ended by force)" : ""); put_row(); }
}
static const Group groups[] = { { "unwind", grp_unwind, 0, 0, 12000 }, { "walk", grp_walk, 0, 0, 12000 }, { "insn", grp_insn, 0, 0, 25000 }, { "exit", grp_exit, 0, 0, 40000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; if (argc == 3 && !strcmp(argv[1], "kid")) return kid(atoi(argv[2])); return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440exc2"); }
