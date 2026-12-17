/* Wave 1006: Win11 26100 parity of SEH, context capture and the x64 unwinder (tools/win_probe/trap):
 *   RtlVirtualUnwind: UWOP_SAVE_NONVOL_FAR restores the register but sets no KNONVOLATILE_CONTEXT_POINTERS entry
 *   RaiseException / RtlRaiseException: the handler's context is CONTEXT_XSTATE (with AVX), x64 without debug registers
 *   x64: continuing a noncontinuable exception raises STATUS_NONCONTINUABLE_EXCEPTION afresh (0x81, no nested record)
 *   RtlCaptureContext: Windows' selectors; x64 leaves the flags of its "add rsp" (ZF clear), i386 the caller's flags
 *   and reports the caller's caller through the EBP chain; i386 fault contexts carry FS 0x53 / GS 0x2b
 *   x64 qsort & co.: an exception from the program's comparator walks through the CRT into the program's handler,
 *   also from a nested sort, and a fault of the CRT itself (bad array) unwinds the caller's frames once
 *   the vectored handlers run on the faulting stack, less than 4 KB below the fault (Go's goroutine stack budget)
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } } while (0)

static FARPROC gp(const char *dll, const char *fn) { HMODULE m = LoadLibraryA(dll); return m ? GetProcAddress(m, fn) : NULL; }
static BOOL have_avx(void) { return IsProcessorFeaturePresent(39 /* PF_AVX_INSTRUCTIONS_AVAILABLE */); }

/* ------------------------------------------------------------------ raise contexts */
static DWORD r_flags, r_seg[4];
static int r_ex_ok;
static LONG CALLBACK raise_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != 0xE0071001u) return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT *c = ep->ContextRecord;
    r_flags = c->ContextFlags;
    r_seg[0] = c->SegDs; r_seg[1] = c->SegEs; r_seg[2] = c->SegFs; r_seg[3] = c->SegGs;
    r_ex_ok = 1;
    if (c->ContextFlags & 0x40) {   /* CONTEXT_EX behind the CONTEXT: Legacy names the CONTEXT */
        LONG off; ULONG len;
        memcpy(&off, (BYTE *)(c + 1) + 8, 4); memcpy(&len, (BYTE *)(c + 1) + 12, 4);
        r_ex_ok = off == -(LONG)sizeof(CONTEXT) && len == sizeof(CONTEXT);
    }
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void test_raise_flags(void)
{
#ifdef _WIN64
    const DWORD base = 0x10000f;   /* no CONTEXT_DEBUG_REGISTERS (Win11 x64: 0x10004f) */
#else
    const DWORD base = 0x1003f;    /* WOW64: 0x1007f */
#endif
    DWORD want = base | (have_avx() ? 0x40 : 0);
    PVOID h = AddVectoredExceptionHandler(1, raise_veh);
    ULONG_PTR args[2] = { 1, 2 };
    r_flags = 0;
    RaiseException(0xE0071001u, 0, 2, args);
    CHECK(r_flags == want, "RaiseException ContextFlags %#lx, want %#lx", r_flags, want);
    CHECK(r_ex_ok, "RaiseException: CONTEXT_EX behind an XSTATE context");
#ifdef _WIN64
    CHECK(r_seg[0] == 0x2b && r_seg[1] == 0x2b && r_seg[2] == 0x53 && r_seg[3] == 0x2b, "raise segs %lx/%lx/%lx/%lx", r_seg[0], r_seg[1], r_seg[2], r_seg[3]);
#else
    CHECK(r_seg[2] == 0x53 && r_seg[3] == 0x2b, "raise fs/gs %lx/%lx", r_seg[2], r_seg[3]);
#endif
    EXCEPTION_RECORD rec = { 0xE0071001u, 0, NULL, NULL, 0, { 0 } };
    void (WINAPI *rtl_raise)(EXCEPTION_RECORD *) = (void (WINAPI *)(EXCEPTION_RECORD *))(void *)gp("ntdll.dll", "RtlRaiseException");
    r_flags = 0;
    if (rtl_raise) rtl_raise(&rec);
    CHECK(r_flags == want, "RtlRaiseException ContextFlags %#lx, want %#lx", r_flags, want);
    RemoveVectoredExceptionHandler(h);
}

/* ------------------------------------------------------------------ hardware fault: where the VEH runs */
void av_probe(void *p); extern char av_insn[];
#ifdef _WIN64
__asm__(".text\n.globl av_probe\nav_probe:\n.globl av_insn\nav_insn:\n\tmovl (%rcx), %eax\n\tret\n");
#define PC(c) (c)->Rip
#define SP(c) (c)->Rsp
#else
__asm__(".text\n.globl _av_probe\n_av_probe:\n\tmovl 4(%esp), %ecx\n.globl _av_insn\n_av_insn:\n\tmovl (%ecx), %eax\n\tret\n");
#define PC(c) (c)->Eip
#define SP(c) (c)->Esp
#endif
static uintptr_t av_depth, av_here;
static DWORD av_fs, av_gs;
static int av_hit;
static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    CONTEXT *c = ep->ContextRecord;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || PC(c) != (ULONG_PTR)av_insn) return EXCEPTION_CONTINUE_SEARCH;
    av_here = (uintptr_t)__builtin_frame_address(0);
    av_depth = (uintptr_t)SP(c) - av_here;
    av_fs = c->SegFs; av_gs = c->SegGs;
    av_hit++;
    PC(c) += 2;   /* movl (%reg), %eax */
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void test_veh_stack(void)
{
    PVOID h = AddVectoredExceptionHandler(1, av_veh);
    av_probe(NULL);
    RemoveVectoredExceptionHandler(h);
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    CHECK(av_hit == 1, "AV seen %d times", av_hit);
    CHECK(av_here >= (uintptr_t)tib->StackLimit && av_here < (uintptr_t)tib->StackBase, "VEH frame %p outside the thread's stack [%p, %p)",
          (void *)av_here, tib->StackLimit, tib->StackBase);
    CHECK(av_depth < 4096, "VEH runs %#lx bytes below the fault (Go keeps 4 KB for the dispatch)", (unsigned long)av_depth);
#ifndef _WIN64
    CHECK(av_fs == 0x53 && av_gs == 0x2b, "fault context fs/gs %lx/%lx, want 53/2b", av_fs, av_gs);
#endif
}

/* ------------------------------------------------------------------ RtlCaptureContext */
#ifdef _WIN64
/* rax = ZF after RtlCaptureContext (xor set it before the call) */
int cap_zf(void *fn, CONTEXT *c);
__asm__(".text\n.globl cap_zf\ncap_zf:\n\tsubq $40, %rsp\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\txorl %edx, %edx\n"
        "\tcall *%rax\n\tsetz %al\n\tmovzbl %al, %eax\n\taddq $40, %rsp\n\tret\n");
static void test_capture(void)
{
    CONTEXT c;
    memset(&c, 0, sizeof c);
    int zf = cap_zf((void *)gp("kernel32.dll", "RtlCaptureContext"), &c);
    CHECK(c.SegDs == 0x2b && c.SegEs == 0x2b && c.SegFs == 0x53 && c.SegGs == 0x2b, "capture segs %x/%x/%x/%x", c.SegDs, c.SegEs, c.SegFs, c.SegGs);
    CHECK(c.SegCs == 0x33 && c.SegSs == 0x2b, "capture cs/ss %x/%x", c.SegCs, c.SegSs);
    CHECK(c.ContextFlags == 0x10000f, "capture flags %#lx", c.ContextFlags);
    CHECK(!zf, "ZF after RtlCaptureContext: Windows' ends with add rsp (ZF clear)");
}
#else
/* the caller has an EBP frame at 'frame': Windows reports its caller (frame[0] ebp, frame[1] eip, esp frame + 8);
 * stc before the call: returns CF after it */
int __stdcall cap_chain(void *fn, CONTEXT *c, void *frame);
__asm__(".text\n.globl _cap_chain@12\n_cap_chain@12:\n\tpushl %ebp\n\tmovl 16(%esp), %ebp\n\tpushl 12(%esp)\n\tmovl 12(%esp), %eax\n"
        "\tstc\n\tcall *%eax\n\tsetc %al\n\tmovzbl %al, %eax\n\tpopl %ebp\n\tret $12\n");
static void test_capture(void)
{
    static DWORD frame[2] = { 0x8EB00000u, 0x8E100000u };
    CONTEXT c;
    memset(&c, 0, sizeof c);
    int cf = cap_chain((void *)gp("kernel32.dll", "RtlCaptureContext"), &c, frame);
    CHECK(c.Ebp == 0x8EB00000u && c.Eip == 0x8E100000u && c.Esp == (DWORD)(uintptr_t)frame + 8,
          "capture ebp/eip/esp %#lx/%#lx/%#lx", c.Ebp, c.Eip, c.Esp);
    CHECK(c.SegFs == 0x53 && c.SegGs == 0x2b, "capture fs/gs %lx/%lx", c.SegFs, c.SegGs);
    CHECK(c.ContextFlags == 0x10007, "capture flags %#lx", c.ContextFlags);
    CHECK(cf == 1 && (c.EFlags & 1), "RtlCaptureContext keeps the caller's flags (CF %d, EFlags %#lx)", cf, c.EFlags);
}
#endif

#ifdef _WIN64
/* ------------------------------------------------------------------ RtlVirtualUnwind: the far saves */
static void test_unwind_far(void)
{
    BYTE *img = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    DWORD64 *stk = (DWORD64 *)VirtualAlloc(NULL, 0x110000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!img || !stk) { CHECK(0, "alloc"); return; }
    static const BYTE code[] = {
        0x53,                                                   /* push rbx */
        0x48, 0x81, 0xEC, 0x18, 0x00, 0x10, 0x00,               /* sub rsp, 0x100018 */
        0x48, 0x89, 0xB4, 0x24, 0x00, 0x00, 0x08, 0x00,         /* mov [rsp+0x80000], rsi */
        0x44, 0x0F, 0x29, 0x84, 0x24, 0x00, 0x00, 0x10, 0x00,   /* movaps [rsp+0x100000], xmm8 */
        0x90, 0xC3 };                                           /* nop (pc); (never run) */
    memcpy(img, code, sizeof code);
    /* UNWIND_INFO v1, prolog 25, 10 codes: SAVE_XMM128_FAR xmm8, SAVE_NONVOL_FAR rsi, ALLOC_LARGE (32-bit), PUSH_NONVOL rbx */
    static const BYTE info[] = { 0x01, 25, 10, 0x00,
        25, 0x89, 0x00, 0x00, 0x10, 0x00,
        16, 0x65, 0x00, 0x00, 0x08, 0x00,
        8, 0x11, 0x18, 0x00, 0x10, 0x00,
        1, 0x30 };
    memcpy(img + 0x100, info, sizeof info);
    static RUNTIME_FUNCTION rf;
    rf.BeginAddress = 0; rf.EndAddress = sizeof code; rf.UnwindData = 0x100;
    CHECK(RtlAddFunctionTable(&rf, 1, (DWORD64)img), "RtlAddFunctionTable");
    DWORD64 *s = stk;
    for (DWORD i = 0; i < 0x110000 / 8; i++) stk[i] = 0x5354000000000000ull | i;
    CONTEXT ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.ContextFlags = CONTEXT_FULL;
    ctx.Rsp = (DWORD64)s; ctx.Rip = (DWORD64)img + 25;
    ctx.Rbx = ctx.Rsi = 0xC0C0;
    KNONVOLATILE_CONTEXT_POINTERS nvp;
    memset(&nvp, 0, sizeof nvp);
    DWORD64 base = 0, est = 0;
    PVOID hd = NULL;
    PRUNTIME_FUNCTION fe = RtlLookupFunctionEntry(ctx.Rip, &base, NULL);
    CHECK(fe && base == (DWORD64)img, "lookup %p base %#llx", (void *)fe, (unsigned long long)base);
    if (fe) RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, ctx.Rip, fe, &ctx, &hd, &est, &nvp);
    CHECK(ctx.Rsp == (DWORD64)s + 0x100028, "rsp %#llx", (unsigned long long)(ctx.Rsp - (DWORD64)s));
    CHECK(ctx.Rsi == s[0x80000 / 8] && ctx.Rbx == s[0x100018 / 8], "rsi/rbx restored %#llx/%#llx", (unsigned long long)ctx.Rsi, (unsigned long long)ctx.Rbx);
    CHECK(nvp.IntegerContext[3] == &s[0x100018 / 8], "rbx pointer %p", (void *)nvp.IntegerContext[3]);
    CHECK(!nvp.IntegerContext[6], "SAVE_NONVOL_FAR leaves the rsi pointer unset (Win11), got %p", (void *)nvp.IntegerContext[6]);
    CHECK(nvp.FloatingContext[8] == (PM128A)&s[0x100000 / 8], "xmm8 pointer %p", (void *)nvp.FloatingContext[8]);
    RtlDeleteFunctionTable(&rf);
    VirtualFree(stk, 0, MEM_RELEASE);
    VirtualFree(img, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ noncontinuable, through a frame handler */
void nc_f(void); extern char nc_resume[];
__asm__(".text\n.globl nc_f\n.def nc_f; .scl 2; .type 32; .endef\n.seh_proc nc_f\nnc_f:\n"
        "\tsubq $40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n\t.seh_handler nc_h, @except, @unwind\n"
        "\tcall nc_raise\n\tnop\n.globl nc_resume\nnc_resume:\n\tnop\n\taddq $40, %rsp\n\tret\n\t.seh_endproc\n");
void nc_raise(void) { RaiseException(0xE0007004u, EXCEPTION_NONCONTINUABLE, 0, NULL); }
static DWORD nc_code[2], nc_flags[2], nc_nest[2];
static int nc_n;
static CONTEXT nc_scratch;
EXCEPTION_DISPOSITION nc_h(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    (void)ctx;
    if (rec->ExceptionFlags & EXCEPTION_UNWINDING) return ExceptionContinueSearch;
    int n = nc_n++;
    if (n < 2) { nc_code[n] = rec->ExceptionCode; nc_flags[n] = rec->ExceptionFlags; nc_nest[n] = rec->ExceptionRecord ? rec->ExceptionRecord->ExceptionCode : 0; }
    if (n == 0) return ExceptionContinueExecution;
    RtlUnwindEx(frame, nc_resume, rec, NULL, &nc_scratch, dc->HistoryTable);
    return ExceptionContinueSearch;
}
static void test_noncontinuable(void)
{
    nc_f();
    CHECK(nc_n == 2, "noncontinuable: handler calls %d", nc_n);
    CHECK(nc_code[0] == 0xE0007004u && nc_flags[0] == 0x81 && !nc_nest[0], "first %#lx fl %#lx nest %#lx", nc_code[0], nc_flags[0], nc_nest[0]);
    CHECK(nc_code[1] == 0xC0000025u && nc_flags[1] == 0x81 && !nc_nest[1], "second %#lx fl %#lx nest %#lx (Win11 x64: 0x81, none)", nc_code[1], nc_flags[1], nc_nest[1]);
}

/* ------------------------------------------------------------------ an exception from qsort's comparator */
/* pass_call(fn, args[6]): calls fn with nonvolatiles at known values under a frame handler; 0: returned, 1: the
 * handler took an exception (resumed at pass_resume), | 2: a nonvolatile register came back wrong */
int pass_call(void *fn, const ULONG_PTR *args); extern char pass_resume[];
__asm__(".text\n.globl pass_call\n.def pass_call; .scl 2; .type 32; .endef\n.seh_proc pass_call\npass_call:\n"
        "\tpushq %rbx\n\t.seh_pushreg %rbx\n\tpushq %rsi\n\t.seh_pushreg %rsi\n\tpushq %rdi\n\t.seh_pushreg %rdi\n"
        "\tpushq %r12\n\t.seh_pushreg %r12\n\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n"
        "\t.seh_handler pass_h, @except, @unwind\n"
        "\tmovabsq $0x1111222233334444, %rbx\n\tmovabsq $0x5555666677778888, %rsi\n\tmovabsq $0x9999AAAABBBBCCCC, %rdi\n"
        "\tmovabsq $0xDDDDEEEEFFFF0001, %r12\n"
        "\tmovq %rcx, %rax\n\tmovq 0x20(%rdx), %r10\n\tmovq %r10, 0x20(%rsp)\n\tmovq 0x28(%rdx), %r10\n\tmovq %r10, 0x28(%rsp)\n"
        "\tmovq 0x18(%rdx), %r9\n\tmovq 0x10(%rdx), %r8\n\tmovq (%rdx), %rcx\n\tmovq 0x8(%rdx), %rdx\n"
        "\tcall *%rax\n\txorl %eax, %eax\n\tjmp 1f\n"
        ".globl pass_resume\npass_resume:\n\tmovl $1, %eax\n"
        "1:\tmovabsq $0x1111222233334444, %r10\n\tcmpq %r10, %rbx\n\tjne 2f\n\tmovabsq $0x5555666677778888, %r10\n\tcmpq %r10, %rsi\n\tjne 2f\n"
        "\tmovabsq $0x9999AAAABBBBCCCC, %r10\n\tcmpq %r10, %rdi\n\tjne 2f\n\tmovabsq $0xDDDDEEEEFFFF0001, %r10\n\tcmpq %r10, %r12\n\tje 3f\n"
        "2:\torl $2, %eax\n"
        "3:\taddq $56, %rsp\n\tpopq %r12\n\tpopq %rdi\n\tpopq %rsi\n\tpopq %rbx\n\tret\n\t.seh_endproc\n");
static CONTEXT pass_scratch;
static int pass_seen;
static DWORD pass_code = 0xE0071002u;
EXCEPTION_DISPOSITION pass_h(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    (void)ctx;
    if ((rec->ExceptionFlags & EXCEPTION_UNWINDING) || rec->ExceptionCode != pass_code) return ExceptionContinueSearch;
    pass_seen++;
    RtlUnwindEx(frame, pass_resume, rec, NULL, &pass_scratch, dc->HistoryTable);
    return ExceptionContinueSearch;
}
static int __cdecl cmp_raise(const void *a, const void *b) { (void)a; (void)b; RaiseException(0xE0071002u, 0, 0, NULL); return 0; }
static int __cdecl cmp_raise_s(void *c, const void *a, const void *b) { (void)c; (void)a; (void)b; RaiseException(0xE0071002u, 0, 0, NULL); return 0; }
static int __cdecl cmp_int(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
static int __cdecl cmp_neg(const void *a, const void *b) { (void)a; (void)b; return -1; }   /* the sort swaps: the CRT writes */
typedef void (__cdecl *qsort_fn)(void *, size_t, size_t, int (__cdecl *)(const void *, const void *));
static qsort_fn g_qs;
/* nested: the outer sort's comparator sorts again, and the inner comparator raises */
static int __cdecl cmp_nest(const void *a, const void *b)
{
    (void)a; (void)b;
    int in[4] = { 3, 1, 2, 0 };
    g_qs(in, 4, sizeof(int), cmp_raise);
    return 0;
}
/* fin_cmp: an outer sort's comparator under an unwind (__finally) handler; fin_body sorts a bad array, so the
 * CRT itself faults. The caller's handler must run once (phase 1) and the __finally once (phase 2). */
static int fin_seen;
int fin_body(void) { g_qs((void *)0x10, 4, sizeof(int), cmp_neg); return 0; }
EXCEPTION_DISPOSITION fin_h(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    (void)frame; (void)ctx; (void)dc;
    if (rec->ExceptionFlags & EXCEPTION_UNWINDING) fin_seen++;
    return ExceptionContinueSearch;
}
int fin_cmp(const void *a, const void *b);
__asm__(".text\n.globl fin_cmp\n.def fin_cmp; .scl 2; .type 32; .endef\n.seh_proc fin_cmp\nfin_cmp:\n"
        "\tsubq $40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n\t.seh_handler fin_h, @unwind\n"
        "\tcall fin_body\n\tnop\n\taddq $40, %rsp\n\tret\n\t.seh_endproc\n");
static void test_crt_nesting(const char *dll)
{
    g_qs = (qsort_fn)(void *)gp(dll, "qsort");
    if (!g_qs) return;
    int arr[4] = { 3, 1, 2, 0 };
    ULONG_PTR a[6] = { (ULONG_PTR)arr, 4, sizeof(int), (ULONG_PTR)cmp_nest };
    pass_seen = 0;
    int r = pass_call((void *)g_qs, a);
    CHECK(r == 1 && pass_seen == 1, "%s: nested qsort, inner comparator raises: result %d, handler %d (1, 1)", dll, r, pass_seen);
    /* a bad array: the AV is the CRT's, the walk goes from the comparator's frames up through the outer sort */
    a[3] = (ULONG_PTR)fin_cmp;
    pass_seen = fin_seen = 0;
    pass_code = 0xC0000005u;
    r = pass_call((void *)g_qs, a);
    pass_code = 0xE0071002u;
    CHECK(r == 1 && pass_seen == 1 && fin_seen == 1, "%s: qsort of a bad array: result %d, handler %d, __finally %d (1, 1, 1)", dll, r, pass_seen, fin_seen);
}
static void test_through_crt(const char *dll)
{
    static const char *const names[] = { "qsort", "qsort_s", "bsearch", "bsearch_s", "_lfind", "_lfind_s", "_lsearch", "_lsearch_s" };
    /* 70 rounds: more caught throws than the dispatcher's 64 nesting entries, so a leaked entry shows */
    for (int rep = 0, fails = g_fail; rep < 70 && fails == g_fail; rep++)
    for (int i = 0; i < 8; i++) {
        void *fn = (void *)gp(dll, names[i]);
        if (!fn) continue;
        int arr[4] = { 3, 1, 2, 0 }, key = 2;
        unsigned num = 4;
        ULONG_PTR a[6] = { 0 };
        int s = strstr(names[i], "_s") != NULL;
        void *cmp = s ? (void *)cmp_raise_s : (void *)cmp_raise;
        if (!strncmp(names[i], "qsort", 5)) { a[0] = (ULONG_PTR)arr; a[1] = 4; a[2] = sizeof(int); a[3] = (ULONG_PTR)cmp; a[4] = 0x1234; }
        else if (!strncmp(names[i], "bsearch", 7)) { a[0] = (ULONG_PTR)&key; a[1] = (ULONG_PTR)arr; a[2] = 4; a[3] = sizeof(int); a[4] = (ULONG_PTR)cmp; a[5] = 0x1234; }
        else { a[0] = (ULONG_PTR)&key; a[1] = (ULONG_PTR)arr; a[2] = (ULONG_PTR)&num; a[3] = sizeof(int); a[4] = (ULONG_PTR)cmp; a[5] = 0x1234; }
        pass_seen = 0;
        int r = pass_call(fn, a);
        CHECK(r == 1 && pass_seen == 1, "%s!%s: comparator's exception (round %d): result %d, handler %d (1, 1: caught above the CRT, registers kept)", dll, names[i], rep, r, pass_seen);
    }
    /* and the plain path still sorts and returns */
    void (__cdecl *qs)(void *, size_t, size_t, int (__cdecl *)(const void *, const void *)) =
        (void (__cdecl *)(void *, size_t, size_t, int (__cdecl *)(const void *, const void *)))(void *)gp(dll, "qsort");
    void *(__cdecl *bs)(const void *, const void *, size_t, size_t, int (__cdecl *)(const void *, const void *)) =
        (void *(__cdecl *)(const void *, const void *, size_t, size_t, int (__cdecl *)(const void *, const void *)))(void *)gp(dll, "bsearch");
    if (qs && bs) {
        int v[9] = { 9, 4, 7, 1, 8, 2, 6, 3, 5 }, k = 6;
        qs(v, 9, sizeof(int), cmp_int);
        int ok = 1;
        for (int i = 0; i < 9; i++) ok &= v[i] == i + 1;
        CHECK(ok, "%s!qsort sorts", dll);
        CHECK(bs(&k, v, 9, sizeof(int), cmp_int) == &v[5], "%s!bsearch finds", dll);
    }
}
#endif

int main(void)
{
    test_raise_flags();
    test_veh_stack();
    test_capture();
#ifdef _WIN64
    test_unwind_far();
    test_noncontinuable();
    test_crt_nesting("msvcrt.dll");
    test_crt_nesting("ucrtbase.dll");
    test_through_crt("msvcrt.dll");
    test_through_crt("ucrtbase.dll");
#endif
    if (g_fail) { printf("WAVE_1006 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1006 OK\n");
    return 0;
}
