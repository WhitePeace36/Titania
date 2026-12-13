/* Wave 647 real-game regression (ARC Raiders / The Finals — Embark Theia):
 *  (a) Faulting SEH LanguageHandler propagates to outer handler with EXCEPTION_NESTED_CALL (0x10)
 *      without infinite Phase-1 recursion / stack overflow (x64)
 *  (b) Windows x64 KiUserExceptionDispatcher prologue (`cld; mov rax, [rip+Wow64PrepareForException]`,
 *      no sub/add rsp,0x20 shift so [rsp+8] == &CONTEXT == rdx, E8 call to in-image RtlDispatchException)
 *  (c) ProcessInstrumentationCallback on exception preserves RCX (does not clobber RCX = cb) and
 *      ucontext_to_context populates CONTEXT_SEGMENTS + non-zero SegDs/SegEs/SegFs/SegGs (x64)
 *  (d) NtQuerySystemInformation + NtQuerySystemInformationEx classes 149 & 163 (x64 + i386) */
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s — ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004)
#endif

typedef NTSTATUS (WINAPI *ntqsi_t)(int, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *ntqsiex_t)(int, void *, ULONG, void *, ULONG, ULONG *);

#ifdef _WIN64

/* ------------------------------------------------------------------ (a) faulting LanguageHandler
 * Tests both:
 *  (a1) Windows NestedFrame scoping: inner handler faults on first call, sees EXCEPTION_NESTED_CALL (0x10)
 *       on second call and returns ExceptionContinueSearch; outer handler above NestedFrame sees 0x10 cleared.
 *  (a2) Runaway guard: blindly-faulting handler that ignores EXCEPTION_NESTED_CALL (e.g. handler on
 *       PAGE_NOACCESS) is bounded cleanly at 2 calls and propagates to outer handler without stack overflow. */
static volatile LONG a_lang_calls;
static volatile LONG a_lang_saw_nested;
static volatile LONG a_outer_calls;
static volatile DWORD a_outer_code;
static volatile DWORD a_outer_flags;
static volatile ULONG_PTR a_outer_addr;
static volatile int a_blind_mode;
static volatile int *a_noaccess;

extern char outer_seh_resume[];
void outer_seh_frame(void);
void inner_seh_frame(void);
void trigger_inner_exc(void);

void trigger_inner_exc(void)
{
    RaiseException(0xE0647001u, 0, 0, NULL);
}

EXCEPTION_DISPOSITION faulting_lang_handler(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    (void)frame; (void)ctx; (void)dc;
    if (rec->ExceptionFlags & EXCEPTION_UNWINDING) return ExceptionContinueSearch;
    LONG n = InterlockedIncrement(&a_lang_calls);
    if (rec->ExceptionFlags & 0x10u /* EXCEPTION_NESTED_CALL */) {
        InterlockedIncrement(&a_lang_saw_nested);
        if (!a_blind_mode) return ExceptionContinueSearch;
    }
    if (n > 8) return ExceptionContinueSearch; /* safety guard against runaway on broken builds */
    /* Fault inside LanguageHandler on PAGE_NOACCESS */
    *(volatile int *)a_noaccess = 0x1234;
    return ExceptionContinueSearch;
}

EXCEPTION_DISPOSITION outer_lang_handler(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    (void)ctx;
    if (rec->ExceptionFlags & EXCEPTION_UNWINDING) return ExceptionContinueSearch;
    InterlockedIncrement(&a_outer_calls);
    a_outer_code = rec->ExceptionCode;
    a_outer_flags = rec->ExceptionFlags;
    a_outer_addr = rec->NumberParameters >= 2 ? rec->ExceptionInformation[1] : 0;
    RtlUnwindEx(frame, outer_seh_resume, rec, NULL, dc->ContextRecord, dc->HistoryTable);
    return ExceptionContinueSearch;
}

__asm__(".text\n"
    ".globl outer_seh_frame\n.def outer_seh_frame; .scl 2; .type 32; .endef\n"
    ".seh_proc outer_seh_frame\n"
    "outer_seh_frame:\n"
    "    subq $40, %rsp\n"
    "    .seh_stackalloc 40\n"
    "    .seh_endprologue\n"
    "    .seh_handler outer_lang_handler, @except\n"
    "    call inner_seh_frame\n"
    "    nop\n"
    ".globl outer_seh_resume\n"
    "outer_seh_resume:\n"
    "    addq $40, %rsp\n"
    "    ret\n"
    "    .seh_endproc\n"
    ".globl inner_seh_frame\n.def inner_seh_frame; .scl 2; .type 32; .endef\n"
    ".seh_proc inner_seh_frame\n"
    "inner_seh_frame:\n"
    "    subq $40, %rsp\n"
    "    .seh_stackalloc 40\n"
    "    .seh_endprologue\n"
    "    .seh_handler faulting_lang_handler, @except\n"
    "    call trigger_inner_exc\n"
    "    nop\n"
    "    addq $40, %rsp\n"
    "    ret\n"
    "    .seh_endproc\n");

static void test_nested_faulting_handler(void)
{
    a_noaccess = (volatile int *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(a_noaccess != NULL, "VirtualAlloc PAGE_NOACCESS failed");
    if (!a_noaccess) return;

    /* (a1) Handler honoring EXCEPTION_NESTED_CALL: inner sees 0x10 on nested pass, outer sees 0x10 cleared */
    a_blind_mode = 0;
    a_lang_calls = 0; a_lang_saw_nested = 0;
    a_outer_calls = 0; a_outer_code = 0; a_outer_flags = 0; a_outer_addr = 0;
    outer_seh_frame();
    CHECK(a_lang_calls == 2, "a1 faulting_lang_handler called %ld times (want 2)", (long)a_lang_calls);
    CHECK(a_lang_saw_nested == 1, "a1 inner handler did not see EXCEPTION_NESTED_CALL (%ld)", (long)a_lang_saw_nested);
    CHECK(a_outer_calls == 1, "a1 outer_lang_handler called %ld times (want 1)", (long)a_outer_calls);
    CHECK(a_outer_code == EXCEPTION_ACCESS_VIOLATION, "a1 outer code=%#lx", (unsigned long)a_outer_code);
    CHECK((a_outer_flags & 0x10u) == 0, "a1 outer unexpectedly had EXCEPTION_NESTED_CALL flags=%#lx", (unsigned long)a_outer_flags);
    CHECK(a_outer_addr == (ULONG_PTR)a_noaccess, "a1 outer addr=%p want=%p", (void *)a_outer_addr, (const void *)a_noaccess);

    /* (a2) Blindly-faulting handler ignoring EXCEPTION_NESTED_CALL: bounded cleanly at 2 calls, no overflow */
    a_blind_mode = 1;
    a_lang_calls = 0; a_lang_saw_nested = 0;
    a_outer_calls = 0; a_outer_code = 0; a_outer_flags = 0; a_outer_addr = 0;
    outer_seh_frame();
    CHECK(a_lang_calls == 2, "a2 blind faulting_lang_handler called %ld times (want 2)", (long)a_lang_calls);
    CHECK(a_lang_saw_nested == 1, "a2 blind inner handler saw nested %ld times (want 1)", (long)a_lang_saw_nested);
    CHECK(a_outer_calls == 1, "a2 outer_lang_handler called %ld times (want 1)", (long)a_outer_calls);
    CHECK(a_outer_code == EXCEPTION_ACCESS_VIOLATION, "a2 outer code=%#lx", (unsigned long)a_outer_code);
    CHECK((a_outer_flags & 0x10u) == 0, "a2 outer unexpectedly had EXCEPTION_NESTED_CALL flags=%#lx", (unsigned long)a_outer_flags);
    CHECK(a_outer_addr == (ULONG_PTR)a_noaccess, "a2 outer addr=%p want=%p", (void *)a_outer_addr, (const void *)a_noaccess);

    VirtualFree((void *)a_noaccess, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ (b) KUED + Wow64PrepareForException */
volatile LONG wow_hits;
volatile ULONG_PTR wow_seen_rcx, wow_seen_rdx, wow_seen_rsp, wow_seen_rsp8;
static volatile ULONG_PTR b_veh_rec, b_veh_ctx;
static volatile LONG b_veh_hits;

extern void wow_hook_stub(void);
__asm__(".text\n"
    ".globl wow_hook_stub\n"
    "wow_hook_stub:\n"
    "    movq %rcx, wow_seen_rcx(%rip)\n"
    "    movq %rdx, wow_seen_rdx(%rip)\n"
    "    movq %rsp, wow_seen_rsp(%rip)\n"
    "    leaq 8(%rsp), %rax\n"
    "    movq %rax, wow_seen_rsp8(%rip)\n"
    "    incl wow_hits(%rip)\n"
    "    ret\n");

static LONG CALLBACK b_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    b_veh_rec = (ULONG_PTR)ep->ExceptionRecord;
    b_veh_ctx = (ULONG_PTR)ep->ContextRecord;
    b_veh_hits++;
    ep->ContextRecord->Rip++;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void test_kued_and_wow64_hook(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    const BYTE *kued = (const BYTE *)(void *)GetProcAddress(nt, "KiUserExceptionDispatcher");
    CHECK(kued != NULL, "missing KiUserExceptionDispatcher");
    if (!kued) return;

    CHECK(kued[0] == 0xFC && kued[1] == 0x48 && kued[2] == 0x8B && kued[3] == 0x05,
          "KUED prologue %02x %02x %02x %02x", kued[0], kued[1], kued[2], kued[3]);
    /* mov rcx/rdx, rsp in the Windows ntdll encoding (48 8B CC / 48 8B D4; 6bb0e0ee) */
    static const BYTE want_mid[] = {
        0x48, 0x85, 0xC0, 0x74, 0x0F,
        0x48, 0x8B, 0xCC, 0x48, 0x81, 0xC1, 0xF0, 0x04, 0x00, 0x00,
        0x48, 0x8B, 0xD4, 0xFF, 0xD0,
        0x48, 0x8B, 0xCC, 0x48, 0x81, 0xC1, 0xF0, 0x04, 0x00, 0x00,
        0x48, 0x8B, 0xD4,
    };
    CHECK(!memcmp(kued + 8, want_mid, sizeof want_mid), "KUED body bytes mismatch");
    CHECK(kued[0x29] == 0xE8, "KUED missing E8 call at +0x29 (got %02x)", kued[0x29]);

    int32_t call_rel = 0;
    memcpy(&call_rel, kued + 0x2A, 4);
    const BYTE *rtldisp = kued + 0x2E + call_rel;
    DWORD64 ibase = 0;
    PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry((DWORD64)(ULONG_PTR)rtldisp, &ibase, NULL);
    CHECK(rf != NULL && ibase == (DWORD64)(ULONG_PTR)nt, "E8 target %p not in ntdll pdata (ibase=%#llx)", (const void *)rtldisp, (unsigned long long)ibase);
    CHECK(rtldisp[24] == 0xFF && rtldisp[25] == 0x25, "in-image RtlDispatchException thunk missing FF 25 at +24");

    int32_t wow_disp = 0;
    memcpy(&wow_disp, kued + 4, 4);
    void **wow_slot = (void **)(kued + 8 + wow_disp);
    CHECK(*wow_slot == NULL, "initial Wow64PrepareForException=%p", *wow_slot);

    void *h = AddVectoredExceptionHandler(1, b_veh);
    wow_hits = 0; b_veh_hits = 0;
    wow_seen_rcx = wow_seen_rdx = wow_seen_rsp = wow_seen_rsp8 = 0;
    b_veh_rec = b_veh_ctx = 0;
    *wow_slot = (void *)wow_hook_stub;
    __asm__ __volatile__("int3" ::: "memory");
    *wow_slot = NULL;
    RemoveVectoredExceptionHandler(h);

    CHECK(b_veh_hits == 1, "b_veh_hits=%ld", (long)b_veh_hits);
    CHECK(wow_hits == 1, "wow_hits=%ld", (long)wow_hits);
    CHECK(wow_seen_rdx == b_veh_ctx && b_veh_ctx != 0, "wow rdx=%p != &CONTEXT=%p", (void *)wow_seen_rdx, (void *)b_veh_ctx);
    CHECK(wow_seen_rcx == b_veh_rec && b_veh_rec == b_veh_ctx + 0x4f0, "wow rcx=%p != &REC=%p", (void *)wow_seen_rcx, (void *)b_veh_rec);
    CHECK(wow_seen_rsp8 == wow_seen_rdx, "[rsp+8]=%p != &CONTEXT=%p (shadow space shifted!)", (void *)wow_seen_rsp8, (void *)wow_seen_rdx);
    CHECK((wow_seen_rsp & 15u) == 8u, "wow rsp=%p not 8 mod 16", (void *)wow_seen_rsp);
}

/* ------------------------------------------------------------------ (c) instrcb RCX + CONTEXT segments */
volatile ULONG_PTR ic_want_kued, ic_seen_r10, ic_seen_rcx;
volatile LONG ic_kued_hits;
static volatile DWORD c_ctx_flags;
static volatile WORD c_cs, c_ds, c_es, c_fs, c_gs, c_ss;
static volatile LONG c_veh_hits;

extern void ic_exc_stub(void);
__asm__(".text\n"
    ".globl ic_exc_stub\n"
    "ic_exc_stub:\n"
    "    pushfq\n"
    "    cmpq ic_want_kued(%rip), %r10\n"
    "    jne 1f\n"
    "    movq %r10, ic_seen_r10(%rip)\n"
    "    movq %rcx, ic_seen_rcx(%rip)\n"
    "    incl ic_kued_hits(%rip)\n"
    "1:\n"
    "    popfq\n"
    "    jmpq *%r10\n");

static LONG CALLBACK c_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT *c = ep->ContextRecord;
    c_ctx_flags = c->ContextFlags;
    c_cs = c->SegCs; c_ds = c->SegDs; c_es = c->SegEs; c_fs = c->SegFs; c_gs = c->SegGs; c_ss = c->SegSs;
    c_veh_hits++;
    c->Rip++;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void test_instrcb_and_segments(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *ntsip_t)(HANDLE, int, void *, ULONG);
    ntsip_t pNtSIP = (ntsip_t)(void *)GetProcAddress(nt, "NtSetInformationProcess");
    void *kued = (void *)GetProcAddress(nt, "KiUserExceptionDispatcher");
    CHECK(pNtSIP && kued, "missing NtSetInformationProcess or KUED");
    if (!pNtSIP || !kued) return;

    struct { ULONG Version; ULONG Reserved; void *Callback; } ic = { 0, 0, (void *)ic_exc_stub };
    ic_want_kued = (ULONG_PTR)kued;
    ic_seen_r10 = 0; ic_seen_rcx = 0; ic_kued_hits = 0;
    c_veh_hits = 0; c_ctx_flags = 0;
    c_cs = c_ds = c_es = c_fs = c_gs = c_ss = 0;

    void *h = AddVectoredExceptionHandler(1, c_veh);
    NTSTATUS st = pNtSIP(GetCurrentProcess(), 40 /* ProcessInstrumentationCallback */, &ic, sizeof ic);
    CHECK(st == 0, "set ProcessInstrumentationCallback st=%#lx", (unsigned long)st);

    const ULONG_PTR sentinel = 0x1122334455667788ULL;
    __asm__ __volatile__(
        "movq %0, %%rcx\n"
        "int3\n"
        :: "r"(sentinel) : "rcx", "memory");

    ic.Callback = NULL;
    pNtSIP(GetCurrentProcess(), 40, &ic, sizeof ic);
    RemoveVectoredExceptionHandler(h);

    CHECK(c_veh_hits == 1, "c_veh_hits=%ld", (long)c_veh_hits);
    CHECK(ic_kued_hits >= 1 && ic_seen_r10 == (ULONG_PTR)kued, "ic_kued_hits=%ld r10=%p", (long)ic_kued_hits, (void *)ic_seen_r10);
    CHECK(ic_seen_rcx != (ULONG_PTR)ic_exc_stub, "ProcessInstrumentationCallback clobbered RCX to cb (%p)", (void *)ic_seen_rcx);
    CHECK(ic_seen_rcx == sentinel, "ProcessInstrumentationCallback RCX=%#llx want=%#llx",
          (unsigned long long)ic_seen_rcx, (unsigned long long)sentinel);
    CHECK((c_ctx_flags & 0x00100004u) == 0x00100004u, "CONTEXT_SEGMENTS missing flags=%#lx", (unsigned long)c_ctx_flags);
    CHECK(c_cs != 0 && c_ds == 0x2bu && c_es == 0x2bu && c_fs == 0x53u && c_gs == 0x2bu && c_ss == 0x2bu,
          "segments cs=%#x ds=%#x es=%#x fs=%#x gs=%#x ss=%#x", c_cs, c_ds, c_es, c_fs, c_gs, c_ss);
}
#endif /* _WIN64 */

/* ------------------------------------------------------------------ (d) sysinfo 149 & 163 */
static void test_sysinfo_149_163(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    ntqsi_t pQsi = (ntqsi_t)(void *)GetProcAddress(nt, "NtQuerySystemInformation");
    ntqsiex_t pQsiEx = (ntqsiex_t)(void *)GetProcAddress(nt, "NtQuerySystemInformationEx");
    CHECK(pQsi && pQsiEx, "missing NtQuerySystemInformation(Ex)");
    if (!pQsi || !pQsiEx) return;

    BYTE buf[8];
    ULONG ret = 0;

    /* Class 149: SystemKernelDebuggerInformationEx (3 zero bytes on x64; WoW64 QSI returns STATUS_INVALID_INFO_CLASS) */
    ret = 0;
    NTSTATUS st = pQsi(149, buf, 2, &ret);
#ifdef _WIN64
    CHECK(st == STATUS_INFO_LENGTH_MISMATCH && ret == 3, "QSI(149,2) st=%#lx ret=%lu", (unsigned long)st, (unsigned long)ret);

    memset(buf, 0xAA, sizeof buf);
    ret = 0;
    st = pQsi(149, buf, 3, &ret);
    CHECK(st == 0 && ret == 3 && buf[0] == 0 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0xAA,
          "QSI(149,3) st=%#lx ret=%lu bytes=%02x %02x %02x %02x", (unsigned long)st, (unsigned long)ret, buf[0], buf[1], buf[2], buf[3]);
#else
    CHECK(st == (NTSTATUS)0xC0000003L, "QSI(149,2) i386 st=%#lx", (unsigned long)st);
    st = pQsi(149, buf, 3, &ret);
    CHECK(st == (NTSTATUS)0xC0000003L, "QSI(149,3) i386 st=%#lx", (unsigned long)st);
#endif

    /* Win11 26100 NtQuerySystemInformationEx with NULL/0 input: x64 -> STATUS_INVALID_PARAMETER, WoW64 -> STATUS_INVALID_INFO_CLASS */
    ret = 0xDEADBEEFu;
    st = pQsiEx(149, NULL, 0, buf, 2, &ret);
#ifdef _WIN64
    CHECK(st == (NTSTATUS)0xC000000DL && ret == 0xDEADBEEFu, "QSIEx(149,NULL,0) st=%#lx ret=%lu", (unsigned long)st, (unsigned long)ret);
#else
    CHECK(st == (NTSTATUS)0xC0000003L && ret == 0xDEADBEEFu, "QSIEx(149,NULL,0) i386 st=%#lx ret=%lu", (unsigned long)st, (unsigned long)ret);
#endif

    /* Class 163: SystemKernelDebuggerFlags (1 zero byte on x64; WoW64 QSI returns STATUS_INVALID_INFO_CLASS) */
    ret = 0;
    st = pQsi(163, buf, 0, &ret);
#ifdef _WIN64
    CHECK(st == STATUS_INFO_LENGTH_MISMATCH && ret == 1, "QSI(163,0) st=%#lx ret=%lu", (unsigned long)st, (unsigned long)ret);

    memset(buf, 0xAA, sizeof buf);
    ret = 0;
    st = pQsi(163, buf, 1, &ret);
    CHECK(st == 0 && ret == 1 && buf[0] == 0 && buf[1] == 0xAA,
          "QSI(163,1) st=%#lx ret=%lu bytes=%02x %02x", (unsigned long)st, (unsigned long)ret, buf[0], buf[1]);
#else
    CHECK(st == (NTSTATUS)0xC0000003L, "QSI(163,0) i386 st=%#lx", (unsigned long)st);
    st = pQsi(163, buf, 1, &ret);
    CHECK(st == (NTSTATUS)0xC0000003L, "QSI(163,1) i386 st=%#lx", (unsigned long)st);
#endif

    ret = 0xDEADBEEFu;
    st = pQsiEx(163, NULL, 0, buf, 0, &ret);
#ifdef _WIN64
    CHECK(st == (NTSTATUS)0xC000000DL && ret == 0xDEADBEEFu, "QSIEx(163,NULL,0) st=%#lx ret=%lu", (unsigned long)st, (unsigned long)ret);
#else
    CHECK(st == (NTSTATUS)0xC0000003L && ret == 0xDEADBEEFu, "QSIEx(163,NULL,0) i386 st=%#lx ret=%lu", (unsigned long)st, (unsigned long)ret);
#endif
}

int main(void)
{
#ifdef _WIN64
    test_nested_faulting_handler();
    test_kued_and_wow64_hook();
    test_instrcb_and_segments();
#endif
    test_sysinfo_149_163();
    if (!fails) printf("REALGAME_647 OK\n");
    return fails != 0;
}
