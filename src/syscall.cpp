/*
 * Direct system calls: Windows programs that make system calls themselves (review G5).
 *
 * Games, launchers and DRM (Red Dead Redemption 2 and its launcher, Detroit: Become Human, Arxan- and
 * Denuvo-protected code) execute the x86-64 "syscall" instruction with Windows' system call numbers instead of
 * calling ntdll, read the numbers out of ntdll's Nt* stubs, copy a stub and run the copy, or jump to the
 * "syscall" inside ntdll's stub ("indirect" system calls). Without help the instruction is a Linux system call
 * with a wrong number. Three parts, all here (docs/arch/process.md "Direct system calls"):
 *
 *  - Syscall User Dispatch (Linux 5.11, prctl PR_SET_SYSCALL_USER_DISPATCH) on every thread that runs Windows
 *    code (thread_bind: the main thread, CreateThread, the thread pool, host threads that get a TEB). A system
 *    call made from outside the one address range the kernel lets through raises SIGSYS while the thread's
 *    selector byte says BLOCK. The range is libc's code: nearly every system call of the runtime and of the host
 *    libraries comes from there (Titania's own code makes none itself), so it costs the runtime nothing but the
 *    kernel's check (measured +3-11 ns per Linux system call), and no builtin entry or return flips the selector:
 *    it says BLOCK for the thread's whole life. The handler tells the two other kinds apart by the address:
 *      * host code is an ELF object ld.so loaded or the vDSO; anything else is the program's (a PE module, a
 *        builtin's image, any memory it runs code from): a Windows system call.
 *        The thread leaves the handler into tt_sud_nt_entry, which calls the builtin Nt function of that number
 *        with the Windows x64 convention (r10 = rcx, rdx, r8, r9, stack arguments as the stub's caller left them)
 *        and continues after the instruction with the NTSTATUS in rax, as Windows' kernel does;
 *      * host code that made its own system call (ld.so while it loads a library, the vDSO's fallback, a host
 *        library's inline system call): tt_sud_host_entry repeats it with the selector at ALLOW for that one
 *        instruction. About 0.7 us instead of 0.2 (steady state of a D3D11 game: none). Not with a clocksource the
 *        vDSO cannot read (hpet, acpi_pm): every clock read is then a fallback, QueryPerformanceCounter included.
 *        The selector follows the PC: a thread moved out of that window (SetThreadContext, NtContinue, exit)
 *        gets BLOCK again (tt_syscall_pc_set), and SuspendThread stops there only on the call itself.
 *    The handler only rewrites registers (async-signal-safe); the call itself runs on the thread's stack after
 *    the signal returned, like a call the program made, with the program's signal mask.
 *  - Stubs: ntdll's Nt and Zw exports (x86-64) are Windows' stubs at 32-byte steps, in number order:
 *      00 4C 8B D1                   mov r10, rcx
 *      03 B8 nn nn 00 00             mov eax, <number>
 *      08 F6 04 25 08 03 FE 7F 01    test byte ptr [0x7FFE0308], 1     (KUSER_SHARED_DATA.SystemCall)
 *      10 75 03                      jne 0x15
 *      12 0F 05                      syscall
 *      14 C3                         ret
 *      15 FF 14 25 00 10 FE 7F       call qword ptr [0x7FFE1000]       (Windows: int 0x2e)
 *      1C C3                         ret
 *      1D CC CC CC                   int3; int3; int3
 *    SystemCall is 1, as under Wine 11 (whose exact 32-byte stubs these match), so a call takes the jne and calls
 *    the dispatcher pointer at 0x7FFE1000 (in KUSER_SHARED_DATA's 64 KiB) straight into the builtin: no signal.
 *    The bytes up to 0x15 are Windows', where anti-tamper code reads the number and looks for the
 *    "syscall; ret"; every jump is absolute, so a copied stub runs the same way, and an indirect system call
 *    (a jump to stub + 0x12) takes the SIGSYS path. "int 0x2e" in the program's code is a system call too
 *    (seh.cpp's fault handler sends it to tt_sud_nt_entry).
 *  - The table: syscall_table.inc, Windows 11 24H2's numbers (10.0.26100 / Server 2025) with the argument
 *    counts; a number Titania does not implement answers STATUS_NOT_IMPLEMENTED (logged once), an unknown
 *    number STATUS_INVALID_SYSTEM_SERVICE, as on Windows. The second service table (win32k, bit 12): win32u.dll's
 *    stubs and numbers (win32u_table.inc), the same bytes and table page.
 *
 * Stubs exist for every number with a name (Windows has them all): unimplemented ones answer STATUS_NOT_IMPLEMENTED.
 * Without Syscall User Dispatch (Linux before 5.11, TITANIA_SYSCALL_DISPATCH=0, EOS EAC processes,
 * which make Linux system calls of their own) the stubs still serve every call; only a "syscall" the program
 * executes itself runs as a Linux system call, as before (one log line under TITANIA_DEBUG).
 * 32-bit programs: WOW64's "call fs:[0xC0]" (TEB->WOW32Reserved, Wow64Transition) goes to tt_wow64_transition
 * with the same table (their numbers are the 64-bit kernel's). 32-bit ntdll keeps plain exports.
 */
#include "titania.h"
#include "module_lookup.h"
#include "console_session.h"
#include "util/diag_ring.h"
#include "util/keep_errno.h"
#include "util/sig_entry.h"
#include "frame_trace.h"
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/mman.h>
#include "util/vdso.h"
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef PR_SET_SYSCALL_USER_DISPATCH
#define PR_SET_SYSCALL_USER_DISPATCH 59
#define PR_SYS_DISPATCH_OFF 0
#define PR_SYS_DISPATCH_ON 1
#endif
#ifndef SYS_USER_DISPATCH
#define SYS_USER_DISPATCH 2   /* si_code of a SIGSYS from Syscall User Dispatch */
#endif

namespace {
struct sc_entry { uint16_t num; int8_t nargs; bool stub; const char *name; };
constexpr sc_entry sc_list[] = {
#define TT_SYSCALL(n, name, a) { n, a, true, #name },
#define TT_SYSCALL_NOSTUB(n, name, a) { n, a, false, #name },
#include "syscall_table.inc"
#undef TT_SYSCALL
#undef TT_SYSCALL_NOSTUB
#if !TT_64
    { 0x01e9, 5, true, "NtWow64CsrClientConnectToServer" },
    { 0x01ea, 0, true, "NtWow64CsrIdentifyAlertableThread" },
    { 0x01eb, 4, true, "NtWow64CsrClientCallServer" },
    { 0x01ec, 2, true, "NtWow64CsrAllocateCaptureBuffer" },
    { 0x01ed, 1, true, "NtWow64CsrFreeCaptureBuffer" },
    { 0x01ee, 3, true, "NtWow64CsrAllocateMessagePointer" },
    { 0x01ef, 4, true, "NtWow64CsrCaptureMessageBuffer" },
    { 0x01f0, 5, true, "NtWow64CsrCaptureMessageString" },
    { 0x01f1, 0, true, "NtWow64CsrGetProcessId" },
    { 0x01f2, 2, true, "NtWow64CsrVerifyRegion" },
    { 0x01f3, 5, true, "NtWow64DebuggerCall" },
    { 0x01f4, 1, true, "NtWow64GetCurrentProcessorNumberEx" },
    { 0x01f5, 4, true, "NtWow64GetNativeSystemInformation" },
    { 0x01f6, 5, true, "NtWow64QueryInformationProcess64" },
    { 0x01f7, 7, true, "NtWow64AllocateVirtualMemory64" },
    { 0x01f8, 7, true, "NtWow64ReadVirtualMemory64" },
    { 0x01f9, 7, true, "NtWow64WriteVirtualMemory64" },
    { 0x01fa, 7, true, "NtWow64CallFunction64" },
    { 0x01fb, 1, true, "NtWow64IsProcessorFeaturePresent" },
    { 0x01fc, 0, true, "NtWow64GetCurrentProcessorNumber" },
#endif
};
constexpr unsigned NSYS = sizeof sc_list / sizeof sc_list[0];
constexpr bool numbered_in_order()
{
    for (unsigned i = 0; i < NSYS; i++) if (sc_list[i].num != i) return false;
    return true;
}
static_assert(numbered_in_order(), "syscall_table.inc: one line per number, in order, from 0");
static_assert(NSYS * 8 <= 0x1000, "the table page holds one pointer per number");
constexpr NTSTATUS ST_NOT_IMPLEMENTED = (NTSTATUS)0xC0000002;
/* win32u.dll's system calls (the win32k table, bit 12): numbers W32_BASE + index, names in C order */
struct w32_entry { int8_t nargs; const char *name; };
constexpr w32_entry w32_list[] = {
#define TT_WIN32U(name, a) { a, #name },
#include "win32u_table.inc"
#undef TT_WIN32U
};
constexpr unsigned NW32 = sizeof w32_list / sizeof w32_list[0], W32_BASE = 0x1000;
constexpr int cstr_cmp(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return (unsigned char)*a - (unsigned char)*b; }
constexpr bool w32_sorted()
{
    for (unsigned i = 1; i < NW32; i++) if (cstr_cmp(w32_list[i - 1].name, w32_list[i].name) >= 0) return false;
    return true;
}
static_assert(w32_sorted(), "win32u_table.inc: names in C order, each once");
static_assert(NW32 < 0x1000, "the win32k table's numbers are W32_BASE + 0..0xFFF");
constexpr int w32_max_nargs()
{
    int m = 0;
    for (unsigned i = 0; i < NW32; i++) if (w32_list[i].nargs > m) m = w32_list[i].nargs;
    return m;
}
static_assert(w32_max_nargs() <= 17, "i386 unimplemented win32u thunks cover every known argument count");
}

/* the dispatch table (tt_sud_nt_entry, tt_wow64_transition): the builtin of each number, NULL where there is none */
extern "C" {
__attribute__((visibility("hidden"))) void *tt_nt_syscall_fn[NSYS];
__attribute__((visibility("hidden"))) uint8_t tt_nt_syscall_nargs[NSYS];
__attribute__((visibility("hidden"))) extern const uint32_t tt_nt_syscall_count;
const uint32_t tt_nt_syscall_count = NSYS;
__attribute__((visibility("hidden"))) uint8_t tt_trace_syscalls;
__attribute__((visibility("hidden"))) uint8_t tt_syscall_record;   /* tt_trace_syscalls || tt_debug */
#ifdef __x86_64__
__attribute__((visibility("hidden"))) uint8_t tt_sud_hooks_active; /* bit 0: tt_syscall_record, bit 1: tt_instr_callback != NULL */
#endif
}
#ifdef __x86_64__
void tt_sud_hooks_set_instr(bool on)
{
    __atomic_store_n(&tt_sud_hooks_active, (uint8_t)(tt_syscall_record | (on ? 2u : 0u)), __ATOMIC_SEQ_CST);
}
#endif
/* the same for win32u's numbers (index = number - W32_BASE; the SUD entry indexes from W32_BASE, so its count is the end) */
extern "C" {
__attribute__((visibility("hidden"))) void *tt_w32_syscall_fn[NW32];
__attribute__((visibility("hidden"))) uint8_t tt_w32_syscall_nargs[NW32];
__attribute__((visibility("hidden"))) extern const uint32_t tt_w32_syscall_end;
const uint32_t tt_w32_syscall_end = W32_BASE + NW32;
}
static const char *syscall_name_by_num(uint32_t num)
{
    if (num < NSYS) return sc_list[num].name;
    if (num >= W32_BASE && num - W32_BASE < NW32) return w32_list[num - W32_BASE].name;
    return "unknown";
}
const char *tt_syscall_name_by_num(uint32_t num) { return syscall_name_by_num(num); }
static tt::DiagRing<tt_diag_sc_rec, 64, 256> sc_ring;
const tt_diag_sc_rec *tt_diag_syscall_ring_peek(uint32_t *start, uint32_t *count)
{
    return sc_ring.peek_cur(start, count);
}
uint32_t tt_diag_syscall_slot_count(void)
{
    return sc_ring.slot_count();
}
const tt_diag_sc_rec *tt_diag_syscall_slot_peek(uint32_t idx, uint32_t *tid_out,
    uint32_t *start, uint32_t *count, uint32_t *snap_total,
    const volatile sig_atomic_t **writing_ptr, const uint32_t **seq_ptr)
{
    return sc_ring.peek_slot(idx, tid_out, start, count, snap_total, writing_ptr, seq_ptr);
}
static void syscall_trace_emit(uint32_t num, unsigned long a0, unsigned long a1, unsigned long a2, unsigned long a3,
                               unsigned ret, const void *caller)
{
    if (__builtin_expect(tt_debug, 0)) {
        sc_ring.record([&](tt_diag_sc_rec &e, uint32_t seq) {
            e = { seq, num, (uintptr_t)a0, (uintptr_t)a1, (uintptr_t)a2, (uintptr_t)ret, (uintptr_t)caller };
        });
    }
    if (!tt_trace_syscalls) return;
    thread_local uint32_t count;
    constexpr uint32_t TRACE_LIMIT = 15000;
    if (count > TRACE_LIMIT) return;
    uint32_t n = count++;
    if (n >= TRACE_LIMIT) {
        if (n == TRACE_LIMIT) tt_log("syscall: trace limit (%u) reached on this thread, suppressing further syscall lines\n", TRACE_LIMIT);
        return;
    }
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(caller, c, sizeof c);
    tt_log("syscall: #%#x (%s) args=(%#lx,%#lx,%#lx,%#lx) -> %#x from %s\n",
           num, syscall_name_by_num(num), a0, a1, a2, a3, ret, c);
}
#ifdef __x86_64__
struct sud_trace_rec { uint64_t num, a0, a1, a2, a3, ret; };
extern "C" __attribute__((visibility("hidden"), noinline)) WINAPI void tt_syscall_trace_log(const sud_trace_rec *r, const void *caller)
{
    syscall_trace_emit((uint32_t)r->num, (unsigned long)r->a0, (unsigned long)r->a1,
                       (unsigned long)r->a2, (unsigned long)r->a3, (unsigned)r->ret, caller);
}
#else
extern "C" __attribute__((visibility("hidden"), noinline)) void tt_syscall_trace_log32(uint32_t num, const uintptr_t *ebp_frame, uint32_t ret)
{
    void *c = NULL;
    const uintptr_t *arg_base = nullptr;
    if (tt_syscall_on_stack((uintptr_t)ebp_frame)) {
        /* tt_wow64_sys_frame on SYSSTACK: [0]=saved_ebp, [1]=guest_esp, [2]=stub_ret; guest_esp[0]=stub_caller, [1..4]=args */
        uintptr_t gsp = 0;
        if (tt_peek_word((const size_t *)&ebp_frame[1], &gsp) && gsp) {
            arg_base = (const uintptr_t *)gsp;
            if (!tt_peek_ptr((const void *)gsp, &c) || !c) {
                c = NULL;
                tt_peek_ptr(&ebp_frame[2], &c);
            }
        } else {
            tt_peek_ptr(&ebp_frame[2], &c);
        }
    } else {
        /* guest-stack tt_wow64_transition: [0]=saved_ebp, [1]=stub_ret, [2]=stub_caller, [3..6]=args 0..3 */
        arg_base = ebp_frame + 2;
        if (!tt_peek_ptr(&ebp_frame[2], &c) || !c) {
            c = NULL;
            tt_peek_ptr(&ebp_frame[1], &c);
        }
    }
    const void *caller = c;
    unsigned long args[4] = {};
    uint32_t nargs = num < NSYS ? (uint32_t)(tt_nt_syscall_nargs[num] & 0x7Fu)
                   : (num >= W32_BASE && num - W32_BASE < NW32 ? tt_w32_syscall_nargs[num - W32_BASE] : 0u);
    if (nargs > 4) nargs = 4;
    if (arg_base) {
        for (uint32_t i = 0; i < nargs; i++) {
            void *v = NULL;
            if (tt_peek_ptr(&arg_base[1 + i], &v)) args[i] = (unsigned long)(uintptr_t)v;
        }
    }
    syscall_trace_emit(num, args[0], args[1], args[2], args[3], (unsigned)ret, caller);
}
#endif
static uint16_t by_name[NSYS];   /* sc_list indices sorted by name (tt_syscall_stub_index: no locks, no allocation) */
static bool table_ready;

/* Most win32k calls return HWND, BOOL, HDC, DWORD_PTR or int where 0 means failure; only specific NTSTATUS-returning
 * families (D3DKMT, DXGK, DComposition/Composition/Compositor, FlipObject, TokenManager, RIM/MIT/Moderncore/KST,
 * NtUserBuild*List, NtUserGetPointerInfoList) return an NTSTATUS. Returning 0xC0000002 from NtUser* calls would look
 * like a valid HWND/TRUE/pointer to callers (review 271 H1). */
static bool w32_returns_ntstatus(const char *name)
{
    if (!strncmp(name, "NtUser", 6))
        return !strncmp(name, "NtUserBuild", 11) || !strcmp(name, "NtUserGetPointerInfoList");
    if (!strncmp(name, "NtGdi", 5))
        return !strncmp(name, "NtGdiDdDDI", 10);
    return !strncmp(name, "NtDComposition", 14) || !strncmp(name, "NtComposition", 13) ||
           !strncmp(name, "NtCompositor", 12) || strstr(name, "Composition") != nullptr ||
           !strncmp(name, "NtDxgk", 6) || !strncmp(name, "NtFlipObject", 12) ||
           !strncmp(name, "NtTokenManager", 14) || !strncmp(name, "NtRIM", 5) ||
           !strncmp(name, "NtMIT", 5) || !strncmp(name, "NtModerncore", 12) || !strncmp(name, "NtKST", 5);
}

/* a number without a builtin: STATUS_NOT_IMPLEMENTED for ntdll and NTSTATUS-returning win32k families, 0 for other
 * win32k calls; logged once per number */
extern "C" __attribute__((visibility("hidden"))) WINAPI ULONG_PTR tt_syscall_unimplemented(ULONG num)
{
    static uint64_t seen[(NSYS + 63) / 64], seen_w32[(NW32 + 63) / 64];
    uint64_t *bits = num < NSYS ? seen : seen_w32;
    unsigned i = num < NSYS ? num : num - W32_BASE;
    if ((num < NSYS || (num >= W32_BASE && i < NW32)) && !(__atomic_fetch_or(&bits[i / 64], 1ull << (i % 64), __ATOMIC_RELAXED) & (1ull << (i % 64))))
        tt_log("fixme: system call %#x (%s) is not implemented\n", num, num < NSYS ? sc_list[i].name : w32_list[i].name);
    if (num >= W32_BASE && i < NW32 && !w32_returns_ntstatus(w32_list[i].name))
        return 0;
    return (ULONG)ST_NOT_IMPLEMENTED;
}

/* Direct win32u forwarders not covered by src/win32u_ext.cpp (all 484 Wine-implemented exports live there).
 * Other unimplemented calls answer 0 (or STATUS_NOT_IMPLEMENTED for NTSTATUS families). */
static const struct { const char *nt, *dll, *fn; } w32_forward[] = {
    { "NtUserRegisterTouchHitTestingWindow", "user32", "RegisterTouchHitTestingWindow" },
};
/* All win32u adapters live in src/win32u_ext.cpp (with full guest-pointer probing). */
static const struct { const char *nt; void *fn; } w32_adapters[] = {
    { nullptr, nullptr },
};

static int w32_index(const char *name)
{
    unsigned lo = 0, hi = NW32;
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;
        int c = strcmp(w32_list[mid].name, name);
        if (!c) return (int)mid;
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    return -1;
}
/* win32u's export of a call without a builtin: on x86-64 GetProcAddress/imports/directory give its stub when
 * stubs are on, these only when stubs are off; on i386 stdcall thunks indexed by known arity (0..17) pop 4*n bytes
 * (arity -1, a call that Windows 11 does not have, pops 0), returning 0 or STATUS_NOT_IMPLEMENTED according to family (review 271 H1, M1). */
#ifdef __x86_64__
static WINAPI ULONG_PTR tt_w32_unimpl_zero(void) { return 0; }
static WINAPI ULONG_PTR tt_w32_unimpl_ntstatus(void) { return (ULONG)ST_NOT_IMPLEMENTED; }
static void *w32_unimpl_export(unsigned i)
{
    return w32_returns_ntstatus(w32_list[i].name) ? (void *)tt_w32_unimpl_ntstatus : (void *)tt_w32_unimpl_zero;
}
#else
#define W32_THUNK(n, ...) \
    static WINAPI ULONG_PTR tt_w32_z##n(__VA_ARGS__) { return 0; } \
    static WINAPI ULONG_PTR tt_w32_s##n(__VA_ARGS__) { return (ULONG)ST_NOT_IMPLEMENTED; }
#define W32_A ULONG_PTR
W32_THUNK(0, void)
W32_THUNK(1, W32_A)
W32_THUNK(2, W32_A, W32_A)
W32_THUNK(3, W32_A, W32_A, W32_A)
W32_THUNK(4, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(5, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(6, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(7, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(8, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(9, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(10, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(11, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(12, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(13, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(14, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(15, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(16, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(17, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
#undef W32_A
#undef W32_THUNK
static void *const w32_unimpl_z[18] = {
    (void *)tt_w32_z0, (void *)tt_w32_z1, (void *)tt_w32_z2, (void *)tt_w32_z3, (void *)tt_w32_z4, (void *)tt_w32_z5,
    (void *)tt_w32_z6, (void *)tt_w32_z7, (void *)tt_w32_z8, (void *)tt_w32_z9, (void *)tt_w32_z10, (void *)tt_w32_z11,
    (void *)tt_w32_z12, (void *)tt_w32_z13, (void *)tt_w32_z14, (void *)tt_w32_z15, (void *)tt_w32_z16, (void *)tt_w32_z17,
};
static void *const w32_unimpl_s[18] = {
    (void *)tt_w32_s0, (void *)tt_w32_s1, (void *)tt_w32_s2, (void *)tt_w32_s3, (void *)tt_w32_s4, (void *)tt_w32_s5,
    (void *)tt_w32_s6, (void *)tt_w32_s7, (void *)tt_w32_s8, (void *)tt_w32_s9, (void *)tt_w32_s10, (void *)tt_w32_s11,
    (void *)tt_w32_s12, (void *)tt_w32_s13, (void *)tt_w32_s14, (void *)tt_w32_s15, (void *)tt_w32_s16, (void *)tt_w32_s17,
};
static void *w32_unimpl_export(unsigned i)
{
    int a = w32_list[i].nargs;
    unsigned idx = (a >= 0 && a <= 17) ? (unsigned)a : 0;
    return w32_returns_ntstatus(w32_list[i].name) ? w32_unimpl_s[idx] : w32_unimpl_z[idx];
}
extern "C" char tt_wow64_transition[];
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
#endif
/* win32u.dll's export table is registered cheaply from a constructor and populated on the first load or system32
 * image read of win32u (tt_win32u_init): console programs without user32/gdi32 never pay it (review 271 M2, L4).
 * Loading user32, gdi32 or shlwapi loads win32u with them, as on Windows 10+ (loader.cpp tt_load_library): under 1 ms
 * at their start (rev-829: ~0.8 ms x64, ~0.65 ms x86), not worth a second lazy stage for the system-call table. */
static tt_export w32_exports[NW32 + 1];
static tt_export_table w32_export_tab = { "win32u", w32_exports, 0, NULL };
__attribute__((constructor)) static void w32_export_tab_register(void) { tt_register_exports(&w32_export_tab); }
static pthread_mutex_t w32_init_lock = PTHREAD_MUTEX_INITIALIZER;
static bool w32_ready;
#ifdef __x86_64__
static bool w32_sdt_registered;
bool tt_win32u_sdt_registered(void) { return __atomic_load_n(&w32_sdt_registered, __ATOMIC_ACQUIRE); }
#endif
#ifdef __x86_64__
static void w32_fill_table_pages(void);
#endif
void tt_win32u_init(void)
{
    if (__atomic_load_n(&w32_ready, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&w32_init_lock);
    if (!w32_ready) {
        for (const auto &f : w32_forward) {
            if (!f.nt) continue;
            int i = w32_index(f.nt);
            void *fn = i >= 0 ? tt_builtin_lookup(f.dll, f.fn) : nullptr;
            if (i < 0 || !fn || w32_list[i].nargs < 0) { tt_log("syscall: win32u!%s: no %s!%s\n", f.nt, f.dll, f.fn); continue; }
            tt_w32_syscall_nargs[i] = (uint8_t)w32_list[i].nargs;  /* before fn: other threads may dispatch now */
            __atomic_store_n(&tt_w32_syscall_fn[i], fn, __ATOMIC_RELEASE);
        }
        for (const auto &a : w32_adapters) {
            if (!a.nt) continue;
            int i = w32_index(a.nt);
            if (i < 0 || w32_list[i].nargs < 0) { tt_log("syscall: win32u!%s: adapter missing from table\n", a.nt); continue; }
            tt_w32_syscall_nargs[i] = (uint8_t)w32_list[i].nargs;  /* before fn: other threads may dispatch now */
            __atomic_store_n(&tt_w32_syscall_fn[i], a.fn, __ATOMIC_RELEASE);
        }
        extern const tt_export *tt_win32u_ext_table(size_t *count);
        bool ext_owned[NW32] = {};
        size_t ext_n = 0;
        const tt_export *ext = tt_win32u_ext_table(&ext_n);
        for (size_t k = 0; k < ext_n; k++) {
            /* data and helper exports (gDispatchTableValues, ABI_Get_*) are no system calls: exported as they are */
            if (strncmp(ext[k].name, "Nt", 2)) continue;
            int i = w32_index(ext[k].name);
            if (i < 0) continue;   /* not in the service table (data, ABI_Get_*, Windows 11 calls): a plain export of its TT_EXPORTS */
            if (w32_list[i].nargs < 0 || !ext[k].fn) { tt_log("syscall: win32u_ext!%s: missing from table\n", ext[k].name); continue; }
            tt_w32_syscall_nargs[i] = (uint8_t)w32_list[i].nargs;
            __atomic_store_n(&tt_w32_syscall_fn[i], ext[k].fn, __ATOMIC_RELEASE);
            ext_owned[i] = true;
        }
        size_t n = 0;
        for (unsigned i = 0; i < NW32; i++) {
            if (ext_owned[i]) continue;   /* exported directly by win32u_ext's TT_EXPORTS("win32u", ...) */
            w32_exports[n++] = (tt_export){ w32_list[i].name, tt_w32_syscall_fn[i] ? tt_w32_syscall_fn[i] : w32_unimpl_export(i) };
        }
#ifndef __x86_64__
        if (void **slot = static_cast<void **>(tt_low_data_alloc(sizeof(void *), alignof(void *)))) {
            *slot = (void *)tt_wow64_transition;
            w32_exports[n++] = (tt_export){ "Wow64Transition", (void *)slot };
        }
#endif
        __atomic_store_n(&w32_export_tab.count, n, __ATOMIC_RELEASE);
#ifdef __x86_64__
        w32_fill_table_pages();
#endif
        __atomic_store_n(&w32_ready, true, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&w32_init_lock);
}

namespace tt_loader { extern tt_export_table *export_tables; }   /* loader.cpp */
/* the number of a system call by its Nt or Zw name, or -1: by_name is sorted */
static int nt_index(const char *name)
{
    unsigned lo = 0, hi = NSYS;
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;
        const char *n = sc_list[by_name[mid]].name;
        int c = strcmp(n + 2, name + 2);   /* every name starts with "Nt" */
        if (!c) return (int)by_name[mid];
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    return -1;
}
static void table_init(void)
{
    if (table_ready) return;
    for (unsigned i = 0; i < NSYS; i++) by_name[i] = (uint16_t)i;
    qsort(by_name, NSYS, sizeof by_name[0], [](const void *a, const void *b) {
        return strcmp(sc_list[*(const uint16_t *)a].name, sc_list[*(const uint16_t *)b].name); });
    /* one walk through ntdll's own tables, which tt_builtin_lookup searches first, instead of one for each number */
    bool seen[NSYS] = {};
    for (tt_export_table *t = tt_loader::export_tables; t; t = t->next) {
        if (strcmp(t->dll, "ntdll")) continue;
        for (size_t k = 0; k < t->count; k++) {
            int i = strncmp(t->exports[k].name, "Nt", 2) ? -1 : nt_index(t->exports[k].name);
            if (i >= 0 && !seen[i]) { seen[i] = true; tt_nt_syscall_fn[i] = t->exports[k].fn; }
        }
    }
    for (unsigned i = 0; i < NSYS; i++) {
        if (!tt_nt_syscall_fn[i]) tt_nt_syscall_fn[i] = tt_builtin_lookup("ntdll", sc_list[i].name);
        int a = sc_list[i].nargs;
        if (tt_nt_syscall_fn[i] && a < 0) { tt_log("syscall_table.inc: %s has no argument count\n", sc_list[i].name); a = 17; }
        tt_nt_syscall_nargs[i] = (uint8_t)(a < 0 ? 0 : a);
    }
#ifndef __x86_64__
    /* Syscalls that inspect the caller's stack frame directly or never return stay on the guest stack (bit 7). */
    for (const char *name : { "NtCallbackReturn", "NtContinue", "NtContinueEx", "NtGetContextThread",
                              "NtRaiseException", "NtSetContextThread", "NtTerminateProcess", "NtTerminateThread" }) {
        int idx = nt_index(name);
        if (idx >= 0) tt_nt_syscall_nargs[idx] |= 0x80u;
    }
#endif
    table_ready = true;
}

/* The number of an Nt or Zw export (its stub in ntdll: every number with a name has one, as on Windows, so tools
 * that sort the Zw exports by address get the numbers right), else -1. Async-signal-safe (the export directory is
 * built in a fault handler). */
int tt_syscall_stub_index(int set, const char *name)
{
    if (!table_ready || !name || (strncmp(name, "Nt", 2) && strncmp(name, "Zw", 2))) return -1;
    return set == TT_STUBS_WIN32U ? w32_index(name) : nt_index(name);   /* win32u has no Zw names */
}

/* Linux 5.11+: probe with ON then OFF (ALLOW: no SIGSYS). For an EOS game on a thread of its own, not on the
 * original thread: the EOS bootstrapper's module traces that one and counts its prctl calls (anticheat.cpp
 * tt_anticheat_name_prepare); a probe there made it set up before the image was mapped. When raw_sa != NULL,
 * also installs SIGSYS (and upgrades SIGRTMIN+4 restorer if needed) on that same helper thread so TID==PID emits
 * zero early rt_sigaction(SIGSYS) before ntdll.dll. Returns 0 or errno. */
static int sud_probe_prctl(uintptr_t lo, size_t len, const void *raw_sa = nullptr, void *raw_old = nullptr,
                           void (*upgrade_rest)(void) = nullptr, void (*old_raw_rest)(void) = nullptr)
{
    extern bool tt_anticheat_eos_process(void);
    const bool raw = tt_anticheat_eos_process() || getenv("EAC_LAUNCHERDIR") != nullptr;
    struct arg_t {
        uintptr_t lo; size_t len; bool raw;
        const void *raw_sa; void *raw_old;
        void (*upgrade_rest)(void); void (*old_raw_rest)(void);
    } arg = { lo, len, raw, raw_sa, raw_old, upgrade_rest, old_raw_rest };
    auto probe = [](void *p) -> void * {
        const arg_t *a = (const arg_t *)p;
        bool sigsys_set = false;
        if (a->raw_sa) {
            if (a->upgrade_rest && a->old_raw_rest) {
                struct ksa_t { void *h; unsigned long f; void (*r)(void); uint64_t m; } ks = {};
                if (syscall(SYS_rt_sigaction, SIGRTMIN + 4, (const void *)nullptr, &ks, (size_t)8) == 0 &&
                    ks.r == a->old_raw_rest) {
                    ks.r = a->upgrade_rest;
                    ks.f |= 0x04000000ul /* SA_RESTORER */;
                    syscall(SYS_rt_sigaction, SIGRTMIN + 4, &ks, (void *)nullptr, (size_t)8);
                }
            }
            if (syscall(SYS_rt_sigaction, SIGSYS, a->raw_sa, a->raw_old, (size_t)8) != 0)
                return (void *)(intptr_t)(errno ? errno : EPERM);
            sigsys_set = true;
        }
        uint8_t sel = 0;   /* ALLOW */
        int r = a->raw ? (int)syscall(SYS_prctl, PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, a->lo, a->len, &sel)
                       : prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, a->lo, a->len, &sel);
        if (r) {
            int e = errno;
            if (sigsys_set && a->raw_old)
                syscall(SYS_rt_sigaction, SIGSYS, a->raw_old, (void *)nullptr, (size_t)8);
            return (void *)(intptr_t)e;
        }
        if (a->raw) syscall(SYS_prctl, PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
        else prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
        return NULL;
    };
    extern bool tt_anticheat_eos_game(void);
    void *perr = NULL;
    pthread_t pt;
    pthread_attr_t a;
    bool threaded = false;
    if (tt_anticheat_eos_game() && !pthread_attr_init(&a)) {
        pthread_attr_setstacksize(&a, 64 * 1024);   /* not the default 8 MB, which glibc would keep cached */
        threaded = !pthread_create(&pt, &a, probe, &arg);
        pthread_attr_destroy(&a);
        if (!threaded) TT_TRACE("syscall: the probe thread could not start: probing on the original thread\n");
    }
    if (threaded) pthread_join(pt, &perr);
    else perr = probe(&arg);
    return (int)(intptr_t)perr;
}

#ifdef __x86_64__
/* ---- the stubs (x86-64) ---- */
static const uintptr_t TABLE_PAGE = 0x7FFE1000;
static bool stubs_on, stubs_native, sud_on, eos_sud_passthrough;
bool tt_syscall_stubs_active(void) { return stubs_on; }
bool tt_syscall_stubs_native(void) { return stubs_native; }
/* 0x7FFE1000 holds only the 1-page Wine 11 syscall dispatcher pointer (`call [0x7FFE1000]; ret`);
 * ntdll/win32u dispatch tables live in host static arrays so [0x7FFE2000, 0x7FFF0000) stays pure PROT_NONE. */
static const uint32_t DISPATCH_SLOT = (uint32_t)TABLE_PAGE;
static_assert(W32_BASE == 0x1000, "tt_syscall_fast_dispatch subtracts 0x8000 = 8 * W32_BASE");
extern "C" {
__attribute__((visibility("hidden"))) void *tt_nt_dispatch_table[NSYS];
__attribute__((visibility("hidden"))) void *tt_w32_dispatch_table[NW32];
extern char tt_syscall_fast_dispatch[];
extern char tt_instr_nt_entry[];
}
struct wine_service_table {
    void **service_table;
    void *counter_table;
    uintptr_t service_limit;
    const uint8_t *arg_table;
};
static_assert(sizeof(wine_service_table) == 0x20, "Wine SYSTEM_SERVICE_TABLE size");
template <size_t N, class T>
static constexpr auto make_wine_arg_table(const T (&list)[N])
{
    struct { uint8_t b[N]; } r{};
    for (size_t i = 0; i < N; i++)
        r.b[i] = list[i].nargs > 0 ? (uint8_t)(list[i].nargs * 8) : 0u;
    return r;
}
static constexpr auto nt_wine_args_init = make_wine_arg_table(sc_list);
static constexpr auto w32_wine_args_init = make_wine_arg_table(w32_list);
static wine_service_table wine_sdt[4] = {
    { tt_nt_dispatch_table, nullptr, NSYS, nt_wine_args_init.b },
    { nullptr, nullptr, 0, nullptr },
    { nullptr, nullptr, 0, nullptr },
    { nullptr, nullptr, 0, nullptr },
};
static void *ntdll_wine_sdt;
void *tt_wine_syscall_table(void)
{
    void *sdt = __atomic_load_n(&ntdll_wine_sdt, __ATOMIC_ACQUIRE);
    return sdt ? sdt : (void *)wine_sdt;
}
void tt_syscall_set_wine_sdt(void *sdt)
{
    if (!sdt) return;
    __atomic_store_n(&ntdll_wine_sdt, sdt, __ATOMIC_RELEASE);
    extern void tt_process_update_wine_sdt(void *sdt);   /* process.cpp */
    tt_process_update_wine_sdt(sdt);
}
void tt_syscall_get_dispatch_tables(void *const **nt_out, uint32_t *nt_cnt, void *const **w32_out, uint32_t *w32_cnt,
                                    void **instr_out, void *const **raw_nt_out, void *const **raw_w32_out)
{
    if (nt_out) *nt_out = tt_nt_dispatch_table;
    if (nt_cnt) *nt_cnt = NSYS;
    if (w32_out) *w32_out = tt_w32_dispatch_table;
    if (w32_cnt) *w32_cnt = NW32;
    if (instr_out) *instr_out = (void *)tt_instr_nt_entry;
    if (raw_nt_out) *raw_nt_out = tt_nt_syscall_fn;
    if (raw_w32_out) *raw_w32_out = tt_w32_syscall_fn;
}
__asm__(".pushsection .text\n"
        ".globl tt_syscall_fast_dispatch\n.hidden tt_syscall_fast_dispatch\n.type tt_syscall_fast_dispatch,@function\n"
        "tt_syscall_fast_dispatch:\n"
        "    .cfi_startproc\n"                  /* entered via `call [0x7FFE1000]` (+8 return addr on stack) */
        "    .cfi_def_cfa_offset 16\n"
        "    leaq 8(%rsp), %rsp\n"              /* pop stub+0x1F return addr without touching RFLAGS */
        "    .cfi_def_cfa_offset 8\n"
        "    andl $0x1FFF, %eax\n"              /* as tt_sud_nt_entry: the kernel looks at bits 0-12 */
        "    cmpl tt_nt_syscall_count(%rip), %eax\n"
        "    jae 1f\n"
        "    leaq tt_nt_dispatch_table(%rip), %r11\n"
        "    jmpq *(%r11,%rax,8)\n"
        "1:  cmpl $0x1000, %eax\n"
        "    jb 2f\n"
        "    cmpl tt_w32_syscall_end(%rip), %eax\n"
        "    jae 2f\n"
        "    leaq tt_w32_dispatch_table-0x8000(%rip), %r11\n"
        "    movq (%r11,%rax,8), %r11\n"
        "    testq %r11, %r11\n"
        "    jz 2f\n"
        "    jmpq *%r11\n"
        "2:  movl $0xC000001C, %eax\n"
        "    ret\n"
        "    .cfi_endproc\n"
        ".size tt_syscall_fast_dispatch, . - tt_syscall_fast_dispatch\n"
        ".popsection\n");
size_t tt_syscall_stub_span(int set) { return ((set == TT_STUBS_WIN32U ? NW32 : NSYS) * 32 + 0xFFF) & ~(size_t)0xFFF; }
uint32_t tt_syscall_stub_count(int set) { return set == TT_STUBS_WIN32U ? NW32 : NSYS; }
/* the stubs of every number of the set into at (tt_syscall_stub_span() bytes): ntdll's in number order, win32u's in
 * name order (= number order). win32u's have the same bytes as ntdll's on Windows. A number whose export is not a
 * system call stub on Windows (NtQuerySystemTime) keeps its place with "mov eax, n; jmp [table]". */
void tt_syscall_write_stubs(int set, uint8_t *at)
{
    bool w32 = set == TT_STUBS_WIN32U;
    memset(at, 0xCC, tt_syscall_stub_span(set));
    for (unsigned i = 0; i < (w32 ? NW32 : NSYS); i++) {
        uint8_t *s = at + i * 32;
        uint32_t n = w32 ? W32_BASE + i : i;
        if (stubs_native) {
            /* Authentic Windows 10/11 x64 stub: syscall; ret; int 0x2e; ret; 8-byte nop (zero host/table jumps). */
            static const uint8_t head_win[] = {
                0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0,
                0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01,
                0x75, 0x03, 0x0F, 0x05, 0xC3,
                0xCD, 0x2E, 0xC3, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00
            };
            static const uint8_t plain_win[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3 };
            if (w32 || sc_list[i].stub) { memcpy(s, head_win, 32); memcpy(s + 4, &n, 4); }
            else { memcpy(s, plain_win, sizeof plain_win); memcpy(s + 4, &n, 4); }
        } else {
            /* Wine 11.23 exact 32-byte stub: `eb 01 c3` at +0x15..+0x17, `call qword ptr [0x7FFE1000]` at +0x18, `ret` at +0x1F. */
            static const uint8_t head[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01,
                                            0x75, 0x03, 0x0F, 0x05, 0xC3, 0xEB, 0x01, 0xC3, 0xFF, 0x14, 0x25, 0, 0, 0, 0, 0xC3 };
            memcpy(s, head, 32); memcpy(s + 4, &n, 4); memcpy(s + 27, &DISPATCH_SLOT, 4);
        }
    }
}
bool tt_syscall_stub_unchanged(const void *fn, const char *name)
{
    if (!stubs_on || !fn || !name) return false;
    int idx = tt_syscall_stub_index(TT_STUBS_NTDLL, name);
    if (idx < 0) return false;
    uint32_t n = (uint32_t)idx;
    uint8_t exp[32];
    memset(exp, 0xCC, sizeof exp);
    if (stubs_native) {
        static const uint8_t head_win[] = {
            0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0,
            0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01,
            0x75, 0x03, 0x0F, 0x05, 0xC3,
            0xCD, 0x2E, 0xC3, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00
        };
        static const uint8_t plain_win[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3 };
        if (sc_list[n].stub) { memcpy(exp, head_win, 32); memcpy(exp + 4, &n, 4); }
        else { memcpy(exp, plain_win, sizeof plain_win); memcpy(exp + 4, &n, 4); }
    } else {
        static const uint8_t head[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01,
                                        0x75, 0x03, 0x0F, 0x05, 0xC3, 0xEB, 0x01, 0xC3, 0xFF, 0x14, 0x25, 0, 0, 0, 0, 0xC3 };
        memcpy(exp, head, 32); memcpy(exp + 4, &n, 4); memcpy(exp + 27, &DISPATCH_SLOT, 4);
    }
    return memcmp(fn, exp, 32) == 0;
}
/* the table's entry for a number without a builtin: the stubs leave the number in eax */
extern "C" char tt_syscall_unimpl_stub[];
__asm__(".pushsection .text\n"
        ".globl tt_syscall_unimpl_stub\n.hidden tt_syscall_unimpl_stub\n.type tt_syscall_unimpl_stub,@function\n"
        "tt_syscall_unimpl_stub:\n"
        "    movl %eax, %ecx\n"
        "    jmp tt_syscall_unimplemented\n"
        ".size tt_syscall_unimpl_stub, .-tt_syscall_unimpl_stub\n"
        ".popsection\n");
/* ntdll's Nt and Zw names that no builtin exports: listed in the export directory (their stubs answer
 * STATUS_NOT_IMPLEMENTED), as Windows has every one. The function only stands for the name: GetProcAddress, imports
 * and the directory give the stub (loader.cpp). */
static WINAPI NTSTATUS tt_syscall_unnamed(void) { return ST_NOT_IMPLEMENTED; }
constexpr size_t names_len()
{
    size_t n = 0;
    for (unsigned i = 0; i < NSYS; i++) { size_t l = 0; while (sc_list[i].name[l]) l++; n += 2 * (l + 1); }
    return n;
}
namespace tt_loader { bool ntdll_has_zw_alias(const char *nt_name); }   /* loader_builtin.cpp */
static void unnamed_register(void)
{
    static char names[names_len()];
    static tt_export ex[2 * NSYS];
    static tt_export_table tab = { "ntdll", ex, 0, NULL };
    size_t n = 0, at = 0;
    for (unsigned i = 0; i < NSYS; i++)
        for (char pre : { 'N', 'Z' }) {
            /* found by table_init; its Zw name falls back to it. Without this check every Zw name without an own entry
             * searched all export tables first: 30 ms of each process start */
            if (tt_nt_syscall_fn[i] && (pre == 'N' || tt_loader::ntdll_has_zw_alias(sc_list[i].name))) continue;
            char *nm = names + at;
            size_t l = strlen(sc_list[i].name);
            memcpy(nm, sc_list[i].name, l + 1);
            nm[0] = pre; nm[1] = pre == 'N' ? 't' : 'w';
            at += l + 1;
            if (!tt_builtin_lookup("ntdll", nm)) ex[n++] = (tt_export){ nm, (void *)tt_syscall_unnamed };
        }
    tab.count = n;
    if (n) tt_register_exports(&tab);
}
/* the table page at 0x7FFE1000 and KUSER_SHARED_DATA.SystemCall = 1; needs the page at 0x7FFE0000.
 * Only ntdll's page is populated here; win32u's pages (0x7FFE9000..) stay untouched until tt_win32u_init. */
extern "C" char tt_instr_nt_entry[];
static pthread_mutex_t table_lock = PTHREAD_MUTEX_INITIALIZER;
static bool instr_active, w32_table_filled, table_page_mapped;
static void stubs_init(void)
{
    extern void tt_kuser_put32(size_t off, uint32_t v);
    extern bool tt_kuser_reserved;   /* kernel32.cpp: the 64 KiB at 0x7FFE0000 are ours */
    if (!tt_kuser_page()) return;
    /* NEVER make TITANIA_NATIVE_STUBS the default: SUD SIGSYS traps on every ntdll syscall are too slow;
     * keep Titania's fast user-space dispatch (SystemCall=1 -> 0x7FFE1000 table page) as the default. */
    const char *nat = getenv("TITANIA_NATIVE_STUBS");
    if (sud_on && nat && !strcmp(nat, "1")) {
        tt_kuser_put32(0x308, 0);   /* SystemCall = 0 (Windows 10/11): stubs execute syscall -> SUD */
        unnamed_register();
        stubs_native = true;
        stubs_on = true;
        return;
    }
    extern bool tt_anticheat_eos_game(void);
    const bool eos_raw = tt_anticheat_eos_game();
    extern void *tt_relay_wrap_export(void *fn, const char *dll, const char *name);   /* TITANIA_RELAY=1: through the relay */
    for (unsigned i = 0; i < NSYS; i++)
        __atomic_store_n(&tt_nt_dispatch_table[i],
                         tt_nt_syscall_fn[i] ? tt_relay_wrap_export(tt_nt_syscall_fn[i], "ntdll.dll", sc_list[i].name) : (void *)tt_syscall_unimpl_stub,
                         __ATOMIC_RELEASE);
    /* On EOS with reserved [0x7FFE1000, 0x7FFF0000), defer mapping 0x7FFE1000 until after ntdll.dll
     * (tt_syscall_replay_eos_dispatcher_page / tt_syscall_ensure_eos_dispatcher_page) so TID==PID avoids
     * an early pre-ntdll.dll mmap(0x7FFE1000). */
    if (eos_raw && tt_kuser_reserved) {
        tt_kuser_put32(0x308, 1);
        unnamed_register();
        stubs_on = true;
        return;
    }
    const int fixed_flag = tt_kuser_reserved ? MAP_FIXED : MAP_FIXED_NOREPLACE;
    auto smap = [eos_raw](void *a, size_t n, int prot, int flags) -> void * {
        if (eos_raw) return (void *)syscall(SYS_mmap, a, n, prot, flags, -1, (off_t)0);
        return mmap(a, n, prot, flags, -1, 0);
    };
    void *p = smap((void *)TABLE_PAGE, 0x1000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | fixed_flag);
    if (p != (void *)TABLE_PAGE) {
        if (p != MAP_FAILED) munmap(p, 0x1000);
        TT_TRACE("syscall: 0x7FFE1000 not available: ntdll's Nt exports are the functions themselves\n");
        return;
    }
    void **t = (void **)p;
    extern void *tt_unixlib_syscall_dispatcher(void);
    void *disp = eos_raw ? tt_unixlib_syscall_dispatcher() : nullptr;
    t[0] = disp ? disp : (void *)tt_syscall_fast_dispatch;
    if (!eos_raw) mprotect(p, 0x1000, PROT_READ);   /* EOS leaves 0x7FFE1000 RW as a standalone 1-page VMA matching Proton */
    if (!tt_kuser_reserved) tt_vm_hide_range(p, 0x1000);   /* when tt_kuser_reserved, tt_kuser_init() already hid [0x7FFE1000, 0x7FFF0000) */
    __atomic_store_n(&table_page_mapped, true, __ATOMIC_RELEASE);
    tt_kuser_put32(0x308, 1);   /* SystemCall: the stubs take the jne */
    unnamed_register();
    stubs_on = true;
}
void tt_syscall_update_dispatcher(void *fn)
{
    if (!fn || !stubs_on || stubs_native) return;
    extern bool tt_anticheat_eos_game(void);
    pthread_mutex_lock(&table_lock);
    if (!__atomic_load_n(&table_page_mapped, __ATOMIC_ACQUIRE)) {
        pthread_mutex_unlock(&table_lock);
        return;
    }
    void **t = (void **)TABLE_PAGE;
    if (tt_anticheat_eos_game()) {
        __atomic_store_n(&t[0], fn, __ATOMIC_RELEASE);
    } else if (mprotect(t, 0x1000, PROT_READ | PROT_WRITE) == 0) {
        __atomic_store_n(&t[0], fn, __ATOMIC_RELEASE);
        mprotect(t, 0x1000, PROT_READ);
    }
    pthread_mutex_unlock(&table_lock);
}
extern "C" void *(*tt_unixlib_ntdll_mmap(void))(void *, size_t, int, int, int, off_t);
/* Match Proton's exact post-ntdll.dll sequence on EOS: 1-page RW anonymous mmap at 0x7FFE1000 via ntdll.so. */
void tt_syscall_replay_eos_dispatcher_page(void)
{
    if (!stubs_on || stubs_native) return;
    auto nt_mmap = tt_unixlib_ntdll_mmap();
    extern void *tt_unixlib_syscall_dispatcher(void);
    void *disp = tt_unixlib_syscall_dispatcher();
    if (!disp) disp = (void *)tt_syscall_fast_dispatch;
    pthread_mutex_lock(&table_lock);
    void *p = nt_mmap ? nt_mmap((void *)TABLE_PAGE, 0x1000, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0)
                      : MAP_FAILED;
    if (p != (void *)TABLE_PAGE) {
        if (p != MAP_FAILED) syscall(SYS_munmap, p, (size_t)0x1000);
        p = (void *)syscall(SYS_mmap, (void *)TABLE_PAGE, 0x1000, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, (off_t)0);
    }
    if (p == (void *)TABLE_PAGE) {
        __atomic_store_n(&((void **)p)[0], disp, __ATOMIC_RELEASE);
        __atomic_store_n(&table_page_mapped, true, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&table_lock);
}
void tt_syscall_ensure_eos_dispatcher_page(void)
{
    if (!stubs_on || stubs_native || __atomic_load_n(&table_page_mapped, __ATOMIC_ACQUIRE)) return;
    tt_syscall_replay_eos_dispatcher_page();
}
/* populate win32u's dispatch table once (called under w32_init_lock from tt_win32u_init) */
static void w32_fill_table_pages(void)
{
    if (stubs_native) return;
    pthread_mutex_lock(&table_lock);
    if (stubs_on && !w32_table_filled) {
        extern void *tt_relay_wrap_export(void *fn, const char *dll, const char *name);
        for (unsigned i = 0; i < NW32; i++) {
            void *plain = tt_w32_syscall_fn[i] ? tt_relay_wrap_export(tt_w32_syscall_fn[i], "win32u.dll", w32_list[i].name) : (void *)tt_syscall_unimpl_stub;
            __atomic_store_n(&tt_w32_dispatch_table[i], instr_active ? (void *)tt_instr_nt_entry : plain, __ATOMIC_RELEASE);
        }
        w32_table_filled = true;
    }
    pthread_mutex_unlock(&table_lock);
}
void tt_win32u_register_sdt(void)
{
    wine_sdt[1].service_table = tt_w32_dispatch_table;
    wine_sdt[1].arg_table = w32_wine_args_init.b;
    __atomic_store_n(&wine_sdt[1].service_limit, (uintptr_t)NW32, __ATOMIC_RELEASE);
    __atomic_store_n(&w32_sdt_registered, true, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    extern void tt_unixlib_register_win32u_sdt(void);
    tt_unixlib_register_win32u_sdt();
}
/* ProcessInstrumentationCallback (instrcb.cpp): while a callback is set every system call stub (ntdll and win32u)
 * goes through tt_instr_nt_entry; the stubs of exports that are no system calls on Windows keep their builtin.
 * NtContinue keeps its builtin only to save the detour: it never returns, so it would never reach the callback through
 * tt_instr_nt_entry either (Windows does not call it there; NtContinueEx would behave the same). Off: the plain table. */
bool tt_syscall_instrument(bool on)
{
    if (!stubs_on) return false;
    if (stubs_native) {
        pthread_mutex_lock(&table_lock);
        instr_active = on;
        pthread_mutex_unlock(&table_lock);
        return true;
    }
    extern void *tt_relay_wrap_export(void *fn, const char *dll, const char *name);
    pthread_mutex_lock(&table_lock);
    for (unsigned i = 0; i < NSYS; i++) {
        if (!sc_list[i].stub || !strcmp(sc_list[i].name, "NtContinue")) continue;
        void *plain = tt_nt_syscall_fn[i] ? tt_relay_wrap_export(tt_nt_syscall_fn[i], "ntdll.dll", sc_list[i].name) : (void *)tt_syscall_unimpl_stub;
        __atomic_store_n(&tt_nt_dispatch_table[i], on ? (void *)tt_instr_nt_entry : plain, __ATOMIC_RELEASE);
    }
    if (w32_table_filled) {
        for (unsigned i = 0; i < NW32; i++) {
            void *plain = tt_w32_syscall_fn[i] ? tt_relay_wrap_export(tt_w32_syscall_fn[i], "win32u.dll", w32_list[i].name) : (void *)tt_syscall_unimpl_stub;
            __atomic_store_n(&tt_w32_dispatch_table[i], on ? (void *)tt_instr_nt_entry : plain, __ATOMIC_RELEASE);
        }
    }
    instr_active = on;
    pthread_mutex_unlock(&table_lock);
    return true;
}

/* ---- Syscall User Dispatch (x86-64) ---- */
/* tt_sud_resume: where host code goes on after its system call, a small stack (a signal delivered right after the
 * SIGSYS handler returned, at the first instruction of tt_sud_host_entry, may make a host system call of its own:
 * that SIGSYS nests); tt_sud_sp: its next free slot. The int 0x80 form keeps every register, so it has one slot. */
enum { SUD_NEST = 8 };
extern "C" {
__attribute__((visibility("hidden"))) __thread uint8_t tt_sud_selector __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t tt_sud_resume[SUD_NEST] __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t *tt_sud_sp __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t tt_sud_resume32 __attribute__((tls_model("local-exec")));
/* the host code's stack pointer at the system call of each slot (and of the int 0x80 form's, 0 when none): a longjmp
 * of a host signal handler leaves the window only when it goes above it (sud_longjmp_leave) */
static __thread uintptr_t tt_sud_rsp[SUD_NEST] __attribute__((tls_model("local-exec")));
/* the thread's own stack (tt_syscall_thread_init) */
static __thread uintptr_t sud_stk_lo, sud_stk_hi;
__attribute__((visibility("hidden"))) __thread uintptr_t tt_sud_rsp32 __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t tt_sud_last_caller __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t tt_sud_last_guest_rsp __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t tt_sys_stack_lo __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t tt_sys_stack_top __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t tt_sys_stack_scratch __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t tt_sys_stack_cur __attribute__((tls_model("local-exec")));
static __thread int tt_sys_fiber_parked;
extern char tt_sud_nt_entry[], tt_sud_nt_leave[], tt_sud_nt_entry_end[], tt_sud_host_entry[], tt_sud_host_entry_end[], tt_sud_host_syscall[], tt_sud_host_block[],
    tt_sud_host_popped[], tt_sud_host_entry32[], tt_sud_host_entry32_end[], tt_sud_host_int80[], tt_sud_host_block32[],
    tt_sud_step_jmp1[], tt_sud_step_jmp2[],
    tt_host_syscall3_ins[], tt_host_syscall3_restore[], tt_host_syscall6_ins[], tt_host_syscall6_restore[];
}
void tt_syscall_stack_init(void *lo, void *top)
{
    uintptr_t t = (uintptr_t)top & ~(uintptr_t)15u;
    tt_sys_stack_lo = (uintptr_t)lo;
    tt_sys_stack_scratch = t;          /* top 16 bytes [t - 16, t): pushfq/pop scratch for tt_instr_nt_entry */
    tt_sys_stack_top = t - 16u;        /* usable 16-byte-aligned top of SYSSTACK */
    tt_sys_stack_cur = t - 16u;        /* active high-water mark (lowered across callbacks/fiber switches) */
    tt_sys_fiber_parked = 0;
}
#include "util/wine_frame.h"
extern "C" {
__attribute__((visibility("hidden"))) extern __thread uintptr_t tt_wine_frame_root; /* unixlib.cpp */
}
WINAPI bool tt_syscall_on_stack(uintptr_t sp)
{
    uintptr_t lo = tt_sys_stack_lo, hi = tt_sys_stack_top;
    if (tt_wine_frame_root && tt_wine_frame_root + TT_WINE_FRAME_ROOT_SPAN > hi)
        hi = tt_wine_frame_root + TT_WINE_FRAME_ROOT_SPAN;
    return lo && hi > lo && sp >= lo && sp <= hi;
}
bool tt_syscall_stack_bounds(uintptr_t *lo, uintptr_t *top)
{
    uintptr_t l = tt_sys_stack_lo, t = tt_sys_stack_top;
    if (!l || t <= l) return false;
    if (lo) *lo = l;
    if (top) *top = t;
    return true;
}
void tt_syscall_fiber_park(int delta)
{
    tt_sys_fiber_parked += delta;
    if (tt_sys_fiber_parked < 0) tt_sys_fiber_parked = 0;
}
int tt_syscall_fiber_parked_count(void) { return tt_sys_fiber_parked; }
void tt_syscall_stack_unwind(uintptr_t sp)
{
    uintptr_t lo = tt_sys_stack_lo, top = tt_sys_stack_top;
    if (!lo || top <= lo) return;
    if (sp >= lo && sp <= top) {
        uintptr_t aligned = sp & ~(uintptr_t)15u;
        if (tt_sys_stack_cur < aligned) tt_sys_stack_cur = aligned;
    } else if (!tt_sys_fiber_parked) {
        tt_sys_stack_cur = top;
    }
}
extern uint8_t *tt_ntdll_stubs(void);             /* loader.cpp */
extern "C" {
extern uint8_t *tt_instr_w32_stub_base;           /* instrcb.cpp: win32u's stubs */
__attribute__((visibility("hidden"))) extern uintptr_t tt_ntdll_so_rx_lo;   /* unixlib.cpp */
__attribute__((visibility("hidden"))) extern uintptr_t tt_ntdll_so_rx_hi;   /* unixlib.cpp */
}
const void *tt_sud_unwrap_caller(const void *ra)
{
    auto unwrap_stub = [](uintptr_t c, uintptr_t gsp) -> const void * {
        uint8_t *nt = tt_ntdll_stubs();
        uint8_t *w32 = __atomic_load_n(&tt_instr_w32_stub_base, __ATOMIC_ACQUIRE);
        bool in_stub = (nt && c >= (uintptr_t)nt && c < (uintptr_t)nt + (size_t)NSYS * 32u) ||
                       (w32 && c >= (uintptr_t)w32 && c < (uintptr_t)w32 + (size_t)NW32 * 32u);
        void *ret = nullptr;
        if (in_stub && gsp && tt_peek_ptr((const void *)gsp, &ret) && ret) return ret;
        return (const void *)c;
    };
    uintptr_t pc = (uintptr_t)ra;
    if (pc >= (uintptr_t)tt_sud_nt_entry && pc < (uintptr_t)tt_sud_nt_entry_end) {
        uintptr_t c = tt_sud_last_caller;
        if (c) return unwrap_stub(c, tt_sud_last_guest_rsp);
    }
    uintptr_t so_lo = __atomic_load_n(&tt_ntdll_so_rx_lo, __ATOMIC_ACQUIRE);
    uintptr_t so_hi = so_lo ? __atomic_load_n(&tt_ntdll_so_rx_hi, __ATOMIC_RELAXED) : 0u;
    if (so_lo && so_hi > so_lo && pc >= so_lo && pc < so_hi && tt_thread_has_teb()) {
        uint8_t *teb = tt_teb();
        uintptr_t lo = tt_sys_stack_lo, hi = tt_sys_stack_top;
        if (tt_wine_frame_root && tt_wine_frame_root + TT_WINE_FRAME_ROOT_SPAN > hi)
            hi = tt_wine_frame_root + TT_WINE_FRAME_ROOT_SPAN;
        void *cur_p = nullptr;
        if (teb && lo && hi > lo && tt_peek_ptr(teb + 0x378, &cur_p) && cur_p) {
            uintptr_t cur = (uintptr_t)cur_p;
            uintptr_t fstep = tt_wine_frame_step(teb);
            if (cur <= UINTPTR_MAX - fstep) {
                uintptr_t frame = cur + fstep;
                uint32_t rflags = 0;
                if (frame >= lo && frame <= hi && hi - frame >= 0xC0u &&
                    tt_peek_u32((const void *)(frame + 0xB4u), &rflags) && (rflags & 0x10000u)) {
                    void *frip = nullptr, *frsp = nullptr;
                    if (tt_peek_ptr((const void *)(frame + 0x70u), &frip) && frip) {
                        (void)tt_peek_ptr((const void *)(frame + 0x88u), &frsp);
                        return unwrap_stub((uintptr_t)frip, (uintptr_t)frsp);
                    }
                }
            }
        }
    }
    return ra;
}
/* tt_sud_nt_entry: a Windows system call, entered from the SIGSYS handler (or the fault handler for int 0x2e)
 * on the per-thread host syscall stack (ZERO bytes written below guest RSP!). tt_syscall_redirect pre-populated
 * a 32-byte header at the 16-byte-aligned entry %rsp:
 *   0(%rsp)  = guest_rsp
 *   8(%rsp)  = resume_rip
 *   16(%rsp) = guest_rflags
 *   24(%rsp) = prev_sud_last_caller
 * Register inputs: eax = SSN, rcx (= r10) rdx r8 r9 = args 1..4, r11 = resume_rip, all non-volatile regs and
 * XMM0-XMM15 untouched. Saves XMM0-XMM5 (Windows KiSystemCall64 preserves them), copies stack args 5..N from
 * [guest_rsp + 0x28 + 8*(n-1)], calls the ms_abi builtin, restores XMM0-XMM5, scrubs volatile scratch regs
 * (rdx/r8/r9, and r10 when no instrumentation callback), restores RFLAGS on the host syscall stack, switches
 * back to guest_rsp without touching flags, and jumps to resume_rip (or tt_instr_callback with r10=resume_rip).
 * The trap flag: a call made with TF set single-steps on Windows at the instruction it returns to. The entry runs
 * without it (tt_syscall_redirect); "popfq" puts it back, so the CPU traps after the one instruction that follows,
 * at the final jump (tt_sud_step_jmp1-2, the registers already the program's): the fault handler makes that jump
 * and reports the step there (tt_syscall_step_exit). Without TF the paths are as they were, no test added. */
__asm__(".pushsection .text\n"
        ".globl tt_sud_nt_entry\n.hidden tt_sud_nt_entry\n.type tt_sud_nt_entry,@function\n"
        ".globl tt_sud_step_jmp1\n.hidden tt_sud_step_jmp1\n.globl tt_sud_step_jmp2\n.hidden tt_sud_step_jmp2\n"
        "tt_sud_nt_entry:\n"
        "    .cfi_startproc\n"
        "    .cfi_def_cfa %rsp, 16\n"            /* 8(%rsp) is resume_rip */
        "    .cfi_offset %rip, -8\n"
        "    pushq %rbp\n"
        "    .cfi_adjust_cfa_offset 8\n"
        "    .cfi_rel_offset %rbp, 0\n"
        "    movq %rsp, %rbp\n"                  /* rbp = frame - 8 (8 mod 16) */
        "    .cfi_def_cfa_register %rbp\n"
        "    subq $0xA8, %rsp\n"                 /* rsp = frame - 0xB0 (16-byte aligned): XMM0-XMM5 + prev_instr_cb + trace rec + rsi slot */
        "    movaps %xmm0, 0x00(%rsp)\n"         /* -0xA8(%rbp) */
        "    movaps %xmm1, 0x10(%rsp)\n"         /* -0x98(%rbp) */
        "    movaps %xmm2, 0x20(%rsp)\n"         /* -0x88(%rbp) */
        "    movaps %xmm3, 0x30(%rsp)\n"         /* -0x78(%rbp) */
        "    movaps %xmm4, 0x40(%rsp)\n"         /* -0x68(%rbp) */
        "    movaps %xmm5, 0x50(%rsp)\n"         /* -0x58(%rbp) */
        "    cld\n"                              /* System V / Win64 ABI requires DF=0 before C calls */
        "    movq %r11, %fs:tt_sud_last_caller@tpoff\n"
        "    movq 8(%rbp), %r10\n"
        "    movq %r10, %fs:tt_sud_last_guest_rsp@tpoff\n"
        "    movl %eax, %r10d\n"
        "    andl $0x1FFF, %r10d\n"              /* bit 12: the second table (win32k, win32u's numbers) */
        "    movq $0, -0x40(%rbp)\n"             /* snapshot pre-syscall cb: NULL->non-NULL install does not invoke cb */
        "    cmpb $0, tt_sud_hooks_active(%rip)\n"
        "    jnz 17f\n"
        "11: cmpl $0x1000, %r10d\n"
        "    jae 8f\n"
        "    cmpl tt_nt_syscall_count(%rip), %r10d\n"
        "    jae 3f\n"
        "    leaq tt_nt_syscall_fn(%rip), %r11\n"
        "    leaq tt_nt_syscall_nargs(%rip), %rax\n"
        "9:  movq (%r11,%r10,8), %r11\n"
        "    testq %r11, %r11\n"
        "    jz 4f\n"
        "    movzbl (%rax,%r10), %eax\n"
        "    subl $4, %eax\n"                    /* stack arguments */
        "    jbe 2f\n"
        "    leaq 0x20(,%rax,8), %r10\n"
        "    subq %r10, %rsp\n"
        "    andq $-16, %rsp\n"
        "    movq %rsi, -8(%rbp)\n"
        "    movq 8(%rbp), %rsi\n"               /* guest_rsp */
        "1:  movq 0x20(%rsi,%rax,8), %r10\n"     /* argument 4+n: [guest_rsp + 0x28 + 8*(n-1)] */
        "    movq %r10, 0x18(%rsp,%rax,8)\n"
        "    decl %eax\n"
        "    jnz 1b\n"
        "    movq -8(%rbp), %rsi\n"
        "    jmp 5f\n"
        "2:  subq $0x20, %rsp\n"                 /* rsp is already frame - 0xB0 (16-byte aligned) */
        "5:  call *%r11\n"
        "    jmp 6f\n"
        "17: movq tt_instr_callback(%rip), %r11\n"
        "    testq %r11, %r11\n"
        "    jz 15f\n"
        "    cmpl $0x5A, %r10d\n"                /* NtQuerySystemTime is user-mode on Windows: no instr callback */
        "    jne 15f\n"
        "    xorl %r11d, %r11d\n"
        "15: movq %r11, -0x40(%rbp)\n"
        "    cmpb $0, tt_syscall_record(%rip)\n"
        "    jz 11b\n"
        "    movq %r10, -0x38(%rbp)\n"           /* sud_trace_rec.num */
        "    movq %rcx, -0x30(%rbp)\n"           /* sud_trace_rec.a0 */
        "    movq %rdx, -0x28(%rbp)\n"           /* sud_trace_rec.a1 */
        "    movq %r8,  -0x20(%rbp)\n"           /* sud_trace_rec.a2 */
        "    movq %r9,  -0x18(%rbp)\n"           /* sud_trace_rec.a3 */
        "    jmp 11b\n"
        "18: cmpb $0, tt_syscall_record(%rip)\n"
        "    jz 12f\n"
        "    movq %rax, -0x10(%rbp)\n"           /* sud_trace_rec.ret */
        "    leaq -0x38(%rbp), %rcx\n"
        "    movq 16(%rbp), %rdx\n"              /* resume_rip (caller) */
        "    leaq -0xA8(%rbp), %rsp\n"           /* 16-byte aligned */
        "    subq $0x20, %rsp\n"                 /* 32-byte Win64 shadow space */
        "    call tt_syscall_trace_log\n"
        "    movq -0x10(%rbp), %rax\n"           /* restore exact return value */
        "    jmp 12f\n"
        "8:  cmpl tt_w32_syscall_end(%rip), %r10d\n"   /* the arrays indexed from 0x1000 */
        "    jae 3f\n"
        "    leaq tt_w32_syscall_fn-0x8000(%rip), %r11\n"
        "    leaq tt_w32_syscall_nargs-0x1000(%rip), %rax\n"
        "    jmp 9b\n"
        "3:  movl $0xC000001C, %eax\n"          /* STATUS_INVALID_SYSTEM_SERVICE */
        "    jmp 6f\n"
        "4:  movl %r10d, %ecx\n"
        "    subq $0x20, %rsp\n"
        "    call tt_syscall_unimplemented\n"
        "6:  cmpb $0, tt_sud_hooks_active(%rip)\n"
        "    jnz 18b\n"
        "12: movq 32(%rbp), %r10\n"              /* prev_sud_last_caller */
        "    movq %r10, %fs:tt_sud_last_caller@tpoff\n"
        "    movq 64(%rbp), %r10\n"              /* prev_sud_last_guest_rsp */
        "    movq %r10, %fs:tt_sud_last_guest_rsp@tpoff\n"
        "    movaps -0xA8(%rbp), %xmm0\n"
        "    movaps -0x98(%rbp), %xmm1\n"
        "    movaps -0x88(%rbp), %xmm2\n"
        "    movaps -0x78(%rbp), %xmm3\n"
        "    movaps -0x68(%rbp), %xmm4\n"
        "    movaps -0x58(%rbp), %xmm5\n"
        "    movq -0x40(%rbp), %rdx\n"           /* pre-syscall tt_instr_callback */
        "    movq 24(%rbp), %r11\n"              /* guest RFLAGS */
        "tt_sud_nt_leave:\n"                     /* (from here on no thread is stopped: tt_sud_leaving) */
        "    movq %rbp, %rsp\n"
        "    popq %rbp\n"
        "    .cfi_def_cfa %rsp, 16\n"
        /* ProcessInstrumentationCallback (instrcb.cpp): with a callback set, the program goes on in it with
         * r10 = return RIP, rcx = the callback, r11 = guest RFLAGS; without one (or if this syscall just
         * transitioned tt_instr_callback NULL -> non-NULL, matching Windows & Wine exception.c:6013-6014):
         * - syscall (is_int2e == 0): sysretq parity (rcx = return RIP, r11 = guest RFLAGS, scratch regs scrubbed,
         *   RFLAGS restored via OF+SAHF on the 99.99% TF=DF=NT=AC=0 path, or popfq slow path when any is set).
         * - int 0x2e (is_int2e != 0): iretq parity (original RCX & R11 preserved, scratch regs scrubbed, atomic
         *   iretq frame built on host stack so 0 bytes below guest_rsp are written). */
        "    testq %rdx, %rdx\n"
        "    jz 14f\n"
        "    movq tt_instr_callback(%rip), %rcx\n"
        "    testq %rcx, %rcx\n"
        "    jnz 7f\n"
        "14: cmpq $0, 48(%rsp)\n"                /* is_int2e? */
        "    jnz 10f\n"
        "    .cfi_remember_state\n"
        "    movq 8(%rsp), %rcx\n"               /* resume_rip */
        "    testl $0x44500, %r11d\n"            /* TF | DF | NT | AC ? */
        "    jnz 16f\n"
        "    xorl %r8d, %r8d\n"
        "    xorl %r9d, %r9d\n"
        "    movq %rax, %r10\n"                  /* save NTSTATUS */
        "    movl %r11d, %edx\n"
        "    movb %dl, %ah\n"                    /* low 8 bits of RFLAGS into AH (no REX prefix) */
        "    shrl $11, %edx\n"
        "    andl $1, %edx\n"
        "    addb $0x7f, %dl\n"                  /* OF = (r11 >> 11) & 1 */
        "    sahf\n"                             /* restores SF, ZF, AF, PF, CF; preserves OF */
        "    movq %r10, %rax\n"                  /* restore NTSTATUS */
        "    movl $0, %edx\n"                    /* mov imm preserves all flags */
        "    movl $0, %r10d\n"
        "    movq 0(%rsp), %rsp\n"               /* restore guest_rsp without altering flags */
        "    .cfi_def_cfa %rsp, 0\n"
        "    .cfi_register %rip, %rcx\n"
        "    jmp *%rcx\n"
        "16: .cfi_restore_state\n"
        "    .cfi_remember_state\n"
        "    xorl %edx, %edx\n"
        "    xorl %r8d, %r8d\n"
        "    xorl %r9d, %r9d\n"
        "    xorl %r10d, %r10d\n"
        "    pushq %r11\n"                       /* on host syscall stack */
        "    .cfi_adjust_cfa_offset 8\n"
        "    popfq\n"
        "    .cfi_adjust_cfa_offset -8\n"
        "    movq 0(%rsp), %rsp\n"               /* restore guest_rsp without altering flags */
        "    .cfi_def_cfa %rsp, 0\n"
        "    .cfi_register %rip, %rcx\n"
        "tt_sud_step_jmp1:\n"
        "    jmp *%rcx\n"
        "10: .cfi_restore_state\n"
        "    .cfi_remember_state\n"
        "    movq 32(%rsp), %rcx\n"              /* original guest RCX */
        "    movq 40(%rsp), %r11\n"              /* original guest R11 */
        "    movq 0(%rsp), %rdx\n"               /* guest_rsp */
        "    movq 8(%rsp), %r8\n"                /* resume_rip */
        "    movq 16(%rsp), %r9\n"               /* guest_rflags */
        "    subq $40, %rsp\n"                   /* 40-byte iretq frame on host syscall stack */
        "    movq %r8, 0(%rsp)\n"                /* rip */
        "    xorl %r10d, %r10d\n"
        "    movw %cs, %r10w\n"
        "    movq %r10, 8(%rsp)\n"               /* cs */
        "    movq %r9, 16(%rsp)\n"               /* rflags */
        "    movq %rdx, 24(%rsp)\n"              /* rsp */
        "    xorl %r10d, %r10d\n"
        "    movw %ss, %r10w\n"
        "    movq %r10, 32(%rsp)\n"              /* ss */
        "    xorl %edx, %edx\n"
        "    xorl %r8d, %r8d\n"
        "    xorl %r9d, %r9d\n"
        "    xorl %r10d, %r10d\n"
        "    pushfq\n"
        "    andq $~0x4000, (%rsp)\n"            /* clear current RFLAGS.NT: iretq with NT=1 raises #GP(0) */
        "    popfq\n"
        "    testl $0x100, 16(%rsp)\n"           /* TF: iretq alone would trap one instruction late; a popfq right */
        "    jz 13f\n"                           /* before it traps after the iretq, at the return address */
        "    pushq 16(%rsp)\n"
        "    andq $~0x4000, (%rsp)\n"
        "    popfq\n"
        "13: iretq\n"
        "7:  .cfi_restore_state\n"
        "    .cfi_remember_state\n"
        "    movq 8(%rsp), %r10\n"               /* resume_rip */
        "    testl $0x44500, %r11d\n"            /* TF | DF | NT | AC ? */
        "    jnz 19f\n"
        "    xorl %r9d, %r9d\n"
        "    movq %rax, %r8\n"                   /* save NTSTATUS */
        "    movl %r11d, %edx\n"
        "    movb %dl, %ah\n"
        "    shrl $11, %edx\n"
        "    andl $1, %edx\n"
        "    addb $0x7f, %dl\n"                  /* OF = (r11 >> 11) & 1 */
        "    sahf\n"
        "    movq %r8, %rax\n"                   /* restore NTSTATUS */
        "    movl $0, %edx\n"
        "    movl $0, %r8d\n"
        "    movq 0(%rsp), %rsp\n"               /* restore guest_rsp without altering flags */
        "    .cfi_def_cfa %rsp, 0\n"
        "    .cfi_register %rip, %r10\n"
        "    jmp *%rcx\n"
        "19: .cfi_restore_state\n"
        "    xorl %edx, %edx\n"
        "    xorl %r8d, %r8d\n"
        "    xorl %r9d, %r9d\n"
        "    pushq %r11\n"                       /* on host syscall stack */
        "    .cfi_adjust_cfa_offset 8\n"
        "    popfq\n"
        "    .cfi_adjust_cfa_offset -8\n"
        "    movq 0(%rsp), %rsp\n"               /* restore guest_rsp without altering flags */
        "    .cfi_def_cfa %rsp, 0\n"
        "    .cfi_register %rip, %r10\n"
        "tt_sud_step_jmp2:\n"
        "    jmp *%rcx\n"
        "    .cfi_endproc\n"
        ".globl tt_sud_nt_entry_end\n.hidden tt_sud_nt_entry_end\n.globl tt_sud_nt_leave\n.hidden tt_sud_nt_leave\n"
        "tt_sud_nt_entry_end:\n"
        ".size tt_sud_nt_entry, .-tt_sud_nt_entry\n"
        /* host code's own system call, again, with the selector at ALLOW from tt_sud_host_syscall up to
         * tt_sud_host_block (the selector is a function of the PC: tt_syscall_pc_set). rcx and r11 are the syscall
         * instruction's anyway; the flags and the stack (a leaf's red zone) are left alone. The resume address is
         * read, the selector goes back to BLOCK, and only then is the slot given up (one instruction, up to
         * tt_sud_host_popped): selector ALLOW always means "slot held", so a host handler's longjmp from in between
         * never gives it up twice (review 172 L1). A nested SIGSYS in between takes the next slot. No caller to
         * unwind to (rip undefined). The int 0x80 form keeps every register but its result: it jumps through the
         * slot. */
        ".globl tt_sud_host_entry\n.hidden tt_sud_host_entry\n.type tt_sud_host_entry,@function\n"
        ".globl tt_sud_host_syscall\n.hidden tt_sud_host_syscall\n.globl tt_sud_host_block\n.hidden tt_sud_host_block\n"
        ".globl tt_sud_host_entry_end\n.hidden tt_sud_host_entry_end\n.globl tt_sud_host_popped\n.hidden tt_sud_host_popped\n"
        "tt_sud_host_entry:\n"
        "    .cfi_startproc\n"
        "    .cfi_undefined %rip\n"
        "    movb $0, %fs:tt_sud_selector@tpoff\n"
        "tt_sud_host_syscall:\n"
        "    syscall\n"
        "    movq %fs:tt_sud_sp@tpoff, %r11\n"
        "    movq -8(%r11), %rcx\n"
        "tt_sud_host_block:\n"
        "    movb $1, %fs:tt_sud_selector@tpoff\n"
        "    subq $8, %fs:tt_sud_sp@tpoff\n"
        "tt_sud_host_popped:\n"
        "    jmp *%rcx\n"
        "tt_sud_host_entry_end:\n"
        "    .cfi_endproc\n"
        ".size tt_sud_host_entry, .-tt_sud_host_entry\n"
        ".globl tt_sud_host_entry32\n.hidden tt_sud_host_entry32\n.type tt_sud_host_entry32,@function\n"
        ".globl tt_sud_host_int80\n.hidden tt_sud_host_int80\n.globl tt_sud_host_block32\n.hidden tt_sud_host_block32\n"
        ".globl tt_sud_host_entry32_end\n.hidden tt_sud_host_entry32_end\n"
        "tt_sud_host_entry32:\n"
        "    .cfi_startproc\n"
        "    .cfi_undefined %rip\n"
        "    movb $0, %fs:tt_sud_selector@tpoff\n"
        "tt_sud_host_int80:\n"
        "    int $0x80\n"
        "tt_sud_host_block32:\n"
        "    movb $1, %fs:tt_sud_selector@tpoff\n"
        "    movq $0, %fs:tt_sud_rsp32@tpoff\n"
        "    jmp *%fs:tt_sud_resume32@tpoff\n"
        "tt_sud_host_entry32_end:\n"
        "    .cfi_endproc\n"
        ".size tt_sud_host_entry32, .-tt_sud_host_entry32\n"
        ".popsection\n");

static uintptr_t sud_lo, sud_len;     /* the range the kernel lets through: libc's code */
static uintptr_t sud_eos_lo, sud_eos_len; /* full libc.so.6 PT_LOAD span for EOS PRCTL #4 */
static uint8_t *eos_orig_sel;         /* TID==PID TEB+0x340 SUD selector when armed */
static bool eos_proton_sigsys;        /* Proton sa_mask 0x10012a07 handlers active (fault/trap/ctrl/usr1 + SIGSYS) */
static uintptr_t vdso_lo, vdso_len;   /* the vDSO's code */
static uintptr_t sud_restorer;        /* libc's __restore_rt */
static struct sigaction prev_sigsys;

static inline bool in_span(uintptr_t pc, const char *lo, const char *hi) { return pc - (uintptr_t)lo < (uintptr_t)(hi - lo); }
static inline bool in_host_syscall_window(uintptr_t pc)
{
    return in_span(pc, tt_host_syscall3_ins, tt_host_syscall3_restore + 1) ||
           in_span(pc, tt_host_syscall6_ins, tt_host_syscall6_restore + 1);
}
/* The selector for a thread that goes on at pc: ALLOW only inside tt_sud_host_entry's window. A stopped thread
 * whose context is replaced (SetThreadContext, a stop taken there by force), NtContinue, an exit through exit_jmp:
 * the selector must not stay at ALLOW, or every later "syscall" of the program runs as a Linux system call with
 * a Windows number. Async-signal-safe; the calling thread's own selector. */
void tt_syscall_pc_set(uintptr_t pc)
{
    if (!sud_on) return;
    bool allow = in_span(pc, tt_sud_host_syscall, tt_sud_host_block + 1) ||
                 in_span(pc, tt_sud_host_int80, tt_sud_host_block32 + 1) ||
                 in_host_syscall_window(pc);
    __atomic_store_n(&tt_sud_selector, allow ? 0 : 1, __ATOMIC_RELAXED);
}
/* The calling thread's context is replaced while it was at old_pc (SuspendThread's stop with SetThreadContext): one
 * that had not yet given up its resume slot in tt_sud_host_entry gives it up now (review 127: each such move leaked a
 * slot, and the 9th overflowed the stack). Then the selector for the new pc. Async-signal-safe. */
void tt_syscall_context_moved(uintptr_t old_pc, uintptr_t new_pc)
{
    if (!sud_on) return;
    if (in_span(old_pc, tt_sud_host_entry, tt_sud_host_popped) && !in_span(new_pc, tt_sud_host_entry, tt_sud_host_popped) &&
        tt_sud_sp && tt_sud_sp > tt_sud_resume)
        tt_sud_sp--;
    tt_syscall_pc_set(new_pc);
}
/* tests (process.cpp TitaniaRegionTest op 43): the calling thread's resume slots in use */
long tt_syscall_resume_depth(void) { return tt_sud_sp ? (long)(tt_sud_sp - tt_sud_resume) : 0; }
uintptr_t tt_syscall_host_syscall_pc(void) { return sud_on ? (uintptr_t)tt_sud_host_syscall : 0; }
/* A host signal handler that interrupted tt_sud_host_entry's window (a host system call outside libc, the selector at
 * ALLOW) and leaves by longjmp: the selector goes back to BLOCK and the interrupted call's slot is given up (review
 * 127: the selector stayed at ALLOW, and every later "syscall" of the program ran as a Linux system call). Titania's
 * executable exports the longjmp family (src/unixlib.dynlist), so host libraries' calls come here first; Titania's
 * own go to libc directly (tt_real_siglongjmp). Only a jump to a stack pointer at or above the one the host code had
 * at its system call leaves the window: one that stays inside the handler (a fault guard, libpng-style error
 * handling, on its own stack or on the signal stack) leaves it alone (review 172 H1: the slot was given up under a
 * window still in use, which then went on at a wild address). */
static bool jb_sp_ok;      /* demangling glibc's jmp_buf works (load_jmp_fns) */
static uintptr_t jb_guard; /* glibc's pointer guard, as its jmp_bufs show it */
static inline uintptr_t ror17(uintptr_t v) { return (v >> 17) | (v << 47); }
/* the stack pointer a jmp_buf goes back to: glibc's x86-64 PTR_MANGLE (xor the pointer guard, rol 17) on
 * __jmpbuf[JB_RSP = 6] */
static uintptr_t jb_sp(const struct __jmp_buf_tag *env) { return ror17((uintptr_t)((const long *)env)[6]) ^ jb_guard; }
/* __sigsetjmp(env, 0) with a known stack pointer and return address: out[0] the stack pointer it saves, out[1] the
 * pc. The guard comes from the first and is checked against the second (the guard's place in the TCB is not ABI:
 * %fs:0x30 read 0 on glibc 2.44 while its jmp_bufs were mangled) */
extern "C" void tt_jb_probe(struct __jmp_buf_tag *env, uintptr_t out[2]);
__asm__(".pushsection .text\n"
        ".type tt_jb_probe,@function\n"
        "tt_jb_probe:\n"
        "    pushq %rbx\n"
        "    pushq %r12\n"
        "    subq $8, %rsp\n"
        "    movq %rsi, %r12\n"
        "    movq %rsp, %rbx\n"
        "    xorl %esi, %esi\n"
        "    call __sigsetjmp@PLT\n"
        "1:  movq %rbx, (%r12)\n"
        "    leaq 1b(%rip), %rax\n"
        "    movq %rax, 8(%r12)\n"
        "    addq $8, %rsp\n"
        "    popq %r12\n"
        "    popq %rbx\n"
        "    ret\n"
        ".size tt_jb_probe, .-tt_jb_probe\n"
        ".popsection\n");
/* A non-local exit of the calling thread to stack pointer to (known: jb_sp_ok, or a ucontext) and pc (0: not known):
 * the windows whose frames it drops give up their slots, the selector goes to BLOCK. BLOCK is right for every pc
 * outside the windows, and a window that is still held finds its own system call at BLOCK and makes it again at
 * ALLOW (sigsys_handler). A target inside a window (a handler's setcontext to its own signal context) keeps all. */
static void sud_leave(uintptr_t to, bool sp_known, uintptr_t pc)
{
    if (!sud_on || !tt_sud_sp) return;   /* (a thread without dispatch) */
    if (__atomic_load_n(&tt_sud_selector, __ATOMIC_RELAXED) && tt_sud_sp == tt_sud_resume && !tt_sud_rsp32) return;
    if (in_span(pc, tt_sud_host_entry, tt_sud_host_popped) || in_span(pc, tt_sud_host_entry32, tt_sud_host_entry32_end) || in_host_syscall_window(pc)) {
        tt_syscall_pc_set(pc);
        return;
    }
    if (!sp_known) {   /* (a libc whose jmp_buf is not known: as before, the innermost window is left) */
        if (__atomic_load_n(&tt_sud_selector, __ATOMIC_RELAXED)) return;
        if (tt_sud_sp && tt_sud_sp > tt_sud_resume) tt_sud_sp--;
    } else {
        stack_t ss;
        bool on_alt = !sigaltstack(NULL, &ss) && (ss.ss_flags & SS_ONSTACK);
        /* which stack: 1 the signal stack, 2 the thread's own, 3 the current fiber's (the TEB's bounds), 0 another
         * (a coroutine's: the frames left there may come back) */
        uintptr_t flo = *(uintptr_t *)(tt_teb() + TEB_DeallocationStack), fhi = *(uintptr_t *)(tt_teb() + TEB_StackBase);
        uintptr_t sys_hi = (tt_wine_frame_root && tt_wine_frame_root + TT_WINE_FRAME_ROOT_SPAN > tt_sys_stack_top)
            ? (tt_wine_frame_root + TT_WINE_FRAME_ROOT_SPAN) : tt_sys_stack_top;
        auto which = [&](uintptr_t x) {
            if (on_alt && x - (uintptr_t)ss.ss_sp < ss.ss_size) return 1;
            if (x - sud_stk_lo < sud_stk_hi - sud_stk_lo) return 2;
            if (fhi > flo && x - flo < fhi - flo) return 3;
            if (sys_hi > tt_sys_stack_lo && x - tt_sys_stack_lo < sys_hi - tt_sys_stack_lo) return 4;
            return 0;
        };
        int wt = which(to);
        /* a window whose frames the jump drops: on the same known stack below the target, or on the signal stack when
         * the target is on a thread or fiber stack. A target anywhere else gives up none (review 185 M1: a coroutine
         * stack above the thread's took a window's slot that was still in use) */
        auto gone = [&](uintptr_t w) {
            int ww = which(w);
            if (!ww || !wt) return false;
            if (ww == wt) return w <= to;
            if (ww == 1) return wt > 1;             /* altstack -> any normal/fiber/SYSSTACK */
            if (ww == 4) return wt == 2 || wt == 3; /* SYSSTACK -> thread or fiber stack (H-2) */
            return false;
        };
        /* innermost first */
        while (tt_sud_sp && tt_sud_sp > tt_sud_resume && gone(tt_sud_rsp[tt_sud_sp - tt_sud_resume - 1])) tt_sud_sp--;
        if (tt_sud_rsp32 && gone(tt_sud_rsp32)) tt_sud_rsp32 = 0;
        tt_syscall_stack_unwind(to);
    }
    __atomic_store_n(&tt_sud_selector, 1, __ATOMIC_RELAXED);
}
static void sud_longjmp_leave(const struct __jmp_buf_tag *env) { sud_leave(jb_sp_ok ? jb_sp(env) : 0, jb_sp_ok, 0); }
typedef void (*jmp_fn)(struct __jmp_buf_tag *, int);
static const char *const jmp_names[4] = { "longjmp", "_longjmp", "siglongjmp", "__longjmp_chk" };
static jmp_fn real_jmp[4];   /* libc's longjmp, _longjmp, siglongjmp, __longjmp_chk: resolved before main (signal handlers call them) */
static bool jb_check(void)
{
    sigjmp_buf jb;
    uintptr_t known[2];
    tt_jb_probe(jb, known);
    const uintptr_t *b = (const uintptr_t *)jb;
    jb_guard = ror17(b[6]) ^ known[0];
    return (ror17(b[7]) ^ jb_guard) == known[1];   /* JB_PC */
}
static void *real_setctx, *real_swapctx;   /* libc's setcontext and swapcontext */
static void load_ctx_fns(void)
{
    if (!real_setctx) real_setctx = dlsym(RTLD_NEXT, "setcontext");
    if (!real_swapctx) real_swapctx = dlsym(RTLD_NEXT, "swapcontext");
}
__attribute__((constructor)) static void load_jmp_fns(void)
{
    for (int i = 0; i < 4; i++) if (!real_jmp[i]) real_jmp[i] = (jmp_fn)dlsym(RTLD_NEXT, jmp_names[i]);
    jb_sp_ok = jb_check();
    load_ctx_fns();
}
/* libc's function i; before the constructor ran (a library constructor's SIGILL probe that longjmps): looked up now
 * (review 172 M2: it aborted). That thread holds the dynamic linker's recursive load lock already. */
static jmp_fn real_jmp_fn(int i)
{
    jmp_fn f = __atomic_load_n(&real_jmp[i], __ATOMIC_RELAXED);
    if (!f) { f = (jmp_fn)dlsym(RTLD_NEXT, jmp_names[i]); __atomic_store_n(&real_jmp[i], f, __ATOMIC_RELAXED); }
    if (!f && i != 2) f = real_jmp_fn(2);
    if (!f) abort();
    return f;
}
[[noreturn]] static void jump(int i, struct __jmp_buf_tag *env, int val)
{
    sud_longjmp_leave(env);
    real_jmp_fn(i)(env, val);
    __builtin_unreachable();
}
extern "C" {
__attribute__((visibility("default"))) void longjmp(struct __jmp_buf_tag *env, int val) noexcept { jump(0, env, val); }
__attribute__((visibility("default"))) void _longjmp(struct __jmp_buf_tag *env, int val) noexcept { jump(1, env, val); }
__attribute__((visibility("default"))) void siglongjmp(struct __jmp_buf_tag *env, int val) noexcept { jump(2, env, val); }
__attribute__((visibility("default"))) void __longjmp_chk(struct __jmp_buf_tag *env, int val) noexcept { jump(3, env, val); }
void tt_real_siglongjmp(struct __jmp_buf_tag *env, int val) { real_jmp_fn(2)(env, val); __builtin_unreachable(); }
}
/* setcontext and swapcontext, the same for a host signal handler that leaves by them (review 172 L2: the selector stayed
 * at ALLOW). swapcontext keeps the frames it leaves (it may come back): it gives up no slot. */
typedef int (*setctx_fn)(const ucontext_t *);
typedef int (*swapctx_fn)(ucontext_t *, const ucontext_t *);
static void *real_ctx_fn(void **slot, const char *name)
{
    void *f = __atomic_load_n(slot, __ATOMIC_RELAXED);
    if (!f) { f = dlsym(RTLD_NEXT, name); if (!f) abort(); __atomic_store_n(slot, f, __ATOMIC_RELAXED); }
    return f;
}
extern "C" {
__attribute__((visibility("default"))) int setcontext(const ucontext_t *ucp) noexcept
{
    sud_leave((uintptr_t)ucp->uc_mcontext.gregs[REG_RSP], true, (uintptr_t)ucp->uc_mcontext.gregs[REG_RIP]);
    return ((setctx_fn)real_ctx_fn(&real_setctx, "setcontext"))(ucp);
}
__attribute__((visibility("default"))) int swapcontext(ucontext_t *oucp, const ucontext_t *ucp) noexcept
{
    if (sud_on && tt_sud_sp) {
        uintptr_t pc = (uintptr_t)ucp->uc_mcontext.gregs[REG_RIP];
        if (in_span(pc, tt_sud_host_entry, tt_sud_host_popped) || in_span(pc, tt_sud_host_entry32, tt_sud_host_entry32_end) || in_host_syscall_window(pc)) tt_syscall_pc_set(pc);
        else __atomic_store_n(&tt_sud_selector, 1, __ATOMIC_RELAXED);
    }
    return ((swapctx_fn)real_ctx_fn(&real_swapctx, "swapcontext"))(oucp, ucp);
}
}
/* Host libraries' signal handlers (review 185 L4). One that interrupts a window and returns by sigreturn with another
 * saved pc (a GC safepoint, a libunwind-style redirect) used to leave the selector at ALLOW: every later "syscall" of
 * the program ran as a Linux system call, and the slot leaked. libc's __restore_rt is in the range, so the return is
 * never seen: the executable exports sigaction and the signal family (src/unixlib.dynlist) and installs host
 * handlers behind host_sig_entry, which runs them at BLOCK and, when they return to another pc, gives up the windows
 * the new context left with sud_leave's rules (a frame pushed below the window, an injected call that returns into
 * it, keeps it). Titania's own calls (from its executable) go to libc unchanged. On the signals Titania's handlers
 * own (SIGSYS, the faults, the suspend, stack dump and socket wake signals) a host's action is only recorded:
 * Titania's handler stays first and hands the signal on (tt_signal_host_chain) where it would have gone to the
 * previous action. sigaction's old action is always the program-visible one, never host_sig_entry. */
typedef int (*sigaction_fn)(int, const struct sigaction *, struct sigaction *);
typedef void (*sa_fn)(int, siginfo_t *, void *);
static void *real_sigact;
static struct sigaction hact[_NSIG];   /* host libraries' actions (the handler is read by host_sig_entry) */
static int hact_lock;
extern "C" char __ehdr_start[], etext[];
extern "C" { __attribute__((visibility("hidden"), used)) void *tt_real_sigact_ptr; }
static int real_sigaction(int sig, const struct sigaction *act, struct sigaction *old)
{
    void *fn = __atomic_load_n(&real_sigact, __ATOMIC_ACQUIRE);
    if (!fn) fn = real_ctx_fn(&real_sigact, "sigaction");
    if (fn && !__atomic_load_n(&tt_real_sigact_ptr, __ATOMIC_RELAXED))
        __atomic_store_n(&tt_real_sigact_ptr, fn, __ATOMIC_RELEASE);
    return ((sigaction_fn)fn)(sig, act, old);
}
/* (a fork while another thread held hact_lock: the child's only thread would spin on it in its first sigaction) */
static void hact_unlock_child(void) { __atomic_store_n(&hact_lock, 0, __ATOMIC_RELAXED); }
__attribute__((constructor)) static void load_sig_fns(void)
{
    void *fn = real_ctx_fn(&real_sigact, "sigaction");
    __atomic_store_n(&tt_real_sigact_ptr, fn, __ATOMIC_RELEASE);
    pthread_atfork(NULL, NULL, hact_unlock_child);
}
static bool own_code(const void *ra) { return in_span((uintptr_t)ra, __ehdr_start, etext); }
static void *act_fn(const struct sigaction *a) { return (void *)a->sa_sigaction; }
static bool is_fn(void *h) { return h != (void *)SIG_DFL && h != (void *)SIG_IGN && h != (void *)SIG_ERR; }
/* the host handler h with sig's delivery; a window it interrupted is left at BLOCK while it runs (a way out the
 * interposers do not see, a C++ throw, stays safe), then the selector follows the pc it returns to */
static void host_sig_call(int sig, siginfo_t *si, void *ucv, void *h)
{
    greg_t *g = ((ucontext_t *)ucv)->uc_mcontext.gregs;
    uintptr_t pc = (uintptr_t)g[REG_RIP], rsp = (uintptr_t)g[REG_RSP];
    if (!sud_on || !tt_sud_sp ||
        (__atomic_load_n(&tt_sud_selector, __ATOMIC_RELAXED) && !in_span(pc, tt_sud_host_entry, tt_sud_host_popped) &&
         !in_span(pc, tt_sud_host_entry32, tt_sud_host_entry32_end) && !in_host_syscall_window(pc))) {
        ((sa_fn)h)(sig, si, ucv);   /* (no window: three arguments whatever the flags, as the kernel passes them) */
        return;
    }
    __atomic_store_n(&tt_sud_selector, 1, __ATOMIC_RELAXED);
    ((sa_fn)h)(sig, si, ucv);
    uintptr_t npc = (uintptr_t)g[REG_RIP], nsp = (uintptr_t)g[REG_RSP];
    int e = errno;
    if (npc == pc && nsp == rsp) tt_syscall_pc_set(pc);
    else sud_leave(nsp, true, npc);
    errno = e;
}
/* the kernel's forced delivery of a fault (an ignored or blocked one is reset to the default and still delivered) */
static bool forced_sig(int sig, const siginfo_t *si)
{
    return si->si_code > 0 && (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE || sig == SIGTRAP || sig == SIGSYS);
}
static int host_sigaction(int sig, const struct sigaction *act, struct sigaction *old, bool one_shot = false);
static void host_sig_in(int sig, siginfo_t *si, void *ucv)
{
    void *h = __atomic_load_n((void **)&hact[sig].sa_sigaction, __ATOMIC_ACQUIRE);
    if (is_fn(h) && (hact[sig].sa_flags & SA_RESETHAND)) {   /* the default from now on, before it runs */
        tt::KeepErrno keep;
        struct sigaction d = hact[sig], was = {};
        d.sa_handler = SIG_DFL;
        host_sigaction(sig, &d, &was, true);
        h = act_fn(&was);   /* (the default: another thread's delivery took the shot) */
    }
    if (is_fn(h)) { host_sig_call(sig, si, ucv, h); return; }
    /* The program's action is the default or ignore (a stale host_sig_entry: seh.cpp's prev_actions, prev_sigsys,
     * a raw rt_sigaction; SIG_DFL is set kernel first otherwise). Bug: it returned, and a host crash handler's
     * signal(SIGSEGV, SIG_DFL) turned the crash into an endless fault loop. */
    if (h == (void *)SIG_IGN && !forced_sig(sig, si)) return;
    struct sigaction d;
    memset(&d, 0, sizeof d);
    d.sa_handler = SIG_DFL;
    real_sigaction(sig, &d, NULL);
    /* a fault the instruction makes again ends there; anything else is sent again (blocked here unless SA_NODEFER) */
    if (!forced_sig(sig, si) || sig == SIGTRAP || sig == SIGSYS) syscall(SYS_tgkill, getpid(), (pid_t)syscall(SYS_gettid), sig);
}
static constexpr sa_fn host_sig_entry = tt_sig_entry<host_sig_in>;
/* Titania's handler of an owned signal hands it on (where it went to the previous action): true when a host
 * library's handler took it */
bool tt_signal_host_chain(int sig, siginfo_t *si, void *ucv)
{
    if (sig <= 0 || sig >= _NSIG) return false;
    void *h = __atomic_load_n((void **)&hact[sig].sa_sigaction, __ATOMIC_ACQUIRE);
    if (h == (void *)SIG_IGN && si->si_code <= 0) return true;   /* a raised one (glib's G_BREAKPOINT): ignored */
    if (!is_fn(h)) return false;
    int flags = hact[sig].sa_flags;
    if (flags & SA_RESETHAND) __atomic_store_n((void **)&hact[sig].sa_sigaction, (void *)SIG_DFL, __ATOMIC_RELEASE);
    /* the mask the kernel would have applied: the interrupted one, sa_mask and sig (Titania's handler may block
     * everything: SIGSYS's). Never SIGSYS: a host system call in the handler would kill the process. */
    sigset_t m, old;
    sigemptyset(&m);
    memcpy(&m, &((ucontext_t *)ucv)->uc_sigmask, 8);   /* (the kernel's 64 bits) */
    sigorset(&m, &m, &hact[sig].sa_mask);
    if (!(flags & SA_NODEFER)) sigaddset(&m, sig);
    sigdelset(&m, SIGSYS);
    pthread_sigmask(SIG_SETMASK, &m, &old);
    host_sig_call(sig, si, ucv, h);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    return true;
}
/* Titania's realtime signals (suspend, stack dump, socket wake): a delivery that is not Titania's own (a tgkill or
 * rt_tgsigqueueinfo from this process) goes to a host handler recorded on it. true when one took it. */
bool tt_signal_foreign(int sig, siginfo_t *si, void *ucv)
{
    if ((si->si_code == SI_TKILL || si->si_code == SI_QUEUE) && si->si_pid == getpid()) return false;
    return tt_signal_host_chain(sig, si, ucv);
}
/* Titania's handler stays first on sig: it is installed and is one of these */
static bool owned_sig(int sig, const struct sigaction *k)
{
    bool first = sig == SIGSYS || sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE || sig == SIGTRAP ||
                 sig == SIGRTMIN + 4 /* SIG_SUSPEND */ || sig == SIGRTMIN + 6 /* SIG_STACKDUMP */ || sig == SIGRTMIN + 7 /* SIG_SOCKWAKE */;
    void *h = act_fn(k);
    extern bool tt_unixlib_is_sig_trampoline(const void *fn);
    return first && is_fn(h) && h != (void *)host_sig_entry && (own_code(h) || tt_unixlib_is_sig_trampoline(h));
}
/* (under hact_lock) the handler last: host_sig_entry reads it at any time */
static void set_hact(int sig, const struct sigaction *a)
{
    hact[sig].sa_mask = a->sa_mask;
    hact[sig].sa_flags = a->sa_flags;
    hact[sig].sa_restorer = a->sa_restorer;
    __atomic_store_n((void **)&hact[sig].sa_sigaction, act_fn(a), __ATOMIC_RELEASE);
}
/* one_shot: act only in the place of an SA_RESETHAND handler */
static int host_sigaction(int sig, const struct sigaction *act, struct sigaction *old, bool one_shot)
{
    if (sig <= 0 || sig >= _NSIG || sig == SIGKILL || sig == SIGSTOP) return real_sigaction(sig, act, old);
    /* every signal but the synchronous ones (a handler that calls sigaction on this thread would spin) */
    sigset_t all, mask;
    sigfillset(&all);
    for (int s : { SIGSYS, SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP }) sigdelset(&all, s);
    pthread_sigmask(SIG_BLOCK, &all, &mask);
    while (__atomic_load_n(&hact_lock, __ATOMIC_RELAXED) || __atomic_exchange_n(&hact_lock, 1, __ATOMIC_ACQUIRE)) sched_yield();
    struct sigaction k, prev = hact[sig];
    int r = real_sigaction(sig, NULL, &k);
    if (one_shot && !(is_fn(act_fn(&prev)) && (prev.sa_flags & SA_RESETHAND))) act = nullptr;
    if (!r && owned_sig(sig, &k)) {   /* recorded only */
        if (act) set_hact(sig, act);
        static bool rt_told;
        if (act && is_fn(act_fn(act)) && sig >= SIGRTMIN && !rt_told) {
            rt_told = true;
            TT_TRACE("syscall: a host library's handler on signal %d (Titania's): it gets only deliveries from outside\n", sig);
        }
        if (old) *old = prev;
    } else if (!r) {
        if (act && is_fn(act_fn(act))) {   /* the handler first, then host_sig_entry */
            set_hact(sig, act);
            struct sigaction a = *act;
            a.sa_sigaction = host_sig_entry;
            a.sa_flags |= SA_SIGINFO | SA_ONSTACK;
            a.sa_flags &= ~SA_RESETHAND;   /* host_sig_in's: tt_sig_wait has a signal delivered twice (bug IWR-3: the second time met the default) */
            sigdelset(&a.sa_mask, SIGSYS);   /* (a host system call in it would kill the process: kernel's forced SIGSYS) */
            r = real_sigaction(sig, &a, NULL);
            if (r) set_hact(sig, &prev);
        } else if (act) {                  /* SIG_DFL, SIG_IGN: the kernel first (a delivery in between runs the old handler) */
            r = real_sigaction(sig, act, NULL);
            if (!r) set_hact(sig, act);
        }
        if (!r && old) {
            *old = k;
            if (act_fn(&k) == (void *)host_sig_entry) {
                old->sa_sigaction = prev.sa_sigaction;
                old->sa_mask = prev.sa_mask;
                old->sa_flags = (k.sa_flags & ~(SA_SIGINFO | SA_ONSTACK)) | (prev.sa_flags & (SA_SIGINFO | SA_ONSTACK | (int)SA_RESETHAND));
            }
        }
    }
    __atomic_store_n(&hact_lock, 0, __ATOMIC_RELEASE);
    int e = errno;
    pthread_sigmask(SIG_SETMASK, &mask, NULL);
    errno = e;
    return r;
}
extern "C" {
__attribute__((visibility("hidden"))) extern uintptr_t tt_ntdll_so_rx_lo;   /* unixlib.cpp */
__attribute__((visibility("hidden"))) extern uintptr_t tt_ntdll_so_rx_hi;   /* unixlib.cpp */
bool tt_unixlib_is_ntdll_code(const void *pc);   /* unixlib.cpp */
__attribute__((visibility("hidden"), used, noinline)) int tt_sigaction_dispatch(int sig, const struct sigaction *act, struct sigaction *old, const void *ra) noexcept
{
    return (own_code(ra) || tt_unixlib_is_ntdll_code(ra)) ? real_sigaction(sig, act, old) : host_sigaction(sig, act, old);
}
}
static int any_sigaction(const void *ra, int sig, const struct sigaction *act, struct sigaction *old)
{
    return (own_code(ra) || tt_unixlib_is_ntdll_code(ra)) ? real_sigaction(sig, act, old) : host_sigaction(sig, act, old);
}
/* signal (BSD: SA_RESTART, sig blocked in it) and System V's (one shot, not blocked) on top */
static sighandler_t any_signal(const void *ra, int sig, sighandler_t h, int flags, bool self_mask)
{
    struct sigaction a, o;
    if (h == SIG_ERR || sig <= 0 || sig >= _NSIG) { errno = EINVAL; return SIG_ERR; }
    memset(&a, 0, sizeof a);
    a.sa_handler = h;
    sigemptyset(&a.sa_mask);
    if (self_mask) sigaddset(&a.sa_mask, sig);
    a.sa_flags = flags;
    return any_sigaction(ra, sig, &a, &o) ? SIG_ERR : o.sa_handler;
}
extern "C" {
extern sighandler_t bsd_signal(int, sighandler_t) noexcept;
extern sighandler_t __sysv_signal(int, sighandler_t) noexcept;
extern int __sigaction(int, const struct sigaction *, struct sigaction *) noexcept;
/* True tail-jump for own_code / ntdll.so callers (immune to -mincoming-stack-boundary=3) so libc/hook sees ntdll.so RA. */
__asm__(
    ".pushsection .text\n"
    ".p2align 4\n"
    ".globl sigaction\n"
    ".type sigaction,@function\n"
    "sigaction:\n"
    "    .cfi_startproc\n"
    "    movq (%rsp), %rcx\n"
    "    leaq __ehdr_start(%rip), %rax\n"
    "    cmpq %rax, %rcx\n"
    "    jb .Ltt_sa_ntdll\n"
    "    leaq etext(%rip), %rax\n"
    "    cmpq %rax, %rcx\n"
    "    jb .Ltt_sa_real\n"
    ".Ltt_sa_ntdll:\n"
    "    movq tt_ntdll_so_rx_lo(%rip), %rax\n"
    "    testq %rax, %rax\n"
    "    jz .Ltt_sa_slow\n"
    "    cmpq %rax, %rcx\n"
    "    jb .Ltt_sa_slow\n"
    "    cmpq tt_ntdll_so_rx_hi(%rip), %rcx\n"
    "    jae .Ltt_sa_slow\n"
    ".Ltt_sa_real:\n"
    "    movq tt_real_sigact_ptr(%rip), %rax\n"
    "    testq %rax, %rax\n"
    "    jz .Ltt_sa_slow\n"
    "    jmpq *%rax\n"
    ".Ltt_sa_slow:\n"
    "    jmp tt_sigaction_dispatch\n"
    "    .cfi_endproc\n"
    ".size sigaction, . - sigaction\n"
    ".popsection\n"
);
__attribute__((visibility("default"), noinline, noclone)) int __sigaction(int sig, const struct sigaction *act, struct sigaction *old) noexcept
{
    return any_sigaction(__builtin_return_address(0), sig, act, old);
}
__attribute__((visibility("default"), noinline, noclone)) sighandler_t signal(int sig, sighandler_t h) noexcept
{
    return any_signal(__builtin_return_address(0), sig, h, SA_RESTART, true);
}
__attribute__((visibility("default"), noinline, noclone)) sighandler_t bsd_signal(int sig, sighandler_t h) noexcept
{
    return any_signal(__builtin_return_address(0), sig, h, SA_RESTART, true);
}
__attribute__((visibility("default"), noinline, noclone)) sighandler_t ssignal(int sig, sighandler_t h) noexcept
{
    return any_signal(__builtin_return_address(0), sig, h, SA_RESTART, true);
}
__attribute__((visibility("default"), noinline, noclone)) sighandler_t sysv_signal(int sig, sighandler_t h) noexcept
{
    return any_signal(__builtin_return_address(0), sig, h, SA_RESETHAND | SA_NODEFER, false);
}
__attribute__((visibility("default"), noinline, noclone)) sighandler_t __sysv_signal(int sig, sighandler_t h) noexcept
{
    return any_signal(__builtin_return_address(0), sig, h, SA_RESETHAND | SA_NODEFER, false);
}
/* glibc's: SIG_HOLD blocks sig, anything else is installed (no flags) and unblocks it; SIG_HOLD back when it was blocked */
__attribute__((visibility("default"), noinline, noclone)) sighandler_t sigset(int sig, sighandler_t h) noexcept
{
    const void *ra = __builtin_return_address(0);
    sigset_t s, os;
    struct sigaction a, o;
    if (h == SIG_ERR || sig <= 0 || sig >= _NSIG) { errno = EINVAL; return SIG_ERR; }
    sigemptyset(&s); sigaddset(&s, sig);
    if (h == SIG_HOLD) {
        if (sigprocmask(SIG_BLOCK, &s, &os) < 0) return SIG_ERR;
        if (sigismember(&os, sig)) return SIG_HOLD;
        return any_sigaction(ra, sig, NULL, &o) ? SIG_ERR : o.sa_handler;
    }
    memset(&a, 0, sizeof a);
    a.sa_handler = h;
    sigemptyset(&a.sa_mask);
    if (any_sigaction(ra, sig, &a, &o) || sigprocmask(SIG_UNBLOCK, &s, &os) < 0) return SIG_ERR;
    return sigismember(&os, sig) ? SIG_HOLD : o.sa_handler;
}
}
/* For SuspendThread's stop (process.cpp pc_no_stop) on the calling thread: 0 not in the host entries; 1 on their
 * system call (about to make it, put back on it to restart it, or just returned from it), *caller the host code
 * that made it; 2 anywhere else in them (a few instructions: ask again). */
/* the last instructions of tt_sud_nt_entry: they may have read the address the program goes on at (SuspendThread's stop would put
 * tt_pe_ret_tramp in its place in vain) */
bool tt_sud_leaving(uintptr_t pc) { return in_span(pc, tt_sud_nt_leave, tt_sud_nt_entry_end); }
int tt_syscall_host_entry_pc(uintptr_t pc, uintptr_t *caller)
{
    if (in_span(pc, tt_sud_host_entry, tt_sud_host_entry_end)) {
        if (pc != (uintptr_t)tt_sud_host_syscall && pc != (uintptr_t)tt_sud_host_syscall + 2) return 2;
        uintptr_t *sp = tt_sud_sp;
        *caller = sp && sp > tt_sud_resume ? sp[-1] - 2 : 0;
        return 1;
    }
    if (in_span(pc, tt_sud_host_entry32, tt_sud_host_entry32_end)) {
        if (pc != (uintptr_t)tt_sud_host_int80 && pc != (uintptr_t)tt_sud_host_int80 + 2) return 2;
        *caller = tt_sud_resume32 - 2;
        return 1;
    }
    return 0;
}

/* host code: an ELF object ld.so has loaded (Titania, libc, ld.so, host libraries; _dl_find_object takes no lock
 * and is async-signal-safe) or the vDSO. Kept cold/noinline so sigsys_handler carries no 64B struct or stack canary. */
[[gnu::noinline, gnu::cold]] static bool host_code_slow(uintptr_t pc)
{
    extern char _end[];
    if (pc - vdso_lo < vdso_len) return true;
    if (pc >= (uintptr_t)__ehdr_start && pc < (uintptr_t)_end) return true;
    struct dl_find_object o;
    return _dl_find_object((void *)pc, &o) == 0;
}
/* Windows' system call from the program's code at pc (the address after the instruction): switch RSP to
 * the per-thread host syscall stack (ZERO bytes written below guest RSP, respecting active high-water mark
 * tt_sys_stack_cur across callbacks/fiber switches) and continue in tt_sud_nt_entry.
 * is_int2e=true (from seh.cpp int 0x2e): keeps arg 1 in RCX (no RCX=R10 clobber) and exits via iretq
 * preserving original RCX & R11 when no instrumentation callback is set. */
extern "C" void tt_ucontext_force_cs64(void *ucv);
extern "C" __attribute__((visibility("hidden"))) uint16_t tt_host_cs64;   /* seh.cpp */
[[gnu::noinline, gnu::cold]] static void syscall_relay_note_slow(uint64_t nr)
{
    extern void tt_relay_note(const char *name);
    if (nr < NSYS) tt_relay_note(sc_list[nr].name);
    else if (nr >= W32_BASE && nr - W32_BASE < NW32) tt_relay_note(w32_list[nr - W32_BASE].name);
}
template <bool IsInt2e>
[[gnu::always_inline]] static inline void syscall_redirect_impl(void *ucv, uintptr_t resume)
{
    greg_t *g = ((ucontext_t *)ucv)->uc_mcontext.gregs;
    /* TITANIA_RELAY=1: the program's own system calls in the ring; off, a flag load and nothing else (review 258 M1) */
    extern int tt_relay_ring_on;
    if (__builtin_expect(__atomic_load_n(&tt_relay_ring_on, __ATOMIC_RELAXED), 0))
        syscall_relay_note_slow((uint64_t)g[REG_RAX] & 0x1FFFull);
    uintptr_t guest_rsp = (uintptr_t)g[REG_RSP];
    uintptr_t sys_sp = tt_sys_stack_cur;
    if (__builtin_expect(!sys_sp, 0)) {
        sys_sp = (guest_rsp - 256u) & ~(uintptr_t)15u;
    } else if (__builtin_expect(guest_rsp >= tt_sys_stack_lo && guest_rsp <= tt_sys_stack_top, 0)) {
        uintptr_t cand = (guest_rsp - 256u) & ~(uintptr_t)15u;
        if (cand < sys_sp) sys_sp = cand;
    }
    uintptr_t *frame = (uintptr_t *)(sys_sp - 64u);
    frame[0] = guest_rsp;
    frame[1] = resume;
    frame[2] = (uintptr_t)g[REG_EFL];
    g[REG_EFL] &= ~(greg_t)0x100;   /* the trap flag steps the program, not the runtime: back on at the exit (tt_sud_nt_entry) */
    frame[3] = tt_sud_last_caller;
    if constexpr (IsInt2e) {
        frame[4] = (uintptr_t)g[REG_RCX];
        frame[5] = (uintptr_t)g[REG_R11];
        frame[6] = 1u;
    } else {
        frame[6] = 0u;
    }
    frame[7] = tt_sud_last_guest_rsp;
    if constexpr (!IsInt2e) g[REG_RCX] = g[REG_R10];   /* syscall stub's "mov r10, rcx"; int 0x2e already takes arg 1 in RCX */
    g[REG_RSP] = (greg_t)(uintptr_t)frame;
    g[REG_R11] = (greg_t)resume;
    g[REG_RIP] = (greg_t)(uintptr_t)tt_sud_nt_entry;
    if (__builtin_expect((uint16_t)g[REG_CSGSFS] != tt_host_cs64, 0))
        g[REG_CSGSFS] = (g[REG_CSGSFS] & ~(greg_t)0xffffu) | (greg_t)tt_host_cs64;
}
void tt_syscall_redirect(void *ucv, uintptr_t resume, bool is_int2e)
{
    if (is_int2e) syscall_redirect_impl<true>(ucv, resume);
    else syscall_redirect_impl<false>(ucv, resume);
}
/* The fault handler's (seh.cpp) for a single-step trap outside the program's code.
 * tt_syscall_step_exit: at the last jump of a system call made with the trap flag set: the jump is made here, true,
 * and the step is the program's at that address (rcx and r11 as the kernel's return leaves them: assumed, no test
 * of Wine's pins them).
 * tt_syscall_step_stub: at a system call stub's table entry, which the stub's jump reached with the trap flag set
 * (the program steps through ntdll's stub): the call goes on as the stub's "syscall" would, back at the stub's "ret"
 * (stub + 0x14), where Windows reports the next step. Exports that are no system calls there stay plain calls. */
bool tt_syscall_step_exit(void *ucv)
{
    greg_t *g = ((ucontext_t *)ucv)->uc_mcontext.gregs;
    uintptr_t pc = (uintptr_t)g[REG_RIP];
    if (pc == (uintptr_t)tt_sud_step_jmp1 || pc == (uintptr_t)tt_sud_step_jmp2) g[REG_RIP] = g[REG_RCX];
    else return false;
    return true;
}
bool tt_syscall_step_stub(void *ucv)
{
    greg_t *g = ((ucontext_t *)ucv)->uc_mcontext.gregs;
    uint32_t n = (uint32_t)g[REG_RAX], idx = n;
    uint8_t *base;
    if (!stubs_on || stubs_native) return false;
    if (n < NSYS) { if (!sc_list[n].stub) return false; base = tt_ntdll_stubs(); }
    else if (n >= W32_BASE && n - W32_BASE < NW32) { idx = n - W32_BASE; base = __atomic_load_n(&tt_instr_w32_stub_base, __ATOMIC_ACQUIRE); }
    else return false;
    void *disp = __atomic_load_n(&((void **)TABLE_PAGE)[0], __ATOMIC_ACQUIRE);
    void *entry = n < NSYS ? __atomic_load_n(&tt_nt_dispatch_table[n], __ATOMIC_ACQUIRE)
                           : __atomic_load_n(&tt_w32_dispatch_table[idx], __ATOMIC_ACQUIRE);
    bool via_call = ((void *)g[REG_RIP] == (void *)tt_syscall_fast_dispatch || (disp && (void *)g[REG_RIP] == disp));
    if (!base || (!via_call && entry != (void *)g[REG_RIP])) return false;
    if (via_call) g[REG_RSP] += 8;   /* pop stub+0x1F return addr pushed by `call [0x7FFE1000]` */
    tt_syscall_redirect(ucv, (uintptr_t)base + 32u * idx + 0x14, false);
    return true;
}
/* The calling thread's own context for Nt{Get,Set}ContextThread and kernel32's wrappers. c is the frame their entry
 * captured (seh_asm.S SELF_CTX_ENTRY): the non-volatile registers, Rip = the entry's return address, Rsp = its slot.
 * What Windows shows there is the return from the system call, so:
 *  - the program's own "syscall" / int 0x2e (the caller is tt_sud_nt_entry): the address after the instruction,
 *    the program's stack pointer, flags and rbp, from tt_sud_nt_entry's frame;
 *  - ntdll's stub or a call of the export: the "ret" after the stub's "syscall" (NtGetContextThread + 0x14) with
 *    Rsp at the return address, which that "ret" pops. A context read here and set again from the same stack depth
 *    so returns from the second call, as on Windows.
 * tt_self_context_leave: the thread goes on with the context (a SetThreadContext changed it): the registers a
 * system call's return leaves (rax the result, rcx = Rip, r11 = the flags, the other volatile ones cleared), through
 * the instrumentation callback when one is set, a single step (TF in the flags) reported at Rip itself. */
extern "C" char tt_instr_nt_entry[], tt_instr_nt_entry_end[], tt_self_ctx_ret[];
extern void __attribute__((noreturn)) tt_restore_context_step(CONTEXT *ctx, const uint8_t *ymmh);   /* seh.cpp */
static_assert(offsetof(tt_self_context, ymmh) == 0x4e0 && sizeof(tt_self_context) == 0x5e0, "seh_asm.S SELF_CTX_ENTRY's frame");
extern "C" __attribute__((visibility("hidden"))) void *tt_instr_callback;        /* instrcb.cpp */
static int self_ctx_stub = -1;   /* NtGetContextThread's stub index, looked up once the stubs are on */
void tt_self_context_init(tt_self_context *self)
{
    CONTEXT *c = &self->ctx;
    uintptr_t ret = (uintptr_t)c->Rip;
    self->apply = 0; self->raw_frame = 0;
    c->Dr0 = c->Dr1 = c->Dr2 = c->Dr3 = c->Dr6 = c->Dr7 = 0;
    c->SegCs = 0x33; c->SegDs = c->SegEs = c->SegSs = c->SegGs = 0x2b; c->SegFs = 0x53;   /* Windows' selectors, as every context here shows them */
    if (in_span(ret, tt_sud_nt_entry, tt_sud_nt_entry_end)) {
        const uintptr_t *f = (const uintptr_t *)c->Rbp;   /* tt_sud_nt_entry's rbp: the program's, then the header */
        self->raw_frame = (uintptr_t)f;
        c->Rbp = f[0]; c->Rsp = f[1]; c->Rip = f[2]; c->EFlags = (DWORD)f[3];
        return;
    }
    if (in_span(ret, tt_instr_nt_entry, tt_instr_nt_entry_end)) {   /* a stub, with an instrumentation callback set */
        const uintptr_t *f = (const uintptr_t *)c->Rbp;
        c->Rbp = f[0]; c->Rsp = f[1]; c->EFlags = (DWORD)f[-2];   /* (the flags the stub was called with) */
    }
    int n = __atomic_load_n(&self_ctx_stub, __ATOMIC_RELAXED);
    if (n < 0 && stubs_on && (n = tt_syscall_stub_index(TT_STUBS_NTDLL, "NtGetContextThread")) >= 0) __atomic_store_n(&self_ctx_stub, n, __ATOMIC_RELAXED);
    uint8_t *stubs = stubs_on && n >= 0 ? tt_ntdll_stubs() : NULL;
    c->Rip = stubs ? (uintptr_t)stubs + 32u * (unsigned)n + 0x14 : (uintptr_t)tt_self_ctx_ret;
}
void tt_self_context_leave(tt_self_context *self, uint64_t rax)
{
    CONTEXT *c = &self->ctx;
    c->Rax = rax; c->Rcx = c->Rip; c->R11 = c->EFlags;
    c->Rdx = c->R8 = c->R9 = c->R10 = 0;
    if (self->raw_frame) {   /* as tt_sud_nt_entry's exit: its trace record, the caller before this call */
        uintptr_t *f = (uintptr_t *)self->raw_frame;
        if (tt_syscall_record) { f[-2] = (uintptr_t)rax; tt_syscall_trace_log((const sud_trace_rec *)&f[-7], (const void *)f[2]); }
        tt_sud_last_caller = f[4];
        tt_sud_last_guest_rsp = f[8];
    }
    /* the call returns like every system call: through the instrumentation callback when one is set (r10 = where
     * the thread goes on), unlike NtContinue */
    if (void *cb = __atomic_load_n(&tt_instr_callback, __ATOMIC_ACQUIRE)) { c->R10 = c->Rip; c->Rcx = c->Rip = (DWORD64)(uintptr_t)cb; }   /* rcx = where the syscall returns: the callback */
    tt_restore_context_step(c, (tt_xstate_flags() & TT_XS_AVX) ? self->ymmh : NULL);   /* (as the entry's own return would) */
}
/* a fatal message from the SIGSYS handler: into TITANIA_LOG when set (Steam's logs hold no stderr), else stderr;
 * async-signal-safe (the log fd is opened at startup) */
namespace tt_process { int tt_log_fd_cached(void); }
static void sud_fatal_log(const char *msg, size_t n)
{
    int fd = tt_process::tt_log_fd_cached();
    ssize_t w = write(fd >= 0 ? fd : 2, msg, n); (void)w;
}
/* host code's system call made inside the SIGSYS handler: what goes on after it is pc, its result in rax (rcx and r11
 * as the instruction leaves them). rt_sigprocmask acts on the mask the handler's return puts back; a new thread or
 * a vfork cannot be made from here */
static void sud_call_here(ucontext_t *uc, uintptr_t pc)
{
    greg_t *g = uc->uc_mcontext.gregs;
    static int once;
    if (!__atomic_exchange_n(&once, 1, __ATOMIC_RELAXED)) {
        static const char msg[] = "titania: syscall: host system calls nested too deeply: made in the SIGSYS handler\n";
        sud_fatal_log(msg, sizeof msg - 1);
    }
    long nr = (long)g[REG_RAX], r;
    if (nr == SYS_clone || nr == SYS_clone3 || nr == SYS_vfork) {
        static const char msg[] = "titania: syscall: clone nested too deeply (tt_sud_resume overflow): abort\n";
        sud_fatal_log(msg, sizeof msg - 1);
        abort();
    }
    if (nr == SYS_rt_sigprocmask) {
        int how = (int)g[REG_RDI];
        const uint64_t *set = (const uint64_t *)g[REG_RSI];
        uint64_t *old = (uint64_t *)g[REG_RDX], m;
        memcpy(&m, &uc->uc_sigmask, sizeof m);
        r = 0;
        if (g[REG_R10] != 8) r = -EINVAL;
        else if (set && how != SIG_BLOCK && how != SIG_UNBLOCK && how != SIG_SETMASK) r = -EINVAL;
        else {
            if (old) *old = m;
            if (set) {
                uint64_t n = how == SIG_BLOCK ? m | *set : how == SIG_UNBLOCK ? m & ~*set : *set;
                n &= ~((1ull << (SIGKILL - 1)) | (1ull << (SIGSTOP - 1)));
                memcpy(&uc->uc_sigmask, &n, sizeof n);
            }
        }
    } else {
        int e = errno;
        r = syscall(nr, g[REG_RDI], g[REG_RSI], g[REG_RDX], g[REG_R10], g[REG_R8], g[REG_R9]);
        if (r == -1) r = -errno;
        errno = e;
    }
    g[REG_RAX] = (greg_t)r;
    g[REG_RCX] = (greg_t)pc;
    g[REG_R11] = g[REG_EFL];
    g[REG_RIP] = (greg_t)pc;
}
extern "C" bool tt_vm_is_guest_region_nowait(const void *addr);   /* kernel32_vm.cpp */
struct pe_img_cache_t { uintptr_t lo, hi; unsigned seq; };
static __thread pe_img_cache_t pe_img_cache;
[[gnu::noinline, gnu::cold]] static bool in_pe_image_miss(uintptr_t pc)
{
    bool hit = false;
    uintptr_t lo = 0, hi = 0;
    unsigned cache_seq = 1u;   /* odd = do not cache */
    {
        tt::ModListSignalRead ml;
        unsigned s0 = __atomic_load_n(&tt_modtab_seq, __ATOMIC_ACQUIRE);
        tt_module *m = tt::find_module_by_addr_locked((const void *)pc);
        if (m) {
            hit = true;
            lo = (uintptr_t)m->base;
            hi = lo + m->size;
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            unsigned s1 = __atomic_load_n(&tt_modtab_seq, __ATOMIC_RELAXED);
            if (!(s0 & 1u) && s0 == s1 && __atomic_load_n(&tt_modtab_cur, __ATOMIC_RELAXED) != NULL)
                cache_seq = s0;
        }
    }
    if (hit && !(cache_seq & 1u)) {
        __atomic_store_n(&pe_img_cache.seq, 1u, __ATOMIC_RELAXED);
        __atomic_signal_fence(__ATOMIC_RELEASE);
        __atomic_store_n(&pe_img_cache.lo, lo, __ATOMIC_RELAXED);
        __atomic_store_n(&pe_img_cache.hi, hi, __ATOMIC_RELAXED);
        __atomic_signal_fence(__ATOMIC_RELEASE);
        __atomic_store_n(&pe_img_cache.seq, cache_seq, __ATOMIC_RELAXED);
    }
    return hit;
}
[[gnu::always_inline]] static inline bool in_pe_image_hit_only(uintptr_t pc)
{
    unsigned cur_seq = __atomic_load_n(&tt_modtab_seq, __ATOMIC_ACQUIRE);
    unsigned cached_seq = __atomic_load_n(&pe_img_cache.seq, __ATOMIC_RELAXED);
    if (__builtin_expect(!(cur_seq & 1u) && cur_seq == cached_seq &&
                         __atomic_load_n(&tt_modtab_cur, __ATOMIC_RELAXED) != NULL, 1)) {
        __atomic_signal_fence(__ATOMIC_ACQUIRE);
        uintptr_t lo = __atomic_load_n(&pe_img_cache.lo, __ATOMIC_RELAXED);
        uintptr_t hi = __atomic_load_n(&pe_img_cache.hi, __ATOMIC_RELAXED);
        if (pc >= lo && pc < hi) return true;
    }
    return false;
}
[[gnu::always_inline]] static inline bool in_pe_image_cached(uintptr_t pc)
{
    return in_pe_image_hit_only(pc) || in_pe_image_miss(pc);
}
extern "C" {
__attribute__((visibility("hidden"))) extern __thread int tt_unix_call_depth;   /* unixlib.cpp */
__attribute__((visibility("hidden"))) extern __thread uintptr_t tt_wine_frame_base; /* unixlib.cpp */
}
[[gnu::always_inline]] static inline bool is_guest_sud_pc(uintptr_t site)
{
    if (__builtin_expect(tt_unix_call_depth > 0, 0)) return false;
    if (__builtin_expect(tt_wine_frame_base && tt_thread_has_teb(), 0)) {
        uint8_t *teb = tt_teb();
        uintptr_t cur = *(const uintptr_t *)(teb + 0x378);
        uintptr_t fstep = tt_wine_frame_step(teb);
        if (__builtin_expect(tt_wine_frame_in_ucall(cur, tt_wine_frame_base, tt_sys_stack_lo, fstep), 0))
            return false;
    }
    if (__builtin_expect(eos_sud_passthrough, 0)) return in_pe_image_cached(site);
    if (in_pe_image_hit_only(site)) return true;
    if (__builtin_expect(tt_vm_is_guest_region_nowait((const void *)site), 1)) return true;
    return in_pe_image_miss(site) || !host_code_slow(site);
}
[[gnu::noinline, gnu::cold]] static void eos_sigsys_mask_slow(void)
{
    /* Proton sa_mask (0x10012a07) leaves other async/host signals unblocked while SIGSYS is blocked:
     * mask everything except SIGSEGV here (matching sud_init) so no interrupting handler hits forced SIGSYS. */
    constexpr uint64_t m = ~((1ull << (SIGSEGV - 1)) | (1ull << (SIGKILL - 1)) | (1ull << (SIGSTOP - 1)));
    syscall(SYS_rt_sigprocmask, SIG_SETMASK, &m, NULL, sizeof m);
}
[[gnu::noinline, gnu::cold]] static void sigsys_non_sud_slow(int sig, siginfo_t *si, void *ucv)
{
    if (tt_signal_host_chain(sig, si, ucv)) return;
    if ((prev_sigsys.sa_flags & SA_SIGINFO) && prev_sigsys.sa_sigaction) { prev_sigsys.sa_sigaction(sig, si, ucv); return; }
    if (prev_sigsys.sa_handler != SIG_DFL && prev_sigsys.sa_handler != SIG_IGN) { prev_sigsys.sa_handler(sig); return; }
    if (prev_sigsys.sa_handler == SIG_IGN) return;
    /* (libc's, not the exported signal: in this file GCC inlined it with the handler's return address, libc's
     * __restore_rt, as a host library's caller. SIG_DFL was only recorded, and raise looped for ever.) */
    struct sigaction d;
    memset(&d, 0, sizeof d);
    d.sa_handler = SIG_DFL;
    real_sigaction(SIGSYS, &d, NULL);
    tt_console_exit();   /* the terminal's mode */
    raise(SIGSYS);
}
[[gnu::noinline, gnu::cold]] static void sigsys_no_sp_slow(ucontext_t *uc, uintptr_t pc)
{
    greg_t *g = uc->uc_mcontext.gregs;
    if (uint8_t *sel = __atomic_load_n(&eos_orig_sel, __ATOMIC_ACQUIRE)) *(volatile uint8_t *)sel = 0;
    else __atomic_store_n(&tt_sud_selector, (uint8_t)0, __ATOMIC_RELAXED);
    if (g[REG_RAX] == SYS_rt_sigreturn && sud_restorer) { g[REG_RIP] = (greg_t)sud_restorer; tt_ucontext_force_cs64(uc); return; }
    if (g[REG_RAX] == SYS_clone || g[REG_RAX] == SYS_clone3 || g[REG_RAX] == SYS_vfork) { g[REG_RIP] = (greg_t)(pc - 2); return; }
    sud_call_here(uc, pc);
}
[[gnu::noinline, gnu::cold]] static void sigsys_host_slot_slow(void *ucv, uintptr_t pc)
{
    greg_t *g = ((ucontext_t *)ucv)->uc_mcontext.gregs;
    /* the window never moves rsp: its rsp is the one its slot recorded. Anything else (the program jumped there
     * with its own registers, two windows left out of order) never runs at ALLOW nor as host code's call: an
     * execute access violation there, which the program gets when it called it (review 185 M2) */
    uintptr_t rsp = (uintptr_t)g[REG_RSP];
    bool held = pc - 2 == (uintptr_t)tt_sud_host_syscall
        ? tt_sud_sp && tt_sud_sp > tt_sud_resume && tt_sud_rsp[tt_sud_sp - tt_sud_resume - 1] == rsp
        : tt_sud_rsp32 && tt_sud_rsp32 == rsp;
    g[REG_RIP] = (greg_t)(pc - 2);
    if (held) { __atomic_store_n(&tt_sud_selector, 0, __ATOMIC_RELAXED); return; }
    extern void tt_fault_exec(void *ucv);   /* seh.cpp */
    tt_fault_exec(ucv);
    if ((uintptr_t)g[REG_RIP] != pc - 2) return;
    static const char msg[] = "titania: syscall: a host system call entry reached without its slot: abort\n";
    sud_fatal_log(msg, sizeof msg - 1);
    abort();
}
[[gnu::noinline, gnu::cold]] static void sigsys_int80_slow(void *ucv, uintptr_t pc)
{
    greg_t *g = ((ucontext_t *)ucv)->uc_mcontext.gregs;
    /* in the program's code a #GP on Windows: the access violation (bug: it ran as a Linux system call). Host code's,
     * an active __wine_unix_call Linux thunk, EOS anonymous shellcode, or a fault nobody takes: a Linux system call */
    if (is_guest_sud_pc(pc - 2)) {
        extern void tt_fault_gp(void *ucv, uint16_t err);   /* seh.cpp */
        g[REG_RIP] = (greg_t)(pc - 2);
        tt_fault_gp(ucv, 0x80 << 3 | 2);
        if ((uintptr_t)g[REG_RIP] != pc - 2) return;
    }
    tt_sud_resume32 = pc;
    tt_sud_rsp32 = (uintptr_t)g[REG_RSP];
    g[REG_RIP] = (greg_t)(uintptr_t)tt_sud_host_entry32;
    tt_ucontext_force_cs64(ucv);
}
[[gnu::noinline, gnu::cold]] static void sigsys_host_dispatch_slow(ucontext_t *uc, uintptr_t pc)
{
    greg_t *g = uc->uc_mcontext.gregs;
    /* a host signal handler's own return (its restorer outside libc): libc's, which is inside the range and
     * leaves the stack as it is (repeated in tt_sud_host_entry the call would never come back to reset the
     * selector) */
    if (g[REG_RAX] == SYS_rt_sigreturn && sud_restorer) {
        g[REG_RIP] = (greg_t)sud_restorer;
        tt_ucontext_force_cs64(uc);
        return;
    }
    uintptr_t *sp = tt_sud_sp;
    if (!sp) sp = tt_sud_resume;
    if (sp >= tt_sud_resume + SUD_NEST) {
        /* nested deeper than any signal handler goes (slots leaked by windows left for good): never a wild jump (review
         * 127: the 9th level overwrote the 8th's slot, which then went on at the 7th's address). The call is made
         * here, through libc's syscall() (in the range), and the code goes on after it (review 185 L1) */
        sud_call_here(uc, pc);
        return;
    }
    *sp = pc;
    tt_sud_rsp[sp - tt_sud_resume] = (uintptr_t)g[REG_RSP];
    tt_sud_sp = sp + 1;
    g[REG_RIP] = (greg_t)(uintptr_t)tt_sud_host_entry;
    tt_ucontext_force_cs64(uc);
}
[[gnu::noinline, gnu::noipa]] static void sigsys_handler(int sig, siginfo_t *si, void *ucv)
{
    if (__builtin_expect(__atomic_load_n(&eos_proton_sigsys, __ATOMIC_RELAXED), 0))
        eos_sigsys_mask_slow();
    if (__builtin_expect(si->si_code != SYS_USER_DISPATCH, 0)) {   /* not ours (seccomp, kill): a host library's handler, or what was there before */
        sigsys_non_sud_slow(sig, si, ucv);
        return;
    }
    ucontext_t *uc = (ucontext_t *)ucv;
    greg_t *g = uc->uc_mcontext.gregs;
    uintptr_t pc = (uintptr_t)g[REG_RIP];   /* after the instruction (2 bytes, either form) */
    if (__builtin_expect(!tt_sud_sp, 0)) {   /* host-only TID==PID: recover if EAC scribbled TEB+0x340 */
        sigsys_no_sp_slow(uc, pc);
        return;
    }
    /* a window's own system call at BLOCK: a host handler that interrupted it left by setcontext, swapcontext or a
     * longjmp inside itself and reset the selector. The window still holds its slot: ALLOW, and again (repeated
     * through the entry the int 0x80 form would jump to itself for ever) */
    if (__builtin_expect(pc - 2 == (uintptr_t)tt_sud_host_syscall || pc - 2 == (uintptr_t)tt_sud_host_int80, 0)) {
        sigsys_host_slot_slow(ucv, pc);
        return;
    }
    if (__builtin_expect(si->si_arch != 0xC000003E, 0)) {        /* int 0x80 (AUDIT_ARCH_I386) */
        sigsys_int80_slow(ucv, pc);
        return;
    }
    if (__builtin_expect(is_guest_sud_pc(pc - 2), 1)) {
        syscall_redirect_impl<false>(ucv, pc);
        return;
    }
    sigsys_host_dispatch_slow(uc, pc);
}
/* the executable segment of the object that holds addr, plus its full PT_LOAD span */
struct seg_find { uintptr_t addr, lo, hi, full_lo, full_hi; };
static int seg_cb(struct dl_phdr_info *info, size_t, void *arg)
{
    seg_find *f = (seg_find *)arg;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X)) continue;
        uintptr_t lo = info->dlpi_addr + ph->p_vaddr, hi = lo + ph->p_memsz;
        if (f->addr >= lo && f->addr < hi) {
            f->lo = lo; f->hi = hi;
            uintptr_t min_lo = UINTPTR_MAX, max_hi = 0;
            for (int j = 0; j < info->dlpi_phnum; j++) {
                const ElfW(Phdr) *p2 = &info->dlpi_phdr[j];
                if (p2->p_type != PT_LOAD) continue;
                uintptr_t p_lo = (info->dlpi_addr + p2->p_vaddr) & ~(uintptr_t)0xFFFu;
                uintptr_t p_hi = info->dlpi_addr + p2->p_vaddr + p2->p_memsz;
                if (p_lo < min_lo) min_lo = p_lo;
                if (p_hi > max_hi) max_hi = p_hi;
            }
            if (min_lo < max_hi) { f->full_lo = min_lo; f->full_hi = max_hi; }
            return 1;
        }
    }
    return 0;
}
#ifndef SA_RESTORER
#define SA_RESTORER 0x04000000UL
#endif
struct tt_k_sigaction {
    void *k_sa_handler;
    unsigned long k_sa_flags;
    void (*k_sa_restorer)(void);
    uint64_t k_sa_mask;
};
extern "C" void tt_raw_restore_rt(void);
__asm__(
    ".pushsection .text\n"
    ".hidden tt_raw_restore_rt\n"
    ".type tt_raw_restore_rt,@function\n"
    "tt_raw_restore_rt:\n"
    "    movl $15, %eax\n"
    "    syscall\n"
    ".size tt_raw_restore_rt, . - tt_raw_restore_rt\n"
    ".popsection\n"
);
static void (*find_libc_restorer(void))(void)
{
    for (int s : { 32, 33, SIGPIPE, SIGRTMIN + 4 }) {
        tt_k_sigaction kref = {};
        if (syscall(SYS_rt_sigaction, s, (const void *)nullptr, &kref, (size_t)8) == 0 &&
            (kref.k_sa_flags & SA_RESTORER) && kref.k_sa_restorer &&
            kref.k_sa_restorer != tt_raw_restore_rt)
            return kref.k_sa_restorer;
    }
    return nullptr;
}
/* the vDSO's executable segment (its fallback system calls are host code) */
static void vdso_range(void)
{
    tt_vdso_exec_range(&vdso_lo, &vdso_len);
}
static void sud_init(const char *exe)
{
    const char *e = getenv("TITANIA_SYSCALL_DISPATCH");
    if (e && !strcmp(e, "0")) { TT_TRACE("syscall: TITANIA_SYSCALL_DISPATCH=0: no Syscall User Dispatch\n"); return; }
    extern int tt_anticheat_main_launcher(void);   /* anticheat.cpp: process.cpp named the program's kind already */
    if (exe && (!e || strcmp(e, "1") != 0) && tt_anticheat_main_launcher() == 2) {
        TT_TRACE("syscall: the EOS bootstrapper makes Linux system calls: no Syscall User Dispatch\n");
        return;
    }
    extern bool tt_anticheat_eos_process(void);
    eos_sud_passthrough = (exe && (!e || strcmp(e, "1") != 0) && tt_anticheat_eos_process());
    extern bool tt_anticheat_eos_game(void);
    extern int (*tt_unixlib_ntdll_sigaction(void))(int, const struct sigaction *, struct sigaction *);
    extern void (*tt_unixlib_set_sigsys_handler(void))(void *);
    extern void *tt_unixlib_sigsys_trampoline(void);
    auto nt_sigact = tt_unixlib_ntdll_sigaction();
    auto set_sigsys = tt_unixlib_set_sigsys_handler();
    void *sigsys_tramp = tt_unixlib_sigsys_trampoline();
    auto do_sigact = [&](int sig, const struct sigaction *act, struct sigaction *old) -> int {
        return nt_sigact ? nt_sigact(sig, act, old)
                         : real_sigaction(sig, act, old);
    };
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    if (set_sigsys && sigsys_tramp) {
        set_sigsys((void *)tt_sig_entry<sigsys_handler, true, true>);
        sa.sa_sigaction = (sa_fn)sigsys_tramp;
    } else {
        sa.sa_sigaction = tt_sig_entry<sigsys_handler, true, true>;
    }
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;   /* SA_ONSTACK: stack may be at end; SA_RESTART matches Proton 0x1c000004 */
    sigfillset(&sa.sa_mask);                 /* nothing nests into the few instructions of the handler, */
    sigdelset(&sa.sa_mask, SIGSEGV);         /* but tt_fault_gp's exception frame may be the first on a page of the program's stack */
    /* On EOS game children, defer the libc!sigaction(SIGSYS) call until after PRCTL #3 + ntdll.dll
     * (tt_syscall_eos_register_sigsys, matching Proton) so EAC's live sigaction(SIGSYS) hook does not fire
     * early, and install the live handler inside sud_probe_prctl's helper thread so TID==PID emits zero
     * pre-ntdll.dll rt_sigaction(SIGSYS). */
    bool raw_sigsys = false;
    tt_k_sigaction ka_raw = {}, kprev = {};
    void (*raw_rest)(void) = nullptr;
    seg_find f = {};
    if (tt_anticheat_eos_game()) {
        if ((raw_rest = find_libc_restorer()) != nullptr) {
            ka_raw.k_sa_handler = (void *)sa.sa_sigaction;
            ka_raw.k_sa_flags = (unsigned long)sa.sa_flags | SA_RESTORER;
            ka_raw.k_sa_restorer = raw_rest;
            memcpy(&ka_raw.k_sa_mask, &sa.sa_mask, sizeof ka_raw.k_sa_mask);
            f.addr = (uintptr_t)raw_rest;
            dl_iterate_phdr(seg_cb, &f);
            raw_sigsys = true;
        }
    }
    if (!raw_sigsys) {
        if (do_sigact(SIGSYS, &sa, &prev_sigsys)) return;   /* (libc's: Titania's own) */
        /* The range: the code of the library that holds the signal return trampoline (libc's __restore_rt: a
         * sigreturn from outside the range would be dispatched itself) and the system call wrappers. */
        struct sigaction now;
        if (!do_sigact(SIGSYS, NULL, &now) && now.sa_restorer) { f.addr = (uintptr_t)now.sa_restorer; dl_iterate_phdr(seg_cb, &f); }
    }
    auto restore_sigsys = [&]() {
        if (!raw_sigsys) do_sigact(SIGSYS, &prev_sigsys, NULL);
    };
    seg_find g = {};
    g.addr = (uintptr_t)(void *)&syscall;
    dl_iterate_phdr(seg_cb, &g);
    if (f.lo && g.lo != f.lo) {
        if (void *lc = dlopen("libc.so.6", RTLD_NOLOAD | RTLD_LAZY)) {
            if (void *ls = dlsym(lc, "syscall")) {
                g = {};
                g.addr = (uintptr_t)ls;
                dl_iterate_phdr(seg_cb, &g);
            }
            dlclose(lc);
        }
    }
    if (!f.lo || g.lo != f.lo) {
        TT_TRACE("syscall: libc's code not found (restorer %p, syscall %p): no Syscall User Dispatch\n", (void *)f.addr, (void *)g.addr);
        restore_sigsys();
        return;
    }
    sud_lo = f.lo; sud_len = f.hi - f.lo; sud_restorer = f.addr;
    if (f.full_hi > f.full_lo) { sud_eos_lo = f.full_lo; sud_eos_len = f.full_hi - f.full_lo; }
    vdso_range();
    if (int perr = sud_probe_prctl(sud_lo, sud_len, raw_sigsys ? &ka_raw : nullptr,
                                   raw_sigsys ? &kprev : nullptr, raw_rest, tt_raw_restore_rt)) {
        TT_TRACE("syscall: no Syscall User Dispatch (Linux 5.11+: %s): system calls the program makes itself run as Linux system calls\n", strerror(perr));
        restore_sigsys();
        return;
    }
    if (raw_sigsys) {
        memset(&prev_sigsys, 0, sizeof prev_sigsys);
        prev_sigsys.sa_sigaction = (sa_fn)kprev.k_sa_handler;
        prev_sigsys.sa_flags = (int)(kprev.k_sa_flags & ~SA_RESTORER);
        prev_sigsys.sa_restorer = kprev.k_sa_restorer;
        memcpy(&prev_sigsys.sa_mask, &kprev.k_sa_mask, sizeof kprev.k_sa_mask);
    }
    sud_on = true;
    TT_TRACE("syscall: Syscall User Dispatch on, libc's code %#lx-%#lx\n", (unsigned long)sud_lo, (unsigned long)(sud_lo + sud_len));
}
/* thread_bind (process.cpp): the calling thread runs Windows code from now on. stack: the size its creator, which is ours, asked for;
 * 0: a thread of the host, whose stack only pthread_getattr_np knows (it asks the kernel for the thread's processors besides) */
void tt_syscall_thread_init(size_t stack)
{
    if (!sud_on) return;
    /* A host thread given a TEB (a GL/Vulkan debug callback, unixlib) may have started with every signal blocked:
     * with SIGSYS blocked, its next system call outside libc (ld.so in a dlopen, the vDSO's fallback) would kill
     * the process (the kernel forces the signal, at its default action) */
    sigset_t s; sigemptyset(&s); sigaddset(&s, SIGSYS);
    pthread_sigmask(SIG_UNBLOCK, &s, NULL);
    pthread_attr_t a;
    if (stack) {
        /* glibc puts the thread's own block, less than a page, at the top of the stack; older ones the guard page inside the size */
        sud_stk_hi = (uintptr_t)pthread_self(); sud_stk_lo = sud_stk_hi + 0x2000 - stack;
    } else if (pthread_getattr_np(pthread_self(), &a) == 0) {
        void *lo; size_t sz;
        if (!pthread_attr_getstack(&a, &lo, &sz)) { sud_stk_lo = (uintptr_t)lo; sud_stk_hi = (uintptr_t)lo + sz; }
        pthread_attr_destroy(&a);
    }
    tt_sud_sp = tt_sud_resume;
    tt_sud_selector = 1;   /* SYSCALL_DISPATCH_FILTER_BLOCK, for the thread's life */
    extern bool tt_anticheat_eos_process(void);
    int pr = (tt_anticheat_eos_process() || getenv("EAC_LAUNCHERDIR"))
        ? (int)syscall(SYS_prctl, PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, sud_lo, sud_len, &tt_sud_selector)
        : prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, sud_lo, sud_len, &tt_sud_selector);
    if (pr) {
        static int once;
        if (!__atomic_exchange_n(&once, 1, __ATOMIC_RELAXED)) TT_TRACE("syscall: Syscall User Dispatch failed on a thread: %s\n", strerror(errno));
    }
}
static void eos_usr1_handler(int sig, siginfo_t *si, void *ucv)
{
    (void)tt_signal_host_chain(sig, si, ucv);
}
extern "C" void *tt_ctrl_signal_entry(void);                               /* kernel32_more.cpp */
extern "C" bool tt_ctrl_signal_ignored(int sig);                           /* kernel32_more.cpp */
void tt_syscall_eos_register_sigsys(void)
{
    extern int (*tt_unixlib_ntdll_sigaction(void))(int, const struct sigaction *, struct sigaction *);
    extern long (*tt_unixlib_ntdll_rt_sigaction(void))(int, const void *, void *, size_t);
    extern void (*tt_unixlib_set_sig_handler(void))(int, void *);
    extern void *tt_unixlib_sig_trampoline(int slot);
    extern void tt_seh_eos_set_proton_sigs(void **fault_fn, void **trap_fn);   /* seh.cpp */
    auto nt_sigact = tt_unixlib_ntdll_sigaction();
    auto nt_rt_sigact = tt_unixlib_ntdll_rt_sigaction();
    auto set_sig = tt_unixlib_set_sig_handler();
    auto do_sa = [&](int sig, const struct sigaction *act, struct sigaction *old = nullptr) {
        if (nt_sigact) nt_sigact(sig, act, old);
        else real_sigaction(sig, act, old);
    };
    void *fault_fn = nullptr, *trap_fn = nullptr;
    tt_seh_eos_set_proton_sigs(&fault_fn, &trap_fn);
    void *ctrl_fn = tt_ctrl_signal_entry();
    void *usr1_fn = (void *)tt_sig_entry<eos_usr1_handler>;
    void *sys_fn = (void *)tt_sig_entry<sigsys_handler, true, true>;
    void *targets[8] = { sys_fn, fault_fn, trap_fn, ctrl_fn, usr1_fn, ctrl_fn, fault_fn, fault_fn };
    void *tramps[8] = {};
    for (int i = 0; i < 8; i++) {
        void *tr = tt_unixlib_sig_trampoline(i);
        if (set_sig && tr && targets[i]) {
            set_sig(i, targets[i]);
            tramps[i] = tr;
        } else {
            tramps[i] = targets[i];
        }
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_flags = SA_RESTART | SA_ONSTACK | SA_SIGINFO;   /* Proton 0x1c000004 (with SA_RESTORER), no SA_NODEFER */
    sigemptyset(&sa.sa_mask);
    for (int s : { SIGHUP, SIGINT, SIGQUIT, SIGUSR1, SIGUSR2, SIGALRM, SIGCHLD, SIGIO }) sigaddset(&sa.sa_mask, s);   /* 0x10012a07 */
    const struct { int sig; int slot; bool keep_ign; } table[] = {
        { SIGINT, 3, true }, { SIGFPE, 6, false }, { SIGABRT, 7, false },
        { SIGQUIT, 5, true }, { SIGUSR1, 4, false }, { SIGTRAP, 2, false },
        { SIGSEGV, 1, false }, { SIGILL, 1, false }, { SIGBUS, 1, false },
    };
    __atomic_store_n(&eos_proton_sigsys, true, __ATOMIC_RELEASE);
    auto reg_one = [&](const auto &e) {
        if (e.keep_ign && tt_ctrl_signal_ignored(e.sig)) return;
        if (!tramps[e.slot]) return;
        sa.sa_sigaction = (sa_fn)tramps[e.slot];
        if (e.sig == SIGABRT) {
            /* Bypass glibc 2.41+ sigaction(SIGABRT) __abort_lock signal-block/unblock blip via raw SYS_rt_sigaction. */
            tt_k_sigaction ka = {};
            ka.k_sa_handler = (void *)sa.sa_sigaction;
            ka.k_sa_flags = (unsigned long)sa.sa_flags | SA_RESTORER;
            void (*rest)(void) = sud_restorer ? (void (*)(void))sud_restorer : find_libc_restorer();
            ka.k_sa_restorer = rest ? rest : tt_raw_restore_rt;
            memcpy(&ka.k_sa_mask, &sa.sa_mask, sizeof ka.k_sa_mask);
            if (nt_rt_sigact) nt_rt_sigact(SIGABRT, &ka, nullptr, (size_t)8);
            else syscall(SYS_rt_sigaction, SIGABRT, &ka, (void *)nullptr, (size_t)8);
        } else {
            do_sa(e.sig, &sa);
        }
    };
#ifdef __x86_64__
    extern bool tt_eos_wp_active(void);   /* loader.cpp */
    if (tt_eos_wp_active()) {
        extern void tt_eos_wp_run_call(const char *phase, void *teb, const char *self_dll,
                                       uintptr_t skip_lo, uintptr_t skip_hi, void (*fn)(void *), void *ctx);   /* loader.cpp */
        auto run_pre = [&]() {
            for (const auto &e : table) { if (e.sig == SIGSEGV) break; reg_one(e); }
        };
        auto run_post = [&]() {
            bool seen = false;
            for (const auto &e : table) { if (e.sig == SIGSEGV) { seen = true; continue; } if (seen) reg_one(e); }
            if (sud_on) {
                sa.sa_sigaction = (sa_fn)tramps[0];
                do_sa(SIGSYS, &sa);
                struct sigaction oact = {};
                do_sa(SIGSYS, nullptr, &oact);
            }
        };
        tt_eos_wp_run_call("ntdll-after-sigact1", nullptr, nullptr, 0u, 0u,
                           [](void *p) { (*(decltype(run_pre) *)p)(); }, &run_pre);
        for (const auto &e : table) if (e.sig == SIGSEGV) reg_one(e);
        tt_eos_wp_run_call("ntdll-after-sigact2", nullptr, nullptr, 0u, 0u,
                           [](void *p) { (*(decltype(run_post) *)p)(); }, &run_post);
        return;
    }
#endif
    for (const auto &e : table) reg_one(e);
    if (!sud_on) return;
    sa.sa_sigaction = (sa_fn)tramps[0];
    do_sa(SIGSYS, &sa);
    struct sigaction oact = {};
    do_sa(SIGSYS, nullptr, &oact);
}
bool tt_syscall_is_eos_orig_teb(const void *teb)
{
    if (!teb) return false;
    uint8_t *sel = __atomic_load_n(&eos_orig_sel, __ATOMIC_ACQUIRE);
    return sel && sel == (const uint8_t *)teb + 0x340;
}
bool tt_syscall_eos_orig_sud(const void *teb, uintptr_t *lo, uintptr_t *len, void **sel)
{
    if (!sud_on || !tt_syscall_is_eos_orig_teb(teb)) return false;
    if (lo) *lo = sud_eos_len ? sud_eos_lo : sud_lo;
    if (len) *len = sud_eos_len ? sud_eos_len : sud_len;
    if (sel) *sel = (void *)((uint8_t *)const_cast<void *>(teb) + 0x340);
    return true;
}
void tt_syscall_arm_eos_orig_thread(void *teb)
{
    if (!sud_on) return;
    /* Keep tt_sud_sp NULL (host-only thread: sud_leave/host_sig_call must not treat TID==PID as a BLOCK-mode Windows thread). */
    tt_sud_selector = 0;   /* ALLOW: original thread stays in Unix/loader code (matches Proton #711) */
    uint8_t *sel = teb ? ((uint8_t *)teb + 0x340) : &tt_sud_selector;
    __atomic_store_n(sel, (uint8_t)0, __ATOMIC_RELEASE);
    __atomic_store_n(&eos_orig_sel, teb ? sel : nullptr, __ATOMIC_RELEASE);
    uintptr_t lo = sud_eos_len ? sud_eos_lo : sud_lo;
    uintptr_t len = sud_eos_len ? sud_eos_len : sud_len;
    extern int (*tt_unixlib_ntdll_prctl(void))(int, unsigned long, unsigned long, unsigned long, unsigned long);
    if (auto nt_prctl = tt_unixlib_ntdll_prctl())
        nt_prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, (unsigned long)lo, (unsigned long)len, (unsigned long)sel);
    else
        prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, lo, len, sel);
}
bool tt_syscall_dispatch_active(void) { return sud_on; }
/* Zero-SIGSYS, zero-XMM-spill, errno-preserving, ms_abi-safe host Linux syscall leaf stubs (H65-PRF-01):
 * save/clear/restore %fs:tt_sud_selector@tpoff around kernel `syscall` (safe on SUD threads, non-SUD threads,
 * and EOS TID==PID where selector == 0), preserve all ms_abi callee-saved GPRs and XMM6-15, never touch errno,
 * and return kernel %rax (-errno on error) directly. */
__asm__(".pushsection .text\n"
        ".p2align 4\n"
        ".globl tt_host_syscall3_ms\n.hidden tt_host_syscall3_ms\n.type tt_host_syscall3_ms,@function\n"
        ".globl tt_host_syscall3_ins\n.hidden tt_host_syscall3_ins\n"
        ".globl tt_host_syscall3_restore\n.hidden tt_host_syscall3_restore\n"
        "tt_host_syscall3_ms:\n"
        "    .cfi_startproc\n"
        "    pushq %rdi\n"
        "    .cfi_adjust_cfa_offset 8\n"
        "    .cfi_rel_offset %rdi, 0\n"
        "    pushq %rsi\n"
        "    .cfi_adjust_cfa_offset 8\n"
        "    .cfi_rel_offset %rsi, 0\n"
        "    movq %rcx, %rax\n"
        "    movq %rdx, %rdi\n"
        "    movq %r8,  %rsi\n"
        "    movq %r9,  %rdx\n"
        "    movzbl %fs:tt_sud_selector@tpoff, %r10d\n"
        "    movb $0, %fs:tt_sud_selector@tpoff\n"
        "tt_host_syscall3_ins:\n"
        "    syscall\n"
        "tt_host_syscall3_restore:\n"
        "    movb %r10b, %fs:tt_sud_selector@tpoff\n"
        "    popq %rsi\n"
        "    .cfi_adjust_cfa_offset -8\n"
        "    .cfi_restore %rsi\n"
        "    popq %rdi\n"
        "    .cfi_adjust_cfa_offset -8\n"
        "    .cfi_restore %rdi\n"
        "    ret\n"
        "    .cfi_endproc\n"
        ".size tt_host_syscall3_ms, .-tt_host_syscall3_ms\n"
        ".p2align 4\n"
        ".globl tt_host_syscall6_ms\n.hidden tt_host_syscall6_ms\n.type tt_host_syscall6_ms,@function\n"
        ".globl tt_host_syscall6_ins\n.hidden tt_host_syscall6_ins\n"
        ".globl tt_host_syscall6_restore\n.hidden tt_host_syscall6_restore\n"
        "tt_host_syscall6_ms:\n"
        "    .cfi_startproc\n"
        "    pushq %rdi\n"
        "    .cfi_adjust_cfa_offset 8\n"
        "    .cfi_rel_offset %rdi, 0\n"
        "    pushq %rsi\n"
        "    .cfi_adjust_cfa_offset 8\n"
        "    .cfi_rel_offset %rsi, 0\n"
        "    pushq %rbx\n"
        "    .cfi_adjust_cfa_offset 8\n"
        "    .cfi_rel_offset %rbx, 0\n"
        "    movq %rcx, %rax\n"
        "    movq %rdx, %rdi\n"
        "    movq %r8,  %rsi\n"
        "    movq %r9,  %rdx\n"
        "    movq 64(%rsp), %r10\n"
        "    movq 72(%rsp), %r8\n"
        "    movq 80(%rsp), %r9\n"
        "    movzbl %fs:tt_sud_selector@tpoff, %ebx\n"
        "    movb $0, %fs:tt_sud_selector@tpoff\n"
        "tt_host_syscall6_ins:\n"
        "    syscall\n"
        "tt_host_syscall6_restore:\n"
        "    movb %bl, %fs:tt_sud_selector@tpoff\n"
        "    popq %rbx\n"
        "    .cfi_adjust_cfa_offset -8\n"
        "    .cfi_restore %rbx\n"
        "    popq %rsi\n"
        "    .cfi_adjust_cfa_offset -8\n"
        "    .cfi_restore %rsi\n"
        "    popq %rdi\n"
        "    .cfi_adjust_cfa_offset -8\n"
        "    .cfi_restore %rdi\n"
        "    ret\n"
        "    .cfi_endproc\n"
        ".size tt_host_syscall6_ms, .-tt_host_syscall6_ms\n"
        ".popsection\n");
#else
/* ---- WOW64's transition (i386): "call dword ptr fs:[0xC0]" with eax = the number, [esp] the return into the
 * stub, [esp + 4] the stub's caller and the arguments from [esp + 8]. NT syscalls switch to a per-thread host
 * syscall stack (tt_wow64_sys_frame, ZERO bytes written below guest %esp) so SetThreadContext during a wait defers
 * safely until wait completion even when a hijacker writes a call frame directly below guest %esp (RWP-29A / SPV-1).
 * win32u calls and the 8 stack/context-inspecting NT syscalls (bit 7 of tt_nt_syscall_nargs) stay on the guest stack. */
extern "C" {
extern char tt_wow64_transition[], tt_wow64_transition_end[];
extern char tt_wow64_switch[], tt_wow64_switch_end[];
extern char tt_wow64_sys_frame[], tt_wow64_ready[], tt_wow64_leave[], tt_wow64_sys_frame_end[];
__attribute__((visibility("hidden"))) __thread uintptr_t tt_sys_stack_lo __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t tt_sys_stack_top __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t tt_sys_stack_cur __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t tt_wow64_cb_jmp __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread int tt_sys_fiber_parked __attribute__((tls_model("local-exec")));
}
static constexpr size_t SYS32_GUARD = 0x1000, SYS32_SIZE = 0x40000, SYS32_TOTAL = SYS32_GUARD + SYS32_SIZE;
static pthread_mutex_t sys32_pool_lock = PTHREAD_MUTEX_INITIALIZER;
static uint8_t *sys32_pool[16];
static int sys32_pool_n;
static pthread_key_t sys32_key;
static pthread_once_t sys32_key_once = PTHREAD_ONCE_INIT;

static void sys32_stack_dtor(void *p)
{
    uint8_t *base = (uint8_t *)p;
    uintptr_t lo = tt_sys_stack_lo, top = tt_sys_stack_top;
    uintptr_t sp = (uintptr_t)__builtin_frame_address(0);
    tt_sys_stack_lo = tt_sys_stack_top = tt_sys_stack_cur = 0;
    tt_sys_fiber_parked = 0;
    if (!base || (lo && sp >= lo && sp <= top)) return;   /* never free/recycle the stack we are running on */
    pthread_mutex_lock(&sys32_pool_lock);
    if (sys32_pool_n < (int)(sizeof sys32_pool / sizeof sys32_pool[0])) {
        sys32_pool[sys32_pool_n++] = base;
        base = nullptr;
    }
    pthread_mutex_unlock(&sys32_pool_lock);
    if (base) {
        tt_vm_unhide_range(base, SYS32_TOTAL);
        syscall(SYS_munmap, base, SYS32_TOTAL);
    }
}
static void sys32_key_init(void) { pthread_key_create(&sys32_key, sys32_stack_dtor); }

extern "C" __attribute__((visibility("hidden"), used, noinline)) uintptr_t tt_sys_stack32_ensure(void)
{
    if (tt_sys_stack_cur) return tt_sys_stack_cur;
    if (!tt_thread_has_teb()) return 0;
    pthread_once(&sys32_key_once, sys32_key_init);
    uint8_t *base = nullptr;
    pthread_mutex_lock(&sys32_pool_lock);
    if (sys32_pool_n > 0) base = sys32_pool[--sys32_pool_n];
    pthread_mutex_unlock(&sys32_pool_lock);
    if (!base) {
        base = (uint8_t *)mmap(NULL, SYS32_TOTAL, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (base == MAP_FAILED) return 0;
        mprotect(base, SYS32_GUARD, PROT_NONE);
        tt_vm_hide_range(base, SYS32_TOTAL);
    }
    if (pthread_setspecific(sys32_key, base) != 0) {
        tt_vm_unhide_range(base, SYS32_TOTAL);
        syscall(SYS_munmap, base, SYS32_TOTAL);
        return 0;
    }
    tt_sys_stack_lo = (uintptr_t)(base + SYS32_GUARD);
    tt_sys_stack_top = (uintptr_t)(base + SYS32_TOTAL);
    tt_sys_stack_cur = tt_sys_stack_top;
    tt_sys_fiber_parked = 0;
    return tt_sys_stack_cur;
}

/* work after a call, one test for both: 1 tt_syscall_record, 2 tt_instr_callback */
extern "C" { __attribute__((visibility("hidden"))) uint8_t tt_wow64_after; }
void tt_wow64_after_callback(bool on) { __atomic_store_n(&tt_wow64_after, (uint8_t)(tt_syscall_record | (on ? 2 : 0)), __ATOMIC_RELEASE); }
extern "C" __attribute__((visibility("hidden"))) __thread uintptr_t tt_wow64_last_ebp __attribute__((tls_model("initial-exec")));
__asm__(".pushsection .text\n"
        ".globl tt_wow64_transition\n.hidden tt_wow64_transition\n.type tt_wow64_transition,@function\n"
        "tt_wow64_transition:\n"
        "    .cfi_startproc\n"
        "    movl %eax, %ecx\n"
        "    andl $0x1FFF, %ecx\n"
        "    cmpl $0x1000, %ecx\n"
        "    jae .Lwow64_guest_stack\n"
        "    movl %gs:tt_sys_stack_cur@NTPOFF, %edx\n"
        "    testl %edx, %edx\n"
        "    jz .Lwow64_alloc_sys\n"
        ".Lwow64_have_stack:\n"
        "    cmpl %gs:tt_sys_stack_top@NTPOFF, %esp\n"
        "    ja .Lwow64_check_room\n"
        "    cmpl %gs:tt_sys_stack_lo@NTPOFF, %esp\n"
        "    jb .Lwow64_check_room\n"
        "    leal -64(%esp), %edx\n"
        "    cmpl %gs:tt_sys_stack_cur@NTPOFF, %edx\n"
        "    jbe .Lwow64_check_room\n"
        "    movl %gs:tt_sys_stack_cur@NTPOFF, %edx\n"
        ".Lwow64_check_room:\n"
        "    subl $0x4000, %edx\n"
        "    cmpl %gs:tt_sys_stack_lo@NTPOFF, %edx\n"
        "    jb .Lwow64_guest_stack\n"
        "    addl $0x4000, %edx\n"
        "    andl $-16, %edx\n"
        "    movl 0(%esp), %eax\n"               /* resume_eip = [entry_esp] */
        "    movl %eax, -4(%edx)\n"              /* host_frame[1] = resume_eip (slot = CFA - 4) */
        "    leal 4(%esp), %eax\n"               /* guest_esp = entry_esp + 4 (ESP after return) */
        "    movl %eax, -8(%edx)\n"              /* host_frame[0] = guest_esp (slot[-1] = CFA - 8) */
        ".globl tt_wow64_switch\n.hidden tt_wow64_switch\n"
        "tt_wow64_switch:\n"
        "    leal -8(%edx), %esp\n"              /* switch to SYSSTACK (0 bytes written below guest %esp) */
        "    jmp tt_wow64_sys_frame\n"
        ".globl tt_wow64_switch_end\n.hidden tt_wow64_switch_end\n"
        "tt_wow64_switch_end:\n"
        ".Lwow64_alloc_sys:\n"
        "    .cfi_remember_state\n"
        "    pushl %ebp\n"
        "    .cfi_adjust_cfa_offset 4\n"
        "    .cfi_rel_offset %ebp, 0\n"
        "    movl %esp, %ebp\n"
        "    .cfi_def_cfa_register %ebp\n"
        "    pushl %ecx\n"
        "    andl $-16, %esp\n"
        "    subl $512, %esp\n"
        "    fxsave (%esp)\n"
        "    call tt_sys_stack32_ensure\n"
        "    fxrstor (%esp)\n"
        "    movl -4(%ebp), %ecx\n"
        "    movl %ebp, %esp\n"
        "    popl %ebp\n"
        "    .cfi_restore_state\n"
        "    movl %eax, %edx\n"
        "    movl %ecx, %eax\n"
        "    testl %edx, %edx\n"
        "    jnz .Lwow64_have_stack\n"
        ".Lwow64_guest_stack:\n"
        "    pushl %ebp\n"
        "    .cfi_adjust_cfa_offset 4\n"
        "    .cfi_rel_offset %ebp, 0\n"
        "    movl %esp, %ebp\n"
        "    .cfi_def_cfa_register %ebp\n"
        "    pushl %ebx\n"
        "    .cfi_offset %ebx, -12\n"
        "    subl $16, %esp\n"                   /* -8(%ebp): num, -12(%ebp): ret, -16(%ebp): prev_ebp */
        "    call 6f\n"
        "6:  popl %ebx\n"
        "    addl $_GLOBAL_OFFSET_TABLE_+(.-6b), %ebx\n"
        "    andl $0x1FFF, %eax\n"               /* bit 12: the second table (win32k, win32u's numbers) */
        "    movl %eax, -8(%ebp)\n"
        "    cmpl $0x1000, %eax\n"
        "    jae 8f\n"
        "    cmpl tt_nt_syscall_count@GOTOFF(%ebx), %eax\n"
        "    jae 2f\n"
        "    movl tt_nt_syscall_fn@GOTOFF(%ebx,%eax,4), %edx\n"
        "    testl %edx, %edx\n"
        "    jz 4f\n"
        "    movzbl tt_nt_syscall_nargs@GOTOFF(%ebx,%eax), %ecx\n"
        "    andl $0x7F, %ecx\n"
        "9:\n"
        "    leal (,%ecx,4), %eax\n"
        "    subl %eax, %esp\n"
        "    andl $-16, %esp\n"
        "    testl %ecx, %ecx\n"
        "    jz 5f\n"
        "1:  movl 8(%ebp,%ecx,4), %eax\n"       /* argument n: [ebp + 12 + 4 (n-1)] */
        "    movl %eax, -4(%esp,%ecx,4)\n"
        "    decl %ecx\n"
        "    jnz 1b\n"
        "5:  movl tt_wow64_last_ebp@GOTNTPOFF(%ebx), %eax\n"
        "    movl %gs:(%eax), %ecx\n"
        "    movl %ecx, -16(%ebp)\n"
        "    movl %ebp, %gs:(%eax)\n"
        "    movl %ebx, -20(%ebp)\n"             /* save GOT while callee sees guest %ebx (NtContinue) */
        "    movl -4(%ebp), %ebx\n"
        "    call *%edx\n"
        "    movl -20(%ebp), %ebx\n"
        "    movl tt_wow64_last_ebp@GOTNTPOFF(%ebx), %edx\n"
        "    movl -16(%ebp), %ecx\n"
        "    movl %ecx, %gs:(%edx)\n"
        "7:  cmpb $0, tt_wow64_after@GOTOFF(%ebx)\n"
        "    jnz 11f\n"
        "12: movl -4(%ebp), %ebx\n"
        "    movl %ebp, %esp\n"
        "    .cfi_remember_state\n"
        "    popl %ebp\n"
        "    .cfi_def_cfa %esp, 4\n"
        "    ret\n"
        "    .cfi_restore_state\n"
        "11: movl %eax, -12(%ebp)\n"
        "    cmpb $0, tt_syscall_record@GOTOFF(%ebx)\n"
        "    jz 13f\n"
        "    leal -12(%ebp), %esp\n"
        "    andl $-16, %esp\n"
        "    subl $4, %esp\n"
        "    pushl %eax\n"
        "    pushl %ebp\n"
        "    pushl -8(%ebp)\n"
        "    call tt_syscall_trace_log32\n"
        "13: movl -12(%ebp), %eax\n"
        "    movl tt_instr_callback@GOTOFF(%ebx), %edx\n"
        "    testl %edx, %edx\n"
        "    jz 12b\n"
        "    movl 4(%ebp), %ecx\n"             /* the instrumentation callback gets the way back into the stub in ecx, eax = the status, edx = 0 */
        "    movl %edx, 4(%ebp)\n"
        "    movl -4(%ebp), %ebx\n"
        "    movl %ebp, %esp\n"
        "    .cfi_remember_state\n"
        "    popl %ebp\n"
        "    .cfi_def_cfa %esp, 4\n"
        "    xorl %edx, %edx\n"
        "    ret\n"                             /* into the callback, the stack as in the stub */
        "    .cfi_restore_state\n"
        "8:  cmpl tt_w32_syscall_end@GOTOFF(%ebx), %eax\n"
        "    jae 3f\n"
        "    movl tt_w32_syscall_fn-0x4000@GOTOFF(%ebx,%eax,4), %edx\n"
        "    testl %edx, %edx\n"
        "    jz 4f\n"
        "    movzbl tt_w32_syscall_nargs-0x1000@GOTOFF(%ebx,%eax), %ecx\n"
        "    jmp 9b\n"
        "2:  movl $0xC0000005, %eax\n"          /* WOW64's answer past ntdll's last number (Windows 10.0.26100) */
        "    jmp 7b\n"
        "3:  cmpl $0x1FFF, -8(%ebp)\n"
        "    movl $0xC000001C, %eax\n"          /* STATUS_INVALID_SYSTEM_SERVICE */
        "    jne 7b\n"
        "    movl $0xC000000D, %eax\n"          /* recorded for this number only (Windows 10.0.26100) */
        "    jmp 7b\n"
        "4:  andl $-16, %esp\n"
        "    subl $12, %esp\n"
        "    pushl %eax\n"
        "    call tt_syscall_unimplemented\n"
        "    jmp 7b\n"
        "    .cfi_endproc\n"
        ".globl tt_wow64_transition_end\n.hidden tt_wow64_transition_end\n"
        "tt_wow64_transition_end:\n"
        ".size tt_wow64_transition, .-tt_wow64_transition\n"
        /* Host-stack frame for i386 NT syscalls: 0(%ebp)=saved_ebp, 4(%ebp)=guest_esp, 8(%ebp)=resume_eip (CFA-4). */
        ".globl tt_wow64_sys_frame\n.hidden tt_wow64_sys_frame\n.type tt_wow64_sys_frame,@function\n"
        "tt_wow64_sys_frame:\n"
        "    .cfi_startproc\n"
        "    .cfi_def_cfa %esp, 8\n"
        "    .cfi_offset %eip, -4\n"
        "    pushl %ebp\n"
        "    .cfi_adjust_cfa_offset 4\n"
        "    .cfi_offset %ebp, -12\n"
        "    movl %esp, %ebp\n"
        "    .cfi_def_cfa_register %ebp\n"
        "    pushl %ebx\n"
        "    .cfi_offset %ebx, -16\n"
        "    subl $24, %esp\n"                  /* -8:num, -12:ret, -16:prev_ebp, -20:GOT, -24:prev_sys_cur, -28:fn */
        "    movl %ecx, -8(%ebp)\n"
        "    movl %gs:tt_sys_stack_cur@NTPOFF, %eax\n"
        "    movl %eax, -24(%ebp)\n"
        "    call 1f\n"
        "1:  popl %ebx\n"
        "    addl $_GLOBAL_OFFSET_TABLE_+(.-1b), %ebx\n"
        "    movl %ebx, -20(%ebp)\n"
        "    cmpl tt_nt_syscall_count@GOTOFF(%ebx), %ecx\n"
        "    jae 2f\n"
        "    movl tt_nt_syscall_fn@GOTOFF(%ebx,%ecx,4), %edx\n"
        "    testl %edx, %edx\n"
        "    jz 4f\n"
        "    movzbl tt_nt_syscall_nargs@GOTOFF(%ebx,%ecx), %eax\n"
        "    testl $0x80, %eax\n"
        "    jnz 14f\n"
        "    movl %edx, -28(%ebp)\n"
        "    movl %eax, %ecx\n"
        "    movl tt_wow64_last_ebp@GOTNTPOFF(%ebx), %eax\n"
        "    movl %gs:(%eax), %edx\n"
        "    movl %edx, -16(%ebp)\n"
        "    movl %ebp, %gs:(%eax)\n"
        "    leal (,%ecx,4), %eax\n"
        "    subl %eax, %esp\n"
        "    andl $-16, %esp\n"
        "    testl %ecx, %ecx\n"
        "    jz 5f\n"
        "    movl 4(%ebp), %edx\n"              /* guest_esp: arg k is at 0(%edx,%ecx,4) */
        "3:  movl 0(%edx,%ecx,4), %eax\n"
        "    movl %eax, -4(%esp,%ecx,4)\n"
        "    decl %ecx\n"
        "    jnz 3b\n"
        "5:\n"
        ".globl tt_wow64_ready\n.hidden tt_wow64_ready\n"
        "tt_wow64_ready:\n"
        "    movl -4(%ebp), %ebx\n"
        "    call *-28(%ebp)\n"
        "    movl -20(%ebp), %ebx\n"
        "    movl tt_wow64_last_ebp@GOTNTPOFF(%ebx), %edx\n"
        "    movl -16(%ebp), %ecx\n"
        "    movl %ecx, %gs:(%edx)\n"
        "    movl -24(%ebp), %ecx\n"
        "    cmpl %gs:tt_sys_stack_cur@NTPOFF, %ecx\n"
        "    je 7f\n"
        "    cmpl $0, %gs:tt_sys_fiber_parked@NTPOFF\n"
        "    jne 7f\n"
        "    movl %ecx, %gs:tt_sys_stack_cur@NTPOFF\n"
        "7:  cmpb $0, tt_wow64_after@GOTOFF(%ebx)\n"
        "    jz tt_wow64_leave\n"
        "    movl %eax, -12(%ebp)\n"
        "    cmpb $0, tt_syscall_record@GOTOFF(%ebx)\n"
        "    jz 13f\n"
        "    leal -28(%ebp), %esp\n"
        "    andl $-16, %esp\n"
        "    subl $4, %esp\n"
        "    pushl %eax\n"
        "    pushl %ebp\n"
        "    pushl -8(%ebp)\n"
        "    call tt_syscall_trace_log32\n"
        "13: movl -12(%ebp), %eax\n"
        "    movl tt_instr_callback@GOTOFF(%ebx), %edx\n"
        "    testl %edx, %edx\n"
        "    jnz .Lwow64_leave_cb\n"
        "    jmp tt_wow64_leave\n"
        "2:  movl $0xC0000005, %eax\n"
        "    jmp 7b\n"
        "4:  leal -28(%ebp), %esp\n"
        "    andl $-16, %esp\n"
        "    subl $12, %esp\n"
        "    pushl -8(%ebp)\n"
        "    call tt_syscall_unimplemented\n"
        "    jmp 7b\n"
        ".globl tt_wow64_leave\n.hidden tt_wow64_leave\n"
        "tt_wow64_leave:\n"                     /* (from here on no thread is stopped: tt_wow64_leaving) */
        "    movl 8(%ebp), %ecx\n"              /* resume_eip (or tt_pe_ret_tramp) */
        "    movl 4(%ebp), %edx\n"              /* guest_esp */
        "    movl -4(%ebp), %ebx\n"
        "    movl 0(%ebp), %ebp\n"
        "    .cfi_remember_state\n"
        "    .cfi_def_cfa %edx, 0\n"
        "    .cfi_register %eip, %ecx\n"
        "    .cfi_restore %ebx\n"
        "    .cfi_restore %ebp\n"
        "    movl %edx, %esp\n"
        "    .cfi_def_cfa %esp, 0\n"
        "    jmp *%ecx\n"
        ".Lwow64_leave_cb:\n"
        "    .cfi_restore_state\n"
        "    movl %edx, %gs:tt_wow64_cb_jmp@NTPOFF\n"
        "    movl 8(%ebp), %ecx\n"
        "    movl 4(%ebp), %edx\n"
        "    movl -4(%ebp), %ebx\n"
        "    movl 0(%ebp), %ebp\n"
        "    .cfi_remember_state\n"
        "    .cfi_def_cfa %edx, 0\n"
        "    .cfi_register %eip, %ecx\n"
        "    .cfi_restore %ebx\n"
        "    .cfi_restore %ebp\n"
        "    movl %edx, %esp\n"
        "    .cfi_def_cfa %esp, 0\n"
        "    xorl %edx, %edx\n"
        "    jmpl *%gs:tt_wow64_cb_jmp@NTPOFF\n"
        "14: .cfi_restore_state\n"
        "    movl -8(%ebp), %eax\n"
        "    movl 4(%ebp), %edx\n"
        "    subl $4, %edx\n"
        "    movl -4(%ebp), %ebx\n"
        "    movl 0(%ebp), %ebp\n"
        "    .cfi_remember_state\n"
        "    .cfi_def_cfa %edx, 4\n"
        "    .cfi_offset %eip, -4\n"
        "    .cfi_restore %ebx\n"
        "    .cfi_restore %ebp\n"
        "    movl %edx, %esp\n"
        "    .cfi_def_cfa %esp, 4\n"
        "    jmp .Lwow64_guest_stack\n"
        "    .cfi_restore_state\n"
        "    .cfi_endproc\n"
        ".globl tt_wow64_sys_frame_end\n.hidden tt_wow64_sys_frame_end\n"
        "tt_wow64_sys_frame_end:\n"
        ".size tt_wow64_sys_frame, .-tt_wow64_sys_frame\n"
        ".popsection\n");
void *tt_syscall_wow64_transition_raw(void) { return tt_wow64_transition; }
void *tt_syscall_wow64_transition(void)
{
    extern void *tt_ntdll_wow64_transition(void);
    void *tr = tt_ntdll_wow64_transition();
    return tr ? tr : (void *)tt_wow64_transition;
}
uint32_t tt_syscall_stub_count32(void) { return NSYS; }
int tt_syscall_stub_info32(const char *name, int *nargs_out)
{
    int idx = tt_syscall_stub_index(TT_STUBS_NTDLL, name);
    if (idx < 0 || !sc_list[idx].stub || sc_list[idx].nargs < 0 || !tt_nt_syscall_fn[idx]) return -1;
    if (nargs_out) *nargs_out = sc_list[idx].nargs;
    return idx;
}
/* ntdll!Wow64Transition & i386 KiFastSystemCall / KiFastSystemCallRet / KiIntSystemCall:
 * 32-bit Windows programs and anti-cheats inspect or invoke KiFastSystemCall (eax = syscall #,
 * [esp] = stub return, [esp+4] = caller return, [esp+8..] = args), KiFastSystemCallRet (ret),
 * and KiIntSystemCall (same stack layout). Dispatch directly through tt_wow64_transition with
 * distinct code entry addresses so GetProcAddress returns distinct non-NULL pointers. */
extern "C" char tt_KiFastSystemCall[], tt_KiFastSystemCallRet[], tt_KiIntSystemCall[];
__asm__(".pushsection .text\n"
        ".globl tt_KiFastSystemCall\n.hidden tt_KiFastSystemCall\n.type tt_KiFastSystemCall,@function\n"
        "tt_KiFastSystemCall:\n"
        "    jmp tt_wow64_transition\n"
        ".size tt_KiFastSystemCall, .-tt_KiFastSystemCall\n"
        ".globl tt_KiFastSystemCallRet\n.hidden tt_KiFastSystemCallRet\n.type tt_KiFastSystemCallRet,@function\n"
        "tt_KiFastSystemCallRet:\n"
        "    ret\n"
        ".size tt_KiFastSystemCallRet, .-tt_KiFastSystemCallRet\n"
        ".globl tt_KiIntSystemCall\n.hidden tt_KiIntSystemCall\n.type tt_KiIntSystemCall,@function\n"
        "tt_KiIntSystemCall:\n"
        "    jmp tt_wow64_transition\n"
        ".size tt_KiIntSystemCall, .-tt_KiIntSystemCall\n"
        ".popsection\n");
TT_EXPORTS("ntdll", syscall_wow64,
    { "KiFastSystemCall", (void *)tt_KiFastSystemCall },
    { "KiFastSystemCallRet", (void *)tt_KiFastSystemCallRet },
    { "KiIntSystemCall", (void *)tt_KiIntSystemCall })
static tt_export syscall_wow64_data_exp[1];
static tt_export_table syscall_wow64_data_tab = { "ntdll", syscall_wow64_data_exp, 1, NULL };
__attribute__((constructor)) static void syscall_wow64_data_init(void)
{
    void **slot = static_cast<void **>(tt_low_data_alloc(sizeof(void *), alignof(void *)));
    if (!slot) return;
    *slot = (void *)tt_wow64_transition;
    syscall_wow64_data_exp[0] = { "Wow64Transition", (void *)slot };
    tt_register_exports(&syscall_wow64_data_tab);
}
/* i386 Syscall User Dispatch (W19-147): intercept guest `int 0x80` before it reaches the Linux kernel.
 * On 32-bit x86 Linux, glibc routes normal host syscalls and rt_sigreturn through vDSO (`__kernel_vsyscall`
 * and `__kernel_rt_sigreturn`), so allowing `[vdso32_lo, vdso32_lo + vdso32_len)` gives zero SIGSYS traps
 * on normal host syscalls. Rare host inline `int 0x80` sites (e.g. ld.so statx) replay via tt_sud32_host_entry;
 * glibc clone/fork/spawn paths hold Sud32AllowGuard (process.cpp) while signals are blocked. */
enum { SUD32_NEST = 8 };
extern "C" {
extern char tt_sud32_host_entry[], tt_sud32_host_after[], tt_sud32_host_block[], tt_sud32_host_popped[], tt_sud32_host_entry_end[];
__attribute__((visibility("hidden"))) __thread uint8_t tt_sud32_selector __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t tt_sud32_resume[SUD32_NEST] __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t tt_sud32_esp[SUD32_NEST] __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t *tt_sud32_sp __attribute__((tls_model("local-exec")));
}
__asm__(".pushsection .text\n"
        ".globl tt_sud32_host_entry, tt_sud32_host_after, tt_sud32_host_block, tt_sud32_host_popped, tt_sud32_host_entry_end\n"
        ".hidden tt_sud32_host_entry, tt_sud32_host_after, tt_sud32_host_block, tt_sud32_host_popped, tt_sud32_host_entry_end\n"
        ".type tt_sud32_host_entry, @function\n"
        "tt_sud32_host_entry:\n"
        "    .cfi_startproc\n"
        "    .cfi_undefined %eip\n"
        "    int $0x80\n"
        "tt_sud32_host_after:\n"
        "    pushl %eax\n"
        "    .cfi_adjust_cfa_offset 4\n"
        "    movl 8(%esp), %eax\n"
        "tt_sud32_host_block:\n"
        "    movb $1, (%eax)\n"
        "    movl %gs:tt_sud32_sp@NTPOFF, %eax\n"
        "    leal -4(%eax), %eax\n"
        "    movl %eax, %gs:tt_sud32_sp@NTPOFF\n"
        "tt_sud32_host_popped:\n"
        "    popl %eax\n"
        "    .cfi_adjust_cfa_offset -4\n"
        "    ret $4\n"
        "tt_sud32_host_entry_end:\n"
        "    .cfi_endproc\n"
        ".size tt_sud32_host_entry, .-tt_sud32_host_entry\n"
        ".popsection\n");
static bool sud32_on, sud32_inited;
static uintptr_t vdso32_lo, vdso32_len, vdso32_vsyscall, vdso32_sigreturn, vdso32_rt_sigreturn;
static struct sigaction prev_sigsys32;

static void vdso32_find_sigreturns(void)
{
    const uint8_t *base = (const uint8_t *)getauxval(AT_SYSINFO_EHDR);
    if (!base) return;
    const Elf32_Ehdr *eh = (const Elf32_Ehdr *)base;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 || eh->e_ident[EI_CLASS] != ELFCLASS32) return;
    const Elf32_Phdr *ph = (const Elf32_Phdr *)(base + eh->e_phoff);
    uintptr_t load = 0;
    const Elf32_Dyn *dyn = nullptr;
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type == PT_LOAD && !load) load = (uintptr_t)base - ph[i].p_vaddr + ph[i].p_offset;
        else if (ph[i].p_type == PT_DYNAMIC) dyn = (const Elf32_Dyn *)(base + ph[i].p_offset);
    }
    if (!dyn) return;
    const Elf32_Sym *symtab = nullptr;
    const char *strtab = nullptr;
    const uint32_t *hash = nullptr, *gnu_hash = nullptr;
    size_t syment = sizeof(Elf32_Sym);
    for (const Elf32_Dyn *d = dyn; d->d_tag != DT_NULL; d++) {
        if (d->d_tag == DT_SYMTAB) symtab = (const Elf32_Sym *)(load + d->d_un.d_ptr);
        else if (d->d_tag == DT_STRTAB) strtab = (const char *)(load + d->d_un.d_ptr);
        else if (d->d_tag == DT_HASH) hash = (const uint32_t *)(load + d->d_un.d_ptr);
        else if (d->d_tag == DT_GNU_HASH) gnu_hash = (const uint32_t *)(load + d->d_un.d_ptr);
        else if (d->d_tag == DT_SYMENT) syment = d->d_un.d_val;
    }
    if (!symtab || !strtab || syment != sizeof(Elf32_Sym)) return;
    uint32_t nsyms = 0;
    if (hash) {
        nsyms = hash[1];
    } else if (gnu_hash) {
        uint32_t nbuckets = gnu_hash[0], symoffset = gnu_hash[1], bloom_size = gnu_hash[2];
        const uint32_t *buckets = gnu_hash + 4 + bloom_size;
        const uint32_t *chains = buckets + nbuckets;
        uint32_t max_idx = 0;
        for (uint32_t i = 0; i < nbuckets; i++) if (buckets[i] > max_idx) max_idx = buckets[i];
        if (max_idx >= symoffset) {
            while ((chains[max_idx - symoffset] & 1u) == 0) max_idx++;
            nsyms = max_idx + 1;
        }
    }
    for (uint32_t i = 0; i < nsyms; i++) {
        const char *name = strtab + symtab[i].st_name;
        uintptr_t addr = load + symtab[i].st_value;
        if (addr - vdso32_lo >= vdso32_len) continue;
        if (!strcmp(name, "__kernel_sigreturn")) {
            /* Skip leading `popl %eax` (0x58): a non-vDSO restorer trapped at `int $0x80` already popped the signo. */
            if (addr + 1 - vdso32_lo < vdso32_len && *(const uint8_t *)addr == 0x58u) addr += 1;
            vdso32_sigreturn = addr;
        } else if (!strcmp(name, "__kernel_rt_sigreturn")) {
            vdso32_rt_sigreturn = addr;
        }
    }
}

extern "C" uint8_t tt_sud32_allow_enter(void)
{
    if (!sud32_on) return 0;
    return __atomic_exchange_n(&tt_sud32_selector, 0, __ATOMIC_RELAXED);
}
extern "C" void tt_sud32_allow_leave(uint8_t prev)
{
    if (sud32_on) __atomic_store_n(&tt_sud32_selector, prev, __ATOMIC_RELAXED);
}
extern "C" __attribute__((visibility("hidden"))) __thread int tt_unix_call_depth;   /* unixlib.cpp */
extern "C" bool tt_fault_gp32(void *ucv, uint16_t err);
bool tt_signal_host_chain(int, siginfo_t *, void *);
static void sigsys_handler32(int sig, siginfo_t *si, void *ucv)
{
    if (!si || si->si_code != SYS_USER_DISPATCH) {
        if (tt_signal_host_chain(sig, si, ucv)) return;
        if ((prev_sigsys32.sa_flags & SA_SIGINFO) && prev_sigsys32.sa_sigaction) {
            prev_sigsys32.sa_sigaction(sig, si, ucv);
            return;
        }
        if (!(prev_sigsys32.sa_flags & SA_SIGINFO)) {
            if (prev_sigsys32.sa_handler == SIG_IGN) return;
            if (prev_sigsys32.sa_handler && prev_sigsys32.sa_handler != SIG_DFL) {
                prev_sigsys32.sa_handler(sig);
                return;
            }
        }
        struct sigaction d;
        memset(&d, 0, sizeof d);
        d.sa_handler = SIG_DFL;
        sigaction(SIGSYS, &d, NULL);
        tt_console_exit();
        raise(SIGSYS);
        return;
    }
    ucontext_t *uc = (ucontext_t *)ucv;
    greg_t *g = uc->uc_mcontext.gregs;
    uintptr_t pc = (uintptr_t)g[REG_EIP];
    if (pc == (uintptr_t)tt_sud32_host_after) {
        uintptr_t esp = (uintptr_t)g[REG_ESP];
        uintptr_t *slot = tt_sud32_sp;
        bool held = slot && slot > tt_sud32_resume && tt_sud32_esp[slot - tt_sud32_resume - 1] == esp;
        g[REG_EIP] = (greg_t)(uintptr_t)tt_sud32_host_entry;
        if (held) {
            __atomic_store_n(&tt_sud32_selector, 0, __ATOMIC_RELAXED);
            return;
        }
        static const char msg[] = "titania: syscall: a host system call entry reached without its slot: abort\n";
        (void)write(2, msg, sizeof msg - 1);
        abort();
    }
    if (pc >= 2u && __atomic_load_n(&tt_unix_call_depth, __ATOMIC_RELAXED) <= 0) {
        uint16_t insn = 0;
        bool is_int80 = tt_peek_u16((const void *)(pc - 2), &insn) && insn == 0x80CDu;
        g[REG_EIP] = (greg_t)(pc - 2);
        if (tt_fault_gp32(ucv, is_int80 ? (uint16_t)((0x80u << 3) | 2u) : 0u)) return;
        g[REG_EIP] = (greg_t)pc;
    }
    /* Non-vDSO host signal restorer: route directly to vDSO sigreturn without shifting ESP or lowering selector. */
    if (g[REG_EAX] == SYS_sigreturn && vdso32_sigreturn) {
        g[REG_EIP] = (greg_t)vdso32_sigreturn;
        return;
    }
    if (g[REG_EAX] == SYS_rt_sigreturn && vdso32_rt_sigreturn) {
        g[REG_EIP] = (greg_t)vdso32_rt_sigreturn;
        return;
    }
    /* Host inline `int 0x80` outside vDSO (e.g. ld.so statx): replay via tt_sud32_host_entry. */
    uintptr_t *slot = tt_sud32_sp;
    if (!slot) slot = tt_sud32_resume;
    if (slot >= tt_sud32_resume + SUD32_NEST) {
        int e = errno;
        long r = syscall(g[REG_EAX], g[REG_EBX], g[REG_ECX], g[REG_EDX], g[REG_ESI], g[REG_EDI], g[REG_EBP]);
        if (r == -1) r = -errno;
        errno = e;
        g[REG_EAX] = (greg_t)r;
        g[REG_EIP] = (greg_t)pc;
        return;
    }
    uint32_t sp = (uint32_t)g[REG_ESP];
    sp -= 8u;
    ((uint32_t *)(uintptr_t)sp)[0] = (uint32_t)pc;
    ((uint32_t *)(uintptr_t)sp)[1] = (uint32_t)(uintptr_t)&tt_sud32_selector;
    *slot = pc;
    tt_sud32_esp[slot - tt_sud32_resume] = sp;
    tt_sud32_sp = slot + 1;
    g[REG_ESP] = (greg_t)sp;
    g[REG_EIP] = (greg_t)(uintptr_t)tt_sud32_host_entry;
    __atomic_store_n(&tt_sud32_selector, 0, __ATOMIC_RELAXED);
}
[[gnu::no_stack_protector, gnu::noinline, gnu::noipa]] static void sigsys_entry32(int sig, siginfo_t *si, void *ucv)
{
    if (__builtin_expect(tt_sig_stack_low(ucv), 0)) {
        /* Emergency path (hostfault lost): TLS (%gs) is unreachable and tt_sig_last_words ran raw
         * `int $0x80`. Disable SUD via vDSO __kernel_vsyscall (zero TLS, inside allowed vDSO range)
         * and retry the instruction so last-words writes its diagnostic and dies with SIGSEGV. */
        uintptr_t vsys = vdso32_vsyscall;
        if (vsys) {
            __asm__ volatile(
                "pushl %%ebx\n\t"
                "pushl %%esi\n\t"
                "pushl %%edi\n\t"
                "pushl %%ebp\n\t"
                "movl %0, %%ebp\n\t"
                "movl %1, %%eax\n\t"
                "movl %2, %%ebx\n\t"
                "xorl %%ecx, %%ecx\n\t"
                "xorl %%edx, %%edx\n\t"
                "xorl %%esi, %%esi\n\t"
                "xorl %%edi, %%edi\n\t"
                "call *%%ebp\n\t"
                "popl %%ebp\n\t"
                "popl %%edi\n\t"
                "popl %%esi\n\t"
                "popl %%ebx\n\t"
                :
                : "r"(vsys), "i"(SYS_prctl), "i"(PR_SET_SYSCALL_USER_DISPATCH)
                : "eax", "ecx", "edx", "cc", "memory");
        }
        ucontext_t *uc = (ucontext_t *)ucv;
        if (si && si->si_code == SYS_USER_DISPATCH && (uintptr_t)uc->uc_mcontext.gregs[REG_EIP] >= 2u)
            uc->uc_mcontext.gregs[REG_EIP] -= 2;
        return;
    }
    tt_sig_entry<sigsys_handler32>(sig, si, ucv);
}
static void sud32_init(const char *exe)
{
    if (sud32_inited) return;
    sud32_inited = true;
    if (!exe) return;
    const char *env = getenv("TITANIA_SYSCALL_DISPATCH");
    if (env && !strcmp(env, "0")) { TT_TRACE("syscall: TITANIA_SYSCALL_DISPATCH=0: no Syscall User Dispatch\n"); return; }
    extern bool tt_anticheat_eos_process(void);   /* anticheat.cpp: process.cpp named the program's kind already */
    if ((!env || strcmp(env, "1") != 0) && tt_anticheat_eos_process()) {
        TT_TRACE("syscall: EOS EAC process runs native Linux syscalls from anonymous memory: no Syscall User Dispatch\n");
        return;
    }
    if (!tt_vdso_exec_range(&vdso32_lo, &vdso32_len)) return;
    vdso32_vsyscall = (uintptr_t)getauxval(AT_SYSINFO);
    vdso32_find_sigreturns();
    if (sud_probe_prctl(vdso32_lo, vdso32_len) != 0)
        return;
    struct sigaction sa = {};
    sa.sa_sigaction = sigsys_entry32;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigfillset(&sa.sa_mask);
    sigdelset(&sa.sa_mask, SIGSEGV);
    sigdelset(&sa.sa_mask, SIGBUS);
    sigdelset(&sa.sa_mask, SIGILL);
    sigdelset(&sa.sa_mask, SIGFPE);
    if (sigaction(SIGSYS, &sa, &prev_sigsys32) != 0) return;
    sud32_on = true;
}
void tt_syscall_thread_init(size_t)
{
    if (!sud32_on) return;
    sigset_t unb;
    sigemptyset(&unb);
    sigaddset(&unb, SIGSYS);
    sigprocmask(SIG_UNBLOCK, &unb, NULL);
    tt_sud32_sp = tt_sud32_resume;
    __atomic_store_n(&tt_sud32_selector, 1, __ATOMIC_RELAXED);
    if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, vdso32_lo, vdso32_len, &tt_sud32_selector) != 0)
        __atomic_store_n(&tt_sud32_selector, 0, __ATOMIC_RELAXED);
}
void tt_syscall_stack_init(void *, void *) {}
WINAPI bool tt_syscall_on_stack(uintptr_t sp)
{
    uintptr_t lo = tt_sys_stack_lo, top = tt_sys_stack_top;
    return lo && top > lo && sp >= lo && sp <= top;
}
bool tt_syscall_stack_bounds(uintptr_t *lo, uintptr_t *top)
{
    uintptr_t l = tt_sys_stack_lo, t = tt_sys_stack_top;
    if (!l || t <= l) return false;
    if (lo) *lo = l;
    if (top) *top = t;
    return true;
}
extern "C" {
uintptr_t tt_syscall_stack_cur(void) { return tt_sys_stack_cur; }
uintptr_t tt_syscall_stack_lower(uintptr_t below, uintptr_t *lowered_out)
{
    uintptr_t lo = tt_sys_stack_lo, prev = tt_sys_stack_cur;
    if (!lo || !prev) { if (lowered_out) *lowered_out = 0; return 0; }
    uintptr_t nxt = below & ~(uintptr_t)15u;
    if (nxt >= lo && nxt < prev) tt_sys_stack_cur = nxt;
    else nxt = prev;
    if (lowered_out) *lowered_out = nxt;
    return prev;
}
void tt_syscall_stack_restore(uintptr_t prev, uintptr_t expected)
{
    if (prev && tt_sys_stack_lo && prev >= tt_sys_stack_lo && prev <= tt_sys_stack_top &&
        !tt_sys_fiber_parked && tt_sys_stack_cur == expected)
        tt_sys_stack_cur = prev;
}
uintptr_t tt_wow64_active_guest_esp(void)
{
    uintptr_t fp = tt_wow64_last_ebp;
    if (!tt_syscall_on_stack(fp)) return 0;
    uintptr_t gsp = 0;
    return tt_peek_word((const size_t *)fp + 1, &gsp) ? gsp : 0;
}
bool tt_wow64_leaving(uintptr_t pc)
{
    return (pc - (uintptr_t)tt_wow64_switch < (uintptr_t)(tt_wow64_switch_end - tt_wow64_switch)) ||
           (pc - (uintptr_t)tt_wow64_sys_frame < (uintptr_t)(tt_wow64_ready - tt_wow64_sys_frame)) ||
           (pc - (uintptr_t)tt_wow64_leave < (uintptr_t)(tt_wow64_sys_frame_end - tt_wow64_leave));
}
}
void tt_syscall_fiber_park(int delta)
{
    tt_sys_fiber_parked += delta;
    if (tt_sys_fiber_parked < 0) tt_sys_fiber_parked = 0;
}
int tt_syscall_fiber_parked_count(void) { return tt_sys_fiber_parked; }
void tt_syscall_stack_unwind(uintptr_t sp)
{
    uintptr_t lo = tt_sys_stack_lo, top = tt_sys_stack_top;
    if (!lo || top <= lo) return;
    if (sp >= lo && sp <= top) {
        uintptr_t fp = tt_wow64_last_ebp;
        while (fp >= lo && fp <= top && fp < sp) {
            const uintptr_t *f = (const uintptr_t *)fp;
            uintptr_t prev_cur = f[-6];
            uintptr_t prev_fp = f[-4];
            if (!tt_sys_fiber_parked && prev_cur >= lo && prev_cur <= top && prev_cur <= sp && tt_sys_stack_cur < prev_cur)
                tt_sys_stack_cur = prev_cur;
            fp = prev_fp;
        }
        tt_wow64_last_ebp = fp;
        uintptr_t aligned = sp & ~(uintptr_t)15u;
        if (!tt_sys_fiber_parked && tt_sys_stack_cur < aligned) tt_sys_stack_cur = aligned;
        return;
    }
    uint8_t *teb = tt_thread_has_teb() ? tt_teb() : nullptr;
    uintptr_t glo = 0, ghi = 0;
    if (teb) {
        glo = *(uintptr_t *)(teb + TEB_DeallocationStack);
        if (!glo) glo = *(uintptr_t *)(teb + TEB_StackLimit);
        ghi = *(uintptr_t *)(teb + TEB_StackBase);
    }
    bool has_g = glo && ghi > glo;
    if (has_g && (sp < glo || sp > ghi)) return;
    uintptr_t fp = tt_wow64_last_ebp;
    bool popped = false;
    while (fp >= lo && fp <= top) {
        const uintptr_t *f = (const uintptr_t *)fp;
        uintptr_t gsp = f[1];
        if (has_g && (gsp < glo || gsp >= ghi)) break;
        if (gsp >= sp) break;
        uintptr_t prev_cur = f[-6];
        uintptr_t prev_fp = f[-4];
        if (!tt_sys_fiber_parked && prev_cur >= lo && prev_cur <= top && tt_sys_stack_cur < prev_cur)
            tt_sys_stack_cur = prev_cur;
        fp = prev_fp;
        popped = true;
    }
    if (popped) tt_wow64_last_ebp = fp;
    if (!(fp >= lo && fp <= top) && !tt_sys_fiber_parked)
        tt_sys_stack_cur = top;
}
void tt_syscall_pc_set(uintptr_t)
{
    if (!sud32_on) return;
    /* Always BLOCK: forged NtContinue/SetThreadContext jumps to tt_sud32_host_entry cannot bypass
     * sigsys_handler32's active-slot check, while legitimate replays trap once and validate held. */
    __atomic_store_n(&tt_sud32_selector, 1, __ATOMIC_RELAXED);
}
void tt_syscall_context_moved(uintptr_t old_pc, uintptr_t new_pc)
{
    if (!sud32_on) return;
    bool old_in = (old_pc - (uintptr_t)tt_sud32_host_entry < (uintptr_t)(tt_sud32_host_popped - tt_sud32_host_entry));
    bool new_in = (new_pc - (uintptr_t)tt_sud32_host_entry < (uintptr_t)(tt_sud32_host_popped - tt_sud32_host_entry));
    if (old_in && !new_in && tt_sud32_sp && tt_sud32_sp > tt_sud32_resume)
        tt_sud32_sp--;
    tt_syscall_pc_set(new_pc);
}
long tt_syscall_resume_depth(void) { return tt_sud32_sp ? (long)(tt_sud32_sp - tt_sud32_resume) : 0; }
uintptr_t tt_syscall_host_syscall_pc(void) { return sud32_on ? (uintptr_t)tt_sud32_host_entry : 0; }
int tt_syscall_host_entry_pc(uintptr_t pc, uintptr_t *caller)
{
    if (!sud32_on) return 0;
    if (pc - (uintptr_t)tt_sud32_host_entry < (uintptr_t)(tt_sud32_host_entry_end - tt_sud32_host_entry)) {
        if (pc != (uintptr_t)tt_sud32_host_entry && pc != (uintptr_t)tt_sud32_host_after) return 2;
        uintptr_t *sp = tt_sud32_sp;
        *caller = sp && sp > tt_sud32_resume ? sp[-1] - 2 : 0;
        return 1;
    }
    return 0;
}
bool tt_signal_host_chain(int, siginfo_t *, void *) { return false; }
bool tt_signal_foreign(int, siginfo_t *, void *) { return false; }
bool tt_syscall_dispatch_active(void) { return sud32_on; }
bool tt_syscall_stubs_native(void) { return false; }
bool tt_syscall_stub_unchanged(const void *, const char *) { return false; }
bool tt_syscall_instrument(bool) { return false; }
extern "C" { __attribute__((visibility("hidden"))) __thread uintptr_t tt_wow64_last_ebp __attribute__((tls_model("initial-exec"))) = 0; }
const void *tt_sud_unwrap_caller(const void *ra)
{
    uintptr_t pc = (uintptr_t)ra;
    if (pc >= (uintptr_t)tt_wow64_sys_frame && pc < (uintptr_t)tt_wow64_sys_frame_end) {
        uintptr_t fp = tt_wow64_last_ebp;
        if (fp) {
            const void *const *frame = (const void *const *)fp;
            void *r1 = nullptr, *gsp = nullptr, *r2 = nullptr;
            if (tt_peek_ptr(&frame[2], &r1) && r1) {
                extern bool tt_addr_in_builtin_stub32(const void *p);
                if (tt_addr_in_builtin_stub32(r1) && tt_peek_ptr(&frame[1], &gsp) && gsp && tt_peek_ptr(gsp, &r2) && r2)
                    return r2;
                return r1;
            }
        }
    } else if (pc >= (uintptr_t)tt_wow64_transition && pc < (uintptr_t)tt_wow64_transition_end) {
        uintptr_t fp = tt_wow64_last_ebp;
        if (fp) {
            const void *const *frame = (const void *const *)fp;
            void *r1 = nullptr, *r2 = nullptr;
            if (tt_peek_ptr(&frame[1], &r1) && r1) {
                extern bool tt_addr_in_builtin_stub32(const void *p);
                if (tt_addr_in_builtin_stub32(r1) && tt_peek_ptr(&frame[2], &r2) && r2)
                    return r2;
                return r1;
            }
        }
    }
    return ra;
}
/* (no longjmp of the executable's own on i386: libc's) */
extern "C" void tt_real_siglongjmp(struct __jmp_buf_tag *env, int val) { siglongjmp(env, val); }
#endif

bool tt_syscall_eos_sigsys_active(void)
{
#ifdef __x86_64__
    return __atomic_load_n(&eos_proton_sigsys, __ATOMIC_ACQUIRE);
#else
    return false;
#endif
}

/* Safe even in __attribute__((constructor)) (before main/eos_on): raw SYS_rt_sigaction on EOS x64 games. */
int tt_eos_raw_sigaction(int sig, const struct sigaction *act, struct sigaction *old)
{
#ifdef __x86_64__
    extern bool tt_eac_enabled(void);
    if (!getenv("EAC_LAUNCHERDIR") || !tt_eac_enabled()) return real_sigaction(sig, act, old);
    tt_k_sigaction ka = {}, kold = {};
    if (act) {
        ka.k_sa_handler = (act->sa_flags & SA_SIGINFO) ? (void *)act->sa_sigaction : (void *)act->sa_handler;
        ka.k_sa_flags = (unsigned long)act->sa_flags;
        memcpy(&ka.k_sa_mask, &act->sa_mask, sizeof ka.k_sa_mask);
        if (ka.k_sa_handler != (void *)SIG_DFL && ka.k_sa_handler != (void *)SIG_IGN) {
            auto rest = sud_restorer ? (void (*)(void))sud_restorer : find_libc_restorer();
            ka.k_sa_restorer = rest ? rest : tt_raw_restore_rt;
            ka.k_sa_flags |= SA_RESTORER;
        }
    }
    long r = syscall(SYS_rt_sigaction, sig, act ? &ka : nullptr, old ? &kold : nullptr, (size_t)8);
    if (r == 0 && old) {
        memset(old, 0, sizeof *old);
        if (kold.k_sa_flags & SA_SIGINFO) old->sa_sigaction = (void (*)(int, siginfo_t *, void *))kold.k_sa_handler;
        else old->sa_handler = (void (*)(int))kold.k_sa_handler;
        old->sa_flags = (int)(kold.k_sa_flags & ~SA_RESTORER);
        old->sa_restorer = kold.k_sa_restorer;
        memcpy(&old->sa_mask, &kold.k_sa_mask, sizeof kold.k_sa_mask);
    }
    return (int)r;
#else
    return sigaction(sig, act, old);
#endif
}

/* process start (main, before the first Windows thread binds), after KUSER_SHARED_DATA */
void tt_syscall_init(const char *exe)
{
    const char *tr = getenv("TITANIA_TRACE_SYSCALLS");
    tt_trace_syscalls = (tr && tr[0] && strcmp(tr, "0") != 0) ? 1 : 0;
    tt_syscall_record = (tt_trace_syscalls || tt_debug) ? 1 : 0;
#ifdef __x86_64__
    tt_sud_hooks_set_instr(false);
#endif
    if (tt_trace_syscalls) tt_trace_gate = 1;   /* (after tt_frame_trace_init) */
    table_init();
#ifdef __x86_64__
    sud_init(exe);
    stubs_init();
#else
    sud32_init(exe);
    tt_wow64_after_callback(false);
#endif
}
