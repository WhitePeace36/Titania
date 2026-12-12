/* Topic 501 regression tests (Run 14 pure-Windows-parity fixes):
 *  1. Battle.net 32-bit embedded Vulkan swapchain support:
 *     - TitaniaXpTest(NULL, 4) returns 0x3FF on BOTH x86-64 and i386 (previously -1 on i386).
 *     - TitaniaXpTest(NULL, 1) (DRM syncobj helpers) returns 0xFFF (or -1 if no renderD* node in sandbox).
 *  2. AION 2 SEH fault_frame Windows ABI parity & unwritable-stack hardening (x86-64 + i386):
 *     - Zero red-zone waste: fault_frame is placed directly below RSP/ESP (64-byte aligned for its XSTATE), verified
 *       both in VEH (frame offset < sizeof(fault_frame) + 16) and on x64 on an exact 2-page stack
 *       [PAGE_NOACCESS, PAGE_READWRITE] with RSP = high_page + 0x700 + 0x40 via instrumentation callback.
 *     - Unwritable guest stack child-process tests:
 *       * SP in PAGE_NOACCESS -> exits cleanly with STATUS_ACCESS_VIOLATION (0xC0000005).
 *       * SP at high_page + 0x40 (< sizeof(fault_frame) above PAGE_NOACCESS) -> exits cleanly
 *         with STATUS_STACK_OVERFLOW (0xC00000FD).
 *       * SP = 0x100 (underflow < sizeof(fault_frame)) -> exits cleanly with STATUS_ACCESS_VIOLATION (0xC0000005).
 *     - PAGE_GUARD page directly under fault_frame is lifted and retried cleanly; VEH catches the fault.
 *     - Thread stack exhaustion STATUS_STACK_OVERFLOW (0xC00000FD) regression check.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)
#define CHECK_EQ(a, b) do { \
    unsigned long long _a = (unsigned long long)(a), _b = (unsigned long long)(b); \
    if (_a != _b) { \
        fprintf(stderr, "FAIL line %d: %s == 0x%llx, want 0x%llx\n", __LINE__, #a, _a, _b); \
        g_fail++; \
    } \
} while (0)

/* ================================================================== 1. Remote Vulkan swapchain hooks */
static void test_xp_hooks(void)
{
    typedef int (WINAPI *xp_fn)(HWND, int);
    HMODULE u32 = LoadLibraryA("user32.dll");
    CHECK(u32 != NULL, "LoadLibraryA(user32.dll) failed");
    xp_fn xp = u32 ? (xp_fn)(void *)GetProcAddress(u32, "TitaniaXpTest") : NULL;
    CHECK(xp != NULL, "user32!TitaniaXpTest export missing");
    if (!xp) return;

    int dr = xp(NULL, 4);
    CHECK_EQ(dr, 0x3FF);

    int so = xp(NULL, 1);
    CHECK(so == 0xFFF || so == -1, "TitaniaXpTest(NULL, 1) returned 0x%x, want 0xFFF or -1", so);

    /* Invalid calls return -1 cleanly on both arches */
    CHECK_EQ(xp(NULL, 9), -1);
    CHECK_EQ(xp(NULL, 5), -1);
}

/* ================================================================== 2. SEH fault_frame helpers */
uintptr_t g_saved_sp = 0;
static volatile LONG      g_veh_hits = 0;
static volatile DWORD     g_veh_code = 0;
static volatile uintptr_t g_veh_rec_ptr = 0;
static volatile uintptr_t g_veh_ctx_ptr = 0;
static volatile uintptr_t g_veh_sp = 0;
static volatile uintptr_t g_veh_resume = 0;

int  switch_sp_and_fault(void *new_sp);
void fault_recover(void);

#ifdef _WIN64
volatile uintptr_t g_tight_kued = 0;
volatile LONG      g_tight_armed = 0;
volatile LONG      g_tight_hits = 0;
volatile uintptr_t g_tight_ff_rsp = 0;
volatile DWORD     g_tight_exc_code = 0;
void tight_instr_cb(void);

__asm__(
    ".text\n"
    ".globl switch_sp_and_fault\n"
    "switch_sp_and_fault:\n"
    "\tpushq %rbp\n"
    "\tmovq %rsp, %rbp\n"
    "\tmovq %rsp, g_saved_sp(%rip)\n"
    "\tmovq %rcx, %rsp\n"
    "\txorl %eax, %eax\n"
    "\tmovl (%rax), %eax\n"
    ".globl fault_recover\n"
    "fault_recover:\n"
    "\tmovq g_saved_sp(%rip), %rsp\n"
    "\tpopq %rbp\n"
    "\tmovl $1, %eax\n"
    "\tret\n"
    /* Minimal instrumentation callback for the exact 2-page tight stack test:
     * does NOT touch memory below rsp before switching off the tight stack! */
    ".globl tight_instr_cb\n"
    "tight_instr_cb:\n"
    "\tcmpl $0, g_tight_armed(%rip)\n"
    "\tje 1f\n"
    "\tcmpq g_tight_kued(%rip), %r10\n"
    "\tjne 1f\n"
    "\tmovl $0, g_tight_armed(%rip)\n"
    "\tincl g_tight_hits(%rip)\n"
    "\tmovq %rsp, g_tight_ff_rsp(%rip)\n"
    "\tmovl 0x4f0(%rsp), %eax\n"
    "\tmovl %eax, g_tight_exc_code(%rip)\n"
    "\tjmp fault_recover\n"
    "1:\n"
    "\tjmp *%r10\n"
);
#else
__asm__(
    ".text\n"
    ".globl _switch_sp_and_fault\n"
    "_switch_sp_and_fault:\n"
    "\tpushl %ebp\n"
    "\tmovl %esp, %ebp\n"
    "\tmovl 8(%ebp), %ecx\n"
    "\tmovl %esp, _g_saved_sp\n"
    "\tmovl %ecx, %esp\n"
    "\txorl %eax, %eax\n"
    "\tmovl (%eax), %eax\n"
    ".globl _fault_recover\n"
    "_fault_recover:\n"
    "\tmovl _g_saved_sp, %esp\n"
    "\tpopl %ebp\n"
    "\tmovl $1, %eax\n"
    "\tret\n"
);
#endif

static LONG CALLBACK run14_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_veh_resume) return EXCEPTION_CONTINUE_SEARCH;
    g_veh_hits++;
    g_veh_code = ep->ExceptionRecord->ExceptionCode;
    g_veh_rec_ptr = (uintptr_t)ep->ExceptionRecord;
    g_veh_ctx_ptr = (uintptr_t)ep->ContextRecord;
#ifdef _WIN64
    g_veh_sp = (uintptr_t)ep->ContextRecord->Rsp;
    ep->ContextRecord->Rip = (DWORD64)g_veh_resume;
#else
    g_veh_sp = (uintptr_t)ep->ContextRecord->Esp;
    ep->ContextRecord->Eip = (DWORD)g_veh_resume;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void test_fault_frame_placement_and_guard(void)
{
    void *hveh = AddVectoredExceptionHandler(1, run14_veh);
    CHECK(hveh != NULL, "AddVectoredExceptionHandler failed");
    if (!hveh) return;

    /* 2a. Zero red-zone waste: [4 KiB PAGE_NOACCESS, 64 KiB PAGE_READWRITE] */
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, 4096 + 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc custom stack failed");
    if (mem) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(mem, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS failed");
        BYTE *top = mem + 4096 + 65536 - 0x20;
        g_veh_hits = 0; g_veh_code = 0; g_veh_rec_ptr = 0; g_veh_ctx_ptr = 0; g_veh_sp = 0;
        g_veh_resume = (uintptr_t)&fault_recover;
        int rc = switch_sp_and_fault(top);
        g_veh_resume = 0;
        CHECK_EQ(rc, 1);
        CHECK_EQ(g_veh_hits, 1);
        CHECK_EQ(g_veh_code, EXCEPTION_ACCESS_VIOLATION);
        CHECK_EQ(g_veh_sp, (uintptr_t)top);
#ifdef _WIN64
        /* x64 fault_frame: CONTEXT (0x4d0) + CONTEXT_EX+pad (0x20) + EXCEPTION_RECORD (0x98) to 0x5c0, then the
         * XSTATE (0x140, Windows' place for it): 0x700, aligned 64 for the XSTATE (Wave 824) */
        CHECK((g_veh_ctx_ptr & 63) == 0, "x64 CONTEXT not 64-byte aligned: 0x%llx", (unsigned long long)g_veh_ctx_ptr);
        uintptr_t delta = (uintptr_t)top - g_veh_ctx_ptr;
        CHECK(delta >= 0x700 && delta < 0x740, "x64 fault_frame delta 0x%llx outside [0x700, 0x740) (red-zone waste?)",
              (unsigned long long)delta);
        CHECK_EQ(g_veh_rec_ptr - g_veh_ctx_ptr, 0x4f0);
#else
        /* i386 fault_frame: rec_arg(4) + ctx_arg(4) + EXCEPTION_RECORD(0x50) + CONTEXT(0x2cc) -> 0x324, its
         * CONTEXT_EX and the XSTATE (0x140) at 0x340: 0x480, aligned 64 for the XSTATE (Wave 824) */
        uintptr_t ff_base = g_veh_rec_ptr - 8;
        CHECK((ff_base & 63) == 0, "i386 fault_frame not 64-byte aligned: 0x%lx", (unsigned long)ff_base);
        uintptr_t delta = (uintptr_t)top - ff_base;
        CHECK(delta >= 0x480 && delta < 0x4c0, "i386 fault_frame delta 0x%lx outside [0x480, 0x4c0) (red-zone waste?)",
              (unsigned long)delta);
#endif
        VirtualFree(mem, 0, MEM_RELEASE);
    }

    /* 2b. PAGE_GUARD page directly under fault_frame: must lift guard cleanly and deliver real fault to VEH */
    BYTE *gstack = (BYTE *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(gstack != NULL, "VirtualAlloc PAGE_GUARD stack failed");
    if (gstack) {
        /* Put SP 0x80 bytes into the top page; fault_frame spans into the page below (marked PAGE_GUARD).
         * Pages below that remain RW so KiUserExceptionDispatcher + VEH have plenty of room. */
        BYTE *top_page = gstack + 65536 - 4096;
        BYTE *guard_page = top_page - 4096;
        DWORD oldp = 0;
        CHECK(VirtualProtect(guard_page, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect PAGE_GUARD failed");

        BYTE *sp = top_page + 0x80;
        g_veh_hits = 0; g_veh_code = 0;
        g_veh_resume = (uintptr_t)&fault_recover;
        int rc = switch_sp_and_fault(sp);
        g_veh_resume = 0;
        CHECK_EQ(rc, 1);
        CHECK_EQ(g_veh_hits, 1);
        CHECK_EQ(g_veh_code, EXCEPTION_ACCESS_VIOLATION);

        MEMORY_BASIC_INFORMATION mbi;
        CHECK(VirtualQuery(guard_page, &mbi, sizeof mbi) == sizeof mbi, "VirtualQuery guard_page failed");
        CHECK((mbi.Protect & PAGE_GUARD) == 0, "PAGE_GUARD was not consumed on fault_frame probe (Protect=0x%lx)",
              (unsigned long)mbi.Protect);

        VirtualFree(gstack, 0, MEM_RELEASE);
    }

    RemoveVectoredExceptionHandler(hveh);

#ifdef _WIN64
    /* 2c. x64 exact 2-page tight stack [4 KiB PAGE_NOACCESS, 4 KiB PAGE_READWRITE]:
     * RSP = high_page + 0x700 (the frame with its XSTATE, Wave 824) + 0x40 -> ff lands at high_page + 0x40 (inside high_page).
     * Old code (RSP - 256 - sizeof(fault_frame)) & ~63 put ff at high_page - 0xC0 inside PAGE_NOACCESS! */
    typedef LONG (WINAPI *sip_fn)(HANDLE, ULONG, void *, ULONG);
    typedef struct { ULONG version, reserved; void *cb; } ICB;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    sip_fn sip = (sip_fn)(void *)GetProcAddress(nt, "NtSetInformationProcess");
    void *kued = (void *)GetProcAddress(nt, "KiUserExceptionDispatcher");
    CHECK(sip && kued, "missing NtSetInformationProcess or KiUserExceptionDispatcher");
    if (sip && kued) {
        BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(two != NULL, "VirtualAlloc 2-page tight stack failed");
        if (two) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(two, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect low page failed");
            BYTE *high = two + 4096;
            BYTE *tight_sp = high + 0x700 + 0x40;

            g_tight_kued = (uintptr_t)kued;
            g_tight_hits = 0;
            g_tight_ff_rsp = 0;
            g_tight_exc_code = 0;
            ICB icb = { 0, 0, (void *)&tight_instr_cb };
            LONG st = sip(GetCurrentProcess(), 40 /* ProcessInstrumentationCallback */, &icb, sizeof icb);
            CHECK_EQ(st, 0);
            if (st == 0) {
                g_tight_armed = 1;
                int rc = switch_sp_and_fault(tight_sp);
                g_tight_armed = 0;
                ICB off = { 0, 0, NULL };
                sip(GetCurrentProcess(), 40, &off, sizeof off);

                CHECK_EQ(rc, 1);
                CHECK_EQ(g_tight_hits, 1);
                CHECK_EQ(g_tight_exc_code, EXCEPTION_ACCESS_VIOLATION);
                CHECK(g_tight_ff_rsp >= (uintptr_t)high && g_tight_ff_rsp < (uintptr_t)tight_sp,
                      "tight ff_rsp=0x%llx not inside high_page 0x%llx..0x%llx",
                      (unsigned long long)g_tight_ff_rsp, (unsigned long long)(uintptr_t)high,
                      (unsigned long long)(uintptr_t)tight_sp);
                CHECK_EQ(g_tight_ff_rsp, (uintptr_t)high + 0x40);
            }
            VirtualFree(two, 0, MEM_RELEASE);
        }
    }
#endif
}

/* ================================================================== 3. STATUS_STACK_OVERFLOW regression */
static volatile LONG  g_so_hits = 0;
static volatile DWORD g_so_code = 0;
uintptr_t             g_so_saved_sp = 0;

void so_recover(void);
int  so_run(void);
void __attribute__((noinline, used)) so_recurse(volatile int *sink)
{
    volatile char buf[4096];
    buf[0] = (char)(*sink);
    buf[4095] = buf[0];
    *sink = buf[4095] + 1;
    so_recurse(sink);
    /* Prevent -O2 sibling/tail-call optimization so stack actually grows. */
    *sink += buf[0];
}

#ifdef _WIN64
__asm__(
    ".text\n"
    ".globl so_run\n"
    "so_run:\n"
    "\tpushq %rbp\n"
    "\tmovq %rsp, %rbp\n"
    "\tmovq %rsp, g_so_saved_sp(%rip)\n"
    "\tsubq $48, %rsp\n"
    "\tmovl $0, 32(%rsp)\n"
    "\tleaq 32(%rsp), %rcx\n"
    "\tcall so_recurse\n"
    "\txorl %eax, %eax\n"
    "\tmovq %rbp, %rsp\n"
    "\tpopq %rbp\n"
    "\tret\n"
    ".globl so_recover\n"
    "so_recover:\n"
    "\tmovq g_so_saved_sp(%rip), %rsp\n"
    "\tpopq %rbp\n"
    "\tmovl $1, %eax\n"
    "\tret\n"
);
#else
__asm__(
    ".text\n"
    ".globl _so_run\n"
    "_so_run:\n"
    "\tpushl %ebp\n"
    "\tmovl %esp, %ebp\n"
    "\tmovl %esp, _g_so_saved_sp\n"
    "\tsubl $16, %esp\n"
    "\tmovl $0, 8(%esp)\n"
    "\tleal 8(%esp), %eax\n"
    "\tmovl %eax, (%esp)\n"
    "\tcall _so_recurse\n"
    "\txorl %eax, %eax\n"
    "\tmovl %ebp, %esp\n"
    "\tpopl %ebp\n"
    "\tret\n"
    ".globl _so_recover\n"
    "_so_recover:\n"
    "\tmovl _g_so_saved_sp, %esp\n"
    "\tpopl %ebp\n"
    "\tmovl $1, %eax\n"
    "\tret\n"
);
#endif

static volatile DWORD g_so_tid = 0;
static LONG CALLBACK so_veh(EXCEPTION_POINTERS *ep)
{
    if (GetCurrentThreadId() != g_so_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_STACK_OVERFLOW) return EXCEPTION_CONTINUE_SEARCH;
    g_so_hits++;
    g_so_code = ep->ExceptionRecord->ExceptionCode;
#ifdef _WIN64
    ep->ContextRecord->Rip = (DWORD64)(uintptr_t)&so_recover;
#else
    ep->ContextRecord->Eip = (DWORD)(uintptr_t)&so_recover;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}

static DWORD WINAPI so_thread(LPVOID param)
{
    (void)param;
    g_so_tid = GetCurrentThreadId();
    int rc = so_run();
    g_so_tid = 0;
    return (DWORD)rc;
}

static void test_stack_overflow_regression(void)
{
    void *hveh = AddVectoredExceptionHandler(1, so_veh);
    CHECK(hveh != NULL, "AddVectoredExceptionHandler (SO) failed");
    if (!hveh) return;
    g_so_hits = 0; g_so_code = 0;
    HANDLE th = CreateThread(NULL, 0, so_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread (SO) failed");
    if (th) {
        CHECK_EQ(WaitForSingleObject(th, 10000), WAIT_OBJECT_0);
        DWORD ec = 0;
        GetExitCodeThread(th, &ec);
        CloseHandle(th);
        CHECK_EQ(ec, 1);
        CHECK_EQ(g_so_hits, 1);
        CHECK_EQ(g_so_code, EXCEPTION_STACK_OVERFLOW);
    }
    RemoveVectoredExceptionHandler(hveh);
}

/* ================================================================== 4. Unwritable stack child tests */
static int run_child_mode(const char *mode)
{
    if (!strcmp(mode, "--child-noaccess-sp")) {
        BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        if (!p) return 2;
        switch_sp_and_fault(p + 0x800);
        return 3;
    }
    if (!strcmp(mode, "--child-short-sp")) {
        BYTE *p = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!p) return 2;
        DWORD oldp = 0;
        if (!VirtualProtect(p, 4096, PAGE_NOACCESS, &oldp)) return 2;
        /* high page is RW so [SP] is readable, but only 0x40 bytes above PAGE_NOACCESS (< sizeof(fault_frame)) */
        switch_sp_and_fault(p + 4096 + 0x40);
        return 3;
    }
    if (!strcmp(mode, "--child-zero-sp")) {
        /* SP < sizeof(fault_frame): tests underflow guard */
        switch_sp_and_fault((void *)(uintptr_t)0x100);
        return 3;
    }
    return 4;
}

static void spawn_expect_exit(const char *flag, DWORD want_code)
{
    char self[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, self, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameA failed");
    if (!n || n >= MAX_PATH) return;

    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, flag);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessA(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA(%s) failed (err=%lu)", flag, (unsigned long)GetLastError());
    if (!ok) return;

    DWORD w = WaitForSingleObject(pi.hProcess, 10000);
    CHECK_EQ(w, WAIT_OBJECT_0);
    DWORD ec = 0;
    CHECK(GetExitCodeProcess(pi.hProcess, &ec), "GetExitCodeProcess(%s) failed", flag);
    CHECK_EQ(ec, want_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

static void test_unwritable_stack_children(void)
{
    spawn_expect_exit("--child-noaccess-sp", 0xC0000005u /* STATUS_ACCESS_VIOLATION */);
    spawn_expect_exit("--child-short-sp",    0xC00000FDu /* STATUS_STACK_OVERFLOW */);
    spawn_expect_exit("--child-zero-sp",     0xC0000005u /* STATUS_ACCESS_VIOLATION */);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strncmp(argv[1], "--child-", 8) == 0)
        return run_child_mode(argv[1]);

    test_xp_hooks();
    test_fault_frame_placement_and_guard();
    test_stack_overflow_regression();
    test_unwritable_stack_children();

    if (g_fail) {
        fprintf(stderr, "REALGAME_RUN14_501 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("REALGAME_RUN14_501 OK\n");
    return 0;
}
