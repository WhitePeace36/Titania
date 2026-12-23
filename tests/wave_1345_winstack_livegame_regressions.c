/*
 * Wave 1345 regression test: Both Wave 1330 (b48abda97) x64 t->win_stack live-game regressions
 *  1. ARC Raiders (src/process.cpp, src/seh.cpp, src/seh32.cpp):
 *     - Guest-invoking thread teardown (FLS callbacks, DLL_THREAD_DETACH / TLS callback,
 *       _beginthreadex module release, user32 WM_DESTROY) runs on t->win_stack so RSP lies
 *       inside [TEB->DeallocationStack, TEB->StackBase] and x64/i386 SEH handles both data AV
 *       and execute AV on PAGE_READONLY during BOTH normal thread return AND ExitThread().
 *     - UnhandledExceptionFilter recursion guard stops self-recursion on off-TEB custom stacks.
 *  2. Age of Empires III: DE (src/kernel32_vm.cpp):
 *     - On a fresh CreateThread worker (t->win_stack with 8 KiB initial commit + PAGE_GUARD),
 *       perching RSP ~256 bytes above TEB->StackLimit and calling VirtualAlloc / VirtualProtect /
 *       VirtualQuery / VirtualFree / large private-heap HeapAlloc+HeapFree grows the stack safely
 *       even while mem_owner == pthread_self(), under BOTH TITANIA_DEBUG=0 and TITANIA_DEBUG=2,
 *       leaving TEB->StackLimit lowered and VirtualQuery showing committed RW + single PAGE_GUARD.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <process.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fail++; \
    } \
} while (0)

/* ---- TEB stack bounds helpers ---- */

static void get_teb_stack(uintptr_t *dealloc, uintptr_t *limit, uintptr_t *base)
{
#ifdef _WIN64
    uintptr_t sb = 0, sl = 0, da = 0;
    __asm__ __volatile__("movq %%gs:0x08, %0" : "=r"(sb));
    __asm__ __volatile__("movq %%gs:0x10, %0" : "=r"(sl));
    __asm__ __volatile__("movq %%gs:0x1478, %0" : "=r"(da));
    *base = sb; *limit = sl; *dealloc = da;
#else
    uintptr_t sb = 0, sl = 0, da = 0;
    __asm__ __volatile__("movl %%fs:0x04, %0" : "=r"(sb));
    __asm__ __volatile__("movl %%fs:0x08, %0" : "=r"(sl));
    __asm__ __volatile__("movl %%fs:0xE0C, %0" : "=r"(da));
    *base = sb; *limit = sl; *dealloc = da;
#endif
}

static uintptr_t cur_sp_approx(void)
{
    volatile uintptr_t anchor = 0;
    return (uintptr_t)&anchor;
}

static int sp_in_teb_stack(uintptr_t sp)
{
    uintptr_t da = 0, sl = 0, sb = 0;
    get_teb_stack(&da, &sl, &sb);
    return da && sb && da < sb && sp >= da && sp < sb && sp >= sl;
}

/* ================================================================== Fix 1: ARC Raiders */

static unsigned char *g_ro_page = NULL;
static volatile LONG g_seh_data_hits = 0;
static volatile LONG g_seh_exec_hits = 0;

#ifdef _WIN64

static unsigned char *g_seh_code = NULL;
static RUNTIME_FUNCTION g_seh_rtf;
static uintptr_t g_resume_data = 0;
static uintptr_t g_resume_exec = 0;

static EXCEPTION_DISPOSITION __cdecl w1345_x64_seh_handler(
    EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, void *disp)
{
    (void)frame; (void)disp;
    if (rec->ExceptionCode == STATUS_ACCESS_VIOLATION) {
        if (rec->NumberParameters >= 1 && rec->ExceptionInformation[0] == 8) {
            /* Execute AV on PAGE_READONLY: pop the faulting call's return address (unwind stack)
             * and resume at g_resume_exec inside our stub. */
            InterlockedIncrement(&g_seh_exec_hits);
            ctx->Rsp += 8;
            ctx->Rip = (DWORD64)g_resume_exec;
            return ExceptionContinueExecution;
        }
        InterlockedIncrement(&g_seh_data_hits);
        ctx->Rip = (DWORD64)g_resume_data;
        return ExceptionContinueExecution;
    }
    return ExceptionContinueSearch;
}

static int setup_x64_seh_stub(void)
{
    g_ro_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_ro_page) return 0;
    g_ro_page[0] = 0xC3; /* ret (never executed: PAGE_READONLY) */
    DWORD oldp = 0;
    if (!VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp)) return 0;

    g_seh_code = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!g_seh_code) return 0;
    memset(g_seh_code, 0xCC, 4096);

    /*
     * Stub at offset 0x00: DWORD stub(void *ro_ptr)
     *   0x00: 48 83 EC 28           sub rsp, 0x28
     *   0x04: 48 85 C9              test rcx, rcx
     *   0x07: 75 12                 jnz +0x12 (-> 0x1B exec AV)
     *   0x09: 31 C0                 xor eax, eax
     *   0x0B: C7 00 01 00 00 00     mov dword ptr [rax], 1   (data AV)
     *   0x11: B8 45 13 00 00        mov eax, 0x1345          (g_resume_data)
     *   0x16: 48 83 C4 28           add rsp, 0x28
     *   0x1A: C3                    ret
     *   0x1B: FF D1                 call rcx                 (exec AV on PAGE_READONLY)
     *   0x1D: B8 46 13 00 00        mov eax, 0x1346          (g_resume_exec)
     *   0x22: 48 83 C4 28           add rsp, 0x28
     *   0x26: C3                    ret
     */
    static const unsigned char code[] = {
        0x48, 0x83, 0xEC, 0x28,
        0x48, 0x85, 0xC9,
        0x75, 0x12,
        0x31, 0xC0,
        0xC7, 0x00, 0x01, 0x00, 0x00, 0x00,
        0xB8, 0x45, 0x13, 0x00, 0x00,
        0x48, 0x83, 0xC4, 0x28,
        0xC3,
        0xFF, 0xD1,
        0xB8, 0x46, 0x13, 0x00, 0x00,
        0x48, 0x83, 0xC4, 0x28,
        0xC3
    };
    memcpy(g_seh_code, code, sizeof code);
    g_resume_data = (uintptr_t)(g_seh_code + 0x11);
    g_resume_exec = (uintptr_t)(g_seh_code + 0x1D);

    /* Handler trampoline at 0x80: FF 25 00 00 00 00 <8-byte addr> */
    g_seh_code[0x80] = 0xFF; g_seh_code[0x81] = 0x25;
    g_seh_code[0x82] = 0; g_seh_code[0x83] = 0; g_seh_code[0x84] = 0; g_seh_code[0x85] = 0;
    uintptr_t haddr = (uintptr_t)&w1345_x64_seh_handler;
    memcpy(g_seh_code + 0x86, &haddr, sizeof haddr);

    /* UNWIND_INFO at 0x100:
     *   Version=1, Flags=UNW_FLAG_EHANDLER (1) => 0x09
     *   SizeOfProlog=4, CountOfCodes=1, FrameRegister=0
     *   UnwindCode[0]: CodeOffset=4, UnwindOp=2 (UWOP_ALLOC_SMALL), OpInfo=4 ((0x28/8)-1) => 0x42
     *   Padding USHORT = 0 (aligns handler RVA to 4 bytes)
     *   ExceptionHandler RVA = 0x80
     */
    unsigned char *ui = g_seh_code + 0x100;
    ui[0] = 0x09; ui[1] = 0x04; ui[2] = 0x01; ui[3] = 0x00;
    ui[4] = 0x04; ui[5] = 0x42; ui[6] = 0x00; ui[7] = 0x00;
    DWORD hrva = 0x80;
    memcpy(ui + 8, &hrva, sizeof hrva);

    g_seh_rtf.BeginAddress = 0x00;
    g_seh_rtf.EndAddress = sizeof code;
    g_seh_rtf.UnwindData = 0x100;
    FlushInstructionCache(GetCurrentProcess(), g_seh_code, 4096);
    return RtlAddFunctionTable(&g_seh_rtf, 1, (DWORD64)(uintptr_t)g_seh_code) ? 1 : 0;
}

static DWORD trigger_seh_pair(void)
{
    typedef DWORD (*stub_fn)(void *);
    stub_fn fn = (stub_fn)(void *)g_seh_code;
    DWORD r1 = fn(NULL);
    DWORD r2 = fn(g_ro_page);
    return (r1 == 0x1345 && r2 == 0x1346) ? 1 : 0;
}

#else /* i386 */

struct i386_seh_rec {
    struct i386_seh_rec *next;
    void *handler;
    uintptr_t resume_eip;
    int is_exec;
};

static EXCEPTION_DISPOSITION __cdecl w1345_i386_seh_handler(
    EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, void *disp)
{
    (void)disp;
    struct i386_seh_rec *sr = (struct i386_seh_rec *)frame;
    if (rec->ExceptionCode == STATUS_ACCESS_VIOLATION) {
        if (sr->is_exec) {
            InterlockedIncrement(&g_seh_exec_hits);
            ctx->Esp += 4;
        } else {
            InterlockedIncrement(&g_seh_data_hits);
        }
        ctx->Eip = (DWORD)sr->resume_eip;
        return ExceptionContinueExecution;
    }
    return ExceptionContinueSearch;
}

static int setup_x64_seh_stub(void)
{
    g_ro_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_ro_page) return 0;
    g_ro_page[0] = 0xC3;
    DWORD oldp = 0;
    return VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp) ? 1 : 0;
}

static __attribute__((noinline)) DWORD trigger_seh_pair(void)
{
    struct i386_seh_rec sr;
    sr.handler = (void *)&w1345_i386_seh_handler;
    sr.is_exec = 0;
    DWORD r1 = 0, r2 = 0;
    __asm__ __volatile__(
        "movl %%fs:0, %%eax\n\t"
        "movl %%eax, 0(%1)\n\t"
        "movl $1f, 8(%1)\n\t"
        "movl %1, %%fs:0\n\t"
        "xorl %%eax, %%eax\n\t"
        "movl $1, (%%eax)\n\t"
        "xorl %%eax, %%eax\n\t"
        "jmp 2f\n"
        "1:\n\t"
        "movl $0x1345, %%eax\n"
        "2:\n\t"
        "movl 0(%1), %%ecx\n\t"
        "movl %%ecx, %%fs:0\n\t"
        : "=&a"(r1)
        : "r"(&sr)
        : "ecx", "edx", "memory");

    sr.is_exec = 1;
    __asm__ __volatile__(
        "movl %%fs:0, %%eax\n\t"
        "movl %%eax, 0(%1)\n\t"
        "movl $3f, 8(%1)\n\t"
        "movl %1, %%fs:0\n\t"
        "call *%2\n\t"
        "xorl %%eax, %%eax\n\t"
        "jmp 4f\n"
        "3:\n\t"
        "movl $0x1346, %%eax\n"
        "4:\n\t"
        "movl 0(%1), %%ecx\n\t"
        "movl %%ecx, %%fs:0\n\t"
        : "=&a"(r2)
        : "r"(&sr), "r"(g_ro_page)
        : "ecx", "edx", "memory");
    return (r1 == 0x1345 && r2 == 0x1346) ? 1 : 0;
}
#endif

/* Teardown tracking across FLS callback + TLS DLL_THREAD_DETACH */
static volatile LONG g_fls_runs = 0;
static volatile LONG g_fls_sp_ok = 0;
static volatile LONG g_fls_seh_ok = 0;
static volatile LONG g_fls_restore_ok = 0;
static volatile uintptr_t g_fls_expect_limit = 0;
static volatile LONG g_tls_detach_runs = 0;
static volatile LONG g_tls_sp_ok = 0;
static volatile LONG g_tls_seh_ok = 0;
static volatile LONG g_teardown_armed = 0;
static volatile LONG g_proc_detach_check = 0;

/* ExitThread in a function whose local a TLS and an FLS value point to: the callbacks read it as the function left it, on a stack
 * that the TEB describes. Also from a stack that the thread switched to by hand, without (1, 5) and with (2, 3, 4) that stack in
 * the TEB (bug: the callbacks ran on top of the frames that wait on the thread's own stack). 3: a stack that grows, 16 KiB of it
 * committed. 4, 5: 8 KiB (5: half of it in use), too little for the runtime's own code: the memory below stays as it is. 6: the
 * own stack without an overflow, with 40 KiB left, x64: 28 of them kept for the overflow (bug: the callbacks got it). 7: the
 * same with 72 KiB left and 64 asked for with SetThreadStackGuarantee. 8: after an overflow, with about 8 KiB left */
enum { EXIT_OWN_STACK, EXIT_BY_HAND, EXIT_BY_HAND_TEB, EXIT_BY_HAND_GROW, EXIT_BY_HAND_SMALL, EXIT_BY_HAND_SMALL_NO_TEB, EXIT_OWN_STACK_LOW, EXIT_OWN_STACK_GUARANTEE, EXIT_OWN_STACK_END, EXIT_KINDS };
static int g_exit_kind;
static struct { unsigned char *low, *limit, *top; } g_exit_stack;
static volatile LONG g_exit_teb_ok = 0;
static void *volatile g_exit_cb_sp;   /* an address on the stack the FLS callback ran on */
static volatile uintptr_t g_exit_sink;
static __attribute__((noinline)) void overflow_stack(void)
{
    volatile BYTE pad[1024];
    pad[0] = 1;
    if (pad[0]) overflow_stack();
    g_exit_sink += pad[0];
}
static __attribute__((noinline)) void exit_near_end(uintptr_t low, uintptr_t left)
{
    volatile BYTE pad[256];
    pad[0] = 1;
    if (cur_sp_approx() <= low + left) ExitThread(0x45);
    exit_near_end(low, left);
    g_exit_sink += pad[0];
}
static LONG CALLBACK exit_overflow_veh(EXCEPTION_POINTERS *ep)
{
    uintptr_t da, sl, sb;
    if (ep->ExceptionRecord->ExceptionCode != STATUS_STACK_OVERFLOW) return EXCEPTION_CONTINUE_SEARCH;
    get_teb_stack(&da, &sl, &sb);
    exit_near_end(da + (sizeof(void *) == 8 ? 0x1000 : 0x2000), 0x2000);   /* (the pages without access at its end) */
    return EXCEPTION_CONTINUE_SEARCH;
}
static void call_on_custom_stack(void (*fn)(void *), void *arg, uintptr_t top_sp);
static void exit_by_hand(void *unused)
{
    (void)unused;
    if (g_exit_kind != EXIT_BY_HAND && g_exit_kind != EXIT_BY_HAND_SMALL_NO_TEB) {
        BYTE *teb = (BYTE *)NtCurrentTeb();
        ((NT_TIB *)teb)->StackBase = g_exit_stack.top;
        ((NT_TIB *)teb)->StackLimit = g_exit_stack.limit;
        *(void **)(teb + (sizeof(void *) == 8 ? 0x1478 : 0xE0C)) = g_exit_stack.low;   /* DeallocationStack */
    }
    ExitThread(0x45);
}
static DWORD g_locals_tls = TLS_OUT_OF_INDEXES;
static volatile LONG g_locals_ok = 0;
static void check_locals(const BYTE *p)
{
    int bad = 0;
    for (int i = 0; i < 0x4000; i++) bad += p[i] != 0xA5;
    if (bad) printf("%d bytes of the locals overwritten\n", bad); else InterlockedIncrement(&g_locals_ok);
}
static void WINAPI w1345_locals_fls_cb(void *val)
{
    check_locals((const BYTE *)val);
    g_exit_cb_sp = (void *)cur_sp_approx();
    char self[MAX_PATH];   /* (calls that need some stack in the runtime) */
    CHECK(GetModuleFileNameA(NULL, self, sizeof self) && GetFileAttributesA(self) != INVALID_FILE_ATTRIBUTES, "the test's own file from a callback");
    /* the callback finds itself on the stack in the TEB, and its handlers count */
    if (sp_in_teb_stack(cur_sp_approx()) && trigger_seh_pair()) InterlockedIncrement(&g_exit_teb_ok);
}
static DWORD WINAPI w1345_locals_worker(void *p)
{
    BYTE locals[0x4000];
    memset(locals, 0xA5, sizeof locals);
    FlsSetValue((DWORD)(uintptr_t)p, locals);
    TlsSetValue(g_locals_tls, locals);
    if (g_exit_kind == EXIT_OWN_STACK_LOW || g_exit_kind == EXIT_OWN_STACK_GUARANTEE) {
        uintptr_t da, sl, sb;
        ULONG room = 0x10000;
        if (g_exit_kind == EXIT_OWN_STACK_GUARANTEE) CHECK(SetThreadStackGuarantee(&room), "SetThreadStackGuarantee err=%lu", (unsigned long)GetLastError());
        get_teb_stack(&da, &sl, &sb);
        exit_near_end(sizeof(void *) == 8 ? da : sl, g_exit_kind == EXIT_OWN_STACK_LOW ? 0xA000 : 0x12000);   /* (x86: StackLimit is where the overflow begins) */
    }
    if (g_exit_kind == EXIT_OWN_STACK_END) overflow_stack();
    if (g_exit_kind != EXIT_OWN_STACK) call_on_custom_stack(exit_by_hand, NULL, (uintptr_t)(g_exit_stack.top - (g_exit_kind == EXIT_BY_HAND_SMALL_NO_TEB ? 0x1000 : 64)));
    ExitThread(0x45);
}

#ifdef _WIN64
/* NtTerminateThread through a system call of the program's own: if callbacks run then, on the stack in the TEB (bug: on the
 * runtime's stack for system calls) */
static volatile LONG g_syscall_cb_bad = 0;
static void WINAPI w1345_syscall_fls_cb(void *val) { (void)val; if (!sp_in_teb_stack(cur_sp_approx())) InterlockedIncrement(&g_syscall_cb_bad); }
static DWORD WINAPI w1345_syscall_worker(void *p)
{
    const BYTE *stub = (const BYTE *)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtTerminateThread");
    DWORD nr;
    if (stub[3] != 0xB8) return 1;
    memcpy(&nr, stub + 4, sizeof nr);
    FlsSetValue((DWORD)(uintptr_t)p, (void *)(uintptr_t)1);
    register uintptr_t r10 __asm__("r10") = (uintptr_t)-2;
    register uintptr_t rdx __asm__("rdx") = 0x4A;
    __asm__ __volatile__("syscall" : : "a"((uintptr_t)nr), "r"(r10), "r"(rdx) : "rcx", "r11", "memory");
    return 2;
}
#endif

/* What a callback may do on the stack it runs on when ExitThread came on another: end the thread again, overflow the stack and
 * go on, delete the fiber the thread ended on, wait there on a fiber while its thread ends on another, be terminated */
enum { ACT_EXIT, ACT_OVERFLOW, ACT_DELETE_FIBER, ACT_FIBER, ACT_TERMINATE, ACT_KINDS };
static int g_act;
static volatile LONG g_act_ok = 0;
static void *volatile g_act_fiber, *volatile g_act_back, *volatile g_act_fiber_sp;
static HANDLE g_act_ready;
static CONTEXT g_act_ctx;
static volatile LONG g_act_overflows = 0;
static LONG CALLBACK act_overflow_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_STACK_OVERFLOW) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_act_overflows);
    *ep->ContextRecord = g_act_ctx;
    return EXCEPTION_CONTINUE_EXECUTION;
}
#ifdef _WIN64
#define CAPTURE_HERE() RtlCaptureContext(&g_act_ctx)
#else   /* (x86: RtlCaptureContext gives the state as its caller's frame returns) */
static __attribute__((noinline, optimize("no-omit-frame-pointer"))) void capture_in_caller(void) { RtlCaptureContext(&g_act_ctx); __asm__ __volatile__("" : : : "memory"); }
#define CAPTURE_HERE() capture_in_caller()
#endif
static void WINAPI act_end_fiber(void *p)
{
    if (g_act == ACT_DELETE_FIBER) {   /* p: the fiber that ExitThread was called on. Its stack goes, no other memory */
        MEMORY_BASIC_INFORMATION mbi;
        DeleteFiber(p);
        if (VirtualQuery(g_act_fiber_sp, &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_FREE) InterlockedIncrement(&g_act_ok);
    }
    ExitThread(0x46);
}
static void WINAPI w1345_act_fls_cb(void *val)
{
    static volatile LONG runs[ACT_KINDS];
    volatile BYTE local[4096];
    int bad = 0;
    (void)val;
    if (InterlockedIncrement(&runs[g_act]) != 1) return;
    for (int i = 0; i < 4096; i++) local[i] = (BYTE)(i * 7);
    switch (g_act) {
    case ACT_EXIT: InterlockedIncrement(&g_act_ok); ExitThread(0x46);
    case ACT_OVERFLOW:
        CAPTURE_HERE();
        if (!g_act_overflows) overflow_stack();
        for (int i = 0; i < 4096; i++) bad += local[i] != (BYTE)(i * 7);
        if (g_act_overflows == 1 && !bad && sp_in_teb_stack(cur_sp_approx())) InterlockedIncrement(&g_act_ok);
        break;
    case ACT_FIBER:
        g_act_fiber = ConvertThreadToFiber(NULL);
        SwitchToFiber(CreateFiber(0, act_end_fiber, NULL));
        /* back, on the test's main thread: the thread itself is gone */
        for (int i = 0; i < 4096; i++) bad += local[i] != (BYTE)(i * 7);
        if (!bad) InterlockedIncrement(&g_act_ok);
        SwitchToFiber(g_act_back);
        break;
    case ACT_DELETE_FIBER: SwitchToFiber(CreateFiber(0, act_end_fiber, GetCurrentFiber())); break;
    case ACT_TERMINATE: SetEvent(g_act_ready); Sleep(INFINITE);
    }
}
static void act_exit(void *unused) { (void)unused; ExitThread(0x45); }
static void WINAPI act_exit_fiber(void *p)
{
    int here;
    DeleteFiber(((void **)p)[0]);
    g_act_fiber_sp = &here;
    FlsSetValue((DWORD)(uintptr_t)((void **)p)[1], (void *)(uintptr_t)1);
    ExitThread(0x45);
}
static DWORD WINAPI w1345_act_worker(void *p)
{
    if (g_act == ACT_DELETE_FIBER) {
        static void *arg[2];
        arg[0] = ConvertThreadToFiber(NULL); arg[1] = p;
        SwitchToFiber(CreateFiber(0, act_exit_fiber, arg));
    }
    FlsSetValue((DWORD)(uintptr_t)p, (void *)(uintptr_t)1);
    call_on_custom_stack(act_exit, NULL, (uintptr_t)(g_exit_stack.top - 64));
    return 1;
}
static void test_exit_callback_acts(void)
{
    static const DWORD code[ACT_KINDS] = { 0x46, 0x45, 0x46, 0x46, 0x47 };
    DWORD fls = FlsAlloc(w1345_act_fls_cb);
    void *veh = AddVectoredExceptionHandler(1, act_overflow_veh);
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(fls != FLS_OUT_OF_INDEXES && veh && mem, "set-up of the callback acts");
    g_exit_stack.top = mem + 0x10000;
    g_act_ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    for (g_act = 0; mem && g_act < ACT_KINDS; g_act++) {
        DWORD ec = 0;
        g_act_ok = 0;
        HANDLE t = CreateThread(NULL, 0, w1345_act_worker, (void *)(uintptr_t)fls, 0, NULL);
        CHECK(t != NULL, "CreateThread act %d", g_act);
        if (!t) break;
        if (g_act == ACT_TERMINATE) {
            CHECK(WaitForSingleObject(g_act_ready, 10000) == WAIT_OBJECT_0, "act %d: callback", g_act);
            CHECK(TerminateThread(t, 0x47), "act %d: TerminateThread", g_act);
            g_act_ok = 1;
        }
        CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &ec) && ec == code[g_act], "act %d: exit code %#lx want %#lx", g_act, (unsigned long)ec, (unsigned long)code[g_act]);
        CloseHandle(t);
        if (g_act == ACT_FIBER) {
            g_act_back = ConvertThreadToFiber(NULL);
            CHECK(g_act_back && g_act_fiber, "ConvertThreadToFiber");
            if (g_act_back && g_act_fiber) SwitchToFiber(g_act_fiber);
            ConvertFiberToThread();
        }
        CHECK(g_act_ok == 1, "act %d of a callback after ExitThread on another stack: ok=%ld want 1", g_act, (long)g_act_ok);
    }
    RemoveVectoredExceptionHandler(veh);
    VirtualFree(mem, 0, MEM_RELEASE);
    CloseHandle(g_act_ready);
}

static void WINAPI w1345_tls_cb(PVOID mod, DWORD reason, PVOID res)
{
    (void)mod; (void)res;
    if (reason == DLL_THREAD_DETACH && g_locals_tls != TLS_OUT_OF_INDEXES && TlsGetValue(g_locals_tls))
        check_locals((const BYTE *)TlsGetValue(g_locals_tls));
    if (reason == DLL_THREAD_DETACH && InterlockedCompareExchange(&g_teardown_armed, 1, 1) == 1) {
        InterlockedIncrement(&g_tls_detach_runs);
        if (sp_in_teb_stack(cur_sp_approx()))
            InterlockedIncrement(&g_tls_sp_ok);
        if (trigger_seh_pair())
            InterlockedIncrement(&g_tls_seh_ok);
    } else if (reason == DLL_PROCESS_DETACH && InterlockedCompareExchange(&g_proc_detach_check, 1, 1) == 1) {
        if (!sp_in_teb_stack(cur_sp_approx()) || !trigger_seh_pair()) {
            /* Fail loudly by exiting non-zero if last-thread DLL_PROCESS_DETACH ran off t->win_stack! */
            TerminateProcess(GetCurrentProcess(), 77);
        }
    }
}
static PIMAGE_TLS_CALLBACK w1345_tls_entry __attribute__((section(".CRT$XLB"), used)) = (PIMAGE_TLS_CALLBACK)w1345_tls_cb;

static void WINAPI w1345_fls_cb(void *val)
{
    if (val == (void *)(uintptr_t)0x1345u) {
        InterlockedIncrement(&g_fls_runs);
        if (sp_in_teb_stack(cur_sp_approx()))
            InterlockedIncrement(&g_fls_sp_ok);
        if (trigger_seh_pair())
            InterlockedIncrement(&g_fls_seh_ok);
    } else if (val == (void *)(uintptr_t)0x1346u) {
        uintptr_t da = 0, sl = 0, sb = 0;
        get_teb_stack(&da, &sl, &sb);
        if (sp_in_teb_stack(cur_sp_approx()) && sl <= g_fls_expect_limit) {
#ifdef _WIN64
            MEMORY_BASIC_INFORMATION gmbi;
            memset(&gmbi, 0, sizeof gmbi);
            if (VirtualQuery((void *)(sl - 0x1000u), &gmbi, sizeof gmbi) == sizeof gmbi &&
                gmbi.State == MEM_COMMIT && (gmbi.Protect & PAGE_GUARD) != 0)
                InterlockedIncrement(&g_fls_restore_ok);
#else
            InterlockedIncrement(&g_fls_restore_ok);
#endif
        }
    }
}

struct teardown_arg {
    DWORD fls_idx;
    int use_exit_thread;
};

static DWORD WINAPI w1345_teardown_worker(void *p)
{
    struct teardown_arg *a = (struct teardown_arg *)p;
    FlsSetValue(a->fls_idx, (void *)(uintptr_t)0x1345u);
    if (a->use_exit_thread)
        ExitThread(0x42);
    return 0x41;
}

/* ExitThread on a fiber after the thread's own fiber was deleted, inside a function that has a handler registered (x86):
 * what runs at the thread's end finds a stack and a handler chain that belong together */
static volatile LONG g_chain_ok = 0;
static void WINAPI w1345_fiber_fls_cb(void *val)
{
    (void)val;
    int ok = sp_in_teb_stack(cur_sp_approx());
#ifndef _WIN64
    uintptr_t da, sl, sb, r = (uintptr_t)__readfsdword(0), at = cur_sp_approx();
    get_teb_stack(&da, &sl, &sb);
    for (int n = 0; ok && r != ~(uintptr_t)0; r = *(uintptr_t *)r, n++)
        if (r <= at || r >= sb || n > 64) { printf("handler record %p outside %p..%p\n", (void *)r, (void *)at, (void *)sb); ok = 0; break; }
        else at = r;
#endif
    if (ok && trigger_seh_pair()) InterlockedIncrement(&g_chain_ok);
}
struct fiber_exit_arg { DWORD fls_idx; void *own; };
static void WINAPI w1345_exit_fiber(void *p)
{
    struct fiber_exit_arg *a = (struct fiber_exit_arg *)p;
#ifndef _WIN64
    struct i386_seh_rec sr = { (struct i386_seh_rec *)__readfsdword(0), (void *)&w1345_i386_seh_handler, 0, 0 };
    __writefsdword(0, (DWORD)(uintptr_t)&sr);
#endif
    DeleteFiber(a->own);
    FlsSetValue(a->fls_idx, (void *)(uintptr_t)1);
    ExitThread(0x44);
}
static DWORD WINAPI w1345_fiber_worker(void *p)
{
    struct fiber_exit_arg a = { (DWORD)(uintptr_t)p, ConvertThreadToFiber(NULL) };
    static struct fiber_exit_arg s;   /* (this stack goes with the fiber) */
    s = a;
    void *f = CreateFiber(0, w1345_exit_fiber, &s);
    if (s.own && f) SwitchToFiber(f);
    return 1;
}

static unsigned __stdcall w1345_crt_worker(void *p)
{
    DWORD fls_idx = (DWORD)(uintptr_t)p;
    FlsSetValue(fls_idx, (void *)(uintptr_t)0x1345u);
    return 0x43;
}

/* Fix 1b: UnhandledExceptionFilter recursion guard on an off-TEB custom stack */
static volatile LONG g_uef_calls = 0;
static LONG WINAPI w1345_recursive_uef(EXCEPTION_POINTERS *ep)
{
    LONG c = InterlockedIncrement(&g_uef_calls);
    if (c > 8) return EXCEPTION_EXECUTE_HANDLER; /* safety net if guard were broken */
    return UnhandledExceptionFilter(ep);
}

static __attribute__((noinline)) void run_uef_on_cur_stack(void *ctx_arg)
{
    EXCEPTION_POINTERS *ep = (EXCEPTION_POINTERS *)ctx_arg;
    /* Verify we really are off-TEB! */
    uintptr_t sp = cur_sp_approx();
    uintptr_t da = 0, sl = 0, sb = 0;
    get_teb_stack(&da, &sl, &sb);
    CHECK(!(sp >= da && sp < sb), "expected off-TEB stack (sp=%p, teb=%p..%p)", (void *)sp, (void *)da, (void *)sb);
    UnhandledExceptionFilter(ep);
}

static __attribute__((noinline)) void call_on_custom_stack(void (*fn)(void *), void *arg, uintptr_t top_sp)
{
    uintptr_t a_fn = (uintptr_t)fn;
    uintptr_t a_arg = (uintptr_t)arg;
    uintptr_t a_sp = top_sp & ~(uintptr_t)15u;
#ifdef _WIN64
    __asm__ __volatile__(
        "pushq %%rbp\n\t"
        "movq %%rsp, %%rbp\n\t"
        "movq %%rdx, %%rsp\n\t"
        "subq $32, %%rsp\n\t"
        "call *%%rax\n\t"
        "movq %%rbp, %%rsp\n\t"
        "popq %%rbp\n\t"
        : "+a"(a_fn), "+c"(a_arg), "+d"(a_sp)
        :
        : "r8", "r9", "r10", "r11", "memory");
#else
    __asm__ __volatile__(
        "pushl %%ebp\n\t"
        "movl %%esp, %%ebp\n\t"
        "movl %%edx, %%esp\n\t"
        "subl $12, %%esp\n\t"
        "pushl %%ecx\n\t"
        "call *%%eax\n\t"
        "movl %%ebp, %%esp\n\t"
        "popl %%ebp\n\t"
        : "+a"(a_fn), "+c"(a_arg), "+d"(a_sp)
        :
        : "memory");
#endif
}

static void test_fix1_arc_raiders(void)
{
    CHECK(setup_x64_seh_stub(), "setup SEH stub");
    DWORD fls_idx = FlsAlloc(w1345_fls_cb);
    CHECK(fls_idx != FLS_OUT_OF_INDEXES, "FlsAlloc failed");

    g_fls_runs = g_fls_sp_ok = g_fls_seh_ok = 0;
    g_tls_detach_runs = g_tls_sp_ok = g_tls_seh_ok = 0;
    g_seh_data_hits = g_seh_exec_hits = 0;
    InterlockedExchange(&g_teardown_armed, 1);

    /* 1a. Normal CreateThread return */
    struct teardown_arg a1 = { fls_idx, 0 };
    HANDLE t1 = CreateThread(NULL, 0, w1345_teardown_worker, &a1, 0, NULL);
    CHECK(t1 != NULL, "CreateThread normal");
    if (t1) {
        CHECK(WaitForSingleObject(t1, 10000) == WAIT_OBJECT_0, "wait normal thread");
        DWORD ec = 0;
        GetExitCodeThread(t1, &ec);
        CHECK(ec == 0x41, "normal thread exit code %#lx want 0x41", (unsigned long)ec);
        CloseHandle(t1);
    }

    /* 1b. ExitThread() path */
    struct teardown_arg a2 = { fls_idx, 1 };
    HANDLE t2 = CreateThread(NULL, 0, w1345_teardown_worker, &a2, 0, NULL);
    CHECK(t2 != NULL, "CreateThread ExitThread");
    if (t2) {
        CHECK(WaitForSingleObject(t2, 10000) == WAIT_OBJECT_0, "wait ExitThread worker");
        DWORD ec = 0;
        GetExitCodeThread(t2, &ec);
        CHECK(ec == 0x42, "ExitThread exit code %#lx want 0x42", (unsigned long)ec);
        CloseHandle(t2);
    }

    /* 1c. _beginthreadex return path */
    HANDLE t3 = (HANDLE)_beginthreadex(NULL, 0, w1345_crt_worker, (void *)(uintptr_t)fls_idx, 0, NULL);
    CHECK(t3 != NULL, "_beginthreadex");
    if (t3) {
        CHECK(WaitForSingleObject(t3, 10000) == WAIT_OBJECT_0, "wait _beginthreadex worker");
        DWORD ec = 0;
        GetExitCodeThread(t3, &ec);
        CHECK(ec == 0x43, "_beginthreadex exit code %#lx want 0x43", (unsigned long)ec);
        CloseHandle(t3);
    }

    InterlockedExchange(&g_teardown_armed, 0);
    FlsFree(fls_idx);

    CHECK(g_fls_runs == 3, "FLS teardown runs=%ld want 3", (long)g_fls_runs);
    CHECK(g_fls_sp_ok == 3, "FLS teardown SP-in-TEB=%ld want 3", (long)g_fls_sp_ok);
    CHECK(g_fls_seh_ok == 3, "FLS teardown SEH-ok=%ld want 3", (long)g_fls_seh_ok);
    CHECK(g_tls_detach_runs == 3, "DLL_THREAD_DETACH runs=%ld want 3", (long)g_tls_detach_runs);
    CHECK(g_tls_sp_ok == 3, "DLL_THREAD_DETACH SP-in-TEB=%ld want 3", (long)g_tls_sp_ok);
    CHECK(g_tls_seh_ok == 3, "DLL_THREAD_DETACH SEH-ok=%ld want 3", (long)g_tls_seh_ok);
    CHECK(g_seh_data_hits == 6, "SEH data AV hits=%ld want 6", (long)g_seh_data_hits);
    CHECK(g_seh_exec_hits == 6, "SEH exec AV hits=%ld want 6", (long)g_seh_exec_hits);

    fls_idx = FlsAlloc(w1345_fiber_fls_cb);
    HANDLE t4 = CreateThread(NULL, 0, w1345_fiber_worker, (void *)(uintptr_t)fls_idx, 0, NULL);
    CHECK(fls_idx != FLS_OUT_OF_INDEXES && t4 != NULL, "CreateThread fiber worker");
    if (t4) {
        CHECK(WaitForSingleObject(t4, 10000) == WAIT_OBJECT_0, "wait fiber worker");
        DWORD ec = 0;
        GetExitCodeThread(t4, &ec);
        CHECK(ec == 0x44, "fiber thread exit code %#lx want 0x44", (unsigned long)ec);
        CloseHandle(t4);
    }
    FlsFree(fls_idx);
    CHECK(g_chain_ok == 1, "FLS callback of a thread that ended on a fiber: stack and handlers ok=%ld want 1", (long)g_chain_ok);

#ifdef _WIN64
    fls_idx = FlsAlloc(w1345_syscall_fls_cb);
    HANDLE t6 = CreateThread(NULL, 0, w1345_syscall_worker, (void *)(uintptr_t)fls_idx, 0, NULL);
    CHECK(fls_idx != FLS_OUT_OF_INDEXES && t6 != NULL, "CreateThread syscall worker");
    if (t6) {
        DWORD ec = 0;
        CHECK(WaitForSingleObject(t6, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t6, &ec) && ec == 0x4A, "syscall worker exit code %#lx want 0x4A", (unsigned long)ec);
        CloseHandle(t6);
    }
    CHECK(g_syscall_cb_bad == 0, "FLS callback after the program's own NtTerminateThread system call: %ld outside the TEB's stack", (long)g_syscall_cb_bad);
    FlsFree(fls_idx);
#endif

    fls_idx = FlsAlloc(w1345_locals_fls_cb);
    g_locals_tls = TlsAlloc();
    for (g_exit_kind = EXIT_OWN_STACK; g_exit_kind < EXIT_KINDS; g_exit_kind++) {
        const DWORD committed = g_exit_kind == EXIT_BY_HAND_GROW ? 0x4000 : 0x10000;
        unsigned char *mem = (unsigned char *)VirtualAlloc(NULL, 0x40000, MEM_RESERVE, PAGE_READWRITE), *top = mem + 0x40000;
        CHECK(mem && VirtualAlloc(top - committed, committed, MEM_COMMIT, PAGE_READWRITE), "VirtualAlloc exit stack");
        if (!mem) break;
        g_exit_stack.top = top;
        g_exit_stack.low = g_exit_stack.limit = top - committed;
        if (g_exit_kind == EXIT_BY_HAND_GROW) {
            CHECK(VirtualAlloc(top - committed - 0x1000, 0x1000, MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD), "VirtualAlloc guard page");
            g_exit_stack.low = mem;
        } else if (g_exit_kind == EXIT_BY_HAND_SMALL || g_exit_kind == EXIT_BY_HAND_SMALL_NO_TEB) {
            memset(top - committed, 0xA5, committed - 0x2000);
            g_exit_stack.low = g_exit_stack.limit = top - 0x2000;
        }
        const LONG teb_ok = g_exit_teb_ok;
        void *veh = g_exit_kind == EXIT_OWN_STACK_END ? AddVectoredExceptionHandler(1, exit_overflow_veh) : NULL;
        HANDLE t5 = CreateThread(NULL, 0, w1345_locals_worker, (void *)(uintptr_t)fls_idx, 0, NULL);
        CHECK(fls_idx != FLS_OUT_OF_INDEXES && g_locals_tls != TLS_OUT_OF_INDEXES && t5 != NULL, "CreateThread locals worker");
        if (t5) {
            DWORD ec = 0;
            CHECK(WaitForSingleObject(t5, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t5, &ec) && ec == 0x45, "locals worker %d exit code %#lx want 0x45", g_exit_kind, (unsigned long)ec);
            CloseHandle(t5);
        }
        if (veh) RemoveVectoredExceptionHandler(veh);
        if (g_exit_kind == EXIT_BY_HAND_SMALL || g_exit_kind == EXIT_BY_HAND_SMALL_NO_TEB) {
            int bad = 0;
            for (unsigned char *p = top - committed; p < top - 0x2000; p++) bad += *p != 0xA5;
            CHECK(!bad, "kind %d: %d bytes below the 8 KiB stack overwritten", g_exit_kind, bad);
        }
        CHECK(g_locals_ok == 2 * (g_exit_kind + 1), "FLS callback and DLL_THREAD_DETACH after ExitThread see the thread's locals: kind %d ok=%ld want %d", g_exit_kind, (long)g_locals_ok, 2 * (g_exit_kind + 1));
        CHECK(g_exit_teb_ok == teb_ok + 1, "FLS callback after ExitThread, stack in the TEB and handlers: kind %d ok=%ld want 1", g_exit_kind, (long)(g_exit_teb_ok - teb_ok));
        VirtualFree(mem, 0, MEM_RELEASE);
        if (g_exit_kind != EXIT_OWN_STACK && g_exit_kind < EXIT_OWN_STACK_LOW) {   /* the stack the callbacks ran on is gone too */
            MEMORY_BASIC_INFORMATION mbi;
            CHECK(VirtualQuery(g_exit_cb_sp, &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_FREE, "kind %d: the callbacks' stack is still there", g_exit_kind);
        }
    }
    TlsFree(g_locals_tls); g_locals_tls = TLS_OUT_OF_INDEXES;
    FlsFree(fls_idx);
    CHECK(g_locals_ok == 2 * EXIT_KINDS, "FLS callback and DLL_THREAD_DETACH after ExitThread see the thread's locals: ok=%ld want %d", (long)g_locals_ok, 2 * EXIT_KINDS);
    CHECK(g_exit_teb_ok == EXIT_KINDS, "FLS callback after ExitThread, stack in the TEB and handlers: ok=%ld want %d", (long)g_exit_teb_ok, EXIT_KINDS);

    /* 1d. Fix 1b: UnhandledExceptionFilter recursion guard on off-TEB custom stack */
    unsigned char *cstack = (unsigned char *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(cstack != NULL, "VirtualAlloc custom stack");
    if (cstack) {
        EXCEPTION_RECORD rec;
        CONTEXT ctx;
        memset(&rec, 0, sizeof rec);
        memset(&ctx, 0, sizeof ctx);
        rec.ExceptionCode = STATUS_ACCESS_VIOLATION;
        EXCEPTION_POINTERS ep = { &rec, &ctx };
        g_uef_calls = 0;
        LPTOP_LEVEL_EXCEPTION_FILTER prev = SetUnhandledExceptionFilter(w1345_recursive_uef);
        call_on_custom_stack(run_uef_on_cur_stack, &ep, (uintptr_t)(cstack + 65536 - 64));
        SetUnhandledExceptionFilter(prev);
        CHECK(g_uef_calls >= 1 && g_uef_calls <= 2,
              "off-TEB UEF recursion depth=%ld want 1..2 (must not recurse infinitely)", (long)g_uef_calls);
        VirtualFree(cstack, 0, MEM_RELEASE);
    }
}

/* ================================================================== Fix 2: Age of Empires III: DE */

static volatile uintptr_t g_sink;

/* Recurse in small chunks (512 B) until cur_sp is within [limit + 128, limit + 640], then run
 * VM/heap operations that take mem_lock and cross TEB->StackLimit into PAGE_GUARD. */
static __attribute__((noinline)) void perch_and_stress_vm(uintptr_t target_limit, HANDLE priv_heap, int iter)
{
    volatile unsigned char pad[384];
    pad[0] = (unsigned char)iter;
    pad[sizeof(pad) - 1] = (unsigned char)(iter ^ 0x5A);
    g_sink = (uintptr_t)&pad[0];

    uintptr_t sp = (uintptr_t)&pad[0];
    if (sp > target_limit + 640u) {
        perch_and_stress_vm(target_limit, priv_heap, iter);
        return;
    }

    /* We are now perched ~256..640 bytes above TEB->StackLimit (immediately above PAGE_GUARD). */
    void *va = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(va != NULL, "iter %d VirtualAlloc near StackLimit failed err=%lu", iter, (unsigned long)GetLastError());
    if (va) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(va, 4096, PAGE_READONLY, &oldp) && oldp == PAGE_READWRITE,
              "iter %d VirtualProtect near StackLimit failed err=%lu", iter, (unsigned long)GetLastError());
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof mbi);
        CHECK(VirtualQuery(va, &mbi, sizeof mbi) == sizeof mbi && mbi.Protect == PAGE_READONLY,
              "iter %d VirtualQuery near StackLimit failed", iter);
        CHECK(VirtualFree(va, 4096, MEM_DECOMMIT),
              "iter %d VirtualFree(MEM_DECOMMIT) near StackLimit failed err=%lu", iter, (unsigned long)GetLastError());
        CHECK(VirtualFree(va, 0, MEM_RELEASE),
              "iter %d VirtualFree(MEM_RELEASE) near StackLimit failed err=%lu", iter, (unsigned long)GetLastError());
    }

    /* Large private-heap allocation + HeapFree (exact AoE3DE HeapFree -> tt_virtual_free path!) */
    void *big = HeapAlloc(priv_heap, 0, 512 * 1024);
    CHECK(big != NULL, "iter %d HeapAlloc(512K) near StackLimit failed", iter);
    if (big) {
        memset(big, 0xA5, 4096);
        CHECK(HeapFree(priv_heap, 0, big),
              "iter %d HeapFree(512K) near StackLimit failed err=%lu", iter, (unsigned long)GetLastError());
    }

    g_sink ^= pad[0] ^ pad[sizeof(pad) - 1];
}

static DWORD WINAPI w1345_aoe3_worker(void *arg)
{
    (void)arg;
    uintptr_t da = 0, sl0 = 0, sb = 0;
    get_teb_stack(&da, &sl0, &sb);
    CHECK(da && sl0 && sb && da < sl0 && sl0 < sb,
          "initial TEB stack bounds invalid da=%p sl=%p sb=%p", (void *)da, (void *)sl0, (void *)sb);

    HANDLE priv_heap = HeapCreate(0, 0, 0);
    CHECK(priv_heap != NULL, "HeapCreate failed");
    if (!priv_heap) return 1;

    /* Run 4 successive rounds, re-perching right above the current TEB->StackLimit each round. */
    for (int iter = 0; iter < 4; iter++) {
        uintptr_t da_i = 0, sl_i = 0, sb_i = 0;
        get_teb_stack(&da_i, &sl_i, &sb_i);
#ifdef _WIN64
        /* On x64 t->win_stack, the page immediately below StackLimit must be PAGE_GUARD before each round. */
        MEMORY_BASIC_INFORMATION gmbi;
        memset(&gmbi, 0, sizeof gmbi);
        if (VirtualQuery((void *)(sl_i - 0x1000u), &gmbi, sizeof gmbi) == sizeof gmbi) {
            CHECK(gmbi.State == MEM_COMMIT && (gmbi.Protect & PAGE_GUARD) != 0,
                  "iter %d pre-guard at %p: state=%#lx prot=%#lx",
                  iter, (void *)(sl_i - 0x1000u), (unsigned long)gmbi.State, (unsigned long)gmbi.Protect);
        }
#endif
        if (sl_i > da_i + 0x20000u)
            perch_and_stress_vm(sl_i, priv_heap, iter);
        else
            perch_and_stress_vm(cur_sp_approx() - 2048u, priv_heap, iter);
    }

    uintptr_t da1 = 0, sl1 = 0, sb1 = 0;
    get_teb_stack(&da1, &sl1, &sb1);
    CHECK(da1 == da && sb1 == sb, "TEB DeallocationStack/StackBase drifted");
#ifdef _WIN64
    CHECK(sl1 < sl0, "x64 t->win_stack did not grow downward (sl0=%p sl1=%p)", (void *)sl0, (void *)sl1);

    /* Verify regions[] / VirtualQuery consistency across the grown stack:
     *  - [sl1, sb1): MEM_COMMIT, PAGE_READWRITE (no stale PAGE_GUARD!)
     *  - [sl1 - 0x3000, sl1): MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD (Windows 11 26100: three pages on x64)
     *  - [sl1 - 0x4000, sl1 - 0x3000): MEM_RESERVE (if >= da1)
     */
    for (uintptr_t p = sl1; p < sb1; p += 0x1000u) {
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof mbi);
        SIZE_T q = VirtualQuery((void *)p, &mbi, sizeof mbi);
        CHECK(q == sizeof mbi && mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READWRITE,
              "committed stack page %p: state=%#lx prot=%#lx want COMMIT/RW",
              (void *)p, (unsigned long)mbi.State, (unsigned long)mbi.Protect);
        if (q != sizeof mbi || mbi.State != MEM_COMMIT || mbi.Protect != PAGE_READWRITE) break;
    }
    for (uintptr_t below = 0x1000u; below <= 0x3000u && sl1 >= da1 + below; below += 0x1000u) {
        MEMORY_BASIC_INFORMATION gmbi;
        memset(&gmbi, 0, sizeof gmbi);
        SIZE_T q = VirtualQuery((void *)(sl1 - below), &gmbi, sizeof gmbi);
        CHECK(q == sizeof gmbi && gmbi.State == MEM_COMMIT && gmbi.Protect == (PAGE_READWRITE | PAGE_GUARD),
              "guard page %p: state=%#lx prot=%#lx want COMMIT/RW|GUARD",
              (void *)(sl1 - below), (unsigned long)gmbi.State, (unsigned long)gmbi.Protect);
    }
    if (sl1 >= da1 + 0x4000u) {
        MEMORY_BASIC_INFORMATION rmbi;
        memset(&rmbi, 0, sizeof rmbi);
        SIZE_T q = VirtualQuery((void *)(sl1 - 0x4000u), &rmbi, sizeof rmbi);
        CHECK(q == sizeof rmbi && rmbi.State == MEM_RESERVE,
              "reserved page %p below guard: state=%#lx want RESERVE",
              (void *)(sl1 - 0x4000u), (unsigned long)rmbi.State);
    }
#endif

    HeapDestroy(priv_heap);
    return 0;
}

static void test_fix2_aoe3_winstack_memlock(void)
{
    HANDLE th = CreateThread(NULL, 0, w1345_aoe3_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread AoE3 worker");
    if (th) {
        CHECK(WaitForSingleObject(th, 15000) == WAIT_OBJECT_0, "wait AoE3 worker");
        DWORD ec = 99;
        GetExitCodeThread(th, &ec);
        CHECK(ec == 0, "AoE3 worker exit code %lu want 0", (unsigned long)ec);
        CloseHandle(th);
    }
}

static void test_fix2_child_debug2(void)
{
    char self[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, self, sizeof self);
    CHECK(n > 0 && n < sizeof self, "GetModuleFileNameA failed");
    if (!n) return;

    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof cmd, "\"%s\" --child-debug2", self);

    /* Redirect child stderr to NUL so TITANIA_DEBUG=2 trace lines don't flood test output. */
    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof sa;
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;
    HANDLE hnul = CreateFileA("NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    if (hnul != INVALID_HANDLE_VALUE) {
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
        si.hStdError = hnul;
    }

    char prev_dbg[32];
    DWORD had_dbg = GetEnvironmentVariableA("TITANIA_DEBUG", prev_dbg, sizeof prev_dbg);
    SetEnvironmentVariableA("TITANIA_DEBUG", "2");

    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, hnul != INVALID_HANDLE_VALUE, 0, NULL, NULL, &si, &pi);

    if (had_dbg > 0 && had_dbg < sizeof prev_dbg) SetEnvironmentVariableA("TITANIA_DEBUG", prev_dbg);
    else SetEnvironmentVariableA("TITANIA_DEBUG", NULL);

    if (hnul != INVALID_HANDLE_VALUE) CloseHandle(hnul);
    CHECK(ok, "CreateProcessA --child-debug2 failed err=%lu", (unsigned long)GetLastError());
    if (ok) {
        CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0, "wait --child-debug2");
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "--child-debug2 (TITANIA_DEBUG=2) exit code %lu want 0", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

/* ================================================================== Addendum Siblings (#289) */

/* Sibling 1: fault_frame_writable probing top-down across PAGE_GUARD on AV right above StackLimit */
static __attribute__((noinline)) void perch_and_fault_seh(uintptr_t target_limit, int depth)
{
    volatile unsigned char pad[384];
    pad[0] = (unsigned char)depth;
    pad[sizeof(pad) - 1] = (unsigned char)(depth ^ 0x33);
    uintptr_t sp = (uintptr_t)&pad[0];
    if (sp > target_limit + 512u && depth < 64) {
        perch_and_fault_seh(target_limit, depth + 1);
        return;
    }
    /* Trigger both data AV and exec AV while RSP is perched right above PAGE_GUARD so
     * fault_frame (~3.5 KiB on x64) spans across PAGE_GUARD into MEM_RESERVE below it. */
    CHECK(trigger_seh_pair(), "SEH AV perched right above PAGE_GUARD failed");
    g_sink ^= pad[0] ^ pad[sizeof(pad) - 1];
}

static DWORD WINAPI w1345_fault_frame_worker(void *arg)
{
    (void)arg;
    uintptr_t da = 0, sl = 0, sb = 0;
    get_teb_stack(&da, &sl, &sb);
    if (sl > da + 0x20000u)
        perch_and_fault_seh(sl, 0);
    else
        CHECK(trigger_seh_pair(), "SEH AV on i386 worker failed");
    return 0;
}

/* Sibling 3: CreateThread(NULL, 0x100000, ...) must keep bottom MEM_RESERVE + PAGE_GUARD */
static DWORD WINAPI w1345_full_commit_worker(void *arg)
{
    (void)arg;
    uintptr_t da = 0, sl = 0, sb = 0;
    get_teb_stack(&da, &sl, &sb);
    CHECK(da && sl && sb && da < sl && sl < sb, "full-commit TEB bounds invalid");
    const uintptr_t guard = sizeof(void *) == 8 ? 0x3000u : 0x2000u;   /* (Windows 11 26100: three pages on x64, two on x86) */
    CHECK(sl >= da + guard + 0x1000u, "full-commit stack missing the pages below StackLimit (da=%p sl=%p)", (void *)da, (void *)sl);
    if (sl >= da + guard + 0x1000u) {
        MEMORY_BASIC_INFORMATION gmbi, rmbi;
        memset(&gmbi, 0, sizeof gmbi);
        memset(&rmbi, 0, sizeof rmbi);
        for (uintptr_t below = 0x1000u; below <= guard; below += 0x1000u)
            CHECK(VirtualQuery((void *)(sl - below), &gmbi, sizeof gmbi) == sizeof gmbi &&
                  gmbi.State == MEM_COMMIT && (gmbi.Protect & PAGE_GUARD) != 0,
                  "full-commit stack missing PAGE_GUARD at %p (state=%#lx prot=%#lx)",
                  (void *)(sl - below), (unsigned long)gmbi.State, (unsigned long)gmbi.Protect);
        CHECK(VirtualQuery((void *)(sl - guard - 0x1000u), &rmbi, sizeof rmbi) == sizeof rmbi &&
              rmbi.State == MEM_RESERVE,
              "full-commit stack missing bottom MEM_RESERVE at %p (state=%#lx)",
              (void *)(sl - guard - 0x1000u), (unsigned long)rmbi.State);
    }
    return 0;
}

/* Sibling 4: t->stack_limit stays synced after >48 KiB growth (verify via GetThreadContext + HeapValidate) */
struct grow_sync_arg {
    HANDLE ready_ev;
    HANDLE go_ev;
    uintptr_t deep_sp;
    uintptr_t deep_sl;
};

static __attribute__((noinline)) void grow_stack_deep(struct grow_sync_arg *a, uintptr_t stop_at, int depth)
{
    volatile unsigned char buf[2048];
    buf[0] = (unsigned char)depth;
    buf[sizeof(buf) - 1] = (unsigned char)(depth + 1);
    uintptr_t sp = (uintptr_t)&buf[0];
    if (sp > stop_at && depth < 40) {
        grow_stack_deep(a, stop_at, depth + 1);
        return;
    }
    uintptr_t da = 0, sl = 0, sb = 0;
    get_teb_stack(&da, &sl, &sb);
    a->deep_sp = sp;
    a->deep_sl = sl;
    /* HeapValidate on a stack pointer must safely return FALSE without crashing. */
    CHECK(!HeapValidate(GetProcessHeap(), 0, (void *)sp), "HeapValidate on grown stack ptr unexpectedly TRUE");
    SetEvent(a->ready_ev);
    WaitForSingleObject(a->go_ev, 10000);
    g_sink ^= buf[0] ^ buf[sizeof(buf) - 1];
}

static DWORD WINAPI w1345_grow_sync_worker(void *p)
{
    struct grow_sync_arg *a = (struct grow_sync_arg *)p;
    uintptr_t sp0 = cur_sp_approx();
    grow_stack_deep(a, sp0 > 64 * 1024 ? sp0 - 64 * 1024 : sp0, 0);
    return 0;
}

/* Sibling 2a: last-thread DLL_PROCESS_DETACH runs on t->win_stack */
static DWORD WINAPI w1345_last_thread_worker(void *arg)
{
    (void)arg;
    Sleep(30);
    return 0;
}

/* Review #2: win_stack_restore_teb queries real grown StackLimit after TEB stack bounds were overwritten */
static __attribute__((noinline)) void grow_then_clobber_teb(uintptr_t stop_at, int depth)
{
    volatile unsigned char buf[2048];
    buf[0] = (unsigned char)depth;
    buf[sizeof(buf) - 1] = (unsigned char)(depth ^ 0x77);
    if ((uintptr_t)&buf[0] > stop_at && depth < 32) {
        grow_then_clobber_teb(stop_at, depth + 1);
        return;
    }
    uintptr_t da = 0, sl = 0, sb = 0;
    get_teb_stack(&da, &sl, &sb);
    g_fls_expect_limit = sl;
#ifdef _WIN64
    /* Clobber TEB->StackLimit to an out-of-range value above sb so win_stack_restore_teb() must
     * query the true grown StackLimit downward from sb instead of resetting to sb - 8 KiB. */
    uintptr_t bogus = sb + 0x1000u;
    __asm__ __volatile__("movq %0, %%gs:0x10" : : "r"(bogus) : "memory");
#endif
    ExitThread(0);
}

static DWORD WINAPI w1345_restore_limit_worker(void *arg)
{
    DWORD fls_idx = (DWORD)(uintptr_t)arg;
    FlsSetValue(fls_idx, (void *)(uintptr_t)0x1346u);
    uintptr_t sp0 = cur_sp_approx();
    grow_then_clobber_teb(sp0 > 32 * 1024 ? sp0 - 32 * 1024 : sp0, 0);
    return 0;
}

/* Review #4: off-TEB UEF clears stale prev_frame when called at a higher frame (here >= prev_frame) */
static volatile LONG g_uef_offteb_step = 0;
static LONG WINAPI w1345_step_uef(EXCEPTION_POINTERS *ep)
{
    (void)ep;
    InterlockedIncrement(&g_uef_offteb_step);
    return EXCEPTION_EXECUTE_HANDLER;
}

static __attribute__((noinline)) void call_uef_deep(EXCEPTION_POINTERS *ep, int depth)
{
    volatile unsigned char pad[512];
    pad[0] = (unsigned char)depth;
    if (depth > 0) { call_uef_deep(ep, depth - 1); return; }
    UnhandledExceptionFilter(ep);
    g_sink ^= pad[0];
}

static __attribute__((noinline)) void run_uef_shallow_after_deep(void *ctx_arg)
{
    EXCEPTION_POINTERS *ep = (EXCEPTION_POINTERS *)ctx_arg;
    call_uef_deep(ep, 4);
    /* Shallower frame on the same off-TEB stack: must invoke filter and clear guard cleanly */
    UnhandledExceptionFilter(ep);
    call_uef_deep(ep, 4);
}

static void test_siblings_w1345(void)
{
    /* Sibling 1: top-down fault_frame_writable across PAGE_GUARD */
    HANDLE tf = CreateThread(NULL, 0, w1345_fault_frame_worker, NULL, 0, NULL);
    CHECK(tf != NULL, "CreateThread fault_frame worker");
    if (tf) {
        CHECK(WaitForSingleObject(tf, 10000) == WAIT_OBJECT_0, "wait fault_frame worker");
        CloseHandle(tf);
    }

    /* Sibling 3: CreateThread with commit == 1 MiB */
    HANDLE tc = CreateThread(NULL, 0x100000, w1345_full_commit_worker, NULL, 0, NULL);
    CHECK(tc != NULL, "CreateThread full-commit worker");
    if (tc) {
        CHECK(WaitForSingleObject(tc, 10000) == WAIT_OBJECT_0, "wait full-commit worker");
        CloseHandle(tc);
    }

    /* Sibling 4: t->stack_limit synced after >48 KiB stack growth */
    struct grow_sync_arg ga;
    memset(&ga, 0, sizeof ga);
    ga.ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    ga.go_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE tg = CreateThread(NULL, 0, w1345_grow_sync_worker, &ga, 0, NULL);
    CHECK(tg != NULL, "CreateThread grow_sync worker");
    if (tg) {
        CHECK(WaitForSingleObject(ga.ready_ev, 10000) == WAIT_OBJECT_0, "wait grow_sync ready");
        CHECK(SuspendThread(tg) != (DWORD)-1, "SuspendThread on grown win_stack");
        CONTEXT ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.ContextFlags = CONTEXT_CONTROL;
        CHECK(GetThreadContext(tg, &ctx), "GetThreadContext on grown win_stack");
#ifdef _WIN64
        CHECK((uintptr_t)ctx.Rsp >= ga.deep_sl && (uintptr_t)ctx.Rsp <= ga.deep_sp + 0x2000u,
              "GetThreadContext Rsp=%p outside grown stack (deep_sl=%p deep_sp=%p)",
              (void *)(uintptr_t)ctx.Rsp, (void *)ga.deep_sl, (void *)ga.deep_sp);
#endif
        CHECK(ResumeThread(tg) != (DWORD)-1, "ResumeThread on grown win_stack");
        SetEvent(ga.go_ev);
        CHECK(WaitForSingleObject(tg, 10000) == WAIT_OBJECT_0, "wait grow_sync worker");
        CloseHandle(tg);
    }
    if (ga.ready_ev) CloseHandle(ga.ready_ev);
    if (ga.go_ev) CloseHandle(ga.go_ev);

    /* Sibling 2a: last-thread DLL_PROCESS_DETACH SEH in child process */
    char self[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, self, sizeof self);
    if (n > 0 && n < sizeof self) {
        char cmd[MAX_PATH + 64];
        snprintf(cmd, sizeof cmd, "\"%s\" --child-last-thread", self);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        memset(&pi, 0, sizeof pi);
        si.cb = sizeof si;
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcessA --child-last-thread failed err=%lu", (unsigned long)GetLastError());
        if (ok) {
            CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "wait --child-last-thread");
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 0, "--child-last-thread exit code %lu want 0", (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    /* Review #2: win_stack_restore_teb preserves grown StackLimit on teardown */
    DWORD fls_r = FlsAlloc(w1345_fls_cb);
    CHECK(fls_r != FLS_OUT_OF_INDEXES, "FlsAlloc restore_limit");
    if (fls_r != FLS_OUT_OF_INDEXES) {
        g_fls_restore_ok = 0;
        g_fls_expect_limit = 0;
        HANDLE tr = CreateThread(NULL, 0, w1345_restore_limit_worker, (void *)(uintptr_t)fls_r, 0, NULL);
        CHECK(tr != NULL, "CreateThread restore_limit worker");
        if (tr) {
            CHECK(WaitForSingleObject(tr, 10000) == WAIT_OBJECT_0, "wait restore_limit worker");
            CloseHandle(tr);
        }
        FlsFree(fls_r);
        CHECK(g_fls_restore_ok == 1, "win_stack_restore_teb real grown StackLimit check=%ld want 1", (long)g_fls_restore_ok);
    }

    /* Review #4: symmetric off-TEB distance clears guard cleanly across deep/shallow/deep calls */
    unsigned char *cstack2 = (unsigned char *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (cstack2) {
        EXCEPTION_RECORD rec;
        CONTEXT ctx;
        memset(&rec, 0, sizeof rec);
        memset(&ctx, 0, sizeof ctx);
        rec.ExceptionCode = STATUS_ACCESS_VIOLATION;
        EXCEPTION_POINTERS ep = { &rec, &ctx };
        g_uef_offteb_step = 0;
        LPTOP_LEVEL_EXCEPTION_FILTER prev = SetUnhandledExceptionFilter(w1345_step_uef);
        call_on_custom_stack(run_uef_shallow_after_deep, &ep, (uintptr_t)(cstack2 + 65536 - 64));
        SetUnhandledExceptionFilter(prev);
        CHECK(g_uef_offteb_step == 3, "off-TEB deep/shallow/deep UEF calls=%ld want 3", (long)g_uef_offteb_step);
        VirtualFree(cstack2, 0, MEM_RELEASE);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-debug2") == 0) {
        test_fix2_aoe3_winstack_memlock();
        return g_fail ? 1 : 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--exit-acts") == 0) {   /* (by hand: this part alone) */
        test_exit_callback_acts();
        return g_fail ? 1 : 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--child-last-thread") == 0) {
        if (!setup_x64_seh_stub()) return 2;
        InterlockedExchange(&g_proc_detach_check, 1);
        HANDLE w = CreateThread(NULL, 0, w1345_last_thread_worker, NULL, 0, NULL);
        if (!w) return 3;
        CloseHandle(w);
        ExitThread(0); /* main thread exits first; worker thread runs drop_live -> DLL_PROCESS_DETACH */
    }

    test_fix1_arc_raiders();
    test_exit_callback_acts();
    test_fix2_aoe3_winstack_memlock();
    test_fix2_child_debug2();
    test_siblings_w1345();

    if (g_fail) {
        printf("WAVE_1345_WINSTACK_LIVEGAME_REGRESSIONS FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1345_WINSTACK_LIVEGAME_REGRESSIONS OK\n");
    return 0;
}
