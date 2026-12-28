/* CreateProcess, process handles and job objects. The test starts itself as the child. */
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <malloc.h>
#include "test_hooks.h"
#include "parts.h"
#include "linux_id.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static WCHAR self[MAX_PATH];

static void out(const char *s) { DWORD n; WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, lstrlenA(s), &n, NULL); }
static DWORD WINAPI chatter(void *p) { (void)p; for (;;) { out("W"); Sleep(2); } }
static DWORD WINAPI fill_stderr(void *p) { (void)p; static char b[4096]; DWORD n; memset(b, 'e', sizeof b); for (;;) WriteFile(GetStdHandle(STD_ERROR_HANDLE), b, sizeof b, &n, NULL); }
static DWORD WINAPI late_worker(void *p) { (void)p; Sleep(300); out("[worker done]"); return 42; }
static HANDLE main_handle;
static DWORD WINAPI main_killer(void *p) { (void)p; Sleep(50); if (!TerminateThread(main_handle, 3)) return 97; Sleep(200); out("[killer done]"); return 43; }

static volatile LONG rg_count, rg_stop, rg_started;
static DWORD WINAPI fs_opener(void *p) { (void)p; while (!rg_stop) { FILE *f = fopen("NUL", "w"); if (f) fclose(f); InterlockedIncrement(&rg_count); } return 0; }
static DWORD WINAPI fs_watchdog(void *p) { (void)p; Sleep(20000); TerminateProcess(GetCurrentProcess(), 3); return 0; }
/* the test hook for no-suspend regions (TITANIA_TEST_HOOKS=1): op 0 keeps the caller inside one for arg ms */
static LONG (WINAPI *p_region)(int op, DWORD arg);
static volatile LONG rg_ctx_in;
static DWORD WINAPI rg_ctx_fn(void *p) { (void)p; rg_ctx_in = 1; LONG r = p_region(0, 1000); return r == 0 ? 61 : 62; }
static void rg_ctx_alt(void) { ExitThread(63); }
/* where rgnctx 4 sends the thread: the OR of the general registers it was given (all 0), then on to rg_ctx_alt */
volatile ULONG_PTR rg_ctx_or = 1; void *volatile rg_ctx_alt_p = (void *)rg_ctx_alt;
void rg_ctx_zero(void);
#ifdef _WIN64
__asm__(".text\n.globl rg_ctx_zero\nrg_ctx_zero:\n    or %rcx,%rax\n    or %rdx,%rax\n    or %rbx,%rax\n    or %rbp,%rax\n"
        "    or %rsi,%rax\n    or %rdi,%rax\n    or %r8,%rax\n    or %r9,%rax\n    or %r10,%rax\n    or %r11,%rax\n"
        "    or %r12,%rax\n    or %r13,%rax\n    or %r14,%rax\n    or %r15,%rax\n    mov %rax,rg_ctx_or(%rip)\n"
        "    jmp *rg_ctx_alt_p(%rip)\n");
#else
__asm__(".text\n.globl _rg_ctx_zero\n_rg_ctx_zero:\n    or %ecx,%eax\n    or %edx,%eax\n    or %ebx,%eax\n    or %ebp,%eax\n"
        "    or %esi,%eax\n    or %edi,%eax\n    mov %eax,_rg_ctx_or\n    jmp *_rg_ctx_alt_p\n");
#endif
/* pectx: a thread stopped inside a call into Titania (a wait). pe_wait_call waits on its argument with a known
 * nonvolatile register and records its stack pointer at the call: GetThreadContext must show the return point
 * pe_wait_ret with that stack pointer and register (the program's last frame, not Titania's). */
volatile ULONG_PTR pe_sp, pe_bx_after, pe_alt_bx, pe_alt_sp;
volatile LONG pe_alt_ran, pe_in, pe_steps, pe_step_other;
void *volatile pe_step_addr;
void pe_wait_call(HANDLE h);
void pe_wait_ret(void);
void pe_alt_entry(void);
static void pe_alt(void) { pe_alt_ran = 1; ExitThread(63); }
void *volatile pe_alt_p = (void *)pe_alt;
#ifdef _WIN64
__asm__(".text\n.globl pe_wait_call\n.def pe_wait_call; .scl 2; .type 32; .endef\n.seh_proc pe_wait_call\npe_wait_call:\n"
        "    pushq %rbx\n    .seh_pushreg %rbx\n    subq $32, %rsp\n    .seh_stackalloc 32\n    .seh_endprologue\n"
        "    movabsq $0x1122334455667788, %rbx\n    movq %rsp, pe_sp(%rip)\n    movl $-1, %edx\n"
        "    call *__imp_WaitForSingleObject(%rip)\n"
        ".globl pe_wait_ret\npe_wait_ret:\n    nop\n    movq %rbx, pe_bx_after(%rip)\n"
        "    addq $32, %rsp\n    popq %rbx\n    ret\n    .seh_endproc\n"
        ".globl pe_alt_entry\npe_alt_entry:\n    movq %rbx, pe_alt_bx(%rip)\n    movq %rsp, pe_alt_sp(%rip)\n"
        "    andq $-16, %rsp\n    subq $32, %rsp\n    call *pe_alt_p(%rip)\n    int3\n");
#define PE_PC Rip
#define PE_SP Rsp
#define PE_BX Rbx
#define PE_MAGIC 0x1122334455667788ull
#else
__asm__(".text\n.globl _pe_wait_call\n_pe_wait_call:\n"
        "    pushl %ebx\n    movl 8(%esp), %eax\n    movl $0x11223344, %ebx\n    movl %esp, _pe_sp\n"
        "    pushl $-1\n    pushl %eax\n    call *__imp__WaitForSingleObject@8\n"
        ".globl _pe_wait_ret\n_pe_wait_ret:\n    nop\n    movl %ebx, _pe_bx_after\n    popl %ebx\n    ret\n"
        ".globl _pe_alt_entry\n_pe_alt_entry:\n    movl %ebx, _pe_alt_bx\n    movl %esp, _pe_alt_sp\n"
        "    andl $-16, %esp\n    call *_pe_alt_p\n    int3\n");
#define PE_PC Eip
#define PE_SP Esp
#define PE_BX Ebx
#define PE_MAGIC 0x11223344u
#endif
static DWORD WINAPI pe_waiter(void *h) { pe_in = 1; pe_wait_call(h); return 61; }
static DWORD WINAPI pe_sleeper(void *p) { (void)p; volatile int local = 0; pe_sp = (ULONG_PTR)&local; pe_in = 1; Sleep(800); return 61 + local; }
static DWORD WINAPI pe_spinner(void *p) { (void)p; pe_in = 1; while (!pe_alt_ran) pe_steps++; return 61; }
static LONG WINAPI pe_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != (DWORD)pe_step_other) return EXCEPTION_CONTINUE_SEARCH;
    pe_steps++;
    pe_step_addr = ep->ExceptionRecord->ExceptionAddress;
    ep->ContextRecord->EFlags &= ~0x100u;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static BOOL pe_in_exe(ULONG_PTR pc)
{
    MEMORY_BASIC_INFORMATION mbi;
    return VirtualQuery((void *)pc, &mbi, sizeof mbi) && mbi.AllocationBase == (void *)GetModuleHandleW(NULL);
}
#ifdef _WIN64
/* the function of the exe that holds pc, by its unwind table */
static ULONG_PTR pe_func(ULONG_PTR pc) { DWORD64 base = 0; RUNTIME_FUNCTION *f = RtlLookupFunctionEntry(pc, &base, NULL); return f ? (ULONG_PTR)(base + f->BeginAddress) : 0; }
#endif
/* pectx 6: a call into Titania that overwrites xmm6-15 in host code (the test hook op 50; x64: they are nonvolatile and
 * GetThreadContext must show the program's values) and returns 64 bits (i386: edx:eax survives a Set). 7: a Set on an
 * alertable wait, then one inside an APC that runs in it: both apply. 8: two threads pass two fibers between them while
 * they are suspended over and over: a stop inside SwitchToFiber shows the host context (the walk ends there; the
 * program's frame may be on the stack it leaves), so no Set is pending on a fiber's stack; sets: information only.
 * 9: more Sets pending than records. */
volatile ULONG_PTR pe_bx_outer;
volatile ULONGLONG pe_res;
volatile LONG pe_in2, pe_stop, pe_jobs, pe_migr;
DWORD pe_tls;
LONGLONG (WINAPI *volatile pe_region64_p)(int op, DWORD arg);
__attribute__((aligned(16))) ULONGLONG pe_xmm_want[20], pe_xmm_got[20];
void pe_xmm_call(void);
void pe_xmm_ret(void);
void pe_wait_call_ex(HANDLE h);
void pe_wait_ret_ex(void);
void pe_fsw(void *fiber);
void pe_fsw_ret(void);
#ifdef _WIN64
__asm__(".text\n.globl pe_xmm_call\npe_xmm_call:\n    subq $200, %rsp\n"
        "    movdqu %xmm6, 32(%rsp)\n    movdqu %xmm7, 48(%rsp)\n    movdqu %xmm8, 64(%rsp)\n    movdqu %xmm9, 80(%rsp)\n    movdqu %xmm10, 96(%rsp)\n    movdqu %xmm11, 112(%rsp)\n    movdqu %xmm12, 128(%rsp)\n    movdqu %xmm13, 144(%rsp)\n    movdqu %xmm14, 160(%rsp)\n    movdqu %xmm15, 176(%rsp)\n" "    movdqu pe_xmm_want+0(%rip), %xmm6\n    movdqu pe_xmm_want+16(%rip), %xmm7\n    movdqu pe_xmm_want+32(%rip), %xmm8\n    movdqu pe_xmm_want+48(%rip), %xmm9\n    movdqu pe_xmm_want+64(%rip), %xmm10\n    movdqu pe_xmm_want+80(%rip), %xmm11\n    movdqu pe_xmm_want+96(%rip), %xmm12\n    movdqu pe_xmm_want+112(%rip), %xmm13\n    movdqu pe_xmm_want+128(%rip), %xmm14\n    movdqu pe_xmm_want+144(%rip), %xmm15\n"
        "    movl $50, %ecx\n    movl $800, %edx\n    call *pe_region64_p(%rip)\n"
        ".globl pe_xmm_ret\npe_xmm_ret:\n    movq %rax, pe_res(%rip)\n"
        "    movdqu %xmm6, pe_xmm_got+0(%rip)\n    movdqu %xmm7, pe_xmm_got+16(%rip)\n    movdqu %xmm8, pe_xmm_got+32(%rip)\n    movdqu %xmm9, pe_xmm_got+48(%rip)\n    movdqu %xmm10, pe_xmm_got+64(%rip)\n    movdqu %xmm11, pe_xmm_got+80(%rip)\n    movdqu %xmm12, pe_xmm_got+96(%rip)\n    movdqu %xmm13, pe_xmm_got+112(%rip)\n    movdqu %xmm14, pe_xmm_got+128(%rip)\n    movdqu %xmm15, pe_xmm_got+144(%rip)\n" "    movdqu 32(%rsp), %xmm6\n    movdqu 48(%rsp), %xmm7\n    movdqu 64(%rsp), %xmm8\n    movdqu 80(%rsp), %xmm9\n    movdqu 96(%rsp), %xmm10\n    movdqu 112(%rsp), %xmm11\n    movdqu 128(%rsp), %xmm12\n    movdqu 144(%rsp), %xmm13\n    movdqu 160(%rsp), %xmm14\n    movdqu 176(%rsp), %xmm15\n"
        "    addq $200, %rsp\n    ret\n"
        ".globl pe_wait_call_ex\npe_wait_call_ex:\n    pushq %rbx\n    subq $32, %rsp\n"
        "    movabsq $0x1122334455667788, %rbx\n    movl $-1, %edx\n    movl $1, %r8d\n"
        "    call *__imp_WaitForSingleObjectEx(%rip)\n"
        ".globl pe_wait_ret_ex\npe_wait_ret_ex:\n    nop\n    movq %rbx, pe_bx_outer(%rip)\n    addq $32, %rsp\n    popq %rbx\n    ret\n"
        ".globl pe_fsw\npe_fsw:\n    subq $40, %rsp\n    call *__imp_SwitchToFiber(%rip)\n"
        ".globl pe_fsw_ret\npe_fsw_ret:\n    addq $40, %rsp\n    ret\n");
#define PE_CX Rcx
#else
__asm__(".text\n.globl _pe_xmm_call\n_pe_xmm_call:\n    pushl $800\n    pushl $50\n    call *_pe_region64_p\n"
        ".globl _pe_xmm_ret\n_pe_xmm_ret:\n    movl %eax, _pe_res\n    movl %edx, _pe_res+4\n    ret\n"
        ".globl _pe_wait_call_ex\n_pe_wait_call_ex:\n    pushl %ebx\n    movl 8(%esp), %eax\n    movl $0x11223344, %ebx\n"
        "    pushl $1\n    pushl $-1\n    pushl %eax\n    call *__imp__WaitForSingleObjectEx@12\n"
        ".globl _pe_wait_ret_ex\n_pe_wait_ret_ex:\n    nop\n    movl %ebx, _pe_bx_outer\n    popl %ebx\n    ret\n"
        ".globl _pe_fsw\n_pe_fsw:\n    pushl 4(%esp)\n    call *__imp__SwitchToFiber@4\n"
        ".globl _pe_fsw_ret\n_pe_fsw_ret:\n    ret\n");
#define PE_CX Ecx
#endif
static DWORD WINAPI pe_xmm_thread(void *p) { (void)p; pe_in = 1; pe_xmm_call(); return 61; }
static DWORD WINAPI pe_waiter_ex(void *h) { pe_in = 1; pe_wait_call_ex(h); return 61; }
static void WINAPI pe_apc(ULONG_PTR h) { pe_in2 = 1; pe_wait_call((HANDLE)h); }
static void *pe_jobf[2];
static volatile LONG pe_owner[2], pe_job_tid[2];
static void WINAPI pe_job(void *p)
{
    int k = (int)(ULONG_PTR)p;
    for (;;) {
        LONG tid = (LONG)GetCurrentThreadId();
        if (pe_job_tid[k] && pe_job_tid[k] != tid) InterlockedIncrement(&pe_migr);
        pe_job_tid[k] = tid;
        InterlockedIncrement(&pe_jobs);
        pe_fsw(TlsGetValue(pe_tls));
    }
}
static DWORD WINAPI pe_fib_thread(void *p)
{
    (void)p;
    void *me = ConvertThreadToFiber(NULL);
    if (!me) return 62;
    TlsSetValue(pe_tls, me);
    for (unsigned n = 0; !pe_stop; n++) {
        int k = n & 1;
        if (InterlockedCompareExchange(&pe_owner[k], 1, 0) != 0) continue;
        SwitchToFiber(pe_jobf[k]);
        InterlockedExchange(&pe_owner[k], 0);
        if (!(n & 7)) Sleep(0);
    }
    return ConvertFiberToThread() ? 61 : 63;
}
static DWORD WINAPI rg_holder(void *p)
{
    InterlockedIncrement(&rg_started);
    p_region(0, (DWORD)(ULONG_PTR)p);
    while (!rg_stop) { InterlockedIncrement(&rg_count); Sleep(1); }
    return 0;
}

static volatile LONG nt_counted;
static DWORD WINAPI nt_counting(void *p) { (void)p; for (;;) { InterlockedIncrement(&nt_counted); Sleep(1); } }
/* exitlock: a thread that holds a stream's lock when the process ends */
static HANDLE xl_ready, xl_go; static FILE *xl_stream; static int xl_hold_ms;
static DWORD WINAPI xl_holder(void *p)
{
    (void)p;
    _lock_file(xl_stream);
    SetEvent(xl_ready);
    if (xl_go) { WaitForSingleObject(xl_go, INFINITE); _unlock_file(xl_stream); return 0; }
    if (xl_hold_ms) { Sleep(xl_hold_ms); _unlock_file(xl_stream); }
    for (;;) Sleep(1000);
}
static DWORD WINAPI xl_resumer(void *p) { Sleep(20); ResumeThread((HANDLE)p); return 0; }

static volatile LONG ut_count;
static DWORD WINAPI ut_lookups(void *p)
{
    void *(WINAPI *pc2hdr)(void *, void **) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlPcToFileHeader");
    for (;;) {
        HMODULE m = NULL; void *base = NULL;
        switch ((int)(ULONG_PTR)p) {
        case 0: GetModuleHandleA("kernel32.dll"); break;
        case 1: GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (const char *)ut_lookups, &m); break;
        default: pc2hdr((void *)ut_lookups, &base); break;
        }
        InterlockedIncrement(&ut_count);
    }
}
static DWORD WINAPI ct_late_exit(void *p) { (void)p; Sleep(400); ExitProcess(21); }
/* where a parent sends the primary thread of a CREATE_SUSPENDED child with SetThreadContext */
static int WINAPI ct_alt_entry(void *peb) { (void)peb; ExitProcess(61); }
static void ct_alt_rip(void) { ExitProcess(62); }
#define VM_CHILD_ADDR 0x5a000000
static void *parse_vm_addr(int argc, wchar_t **argv, int idx, ULONG_PTR fallback)
{
    if (argc > idx && argv[idx] && argv[idx][0] == L'0' && (argv[idx][1] == L'x' || argv[idx][1] == L'X'))
        return (void *)(ULONG_PTR)wcstoul(argv[idx], NULL, 16);
    return (void *)fallback;
}
static int child(int argc, wchar_t **argv)
{
    const wchar_t *mode = argv[2];
    if (!wcscmp(mode, L"vmparent") && argc > 3) {   /* test_remote_vm: a process that did not create the target (our parent) */
        DWORD ppid = (DWORD)_wtoi(argv[3]);
        BOOL low = argc > 4 && !wcscmp(argv[4], L"low");
        void *want = parse_vm_addr(argc, argv, 4, 0x5c000000);
        SetLastError(0xdead);
        HANDLE h = OpenProcess(PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, ppid);
        /* a lower integrity level than the target's: mandatory integrity refuses the handle already (Windows); the
         * broker's own check (a handle got otherwise) is in tests/registry.c child-vm */
        if (low) {
            if (h || GetLastError() != ERROR_ACCESS_DENIED) return 2;
            /* NO_WRITE_UP | NO_READ_UP strips only the process mapping's GenericRead | GenericWrite: TERMINATE
             * (GenericExecute) and SET_LIMITED_INFORMATION stay for the lower caller (SeAccessCheck) */
            HANDLE t = OpenProcess(PROCESS_TERMINATE | PROCESS_SET_LIMITED_INFORMATION | SYNCHRONIZE | READ_CONTROL, FALSE, ppid);
            if (!t) return 21;
            CloseHandle(t);
            SetLastError(0xdead);
            if (OpenProcess(PROCESS_VM_READ, FALSE, ppid) || GetLastError() != ERROR_ACCESS_DENIED) return 22;   /* no read-up */
            return 79;
        }
        if (!h) return 1;
        SetLastError(0xdead);
        void *a = VirtualAllocEx(h, want, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (a != want) return 3;
        MEMORY_BASIC_INFORMATION m;
        if (VirtualQueryEx(h, want, &m, sizeof m) != sizeof m || m.State != MEM_COMMIT || m.Protect != PAGE_READWRITE) return 4;
        DWORD v = 1; SIZE_T n;
        SetLastError(0xdead);   /* no PROCESS_VM_WRITE */
        if (WriteProcessMemory(h, want, &v, 4, &n) || GetLastError() != ERROR_ACCESS_DENIED) return 5;
        SetLastError(0xdead);   /* no PROCESS_VM_READ */
        if (ReadProcessMemory(h, want, &v, 4, &n) || GetLastError() != ERROR_ACCESS_DENIED) return 6;
        HANDLE q = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ppid);
        SetLastError(0xdead);
        if (VirtualAllocEx(q, NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) || GetLastError() != ERROR_ACCESS_DENIED) return 7;
        return 78;
    }
    if (!wcscmp(mode, L"vmcross")) {   /* test_remote_vm_cross: a process of the other architecture wrote here */
        volatile DWORD *a = (volatile DWORD *)parse_vm_addr(argc, argv, 3, VM_CHILD_ADDR);
        MEMORY_BASIC_INFORMATION m;
        if (VirtualQuery((void *)a, &m, sizeof m) != sizeof m || m.State != MEM_COMMIT || m.Protect != PAGE_READONLY) return 1;
        return a[0] == 0x5a5a4321 ? 80 : 2;
    }
    if (!wcscmp(mode, L"vmread")) {   /* test_remote_vm: what the parent wrote into our memory before we ran */
        volatile DWORD *a = (volatile DWORD *)parse_vm_addr(argc, argv, 3, VM_CHILD_ADDR);
        MEMORY_BASIC_INFORMATION m;
        if (VirtualQuery((void *)a, &m, sizeof m) != sizeof m || m.State != MEM_COMMIT || m.Protect != PAGE_READONLY) return 1;
        BYTE *nc = (BYTE *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtClose");
#ifdef _WIN64
        if (nc[0] != 0xCC) return 3;
#else
        (void)nc;
#endif
        return a[0] == 0x5a5a1234 ? 77 : 2;
    }
    if (!wcscmp(mode, L"ntterm")) {   /* NtTerminateProcess(NULL): the other threads end, the caller goes on */
        LONG (WINAPI *ntp)(HANDLE, LONG) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtTerminateProcess");
        HANDLE t[3]; int bad = 0;
        for (int i = 0; i < 3; i++) t[i] = CreateThread(NULL, 0, nt_counting, NULL, 0, NULL);
        for (int k = 0; k < 500 && nt_counted < 30; k++) Sleep(10);
        LONG st = ntp(NULL, 5);
        if (st != 0) bad |= 1;
        LONG c0 = nt_counted;
        Sleep(100);
        if (nt_counted != c0) bad |= 2;                      /* they run no more */
        for (int i = 0; i < 3; i++) {
            DWORD code = 0;
            if (WaitForSingleObject(t[i], 0) != WAIT_OBJECT_0 || !GetExitCodeThread(t[i], &code) || code != 5) bad |= 4;
            if (SuspendThread(t[i]) != (DWORD)-1 || GetLastError() != ERROR_ACCESS_DENIED) bad |= 8;
        }
        /* Win11 26100 (kernel32:loader:3748-3750): NtTerminateProcess(NULL, ...) marks the process
         * terminating (STATUS_PROCESS_IS_TERMINATING), so subsequent CreateThread fails with ERROR_ACCESS_DENIED. */
        SetLastError(0xdeadbeef);
        HANDLE n = CreateThread(NULL, 0, late_worker, NULL, 0, NULL);
        if (n != NULL || GetLastError() != ERROR_ACCESS_DENIED) bad |= 32;
        printf("[ntterm bad %d st %lx]", bad, (unsigned long)st); fflush(stdout);
        /* second NULL handle terminates the process itself with the first call's exit code (5) */
        ntp(NULL, 6);
        return 33;
    }
    if (!wcscmp(mode, L"unloadterm")) {
        /* Threads that look modules up all the time are terminated; afterwards a DLL can still be unloaded.
         * Bug: a thread terminated at the end of the lookup inside GetModuleHandle (GetModuleHandleEx by address,
         * RtlPcToFileHeader) kept the module list's read section for good, and the FreeLibrary that unloaded a
         * DLL waited for it for ever. */
        HANDLE t[120]; int bad = 0;
        for (int i = 0; i < 120; i++) {
            LONG c0 = ut_count;
            t[i] = CreateThread(NULL, 0x10000, ut_lookups, (void *)(ULONG_PTR)(i % 3), STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
            if (!t[i]) { bad |= 1; break; }
            while (ut_count < c0 + 3 + (i & 7)) SwitchToThread();
            for (volatile unsigned spin = (unsigned)i * 37 & 0x3FF; spin; spin--) { }
            if (!TerminateThread(t[i], 0)) bad |= 2;
        }
        HMODULE m = LoadLibraryA("unload_dll.dll");
        if (!m) bad |= 4;
        printf("[unloadterm loaded bad %d]", bad); fflush(stdout);
        if (m && !FreeLibrary(m)) bad |= 8;                     /* (the bug: never returned) */
        if (GetModuleHandleA("unload_dll.dll")) bad |= 16;      /* it is gone */
        printf("[unloadterm freed bad %d]", bad); fflush(stdout);
        return 34;
    }
    if (!wcscmp(mode, L"exitlock") && argc > 5) {
        /* argv[3]: how the process ends; argv[4]: who holds which lock; argv[5]: a file with unflushed data */
        int how = _wtoi(argv[3]), holder = _wtoi(argv[4]);
        setvbuf(stdout, NULL, _IOFBF, 4096);
        FILE *g = _wfopen(argv[5], L"w"), *h = fopen("NUL", "w");
        if (!g || !h) return 96;
        fputs("kept", g);
        fputs("[buffered]", stdout);
        fputs("x", h);
        xl_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
        xl_stream = holder == 1 ? h : stdout;
        xl_hold_ms = holder == 2 ? 100 : 0;
        if (holder == 5) {   /* nobody holds a lock; the steps after the stream flush never finish (test hook) */
            LONG (WINAPI *region)(int, DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
            if (!region || region(16, 0) != 0) return 91;
            ExitProcess(21);
        }
        HANDLE t = CreateThread(NULL, 0, xl_holder, NULL, 0, NULL);
        if (WaitForSingleObject(xl_ready, 5000) != WAIT_OBJECT_0) return 95;
        if (holder == 0 && SuspendThread(t) != 0) return 94;       /* stdout's lock, the holder suspended */
        if (holder == 1 && !TerminateThread(t, 0)) return 93;      /* an fopen stream's lock, the holder terminated */
        if (holder == 3) { }                                       /* stdout's lock, the holder runs and never lets go */
        switch (how) {
        case 0: TerminateProcess(GetCurrentProcess(), 21); break;
        case 1: _exit(21);
        case 2: abort();
        case 3: ExitProcess(21);
        case 4: exit(21);
        }
        return 92;
    }
    if (!wcscmp(mode, L"echo")) {
        /* the command line arrives exactly; argv follows the MSVC quoting rules */
        WCHAR env[64] = L"";
        GetEnvironmentVariableW(L"TT_SPAWN_TEST", env, 64);
        WCHAR cwd[MAX_PATH]; GetCurrentDirectoryW(MAX_PATH, cwd);
        const WCHAR *leaf = wcsrchr(cwd, L'\\');
        printf("argc=%d a3=[%ls] a4=[%ls] a5=[%ls] env=[%ls] path=%d cwd=%ls\n", argc, argv[3], argv[4], argv[5], env,
               GetEnvironmentVariableW(L"PATH", NULL, 0) > 0, leaf ? leaf + 1 : cwd);
        fflush(stdout);
        return 0x12345678;
    }
    if (!wcscmp(mode, L"touch")) { CloseHandle(CreateFileW(argv[3], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL)); return 5; }
    if (!wcscmp(mode, L"sleep")) { Sleep(30000); return 1; }
    if (!wcscmp(mode, L"stdio")) {
        DWORD n;
        WriteFile(GetStdHandle(STD_ERROR_HANDLE), "E", 1, &n, NULL);
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "O", 1, &n, NULL);
        return 3;
    }
    if (!wcscmp(mode, L"detach")) {   /* ExitProcess with a DLL loaded and a busy second thread */
        SetEnvironmentVariableA("TT_UNLOAD_REPORT", "1");
        if (!LoadLibraryA("unload_dll.dll")) return 98;
        HANDLE w = CreateThread(NULL, 0, chatter, NULL, 0, NULL);
        Sleep(50);
        (void)w;
        BOOLEAN (WINAPI *sdip)(void) = (BOOLEAN (WINAPI *)(void))GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlDllShutdownInProgress");
        out(sdip && !sdip() ? "[running 0]" : "[running ?]");
        ExitProcess(9);
    }
    if (!wcscmp(mode, L"detachjoin")) {   /* DLL_PROCESS_DETACH joins a thread ExitProcess stopped */
        SetEnvironmentVariableA("TT_UNLOAD_REPORT", "1");
        SetEnvironmentVariableA("TT_UNLOAD_JOIN", "1");
        HMODULE m = LoadLibraryA("unload_dll.dll");
        if (!m) return 98;
        ((void (*)(void))GetProcAddress(m, "start_worker"))();
        ExitProcess(10);
    }
    if (!wcscmp(mode, L"fopensusp")) {   /* fopen in a thread that has suspended another one inside fopen */
        CreateThread(NULL, 0, fs_watchdog, NULL, 0, NULL);
        HANDLE t = CreateThread(NULL, 0, fs_opener, NULL, 0, NULL);
        Sleep(50);
        int bad = 0;
        for (int i = 0; i < 20000; i++) {
            if (SuspendThread(t) == (DWORD)-1) bad++;
            FILE *f = fopen("NUL", "w");
            if (f) fclose(f); else bad++;
            if (ResumeThread(t) != 1) bad++;
            if (!(i & 15)) Sleep(0);
        }
        rg_stop = 1;
        if (WaitForSingleObject(t, 5000) != WAIT_OBJECT_0 || !rg_count) bad++;
        printf("[fopensusp bad %d]", bad); fflush(stdout);
        return 13;
    }
    if (!wcscmp(mode, L"exitregions")) {   /* ExitProcess with 24 threads that sit inside no-suspend regions */
        p_region = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
        if (!p_region || p_region(0, 0) != 0) return 97;
        SetEnvironmentVariableA("TT_UNLOAD_REPORT", "1");
        if (!LoadLibraryA("unload_dll.dll")) return 98;
        for (int i = 0; i < 24; i++) CreateThread(NULL, 0, rg_holder, (void *)(ULONG_PTR)60000, 0, NULL);
        for (int k = 0; k < 500 && rg_started < 24; k++) Sleep(10);
        Sleep(300);
        ExitProcess(12);
    }
    if (!wcscmp(mode, L"detachhang")) {   /* a detach that never returns, with stderr a full pipe */
        SetEnvironmentVariableA("TT_UNLOAD_REPORT", "1");
        SetEnvironmentVariableA("TT_UNLOAD_HANG", "1");
        if (!LoadLibraryA("unload_dll.dll")) return 98;
        CreateThread(NULL, 0, fill_stderr, NULL, 0, NULL);
        Sleep(500);   /* the pipe (64 KiB) is full by now: further writes to stderr block */
        ExitProcess(11);
    }
    if (!wcscmp(mode, L"pectx") && argc > 3) {
        /* a thread suspended inside a call into Titania. 0: WaitForSingleObject: Get shows the return point (pe_wait_ret,
         * the stack pointer after the return, the nonvolatile register; x64: a stack RtlVirtualUnwind walks to its
         * caller), a round trip changes nothing. 1: sent elsewhere with its own stack and a register: only when the call
         * returns. 2: the trap flag set: one single step, after the first instruction behind the call (the nop). 3: in
         * Sleep. 4: stopped in the program's own code: as it is. 5: set twice while the call goes on: the second Get
         * shows the first Set, both apply. Exit code 0: as expected; 61/63: the thread's code (wrong); else a check. */
        int v = _wtoi(argv[3]);
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (v == 8) {
            /* the walk's cut at SwitchToFiber (bug: a Set was pending on the fiber's stack, and a fiber that went on on
             * another thread found none there: abort) */
            pe_tls = TlsAlloc();
            for (int k = 0; k < 2; k++) if (!(pe_jobf[k] = CreateFiber(0, pe_job, (void *)(ULONG_PTR)k))) return 90;
            HANDLE th[2];
            for (int k = 0; k < 2; k++) th[k] = CreateThread(NULL, 0, pe_fib_thread, NULL, 0, NULL);
            while (pe_jobs < 100) Sleep(1);
            int sets = 0;
            for (int k = 0; k < 400; k++) {
                HANDLE h = th[k & 1];
                if (SuspendThread(h) != 0) return 91;
                CONTEXT d; memset(&d, 0, sizeof d); d.ContextFlags = CONTEXT_FULL;
                if (!GetThreadContext(h, &d)) return 92;
                /* at the return of SwitchToFiber: a scratch register, so that the Set is pending there */
                if (d.PE_PC == (ULONG_PTR)pe_fsw_ret) { d.PE_CX = 0x1234; if (!SetThreadContext(h, &d)) return 93; sets++; }
                if (ResumeThread(h) != 1) return 94;
                if (!(k & 3)) Sleep(1);
            }
            pe_stop = 1;
            for (int k = 0; k < 2; k++) {
                DWORD code = 0;
                if (WaitForSingleObject(th[k], 5000) != WAIT_OBJECT_0 || !GetExitCodeThread(th[k], &code) || code != 61) return 95;
            }
            printf("jobs %ld migrations %ld sets %d\n", pe_jobs, pe_migr, sets);
            return pe_migr ? 0 : 96;
        }
        if (v == 9) {
            /* more Sets pending on returns to the program than records (16): the 17th fails at once (bug: it returned
             * TRUE and was dropped at the resume); the 16 apply. Threads terminated with theirs pending free them. */
            HANDLE th[17], ev9 = CreateEventW(NULL, TRUE, FALSE, NULL);
            for (int round = 0; round < 2; round++) {
                for (int k = 0; k < 17; k++) if (!(th[k] = CreateThread(NULL, 0, pe_waiter, round ? ev9 : ev, 0, NULL))) return 100;
                Sleep(300);
                for (int k = 0; k < 17; k++) {
                    if (SuspendThread(th[k]) != 0) return 101;
                    CONTEXT d; memset(&d, 0, sizeof d); d.ContextFlags = CONTEXT_FULL;
                    if (!GetThreadContext(th[k], &d) || d.PE_PC != (ULONG_PTR)pe_wait_ret) return 102;
                    d.PE_PC = (ULONG_PTR)pe_alt_entry;
                    SetLastError(0);
                    BOOL ok = SetThreadContext(th[k], &d);
                    if (k < 16 && !ok) return 103;
                    if (k == 16 && (ok || GetLastError() != ERROR_NO_SYSTEM_RESOURCES)) return 104;
                }
                for (int k = 0; k < 17; k++) if (ResumeThread(th[k]) != 1) return 105;
                Sleep(100);   /* the 16 are armed */
                if (round == 0) {
                    SetEvent(ev);
                    for (int k = 0; k < 17; k++) {
                        DWORD code = 0;
                        if (WaitForSingleObject(th[k], 5000) != WAIT_OBJECT_0 || !GetExitCodeThread(th[k], &code) || code != (k < 16 ? 63u : 61u)) return 106;
                        CloseHandle(th[k]);
                    }
                    continue;
                }
                for (int k = 0; k < 16; k++) {
                    if (!TerminateThread(th[k], 5) || WaitForSingleObject(th[k], 5000) != WAIT_OBJECT_0) return 107;
                    CloseHandle(th[k]);
                }
                if (SuspendThread(th[16]) != 0) return 108;
                CONTEXT d; memset(&d, 0, sizeof d); d.ContextFlags = CONTEXT_FULL;
                if (!GetThreadContext(th[16], &d) || d.PE_PC != (ULONG_PTR)pe_wait_ret) return 109;
                d.PE_PC = (ULONG_PTR)pe_alt_entry;
                if (!SetThreadContext(th[16], &d)) return 110;   /* (the terminated threads' records are free again) */
                if (ResumeThread(th[16]) != 1) return 111;
                SetEvent(ev9);
                DWORD code = 0;
                if (WaitForSingleObject(th[16], 5000) != WAIT_OBJECT_0 || !GetExitCodeThread(th[16], &code) || code != 63) return 112;
            }
            return 0;
        }
        if (v == 6) {
            pe_region64_p = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
            if (!pe_region64_p || pe_region64_p(50, 0) != (LONGLONG)0x5A5A5A5A00000000ull) return 97;
            for (int k = 0; k < 20; k++) pe_xmm_want[k] = 0x0101010101010101ull * (ULONGLONG)(k + 1);
        }
        HANDLE ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
        LPTHREAD_START_ROUTINE fn = v == 3 ? pe_sleeper : v == 4 ? pe_spinner : v == 6 ? pe_xmm_thread : v == 7 ? pe_waiter_ex : pe_waiter;
        HANDLE t = CreateThread(NULL, 0, fn, ev, 0, NULL);
        while (!pe_in) Sleep(1);
        Sleep(100);
        if (SuspendThread(t) != 0) return 70;
        CONTEXT c; memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FULL;
        if (!GetThreadContext(t, &c)) return 71;
        if (!pe_in_exe(c.PE_PC)) { printf("pc %p sp %p\n", (void *)c.PE_PC, (void *)c.PE_SP); return 72; }
        if (v == 3) {
#ifdef _WIN64
            if (pe_func(c.Rip) != (ULONG_PTR)pe_sleeper) return 73;
#endif
            if (c.PE_SP > pe_sp || pe_sp - c.PE_SP > 256) return 74;
            ResumeThread(t);
            DWORD code = 0;
            WaitForSingleObject(t, 5000); GetExitCodeThread(t, &code);
            return code == 61 ? 0 : 75;
        }
        if (v == 4) {
#ifdef _WIN64
            if (pe_func(c.Rip) != (ULONG_PTR)pe_spinner) return 73;
#endif
            pe_alt_ran = 1;
            ResumeThread(t);
            DWORD code = 0;
            WaitForSingleObject(t, 5000); GetExitCodeThread(t, &code);
            return code == 61 ? 0 : 75;
        }
        if (v == 6) {
            if (c.PE_PC != (ULONG_PTR)pe_xmm_ret) { printf("pc %p (want %p)\n", (void *)c.PE_PC, (void *)pe_xmm_ret); return 76; }
#ifdef _WIN64
            /* bug: xmm6-15 were what Titania's code left in them, and a Set wrote those into the program's */
            for (int k = 0; k < 10; k++)
                if (c.FltSave.XmmRegisters[6 + k].Low != pe_xmm_want[2 * k] || (ULONGLONG)c.FltSave.XmmRegisters[6 + k].High != pe_xmm_want[2 * k + 1]) {
                    printf("xmm%d %llx:%llx\n", 6 + k, (ULONGLONG)c.FltSave.XmmRegisters[6 + k].High, c.FltSave.XmmRegisters[6 + k].Low);
                    return 89;
                }
            c.FltSave.XmmRegisters[8].Low = 0x8888; c.FltSave.XmmRegisters[8].High = 0x9999;
#endif
            c.PE_CX = 0x1234;   /* (a scratch register: the Set is pending at the return) */
            if (!SetThreadContext(t, &c) || ResumeThread(t) != 1) return 79;
            DWORD code = 0;
            if (WaitForSingleObject(t, 5000) != WAIT_OBJECT_0 || !GetExitCodeThread(t, &code) || code != 61) return 83;
            /* bug (i386): edx was set to the 0 shown, the high half of a 64-bit result lost */
            if (pe_res != (0x5A5A5A5A00000000ull | 800)) { printf("result %llx\n", pe_res); return 88; }
#ifdef _WIN64
            for (int k = 0; k < 20; k++)
                if (pe_xmm_got[k] != (k == 4 ? 0x8888 : k == 5 ? 0x9999 : pe_xmm_want[k])) { printf("after: qword %d %llx\n", k, pe_xmm_got[k]); return 87; }
#endif
            return 0;
        }
        if (v == 7) {
            /* bug: the Set inside the APC gave up the one pending on the outer wait */
            if (c.PE_PC != (ULONG_PTR)pe_wait_ret_ex || c.PE_BX != (ULONG_PTR)PE_MAGIC) return 76;
            c.PE_BX = 0x6666;
            if (!SetThreadContext(t, &c) || ResumeThread(t) != 1) return 79;
            if (!QueueUserAPC(pe_apc, t, (ULONG_PTR)ev2)) return 90;
            while (!pe_in2) Sleep(1);
            Sleep(100);
            if (SuspendThread(t) != 0) return 70;
            CONTEXT d; memset(&d, 0, sizeof d); d.ContextFlags = CONTEXT_FULL;
            if (!GetThreadContext(t, &d)) return 71;
            if (d.PE_PC != (ULONG_PTR)pe_wait_ret || d.PE_BX != (ULONG_PTR)PE_MAGIC) return 82;
            d.PE_BX = 0x7777;
            if (!SetThreadContext(t, &d) || ResumeThread(t) != 1) return 79;
            Sleep(50);
            SetEvent(ev2);
            DWORD code = 0;
            if (WaitForSingleObject(t, 5000) != WAIT_OBJECT_0 || !GetExitCodeThread(t, &code) || code != 61) return 83;
            printf("inner %p outer %p\n", (void *)pe_bx_after, (void *)pe_bx_outer);
            return pe_bx_after == 0x7777 && pe_bx_outer == 0x6666 ? 0 : 87;
        }
        if (c.PE_PC != (ULONG_PTR)pe_wait_ret || c.PE_SP != pe_sp || c.PE_BX != (ULONG_PTR)PE_MAGIC || (c.EFlags & 0x100)) {
            printf("pc %p (want %p) sp %p (want %p) bx %p\n", (void *)c.PE_PC, (void *)pe_wait_ret, (void *)c.PE_SP, (void *)pe_sp, (void *)c.PE_BX);
            return 76;
        }
#ifdef _WIN64
        {   /* walkable: pe_wait_call's frame, then its caller */
            CONTEXT u = c; DWORD64 base = 0, est = 0; void *hd = NULL;
            RUNTIME_FUNCTION *f = RtlLookupFunctionEntry(u.Rip, &base, NULL);
            if (!f || base + f->BeginAddress != (DWORD64)pe_wait_call) return 77;
            RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, u.Rip, f, &u, &hd, &est, NULL);
            if (pe_func(u.Rip) != (ULONG_PTR)pe_waiter || u.Rsp != pe_sp + 48) return 78;
        }
#endif
        static ULONG_PTR alt_stack[1024];
        ULONG_PTR alt_sp = (ULONG_PTR)&alt_stack[1000] & ~(ULONG_PTR)15;
        if (v == 1) { c.PE_PC = (ULONG_PTR)pe_alt_entry; c.PE_SP = alt_sp; c.PE_BX = 0x5555; }
        if (v == 2) { c.EFlags |= 0x100; pe_step_other = (LONG)GetThreadId(t); AddVectoredExceptionHandler(1, pe_veh); }
        if (v == 5) c.PE_BX = 0x6666;
        if (!SetThreadContext(t, &c)) return 79;
        if (ResumeThread(t) != 1) return 80;
        Sleep(100);
        if (pe_alt_ran || pe_bx_after) return 81;   /* still in the wait: nothing applied yet */
        if (v == 5) {
            if (SuspendThread(t) != 0) return 70;
            CONTEXT d; memset(&d, 0, sizeof d); d.ContextFlags = CONTEXT_FULL;
            if (!GetThreadContext(t, &d)) return 71;
            if (d.PE_PC != (ULONG_PTR)pe_wait_ret || d.PE_SP != pe_sp || d.PE_BX != 0x6666) return 82;
            d.PE_BX = 0x7777;
            if (!SetThreadContext(t, &d) || ResumeThread(t) != 1) return 79;
        }
        SetEvent(ev);
        DWORD code = 0;
        if (WaitForSingleObject(t, 5000) != WAIT_OBJECT_0 || !GetExitCodeThread(t, &code)) return 83;
        if (v == 1) return code == 63 && pe_alt_ran && pe_alt_bx == 0x5555 && pe_alt_sp == alt_sp ? 0 : 84;
        if (code != 61) return 85;
        if (v == 2) { printf("steps %ld at %p (nop at %p)\n", pe_steps, pe_step_addr, (void *)pe_wait_ret); return pe_steps == 1 && pe_step_addr == (char *)pe_wait_ret + 1 ? 0 : 86; }
        if (v == 5) return pe_bx_after == 0x7777 ? 0 : 87;
        return pe_bx_after == (ULONG_PTR)PE_MAGIC ? 0 : 88;
    }
    if (!wcscmp(mode, L"rgnctx") && argc > 3) {
        /* a thread suspended inside a no-suspend region (1 s, longer than SuspendThread and GetThreadContext wait for
         * it): its context is read and written back (0: resumed inside the region, 1: after it left it), or (2) sent
         * elsewhere; (3) read again after it left the region: the same context; (4) read only after it left the
         * region, its registers set to 0 and sent elsewhere: all of them applied. Exit code 61: it returned normally
         * with its region count intact; 63: it ran where it was sent. */
        int v = _wtoi(argv[3]);
        p_region = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
        if (!p_region || p_region(0, 0) != 0) return 98;
        HANDLE t = CreateThread(NULL, 0, rg_ctx_fn, NULL, 0, NULL);
        while (!rg_ctx_in) Sleep(1);
        Sleep(20);
        if (SuspendThread(t) != 0) return 90;
        CONTEXT c; memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FULL;
        if (v == 4) {   /* not looked at inside the region: after the real stop, every general register set to 0 */
            Sleep(1200);
            if (!GetThreadContext(t, &c)) return 91;
#ifdef _WIN64
            c.Rip = (ULONG_PTR)rg_ctx_zero; c.Rsp = (c.Rsp & ~(ULONG_PTR)15) - 512 - sizeof(void *);
            c.Rax = c.Rcx = c.Rdx = c.Rbx = c.Rbp = c.Rsi = c.Rdi = 0;
            c.R8 = c.R9 = c.R10 = c.R11 = c.R12 = c.R13 = c.R14 = c.R15 = 0;
#else
            c.Eip = (ULONG_PTR)rg_ctx_zero; c.Esp = (c.Esp & ~(ULONG_PTR)15) - 512 - sizeof(void *);
            c.Eax = c.Ecx = c.Edx = c.Ebx = c.Ebp = c.Esi = c.Edi = 0;
#endif
            if (!SetThreadContext(t, &c) || ResumeThread(t) != 1) return 92;
            DWORD code = 0;
            if (WaitForSingleObject(t, 5000) != WAIT_OBJECT_0 || !GetExitCodeThread(t, &code)) return 94;
            return code == 63 && rg_ctx_or != 0 ? 96 : (int)code;
        }
        if (!GetThreadContext(t, &c)) return 91;
        if (v == 3) {   /* looked at inside the region: after it left it (the real stop), the same context */
            Sleep(1200);
            CONTEXT d; memset(&d, 0, sizeof d); d.ContextFlags = CONTEXT_FULL;
            if (!GetThreadContext(t, &d)) return 91;
#ifdef _WIN64
            if (d.Rip != c.Rip || d.Rsp != c.Rsp || d.Rax != c.Rax) return 95;
#else
            if (d.Eip != c.Eip || d.Esp != c.Esp || d.Eax != c.Eax) return 95;
#endif
        }
        if (v == 2) {
            c.ContextFlags = CONTEXT_CONTROL;
#ifdef _WIN64
            c.Rip = (ULONG_PTR)rg_ctx_alt; c.Rsp = (c.Rsp & ~(ULONG_PTR)15) - 512 - sizeof(void *);
#else
            c.Eip = (ULONG_PTR)rg_ctx_alt; c.Esp = (c.Esp & ~(ULONG_PTR)15) - 512 - sizeof(void *);
#endif
        }
        if (!SetThreadContext(t, &c)) return 92;
        if (v == 1) Sleep(1200);
        if (ResumeThread(t) != 1) return 93;
        DWORD code = 0;
        if (WaitForSingleObject(t, 5000) != WAIT_OBJECT_0 || !GetExitCodeThread(t, &code)) return 94;
        return (int)code;
    }
    if (!wcscmp(mode, L"mainexit")) {   /* ExitThread on the main thread while another thread runs */
        CreateThread(NULL, 0, late_worker, NULL, 0, NULL);
        ExitThread(5);
    }
    if (!wcscmp(mode, L"mainterm")) {   /* another thread terminates the main thread: the process ends with the last thread */
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &main_handle, 0, FALSE, DUPLICATE_SAME_ACCESS);
        CreateThread(NULL, 0, main_killer, NULL, 0, NULL);
        for (;;) Sleep(1);
    }
    if (!wcscmp(mode, L"jobself")) {   /* this process in a job: IsProcessInJob, the id list, TerminateJobObject ends it */
        HANDLE job = CreateJobObjectW(NULL, NULL);
        BOOL in = TRUE;
        if (!IsProcessInJob(GetCurrentProcess(), NULL, &in) || in) return 90;
        if (!AssignProcessToJobObject(job, GetCurrentProcess()) || !AssignProcessToJobObject(job, GetCurrentProcess())) return 91;
        if (!IsProcessInJob(GetCurrentProcess(), NULL, &in) || !in || !IsProcessInJob(GetCurrentProcess(), job, &in) || !in) return 92;
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION acc; DWORD rl = 0;
        if (!QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &acc, sizeof acc, &rl) || acc.TotalProcesses != 1 || acc.ActiveProcesses != 1) return 93;
        struct { DWORD n, listed; ULONG_PTR pid[2]; } ids;
        if (!QueryInformationJobObject(job, JobObjectBasicProcessIdList, &ids, sizeof ids, &rl) || ids.n != 1 || ids.listed != 1 || ids.pid[0] != GetCurrentProcessId()) return 94;
        TerminateJobObject(job, 77);
        return 95;
    }
    if (!wcscmp(mode, L"tid")) return (int)GetCurrentThreadId();
    if (!wcscmp(mode, L"brokerprobe") && argc > 3) {   /* a thread call into another process's broker, as a non-parent */
        LONG (WINAPI *rt)(int, DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
        return rt ? (int)rt(30, linux_id((DWORD)_wtoi(argv[3]))) : 98;
    }   /* the parent compares it with dwThreadId */
    if (!wcscmp(mode, L"ctmainexit")) {   /* the primary thread ends first, the process later */
        CreateThread(NULL, 0, ct_late_exit, NULL, 0, NULL);
        ExitThread(17);
    }
    if (!wcscmp(mode, L"spin") && argc > 3) {   /* counts in a named section until stopped */
        HANDLE m = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, argv[3]);
        volatile LONG *c = m ? (volatile LONG *)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 4096) : NULL;
        if (!c) return 90;
        for (;;) InterlockedIncrement(c);
    }
    if (!wcscmp(mode, L"envcheck")) { WCHAR v[64] = L""; GetEnvironmentVariableW(L"TT_SPAWN_TEST", v, 64); return !wcscmp(v, L"wide") ? 7 : 8; }
    if (!wcscmp(mode, L"upcheck")) {
        int code = argc > 3 ? _wtoi(argv[3]) : 42;
        if (argc > 4 && wcscmp(argv[4], L"-") != 0) {
            WCHAR v[128] = L"";
            if (!GetEnvironmentVariableW(L"TT_UP_VAR", v, 128) || wcscmp(v, argv[4]) != 0) return 91;
        }
        if (argc > 5 && wcscmp(argv[5], L"-") != 0) {
            WCHAR cwd[MAX_PATH] = L"";
            DWORD n = GetCurrentDirectoryW(MAX_PATH, cwd);
            size_t want = wcslen(argv[5]);
            if (n < want || _wcsicmp(cwd + n - want, argv[5]) != 0) return 92;
        }
        if (argc > 6 && !wcscmp(argv[6], L"pipe")) out("UP_PIPE_OK");
        return code;
    }
    if (!wcscmp(mode, L"upinh") && argc > 4) {
        HANDLE h_yes = (HANDLE)(ULONG_PTR)wcstoull(argv[3], NULL, 16);
        HANDLE h_no = (HANDLE)(ULONG_PTR)wcstoull(argv[4], NULL, 16);
        if (!SetEvent(h_yes)) return 81;
        SetLastError(0);
        if (SetEvent(h_no) || GetLastError() != ERROR_INVALID_HANDLE) return 82;
        return 41;
    }
    return 99;
}

static BOOL spawn(const WCHAR *args, DWORD flags, void *env, const WCHAR *dir, STARTUPINFOW *si, PROCESS_INFORMATION *pi)
{
    WCHAR cmd[1024]; swprintf(cmd, 1024, L"\"%ls\" child %ls", self, args);
    STARTUPINFOW def = { sizeof def };
    return CreateProcessW(NULL, cmd, NULL, NULL, si != NULL, flags, env, dir, si ? si : &def, pi);
}

/* runs a child mode with stdout and stderr in a pipe: its output and exit code */
struct kid { HANDLE rd; PROCESS_INFORMATION pi; BOOL ok; };
static void start_child(struct kid *k, const WCHAR *args)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE wr;
    k->ok = FALSE;
    if (!CreatePipe(&k->rd, &wr, &sa, 0)) { k->rd = NULL; return; }
    SetHandleInformation(k->rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si = { sizeof si }; si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); si.hStdOutput = wr; si.hStdError = wr;
    k->ok = spawn(args, 0, NULL, NULL, &si, &k->pi);
    CloseHandle(wr);
}
static BOOL end_child(struct kid *k, char *buf, DWORD n, DWORD *code)
{
    DWORD got = 0, r;
    while (k->ok && got < n - 1 && ReadFile(k->rd, buf + got, n - 1 - got, &r, NULL) && r) got += r;
    buf[got] = 0;
    if (k->rd) CloseHandle(k->rd);
    if (!k->ok) return FALSE;
    BOOL ok = WaitForSingleObject(k->pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(k->pi.hProcess, code);
    if (!ok) TerminateProcess(k->pi.hProcess, 99);   /* a child that hangs must not outlive the test */
    CloseHandle(k->pi.hThread); CloseHandle(k->pi.hProcess);
    return ok;
}
static BOOL run_child(const WCHAR *args, char *buf, DWORD n, DWORD *code)
{
    struct kid k;
    start_child(&k, args);
    return end_child(&k, buf, n, code);
}

/* ---- ntdll thread/process calls (src/ntdll_thread.cpp) ---- */
typedef LONG NTSTATUS_;
typedef struct { HANDLE UniqueProcess, UniqueThread; } CID;
typedef struct { ULONG Length; HANDLE RootDirectory; void *ObjectName; ULONG Attributes; void *SD, *SQOS; } OA_;
typedef struct { ULONG_PTR Attribute; SIZE_T Size; void *ValuePtr; SIZE_T *ReturnLength; } PSATTR;
typedef struct { SIZE_T TotalLength; PSATTR Attributes[2]; } PSATTRS;
static volatile LONG nt_counter;
static DWORD WINAPI nt_thread_fn(void *p) { InterlockedExchangeAdd(&nt_counter, (LONG)(ULONG_PTR)p); return 7; }
static DWORD WINAPI nt_spin_fn(void *p) { (void)p; for (;;) { InterlockedIncrement(&nt_counter); Sleep(1); } }
static HANDLE hold_mtx, hold_ev;
static DWORD WINAPI hold_fn(void *p) { (void)p; WaitForSingleObject(hold_mtx, INFINITE); SetEvent(hold_ev); for (;;) Sleep(1); }
static ULONG_PTR apc_args[3]; static volatile LONG apc_ran;
static void WINAPI apc3(ULONG_PTR a, ULONG_PTR b, ULONG_PTR c) { apc_args[0] = a; apc_args[1] = b; apc_args[2] = c; apc_ran++; }
static void WINAPI apc1(ULONG_PTR a) { apc_args[0] = a; apc_ran++; }
static void *ntp(const char *n) { void *p = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), n); if (!p) { printf("FAIL missing ntdll!%s\n", n); fails++; } return p; }
static void test_nt_threads(void)
{
    NTSTATUS_ (WINAPI *pNtCreateThreadEx)(HANDLE *, ACCESS_MASK, OA_ *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, PSATTRS *) = ntp("NtCreateThreadEx");
    NTSTATUS_ (WINAPI *pRtlCreateUserThread)(HANDLE, void *, BOOLEAN, ULONG, SIZE_T, SIZE_T, void *, void *, HANDLE *, CID *) = ntp("RtlCreateUserThread");
    NTSTATUS_ (WINAPI *pNtOpenThread)(HANDLE *, ACCESS_MASK, OA_ *, CID *) = ntp("NtOpenThread");
    NTSTATUS_ (WINAPI *pNtSuspendThread)(HANDLE, ULONG *) = ntp("NtSuspendThread");
    NTSTATUS_ (WINAPI *pNtResumeThread)(HANDLE, ULONG *) = ntp("NtResumeThread");
    NTSTATUS_ (WINAPI *pNtTerminateThread)(HANDLE, LONG) = ntp("NtTerminateThread");
    NTSTATUS_ (WINAPI *pNtGetContextThread)(HANDLE, CONTEXT *) = ntp("NtGetContextThread");
    NTSTATUS_ (WINAPI *pNtQueueApcThread)(HANDLE, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR) = ntp("NtQueueApcThread");
    NTSTATUS_ (WINAPI *pNtQueueApcThreadEx)(HANDLE, HANDLE, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR) = ntp("NtQueueApcThreadEx");
    NTSTATUS_ (WINAPI *pNtTestAlert)(void) = ntp("NtTestAlert");
    BOOLEAN (WINAPI *pRtlIsCurrentProcess)(HANDLE) = ntp("RtlIsCurrentProcess");
    BOOLEAN (WINAPI *pRtlIsCurrentThread)(HANDLE) = ntp("RtlIsCurrentThread");
    void *(WINAPI *pRtlGetCurrentPeb)(void) = ntp("RtlGetCurrentPeb");
    ULONG (WINAPI *pNtGetCurrentProcessorNumber)(void) = ntp("NtGetCurrentProcessorNumber");
    ULONG (WINAPI *pNtGetTickCount)(void) = ntp("NtGetTickCount");
    NTSTATUS_ (WINAPI *pNtFlushProcessWriteBuffers)(void) = ntp("NtFlushProcessWriteBuffers");
    NTSTATUS_ (WINAPI *pNtOpenProcessToken)(HANDLE, ACCESS_MASK, HANDLE *) = ntp("NtOpenProcessToken");
    NTSTATUS_ (WINAPI *pNtOpenThreadToken)(HANDLE, ACCESS_MASK, BOOLEAN, HANDLE *) = ntp("NtOpenThreadToken");
    BOOL (WINAPI *pQueueUserAPC2)(void *, HANDLE, ULONG_PTR, int) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "QueueUserAPC2");
    CHECK(pQueueUserAPC2 != NULL);
    if (fails) return;
    HANDLE h = NULL, self = GetCurrentProcess(); ULONG prev = 99; DWORD code = 0;

    /* NtCreateThreadEx: suspended, with the client id and TEB outputs */
    CID cid = { 0 }; void *teb = NULL; SIZE_T rl = 0;
    PSATTRS attrs = { sizeof attrs, { { 0x10003, sizeof cid, &cid, &rl }, { 0x10004, sizeof teb, &teb, NULL } } };
    nt_counter = 0;
    CHECK(pNtCreateThreadEx(&h, THREAD_ALL_ACCESS, NULL, self, nt_thread_fn, (void *)5, 1 /* suspended */, 0, 0, 0, &attrs) == 0 && h);
    CHECK((DWORD)(ULONG_PTR)cid.UniqueThread == GetThreadId(h) && (DWORD)(ULONG_PTR)cid.UniqueProcess == GetCurrentProcessId() && rl == sizeof cid && teb);
    Sleep(30); CHECK(nt_counter == 0);                                                    /* still suspended */
    CHECK(pNtResumeThread(h, &prev) == 0 && prev == 1);
    CHECK(WaitForSingleObject(h, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(h, &code) && code == 7 && nt_counter == 5);
    CHECK(pNtResumeThread(h, &prev) == 0 && prev == 0);                                   /* not suspended: 0 */
    CloseHandle(h);
    CHECK(pNtCreateThreadEx(&h, THREAD_ALL_ACCESS, NULL, self, nt_thread_fn, NULL, 0x100, 0, 0, 0, NULL) == (NTSTATUS_)0xC00000F5);   /* unknown flag: STATUS_INVALID_PARAMETER_7 */
    CHECK(pNtCreateThreadEx(NULL, THREAD_ALL_ACCESS, NULL, self, nt_thread_fn, NULL, 0, 0, 0, 0, NULL) == (NTSTATUS_)0xC0000005);
    CHECK(pNtCreateThreadEx(&h, THREAD_ALL_ACCESS, NULL, (HANDLE)0xdead0, nt_thread_fn, NULL, 0, 0, 0, 0, NULL) == (NTSTATUS_)0xC0000008);
    /* RtlCreateUserThread */
    CID cid2;
    CHECK(pRtlCreateUserThread(self, NULL, FALSE, 0, 0, 0, nt_thread_fn, (void *)2, &h, &cid2) == 0 && (DWORD)(ULONG_PTR)cid2.UniqueThread == GetThreadId(h));
    CHECK(WaitForSingleObject(h, 5000) == WAIT_OBJECT_0 && nt_counter == 7);
    CloseHandle(h);

    /* NtOpenThread, suspend counts, NtTerminateThread, context */
    HANDLE spin = CreateThread(NULL, 0, nt_spin_fn, NULL, 0, NULL), h2 = NULL;
    CID want = { NULL, (HANDLE)(ULONG_PTR)GetThreadId(spin) };
    OA_ toa = { sizeof toa };
    CHECK(pNtOpenThread(&h2, THREAD_ALL_ACCESS, NULL, &want) == (NTSTATUS_)0xC0000005);   /* the attributes are read whatever the id (10.0.26100, sweep111 no_oa_own) */
    CHECK(pNtOpenThread(&h2, THREAD_ALL_ACCESS, &toa, &want) == 0 && h2 && GetThreadId(h2) == GetThreadId(spin));
    CHECK(pNtSuspendThread(h2, &prev) == 0 && prev == 0);
    CHECK(pNtSuspendThread(h2, &prev) == 0 && prev == 1);
    LONG c1 = nt_counter; Sleep(30); CHECK(nt_counter == c1);
    CONTEXT ctx; memset(&ctx, 0, sizeof ctx); ctx.ContextFlags = CONTEXT_CONTROL;
    CHECK(pNtGetContextThread(h2, &ctx) == 0 && ctx.ContextFlags);
    CHECK(pNtGetContextThread(h2, NULL) == (NTSTATUS_)0xC0000005);
    CHECK(pNtResumeThread(h2, &prev) == 0 && prev == 2 && pNtResumeThread(h2, &prev) == 0 && prev == 1);
    CHECK(pNtTerminateThread(h2, 0x55) == 0);
    CHECK(WaitForSingleObject(spin, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(spin, &code) && code == 0x55);
    CloseHandle(h2); CloseHandle(spin);
    want.UniqueThread = (HANDLE)(ULONG_PTR)0x7FFFFFF0;
    CHECK(pNtOpenThread(&h2, THREAD_ALL_ACCESS, &toa, &want) == (NTSTATUS_)0xC000000B);   /* STATUS_INVALID_CID */
    want.UniqueProcess = (HANDLE)(ULONG_PTR)0x7FFFFFF0; want.UniqueThread = (HANDLE)(ULONG_PTR)GetCurrentThreadId();
    CHECK(pNtOpenThread(&h2, THREAD_ALL_ACCESS, &toa, &want) == (NTSTATUS_)0xC000000B);   /* another process' id */
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(pNtSuspendThread(ev, &prev) == (NTSTATUS_)0xC0000024 && pNtResumeThread((HANDLE)0xdead0, &prev) == (NTSTATUS_)0xC0000008);
    CloseHandle(ev);

    /* TerminateThread (bug: was a stub that failed with no error code) */
    {
        HANDLE mtx = CreateMutexW(NULL, FALSE, NULL), held = CreateEventW(NULL, TRUE, FALSE, NULL);
        hold_mtx = mtx; hold_ev = held;
        HANDLE th = CreateThread(NULL, 0, hold_fn, NULL, 0, NULL);
        CHECK(WaitForSingleObject(held, 5000) == WAIT_OBJECT_0);
        CHECK(TerminateThread(th, 0x1234));
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == 0x1234);
        CHECK(TerminateThread(th, 1) && GetExitCodeThread(th, &code) && code == 0x1234);   /* already ended: no change */
        CHECK(ResumeThread(th) == 0);                                                     /* terminated threads stay stopped */
        CloseHandle(th);
        th = CreateThread(NULL, 0, nt_thread_fn, (void *)100, CREATE_SUSPENDED, NULL);     /* never ran */
        LONG before = nt_counter;
        CHECK(TerminateThread(th, 9) && WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == 9);
        CHECK(ResumeThread(th) == 0); Sleep(30); CHECK(nt_counter == before);             /* its start routine never runs */
        CloseHandle(th);
        CHECK(WaitForSingleObject(mtx, 5000) == WAIT_ABANDONED && ReleaseMutex(mtx));   /* its mutex is abandoned */
        CloseHandle(mtx); CloseHandle(held);
        SetLastError(0xdeadbeef); CHECK(!TerminateThread((HANDLE)0xdead0, 0) && GetLastError() == ERROR_INVALID_HANDLE);
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        SetLastError(0xdeadbeef); CHECK(!TerminateThread(ev, 0) && GetLastError() == ERROR_INVALID_HANDLE);
        CHECK(pNtTerminateThread(ev, 0) == (NTSTATUS_)0xC0000024);                        /* STATUS_OBJECT_TYPE_MISMATCH */
        CloseHandle(ev);
    }
    /* GetThreadId at once after CreateThread without a tid output, then OpenThread by that id
     * (NtOpenThread above relies on it; the thread is still running: Titania cannot open an ended
     * thread by id, Linux reuses its tid) */
    hold_mtx = CreateEventW(NULL, TRUE, FALSE, NULL); hold_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 50; i++) {
        HANDLE th = CreateThread(NULL, 0, hold_fn, NULL, i & 1 ? CREATE_SUSPENDED : 0, NULL);
        DWORD id = GetThreadId(th);
        HANDLE o = id ? OpenThread(THREAD_QUERY_INFORMATION, FALSE, id) : NULL;
        CHECK(id != 0 && o != NULL && GetThreadId(o) == id);
        if (o) CloseHandle(o);
        TerminateThread(th, 0); CloseHandle(th);
    }
    CloseHandle(hold_mtx); CloseHandle(hold_ev);

    /* APCs with three arguments, delivered by NtTestAlert */
    apc_ran = 0;
    CHECK(pNtQueueApcThread(GetCurrentThread(), apc3, 1, 2, 3) == 0 && apc_ran == 0);
    CHECK(pNtTestAlert() == 0 && apc_ran == 1 && apc_args[0] == 1 && apc_args[1] == 2 && apc_args[2] == 3);
    CHECK(pNtQueueApcThreadEx(GetCurrentThread(), NULL, apc3, 4, 5, 6) == 0 && SleepEx(0, TRUE) == WAIT_IO_COMPLETION && apc_args[2] == 6);
    /* Win11 26100: NtQueueApcThread(self, NULL, ...) succeeds (STATUS_SUCCESS, no-op) */
    CHECK(pNtQueueApcThread(GetCurrentThread(), NULL, 0, 0, 0) == 0);
#ifdef _WIN64
    CHECK(pNtQueueApcThreadEx(GetCurrentThread(), (HANDLE)1, apc3, 10, 11, 12) == 0 && apc_args[2] == 12 && SleepEx(0, TRUE) == 0);   /* special APC runs immediately on self */
    CHECK(pQueueUserAPC2(apc1, GetCurrentThread(), 9, 0) && SleepEx(0, TRUE) == WAIT_IO_COMPLETION && apc_args[0] == 9);
    CHECK(pQueueUserAPC2(apc1, GetCurrentThread(), 9, 1) && SleepEx(0, FALSE) == 0 && apc_ran == 5);
    CHECK(pNtTestAlert() == 0 && apc_ran == 5);                                           /* nothing queued: nothing runs */
#else
    CHECK(pNtQueueApcThreadEx(GetCurrentThread(), (HANDLE)1, apc3, 10, 11, 12) == (NTSTATUS_)0xC0000008);   /* WoW64: STATUS_INVALID_HANDLE (10.0.26100, sweep114 q1440.apcex) */
    CHECK(pQueueUserAPC2(apc1, GetCurrentThread(), 9, 0) && SleepEx(0, TRUE) == WAIT_IO_COMPLETION && apc_args[0] == 9);
    CHECK(!pQueueUserAPC2(apc1, GetCurrentThread(), 9, 1) && GetLastError() == ERROR_NOT_SUPPORTED);
    CHECK(pNtTestAlert() == 0 && apc_ran == 3);                                           /* nothing queued: nothing runs */
#endif
    {   /* flags 0 to 3, recorded on 10.0.26100: sweep114 q1440.apcex.{NtQueueApcThreadEx2,QueueUserAPC2}.flags_* */
        NTSTATUS_ (WINAPI *pEx2)(HANDLE, HANDLE, ULONG, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR) = ntp("NtQueueApcThreadEx2");
        const int w64 = sizeof(void *) == 8;
        const NTSTATUS_ st2[4] = { 0, w64 ? 0 : (NTSTATUS_)0xC00000BB, (NTSTATUS_)0xC000000D, w64 ? (NTSTATUS_)0xC000000D : (NTSTATUS_)0xC00000BB };
        const DWORD er2[4] = { 0, w64 ? 0 : ERROR_NOT_SUPPORTED, ERROR_INVALID_PARAMETER, ERROR_INVALID_PARAMETER };
        for (int i = 0; i < 4; i++) for (int k = 0; k < 2; k++) {
            const int ok = k ? !er2[i] : !st2[i], now = ok && i == 1;   /* (a special APC runs at once) */
            apc_ran = 0; SetLastError(0);
            if (k) CHECK(!!pQueueUserAPC2(apc1, GetCurrentThread(), 9, i) == ok && GetLastError() == er2[i]);
            else CHECK(pEx2(GetCurrentThread(), NULL, i, apc3, 10, 11, 12) == st2[i]);
            CHECK(apc_ran == now);
            CHECK(SleepEx(0, TRUE) == (ok && !now ? WAIT_IO_COMPLETION : 0) && apc_ran == ok);
        }
    }

    /* identity helpers */
    CHECK(pRtlIsCurrentProcess(self) && !pRtlIsCurrentProcess((HANDLE)0xdead0));
    HANDLE me = NULL;
    DuplicateHandle(self, GetCurrentThread(), self, &me, 0, FALSE, DUPLICATE_SAME_ACCESS);
    CHECK(pRtlIsCurrentThread(GetCurrentThread()) && pRtlIsCurrentThread(me) && !pRtlIsCurrentThread(self));
    CloseHandle(me);
    CHECK(pRtlGetCurrentPeb() == ((void **)NtCurrentTeb())[sizeof(void *) == 8 ? 12 : 12]);   /* TEB.ProcessEnvironmentBlock: 0x60 / 0x30 */
    CHECK(pNtGetCurrentProcessorNumber() < 1024);
    DWORD t0 = GetTickCount(); ULONG nt_t = pNtGetTickCount(); CHECK(nt_t - t0 < 100);
    CHECK(pNtFlushProcessWriteBuffers() == 0);
    HANDLE tok = NULL;
    CHECK(pNtOpenProcessToken(self, TOKEN_QUERY, &tok) == 0 && tok); CloseHandle(tok);
    CHECK(pNtOpenProcessToken(self, TOKEN_QUERY, NULL) == (NTSTATUS_)0xC0000005);
    CHECK(pNtOpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tok) == (NTSTATUS_)0xC000007C);   /* STATUS_NO_TOKEN: not impersonating */
}

/* ---- job objects: kernel32 and ntdll (src/spawn.cpp) ---- */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
/* Bug: TerminateThread on a thread that had not reached its start routine parked it where it was, on its way
 * through Titania's thread start: inside the loader lock (DLL_THREAD_ATTACH and TLS callbacks run under it)
 * every later thread start then blocked for good. The TLS callback holds a new thread there for the test. */
static volatile LONG tls_hold, tls_attach_seen, tls_start_ran;
static HANDLE tls_in_attach, tls_release;
static void NTAPI tls_callback(void *module, DWORD reason, void *reserved)
{
    (void)module; (void)reserved;
    /* held until the test lets go (after TerminateThread returned), not for some time it hopes is enough */
    if (reason == DLL_THREAD_ATTACH && tls_hold) { InterlockedIncrement(&tls_attach_seen); SetEvent(tls_in_attach); WaitForSingleObject(tls_release, 20000); }
}
#ifdef __GNUC__
static PIMAGE_TLS_CALLBACK tls_callback_entry __attribute__((section(".CRT$XLB"), used)) = (PIMAGE_TLS_CALLBACK)tls_callback;
#endif
static __thread int tls_force_directory;   /* makes sure the image has a TLS directory */
static DWORD WINAPI tls_start_fn(void *p) { tls_force_directory++; InterlockedIncrement(&tls_start_ran); return (DWORD)(ULONG_PTR)p; }
static void test_terminate_starting_thread(void)
{
    DWORD code = 0;
    tls_in_attach = CreateEventW(NULL, FALSE, FALSE, NULL);
    tls_release = CreateEventW(NULL, TRUE, FALSE, NULL);
    tls_hold = 1;
    HANDLE th = CreateThread(NULL, 0, tls_start_fn, (void *)5, 0, NULL);
    DWORD w = WaitForSingleObject(tls_in_attach, 5000);
    tls_hold = 0;
    CHECK(w == WAIT_OBJECT_0 && tls_attach_seen == 1);   /* else the callback is not delivered and the test tests nothing */
    CHECK(TerminateThread(th, 0x4321));
    CHECK(WaitForSingleObject(th, 0) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == 0x4321);   /* ended as soon as TerminateThread returns */
    CHECK(TerminateThread(th, 1) && GetExitCodeThread(th, &code) && code == 0x4321);
    CHECK(ResumeThread(th) == 0);
    SetLastError(0xdeadbeef); CHECK(SuspendThread(th) == (DWORD)-1 && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(th);
    SetEvent(tls_release);   /* the callback may go on now; the thread never reaches its start routine */
    /* the next thread starts and ends (it blocked in the loader lock), and the loader lock is free */
    HANDLE next = CreateThread(NULL, 0, tls_start_fn, (void *)6, 0, NULL);
    w = WaitForSingleObject(next, 10000);
    if (w != WAIT_OBJECT_0) { printf("FAIL line %d: a thread terminated during its start blocks every later thread\nPROCESS FAIL\n", __LINE__); fflush(stdout); TerminateProcess(GetCurrentProcess(), 1); }
    CHECK(GetExitCodeThread(next, &code) && code == 6 && tls_start_ran == 1);   /* the terminated thread's start routine never ran */
    CloseHandle(next);
    HMODULE m = LoadLibraryA("version.dll");
    CHECK(m != NULL); if (m) FreeLibrary(m);
    /* suspended while starting, then terminated: it must not stay parked inside the loader lock either */
    ResetEvent(tls_release);
    tls_hold = 1;
    th = CreateThread(NULL, 0, tls_start_fn, (void *)7, 0, NULL);
    w = WaitForSingleObject(tls_in_attach, 5000);
    tls_hold = 0;
    CHECK(w == WAIT_OBJECT_0 && SuspendThread(th) == 0 && TerminateThread(th, 9));
    CHECK(WaitForSingleObject(th, 0) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == 9);
    CloseHandle(th);
    SetEvent(tls_release);
    next = CreateThread(NULL, 0, tls_start_fn, (void *)8, 0, NULL);
    w = WaitForSingleObject(next, 10000);
    if (w != WAIT_OBJECT_0) { printf("FAIL line %d: a thread suspended and terminated during its start blocks every later thread\nPROCESS FAIL\n", __LINE__); fflush(stdout); TerminateProcess(GetCurrentProcess(), 1); }
    CHECK(GetExitCodeThread(next, &code) && code == 8 && tls_start_ran == 2);
    CloseHandle(next); CloseHandle(tls_in_attach); CloseHandle(tls_release);
}

/* Bug: a thread terminated while it was inside CreateThread stayed parked in the locks a thread start takes
 * (the list of ended threads, the heap, libc's thread creation): every later CreateThread hung. */
static HANDLE kc_handles[4096];
static volatile LONG kc_n;
static DWORD WINAPI kc_nop(void *p) { (void)p; return 0; }
static DWORD WINAPI kc_creator(void *p)
{
    (void)p;
    for (;;) {   /* CreateThread and waits only: nothing else here takes a lock of the runtime's */
        HANDLE h = CreateThread(NULL, 0, kc_nop, NULL, 0, NULL);
        if (!h) continue;
        LONG i = InterlockedIncrement(&kc_n) - 1;
        if (i < 4096) kc_handles[i] = h;
        WaitForSingleObject(h, INFINITE);
    }
}
static void test_terminate_thread_creator(void)
{
    for (int round = 0; round < 150; round++) {
        kc_n = 0;
        HANDLE cr = CreateThread(NULL, 0, kc_creator, NULL, 0, NULL);
        Sleep(1 + round % 3);
        CHECK(TerminateThread(cr, 0));
        CloseHandle(cr);
        HANDLE next = CreateThread(NULL, 0, kc_nop, NULL, 0, NULL);
        if (!next || WaitForSingleObject(next, 10000) != WAIT_OBJECT_0) {
            printf("FAIL line %d: round %d: no thread starts after a thread was terminated inside CreateThread\nPROCESS FAIL\n", __LINE__, round); fflush(stdout);
            TerminateProcess(GetCurrentProcess(), 1);
        }
        CloseHandle(next);
        LONG n = kc_n < 4096 ? kc_n : 4096;
        for (LONG i = 0; i < n; i++) if (kc_handles[i]) { CloseHandle(kc_handles[i]); kc_handles[i] = NULL; }
    }
}

/* Thread memory. Bug: a thread's TEB, signal stack and TLS arrays (~90 KB) were never freed, and the
 * allocations were unchecked: a 32-bit process crashed once ~50000 threads had come and gone. Bug: a
 * CreateThread that failed (no stack) leaked the TEB and the thread object. */
static DWORD tm_tls[2];
static DWORD WINAPI tm_fn(void *p)
{
    /* a new thread starts with empty TLS slots and last error 0, also on recycled memory */
    DWORD ok = GetLastError() == 0 && !TlsGetValue(tm_tls[0]) && !TlsGetValue(tm_tls[1]);
    TlsSetValue(tm_tls[0], &ok); TlsSetValue(tm_tls[1], &ok); SetLastError(0x1234);
    return ok ? 0x77 + (DWORD)(ULONG_PTR)p : 1;
}
static DWORD WINAPI tm_creator(void *p)
{
    DWORD bad = 0;
    for (int i = 0; i < 400; i++) {
        HANDLE h[4]; DWORD code;
        for (int k = 0; k < 4; k++) h[k] = CreateThread(NULL, 0, tm_fn, (void *)(ULONG_PTR)k, k & 1 ? CREATE_SUSPENDED : 0, NULL);
        for (int k = 0; k < 4; k++) {
            if (!h[k]) { bad++; continue; }
            if (k & 1) ResumeThread(h[k]);
            if (WaitForSingleObject(h[k], 20000) != WAIT_OBJECT_0 || !GetExitCodeThread(h[k], &code) || code != 0x77u + k) bad++;
            CloseHandle(h[k]);
        }
    }
    (void)p;
    return bad;
}
static SIZE_T private_bytes(void)
{
    struct { DWORD cb, faults; SIZE_T v[9]; } pm;   /* PROCESS_MEMORY_COUNTERS_EX: v[8] PrivateUsage */
    BOOL (WINAPI *gpmi)(HANDLE, void *, DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernel32"), "K32GetProcessMemoryInfo");
    memset(&pm, 0, sizeof pm);
    CHECK(gpmi && gpmi(GetCurrentProcess(), &pm, sizeof pm));
    return pm.v[8];
}
static DWORD tm_idx[80];
static void tm_slots(void)
{
    for (int i = 0; i < 80; i++) tm_idx[i] = TlsAlloc();   /* one of the first 64 slots and one expansion slot */
    tm_tls[0] = tm_idx[0]; tm_tls[1] = tm_idx[79];
    CHECK(tm_tls[1] != TLS_OUT_OF_INDEXES && tm_tls[1] >= 64);
    for (int i = 0; i < 64; i++) { HANDLE h = CreateThread(NULL, 0, tm_fn, NULL, 0, NULL); WaitForSingleObject(h, INFINITE); CloseHandle(h); }
}
static void test_thread_memory(void)
{
    DWORD code;
    tm_slots();
    int n = sizeof(void *) == 4 ? 20000 : 8000, made = 0, good = 0;   /* 32-bit: 50000 unfreed threads were the whole address space */
    SIZE_T before = private_bytes();
    for (int i = 0; i < n; i++) {
        HANDLE h = CreateThread(NULL, 0, tm_fn, NULL, 0, NULL);
        if (!h) break;
        made++;
        if (WaitForSingleObject(h, 20000) == WAIT_OBJECT_0 && GetExitCodeThread(h, &code) && code == 0x77) good++;
        CloseHandle(h);
    }
    SIZE_T after = private_bytes();
    CHECK(made == n && good == n);
    /* what stays per ended thread is far below the 8 KiB of a TEB */
    if (after > before + (SIZE_T)n * 2048) { printf("FAIL: %d threads left %lu KiB behind\n", n, (unsigned long)((after - before) / 1024)); fails++; }
    for (int i = 0; i < 80; i++) TlsFree(tm_idx[i]);
}
static void test_thread_creators(void)
{
    DWORD code;
    tm_slots();
    /* threads starting and ending on several threads at once */
    HANDLE cr[6];
    for (int i = 0; i < 6; i++) cr[i] = CreateThread(NULL, 0, tm_creator, NULL, 0, NULL);
    for (int i = 0; i < 6; i++) { CHECK(WaitForSingleObject(cr[i], 120000) == WAIT_OBJECT_0 && GetExitCodeThread(cr[i], &code) && code == 0); CloseHandle(cr[i]); }

    /* a stack that cannot be reserved: a clean failure, nothing left behind, later threads still start */
    SIZE_T huge = sizeof(void *) == 4 ? 0x7FFF0000u : (SIZE_T)1 << (sizeof(void *) * 8 - 17);
    SIZE_T before = private_bytes();
    for (int i = 0; i < 3000; i++) {
        DWORD tid = 0xdeadbeef;
        SetLastError(0xdeadbeef);
        HANDLE h = CreateThread(NULL, huge, tm_fn, NULL, i & 1 ? STACK_SIZE_PARAM_IS_A_RESERVATION : 0, &tid);
        if (h || GetLastError() != ERROR_NOT_ENOUGH_MEMORY || tid != 0xdeadbeef) { CHECK(!h); CHECK(GetLastError() == ERROR_NOT_ENOUGH_MEMORY); CHECK(tid == 0xdeadbeef); if (h) { TerminateThread(h, 0); CloseHandle(h); } break; }
    }
    SIZE_T after = private_bytes();
    if (after > before + 3000 * 2048) { printf("FAIL: 3000 failed CreateThread calls left %lu KiB behind\n", (unsigned long)((after - before) / 1024)); fails++; }
    HANDLE h = CreateThread(NULL, 0x10000, tm_fn, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(h && WaitForSingleObject(h, 20000) == WAIT_OBJECT_0 && GetExitCodeThread(h, &code) && code == 0x77);
    CloseHandle(h);
    for (int i = 0; i < 80; i++) TlsFree(tm_idx[i]);
}


/* ---- tt_thread lifetime (TitaniaRegionTest-free; "threadlife" runs this alone) ----
 * Bug: a thread's tt_thread (320 bytes), its suspension context (1.2 KiB once it had been suspended) and its
 * description were never freed: a program that runs short jobs on new threads grew without end. They go now
 * once the host thread is gone and the last handle is closed; handles, OpenThread, waits and exit codes keep
 * working on an ended thread for as long as a handle exists. */
static HANDLE tl_go;
static DWORD WINAPI tl_job(void *p)
{
    SetThreadDescription(GetCurrentThread(), L"short job with a name");
    WaitForSingleObject(tl_go, INFINITE);
    return (DWORD)(ULONG_PTR)p;
}
static DWORD WINAPI tl_quick(void *p) { return (DWORD)(ULONG_PTR)p; }
static volatile LONG tl_stop, tl_bad, tl_rounds;
/* one round: a thread is started; another thread waits on a duplicate of its handle and closes it while this one
 * reads its exit code, opens it by ID and closes its handle, in either order */
static DWORD WINAPI tl_closer(void *p) { HANDLE h = p; if (WaitForSingleObject(h, 10000) != WAIT_OBJECT_0) InterlockedIncrement(&tl_bad); CloseHandle(h); return 0; }
static DWORD WINAPI tl_racer(void *arg)
{
    for (unsigned i = (unsigned)(ULONG_PTR)arg; !tl_stop; i++) {
        DWORD tid = 0, code = 0;
        HANDLE h = CreateThread(NULL, 0, tl_quick, (void *)(ULONG_PTR)(i & 0xFFFF), 0, &tid), d = NULL;
        if (!h) { InterlockedIncrement(&tl_bad); continue; }
        DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS);
        HANDLE c = d ? CreateThread(NULL, 0, tl_closer, d, 0, NULL) : NULL;
        if (!c) InterlockedIncrement(&tl_bad);
        if (i & 1) Sleep(0);
        /* h is open: always found. (Bug: CreateThread gave tid 0 when the thread started and ended while the creator
         * was preempted inside tt_thread_id: OpenThread(0) failed here.) */
        HANDLE o = OpenThread(SYNCHRONIZE | THREAD_QUERY_INFORMATION, FALSE, tid);
        if (!o) InterlockedIncrement(&tl_bad);
        if (WaitForSingleObject(h, 10000) != WAIT_OBJECT_0 || !GetExitCodeThread(h, &code) || code != (i & 0xFFFF)) InterlockedIncrement(&tl_bad);
        if (o && (!GetExitCodeThread(o, &code) || code != (i & 0xFFFF) || GetThreadId(o) != tid)) InterlockedIncrement(&tl_bad);
        if (i & 2) { CloseHandle(h); if (o) CloseHandle(o); } else { if (o) CloseHandle(o); CloseHandle(h); }
        if (c) { WaitForSingleObject(c, 10000); CloseHandle(c); }
        InterlockedIncrement(&tl_rounds);
    }
    return 0;
}
/* what the process heap keeps of freed memory for the next blocks */
static SIZE_T heap_free(void)
{
    struct { DWORD cb; SIZE_T allocated, committed, reserved, max; } hs = { sizeof hs };   /* HEAP_SUMMARY */
    BOOL (WINAPI *summary)(HANDLE, DWORD, void *) = (void *)GetProcAddress(GetModuleHandleA("kernelbase"), "HeapSummary");
    CHECK(summary && summary(GetProcessHeap(), 0, &hs) && hs.committed > hs.allocated);
    return hs.committed - hs.allocated;
}
/* one of them: it runs, is suspended when round > 0 (round 2 also reads its context), and ends. false: there is no thread */
static BOOL ended_thread(int i, int round)
{
    DWORD code;
    ResetEvent(tl_go);
    HANDLE h = CreateThread(NULL, 0, tl_job, (void *)(ULONG_PTR)i, 0, NULL);
    if (!h) { CHECK(h != NULL); return FALSE; }
    if (round) {
        Sleep(0);
        CHECK(SuspendThread(h) != (DWORD)-1);
        if (round == 2) { CONTEXT ctx; memset(&ctx, 0, sizeof ctx); ctx.ContextFlags = CONTEXT_CONTROL; CHECK(GetThreadContext(h, &ctx)); }
        CHECK(ResumeThread(h) != (DWORD)-1);
    }   /* (its suspension context) */
    SetEvent(tl_go);
    CHECK(WaitForSingleObject(h, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(h, &code) && code == (DWORD)i);
    CloseHandle(h);
    return TRUE;
}
/* round 0: named; round 1: suspended once; round 2: suspended once with GetThreadContext */
static void ended_threads_n(int round, int n, int all)
{
    const char *kind = round == 2 ? "suspended with context" : round ? "suspended once" : "named";
    tl_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    {
        SIZE_T before = 0, kept = 0, late = 0;
        int i = 0;
        for (; i < n + 500; i++) {
            if (i == 500) { before = private_bytes(); kept = before - heap_free(); }   /* (after the stack cache and the heap have settled) */
            if (i == all - 3500) late = private_bytes();
            if (!ended_thread(i, round)) break;
        }
        SIZE_T after = private_bytes();
        if (after > before + (SIZE_T)n * 160) { printf("FAIL: %d ended threads (%s) left %lu bytes each\n", n, kind, (unsigned long)((after - before) / n)); fails++; }
        printf("%d threads: %ld bytes\n", n, (long)(after - before));
        for (; i < all + 500; i++) {
            if (i == all - 3500) late = private_bytes();
            if (!ended_thread(i, round)) break;
        }
        after = private_bytes();
        if (after > late + 4000 * 24) { printf("FAIL: the last 4000 ended threads (%s) left %lu bytes each\n", kind, (unsigned long)((after - late) / 4000)); fails++; }
        const SIZE_T bare = after - heap_free();
        if (bare > kept + (SIZE_T)all * (sizeof(void *) == 4 ? 5 : 16)) { printf("FAIL: %d ended threads (%s) left %lu bytes each beside the heap's free memory\n", all, kind, (unsigned long)((bare - kept) / all)); fails++; }
        printf("%d threads: %ld bytes, the last 4000 %ld, without the heap's free memory %ld\n", all, (long)(after - before), (long)(after - late), (long)(bare - kept));
    }
    CloseHandle(tl_go);
}
static void test_threads_named(void) { int n = sizeof(void *) == 4 ? 12000 : 20000; ended_threads_n(0, n, sizeof(void *) == 4 ? 18500 : n); }   /* i386 heap settled around 14500 before NCE-1 */
static void test_threads_suspended(void) { int n = sizeof(void *) == 4 ? 9250 : 10000; ended_threads_n(1, n, n); }
static void test_threads_suspended_ctx(void) { int n = sizeof(void *) == 4 ? 9250 : 10000; ended_threads_n(2, n, n); }
static void test_thread_lifetime(void)
{
    DWORD code;
    /* an ended thread whose handle outlives it: everything still answers, the ID stays valid until the last close */
    DWORD tid;
    HANDLE h = CreateThread(NULL, 0, tl_quick, (void *)55, 0, &tid);
    CHECK(WaitForSingleObject(h, 5000) == WAIT_OBJECT_0);
    for (int i = 0; i < 200; i++) { HANDLE x = CreateThread(NULL, 0, tl_quick, NULL, 0, NULL); WaitForSingleObject(x, 5000); CloseHandle(x); }   /* reaped by now */
    WCHAR *desc = NULL;
    CHECK(GetExitCodeThread(h, &code) && code == 55 && GetThreadId(h) == tid && WaitForSingleObject(h, 0) == WAIT_OBJECT_0);
    CHECK(SUCCEEDED(GetThreadDescription(h, &desc)) && desc); LocalFree(desc);
    CHECK(GetThreadPriority(h) != THREAD_PRIORITY_ERROR_RETURN);
    HANDLE o = OpenThread(SYNCHRONIZE, FALSE, tid);
    CHECK(o != NULL);
    CHECK(CloseHandle(h));
    if (o) { CHECK(WaitForSingleObject(o, 0) == WAIT_OBJECT_0); CHECK(CloseHandle(o)); }
    SetLastError(0xdeadbeef);
    CHECK(GetExitCodeThread(h, &code) == FALSE && GetLastError() == ERROR_INVALID_HANDLE);   /* closed */
}
static void test_thread_races(void)
{
    /* races: ends, waits, OpenThread and closes on several threads at once */
    tl_stop = tl_bad = tl_rounds = 0;
    HANDLE r[4];
    for (int i = 0; i < 4; i++) r[i] = CreateThread(NULL, 0, tl_racer, (void *)(ULONG_PTR)(i * 1000), 0, NULL);
    Sleep(3000);
    tl_stop = 1;
    for (int i = 0; i < 4; i++) { CHECK(WaitForSingleObject(r[i], 30000) == WAIT_OBJECT_0); CloseHandle(r[i]); }
    CHECK(tl_bad == 0 && tl_rounds > 100);
    if (tl_bad || tl_rounds <= 100) printf("  threadlife races: %ld bad, %ld rounds\n", (long)tl_bad, (long)tl_rounds);
}

/* No-suspend regions. Bug: SuspendThread stopped a thread wherever it was, also inside Titania's own locks
 * (handle table, heap arenas, loader, thread list, environment, atoms, registry, named objects), and
 * TerminateThread ended it there: the next thread that needed the lock hung, here the suspender itself, which
 * is what a garbage collector or a sampling profiler does (stop a thread, then allocate, close handles, look up
 * modules). Windows stops a thread only outside its kernel's locks. Each kind of work below runs on a worker
 * that is suspended (or terminated) at arbitrary points while this thread does the same work. */
#include <tlhelp32.h>
static volatile LONG sl_stop, sl_iter, sl_phase, sl_started;
static DWORD WINAPI sl_nop(void *p) { return (DWORD)(ULONG_PTR)p; }
enum { SL_KINDS = 10 };
static const char *const sl_names[SL_KINDS] = { "handle table", "heap", "loader", "virtual memory", "environment/TLS/atoms", "thread start", "registry", "named objects",
                                                "stdio in the runtime (VirtualQuery of host memory, memory status)", "heap trim" };
#ifdef _WIN64
#define SL_PC(c) ((c).Rip)
#define SL_SP(c) ((c).Rsp)
#else
#define SL_PC(c) ((c).Eip)
#define SL_SP(c) ((c).Esp)
#endif
static void sl_work(int kind, unsigned i)
{
    HANDLE self = GetCurrentProcess();
    switch (kind) {
    case 0: {
        HANDLE e = CreateEventW(NULL, FALSE, FALSE, NULL), d = NULL;
        DuplicateHandle(self, e, self, &d, 0, FALSE, DUPLICATE_SAME_ACCESS);
        SetEvent(d); WaitForSingleObject(e, 0);
        CloseHandle(d); CloseHandle(e);
        break;
    }
    case 1: {
        void *p = HeapAlloc(GetProcessHeap(), 0, 150000 + (i & 0xFFFF)), *q = malloc(40 + (i & 1023)), *r = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 3000);
        r = HeapReAlloc(GetProcessHeap(), 0, r, 9000 + (i & 255));
        HeapFree(GetProcessHeap(), 0, p); free(q); HeapFree(GetProcessHeap(), 0, r);
        break;
    }
    case 2: {
        WCHAR b[300]; HMODULE k = GetModuleHandleW(L"kernel32.dll"), m;
        GetModuleFileNameW(k, b, 300); GetProcAddress(k, "CreateFileW");
        m = LoadLibraryW(L"version.dll"); if (m) FreeLibrary(m);
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (const WCHAR *)sl_nop, &m); if (m) FreeLibrary(m);
        break;
    }
    case 3: {
        MEMORY_BASIC_INFORMATION mi; DWORD old;
        void *v = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        VirtualQuery(v, &mi, sizeof mi); VirtualProtect(v, 0x1000, PAGE_READONLY, &old); VirtualFree(v, 0, MEM_RELEASE);
        break;
    }
    case 4: {
        WCHAR b[64]; DWORD t; ATOM a;
        SetEnvironmentVariableW(L"TT_SL", (i & 1) ? L"x" : L"a longer value"); GetEnvironmentVariableW(L"TT_SL", b, 64);
        t = TlsAlloc(); TlsFree(t); t = FlsAlloc(NULL); FlsFree(t);
        a = GlobalAddAtomW(L"tt_sl_atom"); GlobalDeleteAtom(a);
        break;
    }
    case 5: {
        HANDLE th = CreateThread(NULL, 0, sl_nop, NULL, 0, NULL);
        if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }
        break;
    }
    case 6: {
        HKEY k; DWORD v = i, n = sizeof v;
        if (!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\tt_sl", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) {
            RegSetValueExW(k, L"v", 0, REG_DWORD, (const BYTE *)&v, sizeof v); RegQueryValueExW(k, L"v", NULL, NULL, (BYTE *)&v, &n); RegCloseKey(k);
        }
        break;
    }
    case 8: {   /* the runtime reads /proc files with stdio for these: libc's stream-list lock (bug: a thread stopped inside
                   fopen held it, and the suspender's next fopen, in VirtualQuery, waited for good) */
        MEMORY_BASIC_INFORMATION mi; MEMORYSTATUSEX ms = { sizeof ms };
        VirtualQuery((void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "Sleep"), &mi, sizeof mi);
        GlobalMemoryStatusEx(&ms);
        break;
    }
    case 9: {   /* malloc_trim takes every arena's lock inside libc (bug: stopped there, the suspender's next allocation hung) */
        void *p;
        HeapCompact(GetProcessHeap(), 0); _heapmin();
        p = HeapAlloc(GetProcessHeap(), 0, 5000 + (i & 1023)); HeapFree(GetProcessHeap(), 0, p);
        break;
    }
    case 7: {
        HANDLE m = CreateMutexW(NULL, FALSE, L"tt_sl_named"), o = OpenMutexW(SYNCHRONIZE, FALSE, L"tt_sl_named");
        HANDLE s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x1000, L"tt_sl_section");
        if (o) CloseHandle(o);
        if (s) CloseHandle(s);
        if (m) CloseHandle(m);
        break;
    }
    }
}
static DWORD WINAPI sl_worker(void *p)
{
    int kind = (int)(ULONG_PTR)p; unsigned i = 0;
    InterlockedIncrement(&sl_started);
    while (!sl_stop) {
        sl_work(kind, i++);
        InterlockedIncrement(&sl_iter);
        if (kind == 8) for (volatile int k = 0; k < 5000; k++) {}   /* brief guest window between stdio /proc scans so SuspendThread finishes instead of spinning on busy */
    }
    return 0x55;
}
static HANDLE sl_done;
static DWORD WINAPI sl_watchdog(void *p)
{
    (void)p;
    for (LONG last = -1;;) {   /* 30 s without a step: something holds a lock for good */
        if (WaitForSingleObject(sl_done, 30000) == WAIT_OBJECT_0) return 0;
        LONG now = sl_phase;
        if (now == last) {
            printf("FAIL: suspend/terminate inside Titania's locks: stuck in step %ld (%s, %s)\nPROCESS FAIL\n", now >> 16, sl_names[((now >> 8) & 15) % SL_KINDS],
                   (now & 3) == 0 ? "SuspendThread" : (now & 3) == 1 ? "TerminateThread" : "all threads suspended");
            fflush(stdout);
            if (GetEnvironmentVariableA("TT_SL_HANG", NULL, 0)) Sleep(120000);   /* time to look at it (kill -ABRT, coredumpctl) */
            TerminateProcess(GetCurrentProcess(), 1);
        }
        last = now;
    }
}
static void WINAPI sl_pool_work(void *p, BOOLEAN fired) { (void)p; (void)fired; }
static DWORD WINAPI sl_pool_item(void *p) { SetEvent((HANDLE)p); return 0; }
static volatile LONG cd_started, cd_target_ran;
static DWORD WINAPI cd_target(void *p) { (void)p; InterlockedIncrement(&cd_target_ran); return 0; }
static DWORD WINAPI cd_creator(void *p)
{
    (void)p;
    p_region(21, 600);   /* this CreateThread waits 600 ms between listing the new thread and starting it */
    InterlockedIncrement(&cd_started);
    HANDLE h = CreateThread(NULL, 0, cd_target, NULL, 0, NULL);
    if (h) CloseHandle(h);
    return 0;
}
static volatile LONG cf_started;
static DWORD WINAPI cf_creator(void *p)
{
    (void)p;
    p_region(22, 600);   /* this CreateThread's host thread fails to start; it waits 600 ms before cleaning up */
    InterlockedIncrement(&cf_started);
    HANDLE h = CreateThread(NULL, 0, cd_target, NULL, 0, NULL);
    if (h) CloseHandle(h);
    return 0;
}
static DWORD WINAPI cd_snapshot(void *p)
{
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (s != INVALID_HANDLE_VALUE) CloseHandle(s);
    SetEvent((HANDLE)p);
    return 0;
}
static volatile LONG bind_ran; static volatile DWORD bind_result;
static DWORD WINAPI bind_target(void *p) { (void)p; InterlockedIncrement(&bind_ran); return 0; }
static DWORD WINAPI bind_suspender(void *p)
{
    if (p_region(20, 300) != 0) { bind_result = 98; SetEvent((HANDLE)p); return 0; }   /* the next thread start: the target's */
    HANDLE h = CreateThread(NULL, 0, bind_target, NULL, 0, NULL);
    DWORD r = SuspendThread(h);   /* its signal lands while the new thread sleeps after publishing its tid */
    if (r == 0 && bind_ran) r = 99;   /* it ran its start routine although suspended */
    bind_result = r;
    SetEvent((HANDLE)p);
    ResumeThread(h);
    WaitForSingleObject(h, 5000);
    CloseHandle(h);
    return 0;
}
/* A thread that stays inside one of Titania's no-suspend regions (blocking I/O under a lock): the suspender
 * gives up waiting after 250 ms, and the thread stops itself when it comes out, before any program code. */
static BOOL have_regions(void)
{
    p_region = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    if (p_region && p_region(0, 0) == 0) return TRUE;
    CHECK(!test_hooks_on()); printf("skip: no TitaniaRegionTest (TITANIA_TEST_HOOKS=1)\n");
    return FALSE;
}
static void test_thread_start_windows(void)
{
    if (!have_regions()) return;
    /* review F1: a thread bound its TEB only after publishing its thread id. A SuspendThread whose signal landed
     * in between found "no Titania thread" and was never acknowledged: the thread ran on although SuspendThread
     * returned, or (a thread that does not end) the suspender waited forever holding the suspend lock, and every
     * later SuspendThread/ResumeThread and ExitProcess with it. Op 20 widens that window to 300 ms. */
    {
        bind_ran = 0;
        HANDLE done = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE s = CreateThread(NULL, 0, bind_suspender, done, 0, NULL);
        DWORD w = WaitForSingleObject(done, 5000);
        CHECK(w == WAIT_OBJECT_0);
        if (w != WAIT_OBJECT_0) { printf("SuspendThread of a thread that is just binding its TEB never returned\n"); fflush(stdout); }
        else {
            CHECK(bind_result == 0);   /* previous count 0, stopped, resumed */
            if (bind_result) printf("bind suspend result %lu\n", bind_result);
            CHECK(WaitForSingleObject(s, 5000) == WAIT_OBJECT_0);
            CHECK(bind_ran == 1);
        }
        CloseHandle(s); CloseHandle(done);
    }

    /* a thread terminated inside CreateThread after the new thread was listed and before it was started left a
     * listed thread without a tid: every later Toolhelp snapshot (and SuspendThread of it) waited for it for good
     * (seen as the stop-the-world step of test_suspend_in_locks hanging now and then). Op 21 widens that window. */
    {
        cd_started = cd_target_ran = 0;
        HANDLE c = CreateThread(NULL, 0, cd_creator, NULL, 0, NULL);
        for (int k = 0; k < 500 && !cd_started; k++) Sleep(10);
        Sleep(200);   /* inside the window */
        CHECK(TerminateThread(c, 7) && WaitForSingleObject(c, 5000) == WAIT_OBJECT_0);
        CloseHandle(c);
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE sn = CreateThread(NULL, 0, cd_snapshot, ev, 0, NULL);
        DWORD w = WaitForSingleObject(ev, 5000);
        CHECK(w == WAIT_OBJECT_0);
        if (w != WAIT_OBJECT_0) { printf("Toolhelp snapshot waits for a thread whose creator was terminated in CreateThread\n"); fflush(stdout); }
        else {
            for (int k = 0; k < 300 && !cd_target_ran; k++) Sleep(10);
            CHECK(cd_target_ran == 1);   /* the thread was created: it runs */
            CHECK(WaitForSingleObject(sn, 5000) == WAIT_OBJECT_0);
        }
        CloseHandle(sn); CloseHandle(ev);
    }

    /* review R2: when the host thread failed to start, CreateThread left the region before taking the new thread
     * off the list: a creator terminated there left the same listed thread without a tid. Op 22 fails the start
     * and widens the window before the cleanup. */
    {
        cf_started = cd_target_ran = 0;
        HANDLE c = CreateThread(NULL, 0, cf_creator, NULL, 0, NULL);
        for (int k = 0; k < 500 && !cf_started; k++) Sleep(10);
        Sleep(200);   /* inside the window */
        CHECK(TerminateThread(c, 7) && WaitForSingleObject(c, 5000) == WAIT_OBJECT_0);
        CloseHandle(c);
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE sn = CreateThread(NULL, 0, cd_snapshot, ev, 0, NULL);
        DWORD w = WaitForSingleObject(ev, 5000);
        CHECK(w == WAIT_OBJECT_0);
        if (w != WAIT_OBJECT_0) { printf("Toolhelp snapshot waits for a thread whose start failed in a terminated creator\n"); fflush(stdout); }
        else CHECK(WaitForSingleObject(sn, 5000) == WAIT_OBJECT_0);
        CHECK(cd_target_ran == 0);   /* the start failed: it never ran */
        CloseHandle(sn); CloseHandle(ev);
        /* op 22 with no delay: CreateThread fails with ERROR_NOT_ENOUGH_MEMORY, a later one works */
        p_region(22, 0);
        SetLastError(0xdeadbeef);
        HANDLE f = CreateThread(NULL, 0, cd_target, NULL, 0, NULL);
        CHECK(!f && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
        f = CreateThread(NULL, 0, cd_target, NULL, 0, NULL);
        CHECK(f && WaitForSingleObject(f, 5000) == WAIT_OBJECT_0 && cd_target_ran == 1);
        if (f) CloseHandle(f);
    }

}

static void test_regions(void)
{
    if (!have_regions()) return;
    CHECK(p_region(9, 0) == -1 && p_region(23, 0) == -1 && p_region(-1, 5) == -1);   /* unknown ops */
    /* bug: every lock and unlock of a recursive mutex that is no region scanned the table of named regions */
    CHECK(p_region(1, 0) == 0);
    CHECK(p_region(1, 10000) == 0);

    rg_count = rg_stop = rg_started = 0;
    HANDLE h = CreateThread(NULL, 0, rg_holder, (void *)(ULONG_PTR)2500, 0, NULL);
    for (int k = 0; k < 1000 && !rg_started; k++) Sleep(10);
    CHECK(rg_started == 1);
    Sleep(300);   /* inside the region by now, for another 2.2 s */
    DWORD t0 = GetTickCount();
    CHECK(SuspendThread(h) == 0);
    DWORD took = GetTickCount() - t0;
    CHECK(took >= 200 && took < 1500);   /* 250 ms: not at once (it is not stopped), not when it comes out */
    if (took < 200 || took >= 1500) printf("SuspendThread of a thread in a region took %lu ms\n", took);
    CHECK(SuspendThread(h) == 1 && ResumeThread(h) == 2);   /* counted, no second wait needed for the count */
    CONTEXT c; memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_CONTROL;
    CHECK(GetThreadContext(h, &c));   /* what it was doing when the request arrived */
    CHECK(WaitForSingleObject(h, 3000) == WAIT_TIMEOUT);   /* the region is over */
    CHECK(rg_count == 0);             /* it stopped itself on the way out: none of the program's code ran */
    CHECK(ResumeThread(h) == 1);
    for (int k = 0; k < 500 && !rg_count; k++) Sleep(10);
    CHECK(rg_count > 0);
    rg_stop = 1;
    CHECK(WaitForSingleObject(h, 10000) == WAIT_OBJECT_0);
    CloseHandle(h);

    CHECK(p_region(46, 0) == 0);   /* the merge: one XMM register changed, the others keep their live values */
}

static void test_exit_in_regions(void)
{
    if (!have_regions()) return;
    /* bug: ExitProcess stopped the other threads one after the other, 250 ms for each one inside a region: with
     * 24 of them the 5 s watchdog ended the process before DLL_PROCESS_DETACH */
    {
        char o[2048]; DWORD code = 0, t1 = GetTickCount();
        CHECK(run_child(L"exitregions", o, sizeof o, &code) && code == 12);
        DWORD took = GetTickCount() - t1;
        CHECK(strstr(o, "[dll detach exit]") != NULL);
        CHECK(took < 3500);
        if (code != 12 || took >= 3500 || !strstr(o, "[dll detach exit]")) printf("exitregions child (%lu ms, code %lu) said: %s\n", took, code, o);
    }
}
static void end_context_child(struct kid *k, int v)
{
    DWORD want = v == 2 || v == 4 ? 63u : 61u, code = 0;
    char o[512];
    CHECK(end_child(k, o, sizeof o, &code) && code == want);
    if (code != want) printf("rgnctx %d child: code %lu, said: %s\n", v, code, o);
}
static void test_region_contexts(void)
{
    if (!have_regions()) return;
    /* bug: SetThreadContext on a thread suspended inside a region applied the whole context taken there when the
     * thread left the region and stopped: a GetThreadContext/SetThreadContext round trip (a GC or profiler walking
     * the suspended threads) sent it back into the region on a stack that had moved on (i386: "execute of address
     * 0" under load) with its region count already down. Only the registers the program changed apply there. */
    /* bug: the real stop replaced the context shown inside the region but kept merging against it: a second
     * GetThreadContext returned another context (3), registers set to their stale values (often 0) were dropped (4) */
    struct kid k[5];   /* (each sits out its region, 1 s and more: four wait at the same time) */
    for (int v = 0; v < 5; v++) {
        if (v == 4) end_context_child(&k[0], 0);
        WCHAR a[32]; swprintf(a, 32, L"rgnctx %d", v);
        start_child(&k[v], a);
    }
    for (int v = 1; v < 5; v++) end_context_child(&k[v], v);
}
/* bug: a thread suspended inside a call into Titania (a wait) showed Titania's registers: stack walks of debuggers
 * and crash reporters met host frames, a SetThreadContext that moved the stack pointer left it in a dead part of the
 * host stack, and the trap flag trapped in host code ("fatal signal 5"). It shows the program's last frame and a
 * Set applies on the return to the program (pectx in child()). */
static void test_pe_frame_context(void)
{
    struct kid k[10];   /* (they mostly sleep: four at the same time) */
    for (int v = 0; v < 13; v++) {
        char o[512]; DWORD code = 0; WCHAR a[32];
        if (v < 10) { swprintf(a, 32, L"pectx %d", v); start_child(&k[v], a); }
        if (v < 3) continue;
        CHECK(end_child(&k[v - 3], o, sizeof o, &code) && code == 0);
        if (code != 0) printf("pectx %d child: code %lu, said: %s\n", v - 3, code, o);
    }
}
#ifdef _WIN64
#define SL_PCREG Rip
#define SL_SPREG Rsp
#else
#define SL_PCREG Eip
#define SL_SPREG Esp
#endif
static volatile LONG sx_stop, sx_count;
static DWORD WINAPI sx_spin(void *p) { (void)p; while (!sx_stop) sx_count++; return 0; }
static void sx_alt(void) { ExitThread(77); }
/* suspension and context calls at unusual places */
static void test_suspend_edges(void)
{
    /* bug: the stop signal's handler read the two bytes before the interrupted PC: a thread running at the first
     * byte of a page with an unreadable page below it (JIT code, a trampoline) crashed the process when suspended */
    {
        unsigned char *base = VirtualAlloc(NULL, 0x20000, MEM_RESERVE, PAGE_NOACCESS);
        unsigned char *code = base ? VirtualAlloc(base + 0x10000, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READWRITE) : NULL;
        CHECK(code != NULL);
        if (code) {
            code[0] = 0xEB; code[1] = 0xFE;   /* jmp self */
            HANDLE t = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)(void *)code, NULL, 0, NULL);
            CHECK(t != NULL);
            Sleep(100);
            for (int i = 0; i < 5; i++) {
                CONTEXT c; memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_CONTROL;
                CHECK(SuspendThread(t) == 0);
                CHECK(GetThreadContext(t, &c) && (void *)(ULONG_PTR)c.SL_PCREG == (void *)code);
                CHECK(ResumeThread(t) == 1);
            }
            CHECK(TerminateThread(t, 5) && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
            CloseHandle(t);
        }
    }
    /* bug: SuspendThread on top of CREATE_SUSPENDED, then a context call: 250 ms, then a read through a NULL pointer.
     * The calls return and take the thread's initial context, as on Windows (test_initial_context). */
    {
        sx_stop = 0; sx_count = 0;
        HANDLE t = CreateThread(NULL, 0, sx_spin, NULL, CREATE_SUSPENDED, NULL);
        CHECK(SuspendThread(t) == 1);
        CONTEXT c; memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_CONTROL;
        DWORD t0 = GetTickCount();
        CHECK(GetThreadContext(t, &c) && c.SL_PCREG && c.SL_SPREG);
        CHECK(SetThreadContext(t, &c));
        CHECK(GetTickCount() - t0 < 200);
        CHECK(sx_count == 0);
        CHECK(ResumeThread(t) == 2 && ResumeThread(t) == 1);
        for (int k = 0; k < 500 && !sx_count; k++) Sleep(10);
        CHECK(sx_count > 0);
        /* bug: a second SetThreadContext with other ContextFlags replaced the first one's flags: the first call's
         * registers were not applied on resume */
        CONTEXT full; memset(&full, 0, sizeof full); full.ContextFlags = CONTEXT_FULL;
        CHECK(SuspendThread(t) == 0 && GetThreadContext(t, &full));
        c = full; c.ContextFlags = CONTEXT_CONTROL;
        c.SL_PCREG = (ULONG_PTR)sx_alt;
        c.SL_SPREG = (c.SL_SPREG & ~(ULONG_PTR)15) - 512 - sizeof(void *);
        CHECK(SetThreadContext(t, &c));
        full.ContextFlags = CONTEXT_INTEGER;
        CHECK(SetThreadContext(t, &full));
        CHECK(ResumeThread(t) == 1);
        DWORD code = 0;
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 77);
        sx_stop = 1;
        if (code != 77) { WaitForSingleObject(t, 5000); }
        CloseHandle(t);
    }
    /* bug: the CRT's stream-table lock is held across the open of the file and was no no-suspend region: a thread
     * suspended inside fopen kept it and the suspender's own fopen waited for good */
    {
        char o[512]; DWORD code = 0;
        CHECK(run_child(L"fopensusp", o, sizeof o, &code) && code == 13);
        CHECK(strstr(o, "[fopensusp bad 0]") != NULL);
        if (code != 13 || !strstr(o, "[fopensusp bad 0]")) printf("fopensusp child (code %lu) said: %s\n", code, o);
    }
}
/* A thread that spends nearly all its time inside the host's libc: large zeroed allocations (calloc's memset),
 * copies, string scans. Every result is checked: the thread is stopped at the return from the libc call it is in,
 * through a trampoline in place of the return address, which must hand the result and the registers on unchanged. */
static volatile LONG sr_stop, sr_count, sr_bad;
static DWORD WINAPI sr_worker(void *p)
{
    (void)p;
    HANDLE heap = GetProcessHeap();
    static char src[70000], dst[70000];
    memset(src, 'a', sizeof src - 1);
    /* a block that stays above the one that comes and goes: the allocator hands the same block out again and
     * clears it inside calloc each time (nothing goes back to the system, nothing is fresh) */
    void *low = HeapAlloc(heap, 0, 300000), *guard = HeapAlloc(heap, 0, 300000);
    HeapFree(heap, 0, low);
    for (unsigned k = 0; !sr_stop; k++) {
        size_t n = 300000;
        unsigned char *m = HeapAlloc(heap, HEAP_ZERO_MEMORY, n);
        if (!m || m[0] || m[n / 2] || m[n - 1] || HeapSize(heap, 0, m) != n) sr_bad++;
        if (m) m[0] = m[n / 2] = m[n - 1] = 0x5A;
        if (!HeapFree(heap, 0, m)) sr_bad++;
        if (k & 255) { sr_count++; continue; }
        m = HeapAlloc(heap, 0, n);
        if (m && memset(m, 0x5A, n) != (void *)m) sr_bad++;
        unsigned char *m2 = m ? HeapReAlloc(heap, 0, m, n + 100000) : NULL;
        if (!m2 || m2[0] != 0x5A || m2[n - 1] != 0x5A) sr_bad++;
        if (!HeapFree(heap, 0, m2 ? m2 : m)) sr_bad++;
        if (memcpy(dst, src, sizeof src) != (void *)dst || dst[sizeof src - 2] != 'a') sr_bad++;
        if (strlen(dst) != sizeof src - 1) sr_bad++;
        if (memcmp(dst, src, sizeof src) != 0 || memchr(dst, 0, sizeof dst) != (void *)(dst + sizeof src - 1)) sr_bad++;
        char *d = _strdup(dst);
        if (!d || strcmp(d, src)) sr_bad++;
        free(d);
        void *c = calloc(3, 100000);
        if (!c || ((char *)c)[299999]) sr_bad++;
        free(c);
        sr_count++;
    }
    HeapFree(heap, 0, guard);
    return 0;
}
/* bug: such a thread was hardly ever met outside libc by signalling it again and again: SuspendThread took
 * 11-170 ms at worst (0.1-0.8 ms before threads were kept from stopping inside libc) */
static void test_suspend_in_libc(void)
{
    p_region = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    BOOL hooks = p_region && p_region(0, 0) == 0;
    LONG stops0 = hooks ? p_region(2, 0) : 0, busy0 = hooks ? p_region(3, 0) : 0;
    if (hooks) CHECK(stops0 >= 0 && busy0 >= 0);
    sr_stop = sr_count = sr_bad = 0;
    HANDLE t = CreateThread(NULL, 0, sr_worker, NULL, 0, NULL);
    CHECK(t != NULL);
    for (int k = 0; k < 500 && !sr_count; k++) Sleep(10);
    const int rounds = 3000;
    int moved = 0, ctx_bad = 0;
    LARGE_INTEGER f, a, b; QueryPerformanceFrequency(&f);
    double worst = 0, sum = 0;
    for (int i = 0; i < rounds; i++) {
        QueryPerformanceCounter(&a);
        DWORD r = SuspendThread(t);
        QueryPerformanceCounter(&b);
        double us = (double)(b.QuadPart - a.QuadPart) * 1e6 / (double)f.QuadPart;
        sum += us; if (us > worst) worst = us;
        if (r != 0) { CHECK(r == 0); break; }
        LONG c0 = sr_count;
        if (i % 3 == 0) {   /* the context of a thread stopped there can be read and written back */
            CONTEXT c; memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FULL;
            if (!GetThreadContext(t, &c) || !c.SL_PCREG || !c.SL_SPREG) ctx_bad++;
            else if (i % 9 == 0 && !SetThreadContext(t, &c)) ctx_bad++;
        }
        void *m = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 5000);   /* the allocator is not held by the stopped thread */
        HeapFree(GetProcessHeap(), 0, m);
        for (volatile int k = 0; k < 2000; k++) { }
        if (sr_count != c0) moved++;
        if (ResumeThread(t) != 1) { CHECK(!"ResumeThread"); break; }
        /* let it run on: a signal that follows the resume at once finds it where it was stopped the last time */
        QueryPerformanceCounter(&a);
        do QueryPerformanceCounter(&b); while ((b.QuadPart - a.QuadPart) * 1000000 / f.QuadPart < 40);
        if (!(i & 15)) Sleep(0);
    }
    sr_stop = 1;
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
    CloseHandle(t);
    CHECK(moved == 0);      /* it did not run while suspended */
    CHECK(ctx_bad == 0);
    CHECK(sr_bad == 0);     /* every result and every byte arrived */
    CHECK(sr_count > 0);
    printf("suspend in libc: %d rounds, avg %.1f us, worst %.1f us, %ld iterations\n", rounds, sum / rounds, worst, (long)sr_count);
    if (hooks) {
        LONG stops = p_region(2, 0) - stops0, busy = p_region(3, 0) - busy0;
        printf("suspend in libc: %ld stops at a return from libc, %ld busy answers\n", (long)stops, (long)busy);
        CHECK(stops > rounds / 20);      /* the mechanism took effect */
        CHECK(busy < rounds * 8);        /* (it was asked hundreds of times for one stop) */
    } else { CHECK(!test_hooks_on()); printf("skip: no TitaniaRegionTest (TITANIA_TEST_HOOKS=1)\n"); }
}
/* ---- what the stop at the return from a libc call must and must not do (TitaniaRegionTest ops 10-15) */
static volatile LONG sx_started, sx_res, sx_op, sx_ms;
static DWORD WINAPI sx_worker(void *p) { (void)p; sx_started = 1; sx_res = p_region(sx_op, sx_ms); return 0; }
static DWORD WINAPI sx_prober(void *go) { WaitForSingleObject((HANDLE)go, INFINITE); sx_res = p_region(10, 0); return 0; }
/* a thread spends ms inside the hook's libc loop; it is suspended and resumed all the while. The hook's result;
 * *stops: the stops taken at a return from libc in that time, *rounds: the suspensions */
static LONG spin_suspended(int op, DWORD ms, LONG *stops, int *rounds)
{
    LARGE_INTEGER f, a, b; QueryPerformanceFrequency(&f);
    sx_op = op; sx_ms = ms; sx_started = 0; sx_res = -99;
    HANDLE t = CreateThread(NULL, 0, sx_worker, NULL, 0, NULL);
    for (int k = 0; k < 5000 && !sx_started; k++) Sleep(1);
    Sleep(10);
    LONG s0 = p_region(2, 0);
    DWORD t0 = GetTickCount(); int n = 0;
    while (GetTickCount() - t0 < ms / 2) {   /* (it stays in the loop for the other half: nothing else of it is met) */
        if (SuspendThread(t) == (DWORD)-1) break;
        if (ResumeThread(t) != 1) break;
        n++;
        QueryPerformanceCounter(&a);
        do QueryPerformanceCounter(&b); while ((b.QuadPart - a.QuadPart) * 1000000 / f.QuadPart < 40);
    }
    *stops = p_region(2, 0) - s0; *rounds = n;
    CHECK(WaitForSingleObject(t, 30000) == WAIT_OBJECT_0);
    CloseHandle(t);
    return sx_res;
}
static volatile LONG sp_stop, sp_bad, sp_calls;
static DWORD WINAPI sp_parser(void *p)
{
    (void)p;
    while (!sp_stop) {
        double d = strtod("1234.5", NULL), e = 0; float g = 0;
        if (d != 1234.5) sp_bad++;
        if (atof("-0.125") != -0.125) sp_bad++;
        if (sscanf("1234.5 2.25", "%lf %f", &e, &g) != 2 || e != 1234.5 || g != 2.25f) sp_bad++;
        sp_calls++;
    }
    return 0;
}
static void test_suspend_return_rules(void)
{
    p_region = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    /* A thread that parses numbers while it is suspended again and again gets every result.
     * Bug: strtod, atof and sscanf("%lf") returned 0.0 when the thread was stopped at the return of the host's
     * strtod: the return trampoline kept rax/rdx only and the stop's code cleared xmm0. */
    {
        sp_stop = sp_bad = sp_calls = 0;
        HANDLE t = CreateThread(NULL, 0, sp_parser, NULL, 0, NULL);
        for (int k = 0; k < 500 && !sp_calls; k++) Sleep(10);
        for (int i = 0; i < 3000; i++) {
            if (SuspendThread(t) != 0) { CHECK(!"SuspendThread"); break; }
            if (ResumeThread(t) != 1) { CHECK(!"ResumeThread"); break; }
            if (!(i & 7)) Sleep(0);
        }
        sp_stop = 1;
        CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
        CloseHandle(t);
        CHECK(sp_bad == 0 && sp_calls > 0);
        if (sp_bad) printf("parsing under suspension: %ld wrong results of %ld rounds\n", (long)sp_bad, (long)sp_calls);
    }
    if (!p_region || p_region(0, 0) != 0) { CHECK(!test_hooks_on()); printf("skip: return trampoline rules (TITANIA_TEST_HOOKS=1)\n"); return; }
    LONG stops = 0, r; int rounds = 0;
    /* every register a function can return a result in passes the trampoline, with the stop taken (the same bug,
     * without the luck of meeting it: mask 4 = xmm0 was lost) */
    {
        HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE t = CreateThread(NULL, 0, sx_prober, go, 0, NULL);
        CHECK(SuspendThread(t) == 0 && ResumeThread(t) == 1);   /* (a thread that has been suspended before) */
        SetEvent(go);
        CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
        CloseHandle(t); CloseHandle(go);
        r = sx_res;
    }
    CHECK(r == 0);
    CHECK(p_region(10, 0) == -2);   /* this thread never was: no stop to send anything through */
    if (r) printf("return trampoline: result registers lost, mask %#lx\n", (long)r);
    /* the table of functions whose return is a place to stop is there (the allocator, the memory and string functions) */
    CHECK(p_region(15, 0) >= 20);
    /* A function that is not in it is never stopped at its return, whatever it jumps to at its end.
     * Bug: the rule was "any function libc does not export": strtod ends in a jump to an internal function, and so
     * do stdio, pthread_mutex_lock, qsort_r and 250 others. */
    r = spin_suspended(11, 600, &stops, &rounds);
    CHECK(r == 0);                 /* no wrong result */
    CHECK(rounds > 5 && stops == 0);
    if (r || stops || rounds <= 5) printf("strtod under suspension: %ld wrong, %ld stops at its return in %d suspensions\n", (long)r, (long)stops, rounds);
    /* The slot of a trampoline whose call never returned (a longjmp out of it), on a stack that is gone since.
     * Bug: the next stop read it outside the fault guard: the process died in the signal handler. Afterwards the
     * mechanism works again (memset is in the table). */
    r = spin_suspended(12, 600, &stops, &rounds);
    CHECK(r == 0 && rounds > 5 && stops > 0);
    if (r || !stops || rounds <= 5) printf("stale slot: result %ld, %ld stops at a return in %d suspensions\n", (long)r, (long)stops, rounds);
    /* A stop that meets the thread on its signal stack leaves a trampoline on the thread's stack alone.
     * Bug: seen from the other stack the slot looked stale: its state was dropped (and a second one installed). */
    r = spin_suspended(13, 600, &stops, &rounds);
    CHECK(r == 0 && rounds > 5);
    if (r || rounds <= 5) printf("signal stack: result %ld, %d suspensions\n", (long)r, rounds);
    /* No trampoline where the "return address" has no call instruction in front of it (a libc function entered
     * by a jump, the address pushed by hand): the slot is not known to be one.
     * Bug: the only test compared the slot with the address that had just been read from it. */
    r = spin_suspended(14, 600, &stops, &rounds);
    CHECK(r == 0 && rounds > 5 && stops == 0);
    if (r || stops || rounds <= 5) printf("call-less return address: result %ld, %ld stops at the return in %d suspensions\n", (long)r, (long)stops, rounds);
}
/* OpenThread by the ID of a thread that has ended: it works while a handle to the thread is still open (the
 * object lives, the ID stays valid), and no longer once the last handle is closed.
 * Bug: it failed as soon as the thread had ended. NtTerminateProcess(NULL) returned STATUS_NOT_SUPPORTED. */
static DWORD WINAPI ic_a(void *p);
static BOOL run_child_wait(const WCHAR *args, char *buf, DWORD n, DWORD *code, DWORD timeout, DWORD *took);
static void test_open_ended_thread(void)
{
    DWORD tid = 0, code = 0;
    HANDLE t = CreateThread(NULL, 0, ic_a, (void *)77, 0, &tid);
    CHECK(t != NULL && tid != 0);
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
    Sleep(50);   /* its host thread is gone as well */
    HANDLE o = OpenThread(THREAD_QUERY_INFORMATION | SYNCHRONIZE, FALSE, tid);
    CHECK(o != NULL && o != t);
    if (o) {
        CHECK(WaitForSingleObject(o, 0) == WAIT_OBJECT_0);
        CHECK(GetExitCodeThread(o, &code) && code == 77);
        CHECK(GetThreadId(o) == tid);
        SetLastError(0xdeadbeef);
        CHECK(SuspendThread(o) == (DWORD)-1 && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(CloseHandle(t));
        /* the second handle keeps the object: still found */
        HANDLE o2 = OpenThread(SYNCHRONIZE, FALSE, tid);
        CHECK(o2 != NULL);
        if (o2) CloseHandle(o2);
        CHECK(CloseHandle(o));
    }
    SetLastError(0xdeadbeef);
    CHECK(OpenThread(SYNCHRONIZE, FALSE, tid) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);   /* the last handle is closed */
    SetLastError(0xdeadbeef);
    CHECK(OpenThread(SYNCHRONIZE, FALSE, 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(OpenThread(SYNCHRONIZE, FALSE, 0x7FFFFFF0) == NULL);
    /* a terminated thread is found as well */
    t = CreateThread(NULL, 0, nt_counting, NULL, 0, &tid);
    Sleep(20);
    CHECK(TerminateThread(t, 8));
    o = OpenThread(SYNCHRONIZE | THREAD_QUERY_INFORMATION, FALSE, tid);
    CHECK(o != NULL);
    if (o) { code = 0; CHECK(GetExitCodeThread(o, &code) && code == 8); CloseHandle(o); }
    CloseHandle(t);
    /* many threads that come and go with their handles: nothing is found afterwards, nothing breaks */
    for (int i = 0; i < 200; i++) {
        t = CreateThread(NULL, 0, ic_a, (void *)1, 0, &tid);
        if (i & 1) WaitForSingleObject(t, 5000);
        o = OpenThread(SYNCHRONIZE, FALSE, tid);
        CHECK(o != NULL);
        CloseHandle(t);
        if (o) { CHECK(WaitForSingleObject(o, 5000) == WAIT_OBJECT_0); CloseHandle(o); }
    }
    {   /* a DLL is unloaded after threads were terminated in module lookups (the child mode's comment has the bug) */
        char out[256]; DWORD took = 0; code = 0;
        BOOL ok = run_child_wait(L"unloadterm", out, sizeof out, &code, 30000, &took);
        CHECK(ok && code == 34);
        CHECK(strstr(out, "[unloadterm loaded bad 0]") != NULL && strstr(out, "[unloadterm freed bad 0]") != NULL);
        if (!ok || code != 34 || !strstr(out, "[unloadterm freed bad 0]")) printf("unloadterm child (ok %d, code %lu, %lu ms) said: %s\n", ok, code, took, out);
    }
    {
        char out[256]; code = 0;
        CHECK(run_child(L"ntterm", out, sizeof out, &code) && code == 5);
        CHECK(strstr(out, "[ntterm bad 0 st 0]") != NULL);
        if (!strstr(out, "[ntterm bad 0 st 0]")) printf("ntterm child (code %lu) said: %s\n", code, out);
    }
}
/* ---- the initial context of a thread created suspended */
#ifdef _WIN64
#define IC_START Rcx
#define IC_ARG Rdx
#else
#define IC_START Eax
#define IC_ARG Ebx
#endif
static volatile LONG ic_ran;
static DWORD WINAPI ic_a(void *p) { InterlockedIncrement(&ic_ran); return (DWORD)(ULONG_PTR)p; }
static DWORD WINAPI ic_b(void *p) { InterlockedIncrement(&ic_ran); return (DWORD)(ULONG_PTR)p + 100; }
static void ic_exits(void) { InterlockedIncrement(&ic_ran); ExitThread(55); }
static DWORD ic_returns(void) { InterlockedIncrement(&ic_ran); return 66; }
/* a stub the thread is started at instead: it counts and jumps on to where the thread would have started, the
 * registers untouched (what an injector or a hooking library does with a thread created suspended) */
volatile LONG ic_stub_ran; void *volatile ic_saved_ip;
void ic_stub(void);
#ifdef _WIN64
__asm__(".text\n.globl ic_stub\nic_stub:\n    lock incl ic_stub_ran(%rip)\n    jmp *ic_saved_ip(%rip)\n");
#else
__asm__(".text\n.globl _ic_stub\n_ic_stub:\n    lock incl _ic_stub_ran\n    jmp *_ic_saved_ip\n");
#endif
/* code started through a changed instruction pointer that finds its arguments on the stack above the initial
 * stack pointer, where the program put them */
static unsigned char *volatile ic_stack_data;
static void ic_check_stack(void)
{
    for (unsigned i = 0; i < 8192; i++) if (ic_stack_data[i] != (unsigned char)(i * 7 + 1)) ExitThread(67);
    ExitThread(66);
}
/* GetThreadContext/SetThreadContext before the first ResumeThread: Windows shows the thread at RtlUserThreadStart
 * with the start routine and the argument in registers and starts it with whatever the program put there.
 * (Bug: both calls failed with ERROR_NOT_SUPPORTED.) */
static void test_initial_context(void)
{
    void *uts = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlUserThreadStart");
    CHECK(uts != NULL);
    CONTEXT c, c2; DWORD code = 0;
    ic_ran = 0;
    /* what it shows; the thread has not run and does not run for the calls */
    HANDLE t = CreateThread(NULL, 0, ic_a, (void *)11, CREATE_SUSPENDED, NULL);
    memset(&c, 0xEE, sizeof c); c.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(t, &c));
    CHECK(c.ContextFlags == CONTEXT_FULL);
    CHECK((void *)(ULONG_PTR)c.SL_PCREG == uts);
    CHECK((void *)(ULONG_PTR)c.IC_START == (void *)ic_a && c.IC_ARG == 11);
    CHECK(c.SL_SPREG != 0 && (c.SL_SPREG & (sizeof(void *) - 1)) == 0);
    {   /* the stack pointer lies in a committed, writable region of its own stack */
        MEMORY_BASIC_INFORMATION mi;
        CHECK(VirtualQuery((void *)(ULONG_PTR)c.SL_SPREG, &mi, sizeof mi) && mi.State == MEM_COMMIT && (mi.Protect & PAGE_READWRITE));
    }
    CHECK(c.EFlags == 0x200);
#ifdef _WIN64
    CHECK(c.SegCs == 0x33 && c.SegSs == 0x2b && c.MxCsr == 0x1F80 && c.Rax == 0 && c.R15 == 0);
#else
    CHECK(c.SegCs == 0x23 && c.SegSs == 0x2b && c.SegFs == 0x53 && c.Ecx == 0 && c.Edi == 0);
#endif
    CHECK(ic_ran == 0);
    /* unchanged context written back: the thread starts as it would have */
    CHECK(SetThreadContext(t, &c));
    CHECK(ResumeThread(t) == 1);
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 11);
    /* an ended thread has no context */
    CHECK(!GetThreadContext(t, &c2));
    CloseHandle(t);

    /* another start routine and argument (the integer registers only); a later Get shows them */
    t = CreateThread(NULL, 0, ic_a, (void *)11, CREATE_SUSPENDED, NULL);
    memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_INTEGER;
    CHECK(GetThreadContext(t, &c));
    c.IC_START = (ULONG_PTR)ic_b; c.IC_ARG = 22;
    c.SL_PCREG = 0x1234; c.SL_SPREG = 0x5678;   /* not part of CONTEXT_INTEGER: ignored */
    CHECK(SetThreadContext(t, &c));
    memset(&c2, 0, sizeof c2); c2.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(t, &c2));
    CHECK((void *)(ULONG_PTR)c2.IC_START == (void *)ic_b && c2.IC_ARG == 22 && (void *)(ULONG_PTR)c2.SL_PCREG == uts);
    CHECK(SuspendThread(t) == 1 && ResumeThread(t) == 2);   /* the count is not touched by the calls */
    CHECK(WaitForSingleObject(t, 100) == WAIT_TIMEOUT);
    CHECK(ResumeThread(t) == 1);
    code = 0;
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 122);
    CloseHandle(t);

    /* another place to start at: the instruction pointer alone, twice (the second call wins) */
    LONG ran0 = ic_ran;
    t = CreateThread(NULL, 0, ic_a, (void *)11, CREATE_SUSPENDED, NULL);
    memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_CONTROL;
    CHECK(GetThreadContext(t, &c));
    c.SL_PCREG = (ULONG_PTR)ic_a;
    CHECK(SetThreadContext(t, &c));
    c.SL_PCREG = (ULONG_PTR)ic_exits;
    CHECK(SetThreadContext(t, &c));
    CHECK(ResumeThread(t) == 1);
    code = 0;
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 55);
    CHECK(ic_ran == ran0 + 1);
    CloseHandle(t);
    /* code started that way and returning ends the thread with its result (Windows has no return address there) */
    t = CreateThread(NULL, 0, ic_a, (void *)11, CREATE_SUSPENDED, NULL);
    memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_CONTROL;
    CHECK(GetThreadContext(t, &c));
    c.SL_PCREG = (ULONG_PTR)ic_returns;
    CHECK(SetThreadContext(t, &c));
    CHECK(ResumeThread(t) == 1);
    code = 0;
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 66);
    CloseHandle(t);

    /* Started at a stub that jumps on to the initial instruction pointer: the thread starts as it would have.
     * Bug (x86): RtlUserThreadStart read its two arguments from the stack, the context shows them in eax and ebx. */
    t = CreateThread(NULL, 0, ic_a, (void *)11, CREATE_SUSPENDED, NULL);
    memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_CONTROL;
    CHECK(GetThreadContext(t, &c));
    ic_saved_ip = (void *)(ULONG_PTR)c.SL_PCREG; ic_stub_ran = 0; ran0 = ic_ran;
    c.SL_PCREG = (ULONG_PTR)ic_stub;
    CHECK(SetThreadContext(t, &c));
    CHECK(ResumeThread(t) == 1);
    code = 0;
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 11);
    CHECK(ic_stub_ran == 1 && ic_ran == ran0 + 1);
    CloseHandle(t);
    /* Only the parts ContextFlags names are written. Bug: the whole context was copied. */
    t = CreateThread(NULL, 0, ic_a, (void *)11, CREATE_SUSPENDED, NULL);
    memset(&c, 0xEE, sizeof c); c.ContextFlags = CONTEXT_CONTROL;
    CHECK(GetThreadContext(t, &c));
    CHECK(c.ContextFlags == CONTEXT_CONTROL && (void *)(ULONG_PTR)c.SL_PCREG == uts);
    CHECK(c.IC_START == (ULONG_PTR)0xEEEEEEEEEEEEEEEEull && c.IC_ARG == (ULONG_PTR)0xEEEEEEEEEEEEEEEEull);
    memset(&c, 0xEE, sizeof c); c.ContextFlags = CONTEXT_INTEGER;
    CHECK(GetThreadContext(t, &c));
    CHECK((void *)(ULONG_PTR)c.IC_START == (void *)ic_a && c.SL_PCREG == (ULONG_PTR)0xEEEEEEEEEEEEEEEEull && c.SL_SPREG == (ULONG_PTR)0xEEEEEEEEEEEEEEEEull);
    memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_SEGMENTS;
    CHECK(GetThreadContext(t, &c));
    CHECK(c.SegDs == 0x2b && c.SegEs == 0x2b && c.SegFs == 0x53 && c.SegGs == 0x2b);   /* (bug, x86: SegGs was 0) */
    CHECK(c.SL_PCREG == 0);
    CHECK(TerminateThread(t, 0));
    CloseHandle(t);
    /* What the program writes to the stack above the initial stack pointer is still there when the code it starts
     * the thread at runs, although a DllMain used 48 KiB of stack for DLL_THREAD_ATTACH in between.
     * Bug: the attach calls ran in the 32 KiB above the initial stack pointer, on top of that data. */
    {
        SetEnvironmentVariableA("TT_UNLOAD_STACK", "1");
        HMODULE m = LoadLibraryA("unload_dll.dll");
        CHECK(m != NULL);
        t = CreateThread(NULL, 65536, ic_a, (void *)11, CREATE_SUSPENDED, NULL);
        memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_CONTROL;
        CHECK(GetThreadContext(t, &c));
        c.SL_SPREG = ((c.SL_SPREG - 8192u - 128u) & ~(ULONG_PTR)15u) - sizeof(void *);
        ic_stack_data = (unsigned char *)(ULONG_PTR)c.SL_SPREG + 64;
        for (unsigned i = 0; i < 8192; i++) ic_stack_data[i] = (unsigned char)(i * 7 + 1);
        c.SL_PCREG = (ULONG_PTR)ic_check_stack;
        CHECK(SetThreadContext(t, &c));
        CHECK(ResumeThread(t) == 1);
        code = 0;
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 66);
        CloseHandle(t);
        SetEnvironmentVariableA("TT_UNLOAD_STACK", NULL);
        if (m) FreeLibrary(m);
    }

    /* wrong uses: no thread, a thread terminated before it ran, a running thread (Set needs it suspended) */
    memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_CONTROL;
    SetLastError(0xdeadbeef);
    CHECK(!GetThreadContext(NULL, &c) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!SetThreadContext((HANDLE)(ULONG_PTR)0xABCDE0, &c) && GetLastError() == ERROR_INVALID_HANDLE);
    ran0 = ic_ran;
    t = CreateThread(NULL, 0, ic_a, (void *)11, CREATE_SUSPENDED, NULL);
    CHECK(TerminateThread(t, 9) && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
    CHECK(!GetThreadContext(t, &c) && !SetThreadContext(t, &c));
    CHECK(ic_ran == ran0);
    CloseHandle(t);
}
/* A thread that TerminateThread could not stop within 250 ms (it sits inside one of Titania's no-suspend regions)
 * counts as terminated at once, but it still runs Titania's code until it leaves the region.
 * Bug: its waits and mutexes were taken apart under it: a mutex it owned was abandoned, and handed to the next
 * waiter, while its owner was still running. The thread now does that itself when it stops. */
static HANDLE dt_mutex, dt_ready;
static DWORD WINAPI dt_holder(void *p)
{
    WaitForSingleObject(dt_mutex, INFINITE);
    SetEvent(dt_ready);
    p_region(0, (DWORD)(ULONG_PTR)p);
    for (;;) { InterlockedIncrement(&rg_count); Sleep(1); }
}
static void test_deferred_termination(void)
{
    p_region = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    if (!p_region || p_region(0, 0) != 0) { CHECK(!test_hooks_on()); printf("skip: no TitaniaRegionTest (TITANIA_TEST_HOOKS=1)\n"); return; }
    dt_mutex = CreateMutexA(NULL, FALSE, NULL); dt_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    rg_count = 0;
    HANDLE t = CreateThread(NULL, 0, dt_holder, (void *)(ULONG_PTR)1500, 0, NULL);
    CHECK(WaitForSingleObject(dt_ready, 5000) == WAIT_OBJECT_0);
    Sleep(100);   /* inside the region now, for 1.4 s more */
    DWORD t0 = GetTickCount(), code = 0;
    CHECK(TerminateThread(t, 7));
    DWORD took = GetTickCount() - t0;
    CHECK(took >= 200 && took < 1200);                                   /* the 250 ms give-up */
    CHECK(WaitForSingleObject(t, 0) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 7);
    CHECK(WaitForSingleObject(dt_mutex, 0) == WAIT_TIMEOUT);             /* still its owner's: it has not stopped yet */
    CHECK(WaitForSingleObject(dt_mutex, 5000) == WAIT_ABANDONED);        /* abandoned when it left the region and stopped */
    took = GetTickCount() - t0;
    CHECK(took >= 1000 && took < 4000);
    CHECK(rg_count == 0);                                                /* none of the program's code ran after the region */
    ReleaseMutex(dt_mutex);
    CloseHandle(t); CloseHandle(dt_mutex); CloseHandle(dt_ready);
}
/* A thread that loads a host library with the plain dlopen (as host libraries do: the Vulkan loader, NSS) makes
 * system calls inside the dynamic linker under its load lock.
 * Bug: those calls were places to stop: the thread was suspended holding the load lock and the suspender's next
 * dlopen waited for good.
 * Bug (N4): the same with the PC outside libc and ld.so while a dynamic-linker lock is held (the constructors of
 * the library being loaded; here a dl_iterate_phdr callback in Titania's code): stopped there, it kept the lock. */
static volatile LONG dl_stop, dl_loads;
static DWORD WINAPI dl_loader(void *p)
{
    (void)p;
    while (!dl_stop) {
        dl_loads += p_region(4, 10);   /* 20000 rounds under the lock */
        for (volatile int k = 0; k < 20000; k++) { }   /* outside the linker for a while: there it can be stopped */
    }
    return 0;
}
static DWORD WINAPI dl_watchdog(void *p) { (void)p; Sleep(60000); printf("FAIL: suspension inside the dynamic linker hangs\n"); fflush(stdout); TerminateProcess(GetCurrentProcess(), 3); return 0; }
static void test_suspend_in_dlopen(void)
{
    p_region = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    if (!p_region || p_region(0, 0) != 0) { CHECK(!test_hooks_on()); printf("skip: no TitaniaRegionTest (TITANIA_TEST_HOOKS=1)\n"); return; }
    if (p_region(4, 1) != 1) { printf("skip: no host library to load (libanl.so.1)\n"); return; }
    CHECK(p_region(5, 0) == 1);
    dl_stop = dl_loads = 0;
    HANDLE w = CreateThread(NULL, 0, dl_watchdog, NULL, 0, NULL);
    HANDLE t = CreateThread(NULL, 0, dl_loader, NULL, 0, NULL);
    for (int k = 0; k < 500 && !dl_loads; k++) Sleep(10);
    int bad = 0, stopped_late = 0;
    LARGE_INTEGER f, a, b; QueryPerformanceFrequency(&f);
    for (int i = 0; i < 800; i++) {
        if (SuspendThread(t) != 0) bad++;
        LONG before = dl_loads;
        if (p_region(5, 0) != 1) bad++;       /* the load lock is free */
        if (dl_loads != before) stopped_late++;   /* the suspension has taken effect: it runs no more of its loop */
        if (ResumeThread(t) != 1) bad++;
        QueryPerformanceCounter(&a);
        do QueryPerformanceCounter(&b); while ((b.QuadPart - a.QuadPart) * 1000000 / f.QuadPart < 30);
    }
    dl_stop = 1;
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
    CHECK(bad == 0 && dl_loads > 10);
    CHECK(stopped_late == 0);
    TerminateThread(w, 0);
    CloseHandle(t); CloseHandle(w);
}
/* a child whose output is small: waited for first (a child that hangs is ended), then its output is read */
static BOOL run_child_wait(const WCHAR *args, char *buf, DWORD n, DWORD *code, DWORD timeout, DWORD *took)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd, wr; PROCESS_INFORMATION pi;
    buf[0] = 0;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return FALSE;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si = { sizeof si }; si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); si.hStdOutput = wr; si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    DWORD t0 = GetTickCount();
    BOOL ok = spawn(args, 0, NULL, NULL, &si, &pi);
    CloseHandle(wr);
    if (!ok) { CloseHandle(rd); return FALSE; }
    ok = WaitForSingleObject(pi.hProcess, timeout) == WAIT_OBJECT_0;
    *took = GetTickCount() - t0;
    if (!ok) { TerminateProcess(pi.hProcess, 99); WaitForSingleObject(pi.hProcess, 5000); }
    ok = GetExitCodeProcess(pi.hProcess, code) && ok;
    DWORD avail = 0, got = 0;
    if (PeekNamedPipe(rd, NULL, 0, NULL, &avail, NULL) && avail) { if (avail > n - 1) avail = n - 1; if (!ReadFile(rd, buf, avail, &got, NULL)) got = 0; }
    buf[got] = 0;
    CloseHandle(rd); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return ok;
}
/* The end of a process while a thread that will never run again holds a CRT stream's lock.
 * Bug: TerminateProcess(GetCurrentProcess()), _exit and abort flushed every stream under its lock and had no
 * watchdog: with a thread suspended or terminated inside printf/fputs/fclose the process never ended (ExitProcess
 * was ended by its 5 s watchdog). Windows' TerminateProcess waits for nothing. */
static void exit_locks(BOOL stalled)
{
    static const struct { int how, holder; DWORD code; } cases[] = {
        /* stdout's lock, its holder suspended. (Not exit: it flushes under the stream locks and waits, on Windows
         * too, and mingw's startup code registers an fflush with atexit.) */
        { 0, 0, 21 }, { 1, 0, 21 }, { 2, 0, 0xC0000409u /* Win11 26100 UCRT abort() fast-fail */ }, { 3, 0, 21 },
        { 0, 1, 21 }, { 3, 1, 21 },                                            /* an fopen stream's lock, its holder terminated */
        { 0, 2, 21 }, { 4, 2, 21 },                                            /* a running holder that lets go after 100 ms */
        { 0, 3, 21 },                                                          /* a running holder that never lets go */
        /* ExitProcess, nobody holds anything, but the registry save never finishes (hook) and the watchdog ends the
         * process after 5 s. Bug: the CRT streams were flushed after the save, so they were lost. */
        { 3, 5, 21 },
    };
    LONG (WINAPI *region)(int, DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    BOOL hooks = region && region(0, 0) == 0;
    for (unsigned k = 0; k < sizeof cases / sizeof cases[0]; k++) {
        if ((cases[k].holder == 5) != stalled) continue;
        WCHAR args[128], name[64]; char o[256], data[16] = ""; DWORD code = 0, took = 0, n = 0;
        swprintf(name, 64, L"exitlock_%lu_%u.tmp", GetCurrentProcessId(), k);
        swprintf(args, 128, L"exitlock %d %d %ls", cases[k].how, cases[k].holder, name);
        if (cases[k].holder == 5 && !hooks) { CHECK(!test_hooks_on()); printf("skip: exit stall case (TITANIA_TEST_HOOKS=1)\n"); continue; }
        BOOL ok = run_child_wait(args, o, sizeof o, &code, cases[k].holder == 5 ? 20000 : 8000, &took);
        CHECK(ok && code == cases[k].code);
        /* at once when the holder is stopped; a running holder is waited for, 250 ms at most */
        if (cases[k].holder == 5) CHECK(took >= 4000);   /* (the watchdog's 5 s) */
        else CHECK(took < 2500);
        if (cases[k].holder == 3) CHECK(took >= 200);
        /* The other streams are still written. (exit and ExitProcess flush on Windows too; for TerminateProcess,
         * _exit and abort Windows writes nothing, Titania what it can reach.) */
        HANDLE f = CreateFileW(name, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE);
        if (f != INVALID_HANDLE_VALUE) { if (!ReadFile(f, data, 15, &n, NULL)) n = 0; CloseHandle(f); }
        data[n] = 0;
        CHECK(!strcmp(data, "kept"));
        /* nothing is lost when the holder is merely busy: its stream is flushed once it lets go */
        if (cases[k].holder == 2 || cases[k].holder == 5) CHECK(strstr(o, "[buffered]") != NULL);
        if (!ok || code != cases[k].code || (took >= 2500 && cases[k].holder != 5) || strcmp(data, "kept") || (cases[k].holder == 5 && !strstr(o, "[buffered]")))
            printf("exitlock how %d holder %d: ok %d code %lu after %lu ms, file \"%s\", output \"%s\"\n", cases[k].how, cases[k].holder, ok, code, took, data, o);
        DeleteFileW(name);
    }
}
/* The flush of exit() while the holder of a stream's lock is suspended for a moment by another thread (a garbage
 * collector, a sampler): Windows' exit waits for the lock. Bug: a suspended holder counted as gone for good, the
 * stream was left out at once and its buffer was lost. (Through the hook: in a mingw program exit() first runs
 * the startup code's atexit fflush, which waits for the lock itself and hid this.) TerminateProcess, _exit and
 * abort do not wait for a suspended holder. */
static DWORD file_size_now(const char *name)
{
    WIN32_FILE_ATTRIBUTE_DATA d;
    return GetFileAttributesExA(name, GetFileExInfoStandard, &d) ? d.nFileSizeLow : (DWORD)-1;
}
static void test_exit_locks(void) { exit_locks(FALSE); }

static void test_exit_flush_suspended_holder(void)
{
    LONG (WINAPI *region)(int, DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    if (!region || region(0, 0) != 0) { CHECK(!test_hooks_on()); printf("skip: exit flush with a suspended holder (TITANIA_TEST_HOOKS=1)\n"); return; }
    for (int mode = 1; mode >= 0; mode--) {
        char name[64]; sprintf(name, "exitflush_%lu_%d.tmp", GetCurrentProcessId(), mode);
        FILE *g = fopen(name, "w");
        CHECK(g != NULL);
        if (!g) continue;
        setvbuf(g, NULL, _IOFBF, 4096);
        fputs("kept", g);
        xl_ready = CreateEventA(NULL, TRUE, FALSE, NULL); xl_go = CreateEventA(NULL, TRUE, FALSE, NULL);
        xl_stream = g; xl_hold_ms = 0;
        HANDLE t = CreateThread(NULL, 0, xl_holder, NULL, 0, NULL);
        CHECK(WaitForSingleObject(xl_ready, 5000) == WAIT_OBJECT_0);
        CHECK(SuspendThread(t) == 0);
        SetEvent(xl_go);   /* it lets go as soon as it runs again */
        CHECK(file_size_now(name) == 0);
        DWORD t0 = GetTickCount();
        if (mode == 1) {   /* TerminateProcess & co.: the stream is left out at once */
            CHECK(region(17, 1) == 0);
            CHECK(GetTickCount() - t0 < 200);
            CHECK(file_size_now(name) == 0);
            CHECK(ResumeThread(t) == 1);
        } else {           /* exit(): the holder, resumed 20 ms later, is waited for and the stream is written */
            HANDLE r = CreateThread(NULL, 0, xl_resumer, t, 0, NULL);
            CHECK(region(17, 0) == 0);
            CHECK(file_size_now(name) == 4);
            WaitForSingleObject(r, 5000); CloseHandle(r);
        }
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);   /* the holder has let go */
        CloseHandle(t);
        CloseHandle(xl_ready); CloseHandle(xl_go); xl_go = NULL;
        fclose(g);
        DeleteFileA(name);
    }
    /* wrong use: a mode the hook does not know */
    CHECK(region(17, 7) == -1);
}
static void test_suspend_in_locks_range(int first, int last, int stw)
{
    LONG step = 0;
    sl_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE wd = CreateThread(NULL, 0, sl_watchdog, NULL, 0, NULL);
    unsigned seed = GetTickCount();
    for (int kind = first; kind < last; kind++) {
        /* suspend at arbitrary points, do the same work with the worker stopped, resume */
        sl_stop = 0; sl_iter = 0;
        LONG started = sl_started;
        HANDLE w = CreateThread(NULL, 0, sl_worker, (void *)(ULONG_PTR)kind, 0, NULL);
        /* in its start routine first: stopped in its DLL_THREAD_ATTACH/TLS callbacks it holds the loader lock (on Windows
         * too), and the thread the "thread start" work waits for would never start */
        while (w && sl_started == started) SwitchToThread();
        int rounds = kind == 5 || kind == 2 ? 150 : 400, stopped_moves = 0;
        for (int r = 0; r < rounds; r++) {
            sl_phase = (++step << 16) | (kind << 8) | 0;
            seed = seed * 1103515245 + 12345;
            for (volatile unsigned spin = (seed >> 16) & 0x3FF; spin; spin--) { }
            CHECK(SuspendThread(w) == 0);
            LONG at = sl_iter;
            for (int k = 0; k < 3; k++) sl_work(kind, (unsigned)r);
            if (sl_iter != at) stopped_moves++;   /* a suspended thread does not run the program's code */
            /* a suspended thread's context can be read and written, wherever it was stopped (bug: SetThreadContext
             * failed with ERROR_NOT_SUPPORTED for a thread that was counted as stopped while it waited in a region) */
            CONTEXT c, c2; memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FULL;
            CHECK(GetThreadContext(w, &c));
            CHECK(SetThreadContext(w, &c));
            memset(&c2, 0, sizeof c2); c2.ContextFlags = CONTEXT_FULL;
            CHECK(GetThreadContext(w, &c2) && SL_PC(c2) == SL_PC(c) && SL_SP(c2) == SL_SP(c));
            CHECK(ResumeThread(w) == 1);
        }
        CHECK(stopped_moves == 0);
        for (int k = 0; k < 500 && !sl_iter; k++) Sleep(10);   /* (stopped that often, slow work may not have finished a round yet) */
        CHECK(sl_iter > 0);
        sl_stop = 1;
        CHECK(WaitForSingleObject(w, 20000) == WAIT_OBJECT_0);
        CloseHandle(w);
        /* terminate at arbitrary points: the lock it was in is free afterwards */
        for (int r = 0; r < 40; r++) {
            DWORD code = 0;
            sl_phase = (++step << 16) | (kind << 8) | 1;
            sl_stop = 0; sl_iter = 0;
            w = CreateThread(NULL, 0, sl_worker, (void *)(ULONG_PTR)kind, 0, NULL);
            /* (terminated threads keep their stacks, as on Windows: 320 of them here. Bug: with 8 MiB reserved for
             * every thread a 32-bit process ran out of address space after some 200) */
            CHECK(w != NULL);
            if (!w) break;
            seed = seed * 1103515245 + 12345;
            LONG until = 1 + ((seed >> 16) & 7);
            while (sl_iter < until) SwitchToThread();
            for (volatile unsigned spin = (seed >> 20) & 0x3FF; spin; spin--) { }
            CHECK(TerminateThread(w, 0x66));
            CHECK(WaitForSingleObject(w, 0) == WAIT_OBJECT_0 && GetExitCodeThread(w, &code) && code == 0x66);
            LONG at = sl_iter;
            for (int k = 0; k < 3; k++) sl_work(kind, (unsigned)r);
            CHECK(sl_iter == at);   /* it does not run on */
            CloseHandle(w);
        }
    }
    /* stop the world, as a garbage collector does: every other thread of the process (workers of all kinds,
     * idle thread-pool and timer-queue threads waiting inside Titania), then all the work, then resume */
    if (stw > 0) {
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL), tq = NULL, w[SL_KINDS];
        CHECK(QueueUserWorkItem(sl_pool_item, ev, 0) && WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0);
        CHECK(CreateTimerQueueTimer(&tq, NULL, sl_pool_work, NULL, 3600000, 0, 0));
        sl_stop = 0;
        LONG started_before = sl_started;
        /* (no worker that starts threads: a thread stopped in its DLL_THREAD_ATTACH callbacks holds the loader lock,
         * on Windows too, and the LoadLibrary below would wait for it) */
        for (int kind = 0; kind < SL_KINDS; kind++) w[kind] = CreateThread(NULL, 0, sl_worker, (void *)(ULONG_PTR)(kind == 5 ? 0 : kind), 0, NULL);
        /* all of them in their start routines: a thread stopped in its DLL_THREAD_ATTACH/TLS callbacks holds the
         * loader lock (on Windows too) */
        for (int k = 0; sl_started - started_before < SL_KINDS && k < 1000; k++) Sleep(10);
        DWORD me = GetCurrentThreadId(), wdid = GetThreadId(wd);
        for (int r = 0; r < stw; r++) {
            sl_phase = (++step << 16) | 2;
            HANDLE th[256]; int n = 0;
            HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            THREADENTRY32 te; te.dwSize = sizeof te;
            CHECK(snap != INVALID_HANDLE_VALUE);
            for (BOOL ok = Thread32First(snap, &te); ok && n < 256; ok = Thread32Next(snap, &te)) {
                if (te.th32OwnerProcessID != GetCurrentProcessId() || te.th32ThreadID == me || te.th32ThreadID == wdid) continue;
                HANDLE t = OpenThread(THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, te.th32ThreadID);
                if (!t) continue;   /* ended since the snapshot */
                if (SuspendThread(t) == (DWORD)-1) { CloseHandle(t); continue; }
                {   /* every suspended thread takes context calls: workers, idle pool and timer threads (bug: an idle
                       pool thread, waiting on a condition inside the runtime, refused SetThreadContext) */
                    CONTEXT c; memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FULL;
                    SetLastError(0xdeadbeef);
                    BOOL g = GetThreadContext(t, &c), st = g && SetThreadContext(t, &c);
                    if (!g || !st) { printf("FAIL: thread %lu suspended: GetThreadContext %d SetThreadContext %d (error %lu)\n", (unsigned long)te.th32ThreadID, g, st, (unsigned long)GetLastError()); fails++; }
                }
                th[n++] = t;
            }
            CloseHandle(snap);
            if (r == 0) CHECK(n >= SL_KINDS + 1);   /* the workers and at least one pool thread */
            LONG at = sl_iter;
            for (int kind = 0; kind < SL_KINDS; kind++) if (kind != 5) sl_work(kind, (unsigned)r);   /* (a new thread would not be in the snapshot) */
            CHECK(sl_iter == at);
            for (int i = 0; i < n; i++) {   /* 1, or 0 for a thread that was on its way out when it was "suspended" */
                DWORD prev = ResumeThread(th[i]);
                CHECK(prev == 1 || (prev == 0 && WaitForSingleObject(th[i], 5000) == WAIT_OBJECT_0));
                CloseHandle(th[i]);
            }
            Sleep(1);
        }
        sl_stop = 1;
        CHECK(WaitForMultipleObjects(SL_KINDS, w, TRUE, 30000) == WAIT_OBJECT_0);
        for (int kind = 0; kind < SL_KINDS; kind++) CloseHandle(w[kind]);
        /* the pool still works after its threads were stopped while idle */
        CHECK(QueueUserWorkItem(sl_pool_item, ev, 0) && WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0);
        DeleteTimerQueueTimer(NULL, tq, INVALID_HANDLE_VALUE);
        CloseHandle(ev);
    }
    SetEvent(sl_done);
    WaitForSingleObject(wd, INFINITE); CloseHandle(wd); CloseHandle(sl_done);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\tt_sl");
}
static void test_suspend_in_locks(void) { test_suspend_in_locks_range(0, 5, 0); }
static void test_suspend_in_locks_2(void) { test_suspend_in_locks_range(5, SL_KINDS, 30); }

/* A named object shared with a process that is killed while it changes it. The object's page lock goes to the
 * next locker (it was a robust mutex, EOWNERDEAD; now a futex word taken over from a dead owner, shobj.cpp). Bug: the no-suspend lock wrapper
 * took that for "busy" and locked again, which waits for good: the event of a killed process hung every later
 * SetEvent on it. */
static volatile LONG rb_round;
static HANDLE rb_ready; static volatile LONG rb_toggling;
static DWORD WINAPI rb_toggle(void *p)
{
    SetEvent((HANDLE)p); ResetEvent((HANDLE)p);
    if (InterlockedIncrement(&rb_toggling) == 2) SetEvent(rb_ready);   /* both threads are at it */
    for (;;) { SetEvent((HANDLE)p); ResetEvent((HANDLE)p); }
}
static int robust_child(void)
{
    HANDLE ev = OpenEventW(EVENT_ALL_ACCESS, FALSE, L"tt_robust_event");
    rb_ready = OpenEventW(EVENT_ALL_ACCESS, FALSE, L"tt_robust_ready");
    if (!ev || !rb_ready) return 9;
    CreateThread(NULL, 0, rb_toggle, ev, 0, NULL);
    rb_toggle(ev);
    return 0;
}
static DWORD WINAPI rb_watch(void *p)
{
    for (LONG last = -1;;) {
        if (WaitForSingleObject((HANDLE)p, 20000) == WAIT_OBJECT_0) return 0;
        if (rb_round == last) { printf("FAIL: the named event of a killed process hangs (round %ld)\nPROCESS FAIL\n", (long)last); fflush(stdout); TerminateProcess(GetCurrentProcess(), 1); }
        last = rb_round;
    }
}
static void test_robust_shared(void)
{
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, L"tt_robust_event"), done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ready = CreateEventW(NULL, FALSE, FALSE, L"tt_robust_ready");
    HANDLE wd = CreateThread(NULL, 0, rb_watch, done, 0, NULL);
    WCHAR cmd[MAX_PATH + 32];
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" robustchild", self);
    unsigned seed = GetTickCount();
    for (int i = 0; i < 40; i++) {
        STARTUPINFOW si; PROCESS_INFORMATION pi; memset(&si, 0, sizeof si); si.cb = sizeof si;
        CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
        seed = seed * 1103515245 + 12345;
        CHECK(WaitForSingleObject(ready, 20000) == WAIT_OBJECT_0);
        Sleep((seed >> 16) & 31);
        CHECK(TerminateProcess(pi.hProcess, 7) && WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        rb_round = i + 1;
        CHECK(SetEvent(ev) && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0 && ResetEvent(ev) && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT);
    }
    SetEvent(done); WaitForSingleObject(wd, INFINITE);
    CloseHandle(wd); CloseHandle(done); CloseHandle(ready); CloseHandle(ev);
}

static void test_jobs(void)
{
    PROCESS_INFORMATION pi, pi2; DWORD code = 0, rl = 0;
    NTSTATUS_ (WINAPI *pNtCreateJobObject)(HANDLE *, ACCESS_MASK, OA_ *) = ntp("NtCreateJobObject");
    NTSTATUS_ (WINAPI *pNtOpenJobObject)(HANDLE *, ACCESS_MASK, OA_ *) = ntp("NtOpenJobObject");
    NTSTATUS_ (WINAPI *pNtAssignProcessToJobObject)(HANDLE, HANDLE) = ntp("NtAssignProcessToJobObject");
    NTSTATUS_ (WINAPI *pNtIsProcessInJob)(HANDLE, HANDLE) = ntp("NtIsProcessInJob");
    NTSTATUS_ (WINAPI *pNtSetInformationJobObject)(HANDLE, ULONG, void *, ULONG) = ntp("NtSetInformationJobObject");
    NTSTATUS_ (WINAPI *pNtQueryInformationJobObject)(HANDLE, ULONG, void *, ULONG, ULONG *) = ntp("NtQueryInformationJobObject");
    NTSTATUS_ (WINAPI *pNtTerminateJobObject)(HANDLE, NTSTATUS_) = ntp("NtTerminateJobObject");
    HANDLE (WINAPI *pOpenJobObjectA)(DWORD, BOOL, const char *) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "OpenJobObjectA");
    CHECK(pOpenJobObjectA != NULL);
    if (fails) return;

    /* names: create, create again (the same job), open (A/W), other types, gone with the last handle */
    SetLastError(0xdeadbeef);
    HANDLE j1 = CreateJobObjectW(NULL, L"tt-job-a");
    CHECK(j1 && GetLastError() == 0);
    HANDLE j2 = CreateJobObjectA(NULL, "tt-job-a");
    CHECK(j2 && j2 != j1 && GetLastError() == ERROR_ALREADY_EXISTS);
    HANDLE j3 = OpenJobObjectW(JOB_OBJECT_ALL_ACCESS, TRUE, L"tt-job-a"), j4 = pOpenJobObjectA(JOB_OBJECT_QUERY, FALSE, "tt-job-a");
    DWORD fl = 0;
    CHECK(j3 && j4 && GetHandleInformation(j3, &fl) && (fl & HANDLE_FLAG_INHERIT) && GetHandleInformation(j4, &fl) && !(fl & HANDLE_FLAG_INHERIT));
    CHECK(spawn(L"sleep", 0, NULL, NULL, NULL, &pi));
    CHECK(AssignProcessToJobObject(j2, pi.hProcess));
    BOOL in = FALSE;
    CHECK(IsProcessInJob(pi.hProcess, j4, &in) && in);                                 /* one job behind all four handles */
    CHECK(IsProcessInJob(pi.hProcess, NULL, &in) && in);                               /* any job */
    CHECK(IsProcessInJob(GetCurrentProcess(), NULL, &in) && !in);
    SetLastError(0xdeadbeef); CHECK(!OpenJobObjectW(JOB_OBJECT_ALL_ACCESS, FALSE, L"tt-job-none") && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0xdeadbeef); CHECK(!OpenJobObjectW(JOB_OBJECT_ALL_ACCESS, FALSE, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!pOpenJobObjectA(JOB_OBJECT_ALL_ACCESS, FALSE, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, L"tt-job-event");
    SetLastError(0xdeadbeef); CHECK(!CreateJobObjectW(NULL, L"tt-job-event") && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!OpenJobObjectW(JOB_OBJECT_ALL_ACCESS, FALSE, L"tt-job-event") && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!CreateEventW(NULL, FALSE, FALSE, L"tt-job-a") && GetLastError() == ERROR_INVALID_HANDLE);

    /* wrong handles */
    SetLastError(0xdeadbeef); CHECK(!AssignProcessToJobObject(ev, pi.hProcess) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!AssignProcessToJobObject(j1, ev) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!AssignProcessToJobObject((HANDLE)0xdead0, pi.hProcess) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!IsProcessInJob(ev, NULL, &in) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!TerminateJobObject(ev, 1) && GetLastError() == ERROR_INVALID_HANDLE);
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION ba_chk = { 0 };
    SetLastError(0xdeadbeef); CHECK(!QueryInformationJobObject(ev, JobObjectBasicAccountingInformation, NULL, 0, NULL) && GetLastError() == ERROR_BAD_LENGTH);
    SetLastError(0xdeadbeef); CHECK(!QueryInformationJobObject(ev, JobObjectBasicAccountingInformation, &ba_chk, sizeof ba_chk, NULL) && GetLastError() == ERROR_INVALID_HANDLE);

    /* limits: exact sizes, valid flags; UI restrictions round trip */
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 };
    li.BasicLimitInformation.LimitFlags = 0x80000000;
    SetLastError(0xdeadbeef); CHECK(!SetInformationJobObject(j1, JobObjectExtendedLimitInformation, &li, sizeof li) && GetLastError() == ERROR_INVALID_PARAMETER);
    li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    SetLastError(0xdeadbeef); CHECK(!SetInformationJobObject(j1, JobObjectExtendedLimitInformation, &li, sizeof li - 8) && GetLastError() == ERROR_BAD_LENGTH);
    SetLastError(0xdeadbeef); CHECK(!SetInformationJobObject(j1, JobObjectBasicLimitInformation, &li, sizeof li.BasicLimitInformation) && GetLastError() == ERROR_INVALID_PARAMETER);   /* an extended-only flag */
    CHECK(SetInformationJobObject(j1, JobObjectExtendedLimitInformation, &li, sizeof li));
    JOBOBJECT_BASIC_LIMIT_INFORMATION bl;
    CHECK(QueryInformationJobObject(j3, JobObjectBasicLimitInformation, &bl, sizeof bl, &rl) && rl == sizeof bl && bl.LimitFlags == JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION);
    JOBOBJECT_BASIC_UI_RESTRICTIONS ui = { JOB_OBJECT_UILIMIT_HANDLES | JOB_OBJECT_UILIMIT_DESKTOP };
    CHECK(SetInformationJobObject(j1, JobObjectBasicUIRestrictions, &ui, sizeof ui));
    ui.UIRestrictionsClass = 0;
    CHECK(QueryInformationJobObject(j1, JobObjectBasicUIRestrictions, &ui, sizeof ui, &rl) && ui.UIRestrictionsClass == (JOB_OBJECT_UILIMIT_HANDLES | JOB_OBJECT_UILIMIT_DESKTOP));
    ui.UIRestrictionsClass = 0x400;   /* 0x3FF is JOB_OBJECT_UILIMIT_ALL on Win11 26100 */
    SetLastError(0xdeadbeef); CHECK(!SetInformationJobObject(j1, JobObjectBasicUIRestrictions, &ui, sizeof ui) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!SetInformationJobObject(j1, (JOBOBJECTINFOCLASS)0, &ui, sizeof ui) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* queries: sizes, a list that does not fit, accounting with I/O, no job */
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION acc;
    SetLastError(0xdeadbeef); CHECK(!QueryInformationJobObject(j1, JobObjectBasicAccountingInformation, &acc, sizeof acc - 1, &rl) && GetLastError() == ERROR_BAD_LENGTH);
    CHECK(spawn(L"sleep", 0, NULL, NULL, NULL, &pi2));
    CHECK(AssignProcessToJobObject(j1, pi2.hProcess));
    struct { DWORD n, listed; ULONG_PTR pid[1]; } one;
    rl = 0; SetLastError(0xdeadbeef);
    CHECK(!QueryInformationJobObject(j1, JobObjectBasicProcessIdList, &one, sizeof one, &rl) && GetLastError() == ERROR_MORE_DATA && one.n == 2 && one.listed == 1 &&
          (one.pid[0] == pi.dwProcessId || one.pid[0] == pi2.dwProcessId) && rl == sizeof one);
    SetLastError(0xdeadbeef); CHECK(!QueryInformationJobObject(j1, JobObjectBasicProcessIdList, &one, 8, &rl) && GetLastError() == ERROR_BAD_LENGTH);
    JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION aio;
    CHECK(QueryInformationJobObject(j1, JobObjectBasicAndIoAccountingInformation, &aio, sizeof aio, &rl) && rl == sizeof aio &&
          aio.BasicInfo.TotalProcesses == 2 && aio.BasicInfo.ActiveProcesses == 2);
    CHECK(QueryInformationJobObject(NULL, JobObjectBasicAccountingInformation, &acc, sizeof acc, &rl) && acc.TotalProcesses == 0);   /* the caller's job: none */
    SetLastError(0xdeadbeef); CHECK(!QueryInformationJobObject(j1, (JOBOBJECTINFOCLASS)0, &acc, sizeof acc, &rl) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* TerminateJobObject ends every member with the code (j4 only has JOB_OBJECT_QUERY -> ACCESS_DENIED) */
    SetLastError(0xdeadbeef);
    CHECK(!TerminateJobObject(j4, 5) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(TerminateJobObject(j3, 5));
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 5);
    CHECK(WaitForSingleObject(pi2.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi2.hProcess, &code) && code == 5);
    CHECK(IsProcessInJob(pi.hProcess, j1, &in) && in);                                 /* ended members still name the job */
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(pi2.hThread); CloseHandle(pi2.hProcess);
    CloseHandle(j1); CloseHandle(j2); CloseHandle(j3); CloseHandle(j4);
    SetLastError(0xdeadbeef); CHECK(!OpenJobObjectW(JOB_OBJECT_ALL_ACCESS, FALSE, L"tt-job-a") && GetLastError() == ERROR_FILE_NOT_FOUND);   /* the name went with the job */
    CloseHandle(ev);
    SECURITY_ATTRIBUTES isa = { sizeof isa, NULL, TRUE };
    j1 = CreateJobObjectW(&isa, NULL);
    CHECK(j1 && GetHandleInformation(j1, &fl) && (fl & HANDLE_FLAG_INHERIT));
    CloseHandle(j1);

    /* this process in a job (a child: TerminateJobObject ends it) */
    {
        char o[64]; DWORD c = 0;
        CHECK(run_child(L"jobself", o, sizeof o, &c) && c == 77);
        if (c != 77) printf("jobself child: exit code %lu\n", c);
    }

    /* ntdll */
    WCHAR nb[] = L"\\BaseNamedObjects\\tt-job-nt";
    USTR_ us = { sizeof nb - 2, sizeof nb, nb };
    OA_ oa = { sizeof oa, NULL, &us, 0, NULL, NULL };
    HANDLE n1 = NULL, n2 = NULL, n3 = NULL;
    CHECK(pNtCreateJobObject(&n1, JOB_OBJECT_ALL_ACCESS, &oa) == 0 && n1);
    CHECK(pNtCreateJobObject(&n2, JOB_OBJECT_ALL_ACCESS, &oa) == (NTSTATUS_)0xC0000035);   /* STATUS_OBJECT_NAME_COLLISION */
    oa.Attributes = 0x80;   /* OBJ_OPENIF */
    CHECK(pNtCreateJobObject(&n2, JOB_OBJECT_ALL_ACCESS, &oa) == 0x40000000 && n2);       /* STATUS_OBJECT_NAME_EXISTS */
    CloseHandle(n2);
    oa.Attributes = 0;
    CHECK(pNtOpenJobObject(&n3, JOB_OBJECT_ALL_ACCESS, &oa) == 0 && n3);
    CHECK(pNtCreateJobObject(NULL, JOB_OBJECT_ALL_ACCESS, &oa) == (NTSTATUS_)0xC0000005);
    CHECK(pNtCreateJobObject(&n2, JOB_OBJECT_ALL_ACCESS, NULL) == 0);                     /* unnamed */
    CloseHandle(n2);
    WCHAR bad[] = L"\\BaseNamedObjects\\tt-job-missing";
    USTR_ us2 = { sizeof bad - 2, sizeof bad, bad };
    OA_ oa2 = { sizeof oa2, NULL, &us2, 0, NULL, NULL };
    CHECK(pNtOpenJobObject(&n2, JOB_OBJECT_ALL_ACCESS, &oa2) == (NTSTATUS_)0xC0000034);   /* STATUS_OBJECT_NAME_NOT_FOUND */
    CHECK(pNtOpenJobObject(&n2, JOB_OBJECT_ALL_ACCESS, NULL) == (NTSTATUS_)0xC000000D);
    CHECK(spawn(L"sleep", 0, NULL, NULL, NULL, &pi));
    CHECK(pNtIsProcessInJob(pi.hProcess, n1) == 0x123);                                   /* STATUS_PROCESS_NOT_IN_JOB */
    CHECK(pNtAssignProcessToJobObject(n1, pi.hProcess) == 0);
    CHECK(pNtIsProcessInJob(pi.hProcess, n3) == 0x124 && pNtIsProcessInJob(pi.hProcess, NULL) == 0x124);   /* STATUS_PROCESS_IN_JOB */
    HANDLE ev2 = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(pNtAssignProcessToJobObject(ev2, pi.hProcess) == (NTSTATUS_)0xC0000024 && pNtAssignProcessToJobObject(n1, ev2) == (NTSTATUS_)0xC0000024);
    CHECK(pNtIsProcessInJob(pi.hProcess, (HANDLE)0xdead0) == (NTSTATUS_)0xC0000008);
    ULONG nrl = 0;
    CHECK(pNtQueryInformationJobObject(n1, JobObjectBasicAccountingInformation, &acc, sizeof acc, &nrl) == 0 && nrl == sizeof acc && acc.ActiveProcesses == 1);
    CHECK(pNtQueryInformationJobObject(n1, JobObjectBasicAccountingInformation, &acc, 4, &nrl) == (NTSTATUS_)0xC0000004);
    CHECK(pNtQueryInformationJobObject(n1, JobObjectBasicAccountingInformation, NULL, sizeof acc, &nrl) == (NTSTATUS_)0xC0000005);
    struct { DWORD n, listed; ULONG_PTR pid[1]; } none = { 0 };
    CHECK(pNtQueryInformationJobObject(n1, JobObjectBasicProcessIdList, &none, sizeof none, &nrl) == 0 && none.n == 1 && none.pid[0] == pi.dwProcessId);
    li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    CHECK(pNtSetInformationJobObject(n1, JobObjectExtendedLimitInformation, &li, sizeof li) == 0);
    CHECK(pNtSetInformationJobObject(n1, JobObjectExtendedLimitInformation, &li, sizeof li + 8) == (NTSTATUS_)0xC0000004);
    CHECK(pNtSetInformationJobObject(n1, JobObjectExtendedLimitInformation, NULL, sizeof li) == (NTSTATUS_)0xC0000005);
    CHECK(pNtTerminateJobObject(ev2, 1) == (NTSTATUS_)0xC0000024);
    CloseHandle(ev2);
    CloseHandle(n1); CloseHandle(n3);                                                     /* kill on close */
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    CHECK(pNtOpenJobObject(&n2, JOB_OBJECT_ALL_ACCESS, &oa) == (NTSTATUS_)0xC0000034);

    /* Job access rights (B8), pseudo-handle type mismatch (C13), and zero-syscall pointer probes (A16) */
    {
        NTSTATUS_ (WINAPI *pNtQueryObject)(HANDLE, ULONG, void *, ULONG, ULONG *) = ntp("NtQueryObject");
        WCHAR rnb[] = L"\\BaseNamedObjects\\tt-job-rights-374";
        USTR_ rus = { sizeof rnb - 2, sizeof rnb, rnb };
        OA_ roa = { sizeof roa, NULL, &rus, 0, NULL, NULL };
        HANDLE jall = NULL, jzero = NULL, jro = NULL, jwo = NULL, jterm = NULL;
        CHECK(pNtCreateJobObject(&jall, JOB_OBJECT_ALL_ACCESS, &roa) == 0 && jall);
        CHECK(pNtOpenJobObject(&jzero, 0, &roa) == (NTSTATUS_)0xC0000022 && !jzero);
        CHECK(pNtCreateJobObject(&jzero, 0, NULL) == 0 && jzero);
        CHECK(pNtOpenJobObject(&jro, GENERIC_READ, &roa) == 0 && jro);
        CHECK(pNtOpenJobObject(&jwo, GENERIC_WRITE, &roa) == 0 && jwo);
        CHECK(pNtOpenJobObject(&jterm, JOB_OBJECT_TERMINATE, &roa) == 0 && jterm);

        /* desired_access == 0 must stay tracked-empty (GrantedAccess == 0, all ops denied) */
        if (pNtQueryObject) {
            struct { ULONG Attr, GrantedAccess, HandleCount, PointerCount, Paged, NonPaged, R[3], NameInfo, TypeInfo, SecDesc; LARGE_INTEGER CreateTime; } obi;
            memset(&obi, 0xCC, sizeof obi);
            CHECK(pNtQueryObject(jzero, 0, &obi, sizeof obi, NULL) == 0 && obi.GrantedAccess == 0);
            memset(&obi, 0xCC, sizeof obi);
            CHECK(pNtQueryObject(jall, 0, &obi, sizeof obi, NULL) == 0 && (obi.GrantedAccess & JOB_OBJECT_ALL_ACCESS) == JOB_OBJECT_ALL_ACCESS);
        }
        CHECK(pNtQueryInformationJobObject(jzero, JobObjectBasicAccountingInformation, &acc, sizeof acc, &nrl) == (NTSTATUS_)0xC0000022);
        CHECK(pNtSetInformationJobObject(jzero, JobObjectBasicUIRestrictions, &ui, sizeof ui) == (NTSTATUS_)0xC0000022);
        CHECK(pNtAssignProcessToJobObject(jzero, GetCurrentProcess()) == (NTSTATUS_)0xC0000022);
        CHECK(pNtTerminateJobObject(jzero, 1) == (NTSTATUS_)0xC0000022);
        CHECK(pNtIsProcessInJob(GetCurrentProcess(), jzero) == (NTSTATUS_)0xC0000022);

        /* GENERIC_READ -> QUERY only; GENERIC_WRITE -> ASSIGN|SET|TERMINATE; TERMINATE only -> no query/set/assign */
        CHECK(pNtQueryInformationJobObject(jro, JobObjectBasicAccountingInformation, &acc, sizeof acc, &nrl) == 0);
        CHECK(pNtIsProcessInJob(GetCurrentProcess(), jro) == 0x123);
        ui.UIRestrictionsClass = 0;
        CHECK(pNtSetInformationJobObject(jro, JobObjectBasicUIRestrictions, &ui, sizeof ui) == (NTSTATUS_)0xC0000022);
        CHECK(pNtAssignProcessToJobObject(jro, GetCurrentProcess()) == (NTSTATUS_)0xC0000022);
        CHECK(pNtTerminateJobObject(jro, 1) == (NTSTATUS_)0xC0000022);
        CHECK(pNtQueryInformationJobObject(jwo, JobObjectBasicAccountingInformation, &acc, sizeof acc, &nrl) == (NTSTATUS_)0xC0000022);
        CHECK(pNtSetInformationJobObject(jwo, JobObjectBasicUIRestrictions, &ui, sizeof ui) == 0);
        CHECK(pNtQueryInformationJobObject(jterm, JobObjectBasicAccountingInformation, &acc, sizeof acc, &nrl) == (NTSTATUS_)0xC0000022);
        CHECK(pNtSetInformationJobObject(jterm, JobObjectBasicUIRestrictions, &ui, sizeof ui) == (NTSTATUS_)0xC0000022);
        CHECK(pNtAssignProcessToJobObject(jterm, GetCurrentProcess()) == (NTSTATUS_)0xC0000022);
        CHECK(pNtIsProcessInJob(GetCurrentProcess(), jterm) == (NTSTATUS_)0xC0000022);

        /* Process handle access checks in AssignProcessToJobObject (SET_QUOTA | TERMINATE) and IsProcessInJob (QUERY_(LIMITED_)) */
        CHECK(spawn(L"sleep", 0, NULL, NULL, NULL, &pi));
        HANDLE p_term = OpenProcess(PROCESS_TERMINATE, FALSE, pi.dwProcessId);
        HANDLE p_quota = OpenProcess(PROCESS_SET_QUOTA, FALSE, pi.dwProcessId);
        HANDLE p_sync = OpenProcess(SYNCHRONIZE, FALSE, pi.dwProcessId);
        HANDLE p_qlim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
        HANDLE p_both = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, FALSE, pi.dwProcessId);
        CHECK(p_term && p_quota && p_sync && p_qlim && p_both);
        if (p_term && p_quota && p_sync && p_qlim && p_both) {
            CHECK(pNtAssignProcessToJobObject(jall, p_term) == (NTSTATUS_)0xC0000022);
            CHECK(pNtAssignProcessToJobObject(jall, p_quota) == (NTSTATUS_)0xC0000022);
            SetLastError(0xdeadbeef);
            CHECK(!AssignProcessToJobObject(jall, p_term) && GetLastError() == ERROR_ACCESS_DENIED);
            CHECK(pNtAssignProcessToJobObject(jwo, p_both) == 0);
            CHECK(pNtIsProcessInJob(p_sync, jro) == (NTSTATUS_)0xC0000022);
            CHECK(pNtIsProcessInJob(p_sync, NULL) == (NTSTATUS_)0xC0000022);
            CHECK(pNtIsProcessInJob(p_qlim, jro) == 0x124);
            CHECK(pNtIsProcessInJob(p_qlim, NULL) == 0x124);
        }
        CHECK(pNtTerminateJobObject(jterm, 9) == 0);
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0);
        if (p_term) CloseHandle(p_term);
        if (p_quota) CloseHandle(p_quota);
        if (p_sync) CloseHandle(p_sync);
        if (p_qlim) CloseHandle(p_qlim);
        if (p_both) CloseHandle(p_both);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);

        /* Pseudo-handle type mismatch (C13): -1/-2/-4/-5/-6 as JobHandle, -2/-4/-5/-6 as ProcessHandle, -1..-6 as RootDirectory */
        const HANDLE pseudos[5] = { (HANDLE)(LONG_PTR)-1, (HANDLE)(LONG_PTR)-2, (HANDLE)(LONG_PTR)-4, (HANDLE)(LONG_PTR)-5, (HANDLE)(LONG_PTR)-6 };
        for (int i = 0; i < 5; i++) {
            HANDLE ph = pseudos[i];
            CHECK(pNtAssignProcessToJobObject(ph, GetCurrentProcess()) == (NTSTATUS_)0xC0000024);
            CHECK(pNtQueryInformationJobObject(ph, JobObjectBasicAccountingInformation, &acc, sizeof acc, &nrl) == (NTSTATUS_)0xC0000024);
            CHECK(pNtSetInformationJobObject(ph, JobObjectBasicUIRestrictions, &ui, sizeof ui) == (NTSTATUS_)0xC0000024);
            CHECK(pNtTerminateJobObject(ph, 1) == (NTSTATUS_)0xC0000024);
            CHECK(pNtIsProcessInJob(GetCurrentProcess(), ph) == (NTSTATUS_)0xC0000024);
            if (i > 0) {
                CHECK(pNtAssignProcessToJobObject(jall, ph) == (NTSTATUS_)0xC0000024);
                CHECK(pNtIsProcessInJob(ph, jall) == (NTSTATUS_)0xC0000024);
                CHECK(pNtIsProcessInJob(ph, NULL) == (NTSTATUS_)0xC0000024);
            }
            WCHAR rel[] = L"tt-job-bad-root";
            USTR_ rel_us = { sizeof rel - 2, sizeof rel, rel };
            OA_ bad_root = { sizeof bad_root, ph, &rel_us, 0, NULL, NULL };
            HANDLE tmp = NULL;
            CHECK(pNtCreateJobObject(&tmp, JOB_OBJECT_ALL_ACCESS, &bad_root) == (NTSTATUS_)0xC0000024);
            CHECK(pNtOpenJobObject(&tmp, JOB_OBJECT_ALL_ACCESS, &bad_root) == (NTSTATUS_)0xC0000024);
        }

        /* Zero-syscall pointer probes (A16): RO, NOACCESS, kernel, PAGE_GUARD, and SD SE_DACL_PRESENT / SE_SACL_PRESENT */
        void *ro_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        void *na_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        void *gd_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        void *kptr = sizeof(void *) == 8 ? (void *)(ULONG_PTR)0x7FFFFFFF0000ULL : (void *)(ULONG_PTR)0xFFFF0000UL;
        CHECK(ro_pg && na_pg && gd_pg);
        if (ro_pg && na_pg && gd_pg) {
            DWORD oldp = 0;
            HANDLE tmp = NULL;
            CHECK(pNtCreateJobObject((HANDLE *)ro_pg, JOB_OBJECT_ALL_ACCESS, NULL) == (NTSTATUS_)0xC0000005);
            CHECK(pNtCreateJobObject((HANDLE *)na_pg, JOB_OBJECT_ALL_ACCESS, NULL) == (NTSTATUS_)0xC0000005);
            CHECK(pNtCreateJobObject((HANDLE *)kptr, JOB_OBJECT_ALL_ACCESS, NULL) == (NTSTATUS_)0xC0000005);
            CHECK(VirtualProtect(gd_pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
            CHECK(pNtCreateJobObject((HANDLE *)gd_pg, JOB_OBJECT_ALL_ACCESS, NULL) == (NTSTATUS_)0x80000001);

            CHECK(pNtCreateJobObject(&tmp, JOB_OBJECT_ALL_ACCESS, (OA_ *)na_pg) == (NTSTATUS_)0xC0000005);
            CHECK(pNtCreateJobObject(&tmp, JOB_OBJECT_ALL_ACCESS, (OA_ *)kptr) == (NTSTATUS_)0xC0000005);
            CHECK(VirtualProtect(gd_pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
            CHECK(pNtCreateJobObject(&tmp, JOB_OBJECT_ALL_ACCESS, (OA_ *)gd_pg) == (NTSTATUS_)0x80000001);

            OA_ bad_oa = { sizeof bad_oa, NULL, (USTR_ *)na_pg, 0, NULL, NULL };
            CHECK(pNtCreateJobObject(&tmp, JOB_OBJECT_ALL_ACCESS, &bad_oa) == (NTSTATUS_)0xC0000005);
            USTR_ bad_us = { 8, 8, (WCHAR *)na_pg };
            bad_oa.ObjectName = &bad_us;
            CHECK(pNtCreateJobObject(&tmp, JOB_OBJECT_ALL_ACCESS, &bad_oa) == (NTSTATUS_)0xC0000005);

            /* SecurityDescriptor probed on NtCreateJobObject (respecting SE_DACL_PRESENT / SE_SACL_PRESENT), ignored on NtOpenJobObject */
            OA_ sd_oa = { sizeof sd_oa, NULL, NULL, 0, na_pg, NULL };
            CHECK(pNtCreateJobObject(&tmp, JOB_OBJECT_ALL_ACCESS, &sd_oa) == (NTSTATUS_)0xC0000005);
            CHECK(VirtualProtect(gd_pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
            sd_oa.SD = gd_pg;
            CHECK(pNtCreateJobObject(&tmp, JOB_OBJECT_ALL_ACCESS, &sd_oa) == (NTSTATUS_)0x80000001);

            SECURITY_DESCRIPTOR abs_sd;
            memset(&abs_sd, 0, sizeof abs_sd);
            abs_sd.Revision = 1;
            abs_sd.Control = SE_DACL_PRESENT;
            abs_sd.Dacl = (PACL)na_pg;
            sd_oa.SD = &abs_sd;
            CHECK(pNtCreateJobObject(&tmp, JOB_OBJECT_ALL_ACCESS, &sd_oa) == (NTSTATUS_)0xC0000005);
            abs_sd.Control = 0;   /* SE_DACL_PRESENT cleared -> garbage Dacl ignored */
            CHECK(pNtCreateJobObject(&tmp, JOB_OBJECT_ALL_ACCESS, &sd_oa) == 0 && tmp);
            if (tmp) { CloseHandle(tmp); tmp = NULL; }
            abs_sd.Control = SE_SACL_PRESENT;
            abs_sd.Sacl = (PACL)na_pg;
            CHECK(pNtCreateJobObject(&tmp, JOB_OBJECT_ALL_ACCESS, &sd_oa) == (NTSTATUS_)0xC0000005);
            abs_sd.Control = 0;   /* SE_SACL_PRESENT cleared -> garbage Sacl ignored */
            CHECK(pNtCreateJobObject(&tmp, JOB_OBJECT_ALL_ACCESS, &sd_oa) == 0 && tmp);
            if (tmp) { CloseHandle(tmp); tmp = NULL; }

            /* L1: absolute SD header (5*sizeof(void*)) is probed in full even when Revision != 1 */
            if (sizeof(void *) == 8) {
                BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(two != NULL);
                if (two) {
                    CHECK(VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp));
                    BYTE *straddle = two + 4096 - 24;   /* bytes 0..23 readable, bytes 24..39 in PAGE_NOACCESS */
                    memset(straddle, 0, 24);            /* Revision=0 (!= 1), Control=0 (absolute) */
                    sd_oa.SD = straddle;
                    CHECK(pNtCreateJobObject(&tmp, JOB_OBJECT_ALL_ACCESS, &sd_oa) == (NTSTATUS_)0xC0000005);
                    CHECK(VirtualProtect(two + 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
                    CHECK(pNtCreateJobObject(&tmp, JOB_OBJECT_ALL_ACCESS, &sd_oa) == (NTSTATUS_)0x80000001);
                    VirtualFree(two, 0, MEM_RELEASE);
                }
            }

            /* NtOpenJobObject probes out & oa, ignores SecurityDescriptor */
            CHECK(pNtOpenJobObject((HANDLE *)ro_pg, JOB_OBJECT_QUERY, &roa) == (NTSTATUS_)0xC0000005);
            CHECK(pNtOpenJobObject((HANDLE *)na_pg, JOB_OBJECT_QUERY, &roa) == (NTSTATUS_)0xC0000005);
            CHECK(pNtOpenJobObject((HANDLE *)kptr, JOB_OBJECT_QUERY, &roa) == (NTSTATUS_)0xC0000005);
            CHECK(VirtualProtect(gd_pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
            CHECK(pNtOpenJobObject((HANDLE *)gd_pg, JOB_OBJECT_QUERY, &roa) == (NTSTATUS_)0x80000001);
            CHECK(pNtOpenJobObject(&tmp, JOB_OBJECT_QUERY, (OA_ *)na_pg) == (NTSTATUS_)0xC0000005);
            OA_ open_bad_sd = roa;
            open_bad_sd.SD = na_pg;
            CHECK(pNtOpenJobObject(&tmp, JOB_OBJECT_QUERY, &open_bad_sd) == 0 && tmp);
            if (tmp) { CloseHandle(tmp); tmp = NULL; }

            /* NtQueryInformationJobObject / NtSetInformationJobObject probes */
            CHECK(pNtQueryInformationJobObject(jall, JobObjectBasicAccountingInformation, ro_pg, sizeof acc, &nrl) == (NTSTATUS_)0xC0000005);
            CHECK(pNtQueryInformationJobObject(jall, JobObjectBasicAccountingInformation, na_pg, sizeof acc, &nrl) == (NTSTATUS_)0xC0000005);
            CHECK(pNtQueryInformationJobObject(jall, JobObjectBasicAccountingInformation, kptr, sizeof acc, &nrl) == (NTSTATUS_)0xC0000005);
            CHECK(VirtualProtect(gd_pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
            CHECK(pNtQueryInformationJobObject(jall, JobObjectBasicAccountingInformation, gd_pg, sizeof acc, &nrl) == (NTSTATUS_)0x80000001);
            CHECK(pNtQueryInformationJobObject(jall, JobObjectBasicAccountingInformation, &acc, sizeof acc, (ULONG *)ro_pg) == (NTSTATUS_)0xC0000005);
            CHECK(pNtQueryInformationJobObject(jall, JobObjectBasicAccountingInformation, &acc, sizeof acc, (ULONG *)na_pg) == (NTSTATUS_)0xC0000005);
            CHECK(pNtQueryInformationJobObject(jall, JobObjectBasicAccountingInformation, &acc, sizeof acc, (ULONG *)kptr) == (NTSTATUS_)0xC0000005);
            CHECK(VirtualProtect(gd_pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
            CHECK(pNtQueryInformationJobObject(jall, JobObjectBasicAccountingInformation, &acc, sizeof acc, (ULONG *)gd_pg) == (NTSTATUS_)0x80000001);

            CHECK(pNtSetInformationJobObject(jall, JobObjectExtendedLimitInformation, na_pg, sizeof li) == (NTSTATUS_)0xC0000005);
            CHECK(pNtSetInformationJobObject(jall, JobObjectExtendedLimitInformation, kptr, sizeof li) == (NTSTATUS_)0xC0000005);
            CHECK(VirtualProtect(gd_pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
            CHECK(pNtSetInformationJobObject(jall, JobObjectExtendedLimitInformation, gd_pg, sizeof li) == (NTSTATUS_)0x80000001);
            CHECK(pNtSetInformationJobObject(jall, JobObjectBasicUIRestrictions, na_pg, sizeof ui) == (NTSTATUS_)0xC0000005);
        }
        if (ro_pg) VirtualFree(ro_pg, 0, MEM_RELEASE);
        if (na_pg) VirtualFree(na_pg, 0, MEM_RELEASE);
        if (gd_pg) VirtualFree(gd_pg, 0, MEM_RELEASE);
        CloseHandle(jall); CloseHandle(jzero); CloseHandle(jro); CloseHandle(jwo); CloseHandle(jterm);
    }
}

/* Topic 374: A19 (NtQuerySystemTime / NtQueryPerformanceCounter) & A20 (NtQueryTimerResolution / NtSetTimerResolution) probes */
static void test_time_timer_probes(void)
{
    NTSTATUS_ (WINAPI *pNtQuerySystemTime)(LARGE_INTEGER *) = ntp("NtQuerySystemTime");
    NTSTATUS_ (WINAPI *pNtQpc)(LARGE_INTEGER *, LARGE_INTEGER *) = ntp("NtQueryPerformanceCounter");
    NTSTATUS_ (WINAPI *pNtQueryRes)(ULONG *, ULONG *, ULONG *) = ntp("NtQueryTimerResolution");
    NTSTATUS_ (WINAPI *pNtSetRes)(ULONG, BOOLEAN, ULONG *) = ntp("NtSetTimerResolution");
    CHECK(pNtQuerySystemTime && pNtQpc && pNtQueryRes && pNtSetRes);
    if (!pNtQuerySystemTime || !pNtQpc || !pNtQueryRes || !pNtSetRes) return;

    void *ro_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *gd_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *kptr = sizeof(void *) == 8 ? (void *)(ULONG_PTR)0x7FFFFFFF0000ULL : (void *)(ULONG_PTR)0xFFFF0000UL;
    CHECK(ro_pg && na_pg && gd_pg);
    if (!ro_pg || !na_pg || !gd_pg) {
        if (ro_pg) VirtualFree(ro_pg, 0, MEM_RELEASE);
        if (na_pg) VirtualFree(na_pg, 0, MEM_RELEASE);
        if (gd_pg) VirtualFree(gd_pg, 0, MEM_RELEASE);
        return;
    }
    DWORD oldp = 0;

    /* A19: NtQuerySystemTime */
    LARGE_INTEGER t = { 0 };
    CHECK(pNtQuerySystemTime(&t) == 0 && t.QuadPart > 0);
    CHECK(pNtQuerySystemTime(NULL) == (NTSTATUS_)0xC0000005);
    CHECK(pNtQuerySystemTime((LARGE_INTEGER *)ro_pg) == (NTSTATUS_)0xC0000005);
    CHECK(pNtQuerySystemTime((LARGE_INTEGER *)na_pg) == (NTSTATUS_)0xC0000005);
    CHECK(pNtQuerySystemTime((LARGE_INTEGER *)kptr) == (NTSTATUS_)0xC0000005);
    CHECK(VirtualProtect(gd_pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
    CHECK(pNtQuerySystemTime((LARGE_INTEGER *)gd_pg) == (NTSTATUS_)0x80000001);

    /* A19: NtQueryPerformanceCounter (both c and optional f probed before writing either) */
    LARGE_INTEGER c = { 0 }, f = { 0 };
    CHECK(pNtQpc(&c, &f) == 0 && c.QuadPart > 0 && f.QuadPart == 10000000);
    f.QuadPart = 0x5555;
    CHECK(pNtQpc((LARGE_INTEGER *)ro_pg, &f) == (NTSTATUS_)0xC0000005 && f.QuadPart == 0x5555);
    CHECK(pNtQpc((LARGE_INTEGER *)na_pg, &f) == (NTSTATUS_)0xC0000005 && f.QuadPart == 0x5555);
    CHECK(pNtQpc((LARGE_INTEGER *)kptr, &f) == (NTSTATUS_)0xC0000005 && f.QuadPart == 0x5555);
    CHECK(VirtualProtect(gd_pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
    CHECK(pNtQpc((LARGE_INTEGER *)gd_pg, &f) == (NTSTATUS_)0x80000001 && f.QuadPart == 0x5555);
    c.QuadPart = 0x7777;
    CHECK(pNtQpc(&c, (LARGE_INTEGER *)ro_pg) == (NTSTATUS_)0xC0000005 && c.QuadPart == 0x7777);
    CHECK(pNtQpc(&c, (LARGE_INTEGER *)na_pg) == (NTSTATUS_)0xC0000005 && c.QuadPart == 0x7777);
    CHECK(pNtQpc(&c, (LARGE_INTEGER *)kptr) == (NTSTATUS_)0xC0000005 && c.QuadPart == 0x7777);
    CHECK(VirtualProtect(gd_pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
    CHECK(pNtQpc(&c, (LARGE_INTEGER *)gd_pg) == (NTSTATUS_)0x80000001 && c.QuadPart == 0x7777);

    /* A20: NtQueryTimerResolution & NtSetTimerResolution */
    ULONG mn = 0xAA, mx = 0xBB, cur = 0xCC;
    CHECK(pNtQueryRes((ULONG *)ro_pg, &mx, &cur) == (NTSTATUS_)0xC0000005 && mx == 0xBB && cur == 0xCC);
    CHECK(pNtQueryRes(&mn, (ULONG *)na_pg, &cur) == (NTSTATUS_)0xC0000005 && mn == 0xAA && cur == 0xCC);
    CHECK(pNtQueryRes(&mn, &mx, (ULONG *)kptr) == (NTSTATUS_)0xC0000005 && mn == 0xAA && mx == 0xBB);
    CHECK(VirtualProtect(gd_pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
    CHECK(pNtQueryRes(&mn, &mx, (ULONG *)gd_pg) == (NTSTATUS_)0x80000001 && mn == 0xAA && mx == 0xBB);
    CHECK(pNtQueryRes(&mn, &mx, &cur) == 0 && mn == 156250 && mx <= 10000 && cur >= mx && cur <= mn);

    /* NtSetTimerResolution: bad cur returns AV/GUARD without mutating timer state */
    pNtSetRes(0, FALSE, &cur); /* ensure clean initial state */
    CHECK(pNtSetRes(10000, TRUE, (ULONG *)ro_pg) == (NTSTATUS_)0xC0000005);
    CHECK(pNtSetRes(10000, TRUE, (ULONG *)na_pg) == (NTSTATUS_)0xC0000005);
    CHECK(pNtSetRes(10000, TRUE, (ULONG *)kptr) == (NTSTATUS_)0xC0000005);
    CHECK(VirtualProtect(gd_pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
    CHECK(pNtSetRes(10000, TRUE, (ULONG *)gd_pg) == (NTSTATUS_)0x80000001);
    CHECK(pNtSetRes(0, FALSE, &cur) == (NTSTATUS_)0xC0000245); /* still unset -> nothing mutated */

    VirtualFree(ro_pg, 0, MEM_RELEASE);
    VirtualFree(na_pg, 0, MEM_RELEASE);
    VirtualFree(gd_pg, 0, MEM_RELEASE);
}

/* Topic 374: B12 + AION 2 Run 8 QueryFullProcessImageNameW/A parity */
static void test_query_full_image_name(void)
{
    WCHAR wbuf[MAX_PATH * 2];
    char abuf[MAX_PATH * 2];
    DWORD sz;

    /* Invalid handles, non-process handles, and non-process pseudo-handles must fail with ERROR_INVALID_HANDLE (never fallback to self) */
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE job = CreateJobObjectW(NULL, NULL);
    HANDLE bads[] = { NULL, (HANDLE)(ULONG_PTR)0xdead0, ev, job, (HANDLE)(LONG_PTR)-2, (HANDLE)(LONG_PTR)-4, (HANDLE)(LONG_PTR)-5, (HANDLE)(LONG_PTR)-6 };
    for (size_t i = 0; i < sizeof bads / sizeof bads[0]; i++) {
        sz = MAX_PATH * 2; SetLastError(0xdeadbeef);
        CHECK(!QueryFullProcessImageNameW(bads[i], 0, wbuf, &sz) && GetLastError() == ERROR_INVALID_HANDLE);
        sz = MAX_PATH * 2; SetLastError(0xdeadbeef);
        CHECK(!QueryFullProcessImageNameA(bads[i], 0, abuf, &sz) && GetLastError() == ERROR_INVALID_HANDLE);
    }
    CloseHandle(job);
    CloseHandle(ev);

    /* Access rights: SYNCHRONIZE-only -> ERROR_ACCESS_DENIED; QUERY_LIMITED_INFORMATION / QUERY_INFORMATION -> TRUE */
    HANDLE h_sync = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
    HANDLE h_qlim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    HANDLE h_qfull = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(h_sync && h_qlim && h_qfull);
    if (h_sync && h_qlim && h_qfull) {
        sz = MAX_PATH * 2; SetLastError(0xdeadbeef);
        CHECK(!QueryFullProcessImageNameW(h_sync, 0, wbuf, &sz) && GetLastError() == ERROR_ACCESS_DENIED);
        sz = MAX_PATH * 2; SetLastError(0xdeadbeef);
        CHECK(!QueryFullProcessImageNameA(h_sync, 0, abuf, &sz) && GetLastError() == ERROR_ACCESS_DENIED);

        sz = MAX_PATH * 2;
        CHECK(QueryFullProcessImageNameW(h_qlim, 0, wbuf, &sz) && sz == wcslen(self) && !wcscmp(wbuf, self));
        sz = MAX_PATH * 2;
        CHECK(QueryFullProcessImageNameW(h_qfull, 0, wbuf, &sz) && sz == wcslen(self) && !wcscmp(wbuf, self));
        sz = MAX_PATH * 2;
        CHECK(QueryFullProcessImageNameA(h_qlim, 0, abuf, &sz) && sz == strlen(abuf) && sz > 4 && abuf[1] == ':');
    }
    if (h_sync) CloseHandle(h_sync);
    if (h_qlim) CloseHandle(h_qlim);
    if (h_qfull) CloseHandle(h_qfull);

    /* Unknown flags -> ERROR_INVALID_PARAMETER */
    sz = MAX_PATH * 2; SetLastError(0xdeadbeef);
    CHECK(!QueryFullProcessImageNameW(GetCurrentProcess(), 2, wbuf, &sz) && GetLastError() == ERROR_INVALID_PARAMETER);
    sz = MAX_PATH * 2; SetLastError(0xdeadbeef);
    CHECK(!QueryFullProcessImageNameA(GetCurrentProcess(), 0x80000000u, abuf, &sz) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* PROCESS_NAME_NATIVE (0x1) returns \Device\HarddiskVolumeN\... matching NtQueryInformationProcess(27) */
    WCHAR nbuf[MAX_PATH * 2];
    DWORD nsz = MAX_PATH * 2;
    CHECK(QueryFullProcessImageNameW(GetCurrentProcess(), PROCESS_NAME_NATIVE, nbuf, &nsz));
    CHECK(nsz > 20 && !wcsncmp(nbuf, L"\\Device\\HarddiskVolume", 22));
    CHECK(nsz > wcslen(self) - 2 && !wcscmp(nbuf + nsz - (wcslen(self) - 2), self + 2));
    sz = MAX_PATH * 2;
    CHECK(QueryFullProcessImageNameA(GetCurrentProcess(), PROCESS_NAME_NATIVE, abuf, &sz));
    CHECK(sz > 20 && !strncmp(abuf, "\\Device\\HarddiskVolume", 22));
    /* exact-length-minus-NUL buffer -> ERROR_INSUFFICIENT_BUFFER */
    DWORD tiny = nsz; SetLastError(0xdeadbeef);
    CHECK(!QueryFullProcessImageNameW(GetCurrentProcess(), PROCESS_NAME_NATIVE, nbuf, &tiny) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);

    NTSTATUS_ (WINAPI *pNtQip)(HANDLE, int, void *, ULONG, ULONG *) = ntp("NtQueryInformationProcess");
    if (pNtQip) {
        union { USTR_ u; BYTE b[sizeof(USTR_) + MAX_PATH * 4]; } qbuf;
        ULONG ret = 0;
        CHECK(pNtQip(GetCurrentProcess(), 27, &qbuf, sizeof qbuf, &ret) == 0);
        CHECK(qbuf.u.Length == nsz * 2 && !wcsncmp(qbuf.u.Buffer, nbuf, nsz));

        /* Non-Titania live Linux parent parity with NtQueryInformationProcess(43/27) */
        struct { LONG Exit; void *Peb; ULONG_PTR Affinity; LONG Prio; ULONG_PTR Pid, Parent; } spbi;
        memset(&spbi, 0, sizeof spbi);
        if (pNtQip(GetCurrentProcess(), 0, &spbi, sizeof spbi, NULL) == 0 && spbi.Parent) {
            HANDLE ph = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)spbi.Parent);
            if (ph) {
                if (pNtQip(ph, 43, &qbuf, sizeof qbuf, &ret) == 0 && qbuf.u.Buffer && qbuf.u.Length > 4) {
                    sz = MAX_PATH * 2;
                    CHECK(QueryFullProcessImageNameW(ph, 0, wbuf, &sz) && sz * 2 == qbuf.u.Length && !wcsncmp(wbuf, qbuf.u.Buffer, sz));
                    sz = MAX_PATH * 2;
                    CHECK(QueryFullProcessImageNameA(ph, 0, abuf, &sz) && sz > 4 && abuf[1] == ':');
                    nsz = MAX_PATH * 2;
                    CHECK(QueryFullProcessImageNameW(ph, PROCESS_NAME_NATIVE, nbuf, &nsz) && nsz > 20 && !wcsncmp(nbuf, L"\\Device\\HarddiskVolume", 22));
                }
                CloseHandle(ph);
            }
        }
    }
}

/* A child's PEB and its ProcessParameters, read through ReadProcessMemory right after CreateProcess returned (no wait
 * for the child to get anywhere): on Windows they are there at once, a suspended child's too, with its command line.
 * Bug: the PEB came only from the process list, which the child joins after loading its image: NtQueryInformationProcess
 * gave a NULL PEB for a while after CreateProcess, and for a suspended child until it was resumed; then (review 121 F1)
 * a PEB published before the image was mapped, with ImageBaseAddress NULL. */
static void check_child_peb(HANDLE h, const WCHAR *cmd, const char *what)
{
    LONG (WINAPI *q)(HANDLE, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
    struct { LONG Exit; void *Peb; ULONG_PTR Affinity; LONG Prio; ULONG_PTR Pid, Parent; } pbi;
    memset(&pbi, 0xCC, sizeof pbi);
    int ok = q && q(h, 0, &pbi, sizeof pbi, NULL) == 0 && pbi.Peb != NULL && pbi.Exit == STILL_ACTIVE;
    void *pp = NULL; SIZE_T got = 0;
    ok = ok && ReadProcessMemory(h, (BYTE *)pbi.Peb + (sizeof(void *) == 8 ? 0x20 : 0x10), &pp, sizeof pp, &got) && got == sizeof pp && pp;
    /* RTL_USER_PROCESS_PARAMETERS: ImagePathName at 0x60 (0x38), CommandLine after it */
    struct { USHORT Length, MaximumLength; WCHAR *Buffer; } us[2];
    ok = ok && ReadProcessMemory(h, (BYTE *)pp + (sizeof(void *) == 8 ? 0x60 : 0x38), us, sizeof us, &got) && got == sizeof us;
    WCHAR line[1024] = { 0 };
    ok = ok && us[1].Buffer && us[1].Length == wcslen(cmd) * 2 && us[1].Length < sizeof line &&
         ReadProcessMemory(h, us[1].Buffer, line, us[1].Length, &got) && !wcscmp(line, cmd) && us[0].Buffer && us[0].Length;
    /* review 121 F1: ImageBaseAddress is set too, and the entry point is found through it, as injectors do (CREATE_SUSPENDED,
     * NtQueryInformationProcess, the image's headers, patch, ResumeThread). The child runs a copy of this program. */
    BYTE *img = NULL; LONG lfanew = 0; DWORD entry = 0;
    const BYTE *self_base = (const BYTE *)GetModuleHandleW(NULL);
    DWORD self_entry = ((const IMAGE_NT_HEADERS *)(self_base + ((const IMAGE_DOS_HEADER *)self_base)->e_lfanew))->OptionalHeader.AddressOfEntryPoint;
    ok = ok && ReadProcessMemory(h, (BYTE *)pbi.Peb + (sizeof(void *) == 8 ? 0x10 : 0x08), &img, sizeof img, &got) && img &&
         ReadProcessMemory(h, img + 0x3C, &lfanew, sizeof lfanew, &got) &&
         ReadProcessMemory(h, img + lfanew + 0x28, &entry, sizeof entry, &got) && entry == self_entry;
    if (!ok) { printf("FAIL %s: PEB %p ProcessParameters %p command line \"%ls\" image %p entry %#lx\n", what, pbi.Peb, pp, line, (void *)img, entry); fails++; }
}

/* base\procs\<pid>-<pid namespace>-<start time>, the entry of pid in one prefix runtime directory */
static int proclist_find(const WCHAR *base, DWORD pid, WCHAR *out)
{
    WCHAR pat[MAX_PATH]; WIN32_FIND_DATAW fd;
    swprintf(pat, MAX_PATH, L"%ls\\procs\\%lu-*", base, pid);
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int ok = 0;
    do if (!wcsstr(fd.cFileName, L".")) { swprintf(out, MAX_PATH, L"%ls\\procs\\%ls", base, fd.cFileName); ok = 1; } while (!ok && FindNextFileW(h, &fd));
    FindClose(h);
    return ok;
}
/* the process-list entry Titania keeps for pid (src/proclist.cpp: <runtime dir>/titania-<prefix hash>/procs/<pid>-..., or
 * <TMPDIR>/titania-<uid>/<prefix hash>/procs/<pid>-...): found as the directory that also has our own entry. 0: not found */
static int proclist_entry(DWORD pid, WCHAR *out)
{
    WCHAR roots[2][MAX_PATH]; int nr = 0;
    char v[MAX_PATH];
    if (GetEnvironmentVariableA("XDG_RUNTIME_DIR", v, MAX_PATH) - 1u < MAX_PATH - 1u) swprintf(roots[nr++], MAX_PATH, L"Z:%hs", v);
    {   /* one level more: titania-<uid>\<hash>; also with XDG_RUNTIME_DIR, when that is on a read-only file system (a sandbox) */
        if (GetEnvironmentVariableA("TMPDIR", v, MAX_PATH) - 1u >= MAX_PATH - 1u || v[0] != '/') strcpy(v, "/tmp");
        swprintf(roots[nr++], MAX_PATH, L"Z:%hs\\titania-*", v);
    }
    for (int r = 0; r < nr; r++) {
        for (WCHAR *c = roots[r]; *c; c++) if (*c == '/') *c = '\\';
        WCHAR pat[MAX_PATH], dir[MAX_PATH];
        int nested = !wcsstr(roots[r], L"titania-*");
        swprintf(pat, MAX_PATH, nested ? L"%ls\\titania-*" : L"%ls", roots[r]);
        WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW(pat, &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            WCHAR *slash = wcsrchr(pat, L'\\');
            swprintf(dir, MAX_PATH, L"%.*ls\\%ls", (int)(slash - pat), pat, fd.cFileName);
            WCHAR sub[MAX_PATH]; swprintf(sub, MAX_PATH, nested ? L"%ls" : L"%ls\\*", dir);
            WIN32_FIND_DATAW fd2; HANDLE h2 = nested ? INVALID_HANDLE_VALUE : FindFirstFileW(sub, &fd2);
            for (int once = 1; nested ? once : h2 != INVALID_HANDLE_VALUE; once = 0) {
                WCHAR base[MAX_PATH], mine[MAX_PATH];
                if (nested) wcscpy(base, dir); else swprintf(base, MAX_PATH, L"%ls\\%ls", dir, fd2.cFileName);
                if (proclist_find(base, linux_id(GetCurrentProcessId()), mine) && proclist_find(base, pid, out)) {
                    if (h2 != INVALID_HANDLE_VALUE) FindClose(h2);
                    FindClose(h);
                    return 1;
                }
                if (!nested && !FindNextFileW(h2, &fd2)) { FindClose(h2); h2 = INVALID_HANDLE_VALUE; }
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    return 0;
}
/* NtQueryInformationProcess on another process (bug: the handle was ignored, every class described the caller:
 * ProcessImageFileName(Win32) gave our own image for a child, ProcessBasicInformation our own id; EOS Easy
 * Anti-Cheat's bootstrapper reads the game's image this way) */
/* the Nt memory calls on another process (review 145 F4: NtFree/Protect/QueryVirtualMemory acted on the caller,
 * NtAllocateVirtualMemory was STATUS_NOT_SUPPORTED); WriteProcessMemory and the PAGE_NOACCESS pages of a child; the
 * handle count of a child */
/* Pick a 64 KiB-aligned address < 2 GiB that is MEM_FREE in this process (and in child_proc, if non-NULL) so
 * i386 ASLR mappings never collide with hardcoded addresses. */
static void *pick_free_vm_addr(HANDLE child_proc, ULONG_PTR start, SIZE_T span)
{
    MEMORY_BASIC_INFORMATION m;
    for (ULONG_PTR a = start; a < 0x70000000u; a += 0x00100000u) {
        if (VirtualQuery((void *)a, &m, sizeof m) != sizeof m || m.State != MEM_FREE || m.RegionSize < span) continue;
        if (child_proc && (VirtualQueryEx(child_proc, (void *)a, &m, sizeof m) != sizeof m || m.State != MEM_FREE || m.RegionSize < span)) continue;
        return (void *)a;
    }
    return NULL;
}
static BOOL spawn_with_free_addr(const WCHAR *exe, const WCHAR *mode, PROCESS_INFORMATION *pi, void **out_addr)
{
    MEMORY_BASIC_INFORMATION m;
    ULONG_PTR start = 0x30000000u;
    for (int tries = 0; tries < 16; tries++) {
        void *want = pick_free_vm_addr(NULL, start, 0x10000);
        if (!want) return FALSE;
        WCHAR cmd[MAX_PATH + 64];
        if (exe) {
            swprintf(cmd, MAX_PATH + 64, L"\"%ls\" child %ls 0x%lx", exe, mode, (unsigned long)(ULONG_PTR)want);
            STARTUPINFOW si = { sizeof si };
            if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, pi)) return FALSE;
        } else {
            swprintf(cmd, MAX_PATH + 64, L"%ls 0x%lx", mode, (unsigned long)(ULONG_PTR)want);
            if (!spawn(cmd, CREATE_SUSPENDED, NULL, NULL, NULL, pi)) return FALSE;
        }
        if (VirtualQueryEx(pi->hProcess, want, &m, sizeof m) == sizeof m && m.State == MEM_FREE && m.RegionSize >= 0x10000) {
            *out_addr = want;
            return TRUE;
        }
        TerminateProcess(pi->hProcess, 0);
        WaitForSingleObject(pi->hProcess, 5000);
        CloseHandle(pi->hThread); CloseHandle(pi->hProcess);
        start = (ULONG_PTR)want + 0x01000000u;
    }
    return FALSE;
}
static void test_remote_nt(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    LONG (WINAPI *nalloc)(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG) = (void *)GetProcAddress(nt, "NtAllocateVirtualMemory");
    LONG (WINAPI *nfree)(HANDLE, void **, SIZE_T *, ULONG) = (void *)GetProcAddress(nt, "NtFreeVirtualMemory");
    LONG (WINAPI *nprot)(HANDLE, void **, SIZE_T *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtProtectVirtualMemory");
    LONG (WINAPI *nquery)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *) = (void *)GetProcAddress(nt, "NtQueryVirtualMemory");
    PROCESS_INFORMATION pi; MEMORY_BASIC_INFORMATION m; SIZE_T rl = 0, n;
    CHECK(spawn(L"vmread", CREATE_SUSPENDED, NULL, NULL, NULL, &pi));
    void *want = pick_free_vm_addr(pi.hProcess, 0x30000000u, 0x10000);
    CHECK(want != NULL);
    void *base = (BYTE *)want + 0x100; SIZE_T size = 0x1800;   /* rounded: want, 0x2000 */
    CHECK(nalloc(pi.hProcess, &base, 0, &size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) == 0);
    CHECK(base == want && size == 0x2000);
    CHECK(VirtualQuery(base, &m, sizeof m) == sizeof m && m.State == MEM_FREE);   /* not ours */
    CHECK(nquery(pi.hProcess, base, 0, &m, sizeof m, &rl) == 0 && rl == sizeof m && m.BaseAddress == base && m.RegionSize == 0x2000 &&
          m.State == MEM_COMMIT && m.Protect == PAGE_READWRITE);
    CHECK(nquery(pi.hProcess, base, 0, &m, 4, &rl) == (LONG)0xC0000004);   /* STATUS_INFO_LENGTH_MISMATCH */
    BYTE nm[512];   /* MemoryWorkingSetExInformation (4) on remote process succeeds on Win11 26100 */
    memset(nm, 0, sizeof nm);
    CHECK(nquery(pi.hProcess, GetModuleHandleW(NULL), 4, nm, sizeof nm, &rl) == 0 && rl == sizeof nm);
    /* MemoryRegionInformation (3) on remote allocation */
    struct { void *AllocationBase; ULONG AllocationProtect, RegionType; SIZE_T RegionSize, CommitSize; ULONG_PTR PartitionId, NodePreference; } mri = {};
    rl = 0;
    CHECK(nquery(pi.hProcess, base, 3, &mri, sizeof mri, &rl) == 0 && rl == sizeof mri &&
          mri.AllocationBase == base && mri.RegionSize == 0x2000 && mri.CommitSize == 0x2000 && mri.RegionType == 0);
    ULONG old = 0; void *pb = base; SIZE_T ps = 0x1000;
    CHECK(nprot(pi.hProcess, &pb, &ps, PAGE_NOACCESS, &old) == 0 && old == PAGE_READWRITE);
    CHECK(VirtualQueryEx(pi.hProcess, base, &m, sizeof m) == sizeof m && m.Protect == PAGE_NOACCESS);
    /* WriteProcessMemory does not write a PAGE_NOACCESS page (review 145 L1: /proc/<pid>/mem wrote through it) */
    DWORD v = 7;
    SetLastError(0xdead);
    CHECK(!WriteProcessMemory(pi.hProcess, base, &v, 4, &n) && GetLastError() == ERROR_NOACCESS);
    CHECK(WriteProcessMemory(pi.hProcess, (BYTE *)base + 0x1000, &v, 4, &n) && n == 4);   /* the read-write page */
    /* a handle without PROCESS_VM_WRITE cannot write, one without PROCESS_VM_READ cannot read */
    HANDLE ro = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pi.dwProcessId);
    CHECK(ro != NULL);
    SetLastError(0xdead);
    CHECK(!WriteProcessMemory(ro, (BYTE *)base + 0x1000, &v, 4, &n) && GetLastError() == ERROR_NOACCESS);
    v = 0; CHECK(ReadProcessMemory(ro, (BYTE *)base + 0x1000, &v, 4, &n) && v == 7);
    HANDLE wo = OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, pi.dwProcessId);
    SetLastError(0xdead);
    CHECK(!ReadProcessMemory(wo, (BYTE *)base + 0x1000, &v, 4, &n) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(WriteProcessMemory(wo, (BYTE *)base + 0x1000, &v, 4, &n));
    /* a write loop makes no round trip to the target per call (review 168 M2: the mem descriptor and the target's
     * answers are kept per process object while its VM generation stays), and a change of its VM is seen at once */
    {
        LARGE_INTEGER f, t0, t1; BOOL all = TRUE;
        /* the CPU time of a call here and in the target, the best of ten rounds: other programs on the machine do not
         * count, as they do in the time that passes. The target's part shows a round trip by itself: none, for any number of calls */
        double us = 1e9, target_us = 1e9, pass = 1e9;   /* pass: the time that passes, which also sees a wait */
        QueryPerformanceFrequency(&f);
        for (int r = 0; r < 10; r++) {
            ULONG64 me0, me1, it0, it1;
            QueryPerformanceCounter(&t0);
            unsigned long long tsc0 = __builtin_ia32_rdtsc();
            CHECK(QueryThreadCycleTime(GetCurrentThread(), &me0) && QueryProcessCycleTime(pi.hProcess, &it0));
            for (int i = 0; i < 1000; i++) all &= WriteProcessMemory(pi.hProcess, (BYTE *)base + 0x1000 + (i & 0xFF) * 4, &v, 4, &n);
            CHECK(QueryProcessCycleTime(pi.hProcess, &it1) && QueryThreadCycleTime(GetCurrentThread(), &me1));
            unsigned long long tsc1 = __builtin_ia32_rdtsc();
            QueryPerformanceCounter(&t1);
            double us_a_cycle = (double)(t1.QuadPart - t0.QuadPart) * 1e6 / (double)f.QuadPart / (double)(tsc1 - tsc0);
            double target = (double)(it1 - it0) * us_a_cycle / 1000, one = (double)(me1 - me0) * us_a_cycle / 1000 + target;
            if (one < us) us = one;
            if (target < target_us) target_us = target;
            double all_of_it = (double)(t1.QuadPart - t0.QuadPart) * 1e6 / (double)f.QuadPart / 1000;
            if (all_of_it < pass) pass = all_of_it;
        }
        /* the same in 500 short windows, of which some run without another program in between (load 36: 2.6 to 3.4 us). Not instead of
         * pass: the best of so many also finds the rare windows in which an answer from another thread came at once */
        double wall = 1e9;
        for (int w = 0; w < 500; w++) {
            QueryPerformanceCounter(&t0);
            for (int i = 0; i < 20; i++) all &= WriteProcessMemory(pi.hProcess, (BYTE *)base + 0x1000 + (i & 0xFF) * 4, &v, 4, &n);
            QueryPerformanceCounter(&t1);
            double u = (double)(t1.QuadPart - t0.QuadPart) * 1e6 / (double)f.QuadPart / 20;
            if (u < wall) wall = u;
        }
        CHECK(all);
        CHECK(us < 10);
        CHECK(pass < 10);
        CHECK(wall < 10);
        CHECK(target_us < 0.1);
        if (us >= 10 || pass >= 10 || wall >= 10 || target_us >= 0.1)
            printf("  WriteProcessMemory loop: %.1f us a call, %.2f of it in the target, %.1f us pass, %.1f in the best window\n", us, target_us, pass, wall);
        pb = (BYTE *)base + 0x1000; ps = 0x1000;
        CHECK(nprot(pi.hProcess, &pb, &ps, PAGE_NOACCESS, &old) == 0);
        SetLastError(0xdead);
        CHECK(!WriteProcessMemory(pi.hProcess, (BYTE *)base + 0x1000, &v, 4, &n) && GetLastError() == ERROR_NOACCESS);
        pb = (BYTE *)base + 0x1000; ps = 0x1000;
        CHECK(nprot(pi.hProcess, &pb, &ps, PAGE_READWRITE, &old) == 0 && old == PAGE_NOACCESS);
        CHECK(WriteProcessMemory(pi.hProcess, (BYTE *)base + 0x1000, &v, 4, &n) && n == 4);
    }
    /* failures: rights, handles */
    pb = base; ps = 0x1000;
    CHECK(nprot(ro, &pb, &ps, PAGE_READWRITE, &old) == (LONG)0xC0000022);   /* no PROCESS_VM_OPERATION */
    CHECK(nfree(ro, &pb, &ps, MEM_RELEASE) == (LONG)0xC0000022);
    void *b2 = NULL; SIZE_T s2 = 0x1000;
    CHECK(nalloc(ro, &b2, 0, &s2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) == (LONG)0xC0000022 && b2 == NULL);
    HANDLE lim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
    /* Win11 26100 (Sweep Pack 28 proc.qlim.vqe): MemoryBasicInformation needs only QUERY_LIMITED; no query right fails */
    CHECK(nquery(lim, base, 0, &m, sizeof m, &rl) == 0 && m.BaseAddress == base && rl == sizeof m);
    HANDLE syn = OpenProcess(SYNCHRONIZE, FALSE, pi.dwProcessId);
    CHECK(syn && nquery(syn, base, 0, &m, sizeof m, &rl) == (LONG)0xC0000022);
    CloseHandle(syn);
    CHECK(nquery((HANDLE)(ULONG_PTR)0x12340, base, 0, &m, sizeof m, &rl) == (LONG)0xC0000008);   /* STATUS_INVALID_HANDLE */
    CHECK(nalloc(pi.hThread, &b2, 0, &s2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) == (LONG)0xC0000024);   /* STATUS_OBJECT_TYPE_MISMATCH */
    /* placed below a limit (zero_bits) in the other process */
    b2 = NULL; s2 = 0x1000;
    CHECK(nalloc(pi.hProcess, &b2, sizeof(void *) == 8 ? 0x7FFFFFFF : 1, &s2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) == 0 && b2 && (ULONG_PTR)b2 < 0x80000000u && s2 == 0x1000);
    CHECK(nfree(pi.hProcess, &b2, &s2, MEM_RELEASE) == 0);
    CHECK(VirtualQueryEx(pi.hProcess, b2, &m, sizeof m) == sizeof m && m.State == MEM_FREE);
    pb = base; ps = 0;
    CHECK(nfree(pi.hProcess, &pb, &ps, MEM_RELEASE) == 0);
    CHECK(nfree(pi.hProcess, &pb, &ps, MEM_RELEASE) == (LONG)0xC00000A0);   /* STATUS_MEMORY_NOT_ALLOCATED */
    /* GetProcessHandleCount of a child (review 145 L5: ERROR_NOT_SUPPORTED) */
    DWORD hc = 0;
    CHECK(GetProcessHandleCount(pi.hProcess, &hc) && hc > 0);
    /* Win10/11: PROCESS_VM_OPERATION|PROCESS_VM_WRITE (wo) implies PROCESS_QUERY_LIMITED_INFORMATION;
     * use a SYNCHRONIZE-only handle to verify ERROR_ACCESS_DENIED when no query right is held. */
    HANDLE noq = OpenProcess(SYNCHRONIZE, FALSE, pi.dwProcessId);
    CHECK(noq != NULL);
    SetLastError(0xdead);
    CHECK(!GetProcessHandleCount(noq, &hc) && GetLastError() == ERROR_ACCESS_DENIED);   /* no query right */
    CloseHandle(noq);
    CloseHandle(ro); CloseHandle(wo); CloseHandle(lim);
    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 20000);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
}
/* the Ex calls between the 32- and the 64-bit runtime (review 145 F5: ERROR_NOT_SUPPORTED): other = process.exe of
 * the other architecture */
static void test_remote_vm_cross(const WCHAR *other)
{
    PROCESS_INFORMATION pi; MEMORY_BASIC_INFORMATION m; SIZE_T n; DWORD old = 0, code = 0;
    void *want = NULL;
    CHECK(spawn_with_free_addr(other, L"vmcross", &pi, &want));
    if (!want) return;
    CHECK(VirtualAllocEx(pi.hProcess, want, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) == want);
    CHECK(VirtualQueryEx(pi.hProcess, want, &m, sizeof m) == sizeof m && m.BaseAddress == want && m.RegionSize == 0x1000 &&
          m.State == MEM_COMMIT && m.Protect == PAGE_READWRITE && m.Type == MEM_PRIVATE);
    DWORD v = 0x5a5a4321;
    CHECK(WriteProcessMemory(pi.hProcess, want, &v, 4, &n) && n == 4);
    CHECK(VirtualProtectEx(pi.hProcess, want, 0x1000, PAGE_READONLY, &old) && old == PAGE_READWRITE);
    void *any = VirtualAllocEx(pi.hProcess, NULL, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(any != NULL && (ULONG_PTR)any < 0x100000000ull);   /* a 32-bit side can address it */
    CHECK(VirtualFreeEx(pi.hProcess, any, 0, MEM_RELEASE));
    CHECK(ResumeThread(pi.hThread) == 1);
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 80);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
}
/* the Ex memory functions on another process (Chromium's sandbox patches ntdll in its suspended targets and copies its
 * shared state there: VirtualAllocEx, VirtualProtectEx, WriteProcessMemory, ReadProcessMemory, VirtualQueryEx); the
 * handle table of our own process (its handle closer) */
static void test_remote_vm(void)
{
    PROCESS_INFORMATION pi; SIZE_T n = 0; DWORD old = 0;
    MEMORY_BASIC_INFORMATION m;
    void *want = NULL;
    CHECK(spawn_with_free_addr(NULL, L"vmread", &pi, &want));
    if (!want) return;
    /* bug: VirtualAllocEx/ProtectEx/QueryEx/FreeEx ignored the process handle and acted on the caller */
    void *a = VirtualAllocEx(pi.hProcess, want, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(a == want);
    CHECK(VirtualQuery(want, &m, sizeof m) == sizeof m && m.State == MEM_FREE);              /* not here */
    memset(&m, 0, sizeof m);
    CHECK(VirtualQueryEx(pi.hProcess, want, &m, sizeof m) == sizeof m);
    CHECK(m.BaseAddress == want && m.AllocationBase == want && m.RegionSize == 0x2000 && m.State == MEM_COMMIT &&
          m.Protect == PAGE_READWRITE && m.Type == MEM_PRIVATE);
    DWORD v = 0x11111111, r = 0;
    CHECK(WriteProcessMemory(pi.hProcess, want, &v, 4, &n) && n == 4);
    CHECK(ReadProcessMemory(pi.hProcess, want, &r, 4, &n) && n == 4 && r == v);
    CHECK(VirtualProtectEx(pi.hProcess, want, 0x1000, PAGE_READONLY, &old) && old == PAGE_READWRITE);
    CHECK(VirtualQueryEx(pi.hProcess, want, &m, sizeof m) == sizeof m && m.Protect == PAGE_READONLY && m.RegionSize == 0x1000);
    /* topic 179, as Windows (Wine's kernel32 virtual tests): a PAGE_READONLY page is not written (nothing written, the count
     * untouched); a PAGE_EXECUTE_READ one is, through its protection, which stays (the child checks the value);
     * NtWriteVirtualMemory writes neither (bug: both were written through their protection) */
    LONG (WINAPI *nwrite)(HANDLE, void *, const void *, SIZE_T, SIZE_T *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtWriteVirtualMemory");
    v = 0x5a5a1234; n = 0xdead; SetLastError(0xdeadbeef);
    CHECK(!WriteProcessMemory(pi.hProcess, want, &v, 4, &n) && GetLastError() == ERROR_NOACCESS && n == 0xdead);
    n = 0xdead;
    CHECK(nwrite(pi.hProcess, want, &v, 4, &n) == (LONG)0x8000000D /* STATUS_PARTIAL_COPY */ && n == 0);
    CHECK(VirtualProtectEx(pi.hProcess, want, 0x1000, PAGE_EXECUTE_READ, &old) && old == PAGE_READONLY);
    n = 0xdead;
    CHECK(nwrite(pi.hProcess, want, &v, 4, &n) == (LONG)0x8000000D && n == 0);
    CHECK(ReadProcessMemory(pi.hProcess, want, &r, 4, &n) && r == 0x11111111);
    CHECK(WriteProcessMemory(pi.hProcess, want, &v, 4, &n) && n == 4);
    CHECK(VirtualQueryEx(pi.hProcess, want, &m, sizeof m) == sizeof m && m.Protect == PAGE_EXECUTE_READ);
    /* a source that cannot be read to its end: ERROR_PARTIAL_COPY with 0 reported, as Windows checks the source first
     * (review 179 L1: the bytes before the fault were reported) */
    BYTE *src = VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD sold;
    CHECK(src && VirtualProtect(src + 0x1000, 0x1000, PAGE_NOACCESS, &sold));
    n = 0xdead; SetLastError(0xdeadbeef);
    CHECK(!WriteProcessMemory(pi.hProcess, (BYTE *)want + 0x1000, src + 0x800, 0x1000, &n) && GetLastError() == ERROR_PARTIAL_COPY && n == 0);
    n = 0xdead;
    CHECK(nwrite(pi.hProcess, (BYTE *)want + 0x1000, src + 0x800, 0x1000, &n) == (LONG)0x8000000D && n == 0);
    VirtualFree(src, 0, MEM_RELEASE);
    /* stopped as a whole (NtSuspendProcess; its broker cannot answer): a code patch works at once, as on Windows, and the
     * protection stays (review 168 P1: each write waited for the broker's timeout, then could not write PAGE_EXECUTE_READ) */
    LONG (WINAPI *nsuspend)(HANDLE) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSuspendProcess");
    LONG (WINAPI *nresume)(HANDLE) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtResumeProcess");
    CHECK(nsuspend(pi.hProcess) == 0);
    DWORD t0 = GetTickCount();
    v = 0x77777777; n = 0;
    CHECK(WriteProcessMemory(pi.hProcess, want, &v, 4, &n) && n == 4);
    CHECK(ReadProcessMemory(pi.hProcess, want, &r, 4, &n) && r == 0x77777777);
    v = 0x5a5a1234;
    CHECK(WriteProcessMemory(pi.hProcess, want, &v, 4, &n) && n == 4);
    CHECK(WriteProcessMemory(pi.hProcess, (BYTE *)want + 0x1000, &v, 4, &n) && n == 4);   /* the read-write page */
    n = 0xdead;
    CHECK(nwrite(pi.hProcess, want, &v, 4, &n) == (LONG)0x8000000D && n == 0);   /* no protection change */
    DWORD took = GetTickCount() - t0;
    CHECK(took < 1000);
    if (took >= 1000) printf("  writes to a stopped process took %lu ms\n", took);
    CHECK(nresume(pi.hProcess) == 0);
    CHECK(VirtualQueryEx(pi.hProcess, want, &m, sizeof m) == sizeof m && m.Protect == PAGE_EXECUTE_READ);
    CHECK(VirtualProtectEx(pi.hProcess, want, 0x1000, PAGE_READONLY, &old) && old == PAGE_EXECUTE_READ);
    /* the second page: given back */
    CHECK(VirtualFreeEx(pi.hProcess, (BYTE *)want + 0x1000, 0x1000, MEM_DECOMMIT));
    CHECK(VirtualQueryEx(pi.hProcess, (BYTE *)want + 0x1000, &m, sizeof m) == sizeof m && m.State == MEM_RESERVE);
#ifdef _WIN64
    /* an ntdll stub in the child patched as the sandbox does: copy-on-write, written, protection restored; ours untouched
     * (ntdll's system call stubs are at the same address in every process. Not in the 32-bit runtime: its Nt exports
     * are the runtime's code, where the system maps it in each process) */
    BYTE *nc = (BYTE *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtClose"), mine = nc[0], b = 0xCC;
    CHECK(VirtualProtectEx(pi.hProcess, nc, 1, PAGE_EXECUTE_WRITECOPY, &old) && (old == PAGE_EXECUTE_READ || old == PAGE_EXECUTE_WRITECOPY));
    CHECK(WriteProcessMemory(pi.hProcess, nc, &b, 1, &n) && n == 1);
    DWORD old2 = 0;
    CHECK(VirtualProtectEx(pi.hProcess, nc, 1, old, &old2));
    b = 0; CHECK(ReadProcessMemory(pi.hProcess, nc, &b, 1, &n) && b == 0xCC);
    CHECK(nc[0] == mine);
#endif
    /* failures: no process handle, a handle without PROCESS_VM_OPERATION / PROCESS_QUERY_INFORMATION, a thread handle */
    SetLastError(0xdead);
    CHECK(VirtualAllocEx(NULL, NULL, 0x1000, MEM_COMMIT, PAGE_READWRITE) == NULL && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdead);
    CHECK(VirtualAllocEx(pi.hThread, NULL, 0x1000, MEM_COMMIT, PAGE_READWRITE) == NULL && GetLastError() == ERROR_INVALID_HANDLE);
    HANDLE q = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
    CHECK(q != NULL);
    SetLastError(0xdead);
    CHECK(VirtualAllocEx(q, NULL, 0x1000, MEM_COMMIT, PAGE_READWRITE) == NULL && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0xdead);
    CHECK(!VirtualProtectEx(q, want, 0x1000, PAGE_READWRITE, &old) && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0xdead);
    CHECK(!VirtualFreeEx(q, want, 0, MEM_RELEASE) && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0xdead);
    CHECK(VirtualQueryEx(q, want, &m, sizeof m) == sizeof m);   /* Win11 26100: QUERY_LIMITED suffices */
    CloseHandle(q);
    HANDLE s = OpenProcess(SYNCHRONIZE, FALSE, pi.dwProcessId);
    CHECK(s != NULL);
    SetLastError(0xdead);
    CHECK(VirtualQueryEx(s, want, &m, sizeof m) == 0 && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(s);
    /* an address the child does not have: free fails as on Windows */
    void *unalloc = pick_free_vm_addr(pi.hProcess, 0x30000000u, 0x10000);
    CHECK(unalloc != NULL);
    SetLastError(0xdead);
    CHECK(!VirtualFreeEx(pi.hProcess, unalloc, 0, MEM_RELEASE) && GetLastError() == ERROR_INVALID_ADDRESS);
    /* the child sees the read-only page with our value and the patched stub */
    CHECK(ResumeThread(pi.hThread) == 1);
    DWORD code = 0;
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 77);
    if (code != 77) printf("  vmread child: %lu\n", code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    /* a process that did not create us, with PROCESS_VM_OPERATION (overlays and injectors open processes they did not
     * start; review 145 F3: only the creator was served); without the right, or at a lower integrity level: denied */
    void *pwant = pick_free_vm_addr(NULL, 0x30000000u, 0x10000);
    CHECK(pwant != NULL);
    WCHAR args[64]; swprintf(args, 64, L"vmparent %lu 0x%lx", GetCurrentProcessId(), (unsigned long)(ULONG_PTR)pwant);
    CHECK(spawn(args, 0, NULL, NULL, NULL, &pi));
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 78);
    if (code != 78) printf("  vmparent: %lu\n", code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    CHECK(VirtualQuery(pwant, &m, sizeof m) == sizeof m && m.State == MEM_COMMIT && m.Protect == PAGE_READWRITE);
    CHECK(VirtualFree(pwant, 0, MEM_RELEASE));
    {
        HANDLE pt, rt, lt; TOKEN_MANDATORY_LABEL l = { { NULL, SE_GROUP_INTEGRITY } };
        BYTE low[SECURITY_MAX_SID_SIZE]; DWORD ll = sizeof low;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &pt));
        CHECK(CreateRestrictedToken(pt, 0, 0, NULL, 0, NULL, 0, NULL, &rt));
        CHECK(CreateWellKnownSid(WinLowLabelSid, NULL, low, &ll));
        l.Label.Sid = low;
        CHECK(SetTokenInformation(rt, TokenIntegrityLevel, &l, sizeof l));
        CHECK(DuplicateTokenEx(rt, TOKEN_ALL_ACCESS, NULL, SecurityAnonymous, TokenPrimary, &lt));
        WCHAR cmd[MAX_PATH + 64]; swprintf(cmd, MAX_PATH + 64, L"\"%ls\" child vmparent %lu low", self, GetCurrentProcessId());
        STARTUPINFOW si = { sizeof si };
        CHECK(CreateProcessAsUserW(lt, NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
        CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 79);
        CHECK(VirtualQuery(pwant, &m, sizeof m) == sizeof m && m.State == MEM_FREE);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(lt); CloseHandle(rt); CloseHandle(pt);
    }
    test_remote_nt();

    /* ProcessHandleTable (58) and the handle count (bug: no handle table; the count was a constant 64 in ntdll) */
    LONG (WINAPI *nqip)(HANDLE, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
    DWORD c0 = 0, c1 = 0;
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &c0) && c0 > 0);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &c1) && c1 == c0 + 1);
    ULONG cnt = 0, rl = 0;
    CHECK(nqip(GetCurrentProcess(), 20, &cnt, sizeof cnt, &rl) == 0 && cnt == c1);
    static ULONG tab[70000];
    CHECK(nqip(GetCurrentProcess(), 58, tab, sizeof tab, &rl) == 0 && rl == c1 * 4);
    int found = 0;
    for (ULONG i = 0; i < rl / 4; i++) if (tab[i] == (ULONG)(ULONG_PTR)ev) found = 1;
    CHECK(found);
    rl = 0;
    CHECK(nqip(GetCurrentProcess(), 58, tab, 4, &rl) == 0 && rl == 4);   /* as many as fit (Win11 26100 state oracle) */
    CloseHandle(ev);
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &c1) && c1 == c0);
    SetLastError(0xdead);
    CHECK(!GetProcessHandleCount(GetCurrentProcess(), NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdead);
    CHECK(!GetProcessHandleCount((HANDLE)(ULONG_PTR)0x123456, &c1) && GetLastError() == ERROR_INVALID_HANDLE);
}

static void test_ntqip_other(void)
{
    typedef LONG (WINAPI *ntqip_t)(HANDLE, int, void *, ULONG, ULONG *);
    ntqip_t q = (ntqip_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
    PROCESS_INFORMATION cp;
    CHECK(q != NULL);
    /* the child runs from a copy under another name: its image is not ours */
    WCHAR other[MAX_PATH], cmd[MAX_PATH + 32];
    GetTempPathW(MAX_PATH, other); wcscat(other, L"tt_ntqip_child.exe");
    CHECK(CopyFileW(self, other, FALSE));
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" child sleep", other);
    STARTUPINFOW si = { sizeof si };
    if (!q || !CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &cp)) { CHECK(!"spawn sleep"); DeleteFileW(other); return; }
    check_child_peb(cp.hProcess, cmd, "a running child, right after CreateProcess");
    WCHAR img[MAX_PATH]; DWORD il = MAX_PATH;
    for (int i = 0; i < 500 && !QueryFullProcessImageNameW(cp.hProcess, 0, img, &il); i++) { il = MAX_PATH; Sleep(10); }   /* the child has started */
    typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
    union { US_ u; BYTE b[sizeof(US_) + MAX_PATH * 2 + 64]; } buf;
    ULONG ret = 0;
    CHECK(q(cp.hProcess, 43 /* ProcessImageFileNameWin32 */, &buf, sizeof buf, &ret) == 0);
    CHECK(buf.u.Buffer && buf.u.Length == wcslen(other) * 2 && !wcsncmp(buf.u.Buffer, other, buf.u.Length / 2) && ret == sizeof(US_) + buf.u.Length + 2);
    CHECK(q(cp.hProcess, 27 /* ProcessImageFileName: NT path */, &buf, sizeof buf, &ret) == 0);
    CHECK(buf.u.Buffer && buf.u.Length > 16 && !wcsncmp(buf.u.Buffer, L"\\Device\\", 8) &&
          !wcsncmp(buf.u.Buffer + buf.u.Length / 2 - (wcslen(other) - 2), other + 2, wcslen(other) - 2));
    CHECK(q(cp.hProcess, 43, &buf, sizeof(US_), &ret) == (LONG)0xC0000004 && ret == sizeof(US_) + wcslen(other) * 2 + 2);   /* too small: the size */
    /* Self and parent ProcessImageFileNameWin32 (43) / ProcessImageFileName (27), including non-Titania Linux parent */
    {
        struct { LONG Exit; void *Peb; ULONG_PTR Affinity; LONG Prio; ULONG_PTR Pid, Parent; } spbi;
        memset(&spbi, 0, sizeof spbi);
        CHECK(q(GetCurrentProcess(), 0, &spbi, sizeof spbi, NULL) == 0 && spbi.Pid == GetCurrentProcessId());
        CHECK(q(GetCurrentProcess(), 43, &buf, sizeof buf, &ret) == 0 && buf.u.Buffer && buf.u.Length > 4 && buf.u.Buffer[1] == L':');
        if (spbi.Parent) {
            HANDLE ph = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)spbi.Parent);
            if (ph) {
                LONG st43 = q(ph, 43, &buf, sizeof buf, &ret);
                /* Parent /proc/<pid>/exe is readable whenever same-user; returns Z:\... or C:\... instead of ACCESS_DENIED */
                if (st43 == 0) {
                    CHECK(buf.u.Buffer && buf.u.Length > 4 && buf.u.Buffer[1] == L':');
                    CHECK(q(ph, 27, &buf, sizeof buf, &ret) == 0 && buf.u.Buffer && !wcsncmp(buf.u.Buffer, L"\\Device\\", 8));
                }
                CloseHandle(ph);
            }
        }
    }
    struct { LONG Exit; void *Peb; ULONG_PTR Affinity; LONG Prio; ULONG_PTR Pid, Parent; } pbi;
    memset(&pbi, 0xCC, sizeof pbi);
    CHECK(q(cp.hProcess, 0, &pbi, sizeof pbi, NULL) == 0 && pbi.Pid == cp.dwProcessId && pbi.Parent == GetCurrentProcessId());
    memset(&pbi, 0xCC, sizeof pbi);
    CHECK(q(GetCurrentProcess(), 0, &pbi, sizeof pbi, NULL) == 0 && pbi.Pid == GetCurrentProcessId());   /* ours still ours */
    HANDLE me = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());   /* a real handle to ourselves */
    CHECK(me && q(me, 43, &buf, sizeof buf, NULL) == 0 && buf.u.Length == wcslen(self) * 2 && !wcsncmp(buf.u.Buffer, self, wcslen(self)));
    if (me) CloseHandle(me);
    CHECK(q((HANDLE)(ULONG_PTR)0x7ff4, 43, &buf, sizeof buf, NULL) == (LONG)0xC0000008);   /* not a handle */
    CHECK(q((HANDLE)(ULONG_PTR)0x7ff4, 0, &pbi, sizeof pbi, NULL) == (LONG)0xC0000008);
    CHECK(q(NULL, 43, &buf, sizeof buf, NULL) == (LONG)0xC0000008 && q(NULL, 0, &pbi, sizeof pbi, NULL) == (LONG)0xC0000008);
    /* review 102 F1: a handle of another type is STATUS_OBJECT_TYPE_MISMATCH */
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL), fh = CreateFileW(self, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(q(ev, 0, &pbi, sizeof pbi, NULL) == (LONG)0xC0000024 && q(ev, 43, &buf, sizeof buf, NULL) == (LONG)0xC0000024);
    CHECK(q(fh, 0, &pbi, sizeof pbi, NULL) == (LONG)0xC0000024 && q(fh, 27, &buf, sizeof buf, NULL) == (LONG)0xC0000024);
    HANDLE th = OpenThread(THREAD_QUERY_INFORMATION, FALSE, GetCurrentThreadId());   /* a thread of ours */
    CHECK(th && q(th, 0, &pbi, sizeof pbi, NULL) == (LONG)0xC0000024);
    if (th) CloseHandle(th);
    CloseHandle(fh);
    CloseHandle(ev);
    CHECK(q(ev, 0, &pbi, sizeof pbi, NULL) == (LONG)0xC0000008);   /* closed */
    /* review 102 F6: a running Titania process's PEB, readable through ReadProcessMemory (ProcessParameters != NULL) */
    memset(&pbi, 0xCC, sizeof pbi);
    CHECK(q(cp.hProcess, 0, &pbi, sizeof pbi, NULL) == 0 && pbi.Peb != NULL && pbi.Exit == STILL_ACTIVE);
    void *live_peb = pbi.Peb;
    void *pp = NULL; SIZE_T got = 0;
    CHECK(pbi.Peb && ReadProcessMemory(cp.hProcess, (BYTE *)pbi.Peb + (sizeof(void *) == 8 ? 0x20 : 0x10), &pp, sizeof pp, &got) && got == sizeof pp && pp);
    /* a process-list entry is named by its process's pid, pid namespace AND start time (bug: keyed by pid alone: after pid
     * reuse, as in a --unshare-pid sandbox's next run, a dead process's entry described the new process with that pid, and its
     * PEB address was read in the wrong process; review 110 R4: a process of another pid namespace with the same pid
     * overwrote or removed the entry). An entry with another start time is a dead process's: not used, and removed; one of
     * another namespace is neither used nor removed. */
    WCHAR ent[MAX_PATH], moved[MAX_PATH];
    int have = proclist_entry(linux_id(cp.dwProcessId), ent);
    CHECK(have);
    if (have) {
        WCHAR *dash = wcsrchr(ent, L'-');   /* ...\<pid>-<ns>-<start> */
        swprintf(moved, MAX_PATH, L"%.*ls-123456789abcd", (int)(dash - ent), ent);
        CHECK(MoveFileW(ent, moved));
        HANDLE sn = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);   /* the listing reclaims the dead identity's entry */
        if (sn != INVALID_HANDLE_VALUE) CloseHandle(sn);
        CHECK(GetFileAttributesW(moved) == INVALID_FILE_ATTRIBUTES);
        WCHAR *nsd = dash - 1; while (nsd > ent && *nsd != L'-') nsd--;   /* another namespace, same pid and start */
        swprintf(moved, MAX_PATH, L"%.*ls-1%ls", (int)(nsd - ent), ent, dash);
        HANDLE f2 = CreateFileW(moved, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL); DWORD put = 0;
        CHECK(f2 != INVALID_HANDLE_VALUE && WriteFile(f2, "image=C:\\x.exe\n", 15, &put, NULL));
        if (f2 != INVALID_HANDLE_VALUE) CloseHandle(f2);
        sn = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (sn != INVALID_HANDLE_VALUE) CloseHandle(sn);
        CHECK(GetFileAttributesW(moved) != INVALID_FILE_ATTRIBUTES);
        DeleteFileW(moved);
    }
    TerminateProcess(cp.hProcess, 3); WaitForSingleObject(cp.hProcess, 5000);
    /* review 102 F2: an exited process: its exit status, the parent it had. Its PebBaseAddress stays what it was (Windows
     * keeps EPROCESS->Peb until the object goes; review 121 F4, bug: an exited child said NULL), but the memory is gone */
    memset(&pbi, 0xCC, sizeof pbi);
    CHECK(q(cp.hProcess, 0, &pbi, sizeof pbi, NULL) == 0 && pbi.Exit == 3 && pbi.Pid == cp.dwProcessId && pbi.Parent == GetCurrentProcessId());
    CHECK(pbi.Peb == live_peb);
    if (pbi.Peb != live_peb) printf("  exited PEB %p, was %p\n", pbi.Peb, live_peb);
    pp = NULL; got = 0; SetLastError(0);
    CHECK(!ReadProcessMemory(cp.hProcess, live_peb, &pp, sizeof pp, &got) && got == 0);
    printf("  exited ReadProcessMemory error %lu\n", GetLastError());
    memset(&pbi, 0xCC, sizeof pbi);
    CHECK(q(GetCurrentProcess(), 0, &pbi, sizeof pbi, NULL) == 0 && pbi.Exit == STILL_ACTIVE);
    CloseHandle(cp.hThread); CloseHandle(cp.hProcess);
    /* a suspended child: the same, before ResumeThread */
    if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &cp)) {
        check_child_peb(cp.hProcess, cmd, "a suspended child");
        TerminateProcess(cp.hProcess, 3); WaitForSingleObject(cp.hProcess, 5000);
        CloseHandle(cp.hThread); CloseHandle(cp.hProcess);
    } else CHECK(!"spawn suspended");
    CHECK(DeleteFileW(other));
}

/* The thread handle CreateProcess returns is the child's primary thread (bug: it was the process object: waits on it
 * waited for the process, dwThreadId was the process id, and of the thread calls only ResumeThread worked). */
static void test_child_thread(void)
{
    LONG (WINAPI *nqit)(HANDLE, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationThread");
    LONG (WINAPI *nqip)(HANDLE, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
    PROCESS_INFORMATION pi; DWORD code = 0;
    /* its id is the id the child's primary thread has */
    CHECK(spawn(L"tid", 0, NULL, NULL, NULL, &pi));
    CHECK(pi.dwThreadId != 0 && pi.dwThreadId != pi.dwProcessId);
    CHECK(GetThreadId(pi.hThread) == pi.dwThreadId);
    CHECK(WaitForSingleObject(pi.hThread, 20000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == pi.dwThreadId);
    CHECK(GetExitCodeThread(pi.hThread, &code) && code == pi.dwThreadId);   /* the process code when it ends with the process */
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);

    /* the thread ends before the process: its handle is signalled then, with its own exit code */
    CHECK(spawn(L"ctmainexit", 0, NULL, NULL, NULL, &pi));
    CHECK(WaitForSingleObject(pi.hThread, 20000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeThread(pi.hThread, &code) && code == 17);
    CHECK(WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT);              /* the worker still runs */
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == STILL_ACTIVE);
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 21);
    CHECK(GetExitCodeThread(pi.hThread, &code) && code == 17);
    CHECK(ResumeThread(pi.hThread) == 0);                                    /* ended: as for a thread of ours */
    CHECK(SuspendThread(pi.hThread) == (DWORD)-1 && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);

    /* CREATE_SUSPENDED: the thread waits at RtlUserThreadStart with the entry point and the PEB */
    DeleteFileW(L"spawn_ct_touched");
    CHECK(spawn(L"touch spawn_ct_touched", CREATE_SUSPENDED, NULL, NULL, NULL, &pi));
    CHECK(GetThreadId(pi.hThread) == pi.dwThreadId && pi.dwThreadId != pi.dwProcessId);
    CHECK(WaitForSingleObject(pi.hThread, 0) == WAIT_TIMEOUT);
    CHECK(GetExitCodeThread(pi.hThread, &code) && code == STILL_ACTIVE);
    struct { LONG st; void *teb; ULONG_PTR pid, tid, aff; LONG pr, bpr; } tbi; ULONG rl = 0;
    memset(&tbi, 0xCC, sizeof tbi);
    CHECK(nqit(pi.hThread, 0, &tbi, sizeof tbi, &rl) == 0 && rl == sizeof tbi);
    CHECK(tbi.st == 0x103 && tbi.pid == pi.dwProcessId && tbi.tid == pi.dwThreadId && tbi.teb != NULL);
    CHECK(GetProcessIdOfThread(pi.hThread) == pi.dwProcessId);
    FILETIME ft[4]; CHECK(GetThreadTimes(pi.hThread, &ft[0], &ft[1], &ft[2], &ft[3]) && (ft[0].dwLowDateTime || ft[0].dwHighDateTime));
    /* NtQueryInformationProcess on a thread handle (bug: it answered for the calling process) */
    { BYTE pbi[64]; CHECK(nqip(pi.hThread, 0, pbi, sizeof(void *) * 6, &rl) == (LONG)0xC0000024); }   /* STATUS_OBJECT_TYPE_MISMATCH */
    CHECK(ResumeThread(pi.hProcess) == (DWORD)-1 && GetLastError() == ERROR_INVALID_HANDLE);   /* (it used to resume the child) */
    CONTEXT ctx; memset(&ctx, 0, sizeof ctx); ctx.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(pi.hThread, &ctx));
    BYTE *base = (BYTE *)GetModuleHandleW(NULL);
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + ((IMAGE_DOS_HEADER *)base)->e_lfanew);
    ULONG_PTR entry = (ULONG_PTR)(base + nt->OptionalHeader.AddressOfEntryPoint);   /* the same image, at the same base */
#ifdef _WIN64
    CHECK(ctx.Rcx == entry && ctx.Rdx != 0 && ctx.Rip != 0 && ctx.Rsp != 0 && (ctx.Rsp & 15) == 8);
    /* (Rip is the child's RtlUserThreadStart: not comparable with ours, the runtime is mapped at another address in
     * every process) */
    CHECK(ctx.Rip < (ULONG_PTR)base || ctx.Rip >= (ULONG_PTR)base + nt->OptionalHeader.SizeOfImage);
#else
    CHECK(ctx.Eax == entry && ctx.Ebx != 0 && ctx.Eip != 0 && ctx.Esp != 0);
#endif
    { DWORD s1 = SuspendThread(pi.hThread), r1 = ResumeThread(pi.hThread);   /* the start suspension counts */
      if (s1 != 1 || r1 != 2) printf("suspend %lu resume %lu (err %lu)\n", s1, r1, GetLastError());
      CHECK(s1 == 1 && r1 == 2); }
    /* another entry point: the program does not run, the replacement does */
#ifdef _WIN64
    ctx.Rcx = (ULONG_PTR)ct_alt_entry;
#else
    ctx.Eax = (ULONG_PTR)ct_alt_entry;
#endif
    ctx.ContextFlags = CONTEXT_INTEGER;
    CHECK(SetThreadContext(pi.hThread, &ctx));
    CONTEXT back; memset(&back, 0, sizeof back); back.ContextFlags = CONTEXT_FULL;
#ifdef _WIN64
    CHECK(GetThreadContext(pi.hThread, &back) && back.Rcx == (ULONG_PTR)ct_alt_entry && back.Rip == ctx.Rip);
#else
    CHECK(GetThreadContext(pi.hThread, &back) && back.Eax == (ULONG_PTR)ct_alt_entry && back.Eip == ctx.Eip);
#endif
    CHECK(ResumeThread(pi.hThread) == 1);
    CHECK(ResumeThread(pi.hThread) == 0);   /* bug: failed while the child, run by the first, was ending (its broker gone) */
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 61);
    CHECK(WaitForSingleObject(pi.hThread, 5000) == WAIT_OBJECT_0);
    CHECK(GetFileAttributesW(L"spawn_ct_touched") == INVALID_FILE_ATTRIBUTES);
    CloseHandle(pi.hProcess);   /* the thread handle is its own: it still works */
    CHECK(GetExitCodeThread(pi.hThread, &code) && code == 61);
    CloseHandle(pi.hThread);

    /* another instruction pointer */
    DeleteFileW(L"spawn_ct_touched");
    CHECK(spawn(L"touch spawn_ct_touched", CREATE_SUSPENDED, NULL, NULL, NULL, &pi));
    memset(&ctx, 0, sizeof ctx); ctx.ContextFlags = CONTEXT_CONTROL;
    CHECK(GetThreadContext(pi.hThread, &ctx));
#ifdef _WIN64
    ctx.Rip = (ULONG_PTR)ct_alt_rip;
#else
    ctx.Eip = (ULONG_PTR)ct_alt_rip;
#endif
    CHECK(SetThreadContext(pi.hThread, &ctx));
    CloseHandle(pi.hThread);   /* closing the thread handle resumes nothing */
    CHECK(ResumeThread(pi.hThread) == (DWORD)-1 && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(WaitForSingleObject(pi.hProcess, 300) == WAIT_TIMEOUT);
    TerminateProcess(pi.hProcess, 3);
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
    CloseHandle(pi.hProcess);
    CHECK(spawn(L"touch spawn_ct_touched", CREATE_SUSPENDED, NULL, NULL, NULL, &pi));
    memset(&ctx, 0, sizeof ctx); ctx.ContextFlags = CONTEXT_CONTROL;
    CHECK(GetThreadContext(pi.hThread, &ctx));
#ifdef _WIN64
    ctx.Rip = (ULONG_PTR)ct_alt_rip;
#else
    ctx.Eip = (ULONG_PTR)ct_alt_rip;
#endif
    CHECK(SetThreadContext(pi.hThread, &ctx));
    CHECK(ResumeThread(pi.hThread) == 1);
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 62);
    CHECK(GetFileAttributesW(L"spawn_ct_touched") == INVALID_FILE_ATTRIBUTES);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);

    /* TerminateThread before it ran: the process ends with that code */
    DeleteFileW(L"spawn_ct_touched");
    CHECK(spawn(L"touch spawn_ct_touched", CREATE_SUSPENDED, NULL, NULL, NULL, &pi));
    CHECK(TerminateThread(pi.hThread, 44));
    CHECK(WaitForSingleObject(pi.hThread, 20000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeThread(pi.hThread, &code) && code == 44);
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 44);
    CHECK(GetFileAttributesW(L"spawn_ct_touched") == INVALID_FILE_ATTRIBUTES);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);

    /* a running thread: SuspendThread stops it, its context can be read, ResumeThread lets it go on, TerminateThread
     * ends it (and with it the process: it was the only thread) */
    {
        WCHAR name[64]; swprintf(name, 64, L"Local\\tt_ct_spin_%lu", GetCurrentProcessId());
        HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, name);
        volatile LONG *cnt = m ? (volatile LONG *)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 4096) : NULL;
        CHECK(cnt != NULL);
        WCHAR args[96]; swprintf(args, 96, L"spin %ls", name);
        if (cnt && spawn(args, 0, NULL, NULL, NULL, &pi)) {
            for (int i = 0; i < 2000 && *cnt < 1000; i++) Sleep(5);
            CHECK(*cnt >= 1000);
            CHECK(SuspendThread(pi.hThread) == 0);
            LONG a = *cnt; Sleep(100);
            CHECK(*cnt == a);                                              /* stopped */
            CHECK(SuspendThread(pi.hThread) == 1);
            memset(&ctx, 0, sizeof ctx); ctx.ContextFlags = CONTEXT_FULL;
            CHECK(GetThreadContext(pi.hThread, &ctx));
#ifdef _WIN64
            CHECK(ctx.Rip != 0 && ctx.Rsp != 0);
#else
            CHECK(ctx.Eip != 0 && ctx.Esp != 0);
#endif
            CHECK(SetThreadContext(pi.hThread, &ctx));                     /* the same registers back */
            CHECK(ResumeThread(pi.hThread) == 2);
            Sleep(50); CHECK(*cnt == a);
            CHECK(ResumeThread(pi.hThread) == 1);
            for (int i = 0; i < 400 && *cnt == a; i++) Sleep(5);
            CHECK(*cnt != a);                                              /* runs again */
            CHECK(WaitForSingleObject(pi.hThread, 0) == WAIT_TIMEOUT);
            CHECK(TerminateThread(pi.hThread, 55));
            CHECK(WaitForSingleObject(pi.hThread, 20000) == WAIT_OBJECT_0);
            CHECK(GetExitCodeThread(pi.hThread, &code) && code == 55);
            CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
            CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 55);
            CHECK(TerminateThread(pi.hThread, 56));                        /* ended already: nothing changes */
            CHECK(GetExitCodeThread(pi.hThread, &code) && code == 55);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (cnt) UnmapViewOfFile((void *)cnt);
        if (m) CloseHandle(m);
    }

    /* process handles have the rights they were opened with (bug: a SYNCHRONIZE handle could query and terminate) */
    CHECK(spawn(L"sleep", 0, NULL, NULL, NULL, &pi));
    {
        HANDLE syn = OpenProcess(SYNCHRONIZE, FALSE, pi.dwProcessId), q = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pi.dwProcessId), d = NULL;
        BYTE pbi[64];
        CHECK(syn && q);
        SetLastError(0); CHECK(!GetExitCodeProcess(syn, &code) && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(nqip(syn, 0, pbi, sizeof(void *) * 6, &rl) == (LONG)0xC0000022);
        SetLastError(0); CHECK(!TerminateProcess(syn, 9) && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(GetExitCodeProcess(q, &code) && code == STILL_ACTIVE);              /* QUERY_INFORMATION brings the LIMITED right */
        CHECK(nqip(q, 0, pbi, sizeof(void *) * 6, &rl) == 0);
        SetLastError(0); CHECK(!TerminateProcess(q, 9) && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(DuplicateHandle(GetCurrentProcess(), pi.hProcess, GetCurrentProcess(), &d, SYNCHRONIZE, FALSE, 0));   /* fewer rights */
        SetLastError(0); CHECK(d && !GetExitCodeProcess(d, &code) && GetLastError() == ERROR_ACCESS_DENIED);
        if (d) CloseHandle(d);
        CHECK(DuplicateHandle(GetCurrentProcess(), q, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS));
        CHECK(d && GetExitCodeProcess(d, &code) && !TerminateProcess(d, 9));
        if (d) CloseHandle(d);
        HANDLE all = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pi.dwProcessId);
        CHECK(all && TerminateProcess(all, 9));
        CHECK(WaitForSingleObject(syn, 20000) == WAIT_OBJECT_0);
        if (all) CloseHandle(all);
        CloseHandle(syn); CloseHandle(q);
        BYTE x[64]; HANDLE closed = pi.hThread;
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        CHECK(nqip(closed, 0, x, sizeof(void *) * 6, &rl) == (LONG)0xC0000008);   /* STATUS_INVALID_HANDLE */
    }
    DeleteFileW(L"spawn_ct_touched");

    /* Review 106 R1: the broker takes thread calls only from the creator (bug: any process of the user could suspend,
     * redirect or end any Titania process's main thread) */
    {
        LONG (WINAPI *rt)(int, DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
        PROCESS_INFORMATION a, b; WCHAR args[64];
        CHECK(spawn(L"sleep", 0, NULL, NULL, NULL, &a));
        Sleep(300);                                                                 /* (it runs: its main thread exists) */
        LONG own = rt ? rt(30, linux_id(a.dwProcessId)) : -1;
        if (own) printf("the parent's thread call: %ld\n", own);
        CHECK(own == 0);                                                            /* the parent may */
        swprintf(args, 64, L"brokerprobe %lu", a.dwProcessId);
        CHECK(spawn(args, 0, NULL, NULL, NULL, &b));                               /* a sibling may not */
        CHECK(WaitForSingleObject(b.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(b.hProcess, &code) && code == ERROR_ACCESS_DENIED);
        CloseHandle(b.hThread); CloseHandle(b.hProcess);
        swprintf(args, 64, L"brokerprobe %lu", GetCurrentProcessId());              /* nor a child on its parent */
        CHECK(spawn(args, 0, NULL, NULL, NULL, &b));
        CHECK(WaitForSingleObject(b.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(b.hProcess, &code) && code == ERROR_ACCESS_DENIED);
        CloseHandle(b.hThread); CloseHandle(b.hProcess);
        /* R3: ResumeThread on a child that was not created suspended: 0 at once (it waited for the child's start) */
        LARGE_INTEGER f, t0, t1; QueryPerformanceFrequency(&f);
        SetEnvironmentVariableW(L"TT_TEST_START_DELAY_MS", L"1000");   /* the child holds its start 1 s (test hook) */
        CHECK(spawn(L"sleep", 0, NULL, NULL, NULL, &b));
        SetEnvironmentVariableW(L"TT_TEST_START_DELAY_MS", NULL);
        QueryPerformanceCounter(&t0); DWORD r = ResumeThread(b.hThread); QueryPerformanceCounter(&t1);
        double ms = (double)(t1.QuadPart - t0.QuadPart) * 1000 / f.QuadPart;
        CHECK(r == 0);
        if (ms > 200) printf("ResumeThread on a running child took %.1f ms\n", ms);
        CHECK(ms < 200);   /* (the old path waited for the child's start: 1 s here) */
        /* R5: GENERIC_EXECUTE brings PROCESS_TERMINATE; NtQueryObject shows the rights without internal bits;
         * DuplicateHandle of the current-process pseudo handle takes the rights asked for */
        HANDLE ge = OpenProcess(GENERIC_EXECUTE, FALSE, b.dwProcessId), lim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, b.dwProcessId);
        LONG (WINAPI *nqo)(HANDLE, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryObject");
        ULONG obi[14] = { 0 }; ULONG rl2 = 0;
        CHECK(lim && nqo(lim, 0, obi, sizeof obi, &rl2) == 0 && obi[1] == 0x101000);
        CHECK(ge && TerminateProcess(ge, 7));
        CHECK(WaitForSingleObject(b.hProcess, 20000) == WAIT_OBJECT_0);
        if (ge) CloseHandle(ge);
        if (lim) CloseHandle(lim);
        CloseHandle(b.hThread); CloseHandle(b.hProcess);
        HANDLE me = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &me, SYNCHRONIZE, FALSE, 0));
        SetLastError(0); CHECK(me && !GetExitCodeProcess(me, &code) && GetLastError() == ERROR_ACCESS_DENIED);
        if (me) CloseHandle(me);
        TerminateProcess(a.hProcess, 3); WaitForSingleObject(a.hProcess, 20000);
        CloseHandle(a.hThread); CloseHandle(a.hProcess);
    }
    /* R2: once the process wait returns, the primary thread has ended too (bug: GetExitCodeThread could still say
     * STILL_ACTIVE: the thread was signalled after the process) */
    {
        int bad = 0;
        for (int i = 0; i < 20; i++) {
            if (!spawn(L"tid", 0, NULL, NULL, NULL, &pi)) { bad++; continue; }
            WaitForSingleObject(pi.hProcess, 20000);
            if (!GetExitCodeThread(pi.hThread, &code) || code != pi.dwThreadId || WaitForSingleObject(pi.hThread, 0) != WAIT_OBJECT_0) bad++;   /* (the child returns its id: 259 is one too) */
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (bad) printf("%d of 20 primary threads still active after their process ended\n", bad);
        CHECK(bad == 0);
    }
}

/* B1: DuplicateHandle with a NULL target handle. Windows makes the duplicate and does not return it
 * (Wine's ntdll om.c: NtDuplicateObject(self, self, self, NULL, ...) == 0). Bug: the current-process
 * pseudo handle with DUPLICATE_CLOSE_SOURCE wrote the new handle through NULL (crash); without
 * DUPLICATE_CLOSE_SOURCE a NULL target failed with ERROR_INVALID_PARAMETER */
static void test_dup_null_target(void)
{
    HANDLE self_p = GetCurrentProcess();
    SetLastError(0xdead);
    CHECK(DuplicateHandle(self_p, self_p, self_p, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE));
    CHECK(DuplicateHandle(self_p, self_p, self_p, NULL, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE));
    CHECK(DuplicateHandle(self_p, self_p, self_p, NULL, PROCESS_ALL_ACCESS, FALSE, 0));
    CHECK(DuplicateHandle(self_p, GetCurrentThread(), self_p, NULL, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(GetCurrentProcessId() == GetProcessId(self_p));   /* the pseudo handle still works */
    /* a real handle, no flags: the source stays open */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD info = 0;
    CHECK(ev && DuplicateHandle(self_p, ev, self_p, NULL, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(GetHandleInformation(ev, &info));
    /* Win11 26100 (S144-OPEN-6 / S145-OPEN-1 + own-tests/table.tsv): same-process DUPLICATE_CLOSE_SOURCE
     * with lpTargetHandle == NULL replaces in place, keeping ev alive (only hTargetProcess == NULL closes it). */
    CHECK(DuplicateHandle(self_p, ev, self_p, NULL, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE));
    CHECK(GetHandleInformation(ev, &info));
    CHECK(CloseHandle(ev));
    /* no target process: only closing works; else ERROR_INVALID_PARAMETER (NtDuplicateObject's STATUS_INVALID_PARAMETER,
     * Win11 26100 Sweep 54 fuzz.xproc_ipc dup_invalid:2) */
    ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    SetLastError(0);
    CHECK(!DuplicateHandle(self_p, ev, NULL, NULL, 0, FALSE, DUPLICATE_SAME_ACCESS) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(GetHandleInformation(ev, &info));
    HANDLE out = (HANDLE)0x1234;
    SetLastError(0);
    CHECK(!DuplicateHandle(self_p, ev, NULL, &out, 0, FALSE, DUPLICATE_SAME_ACCESS) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(DuplicateHandle(self_p, ev, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE));
    CHECK(!GetHandleInformation(ev, &info));
    /* DUPLICATE_CLOSE_SOURCE closes the source even when the duplication fails (Windows; bug: it stayed open) */
    ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    SetLastError(0);
    CHECK(ev && !DuplicateHandle(self_p, ev, (HANDLE)0xdead0, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    CHECK(!GetHandleInformation(ev, &info) && GetLastError() == ERROR_INVALID_HANDLE);
    HANDLE ro = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL), w2 = (HANDLE)0x1234;
    CHECK(ro != INVALID_HANDLE_VALUE);
    SetLastError(0);
    CHECK(!DuplicateHandle(self_p, ro, self_p, &w2, GENERIC_WRITE, FALSE, DUPLICATE_CLOSE_SOURCE) && GetLastError() == ERROR_ACCESS_DENIED && !w2);
    CHECK(!GetHandleInformation(ro, &info));
    /* an invalid source still fails */
    SetLastError(0);
    CHECK(!DuplicateHandle(self_p, (HANDLE)0xdead0, self_p, NULL, 0, FALSE, DUPLICATE_SAME_ACCESS) && GetLastError() == ERROR_INVALID_HANDLE);
    /* into another process: made there, the value is not returned (bug: the pseudo handle wrote through NULL) */
    PROCESS_INFORMATION pi;
    CHECK(spawn(L"sleep", 0, NULL, NULL, NULL, &pi));
    CHECK(DuplicateHandle(self_p, self_p, pi.hProcess, NULL, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE));
    CHECK(DuplicateHandle(self_p, self_p, pi.hProcess, NULL, SYNCHRONIZE, FALSE, 0));
    ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(DuplicateHandle(self_p, ev, pi.hProcess, NULL, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE));
    CHECK(!GetHandleInformation(ev, &info));
    CHECK(WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT);
    TerminateProcess(pi.hProcess, 1);
    WaitForSingleObject(pi.hProcess, 20000);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
}

/* S1 (review): DuplicateHandle needs PROCESS_DUP_HANDLE on both process handles (Windows; Wine's server checks it in
 * dup_handle). Bug: any process handle would do, and the other process's handle broker served anyone. */
static void test_dup_access(void)
{
    HANDLE self_p = GetCurrentProcess(), ev = CreateEventW(NULL, TRUE, FALSE, NULL), d = (HANDLE)0x1234;
    PROCESS_INFORMATION pi;
    CHECK(spawn(L"sleep", 0, NULL, NULL, NULL, &pi));
    HANDLE q = OpenProcess(PROCESS_QUERY_INFORMATION | SYNCHRONIZE, FALSE, pi.dwProcessId);
    HANDLE dup = OpenProcess(PROCESS_DUP_HANDLE, FALSE, pi.dwProcessId);
    HANDLE me_q = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    HANDLE me_dup = OpenProcess(PROCESS_DUP_HANDLE, FALSE, GetCurrentProcessId());
    CHECK(q && dup && me_q && me_dup);
    /* into another process: the target handle lacks the right (Win11 26100: NtDuplicateObject leaves *dst untouched on STATUS_ACCESS_DENIED) */
    SetLastError(0xdead);
    CHECK(!DuplicateHandle(self_p, ev, q, &d, 0, FALSE, DUPLICATE_SAME_ACCESS) && GetLastError() == ERROR_ACCESS_DENIED && d == (HANDLE)0x1234);
    /* out of another process: the source handle lacks it (nothing is closed there or here; *dst untouched) */
    d = (HANDLE)0x1234; SetLastError(0xdead);
    CHECK(!DuplicateHandle(q, (HANDLE)(ULONG_PTR)4, self_p, &d, 0, FALSE, DUPLICATE_SAME_ACCESS) && GetLastError() == ERROR_ACCESS_DENIED && d == (HANDLE)0x1234);
    /* a real handle to ourselves without the right fails too, with one it works */
    SetLastError(0xdead);
    CHECK(!DuplicateHandle(me_q, ev, self_p, &d, 0, FALSE, DUPLICATE_SAME_ACCESS) && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0xdead);
    CHECK(!DuplicateHandle(self_p, ev, me_q, &d, 0, FALSE, DUPLICATE_SAME_ACCESS) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(DuplicateHandle(me_dup, ev, me_dup, &d, 0, FALSE, DUPLICATE_SAME_ACCESS) && d && d != ev);
    if (d) CloseHandle(d);
    /* NtDuplicateObject says STATUS_ACCESS_DENIED */
    LONG (WINAPI *pNtDup)(HANDLE, HANDLE, HANDLE, HANDLE *, ACCESS_MASK, ULONG, ULONG) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtDuplicateObject");
    CHECK(pNtDup && pNtDup(self_p, ev, q, &d, 0, 0, DUPLICATE_SAME_ACCESS) == (LONG)0xC0000022);
    /* without the right on the target, DUPLICATE_CLOSE_SOURCE still closes ours (Wine's server: "close the handle no
     * matter what happened") */
    HANDLE ev2 = CreateEventW(NULL, TRUE, FALSE, NULL); DWORD fl;
    CHECK(!DuplicateHandle(self_p, ev2, q, &d, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(!GetHandleInformation(ev2, &fl));
    /* with PROCESS_DUP_HANDLE: there and back (the child's broker accepts us: we run the Titania runtime) */
    HANDLE there = NULL, back = NULL;
    CHECK(DuplicateHandle(self_p, ev, dup, &there, 0, FALSE, DUPLICATE_SAME_ACCESS) && there);
    CHECK(DuplicateHandle(dup, there, self_p, &back, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE) && back);
    CHECK(SetEvent(back) && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);   /* the same event */
    if (back) CloseHandle(back);
    CloseHandle(q); CloseHandle(dup); CloseHandle(me_q); CloseHandle(me_dup); CloseHandle(ev);
    TerminateProcess(pi.hProcess, 1);
    WaitForSingleObject(pi.hProcess, 20000);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
}

/* S1 (review): the handle broker serves Titania processes only. tests/run_tests.sh runs this with
 * hbroker_intruder (a plain Linux program of the same user): we hold an event and a section with a secret, say
 * their values, and the intruder asks our broker for the section (GET, closing it), plants a file (PUT) and closes
 * the event (CLOSE). Afterwards both handles are still ours and no handle was added. */
static int count_handles(void)
{
    int n = 0; DWORD fl;
    for (ULONG_PTR h = 4; h < 0x10000; h += 4) if (GetHandleInformation((HANDLE)h, &fl)) n++;
    return n;
}

/* review 141 R1 (run_tests.sh, with hbhold): fetch hbhold's section through its handle broker and read the secret.
 * The runtimes run with test hooks: ours sends the request 100 ms after connecting, hbhold's listener sleeps 300 ms
 * between accept and its check. Bug: the listener asked for the sender's credentials only after accept, so a request
 * sent in between (the listener preempted under load) came without them and was refused (ERROR_BROKEN_PIPE). */
static int hb_fetch(DWORD pid, ULONG_PTR section)
{
    HANDLE p = OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid), sec = NULL;
    CHECK(p != NULL);
    SetLastError(0xdeadbeef);
    BOOL ok = p && DuplicateHandle(p, (HANDLE)section, GetCurrentProcess(), &sec, 0, FALSE, DUPLICATE_SAME_ACCESS);
    if (!ok) printf("DuplicateHandle: %lu\n", GetLastError());
    CHECK(ok && sec);
    char *v = sec ? MapViewOfFile(sec, FILE_MAP_READ, 0, 0, 0) : NULL;
    CHECK(v && !strcmp(v, "secret"));
    if (v) UnmapViewOfFile(v);
    if (sec) CloseHandle(sec);
    if (p) CloseHandle(p);
    printf(fails ? "PROCESS HBFETCH FAIL\n" : "PROCESS HBFETCH OK\n");
    return fails;
}

static int hb_hold(void)
{
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
    char *v = sec ? MapViewOfFile(sec, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    CHECK(ev && v);
    if (v) strcpy(v, "secret");
    int before = count_handles();
    FILE *f = fopen("hbhold.tmp", "w");
    CHECK(f != NULL);
    if (f) { fprintf(f, "%lu %lu %lu\n", linux_id(GetCurrentProcessId()), (unsigned long)(ULONG_PTR)sec, (unsigned long)(ULONG_PTR)ev); fclose(f); }
    CHECK(MoveFileExA("hbhold.tmp", "hbhold.txt", MOVEFILE_REPLACE_EXISTING));
    int i;
    for (i = 0; i < 1200 && GetFileAttributesA("hbhold.done") == INVALID_FILE_ATTRIBUTES; i++) Sleep(50);
    CHECK(i < 1200);
    DWORD fl;
    CHECK(GetHandleInformation(ev, &fl) && GetHandleInformation(sec, &fl));   /* not closed by the intruder */
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT);
    CHECK(count_handles() == before);   /* nothing planted */
    DeleteFileA("hbhold.txt"); DeleteFileA("hbhold.done");
    printf(fails ? "PROCESS HBHOLD FAIL\n" : "PROCESS HBHOLD OK\n");
    return fails;
}

/* review 231 L3: an unresolved import is logged once per process, not at every load of its module (run_tests.sh counts
 * the lines: one, then "more unresolved imports, already logged" for each reload) */
static int stub_reload(void)
{
    for (int i = 0; i < 3; i++) {
        HMODULE m = LoadLibraryW(L"stubpage_dll.dll");
        CHECK(m != NULL);
        if (m) CHECK(FreeLibrary(m));
        CHECK(GetModuleHandleW(L"stubpage_dll.dll") == NULL);   /* really unloaded: the next load binds again */
    }
    if (!fails) printf("PROCESS STUBRELOAD OK\n");
    return fails;
}

/* S2 (review): unimplemented-import stubs live in memory that is never writable and executable at once (bug: one
 * RWX pool). stubpage_dll.dll imports kernel32!TtNoSuchExportS2; its stub must sit in an r-x mapping, no Titania
 * stub mapping may be writable (review 141 L4: nor a writable alias of it), and the stub still works (0, ERROR_CALL_NOT_IMPLEMENTED; without TITANIA_STRICT). */
static int stub_page(void)
{
    HMODULE m = LoadLibraryW(L"stubpage_dll.dll");
    CHECK(m != NULL);
    void *(*addr)(void) = m ? (void *)GetProcAddress(m, "stub_addr") : NULL;
    DWORD (*call)(void) = m ? (void *)GetProcAddress(m, "call_stub") : NULL;
    CHECK(addr && call);
    if (!addr || !call) { printf("PROCESS STUBPAGE FAIL\n"); return 1; }
    ULONG_PTR stub = (ULONG_PTR)addr();
    CHECK(stub != 0);
    FILE *f = fopen("Z:\\proc\\self\\maps", "r");
    CHECK(f != NULL);
    char line[512]; int found = 0, stub_maps = 0, wx = 0;   /* stub_maps: the memfd pool (none: a page per stub) */
    while (f && fgets(line, sizeof line, f)) {
        unsigned long long lo, hi; char perms[8];
        if (sscanf(line, "%llx-%llx %7s", &lo, &hi, perms) != 3) continue;
        if (strstr(line, "titania-stubs")) { stub_maps++; if (perms[1] == 'w') wx++; }   /* L4: no writable view stays either */
        if (stub >= lo && stub < hi) {
            found = 1;
            if (perms[1] == 'w' || perms[2] != 'x') printf("stub %p in %s", (void *)stub, line);
            CHECK(perms[0] == 'r' && perms[1] != 'w' && perms[2] == 'x');
        }
    }
    if (f) fclose(f);
    CHECK(found);
    CHECK(!wx);
    SetLastError(0);
    CHECK(call() == 0 && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED);
#ifndef _WIN64
    /* review 141 M3: a decorated stdcall name pops its arguments */
    DWORD (*call_std)(void) = (void *)GetProcAddress(m, "call_stdcall_stub");
    CHECK(call_std != NULL);
    SetLastError(0);
    if (call_std) CHECK(call_std() == 0 && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED);
#endif
    /* audit 5.1: a stub fails like its function (stubpage_dll.c stub_kinds) */
    int (*kinds)(void) = (void *)GetProcAddress(m, "stub_kinds");
    CHECK(kinds != NULL);
    if (kinds) CHECK(kinds() == 0);
    printf(fails ? "PROCESS STUBPAGE FAIL\n" : "PROCESS STUBPAGE OK\n");
    return fails;
}

/* review 141 M1: a 64-bit runtime outside the standard layout (run_tests.sh: a copy elsewhere, TITANIA32 set) starts a
 * 32-bit program suspended, resumes it (its handle broker serves our HB_THREAD) and duplicates a handle into it. Bug:
 * the 32-bit runtime did not know where the 64-bit one was and its broker refused its own parent. exe32: the 32-bit
 * process.exe (Windows path). */
static int xarch(const WCHAR *exe32)
{
    WCHAR cmd[1024]; swprintf(cmd, 1024, L"\"%ls\" child sleep", exe32);
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
    CHECK(ok);
    if (!ok) { printf("PROCESS XARCH FAIL\n"); return 1; }
    CHECK(ResumeThread(pi.hThread) == 1);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL), d = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), ev, pi.hProcess, &d, 0, FALSE, DUPLICATE_SAME_ACCESS) && d);
    CHECK(WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT);
    TerminateProcess(pi.hProcess, 1);
    WaitForSingleObject(pi.hProcess, 20000);
    CloseHandle(ev); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    printf(fails ? "PROCESS XARCH FAIL\n" : "PROCESS XARCH OK\n");
    return fails;
}

/* "noenv": Titania's TITANIA_* settings and the host-only variables never reach a program's environment block (bug: tt_init_environment
 * copied the whole host environment, TITANIA_PREFIX, TITANIA_DLL_PATH, ... included); the runner starts this
 * mode without TITANIA_TEST_ENV and with TITANIA_PREFIX set. "noenv child": the same in a CreateProcess child,
 * which must still run (the child's runtime takes its settings from the Linux environment it inherits). */
static int no_titania_env(int child)
{
    WCHAR *env = GetEnvironmentStringsW();
    int hits = 0;
    for (WCHAR *p = env; p && *p; p += wcslen(p) + 1) if (!_wcsnicmp(p, L"TITANIA", 7)) { printf("  env: %ls\n", p); hits++; }
    FreeEnvironmentStringsW(env);
    CHECK(hits == 0);
    char v[MAX_PATH];
    SetLastError(0xdeadbeef);
    CHECK(!GetEnvironmentVariableA("TITANIA_PREFIX", v, sizeof v) && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
    CHECK(GetEnvironmentVariableA("SystemRoot", v, sizeof v) && GetEnvironmentVariableA("USERPROFILE", v, sizeof v));
    /* host-only variables stay out of the block (audit 7.1: HOME=/home/user made Python, Git, Node build
     * "\home\user\..." paths; PWD disagreed with GetCurrentDirectory); the runner sets each of them */
    static const char *const hidden[] = { "TMPDIR", "PWD", "OLDPWD", "SHLVL", "SHELL", "USER", "LOGNAME", "LD_LIBRARY_PATH",
                                          "XDG_TT_TEST", "DBUS_TT_TEST", "WAYLAND_TT_TEST", "QT_QPA_PLATFORM", "VK_TT_TEST",
                                          "SSH_AUTH_SOCK", "KDE_FULL_SESSION", "XCURSOR_SIZE", "DISPLAY", "XDG_RUNTIME_DIR",
                                          "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS",
                                          /* Linux-only driver choices (a Windows SDL fails SDL_Init with "wayland") */
                                          "SDL_VIDEODRIVER", "SDL_AUDIODRIVER", "GDK_BACKEND", "INVOCATION_ID", "GTK_MODULES",
                                          /* the runtime's own host defaults (set by main, not the runner) */
                                          "RES_OPTIONS", "allow_glsl_extension_directive_midshader" };
    for (size_t i = 0; i < sizeof hidden / sizeof *hidden; i++) {   /* OLDPWD is set empty */
        SetLastError(0xdeadbeef);
        DWORD r = GetEnvironmentVariableA(hidden[i], v, sizeof v);
        if (r) printf("  host variable %s=%s visible\n", hidden[i], v);
        CHECK(!r && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
    }
    /* kept: Windows-side consumers' settings, and names that only look alike */
    static const char *const kept[][2] = { { "DXVK_TT_TEST", "1" }, { "VKD3D_TT_TEST", "2" }, { "PROTON_TT_TEST", "3" },
                                           { "SteamGameId", "480" }, { "TERM", "xterm" }, { "LANG", "C.UTF-8" },
                                           { "HOMEDRIVE_TT", "4" }, { "LD", "5" }, { "XDG", "6" }, { "__GL_TT_TEST", "7" },
                                           { "VKX_TT", "8" }, { "MANGOHUD", "0" }, { "SDL_GAMECONTROLLERCONFIG", "tt" },
                                           { "SDL_AUDIO_DRIVER", "pulseaudio,wasapi" }, { "HOMEDRIVE", "C:" },
                                           /* TITANIA_WINENV_<NAME>: a filtered name on purpose */
                                           { "QT_SCALE_FACTOR", "2" } };
    for (size_t i = 0; i < sizeof kept / sizeof *kept; i++) {
        DWORD r = GetEnvironmentVariableA(kept[i][0], v, sizeof v);
        if (r != strlen(kept[i][1]) || strcmp(v, kept[i][1])) printf("  %s missing (%lu)\n", kept[i][0], (unsigned long)r);
        CHECK(r == strlen(kept[i][1]) && !strcmp(v, kept[i][1]));
    }
    /* a host-only name the program sets itself is its own, and goes to its children */
    /* HOMEDRIVE + HOMEPATH name the profile, as on Windows */
    char prof[MAX_PATH], hp[MAX_PATH];
    CHECK(GetEnvironmentVariableA("USERPROFILE", prof, sizeof prof) && GetEnvironmentVariableA("HOMEPATH", hp, sizeof hp) &&
          !_stricmp(prof + 2, hp) && !strncmp(hp, "\\users\\", 7));
    /* TITANIA_WINENV_HOME=C:/home gives the program HOME (the child: what its parent passes) */
    if (!child) CHECK(GetEnvironmentVariableA("HOME", v, sizeof v) == 7 && !strcmp(v, "C:/home"));
    if (!child) CHECK(SetEnvironmentVariableA("HOME", "C:\\mine") && GetEnvironmentVariableA("HOME", v, sizeof v) == 7 && !strcmp(v, "C:\\mine"));
    else CHECK(GetEnvironmentVariableA("HOME", v, sizeof v) == 7 && !strcmp(v, "C:\\mine"));
    /* a variable the program sets itself is its own: kept, and passed on */
    CHECK(SetEnvironmentVariableA("TITANIA_MINE", "1"));
    CHECK(GetEnvironmentVariableA("TITANIA_MINE", v, sizeof v) == 1);
    SetEnvironmentVariableA("TITANIA_MINE", NULL);
    if (!child) {
        WCHAR self[MAX_PATH], cmd[MAX_PATH + 32];
        GetModuleFileNameW(NULL, self, MAX_PATH);
        swprintf(cmd, MAX_PATH + 32, L"\"%ls\" noenv child", self);
        STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
        DWORD code = 99;
        CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
        if (pi.hProcess) {
            WaitForSingleObject(pi.hProcess, 20000);
            GetExitCodeProcess(pi.hProcess, &code);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        CHECK(code == 0);
        printf(fails ? "PROCESS NOENV FAIL\n" : "PROCESS NOENV OK\n");
    }
    return fails;
}

/* "exittrace": what TITANIA_DEBUG=1 TITANIA_RELAY=1 report when a protector ends the process quietly (topic 258): it
 * resolves kernel32 by walking the export directory (no GetProcAddress, so the relay saw none of its calls), asks for
 * an environment variable, looks at a builtin function's address, and ends with TerminateProcess(-1, 0). A second
 * thread made calls of its own before. The runner checks the log lines; the exit code is the 0 it passes. */
static void *walk_export(HMODULE m, const char *name)
{
    BYTE *b = (BYTE *)m;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->Size) return NULL;
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + dd->VirtualAddress);
    DWORD *names = (DWORD *)(b + ed->AddressOfNames), *funcs = (DWORD *)(b + ed->AddressOfFunctions);
    WORD *ords = (WORD *)(b + ed->AddressOfNameOrdinals);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {   /* compared by hand, as a protector does (no relayed strcmp) */
        const char *n = (const char *)(b + names[i]), *w = name;
        while (*n && *n == *w) { n++; w++; }
        if (*n == *w) return b + funcs[ords[i]];
    }
    return NULL;
}
static DWORD WINAPI exittrace_thread(void *arg) { (void)arg; Sleep(1); GetVersion(); return 0; }
/* damage (review 258 M3): before ending, the program zeroes its own PE header and makes it PAGE_NOACCESS, as protectors do;
 * the trace read the live headers of every module on the stack and crashed */
static __attribute__((noinline)) int exit_trace(int damage)
{
    HMODULE k = GetModuleHandleA("kernel32.dll");
    typedef DWORD (WINAPI *gev_t)(const char *, char *, DWORD);
    typedef BOOL (WINAPI *tp_t)(HANDLE, UINT);
    gev_t gev = (gev_t)walk_export(k, "GetEnvironmentVariableA");
    tp_t tp = (tp_t)walk_export(k, "TerminateProcess");
    if (!gev || !tp) { printf("EXITTRACE FAIL: no export directory\n"); return 1; }
    HANDLE t = CreateThread(NULL, 0, exittrace_thread, NULL, 0, NULL);
    WaitForSingleObject(t, INFINITE);
    /* 6000 hot CRT calls (more than the 4096-slot relay ring) must not evict the thread's Sleep/GetVersion: they are
     * not recorded (BO4: CRT worker threads wiped the guard thread's history) */
    void *(*volatile m)(size_t) = malloc;
    void (*volatile f)(void *) = free;
    for (int i = 0; i < 3000; i++) f(m(16));
    CloseHandle(t);
    char v[16];
    gev("TT_EXITTRACE_PROBE", v, sizeof v);
    MEMORY_BASIC_INFORMATION mbi;
    BYTE *gso = (BYTE *)GetProcAddress(GetModuleHandleA("gdi32.dll") ? GetModuleHandleA("gdi32.dll") : LoadLibraryA("gdi32.dll"), "GetStockObject");
    void *probe = gso;
#ifdef _WIN64
    if (gso && gso[24] == 0xE8) {
        INT32 rel = 0, d1 = 0, d2 = 0;
        memcpy(&rel, gso + 25, 4);
        BYTE *dp = gso + 29 + rel;
        if (dp[0] == 0x41 && dp[1] == 0x5B && dp[2] == 0x4C && dp[3] == 0x8D && dp[4] == 0x15 &&
            dp[16] == 0x4C && dp[17] == 0x8D && dp[18] == 0x15) {
            memcpy(&d1, dp + 5, 4);
            memcpy(&d2, dp + 19, 4);
            BYTE *origin = dp + 9 + d1;
            BYTE *tbl = dp + 23 + d2;
            UINT64 diff = (UINT64)(gso + 29 - origin);
            if ((diff & 31) == 0) memcpy(&probe, tbl + (diff >> 2), sizeof probe);
        }
        if (dp[0] == 0x66 && dp[1] == 0x90 && dp[2] == 0x4C && dp[3] == 0x8D && dp[4] == 0x15 &&
            dp[16] == 0x4C && dp[17] == 0x8D && dp[18] == 0x15) {   /* src/util/x64_thunk.h */
            memcpy(&d1, dp + 5, 4);
            memcpy(&d2, dp + 19, 4);
            UINT64 diff = (UINT64)(gso + 29 - (dp + 9 + d1));
            if ((diff & 31) == 0) memcpy(&probe, dp + 23 + d2 + (diff >> 2), sizeof probe);
        }
    } else if (gso && gso[24] == 0xFF && gso[25] == 0x25) {
        INT32 disp = 0; memcpy(&disp, gso + 26, 4);
        memcpy(&probe, gso + 30 + disp, sizeof probe);
    }
#else
    if (gso && gso[14] == 0xFF && gso[15] == 0x25) {
        BYTE *slot = NULL; memcpy(&slot, gso + 16, 4);
        if (slot) memcpy(&probe, slot, sizeof probe);
    }
#endif
    if (gso && gso != probe) VirtualQuery(gso, &mbi, sizeof mbi);
    VirtualQuery(probe, &mbi, sizeof mbi);
    /* Topic 383 H1: VirtualQuery on a reprotected builtin PE thunk under TITANIA_DEBUG=1 must not
     * fault on PAGE_NOACCESS or consume PAGE_GUARD. */
    if (gso && !damage) {
        DWORD oldp = 0, tmp = 0;
        if (!VirtualProtect(gso, 1, PAGE_NOACCESS, &oldp)) { printf("EXITTRACE FAIL: VP NOACCESS %lu\n", GetLastError()); return 1; }
        memset(&mbi, 0, sizeof mbi);
        if (!VirtualQuery(gso, &mbi, sizeof mbi) || mbi.Protect != PAGE_NOACCESS) {
            VirtualProtect(gso, 1, oldp, &tmp);
            printf("EXITTRACE FAIL: VQ NOACCESS prot=%#lx\n", (unsigned long)mbi.Protect); return 1;
        }
        if (!VirtualProtect(gso, 1, PAGE_EXECUTE_READ | PAGE_GUARD, &tmp)) {
            VirtualProtect(gso, 1, oldp, &tmp);
            printf("EXITTRACE FAIL: VP GUARD %lu\n", GetLastError()); return 1;
        }
        memset(&mbi, 0, sizeof mbi);
        if (!VirtualQuery(gso, &mbi, sizeof mbi) || mbi.Protect != (PAGE_EXECUTE_READ | PAGE_GUARD)) {
            VirtualProtect(gso, 1, oldp, &tmp);
            printf("EXITTRACE FAIL: VQ GUARD prot=%#lx\n", (unsigned long)mbi.Protect); return 1;
        }
        VirtualProtect(gso, 1, oldp, &tmp);
    }
    if (damage) {
        BYTE *hdr = (BYTE *)GetModuleHandleA(NULL);
        DWORD old;
        if (!VirtualProtect(hdr, 0x1000, PAGE_READWRITE, &old)) { printf("EXITTRACE FAIL: VirtualProtect %lu\n", GetLastError()); return 1; }
        memset(hdr, 0, 0x1000);
        ((IMAGE_DOS_HEADER *)hdr)->e_lfanew = 0x7FFFFFF0;   /* far outside the image */
        if (!VirtualProtect(hdr, 0x1000, PAGE_NOACCESS, &old)) { printf("EXITTRACE FAIL: PAGE_NOACCESS %lu\n", GetLastError()); return 1; }
    }
    printf("EXITTRACE %s%s\n", sizeof(void *) == 8 ? "x64" : "i386", damage ? " noheader" : "");
    fflush(stdout);
    tp((HANDLE)(LONG_PTR)-1, 0);
    printf("EXITTRACE FAIL: still running\n");
    return 1;
}

/* ---- NtCreateUserProcess / ZwCreateUserProcess (src/spawn.cpp) ---- */
static void test_nt_create_user_process(void)
{
    typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_UP;
    typedef struct {
        ULONG MaximumLength, Length, Flags, DebugFlags;
        HANDLE ConsoleHandle; ULONG ConsoleFlags;
        HANDLE StandardInput, StandardOutput, StandardError;
        US_UP CurDirDosPath; HANDLE CurDirHandle;
        US_UP DllPath, ImagePathName, CommandLine;
        PVOID Environment;
        ULONG StartingX, StartingY, CountX, CountY, CountCharsX, CountCharsY, FillAttribute, WindowFlags, ShowWindowFlags;
        US_UP WindowTitle, DesktopInfo, ShellInfo, RuntimeData;
    } RUPP_UP;
    typedef struct {
        SIZE_T Size;
        ULONG State;
        union {
            struct { ULONG InitFlags; ACCESS_MASK AdditionalFileAccess; } InitState;
            struct { HANDLE FileHandle; } FailSection;
            struct { USHORT DllCharacteristics; } ExeFormat;
            struct { HANDLE IFEOKey; } ExeName;
            struct {
                ULONG OutputFlags;
                HANDLE FileHandle;
                HANDLE SectionHandle;
                ULONGLONG UserProcessParametersNative;
                ULONG UserProcessParametersWow64;
                ULONG CurrentParameterFlags;
                ULONGLONG PebAddressNative;
                ULONG PebAddressWow64;
                ULONGLONG ManifestAddress;
                ULONG ManifestSize;
            } SuccessState;
        };
    } PS_CI_UP;
    typedef struct { ULONG_PTR Attribute; SIZE_T Size; union { ULONG_PTR Value; void *ValuePtr; }; SIZE_T *ReturnLength; } PS_ATTR_UP;
    typedef struct { SIZE_T TotalLength; PS_ATTR_UP Attributes[8]; } PS_AL8_UP;
    typedef struct {
        PVOID TransferAddress; ULONG ZeroBits; SIZE_T MaximumStackSize, CommittedStackSize;
        ULONG SubSystemType; USHORT MinorSubsystemVersion, MajorSubsystemVersion;
        USHORT MajorOperatingSystemVersion, MinorOperatingSystemVersion;
        USHORT ImageCharacteristics, DllCharacteristics, Machine;
        BOOLEAN ImageContainsCode; UCHAR ImageFlags;
        ULONG LoaderFlags, ImageFileSize, CheckSum;
    } SII_UP;
    typedef struct { ULONG Flags, StdHandleSubsystemType; } STD_INFO_UP;
    _Static_assert(sizeof(PS_CI_UP) == (sizeof(void *) == 8 ? 88 : 72), "PS_CREATE_INFO size");
    _Static_assert(sizeof(SII_UP) == (sizeof(void *) == 8 ? 64 : 48), "SECTION_IMAGE_INFORMATION size");

    typedef NTSTATUS_ (WINAPI *rcpp_t)(void **, const US_UP *, const US_UP *, const US_UP *, const US_UP *,
                                       void *, const US_UP *, const US_UP *, const US_UP *, const US_UP *, ULONG);
    typedef NTSTATUS_ (WINAPI *rdpp_t)(void *);
    typedef NTSTATUS_ (WINAPI *cup_t)(HANDLE *, HANDLE *, ACCESS_MASK, ACCESS_MASK, const OA_ *, const OA_ *,
                                      ULONG, ULONG, void *, PS_CI_UP *, void *);
    typedef NTSTATUS_ (WINAPI *ntterm_t)(HANDLE, LONG);
    typedef NTSTATUS_ (WINAPI *ntresp_t)(HANDLE);
    typedef NTSTATUS_ (WINAPI *cdbg_t)(HANDLE *, ACCESS_MASK, const OA_ *, ULONG);
    typedef NTSTATUS_ (WINAPI *wdbg_t)(HANDLE, BOOLEAN, LARGE_INTEGER *, void *);

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    rcpp_t pCreateParamsEx = (rcpp_t)GetProcAddress(nt, "RtlCreateProcessParametersEx");
    rdpp_t pDestroyParams = (rdpp_t)GetProcAddress(nt, "RtlDestroyProcessParameters");
    cup_t pNtCUP = (cup_t)GetProcAddress(nt, "NtCreateUserProcess");
    cup_t pZwCUP = (cup_t)GetProcAddress(nt, "ZwCreateUserProcess");
    ntterm_t pNtTerm = (ntterm_t)GetProcAddress(nt, "NtTerminateProcess");
    ntresp_t pNtResumeProc = (ntresp_t)GetProcAddress(nt, "NtResumeProcess");
    cdbg_t pCreateDbg = (cdbg_t)GetProcAddress(nt, "NtCreateDebugObject");
    wdbg_t pWaitDbg = (wdbg_t)GetProcAddress(nt, "NtWaitForDebugEvent");
    CHECK(pCreateParamsEx && pDestroyParams && pNtCUP && pZwCUP && pNtTerm && pNtResumeProc);
    if (!pCreateParamsEx || !pDestroyParams || !pNtCUP || !pZwCUP || !pNtTerm || !pNtResumeProc) return;

    WCHAR nt_self[MAX_PATH + 8];
    wcscpy(nt_self, L"\\??\\");
    wcscat(nt_self, self);
    US_UP u_self = { (USHORT)(wcslen(self) * 2), (USHORT)((wcslen(self) + 1) * 2), self };

    /* 1. Normal spawn: normalized params, \??\ NT path, CLIENT_ID, IMAGE_INFO, TEB_ADDRESS, ignored mitigation attr */
    {
        WCHAR cmd[MAX_PATH + 64];
        swprintf(cmd, MAX_PATH + 64, L"\"%ls\" child upcheck 42", self);
        US_UP u_cmd = { (USHORT)(wcslen(cmd) * 2), (USHORT)((wcslen(cmd) + 1) * 2), cmd };
        void *params = NULL;
        CHECK(pCreateParamsEx(&params, &u_self, NULL, NULL, &u_cmd, NULL, NULL, NULL, NULL, NULL, 1) == 0);
        if (params) {
            PS_CI_UP ci; memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
            CID cid = { NULL, NULL };
            SII_UP sii; memset(&sii, 0, sizeof sii);
            void *teb = NULL;
            SIZE_T cid_ret = 0, sii_ret = 0, teb_ret = 0;
            ULONGLONG mit = 0;
            PS_AL8_UP al; memset(&al, 0, sizeof al);
            al.TotalLength = sizeof(SIZE_T) + 5 * sizeof(PS_ATTR_UP);
            al.Attributes[0].Attribute = 0x20005; /* PS_ATTRIBUTE_IMAGE_NAME */
            al.Attributes[0].Size = wcslen(nt_self) * sizeof(WCHAR);
            al.Attributes[0].ValuePtr = nt_self;
            al.Attributes[1].Attribute = 0x10003; /* PS_ATTRIBUTE_CLIENT_ID */
            al.Attributes[1].Size = sizeof cid;
            al.Attributes[1].ValuePtr = &cid;
            al.Attributes[1].ReturnLength = &cid_ret;
            al.Attributes[2].Attribute = 0x00006; /* PS_ATTRIBUTE_IMAGE_INFO */
            al.Attributes[2].Size = sizeof sii;
            al.Attributes[2].ValuePtr = &sii;
            al.Attributes[2].ReturnLength = &sii_ret;
            al.Attributes[3].Attribute = 0x10004; /* PS_ATTRIBUTE_TEB_ADDRESS */
            al.Attributes[3].Size = sizeof teb;
            al.Attributes[3].ValuePtr = &teb;
            al.Attributes[3].ReturnLength = &teb_ret;
            al.Attributes[4].Attribute = 0x20010; /* PS_ATTRIBUTE_MITIGATION_OPTIONS (ignored gracefully) */
            al.Attributes[4].Size = sizeof mit;
            al.Attributes[4].ValuePtr = &mit;

            HANDLE hp = NULL, ht = NULL;
            SetLastError(0xdeadbeef);
            NTSTATUS_ st = pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al);
            CHECK(st == 0 && GetLastError() == 0xdeadbeef);
            CHECK(hp != NULL && ht != NULL);
            CHECK(ci.State == 6 /* PsCreateSuccess */ && ci.SuccessState.PebAddressNative != 0);
            CHECK(cid_ret == sizeof cid && sii_ret == sizeof sii && teb_ret == sizeof teb);
            CHECK(teb != NULL);
            CHECK(sii.Machine == (sizeof(void *) == 8 ? 0x8664 : 0x014C));
            CHECK(sii.TransferAddress != NULL && sii.ImageFileSize > 0 && sii.ImageContainsCode == 1);
            CHECK(sii.SubSystemType == 3 /* CUI */ || sii.SubSystemType == 2 /* GUI */);
            if (hp && ht) {
                CHECK(cid.UniqueProcess == (HANDLE)(ULONG_PTR)GetProcessId(hp));
                CHECK(cid.UniqueThread == (HANDLE)(ULONG_PTR)GetThreadId(ht));
                DWORD code = 0;
                CHECK(WaitForSingleObject(hp, 15000) == WAIT_OBJECT_0);
                CHECK(GetExitCodeProcess(hp, &code) && code == 42);
                CloseHandle(ht);
                CloseHandle(hp);
            }
            pDestroyParams(params);
        }
    }

    /* 2. Suspended spawn via ZwCreateUserProcess + ResumeThread */
    {
        WCHAR cmd[MAX_PATH + 64];
        swprintf(cmd, MAX_PATH + 64, L"\"%ls\" child upcheck 43", self);
        US_UP u_cmd = { (USHORT)(wcslen(cmd) * 2), (USHORT)((wcslen(cmd) + 1) * 2), cmd };
        void *params = NULL;
        CHECK(pCreateParamsEx(&params, &u_self, NULL, NULL, &u_cmd, NULL, NULL, NULL, NULL, NULL, 1) == 0);
        if (params) {
            PS_CI_UP ci; memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
            PS_AL8_UP al; memset(&al, 0, sizeof al);
            al.TotalLength = sizeof(SIZE_T) + sizeof(PS_ATTR_UP);
            al.Attributes[0].Attribute = 0x20005;
            al.Attributes[0].Size = wcslen(nt_self) * sizeof(WCHAR);
            al.Attributes[0].ValuePtr = nt_self;

            HANDLE hp = NULL, ht = NULL;
            NTSTATUS_ st = pZwCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL,
                                  0, 1 /* THREAD_CREATE_FLAGS_CREATE_SUSPENDED */, params, &ci, &al);
            CHECK(st == 0 && hp && ht && ci.State == 6);
            if (hp && ht) {
                DWORD code = 0;
                CHECK(WaitForSingleObject(hp, 80) == WAIT_TIMEOUT);
                CHECK(GetExitCodeProcess(hp, &code) && code == STILL_ACTIVE);
                CHECK(ResumeThread(ht) == 1);
                CHECK(WaitForSingleObject(hp, 15000) == WAIT_OBJECT_0);
                CHECK(GetExitCodeProcess(hp, &code) && code == 43);
                CloseHandle(ht);
                CloseHandle(hp);
            }
            pDestroyParams(params);
        }
    }

    /* 3. Denormalized ProcessParameters (Flags == 0), custom cwd, custom env, redirected stdout pipe */
    {
        WCHAR tmp[MAX_PATH], sub[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        swprintf(sub, MAX_PATH, L"%lsntcup_cwd_%lu", tmp, (unsigned long)GetCurrentProcessId());
        CreateDirectoryW(sub, NULL);

        WCHAR cmd[MAX_PATH + 128];
        swprintf(cmd, MAX_PATH + 128, L"\"%ls\" child upcheck 44 from_ntcup ntcup_cwd_%lu pipe", self, (unsigned long)GetCurrentProcessId());
        US_UP u_cmd = { (USHORT)(wcslen(cmd) * 2), (USHORT)((wcslen(cmd) + 1) * 2), cmd };
        US_UP u_cwd = { (USHORT)(wcslen(sub) * 2), (USHORT)((wcslen(sub) + 1) * 2), sub };
        WCHAR env_block[] = L"TT_UP_VAR=from_ntcup\0PATH=C:\\windows\\system32\0";

        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        HANDLE rd = NULL, wr = NULL;
        CHECK(CreatePipe(&rd, &wr, &sa, 0));
        if (rd) SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

        RUPP_UP *params = NULL;
        CHECK(pCreateParamsEx((void **)&params, &u_self, NULL, &u_cwd, &u_cmd, env_block, NULL, NULL, NULL, NULL, 0) == 0);
        if (params && rd && wr) {
            CHECK((params->Flags & 1) == 0); /* denormalized */
            params->StandardOutput = wr;
            params->StandardError = wr;
            params->WindowFlags |= STARTF_USESTDHANDLES;

            STD_INFO_UP std_info = { 1 /* PsRequestDuplicate */, 3 };
            PS_CI_UP ci; memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
            PS_AL8_UP al; memset(&al, 0, sizeof al);
            al.TotalLength = sizeof(SIZE_T) + 2 * sizeof(PS_ATTR_UP);
            al.Attributes[0].Attribute = 0x20005;
            al.Attributes[0].Size = wcslen(nt_self) * sizeof(WCHAR);
            al.Attributes[0].ValuePtr = nt_self;
            al.Attributes[1].Attribute = 0x2000A; /* PS_ATTRIBUTE_STD_HANDLE_INFO */
            al.Attributes[1].Size = sizeof std_info;
            al.Attributes[1].ValuePtr = &std_info;

            HANDLE hp = NULL, ht = NULL;
            NTSTATUS_ st = pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL,
                                  4 /* PROCESS_CREATE_FLAGS_INHERIT_HANDLES */, 0, params, &ci, &al);
            CHECK(st == 0 && hp && ht && ci.State == 6);
            CHECK((params->Flags & 1) == 0); /* caller's denormalized params not mutated */
            CloseHandle(wr); wr = NULL;
            char pbuf[64] = ""; DWORD got = 0, r = 0;
            while (got < sizeof pbuf - 1 && ReadFile(rd, pbuf + got, sizeof pbuf - 1 - got, &r, NULL) && r) got += r;
            pbuf[got] = 0;
            CHECK(!strcmp(pbuf, "UP_PIPE_OK"));
            if (hp && ht) {
                DWORD code = 0;
                CHECK(WaitForSingleObject(hp, 15000) == WAIT_OBJECT_0);
                CHECK(GetExitCodeProcess(hp, &code) && code == 44);
                CloseHandle(ht);
                CloseHandle(hp);
            }
        }
        if (wr) CloseHandle(wr);
        if (rd) CloseHandle(rd);
        if (params) pDestroyParams(params);
        RemoveDirectoryW(sub);
    }

    /* 4. PS_ATTRIBUTE_JOB_LIST + PS_ATTRIBUTE_PARENT_PROCESS + OBJ_INHERIT + DesiredAccess enforcement */
    {
        WCHAR cmd[MAX_PATH + 64];
        swprintf(cmd, MAX_PATH + 64, L"\"%ls\" child upcheck 45", self);
        US_UP u_cmd = { (USHORT)(wcslen(cmd) * 2), (USHORT)((wcslen(cmd) + 1) * 2), cmd };
        void *params = NULL;
        HANDLE job = CreateJobObjectW(NULL, NULL);
        CHECK(job != NULL);
        CHECK(pCreateParamsEx(&params, &u_self, NULL, NULL, &u_cmd, NULL, NULL, NULL, NULL, NULL, 1) == 0);
        if (params && job) {
            OA_ poa = { sizeof poa, NULL, NULL, 2 /* OBJ_INHERIT */, NULL, NULL };
            PS_CI_UP ci; memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
            PS_AL8_UP al; memset(&al, 0, sizeof al);
            al.TotalLength = sizeof(SIZE_T) + 3 * sizeof(PS_ATTR_UP);
            al.Attributes[0].Attribute = 0x20005;
            al.Attributes[0].Size = wcslen(nt_self) * sizeof(WCHAR);
            al.Attributes[0].ValuePtr = nt_self;
            al.Attributes[1].Attribute = 0x60000; /* PS_ATTRIBUTE_PARENT_PROCESS */
            al.Attributes[1].Size = sizeof(HANDLE);
            al.Attributes[1].ValuePtr = GetCurrentProcess();
            al.Attributes[2].Attribute = 0x20013; /* PS_ATTRIBUTE_JOB_LIST */
            al.Attributes[2].Size = sizeof(HANDLE);
            al.Attributes[2].ValuePtr = &job;

            HANDLE hp = NULL, ht = NULL;
            NTSTATUS_ st = pNtCUP(&hp, &ht, PROCESS_TERMINATE | PROCESS_QUERY_INFORMATION | SYNCHRONIZE,
                                  SYNCHRONIZE, &poa, NULL, 0, 1 /* SUSPENDED */, params, &ci, &al);
            CHECK(st == 0 && hp && ht);
            if (hp && ht) {
                DWORD hflags = 0;
                CHECK(GetHandleInformation(hp, &hflags) && (hflags & HANDLE_FLAG_INHERIT));
                BOOL injob = FALSE;
                CHECK(IsProcessInJob(hp, job, &injob) && injob);
                /* ht has only SYNCHRONIZE, not THREAD_SUSPEND_RESUME */
                SetLastError(0);
                CHECK(ResumeThread(ht) == (DWORD)-1 && GetLastError() == ERROR_ACCESS_DENIED);
                /* hp has PROCESS_TERMINATE */
                CHECK(pNtTerm(hp, 55) == 0);
                DWORD code = 0;
                CHECK(WaitForSingleObject(hp, 15000) == WAIT_OBJECT_0);
                CHECK(GetExitCodeProcess(hp, &code) && code == 55);
                CloseHandle(ht);
                CloseHandle(hp);
            }
            /* M2: PS_ATTRIBUTE_JOB_LIST must enforce JOB_OBJECT_ASSIGN_PROCESS BEFORE image open / child spawn */
            {
                HANDLE jnamed = CreateJobObjectW(NULL, L"tt-up-job-no-assign-374");
                HANDLE jqonly = OpenJobObjectW(JOB_OBJECT_QUERY, FALSE, L"tt-up-job-no-assign-374");
                CHECK(jnamed && jqonly);
                if (jqonly) {
                    WCHAR missing[] = L"\\??\\C:\\tt_nonexistent_job_access_check_374.exe";
                    PS_CI_UP ci2; memset(&ci2, 0, sizeof ci2); ci2.Size = sizeof ci2;
                    PS_AL8_UP al2; memset(&al2, 0, sizeof al2);
                    al2.TotalLength = sizeof(SIZE_T) + 2 * sizeof(PS_ATTR_UP);
                    al2.Attributes[0].Attribute = 0x20005;
                    al2.Attributes[0].Size = wcslen(missing) * sizeof(WCHAR);
                    al2.Attributes[0].ValuePtr = missing;
                    al2.Attributes[1].Attribute = 0x20013; /* PS_ATTRIBUTE_JOB_LIST */
                    al2.Attributes[1].Size = sizeof(HANDLE);
                    al2.Attributes[1].ValuePtr = &jqonly;
                    HANDLE hp2 = NULL, ht2 = NULL;
                    /* STATUS_ACCESS_DENIED (0xC0000022), NOT STATUS_OBJECT_NAME_NOT_FOUND (0xC0000034) */
                    CHECK(pNtCUP(&hp2, &ht2, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci2, &al2) == (NTSTATUS_)0xC0000022);
                    CHECK(hp2 == NULL && ht2 == NULL);
                    CloseHandle(jqonly);
                }
                if (jnamed) CloseHandle(jnamed);
            }
        }
        if (params) pDestroyParams(params);
        if (job) CloseHandle(job);
    }

    /* 5. PS_ATTRIBUTE_DEBUG_PORT with NtCreateDebugObject */
    if (pCreateDbg && pWaitDbg) {
        WCHAR cmd[MAX_PATH + 64];
        swprintf(cmd, MAX_PATH + 64, L"\"%ls\" child upcheck 46", self);
        US_UP u_cmd = { (USHORT)(wcslen(cmd) * 2), (USHORT)((wcslen(cmd) + 1) * 2), cmd };
        void *params = NULL;
        HANDLE dbg = NULL;
        CHECK(pCreateDbg(&dbg, 0x001F000Fu, NULL, 1 /* DEBUG_KILL_ON_CLOSE */) == 0 && dbg);
        CHECK(pCreateParamsEx(&params, &u_self, NULL, NULL, &u_cmd, NULL, NULL, NULL, NULL, NULL, 1) == 0);
        if (params && dbg) {
            PS_CI_UP ci; memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
            PS_AL8_UP al; memset(&al, 0, sizeof al);
            al.TotalLength = sizeof(SIZE_T) + 2 * sizeof(PS_ATTR_UP);
            al.Attributes[0].Attribute = 0x20005;
            al.Attributes[0].Size = wcslen(nt_self) * sizeof(WCHAR);
            al.Attributes[0].ValuePtr = nt_self;
            al.Attributes[1].Attribute = 0x60001; /* PS_ATTRIBUTE_DEBUG_PORT */
            al.Attributes[1].Size = sizeof(HANDLE);
            al.Attributes[1].ValuePtr = dbg;

            HANDLE hp = NULL, ht = NULL;
            NTSTATUS_ st = pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL,
                                  2 /* PROCESS_CREATE_FLAGS_NO_DEBUG_INHERIT */, 0, params, &ci, &al);
            CHECK(st == 0 && hp && ht);
            if (hp && ht) {
                BYTE ev[256]; memset(ev, 0, sizeof ev);
                LARGE_INTEGER to; to.QuadPart = -50000000LL; /* 5 s */
                NTSTATUS_ wst = pWaitDbg(dbg, FALSE, &to, ev);
                ULONG state = 0; memcpy(&state, ev, 4);
                CHECK(wst == 0 && state == 3 /* DbgCreateProcessStateChange */);
                CloseHandle(dbg); dbg = NULL; /* DEBUG_KILL_ON_CLOSE terminates debuggee */
                CHECK(WaitForSingleObject(hp, 15000) == WAIT_OBJECT_0);
                CloseHandle(ht);
                CloseHandle(hp);
            }
        }
        if (dbg) CloseHandle(dbg);
        if (params) pDestroyParams(params);
    }

    /* 6. Error & misuse cases (NULL, bad/RO pointers, bad sizes/states/flags/handles, missing & non-PE files) */
    {
        void *params = NULL;
        CHECK(pCreateParamsEx(&params, &u_self, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 1) == 0);
        void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
        CHECK(params && ro);
        if (params && ro) {
            PS_CI_UP ci; memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
            PS_AL8_UP al; memset(&al, 0, sizeof al);
            al.TotalLength = sizeof(SIZE_T) + sizeof(PS_ATTR_UP);
            al.Attributes[0].Attribute = 0x20005;
            al.Attributes[0].Size = wcslen(nt_self) * sizeof(WCHAR);
            al.Attributes[0].ValuePtr = nt_self;
            HANDLE hp = NULL, ht = NULL;

            SetLastError(0x13572468);
            /* NULL & unmapped & RO pointers -> STATUS_ACCESS_VIOLATION (0xC0000005) */
            CHECK(pNtCUP(NULL, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC0000005);
            CHECK(pNtCUP(&hp, NULL, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC0000005);
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, NULL, &al) == (NTSTATUS_)0xC0000005);
            CHECK(pNtCUP((HANDLE *)0x1234, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC0000005);
            CHECK(pNtCUP((HANDLE *)ro, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC0000005);
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, (void *)0x1234, &ci, &al) == (NTSTATUS_)0xC0000005);
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, (PS_CI_UP *)0x1234, &al) == (NTSTATUS_)0xC0000005);
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, (void *)0x1234) == (NTSTATUS_)0xC0000005);
            CHECK(GetLastError() == 0x13572468); /* LastError preserved */

            /* NULL ProcessParameters / AttributeList -> STATUS_INVALID_PARAMETER (0xC000000D) */
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, NULL, &ci, &al) == (NTSTATUS_)0xC000000D);
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, NULL) == (NTSTATUS_)0xC000000D);

            /* Wrong CreateInfo.Size & CreateInfo.State */
            ci.Size = sizeof ci - 8;
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC000000D);
            ci.Size = sizeof ci; ci.State = 6;
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC000000D);
            ci.State = 0;

            /* Invalid ThreadFlags (HIDE_FROM_DEBUGGER = 4, unknown bit = 0x1000) */
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 4, params, &ci, &al) == (NTSTATUS_)0xC000000D);
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0x1000, params, &ci, &al) == (NTSTATUS_)0xC000000D);

            /* Truncated / misaligned / empty AttributeList */
            al.TotalLength = sizeof(SIZE_T) - 1;
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC0000004);
            al.TotalLength = sizeof(SIZE_T) + 7;
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC0000004);
            al.TotalLength = sizeof(SIZE_T); /* 0 attributes -> missing IMAGE_NAME */
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC000000D);

            /* Bad attribute pointers & sizes */
            al.TotalLength = sizeof(SIZE_T) + sizeof(PS_ATTR_UP);
            al.Attributes[0].ValuePtr = (void *)0x1234;
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC0000005);
            al.Attributes[0].ValuePtr = nt_self;

            al.TotalLength = sizeof(SIZE_T) + 2 * sizeof(PS_ATTR_UP);
            al.Attributes[1].Attribute = 0x10003; /* CLIENT_ID too small */
            al.Attributes[1].Size = sizeof(CID) - 1;
            al.Attributes[1].ValuePtr = ro;
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC0000004);
            al.Attributes[1].Size = sizeof(CID); /* CLIENT_ID in RO page */
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC0000005);

            /* Bad parent process handle & wrong handle type */
            HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
            al.Attributes[1].Attribute = 0x60000;
            al.Attributes[1].Size = sizeof(HANDLE);
            al.Attributes[1].ValuePtr = (HANDLE)(ULONG_PTR)0x123456;
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC0000008);
            al.Attributes[1].ValuePtr = ev;
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC0000024);
            CloseHandle(ev);

            /* Missing file (existing dir -> OBJECT_NAME_NOT_FOUND) & missing dir (-> OBJECT_PATH_NOT_FOUND) */
            al.TotalLength = sizeof(SIZE_T) + sizeof(PS_ATTR_UP);
            WCHAR missing_file[] = L"\\??\\C:\\windows\\no_such_ntcup_file.exe";
            al.Attributes[0].ValuePtr = missing_file;
            al.Attributes[0].Size = wcslen(missing_file) * sizeof(WCHAR);
            memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC0000034);
            CHECK(ci.State == 1 /* PsCreateFailOnFileOpen */);

            WCHAR missing_dir[] = L"\\??\\C:\\no_such_ntcup_dir_xyz\\app.exe";
            al.Attributes[0].ValuePtr = missing_dir;
            al.Attributes[0].Size = wcslen(missing_dir) * sizeof(WCHAR);
            memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC000003A);
            CHECK(ci.State == 1 /* PsCreateFailOnFileOpen */);

            /* Non-MZ file (-> STATUS_INVALID_IMAGE_NOT_MZ) & corrupt PE (-> STATUS_INVALID_IMAGE_FORMAT) */
            WCHAR tmp[MAX_PATH], bad_exe[MAX_PATH], nt_bad[MAX_PATH + 8];
            GetTempPathW(MAX_PATH, tmp);
            swprintf(bad_exe, MAX_PATH, L"%lsntcup_bad_%lu.exe", tmp, (unsigned long)GetCurrentProcessId());
            wcscpy(nt_bad, L"\\??\\"); wcscat(nt_bad, bad_exe);
            HANDLE f = CreateFileW(bad_exe, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            if (f != INVALID_HANDLE_VALUE) {
                DWORD nw = 0; WriteFile(f, "not a pe binary", 15, &nw, NULL); CloseHandle(f);
                al.Attributes[0].ValuePtr = nt_bad;
                al.Attributes[0].Size = wcslen(nt_bad) * sizeof(WCHAR);
                memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
                CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC000012F);
                CHECK(ci.State == 2 /* PsCreateFailOnSectionCreate */);
            }
            f = CreateFileW(bad_exe, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            if (f != INVALID_HANDLE_VALUE) {
                BYTE mz[128]; memset(mz, 0, sizeof mz); mz[0] = 'M'; mz[1] = 'Z';
                DWORD nw = 0; WriteFile(f, mz, sizeof mz, &nw, NULL); CloseHandle(f);
                memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
                CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC000007B);
                CHECK(ci.State == 3 /* PsCreateFailExeFormat */);
            }
            DeleteFileW(bad_exe);

            /* Bad/unmapped CommandLine.Buffer and Environment pointers inside ProcessParameters */
            {
                RUPP_UP bad_pp; memset(&bad_pp, 0, sizeof bad_pp);
                bad_pp.MaximumLength = bad_pp.Length = sizeof bad_pp;
                bad_pp.Flags = 1;
                bad_pp.CommandLine.Length = 8;
                bad_pp.CommandLine.MaximumLength = 10;
                bad_pp.CommandLine.Buffer = (WCHAR *)0x1234;
                al.Attributes[0].ValuePtr = nt_self;
                al.Attributes[0].Size = wcslen(nt_self) * sizeof(WCHAR);
                memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
                CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, &bad_pp, &ci, &al) == (NTSTATUS_)0xC0000005);

                bad_pp.CommandLine.Length = 0; bad_pp.CommandLine.Buffer = NULL;
                bad_pp.Environment = (void *)0x1234;
                memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
                CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, &bad_pp, &ci, &al) == (NTSTATUS_)0xC0000005);
            }

            /* Review fixes edge cases: NULL TOKEN/DEBUG_PORT, duplicates, env_size==1 unmapped,
             * MACHINE_TYPE 0 & 0x10000, embedded NUL curdir, FailOnFileOpen zeroing, StdHandleState==3 */
            {
                /* NULL PS_ATTRIBUTE_TOKEN & PS_ATTRIBUTE_DEBUG_PORT -> STATUS_INVALID_HANDLE */
                al.TotalLength = sizeof(SIZE_T) + 2 * sizeof(PS_ATTR_UP);
                al.Attributes[0].Attribute = 0x20005;
                al.Attributes[0].Size = wcslen(nt_self) * sizeof(WCHAR);
                al.Attributes[0].ValuePtr = nt_self;
                al.Attributes[1].Attribute = 0x60002; /* PS_ATTRIBUTE_TOKEN */
                al.Attributes[1].Size = sizeof(HANDLE);
                al.Attributes[1].Value = 0;
                memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
                CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC0000008);

                al.Attributes[1].Attribute = 0x60001; /* PS_ATTRIBUTE_DEBUG_PORT */
                al.Attributes[1].Size = sizeof(HANDLE);
                al.Attributes[1].Value = 0;
                CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC0000008);

                /* Duplicate single-valued attributes -> STATUS_INVALID_PARAMETER */
                al.TotalLength = sizeof(SIZE_T) + 3 * sizeof(PS_ATTR_UP);
                al.Attributes[1].Attribute = 0x60000; /* PS_ATTRIBUTE_PARENT_PROCESS */
                al.Attributes[1].Size = sizeof(HANDLE);
                al.Attributes[1].ValuePtr = GetCurrentProcess();
                al.Attributes[2] = al.Attributes[1];
                CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC000000D);

                /* Invalid StdHandleState == 3 -> STATUS_INVALID_PARAMETER */
                STD_INFO_UP bad_std = { 3, 3 };
                al.TotalLength = sizeof(SIZE_T) + 2 * sizeof(PS_ATTR_UP);
                al.Attributes[1].Attribute = 0x2000A;
                al.Attributes[1].Size = sizeof bad_std;
                al.Attributes[1].ValuePtr = &bad_std;
                CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC000000D);

                /* PS_ATTRIBUTE_MACHINE_TYPE == 0 and 0x10000 -> PsCreateFailMachineMismatch (4) */
                al.Attributes[1].Attribute = 0x6001C;
                al.Attributes[1].Size = sizeof(ULONG_PTR);
                al.Attributes[1].Value = 0;
                memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
                CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC000007B);
                CHECK(ci.State == 4 /* PsCreateFailMachineMismatch */);
                al.Attributes[1].Value = 0x10000u;
                memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
                CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC000007B);
                CHECK(ci.State == 4);

                /* PsCreateFailOnFileOpen zeroes union bytes */
                WCHAR bad_dev[] = L"\\Device\\NoSuchDevice324\\a.exe";
                al.TotalLength = sizeof(SIZE_T) + sizeof(PS_ATTR_UP);
                al.Attributes[0].ValuePtr = bad_dev;
                al.Attributes[0].Size = wcslen(bad_dev) * sizeof(WCHAR);
                memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
                ci.InitState.InitFlags = 1;
                ci.InitState.AdditionalFileAccess = 0x12345678u;
                CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == (NTSTATUS_)0xC000003A);
                CHECK(ci.State == 1 && ci.InitState.InitFlags == 0 && ci.InitState.AdditionalFileAccess == 0);

                /* env_size == 1 with unmapped Environment -> STATUS_ACCESS_VIOLATION */
                BYTE full_pp[0x420]; memset(full_pp, 0, sizeof full_pp);
                RUPP_UP *fp = (RUPP_UP *)full_pp;
                fp->MaximumLength = fp->Length = sizeof(void *) == 8 ? 0x410 : 0x2A4;
                fp->Flags = 1;
                fp->Environment = (void *)0x1234;
                *(ULONG_PTR *)(full_pp + (sizeof(void *) == 8 ? 0x3F0 : 0x290)) = 1; /* EnvironmentSize = 1 */
                al.Attributes[0].ValuePtr = nt_self;
                al.Attributes[0].Size = wcslen(nt_self) * sizeof(WCHAR);
                memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
                CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, full_pp, &ci, &al) == (NTSTATUS_)0xC0000005);

                /* Embedded NUL in CurrentDirectory.DosPath -> STATUS_OBJECT_NAME_INVALID */
                WCHAR nul_dir[16] = L"C:\\windows\0evil";
                memset(full_pp, 0, sizeof full_pp);
                fp->MaximumLength = fp->Length = sizeof(void *) == 8 ? 0x410 : 0x2A4;
                fp->Flags = 1;
                fp->CurDirDosPath.Buffer = nul_dir;
                fp->CurDirDosPath.Length = 15 * sizeof(WCHAR);
                fp->CurDirDosPath.MaximumLength = 16 * sizeof(WCHAR);
                memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
                CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, full_pp, &ci, &al) == (NTSTATUS_)0xC0000033);
            }
        }
        if (ro) VirtualFree(ro, 0, MEM_RELEASE);
        if (params) pDestroyParams(params);
    }

    /* 7. PS_ATTRIBUTE_HANDLE_LIST (0x0002000B): only listed handles are inherited */
    {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        HANDLE ev_yes = CreateEventW(&sa, TRUE, FALSE, NULL);
        HANDLE ev_no = CreateEventW(&sa, TRUE, FALSE, NULL);
        CHECK(ev_yes && ev_no);
        WCHAR cmd[MAX_PATH + 96];
        swprintf(cmd, MAX_PATH + 96, L"\"%ls\" child upinh %llx %llx", self,
                 (unsigned long long)(ULONG_PTR)ev_yes, (unsigned long long)(ULONG_PTR)ev_no);
        US_UP u_cmd = { (USHORT)(wcslen(cmd) * 2), (USHORT)((wcslen(cmd) + 1) * 2), cmd };
        void *params = NULL;
        CHECK(pCreateParamsEx(&params, &u_self, NULL, NULL, &u_cmd, NULL, NULL, NULL, NULL, NULL, 1) == 0);
        if (params && ev_yes && ev_no) {
            HANDLE list[1] = { ev_yes };
            PS_CI_UP ci; memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
            PS_AL8_UP al; memset(&al, 0, sizeof al);
            al.TotalLength = sizeof(SIZE_T) + 2 * sizeof(PS_ATTR_UP);
            al.Attributes[0].Attribute = 0x20005;
            al.Attributes[0].Size = wcslen(nt_self) * sizeof(WCHAR);
            al.Attributes[0].ValuePtr = nt_self;
            al.Attributes[1].Attribute = 0x2000B; /* PS_ATTRIBUTE_HANDLE_LIST */
            al.Attributes[1].Size = sizeof list;
            al.Attributes[1].ValuePtr = list;

            HANDLE hp = NULL, ht = NULL;
            NTSTATUS_ st = pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL,
                                  4 /* PROCESS_CREATE_FLAGS_INHERIT_HANDLES */, 0, params, &ci, &al);
            CHECK(st == 0 && hp && ht);
            if (hp && ht) {
                DWORD code = 0;
                CHECK(WaitForSingleObject(hp, 15000) == WAIT_OBJECT_0);
                CHECK(GetExitCodeProcess(hp, &code) && code == 41);
                CHECK(WaitForSingleObject(ev_yes, 0) == WAIT_OBJECT_0);
                CHECK(WaitForSingleObject(ev_no, 0) == WAIT_TIMEOUT);
                CloseHandle(ht); CloseHandle(hp);
            }
        }
        if (params) pDestroyParams(params);
        if (ev_yes) CloseHandle(ev_yes);
        if (ev_no) CloseHandle(ev_no);
    }

    /* 8. PS_ATTRIBUTE_TOKEN with TOKEN_ASSIGN_PRIMARY only + short pp.Length clamping +
     *    PsNeverDuplicate with explicit StandardOutput (no STARTF_USESTDHANDLES) +
     *    PROCESS_CREATE_FLAGS_SUSPENDED resumed by NtResumeProcess + \??\GLOBALROOT\ path */
    {
        /* 8a. Primary token with only TOKEN_ASSIGN_PRIMARY */
        HANDLE ptok = NULL, ap_tok = NULL;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &ptok));
        if (ptok) CHECK(DuplicateTokenEx(ptok, TOKEN_ASSIGN_PRIMARY, NULL, SecurityIdentification, TokenPrimary, &ap_tok));
        if (ap_tok) {
            WCHAR cmd[MAX_PATH + 64];
            swprintf(cmd, MAX_PATH + 64, L"\"%ls\" child upcheck 47", self);
            US_UP u_cmd = { (USHORT)(wcslen(cmd) * 2), (USHORT)((wcslen(cmd) + 1) * 2), cmd };
            void *params = NULL;
            CHECK(pCreateParamsEx(&params, &u_self, NULL, NULL, &u_cmd, NULL, NULL, NULL, NULL, NULL, 1) == 0);
            if (params) {
                PS_CI_UP ci; memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
                PS_AL8_UP al; memset(&al, 0, sizeof al);
                al.TotalLength = sizeof(SIZE_T) + 2 * sizeof(PS_ATTR_UP);
                al.Attributes[0].Attribute = 0x20005;
                al.Attributes[0].Size = wcslen(nt_self) * sizeof(WCHAR);
                al.Attributes[0].ValuePtr = nt_self;
                al.Attributes[1].Attribute = 0x60002; /* PS_ATTRIBUTE_TOKEN */
                al.Attributes[1].Size = sizeof(HANDLE);
                al.Attributes[1].ValuePtr = ap_tok;
                HANDLE hp = NULL, ht = NULL;
                CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == 0);
                if (hp && ht) {
                    DWORD code = 0;
                    CHECK(WaitForSingleObject(hp, 15000) == WAIT_OBJECT_0);
                    CHECK(GetExitCodeProcess(hp, &code) && code == 47);
                    CloseHandle(ht); CloseHandle(hp);
                }
                pDestroyParams(params);
            }
            CloseHandle(ap_tok);
        }
        if (ptok) CloseHandle(ptok);

        /* 8b. Compact ProcessParameters (Length ends right after Environment) with poisoned tail bytes */
        {
            BYTE raw_pp[0x420];
            memset(raw_pp, 0xCC, sizeof raw_pp); /* poison tail: bogus WindowTitle/RuntimeData/EnvironmentSize */
            size_t min_len = offsetof(RUPP_UP, StartingX);
            memset(raw_pp, 0, min_len);
            RUPP_UP *sp = (RUPP_UP *)raw_pp;
            sp->MaximumLength = sp->Length = (ULONG)min_len;
            sp->Flags = 1;
            WCHAR cmd[MAX_PATH + 64];
            swprintf(cmd, MAX_PATH + 64, L"\"%ls\" child upcheck 48 short_pp", self);
            sp->ImagePathName = u_self;
            sp->CommandLine.Buffer = cmd;
            sp->CommandLine.Length = (USHORT)(wcslen(cmd) * sizeof(WCHAR));
            sp->CommandLine.MaximumLength = (USHORT)((wcslen(cmd) + 1) * sizeof(WCHAR));
            WCHAR env_block[] = L"TT_UP_VAR=short_pp\0PATH=C:\\windows\\system32\0";
            sp->Environment = env_block;

            PS_CI_UP ci; memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
            PS_AL8_UP al; memset(&al, 0, sizeof al);
            al.TotalLength = sizeof(SIZE_T) + sizeof(PS_ATTR_UP);
            al.Attributes[0].Attribute = 0x20005;
            al.Attributes[0].Size = wcslen(nt_self) * sizeof(WCHAR);
            al.Attributes[0].ValuePtr = nt_self;
            HANDLE hp = NULL, ht = NULL;
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, raw_pp, &ci, &al) == 0);
            if (hp && ht) {
                DWORD code = 0;
                CHECK(WaitForSingleObject(hp, 15000) == WAIT_OBJECT_0);
                CHECK(GetExitCodeProcess(hp, &code) && code == 48);
                CloseHandle(ht); CloseHandle(hp);
            }
        }

        /* 8c. PsNeverDuplicate (0) with explicit StandardOutput and WindowFlags == 0 */
        {
            SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
            HANDLE rd = NULL, wr = NULL;
            CHECK(CreatePipe(&rd, &wr, &sa, 0));
            if (rd) SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
            WCHAR cmd[MAX_PATH + 64];
            swprintf(cmd, MAX_PATH + 64, L"\"%ls\" child upcheck 49 - - pipe", self);
            US_UP u_cmd = { (USHORT)(wcslen(cmd) * 2), (USHORT)((wcslen(cmd) + 1) * 2), cmd };
            RUPP_UP *params = NULL;
            CHECK(pCreateParamsEx((void **)&params, &u_self, NULL, NULL, &u_cmd, NULL, NULL, NULL, NULL, NULL, 1) == 0);
            if (params && rd && wr) {
                params->StandardOutput = wr;
                params->WindowFlags = 0; /* no STARTF_USESTDHANDLES */
                STD_INFO_UP never_dup = { 0 /* PsNeverDuplicate */, 3 };
                PS_CI_UP ci; memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
                PS_AL8_UP al; memset(&al, 0, sizeof al);
                al.TotalLength = sizeof(SIZE_T) + 2 * sizeof(PS_ATTR_UP);
                al.Attributes[0].Attribute = 0x20005;
                al.Attributes[0].Size = wcslen(nt_self) * sizeof(WCHAR);
                al.Attributes[0].ValuePtr = nt_self;
                al.Attributes[1].Attribute = 0x2000A;
                al.Attributes[1].Size = sizeof never_dup;
                al.Attributes[1].ValuePtr = &never_dup;
                HANDLE hp = NULL, ht = NULL;
                CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == 0);
                CloseHandle(wr); wr = NULL;
                char pbuf[64] = ""; DWORD got = 0, r = 0;
                while (got < sizeof pbuf - 1 && ReadFile(rd, pbuf + got, sizeof pbuf - 1 - got, &r, NULL) && r) got += r;
                pbuf[got] = 0;
                CHECK(!strcmp(pbuf, "UP_PIPE_OK"));
                if (hp && ht) {
                    DWORD code = 0;
                    CHECK(WaitForSingleObject(hp, 15000) == WAIT_OBJECT_0);
                    CHECK(GetExitCodeProcess(hp, &code) && code == 49);
                    CloseHandle(ht); CloseHandle(hp);
                }
            }
            if (wr) CloseHandle(wr);
            if (rd) CloseHandle(rd);
            if (params) pDestroyParams(params);
        }

        /* 8d. PROCESS_CREATE_FLAGS_SUSPENDED (0x200) resumed by NtResumeProcess (not ResumeThread)
         *     + \??\GLOBALROOT\ image path */
        {
            WCHAR global_nt[MAX_PATH + 24];
            wcscpy(global_nt, L"\\??\\GLOBALROOT\\??\\");
            wcscat(global_nt, self);
            WCHAR cmd[MAX_PATH + 64];
            swprintf(cmd, MAX_PATH + 64, L"\"%ls\" child upcheck 50", self);
            US_UP u_cmd = { (USHORT)(wcslen(cmd) * 2), (USHORT)((wcslen(cmd) + 1) * 2), cmd };
            void *params = NULL;
            CHECK(pCreateParamsEx(&params, &u_self, NULL, NULL, &u_cmd, NULL, NULL, NULL, NULL, NULL, 1) == 0);
            if (params) {
                PS_CI_UP ci; memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
                PS_AL8_UP al; memset(&al, 0, sizeof al);
                al.TotalLength = sizeof(SIZE_T) + sizeof(PS_ATTR_UP);
                al.Attributes[0].Attribute = 0x20005;
                al.Attributes[0].Size = wcslen(global_nt) * sizeof(WCHAR);
                al.Attributes[0].ValuePtr = global_nt;
                HANDLE hp = NULL, ht = NULL;
                CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL,
                             0x200 /* PROCESS_CREATE_FLAGS_SUSPENDED */, 0, params, &ci, &al) == 0);
                if (hp && ht) {
                    CHECK(WaitForSingleObject(hp, 80) == WAIT_TIMEOUT);
                    CHECK(ResumeThread(ht) == 0); /* thread not suspended; process is */
                    CHECK(WaitForSingleObject(hp, 50) == WAIT_TIMEOUT);
                    CHECK(pNtResumeProc(hp) == 0);
                    DWORD code = 0;
                    CHECK(WaitForSingleObject(hp, 15000) == WAIT_OBJECT_0);
                    CHECK(GetExitCodeProcess(hp, &code) && code == 50);
                    CloseHandle(ht); CloseHandle(hp);
                }
                pDestroyParams(params);
            }
        }
    }
}

/* Topic 329: InheritedFromUniqueProcessId stays immutable even after the intermediate parent exits
 * (Linux getppid() changes to subreaper/PID 1; Windows keeps the original creator PID). */
static int ppid_mid_child(void)
{
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    DWORD my_pid = GetCurrentProcessId();
    char line[64];
    int n = snprintf(line, sizeof line, "MID %lu\n", (unsigned long)my_pid);
    DWORD wr = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), line, (DWORD)n, &wr, NULL);
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" ppid-gc %lu", exe, (unsigned long)my_pid);
    STARTUPINFOW si = { sizeof si };
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION pi = { 0 };
    if (!CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) return 11;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    ExitProcess(0);
}
static int ppid_grandchild(DWORD expect_ppid)
{
    /* Wait for the intermediate parent to exit so Linux reparents us to subreaper/PID 1 */
    HANDLE hp = OpenProcess(SYNCHRONIZE, FALSE, expect_ppid);
    if (hp) { WaitForSingleObject(hp, 10000); CloseHandle(hp); }
    Sleep(50);

    typedef LONG (WINAPI *nqip_t)(HANDLE, int, void *, ULONG, ULONG *);
    nqip_t nqip = (nqip_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
    struct { LONG ExitStatus; void *PebBaseAddress; ULONG_PTR AffinityMask; LONG BasePriority; ULONG_PTR UniqueProcessId, InheritedFromUniqueProcessId; } pbi = { 0 }, pbi2 = { 0 };
    LONG st1 = nqip ? nqip(GetCurrentProcess(), 0, &pbi, sizeof pbi, NULL) : -1;

    HANDLE hself = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    LONG st2 = (nqip && hself) ? nqip(hself, 0, &pbi2, sizeof pbi2, NULL) : -1;
    if (hself) CloseHandle(hself);

    DWORD snap_ppid = 0;
    HANDLE sn = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (sn != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe; pe.dwSize = sizeof pe;
        if (Process32FirstW(sn, &pe)) {
            do {
                if (pe.th32ProcessID == GetCurrentProcessId()) { snap_ppid = pe.th32ParentProcessID; break; }
            } while (Process32NextW(sn, &pe));
        }
        CloseHandle(sn);
    }

    char line[160];
    int ok = (st1 == 0 && (DWORD)pbi.InheritedFromUniqueProcessId == expect_ppid &&
              st2 == 0 && (DWORD)pbi2.InheritedFromUniqueProcessId == expect_ppid &&
              snap_ppid == expect_ppid);
    int n = snprintf(line, sizeof line, "GC %s %lu %lu %lu\n", ok ? "OK" : "FAIL",
                     (unsigned long)pbi.InheritedFromUniqueProcessId,
                     (unsigned long)pbi2.InheritedFromUniqueProcessId,
                     (unsigned long)snap_ppid);
    DWORD wr = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), line, (DWORD)n, &wr, NULL);
    return ok ? 0 : 12;
}
static void test_immutable_parent_pid(void)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE r_pipe = NULL, w_pipe = NULL;
    CHECK(CreatePipe(&r_pipe, &w_pipe, &sa, 0));
    if (!r_pipe || !w_pipe) return;
    SetHandleInformation(r_pipe, HANDLE_FLAG_INHERIT, 0);

    WCHAR cmd[MAX_PATH + 32];
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" ppid-mid", self);
    STARTUPINFOW si = { sizeof si };
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = w_pipe;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi));
    CloseHandle(w_pipe);
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    char buf[512] = "";
    DWORD tot = 0, got = 0;
    while (tot + 1 < sizeof buf && ReadFile(r_pipe, buf + tot, (DWORD)(sizeof buf - 1 - tot), &got, NULL) && got) tot += got;
    buf[tot] = 0;
    CloseHandle(r_pipe);

    unsigned long mid_pid = 0, p1 = 0, p2 = 0, p3 = 0;
    const char *ml = strstr(buf, "MID ");
    const char *gl = strstr(buf, "GC OK ");
    CHECK(ml != NULL && sscanf(ml, "MID %lu", &mid_pid) == 1 && mid_pid != 0);
    CHECK(gl != NULL && sscanf(gl, "GC OK %lu %lu %lu", &p1, &p2, &p3) == 3);
    CHECK(p1 == mid_pid && p2 == mid_pid && p3 == mid_pid);
    if (!gl || p1 != mid_pid) printf("ppid output: [%s]\n", buf);
}

/* Topic 340: \\?\GLOBALROOT\Device\HarddiskVolumeN\... NT volume paths resolve cleanly via CreateFileW */
static void test_globalroot_paths(void)
{
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0);
    if (!tmpdir[0] || tmpdir[1] != L':') return;
    DWORD pid = GetCurrentProcessId();
    swprintf(path, MAX_PATH, L"%stt_globalroot_%lu.txt", tmpdir, (unsigned long)pid);
    HANDLE wf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(wf != INVALID_HANDLE_VALUE);
    if (wf == INVALID_HANDLE_VALUE) return;
    static const char msg[] = "globalroot-ok";
    DWORD wr = 0;
    CHECK(WriteFile(wf, msg, sizeof msg - 1, &wr, NULL) && wr == sizeof msg - 1);
    CloseHandle(wf);

    /* QueryDosDeviceW gives the canonical \Device\HarddiskVolumeN for tmpdir's drive */
    WCHAR drv[3] = { tmpdir[0], L':', 0 }, dev[128] = { 0 };
    CHECK(QueryDosDeviceW(drv, dev, 128) > 0 && !_wcsnicmp(dev, L"\\Device\\HarddiskVolume", 22));
    WCHAR full[512];
    const WCHAR *rest = path + 2;   /* starts with '\' */
    const WCHAR *prefixes[] = {
        L"\\\\?\\GLOBALROOT",
        L"\\?\?\\GLOBALROOT",
        L"",
    };
    for (unsigned i = 0; i < sizeof prefixes / sizeof prefixes[0]; i++) {
        swprintf(full, 512, L"%s%s%s", prefixes[i], dev, rest);
        HANDLE rf = CreateFileW(full, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(rf != INVALID_HANDLE_VALUE);
        if (rf != INVALID_HANDLE_VALUE) {
            char buf[32] = { 0 }; DWORD rd = 0;
            CHECK(ReadFile(rf, buf, sizeof buf - 1, &rd, NULL) && rd == sizeof msg - 1 && !strcmp(buf, msg));
            CloseHandle(rf);
        }
    }
    /* \\?\GLOBALROOT\??\C:\... and \\?\GLOBALROOT\GLOBAL??\C:\... forms */
    swprintf(full, 512, L"\\\\?\\GLOBALROOT\\?\?\\%s", path);
    HANDLE rf2 = CreateFileW(full, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(rf2 != INVALID_HANDLE_VALUE);
    if (rf2 != INVALID_HANDLE_VALUE) CloseHandle(rf2);
    swprintf(full, 512, L"\\\\?\\GLOBALROOT\\GLOBAL?\?\\%s", path);
    HANDLE rf3 = CreateFileW(full, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(rf3 != INVALID_HANDLE_VALUE);
    if (rf3 != INVALID_HANDLE_VALUE) CloseHandle(rf3);
    /* Non-existent HarddiskVolume99 fails cleanly */
    HANDLE bad = CreateFileW(L"\\\\?\\GLOBALROOT\\Device\\HarddiskVolume99\\no_such_file.txt",
                             GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(bad == INVALID_HANDLE_VALUE);
    DeleteFileW(path);
}

/* Topic 368: relative executable path with different lpCurrentDirectory (BDO Run 8 Play-button fix)
 * across CreateProcessW, CreateProcessA, and ShellExecuteExW (including empty lpDirectory = L""). */
static void test_relative_exe_with_cwd(void)
{
    WCHAR tmp[MAX_PATH], base[MAX_PATH], bin64[MAX_PATH], other[MAX_PATH], sub_exe[MAX_PATH], top_exe[MAX_PATH];
    WCHAR saved_cwd[MAX_PATH];
    CHECK(GetCurrentDirectoryW(MAX_PATH, saved_cwd) > 0);
    CHECK(GetTempPathW(MAX_PATH, tmp) > 0);
    DWORD pid = GetCurrentProcessId();
    swprintf(base, MAX_PATH, L"%stt_relspawn_%lu", tmp, (unsigned long)pid);
    swprintf(bin64, MAX_PATH, L"%ls\\bin64", base);
    swprintf(other, MAX_PATH, L"%ls\\other", base);
    swprintf(sub_exe, MAX_PATH, L"%ls\\child_app.exe", bin64);
    swprintf(top_exe, MAX_PATH, L"%ls\\here_app.exe", base);
    CreateDirectoryW(base, NULL);
    CreateDirectoryW(bin64, NULL);
    CreateDirectoryW(other, NULL);
    CHECK(CopyFileW(self, sub_exe, FALSE));
    CHECK(CopyFileW(self, top_exe, FALSE));
    CHECK(SetCurrentDirectoryW(base));

    /* 1. Exact BDO Run 8 repro: CreateProcessW(NULL, "bin64/child_app.exe ...", lpCurrentDirectory="bin64") */
    {
        WCHAR cmd[256] = L"bin64/child_app.exe child upcheck 73 - bin64";
        STARTUPINFOW si = { sizeof si };
        PROCESS_INFORMATION pi = { 0 };
        CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, L"bin64", &si, &pi));
        if (pi.hProcess) {
            DWORD ec = 0;
            CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0);
            CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 73);
            if (ec != 73) printf("rel CreateProcessW exit=%lu\n", (unsigned long)ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
    }
    /* 2. CreateProcessA with relative lpApplicationName and a different lpCurrentDirectory */
    {
        char cmd[256] = "bin64\\child_app.exe child upcheck 74 - other";
        STARTUPINFOA si = { sizeof si };
        PROCESS_INFORMATION pi = { 0 };
        CHECK(CreateProcessA("bin64\\child_app.exe", cmd, NULL, NULL, FALSE, 0, NULL, "other", &si, &pi));
        if (pi.hProcess) {
            DWORD ec = 0;
            CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0);
            CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 74);
            if (ec != 74) printf("rel CreateProcessA exit=%lu\n", (unsigned long)ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
    }
    /* 3. Bare filename resolved from parent's CWD "." with lpCurrentDirectory="other" */
    {
        WCHAR cmd[256] = L"here_app.exe child upcheck 75 - other";
        STARTUPINFOW si = { sizeof si };
        PROCESS_INFORMATION pi = { 0 };
        CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, L"other", &si, &pi));
        if (pi.hProcess) {
            DWORD ec = 0;
            CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0);
            CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 75);
            if (ec != 75) printf("bare CreateProcessW exit=%lu\n", (unsigned long)ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
    }
    /* 4 & 5. ShellExecuteExW with relative exe + lpDirectory="other", and empty lpDirectory=L"" */
    {
        typedef struct {
            DWORD cbSize; ULONG fMask; HWND hwnd; LPCWSTR lpVerb, lpFile, lpParameters, lpDirectory; int nShow;
            HINSTANCE hInstApp; void *lpIDList; LPCWSTR lpClass; HKEY hkeyClass; DWORD dwHotKey; HANDLE hIcon; HANDLE hProcess;
        } SEIW_;
        HMODULE sh = LoadLibraryA("shell32.dll");
        BOOL (WINAPI *pShellExecExW)(SEIW_ *) = sh ? (BOOL (WINAPI *)(SEIW_ *))GetProcAddress(sh, "ShellExecuteExW") : NULL;
        CHECK(pShellExecExW != NULL);
        if (pShellExecExW) {
            SEIW_ sei = { 0 };
            sei.cbSize = sizeof sei;
            sei.fMask = 0x40 /* SEE_MASK_NOCLOSEPROCESS */;
            sei.lpFile = L"bin64\\child_app.exe";
            sei.lpParameters = L"child upcheck 76 - other";
            sei.lpDirectory = L"other";
            sei.nShow = SW_SHOWNORMAL;
            CHECK(pShellExecExW(&sei) && sei.hProcess != NULL);
            if (sei.hProcess) {
                DWORD ec = 0;
                CHECK(WaitForSingleObject(sei.hProcess, 15000) == WAIT_OBJECT_0);
                CHECK(GetExitCodeProcess(sei.hProcess, &ec) && ec == 76);
                if (ec != 76) printf("ShellExecuteExW rel exit=%lu\n", (unsigned long)ec);
                CloseHandle(sei.hProcess);
            }
            memset(&sei, 0, sizeof sei);
            sei.cbSize = sizeof sei;
            sei.fMask = 0x40 /* SEE_MASK_NOCLOSEPROCESS */;
            sei.lpFile = L"bin64\\child_app.exe";
            sei.lpParameters = L"child upcheck 77 - -";
            sei.lpDirectory = L"";
            sei.nShow = SW_SHOWNORMAL;
            CHECK(pShellExecExW(&sei) && sei.hProcess != NULL);
            if (sei.hProcess) {
                DWORD ec = 0;
                CHECK(WaitForSingleObject(sei.hProcess, 15000) == WAIT_OBJECT_0);
                CHECK(GetExitCodeProcess(sei.hProcess, &ec) && ec == 77);
                if (ec != 77) printf("ShellExecuteExW empty-dir exit=%lu\n", (unsigned long)ec);
                CloseHandle(sei.hProcess);
            }
        }
        if (sh) FreeLibrary(sh);
    }

    SetCurrentDirectoryW(saved_cwd);
    DeleteFileW(sub_exe);
    DeleteFileW(top_exe);
    RemoveDirectoryW(bin64);
    RemoveDirectoryW(other);
    RemoveDirectoryW(base);
}

/* Topic 372 (D1 + D4): SystemProcessIdInformation (class 88), SystemProcessInformation (class 5),
 * and CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS) must resolve a live non-Titania parent PID. */
static void test_parent_sysinfo_toolhelp(void)
{
    typedef LONG NTSTATUS_;
    typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
    typedef struct { LONG ExitStatus; void *Peb; ULONG_PTR Aff; LONG Pri; ULONG_PTR Pid, Ppid; } PBI_;
    typedef struct { HANDLE Pid; USTR_ ImageName; } PII_;
    NTSTATUS_ (WINAPI *pQip)(HANDLE, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
    NTSTATUS_ (WINAPI *pQsi)(int, void *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    CHECK(pQip && pQsi);
    if (!pQip || !pQsi) return;

    PBI_ pbi = { 0 };
    CHECK(pQip(GetCurrentProcess(), 0, &pbi, sizeof pbi, NULL) == 0);
    DWORD ppid = (DWORD)pbi.Ppid;
    if (ppid <= 1 || ppid == GetCurrentProcessId()) return;

    /* Check if our parent is live and readable via NtQueryInformationProcess(43) */
    HANDLE ph = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ppid);
    if (!ph) return;
    BYTE ibuf[1024]; ULONG ilen = 0;
    NTSTATUS_ q43 = pQip(ph, 43 /* ProcessImageFileNameWin32 */, ibuf, sizeof ibuf, &ilen);
    CloseHandle(ph);
    if (q43 != 0) return;

    /* D1: SystemProcessIdInformation (class 88) must resolve ppid cleanly */
    PII_ pii;
    pii.Pid = (HANDLE)(ULONG_PTR)ppid;
    pii.ImageName.Length = 0; pii.ImageName.MaximumLength = 0; pii.ImageName.Buffer = NULL;
    ULONG ret = 0;
    CHECK(pQsi(88, &pii, sizeof pii, &ret) == (NTSTATUS_)0xC0000004 && (sizeof(void *) == 4 ? pii.ImageName.MaximumLength == 0 : pii.ImageName.MaximumLength > 4));   /* (WoW64: nothing copied back) */
    WCHAR nb[512];
    pii.ImageName.Buffer = nb; pii.ImageName.MaximumLength = sizeof nb;
    CHECK(pQsi(88, &pii, sizeof pii, &ret) == 0 && pii.ImageName.Length > 0 && !wcsncmp(nb, L"\\Device\\", 8));

    /* D4: SystemProcessInformation (class 5) must include ppid */
    ULONG need = 0;
    CHECK(pQsi(5, NULL, 0, &need) == (NTSTATUS_)0xC0000004 && need > 0);
    BYTE *sbuf = (BYTE *)malloc(need + 8192);
    CHECK(sbuf != NULL);
    if (sbuf) {
        ULONG got = 0;
        CHECK(pQsi(5, sbuf, need + 8192, &got) == 0);
        int found_spi = 0;
        ULONG off = 0;
        for (;;) {
            ULONG next_off = *(ULONG *)(sbuf + off);
            ULONG_PTR pid_val = *(ULONG_PTR *)(sbuf + off + (sizeof(void *) == 8 ? 0x50 : 0x44));
            if ((DWORD)pid_val == ppid) { found_spi = 1; break; }
            if (!next_off) break;
            off += next_off;
        }
        CHECK(found_spi);
        free(sbuf);
    }

    /* D4: CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS) must include ppid */
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    CHECK(snap != INVALID_HANDLE_VALUE);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe; pe.dwSize = sizeof pe;
        int found_th = 0;
        if (Process32FirstW(snap, &pe)) {
            do {
                if (pe.th32ProcessID == ppid) { found_th = 1; CHECK(pe.szExeFile[0] != 0 && pe.cntThreads >= 1); break; }
            } while (Process32NextW(snap, &pe));
        }
        CHECK(found_th);
        CloseHandle(snap);
    }
}

/* SystemProcessInformation's CreateTime: fixed for a process's life and no later than its children's, as each sees it
 * (bug: another process was "created" at every query, after its own children: anti-tamper code walking its ancestry
 * took that for a forged process). 0: none, else the CreateTime of pid twice and of self */
static LONGLONG spi_create_time(DWORD pid)
{
    LONG (WINAPI *qsi)(int, void *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    static BYTE b[1 << 20];
    ULONG got = 0;
    if (!qsi || qsi(5, b, sizeof b, &got)) return 0;
    for (ULONG off = 0;;) {
        ULONG next; ULONG_PTR id; LONGLONG ct;
        memcpy(&next, b + off, 4);
        memcpy(&id, b + off + (sizeof(void *) == 8 ? 0x50 : 0x44), sizeof id);
        memcpy(&ct, b + off + 0x20, sizeof ct);   /* CreateTime */
        if ((DWORD)id == pid) return ct;
        if (!next) return 0;
        off += next;
    }
}
static HANDLE ctime_looked(DWORD parent, BOOL make)   /* set when the parent has looked twice */
{
    WCHAR name[40];
    swprintf(name, 40, L"titania-ctime-%lu", parent);
    return make ? CreateEventW(NULL, TRUE, FALSE, name) : OpenEventW(SYNCHRONIZE, FALSE, name);
}
static int ctime_child(DWORD parent)
{
    LONGLONG p1 = spi_create_time(parent), self = spi_create_time(GetCurrentProcessId());
    Sleep(30);
    LONGLONG p2 = spi_create_time(parent);
    FILETIME c, e, k, u;
    GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u);
    LONGLONG gpt = (LONGLONG)(((ULONGLONG)c.dwHighDateTime << 32) | c.dwLowDateTime);
    if (!p1 || !self) return 1;
    if (p1 != p2) return 2;
    if (p1 > self) return 3;
    if (gpt - self > 10000000 || self - gpt > 10000000) return 4;   /* GetProcessTimes agrees (to a second) */
    HANDLE looked = ctime_looked(parent, FALSE);   /* (there is none when another test starts this child) */
    if (looked && WaitForSingleObject(looked, 20000)) return 5;
    return 0;
}
static void test_create_times(void)
{
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" ctime %lu", exe, GetCurrentProcessId());
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    HANDLE looked = ctime_looked(GetCurrentProcessId(), TRUE);   /* the child lives until then (bug: on a busy computer it had ended before the first look, and a process that has ended is not listed) */
    CHECK(looked != NULL);
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    LONGLONG me = spi_create_time(GetCurrentProcessId()), c1 = spi_create_time(pi.dwProcessId);
    Sleep(30);
    LONGLONG c2 = spi_create_time(pi.dwProcessId);
    SetEvent(looked);
    DWORD code = 99;
    WaitForSingleObject(pi.hProcess, 20000); GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(looked);
    if (code) { printf("FAIL: the child's view of CreateTime: %lu\n", code); fails++; }
    CHECK(me && c1 && me <= c1 && c2 == c1);
}

/* STARTUPINFO.lpReserved2 (the CRT's inherited descriptors) is copied into the child: a bad pointer is
 * FALSE + ERROR_NOACCESS before anything starts (bug: an unprobed memcpy mid-spawn faulted and leaked the fds) */
static void test_bad_reserved2(void)
{
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" ctime %lu", exe, GetCurrentProcessId());
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    si.cbReserved2 = 64; si.lpReserved2 = (BYTE *)1;
    SetLastError(0);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS);
    if (ok) { WaitForSingleObject(pi.hProcess, 20000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
    /* a readable block: the child starts (a count of 0 descriptors) */
    BYTE r2[64] = { 0 };
    si.lpReserved2 = r2;
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    if (pi.hProcess) {
        DWORD code = 99;
        CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 0);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
}

static void test_exit_watchdog(void)
{
    /* bug (same game): when DLL_PROCESS_DETACH never returns, the 5 s watchdog must end the process
     * whatever the stopped threads hold; it wrote its message to stderr first and so hung for good
     * when stderr was a pipe nobody reads (a launcher's) */
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE ord, owr, erd, ewr; PROCESS_INFORMATION hp;
    CHECK(CreatePipe(&ord, &owr, &sa, 0) && CreatePipe(&erd, &ewr, &sa, 0));
    SetHandleInformation(ord, HANDLE_FLAG_INHERIT, 0); SetHandleInformation(erd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si = { sizeof si }; si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); si.hStdOutput = owr; si.hStdError = ewr;
    DWORD t0 = GetTickCount();
    CHECK(spawn(L"detachhang", 0, NULL, NULL, &si, &hp));
    CloseHandle(owr); CloseHandle(ewr);
    exit_locks(TRUE);   /* the other end by the watchdog, at the same time */
    DWORD w = WaitForSingleObject(hp.hProcess, 15000), took = GetTickCount() - t0, c = 0;
    CHECK(w == WAIT_OBJECT_0);
    CHECK(took < 9000);
    CHECK(GetExitCodeProcess(hp.hProcess, &c) && c == 11);
    char o[256]; DWORD got = 0, r;
    while (got < sizeof o - 1 && PeekNamedPipe(ord, NULL, 0, NULL, &r, NULL) && r && ReadFile(ord, o + got, sizeof o - 1 - got, &r, NULL) && r) got += r;
    o[got] = 0;
    CHECK(strstr(o, "[dll detach hang]") != NULL);
    if (w != WAIT_OBJECT_0 || c != 11) { printf("detachhang child: wait %lu after %lu ms, code %lu, said: %s\n", w, took, c, o); TerminateProcess(hp.hProcess, 1); }
    CloseHandle(hp.hThread); CloseHandle(hp.hProcess); CloseHandle(ord); CloseHandle(erd);
}

int wmain(int argc, wchar_t **argv)
{
    if (argc > 2 && !wcscmp(argv[1], L"ctime")) return ctime_child(wcstoul(argv[2], NULL, 10));
    if (argc > 1 && !wcscmp(argv[1], L"ppid-mid")) return ppid_mid_child();
    if (argc > 2 && !wcscmp(argv[1], L"ppid-gc")) return ppid_grandchild(wcstoul(argv[2], NULL, 10));
    if (argc > 1 && !wcscmp(argv[1], L"noenv")) return no_titania_env(argc > 2);
    if (argc > 2 && !wcscmp(argv[1], L"xarch")) return xarch(argv[2]);
    if (argc > 1 && !wcscmp(argv[1], L"stubpage")) return stub_page();
    if (argc > 1 && !wcscmp(argv[1], L"exittrace")) return exit_trace(argc > 2 && !wcscmp(argv[2], L"noheader"));
    if (argc > 1 && !wcscmp(argv[1], L"stubpage-reload")) return stub_reload();
    if (argc > 1 && !wcscmp(argv[1], L"hbhold")) return hb_hold();
    if (argc > 2 && !wcscmp(argv[1], L"child")) return child(argc, argv);
    if (argc > 3 && !wcscmp(argv[1], L"hbfetch")) return hb_fetch(windows_id(wcstoul(argv[2], NULL, 0)), wcstoul(argv[3], NULL, 0));
    if (argc > 1 && !wcscmp(argv[1], L"robustchild")) return robust_child();
    GetModuleFileNameW(NULL, self, MAX_PATH);
    if (argc > 2 && !wcscmp(argv[1], L"remotevm-cross")) {   /* this test alone, argv[2]: the other architecture's process.exe */
        test_remote_vm_cross(argv[2]);
        printf(fails ? "PROCESS REMOTEVM CROSS FAIL\n" : "PROCESS REMOTEVM CROSS OK\n");
        return fails;
    }
    static const struct part list[] = { PART(test_child_thread), PART(test_exit_watchdog), PART(test_exit_locks), PART(test_exit_flush_suspended_holder),
        PART(test_robust_shared), PART(test_jobs), PART(test_time_timer_probes), PART(test_nt_threads), PART(test_terminate_starting_thread),
        PART(test_terminate_thread_creator), PART(test_thread_memory), PART(test_thread_creators), PART(test_threads_named), PART(test_threads_suspended), PART(test_threads_suspended_ctx), PART(test_thread_lifetime), PART(test_thread_races), PART(test_suspend_in_locks), PART(test_suspend_in_locks_2),
        PART(test_suspend_edges), PART(test_thread_start_windows), PART(test_regions), PART(test_exit_in_regions), PART(test_region_contexts), PART(test_pe_frame_context),
        PART(test_suspend_in_libc), PART(test_suspend_return_rules), PART(test_initial_context), PART(test_deferred_termination),
        PART(test_suspend_in_dlopen), PART(test_open_ended_thread),
        PART(test_query_full_image_name), PART(test_nt_create_user_process), PART(test_immutable_parent_pid), PART(test_globalroot_paths),
        PART(test_relative_exe_with_cwd), PART(test_parent_sysinfo_toolhelp), PART(test_create_times), PART(test_bad_reserved2) };
    if (!parts(list, sizeof list / sizeof list[0], &fails)) { if (!fails) printf("PROCESS OK\n"); return fails; }
    PROCESS_INFORMATION pi; DWORD code = 0;
    test_ntqip_other();
    test_dup_null_target();
    test_dup_access();
    test_remote_vm();

    /* stdout through a pipe, an explicit environment block, a working directory, a 32-bit exit code */
    {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        HANDLE rd, wr; CHECK(CreatePipe(&rd, &wr, &sa, 0));
        SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
        STARTUPINFOW si = { sizeof si }; si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); si.hStdOutput = wr; si.hStdError = wr;
        static const WCHAR env[] = L"TT_SPAWN_TEST=hello world\0PATH=C:\\windows\\system32\0\0";
        CreateDirectoryW(L"spawn_dir", NULL);
        CHECK(spawn(L"echo \"a b\" c\\\"d \"e\\\\\"", CREATE_UNICODE_ENVIRONMENT, (void *)env, L"spawn_dir", &si, &pi));
        CloseHandle(wr);
        char out[512] = ""; DWORD got = 0, n;
        while (got < sizeof out - 1 && ReadFile(rd, out + got, sizeof out - 1 - got, &n, NULL) && n) got += n;
        out[got] = 0;
        CloseHandle(rd);
        CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0x12345678);
        CHECK(GetProcessId(pi.hProcess) == pi.dwProcessId && pi.dwProcessId != GetCurrentProcessId());
        CHECK(strstr(out, "argc=6 a3=[a b] a4=[c\"d] a5=[e\\] env=[hello world] path=1 cwd=spawn_dir") != NULL);
        if (fails) printf("child said: %s", out);
        /* bug: when the handle broker could not reach the target (it has exited), DuplicateHandle
         * closed an uninitialised reply fd: whatever fd number the stack held, possibly one of ours */
        {
            HANDLE f = CreateFileW(self, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL), d = NULL;
            CHECK(f != INVALID_HANDLE_VALUE);
            for (int i = 0; i < 20; i++) CHECK(!DuplicateHandle(GetCurrentProcess(), f, pi.hProcess, &d, 0, FALSE, DUPLICATE_SAME_ACCESS));
            char mz[2] = ""; DWORD n2 = 0;
            CHECK(SetFilePointer(f, 0, NULL, FILE_BEGIN) == 0 && ReadFile(f, mz, 2, &n2, NULL) && n2 == 2 && mz[0] == 'M' && mz[1] == 'Z');
            CloseHandle(f);
        }
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        RemoveDirectoryW(L"spawn_dir");
    }

    /* bug: ExitProcess ended the process on the spot. Windows stops the other threads, then every
     * attached DLL gets its TLS callbacks and DllMain(DLL_PROCESS_DETACH, lpReserved != NULL), in
     * reverse initialisation order (the DLL before the DLL it imports) */
    {
        char o[8192]; DWORD c = 0;
        CHECK(run_child(L"detach", o, sizeof o, &c) && c == 9);
        const char *tls = strstr(o, "[tls detach]"), *d = strstr(o, "[dll detach exit]"), *e = strstr(o, "[dll detach end]"), *dep = strstr(o, "[dep detach exit]");
        CHECK(tls && d && e && dep && tls < d && d < e && e < dep);
        int during = 0;
        if (d && e) for (const char *p = d; p < e; p++) if (*p == 'W') during++;
        CHECK(during == 0);   /* the busy thread no longer runs */
        /* bug: RtlDllShutdownInProgress was always FALSE, so DXVK's dxgi.dll (DxvkDevice's destructor)
         * waited at process exit for its submission threads, which ExitProcess had stopped */
        CHECK(strstr(o, "[running 0]") != NULL);
        CHECK(d && strstr(d, "[shutdown 1]") != NULL);
        if (!(tls && d && e && dep) || during) printf("detach child said: %s\n", o);
    }
    /* bug (4Classic's TClient.exe kept running after its in-game quit): the threads ExitProcess stops
     * never ended for the program, so a DLL_PROCESS_DETACH that joins one (DXVK, VKD3D-Proton) blocked.
     * Windows terminates them: the wait returns at once, the exit code is the process's, mutexes they
     * owned are abandoned */
    {
        char o[512]; DWORD c = 0, t0 = GetTickCount();
        CHECK(run_child(L"detachjoin", o, sizeof o, &c) && c == 10);
        DWORD took = GetTickCount() - t0;
        CHECK(strstr(o, "[join 0 code 10 mutex 0x80]") != NULL);
        CHECK(took < 4000);   /* not the 5 s watchdog */
        if (!strstr(o, "[join 0 code 10 mutex 0x80]") || took >= 4000) printf("detachjoin child (%lu ms, code %lu) said: %s\n", took, c, o);
    }
    /* bug: ExitThread on the main thread ended the process. Windows: the process lives on until its
     * last thread ends and takes that thread's exit code */
    {
        char o[256]; DWORD c = 0;
        CHECK(run_child(L"mainexit", o, sizeof o, &c) && c == 42 && strstr(o, "[worker done]"));
        if (c != 42) printf("mainexit child: exit code %lu, said: %s\n", c, o);
        /* the main thread did not count as a live thread once terminated: the process never ended */
        CHECK(run_child(L"mainterm", o, sizeof o, &c) && c == 43 && strstr(o, "[killer done]"));
        if (c != 43) printf("mainterm child: exit code %lu, said: %s\n", c, o);
    }

    /* CREATE_SUSPENDED: nothing runs before ResumeThread */
    {
        DeleteFileW(L"spawn_touched");
        CHECK(spawn(L"touch spawn_touched", CREATE_SUSPENDED, NULL, NULL, NULL, &pi));
        CHECK(WaitForSingleObject(pi.hProcess, 500) == WAIT_TIMEOUT);
        CHECK(GetFileAttributesW(L"spawn_touched") == INVALID_FILE_ATTRIBUTES);
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == STILL_ACTIVE);
        CHECK(ResumeThread(pi.hThread) == 1);
        CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 5);
        CHECK(DeleteFileW(L"spawn_touched"));
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }

    /* TerminateProcess sets the exit code; OpenProcess on the child waits too */
    {
        CHECK(spawn(L"sleep", 0, NULL, NULL, NULL, &pi));
        HANDLE again = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
        CHECK(again != NULL);
        CHECK(TerminateProcess(pi.hProcess, 77));
        CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 77);
        CHECK(again && WaitForSingleObject(again, 5000) == WAIT_OBJECT_0);
        /* a process that has ended cannot be ended (bug: TRUE) */
        SetLastError(0); CHECK(!TerminateProcess(pi.hProcess, 78) && GetLastError() == ERROR_ACCESS_DENIED);
        LONG (WINAPI *nt_terminate)(HANDLE, LONG) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtTerminateProcess");
        CHECK(nt_terminate(pi.hProcess, 78) == (LONG)0xC000010A /* STATUS_PROCESS_IS_TERMINATING */);
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 77);
        if (again) CloseHandle(again);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    /* bug: TerminateProcess on a child that had just ended by itself (its pipes closed, its end not yet
     * noticed) overwrote the exit code the child had published: the first end must win */
    {
        int wrong = 0;
        for (int i = 0; i < 10; i++) {
            SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
            HANDLE rd, wr; CHECK(CreatePipe(&rd, &wr, &sa, 0));
            SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
            STARTUPINFOW si = { sizeof si }; si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); si.hStdOutput = wr; si.hStdError = wr;
            CHECK(spawn(L"stdio", 0, NULL, NULL, &si, &pi));
            CloseHandle(wr);
            char b[8]; DWORD n;
            while (ReadFile(rd, b, sizeof b, &n, NULL) && n) {}   /* EOF: the child has exited */
            CloseHandle(rd);
            TerminateProcess(pi.hProcess, 77);
            CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
            if (!GetExitCodeProcess(pi.hProcess, &code) || code != 3) wrong++;
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (wrong) printf("TerminateProcess after the child's own exit: %d of 10 exit codes overwritten\n", wrong);
        CHECK(wrong == 0);
    }

    /* bug: a job kept counting (and holding) members that had exited: ActiveProcesses and the process
     * id list included them. Windows (Wine's server): ActiveProcesses drops, TotalProcesses stays, the
     * id list skips ended processes, IsProcessInJob still names the job */
    {
        HANDLE job = CreateJobObjectW(NULL, NULL);
        CHECK(spawn(L"envcheck", CREATE_SUSPENDED, NULL, NULL, NULL, &pi));
        CHECK(AssignProcessToJobObject(job, pi.hProcess));
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION acc; DWORD rl = 0;
        CHECK(QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &acc, sizeof acc, &rl) && acc.TotalProcesses == 1 && acc.ActiveProcesses == 1);
        struct { DWORD n, listed; ULONG_PTR pid[4]; } ids;
        CHECK(QueryInformationJobObject(job, JobObjectBasicProcessIdList, &ids, sizeof ids, &rl) && ids.n == 1 && ids.listed == 1 && ids.pid[0] == pi.dwProcessId);
        ResumeThread(pi.hThread);
        CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
        Sleep(100);   /* the exit is reported to the job right after the process is signalled */
        CHECK(QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &acc, sizeof acc, &rl) && acc.TotalProcesses == 1 && acc.ActiveProcesses == 0);
        CHECK(QueryInformationJobObject(job, JobObjectBasicProcessIdList, &ids, sizeof ids, &rl) && ids.n == 0 && ids.listed == 0);
        BOOL in = FALSE; CHECK(IsProcessInJob(pi.hProcess, job, &in) && in);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        CloseHandle(job);
    }

    /* Win11 ObDuplicateObject: pseudo handles (-1, -2) are not valid in another process's handle table
     * (no remote pseudo-handle hijack), and the remote broker rejects them cleanly without crashing. */
    {
        CHECK(spawn(L"sleep", 0, NULL, NULL, NULL, &pi));
        HANDLE h = (HANDLE)0x1234;
        SetLastError(0);
        CHECK(!DuplicateHandle(pi.hProcess, (HANDLE)(LONG_PTR)-2, GetCurrentProcess(), &h, 0, FALSE, DUPLICATE_SAME_ACCESS) &&
              GetLastError() == ERROR_INVALID_HANDLE && !h);
        h = (HANDLE)0x1234;
        SetLastError(0);
        CHECK(!DuplicateHandle(pi.hProcess, (HANDLE)(LONG_PTR)-1, GetCurrentProcess(), &h, 0, FALSE, DUPLICATE_SAME_ACCESS) &&
              GetLastError() == ERROR_INVALID_HANDLE && !h);
        CHECK(WaitForSingleObject(pi.hProcess, 300) == WAIT_TIMEOUT);   /* still running */
        CHECK(TerminateProcess(pi.hProcess, 1));
        WaitForSingleObject(pi.hProcess, 20000);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }

    /* a kill-on-close job ends its members when the last handle closes */
    {
        HANDLE job = CreateJobObjectW(NULL, NULL);
        CHECK(job != NULL);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 };
        li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        CHECK(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li));
        CHECK(spawn(L"sleep", 0, NULL, NULL, NULL, &pi));
        CHECK(AssignProcessToJobObject(job, pi.hProcess));
        BOOL in = FALSE; CHECK(IsProcessInJob(pi.hProcess, job, &in) && in);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION q; DWORD rl = 0;
        CHECK(QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &q, sizeof q, &rl) &&
              q.BasicLimitInformation.LimitFlags == JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE);
        CloseHandle(job);
        CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }

    /* SECURITY_ATTRIBUTES.bInheritHandle counts whatever nLength says (bug: { 0, NULL, TRUE }, as WiX
     * Burn passes for the file handle its clean-room child reads, made a non-inheritable handle) */
    {
        SECURITY_ATTRIBUTES sa0 = { 0, NULL, TRUE }, saf = { sizeof saf, NULL, FALSE };
        DWORD fl = 0;
        HANDLE f = CreateFileW(self, GENERIC_READ, FILE_SHARE_READ, &sa0, OPEN_EXISTING, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE && GetHandleInformation(f, &fl) && (fl & HANDLE_FLAG_INHERIT));
        CloseHandle(f);
        f = CreateFileW(self, GENERIC_READ, FILE_SHARE_READ, &saf, OPEN_EXISTING, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE && GetHandleInformation(f, &fl) && !(fl & HANDLE_FLAG_INHERIT));
        CloseHandle(f);
        HANDLE e = CreateEventW(&sa0, TRUE, FALSE, NULL);
        CHECK(e && GetHandleInformation(e, &fl) && (fl & HANDLE_FLAG_INHERIT));
        CloseHandle(e);
    }

    /* bug: CreateProcessA dropped CREATE_UNICODE_ENVIRONMENT and parsed a UTF-16 block as ANSI:
     * the child got an empty environment */
    {
        char cmd[1024]; snprintf(cmd, sizeof cmd, "\"%ls\" child envcheck", self);
        STARTUPINFOA sia = { sizeof sia };
        static const WCHAR wenv[] = L"TT_SPAWN_TEST=wide\0OTHER=1\0";
        PROCESS_INFORMATION pia;
        DWORD code = 0;
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_UNICODE_ENVIRONMENT, (void *)wenv, NULL, &sia, &pia));
        CHECK(WaitForSingleObject(pia.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pia.hProcess, &code) && code == 7);
        CloseHandle(pia.hProcess); CloseHandle(pia.hThread);
    }

    /* standard handles of a child */
    {
        SECURITY_ATTRIBUTES sai = { sizeof sai, NULL, TRUE };
        WCHAR cmd[1024]; swprintf(cmd, 1024, L"\"%ls\" child stdio", self);
        char got[16]; DWORD n, code = 0;
        PROCESS_INFORMATION pis;
        /* bug: without STARTF_USESTDHANDLES the child always got the host's fds 0-2, not the parent's
         * current (inheritable) std handles: the SetStdHandle redirection pattern lost the output */
        HANDLE r, w, old_out = GetStdHandle(STD_OUTPUT_HANDLE);
        CHECK(CreatePipe(&r, &w, &sai, 0));
        CHECK(SetStdHandle(STD_OUTPUT_HANDLE, w));
        STARTUPINFOW s1 = { sizeof s1 };
        CHECK(CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &s1, &pis));
        SetStdHandle(STD_OUTPUT_HANDLE, old_out);
        CloseHandle(w);
        CHECK(WaitForSingleObject(pis.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pis.hProcess, &code) && code == 3);
        memset(got, 0, sizeof got);
        CHECK(ReadFile(r, got, sizeof got - 1, &n, NULL) && !strcmp(got, "O"));
        CloseHandle(r); CloseHandle(pis.hProcess); CloseHandle(pis.hThread);
        /* bug: the std dup2s ran in order, so hStdError = the parent's stdout (fd 1) read fd 1 after
         * hStdOutput had replaced it: stderr went into the pipe too */
        CHECK(CreatePipe(&r, &w, &sai, 0));
        STARTUPINFOW s2 = { sizeof s2 };
        s2.dwFlags = STARTF_USESTDHANDLES;
        s2.hStdInput = GetStdHandle(STD_INPUT_HANDLE); s2.hStdOutput = w; s2.hStdError = old_out;
        CHECK(CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &s2, &pis));
        CloseHandle(w);
        CHECK(WaitForSingleObject(pis.hProcess, 20000) == WAIT_OBJECT_0);
        memset(got, 0, sizeof got);
        CHECK(ReadFile(r, got, sizeof got - 1, &n, NULL) && !strcmp(got, "O"));
        CloseHandle(r); CloseHandle(pis.hProcess); CloseHandle(pis.hThread);
    }

    /* ExpandEnvironmentStrings */
    {
        char buf[256];
        SetEnvironmentVariableA("TT_EXPAND", "val");
        CHECK(ExpandEnvironmentStringsA("a%TT_EXPAND%b", buf, sizeof buf) == 6 && !strcmp(buf, "avalb"));
        /* Win11 26100 (S121-LC-29, S126-RP-04): an unknown %NAME% keeps "%NAME" and its closing '%' may open the next variable */
        CHECK(ExpandEnvironmentStringsA("%TT_NOPE%TT_EXPAND%", buf, sizeof buf) == 12 && !strcmp(buf, "%TT_NOPEval"));
        CHECK(ExpandEnvironmentStringsA("%TT_NOPE%%TT_EXPAND%", buf, sizeof buf) == 13 && !strcmp(buf, "%TT_NOPE%val"));
        CHECK(ExpandEnvironmentStringsA("%TT_NOPE% %% %TT_EXPAND%", buf, sizeof buf) == 17 && !strcmp(buf, "%TT_NOPE% %% val"));
        CHECK(ExpandEnvironmentStringsA("50% off", buf, sizeof buf) == 8 && !strcmp(buf, "50% off"));   /* unfinished name */
        WCHAR wb[64];
        CHECK(ExpandEnvironmentStringsW(L"%TT_NOPE%TT_EXPAND%", wb, 64) == 12 && !wcscmp(wb, L"%TT_NOPEval"));
        CHECK(ExpandEnvironmentStringsW(L"%TT_NOPE% %% %TT_EXPAND%", wb, 64) == 17 && !wcscmp(wb, L"%TT_NOPE% %% val"));
        SetEnvironmentVariableA("TT_EXPAND", NULL);
    }
    /* bug: a buffer too small got nothing at all and the A function returned the plain size. Windows
     * (Wine's kernel32/tests/environ.c tables): the W function copies what fits (a variable's value
     * whole or not at all, a NUL right after it or where it would start) and returns the size needed;
     * the A function needs one byte more than the result, writes only a NUL and returns size + 1
     * when that is missing. The last error stays. */
    {
        static const struct { const WCHAR *in, *out; int count, ret; } tw[] = {
            { L"Long long value", L"abcdefghijklmnopqrstuv", 0, 16 }, { L"Long long value", L"abcdefghijklmnopqrstuv", 1, 16 },
            { L"Long long value", L"Lbcdefghijklmnopqrstuv", 2, 16 }, { L"Long long value", L"Long long valuopqrstuv", 15, 16 },
            { L"Long long value", L"Long long value", 16, 16 }, { L"Long long value", L"Long long value", 17, 16 },
            { L"%TVAR% long long", L"abcdefghijklmnopqrstuv", 0, 15 }, { L"%TVAR% long long", L"", 1, 15 },
            { L"%TVAR% long long", L"", 4, 15 }, { L"%TVAR% long long", L"WINE", 5, 15 },
            { L"%TVAR% long long", L"WINE fghijklmnopqrstuv", 6, 15 }, { L"%TVAR% long long", L"WINE long long", 15, 15 },
            { L"%TVAR%%TVAR% long", L"WINE", 8, 14 }, { L"%TVAR%%TVAR% long", L"WINEWINE", 9, 14 },
            { L"%TVAR%%TVAR% long", L"WINEWINE jklmnopqrstuv", 10, 14 }, { L"%TVAR% %TVAR% long", L"WINE ", 9, 15 },
            { L"%TVAR% %TVAR% long", L"WINE WINE lonnopqrstuv", 14, 15 }, { L"%TVAR2% long long", L"%bcdefghijklmnopqrstuv", 2, 18 },
            { L"%TVAR2% long long", L"%TVAR2ghijklmnopqrstuv", 7, 18 }, { L"%TVAR2% long long", L"%TVAR2% ijklmnopqrstuv", 9, 18 },
            { L"%TVAR2% long long", L"%TVAR2% long long", 18, 18 }, { L"%TVAR long long", L"%Tcdefghijklmnopqrstuv", 3, 16 },
            { L"%TVAR long long", L"%TVAR long long", 16, 16 },
        };
        static const struct { const char *in, *out; int count, ret; } ta[] = {
            { "Long long value", "", 0, 17 }, { "Long long value", "", 2, 17 }, { "Long long value", "", 16, 17 },
            { "Long long value", "Long long value", 17, 16 }, { "%TVAR% long long", "", 5, 16 }, { "%TVAR% long long", "", 15, 16 },
            { "%TVAR% long long", "WINE long long", 16, 15 }, { "%TVAR%%TVAR% long", "", 14, 15 }, { "%TVAR%%TVAR% long", "WINEWINE long", 15, 14 },
            { "%TVAR2% long long", "", 18, 19 }, { "%TVAR2% long long", "%TVAR2% long long", 19, 18 },
            { "%TVAR long long", "", 16, 17 }, { "%TVAR long long", "%TVAR long long", 17, 16 },
        };
        WCHAR wb[64]; char ab[64];
        SetEnvironmentVariableA("TVAR", "WINE");
        SetEnvironmentVariableA("TVAR2", NULL);
        SetLastError(0xdeadbeef);
        CHECK(ExpandEnvironmentStringsW(L"Long long value", NULL, 0) == 16 && GetLastError() == 0xdeadbeef);
        for (int i = 0; i < (int)(sizeof tw / sizeof tw[0]); i++) {
            wcscpy(wb, L"abcdefghijklmnopqrstuv");
            SetLastError(0xdeadbeef);
            DWORD r = ExpandEnvironmentStringsW(tw[i].in, wb, tw[i].count);
            if (r != (DWORD)tw[i].ret || wcscmp(wb, tw[i].out) || GetLastError() != 0xdeadbeef) { printf("W %d: %lu [%ls] %lu\n", i, r, wb, GetLastError()); fails++; }
        }
        for (int i = 0; i < (int)(sizeof ta / sizeof ta[0]); i++) {
            strcpy(ab, "abcdefghijklmnopqrstuv");
            SetLastError(0xdeadbeef);
            DWORD r = ExpandEnvironmentStringsA(ta[i].in, ab, ta[i].count);
            if (r != (DWORD)ta[i].ret || strcmp(ab, ta[i].out) || GetLastError() != 0xdeadbeef) { printf("A %d: %lu [%s] %lu\n", i, r, ab, GetLastError()); fails++; }
        }
        CHECK(ExpandEnvironmentStringsA(NULL, ab, sizeof ab) == 1 && !ab[0]);   /* NULL source: empty */
        SetEnvironmentVariableA("TVAR", NULL);
    }
    /* bug: a NULL name crashed Get/SetEnvironmentVariable (strlen(NULL)) */
    {
        char buf[64]; WCHAR wb[64];
        SetLastError(0xdeadbeef); CHECK(GetEnvironmentVariableA(NULL, NULL, 0) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
        SetLastError(0xdeadbeef); CHECK(GetEnvironmentVariableA(NULL, buf, sizeof buf) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
        SetLastError(0xdeadbeef); CHECK(GetEnvironmentVariableW(NULL, wb, 64) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
        SetLastError(0xdeadbeef); CHECK(GetEnvironmentVariableA("", buf, sizeof buf) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
        SetLastError(0xdeadbeef); CHECK(!SetEnvironmentVariableA(NULL, "x") && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
        SetLastError(0xdeadbeef); CHECK(!SetEnvironmentVariableW(NULL, L"x") && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
        CHECK(SetEnvironmentVariableA("TT_ENV_OK", "1") && GetEnvironmentVariableA("TT_ENV_OK", buf, sizeof buf) == 1 && !strcmp(buf, "1"));
        CHECK(GetEnvironmentVariableA("TT_ENV_OK", buf, 1) == 2);   /* too small: the size with the terminator */
        CHECK(SetEnvironmentVariableA("TT_ENV_OK", NULL));
    }

    /* errors */
    WCHAR bad[] = L"C:\\no\\such\\program.exe";
    STARTUPINFOW si = { sizeof si };
    CHECK(!CreateProcessW(NULL, bad, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(OpenProcess(SYNCHRONIZE, FALSE, 0x7FFFFFF0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);

    /* GetProcessTimes/GetThreadTimes: creation times are real (bug: 0, i.e. 1601, so 4Classic logged its
     * login screen "13440522713044 ms after process start"), CPU time counts, bad handles fail */
    {
        FILETIME c, e, k, u, now; ULARGE_INTEGER cn, nn, kn, un;
        /* spin until this thread has run for 120 ms: QPC polls less than 0.5 ms apart are time on
         * the CPU, longer gaps are a loaded machine running something else (a wall-clock spin got
         * less than 50 ms of CPU time on an oversubscribed machine) */
        LARGE_INTEGER qf, q0, q1, qs; QueryPerformanceFrequency(&qf); QueryPerformanceCounter(&q0); qs = q0;
        LONGLONG ran = 0;
        while (ran < qf.QuadPart * 120 / 1000 && q0.QuadPart - qs.QuadPart < qf.QuadPart * 20) {
            QueryPerformanceCounter(&q1);
            if (q1.QuadPart - q0.QuadPart < qf.QuadPart / 2000) ran += q1.QuadPart - q0.QuadPart;
            q0 = q1;
        }
        CHECK(ran >= qf.QuadPart * 120 / 1000);
        GetSystemTimeAsFileTime(&now);
        CHECK(GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u));
        cn.LowPart = c.dwLowDateTime; cn.HighPart = c.dwHighDateTime; nn.LowPart = now.dwLowDateTime; nn.HighPart = now.dwHighDateTime;
        kn.LowPart = k.dwLowDateTime; kn.HighPart = k.dwHighDateTime; un.LowPart = u.dwLowDateTime; un.HighPart = u.dwHighDateTime;
        CHECK(cn.QuadPart <= nn.QuadPart + 10000000ull && nn.QuadPart - cn.QuadPart < 3600ull * 10000000ull);
        CHECK(!e.dwLowDateTime && !e.dwHighDateTime);
        CHECK(kn.QuadPart + un.QuadPart >= 500000);   /* >= 50 ms of the 120 ms on the CPU */
        ULARGE_INTEGER pc = cn;
        CHECK(GetThreadTimes(GetCurrentThread(), &c, &e, &k, &u));
        cn.LowPart = c.dwLowDateTime; cn.HighPart = c.dwHighDateTime; un.LowPart = u.dwLowDateTime; un.HighPart = u.dwHighDateTime;
        kn.LowPart = k.dwLowDateTime; kn.HighPart = k.dwHighDateTime;
        CHECK(cn.QuadPart + 10000000ull >= pc.QuadPart && cn.QuadPart <= nn.QuadPart + 10000000ull && kn.QuadPart + un.QuadPart >= 500000);
        HANDLE th = CreateThread(NULL, 0, late_worker, NULL, 0, NULL);
        CHECK(GetThreadTimes(th, &c, &e, &k, &u));
        ULARGE_INTEGER tc; tc.LowPart = c.dwLowDateTime; tc.HighPart = c.dwHighDateTime;
        CHECK(tc.QuadPart + 10000000ull >= nn.QuadPart && tc.QuadPart <= nn.QuadPart + 600000000ull);   /* created after "now" */
        WaitForSingleObject(th, INFINITE); CloseHandle(th);
        SetLastError(0xdeadbeef); CHECK(!GetProcessTimes((HANDLE)(UINT_PTR)0x1234, &c, &e, &k, &u) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0xdeadbeef); CHECK(!GetThreadTimes((HANDLE)(UINT_PTR)0x1234, &c, &e, &k, &u) && GetLastError() == ERROR_INVALID_HANDLE);
    }
    if (!fails) printf("PROCESS OK\n");
    return fails;
}
