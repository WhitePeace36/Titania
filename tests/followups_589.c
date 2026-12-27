/* Topic 589: the review findings left over from topics 583, 584 and 587. Each block names the bug it guards. */
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <wincred.h>
#include <excpt.h>
#include "k32_names.h"

#pragma GCC diagnostic ignored "-Winfinite-recursion"
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

/* ---- structured exception handling without a compiler that has __try: guarded(fn) is
 * __try { fn(); return 0; } __except (filter(...)) { return 1; } */
static DWORD seen_code, seen_limit_ok;
static char *seen_dealloc;
#define DEALLOC(tib) (*(char **)((char *)(tib) + (sizeof(void *) == 8 ? 0x1478 : 0xe0c)))
static void seen(const EXCEPTION_RECORD *rec)
{
    char room[2048];   /* what a filter of the program's uses of the room left */
    memset(room, rec->ExceptionCode & 0xff, sizeof room);
    __asm__ volatile("" : : "r"(room) : "memory");
    seen_code = rec->ExceptionCode;
    seen_limit_ok = (char *)((NT_TIB *)NtCurrentTeb())->StackLimit == seen_dealloc + 0x1000;
}
#ifdef __x86_64__
__attribute__((used)) long CALLBACK filter(EXCEPTION_POINTERS *e) { seen(e->ExceptionRecord); return EXCEPTION_EXECUTE_HANDLER; }
int guarded(void (*fn)(void));
__asm__(".text\n.globl guarded\n.def guarded; .scl 2; .type 32; .endef\n.seh_proc guarded\nguarded:\n"
    "\tsubq $40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n"
    "gs_begin:\n\tcall *%rcx\n\tnop\ngs_end:\n\txorl %eax, %eax\n\taddq $40, %rsp\n\tret\n"
    "gs_except:\n\tmovl $1, %eax\n\taddq $40, %rsp\n\tret\n"
    "\t.seh_handler __C_specific_handler, @except, @unwind\n\t.seh_handlerdata\n\t.long 1\n\t.rva gs_begin, gs_end, filter, gs_except\n\t.text\n\t.seh_endproc\n");
DWORD call_on_stack(DWORD (*fn)(void *), void *arg, void *stack_top);
__asm__(".text\n.globl call_on_stack\ncall_on_stack:\n\tpush %rbp\n\tmov %rsp,%rbp\n\tmov %rcx,%rax\n\tmov %rdx,%rcx\n"
        "\tmov %r8,%rsp\n\tand $-16,%rsp\n\tsub $32,%rsp\n\tcall *%rax\n\tmov %rbp,%rsp\n\tpop %rbp\n\tret\n");
#else
struct frame { void *next; void *handler; void *jb[5]; };
static EXCEPTION_DISPOSITION __cdecl on_exception(EXCEPTION_RECORD *rec, void *fr, CONTEXT *ctx, void *disp)
{
    (void)ctx; (void)disp;
    if (rec->ExceptionFlags & 6) return ExceptionContinueSearch;   /* EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND */
    seen(rec);
    RtlUnwind(fr, NULL, rec, NULL);
    __builtin_longjmp(((struct frame *)fr)->jb, 1);
}
static __attribute__((noinline)) int guarded(void (*fn)(void))
{
    struct frame f;
    f.handler = (void *)on_exception;
    if (__builtin_setjmp(f.jb)) { __asm__ volatile("movl %0, %%fs:0" : : "r"(f.next)); return 1; }
    __asm__ volatile("movl %%fs:0, %0" : "=r"(f.next));
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&f) : "memory");
    fn();
    __asm__ volatile("movl %0, %%fs:0" : : "r"(f.next) : "memory");
    return 0;
}
DWORD call_on_stack(DWORD (*fn)(void *), void *arg, void *stack_top);
__asm__(".text\n.globl _call_on_stack\n_call_on_stack:\n\tpush %ebp\n\tmov %esp,%ebp\n\tmov 8(%ebp),%eax\n\tmov 12(%ebp),%edx\n"
        "\tmov 16(%ebp),%esp\n\tand $-16,%esp\n\tsub $12,%esp\n\tpush %edx\n\tcall *%eax\n\tmov %ebp,%esp\n\tpop %ebp\n\tret\n");
#endif

/* ---- the end of a stack the program reserved itself, and of a fiber's, reached by a real recursion:
 * STATUS_STACK_OVERFLOW, caught by __except, as often as _resetstkoflw puts the guard back (bugs: the dispatcher's
 * frames did not fit into the page left and the process ended; the runtime's own code used the last guard up and the
 * program never heard of it; its __chkstk swallowed the overflow; _resetstkoflw did nothing on such a stack) */
static volatile int sink;
static __attribute__((noinline)) int recurse_small(volatile int n) { volatile char pad[300]; pad[0] = (char)n; return recurse_small(n + 1) + pad[0]; }
static __attribute__((noinline)) int recurse_large(volatile int n) { volatile char pad[9000]; pad[0] = (char)n; pad[8999] = 1; return recurse_large(n + 1) + pad[0]; }
static __attribute__((noinline)) int recurse_api(volatile int n)
{
    SYSTEMTIME st; char buf[32]; WCHAR path[32];
    GetLocalTime(&st); wsprintfA(buf, "%d", n);
    if (!(n & 15)) GetFullPathNameW(L"x", 32, path, NULL);
    return recurse_api(n + 1) + buf[0];
}
void *p_chkstk;
int recurse_chkstk(volatile int n);   /* a level of a program that imports ntdll's stack probe: 5000 bytes of locals */
#ifdef __x86_64__
__asm__(".text\n.globl recurse_chkstk\n.def recurse_chkstk; .scl 2; .type 32; .endef\n.seh_proc recurse_chkstk\nrecurse_chkstk:\n"
    "\tpushq %rbp\n\t.seh_pushreg %rbp\n\tmovq %rsp, %rbp\n\t.seh_setframe %rbp, 0\n\t.seh_endprologue\n"
    "\tmovl $5008, %eax\n\tcall *p_chkstk(%rip)\n\tsubq %rax, %rsp\n\tcall recurse_chkstk\n\tnop\n\tmovq %rbp, %rsp\n\tpopq %rbp\n\tret\n\t.seh_endproc\n");
#else
__asm__(".text\n.globl _recurse_chkstk\n_recurse_chkstk:\n\tpushl %ebp\n\tmovl %esp, %ebp\n\tmovl $5008, %eax\n\tcall *_p_chkstk\n"
    "\tcall _recurse_chkstk\n\tmovl %ebp, %esp\n\tpopl %ebp\n\tret\n");
#endif
static int (*recurse_fn)(volatile int);
static void run_recursion(void) { sink = recurse_fn(0); }
static const char *stack_name;
static DWORD overflow_rounds(void *arg)
{
    static int (*const fns[])(volatile int) = { recurse_small, recurse_large, recurse_api, recurse_chkstk };
    int program_stack = arg != NULL;
    DWORD ok = 0;
    for (int k = 0; k < 4; k++)
        for (int round = 0; round < 3; round++) {
            recurse_fn = fns[k]; seen_code = 0;
            int got = guarded(run_recursion);
            int good = got && seen_code == 0xC00000FD /* STATUS_STACK_OVERFLOW */ && (!program_stack || seen_limit_ok);
            if (!good) printf("FAIL %s: recursion %d round %d: caught %d, code %#lx, limit ok %lu\n", stack_name, k, round, got, seen_code, seen_limit_ok);
            int again = _resetstkoflw();
            if (!again) printf("FAIL %s: _resetstkoflw after recursion %d round %d\n", stack_name, k, round);
            ok += good && again == 1;
            if (!good) return ok;
        }
    return ok;
}
static char *stack_at;   /* NULL: anywhere */
static void program_stack(size_t size)
{
    char *stack = VirtualAlloc(stack_at, size, MEM_RESERVE, PAGE_READWRITE), *top = stack + size;
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    char *old_dealloc = DEALLOC(tib); void *old_base = tib->StackBase, *old_limit = tib->StackLimit;
    char name[64];
    CHECK(stack && VirtualAlloc(top - 0x1000, 0x1000, MEM_COMMIT, PAGE_READWRITE) && VirtualAlloc(top - 0x2000, 0x1000, MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD));
    if (!stack) return;
    sprintf(name, "a program's stack of %u KiB", (unsigned)(size >> 10)); stack_name = name;
    seen_dealloc = stack;
    DEALLOC(tib) = stack; tib->StackBase = top; tib->StackLimit = top - 0x1000;
    DWORD ok = call_on_stack(overflow_rounds, "", top);
    char *limit = tib->StackLimit;
    DEALLOC(tib) = old_dealloc; tib->StackBase = old_base; tib->StackLimit = old_limit;
    CHECK(ok == 12);
    /* the last _resetstkoflw armed a guard below StackLimit; the lowest page stays reserved */
    MEMORY_BASIC_INFORMATION mbi;
    CHECK(limit > stack + 0x1000 && VirtualQuery(limit - 0x1000, &mbi, sizeof mbi) && mbi.Protect == (PAGE_READWRITE | PAGE_GUARD));
    CHECK(VirtualQuery(stack, &mbi, sizeof mbi) && mbi.State == MEM_RESERVE);
    VirtualFree(stack, 0, MEM_RELEASE);
}
static void *main_fiber;
static DWORD fiber_ok;
/* A fiber reaches the end of its stack in SwitchToFiber, each time to a fiber that overflows too and is resumed: each gets
 * its own overflow (bug: the pending one stayed with the thread: lost, or an access violation at a bogus address). The
 * guarantee for overflow handlers is a fiber's own, and the stack is as large as the program asked for. */
static void *peer_fiber;
static int peer_bad, peer_rounds;
static __attribute__((noinline)) int recurse_switch(volatile int n)
{
    volatile char pad[64]; pad[0] = (char)n;
    /* the last page above the room for the overflow (StackLimit was fixed there; now it goes down with the stack, as recorded: sweep441 q1440.fiber.*) */
    if ((char *)&pad < DEALLOC(NtCurrentTeb()) + 0x8000 + 0x1000) SwitchToFiber(peer_fiber);
    return recurse_switch(n + 1) + pad[0];
}
static void CALLBACK peer_proc(void *arg)
{
    for (;;) {
        recurse_fn = recurse_api; seen_code = 0; peer_rounds++;
        if (!guarded(run_recursion) || seen_code != 0xC00000FD || !_resetstkoflw()) peer_bad++;
        SwitchToFiber(arg);
    }
}
static void CALLBACK switch_proc(void *arg)
{
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    ULONG n = 0x4000;
    (void)arg;
    CHECK((char *)tib->StackBase - (char *)tib->StackLimit >= 0x40000);
    CHECK(SetThreadStackGuarantee(&n) && n == 0);
    peer_fiber = CreateFiber(0x40000, peer_proc, GetCurrentFiber());
    CHECK(peer_fiber != NULL);
    for (int k = 0; k < 2; k++) {
        recurse_fn = recurse_switch; seen_code = 0;
        int got = guarded(run_recursion);
        CHECK(got && seen_code == 0xC00000FD);
        CHECK(_resetstkoflw() == 1);
    }
    CHECK(peer_rounds > 0 && peer_bad == 0);
    n = 0; CHECK(SetThreadStackGuarantee(&n) && n == 0x4000);
    DeleteFiber(peer_fiber);
    SwitchToFiber(main_fiber);
}
static DWORD WINAPI switching_thread(void *arg)
{
    ULONG n = 0;
    (void)arg;
    main_fiber = ConvertThreadToFiber(NULL);
    void *f = CreateFiber(0x40000, switch_proc, NULL);
    SwitchToFiber(f);
    CHECK(SetThreadStackGuarantee(&n) && n == 0);
    DeleteFiber(f);
    ConvertFiberToThread();
    return 0;
}
/* a thread that became a fiber, on a stack of the program's: not a fiber's stack, whatever its limit passes through */
static DWORD WINAPI converted_thread(void *arg)
{
    (void)arg;
    ConvertThreadToFiber(NULL);
    program_stack(0x40000);
    ConvertFiberToThread();
    return 0;
}
static DWORD WINAPI guarantee_thread(void *arg)
{
    ULONG n = 1, least = sizeof(void *) == 8 ? 8192 : 4096;
    (void)arg;
    CHECK(SetThreadStackGuarantee(&n) && n == 0);
    n = 0; CHECK(SetThreadStackGuarantee(&n) && n == least);
    n = 12289; CHECK(SetThreadStackGuarantee(&n) && n == least);
    n = 4096; CHECK(SetThreadStackGuarantee(&n) && n == 16384);   /* never smaller */
    n = 0xFFFFFFFF; SetLastError(0);
    CHECK(!SetThreadStackGuarantee(&n) && GetLastError() == ERROR_INVALID_PARAMETER);
    n = 0; CHECK(SetThreadStackGuarantee(&n) && n == 16384);
    /* coroutine stack with StackBase < DeallocationStack (bug: unsigned wrap let 0xFFFFFFFF pass and zeroed guarantee) */
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    char *saved_dealloc = DEALLOC(tib);
    DEALLOC(tib) = (char *)tib->StackBase + 0x1000;
    n = 0xFFFFFFFF; SetLastError(0);
    BOOL r1 = SetThreadStackGuarantee(&n); DWORD e1 = GetLastError();
    n = 0x4000; SetLastError(0);
    BOOL r2 = SetThreadStackGuarantee(&n); DWORD e2 = GetLastError();
    n = 0;
    BOOL r3 = SetThreadStackGuarantee(&n);
    DEALLOC(tib) = saved_dealloc;
    CHECK(!r1 && e1 == ERROR_INVALID_PARAMETER);
    CHECK(!r2 && e2 == ERROR_INVALID_PARAMETER);
    CHECK(r3 && n == 16384);
    return 0;
}
static void CALLBACK fiber_proc(void *arg) { stack_name = arg; fiber_ok = overflow_rounds(NULL); SwitchToFiber(main_fiber); }
static DWORD WINAPI fiber_thread(void *arg)
{
    (void)arg;
    main_fiber = ConvertThreadToFiber(NULL);
    void *f = CreateFiber(0, fiber_proc, "a fiber");
    CHECK(main_fiber && f);
    SwitchToFiber(f);
    CHECK(fiber_ok == 12);
    DeleteFiber(f);
    ConvertFiberToThread();
    return 0;
}
static DWORD WINAPI plain_thread(void *arg) { (void)arg; stack_name = "a thread"; CHECK(overflow_rounds(NULL) == 12); return 0; }
/* a guard page the program sets right above the runtime's own zone at a thread stack's end: the zone is the next
 * guard, the stack grows over it silently (bug: STATUS_GUARD_PAGE_VIOLATION) */
static char *limit_page;
static void touch_limit_page(void) { *(volatile char *)limit_page = 1; }
static DWORD WINAPI guard_above_zone(void *arg)
{
    DWORD old;
    (void)arg;
    limit_page = ((NT_TIB *)NtCurrentTeb())->StackLimit;
    CHECK(VirtualProtect(limit_page, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old));
    seen_code = 0;
    CHECK(!guarded(touch_limit_page) && !seen_code && *(volatile char *)limit_page == 1);
    return 0;
}
/* a program's stack below the thread's own, whose overflow was not followed by _resetstkoflw (bug on x86 and on x64's initial
 * thread: the zone at the thread's end, open and without a guard, counted as the next guard of every stack below it: this one did not grow) */
static DWORD WINAPI after_own_overflow(void *arg)
{
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    void *free_at = NULL;
    (void)arg;
    recurse_fn = recurse_small; seen_code = 0;
    CHECK(guarded(run_recursion) && seen_code == 0xC00000FD);
    for (stack_at = (char *)((ULONG_PTR)DEALLOC(tib) & ~(ULONG_PTR)0xFFFF) - 0x40000; !free_at && (ULONG_PTR)stack_at > 0x100000; )
        if (!(free_at = VirtualAlloc(stack_at, 0x40000, MEM_RESERVE, PAGE_READWRITE))) stack_at -= 0x10000;
    CHECK(free_at && free_at == stack_at && VirtualFree(free_at, 0, MEM_RELEASE));
    program_stack(0x40000);
    stack_at = NULL;
    return 0;
}
static void in_thread(DWORD (WINAPI *fn)(void *))
{
    HANDLE th = CreateThread(NULL, 0, fn, NULL, 0, NULL);
    CHECK(WaitForSingleObject(th, 30000) == WAIT_OBJECT_0);
    CloseHandle(th);
}
static DWORD WINAPI stacks(void *arg)
{
    (void)arg;
    program_stack(0x100000);
    program_stack(0x40000);
    program_stack(0x20000);
    return 0;
}
static void stack_ends(void)
{
    p_chkstk = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), sizeof(void *) == 8 ? "__chkstk" : "_chkstk");
    CHECK(p_chkstk != NULL);
    guard_above_zone(NULL); after_own_overflow(NULL);   /* here too: on x64 only the initial thread's stack has the zone */
    CHECK(_resetstkoflw() == 1);
    in_thread(stacks);
    in_thread(plain_thread); in_thread(fiber_thread);
    in_thread(switching_thread); in_thread(converted_thread); in_thread(guarantee_thread);
    in_thread(guard_above_zone); in_thread(after_own_overflow);
    /* TEB.GuaranteedStackBytes, in pages */
    ULONG n = 0;
    CHECK(SetThreadStackGuarantee(&n) && n == 0);
    n = 5000; CHECK(SetThreadStackGuarantee(&n) && n == 0);
    n = 0; CHECK(SetThreadStackGuarantee(&n) && n == 8192);
}

/* ---- GetOverlappedResultEx, alertable, without an event: an APC ends the wait, and so does the completion (from
 * another thread), and the timeout (bug: none, a poll every millisecond; measured by hand) */
static HANDLE main_thread;
static volatile LONG apcs;
static void CALLBACK count_apc(ULONG_PTR p) { (void)p; InterlockedIncrement(&apcs); }
static DWORD WINAPI later(void *pipe)
{
    DWORD n;
    Sleep(30); QueueUserAPC(count_apc, main_thread, 0);
    Sleep(60); WriteFile(pipe, "abc", 3, &n, NULL);
    return 0;
}
static void alertable_result(void)
{
    BOOL (WINAPI *result_ex)(HANDLE, OVERLAPPED *, DWORD *, DWORD, BOOL) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetOverlappedResultEx");
    HANDLE s = CreateNamedPipeA("\\\\.\\pipe\\tt_followups_589", PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 4096, 4096, 0, NULL);
    HANDLE c = CreateFileA("\\\\.\\pipe\\tt_followups_589", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    OVERLAPPED ov = { 0 };
    char buf[8];
    DWORD n = 99;
    CHECK(result_ex && s != INVALID_HANDLE_VALUE && c != INVALID_HANDLE_VALUE);
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &main_thread, 0, FALSE, DUPLICATE_SAME_ACCESS);
    CHECK(!ReadFile(s, buf, sizeof buf, NULL, &ov) && GetLastError() == ERROR_IO_PENDING);
    DWORD t0 = GetTickCount();
    CHECK(!result_ex(s, &ov, &n, 20, TRUE) && GetLastError() == WAIT_TIMEOUT && GetTickCount() - t0 >= 15);
    HANDLE th = CreateThread(NULL, 0, later, c, 0, NULL);
    CHECK(!result_ex(s, &ov, &n, 5000, TRUE) && GetLastError() == WAIT_IO_COMPLETION && apcs == 1);
    CHECK(result_ex(s, &ov, &n, 5000, TRUE) && n == 3 && !memcmp(buf, "abc", 3));
    CHECK(GetTickCount() - t0 < 4000);
    WaitForSingleObject(th, 5000);
    /* an OVERLAPPED that is not aligned, which the kernel's wait refuses: it still sleeps (bug: at 100 % of a CPU) */
    static __attribute__((aligned(64))) char room[64 + sizeof(OVERLAPPED)];
    OVERLAPPED *odd = (OVERLAPPED *)(room + 2);
    FILETIME ft, kt0, ut0, kt1, ut1;
    CHECK(!ReadFile(s, buf, sizeof buf, NULL, odd) && GetLastError() == ERROR_IO_PENDING);
    GetThreadTimes(GetCurrentThread(), &ft, &ft, &kt0, &ut0);
    CHECK(!result_ex(s, odd, &n, 300, TRUE) && GetLastError() == WAIT_TIMEOUT);
    GetThreadTimes(GetCurrentThread(), &ft, &ft, &kt1, &ut1);
    CHECK(kt1.dwLowDateTime - kt0.dwLowDateTime + ut1.dwLowDateTime - ut0.dwLowDateTime < 1000000);   /* 100 ms */
    CHECK(WriteFile(c, "odd", 3, &n, NULL) && result_ex(s, odd, &n, 5000, TRUE) && n == 3);
    CloseHandle(th); CloseHandle(c); CloseHandle(s); CloseHandle(main_thread);
}

/* ---- activation contexts: the frames are allocated by the first activation, per thread and per fiber */
static HANDLE act_ctx;
static void CALLBACK act_fiber(void *arg)
{
    ULONG_PTR k;
    HANDLE h = (HANDLE)1;
    (void)arg;
    CHECK(GetCurrentActCtx(&h) && h == NULL);
    CHECK(ActivateActCtx(act_ctx, &k) && GetCurrentActCtx(&h) && h == act_ctx);
    ReleaseActCtx(h);
    SwitchToFiber(main_fiber);   /* deleted with the context active */
}
static void deact_unknown(void) { DeactivateActCtx(0, 12345); }
static DWORD WINAPI act_thread(void *arg)
{
    ULONG_PTR k, cookies[70];
    HANDLE h = (HANDLE)1;
    void **stack = *(void ***)((char *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x2c8 : 0x1a8));   /* TEB.ActivationContextStackPointer */
    (void)arg;
    CHECK(stack && *stack == NULL);
    main_fiber = ConvertThreadToFiber(NULL);
    void *f = CreateFiber(0, act_fiber, NULL);
    SwitchToFiber(f);
    CHECK(*(void ***)((char *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x2c8 : 0x1a8)) == stack && *stack == NULL);
    CHECK(GetCurrentActCtx(&h) && h == NULL);
    DeleteFiber(f);
    CHECK(guarded(deact_unknown) && seen_code == 0xC000000D /* STATUS_INVALID_PARAMETER for untagged cookie, Win11 26100 sweep121_win26100_{x64,x86}.tsv */);
    CHECK(ActivateActCtx(act_ctx, &k) && *stack != NULL && DeactivateActCtx(0, k) && *stack == NULL);
    int n = 0;
    while (n < 70 && ActivateActCtx(act_ctx, &cookies[n])) n++;
    CHECK(n == 70);
    while (n > 0) { n--; CHECK(DeactivateActCtx(0, cookies[n])); }
    CHECK(*stack == NULL);
    return 0;
}
static void actctx_frames(void)
{
    ACTCTXW a = { sizeof a };
    WCHAR path[MAX_PATH], tmp[MAX_PATH];
    DWORD n;
    static const char manifest[] = "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><assemblyIdentity type=\"win32\" name=\"t589\" version=\"1.0.0.0\"/></assembly>";
    GetTempPathW(MAX_PATH, tmp); GetTempFileNameW(tmp, L"589", 0, path);
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(f, manifest, sizeof manifest - 1, &n, NULL); CloseHandle(f);
    a.lpSource = path;
    act_ctx = CreateActCtxW(&a);
    CHECK(act_ctx != INVALID_HANDLE_VALUE);
    if (act_ctx != INVALID_HANDLE_VALUE) { in_thread(act_thread); ReleaseActCtx(act_ctx); }
    DeleteFileW(path);
}

/* ---- names and text beyond ASCII fold by Windows' table (bug: the host's C locale, ASCII only) */
#define UP L"\x00c4\x0416"   /* A umlaut, Cyrillic Zhe */
#define LOW L"\x00e4\x0436"
static void folds(void)
{
    WCHAR t[MAX_PATH], path[MAX_PATH], buf[64];
    /* file names */
    GetTempPathW(MAX_PATH, t); lstrcatW(t, L"tt589");
    CreateDirectoryW(t, NULL);
    wsprintfW(path, L"%s\\%s file.txt", t, UP);
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE); CloseHandle(f);
    wsprintfW(path, L"%s\\%s FILE.txt", t, LOW);
    CHECK(GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES);
    Sleep(120);   /* old enough for the directory cache */
    for (int i = 0; i < 3; i++) CHECK(GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES);
    wsprintfW(path, L"%s\\%sx FILE.txt", t, LOW);
    CHECK(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES);
    wsprintfW(path, L"%s\\%s file.TXT", t, LOW);
    CHECK(DeleteFileW(path) && RemoveDirectoryW(t));
    /* module names */
    WCHAR self[MAX_PATH], base[MAX_PATH];
    GetModuleFileNameW(NULL, self, MAX_PATH); GetTempPathW(MAX_PATH, base);
    wsprintfW(path, L"%s\\%s589.dll", base, UP);
    CHECK(CopyFileW(self, path, FALSE));
    HMODULE m = LoadLibraryExW(path, NULL, DONT_RESOLVE_DLL_REFERENCES);
    wsprintfW(path, L"%s\\%s589.DLL", base, LOW);
    CHECK(m && GetModuleHandleW(LOW L"589.DLL") == m && GetModuleHandleW(path) == m);
    /* by path without an extension: ".dll" is added, as LoadLibrary does (rev-814 #1) */
    wsprintfW(path, L"%s\\%s589", base, LOW);
    CHECK(GetModuleHandleW(path) == m);
    wsprintfW(path, L"%s\\%s589.DLL", base, LOW);
    FreeLibrary(m); DeleteFileW(path);
    /* the environment */
    CHECK(SetEnvironmentVariableW(UP L"589", L"v") && GetEnvironmentVariableW(LOW L"589", buf, 64) == 1 && buf[0] == 'v');
    CHECK(SetEnvironmentVariableW(LOW L"589", NULL) && !GetEnvironmentVariableW(UP L"589", buf, 64));
    /* characters */
    CHECK(IsCharAlphaW(0xe4) && IsCharAlphaNumericW(0x416) && IsCharUpperW(0xc4) && !IsCharUpperW(0xe4) && IsCharLowerW(0x436) && !IsCharLowerW(0xc4) && !IsCharAlphaW(0xd7) && !IsCharAlphaW('1') && IsCharAlphaNumericW('1'));
    /* DNS names */
    BOOL (WINAPI *dns_eq)(const WCHAR *, const WCHAR *) = (void *)GetProcAddress(LoadLibraryA("dnsapi.dll"), "DnsNameCompare_W");
    CHECK(dns_eq && dns_eq(UP L".example", LOW L".EXAMPLE.") && !dns_eq(UP L".example", L"x.example"));
    /* kernel32's own compare: by table, not by the linguistic rule (I with dot above has no simple lower case) */
    int (__cdecl *icmp)(const WCHAR *, const WCHAR *) = (void *)k32_fn("uaw_wcsicmp");
    if (icmp) CHECK(icmp(UP L"a", LOW L"A") == 0 && icmp(L"\x0130", L"i") != 0);
    /* window classes, window properties, the edit control's case styles */
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = UP L" class";
    CHECK(RegisterClassW(&wc));
    HWND w = CreateWindowW(LOW L" CLASS", L"", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(w != NULL);
    CHECK(SetPropW(w, UP L"p", (HANDLE)5) && GetPropW(w, LOW L"P") == (HANDLE)5 && RemovePropW(w, LOW L"p") == (HANDLE)5);
    DestroyWindow(w);
    for (int low = 0; low < 2; low++) {
        w = CreateWindowW(L"EDIT", L"", low ? ES_LOWERCASE : ES_UPPERCASE, 0, 0, 50, 20, NULL, NULL, wc.hInstance, NULL);
        SendMessageW(w, EM_REPLACESEL, FALSE, (LPARAM)(low ? UP L"X" : LOW L"x"));
        buf[0] = 0; GetWindowTextW(w, buf, 64);
        CHECK(!lstrcmpW(buf, low ? LOW L"x" : UP L"X"));
        DestroyWindow(w);
    }
    /* credentials: the dotless i is a letter of its own (glibc's table has I for it), the umlauts are one name */
    CREDENTIALW c = { 0 }, *got = NULL;
    c.Type = CRED_TYPE_GENERIC; c.Persist = CRED_PERSIST_LOCAL_MACHINE; c.TargetName = (WCHAR *)L"tt589 k\x0131" UP; c.UserName = (WCHAR *)L"u";
    if (CredWriteW(&c, 0)) {   /* (no credential manager: ERROR_NO_SUCH_LOGON_SESSION) */
        CHECK(CredReadW(L"TT589 k\x0131" LOW, CRED_TYPE_GENERIC, 0, &got) && !lstrcmpW(got->TargetName, c.TargetName));
        CHECK(!CredReadW(L"tt589 kI" UP, CRED_TYPE_GENERIC, 0, &got) && GetLastError() == ERROR_NOT_FOUND);
        CHECK(CredDeleteW(L"tt589 k\x0131" LOW, CRED_TYPE_GENERIC, 0));
    }
}
/* ---- a process that has ended cannot join a job (bug: it did) */
static void ended_process_job(void)
{
    char self[MAX_PATH], cmd[MAX_PATH + 16];
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    HANDLE job = CreateJobObjectA(NULL, NULL);
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION acc;
    GetModuleFileNameA(NULL, self, MAX_PATH);
    sprintf(cmd, "\"%s\" child", self);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
    SetLastError(0);
    CHECK(!AssignProcessToJobObject(job, pi.hProcess) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &acc, sizeof acc, NULL) && acc.TotalProcesses == 0);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(job);
}
int main(int argc, char **argv)
{
    (void)argv;
    if (argc > 1) return 0;
    setvbuf(stdout, NULL, _IONBF, 0);
    stack_ends();
    alertable_result();
    actctx_frames();
    folds();
    ended_process_job();
    printf(fails ? "FOLLOWUPS_589 FAILED\n" : "FOLLOWUPS_589 OK\n");
    return fails != 0;
}
