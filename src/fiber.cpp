/*
 * Fibers: cooperative contexts on their own stacks (job systems in engines use them).
 *
 * The switch saves only the SysV callee-saved registers (rbx, rbp, r12-r15, MXCSR, x87 control
 * word): SwitchToFiber is an ms_abi function calling a SysV routine, so the compiler already keeps
 * rsi, rdi and xmm6-15 in SwitchToFiber's own frame, which lives on the fiber's stack. No signal
 * mask syscall (unlike swapcontext), so a switch costs a few dozen nanoseconds.
 *
 * Per fiber, as on Windows: the TEB stack bounds (StackBase/StackLimit/DeallocationStack), the
 * fiber pointer (NtTib.FiberData, read by GetCurrentFiber/GetFiberData) and the FLS values.
 */
#include "titania.h"
#include <sys/mman.h>
#include <vector>

#ifdef __x86_64__
#define TEB_FiberData    0x020
#define TEB_SameTebFlags 0x17EE   /* bit 2: HasFiberData (IsThreadAFiber) */
#else
#define TEB_FiberData    0x010
#define TEB_SameTebFlags 0xFCA
#endif

struct tt_fiber {
    void *param;                  /* first: GetFiberData() reads *(void **)GetCurrentFiber() */
    void *rsp;                    /* saved stack pointer while not running */
    void *seh;                    /* x86: the fiber's fs:[0] SEH chain while not running */
    void *guards;                 /* x64: the fiber's tt_seh_guard frames while not running (seh.cpp) */
    void *stack_base, *stack_limit, *dealloc;
    void **so_slot, *so_ret, *so_addr;   /* while not running: its pending stack overflow (tt_thread) */
    ULONG guaranteed;             /* and its SetThreadStackGuarantee */
    size_t alloc_size;            /* 0 for a converted thread (its stack is not ours) */
    void (WINAPI *proc)(void *);
    void **fls;                   /* FLS values while not running */
    void *actctx;                 /* its stack of activation contexts (actctx.cpp); a converted thread's: set while not running */
    tt_thread *orig_thread;       /* for a converted thread (alloc_size == 0): its creating thread while still bound */
    uint32_t *park_futex;         /* non-NULL if orig_thread exited off-stack and waits for DeleteFiber */
    uint32_t magic;
};
constexpr uint32_t FIBER_MAGIC = 0x52424946;   /* "FIBR" */

static pthread_mutex_t conv_fiber_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<tt_fiber *> conv_fibers;
static uint32_t conv_fiber_count = 0;

static void conv_fiber_register(tt_fiber *f, tt_thread *t)
{
    pthread_mutex_lock(&conv_fiber_lock);
    f->orig_thread = t;
    conv_fibers.push_back(f);
    __atomic_store_n(&conv_fiber_count, (uint32_t)conv_fibers.size(), __ATOMIC_RELEASE);
    pthread_mutex_unlock(&conv_fiber_lock);
}
static void conv_fiber_unregister(tt_fiber *f)
{
    if (!__atomic_load_n(&conv_fiber_count, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&conv_fiber_lock);
    for (size_t i = 0; i < conv_fibers.size(); i++) {
        if (conv_fibers[i] == f) {
            conv_fibers[i] = conv_fibers.back();
            conv_fibers.pop_back();
            break;
        }
    }
    f->orig_thread = nullptr;
    __atomic_store_n(&conv_fiber_count, (uint32_t)conv_fibers.size(), __ATOMIC_RELEASE);
    pthread_mutex_unlock(&conv_fiber_lock);
}
/* Called by ExitThread: if thread t converted itself to a fiber and is now exiting on a DIFFERENT
 * fiber's stack, t's original pthread stack still holds the suspended converted-thread fiber.
 * Return a park futex so ExitThread finishes cleanup off-stack and waits until DeleteFiber releases it. */
extern "C" uint32_t *tt_fiber_thread_exiting_off_stack(tt_thread *t, uintptr_t cur_sp)
{
    if (!__atomic_load_n(&conv_fiber_count, __ATOMIC_ACQUIRE)) return nullptr;
    pthread_mutex_lock(&conv_fiber_lock);
    uint32_t *futex = nullptr;
    for (size_t i = 0; i < conv_fibers.size(); i++) {
        tt_fiber *f = conv_fibers[i];
        if (f->orig_thread == t) {
            uintptr_t lo = (uintptr_t)f->dealloc, hi = (uintptr_t)f->stack_base;
            if (cur_sp < lo || cur_sp >= hi) {
                futex = (uint32_t *)calloc(1, sizeof(uint32_t));
                f->park_futex = futex;
                f->orig_thread = nullptr;
                conv_fibers[i] = conv_fibers.back();
                conv_fibers.pop_back();
                __atomic_store_n(&conv_fiber_count, (uint32_t)conv_fibers.size(), __ATOMIC_RELEASE);
            }
            break;
        }
    }
    pthread_mutex_unlock(&conv_fiber_lock);
    return futex;
}

extern "C" void tt_fiber_switch(void **save_rsp, void *new_rsp);
extern "C" void tt_fiber_trampoline(void);
extern "C" void *tt_seh_guard_swap(void *top);   /* seh.cpp, x64 */
extern void **tt_fls_swap(void **values);
extern void tt_fls_destroy(void **values);
extern void *tt_actctx_fiber_new(void), *tt_actctx_fiber_switch(void *to);   /* actctx.cpp */
extern void tt_actctx_fiber_free(void *state);

/* rdi: where to store the old stack pointer, rsi: the new one. Frame: [rsp] MXCSR, [rsp+4] x87 CW,
 * then r15, r14, r13, r12, rbx, rbp, return address. */
#ifdef __x86_64__
__asm__(
    ".text\n"
    ".globl tt_fiber_switch\n"
    ".type tt_fiber_switch, @function\n"
    "tt_fiber_switch:\n"
    "    pushq %rbp\n"
    "    pushq %rbx\n"
    "    pushq %r12\n"
    "    pushq %r13\n"
    "    pushq %r14\n"
    "    pushq %r15\n"
    "    subq $8, %rsp\n"
    "    stmxcsr (%rsp)\n"
    "    fnstcw 4(%rsp)\n"
    "    movq %rsp, (%rdi)\n"
    "    movq %rsi, %rsp\n"
    "    ldmxcsr (%rsp)\n"
    "    fldcw 4(%rsp)\n"
    "    addq $8, %rsp\n"
    "    popq %r15\n"
    "    popq %r14\n"
    "    popq %r13\n"
    "    popq %r12\n"
    "    popq %rbx\n"
    "    popq %rbp\n"
    "    ret\n"
    ".size tt_fiber_switch, .-tt_fiber_switch\n"
    /* first switch into a new fiber lands here with the fiber in r12 */
    ".globl tt_fiber_trampoline\n"
    ".type tt_fiber_trampoline, @function\n"
    "tt_fiber_trampoline:\n"
    "    andq $-16, %rsp\n"
    "    movq %r12, %rdi\n"
    "    call tt_fiber_entry\n"
    "    ud2\n"
    ".size tt_fiber_trampoline, .-tt_fiber_trampoline\n");
#else
__asm__(
    ".text\n"
    ".globl tt_fiber_switch\n"
    ".type tt_fiber_switch, @function\n"
    "tt_fiber_switch:\n"            /* cdecl (void **save_esp, void *new_esp) */
    "    movl 4(%esp), %eax\n"
    "    movl 8(%esp), %edx\n"
    "    pushl %ebp\n"
    "    pushl %ebx\n"
    "    pushl %esi\n"
    "    pushl %edi\n"
    "    subl $8, %esp\n"
    "    stmxcsr (%esp)\n"
    "    fnstcw 4(%esp)\n"
    "    movl %esp, (%eax)\n"
    "    movl %edx, %esp\n"
    "    ldmxcsr (%esp)\n"
    "    fldcw 4(%esp)\n"
    "    addl $8, %esp\n"
    "    popl %edi\n"
    "    popl %esi\n"
    "    popl %ebx\n"
    "    popl %ebp\n"
    "    ret\n"
    ".size tt_fiber_switch, .-tt_fiber_switch\n"
    /* first switch into a new fiber lands here with the fiber in edi */
    ".globl tt_fiber_trampoline\n"
    ".type tt_fiber_trampoline, @function\n"
    "tt_fiber_trampoline:\n"
    "    andl $-16, %esp\n"
    "    subl $12, %esp\n"
    "    pushl %edi\n"
    "    call tt_fiber_entry\n"
    "    ud2\n"
    ".size tt_fiber_trampoline, .-tt_fiber_trampoline\n");
#endif

/* a fiber procedure that returns ends the thread, as on Windows. x86 enters it with esp = 12 mod 16, as Proton 11
 * does (bug: 4 mod 16, the thread start's value) */
static inline void call_fiber_proc(tt_fiber *f) { tt_call_entry((DWORD (WINAPI *)(void *))(void (*)(void))f->proc, f->param, TT_ENTRY_FIBER);   /* (its return value unused) */ }
extern "C" __attribute__((noreturn, used)) void tt_fiber_entry(tt_fiber *f)
{
    call_fiber_proc(f);
    typedef void (WINAPI *exit_t)(DWORD);
    ((exit_t)tt_builtin_lookup("kernel32", "ExitThread"))(0);
    __builtin_unreachable();
}

static tt_fiber *current(void) { tt_fiber *f = TEB_FIELD(tt_fiber *, TEB_FiberData); return f && (TEB_FIELD(BYTE, TEB_SameTebFlags) & 4) ? f : NULL; }

static WINAPI void *tt_ConvertThreadToFiberEx(void *param, DWORD flags)
{
    (void)flags;   /* FIBER_FLAG_FLOAT_SWITCH: floating-point state is always switched */
    if (current()) { tt_set_last_error(1280 /* ERROR_ALREADY_FIBER */); return NULL; }
    tt_fiber *f = (tt_fiber *)calloc(1, sizeof *f);
    if (!f) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    f->param = param; f->magic = FIBER_MAGIC;
    f->stack_base = TEB_FIELD(void *, TEB_StackBase); f->stack_limit = TEB_FIELD(void *, TEB_StackLimit);
    f->dealloc = TEB_FIELD(void *, TEB_DeallocationStack);
    conv_fiber_register(f, tt_current());
    TEB_FIELD(tt_fiber *, TEB_FiberData) = f;
    TEB_FIELD(BYTE, TEB_SameTebFlags) |= 4;
    return f;
}
static WINAPI void *tt_ConvertThreadToFiber(void *param) { return tt_ConvertThreadToFiberEx(param, 0); }
static WINAPI BOOL tt_ConvertFiberToThread(void)
{
    tt_fiber *f = current();
    if (!f) { tt_set_last_error(1281 /* ERROR_ALREADY_THREAD */); return FALSE; }
    TEB_FIELD(BYTE, TEB_SameTebFlags) &= (BYTE)~4;
    TEB_FIELD(void *, TEB_FiberData) = NULL;
    if (!f->alloc_size) {
        conv_fiber_unregister(f);
        uint32_t *pf = f->park_futex;
        free(f);   /* a fiber created by CreateFiber stays until DeleteFiber */
        if (pf) { __atomic_store_n(pf, 1, __ATOMIC_RELEASE); tt_futex_wake(pf, 1); }
    }
    return TRUE;
}
static WINAPI BOOL tt_IsThreadAFiber(void) { return current() != NULL; }

static WINAPI void *tt_CreateFiberEx(SIZE_T commit, SIZE_T reserve, DWORD flags, void (WINAPI *proc)(void *), void *param)
{
    (void)flags;
    if (!proc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    size_t size = reserve > commit ? reserve : commit;
    if (size < (256u << 10)) size = 1u << 20;              /* the usual 1 MiB image default */
    if (size > SIZE_MAX / 2) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    size = (size + TT_FIBER_GUARD + 0xFFFF) & ~(size_t)0xFFFF;   /* the guard on top of what the program asked for */
    uint8_t *mem = (uint8_t *)tt_vm_mmap_user(size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_STACK, -1, 0);
    if (mem == MAP_FAILED) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    mprotect(mem, TT_FIBER_GUARD, PROT_NONE);                /* opened at its first touch, STATUS_STACK_OVERFLOW (kernel32_vm.cpp) */
    tt_fiber *f = (tt_fiber *)calloc(1, sizeof *f);
    if (!f || !(f->actctx = tt_actctx_fiber_new())) { free(f); munmap(mem, size); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    f->param = param; f->proc = proc; f->magic = FIBER_MAGIC;
    f->dealloc = mem; f->alloc_size = size;
    f->stack_limit = mem + TT_FIBER_GUARD; f->stack_base = mem + size;
    /* the initial frame tt_fiber_switch pops: after its ret the stack is 16-byte aligned, as the
     * call in the trampoline needs */
#ifdef __x86_64__
    uint64_t *sp = (uint64_t *)(mem + size - 64);            /* (base - 64) + 64 = base: aligned */
    ((uint32_t *)sp)[0] = 0x1F80;                            /* MXCSR default */
    ((uint16_t *)sp)[2] = 0x027F;                            /* x87 control word default */
    sp[1] = 0; sp[2] = 0; sp[3] = 0;                         /* r15 r14 r13 */
    sp[4] = (uint64_t)(uintptr_t)f;                          /* r12: the fiber */
    sp[5] = 0; sp[6] = 0;                                    /* rbx rbp */
    sp[7] = (uint64_t)(uintptr_t)tt_fiber_trampoline;        /* return address */
#else
    uint32_t *sp = (uint32_t *)(mem + size - 64);
    sp[0] = 0x1F80; ((uint16_t *)sp)[2] = 0x027F;            /* MXCSR, x87 control word */
    sp[2] = (uint32_t)(uintptr_t)f;                          /* edi: the fiber */
    sp[3] = 0; sp[4] = 0; sp[5] = 0;                         /* esi ebx ebp */
    sp[6] = (uint32_t)(uintptr_t)tt_fiber_trampoline;        /* return address */
    f->seh = (void *)(intptr_t)-1;                           /* empty SEH chain */
#endif
    f->rsp = sp;
    return f;
}
static WINAPI void *tt_CreateFiber(SIZE_T stack, void (WINAPI *proc)(void *), void *param) { return tt_CreateFiberEx(stack, 0, 0, proc, param); }

static WINAPI void tt_SwitchToFiber(void *target)
{
    tt_fiber *to = (tt_fiber *)target, *from = current();
    if (!to || to->magic != FIBER_MAGIC || !from || from == to) return;
    /* at the end of the stack: the overflow comes now, while the TEB still describes the stack we are on (bug: a push
     * of tt_fiber_switch that reached the guard found the other fiber's bounds there: a fatal host fault) */
    (void)*((volatile char *)__builtin_frame_address(0) - 1024);
    from->stack_base = TEB_FIELD(void *, TEB_StackBase); from->stack_limit = TEB_FIELD(void *, TEB_StackLimit);
    from->dealloc = TEB_FIELD(void *, TEB_DeallocationStack);
    from->fls = tt_fls_swap(to->fls);
    to->fls = NULL;
    from->actctx = tt_actctx_fiber_switch(to->actctx);
    TEB_FIELD(void *, TEB_StackBase) = to->stack_base; TEB_FIELD(void *, TEB_StackLimit) = to->stack_limit;
    TEB_FIELD(void *, TEB_DeallocationStack) = to->dealloc;
    tt_thread *t = tt_current();
    t->stack_base = to->stack_base; t->stack_limit = to->stack_limit;
    from->so_slot = t->so_slot; from->so_ret = t->so_ret; from->so_addr = t->so_addr;
    t->so_ret = to->so_ret; t->so_addr = to->so_addr; t->so_slot = to->so_slot;
    from->guaranteed = TEB_FIELD(ULONG, TEB_GuaranteedStackBytes);
    TEB_FIELD(ULONG, TEB_GuaranteedStackBytes) = to->guaranteed;
    TEB_FIELD(tt_fiber *, TEB_FiberData) = to;
#ifndef __x86_64__   /* each fiber has its own SEH chain */
    from->seh = TEB_FIELD(void *, TEB_ExceptionList);
    TEB_FIELD(void *, TEB_ExceptionList) = to->seh;
#else                /* and its own guards */
    from->guards = tt_seh_guard_swap(to->guards);
    to->guards = NULL;
#endif
#ifdef __x86_64__
    /* H-1: if switching away while running on SYSSTACK (e.g. from an APC/WndProc inside a direct
     * syscall or instrumented stub), keep tt_sys_stack_cur below this fiber's live SYSSTACK frame
     * so the target fiber's syscalls cannot clobber it. */
    uintptr_t cur_sp = (uintptr_t)__builtin_frame_address(0);
    bool parked_sys = tt_syscall_on_stack(cur_sp);
    uintptr_t prev_sys_cur = 0, lowered_sys_cur = 0;
    if (parked_sys) {
        prev_sys_cur = tt_sys_stack_cur;
        lowered_sys_cur = (cur_sp - 512u) & ~(uintptr_t)15u;
        if (lowered_sys_cur >= tt_sys_stack_lo && lowered_sys_cur < prev_sys_cur)
            tt_sys_stack_cur = lowered_sys_cur;
        else
            lowered_sys_cur = prev_sys_cur;
        tt_syscall_fiber_park(1);
    }
#endif
    tt_fiber_switch(&from->rsp, to->rsp);
#ifdef __x86_64__
    if (parked_sys) {
        tt_syscall_fiber_park(-1);
        if (tt_sys_stack_cur == lowered_sys_cur) tt_sys_stack_cur = prev_sys_cur;
    }
#endif
}
/* for the stop handler's walk to the program's last frame (process.cpp): code that moves the thread to another
 * stack, where the walk ends (the frame it finds may be on the stack the thread leaves) */
extern "C" bool tt_fiber_switch_fn(uintptr_t fn) { return fn == (uintptr_t)tt_SwitchToFiber || fn == (uintptr_t)tt_ConvertFiberToThread; }
/* for the fault handlers: the running fiber is one CreateFiber made, on its stack at lo (no pointer of the TEB is trusted) */
extern "C" bool tt_fiber_owns_stack(tt_thread *t, uintptr_t lo)
{
    if (!(t->teb[TEB_SameTebFlags] & 4)) return false;
    tt_fiber *f = *(tt_fiber **)(t->teb + TEB_FiberData);
    size_t dealloc, size;
    return f && tt_peek_word((const size_t *)&f->dealloc, &dealloc) && dealloc == lo && tt_peek_word(&f->alloc_size, &size) && size;
}
extern "C" void tt_pe_stack_gone(const void *lo, const void *hi);
static WINAPI void tt_DeleteFiber(void *fiber)
{
    tt_fiber *f = (tt_fiber *)fiber;
    if (!f || f->magic != FIBER_MAGIC) return;
    if (f == current()) {   /* the running fiber deletes itself: its thread exits */
        typedef void (WINAPI *exit_t)(DWORD);
        ((exit_t)tt_builtin_lookup("kernel32", "ExitThread"))(1);
        __builtin_unreachable();
    }
    if (f->fls) tt_fls_destroy(f->fls);   /* FLS callbacks run for the deleted fiber's values */
    tt::kill_magic(f->magic);
    tt_pe_stack_gone(f->stack_limit, f->stack_base);   /* SetThreadContexts pending on its stack (process.cpp) */
    uint32_t *pf = f->park_futex;
    if (!f->alloc_size) conv_fiber_unregister(f);
    if (f->alloc_size) {   /* (a converted thread's activation contexts are in that thread) */
        tt_actctx_fiber_free(f->actctx);
        munmap(f->dealloc, f->alloc_size);
    } else if (pf && f->actctx) {
        /* Creator thread already exited off-stack; this fiber owns its activation context stack now. */
        tt_actctx_fiber_free(f->actctx);
    }
    free(f);
    if (pf) { __atomic_store_n(pf, 1, __ATOMIC_RELEASE); tt_futex_wake(pf, 1); }
}

TT_EXPORTS("kernel32", fibers,
    TT_X(ConvertThreadToFiber), TT_X(ConvertThreadToFiberEx), TT_X(ConvertFiberToThread), TT_X(IsThreadAFiber),
    TT_X(CreateFiber), TT_X(CreateFiberEx), TT_X(SwitchToFiber), TT_X(DeleteFiber))
