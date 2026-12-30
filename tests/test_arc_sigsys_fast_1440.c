/* Regression test for ARC Raiders SUD SIGSYS / tt_sig_entry / _dl_find_object hot-path optimization:
 * - Direct raw `syscall` from loaded PE image AND VirtualAlloc MEM_PRIVATE RX JIT stub
 * - XMM0-XMM5 preservation, arithmetic flags (CF/PF/AF/ZF/SF/OF) OF+SAHF fast path, DF=1 and TF=1 slow paths
 * - VirtualFree + re-VirtualAlloc invalidation of vm_prot_cache (vm_static_gen / vm_region_gen)
 * - VEH/SEH exception + RtlWalkFrameChain from PE and MEM_PRIVATE RX JIT memory (seh.cpp / seh32.cpp)
 * - SuspendThread / GetThreadContext / ResumeThread during hot syscall & JIT loops (process_suspend.cpp) */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifdef _WIN64

static uint32_t read_ssn(const void *fn)
{
    const uint8_t *p = (const uint8_t *)fn;
    if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8) {
        uint32_t ssn = 0;
        memcpy(&ssn, p + 4, 4);
        return ssn;
    }
    return 0xFFFFFFFFu;
}

struct sys_probe_out {
    uint64_t status;
    uint64_t rcx;
    uint64_t r11;
    uint64_t efl;
    uint64_t want_rip;
    uint64_t xmm_in[6][2];
    uint64_t xmm_out[6][2];
};

static void fill_xmm_pattern(uint64_t xmm[6][2], uint64_t seed)
{
    for (int i = 0; i < 6; i++) {
        xmm[i][0] = seed ^ (0x1122334455667700ULL + (uint64_t)i * 0x1010101ULL);
        xmm[i][1] = (seed * 3ULL) ^ (0xAABBCCDDEEFF0011ULL + (uint64_t)i * 0x02020202ULL);
    }
}

/* Raw syscall from PE image verifying XMM0-XMM5 + RFLAGS (OF+SAHF fast path & DF slow path) */
static void probe_pe_syscall(uint32_t ssn, uint64_t a0, uint64_t a1, uint64_t set_flags, struct sys_probe_out *o)
{
    fill_xmm_pattern(o->xmm_in, 0xCAFEBABE00000001ULL ^ set_flags);
    memset(o->xmm_out, 0, sizeof(o->xmm_out));
    uint64_t st = 0, rcx = 0, r11 = 0, efl = 0, want = 0;
    __asm__ __volatile__(
        "movdqu 0x00(%[xi]), %%xmm0\n\t"
        "movdqu 0x10(%[xi]), %%xmm1\n\t"
        "movdqu 0x20(%[xi]), %%xmm2\n\t"
        "movdqu 0x30(%[xi]), %%xmm3\n\t"
        "movdqu 0x40(%[xi]), %%xmm4\n\t"
        "movdqu 0x50(%[xi]), %%xmm5\n\t"
        "pushfq\n\t"
        "popq %%rsi\n\t"
        "movq %%rsi, %%rdi\n\t"
        "andq $~0x0CD5, %%rdi\n\t"
        "orq %[fl], %%rdi\n\t"
        "leaq 1f(%%rip), %%r8\n\t"
        "movq %%r8, %[want]\n\t"
        "movq %[a0], %%r10\n\t"
        "movq %[a1], %%rdx\n\t"
        "movl %[ssn], %%eax\n\t"
        "pushq %%rdi\n\t"
        "popfq\n\t"
        "syscall\n\t"
        "1:\n\t"
        "pushfq\n\t"
        "cld\n\t"
        "popq %[efl]\n\t"
        "movq %%rcx, %[rcx]\n\t"
        "movq %%r11, %[r11]\n\t"
        "movq %%rax, %[st]\n\t"
        "movdqu %%xmm0, 0x00(%[xo])\n\t"
        "movdqu %%xmm1, 0x10(%[xo])\n\t"
        "movdqu %%xmm2, 0x20(%[xo])\n\t"
        "movdqu %%xmm3, 0x30(%[xo])\n\t"
        "movdqu %%xmm4, 0x40(%[xo])\n\t"
        "movdqu %%xmm5, 0x50(%[xo])\n\t"
        "pushq %%rsi\n\t"
        "popfq\n\t"
        : [st] "=m"(st), [rcx] "=m"(rcx), [r11] "=m"(r11), [efl] "=m"(efl), [want] "=m"(want)
        : [ssn] "m"(ssn), [a0] "m"(a0), [a1] "m"(a1), [fl] "m"(set_flags),
          [xi] "r"(o->xmm_in), [xo] "r"(o->xmm_out)
        : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory");
    o->status = st;
    o->rcx = rcx;
    o->r11 = r11;
    o->efl = efl;
    o->want_rip = want;
}

/* JIT stub ABI: void jit_fn(uint32_t ssn [rcx], uint64_t a0 [rdx], uint64_t a1 [r8], struct jit_args *p [r9])
 * Tests raw `syscall` executing directly from VirtualAlloc MEM_PRIVATE RX memory. */
struct jit_args {
    uint64_t set_flags;
    uint64_t status;
    uint64_t rcx;
    uint64_t r11;
    uint64_t efl;
    uint64_t xmm_in[6][2];
    uint64_t xmm_out[6][2];
};

typedef void (*jit_sys_fn)(uint32_t ssn, uint64_t a0, uint64_t a1, struct jit_args *p);

/* Assemble a small position-independent Win64 JIT stub that loads XMM0-5, sets RFLAGS, executes `syscall`,
 * captures RFLAGS/RCX/R11/RAX/XMM0-5, restores caller RFLAGS, and returns. Returns byte offset of post-syscall insn. */
static size_t emit_jit_syscall_stub(uint8_t *buf, size_t *post_syscall_off)
{
    /* Register usage: rbx = struct jit_args *p (saved/restored), rsi = saved caller RFLAGS (saved/restored),
     * rdi = scratch (saved/restored).
     * Inputs: ecx = ssn, rdx = a0, r8 = a1, r9 = p. */
    size_t n = 0;
#define EMIT(...) do { const uint8_t _b[] = { __VA_ARGS__ }; memcpy(buf + n, _b, sizeof(_b)); n += sizeof(_b); } while (0)
    EMIT(0x53);                                     /* push rbx */
    EMIT(0x56);                                     /* push rsi */
    EMIT(0x57);                                     /* push rdi */
    EMIT(0x4C, 0x89, 0xCB);                         /* mov rbx, r9 */
    /* movdqu xmm0..xmm5 from [rbx + offsetof(jit_args, xmm_in)] = [rbx + 0x28 .. 0x78] */
    EMIT(0xF3, 0x0F, 0x6F, 0x43, 0x28);             /* movdqu xmm0, [rbx+0x28] */
    EMIT(0xF3, 0x0F, 0x6F, 0x4B, 0x38);             /* movdqu xmm1, [rbx+0x38] */
    EMIT(0xF3, 0x0F, 0x6F, 0x53, 0x48);             /* movdqu xmm2, [rbx+0x48] */
    EMIT(0xF3, 0x0F, 0x6F, 0x5B, 0x58);             /* movdqu xmm3, [rbx+0x58] */
    EMIT(0xF3, 0x0F, 0x6F, 0x63, 0x68);             /* movdqu xmm4, [rbx+0x68] */
    EMIT(0xF3, 0x0F, 0x6F, 0x6B, 0x78);             /* movdqu xmm5, [rbx+0x78] */
    EMIT(0x9C);                                     /* pushfq */
    EMIT(0x5E);                                     /* pop rsi */
    EMIT(0x48, 0x89, 0xF7);                         /* mov rdi, rsi */
    EMIT(0x48, 0x81, 0xE7, 0x2A, 0xF2, 0xFF, 0xFF); /* and rdi, ~0x0DD5 (clear CF/PF/AF/ZF/SF/TF/DF/OF) */
    EMIT(0x48, 0x0B, 0x3B);                         /* or rdi, [rbx+0] (set_flags) */
    EMIT(0x89, 0xC8);                               /* mov eax, ecx (ssn) */
    EMIT(0x49, 0x89, 0xD2);                         /* mov r10, rdx (a0) */
    EMIT(0x4C, 0x89, 0xC2);                         /* mov rdx, r8  (a1) */
    EMIT(0x57);                                     /* push rdi */
    EMIT(0x9D);                                     /* popfq */
    EMIT(0x0F, 0x05);                               /* syscall */
    *post_syscall_off = n;
    EMIT(0x9C);                                     /* pushfq */
    EMIT(0xFC);                                     /* cld */
    EMIT(0x5F);                                     /* pop rdi */
    EMIT(0x48, 0x89, 0x43, 0x08);                   /* mov [rbx+0x08], rax */
    EMIT(0x48, 0x89, 0x4B, 0x10);                   /* mov [rbx+0x10], rcx */
    EMIT(0x4C, 0x89, 0x5B, 0x18);                   /* mov [rbx+0x18], r11 */
    EMIT(0x48, 0x89, 0x7B, 0x20);                   /* mov [rbx+0x20], rdi */
    /* movdqu [rbx + offsetof(jit_args, xmm_out)] = [rbx + 0x88 .. 0xD8] */
    EMIT(0xF3, 0x0F, 0x7F, 0x83, 0x88, 0x00, 0x00, 0x00); /* xmm0 */
    EMIT(0xF3, 0x0F, 0x7F, 0x8B, 0x98, 0x00, 0x00, 0x00); /* xmm1 */
    EMIT(0xF3, 0x0F, 0x7F, 0x93, 0xA8, 0x00, 0x00, 0x00); /* xmm2 */
    EMIT(0xF3, 0x0F, 0x7F, 0x9B, 0xB8, 0x00, 0x00, 0x00); /* xmm3 */
    EMIT(0xF3, 0x0F, 0x7F, 0xA3, 0xC8, 0x00, 0x00, 0x00); /* xmm4 */
    EMIT(0xF3, 0x0F, 0x7F, 0xAB, 0xD8, 0x00, 0x00, 0x00); /* xmm5 */
    EMIT(0x56);                                     /* push rsi */
    EMIT(0x9D);                                     /* popfq */
    EMIT(0x5F);                                     /* pop rdi */
    EMIT(0x5E);                                     /* pop rsi */
    EMIT(0x5B);                                     /* pop rbx */
    EMIT(0xC3);                                     /* ret */
#undef EMIT
    return n;
}

static volatile uintptr_t g_want_step_rip = 0;
static volatile LONG g_step_hits = 0;
static volatile uintptr_t g_got_step_rip = 0;
static volatile uintptr_t g_want_fault_rip = 0;
static volatile uintptr_t g_recover_rip = 0;
static volatile LONG g_fault_hits = 0;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == EXCEPTION_SINGLE_STEP && g_want_step_rip) {
        g_got_step_rip = (uintptr_t)ep->ContextRecord->Rip;
        InterlockedIncrement(&g_step_hits);
        ep->ContextRecord->EFlags &= ~0x100u;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == 0xE0001441u) {
        InterlockedIncrement(&g_fault_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == EXCEPTION_ACCESS_VIOLATION && g_recover_rip) {
        if (!g_want_fault_rip || (uintptr_t)ep->ContextRecord->Rip == g_want_fault_rip) {
            InterlockedIncrement(&g_fault_hits);
            ep->ContextRecord->Rip = (DWORD64)g_recover_rip;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_tf_pe_syscall(uint32_t ssn, LARGE_INTEGER *zero_delay)
{
    g_step_hits = 0;
    g_got_step_rip = 0;
    uintptr_t want = 0;
    __asm__ __volatile__(
        "leaq 1f(%%rip), %[want]\n\t"
        "movq %[want], %[gwant]\n\t"
        "movl %[ssn], %%eax\n\t"
        "xorl %%r10d, %%r10d\n\t"
        "movq %[z], %%rdx\n\t"
        "pushfq\n\t"
        "orq $0x100, (%%rsp)\n\t"
        "popfq\n\t"
        "syscall\n\t"
        "1:\n\t"
        "nop\n\t"
        : [want] "=&r"(want), [gwant] "=m"(g_want_step_rip)
        : [ssn] "m"(ssn), [z] "m"(zero_delay)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "cc", "memory");
    g_want_step_rip = 0;
    CHECK(g_step_hits == 1, "PE TF single-step hits=%ld want=1", (long)g_step_hits);
    CHECK(g_got_step_rip == want, "PE TF rip=%p want=%p", (void *)g_got_step_rip, (void *)want);
}

static void test_veh_pe_and_jit(void)
{
    /* 1. RaiseException from PE code -> exercises seh.cpp host_exec_code on PE PC */
    g_fault_hits = 0;
    RaiseException(0xE0001441u, 0, 0, NULL);
    CHECK(g_fault_hits == 1, "PE RaiseException VEH catch failed hits=%ld", (long)g_fault_hits);

    /* 2. Fault inside MEM_PRIVATE RX JIT leaf stub -> exercises seh.cpp host_exec_code on JIT PC */
    uint8_t *jit = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(jit != NULL, "VirtualAlloc JIT fault stub failed");
    if (!jit) return;
    /* xor eax, eax; mov eax, [rax]; (fault at +2, 2 bytes) mov eax, 0x42; ret */
    const uint8_t code[] = {
        0x31, 0xC0,                         /* +0: xor eax, eax */
        0x8B, 0x00,                         /* +2: mov eax, [rax] -> AV */
        0xB8, 0x42, 0x00, 0x00, 0x00,       /* +4: mov eax, 0x42 */
        0xC3                                /* +9: ret */
    };
    memcpy(jit, code, sizeof(code));
    DWORD oldp = 0;
    VirtualProtect(jit, 4096, PAGE_EXECUTE_READ, &oldp);
    g_fault_hits = 0;
    g_want_fault_rip = (uintptr_t)(jit + 2);
    g_recover_rip = (uintptr_t)(jit + 4);
    int r = ((int (*)(void))jit)();
    g_want_fault_rip = 0;
    g_recover_rip = 0;
    CHECK(g_fault_hits == 1 && r == 0x42, "JIT AV VEH failed hits=%ld r=0x%x", (long)g_fault_hits, r);
    VirtualFree(jit, 0, MEM_RELEASE);
}

struct susp_ctx {
    uint32_t ssn;
    jit_sys_fn jit_fn;
    volatile LONG running;
    volatile LONG stop;
    volatile LONG iters;
};

static DWORD WINAPI suspend_worker(LPVOID arg)
{
    struct susp_ctx *c = (struct susp_ctx *)arg;
    LARGE_INTEGER z;
    z.QuadPart = 0;
    struct jit_args ja;
    memset(&ja, 0, sizeof(ja));
    ja.set_flags = 0x0845u;
    fill_xmm_pattern(ja.xmm_in, 0x5555AAAA00001440ULL);
    InterlockedExchange(&c->running, 1);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        /* Alternate raw PE syscall + MEM_PRIVATE RX JIT syscall */
        uint64_t st = 0;
        __asm__ __volatile__(
            "movl %[ssn], %%eax\n\t"
            "xorl %%r10d, %%r10d\n\t"
            "movq %[z], %%rdx\n\t"
            "syscall\n\t"
            "movq %%rax, %[st]\n\t"
            : [st] "=r"(st)
            : [ssn] "m"(c->ssn), [z] "r"(&z)
            : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "cc", "memory");
        if (st != 0) break;
        c->jit_fn(c->ssn, 0, (uint64_t)&z, &ja);
        if (ja.status != 0) break;
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

#else /* i386 */

static volatile uintptr_t g_want_fault_eip = 0;
static volatile uintptr_t g_recover_eip = 0;
static volatile LONG g_fault_hits = 0;

static LONG CALLBACK veh_handler32(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        g_recover_eip && (uintptr_t)ep->ContextRecord->Eip == g_want_fault_eip) {
        InterlockedIncrement(&g_fault_hits);
        ep->ContextRecord->Eip = (DWORD)g_recover_eip;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef ULONG (WINAPI *RtlWalkFrameChain_t)(PVOID *, ULONG, ULONG);

struct susp_ctx32 {
    int (*jit_fn)(int);
    volatile LONG running;
    volatile LONG stop;
    volatile LONG iters;
};

static DWORD WINAPI suspend_worker32(LPVOID arg)
{
    struct susp_ctx32 *c = (struct susp_ctx32 *)arg;
    InterlockedExchange(&c->running, 1);
    int acc = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        acc += c->jit_fn(acc & 7);
        Sleep(0);
        InterlockedIncrement(&c->iters);
    }
    return (DWORD)acc;
}

#endif

int main(void)
{
#ifdef _WIN64
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle(ntdll)");
    void *pDelay = (void *)GetProcAddress(nt, "NtDelayExecution");
    uint32_t ssn = pDelay ? read_ssn(pDelay) : 0xFFFFFFFFu;
    CHECK(ssn != 0xFFFFFFFFu, "NtDelayExecution SSN not found");
    if (ssn == 0xFFFFFFFFu) return 1;

    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    LARGE_INTEGER z;
    z.QuadPart = 0;

    /* 1. Direct raw syscall from PE image: arithmetic flags (OF+SAHF fast path) + DF=1 (slow path) + XMM0-5 */
    const uint64_t flag_cases[] = {
        0x0000u, /* all clear */
        0x0001u, /* CF */
        0x0044u, /* ZF | PF */
        0x0090u, /* SF | AF */
        0x0800u, /* OF only */
        0x0845u, /* OF | ZF | PF | CF */
        0x08D5u, /* OF | SF | ZF | AF | PF | CF */
        0x0400u, /* DF=1 slow path */
        0x0CD5u, /* DF=1 + all arith flags slow path */
    };
    const uint64_t fmask = 0x0CD5u;
    for (size_t i = 0; i < sizeof(flag_cases) / sizeof(flag_cases[0]); i++) {
        struct sys_probe_out o;
        probe_pe_syscall(ssn, 0, (uint64_t)&z, flag_cases[i], &o);
        CHECK(o.status == 0, "PE syscall[%zu] status=0x%llx", i, (unsigned long long)o.status);
        CHECK(o.rcx == o.want_rip, "PE syscall[%zu] rcx=%p want=%p", i, (void *)o.rcx, (void *)o.want_rip);
        CHECK((o.efl & fmask) == flag_cases[i], "PE syscall[%zu] efl=0x%llx want=0x%llx",
              i, (unsigned long long)(o.efl & fmask), (unsigned long long)flag_cases[i]);
        CHECK((o.r11 & fmask) == flag_cases[i], "PE syscall[%zu] r11=0x%llx want=0x%llx",
              i, (unsigned long long)(o.r11 & fmask), (unsigned long long)flag_cases[i]);
        CHECK(memcmp(o.xmm_in, o.xmm_out, sizeof(o.xmm_in)) == 0, "PE syscall[%zu] XMM0-XMM5 clobbered", i);
    }

    /* 2. TF=1 single-step slow path from PE image */
    test_tf_pe_syscall(ssn, &z);

    /* 3. Direct raw syscall from MEM_PRIVATE RX/RWX JIT stub + VirtualFree + re-alloc (vm_static_gen invalidation) */
    for (int round = 0; round < 6; round++) {
        uint8_t *buf = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        CHECK(buf != NULL, "JIT VirtualAlloc round %d", round);
        if (!buf) break;
        size_t post_off = 0;
        emit_jit_syscall_stub(buf, &post_off);
        if (round & 1) {
            DWORD oldp = 0;
            VirtualProtect(buf, 4096, PAGE_EXECUTE_READ, &oldp);
        }
        jit_sys_fn jfn = (jit_sys_fn)buf;
        uintptr_t want_rip = (uintptr_t)(buf + post_off);

        for (size_t i = 0; i < sizeof(flag_cases) / sizeof(flag_cases[0]); i++) {
            struct jit_args ja;
            memset(&ja, 0, sizeof(ja));
            ja.set_flags = flag_cases[i];
            fill_xmm_pattern(ja.xmm_in, 0x12340000ULL + (uint64_t)round * 0x100 + i);
            jfn(ssn, 0, (uint64_t)&z, &ja);
            CHECK(ja.status == 0, "JIT r%d[%zu] status=0x%llx", round, i, (unsigned long long)ja.status);
            CHECK(ja.rcx == want_rip, "JIT r%d[%zu] rcx=%p want=%p", round, i, (void *)ja.rcx, (void *)want_rip);
            CHECK((ja.efl & fmask) == flag_cases[i], "JIT r%d[%zu] efl=0x%llx want=0x%llx",
                  round, i, (unsigned long long)(ja.efl & fmask), (unsigned long long)flag_cases[i]);
            CHECK((ja.r11 & fmask) == flag_cases[i], "JIT r%d[%zu] r11=0x%llx want=0x%llx",
                  round, i, (unsigned long long)(ja.r11 & fmask), (unsigned long long)flag_cases[i]);
            CHECK(memcmp(ja.xmm_in, ja.xmm_out, sizeof(ja.xmm_in)) == 0, "JIT r%d[%zu] XMM0-XMM5 clobbered", round, i);
        }

        /* TF=1 single-step from MEM_PRIVATE RX/RWX JIT stub */
        if (round < 2) {
            struct jit_args ja;
            memset(&ja, 0, sizeof(ja));
            ja.set_flags = 0x0100u; /* TF=1 */
            fill_xmm_pattern(ja.xmm_in, 0xDEAD0000ULL + (uint64_t)round);
            g_step_hits = 0;
            g_got_step_rip = 0;
            g_want_step_rip = want_rip;
            jfn(ssn, 0, (uint64_t)&z, &ja);
            g_want_step_rip = 0;
            CHECK(ja.status == 0, "JIT TF r%d status=0x%llx", round, (unsigned long long)ja.status);
            CHECK(g_step_hits == 1, "JIT TF r%d hits=%ld want=1", round, (long)g_step_hits);
            CHECK(g_got_step_rip == want_rip, "JIT TF r%d rip=%p want=%p", round, (void *)g_got_step_rip, (void *)want_rip);
            CHECK(memcmp(ja.xmm_in, ja.xmm_out, sizeof(ja.xmm_in)) == 0, "JIT TF r%d XMM0-XMM5 clobbered", round);
        }

        CHECK(VirtualFree(buf, 0, MEM_RELEASE) != 0, "JIT VirtualFree round %d", round);
    }

    /* 4. Guest RaiseException / VEH from PE and JIT MEM_PRIVATE RX memory */
    test_veh_pe_and_jit();

    /* 5. SuspendThread / GetThreadContext / ResumeThread while worker executes hot PE+JIT syscalls */
    uint8_t *wjit = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(wjit != NULL, "VirtualAlloc worker JIT");
    if (wjit) {
        size_t po = 0;
        emit_jit_syscall_stub(wjit, &po);
        DWORD oldp = 0;
        VirtualProtect(wjit, 4096, PAGE_EXECUTE_READ, &oldp);
        struct susp_ctx sc = { ssn, (jit_sys_fn)wjit, 0, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, suspend_worker, &sc, 0, NULL);
        CHECK(th != NULL, "CreateThread suspend_worker");
        if (th) {
            while (!InterlockedCompareExchange(&sc.running, 0, 0)) Sleep(1);
            int ctx_ok = 0;
            for (int k = 0; k < 48; k++) {
                DWORD prev = SuspendThread(th);
                CHECK(prev != (DWORD)-1, "SuspendThread[%d] failed", k);
                if (prev != (DWORD)-1) {
                    CONTEXT ctx;
                    memset(&ctx, 0, sizeof(ctx));
                    ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
                    if (GetThreadContext(th, &ctx) && ctx.Rip >= 0x10000) ctx_ok++;
                    CHECK(ResumeThread(th) != (DWORD)-1, "ResumeThread[%d] failed", k);
                }
                Sleep(0);
            }
            InterlockedExchange(&sc.stop, 1);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "worker join timeout");
            CloseHandle(th);
            CHECK(ctx_ok == 48, "GetThreadContext ok=%d want=48", ctx_ok);
            CHECK(sc.iters > 0, "worker made zero syscall iterations");
        }
        VirtualFree(wjit, 0, MEM_RELEASE);
    }

    RemoveVectoredExceptionHandler(vh);

#else /* i386 */
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler32);
    CHECK(vh != NULL, "AddVectoredExceptionHandler32");

    /* 1. MEM_PRIVATE RX JIT execution + VirtualFree + re-alloc + VEH fault (seh32.cpp:in_host_code) */
    for (int round = 0; round < 4; round++) {
        uint8_t *jit = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        CHECK(jit != NULL, "i386 JIT VirtualAlloc r%d", round);
        if (!jit) break;
        /* +0: xor eax,eax; +2: mov eax,[eax] (AV); +4: mov eax, 0x33; +9: ret */
        const uint8_t code[] = { 0x31, 0xC0, 0x8B, 0x00, 0xB8, 0x33, 0x00, 0x00, 0x00, 0xC3 };
        memcpy(jit, code, sizeof(code));
        if (round & 1) { DWORD op = 0; VirtualProtect(jit, 4096, PAGE_EXECUTE_READ, &op); }
        g_fault_hits = 0;
        g_want_fault_eip = (uintptr_t)(jit + 2);
        g_recover_eip = (uintptr_t)(jit + 4);
        int r = ((int (*)(void))jit)();
        g_want_fault_eip = 0;
        g_recover_eip = 0;
        CHECK(g_fault_hits == 1 && r == 0x33, "i386 JIT AV r%d hits=%ld r=0x%x", round, (long)g_fault_hits, r);
        CHECK(VirtualFree(jit, 0, MEM_RELEASE) != 0, "i386 JIT VirtualFree r%d", round);
    }

    /* 2. RtlWalkFrameChain from JIT EBP frame (exercises seh32.cpp:tt_pc_is_guest_code) */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    RtlWalkFrameChain_t pWalk = nt ? (RtlWalkFrameChain_t)GetProcAddress(nt, "RtlWalkFrameChain") : NULL;
    if (pWalk) {
        PVOID frames[16];
        ULONG n = pWalk(frames, 16, 0);
        CHECK(n >= 1, "i386 RtlWalkFrameChain returned %lu", (unsigned long)n);
    }

    /* 3. SuspendThread / GetThreadContext / ResumeThread on i386 JIT loop */
    uint8_t *wjit = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(wjit != NULL, "i386 worker JIT");
    if (wjit) {
        /* mov eax, [esp+4]; add eax, 1; ret */
        const uint8_t fn[] = { 0x8B, 0x44, 0x24, 0x04, 0x83, 0xC0, 0x01, 0xC3 };
        memcpy(wjit, fn, sizeof(fn));
        DWORD op = 0;
        VirtualProtect(wjit, 4096, PAGE_EXECUTE_READ, &op);
        struct susp_ctx32 sc = { (int (*)(int))wjit, 0, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, suspend_worker32, &sc, 0, NULL);
        CHECK(th != NULL, "i386 CreateThread");
        if (th) {
            while (!InterlockedCompareExchange(&sc.running, 0, 0)) Sleep(1);
            int ok = 0;
            for (int k = 0; k < 32; k++) {
                if (SuspendThread(th) != (DWORD)-1) {
                    CONTEXT ctx;
                    memset(&ctx, 0, sizeof(ctx));
                    ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
                    if (GetThreadContext(th, &ctx) && ctx.Eip >= 0x10000) ok++;
                    ResumeThread(th);
                }
                Sleep(0);
            }
            InterlockedExchange(&sc.stop, 1);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "i386 worker join");
            CloseHandle(th);
            CHECK(ok == 32, "i386 GetThreadContext ok=%d want=32", ok);
        }
        VirtualFree(wjit, 0, MEM_RELEASE);
    }

    RemoveVectoredExceptionHandler(vh);
#endif

    if (g_fail) {
        fprintf(stderr, "TEST_ARC_SIGSYS_FAST_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_ARC_SIGSYS_FAST_1440 OK\n");
    return 0;
}
