/*
 * Dual-arch regression test for Bodycam Pass 29 (w1440-bodycam-p29):
 *  1. P0: ntdll.so .data.rel.ro pre-constructor visibility (__wine_unix_call_funcs[14],
 *     __tt_wine_sdt[0..1], nt_service_table[], w32_service_table[] populated by ELF dynamic
 *     relocations BEFORE _dl_debug_state, ZERO constructor mprotect, ZERO 1 MiB PROT_NONE hole,
 *     and cmpq $14 OOB guard in __wine_unix_call_dispatcher).
 *  2. P0: SYSSTACK pivot & seeded NtMapViewOfSection TEB+0x378 frame scoped STRICTLY to
 *     kernel32.dll + kernelbase.dll (ntdll.dll & post-ntdll setup + win32u/user32/gdi32 run on
 *     the initial Linux stack with TEB+0x378 unseeded; verified via TT_V19_LOG_P29).
 *  3. P1: dlsym(ntdll.so, "NtFoo") == __tt_wine_sdt[0].service_table[SSN_NtFoo] for NT exports,
 *     working cleanly BOTH via direct Linux SysV AMD64 ABI call (1/2/4/5/6/7/10 args, zero 32-byte
 *     Win64 shadow-space clobber, unimplemented -> STATUS_NOT_IMPLEMENTED, ProcessInstrumentationCallback
 *     bypass) AND via __wine_syscall_dispatcher, while preserving Pass 28's 0x10000/0x20000 live bits,
 *     TEB+0x340/TEB+0x378, fiber & SEH unwind.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <setjmp.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifdef _WIN64
typedef LONG (WINAPI *udisp_t)(uint64_t, unsigned int, void *);
typedef LONG (__attribute__((sysv_abi)) *sysv_ucall_t)(void *);

struct wine_sdt_entry {
    void *const *service_table;
    void *counter_table;
    uintptr_t service_limit;
    const uint8_t *arg_table;
};

static uint32_t read_stub_ssn(HMODULE nt, const char *name)
{
    const uint8_t *p = (const uint8_t *)(void *)GetProcAddress(nt, name);
    if (!p || p[0] != 0x4Cu || p[1] != 0x8Bu || p[2] != 0xD1u || p[3] != 0xB8u) return 0xFFFFFFFFu;
    uint32_t ssn = 0;
    memcpy(&ssn, p + 4, 4);
    return ssn;
}

/* Call a Linux SysV AMD64 function with up to 6 integer args while placing a 32-byte canary directly
 * at 0(%rsp)..0x1F(%rsp) before `call` (= 8(%rsp)..0x27(%rsp) inside the callee, i.e. Win64 shadow space)
 * and verifying both the canary and SysV callee-saved GPRs (%rbx, %r12-%r15) survive untouched. */
extern LONG p29_call_sysv6_canary(void *fn, const uint64_t args[6], int *canary_ok);
extern LONG p29_call_udisp_raw_rdx(void *udisp, uint64_t handle, uint64_t raw_rdx, void *args);
extern void p29_instr_cb_trap(void);
static volatile LONG g_instr_cb_hits = 0;
__asm__(
    ".globl p29_call_sysv6_canary\n"
    "p29_call_sysv6_canary:\n"
    "    pushq %rbp\n"
    "    movq %rsp, %rbp\n"
    "    pushq %rbx\n"
    "    pushq %rdi\n"
    "    pushq %rsi\n"
    "    pushq %r12\n"
    "    pushq %r13\n"
    "    pushq %r14\n"
    "    pushq %r15\n"
    "    subq $0x48, %rsp\n"           /* 16-byte aligned: 7*8+0x48 = 0x80 */
    "    movq %r8, 0x38(%rsp)\n"       /* save canary_ok pointer */
    "    movq %rcx, %rax\n"            /* fn */
    "    movq 0x00(%rdx), %rdi\n"
    "    movq 0x08(%rdx), %rsi\n"
    "    movq 0x20(%rdx), %r8\n"
    "    movq 0x28(%rdx), %r9\n"
    "    movq 0x18(%rdx), %rcx\n"
    "    movq 0x10(%rdx), %rdx\n"
    "    movabsq $0xCA01292929292901, %r10\n"
    "    movq %r10, 0x00(%rsp)\n"
    "    movabsq $0xCA02292929292902, %r10\n"
    "    movq %r10, 0x08(%rsp)\n"
    "    movabsq $0xCA03292929292903, %r10\n"
    "    movq %r10, 0x10(%rsp)\n"
    "    movabsq $0xCA04292929292904, %r10\n"
    "    movq %r10, 0x18(%rsp)\n"
    "    movabsq $0x29BB112233445566, %rbx\n"
    "    movabsq $0x2912112233445566, %r12\n"
    "    movabsq $0x2913112233445566, %r13\n"
    "    movabsq $0x2914112233445566, %r14\n"
    "    movabsq $0x2915112233445566, %r15\n"
    "    callq *%rax\n"
    "    movl $1, %ecx\n"
    "    movabsq $0xCA01292929292901, %r10\n"
    "    cmpq %r10, 0x00(%rsp)\n"
    "    jne 1f\n"
    "    movabsq $0xCA02292929292902, %r10\n"
    "    cmpq %r10, 0x08(%rsp)\n"
    "    jne 1f\n"
    "    movabsq $0xCA03292929292903, %r10\n"
    "    cmpq %r10, 0x10(%rsp)\n"
    "    jne 1f\n"
    "    movabsq $0xCA04292929292904, %r10\n"
    "    cmpq %r10, 0x18(%rsp)\n"
    "    jne 1f\n"
    "    movabsq $0x29BB112233445566, %r10\n"
    "    cmpq %r10, %rbx\n"
    "    jne 1f\n"
    "    movabsq $0x2912112233445566, %r10\n"
    "    cmpq %r10, %r12\n"
    "    jne 1f\n"
    "    movabsq $0x2913112233445566, %r10\n"
    "    cmpq %r10, %r13\n"
    "    jne 1f\n"
    "    movabsq $0x2914112233445566, %r10\n"
    "    cmpq %r10, %r14\n"
    "    jne 1f\n"
    "    movabsq $0x2915112233445566, %r10\n"
    "    cmpq %r10, %r15\n"
    "    je 2f\n"
    "1:  xorl %ecx, %ecx\n"
    "2:  movq 0x38(%rsp), %r10\n"
    "    movl %ecx, (%r10)\n"
    "    addq $0x48, %rsp\n"
    "    popq %r15\n"
    "    popq %r14\n"
    "    popq %r13\n"
    "    popq %r12\n"
    "    popq %rsi\n"
    "    popq %rdi\n"
    "    popq %rbx\n"
    "    popq %rbp\n"
    "    ret\n"
    ".globl p29_call_udisp_raw_rdx\n"
    "p29_call_udisp_raw_rdx:\n"
    "    movq %rcx, %rax\n"
    "    movq %rdx, %rcx\n"
    "    movq %r8,  %rdx\n"
    "    movq %r9,  %r8\n"
    "    jmpq *%rax\n"
    ".globl p29_instr_cb_trap\n"
    "p29_instr_cb_trap:\n"
    "    lock addl $1, g_instr_cb_hits(%rip)\n"
    "    jmpq *%r10\n"
);

static jmp_buf g_p29_jb;
static void *g_p29_fib_main = NULL;
static void *g_p29_fib_b = NULL;
static udisp_t g_p29_udisp = NULL;
static uint64_t g_p29_nth = 0;
static volatile int g_p29_fib_b_ok = 0;

__attribute__((sysv_abi, noinline))
static LONG p29_ucall_longjmp(void *arg)
{
    (void)arg;
    longjmp(g_p29_jb, 1);
    return 0;
}

static void WINAPI p29_fib_b_proc(void *arg)
{
    (void)arg;
    int64_t now = 0;
    if (g_p29_udisp && g_p29_nth && g_p29_udisp(g_p29_nth, 0x7u, &now) == 0 && now > 0x01D0000000000000LL)
        g_p29_fib_b_ok = 1;
    SwitchToFiber(g_p29_fib_main);
}

__attribute__((sysv_abi, noinline))
static LONG p29_ucall_switch_fiber(void *arg)
{
    (void)arg;
    volatile uint64_t canary[256];
    for (int i = 0; i < 256; i++) canary[i] = 0x29F1B00000000000ULL ^ (uint64_t)i;
    SwitchToFiber(g_p29_fib_b);
    for (int i = 0; i < 256; i++)
        if (canary[i] != (0x29F1B00000000000ULL ^ (uint64_t)i)) return -1;
    return 0x29292929;
}

static void check_x64_p29(HMODULE nt, int is_eos)
{
    uint8_t *teb = NULL;
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(teb));
    CHECK(teb != NULL, "TEB is NULL");
    if (!teb) return;

    const struct wine_sdt_entry *sdt = *(const struct wine_sdt_entry *const *)(teb + 0x370);
    CHECK(sdt != NULL && sdt[0].service_table != NULL && sdt[0].service_limit >= 0x1E9u && sdt[0].arg_table != NULL,
          "TEB+0x370 wine_sdt[0] invalid");
    CHECK(LoadLibraryA("win32u.dll") != NULL, "LoadLibraryA(win32u.dll) failed");
    CHECK(sdt != NULL && sdt[1].service_table != NULL && sdt[1].service_limit >= 1000u && sdt[1].arg_table != NULL,
          "TEB+0x370 wine_sdt[1] invalid");
    if (!sdt || !sdt[0].service_table) return;

    /* Normal stub calls must work in both --normal and --eos-p29 modes */
    {
        typedef LONG (WINAPI *nt_close_t)(HANDLE);
        nt_close_t stub_close = (nt_close_t)(void *)GetProcAddress(nt, "NtClose");
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(ev && stub_close && stub_close(ev) == 0 && (uint32_t)stub_close(ev) == 0xC0000008u,
              "stub NtClose failed");
    }

    if (!is_eos) return;

    /* In EOS mode, wine_sdt[0].service_table[ssn] == dlsym(ntdll.so, "NtFoo") using Linux SysV AMD64 ABI! */
    uint32_t ssn_close = read_stub_ssn(nt, "NtClose");
    uint32_t ssn_alloc = read_stub_ssn(nt, "NtAllocateVirtualMemory");
    uint32_t ssn_free  = read_stub_ssn(nt, "NtFreeVirtualMemory");
    uint32_t ssn_prot  = read_stub_ssn(nt, "NtProtectVirtualMemory");
    uint32_t ssn_qpc   = read_stub_ssn(nt, "NtQueryPerformanceCounter");
    uint32_t ssn_csec  = read_stub_ssn(nt, "NtCreateSection");
    uint32_t ssn_mv    = read_stub_ssn(nt, "NtMapViewOfSection");
    uint32_t ssn_umv   = read_stub_ssn(nt, "NtUnmapViewOfSection");
    uint32_t ssn_unimp = read_stub_ssn(nt, "NtSerializeBoot");
    CHECK(ssn_close < sdt[0].service_limit && ssn_alloc < sdt[0].service_limit &&
          ssn_free < sdt[0].service_limit && ssn_prot < sdt[0].service_limit &&
          ssn_qpc < sdt[0].service_limit && ssn_csec < sdt[0].service_limit &&
          ssn_mv < sdt[0].service_limit && ssn_umv < sdt[0].service_limit &&
          ssn_unimp < sdt[0].service_limit,
          "stub SSNs out of range");

    /* 1-arg NtClose via SysV ABI + 32-byte shadow-space canary */
    if (ssn_close < sdt[0].service_limit) {
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL, "CreateEventA failed");
        if (ev) {
            uint64_t a[6] = { (uint64_t)(uintptr_t)ev, 0, 0, 0, 0, 0 };
            int cok = 0;
            LONG st1 = p29_call_sysv6_canary(sdt[0].service_table[ssn_close], a, &cok);
            CHECK(st1 == 0 && cok == 1, "SysV NtClose(valid) st=%#lx canary=%d", (unsigned long)st1, cok);
            cok = 0;
            LONG st2 = p29_call_sysv6_canary(sdt[0].service_table[ssn_close], a, &cok);
            CHECK((uint32_t)st2 == 0xC0000008u && cok == 1, "SysV NtClose(closed) st=%#lx canary=%d", (unsigned long)st2, cok);
        }
    }

    /* 2-arg NtQueryPerformanceCounter via SysV ABI + canary */
    if (ssn_qpc < sdt[0].service_limit) {
        LARGE_INTEGER c1 = {{0}}, f1 = {{0}};
        uint64_t a[6] = { (uint64_t)(uintptr_t)&c1, (uint64_t)(uintptr_t)&f1, 0, 0, 0, 0 };
        int cok = 0;
        LONG st = p29_call_sysv6_canary(sdt[0].service_table[ssn_qpc], a, &cok);
        CHECK(st == 0 && c1.QuadPart > 0 && f1.QuadPart > 0 && cok == 1,
              "SysV NtQueryPerformanceCounter st=%#lx canary=%d", (unsigned long)st, cok);
    }

    /* 6-arg NtAllocateVirtualMemory + 5-arg NtProtectVirtualMemory + 4-arg NtFreeVirtualMemory via SysV ABI + canary */
    if (ssn_alloc < sdt[0].service_limit && ssn_prot < sdt[0].service_limit && ssn_free < sdt[0].service_limit) {
        void *base = NULL;
        SIZE_T sz = 4096;
        uint64_t aa[6] = {
            (uint64_t)(uintptr_t)GetCurrentProcess(), (uint64_t)(uintptr_t)&base,
            0ull, (uint64_t)(uintptr_t)&sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE
        };
        int cok = 0;
        LONG st = p29_call_sysv6_canary(sdt[0].service_table[ssn_alloc], aa, &cok);
        CHECK(st == 0 && base != NULL && sz >= 4096 && cok == 1,
              "SysV 6-arg NtAllocateVirtualMemory st=%#lx base=%p canary=%d", (unsigned long)st, base, cok);
        if (base) {
            *(volatile uint32_t *)base = 0x29292929u;
            ULONG oldp = 0;
            SIZE_T psz = 4096;
            void *pbase = base;
            uint64_t pa[6] = {
                (uint64_t)(uintptr_t)GetCurrentProcess(), (uint64_t)(uintptr_t)&pbase,
                (uint64_t)(uintptr_t)&psz, PAGE_READONLY, (uint64_t)(uintptr_t)&oldp, 0
            };
            cok = 0;
            LONG pst = p29_call_sysv6_canary(sdt[0].service_table[ssn_prot], pa, &cok);
            CHECK(pst == 0 && oldp == PAGE_READWRITE && *(volatile uint32_t *)base == 0x29292929u && cok == 1,
                  "SysV 5-arg NtProtectVirtualMemory st=%#lx old=%#lx canary=%d", (unsigned long)pst, (unsigned long)oldp, cok);
            SIZE_T fsz = 0;
            uint64_t fa[6] = {
                (uint64_t)(uintptr_t)GetCurrentProcess(), (uint64_t)(uintptr_t)&base,
                (uint64_t)(uintptr_t)&fsz, MEM_RELEASE, 0, 0
            };
            cok = 0;
            LONG fst = p29_call_sysv6_canary(sdt[0].service_table[ssn_free], fa, &cok);
            CHECK(fst == 0 && cok == 1, "SysV 4-arg NtFreeVirtualMemory st=%#lx canary=%d", (unsigned long)fst, cok);
        }
    }

    /* 7-arg NtCreateSection + 10-arg NtMapViewOfSection + 2-arg NtUnmapViewOfSection via direct SysV ABI */
    if (ssn_csec < sdt[0].service_limit && ssn_mv < sdt[0].service_limit &&
        ssn_umv < sdt[0].service_limit && ssn_close < sdt[0].service_limit) {
        typedef LONG (__attribute__((sysv_abi)) *sysv_csec_t)(HANDLE *, ULONG, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
        typedef LONG (__attribute__((sysv_abi)) *sysv_mv_t)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, ULONG);
        typedef LONG (__attribute__((sysv_abi)) *sysv_umv_t)(HANDLE, void *);
        typedef LONG (__attribute__((sysv_abi)) *sysv_close_t)(HANDLE);
        sysv_csec_t pCsec = (sysv_csec_t)sdt[0].service_table[ssn_csec];
        sysv_mv_t   pMv   = (sysv_mv_t)sdt[0].service_table[ssn_mv];
        sysv_umv_t  pUmv  = (sysv_umv_t)sdt[0].service_table[ssn_umv];
        sysv_close_t pCl  = (sysv_close_t)sdt[0].service_table[ssn_close];
        HANDLE sec = NULL;
        LARGE_INTEGER maxsz;
        maxsz.QuadPart = 4096;
        LONG cst = pCsec(&sec, SECTION_ALL_ACCESS, NULL, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL);
        CHECK(cst == 0 && sec != NULL, "SysV 7-arg NtCreateSection st=%#lx sec=%p", (unsigned long)cst, sec);
        if (cst == 0 && sec) {
            void *view = NULL;
            SIZE_T vsz = 4096;
            LONG mst = pMv(sec, GetCurrentProcess(), &view, 0, 0, NULL, &vsz, 2 /* ViewUnmap */, 0, PAGE_READWRITE);
            CHECK(mst == 0 && view != NULL && vsz >= 4096,
                  "SysV 10-arg NtMapViewOfSection st=%#lx view=%p vsz=%zu", (unsigned long)mst, view, (size_t)vsz);
            if (mst == 0 && view) {
                *(volatile uint32_t *)view = 0x295E0001u;
                CHECK(*(volatile uint32_t *)view == 0x295E0001u, "mapped view R/W mismatch");
                CHECK(pUmv(GetCurrentProcess(), view) == 0, "SysV NtUnmapViewOfSection failed");
            }
            CHECK(pCl(sec) == 0, "SysV NtClose(sec) failed");
        }
    }

    /* 0-arg NtSerializeBoot via SysV ABI (STATUS_PRIVILEGE_NOT_HELD) + NULL-slot win32u[5] -> STATUS_NOT_IMPLEMENTED */
    if (ssn_unimp < sdt[0].service_limit) {
        uint64_t ua[6] = { 0 };
        int cok = 0;
        LONG ust = p29_call_sysv6_canary(sdt[0].service_table[ssn_unimp], ua, &cok);
        CHECK((uint32_t)ust == 0xC0000061u && cok == 1,
              "SysV 0-arg NtSerializeBoot st=%#lx canary=%d", (unsigned long)ust, cok);
    }
    if (sdt[1].service_table && sdt[1].service_limit > 5u) {
        uint64_t ua[6] = { 0 };
        int cok = 0;
        LONG wst = p29_call_sysv6_canary(sdt[1].service_table[5], ua, &cok);
        CHECK((uint32_t)wst == 0xC0000002u && cok == 1,
              "SysV NULL-slot w32_service_table[5] st=%#lx canary=%d", (unsigned long)wst, cok);
    }

    /* Active ProcessInstrumentationCallback: direct SysV service_table[ssn] must bypass tt_instr_nt_entry! */
    {
        typedef LONG (WINAPI *nt_sip_t)(HANDLE, ULONG, void *, ULONG);
        typedef struct { ULONG Version; ULONG Reserved; void *Callback; } PROCESS_INSTRUMENTATION_CALLBACK_INFO;
        nt_sip_t pSip = (nt_sip_t)(void *)GetProcAddress(nt, "NtSetInformationProcess");
        if (pSip && ssn_close < sdt[0].service_limit) {
            PROCESS_INSTRUMENTATION_CALLBACK_INFO on  = { 0, 0, (void *)p29_instr_cb_trap };
            PROCESS_INSTRUMENTATION_CALLBACK_INFO off = { 0, 0, NULL };
            if (pSip(GetCurrentProcess(), 40u, &on, sizeof on) == 0) {
                g_instr_cb_hits = 0;
                uint64_t a[6] = { 0xdead0ull, 0, 0, 0, 0, 0 };
                int cok = 0;
                LONG st = p29_call_sysv6_canary(sdt[0].service_table[ssn_close], a, &cok);
                LONG hits_direct = g_instr_cb_hits;
                pSip(GetCurrentProcess(), 40u, &off, sizeof off);
                CHECK((uint32_t)st == 0xC0000008u && cok == 1 && hits_direct == 0,
                      "SysV direct call hit ProcessInstrumentationCallback: st=%#lx cok=%d hits=%ld",
                      (unsigned long)st, cok, (long)hits_direct);
            }
        }
    }

    udisp_t *p_ud = (udisp_t *)(void *)GetProcAddress(nt, "__wine_unix_call_dispatcher");
    const uint64_t *p_uh = (const uint64_t *)(const void *)GetProcAddress(nt, "__wine_unixlib_handle");
    CHECK(p_ud && *p_ud && p_uh && *p_uh, "resolve EOS __wine_unix_call_dispatcher / handle");
    if (!p_ud || !*p_ud || !p_uh || !*p_uh) return;

    /* All 14 __wine_unix_call_funcs slots must be non-NULL and unique */
    void *const *uf = (void *const *)(uintptr_t)*p_uh;
    int uf_ok = 1;
    for (int i = 0; i < 14; i++) {
        if (!uf[i]) uf_ok = 0;
        for (int j = 0; j < i; j++) if (uf[j] == uf[i]) uf_ok = 0;
    }
    CHECK(uf_ok == 1, "__wine_unix_call_funcs[0..13] has NULL or duplicate slot");

    /* Verify OOB unixcall indices cleanly return STATUS_NOT_IMPLEMENTED via cmpq $14 guard */
    CHECK((*p_ud)(*p_uh, 14u, NULL) == (LONG)0xC0000002u, "OOB slot 14 failed");
    CHECK((*p_ud)(*p_uh, 15u, NULL) == (LONG)0xC0000002u, "OOB slot 15 failed");
    CHECK((*p_ud)(*p_uh, 128u, NULL) == (LONG)0xC0000002u, "OOB slot 128 failed");
    CHECK((*p_ud)(*p_uh, 0x10000u, NULL) == (LONG)0xC0000002u, "OOB slot 0x10000 failed");
    CHECK((*p_ud)(*p_uh, 0xFFFFFFFFu, NULL) == (LONG)0xC0000002u, "OOB slot 0xFFFFFFFF failed");

    /* Dirty upper-32 rdx valid + OOB */
    {
        int64_t now = 0;
        CHECK(p29_call_udisp_raw_rdx((void *)*p_ud, *p_uh, 0xCAFE000000000007ULL, &now) == 0 &&
              now > 0x01D0000000000000LL, "dirty upper-32 valid slot 0x7 failed");
        CHECK(p29_call_udisp_raw_rdx((void *)*p_ud, *p_uh, 0xCAFE00000000000EULL, NULL) == (LONG)0xC0000002u,
              "dirty upper-32 OOB slot 14 failed");
    }

    /* Preserve Pass 28 TEB+0x340 / TEB+0x378 longjmp + SwitchToFiber unwind safety */
    {
        volatile uintptr_t wf0 = *(const uintptr_t *)(teb + 0x378);
        sysv_ucall_t ltbl[1] = { p29_ucall_longjmp };
        volatile int hits = 0;
        for (volatile int i = 0; i < 8; i++) {
            if (setjmp(g_p29_jb) == 0) (void)(*p_ud)((uint64_t)(uintptr_t)ltbl, 0u, NULL);
            else hits++;
        }
        CHECK(hits == 8 && *(const uintptr_t *)(teb + 0x378) == wf0 && *(const uint8_t *)(teb + 0x340) == 1u,
              "longjmp unwind failed: hits=%d wf=%p/%p sel=%u",
              (int)hits, (void *)wf0, (void *)*(const uintptr_t *)(teb + 0x378), (unsigned)*(const uint8_t *)(teb + 0x340));
    }
    {
        uintptr_t wf0 = *(const uintptr_t *)(teb + 0x378);
        g_p29_udisp = *p_ud;
        g_p29_nth = *p_uh;
        g_p29_fib_b_ok = 0;
        g_p29_fib_main = ConvertThreadToFiber(NULL);
        g_p29_fib_b = CreateFiber(0, p29_fib_b_proc, NULL);
        CHECK(g_p29_fib_main && g_p29_fib_b, "fiber init failed");
        if (g_p29_fib_main && g_p29_fib_b) {
            sysv_ucall_t ftbl[1] = { p29_ucall_switch_fiber };
            LONG fst = (*p_ud)((uint64_t)(uintptr_t)ftbl, 0u, NULL);
            CHECK(fst == 0x29292929 && g_p29_fib_b_ok == 1 &&
                  *(const uintptr_t *)(teb + 0x378) == wf0 && *(const uint8_t *)(teb + 0x340) == 1u,
                  "fiber+ucall unwind failed: fst=%#lx ok=%d wf=%p/%p sel=%u",
                  (unsigned long)fst, g_p29_fib_b_ok, (void *)wf0,
                  (void *)*(const uintptr_t *)(teb + 0x378), (unsigned)*(const uint8_t *)(teb + 0x340));
            DeleteFiber(g_p29_fib_b);
            ConvertFiberToThread();
        }
    }
}
#endif

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int is_eos = (argc >= 2 && strcmp(argv[1], "--eos-p29") == 0);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll.dll missing");
#ifdef _WIN64
    if (nt) check_x64_p29(nt, is_eos);
#else
    (void)is_eos;
    if (nt) {
        typedef LONG (WINAPI *nt_close_t)(HANDLE);
        nt_close_t pClose = (nt_close_t)(void *)GetProcAddress(nt, "NtClose");
        CHECK(pClose != NULL && (uint32_t)pClose((HANDLE)(uintptr_t)0xdead0u) == 0xC0000008u,
              "i386 NtClose smoke failed");
    }
#endif
    if (g_fail) {
        printf("TEST_BODYCAM_P29_1440 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_BODYCAM_P29_1440 OK\n");
    return 0;
}
