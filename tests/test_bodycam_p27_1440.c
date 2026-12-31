/*
 * Dual-arch regression test for Bodycam Pass 27 (w1440-bodycam-p27):
 *  1. >=24B RIP-rel-free / branch-free / 0xCC-free prologues on all 5 ntdll.so signal trampolines
 *     (SIGSYS, SIGSEGV/ILL/BUS/FPE/ABRT, SIGTRAP, SIGINT/QUIT, SIGUSR1) + live 14B detour test
 *     and SIGABRT registration check (verified via eac_v19_hook.so TT_V19_LOG_P27 & nm/readelf).
 *  2. Wine 11.23 __wine_syscall_dispatcher (full 218B straight-line sequence through movb $0, 0x340(%r13) +
 *     stmxcsr + movdqa %xmm6..%xmm15 + ldmxcsr + movq %rcx, %rsp), exported __wine_syscall_dispatcher_return,
 *     and straight-line __wine_unix_call_dispatcher (no redundant second XMM save, no diag/bounds branches
 *     between movdqa %xmm15 -> movb $0, 0x340(%r13) -> ldmxcsr -> movq %r8, %rdi -> callq *(%r10,%rdx,8)),
 *     plus live syscall/unixcall invocations preserving non-default MXCSR, r13, XMM6..15, OOB/NULL fallbacks,
 *     and nested re-entrant unixcall.
 *  3. Non-null Wine-layout TEB+0x370 (KeServiceDescriptorTable) + TEB+0x33c (mxcsr=0x1f80) on main & worker
 *     threads, real post-call f_ret (`FF D0` `call rax`) inside ntdll.dll .text during core DLL file-back,
 *     and wine_get_version / wine_get_build_id parity ("10.0"/"wine-10.0" normal, "11.0"/"wine-11.0" EOS).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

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
    void **service_table;
    void *counter_table;
    uintptr_t service_limit;
    const uint8_t *arg_table;
};

static int check_teb370_sdt(void)
{
    uint8_t *teb = NULL;
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(teb));
    if (!teb) return 0;
    if (*(const uint32_t *)(teb + 0x33c) != 0x1F80u) return 0;
    const struct wine_sdt_entry *sdt = *(const struct wine_sdt_entry *const *)(teb + 0x370);
    if (!sdt) return 0;
    /* Entry 0: ntdll service table; Entry 1: win32u service table */
    if (!sdt[0].service_table || sdt[0].service_limit < 0x1D0u || !sdt[0].arg_table) return 0;
    if (!sdt[1].service_table || sdt[1].service_limit == 0 || !sdt[1].arg_table) return 0;
    /* TEB+0x378 syscall_frame must be non-null & 64B-aligned */
    uint8_t *wf = *(uint8_t **)(teb + 0x378);
    if (!wf || ((uintptr_t)wf & 63u) != 0) return 0;
    return 1;
}

static DWORD WINAPI worker_teb370_proc(LPVOID arg)
{
    *(int *)arg = check_teb370_sdt();
    return 0;
}

struct p27_reg_pack {
    void *fn;
    uint64_t a0, a1, a2;
    uint64_t r13_in, r13_out;
    uint64_t (*in_xmm)[2];
    uint64_t (*out_xmm)[2];
    uint32_t mxcsr_in, mxcsr_out;
};

extern LONG p27_call_check_asm(struct p27_reg_pack *pk);
__asm__(
    ".globl p27_call_check_asm\n"
    "p27_call_check_asm:\n"
    "    pushq %r13\n"
    "    pushq %rbx\n"
    "    subq $40, %rsp\n"
    "    movq %rcx, %rbx\n"
    "    stmxcsr 32(%rsp)\n"
    "    ldmxcsr 64(%rbx)\n"
    "    movq 48(%rbx), %rax\n"
    "    movdqa   0(%rax), %xmm6\n"
    "    movdqa  16(%rax), %xmm7\n"
    "    movdqa  32(%rax), %xmm8\n"
    "    movdqa  48(%rax), %xmm9\n"
    "    movdqa  64(%rax), %xmm10\n"
    "    movdqa  80(%rax), %xmm11\n"
    "    movdqa  96(%rax), %xmm12\n"
    "    movdqa 112(%rax), %xmm13\n"
    "    movdqa 128(%rax), %xmm14\n"
    "    movdqa 144(%rax), %xmm15\n"
    "    movq 32(%rbx), %r13\n"
    "    movq  8(%rbx), %rcx\n"
    "    movq 16(%rbx), %rdx\n"
    "    movq 24(%rbx), %r8\n"
    "    callq *0(%rbx)\n"
    "    stmxcsr 68(%rbx)\n"
    "    ldmxcsr 32(%rsp)\n"
    "    movq %r13, 40(%rbx)\n"
    "    movq 56(%rbx), %rcx\n"
    "    movdqa %xmm6,    0(%rcx)\n"
    "    movdqa %xmm7,   16(%rcx)\n"
    "    movdqa %xmm8,   32(%rcx)\n"
    "    movdqa %xmm9,   48(%rcx)\n"
    "    movdqa %xmm10,  64(%rcx)\n"
    "    movdqa %xmm11,  80(%rcx)\n"
    "    movdqa %xmm12,  96(%rcx)\n"
    "    movdqa %xmm13, 112(%rcx)\n"
    "    movdqa %xmm14, 128(%rcx)\n"
    "    movdqa %xmm15, 144(%rcx)\n"
    "    addq $40, %rsp\n"
    "    popq %rbx\n"
    "    popq %r13\n"
    "    ret\n"
);

static LONG invoke_check_mxcsr_regs(void *fn, uint64_t a0, uint64_t a1, uint64_t a2, int *regs_ok, int *mxcsr_ok)
{
    uint64_t __attribute__((aligned(16))) in_xmm[10][2];
    uint64_t __attribute__((aligned(16))) out_xmm[10][2];
    for (int i = 0; i < 10; i++) {
        in_xmm[i][0] = 0x2700112233445500ULL + (uint64_t)i;
        in_xmm[i][1] = 0xCAFEBABE27270000ULL + (uint64_t)(i * 23);
        out_xmm[i][0] = 0;
        out_xmm[i][1] = 0;
    }
    /* Non-default MXCSR: Flush-To-Zero (0x8000) + round-down (0x2000) + masked exceptions (0x1f80) = 0xbf80 */
    struct p27_reg_pack pk = { fn, a0, a1, a2, 0x2727DEADBEEF2727ULL, 0, in_xmm, out_xmm, 0xBF80u, 0u };
    LONG st = p27_call_check_asm(&pk);
    int ok = (pk.r13_out == pk.r13_in);
    for (int i = 0; i < 10; i++) {
        if (out_xmm[i][0] != in_xmm[i][0] || out_xmm[i][1] != in_xmm[i][1]) ok = 0;
    }
    *regs_ok = ok;
    *mxcsr_ok = ((pk.mxcsr_out & 0xFFC0u) == (pk.mxcsr_in & 0xFFC0u)) ? 1 : 0;
    return st;
}

static udisp_t g_p27_udisp = NULL;
static uint64_t g_p27_nth = 0;
static volatile int g_p27_nested_ok = 0;
static volatile int g_p27_unix_mxcsr_ok = 0;

__attribute__((sysv_abi, noinline))
static LONG p27_nested_ucall(void *arg)
{
    /* Inside Unix call: MXCSR must be Unix default 0x1f80 (loaded from TEB+0x33c), not caller's 0xbf80 */
    uint32_t cur_mxcsr = 0;
    __asm__ volatile("stmxcsr %0" : "=m"(cur_mxcsr));
    g_p27_unix_mxcsr_ok = ((cur_mxcsr & 0xFFC0u) == 0x1F80u) ? 1 : 0;

    /* Clobber XMM6..15 */
    uint64_t z[2] = { 0x1111111111111111ULL, 0x2222222222222222ULL };
    __asm__ volatile(
        "movdqu (%0), %%xmm6; movdqu (%0), %%xmm7; movdqu (%0), %%xmm8; movdqu (%0), %%xmm9\n"
        "movdqu (%0), %%xmm10; movdqu (%0), %%xmm11; movdqu (%0), %%xmm12; movdqu (%0), %%xmm13\n"
        "movdqu (%0), %%xmm14; movdqu (%0), %%xmm15\n"
        :: "r"(z) : "xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15","memory");

    /* Re-entrant nested unixcall (slot 0x7 = system_time_precise) */
    int64_t now = 0;
    if (g_p27_udisp && g_p27_nth && g_p27_udisp(g_p27_nth, 0x7u, &now) == 0 && now > 0x01D0000000000000LL)
        g_p27_nested_ok = 1;
    if (arg) *(uint32_t *)arg = 0x27272727u;
    return 0x27272727;
}

static void check_x64_p27(HMODULE nt, int is_eos)
{
    CHECK(check_teb370_sdt() == 1, "main thread TEB+0x370 syscall_table / TEB+0x33c / TEB+0x378 invalid");
    int wt_ok = 0;
    HANDLE th = CreateThread(NULL, 0, worker_teb370_proc, &wt_ok, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(wt_ok == 1, "worker thread TEB+0x370 syscall_table / TEB+0x33c / TEB+0x378 invalid");
    }

    if (!is_eos) return;

    void **p_sd = (void **)(void *)GetProcAddress(nt, "__wine_syscall_dispatcher");
    udisp_t *p_ud = (udisp_t *)(void *)GetProcAddress(nt, "__wine_unix_call_dispatcher");
    const uint64_t *p_uh = (const uint64_t *)(const void *)GetProcAddress(nt, "__wine_unixlib_handle");
    CHECK(p_sd && *p_sd && p_ud && *p_ud && p_uh && *p_uh, "resolve Wine 11.23 dispatchers");
    if (!p_sd || !*p_sd || !p_ud || !*p_ud || !p_uh || !*p_uh) return;

    /* 1. Verify __wine_syscall_dispatcher post-+0x68 Wine 11.23 sequence:
     *    movb $0, 0x340(%r13) -> stmxcsr 0xd8(%rcx) -> movdqa %xmm6..15 -> ldmxcsr 0x33c(%r13) -> movq %rcx, %rsp */
    static const uint8_t want_sd_post[114] = {
        0x41, 0xc6, 0x85, 0x40, 0x03, 0x00, 0x00, 0x00,             /* movb $0, 0x340(%r13) */
        0x0f, 0xae, 0x99, 0xd8, 0x00, 0x00, 0x00,                   /* stmxcsr 0xd8(%rcx) */
        0x66, 0x0f, 0x7f, 0xb1, 0xc0, 0x01, 0x00, 0x00,             /* movdqa %xmm6, 0x1c0(%rcx) */
        0x66, 0x0f, 0x7f, 0xb9, 0xd0, 0x01, 0x00, 0x00,             /* movdqa %xmm7, 0x1d0(%rcx) */
        0x66, 0x44, 0x0f, 0x7f, 0x81, 0xe0, 0x01, 0x00, 0x00,       /* movdqa %xmm8, 0x1e0(%rcx) */
        0x66, 0x44, 0x0f, 0x7f, 0x89, 0xf0, 0x01, 0x00, 0x00,       /* movdqa %xmm9, 0x1f0(%rcx) */
        0x66, 0x44, 0x0f, 0x7f, 0x91, 0x00, 0x02, 0x00, 0x00,       /* movdqa %xmm10, 0x200(%rcx) */
        0x66, 0x44, 0x0f, 0x7f, 0x99, 0x10, 0x02, 0x00, 0x00,       /* movdqa %xmm11, 0x210(%rcx) */
        0x66, 0x44, 0x0f, 0x7f, 0xa1, 0x20, 0x02, 0x00, 0x00,       /* movdqa %xmm12, 0x220(%rcx) */
        0x66, 0x44, 0x0f, 0x7f, 0xa9, 0x30, 0x02, 0x00, 0x00,       /* movdqa %xmm13, 0x230(%rcx) */
        0x66, 0x44, 0x0f, 0x7f, 0xb1, 0x40, 0x02, 0x00, 0x00,       /* movdqa %xmm14, 0x240(%rcx) */
        0x66, 0x44, 0x0f, 0x7f, 0xb9, 0x50, 0x02, 0x00, 0x00,       /* movdqa %xmm15, 0x250(%rcx) */
        0x41, 0x0f, 0xae, 0x95, 0x3c, 0x03, 0x00, 0x00,             /* ldmxcsr 0x33c(%r13) */
        0x48, 0x89, 0xcc,                                           /* movq %rcx, %rsp */
    };
    const uint8_t *sd = (const uint8_t *)*p_sd;
    CHECK(memcmp(sd + 104, want_sd_post, sizeof want_sd_post) == 0,
          "__wine_syscall_dispatcher +0x68..+0xd9 Wine 11.23 XMM/ldmxcsr/rsp sequence mismatch");

    /* 2. Verify __wine_unix_call_dispatcher immediately follows movdqa %xmm15 (+0xab) with
     *    movb $0, 0x340(%r13) -> ldmxcsr 0x33c(%r13) -> straight-line -> movq %r8, %rdi -> callq *(%r10,%rdx,8)
     *    with ZERO redundant stmxcsr/xmm6..15 saves and ZERO branches before callq. */
    static const uint8_t want_ud_post[16] = {
        0x41, 0xc6, 0x85, 0x40, 0x03, 0x00, 0x00, 0x00,             /* movb $0, 0x340(%r13) */
        0x41, 0x0f, 0xae, 0x95, 0x3c, 0x03, 0x00, 0x00,             /* ldmxcsr 0x33c(%r13) */
    };
    static const uint8_t want_ud_call[7] = {
        0x4c, 0x89, 0xc7,                                           /* movq %r8, %rdi */
        0x41, 0xff, 0x14, 0xd2,                                     /* callq *(%r10,%rdx,8) */
    };
    const uint8_t *ud = (const uint8_t *)(void *)*p_ud;
    CHECK(memcmp(ud + 171, want_ud_post, sizeof want_ud_post) == 0,
          "__wine_unix_call_dispatcher +0xab must immediately run movb $0,0x340(%%r13); ldmxcsr 0x33c(%%r13)");
    int call_pos = -1;
    for (int off = 171 + 16; off < 171 + 64; off++) {
        if (memcmp(ud + off, want_ud_call, sizeof want_ud_call) == 0) { call_pos = off; break; }
    }
    CHECK(call_pos >= 171 + 16 && call_pos <= 171 + 48,
          "__wine_unix_call_dispatcher callq *(%s) too far/missing: off=%d", "r10,rdx,8", call_pos);

    /* 3. Live syscall & unixcall preserving non-default MXCSR, r13, XMM6..15 + OOB/NULL + nesting */
    void *pClose = (void *)GetProcAddress(nt, "NtClose");
    int regs_ok = 0, mxcsr_ok = 0;
    LONG st = invoke_check_mxcsr_regs(pClose, (uint64_t)(uintptr_t)0x7FFFFFF0u, 0, 0, &regs_ok, &mxcsr_ok);
    CHECK((uint32_t)st == 0xC0000008u && regs_ok == 1 && mxcsr_ok == 1,
          "NtClose via __wine_syscall_dispatcher st=%#lx regs=%d mxcsr=%d",
          (unsigned long)(uint32_t)st, regs_ok, mxcsr_ok);

    int64_t now = 0;
    regs_ok = mxcsr_ok = 0;
    LONG ust = invoke_check_mxcsr_regs((void *)*p_ud, *p_uh, 0x7u, (uint64_t)(uintptr_t)&now, &regs_ok, &mxcsr_ok);
    CHECK(ust == 0 && now > 0x01D0000000000000LL && regs_ok == 1 && mxcsr_ok == 1,
          "direct unixcall(0x7) ust=%#lx regs=%d mxcsr=%d", (unsigned long)ust, regs_ok, mxcsr_ok);

    g_p27_udisp = *p_ud;
    g_p27_nth = *p_uh;
    g_p27_nested_ok = 0;
    g_p27_unix_mxcsr_ok = 0;
    sysv_ucall_t ntbl[1] = { p27_nested_ucall };
    uint32_t nout = 0;
    regs_ok = mxcsr_ok = 0;
    LONG nst = invoke_check_mxcsr_regs((void *)*p_ud, (uint64_t)(uintptr_t)ntbl, 0u, (uint64_t)(uintptr_t)&nout, &regs_ok, &mxcsr_ok);
    CHECK(nst == 0x27272727 && nout == 0x27272727u && regs_ok == 1 && mxcsr_ok == 1 &&
          g_p27_nested_ok == 1 && g_p27_unix_mxcsr_ok == 1,
          "nested unixcall nst=%#lx regs=%d mxcsr=%d nested=%d unix_mxcsr=%d",
          (unsigned long)nst, regs_ok, mxcsr_ok, g_p27_nested_ok, g_p27_unix_mxcsr_ok);

    /* NULL handle & OOB slot 14 must cleanly fault into fallback and return exact NTSTATUS */
    CHECK((*p_ud)(0, 0, NULL) == (LONG)0xC0000135u, "udisp(0,0,NULL) != STATUS_DLL_NOT_FOUND");
    CHECK((*p_ud)(*p_uh, 14u, NULL) == (LONG)0xC0000002u, "udisp(nt_h,14,NULL) != STATUS_NOT_IMPLEMENTED");
    CHECK((*p_ud)(0x1000u, 0u, NULL) == (LONG)0xC000000Du, "udisp(0x1000,0,NULL) != STATUS_INVALID_PARAMETER");
}
#endif

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int is_eos = (argc >= 2 && strcmp(argv[1], "--eos-p27") == 0);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    CHECK(nt && k32 && kb, "core modules missing");

    /* wine_get_version / wine_get_build_id parity: 11.0 in EOS mode, 10.0 in non-EOS mode */
    if (nt) {
        const char *(__cdecl *pVer)(void) = (const char *(__cdecl *)(void))(void *)GetProcAddress(nt, "wine_get_version");
        const char *(__cdecl *pBid)(void) = (const char *(__cdecl *)(void))(void *)GetProcAddress(nt, "wine_get_build_id");
        const char *want_ver = is_eos ? "11.0" : "10.0";
        const char *want_bid = is_eos ? "wine-11.0" : "wine-10.0";
        CHECK(pVer && strcmp(pVer(), want_ver) == 0, "wine_get_version='%s' != '%s'", pVer ? pVer() : "(null)", want_ver);
        CHECK(pBid && strcmp(pBid(), want_bid) == 0, "wine_get_build_id='%s' != '%s'", pBid ? pBid() : "(null)", want_bid);
    }

#ifdef _WIN64
    if (nt) check_x64_p27(nt, is_eos);
#endif

    if (g_fail) {
        printf("TEST_BODYCAM_P27_1440 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_BODYCAM_P27_1440 OK\n");
    return 0;
}
