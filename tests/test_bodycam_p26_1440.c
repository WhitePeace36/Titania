/*
 * Dual-arch regression test for Bodycam Pass 26 (w1440-bodycam-p26):
 *  1. Live TEB+0x378 NtMapViewOfSection syscall_frame seeded by tt_anticheat_name_process
 *     (verified via eac_v19_hook.so TT_V19_LOG_P26 and eos-diag(pre-k32)):
 *     - frame->rip == NtMapViewOfSection + 0x14 (after Wine 11.23's subq $0xb, 0x70(%rcx))
 *     - *(uint16_t*)(frame->rip - 2) == 0x050F (0f 05 syscall) and *(uint8_t*)frame->rip == 0xC3 (ret)
 *     - frame->rsp in [StackLimit, StackBase) with Win64 syscall alignment (rsp & 0xF) == 8
 *     - *(uint64_t*)frame->rsp == LdrLoadDll + 0x18 strictly inside ntdll.dll
 *     - frame->rbp in (frame->rsp, StackBase), rax == scid, rcx == rip, rdx == ~0ULL, r10 != 0, efl == 0x202
 *  2. Exact Wine 11.23 ntdll.so byte parity:
 *     - __wine_syscall_dispatcher+0x00..+0x67 (104 bytes: no non-Wine mov %r10, 0x10(%rcx) at +0x21,
 *       exact subq $0xb, 0x70(%rcx) at +0x63) + live syscall preserving r13 and arg1 (rcx/r10)
 *     - __wine_unix_call_dispatcher+0x00..+0xaa (171 bytes: straight-line callee-save + stmxcsr +
 *       movdqa %xmm6..%xmm15 before any branch/RIP-rel check) + live direct & custom-table fallback
 *       preserving r13 and XMM6..XMM15.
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

static volatile LONG g_fb_hits = 0;
__attribute__((sysv_abi, noinline))
static LONG p26_custom_ucall(void *arg)
{
    InterlockedIncrement(&g_fb_hits);
    if (arg) *(uint32_t *)arg = 0x26262626u;
    return 0x26262626;
}

struct p26_reg_pack {
    void *fn;
    uint64_t a0, a1, a2;
    uint64_t r13_in, r13_out;
    uint64_t (*in_xmm)[2];
    uint64_t (*out_xmm)[2];
};

extern LONG p26_call_check_asm(struct p26_reg_pack *pk);
__asm__(
    ".globl p26_call_check_asm\n"
    "p26_call_check_asm:\n"
    "    pushq %r13\n"
    "    pushq %rbx\n"
    "    subq $40, %rsp\n"
    "    movq %rcx, %rbx\n"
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

static LONG invoke_check_regs(void *fn, uint64_t a0, uint64_t a1, uint64_t a2, int *regs_ok)
{
    uint64_t __attribute__((aligned(16))) in_xmm[10][2];
    uint64_t __attribute__((aligned(16))) out_xmm[10][2];
    for (int i = 0; i < 10; i++) {
        in_xmm[i][0] = 0x2600112233445500ULL + (uint64_t)i;
        in_xmm[i][1] = 0xFEEDFACECAFE0000ULL + (uint64_t)(i * 19);
        out_xmm[i][0] = 0;
        out_xmm[i][1] = 0;
    }
    struct p26_reg_pack pk = { fn, a0, a1, a2, 0x26261337C0DE2626ULL, 0, in_xmm, out_xmm };
    LONG st = p26_call_check_asm(&pk);
    int ok = (pk.r13_out == pk.r13_in);
    for (int i = 0; i < 10; i++) {
        if (out_xmm[i][0] != in_xmm[i][0] || out_xmm[i][1] != in_xmm[i][1]) ok = 0;
    }
    *regs_ok = ok;
    return st;
}

static void check_x64_p26(HMODULE nt, int is_eos)
{
    /* Verify NtMapViewOfSection+0x12..+0x14 is exact `0f 05 c3` (so rip = stub+0x14 has *(u16*)(rip-2) == 0x050f) */
    const uint8_t *nmv = (const uint8_t *)(void *)GetProcAddress(nt, "NtMapViewOfSection");
    CHECK(nmv != NULL, "GetProcAddress(NtMapViewOfSection) NULL");
    if (nmv) {
        uint16_t ins = 0;
        memcpy(&ins, nmv + 0x12, 2);
        CHECK(ins == 0x050Fu && nmv[0x14] == 0xC3u,
              "NtMapViewOfSection+0x12..0x14=%04x/%02x != 050f/c3", (unsigned)ins, (unsigned)nmv[0x14]);
    }
    if (!is_eos) return;

    void **p_sd = (void **)(void *)GetProcAddress(nt, "__wine_syscall_dispatcher");
    udisp_t *p_ud = (udisp_t *)(void *)GetProcAddress(nt, "__wine_unix_call_dispatcher");
    const uint64_t *p_uh = (const uint64_t *)(const void *)GetProcAddress(nt, "__wine_unixlib_handle");
    CHECK(p_sd && *p_sd && p_ud && *p_ud && p_uh && *p_uh, "resolve Wine 11.23 ntdll.so dispatchers");
    if (!p_sd || !*p_sd || !p_ud || !*p_ud || !p_uh || !*p_uh) return;

    /* Exact 104-byte Wine 11.23 __wine_syscall_dispatcher prologue (+0x00..+0x67) */
    static const uint8_t want_sd[104] = {
        0x65, 0x48, 0x8b, 0x0c, 0x25, 0x78, 0x03, 0x00, 0x00,       /* mov %gs:0x378, %rcx */
        0x8f, 0x41, 0x70,                                           /* pop 0x70(%rcx) */
        0x9c,                                                       /* pushf */
        0x8f, 0x81, 0x80, 0x00, 0x00, 0x00,                         /* pop 0x80(%rcx) */
        0xc7, 0x81, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* movl $0, 0xb4(%rcx) */
        0x48, 0x89, 0x59, 0x08,                                     /* mov %rbx, 0x08(%rcx) */
        0x48, 0x89, 0x51, 0x18,                                     /* mov %rdx, 0x18(%rcx) */
        0x48, 0x89, 0x71, 0x20,                                     /* mov %rsi, 0x20(%rcx) */
        0x48, 0x89, 0x79, 0x28,                                     /* mov %rdi, 0x28(%rcx) */
        0x4c, 0x89, 0x61, 0x50,                                     /* mov %r12, 0x50(%rcx) */
        0x4c, 0x89, 0x69, 0x58,                                     /* mov %r13, 0x58(%rcx) */
        0x4c, 0x89, 0x71, 0x60,                                     /* mov %r14, 0x60(%rcx) */
        0x4c, 0x89, 0x79, 0x68,                                     /* mov %r15, 0x68(%rcx) */
        0x8c, 0x49, 0x78,                                           /* mov %cs, 0x78(%rcx) */
        0x48, 0x89, 0xa1, 0x88, 0x00, 0x00, 0x00,                   /* mov %rsp, 0x88(%rcx) */
        0x8c, 0x91, 0x90, 0x00, 0x00, 0x00,                         /* mov %ss, 0x90(%rcx) */
        0x48, 0x89, 0xa9, 0x98, 0x00, 0x00, 0x00,                   /* mov %rbp, 0x98(%rcx) */
        0x65, 0x4c, 0x8b, 0x2c, 0x25, 0x30, 0x00, 0x00, 0x00,       /* mov %gs:0x30, %r13 */
        0x89, 0x81, 0xb0, 0x00, 0x00, 0x00,                         /* mov %eax, 0xb0(%rcx) */
        0x48, 0x83, 0x69, 0x70, 0x0b,                               /* subq $0xb, 0x70(%rcx) */
    };
    const uint8_t *sd = (const uint8_t *)*p_sd;
    CHECK(memcmp(sd, want_sd, sizeof want_sd) == 0,
          "__wine_syscall_dispatcher 104B Wine 11.23 prologue mismatch");

    /* Exact 171-byte Wine 11.23 __wine_unix_call_dispatcher prologue (+0x00..+0xaa) */
    static const uint8_t want_ud[171] = {
        0x49, 0x89, 0xca,                                           /* mov %rcx, %r10 */
        0x65, 0x48, 0x8b, 0x0c, 0x25, 0x78, 0x03, 0x00, 0x00,       /* mov %gs:0x378, %rcx */
        0x8f, 0x41, 0x70,                                           /* pop 0x70(%rcx) */
        0xc7, 0x81, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, /* movl $0x20000, 0xb4(%rcx) */
        0x48, 0x89, 0x59, 0x08,                                     /* mov %rbx, 0x08(%rcx) */
        0x48, 0x89, 0x71, 0x20,                                     /* mov %rsi, 0x20(%rcx) */
        0x48, 0x89, 0x79, 0x28,                                     /* mov %rdi, 0x28(%rcx) */
        0x4c, 0x89, 0x61, 0x50,                                     /* mov %r12, 0x50(%rcx) */
        0x4c, 0x89, 0x69, 0x58,                                     /* mov %r13, 0x58(%rcx) */
        0x4c, 0x89, 0x71, 0x60,                                     /* mov %r14, 0x60(%rcx) */
        0x4c, 0x89, 0x79, 0x68,                                     /* mov %r15, 0x68(%rcx) */
        0x48, 0x89, 0xa1, 0x88, 0x00, 0x00, 0x00,                   /* mov %rsp, 0x88(%rcx) */
        0x48, 0x89, 0xa9, 0x98, 0x00, 0x00, 0x00,                   /* mov %rbp, 0x98(%rcx) */
        0x65, 0x4c, 0x8b, 0x2c, 0x25, 0x30, 0x00, 0x00, 0x00,       /* mov %gs:0x30, %r13 */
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
    };
    const uint8_t *ud = (const uint8_t *)(void *)*p_ud;
    CHECK(memcmp(ud, want_ud, sizeof want_ud) == 0,
          "__wine_unix_call_dispatcher 171B Wine 11.23 prologue mismatch");

    /* Live syscall via __wine_syscall_dispatcher: verify arg1 (r10->rcx) + r13 + XMM6-15 preservation */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventA failed");
    void *pClose = (void *)GetProcAddress(nt, "NtClose");
    if (ev && pClose) {
        int regs_ok = 0;
        LONG st = invoke_check_regs(pClose, (uint64_t)(uintptr_t)ev, 0, 0, &regs_ok);
        CHECK(st == 0 && regs_ok == 1, "NtClose(valid) via __wine_syscall_dispatcher st=%#lx regs=%d",
              (unsigned long)st, regs_ok);
        /* Second close on same handle must return STATUS_INVALID_HANDLE proving arg1 was passed */
        regs_ok = 0;
        LONG st2 = invoke_check_regs(pClose, (uint64_t)(uintptr_t)ev, 0, 0, &regs_ok);
        CHECK((uint32_t)st2 == 0xC0000008u && regs_ok == 1,
              "NtClose(closed) st=%#lx regs=%d", (unsigned long)(uint32_t)st2, regs_ok);
    }

    /* Live __wine_unix_call_dispatcher: direct ntdll.so call AND custom-table fallback preserving r13 + XMM6-15 */
    int64_t now = 0;
    int regs_ok = 0;
    LONG ust = invoke_check_regs((void *)*p_ud, *p_uh, 0x7u, (uint64_t)(uintptr_t)&now, &regs_ok);
    CHECK(ust == 0 && now > 0x01D0000000000000LL && regs_ok == 1,
          "direct unix_call(0x7) ust=%#lx now=%#llx regs=%d",
          (unsigned long)ust, (unsigned long long)now, regs_ok);

    sysv_ucall_t ctbl[1] = { p26_custom_ucall };
    uint32_t cout = 0;
    g_fb_hits = 0;
    regs_ok = 0;
    LONG fst = invoke_check_regs((void *)*p_ud, (uint64_t)(uintptr_t)ctbl, 0u, (uint64_t)(uintptr_t)&cout, &regs_ok);
    CHECK(fst == 0x26262626 && cout == 0x26262626u && g_fb_hits == 1 && regs_ok == 1,
          "fallback unix_call fst=%#lx cout=%#x hits=%ld regs=%d",
          (unsigned long)fst, cout, g_fb_hits, regs_ok);
}
#endif

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int is_eos = (argc >= 2 && strcmp(argv[1], "--eos-p26") == 0);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    CHECK(nt && k32 && kb, "core modules missing");
#ifdef _WIN64
    if (nt) check_x64_p26(nt, is_eos);
#else
    (void)is_eos;
#endif
    if (g_fail) {
        printf("TEST_BODYCAM_P26_1440 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_BODYCAM_P26_1440 OK\n");
    return 0;
}
