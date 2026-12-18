/* Wave 1196 (ARC Raiders remaining user-mode Win11 parity):
 * 1. x86_64 kernelbase!kb_ntcall saves host non-volatile regs + host bridge rsp off-register
 *    (tt_ntb_host_rec->kb_host_rsp) and reloads guest caller's rbx, rsi, rdi, r12-r15 and xmm6-15
 *    (and clears r11) before calling into hooked ntdll!Nt* exports:
 *    - Assembly hook entry verifies incoming rbx, rsi, rdi, r12-r15 and xmm6-15 match the exact
 *      guest caller sentinels (zero host-stack or host-ELF pointers in any register or spilled onto
 *      [hook_rsp .. kb_rsp)).
 *    - Nested re-entrant CreateFileW inside the hook with distinct guest sentinels also receives
 *      its own exact sentinels and returns without corrupting the outer kb_ntcall frame or regs.
 *    - RtlCaptureStackBackTrace, RtlVirtualUnwind, and SEH unwind from inside the hook succeed cleanly.
 * 2. Both x86_64 and i386 create_file_via_nt CreateOptions / ObjectAttributes parity:
 *    - FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED -> opts has FILE_OPEN_FOR_BACKUP_INTENT (0x4000),
 *      no FILE_NON_DIRECTORY_FILE (0x40), no FILE_SYNCHRONOUS_IO_NONALERT (0x20), opens file & directory.
 *    - FILE_FLAG_OPEN_NO_RECALL -> opts has FILE_OPEN_NO_RECALL (0x400000).
 *    - FILE_FLAG_POSIX_SEMANTICS -> ObjectAttributes->Attributes clears OBJ_CASE_INSENSITIVE (0x40). */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA;
typedef NTSTATUS (WINAPI *nt_create_t)(HANDLE *, ACCESS_MASK, OA *, void *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);

static nt_create_t orig_create;
static BYTE *fn_create;
static BYTE saved_create[16];
static size_t len_create;
static HMODULE g_nt, g_kb;
static WCHAR g_path1[MAX_PATH], g_path2[MAX_PATH], g_dir[MAX_PATH];

static volatile LONG g_create_hits;
static volatile ULONG g_last_opts;
static volatile ULONG g_last_oa_attrs;
static volatile LONG g_bad;
static char g_bad_msg[256];

#ifdef _WIN64
static void fail_hook(const char *why, const void *a, const void *b)
{
    if (InterlockedIncrement(&g_bad) == 1)
        snprintf(g_bad_msg, sizeof g_bad_msg, "%s (%p, %p)", why, a, b);
}

typedef struct {
    uint64_t rbx, rbp, rsi, rdi, r12, r13, r14, r15, rsp, r11, ret;
    uint8_t xmm[10][16];
} RegSnap;

static RegSnap g_snaps[4];
static volatile LONG g_depth;
static volatile int g_mode; /* 0 = capture opts only, 1 = verify sentinels + nested re-entrant, 2 = SEH throw */
static volatile LONG g_outer_verified, g_inner_verified, g_bt_ok;

/* Outer and inner guest caller sentinels (all distinct, non-host values) */
uint64_t g_regs_outer[8] = {
    0x11223344AAAA0001ull, 0x11223344AAAA0002ull, 0x11223344AAAA0003ull, 0x11223344AAAA0004ull,
    0x11223344AAAA0005ull, 0x11223344AAAA0006ull, 0x11223344AAAA0007ull, 0x11223344AAAA0008ull,
};
uint64_t g_regs_inner[8] = {
    0x22334455BBBB0011ull, 0x22334455BBBB0012ull, 0x22334455BBBB0013ull, 0x22334455BBBB0014ull,
    0x22334455BBBB0015ull, 0x22334455BBBB0016ull, 0x22334455BBBB0017ull, 0x22334455BBBB0018ull,
};
uint8_t g_xmm_outer[10][16];
uint8_t g_xmm_inner[10][16];
LONG g_clobbered;

/* regcall_ex(fn, args[8], regs[8], xmm[10][16]): loads regs+xmm, invokes fn(args[0..7]), verifies preserved on return */
extern uintptr_t regcall_ex(const void *fn, const uintptr_t *a, const uint64_t *regs, const uint8_t (*xmm)[16]);
#define XSV(n, o) "  movaps %xmm" #n ", " #o "(%rsp)\n  .seh_savexmm %xmm" #n ", " #o "\n"
#define XLD(n, o) "  movaps " #o "(%rsp), %xmm" #n "\n"
#define RLD_P(r, o) "  movq " #o "(%r10), %" #r "\n"
#define XLD_P(n, o) "  movdqu " #o "(%r11), %xmm" #n "\n"
#define RCMP_P(r, o) "  cmpq " #o "(%r10), %" #r "\n  setne %al\n  movzbl %al, %eax\n  addl %eax, %ecx\n"
#define XCMP_P(n, o) "  movdqu " #o "(%r11), %xmm0\n  pcmpeqb %xmm" #n ", %xmm0\n  pmovmskb %xmm0, %edx\n" \
                     "  cmpl $0xffff, %edx\n  setne %al\n  movzbl %al, %eax\n  addl %eax, %ecx\n"
__asm__(
    "  .text\n  .globl regcall_ex\n  .def regcall_ex; .scl 2; .type 32; .endef\n  .seh_proc regcall_ex\nregcall_ex:\n"
    "  pushq %rbp\n  .seh_pushreg %rbp\n  pushq %rbx\n  .seh_pushreg %rbx\n  pushq %rsi\n  .seh_pushreg %rsi\n"
    "  pushq %rdi\n  .seh_pushreg %rdi\n  pushq %r12\n  .seh_pushreg %r12\n  pushq %r13\n  .seh_pushreg %r13\n"
    "  pushq %r14\n  .seh_pushreg %r14\n  pushq %r15\n  .seh_pushreg %r15\n  subq $0x108, %rsp\n  .seh_stackalloc 0x108\n"
    XSV(6, 0x40) XSV(7, 0x50) XSV(8, 0x60) XSV(9, 0x70) XSV(10, 0x80)
    XSV(11, 0x90) XSV(12, 0xa0) XSV(13, 0xb0) XSV(14, 0xc0) XSV(15, 0xd0)
    "  .seh_endprologue\n"
    "  movq %r8, 0xe8(%rsp)\n  movq %r9, 0xf0(%rsp)\n"
    "  movq %rcx, %rax\n  movq %rdx, %r10\n"
    "  movq 0x20(%r10), %r11\n  movq %r11, 0x20(%rsp)\n  movq 0x28(%r10), %r11\n  movq %r11, 0x28(%rsp)\n"
    "  movq 0x30(%r10), %r11\n  movq %r11, 0x30(%rsp)\n  movq 0x38(%r10), %r11\n  movq %r11, 0x38(%rsp)\n"
    "  movq (%r10), %rcx\n  movq 8(%r10), %rdx\n  movq 0x10(%r10), %r8\n  movq 0x18(%r10), %r9\n"
    "  movq 0xe8(%rsp), %r10\n  movq 0xf0(%rsp), %r11\n"
    RLD_P(rbx, 0) RLD_P(rbp, 8) RLD_P(rsi, 16) RLD_P(rdi, 24)
    RLD_P(r12, 32) RLD_P(r13, 40) RLD_P(r14, 48) RLD_P(r15, 56)
    XLD_P(6, 0) XLD_P(7, 16) XLD_P(8, 32) XLD_P(9, 48) XLD_P(10, 64)
    XLD_P(11, 80) XLD_P(12, 96) XLD_P(13, 112) XLD_P(14, 128) XLD_P(15, 144)
    "  call *%rax\n"
    "  movq %rax, 0xe0(%rsp)\n  movq 0xe8(%rsp), %r10\n  movq 0xf0(%rsp), %r11\n  xorl %ecx, %ecx\n"
    RCMP_P(rbx, 0) RCMP_P(rbp, 8) RCMP_P(rsi, 16) RCMP_P(rdi, 24)
    RCMP_P(r12, 32) RCMP_P(r13, 40) RCMP_P(r14, 48) RCMP_P(r15, 56)
    XCMP_P(6, 0) XCMP_P(7, 16) XCMP_P(8, 32) XCMP_P(9, 48) XCMP_P(10, 64)
    XCMP_P(11, 80) XCMP_P(12, 96) XCMP_P(13, 112) XCMP_P(14, 128) XCMP_P(15, 144)
    "  addl %ecx, g_clobbered(%rip)\n  movq 0xe0(%rsp), %rax\n"
    XLD(6, 0x40) XLD(7, 0x50) XLD(8, 0x60) XLD(9, 0x70) XLD(10, 0x80)
    XLD(11, 0x90) XLD(12, 0xa0) XLD(13, 0xb0) XLD(14, 0xc0) XLD(15, 0xd0)
    "  addq $0x108, %rsp\n  popq %r15\n  popq %r14\n  popq %r13\n  popq %r12\n  popq %rdi\n  popq %rsi\n  popq %rbx\n  popq %rbp\n"
    "  ret\n  .seh_endproc\n");

static volatile DWORD g_caught_code;
__attribute__((used)) long CALLBACK seh_filter(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode == 0xE0001196u) {
        g_caught_code = e->ExceptionRecord->ExceptionCode;
        return EXCEPTION_EXECUTE_HANDLER;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
extern int seh_guard(void (*fn)(void));
__asm__(
    "  .text\n  .globl seh_guard\n  .def seh_guard; .scl 2; .type 32; .endef\n  .seh_proc seh_guard\nseh_guard:\n"
    "  subq $40, %rsp\n  .seh_stackalloc 40\n  .seh_endprologue\n"
    "sg1196_beg:\n  call *%rcx\n  nop\nsg1196_end:\n  xorl %eax, %eax\n  addq $40, %rsp\n  ret\n"
    "sg1196_exc:\n  movl $1, %eax\n  addq $40, %rsp\n  ret\n"
    "  .seh_handler __C_specific_handler, @except, @unwind\n  .seh_handlerdata\n  .long 1\n"
    "  .rva sg1196_beg, sg1196_end, seh_filter, sg1196_exc\n  .text\n  .seh_endproc\n");

/* Forward declaration of C hook called from assembly hook_create_entry */
extern NTSTATUS WINAPI hook_create_c(HANDLE *h, ACCESS_MASK a, OA *oa, void *io, LARGE_INTEGER *al,
                                     ULONG at, ULONG sh, ULONG d, ULONG o, void *ea, ULONG el);
extern void hook_create_entry(void);
/* Assembly hook prologue: mimics an anti-cheat hook that pushes rbx/rsi/rdi/r12-r15 onto the guest stack
 * AND snapshots every incoming register (before any C prologue touches them) into g_snaps[depth]. */
__asm__(
    "  .text\n  .globl hook_create_entry\n  .def hook_create_entry; .scl 2; .type 32; .endef\n  .seh_proc hook_create_entry\nhook_create_entry:\n"
    "  pushq %rbp\n  .seh_pushreg %rbp\n  pushq %rbx\n  .seh_pushreg %rbx\n  pushq %rsi\n  .seh_pushreg %rsi\n"
    "  pushq %rdi\n  .seh_pushreg %rdi\n  pushq %r12\n  .seh_pushreg %r12\n  pushq %r13\n  .seh_pushreg %r13\n"
    "  pushq %r14\n  .seh_pushreg %r14\n  pushq %r15\n  .seh_pushreg %r15\n"
    "  subq $0x68, %rsp\n  .seh_stackalloc 0x68\n  .seh_endprologue\n"
    /* Record incoming registers into g_snaps[idx] (idx = g_depth, clamped to 3) using volatile rax/r10 */
    "  movl g_depth(%rip), %eax\n  cmpl $3, %eax\n  jbe 1f\n  movl $3, %eax\n1:\n"
    "  imulq $248, %rax, %rax\n  leaq g_snaps(%rip), %r10\n  addq %rax, %r10\n"
    "  movq %rbx, 0x00(%r10)\n  movq %rbp, 0x08(%r10)\n  movq %rsi, 0x10(%r10)\n  movq %rdi, 0x18(%r10)\n"
    "  movq %r12, 0x20(%r10)\n  movq %r13, 0x28(%r10)\n  movq %r14, 0x30(%r10)\n  movq %r15, 0x38(%r10)\n"
    "  leaq 0xa8(%rsp), %rax\n  movq %rax, 0x40(%r10)\n"        /* incoming rsp (at [ret]) */
    "  movq %r11, 0x48(%r10)\n"                                  /* incoming r11 */
    "  movq 0xa8(%rsp), %rax\n  movq %rax, 0x50(%r10)\n"         /* incoming return address */
    "  movdqu %xmm6,  0x58(%r10)\n  movdqu %xmm7,  0x68(%r10)\n  movdqu %xmm8,  0x78(%r10)\n"
    "  movdqu %xmm9,  0x88(%r10)\n  movdqu %xmm10, 0x98(%r10)\n  movdqu %xmm11, 0xa8(%r10)\n"
    "  movdqu %xmm12, 0xb8(%r10)\n  movdqu %xmm13, 0xc8(%r10)\n  movdqu %xmm14, 0xd8(%r10)\n"
    "  movdqu %xmm15, 0xe8(%r10)\n"
    /* Forward all 11 NtCreateFile args to hook_create_c: rcx..r9 intact, copy stack args 5..11 from 0xd0(%rsp).. */
    "  movq 0xd0(%rsp), %rax\n  movq %rax, 0x20(%rsp)\n"
    "  movq 0xd8(%rsp), %rax\n  movq %rax, 0x28(%rsp)\n"
    "  movq 0xe0(%rsp), %rax\n  movq %rax, 0x30(%rsp)\n"
    "  movq 0xe8(%rsp), %rax\n  movq %rax, 0x38(%rsp)\n"
    "  movq 0xf0(%rsp), %rax\n  movq %rax, 0x40(%rsp)\n"
    "  movq 0xf8(%rsp), %rax\n  movq %rax, 0x48(%rsp)\n"
    "  movq 0x100(%rsp), %rax\n movq %rax, 0x50(%rsp)\n"
    "  call hook_create_c\n"
    "  addq $0x68, %rsp\n  popq %r15\n  popq %r14\n  popq %r13\n  popq %r12\n  popq %rdi\n  popq %rsi\n  popq %rbx\n  popq %rbp\n"
    "  ret\n  .seh_endproc\n");

static int in_module(HMODULE mod, DWORD64 pc)
{
    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)((BYTE *)mod + ((IMAGE_DOS_HEADER *)mod)->e_lfanew);
    return pc >= (DWORD64)mod && pc < (DWORD64)mod + nth->OptionalHeader.SizeOfImage;
}

static void check_snap(const RegSnap *s, const uint64_t expect_regs[8], const uint8_t expect_xmm[10][16], const char *tag)
{
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    ULONG_PTR stk_lo = (ULONG_PTR)tib->StackLimit;
    ULONG_PTR stk_hi = (ULONG_PTR)tib->StackBase;

    /* 1. Incoming rbx, rsi, rdi, r12-r15 must equal exact guest caller sentinels */
    if (s->rbx != expect_regs[0]) { fail_hook("incoming rbx mismatch", (void *)s->rbx, (void *)expect_regs[0]); return; }
    if (s->rsi != expect_regs[2]) { fail_hook("incoming rsi mismatch", (void *)s->rsi, (void *)expect_regs[2]); return; }
    if (s->rdi != expect_regs[3]) { fail_hook("incoming rdi mismatch", (void *)s->rdi, (void *)expect_regs[3]); return; }
    if (s->r12 != expect_regs[4]) { fail_hook("incoming r12 mismatch", (void *)s->r12, (void *)expect_regs[4]); return; }
    if (s->r13 != expect_regs[5]) { fail_hook("incoming r13 mismatch", (void *)s->r13, (void *)expect_regs[5]); return; }
    if (s->r14 != expect_regs[6]) { fail_hook("incoming r14 mismatch", (void *)s->r14, (void *)expect_regs[6]); return; }
    if (s->r15 != expect_regs[7]) { fail_hook("incoming r15 mismatch", (void *)s->r15, (void *)expect_regs[7]); return; }
    /* 2. Incoming rbp and rsp must be inside guest stack [StackLimit, StackBase); incoming r11 must be 0 (no host ptr) */
    if (s->rbp < stk_lo || s->rbp >= stk_hi) { fail_hook("incoming rbp outside guest stack", (void *)s->rbp, (void *)stk_lo); return; }
    if (s->rsp < stk_lo || s->rsp >= stk_hi) { fail_hook("incoming rsp outside guest stack", (void *)s->rsp, (void *)stk_lo); return; }
    if (s->r11 != 0) { fail_hook("incoming r11 non-zero (possible host ptr leak)", (void *)s->r11, tag); return; }
    /* 3. Incoming xmm6-xmm15 must equal exact guest caller sentinels */
    for (int x = 0; x < 10; x++) {
        if (memcmp(s->xmm[x], expect_xmm[x], 16) != 0) {
            fail_hook("incoming xmm6-15 mismatch", (void *)(intptr_t)(6 + x), tag);
            return;
        }
    }
    /* 4. Scan spilled registers in hook_create_entry's prologue [hook_rsp .. kb_rsp):
     *    push rbp..r15 wrote 8 qwords at [s->rsp - 0x40 .. s->rsp). Zero host-stack/host-ELF pointers! */
    for (ULONG_PTR p = (ULONG_PTR)s->rsp - 0x40; p < (ULONG_PTR)s->rsp; p += 8) {
        uint64_t val = *(const uint64_t *)p;
        if (val >= stk_lo && val < stk_hi) continue; /* pushed rbp (guest rec) */
        if ((val >> 32) == (expect_regs[0] >> 32)) continue; /* pushed guest sentinel */
        fail_hook("unexpected value spilled by hook prologue onto guest stack", (void *)(uintptr_t)val, (void *)p);
        return;
    }
}

NTSTATUS WINAPI hook_create_c(HANDLE *h, ACCESS_MASK a, OA *oa, void *io, LARGE_INTEGER *al,
                              ULONG at, ULONG sh, ULONG d, ULONG o, void *ea, ULONG el)
{
    LONG idx = InterlockedIncrement(&g_depth) - 1;
    InterlockedIncrement(&g_create_hits);
    g_last_opts = o;
    g_last_oa_attrs = oa ? oa->Attributes : 0xFFFFFFFFu;

    if (g_mode == 1 && idx == 0) {
        check_snap(&g_snaps[0], g_regs_outer, g_xmm_outer, "outer");

        /* Check RtlCaptureStackBackTrace from inside hook succeeds cleanly */
        void *frames[16] = {0};
        USHORT nf = RtlCaptureStackBackTrace(0, 16, frames, NULL);
        int saw_kb = 0;
        for (USHORT i = 0; i < nf; i++)
            if (in_module(g_kb, (DWORD64)(uintptr_t)frames[i])) saw_kb = 1;
        if (nf < 3 || !saw_kb)
            fail_hook("RtlCaptureStackBackTrace inside hook missed kernelbase", (void *)(uintptr_t)nf, frames[0]);
        else
            InterlockedIncrement(&g_bt_ok);

        /* Nested re-entrant CreateFileW with a distinct set of guest sentinels */
        const uintptr_t inner_args[8] = {
            (uintptr_t)g_path2, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
            0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0, 0
        };
        HANDLE h2 = (HANDLE)regcall_ex((const void *)CreateFileW, inner_args, g_regs_inner, g_xmm_inner);
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        else fail_hook("nested re-entrant CreateFileW failed", NULL, NULL);

        InterlockedIncrement(&g_outer_verified);
    } else if (g_mode == 1 && idx == 1) {
        check_snap(&g_snaps[1], g_regs_inner, g_xmm_inner, "inner");
        InterlockedIncrement(&g_inner_verified);
    } else if (g_mode == 2 && idx == 0) {
        check_snap(&g_snaps[0], g_regs_outer, g_xmm_outer, "seh");
        InterlockedDecrement(&g_depth);
        RaiseException(0xE0001196u, 0, 0, NULL);
    }

    NTSTATUS st = orig_create(h, a, oa, io, al, at, sh, d, o, ea, el);
    InterlockedDecrement(&g_depth);
    return st;
}
#else
static NTSTATUS WINAPI hook_create32(HANDLE *h, ACCESS_MASK a, OA *oa, void *io, LARGE_INTEGER *al,
                                     ULONG at, ULONG sh, ULONG d, ULONG o, void *ea, ULONG el)
{
    InterlockedIncrement(&g_create_hits);
    g_last_opts = o;
    g_last_oa_attrs = oa ? oa->Attributes : 0xFFFFFFFFu;
    return orig_create(h, a, oa, io, al, at, sh, d, o, ea, el);
}
#endif

static size_t head_len(const BYTE *p, size_t need)
{
    size_t n = 0;
    while (n < need) {
        const BYTE *q = p + n;
        if (q[0] == 0x4C && q[1] == 0x8B && q[2] == 0xD1) n += 3;
        else if (q[0] == 0x48 && q[1] == 0x8B && q[2] >= 0xC0) n += 3;
        else if (q[0] == 0x8B && q[1] >= 0xC0) n += 2;
        else if (q[0] == 0xB8) n += 5;
        else if (q[0] == 0x90) n += 1;
        else return 0;
    }
    return n;
}

static void put_jmp(BYTE *at, const void *to)
{
#ifdef _WIN64
    at[0] = 0xFF; at[1] = 0x25; memset(at + 2, 0, 4); memcpy(at + 6, &to, 8);
#else
    int32_t rel = (int32_t)((uintptr_t)to - ((uintptr_t)at + 5));
    at[0] = 0xE9; memcpy(at + 1, &rel, 4);
#endif
}

static int install_create_hook(BYTE *page, void *hook_fn)
{
    BYTE *fn = (BYTE *)GetProcAddress(g_nt, "NtCreateFile");
    if (!fn) return 0;
#ifdef _WIN64
    const size_t pre = 1;
#else
    const size_t pre = 0;
#endif
    size_t len = head_len(fn, pre + 5);
    if (!len) return 0;
    BYTE *slot = page, *relay = page + 32;
    memcpy(slot, fn, len);
    put_jmp(slot + len, fn + len);
    fn_create = fn;
    orig_create = (nt_create_t)(void *)slot;
    len_create = len;
#ifdef _WIN64
    put_jmp(relay, hook_fn);
    const BYTE *target = relay;
#else
    (void)relay;
    const BYTE *target = (const BYTE *)hook_fn;
#endif
    int64_t rel = (int64_t)(uintptr_t)target - (int64_t)((uintptr_t)fn + pre + 5);
    if (rel < INT32_MIN || rel > INT32_MAX) return 0;
    int32_t r32 = (int32_t)rel;
    DWORD old = 0, tmp = 0;
    if (!VirtualProtect(fn, len, PAGE_EXECUTE_READWRITE, &old)) return 0;
    memcpy(saved_create, fn, len);
    BYTE patch[16];
    memset(patch, 0x90, sizeof patch);
    patch[pre] = 0xE9;
    memcpy(patch + pre + 1, &r32, 4);
    memcpy(fn, patch, len);
    VirtualProtect(fn, len, old, &tmp);
    FlushInstructionCache(GetCurrentProcess(), fn, len);
    return 1;
}

static void uninstall_create_hook(void)
{
    DWORD old = 0, tmp = 0;
    if (fn_create && len_create && VirtualProtect(fn_create, len_create, PAGE_EXECUTE_READWRITE, &old)) {
        memcpy(fn_create, saved_create, len_create);
        VirtualProtect(fn_create, len_create, old, &tmp);
        FlushInstructionCache(GetCurrentProcess(), fn_create, len_create);
    }
}

#ifdef _WIN64
static void seh_throw_outer(void)
{
    const uintptr_t args[8] = {
        (uintptr_t)g_path1, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0, 0
    };
    (void)regcall_ex((const void *)CreateFileW, args, g_regs_outer, g_xmm_outer);
}
#endif

int main(void)
{
    g_nt = GetModuleHandleW(L"ntdll.dll");
    g_kb = GetModuleHandleW(L"kernelbase.dll");
    CHECK(g_nt != NULL && g_kb != NULL);

    WCHAR tmpdir[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0);
    swprintf(g_path1, MAX_PATH, L"%swave_1196_a_%lu.tmp", tmpdir, GetCurrentProcessId());
    swprintf(g_path2, MAX_PATH, L"%swave_1196_b_%lu.tmp", tmpdir, GetCurrentProcessId());
    swprintf(g_dir,   MAX_PATH, L"%swave_1196_dir_%lu",   tmpdir, GetCurrentProcessId());
    CreateDirectoryW(g_dir, NULL);

#ifdef _WIN64
    for (int x = 0; x < 10; x++) {
        for (int b = 0; b < 16; b++) {
            g_xmm_outer[x][b] = (uint8_t)(0xC0 + x * 5 + b);
            g_xmm_inner[x][b] = (uint8_t)(0xD0 + x * 3 + b);
        }
    }
    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)((BYTE *)g_nt + ((IMAGE_DOS_HEADER *)g_nt)->e_lfanew);
    ULONG_PTR hint = ((ULONG_PTR)g_nt + nth->OptionalHeader.SizeOfImage + 0xFFFF) & ~(ULONG_PTR)0xFFFF;
    BYTE *page = NULL;
    for (int i = 0; i < 4096 && !page; i++, hint += 0x10000)
        page = VirtualAlloc((void *)hint, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    CHECK(page != NULL);
    if (!page) return 1;
    CHECK(install_create_hook(page, (void *)hook_create_entry));

    /* 1. x86_64: incoming non-volatiles + xmm6-15 + zero host ptrs spilled + nested re-entrant + backtrace */
    g_mode = 1;
    const uintptr_t cf_args[8] = {
        (uintptr_t)g_path1, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
        0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0, 0
    };
    HANDLE h = (HANDLE)regcall_ex((const void *)CreateFileW, cf_args, g_regs_outer, g_xmm_outer);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) CHECK(CloseHandle(h));
    CHECK(g_clobbered == 0);
    CHECK(g_outer_verified == 1);
    CHECK(g_inner_verified == 1);
    CHECK(g_bt_ok == 1);

    /* 2. x86_64: SEH unwind from inside hook with sentinels active */
    g_mode = 2;
    g_caught_code = 0;
    CHECK(seh_guard(seh_throw_outer) == 1);
    CHECK(g_caught_code == 0xE0001196u);
    g_mode = 0;
#else
    BYTE *page = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    CHECK(page != NULL);
    if (!page) return 1;
    CHECK(install_create_hook(page, (void *)hook_create32));
    HANDLE h = CreateFileW(g_path1, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) CHECK(CloseHandle(h));
#endif

    /* 3. Dual-arch create_file_via_nt CreateOptions & ObjectAttributes parity */
    /* 3a. Normal synchronous file open: FILE_SYNCHRONOUS_IO_NONALERT (0x20) | FILE_NON_DIRECTORY_FILE (0x40), OBJ_CASE_INSENSITIVE (0x40) */
    g_last_opts = 0xFFFFFFFFu;
    g_last_oa_attrs = 0xFFFFFFFFu;
    h = CreateFileW(g_path1, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) CHECK(CloseHandle(h));
    CHECK(g_last_opts == 0x60u);
    CHECK((g_last_oa_attrs & 0x40u) == 0x40u);

    /* 3b. FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED -> opts == 0x4000 (FILE_OPEN_FOR_BACKUP_INTENT), no 0x40, no 0x20 */
    g_last_opts = 0xFFFFFFFFu;
    h = CreateFileW(g_path1, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) CHECK(CloseHandle(h));
    CHECK(g_last_opts == 0x4000u);

    /* Also open a directory with FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED */
    g_last_opts = 0xFFFFFFFFu;
    h = CreateFileW(g_dir, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) CHECK(CloseHandle(h));
    CHECK(g_last_opts == 0x4000u);

    /* 3c. FILE_FLAG_OPEN_NO_RECALL -> opts includes FILE_OPEN_NO_RECALL (0x400000) */
    g_last_opts = 0xFFFFFFFFu;
    h = CreateFileW(g_path1, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_EXISTING, FILE_FLAG_OPEN_NO_RECALL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) CHECK(CloseHandle(h));
    CHECK((g_last_opts & 0x00400000u) == 0x00400000u);
    CHECK((g_last_opts & 0x60u) == 0x60u);

    /* 3d. FILE_FLAG_POSIX_SEMANTICS -> ObjectAttributes->Attributes clears OBJ_CASE_INSENSITIVE (0x40) */
    g_last_oa_attrs = 0xFFFFFFFFu;
    h = CreateFileW(g_path1, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_EXISTING, FILE_FLAG_POSIX_SEMANTICS, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) CHECK(CloseHandle(h));
    CHECK((g_last_oa_attrs & 0x40u) == 0u);

    uninstall_create_hook();
    DeleteFileW(g_path1);
    DeleteFileW(g_path2);
    RemoveDirectoryW(g_dir);
    VirtualFree(page, 0, MEM_RELEASE);

    if (g_bad) {
        printf("FAIL inside hook (%ld): %s\n", g_bad, g_bad_msg);
        fails++;
    }
    if (fails) {
        printf("WAVE_1196 FAIL (%d)\n", fails);
        return 1;
    }
    printf("WAVE_1196 OK\n");
    return 0;
}
