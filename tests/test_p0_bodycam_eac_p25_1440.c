/*
 * Dual-arch regression test for Bodycam Pass 25 (w1440-bodycam-p25):
 *  1. Wine 11.23 ntdll.so!__wine_unix_call_dispatcher & __wine_syscall_dispatcher byte patterns
 *     (49 89 ca, 65 48 8b 0c 25 78 03 00 00, 8f 41 70, 0x340 selector toggle, 4c 89 c7 41 ff 14 d2).
 *  2. Live execution through both dispatchers: patched slot 0xd direct call, 16-byte SysV stack
 *     alignment, TEB+0x340 0->1 toggle, re-entrant nested unix_call, Win64 callee-saved register
 *     (r13, XMM6..XMM15) preservation, custom-table fallback, OOB slot rejection, and TEB+0x378==NULL
 *     fallback safety on both dispatchers.
 *  3. Exact Wine 11.23 32-byte Nt* / Zw* syscall stubs (`eb 01 c3 ff 14 25 00 10 fe 7f c3`) on
 *     ntdll.dll and win32u.dll plus disk==memory parity.
 *  4. Wine 11.23 DOS stub tail at +0x60..+0x7F ("t be run in DOS mode.\r\r\n$\0...") and
 *     uppercase "KERNEL32.dll" EAT.Name + disk==memory CheckSum parity (and live TEB+0x378
 *     wine_syscall_frame seeding during core DLL file-back verified via eac_v19_hook.so).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static const uint8_t k_wine_sig[32] = "Wine builtin DLL";
static const uint8_t k_wine_dos_tail[32] = {
    't',' ','b','e',' ','r','u','n',' ','i','n',' ','D','O','S',' ','m','o','d','e','.','\r','\r','\n','$',
    0, 0, 0, 0, 0, 0, 0
};

static BYTE *read_file_all(const char *path, DWORD *out_sz)
{
    *out_sz = 0;
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return NULL;
    DWORD sz = GetFileSize(f, NULL);
    if (sz == INVALID_FILE_SIZE || sz < 0x100 || sz > 32 * 1024 * 1024) { CloseHandle(f); return NULL; }
    BYTE *buf = (BYTE *)malloc(sz);
    if (!buf) { CloseHandle(f); return NULL; }
    DWORD got = 0, n = 0;
    while (got < sz && ReadFile(f, buf + got, sz - got, &n, NULL) && n) got += n;
    CloseHandle(f);
    if (got != sz) { free(buf); return NULL; }
    *out_sz = sz;
    return buf;
}

static BYTE *read_sys_dll(const char *dll, DWORD *out_sz)
{
    char sysdir[MAX_PATH] = { 0 }, path[MAX_PATH + 64];
    UINT slen = GetSystemDirectoryA(sysdir, MAX_PATH);
    if (!slen || slen >= MAX_PATH - 32) return NULL;
    snprintf(path, sizeof path, "%s\\%s", sysdir, dll);
    return read_file_all(path, out_sz);
}

static const char *get_eat_name(const BYTE *b)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY exp = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!exp.VirtualAddress) return NULL;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(b + exp.VirtualAddress);
    return ed->Name ? (const char *)(b + ed->Name) : NULL;
}

static void check_dos_tail_and_k32_eat(HMODULE nt, HMODULE k32, HMODULE kb, int is_eos, const char *wine_dir)
{
    HMODULE mods[3] = { nt, k32, kb };
    const char *names[3] = { "ntdll.dll", "kernel32.dll", "kernelbase.dll" };
    const char *want_eat[3] = {
        "ntdll.dll",
        "KERNEL32.dll",
        is_eos ? "kernelbase.dll" : "KERNELBASE.dll"
    };

    for (int i = 0; i < 3; i++) {
        const BYTE *b = (const BYTE *)mods[i];
        const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
        const IMAGE_NT_HEADERS *nth = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
        if (is_eos) {
            CHECK(dos->e_lfanew == 0x80u, "%s EOS e_lfanew=%#lx != 0x80", names[i], (unsigned long)dos->e_lfanew);
            CHECK(memcmp(b + 0x40, k_wine_sig, 32) == 0, "%s+0x40 Wine sig missing", names[i]);
            CHECK(memcmp(b + 0x60, k_wine_dos_tail, 32) == 0, "%s+0x60..0x7F Wine DOS tail mismatch", names[i]);
        }
        const char *en = get_eat_name(b);
        CHECK(en && strcmp(en, want_eat[i]) == 0,
              "%s EAT.Name='%s' != '%s'", names[i], en ? en : "(null)", want_eat[i]);

        DWORD dsz = 0;
        BYTE *disk = NULL;
        if (wine_dir && wine_dir[0]) {
            char p[512];
            snprintf(p, sizeof p, "%s\\%s", wine_dir, names[i]);
            disk = read_file_all(p, &dsz);
        } else {
            disk = read_sys_dll(names[i], &dsz);
        }
        CHECK(disk != NULL, "%s disk read failed", names[i]);
        if (disk) {
            const IMAGE_DOS_HEADER *fdos = (const IMAGE_DOS_HEADER *)disk;
            const IMAGE_NT_HEADERS *fnt = (const IMAGE_NT_HEADERS *)(disk + fdos->e_lfanew);
            if (wine_dir && wine_dir[0]) {
                CHECK(fdos->e_lfanew == 0x80u, "%s disk e_lfanew=%#lx != 0x80", names[i], (unsigned long)fdos->e_lfanew);
                CHECK(memcmp(disk + 0x40, k_wine_sig, 32) == 0, "%s disk +0x40 Wine sig missing", names[i]);
                CHECK(memcmp(disk + 0x60, k_wine_dos_tail, 32) == 0, "%s disk +0x60..0x7F Wine DOS tail mismatch", names[i]);
            }
            if (fdos->e_lfanew == dos->e_lfanew) {
                CHECK(fnt->OptionalHeader.CheckSum != 0 && fnt->OptionalHeader.CheckSum == nth->OptionalHeader.CheckSum,
                      "%s CheckSum disk=%#lx != mem=%#lx",
                      names[i], (unsigned long)fnt->OptionalHeader.CheckSum, (unsigned long)nth->OptionalHeader.CheckSum);
            }
            free(disk);
        }
    }
}

#ifdef _WIN64
typedef LONG (WINAPI *udisp_t)(uint64_t, unsigned int, void *);
typedef LONG (__attribute__((sysv_abi)) *sysv_ucall_t)(void *);

static const uint8_t *find_bytes(const uint8_t *hay, size_t hlen, const uint8_t *needle, size_t nlen)
{
    if (nlen > hlen) return NULL;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (memcmp(hay + i, needle, nlen) == 0) return hay + i;
    }
    return NULL;
}

static int addr_in_maps_substr(uintptr_t addr, const char *substr, const char *perm_prefix)
{
    FILE *f = fopen("Z:\\proc\\self\\maps", "rb");
    if (!f) return -1;
    char line[1024];
    int found = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long long lo = 0, hi = 0;
        char perms[16] = { 0 };
        if (sscanf(line, "%llx-%llx %15s", &lo, &hi, perms) == 3) {
            if ((uintptr_t)lo <= addr && addr < (uintptr_t)hi &&
                strncmp(perms, perm_prefix, strlen(perm_prefix)) == 0 &&
                strstr(line, substr) != NULL) {
                found = 1;
                break;
            }
        }
    }
    fclose(f);
    return found;
}

struct mprot_req { void *addr; size_t len; int prot; long ret; };
__attribute__((sysv_abi, noinline))
static LONG sysv_do_mprotect(void *arg)
{
    struct mprot_req *r = (struct mprot_req *)arg;
    long ret;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(10L /* SYS_mprotect */), "D"(r->addr), "S"(r->len), "d"((long)r->prot)
        : "rcx", "r11", "memory");
    r->ret = ret;
    return ret == 0 ? 0 : (LONG)0xC0000001u;
}

static volatile LONG g_custom_hits = 0;
__attribute__((sysv_abi, noinline))
static LONG custom_fallback_fn(void *arg)
{
    InterlockedIncrement(&g_custom_hits);
    if (arg) *(uint32_t *)arg = 0x25252525u;
    return 0x25252525;
}

static sysv_ucall_t g_orig_0xd = NULL;
static udisp_t g_udisp_nested = NULL;
static uint64_t g_nt_handle_nested = 0;
static volatile LONG g_hook_hits = 0;
static volatile int g_hook_aligned_ok = 0;
static volatile int g_hook_teb340_zero = 0;
static volatile int g_hook_nested_ok = 0;
static volatile int g_hook_linux_sc_ok = 0;

__attribute__((sysv_abi, noinline))
static LONG hook_slot_0xd_strict(void *args)
{
    uintptr_t rsp_val = 0;
    __asm__ volatile("movq %%rsp, %0" : "=r"(rsp_val));
    /* Inside a SysV function with frame pushed, verify aligned movdqa on stack works and check TEB+0x340 == 0 */
    uint8_t teb340 = 0xFF;
    __asm__ volatile("movb %%gs:0x340, %0" : "=q"(teb340));
    g_hook_teb340_zero = (teb340 == 0) ? 1 : 0;

    /* Clobber all SysV volatile XMM6..XMM15 to prove dispatcher saves & restores Win64 non-volatile XMM6..15 */
    uint64_t junk[2] = { 0xDEADBEEFCAFEBABEULL, 0x0123456789ABCDEFULL };
    __asm__ volatile(
        "movdqu (%0), %%xmm6\n"
        "movdqu (%0), %%xmm7\n"
        "movdqu (%0), %%xmm8\n"
        "movdqu (%0), %%xmm9\n"
        "movdqu (%0), %%xmm10\n"
        "movdqu (%0), %%xmm11\n"
        "movdqu (%0), %%xmm12\n"
        "movdqu (%0), %%xmm13\n"
        "movdqu (%0), %%xmm14\n"
        "movdqu (%0), %%xmm15\n"
        :: "r"(junk)
        : "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15", "memory");

    /* Aligned SSE stack store (faults #GP if caller misaligned %rsp) */
    uint64_t __attribute__((aligned(16))) align_check[2] = { rsp_val, 0x14402500ULL };
    __asm__ volatile("movdqa %0, %%xmm0\nmovdqa %%xmm0, %0\n" : "+m"(align_check) :: "xmm0", "memory");
    g_hook_aligned_ok = (align_check[1] == 0x14402500ULL) ? 1 : 0;

    /* Execute a raw Linux getpid syscall inside the patched PE hook to verify tt_unix_call_depth > 0 */
    long lpid = -1;
    __asm__ volatile("syscall" : "=a"(lpid) : "a"(39L /* SYS_getpid */) : "rcx", "r11", "memory");
    g_hook_linux_sc_ok = (lpid > 0) ? 1 : 0;

    /* Re-entrant nested unix_call (slot 0x7 = system_time_precise) */
    if (g_udisp_nested && g_nt_handle_nested) {
        int64_t now = 0;
        LONG nst = g_udisp_nested(g_nt_handle_nested, 0x7u, &now);
        g_hook_nested_ok = (nst == 0 && now > 0x01D0000000000000LL) ? 1 : 0;
    }

    InterlockedIncrement(&g_hook_hits);
    return g_orig_0xd ? g_orig_0xd(args) : (LONG)0xC0000002u;
}

struct udisp_chk_pack {
    udisp_t fn;
    uint64_t h;
    uint64_t code;
    void *args;
    uint64_t r13_in;
    uint64_t r13_out;
    uint64_t (*in_xmm)[2];
    uint64_t (*out_xmm)[2];
};
extern LONG call_udisp_asm(struct udisp_chk_pack *pk);
__asm__(
    ".globl call_udisp_asm\n"
    "call_udisp_asm:\n"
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
    "    movl 16(%rbx), %edx\n"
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

/* Call udisp(h, code, args) while loading sentinels into r13 & xmm6..xmm15 and checking exact preservation. */
__attribute__((noinline))
static LONG call_udisp_check_regs(udisp_t fn, uint64_t h, unsigned int code, void *args, int *regs_ok)
{
    uint64_t __attribute__((aligned(16))) in_xmm[10][2];
    uint64_t __attribute__((aligned(16))) out_xmm[10][2];
    for (int i = 0; i < 10; i++) {
        in_xmm[i][0] = 0x1122334455667700ULL + (uint64_t)i;
        in_xmm[i][1] = 0xAABBCCDDEEFF0000ULL + (uint64_t)(i * 17);
        out_xmm[i][0] = 0;
        out_xmm[i][1] = 0;
    }
    struct udisp_chk_pack pk = { fn, h, (uint64_t)code, args, 0x1337C0DE25251337ULL, 0, in_xmm, out_xmm };
    LONG st = call_udisp_asm(&pk);
    int ok = (pk.r13_out == pk.r13_in);
    for (int i = 0; i < 10; i++) {
        if (out_xmm[i][0] != in_xmm[i][0] || out_xmm[i][1] != in_xmm[i][1]) ok = 0;
    }
    *regs_ok = ok;
    return st;
}

extern LONG call_ntclose_asm(void *fn, HANDLE h, uint64_t r13_in, uint64_t *r13_out);
__asm__(
    ".globl call_ntclose_asm\n"
    "call_ntclose_asm:\n"
    "    pushq %r13\n"
    "    pushq %rbx\n"
    "    subq $40, %rsp\n"
    "    movq %r9, %rbx\n"
    "    movq %r8, %r13\n"
    "    movq %rcx, %rax\n"
    "    movq %rdx, %rcx\n"
    "    callq *%rax\n"
    "    movq %r13, (%rbx)\n"
    "    addq $40, %rsp\n"
    "    popq %rbx\n"
    "    popq %r13\n"
    "    ret\n"
);

/* Call NtClose(h) while loading r13 sentinel to prove __wine_syscall_dispatcher preserves r13. */
__attribute__((noinline))
static LONG call_ntclose_check_r13(void *fn, HANDLE h, int *r13_ok)
{
    uint64_t r13_in = 0x5A5A252513135A5AULL, r13_out = 0;
    LONG st = call_ntclose_asm(fn, h, r13_in, &r13_out);
    *r13_ok = (r13_out == r13_in);
    return st;
}

static void check_x64_pass25(HMODULE nt, int is_eos, const char *wine_dir)
{
    /* 1. Verify exact Wine 11.23 32B Nt* stubs (eb 01 c3 ff 14 25 00 10 fe 7f c3) */
    static const uint8_t want_mid[13] = {
        0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01,
        0x75, 0x03, 0x0F, 0x05, 0xC3
    };
    static const uint8_t want_tail[11] = {
        0xEB, 0x01, 0xC3, 0xFF, 0x14, 0x25, 0x00, 0x10, 0xFE, 0x7F, 0xC3
    };
    const char *snames[4] = { "NtClose", "ZwClose", "NtMapViewOfSection", "NtAllocateVirtualMemory" };
    for (int i = 0; i < 4; i++) {
        const uint8_t *fn = (const uint8_t *)(void *)GetProcAddress(nt, snames[i]);
        CHECK(fn != NULL, "GetProcAddress(%s) NULL", snames[i]);
        if (!fn) continue;
        CHECK(fn[0] == 0x4C && fn[1] == 0x8B && fn[2] == 0xD1 && fn[3] == 0xB8, "%s prologue mismatch", snames[i]);
        CHECK(memcmp(fn + 8, want_mid, sizeof want_mid) == 0, "%s +0x08..+0x14 mismatch", snames[i]);
        CHECK(memcmp(fn + 21, want_tail, sizeof want_tail) == 0, "%s +0x15..+0x1F Wine 11.23 tail mismatch", snames[i]);
    }
    HMODULE w32 = LoadLibraryA("win32u.dll");
    if (w32) {
        const uint8_t *fn = (const uint8_t *)(void *)GetProcAddress(w32, "NtGdiFlush");
        CHECK(fn && memcmp(fn + 21, want_tail, sizeof want_tail) == 0, "win32u!NtGdiFlush tail mismatch");
    }

    /* Verify TEB+0x378 syscall_frame is 64-byte aligned with valid cs/ss defaults */
    uint8_t *teb = NULL;
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(teb));
    CHECK(teb != NULL, "TEB NULL");
    uint8_t *wframe = teb ? *(uint8_t **)(teb + 0x378) : NULL;
    CHECK(wframe != NULL && ((uintptr_t)wframe & 63u) == 0, "TEB+0x378=%p not 64B-aligned", (void *)wframe);
    if (wframe) {
        uint64_t cs = *(const uint64_t *)(wframe + 0x78);
        uint64_t ss = *(const uint64_t *)(wframe + 0x90);
        CHECK(cs == 0x33u && ss == 0x2bu, "TEB+0x378 cs=%#llx ss=%#llx", (unsigned long long)cs, (unsigned long long)ss);
    }

    if (!is_eos) { (void)wine_dir; return; }

    /* 2. Inspect ntdll.so!__wine_unix_call_dispatcher & __wine_syscall_dispatcher byte patterns */
    void **p_sdisp = (void **)(void *)GetProcAddress(nt, "__wine_syscall_dispatcher");
    udisp_t *p_udisp = (udisp_t *)(void *)GetProcAddress(nt, "__wine_unix_call_dispatcher");
    const uint64_t *p_handle = (const uint64_t *)(const void *)GetProcAddress(nt, "__wine_unixlib_handle");
    CHECK(p_sdisp && *p_sdisp && p_udisp && *p_udisp && p_handle && *p_handle, "resolve ntdll wine dispatchers");
    if (!p_sdisp || !*p_sdisp || !p_udisp || !*p_udisp || !p_handle || !*p_handle) return;

    const uint8_t *sd = (const uint8_t *)*p_sdisp;
    const uint8_t *ud = (const uint8_t *)(void *)*p_udisp;
    CHECK(addr_in_maps_substr((uintptr_t)sd, "/x86_64-unix/ntdll.so", "r-x") == 1, "__wine_syscall_dispatcher not in ntdll.so r-x");
    CHECK(addr_in_maps_substr((uintptr_t)ud, "/x86_64-unix/ntdll.so", "r-x") == 1, "__wine_unix_call_dispatcher not in ntdll.so r-x");

    static const uint8_t pat_u_prolog[] = {
        0x49, 0x89, 0xca,                                     /* mov %rcx, %r10 */
        0x65, 0x48, 0x8b, 0x0c, 0x25, 0x78, 0x03, 0x00, 0x00, /* mov %gs:0x378, %rcx */
        0x8f, 0x41, 0x70,                                     /* pop 0x70(%rcx) */
        0xc7, 0x81, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00 /* movl $0x20000, 0xb4(%rcx) */
    };
    static const uint8_t pat_s_prolog[] = {
        0x65, 0x48, 0x8b, 0x0c, 0x25, 0x78, 0x03, 0x00, 0x00, /* mov %gs:0x378, %rcx */
        0x8f, 0x41, 0x70,                                     /* pop 0x70(%rcx) */
        0x9c,                                                 /* pushf */
        0x8f, 0x81, 0x80, 0x00, 0x00, 0x00,                   /* pop 0x80(%rcx) */
        0xc7, 0x81, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 /* movl $0, 0xb4(%rcx) */
    };
    static const uint8_t pat_gs30_r13[] = { 0x65, 0x4c, 0x8b, 0x2c, 0x25, 0x30, 0x00, 0x00, 0x00 };
    static const uint8_t pat_sel_0[]    = { 0x41, 0xc6, 0x85, 0x40, 0x03, 0x00, 0x00, 0x00 };
    static const uint8_t pat_sel_1[]    = { 0x41, 0xc6, 0x85, 0x40, 0x03, 0x00, 0x00, 0x01 };
    static const uint8_t pat_call_ind[] = { 0x4c, 0x89, 0xc7, 0x41, 0xff, 0x14, 0xd2 };

    CHECK(memcmp(ud, pat_u_prolog, sizeof pat_u_prolog) == 0, "__wine_unix_call_dispatcher Wine 11.23 prologue mismatch");
    CHECK(find_bytes(ud, 640, pat_gs30_r13, sizeof pat_gs30_r13) != NULL, "__wine_unix_call_dispatcher missing mov %%gs:0x30, %%r13");
    CHECK(find_bytes(ud, 640, pat_sel_0, sizeof pat_sel_0) != NULL, "__wine_unix_call_dispatcher missing movb $0, 0x340(%%r13)");
    CHECK(find_bytes(ud, 640, pat_call_ind, sizeof pat_call_ind) != NULL, "__wine_unix_call_dispatcher missing mov %%r8,%%rdi; call *(%%r10,%%rdx,8)");
    CHECK(find_bytes(ud, 640, pat_sel_1, sizeof pat_sel_1) != NULL, "__wine_unix_call_dispatcher missing movb $1, 0x340(%%r13)");

    CHECK(memcmp(sd, pat_s_prolog, sizeof pat_s_prolog) == 0, "__wine_syscall_dispatcher Wine 11.23 prologue mismatch");
    CHECK(find_bytes(sd, 256, pat_gs30_r13, sizeof pat_gs30_r13) != NULL, "__wine_syscall_dispatcher missing mov %%gs:0x30, %%r13");
    CHECK(find_bytes(sd, 256, pat_sel_0, sizeof pat_sel_0) != NULL, "__wine_syscall_dispatcher missing movb $0, 0x340(%%r13)");
    CHECK(find_bytes(sd, 640, pat_sel_1, sizeof pat_sel_1) != NULL, "__wine_syscall_dispatcher missing movb $1, 0x340(%%r13)");

    /* 3. Live syscall through __wine_syscall_dispatcher preserving r13 + updating TEB+0x340 */
    void *pClose = (void *)GetProcAddress(nt, "NtClose");
    int r13_ok = 0;
    LONG st_c = call_ntclose_check_r13(pClose, (HANDLE)(uintptr_t)0x7FFFFFF0u, &r13_ok);
    CHECK((uint32_t)st_c == 0xC0000008u && r13_ok == 1, "NtClose via __wine_syscall_dispatcher st=%#lx r13_ok=%d", (unsigned long)(uint32_t)st_c, r13_ok);

    /* 4. Live unix_call: patched slot 0xd, r13/XMM6-15 preservation, alignment, TEB+0x340 0->1, re-entrancy, fallback */
    udisp_t udisp = *p_udisp;
    uint64_t nt_handle = *p_handle;
    sysv_ucall_t *funcs = (sysv_ucall_t *)(uintptr_t)nt_handle;

    /* Custom-table fallback path */
    sysv_ucall_t ctbl[1] = { custom_fallback_fn };
    uint32_t cout = 0;
    int cregs_ok = 0;
    g_custom_hits = 0;
    LONG cr = call_udisp_check_regs(udisp, (uint64_t)(uintptr_t)ctbl, 0u, &cout, &cregs_ok);
    CHECK(cr == 0x25252525 && cout == 0x25252525u && g_custom_hits == 1 && cregs_ok == 1,
          "custom fallback cr=%#lx cout=%#x hits=%ld regs=%d", (unsigned long)cr, cout, g_custom_hits, cregs_ok);

    /* Patch live ntdll.so!__wine_unix_call_funcs[0xd] and invoke via direct fast path */
    void *page = (void *)((uintptr_t)&funcs[0xd] & ~(uintptr_t)0xFFFull);
    sysv_ucall_t mprot_tbl[1] = { sysv_do_mprotect };
    struct mprot_req mr = { page, 4096, 3 /* PROT_READ|PROT_WRITE */, -1 };
    LONG mp_st = udisp((uint64_t)(uintptr_t)mprot_tbl, 0u, &mr);
    CHECK(mp_st == 0 && mr.ret == 0, "mprotect(__wine_unix_call_funcs RW) st=%#lx ret=%ld", (unsigned long)mp_st, mr.ret);
    if (mp_st == 0 && mr.ret == 0) {
        g_orig_0xd = funcs[0xd];
        g_udisp_nested = udisp;
        g_nt_handle_nested = nt_handle;
        g_hook_hits = 0;
        g_hook_aligned_ok = 0;
        g_hook_teb340_zero = 0;
        g_hook_nested_ok = 0;
        g_hook_linux_sc_ok = 0;
        funcs[0xd] = hook_slot_0xd_strict;

        struct { USHORT Length, MaximumLength; WCHAR *Buffer; } us;
        WCHAR wpath[] = L"\\??\\C:\\windows";
        us.Length = (USHORT)(wcslen(wpath) * sizeof(WCHAR));
        us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
        us.Buffer = wpath;
        struct { ULONG Length; HANDLE RootDirectory; void *ObjectName; ULONG Attributes; void *SD, *SQOS; } oa;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa;
        oa.ObjectName = &us;
        struct { const void *attr; char *name; ULONG *size; UINT disposition; } nt2u;
        char ubuf[512] = "";
        ULONG usz = sizeof ubuf;
        nt2u.attr = &oa; nt2u.name = ubuf; nt2u.size = &usz; nt2u.disposition = 1;

        int uregs_ok = 0;
        LONG ust = call_udisp_check_regs(udisp, nt_handle, 0xd, &nt2u, &uregs_ok);
        uint8_t teb340_after = 0;
        __asm__ volatile("movb %%gs:0x340, %0" : "=q"(teb340_after));
        CHECK(ust == 0 && ubuf[0] == '/' && g_hook_hits == 1 && uregs_ok == 1,
              "patched slot 0xd ust=%#lx path='%s' hits=%ld regs_ok=%d",
              (unsigned long)ust, ubuf, g_hook_hits, uregs_ok);
        CHECK(g_hook_aligned_ok == 1 && g_hook_teb340_zero == 1 && teb340_after == 1 &&
              g_hook_nested_ok == 1 && g_hook_linux_sc_ok == 1,
              "slot 0xd invariants align=%d teb340_in=%d teb340_out=%u nested=%d linux_sc=%d",
              g_hook_aligned_ok, g_hook_teb340_zero, (unsigned)teb340_after, g_hook_nested_ok, g_hook_linux_sc_ok);

        /* OOB slot on ntdll handle falls back cleanly */
        CHECK(udisp(nt_handle, 14u, NULL) == (LONG)0xC0000002u, "OOB slot 14 != STATUS_NOT_IMPLEMENTED");

        funcs[0xd] = g_orig_0xd;
        mr.prot = 1;
        (void)udisp((uint64_t)(uintptr_t)mprot_tbl, 0u, &mr);
    }

    /* 5. TEB+0x378 == NULL safety on BOTH __wine_syscall_dispatcher & __wine_unix_call_dispatcher */
    if (teb && wframe) {
        *(void **)(teb + 0x378) = NULL;
        int r13_null_ok = 0;
        LONG st_null_sc = call_ntclose_check_r13(pClose, (HANDLE)(uintptr_t)0x7FFFFFF0u, &r13_null_ok);
        int64_t now_null = 0;
        int regs_null_ok = 0;
        LONG st_null_uc = call_udisp_check_regs(udisp, nt_handle, 0x7u, &now_null, &regs_null_ok);
        *(void **)(teb + 0x378) = wframe;
        CHECK((uint32_t)st_null_sc == 0xC0000008u && r13_null_ok == 1,
              "TEB+0x378==NULL syscall failed st=%#lx r13=%d", (unsigned long)(uint32_t)st_null_sc, r13_null_ok);
        CHECK(st_null_uc == 0 && now_null > 0x01D0000000000000LL && regs_null_ok == 1,
              "TEB+0x378==NULL unix_call failed st=%#lx now=%#llx regs=%d",
              (unsigned long)st_null_uc, (unsigned long long)now_null, regs_null_ok);
    }
}
#endif

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int is_eos = (argc >= 2 && strcmp(argv[1], "--eos-p25") == 0);
    const char *wine_dir = (argc >= 3) ? argv[2] : NULL;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    CHECK(nt && k32 && kb, "core modules missing");
    if (!nt || !k32 || !kb) return 1;

    check_dos_tail_and_k32_eat(nt, k32, kb, is_eos, wine_dir);
#ifdef _WIN64
    check_x64_pass25(nt, is_eos, wine_dir);
#endif

    if (g_fail) {
        printf("TEST_P0_BODYCAM_EAC_P25_1440 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_P0_BODYCAM_EAC_P25_1440 OK\n");
    return 0;
}
