/* Static -nostdlib ELF preloader (wine64-preloader / wine-preloader) for EOS Easy Anti-Cheat parity.
 * Maps argv[1] (<dir>/wine64 or <dir>/wine) and its PT_INTERP (ld-linux) via raw syscalls without a
 * second execve, shifts /proc/<pid>/cmdline, calls prctl(PR_SET_NAME, "wine64"|"wine") BEFORE ld-linux
 * maps libc.so.6, updates auxv, and jumps to ld-linux's entry point. */

#include <elf.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>

#if defined(__x86_64__)
typedef Elf64_Ehdr   Elf_Ehdr;
typedef Elf64_Phdr   Elf_Phdr;
typedef Elf64_Addr   Elf_Addr;
typedef Elf64_Off    Elf_Off;
typedef Elf64_Half   Elf_Half;
typedef Elf64_auxv_t Elf_auxv;
#define ELF_CLASS    ELFCLASS64
#define ELF_MACHINE  EM_X86_64
#define LOADER_NAME  "wine64"
#elif defined(__i386__)
typedef Elf32_Ehdr   Elf_Ehdr;
typedef Elf32_Phdr   Elf_Phdr;
typedef Elf32_Addr   Elf_Addr;
typedef Elf32_Off    Elf_Off;
typedef Elf32_Half   Elf_Half;
typedef Elf32_auxv_t Elf_auxv;
#define ELF_CLASS    ELFCLASS32
#define ELF_MACHINE  EM_386
#define LOADER_NAME  "wine"
#else
#error "wine_preloader.c: unsupported architecture"
#endif

#ifndef AT_FDCWD
#define AT_FDCWD (-100)
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 02000000
#endif
#ifndef PR_SET_NAME
#define PR_SET_NAME 15
#endif

/* Marker checked by src/process.cpp eos_bootstrapper_as_preloader() so impostors are refused. */
static const char preloader_magic[] __attribute__((used, section(".rodata"))) = "TITANIA_WINE_PRELOADER";

extern char _end[];
void _start(void);
void *wld_start(void **stack);

static inline int sc_err(long r) { return (unsigned long)r >= (unsigned long)-4095UL; }

#if defined(__x86_64__)
__asm__(
    ".text\n"
    ".globl _start\n"
    ".type _start, @function\n"
    "_start:\n"
    "  movq %rsp, %rax\n"
    "  subq $256, %rsp\n"
    "  movq %rax, (%rsp)\n"
    "  movq %rsp, %rdi\n"
    "  call wld_start\n"
    "  movq (%rsp), %rsp\n"
    "  xorq %rdx, %rdx\n"
    "  xorq %rcx, %rcx\n"
    "  xorq %rsi, %rsi\n"
    "  xorq %rdi, %rdi\n"
    "  xorq %r8, %r8\n"
    "  xorq %r9, %r9\n"
    "  xorq %r10, %r10\n"
    "  xorq %r11, %r11\n"
    "  jmp *%rax\n"
    ".size _start, .-_start\n"
);

static inline long sc6(long nr, long a1, long a2, long a3, long a4, long a5, long a6)
{
    long ret;
    register long r10 __asm__("r10") = a4;
    register long r8  __asm__("r8")  = a5;
    register long r9  __asm__("r9")  = a6;
    __asm__ volatile("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}

static __attribute__((noreturn)) void wld_exit(int code)
{
    for (;;) sc6(231 /* SYS_exit_group */, code, 0, 0, 0, 0, 0);
}
static long wld_read(int fd, void *buf, size_t len) { return sc6(0, fd, (long)buf, (long)len, 0, 0, 0); }
static long wld_write(int fd, const void *buf, size_t len) { return sc6(1, fd, (long)buf, (long)len, 0, 0, 0); }
static int  wld_open(const char *path, int flags) { return (int)sc6(257 /* SYS_openat */, AT_FDCWD, (long)path, flags, 0, 0, 0); }
static int  wld_close(int fd) { return (int)sc6(3, fd, 0, 0, 0, 0, 0); }
static long wld_mmap_raw(void *addr, size_t len, int prot, int flags, int fd, size_t off)
{
    return sc6(9 /* SYS_mmap */, (long)addr, (long)len, prot, flags, fd, (long)off);
}
static long wld_munmap(void *addr, size_t len) { return sc6(11 /* SYS_munmap */, (long)addr, (long)len, 0, 0, 0, 0); }
static long wld_mprotect(void *addr, size_t len, int prot) { return sc6(10, (long)addr, (long)len, prot, 0, 0, 0); }
static long wld_prctl(int opt, unsigned long arg2) { return sc6(157, opt, (long)arg2, 0, 0, 0, 0); }
static long wld_readlink(const char *path, char *buf, size_t len) { return sc6(267 /* SYS_readlinkat */, AT_FDCWD, (long)path, (long)buf, (long)len, 0, 0); }

#elif defined(__i386__)
__asm__(
    ".text\n"
    ".globl _start\n"
    ".type _start, @function\n"
    "_start:\n"
    "  movl %esp, %eax\n"
    "  subl $256, %esp\n"
    "  movl %eax, 12(%esp)\n"
    "  leal 12(%esp), %eax\n"
    "  movl %eax, (%esp)\n"
    "  call wld_start\n"
    "  movl 12(%esp), %esp\n"
    "  xorl %edx, %edx\n"
    "  xorl %ecx, %ecx\n"
    "  jmp *%eax\n"
    ".size _start, .-_start\n"
);

long wld_sc5(long nr, long a1, long a2, long a3, long a4, long a5);
__asm__(
    ".text\n"
    ".globl wld_sc5\n"
    ".type wld_sc5, @function\n"
    "wld_sc5:\n"
    "  pushl %ebx\n"
    "  pushl %esi\n"
    "  pushl %edi\n"
    "  movl 16(%esp), %eax\n"
    "  movl 20(%esp), %ebx\n"
    "  movl 24(%esp), %ecx\n"
    "  movl 28(%esp), %edx\n"
    "  movl 32(%esp), %esi\n"
    "  movl 36(%esp), %edi\n"
    "  int $0x80\n"
    "  popl %edi\n"
    "  popl %esi\n"
    "  popl %ebx\n"
    "  ret\n"
    ".size wld_sc5, .-wld_sc5\n"
);

long wld_mmap_raw(void *addr, size_t len, int prot, int flags, int fd, size_t off);
__asm__(
    ".text\n"
    ".globl wld_mmap_raw\n"
    ".type wld_mmap_raw, @function\n"
    "wld_mmap_raw:\n"
    "  pushl %ebp\n"
    "  pushl %ebx\n"
    "  pushl %esi\n"
    "  pushl %edi\n"
    "  movl $192, %eax\n"      /* SYS_mmap2 */
    "  movl 20(%esp), %ebx\n"
    "  movl 24(%esp), %ecx\n"
    "  movl 28(%esp), %edx\n"
    "  movl 32(%esp), %esi\n"
    "  movl 36(%esp), %edi\n"
    "  movl 40(%esp), %ebp\n"
    "  shrl $12, %ebp\n"
    "  int $0x80\n"
    "  popl %edi\n"
    "  popl %esi\n"
    "  popl %ebx\n"
    "  popl %ebp\n"
    "  ret\n"
    ".size wld_mmap_raw, .-wld_mmap_raw\n"
);

static __attribute__((noreturn)) void wld_exit(int code)
{
    for (;;) wld_sc5(252 /* SYS_exit_group */, code, 0, 0, 0, 0);
}
static long wld_read(int fd, void *buf, size_t len) { return wld_sc5(3, fd, (long)buf, (long)len, 0, 0); }
static long wld_write(int fd, const void *buf, size_t len) { return wld_sc5(4, fd, (long)buf, (long)len, 0, 0); }
static int  wld_open(const char *path, int flags) { return (int)wld_sc5(5, (long)path, flags, 0, 0, 0); }
static int  wld_close(int fd) { return (int)wld_sc5(6, fd, 0, 0, 0, 0); }
static long wld_mprotect(void *addr, size_t len, int prot) { return wld_sc5(125, (long)addr, (long)len, prot, 0, 0); }
static long wld_prctl(int opt, unsigned long arg2) { return wld_sc5(172, opt, (long)arg2, 0, 0, 0); }
static long wld_readlink(const char *path, char *buf, size_t len) { return wld_sc5(85, (long)path, (long)buf, (long)len, 0, 0); }
#endif

static size_t wld_strlen(const char *s)
{
    const char *p = s;
    while (*p) p++;
    return (size_t)(p - s);
}

static int wld_strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}

static void wld_zero(void *dst, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)dst;
    while (len--) *p++ = 0;
}

static void wld_err_str(const char *s)
{
    size_t n = wld_strlen(s);
    if (n) (void)wld_write(2, s, n);
}

static __attribute__((noreturn)) void fatal(const char *a, const char *b)
{
    wld_err_str("preloader: ");
    if (a) wld_err_str(a);
    if (b) wld_err_str(b);
    wld_err_str("\n");
    wld_exit(1);
}

static const char *wld_basename(const char *path)
{
    const char *name = path;
    for (const char *p = path; *p; p++)
        if (p[0] == '/' && p[1]) name = p + 1;
    return name;
}

static size_t page_size, page_mask;
static uintptr_t preloader_start, preloader_end;

struct mapped_elf {
    Elf_Addr bias;
    Elf_Addr phdr;
    Elf_Addr entry;
    Elf_Addr interp;
    size_t   interp_sz;
    Elf_Half phnum;
};

static void map_elf(const char *path, struct mapped_elf *out, size_t top_gap)
{
    unsigned char hdr[4096];
    int fd = wld_open(path, O_RDONLY | O_CLOEXEC);
    if (sc_err(fd)) fatal("cannot open ", path);

    size_t got = 0;
    while (got < sizeof(hdr)) {
        long r = wld_read(fd, hdr + got, sizeof(hdr) - got);
        if (r == -4 /* -EINTR */) continue;
        if (sc_err(r)) fatal("read failed: ", path);
        if (r == 0) break;
        got += (size_t)r;
    }
    if (got < sizeof(Elf_Ehdr)) fatal("short ELF header: ", path);

    const Elf_Ehdr *eh = (const Elf_Ehdr *)hdr;
    if (eh->e_ident[EI_MAG0] != ELFMAG0 || eh->e_ident[EI_MAG1] != ELFMAG1 ||
        eh->e_ident[EI_MAG2] != ELFMAG2 || eh->e_ident[EI_MAG3] != ELFMAG3 ||
        eh->e_ident[EI_CLASS] != ELF_CLASS || eh->e_machine != ELF_MACHINE ||
        (eh->e_type != ET_DYN && eh->e_type != ET_EXEC) ||
        eh->e_phentsize != sizeof(Elf_Phdr) || eh->e_phnum == 0)
        fatal("invalid ELF: ", path);

    size_t ph_bytes = (size_t)eh->e_phnum * sizeof(Elf_Phdr);
    if (eh->e_phoff > got || ph_bytes > got - eh->e_phoff)
        fatal("program headers exceed buffer: ", path);

    const Elf_Phdr *phdr = (const Elf_Phdr *)(hdr + eh->e_phoff);
    struct load_seg {
        Elf_Addr mapstart, mapend, dataend, allocend;
        Elf_Off  mapoff;
        int      prot;
    } segs[16];
    size_t nsegs = 0;
    Elf_Addr min_va = ~(Elf_Addr)0, max_va = 0;
    Elf_Addr rel_phdr = 0;

    out->bias = 0;
    out->phdr = 0;
    out->entry = eh->e_entry;
    out->interp = 0;
    out->interp_sz = 0;
    out->phnum = eh->e_phnum;

    for (unsigned i = 0; i < eh->e_phnum; i++) {
        const Elf_Phdr *ph = &phdr[i];
        if (ph->p_type == PT_PHDR) {
            rel_phdr = ph->p_vaddr;
        } else if (ph->p_type == PT_INTERP) {
            out->interp = ph->p_vaddr;
            out->interp_sz = ph->p_filesz;
        } else if (ph->p_type == PT_LOAD) {
            if (nsegs >= 16) fatal("too many PT_LOAD segments: ", path);
            if (ph->p_memsz < ph->p_filesz ||
                ph->p_vaddr > ~(Elf_Addr)0 - ph->p_memsz ||
                ph->p_vaddr + ph->p_memsz > ~(Elf_Addr)0 - (Elf_Addr)page_mask ||
                ph->p_offset > ~(Elf_Off)0 - ph->p_filesz)
                fatal("bad PT_LOAD bounds: ", path);
            if (((ph->p_vaddr ^ ph->p_offset) & page_mask) != 0)
                fatal("unaligned PT_LOAD: ", path);
            struct load_seg *s = &segs[nsegs++];
            s->mapstart = ph->p_vaddr & ~(Elf_Addr)page_mask;
            if (ph->p_filesz == 0) {
                s->dataend = s->mapstart;
                s->mapend  = s->mapstart;
            } else {
                s->dataend = ph->p_vaddr + ph->p_filesz;
                s->mapend  = (s->dataend + (Elf_Addr)page_mask) & ~(Elf_Addr)page_mask;
            }
            s->allocend = ph->p_vaddr + ph->p_memsz;
            s->mapoff   = ph->p_offset & ~(Elf_Off)page_mask;
            s->prot     = ((ph->p_flags & PF_R) ? PROT_READ  : 0) |
                          ((ph->p_flags & PF_W) ? PROT_WRITE : 0) |
                          ((ph->p_flags & PF_X) ? PROT_EXEC  : 0);
            Elf_Addr seg_end = (s->allocend + (Elf_Addr)page_mask) & ~(Elf_Addr)page_mask;
            if (s->mapstart < min_va) min_va = s->mapstart;
            if (seg_end > max_va) max_va = seg_end;
        }
    }
    if (nsegs == 0 || max_va <= min_va) fatal("no PT_LOAD segments: ", path);

    size_t span = (size_t)(max_va - min_va);
    if (eh->e_type == ET_DYN) {
        /* Optional unmapped headroom directly above ld-linux so EAC Hook #1 finds free trampoline space fast. */
        size_t gap = (top_gap && span <= ~(size_t)0 - top_gap) ? top_gap : 0;
        long base = wld_mmap_raw(NULL, span + gap, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (sc_err(base) && gap) {
            gap = 0;
            base = wld_mmap_raw(NULL, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        }
        if (sc_err(base)) fatal("mmap reserve failed: ", path);
#if defined(__x86_64__)
        if (gap) (void)wld_munmap((void *)((uintptr_t)base + span), gap);
#else
        (void)gap;
#endif
        out->bias = (Elf_Addr)(uintptr_t)base - min_va;
    } else {
        if ((uintptr_t)max_va > preloader_start && (uintptr_t)min_va < preloader_end)
            fatal("binary overlaps preloader: ", path);
        out->bias = 0;
    }

    for (size_t i = 0; i < nsegs; i++) {
        const struct load_seg *s = &segs[i];
        if (s->mapend > s->mapstart) {
            long r = wld_mmap_raw((void *)(uintptr_t)(out->bias + s->mapstart),
                                  (size_t)(s->mapend - s->mapstart), s->prot,
                                  MAP_FIXED | MAP_PRIVATE, fd, (size_t)s->mapoff);
            if (sc_err(r)) fatal("mmap segment failed: ", path);
        }
        if (!rel_phdr && s->mapoff <= eh->e_phoff &&
            (size_t)(s->mapend - s->mapstart) >= (size_t)(eh->e_phoff - s->mapoff) + ph_bytes)
            rel_phdr = s->mapstart + (Elf_Addr)(eh->e_phoff - s->mapoff);

        if (s->allocend > s->dataend) {
            Elf_Addr zero     = out->bias + s->dataend;
            Elf_Addr zeropage = (zero + (Elf_Addr)page_mask) & ~(Elf_Addr)page_mask;
            Elf_Addr zeroend  = (out->bias + s->allocend + (Elf_Addr)page_mask) & ~(Elf_Addr)page_mask;
            if (zeroend < zeropage) zeropage = zeroend;
            if (zeropage > zero) {
                void *pg = (void *)(uintptr_t)(zero & ~(Elf_Addr)page_mask);
                if (!(s->prot & PROT_WRITE)) {
                    if (sc_err(wld_mprotect(pg, page_size, s->prot | PROT_WRITE)))
                        fatal("mprotect bss failed: ", path);
                }
                wld_zero((void *)(uintptr_t)zero, (size_t)(zeropage - zero));
                if (!(s->prot & PROT_WRITE)) {
                    if (sc_err(wld_mprotect(pg, page_size, s->prot)))
                        fatal("mprotect restore failed: ", path);
                }
            }
            if (zeroend > zeropage) {
                long r = wld_mmap_raw((void *)(uintptr_t)zeropage, (size_t)(zeroend - zeropage),
                                      s->prot, MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (sc_err(r)) fatal("mmap bss failed: ", path);
            }
        }
    }

    (void)wld_close(fd);
    if (!rel_phdr) fatal("missing PT_PHDR: ", path);
    out->phdr = out->bias + rel_phdr;
    out->entry = out->bias + eh->e_entry;
}

static Elf_Addr get_auxv(const Elf_auxv *av, Elf_Addr type, Elf_Addr def_val)
{
    for (; av->a_type != AT_NULL; av++)
        if (av->a_type == type) return av->a_un.a_val;
    return def_val;
}

static void update_auxv(Elf_auxv *av, const Elf_auxv *new_av, void **stack)
{
    size_t av_count = 0, add_count = 0;
    while (av[av_count].a_type != AT_NULL) av_count++;

    for (size_t j = 0; new_av[j].a_type != AT_NULL; j++) {
        size_t i = 0;
        while (i < av_count && av[i].a_type != new_av[j].a_type) i++;
        if (i == av_count) add_count++;
    }

    char *src = (char *)*stack;
    char *dst = src - add_count * sizeof(Elf_auxv);
    dst = (char *)((uintptr_t)dst & ~(uintptr_t)15);
    if (dst < src) {
        size_t len = (size_t)((char *)(av + av_count + 1) - src);
        for (size_t i = 0; i < len; i++) dst[i] = src[i];
        av = (Elf_auxv *)((char *)av + (dst - src));
        *stack = dst;
    }

    for (size_t j = 0; new_av[j].a_type != AT_NULL; j++) {
        size_t i = 0;
        while (i < av_count && av[i].a_type != new_av[j].a_type) i++;
        if (i < av_count) {
            av[i].a_un.a_val = new_av[j].a_un.a_val;
        } else {
            av[av_count++] = new_av[j];
        }
    }
    av[av_count].a_type = AT_NULL;
    av[av_count].a_un.a_val = 0;
}

static void shift_cmdline_and_name(long argc, char **argv)
{
    if (argc >= 2 && argv[1] > argv[0]) {
        char *end = argv[argc - 1];
        while (*end) end++;
        if (end >= argv[1]) {
            size_t off = (size_t)(argv[1] - argv[0]);
            for (char *p = argv[1]; p <= end; p++) *(p - off) = *p;
            wld_zero(end - off + 1, off - 1);
            for (long i = 1; i < argc; i++) argv[i] -= off;
        }
    }
    const char *name = wld_basename(argv[1]);
    (void)wld_prctl(PR_SET_NAME, (unsigned long)(uintptr_t)name);
}

void *wld_start(void **stack)
{
    long *pargc = (long *)*stack;
    long argc = *pargc;
    char **argv = (char **)(pargc + 1);

    if (argc < 2) fatal("usage: wine-preloader <loader> [args...]", NULL);
    (void)preloader_magic[0];

    char **p = argv + argc + 1;
    while (*p) p++;
    Elf_auxv *av = (Elf_auxv *)(p + 1);

    page_size = (size_t)get_auxv(av, AT_PAGESZ, 4096);
    if (!page_size || (page_size & (page_size - 1))) page_size = 4096;
    page_mask = page_size - 1;

    preloader_start = (uintptr_t)_start & ~(uintptr_t)page_mask;
    preloader_end = ((uintptr_t)_end + (uintptr_t)page_mask) & ~(uintptr_t)page_mask;

    int drop_arg0 = (wld_strcmp(wld_basename(argv[1]), LOADER_NAME) == 0);
    const char *target = argv[1];
    char sibling[4096];
    if (!drop_arg0) {
        /* Fallback for direct preloader re-execs (spawn.cpp, tt_address_space_init start_again):
         * map the sibling <dir>/wine64 (or <dir>/wine) keeping argv intact and without emitting PRCTL #1. */
        long sl = wld_readlink("/proc/self/exe", sibling, sizeof(sibling) - 16);
        if (sc_err(sl) || sl <= 0) fatal("cannot resolve /proc/self/exe", NULL);
        sibling[sl] = '\0';
        char *slash = NULL;
        for (long i = 0; i < sl; i++)
            if (sibling[i] == '/') slash = &sibling[i];
        if (!slash) fatal("bad /proc/self/exe path", NULL);
        const char *ln = LOADER_NAME;
        char *dst = slash + 1;
        while (*ln) *dst++ = *ln++;
        *dst = '\0';
        target = sibling;
    }

    struct mapped_elf main_map, ld_map;
    map_elf(target, &main_map, 0);
    if (!main_map.interp || main_map.interp_sz == 0 || main_map.interp_sz >= 4096)
        fatal("missing PT_INTERP: ", target);

    const char *interp = (const char *)(uintptr_t)(main_map.bias + main_map.interp);
    if (interp[main_map.interp_sz - 1] != '\0') fatal("unterminated PT_INTERP: ", target);
#if defined(__x86_64__)
    map_elf(interp, &ld_map, 0x100000u);   /* 1 MiB gap above ld-linux (below wine64) */
#else
    map_elf(interp, &ld_map, 0);
#endif

    Elf_auxv new_av[8];
    new_av[0].a_type = AT_PHDR;   new_av[0].a_un.a_val = main_map.phdr;
    new_av[1].a_type = AT_PHENT;  new_av[1].a_un.a_val = sizeof(Elf_Phdr);
    new_av[2].a_type = AT_PHNUM;  new_av[2].a_un.a_val = main_map.phnum;
    new_av[3].a_type = AT_PAGESZ; new_av[3].a_un.a_val = page_size;
    new_av[4].a_type = AT_BASE;   new_av[4].a_un.a_val = ld_map.bias;
    new_av[5].a_type = AT_FLAGS;  new_av[5].a_un.a_val = get_auxv(av, AT_FLAGS, 0);
    new_av[6].a_type = AT_ENTRY;  new_av[6].a_un.a_val = main_map.entry;
    new_av[7].a_type = AT_NULL;   new_av[7].a_un.a_val = 0;

    if (drop_arg0) {
        shift_cmdline_and_name(argc, argv);
        pargc[1] = argc - 1;
        *stack = pargc + 1;
    }
    update_auxv(av, new_av, stack);

    return (void *)(uintptr_t)ld_map.entry;
}
