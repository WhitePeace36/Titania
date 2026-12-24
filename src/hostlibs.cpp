/*
 * Host libraries the runtime uses but does not link: ICU, libxml2, fontconfig, freetype, pixman, libpng and zlib load
 * with dlopen(RTLD_LOCAL) on first use (ST2-3: avoids opening 10+ host libraries and their relocations on every start).
 *
 * Why: a library linked into the runtime, and everything it needs, is in the process's global symbol scope, and ICU
 * and libxml2 need libstdc++.so. EOS Easy Anti-Cheat's Linux module (loaded into the game, docs/ANTICHEAT.md) carries its own
 * static libstdc++ and exports its __once_proxy; ELF symbol lookup tries the global scope first, so its std::call_once
 * ran the host libstdc++'s __once_proxy, which reads the host copy's (empty) __once_call: a call to address 0 in the
 * game's first dlopen after the module was loaded (BattleBit Remastered, at DXVK's Vulkan start). Wine's wine64 has no
 * libstdc++ in its global scope, and neither has Titania now: the runtime links libstdc++ statically (its symbols stay
 * unexported, src/unixlib.dynlist), and nothing it loads with RTLD_GLOBAL needs libstdc++ (ntdll.so needs nothing).
 *
 * gen/gen_hostlibs.py makes a stub for every symbol the runtime uses from these libraries: "jmp *slot", one pointer
 * load per call. A slot starts at a resolver entry for its symbol (below), which loads the symbol's library once
 * (under a lock), looks the symbol up, fills its slot and goes on to it. A library or symbol that is missing ends the
 * process with a message naming it (as a missing linked library did, at start), not with a crash.
 *
 * Titania's own copy (packaging/corelibs.sh, lib/<arch>/<soname>: the build it was compiled and tested against, RUNPATH
 * $ORIGIN) comes first; the host's library of the same soname only when there is none.
 */
#include "titania.h"
#include "console_session.h"
#include <dlfcn.h>
#include <pthread.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

extern "C" {
struct tt_hostlib_sym { const char *name; void *data; long lib, size; };
extern void *tt_hostlib_slots[];
extern const tt_hostlib_sym tt_hostlib_syms[];
extern const int tt_hostlib_nsyms;
extern const char *const tt_hostlib_sonames[];
extern const int tt_hostlib_nlibs;
__attribute__((visibility("hidden"), used)) void *tt_hostlib_resolve(long i);
}
void *tt_bundled_dlopen(const char *soname, int flags);   /* proton.cpp */

namespace {
pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
void *handles[16];   /* per library, once loaded (gen_hostlibs.py: ICU, libxml2, fontconfig, freetype, pixman, png, zlib) */

[[noreturn]] void fail(const char *what, const char *why, const char *sym)
{
    char msg[1024];
    int n = snprintf(msg, sizeof msg, "titania: cannot load %s (%s), needed for %s\n", what, why ? why : "?", sym);
    if (n > 0) { ssize_t r = write(2, msg, (size_t)n < sizeof msg ? (size_t)n : sizeof msg - 1); (void)r; }
    tt_log("%s", msg);
    tt_console_exit();   /* the terminal's mode */
    _exit(127);
}

void *library(long li, const char *sym)
{
    if (li < 0 || li >= tt_hostlib_nlibs || li >= (long)(sizeof handles / sizeof *handles)) fail("a host library", "bad index", sym);
    void *h = __atomic_load_n(&handles[li], __ATOMIC_ACQUIRE);
    if (h) return h;
    pthread_mutex_lock(&lock);
    if (!(h = handles[li])) {
        const char *so = tt_hostlib_sonames[li];
        /* the program may have used up its descriptors: the 16 that process.cpp main keeps back, for as long as this takes. Only here, under
         * the lock, is the limit changed after the start */
        struct rlimit was, all;
        const bool more = !getrlimit(RLIMIT_NOFILE, &was) && was.rlim_cur < was.rlim_max;
        if (more) { all = was; all.rlim_cur = was.rlim_max; setrlimit(RLIMIT_NOFILE, &all); }
        h = tt_bundled_dlopen(so, RTLD_LAZY | RTLD_LOCAL);   /* lazy, as a linked library binds */
        if (more) setrlimit(RLIMIT_NOFILE, &was);
        if (!h) fail(so, dlerror(), sym);
        /* its variables (xmlFree): their values now, before any of its functions runs */
        for (int j = 0; j < tt_hostlib_nsyms; j++) {
            const tt_hostlib_sym &t = tt_hostlib_syms[j];
            if (t.lib != li || !t.size) continue;
            void *p = dlsym(h, t.name);
            if (!p) fail(so, "symbol missing", t.name);
            memcpy(t.data, p, (size_t)t.size);
        }
        __atomic_store_n(&handles[li], h, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&lock);
    return h;
}
} // namespace

/* the symbol's first call: its library (once), then the symbol alone, as lazy binding does it (resolving all of a
 * library's symbols at once made every start that uses ICU 5 ms slower). Racing first calls store the same value. */
void *tt_hostlib_resolve(long i)
{
    const tt_hostlib_sym &s = tt_hostlib_syms[i];
    void *h = library(s.lib, s.name);
    void *p = dlsym(h, s.name);
    if (!p) fail(tt_hostlib_sonames[s.lib], "symbol missing", s.name);
    __atomic_store_n(&tt_hostlib_slots[i], p, __ATOMIC_RELEASE);
    return p;
}

/* The resolver entry's common part: the symbol's index is on the stack above the caller's return address. Every
 * argument register is kept (SysV: rdi rsi rdx rcx r8 r9, al for varargs, xmm0-7; i386: the stack, and ecx/edx
 * for safety), then the call goes on to the symbol as if it had been called directly. */
#if defined(__x86_64__)
asm(".text\n.globl tt_hostlib_entry\n.hidden tt_hostlib_entry\n.type tt_hostlib_entry,@function\n.p2align 4\n"
    "tt_hostlib_entry:\n"
    "    pushq %rbp\n    movq %rsp, %rbp\n    andq $-16, %rsp\n    subq $192, %rsp\n"
    "    movq %rdi, 0(%rsp)\n    movq %rsi, 8(%rsp)\n    movq %rdx, 16(%rsp)\n    movq %rcx, 24(%rsp)\n"
    "    movq %r8, 32(%rsp)\n    movq %r9, 40(%rsp)\n    movq %rax, 48(%rsp)\n    movq %r10, 56(%rsp)\n"
    "    movdqa %xmm0, 64(%rsp)\n    movdqa %xmm1, 80(%rsp)\n    movdqa %xmm2, 96(%rsp)\n    movdqa %xmm3, 112(%rsp)\n"
    "    movdqa %xmm4, 128(%rsp)\n    movdqa %xmm5, 144(%rsp)\n    movdqa %xmm6, 160(%rsp)\n    movdqa %xmm7, 176(%rsp)\n"
    "    movq 8(%rbp), %rdi\n    call tt_hostlib_resolve\n    movq %rax, %r11\n"
    "    movq 0(%rsp), %rdi\n    movq 8(%rsp), %rsi\n    movq 16(%rsp), %rdx\n    movq 24(%rsp), %rcx\n"
    "    movq 32(%rsp), %r8\n    movq 40(%rsp), %r9\n    movq 48(%rsp), %rax\n    movq 56(%rsp), %r10\n"
    "    movdqa 64(%rsp), %xmm0\n    movdqa 80(%rsp), %xmm1\n    movdqa 96(%rsp), %xmm2\n    movdqa 112(%rsp), %xmm3\n"
    "    movdqa 128(%rsp), %xmm4\n    movdqa 144(%rsp), %xmm5\n    movdqa 160(%rsp), %xmm6\n    movdqa 176(%rsp), %xmm7\n"
    "    movq %rbp, %rsp\n    popq %rbp\n    addq $8, %rsp\n    jmp *%r11\n"
    ".size tt_hostlib_entry,.-tt_hostlib_entry\n");
#else
asm(".text\n.globl tt_hostlib_entry\n.hidden tt_hostlib_entry\n.type tt_hostlib_entry,@function\n.p2align 4\n"
    "tt_hostlib_entry:\n"
    "    pushl %ebp\n    movl %esp, %ebp\n    pushl %ecx\n    pushl %edx\n"
    "    andl $-16, %esp\n    subl $12, %esp\n    pushl 4(%ebp)\n    call tt_hostlib_resolve\n"
    "    movl -4(%ebp), %ecx\n    movl -8(%ebp), %edx\n"
    "    movl %ebp, %esp\n    popl %ebp\n    addl $4, %esp\n    jmp *%eax\n"
    ".size tt_hostlib_entry,.-tt_hostlib_entry\n");
#endif
