/* LD_PRELOAD for unixcall (topic 270): fork that records the stack pointer mod 16 at its entry and goes on to libc's.
 * It stands for a libc whose fork keeps SSE values on the stack (CachyOS lib32-glibc, x86-64-v3): Titania's executable
 * exports fork, so this one is what Titania's calls; a host library's call that skipped Titania's would reach it
 * directly, with the caller's alignment. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <sys/types.h>
__attribute__((visibility("default"))) unsigned forkprobe_entry_sp = 99;
void *forkprobe_next;
__attribute__((constructor)) static void forkprobe_init(void) { forkprobe_next = dlsym(RTLD_NEXT, "fork"); }
#ifdef __i386__
__asm__(".text\n.globl fork\n.type fork,@function\nfork:\n"
        "    call 1f\n1:  popl %ecx\n"   /* (esp is back at its entry value) */
        "    addl $_GLOBAL_OFFSET_TABLE_+(.-1b), %ecx\n"
        "    movl %esp, %eax\n    andl $15, %eax\n"
        "    movl forkprobe_entry_sp@GOT(%ecx), %edx\n    movl %eax, (%edx)\n"
        "    movl forkprobe_next@GOT(%ecx), %edx\n    jmp *(%edx)\n");
#else
__asm__(".text\n.globl fork\n.type fork,@function\nfork:\n"
        "    movq %rsp, %rax\n    andl $15, %eax\n"
        "    movq forkprobe_entry_sp@GOTPCREL(%rip), %rdx\n    movl %eax, (%rdx)\n"
        "    movq forkprobe_next@GOTPCREL(%rip), %rdx\n    jmp *(%rdx)\n");
#endif
