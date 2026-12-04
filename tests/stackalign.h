/* call_at_sp(fn, mod, n, args): calls fn(args[0..n-1]) (stdcall or cdecl: the stack is put back from the frame) so that
 * the stack pointer is 'mod' mod 16 at fn's entry. x86 only: Windows guarantees 4-byte alignment there, while host
 * (GCC/glibc) code expects esp = 12 mod 16 at a function's entry and may keep SSE values on the stack with movaps.
 * The callee must be reached from this helper directly: MinGW-built test code realigns its own frames. */
#ifndef TESTS_STACKALIGN_H
#define TESTS_STACKALIGN_H
#include <stdint.h>
#ifndef _WIN64
uintptr_t call_at_sp(const void *fn, unsigned mod, unsigned n, const uintptr_t *args);
unsigned sp_probe(void);   /* esp mod 16 at its entry */
__asm__(".text\n"
        ".globl _call_at_sp\n"
        "_call_at_sp:\n"
        "    pushl %ebp\n"
        "    movl %esp, %ebp\n"
        "    pushl %esi\n"
        "    pushl %edi\n"
        "    pushl %ebx\n"
        "    movl 16(%ebp), %ecx\n"          /* n */
        "    movl 20(%ebp), %esi\n"          /* args */
        "    andl $-16, %esp\n"
        "    subl $64, %esp\n"
        "    leal 4(,%ecx,4), %edx\n"        /* entry sp = S - 4n - 4 = mod: S = mod + 4n + 4 (mod 16) */
        "    addl 12(%ebp), %edx\n"
        "    negl %edx\n"
        "    andl $15, %edx\n"
        "    subl %edx, %esp\n"
        "    testl %ecx, %ecx\n"
        "    jz 2f\n"
        "1:  pushl -4(%esi,%ecx,4)\n"
        "    decl %ecx\n"
        "    jnz 1b\n"
        "2:  call *8(%ebp)\n"
        "    leal -12(%ebp), %esp\n"
        "    popl %ebx\n"
        "    popl %edi\n"
        "    popl %esi\n"
        "    popl %ebp\n"
        "    ret\n"
        ".globl _sp_probe\n"
        "_sp_probe:\n"
        "    movl %esp, %eax\n"
        "    andl $15, %eax\n"
        "    ret\n");
#endif
#endif
