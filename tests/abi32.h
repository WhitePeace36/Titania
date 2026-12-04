/* x86 calling conventions of exports: how far a call moves the caller's esp.
 * abi32_esp_drift(f, args, n, caller_pops, &eax) pushes the n argument words (args[0] = first argument, pushed
 * last), calls f, adds caller_pops to esp (what the caller of a cdecl function does; 0 for stdcall) and returns
 * esp afterwards minus esp before: 0 when f popped exactly what its convention says. *eax (may be NULL): f's return
 * value. A static naked function: every test including this header gets its own copy, no symbol clash at link. */
#ifndef TESTS_ABI32_H
#define TESTS_ABI32_H
#ifdef __i386__
__attribute__((naked, noinline, unused)) static int __cdecl abi32_esp_drift(const void *f, const unsigned *args, int n,
                                                                            int caller_pops, unsigned *eax)
{
    (void)f; (void)args; (void)n; (void)caller_pops; (void)eax;
    __asm__("    pushl %ebp\n    movl %esp, %ebp\n    pushl %ebx\n    pushl %esi\n    pushl %edi\n"
            "    movl %esp, %esi\n"                      /* esp before the call */
            "    movl 16(%ebp), %ecx\n    movl 12(%ebp), %edx\n"
            "1:  testl %ecx, %ecx\n    jz 2f\n    decl %ecx\n    pushl (%edx,%ecx,4)\n    jmp 1b\n"
            "2:  call *8(%ebp)\n"
            "    addl 20(%ebp), %esp\n"
            "    movl %esp, %ecx\n    subl %esi, %ecx\n"
            "    movl 24(%ebp), %edx\n    testl %edx, %edx\n    jz 3f\n    movl %eax, (%edx)\n"
            "3:  movl %ecx, %eax\n    movl %esi, %esp\n"
            "    popl %edi\n    popl %esi\n    popl %ebx\n    popl %ebp\n    ret\n");
}
#endif
#endif
