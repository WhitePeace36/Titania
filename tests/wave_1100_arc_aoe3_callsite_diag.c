/* Wave 1100: diagnostics that lost AoE3:DE's "Initialization Failed" cause (run under TITANIA_DEBUG=1 TITANIA_RELAY=1,
 * run_tests.sh checks the log):
 *  - the thread's relay ring keeps more than 128 calls (D3D11 teardown pushed the cause out of 128), and a call that
 *    repeats the newest one only counts it up ("GetOEMCP (x1000)"), so a loop cannot flood out the calls before it;
 *  - MessageBox logs its caller chain from a scan of the thread's stack (the .pdata walk stopped early);
 *  - x64: a frame whose return address is its function's .pdata EndAddress (a call that ends the function, nothing
 *    after it) unwinds by the function at pc - 1 in the exception's "stack:" line (bug: unwound as a leaf, the chain
 *    went into garbage). Prints "ENDCALL 0x<offset>": the return address in endcall_caller the line must show. */
#include <stdint.h>
#include <stdio.h>
#include <windows.h>

#ifdef _WIN64
/* endcall_fn: push rbx; sub 0x20 (.pdata); call endcall_trap as its last instruction. endcall_trap (no .pdata, after a
 * gap of int3 no .pdata covers either) breaks; the handler resumes at endcall_resume, back to endcall_fn's caller. */
extern void endcall_fn(void);
extern char endcall_trap[], endcall_resume[];
uint64_t endcall_entry_rsp, endcall_ret;
__asm__(
    "  .text\n  .globl endcall_fn\n  .def endcall_fn; .scl 2; .type 32; .endef\n  .seh_proc endcall_fn\nendcall_fn:\n"
    "  pushq %rbx\n  .seh_pushreg %rbx\n  subq $0x20, %rsp\n  .seh_stackalloc 0x20\n  .seh_endprologue\n"
    "  leaq 0x28(%rsp), %rax\n  movq %rax, endcall_entry_rsp(%rip)\n  movq (%rax), %rax\n  movq %rax, endcall_ret(%rip)\n"
    "  call endcall_trap\n  .seh_endproc\n"
    "  .byte 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc\n"
    "  .globl endcall_trap\nendcall_trap:\n  int3\n"
    "  .globl endcall_resume\nendcall_resume:\n  movq endcall_entry_rsp(%rip), %rsp\n  ret\n");
static volatile LONG trapped;
static LONG WINAPI on_trap(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT || ep->ExceptionRecord->ExceptionAddress != (void *)endcall_trap)
        return EXCEPTION_CONTINUE_SEARCH;
    trapped++;
    ep->ContextRecord->Rip = (DWORD64)endcall_resume;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static __attribute__((noinline)) void endcall_caller(void)
{
    endcall_fn();
    __asm__ volatile("" ::: "memory");   /* (not a tail call: the return address stays in this function) */
}
#endif

int main(void)
{
    int fails = 0;
#ifdef _WIN64
    void *veh = AddVectoredExceptionHandler(1, on_trap);
    endcall_caller();
    RemoveVectoredExceptionHandler(veh);
    if (trapped != 1) { printf("FAIL: endcall trap ran %ld times\n", (long)trapped); fails++; }
    printf("ENDCALL 0x%llx\n", (unsigned long long)(endcall_ret - (uint64_t)(uintptr_t)GetModuleHandleW(NULL)));
#endif
    /* relay: the marker, 200 entries that do not repeat their predecessor, 1000 calls of one function, the box */
    volatile DWORD sink = GetLogicalDrives();
    for (int i = 0; i < 100; i++) { sink += GetVersion(); sink += GetACP(); }
    for (int i = 0; i < 1000; i++) sink += GetOEMCP();
    (void)sink;
    int r = MessageBoxA(NULL, "Initialization Failed", "wave1100 box", MB_OK);   /* answered at once without a compositor */
    if (r != IDOK) { printf("FAIL: MessageBoxA %d\n", r); fails++; }
    if (fails) { printf("WAVE_1100 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1100 RAN\n");
    return 0;
}
