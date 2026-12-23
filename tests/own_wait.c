/* LD_PRELOAD for "test_frame_trace_1440 own" (TITANIA_FRAME_TEST=own calls this in each present): the 25th call waits for 100 ms in a
 * system call of its own, as a driver or a layer can, not through libc */
#include <sys/syscall.h>
void frame_trace_own_wait(void)
{
    static int calls;
    long t[2] = { 0, 100000000 }, r = SYS_nanosleep;
    if (++calls != 25) return;
#ifdef __x86_64__
    __asm__ volatile("syscall" : "+a"(r) : "D"(t), "S"(0L) : "rcx", "r11", "memory");
#else
    __asm__ volatile("int $0x80" : "+a"(r) : "b"(t), "c"(0L) : "memory");
#endif
}
