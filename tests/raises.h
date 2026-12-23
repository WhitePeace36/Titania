/* RAISES_AV(call): 1 when the call raises an access violation in this thread, 0 when it returns */
#ifndef TT_TEST_RAISES_H
#define TT_TEST_RAISES_H
#include <windows.h>
#include <setjmp.h>

static jmp_buf raises_jb;
static volatile DWORD raises_tid;
static LONG CALLBACK raises_veh(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || raises_tid != GetCurrentThreadId()) return EXCEPTION_CONTINUE_SEARCH;
    raises_tid = 0;
    longjmp(raises_jb, 1);
}
#define RAISES_AV(call) ({ volatile int r_ = 1; void *volatile v_ = AddVectoredExceptionHandler(1, raises_veh); \
    if (!setjmp(raises_jb)) { raises_tid = GetCurrentThreadId(); (void)(call); raises_tid = 0; r_ = 0; } \
    RemoveVectoredExceptionHandler(v_); r_; })
#endif
