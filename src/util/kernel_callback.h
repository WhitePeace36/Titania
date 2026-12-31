/* A call into the program that on Windows the kernel makes (win32k's window messages, hooks, monitor callbacks). An
 * exception the callback does not handle itself ends there: no handler of the program further up is asked, the unhandled
 * filter runs, then the process ends with STATUS_FATAL_USER_CALLBACK_EXCEPTION (recorded, 26100). An unwind or longjmp
 * passes through. In scope around the call, nothing more. (Swallowed instead, as in a TIMERPROC: tt_seh_guard.) */
#pragma once
#include "unwind_undo.h"

/* rec: a place in the frame of the function that ret returns from */
#if TT_64
extern "C" WINAPI __attribute__((no_stack_protector)) void tt_kernel_callback_enter(void *rec, void *ret), tt_kernel_callback_leave(void *rec);   /* seh.cpp */
#else
extern "C" void tt_kernel_callback_undo(void *ret);   /* seh32.cpp: does nothing, the dispatch knows the entry by it */
#endif
namespace tt {
class KernelCallback {
#if TT_64
    uintptr_t rec_;
public:
    __attribute__((always_inline)) KernelCallback() { tt_kernel_callback_enter(&rec_, __builtin_return_address(0)); }
    __attribute__((always_inline)) ~KernelCallback() { tt_kernel_callback_leave(&rec_); }
#else
    UnwindUndo rec_;
public:
    __attribute__((always_inline)) KernelCallback() : rec_(__builtin_return_address(0), tt_kernel_callback_undo) {}
#endif
    KernelCallback(const KernelCallback &) = delete;
    KernelCallback &operator=(const KernelCallback &) = delete;
};
}
