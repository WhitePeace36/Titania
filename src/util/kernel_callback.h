/* A call into the program that on Windows the kernel makes (win32k's window messages, hooks, monitor callbacks). An
 * exception the callback does not handle itself ends there: no handler of the program further up is asked, the unhandled
 * filter runs, then the process ends with STATUS_FATAL_USER_CALLBACK_EXCEPTION (recorded, 26100). An unwind or longjmp
 * passes through. In scope around the call, nothing more. (Swallowed instead, as in a TIMERPROC: tt_seh_guard.) */
#pragma once
#include <stdint.h>

extern "C" void tt_kernel_callback_enter(void *rec, void *ret), tt_kernel_callback_leave(void *rec);   /* seh.cpp, seh32.cpp; ret: of rec's function */
namespace tt {
class KernelCallback {
    uintptr_t rec_[3];
public:
    __attribute__((always_inline)) KernelCallback() { tt_kernel_callback_enter(rec_, __builtin_return_address(0)); }
    ~KernelCallback() { tt_kernel_callback_leave(rec_); }
    KernelCallback(const KernelCallback &) = delete;
    KernelCallback &operator=(const KernelCallback &) = delete;
};
}
