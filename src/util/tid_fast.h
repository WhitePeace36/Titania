#pragma once
#include <sys/syscall.h>
#include <unistd.h>
#include "titania.h"

namespace tt_process { extern __thread tt_thread *bound_thread; }

static WINAPI __attribute__((noinline, cold, no_stack_protector)) pid_t tt_tid_slow_ms(void)
{
    return (pid_t)syscall(SYS_gettid);
}

static inline __attribute__((always_inline)) pid_t tt_tid_fast(void)
{
    tt_thread *t = tt_process::bound_thread;
    pid_t tid = __builtin_expect(t != nullptr, 1) ? t->tid : 0;
    return __builtin_expect(tid > 0, 1) ? tid : tt_tid_slow_ms();
}
