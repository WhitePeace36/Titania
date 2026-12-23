/* A hot function with a trace line that costs one test while logging is off */
#pragma once
#include "titania.h"

extern "C" { extern __attribute__((visibility("hidden"))) uint8_t tt_syscall_record; }   /* tt_debug || tt_trace_syscalls (syscall.cpp) */

namespace tt {
/* work(a...), then trace(its result, ra, a...): trace decides itself at which level it writes */
template <auto work, auto trace, typename... A>
TT_COLD_FN auto traced(const void *ra, A... a)
{
    auto st = work(a...);
    trace(st, ra, a...);
    return st;
}
}

/* return TT_TRACED(work, trace, arguments of work, the defaulted ones and nullptr instead of NULL too);
 * The switch comes first: a test behind the call would make the compiler keep the arguments over it on every call. A traced copy
 * written by hand is a TT_COLD_FN too: a WINAPI one costs the caller a longer frame on i386. */
#define TT_TRACED(work, trace, ...) \
    (__builtin_expect(tt_syscall_record, 0) ? tt::traced<work, trace>(__builtin_return_address(0), __VA_ARGS__) : work(__VA_ARGS__))
