#pragma once
#include "filetime.h"

/* 64-bit Unix seconds to local time on both architectures: i386's time_t ends in January 2038. For UTC, and instead of
 * timegm() (there -1, itself a time), see tt_civil_from_days and tt_days_from_civil (filetime.h). */
#ifdef __i386__
extern "C" struct tm *__localtime64_r(const long long *t, struct tm *out) noexcept;   /* glibc 2.34: what _TIME_BITS=64 calls, for this one use */
#endif

static inline bool tt_localtime64(int64_t t, struct tm *out)
{
#ifdef __i386__
    const long long v = t;
    return __localtime64_r(&v, out) != nullptr;
#else
    const time_t v = t;
    return localtime_r(&v, out) != nullptr;
#endif
}
