#pragma once
#include "filetime.h"

/* 64-bit Unix seconds to local time on both architectures: i386's time_t ends in January 2038. For UTC, and instead of
 * timegm() (there -1, itself a time), see tt_civil_from_days and tt_days_from_civil (filetime.h). */
#ifdef __i386__
extern "C" struct tm *__localtime64_r(const long long *t, struct tm *out) noexcept;   /* glibc 2.34: what _TIME_BITS=64 calls, for this one use */
#endif

/* The offset from UTC (seconds east) at t of the zone that programs see, the PC's or one a program set, and whether that is
 * daylight time as Windows means it, the larger offset of the year (kernel32.cpp). Not tm_isdst: Linux describes Ireland and
 * Morocco the other way round. */
int32_t tt_local_offset(int64_t t, bool *daylight = nullptr);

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
