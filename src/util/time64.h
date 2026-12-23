#pragma once
#include "filetime.h"

/* Local time <-> 64-bit Unix seconds on both architectures: i386's time_t ends in January 2038, where mktime() and
 * timegm() fail with -1, itself a time. For UTC see tt_days_from_civil (filetime.h). */
#ifdef __i386__
extern "C" long long __mktime64(struct tm *tm) noexcept;   /* glibc 2.34: what _TIME_BITS=64 calls, for this one use */
extern "C" struct tm *__localtime64_r(const long long *t, struct tm *out) noexcept;
#endif

/* normalizes *tm, as mktime() does */
static inline int64_t tt_mktime64(struct tm *tm)
{
#ifdef __i386__
    return __mktime64(tm);
#else
    return mktime(tm);
#endif
}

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
