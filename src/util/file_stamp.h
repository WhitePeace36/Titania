#pragma once
/* Times of files, and the system time that programs compare them with. On Windows both are one clock: a file's time is never
 * before the time read before it was made and never after the time read afterwards. Linux stamps a file with the time of its
 * last tick or, once somebody has asked for the file's times, with the exact one, up to a tick ahead of the page's SystemTime.
 * So that time goes up to the stamp when the stamp is seen (kuser.cpp). */
#include <sys/stat.h>
#include "titania.h"
#include "filetime.h"

void tt_kuser_stamp_ahead(uint64_t ft);   /* kuser.cpp */

/* the time of a file, as every API gives it to the program */
static inline uint64_t tt_file_stamp_ft100(const struct timespec &ts)
{
    uint64_t t = tt_unix_timespec_to_ft100(ts);
    if (__builtin_expect(t > tt_kuser_system_time(), 0)) tt_kuser_stamp_ahead(t);
    return t;
}
/* a file opened or asked for: what the program reads the clock for next is not before its last change */
static inline void tt_file_stamp_seen(const struct stat &st)
{
    const struct timespec &m = st.st_mtim, &c = st.st_ctim;
    tt_file_stamp_ft100(m.tv_sec > c.tv_sec || (m.tv_sec == c.tv_sec && m.tv_nsec > c.tv_nsec) ? m : c);
}
