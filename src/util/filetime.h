#pragma once
#include <limits.h>
#include <stdint.h>
#include <time.h>

/* Overflow-safe Unix <-> Windows FILETIME (100 ns ticks since 1601-01-01 UTC). */
inline constexpr int64_t  TT_FT_EPOCH_SEC     = 11644473600LL;
inline constexpr int64_t  TT_FT_TICKS_PER_SEC = 10000000LL;
inline constexpr uint64_t TT_FT_EPOCH_100NS   = 116444736000000000ULL;
inline constexpr int64_t  TT_FT_MAX_UNIX_SEC  = 910692730085LL; /* (INT64_MAX / 10^7) - 11644473600 */

static inline uint64_t tt_unix_sec_to_ft100(int64_t sec)
{
    if (sec <= -TT_FT_EPOCH_SEC) return 0;
    if (sec > TT_FT_MAX_UNIX_SEC) return static_cast<uint64_t>(INT64_MAX);
    return static_cast<uint64_t>(sec + TT_FT_EPOCH_SEC) * static_cast<uint64_t>(TT_FT_TICKS_PER_SEC);
}

static inline uint64_t tt_unix_timespec_to_ft100(const struct timespec &ts)
{
    int64_t s = static_cast<int64_t>(ts.tv_sec);
    uint64_t n = (ts.tv_nsec >= 0 && ts.tv_nsec < 1000000000L) ? static_cast<uint64_t>(ts.tv_nsec / 100L) : 0ULL;
    if (s < -TT_FT_EPOCH_SEC) return 0;
    if (s > TT_FT_MAX_UNIX_SEC) return static_cast<uint64_t>(INT64_MAX);
    uint64_t t = static_cast<uint64_t>(s + TT_FT_EPOCH_SEC) * static_cast<uint64_t>(TT_FT_TICKS_PER_SEC);
    return t > static_cast<uint64_t>(INT64_MAX) - n ? static_cast<uint64_t>(INT64_MAX) : t + n;
}

static inline uint64_t tt_now_ft100(void)
{
    struct timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    return tt_unix_timespec_to_ft100(ts);
}

static inline int64_t tt_ft100_to_unix_sec(uint64_t t)
{
    return static_cast<int64_t>(t / static_cast<uint64_t>(TT_FT_TICKS_PER_SEC)) - TT_FT_EPOCH_SEC;
}

static inline struct timespec tt_ft100_to_unix_timespec(uint64_t t)
{
    int64_t s = static_cast<int64_t>(t / static_cast<uint64_t>(TT_FT_TICKS_PER_SEC)) - TT_FT_EPOCH_SEC;
    long ns = static_cast<long>(t % static_cast<uint64_t>(TT_FT_TICKS_PER_SEC)) * 100L;
    time_t sec;
    if constexpr (sizeof(time_t) < 8)
        sec = s > 0x7FFFFFFFLL ? static_cast<time_t>(0x7FFFFFFFLL) : s < -0x80000000LL ? static_cast<time_t>(-0x80000000LL) : static_cast<time_t>(s);
    else
        sec = static_cast<time_t>(s);
    struct timespec ts{ sec, ns };
    return ts;
}

template <typename FT>
static inline FT tt_ft100_to_filetime(uint64_t t)
{
    FT ft{};
    ft.dwLowDateTime = static_cast<uint32_t>(t);
    ft.dwHighDateTime = static_cast<uint32_t>(t >> 32);
    return ft;
}

template <typename FT>
static inline void tt_ft100_store(uint64_t t, FT *ft)
{
    ft->dwLowDateTime = static_cast<uint32_t>(t);
    ft->dwHighDateTime = static_cast<uint32_t>(t >> 32);
}

template <typename FT>
static inline uint64_t tt_filetime_to_ft100(const FT &ft)
{
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | static_cast<uint64_t>(ft.dwLowDateTime);
}

static inline constexpr bool tt_is_leap_year(int64_t y)
{
    return (y % 4 == 0) && ((y % 100 != 0) || (y % 400 == 0));
}

static inline constexpr int tt_days_in_month(int64_t y, int m)
{
    if (m < 1 || m > 12) return 0;
    constexpr int kDays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    return (m == 2 && tt_is_leap_year(y)) ? 29 : kDays[m - 1];
}

/* Proleptic Gregorian calendar <-> days since 1970-01-01 (Howard Hinnant, int64_t-safe). */
static inline constexpr int64_t tt_days_from_civil(int64_t y, int m, int d)
{
    y -= (m <= 2) ? 1 : 0;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const uint64_t yoe = static_cast<uint64_t>(y - era * 400);
    const uint64_t doy = (153u * static_cast<uint64_t>(m + (m > 2 ? -3 : 9)) + 2u) / 5u + static_cast<uint64_t>(d - 1);
    const uint64_t doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097LL + static_cast<int64_t>(doe) - 719468LL;
}

static inline void tt_civil_from_days(int64_t z, int64_t *y_out, int *m_out, int *d_out)
{
    z += 719468LL;
    const int64_t era = (z >= 0 ? z : z - 146096LL) / 146097LL;
    const uint64_t doe = static_cast<uint64_t>(z - era * 146097LL);
    const uint64_t yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    int64_t y = static_cast<int64_t>(yoe) + era * 400LL;
    const uint64_t doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    const uint64_t mp = (5u * doy + 2u) / 153u;
    const int d = static_cast<int>(doy - (153u * mp + 2u) / 5u + 1u);
    const int m = static_cast<int>(mp < 10u ? mp + 3u : mp - 9u);
    if (m <= 2) y += 1;
    if (y_out) *y_out = y;
    if (m_out) *m_out = m;
    if (d_out) *d_out = d;
}
