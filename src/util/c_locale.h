#pragma once
#include <locale.h>
#include <pthread.h>

namespace tt {
inline pthread_once_t c_num_loc_once = PTHREAD_ONCE_INIT;
inline locale_t c_num_loc_val = (locale_t)0;
inline bool c_num_loc_ready = false;

inline void c_num_loc_init(void)
{
    c_num_loc_val = newlocale(LC_NUMERIC_MASK, "C", (locale_t)0);
    __atomic_store_n(&c_num_loc_ready, true, __ATOMIC_RELEASE);
}

[[gnu::noinline, gnu::cold]] inline locale_t c_num_loc_slow(void) noexcept
{
    pthread_once(&c_num_loc_once, c_num_loc_init);
    return c_num_loc_val;
}
} // namespace tt

static inline locale_t tt_c_numeric_locale(void) noexcept
{
    return __builtin_expect(__atomic_load_n(&tt::c_num_loc_ready, __ATOMIC_ACQUIRE), 1)
           ? tt::c_num_loc_val : tt::c_num_loc_slow();
}
