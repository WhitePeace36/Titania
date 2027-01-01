#pragma once
#include "titania.h"

#ifdef __cplusplus
extern "C" {
#endif
WINAPI __attribute__((cold)) void tt_promote_nested_suspend_slow(void);
#ifdef __cplusplus
}
#endif

static inline __attribute__((always_inline)) void tt_promote_nested_suspend(void)
{
    if (__builtin_expect(__atomic_load_n(&tt_suspend_pending, __ATOMIC_RELAXED) != 0, 0))
        tt_promote_nested_suspend_slow();
}
