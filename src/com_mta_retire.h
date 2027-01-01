#pragma once
#include "titania.h"

extern int32_t tt_com_retired_mta_drops;
WINAPI __attribute__((noinline, cold)) void tt_com_mta_drain_retired_slow(void);
static inline void tt_com_mta_drain_retired_inline(void)
{
    if (__builtin_expect(__atomic_load_n(&tt_com_retired_mta_drops, __ATOMIC_ACQUIRE) > 0, 0))
        tt_com_mta_drain_retired_slow();
}

extern uint32_t tt_winrt_classes_ext_retired_pending;
WINAPI __attribute__((noinline, cold)) void tt_winrt_classes_ext_drain_retired_slow(void);
static inline void tt_winrt_classes_ext_drain_retired_inline(void)
{
    if (__builtin_expect(__atomic_load_n(&tt_winrt_classes_ext_retired_pending, __ATOMIC_ACQUIRE) != 0, 0))
        tt_winrt_classes_ext_drain_retired_slow();
}
