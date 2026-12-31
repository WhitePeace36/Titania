/* Lock-free intrusive retire-drain hook registry invoked by tt_retire_obj_drain()
 * at thread_let_go(THREAD_PARKS), rundown_terminated(), and terminate_thread().
 * Subsystems with at_end=true retired-node lists register a static hook node once
 * (no heap allocation, no fixed-size cap) and mark it when retiring a node. */
#pragma once
#include "titania.h"
#include <cstdint>

struct tt_retire_drain_hook {
    void (*fn)(void);
    tt_retire_drain_hook *next;
    uint32_t registered;
    uint32_t pending;
};

extern WINAPI void tt_retire_drain_register(tt_retire_drain_hook *h);
extern WINAPI void tt_retire_drain_mark(tt_retire_drain_hook *h);

#define TT_RETIRE_DRAIN_HOOK(name, drain_fn) \
    static tt_retire_drain_hook name = { drain_fn, nullptr, 0u, 0u }; \
    __attribute__((constructor)) static void name##_reg(void) { tt_retire_drain_register(&name); }
