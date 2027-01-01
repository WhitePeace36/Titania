#pragma once
#include <stdint.h>

/* Wine/Proton TEB+0x328 (syscall_frame step size): must be 64-byte aligned and in [0x300, 0x1000],
 * else fall back to 0x300 so a guest-clobbered TEB never faults movdqa or reads past SYSSTACK. */
static inline uintptr_t tt_wine_frame_step(const uint8_t *teb)
{
    uint32_t s = teb ? *(const volatile uint32_t *)(teb + 0x328) : 0u;
    return ((s & 0x3fu) == 0u && s >= 0x300u && s <= 0x1000u) ? (uintptr_t)s : 0x300u;
}
