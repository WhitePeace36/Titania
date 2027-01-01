#pragma once
#include <stdint.h>

/* Reserved top slot for the root Wine syscall_frame (must cover max validated TEB+0x328 step 0x1000
 * so nested frames at root - k*fstep stay below root and root + [0, fstep) stays inside SYSSTACK). */
#define TT_WINE_FRAME_ROOT_SPAN ((uintptr_t)0x1000u)

/* Wine/Proton TEB+0x328 (syscall_frame step size): must be 64-byte aligned and in [0x300, 0x1000],
 * else fall back to 0x300 so a guest-clobbered TEB never faults movdqa or reads past SYSSTACK. */
static inline uintptr_t tt_wine_frame_step(const uint8_t *teb)
{
    uint32_t s = teb ? *(const volatile uint32_t *)(teb + 0x328) : 0u;
    return ((s & 0x3fu) == 0u && s >= 0x300u && s <= TT_WINE_FRAME_ROOT_SPAN) ? (uintptr_t)s : 0x300u;
}

/* True iff TEB+0x378 (`cur`) points to an active unix_call frame inside [sys_lo, base - fstep]. */
static inline bool tt_wine_frame_in_ucall(uintptr_t cur, uintptr_t base, uintptr_t sys_lo, uintptr_t fstep)
{
    return sys_lo && base && cur >= sys_lo && fstep <= base && cur <= base - fstep &&
           (*(const uint32_t *)(cur + fstep + 0xb4u) & 0x20000u) != 0;
}
