/* May v be a return address: is the instruction before it a call (E8 rel32, or FF /2 with any operand form)? v may be anything:
 * the bytes are read with tt_peek_u16. */
#pragma once
#include "titania.h"
static inline bool tt_after_call(uintptr_t v)
{
    uint8_t b[8];   /* b[j]: the byte at v - 8 + j */
    for (int j = 0; j < 8; j += 2) { uint16_t w; if (!tt_peek_u16((const void *)(v - 8 + j), &w)) return false; memcpy(b + j, &w, 2); }
    if (b[3] == 0xE8) return true;
    for (int k = 2; k <= 7; k++) {   /* FF at v - k, ModRM after it */
        uint8_t m = b[9 - k];
        int mod = m >> 6, rm = m & 7, len;
        if (b[8 - k] != 0xFF || ((m >> 3) & 7) != 2) continue;
        if (rm == 4 && mod != 3 && k < 3) continue;   /* a SIB byte would be at v */
        if (mod == 3) len = 2;
        else if (mod == 0) len = rm == 5 ? 6 : rm == 4 ? ((b[10 - k] & 7) == 5 ? 7 : 3) : 2;
        else len = (mod == 1 ? 3 : 6) + (rm == 4);
        if (len == k) return true;
    }
    return false;
}
