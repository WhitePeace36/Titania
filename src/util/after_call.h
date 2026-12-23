/* May v be a return address: is the instruction before it a call (E8 rel32, or FF /2 with any operand form)? v may be anything:
 * the bytes are read with tt_peek_u16. */
#pragma once
#include "titania.h"
#include "call_site.h"
static inline bool tt_after_call(uintptr_t v)
{
    uint8_t b[8];   /* b[j]: the byte at v - 8 + j */
    for (int j = 0; j < 8; j += 2) { uint16_t w; if (!tt_peek_u16((const void *)(v - 8 + j), &w)) return false; memcpy(b + j, &w, 2); }
    return tt::call_before(b + 8);
}
