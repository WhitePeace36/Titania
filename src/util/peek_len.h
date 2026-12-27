/*
 * The length of a string of the program's (char or WCHAR) that is read with one of our locks held: false where a plain strlen would
 * fault (tt_raise_guest_fault raises that in the program, once the lock is given back). A word at a time, no system call.
 */
#ifndef TT_PEEK_LEN_H
#define TT_PEEK_LEN_H

#include "titania.h"

static inline __attribute__((always_inline)) bool tt_peek_char(const char *p, char *c) { return tt_peek_u8(p, (uint8_t *)c); }
static inline __attribute__((always_inline)) bool tt_peek_char(const WCHAR *p, WCHAR *c) { return tt_peek_u16(p, (uint16_t *)c); }
template <class C> static inline bool tt_peek_len(const C *s, size_t *len)
{
    constexpr uintptr_t one = ~(uintptr_t)0 / (sizeof(C) == 1 ? 0xFF : 0xFFFF), top = one << (8 * sizeof(C) - 1);
    for (size_t n = 0;;) {
        void *p;
        if (!((uintptr_t)(s + n) % sizeof p)) {   /* an aligned word lies on one page */
            if (!tt_peek_ptr(s + n, &p)) return false;
            const uintptr_t w = (uintptr_t)p;
            if (!((w - one) & ~w & top)) { n += sizeof p / sizeof(C); continue; }
        }
        C c;
        if (!tt_peek_char(s + n, &c)) return false;
        if (!c) { if (len) *len = n; return true; }
        n++;
    }
}

#endif
