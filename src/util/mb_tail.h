/*
 * The incomplete multi-byte character at the end of a buffer: a stream (a pipe, the console, a file read in pieces) may cut a
 * character anywhere, and its first bytes have to wait for the others instead of becoming U+FFFD.
 */
#pragma once
#include "../codepage.h"

/* how many bytes at the end of s[0..n) begin a character of the code page that is not complete (0: none). GB18030's
 * four-byte characters are not known here */
static inline size_t tt_mb_tail(unsigned cp, const char *s, size_t n)
{
    if (cp == 65001) {
        for (size_t k = 1; k <= 3 && k <= n; k++) {
            const unsigned char c = (unsigned char)s[n - k];
            if ((c & 0xC0) == 0x80) continue;
            return (c >= 0xF0 ? 4u : c >= 0xE0 ? 3u : c >= 0xC0 ? 2u : 1u) > k ? k : 0;
        }
        return 0;
    }
    if (!n || (unsigned char)s[n - 1] < 0x80) return 0;
    const cp_table *t = tt_cp_find(cp);
    if (!t || t->maxchar != 2) return 0;
    size_t leads = 0;   /* a run of bytes that can be lead bytes: pairs, and an odd one is cut off */
    while (leads < n && tt_cp_lead(t, (unsigned char)s[n - 1 - leads])) leads++;
    return leads & 1;
}
