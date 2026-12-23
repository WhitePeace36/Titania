#pragma once
/* A wide text into an ANSI array of a fixed size (toolhelp's szModule[256], ...): as many whole characters as fit. */
#include "titania.h"

/* n units of w in the ANSI code page into out (cap > 0 bytes), always with the 0 */
static inline void tt_utf16_to_acp_cut(const WCHAR *w, size_t n, char *out, size_t cap)
{
    size_t k = n < cap ? n : cap - 1;   /* a unit is a byte or more */
    int len = 0;
    for (; k; k--) {
        if (k < n && (w[k - 1] & 0xFC00) == 0xD800) continue;   /* not between the halves of a surrogate pair */
        if ((len = tt_utf16_to_acp(w, (int)k, nullptr, 0)) >= 0 && (size_t)len < cap) break;
    }
    if (k) tt_utf16_to_acp(w, (int)k, out, len);
    out[k ? len : 0] = 0;
}
