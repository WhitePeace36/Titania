#pragma once
#include <stddef.h>
#include <string.h>
/* The copy of a program's text whose length was measured before: len characters and an end of its own. Copying the source's end
 * with them reads that a second time: if another thread has made the text longer since, the copy has none. The two may overlap,
 * d needs room for len + 1. */
template <class C> static inline void tt_copy_measured(C *d, const C *s, size_t len)
{
    const C end = 0;
    memmove(d, s, len * sizeof(C));
    memcpy(d + len, &end, sizeof end);
}
