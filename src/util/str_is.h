/* a == b, for walks over many names (export tables, name lists), where nearly all differ in the first letter already:
 * strcmp is only called when that one is the same. Async-signal-safe. */
#ifndef TT_STR_IS_H
#define TT_STR_IS_H

#include <string.h>

static inline bool tt_str_is(const char *a, const char *b) { return *a == *b && !strcmp(a, b); }
/* s begins with the literal lit */
template <size_t N>
static inline bool tt_str_starts(const char *s, const char (&lit)[N]) { return *s == *lit && !strncmp(s, lit, N - 1); }

#endif
