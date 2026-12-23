/*
 * Passwords and keys that must not stay in our memory (std::string, std::u16string, std::vector: whatever has data() and size()).
 *
 *   tt_wipe          now
 *   tt_wipe_on_exit  at the end of the block, on every way out. Never on what the function returns: that would be wiped as well.
 *
 * A container that grows leaves its old bytes behind: reserve() before the secret is written to it.
 */
#ifndef TT_WIPE_H
#define TT_WIPE_H

#include <string.h>

template <typename C> static inline void tt_wipe(C &c) { explicit_bzero(c.data(), c.size() * sizeof(*c.data())); }

template <typename C> struct tt_wipe_on_exit {
    C &c;
    ~tt_wipe_on_exit() { tt_wipe(c); }
};

#endif
