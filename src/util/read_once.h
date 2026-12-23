/*
 * One read of a value that another thread of the program may change (a length, a count, control bits, a pointer).
 * A plain copy into a local is not enough: to the compiler nothing can have changed there, so it may load the program's
 * memory again instead of using the local (GCC does: CopySid on i386 took the count of its header copy from the source,
 * a second load), and it may drop a store that "only" puts the same value back over a later copy.
 */
#ifndef TT_READ_ONCE_H
#define TT_READ_ONCE_H

#include <string.h>
#include <type_traits>

/* v: a variable of any size (an array too); p: readable for sizeof v bytes, any alignment. A plain load: it may fault */
template <class T> static inline __attribute__((always_inline)) void tt_read_once(T &v, const void *p)
{
    memcpy(&v, p, sizeof v);
    if constexpr (std::is_scalar_v<T> && sizeof(T) <= sizeof(void *)) __asm__ volatile("" : "+r"(v));
    else __asm__ volatile("" : "+m"(v));
}

#endif
