/* The second half of "ask for the size, then for the data": another thread or process may have made it larger between the
 * two calls, the data call then fails with `more` (ERROR_MORE_DATA, ...) and has put the new size into n.
 * read(n) makes room for n and calls; it is called again, a few times, while it answers `more`. */
#pragma once
template <class N, class Read>
static inline auto tt_sized_read(N &n, long more, Read read) -> decltype(read(n))
{
    auto r = read(n);
    for (int i = 0; i < 8 && (long)r == more; i++) r = read(n);
    return r;
}
