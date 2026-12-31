/*
 * Shared Windows path root classification and bounds-safe root length helpers
 * for PathCch* / PathAlloc* (src/pathcch.cpp) and shlwapi Path* (src/shlwapi_path.cpp).
 *
 * Always bounds-checked against cch so callers on unterminated guest buffers
 * never read past the caller-supplied capacity.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <type_traits>
#include <utility>
#include "ascii.h"
#include "guid.h"

template <typename C>
static inline uint32_t tt_win_path_ch(const C *p, size_t cch, size_t i)
{
    if (i >= cch) return 0u;
    return static_cast<uint32_t>(static_cast<typename std::make_unsigned<C>::type>(p[i]));
}

template <typename C>
static inline bool tt_win_path_is_alpha(uint32_t c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

template <typename C>
static inline bool tt_win_path_prefix_ci(const C *p, size_t cch, size_t off, const char *lit)
{
    for (size_t i = 0; lit[i]; i++) {
        uint32_t c = tt_win_path_ch(p, cch, off + i);
        if (!c || tt_ascii_tolower(c) != tt_ascii_tolower(static_cast<unsigned char>(lit[i])))
            return false;
    }
    return true;
}

template <typename C>
static inline bool tt_win_path_is_drive(const C *p, size_t cch = (size_t)-1)
{
    return p && tt_win_path_is_alpha<C>(tt_win_path_ch(p, cch, 0)) && tt_win_path_ch(p, cch, 1) == ':';
}

template <typename C>
static inline bool tt_win_path_is_prefixed(const C *p, size_t cch = (size_t)-1)
{
    return p && tt_win_path_ch(p, cch, 0) == '\\' && tt_win_path_ch(p, cch, 1) == '\\' &&
           tt_win_path_ch(p, cch, 2) == '?' && tt_win_path_ch(p, cch, 3) == '\\';
}

template <typename C>
static inline bool tt_win_path_is_prefixed_disk(const C *p, size_t cch = (size_t)-1)
{
    return tt_win_path_is_prefixed(p, cch) &&
           tt_win_path_is_alpha<C>(tt_win_path_ch(p, cch, 4)) &&
           tt_win_path_ch(p, cch, 5) == ':';
}

template <typename C>
static inline bool tt_win_path_is_prefixed_unc(const C *p, size_t cch = (size_t)-1)
{
    return tt_win_path_is_prefixed(p, cch) && tt_win_path_prefix_ci(p, cch, 4, "UNC\\");
}

/* "\\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}" (strict 8-4-4-4-12 hex GUID, case-insensitive "Volume") */
template <typename C>
static inline bool tt_win_path_is_prefixed_volume(const C *p, size_t cch = (size_t)-1)
{
    if (!tt_win_path_is_prefixed(p, cch) || !tt_win_path_prefix_ci(p, cch, 4, "Volume{"))
        return false;
    for (size_t i = 0; i < 36; i++) {
        uint32_t ch = tt_win_path_ch(p, cch, 11 + i);
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (ch != '-') return false;
        } else if (tt_hex_val(ch) < 0) {
            return false;
        }
    }
    return tt_win_path_ch(p, cch, 47) == '}';
}

template <typename C>
static inline bool tt_win_path_is_unc(const C *p, size_t cch = (size_t)-1)
{
    return p && tt_win_path_ch(p, cch, 0) == '\\' && tt_win_path_ch(p, cch, 1) == '\\' &&
           tt_win_path_ch(p, cch, 2) != '?';
}

template <typename C>
static inline size_t tt_win_path_seg_end(const C *p, size_t cch, size_t i)
{
    while (i < cch) {
        uint32_t ch = tt_win_path_ch(p, cch, i);
        if (!ch || ch == '\\') break;
        i++;
    }
    return i;
}

/* Win11 root length (PathCchSkipRoot contract):
 *   >= 0 : length of root including trailing '\' when present (or UNC share trailing '\')
 *   -1   : relative path (no root)
 *   -2   : malformed "\\?..." prefix
 * When AllowExtended is false (ANSI shlwapi Path*A), "\\?\" extended prefixes are not recognized as roots. */
template <typename C, bool AllowExtended = true>
static inline ptrdiff_t tt_win_path_root_len(const C *p, size_t cch = (size_t)-1)
{
    if (!p || !cch || !tt_win_path_ch(p, cch, 0)) return -1;
    if constexpr (AllowExtended) {
        if (tt_win_path_is_prefixed_volume(p, cch))
            return tt_win_path_ch(p, cch, 48) == '\\' ? 49 : 48;
        if (tt_win_path_is_prefixed_disk(p, cch))
            return tt_win_path_ch(p, cch, 6) == '\\' ? 7 : 6;
        if (tt_win_path_is_prefixed_unc(p, cch)) {
            size_t e = tt_win_path_seg_end(p, cch, 8);
            if (tt_win_path_ch(p, cch, e) == '\\') {
                size_t s2 = e + 1;
                e = tt_win_path_seg_end(p, cch, s2);
                if (e > s2 && tt_win_path_ch(p, cch, e) == '\\') e++;
            }
            return static_cast<ptrdiff_t>(e);
        }
    }
    if (tt_win_path_is_unc(p, cch)) {
        size_t e = tt_win_path_seg_end(p, cch, 2);
        if (tt_win_path_ch(p, cch, e) == '\\') {
            size_t s2 = e + 1;
            e = tt_win_path_seg_end(p, cch, s2);
            if (e > s2 && tt_win_path_ch(p, cch, e) == '\\') e++;
        }
        return static_cast<ptrdiff_t>(e);
    }
    if (tt_win_path_ch(p, cch, 0) == '\\' && tt_win_path_ch(p, cch, 1) == '\\')
        return -2;
    if (tt_win_path_ch(p, cch, 0) == '\\') return 1;
    if (tt_win_path_is_drive(p, cch))
        return tt_win_path_ch(p, cch, 2) == '\\' ? 3 : 2;
    return -1;
}

/* Win11 PathCchStripToRoot / PathStripToRootA/W root length: like tt_win_path_root_len,
 * except UNC roots drop the trailing '\' past the "\\" or "\\?\UNC\" prefix. */
template <typename C, bool AllowExtended = true>
static inline ptrdiff_t tt_win_path_strip_root_len(const C *p, size_t cch = (size_t)-1)
{
    ptrdiff_t r = tt_win_path_root_len<C, AllowExtended>(p, cch);
    if (r < 0) return r;
    bool unc = tt_win_path_is_unc(p, cch);
    bool punc = AllowExtended && !unc && tt_win_path_is_prefixed_unc(p, cch);
    if (unc || punc) {
        ptrdiff_t off = unc ? 2 : 8;
        if (r > off && tt_win_path_ch(p, cch, static_cast<size_t>(r - 1)) == '\\')
            r--;
    }
    return r;
}

/* Win11 PathCchIsRoot / PathIsRootW (AllowExtended=true) and PathIsRootA (AllowExtended=false). */
template <typename C, bool AllowExtended = true>
#if defined(__x86_64__)
static inline __attribute__((ms_abi)) bool tt_win_path_is_root(const C *p)
#else
static inline bool tt_win_path_is_root(const C *p)
#endif
{
    if (!p || !p[0]) return false;
    if constexpr (AllowExtended) {
        if (tt_win_path_is_prefixed_volume(p))
            return p[48] == '\\' && !p[49];
        if (tt_win_path_is_prefixed_disk(p))
            return p[6] == '\\' && !p[7];
        if (tt_win_path_is_prefixed_unc(p)) {
            size_t e = tt_win_path_seg_end(p, (size_t)-1, 8);
            if (!p[e]) return true;
            if (!p[e + 1]) return false;
            size_t e2 = tt_win_path_seg_end(p, (size_t)-1, e + 1);
            return !p[e2];
        }
    }
    if (tt_win_path_is_unc(p)) {
        if (!p[2]) return true;
        size_t e = tt_win_path_seg_end(p, (size_t)-1, 2);
        if (!p[e]) return true;
        if (!p[e + 1]) return false;
        size_t e2 = tt_win_path_seg_end(p, (size_t)-1, e + 1);
        return !p[e2];
    }
    if (p[0] == '\\' && p[1] == '\\') return false;
    if (p[0] == '\\') return !p[1];
    return tt_win_path_is_drive(p) && p[2] == '\\' && !p[3];
}

/* Reject Linux/ext4 directory-entry names that cannot safely be joined into a Windows
 * child path: empty, ".", "..", separators '\' or '/', control chars < 0x20, and (unless
 * the caller promotes trailing '.' / ' ' to a verbatim "\\?\" path) trailing '.' / ' '. */
template <typename C>
static inline bool tt_is_safe_win_child_name(const C *p, size_t n, bool allow_trailing_dot_space = false)
{
    if (!p || !n) return false;
    if ((n == 1 && p[0] == '.') || (n == 2 && p[0] == '.' && p[1] == '.')) return false;
    uint32_t last = 0;
    for (size_t i = 0; i < n; i++) {
        uint32_t c = static_cast<uint32_t>(static_cast<typename std::make_unsigned<C>::type>(p[i]));
        if (c < 0x20u || c == '\\' || c == '/') return false;
        last = c;
    }
    return allow_trailing_dot_space || (last != '.' && last != ' ');
}

template <typename S, typename = decltype(std::declval<const S &>().data(), std::declval<const S &>().size())>
static inline bool tt_is_safe_win_child_name(const S &s, bool allow_trailing_dot_space = false)
{
    return tt_is_safe_win_child_name(s.data(), s.size(), allow_trailing_dot_space);
}
