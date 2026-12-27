/*
 * Shared internal locale-independent ASCII and ASCII-range UTF-16 case folding
 * and case-insensitive comparison helpers.
 * Safe on signed char (zero glibc tolower/toupper UB) and intentionally ASCII-only
 * (never use for full Unicode NLS folding; use tt_downcase16_hot / tt_upcase16 there).
 */
#ifndef TT_ASCII_H
#define TT_ASCII_H

#include "try_alloc.h"
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <string_view>

static inline constexpr uint32_t tt_ascii_tolower(uint32_t c)
{
    return (c >= 'A' && c <= 'Z') ? (c + 32u) : c;
}

static inline constexpr uint32_t tt_ascii_toupper(uint32_t c)
{
    return (c >= 'a' && c <= 'z') ? (c - 32u) : c;
}

static inline int tt_ascii_strcasecmp(const char *a, const char *b)
{
    for (;; a++, b++) {
        uint32_t ca = tt_ascii_tolower(static_cast<unsigned char>(*a));
        uint32_t cb = tt_ascii_tolower(static_cast<unsigned char>(*b));
        if (ca != cb) return static_cast<int>(ca) - static_cast<int>(cb);
        if (!ca) return 0;
    }
}

static inline int tt_ascii_strncasecmp(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        uint32_t ca = tt_ascii_tolower(static_cast<unsigned char>(a[i]));
        uint32_t cb = tt_ascii_tolower(static_cast<unsigned char>(b[i]));
        if (ca != cb) return static_cast<int>(ca) - static_cast<int>(cb);
        if (!ca) return 0;
    }
    return 0;
}

static inline std::string tt_ascii_lower_str(std::string_view s)
{
    std::string cap_probe;
    if (s.size() > cap_probe.capacity()) {
        size_t bytes = 0;
        if (s.size() > cap_probe.max_size() ||
            __builtin_add_overflow(s.size(), (size_t)1, &bytes) ||
            !tt::try_alloc_probe(bytes))
            return {};
    }
    std::string r(s);
    for (char &c : r) c = static_cast<char>(tt_ascii_tolower(static_cast<unsigned char>(c)));
    return r;
}

static inline std::u16string tt_u16_ascii_lower(std::u16string_view s)
{
    std::u16string cap_probe;
    if (s.size() > cap_probe.capacity()) {
        size_t n1 = 0, bytes = 0;
        if (s.size() > cap_probe.max_size() ||
            __builtin_add_overflow(s.size(), (size_t)1, &n1) ||
            __builtin_mul_overflow(n1, sizeof(char16_t), &bytes) ||
            !tt::try_alloc_probe(bytes))
            return {};
    }
    std::u16string r(s);
    for (char16_t &c : r) c = static_cast<char16_t>(tt_ascii_tolower(static_cast<uint16_t>(c)));
    return r;
}

static inline std::u16string tt_u16_ascii_upper(std::u16string_view s)
{
    std::u16string cap_probe;
    if (s.size() > cap_probe.capacity()) {
        size_t n1 = 0, bytes = 0;
        if (s.size() > cap_probe.max_size() ||
            __builtin_add_overflow(s.size(), (size_t)1, &n1) ||
            __builtin_mul_overflow(n1, sizeof(char16_t), &bytes) ||
            !tt::try_alloc_probe(bytes))
            return {};
    }
    std::u16string r(s);
    for (char16_t &c : r) c = static_cast<char16_t>(tt_ascii_toupper(static_cast<uint16_t>(c)));
    return r;
}

static inline bool tt_ascii_ieq(std::string_view a, std::string_view b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        if (tt_ascii_tolower(static_cast<unsigned char>(a[i])) !=
            tt_ascii_tolower(static_cast<unsigned char>(b[i])))
            return false;
    }
    return true;
}

static inline bool tt_ascii_ieq(const char *a, const char *b)
{
    if (!a || !b) return a == b;
    for (size_t i = 0;; i++) {
        uint32_t ca = tt_ascii_tolower(static_cast<unsigned char>(a[i]));
        uint32_t cb = tt_ascii_tolower(static_cast<unsigned char>(b[i]));
        if (ca != cb) return false;
        if (!ca) return true;
    }
}

static inline int tt_ascii_icmp(std::string_view a, std::string_view b)
{
    size_t n = a.size() < b.size() ? a.size() : b.size();
    for (size_t i = 0; i < n; i++) {
        uint32_t ca = tt_ascii_tolower(static_cast<unsigned char>(a[i]));
        uint32_t cb = tt_ascii_tolower(static_cast<unsigned char>(b[i]));
        if (ca != cb) return ca < cb ? -1 : 1;
    }
    return a.size() < b.size() ? -1 : (a.size() > b.size() ? 1 : 0);
}

static inline bool tt_u16_ieq(std::u16string_view a, std::u16string_view b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        if (tt_ascii_tolower(static_cast<uint16_t>(a[i])) !=
            tt_ascii_tolower(static_cast<uint16_t>(b[i])))
            return false;
    }
    return true;
}

static inline bool tt_u16_ieq(const char16_t *a, const char16_t *b)
{
    if (!a || !b) return a == b;
    for (size_t i = 0;; i++) {
        uint32_t ca = tt_ascii_tolower(static_cast<uint16_t>(a[i]));
        uint32_t cb = tt_ascii_tolower(static_cast<uint16_t>(b[i]));
        if (ca != cb) return false;
        if (!ca) return true;
    }
}

static inline bool tt_u16_ieq(const uint16_t *a, const uint16_t *b)
{
    return tt_u16_ieq(reinterpret_cast<const char16_t *>(a),
                      reinterpret_cast<const char16_t *>(b));
}

static inline bool tt_u16_ascii_ieq(std::u16string_view a, std::string_view b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        if (tt_ascii_tolower(static_cast<uint16_t>(a[i])) !=
            tt_ascii_tolower(static_cast<unsigned char>(b[i])))
            return false;
    }
    return true;
}

static inline bool tt_u16_ascii_ieq(const uint16_t *a, size_t n, std::string_view b)
{
    return tt_u16_ascii_ieq(std::u16string_view(reinterpret_cast<const char16_t *>(a), n), b);
}

static inline int tt_u16_icmp(std::u16string_view a, std::u16string_view b)
{
    size_t n = a.size() < b.size() ? a.size() : b.size();
    for (size_t i = 0; i < n; i++) {
        uint32_t ca = tt_ascii_tolower(static_cast<uint16_t>(a[i]));
        uint32_t cb = tt_ascii_tolower(static_cast<uint16_t>(b[i]));
        if (ca != cb) return ca < cb ? -1 : 1;
    }
    return a.size() < b.size() ? -1 : (a.size() > b.size() ? 1 : 0);
}

#endif
