/*
 * Canonical 32-bit and 64-bit FNV-1a hash constants and inline helpers.
 * Header-only, -fno-exceptions -fno-rtti clean.
 */
#ifndef TT_UTIL_FNV1A_H
#define TT_UTIL_FNV1A_H

#include <stddef.h>
#include <stdint.h>

inline constexpr uint32_t TT_FNV1A_32_OFFSET = 2166136261u;
inline constexpr uint32_t TT_FNV1A_32_PRIME  = 16777619u;

inline constexpr uint64_t TT_FNV1A_64_OFFSET = 14695981039346656037ull;
inline constexpr uint64_t TT_FNV1A_64_PRIME  = 1099511628211ull;

/* Truncated 19-digit historical offset: ONLY for persisted prefix/on-disk keys. */
inline constexpr uint64_t TT_FNV1A_64_LEGACY_OFFSET = 1469598103934665603ull;

static inline uint32_t tt_fnv1a_32_update(uint32_t h, const void *data, size_t n)
{
    const uint8_t *p = static_cast<const uint8_t *>(data);
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= TT_FNV1A_32_PRIME;
    }
    return h;
}

static inline uint32_t tt_fnv1a_32(const void *data, size_t n)
{
    return tt_fnv1a_32_update(TT_FNV1A_32_OFFSET, data, n);
}

static inline uint64_t tt_fnv1a_64_update(uint64_t h, const void *data, size_t n)
{
    const uint8_t *p = static_cast<const uint8_t *>(data);
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= TT_FNV1A_64_PRIME;
    }
    return h;
}

static inline uint64_t tt_fnv1a_64(const void *data, size_t n)
{
    return tt_fnv1a_64_update(TT_FNV1A_64_OFFSET, data, n);
}

static inline uint64_t tt_fnv1a_64_seed(const void *data, size_t n, uint64_t seed)
{
    return tt_fnv1a_64_update(seed, data, n);
}

#endif
