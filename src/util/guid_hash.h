/* A hash of a 16-byte GUID struct, for std::unordered_map and std::unordered_set. */
#ifndef TT_UTIL_GUID_HASH_H
#define TT_UTIL_GUID_HASH_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace tt {

struct GuidHash {
    template <class G> size_t operator()(const G &g) const noexcept
    {
        static_assert(sizeof(G) == 16, "GUID must be 16 bytes");
        uint64_t v[2];
        memcpy(v, &g, 16);
        uint64_t h = v[0] ^ v[1] * 0x9E3779B97F4A7C15ull;
        h ^= h >> 33; h *= 0xff51afd7ed558ccdull; h ^= h >> 33;
        return (size_t)h;
    }
};

}
#endif
