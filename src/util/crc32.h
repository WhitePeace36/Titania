#pragma once
#include <stddef.h>
#include <stdint.h>

/* Single canonical IEEE 802.3 (0xEDB88320) CRC32 with RtlComputeCrc32 (~crc) semantics. */
extern const uint32_t tt_crc32_table[256];

static inline uint32_t tt_crc32_update(uint32_t crc, const void *data, size_t len)
{
    if (!data || !len) return crc;
    uint32_t c = ~crc;
    const uint8_t *p = static_cast<const uint8_t *>(data);
    for (size_t i = 0; i < len; i++) c = tt_crc32_table[(c ^ p[i]) & 0xFFu] ^ (c >> 8);
    return ~c;
}

static inline uint32_t tt_crc32(const void *data, size_t len)
{
    return tt_crc32_update(0u, data, len);
}
