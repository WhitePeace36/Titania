#pragma once
/* Canonical binary Windows SID validation and string formatting (Win11 10.0.26100).
 * Authority values >= 2^32 format as uppercase hex without leading zeroes ("S-1-0x10203040506"). */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <string>

static inline bool tt_sid_valid(const void *sid, size_t max_len = (size_t)-1)
{
    if (!sid || max_len < 8u) return false;
    const uint8_t *b = (const uint8_t *)sid;
    if (b[0] != 1u || b[1] > 15u) return false;
    return 8u + (size_t)b[1] * 4u <= max_len;
}

static inline size_t tt_sid_byte_len(const void *sid)
{
    if (!sid) return 0;
    const uint8_t *b = (const uint8_t *)sid;
    if (b[0] != 1u || b[1] > 15u) return 0;
    return 8u + (size_t)b[1] * 4u;
}

static inline int tt_sid_format_a(const void *sid, char *buf, size_t cap)
{
    if (!sid || !buf || cap < 8u) return -1;
    const uint8_t *b = (const uint8_t *)sid;
    if (b[0] != 1u || b[1] > 15u) return -1;
    uint64_t auth = 0;
    for (int i = 0; i < 6; i++) auth = (auth << 8) | b[2 + i];
    int o = (auth >> 32)
        ? snprintf(buf, cap, "S-1-0x%llX", (unsigned long long)auth)
        : snprintf(buf, cap, "S-1-%llu", (unsigned long long)auth);
    if (o < 0 || (size_t)o >= cap) return -1;
    for (int i = 0; i < b[1]; i++) {
        uint32_t sub = 0;
        memcpy(&sub, b + 8 + i * 4, 4);
        int w = snprintf(buf + o, cap - (size_t)o, "-%u", (unsigned)sub);
        if (w < 0 || (size_t)(o + w) >= cap) return -1;
        o += w;
    }
    return o;
}

static inline std::u16string tt_sid_format_u16(const void *sid, size_t max_len = (size_t)-1)
{
    if (!tt_sid_valid(sid, max_len)) return {};
    char buf[256];
    int n = tt_sid_format_a(sid, buf, sizeof buf);
    if (n <= 0) return {};
    std::u16string out;
    out.reserve((size_t)n);
    for (int i = 0; i < n; i++) out.push_back((char16_t)(unsigned char)buf[i]);
    return out;
}
