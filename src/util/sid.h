#pragma once
/* Canonical binary Windows SID validation and string formatting (Win11 10.0.26100).
 * Authority values >= 2^32 format as uppercase hex without leading zeroes ("S-1-0x10203040506"). */
#include "try_alloc.h"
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
    const size_t un = (size_t)n;
    if (un > out.capacity()) {
        const size_t cap = out.capacity();
        const size_t alloc_chars = (cap <= out.max_size() / 2 && un < cap * 2) ? cap * 2 : un;
        size_t n1 = 0, bytes = 0;
        if (un > out.max_size() || alloc_chars > out.max_size() ||
            __builtin_add_overflow(alloc_chars, (size_t)1, &n1) ||
            __builtin_mul_overflow(n1, sizeof(char16_t), &bytes) ||
            !tt::try_alloc_probe(bytes))
            return {};
        out.reserve(un);
    }
    for (int i = 0; i < n; i++) out.push_back((char16_t)(unsigned char)buf[i]);
    return out;
}

inline constexpr unsigned TT_SID_PARSE_ANY_REV  = 1u << 0; /* accept any 0..255 revision (Win11 ConvertStringSidToSid) */
inline constexpr unsigned TT_SID_PARSE_SATURATE = 1u << 1; /* saturate overflowing subauth to max (Win11 wcstoul; 48-bit authority rejects overflow) */

static inline bool tt_sid_parse_num(const char *&p, uint64_t *val, uint64_t max, bool saturate)
{
    if (*p < '0' || *p > '9') return false;
    uint64_t base = 10;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X') &&
        ((p[2] >= '0' && p[2] <= '9') || (p[2] >= 'a' && p[2] <= 'f') || (p[2] >= 'A' && p[2] <= 'F'))) {
        base = 16;
        p += 2;
    }
    uint64_t r = 0;
    bool ovf = false;
    for (;; p++) {
        uint64_t d;
        if (*p >= '0' && *p <= '9') d = (uint64_t)(*p - '0');
        else if (base == 16 && *p >= 'a' && *p <= 'f') d = (uint64_t)(*p - 'a' + 10);
        else if (base == 16 && *p >= 'A' && *p <= 'F') d = (uint64_t)(*p - 'A' + 10);
        else break;
        if (!ovf) {
            if (r > (max - d) / base) ovf = true;
            else r = r * base + d;
        }
    }
    if (ovf) {
        if (!saturate) return false;
        r = max;
    }
    *val = r;
    return true;
}

/* Parse "S-R-I-S..." prefix into out (capacity >= 8 + 4 * max_sub bytes) and advance p past it. */
static inline bool tt_sid_parse_prefix_a(const char *&p, uint8_t *out, int max_sub = 15, unsigned flags = 0)
{
    if (!p || !out || max_sub < 1 || max_sub > 255) return false;
    if ((p[0] != 'S' && p[0] != 's') || p[1] != '-') return false;
    const bool sat = (flags & TT_SID_PARSE_SATURATE) != 0;
    const char *q = p + 2;
    uint64_t rev = 0, auth = 0;
    if (!tt_sid_parse_num(q, &rev, sat ? 0xFFFFFFFFull : 0xFFull, sat) || rev > 0xFFu || *q != '-')
        return false;
    if (!(flags & TT_SID_PARSE_ANY_REV) && rev != 1u) return false;
    q++;
    if (!tt_sid_parse_num(q, &auth, 0xFFFFFFFFFFFFull, false)) return false;
    out[0] = (uint8_t)rev;
    out[1] = 0;
    for (int i = 0; i < 6; i++) out[2 + i] = (uint8_t)((auth >> (40 - i * 8)) & 0xFFu);
    int n = 0;
    while (q[0] == '-' && q[1] >= '0' && q[1] <= '9') {
        if (n == max_sub) return false;
        q++;
        uint64_t sub = 0;
        if (!tt_sid_parse_num(q, &sub, 0xFFFFFFFFull, sat)) return false;
        uint32_t d = (uint32_t)sub;
        memcpy(out + 8 + 4 * n++, &d, 4);
    }
    if (!n) return false;
    out[1] = (uint8_t)n;
    p = q;
    return true;
}

static inline bool tt_sid_parse_a(const char *s, uint8_t *out, size_t *len_out = nullptr,
                                  int max_sub = 15, unsigned flags = 0)
{
    if (!s) return false;
    const char *p = s;
    if (!tt_sid_parse_prefix_a(p, out, max_sub, flags) || *p != '\0') return false;
    if (len_out) *len_out = 8u + 4u * (size_t)out[1];
    return true;
}

static inline bool tt_sid_parse_w(const char16_t *s, size_t n, uint8_t *out, size_t *len_out = nullptr,
                                  int max_sub = 15, unsigned flags = 0)
{
    if (!s || !n) return false;
    char stack[256];
    if (n < sizeof(stack)) {
        for (size_t i = 0; i < n; i++) {
            if (s[i] == 0 || s[i] >= 0x80u) return false;
            stack[i] = (char)s[i];
        }
        stack[n] = '\0';
        return tt_sid_parse_a(stack, out, len_out, max_sub, flags);
    }
    std::string a;
    size_t bytes = 0;
    if (n > a.max_size() || __builtin_add_overflow(n, (size_t)1, &bytes) || !tt::try_alloc_probe(bytes))
        return false;
    a.reserve(n);
    for (size_t i = 0; i < n; i++) {
        if (s[i] == 0 || s[i] >= 0x80u) return false;
        a.push_back((char)s[i]);
    }
    return tt_sid_parse_a(a.c_str(), out, len_out, max_sub, flags);
}

static inline bool tt_sid_parse_w(const std::u16string &s, uint8_t *out, size_t *len_out = nullptr,
                                  int max_sub = 15, unsigned flags = 0)
{
    return tt_sid_parse_w(s.data(), s.size(), out, len_out, max_sub, flags);
}
