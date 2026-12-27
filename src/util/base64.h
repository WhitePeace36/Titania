#pragma once
#include "try_alloc.h"
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>

/* Canonical RFC 4648 standard Base64 encode/decode helpers. */
inline constexpr char TT_BASE64_TABLE[65] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

enum tt_base64_flags : unsigned {
    TT_B64_STRICT      = 0u, /* reject whitespace, invalid chars, misplaced padding, len%4==1 */
    TT_B64_SKIP_WS     = 1u, /* skip ASCII whitespace (' ', '\t', '\r', '\n') */
    TT_B64_IGNORE_BAD  = 2u, /* lenient (MSXML bin.base64): ignore any non-alphabet char */
    TT_B64_ALLOW_TRUNC = 4u, /* relaxed padding / trailing bits (webservices XML) */
    TT_B64_REQUIRE_PAD = 8u, /* require full 4-char padded quanta (reject len%4 != 0) */
};

static inline int tt_base64_val(uint32_t c)
{
    if (c >= 'A' && c <= 'Z') return static_cast<int>(c - 'A');
    if (c >= 'a' && c <= 'z') return static_cast<int>(c - 'a' + 26);
    if (c >= '0' && c <= '9') return static_cast<int>(c - '0' + 52);
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

template <typename StrT>
static inline StrT tt_base64_encode_impl(const void *data, size_t len)
{
    using CharT = typename StrT::value_type;
    StrT out;
    if (!data || !len) return out;
    const size_t groups = len / 3u + (len % 3u != 0u ? 1u : 0u);
    size_t out_len = 0;
    if (__builtin_mul_overflow(groups, (size_t)4u, &out_len) ||
        !tt::try_str_reset_resize(out, out_len))
        return {};
    const uint8_t *p = static_cast<const uint8_t *>(data);
    CharT *dst = &out[0];
    size_t i = 0, pos = 0;
    while (len - i >= 3u) {
        uint32_t v = (static_cast<uint32_t>(p[i]) << 16) |
                     (static_cast<uint32_t>(p[i + 1]) << 8) |
                     static_cast<uint32_t>(p[i + 2]);
        dst[pos++] = static_cast<CharT>(TT_BASE64_TABLE[(v >> 18) & 63u]);
        dst[pos++] = static_cast<CharT>(TT_BASE64_TABLE[(v >> 12) & 63u]);
        dst[pos++] = static_cast<CharT>(TT_BASE64_TABLE[(v >> 6) & 63u]);
        dst[pos++] = static_cast<CharT>(TT_BASE64_TABLE[v & 63u]);
        i += 3u;
    }
    if (i < len) {
        uint32_t v = static_cast<uint32_t>(p[i]) << 16;
        if (len - i > 1u) v |= static_cast<uint32_t>(p[i + 1]) << 8;
        dst[pos++] = static_cast<CharT>(TT_BASE64_TABLE[(v >> 18) & 63u]);
        dst[pos++] = static_cast<CharT>(TT_BASE64_TABLE[(v >> 12) & 63u]);
        dst[pos++] = static_cast<CharT>(len - i > 1u ? TT_BASE64_TABLE[(v >> 6) & 63u] : '=');
        dst[pos++] = static_cast<CharT>('=');
    }
    return out;
}

static inline std::string tt_base64_encode(const void *data, size_t len)
{
    return tt_base64_encode_impl<std::string>(data, len);
}

static inline std::u16string tt_base64_encode_u16(const void *data, size_t len)
{
    return tt_base64_encode_impl<std::u16string>(data, len);
}

static inline bool tt_b64_vec_reset_reserve(std::vector<uint8_t> &out, size_t need) noexcept
{
    out.clear();
    if (!need) return true;
    if (need <= out.capacity()) return true;
    if (need > out.max_size()) return false;
    if (out.capacity()) std::vector<uint8_t>().swap(out);
    if (!tt::try_alloc_probe(need)) return false;
    out.reserve(need);
    return true;
}

template <typename CharT>
static inline bool tt_base64_decode_impl(const CharT *s, size_t len, std::vector<uint8_t> &out, unsigned flags)
{
    out.clear();
    if (!len) return true;
    if (!s) return false;
    const bool skip_ws = (flags & TT_B64_SKIP_WS) != 0u;
    auto is_ws = [](uint32_t c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };

    if (flags & TT_B64_IGNORE_BAD) {
        size_t valid = 0;
        for (size_t i = 0; i < len; i++) {
            if (tt_base64_val(static_cast<uint32_t>(s[i])) >= 0) valid++;
        }
        size_t need = (valid / 4u) * 3u + ((valid % 4u) * 6u) / 8u;
        if (!tt_b64_vec_reset_reserve(out, need)) return false;
        uint32_t acc = 0;
        int bits = 0;
        for (size_t i = 0; i < len; i++) {
            int v = tt_base64_val(static_cast<uint32_t>(s[i]));
            if (v < 0) continue;
            acc = (acc << 6) | static_cast<uint32_t>(v);
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                if (out.size() == need) { out.clear(); return false; }
                out.push_back(static_cast<uint8_t>((acc >> bits) & 0xFFu));
            }
        }
        return true;
    }

    if (flags & TT_B64_ALLOW_TRUNC) {
        size_t valid = 0;
        bool pad_seen = false;
        for (size_t i = 0; i < len; i++) {
            uint32_t c = static_cast<uint32_t>(s[i]);
            if (skip_ws && is_ws(c)) continue;
            if (c == '=') { pad_seen = true; continue; }
            if (pad_seen || tt_base64_val(c) < 0) return false;
            valid++;
        }
        size_t need = (valid / 4u) * 3u + ((valid % 4u) * 6u) / 8u;
        if (!tt_b64_vec_reset_reserve(out, need)) return false;
        uint32_t acc = 0;
        int bits = 0;
        pad_seen = false;
        for (size_t i = 0; i < len; i++) {
            uint32_t c = static_cast<uint32_t>(s[i]);
            if (skip_ws && is_ws(c)) continue;
            if (c == '=') { pad_seen = true; continue; }
            if (pad_seen) { out.clear(); return false; }
            int v = tt_base64_val(c);
            if (v < 0) { out.clear(); return false; }
            acc = (acc << 6) | static_cast<uint32_t>(v);
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                if (out.size() == need) { out.clear(); return false; }
                out.push_back(static_cast<uint8_t>((acc >> bits) & 0xFFu));
            }
        }
        return true;
    }

    auto run_strict = [&](bool write, size_t cap, size_t &n) -> bool {
        size_t i = 0, pos = 0;
        bool pad_seen = false;
        while (i < len) {
            uint32_t q[4];
            size_t k = 0;
            while (i < len && k < 4u) {
                uint32_t c = static_cast<uint32_t>(s[i++]);
                if (skip_ws && is_ws(c)) continue;
                q[k++] = c;
            }
            if (k == 0u) break;
            if (pad_seen || k == 1u || ((flags & TT_B64_REQUIRE_PAD) && k != 4u)) return false;
            int v0 = tt_base64_val(q[0]);
            int v1 = tt_base64_val(q[1]);
            if (v0 < 0 || v1 < 0) return false;
            bool p2 = (k < 3u) || (k == 4u && q[2] == '=');
            bool p3 = (k < 4u) || (k == 4u && q[3] == '=');
            if (p2 && !p3) return false;
            if (p2 || p3) pad_seen = true;
            int v2 = p2 ? 0 : tt_base64_val(q[2]);
            int v3 = p3 ? 0 : tt_base64_val(q[3]);
            if (v2 < 0 || v3 < 0) return false;
            size_t emit = 1u + (p2 ? 0u : 1u) + (p3 ? 0u : 1u);
            if (write) {
                if (emit > cap - pos) return false;
                uint32_t triple = (static_cast<uint32_t>(v0) << 18) |
                                  (static_cast<uint32_t>(v1) << 12) |
                                  (static_cast<uint32_t>(v2) << 6) |
                                  static_cast<uint32_t>(v3);
                out.push_back(static_cast<uint8_t>((triple >> 16) & 0xFFu));
                if (!p2) out.push_back(static_cast<uint8_t>((triple >> 8) & 0xFFu));
                if (!p3) out.push_back(static_cast<uint8_t>(triple & 0xFFu));
            }
            pos += emit;
        }
        n = pos;
        return true;
    };
    size_t need = 0;
    if (!run_strict(false, 0, need)) return false;
    if (!tt_b64_vec_reset_reserve(out, need)) return false;
    size_t got = 0;
    if (!run_strict(true, need, got) || got != need) {
        out.clear();
        return false;
    }
    return true;
}

static inline bool tt_base64_decode(const char *s, size_t len, std::vector<uint8_t> &out,
                                    unsigned flags = TT_B64_SKIP_WS)
{
    return tt_base64_decode_impl(reinterpret_cast<const uint8_t *>(s), len, out, flags);
}

template <typename Char16>
static inline bool tt_base64_decode_u16(const Char16 *s, size_t len, std::vector<uint8_t> &out,
                                        unsigned flags = TT_B64_SKIP_WS)
{
    static_assert(sizeof(Char16) == 2, "expected 16-bit character type");
    return tt_base64_decode_impl(s, len, out, flags);
}
