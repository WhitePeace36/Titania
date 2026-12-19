#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <string>

/* Canonical hex digit, GUID equality, parsing, and formatting helpers. */
enum tt_guid_brace : unsigned {
    TT_GUID_BRACED_ONLY = 0u, /* strict {8-4-4-4-12} (CLSIDFromString / actctx) */
    TT_GUID_BARE_ONLY   = 1u, /* strict 8-4-4-4-12 (UuidFromString / DMO) */
    TT_GUID_BRACES_OPT  = 2u, /* either {8-4-4-4-12} or 8-4-4-4-12 */
};

static inline int tt_hex_val(uint32_t c)
{
    if (c >= '0' && c <= '9') return static_cast<int>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<int>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<int>(c - 'A' + 10);
    return -1;
}

template <typename G>
static inline bool tt_guid_eq(const G &a, const G &b)
{
    static_assert(sizeof(G) == 16, "GUID must be 16 bytes");
    return memcmp(&a, &b, 16) == 0;
}

template <typename G>
static inline bool tt_guid_eq(const G *a, const G *b)
{
    static_assert(sizeof(G) == 16, "GUID must be 16 bytes");
    return a && b && memcmp(a, b, 16) == 0;
}

template <typename CharT>
static inline bool tt_guid_parse_hex(const CharT *s, size_t n, uint32_t *out)
{
    uint32_t v = 0;
    for (size_t i = 0; i < n; i++) {
        int d = tt_hex_val(static_cast<uint32_t>(s[i]));
        if (d < 0) return false;
        v = (v << 4) | static_cast<uint32_t>(d);
    }
    *out = v;
    return true;
}

template <typename CharT, typename G>
static inline bool tt_guid_parse_impl(const CharT *s, size_t len, G *out, tt_guid_brace mode)
{
    static_assert(sizeof(G) == 16, "GUID must be 16 bytes");
    if (!s || !out) return false;
    if (mode == TT_GUID_BRACED_ONLY) {
        if (len != 38u || s[0] != '{' || s[37] != '}') return false;
        s += 1;
        len = 36u;
    } else if (mode == TT_GUID_BARE_ONLY) {
        if (len != 36u) return false;
    } else {
        if (len == 38u && s[0] == '{' && s[37] == '}') {
            s += 1;
            len = 36u;
        }
        if (len != 36u) return false;
    }
    if (s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-') return false;
    uint32_t d1 = 0, d2 = 0, d3 = 0;
    if (!tt_guid_parse_hex(s, 8, &d1) ||
        !tt_guid_parse_hex(s + 9, 4, &d2) ||
        !tt_guid_parse_hex(s + 14, 4, &d3))
        return false;
    uint8_t raw[16];
    raw[0] = static_cast<uint8_t>(d1);
    raw[1] = static_cast<uint8_t>(d1 >> 8);
    raw[2] = static_cast<uint8_t>(d1 >> 16);
    raw[3] = static_cast<uint8_t>(d1 >> 24);
    raw[4] = static_cast<uint8_t>(d2);
    raw[5] = static_cast<uint8_t>(d2 >> 8);
    raw[6] = static_cast<uint8_t>(d3);
    raw[7] = static_cast<uint8_t>(d3 >> 8);
    static constexpr size_t pos[8] = { 19, 21, 24, 26, 28, 30, 32, 34 };
    for (size_t i = 0; i < 8; i++) {
        uint32_t b = 0;
        if (!tt_guid_parse_hex(s + pos[i], 2, &b)) return false;
        raw[8 + i] = static_cast<uint8_t>(b);
    }
    memcpy(out, raw, 16);
    return true;
}

template <typename G>
static inline bool tt_guid_parse_a(const char *s, size_t len, G *out, tt_guid_brace mode = TT_GUID_BRACES_OPT)
{
    return tt_guid_parse_impl(s, len, out, mode);
}

template <typename G>
static inline bool tt_guid_parse_a(const char *s, G *out, tt_guid_brace mode = TT_GUID_BRACES_OPT)
{
    if (!s) return false;
    return tt_guid_parse_impl(s, strnlen(s, 39u), out, mode);
}

template <typename Char16, typename G>
static inline bool tt_guid_parse_w(const Char16 *s, size_t len, G *out, tt_guid_brace mode = TT_GUID_BRACES_OPT)
{
    static_assert(sizeof(Char16) == 2, "expected 16-bit character type");
    return tt_guid_parse_impl(s, len, out, mode);
}

template <typename Char16, typename G>
static inline bool tt_guid_parse_w(const Char16 *s, G *out, tt_guid_brace mode = TT_GUID_BRACES_OPT)
{
    static_assert(sizeof(Char16) == 2, "expected 16-bit character type");
    if (!s) return false;
    size_t len = 0;
    while (len < 39u && s[len]) len++;
    return tt_guid_parse_impl(s, len, out, mode);
}

template <typename CharT, typename G>
static inline size_t tt_guid_format_impl(const G &g, CharT *out, size_t cap, bool upper, bool braced)
{
    static_assert(sizeof(G) == 16, "GUID must be 16 bytes");
    const size_t need = braced ? 38u : 36u;
    if (!out || cap < need + 1u) {
        if (out && cap > 0u) out[0] = 0;
        return 0u;
    }
    uint8_t raw[16];
    memcpy(raw, &g, 16);
    const char *hex = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    size_t k = 0;
    auto put_byte = [&](uint8_t b) {
        out[k++] = static_cast<CharT>(hex[b >> 4]);
        out[k++] = static_cast<CharT>(hex[b & 0xFu]);
    };
    if (braced) out[k++] = static_cast<CharT>('{');
    put_byte(raw[3]); put_byte(raw[2]); put_byte(raw[1]); put_byte(raw[0]);
    out[k++] = static_cast<CharT>('-');
    put_byte(raw[5]); put_byte(raw[4]);
    out[k++] = static_cast<CharT>('-');
    put_byte(raw[7]); put_byte(raw[6]);
    out[k++] = static_cast<CharT>('-');
    put_byte(raw[8]); put_byte(raw[9]);
    out[k++] = static_cast<CharT>('-');
    for (size_t i = 10; i < 16; i++) put_byte(raw[i]);
    if (braced) out[k++] = static_cast<CharT>('}');
    out[k] = 0;
    return k;
}

template <typename G>
static inline size_t tt_guid_format_a(const G &g, char *out, size_t cap, bool upper = true, bool braced = true)
{
    return tt_guid_format_impl(g, out, cap, upper, braced);
}

template <typename G>
static inline std::string tt_guid_format_a(const G &g, bool upper = true, bool braced = true)
{
    char buf[40];
    size_t n = tt_guid_format_impl(g, buf, sizeof(buf), upper, braced);
    return std::string(buf, n);
}

template <typename Char16, typename G>
static inline size_t tt_guid_format_w(const G &g, Char16 *out, size_t cap, bool upper = true, bool braced = true)
{
    static_assert(sizeof(Char16) == 2, "expected 16-bit character type");
    return tt_guid_format_impl(g, out, cap, upper, braced);
}

template <typename G>
static inline std::u16string tt_guid_format_w(const G &g, bool upper = true, bool braced = true)
{
    char16_t buf[40];
    size_t n = tt_guid_format_impl(g, buf, 40u, upper, braced);
    return std::u16string(buf, n);
}
