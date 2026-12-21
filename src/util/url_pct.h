/*
 * Shared URL percent-encoding and percent-decoding helpers (%XX).
 * Header-only, -fno-exceptions -fno-rtti clean, unsigned-char safe.
 */
#ifndef TT_UTIL_URL_PCT_H
#define TT_UTIL_URL_PCT_H

#include "guid.h"
#include "str_conv.h"
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <type_traits>

/* RFC 3986 unreserved character set: ALPHA / DIGIT / "-" / "." / "_" / "~". */
static inline bool tt_pct_is_unreserved(uint32_t c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '-' || c == '.' || c == '_' || c == '~';
}

/* Decode "%XX" at s[pos..pos+2] (bounds-checked against len). */
template <typename CharT>
static inline bool tt_pct_decode_byte(const CharT *s, size_t len, size_t pos, uint8_t *out)
{
    using UCharT = typename std::make_unsigned<CharT>::type;
    if (!s || pos + 2u >= len || s[pos] != static_cast<CharT>('%')) return false;
    int hi = tt_hex_val(static_cast<uint32_t>(static_cast<UCharT>(s[pos + 1u])));
    if (hi < 0) return false;
    int lo = tt_hex_val(static_cast<uint32_t>(static_cast<UCharT>(s[pos + 2u])));
    if (lo < 0) return false;
    if (out) *out = static_cast<uint8_t>((hi << 4) | lo);
    return true;
}

/* Decode "%XX" at a NUL-terminated pointer p (safe: tt_hex_val(0) == -1). */
template <typename CharT>
static inline bool tt_pct_decode_byte_z(const CharT *p, uint8_t *out)
{
    using UCharT = typename std::make_unsigned<CharT>::type;
    if (!p || p[0] != static_cast<CharT>('%')) return false;
    int hi = tt_hex_val(static_cast<uint32_t>(static_cast<UCharT>(p[1])));
    if (hi < 0) return false;
    int lo = tt_hex_val(static_cast<uint32_t>(static_cast<UCharT>(p[2])));
    if (lo < 0) return false;
    if (out) *out = static_cast<uint8_t>((hi << 4) | lo);
    return true;
}

/* Append a single percent-encoded byte "%XX". */
template <typename CharT>
static inline void tt_pct_append_byte(std::basic_string<CharT> &out, uint8_t b, bool upper = true)
{
    const char *hex = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    out.push_back(static_cast<CharT>('%'));
    out.push_back(static_cast<CharT>(hex[(b >> 4) & 0xFu]));
    out.push_back(static_cast<CharT>(hex[b & 0xFu]));
}

/* Append a Unicode code point percent-encoded as 1..4 UTF-8 bytes (invalid/surrogates -> U+FFFD). */
template <typename CharT>
static inline void tt_pct_append_utf8_cp(std::basic_string<CharT> &out, uint32_t cp, bool upper = true)
{
    if (cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)) cp = 0xFFFDu;
    if (cp < 0x80u) {
        tt_pct_append_byte(out, static_cast<uint8_t>(cp), upper);
    } else if (cp < 0x800u) {
        tt_pct_append_byte(out, static_cast<uint8_t>(0xC0u | (cp >> 6)), upper);
        tt_pct_append_byte(out, static_cast<uint8_t>(0x80u | (cp & 0x3Fu)), upper);
    } else if (cp < 0x10000u) {
        tt_pct_append_byte(out, static_cast<uint8_t>(0xE0u | (cp >> 12)), upper);
        tt_pct_append_byte(out, static_cast<uint8_t>(0x80u | ((cp >> 6) & 0x3Fu)), upper);
        tt_pct_append_byte(out, static_cast<uint8_t>(0x80u | (cp & 0x3Fu)), upper);
    } else {
        tt_pct_append_byte(out, static_cast<uint8_t>(0xF0u | (cp >> 18)), upper);
        tt_pct_append_byte(out, static_cast<uint8_t>(0x80u | ((cp >> 12) & 0x3Fu)), upper);
        tt_pct_append_byte(out, static_cast<uint8_t>(0x80u | ((cp >> 6) & 0x3Fu)), upper);
        tt_pct_append_byte(out, static_cast<uint8_t>(0x80u | (cp & 0x3Fu)), upper);
    }
}

/* Decode "%XX" directly into code units (optionally stopping at '?' or '#'). */
template <typename CharT>
static inline std::basic_string<CharT> tt_pct_decode_units(const CharT *s, size_t len, bool stop_extra = false)
{
    std::basic_string<CharT> out;
    if (!s || !len) return out;
    out.reserve(len);
    bool stopped = false;
    for (size_t i = 0; i < len; i++) {
        CharT c = s[i];
        if (stop_extra && (c == static_cast<CharT>('?') || c == static_cast<CharT>('#'))) stopped = true;
        uint8_t b = 0;
        if (!stopped && tt_pct_decode_byte(s, len, i, &b)) {
            out.push_back(static_cast<CharT>(b));
            i += 2;
        } else {
            out.push_back(c);
        }
    }
    return out;
}

template <typename CharT>
static inline std::basic_string<CharT> tt_pct_decode_units(const std::basic_string<CharT> &in, bool stop_extra = false)
{
    return tt_pct_decode_units(in.data(), in.size(), stop_extra);
}

/* Decode "%XX" only when the decoded byte is in the RFC 3986 unreserved set. */
template <typename CharT>
static inline std::basic_string<CharT> tt_pct_decode_unreserved(const std::basic_string<CharT> &in)
{
    std::basic_string<CharT> out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); i++) {
        uint8_t b = 0;
        if (tt_pct_decode_byte(in.data(), in.size(), i, &b) && tt_pct_is_unreserved(b)) {
            out.push_back(static_cast<CharT>(b));
            i += 2;
        } else {
            out.push_back(in[i]);
        }
    }
    return out;
}

/* Decode contiguous "%XX" runs as UTF-8 into UTF-16 (optionally preserving "%00" and/or '+' -> ' '). */
template <typename Char16>
static inline std::u16string tt_pct_decode_utf8_u16(const Char16 *s, size_t len,
                                                     bool skip_nul = false, bool plus_as_space = false)
{
    static_assert(sizeof(Char16) == 2, "expected 16-bit character type");
    std::u16string out;
    if (!s || !len) return out;
    out.reserve(len);
    std::string bytes;
    auto flush = [&]() {
        if (!bytes.empty()) {
            out += tt_utf8_to_u16(bytes.data(), bytes.size());
            bytes.clear();
        }
    };
    for (size_t i = 0; i < len; ) {
        uint8_t b = 0;
        if (tt_pct_decode_byte(s, len, i, &b) && (!skip_nul || b != 0)) {
            bytes.push_back(static_cast<char>(b));
            i += 3;
            continue;
        }
        flush();
        char16_t ch = static_cast<char16_t>(s[i++]);
        out.push_back((plus_as_space && ch == u'+') ? u' ' : ch);
    }
    flush();
    return out;
}

/* Percent-encode characters satisfying pred(c) (single-byte <= 0xFF), optionally stopping at '?' or '#'. */
template <typename CharT, typename Pred>
static inline std::basic_string<CharT> tt_pct_encode_pred(const CharT *s, size_t len, Pred need_escape,
                                                          bool stop_extra = false, bool upper = true)
{
    using UCharT = typename std::make_unsigned<CharT>::type;
    std::basic_string<CharT> out;
    if (!s || !len) return out;
    out.reserve(len);
    bool stopped = false;
    for (size_t i = 0; i < len; i++) {
        CharT c = s[i];
        if (stop_extra && (c == static_cast<CharT>('?') || c == static_cast<CharT>('#'))) stopped = true;
        uint32_t uc = static_cast<uint32_t>(static_cast<UCharT>(c));
        if (!stopped && uc <= 0xFFu && need_escape(c)) {
            tt_pct_append_byte(out, static_cast<uint8_t>(uc), upper);
        } else {
            out.push_back(c);
        }
    }
    return out;
}

template <typename CharT, typename Pred>
static inline std::basic_string<CharT> tt_pct_encode_pred(const std::basic_string<CharT> &in, Pred need_escape,
                                                          bool stop_extra = false, bool upper = true)
{
    return tt_pct_encode_pred(in.data(), in.size(), need_escape, stop_extra, upper);
}

#endif
