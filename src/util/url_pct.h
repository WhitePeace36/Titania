/*
 * Shared URL percent-encoding and percent-decoding helpers (%XX).
 * Header-only, -fno-exceptions -fno-rtti clean, unsigned-char safe.
 */
#ifndef TT_UTIL_URL_PCT_H
#define TT_UTIL_URL_PCT_H

#include "guid.h"
#include "str_conv.h"
#include "try_alloc.h"
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <type_traits>

template <typename CharT>
static inline bool tt_url_pct_try_reserve(std::basic_string<CharT> &s, size_t want)
{
    if (want <= s.capacity()) return true;
    if (want > s.max_size()) return false;
    if (s.empty()) std::basic_string<CharT>().swap(s);
    const size_t cap = s.capacity();
    const size_t dbl = (cap <= s.max_size() / 2) ? cap * 2 : s.max_size();
    const size_t alloc_chars = (want < dbl) ? dbl : want;
    size_t n1 = 0, bytes = 0;
    if (!__builtin_add_overflow(alloc_chars, (size_t)1, &n1) &&
        !__builtin_mul_overflow(n1, sizeof(CharT), &bytes) &&
        tt::try_alloc_probe(bytes)) {
        s.reserve(want);
        return true;
    }
    if (s.empty() || alloc_chars == want) return false;
    std::basic_string<CharT> tmp;
    if (cap <= tmp.capacity()) return false;
    const size_t tcap = tmp.capacity();
    const size_t tchars = (tcap <= tmp.max_size() / 2 && want < tcap * 2) ? tcap * 2 : want;
    if (__builtin_add_overflow(tchars, (size_t)1, &n1) ||
        __builtin_mul_overflow(n1, sizeof(CharT), &bytes) ||
        !tt::try_alloc_probe(bytes))
        return false;
    tmp.reserve(want);
    tmp.assign(s);
    s.swap(tmp);
    return true;
}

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
    if (!s || pos >= len || len - pos < 3u || s[pos] != static_cast<CharT>('%')) return false;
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
    size_t need = 0;
    if (__builtin_add_overflow(out.size(), (size_t)3, &need) || !tt_url_pct_try_reserve(out, need)) return;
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
    if (!tt_url_pct_try_reserve(out, len)) return {};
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
    if (!tt_url_pct_try_reserve(out, in.size())) return {};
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
    if (!tt_url_pct_try_reserve(out, len)) return {};
    std::string bytes;
    auto flush = [&]() -> bool {
        if (!bytes.empty()) {
            if (bytes.size() > 7u) {
                size_t n1 = 0, ubytes = 0;
                if (__builtin_add_overflow(bytes.size(), (size_t)1, &n1) ||
                    __builtin_mul_overflow(n1, sizeof(char16_t), &ubytes) ||
                    !tt::try_alloc_probe(ubytes))
                    return false;
            }
            std::u16string u = tt_utf8_to_u16(bytes.data(), bytes.size());
            if (u.empty()) return false;
            out += u;
            bytes.clear();
        }
        return true;
    };
    for (size_t i = 0; i < len; ) {
        uint8_t b = 0;
        if (tt_pct_decode_byte(s, len, i, &b) && (!skip_nul || b != 0)) {
            if (bytes.size() == bytes.capacity() && !tt_url_pct_try_reserve(bytes, bytes.size() + 1u)) return {};
            bytes.push_back(static_cast<char>(b));
            i += 3;
            continue;
        }
        if (!flush()) return {};
        char16_t ch = static_cast<char16_t>(s[i++]);
        out.push_back((plus_as_space && ch == u'+') ? u' ' : ch);
    }
    if (!flush()) return {};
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
    size_t out_len = 0;
    bool stopped = false;
    for (size_t i = 0; i < len; i++) {
        CharT c = s[i];
        if (stop_extra && (c == static_cast<CharT>('?') || c == static_cast<CharT>('#'))) stopped = true;
        uint32_t uc = static_cast<uint32_t>(static_cast<UCharT>(c));
        size_t add = (!stopped && uc <= 0xFFu && need_escape(c)) ? 3u : 1u;
        if (__builtin_add_overflow(out_len, add, &out_len)) return {};
    }
    if (!tt_url_pct_try_reserve(out, out_len)) return {};
    stopped = false;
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
