/*
 * Shared internal UTF-16 <-> UTF-8 / ASCII / ACP string conversion helpers.
 * Built on Titania's core codecs (tt_utf8_to_utf16, tt_utf16_to_utf8,
 * tt_acp_to_utf16, tt_utf16_to_acp) for surrogate-pair safety, invalid-UTF-8
 * rejection (U+FFFD), and true Windows ACP semantics without extra mallocs.
 */
#ifndef TT_STR_CONV_H
#define TT_STR_CONV_H

#include "titania.h"
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <string>

static inline std::string tt_u16_to_utf8(const WCHAR *s, size_t n)
{
    if (!s || !n || n > (size_t)INT_MAX) return {};
    int need = tt_utf16_to_utf8(s, (int)n, nullptr, 0);
    if (need <= 0) return {};
    std::string out((size_t)need, '\0');
    int got = tt_utf16_to_utf8(s, (int)n, &out[0], need);
    if (got <= 0) return {};
    out.resize((size_t)got);
    return out;
}

static inline std::string tt_u16_to_utf8(const char16_t *s, size_t n)
{
    return tt_u16_to_utf8(reinterpret_cast<const WCHAR *>(s), n);
}

static inline std::string tt_u16_to_utf8(const std::u16string &s)
{
    return tt_u16_to_utf8(s.data(), s.size());
}

static inline std::string tt_u16_to_utf8(const WCHAR *s)
{
    return s ? tt_u16_to_utf8(s, tt_wcslen(s)) : std::string();
}

static inline std::u16string tt_utf8_to_u16(const char *s, size_t n)
{
    if (!s || !n || n > (size_t)INT_MAX) return {};
    int need = tt_utf8_to_utf16(s, (int)n, nullptr, 0);
    if (need <= 0) return {};
    std::u16string out((size_t)need, u'\0');
    int got = tt_utf8_to_utf16(s, (int)n, reinterpret_cast<WCHAR *>(&out[0]), need);
    if (got <= 0) return {};
    out.resize((size_t)got);
    return out;
}

static inline std::u16string tt_utf8_to_u16(const uint8_t *s, size_t n)
{
    return tt_utf8_to_u16(reinterpret_cast<const char *>(s), n);
}

static inline std::u16string tt_utf8_to_u16(const std::string &s)
{
    return tt_utf8_to_u16(s.data(), s.size());
}

static inline std::u16string tt_utf8_to_u16(const char *s)
{
    return s ? tt_utf8_to_u16(s, strlen(s)) : std::u16string();
}

static inline std::u16string tt_ascii_to_u16(const char *s, size_t n)
{
    if (!s || !n) return {};
    std::u16string out;
    out.reserve(n);
    for (size_t i = 0; i < n; i++) out.push_back((char16_t)(unsigned char)s[i]);
    return out;
}

static inline std::u16string tt_ascii_to_u16(const char *s)
{
    return s ? tt_ascii_to_u16(s, strlen(s)) : std::u16string();
}

static inline std::u16string tt_ascii_to_u16(const std::string &s)
{
    return tt_ascii_to_u16(s.data(), s.size());
}

static inline std::string tt_u16_to_ascii(const std::u16string &s)
{
    std::string out;
    out.reserve(s.size());
    for (char16_t c : s) out.push_back(c < 0x80u ? (char)c : '?');
    return out;
}

static inline bool tt_acp_to_u16(const char *s, size_t n, std::u16string &out)
{
    out.clear();
    if (!n) return true;
    if (!s || n > (size_t)INT_MAX) return false;
    int need = tt_acp_to_utf16(s, (int)n, nullptr, 0);
    if (need < 0) return false;
    if (need == 0) return true;
    out.resize((size_t)need);
    int got = tt_acp_to_utf16(s, (int)n, reinterpret_cast<WCHAR *>(&out[0]), need);
    if (got < 0) {
        out.clear();
        return false;
    }
    out.resize((size_t)got);
    return true;
}

static inline bool tt_acp_to_u16(const std::string &s, std::u16string &out)
{
    return tt_acp_to_u16(s.data(), s.size(), out);
}

static inline std::u16string tt_acp_to_u16(const char *s, size_t n)
{
    std::u16string out;
    tt_acp_to_u16(s, n, out);
    return out;
}

static inline std::u16string tt_acp_to_u16(const std::string &s)
{
    return tt_acp_to_u16(s.data(), s.size());
}

static inline std::u16string tt_acp_to_u16(const char *s)
{
    return s ? tt_acp_to_u16(s, strlen(s)) : std::u16string();
}

static inline bool tt_u16_to_acp(const char16_t *s, size_t n, std::string &out)
{
    out.clear();
    if (!n) return true;
    if (!s || n > (size_t)INT_MAX) return false;
    int need = tt_utf16_to_acp(reinterpret_cast<const WCHAR *>(s), (int)n, nullptr, 0);
    if (need < 0) return false;
    if (need == 0) return true;
    out.resize((size_t)need);
    int got = tt_utf16_to_acp(reinterpret_cast<const WCHAR *>(s), (int)n, &out[0], need);
    if (got < 0) {
        out.clear();
        return false;
    }
    out.resize((size_t)got);
    return true;
}

static inline bool tt_u16_to_acp(const std::u16string &s, std::string &out)
{
    return tt_u16_to_acp(s.data(), s.size(), out);
}

static inline std::string tt_u16_to_acp(const char16_t *s, size_t n)
{
    std::string out;
    tt_u16_to_acp(s, n, out);
    return out;
}

static inline std::string tt_u16_to_acp(const std::u16string &s)
{
    return tt_u16_to_acp(s.data(), s.size());
}

static inline std::string tt_u16_to_acp(const WCHAR *s, size_t n)
{
    return tt_u16_to_acp(reinterpret_cast<const char16_t *>(s), n);
}

/* Strict UTF-8 -> UTF-16: rejects overlong encodings, UTF-16 surrogates (U+D800..U+DFFF),
 * code points > U+10FFFF, and invalid/truncated continuation bytes. Clears out on failure. */
static inline bool tt_utf8_to_u16_strict(const uint8_t *in, size_t len, std::u16string &out)
{
    out.clear();
    if (!len) return true;
    if (!in) return false;
    out.reserve(len);
    size_t i = 0;
    while (i < len) {
        uint8_t b0 = in[i++];
        uint32_t cp = 0;
        if (b0 < 0x80u) {
            cp = b0;
        } else if ((b0 & 0xE0u) == 0xC0u) {
            if (i >= len) { out.clear(); return false; }
            uint8_t b1 = in[i++];
            if ((b1 & 0xC0u) != 0x80u) { out.clear(); return false; }
            cp = ((uint32_t)(b0 & 0x1Fu) << 6) | (b1 & 0x3Fu);
            if (cp < 0x80u) { out.clear(); return false; }
        } else if ((b0 & 0xF0u) == 0xE0u) {
            if (i + 1 >= len) { out.clear(); return false; }
            uint8_t b1 = in[i++], b2 = in[i++];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) { out.clear(); return false; }
            cp = ((uint32_t)(b0 & 0x0Fu) << 12) | ((uint32_t)(b1 & 0x3Fu) << 6) | (b2 & 0x3Fu);
            if (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu)) { out.clear(); return false; }
        } else if ((b0 & 0xF8u) == 0xF0u) {
            if (i + 2 >= len) { out.clear(); return false; }
            uint8_t b1 = in[i++], b2 = in[i++], b3 = in[i++];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) {
                out.clear(); return false;
            }
            cp = ((uint32_t)(b0 & 0x07u) << 18) | ((uint32_t)(b1 & 0x3Fu) << 12) |
                 ((uint32_t)(b2 & 0x3Fu) << 6) | (b3 & 0x3Fu);
            if (cp < 0x10000u || cp > 0x10FFFFu) { out.clear(); return false; }
        } else {
            out.clear();
            return false;
        }
        if (cp <= 0xFFFFu) {
            out.push_back((char16_t)cp);
        } else {
            cp -= 0x10000u;
            out.push_back((char16_t)(0xD800u + (cp >> 10)));
            out.push_back((char16_t)(0xDC00u + (cp & 0x3FFu)));
        }
    }
    return true;
}

static inline bool tt_utf8_to_u16_strict(const char *in, size_t len, std::u16string &out)
{
    return tt_utf8_to_u16_strict(reinterpret_cast<const uint8_t *>(in), len, out);
}

/* Strict UTF-16 -> UTF-8: rejects lone high or low surrogates. Clears out on failure. */
static inline bool tt_u16_to_utf8_strict(const char16_t *in, size_t len, std::string &out)
{
    out.clear();
    if (!len) return true;
    if (!in) return false;
    out.reserve(len);
    for (size_t i = 0; i < len; i++) {
        uint32_t cp = in[i];
        if (cp >= 0xD800u && cp <= 0xDBFFu) {
            if (i + 1 >= len) { out.clear(); return false; }
            uint32_t lo = in[++i];
            if (lo < 0xDC00u || lo > 0xDFFFu) { out.clear(); return false; }
            cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
        } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
            out.clear();
            return false;
        }
        if (cp <= 0x7Fu) {
            out.push_back((char)cp);
        } else if (cp <= 0x7FFu) {
            out.push_back((char)(0xC0u | (cp >> 6)));
            out.push_back((char)(0x80u | (cp & 0x3Fu)));
        } else if (cp <= 0xFFFFu) {
            out.push_back((char)(0xE0u | (cp >> 12)));
            out.push_back((char)(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back((char)(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back((char)(0xF0u | (cp >> 18)));
            out.push_back((char)(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back((char)(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back((char)(0x80u | (cp & 0x3Fu)));
        }
    }
    return true;
}

static inline bool tt_u16_to_utf8_strict(const WCHAR *in, size_t len, std::string &out)
{
    return tt_u16_to_utf8_strict(reinterpret_cast<const char16_t *>(in), len, out);
}

static inline bool tt_u16_to_utf8_strict(const std::u16string &in, std::string &out)
{
    return tt_u16_to_utf8_strict(in.data(), in.size(), out);
}

#endif
