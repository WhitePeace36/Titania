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

#endif
