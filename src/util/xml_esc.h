#pragma once
#include "try_alloc.h"
#include <stddef.h>
#include <stdint.h>
#include <string>

/* Canonical OOM-safe, entity-complete XML 1.0 escape and unescape helpers. */
enum tt_xml_esc_flags : unsigned {
    TT_XML_ESC_TEXT       = 0u,                              /* & < > */
    TT_XML_ESC_QUOT       = 1u,                              /* also " -> &quot; */
    TT_XML_ESC_APOS       = 2u,                              /* also ' -> &apos; */
    TT_XML_ESC_ATTR       = TT_XML_ESC_QUOT | TT_XML_ESC_APOS, /* all 5 XML predefined entities */
    TT_XML_ESC_STRIP_CTRL = 4u,                              /* drop illegal XML 1.0 control chars */
    TT_XML_ESC_CTRL_WS    = 8u,                              /* escape \r -> &#xD; (and \n/\t in attr mode) */
    TT_XML_ESC_KEEP_GT    = 16u,                             /* leave '>' literal (C14N attributes) */
    TT_XML_ESC_KEEP_LT    = 32u,                             /* leave '<' literal (HTML5/MSHTML attributes) */
};

static inline bool tt_xml_is_illegal_ctrl(uint32_t c) noexcept
{
    return (c < 0x20u && c != 0x09u && c != 0x0Au && c != 0x0Du) || c == 0xFFFEu || c == 0xFFFFu;
}

static inline const char *tt_xml_esc_entity(uint32_t c, unsigned flags, size_t *elen) noexcept
{
    switch (c) {
    case '&': *elen = 5; return "&amp;";
    case '<':
        if (flags & TT_XML_ESC_KEEP_LT) return nullptr;
        *elen = 4; return "&lt;";
    case '>':
        if (flags & TT_XML_ESC_KEEP_GT) return nullptr;
        *elen = 4; return "&gt;";
    case '"':
        if (!(flags & TT_XML_ESC_QUOT)) return nullptr;
        *elen = 6; return "&quot;";
    case '\'':
        if (!(flags & TT_XML_ESC_APOS)) return nullptr;
        *elen = 6; return "&apos;";
    case '\r':
        if (!(flags & TT_XML_ESC_CTRL_WS)) return nullptr;
        *elen = 5; return "&#xD;";
    case '\n':
        if (!(flags & TT_XML_ESC_CTRL_WS) || !(flags & TT_XML_ESC_ATTR)) return nullptr;
        *elen = 5; return "&#xA;";
    case '\t':
        if (!(flags & TT_XML_ESC_CTRL_WS) || !(flags & TT_XML_ESC_ATTR)) return nullptr;
        *elen = 5; return "&#x9;";
    default:
        return nullptr;
    }
}

template <typename StrT>
static inline bool tt_xml_escape_append_impl(StrT &out, const typename StrT::value_type *s,
                                             size_t n, unsigned flags) noexcept
{
    using CharT = typename StrT::value_type;
    if (!s || !n) return true;
    const bool strip = (flags & TT_XML_ESC_STRIP_CTRL) != 0;
    size_t add = 0;
    for (size_t i = 0; i < n; i++) {
        uint32_t c = sizeof(CharT) == 1 ? (uint32_t)(unsigned char)s[i] : (uint32_t)(uint16_t)s[i];
        if (strip && tt_xml_is_illegal_ctrl(c)) continue;
        size_t elen = 1;
        tt_xml_esc_entity(c, flags, &elen);
        if (__builtin_add_overflow(add, elen, &add)) return false;
    }
    size_t need = 0;
    if (__builtin_add_overflow(out.size(), add, &need) || !tt::try_str_reserve(out, need))
        return false;
    for (size_t i = 0; i < n; i++) {
        uint32_t c = sizeof(CharT) == 1 ? (uint32_t)(unsigned char)s[i] : (uint32_t)(uint16_t)s[i];
        if (strip && tt_xml_is_illegal_ctrl(c)) continue;
        size_t elen = 0;
        if (const char *ent = tt_xml_esc_entity(c, flags, &elen)) {
            for (size_t j = 0; j < elen; j++) out.push_back((CharT)ent[j]);
        } else {
            out.push_back(s[i]);
        }
    }
    return true;
}

static inline bool tt_xml_escape_append_u8(std::string &out, const std::string &s,
                                           unsigned flags = TT_XML_ESC_ATTR) noexcept
{
    return tt_xml_escape_append_impl(out, s.data(), s.size(), flags);
}

static inline bool tt_xml_escape_append_u16(std::u16string &out, const std::u16string &s,
                                            unsigned flags = TT_XML_ESC_ATTR) noexcept
{
    return tt_xml_escape_append_impl(out, s.data(), s.size(), flags);
}

static inline std::string tt_xml_escape_u8(const std::string &s,
                                           unsigned flags = TT_XML_ESC_ATTR) noexcept
{
    std::string out;
    if (!tt_xml_escape_append_impl(out, s.data(), s.size(), flags)) out.clear();
    return out;
}

static inline std::u16string tt_xml_escape_u16(const std::u16string &s,
                                               unsigned flags = TT_XML_ESC_ATTR) noexcept
{
    std::u16string out;
    if (!tt_xml_escape_append_impl(out, s.data(), s.size(), flags)) out.clear();
    return out;
}

template <typename CharT>
static inline bool tt_xml_eq_ascii(const CharT *p, size_t n, const char *lit, size_t ln) noexcept
{
    if (n != ln) return false;
    for (size_t i = 0; i < n; i++) {
        uint32_t c = sizeof(CharT) == 1 ? (uint32_t)(unsigned char)p[i] : (uint32_t)(uint16_t)p[i];
        if (c != (uint32_t)(unsigned char)lit[i]) return false;
    }
    return true;
}

static inline void tt_xml_push_cp(std::string &out, uint32_t cp) noexcept
{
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

static inline void tt_xml_push_cp(std::u16string &out, uint32_t cp) noexcept
{
    if (cp <= 0xFFFFu) {
        out.push_back((char16_t)cp);
    } else {
        cp -= 0x10000u;
        out.push_back((char16_t)(0xD800u | (cp >> 10)));
        out.push_back((char16_t)(0xDC00u | (cp & 0x3FFu)));
    }
}

template <typename StrT>
static inline bool tt_xml_unescape_impl(const typename StrT::value_type *s, size_t n, StrT &out) noexcept
{
    using CharT = typename StrT::value_type;
    out.clear();
    if (!s || !n) return true;
    /* Unescaped output is always <= n code units in both UTF-8 and UTF-16. */
    if (!tt::try_str_reserve(out, n)) return false;
    for (size_t i = 0; i < n;) {
        if (s[i] == (CharT)'&') {
            if (i + 1u < n && s[i + 1u] == (CharT)'#') {
                size_t k = i + 2u;
                bool hex = (k < n && (s[k] == (CharT)'x' || s[k] == (CharT)'X'));
                if (hex) k++;
                uint32_t cp = 0;
                size_t digits = 0;
                bool ok = true;
                while (k < n && s[k] != (CharT)';') {
                    uint32_t c = sizeof(CharT) == 1 ? (uint32_t)(unsigned char)s[k] : (uint32_t)(uint16_t)s[k];
                    uint32_t d = 0;
                    if (c >= '0' && c <= '9') d = c - '0';
                    else if (hex && c >= 'a' && c <= 'f') d = c - 'a' + 10u;
                    else if (hex && c >= 'A' && c <= 'F') d = c - 'A' + 10u;
                    else { ok = false; break; }
                    digits++;
                    if (cp <= 0x10FFFFu) cp = cp * (hex ? 16u : 10u) + d;
                    k++;
                }
                if (ok && k < n && s[k] == (CharT)';' && digits > 0u &&
                    cp <= 0x10FFFFu && !tt_xml_is_illegal_ctrl(cp) &&
                    !(cp >= 0xD800u && cp <= 0xDFFFu)) {
                    tt_xml_push_cp(out, cp);
                    i = k + 1u;
                    continue;
                }
            } else {
                size_t semi = n;
                size_t limit = (n - i > 7u) ? (i + 7u) : n;
                for (size_t j = i + 1u; j < limit; j++) {
                    if (s[j] == (CharT)';') { semi = j; break; }
                }
                if (semi < n) {
                    const CharT *ent = s + i + 1u;
                    const size_t elen = semi - i - 1u;
                    if (tt_xml_eq_ascii(ent, elen, "amp", 3))       { out.push_back((CharT)'&');  i = semi + 1u; continue; }
                    if (tt_xml_eq_ascii(ent, elen, "lt", 2))        { out.push_back((CharT)'<');  i = semi + 1u; continue; }
                    if (tt_xml_eq_ascii(ent, elen, "gt", 2))        { out.push_back((CharT)'>');  i = semi + 1u; continue; }
                    if (tt_xml_eq_ascii(ent, elen, "quot", 4))      { out.push_back((CharT)'"');  i = semi + 1u; continue; }
                    if (tt_xml_eq_ascii(ent, elen, "apos", 4))      { out.push_back((CharT)'\''); i = semi + 1u; continue; }
                }
            }
        }
        out.push_back(s[i++]);
    }
    return true;
}

static inline bool tt_xml_unescape_try_u8(const std::string &s, std::string &out) noexcept
{
    return tt_xml_unescape_impl(s.data(), s.size(), out);
}

static inline bool tt_xml_unescape_try_u16(const std::u16string &s, std::u16string &out) noexcept
{
    return tt_xml_unescape_impl(s.data(), s.size(), out);
}

static inline std::string tt_xml_unescape_u8(const std::string &s) noexcept
{
    std::string out;
    if (s.find('&') == std::string::npos) {
        if (tt::try_str_reserve(out, s.size())) out.assign(s);
        return out;
    }
    if (!tt_xml_unescape_impl(s.data(), s.size(), out)) out.clear();
    return out;
}

static inline std::u16string tt_xml_unescape_u16(const std::u16string &s) noexcept
{
    std::u16string out;
    if (s.find(u'&') == std::u16string::npos) {
        if (tt::try_str_reserve(out, s.size())) out.assign(s);
        return out;
    }
    if (!tt_xml_unescape_impl(s.data(), s.size(), out)) out.clear();
    return out;
}
