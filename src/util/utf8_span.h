/* src/util/utf8_span.h: convert Wayland UTF-8 byte lengths (delete_surrounding_text)
 * to UTF-16 code-unit and Unicode scalar counts without splitting surrogate pairs
 * or over-deleting multi-byte CJK/emoji text. Shared by src/imm.cpp and src/msctf.cpp. */
#pragma once
#include <stddef.h>
#include <stdint.h>

static inline uint32_t tt_u16_char_utf8_bytes(const char16_t *s, size_t len, size_t idx, size_t *units_out)
{
    uint16_t c = (uint16_t)s[idx];
    if (c < 0x80u) { *units_out = 1; return 1; }
    if (c < 0x800u) { *units_out = 1; return 2; }
    if (c >= 0xD800u && c <= 0xDBFFu && idx + 1 < len) {
        uint16_t lo = (uint16_t)s[idx + 1];
        if (lo >= 0xDC00u && lo <= 0xDFFFu) { *units_out = 2; return 4; }
    }
    *units_out = 1;
    return 3;
}

static inline void tt_utf8_bytes_before_u16(const char16_t *s, size_t len, uint32_t utf8_bytes,
                                            size_t *u16_units, size_t *code_points)
{
    size_t units = 0, cps = 0, pos = len;
    uint32_t acc = 0;
    while (pos > 0 && acc < utf8_bytes) {
        size_t step = 1;
        uint32_t nb = 3;
        uint16_t c = (uint16_t)s[pos - 1];
        if (c < 0x80u) { nb = 1; }
        else if (c < 0x800u) { nb = 2; }
        else if (c >= 0xDC00u && c <= 0xDFFFu && pos >= 2) {
            uint16_t hi = (uint16_t)s[pos - 2];
            if (hi >= 0xD800u && hi <= 0xDBFFu) { step = 2; nb = 4; }
        }
        if (acc + nb > utf8_bytes && acc > 0) break;
        acc += nb;
        pos -= step;
        units += step;
        cps++;
    }
    if (u16_units) *u16_units = units;
    if (code_points) *code_points = cps;
}

static inline void tt_utf8_bytes_after_u16(const char16_t *s, size_t len, uint32_t utf8_bytes,
                                           size_t *u16_units, size_t *code_points)
{
    size_t units = 0, cps = 0, pos = 0;
    uint32_t acc = 0;
    while (pos < len && acc < utf8_bytes) {
        size_t step = 1;
        uint32_t nb = tt_u16_char_utf8_bytes(s, len, pos, &step);
        if (acc + nb > utf8_bytes && acc > 0) break;
        acc += nb;
        pos += step;
        units += step;
        cps++;
    }
    if (u16_units) *u16_units = units;
    if (code_points) *code_points = cps;
}
