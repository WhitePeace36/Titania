/* utf16.h: UTF-8 and UTF-16, ASCII eight characters at a time (SSE2, xmm0-5 only: a WINAPI function that uses it saves nothing).
 * The loops behind tt_utf16_to_utf8, tt_utf8_to_utf16 and tt_wcslen (src/process.cpp), which callers use: here so that
 * tests/utf16_unix.cpp compares them with the plain loops they replaced. No read past the given length, and none past the page of
 * a terminator */
#pragma once
#include "page_scan.h"

/* 8 characters from s to d; false: something above 0x7F is among them, nothing is written. The caller has made sure that they are
 * there and have room. What is stored is what was looked at (another thread may change the text). tt_ascii8: only the look */
static inline __attribute__((always_inline)) bool tt_ascii8_widen(const void *s, uint16_t *d)
{
    __m128i v = _mm_loadl_epi64((const __m128i *)s);
    if (_mm_movemask_epi8(v) & 0xFF) return false;
    _mm_storeu_si128((__m128i *)d, _mm_unpacklo_epi8(v, _mm_setzero_si128()));
    return true;
}
static inline __attribute__((always_inline)) bool tt_ascii8_narrow(const uint16_t *s, char *d)
{
    __m128i v = _mm_loadu_si128((const __m128i *)s);
    __m128i hi = _mm_and_si128(v, _mm_set1_epi16((short)0xFF80));
    if (_mm_movemask_epi8(_mm_cmpeq_epi16(hi, _mm_setzero_si128())) != 0xFFFF) return false;
    _mm_storel_epi64((__m128i *)d, _mm_packus_epi16(v, v));
    return true;
}

static inline __attribute__((always_inline)) bool tt_ascii8(const void *s) { return !(_mm_movemask_epi8(_mm_loadl_epi64((const __m128i *)s)) & 0xFF); }
static inline __attribute__((always_inline)) bool tt_ascii8(const uint16_t *s)
{
    __m128i hi = _mm_and_si128(_mm_loadu_si128((const __m128i *)s), _mm_set1_epi16((short)0xFF80));
    return _mm_movemask_epi8(_mm_cmpeq_epi16(hi, _mm_setzero_si128())) == 0xFFFF;
}

static inline TT_SCAN_FN size_t tt_u16_len(const uint16_t *w)
{
    return tt_scan(w, SIZE_MAX, [](__m128i v) TT_SCAN_FN { return tt_scan_eq<uint16_t>(v, _mm_setzero_si128()); });
}

/* the bytes needed (out NULL) or written, -1: they do not fit. Half a surrogate pair goes out as its three bytes (WTF-8) */
static inline int tt_u16_to_wtf8(const uint16_t *w, size_t len, char *out, int outlen)
{
    int n = 0;
    for (size_t i = 0; i < len; i++) {
        uint32_t c = w[i];
        if (c < 0x80) {
            if (len - i >= 8 && (out ? outlen - n >= 8 && tt_ascii8_narrow(w + i, out + n) : tt_ascii8(w + i))) { i += 7; n += 8; continue; }
            if (out) { if (n >= outlen) return -1; out[n] = (char)c; }
            n++;
            continue;
        }
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < len && w[i + 1] >= 0xDC00 && w[i + 1] < 0xE000) {
            c = 0x10000 + ((c - 0xD800) << 10) + (w[i + 1] - 0xDC00); i++;
        }
        char b[4]; int k;
        if (c < 0x800) { b[0] = 0xC0 | (c >> 6); b[1] = 0x80 | (c & 0x3F); k = 2; }
        else if (c < 0x10000) { b[0] = 0xE0 | (c >> 12); b[1] = 0x80 | ((c >> 6) & 0x3F); b[2] = 0x80 | (c & 0x3F); k = 3; }
        else { b[0] = 0xF0 | (c >> 18); b[1] = 0x80 | ((c >> 12) & 0x3F); b[2] = 0x80 | ((c >> 6) & 0x3F); b[3] = 0x80 | (c & 0x3F); k = 4; }
        if (out) { if (n + k > outlen) return -1; memcpy(out + n, b, k); }
        n += k;
    }
    return n;
}

/* the units needed (out NULL) or written, -1: they do not fit. wtf8: the three bytes of half a surrogate pair are that half */
static inline int tt_u8_to_u16(const char *s, size_t len, uint16_t *out, int outlen, bool wtf8)
{
    const unsigned char *p = (const unsigned char *)s, *e = p + len;
    int n = 0;
    while (p < e) {
        uint32_t c = *p;
        if (c < 0x80 && e - p >= 8 && (out ? outlen - n >= 8 && tt_ascii8_widen(p, out + n) : tt_ascii8((const void *)p))) { p += 8; n += 8; continue; }
        p++;
        if (c >= 0x80) {   /* a broken sequence, an overlong one too, is U+FFFD: "..\xC0\xAF.." as a host name is no "../.." */
            int more = c < 0xC0 ? 0 : c < 0xE0 ? 1 : c < 0xF0 ? 2 : c < 0xF8 ? 3 : 0;
            uint32_t v = more == 1 ? c & 0x1F : more == 2 ? c & 0x0F : c & 0x07;
            int i = 0;
            for (; i < more && p + i < e && (p[i] & 0xC0) == 0x80; i++) v = (v << 6) | (p[i] & 0x3F);
            static constexpr uint32_t least[] = { 0xFFFFFFFF, 0x80, 0x800, 0x10000 };
            if (i == more && v >= least[more] && v <= 0x10FFFF && (wtf8 || v < 0xD800 || v > 0xDFFF)) { c = v; p += more; }
            else c = 0xFFFD;
        }
        if (c >= 0x10000) {
            if (out) { if (n + 2 > outlen) return -1; out[n] = 0xD800 + ((c - 0x10000) >> 10); out[n + 1] = 0xDC00 + ((c - 0x10000) & 0x3FF); }
            n += 2;
        } else {
            if (out) { if (n + 1 > outlen) return -1; out[n] = (uint16_t)c; }
            n++;
        }
    }
    return n;
}
