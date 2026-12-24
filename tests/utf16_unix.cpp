/* src/util/utf16.h: names go between UTF-16 and UTF-8 eight ASCII characters at a time; the same bytes, units and -1 as the loops
 * they replaced (kept here as the reference), for every length, start, place of a special character and room, with the text and the
 * room up against a page that cannot be read (a host program). */
#include "util/utf16.h"
#include <initializer_list>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

typedef uint16_t WCHAR;
static size_t old_wcslen(const WCHAR *w) { size_t n = 0; while (w[n]) n++; return n; }
static int old_utf8_to_utf16(const char *s, size_t slen, WCHAR *out, int outlen, bool wtf8)
{
    const unsigned char *p = (const unsigned char *)s, *e = p + slen;
    int n = 0;
    while (p < e) {
        uint32_t c = *p++;
        if (c >= 0x80) {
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
            if (out) { if (n + 1 > outlen) return -1; out[n] = (WCHAR)c; }
            n++;
        }
    }
    return n;
}
static int old_utf16_to_utf8(const WCHAR *w, size_t len, char *out, int outlen)
{
    int n = 0;
    for (size_t i = 0; i < len; i++) {
        uint32_t c = w[i];
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < len && w[i + 1] >= 0xDC00 && w[i + 1] < 0xE000) {
            c = 0x10000 + ((c - 0xD800) << 10) + (w[i + 1] - 0xDC00); i++;
        }
        char b[4]; int k;
        if (c < 0x80) { b[0] = (char)c; k = 1; }
        else if (c < 0x800) { b[0] = 0xC0 | (c >> 6); b[1] = 0x80 | (c & 0x3F); k = 2; }
        else if (c < 0x10000) { b[0] = 0xE0 | (c >> 12); b[1] = 0x80 | ((c >> 6) & 0x3F); b[2] = 0x80 | (c & 0x3F); k = 3; }
        else { b[0] = 0xF0 | (c >> 18); b[1] = 0x80 | ((c >> 12) & 0x3F); b[2] = 0x80 | ((c >> 6) & 0x3F); b[3] = 0x80 | (c & 0x3F); k = 4; }
        if (out) { if (n + k > outlen) return -1; memcpy(out + n, b, k); }
        n += k;
    }
    return n;
}

enum { PAGE = 4096, MAX = 40 };
static int bad;
static long cases;
static void fail(const char *what, size_t len, int room, int have, int want)
{
    if (bad++ < 10) printf("FAIL %s: %zu long, room %d: %d, not %d\n", what, len, room, have, want);
}
static char *page(void)   /* its end: behind it nothing can be read or written */
{
    char *p = (char *)mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED || mprotect(p + PAGE, PAGE, PROT_NONE)) { printf("FAIL: no memory\n"); _exit(1); }
    return p + PAGE;
}
static char *in_end, *out_end;
static bool odd;   /* the text begins at an odd address (one byte before the end of the page stays unused) */

/* every room from 0 to one more than needed; what is written before a -1 is compared too, and that nothing lies behind the room */
static void to8(const WCHAR *text, size_t len)
{
    WCHAR *w = (WCHAR *)(in_end - 2 * len - odd);
    memcpy(w, text, 2 * len);
    int need = old_utf16_to_utf8(text, len, NULL, 0), have = tt_u16_to_wtf8(w, len, NULL, 0);
    if (have != need) fail("UTF-8, count", len, -1, have, need);
    for (int room = 0; room <= need + 1; room++) {
        char ref[4 * MAX + 8], *o = out_end - room;
        memset(ref, 0x55, sizeof ref); memset(out_end - sizeof ref, 0x55, sizeof ref);
        int want = old_utf16_to_utf8(text, len, ref, room);
        have = tt_u16_to_wtf8(w, len, o, room);
        cases++;
        if (have != want || memcmp(o, ref, (size_t)room) || o[-1] != 0x55) fail("UTF-8", len, room, have, want);
    }
}
static void to16(const char *text, size_t len)
{
    char *s = in_end - len;
    memcpy(s, text, len);
    for (int wtf8 = 0; wtf8 < 2; wtf8++) {
        int need = old_utf8_to_utf16(text, len, NULL, 0, wtf8), have = tt_u8_to_u16(s, len, NULL, 0, wtf8);
        if (have != need) fail("UTF-16, count", len, -1, have, need);
        for (int room = 0; room <= need + 1; room++) {
            WCHAR ref[MAX + 8], *o = (WCHAR *)(out_end - 2 * room);
            memset(ref, 0x55, sizeof ref); memset(out_end - sizeof ref, 0x55, sizeof ref);
            int want = old_utf8_to_utf16(text, len, ref, room, wtf8);
            have = tt_u8_to_u16(s, len, o, room, wtf8);
            cases++;
            if (have != want || memcmp(o, ref, 2 * (size_t)room) || o[-1] != 0x5555) fail("UTF-16", len, room, have, want);
        }
    }
}

int main(void)
{
    in_end = page(); out_end = page();
    /* one or two special units at each place of an ASCII text: zero, the first above ASCII, a high byte only, both ends of each length,
     * halves of pairs in both orders */
    static const WCHAR unit[] = { 0, 1, 0x7F, 0x80, 0xFF, 0x100, 0x141, 0x7FF, 0x800, 0x4E2D, 0x7F00, 0x8000, 0xD7FF, 0xD800, 0xDBFF, 0xDC00, 0xDFFF, 0xE000, 0xFFFD, 0xFFFF };
    WCHAR w[MAX + 1];
    for (int o = 0; o < 2; o++) {
        odd = o;
        for (size_t len = 0; len <= MAX; len += len < 18 ? 1 : 11) {
            for (size_t i = 0; i < len; i++) w[i] = (WCHAR)(' ' + (i * 7 + len) % 95);
            to8(w, len);
            for (size_t at = 0; at < len; at++) for (WCHAR u : unit) {
                WCHAR k = w[at]; w[at] = u;
                to8(w, len);
                if (at + 1 < len && u >= 0xD800 && u < 0xE000) for (WCHAR v : { (WCHAR)0xD83D, (WCHAR)0xDE00 }) { WCHAR k2 = w[at + 1]; w[at + 1] = v; to8(w, len); w[at + 1] = k2; }
                w[at] = k;
            }
        }
    }
    /* the way back: whole, cut, overlong, stray and impossible sequences at each place */
    static const char *const part[] = { "\x80", "\xC3\xA4", "\xC3", "\xC0\xAF", "\xE4\xB8\xAD", "\xE4\xB8", "\xE0\x80\xAF", "\xED\xA0\xBD", "\xED\xB8\x80", "\xF0\x9F\x98\x80",
                                        "\xF0\x9F\x98", "\xF4\x90\x80\x80", "\xF8\x88\x80\x80", "\xFF" };
    char s[MAX + 1];
    for (size_t len = 0; len <= MAX; len += len < 18 ? 1 : 11) {
        for (size_t i = 0; i < len; i++) s[i] = (char)((i * 13 + len) % 128);   /* (0 too) */
        to16(s, len);
        for (size_t at = 0; at < len; at++) for (const char *q : part) {
            size_t n = strlen(q); if (n > len - at) continue;
            char k[8]; memcpy(k, s + at, n); memcpy(s + at, q, n);
            to16(s, len);
            memcpy(s + at, k, n);
        }
    }
    /* the length: every start in a block, the terminator the last thing before the end of the page */
    for (size_t len = 0; len <= MAX; len++) for (int o = 0; o < 2; o++) for (size_t gap = 0; gap < 17; gap++) {
        WCHAR *t = (WCHAR *)(in_end - 2 * (len + 1 + gap) - o);
        memset(in_end - 256, 0, 256);
        for (size_t i = 0; i < len; i++) { WCHAR u = i & 1 ? 0x100 : 0x41; memcpy((char *)t + 2 * i, &u, 2); }
        cases++;
        if (tt_u16_len(t) != old_wcslen(t)) fail("length", len, (int)gap, (int)tt_u16_len(t), (int)len);
    }
    printf("%ld cases, %d bad\n", cases, bad);
    if (!bad) printf("UTF16 OK\n");
    return bad != 0;
}
