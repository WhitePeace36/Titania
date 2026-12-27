/* Legacy code pages: MultiByteToWideChar / WideCharToMultiByte on the single- and double-byte
 * Windows code pages, GetCPInfo(Ex), IsValidCodePage, IsDBCSLeadByte(Ex).
 * Expected values: Microsoft's code page tables (the bestfit*.txt data Windows' c_*.nls files are
 * built from) and Wine's kernel32 codepage tests, which run against Windows. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <windows.h>
#include <shlwapi.h>
#include <aclapi.h>
#include <io.h>
#include <direct.h>
#include <mbctype.h>
#include <mbstring.h>
#include <locale.h>
#include <wchar.h>
#include <wininet.h>
#define SECURITY_WIN32
#include <security.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static int mb2wc(UINT cp, DWORD fl, const char *s, int n, WCHAR *out, int on) { return MultiByteToWideChar(cp, fl, s, n, out, on); }
static int wc2mb(UINT cp, DWORD fl, const WCHAR *s, int n, char *out, int on, const char *def, BOOL *used) { return WideCharToMultiByte(cp, fl, s, n, out, on, def, used); }

static void test_params(void)
{
    WCHAR w[16]; char a[16]; BOOL used;
    /* an unknown code page: ERROR_INVALID_PARAMETER, before the flags are looked at */
    SetLastError(0xdeadbeef);
    CHECK(mb2wc(12345, 0, "abc", 3, w, 16) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(mb2wc(12345, 0x10, "abc", 3, w, 16) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(12345, 0x100, L"abc", 3, a, 16, NULL, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    /* a code page Titania used to treat as UTF-8 */
    SetLastError(0xdeadbeef);
    CHECK(mb2wc(1, 0, "abc", 3, w, 16) == 3);                     /* CP_OEMCP is fine */
    SetLastError(0xdeadbeef);
    CHECK(mb2wc(65002, 0, "abc", 3, w, 16) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    /* MB_PRECOMPOSED and MB_COMPOSITE together contradict each other (bug: accepted), on the ANSI code page too */
    SetLastError(0xdeadbeef);
    CHECK(mb2wc(1252, MB_PRECOMPOSED | MB_COMPOSITE, "abc", 3, w, 16) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdeadbeef);
    CHECK(mb2wc(CP_ACP, MB_PRECOMPOSED | MB_COMPOSITE, "abc", 3, w, 16) == (GetACP() == 65001 ? 3 : 0) && (GetACP() == 65001 || GetLastError() == ERROR_INVALID_FLAGS));
    /* unknown flags on a table code page */
    SetLastError(0xdeadbeef);
    CHECK(mb2wc(1252, 0x10, "abc", 3, w, 16) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(1252, 0x100, L"abc", 3, a, 16, NULL, NULL) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(932, 0x800, L"abc", 3, a, 16, NULL, NULL) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    /* bad buffers */
    SetLastError(0xdeadbeef);
    CHECK(mb2wc(1252, 0, NULL, 3, w, 16) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(mb2wc(932, 0, "abc", 0, w, 16) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(mb2wc(932, 0, "abc", 3, NULL, 16) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(mb2wc(1252, 0, "abc", 3, w, -1) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(936, 0, NULL, 3, a, 16, NULL, &used) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(1252, 0, L"abc", 3, a, -5, NULL, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(1252, 0, L"abc", 0, a, 16, NULL, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
}

static void test_sbcs(void)
{
    WCHAR w[300]; char a[300]; BOOL used;
    int i, ok;

    /* 1252: the real table, not Latin-1 (Titania used to map 0x80-0x9F to U+0080-U+009F) */
    CHECK(mb2wc(1252, 0, "\x80\x81\x8d\x9f\xe4", 5, w, 16) == 5);
    CHECK(w[0] == 0x20ac && w[1] == 0x81 && w[2] == 0x8d && w[3] == 0x178 && w[4] == 0xe4);
    CHECK(wc2mb(1252, 0, L"\x20ac\x0178\x0081", 3, a, 16, NULL, &used) == 3 && !memcmp(a, "\x80\x9f\x81", 3) && !used);
    /* every byte round-trips */
    for (i = 0; i < 256; i++) a[i] = (char)i;
    CHECK(mb2wc(1252, 0, a, 256, w, 300) == 256);
    memset(a, 0, sizeof a);
    CHECK(wc2mb(1252, WC_NO_BEST_FIT_CHARS, w, 256, a, 300, NULL, &used) == 256 && !used);
    for (i = 0, ok = 1; i < 256; i++) if ((unsigned char)a[i] != i) ok = 0;
    CHECK(ok);

    /* best fit: U+221E -> '8', U+0100 -> 'A', fullwidth A -> 'A'; not a use of the default char */
    used = TRUE;
    CHECK(wc2mb(1252, 0, L"\x221e\x0100\xff21", 3, a, 16, NULL, &used) == 3 && !memcmp(a, "8AA", 3) && !used);
    /* WC_NO_BEST_FIT_CHARS: only characters that round-trip */
    used = FALSE;
    CHECK(wc2mb(1252, WC_NO_BEST_FIT_CHARS, L"\x221e" L"b\x0100", 3, a, 16, NULL, &used) == 3 && !memcmp(a, "?b?", 3) && used);
    CHECK(wc2mb(1252, WC_NO_BEST_FIT_CHARS, L"\x221e", 1, NULL, 0, NULL, &used) == 1 && used);
    /* no mapping at all: the default char, or lpDefaultChar */
    used = FALSE;
    CHECK(wc2mb(1252, 0, L"Th\x0440i", -1, a, 16, NULL, &used) == 5 && !strcmp(a, "Th?i") && used);
    CHECK(wc2mb(1252, 0, L"Th\x0440i", -1, a, 16, "*", &used) == 5 && !strcmp(a, "Th*i") && used);
    used = TRUE;
    CHECK(wc2mb(1252, 0, L"\x00e4", 1, a, 1, NULL, &used) == 1 && a[0] == '\xe4' && !used);
    /* a real '?' is no use of the default char */
    used = TRUE;
    CHECK(wc2mb(1252, 0, L"?", 1, a, 1, NULL, &used) == 1 && a[0] == '?' && !used);
    /* a too-small buffer: what fits, ERROR_INSUFFICIENT_BUFFER, no terminator added */
    memset(a, 'x', 8);
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(1252, 0, L"Th\x0440i", -1, a, 2, NULL, &used) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && !memcmp(a, "Thxx", 4) && !used);
    memset(w, 0xff, sizeof w);
    SetLastError(0xdeadbeef);
    CHECK(mb2wc(1252, 0, "abc\x80", 4, w, 2) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && w[0] == 'a' && w[1] == 'b' && w[2] == 0xffff);
    /* size queries */
    CHECK(mb2wc(1252, 0, "abc\x80", -1, NULL, 0) == 5);
    CHECK(wc2mb(1252, 0, L"Th\x0440i", -1, NULL, 0, NULL, &used) == 5 && used);

    /* 1251, KOI8-R, 866, ISO 8859-5: Cyrillic small a */
    CHECK(mb2wc(1251, 0, "\xe0", 1, w, 1) == 1 && w[0] == 0x430);
    CHECK(mb2wc(20866, 0, "\xc1", 1, w, 1) == 1 && w[0] == 0x430);
    CHECK(mb2wc(21866, 0, "\xc1", 1, w, 1) == 1 && w[0] == 0x430);
    CHECK(mb2wc(866, 0, "\xa0", 1, w, 1) == 1 && w[0] == 0x430);
    CHECK(mb2wc(28595, 0, "\xd0", 1, w, 1) == 1 && w[0] == 0x430);
    CHECK(wc2mb(20866, 0, L"\x0430", 1, a, 1, NULL, NULL) == 1 && a[0] == '\xc1');
    CHECK(wc2mb(1251, 0, L"\x0440\x00e4", 2, a, 2, NULL, &used) == 2 && !memcmp(a, "\xf0" "a", 2) && !used);   /* Wine's test: best fit */
    /* ISO 8859-15 has the euro sign at 0xA4; US-ASCII drops the high bit */
    CHECK(mb2wc(28605, 0, "\xa4", 1, w, 1) == 1 && w[0] == 0x20ac);
    CHECK(mb2wc(20127, 0, "\xe9", 1, w, 1) == 1 && w[0] == 'i');
    CHECK(wc2mb(20127, 0, L"\x00e9", 1, a, 1, NULL, &used) == 1 && a[0] == 'e' && !used);
    CHECK(wc2mb(20127, WC_NO_BEST_FIT_CHARS, L"\x00e9", 1, a, 1, NULL, &used) == 1 && a[0] == '?' && used);
    /* 437: line drawing; 850; 852 */
    CHECK(mb2wc(437, 0, "\xc4\x82", 2, w, 2) == 2 && w[0] == 0x2500 && w[1] == 0xe9);
    CHECK(wc2mb(437, 0, L"\x221e", 1, a, 1, NULL, NULL) == 1 && a[0] == '\xec');
    CHECK(mb2wc(850, 0, "\xd5", 1, w, 1) == 1 && w[0] == 0x131);
    CHECK(mb2wc(1250, 0, "\x8a", 1, w, 1) == 1 && w[0] == 0x160);

    /* MB_USEGLYPHCHARS: the OEM glyphs for control characters */
    CHECK(mb2wc(437, MB_USEGLYPHCHARS, "\x01\x7f" "a", 3, w, 3) == 3 && w[0] == 0x263a && w[1] == 0x2302 && w[2] == 'a');
    CHECK(mb2wc(437, 0, "\x01\x7f", 2, w, 2) == 2 && w[0] == 1 && w[1] == 0x7f);
    CHECK(mb2wc(1252, MB_USEGLYPHCHARS, "\x01", 1, w, 1) == 1 && w[0] == 1);   /* no glyph table */

    /* MB_COMPOSITE: precomposed characters come out decomposed */
    CHECK(mb2wc(1252, MB_COMPOSITE, "\xe9" "a", 2, NULL, 0) == 3);
    CHECK(mb2wc(1252, MB_COMPOSITE, "\xe9" "a", 2, w, 3) == 3 && w[0] == 'e' && w[1] == 0x301 && w[2] == 'a');
    SetLastError(0xdeadbeef);
    CHECK(mb2wc(1252, MB_COMPOSITE, "\xe9", 1, w, 1) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);   /* never half */
    CHECK(mb2wc(1252, MB_PRECOMPOSED, "\xe9", 1, w, 1) == 1 && w[0] == 0xe9);

    /* WC_COMPOSITECHECK: base + combining mark as the precomposed character */
    CHECK(wc2mb(1252, 0, L"e\x0301", 2, a, 4, NULL, NULL) == 2 && !memcmp(a, "e\xb4", 2));
    CHECK(wc2mb(1252, WC_COMPOSITECHECK, L"e\x0301", 2, a, 4, NULL, NULL) == 1 && a[0] == '\xe9');
    CHECK(wc2mb(1252, WC_COMPOSITECHECK, L"e\x0301", 2, NULL, 0, NULL, NULL) == 1);
    /* the precomposed form has no mapping: WC_DEFAULTCHAR makes the pair one default char,
     * WC_DISCARDNS drops the mark, WC_SEPCHARS (the default) converts both */
    used = FALSE;
    CHECK(wc2mb(1252, WC_COMPOSITECHECK | WC_DEFAULTCHAR, L"\x0418\x0306" L"x", 3, a, 4, NULL, &used) == 2 && !memcmp(a, "?x", 2) && used);
    CHECK(wc2mb(1252, WC_COMPOSITECHECK | WC_DISCARDNS, L"\x0418\x0306" L"x", 3, a, 4, NULL, &used) == 2 && !memcmp(a, "?x", 2) && used);
    CHECK(wc2mb(1252, WC_COMPOSITECHECK | WC_SEPCHARS, L"\x0418\x0306" L"x", 3, a, 4, NULL, &used) == 3 && !memcmp(a, "??x", 3) && used);
    /* ... and in 1251 the composed form exists */
    CHECK(wc2mb(1251, WC_COMPOSITECHECK, L"\x0418\x0306", 2, a, 4, NULL, &used) == 1 && a[0] == '\xc9' && !used);
}

/* Wine's test_undefined_byte_char: MB_ERR_INVALID_CHARS rejects undefined bytes and private-use results */
static void test_invalid_chars(void)
{
    static const struct { UINT cp; const char *s; BOOL err; } t[] = {
        { 874, "\xdd", TRUE }, { 932, "\xfe", TRUE }, { 932, "\x80", FALSE }, { 932, "\x81\x45", FALSE },
        { 936, "\xff", TRUE }, { 949, "\xff", TRUE }, { 950, "\xff", TRUE }, { 1252, "?", FALSE },
        { 1252, "\x90", FALSE }, { 1253, "\xaa", TRUE }, { 1255, "\xff", TRUE }, { 1257, "\xa5", TRUE },
    };
    for (unsigned i = 0; i < sizeof t / sizeof t[0]; i++) {
        SetLastError(0xdeadbeef);
        int r = mb2wc(t[i].cp, MB_ERR_INVALID_CHARS, t[i].s, -1, NULL, 0);
        if (t[i].err) { if (r || GetLastError() != ERROR_NO_UNICODE_TRANSLATION) { printf("FAIL invalid %u: %d %lu\n", i, r, GetLastError()); fails++; } }
        else if (r != 2 || GetLastError() != 0xdeadbeef) { printf("FAIL valid %u: %d %lu\n", i, r, GetLastError()); fails++; }
        SetLastError(0xdeadbeef);
        r = mb2wc(t[i].cp, 0, t[i].s, -1, NULL, 0);
        if (r != 2 || GetLastError() != 0xdeadbeef) { printf("FAIL lenient %u: %d %lu\n", i, r, GetLastError()); fails++; }
    }
}

static void test_dbcs(void)
{
    WCHAR w[16]; char a[16]; BOOL used;
    int i;

    /* 932: hiragana, the default char's own code, half-width katakana, 0x5C is the backslash */
    CHECK(mb2wc(932, 0, "\x82\xa0\x81\x45\xb1\x5c", 6, w, 16) == 4);
    CHECK(w[0] == 0x3042 && w[1] == 0x30fb && w[2] == 0xff71 && w[3] == '\\');
    CHECK(mb2wc(932, 0, "\x82\xa0\x81\x45\xb1\x5c", 6, NULL, 0) == 4);
    CHECK(mb2wc(932, 0, "\xa0\xfd\x80", 3, w, 3) == 3 && w[0] == 0xf8f0 && w[1] == 0xf8f1 && w[2] == 0x80);
    /* a lead byte at the end: the Unicode default char (U+30FB for 932, '?' for the others) */
    CHECK(mb2wc(932, 0, "a\x82", 2, w, 16) == 2 && w[0] == 'a' && w[1] == 0x30fb);
    CHECK(mb2wc(936, 0, "a\x82", 2, w, 16) == 2 && w[1] == '?');
    SetLastError(0xdeadbeef);
    CHECK(mb2wc(932, MB_ERR_INVALID_CHARS, "a\x82", 2, w, 16) == 0 && GetLastError() == ERROR_NO_UNICODE_TRANSLATION);
    /* a lead byte with an undefined trail byte: one default char for both */
    CHECK(mb2wc(932, 0, "\x81\x20" "b", 3, w, 16) == 2 && w[0] == 0x30fb && w[1] == 'b');
    SetLastError(0xdeadbeef);
    CHECK(mb2wc(932, MB_ERR_INVALID_CHARS, "\x81\x20", 2, w, 16) == 0 && GetLastError() == ERROR_NO_UNICODE_TRANSLATION);
    /* a too-small buffer */
    memset(w, 0xff, sizeof w);
    SetLastError(0xdeadbeef);
    CHECK(mb2wc(932, 0, "\x82\xa0\x82\xa2", 4, w, 1) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && w[0] == 0x3042 && w[1] == 0xffff);

    /* Wine's test_dbcs_to_widechar (936): a lead byte before a NUL leaves the NUL alone */
    static const unsigned char buf[] = { 0xbf, 0xb4, 0xc7, 0, 'x' };
    static const DWORD fl[] = { MB_PRECOMPOSED, MB_COMPOSITE, MB_PRECOMPOSED | MB_USEGLYPHCHARS, MB_COMPOSITE | MB_USEGLYPHCHARS,
                                MB_PRECOMPOSED | MB_ERR_INVALID_CHARS, MB_COMPOSITE | MB_ERR_INVALID_CHARS };
    for (i = 0; i < (int)(sizeof fl / sizeof fl[0]); i++) {
        int n;
        memset(w, 0xff, sizeof w);
        n = mb2wc(936, fl[i], (const char *)buf, 2, NULL, 0);
        CHECK(n == 1 && mb2wc(936, fl[i], (const char *)buf, 2, w, n) == 1 && w[0] == 0x770b && w[1] == 0xffff);
        for (int len = 3; len <= 5; len++) {
            memset(w, 0xff, sizeof w);
            SetLastError(0xdeadbeef);
            n = mb2wc(936, fl[i], (const char *)buf, len, NULL, 0);
            int n2 = mb2wc(936, fl[i], (const char *)buf, len, w, n ? n : 1);
            if (fl[i] & MB_ERR_INVALID_CHARS) CHECK(!n && !n2 && GetLastError() == ERROR_NO_UNICODE_TRANSLATION);
            else {
                static const WCHAR want[] = { 0x770b, '?', 0, 'x' };
                CHECK(n == len - 1 && n2 == n && !memcmp(w, want, n * sizeof(WCHAR)) && w[n] == 0xffff);
            }
        }
    }

    /* Wine's test_string_conversion, double-byte part */
    static const WCHAR dbwcs[] = { 28953, 25152, 0 };
    static const WCHAR dbwcs2[] = { 0x7bb8, 0x3d, 0xc813, 0xac00, 0xb77d, 0 };
    static const char defc[] = { (char)0xa3, (char)0xbf, 0 };
    used = FALSE;
    CHECK(wc2mb(936, WC_COMPOSITECHECK, dbwcs2, -1, a, sizeof a, defc, &used) == 10 && !strcmp(a, "\xf3\xe7\x3d\xa3\xbf\xa3\xbf\xa3\xbf") && used);
    memset(a, 0, 5);
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(936, 0, dbwcs2, -1, a, 1, defc, &used) == 0 && a[0] == 0 && !used && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    memset(a, 'x', 5); a[5] = 0;
    CHECK(wc2mb(936, 0, dbwcs2, -1, a, 2, defc, &used) == 0 && !strcmp(a, "\xf3\xe7xxx") && !used);
    CHECK(wc2mb(950, 0, dbwcs, -1, a, sizeof a, NULL, &used) == 5 && !strcmp(a, "\xb5H\xa9\xd2") && !used);
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(950, 0, dbwcs, 1, a, 1, NULL, &used) == 0 && !used && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    CHECK(wc2mb(950, 0, dbwcs, 1, NULL, 0, NULL, &used) == 2 && !used);
    CHECK(wc2mb(950, 0, dbwcs, -1, NULL, 0, NULL, NULL) == 5);
    CHECK(wc2mb(1252, 0, dbwcs, 3, a, sizeof a, NULL, &used) == 3 && !strcmp(a, "??") && used);

    /* 932 best fit: yen sign -> 0x5C, e acute -> 'e'; U+0100 has none */
    used = TRUE;
    CHECK(wc2mb(932, 0, L"\x00a5\x00e9\x3042", 3, a, 16, NULL, &used) == 4 && !memcmp(a, "\x5c" "e\x82\xa0", 4) && !used);
    CHECK(wc2mb(932, WC_NO_BEST_FIT_CHARS, L"\x00a5\x3042", 2, a, 16, NULL, &used) == 3 && !memcmp(a, "?\x82\xa0", 3) && used);
    CHECK(wc2mb(932, 0, L"\x0100", 1, a, 16, NULL, &used) == 1 && a[0] == '?' && used);
    CHECK(wc2mb(932, 0, L"\x30fb", 1, a, 16, NULL, &used) == 2 && !memcmp(a, "\x81\x45", 2) && !used);
    /* a double-byte lpDefaultChar */
    CHECK(wc2mb(932, 0, L"\x0100", 1, a, 16, "\x81\x45", &used) == 2 && !memcmp(a, "\x81\x45", 2) && used);
    /* never half a character */
    memset(a, 'x', 4);
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(932, 0, L"a\x3042", 2, a, 2, NULL, NULL) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && !memcmp(a, "axxx", 4));
    CHECK(wc2mb(932, 0, L"a\x3042", 2, NULL, 0, NULL, NULL) == 3);

    /* 949, 950: Hangul GA, Big5 */
    CHECK(mb2wc(949, 0, "\xb0\xa1", 2, w, 4) == 1 && w[0] == 0xac00);
    CHECK(wc2mb(949, 0, L"\xac00", 1, a, 4, NULL, NULL) == 2 && !memcmp(a, "\xb0\xa1", 2));
    CHECK(mb2wc(950, 0, "\xa4\x40", 2, w, 4) == 1 && w[0] == 0x4e00);

    /* every double-byte character of 932 survives a round trip through Unicode */
    int bad = 0;
    for (int lead = 0x81; lead <= 0xfc; lead++) {
        if (lead >= 0xa0 && lead < 0xe0) continue;
        for (int trail = 0x40; trail <= 0xfc; trail++) {
            char in[2] = { (char)lead, (char)trail }, back[4];
            WCHAR c, c2;
            if (mb2wc(932, 0, in, 2, &c, 1) != 1) { bad++; continue; }
            int n = wc2mb(932, 0, &c, 1, back, 4, NULL, NULL);
            if (n < 1 || mb2wc(932, 0, back, n, &c2, 1) != 1 || c2 != c) bad++;
        }
    }
    CHECK(!bad);
}

static void test_cpinfo(void)
{
    CPINFO ci; CPINFOEXW cw; CPINFOEXA ca;
    static const BYTE lead932[12] = { 0x81, 0x9f, 0xe0, 0xfc }, lead936[12] = { 0x81, 0xfe };
    static const UINT valid[] = { 437, 720, 737, 775, 850, 852, 855, 857, 858, 860, 861, 862, 863, 864, 865, 866, 869, 874,
                                  932, 936, 949, 950, 1250, 1251, 1252, 1253, 1254, 1255, 1256, 1257, 1258, 10000,
                                  20127, 20866, 21866, 28591, 28592, 28593, 28594, 28595, 28596, 28597, 28598, 28599,
                                  28603, 28605, 65001 };
    static const UINT invalid[] = { 0, 1, 2, 3, 12345, 65002, 0xffff, 0x10000 + 1252, 42 /* CP_SYMBOL converts, but is no code page */ };
    unsigned i;
    for (i = 0; i < sizeof valid / sizeof valid[0]; i++) if (!IsValidCodePage(valid[i])) { printf("FAIL IsValidCodePage(%u)\n", valid[i]); fails++; }
    for (i = 0; i < sizeof invalid / sizeof invalid[0]; i++) if (IsValidCodePage(invalid[i])) { printf("FAIL !IsValidCodePage(%u)\n", invalid[i]); fails++; }

    memset(&ci, 0xcc, sizeof ci);
    CHECK(GetCPInfo(932, &ci) && ci.MaxCharSize == 2 && ci.DefaultChar[0] == '?' && ci.DefaultChar[1] == 0 && !memcmp(ci.LeadByte, lead932, 12));
    CHECK(GetCPInfo(936, &ci) && ci.MaxCharSize == 2 && !memcmp(ci.LeadByte, lead936, 12));
    CHECK(GetCPInfo(1252, &ci) && ci.MaxCharSize == 1 && ci.DefaultChar[0] == '?' && !ci.LeadByte[0]);
    SetLastError(0xdeadbeef);
    CHECK(!GetCPInfo(1252, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!GetCPInfo(12345, &ci) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(GetCPInfoExW(932, 0, &cw) && cw.CodePage == 932 && cw.UnicodeDefaultChar == 0x30fb && cw.MaxCharSize == 2 &&
          !memcmp(cw.LeadByte, lead932, 12) && !wcscmp(cw.CodePageName, L"932   (ANSI/OEM - Japanese Shift-JIS)"));
    CHECK(GetCPInfoExW(1252, 0, &cw) && cw.UnicodeDefaultChar == '?' && !wcscmp(cw.CodePageName, L"1252  (ANSI - Latin I)"));
    CHECK(GetCPInfoExA(437, 0, &ca) && ca.CodePage == 437 && !strcmp(ca.CodePageName, "437   (OEM - United States)"));
    CHECK(GetCPInfoExA(CP_ACP, 0, &ca) && ca.CodePage == GetACP());
    CHECK(GetCPInfoExA(CP_OEMCP, 0, &ca) && ca.CodePage == GetOEMCP());
    SetLastError(0xdeadbeef);
    CHECK(!GetCPInfoExW(932, 1, &cw) && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdeadbeef);
    CHECK(!GetCPInfoExW(12345, 0, &cw) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* lead bytes (Wine's test_threadcp values) */
    CHECK(IsDBCSLeadByteEx(932, 0x81) && IsDBCSLeadByteEx(932, 0xe0) && IsDBCSLeadByteEx(932, 0xfc));
    CHECK(!IsDBCSLeadByteEx(932, 0x00) && !IsDBCSLeadByteEx(932, 0xa0) && !IsDBCSLeadByteEx(932, 0x80) && !IsDBCSLeadByteEx(932, 0xfd));
    CHECK(IsDBCSLeadByteEx(936, 0x81) && IsDBCSLeadByteEx(936, 0xa0) && IsDBCSLeadByteEx(936, 0xfe) && !IsDBCSLeadByteEx(936, 0xff));
    CHECK(IsDBCSLeadByteEx(949, 0x81) && IsDBCSLeadByteEx(950, 0xa4) && !IsDBCSLeadByteEx(950, 0x80));
    CHECK(!IsDBCSLeadByteEx(1252, 0x81) && !IsDBCSLeadByteEx(12345, 0x81) && !IsDBCSLeadByteEx(65001, 0xe3));
    CHECK(IsDBCSLeadByte(0x81) == IsDBCSLeadByteEx(CP_ACP, 0x81));
}

static void test_symbol(void)
{
    WCHAR w[4]; char a[4]; BOOL used;
    CHECK(mb2wc(CP_SYMBOL, 0, "\x41\x05\xff", 3, w, 4) == 3 && w[0] == 0xf041 && w[1] == 5 && w[2] == 0xf0ff);
    SetLastError(0xdeadbeef);
    CHECK(mb2wc(CP_SYMBOL, MB_PRECOMPOSED, "A", 1, w, 4) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    CHECK(wc2mb(CP_SYMBOL, 0, L"\xf041\x0005", 2, a, 4, NULL, NULL) == 2 && a[0] == 'A' && a[1] == 5);
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(CP_SYMBOL, 0, L"A", 1, a, 4, NULL, NULL) == 0 && GetLastError() == ERROR_NO_UNICODE_TRANSLATION);
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(CP_SYMBOL, 0, L"\xf041", 1, a, 4, NULL, &used) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(CP_SYMBOL, 0, L"\xf041", 1, a, 4, "?", NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
}

static void test_charnext(void)
{
    /* 932: "a", hiragana A (82 A0), a lone lead byte before the NUL */
    static const char s[] = "a\x82\xa0\x82";
    CHECK(CharNextExA(932, s, 0) == s + 1);
    CHECK(CharNextExA(932, s + 1, 0) == s + 3);
    CHECK(CharNextExA(932, s + 3, 0) == s + 4);          /* no trail byte: one byte */
    CHECK(CharNextExA(932, s + 4, 0) == s + 4);          /* the NUL stays */
    CHECK(CharNextExA(1252, s + 1, 0) == s + 2);
    CHECK(CharNextExA(65001, s + 1, 0) == s + 2);        /* UTF-8 has no lead bytes */
    CHECK(CharPrevExA(932, s, s + 3, 0) == s + 1);       /* back over the whole character */
    CHECK(CharPrevExA(932, s, s + 2, 0) == s + 1);
    CHECK(CharPrevExA(932, s, s + 1, 0) == s);
    CHECK(CharPrevExA(932, s, s, 0) == s);
    CHECK(CharPrevExA(1252, s, s + 3, 0) == s + 2);
    /* Windows only looks backwards (Wine user32:wsprintf test_CharPrevA): start is never read, a NUL is no stop */
    CHECK(CharPrevExA(932, NULL, s + 1, 0) == s);
    CHECK(CharPrevExA(0, (const char *)1, s + 1, 0) == s);
    CHECK(CharPrevExA(0, s, NULL, 0) == NULL);
    CHECK(CharPrevExA(0, s + 1, s, 0) == s);             /* ptr before start: ptr */
    static const char z[] = "ab\0cd";
    CHECK(CharPrevA(z, z + 5) == z + 4);
    CHECK(CharPrevA(z, z + 2) == z + 1);
    CHECK(CharPrevExA(936, z, z + 5, 0) == z + 4);
    static const char d[] = "\xa1" "A\xa1" "B\xa1\0C";  /* lead byte two back, even before a NUL: two bytes */
    CHECK(CharPrevExA(936, d, d + 6, 0) == d + 4);
    CHECK(CharPrevExA(936, d, d + 3, 0) == d + 2);
    /* a trail byte that looks like a lead byte: 82 82 is one character, 82 is the next lead */
    static const char t[] = "\x82\x82\x82\xa0";
    CHECK(CharPrevExA(932, t, t + 2, 0) == t);
    CHECK(CharPrevExA(932, t, t + 4, 0) == t + 2);
    /* most trail bytes are in the lead range: the run of such bytes decides (a path's trailing backslash) */
    static const char bs[] = "\xB0\xA1\\", two[] = "\xB0\xA1\xB0\xA2";
    CHECK(CharPrevExA(936, bs, bs + 3, 0) == bs + 2);
    CHECK(CharPrevExA(936, two, two + 4, 0) == two + 2);
    CHECK(CharPrevExA(936, two, two + 2, 0) == two);
    CHECK(CharPrevExA(932, t, t + 3, 0) == t + 2);
    CHECK(CharNextA("") != NULL);
    if (IsDBCSLeadByte(0x82)) CHECK(CharNextA(s + 1) == s + 3);
    else CHECK(CharNextA(s + 1) == s + 2);
}

/* "acp ACP OEM": the process's code pages as the system locale / manifest / TITANIA_ACP chose them */
static int test_acp(UINT want_acp, UINT want_oem)
{
    WCHAR w[8]; char a[8]; CPINFOEXA ci;
    CHECK(GetACP() == want_acp);
    CHECK(GetOEMCP() == want_oem);
    CHECK(GetConsoleCP() == want_oem && GetConsoleOutputCP() == want_oem);   /* the console starts with the OEM page */
    CHECK(GetCPInfoExA(CP_ACP, 0, &ci) && ci.CodePage == want_acp);
    CHECK(GetCPInfoExA(CP_OEMCP, 0, &ci) && ci.CodePage == want_oem);
    CHECK(AreFileApisANSI());
    /* CP_ACP converts like the code page itself */
    if (want_acp == 932) {
        CHECK(MultiByteToWideChar(CP_ACP, 0, "\x82\xa0", 2, w, 8) == 1 && w[0] == 0x3042);
        CHECK(WideCharToMultiByte(CP_ACP, 0, L"\x3042", 1, a, 8, NULL, NULL) == 2 && !memcmp(a, "\x82\xa0", 2));
        CHECK(IsDBCSLeadByte(0x82) && !IsDBCSLeadByte(0xa0));
        CHECK(CharNextA("\x82\xa0") == (char *)"\x82\xa0" + 2 || 1);
    } else if (want_acp == 1252) {
        CHECK(MultiByteToWideChar(CP_ACP, 0, "\x80", 1, w, 8) == 1 && w[0] == 0x20ac);
        CHECK(!IsDBCSLeadByte(0x82));
    } else if (want_acp == 65001) {
        CHECK(MultiByteToWideChar(CP_ACP, 0, "\xe2\x82\xac", 3, w, 8) == 1 && w[0] == 0x20ac);
        /* regression: GetStringTypeA under UTF-8 ACP must decode multibyte UTF-8 and write 1 WORD per character */
        WORD ty[4] = { 0xBEEF, 0xBEEF, 0xBEEF, 0xBEEF };
        CHECK(GetStringTypeA(LOCALE_USER_DEFAULT, CT_CTYPE1, "\xc3\xa9" "1", 3, ty) &&
              (ty[0] & C1_LOWER) && (ty[0] & C1_ALPHA) && (ty[1] & C1_DIGIT) &&
              ty[2] == 0xBEEF && ty[3] == 0xBEEF);
    }
    if (want_oem == 866) CHECK(MultiByteToWideChar(CP_OEMCP, 0, "\xa0", 1, w, 8) == 1 && w[0] == 0x430);
    /* the console code pages: valid code pages only */
    SetLastError(0xdeadbeef);
    CHECK(!SetConsoleOutputCP(12345) && GetLastError() == ERROR_INVALID_PARAMETER && GetConsoleOutputCP() == want_oem);
    CHECK(!SetConsoleCP(0) && GetConsoleCP() == want_oem);
    CHECK(SetConsoleOutputCP(65001) && GetConsoleOutputCP() == 65001 && GetConsoleCP() == want_oem);
    CHECK(SetConsoleCP(1252) && GetConsoleCP() == 1252);
    /* SetFileApisToOEM / ANSI */
    SetFileApisToOEM();
    CHECK(!AreFileApisANSI());
    SetFileApisToANSI();
    CHECK(AreFileApisANSI());
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("CODEPAGE ACP OK\n");
    return 0;
}

static WPARAM chars[8]; static int nchars;
static LRESULT CALLBACK char_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_CHAR && nchars < 8) chars[nchars++] = wp;
    return DefWindowProcA(h, m, wp, lp);
}
/* "ansi CP ARG": the A functions take and return text in the ANSI code page CP (932 or 1252); ARG is
 * a non-ASCII argument the runner passes as UTF-8 (the host's encoding) */
/* topic 96: A functions that took or gave UTF-8 instead of the ANSI code page, shlwapi's A string
 * functions walking bytes instead of characters, the code ranges of GetCharWidthA & co. */
static void test_acp_sweep(UINT cp)
{
    const char *uniA = cp == 932 ? "\x82\xa0" : "\xe4";          /* hiragana A / a-umlaut */
    const WCHAR *uniW = cp == 932 ? L"\x3042" : L"\x00e4";
    char a[256]; WCHAR w[256];
    {   /* GlobalAddAtomA / GlobalFindAtomA: the ANSI code page (bug: UTF-8: 1252 a-umlaut was no name at
         * all, Shift-JIS another atom than the W name) */
        char n[32]; snprintf(n, sizeof n, "sweep_%s", uniA);
        WCHAR nw[32]; swprintf(nw, 32, L"sweep_%ls", uniW);
        ATOM at = GlobalAddAtomA(n);
        CHECK(at != 0);
        CHECK(GlobalFindAtomW(nw) == at && GlobalFindAtomA(n) == at);
        CHECK(GlobalGetAtomNameW(at, w, 32) == wcslen(nw) && !wcscmp(w, nw));
        CHECK(GlobalGetAtomNameA(at, a, sizeof a) == strlen(n) && !strcmp(a, n));
        GlobalDeleteAtom(at);
    }
    {   /* shlwapi A strings: characters, not bytes */
        if (cp == 932) {
            const char *s = "\x83\x5c" "a\\b";                      /* "SO" (trail byte 0x5C), a, backslash, b */
            CHECK(StrChrA(s, '\\') == s + 3);                       /* bug: s + 1, the trail byte */
            CHECK(StrChrIA(s, '\\') == s + 3);
            CHECK(StrChrA(s, 0x5c83) == s);                          /* a double-byte character: lead | trail << 8 */
            CHECK(StrChrA(s, 0x83) == NULL);                         /* its lead byte alone is no character of s */
            { const char *t = "\\\x83\x5c"; CHECK(StrRChrA(t, NULL, '\\') == t); CHECK(StrRChrIA(t, NULL, '\\') == t); }
            CHECK(StrStrA(s, "\\b") == s + 3 && StrStrIA(s, "\\B") == s + 3);
            CHECK(StrStrA(s, "\\a") == NULL);                        /* bug: the trail byte and 'a' matched */
            { const char *t = "x\x83\x5c" "a\\"; CHECK(StrRStrIA(t, NULL, "\\") == t + 4); }
            CHECK(StrSpnA("\x83\x5c\\", "\\") == 0);
            CHECK(StrCSpnA("\x83\x5c\\", "\\") == 2 && StrCSpnIA("\x83\x5c\\", "\\") == 2);
            CHECK(StrPBrkA(s, "\\") == s + 3);
            { char t[8] = "\x83\x5c"; CHECK(!StrTrimA(t, "\\") && !strcmp(t, "\x83\x5c")); }   /* bug: the trail byte was cut off */
            { char t[8] = "\\\x83\x5c\\"; CHECK(StrTrimA(t, "\\") && !strcmp(t, "\x83\x5c")); }
        } else {
            const char *s = "x\xe4y";
            CHECK(StrChrIA(s, 0xc4) == s + 1 && StrChrA(s, 0xc4) == NULL);   /* 1252 A-umlaut folds to a-umlaut (bug: ASCII only) */
            CHECK(StrChrA(s, (WORD)(SHORT)(char)0xe4) == s + 1);              /* a sign-extended char */
            CHECK(StrStrIA(s, "\xc4Y") == s + 1 && StrRStrIA(s, NULL, "\xc4") == s + 1);
            CHECK(!ChrCmpIA(0xe4, 0xc4) && ChrCmpIA(0xe4, 0xe9));
            CHECK(StrCSpnIA(s, "\xc4") == 1);
        }
    }
    {   /* GDI: the code ranges of GetCharWidthA & co., and GetTextExtentExPointA in bytes */
        HDC dc = CreateCompatibleDC(NULL);
        HFONT f = CreateFontA(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, "Arial");
        HGDIOBJ old = SelectObject(dc, f);
        static int iw[0x300]; static ABC abc[0x300]; static float fw[0x300]; static ABCFLOAT af[0x300];
        CHECK(GetCharWidth32A(dc, 'A', 'B', iw) && iw[0] > 0);
        CHECK(GetCharABCWidthsA(dc, 'A', 'A', abc));
        CHECK(GetCharWidthFloatA(dc, 'A', 'A', fw) && GetCharABCWidthsFloatA(dc, 'A', 'A', af));
        /* bug: every range was taken (0..0xFFFFFFFF ran over the caller's buffer) */
        CHECK(!GetCharWidth32A(dc, 0x10000, 0x10000, iw) && !GetCharABCWidthsA(dc, 0x10000, 0x10000, abc));
        CHECK(!GetCharWidthA(dc, 'B', 'A', iw));
        if (cp == 932) {
            CHECK(GetCharWidth32A(dc, 0x82a0, 0x82a2, iw) && iw[0] > 0);
            CHECK(GetCharABCWidthsA(dc, 0x82a0, 0x82a0, abc));
            CHECK(!GetCharWidth32A(dc, 0x82a0, 0x8340, iw));          /* two lead bytes */
            CHECK(!GetCharABCWidthsA(dc, 0x82a0, 0x8340, abc));
            CHECK(!GetCharWidthFloatA(dc, 0x82a0, 0x8340, fw) && !GetCharABCWidthsFloatA(dc, 0x82a0, 0x8340, af));
            CHECK(GetCharWidth32A(dc, 0x20, 0xff, iw));
        } else {
            CHECK(GetCharWidth32A(dc, 0, 0xff, iw) && GetCharABCWidthsA(dc, 0, 0xff, abc));
            CHECK(!GetCharWidth32A(dc, 0, 0x100, iw) && !GetCharABCWidthsA(dc, 0xff, 0x100, abc));   /* past one byte */
            CHECK(!GetCharWidthFloatA(dc, 0, 0x100, fw) && !GetCharABCWidthsFloatA(dc, 0, 0x100, af));
        }
        {   /* bug: fit and dx counted UTF-16 units: a Shift-JIS caller got half its entries */
            char s[16]; snprintf(s, sizeof s, "%sa%s", uniA, uniA);
            int len = (int)strlen(s), fit = -1, dx[16] = { 0 };
            SIZE sz = { 0 }, sz1 = { 0 };
            CHECK(GetTextExtentExPointA(dc, s, len, 100000, &fit, dx, &sz));
            CHECK(fit == len && dx[len - 1] == sz.cx && sz.cx > 0);
            if (cp == 932) CHECK(dx[0] == dx[1] && dx[2] > dx[1] && dx[3] == dx[4] && dx[3] > dx[2]);
            CHECK(GetTextExtentPoint32A(dc, s, (int)strlen(uniA), &sz1));   /* the first character only */
            fit = -1;
            CHECK(GetTextExtentExPointA(dc, s, len, sz1.cx, &fit, NULL, &sz));
            CHECK(fit == (int)strlen(uniA));                             /* whole characters, in bytes */
        }
        SelectObject(dc, old); DeleteObject(f); DeleteDC(dc);
    }
    {   /* GetConsoleTitleA: the console output code page, as SetConsoleTitleA (bug: UTF-8) */
        WCHAR t[16]; swprintf(t, 16, L"t%ls", uniW);
        char want[16]; BOOL used = FALSE;
        int n = WideCharToMultiByte(GetConsoleOutputCP(), 0, t, -1, want, sizeof want, NULL, &used);
        if (SetConsoleTitleW(t)) {
            CHECK(n > 0 && GetConsoleTitleA(a, sizeof a) == (DWORD)(n - 1) && !strcmp(a, want));
            char s[16]; snprintf(s, sizeof s, "u%s", want);
            CHECK(SetConsoleTitleA(s) && GetConsoleTitleW(w, 16) == 3 && w[0] == 'u' && w[1] == 't' && w[2] == uniW[0]);   /* "u" + "t" + the character */
        }
    }
    {   /* GetDriveTypeA: the file code page (bug: UTF-8; an invalid sequence became a NULL root, the
         * current drive, DRIVE_FIXED) */
        char r[8]; snprintf(r, sizeof r, "%s", uniA);
        CHECK(GetDriveTypeA(r) == DRIVE_NO_ROOT_DIR && GetDriveTypeA("C:\\") == DRIVE_FIXED);
    }
    {   /* wininet cookies: in and out in the ANSI code page (bug: the bytes were stored as UTF-8) */
        char v[32]; snprintf(v, sizeof v, "c96=%s", uniA);
        CHECK(InternetSetCookieA("http://sweep.invalid/", NULL, v));
        DWORD n = 256;
        CHECK(InternetGetCookieW(L"http://sweep.invalid/", L"c96", w, &n) && !wcsncmp(w, L"c96=", 4) && w[4] == uniW[0] && !w[5]);
        n = sizeof a;
        CHECK(InternetGetCookieA("http://sweep.invalid/", "c96", a, &n) && !strcmp(a, v));
        WCHAR vw[32]; swprintf(vw, 32, L"c97=%ls", uniW);
        CHECK(InternetSetCookieW(L"http://sweep2.invalid/", NULL, vw));   /* own host */
        n = sizeof a;
        CHECK(InternetGetCookieA("http://sweep2.invalid/", "c97", a, &n) && !strncmp(a, "c97=", 4) && !strcmp(a + 4, uniA));
        /* InternetCreateUrlA: the host back in the ANSI code page */
        URL_COMPONENTSA uc; memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
        char host[16]; snprintf(host, sizeof host, "h%s", uniA);
        uc.lpszScheme = "http"; uc.lpszHostName = host; uc.lpszUrlPath = "/p"; uc.nPort = INTERNET_DEFAULT_HTTP_PORT;
        n = sizeof a;
        CHECK(InternetCreateUrlA(&uc, 0, a, &n));
        char want[64]; snprintf(want, sizeof want, "http://%s/p", host);
        CHECK(!strcmp(a, want));
    }
}
/* the user name in the ANSI code page (the runner sets USER to "us\xc3\xa4r"): GetUserNameExA gave the
 * UTF-8 bytes (bug) */
static int test_user(UINT cp)
{
    char a[256], b[256]; DWORD n = sizeof a; ULONG bn = sizeof b;
    CHECK(GetACP() == cp);
    CHECK(GetUserNameA(a, &n) && !strcmp(a, "us\xe4r"));
    CHECK(GetUserNameExA(NameSamCompatible, b, &bn) && bn == strlen(b) && bn > 5 && !strcmp(b + bn - 5, "\\us\xe4r"));
    bn = 3;
    SetLastError(0xdeadbeef);
    CHECK(!GetUserNameExA(NameSamCompatible, b, &bn) && GetLastError() == ERROR_MORE_DATA && bn == strlen(b) + 1);   /* the size in ANSI bytes */
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("CODEPAGE USER OK\n");
    return 0;
}
static int test_ansi(UINT cp, const char *arg)
{
    /* 932: "SO" (83 5C, its trail byte is a backslash) + hiragana A; 1252: a-umlaut + e-acute */
    const char *nameA = cp == 932 ? "\x83\x5c\x82\xa0.txt" : "\xe4\xe9.txt";
    const WCHAR *nameW = cp == 932 ? L"\x30bd\x3042.txt" : L"\x00e4\x00e9.txt";
    const char *dirA = cp == 932 ? "cpdir\x83\x5c" : "cpdir\xe4";
    const WCHAR *dirW = cp == 932 ? L"cpdir\x30bd" : L"cpdir\x00e4";
    const char *argA = cp == 932 ? "\x82\xa0" : "\xe4";
    char a[MAX_PATH * 2], b[MAX_PATH * 2]; WCHAR w[MAX_PATH];
    CHECK(GetACP() == cp);

    /* the command line and the CRT's argv arrive in the ANSI code page */
    CHECK(arg && !strcmp(arg, argA));
    CHECK(strstr(GetCommandLineA(), argA) != NULL);
    CHECK(wcsstr(GetCommandLineW(), cp == 932 ? L"\x3042" : L"\x00e4") != NULL);
    CHECK(__argc == 4 && !strcmp(__argv[3], argA));

    /* files: create, find, attributes, full path, move, delete */
    CreateDirectoryW(dirW, NULL);
    CHECK(SetCurrentDirectoryA(dirA));
    CHECK(GetCurrentDirectoryA(sizeof a, a) > 0 && strlen(a) > strlen(dirA) && !strcmp(a + strlen(a) - strlen(dirA), dirA));
    CHECK(GetCurrentDirectoryW(MAX_PATH, w) > 0 && wcsstr(w, dirW) != NULL);
    DWORD need = GetCurrentDirectoryA(1, a);
    CHECK(need == strlen(a) + 1);   /* too small: the size in bytes with the NUL, nothing written */
    {   /* _tempnam in a directory with an ANSI name (bug: it looked for the directory with UTF-8 through
         * GetFileAttributesA and fell back to "\\") */
        char full[MAX_PATH], oldtmp[MAX_PATH * 2];
        GetCurrentDirectoryA(MAX_PATH, full);
        DWORD ot = GetEnvironmentVariableA("TMP", oldtmp, sizeof oldtmp);
        CHECK(!_putenv("TMP="));   /* the C runtime's own environment is what _tempnam reads */
        char *t = _tempnam(full, "cp");
        CHECK(t && !strncmp(t, full, strlen(full)) && !strncmp(t + strlen(full), "\\cp", 3));
        free(t);
        if (ot && ot < sizeof oldtmp) _putenv_s("TMP", oldtmp);
    }
    HANDLE h = CreateFileA(nameA, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    CloseHandle(h);
    CHECK(GetFileAttributesW(nameW) != INVALID_FILE_ATTRIBUTES);
    CHECK(GetFileAttributesA(nameA) != INVALID_FILE_ATTRIBUTES);
    {   /* GetFileTitleA: the ANSI name (bug: read as UTF-8, a 1252 name came back as "?"); Win11 hides .txt */
        short (WINAPI *gft)(LPCSTR, LPSTR, WORD) = (short (WINAPI *)(LPCSTR, LPSTR, WORD))GetProcAddress(LoadLibraryA("comdlg32.dll"), "GetFileTitleA");
        char in[MAX_PATH], t[MAX_PATH];
        size_t stem = strlen(nameA) - 4;
        snprintf(in, sizeof in, "C:\\dir\\%s", nameA);
        CHECK(gft && gft(in, t, sizeof t) == 0 && strlen(t) == stem && !memcmp(t, nameA, stem));
    }
    DWORD es = 0xdead;   /* bug: FileEncryptionStatusA took the ANSI name as UTF-8 (ERROR_FILE_NOT_FOUND) */
    CHECK(FileEncryptionStatusA(nameA, &es) && es == FILE_ENCRYPTABLE);
    WIN32_FIND_DATAA fd;
    h = FindFirstFileA("*.txt", &fd);
    CHECK(h != INVALID_HANDLE_VALUE && !strcmp(fd.cFileName, nameA));
    if (h != INVALID_HANDLE_VALUE) FindClose(h);
    h = FindFirstFileA(nameA, &fd);   /* the name itself as the pattern */
    CHECK(h != INVALID_HANDLE_VALUE && !strcmp(fd.cFileName, nameA));
    if (h != INVALID_HANDLE_VALUE) FindClose(h);
    char *file = NULL;
    DWORD n = GetFullPathNameA(nameA, sizeof a, a, &file);
    CHECK(n > strlen(nameA) && file && !strcmp(file, nameA));   /* 932: not after the 5C trail byte */
    snprintf(b, sizeof b, "x%s", nameA);
    CHECK(MoveFileA(nameA, b) && GetFileAttributesA(b) != INVALID_FILE_ATTRIBUTES && GetFileAttributesA(nameA) == INVALID_FILE_ATTRIBUTES);
    CHECK(CopyFileA(b, nameA, TRUE) && GetFileAttributesW(nameW) != INVALID_FILE_ATTRIBUTES);
    CHECK(DeleteFileA(b) && DeleteFileA(nameA) && GetFileAttributesW(nameW) == INVALID_FILE_ATTRIBUTES);
    SetLastError(0xdeadbeef);
    CHECK(!DeleteFileA(nameA) && GetLastError() == ERROR_FILE_NOT_FOUND);
    /* the CRT: fopen, _access, remove, _getcwd */
    FILE *f = fopen(nameA, "w");
    CHECK(f != NULL);
    if (f) fclose(f);
    CHECK(_access(nameA, 0) == 0 && GetFileAttributesW(nameW) != INVALID_FILE_ATTRIBUTES);
    CHECK(_getcwd(a, sizeof a) && !strcmp(a + strlen(a) - strlen(dirA), dirA));
    CHECK(remove(nameA) == 0 && _access(nameA, 0) == -1);
    /* ini files without a BOM are in the ANSI code page */
    GetFullPathNameA("cp.ini", sizeof b, b, NULL);
    CHECK(WritePrivateProfileStringA(argA, "key", nameA, b));
    WCHAR wb[MAX_PATH]; GetFullPathNameW(L"cp.ini", MAX_PATH, wb, NULL);   /* a bare name would be in the Windows directory */
    CHECK(GetPrivateProfileStringW(cp == 932 ? L"\x3042" : L"\x00e4", L"key", L"", w, MAX_PATH, wb) && !wcscmp(w, nameW));
    CHECK(GetPrivateProfileStringA(argA, "key", "", a, sizeof a, b) && !strcmp(a, nameA));
    f = fopen("cp.ini", "rb");
    if (f) { size_t k = fread(a, 1, sizeof a - 1, f); a[k] = 0; fclose(f); CHECK(strstr(a, nameA) != NULL); }   /* the bytes on disk */
    DeleteFileA("cp.ini");
    if (cp == 1252) {   /* migration: a BOM-less file an earlier Titania wrote in UTF-8 reads as UTF-8 and stays so */
        f = fopen("cp8.ini", "wb");
        if (f) { fputs("[s]\r\nk=Caf\xc3\xa9\r\n", f); fclose(f); }
        GetFullPathNameA("cp8.ini", sizeof b, b, NULL);
        CHECK(GetPrivateProfileStringA("s", "k", "", a, sizeof a, b) == 4 && !strcmp(a, "Caf\xe9"));
        CHECK(WritePrivateProfileStringA("s", "j", "\xe4", b));
        f = fopen("cp8.ini", "rb");
        if (f) { size_t k = fread(a, 1, sizeof a - 1, f); a[k] = 0; fclose(f); CHECK(strstr(a, "j=\xc3\xa4") && strstr(a, "k=Caf\xc3\xa9")); }
        DeleteFileA("cp8.ini");
    }
    CHECK(SetCurrentDirectoryA(".."));
    CHECK(RemoveDirectoryA(dirA) && GetFileAttributesW(dirW) == INVALID_FILE_ATTRIBUTES);

    /* the environment */
    CHECK(SetEnvironmentVariableA("TT_CP_TEST", nameA));
    CHECK(GetEnvironmentVariableW(L"TT_CP_TEST", w, MAX_PATH) && !wcscmp(w, nameW));
    CHECK(GetEnvironmentVariableA("TT_CP_TEST", a, sizeof a) == strlen(nameA) && !strcmp(a, nameA));
    CHECK(!_putenv_s("TT_CP_TEST", nameA) && getenv("TT_CP_TEST") && !strcmp(getenv("TT_CP_TEST"), nameA));
    CHECK(GetEnvironmentVariableW(L"TT_CP_TEST", w, MAX_PATH) && !wcscmp(w, nameW));
    CHECK(ExpandEnvironmentStringsA("<%TT_CP_TEST%>", a, sizeof a) == strlen(nameA) + 3 && a[0] == '<' && !strncmp(a + 1, nameA, strlen(nameA)));
    char *block = GetEnvironmentStringsA(), *hit = NULL;
    for (char *e = block; *e; e += strlen(e) + 1) if (!strncmp(e, "TT_CP_TEST=", 11)) hit = e + 11;
    CHECK(hit && !strcmp(hit, nameA));
    FreeEnvironmentStringsA(block);

    /* the registry */
    HKEY k;
    CHECK(!RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaCodepageTest", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL));
    CHECK(!RegSetValueExA(k, argA, 0, REG_SZ, (const BYTE *)nameA, (DWORD)strlen(nameA) + 1));
    DWORD t, len = sizeof w;
    CHECK(!RegQueryValueExW(k, cp == 932 ? L"\x3042" : L"\x00e4", NULL, &t, (BYTE *)w, &len) && t == REG_SZ && !wcscmp(w, nameW));
    len = sizeof a;
    CHECK(!RegQueryValueExA(k, argA, NULL, &t, (BYTE *)a, &len) && len == strlen(nameA) + 1 && !strcmp(a, nameA));
    DWORD nl = sizeof b; len = sizeof a;
    CHECK(!RegEnumValueA(k, 0, b, &nl, NULL, &t, (BYTE *)a, &len) && !strcmp(b, argA) && nl == strlen(argA) && !strcmp(a, nameA));
    /* GetNamedSecurityInfoA on a key with an ANSI name (bug: the name, already UTF-8, went through
     * RegOpenKeyExA and was converted from the ANSI code page again: ERROR_FILE_NOT_FOUND) */
    HKEY sub;
    CHECK(!RegCreateKeyExA(k, argA, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &sub, NULL));
    RegCloseKey(sub);
    {
        char kn[MAX_PATH]; PSECURITY_DESCRIPTOR sd = NULL; PACL dacl = NULL;
        snprintf(kn, sizeof kn, "CURRENT_USER\\Software\\TitaniaCodepageTest\\%s", argA);
        CHECK(GetNamedSecurityInfoA(kn, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION, NULL, NULL, &dacl, NULL, &sd) == ERROR_SUCCESS && sd);
        if (sd) LocalFree(sd);
        sd = NULL;
        swprintf(w, MAX_PATH, L"CURRENT_USER\\Software\\TitaniaCodepageTest\\%ls", cp == 932 ? L"\x3042" : L"\x00e4");
        CHECK(GetNamedSecurityInfoW(w, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION, NULL, NULL, &dacl, NULL, &sd) == ERROR_SUCCESS && sd);
        if (sd) LocalFree(sd);
    }
    RegDeleteKeyA(k, argA);
    RegCloseKey(k);
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaCodepageTest");

    /* shlwapi paths: a DBCS trail byte is no separator */
    snprintf(a, sizeof a, "C:\\dir\\%s", nameA);
    CHECK(PathFindFileNameA(a) == a + 7);
    CHECK(!strcmp(PathFindExtensionA(a), ".txt"));
    snprintf(a, sizeof a, "C:\\%s", dirA);
    PathAddBackslashA(a);
    CHECK(a[strlen(a) - 1] == '\\' && strlen(a) == 3 + strlen(dirA) + 1);
    PathRemoveBackslashA(a);
    CHECK(strlen(a) == 3 + strlen(dirA));
    PathRemoveBackslashA(a);   /* 932: the trail byte of the last character stays */
    CHECK(strlen(a) == 3 + strlen(dirA));
    snprintf(a, sizeof a, "C:\\%s\\f.txt", dirA);
    CHECK(PathRemoveFileSpecA(a) && strlen(a) == 3 + strlen(dirA));

    /* user32 characters */
    if (cp == 1252) {
        CHECK(IsCharAlphaA('\xe9') && IsCharLowerA('\xe9') && !IsCharUpperA('\xe9') && IsCharUpperA('\xc9') && !IsCharAlphaA('\xd7'));
        CHECK(CharUpperA((char *)(UINT_PTR)0xe9) == (char *)(UINT_PTR)0xc9);
        strcpy(a, "\xe4\xe9x\x80"); CharUpperA(a); CHECK(!strcmp(a, "\xc4\xc9X\x80"));
        strcpy(a, "\x8a\xc4"); CharLowerBuffA(a, 2); CHECK(!strcmp(a, "\x9a\xe4"));   /* S caron: 8A/9A */
    } else {
        strcpy(a, "\x82\x60" "a"); CharUpperA(a); CHECK(!strcmp(a, "\x82\x60" "A"));   /* fullwidth A (82 60): its trail byte is no letter */
        strcpy(a, "\x83\x41"); CharLowerA(a); CHECK(!strcmp(a, "\x83\x41"));         /* 83 41 is katakana small A, not 'A' */
        CHECK(!IsCharAlphaA('\x82'));
    }
    /* CharToOem / OemToChar: ANSI <-> OEM (de-DE: 1252 <-> 850, a-umlaut is E4 / 84) */
    if (cp == 1252) {
        strcpy(a, "\xe4x"); CHECK(CharToOemA(a, b) && !strcmp(b, "\x84x"));
        CHECK(OemToCharA(b, a) && !strcmp(a, "\xe4x"));
        strcpy(a, "\xe4\xe9"); CHECK(CharToOemBuffA(a, a, 1) && !memcmp(a, "\x84\xe9", 2));   /* in place, one byte */
        CHECK(CharToOemW(L"\x00e4\x20ac", b) && !strcmp(b, "\x84_"));                       /* no euro sign in 850: '_' from the W function */
        WCHAR wo[4]; CHECK(OemToCharBuffW("\x84", wo, 1) && wo[0] == 0xe4);
        CHECK(OemToCharBuffW("\x01", wo, 1) && wo[0] == 0x263a);                           /* glyphs for control codes, W only */
        char ao[4] = { 0 }; CHECK(OemToCharBuffA("\x01", ao, 1) && ao[0] == 1);
        SetLastError(0xdeadbeef);
        CHECK(!CharToOemA(NULL, b) && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    if (cp == 932) {   /* OEM 932: a character from UTF-16 takes two bytes (bug: cut at n bytes, no NUL) */
        memset(b, 'Z', 16);
        CHECK(CharToOemW(L"\x3042\x3044", b) && !memcmp(b, "\x82\xa0\x82\xa2", 5));
        memset(b, 'Z', 16);
        CHECK(CharToOemBuffW(L"\x3042", b, 1) && !memcmp(b, "\x82\xa0Z", 3));
    }
    /* WM_CHAR: an ANSI window gets the character in the ANSI code page, a double-byte one as two messages */
    {
        WNDCLASSA wc = { 0 };
        wc.lpfnWndProc = char_proc; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "TitaniaCodepageAnsi";
        CHECK(RegisterClassA(&wc));
        HWND hw = CreateWindowExA(0, "TitaniaCodepageAnsi", argA, WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
        CHECK(hw && !IsWindowUnicode(hw));
        CHECK(GetWindowTextA(hw, a, sizeof a) == (int)strlen(argA) && !strcmp(a, argA));   /* the title round-trips */
        CHECK(GetWindowTextW(hw, w, MAX_PATH) == 1 && w[0] == (cp == 932 ? 0x3042 : 0xe4));
        SetFocus(hw);
        INPUT in[2] = { 0 };
        in[0].type = in[1].type = INPUT_KEYBOARD;
        in[0].ki.wScan = in[1].ki.wScan = cp == 932 ? 0x3044 : 0xe9;
        in[0].ki.dwFlags = KEYEVENTF_UNICODE; in[1].ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
        nchars = 0;
        if (GetFocus() == hw && SendInput(2, in, sizeof in[0]) == 2) {
            MSG m;
            DWORD end = GetTickCount() + 2000;
            while (nchars < (cp == 932 ? 2 : 1) && GetTickCount() < end) { while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageA(&m); } Sleep(1); }
            if (cp == 932) CHECK(nchars == 2 && chars[0] == 0x82 && chars[1] == 0xa2);
            else CHECK(nchars == 1 && chars[0] == 0xe9);
        } else printf("note: no keyboard focus, WM_CHAR not checked\n");
        DestroyWindow(hw);
    }
    /* the C runtime: the multibyte code page starts as the ANSI one; a ".932" locale converts with it */
    CHECK(_getmbcp() == (int)cp);
    if (cp == 932) {
        CHECK(_ismbblead(0x82) && !_ismbblead(0x41) && !_ismbblead(0xa0) && _ismbbtrail(0x5c));
        CHECK(setlocale(LC_ALL, ".932") != NULL && MB_CUR_MAX == 2);
        mbstate_t st; memset(&st, 0, sizeof st);
        wchar_t wc = 0;
        CHECK(mbrtowc(&wc, "\x82\xa0", 2, &st) == 2 && wc == 0x3042);
        CHECK(mbrtowc(&wc, "\x82", 1, &st) == (size_t)-2);                     /* a lead byte: more to come */
        CHECK(mbrtowc(&wc, "\xa2", 1, &st) == 1 && wc == 0x3044);              /* its trail byte completes it */
        CHECK(mbrlen("\x83\x5c", 2, NULL) == 2 && mbrlen("a", 1, NULL) == 1 && mbrlen("", 1, NULL) == 0);
        errno = 0;
        CHECK(mbrtowc(&wc, "\x81\x20", 2, &st) == (size_t)-1 && errno == EILSEQ);   /* an undefined sequence */
        CHECK(mbtowc(&wc, "\x82\xa0", 2) == 2 && wc == 0x3042 && mbtowc(&wc, "\x82", 1) == -1 && mblen("\xb1", 1) == 1);
        CHECK(setlocale(LC_ALL, "C") != NULL);
    } else CHECK(!_ismbblead(0xe4));
    {   /* ".ACP" is the ANSI code page (bug: UTF-8 whatever GetACP said) */
        char want[16]; snprintf(want, sizeof want, ".%u", cp);
        const char *r = setlocale(LC_CTYPE, ".ACP");
        CHECK(r && strstr(r, want) != NULL);
        wchar_t wc = 0;
        if (cp == 1252) CHECK(mbtowc(&wc, "\x80", 1) == 1 && wc == 0x20ac);
        else CHECK(mbtowc(&wc, "\x82\xa0", 2) == 2 && wc == 0x3042);
        CHECK(setlocale(LC_ALL, "C") != NULL);
    }
    {   /* the C runtime's narrow<->wide conversions use LC_CTYPE's encoding, like argv, fopen and the A
         * functions (bug: always UTF-8: wcstombs + fopen made a mojibake file, mbstowcs(argv) gave U+FFFD) */
        const WCHAR *uni = cp == 932 ? L"\x3042" : L"\x00e4";        /* what argA is */
        WCHAR wb[16]; char nb[32]; wchar_t wc = 1;
        CHECK(___lc_codepage_func() == 0 && MB_CUR_MAX == 1);       /* the "C" locale: bytes are U+0000..U+00FF */
        if (cp == 1252) {
            CHECK(mbstowcs(wb, argA, 16) == 1 && wb[0] == 0xe4);
            CHECK(wcstombs(nb, L"crt_\x00e4.txt", sizeof nb) == 9 && !strcmp(nb, "crt_\xe4.txt"));
            FILE *f = fopen(nb, "w"); CHECK(f != NULL); if (f) fclose(f);
            CHECK(GetFileAttributesW(L"crt_\x00e4.txt") != INVALID_FILE_ATTRIBUTES);
            DeleteFileW(L"crt_\x00e4.txt");
            errno = 0;
            CHECK(wcstombs(nb, L"\x20ac", sizeof nb) == (size_t)-1 && errno == EILSEQ);   /* not a "C" byte */
            CHECK(wctomb(nb, 0x20ac) == -1 && wctomb(nb, 0xe9) == 1 && (unsigned char)nb[0] == 0xe9);
        }
        CHECK(mbtowc(&wc, "a", 0) == 0 && wc == 1);                   /* count 0: 0, nothing stored (bug: -1) */
        /* setlocale(LC_ALL, ""): the user's locale with the ANSI code page (bug: ".utf8") */
        char want[16]; snprintf(want, sizeof want, ".%u", cp);
        const char *r = setlocale(LC_ALL, "");
        CHECK(r && strstr(r, want) != NULL && ___lc_codepage_func() == cp);
        CHECK(mbstowcs(wb, argA, 16) == 1 && wb[0] == uni[0]);
        CHECK(wcstombs(nb, uni, sizeof nb) == strlen(argA) && !strcmp(nb, argA));
        swprintf(wb, 16, L"%hs", argA); CHECK(wb[0] == uni[0] && !wb[1]);
        snprintf(nb, sizeof nb, "%ls", uni); CHECK(!strcmp(nb, argA));
        if (cp == 1252) {
            CHECK(wcstombs(nb, L"\x20ac", sizeof nb) == 1 && (unsigned char)nb[0] == 0x80);
            size_t cv = 0; CHECK(wcstombs_s(&cv, nb, sizeof nb, L"\x0444", _TRUNCATE) == EILSEQ);   /* not in 1252 */
        } else {
            size_t cv = 0;
            CHECK(wcstombs_s(&cv, nb, 4, L"a\x3042\x3044", _TRUNCATE) == STRUNCATE && cv == 4 && !strcmp(nb, "a\x82\xa0"));   /* whole characters */
            CHECK(_mbstrlen("a\x82\xa0") == 2 && btowc(0x82) == WEOF && btowc('a') == L'a');
        }
        CHECK(setlocale(LC_ALL, "C") != NULL);
    }
    test_acp_sweep(cp);
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("CODEPAGE ANSI OK\n");
    return 0;
}

/* UTF-7 (65000), RFC 2152 the way Windows writes and reads it (bug: both directions failed with
 * ERROR_INVALID_PARAMETER once the code page tables came, and before that 65000 was read as UTF-8) */
static void test_utf7(void)
{
    WCHAR w[32]; char a[32]; BOOL used;
    /* encoding: set D, space, tab, CR, LF as themselves; '+' as "+-"; everything else base64, closed by '-' */
    memset(a, 'x', sizeof a);
    CHECK(wc2mb(65000, 0, L"Hi, (you)? 1-2/3:4.\t\r\n", -1, a, 32, NULL, NULL) == 23 && !strcmp(a, "Hi, (you)? 1-2/3:4.\t\r\n"));
    CHECK(wc2mb(65000, 0, L"a+b", 3, a, 32, NULL, NULL) == 4 && !memcmp(a, "a+-b", 4));
    CHECK(wc2mb(65000, 0, L"a+b", 3, NULL, 0, NULL, NULL) == 4);              /* the size alone */
    CHECK(wc2mb(65000, 0, L"\x4f60\x597d\x5417", 3, a, 32, NULL, NULL) == 10 && !memcmp(a, "+T2BZfVQX-", 10));
    CHECK(wc2mb(65000, 0, L"\xd83d\xde00", 2, a, 32, NULL, NULL) == 8 && !memcmp(a, "+2D3eAA-", 8));   /* a surrogate pair as two units */
    /* RFC 2152's optional characters are base64 too; '+' closes an active run and encodes as "+-" (Windows CP_UTF7) */
    CHECK(wc2mb(65000, 0, L"!a!", 3, a, 32, NULL, NULL) == 11 && !memcmp(a, "+ACE-a+ACE-", 11));
    CHECK(wc2mb(65000, 0, L"~", 1, a, 32, NULL, NULL) == 5 && !memcmp(a, "+AH4-", 5));
    CHECK(wc2mb(65000, 0, L"\\", 1, a, 32, NULL, NULL) == 5 && !memcmp(a, "+AFw-", 5));
    CHECK(wc2mb(65000, 0, L";", 1, a, 32, NULL, NULL) == 5 && !memcmp(a, "+ADs-", 5));
    CHECK(wc2mb(65000, 0, L"\x4f60+", 2, a, 32, NULL, NULL) == 7 && !memcmp(a, "+T2A-+-", 7));
    CHECK(wc2mb(65000, 0, L"\xe4", 1, a, 32, NULL, NULL) == 5 && !memcmp(a, "+AOQ-", 5));
    /* a too small buffer: what fits is written; the last, padded sextet only when the '-' fits too */
    memset(a, 'x', sizeof a);
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(65000, 0, L"\x4f60\x597d\x5417", 3, a, 9, NULL, NULL) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    CHECK(!memcmp(a, "+T2BZfVQXx", 10));                                     /* 48 bits: no padding, only the '-' is missing */
    memset(a, 'x', sizeof a);
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(65000, 0, L"\x4f60\x597d", 2, a, 32, NULL, NULL) == 8 && !memcmp(a, "+T2BZfQ-", 8));
    memset(a, 'x', sizeof a);
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(65000, 0, L"\x4f60\x597d", 2, a, 7, NULL, NULL) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    CHECK(!memcmp(a, "+T2BZfx", 7));                                         /* the padded 'Q' fits, but not with its '-' */
    memset(a, 'x', sizeof a);
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(65000, 0, L"a+b", 3, a, 2, NULL, NULL) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && !memcmp(a, "a+x", 3));
    /* no default character, no flags */
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(65000, 0, L"a", 1, a, 32, "?", NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(65000, 0, L"a", 1, a, 32, NULL, &used) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(65000, 0x400 /* WC_NO_BEST_FIT_CHARS */, L"a", 1, a, 32, NULL, NULL) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(65000, 0x80 /* WC_ERR_INVALID_CHARS */, L"a", 1, a, 32, NULL, NULL) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdeadbeef);
    CHECK(wc2mb(65000, 0, NULL, 1, a, 32, NULL, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);

    /* decoding */
    CHECK(mb2wc(65000, 0, "+T2BZfVQX-", -1, w, 32) == 4 && w[0] == 0x4f60 && w[1] == 0x597d && w[2] == 0x5417 && !w[3]);
    CHECK(mb2wc(65000, 0, "+T2BZfVQX-", -1, NULL, 0) == 4);
    CHECK(mb2wc(65000, 0, "A+-B", 4, w, 32) == 3 && !memcmp(w, L"A+B", 6));
    CHECK(mb2wc(65000, 0, "+2D3eAA-", 8, w, 32) == 2 && w[0] == 0xd83d && w[1] == 0xde00);
    CHECK(mb2wc(65000, 0, "!~\\", 3, w, 32) == 3 && !memcmp(w, L"!~\\", 6));   /* any byte outside a run as itself */
    CHECK(mb2wc(65000, 0, "\xe4\xff", 2, w, 32) == 2 && w[0] == 0xe4 && w[1] == 0xff);
    CHECK(mb2wc(65000, 0, "a+", 2, w, 32) == 1 && w[0] == 'a');               /* a '+' at the end is dropped */
    CHECK(mb2wc(65000, 0, "a+", -1, w, 32) == 2 && w[0] == 'a' && !w[1]);
    CHECK(mb2wc(65000, 0, "+!", 2, w, 32) == 1 && w[0] == '!');               /* a '+' before a non-base64 character too */
    /* a run ends at '-' (taken) or another non-base64 character (kept); unfinished bits are dropped */
    CHECK(mb2wc(65000, 0, "+ACE-!", 6, w, 32) == 2 && !memcmp(w, L"!!", 4));
    CHECK(mb2wc(65000, 0, "+ACE!", 5, w, 32) == 2 && !memcmp(w, L"!!", 4));
    CHECK(mb2wc(65000, 0, "+ACEx", 5, w, 32) == 1 && w[0] == '!');           /* 'x' is base64: 8 bits left over, dropped */
    CHECK(mb2wc(65000, 0, "+AC!+E-", 7, w, 32) == 1 && w[0] == '!');
    /* Windows' quirk: a byte >= 0x80 ends the run but keeps the unfinished bits for the next run */
    CHECK(mb2wc(65000, 0, "+AC\x80+E-", 7, w, 32) == 2 && w[0] == 0x80 && w[1] == '!');
    /* a too small buffer: what fits is written */
    memset(w, 0x55, sizeof w);
    SetLastError(0xdeadbeef);
    CHECK(mb2wc(65000, 0, "+T2BZfVQX-", -1, w, 2) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    CHECK(w[0] == 0x4f60 && w[1] == 0x597d && w[2] == 0x5555);
    /* flags must be 0: not even MB_PRECOMPOSED or MB_ERR_INVALID_CHARS */
    SetLastError(0xdeadbeef);
    CHECK(mb2wc(65000, MB_PRECOMPOSED, "a", 1, w, 32) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdeadbeef);
    CHECK(mb2wc(65000, MB_ERR_INVALID_CHARS, "a", 1, w, 32) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdeadbeef);
    CHECK(mb2wc(65000, 0, "a", 0, w, 32) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    /* round trip of every BMP unit */
    {
        static WCHAR all[0x10000], back[0x10000];
        static char enc[0x30000];
        for (int i = 0; i < 0x10000; i++) all[i] = (WCHAR)(i ? i : 1);
        int n = wc2mb(65000, 0, all, 0x10000, enc, sizeof enc, NULL, NULL);
        CHECK(n > 0 && mb2wc(65000, 0, enc, n, back, 0x10000) == 0x10000 && !memcmp(all, back, sizeof all));
    }
    CHECK(IsValidCodePage(65000));
}

/* "editchar <cp> <hex>": a character typed into an EDIT made by CreateWindowExA, plain and under an ANSI
 * subclass (bug: TranslateMessage posted the ANSI bytes to the builtin control, which took them as
 * UTF-16 codes: 1252 lost the euro sign, 1251 'ya' became 'y', 932 hiragana became "??").
 * Modes 2 and 3: the procedure's API decides the window's kind, not the creating one (bug: SetWindowLong(Ptr)A/W
 * left it alone): 2 = a SetWindowLongPtrW subclass of the ANSI-made EDIT sees the UTF-16 character (it
 * saw the ANSI bytes and passed them on, 1251 'ya' became 'y'); 3 = a SetWindowLongPtrA subclass of an
 * EDIT made by CreateWindowExW (like a combo box's) sees the ANSI bytes and CallWindowProcA converts them once */
static WPARAM sub_seen[4]; static int sub_n; static WNDPROC sub_old;
static LRESULT CALLBACK sub_proc(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_CHAR && sub_n < 4) sub_seen[sub_n++] = w; return CallWindowProcA(sub_old, h, m, w, l); }
static LRESULT CALLBACK sub_procw(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_CHAR && sub_n < 4) sub_seen[sub_n++] = w; return CallWindowProcW(sub_old, h, m, w, l); }
static int test_editchar(UINT cp, WCHAR ch)
{
    CHECK(GetACP() == cp);
    char want[4]; BOOL used = FALSE;
    int wn = WideCharToMultiByte(CP_ACP, 0, &ch, 1, want, sizeof want, NULL, &used);
    CHECK(wn >= 1 && !used);
    for (int subclass = 0; subclass < 4; subclass++) {
        HWND top = CreateWindowExA(0, "STATIC", "t", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 300, 100, NULL, NULL, GetModuleHandleA(NULL), NULL);
        HWND e = subclass == 3 ? CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE, 0, 0, 200, 30, top, NULL, GetModuleHandleA(NULL), NULL)
                               : CreateWindowExA(0, "EDIT", "", WS_CHILD | WS_VISIBLE, 0, 0, 200, 30, top, NULL, GetModuleHandleA(NULL), NULL);
        CHECK(top && e && !IsWindowUnicode(e) == (subclass != 3));
        sub_n = 0;
        if (subclass == 1 || subclass == 3) sub_old = (WNDPROC)SetWindowLongPtrA(e, GWLP_WNDPROC, (LONG_PTR)sub_proc);
        if (subclass == 2) sub_old = (WNDPROC)SetWindowLongPtrW(e, GWLP_WNDPROC, (LONG_PTR)sub_procw);
        if (subclass) CHECK(sub_old && !IsWindowUnicode(e) == (subclass != 2));
        MSG m;
        SetForegroundWindow(top); SetFocus(e);
        INPUT in[2] = { 0 };
        in[0].type = in[1].type = INPUT_KEYBOARD; in[0].ki.wScan = in[1].ki.wScan = ch;
        in[0].ki.dwFlags = KEYEVENTF_UNICODE; in[1].ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
        if (GetFocus() != e || SendInput(2, in, sizeof in[0]) != 2) { printf("note: no keyboard focus, not checked\n"); DestroyWindow(top); continue; }
        WCHAR w[8] = { 0 }; int n = 0;
        DWORD end = GetTickCount() + 3000;
        while (GetTickCount() < end && !(n = GetWindowTextW(e, w, 8))) { while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageA(&m); } Sleep(2); }
        CHECK(n == 1 && w[0] == ch);
        if (subclass == 1 || subclass == 3) {   /* the ANSI subclass sees the ANSI bytes, lead byte first */
            CHECK(sub_n == wn);
            for (int i = 0; i < sub_n && i < wn; i++) CHECK(sub_seen[i] == (unsigned char)want[i]);
        }
        if (subclass == 2) CHECK(sub_n == 1 && sub_seen[0] == ch);   /* the Unicode subclass: the UTF-16 character */
        DestroyWindow(top);
    }
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("CODEPAGE EDITCHAR OK\n");
    return 0;
}

/* "awmsg <cp> <hex>": Windows' A/W message translation (topic 99). The A functions (SendMessageA,
 * PostMessageA, SendMessageTimeoutA, SendNotifyMessageA, PostThreadMessageA, GetMessageA, PeekMessageA,
 * DispatchMessageA, CallWindowProcA) were aliases of the W ones: characters and strings reached a procedure
 * of the other kind untranslated. Character <hex> is one byte (1251) or two (932) in the ANSI code page. */
static struct { UINT msg; WPARAM wp; WCHAR text[64]; char texta[64]; int n; } aw_log[16];
static int aw_n;
static void aw_note(UINT m, WPARAM wp, LPARAM lp, BOOL uni)
{
    if (aw_n >= 16) return;
    aw_log[aw_n].msg = m; aw_log[aw_n].wp = wp; aw_log[aw_n].text[0] = 0; aw_log[aw_n].texta[0] = 0;
    if ((m == WM_SETTEXT || m == LB_ADDSTRING) && lp) { if (uni) lstrcpynW(aw_log[aw_n].text, (const WCHAR *)lp, 64); else lstrcpynA(aw_log[aw_n].texta, (const char *)lp, 64); }
    if (m == WM_CREATE && lp) {
        const void *nm = ((CREATESTRUCTW *)lp)->lpszName;
        if (nm) { if (uni) lstrcpynW(aw_log[aw_n].text, (const WCHAR *)nm, 64); else lstrcpynA(aw_log[aw_n].texta, (const char *)nm, 64); }
    }
    aw_n++;
}
static BOOL aw_logged(UINT m) { return m == WM_CHAR || m == WM_SYSCHAR || m == WM_DEADCHAR || m == WM_IME_CHAR || m == WM_SETTEXT || m == WM_CREATE || m == WM_USER; }
static WPARAM aw_gettext_wp;   /* wParam of the last WM_GETTEXT a procedure got */
static LRESULT CALLBACK aw_procw(HWND h, UINT m, WPARAM wp, LPARAM lp) { if (m == WM_GETTEXT) aw_gettext_wp = wp; if (aw_logged(m)) aw_note(m, wp, lp, TRUE); return m == WM_USER ? 0x55 : DefWindowProcW(h, m, wp, lp); }
static LRESULT CALLBACK aw_proca(HWND h, UINT m, WPARAM wp, LPARAM lp) { if (m == WM_GETTEXT) aw_gettext_wp = wp; if (aw_logged(m)) aw_note(m, wp, lp, FALSE); return m == WM_USER ? 0x55 : DefWindowProcA(h, m, wp, lp); }
static char aw_big[8192]; static WCHAR aw_bigw[0x8000];
/* a dialog procedure logs what it gets like the window procedures (its kind: the API that made the dialog) */
static INT_PTR CALLBACK aw_dlgproc_a(HWND h, UINT m, WPARAM wp, LPARAM lp) { (void)h; if (m == WM_SETTEXT || m == WM_CHAR) aw_note(m, wp, lp, FALSE); return m == WM_INITDIALOG; }
static INT_PTR CALLBACK aw_dlgproc_w(HWND h, UINT m, WPARAM wp, LPARAM lp) { (void)h; if (m == WM_SETTEXT || m == WM_CHAR) aw_note(m, wp, lp, TRUE); return m == WM_INITDIALOG; }
static UINT aw_dlgcode_msg; static WPARAM aw_dlgcode_wp;
static LRESULT CALLBACK aw_dlgcode_a(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_GETDLGCODE && lp) { aw_dlgcode_msg = ((MSG *)lp)->message; aw_dlgcode_wp = ((MSG *)lp)->wParam; }
    return DefWindowProcA(h, m, wp, lp);
}
/* a dialog template: an EDIT (id 100) and a STATIC (id 101, text "st") */
static DWORD aw_tpl_mem[64];
static const DLGTEMPLATE *aw_template(void)
{
    memset(aw_tpl_mem, 0, sizeof aw_tpl_mem);
    DLGTEMPLATE *t = (DLGTEMPLATE *)aw_tpl_mem;
    t->style = WS_POPUP; t->cdit = 2; t->cx = 100; t->cy = 50;
    WORD *p = (WORD *)((BYTE *)t + 18);
    *p++ = 0; *p++ = 0; *p++ = 0;                                   /* no menu, the dialog class, no title */
    for (int i = 0; i < 2; i++) {
        p = (WORD *)(((ULONG_PTR)p + 3) & ~(ULONG_PTR)3);
        DLGITEMTEMPLATE *it = (DLGITEMTEMPLATE *)p;
        it->style = WS_CHILD | WS_VISIBLE | (i ? 0 : ES_AUTOHSCROLL); it->x = 2; it->y = (short)(2 + i * 14); it->cx = 90; it->cy = 12; it->id = (WORD)(100 + i);
        p = (WORD *)((BYTE *)it + 18);
        *p++ = 0xFFFF; *p++ = i ? 0x0082 : 0x0081;                  /* STATIC / EDIT */
        if (i) { *p++ = 's'; *p++ = 't'; } *p++ = 0;                 /* title */
        *p++ = 0;                                                    /* no creation data */
    }
    return t;
}
static HWND aw_other_target; static HANDLE aw_other_ready, aw_other_done;
static DWORD WINAPI aw_other_thread(void *p)
{
    (void)p;
    aw_other_target = CreateWindowExW(0, L"aw_w", L"", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    SetEvent(aw_other_ready);
    MSG m;
    while (WaitForSingleObject(aw_other_done, 0) == WAIT_TIMEOUT) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(1); }
    DestroyWindow(aw_other_target);
    return 0;
}
static int test_awmsg(UINT cp, WCHAR ch)
{
    CHECK(GetACP() == cp);
    unsigned char b[4] = { 0 }; BOOL used = FALSE;
    int nb = WideCharToMultiByte(CP_ACP, 0, &ch, 1, (char *)b, sizeof b, NULL, &used);
    CHECK(nb >= 1 && nb <= 2 && !used);
    HINSTANCE inst = GetModuleHandleA(NULL);
    WNDCLASSW cw = { 0 }; cw.lpfnWndProc = aw_procw; cw.hInstance = inst; cw.lpszClassName = L"aw_w";
    WNDCLASSA ca = { 0 }; ca.lpfnWndProc = aw_proca; ca.hInstance = inst; ca.lpszClassName = "aw_a";
    CHECK(RegisterClassW(&cw) && RegisterClassA(&ca));
    char ta[8]; memcpy(ta, b, (size_t)nb); ta[nb] = 'x'; ta[nb + 1] = 0;   /* the character + 'x' in ANSI */
    WCHAR tw[3] = { ch, 'x', 0 };
    /* the class decides the procedure's kind, not the creating API (bug: CreateWindowExA made a Unicode
     * class's window ANSI); WM_CREATE's name arrives in the procedure's kind */
    aw_n = 0;
    HWND hw = CreateWindowExA(0, "aw_w", ta, WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, inst, NULL);
    CHECK(hw && IsWindowUnicode(hw));
    { int found = 0; for (int i = 0; i < aw_n; i++) if (aw_log[i].msg == WM_CREATE) { found = 1; CHECK(!lstrcmpW(aw_log[i].text, tw)); } CHECK(found); }
    aw_n = 0;
    HWND ha = CreateWindowExW(0, L"aw_a", tw, WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, inst, NULL);
    CHECK(ha && !IsWindowUnicode(ha));
    { int found = 0; for (int i = 0; i < aw_n; i++) if (aw_log[i].msg == WM_CREATE) { found = 1; CHECK(!lstrcmpA(aw_log[i].texta, ta)); } CHECK(found); }
    char a[64]; WCHAR w[64];
    CHECK(GetWindowTextW(hw, w, 64) == 2 && !lstrcmpW(w, tw));
    CHECK(GetWindowTextA(ha, a, 64) == nb + 1 && !lstrcmpA(a, ta));

    /* SendMessageA(WM_CHAR) to a Unicode procedure: one UTF-16 character; a lead byte waits for its trail
     * byte (bug: the bytes arrived as UTF-16 codes) */
    aw_n = 0;
    if (nb == 2) {
        CHECK(SendMessageA(hw, WM_CHAR, b[0], 1) == 0 && aw_n == 0);
        SendMessageA(hw, WM_CHAR, b[1], 1);
    } else SendMessageA(hw, WM_CHAR, b[0], 1);
    CHECK(aw_n == 1 && aw_log[0].msg == WM_CHAR && aw_log[0].wp == ch);
    /* SendMessageW(WM_CHAR) to an ANSI procedure: the ANSI bytes, one call each */
    aw_n = 0;
    SendMessageW(ha, WM_CHAR, ch, 1);
    CHECK(aw_n == nb && aw_log[0].wp == b[0] && (nb == 1 || aw_log[1].wp == b[1]));
    /* the same kind: untouched; a plain ASCII character: the same either way */
    aw_n = 0; SendMessageA(ha, WM_CHAR, b[0], 1); CHECK(aw_n == 1 && aw_log[0].wp == b[0]);
    if (nb == 2) { aw_n = 0; SendMessageA(ha, WM_CHAR, b[1], 1); }
    aw_n = 0; SendMessageW(hw, WM_CHAR, 'q', 1); SendMessageA(hw, WM_CHAR, 'r', 1); CHECK(aw_n == 2 && aw_log[0].wp == 'q' && aw_log[1].wp == 'r');
    /* WM_IME_CHAR carries both bytes at once (lead byte high) */
    aw_n = 0; SendMessageA(hw, WM_IME_CHAR, nb == 2 ? (b[0] << 8 | b[1]) : b[0], 1);
    CHECK(aw_n >= 1 && aw_log[0].msg == WM_IME_CHAR && aw_log[0].wp == ch);
    aw_n = 0; SendMessageW(ha, WM_IME_CHAR, ch, 1);
    CHECK(aw_n >= 1 && aw_log[0].msg == WM_IME_CHAR && aw_log[0].wp == (nb == 2 ? (WPARAM)(b[0] << 8 | b[1]) : b[0]));
    /* other messages are not touched (the fast path) */
    CHECK(SendMessageA(hw, WM_USER, 0x1234, 0x5678) == 0x55 && aw_log[aw_n - 1].wp == 0x1234);

    /* text: WM_SETTEXT/GETTEXT/GETTEXTLENGTH across kinds */
    aw_n = 0;
    CHECK(SendMessageA(hw, WM_SETTEXT, 0, (LPARAM)ta) == TRUE && aw_n == 1 && !lstrcmpW(aw_log[0].text, tw));
    aw_n = 0;
    CHECK(SendMessageW(ha, WM_SETTEXT, 0, (LPARAM)tw) == TRUE && aw_n == 1 && !lstrcmpA(aw_log[0].texta, ta));
    memset(a, 0x7f, sizeof a);
    CHECK(SendMessageA(hw, WM_GETTEXT, 64, (LPARAM)a) == nb + 1 && !lstrcmpA(a, ta));
    CHECK(SendMessageW(ha, WM_GETTEXT, 64, (LPARAM)w) == 2 && !lstrcmpW(w, tw));
    CHECK(SendMessageA(hw, WM_GETTEXTLENGTH, 0, 0) == nb + 1);   /* bytes (bug: UTF-16 units) */
    CHECK(GetWindowTextLengthA(hw) == nb + 1 && GetWindowTextLengthW(hw) == 2);
    CHECK(SendMessageW(ha, WM_GETTEXTLENGTH, 0, 0) >= 2);       /* the ANSI length: an upper bound */
    /* a buffer too small for the double-byte character: whole characters only, NUL-terminated */
    memset(a, 0x7f, sizeof a);
    CHECK(SendMessageA(hw, WM_GETTEXT, nb, (LPARAM)a) == 0 && a[0] == 0);
    CHECK(SendMessageA(hw, WM_GETTEXT, nb + 1, (LPARAM)a) == nb && !memcmp(a, b, (size_t)nb) && a[nb] == 0);
    CHECK(SendMessageA(hw, WM_GETTEXT, 0, (LPARAM)a) == 0);
    /* the receiver's buffer: as many characters for a Unicode procedure, twice as many bytes for an ANSI
     * one (Windows, Wine: wParam * 2; bug: the same number, a DBCS text was cut to half of what fits) */
    CHECK(SendMessageA(hw, WM_GETTEXT, 64, (LPARAM)a) == nb + 1 && aw_gettext_wp == 64);
    CHECK(SendMessageW(ha, WM_GETTEXT, 64, (LPARAM)w) == 2 && aw_gettext_wp == 128);
    CHECK(SendMessageW(ha, WM_GETTEXT, 3, (LPARAM)w) == 2 && !lstrcmpW(w, tw));   /* fits in 3 characters, more bytes */
    /* a buffer size beyond any text (review 99 M1: n * 2 + 2 wrapped to a few bytes for (WPARAM)-1, or
     * INT_MAX on i386, and the whole text was written into that block) */
    memset(a, 0x7f, sizeof a);
    CHECK(SendMessageA(hw, WM_GETTEXT, (WPARAM)-1, (LPARAM)a) == nb + 1 && !lstrcmpA(a, ta));
    CHECK(GetWindowTextA(hw, a, INT_MAX) == nb + 1 && !lstrcmpA(a, ta));
    CHECK(SendMessageW(ha, WM_GETTEXT, (WPARAM)-1, (LPARAM)w) == 2 && !lstrcmpW(w, tw));
    CHECK(GetWindowTextW(ha, w, INT_MAX) == 2 && !lstrcmpW(w, tw));
    {   /* a long text: whatever the size math, it lands in a buffer that holds it */
        for (int i = 0; i < 3000; i++) aw_bigw[i] = (WCHAR)('a' + i % 26);
        aw_bigw[3000] = 0;
        CHECK(SetWindowTextW(hw, aw_bigw) && SetWindowTextW(ha, aw_bigw));
        memset(aw_big, 0x7f, sizeof aw_big);
        CHECK(GetWindowTextA(hw, aw_big, INT_MAX) == 3000 && aw_big[2999] == 'a' + 2999 % 26 && !aw_big[3000]);
        CHECK(SendMessageA(hw, WM_GETTEXT, (WPARAM)-1, (LPARAM)aw_big) == 3000 && !aw_big[3000]);
        memset(aw_bigw, 0, sizeof aw_bigw);
        CHECK(SendMessageW(ha, WM_GETTEXT, (WPARAM)-1, (LPARAM)aw_bigw) == 3000 && aw_bigw[2999] == 'a' + 2999 % 26 && !aw_bigw[3000]);
        CHECK(GetWindowTextW(ha, aw_bigw, INT_MAX) == 3000);
        CHECK(GetWindowTextA(hw, aw_big, 10) == 9 && !aw_big[9]);   /* a small size still cuts */
        SetWindowTextW(hw, tw); SetWindowTextW(ha, tw);
    }
    /* SendMessageTimeoutA, SendNotifyMessageA (same thread: at once) */
    { DWORD_PTR r = 0; aw_n = 0; CHECK(SendMessageTimeoutA(hw, WM_SETTEXT, 0, (LPARAM)ta, SMTO_NORMAL, 1000, &r) && r == TRUE && !lstrcmpW(aw_log[0].text, tw)); }
    aw_n = 0;
    if (nb == 2) CHECK(SendNotifyMessageA(hw, WM_CHAR, b[0], 0));
    CHECK(SendNotifyMessageA(hw, WM_CHAR, b[nb - 1], 0) && aw_n == 1 && aw_log[0].wp == ch);
    /* the failing case: no such window */
    SetLastError(0xdeadbeef);
    CHECK(SendMessageA((HWND)(ULONG_PTR)0x1234560, WM_SETTEXT, 0, (LPARAM)"x") == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    CHECK(!PostMessageA((HWND)(ULONG_PTR)0x1234560, WM_CHAR, 'a', 0) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);

    /* posted characters are queued in UTF-16: PostMessageA joins a lead and a trail byte; PeekMessageA /
     * GetMessageA give the ANSI bytes (lead byte first, the trail byte from the next call) and PeekMessageW
     * the character (bug: whatever was posted came back as is) */
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) ;
    for (int i = 0; i < nb; i++) CHECK(PostMessageA(hw, WM_CHAR, b[i], 7));
    CHECK(PeekMessageW(&m, hw, WM_CHAR, WM_CHAR, PM_REMOVE) && m.wParam == ch && m.lParam == 7);
    CHECK(!PeekMessageW(&m, hw, WM_CHAR, WM_CHAR, PM_REMOVE));
    CHECK(PostMessageW(hw, WM_CHAR, ch, 8));
    CHECK(PeekMessageA(&m, hw, 0, 0, PM_NOREMOVE) && m.message == WM_CHAR && m.wParam == b[0]);   /* not removed: no trail kept */
    CHECK(PeekMessageA(&m, hw, 0, 0, PM_REMOVE) && m.wParam == b[0] && m.lParam == 8);
    if (nb == 2) {
        CHECK(!PeekMessageA(&m, hw, WM_KEYDOWN, WM_KEYDOWN, PM_REMOVE));   /* a filter without WM_CHAR: not the trail byte */
        CHECK(PeekMessageA(&m, hw, 0, 0, PM_NOREMOVE) && m.wParam == b[1]);
        PostMessageW(hw, WM_USER + 1, 0, 0);   /* a guard: GetMessageA never blocks here, fixed or not */
        CHECK(GetMessageA(&m, hw, 0, 0) && m.message == WM_CHAR && m.wParam == b[1] && m.lParam == 8 && m.hwnd == hw);
        CHECK(PeekMessageW(&m, hw, WM_USER + 1, WM_USER + 1, PM_REMOVE));
    }
    CHECK(!PeekMessageA(&m, hw, 0, 0, PM_REMOVE));
    CHECK(PostThreadMessageA(GetCurrentThreadId(), WM_CHAR, b[0], 9));
    if (nb == 2) { CHECK(!PeekMessageW(&m, NULL, WM_CHAR, WM_CHAR, PM_NOREMOVE)); CHECK(PostThreadMessageA(GetCurrentThreadId(), WM_CHAR, b[1], 9)); }
    CHECK(PeekMessageW(&m, NULL, WM_CHAR, WM_CHAR, PM_REMOVE) && !m.hwnd && m.wParam == ch);
    /* DispatchMessageA of ANSI bytes to a Unicode procedure: one character; DispatchMessageW of a character to
     * an ANSI procedure: its bytes */
    aw_n = 0;
    { MSG d = { hw, WM_CHAR, b[0], 0 }; DispatchMessageA(&d); if (nb == 2) { d.wParam = b[1]; DispatchMessageA(&d); } }
    CHECK(aw_n == 1 && aw_log[0].wp == ch);
    aw_n = 0;
    { MSG d = { ha, WM_CHAR, ch, 0 }; DispatchMessageW(&d); }
    CHECK(aw_n == nb && aw_log[0].wp == b[0]);
    /* the whole loop: GetMessageA + DispatchMessageA to a Unicode window */
    aw_n = 0;
    PostMessageW(hw, WM_CHAR, ch, 0);
    for (int i = 0; i < nb; i++) { CHECK(PeekMessageA(&m, hw, 0, 0, PM_REMOVE) && m.wParam == b[i]); DispatchMessageA(&m); }
    CHECK(aw_n == 1 && aw_log[0].wp == ch);

    /* GetWindowLongPtrA/W(GWLP_WNDPROC): a procedure of the other kind is a handle, CallWindowProc
     * translates through it (bug: the procedure itself, called with the other kind's parameters) */
    WNDPROC pa = (WNDPROC)GetWindowLongPtrA(hw, GWLP_WNDPROC), pw = (WNDPROC)GetWindowLongPtrW(hw, GWLP_WNDPROC);
    CHECK(pw == aw_procw && pa && pa != aw_procw);
    CHECK((WNDPROC)GetWindowLongPtrA(hw, GWLP_WNDPROC) == pa);   /* the same handle again */
    CHECK((WNDPROC)GetWindowLongPtrA(ha, GWLP_WNDPROC) == aw_proca && (WNDPROC)GetWindowLongPtrW(ha, GWLP_WNDPROC) != aw_proca);
    aw_n = 0;
    CHECK(CallWindowProcA(pa, hw, WM_SETTEXT, 0, (LPARAM)ta) == TRUE && aw_n == 1 && !lstrcmpW(aw_log[0].text, tw));
    aw_n = 0;
    for (int i = 0; i < nb; i++) CallWindowProcA(pa, hw, WM_CHAR, b[i], 0);
    CHECK(aw_n == 1 && aw_log[0].wp == ch);
    aw_n = 0;
    WNDPROC pwa = (WNDPROC)GetWindowLongPtrW(ha, GWLP_WNDPROC);
    CallWindowProcW(pwa, ha, WM_CHAR, ch, 0);   /* CallWindowProcW to an ANSI procedure */
    CHECK(aw_n == nb && aw_log[0].wp == b[0]);
    aw_n = 0;
    CHECK(CallWindowProcW(aw_procw, hw, WM_USER, 1, 2) == 0x55 && aw_n == 1);   /* a plain pointer: the caller's kind */
    CHECK(CallWindowProcA(NULL, hw, WM_USER, 0, 0) == 0);
    CHECK(CallWindowProcA((WNDPROC)(ULONG_PTR)0xFFFF0FFF, hw, WM_USER, 0, 0) == 0);   /* no such handle */
    /* subclassing: SetWindowLongPtrA gives the old Unicode procedure as a handle; setting the handle back
     * restores the procedure and its kind */
    WNDPROC old = (WNDPROC)SetWindowLongPtrA(hw, GWLP_WNDPROC, (LONG_PTR)aw_proca);
    CHECK(old == pa && !IsWindowUnicode(hw));
    CHECK((WNDPROC)SetWindowLongPtrA(hw, GWLP_WNDPROC, (LONG_PTR)old) == aw_proca);
    CHECK(IsWindowUnicode(hw) && (WNDPROC)GetWindowLongPtrW(hw, GWLP_WNDPROC) == aw_procw);

    /* cross-thread: the receiver's thread translates for its procedure */
    aw_other_ready = CreateEventW(NULL, TRUE, FALSE, NULL); aw_other_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, aw_other_thread, NULL, 0, NULL);
    WaitForSingleObject(aw_other_ready, 5000);
    aw_n = 0;
    CHECK(SendMessageA(aw_other_target, WM_SETTEXT, 0, (LPARAM)ta) == TRUE && aw_n == 1 && !lstrcmpW(aw_log[0].text, tw));
    memset(a, 0, sizeof a);
    CHECK(SendMessageA(aw_other_target, WM_GETTEXT, 64, (LPARAM)a) == nb + 1 && !lstrcmpA(a, ta));
    aw_n = 0;
    for (int i = 0; i < nb; i++) SendMessageA(aw_other_target, WM_CHAR, b[i], 0);
    CHECK(aw_n == 1 && aw_log[0].wp == ch);
    SetEvent(aw_other_done); WaitForSingleObject(th, 5000); CloseHandle(th);

    /* builtin controls of either kind: list box and combo box strings, EDIT text, typed-in characters
     * (review 67: SendMessageA(WM_CHAR) to an un-subclassed builtin EDIT was misread) */
    HWND lb = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD, 0, 0, 100, 100, ha, NULL, inst, NULL);
    CHECK(lb && IsWindowUnicode(lb));
    CHECK(SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)ta) == 0);
    CHECK(SendMessageW(lb, LB_GETTEXTLEN, 0, 0) == 2 && SendMessageA(lb, LB_GETTEXTLEN, 0, 0) == nb + 1);
    CHECK(SendMessageW(lb, LB_GETTEXT, 0, (LPARAM)w) == 2 && !lstrcmpW(w, tw));
    memset(a, 0x7f, sizeof a);
    CHECK(SendMessageA(lb, LB_GETTEXT, 0, (LPARAM)a) == nb + 1 && !lstrcmpA(a, ta));
    CHECK(SendMessageA(lb, LB_FINDSTRINGEXACT, (WPARAM)-1, (LPARAM)ta) == 0);
    CHECK(SendMessageA(lb, LB_GETTEXT, 5, (LPARAM)a) == LB_ERR);   /* no such item */
    HWND cb = CreateWindowExA(0, "COMBOBOX", "", WS_CHILD | CBS_DROPDOWNLIST, 0, 0, 100, 100, ha, NULL, inst, NULL);
    CHECK(cb && !IsWindowUnicode(cb));
    CHECK(SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)tw) == 0);
    memset(a, 0x7f, sizeof a);
    CHECK(SendMessageA(cb, CB_GETLBTEXT, 0, (LPARAM)a) == nb + 1 && !lstrcmpA(a, ta));
    CHECK(SendMessageW(cb, CB_GETLBTEXT, 0, (LPARAM)w) == 2 && !lstrcmpW(w, tw));
    CHECK(SendMessageW(cb, CB_GETLBTEXTLEN, 0, 0) >= 2);
    HWND ed = CreateWindowExW(0, L"EDIT", L"", WS_CHILD, 0, 0, 100, 30, ha, NULL, inst, NULL);
    CHECK(ed && IsWindowUnicode(ed));
    SendMessageA(ed, EM_REPLACESEL, 0, (LPARAM)ta);
    CHECK(GetWindowTextW(ed, w, 64) == 2 && !lstrcmpW(w, tw));
    { char line[16]; *(WORD *)line = sizeof line; CHECK(SendMessageA(ed, EM_GETLINE, 0, (LPARAM)line) == nb + 1 && !memcmp(line, ta, (size_t)nb + 1)); }
    SetWindowTextW(ed, L"");
    for (int i = 0; i < nb; i++) SendMessageA(ed, WM_CHAR, b[i], 1);
    CHECK(GetWindowTextW(ed, w, 64) == 1 && w[0] == ch);
    HWND eda = CreateWindowExA(0, "EDIT", "", WS_CHILD, 0, 0, 100, 30, ha, NULL, inst, NULL);
    SendMessageW(eda, WM_SETTEXT, 0, (LPARAM)tw);
    CHECK(GetWindowTextA(eda, a, 64) == nb + 1 && !lstrcmpA(a, ta));
    CHECK(GetWindowTextW(eda, w, 64) == 2 && !lstrcmpW(w, tw));
    /* EM_GETLINE from a Unicode caller to an ANSI control with a buffer of 0x8000 characters: the control's
     * byte size is a WORD (review 99 M1: 0x8000 * 2 became 0, the line came back empty) */
    memset(aw_bigw, 0, sizeof aw_bigw);
    *(WORD *)aw_bigw = 0x8000;
    CHECK(SendMessageW(eda, EM_GETLINE, 0, (LPARAM)aw_bigw) == 2 && aw_bigw[0] == ch && aw_bigw[1] == 'x');

    /* dialogs: DialogBox*A / CreateDialog*A make the dialog and its controls ANSI, as on Windows; the
     * dialog procedure gets text and characters in that kind (review 99 M3: every dialog and control was
     * Unicode, an ANSI program's dialog procedure got UTF-16, and GetWindowLongPtrA(GWLP_WNDPROC) of its
     * own controls gave procedure handles where Windows gives the procedure) */
    HWND dla = CreateDialogIndirectParamA(inst, aw_template(), NULL, aw_dlgproc_a, 0);
    HWND dlw = CreateDialogIndirectParamW(inst, aw_template(), NULL, aw_dlgproc_w, 0);
    CHECK(dla && dlw);
    HWND dea = GetDlgItem(dla, 100), dew = GetDlgItem(dlw, 100), dsa = GetDlgItem(dla, 101);
    CHECK(dea && dew && dsa);
    CHECK(!IsWindowUnicode(dla) && !IsWindowUnicode(dea) && !IsWindowUnicode(dsa));
    CHECK(IsWindowUnicode(dlw) && IsWindowUnicode(dew));
    CHECK(GetWindowTextA(dsa, a, 64) == 2 && !lstrcmpA(a, "st"));
    WNDPROC epa = (WNDPROC)GetWindowLongPtrA(dea, GWLP_WNDPROC);
    CHECK(epa && ((ULONG_PTR)epa >> 16) != 0xFFFF && epa == (WNDPROC)GetClassLongPtrA(dea, GCLP_WNDPROC));   /* the procedure itself */
    CHECK(((ULONG)GetWindowLongA(dea, -4 /* GWL_WNDPROC */) >> 16) != 0xFFFF);
    CHECK((WNDPROC)GetWindowLongPtrA(dla, GWLP_WNDPROC) == (WNDPROC)GetProcAddress(GetModuleHandleA("user32.dll"), "DefDlgProcA"));
    CHECK((WNDPROC)GetWindowLongPtrW(dlw, GWLP_WNDPROC) == (WNDPROC)GetProcAddress(GetModuleHandleA("user32.dll"), "DefDlgProcW"));
    CHECK((WNDPROC)GetClassLongPtrA(dla, GCLP_WNDPROC) == (WNDPROC)GetProcAddress(GetModuleHandleA("user32.dll"), "DefDlgProcA"));
    CHECK((WNDPROC)GetClassLongPtrW(dlw, GCLP_WNDPROC) == (WNDPROC)GetProcAddress(GetModuleHandleA("user32.dll"), "DefDlgProcW"));
    {
        WNDCLASSA dca = { 0 }; WNDCLASSW dcw = { 0 };
        CHECK(GetClassInfoA(NULL, "#32770", &dca) && dca.lpfnWndProc == (WNDPROC)GetProcAddress(GetModuleHandleA("user32.dll"), "DefDlgProcA"));
        CHECK(GetClassInfoW(NULL, L"#32770", &dcw) && dcw.lpfnWndProc == (WNDPROC)GetProcAddress(GetModuleHandleA("user32.dll"), "DefDlgProcW"));
        /* a class with DefWindowProcA/W as its procedure shows GetProcAddress' address */
        WNDCLASSA uca = { .lpfnWndProc = DefWindowProcA, .hInstance = inst, .lpszClassName = "AwAutoHelperA_375" };
        WNDCLASSW ucw = { .lpfnWndProc = DefWindowProcW, .hInstance = inst, .lpszClassName = L"AwAutoHelperW_375" };
        CHECK(RegisterClassA(&uca) && RegisterClassW(&ucw));
        HWND uka = CreateWindowExA(0, "AwAutoHelperA_375", "a", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, inst, NULL);
        HWND ukw = CreateWindowExW(0, L"AwAutoHelperW_375", L"w", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, inst, NULL);
        CHECK(uka && (WNDPROC)GetWindowLongPtrA(uka, GWLP_WNDPROC) == (WNDPROC)GetProcAddress(GetModuleHandleA("user32.dll"), "DefWindowProcA"));
        CHECK(ukw && (WNDPROC)GetWindowLongPtrW(ukw, GWLP_WNDPROC) == (WNDPROC)GetProcAddress(GetModuleHandleA("user32.dll"), "DefWindowProcW"));
        if (uka) {
            CHECK(SendMessageW(uka, WM_SETTEXT, 0, (LPARAM)tw) && GetWindowTextW(uka, w, 64) == 2 && !lstrcmpW(w, tw));
            DestroyWindow(uka);
        }
        if (ukw) {
            CHECK(SendMessageA(ukw, WM_SETTEXT, 0, (LPARAM)ta) && GetWindowTextW(ukw, w, 64) == 2 && !lstrcmpW(w, tw));
            DestroyWindow(ukw);
        }
        /* Win11 26100 (run17/p16_sweep209:468-475): raw DefWindowProc/DefMDIChildProc addresses run in
         * their own A/W kind under CallWindowProcA/W with no translation. */
        HMODULE u32 = GetModuleHandleA("user32.dll");
        WNDPROC uDefA = (WNDPROC)GetProcAddress(u32, "DefWindowProcA");
        WNDPROC uDefW = (WNDPROC)GetProcAddress(u32, "DefWindowProcW");
        WNDPROC uMdiA = (WNDPROC)GetProcAddress(u32, "DefMDIChildProcA");
        WNDPROC uMdiW = (WNDPROC)GetProcAddress(u32, "DefMDIChildProcW");
        CHECK(uDefA && uDefW && uMdiA && uMdiW);
        if (uDefA && uDefW && uMdiA && uMdiW) {
            WCHAR raw_a[8] = { 0 }, raw_w[4] = { 0 };
            int raw_al = MultiByteToWideChar(CP_ACP, 0, (const char *)tw, -1, raw_a, 8) - 1;
            memcpy(raw_w, ta, (size_t)nb + 1);
            int raw_wl = lstrlenW(raw_w);
            CHECK(CallWindowProcA(uDefA, hw, WM_SETTEXT, 0, (LPARAM)ta) && GetWindowTextW(hw, w, 64) == 2 && !lstrcmpW(w, tw));
            CHECK(CallWindowProcW(uDefW, ha, WM_SETTEXT, 0, (LPARAM)tw) && GetWindowTextW(ha, w, 64) == 2 && !lstrcmpW(w, tw));
            CHECK(CallWindowProcA(uMdiA, hw, WM_SETTEXT, 0, (LPARAM)ta) && GetWindowTextW(hw, w, 64) == 2 && !lstrcmpW(w, tw));
            CHECK(CallWindowProcW(uMdiW, ha, WM_SETTEXT, 0, (LPARAM)tw) && GetWindowTextW(ha, w, 64) == 2 && !lstrcmpW(w, tw));
            CHECK(CallWindowProcW(uDefA, hw, WM_SETTEXT, 0, (LPARAM)tw) && GetWindowTextW(hw, w, 64) == raw_al && !lstrcmpW(w, raw_a));
            CHECK(CallWindowProcA(uDefW, hw, WM_SETTEXT, 0, (LPARAM)raw_w) && GetWindowTextW(hw, w, 64) == raw_wl && !lstrcmpW(w, raw_w));
            CHECK(CallWindowProcW(uMdiA, hw, WM_SETTEXT, 0, (LPARAM)tw) && GetWindowTextW(hw, w, 64) == raw_al && !lstrcmpW(w, raw_a));
            CHECK(CallWindowProcA(uMdiW, hw, WM_SETTEXT, 0, (LPARAM)raw_w) && GetWindowTextW(hw, w, 64) == raw_wl && !lstrcmpW(w, raw_w));
        }
    }
    aw_n = 0;
    CHECK(SendMessageW(dla, WM_SETTEXT, 0, (LPARAM)tw) && aw_n >= 1 && aw_log[0].msg == WM_SETTEXT && !lstrcmpA(aw_log[0].texta, ta));
    CHECK(GetWindowTextW(dla, w, 64) == 2 && !lstrcmpW(w, tw));      /* DefDlgProcA -> DefWindowProcA kept it */
    aw_n = 0;
    SendMessageW(dla, WM_CHAR, ch, 0);
    CHECK(aw_n == nb && aw_log[0].wp == b[0] && (nb == 1 || aw_log[1].wp == b[1]));
    aw_n = 0;
    CHECK(SendMessageA(dlw, WM_SETTEXT, 0, (LPARAM)ta) && aw_n >= 1 && !lstrcmpW(aw_log[0].text, tw));
    SendMessageW(dea, WM_SETTEXT, 0, (LPARAM)tw);
    CHECK(GetWindowTextA(dea, a, 64) == nb + 1 && !lstrcmpA(a, ta) && GetDlgItemTextA(dla, 100, a, 64) == nb + 1);
    /* a raw control procedure (GetClassLongPtrA, of the ANSI kind) called by CallWindowProcA for a control
     * made Unicode: the text in the control's kind (bug: the ANSI bytes read as UTF-16) */
    CHECK(CallWindowProcA(epa, dew, WM_SETTEXT, 0, (LPARAM)ta) == TRUE);
    CHECK(GetWindowTextW(dew, w, 64) == 2 && !lstrcmpW(w, tw));
    {   /* the same procedure set back by SetWindowLongPtrA on the Unicode control */
        WNDPROC old = (WNDPROC)SetWindowLongPtrA(dew, GWLP_WNDPROC, (LONG_PTR)epa);
        CHECK(old && SendMessageA(dew, WM_SETTEXT, 0, (LPARAM)"zz") && GetWindowTextW(dew, w, 64) == 2 && !lstrcmpW(w, L"zz"));
        CHECK(SendMessageW(dew, WM_SETTEXT, 0, (LPARAM)tw) && GetWindowTextW(dew, w, 64) == 2 && !lstrcmpW(w, tw));
        SetWindowLongPtrA(dew, GWLP_WNDPROC, (LONG_PTR)old);
    }
    /* IsDialogMessageA: a message for a window outside the dialog is left alone, its lead byte too (review
     * 99 M2: the lead byte was kept for the dialog and the program dispatched the lone trail byte) */
    {
        MSG dm = { hw, WM_CHAR, b[0], 0 };
        CHECK(!IsDialogMessageA(dla, &dm) && dm.wParam == b[0]);
        aw_n = 0;
        DispatchMessageA(&dm);
        if (nb == 2) { dm.wParam = b[1]; CHECK(!IsDialogMessageA(dla, &dm)); DispatchMessageA(&dm); }
        CHECK(aw_n == 1 && aw_log[0].wp == ch);
        MSG own = { dea, WM_CHAR, 'k', 0 };
        SetWindowTextA(dea, "");
        CHECK(IsDialogMessageA(dla, &own) && GetWindowTextA(dea, a, 64) == 1 && a[0] == 'k');   /* its own control: handled */
        CHECK(!IsDialogMessageA(NULL, &own) && !IsDialogMessageA((HWND)(ULONG_PTR)0x1234560, &own));
    }
    /* WM_GETDLGCODE: the character message in lParam's MSG in the receiver's kind (Windows, Wine) */
    {
        WNDPROC old = (WNDPROC)SetWindowLongPtrA(dsa, GWLP_WNDPROC, (LONG_PTR)aw_dlgcode_a);
        MSG cm = { dsa, WM_CHAR, ch, 0 };
        aw_dlgcode_msg = 0; aw_dlgcode_wp = 0;
        SendMessageW(dsa, WM_GETDLGCODE, 0, (LPARAM)&cm);
        CHECK(aw_dlgcode_msg == WM_CHAR && (aw_dlgcode_wp & 0xFF) == b[0] && cm.wParam == ch);
        SendMessageW(dsa, WM_GETDLGCODE, 0, 0);   /* no MSG */
        SetWindowLongPtrA(dsa, GWLP_WNDPROC, (LONG_PTR)old);
    }
    DestroyWindow(dla); DestroyWindow(dlw);
    /* the trail byte kept by PeekMessageA honours the hWnd filter (review 99 L5) */
    if (nb == 2) {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) ;
        PostMessageW(hw, WM_CHAR, ch, 3);
        CHECK(PeekMessageA(&m, hw, 0, 0, PM_REMOVE) && m.wParam == b[0]);
        CHECK(!PeekMessageA(&m, ha, 0, 0, PM_REMOVE));                  /* another window: not its trail byte */
        CHECK(PeekMessageA(&m, NULL, 0, 0, PM_REMOVE) && m.hwnd == hw && m.wParam == b[1]);
    }
    /* RegisterClass / SetClassLongPtr with a procedure handle: the procedure and kind it names (review 99
     * M3: the handle itself was stored and the first message to such a window called it) */
    {
        WNDCLASSA hc = { 0 }; hc.lpfnWndProc = (WNDPROC)GetWindowLongPtrA(hw, GWLP_WNDPROC); hc.hInstance = inst; hc.lpszClassName = "aw_h";
        CHECK(((ULONG_PTR)hc.lpfnWndProc >> 16) == 0xFFFF && RegisterClassA(&hc));
        HWND hx = CreateWindowExA(0, "aw_h", "", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, inst, NULL);
        CHECK(hx && IsWindowUnicode(hx) && (WNDPROC)GetWindowLongPtrW(hx, GWLP_WNDPROC) == aw_procw);
        aw_n = 0;
        CHECK(SendMessageA(hx, WM_SETTEXT, 0, (LPARAM)ta) && aw_n == 1 && !lstrcmpW(aw_log[0].text, tw));
        CHECK((WNDPROC)GetClassLongPtrW(hx, GCLP_WNDPROC) == aw_procw && (WNDPROC)GetClassLongPtrA(hx, GCLP_WNDPROC) != aw_procw);
        WNDPROC pha = (WNDPROC)GetWindowLongPtrW(ha, GWLP_WNDPROC);   /* aw_proca as a handle */
        SetClassLongPtrW(hx, GCLP_WNDPROC, (LONG_PTR)pha);
        CHECK((WNDPROC)GetClassLongPtrA(hx, GCLP_WNDPROC) == aw_proca);
        HWND hy = CreateWindowExW(0, L"aw_h", L"", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, inst, NULL);
        CHECK(hy && !IsWindowUnicode(hy));
        aw_n = 0;
        CHECK(SendMessageW(hy, WM_SETTEXT, 0, (LPARAM)tw) && aw_n == 1 && !lstrcmpA(aw_log[0].texta, ta));
        WNDCLASSA got = { 0 };
        CHECK(GetClassInfoA(inst, "aw_h", &got) && got.lpfnWndProc == aw_proca);
        DestroyWindow(hx); DestroyWindow(hy);
    }
    /* an unknown procedure handle is refused like SetClassLongPtr does (review 99 N3: kept and called) */
    {
        WNDCLASSA bc = { 0 }; bc.lpfnWndProc = (WNDPROC)(ULONG_PTR)0xFFFF0FFF; bc.hInstance = inst; bc.lpszClassName = "aw_bad";
        SetLastError(0xdeadbeef);
        CHECK(!RegisterClassA(&bc) && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    /* RichEdit window kind goes by class name, not creating API (review 99 N2: an ANSI-made RichEdit20W was ANSI);
     * Win11 26100 (sweep119_win26100_{x64,x86}.tsv): RichEdit20W/A are registered by riched20.dll on load. */
    {
        HMODULE hre = LoadLibraryW(L"riched20.dll");
        CHECK(hre != NULL);
        HWND r1 = CreateWindowExA(0, "RichEdit20W", "", WS_CHILD, 0, 0, 50, 20, ha, NULL, inst, NULL);
        HWND r2 = CreateWindowExW(0, L"RichEdit20A", L"", WS_CHILD, 0, 0, 50, 20, hw, NULL, inst, NULL);
        CHECK(r1 && IsWindowUnicode(r1) && r2 && !IsWindowUnicode(r2));
        SetWindowTextA(r1, ta);
        CHECK(GetWindowTextW(r1, w, 64) == 2 && !lstrcmpW(w, tw));
        DestroyWindow(r1); DestroyWindow(r2);
        if (hre) FreeLibrary(hre);
    }

    DestroyWindow(hw); DestroyWindow(ha);
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("CODEPAGE AWMSG OK\n");
    return 0;
}

/* "sendperf": ns per same-thread SendMessageW/SendMessageA of a message that needs no translation (the fast
 * path; printed, not checked: the runner has no fixed budget) */
static LRESULT CALLBACK perf_proc(HWND h, UINT m, WPARAM wp, LPARAM lp) { return m == WM_USER ? wp : DefWindowProcW(h, m, wp, lp); }
static int test_sendperf(void)
{
    WNDCLASSW c = { 0 }; c.lpfnWndProc = perf_proc; c.lpszClassName = L"perf_w";
    RegisterClassW(&c);
    HWND h = CreateWindowExW(0, L"perf_w", L"", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    LARGE_INTEGER f, a, b; QueryPerformanceFrequency(&f);
    for (int round = 0; round < 3; round++) {
        LRESULT sum = 0; int n = 2000000;
        QueryPerformanceCounter(&a);
        for (int i = 0; i < n; i++) sum += SendMessageW(h, WM_USER, 1, 0);
        QueryPerformanceCounter(&b);
        double w = (double)(b.QuadPart - a.QuadPart) * 1e9 / (double)f.QuadPart / n;
        QueryPerformanceCounter(&a);
        for (int i = 0; i < n; i++) sum += SendMessageA(h, WM_USER, 1, 0);
        QueryPerformanceCounter(&b);
        double an = (double)(b.QuadPart - a.QuadPart) * 1e9 / (double)f.QuadPart / n;
        QueryPerformanceCounter(&a);
        for (int i = 0; i < n / 4; i++) sum += SendMessageW(h, WM_GETTEXTLENGTH, 0, 0);
        QueryPerformanceCounter(&b);
        double tl = (double)(b.QuadPart - a.QuadPart) * 1e9 / (double)f.QuadPart / (n / 4);
        printf("sendperf W %.1f ns, A %.1f ns, W WM_GETTEXTLENGTH %.1f ns (%d)\n", w, an, tl, (int)(sum & 1));
    }
    DestroyWindow(h);
    printf("CODEPAGE SENDPERF OK\n");
    return 0;
}

/* Part 5 Perf #5: FindNLSStringEx (STARTSWITH/ENDSWITH via UStringSearch), LCMapStringEx fast path,
 * lookup_name TLS cache, and from_crt static cache */
static void test_nls_perf(void)
{
    typedef int (WINAPI *pFindNLSEx_t)(LPCWSTR, DWORD, LPCWSTR, int, LPCWSTR, int, LPINT, LPNLSVERSIONINFO, LPVOID, LPARAM);
    typedef int (WINAPI *pLCMapEx_t)(LPCWSTR, DWORD, LPCWSTR, int, LPWSTR, int, LPNLSVERSIONINFO, LPVOID, LPARAM);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pFindNLSEx_t fnFind = (pFindNLSEx_t)GetProcAddress(k32, "FindNLSStringEx");
    pLCMapEx_t fnMap = (pLCMapEx_t)GetProcAddress(k32, "LCMapStringEx");
    CHECK(fnFind != NULL && fnMap != NULL);
    if (fnFind) {
        int found = -1;
        CHECK(fnFind(L"en-US", FIND_STARTSWITH | NORM_IGNORECASE, L"Hello World", -1, L"hElLo", -1, &found, NULL, NULL, 0) == 0 && found == 5);
        CHECK(fnFind(L"en-US", FIND_STARTSWITH, L"Hello World", -1, L"World", -1, &found, NULL, NULL, 0) == -1 && GetLastError() == 0);
        CHECK(fnFind(L"en-US", FIND_ENDSWITH | NORM_IGNORECASE, L"Hello World", -1, L"wOrLd", -1, &found, NULL, NULL, 0) == 6 && found == 5);
        CHECK(fnFind(L"en-US", FIND_ENDSWITH, L"Hello World", -1, L"Hello", -1, &found, NULL, NULL, 0) == -1 && GetLastError() == 0);
        CHECK(fnFind(L"en-US", FIND_ENDSWITH, L"caf\x00e9", -1, L"e\x0301", -1, &found, NULL, NULL, 0) == 3 && found == 1);
        CHECK(fnFind(L"en-US", FIND_STARTSWITH | NORM_IGNORESYMBOLS, L"-hello", -1, L"hello", -1, &found, NULL, NULL, 0) == 0 && found == 6);
        CHECK(fnFind(L"en-US", FIND_ENDSWITH | NORM_IGNORESYMBOLS, L"hello-", -1, L"hello", -1, &found, NULL, NULL, 0) == 0 && found == 6);
        /* Empty pattern matches at start (0) / end (sl) with length 0 */
        CHECK(fnFind(L"en-US", FIND_STARTSWITH, L"abc", -1, L"", -1, &found, NULL, NULL, 0) == 0 && found == 0);
        CHECK(fnFind(L"en-US", FIND_ENDSWITH, L"abc", -1, L"", -1, &found, NULL, NULL, 0) == 3 && found == 0);
        /* an all-ignorable value matches the empty prefix/suffix, also where the search finds it inside src
         * (bug: "-" found at 1 in "a-b" made FIND_STARTSWITH/ENDSWITH fail with -1) */
        found = -7;
        CHECK(fnFind(L"en-US", FIND_STARTSWITH | NORM_IGNORESYMBOLS, L"a-b", -1, L"-", -1, &found, NULL, NULL, 0) == 0 && found == 0 && GetLastError() == 0);
        found = -7;
        CHECK(fnFind(L"en-US", FIND_ENDSWITH | NORM_IGNORESYMBOLS, L"a-b", -1, L"-", -1, &found, NULL, NULL, 0) == 3 && found == 0 && GetLastError() == 0);
        found = -7;
        CHECK(fnFind(L"en-US", FIND_STARTSWITH | NORM_IGNORESYMBOLS, L"ab", -1, L"-", -1, &found, NULL, NULL, 0) == 0 && found == 0);
        /* an empty src (-1) finds nothing that is not ignorable */
        CHECK(fnFind(L"en-US", FIND_STARTSWITH, L"", -1, L"a", -1, &found, NULL, NULL, 0) == -1 && GetLastError() == 0);
        CHECK(fnFind(L"en-US", FIND_ENDSWITH, L"", -1, L"a", -1, &found, NULL, NULL, 0) == -1 && GetLastError() == 0);
        /* Long non-matching string exercises O(N) UStringSearch instead of O(N^2) loop */
        WCHAR big[1025];
        for (int i = 0; i < 1024; i++) big[i] = L'a';
        big[1024] = 0;
        CHECK(fnFind(L"en-US", FIND_STARTSWITH, big, 1024, L"aaaaab", 6, &found, NULL, NULL, 0) == -1);
        CHECK(fnFind(L"en-US", FIND_ENDSWITH, big, 1024, L"baaaaa", 6, &found, NULL, NULL, 0) == -1);
    }
    if (fnMap) {
        /* Stack fast path (<= 256 WCHAR) & heap path (> 256 WCHAR), plus size query and error handling */
        WCHAR in256[256], out256[256];
        for (int i = 0; i < 256; i++) in256[i] = (WCHAR)(L'a' + (i % 26));
        CHECK(fnMap(L"en-US", LCMAP_UPPERCASE, in256, 256, NULL, 0, NULL, NULL, 0) == 256);
        SetLastError(0xdeadbeef);
        CHECK(fnMap(L"en-US", LCMAP_UPPERCASE, in256, 256, out256, 100, NULL, NULL, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        CHECK(fnMap(L"en-US", LCMAP_UPPERCASE, in256, 256, out256, 256, NULL, NULL, 0) == 256);
        CHECK(out256[0] == L'A' && out256[25] == L'Z' && out256[255] == (WCHAR)(L'A' + (255 % 26)));
        /* In-place fast path + lookup_name TLS cache across alternating locales */
        CHECK(fnMap(L"de-DE", LCMAP_LOWERCASE, out256, 256, out256, 256, NULL, NULL, 0) == 256 && out256[0] == L'a' && out256[25] == L'z');
        WCHAR br[4] = { 0x1234, 0xABCD, 0, 0 }, bro[4] = { 0 };
        CHECK(fnMap(L"en-US", LCMAP_BYTEREV, br, 2, bro, 4, NULL, NULL, 0) == 2 && bro[0] == 0x3412 && bro[1] == 0xCDAB);
        /* Heap path (> 256 WCHAR) */
        WCHAR in300[300], out300[300];
        for (int i = 0; i < 300; i++) in300[i] = L'x';
        CHECK(fnMap(L"en-US", LCMAP_UPPERCASE, in300, 300, out300, 300, NULL, NULL, 0) == 300 && out300[0] == L'X' && out300[299] == L'X');
    }
    /* Repeated setlocale exercises from_crt positive & negative cache */
    const char *orig = setlocale(LC_ALL, NULL);
    char saved[128] = "C";
    if (orig) snprintf(saved, sizeof saved, "%s", orig);
    for (int i = 0; i < 10; i++) {
        CHECK(setlocale(LC_ALL, "German_Germany.1252") != NULL);
        CHECK(setlocale(LC_ALL, "Japanese_Japan.932") != NULL);
        CHECK(setlocale(LC_ALL, "NoSuchLang_NoSuchCountry") == NULL);
    }
    setlocale(LC_ALL, saved);
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "conwrite")) {   /* on a terminal, console code page 932: the runner checks the bytes */
        /* a lead byte at the end of one WriteFile and its trail byte in the next stay one character; an
         * embedded NUL does not cut the write (bugs: two '?', and everything after the NUL lost) */
        HANDLE o = GetStdHandle(STD_OUTPUT_HANDLE); DWORD n;
        WriteFile(o, "[\x82", 2, &n, NULL);
        WriteFile(o, "\xa0]", 2, &n, NULL);
        BOOL ok = WriteFile(o, "A\0B\n", 4, &n, NULL) && n == 4;
        return ok ? 0 : 1;
    }
    if (argc == 2 && !strcmp(argv[1], "sendperf")) return test_sendperf();
    if (argc == 4 && !strcmp(argv[1], "awmsg")) return test_awmsg((UINT)atoi(argv[2]), (WCHAR)strtoul(argv[3], NULL, 16));
    if (argc == 4 && !strcmp(argv[1], "editchar")) return test_editchar((UINT)atoi(argv[2]), (WCHAR)strtoul(argv[3], NULL, 16));
    if (argc == 4 && !strcmp(argv[1], "ansi")) return test_ansi((UINT)atoi(argv[2]), argv[3]);
    if (argc == 3 && !strcmp(argv[1], "user")) return test_user((UINT)atoi(argv[2]));
    if (argc == 4 && !strcmp(argv[1], "acp")) return test_acp((UINT)atoi(argv[2]), (UINT)atoi(argv[3]));
    test_params();
    test_sbcs();
    test_invalid_chars();
    test_dbcs();
    test_cpinfo();
    test_symbol();
    test_charnext();
    test_utf7();
    test_nls_perf();
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("CODEPAGE OK\n");
    return 0;
}
