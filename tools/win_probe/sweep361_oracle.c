/*
 * sweep361_oracle.c - suite "q1440nls": tables and rules of the text functions.
 *   pages    every valid code page: GetCPInfoEx, each single byte, hashes over all characters   case   CharUpperW, RtlUpcaseUnicodeChar and others for every character
 *   locale   twelve values and the parent of every locale      calendar  alternate calendars, eras, lists of formats
 *   time     GetTimeFormatEx without seconds      find   FindNLSStringEx, CompareStringEx with every flag     hash   LCMAP_HASH, LCMAP_SORTKEY sizes     idn  IdnToAscii     chinese  LCMAP_TRADITIONAL_CHINESE
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#endif
static void sv_work(int m) { (void)m; }
static DWORD fnv(DWORD h, const void *p, size_t n) { const BYTE *b = p; while (n--) h = (h ^ *b++) * 16777619u; return h; }
static void sayw(const WCHAR *w, int n) { int i; for (i = 0; i < n; i++) if (w[i] > 32 && w[i] < 127 && w[i] != '\\') SAY("%c", w[i]); else SAY("\\%04X", w[i]); }
/* ==== pages ==== */
static void grp_pages(int arg)
{
    static BYTE v[65536]; static WCHAR all[65536]; static char out[65536 * 8]; int i, a, n = 0, k; (void)arg; for (i = 1; i < 65536; i++) v[i] = (BYTE)IsValidCodePage(i); v[0] = (BYTE)IsValidCodePage(0);
    if (CASE("valid")) { o_[0] = 0; for (i = 0; i < 65536; i++) if (v[i]) { for (a = i; i < 65535 && v[i + 1]; i++) n++; n++; if (a == i) SAY("%d ", a); else SAY("%d-%d ", a, i); } SAY("count=%d", n); put_row(); }
    for (i = 0; i < 65536; i++) all[i] = (WCHAR)(i >= 0xD800 && i < 0xE000 ? '?' : i ? i : 1);
    for (i = 1; i < 65536; i++) if (v[i] && CASE("page_%05d.info", i)) {
        CPINFOEXW c; BOOL ok; o_[0] = 0; memset(&c, 0, sizeof c); SetLastError(77); ok = GetCPInfoExW(i, 0, &c); if (!ok) { SAY("error %lu", GetLastError()); put_row(); continue; } SAY("page=%u size=%u default=%02X%02X unicode=%04X lead=", c.CodePage, c.MaxCharSize, c.DefaultChar[0], c.DefaultChar[1], c.UnicodeDefaultChar); for (k = 0; k < 12; k += 2) if (c.LeadByte[k]) SAY("%02X-%02X ", c.LeadByte[k], c.LeadByte[k + 1]); SAY(" name="); sayw(c.CodePageName, (int)wcslen(c.CodePageName)); put_row();
        if (CASE("page_%05d.single_bytes", i)) { WCHAR w[8]; int r, e = 0; char b[1]; o_[0] = 0; for (k = 0; k < 256; k++) { b[0] = (char)k; r = MultiByteToWideChar(i, 0, b, 1, w, 8); if (r == 1) SAY("%04X", w[0]); else { SAY("[%d]", r); if (!r) e = (int)GetLastError(); } if (k % 16 == 15) SAY(" "); } if (e) SAY("error %d", e); put_row(); }
        if (CASE("page_%05d.strict_single_bytes", i)) { WCHAR w[8]; int r, bad = 0; DWORD e = 0; char b[1]; o_[0] = 0; for (k = 0; k < 256; k++) { b[0] = (char)k; SetLastError(77); r = MultiByteToWideChar(i, MB_ERR_INVALID_CHARS, b, 1, w, 8); if (!r) { if (GetLastError() != e) SAY("error %lu: ", e = GetLastError()); SAY("%02X ", k); bad++; } if (bad > 260) break; } SAY("count=%d", bad); put_row(); }
        if (c.MaxCharSize == 2 && CASE("page_%05d.two_bytes", i)) { char b[2]; WCHAR w[4]; int l, r; o_[0] = 0; for (l = 0x80; l < 256; l++) { DWORD h = 2166136261u; if (!IsDBCSLeadByteEx(i, (BYTE)l)) continue; for (k = 0; k < 256; k++) { b[0] = (char)l; b[1] = (char)k; memset(w, 0, sizeof w); r = MultiByteToWideChar(i, 0, b, 2, w, 4); h = fnv(h, &r, 4); h = fnv(h, w, 8); } SAY("%02X:%08lX ", l, h); } put_row(); }
        if (CASE("page_%05d.to_bytes", i)) { DWORD q; int r = 0; o_[0] = 0; for (q = 0; q < 16; q++) { r = WideCharToMultiByte(i, 0, all + q * 4096, 4096, out, sizeof out, NULL, NULL); SAY("%X:%d:%08lX ", (unsigned)q, r, r ? fnv(2166136261u, out, (size_t)r) : GetLastError()); } r = WideCharToMultiByte(i, WC_NO_BEST_FIT_CHARS, all, 65536, out, sizeof out, NULL, NULL); SAY("no best fit:%d:%08lX", r, r ? fnv(2166136261u, out, (size_t)r) : GetLastError()); put_row(); }
        if (CASE("page_%05d.text", i)) { static const WCHAR t[] = { 'A', 0xE9, 0xDF, 0x20AC, 0x416, 0x3B1, 0x5D0, 0x627, 0xE01, 0x3042, 0xFF71, 0x4E2D, 0xAC00, 0xD83D, 0xDE00, 0x2018, 0x2500, 0xD800, 'z' }; BOOL u = 9; int r, z = i == 65000 || i == 65001 || i == 54936; char *p = out; o_[0] = 0; SetLastError(77); r = WideCharToMultiByte(i, 0, t, 19, out, 200, NULL, z ? NULL : &u); if (!r) SAY("error %lu", GetLastError()); while (r-- > 0) SAY("%02X", (BYTE)*p++); SAY(" default used=%d", u); put_row(); }
    }
}
/* ==== case ==== */
static WCHAR (NTAPI *up_)(WCHAR), (NTAPI *down_)(WCHAR);
static WCHAR one(int f, WCHAR c)
{
    WCHAR r[4] = { 0 }; switch (f) { case 0: return (WCHAR)(ULONG_PTR)CharUpperW((WCHAR *)(ULONG_PTR)c); case 1: return (WCHAR)(ULONG_PTR)CharLowerW((WCHAR *)(ULONG_PTR)c); case 2: return up_(c); case 3: return down_ ? down_(c) : c; case 4: return LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, &c, 1, r, 4, NULL, NULL, 0) ? r[0] : c; case 5: return LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, &c, 1, r, 4, NULL, NULL, 0) ? r[0] : c;
    case 6: return LCMapStringEx(L"en-US", LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING, &c, 1, r, 4, NULL, NULL, 0) ? r[0] : c; case 7: return LCMapStringEx(L"en-US", LCMAP_LOWERCASE | LCMAP_LINGUISTIC_CASING, &c, 1, r, 4, NULL, NULL, 0) ? r[0] : c; default: return LCMapStringEx(L"en-US", LCMAP_TITLECASE, &c, 1, r, 4, NULL, NULL, 0) ? r[0] : c; }
}
static void grp_case(int arg)
{
    static const char *const n[] = { "CharUpperW", "CharLowerW", "RtlUpcaseUnicodeChar", "RtlDowncaseUnicodeChar", "LCMAP_UPPERCASE", "LCMAP_LOWERCASE", "LCMAP_UPPERCASE.LINGUISTIC", "LCMAP_LOWERCASE.LINGUISTIC", "LCMAP_TITLECASE" }; int f, b, i; (void)arg; up_ = (WCHAR (NTAPI *)(WCHAR))GET(g_nt, "RtlUpcaseUnicodeChar"); down_ = (WCHAR (NTAPI *)(WCHAR))GET(g_nt, "RtlDowncaseUnicodeChar");
    for (f = 0; f < 9; f++) { DWORD h = 2166136261u; int c = 0; for (b = 0; b < 128; b++) { int any = 0; o_[0] = 0; for (i = b * 512; i < (b + 1) * 512; i++) { WCHAR r = one(f, (WCHAR)i); h = fnv(h, &r, 2); if (r != i) { SAY("%04X>%04X ", i, r); any = 1; c++; } } if (any && CASE("%s.%04X", n[f], b * 512)) put_row(); } if (CASE("%s.all", n[f])) { o_[0] = 0; SAY("changed=%d hash=%08lX", c, h); put_row(); } }
    if (CASE("CompareStringOrdinal.pairs")) { static const WCHAR p[][2] = { { 0x10D0, 0x1C90 }, { 0xA7DA, 0xA7DB }, { 0x1C89, 0x1C8A }, { 0x131, 'I' }, { 0x17F, 'S' }, { 0x1E9E, 0xDF }, { 0x1C5, 0x1C4 }, { 0x2126, 0x3C9 }, { 0x212A, 'k' }, { 0xAB70, 0x13A0 }, { 0x24D0, 0x24B6 }, { 0x3C2, 0x3A3 }, { 0xB5, 0x39C } }; o_[0] = 0; for (i = 0; i < 13; i++) SAY("%04X,%04X=%d ", p[i][0], p[i][1], CompareStringOrdinal(p[i], 1, p[i] + 1, 1, TRUE)); put_row(); }
}
/* ==== locale ==== */
static const struct { const char *n; LCTYPE t; } lc_[] = { { "lcid", LOCALE_ILANGUAGE }, { "parent", 0x6D }, { "scripts", 0x6C }, { "abbrev", LOCALE_SABBREVLANGNAME }, { "short", LOCALE_SSHORTDATE }, { "long", LOCALE_SLONGDATE }, { "time", LOCALE_STIMEFORMAT }, { "shorttime", LOCALE_SSHORTTIME }, { "currency", LOCALE_SCURRENCY }, { "poscurr", LOCALE_ICURRENCY }, { "negcurr", LOCALE_INEGCURR }, { "acp", LOCALE_IDEFAULTANSICODEPAGE }, { "oemcp", LOCALE_IDEFAULTCODEPAGE }, { "calendar", LOCALE_ICALENDARTYPE }, { "optional", LOCALE_IOPTIONALCALENDAR }, { "firstday", LOCALE_IFIRSTDAYOFWEEK }, { "firstweek", LOCALE_IFIRSTWEEKOFYEAR }, { "measure", LOCALE_IMEASURE }, { "yearmonth", LOCALE_SYEARMONTH }, { "monthday", 0x78 }, { "grouping", LOCALE_SGROUPING }, { "decimal", LOCALE_SDECIMAL }, { "thousand", LOCALE_STHOUSAND }, { "list", LOCALE_SLIST }, { "am", LOCALE_SAM }, { "pm", LOCALE_SPM }, { "intl", LOCALE_SINTLSYMBOL } };
static int g_no;
static BOOL CALLBACK each_locale(WCHAR *w, DWORD fl, LPARAM l)
{
    char k[90]; int i; WCHAR b[200]; (void)l; if (!w[0]) strcpy(k, "invariant"); else { for (i = 0; w[i] && i < 85; i++) k[i] = (char)w[i]; k[i] = 0; } g_no++; if (!CASE("%s", k)) return TRUE; o_[0] = 0; SAY("flags=%lX", fl); for (i = 0; i < (int)(sizeof lc_ / sizeof *lc_); i++) { b[0] = 0; SetLastError(77); SAY(" %s=[", lc_[i].n); if (GetLocaleInfoEx(w, lc_[i].t | LOCALE_NOUSEROVERRIDE, b, 200)) sayw(b, (int)wcslen(b)); else SAY("error %lu", GetLastError()); SAY("]"); }
    memset(b, 0, sizeof b); SAY(" fontsignature="); if (GetLocaleInfoEx(w, LOCALE_FONTSIGNATURE, b, 200)) for (i = 0; i < 16; i++) SAY("%04X", b[i]); else SAY("error"); put_row(); return TRUE;
}
static void grp_locale(int arg) { (void)arg; EnumSystemLocalesEx(each_locale, LOCALE_ALL, 0, NULL); if (CASE("count")) { o_[0] = 0; SAY("%d", g_no); put_row(); } }
/* ==== calendar ==== */
static const WCHAR *const cl_[] = { L"ja-JP", L"th-TH", L"ar-SA", L"zh-TW", L"ko-KR", L"he-IL", L"fa-IR", L"de-DE", L"en-US", L"zh-CN", L"dv-MV", L"ar-EG", L"ps-AF", L"fr-CA" };
static const char *cn(int i) { static char b[10]; int k; for (k = 0; cl_[i][k]; k++) b[k] = (char)cl_[i][k]; b[k] = 0; return b; }
static BOOL CALLBACK each_cal(WCHAR *w, CALID c, WCHAR *r, LPARAM l) { (void)r; (void)l; SAY("%lu:", c); sayw(w, (int)wcslen(w)); SAY(" | "); return TRUE; }
static BOOL CALLBACK each_date(WCHAR *w, CALID c, LPARAM l) { (void)l; SAY("%lu:", c); sayw(w, (int)wcslen(w)); SAY(" | "); return TRUE; }
static BOOL CALLBACK each_time(WCHAR *w, LPARAM l) { (void)l; sayw(w, (int)wcslen(w)); SAY(" | "); return TRUE; }
static void grp_calendar(int arg)
{
    static const struct { const char *n; CALTYPE t; } ct[] = { { "names", CAL_SCALNAME }, { "eras", CAL_SERASTRING }, { "abbreviated_eras", CAL_SABBREVERASTRING }, { "offsets", CAL_IYEAROFFSETRANGE }, { "two_digit_year", CAL_ITWODIGITYEARMAX } }; static const struct { const char *n; DWORD f; const WCHAR *p; } df[] = { { "short", DATE_SHORTDATE, NULL }, { "long", DATE_LONGDATE, NULL }, { "short.alternate", DATE_SHORTDATE | DATE_USE_ALT_CALENDAR, NULL }, { "long.alternate", DATE_LONGDATE | DATE_USE_ALT_CALENDAR, NULL }, { "gg_yyyy_MMMM", 0, L"gg yyyy MMMM d" }, { "gg_y.alternate", DATE_USE_ALT_CALENDAR, L"gg y yy yyyy MMMM d" }, { "yearmonth", DATE_YEARMONTH, NULL }, { "yearmonth.alternate", DATE_YEARMONTH | DATE_USE_ALT_CALENDAR, NULL }, { "monthday", 0x80, NULL } };
    static const SYSTEMTIME d[] = { { 2026, 12, 0, 24, 3, 4, 5, 0 }, { 1989, 1, 0, 7, 0, 0, 0, 0 }, { 2019, 5, 0, 1, 13, 0, 0, 0 } }; int i, k, j; (void)arg;
    for (i = 0; i < 14; i++) {
        for (k = 0; k < 5; k++) if (CASE("%s.EnumCalendarInfoExEx.%s", cn(i), ct[k].n)) { o_[0] = 0; SetLastError(77); if (!EnumCalendarInfoExEx(each_cal, cl_[i], ENUM_ALL_CALENDARS, NULL, ct[k].t, 0)) SAY("error %lu", GetLastError()); put_row(); }
        for (k = 1; k <= 24; k++) if (CASE("%s.GetCalendarInfoEx.calendar_%02d", cn(i), k)) { WCHAR b[200] = { 0 }; DWORD v = 77; static const CALTYPE t[] = { CAL_SCALNAME, CAL_SERASTRING, CAL_SMONTHNAME1, CAL_SMONTHNAME13, CAL_SSHORTDATE, CAL_SLONGDATE }; o_[0] = 0; for (j = 0; j < 6; j++) { b[0] = 0; SetLastError(77); if (GetCalendarInfoEx(cl_[i], k, NULL, t[j], b, 200, NULL)) sayw(b, (int)wcslen(b)); else SAY("error %lu", GetLastError()); SAY(" | "); } if (GetCalendarInfoEx(cl_[i], k, NULL, CAL_ITWODIGITYEARMAX | CAL_RETURN_NUMBER, NULL, 0, &v)) SAY("%lu", v); put_row(); }
        for (k = 0; k < 9; k++) if (CASE("%s.GetDateFormatEx.%s", cn(i), df[k].n)) { o_[0] = 0; for (j = 0; j < 3; j++) { WCHAR b[200]; SetLastError(77); if (GetDateFormatEx(cl_[i], df[k].f, &d[j], df[k].p, b, 200, NULL)) sayw(b, (int)wcslen(b)); else SAY("error %lu", GetLastError()); SAY(" | "); } put_row(); }
        for (k = 0; k < 4; k++) if (CASE("%s.EnumDateFormatsExEx.%d", cn(i), 1 << k)) { static const DWORD f[] = { 1, 2, 8, 0x80 }; o_[0] = 0; SetLastError(77); if (!EnumDateFormatsExEx(each_date, cl_[i], f[k], 0)) SAY("error %lu", GetLastError()); put_row(); }
        for (k = 0; k < 2; k++) if (CASE("%s.EnumTimeFormatsEx.%s", cn(i), k ? "short" : "long")) { o_[0] = 0; SetLastError(77); if (!EnumTimeFormatsEx(each_time, cl_[i], k ? TIME_NOSECONDS : 0, 0)) SAY("error %lu", GetLastError()); put_row(); }
    }
}
/* ==== time ==== */
static void grp_time(int arg)
{
    static const WCHAR *const p[] = { NULL, L"HH 'h' mm 'min' ss 's'", L"HH:mm:ss", L"ss.mm.HH", L"tt h.mm.ss 'x'", L"HH'h'mm'm'ss", L"mm:ss tt", L"ss" }; static const DWORD f[] = { 0, TIME_NOSECONDS, TIME_NOMINUTESORSECONDS, TIME_NOTIMEMARKER, TIME_FORCE24HOURFORMAT, TIME_NOSECONDS | TIME_FORCE24HOURFORMAT, TIME_NOSECONDS | TIME_NOTIMEMARKER }; static const WCHAR *const l[] = { L"fr-CA", L"en-US", L"ko-KR", L"zh-TW", L"bg-BG", L"de-DE", L"ja-JP" }; static const SYSTEMTIME s = { 2026, 12, 4, 24, 15, 4, 5, 6 }; int i, j, k; (void)arg;
    for (i = 0; i < 7; i++) for (j = 0; j < 8; j++) if (CASE("%ls.picture_%d", l[i], j)) { o_[0] = 0; for (k = 0; k < 7; k++) { WCHAR b[100]; SetLastError(77); SAY("%lX=", f[k]); if (GetTimeFormatEx(l[i], f[k], &s, p[j], b, 100)) sayw(b, (int)wcslen(b)); else SAY("error %lu", GetLastError()); SAY(" "); } put_row(); }
}
/* ==== find ==== */
static void grp_find(int arg)
{
    static const struct { const char *n; const WCHAR *t, *v; } c[] = { { "case", L"xABCx", L"abc" }, { "width", L"x\xFF21\xFF22x", L"AB" }, { "half_kana", L"x\xFF76\xFF9Ex", L"\x30AC" }, { "hiragana_katakana", L"x\x304B\x304Dx", L"\x30AB\x30AD" }, { "combining", L"xe\x301x", L"\xE9" }, { "without_accent", L"x\xE9x", L"e" }, { "symbols", L"xa-bx", L"ab" }, { "apostrophe", L"xco-opx", L"coop" }, { "sharp_s", L"xstra\xDF" L"ex", L"strasse" }, { "ligature", L"x\xE6x", L"ae" }, { "soft_hyphen", L"xa\xAD" L"bx", L"ab" }, { "zero_width", L"xa\x200D" L"bx", L"ab" }, { "digits", L"x\x0661\x0662x", L"12" }, { "turkish", L"xI\x130x", L"ii" }, { "small_kana", L"x\x3063x", L"\x3064" }, { "long_mark", L"x\x30AB\x30FCx", L"\x30AB\x30A2" }, { "empty_value", L"abc", L"" }, { "twice", L"abcabc", L"ABC" }, { "kanji_width", L"x\x3000x", L" " }, { "superscript", L"x\xB2x", L"2" } };
    static const DWORD f[] = { 0, NORM_IGNORECASE, NORM_IGNORENONSPACE, NORM_IGNORESYMBOLS, NORM_IGNOREWIDTH, NORM_IGNOREKANATYPE, LINGUISTIC_IGNORECASE, LINGUISTIC_IGNOREDIACRITIC, NORM_LINGUISTIC_CASING, NORM_LINGUISTIC_CASING | NORM_IGNORECASE, NORM_LINGUISTIC_CASING | LINGUISTIC_IGNORECASE, SORT_STRINGSORT, SORT_DIGITSASNUMBERS, NORM_IGNORECASE | NORM_IGNOREWIDTH | NORM_IGNOREKANATYPE, NORM_IGNORECASE | NORM_IGNOREWIDTH | NORM_IGNOREKANATYPE | NORM_IGNORENONSPACE | NORM_IGNORESYMBOLS, 0x40000000 }; static const WCHAR *const l[] = { L"en-US", L"ja-JP", L"tr-TR", L"" }; int i, j, k; (void)arg;
    for (k = 0; k < 4; k++) for (i = 0; i < 20; i++) { int nt = (int)wcslen(c[i].t), nv = (int)wcslen(c[i].v);
        if (CASE("%ls.FindNLSStringEx.%s", k == 3 ? L"invariant" : l[k], c[i].n)) { static const DWORD w[] = { FIND_FROMSTART, FIND_FROMEND, FIND_STARTSWITH, FIND_ENDSWITH }; int d, r, z; o_[0] = 0; for (j = 0; j < 16; j++) { SAY("%lX=", f[j]); for (d = 0; d < 4; d++) { z = 77; SetLastError(77); r = FindNLSStringEx(l[k], w[d] | f[j], c[i].t, nt, c[i].v, nv, &z, NULL, NULL, 0); if (r < 0) SAY("-1/%lu ", GetLastError()); else SAY("%d+%d ", r, z); } } put_row(); }
        if (CASE("%ls.CompareStringEx.%s", k == 3 ? L"invariant" : l[k], c[i].n) && nt >= 2) { int r; o_[0] = 0; for (j = 0; j < 16; j++) { SetLastError(77); r = CompareStringEx(l[k], f[j], c[i].t + 1, nt - 2, c[i].v, nv, NULL, NULL, 0); SAY("%lX=%d", f[j], r); if (!r) SAY("/%lu", GetLastError()); SAY(" "); } put_row(); }
    }
}
/* ==== hash ==== */
static void grp_hash(int arg)
{
    static const WCHAR *const t[] = { L"abc", L"ABC", L"a-b-c", L"\xE9", L"e\x301", L"", L"\xFF41" L"bc", L"abc ", L"co-op", L"coop" }; static const DWORD f[] = { 0, NORM_IGNORECASE, NORM_IGNORENONSPACE, NORM_IGNORESYMBOLS, NORM_IGNOREWIDTH, LINGUISTIC_IGNORECASE, NORM_IGNORECASE | NORM_IGNOREWIDTH, LCMAP_BYTEREV, LCMAP_SORTKEY, LCMAP_UPPERCASE, SORT_STRINGSORT, LCMAP_SORTHANDLE }; int i, j, k; (void)arg;
    for (k = 0; k < 2; k++) for (i = 0; i < 10; i++) if (CASE("%s.text_%d", k ? "LCMAP_SORTHASH_20000000" : "LCMAP_HASH", i)) { o_[0] = 0; for (j = 0; j < 12; j++) { BYTE b[64]; int r; memset(b, 0x77, sizeof b); SetLastError(77); r = LCMapStringEx(L"en-US", (k ? 0x20000000 : 0x00040000) | f[j], t[i], (int)wcslen(t[i]), (WCHAR *)b, 60, NULL, NULL, 0); if (!r) SAY("%lX=0/%lu ", f[j], GetLastError()); else { int q; SAY("%lX=%d:", f[j], r); for (q = 0; q < 8; q++) SAY("%02X", b[q]); SAY(" "); } } put_row(); }
    for (i = -1; i <= 10; i++) if (CASE("LCMAP_HASH.size_%d", i)) { BYTE b[64]; int r; memset(b, 0x77, sizeof b); SetLastError(77); r = LCMapStringEx(L"en-US", 0x00040000, L"abc", 3, (WCHAR *)b, i, NULL, NULL, 0); o_[0] = 0; SAY("%d/%lu %02X%02X%02X%02X%02X", r, GetLastError(), b[0], b[1], b[2], b[3], b[4]); put_row(); }
    if (CASE("LCMAP_HASH.no_buffer")) { int r; SetLastError(77); r = LCMapStringEx(L"en-US", 0x00040000, L"abc", 3, NULL, 0, NULL, NULL, 0); o_[0] = 0; SAY("%d/%lu", r, GetLastError()); put_row(); }
}
/* ==== idn, chinese ==== */
static void grp_idn(int arg)
{
    static const WCHAR *const t[] = { L"fa\xDF.de", L"\x3B2\x3CC\x3BB\x3BF\x3C2.gr", L"a\x200D" L"b", L"\x0915\x094D\x200D\x0937", L"a..b", L"a.b.", L".a", L"", L".", L"xn--fa-hia.de", L"XN--FA-HIA.DE", L"\x130.tr", L"\x3002" L"a\x3002" L"b", L"\xFF0E", L"a_b.c", L"-a.b", L"a-.b", L"ab--c.d", L"xn--\xE9", L"\xE9\x5D0", L"\x378.a", L"\xD83D\xDE00.a", L"0123456789012345678901234567890123456789012345678901234567890123.a", L"a b", L"xn--", L"xn--a" }; static const DWORD f[] = { 0, 1, 2, 4, 3, 7 }; HMODULE m = LoadLibraryW(L"normaliz.dll"); typedef int (WINAPI *idn_t)(DWORD, LPCWSTR, int, LPWSTR, int); idn_t a = (idn_t)GET(m, "IdnToAscii"), u = (idn_t)GET(m, "IdnToUnicode"), p = (idn_t)GET(m, "IdnToNameprepUnicode"); int i, j, k, r; WCHAR b[200]; (void)arg;
    for (k = 0; k < 3; k++) for (i = 0; i < 26; i++) if (CASE("%s.text_%02d", !k ? "IdnToAscii" : k == 1 ? "IdnToUnicode" : "IdnToNameprepUnicode", i)) { o_[0] = 0; for (j = 0; j < 6; j++) { SetLastError(77); r = (!k ? a : k == 1 ? u : p)(f[j], t[i], -1, b, 200); SAY("%lX=", f[j]); if (r) sayw(b, r > 0 ? r - 1 : 0); else SAY("0/%lu", GetLastError()); SAY(" "); } put_row(); }
}
static void grp_chinese(int arg)
{
    static const WCHAR *const t[] = { L"\x5934\x53D1", L"\x7687\x540E", L"\x9762\x5305", L"\x53D1\x5C55", L"\x53D1", L"\x540E", L"\x9762", L"\x5E72\x71E5", L"\x5E72\x90E8", L"\x91CC", L"\x516C\x91CC", L"\x4E91", L"\x982D\x9AEE", L"\x9EB5\x5305", L"\x7687\x540E" }; int i, k, r; WCHAR b[20]; (void)arg;
    for (i = 0; i < 15; i++) for (k = 0; k < 2; k++) if (CASE("%s.text_%02d", k ? "simplified" : "traditional", i)) { o_[0] = 0; r = LCMapStringEx(L"zh-CN", k ? LCMAP_SIMPLIFIED_CHINESE : LCMAP_TRADITIONAL_CHINESE, t[i], -1, b, 20, NULL, NULL, 0); sayw(t[i], (int)wcslen(t[i])); SAY(" gives "); sayw(b, r > 0 ? r - 1 : 0); put_row(); }
    for (k = 0; k < 2; k++) { int q; for (q = 0; q < 0x5200; q += 0x100) { int any = 0; o_[0] = 0; for (i = 0x4E00 + q; i < 0x4E00 + q + 0x100; i++) { WCHAR c = (WCHAR)i; if (LCMapStringEx(L"zh-CN", k ? LCMAP_SIMPLIFIED_CHINESE : LCMAP_TRADITIONAL_CHINESE, &c, 1, b, 20, NULL, NULL, 0) == 1 && b[0] != c) { SAY("%04X>%04X ", c, b[0]); any = 1; } } if (any && CASE("%s.block_%04X", k ? "simplified" : "traditional", 0x4E00 + q)) put_row(); } }
}
static const Group groups[] = { { "pages", grp_pages, 0, 0, 25000 }, { "case", grp_case, 0, 0, 8000 }, { "locale", grp_locale, 0, 0, 14000 }, { "calendar", grp_calendar, 0, 0, 10000 }, { "time", grp_time, 0, 0, 5000 }, { "find", grp_find, 0, 0, 5000 }, { "hash", grp_hash, 0, 0, 5000 }, { "idn", grp_idn, 0, 0, 5000 }, { "chinese", grp_chinese, 0, 0, 5000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440nls"); }
