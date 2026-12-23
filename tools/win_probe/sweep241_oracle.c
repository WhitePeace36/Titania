/*
 * sweep241_oracle.c - suite "q1440crtn": question 300, numbers and locales of the two C runtimes (both loaded by name).
 *   loc      (a) every locale of EnumSystemLocalesEx: the values that numbers are written with
 *   conv     (b) sscanf %ls %c %[ of bytes that are no whole character; swscanf %hs of what the code page lacks
 *   errno    (c) errno behind _wtof, _atof_l, _wtof_l
 *   digits   (d) how many digits scanf and strtod read
 *   names    (e) setlocale with a language tag and a code page
 *   gcvt     (f) _gcvt, _gcvt_s: the text and the bytes behind it
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <locale.h>
static HMODULE lib[2]; static const char *const ln[] = { "ucrtbase", "msvcrt" };
static void libs(void) { lib[0] = LoadLibraryW(L"ucrtbase.dll"); lib[1] = LoadLibraryW(L"msvcrt.dll"); }
static char c_o[5500];
static void c_say(const char *f, ...) { va_list a; size_t n = strlen(c_o); va_start(a, f); vsnprintf(c_o + n, sizeof c_o - n, f, a); va_end(a); }
static void c_hex(const void *p, int n) { int i; for (i = 0; i < n; i++) c_say("%02X", ((const BYTE *)p)[i]); }
static void c_wide(const WCHAR *w) { for (; *w; w++) if (*w > 32 && *w < 127 && *w != '\\') c_say("%c", *w); else c_say("\\%04X", *w); }

static BOOL CALLBACK l_one(LPWSTR name, DWORD fl, LPARAM lp)
{
    static const struct { const char *n; LCTYPE t; } v[] = { { "dec", 0x0E }, { "thou", 0x0F }, { "mondec", 0x16 }, { "monthou", 0x17 }, { "neg", 0x51 }, { "pos", 0x50 }, { "percent", 0x76 }, { "permille", 0x77 }, { "list", 0x0C }, { "native", 0x13 } }; WCHAR w[100]; DWORD d; int i; char n[90]; (void)fl; (void)lp;
    for (i = 0; name[i] && i < 80; i++) n[i] = (char)name[i]; n[i] = 0; if (!CASE("%s", n[0] ? n : "invariant")) return TRUE; c_o[0] = 0;
    for (i = 0; i < 10; i++) { SetLastError(0); c_say("%s=", v[i].n); if (GetLocaleInfoEx(name, v[i].t | 0x80000000, w, 100)) c_wide(w); else c_say("error_%lu", GetLastError()); c_say(" "); }
    for (i = 0; i < 2; i++) { d = 0; if (GetLocaleInfoEx(name, (i ? 0x100Au : 0x1014u) | 0x20000000 | 0x80000000, (WCHAR *)&d, 2)) c_say("%s=%lu ", i ? "paper" : "digits", d); else c_say("%s=error_%lu ", i ? "paper" : "digits", GetLastError()); }
    g_ret = 0; g_err = SEED; ROW("%s", c_o); return TRUE;
}
static void grp_loc(int arg) { (void)arg; EnumSystemLocalesEx(l_one, 0, 0, NULL); }

typedef int (__cdecl *sscanf_t)(const char *, const char *, ...); typedef int (__cdecl *swscanf_t)(const WCHAR *, const WCHAR *, ...); typedef char *(__cdecl *setloc_t)(int, const char *); typedef int *(__cdecl *errno_t_)(void);
typedef int (__cdecl *vss_t)(unsigned __int64, const char *, size_t, const char *, void *, va_list); typedef int (__cdecl *vsw_t)(unsigned __int64, const WCHAR *, size_t, const WCHAR *, void *, va_list);
static int l_dll; static int er_(void) { return *((errno_t_)GET(lib[l_dll], "_errno"))(); } static void er0(void) { *((errno_t_)GET(lib[l_dll], "_errno"))() = 0; }
/* ucrtbase has no sscanf of its own, only the common function; options 1: the _s form (CRT_INTERNAL_SCANF_SECURECRT), 4: legacy wide specifiers */
static int l_ss(int secure, const char *in, const char *f, ...) { va_list a; int r; va_start(a, f); if (l_dll) { typedef int (__cdecl *vs_t)(const char *, const char *, void *, void *, void *, void *); void *x = va_arg(a, void *), *y = va_arg(a, void *), *z = va_arg(a, void *), *w = va_arg(a, void *); r = ((vs_t)GET(lib[1], secure ? "sscanf_s" : "sscanf"))(in, f, x, y, z, w); } else r = ((vss_t)GET(lib[0], "__stdio_common_vsscanf"))(secure ? 1 : 0, in, (size_t)-1, f, NULL, a); va_end(a); return r; }
static int l_sw(int secure, const WCHAR *in, const WCHAR *f, ...) { va_list a; int r; va_start(a, f); if (l_dll) { typedef int (__cdecl *vs_t)(const WCHAR *, const WCHAR *, void *, void *, void *, void *); void *x = va_arg(a, void *), *y = va_arg(a, void *), *z = va_arg(a, void *), *w = va_arg(a, void *); r = ((vs_t)GET(lib[1], secure ? "swscanf_s" : "swscanf"))(in, f, x, y, z, w); } else r = ((vsw_t)GET(lib[0], "__stdio_common_vswscanf"))(secure ? 1 : 0, in, (size_t)-1, f, NULL, a); va_end(a); return r; }
static void grp_conv(int arg)
{
    static const struct { const char *loc, *n, *in; } t[] = { { "ar-EG.UTF-8", "C3A978", "\xC3\xA9x" }, { "ar-EG.UTF-8", "E282AC78", "\xE2\x82\xACx" }, { "ar-EG.UTF-8", "F09F988078", "\xF0\x9F\x98\x80x" }, { "ar-EG.UTF-8", "C32078", "\xC3 x" }, { "ar-EG.UTF-8", "C3", "\xC3" }, { "ar-EG.UTF-8", "FF78", "\xFFx" }, { "ar-EG.UTF-8", "EDA08078", "\xED\xA0\x80x" }, { "Japanese_Japan.932", "834178", "\x83\x41x" }, { "Japanese_Japan.932", "B178", "\xB1x" }, { "Japanese_Japan.932", "832078", "\x83 x" }, { "Japanese_Japan.932", "83", "\x83" }, { "C", "C3A978", "\xC3\xA9x" } };
    static const char *const f[] = { "%ls%n", "%lc%n", "%l[^z]%n", "%2ls%n" }; int k, j; (void)arg; libs();
    for (l_dll = 0; l_dll < 2; l_dll++) for (k = 0; k < 12; k++) for (j = 0; j < 4; j++) { WCHAR b[16]; int n = -1, r, i; const char *s; if (!CASE("sscanf.%s.%s.%s.%s", ln[l_dll], t[k].loc, t[k].n, j == 0 ? "%ls" : j == 1 ? "%lc" : j == 2 ? "%l[" : "%2ls")) continue; c_o[0] = 0; s = ((setloc_t)GET(lib[l_dll], "setlocale"))(0, t[k].loc); memset(b, 0x55, sizeof b); er0(); CALL(l_ss(0, t[k].in, f[j], b, &n, NULL, NULL)); r = (int)g_ret; for (i = 0; i < 16 && b[i] != 0x5555; i++) c_say("%04X ", b[i]); g_ret = r; g_err = SEED; ROW("setlocale=%s n=%d errno=%d units:%s", s ? "ok" : "NULL", n, er_(), c_o); }
    { static const WCHAR *const in[] = { L"a\u20ACb", L"\u20ACab", L"a\u00E9b", L"a\u0100b" }; static const char *const nn[] = { "a20ACb", "20ACab", "aE9b", "a0100b" }; static const WCHAR *const fm[] = { L"%hs%n", L"%hc%n", L"%h[^z]%n" }; int q; for (l_dll = 0; l_dll < 2; l_dll++) for (q = 0; q < 2; q++) for (k = 0; k < 4; k++) for (j = 0; j < 3; j++) { char b[24]; int n = -1, r; if (!CASE("swscanf%s.%s.C.%s.%s", q ? "_s_room_8" : "", ln[l_dll], nn[k], j == 0 ? "%hs" : j == 1 ? "%hc" : "%h[")) continue; c_o[0] = 0; memset(b, 0x55, sizeof b); er0(); if (q) CALL(l_sw(1, in[k], fm[j], b, (void *)(ULONG_PTR)8, &n, NULL)); else CALL(l_sw(0, in[k], fm[j], b, &n, NULL, NULL)); r = (int)g_ret; c_hex(b, 12); g_ret = r; g_err = SEED; ROW("n=%d errno=%d bytes:%s", n, er_(), c_o); if (g_exc) NEXT_PROCESS(); } }
}
static void grp_errno(int arg)
{
    static const char *const v[] = { "1e400", "1e-400", "-1e400", "1.5", "x", "NULL" }; int k, f; (void)arg; libs();
    for (l_dll = 0; l_dll < 2; l_dll++) for (f = 0; f < 6; f++) for (k = 0; k < 6; k++) {
        static const char *const fn[] = { "_wtof", "_atof_l", "_wtof_l", "atof", "strtod", "wcstod" }; WCHAR w[20]; const char *a = k == 5 ? NULL : v[k]; const WCHAR *wp = a ? w : NULL; volatile double d = 7; void *p = GET(lib[l_dll], fn[f]); int i; for (i = 0; v[k][i]; i++) w[i] = (BYTE)v[k][i]; w[i] = 0; if (!CASE("errno.%s.%s.%s", ln[l_dll], fn[f], v[k])) continue; if (!p) { SKIPROW("no_export"); continue; } er0(); c_o[0] = 0;
        switch (f) { case 0: CALL((d = ((double(__cdecl *)(const WCHAR *))p)(wp), 0)); break; case 1: CALL((d = ((double(__cdecl *)(const char *, void *))p)(a, NULL), 0)); break; case 2: CALL((d = ((double(__cdecl *)(const WCHAR *, void *))p)(wp, NULL), 0)); break; case 3: CALL((d = ((double(__cdecl *)(const char *))p)(a), 0)); break; case 4: CALL((d = ((double(__cdecl *)(const char *, char **))p)(a, NULL), 0)); break; default: CALL((d = ((double(__cdecl *)(const WCHAR *, WCHAR **))p)(wp, NULL), 0)); }
        { double q = d; ULONGLONG u; memcpy(&u, &q, 8); g_err = SEED; ROW("value=%016llX errno=%d", u, er_()); } if (g_exc) NEXT_PROCESS(); }
}
static void grp_digits(int arg)
{
    static const char all[] = "1.00000000000000011102230246251565404236316680908203125"; static char s[24][80]; int n = 0, k, f; static const char *const fl[] = { "1.000000059604644775390625", "1.0000000596046447753906251", "1.00000005960464477539062501", "1.00000017881393432617187500", "1.000000178813934326171875001", "1.0000001788139343261718749999" }; (void)arg; libs();
    for (k = 0; k < 6; k++) strcpy(s[n++], fl[k]); for (k = 0; k < 5; k++) { static const int cut[] = { 24, 25, 26, 40, 60 }; int m = (int)strlen(all); if (cut[k] + 1 < m) m = cut[k] + 1; memcpy(s[n], all, (size_t)m); s[n][m] = 0; n++; } sprintf(s[n++], "%s1", all); sprintf(s[n++], "%s0001", all); strcpy(s[n++], "9007199254740993"); strcpy(s[n++], "9007199254740993.00000000000000000001"); strcpy(s[n++], "2.2250738585072011e-308"); strcpy(s[n++], "123456789012345678901234567890e-10");
    for (l_dll = 0; l_dll < 2; l_dll++) for (f = 0; f < 5; f++) for (k = 0; k < n; k++) { static const char *const fn[] = { "sscanf_%f", "sscanf_%lf", "strtod", "wcstod", "atof" }; if (!CASE("digits.%s.%s.%s", ln[l_dll], fn[f], s[k])) continue; { float x = 0; double d = 0; WCHAR w[80]; int i; ULONGLONG u; DWORD v; for (i = 0; s[k][i]; i++) w[i] = (BYTE)s[k][i]; w[i] = 0;
        if (f == 0) l_ss(0, s[k], "%f", &x, NULL, NULL, NULL); else if (f == 1) l_ss(0, s[k], "%lf", &d, NULL, NULL, NULL); else if (f == 2) d = ((double(__cdecl *)(const char *, char **))GET(lib[l_dll], "strtod"))(s[k], NULL); else if (f == 3) d = ((double(__cdecl *)(const WCHAR *, WCHAR **))GET(lib[l_dll], "wcstod"))(w, NULL); else d = ((double(__cdecl *)(const char *))GET(lib[l_dll], "atof"))(s[k]); memcpy(&v, &x, 4); memcpy(&u, &d, 8); g_ret = 0; g_err = SEED; if (!f) ROW("%08lX", v); else ROW("%016llX", u); } }
}
static void grp_names(int arg)
{
    static const char *const n[] = { "en-US.1252", "en-US.ACP", "en-US.OCP", "en-US.65001", "en_US.1252", "en-US.437", "en-US", "en-US.UTF-8", "en-US.utf8", "en_US.UTF-8", "de-DE.1252", "de-DE", "en-US.1", "en-US.", ".1252", ".ACP", ".OCP", ".65001", ".UTF-8", "English_United States.1252", "english", "sr-Latn-RS.1250", "zz-ZZ", "" }; int k; (void)arg; libs();
    for (l_dll = 0; l_dll < 2; l_dll++) for (k = 0; k < 24; k++) { char *s; if (!CASE("setlocale.%s.\"%s\"", ln[l_dll], n[k])) continue; ((setloc_t)GET(lib[l_dll], "setlocale"))(0, "C"); er0(); s = ((setloc_t)GET(lib[l_dll], "setlocale"))(0, n[k]); g_ret = s != NULL; g_err = SEED; ROW("%s errno=%d", s ? s : "NULL", er_()); }
}
static void grp_gcvt(int arg)
{
    static const double v[] = { 1.5, -1.5, 0, 0.1, 0.01, 0.001, 0.0001, 100000, 1e10, 123456.789, 99999.5, 1e100, 1e-100 }; int k, f; (void)arg; libs();
    for (l_dll = 0; l_dll < 2; l_dll++) for (f = 0; f < 4; f++) for (k = 0; k < 13; k++) { char b[24]; static const char *const fn[] = { "_gcvt", "_gcvt_s.size_7", "_gcvt_s.size_8", "_gcvt_s.size_24" }; static const size_t z[] = { 0, 7, 8, 24 }; void *p = GET(lib[l_dll], f ? "_gcvt_s" : "_gcvt"); if (!CASE("%s.%s.%g.5_digits", ln[l_dll], fn[f], v[k])) continue; if (!p) { SKIPROW("no_export"); continue; } c_o[0] = 0; memset(b, 0x55, sizeof b); er0(); if (!f) CALL(((char *(__cdecl *)(double, int, char *))p)(v[k], 5, b) == b); else CALL(((int(__cdecl *)(char *, size_t, double, int))p)(b, z[f], v[k], 5)); c_hex(b, 16); b[23] = 0; g_err = SEED; ROW("\"%s\" errno=%d bytes:%s", b[0] && b[0] != 0x55 ? strtok(b, "U") : "", er_(), c_o); if (g_exc) NEXT_PROCESS(); }
}
#ifndef Q241_PART
static const Group groups[] = { { "conv", grp_conv, 0, 0, 12000 }, { "errno", grp_errno, 0, 0, 10000 }, { "digits", grp_digits, 0, 0, 10000 }, { "names", grp_names, 0, 0, 10000 }, { "gcvt", grp_gcvt, 0, 0, 10000 }, { "loc", grp_loc, 0, 0, 20000 } };
int main(int argc, char **argv) { (void)guarded; (void)grp_env; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440crtn"); }
#endif
