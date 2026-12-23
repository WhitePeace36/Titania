/*
 * sweep221_oracle.c - suite "q1440crtn": question 274, numbers and locales in ucrtbase.dll and msvcrt.dll, called through GetProcAddress.
 *   point   (a) (b)  U+066B in the code pages, localeconv
 *   print   (c)      what printf, wprintf and _gcvt write for 1.5, as bytes and units
 *   scan    (d)      what strtod, wcstod, atof, _wtof, sscanf, swscanf and fscanf read; values are written times 1000
 *   chars   (e)      %ls and %hs with the locale of the _l function while the current one is "C"
 *   small   (f)      %f rounded once, errno of overflow and underflow
 *   zeros   (g)      5000 zeros and a digit
 *   status  (h)      _statusfp after floor ... rint of a denormal
 *   streams (i)      msvcirt.dll
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <float.h>
#include <locale.h>
#define SAY(...) snprintf(o + strlen(o), sizeof o - strlen(o), __VA_ARGS__)
static const char *const dn[] = { "ucrtbase", "msvcrt" };
static HMODULE g_dll[2];
static void *sym(int d, const char *n) { if (!g_dll[d]) g_dll[d] = LoadLibraryA(d ? "msvcrt.dll" : "ucrtbase.dll"); return GET(g_dll[d], n); }
static const struct { int d; const char *n; } lo[] = { { 0, "C" }, { 0, "ar-EG" }, { 0, "fa-IR.1256" }, { 0, "fa-IR.UTF-8" }, { 0, "ar-EG.UTF-8" }, { 0, "de-DE" }, { 0, "de-DE.UTF-8" }, { 1, "C" }, { 1, "Arabic_Egypt.1256" }, { 1, "Persian_Iran.1256" }, { 1, "German_Germany.1252" } };
#define NLO 11
static void WINAPIV quiet(const WCHAR *a, const WCHAR *b, const WCHAR *c, unsigned l, uintptr_t r) { (void)a; (void)b; (void)c; (void)l; (void)r; }
static char *set_loc(int d, const char *n) { PF(char *, (__cdecl *f))(int, const char *) = sym(d, "setlocale"); return f ? f(LC_ALL, n) : NULL; }
/* mode 0: a locale for the _l functions, the current one stays "C"; mode 1: the current one */
static int start(int i, int mode, void **l) { PF(void *, (__cdecl *c))(int, const char *) = sym(lo[i].d, "_create_locale"); PF(void *, (__cdecl *h))(void *) = sym(lo[i].d, "_set_invalid_parameter_handler"); if (h) h((void *)quiet); *l = NULL; set_loc(lo[i].d, "C"); if (mode) return set_loc(lo[i].d, lo[i].n) != NULL; *l = c ? c(LC_ALL, lo[i].n) : NULL; return *l != NULL; }
static void stop(int i, void *l) { PF(void, (__cdecl *f))(void *) = sym(lo[i].d, "_free_locale"); if (l && f) f(l); set_loc(lo[i].d, "C"); }
static const char *const mn[] = { "_l", "setlocale" };
static const char *num(double v) { static char b[8][40]; static int n; char *p = b[n++ & 7]; if (v == -77) return "untouched"; if (v != v) return "nan"; if (v > 1e15 || v < -1e15) return v > 0 ? "huge" : "-huge"; sprintf(p, "%lld", (long long)(v * 1000 + (v < 0 ? -0.5 : 0.5))); return p; }
static const char *hex8(const char *s, int n) { static char b[4][200]; static int k; char *p = b[k++ & 3]; int i, m = 0; p[0] = 0; for (i = 0; i < 60 && (n < 0 ? s[i] : i < n); i++) m += sprintf(p + m, "%s%02X", i ? " " : "", (BYTE)s[i]); return m ? p : "empty"; }
static const char *hex16(const WCHAR *s) { static char b[4][300]; static int k; char *p = b[k++ & 3]; int i, m = 0; p[0] = 0; for (i = 0; i < 55 && s[i]; i++) m += sprintf(p + m, "%s%04X", i ? " " : "", s[i]); return m ? p : "empty"; }

static int pr(int d, void *l, char *b, const char *f, ...) { va_list a; int r = -99; va_start(a, f); if (!d) { PF(int, (__cdecl *u))(uint64_t, char *, size_t, const char *, void *, va_list) = sym(0, "__stdio_common_vsprintf"); if (u) r = u(0, b, 100, f, l, a); } else { double v = va_arg(a, double); PF(int, (__cdecl *ml))(char *, size_t, const char *, void *, ...) = sym(1, "_snprintf_l"); PF(int, (__cdecl *m))(char *, size_t, const char *, ...) = sym(1, "_snprintf"); if (l && ml) r = ml(b, 100, f, l, v); else if (!l && m) r = m(b, 100, f, v); } va_end(a); return r; }
static int prw(int d, void *l, WCHAR *b, const WCHAR *f, ...) { va_list a; int r = -99; va_start(a, f); if (!d) { PF(int, (__cdecl *u))(uint64_t, WCHAR *, size_t, const WCHAR *, void *, va_list) = sym(0, "__stdio_common_vswprintf"); if (u) r = u(0, b, 100, f, l, a); } else { double v = va_arg(a, double); PF(int, (__cdecl *ml))(WCHAR *, size_t, const WCHAR *, void *, ...) = sym(1, "_snwprintf_l"); PF(int, (__cdecl *m))(WCHAR *, size_t, const WCHAR *, ...) = sym(1, "_snwprintf"); if (l && ml) r = ml(b, 100, f, l, v); else if (!l && m) r = m(b, 100, f, v); } va_end(a); return r; }
/* two outputs each; -99: no such export */
static int sc(int d, void *l, const char *s, const char *f, ...) { va_list a; int r = -99; void *p, *q; va_start(a, f); p = va_arg(a, void *); q = va_arg(a, void *); va_end(a); va_start(a, f); if (!d) { PF(int, (__cdecl *u))(uint64_t, const char *, size_t, const char *, void *, va_list) = sym(0, "__stdio_common_vsscanf"); if (u) r = u(0, s, (size_t)-1, f, l, a); } else { PF(int, (__cdecl *ml))(const char *, const char *, void *, ...) = sym(1, "_sscanf_l"); PF(int, (__cdecl *m))(const char *, const char *, ...) = sym(1, "sscanf"); if (l && ml) r = ml(s, f, l, p, q); else if (!l && m) r = m(s, f, p, q); } va_end(a); return r; }
static int scw(int d, void *l, const WCHAR *s, const WCHAR *f, ...) { va_list a; int r = -99; void *p, *q; va_start(a, f); p = va_arg(a, void *); q = va_arg(a, void *); va_end(a); va_start(a, f); if (!d) { PF(int, (__cdecl *u))(uint64_t, const WCHAR *, size_t, const WCHAR *, void *, va_list) = sym(0, "__stdio_common_vswscanf"); if (u) r = u(0, s, (size_t)-1, f, l, a); } else { PF(int, (__cdecl *ml))(const WCHAR *, const WCHAR *, void *, ...) = sym(1, "_swscanf_l"); PF(int, (__cdecl *m))(const WCHAR *, const WCHAR *, ...) = sym(1, "swscanf"); if (l && ml) r = ml(s, f, l, p, q); else if (!l && m) r = m(s, f, p, q); } va_end(a); return r; }
static int scf(int d, void *l, const char *s, const char *f, ...)
{
    va_list a; int r = -99; DWORD w; void *p, *q, *file; char path[MAX_PATH * 2]; WCHAR wp[MAX_PATH]; HANDLE h; PF(void *, (__cdecl *op))(const char *, const char *) = sym(d, "fopen"); PF(int, (__cdecl *cl))(void *) = sym(d, "fclose");
    path_in(wp, L"scan.txt"); h = CreateFileW(wp, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); if (h == INVALID_HANDLE_VALUE) return -98; WriteFile(h, s, (DWORD)strlen(s), &w, NULL); CloseHandle(h); WideCharToMultiByte(CP_ACP, 0, wp, -1, path, sizeof path, NULL, NULL); file = op(path, "rb"); if (!file) return -97;
    va_start(a, f); p = va_arg(a, void *); q = va_arg(a, void *); va_end(a); va_start(a, f);
    if (!d) { PF(int, (__cdecl *u))(uint64_t, void *, const char *, void *, va_list) = sym(0, "__stdio_common_vfscanf"); if (u) r = u(0, file, f, l, a); } else { PF(int, (__cdecl *ml))(void *, const char *, void *, ...) = sym(1, "_fscanf_l"); PF(int, (__cdecl *m))(void *, const char *, ...) = sym(1, "fscanf"); if (l && ml) r = ml(file, f, l, p, q); else if (!l && m) r = m(file, f, p, q); }
    va_end(a); cl(file); return r;
}

static void grp_point(int arg)
{
    static const struct { const char *n; UINT cp; DWORD fl; } c[] = { { "1256", 1256, 0 }, { "1256.WC_NO_BEST_FIT_CHARS", 1256, WC_NO_BEST_FIT_CHARS }, { "1252", 1252, 0 }, { "65001", 65001, 0 }, { "720", 720, 0 }, { "864", 864, 0 }, { "28596", 28596, 0 } }; static const WCHAR ch[] = { 0x066b, 0x066c, 0x060c, 0x20ac }; int i, k; (void)arg;
    for (i = 0; i < 7; i++) for (k = 0; k < 4; k++) if (CASE("WideCharToMultiByte.%s.U_%04X", c[i].n, ch[k])) { char b[8]; BOOL u = 0x55; memset(b, 0x55, sizeof b); CALL(WideCharToMultiByte(c[i].cp, c[i].fl, ch + k, 1, b, 8, NULL, c[i].cp == 65001 ? NULL : &u)); ROW("bytes=%s used_default=%d", g_ret > 0 && g_ret < 8 ? hex8(b, (int)g_ret) : "-", (int)u); }
    for (i = 0; i < NLO; i++) if (CASE("localeconv.%s.%s", dn[lo[i].d], lo[i].n)) {
        PF(struct lconv *, (__cdecl *lc))(void) = sym(lo[i].d, "localeconv"); struct lconv *p; char dp[16] = "", th[16] = "", gr[16] = ""; WCHAR w[8] = L"", wt[8] = L""; void *l; char o[900] = ""; WCHAR pt[8] = L""; int ok = start(i, 1, &l); if (!ok || !lc) { stop(i, l); SKIPROW(lc ? "setlocale_refuses" : "no_export"); continue; }
        p = lc(); strncpy(dp, p->decimal_point, 15); strncpy(th, p->thousands_sep, 15); strncpy(gr, p->grouping, 15); CALL(1); if (!lo[i].d) { const WCHAR *const *x = (const WCHAR *const *)((BYTE *)p + 10 * sizeof(char *) + 8); CALL((wcsncpy(w, x[0], 7), wcsncpy(wt, x[1], 7), 1)); } stop(i, l);
        if (strchr(lo[i].n, '-')) { WCHAR nm[20]; int j; for (j = 0; j < 5; j++) nm[j] = (WCHAR)lo[i].n[j]; nm[5] = 0; GetLocaleInfoEx(nm, LOCALE_SDECIMAL | LOCALE_NOUSEROVERRIDE, pt, 8); }
        SAY("decimal_point=%s thousands_sep=%s grouping=%s", hex8(dp, -1), hex8(th, -1), hex8(gr, -1)); if (!lo[i].d) SAY(" _W_decimal_point=%s _W_thousands_sep=%s", hex16(w), hex16(wt)); SAY(" LOCALE_SDECIMAL=%s", hex16(pt)); g_err = SEED; ROW("%s", o);
    }
}
static const char *const pf[] = { "%.1f", "%e", "%6.1f", "%#.0f", "%g", "%-7.1f|", "%07.1f" }; static const WCHAR *const pw[] = { L"%.1f", L"%e", L"%6.1f", L"%#.0f", L"%g", L"%-7.1f|", L"%07.1f" };
static void grp_print(int arg)
{
    int i, m, k, w; (void)arg;
    for (i = 0; i < NLO; i++) for (m = 0; m < 2; m++) for (w = 0; w < 2; w++) if (CASE("%s.%s.%s.%s", dn[lo[i].d], lo[i].n, mn[m], w ? "wide" : "narrow")) {
        char o[1800] = "", b[7][100]; WCHAR x[7][100]; int r[7] = { 0 }; void *l; memset(b, 0, sizeof b); memset(x, 0, sizeof x); if (!start(i, m, &l)) { stop(i, l); SKIPROW("no_such_locale"); continue; }
        CALL(1); for (k = 0; k < 7; k++) r[k] = w ? prw(lo[i].d, l, x[k], pw[k], 1.5) : pr(lo[i].d, l, b[k], pf[k], 1.5); stop(i, l); for (k = 0; k < 7; k++) SAY("%s%s=%d:%s", k ? "; " : "", pf[k], r[k], w ? hex16(x[k]) : hex8(b[k], -1)); g_err = SEED; ROW("%s", o);
    }
    for (i = 0; i < NLO; i++) for (k = 0; k < 6; k++) if (CASE("%s.%s.%s", k ? "_gcvt_s" : "_gcvt", lo[i].n, k ? (const char *[]){ "", "size_3", "size_4", "size_5", "size_6", "size_9" }[k] : "5_digits")) {
        PF(char *, (__cdecl *g))(double, int, char *) = sym(lo[i].d, "_gcvt"); PF(int, (__cdecl *gs))(char *, size_t, double, int) = sym(lo[i].d, "_gcvt_s"); static const int sz[] = { 0, 3, 4, 5, 6, 9 }; char b[16]; void *l; memset(b, 0x55, sizeof b); if (!(k ? (void *)gs : (void *)g)) { SKIPROW("no_export"); continue; } if (!start(i, 1, &l)) { stop(i, l); SKIPROW("no_such_locale"); continue; }
        if (k) CALL(gs(b, (size_t)sz[k], 1.5, 5)); else CALL(g(1.5, 5, b) == b); stop(i, l); g_err = SEED; ROW("buffer=%s", hex8(b, 10)); }
}
static void grp_scan(int arg)
{
    static const char *const fn[] = { "strtod", "wcstod", "atof", "wtof", "sscanf", "swscanf", "fscanf" }; static const char *const tn[] = { "own_%.1f", "own_%e", "1,5", "1.5", "1_D9AB_5", "1_D9_5", "1?5", "1_066B_5" }; int i, m, f, k; (void)arg;
    for (i = 0; i < NLO; i++) for (m = 0; m < 2; m++) for (f = 0; f < 7; f++) if (CASE("%s.%s.%s.%s", dn[lo[i].d], lo[i].n, mn[m], fn[f])) {
        int wide = f == 1 || f == 3 || f == 5, d = lo[i].d, r[8], n[8], w4r = -99, w4n = -1, w5r = -99, w5n = -1; char t[8][100], o[1400] = "", tail[2][40] = { "-1,57e1", "" }; WCHAR x[8][100], xt[2][40] = { L"-1,57e1", L"" }; double v[8], v4 = -77, v5 = -77; void *l; memset(t, 0, sizeof t); memset(x, 0, sizeof x); if (!start(i, m, &l)) { stop(i, l); SKIPROW("no_such_locale"); continue; }
        CALL(1); pr(d, l, t[0], "%.1f", 1.5); pr(d, l, t[1], "%e", 1.5); prw(d, l, x[0], L"%.1f", 1.5); prw(d, l, x[1], L"%e", 1.5); pr(d, l, tail[1], "%.2fe1", -1.57); prw(d, l, xt[1], L"%.2fe1", -1.57); strcpy(t[2], "1,5"); strcpy(t[3], "1.5"); strcpy(t[4], "1\xD9\xAB" "5"); strcpy(t[5], "1\xD9" "5"); strcpy(t[6], "1?5"); for (k = 2; k < 7; k++) { int j; for (j = 0; t[k][j]; j++) x[k][j] = (BYTE)t[k][j]; } x[7][0] = '1'; x[7][1] = 0x066b; x[7][2] = '5';
        for (k = 0; k < 8; k++) {
            char *e = NULL; WCHAR *we = NULL; r[k] = 1; n[k] = -1; v[k] = -77; if (k == 7 && !wide) continue;
#define FN(name, ty, args) PF(double, (__cdecl *p_))ty = sym(d, name); if (p_) v[k] = p_ args; else r[k] = -99
            if (f == 0 && !m) { FN("_strtod_l", (const char *, char **, void *), (t[k], &e, l)); } else if (f == 0) { FN("strtod", (const char *, char **), (t[k], &e)); } else if (f == 1 && !m) { FN("_wcstod_l", (const WCHAR *, WCHAR **, void *), (x[k], &we, l)); } else if (f == 1) { FN("wcstod", (const WCHAR *, WCHAR **), (x[k], &we)); }
            else if (f == 2 && !m) { FN("_atof_l", (const char *, void *), (t[k], l)); } else if (f == 2) { FN("atof", (const char *), (t[k])); } else if (f == 3 && !m) { FN("_wtof_l", (const WCHAR *, void *), (x[k], l)); } else if (f == 3) { FN("_wtof", (const WCHAR *), (x[k])); }
            else if (f == 4) r[k] = sc(d, l, t[k], "%lf%n", &v[k], &n[k]); else if (f == 5) r[k] = scw(d, l, x[k], L"%lf%n", &v[k], &n[k]); else r[k] = scf(d, l, t[k], "%lf%n", &v[k], &n[k]); if (e) n[k] = (int)(e - t[k]); if (we) n[k] = (int)(we - x[k]);
        }
        if (f == 4) { w4r = sc(d, l, tail[0], "%4lf%n", &v4, &w4n); w5r = sc(d, l, tail[1], "%4lf%n", &v5, &w5n); } if (f == 5) { w4r = scw(d, l, xt[0], L"%4lf%n", &v4, &w4n); w5r = scw(d, l, xt[1], L"%4lf%n", &v5, &w5n); } if (f == 6) { w4r = scf(d, l, tail[0], "%4lf%n", &v4, &w4n); w5r = scf(d, l, tail[1], "%4lf%n", &v5, &w5n); }
        stop(i, l); for (k = 0; k < 8; k++) if (k < 7 || wide) SAY("%s=%d:%s/%d ", tn[k], r[k], num(v[k]), n[k]); if (f >= 4) SAY("%%4lf_of_-1,57e1=%d:%s/%d %%4lf_of_its_own_-1.57e1=%d:%s/%d", w4r, num(v4), w4n, w5r, num(v5), w5n); g_err = SEED; ROW("result:value_x1000/characters_read %s", o);
    }
}
static void grp_chars(int arg)
{
    static const char *const cn[] = { "sscanf_%ls_of_80", "swscanf_%hs_of_20AC", "sscanf_%ls_of_E9", "sscanf_%S_of_80" }; static const int at[] = { 5, 10, 2, 9, 4 }; int i, m, k; (void)arg;
    for (i = 0; i < 5; i++) for (m = 0; m < 3; m++) for (k = 0; k < 4; k++) if (CASE("%s.%s.%s.%s", dn[lo[at[i]].d], lo[at[i]].n, m == 2 ? "the_C_locale_as_control" : mn[m], cn[k])) {
        int d = lo[at[i]].d, n = -1; char b[40]; WCHAR w[40]; void *l; memset(b, 0x55, sizeof b); memset(w, 0x55, sizeof w); w[39] = 0; b[39] = 0; if (!start(m == 2 ? (d ? 7 : 0) : at[i], m == 1, &l)) { stop(at[i], l); SKIPROW("no_such_locale"); continue; }
        CALL(k == 1 ? scw(d, l, L"\x20ac 7", L"%hs%n", b, &n) : sc(d, l, k == 2 ? "\xE9 7" : "\x80 7", k == 3 ? "%S%n" : "%ls%n", w, &n)); stop(at[i], l); b[20] = 0; w[20] = 0; g_err = SEED; ROW("%s=%s characters_read=%d", k == 1 ? "bytes" : "units", k == 1 ? hex8(b, 6) : hex16(w), n); }
}
static void grp_small(int arg)
{
    static const char *const tx[] = { "1.00000017881393432617187499", "1.0000000596046447753906249", "1.0000000596046447753906251", "1e300", "1e400", "1e-60", "1e-400", "1e-310", "1e39", "1e-40", "1.5" }; static const char *const fn[] = { "sscanf.%f", "sscanf.%lf", "swscanf.%f", "swscanf.%lf", "strtod", "strtof", "wcstod", "atof" }; int d, f, i, j; (void)arg;
    for (d = 0; d < 2; d++) for (f = 0; f < 8; f++) for (i = 0; i < 11; i++) if (CASE("%s.%s.%s", dn[d], fn[f], tx[i])) {
        PF(int *, (__cdecl *en))(void) = sym(d, "_errno"); union { float f; double d; ULONGLONG u; DWORD w[2]; } v; WCHAR x[40]; int e; void *p = NULL; for (j = 0; (x[j] = (WCHAR)tx[i][j]) != 0; j++) {} v.u = 0x5555555555555555ull; set_loc(d, "C"); if (f >= 4 && !(p = sym(d, fn[f]))) { SKIPROW("no_export"); continue; } *en() = 0;
        switch (f) { case 0: CALL(sc(d, NULL, tx[i], "%f", &v, NULL)); break; case 1: CALL(sc(d, NULL, tx[i], "%lf", &v, NULL)); break; case 2: CALL(scw(d, NULL, x, L"%f", &v, NULL)); break; case 3: CALL(scw(d, NULL, x, L"%lf", &v, NULL)); break; case 4: CALL((v.d = ((double (__cdecl *)(const char *, char **))p)(tx[i], NULL), 1)); break; case 5: CALL((v.f = ((float (__cdecl *)(const char *, char **))p)(tx[i], NULL), 1)); break; case 6: CALL((v.d = ((double (__cdecl *)(const WCHAR *, WCHAR **))p)(x, NULL), 1)); break; default: CALL((v.d = ((double (__cdecl *)(const char *))p)(tx[i]), 1)); }
        e = *en(); g_err = SEED; ROW("bits=%08lX_%08lX errno=%d", v.w[1], v.w[0], e); }
}
static void grp_zeros(int arg)
{
    static const int at[] = { 0, 5, 7, 10 }, len[] = { 100, 700, 766, 800, 1100, 4095, 4096, 5000 }; static char t[6000]; static WCHAR x[6000]; int i, w, k, s; (void)arg;
    for (i = 0; i < 4; i++) for (w = 0; w < 2; w++) for (k = 0; k < 8; k++) if (CASE("%s.%s.%s.%d_zeros", dn[lo[at[i]].d], lo[at[i]].n, w ? "_wcstod_l" : "_strtod_l", len[k])) {
        void *l; int d = lo[at[i]].d, n[3] = { -1, -1, -1 }, all[3]; double v[3] = { -77, -77, -77 }; PF(double, (__cdecl *a))(const char *, char **, void *) = sym(d, "_strtod_l"); PF(double, (__cdecl *b))(const WCHAR *, WCHAR **, void *) = sym(d, "_wcstod_l"); if (!start(at[i], 0, &l) || !a || !b) { stop(at[i], l); SKIPROW("no_such_locale"); continue; }
        CALL(1); for (s = 0; s < 3; s++) { char *e; WCHAR *we; int j, z = len[k]; memset(t, '0', z); if (s == 2) { t[0] = '1'; strcpy(t + z, "e-10"); sprintf(t + z, "e-%d", z - 1); } else strcpy(t + z, s ? (i & 1 ? "1,5" : "1.5") : "1"); all[s] = (int)strlen(t); for (j = 0; j <= all[s]; j++) x[j] = (WCHAR)t[j]; if (w) { v[s] = b(x, &we, l); n[s] = (int)(we - x); } else { v[s] = a(t, &e, l); n[s] = (int)(e - t); } } stop(at[i], l);
        g_err = SEED; ROW("then_1=%s read_%s(%d); then_1_point_5=%s read_%s(%d); 1_zeros_e-n=%s read_%s(%d)", num(v[0]), n[0] == all[0] ? "all" : "a_part", n[0] - all[0], num(v[1]), n[1] == all[1] ? "all" : "a_part", n[1] - all[1], num(v[2]), n[2] == all[2] ? "all" : "a_part", n[2] - all[2]); }
}
static double call_d(void *f, ULONGLONG u)
{
#ifdef _WIN64
    double v; memcpy(&v, &u, 8); return ((double (__cdecl *)(double))f)(v);
#else
    return ((double (__cdecl *)(DWORD, DWORD))f)((DWORD)u, (DWORD)(u >> 32));     /* no x87 load of the denormal on our side */
#endif
}
static float call_f(void *f, DWORD u)
{
#ifdef _WIN64
    float v; memcpy(&v, &u, 4); return ((float (__cdecl *)(float))f)(v);
#else
    return ((float (__cdecl *)(DWORD))f)(u);
#endif
}
static void grp_status(int arg)
{
    static const char *const fn[] = { "floor", "ceil", "trunc", "round", "nearbyint", "rint", "lrint", "fabs", "sqrt" }; static const struct { const char *n; ULONGLONG d; DWORD f; } vl[] = { { "denormal", 1, 1 }, { "-denormal", 0x8000000000000001ull, 0x80000001u }, { "1.5", 0x3ff8000000000000ull, 0x3fc00000u }, { "2", 0x4000000000000000ull, 0x40000000u }, { "0", 0, 0 }, { "SNaN", 0x7ff0000000000001ull, 0x7f800001u } }; int d, i, k, s; (void)arg;
    for (d = 0; d < 2; d++) for (i = 0; i < 9; i++) for (s = 0; s < 2; s++) for (k = 0; k < 6; k++) { char nm[20]; sprintf(nm, "%s%s", fn[i], s ? "f" : ""); if (CASE("%s.%s.%s", dn[d], nm, vl[k].n)) {
        void *f = sym(d, nm); PF(unsigned, (__cdecl *st))(void) = sym(d, "_statusfp"); PF(unsigned, (__cdecl *cl))(void) = sym(d, "_clearfp"); unsigned a = 0; union { double d; float f; ULONGLONG u; } r; r.u = 0; if (!f || !st || !cl) { SKIPROW("no_export"); continue; }
        cl(); if (s) r.f = call_f(f, vl[k].f); else r.d = call_d(f, vl[k].d); a = st(); cl(); CALL(1); g_err = SEED; if (i == 6) ROW("_statusfp=%05X", a); else ROW("_statusfp=%05X result=%08lX_%08lX", a, (DWORD)(r.u >> 32), (DWORD)r.u); } }
}
#ifdef _WIN64
#define TH(ret, f, self, types, ...) ((ret (__cdecl *) types)f)(self, __VA_ARGS__)
#define MG(x64, x86) x64
#else
#define TH(ret, f, self, types, ...) ((ret (__fastcall *) types)f)(self, 0, __VA_ARGS__)
#define MG(x64, x86) x86
#endif
static void grp_streams(int arg)
{
    static const char *const ln[] = { "C", "German", "German_Germany.1252" }, *const tx[] = { "1,5", "1.5", "2" }; HMODULE m = LoadLibraryA("msvcirt.dll"); int i, k; void *is, *os, *rd, *wr; (void)arg;
    is = GET(m, MG("??0istrstream@@QEAA@PEAD@Z", "??0istrstream@@QAE@PAD@Z")); os = GET(m, MG("??0ostrstream@@QEAA@PEADHH@Z", "??0ostrstream@@QAE@PADHH@Z")); rd = GET(m, MG("??5istream@@QEAAAEAV0@AEAN@Z", "??5istream@@QAEAAV0@AAN@Z")); wr = GET(m, MG("??6ostream@@QEAAAEAV0@N@Z", "??6ostream@@QAEAAV0@N@Z"));
    INFO("exports", "module=%d istrstream=%d ostrstream=%d istream>>double=%d ostream<<double=%d", !!m, !!is, !!os, !!rd, !!wr);
    for (i = 0; i < 3; i++) for (k = 0; k < 4; k++) if (CASE("%s.%s%s", ln[i], k == 3 ? "ostream<<" : "istream>>", k == 3 ? "1.5" : tx[k])) {
        static ULONGLONG obj[64]; char text[16], b[40]; double v = -77; int ok; if (!is || !os || !rd || !wr) { SKIPROW("no_export"); continue; } memset(obj, 0, sizeof obj); memset(b, 0, sizeof b); set_loc(1, "C"); ok = set_loc(1, ln[i]) != NULL; if (k < 3) strcpy(text, tx[k]);
#ifdef _WIN64
        if (k < 3) { CALL((TH(void *, is, obj, (void *, char *, int), text, 1), TH(void *, rd, obj, (void *, double *), &v), 1)); } else CALL((TH(void *, os, obj, (void *, char *, int, int, int), b, 40, 2, 1), TH(void *, wr, obj, (void *, double), 1.5), 1));
#else
        if (k < 3) { CALL((TH(void *, is, obj, (void *, int, char *, int), text, 1), TH(void *, rd, obj, (void *, int, double *), &v), 1)); } else CALL((TH(void *, os, obj, (void *, int, char *, int, int, int), b, 40, 2, 1), TH(void *, wr, obj, (void *, int, double), 1.5), 1));
#endif
        set_loc(1, "C"); g_err = SEED; if (k < 3) ROW("locale_set=%d value_x1000=%s", ok, num(v)); else ROW("locale_set=%d bytes=%s", ok, hex8(b, -1)); NEXT_PROCESS();
    }
}
static const Group groups[] = { { "crtn_env", grp_env, 0, 0, 5000 }, { "point", grp_point, 0, 0, 5000 }, { "print", grp_print, 0, 0, 10000 }, { "scan", grp_scan, 0, 0, 20000 }, { "chars", grp_chars, 0, 0, 5000 }, { "small", grp_small, 0, 0, 5000 }, { "zeros", grp_zeros, 0, 0, 10000 }, { "status", grp_status, 0, 0, 5000 }, { "streams", grp_streams, 0, 0, 10000 } };
int main(int argc, char **argv) { return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440crtn"); }
