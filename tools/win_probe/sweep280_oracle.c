/*
 * sweep280_oracle.c - suite "q1440crt3": msvcrt.dll and ucrtbase.dll (rows CRTN-8, 10, 17, 18, 19, CSPD-4, 5, 9, ANSI1-13, 14).
 *   round    printf, _fcvt, _atodbl, _atoflt, _atoldbl, __STRINGTOLD in the four rounding modes
 *   text     _gcvt, _wtof and the _l forms, how many digits the readers use, sscanf %ls of UTF-8 bytes, strcoll
 *   nul      remove, _unlink, _wrmdir, _access of NUL
 * Both DLLs are loaded by name; the locale of the DLL under test is set, not the program's own. Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <float.h>
#include <math.h>

static char o_[5000];
#define SAY(...) snprintf(o_ + strlen(o_), sizeof o_ - strlen(o_), __VA_ARGS__)
static void put_row(void) { g_ret = 0; g_exc = 0; ROWST("%s", o_); }
static HMODULE c_[2];
static const char *const dn_[] = { "msvcrt", "ucrtbase" };
#define FN(d, n) GET(c_[d], n)
static void load(void) { c_[0] = LoadLibraryW(L"msvcrt.dll"); c_[1] = LoadLibraryW(L"ucrtbase.dll"); }
static unsigned set_round(int m) { static const unsigned rc[] = { _RC_NEAR, _RC_DOWN, _RC_UP, _RC_CHOP }; return _controlfp(rc[m], _MCW_RC); }
static const char *const rn[] = { "near", "down", "up", "chop" };
static void hexd(double d) { unsigned long long u; memcpy(&u, &d, 8); SAY(" %016llX", u); }
static int ucrt_printf(char *b, size_t n, unsigned long long opt, const char *f, ...) { PF(int, (__cdecl *p))(unsigned long long, char *, size_t, const char *, void *, va_list) = FN(1, "__stdio_common_vsprintf"); va_list ap; int r; va_start(ap, f); r = p(opt, b, n, f, NULL, ap); va_end(ap); return r; }
static int ucrt_scanf(const char *b, const char *f, ...) { PF(int, (__cdecl *p))(unsigned long long, const char *, size_t, const char *, void *, va_list) = FN(1, "__stdio_common_vsscanf"); va_list ap; int r; va_start(ap, f); r = p(0, b, (size_t)-1, f, NULL, ap); va_end(ap); return r; }

static void grp_round(int arg)
{
    static const double v[] = { 1.2, 1.5, 2.5, -1.2, -1.5, 0.5 }; int d, m, i, o; char b[400]; (void)arg; load();
    for (o = 0; o < 4; o++) for (m = 0; m < 4; m++) if (CASE("printf_%%.0f.%s.%s", o == 0 ? "msvcrt" : o == 1 ? "ucrtbase_option_0" : o == 2 ? "ucrtbase_option_20" : "ucrtbase_option_0_set_by_its_fesetround", rn[m])) {
        PF(int, (__cdecl *sp))(char *, const char *, ...) = FN(0, "sprintf"); PF(int, (__cdecl *fs))(int) = FN(1, "fesetround"); static const int fe[] = { 0, 0x100, 0x200, 0x300 }; char t[6][40]; int n = 0; o_[0] = 0;
        if (o == 3) { if (!fs) { SKIPROW("no_fesetround"); continue; } n = fs(fe[m]); } else set_round(m);
        for (i = 0; i < 6; i++) { t[i][0] = 0; if (o == 0) sp(t[i], "%.0f", v[i]); else ucrt_printf(t[i], 40, o == 2 ? 0x20 : 0, "%.0f", v[i]); }
        if (o == 3) fs(0); set_round(0); if (o == 3) SAY("fesetround=%d", n); for (i = 0; i < 6; i++) SAY(" %.1f:%s", v[i], t[i]); put_row(); }
    for (d = 0; d < 2; d++) for (m = 0; m < 4; m++) if (CASE("%s._fcvt.%s", dn_[d], rn[m])) {
        static const struct { double v; int n; } k[] = { { 25, -1 }, { 35, -1 }, { 250, -2 }, { 1250, -2 }, { 26, -1 }, { 24, -1 }, { 5, -1 }, { 0.5, -1 }, { 95, -1 }, { 2.5, 0 }, { 0.125, 2 } }; PF(char *, (__cdecl *f))(double, int, int *, int *) = FN(d, "_fcvt"); char t[11][40]; int p[11], s; o_[0] = 0; if (!f) { SKIPROW("no_function"); continue; }
        set_round(m); for (i = 0; i < 11; i++) { char *r = f(k[i].v, k[i].n, &p[i], &s); snprintf(t[i], 40, "%s", r ? r : "NULL"); } set_round(0); for (i = 0; i < 11; i++) SAY(" %g,%d:\"%s\"/%d", k[i].v, k[i].n, t[i], p[i]); put_row(); }
    for (d = 0; d < 2; d++) for (m = 0; m < 4; m++) if (CASE("%s._atodbl_and_others.%s", dn_[d], rn[m])) {
        static const char *const s[] = { "0.1", "0.3", "-0.1", "1.00000005960464478", "1e999" }; PF(int, (__cdecl *ad))(void *, char *) = FN(d, "_atodbl"); PF(int, (__cdecl *af))(void *, char *) = FN(d, "_atoflt"); PF(int, (__cdecl *al))(void *, char *) = FN(d, "_atoldbl"); PF(int, (__cdecl *st))(void *, char **, char *, int) = FN(d, "__STRINGTOLD"); o_[0] = 0;
        for (i = 0; i < 5; i++) { double x = 9; float y = 9; BYTE l[5][16], q[16]; char *e; char w[40]; unsigned u; int r1 = 9, r2 = 9, r3 = 9, r4 = 9, j; memset(l, 0, sizeof l); memset(q, 0, sizeof q); strcpy(w, s[i]); set_round(m); if (ad) r1 = ad(&x, w); if (af) r2 = af(&y, w); if (al) r3 = al(l[0], w); if (st) r4 = st(q, &e, w, 0); set_round(0); memcpy(&u, &y, 4);
            SAY(" | %s: _atodbl %d", s[i], r1); hexd(x); SAY(" _atoflt %d %08X _atoldbl %d ", r2, u, r3); for (j = 9; j >= 0; j--) SAY("%02X", l[0][j]); SAY(" __STRINGTOLD %d ", r4); for (j = 9; j >= 0; j--) SAY("%02X", q[j]); }
        put_row(); }
    (void)b;
}

static void grp_text(int arg)
{
    int d, i; (void)arg; load();
    for (d = 0; d < 2; d++) if (CASE("%s._gcvt", dn_[d])) {
        static const struct { double v; int n; } k[] = { { -1.25e-7, 6 }, { 1e100, 1 }, { -0.001, 3 }, { 0, 4 }, { 1e10, 5 }, { 1.5, 5 }, { 0.0001, 5 }, { 0.00001, 5 }, { 0.01, 5 }, { 0.1, 5 }, { 123456, 5 }, { 123456, 6 }, { 100000, 5 }, { 99999.5, 5 }, { 1e5, 6 }, { 1e-300, 2 }, { 1e-5, 0 }, { 12, 1 }, { 12, 0 }, { 0.5, 1 }, { 1e15, 17 }, { 1e17, 17 } };
        PF(char *, (__cdecl *f))(double, int, char *) = FN(d, "_gcvt"); char b[100]; o_[0] = 0; for (i = 0; i < 22; i++) { memset(b, 0, sizeof b); f(k[i].v, k[i].n, b); SAY(" %g,%d:\"%s\"", k[i].v, k[i].n, b); } put_row(); }
    for (d = 0; d < 2; d++) for (i = 0; i < 3; i++) if (CASE("%s._gcvt_in_locale.%s", dn_[d], i == 0 ? "fa-IR.UTF-8" : i == 1 ? "de-DE" : "ps-AF.UTF-8")) {
        PF(char *, (__cdecl *f))(double, int, char *) = FN(d, "_gcvt"); PF(int, (__cdecl *fs))(char *, size_t, double, int) = FN(d, "_gcvt_s"); PF(char *, (__cdecl *sl))(int, const char *) = FN(d, "setlocale"); PF(struct lconv *, (__cdecl *lc))(void) = FN(d, "localeconv"); PF(char *, (__cdecl *fc))(double, int, int *, int *) = FN(d, "_fcvt"); char b[100]; int j, z, p, s; char *r = sl(0, i == 0 ? "fa-IR.UTF-8" : i == 1 ? "de-DE" : "ps-AF.UTF-8");
        o_[0] = 0; SAY("setlocale=%s decimal_point:", r ? r : "NULL"); if (lc) { char *dp = *(char **)lc(); for (j = 0; dp[j]; j++) SAY(" %02X", (BYTE)dp[j]); } memset(b, 0, sizeof b); f(1.5, 5, b); SAY(" | _gcvt:"); for (j = 0; b[j]; j++) SAY(" %02X", (BYTE)b[j]);
        for (z = 3; fs && z < 7; z++) { memset(b, 0, sizeof b); p = fs(b, z, 1.5, 5); SAY(" | _gcvt_s(%d)=%d:", z, p); for (j = 0; b[j]; j++) SAY(" %02X", (BYTE)b[j]); } if (fc) SAY(" | _fcvt \"%s\"", fc(1.5, 2, &p, &s)); sl(0, "C"); put_row(); }
    for (d = 0; d < 2; d++) if (CASE("%s.errno_of_1e999", dn_[d])) {
        PF(int *, (__cdecl *en))(void) = FN(d, "_errno"); PF(double, (__cdecl *a))(const char *) = FN(d, "atof"); PF(double, (__cdecl *w))(const wchar_t *) = FN(d, "_wtof"); PF(double, (__cdecl *al))(const char *, void *) = FN(d, "_atof_l"); PF(double, (__cdecl *wl))(const wchar_t *, void *) = FN(d, "_wtof_l"); PF(double, (__cdecl *st))(const char *, char **) = FN(d, "strtod"); PF(double, (__cdecl *ws))(const wchar_t *, wchar_t **) = FN(d, "wcstod");
        double x; int k; o_[0] = 0;
#define E(n, c) if (c) { *en() = 99; x = n; SAY(" " #c "=%d", *en()); hexd(x); } else SAY(" " #c ": no_function")
        for (k = 0; k < 2; k++) { SAY(k ? " | 1e-999:" : "1e999:"); E(a(k ? "1e-999" : "1e999"), a); E(w(k ? L"1e-999" : L"1e999"), w); E(al(k ? "1e-999" : "1e999", NULL), al); E(wl(k ? L"1e-999" : L"1e999", NULL), wl); E(st(k ? "1e-999" : "1e999", NULL), st); E(ws(k ? L"1e-999" : L"1e999", NULL), ws); }
        SAY(" (a atof, w _wtof, al _atof_l, wl _wtof_l, st strtod, ws wcstod)"); put_row(); }
    for (d = 0; d < 2; d++) for (i = 0; i < 8; i++) if (CASE("%s.last_digit_that_counts.%s", dn_[d], i == 0 ? "sscanf_%f" : i == 1 ? "sscanf_%lf" : i == 2 ? "strtod" : i == 3 ? "wcstod" : i == 4 ? "atof" : i == 5 ? "_wtof" : i == 6 ? "swscanf_%lf" : "_atodbl")) {
        /* a value halfway between two numbers, then zeros and a 1 at digit n: read up to digit n it is rounded up, else to even */
        static char s[1200]; static WCHAR w[1200]; static const int p[] = { 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 35, 40, 41, 60, 100, 300, 700, 768, 769, 770, 1000 }; int q, last = 0, first_not = 0, fl = i == 0; const char *t = fl ? "16777217" : "9007199254740993"; int tn = (int)strlen(t);
        PF(int, (__cdecl *ss))(const char *, const char *, ...) = FN(d, "sscanf"); PF(int, (__cdecl *sw))(const wchar_t *, const wchar_t *, ...) = FN(d, "swscanf"); PF(double, (__cdecl *sd))(const char *, char **) = FN(d, "strtod"); PF(double, (__cdecl *wd))(const wchar_t *, wchar_t **) = FN(d, "wcstod"); PF(double, (__cdecl *a))(const char *) = FN(d, "atof"); PF(double, (__cdecl *wt))(const wchar_t *) = FN(d, "_wtof"); PF(int, (__cdecl *ad))(void *, char *) = FN(d, "_atodbl"); int none = 0;
        for (q = 0; q < 27; q++) { double x = 0; float y = 0; int up, n = p[q], j; strcpy(s, t); strcat(s, "."); for (j = tn; j < n - 1; j++) strcat(s, "0"); strcat(s, "1"); for (j = 0; s[j]; j++) w[j] = (BYTE)s[j]; w[j] = 0;
            switch (i) { case 0: if (d) ucrt_scanf(s, "%f", &y); else ss(s, "%f", &y); break; case 1: if (d) ucrt_scanf(s, "%lf", &x); else ss(s, "%lf", &x); break; case 2: x = sd(s, NULL); break; case 3: x = wd(w, NULL); break; case 4: x = a(s); break; case 5: x = wt(w); break; case 6: if (sw) sw(w, L"%lf", &x); else none = 1; break; case 7: if (ad) ad(&x, s); else none = 1; break; }
            up = fl ? y == 16777218.0f : x == 9007199254740994.0; if (up) last = n; else if (!first_not) first_not = n; }
        if (none) { SKIPROW("no_function"); continue; } o_[0] = 0; SAY("rounded up with the 1 at digit %d at most, first one that does not count: %d", last, first_not); put_row(); }
    for (i = 0; i < 6; i++) if (CASE("ucrtbase.sscanf_%%ls.%s", i == 0 ? "UTF-8.C3_A9" : i == 1 ? "UTF-8.E9_20_37" : i == 2 ? "UTF-8.E2_82_AC_41" : i == 3 ? "UTF-8.F0_9F_98_80_41" : i == 4 ? "UTF-8.C3" : "ja-JP.82_A0_41")) {
        static const char *const t[] = { "\xC3\xA9", "\xE9 7", "\xE2\x82\xAC\x41", "\xF0\x9F\x98\x80\x41", "\xC3", "\x82\xA0\x41" }; PF(char *, (__cdecl *sl))(int, const char *) = FN(1, "setlocale"); WCHAR w[20]; int r, j, n = -1; char *l = sl(0, i == 5 ? "ja-JP" : ".UTF-8"); memset(w, 0x55, sizeof w); r = ucrt_scanf(t[i], "%ls%n", w, &n); o_[0] = 0; SAY("setlocale=%s read=%d n=%d:", l ? l : "NULL", r, n); for (j = 0; j < 8; j++) SAY(" %04X", w[j]); sl(0, "C"); put_row(); }
    for (d = 0; d < 2; d++) for (i = 0; i < 2; i++) if (CASE("%s.strcoll.%s", dn_[d], i ? "German_Germany.1252" : "Swedish_Sweden.1252")) {
        PF(char *, (__cdecl *sl))(int, const char *) = FN(d, "setlocale"); PF(int, (__cdecl *sc))(const char *, const char *) = FN(d, "strcoll"); PF(int, (__cdecl *si))(const char *, const char *) = FN(d, "_stricoll"); char *l = sl(0, i ? "German_Germany.1252" : "Swedish_Sweden.1252"); static const char *const k[][2] = { { "\xc3\xb6", "z" }, { "\xf6", "z" }, { "\xe4", "\xf6" }, { "\xe5", "\xe4" }, { "a", "B" }, { "\xf6", "o" }, { "\xf6", "p" } }; int j; o_[0] = 0; SAY("setlocale=%s", l ? l : "NULL"); for (j = 0; j < 7; j++) { SAY(" | %02X%s,%02X: %d", (BYTE)k[j][0][0], k[j][0][1] ? "+1" : "", (BYTE)k[j][1][0], sc(k[j][0], k[j][1])); if (si) SAY(" _stricoll %d", si(k[j][0], k[j][1])); } sl(0, "C"); put_row(); }
}

static void grp_nul(int arg)
{
    static const char *const n[] = { "NUL", "nul", "C:\\Windows\\nul", "CONOUT$", "PRN", "NUL.txt" }; int d, i; (void)arg; load();
    for (d = 0; d < 2; d++) for (i = 0; i < 6; i++) if (CASE("%s.%s", dn_[d], n[i])) {
        PF(int *, (__cdecl *en))(void) = FN(d, "_errno"); PF(unsigned long *, (__cdecl *de))(void) = FN(d, "__doserrno"); PF(int, (__cdecl *rm))(const char *) = FN(d, "remove"); PF(int, (__cdecl *ul))(const char *) = FN(d, "_unlink"); PF(int, (__cdecl *rd))(const char *) = FN(d, "_rmdir"); PF(int, (__cdecl *ac))(const char *, int) = FN(d, "_access"); PF(int, (__cdecl *wr))(const wchar_t *) = FN(d, "_wrmdir"); PF(int, (__cdecl *wu))(const wchar_t *) = FN(d, "_wunlink"); WCHAR w[40]; int r; MultiByteToWideChar(CP_ACP, 0, n[i], -1, w, 40); o_[0] = 0;
#define T(t, c) *en() = 99; *de() = 99; r = c; SAY(" " t "=%d/%d/%lu", r, *en(), *de())
        T("remove", rm(n[i])); T("_unlink", ul(n[i])); T("_wunlink", wu(w)); T("_rmdir", rd(n[i])); T("_wrmdir", wr(w)); T("_access_0", ac(n[i], 0)); T("_access_2", ac(n[i], 2)); T("_access_4", ac(n[i], 4)); SAY(" (result/errno/_doserrno)"); put_row(); }
}
static const Group groups[] = { { "round", grp_round, 0, 0, 20000 }, { "text", grp_text, 0, 0, 20000 }, { "nul", grp_nul, 0, 0, 10000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440crt3"); }
