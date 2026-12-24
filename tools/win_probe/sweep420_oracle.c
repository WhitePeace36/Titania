/*
 * sweep420_oracle.c - suite "q1440crt27": strftime with letters it does not know (CRW-6), the _o_ names of ucrtbase.dll with no handler, the plain one and _o_'s own (CRT-3).
 */
#include "q20.h"
#include <time.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
static HMODULE M; static int calls;
static void __cdecl hnd(const wchar_t *a, const wchar_t *b, const wchar_t *c, unsigned d, uintptr_t e) { (void)a; (void)b; (void)c; (void)d; (void)e; calls++; }
typedef void *(__cdecl *Set)(void *); typedef int *(__cdecl *Err)(void);
static void setup(const char *dll, int mode) { Set s; M = LoadLibraryA(dll); s = (Set)GET(M, "_set_invalid_parameter_handler"); if (!s) SAY(" no _set_invalid_parameter_handler"); else { s(NULL); if (mode == 1) s((void *)hnd); } if (mode == 2) { s = (Set)GET(M, "_o__set_invalid_parameter_handler"); if (s) s((void *)hnd); else SAY(" no _o__set_invalid_parameter_handler"); } calls = 0; *((Err)GET(M, "_errno"))() = 77; }
static void tail(void) { Err o = (Err)GET(M, "_o__errno"); int e = *((Err)GET(M, "_errno"))(); SAY(" errno=%d", e); if (o) SAY(" _o__errno=%d", *o()); SAY(" handler_calls=%d", calls); }
/* every byte, printable ones as they are, a run of the pattern as a count */
static void dump(const void *v, int n) { const BYTE *b = v; int i, r; SAY(" ["); for (i = 0; i < n; i += r) { r = 1; if (b[i] == 0xA5) { while (i + r < n && b[i + r] == 0xA5) r++; SAY("<%d>", r); } else if (b[i] > 32 && b[i] < 127 && b[i] != '\\' && b[i] != '<') SAY("%c", b[i]); else SAY("\\%02X", b[i]); } SAY("]"); }
static void wdump(const WCHAR *b, int n) { int i, r; SAY(" ["); for (i = 0; i < n; i += r) { r = 1; if (b[i] == 0xA5A5) { while (i + r < n && b[i + r] == 0xA5A5) r++; SAY("<%d>", r); } else if (b[i] > 32 && b[i] < 127 && b[i] != '\\' && b[i] != '<') SAY("%c", b[i]); else SAY("\\%04X", b[i]); } SAY("]"); }
static void grp_time(int arg)
{
    static const char *const f[] = { "%k", "%s", "%l", "%P", "%f", "%i", "%q", "%v", "%E", "%O", "%Ey", "%Od", "%#k", "%#s", "ab%k", "ab%kcd", "%", "%%", "%Ek", "%#", "%N", "%+", "%L", "%J", "%K", "%5d", "%-d", "%_d", "%0d", "%Y" }; struct tm t; int d, w, h, i; (void)arg; memset(&t, 0, sizeof t); t.tm_year = 126; t.tm_mon = 11; t.tm_mday = 24; t.tm_hour = 15; t.tm_min = 4; t.tm_sec = 5; t.tm_wday = 4; t.tm_yday = 357;
    for (d = 0; d < 2; d++) for (h = 0; h < 2; h++) for (w = 0; w < 2; w++) for (i = 0; i < 30; i++) if (CASE("%s.%s.%s.[%s]", d ? "ucrtbase" : "msvcrt", h ? "handler" : "no_handler", w ? "wcsftime" : "strftime", f[i])) { char b[40]; WCHAR wb[40], wf[20]; size_t n; int k; o_[0] = 0; memset(b, 0xA5, sizeof b); memset(wb, 0xA5, sizeof wb); for (k = 0; (wf[k] = (WCHAR)f[i][k]) != 0; k++) { } setup(d ? "ucrtbase.dll" : "msvcrt.dll", h);
        if (w) n = ((size_t (__cdecl *)(WCHAR *, size_t, const WCHAR *, const struct tm *))GET(M, "wcsftime"))(wb, 40, wf, &t); else n = ((size_t (__cdecl *)(char *, size_t, const char *, const struct tm *))GET(M, "strftime"))(b, 40, f[i], &t); SAY(" result=%d", (int)n); tail(); if (w) wdump(wb, 40); else dump(b, 40); put_row(); }
}
#define FN(ret, name, ...) ret (__cdecl *fp)(__VA_ARGS__) = (ret (__cdecl *)(__VA_ARGS__))GET(M, name); if (!fp) { SAY(" not exported"); break; }
static void grp_o(int part)
{
    static const char *const mn[] = { "nothing_set", "plain_handler", "_o__set_handler" };
    static const char *const cn[] = { "_o_strtold(NULL)", "_o__write(-2,NULL,1)", "_o__write(77,NULL,1)", "_o__write(1,NULL,1)", "_write(-2,NULL,1)", "_write(77,NULL,1)", "_write(1,NULL,1)", "_o__fcvt_s.dec_NULL", "_o__fcvt_s.sign_NULL", "_o__fcvt_s.4_bytes_for_-123.456_at_3", "_o__fcvt_s.-0.0001_at_3", "_o__strerror_s(b,100,NULL)", "_o__strerror_s(b,100,m)", "_o_wcstombs_s(b,3,abcdef,10)", "_o_mbstowcs_s(b,3,abcdef,10)", "_o__splitpath_s.name_too_long", "_o__mktemp", "_o__mktemp_s", "_o__wmktemp", "_o__wmktemp_s", "_wmktemp", "_wmktemp_s", "_mktemp", "_mktemp_s", "_fstat64(-1)", "_o__fstat64(-1)", "_fcvt_s.dec_NULL", "_fcvt_s.4_bytes_for_-123.456_at_3", "_fcvt_s.-0.0001_at_3", "_strerror_s(b,100,m)", "wcstombs_s(b,3,abcdef,10)", "mbstowcs_s(b,3,abcdef,10)", "_splitpath_s.name_too_long", "_o__strerror_s(b,5,m)", "strtold(NULL)", "_o__write(1,NULL,0)" };
    int c, m, d; if (!SetCurrentDirectoryW(g_dir)) return;
    for (d = 0; d < 2; d++) for (c = 0; c < 36; c++) for (m = 0; m < 3; m++) { int o = !strncmp(cn[c], "_o_", 3); const char *nm; char name[60]; if (d != part) continue; if (d && (o || m == 2)) continue; if (!CASE("%s.%s.%s", d ? "msvcrt" : "ucrtbase", cn[c], mn[m])) continue;
        o_[0] = 0; setup(d ? "msvcrt.dll" : "ucrtbase.dll", m); snprintf(name, 60, "%s", cn[c]); name[strcspn(name, "(.")] = 0; nm = name;
        { char b[100]; WCHAR w[60]; memset(b, 0xA5, sizeof b); memset(w, 0xA5, sizeof w);
        if (strstr(nm, "strtold")) do { char *e = (char *)1; double v; FN(double, nm, const char *, char **) v = fp(NULL, &e); SAY(" value=%s end=%s", v == 0 ? "0" : "other", e == NULL ? "NULL" : e == (char *)1 ? "untouched" : "other"); } while (0);
        else if (strstr(nm, "_write")) do { FN(int, nm, int, const void *, unsigned) SAY(" result=%d", fp(strstr(cn[c], "-2") ? -2 : strstr(cn[c], "77") ? 77 : 1, NULL, strstr(cn[c], ",0)") ? 0 : 1)); } while (0);
        else if (strstr(nm, "_fcvt_s")) do { int dec = 0x5555, sg = 0x5555, r; FN(int, nm, char *, size_t, double, int, int *, int *) if (strstr(cn[c], "dec_")) r = fp(b, 40, 1.5, 2, NULL, &sg); else if (strstr(cn[c], "sign_")) r = fp(b, 40, 1.5, 2, &dec, NULL); else if (strstr(cn[c], "123")) r = fp(b, 4, -123.456, 3, &dec, &sg); else r = fp(b, 40, -0.0001, 3, &dec, &sg); SAY(" result=%d dec=%X sign=%X", r, dec, sg); dump(b, 40); } while (0);
        else if (strstr(nm, "_strerror_s")) do { FN(int, nm, char *, size_t, const char *) SAY(" result=%d", fp(b, strstr(cn[c], "b,5") ? 5 : 100, strstr(cn[c], "NULL") ? NULL : "m")); dump(b, 60); } while (0);
        else if (strstr(nm, "wcstombs_s")) do { size_t r = 0x55; FN(int, nm, size_t *, char *, size_t, const WCHAR *, size_t) SAY(" result=%d", fp(&r, b, 3, L"abcdef", 10)); SAY(" converted=%d", (int)r); dump(b, 20); } while (0);
        else if (strstr(nm, "mbstowcs_s")) do { size_t r = 0x55; FN(int, nm, size_t *, WCHAR *, size_t, const char *, size_t) SAY(" result=%d", fp(&r, w, 3, "abcdef", 10)); SAY(" converted=%d", (int)r); wdump(w, 20); } while (0);
        else if (strstr(nm, "_splitpath_s")) do { char dr[5], di[20], ex[10]; memset(dr, 0xA5, 5); memset(di, 0xA5, 20); memset(ex, 0xA5, 10); { FN(int, nm, const char *, char *, size_t, char *, size_t, char *, size_t, char *, size_t) SAY(" result=%d", fp("C:\\dir\\longname.ext", dr, 5, di, 20, b, 5, ex, 10)); } dump(dr, 5); dump(di, 20); dump(b, 12); dump(ex, 10); } while (0);
        else if (strstr(nm, "wmktemp")) do { WCHAR t[40] = L"q27aXXXXXX"; if (strstr(nm, "_s")) { FN(int, nm, WCHAR *, size_t) SAY(" result=%d", fp(t, 40)); } else { FN(WCHAR *, nm, WCHAR *) SAY(" result=%s", fp(t) == t ? "the_buffer" : "other"); } t[5] = L'?'; t[6] = L'?'; t[7] = L'?'; t[8] = L'?'; t[9] = L'?'; SAY(" text=%ls", t); } while (0);
        else if (strstr(nm, "mktemp")) do { char t[40] = "q27bXXXXXX"; if (strstr(nm, "_s")) { FN(int, nm, char *, size_t) SAY(" result=%d", fp(t, 40)); } else { FN(char *, nm, char *) SAY(" result=%s", fp(t) == t ? "the_buffer" : "other"); } memset(t + 5, '?', 5); SAY(" text=%s", t); } while (0);
        else if (strstr(nm, "_fstat64")) do { FN(int, nm, int, void *) SAY(" result=%d", fp(-1, b)); dump(b, 56); } while (0);
        } tail(); put_row(); }
}
static const Group groups[] = { { "time", grp_time, 0, 0, 40000 }, { "o", grp_o, 0, 0, 25000 }, { "old", grp_o, 1, 0, 15000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; return frame_main(argc, argv, groups, 3, "q1440crt27"); }
