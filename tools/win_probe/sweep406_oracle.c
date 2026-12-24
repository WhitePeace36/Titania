/*
 * sweep406_oracle.c - suite "q1440oforms": the invalid parameter handler and the errno of ucrtbase.dll's _o_ functions (CRT3-12).
 * Everything by GetProcAddress from ucrtbase.dll, one process per case: which handlers are set, then one call with a forbidden argument by its plain name and by its _o_ name.
 * errno_plain and errno_o are read by _errno and _o__errno of ucrtbase.dll; both are set before the call (77, then 88 where the address differs). CRASH:C0000409 = the call ended the process.
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
typedef void (__cdecl *IPH)(const WCHAR *, const WCHAR *, const WCHAR *, unsigned, uintptr_t);
static HMODULE u; static int np, no, nt_; static int *(__cdecl *e_p)(void), *(__cdecl *e_o)(void);
static void __cdecl h_p(const WCHAR *a, const WCHAR *b, const WCHAR *c, unsigned d, uintptr_t e) { (void)a; (void)b; (void)c; (void)d; (void)e; np++; }
static void __cdecl h_o(const WCHAR *a, const WCHAR *b, const WCHAR *c, unsigned d, uintptr_t e) { (void)a; (void)b; (void)c; (void)d; (void)e; no++; }
static void __cdecl h_t(const WCHAR *a, const WCHAR *b, const WCHAR *c, unsigned d, uintptr_t e) { (void)a; (void)b; (void)c; (void)d; (void)e; nt_++; }
static IPH sett(const char *n, IPH h, const char *say) { PF(IPH, (__cdecl *f))(IPH) = GET(u, n); if (!f) { SAY(" %s is missing", n); return NULL; } h = f(h); if (say) SAY(" %s gave %s;", say, !h ? "NULL" : h == h_p ? "the plain one's" : h == h_o ? "the _o_ one's" : h == h_t ? "the thread's" : "another"); return h; }
static const char *who(const char *n) { PF(IPH, (__cdecl *f))(void) = GET(u, n); IPH h; if (!f) return "missing"; h = f(); return !h ? "NULL" : h == h_p ? "h_plain" : h == h_o ? "h_o" : h == h_t ? "h_thread" : "another"; }
static void prepare(int k)
{
    switch (k) { case 1: sett("_set_invalid_parameter_handler", h_p, NULL); break; case 2: sett("_o__set_invalid_parameter_handler", h_o, NULL); break; case 3: sett("_set_invalid_parameter_handler", h_p, NULL); sett("_o__set_invalid_parameter_handler", h_o, NULL); break; case 4: sett("_o__set_invalid_parameter_handler", h_o, NULL); sett("_set_invalid_parameter_handler", h_p, NULL); break;
    case 5: sett("_set_invalid_parameter_handler", NULL, NULL); break; case 6: sett("_o__set_invalid_parameter_handler", NULL, NULL); break; case 7: sett("_set_thread_local_invalid_parameter_handler", h_t, NULL); break; case 8: sett("_o__set_thread_local_invalid_parameter_handler", h_t, NULL); break; case 9: sett("_set_invalid_parameter_handler", NULL, NULL); sett("_o__set_invalid_parameter_handler", NULL, NULL); break; default: break; }
}
static const char *const kn[] = { "nothing_set", "plain_set", "o_set", "plain_then_o_set", "o_then_plain_set", "plain_set_to_NULL", "o_set_to_NULL", "plain_thread_local_set", "o_thread_local_set", "both_set_to_NULL" };
static const char *const fn[] = { "strcat_s", "_stat64", "qsort", "asctime", "wcscpy_s", "_close", "fclose", "_itoa_s", "strtol", "_access", "fopen", "_localtime64", "setlocale", "getenv", "_chsize_s", "wcstol", "_putenv_s", "ungetc", "_get_errno", "mbstowcs_s" };
static const char *const an[] = { "NULL,10,a", "x,NULL", "p,3,0,compare", "NULL", "NULL,10,a", "-1", "NULL", "1,NULL,10,10", "1,NULL,99", "NULL,0", "NULL,r", "NULL", "99,C", "NULL", "-1,0", "1,NULL,99", "NULL,a", "a,NULL", "NULL", "NULL,NULL,5,a,1" };
static int __cdecl cmp(const void *a, const void *b) { (void)a; (void)b; return 0; }
#define F(ret, ...) ((ret (__cdecl *)(__VA_ARGS__))f)
static LONGLONG call(int i, void *f)
{
    static int ar[8]; static __int64 tt;
    (void)tt; switch (i) { case 0: return F(int, char *, size_t, const char *)(NULL, 10, "a"); case 1: return F(int, const char *, void *)("C:\\Windows", NULL); case 2: F(void, void *, size_t, size_t, void *)(ar, 3, 0, (void *)(ULONG_PTR)cmp); return 0; case 3: return F(char *, void *)(NULL) != NULL; case 4: return F(int, WCHAR *, size_t, const WCHAR *)(NULL, 10, L"a"); case 5: return F(int, int)(-1); case 6: return F(int, void *)(NULL); case 7: return F(int, int, char *, size_t, int)(1, NULL, 10, 10); case 8: return F(long, const char *, char **, int)("1", NULL, 99); case 9: return F(int, const char *, int)(NULL, 0);
    case 10: return F(void *, const char *, const char *)(NULL, "r") != NULL; case 11: return F(void *, const __int64 *)(NULL) != NULL; case 12: return F(char *, int, const char *)(99, "C") != NULL; case 13: return F(char *, const char *)(NULL) != NULL; case 14: return F(int, int, __int64)(-1, 0); case 15: return F(long, const WCHAR *, WCHAR **, int)(L"1", NULL, 99); case 16: return F(int, const char *, const char *)(NULL, "a"); case 17: return F(int, int, void *)('a', NULL); case 18: return F(int, int *)(NULL); default: return F(int, size_t *, WCHAR *, size_t, const char *, size_t)(NULL, NULL, 5, "a", 1); }
}
static int mb_arg_ok(int i) { return i != 19 || 1; }
static void load(void) { u = LoadLibraryW(L"ucrtbase.dll"); *(void **)&e_p = GET(u, "_errno"); *(void **)&e_o = GET(u, "_o__errno"); }
static void grp_set(int arg)
{
    int k; (void)arg; load();
    if (CASE("the_two_errnos")) { o_[0] = 0; SAY("_o__errno %s", !e_o ? "is missing" : e_o() == e_p() ? "gives the address of _errno" : "gives another address than _errno"); if (e_o) { *e_p() = 77; *e_o() = 88; SAY("; plain written 77, then _o_ 88: plain reads %d, _o_ reads %d", *e_p(), *e_o()); } SAY("; same function: _errno %s", (void *)e_o == (void *)e_p ? "yes" : "no"); put_row(); }
    for (k = 0; k < 10; k++) if (CASE("get.%s", kn[k])) { o_[0] = 0; prepare(k); SAY("_get=%s", who("_get_invalid_parameter_handler")); SAY(" _o__get=%s", who("_o__get_invalid_parameter_handler")); SAY(" _get_thread_local=%s", who("_get_thread_local_invalid_parameter_handler")); SAY(" _o__get_thread_local=%s", who("_o__get_thread_local_invalid_parameter_handler")); sett("_set_invalid_parameter_handler", NULL, "_set(NULL)"); sett("_o__set_invalid_parameter_handler", NULL, "_o__set(NULL)"); put_row(); NEXT_PROCESS(); }
    for (k = 0; k < 10; k++) { static const char *const rn[] = { "_invalid_parameter_noinfo", "_o__invalid_parameter_noinfo", "_invalid_parameter_noinfo_noreturn", "_o__invalid_parameter_noinfo_noreturn" }; int i; for (i = 0; i < 4; i++) if (CASE("raise.%s.%s", kn[k], rn[i])) { PF(void, (__cdecl *f))(void) = GET(u, rn[i]); o_[0] = 0; prepare(k); if (f) f(); SAY("%s, came back; calls: plain=%d o=%d thread=%d", f ? "there" : "missing", np, no, nt_); put_row(); NEXT_PROCESS(); } }
}
static void grp_calls(int arg)
{
    int k, i, o; load();
    for (k = arg * 5; k < arg * 5 + 5; k++) for (i = 0; i < 20; i++) for (o = 0; o < 2; o++) { char n[60]; void *f; if (!mb_arg_ok(i)) continue; snprintf(n, 60, "%s%s", o ? "_o_" : "", fn[i]); if (!CASE("%s.%s(%s)", kn[k], n, an[i])) continue;
        f = GET(u, n); if (!f) { SKIPROW("not exported"); continue; } { LONGLONG r; int a, b; o_[0] = 0; prepare(k); *e_p() = 77; if (e_o && e_o() != e_p()) *e_o() = 88; r = call(i, f); a = *e_p(); b = e_o ? *e_o() : -1; SAY("returns %lld; calls: plain=%d o=%d thread=%d; errno_plain=%d errno_o=%d", r, np, no, nt_, a, b); put_row(); } NEXT_PROCESS(); }
}
static const Group groups[] = { { "set", grp_set, 0, 0, 15000 }, { "calls", grp_calls, 0, 0, 34000 }, { "calls2", grp_calls, 1, 0, 34000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; return frame_main(argc, argv, groups, 3, "q1440oforms"); }
