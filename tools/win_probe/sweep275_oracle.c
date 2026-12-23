/*
 * sweep275_oracle.c - suite "q1440harderr" (WW5A-3): NtRaiseHardError with STATUS_SERVICE_NOTIFICATION and strings that do not fit their lengths.
 *   The call runs in a thread. The fourth parameter is the time after which the box closes itself (700 ms); another thread looks for the box and
 *   reads its texts. A call that is not back after 4 s gets a row that says so, the thread and the process end, the next case starts in a new one.
 *   The cases without a time come last. OptionShutdownSystem (6) is never used.
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#pragma comment(lib, "user32.lib")

static char o_[3000];
#define SAY(...) snprintf(o_ + strlen(o_), sizeof o_ - strlen(o_), __VA_ARGS__)
static void say_w(const WCHAR *s) { int n = 0; for (; *s && n < 60; s++, n++) if (*s >= 32 && *s < 127) SAY("%c", *s); else SAY("{%04X}", *s); }
typedef struct { USHORT n, m; WCHAR *b; } Str;
typedef LONG(WINAPI *rh_t)(LONG, ULONG, ULONG, ULONG_PTR *, ULONG, ULONG *);
static rh_t h_f; static LONG h_status; static ULONG h_n, h_mask, h_opt; static ULONG_PTR *h_par; static ULONG *h_resp; static volatile LONG h_ret, h_xc; static volatile DWORD h_t;
static DWORD WINAPI h_run(void *p) { DWORD t = GetTickCount(); (void)p; 
#ifdef _MSC_VER
    __try { h_ret = h_f(h_status, h_n, h_mask, h_par, h_opt, h_resp); } __except (EXCEPTION_EXECUTE_HANDLER) { h_xc = (LONG)GetExceptionCode(); }
#else
    h_ret = h_f(h_status, h_n, h_mask, h_par, h_opt, h_resp);
#endif
    h_t = GetTickCount() - t; return 0; }
/* the boxes that are there: dialogs of other processes */
static HWND b_old[16], b_w; static int b_n;
static BOOL CALLBACK b_enum(HWND w, LPARAM l) { WCHAR c[20] = L""; DWORD pid = 0; int i; GetClassNameW(w, c, 20); GetWindowThreadProcessId(w, &pid); if (wcscmp(c, L"#32770") || !IsWindowVisible(w)) return TRUE; for (i = 0; i < b_n; i++) if (b_old[i] == w) return TRUE; if (l) { if (b_n < 16) b_old[b_n++] = w; return TRUE; } if (pid == GetCurrentProcessId()) return TRUE; b_w = w; return FALSE; }
static BOOL CALLBACK b_child(HWND w, LPARAM l) { WCHAR c[20] = L"", t[100] = L""; DWORD_PTR r = 0; (void)l; GetClassNameW(w, c, 20); if (!SendMessageTimeoutW(w, WM_GETTEXT, 100, (LPARAM)t, SMTO_ABORTIFHUNG, 200, &r)) SAY(" %ls:not_readable_%lu", c, GetLastError()); else { SAY(" %ls:\"", c); say_w(t); SAY("\""); } return TRUE; }
static ULONG resp;
static void one(void)       /* runs the prepared call and writes the row */
{
    HANDLE t; DWORD t0; int seen = 0, back = 0; HWND w = NULL; DWORD shown = 0, gone = 0; b_n = 0; EnumWindows(b_enum, 1); if (b_n) SAY("[%d older box(es) on the screen] ", b_n); h_ret = 0x1440; h_xc = 0; h_t = 0; t = CreateThread(NULL, 0, h_run, NULL, 0, NULL); t0 = GetTickCount();
    while (GetTickCount() - t0 < 4000) { back = WaitForSingleObject(t, 15) == 0; if (!w) { b_w = NULL; EnumWindows(b_enum, 0); w = b_w; if (w) { WCHAR c[100] = L""; shown = GetTickCount() - t0; seen = 1; InternalGetWindowText(w, c, 100); SAY("box: caption=\""); say_w(c); SAY("\""); EnumChildWindows(w, b_child, 0); SAY("; "); } } else if (!gone && !IsWindow(w)) gone = GetTickCount() - t0; if (back && (!w || gone || GetTickCount() - t0 > 2500)) { if (w || GetTickCount() - t0 > 250) break; } }
    (void)shown; if (!seen) SAY("no box; "); if (w) SAY("the box is %s; ", gone ? gone < 500 ? "gone at once" : gone < 1800 ? "gone after its time" : "gone later" : IsWindow(w) ? "still there" : "gone");
    if (back) { if (h_xc) SAY("exception %08lX", h_xc); else SAY("status=%08lX", h_ret); SAY(" came back %s", h_t < 400 ? "at once" : h_t < 1800 ? "after the box's time" : "later"); g_ret = h_ret; }
    else { SAY("not back after 4 s"); if (w) { BOOL k = PostMessageW(w, WM_CLOSE, 0, 0); SAY("; WM_CLOSE posted=%d/%lu", k, k ? 0 : GetLastError()); if (!WaitForSingleObject(t, 800)) { SAY(", then back with status=%08lX", h_ret); back = 1; } } if (!back) { TerminateThread(t, 7); Sleep(700); SAY("; after TerminateThread the box is %s", w && IsWindow(w) ? "still there" : "gone"); } g_ret = 0; }
    if (h_resp == &resp) SAY(" response=%ld", *h_resp == SEED ? -1L : (long)*h_resp); g_exc = 0; ROWST("%s", o_); NEXT_PROCESS();
}
static WCHAR s_text[64] = L"q1440 text", s_cap[64] = L"q1440 caption"; static Str u_text, u_cap; static ULONG_PTR par[6];
static void ready(LONG st, ULONG n, ULONG mask, ULONG opt)
{
    u_text.b = s_text; u_text.n = (USHORT)(2 * wcslen(s_text)); u_text.m = u_text.n + 2; u_cap.b = s_cap; u_cap.n = (USHORT)(2 * wcslen(s_cap)); u_cap.m = u_cap.n + 2; memset(par, 0, sizeof par); par[0] = (ULONG_PTR)&u_text; par[1] = (ULONG_PTR)&u_cap; par[2] = MB_OK | MB_ICONERROR; par[3] = 700; resp = SEED; o_[0] = 0;
    h_f = (rh_t)GET(g_nt, "NtRaiseHardError"); h_status = st; h_n = n; h_mask = mask; h_opt = opt; h_par = par; h_resp = &resp;
}
enum { V_GOOD, V_LEN_ABOVE_MAX, V_MAX_0, V_LEN_ODD, V_LEN_ODD_ABOVE_MAX, V_MAX_EQ_LEN, V_EMPTY, V_EMPTY_NULL, V_BUF_1000, V_BUF_NULL, V_BUF_ODD, V_STR_1000, V_STR_ODD, V_MAX_BEYOND, V_LEN_BEYOND, V_LEN_ABOVE_MAX_AT_THE_END, NV };
static const char *const vn[] = { "good", "Length_above_MaximumLength", "MaximumLength_0", "Length_odd", "Length_odd_and_above_MaximumLength", "MaximumLength_equals_Length", "Length_0", "Length_0_Buffer_NULL", "Buffer_1000h", "Buffer_NULL_Length_20", "Buffer_at_an_odd_address", "UNICODE_STRING_at_1000h", "UNICODE_STRING_at_an_odd_address", "MaximumLength_reaches_into_a_bad_page", "Length_reaches_into_a_bad_page", "Length_above_MaximumLength_right_before_a_bad_page" };
static void bend(int v, int which)
{
    Str *u = which ? &u_cap : &u_text; static BYTE odd[sizeof(Str) + 1], ob[80]; BYTE *na = NULL; int len = u->n;
    switch (v) { case V_LEN_ABOVE_MAX: u->m = u->n - 6; break; case V_MAX_0: u->m = 0; break; case V_LEN_ODD: u->n--; break; case V_LEN_ODD_ABOVE_MAX: u->n--; u->m = u->n - 5; break; case V_MAX_EQ_LEN: u->m = u->n; break; case V_EMPTY: u->n = 0; break; case V_EMPTY_NULL: u->n = u->m = 0; u->b = NULL; break; case V_BUF_1000: u->b = (WCHAR *)0x1000; break; case V_BUF_NULL: u->b = NULL; break;
    case V_BUF_ODD: memcpy(ob + 1, u->b, (size_t)len + 2); u->b = (WCHAR *)(ob + 1); break; case V_STR_1000: par[which] = 0x1000; break; case V_STR_ODD: memcpy(odd + 1, u, sizeof *u); par[which] = (ULONG_PTR)(odd + 1); break;
    case V_MAX_BEYOND: guarded(0x1000, 0x1000, &na); memcpy(na - len, u->b, (size_t)len); u->b = (WCHAR *)(na - len); u->m = (USHORT)(len + 0x100); break; case V_LEN_BEYOND: guarded(0x1000, 0x1000, &na); memcpy(na - 8, u->b, 8); u->b = (WCHAR *)(na - 8); break; case V_LEN_ABOVE_MAX_AT_THE_END: guarded(0x1000, 0x1000, &na); memcpy(na - 8, u->b, 8); u->b = (WCHAR *)(na - 8); u->m = 8; break; default: break; }
}
#define SVC 0x40000018
#define SVCO 0x50000018
static void grp_strings(int arg)       /* arg: the option; 0 is what programs were seen to give */
{
    int v, w; for (w = 0; w < 3; w++) for (v = 0; v < NV; v++) { if ((w == 2 && (v < 1 || v > 4)) || (w && !v) || (arg && (v > V_LEN_ODD || w == 2))) continue; if (CASE("50000018h.option_%d.4_parameters.%s.%s", arg, w == 0 ? "text" : w == 1 ? "caption" : "both", vn[v])) { ready((LONG)SVCO, 4, 3, (ULONG)arg); if (w != 1) bend(v, 0); if (w) bend(v, 1); one(); } }
}
static void grp_others(int arg)
{
    static const int opt[] = { 0, 1, 2, 3, 4, 5, 7, 8, 9 }; int i; (void)arg;
    for (i = 0; i < 9; i++) if (CASE("50000018h.4_parameters.good.option_%d.type_%s", opt[i], opt[i] == 2 ? "OKCANCEL" : opt[i] == 4 ? "YESNO" : "OK")) { ready((LONG)SVCO, 4, 3, (ULONG)opt[i]); if (opt[i] == 2) par[2] = MB_OKCANCEL; if (opt[i] == 4) par[2] = MB_YESNO; one(); }
    for (i = 0; i < 2; i++) if (CASE("40000018h.option_1.4_parameters.good.error_mode_%s", i ? "0" : "FAILCRITICALERRORS")) { if (i) SetErrorMode(0); ready(SVC, 4, 3, 1); one(); }
    if (CASE("50000018h.option_1.4_parameters.good.mask_FFFFFFF3")) { ready((LONG)SVCO, 4, 0xFFFFFFF3, 1); one(); }
    for (i = 0; i < 3; i++) if (CASE("50000018h.option_1.%s", i == 0 ? "5_parameters" : i == 1 ? "6_parameters" : "20_parameters")) { ready((LONG)SVCO, i == 0 ? 5 : i == 1 ? 6 : 20, 3, 1); one(); }
    for (i = 0; i < 4; i++) if (CASE("50000018h.option_1.4_parameters.good.%s", i == 0 ? "parameters_NULL" : i == 1 ? "parameters_1000h" : i == 2 ? "response_NULL" : "response_1000h")) { ready((LONG)SVCO, 4, 3, 1); if (i == 0) h_par = NULL; if (i == 1) h_par = (ULONG_PTR *)0x1000; if (i == 2) h_resp = NULL; if (i == 3) h_resp = (ULONG *)0x1000; one(); }
    for (i = 0; i < 2; i++) if (CASE("%s.option_1.4_parameters.good", i ? "C0000144h" : "C0000005h.error_mode_FAILCRITICALERRORS")) { ready(i ? (LONG)0xC0000144 : (LONG)0xC0000005, 4, 0, 1); par[0] = par[1] = 0; one(); }
}
static void grp_no_time(int arg)        /* without a fourth parameter nothing closes the box */
{
    static const int v[] = { V_LEN_ABOVE_MAX, V_MAX_0, V_LEN_ODD, V_GOOD }; int i, o; (void)arg; for (i = 0; i < 4; i++) for (o = 0; o < 2; o++) if (CASE("50000018h.option_%d.3_parameters.text.%s", o, vn[v[i]])) { ready((LONG)SVCO, 3, 3, (ULONG)o); bend(v[i], 0); one(); }
}
static void grp_calls(int arg)          /* tests/ntdll.c:5934 to 5949, the calls with C0000001h as they stand there (without the one for a shutdown) */
{
    static const struct { const char *n; ULONG np, mask; int par, opt, resp; } c[] = { { "response_NULL", 0, 0, 0, 0, 1 }, { "response_at_the_end_of_the_address_space", 0, 0, 0, 0, 2 }, { "5_parameters_that_are_NULL", 5, 0, 0, 0, 0 }, { "option_9", 0, 0, 0, 9, 0 }, { "1_parameter_that_is_NULL", 1, 0, 0, 0, 0 }, { "1_string_at_100h", 1, 1, 1, 0, 0 }, { "nothing.option_7", 0, 0, 0, 7, 0 }, { "nothing.option_0", 0, 0, 0, 0, 0 }, { "nothing.option_1", 0, 0, 0, 1, 0 } }; int i, m; (void)arg;
    for (m = 0; m < 2; m++) for (i = 0; i < 9; i++) if (CASE("C0000001h.error_mode_%s.%s", m ? "0" : "FAILCRITICALERRORS", c[i].n)) { SetErrorMode(m ? 0 : SEM_FAILCRITICALERRORS); ready((LONG)0xC0000001, c[i].np, c[i].mask, (ULONG)c[i].opt); par[0] = 0x100; if (!c[i].par) h_par = NULL; if (c[i].resp) h_resp = c[i].resp == 1 ? NULL : (ULONG *)(INT_PTR)-10000; one(); }
}
static const Group groups[] = { /* { "strings", grp_strings, 0, 0, 50000 }, { "strings", grp_strings, 1, 0, 20000 }, { "others", grp_others, 0, 0, 40000 }, { "no_time", grp_no_time, 0, 0, 40000 }: push 26 */ { "calls", grp_calls, 0, 0, 80000 } };
int main(int argc, char **argv) { (void)grp_env; (void)grp_strings; (void)grp_others; (void)grp_no_time; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440harderr"); }
