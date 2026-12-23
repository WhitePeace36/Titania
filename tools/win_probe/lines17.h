/*
 * lines17.h - runs functions of Titania's own tests unchanged (lines17/x.inc, with the line numbers of the test) and writes one row
 * per check: <case>.line_N[.k-th time] <TAB> OK or EXC:<code> <TAB> 1 (the check holds) or 0, for a HRESULT its value.
 * A crash or a hang outside of a check: the row <case>.after_line_N.
 * Commits: ntdll_conf_583 5b742a413, wndproc_image_575 d48f90795, codepage 66bb104f6, mfsession and the old amstream a5dbe09f3 (test_archive_sinks_basic up to its argument checks);
 * eos_pin and eos_new: amstream.c of w1440-red-media 5e8d97b6e; udp879: wave_879 3eca662ad.
 */
#ifdef __GNUC__
#pragma GCC diagnostic ignored "-Wunused-variable"    /* a function that is cut short */
#pragma GCC diagnostic ignored "-Wmissing-field-initializers"
#pragma GCC diagnostic ignored "-Wsign-compare"
#endif
static struct { int line, n; } t_seen[500];
static int t_ns, t_n, t_bad, t_only_bad, fails;
static char t_base[240], t_list[1500];
static void t_begin(int only_bad) { t_ns = t_n = t_bad = fails = 0; t_list[0] = 0; t_only_bad = only_bad; snprintf(t_base, sizeof t_base, "%s", g_key); }
static void t_note(int line_no, int ok, int is_hr, HRESULT hr, const char *text)
{
    char k[300], st[24] = "OK", r[24], d[260]; int i, n; DWORD e = GetLastError();
    for (i = 0; i < t_ns && t_seen[i].line != line_no; i++) ;
    if (i == t_ns && t_ns < 499) { t_seen[t_ns].line = line_no; t_seen[t_ns++].n = 0; }
    n = ++t_seen[i].n; t_n++;
    if (g_exc) { ok = 0; snprintf(st, sizeof st, "EXC:%08lX", (unsigned long)g_exc); }
    if (!ok) { t_bad++; if (strlen(t_list) < sizeof t_list - 40) snprintf(t_list + strlen(t_list), 40, g_exc ? " %d(%08lX)" : " %d", line_no, (unsigned long)g_exc); }
    if (!ok || !t_only_bad) {
        snprintf(k, sizeof k, n > 1 ? "%s.line_%d.%d" : "%s.line_%d", t_base, line_no, n);
        if (g_exc) strcpy(r, "-"); else if (is_hr) snprintf(r, sizeof r, "0x%08lX", (unsigned long)hr); else snprintf(r, sizeof r, "%d", ok);
        snprintf(d, sizeof d, "%s %.230s", ok ? "holds:" : "WRONG:", text);
        for (i = 0; d[i]; i++) if (d[i] == '\t' || d[i] == '\n' || d[i] == '\r') d[i] = ' ';
        line(k, st, r, "-", d);
    }
    snprintf(g_sh->key, sizeof g_sh->key, "%.190s.after_line_%d", t_base, line_no);
    g_exc = 0; SetLastError(e);
}
static void t_end(const char *more) { snprintf(g_key, sizeof g_key, "%s", t_base); memcpy(g_sh->key, g_key, sizeof g_sh->key); g_ret = t_bad; g_exc = 0; g_err = SEED; ROW("checks=%d wrong=%d%s %s", t_n, t_bad, t_list, more); }
#define CHECK(c, ...) do { volatile int ok_ = 0; g_exc = 0; TRY ok_ = (c) ? 1 : 0; CATCH t_note(__LINE__, ok_, 0, 0, #c); } while (0)
#define CHECK_HR(x, want) do { volatile HRESULT hr_ = 0; g_exc = 0; TRY hr_ = (x); CATCH t_note(__LINE__, hr_ == (HRESULT)(want), 1, hr_, #x " == " #want); } while (0)
/* the tests' own output */
static __inline int t_quiet(const char *f, ...) { (void)f; return 0; }
#define printf t_quiet
