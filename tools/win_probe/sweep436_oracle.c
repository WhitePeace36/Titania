/*
 * sweep436_oracle.c - suite "q1440names": the element and attribute names that the manifests of this machine use (run28/names.c, run by sweep436_build.cmd, wrote them down), with their counts and one file name each,
 *   and for each: a manifest that holds only the start tags from the root down to it: CreateActCtxW, and the start of a program beside it.
 */
#include "run28/mft.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
static void grp_names(int kind)
{
    static const char *const kn[] = { "exe", "dll", "file", "sxs", "#" }; WCHAR p[MAX_PATH]; FILE *f; static char l[8000]; static char *ln[9000]; static Mft m[9000]; int n = 0, i, j, c; if (!GetEnvironmentVariableW(L"Q28_NAMES", p, MAX_PATH)) { GetEnvironmentVariableW(L"TEMP", p, MAX_PATH - 20); wcscat(p, L"\\q28names.txt"); }
    f = _wfopen(p, L"rb"); if (!f) { INFO("list", "there is none"); return; } while (n < 9000 && fgets(l, sizeof l, f)) { char *t = strchr(l, '\t'); if (!t) continue; *t = 0; if (strcmp(l, kn[kind])) continue; l[strlen(l)] = '\t'; t[strcspn(t + 1, "\r\n") + 1] = 0; ln[n++] = _strdup(t + 1); } fclose(f);
    if (kind == 4) { for (i = 0; i < n; i++) { *strchr(ln[i], '\t') = 0; INFO("list", "%s", ln[i]); } return; }
    /* sorted, so that the rows of the rounds compare */
    for (i = 1; i < n; i++) { char *x = ln[i]; for (j = i; j && strcmp(ln[j - 1], x) > 0; j--) ln[j] = ln[j - 1]; ln[j] = x; }
    for (c = 0; c < n; c += 60) if (CASE("part_%d", c / 60)) { int e = c + 60 < n ? c + 60 : n; for (i = c; i < e; i++) { char *k = ln[i], *a = strchr(k, '\t'), *b = strchr(a + 1, '\t'), *d = strchr(b + 1, '\t'), *q; int deep = 0; *a = *b = *d = 0; for (q = k; *q && *q != ' '; q++) { if (*q == '{') while (*q && *q != '}') q++; if (*q == '/') deep++; } memset(&m[i], 0, sizeof *m); m[i].doc = d + 1; m[i].no_run = kind == 3 && deep > 1; }
        mft_run(m + c, e - c); for (i = c; i < e; i++) { char key[900], det[500]; char *k = ln[i], *a = k + strlen(k) + 1, *b = a + strlen(a) + 1; snprintf(key, sizeof key, "%s.%s", g_pre, k); snprintf(det, sizeof det, "count=%s in %s: %s", a, b, *m[i].doc ? mft_say(&m[i]) : "not asked (too long)"); line(key, "OK", "-", "-", det); } o_[0] = 0; SAY("%d names", e - c); put_row(); }
}
static const Group groups[] = { { "about", grp_names, 4, 0, 5000 }, { "exe", grp_names, 0, 0, 30000 }, { "dll", grp_names, 1, 0, 30000 }, { "file", grp_names, 2, 0, 30000 }, { "sxs", grp_names, 3, 0, 30000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; (void)dog_off; return frame_main(argc, argv, groups, 5, "q1440names"); }
