/*
 * sweep324_oracle.c - suite "q1440pairs2": msvcrt.dll against ucrtbase.dll, scans/wave4-pairs-question-p3.cpp (pairs_b.inc).
 *   p3    every call in both DLLs with an invalid parameter handler (h1: the handler was called; only ucrtbase.dll exports a setter)
 *   bare  the calls whose handler was called in ucrtbase, in both DLLs, without a handler, each in a process of its own: exit code, output
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include "pairs_b.inc"
#include "bytes_run.inc"
static void grp_p3(int arg) { WCHAR f[MAX_PATH]; (void)arg; drop(path_in(f, L"p3.exe"), x_p3, n_p3); restart_rows(f, 0, 60, NULL); }
static int nbare, brow[900]; static char bname[900][70];
static void note(int nr, const char *name, const char *text) { const char *u = text ? strstr(text, " | u ") : NULL, *q = u ? strstr(u + 5, " h") : NULL; if (((q && q[2] > '0' && q[2] <= '9') || !text) && nbare < 900) { brow[nbare] = nr; snprintf(bname[nbare++], 70, "%s", name); } }
static void grp_bare(int arg)
{
    int i, k, m; WCHAR f[MAX_PATH], o[8][MAX_PATH]; HANDLE h[8], p[8]; char *b; DWORD c; (void)arg; drop(path_in(f, L"p3b.exe"), x_p3, n_p3); restart_rows(f, 1, 60, note);
    for (m = 1; m >= 0; m--) for (i = 0; i < nbare; i += 8) {
        for (k = 0; k < 8 && i + k < nbare; k++) { WCHAR z[60]; _snwprintf(z, 60, L"all %d %d", m, brow[i + k]); h[k] = outfile(o[k], k); p[k] = start(f, z, h[k]); }
        for (k = 0; k < 8 && i + k < nbare; k++) { int late = 0; c = 0xFFFFFFFF; if (p[k]) { late = WaitForSingleObject(p[k], 8000) != 0; if (late) TerminateProcess(p[k], 0xDEAD); GetExitCodeProcess(p[k], &c); CloseHandle(p[k]); } b = slurp(h[k]); { size_t z = strlen(b); char *q; while (z && (b[z - 1] == '\n' || b[z - 1] == '\r')) b[--z] = 0; if ((q = strrchr(b, '\n')) != NULL) memmove(b, q + 1, strlen(q + 1) + 1); if (!strncmp(b, "no handler", 10)) strcpy(b, "no answer"); } if (CASE("%s.%s", m ? "ucrtbase" : "msvcrt", bname[i + k])) { g_ret = c; g_exc = 0; ROWST("%s%s", late ? "ended_by_force " : "", b); } free(b); }
    }
}
static const Group groups[] = { { "p3", grp_p3, 0, 0, 30000 }, { "bare", grp_bare, 0, 0, 60000 } };
int main(int argc, char **argv) { (void)guarded; (void)grp_env; (void)run_lines; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440pairs2"); }
