/*
 * sweep324_oracle.c - suite "q1440pairs2": msvcrt.dll against ucrtbase.dll, scans/wave4-pairs-question-p3.cpp (pairs_b.inc).
 *   p3    every call in both DLLs with an invalid parameter handler (h1: the handler was called)
 *   bare  the calls of ucrtbase whose handler was called, without a handler, each in a process of its own: exit code, output
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include "pairs_b.inc"
#include "bytes_run.inc"
static void grp_p3(int arg) { WCHAR f[MAX_PATH]; (void)arg; sep = " | "; drop(path_in(f, L"p3.exe"), x_p3, n_p3); run_lines("a", f, L" all", g_dir, 12000); }
static HANDLE outfile(WCHAR *o, int i) { SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; WCHAR n[20]; _snwprintf(n, 20, L"b%d.txt", i); path_in(o, n); return CreateFileW(o, GENERIC_READ | GENERIC_WRITE, 3, &sa, CREATE_ALWAYS, 0, NULL); }
static HANDLE start(const WCHAR *f, const WCHAR *args, HANDLE out) { STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR c[2 * MAX_PATH]; memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = out; _snwprintf(c, 2 * MAX_PATH, L"\"%ls\" %ls", f, args); if (!CreateProcessW(f, c, NULL, NULL, TRUE, 0, NULL, g_dir, &si, &pi)) return NULL; CloseHandle(pi.hThread); return pi.hProcess; }
static char *slurp(HANDLE h) { DWORD n = GetFileSize(h, NULL), g = 0; char *b = malloc((size_t)n + 1); SetFilePointer(h, 0, NULL, FILE_BEGIN); if (n) ReadFile(h, b, n, &g, NULL); b[g] = 0; CloseHandle(h); return b; }
static void grp_bare(int arg)
{
    static int row[900]; static char name[900][70]; int n = 0, r = 0, i, k; WCHAR f[MAX_PATH], o[8][MAX_PATH]; HANDLE h[8], p[8]; char *b, *s, *e, *u, *t; DWORD c; (void)arg; drop(path_in(f, L"p3b.exe"), x_p3, n_p3);
    h[0] = outfile(o[0], 0); p[0] = start(f, L"all", h[0]); if (!p[0]) return; WaitForSingleObject(p[0], 10000); CloseHandle(p[0]); b = slurp(h[0]);
    for (s = b; *s; s = e + 1) { e = strchr(s, '\n'); if (!e) break; *e = 0; t = strstr(s, " | "); if (!t) continue; r++; *t = 0; u = strstr(t + 3, " | u "); if (!u) u = t; t = strstr(u + 3, " h"); if (t && t[2] > '0' && t[2] <= '9' && n < 900) { row[n] = r; strncpy(name[n], s, 69); n++; } }
    for (i = 0; i < n; i += 8) {
        for (k = 0; k < 8 && i + k < n; k++) { { WCHAR z[60]; _snwprintf(z, 60, L"all %d %d", 1, row[i + k]); h[k] = outfile(o[k], k); p[k] = start(f, z, h[k]); } }
        for (k = 0; k < 8 && i + k < n; k++) { int late = 0; c = 0xFFFFFFFF; if (p[k]) { late = WaitForSingleObject(p[k], 8000) != 0; if (late) TerminateProcess(p[k], 0xDEAD); GetExitCodeProcess(p[k], &c); CloseHandle(p[k]); } b = slurp(h[k]); b[strcspn(b, "\r\n")] = 0; if (CASE("%s", name[i + k])) { g_ret = c; g_exc = 0; ROWST("%s%s", late ? "ended_by_force " : "", b); } free(b); }
    }
}
static const Group groups[] = { { "p3", grp_p3, 0, 0, 14000 }, { "bare", grp_bare, 0, 0, 60000 } };
int main(int argc, char **argv) { (void)guarded; (void)grp_env; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440pairs2"); }
