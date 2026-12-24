#pragma once
/* bytes_run.inc: write programs that travel as bytes, run them with a time limit, one row per line they print */
static int drop(const WCHAR *f, const void *d, DWORD n) { DWORD w = 0; HANDLE h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); if (h == INVALID_HANDLE_VALUE) return 0; WriteFile(h, d, n, &w, NULL); CloseHandle(h); return w == n; }
/* prog: full name; its output goes to a file. A line "name=value" gives the key name (sep: another text between the two), any other line the key "line"; a name seen before gets #2, #3.. */
static const char *sep = "=";
static void run_lines(const char *what, const WCHAR *prog, const WCHAR *args, const WCHAR *dir, DWORD ms)
{
    static char *seen[8000]; static char k[300]; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR out[MAX_PATH], cmd[2 * MAX_PATH]; HANDLE h, job; DWORD code = 0, late, size, got = 0; char *b, *p, *q, *e; int i, n = 0, c, lines = 0;
    if (!CASE("%s.run", what)) return;
    path_in(out, L"rows.txt"); h = CreateFileW(out, GENERIC_READ | GENERIC_WRITE, 3, &sa, CREATE_ALWAYS, 0, NULL);
    memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); si.hStdOutput = h; si.hStdError = NULL; _snwprintf(cmd, 2 * MAX_PATH, L"\"%ls\"%ls", prog, args);
    job = CreateJobObjectW(NULL, NULL);
    if (!CreateProcessW(prog, cmd, NULL, NULL, TRUE, CREATE_SUSPENDED, NULL, dir, &si, &pi)) { g_ret = 0; g_err = GetLastError(); ROW("not_started"); CloseHandle(h); return; }
    AssignProcessToJobObject(job, pi.hProcess); ResumeThread(pi.hThread);
    late = WaitForSingleObject(pi.hProcess, ms); if (late) { TerminateJobObject(job, 0xDEAD); WaitForSingleObject(pi.hProcess, 3000); } GetExitCodeProcess(pi.hProcess, &code); TerminateJobObject(job, 0); CloseHandle(job); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    size = GetFileSize(h, NULL); b = malloc((size_t)size + 1); SetFilePointer(h, 0, NULL, FILE_BEGIN); if (size) ReadFile(h, b, size, &got, NULL); b[got] = 0; CloseHandle(h); DeleteFileW(out);
    for (p = b; *p; p = q) {
        e = strchr(p, '\n'); q = e ? e + 1 : p + strlen(p); if (e) *e = 0; for (e = p; *e; e++) if (*e == '\t') *e = ' '; else if (*e == '\r') *e = e[1] ? ' ' : 0;
        if (!*p) continue;
        lines++; e = strstr(p, sep); if (e) { *e = 0; e += strlen(sep); } for (c = 1, i = 0; i < n; i++) if (!strcmp(seen[i], e ? p : "line")) c++;
        if (n < 8000) seen[n++] = e ? p : "line";
        if (c > 1) snprintf(k, sizeof k, "%s.%s.%.200s#%d", g_pre, what, e ? p : "line", c); else snprintf(k, sizeof k, "%s.%s.%.200s", g_pre, what, e ? p : "line");
        line(k, "OK", "-", "-", e ? e : p);
    }
    g_ret = code; g_exc = 0; ROWST("%slines=%d", late ? "ended_by_force " : "", lines);
}
/* ---- programs whose rows begin with "@number " and that write a row's name before its call: when a call ends the process or stands still, the next start goes on behind it ---- */
static HANDLE outfile(WCHAR *o, int i) { SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; WCHAR n[20]; _snwprintf(n, 20, L"b%d.txt", i); path_in(o, n); return CreateFileW(o, GENERIC_READ | GENERIC_WRITE, 3, &sa, CREATE_ALWAYS, 0, NULL); }
static HANDLE start(const WCHAR *f, const WCHAR *args, HANDLE out) { STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR c[2 * MAX_PATH]; memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = out; si.hStdError = NULL; _snwprintf(c, 2 * MAX_PATH, L"\"%ls\" %ls", f, args); if (!CreateProcessW(f, c, NULL, NULL, TRUE, 0, NULL, g_dir, &si, &pi)) return NULL; CloseHandle(pi.hThread); return pi.hProcess; }
static char *slurp(HANDLE h) { DWORD n = GetFileSize(h, NULL), g = 0; char *b = malloc((size_t)n + 1); SetFilePointer(h, 0, NULL, FILE_BEGIN); if (n) ReadFile(h, b, n, &g, NULL); b[g] = 0; CloseHandle(h); return b; }
static __inline void restart_rows(const WCHAR *f, int quiet, int limit, void (*seen)(int, const char *, const char *))
{
    WCHAR o[MAX_PATH], a[40]; int from = 1, starts = 0, end = 0;
    while (!end && starts++ < limit) {
        HANDLE h = outfile(o, 100), p; DWORD c = 0, sz = 0, z, t; char *b, *s, *e, *x; int late = 0, last = from; _snwprintf(a, 40, L"all %d", from); p = start(f, a, h); if (!p) break;
        for (t = GetTickCount(); WaitForSingleObject(p, 50); ) { z = GetFileSize(h, NULL); if (z != sz) { sz = z; t = GetTickCount(); } else if (GetTickCount() - t > 2500) { late = 1; TerminateProcess(p, 0xDEAD); WaitForSingleObject(p, 3000); break; } }
        GetExitCodeProcess(p, &c); CloseHandle(p); b = slurp(h);
        for (s = b; *s; s = e + 1) {
            char none = 0; e = strchr(s, '\n'); if (!e) e = s + strlen(s) - 1; else { *e = 0; if (e > s && e[-1] == '\r') e[-1] = 0; } for (x = s; *x; x++) if (*x == '\t' || *x == '\r') *x = ' '; (void)none;
            if (!strcmp(s, "@end")) { end = 1; break; }
            if (*s != '@') { if (from == 1 && *s && !quiet && CASE("other_%d", g_cur + 1)) { g_ret = 0; g_exc = 0; ROWST("%s", s); } continue; }
            last = atoi(s + 1); s = strchr(s, ' ') + 1; x = strstr(s, " | "); if (x) { *x = 0; x += 3; } if (seen) seen(last, s, x);
            if (!quiet && CASE("%s", s)) { g_exc = 0; g_ret = x ? 0 : c; if (x) ROWST("%s", x); else ROWST(late ? "STANDS STILL" : "THE PROCESS ENDS HERE"); }
        }
        from = last + 1; free(b); if (!end && !c && !late) break;
    }
    if (!quiet && CASE("starts")) { g_ret = 0; g_exc = 0; ROWST("%d%s", starts, end ? "" : " not at the end"); }
}
