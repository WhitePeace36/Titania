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
