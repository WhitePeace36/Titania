/*
 * testrun.inc - runs Titania's own test programs (built with MinGW from commit 56455f1c6, in tools/win_probe/run9/) as
 * they are, so that a row shows the exact line of a test on real Windows. Rows:
 *   q1440.run.<test>[.<argument>]        return value = exit code of the test, last = its last line
 *   q1440.run.<test>[...].fail_<nn>      a line with FAIL that it printed
 * SLOTS tests run at the same time, each in its own directory and with its own time limit; whatever a test starts ends
 * with it (job). A console of its own keeps Ctrl+C events of a test away from the others. The programs come from %Q1440_TESTS% or are unpacked from the archive in the repository.
 */
#include "q1440.h"
typedef struct { const char *exe, *args; int ms; } Test;
typedef struct { HANDLE p, job, out; WCHAR file[MAX_PATH]; DWORD t0, code; int state; } Run;     /* state: 0 not started, 1 runs, 2 ended, 3 over time, 4 cannot start */

static void hide(char *s, const char *what, const char *with)    /* no user, machine or directory names in the rows */
{
    size_t n = strlen(what), m = strlen(with);
    char *p = s;
    if (n < 3 || m > n) return;
    while ((p = strstr(p, what)) != NULL) {
        memcpy(p, with, m);
        memmove(p + m, p + n, strlen(p + n) + 1);
        p += m;
    }
}
static void clean(char *s)
{
    static char tmp[2][MAX_PATH], user[64], pc[64];
    char *p;
    DWORD n = 64, k = 64;
    if (!tmp[0][0]) {
        GetTempPathA(MAX_PATH, tmp[0]);
        GetLongPathNameA(tmp[0], tmp[1], MAX_PATH);
        GetEnvironmentVariableA("USERNAME", user, n);
        GetComputerNameA(pc, &k);
    }
    hide(s, tmp[0], "<tmp>"); hide(s, tmp[1], "<tmp>"); hide(s, user, "<u>"); hide(s, pc, "<pc>");
    for (p = s; *p; p++) if ((unsigned char)*p < 32) *p = ' ';
}
static void start_test(const Test *t, Run *r, const WCHAR *dir, int i)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    WCHAR exe[MAX_PATH], cwd[MAX_PATH], cmd[MAX_PATH + 100], nm[32];
    _snwprintf(exe, MAX_PATH, L"%ls\\%hs.exe", dir, t->exe);
    _snwprintf(cmd, MAX_PATH + 100, L"\"%ls\"%hs%hs", exe, *t->args ? " " : "", t->args);
    _snwprintf(nm, 32, L"cwd%d", i); CreateDirectoryW(path_in(cwd, nm), NULL);
    _snwprintf(nm, 32, L"out%d.txt", i);
    r->out = CreateFileW(path_in(r->file, nm), FILE_APPEND_DATA | SYNCHRONIZE, 7, &sa, CREATE_ALWAYS, 0, NULL);
    memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = r->out;
    r->t0 = GetTickCount();
    if (!CreateProcessW(exe, cmd, NULL, NULL, TRUE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, cwd, &si, &pi)) { r->state = 4; r->code = GetLastError(); CloseHandle(r->out); return; }
    r->job = CreateJobObjectW(NULL, NULL);
    memset(&li, 0, sizeof li); li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK;
    SetInformationJobObject(r->job, JobObjectExtendedLimitInformation, &li, sizeof li);
    AssignProcessToJobObject(r->job, pi.hProcess);
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread); CloseHandle(r->out);
    r->p = pi.hProcess; r->state = 1;
}
static void show_test(Run *r)
{
    static char b[300001], key[300];
    static char last[400];
    char *l, *e;
    DWORD n = 0;
    int f = 0;
    HANDLE h = CreateFileW(r->file, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    last[0] = 0;
    if (h != INVALID_HANDLE_VALUE) { ReadFile(h, b, sizeof b - 1, &n, NULL); CloseHandle(h); }
    b[n] = 0;
    for (l = b; l && *l; l = e) {
        e = strchr(l, '\n');
        if (e) *e++ = 0;
        clean(l);
        if (!*l) continue;
        snprintf(last, sizeof last, "%.390s", l);
        if (!strstr(l, "FAIL") || f >= 80) continue;
        snprintf(key, sizeof key, "%s.fail_%02d", g_key, ++f);
        if (strlen(l) > 600) l[600] = 0;
        line(key, "OK", "-", "-", l);
    }
    g_ret = r->code; g_err = SEED; g_exc = 0;
    if (r->state == 3) { line(g_key, "TIMEOUT", "-", "-", last); return; }
    if (r->state == 4) { ROW("cannot start, error %lu", r->code); return; }
    ROWST("fails=%d last=%s", f, last);
}
static void run_tests(const Test *t, int n, int slots)
{
    static Run r[80];
    WCHAR dir[MAX_PATH], cmd[2 * MAX_PATH];
    int i, k, next, shown;
    if (!GetEnvironmentVariableW(L"Q1440_TESTS", dir, MAX_PATH)) {
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        path_in(dir, L"tests");
        if (GetFileAttributesW(dir) == INVALID_FILE_ATTRIBUTES) {
            CreateDirectoryW(dir, NULL);
            _snwprintf(cmd, 2 * MAX_PATH, L"tar.exe -xzf tools\\win_probe\\run9\\tests_%ls.tgz -C \"%ls\"", sizeof(void *) == 8 ? L"x64" : L"x86", dir);
            memset(&si, 0, sizeof si); si.cb = sizeof si;
            if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { WaitForSingleObject(pi.hProcess, 20000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
        }
    }
    INFO("setup", "programs=%d", GetFileAttributesW(dir) != INVALID_FILE_ATTRIBUTES);
    next = shown = g_from > 1 ? g_from - 2 : 0;     /* a new child goes on after the last row */
    g_cur = 1 + shown;
    while (shown < n) {
        int busy = 0;
        for (i = shown; i < next; i++) {
            if (r[i].state != 1) continue;
            if (!WaitForSingleObject(r[i].p, 0)) { GetExitCodeProcess(r[i].p, &r[i].code); r[i].state = 2; }
            else if (GetTickCount() - r[i].t0 > (DWORD)t[i].ms) r[i].state = 3;
            else { busy++; continue; }
            CloseHandle(r[i].job); CloseHandle(r[i].p);
        }
        for (k = busy; k < slots && next < n; k++) { start_test(&t[next], &r[next], dir, next); next++; }
        while (shown < next && r[shown].state != 1) {
            if (CASE("%s%s%s", t[shown].exe, *t[shown].args ? "." : "", t[shown].args)) show_test(&r[shown]);
            shown++;
        }
        Sleep(20);
    }
}
