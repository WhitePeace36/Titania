/* cmd_ctrl2.inc - CO-4-Q1: cmd.exe and Ctrl+C or Ctrl+Break in a batch file whose input or output is not the console. CC2: every third case. Helpers: cmd_ctrl_c.inc. */
#define CC_PART 9
#define main main_ctrl_c
#define cases cases_ctrl_c
#include "../cmd_ctrl_c.inc"
#undef main
#undef cases
enum { CON, OUT_FILE, OUT_PIPE, OUT_FILE_ERR_CON, IN_PIPE_FULL, IN_PIPE_EMPTY, IN_FILE, IN_PIPE_CLOSED, OUT_AND_ERR_FILE_IN_NUL };
static char outf[MAX_PATH], ansf[MAX_PATH];
static void said(const char *name, const char *step, HANDLE p, HANDLE rd, int io)
{
    static char b[8000]; DWORD n = 0; char *q; HANDLE h; b[0] = 0;
    if (io == OUT_PIPE) { if (PeekNamedPipe(rd, b, sizeof b - 1, &n, NULL, NULL)) b[n] = 0; }
    else if (io == OUT_FILE || io == OUT_FILE_ERR_CON || io == OUT_AND_ERR_FILE_IN_NUL) { h = CreateFileA(outf, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); if (h != INVALID_HANDLE_VALUE) { ReadFile(h, b, sizeof b - 1, &n, NULL); b[n] = 0; CloseHandle(h); } }
    for (q = b; *q; q++) if (*q == '\r') *q = '~'; else if (*q == '\n') *q = '|'; else if (*q == '\t') *q = ' ';
    row(name, "io", step, p);
    if (io == OUT_PIPE || io == OUT_FILE || io == OUT_FILE_ERR_CON || io == OUT_AND_ERR_FILE_IN_NUL) { fprintf(out, "cmd.%s.io.%s.output\ttext\t%s\n", name, step, b); fflush(out); }
}
/* ev: CTRL_C_EVENT or CTRL_BREAK_EVENT; answer: typed (console) or written into the pipe afterwards */
static void two(const char *name, const char *line, DWORD ev, int io, const char *ready, const char *answer)
{
    STARTUPINFOA si; PROCESS_INFORMATION pi; char cmd[2 * MAX_PATH]; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE r = NULL, w = NULL, ri = NULL, wi = NULL, f = NULL; DWORD n; FILE *b; int i;
    clear(); b = fopen(bat, "wb"); fprintf(b, "@echo off\r\n%s\r\necho [after] [%%errorlevel%%]\r\nexit 3\r\n", line); fclose(b); sprintf(cmd, "cmd.exe /d /c \"%s\"", bat);
    memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdInput = in; si.hStdOutput = si.hStdError = scr;
    if (io == OUT_FILE || io == OUT_FILE_ERR_CON || io == OUT_AND_ERR_FILE_IN_NUL) { f = CreateFileA(outf, GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL); si.hStdOutput = f; if (io != OUT_FILE_ERR_CON) si.hStdError = f; }
    if (io == OUT_PIPE) { CreatePipe(&r, &w, &sa, 0); SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0); si.hStdOutput = si.hStdError = w; }
    if (io == IN_PIPE_FULL || io == IN_PIPE_EMPTY || io == IN_PIPE_CLOSED) { CreatePipe(&ri, &wi, &sa, 0); SetHandleInformation(wi, HANDLE_FLAG_INHERIT, 0); si.hStdInput = ri; if (io == IN_PIPE_FULL) WriteFile(wi, answer, (DWORD)strlen(answer), &n, NULL); if (io == IN_PIPE_CLOSED) { CloseHandle(wi); wi = NULL; } }
    if (io == IN_FILE) { f = CreateFileA(ansf, GENERIC_READ | GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL); WriteFile(f, answer, (DWORD)strlen(answer), &n, NULL); SetFilePointer(f, 0, NULL, FILE_BEGIN); si.hStdInput = f; }
    if (io == OUT_AND_ERR_FILE_IN_NUL) si.hStdInput = CreateFileA("NUL", GENERIC_READ, 3, &sa, OPEN_EXISTING, 0, NULL);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { fprintf(out, "cmd.%s\tCreateProcess\t%lu\t\n", name, GetLastError()); return; }
    if (w) CloseHandle(w);
    if (ready) { if (!shows(ready)) fprintf(out, "cmd.%s.io.ready\tnever ready\n", name); } else for (i = 0; i < 16; i++) Sleep(50);
    Sleep(300); GenerateConsoleCtrlEvent(ev, 0); Sleep(1000); said(name, "after_the_event", pi.hProcess, r, io);
    if (answer && WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT) { if (io == IN_PIPE_EMPTY) WriteFile(wi, answer, (DWORD)strlen(answer), &n, NULL); else if (io != IN_PIPE_FULL && io != IN_FILE) type(answer); Sleep(700); said(name, "after_the_answer", pi.hProcess, r, io); }
    if (WaitForSingleObject(pi.hProcess, 600) == WAIT_TIMEOUT) { said(name, "killed", pi.hProcess, r, io); TerminateProcess(pi.hProcess, 99); }
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); if (f) CloseHandle(f); if (r) CloseHandle(r); if (wi) CloseHandle(wi); if (ri) CloseHandle(ri);
}
static char wt_[MAX_PATH + 60], wtn_[MAX_PATH + 60], wtc_[MAX_PATH + 60];
static int cases(void)
{
    char s7[MAX_PATH + 60], s7q[MAX_PATH + 80]; int k = 0;
    in = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL); scr = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL); SetHandleInformation(in, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT); SetHandleInformation(scr, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT); SetConsoleCtrlHandler(NULL, FALSE); SetCurrentDirectoryA("C:\\"); SetConsoleCtrlHandler(mine, TRUE);
    { char d[MAX_PATH]; GetTempPathA(MAX_PATH - 40, d); sprintf(outf, "%sq29cc%d.txt", d, CC2); sprintf(ansf, "%sq29ca%d.txt", d, CC2); } sprintf(wt_, "\"%s\" wait 1", me); sprintf(wtn_, "\"%s\" wait 1 >nul", me); sprintf(wtc_, "cmd /d /c \"%s\" wait 1", me); sprintf(s7, "\"%s\" own 130", me); sprintf(s7q, "\"%s\" own 130 >nul", me);
#define T(...) do { if (k++ % 3 == CC2) two(__VA_ARGS__); } while (0)
    T("break.program.n", wt_, CTRL_BREAK_EVENT, CON, "TTL", "n\r"); T("break.program.y", wt_, CTRL_BREAK_EVENT, CON, "TTL", "y\r"); T("break.program_handles_it_ends_130", s7, CTRL_BREAK_EVENT, CON, "ready", "n\r");
    T("c.program_handles_it_ends_130.y", s7, CTRL_C_EVENT, CON, "ready", "y\r"); T("c.program_with_its_own_redirection.n", wtn_, CTRL_C_EVENT, CON, NULL, "n\r"); T("c.program_handles_it_own_redirection.n", s7q, CTRL_C_EVENT, CON, NULL, "n\r");
    T("c.output_and_error_file.n", wt_, CTRL_C_EVENT, OUT_FILE, NULL, "n\r"); T("c.output_and_error_pipe.n", wt_, CTRL_C_EVENT, OUT_PIPE, NULL, "n\r"); T("c.output_file_error_console.n", wt_, CTRL_C_EVENT, OUT_FILE_ERR_CON, NULL, "n\r");
    T("c.output_and_error_file.y", wt_, CTRL_C_EVENT, OUT_FILE, NULL, "y\r"); T("c.output_and_error_pipe.y", wt_, CTRL_C_EVENT, OUT_PIPE, NULL, "y\r"); T("c.output_file.input_NUL", wt_, CTRL_C_EVENT, OUT_AND_ERR_FILE_IN_NUL, NULL, NULL);
    T("c.input_pipe_that_holds_n", wt_, CTRL_C_EVENT, IN_PIPE_FULL, "TTL", "n\r\n"); T("c.input_pipe_that_holds_y", wt_, CTRL_C_EVENT, IN_PIPE_FULL, "TTL", "y\r\n"); T("c.input_pipe_empty_then_y", wt_, CTRL_C_EVENT, IN_PIPE_EMPTY, "TTL", "y\r\n");
    T("c.input_pipe_closed", wt_, CTRL_C_EVENT, IN_PIPE_CLOSED, "TTL", NULL); T("c.input_file_n", wt_, CTRL_C_EVENT, IN_FILE, "TTL", "n\r\n"); T("c.input_file_y", wt_, CTRL_C_EVENT, IN_FILE, "TTL", "y\r\n");
    T("break.pause.n", "pause", CTRL_BREAK_EVENT, CON, "Press any key", "n\r"); T("break.set_p.n", "set /p x=ready", CTRL_BREAK_EVENT, CON, "ready", "n\r"); T("break.for_l.y", "echo ready& for /l %%i in (1,1,2000000000) do rem", CTRL_BREAK_EVENT, CON, "ready", "y\r");
    T("c.pause.output_file", "pause", CTRL_C_EVENT, OUT_FILE, NULL, "n\r"); T("c.input_pipe_holds_x_then_n", wt_, CTRL_C_EVENT, IN_PIPE_FULL, "TTL", "x\r\nn\r\n"); T("c.call_of_another_batch.y", wtc_, CTRL_C_EVENT, CON, "TTL", "y\r");
    DeleteFileA(bat); DeleteFileA(outf); DeleteFileA(ansf); return 0;
}
int main(int argc, char **argv)
{
    char dir[MAX_PATH], res[MAX_PATH], cmd[3 * MAX_PATH], buf[4096];
    size_t n;
    GetModuleFileNameA(NULL, me, MAX_PATH);
    GetTempPathA(MAX_PATH - 40, dir);
    sprintf(bat, "%sprobe-ctrl-c.bat", dir);
    if (argc > 2 && !strcmp(argv[1], "wait")) { printf("TTL\n"); fflush(stdout); Sleep(6000); printf("not interrupted\n"); return 0; }
    if (argc > 2 && !strcmp(argv[1], "own")) {
        own_code = atoi(argv[2]);
        SetConsoleCtrlHandler(own, TRUE);
        printf("ready\n"); fflush(stdout);
        for (int i = 0; i < 100 && !hit; i++) Sleep(50);
        Sleep(300);
        printf(hit ? "handled\n" : "no event\n");
        return own_code;
    }
    if (argc > 2 && !strcmp(argv[1], "cases")) { out = fopen(argv[2], "wb"); return out ? cases() : 1; }
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    sprintf(res, "%sprobe-ctrl-c2.tsv", dir);
    sprintf(cmd, "\"%s\" cases \"%s\"", me, res);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NEW_CONSOLE, NULL, NULL, &si, &pi)) { printf("CreateProcess %lu\n", GetLastError()); return 1; }
    if (WaitForSingleObject(pi.hProcess, 80000)) { printf("killed after 80 s\n"); TerminateProcess(pi.hProcess, 99); }
    FILE *f = fopen(res, "rb");
    while (f && (n = fread(buf, 1, sizeof buf, f)) > 0) fwrite(buf, 1, n, stdout);
    return 0;
}
