/* cmd_ctrl3.inc - question 43 (CO-4-Q1): cmd.exe and Ctrl+C or Ctrl+Break in a batch file at the prompt, from a pipe and with /c. CC2: every second case. Helpers: cmd_ctrl_c.inc. */
#define CC_PART 9
#define main main_ctrl_c
#define cases cases_ctrl_c
#include "../cmd_ctrl_c.inc"
#undef main
#undef cases

/* prompt: typed at the prompt; else the command line itself; or commands from a pipe; ms: when cmd.exe ended after the event */
#define NONE 9
static void three(const char *name, const char *cl, const char *typed, const char *piped, const char *ready, DWORD ev, BOOL nul, const char *answer)
{
    STARTUPINFOA si; PROCESS_INFORMATION pi; char cmd[2 * MAX_PATH + 40]; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE ri = NULL, wi = NULL; DWORD n, t; int i;
    clear(); strcpy(cmd, cl); memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdInput = in; si.hStdOutput = si.hStdError = scr;
    if (nul) si.hStdInput = CreateFileA("NUL", GENERIC_READ, 3, &sa, OPEN_EXISTING, 0, NULL);
    if (piped) { CreatePipe(&ri, &wi, &sa, 0); SetHandleInformation(wi, HANDLE_FLAG_INHERIT, 0); WriteFile(wi, piped, (DWORD)strlen(piped), &n, NULL); si.hStdInput = ri; }
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { fprintf(out, "cmd.%s\tCreateProcess\t%lu\t\n", name, GetLastError()); return; }
    if (typed) { shows(">"); Sleep(200); type(typed); }
    if (ready && !shows(ready)) fprintf(out, "cmd.%s.x.ready\tnever ready\n", name);
    Sleep(400); if (ev != NONE) GenerateConsoleCtrlEvent(ev, 0);
    t = GetTickCount(); i = WaitForSingleObject(pi.hProcess, 1000) == WAIT_OBJECT_0; t = GetTickCount() - t; fprintf(out, "cmd.%s.x.ended_within_1_s\t%s\n", name, i ? t < 300 ? "at once" : "later" : "no"); row(name, "x", "1_s_after_the_event", pi.hProcess);
    if (answer && !i) { type(answer); Sleep(700); row(name, "x", "after_the_answer", pi.hProcess); }
    if (WaitForSingleObject(pi.hProcess, 1800) == WAIT_OBJECT_0) { if (!i) row(name, "x", "end", pi.hProcess); }
    else { if (typed) { type("echo [%errorlevel%]\rexit 5\r"); WaitForSingleObject(pi.hProcess, 1500); row(name, "x", "after_exit_5", pi.hProcess); } if (WaitForSingleObject(pi.hProcess, 500)) { row(name, "x", "killed", pi.hProcess); TerminateProcess(pi.hProcess, 99); } }
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); if (ri) CloseHandle(ri); if (wi) CloseHandle(wi);
}
static int cases(void)
{
    char w[MAX_PATH + 60], own7[MAX_PATH + 60], b[3 * MAX_PATH], c[3 * MAX_PATH]; FILE *f; int k = 0;
    in = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL); scr = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL); SetHandleInformation(in, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT); SetHandleInformation(scr, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT); SetConsoleCtrlHandler(NULL, FALSE); SetCurrentDirectoryA("C:\\"); SetConsoleCtrlHandler(mine, TRUE);
    sprintf(w, "\"%s\" wait 1", me); sprintf(own7, "\"%s\" own2 7", me);
#define T(...) do { if (k++ % 2 == CC2) three(__VA_ARGS__); } while (0)
#define BAT(line) (f = fopen(bat, "wb"), fprintf(f, "@echo off\r\n%s\r\necho [after] [%%errorlevel%%]\r\nexit 3\r\n", line), fclose(f), sprintf(b, "cmd.exe /d /c \"%s\"", bat), b)
#define TY(...) (sprintf(c, __VA_ARGS__), c)
    T("break.prompt.text_typed", "cmd.exe /d", "echo lost", NULL, "echo lost", CTRL_BREAK_EVENT, FALSE, NULL); T("break.prompt.program", "cmd.exe /d", TY("%s\r", w), NULL, "TTL", CTRL_BREAK_EVENT, FALSE, NULL);
    T("break.batch.input_is_NUL", BAT(w), NULL, NULL, "TTL", CTRL_BREAK_EVENT, TRUE, NULL); T("c.batch.input_is_NUL", BAT(w), NULL, NULL, "TTL", CTRL_C_EVENT, TRUE, NULL);
    T("c.commands_from_a_pipe", "cmd.exe /d", NULL, TY("%s\r\necho after\r\nexit 5\r\n", w), "TTL", CTRL_C_EVENT, FALSE, NULL); T("break.commands_from_a_pipe", "cmd.exe /d", NULL, TY("%s\r\necho after\r\nexit 5\r\n", w), "TTL", CTRL_BREAK_EVENT, FALSE, NULL);
    T("c.cmd_c.program_handles_it_ends_7_after_2_s", TY("cmd.exe /d /c \"%s\"", own7), NULL, NULL, "ready", CTRL_C_EVENT, FALSE, NULL); T("c.cmd_c.program_handles_it_ends_7_after_2_s.input_is_NUL", TY("cmd.exe /d /c \"%s\"", own7), NULL, NULL, "ready", CTRL_C_EVENT, TRUE, NULL);
    T("break.cmd_c.program_handles_it_ends_7_after_2_s", TY("cmd.exe /d /c \"%s\"", own7), NULL, NULL, "ready", CTRL_BREAK_EVENT, FALSE, NULL); T("c.cmd_c.program", TY("cmd.exe /d /c \"%s\"", w), NULL, NULL, "TTL", CTRL_C_EVENT, FALSE, NULL);
    T("no_event.batch.program_ends_C000013A.input_is_NUL", BAT("cmd /c exit -1073741510"), NULL, NULL, NULL, NONE, TRUE, NULL); T("no_event.batch.program_ends_C000013A.n", BAT("cmd /c exit -1073741510"), NULL, NULL, NULL, NONE, FALSE, "n\r");
    T("c.prompt.program_handles_it_and_echo", "cmd.exe /d", TY("%s & echo second\r", own7), NULL, "ready", CTRL_C_EVENT, FALSE, NULL); T("c.prompt.program_and_echo", "cmd.exe /d", TY("%s & echo second\r", w), NULL, "TTL", CTRL_C_EVENT, FALSE, NULL);
    T("c.cmd_c.program_handles_it_and_echo", TY("cmd.exe /d /c \"%s & echo second\"", own7), NULL, NULL, "ready", CTRL_C_EVENT, FALSE, NULL); T("c.cmd_c.pause", "cmd.exe /d /c pause", NULL, NULL, "Press any key", CTRL_C_EVENT, FALSE, NULL);
    DeleteFileA(bat); return 0;
}
int main(int argc, char **argv)
{
    char dir[MAX_PATH], res[MAX_PATH], cmd[3 * MAX_PATH], buf[4096];
    size_t n;
    GetModuleFileNameA(NULL, me, MAX_PATH);
    GetTempPathA(MAX_PATH - 40, dir);
    sprintf(bat, "%sprobe-ctrl-c.bat", dir);
    if (argc > 2 && !strcmp(argv[1], "wait")) { printf("TTL\n"); fflush(stdout); Sleep(6000); printf("not interrupted\n"); return 0; }
    if (argc > 2 && !strcmp(argv[1], "own2")) { SetConsoleCtrlHandler(own, TRUE); printf("ready\n"); fflush(stdout); for (int i = 0; i < 120 && !hit; i++) Sleep(50); Sleep(2000); printf(hit ? "handled\n" : "no event\n"); return atoi(argv[2]); }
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
    sprintf(res, "%sprobe-ctrl-c3.tsv", dir);
    sprintf(cmd, "\"%s\" cases \"%s\"", me, res);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NEW_CONSOLE, NULL, NULL, &si, &pi)) { printf("CreateProcess %lu\n", GetLastError()); return 1; }
    if (WaitForSingleObject(pi.hProcess, 80000)) { printf("killed after 80 s\n"); TerminateProcess(pi.hProcess, 99); }
    FILE *f = fopen(res, "rb");
    while (f && (n = fread(buf, 1, sizeof buf, f)) > 0) fwrite(buf, 1, n, stdout);
    return 0;
}
