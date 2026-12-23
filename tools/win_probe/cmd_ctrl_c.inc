/* Question for Windows 11 26100: cmd.exe and Ctrl+C (CO-4, not recorded so far).
 * Build: x86_64-w64-mingw32-gcc -O2 -static -o probe-cmd-ctrl-c.exe probe-cmd-ctrl-c.c   Run: probe-cmd-ctrl-c.exe > cmd-ctrl-c.tsv
 * It starts itself with CREATE_NEW_CONSOLE; there each case runs cmd.exe, sends Ctrl+C in two ways (event: GenerateConsoleCtrlEvent
 * for group 0; key: the record with WriteConsoleInput) and prints: cmd.<case>.<way> TAB step TAB exit code or "runs" TAB screen. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#pragma comment(lib, "user32.lib")

static FILE *out;
static HANDLE in, scr;
static char me[MAX_PATH], bat[MAX_PATH];
static BOOL WINAPI mine(DWORD ev) { return ev <= 1; }
static int own_code;
static volatile LONG hit;
static BOOL WINAPI own(DWORD ev) { (void)ev; InterlockedExchange(&hit, 1); return TRUE; }

static void screen(char *s, size_t n)   /* lines without the blanks at their ends, joined with | */
{
    CONSOLE_SCREEN_BUFFER_INFO i;
    char line[512];
    size_t at = 0;
    GetConsoleScreenBufferInfo(scr, &i);
    for (SHORT y = 0; y <= i.dwCursorPosition.Y; y++) {
        DWORD got = 0;
        COORD c = { 0, y };
        ReadConsoleOutputCharacterA(scr, line, i.dwSize.X < 500 ? i.dwSize.X : 500, c, &got);
        while (got && line[got - 1] == ' ') got--;
        if (at + got + 2 >= n) break;
        memcpy(s + at, line, got); at += got; s[at++] = '|';
    }
    s[at] = 0;
}
static BOOL shows(const char *what)
{
    static char s[60000];
    for (int i = 0; i < 100; i++) { screen(s, sizeof s); if (strstr(s, what)) return TRUE; Sleep(50); }
    return FALSE;
}
static void clear(void)
{
    CONSOLE_SCREEN_BUFFER_INFO i; COORD o = { 0, 0 }; DWORD n;
    GetConsoleScreenBufferInfo(scr, &i);
    FillConsoleOutputCharacterA(scr, ' ', (DWORD)i.dwSize.X * i.dwSize.Y, o, &n);
    SetConsoleCursorPosition(scr, o);
    FlushConsoleInputBuffer(in);
}
static void key(char c, WORD vk, DWORD state)
{
    INPUT_RECORD r[2] = { { 0 } }; DWORD n;
    r[0].EventType = KEY_EVENT;
    r[0].Event.KeyEvent.bKeyDown = TRUE; r[0].Event.KeyEvent.wRepeatCount = 1; r[0].Event.KeyEvent.wVirtualKeyCode = vk;
    r[0].Event.KeyEvent.wVirtualScanCode = (WORD)MapVirtualKeyA(vk, 0); r[0].Event.KeyEvent.uChar.AsciiChar = c; r[0].Event.KeyEvent.dwControlKeyState = state;
    r[1] = r[0]; r[1].Event.KeyEvent.bKeyDown = FALSE;
    WriteConsoleInputA(in, r, 2, &n);
}
static void type(const char *s) { for (; *s; s++) key(*s, (WORD)(VkKeyScanA(*s) & 0xFF), 0); }
static void row(const char *name, const char *way, const char *step, HANDLE p)
{
    static char s[60000];
    DWORD code = 0;
    screen(s, sizeof s);
    if (WaitForSingleObject(p, 0) == WAIT_OBJECT_0) { GetExitCodeProcess(p, &code); fprintf(out, "cmd.%s.%s.%s\t%lX\t%s\n", name, way, step, code, s); }
    else fprintf(out, "cmd.%s.%s.%s\truns\t%s\n", name, way, step, s);
    fflush(out);
}
/* line: the batch file's middle line (NULL: no batch file, typed is written at the prompt); ready: what says that it can begin; answer: typed after Ctrl+C */
static void one(const char *name, const char *line, const char *typed, const char *ready, const char *answer, BOOL nul)
{
    for (int way = 0; way < 2; way++) {
        const char *w = way ? "key" : "event";
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; char cmd[2 * MAX_PATH];
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        clear();
        if (line) {
            FILE *f = fopen(bat, "wb");
            fprintf(f, "@echo off\r\n%s\r\necho [after] [%%errorlevel%%]\r\nexit 3\r\n", line);
            fclose(f);
            sprintf(cmd, "cmd.exe /c \"%s\"", bat);
        } else strcpy(cmd, "cmd.exe");
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = nul ? CreateFileA("NUL", GENERIC_READ, 3, &sa, OPEN_EXISTING, 0, NULL) : in;
        si.hStdOutput = si.hStdError = scr;
        if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { fprintf(out, "cmd.%s.%s\tCreateProcess\t%lu\t\n", name, w, GetLastError()); continue; }
        if (!line) { shows(">"); Sleep(200); type(typed); }
        if (!shows(ready)) fprintf(out, "cmd.%s.%s.ready\tnever ready\n", name, w);
        Sleep(700);
        if (way) key(3, 'C', LEFT_CTRL_PRESSED); else GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0);
        Sleep(1500);
        row(name, w, "after_ctrl_c", pi.hProcess);
        if (answer && WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT) { type(answer); Sleep(1000); row(name, w, "after_the_answer", pi.hProcess); }
        if (!line && WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT) { type("echo [%errorlevel%]\rexit 5\r"); Sleep(1000); row(name, w, "end", pi.hProcess); }
        if (WaitForSingleObject(pi.hProcess, 3000) == WAIT_TIMEOUT) { row(name, w, "killed", pi.hProcess); TerminateProcess(pi.hProcess, 99); }
        system("taskkill /f /im ping.exe >nul 2>&1");
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
}
static int cases(void)
{
    char self[2][MAX_PATH + 40], typed[MAX_PATH + 40];
    in = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
    scr = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
    SetHandleInformation(in, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT); SetHandleInformation(scr, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    SetConsoleCtrlHandler(NULL, FALSE);
    SetCurrentDirectoryA("C:\\");
    SetConsoleCtrlHandler(mine, TRUE);
    for (int i = 0; i < 2; i++) sprintf(self[i], "\"%s\" own %d", me, i ? 7 : 0);
    if (CC_PART == 0) one("prompt.text_typed", NULL, "echo lost", "echo lost", NULL, FALSE);
    if (CC_PART == 1) one("prompt.program", NULL, "ping -n 30 127.0.0.1\r", "TTL", NULL, FALSE);
    sprintf(typed, "%s\r", self[1]);
    if (CC_PART == 2) one("prompt.program_handles_it_ends_7", NULL, typed, "ready", NULL, FALSE);
    if (CC_PART == 0) one("batch.program.n", "ping -n 30 127.0.0.1", NULL, "TTL", "n\r", FALSE);
    if (CC_PART == 1) one("batch.program.y", "ping -n 30 127.0.0.1", NULL, "TTL", "y\r", FALSE);
    if (CC_PART == 2) one("batch.program.other_answer", "ping -n 30 127.0.0.1", NULL, "TTL", "x\r", FALSE);
    if (CC_PART == 0) one("batch.program.input_is_NUL", "ping -n 30 127.0.0.1", NULL, "TTL", NULL, TRUE);
    if (CC_PART == 1) one("batch.program_handles_it_ends_0", self[0], NULL, "ready", NULL, FALSE);
    if (CC_PART == 2) one("batch.program_handles_it_ends_7", self[1], NULL, "ready", NULL, FALSE);
    if (CC_PART == 0) one("batch.program_ends_C000013A_by_itself", "echo ready& cmd /c exit -1073741510", NULL, "ready", "n\r", FALSE);
    if (CC_PART == 1) one("batch.set_p.n", "set /p x=ready", NULL, "ready", "n\r", FALSE);
    if (CC_PART == 2) one("batch.pause.n", "pause", NULL, "Press any key", "n\r", FALSE);
    if (CC_PART == 0) one("batch.for_l.y", "echo ready& for /l %%i in (1,1,2000000000) do rem", NULL, "ready", "y\r", FALSE);
    if (CC_PART == 1) one("batch.for_l_step_0.y", "echo ready& for /l %%i in (1,0,1) do rem", NULL, "ready", "y\r", FALSE);
    if (CC_PART == 2) one("batch.for_l_one_number.y", "echo ready& for /l %%i in (0) do rem", NULL, "ready", "y\r", FALSE);
    DeleteFileA(bat);
    return 0;
}
int main(int argc, char **argv)
{
    char dir[MAX_PATH], res[MAX_PATH], cmd[3 * MAX_PATH], buf[4096];
    size_t n;
    GetModuleFileNameA(NULL, me, MAX_PATH);
    GetTempPathA(MAX_PATH - 40, dir);
    sprintf(bat, "%sprobe-ctrl-c.bat", dir);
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
    sprintf(res, "%sprobe-ctrl-c.tsv", dir);
    sprintf(cmd, "\"%s\" cases \"%s\"", me, res);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NEW_CONSOLE, NULL, NULL, &si, &pi)) { printf("CreateProcess %lu\n", GetLastError()); return 1; }
    if (WaitForSingleObject(pi.hProcess, 80000)) { printf("killed after 80 s\n"); TerminateProcess(pi.hProcess, 99); }
    FILE *f = fopen(res, "rb");
    while (f && (n = fread(buf, 1, sizeof buf, f)) > 0) fwrite(buf, 1, n, stdout);
    return 0;
}
