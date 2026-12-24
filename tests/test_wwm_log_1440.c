/* What a log of Where Winds Meet asked for: how a game ended, and no stutter while it opens its files (tests/wwm_log_1440.sh).
 *   table N       the kernel's table of descriptors (FDSize in /proc/self/status) has at the start the size it needs for N open files:
 *                 with threads the kernel makes the one who opens the file wait for all processors each time it grows, 3 to 11 ms
 *   quit CODE     ExitProcess
 *   self CODE     TerminateProcess(GetCurrentProcess())
 *   crash         writes to address 0x10
 *   wait          prints its id and waits to be ended
 *   stage FILE    starts `wait` with its output in FILE and quits with 5 before that one ends
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

static int table_size(void)
{
    static char text[8192];
    DWORD n = 0;
    HANDLE f = CreateFileW(L"Z:\\proc\\self\\status", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE || !ReadFile(f, text, sizeof text - 1, &n, NULL)) return -1;
    CloseHandle(f);
    text[n] = 0;
    const char *at = strstr(text, "FDSize:");
    return at ? atoi(at + 7) : -1;
}
static int table(int files)
{
    static HANDLE f[8192];
    WCHAR me[MAX_PATH];
    const int before = table_size();
    int have = 0;
    GetModuleFileNameW(NULL, me, MAX_PATH);
    while (have < files && (f[have] = CreateFileW(me, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE) have++;
    const DWORD e = GetLastError();
    /* (one place is needed to read it; the kernel's own limit may leave none) */
    CloseHandle(f[0]);
    const int after = table_size();
    printf("%d files open: FDSize %d at the start, %d now\n", have, before, after);
    if (have != files) { printf("FAIL: the file number %d: error %lu\n", have, (unsigned long)e); return 1; }
    if (before <= 0 || before != after) { printf("FAIL: the table grew\n"); return 1; }
    printf("TABLE OK\n");
    return 0;
}
static void start(const char *mode, HANDLE out)
{
    char me[MAX_PATH], cmd[MAX_PATH + 64];
    STARTUPINFOA si = { .cb = sizeof si, .dwFlags = STARTF_USESTDHANDLES, .hStdOutput = out, .hStdError = GetStdHandle(STD_ERROR_HANDLE) };
    PROCESS_INFORMATION pi;
    GetModuleFileNameA(NULL, me, sizeof me);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", me, mode);
    if (!CreateProcessA(me, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { printf("FAIL: CreateProcess: %lu\n", (unsigned long)GetLastError()); exit(1); }
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    const int arg = argc > 2 ? (int)strtoul(argv[2], NULL, 0) : 0;
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!strcmp(mode, "table")) return table(arg);
    if (!strcmp(mode, "quit")) ExitProcess((UINT)arg);
    if (!strcmp(mode, "self")) TerminateProcess(GetCurrentProcess(), (UINT)arg);
    if (!strcmp(mode, "crash")) *(volatile int *)0x10 = 1;
    if (!strcmp(mode, "wait")) { printf("WAITS %lu\n", linux_id(GetCurrentProcessId())); Sleep(30000); return 0; }
    if (!strcmp(mode, "stage")) {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        HANDLE out = CreateFileA(argv[2], GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CREATE_ALWAYS, 0, NULL);
        start("wait", out);
        ExitProcess(5);
    }
    printf("FAIL: %s\n", mode);
    return 1;
}
