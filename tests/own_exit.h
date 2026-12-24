#pragma once
/* The exit code of this test program started again with one argument, for a call that ends the process. */
#include <windows.h>
#include <stdio.h>
static inline DWORD own_exit(const char *arg)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 40]; STARTUPINFOA si = { .cb = sizeof si }; PROCESS_INFORMATION pi; DWORD code = 0xBAD;
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, arg);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return code;
    if (WaitForSingleObject(pi.hProcess, 20000)) TerminateProcess(pi.hProcess, code);
    else GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return code;
}
