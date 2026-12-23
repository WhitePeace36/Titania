/* Cases that mostly wait (playback in real time, timeouts), side by side: parts() starts this program once more for each case,
 * with " part=N" after its command line, so that each has a process of its own as if it were run alone. In such a part it
 * runs the case and returns 0: main ends then. In the program itself it waits for all, adds a failure to *fails for each part
 * that did not end with 0 and returns 1. main calls it before the cases it runs itself. Cases must not share files or names. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int parts(void (*const *cases)(void), int n, int *fails)
{
    const char *part = strstr(GetCommandLineA(), " part=");
    if (part) { cases[atoi(part + 6)](); return 0; }
    HANDLE h[32];
    char exe[MAX_PATH], cmd[1024];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    fflush(stdout);
    for (int i = 0; i < n; i++) {
        STARTUPINFOA si = { sizeof si };
        PROCESS_INFORMATION pi;
        snprintf(cmd, sizeof cmd, "%s part=%d", GetCommandLineA(), i);
        h[i] = NULL;
        if (!CreateProcessA(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { printf("FAIL part %d: not started, error %lu\n", i, GetLastError()); ++*fails; continue; }
        CloseHandle(pi.hThread);
        h[i] = pi.hProcess;
    }
    for (int i = 0; i < n; i++) {
        DWORD code = 1;
        if (!h[i]) continue;
        WaitForSingleObject(h[i], INFINITE);
        GetExitCodeProcess(h[i], &code);
        if (code) { printf("FAIL part %d: exit code %#lx\n", i, code); ++*fails; }
        CloseHandle(h[i]);
    }
    return 1;
}
