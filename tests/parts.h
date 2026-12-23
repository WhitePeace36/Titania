/* Cases that mostly wait (playback in real time, timeouts), side by side: parts() starts this program once more for each case,
 * with "part=N" after its arguments, so that each has a process of its own as if it were run alone. In such a part it runs
 * the case and returns 0; in the program itself it waits for all, adds a failure to *fails for each part that did not end
 * with 0, and returns 1 if none failed (then print the verdict). Cases must not share files. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int parts(int argc, char **argv, void (*const *cases)(void), int n, int *fails)
{
    if (!strncmp(argv[argc - 1], "part=", 5)) { cases[atoi(argv[argc - 1] + 5)](); return 0; }
    HANDLE h[32];
    char exe[MAX_PATH], cmd[1024];
    int before = *fails;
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
    return *fails == before;
}
