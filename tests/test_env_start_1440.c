/* What tests/env_start_1440.sh starts: run (drive C: is there), suspend (SuspendThread comes back), name NAME (the user's name and
 * folders) */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int failures;
#define ok(c, ...) do { if (!(c)) { failures++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static volatile LONG ticks;
static DWORD WINAPI ticker(void *stop)
{
    while (WaitForSingleObject(stop, 1) == WAIT_TIMEOUT) InterlockedIncrement(&ticks);
    return 7;
}
static void suspend(void)
{
    HANDLE stop = CreateEventA(NULL, TRUE, FALSE, NULL), t = CreateThread(NULL, 0, ticker, stop, 0, NULL);
    DWORD code = 0;
    while (!ticks) Sleep(1);
    ok(SuspendThread(t) == 0, "SuspendThread: %lu", GetLastError());
    LONG before = ticks;
    Sleep(20);
    ok(ticks == before, "the suspended thread runs");
    ok(ResumeThread(t) == 1, "ResumeThread: %lu", GetLastError());
    SetEvent(stop);
    ok(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 7, "the thread's exit code: %lu", code);
}
static void name(const char *want)
{
    char user[257] = "", dir[MAX_PATH] = "", end[300], file[MAX_PATH] = "";
    DWORD n = sizeof user;
    ok(GetUserNameA(user, &n) && !strcmp(user, want), "GetUserName: '%s', not '%s'", user, want);
    snprintf(end, sizeof end, "\\users\\%s", want);
    n = GetEnvironmentVariableA("USERPROFILE", dir, sizeof dir);
    ok(n > strlen(end) && !_stricmp(dir + n - strlen(end), end), "USERPROFILE: '%s'", dir);
    ok(GetFileAttributesA(dir) == FILE_ATTRIBUTE_DIRECTORY || (GetFileAttributesA(dir) != INVALID_FILE_ATTRIBUTES && (GetFileAttributesA(dir) & FILE_ATTRIBUTE_DIRECTORY)),
       "%s is no folder: %lu", dir, GetLastError());
    ok(GetTempPathA(sizeof dir, dir) != 0, "GetTempPath: %lu", GetLastError());
    ok(GetTempFileNameA(dir, "env", 0, file) != 0, "GetTempFileName in %s: %lu", dir, GetLastError());
    ok(DeleteFileA(file), "DeleteFile %s: %lu", file, GetLastError());
}
static void run(void)
{
    char dir[MAX_PATH] = "";
    ok(GetWindowsDirectoryA(dir, sizeof dir) != 0 && GetFileAttributesA(dir) != INVALID_FILE_ATTRIBUTES, "no folder %s: %lu", dir, GetLastError());
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "name")) name(argv[2]);
    else if (argc == 2 && !strcmp(argv[1], "suspend")) suspend();
    else if (argc == 2 && !strcmp(argv[1], "run")) run();
    else return 3;
    if (!failures) printf("ENV START RAN\n");
    return failures != 0;
}
