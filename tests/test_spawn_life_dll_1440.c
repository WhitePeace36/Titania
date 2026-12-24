#include <stdio.h>
#include <windows.h>

static void log_event(const char *tag)
{
    char path[MAX_PATH];
    if (!GetEnvironmentVariableA("TT_DBG5_LOG", path, sizeof path)) return;
    HANDLE h = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    char line[128];
    int n = snprintf(line, sizeof line, "%s %lu\n", tag, (unsigned long)GetCurrentThreadId());
    DWORD w = 0;
    if (n > 0) WriteFile(h, line, (DWORD)n, &w, NULL);
    CloseHandle(h);
}

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    (void)inst;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) log_event("DLL_PROC_ATTACH");
    else if (reason == DLL_THREAD_ATTACH) log_event("DLL_THREAD_ATTACH");
    return TRUE;
}
