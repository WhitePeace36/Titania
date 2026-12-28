/* Regression test for Steam URL protocol launching via `titania --builtin steam -- <url>`:
 *   register       registers HKCU\Software\Classes\titaniaurl1440 and stages C:\url1440_drive.exe
 *   --url-child    records exact verbatim URL + extra args + ActiveProcess\pid liveness, spawns detached grandchild, exits 42
 *   --grandchild   sleeps 250 ms, verifies ActiveProcess\pid is still live while running, writes C:\url1440_gc.txt
 *   --drive-child  verifies C:\... drive-letter path still executes via CreateProcessW, writes C:\url1440_drive.txt, exits 37
 *   check-pid-zero verifies HKCU\Software\Valve\Steam\ActiveProcess\pid was cleared to 0 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static DWORD read_active_pid(void)
{
    HKEY k = NULL;
    DWORD pid = 0, type = 0, sz = sizeof pid;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", 0, KEY_READ, &k) != ERROR_SUCCESS)
        return 0;
    if (RegQueryValueExW(k, L"pid", NULL, &type, (BYTE *)&pid, &sz) != ERROR_SUCCESS ||
        type != REG_DWORD || sz != sizeof pid)
        pid = 0;
    RegCloseKey(k);
    return pid;
}

static int pid_is_live(DWORD pid)
{
    if (!pid) return 0;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0;
    DWORD code = 0;
    int alive = GetExitCodeProcess(h, &code) && code == STILL_ACTIVE;
    CloseHandle(h);
    return alive;
}

static int set_reg_sz(HKEY root, const WCHAR *sub, const WCHAR *name, const WCHAR *val)
{
    HKEY k = NULL;
    if (RegCreateKeyExW(root, sub, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) != ERROR_SUCCESS)
        return 0;
    DWORD cb = (DWORD)((wcslen(val) + 1) * sizeof(WCHAR));
    LONG r = RegSetValueExW(k, name, 0, REG_SZ, (const BYTE *)val, cb);
    RegCloseKey(k);
    return r == ERROR_SUCCESS;
}

int main(int argc, char **argv)
{
    if (argc < 2) return 2;

    if (!strcmp(argv[1], "register")) {
        WCHAR self[MAX_PATH], cmd[MAX_PATH * 2];
        if (!GetModuleFileNameW(NULL, self, MAX_PATH)) {
            fprintf(stderr, "FAIL: GetModuleFileNameW err=%lu\n", (unsigned long)GetLastError());
            return 1;
        }
        _snwprintf(cmd, sizeof cmd / sizeof cmd[0], L"\"%ls\" --url-child \"%%1\" %%*", self);
        cmd[(sizeof cmd / sizeof cmd[0]) - 1] = 0;
        if (!set_reg_sz(HKEY_CURRENT_USER, L"Software\\Classes\\titaniaurl1440", L"URL Protocol", L"") ||
            !set_reg_sz(HKEY_CURRENT_USER, L"Software\\Classes\\titaniaurl1440\\shell\\open\\command", NULL, cmd)) {
            fprintf(stderr, "FAIL: register titaniaurl1440 err=%lu\n", (unsigned long)GetLastError());
            return 1;
        }
        if (!CopyFileW(self, L"C:\\url1440_drive.exe", FALSE)) {
            fprintf(stderr, "FAIL: CopyFileW err=%lu\n", (unsigned long)GetLastError());
            return 1;
        }
        return 0;
    }

    if (!strcmp(argv[1], "--url-child")) {
        if (argc < 3) return 2;
        DWORD apid = read_active_pid();
        int live = pid_is_live(apid);
        FILE *f = fopen("C:\\url1440_handler.txt", "wb");
        if (!f) {
            fprintf(stderr, "FAIL: open handler output err=%lu\n", (unsigned long)GetLastError());
            return 1;
        }
        fprintf(f, "url=%s\n", argv[2]);
        if (argc > 3) fprintf(f, "extra=%s\n", argv[3]);
        fprintf(f, "pid_live=%d\n", live);
        fclose(f);

        WCHAR self[MAX_PATH], cmd[MAX_PATH + 64];
        if (!GetModuleFileNameW(NULL, self, MAX_PATH)) return 1;
        _snwprintf(cmd, sizeof cmd / sizeof cmd[0], L"\"%ls\" --grandchild", self);
        cmd[(sizeof cmd / sizeof cmd[0]) - 1] = 0;
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        memset(&pi, 0, sizeof pi);
        si.cb = sizeof si;
        if (!CreateProcessW(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            fprintf(stderr, "FAIL: spawn grandchild err=%lu\n", (unsigned long)GetLastError());
            return 1;
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 42;
    }

    if (!strcmp(argv[1], "--grandchild")) {
        Sleep(250);
        DWORD apid = read_active_pid();
        int live = pid_is_live(apid);
        FILE *f = fopen("C:\\url1440_gc.txt", "wb");
        if (!f) return 1;
        fprintf(f, "%s\n", live ? "GRANDCHILD OK" : "FAIL: ActiveProcess pid gone");
        fclose(f);
        return live ? 0 : 1;
    }

    if (!strcmp(argv[1], "--drive-child")) {
        FILE *f = fopen("C:\\url1440_drive.txt", "wb");
        if (!f) return 1;
        fprintf(f, "DRIVE_CHILD OK\n");
        fclose(f);
        return 37;
    }

    if (!strcmp(argv[1], "check-pid-zero")) {
        DWORD apid = read_active_pid();
        if (apid != 0) {
            fprintf(stderr, "FAIL: ActiveProcess\\pid=%lu (want 0)\n", (unsigned long)apid);
            return 1;
        }
        return 0;
    }

    return 2;
}
