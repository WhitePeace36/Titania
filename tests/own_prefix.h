/* For test programs that delete, or would delete if the product were wrong, what a whole prefix needs (HKLM\Software, a
 * root, the user's hive): need_own_prefix() ends the program unless TITANIA_PREFIX names a prefix other than the default
 * one; a path that looks like a default one is refused whatever HOME is. Host variables are not in a program's environment,
 * so they are read from the process itself. */
#pragma once
#include <stdio.h>
#include <string.h>
#include <windows.h>

static void need_own_prefix(void)
{
    static char home[MAX_PATH], prefix[MAX_PATH];
    BY_HANDLE_FILE_INFORMATION id[2] = { 0 }; BOOL found[2] = { 0 }; DWORD n, at = 0, cap = 65536;
    char *env = (char *)HeapAlloc(GetProcessHeap(), 0, cap);
    HANDLE f = CreateFileA("Z:\\proc\\self\\environ", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    while (env && f != INVALID_HANDLE_VALUE && ReadFile(f, env + at, cap - 1 - at, &n, NULL) && n) {
        at += n;
        if (at >= cap - 1) {
            DWORD ncap = cap <= 0x40000000u ? cap * 2 : 0;
            char *nb = ncap ? (char *)HeapReAlloc(GetProcessHeap(), 0, env, ncap) : NULL;
            if (!nb) break;
            env = nb; cap = ncap;
        }
    }
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    if (env) {
        env[at] = 0;
        for (const char *p = env; p < env + at; p += strlen(p) + 1) {
            if (!strncmp(p, "TITANIA_PREFIX=", 15)) snprintf(prefix, sizeof prefix, "%s", p + 15);
            if (!strncmp(p, "HOME=", 5)) snprintf(home, sizeof home, "%s", p + 5);
        }
        HeapFree(GetProcessHeap(), 0, env);
    }
    for (int i = 0; i < 2 && *prefix; i++) {
        char dir[2 * MAX_PATH]; snprintf(dir, sizeof dir, i ? "Z:%s/.local/share/titania/default" : "Z:%s", i ? home : prefix);
        f = CreateFileA(dir, 0, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        found[i] = f != INVALID_HANDLE_VALUE && GetFileInformationByHandle(f, &id[i]); CloseHandle(f);
    }
    if (found[0] && !strstr(prefix, "/.local/share/titania/default") && !(found[1] && id[0].dwVolumeSerialNumber == id[1].dwVolumeSerialNumber && id[0].nFileIndexHigh == id[1].nFileIndexHigh && id[0].nFileIndexLow == id[1].nFileIndexLow)) return;
    printf("FAIL: this test deletes whole parts of the registry: start it with TITANIA_PREFIX set to a new directory (absolute path), not the default prefix\n");
    fflush(stdout); ExitProcess(2);
}
