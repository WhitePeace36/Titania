/* A stand-in for Microsoft's vc_redist.<arch>.exe in tests/vcredist.sh (no network in unit tests):
 * signed by the test's own root, it leaves in the prefix what the real bundle leaves there: the
 * Runtimes\<arch> key and msvcp140/vcruntime140 in system32 (x64) or SysWOW64 (x86). The arch comes
 * from its file name. VCFAKE_EXIT=<n>: change nothing and exit with n (logged as Burn does). VCFAKE_SLEEP=<ms>: take
 * that long first (a slow install, tests/detach.sh). Its command line is appended to C:\vcfake_<arch>.txt.
 * `vcredist_fake.exe /open URL` instead: ShellExecute(URL) and exit (tests/detach.sh: the desktop handler it starts
 * must not keep the program's pipes). */
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "/open")) {
        INT_PTR r = (INT_PTR)ShellExecuteA(NULL, "open", argv[2], NULL, NULL, SW_SHOWNORMAL);
        printf("ShellExecute %s\n", r > 32 ? "ok" : "failed");
        return r > 32 ? 0 : 1;
    }
    char self[MAX_PATH], cl[1024] = "";
    GetModuleFileNameA(NULL, self, MAX_PATH);
    const char *base = strrchr(self, '\\') ? strrchr(self, '\\') + 1 : self;
    const char *arch = strstr(base, "x86") ? "x86" : "x64";
    int install = 0, quiet = 0, norestart = 0;
    for (int i = 1; i < argc; i++) {
        install |= !strcmp(argv[i], "/install"); quiet |= !strcmp(argv[i], "/quiet"); norestart |= !strcmp(argv[i], "/norestart");
        strncat(cl, argv[i], sizeof cl - strlen(cl) - 2); strcat(cl, " ");
    }
    char logp[64]; snprintf(logp, sizeof logp, "C:\\vcfake_%s.txt", arch);
    FILE *f = fopen(logp, "a");
    if (f) { fprintf(f, "%s\n", cl); fclose(f); }
    char ev[16];
    if (GetEnvironmentVariableA("VCFAKE_SLEEP", ev, sizeof ev)) Sleep((DWORD)atoi(ev));
    if (GetEnvironmentVariableA("VCFAKE_EXIT", ev, sizeof ev)) {
        /* Burn's log line with the whole exit code (a Linux exit status keeps 8 bits) */
        for (int i = 1; i + 1 < argc; i++)
            if (!strcmp(argv[i], "/log") && (f = fopen(argv[i + 1], "a"))) { fprintf(f, "[0001:0002][2026-11-30T12:00:00]i007: Exit code: 0x%x, restarting: No\n", atoi(ev)); fclose(f); }
        return atoi(ev);
    }
    if (!install || !quiet || !norestart) return 87;
    char key[128]; snprintf(key, sizeof key, "SOFTWARE\\Microsoft\\VisualStudio\\14.0\\VC\\Runtimes\\%s", arch);
    HKEY k;
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, key, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) return 1603;
    DWORD one = 1, major = 14, minor = 99, bld = 12345, rbld = 0;
    RegSetValueExA(k, "Installed", 0, REG_DWORD, (BYTE *)&one, 4);
    RegSetValueExA(k, "Major", 0, REG_DWORD, (BYTE *)&major, 4);
    RegSetValueExA(k, "Minor", 0, REG_DWORD, (BYTE *)&minor, 4);
    RegSetValueExA(k, "Bld", 0, REG_DWORD, (BYTE *)&bld, 4);
    RegSetValueExA(k, "Rbld", 0, REG_DWORD, (BYTE *)&rbld, 4);
    RegSetValueExA(k, "Version", 0, REG_SZ, (BYTE *)"v14.99.12345.00", 16);
    RegCloseKey(k);
    const char *dir = !strcmp(arch, "x64") ? "C:\\windows\\system32" : "C:\\windows\\SysWOW64";
    const char *dlls[] = { "msvcp140.dll", "vcruntime140.dll" };
    for (int i = 0; i < 2; i++) {
        char dst[MAX_PATH]; snprintf(dst, sizeof dst, "%s\\%s", dir, dlls[i]);
        if (!CopyFileA(self, dst, FALSE)) return 1603;
    }
    return 0;
}
