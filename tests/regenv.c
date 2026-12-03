/* tests/vcredist.sh: the environment a process started from Linux takes from the registry (src/process.cpp,
 * tt_registry_environment) and the Path re-read after a redistributable install (src/redist.cpp).
 *   regenv.exe set              writes the fixture values into HKLM\...\Session Manager\Environment and HKCU\Environment
 *   regenv.exe setuser          only HKCU\Environment RE_DIR (a prefix whose Path an installer wrote)
 *   regenv.exe get NAME...      prints NAME=value or NAME unset, one per line
 *   regenv.exe hold             HKCU\Environment RE_HELD, then runs until killed (a session that never exits cleanly)
 *   regenv.exe setsd / getsd    a DACL on HKCU\Software\RegEnvSd / prints it as SDDL (tests/lutris_tool.sh)
 *   regenv.exe load DLL         PATH set to C:\windows\system32 only (an environment older than an install) and RE_DIR
 *                               removed, then LoadLibrary(DLL): prints LOADED/FAILED, the PATH and RE_DIR afterwards */
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void set(HKEY root, const char *key, const char *name, DWORD type, const char *value)
{
    HKEY k;
    if (RegCreateKeyExA(root, key, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) { printf("cannot create %s\n", key); exit(1); }
    if (RegSetValueExA(k, name, 0, type, (const BYTE *)value, (DWORD)strlen(value) + 1)) { printf("cannot set %s\n", name); exit(1); }
    RegCloseKey(k);
}

static void get(const char *n)
{
    static char v[65536];
    DWORD r = GetEnvironmentVariableA(n, v, sizeof v);
    if (r && r < sizeof v) printf("%s=%s\n", n, v); else printf("%s unset\n", n);
}

int main(int argc, char **argv)
{
    const char *sys = "System\\CurrentControlSet\\Control\\Session Manager\\Environment";
    if (argc >= 2 && !strcmp(argv[1], "set")) {
        /* Path first: enumerated before the plain value it names (Windows expands after all plain values) */
        set(HKEY_LOCAL_MACHINE, sys, "Path", REG_EXPAND_SZ, "%RE_DIR%\\bin;C:\\windows\\system32\\");
        char *big = malloc(40001);
        memset(big, 'x', 40000); big[40000] = 0;
        set(HKEY_LOCAL_MACHINE, sys, "RE_LONG", REG_SZ, big);   /* longer than a variable can be: skipped alone */
        set(HKEY_LOCAL_MACHINE, sys, "RE_DIR", REG_SZ, "C:\\re");
        set(HKEY_LOCAL_MACHINE, sys, "RE_BOTH", REG_SZ, "machine");
        set(HKEY_LOCAL_MACHINE, sys, "RE=BAD", REG_SZ, "bad");
        set(HKEY_LOCAL_MACHINE, sys, "RE_HOST", REG_SZ, "registry");
        set(HKEY_CURRENT_USER, "Environment", "RE_USER", REG_EXPAND_SZ, "%RE_DIR%\\u");
        set(HKEY_CURRENT_USER, "Environment", "Path", REG_SZ, "C:\\user\\bin");
        set(HKEY_CURRENT_USER, "Environment", "RE_BOTH", REG_SZ, "user");
        printf("SET OK\n");
        return 0;
    }
    if (argc >= 2 && !strcmp(argv[1], "setuser")) {
        set(HKEY_CURRENT_USER, "Environment", "RE_DIR", REG_SZ, "C:\\re");
        printf("SET OK\n");
        return 0;
    }
    if (argc >= 2 && !strcmp(argv[1], "hold")) {
        set(HKEY_CURRENT_USER, "Environment", "RE_HELD", REG_SZ, "held");
        printf("SET OK\n");
        fflush(stdout);
        Sleep(INFINITE);
    }
    if (argc >= 2 && (!strcmp(argv[1], "setsd") || !strcmp(argv[1], "getsd"))) {
        HKEY k;
        PSECURITY_DESCRIPTOR sd;
        char *s;
        if (argv[1][0] == 's') {
            if (RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\RegEnvSd", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) ||
                !ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;CI;KA;;;WD)(A;;KR;;;AN)", SDDL_REVISION_1, &sd, NULL) ||
                RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, sd)) { printf("cannot set\n"); return 1; }
            printf("SET OK\n");
            return 0;
        }
        BYTE b[1024]; DWORD l = sizeof b;
        if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\RegEnvSd", 0, KEY_READ, &k) || RegGetKeySecurity(k, DACL_SECURITY_INFORMATION, b, &l) ||
            !ConvertSecurityDescriptorToStringSecurityDescriptorA(b, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &s, NULL)) { printf("none\n"); return 1; }
        printf("SD=%s\n", s);
        return 0;
    }
    if (argc >= 2 && !strcmp(argv[1], "get")) {
        for (int i = 2; i < argc; i++) get(argv[i]);
        return 0;
    }
    if (argc >= 3 && !strcmp(argv[1], "load")) {
        SetEnvironmentVariableA("PATH", "C:\\windows\\system32");
        SetEnvironmentVariableA("RE_DIR", NULL);
        HMODULE m = LoadLibraryA(argv[2]);
        printf(m ? "LOADED %s\n" : "FAILED %s\n", argv[2]);
        get("PATH");
        get("RE_DIR");
        return 0;
    }
    return 2;
}
