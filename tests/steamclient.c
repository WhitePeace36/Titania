/* Proton's Steam client bridge in the loader (src/loader.cpp steam_redirect): a Windows steamclient
 * DLL's exports jump into lsteamclient.dll, its DllMain does not run, and the 64-bit client's tier0_s64
 * import is served by ntdll. "disabled": PROTON_DISABLE_LSTEAMCLIENT=1 leaves the client alone. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

int main(int argc, char **argv)
{
    int disabled = argc > 1 && !strcmp(argv[1], "disabled");
#ifdef _WIN64
    const char *name = "steamclient64.dll";
#else
    const char *name = "steamclient.dll";
#endif
    char env[32];
    SetEnvironmentVariableA("TT_LSTEAMCLIENT_DLLMAIN", NULL);
    HMODULE m = LoadLibraryA(name);
    if (disabled) {
#ifdef _WIN64
        CHECK(m == NULL);                                         /* tier0_s64.dll exists nowhere: no redirect, no load */
#else
        CHECK(m != NULL);
        int (*ci)(void) = m ? (int (*)(void))GetProcAddress(m, "CreateInterface") : NULL;
        CHECK(ci && ci() == 1);                                   /* the Windows client itself */
        CHECK(GetEnvironmentVariableA("TT_STEAMCLIENT_DLLMAIN", env, sizeof env) == 1);
#endif
    } else {
        CHECK(m != NULL);
        if (!m) { printf("STEAMCLIENT FAIL\n"); return 1; }
        int (*ci)(void) = (int (*)(void))GetProcAddress(m, "CreateInterface");
        int (*cb)(void) = (int (*)(void))GetProcAddress(m, "Steam_BGetCallback");
        int (*only)(void) = (int (*)(void))GetProcAddress(m, "OnlyInWindowsClient");
        CHECK(ci && ci() == 2 && cb && cb() == 2);                /* redirected to lsteamclient (and its DllMain ran) */
        CHECK(only && only() == 7);                               /* not in lsteamclient: untouched */
        CHECK(GetEnvironmentVariableA("TT_STEAMCLIENT_DLLMAIN", env, sizeof env) == 0);   /* client DllMain skipped */
        CHECK(GetEnvironmentVariableA("TT_LSTEAMCLIENT_DLLMAIN", env, sizeof env) > 0 && !strcmp(env, "attached"));
        CHECK(GetModuleHandleA("lsteamclient.dll") != NULL);
        CHECK(FreeLibrary(m));
        CHECK(GetEnvironmentVariableA("TT_LSTEAMCLIENT_DLLMAIN", env, sizeof env) > 0 && !strcmp(env, "detached"));
        CHECK(GetModuleHandleA("lsteamclient.dll") == NULL);
    }
    if (!fails) printf("STEAMCLIENT OK\n");
    return fails;
}
