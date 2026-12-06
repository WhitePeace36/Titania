/* PE loader re-entrancy & forwarder-dep attach regression test (src/loader.cpp, src/loader_api.cpp):
 * 1. Statically imports reent_b.dll (which statically imports reent_a.dll).
 *    During startup attach, reent_a.dll's DllMain calls LoadLibraryExW(api-ms-win-core-synch-l1-2-0)
 *    and LoadLibraryA+FreeLibrary(unload_dep.dll) before setting a_ready = 1.
 *    Re-entrant LoadLibrary must ONLY attach the newly loaded module, NEVER walk unrelated
 *    pending startup modules like reent_b.dll while reent_a.dll is still half-initialized.
 * 2. Already-initialized native DLL (unload_fwd.dll) gaining a new fwd_deps target (unload_dep.dll)
 *    during a later LoadLibrary(fwd_late_imp.dll) must still attach unload_dep.dll before
 *    fwd_late_imp.dll's DllMain runs, and release it on FreeLibrary.
 * 3. Dynamic forwarder resolution through GetProcAddress attaches its target.
 * Prints LOADER_REENTRANT OK. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

__declspec(dllimport) int reent_a_is_ready(void);
__declspec(dllimport) int reent_a_called_load(void);
__declspec(dllimport) int reent_b_saw_a_ready(void);
__declspec(dllimport) int reent_b_saw_a_called_load(void);

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

int main(void)
{
    CHECK(reent_a_called_load() == 1);
    CHECK(reent_a_is_ready() == 1);
    CHECK(reent_b_saw_a_called_load() == 1);
    CHECK(reent_b_saw_a_ready() == 1);

    /* Case 2: already-initialized native DLL gains a new fwd_deps target on a later LoadLibrary */
    char env[32] = "";
    SetEnvironmentVariableA("TT_UNLOAD_DEP", NULL);
    CHECK(GetModuleHandleA("unload_dep.dll") == NULL);
    HMODULE fwd = LoadLibraryA("unload_fwd.dll");
    CHECK(fwd != NULL);
    CHECK(GetModuleHandleA("unload_dep.dll") == NULL);   /* forwarder not resolved yet */
    HMODULE late = LoadLibraryA("fwd_late_imp.dll");
    CHECK(late != NULL);
    if (late) {
        typedef int (*fn_t)(void);
        fn_t saw = (fn_t)(void *)GetProcAddress(late, "late_saw_dep_attached");
        fn_t val = (fn_t)(void *)GetProcAddress(late, "late_init_val");
        CHECK(saw != NULL && saw() == 1);
        CHECK(val != NULL && val() == 7);
        CHECK(GetEnvironmentVariableA("TT_UNLOAD_DEP", env, sizeof env) > 0 && !strcmp(env, "attached"));
        CHECK(FreeLibrary(late));
    }
    if (fwd) {
        CHECK(FreeLibrary(fwd));
        CHECK(GetEnvironmentVariableA("TT_UNLOAD_DEP", env, sizeof env) > 0 && !strcmp(env, "detached"));
        CHECK(GetModuleHandleA("unload_dep.dll") == NULL);
    }

    /* Case 3: dynamic forwarder resolution through GetProcAddress attaches its target */
    SetEnvironmentVariableA("TT_UNLOAD_DEP", NULL);
    fwd = LoadLibraryA("unload_fwd.dll");
    CHECK(fwd != NULL);
    if (fwd) {
        typedef int (*fn_t)(void);
        fn_t f = (fn_t)(void *)GetProcAddress(fwd, "fwd_value");
        CHECK(f != NULL && f() == 7);
        CHECK(GetEnvironmentVariableA("TT_UNLOAD_DEP", env, sizeof env) > 0 && !strcmp(env, "attached"));
        CHECK(FreeLibrary(fwd));
        CHECK(GetEnvironmentVariableA("TT_UNLOAD_DEP", env, sizeof env) > 0 && !strcmp(env, "detached"));
    }

    if (!fails) printf("LOADER_REENTRANT OK\n");
    return fails != 0;
}
