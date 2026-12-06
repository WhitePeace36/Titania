/* PE loader re-entrancy regression test (src/loader.cpp, src/loader_api.cpp):
 * Statically imports reent_b.dll (which statically imports reent_a.dll).
 * During startup attach, reent_a.dll's DllMain calls LoadLibraryExW(api-ms-win-core-synch-l1-2-0)
 * and LoadLibraryA+FreeLibrary(unload_dep.dll) before setting a_ready = 1.
 * Re-entrant LoadLibrary must ONLY attach the newly loaded module, NEVER walk unrelated
 * pending startup modules like reent_b.dll while reent_a.dll is still half-initialized.
 * Prints LOADER_REENTRANT OK. */
#include <stdio.h>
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

    /* Also verify dynamic forwarder resolution through GetProcAddress attaches only the target */
    HMODULE fwd = LoadLibraryA("unload_fwd.dll");
    CHECK(fwd != NULL);
    if (fwd) {
        typedef int (*fn_t)(void);
        fn_t f = (fn_t)(void *)GetProcAddress(fwd, "fwd_value");
        CHECK(f != NULL && f() == 7);
        FreeLibrary(fwd);
    }

    if (!fails) printf("LOADER_REENTRANT OK\n");
    return fails != 0;
}
