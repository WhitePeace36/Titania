/* Helper DLL for tests/loader_reentrant.c: statically imports fwd_value from unload_fwd.dll
 * (which forwards to unload_dep.dll). When unload_fwd.dll is already initialized before this
 * DLL loads, resolve_imports adds unload_dep.dll to unload_fwd->fwd_deps; init_module_rec must
 * still traverse unload_fwd->fwd_deps and attach unload_dep.dll before our DllMain runs. */
#include <string.h>
#include <windows.h>

__declspec(dllimport) int fwd_value(void);

static int saw_dep_attached;
static int init_val;

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, void *reserved)
{
    (void)inst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        char env[32] = "";
        if (GetEnvironmentVariableA("TT_UNLOAD_DEP", env, sizeof env) > 0 && !strcmp(env, "attached"))
            saw_dep_attached = 1;
        init_val = fwd_value();
    }
    return TRUE;
}

__declspec(dllexport) int late_saw_dep_attached(void) { return saw_dep_attached; }
__declspec(dllexport) int late_init_val(void) { return init_val; }
