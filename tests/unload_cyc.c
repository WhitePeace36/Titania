/* tests/unload.c: unload_cyc_a.dll and unload_cyc_b.dll import each other (built from this file with SELF and PEER).
 * DllMain appends "<SELF>.dm1" / "<SELF>.dm0" to the environment variable TT_CYC_LOG; its DETACH frees the peer once more. */
#include <windows.h>
#include <string.h>

#define CAT2(a, b) a##b
#define CAT(a, b) CAT2(a, b)
#define STR2(a) #a
#define STR(a) STR2(a)

__declspec(dllimport) int CAT(cyc_, PEER)(void);
__declspec(dllexport) int CAT(cyc_, SELF)(void) { return 1; }
__declspec(dllexport) int cyc_call(void) { return CAT(cyc_, PEER)() + 10; }

static void log_event(const char *ev)
{
    char v[512] = "";
    DWORD n = GetEnvironmentVariableA("TT_CYC_LOG", v, sizeof v);
    if (n >= sizeof v - 16) return;
    strcat(v, STR(SELF));
    strcat(v, ev);
    SetEnvironmentVariableA("TT_CYC_LOG", v);
}

static HMODULE peer;

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, void *reserved)
{
    (void)inst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)CAT(cyc_, PEER), &peer);
        log_event(".dm1 ");
    } else if (reason == DLL_PROCESS_DETACH) {
        log_event(".dm0 ");
        if (peer) FreeLibrary(peer);   /* re-entrant: the peer unloads with us, so this must change nothing (no second DETACH) */
    }
    return TRUE;
}
