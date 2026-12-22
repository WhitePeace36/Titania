/* Minimal mod-loader proxy version.dll fixture for tests/test_p6d_mods_locale_1440.c.
 * Loads C:\Windows\System32\version.dll inside DllMain and forwards GetFileVersionInfoSizeW
 * without infinite recursion, mirroring ReShade / Special K / Ultimate ASI Loader / BepInEx. */
#include <windows.h>

typedef DWORD (WINAPI *gfv_size_w_t)(LPCWSTR, LPDWORD);

static HMODULE g_real_version = NULL;
static gfv_size_w_t g_real_gfv_size_w = NULL;
static LONG g_call_count = 0;
static DWORD g_dllmain_load_err = 0;

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    (void)inst;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(inst);
        g_real_version = LoadLibraryW(L"C:\\Windows\\System32\\version.dll");
        if (!g_real_version) {
            g_dllmain_load_err = GetLastError();
        } else {
            g_real_gfv_size_w = (gfv_size_w_t)GetProcAddress(g_real_version, "GetFileVersionInfoSizeW");
        }
    } else if (reason == DLL_PROCESS_DETACH && !reserved) {
        if (g_real_version) {
            FreeLibrary(g_real_version);
            g_real_version = NULL;
            g_real_gfv_size_w = NULL;
        }
    }
    return TRUE;
}

__declspec(dllexport) DWORD WINAPI GetFileVersionInfoSizeW(LPCWSTR filename, LPDWORD handle)
{
    InterlockedIncrement(&g_call_count);
    if (!g_real_gfv_size_w) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return 0;
    }
    return g_real_gfv_size_w(filename, handle);
}

__declspec(dllexport) HMODULE WINAPI P6dProxyRealHandle(void)
{
    return g_real_version;
}

__declspec(dllexport) LONG WINAPI P6dProxyCallCount(void)
{
    return g_call_count;
}

__declspec(dllexport) DWORD WINAPI P6dProxyLoadErr(void)
{
    return g_dllmain_load_err;
}
