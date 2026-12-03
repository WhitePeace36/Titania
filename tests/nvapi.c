/* NVIDIA integration (src/proton.cpp, tests/nvapi.sh): what a program sees.
 *   nvapi.exe env    the environment DXVK/dxvk-nvapi/NGX read, the NGXCore registry value and the
 *                    driver's nvngx files in system32 (first line of each, or "missing")
 *   nvapi.exe init   load nvapi64.dll (nvapi.dll in 32-bit) and call NvAPI_Initialize through
 *                    nvapi_QueryInterface: "LOADED <path>" + "NvAPI_Initialize=<status>", or "FAILED <error>" */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static void env(const char *n)
{
    char v[1024];
    DWORD r = GetEnvironmentVariableA(n, v, sizeof v);
    printf("%s=%s\n", n, r && r < sizeof v ? v : "<unset>");
}

int main(int argc, char **argv)
{
    if (argc < 2) { printf("usage: nvapi env|init\n"); return 2; }
    if (!strcmp(argv[1], "env")) {
        env("DXVK_ENABLE_NVAPI"); env("DXVK_NVAPI_ALLOW_OTHER_DRIVERS"); env("DXVK_NVAPI_DRIVER_VERSION");
        env("DXVK_CONFIG"); env("NVIDIA_WINE_DLL_DIR"); env("WINE_HIDE_AMD_GPU"); env("VK_ADD_IMPLICIT_LAYER_PATH");
        HKEY k;
        char v[MAX_PATH] = "<missing>";
        if (!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\NVIDIA Corporation\\Global\\NGXCore", 0, KEY_READ | KEY_WOW64_64KEY, &k)) {
            DWORD type = 0, n = sizeof v;
            if (RegQueryValueExA(k, "FullPath", NULL, &type, (BYTE *)v, &n) || type != REG_SZ) strcpy(v, "<bad>");
            RegCloseKey(k);
        }
        printf("NGXCore.FullPath=%s\n", v);
        static const char *const files[] = { "nvngx.dll", "_nvngx.dll", "nvngx_update.exe" };
        for (int i = 0; i < 3; i++) {
            char path[MAX_PATH], line[256] = "missing";
            snprintf(path, sizeof path, "%s\\%s", sizeof(void *) == 8 ? "C:\\windows\\system32" : "C:\\windows\\Sysnative", files[i]);
            HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            if (h != INVALID_HANDLE_VALUE) {
                DWORD got = 0;
                if (!ReadFile(h, line, sizeof line - 1, &got, NULL)) got = 0;
                line[got] = 0;
                line[strcspn(line, "\r\n")] = 0;
                CloseHandle(h);
            }
            printf("%s=%s\n", files[i], line);
        }
        return 0;
    }
    if (!strcmp(argv[1], "init")) {
        const char *name = sizeof(void *) == 8 ? "nvapi64.dll" : "nvapi.dll";
        HMODULE m = LoadLibraryA(name);
        if (!m) { printf("FAILED %lu\n", GetLastError()); return 1; }
        char path[MAX_PATH];
        DWORD n = GetModuleFileNameA(m, path, sizeof path);
        printf("LOADED %s\n", n ? path : "?");
        typedef void *(__cdecl *qi_fn)(unsigned id);
        typedef int (__cdecl *init_fn)(void);
        qi_fn qi = (qi_fn)GetProcAddress(m, "nvapi_QueryInterface");
        if (!qi) { printf("no nvapi_QueryInterface\n"); return 1; }
        init_fn init = (init_fn)qi(0x0150E828);   /* NvAPI_Initialize */
        init_fn unload = (init_fn)qi(0xD22BDD7E);   /* NvAPI_Unload */
        if (!init) { printf("no NvAPI_Initialize\n"); return 1; }
        int st = init();
        printf("NvAPI_Initialize=%d\n", st);
        if (!st && unload) printf("NvAPI_Unload=%d\n", unload());
        fflush(stdout);
        return 0;
    }
    printf("usage: nvapi env|init\n");
    return 2;
}
