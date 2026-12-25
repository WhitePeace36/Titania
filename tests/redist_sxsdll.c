/* tests/redist_ui.sh: a program without a manifest importing rvsxs.dll, a DLL beside it whose own manifest (resource 2)
 * binds msvcr90.dll from a private Microsoft.VC90.CRT folder (py2exe programs, plugins). Windows loads that private
 * copy as LDRP_REDIRECTED: no VC++ 2008 runtime is missing, bare GetModuleHandleA("msvcr90.dll") outside that context
 * returns NULL (Win11 26100 LDRP_REDIRECTED parity, matching tests/sxs.c:175), and EnumProcessModules sees its path. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

__declspec(dllimport) int rvdep_x(void);

static void find_loaded_module(const char *tail, char *out, DWORD out_sz)
{
    typedef BOOL (WINAPI *enum_mods_t)(HANDLE, HMODULE *, DWORD, LPDWORD);
    enum_mods_t pEnum = (enum_mods_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "K32EnumProcessModules");
    HMODULE mods[256];
    DWORD need = 0;
    size_t tl = strlen(tail);
    if (!pEnum || !pEnum(GetCurrentProcess(), mods, sizeof mods, &need)) return;
    DWORD n = need / (DWORD)sizeof(HMODULE);
    if (n > 256) n = 256;
    for (DWORD i = 0; i < n; i++) {
        char p[MAX_PATH] = "";
        DWORD len = GetModuleFileNameA(mods[i], p, MAX_PATH);
        if (len >= tl && !_stricmp(p + len - tl, tail)) {
            snprintf(out, out_sz, "%s", p);
            return;
        }
    }
}

int main(void)
{
    char path[MAX_PATH] = "";
    SetLastError(0);
    HMODULE gmh = GetModuleHandleA("msvcr90.dll");
    DWORD gmh_err = GetLastError();
    find_loaded_module("\\msvcr90.dll", path, MAX_PATH);
    int x = rvdep_x();
    printf("x=%d gmh=%p err=%lu msvcr90=%s\n", x, (void *)gmh, (unsigned long)gmh_err, path);
    if (x == 100 && !gmh && gmh_err == ERROR_MOD_NOT_FOUND && strstr(path, "Microsoft.VC90.CRT"))
        printf("REDIST SXSDLL OK\n");
    return 0;
}
