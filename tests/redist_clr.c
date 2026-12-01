/* tests/redist_dotnet.sh: a stand-in for Microsoft's mscoree.dll (built with -DFAKE_MSCOREE: the CLR shim the
 * .NET Framework installs into system32/SysWOW64) and a native program that hosts the CLR (redist_clr.exe: it
 * loads mscoree.dll at run time, as CLR hosts do).
 *   mscoree.dll   _CorExeMain prints "fake _CorExeMain: <bits>-bit, <exe file name>" and returns 42, as the
 *                 real one returns the managed Main's exit code
 *   redist_clr.exe          LoadLibrary("mscoree.dll"): prints "mscoree loaded", what _CorValidateImage answers, (64-bit)
 *                           what an export the stand-in mscoreei.dll lacks returns, then calls _CorExeMain; or
 *                           "mscoree missing <GetLastError()>" (exit 3) */
#include <windows.h>
#include <stdio.h>

#ifdef FAKE_MSCOREE
__declspec(dllexport) int WINAPI _CorExeMain(void)
{
    char exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    const char *b = strrchr(exe, '\\') ? strrchr(exe, '\\') + 1 : exe;
    printf("fake _CorExeMain: %d-bit, %s\n", (int)sizeof(void *) * 8, b);
    fflush(stdout);
    return 42;
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, void *p) { (void)h; (void)r; (void)p; return TRUE; }
#else
int main(void)
{
    HMODULE m = LoadLibraryA("mscoree.dll");
    if (!m) { printf("mscoree missing %lu\n", GetLastError()); return 3; }
    int (WINAPI *f)(void) = (int (WINAPI *)(void))GetProcAddress(m, "_CorExeMain");
    printf("mscoree loaded\n");
    LONG (WINAPI *val)(void **, const WCHAR *) = (LONG (WINAPI *)(void **, const WCHAR *))GetProcAddress(m, "_CorValidateImage");
    void *base = GetModuleHandleA(NULL), *none = NULL;
    if (val) printf("_CorValidateImage %08lx %08lx %08lx\n", val(&base, L"x.exe"), val(&none, L"x.exe"), val(NULL, NULL));
#ifdef _WIN64
    /* not in the stand-in mscoreei.dll: the shim's failure, CLR_E_SHIM_RUNTIMELOAD */
    LONG (WINAPI *cci)(const GUID *, const GUID *, void **) = (LONG (WINAPI *)(const GUID *, const GUID *, void **))GetProcAddress(m, "CLRCreateInstance");
    void *out = (void *)1;
    if (cci) printf("CLRCreateInstance %08lx\n", cci(NULL, NULL, &out));
#endif
    fflush(stdout);
    return f ? f() : 4;
}
#endif
