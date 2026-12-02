/* tests/exelib.c: a DLL that zeroes its DOS and NT headers in DLL_PROCESS_ATTACH (as anti-dump code does) and
 * reports the later notifications through environment variables */
#include <windows.h>

static void bump(const char *name)
{
    char v[16] = "0";
    GetEnvironmentVariableA(name, v, sizeof v);
    v[0]++; v[1] = 0;
    SetEnvironmentVariableA(name, v);
}

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, void *reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DWORD old;
        IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)inst;
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)((BYTE *)inst + dos->e_lfanew);
        SIZE_T n = (BYTE *)(nt + 1) - (BYTE *)inst;
        if (VirtualProtect(inst, n, PAGE_READWRITE, &old)) memset(inst, 0, n);
    } else if (reason == DLL_THREAD_ATTACH) bump("EXELIB_TA");
    else if (reason == DLL_THREAD_DETACH) bump("EXELIB_TD");
    else if (reason == DLL_PROCESS_DETACH) bump("EXELIB_PD");
    return TRUE;
}
