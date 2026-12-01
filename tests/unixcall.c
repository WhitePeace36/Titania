/* Wine/Proton unix-library host (src/unixlib.cpp): failure cases from an ordinary program, then the
 * split test DLL (tests/unixtest_pe.c + tests/unixtest_unix.c) for the successful paths. */
#include <stdio.h>
#include <windows.h>

typedef LONG NTSTATUS;
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NTSTATUS (WINAPI *NtQueryVirtualMemory)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *) = (void *)GetProcAddress(nt, "NtQueryVirtualMemory");
    NTSTATUS (WINAPI *NtCallbackReturn)(void *, ULONG, NTSTATUS) = (void *)GetProcAddress(nt, "NtCallbackReturn");
    UINT64 h = 0;
    CHECK(NtQueryVirtualMemory && NtCallbackReturn);
    if (fails) { printf("UNIXCALL FAIL\n"); return 1; }
    /* this program has no unix half */
    CHECK(NtQueryVirtualMemory(GetCurrentProcess(), GetModuleHandleW(NULL), 1000, &h, sizeof h, NULL) == (NTSTATUS)0xC0000135 && !h);
    CHECK(NtQueryVirtualMemory(GetCurrentProcess(), NULL, 1999, &h, sizeof h, NULL) == (NTSTATUS)0xC0000003);   /* unknown class */
    CHECK(NtCallbackReturn(NULL, 0, 0) == (NTSTATUS)0xC0000258);                                                /* no callback active */
    /* the WoW64 classes: the unix side has the process's architecture on both */
    CHECK(NtQueryVirtualMemory(GetCurrentProcess(), GetModuleHandleW(NULL), 1001, &h, sizeof h, NULL) == (NTSTATUS)0xC0000135);
    CHECK(NtQueryVirtualMemory(GetCurrentProcess(), GetModuleHandleW(NULL), 1003, &h, sizeof h, NULL) == (NTSTATUS)0xC0000135);
#ifdef _WIN64
    HMODULE dll = LoadLibraryA("x86_64-windows\\unixtest.dll");
#else
    HMODULE dll = LoadLibraryA("i386-windows\\unixtest.dll");   /* the 32-bit runtime hosts i386 libraries (it reported "not found" for all) */
#endif
    CHECK(dll != NULL);
    int (*run)(void) = dll ? (int (*)(void))GetProcAddress(dll, "run_unix_tests") : NULL;
    CHECK(run != NULL);
    if (run) fails += run();
    if (!fails) printf("UNIXCALL OK\n");
    return fails;
}
