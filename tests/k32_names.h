/* What kernel32 of Windows 26100 exports (kernel_exports_26100.inc, recorded), for the tests of functions Titania keeps in the
 * table it shares with kernelbase. k32_fn(name) is GetProcAddress(kernel32, name) for a name Windows has there. For any other
 * name kernel32 has to refuse it (NULL here if it does not: the caller's check fails) and the function comes from kernelbase. */
#ifndef TT_TEST_K32_NAMES_H
#define TT_TEST_K32_NAMES_H
#include <windows.h>
#include <string.h>

static int k32_recorded(const char *name)
{
    static const struct { BYTE who; const char *name; } rows[] = {
#define R(who, name, fwd) { who, name },
#include "kernel_exports_26100.inc"
#undef R
    };
    for (size_t i = 0; i < sizeof rows / sizeof *rows; i++)
        if ((rows[i].who & (sizeof(void *) == 8 ? 1 : 4)) && !strcmp(rows[i].name, name)) return 1;
    return 0;
}
static FARPROC k32_fn(const char *name)
{
    FARPROC p = GetProcAddress(GetModuleHandleA("kernel32.dll"), name);
    if (k32_recorded(name)) return p;
    return p ? NULL : GetProcAddress(GetModuleHandleA("kernelbase.dll"), name);
}
#endif
