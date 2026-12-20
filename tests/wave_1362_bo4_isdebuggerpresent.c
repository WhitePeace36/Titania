#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>

static volatile BYTE *get_peb_being_debugged(void)
{
    BYTE *peb = NULL;
#if defined(__x86_64__)
    __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
#elif defined(__i386__)
    __asm__ volatile("mov %%fs:0x30, %0" : "=r"(peb));
#else
#error unsupported arch
#endif
    return (volatile BYTE *)(peb + 2);
}

int main(void)
{
    typedef BOOL (WINAPI *IsDebuggerPresent_fn)(void);
    HMODULE kbase = GetModuleHandleW(L"kernelbase.dll");
    IsDebuggerPresent_fn kbase_idp = kbase ? (IsDebuggerPresent_fn)GetProcAddress(kbase, "IsDebuggerPresent") : NULL;
    volatile BYTE *bd = get_peb_being_debugged();
    BYTE orig = *bd;

    const BYTE vals[] = { 0x00, 0x01, 0x1d, 0x7f, 0xff };
    for (size_t i = 0; i < sizeof(vals); i++) {
        *bd = vals[i];
        BOOL got = IsDebuggerPresent();
        if (got != (BOOL)vals[i]) {
            *bd = orig;
            fprintf(stderr, "FAIL: kernel32!IsDebuggerPresent returned 0x%x for PEB.BeingDebugged=0x%02x\n",
                    (unsigned)got, (unsigned)vals[i]);
            return 1;
        }
        if (kbase_idp) {
            BOOL kgot = kbase_idp();
            if (kgot != (BOOL)vals[i]) {
                *bd = orig;
                fprintf(stderr, "FAIL: kernelbase!IsDebuggerPresent returned 0x%x for PEB.BeingDebugged=0x%02x\n",
                        (unsigned)kgot, (unsigned)vals[i]);
                return 1;
            }
        }
    }
    *bd = orig;

    printf("WAVE_1362_BO4_ISDEBUGGERPRESENT OK\n");
    return 0;
}
