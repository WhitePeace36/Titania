/* how many bytes an x86 export takes off the stack (SBY-1..3): as many as on Windows 11 (10.0.26100), as read from the code
 * of Windows' DLLs (tests/conformance/windows-26100-i386-pops.tsv). A wrong number moves the caller's stack pointer.
 * x64 has no such number: there every one of these functions is called and must answer as before. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails, calls;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

struct row { const char *dll, *name; int bytes; };
static const struct row not_implemented[] = {
#include "stack_bytes_table.h"
};
/* these do something, or refuse zeros */
static const struct row implemented[] = {
    { "win32u", "NtDCompositionCreateBufferCollection", 20 }, { "win32u", "NtGdiOpenDCW", 36 },
    { "win32u", "NtUserChangeDisplaySettings", 16 }, { "win32u", "NtUserConvertToInterceptWindow", 4 },
    { "win32u", "NtUserCreateWindowStation", 32 }, { "win32u", "NtUserCreateWindowStationEx", 36 },
    { "win32u", "NtUserDrawIconEx", 44 }, { "win32u", "NtUserGetCursorPos", 8 },
    { "win32u", "NtUserGetDisplayConfigBufferSizes", 8 }, { "win32u", "NtUserGetLatestInputMessageData", 4 },
    { "win32u", "NtUserGetPointerIdForPromotion", 0 }, { "win32u", "NtUserGrantJobUIRestrictionException", 12 },
    { "win32u", "NtUserMapVirtualKeyEx", 16 }, { "win32u", "NtUserNotifyIMEStatus", 12 },
    { "win32u", "NtUserPeekMessage", 24 }, { "win32u", "NtUserPromotePrimaryPointerToDrag", 0 },
    { "win32u", "NtUserQueryDisplayConfig", 20 }, { "win32u", "NtUserReleaseDC", 4 },
    { "win32u", "NtUserSetAdditionalPowerThrottlingProcess", 12 }, { "win32u", "NtUserSetProcessWin32Capabilities", 8 },
    { "win32u", "NtUserSetSysColors", 16 }, { "win32u", "NtUserSwitchDesktop", 12 }, { "win32u", "NtUserVkKeyScanEx", 12 },
    { "ntdll", "NtCreateCpuPartition", 20 }, { "ntdll", "ZwCreateCpuPartition", 20 },
    { "ntdll", "NtCreatePartition", 16 }, { "ntdll", "ZwCreatePartition", 16 },
    { "dwmapi", "#104", 12 }, { "dwmapi", "#106", 8 }, { "dwmapi", "#113", 20 }, { "dwmapi", "#124", 20 }, { "shell32", "#211", 16 },
};

#ifdef _WIN64
static int call(void *fn, ULONG_PTR *ret)
{
    typedef ULONG_PTR (WINAPI *f_t)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR,
                                    ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    *ret = ((f_t)fn)(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    return -1;
}
#else
/* the bytes that fn, called with 20 zeros, takes off the stack */
static __attribute__((noinline)) int call(void *fn, ULONG_PTR *ret)
{
    int bytes;
    __asm__ volatile("movl %%esp, %%esi\n\t"
                     ".rept 20\n\tpushl $0\n\t.endr\n\t"
                     "movl %%esp, %%edi\n\t"
                     "call *%%ebx\n\t"
                     "subl %%esp, %%edi\n\t"
                     "negl %%edi\n\t"
                     "movl %%esi, %%esp"
                     : "=a"(*ret), "=D"(bytes) : "b"(fn) : "ecx", "edx", "esi", "memory", "cc");
    return bytes;
}
#endif

static void run(const struct row *r, size_t n, BOOL refuses)
{
    for (size_t i = 0; i < n; i++) {
        HMODULE m = LoadLibraryA(r[i].dll);
        void *fn = (void *)GetProcAddress(m, r[i].name[0] == '#' ? (const char *)(ULONG_PTR)atoi(r[i].name + 1) : r[i].name);
#ifdef _WIN64
        if (!fn && r[i].name[0] == '#') continue;   /* some ordinals are x86's only */
#endif
        CHECK(fn != NULL, "%s!%s is missing", r[i].dll, r[i].name);
        if (!fn) continue;
        ULONG_PTR ret = 0;
        int bytes = call(fn, &ret);
        calls++;
        CHECK(bytes < 0 || bytes == r[i].bytes, "%s!%s takes %d bytes, Windows %d", r[i].dll, r[i].name, bytes, r[i].bytes);
        if (refuses && !strcmp(r[i].dll, "win32u"))
            CHECK(ret == 0 || ret == 0xC0000002u, "win32u!%s returned %#llx", r[i].name, (unsigned long long)ret);
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    run(not_implemented, sizeof not_implemented / sizeof *not_implemented, TRUE);
    CHECK(calls > 1700, "only %d functions called", calls);
    run(implemented, sizeof implemented / sizeof *implemented, FALSE);
#ifndef _WIN64
    /* what is left of the arguments still does its work */
    HMODULE w = GetModuleHandleA("win32u.dll");
    INT (WINAPI *release)(HDC) = (void *)GetProcAddress(w, "NtUserReleaseDC");
    HDC dc = GetDC(NULL);
    CHECK(dc && release(dc) == 1, "NtUserReleaseDC");
    CHECK(release(dc) == 0, "NtUserReleaseDC, released before");
    LONG (WINAPI *sizes)(UINT32, UINT32 *) = (void *)GetProcAddress(w, "NtUserGetDisplayConfigBufferSizes");
    UINT32 np = 77, want = 78, nm = 0;
    LONG st = GetDisplayConfigBufferSizes(2 /* QDC_ONLY_ACTIVE_PATHS */, &want, &nm);
    CHECK(sizes(2, &np) == st && np == want, "NtUserGetDisplayConfigBufferSizes: %u paths, not %u", np, want);
#endif
    if (!fails) printf("TEST_STACK_BYTES_1440 OK\n");
    return fails != 0;
}
