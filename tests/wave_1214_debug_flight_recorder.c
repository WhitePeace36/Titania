/* Wave 1214: General-purpose TITANIA_DEBUG=1 flight-recorder logging upgrade.
 * Verifies:
 *  1. Per-thread failure ring records LoadLibrary, GetProcAddress, COM (REGDB_E_CLASSNOTREG),
 *     WinRT (RoGetActivationFactory), and NtQueryInformationProcess failures, and dumps on
 *     MessageBox / non-zero ExitProcess.
 *  2. Per-thread direct-syscall ring records every direct syscall (including after the 15,000
 *     TITANIA_TRACE_SYSCALLS live-print cap is reached) and dumps oldest->newest on fatal events.
 *  3. Non-zero ExitProcess also dumps live caller code for top unique callers.
 *  4. Zero crash/regression when TITANIA_DEBUG is NOT set. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <objbase.h>

static int g_fails;

typedef LONG (WINAPI *nt_close_t)(HANDLE);
typedef LONG (WINAPI *nt_qip_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef HRESULT (WINAPI *win_create_str_t)(LPCWSTR, UINT32, void **);
typedef HRESULT (WINAPI *win_delete_str_t)(void *);
typedef HRESULT (WINAPI *ro_get_af_t)(void *, const GUID *, void **);

#ifdef _WIN64
static nt_close_t make_raw_ntclose(uint8_t *rwx)
{
    /* mov r10, rcx; mov eax, 0x0f (NtClose); syscall; ret */
    static const uint8_t stub[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0x0F, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3 };
    memcpy(rwx, stub, sizeof stub);
    FlushInstructionCache(GetCurrentProcess(), rwx, sizeof stub);
    return (nt_close_t)(void *)rwx;
}
#endif

static void trigger_failures(const char *dll_name)
{
    HMODULE m = LoadLibraryA(dll_name);
    if (m) { printf("FAIL: LoadLibraryA(%s) unexpectedly succeeded\n", dll_name); g_fails++; }

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    FARPROC p = GetProcAddress(k32, "NoSuchSym1214");
    if (p) { printf("FAIL: GetProcAddress(NoSuchSym1214) unexpectedly succeeded\n"); g_fails++; }

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    static const GUID fake_clsid = { 0x12141214, 0x1214, 0x1214, { 0x12, 0x14, 0xde, 0xad, 0xbe, 0xef, 0x12, 0x14 } };
    static const GUID iid_unk    = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    void *obj = NULL;
    HRESULT hr = CoCreateInstance(&fake_clsid, NULL, CLSCTX_INPROC_SERVER, &iid_unk, &obj);
    if (hr != (HRESULT)0x80040154L) { printf("FAIL: CoCreateInstance hr=0x%08lx\n", (unsigned long)hr); g_fails++; }

    HMODULE combase = LoadLibraryA("combase.dll");
    if (combase) {
        win_create_str_t pCreate = (win_create_str_t)(void *)GetProcAddress(combase, "WindowsCreateString");
        win_delete_str_t pDelete = (win_delete_str_t)(void *)GetProcAddress(combase, "WindowsDeleteString");
        ro_get_af_t pRoGet = (ro_get_af_t)(void *)GetProcAddress(combase, "RoGetActivationFactory");
        if (pCreate && pDelete && pRoGet) {
            void *hs = NULL;
            const WCHAR cls[] = L"NoSuchWinRT1214.Class";
            if (pCreate(cls, (UINT32)(sizeof(cls) / sizeof(WCHAR) - 1), &hs) == S_OK && hs) {
                void *af = NULL;
                HRESULT rhr = pRoGet(hs, &iid_unk, &af);
                if (rhr != (HRESULT)0x80040154L) { printf("FAIL: RoGetActivationFactory hr=0x%08lx\n", (unsigned long)rhr); g_fails++; }
                pDelete(hs);
            }
        }
    }

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    nt_qip_t pQip = (nt_qip_t)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
    if (pQip) {
        DWORD tmp = 0;
        ULONG retl = 0;
        LONG st = pQip(GetCurrentProcess(), 9999, &tmp, sizeof tmp, &retl);
        if (st >= 0) { printf("FAIL: NtQueryInformationProcess(9999) st=0x%08lx\n", (unsigned long)st); g_fails++; }
    }
    CoUninitialize();
}

static __attribute__((noinline)) void run_msgbox(int with_cap_burst)
{
    trigger_failures("no_such_1214.dll");
#ifdef _WIN64
    uint8_t *rwx = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!rwx) { printf("FAIL: VirtualAlloc %lu\n", GetLastError()); g_fails++; return; }
    nt_close_t raw_close = make_raw_ntclose(rwx);
    if (with_cap_burst) {
        for (uint32_t i = 0; i < 15005; i++)
            raw_close((HANDLE)(uintptr_t)(0x12140000u + i));
    } else {
        raw_close((HANDLE)(uintptr_t)0x1214cafeu);
    }
    VirtualFree(rwx, 0, MEM_RELEASE);
    printf("X64_CHECK 1\n");
#else
    (void)with_cap_burst;
#endif
    int r = MessageBoxA(NULL, "Flight recorder check", "wave1214_mb", MB_OK);
    if (r != IDOK) { printf("FAIL: MessageBoxA=%d (%lu)\n", r, GetLastError()); g_fails++; }
    __asm__ volatile("" ::: "memory");
}

static __attribute__((noinline)) void run_exit7(void)
{
    trigger_failures("no_such_exit_1214.dll");
#ifdef _WIN64
    uint8_t *rwx = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (rwx) {
        nt_close_t raw_close = make_raw_ntclose(rwx);
        raw_close((HANDLE)(uintptr_t)0x1214e707u);
        VirtualFree(rwx, 0, MEM_RELEASE);
    }
#endif
    ExitProcess(7);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "msgbox";
    if (!strcmp(mode, "exit7")) {
        run_exit7();
        return 0;
    }
    if (!strcmp(mode, "cap")) {
        run_msgbox(1);
    } else {
        run_msgbox(0);
    }
    if (g_fails) { printf("WAVE_1214 FAILED (%d)\n", g_fails); return 1; }
    printf("WAVE_1214 RAN\n");
    return 0;
}
