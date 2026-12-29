/* Regression test for P3 stack-bytes Wave 7 (cfgmgr32 & setupapi Win11 26100 i386 __stdcall arity parity):
 *   cfgmgr32!CM_Export_Pnp_StateW          @28 (7 args)
 *   setupapi!pSetupDiCrimsonLogDeviceInstall @28 (7 args)
 *   setupapi!pSetupGetUniqueServiceName    @16 (4 args)
 *   setupapi!pSetupScanFileQueue           @36 (9 args; SetupScanFileQueueW remains @24)
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); g_fails++; } \
} while (0)

#ifndef _WIN64
/* Calls an i386 __stdcall export with 16 zero-padded dwords and returns exact bytes popped off ESP. */
static __attribute__((noinline)) int measure_pops_zero(void *fn, uintptr_t *ret_out)
{
    int bytes;
    __asm__ volatile(
        "movl %%esp, %%esi\n\t"
        ".rept 16\n\tpushl $0\n\t.endr\n\t"
        "movl %%esp, %%edi\n\t"
        "call *%%ebx\n\t"
        "subl %%esp, %%edi\n\t"
        "negl %%edi\n\t"
        "movl %%esi, %%esp"
        : "=a"(*ret_out), "=D"(bytes)
        : "b"(fn)
        : "ecx", "edx", "esi", "memory", "cc");
    return bytes;
}
#endif

static void check_pops(HMODULE mod, const char *dll, const char *name, int want_bytes)
{
    void *fn = (void *)GetProcAddress(mod, name);
    CHECK(fn != NULL, "%s!%s missing", dll, name);
    if (!fn) return;
#ifndef _WIN64
    uintptr_t r = 0;
    int got = measure_pops_zero(fn, &r);
    CHECK(got == want_bytes, "%s!%s popped %d bytes, want %d", dll, name, got, want_bytes);
#else
    (void)want_bytes;
#endif
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);

    HMODULE hCfg = LoadLibraryA("cfgmgr32.dll");
    HMODULE hSet = LoadLibraryA("setupapi.dll");
    HMODULE hRpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hCfg != NULL, "LoadLibrary(cfgmgr32.dll)");
    CHECK(hSet != NULL, "LoadLibrary(setupapi.dll)");
    CHECK(hRpc != NULL, "LoadLibrary(rpcrt4.dll)");
    if (!hCfg || !hSet || !hRpc) return 1;

    /* 1. Exact i386 stack-pop byte counts for all 4 fixed exports + SetupScanFileQueueW guard */
    check_pops(hCfg, "cfgmgr32", "CM_Export_Pnp_StateW", 28);
    check_pops(hSet, "setupapi", "pSetupDiCrimsonLogDeviceInstall", 28);
    check_pops(hSet, "setupapi", "pSetupGetUniqueServiceName", 16);
    check_pops(hSet, "setupapi", "pSetupScanFileQueue", 36);
    check_pops(hSet, "setupapi", "SetupScanFileQueueW", 24);

    /* Guard: SDK/MIDL rpcrt4!NdrFullPointer* keep their true @12/@16/@16 ABI */
    check_pops(hRpc, "rpcrt4", "NdrFullPointerInsertRefId", 12);
    check_pops(hRpc, "rpcrt4", "NdrFullPointerQueryPointer", 16);
    check_pops(hRpc, "rpcrt4", "NdrFullPointerQueryRefId", 16);

    void *bad_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad_page != NULL, "VirtualAlloc PAGE_NOACCESS");

    /* 2. Typed calls verifying Win11 arg counts, behavior, and fault safety */
    {
        typedef DWORD (WINAPI *pfn_cm_export)(const WCHAR *, ULONG, void *, void *, void *, void *, void *);
        pfn_cm_export fn = (pfn_cm_export)(void *)GetProcAddress(hCfg, "CM_Export_Pnp_StateW");
        if (fn) {
            CHECK(fn(NULL, 0, NULL, NULL, NULL, NULL, NULL) == 3u /* CR_INVALID_POINTER */,
                  "CM_Export_Pnp_StateW(NULL) should return CR_INVALID_POINTER");
            if (bad_page) {
                CHECK(fn((const WCHAR *)bad_page, 0, bad_page, bad_page, bad_page, bad_page, bad_page) == 3u,
                      "CM_Export_Pnp_StateW(bad_page) should return CR_INVALID_POINTER without faulting");
            }
            CHECK(fn(L"C:\\pnp_state.bin", 0, NULL, NULL, NULL, NULL, NULL) == 52u /* CR_CALL_NOT_IMPLEMENTED */,
                  "CM_Export_Pnp_StateW(valid) should return CR_CALL_NOT_IMPLEMENTED");
        }
    }

    {
        typedef DWORD (WINAPI *pfn_crimson)(void *, void *, DWORD, DWORD, void *, void *, void *);
        pfn_crimson fn = (pfn_crimson)(void *)GetProcAddress(hSet, "pSetupDiCrimsonLogDeviceInstall");
        if (fn) {
            CHECK(fn(NULL, NULL, 0, 0, NULL, NULL, NULL) == 0u,
                  "pSetupDiCrimsonLogDeviceInstall(zeros) != 0");
            if (bad_page) {
                CHECK(fn(bad_page, bad_page, 1u, 2u, bad_page, bad_page, bad_page) == 0u,
                      "pSetupDiCrimsonLogDeviceInstall(bad_page) != 0");
            }
        }
    }

    {
        typedef BOOL (WINAPI *pfn_uniq_svc)(const WCHAR *, WCHAR *, DWORD, void *);
        pfn_uniq_svc fn = (pfn_uniq_svc)(void *)GetProcAddress(hSet, "pSetupGetUniqueServiceName");
        if (fn) {
            WCHAR out[64];
            memset(out, 0, sizeof(out));
            SetLastError(0);
            CHECK(!fn(NULL, out, 64, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "pSetupGetUniqueServiceName(NULL) err=%lu", (unsigned long)GetLastError());
            if (bad_page) {
                SetLastError(0);
                CHECK(!fn((const WCHAR *)bad_page, out, 64, bad_page) && GetLastError() == ERROR_INVALID_PARAMETER,
                      "pSetupGetUniqueServiceName(bad base) err=%lu", (unsigned long)GetLastError());
                SetLastError(0);
                CHECK(!fn(L"MySvc", (WCHAR *)bad_page, 64, bad_page) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
                      "pSetupGetUniqueServiceName(bad out) err=%lu", (unsigned long)GetLastError());
            }
            SetLastError(0);
            CHECK(!fn(L"MySvc", out, 3, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
                  "pSetupGetUniqueServiceName(short buf) err=%lu", (unsigned long)GetLastError());
            SetLastError(999);
            CHECK(fn(L"MySvc", out, 64, (void *)(uintptr_t)0x1234u) && wcscmp(out, L"MySvc") == 0 && GetLastError() == 0,
                  "pSetupGetUniqueServiceName(valid) failed err=%lu", (unsigned long)GetLastError());
        }
    }

    {
        typedef void *(WINAPI *pfn_open_q)(void);
        typedef BOOL  (WINAPI *pfn_close_q)(void *);
        typedef BOOL  (WINAPI *pfn_pscan)(void *, DWORD, HWND, void *, void *, DWORD *, void *, void *, void *);
        typedef BOOL  (WINAPI *pfn_scanw)(void *, DWORD, HWND, void *, void *, DWORD *);
        pfn_open_q  fn_open  = (pfn_open_q)(void *)GetProcAddress(hSet, "SetupOpenFileQueue");
        pfn_close_q fn_close = (pfn_close_q)(void *)GetProcAddress(hSet, "SetupCloseFileQueue");
        pfn_pscan   fn_pscan = (pfn_pscan)(void *)GetProcAddress(hSet, "pSetupScanFileQueue");
        pfn_scanw   fn_scanw = (pfn_scanw)(void *)GetProcAddress(hSet, "SetupScanFileQueueW");
        CHECK(fn_open && fn_close && fn_pscan && fn_scanw, "Setup*FileQueue exports missing");
        if (fn_open && fn_close && fn_pscan && fn_scanw) {
            void *q = fn_open();
            CHECK(q != NULL && q != INVALID_HANDLE_VALUE, "SetupOpenFileQueue failed");
            if (q && q != INVALID_HANDLE_VALUE) {
                DWORD res = 0xDEADBEEFu;
                SetLastError(0);
                CHECK(!fn_pscan(q, 0x1u, NULL, NULL, NULL, NULL, bad_page, bad_page, bad_page) &&
                      GetLastError() == ERROR_INVALID_PARAMETER,
                      "pSetupScanFileQueue(NULL result) err=%lu", (unsigned long)GetLastError());
                CHECK(fn_pscan(q, 0x1u /* SPQ_SCAN_FILE_PRESENCE */, NULL, NULL, NULL, &res,
                               bad_page, bad_page, bad_page) && res == 1u,
                      "pSetupScanFileQueue(empty queue) failed res=%lu err=%lu",
                      (unsigned long)res, (unsigned long)GetLastError());
                res = 0xDEADBEEFu;
                CHECK(fn_scanw(q, 0x1u, NULL, NULL, NULL, &res) && res == 1u,
                      "SetupScanFileQueueW(empty queue) failed res=%lu", (unsigned long)res);
                fn_close(q);
            }
        }
    }

    if (bad_page) VirtualFree(bad_page, 0, MEM_RELEASE);

    if (!g_fails) printf("TEST_P3_STACK_BYTES_W7_1440 OK\n");
    return g_fails != 0;
}
