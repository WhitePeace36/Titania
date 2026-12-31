/*
 * Focused dual-arch regression tests for Option A stale tt_peek_fault_vm /
 * tt_peek_fault_addr clearing & cross-page unaligned AV / x64 #GP {0, ~0} parity:
 *   1. Stale PAGE_GUARD & x64 stale #GP followed by NULL / wrap (void*)-4 on:
 *      - GetThreadDescription (tt_poke_copy -> tt_mem_writable)
 *      - GetClipboardFormatNameW (tt_guest_write -> tt_poke_copy -> tt_mem_writable)
 *      - GetProcessInformation(ProcessAppMemoryInfo) (tt_poke_copy -> tt_mem_writable)
 *      - mciSendStringW((LPCWSTR)-1) (peek_cstr_impl -> tt_set_probe_fault)
 *      - NtQuerySystemTime(NULL / -4) (tt_probe_write_range -> tt_set_probe_fault)
 *   2. Cross-page unaligned AV, PAGE_GUARD & x64 #GP {0, ~0} parity on:
 *      - InitOnceBeginInitialize / InitOnceComplete / InitOnceExecuteOnce
 *      - GetProcessAffinityMask
 *      - GetProcessDEPPolicy
 *      - GetProcessInformation(ProcessAppMemoryInfo)
 *      - GetCurrentProcessorNumberEx
 *      - RtlReadThreadProfilingData / RtlSetCurrentEnvironment
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static jmp_buf g_veh_jmp;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static volatile DWORD g_veh_nparams = 0;
static volatile ULONG_PTR g_veh_info[2] = { 0, 0 };

static LONG CALLBACK catch_veh(EXCEPTION_POINTERS *ep)
{
    if (InterlockedCompareExchange(&g_veh_armed, 0, 1) == 1) {
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        g_veh_nparams = ep->ExceptionRecord->NumberParameters;
        g_veh_info[0] = g_veh_nparams > 0 ? ep->ExceptionRecord->ExceptionInformation[0] : 0;
        g_veh_info[1] = g_veh_nparams > 1 ? ep->ExceptionRecord->ExceptionInformation[1] : 0;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define EXPECT_FAULT(label, want_code, want_rw, want_addr, expr) do { \
    g_veh_code = 0; g_veh_nparams = 0; g_veh_info[0] = 0xDEAD; g_veh_info[1] = 0xDEAD; \
    InterlockedExchange(&g_veh_armed, 1); \
    if (setjmp(g_veh_jmp) == 0) { \
        (void)(expr); \
        InterlockedExchange(&g_veh_armed, 0); \
        CHECK(0, "%s: expected exception %#lx, did not fault", (label), (unsigned long)(want_code)); \
    } else { \
        CHECK(g_veh_code == (DWORD)(want_code), \
              "%s: code=%#lx want=%#lx (rw=%llu addr=%#llx)", \
              (label), (unsigned long)g_veh_code, (unsigned long)(want_code), \
              (unsigned long long)g_veh_info[0], (unsigned long long)g_veh_info[1]); \
        CHECK(g_veh_nparams >= 2, "%s: nparams=%lu", (label), (unsigned long)g_veh_nparams); \
        CHECK(g_veh_info[0] == (ULONG_PTR)(want_rw), \
              "%s: info[0]=%llu want=%llu (addr=%#llx)", \
              (label), (unsigned long long)g_veh_info[0], (unsigned long long)(want_rw), \
              (unsigned long long)g_veh_info[1]); \
        CHECK(g_veh_info[1] == (ULONG_PTR)(want_addr), \
              "%s: info[1]=%#llx want=%#llx", \
              (label), (unsigned long long)g_veh_info[1], (unsigned long long)(want_addr)); \
    } \
} while (0)

static BYTE *g_guard_page = NULL;
static BYTE *g_pair = NULL; /* 2 contiguous pages: page 0 RW, page 1 changeable */

static void prime_stale_guard(void)
{
    DWORD oldp = 0;
    BOOL ok = VirtualProtect(g_guard_page, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
    CHECK(ok, "VirtualProtect prime_stale_guard: %lu", GetLastError());
    /* IsBadReadPtr consumes PAGE_GUARD via tt_mem_readable -> leaves tt_peek_fault_vm=1, addr=g_guard_page */
    CHECK(IsBadReadPtr(g_guard_page, 1) != 0, "IsBadReadPtr on PAGE_GUARD should return TRUE");
}

static void prime_stale_gp(void)
{
#ifdef _WIN64
    /* Non-canonical address via tt_mem_readable -> hardware #GP -> leaves tt_peek_fault_vm=-1, addr=~0 */
    CHECK(IsBadReadPtr((const void *)(uintptr_t)0x0000800000000000ULL, 1) != 0,
          "IsBadReadPtr on non-canonical should return TRUE");
#endif
}

static void set_page2(DWORD prot)
{
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_pair + 4096, 4096, prot, &oldp), "VirtualProtect page2 prot=%#lx", (unsigned long)prot);
}

static BOOL CALLBACK dummy_init_fn(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    (void)once; (void)param;
    if (ctx) *ctx = (PVOID)(uintptr_t)0x12340;
    return TRUE;
}

typedef HRESULT (WINAPI *pfn_GetThreadDescription)(HANDLE, PWSTR *);
typedef BOOL (WINAPI *pfn_GetProcessDEPPolicy)(HANDLE, LPDWORD, PBOOL);
typedef BOOL (WINAPI *pfn_GetProcessInformation)(HANDLE, INT, LPVOID, DWORD);
typedef VOID (WINAPI *pfn_GetCurrentProcessorNumberEx)(PPROCESSOR_NUMBER);
typedef DWORD (WINAPI *pfn_mciSendStringW)(LPCWSTR, LPWSTR, UINT, HWND);
typedef UINT (WINAPI *pfn_RegisterClipboardFormatW)(LPCWSTR);
typedef int (WINAPI *pfn_GetClipboardFormatNameW)(UINT, LPWSTR, int);
typedef LONG (WINAPI *pfn_NtQuerySystemTime)(PLARGE_INTEGER);
typedef LONG (WINAPI *pfn_RtlReadThreadProfilingData)(HANDLE, ULONG, void *);
typedef LONG (WINAPI *pfn_RtlCreateEnvironment)(BOOLEAN, PWSTR *);
typedef LONG (WINAPI *pfn_RtlDestroyEnvironment)(PWSTR);
typedef LONG (WINAPI *pfn_RtlSetCurrentEnvironment)(PWSTR, PWSTR *);

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, catch_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    g_guard_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_guard_page != NULL && g_pair != NULL, "VirtualAlloc");
    if (!g_guard_page || !g_pair) return 1;

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE u32 = LoadLibraryA("user32.dll");
    HMODULE winmm = LoadLibraryA("winmm.dll");

    pfn_GetThreadDescription pGetThreadDesc = (pfn_GetThreadDescription)(void *)GetProcAddress(k32, "GetThreadDescription");
    pfn_GetProcessDEPPolicy pGetDEP = (pfn_GetProcessDEPPolicy)(void *)GetProcAddress(k32, "GetProcessDEPPolicy");
    pfn_GetProcessInformation pGetProcInfo = (pfn_GetProcessInformation)(void *)GetProcAddress(k32, "GetProcessInformation");
    pfn_GetCurrentProcessorNumberEx pGetProcNumEx = (pfn_GetCurrentProcessorNumberEx)(void *)GetProcAddress(k32, "GetCurrentProcessorNumberEx");
    pfn_NtQuerySystemTime pNtQuerySystemTime = (pfn_NtQuerySystemTime)(void *)GetProcAddress(ntdll, "NtQuerySystemTime");
    pfn_RtlReadThreadProfilingData pRtlReadProf = (pfn_RtlReadThreadProfilingData)(void *)GetProcAddress(ntdll, "RtlReadThreadProfilingData");
    pfn_RtlCreateEnvironment pRtlCreateEnv = (pfn_RtlCreateEnvironment)(void *)GetProcAddress(ntdll, "RtlCreateEnvironment");
    pfn_RtlDestroyEnvironment pRtlDestroyEnv = (pfn_RtlDestroyEnvironment)(void *)GetProcAddress(ntdll, "RtlDestroyEnvironment");
    pfn_RtlSetCurrentEnvironment pRtlSetEnv = (pfn_RtlSetCurrentEnvironment)(void *)GetProcAddress(ntdll, "RtlSetCurrentEnvironment");
    pfn_RegisterClipboardFormatW pRegClip = u32 ? (pfn_RegisterClipboardFormatW)(void *)GetProcAddress(u32, "RegisterClipboardFormatW") : NULL;
    pfn_GetClipboardFormatNameW pGetClipName = u32 ? (pfn_GetClipboardFormatNameW)(void *)GetProcAddress(u32, "GetClipboardFormatNameW") : NULL;
    pfn_mciSendStringW pMciSendW = winmm ? (pfn_mciSendStringW)(void *)GetProcAddress(winmm, "mciSendStringW") : NULL;

    const ULONG_PTR wrap_m4 = (ULONG_PTR)(uintptr_t)-4;
    const ULONG_PTR wrap_m1 = (ULONG_PTR)(uintptr_t)-1;
    const ULONG_PTR page2 = (ULONG_PTR)(g_pair + 4096);
#ifdef _WIN64
    const ULONG_PTR noncanon = (ULONG_PTR)0x0000800000000000ULL;
    const ULONG_PTR all_ones = ~(ULONG_PTR)0;
#endif

    /* ---- 1. Stale PAGE_GUARD / #GP on GetThreadDescription (wrap -4 & NULL) ---- */
    if (pGetThreadDesc) {
        prime_stale_guard();
        EXPECT_FAULT("GetThreadDescription wrap-4 after guard", STATUS_ACCESS_VIOLATION, 1, wrap_m4,
                     pGetThreadDesc(GetCurrentThread(), (PWSTR *)wrap_m4));
        prime_stale_guard();
        EXPECT_FAULT("GetThreadDescription NULL after guard", STATUS_ACCESS_VIOLATION, 1, 0,
                     pGetThreadDesc(GetCurrentThread(), NULL));
#ifdef _WIN64
        prime_stale_gp();
        EXPECT_FAULT("GetThreadDescription wrap-4 after #GP", STATUS_ACCESS_VIOLATION, 1, wrap_m4,
                     pGetThreadDesc(GetCurrentThread(), (PWSTR *)wrap_m4));
#endif
    }

    /* ---- 2. Stale PAGE_GUARD / #GP on tt_guest_write (GetClipboardFormatNameW wrap -4) ---- */
    if (pRegClip && pGetClipName) {
        UINT fmt = pRegClip(L"SibFaultVm1440Fmt");
        CHECK(fmt != 0, "RegisterClipboardFormatW");
        if (fmt) {
            prime_stale_guard();
            EXPECT_FAULT("GetClipboardFormatNameW wrap-4 after guard", STATUS_ACCESS_VIOLATION, 1, wrap_m4,
                         pGetClipName(fmt, (LPWSTR)wrap_m4, 64));
#ifdef _WIN64
            prime_stale_gp();
            EXPECT_FAULT("GetClipboardFormatNameW wrap-4 after #GP", STATUS_ACCESS_VIOLATION, 1, wrap_m4,
                         pGetClipName(fmt, (LPWSTR)wrap_m4, 64));
#endif
        }
    }

    /* ---- 3. Stale PAGE_GUARD / #GP + cross-page on GetProcessInformation(ProcessAppMemoryInfo=2) ---- */
    if (pGetProcInfo) {
        prime_stale_guard();
        EXPECT_FAULT("GetProcessInformation NULL after guard", STATUS_ACCESS_VIOLATION, 1, 0,
                     pGetProcInfo(GetCurrentProcess(), 2, NULL, 32));
        prime_stale_guard();
        EXPECT_FAULT("GetProcessInformation wrap-4 after guard", STATUS_ACCESS_VIOLATION, 1, wrap_m4,
                     pGetProcInfo(GetCurrentProcess(), 2, (void *)wrap_m4, 32));
        set_page2(PAGE_READONLY);
        EXPECT_FAULT("GetProcessInformation cross-page RO", STATUS_ACCESS_VIOLATION, 1, page2,
                     pGetProcInfo(GetCurrentProcess(), 2, g_pair + 4096 - 8, 32));
        set_page2(PAGE_READWRITE | PAGE_GUARD);
        EXPECT_FAULT("GetProcessInformation cross-page GUARD", STATUS_GUARD_PAGE_VIOLATION, 1, page2,
                     pGetProcInfo(GetCurrentProcess(), 2, g_pair + 4096 - 8, 32));
#ifdef _WIN64
        prime_stale_gp();
        EXPECT_FAULT("GetProcessInformation wrap-4 after #GP", STATUS_ACCESS_VIOLATION, 1, wrap_m4,
                     pGetProcInfo(GetCurrentProcess(), 2, (void *)wrap_m4, 32));
        EXPECT_FAULT("GetProcessInformation non-canonical #GP", STATUS_ACCESS_VIOLATION, 0, all_ones,
                     pGetProcInfo(GetCurrentProcess(), 2, (void *)noncanon, 32));
#endif
    }

    /* ---- 4. Stale PAGE_GUARD / #GP on mciSendStringW((WCHAR*)-1) (safe_util peek_cstr_impl) ---- */
    if (pMciSendW) {
        prime_stale_guard();
        EXPECT_FAULT("mciSendStringW (WCHAR*)-1 after guard", STATUS_ACCESS_VIOLATION, 0, wrap_m1,
                     pMciSendW((LPCWSTR)wrap_m1, NULL, 0, NULL));
#ifdef _WIN64
        prime_stale_gp();
        EXPECT_FAULT("mciSendStringW (WCHAR*)-1 after #GP", STATUS_ACCESS_VIOLATION, 0, wrap_m1,
                     pMciSendW((LPCWSTR)wrap_m1, NULL, 0, NULL));
        EXPECT_FAULT("mciSendStringW non-canonical #GP", STATUS_ACCESS_VIOLATION, 0, all_ones,
                     pMciSendW((LPCWSTR)noncanon, NULL, 0, NULL));
#endif
    }

    /* ---- 5. Stale PAGE_GUARD cleared by tt_probe_write_range on NT syscall NULL / wrap ---- */
    if (pNtQuerySystemTime) {
        prime_stale_guard();
        LONG st = pNtQuerySystemTime(NULL);
        CHECK(st == (LONG)0xC0000005u, "NtQuerySystemTime(NULL) after guard: %#lx want 0xC0000005", (unsigned long)st);
        prime_stale_guard();
        st = pNtQuerySystemTime((PLARGE_INTEGER)wrap_m4);
        CHECK(st == (LONG)0xC0000005u, "NtQuerySystemTime(-4) after guard: %#lx want 0xC0000005", (unsigned long)st);
    }

    /* ---- 6. InitOnce* cross-page unaligned AV, PAGE_GUARD & x64 #GP ---- */
    {
        INIT_ONCE io = INIT_ONCE_STATIC_INIT;
        void *ctx = NULL;
        BOOL pend = FALSE;

        set_page2(PAGE_READONLY);
        EXPECT_FAULT("InitOnceBeginInitialize pending cross-page RO", STATUS_ACCESS_VIOLATION, 1, page2,
                     InitOnceBeginInitialize(&io, 0, (BOOL *)(g_pair + 4096 - 2), &ctx));
        CHECK(io.Ptr == NULL, "InitOnceBeginInitialize pending RO must not mutate io");

        set_page2(PAGE_READWRITE | PAGE_GUARD);
        EXPECT_FAULT("InitOnceBeginInitialize pending cross-page GUARD", STATUS_GUARD_PAGE_VIOLATION, 1, page2,
                     InitOnceBeginInitialize(&io, 0, (BOOL *)(g_pair + 4096 - 2), &ctx));

        prime_stale_guard();
        EXPECT_FAULT("InitOnceBeginInitialize pending NULL after guard", STATUS_ACCESS_VIOLATION, 1, 0,
                     InitOnceBeginInitialize(&io, 0, NULL, &ctx));

        set_page2(PAGE_NOACCESS);
        EXPECT_FAULT("InitOnceBeginInitialize once cross-page NOACCESS", STATUS_ACCESS_VIOLATION, 0, page2,
                     InitOnceBeginInitialize((PINIT_ONCE)(g_pair + 4096 - 2), 0, &pend, &ctx));

        set_page2(PAGE_READWRITE);
        memset(g_pair + 4096 - 2, 0, sizeof(INIT_ONCE));
        set_page2(PAGE_READONLY);
        EXPECT_FAULT("InitOnceBeginInitialize once cross-page RO (CAS)", STATUS_ACCESS_VIOLATION, 1, page2,
                     InitOnceBeginInitialize((PINIT_ONCE)(g_pair + 4096 - 2), 0, &pend, &ctx));

        set_page2(PAGE_NOACCESS);
        EXPECT_FAULT("InitOnceComplete once cross-page NOACCESS", STATUS_ACCESS_VIOLATION, 0, page2,
                     InitOnceComplete((PINIT_ONCE)(g_pair + 4096 - 2), 0, NULL));

        EXPECT_FAULT("InitOnceExecuteOnce once cross-page NOACCESS", STATUS_ACCESS_VIOLATION, 0, page2,
                     InitOnceExecuteOnce((PINIT_ONCE)(g_pair + 4096 - 2), dummy_init_fn, NULL, NULL));

        /* Complete io validly, then test done fast-path ctx cross-page RO & x64 #GP */
        io.Ptr = NULL;
        CHECK(InitOnceExecuteOnce(&io, dummy_init_fn, NULL, &ctx) && ctx == (void *)(uintptr_t)0x12340,
              "InitOnceExecuteOnce normal");
        set_page2(PAGE_READONLY);
        EXPECT_FAULT("InitOnceExecuteOnce done ctx cross-page RO", STATUS_ACCESS_VIOLATION, 1, page2,
                     InitOnceExecuteOnce(&io, dummy_init_fn, NULL, (void **)(g_pair + 4096 - 2)));
#ifdef _WIN64
        {
            INIT_ONCE io2 = INIT_ONCE_STATIC_INIT;
            EXPECT_FAULT("InitOnceBeginInitialize pending non-canonical #GP", STATUS_ACCESS_VIOLATION, 0, all_ones,
                         InitOnceBeginInitialize(&io2, 0, (BOOL *)noncanon, &ctx));
            EXPECT_FAULT("InitOnceBeginInitialize once non-canonical #GP", STATUS_ACCESS_VIOLATION, 0, all_ones,
                         InitOnceBeginInitialize((PINIT_ONCE)noncanon, 0, &pend, &ctx));
            EXPECT_FAULT("InitOnceComplete once non-canonical #GP", STATUS_ACCESS_VIOLATION, 0, all_ones,
                         InitOnceComplete((PINIT_ONCE)noncanon, 0, NULL));
            EXPECT_FAULT("InitOnceExecuteOnce done ctx non-canonical #GP", STATUS_ACCESS_VIOLATION, 0, all_ones,
                         InitOnceExecuteOnce(&io, dummy_init_fn, NULL, (void **)noncanon));
        }
#endif
    }

    /* ---- 7. GetProcessAffinityMask cross-page AV, PAGE_GUARD & x64 #GP ---- */
    {
        DWORD_PTR pm = 0, sm = 0;
        set_page2(PAGE_READONLY);
        EXPECT_FAULT("GetProcessAffinityMask pm cross-page RO", STATUS_ACCESS_VIOLATION, 1, page2,
                     GetProcessAffinityMask(GetCurrentProcess(), (PDWORD_PTR)(g_pair + 4096 - 2), &sm));
        set_page2(PAGE_NOACCESS);
        EXPECT_FAULT("GetProcessAffinityMask sm cross-page NOACCESS", STATUS_ACCESS_VIOLATION, 1, page2,
                     GetProcessAffinityMask(GetCurrentProcess(), &pm, (PDWORD_PTR)(g_pair + 4096 - 2)));
        set_page2(PAGE_READWRITE | PAGE_GUARD);
        EXPECT_FAULT("GetProcessAffinityMask pm cross-page GUARD", STATUS_GUARD_PAGE_VIOLATION, 1, page2,
                     GetProcessAffinityMask(GetCurrentProcess(), (PDWORD_PTR)(g_pair + 4096 - 2), &sm));
        prime_stale_guard();
        EXPECT_FAULT("GetProcessAffinityMask pm wrap-4 after guard", STATUS_ACCESS_VIOLATION, 1, wrap_m4,
                     GetProcessAffinityMask(GetCurrentProcess(), (PDWORD_PTR)wrap_m4, &sm));
#ifdef _WIN64
        EXPECT_FAULT("GetProcessAffinityMask pm non-canonical #GP", STATUS_ACCESS_VIOLATION, 0, all_ones,
                     GetProcessAffinityMask(GetCurrentProcess(), (PDWORD_PTR)noncanon, &sm));
        EXPECT_FAULT("GetProcessAffinityMask sm non-canonical #GP", STATUS_ACCESS_VIOLATION, 0, all_ones,
                     GetProcessAffinityMask(GetCurrentProcess(), &pm, (PDWORD_PTR)noncanon));
#endif
    }

    /* ---- 8. GetProcessDEPPolicy cross-page AV, PAGE_GUARD, stale guard & x64 #GP ---- */
    if (pGetDEP) {
        DWORD flags = 0;
        BOOL perm = FALSE;
        set_page2(PAGE_READONLY);
        EXPECT_FAULT("GetProcessDEPPolicy flags cross-page RO", STATUS_ACCESS_VIOLATION, 1, page2,
                     pGetDEP(GetCurrentProcess(), (LPDWORD)(g_pair + 4096 - 2), &perm));
        set_page2(PAGE_READWRITE | PAGE_GUARD);
        EXPECT_FAULT("GetProcessDEPPolicy perm cross-page GUARD", STATUS_GUARD_PAGE_VIOLATION, 1, page2,
                     pGetDEP(GetCurrentProcess(), &flags, (PBOOL)(g_pair + 4096 - 2)));
        prime_stale_guard();
        EXPECT_FAULT("GetProcessDEPPolicy flags NULL after guard", STATUS_ACCESS_VIOLATION, 1, 0,
                     pGetDEP(GetCurrentProcess(), NULL, &perm));
#ifdef _WIN64
        EXPECT_FAULT("GetProcessDEPPolicy flags non-canonical #GP", STATUS_ACCESS_VIOLATION, 0, all_ones,
                     pGetDEP(GetCurrentProcess(), (LPDWORD)noncanon, &perm));
#endif
    }

    /* ---- 9. GetCurrentProcessorNumberEx cross-page RO & x64 #GP / stale guard ---- */
    if (pGetProcNumEx) {
        set_page2(PAGE_READONLY);
        EXPECT_FAULT("GetCurrentProcessorNumberEx cross-page RO", STATUS_ACCESS_VIOLATION, 1, page2,
                     pGetProcNumEx((PPROCESSOR_NUMBER)(g_pair + 4096 - 2)));
#ifdef _WIN64
        prime_stale_guard();
        EXPECT_FAULT("GetCurrentProcessorNumberEx NULL after guard", STATUS_ACCESS_VIOLATION, 1, 0,
                     pGetProcNumEx(NULL));
        EXPECT_FAULT("GetCurrentProcessorNumberEx non-canonical #GP", STATUS_ACCESS_VIOLATION, 0, all_ones,
                     pGetProcNumEx((PPROCESSOR_NUMBER)noncanon));
#endif
    }

    /* ---- 10. RtlReadThreadProfilingData & RtlSetCurrentEnvironment cross-page & #GP ---- */
    if (pRtlReadProf) {
        set_page2(PAGE_NOACCESS);
        EXPECT_FAULT("RtlReadThreadProfilingData cross-page NOACCESS", STATUS_ACCESS_VIOLATION, 0, page2,
                     pRtlReadProf(NULL, 0, g_pair + 4096 - 2));
#ifdef _WIN64
        EXPECT_FAULT("RtlReadThreadProfilingData non-canonical #GP", STATUS_ACCESS_VIOLATION, 0, all_ones,
                     pRtlReadProf(NULL, 0, (void *)noncanon));
#endif
    }
    if (pRtlCreateEnv && pRtlDestroyEnv && pRtlSetEnv) {
        PWSTR env_copy = NULL, orig_env = NULL;
        if (pRtlCreateEnv(TRUE, &env_copy) == 0 && env_copy) {
            /* Swap in env_copy and capture orig_env cleanly first */
            CHECK(pRtlSetEnv(env_copy, &orig_env) == 0, "RtlSetCurrentEnvironment save orig");
            PWSTR env_tmp = NULL;
            if (pRtlCreateEnv(TRUE, &env_tmp) == 0 && env_tmp) {
                set_page2(PAGE_READONLY);
                EXPECT_FAULT("RtlSetCurrentEnvironment old cross-page RO", STATUS_ACCESS_VIOLATION, 1, page2,
                             pRtlSetEnv(env_tmp, (PWSTR *)(g_pair + 4096 - 2)));
                /* env_tmp is now current; restore orig_env and destroy copies */
                PWSTR cur = NULL;
                CHECK(pRtlSetEnv(orig_env, &cur) == 0, "RtlSetCurrentEnvironment restore orig");
                if (cur) pRtlDestroyEnv(cur);
                pRtlDestroyEnv(env_copy);
            } else {
                pRtlSetEnv(orig_env, NULL);
                pRtlDestroyEnv(env_copy);
            }
        }
    }

    set_page2(PAGE_READWRITE);
    VirtualFree(g_pair, 0, MEM_RELEASE);
    VirtualFree(g_guard_page, 0, MEM_RELEASE);
    RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        fprintf(stderr, "TEST_SIB_FAULTVM_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_FAULTVM_1440 OK\n");
    return 0;
}
