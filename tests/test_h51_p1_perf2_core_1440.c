/* Regression test for Bug Hunt 51 Core Perf & Header Unification wave
 * (H51-PRF-02, H51-PRF-06, H51-UNI-06/08/09, H48-UNI-04). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

typedef LONG NTSTATUS;
#define STATUS_SUCCESS_              ((NTSTATUS)0x00000000)
#define STATUS_GUARD_PAGE_VIOLATION_ ((NTSTATUS)0x80000001)
#define STATUS_ACCESS_VIOLATION_     ((NTSTATUS)0xC0000005)
#define STATUS_INVALID_HANDLE_       ((NTSTATUS)0xC0000008)

typedef NTSTATUS (WINAPI *fn_RtlGetLastNtStatus)(void);
typedef NTSTATUS (WINAPI *fn_RtlQueryHeapInformation)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (WINAPI *fn_RtlUTF8ToUnicodeN)(WCHAR *, ULONG, ULONG *, const char *, ULONG);
typedef NTSTATUS (WINAPI *fn_NtQueryPerformanceCounter)(LARGE_INTEGER *, LARGE_INTEGER *);
typedef signed char (WINAPI *fn_RtlQueryProcessPlaceholderCompatibilityMode)(void);
typedef BOOL (WINAPI *fn_IsApiSetImplemented)(const char *);
typedef BOOL (WINAPI *fn_Wow64DisableWow64FsRedirection)(PVOID *);
typedef BOOL (WINAPI *fn_Wow64RevertWow64FsRedirection)(PVOID);
typedef BOOL (WINAPI *fn_WaitOnAddress)(volatile VOID *, PVOID, SIZE_T, DWORD);
typedef void (WINAPI *fn_WakeByAddressSingle)(PVOID);

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm_reg_t;

static __attribute__((noinline)) uintptr_t call_check_xmm(void *fn, uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3, const char *tag)
{
    xmm_reg_t want[10], got[10], saved[10];
    for (int i = 0; i < 10; i++) {
        want[i].lo = 0x1122334455667700ull ^ ((uint64_t)(i + 6) << 40) ^ ((uint64_t)(i + 6) * 0x0101010101010101ull);
        want[i].hi = 0xAABBCCDDEEFF0011ull ^ ((uint64_t)(i + 6) << 48) ^ ((uint64_t)(i + 6) * 0x020305070B0D1113ull);
    }
    uintptr_t ret = 0;
    __asm__ __volatile__(
        "movdqu %%xmm6,    0(%[sv])\n\t"
        "movdqu %%xmm7,   16(%[sv])\n\t"
        "movdqu %%xmm8,   32(%[sv])\n\t"
        "movdqu %%xmm9,   48(%[sv])\n\t"
        "movdqu %%xmm10,  64(%[sv])\n\t"
        "movdqu %%xmm11,  80(%[sv])\n\t"
        "movdqu %%xmm12,  96(%[sv])\n\t"
        "movdqu %%xmm13, 112(%[sv])\n\t"
        "movdqu %%xmm14, 128(%[sv])\n\t"
        "movdqu %%xmm15, 144(%[sv])\n\t"
        "movdqu   0(%[wn]), %%xmm6\n\t"
        "movdqu  16(%[wn]), %%xmm7\n\t"
        "movdqu  32(%[wn]), %%xmm8\n\t"
        "movdqu  48(%[wn]), %%xmm9\n\t"
        "movdqu  64(%[wn]), %%xmm10\n\t"
        "movdqu  80(%[wn]), %%xmm11\n\t"
        "movdqu  96(%[wn]), %%xmm12\n\t"
        "movdqu 112(%[wn]), %%xmm13\n\t"
        "movdqu 128(%[wn]), %%xmm14\n\t"
        "movdqu 144(%[wn]), %%xmm15\n\t"
        "movq %[fn], %%rax\n\t"
        "movq %[a0], %%rcx\n\t"
        "movq %[a1], %%rdx\n\t"
        "movq %[a2], %%r8\n\t"
        "movq %[a3], %%r9\n\t"
        "subq $32, %%rsp\n\t"
        "call *%%rax\n\t"
        "addq $32, %%rsp\n\t"
        "movq %%rax, %[ret]\n\t"
        "movdqu %%xmm6,    0(%[gt])\n\t"
        "movdqu %%xmm7,   16(%[gt])\n\t"
        "movdqu %%xmm8,   32(%[gt])\n\t"
        "movdqu %%xmm9,   48(%[gt])\n\t"
        "movdqu %%xmm10,  64(%[gt])\n\t"
        "movdqu %%xmm11,  80(%[gt])\n\t"
        "movdqu %%xmm12,  96(%[gt])\n\t"
        "movdqu %%xmm13, 112(%[gt])\n\t"
        "movdqu %%xmm14, 128(%[gt])\n\t"
        "movdqu %%xmm15, 144(%[gt])\n\t"
        "movdqu   0(%[sv]), %%xmm6\n\t"
        "movdqu  16(%[sv]), %%xmm7\n\t"
        "movdqu  32(%[sv]), %%xmm8\n\t"
        "movdqu  48(%[sv]), %%xmm9\n\t"
        "movdqu  64(%[sv]), %%xmm10\n\t"
        "movdqu  80(%[sv]), %%xmm11\n\t"
        "movdqu  96(%[sv]), %%xmm12\n\t"
        "movdqu 112(%[sv]), %%xmm13\n\t"
        "movdqu 128(%[sv]), %%xmm14\n\t"
        "movdqu 144(%[sv]), %%xmm15\n\t"
        : [ret] "=m"(ret)
        : [sv] "r"(saved), [wn] "r"(want), [gt] "r"(got),
          [fn] "m"(fn), [a0] "m"(a0), [a1] "m"(a1), [a2] "m"(a2), [a3] "m"(a3)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory");
    int mismatch = 0;
    for (int i = 0; i < 10; i++) {
        if (got[i].lo != want[i].lo || got[i].hi != want[i].hi) {
            mismatch = i + 6;
            break;
        }
    }
    CHECK(mismatch == 0, "%s clobbered xmm%d", tag, mismatch);
    return ret;
}
#endif

static volatile LONG g_futex_word = 0;
static volatile LONG g_worker_seen = 0;
static fn_WakeByAddressSingle pWakeByAddressSingle = NULL;

static DWORD WINAPI wake_worker(LPVOID arg)
{
    HANDLE ev = (HANDLE)arg;
    CHECK(GetCurrentThreadId() != 0, "worker thread has valid TID");
    Sleep(10);
    InterlockedExchange(&g_futex_word, 1);
    if (pWakeByAddressSingle) pWakeByAddressSingle((PVOID)&g_futex_word);
    if (ev) SetEvent(ev);
    InterlockedExchange(&g_worker_seen, 1);
    return 42;
}

static void test_winapi_core_helpers(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(k32 != NULL && ntdll != NULL, "core modules loaded");

    /* 1. tt_builtin_lookup: ASCII fast path, uppercase, .dll slow path, cache hit, miss */
    FARPROC p1 = GetProcAddress(k32, "GetCurrentThreadId");
    FARPROC p2 = GetProcAddress(k32, "GetCurrentThreadId");
    FARPROC p3 = GetProcAddress(k32, "NonExistentExport_H51_1440");
    FARPROC p4 = GetProcAddress(ntdll, "NtClose");
    CHECK(p1 != NULL && p1 == p2, "GetProcAddress fast-path repeat hit matches");
    CHECK(p3 == NULL, "GetProcAddress miss returns NULL");
    CHECK(p4 != NULL, "GetProcAddress ntdll!NtClose non-NULL");

    /* 2. tt_heap_alloc & tt_heap_free via HeapAlloc/HeapFree & LocalAlloc/LocalFree */
    HANDLE heap = GetProcessHeap();
    void *sm = HeapAlloc(heap, HEAP_ZERO_MEMORY, 48);
    void *lg = HeapAlloc(heap, HEAP_ZERO_MEMORY, 128 * 1024);
    CHECK(sm != NULL && lg != NULL, "HeapAlloc small and large succeeded");
    if (sm) {
        CHECK(((unsigned char *)sm)[0] == 0 && ((unsigned char *)sm)[47] == 0, "small alloc zeroed");
        CHECK(HeapFree(heap, 0, sm), "HeapFree small succeeded");
    }
    if (lg) {
        CHECK(((unsigned char *)lg)[0] == 0 && ((unsigned char *)lg)[128 * 1024 - 1] == 0, "large alloc zeroed");
        CHECK(HeapFree(heap, 0, lg), "HeapFree large succeeded");
    }
    HLOCAL loc = LocalAlloc(LPTR, 96);
    CHECK(loc != NULL, "LocalAlloc succeeded");
    if (loc) CHECK(LocalFree(loc) == NULL, "LocalFree succeeded");

    /* 3. tt_handle_get & tt_object_release (normal, tagged bits |1/|2/|3, pseudo-handle -2) */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW succeeded");
    if (ev) {
        HANDLE tagged = (HANDLE)((uintptr_t)ev | 3u);
        CHECK(SetEvent(tagged), "SetEvent accepts tagged handle");
        CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "tagged SetEvent signaled event");
        CHECK(ResetEvent(ev), "ResetEvent succeeded");
        CHECK(WaitForSingleObject(tagged, 0) == WAIT_TIMEOUT, "ResetEvent cleared event");
        HANDLE dup = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS),
              "DuplicateHandle succeeded");
        if (dup) CHECK(CloseHandle(dup), "CloseHandle(dup) succeeded");
        CHECK(CloseHandle(ev), "CloseHandle(ev) succeeded");
    }

    /* 4. tt_set_last_nt_error + tt_thread_has_teb */
    fn_RtlGetLastNtStatus pRtlGetLastNtStatus = (fn_RtlGetLastNtStatus)GetProcAddress(ntdll, "RtlGetLastNtStatus");
    CHECK(pRtlGetLastNtStatus != NULL, "RtlGetLastNtStatus present");
    SetLastError(0);
    BOOL bad_close = CloseHandle((HANDLE)(uintptr_t)0x12345670u);
    CHECK(!bad_close, "CloseHandle(invalid) returns FALSE");
    CHECK(GetLastError() == ERROR_INVALID_HANDLE, "CloseHandle(invalid) sets ERROR_INVALID_HANDLE (got %lu)", (unsigned long)GetLastError());

    /* 5. tt_safe_strnlen via IsApiSetImplemented (valid + unmapped/noaccess fault safety) */
    fn_IsApiSetImplemented pIsApiSet = (fn_IsApiSetImplemented)GetProcAddress(k32, "IsApiSetImplemented");
    if (pIsApiSet) {
        CHECK(pIsApiSet("api-ms-win-core-synch-l1-2-0"), "IsApiSetImplemented valid contract");
        CHECK(!pIsApiSet("not-an-apiset"), "IsApiSetImplemented invalid contract");
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        if (noacc) {
            CHECK(!pIsApiSet((const char *)noacc), "IsApiSetImplemented PAGE_NOACCESS returns FALSE safely");
            VirtualFree(noacc, 0, MEM_RELEASE);
        }
    }

    /* 6. tt_current_peb (live PEB read) */
    fn_RtlQueryProcessPlaceholderCompatibilityMode pPlaceholder =
        (fn_RtlQueryProcessPlaceholderCompatibilityMode)GetProcAddress(ntdll, "RtlQueryProcessPlaceholderCompatibilityMode");
    if (pPlaceholder) {
        signed char mode = pPlaceholder();
        CHECK(mode >= -1 && mode <= 2, "RtlQueryProcessPlaceholderCompatibilityMode sane (%d)", (int)mode);
    }

    /* 7. tt_privilege_enabled via DuplicateHandle with ACCESS_SYSTEM_SECURITY (requires SeSecurityPrivilege) */
    {
        HANDLE ev2 = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (ev2) {
            HANDLE d2 = NULL;
            SetLastError(0);
            BOOL ok = DuplicateHandle(GetCurrentProcess(), ev2, GetCurrentProcess(), &d2, 0x01000000u /* ACCESS_SYSTEM_SECURITY */, FALSE, 0);
            if (ok && d2) CloseHandle(d2);
            else CHECK(GetLastError() == ERROR_PRIVILEGE_NOT_HELD || GetLastError() == ERROR_ACCESS_DENIED,
                       "DuplicateHandle(ACCESS_SYSTEM_SECURITY) failed cleanly (gle=%lu)", (unsigned long)GetLastError());
            CloseHandle(ev2);
        }
    }

    /* 8. tt_futex_wake + tt_ensure_thread via WaitOnAddress / WakeByAddressSingle + worker thread */
    HMODULE kbase = GetModuleHandleA("kernelbase.dll");
    fn_WaitOnAddress pWaitOnAddr = kbase ? (fn_WaitOnAddress)GetProcAddress(kbase, "WaitOnAddress") : NULL;
    pWakeByAddressSingle = kbase ? (fn_WakeByAddressSingle)GetProcAddress(kbase, "WakeByAddressSingle") : NULL;
    HANDLE ev_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_futex_word = 0;
    g_worker_seen = 0;
    HANDLE th = CreateThread(NULL, 0, wake_worker, ev_done, 0, NULL);
    CHECK(th != NULL, "CreateThread succeeded");
    if (th) {
        if (pWaitOnAddr && pWakeByAddressSingle) {
            LONG undes = 0;
            while (g_futex_word == 0) {
                CHECK(pWaitOnAddr(&g_futex_word, &undes, sizeof(LONG), 5000), "WaitOnAddress woke up");
            }
        }
        CHECK(WaitForSingleObject(ev_done, 5000) == WAIT_OBJECT_0, "worker event signaled");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "worker thread exited");
        DWORD code = 0;
        CHECK(GetExitCodeThread(th, &code) && code == 42, "worker exit code == 42 (got %lu)", (unsigned long)code);
        CHECK(g_worker_seen == 1, "worker ran cleanly");
        CloseHandle(th);
    }
    if (ev_done) CloseHandle(ev_done);

#ifdef __x86_64__
    /* 9. Strict XMM6-15 preservation check across all WINAPI helpers on x64 */
    {
        (void)call_check_xmm((void *)GetProcAddress, (uintptr_t)k32, (uintptr_t)"GetTickCount", 0, 0, "GetProcAddress");
        void *tmp = (void *)call_check_xmm((void *)HeapAlloc, (uintptr_t)heap, HEAP_ZERO_MEMORY, 32, 0, "HeapAlloc");
        if (tmp) (void)call_check_xmm((void *)HeapFree, (uintptr_t)heap, 0, (uintptr_t)tmp, 0, "HeapFree");
        HANDLE e3 = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (e3) {
            (void)call_check_xmm((void *)SetEvent, (uintptr_t)e3, 0, 0, 0, "SetEvent");
            (void)call_check_xmm((void *)CloseHandle, (uintptr_t)e3, 0, 0, 0, "CloseHandle");
        }
        (void)call_check_xmm((void *)IsDebuggerPresent, 0, 0, 0, 0, "IsDebuggerPresent");
    }
#endif
}

static void test_probe_write_val_scalars(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    fn_RtlQueryHeapInformation pQhi = (fn_RtlQueryHeapInformation)GetProcAddress(ntdll, "RtlQueryHeapInformation");
    fn_RtlUTF8ToUnicodeN pU8 = (fn_RtlUTF8ToUnicodeN)GetProcAddress(ntdll, "RtlUTF8ToUnicodeN");
    fn_NtQueryPerformanceCounter pNtQpc = (fn_NtQueryPerformanceCounter)GetProcAddress(ntdll, "NtQueryPerformanceCounter");
    fn_Wow64DisableWow64FsRedirection pDis = (fn_Wow64DisableWow64FsRedirection)GetProcAddress(k32, "Wow64DisableWow64FsRedirection");
    fn_Wow64RevertWow64FsRedirection pRev = (fn_Wow64RevertWow64FsRedirection)GetProcAddress(k32, "Wow64RevertWow64FsRedirection");

    /* Allocate 2 adjacent pages: [RW page][RO page] + a separate PAGE_GUARD page */
    uint8_t *pair = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pair != NULL, "VirtualAlloc 2-page pair succeeded");
    if (!pair) return;
    DWORD old_prot = 0;
    CHECK(VirtualProtect(pair + 4096, 4096, PAGE_READONLY, &old_prot), "VirtualProtect second page RO");

    /* 4-byte scalar write via RtlUTF8ToUnicodeN (tt_probe_write_val<DWORD>) */
    if (pU8) {
        WCHAR wbuf[16];
        ULONG written = 0xDEADBEEFu;
        NTSTATUS st = pU8(wbuf, sizeof(wbuf), &written, "hello", 5);
        CHECK(st == STATUS_SUCCESS_ && written == 10u, "RtlUTF8ToUnicodeN valid 4B write (st=0x%lx, n=%lu)", (unsigned long)st, (unsigned long)written);

        /* RO page -> STATUS_ACCESS_VIOLATION */
        st = pU8(wbuf, sizeof(wbuf), (ULONG *)(pair + 4096), "hello", 5);
        CHECK(st == STATUS_ACCESS_VIOLATION_, "RtlUTF8ToUnicodeN RO 4B write -> AV (got 0x%lx)", (unsigned long)st);

        /* Straddling [RW|RO] 4B write -> STATUS_ACCESS_VIOLATION and trailing RW bytes preserved */
        pair[4094] = 0x5Au;
        pair[4095] = 0xA5u;
        st = pU8(wbuf, sizeof(wbuf), (ULONG *)(pair + 4094), "hello", 5);
        CHECK(st == STATUS_ACCESS_VIOLATION_, "RtlUTF8ToUnicodeN straddle 4B -> AV (got 0x%lx)", (unsigned long)st);
        CHECK(pair[4094] == 0x5Au && pair[4095] == 0xA5u, "RtlUTF8ToUnicodeN straddle 4B preserved RW bytes");

        /* PAGE_GUARD -> STATUS_GUARD_PAGE_VIOLATION, then succeeds on retry */
        uint8_t *gp = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
        if (gp) {
            st = pU8(wbuf, sizeof(wbuf), (ULONG *)gp, "hi", 2);
            CHECK(st == STATUS_GUARD_PAGE_VIOLATION_, "RtlUTF8ToUnicodeN PAGE_GUARD -> GUARD_PAGE_VIOLATION (got 0x%lx)", (unsigned long)st);
            st = pU8(wbuf, sizeof(wbuf), (ULONG *)gp, "hi", 2);
            CHECK(st == STATUS_SUCCESS_ && *(ULONG *)gp == 4u, "RtlUTF8ToUnicodeN post-guard write succeeded (st=0x%lx, val=%lu)", (unsigned long)st, (unsigned long)*(ULONG *)gp);
            VirtualFree(gp, 0, MEM_RELEASE);
        }
    }

    /* 4B ULONG + SIZE_T (4B i386 / 8B x64) scalar writes via RtlQueryHeapInformation */
    if (pQhi) {
        ULONG val = 0xCAFEBABEu;
        SIZE_T ret_sz = 0;
        NTSTATUS st = pQhi(GetProcessHeap(), 0 /* HeapCompatibilityInformation */, &val, sizeof(val), &ret_sz);
        CHECK(st == STATUS_SUCCESS_ && ret_sz == sizeof(ULONG), "RtlQueryHeapInformation valid (st=0x%lx, sz=%zu)", (unsigned long)st, (size_t)ret_sz);

        st = pQhi(GetProcessHeap(), 0, pair + 4096, sizeof(ULONG), &ret_sz);
        CHECK(st == STATUS_ACCESS_VIOLATION_, "RtlQueryHeapInformation RO info -> AV (got 0x%lx)", (unsigned long)st);

        st = pQhi(GetProcessHeap(), 0, &val, sizeof(ULONG), (SIZE_T *)(pair + 4096));
        CHECK(st == STATUS_ACCESS_VIOLATION_, "RtlQueryHeapInformation RO ret_sz -> AV (got 0x%lx)", (unsigned long)st);

        /* Kernel-space pointer -> STATUS_ACCESS_VIOLATION */
        st = pQhi(GetProcessHeap(), 0, &val, sizeof(ULONG), (SIZE_T *)(uintptr_t)-16);
        CHECK(st == STATUS_ACCESS_VIOLATION_, "RtlQueryHeapInformation kernel-ptr -> AV (got 0x%lx)", (unsigned long)st);
    }

    /* 8-byte scalar write via NtQueryPerformanceCounter (straddling [RW|RO] + valid) */
    if (pNtQpc) {
        LARGE_INTEGER ctr = {0}, freq = {0};
        NTSTATUS st = pNtQpc(&ctr, &freq);
        CHECK(st == STATUS_SUCCESS_ && ctr.QuadPart > 0 && freq.QuadPart > 0, "NtQueryPerformanceCounter valid");

        pair[4092] = 0x11u; pair[4093] = 0x22u; pair[4094] = 0x33u; pair[4095] = 0x44u;
        st = pNtQpc((LARGE_INTEGER *)(pair + 4092), NULL);
        CHECK(st == STATUS_ACCESS_VIOLATION_, "NtQueryPerformanceCounter straddle 8B -> AV (got 0x%lx)", (unsigned long)st);
        CHECK(pair[4092] == 0x11u && pair[4093] == 0x22u && pair[4094] == 0x33u && pair[4095] == 0x44u,
              "NtQueryPerformanceCounter straddle 8B preserved RW half");
    }

    /* Pointer-sized scalar write via Wow64DisableWow64FsRedirection */
    if (pDis && pRev) {
        PVOID old_val = (PVOID)(uintptr_t)0x1234u;
        BOOL ok = pDis(&old_val);
        if (ok) {
            CHECK(pRev(old_val), "Wow64RevertWow64FsRedirection succeeded");
        }
        SetLastError(0);
        CHECK(!pDis((PVOID *)(pair + 4096)), "Wow64DisableWow64FsRedirection RO ptr fails safely");
    }

    VirtualFree(pair, 0, MEM_RELEASE);
}

static void test_process_paths(void)
{
    WCHAR mod[MAX_PATH], cwd[MAX_PATH];
    DWORD ml = GetModuleFileNameW(NULL, mod, MAX_PATH);
    DWORD cl = GetCurrentDirectoryW(MAX_PATH, cwd);
    CHECK(ml > 0 && ml < MAX_PATH, "GetModuleFileNameW returned valid path (len=%lu)", (unsigned long)ml);
    CHECK(cl > 0 && cl < MAX_PATH, "GetCurrentDirectoryW returned valid path (len=%lu)", (unsigned long)cl);
}

int main(void)
{
    test_winapi_core_helpers();
    test_probe_write_val_scalars();
    test_process_paths();
    if (g_fails) {
        fprintf(stderr, "TEST_H51_P1_PERF2_CORE_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H51_P1_PERF2_CORE_1440 OK (%d checks)\n", g_checks);
    return 0;
}
