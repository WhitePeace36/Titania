/*
 * test_h27_loader_vm_1440.c — Bug Hunt 27 Loader / PE / SEH / VM / Sync / Fiber regressions.
 * Pins H27-CORE-01..09 (P1 #1-#4, P2 #1-#5).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct { union { NTSTATUS_ Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;
typedef union { ULONGLONG Buffer; ULONGLONG Alignment; } FILE_SEG_ELEM_;
typedef struct { ULONG_PTR Address; ULONG_PTR Data; } RTL_STACK_CTX_ENTRY_;
typedef struct { ULONG NumberOfFrames; RTL_STACK_CTX_ENTRY_ Entry[1]; } RTL_STACK_CTX_;

typedef NTSTATUS_ (WINAPI *fn_LdrRegisterDllNotification)(ULONG, void (WINAPI *)(ULONG, const void *, void *), void *, void **);
typedef NTSTATUS_ (WINAPI *fn_LdrUnregisterDllNotification)(void *);
typedef NTSTATUS_ (WINAPI *fn_LdrFindEntryForAddress)(const void *, void **);
typedef NTSTATUS_ (WINAPI *fn_NtContinue)(CONTEXT *, BOOLEAN);
typedef NTSTATUS_ (WINAPI *fn_NtContinueEx)(CONTEXT *, void *);
typedef NTSTATUS_ (WINAPI *fn_NtAllocateVirtualMemoryEx)(HANDLE, void **, SIZE_T *, ULONG, ULONG, const void *, ULONG);
typedef NTSTATUS_ (WINAPI *fn_LdrResolveDelayLoadsFromDll)(HMODULE, const char *, ULONG);
typedef NTSTATUS_ (WINAPI *fn_RtlpWaitForCriticalSection)(CRITICAL_SECTION *);
typedef NTSTATUS_ (WINAPI *fn_NtSetCachedSigningLevel2)(ULONG, BYTE, const HANDLE *, ULONG, HANDLE, const void *);
typedef ULONG     (WINAPI *fn_RtlCaptureStackContext)(ULONG_PTR *, void *, RTL_STACK_CTX_ *);
typedef NTSTATUS_ (WINAPI *fn_NtWriteFileGather)(HANDLE, HANDLE, void *, void *, IOSB_ *, FILE_SEG_ELEM_ *, ULONG, LARGE_INTEGER *, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtReadFileScatter)(HANDLE, HANDLE, void *, void *, IOSB_ *, FILE_SEG_ELEM_ *, ULONG, LARGE_INTEGER *, ULONG *);

/* ---- H27-CORE-08: RtlpWaitForCriticalSection ExitProcess child mode via TLS callback ---- */
static volatile int g_child_exit_cs = 0;
static CRITICAL_SECTION g_orphan_cs;
static fn_RtlpWaitForCriticalSection g_pRtlpWaitCS = NULL;
static HANDLE g_child_worker_ready = NULL;

static void NTAPI h27_tls_detach_cb(void *h, DWORD reason, void *reserved)
{
    (void)h; (void)reserved;
    if (reason == DLL_PROCESS_DETACH && g_child_exit_cs && g_pRtlpWaitCS) {
        /* Orphaned CS with count == 0: must exit cleanly during ExitProcess instead of hanging. */
        g_pRtlpWaitCS(&g_orphan_cs);
    }
}
__attribute__((section(".CRT$XLB"), used)) PIMAGE_TLS_CALLBACK g_h27_tls_cb = h27_tls_detach_cb;

static DWORD WINAPI child_sleeper_thread(void *arg)
{
    (void)arg;
    EnterCriticalSection(&g_orphan_cs);
    SetEvent(g_child_worker_ready);
    for (;;) Sleep(INFINITE);
}

static int run_child_exit_cs(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    g_pRtlpWaitCS = (fn_RtlpWaitForCriticalSection)(void *)GetProcAddress(nt, "RtlpWaitForCriticalSection");
    if (!g_pRtlpWaitCS) return 99;
    InitializeCriticalSection(&g_orphan_cs);
    g_child_worker_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, child_sleeper_thread, NULL, 0, NULL);
    if (!th || WaitForSingleObject(g_child_worker_ready, 3000) != WAIT_OBJECT_0) return 98;
    g_child_exit_cs = 1;
    ExitProcess(42);
}

/* ---- H27-CORE-01: LdrRegisterDllNotification unwind & tt_loader_lock liveness ---- */
static jmp_buf g_notif_jb;
static volatile int g_notif_arm = 0;
static volatile int g_notif_hits = 0;

static void WINAPI h27_notif_cb(ULONG reason, const void *data, void *ctx)
{
    (void)data; (void)ctx;
    if (g_notif_arm == 1 && reason == 1) {
        g_notif_hits++;
        g_notif_arm = 0;
        longjmp(g_notif_jb, 11);
    }
    if (g_notif_arm == 2 && reason == 2) {
        g_notif_hits++;
        g_notif_arm = 0;
        longjmp(g_notif_jb, 22);
    }
}

static DWORD WINAPI loader_liveness_worker(void *arg)
{
    (void)arg;
    HMODULE h = LoadLibraryA("version.dll");
    if (!h) return 1;
    FreeLibrary(h);
    return 0;
}

static void test_h27_core_01_loader_notif_unwind(HMODULE nt)
{
    fn_LdrRegisterDllNotification pReg = (fn_LdrRegisterDllNotification)(void *)GetProcAddress(nt, "LdrRegisterDllNotification");
    fn_LdrUnregisterDllNotification pUnreg = (fn_LdrUnregisterDllNotification)(void *)GetProcAddress(nt, "LdrUnregisterDllNotification");
    CHECK(pReg && pUnreg, "LdrRegister/UnregisterDllNotification missing");
    if (!pReg || !pUnreg) return;

    void *cookie = NULL;
    /* Bad function pointer & bad flags & read-only cookie */
    CHECK(pReg(0, (void (WINAPI *)(ULONG, const void *, void *))(uintptr_t)0x1000, NULL, &cookie) == (NTSTATUS_)0xC000000D,
          "bad fn ptr should fail with STATUS_INVALID_PARAMETER");
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc PAGE_READONLY failed");
    if (ro) {
        NTSTATUS_ st = pReg(0, h27_notif_cb, NULL, (void **)ro);
        CHECK(st == (NTSTATUS_)0xC0000005, "RO cookie got 0x%08lx", (unsigned long)st);
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    NTSTATUS_ st = pReg(0, h27_notif_cb, NULL, &cookie);
    CHECK(st == 0 && cookie != NULL, "LdrRegisterDllNotification failed 0x%08lx", (unsigned long)st);
    if (st != 0) return;

    /* Unwind out of LOADED notification */
    g_notif_hits = 0;
    g_notif_arm = 1;
    int jumped = setjmp(g_notif_jb);
    if (jumped == 0) {
        LoadLibraryA("snmpapi.dll");
    }
    g_notif_arm = 0;
    CHECK(jumped == 11 && g_notif_hits == 1, "load notif unwind jumped=%d hits=%d", jumped, g_notif_hits);

    /* Another thread must acquire tt_loader_lock without deadlocking */
    HANDLE w1 = CreateThread(NULL, 0, loader_liveness_worker, NULL, 0, NULL);
    CHECK(w1 != NULL, "CreateThread w1 failed");
    if (w1) {
        DWORD wr = WaitForSingleObject(w1, 2000);
        DWORD ec = 99;
        GetExitCodeThread(w1, &ec);
        CHECK(wr == WAIT_OBJECT_0 && ec == 0, "loader lock hung after load unwind wr=%lu ec=%lu", wr, ec);
        CloseHandle(w1);
    }

    /* Unwind out of UNLOADED notification */
    HMODULE hSnmp = GetModuleHandleA("snmpapi.dll");
    if (hSnmp) {
        g_notif_arm = 2;
        jumped = setjmp(g_notif_jb);
        if (jumped == 0) {
            FreeLibrary(hSnmp);
        }
        g_notif_arm = 0;
        CHECK(jumped == 22 && g_notif_hits == 2, "unload notif unwind jumped=%d hits=%d", jumped, g_notif_hits);

        HANDLE w2 = CreateThread(NULL, 0, loader_liveness_worker, NULL, 0, NULL);
        CHECK(w2 != NULL, "CreateThread w2 failed");
        if (w2) {
            DWORD wr = WaitForSingleObject(w2, 2000);
            DWORD ec = 99;
            GetExitCodeThread(w2, &ec);
            CHECK(wr == WAIT_OBJECT_0 && ec == 0, "loader lock hung after unload unwind wr=%lu ec=%lu", wr, ec);
            CloseHandle(w2);
        }
    }

    CHECK(pUnreg(cookie) == 0, "LdrUnregisterDllNotification failed");
}

/* ---- H27-CORE-02: GetModuleFileNameW fault-safe copy under ModListRead ---- */
static void test_h27_core_02_locked_guest_peek(HMODULE nt)
{
    fn_LdrFindEntryForAddress pFind = (fn_LdrFindEntryForAddress)(void *)GetProcAddress(nt, "LdrFindEntryForAddress");
    CHECK(pFind != NULL, "LdrFindEntryForAddress missing");
    if (!pFind) return;

    HMODULE hVer = LoadLibraryA("version.dll");
    CHECK(hVer != NULL, "LoadLibrary version.dll failed");
    if (!hVer) return;

    void *ldr_entry = NULL;
    CHECK(pFind(hVer, &ldr_entry) == 0 && ldr_entry != NULL, "LdrFindEntryForAddress failed");
    if (ldr_entry) {
        size_t fdn_off = sizeof(void *) == 8 ? 0x48u : 0x24u;
        USTR_ *fdn = (USTR_ *)((uint8_t *)ldr_entry + fdn_off);
        USTR_ saved = *fdn;
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS failed");
        if (noacc) {
            fdn->Buffer = (PWSTR)noacc;
            fdn->Length = 32;
            fdn->MaximumLength = 34;
            WCHAR out[MAX_PATH] = {0};
            DWORD len = GetModuleFileNameW(hVer, out, MAX_PATH);
            *fdn = saved;
            VirtualFree(noacc, 0, MEM_RELEASE);
            CHECK(len > 0, "GetModuleFileNameW failed fallback on PAGE_NOACCESS FullDllName len=%lu", len);
        }
    }
    FreeLibrary(hVer);
}

/* ---- H27-CORE-03: SuspendThread / ResumeThread during VM busy & registry ops ---- */
static volatile LONG g_vm_stop = 0;
static void *g_vm_buf = NULL;

static DWORD WINAPI vm_churn_worker(void *arg)
{
    int mode = (int)(intptr_t)arg;
    while (!InterlockedCompareExchange(&g_vm_stop, 0, 0)) {
        if (mode == 0) {
            DWORD old = 0;
            VirtualProtect(g_vm_buf, 128u * 1024u, PAGE_READONLY, &old);
            VirtualProtect(g_vm_buf, 128u * 1024u, PAGE_READWRITE, &old);
        } else {
            MEMORY_BASIC_INFORMATION mbi;
            VirtualQuery(g_vm_buf, &mbi, sizeof mbi);
            HKEY k = NULL;
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE", 0, KEY_READ, &k) == ERROR_SUCCESS)
                RegCloseKey(k);
        }
    }
    return 0;
}

static void test_h27_core_03_suspend_waits(void)
{
    g_vm_buf = VirtualAlloc(NULL, 128u * 1024u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_vm_buf != NULL, "VirtualAlloc 128K failed");
    if (!g_vm_buf) return;
    InterlockedExchange(&g_vm_stop, 0);
    HANDLE t0 = CreateThread(NULL, 0, vm_churn_worker, (void *)0, 0, NULL);
    HANDLE t1 = CreateThread(NULL, 0, vm_churn_worker, (void *)1, 0, NULL);
    CHECK(t0 && t1, "CreateThread vm_churn_worker failed");
    if (t0 && t1) {
        DWORD start = GetTickCount();
        for (int i = 0; i < 16; i++) {
            SuspendThread(t0);
            SuspendThread(t1);
            ResumeThread(t1);
            ResumeThread(t0);
            Sleep(1);
        }
        DWORD elapsed = GetTickCount() - start;
        CHECK(elapsed < 2000, "SuspendThread/ResumeThread stalled %lu ms", elapsed);
        InterlockedExchange(&g_vm_stop, 1);
        CHECK(WaitForSingleObject(t0, 2000) == WAIT_OBJECT_0, "t0 did not exit");
        CHECK(WaitForSingleObject(t1, 2000) == WAIT_OBJECT_0, "t1 did not exit");
    }
    if (t0) CloseHandle(t0);
    if (t1) CloseHandle(t1);
    VirtualFree(g_vm_buf, 0, MEM_RELEASE);
}

/* ---- H27-CORE-04: DeleteFiber / RtlProcessFlsData unwind & TerminateThread park wake ---- */
static DWORD g_fls_slot = FLS_OUT_OF_INDEXES;
static jmp_buf g_fls_jb;
static volatile LONG g_fls_cb_count = 0;
static volatile LONG g_fls_zombie_hits = 0;
static HANDLE g_fls_term_entered = NULL;
static void *g_main_fiber = NULL;
static void *g_park_conv_fiber = NULL;
static HANDLE g_park_ready = NULL;
static void *g_park_fls_magic = (void *)(uintptr_t)0xCAFE1440u;
static void *g_term_fls_magic = (void *)(uintptr_t)0xDEAD1440u;
static void *g_loop_fls_magic = (void *)(uintptr_t)0xBEEF1440u;

static void WINAPI h27_fls_cb(void *val)
{
    InterlockedIncrement(&g_fls_cb_count);
    if (val == g_loop_fls_magic || val == g_park_fls_magic) {
        longjmp(g_fls_jb, 77);
    }
    if (val == g_term_fls_magic) {
        SetEvent(g_fls_term_entered);
        for (;;) Sleep(INFINITE);
    }
    InterlockedIncrement(&g_fls_zombie_hits);
}

static void WINAPI loop_fiber_proc(void *param)
{
    (void)param;
    FlsSetValue(g_fls_slot, g_loop_fls_magic);
    SwitchToFiber(g_main_fiber);
}

static void WINAPI park_child_fiber_proc(void *param)
{
    (void)param;
    SetEvent(g_park_ready);
    /* Exiting on a CreateFiber stack parks the creator thread until g_park_conv_fiber is deleted. */
    ExitThread(0);
}

static DWORD WINAPI park_creator_thread(void *param)
{
    void *magic = param;
    void *conv = ConvertThreadToFiber(NULL);
    if (!conv) return 1;
    FlsSetValue(g_fls_slot, magic);
    g_park_conv_fiber = conv;
    void *child = CreateFiber(0, park_child_fiber_proc, NULL);
    if (!child) return 2;
    SwitchToFiber(child);
    return 3;
}

static DWORD WINAPI term_deleter_thread(void *param)
{
    DeleteFiber(param);
    return 0;
}

static void test_h27_core_04_fiber_fls_unwind(void)
{
    g_main_fiber = ConvertThreadToFiber(NULL);
    CHECK(g_main_fiber != NULL, "ConvertThreadToFiber failed");
    if (!g_main_fiber) return;

    g_fls_slot = FlsAlloc(h27_fls_cb);
    CHECK(g_fls_slot != FLS_OUT_OF_INDEXES, "FlsAlloc failed");
    if (g_fls_slot == FLS_OUT_OF_INDEXES) {
        ConvertFiberToThread();
        return;
    }

    /* 4A: 64 fiber create/delete cycles where FLS callback unwinds via longjmp */
    g_fls_cb_count = 0;
    g_fls_zombie_hits = 0;
    for (int i = 0; i < 64; i++) {
        void *f = CreateFiber(0, loop_fiber_proc, NULL);
        CHECK(f != NULL, "CreateFiber iter %d failed", i);
        if (!f) break;
        SwitchToFiber(f);
        int j = setjmp(g_fls_jb);
        if (j == 0) DeleteFiber(f);
        CHECK(j == 77, "DeleteFiber FLS longjmp iter %d got %d", i, j);
    }
    CHECK(g_fls_cb_count == 64, "expected 64 FLS unwind callbacks, got %ld", g_fls_cb_count);

    /* 4B: Parked converted-thread fiber deleted while FLS callback unwinds via longjmp -> creator thread MUST wake! */
    g_park_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_park_conv_fiber = NULL;
    HANDLE hCreator1 = CreateThread(NULL, 0, park_creator_thread, g_park_fls_magic, 0, NULL);
    CHECK(hCreator1 != NULL && WaitForSingleObject(g_park_ready, 2000) == WAIT_OBJECT_0, "park_creator_thread 1 failed");
    if (hCreator1 && g_park_conv_fiber) {
        Sleep(20);
        int j = setjmp(g_fls_jb);
        if (j == 0) DeleteFiber(g_park_conv_fiber);
        CHECK(j == 77, "parked DeleteFiber FLS longjmp got %d", j);
        DWORD wr = WaitForSingleObject(hCreator1, 2000);
        CHECK(wr == WAIT_OBJECT_0, "parked creator thread deadlocked after DeleteFiber unwind wr=%lu", wr);
        CloseHandle(hCreator1);
    }

    /* 4C: TerminateThread during DeleteFiber FLS callback -> at_end=true MUST wake parked creator thread! */
    ResetEvent(g_park_ready);
    g_fls_term_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_park_conv_fiber = NULL;
    HANDLE hCreator2 = CreateThread(NULL, 0, park_creator_thread, g_term_fls_magic, 0, NULL);
    CHECK(hCreator2 != NULL && WaitForSingleObject(g_park_ready, 2000) == WAIT_OBJECT_0, "park_creator_thread 2 failed");
    if (hCreator2 && g_park_conv_fiber) {
        Sleep(20);
        HANDLE hDel = CreateThread(NULL, 0, term_deleter_thread, g_park_conv_fiber, 0, NULL);
        CHECK(hDel != NULL && WaitForSingleObject(g_fls_term_entered, 2000) == WAIT_OBJECT_0, "term_deleter did not enter FLS cb");
        if (hDel) {
            CHECK(TerminateThread(hDel, 1) != 0, "TerminateThread(hDel) failed");
            WaitForSingleObject(hDel, 2000);
            CloseHandle(hDel);
        }
        DWORD wr = WaitForSingleObject(hCreator2, 2000);
        CHECK(wr == WAIT_OBJECT_0, "parked creator thread deadlocked after TerminateThread in DeleteFiber wr=%lu", wr);
        CloseHandle(hCreator2);
    }
    CloseHandle(g_fls_term_entered);
    CloseHandle(g_park_ready);

    /* Freeing FLS slot must NOT invoke callbacks on dead/unwound fiber zombie blocks */
    LONG before = g_fls_cb_count;
    CHECK(FlsFree(g_fls_slot) != 0, "FlsFree failed");
    CHECK(g_fls_cb_count == before && g_fls_zombie_hits == 0,
          "zombie FLS entries fired on FlsFree before=%ld after=%ld zombie=%ld", before, g_fls_cb_count, g_fls_zombie_hits);

    /* Drain any retired fibers via a quick CreateFiber+DeleteFiber cycle */
    void *fdrain = CreateFiber(0, loop_fiber_proc, NULL);
    if (fdrain) DeleteFiber(fdrain);
    ConvertFiberToThread();
}

/* ---- H27-CORE-05: NtContinue / NtContinueEx debug-reg-only returns Win11 26100 status (0 on x64, 1 on WOW64 x86) ---- */
static void test_h27_core_05_ntcontinue_dr_only(HMODULE nt)
{
    fn_NtContinue pCont = (fn_NtContinue)(void *)GetProcAddress(nt, "NtContinue");
    fn_NtContinueEx pContEx = (fn_NtContinueEx)(void *)GetProcAddress(nt, "NtContinueEx");
    CHECK(pCont && pContEx, "NtContinue/NtContinueEx missing");
    if (!pCont || !pContEx) return;

    const NTSTATUS_ want = sizeof(void *) == 8 ? 0 : 1;
    CONTEXT ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    NTSTATUS_ st1 = pCont(&ctx, FALSE);
    CHECK(st1 == want, "NtContinue(CONTEXT_DEBUG_REGISTERS) got 0x%08lx (expected 0x%08lx)", (unsigned long)st1, (unsigned long)want);

    ctx.ContextFlags = 0x10u;
    NTSTATUS_ st2 = pContEx(&ctx, NULL);
    CHECK(st2 == want, "NtContinueEx(0x10) got 0x%08lx (expected 0x%08lx)", (unsigned long)st2, (unsigned long)want);
}

/* ---- H27-CORE-06: NtAllocateVirtualMemoryEx accepts MEM_RESET_UNDO ---- */
static void test_h27_core_06_mem_reset_undo(HMODULE nt)
{
    fn_NtAllocateVirtualMemoryEx pAllocEx = (fn_NtAllocateVirtualMemoryEx)(void *)GetProcAddress(nt, "NtAllocateVirtualMemoryEx");
    CHECK(pAllocEx != NULL, "NtAllocateVirtualMemoryEx missing");
    if (!pAllocEx) return;

    void *base = NULL;
    SIZE_T sz = 4096;
    NTSTATUS_ st = pAllocEx(GetCurrentProcess(), &base, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE, NULL, 0);
    CHECK(st == 0 && base != NULL, "NtAllocateVirtualMemoryEx commit failed 0x%08lx", (unsigned long)st);
    if (st != 0 || !base) return;

    *(volatile DWORD *)base = 0x12345678u;
    st = pAllocEx(GetCurrentProcess(), &base, &sz, MEM_RESET, PAGE_READWRITE, NULL, 0);
    CHECK(st == 0, "NtAllocateVirtualMemoryEx(MEM_RESET) got 0x%08lx", (unsigned long)st);

    st = pAllocEx(GetCurrentProcess(), &base, &sz, MEM_RESET_UNDO, PAGE_READWRITE, NULL, 0);
    CHECK(st == 0, "NtAllocateVirtualMemoryEx(MEM_RESET_UNDO) got 0x%08lx (expected 0)", (unsigned long)st);

    VirtualFree(base, 0, MEM_RELEASE);
}

/* ---- H27-CORE-07: LdrResolveDelayLoadsFromDll NumberOfRvaAndSizes & bounded dname ---- */
static void test_h27_core_07_delay_load_bounds(HMODULE nt)
{
    fn_LdrResolveDelayLoadsFromDll pRes = (fn_LdrResolveDelayLoadsFromDll)(void *)GetProcAddress(nt, "LdrResolveDelayLoadsFromDll");
    CHECK(pRes != NULL, "LdrResolveDelayLoadsFromDll missing");
    if (!pRes) return;

    uint8_t *mem = (uint8_t *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc 2 pages failed");
    if (!mem) return;
    DWORD old = 0;
    VirtualProtect(mem + 0x1000, 0x1000, PAGE_NOACCESS, &old);

    const size_t dd_hdr = sizeof(void *) == 8 ? 112u : 96u;
    const uint32_t lfanew = 0x80u;
    mem[0] = 'M'; mem[1] = 'Z';
    *(uint32_t *)(mem + 0x3C) = lfanew;
    memcpy(mem + lfanew, "PE\0\0", 4);
    *(uint16_t *)(mem + lfanew + 4) = sizeof(void *) == 8 ? 0x8664u : 0x014Cu;
    /* Case A: NumberOfRvaAndSizes = 2, SizeOfOptionalHeader = dd_hdr + 2*8, garbage in dir[13] slot */
    *(uint16_t *)(mem + lfanew + 20) = (uint16_t)(dd_hdr + 2u * 8u);
    *(uint16_t *)(mem + lfanew + 24) = sizeof(void *) == 8 ? 0x20Bu : 0x10Bu;
    *(uint32_t *)(mem + lfanew + 24 + 56) = 0x1000u; /* SizeOfImage */
    *(uint32_t *)(mem + lfanew + 24 + dd_hdr - 4) = 2u; /* NumberOfRvaAndSizes */
    /* Put bogus delay-import dir bytes right where dir 13 would be */
    *(uint32_t *)(mem + lfanew + 24 + dd_hdr + 13u * 8u) = 0x400u;
    *(uint32_t *)(mem + lfanew + 24 + dd_hdr + 13u * 8u + 4u) = 0x40u;
    /* Bogus descriptor at 0x400 pointing to non-NUL-terminated garbage */
    *(uint32_t *)(mem + 0x400 + 4) = 0xFFCu; /* dll_name */
    *(uint32_t *)(mem + 0x400 + 12) = 0x500u; /* iat */
    *(uint32_t *)(mem + 0x400 + 16) = 0x520u; /* int_ */
    memcpy(mem + 0xFFC, "ABCD", 4); /* touches page boundary with NO NUL before PAGE_NOACCESS */

    NTSTATUS_ st = pRes((HMODULE)mem, "ABCD", 0);
    CHECK(st == 0, "LdrResolveDelayLoadsFromDll(nrva=2) got 0x%08lx", (unsigned long)st);

    /* Case B: NumberOfRvaAndSizes = 16, valid dir[13], but dll_name has NO NUL before end of image/guard page */
    *(uint16_t *)(mem + lfanew + 20) = (uint16_t)(dd_hdr + 16u * 8u);
    *(uint32_t *)(mem + lfanew + 24 + dd_hdr - 4) = 16u;
    st = pRes((HMODULE)mem, "ABCD", 0);
    CHECK(st == 0, "LdrResolveDelayLoadsFromDll(NUL-less dname) got 0x%08lx", (unsigned long)st);

    VirtualFree(mem, 0, MEM_RELEASE);
}

/* ---- H27-CORE-08: RtlpWaitForCriticalSection ExitProcess child check ---- */
static void test_h27_core_08_exit_cs(void)
{
    char self[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" --child-exit-cs", self);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) != 0,
          "CreateProcess --child-exit-cs failed %lu", GetLastError());
    if (pi.hProcess) {
        DWORD wr = WaitForSingleObject(pi.hProcess, 2500);
        DWORD ec = 0;
        GetExitCodeProcess(pi.hProcess, &ec);
        if (wr != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 99);
        CHECK(wr == WAIT_OBJECT_0 && ec == 42, "child RtlpWaitForCriticalSection hung wr=%lu ec=%lu", wr, ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

/* ---- H27-CORE-09: Removed artificial caps & >64 pages scatter/gather ---- */
static volatile int g_rec_sink = 0;
__attribute__((noinline, optimize("no-omit-frame-pointer")))
static ULONG capture_deep(fn_RtlCaptureStackContext fn, int depth, RTL_STACK_CTX_ *ctx, ULONG_PTR *ip)
{
    if (depth > 0) {
        ULONG r = capture_deep(fn, depth - 1, ctx, ip);
        g_rec_sink += (int)r;
        return r;
    }
    return fn(ip, NULL, ctx);
}

static void test_h27_core_09_caps_and_scatter(HMODULE nt)
{
    /* 9A: NtSetCachedSigningLevel2 with count = 80 (> 64) */
    fn_NtSetCachedSigningLevel2 pSign2 = (fn_NtSetCachedSigningLevel2)(void *)GetProcAddress(nt, "NtSetCachedSigningLevel2");
    CHECK(pSign2 != NULL, "NtSetCachedSigningLevel2 missing");
    if (pSign2) {
        char tmpdir[MAX_PATH], tmpfile[MAX_PATH];
        GetTempPathA(sizeof tmpdir, tmpdir);
        GetTempFileNameA(tmpdir, "h27", 0, tmpfile);
        HANDLE hf = CreateFileA(tmpfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFile temp failed");
        if (hf != INVALID_HANDLE_VALUE) {
            HANDLE srcs[80];
            for (int i = 0; i < 80; i++) srcs[i] = hf;
            NTSTATUS_ st = pSign2(0, 0, srcs, 80, hf, NULL);
            CHECK(st == (NTSTATUS_)0xC00000BB, "NtSetCachedSigningLevel2(count=80) got 0x%08lx (expected STATUS_NOT_SUPPORTED)", (unsigned long)st);
            CloseHandle(hf);
        }
    }

    /* 9B: RtlCaptureStackContext > 64 frames */
    fn_RtlCaptureStackContext pCap = (fn_RtlCaptureStackContext)(void *)GetProcAddress(nt, "RtlCaptureStackContext");
    CHECK(pCap != NULL, "RtlCaptureStackContext missing");
    if (pCap) {
        size_t bytes = offsetof(RTL_STACK_CTX_, Entry) + 128u * sizeof(RTL_STACK_CTX_ENTRY_);
        RTL_STACK_CTX_ *ctx = (RTL_STACK_CTX_ *)calloc(1, bytes);
        CHECK(ctx != NULL, "calloc RTL_STACK_CTX failed");
        if (ctx) {
            ctx->NumberOfFrames = 128;
            ULONG_PTR ip = 0;
            ULONG got = capture_deep(pCap, 72, ctx, &ip);
            CHECK(got > 64 && ctx->NumberOfFrames == got && ip != 0,
                  "RtlCaptureStackContext(128) at depth 72 got=%lu nf=%lu ip=%p",
                  (unsigned long)got, (unsigned long)ctx->NumberOfFrames, (void *)ip);
            free(ctx);
        }
    }

    /* 9C: NtWriteFileGather / NtReadFileScatter with 70 pages (> 64) */
    fn_NtWriteFileGather pGather = (fn_NtWriteFileGather)(void *)GetProcAddress(nt, "NtWriteFileGather");
    fn_NtReadFileScatter pScatter = (fn_NtReadFileScatter)(void *)GetProcAddress(nt, "NtReadFileScatter");
    CHECK(pGather && pScatter, "NtWriteFileGather/NtReadFileScatter missing");
    if (pGather && pScatter) {
        const ULONG NPAGES = 70;
        const ULONG TOTAL = NPAGES * 4096u;
        uint8_t *wbuf = (uint8_t *)VirtualAlloc(NULL, TOTAL, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        uint8_t *rbuf = (uint8_t *)VirtualAlloc(NULL, TOTAL, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(wbuf && rbuf, "VirtualAlloc scatter/gather buffers failed");
        char tmpdir[MAX_PATH], tmpfile[MAX_PATH];
        GetTempPathA(sizeof tmpdir, tmpdir);
        GetTempFileNameA(tmpdir, "sg7", 0, tmpfile);
        HANDLE hf = CreateFileA(tmpfile, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFile scatter/gather failed");
        if (wbuf && rbuf && hf != INVALID_HANDLE_VALUE) {
            FILE_SEG_ELEM_ wsegs[70], rsegs[70];
            for (ULONG i = 0; i < NPAGES; i++) {
                memset(wbuf + i * 4096u, (int)(0x20u + (i & 0x3Fu)), 4096u);
                wsegs[i].Buffer = (ULONGLONG)(uintptr_t)(wbuf + i * 4096u);
                rsegs[i].Buffer = (ULONGLONG)(uintptr_t)(rbuf + i * 4096u);
            }
            IOSB_ iosb = {{0}, 0};
            LARGE_INTEGER off; off.QuadPart = 0;
            NTSTATUS_ sw = pGather(hf, NULL, NULL, NULL, &iosb, wsegs, TOTAL, &off, NULL);
            CHECK(sw == 0 && iosb.Information == TOTAL, "NtWriteFileGather(70p) st=0x%08lx info=%lu", (unsigned long)sw, (unsigned long)iosb.Information);
            iosb.Status = 0; iosb.Information = 0;
            NTSTATUS_ sr = pScatter(hf, NULL, NULL, NULL, &iosb, rsegs, TOTAL, &off, NULL);
            CHECK(sr == 0 && iosb.Information == TOTAL && memcmp(wbuf, rbuf, TOTAL) == 0,
                  "NtReadFileScatter(70p) st=0x%08lx info=%lu cmp=%d", (unsigned long)sr, (unsigned long)iosb.Information, memcmp(wbuf, rbuf, TOTAL));
            CloseHandle(hf);
        }
        if (wbuf) VirtualFree(wbuf, 0, MEM_RELEASE);
        if (rbuf) VirtualFree(rbuf, 0, MEM_RELEASE);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child-exit-cs") == 0)
        return run_child_exit_cs();

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle(ntdll) failed");
    if (!nt) return 1;

    test_h27_core_01_loader_notif_unwind(nt);
    test_h27_core_02_locked_guest_peek(nt);
    test_h27_core_03_suspend_waits();
    test_h27_core_04_fiber_fls_unwind();
    test_h27_core_05_ntcontinue_dr_only(nt);
    test_h27_core_06_mem_reset_undo(nt);
    test_h27_core_07_delay_load_bounds(nt);
    test_h27_core_08_exit_cs();
    test_h27_core_09_caps_and_scatter(nt);

    if (g_fails == 0) {
        printf("TEST_H27_LOADER_VM_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H27_LOADER_VM_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
