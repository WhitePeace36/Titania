/* Bug Hunt 83 P0 Loader Unwind & Resource AV regression test (H83-DLK-03, H83-AV-04 #1, H83-AV-07):
 * 1. Hoisted outer loader unwind guards (0 UnwindUndo ctor/.back()/dtor under tt_loader_cm + tt_nosuspend >= 1):
 *    - 20 LdrRegisterDllNotification callbacks (>16 heap notif-snap path) + nested re-entrant LoadLibrary
 *      with longjmp unwind back into outer callback preserves outer RtlIsThreadWithinLoaderCallout()==1
 *      and restores 0 after outer LoadLibrary completes.
 *    - Full longjmp out of LoadLibrary / forwarder GetProcAddress / cycle-collection FreeLibrary cleanly
 *      releases loader lock, refs_unsettled, fwd_visited/fwd_owner, notif snaps, and callout depth
 *      (verified via worker thread LdrLockLoaderLock + LoadLibrary/FreeLibrary).
 *    - Stale __builtin_longjmp out of a deeper frame followed by LoadLibrary + forwarder GetProcAddress
 *      + FreeLibrary with 20 notifications neither deadlocks nor triggers tt_host_fault_fatal.
 * 2. FindResourceExA / EnumResourceNamesA / EnumResourceLanguagesExA fault-safe ANSI snapshot (H83-AV-04 #1)
 *    + concurrent VirtualProtect TOCTOU stress.
 * 3. LoadResource / SizeofResource fault-safe tt_peek_copy (H83-AV-07) + concurrent VirtualProtect TOCTOU stress.
 * Prints TEST_H83_P0_DLK2_1440 OK. */
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef LONG NTSTATUS;
typedef struct _UNICODE_STRING_T {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} UNICODE_STRING_T;

typedef struct _LDR_DLL_NOTIFICATION_DATA_T {
    ULONG Flags;
    const UNICODE_STRING_T *FullDllName;
    const UNICODE_STRING_T *BaseDllName;
    PVOID DllBase;
    ULONG SizeOfImage;
} LDR_DLL_NOTIFICATION_DATA_T;

typedef VOID (CALLBACK *PLDR_DLL_NOTIFICATION_FUNCTION_T)(ULONG, const LDR_DLL_NOTIFICATION_DATA_T *, PVOID);
typedef NTSTATUS (WINAPI *LdrRegisterDllNotification_t)(ULONG, PLDR_DLL_NOTIFICATION_FUNCTION_T, PVOID, PVOID *);
typedef NTSTATUS (WINAPI *LdrUnregisterDllNotification_t)(PVOID);
typedef BOOLEAN (WINAPI *RtlIsThreadWithinLoaderCallout_t)(void);
typedef NTSTATUS (WINAPI *LdrLockLoaderLock_t)(ULONG, ULONG *, ULONG_PTR *);
typedef NTSTATUS (WINAPI *LdrUnlockLoaderLock_t)(ULONG, ULONG_PTR);

static LdrRegisterDllNotification_t pLdrRegisterDllNotification;
static LdrUnregisterDllNotification_t pLdrUnregisterDllNotification;
static RtlIsThreadWithinLoaderCallout_t pRtlIsThreadWithinLoaderCallout;
static LdrLockLoaderLock_t pLdrLockLoaderLock;
static LdrUnlockLoaderLock_t pLdrUnlockLoaderLock;

static int g_fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, (unsigned long)GetLastError()); g_fails++; } } while (0)

/* Worker thread helper: verifies loader lock and refs_unsettled are not stuck/leaked. */
static DWORD WINAPI probe_loader_worker(LPVOID arg)
{
    (void)arg;
    ULONG disp = 0;
    ULONG_PTR cookie = 0;
    NTSTATUS st = pLdrLockLoaderLock(2 /* TRY_ONLY */, &disp, &cookie);
    if (st != 0 || disp != 1 || !cookie) return 1;
    st = pLdrUnlockLoaderLock(0, cookie);
    if (st != 0) return 2;
    HMODULE h = LoadLibraryA("unload_dep.dll");
    if (!h) return 3;
    if (!FreeLibrary(h)) return 4;
    return 0;
}

static void verify_loader_healthy_from_worker(int line)
{
    HANDLE th = CreateThread(NULL, 0, probe_loader_worker, NULL, 0, NULL);
    if (!th) {
        printf("FAIL line %d: CreateThread failed\n", line);
        g_fails++;
        return;
    }
    DWORD w = WaitForSingleObject(th, 5000);
    DWORD ec = 99;
    if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
    CloseHandle(th);
    if (w != WAIT_OBJECT_0 || ec != 0) {
        printf("FAIL line %d: worker wait=%lu exit=%lu\n", line, (unsigned long)w, (unsigned long)ec);
        g_fails++;
    }
}

/* ---- Notification callback harness (20 callbacks -> heap notif snap) ---- */
static volatile int g_mode;
static volatile int g_outer_saw_callout_before;
static volatile int g_inner_saw_callout;
static volatile int g_outer_saw_callout_after_inner_lj;
static volatile int g_outer_hits;
static volatile int g_inner_hits;
static jmp_buf g_outer_jb;
static jmp_buf g_inner_jb;
static void *g_nested_blj_buf[5];
static volatile int g_nested_blj_jumped;

static void CALLBACK dummy_notif(ULONG reason, const LDR_DLL_NOTIFICATION_DATA_T *data, PVOID ctx)
{
    (void)reason; (void)data; (void)ctx;
}

static int wstr_ends_ci(const UNICODE_STRING_T *us, const char *suffix)
{
    if (!us || !us->Buffer) return 0;
    size_t slen = strlen(suffix);
    size_t wlen = us->Length / 2u;
    if (wlen < slen) return 0;
    for (size_t i = 0; i < slen; i++) {
        WCHAR wc = us->Buffer[wlen - slen + i];
        char sc = suffix[i];
        if (wc >= 'A' && wc <= 'Z') wc = (WCHAR)(wc - 'A' + 'a');
        if (sc >= 'A' && sc <= 'Z') sc = (char)(sc - 'A' + 'a');
        if ((WCHAR)(unsigned char)sc != wc) return 0;
    }
    return 1;
}

static void CALLBACK test_notif(ULONG reason, const LDR_DLL_NOTIFICATION_DATA_T *data, PVOID ctx)
{
    (void)ctx;
    int m = g_mode;
    if (m == 1 && reason == 1 && data && wstr_ends_ci(data->BaseDllName, "unload_fwd.dll")) {
        /* Nested re-entrant LoadLibrary + inner longjmp back into outer callback */
        g_outer_hits++;
        g_outer_saw_callout_before = pRtlIsThreadWithinLoaderCallout();
        g_mode = 2;
        if (setjmp(g_inner_jb) == 0) {
            HMODULE inner = LoadLibraryA("unload_dep.dll");
            if (inner) FreeLibrary(inner);
        }
        g_mode = 0;
        g_outer_saw_callout_after_inner_lj = pRtlIsThreadWithinLoaderCallout();
    } else if (m == 2 && reason == 1 && data && wstr_ends_ci(data->BaseDllName, "unload_dep.dll")) {
        g_inner_hits++;
        g_inner_saw_callout = pRtlIsThreadWithinLoaderCallout();
        longjmp(g_inner_jb, 1);
    } else if (m == 3 && reason == 1 && data && wstr_ends_ci(data->BaseDllName, "unload_dep.dll")) {
        /* Full longjmp out of forwarder GetProcAddress -> tt_load_library -> notify_dll */
        g_mode = 0;
        longjmp(g_outer_jb, 3);
    } else if (m == 4 && reason == 2 && data &&
               (wstr_ends_ci(data->BaseDllName, "unload_cyc_a.dll") ||
                wstr_ends_ci(data->BaseDllName, "unload_cyc_b.dll"))) {
        /* Full longjmp out of collect_cycle -> unload_unit -> finish_unload -> notify_dll(UNLOADED) */
        g_mode = 0;
        longjmp(g_outer_jb, 4);
    } else if (m == 5 && reason == 1 && data && wstr_ends_ci(data->BaseDllName, "unload_fwd.dll")) {
        /* Nested __builtin_longjmp out of re-entrant LoadLibrary back into outer notify_dll callback:
         * tests that ~handoff_u() draining inner stale entries does NOT leak callout_depth or clobber
         * outer load_dir/load_flags with freed dir pointer. */
        g_mode = 6;
        g_nested_blj_jumped = 0;
        if (__builtin_setjmp(g_nested_blj_buf) == 0) {
            HMODULE inner = LoadLibraryA("unload_dep.dll");
            if (inner) FreeLibrary(inner);
        }
        g_mode = 0;
    } else if (m == 6 && reason == 1 && data && wstr_ends_ci(data->BaseDllName, "unload_dep.dll")) {
        g_nested_blj_jumped = 1;
        __builtin_longjmp(g_nested_blj_buf, 1);
    }
}

/* ---- Stale __builtin_longjmp helper ---- */
static void *g_blj_buf[5];
static volatile int g_blj_jumped;

static BOOL CALLBACK enum_types_blj_cb(HMODULE h, LPSTR type, LONG_PTR param)
{
    (void)h; (void)type; (void)param;
    if (!g_blj_jumped) {
        g_blj_jumped = 1;
        __builtin_longjmp(g_blj_buf, 1);
    }
    return FALSE;
}

static __attribute__((noinline)) void run_deeper_blj_enum(void)
{
    /* Stack pad ensures enum frame is strictly deeper than subsequent LoadLibrary calls. */
    volatile char pad[512];
    pad[0] = 1;
    (void)pad[0];
    EnumResourceTypesA(GetModuleHandleA("kernel32.dll"), enum_types_blj_cb, 0);
}

static __attribute__((noinline)) void trigger_stale_blj(void)
{
    g_blj_jumped = 0;
    if (__builtin_setjmp(g_blj_buf) == 0) {
        run_deeper_blj_enum();
    }
}

/* Case 4b worker: runs nested __builtin_longjmp from inner LoadLibrary back into outer
 * LoadLibraryExA (with non-NULL dir + flags), verifies callout_depth==0 and load_dir/load_flags
 * are not UAF/leaked after ~handoff_u() drains inner stale entries, then exits cleanly so
 * tt_loader_unlock_for_thread_exit() reclaims the __builtin_longjmp-skipped CallEntry lock hold. */
static DWORD WINAPI case4b_blj_worker(LPVOID arg)
{
    const char *fwd_full = (const char *)arg;
    g_nested_blj_jumped = 0;
    g_mode = 5;
    HMODULE fwd = LoadLibraryExA(fwd_full, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    g_mode = 0;
    if (g_nested_blj_jumped != 1) return 1;
    if (!fwd) return 2;
    if (pRtlIsThreadWithinLoaderCallout() != 0) return 3;
    HMODULE dep_check = LoadLibraryA("unload_dep.dll");
    if (!dep_check) return 4;
    if (!FreeLibrary(dep_check)) return 5;
    if (GetModuleHandleA("unload_dep.dll")) FreeLibrary(GetModuleHandleA("unload_dep.dll"));
    if (!FreeLibrary(fwd)) return 6;
    if (GetModuleHandleA("unload_fwd.dll") != NULL) return 7;
    if (GetModuleHandleA("unload_dep.dll") != NULL) return 8;
    if (pRtlIsThreadWithinLoaderCallout() != 0) return 9;
    return 0;
}

/* ---- Concurrent VirtualProtect TOCTOU stress for H83-AV-04 #1 & H83-AV-07 ---- */
typedef struct {
    void *page;
    volatile LONG stop;
} FlipCtx;

static DWORD WINAPI flip_prot_thread(LPVOID p)
{
    FlipCtx *ctx = (FlipCtx *)p;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        VirtualProtect(ctx->page, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static BOOL CALLBACK noop_enum_names(HMODULE h, LPCSTR type, LPSTR name, LONG_PTR p)
{
    (void)h; (void)type; (void)name; (void)p;
    return FALSE;
}

static BOOL CALLBACK noop_enum_langs(HMODULE h, LPCSTR type, LPCSTR name, WORD lang, LONG_PTR p)
{
    (void)h; (void)type; (void)name; (void)lang; (void)p;
    return FALSE;
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL);
    pLdrRegisterDllNotification = (LdrRegisterDllNotification_t)(void *)GetProcAddress(nt, "LdrRegisterDllNotification");
    pLdrUnregisterDllNotification = (LdrUnregisterDllNotification_t)(void *)GetProcAddress(nt, "LdrUnregisterDllNotification");
    pRtlIsThreadWithinLoaderCallout = (RtlIsThreadWithinLoaderCallout_t)(void *)GetProcAddress(nt, "RtlIsThreadWithinLoaderCallout");
    pLdrLockLoaderLock = (LdrLockLoaderLock_t)(void *)GetProcAddress(nt, "LdrLockLoaderLock");
    pLdrUnlockLoaderLock = (LdrUnlockLoaderLock_t)(void *)GetProcAddress(nt, "LdrUnlockLoaderLock");
    CHECK(pLdrRegisterDllNotification && pLdrUnregisterDllNotification &&
          pRtlIsThreadWithinLoaderCallout && pLdrLockLoaderLock && pLdrUnlockLoaderLock);

    CHECK(pRtlIsThreadWithinLoaderCallout() == 0);

    /* Register 20 DLL notifications (> 16 small_buf threshold -> heap tls_notif_snap path). */
    void *cookies[20] = {0};
    for (int i = 0; i < 19; i++) {
        NTSTATUS st = pLdrRegisterDllNotification(0, dummy_notif, (void *)(uintptr_t)(i + 1), &cookies[i]);
        CHECK(st == 0 && cookies[i] != NULL);
    }
    CHECK(pLdrRegisterDllNotification(0, test_notif, (void *)0x99, &cookies[19]) == 0 && cookies[19] != NULL);

    /* Case 1: Nested re-entrant LoadLibrary + inner longjmp back into outer callback */
    g_outer_hits = 0;
    g_inner_hits = 0;
    g_outer_saw_callout_before = -1;
    g_inner_saw_callout = -1;
    g_outer_saw_callout_after_inner_lj = -1;
    g_mode = 1;
    HMODULE fwd = LoadLibraryA("unload_fwd.dll");
    g_mode = 0;
    CHECK(fwd != NULL);
    CHECK(g_outer_hits == 1);
    CHECK(g_inner_hits == 1);
    CHECK(g_outer_saw_callout_before == 1);
    CHECK(g_inner_saw_callout == 1);
    CHECK(g_outer_saw_callout_after_inner_lj == 1);
    CHECK(pRtlIsThreadWithinLoaderCallout() == 0);
    verify_loader_healthy_from_worker(__LINE__);

    /* Drop the leaked ref on unload_dep.dll left by the inner longjmp before freeing unload_fwd.dll */
    HMODULE dep_leaked = GetModuleHandleA("unload_dep.dll");
    if (dep_leaked) CHECK(FreeLibrary(dep_leaked));
    if (fwd) CHECK(FreeLibrary(fwd));
    CHECK(GetModuleHandleA("unload_fwd.dll") == NULL);
    CHECK(GetModuleHandleA("unload_dep.dll") == NULL);
    CHECK(pRtlIsThreadWithinLoaderCallout() == 0);

    /* Case 2: Full longjmp out of forwarder GetProcAddress -> tt_load_library -> notify_dll */
    fwd = LoadLibraryA("unload_fwd.dll");
    CHECK(fwd != NULL);
    if (fwd) {
        g_mode = 3;
        int jumped = setjmp(g_outer_jb);
        if (jumped == 0) {
            (void)GetProcAddress(fwd, "fwd_value");
        }
        g_mode = 0;
        CHECK(jumped == 3);
        CHECK(pRtlIsThreadWithinLoaderCallout() == 0);
        verify_loader_healthy_from_worker(__LINE__);

        /* Forwarder resolution must still work cleanly afterwards (fwd_visited/fwd_owner unwound). */
        typedef int (*fn_t)(void);
        fn_t f = (fn_t)(void *)GetProcAddress(fwd, "fwd_value");
        CHECK(f != NULL && f() == 7);
        HMODULE dep_extra = GetModuleHandleA("unload_dep.dll");
        CHECK(dep_extra != NULL);
        /* Drop the ref leaked from the aborted forwarder load, then free fwd. */
        if (dep_extra) FreeLibrary(dep_extra);
        CHECK(FreeLibrary(fwd));
        if (GetModuleHandleA("unload_dep.dll")) FreeLibrary(GetModuleHandleA("unload_dep.dll"));
        CHECK(GetModuleHandleA("unload_fwd.dll") == NULL);
        CHECK(GetModuleHandleA("unload_dep.dll") == NULL);
    }

    /* Case 3: Cycle collection (clean unload + longjmp out of UNLOADED notification unwinding refs_unsettled) */
    HMODULE cyc = LoadLibraryA("unload_cyc_a.dll");
    CHECK(cyc != NULL);
    CHECK(GetModuleHandleA("unload_cyc_b.dll") != NULL);
    if (cyc) CHECK(FreeLibrary(cyc));
    CHECK(GetModuleHandleA("unload_cyc_a.dll") == NULL);
    CHECK(GetModuleHandleA("unload_cyc_b.dll") == NULL);
    CHECK(pRtlIsThreadWithinLoaderCallout() == 0);
    verify_loader_healthy_from_worker(__LINE__);

    cyc = LoadLibraryA("unload_cyc_a.dll");
    CHECK(cyc != NULL);
    CHECK(GetModuleHandleA("unload_cyc_b.dll") != NULL);
    if (cyc) {
        g_mode = 4;
        int jumped = setjmp(g_outer_jb);
        if (jumped == 0) {
            FreeLibrary(cyc);
        }
        g_mode = 0;
        CHECK(jumped == 4);
        CHECK(pRtlIsThreadWithinLoaderCallout() == 0);
        /* refs_unsettled & loader lock must both be unwound so worker never hangs */
        verify_loader_healthy_from_worker(__LINE__);
    }

    /* Case 4: Stale __builtin_longjmp out of EnumResourceTypesA before loader operations */
    trigger_stale_blj();
    CHECK(g_blj_jumped == 1);
    fwd = LoadLibraryA("unload_fwd.dll");
    CHECK(fwd != NULL);
    if (fwd) {
        typedef int (*fn_t)(void);
        fn_t f = (fn_t)(void *)GetProcAddress(fwd, "fwd_value");
        CHECK(f != NULL && f() == 7);
        CHECK(FreeLibrary(fwd));
    }
    CHECK(pRtlIsThreadWithinLoaderCallout() == 0);
    verify_loader_healthy_from_worker(__LINE__);

    /* Case 4b: Nested __builtin_longjmp from inner LoadLibrary back into outer LoadLibraryExA (with dir + flags)
     * verifies ~LoaderUnwindGuard reconciles callout_depth==0 and LoadStateRestore prevents freed load_dir UAF. */
    char fwd_full[MAX_PATH] = "";
    DWORD fplen = GetFullPathNameA("unload_fwd.dll", MAX_PATH, fwd_full, NULL);
    CHECK(fplen > 0 && fplen < MAX_PATH);
    HANDLE bth = CreateThread(NULL, 0, case4b_blj_worker, fwd_full, 0, NULL);
    CHECK(bth != NULL);
    if (bth) {
        DWORD bw = WaitForSingleObject(bth, 5000);
        DWORD bec = 99;
        if (bw == WAIT_OBJECT_0) GetExitCodeThread(bth, &bec);
        CloseHandle(bth);
        CHECK(bw == WAIT_OBJECT_0 && bec == 0);
    }
    CHECK(pRtlIsThreadWithinLoaderCallout() == 0);
    verify_loader_healthy_from_worker(__LINE__);

    for (int i = 0; i < 20; i++) {
        if (cookies[i]) CHECK(pLdrUnregisterDllNotification(cookies[i]) == 0);
    }

    /* Case 5 (H83-AV-04 #1): FindResourceExA / EnumResourceNamesA / EnumResourceLanguagesExA
     * fault-safe ANSI snapshot + boundary + concurrent VirtualProtect TOCTOU stress */
    char *two = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(two != NULL);
    if (two) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp));

        /* Unmapped / NOACCESS type & name pointers (non-IS_INTRESOURCE) */
        SetLastError(0);
        CHECK(FindResourceExA(NULL, two + 4096, "NAME", 0) == NULL);
        CHECK(GetLastError() == ERROR_NOACCESS);

        SetLastError(0);
        CHECK(FindResourceExA(NULL, "TYPE", two + 4096, 0) == NULL);
        CHECK(GetLastError() == ERROR_NOACCESS);

        /* Straddling ANSI string crossing into PAGE_NOACCESS */
        memset(two + 4090, 'A', 6);
        SetLastError(0);
        CHECK(FindResourceExA(NULL, two + 4090, MAKEINTRESOURCEA(1), 0) == NULL);
        CHECK(GetLastError() == ERROR_NOACCESS);

        SetLastError(0);
        CHECK(FindResourceExA(NULL, MAKEINTRESOURCEA(1), two + 4090, 0) == NULL);
        CHECK(GetLastError() == ERROR_NOACCESS);

        SetLastError(0);
        CHECK(EnumResourceNamesA(NULL, two + 4090, noop_enum_names, 0) == FALSE);
        CHECK(GetLastError() == ERROR_NOACCESS);

        SetLastError(0);
        CHECK(EnumResourceLanguagesA(NULL, two + 4090, "N", noop_enum_langs, 0) == FALSE);
        CHECK(GetLastError() == ERROR_NOACCESS);

        /* Case 6 (H83-AV-07): LoadResource & SizeofResource on PAGE_NOACCESS & page-straddling HRSRC */
        SetLastError(0);
        CHECK(LoadResource(NULL, (HRSRC)(two + 4096)) == NULL);
        CHECK(GetLastError() == ERROR_NOACCESS);

        SetLastError(0);
        CHECK(SizeofResource(NULL, (HRSRC)(two + 4096)) == 0);
        CHECK(GetLastError() == ERROR_NOACCESS);

        /* Straddling 16-byte IMAGE_RESOURCE_DATA_ENTRY (8 bytes readable, 8 bytes NOACCESS) */
        memset(two + 4088, 0, 8);
        SetLastError(0);
        CHECK(LoadResource(NULL, (HRSRC)(two + 4088)) == NULL);
        CHECK(GetLastError() == ERROR_NOACCESS);

        SetLastError(0);
        CHECK(SizeofResource(NULL, (HRSRC)(two + 4088)) == 0);
        CHECK(GetLastError() == ERROR_NOACCESS);

        /* Concurrent VirtualProtect TOCTOU stress on both FindResourceExA/Enum*A and LoadResource/SizeofResource */
        CHECK(VirtualProtect(two + 4096, 4096, PAGE_READWRITE, &oldp));
        strcpy(two + 4096, "NONEXISTENT_RESOURCE_TYPE_H83");
        strcpy(two + 4096 + 64, "NONEXISTENT_RESOURCE_NAME_H83");
        DWORD fake_ent[4] = { 0x1000u, 16u, 0u, 0u };
        memcpy(two + 4096 + 256, fake_ent, sizeof fake_ent);

        FlipCtx fc = { two + 4096, 0 };
        HANDLE fth = CreateThread(NULL, 0, flip_prot_thread, &fc, 0, NULL);
        CHECK(fth != NULL);
        if (fth) {
            DWORD t0 = GetTickCount();
            int iters = 0;
            while (GetTickCount() - t0 < 150 || iters < 200) {
                (void)FindResourceExA(NULL, two + 4096, two + 4096 + 64, 0);
                (void)EnumResourceNamesA(NULL, two + 4096, noop_enum_names, 0);
                (void)EnumResourceLanguagesA(NULL, two + 4096, two + 4096 + 64, noop_enum_langs, 0);
                (void)LoadResource(NULL, (HRSRC)(two + 4096 + 256));
                (void)SizeofResource(NULL, (HRSRC)(two + 4096 + 256));
                iters++;
            }
            InterlockedExchange(&fc.stop, 1);
            CHECK(WaitForSingleObject(fth, 5000) == WAIT_OBJECT_0);
            CloseHandle(fth);
        }

        VirtualFree(two, 0, MEM_RELEASE);
    }

    if (!g_fails) printf("TEST_H83_P0_DLK2_1440 OK\n");
    return g_fails != 0;
}
