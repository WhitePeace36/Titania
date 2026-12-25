/*
 * Wave 1353: Pass-5C GlobalReAlloc/LocalReAlloc + Pass-4B KeyedEvent Alertable Wait +
 * Pass-5D WinINet TLS & guards / WinHTTP CONNECTION_INFO.
 * (SIB5D-5 async mailslots landed in Wave 1348 w1348-core-sibs2.)
 *
 * Pins all 3 verified siblings (Win11 10.0.26100 ground truth):
 *  1. SIB5C-2: GlobalReAlloc/LocalReAlloc hold MEM_BUSY (not mem_handle_lock/tt_nosuspend)
 *     across alloc/copy/zero, deliver guest SEH AV / GUARD_PAGE_VIOLATION cleanly without
 *     deadlocking MEM_BUSY, and prevent concurrent GlobalFree+GlobalAlloc ABA/UAF.
 *  2. SIB4-B6: NtWaitForKeyedEvent & NtReleaseKeyedEvent honor Alertable=TRUE: deliver queued
 *     user APCs and return STATUS_USER_APC (0xC0), honor NtAlertThread (STATUS_ALERTED 0x101),
 *     ignore APCs when Alertable=FALSE, and match an already-present partner with STATUS_SUCCESS.
 *  3. SIB5D-10:
 *     - WinINet: INTERNET_OPTION_SECURITY_CERTIFICATE_STRUCT (32), INTERNET_OPTION_SECURITY_CERTIFICATE (35),
 *       INTERNET_OPTION_SECURITY_KEY_BITNESS (36), INTERNET_OPTION_SERVER_CERT_CHAIN_CONTEXT (105),
 *       plus NULL / PAGE_NOACCESS guards on InternetSetOption timeout, USER_AGENT (41), CONTEXT_VALUE (45).
 *     - WinHTTP: WINHTTP_OPTION_SECURITY_KEY_BITNESS (36) and WINHTTP_OPTION_CONNECTION_INFO (93).
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wininet.h>
#include <wincrypt.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((LONG)0x00000000L)
#endif
#ifndef STATUS_USER_APC
#define STATUS_USER_APC ((LONG)0x000000C0L)
#endif
#ifndef STATUS_ALERTED
#define STATUS_ALERTED ((LONG)0x00000101L)
#endif
#ifndef STATUS_TIMEOUT
#define STATUS_TIMEOUT ((LONG)0x00000102L)
#endif
#ifndef STATUS_PENDING
#define STATUS_PENDING ((LONG)0x00000103L)
#endif
#ifndef STATUS_CANCELLED
#define STATUS_CANCELLED ((LONG)0xC0000120L)
#endif
#ifndef STATUS_GUARD_PAGE_VIOLATION
#define STATUS_GUARD_PAGE_VIOLATION ((DWORD)0x80000001UL)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((DWORD)0xC0000005UL)
#endif
#ifndef INTERNET_OPTION_SERVER_CERT_CHAIN_CONTEXT
#define INTERNET_OPTION_SERVER_CERT_CHAIN_CONTEXT 105
#endif

static int fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fails++; \
    } \
} while (0)

/* ================================================================== 1. SIB5C-2: GlobalReAlloc/LocalReAlloc */

static jmp_buf g_seh_jmp;
static volatile LONG g_seh_armed = 0;
static volatile LONG g_seh_continue_guard = 0;
static volatile DWORD g_seh_code = 0;
static volatile LONG g_seh_hits = 0;

static LONG CALLBACK veh_heap_handler(PEXCEPTION_POINTERS ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (InterlockedCompareExchange(&g_seh_continue_guard, 0, 0) &&
        code == STATUS_GUARD_PAGE_VIOLATION) {
        g_seh_code = code;
        InterlockedIncrement(&g_seh_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (InterlockedCompareExchange(&g_seh_armed, 0, 0) &&
        (code == STATUS_ACCESS_VIOLATION || code == STATUS_GUARD_PAGE_VIOLATION)) {
        g_seh_code = code;
        InterlockedIncrement(&g_seh_hits);
        InterlockedExchange(&g_seh_armed, 0);
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct {
    volatile LONG stop;
    HGLOBAL h;
    volatile LONG ops;
} heap_race_ctx_t;

static DWORD WINAPI heap_lock_racer(void *arg)
{
    heap_race_ctx_t *ctx = (heap_race_ctx_t *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        void *p = GlobalLock(ctx->h);
        if (p) {
            volatile BYTE b = *(const BYTE *)p;
            (void)b;
            GlobalUnlock(ctx->h);
        }
        (void)GlobalSize(ctx->h);
        InterlockedIncrement(&ctx->ops);
    }
    return 0;
}

static DWORD WINAPI heap_free_aba_racer(void *arg)
{
    HGLOBAL *handles = (HGLOBAL *)arg;
    for (int i = 0; i < 64; i++) {
        HGLOBAL h = handles[i];
        if (h) GlobalFree(h);
        HGLOBAL fresh = GlobalAlloc(GMEM_MOVEABLE, 64 + (i % 7) * 32);
        if (fresh) GlobalFree(fresh);
    }
    return 0;
}

static void test_sib5c2_global_local_realloc(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, veh_heap_handler);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    /* 1a. PAGE_NOACCESS inside a moveable GlobalAlloc LFH block (8K -> 32K forces need_alloc+memcpy) -> guest SEH AV, MEM_BUSY cleared cleanly */
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, 8192);
    CHECK(h != NULL, "GlobalAlloc 8K");
    if (h) {
        BYTE *p = (BYTE *)GlobalLock(h);
        CHECK(p != NULL, "GlobalLock 8K");
        if (p) {
            memset(p, 0xA5, 8192);
            uintptr_t page_addr = ((uintptr_t)p + 4096u) & ~(uintptr_t)4095u;
            DWORD old_prot = 0;
            BOOL vp_ok = VirtualProtect((void *)page_addr, 4096, PAGE_NOACCESS, &old_prot);
            CHECK(vp_ok, "VirtualProtect PAGE_NOACCESS on moveable backing");
            GlobalUnlock(h);

            g_seh_code = 0;
            InterlockedExchange(&g_seh_hits, 0);
            int jumped = 0;
            if (setjmp(g_seh_jmp) == 0) {
                InterlockedExchange(&g_seh_armed, 1);
                (void)GlobalReAlloc(h, 32768, GMEM_MOVEABLE | GMEM_ZEROINIT);
                InterlockedExchange(&g_seh_armed, 0);
            } else {
                jumped = 1;
            }
            CHECK(jumped == 1, "GlobalReAlloc on PAGE_NOACCESS must raise guest SEH AV (not crash/succeed)");
            CHECK(g_seh_code == STATUS_ACCESS_VIOLATION, "expected STATUS_ACCESS_VIOLATION, got 0x%08lx", (unsigned long)g_seh_code);

            /* Restore protection and verify MEM_BUSY + mem_handle_lock were cleanly released (no deadlock!) */
            DWORD dummy = 0;
            VirtualProtect((void *)page_addr, 4096, old_prot ? old_prot : PAGE_READWRITE, &dummy);
            CHECK(GlobalSize(h) == 8192, "GlobalSize after SEH AV is still 8192 (got %lu)", (unsigned long)GlobalSize(h));
            HGLOBAL h2 = GlobalReAlloc(h, 32768, GMEM_MOVEABLE | GMEM_ZEROINIT);
            CHECK(h2 == h, "GlobalReAlloc succeeds cleanly after restoring PAGE_READWRITE");
            BYTE *p2 = (BYTE *)GlobalLock(h);
            CHECK(p2 != NULL && p2[0] == 0xA5 && p2[8191] == 0xA5 && p2[8192] == 0 && p2[32767] == 0,
                  "GlobalReAlloc preserved data and zero-filled tail");
            if (p2) GlobalUnlock(h);
            CHECK(GlobalFree(h) == NULL, "GlobalFree after SEH recovery must not deadlock");
        }
    }

    /* 1a2. Locked in-place GlobalReAlloc(..., GMEM_ZEROINIT) on LFH slot with PAGE_NOACCESS grow tail -> SEH AV, size intact, MEM_BUSY cleared */
    HGLOBAL hl = GlobalAlloc(GMEM_MOVEABLE, 8192);
    CHECK(hl != NULL, "GlobalAlloc 8K for locked in-place SEH");
    if (hl) {
        BYTE *pl = (BYTE *)GlobalLock(hl);
        CHECK(pl != NULL, "GlobalLock 8K");
        if (pl) {
            memset(pl, 0x3C, 8192);
            /* Shrink to 1024 inside the same 8 KiB LFH slot so growing back to 8192 is guaranteed in-place! */
            CHECK(GlobalReAlloc(hl, 1024, 0) == hl, "locked in-place shrink 8K -> 1K");
            uintptr_t tail_page = ((uintptr_t)pl + 4096u) & ~(uintptr_t)4095u;
            DWORD old_prot = 0;
            BOOL vp_ok = VirtualProtect((void *)tail_page, 4096, PAGE_NOACCESS, &old_prot);
            CHECK(vp_ok, "VirtualProtect PAGE_NOACCESS on locked grow tail");

            g_seh_code = 0;
            int jumped = 0;
            if (setjmp(g_seh_jmp) == 0) {
                InterlockedExchange(&g_seh_armed, 1);
                (void)GlobalReAlloc(hl, 8192, GMEM_ZEROINIT);
                InterlockedExchange(&g_seh_armed, 0);
            } else {
                jumped = 1;
            }
            CHECK(jumped == 1 && g_seh_code == STATUS_ACCESS_VIOLATION,
                  "locked in-place GlobalReAlloc(ZEROINIT) on PAGE_NOACCESS tail raises AV (jumped=%d code=0x%08lx)",
                  jumped, (unsigned long)g_seh_code);
            DWORD dummy = 0;
            VirtualProtect((void *)tail_page, 4096, old_prot ? old_prot : PAGE_READWRITE, &dummy);
            CHECK(GlobalSize(hl) == 1024, "locked block size stays 1024 after SEH AV (got %lu)", (unsigned long)GlobalSize(hl));
            GlobalUnlock(hl);
            CHECK(GlobalFree(hl) == NULL, "GlobalFree locked block after SEH AV");
        }
    }

    /* 1a3. HEAP_PRIVATE (32 KiB) in-place shrink onto PAGE_NOACCESS split page -> guest SEH AV (never crashes under heap lock!) */
    HGLOBAL hp = GlobalAlloc(GMEM_MOVEABLE, 32768);
    CHECK(hp != NULL, "GlobalAlloc 32K HEAP_PRIVATE");
    if (hp) {
        BYTE *pp = (BYTE *)GlobalLock(hp);
        CHECK(pp != NULL, "GlobalLock 32K HEAP_PRIVATE");
        if (pp) {
            memset(pp, 0x7E, 32768);
            uintptr_t split_page = ((uintptr_t)pp + 4096u) & ~(uintptr_t)4095u;
            DWORD old_prot = 0;
            CHECK(VirtualProtect((void *)split_page, 4096, PAGE_NOACCESS, &old_prot),
                  "VirtualProtect PAGE_NOACCESS on HEAP_PRIVATE page 1");
            GlobalUnlock(hp);

            g_seh_code = 0;
            int jumped = 0;
            if (setjmp(g_seh_jmp) == 0) {
                InterlockedExchange(&g_seh_armed, 1);
                (void)GlobalReAlloc(hp, 4096, 0);
                InterlockedExchange(&g_seh_armed, 0);
            } else {
                jumped = 1;
            }
            CHECK(jumped == 1 && g_seh_code == STATUS_ACCESS_VIOLATION,
                  "HEAP_PRIVATE shrink onto PAGE_NOACCESS split page raises SEH AV (jumped=%d code=0x%08lx)",
                  jumped, (unsigned long)g_seh_code);
            DWORD dummy = 0;
            VirtualProtect((void *)split_page, 4096, old_prot ? old_prot : PAGE_READWRITE, &dummy);
            CHECK(GlobalSize(hp) == 32768, "HEAP_PRIVATE size intact after shrink SEH AV (got %lu)", (unsigned long)GlobalSize(hp));
            CHECK(GlobalFree(hp) == NULL, "GlobalFree HEAP_PRIVATE after shrink SEH AV");
        }
    }

    /* 1b. PAGE_GUARD inside a moveable LocalAlloc LFH block (8K -> 32K forces need_alloc+memcpy) -> STATUS_GUARD_PAGE_VIOLATION + CONTINUE_EXECUTION */
    HLOCAL lh = LocalAlloc(LMEM_MOVEABLE, 8192);
    CHECK(lh != NULL, "LocalAlloc 8K");
    if (lh) {
        BYTE *lp = (BYTE *)LocalLock(lh);
        CHECK(lp != NULL, "LocalLock 8K");
        if (lp) {
            for (int i = 0; i < 8192; i++) lp[i] = (BYTE)(i ^ 0x5A);
            uintptr_t gpage = ((uintptr_t)lp + 4096u) & ~(uintptr_t)4095u;
            DWORD old_prot = 0;
            BOOL vp_ok = VirtualProtect((void *)gpage, 4096, PAGE_READWRITE | PAGE_GUARD, &old_prot);
            CHECK(vp_ok, "VirtualProtect PAGE_GUARD on LocalAlloc backing");
            LocalUnlock(lh);

            g_seh_code = 0;
            InterlockedExchange(&g_seh_hits, 0);
            InterlockedExchange(&g_seh_continue_guard, 1);
            HLOCAL lh2 = LocalReAlloc(lh, 32768, LMEM_MOVEABLE | LMEM_ZEROINIT);
            InterlockedExchange(&g_seh_continue_guard, 0);
            CHECK(g_seh_hits >= 1 && g_seh_code == STATUS_GUARD_PAGE_VIOLATION,
                  "LocalReAlloc on PAGE_GUARD raised STATUS_GUARD_PAGE_VIOLATION (hits=%ld code=0x%08lx)",
                  (long)g_seh_hits, (unsigned long)g_seh_code);
            CHECK(lh2 == lh, "LocalReAlloc completed cleanly after EXCEPTION_CONTINUE_EXECUTION");
            BYTE *lp2 = (BYTE *)LocalLock(lh);
            CHECK(lp2 != NULL && lp2[0] == 0x5A && lp2[4096] == (BYTE)(4096 ^ 0x5A) && lp2[32767] == 0,
                  "LocalReAlloc preserved guarded page contents and zeroed tail");
            if (lp2) LocalUnlock(lh);
            CHECK(LocalFree(lh) == NULL, "LocalFree after PAGE_GUARD recovery");
        }
    }

    /* 1c. Concurrent GlobalReAlloc vs GlobalLock/GlobalUnlock/GlobalSize stress */
    HGLOBAL sh = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 128);
    CHECK(sh != NULL, "GlobalAlloc stress handle");
    if (sh) {
        heap_race_ctx_t rctx = { 0, sh, 0 };
        HANDLE th = CreateThread(NULL, 0, heap_lock_racer, &rctx, 0, NULL);
        CHECK(th != NULL, "CreateThread heap_lock_racer");
        SIZE_T sizes[] = { 32, 512, 4096, 24576, 64, 32768, 128 };
        for (int i = 0; i < 200; i++) {
            HGLOBAL rh = GlobalReAlloc(sh, sizes[i % 7], GMEM_MOVEABLE | GMEM_ZEROINIT);
            CHECK(rh == sh, "concurrent GlobalReAlloc iter %d failed", i);
        }
        InterlockedExchange(&rctx.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(GlobalFree(sh) == NULL, "GlobalFree stress handle");
    }

    /* 1d. Concurrent GlobalReAlloc vs GlobalFree+GlobalAlloc ABA stress */
    HGLOBAL batch[64];
    for (int i = 0; i < 64; i++) batch[i] = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 256);
    HANDLE ft = CreateThread(NULL, 0, heap_free_aba_racer, batch, 0, NULL);
    for (int i = 0; i < 64; i++) {
        /* Either succeeds (before free) or fails cleanly with ERROR_INVALID_HANDLE (after free) — never crashes/UAFs */
        (void)GlobalReAlloc(batch[i], 20480, GMEM_MOVEABLE | GMEM_ZEROINIT);
    }
    if (ft) { WaitForSingleObject(ft, 5000); CloseHandle(ft); }

    if (vh) RemoveVectoredExceptionHandler(vh);
}

/* ================================================================== 2. SIB4-B6: KeyedEvent alertable wait */

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
typedef struct { ULONG Length; HANDLE RootDirectory; UNICODE_STRING_ *ObjectName; ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService; } OBJECT_ATTRIBUTES_;
typedef LONG (WINAPI *NtCreateKeyedEvent_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, ULONG);
typedef LONG (WINAPI *NtWaitForKeyedEvent_t)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *);
typedef LONG (WINAPI *NtReleaseKeyedEvent_t)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *);
typedef LONG (WINAPI *NtAlertThread_t)(HANDLE);

static volatile LONG g_apc_count = 0;
static volatile ULONG_PTR g_apc_arg = 0;
static void CALLBACK ke_apc_proc(ULONG_PTR arg)
{
    g_apc_arg = arg;
    InterlockedIncrement(&g_apc_count);
}

typedef struct {
    HANDLE target_thread;
    HANDLE ready_ev;
    ULONG_PTR apc_arg;
    int do_alert;
    NtAlertThread_t pNtAlertThread;
} ke_waker_ctx_t;

static DWORD WINAPI ke_waker_thread(void *arg)
{
    ke_waker_ctx_t *ctx = (ke_waker_ctx_t *)arg;
    WaitForSingleObject(ctx->ready_ev, 5000);
    Sleep(30);
    if (ctx->do_alert)
        ctx->pNtAlertThread(ctx->target_thread);
    else
        QueueUserAPC(ke_apc_proc, ctx->target_thread, ctx->apc_arg);
    return 0;
}

typedef struct {
    HANDLE hKE;
    void *key;
    HANDLE ready_ev;
    NtReleaseKeyedEvent_t pRelease;
    LONG result;
} ke_partner_ctx_t;

static DWORD WINAPI ke_partner_thread(void *arg)
{
    ke_partner_ctx_t *ctx = (ke_partner_ctx_t *)arg;
    SetEvent(ctx->ready_ev);
    ctx->result = ctx->pRelease(ctx->hKE, ctx->key, FALSE, NULL);
    return 0;
}

static void test_sib4b6_keyed_event_alertable(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NtCreateKeyedEvent_t pCreate = nt ? (NtCreateKeyedEvent_t)GetProcAddress(nt, "NtCreateKeyedEvent") : NULL;
    NtWaitForKeyedEvent_t pWait = nt ? (NtWaitForKeyedEvent_t)GetProcAddress(nt, "NtWaitForKeyedEvent") : NULL;
    NtReleaseKeyedEvent_t pRelease = nt ? (NtReleaseKeyedEvent_t)GetProcAddress(nt, "NtReleaseKeyedEvent") : NULL;
    NtAlertThread_t pAlert = nt ? (NtAlertThread_t)GetProcAddress(nt, "NtAlertThread") : NULL;
    CHECK(pCreate && pWait && pRelease && pAlert, "resolve KeyedEvent/NtAlertThread exports");
    if (!pCreate || !pWait || !pRelease || !pAlert) return;

    HANDLE hKE = NULL;
    LONG st = pCreate(&hKE, 0x000F0003 /* KEYEDEVENT_ALL_ACCESS */, NULL, 0);
    CHECK(st == STATUS_SUCCESS && hKE != NULL, "NtCreateKeyedEvent st=0x%08lx", (unsigned long)st);
    if (st != STATUS_SUCCESS || !hKE) return;

    HANDLE cur_dup = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &cur_dup, THREAD_ALL_ACCESS, FALSE, 0);
    CHECK(cur_dup != NULL, "DuplicateHandle(GetCurrentThread)");

    HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    int key_storage = 0;
    void *key = (void *)((uintptr_t)&key_storage & ~(uintptr_t)1);
    LARGE_INTEGER long_to, short_to, zero_to;
    long_to.QuadPart = -50000000LL;  /* 5 s */
    short_to.QuadPart = -500000LL;   /* 50 ms */
    zero_to.QuadPart = 0;

    /* 3a. Blocked NtWaitForKeyedEvent(Alertable=TRUE) woken immediately by QueueUserAPC -> STATUS_USER_APC */
    InterlockedExchange(&g_apc_count, 0);
    g_apc_arg = 0;
    ResetEvent(ready);
    ke_waker_ctx_t wctx = { cur_dup, ready, (ULONG_PTR)0x1353A1u, 0, pAlert };
    HANDLE wt = CreateThread(NULL, 0, ke_waker_thread, &wctx, 0, NULL);
    SetEvent(ready);
    DWORD t0 = GetTickCount();
    st = pWait(hKE, key, TRUE, &long_to);
    DWORD dt = GetTickCount() - t0;
    if (wt) { WaitForSingleObject(wt, 5000); CloseHandle(wt); }
    CHECK(st == STATUS_USER_APC, "NtWaitForKeyedEvent(alertable=TRUE) expected STATUS_USER_APC, got 0x%08lx", (unsigned long)st);
    CHECK(g_apc_count == 1 && g_apc_arg == (ULONG_PTR)0x1353A1u, "APC ran with exact arg (cnt=%ld arg=0x%lx)", (long)g_apc_count, (unsigned long)g_apc_arg);
    CHECK(dt < 2000, "NtWaitForKeyedEvent woke immediately on APC (dt=%lu ms)", (unsigned long)dt);

    /* 3b. Blocked NtReleaseKeyedEvent(Alertable=TRUE) woken immediately by QueueUserAPC -> STATUS_USER_APC */
    InterlockedExchange(&g_apc_count, 0);
    g_apc_arg = 0;
    ResetEvent(ready);
    wctx.apc_arg = (ULONG_PTR)0x1353B2u;
    wctx.do_alert = 0;
    wt = CreateThread(NULL, 0, ke_waker_thread, &wctx, 0, NULL);
    SetEvent(ready);
    t0 = GetTickCount();
    st = pRelease(hKE, key, TRUE, &long_to);
    dt = GetTickCount() - t0;
    if (wt) { WaitForSingleObject(wt, 5000); CloseHandle(wt); }
    CHECK(st == STATUS_USER_APC, "NtReleaseKeyedEvent(alertable=TRUE) expected STATUS_USER_APC, got 0x%08lx", (unsigned long)st);
    CHECK(g_apc_count == 1 && g_apc_arg == (ULONG_PTR)0x1353B2u, "Release APC ran with exact arg");
    CHECK(dt < 2000, "NtReleaseKeyedEvent woke immediately on APC (dt=%lu ms)", (unsigned long)dt);

    /* 3c. Pre-queued APC with Alertable=TRUE + Timeout=0 -> delivers APC and returns STATUS_USER_APC */
    InterlockedExchange(&g_apc_count, 0);
    g_apc_arg = 0;
    CHECK(QueueUserAPC(ke_apc_proc, GetCurrentThread(), (ULONG_PTR)0x1353C3u) != 0, "QueueUserAPC self");
    st = pWait(hKE, key, TRUE, &zero_to);
    CHECK(st == STATUS_USER_APC && g_apc_count == 1 && g_apc_arg == (ULONG_PTR)0x1353C3u,
          "pre-queued APC + zero timeout -> STATUS_USER_APC (st=0x%08lx cnt=%ld)", (unsigned long)st, (long)g_apc_count);

    /* 3d. Non-alertable wait ignores queued APC and times out; SleepEx(0, TRUE) delivers it afterwards */
    InterlockedExchange(&g_apc_count, 0);
    g_apc_arg = 0;
    CHECK(QueueUserAPC(ke_apc_proc, GetCurrentThread(), (ULONG_PTR)0x1353D4u) != 0, "QueueUserAPC self #2");
    st = pWait(hKE, key, FALSE, &short_to);
    CHECK(st == STATUS_TIMEOUT && g_apc_count == 0,
          "non-alertable NtWaitForKeyedEvent ignores APC (st=0x%08lx cnt=%ld)", (unsigned long)st, (long)g_apc_count);
    DWORD sr = SleepEx(0, TRUE);
    CHECK(sr == WAIT_IO_COMPLETION && g_apc_count == 1 && g_apc_arg == (ULONG_PTR)0x1353D4u,
          "APC remained queued for SleepEx(0, TRUE)");

    /* 3e. NtAlertThread wakes alertable NtWaitForKeyedEvent with STATUS_ALERTED (0x101) */
    ResetEvent(ready);
    wctx.do_alert = 1;
    wt = CreateThread(NULL, 0, ke_waker_thread, &wctx, 0, NULL);
    SetEvent(ready);
    t0 = GetTickCount();
    st = pWait(hKE, key, TRUE, &long_to);
    dt = GetTickCount() - t0;
    if (wt) { WaitForSingleObject(wt, 5000); CloseHandle(wt); }
    CHECK(st == STATUS_ALERTED && dt < 2000, "NtAlertThread wakes alertable keyed wait with STATUS_ALERTED (st=0x%08lx dt=%lu)", (unsigned long)st, (unsigned long)dt);

    /* 3f. Already-waiting partner + Alertable=TRUE + pre-queued APC -> matches partner (STATUS_SUCCESS), leaves APC queued */
    ResetEvent(ready);
    ke_partner_ctx_t pctx = { hKE, key, ready, pRelease, -1 };
    HANDLE pt = CreateThread(NULL, 0, ke_partner_thread, &pctx, 0, NULL);
    WaitForSingleObject(ready, 5000);
    Sleep(30); /* let partner park in NtReleaseKeyedEvent */
    InterlockedExchange(&g_apc_count, 0);
    g_apc_arg = 0;
    CHECK(QueueUserAPC(ke_apc_proc, GetCurrentThread(), (ULONG_PTR)0x1353F6u) != 0, "QueueUserAPC self #3");
    st = pWait(hKE, key, TRUE, &long_to);
    if (pt) { WaitForSingleObject(pt, 5000); CloseHandle(pt); }
    CHECK(st == STATUS_SUCCESS && pctx.result == STATUS_SUCCESS && g_apc_count == 0,
          "immediate partner match returns STATUS_SUCCESS without running APC (st=0x%08lx pr=0x%08lx cnt=%ld)",
          (unsigned long)st, (unsigned long)pctx.result, (long)g_apc_count);
    CHECK(SleepEx(0, TRUE) == WAIT_IO_COMPLETION && g_apc_count == 1 && g_apc_arg == (ULONG_PTR)0x1353F6u,
          "queued APC delivered by subsequent SleepEx(0, TRUE)");

    CloseHandle(ready);
    if (cur_dup) CloseHandle(cur_dup);
    CloseHandle(hKE);
}

/* ================================================================== 4. SIB5D-10: WinINet & WinHTTP */

#if !defined(_WIN64)
#pragma pack(push, 4)
#endif
typedef struct {
    DWORD cbSize;
    SOCKADDR_STORAGE LocalAddress;
    SOCKADDR_STORAGE RemoteAddress;
} WINHTTP_CONNECTION_INFO_;
#if !defined(_WIN64)
#pragma pack(pop)
#endif

typedef LPVOID (WINAPI *WinHttpOpen_t)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
typedef LPVOID (WINAPI *WinHttpConnect_t)(LPVOID, LPCWSTR, WORD, DWORD);
typedef LPVOID (WINAPI *WinHttpOpenRequest_t)(LPVOID, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
typedef BOOL   (WINAPI *WinHttpSendRequest_t)(LPVOID, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);
typedef BOOL   (WINAPI *WinHttpReceiveResponse_t)(LPVOID, LPVOID);
typedef BOOL   (WINAPI *WinHttpQueryOption_t)(LPVOID, DWORD, LPVOID, LPDWORD);
typedef BOOL   (WINAPI *WinHttpSetOption_t)(LPVOID, DWORD, LPVOID, DWORD);
typedef BOOL   (WINAPI *WinHttpCloseHandle_t)(LPVOID);

static void test_sib5d10_wininet_guards_and_tls(int https_port)
{
    HINTERNET ses = InternetOpenA("w1353-agent", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(ses != NULL, "InternetOpenA");
    if (!ses) return;

    /* 4a. InternetSetOption NULL & PAGE_NOACCESS guards on timeout, USER_AGENT (41), CONTEXT_VALUE (45) */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");

    SetLastError(0);
    CHECK(!InternetSetOptionA(ses, INTERNET_OPTION_USER_AGENT, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "InternetSetOptionA(USER_AGENT, NULL, 0) fails safely with ERROR_INVALID_PARAMETER");
    SetLastError(0);
    CHECK(!InternetSetOptionW(ses, INTERNET_OPTION_USER_AGENT, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "InternetSetOptionW(USER_AGENT, NULL, 0) fails safely with ERROR_INVALID_PARAMETER");
    SetLastError(0);
    CHECK(!InternetSetOptionA(ses, INTERNET_OPTION_USER_AGENT, "ok", 0) && GetLastError() == ERROR_INVALID_PARAMETER,   /* Win11 26100 (wave_1353:506) */
          "InternetSetOptionA(USER_AGENT, 'ok', 0) fails with ERROR_INVALID_PARAMETER");
    if (noacc) {
        SetLastError(0);
        CHECK(!InternetSetOptionA(ses, INTERNET_OPTION_USER_AGENT, noacc, 4) && GetLastError() == ERROR_INVALID_PARAMETER,
              "InternetSetOptionA(USER_AGENT, PAGE_NOACCESS, 4) fails safely");
        SetLastError(0);
        CHECK(!InternetSetOptionW(ses, INTERNET_OPTION_USER_AGENT, noacc, 4) && GetLastError() == ERROR_INVALID_PARAMETER,
              "InternetSetOptionW(USER_AGENT, PAGE_NOACCESS, 4) fails safely");
        SetLastError(0);
        CHECK(!InternetSetOptionA(ses, INTERNET_OPTION_RECEIVE_TIMEOUT, noacc, 4) && GetLastError() == ERROR_INVALID_PARAMETER,
              "InternetSetOptionA(RECEIVE_TIMEOUT, PAGE_NOACCESS, 4) fails safely");
        SetLastError(0);
        CHECK(!InternetSetOptionA(ses, INTERNET_OPTION_CONTEXT_VALUE, noacc, sizeof(DWORD_PTR)) && GetLastError() == ERROR_INVALID_PARAMETER,
              "InternetSetOptionA(CONTEXT_VALUE, PAGE_NOACCESS) fails safely");
    }
    /* Valid USER_AGENT update still works (including Win11 len=1 NUL-terminated string parity) */
    CHECK(InternetSetOptionA(ses, INTERNET_OPTION_USER_AGENT, "w1353-updated", 13), "InternetSetOptionA(USER_AGENT, valid)");
    char ua[64] = {};
    DWORD ualen = sizeof ua;
    CHECK(InternetQueryOptionA(ses, INTERNET_OPTION_USER_AGENT, ua, &ualen) && strcmp(ua, "w1353-updated") == 0,
          "InternetQueryOptionA(USER_AGENT) reflects update ('%s')", ua);
    CHECK(InternetSetOptionA(ses, INTERNET_OPTION_USER_AGENT, "w1353-len1", 1), "InternetSetOptionA(USER_AGENT, len=1)");
    ualen = sizeof ua;
    CHECK(InternetQueryOptionA(ses, INTERNET_OPTION_USER_AGENT, ua, &ualen) && strcmp(ua, "w1353-len1") == 0,
          "InternetQueryOptionA(USER_AGENT) preserves full NUL-terminated string on len=1 ('%s')", ua);
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);

    /* 4b. WinINet TLS options (32, 35, 36, 105) on completed HTTPS request */
    if (https_port > 0) {
        HINTERNET con = InternetConnectA(ses, "127.0.0.1", (INTERNET_PORT)https_port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
        CHECK(con != NULL, "InternetConnectA HTTPS:%d", https_port);
        if (con) {
            HINTERNET req = HttpOpenRequestA(con, "GET", "/hello", NULL, NULL, NULL,
                                             INTERNET_FLAG_SECURE | INTERNET_FLAG_RELOAD |
                                             INTERNET_FLAG_IGNORE_CERT_CN_INVALID | INTERNET_FLAG_IGNORE_CERT_DATE_INVALID, 0);
            CHECK(req != NULL, "HttpOpenRequestA HTTPS");
            if (req) {
                DWORD sf = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
                InternetSetOptionA(req, INTERNET_OPTION_SECURITY_FLAGS, &sf, sizeof sf);
                BOOL sent = HttpSendRequestA(req, NULL, 0, NULL, 0);
                CHECK(sent, "HttpSendRequestA HTTPS:%d", https_port);
                if (sent) {
                    /* Option 36: INTERNET_OPTION_SECURITY_KEY_BITNESS */
                    DWORD bits = 0, blen = sizeof bits;
                    CHECK(InternetQueryOptionA(req, INTERNET_OPTION_SECURITY_KEY_BITNESS, &bits, &blen) && blen == 4 && bits >= 128,
                          "WinINet SECURITY_KEY_BITNESS (36) bits=%lu len=%lu", (unsigned long)bits, (unsigned long)blen);

                    /* Option 105: INTERNET_OPTION_SERVER_CERT_CHAIN_CONTEXT */
                    PCCERT_CHAIN_CONTEXT chain = NULL;
                    DWORD clen = 0;
                    CHECK(!InternetQueryOptionA(req, INTERNET_OPTION_SERVER_CERT_CHAIN_CONTEXT, NULL, &clen) &&
                          GetLastError() == ERROR_INSUFFICIENT_BUFFER && clen == sizeof(void *),
                          "WinINet SERVER_CERT_CHAIN_CONTEXT (105) size query (clen=%lu)", (unsigned long)clen);
                    CHECK(InternetQueryOptionA(req, INTERNET_OPTION_SERVER_CERT_CHAIN_CONTEXT, &chain, &clen) &&
                          chain != NULL && chain->cChain > 0,
                          "WinINet SERVER_CERT_CHAIN_CONTEXT (105) returns valid chain");
                    if (chain) CertFreeCertificateChain(chain);

                    /* Option 32: INTERNET_OPTION_SECURITY_CERTIFICATE_STRUCT (A and W both return ANSI strings!) */
                    struct {
                        FILETIME ftExpiry, ftStart;
                        char *lpszSubjectInfo, *lpszIssuerInfo, *lpszProtocolName, *lpszSignatureAlgName, *lpszEncryptionAlgName;
                        DWORD dwKeySize;
                    } ci;
                    DWORD cilen = 0;
                    CHECK(!InternetQueryOptionW(req, INTERNET_OPTION_SECURITY_CERTIFICATE_STRUCT, NULL, &cilen) &&
                          GetLastError() == ERROR_INSUFFICIENT_BUFFER && cilen == sizeof(ci),
                          "WinINet SECURITY_CERTIFICATE_STRUCT (32) size query (cilen=%lu)", (unsigned long)cilen);
                    memset(&ci, 0x55, sizeof ci);
                    CHECK(InternetQueryOptionW(req, INTERNET_OPTION_SECURITY_CERTIFICATE_STRUCT, &ci, &cilen) && cilen == sizeof(ci),
                          "WinINet SECURITY_CERTIFICATE_STRUCT (32) W query");
                    CHECK(ci.lpszSubjectInfo && strlen(ci.lpszSubjectInfo) > 0 &&
                          ci.lpszIssuerInfo && strlen(ci.lpszIssuerInfo) > 0 &&
                          !ci.lpszProtocolName && !ci.lpszSignatureAlgName && !ci.lpszEncryptionAlgName &&
                          ci.dwKeySize >= 128,
                          "WinINet SECURITY_CERTIFICATE_STRUCT fields valid (bits=%lu)", (unsigned long)ci.dwKeySize);
                    if (ci.lpszSubjectInfo) LocalFree(ci.lpszSubjectInfo);
                    if (ci.lpszIssuerInfo) LocalFree(ci.lpszIssuerInfo);

                    /* Option 35: INTERNET_OPTION_SECURITY_CERTIFICATE (A and W return identical narrow string) */
                    char cstrA[1024] = {}, cstrW[1024] = {};
                    DWORD lenA = sizeof cstrA, lenW = sizeof cstrW;
                    CHECK(InternetQueryOptionA(req, INTERNET_OPTION_SECURITY_CERTIFICATE, cstrA, &lenA) &&
                          strstr(cstrA, "Subject:\r\n") && strstr(cstrA, "Privacy Strength:\t"),
                          "WinINet SECURITY_CERTIFICATE (35) A query");
                    CHECK(InternetQueryOptionW(req, INTERNET_OPTION_SECURITY_CERTIFICATE, cstrW, &lenW) &&
                          lenA == lenW && strcmp(cstrA, cstrW) == 0,
                          "WinINet SECURITY_CERTIFICATE (35) W matches A");
                }
                InternetCloseHandle(req);
            }
            InternetCloseHandle(con);
        }
    }
    InternetCloseHandle(ses);
}

static void test_sib5d10_winhttp_conn_info(int http_port, int https_port)
{
    HMODULE wh = LoadLibraryA("winhttp.dll");
    CHECK(wh != NULL, "LoadLibraryA(winhttp.dll)");
    if (!wh) return;
    WinHttpOpen_t pOpen = (WinHttpOpen_t)GetProcAddress(wh, "WinHttpOpen");
    WinHttpConnect_t pConnect = (WinHttpConnect_t)GetProcAddress(wh, "WinHttpConnect");
    WinHttpOpenRequest_t pOpenReq = (WinHttpOpenRequest_t)GetProcAddress(wh, "WinHttpOpenRequest");
    WinHttpSendRequest_t pSend = (WinHttpSendRequest_t)GetProcAddress(wh, "WinHttpSendRequest");
    WinHttpReceiveResponse_t pRecv = (WinHttpReceiveResponse_t)GetProcAddress(wh, "WinHttpReceiveResponse");
    WinHttpQueryOption_t pQuery = (WinHttpQueryOption_t)GetProcAddress(wh, "WinHttpQueryOption");
    WinHttpSetOption_t pSet = (WinHttpSetOption_t)GetProcAddress(wh, "WinHttpSetOption");
    WinHttpCloseHandle_t pClose = (WinHttpCloseHandle_t)GetProcAddress(wh, "WinHttpCloseHandle");
    CHECK(pOpen && pConnect && pOpenReq && pSend && pRecv && pQuery && pSet && pClose, "resolve winhttp exports");
    if (!pOpen || !pConnect || !pOpenReq || !pSend || !pRecv || !pQuery || !pSet || !pClose) return;

    int port = http_port > 0 ? http_port : https_port;
    int use_tls = (http_port <= 0 && https_port > 0);
    if (port <= 0) { FreeLibrary(wh); return; }

    LPVOID ses = pOpen(L"w1353-wh", 1 /* WINHTTP_ACCESS_TYPE_NO_PROXY */, NULL, NULL, 0);
    LPVOID con = ses ? pConnect(ses, L"127.0.0.1", (WORD)port, 0) : NULL;
    LPVOID req = con ? pOpenReq(con, L"GET", L"/hello", NULL, NULL, NULL, use_tls ? 0x00800000u : 0u) : NULL;
    CHECK(ses && con && req, "WinHttpOpen/Connect/OpenRequest");
    if (req) {
        if (use_tls) {
            DWORD sf = 0x3300u; /* SECURITY_FLAG_IGNORE_ALL_CERT_ERRORS */
            pSet(req, 31, &sf, sizeof sf);
        }
        /* Before send: WINHTTP_OPTION_CONNECTION_INFO (93) -> ERROR_WINHTTP_INCORRECT_HANDLE_STATE (12019) */
        WINHTTP_CONNECTION_INFO_ ci;
        DWORD clen = sizeof ci;
        SetLastError(0);
        CHECK(!pQuery(req, 93, &ci, &clen) && GetLastError() == 12019 /* ERROR_WINHTTP_INCORRECT_HANDLE_STATE */,
              "WinHttpQueryOption(CONNECTION_INFO) before send fails with INCORRECT_HANDLE_STATE (gle=%lu)", (unsigned long)GetLastError());

        /* Send request */
        CHECK(pSend(req, NULL, 0, NULL, 0, 0, 0), "WinHttpSendRequest");

        /* Size query -> ERROR_INSUFFICIENT_BUFFER, clen == sizeof(WINHTTP_CONNECTION_INFO_) (264) */
        clen = 0;
        SetLastError(0);
        CHECK(!pQuery(req, 93, &ci, &clen) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && clen == sizeof(ci),
              "WinHttpQueryOption(CONNECTION_INFO) size query (clen=%lu expected=%lu)", (unsigned long)clen, (unsigned long)sizeof(ci));

        /* Full query after send */
        memset(&ci, 0, sizeof ci);
        clen = sizeof ci;
        CHECK(pQuery(req, 93, &ci, &clen) && clen == sizeof(ci) && ci.cbSize == sizeof(ci),
              "WinHttpQueryOption(CONNECTION_INFO) after send (cbSize=%lu)", (unsigned long)ci.cbSize);
        const struct sockaddr_in *rem = (const struct sockaddr_in *)&ci.RemoteAddress;
        const struct sockaddr_in *loc = (const struct sockaddr_in *)&ci.LocalAddress;
        CHECK(rem->sin_family == AF_INET && ntohs(rem->sin_port) == (WORD)port && rem->sin_addr.s_addr == htonl(INADDR_LOOPBACK),
              "RemoteAddress == 127.0.0.1:%d (fam=%u port=%u)", port, (unsigned)rem->sin_family, (unsigned)ntohs(rem->sin_port));
        CHECK(loc->sin_family == AF_INET && ntohs(loc->sin_port) != 0 && loc->sin_addr.s_addr == htonl(INADDR_LOOPBACK),
              "LocalAddress == 127.0.0.1:<ephemeral> (fam=%u port=%u)", (unsigned)loc->sin_family, (unsigned)ntohs(loc->sin_port));

        /* Also after WinHttpReceiveResponse */
        CHECK(pRecv(req, NULL), "WinHttpReceiveResponse");
        memset(&ci, 0, sizeof ci);
        clen = sizeof ci;
        CHECK(pQuery(req, 93, &ci, &clen) && ci.cbSize == sizeof(ci) && rem->sin_family == AF_INET && ntohs(rem->sin_port) == (WORD)port,
              "WinHttpQueryOption(CONNECTION_INFO) after ReceiveResponse");

        pClose(req);
    }

    /* Also verify WINHTTP_OPTION_SECURITY_KEY_BITNESS (36) on HTTPS */
    if (https_port > 0 && ses) {
        LPVOID scon = pConnect(ses, L"127.0.0.1", (WORD)https_port, 0);
        LPVOID sreq = scon ? pOpenReq(scon, L"GET", L"/hello", NULL, NULL, NULL, 0x00800000u) : NULL;
        if (sreq) {
            DWORD sf = 0x3300u;
            pSet(sreq, 31, &sf, sizeof sf);
            CHECK(pSend(sreq, NULL, 0, NULL, 0, 0, 0) && pRecv(sreq, NULL), "WinHttp HTTPS send/recv");
            DWORD bits = 0, blen = sizeof bits;
            CHECK(pQuery(sreq, 36, &bits, &blen) && blen == 4 && bits >= 128,
                  "WinHttp SECURITY_KEY_BITNESS (36) bits=%lu", (unsigned long)bits);
            WINHTTP_CONNECTION_INFO_ sci;
            DWORD sclen = sizeof sci;
            memset(&sci, 0, sizeof sci);
            CHECK(pQuery(sreq, 93, &sci, &sclen) && sci.cbSize == sizeof(sci) &&
                  ((const struct sockaddr_in *)&sci.RemoteAddress)->sin_family == AF_INET &&
                  ntohs(((const struct sockaddr_in *)&sci.RemoteAddress)->sin_port) == (WORD)https_port,
                  "WinHttp CONNECTION_INFO (93) on HTTPS:%d", https_port);
            pClose(sreq);
        }
        if (scon) pClose(scon);
    }

    if (con) pClose(con);
    if (ses) pClose(ses);
    FreeLibrary(wh);
}

int main(int argc, char **argv)
{
    int http_port = argc > 1 ? atoi(argv[1]) : 0;
    int https_port = argc > 2 ? atoi(argv[2]) : 0;

    test_sib5c2_global_local_realloc();
    test_sib4b6_keyed_event_alertable();
    test_sib5d10_wininet_guards_and_tls(https_port);
    test_sib5d10_winhttp_conn_info(http_port, https_port);

    if (!fails) {
        printf("WAVE_1353_HEAP_WEB_MAILSLOT_SIBLINGS OK\n");
        return 0;
    }
    fprintf(stderr, "WAVE_1353_HEAP_WEB_MAILSLOT_SIBLINGS FAILED (%d failures)\n", fails);
    return 1;
}
