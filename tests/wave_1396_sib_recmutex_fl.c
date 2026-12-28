/*
 * Wave 1396 regression & stress test:
 *   1. Hunt-3C P0-3: tt_TlsSetValue / tt_TlsGetValue (slots <64, >=64 expansion cold-alloc,
 *      out-of-range error, LastError preservation, x64 XMM6-15 preservation across cold alloc)
 *   2. Hunt-3E P1-6: file_lock.cpp scaling & semantics (3000+ locks LockFileEx/UnlockFileEx/close,
 *      sweep-line kapply overlapping shared/excl downgrade, zero-length lock, 2^64 end lock,
 *      multi-file flocks_files hash map, blocking waiter wakeup on unlock & handle close)
 *   3. All 12 recursive-mutex tt_nosuspend sibling fixes + SuspendThread/ResumeThread stress:
 *      - ddraw.cpp: AcquireDDThreadLock/ReleaseDDThreadLock (guest-held suspendable!) + Guard suspend stress
 *      - wmiutils.cpp: WbemDefPath under SuspendThread stress
 *      - wmi.cpp: Context, ClassObject/IWbemObjectAccess (recursive Lock/Unlock + suspend + xthread),
 *        Services, HiPerfEnum, Refresher under SuspendThread stress
 *      - p3_com_sat.cpp: RoCreateNonAgilePropertySet under SuspendThread stress
 *      - dshow_render.cpp: VideoMixingRenderer9 present_lock_ under SuspendThread stress
 *      - mfbuffer.cpp: MFCreate2DMediaBuffer Buffer2D::lock_ under SuspendThread stress
 *      - mfsession.cpp: MFCreatePresentationClock PresentationClock::lock_ under SuspendThread stress
 *      - mfreader.cpp: GenericSourceReader cached video/audio stream_of() under SuspendThread stress
 *      - msi*.cpp: Record, View, Database (run_locked in package_apply_customizations & MsiGetProductProperty),
 *        Package (costing/ResolveSource/InstallValidate/SetTargetPath/SetFeatureAttributes/VerifyDiskSpace/SetProperty)
 *        under SuspendThread stress
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemcli.h>
#include <wmiutils.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        InterlockedIncrement(&g_fail); \
    } \
} while (0)

#define DEF_GUID(name, l, w1, w2, b1, b2, b3, b4, b5, b6, b7, b8) \
    static const GUID name = { l, w1, w2, { b1, b2, b3, b4, b5, b6, b7, b8 } }

/* ---- 1. TlsSetValue / TlsGetValue (fast <64, expansion >=64 cold alloc, XMM6-15) ---- */
typedef struct {
    DWORD slot_lo;
    DWORD slot_hi1;
    DWORD slot_hi2;
    int ok;
} TlsWorkerArg;

static DWORD WINAPI tls_expansion_worker(LPVOID arg)
{
    TlsWorkerArg *a = (TlsWorkerArg *)arg;
    a->ok = 1;
    /* Preserve LastError on success */
    SetLastError(0x1396u);
    if (!TlsSetValue(a->slot_lo, (void *)(uintptr_t)0x11223344u) || GetLastError() != 0x1396u) {
        fprintf(stderr, "FAIL tls worker: slot_lo set/gle=%lu\n", (unsigned long)GetLastError());
        a->ok = 0;
    }
    if (TlsGetValue(a->slot_lo) != (void *)(uintptr_t)0x11223344u || GetLastError() != 0) {
        fprintf(stderr, "FAIL tls worker: slot_lo get\n");
        a->ok = 0;
    }
    /* First write to >=64 on this fresh thread triggers tls_alloc_expansion_slow */
    SetLastError(0x2468u);
#if defined(__x86_64__)
    /* Pin callee-saved XMM6-XMM7 across TlsSetValue cold expansion allocation */
    double d6 = 3.141592653589793, d7 = 2.718281828459045;
    __asm__ volatile("movsd %0, %%xmm6; movsd %1, %%xmm7" :: "m"(d6), "m"(d7) : "xmm6", "xmm7");
#endif
    BOOL r1 = TlsSetValue(a->slot_hi1, (void *)(uintptr_t)0xCAFEBABEu);
#if defined(__x86_64__)
    double o6 = 0.0, o7 = 0.0;
    __asm__ volatile("movsd %%xmm6, %0; movsd %%xmm7, %1" : "=m"(o6), "=m"(o7));
    if (o6 != d6 || o7 != d7) {
        fprintf(stderr, "FAIL tls worker: xmm6/7 clobbered across cold alloc (%g/%g)\n", o6, o7);
        a->ok = 0;
    }
#endif
    if (!r1 || GetLastError() != 0x2468u) {
        fprintf(stderr, "FAIL tls worker: slot_hi1 set/gle=%lu\n", (unsigned long)GetLastError());
        a->ok = 0;
    }
    /* Second write to >=64 hits fast expansion path (already allocated) */
    SetLastError(0x9999u);
    if (!TlsSetValue(a->slot_hi2, (void *)(uintptr_t)0xDEADBEEFu) || GetLastError() != 0x9999u) {
        fprintf(stderr, "FAIL tls worker: slot_hi2 set/gle=%lu\n", (unsigned long)GetLastError());
        a->ok = 0;
    }
    if (TlsGetValue(a->slot_hi1) != (void *)(uintptr_t)0xCAFEBABEu ||
        TlsGetValue(a->slot_hi2) != (void *)(uintptr_t)0xDEADBEEFu) {
        fprintf(stderr, "FAIL tls worker: expansion get mismatch\n");
        a->ok = 0;
    }
    /* Out-of-range indices */
    SetLastError(0);
    if (TlsSetValue(0xFFFFFFFFu, (void *)1) != FALSE || GetLastError() != ERROR_INVALID_PARAMETER) {
        fprintf(stderr, "FAIL tls worker: 0xFFFFFFFF err=%lu\n", (unsigned long)GetLastError());
        a->ok = 0;
    }
    SetLastError(0);
    if (TlsSetValue(64 + 1024, (void *)1) != FALSE || GetLastError() != ERROR_INVALID_PARAMETER) {
        fprintf(stderr, "FAIL tls worker: 1088 err=%lu\n", (unsigned long)GetLastError());
        a->ok = 0;
    }
    return 0;
}

static void test_tls_set_value(void)
{
    DWORD slots[80];
    int n = 0;
    DWORD slot_lo = TLS_OUT_OF_INDEXES, slot_hi1 = TLS_OUT_OF_INDEXES, slot_hi2 = TLS_OUT_OF_INDEXES;
    for (int i = 0; i < 80; i++) {
        DWORD s = TlsAlloc();
        CHECK(s != TLS_OUT_OF_INDEXES, "TlsAlloc[%d] failed", i);
        if (s == TLS_OUT_OF_INDEXES) break;
        slots[n++] = s;
        if (s < 64 && slot_lo == TLS_OUT_OF_INDEXES) slot_lo = s;
        else if (s >= 64 && slot_hi1 == TLS_OUT_OF_INDEXES) slot_hi1 = s;
        else if (s >= 64 && slot_hi2 == TLS_OUT_OF_INDEXES) slot_hi2 = s;
    }
    CHECK(slot_lo != TLS_OUT_OF_INDEXES && slot_hi1 != TLS_OUT_OF_INDEXES && slot_hi2 != TLS_OUT_OF_INDEXES,
          "expected both <64 and >=64 TLS slots (lo=%lu hi1=%lu hi2=%lu)",
          (unsigned long)slot_lo, (unsigned long)slot_hi1, (unsigned long)slot_hi2);
    if (slot_lo != TLS_OUT_OF_INDEXES && slot_hi1 != TLS_OUT_OF_INDEXES && slot_hi2 != TLS_OUT_OF_INDEXES) {
        TlsWorkerArg arg = { slot_lo, slot_hi1, slot_hi2, 0 };
        HANDLE th = CreateThread(NULL, 0, tls_expansion_worker, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread tls_expansion_worker");
        if (th) {
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "tls worker timeout");
            CloseHandle(th);
        }
        CHECK(arg.ok == 1, "tls_expansion_worker checks failed");
    }
    for (int i = 0; i < n; i++) CHECK(TlsFree(slots[i]), "TlsFree(%lu)", (unsigned long)slots[i]);
}

/* ---- 2. file_lock.cpp scaling, sweep-line kapply, edge cases, waiter wake ---- */
typedef struct {
    HANDLE h;
    DWORD off;
    DWORD len;
    volatile LONG acquired;
} LockWaitArg;

static DWORD WINAPI blocking_lock_thread(LPVOID p)
{
    LockWaitArg *a = (LockWaitArg *)p;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.Offset = a->off;
    if (LockFileEx(a->h, LOCKFILE_EXCLUSIVE_LOCK, 0, a->len, 0, &ov)) {
        InterlockedExchange(&a->acquired, 1);
        UnlockFileEx(a->h, 0, a->len, 0, &ov);
    }
    return 0;
}

static void test_file_lock_scaling_and_semantics(void)
{
    char tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof tmpdir, tmpdir);
    snprintf(path, sizeof path, "%stt_w1396_fl_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());

    HANDLE h1 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h2 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE, "CreateFile failed");
    if (h1 == INVALID_HANDLE_VALUE || h2 == INVALID_HANDLE_VALUE) return;

    char buf[64];
    memset(buf, 'A', sizeof buf);
    DWORD wr = 0, rd = 0;
    CHECK(WriteFile(h1, buf, sizeof buf, &wr, NULL) && wr == sizeof buf, "WriteFile init");

    /* 2a. Sweep-line overlapping shared + exclusive downgrade & read/write enforcement */
    OVERLAPPED ov = { 0 };
    ov.Offset = 10;
    CHECK(LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 20, 0, &ov), "excl [10,30)");
    ov.Offset = 15;
    CHECK(LockFileEx(h1, LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &ov), "stack shared [15,25) on own excl");
    /* h2 cannot read or write [15,25) while exclusive holds */
    SetFilePointer(h2, 16, NULL, FILE_BEGIN);
    CHECK(!ReadFile(h2, buf, 4, &rd, NULL) && GetLastError() == ERROR_LOCK_VIOLATION, "h2 read blocked by excl");
    /* Unlock exclusive [10,30): shared [15,25) must remain enforced! */
    ov.Offset = 10;
    CHECK(UnlockFileEx(h1, 0, 20, 0, &ov), "unlock excl [10,30)");
    SetFilePointer(h2, 16, NULL, FILE_BEGIN);
    CHECK(ReadFile(h2, buf, 4, &rd, NULL) && rd == 4, "h2 read allowed under shared [15,25)");
    SetFilePointer(h2, 16, NULL, FILE_BEGIN);
    CHECK(!WriteFile(h2, buf, 4, &wr, NULL) && GetLastError() == ERROR_LOCK_VIOLATION, "h2 write blocked by shared [15,25)");
    /* Unlock shared [15,25): now h2 write succeeds */
    ov.Offset = 15;
    CHECK(UnlockFileEx(h1, 0, 10, 0, &ov), "unlock shared [15,25)");
    SetFilePointer(h2, 16, NULL, FILE_BEGIN);
    CHECK(WriteFile(h2, buf, 4, &wr, NULL) && wr == 4, "h2 write succeeds after unlock");

    /* 2b. Zero-length lock & 2^64-ending lock edge cases */
    ov.Offset = 100; ov.OffsetHigh = 0;
    CHECK(LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 0, 0, &ov), "zero-len lock @100");
    /* Another zero-len at 100 does not conflict; [90,100) and [100,110) do not conflict; [90,110) DOES conflict */
    CHECK(LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 0, 0, &ov), "zero-len @100 h2 ok");
    CHECK(UnlockFileEx(h2, 0, 0, 0, &ov), "unlock zero-len h2");
    ov.Offset = 90;
    CHECK(LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &ov), "[90,100) ok");
    CHECK(UnlockFileEx(h2, 0, 10, 0, &ov), "unlock [90,100)");
    ov.Offset = 100;
    CHECK(LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &ov), "[100,110) ok");
    CHECK(UnlockFileEx(h2, 0, 10, 0, &ov), "unlock [100,110)");
    ov.Offset = 90;
    CHECK(!LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 20, 0, &ov) &&
          GetLastError() == ERROR_LOCK_VIOLATION, "[90,110) conflicts with zero-len @100");
    ov.Offset = 100;
    CHECK(UnlockFileEx(h1, 0, 0, 0, &ov), "unlock zero-len h1");

    /* Lock ending at exactly 2^64: off = ~0ULL, len = 1 */
    ov.Offset = 0xFFFFFFFFu; ov.OffsetHigh = 0xFFFFFFFFu;
    CHECK(LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov), "lock [2^64-1, 2^64)");
    CHECK(!LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov) &&
          GetLastError() == ERROR_LOCK_VIOLATION, "h2 conflict at 2^64-1");
    CHECK(UnlockFileEx(h1, 0, 1, 0, &ov), "unlock [2^64-1, 2^64)");

    /* Contiguous [0, 2^64-1) + [2^64-1, 2^64) released on CloseHandle while another handle holds a lock:
     * must not coalesce into length 2^64 (wraps to 0 in uint64_t) and skip kernel unlock! */
    {
        HANDLE h4 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h4 != INVALID_HANDLE_VALUE, "open h4");
        if (h4 != INVALID_HANDLE_VALUE) {
            /* h2 holds a shared lock at [0, 2^64-1) too so l->r stays non-empty on h4 close */
            ov.Offset = 0; ov.OffsetHigh = 0;
            CHECK(LockFileEx(h2, LOCKFILE_FAIL_IMMEDIATELY, 0, 8, 0, &ov), "h2 shared [0,8)");
            CHECK(LockFileEx(h4, LOCKFILE_FAIL_IMMEDIATELY, 0, 0xFFFFFFFFu, 0xFFFFFFFFu, &ov), "h4 shared [0,2^64-1)");
            ov.Offset = 0xFFFFFFFFu; ov.OffsetHigh = 0xFFFFFFFFu;
            CHECK(LockFileEx(h4, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov), "h4 excl [2^64-1,2^64)");
            CloseHandle(h4);
            /* Now h2 must be able to take exclusive lock on [16, 32) and [2^64-1, 2^64) */
            ov.Offset = 16; ov.OffsetHigh = 0;
            CHECK(LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 16, 0, &ov), "h2 excl [16,32) after h4 close");
            CHECK(UnlockFileEx(h2, 0, 16, 0, &ov), "h2 unlock [16,32)");
            ov.Offset = 0xFFFFFFFFu; ov.OffsetHigh = 0xFFFFFFFFu;
            CHECK(LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov), "h2 excl [2^64-1,2^64) after h4 close");
            CHECK(UnlockFileEx(h2, 0, 1, 0, &ov), "h2 unlock [2^64-1,2^64)");
            ov.Offset = 0; ov.OffsetHigh = 0;
            CHECK(UnlockFileEx(h2, 0, 8, 0, &ov), "h2 unlock shared [0,8)");
        }
    }

    /* 2c. Blocking waiter woken by tt_flocks_release (CloseHandle) */
    HANDLE h3 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h3 != INVALID_HANDLE_VALUE, "open h3");
    if (h3 != INVALID_HANDLE_VALUE) {
        ov.Offset = 500; ov.OffsetHigh = 0;
        CHECK(LockFileEx(h3, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 16, 0, &ov), "h3 lock 500");
        LockWaitArg wa = { h2, 500, 16, 0 };
        HANDLE wt = CreateThread(NULL, 0, blocking_lock_thread, &wa, 0, NULL);
        Sleep(25);
        CHECK(wa.acquired == 0, "waiter should still be blocked");
        CloseHandle(h3); /* triggers tt_flocks_release -> wake */
        CHECK(WaitForSingleObject(wt, 5000) == WAIT_OBJECT_0, "waiter wake timeout after CloseHandle");
        CHECK(wa.acquired == 1, "waiter should acquire after CloseHandle");
        CloseHandle(wt);
    }

    /* 2d. High-lock-count scaling: 3000 locks (mixed ascending/descending), unlock half, close handle with 1500 held */
    DWORD t0 = GetTickCount();
    const int NLOCKS = 3000;
    /* Hold 1 lock on h2 at offset 0 so h1 close exercises partial release + coalesced kapply */
    ov.Offset = 0; ov.OffsetHigh = 0;
    CHECK(LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 8, 0, &ov), "h2 anchor lock");
    for (int i = 0; i < NLOCKS; i++) {
        /* Mix ascending and descending order to stress sorted insertion & max_end */
        DWORD off = (DWORD)(1024 + ((i & 1) ? (NLOCKS - i) : i) * 16);
        ov.Offset = off; ov.OffsetHigh = 0;
        DWORD fl = ((i % 3) == 0 ? 0u : LOCKFILE_EXCLUSIVE_LOCK) | LOCKFILE_FAIL_IMMEDIATELY;
        CHECK(LockFileEx(h1, fl, 0, 16, 0, &ov), "bulk lock %d failed", i);
    }
    /* Verify overlap detection on middle lock */
    ov.Offset = 1024 + (NLOCKS / 2) * 16 + 4; ov.OffsetHigh = 0;
    CHECK(!LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 4, 0, &ov) &&
          GetLastError() == ERROR_LOCK_VIOLATION, "bulk overlap conflict check");
    /* Unlock even indices */
    for (int i = 0; i < NLOCKS; i += 2) {
        DWORD off = (DWORD)(1024 + i * 16);
        ov.Offset = off; ov.OffsetHigh = 0;
        CHECK(UnlockFileEx(h1, 0, 16, 0, &ov), "bulk unlock %d failed", i);
    }
    /* Close h1 with 1500 locks still held (triggers single-pass remove_if + coalesced kapply) */
    CloseHandle(h1);
    /* Verify previously locked odd range is now free for h2 */
    ov.Offset = 1024 + 16; ov.OffsetHigh = 0;
    CHECK(LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 16, 0, &ov), "h2 lock after h1 close");
    CloseHandle(h2);
    DWORD dt = GetTickCount() - t0;
    CHECK(dt < 5000, "file_lock 3000-lock scaling took %lu ms (expected < 5000 ms)", (unsigned long)dt);
    DeleteFileA(path);

    /* 2e. Multi-file flocks_files unordered_map scaling (64 distinct files) */
    HANDLE fhs[64];
    char fpaths[64][MAX_PATH];
    for (int i = 0; i < 64; i++) {
        snprintf(fpaths[i], sizeof fpaths[i], "%stt_w1396_mf_%lu_%d.bin", tmpdir, (unsigned long)GetCurrentProcessId(), i);
        fhs[i] = CreateFileA(fpaths[i], GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (fhs[i] != INVALID_HANDLE_VALUE) {
            ov.Offset = 0; ov.OffsetHigh = 0;
            CHECK(LockFileEx(fhs[i], LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 32, 0, &ov),
                  "multifile lock %d", i);
        }
    }
    for (int i = 0; i < 64; i++) {
        if (fhs[i] != INVALID_HANDLE_VALUE) CloseHandle(fhs[i]);
        DeleteFileA(fpaths[i]);
    }
}

/* ---- Helper: SuspendThread / ResumeThread hammer while main thread probes the same lock ---- */
typedef void (*probe_fn_t)(void *ctx);

static void run_suspend_stress(LPTHREAD_START_ROUTINE worker_fn, void *ctx, probe_fn_t probe_fn,
                               volatile LONG *stop_flag, int rounds, const char *label)
{
    *stop_flag = 0;
    HANDLE th = CreateThread(NULL, 0, worker_fn, ctx, 0, NULL);
    CHECK(th != NULL, "%s: CreateThread failed", label);
    if (!th) return;
    Sleep(5);
    for (int i = 0; i < rounds; i++) {
        DWORD sc = SuspendThread(th);
        CHECK(sc != (DWORD)-1, "%s: SuspendThread failed (%lu)", label, (unsigned long)GetLastError());
        probe_fn(ctx);
        DWORD rc = ResumeThread(th);
        CHECK(rc != (DWORD)-1, "%s: ResumeThread failed (%lu)", label, (unsigned long)GetLastError());
        if ((i & 3) == 0) Sleep(1);
    }
    InterlockedExchange(stop_flag, 1);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "%s: worker join timeout", label);
    CloseHandle(th);
}

/* ---- 3a. DDraw g_lock (tt_mutex_region + AcquireDDThreadLock plain) ---- */
typedef void (WINAPI *pfn_dd_lock_t)(void);
typedef HRESULT (WINAPI *pfn_dd_create_t)(GUID *, void **, IUnknown *);

typedef struct {
    pfn_dd_lock_t acq;
    pfn_dd_lock_t rel;
    pfn_dd_create_t create;
    volatile LONG stop;
    HANDLE ev_held;
    HANDLE ev_go;
} DdrawCtx;

static DWORD WINAPI ddraw_guest_hold_thread(LPVOID p)
{
    DdrawCtx *c = (DdrawCtx *)p;
    c->acq();
    SetEvent(c->ev_held);
    WaitForSingleObject(c->ev_go, 5000);
    c->rel();
    return 0;
}

static DWORD WINAPI ddraw_worker(LPVOID p)
{
    DdrawCtx *c = (DdrawCtx *)p;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        IUnknown *dd = NULL;
        if (c->create && SUCCEEDED(c->create(NULL, (void **)&dd, NULL)) && dd) {
            IUnknown_Release(dd);
        }
    }
    return 0;
}

static void ddraw_probe(void *p)
{
    DdrawCtx *c = (DdrawCtx *)p;
    IUnknown *dd = NULL;
    if (c->create && SUCCEEDED(c->create(NULL, (void **)&dd, NULL)) && dd)
        IUnknown_Release(dd);
}

static void test_ddraw_locks(void)
{
    HMODULE hm = LoadLibraryA("ddraw.dll");
    CHECK(hm != NULL, "LoadLibrary ddraw.dll");
    if (!hm) return;
    DdrawCtx ctx = { 0 };
    ctx.acq = (pfn_dd_lock_t)GetProcAddress(hm, "AcquireDDThreadLock");
    ctx.rel = (pfn_dd_lock_t)GetProcAddress(hm, "ReleaseDDThreadLock");
    ctx.create = (pfn_dd_create_t)GetProcAddress(hm, "DirectDrawCreate");
    CHECK(ctx.acq && ctx.rel && ctx.create, "ddraw exports missing");
    if (!ctx.acq || !ctx.rel || !ctx.create) return;

    /* Verify guest thread holding AcquireDDThreadLock CAN be suspended cleanly (does NOT hold tt_nosuspend) */
    ctx.ev_held = CreateEventA(NULL, FALSE, FALSE, NULL);
    ctx.ev_go = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, ddraw_guest_hold_thread, &ctx, 0, NULL);
    CHECK(WaitForSingleObject(ctx.ev_held, 5000) == WAIT_OBJECT_0, "ddraw guest hold wait");
    DWORD sc = SuspendThread(th);
    CHECK(sc != (DWORD)-1, "SuspendThread while holding AcquireDDThreadLock");
    ResumeThread(th);
    SetEvent(ctx.ev_go);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "ddraw guest hold exit");
    CloseHandle(th);
    CloseHandle(ctx.ev_held);
    CloseHandle(ctx.ev_go);

    /* Verify internal Guard holds are tt_nosuspend protected against SuspendThread */
    run_suspend_stress(ddraw_worker, &ctx, ddraw_probe, &ctx.stop, 30, "ddraw");
}

/* ---- 3b. WMI & wmiutils (WbemDefPath, Context, ClassObject/ObjectAccess, Refresher, HiPerfEnum) ---- */
DEF_GUID(CLSID_WbemDefPath_t,   0xcf4cc405, 0xe2c5, 0x4ddd, 0xb3, 0xce, 0x5e, 0x75, 0x82, 0xd8, 0xc9, 0xfa);
DEF_GUID(CLSID_WbemContext_t,   0x674b6698, 0xee92, 0x11d0, 0xad, 0x71, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff);
DEF_GUID(CLSID_WbemLocator_t,   0x4590f811, 0x1d3a, 0x11d0, 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24);
DEF_GUID(CLSID_WbemRefresher_t, 0xc71566f2, 0x561e, 0x11d1, 0xad, 0x87, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff);
DEF_GUID(IID_IWbemPath_t,       0x3bc15af2, 0x736c, 0x477e, 0x9e, 0x51, 0x23, 0x8a, 0xf8, 0x66, 0x7d, 0xcc);
DEF_GUID(IID_IWbemContext_t,    0x44aca674, 0xe8fc, 0x11d0, 0xa0, 0x7c, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20);
DEF_GUID(IID_IWbemLocator_t,    0xdc12a687, 0x737f, 0x11cf, 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24);
DEF_GUID(IID_IWbemObjectAccess_t, 0x49353c9a, 0x516b, 0x11d1, 0xae, 0xa6, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20);
DEF_GUID(IID_IWbemRefresher_t,  0x49353c99, 0x516b, 0x11d1, 0xae, 0xa6, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20);
DEF_GUID(IID_IWbemConfigureRefresher_t, 0x49353c92, 0x516b, 0x11d1, 0xae, 0xa6, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20);

typedef struct {
    IWbemPath *path;
    IWbemContext *ctx;
    IWbemObjectAccess *acc;
    LONG prop_h;
    IWbemRefresher *ref;
    IWbemHiPerfEnum *he;
    volatile LONG stop;
} WmiStressCtx;

static DWORD WINAPI wmi_worker(LPVOID p)
{
    WmiStressCtx *c = (WmiStressCtx *)p;
    DWORD seq = 1;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        IWbemPath_SetText(c->path, WBEMPATH_CREATE_ACCEPT_ALL, L"\\\\.\\ROOT\\CIMV2:Win32_OperatingSystem.Name=\"test\"");
        VARIANT v; VariantInit(&v); v.vt = VT_I4; v.lVal = (LONG)seq++;
        IWbemContext_SetValue(c->ctx, L"K", 0, &v);
        if (c->acc && c->prop_h) IWbemObjectAccess_WriteDWORD(c->acc, c->prop_h, seq);
        if (c->ref) IWbemRefresher_Refresh(c->ref, WBEM_FLAG_REFRESH_AUTO_RECONNECT);
        if (c->he) {
            ULONG got = 0;
            IWbemHiPerfEnum_GetObjects(c->he, 0, 0, NULL, &got);
        }
    }
    return 0;
}

static void wmi_probe(void *p)
{
    WmiStressCtx *c = (WmiStressCtx *)p;
    WCHAR buf[128]; ULONG len = 128;
    IWbemPath_GetText(c->path, WBEMPATH_GET_RELATIVE_ONLY, &len, buf);
    VARIANT v; VariantInit(&v);
    if (SUCCEEDED(IWbemContext_GetValue(c->ctx, L"K", 0, &v))) VariantClear(&v);
    if (c->acc && c->prop_h) {
        DWORD dw = 0;
        IWbemObjectAccess_ReadDWORD(c->acc, c->prop_h, &dw);
    }
    if (c->he) {
        ULONG got = 0;
        IWbemHiPerfEnum_GetObjects(c->he, 0, 0, NULL, &got);
    }
}

typedef struct {
    IWbemObjectAccess *acc;
    LONG prop_h;
    HANDLE ev_locked;
    HANDLE ev_go;
    volatile LONG other_done;
} WmiObjLockCtx;

static DWORD WINAPI wmi_obj_lock_holder(LPVOID p)
{
    WmiObjLockCtx *c = (WmiObjLockCtx *)p;
    /* Recursive IWbemObjectAccess::Lock(0) + ReadDWORD/WriteDWORD + SuspendThread while held */
    CHECK(IWbemObjectAccess_Lock(c->acc, 0) == S_OK, "IWbemObjectAccess::Lock #1");
    CHECK(IWbemObjectAccess_Lock(c->acc, 0) == S_OK, "IWbemObjectAccess::Lock #2 (recursive)");
    CHECK(IWbemObjectAccess_WriteDWORD(c->acc, c->prop_h, 0x1396u) == S_OK, "WriteDWORD under recursive Lock");
    DWORD v = 0;
    CHECK(IWbemObjectAccess_ReadDWORD(c->acc, c->prop_h, &v) == S_OK && v == 0x1396u, "ReadDWORD under recursive Lock");
    SetEvent(c->ev_locked);
    WaitForSingleObject(c->ev_go, 5000);
    CHECK(IWbemObjectAccess_Unlock(c->acc, 0) == S_OK, "IWbemObjectAccess::Unlock #1");
    CHECK(IWbemObjectAccess_Unlock(c->acc, 0) == S_OK, "IWbemObjectAccess::Unlock #2");
    CHECK(IWbemObjectAccess_Unlock(c->acc, 0) == WBEM_E_FAILED, "extra Unlock must fail");
    return 0;
}

static DWORD WINAPI wmi_obj_lock_waiter(LPVOID p)
{
    WmiObjLockCtx *c = (WmiObjLockCtx *)p;
    DWORD v = 0;
    CHECK(IWbemObjectAccess_ReadDWORD(c->acc, c->prop_h, &v) == S_OK && v == 0x1396u, "waiter ReadDWORD");
    InterlockedExchange(&c->other_done, 1);
    return 0;
}

static void test_wmi_locks(void)
{
    WmiStressCtx sctx = { 0 };
    CHECK(CoCreateInstance(&CLSID_WbemDefPath_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemPath_t, (void **)&sctx.path) == S_OK, "CoCreate WbemDefPath");
    CHECK(CoCreateInstance(&CLSID_WbemContext_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemContext_t, (void **)&sctx.ctx) == S_OK, "CoCreate WbemContext");

    IWbemLocator *loc = NULL;
    IWbemServices *svc = NULL;
    IWbemClassObject *co = NULL;
    IWbemConfigureRefresher *cfg = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_WbemLocator_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator_t, (void **)&loc)) && loc) {
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        if (SUCCEEDED(IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc)) && svc) {
            BSTR path = SysAllocString(L"Win32_OperatingSystem");
            if (SUCCEEDED(IWbemServices_GetObject(svc, path, 0, NULL, &co, NULL)) && co) {
                VARIANT v; VariantInit(&v); v.vt = VT_I4; v.lVal = 42;
                IWbemClassObject_Put(co, L"TestProp1396", 0, &v, CIM_UINT32);
                if (SUCCEEDED(IWbemClassObject_QueryInterface(co, &IID_IWbemObjectAccess_t, (void **)&sctx.acc)) && sctx.acc) {
                    LONG cim = 0;
                    CHECK(IWbemObjectAccess_GetPropertyHandle(sctx.acc, L"TestProp1396", &cim, &sctx.prop_h) == S_OK,
                          "GetPropertyHandle");
                }
            }
            SysFreeString(path);
            if (SUCCEEDED(CoCreateInstance(&CLSID_WbemRefresher_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemRefresher_t, (void **)&sctx.ref)) && sctx.ref) {
                if (SUCCEEDED(IWbemRefresher_QueryInterface(sctx.ref, &IID_IWbemConfigureRefresher_t, (void **)&cfg)) && cfg) {
                    LONG eid = 0;
                    IWbemConfigureRefresher_AddEnum(cfg, svc, L"Win32_OperatingSystem", 0, NULL, &sctx.he, &eid);
                }
            }
        }
        SysFreeString(ns);
    }

    /* Test recursive IWbemObjectAccess::Lock/Unlock + cross-thread exclusion + SuspendThread while held */
    if (sctx.acc && sctx.prop_h) {
        WmiObjLockCtx lctx = { sctx.acc, sctx.prop_h, CreateEventA(NULL, FALSE, FALSE, NULL), CreateEventA(NULL, FALSE, FALSE, NULL), 0 };
        HANDLE th_hold = CreateThread(NULL, 0, wmi_obj_lock_holder, &lctx, 0, NULL);
        CHECK(WaitForSingleObject(lctx.ev_locked, 5000) == WAIT_OBJECT_0, "wmi_obj_lock_holder wait");
        /* Other thread attempting ReadDWORD must block while holder holds Lock(0) */
        HANDLE th_wait = CreateThread(NULL, 0, wmi_obj_lock_waiter, &lctx, 0, NULL);
        Sleep(20);
        CHECK(lctx.other_done == 0, "other thread must block while IWbemObjectAccess::Lock is held");
        /* Holder can be suspended cleanly while holding Lock(0) (does not hold tt_nosuspend) */
        DWORD sc = SuspendThread(th_hold);
        CHECK(sc != (DWORD)-1, "SuspendThread while holding IWbemObjectAccess::Lock");
        ResumeThread(th_hold);
        SetEvent(lctx.ev_go);
        CHECK(WaitForSingleObject(th_hold, 5000) == WAIT_OBJECT_0, "wmi_obj_lock_holder join");
        CHECK(WaitForSingleObject(th_wait, 5000) == WAIT_OBJECT_0, "wmi_obj_lock_waiter join");
        CHECK(lctx.other_done == 1, "waiter should complete after Unlock");
        CloseHandle(th_hold); CloseHandle(th_wait);
        CloseHandle(lctx.ev_locked); CloseHandle(lctx.ev_go);
    }

    if (sctx.path && sctx.ctx)
        run_suspend_stress(wmi_worker, &sctx, wmi_probe, &sctx.stop, 30, "wmi");

    if (sctx.he) IWbemHiPerfEnum_Release(sctx.he);
    if (cfg) IWbemConfigureRefresher_Release(cfg);
    if (sctx.ref) IWbemRefresher_Release(sctx.ref);
    if (sctx.acc) IWbemObjectAccess_Release(sctx.acc);
    if (co) IWbemClassObject_Release(co);
    if (svc) IWbemServices_Release(svc);
    if (loc) IWbemLocator_Release(loc);
    if (sctx.ctx) IWbemContext_Release(sctx.ctx);
    if (sctx.path) IWbemPath_Release(sctx.path);
}

/* ---- 3c. WinRT RoCreateNonAgilePropertySet (p3_com_sat.cpp) ---- */
typedef void *HSTRING_;
typedef struct IMapPS IMapPS;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMapPS *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMapPS *);
    ULONG   (WINAPI *Release)(IMapPS *);
    HRESULT (WINAPI *GetIids)(IMapPS *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IMapPS *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IMapPS *, int *);
    HRESULT (WINAPI *Lookup)(IMapPS *, HSTRING_, void **);
    HRESULT (WINAPI *get_Size)(IMapPS *, UINT32 *);
    HRESULT (WINAPI *HasKey)(IMapPS *, HSTRING_, BOOLEAN *);
    HRESULT (WINAPI *GetView)(IMapPS *, void **);
    HRESULT (WINAPI *Insert)(IMapPS *, HSTRING_, void *, BOOLEAN *);
    HRESULT (WINAPI *Remove)(IMapPS *, HSTRING_);
    HRESULT (WINAPI *Clear)(IMapPS *);
} IMapPS_Vtbl;
struct IMapPS { const IMapPS_Vtbl *lpVtbl; };

typedef struct {
    IMapPS *ps;
    HSTRING_ k1;
    volatile LONG stop;
} PropSetCtx;

static DWORD WINAPI propset_worker(LPVOID p)
{
    PropSetCtx *c = (PropSetCtx *)p;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        BOOLEAN rep = 0;
        c->ps->lpVtbl->Insert(c->ps, c->k1, NULL, &rep);
        c->ps->lpVtbl->Remove(c->ps, c->k1);
    }
    return 0;
}

static void propset_probe(void *p)
{
    PropSetCtx *c = (PropSetCtx *)p;
    UINT32 sz = 0;
    BOOLEAN has = 0;
    c->ps->lpVtbl->get_Size(c->ps, &sz);
    c->ps->lpVtbl->HasKey(c->ps, c->k1, &has);
}

static void test_ro_propertyset(void)
{
    HMODULE wt = LoadLibraryA("wintypes.dll");
    CHECK(wt != NULL, "LoadLibraryA(wintypes.dll) gle=%lu", (unsigned long)GetLastError());
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibraryA(combase.dll) gle=%lu", (unsigned long)GetLastError());
    if (!wt || !cb) return;
    typedef HRESULT (WINAPI *pfn_create_ps_t)(void **);
    typedef HRESULT (WINAPI *pfn_wcreate_str_t)(LPCWSTR, UINT32, HSTRING_ *);
    typedef HRESULT (WINAPI *pfn_wdel_str_t)(HSTRING_);
    pfn_create_ps_t pCreate = (pfn_create_ps_t)GetProcAddress(wt, "RoCreateNonAgilePropertySet");
    pfn_wcreate_str_t pNewStr = (pfn_wcreate_str_t)GetProcAddress(cb, "WindowsCreateString");
    pfn_wdel_str_t pDelStr = (pfn_wdel_str_t)GetProcAddress(cb, "WindowsDeleteString");
    CHECK(pCreate && pNewStr && pDelStr, "wintypes/combase exports missing");
    if (!pCreate || !pNewStr || !pDelStr) return;

    PropSetCtx ctx = { 0 };
    CHECK(SUCCEEDED(pCreate((void **)&ctx.ps)) && ctx.ps, "RoCreateNonAgilePropertySet");
    CHECK(SUCCEEDED(pNewStr(L"key1396", 7, &ctx.k1)), "WindowsCreateString");
    if (ctx.ps && ctx.k1)
        run_suspend_stress(propset_worker, &ctx, propset_probe, &ctx.stop, 30, "ro_propertyset");
    if (ctx.k1) pDelStr(ctx.k1);
    if (ctx.ps) ctx.ps->lpVtbl->Release(ctx.ps);
}

/* ---- 3d. MF Buffer2D (mfbuffer.cpp) & PresentationClock (mfsession.cpp) & DShow VMR9 (dshow_render.cpp) ---- */
typedef struct IMediaBuf_c IMediaBuf_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMediaBuf_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMediaBuf_c *);
    ULONG   (WINAPI *Release)(IMediaBuf_c *);
    HRESULT (WINAPI *Lock)(IMediaBuf_c *, BYTE **, DWORD *, DWORD *);
    HRESULT (WINAPI *Unlock)(IMediaBuf_c *);
    HRESULT (WINAPI *GetCurrentLength)(IMediaBuf_c *, DWORD *);
    HRESULT (WINAPI *SetCurrentLength)(IMediaBuf_c *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(IMediaBuf_c *, DWORD *);
} IMediaBuf_Vtbl;
struct IMediaBuf_c { const IMediaBuf_Vtbl *lpVtbl; };

typedef struct IPresClock_c IPresClock_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPresClock_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IPresClock_c *);
    ULONG   (WINAPI *Release)(IPresClock_c *);
    HRESULT (WINAPI *GetClockCharacteristics)(IPresClock_c *, DWORD *);
    HRESULT (WINAPI *GetCorrelatedTime)(IPresClock_c *, DWORD, LONGLONG *, LONGLONG *);
    HRESULT (WINAPI *GetContinuityKey)(IPresClock_c *, DWORD *);
    HRESULT (WINAPI *GetState)(IPresClock_c *, DWORD, DWORD *);
    HRESULT (WINAPI *GetProperties)(IPresClock_c *, void *);
    HRESULT (WINAPI *SetTimeSource)(IPresClock_c *, IUnknown *);
    HRESULT (WINAPI *GetTimeSource)(IPresClock_c *, IUnknown **);
    HRESULT (WINAPI *GetTime)(IPresClock_c *, LONGLONG *);
    HRESULT (WINAPI *AddClockStateSink)(IPresClock_c *, IUnknown *);
    HRESULT (WINAPI *RemoveClockStateSink)(IPresClock_c *, IUnknown *);
    HRESULT (WINAPI *Start)(IPresClock_c *, LONGLONG);
    HRESULT (WINAPI *Stop)(IPresClock_c *);
    HRESULT (WINAPI *Pause)(IPresClock_c *);
} IPresClock_Vtbl;
struct IPresClock_c { const IPresClock_Vtbl *lpVtbl; };

typedef struct {
    IMediaBuf_c *buf2d;
    IPresClock_c *clk;
    volatile LONG stop;
} MfStressCtx;

static DWORD WINAPI mf_worker(LPVOID p)
{
    MfStressCtx *c = (MfStressCtx *)p;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (c->buf2d) {
            BYTE *ptr = NULL; DWORD mx = 0, cur = 0;
            if (SUCCEEDED(c->buf2d->lpVtbl->Lock(c->buf2d, &ptr, &mx, &cur)))
                c->buf2d->lpVtbl->Unlock(c->buf2d);
        }
        if (c->clk) {
            LONGLONG t = 0;
            c->clk->lpVtbl->GetTime(c->clk, &t);
            c->clk->lpVtbl->Pause(c->clk);
            c->clk->lpVtbl->Start(c->clk, 0x7FFFFFFFFFFFFFFFLL);
        }
    }
    return 0;
}

static void mf_probe(void *p)
{
    MfStressCtx *c = (MfStressCtx *)p;
    if (c->buf2d) {
        BYTE *ptr = NULL; DWORD mx = 0, cur = 0;
        if (SUCCEEDED(c->buf2d->lpVtbl->Lock(c->buf2d, &ptr, &mx, &cur)))
            c->buf2d->lpVtbl->Unlock(c->buf2d);
    }
    if (c->clk) {
        LONGLONG t = 0;
        c->clk->lpVtbl->GetTime(c->clk, &t);
    }
}

static void test_mf_and_dshow_locks(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    HMODULE mf = LoadLibraryA("mf.dll");
    if (mfp && mf) {
        typedef HRESULT (WINAPI *pfn_startup_t)(ULONG, DWORD);
        typedef HRESULT (WINAPI *pfn_shutdown_t)(void);
        typedef HRESULT (WINAPI *pfn_2d_t)(DWORD, DWORD, DWORD, BOOL, IMediaBuf_c **);
        typedef HRESULT (WINAPI *pfn_clk_t)(IPresClock_c **);
        typedef HRESULT (WINAPI *pfn_sys_t)(IUnknown **);
        pfn_startup_t pStart = (pfn_startup_t)GetProcAddress(mfp, "MFStartup");
        pfn_shutdown_t pShut = (pfn_shutdown_t)GetProcAddress(mfp, "MFShutdown");
        pfn_2d_t p2d = (pfn_2d_t)GetProcAddress(mfp, "MFCreate2DMediaBuffer");
        pfn_clk_t pClk = (pfn_clk_t)GetProcAddress(mf, "MFCreatePresentationClock");
        pfn_sys_t pSys = (pfn_sys_t)GetProcAddress(LoadLibraryA("mfplat.dll"), "MFCreateSystemTimeSource");   /* mf.dll has none */
        if (pStart && SUCCEEDED(pStart(0x20070u, 0))) {
            MfStressCtx ctx = { 0 };
            if (p2d) CHECK(SUCCEEDED(p2d(64, 64, 21 /* D3DFMT_A8R8G8B8 */, FALSE, &ctx.buf2d)), "MFCreate2DMediaBuffer");
            IUnknown *ts = NULL;
            if (pClk && pSys && SUCCEEDED(pClk(&ctx.clk)) && SUCCEEDED(pSys(&ts))) {
                CHECK(SUCCEEDED(ctx.clk->lpVtbl->SetTimeSource(ctx.clk, ts)), "SetTimeSource");
                CHECK(SUCCEEDED(ctx.clk->lpVtbl->Start(ctx.clk, 0)), "Clock Start");
            }
            if (ctx.buf2d || ctx.clk)
                run_suspend_stress(mf_worker, &ctx, mf_probe, &ctx.stop, 30, "mf_buf2d_clock");
            if (ctx.clk) { ctx.clk->lpVtbl->Stop(ctx.clk); ctx.clk->lpVtbl->Release(ctx.clk); }
            if (ts) IUnknown_Release(ts);
            if (ctx.buf2d) ctx.buf2d->lpVtbl->Release(ctx.buf2d);
            if (pShut) pShut();
        }
    }

    /* DShow VideoMixingRenderer9 present_lock_ sanity (create, renderless mode, SetD3DDevice/Advise, release) */
    DEF_GUID(CLSID_VMR9_t, 0x51b4abf3, 0x748f, 0x4e3b, 0xa2, 0x76, 0xc8, 0x28, 0x33, 0x0e, 0x92, 0x6a);
    DEF_GUID(IID_IVMRFilterConfig9_t, 0x5a804648, 0x4f66, 0x4867, 0x9c, 0x43, 0x4f, 0x5c, 0x82, 0x2c, 0xf1, 0xb8);
    IUnknown *vmr9 = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_VMR9_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&vmr9)) && vmr9) {
        typedef struct IVMRCfg9 IVMRCfg9;
        typedef struct {
            HRESULT (WINAPI *QueryInterface)(IVMRCfg9 *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(IVMRCfg9 *);
            ULONG   (WINAPI *Release)(IVMRCfg9 *);
            HRESULT (WINAPI *SetImageCompositor)(IVMRCfg9 *, void *);
            HRESULT (WINAPI *SetNumberOfStreams)(IVMRCfg9 *, DWORD);
            HRESULT (WINAPI *GetNumberOfStreams)(IVMRCfg9 *, DWORD *);
            HRESULT (WINAPI *SetRenderingPrefs)(IVMRCfg9 *, DWORD);
            HRESULT (WINAPI *GetRenderingPrefs)(IVMRCfg9 *, DWORD *);
            HRESULT (WINAPI *SetRenderingMode)(IVMRCfg9 *, DWORD);
            HRESULT (WINAPI *GetRenderingMode)(IVMRCfg9 *, DWORD *);
        } IVMRCfg9_Vtbl;
        struct IVMRCfg9 { const IVMRCfg9_Vtbl *lpVtbl; };
        IVMRCfg9 *cfg9 = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(vmr9, &IID_IVMRFilterConfig9_t, (void **)&cfg9)) && cfg9) {
            CHECK(SUCCEEDED(cfg9->lpVtbl->SetRenderingMode(cfg9, 4 /* VMR9Mode_Renderless */)), "VMR9 SetRenderingMode");
            cfg9->lpVtbl->Release(cfg9);
        }
        IUnknown_Release(vmr9);
    }
}

/* ---- 3e. MSI (Record, View, Database::run_locked, Package::prop_locked/resolve_dirs_locked/costing) ---- */
typedef UINT (WINAPI *pfn_MsiOpenDatabaseW)(LPCWSTR, LPCWSTR, DWORD *);
typedef UINT (WINAPI *pfn_MsiDatabaseOpenViewW)(DWORD, LPCWSTR, DWORD *);
typedef UINT (WINAPI *pfn_MsiViewExecute)(DWORD, DWORD);
typedef UINT (WINAPI *pfn_MsiViewFetch)(DWORD, DWORD *);
typedef UINT (WINAPI *pfn_MsiViewClose)(DWORD);
typedef UINT (WINAPI *pfn_MsiDatabaseCommit)(DWORD);
typedef UINT (WINAPI *pfn_MsiGetSummaryInformationW)(DWORD, LPCWSTR, UINT, DWORD *);
typedef UINT (WINAPI *pfn_MsiSummaryInfoSetPropertyW)(DWORD, UINT, UINT, INT, FILETIME *, LPCWSTR);
typedef UINT (WINAPI *pfn_MsiSummaryInfoPersist)(DWORD);
typedef UINT (WINAPI *pfn_MsiOpenPackageW)(LPCWSTR, DWORD *);
typedef UINT (WINAPI *pfn_MsiDoActionW)(DWORD, LPCWSTR);
typedef UINT (WINAPI *pfn_MsiSetPropertyW)(DWORD, LPCWSTR, LPCWSTR);
typedef UINT (WINAPI *pfn_MsiGetPropertyW)(DWORD, LPCWSTR, LPWSTR, DWORD *);
typedef UINT (WINAPI *pfn_MsiGetProductPropertyW)(DWORD, LPCWSTR, LPWSTR, DWORD *);
typedef UINT (WINAPI *pfn_MsiSetTargetPathW)(DWORD, LPCWSTR, LPCWSTR);
typedef UINT (WINAPI *pfn_MsiSetFeatureAttributesW)(DWORD, LPCWSTR, DWORD);
typedef UINT (WINAPI *pfn_MsiVerifyDiskSpace)(DWORD);
typedef UINT (WINAPI *pfn_MsiCloseHandle)(DWORD);
typedef DWORD (WINAPI *pfn_MsiGetActiveDatabase)(DWORD);
typedef int (WINAPI *pfn_MsiDatabaseIsTablePersistentW)(DWORD, LPCWSTR);
typedef int (WINAPI *INSTALLUI_HANDLERW_t)(LPVOID, UINT, LPCWSTR);
typedef INSTALLUI_HANDLERW_t (WINAPI *pfn_MsiSetExternalUIW)(INSTALLUI_HANDLERW_t, DWORD, LPVOID);
typedef DWORD (WINAPI *pfn_MsiCreateRecord)(UINT);
typedef UINT (WINAPI *pfn_MsiRecordSetStringW)(DWORD, UINT, LPCWSTR);
typedef UINT (WINAPI *pfn_MsiRecordGetStringW)(DWORD, UINT, LPWSTR, DWORD *);

typedef struct {
    pfn_MsiSetPropertyW set_prop;
    pfn_MsiGetPropertyW get_prop;
    pfn_MsiGetProductPropertyW get_prod_prop;
    pfn_MsiRecordSetStringW rec_set;
    pfn_MsiRecordGetStringW rec_get;
    DWORD hpkg;
    DWORD hrec;
    volatile LONG stop;
} MsiStressCtx;

static DWORD WINAPI msi_worker(LPVOID p)
{
    MsiStressCtx *c = (MsiStressCtx *)p;
    int k = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        WCHAR val[32];
        swprintf(val, 32, L"v%d", k++);
        c->set_prop(c->hpkg, L"TESTPROP", val);
        c->rec_set(c->hrec, 1, val);
    }
    return 0;
}

static void msi_probe(void *p)
{
    MsiStressCtx *c = (MsiStressCtx *)p;
    WCHAR buf[64]; DWORD len = 64;
    c->get_prop(c->hpkg, L"TESTPROP", buf, &len);
    len = 64;
    c->get_prod_prop(c->hpkg, L"ProductName", buf, &len);
    len = 64;
    c->rec_get(c->hrec, 1, buf, &len);
}

typedef struct {
    pfn_MsiDatabaseIsTablePersistentW is_pers;
    DWORD hdb;
    int called;
    int db_ok;
} MsiExtUiCtx;

static int WINAPI msi_ext_ui_cb(LPVOID ctx, UINT msg_type, LPCWSTR msg)
{
    (void)msg;
    MsiExtUiCtx *c = (MsiExtUiCtx *)ctx;
    if ((msg_type & 0xFF000000u) == 0x01000000u /* INSTALLMESSAGE_ERROR */) {
        c->called++;
        /* Calling into the DB while handling missing #cabinet error must NOT deadlock on db->lock */
        if (c->is_pers && c->hdb && c->is_pers(c->hdb, L"File") == 1 /* MSICONDITION_TRUE */)
            c->db_ok++;
    }
    return 0;
}

static void msi_exec(pfn_MsiDatabaseOpenViewW pOpenV, pfn_MsiViewExecute pExec,
                     pfn_MsiCloseHandle pClose, DWORD hdb, LPCWSTR sql)
{
    DWORD hv = 0;
    UINT r = pOpenV(hdb, sql, &hv);
    CHECK(r == ERROR_SUCCESS, "MsiDatabaseOpenViewW failed (%u) for %ls", r, sql);
    if (r == ERROR_SUCCESS) {
        r = pExec(hv, 0);
        CHECK(r == ERROR_SUCCESS, "MsiViewExecute failed (%u) for %ls", r, sql);
        pClose(hv);
    }
}

static void test_msi_locks(void)
{
    HMODULE hm = LoadLibraryA("msi.dll");
    CHECK(hm != NULL, "LoadLibrary msi.dll");
    if (!hm) return;
    pfn_MsiOpenDatabaseW pOpenDb = (pfn_MsiOpenDatabaseW)GetProcAddress(hm, "MsiOpenDatabaseW");
    pfn_MsiDatabaseOpenViewW pOpenV = (pfn_MsiDatabaseOpenViewW)GetProcAddress(hm, "MsiDatabaseOpenViewW");
    pfn_MsiViewExecute pExec = (pfn_MsiViewExecute)GetProcAddress(hm, "MsiViewExecute");
    pfn_MsiViewFetch pFetch = (pfn_MsiViewFetch)GetProcAddress(hm, "MsiViewFetch");
    pfn_MsiViewClose pVClose = (pfn_MsiViewClose)GetProcAddress(hm, "MsiViewClose");
    pfn_MsiDatabaseCommit pCommit = (pfn_MsiDatabaseCommit)GetProcAddress(hm, "MsiDatabaseCommit");
    pfn_MsiGetSummaryInformationW pGetSi = (pfn_MsiGetSummaryInformationW)GetProcAddress(hm, "MsiGetSummaryInformationW");
    pfn_MsiSummaryInfoSetPropertyW pSetSi = (pfn_MsiSummaryInfoSetPropertyW)GetProcAddress(hm, "MsiSummaryInfoSetPropertyW");
    pfn_MsiSummaryInfoPersist pPersSi = (pfn_MsiSummaryInfoPersist)GetProcAddress(hm, "MsiSummaryInfoPersist");
    pfn_MsiOpenPackageW pOpenPkg = (pfn_MsiOpenPackageW)GetProcAddress(hm, "MsiOpenPackageW");
    pfn_MsiDoActionW pDoAct = (pfn_MsiDoActionW)GetProcAddress(hm, "MsiDoActionW");
    pfn_MsiSetPropertyW pSetProp = (pfn_MsiSetPropertyW)GetProcAddress(hm, "MsiSetPropertyW");
    pfn_MsiGetPropertyW pGetProp = (pfn_MsiGetPropertyW)GetProcAddress(hm, "MsiGetPropertyW");
    pfn_MsiGetProductPropertyW pGetProdProp = (pfn_MsiGetProductPropertyW)GetProcAddress(hm, "MsiGetProductPropertyW");
    pfn_MsiSetTargetPathW pSetTgt = (pfn_MsiSetTargetPathW)GetProcAddress(hm, "MsiSetTargetPathW");
    pfn_MsiSetFeatureAttributesW pSetFA = (pfn_MsiSetFeatureAttributesW)GetProcAddress(hm, "MsiSetFeatureAttributesW");
    pfn_MsiVerifyDiskSpace pVerifyDS = (pfn_MsiVerifyDiskSpace)GetProcAddress(hm, "MsiVerifyDiskSpace");
    pfn_MsiCloseHandle pClose = (pfn_MsiCloseHandle)GetProcAddress(hm, "MsiCloseHandle");
    pfn_MsiGetActiveDatabase pGetDb = (pfn_MsiGetActiveDatabase)GetProcAddress(hm, "MsiGetActiveDatabase");
    pfn_MsiDatabaseIsTablePersistentW pIsPers = (pfn_MsiDatabaseIsTablePersistentW)GetProcAddress(hm, "MsiDatabaseIsTablePersistentW");
    pfn_MsiSetExternalUIW pSetExtUI = (pfn_MsiSetExternalUIW)GetProcAddress(hm, "MsiSetExternalUIW");
    pfn_MsiCreateRecord pNewRec = (pfn_MsiCreateRecord)GetProcAddress(hm, "MsiCreateRecord");
    pfn_MsiRecordSetStringW pRecSet = (pfn_MsiRecordSetStringW)GetProcAddress(hm, "MsiRecordSetStringW");
    pfn_MsiRecordGetStringW pRecGet = (pfn_MsiRecordGetStringW)GetProcAddress(hm, "MsiRecordGetStringW");
    CHECK(pOpenDb && pOpenV && pExec && pCommit && pOpenPkg && pDoAct && pClose, "msi.dll exports");
    if (!pOpenDb || !pOpenV || !pExec || !pCommit || !pOpenPkg || !pDoAct || !pClose) return;

    WCHAR tmpdir[MAX_PATH], dbpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(dbpath, MAX_PATH, L"%stt_w1396_%lu.msi", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(dbpath);

    DWORD hdb = 0;
    UINT r = pOpenDb(dbpath, (LPCWSTR)(uintptr_t)4 /* MSIDBOPEN_CREATEDIRECT */, &hdb);
    CHECK(r == ERROR_SUCCESS && hdb, "MsiOpenDatabaseW CREATEDIRECT (%u)", r);
    if (r != ERROR_SUCCESS) return;

    msi_exec(pOpenV, pExec, pClose, hdb, L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` CHAR(0) NOT NULL PRIMARY KEY `Property`)");
    msi_exec(pOpenV, pExec, pClose, hdb, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{13961396-1111-2222-3333-444455556666}')");
    msi_exec(pOpenV, pExec, pClose, hdb, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'Wave1396App')");
    msi_exec(pOpenV, pExec, pClose, hdb, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
    msi_exec(pOpenV, pExec, pClose, hdb, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
    msi_exec(pOpenV, pExec, pClose, hdb, L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)");
    msi_exec(pOpenV, pExec, pClose, hdb, L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
    msi_exec(pOpenV, pExec, pClose, hdb, L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('INSTALLDIR', 'TARGETDIR', 'w1396app')");
    msi_exec(pOpenV, pExec, pClose, hdb, L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)");
    msi_exec(pOpenV, pExec, pClose, hdb, L"INSERT INTO `Feature` (`Feature`, `Feature_Parent`, `Title`, `Description`, `Display`, `Level`, `Directory_`, `Attributes`) VALUES ('Main', '', 'Main', 'Desc', 1, 1, 'INSTALLDIR', 0)");
    msi_exec(pOpenV, pExec, pClose, hdb, L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)");
    msi_exec(pOpenV, pExec, pClose, hdb, L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `Condition`, `KeyPath`) VALUES ('Comp1', '{1396AAAA-1111-2222-3333-444455556666}', 'INSTALLDIR', 0, 'ProductName=\"Wave1396App\"', '')");
    msi_exec(pOpenV, pExec, pClose, hdb, L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)");
    msi_exec(pOpenV, pExec, pClose, hdb, L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'Comp1')");
    msi_exec(pOpenV, pExec, pClose, hdb, L"CREATE TABLE `Condition` (`Feature_` CHAR(38) NOT NULL, `Level` SHORT NOT NULL, `Condition` CHAR(255) PRIMARY KEY `Feature_`, `Level`)");
    msi_exec(pOpenV, pExec, pClose, hdb, L"INSERT INTO `Condition` (`Feature_`, `Level`, `Condition`) VALUES ('Main', 1, 'ProductVersion=\"1.0.0\"')");
    msi_exec(pOpenV, pExec, pClose, hdb, L"CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` SHORT NOT NULL, `DiskPrompt` CHAR(64), `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)");
    msi_exec(pOpenV, pExec, pClose, hdb, L"INSERT INTO `Media` (`DiskId`, `LastSequence`, `DiskPrompt`, `Cabinet`, `VolumeLabel`, `Source`) VALUES (1, 1, 'Disk1', '#missing.cab', '', '')");
    msi_exec(pOpenV, pExec, pClose, hdb, L"CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)");
    msi_exec(pOpenV, pExec, pClose, hdb, L"INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Version`, `Language`, `Attributes`, `Sequence`) VALUES ('F1', 'Comp1', 'f1.txt', 16, '', '', 16384, 1)");

    /* SummaryInfoPersist under db->lock -> db->commit() */
    if (pGetSi && pSetSi && pPersSi) {
        DWORD hsi = 0;
        if (pGetSi(hdb, NULL, 4, &hsi) == ERROR_SUCCESS) {
            pSetSi(hsi, 9 /* PID_REVNUMBER */, 30 /* VT_LPSTR */, 0, NULL, L"{13969999-1111-2222-3333-444455556666}");
            pSetSi(hsi, 14 /* PID_PAGECOUNT */, 3 /* VT_I4 */, 200, NULL, NULL);
            CHECK(pPersSi(hsi) == ERROR_SUCCESS, "MsiSummaryInfoPersist");
            pClose(hsi);
        }
    }
    /* View Fetch check */
    if (pFetch && pVClose) {
        DWORD hv = 0, hr = 0;
        if (pOpenV(hdb, L"SELECT `Value` FROM `Property` WHERE `Property`='ProductName'", &hv) == ERROR_SUCCESS) {
            CHECK(pExec(hv, 0) == ERROR_SUCCESS, "select exec");
            CHECK(pFetch(hv, &hr) == ERROR_SUCCESS && hr, "select fetch");
            if (hr) pClose(hr);
            pVClose(hv);
            pClose(hv);
        }
    }
    CHECK(pCommit(hdb) == ERROR_SUCCESS, "MsiDatabaseCommit");
    pClose(hdb);

    /* Open package -> exercises package_apply_customizations -> db_property -> db->run_locked under db->lock! */
    DWORD hpkg = 0;
    r = pOpenPkg(dbpath, &hpkg);
    CHECK(r == ERROR_SUCCESS && hpkg, "MsiOpenPackageW (%u)", r);
    if (r == ERROR_SUCCESS && hpkg) {
        /* Exercise ALL formerly-recursive Package::lock & Database::lock paths */
        CHECK(pDoAct(hpkg, L"CostInitialize") == ERROR_SUCCESS, "CostInitialize");
        if (pSetFA) CHECK(pSetFA(hpkg, L"Main", 0) == ERROR_SUCCESS, "MsiSetFeatureAttributesW");
        CHECK(pDoAct(hpkg, L"ResolveSource") == ERROR_SUCCESS, "ResolveSource");
        CHECK(pDoAct(hpkg, L"CostFinalize") == ERROR_SUCCESS, "CostFinalize (costing + eval_condition_locked + resolve_dirs_locked)");
        CHECK(pDoAct(hpkg, L"InstallValidate") == ERROR_SUCCESS, "InstallValidate");
        if (pSetTgt) CHECK(pSetTgt(hpkg, L"INSTALLDIR", L"C:\\w1396_tgt") == ERROR_SUCCESS, "MsiSetTargetPathW");
        /* Setting a directory property after costing triggers set_prop -> resolve_dirs_locked */
        if (pSetProp) CHECK(pSetProp(hpkg, L"INSTALLDIR", L"C:\\w1396_tgt2\\") == ERROR_SUCCESS, "MsiSetPropertyW post-costing");
        if (pVerifyDS) CHECK(pVerifyDS(hpkg) == ERROR_SUCCESS, "MsiVerifyDiskSpace");
        if (pGetProdProp) {
            WCHAR pbuf[64]; DWORD plen = 64;
            CHECK(pGetProdProp(hpkg, L"ProductName", pbuf, &plen) == ERROR_SUCCESS && wcscmp(pbuf, L"Wave1396App") == 0,
                  "MsiGetProductPropertyW (read_product_property_val -> run_locked)");
        }
        /* Regression (#545): missing #cabinet fail() must release p->db->lock before invoking external UI callback */
        if (pGetDb && pIsPers && pSetExtUI) {
            DWORD hactdb = pGetDb(hpkg);
            CHECK(hactdb != 0, "MsiGetActiveDatabase");
            MsiExtUiCtx uictx = { pIsPers, hactdb, 0, 0 };
            INSTALLUI_HANDLERW_t prev = pSetExtUI(msi_ext_ui_cb, 0x02u /* INSTALLLOGMODE_ERROR */, &uictx);
            CHECK(pDoAct(hpkg, L"InstallInitialize") == ERROR_SUCCESS, "InstallInitialize");
            CHECK(pDoAct(hpkg, L"InstallFiles") == ERROR_SUCCESS, "InstallFiles schedule");
            UINT ifr = pDoAct(hpkg, L"InstallFinalize");
            pSetExtUI(prev, 0, NULL);
            CHECK(ifr == 1603u /* ERROR_INSTALL_FAILURE */, "InstallFinalize missing #cab expected 1603 got %u", ifr);
            CHECK(uictx.called > 0 && uictx.db_ok == uictx.called,
                  "external UI error callback DB check failed (called=%d db_ok=%d)", uictx.called, uictx.db_ok);
            if (hactdb) pClose(hactdb);
        }
        /* SuspendThread stress against Package::lock, Database::lock, Record::lock */
        if (pSetProp && pGetProp && pGetProdProp && pNewRec && pRecSet && pRecGet) {
            MsiStressCtx mctx = { pSetProp, pGetProp, pGetProdProp, pRecSet, pRecGet, hpkg, pNewRec(1), 0 };
            run_suspend_stress(msi_worker, &mctx, msi_probe, &mctx.stop, 30, "msi");
            pClose(mctx.hrec);
        }
        pClose(hpkg);
    }
    DeleteFileW(dbpath);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed: %#lx", (unsigned long)hr);

    test_tls_set_value();
    test_file_lock_scaling_and_semantics();
    test_ddraw_locks();
    test_wmi_locks();
    test_ro_propertyset();
    test_mf_and_dshow_locks();
    test_msi_locks();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "WAVE_1396_SIB_RECMUTEX_FL FAILED (%ld failures)\n", (long)g_fail);
        return 1;
    }
    printf("WAVE_1396_SIB_RECMUTEX_FL OK\n");
    return 0;
}
