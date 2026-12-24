/*
 * Focused regression tests for H7-B4-SYNC-SHOBJ-D3DKMT:
 *   dls2   DLS-2 (P1): tt_handle_alloc_sa post-publish UAF / SD race / inherit-flag ABA
 *   tmr1   TMR-1 (P1): cross-process shobj & D3DKMT keyed-mutex dead-owner recovery under <50ms signals
 *   h7s3   H7S-3 (P1): D3DKMTCreatePagingQueue real monitored fence hSyncObject + FenceValueCPUVirtualAddress + cleanup
 *   h7s4   H7S-4 (P2): D3DKMTDestroyDevice purges g_kmt_aux_handles, g_kmt_ctx_prio, g_kmt_ctx_inproc_prio
 *   lpf7   LPF-7 (P2): unshared relative waitable timers skip global timer_lock (correctness + contention scaling)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stddef.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
#define ST_SUCCESS           ((NTSTATUS_)0x00000000)
#define ST_ABANDONED_WAIT_0  ((NTSTATUS_)0x00000080)
#define ST_INVALID_PARAMETER ((NTSTATUS_)0xC000000D)

typedef NTSTATUS_ (WINAPI *kmt_fn)(void *);

typedef struct { DWORD LowPart; LONG HighPart; } KMT_LUID_;
typedef struct { UINT hAdapter; KMT_LUID_ AdapterLuid; ULONG NumOfSources; BOOL bPrecise; } KMT_ADAPTERINFO_;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO_ *pAdapters; } KMT_ENUMADAPTERS2_;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE_;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE_;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER_;

typedef struct {
    uint32_t hDevice;
    uint32_t NodeOrdinal;
    uint32_t EngineAffinity;
    uint32_t Flags;
    void    *pPrivateDriverData;
    uint32_t PrivateDriverDataSize;
    uint32_t ClientHint;
    uint32_t hContext;
} KMT_CREATE_CTX_;

typedef struct {
    uint32_t hDevice;
    uint32_t NodeOrdinal;
    uint32_t EngineAffinity;
    uint32_t Flags;
    uint32_t PrivateDriverDataSize;
    void    *pPrivateDriverData;
    uint32_t hHwContext;
} KMT_CREATE_HWCTX_;

typedef struct {
    uint32_t hHwContext;
    uint32_t Flags;
    uint32_t PrivateDriverDataSize;
    void    *pPrivateDriverData;
    uint32_t hHwQueue;
} KMT_CREATE_HWQ_;

typedef struct {
    uint32_t hDevice;
    uint32_t Priority;
    uint32_t hPagingQueue;
    uint32_t hSyncObject;
    void    *FenceValueCPUVirtualAddress;
    uint32_t PhysicalAdapterIndex;
} KMT_CREATE_PQ_;

typedef struct { uint32_t hContext; int Priority; } KMT_CTX_PRIO_;

typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    UINT Flags;
} KMT_SIGNAL_CPU_;

typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    HANDLE hAsyncEvent;
    UINT Flags;
} KMT_WAIT_CPU_;

typedef struct {
    UINT64 InitialValue;
    UINT hSharedHandle;
    UINT hKeyedMutex;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    UINT Flags;
} KMT_CREATE_KM2_;

typedef struct {
    UINT hSharedHandle;
    UINT hKeyedMutex;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
} KMT_OPEN_KM2_;

typedef struct {
    UINT hKeyedMutex;
    UINT64 Key;
    const LONGLONG *pTimeout;
    UINT64 FenceValue;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
} KMT_ACQUIRE_KM2_;

typedef struct {
    UINT hKeyedMutex;
    UINT64 Key;
    UINT64 FenceValue;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
} KMT_RELEASE_KM2_;

/* Helper: open first D3DKMT adapter */
static UINT kmt_open_adapter(HMODULE gdi)
{
    kmt_fn pEnum2 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTEnumAdapters2");
    if (!pEnum2) return 0;
    KMT_ENUMADAPTERS2_ e2;
    memset(&e2, 0, sizeof e2);
    if (pEnum2(&e2) != ST_SUCCESS || e2.NumAdapters == 0) return 0;
    KMT_ADAPTERINFO_ *infos = (KMT_ADAPTERINFO_ *)calloc(e2.NumAdapters, sizeof *infos);
    if (!infos) return 0;
    e2.pAdapters = infos;
    UINT ha = 0;
    if (pEnum2(&e2) == ST_SUCCESS && e2.NumAdapters > 0) {
        ha = infos[0].hAdapter;
        kmt_fn pClose = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
        for (ULONG i = 1; i < e2.NumAdapters; i++) {
            KMT_CLOSEADAPTER_ ca = { infos[i].hAdapter };
            if (pClose) pClose(&ca);
        }
    }
    free(infos);
    return ha;
}

static UINT kmt_create_device(HMODULE gdi, UINT hAdapter)
{
    kmt_fn pCreateDev = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateDevice");
    if (!pCreateDev) return 0;
    KMT_CREATEDEVICE_ cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = hAdapter;
    if (pCreateDev(&cd) != ST_SUCCESS) return 0;
    return cd.hDevice;
}

/* ============================================================================
 * 1. DLS-2: tt_handle_alloc_sa post-publish SD race & inherit flag ABA
 * ============================================================================ */
static BOOL pipe_has_custom_dacl(HANDLE h, DWORD expect_mask)
{
    BYTE buf[512];
    DWORD need = 0;
    if (!GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need))
        return FALSE;
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = NULL;
    if (!GetSecurityDescriptorDacl(buf, &present, &dacl, &defaulted))
        return FALSE;
    if (!present || !dacl || dacl->AceCount != 1)
        return FALSE;
    ACCESS_ALLOWED_ACE *ace = NULL;
    if (!GetAce(dacl, 0, (LPVOID *)&ace) || !ace)
        return FALSE;
    return ace->Mask == expect_mask;
}

typedef struct {
    volatile LONG stop;
    volatile LONG seen_valid;
    volatile LONG missing_inherit;
    volatile LONG missing_dacl;
    volatile uintptr_t slot_r;
    volatile uintptr_t slot_w;
    DWORD expect_mask;
} dls2_ctx;

static DWORD WINAPI dls2_observer_flags(LPVOID arg)
{
    dls2_ctx *c = (dls2_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HANDLE hs[2] = { (HANDLE)c->slot_r, (HANDLE)c->slot_w };
        for (int i = 0; i < 2; i++) {
            DWORD flags = 0;
            if (hs[i] && GetHandleInformation(hs[i], &flags)) {
                InterlockedIncrement(&c->seen_valid);
                if ((flags & HANDLE_FLAG_INHERIT) == 0)
                    InterlockedIncrement(&c->missing_inherit);
            }
        }
    }
    return 0;
}

static DWORD WINAPI dls2_observer_dacl(LPVOID arg)
{
    dls2_ctx *c = (dls2_ctx *)arg;
    BYTE buf[512];
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HANDLE hs[2] = { (HANDLE)c->slot_r, (HANDLE)c->slot_w };
        for (int i = 0; i < 2; i++) {
            DWORD fl = 0, need = 0;
            /* Confirm handle is already published before querying SD (avoids security_objects.cpp
             * known_handle() double-lookup TOCTOU on not-yet-published handles). */
            if (hs[i] && GetHandleInformation(hs[i], &fl) &&
                GetKernelObjectSecurity(hs[i], DACL_SECURITY_INFORMATION, buf, sizeof buf, &need)) {
                InterlockedIncrement(&c->seen_valid);
                BOOL present = FALSE, defaulted = FALSE;
                PACL dacl = NULL;
                ACCESS_ALLOWED_ACE *ace = NULL;
                if (!GetSecurityDescriptorDacl(buf, &present, &dacl, &defaulted) ||
                    !present || !dacl || dacl->AceCount != 1 ||
                    !GetAce(dacl, 0, (LPVOID *)&ace) || !ace ||
                    ace->Mask != c->expect_mask) {
                    InterlockedIncrement(&c->missing_dacl);
                }
            }
        }
    }
    return 0;
}

static void test_dls2(void)
{
    BYTE sid_buf[SECURITY_MAX_SID_SIZE];
    DWORD sid_sz = sizeof sid_buf;
    CHECK(CreateWellKnownSid(WinWorldSid, NULL, sid_buf, &sid_sz), "CreateWellKnownSid");

    BYTE acl_buf[256];
    PACL acl = (PACL)acl_buf;
    CHECK(InitializeAcl(acl, sizeof acl_buf, ACL_REVISION), "InitializeAcl");
    const DWORD custom_mask = FILE_GENERIC_READ | FILE_GENERIC_WRITE;
    CHECK(AddAccessAllowedAce(acl, ACL_REVISION, custom_mask, sid_buf), "AddAccessAllowedAce");

    SECURITY_DESCRIPTOR sd;
    CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION), "InitSD");
    CHECK(SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE), "SetSDDacl");

    /* Single-threaded edge cases: SA with SD+inherit, SA with nLength=0+inherit, SA with inherit=FALSE, SA=NULL */
    SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, TRUE };
    HANDLE r = NULL, w = NULL;
    CHECK(CreatePipe(&r, &w, &sa, 0) && r && w, "CreatePipe custom SD+inherit");
    if (r && w) {
        DWORD fl_r = 0, fl_w = 0;
        CHECK(GetHandleInformation(r, &fl_r) && (fl_r & HANDLE_FLAG_INHERIT) == HANDLE_FLAG_INHERIT, "r inherit fl=%#lx", (unsigned long)fl_r);
        CHECK(GetHandleInformation(w, &fl_w) && (fl_w & HANDLE_FLAG_INHERIT) == HANDLE_FLAG_INHERIT, "w inherit fl=%#lx", (unsigned long)fl_w);
        CHECK(pipe_has_custom_dacl(r, custom_mask), "r custom DACL missing");
        CHECK(pipe_has_custom_dacl(w, custom_mask), "w custom DACL missing");
        CloseHandle(r);
        CloseHandle(w);
    }

    SECURITY_ATTRIBUTES sa_len0 = { 0, NULL, TRUE };
    r = w = NULL;
    CHECK(CreatePipe(&r, &w, &sa_len0, 0) && r && w, "CreatePipe nLength=0 inherit");
    if (r && w) {
        DWORD fl = 0;
        CHECK(GetHandleInformation(r, &fl) && (fl & HANDLE_FLAG_INHERIT) == HANDLE_FLAG_INHERIT, "nLength=0 inherit missing");
        CloseHandle(r); CloseHandle(w);
    }

    SECURITY_ATTRIBUTES sa_noinh = { sizeof sa_noinh, &sd, FALSE };
    r = w = NULL;
    CHECK(CreatePipe(&r, &w, &sa_noinh, 0) && r && w, "CreatePipe no-inherit");
    if (r && w) {
        DWORD fl = 0;
        CHECK(GetHandleInformation(r, &fl) && (fl & HANDLE_FLAG_INHERIT) == 0, "no-inherit had flag %#lx", (unsigned long)fl);
        CHECK(pipe_has_custom_dacl(r, custom_mask), "no-inherit custom DACL missing");
        CloseHandle(r); CloseHandle(w);
    }

    r = w = NULL;
    CHECK(CreatePipe(&r, &w, NULL, 0) && r && w, "CreatePipe NULL SA");
    if (r && w) {
        DWORD fl = 0;
        CHECK(GetHandleInformation(r, &fl) && (fl & HANDLE_FLAG_INHERIT) == 0, "NULL SA had inherit flag");
        CloseHandle(r); CloseHandle(w);
    }

    /* Race test: start observers FIRST (so their CreateThread handles do not land on predicted
     * pipe slots), then warm up to learn this thread's stripe handle stride (+0x100). */
    dls2_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.expect_mask = custom_mask;

    HANDLE obs[2];
    obs[0] = CreateThread(NULL, 0, dls2_observer_flags, &ctx, 0, NULL);
    obs[1] = CreateThread(NULL, 0, dls2_observer_dacl, &ctx, 0, NULL);
    CHECK(obs[0] && obs[1], "dls2 observer threads");

    HANDLE sr = NULL, sw = NULL;
    CHECK(CreatePipe(&sr, &sw, &sa, 0) && sr && sw, "warmup CreatePipe");
    if (!sr || !sw) {
        InterlockedExchange(&ctx.stop, 1);
        WaitForMultipleObjects(2, obs, TRUE, 3000);
        CloseHandle(obs[0]); CloseHandle(obs[1]);
        return;
    }
    uintptr_t stride = (uintptr_t)sw - (uintptr_t)sr;
    uintptr_t next_h = (uintptr_t)sw + stride;
    CloseHandle(sr);
    CloseHandle(sw);

    /* Keep every created pipe open until after observer threads stop so CloseHandle never
     * races GetHandleInformation; skip reserved user-object handle range 0x4E00..0x4E3F.
     * Any missing inherit/DACL can only come from post-publish mutation in tt_handle_alloc_sa. */
    enum { N_PIPES = 150 };
    HANDLE opened[N_PIPES * 2];
    int n = 0;
    for (int i = 0; i < N_PIPES; i++) {
        while (next_h >= 0x4E00u && next_h < 0x4E40u) next_h += stride;
        uintptr_t nw = next_h + stride;
        while (nw >= 0x4E00u && nw < 0x4E40u) nw += stride;
        ctx.slot_r = next_h;
        ctx.slot_w = nw;
        MemoryBarrier();
        HANDLE pr = NULL, pw = NULL;
        if (CreatePipe(&pr, &pw, &sa, 0)) {
            opened[n++] = pr;
            opened[n++] = pw;
            next_h = (uintptr_t)pw + stride;
        }
    }

    InterlockedExchange(&ctx.stop, 1);
    WaitForMultipleObjects(2, obs, TRUE, 3000);
    CloseHandle(obs[0]);
    CloseHandle(obs[1]);
    for (int i = 0; i < n; i++) CloseHandle(opened[i]);

    CHECK(ctx.seen_valid > 0, "dls2 observer never saw active handles (opened=%d)", n);
    CHECK(ctx.missing_inherit == 0, "DLS-2: observed %ld published handles missing HANDLE_FLAG_INHERIT (seen=%ld)",
          (long)ctx.missing_inherit, (long)ctx.seen_valid);
    CHECK(ctx.missing_dacl == 0, "DLS-2: observed %ld published handles missing custom DACL (seen=%ld)",
          (long)ctx.missing_dacl, (long)ctx.seen_valid);
}

/* ============================================================================
 * 2. TMR-1: shobj & D3DKMT keyed-mutex dead-owner recovery under <50ms signals
 * ============================================================================ */
typedef struct {
    HANDLE target_thread;
    volatile LONG stop;
    volatile LONG kicks;
} sig_storm_ctx;

static DWORD WINAPI sig_storm_proc(LPVOID arg)
{
    sig_storm_ctx *c = (sig_storm_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (SuspendThread(c->target_thread) != (DWORD)-1) {
            ResumeThread(c->target_thread);
            InterlockedIncrement(&c->kicks);
        }
        Sleep(8); /* < 50 ms so relative FUTEX_WAIT restarts on EINTR */
    }
    return 0;
}

typedef struct {
    HANDLE hMutex;
    DWORD result;
    DWORD elapsed_ms;
} shobj_wait_ctx;

static DWORD WINAPI shobj_wait_proc(LPVOID arg)
{
    shobj_wait_ctx *c = (shobj_wait_ctx *)arg;
    DWORD t0 = GetTickCount();
    c->result = WaitForSingleObject(c->hMutex, 5000);
    c->elapsed_ms = GetTickCount() - t0;
    if (c->result == WAIT_OBJECT_0 || c->result == WAIT_ABANDONED)
        ReleaseMutex(c->hMutex);
    return 0;
}

typedef struct {
    kmt_fn pAcquire2;
    kmt_fn pRelease2;
    UINT hKeyedMutex;
    NTSTATUS_ st;
    DWORD elapsed_ms;
} kmt_wait_ctx;

static DWORD WINAPI kmt_wait_proc(LPVOID arg)
{
    kmt_wait_ctx *c = (kmt_wait_ctx *)arg;
    LONGLONG rel_timeout = -50000000LL; /* 5 seconds */
    KMT_ACQUIRE_KM2_ acq;
    memset(&acq, 0, sizeof acq);
    acq.hKeyedMutex = c->hKeyedMutex;
    acq.Key = 0;
    acq.pTimeout = &rel_timeout;
    DWORD t0 = GetTickCount();
    c->st = c->pAcquire2(&acq);
    c->elapsed_ms = GetTickCount() - t0;
    if (c->st == ST_SUCCESS) {
        KMT_RELEASE_KM2_ rel;
        memset(&rel, 0, sizeof rel);
        rel.hKeyedMutex = c->hKeyedMutex;
        rel.Key = 0;
        c->pRelease2(&rel);
    }
    return 0;
}

static HANDLE spawn_self(const char *args, const char *extra_env_k, const char *extra_env_v)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 128];
    if (!GetModuleFileNameA(NULL, exe, sizeof exe)) return NULL;
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);
    if (extra_env_k) SetEnvironmentVariableA(extra_env_k, extra_env_v);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    if (extra_env_k) SetEnvironmentVariableA(extra_env_k, NULL);
    if (!ok) return NULL;
    CloseHandle(pi.hThread);
    return pi.hProcess;
}

static void test_tmr1_shobj(void)
{
    HANDLE m = CreateMutexW(NULL, FALSE, L"TitaniaDieLocked80");
    HANDLE ready = CreateEventW(NULL, FALSE, FALSE, L"TitaniaTmr1ShobjReady");
    CHECK(m && ready, "CreateMutex/CreateEvent for shobj TMR-1");
    if (!m || !ready) return;

    HANDLE child = spawn_self("die-shobj", NULL, NULL);
    CHECK(child != NULL, "spawn die-shobj child");
    if (!child) { CloseHandle(m); CloseHandle(ready); return; }

    CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "die-shobj ready");
    Sleep(20); /* let child enter tt_shobj_lock and sleep 80ms holding pg->lock */

    shobj_wait_ctx wc = { m, WAIT_FAILED, 0 };
    HANDLE waiter = CreateThread(NULL, 0, shobj_wait_proc, &wc, 0, NULL);
    CHECK(waiter != NULL, "shobj waiter thread");

    sig_storm_ctx sc = { waiter, 0, 0 };
    HANDLE storm = CreateThread(NULL, 0, sig_storm_proc, &sc, 0, NULL);
    CHECK(storm != NULL, "shobj sig storm thread");

    /* Wait up to 900 ms while 8ms signal storm is actively firing */
    DWORD wr = WaitForSingleObject(waiter, 900);
    InterlockedExchange(&sc.stop, 1);
    WaitForSingleObject(storm, 2000);
    CloseHandle(storm);

    /* Ensure waiter finishes even on broken golden so we exit cleanly */
    if (wr == WAIT_TIMEOUT) WaitForSingleObject(waiter, 3000);
    CloseHandle(waiter);

    DWORD cexit = 0;
    CHECK(WaitForSingleObject(child, 3000) == WAIT_OBJECT_0 && GetExitCodeProcess(child, &cexit), "die-shobj child exit");
    CHECK(cexit == 3, "die-shobj child exit=%lu want 3 (TITANIA_TEST_HOOKS=1?)", (unsigned long)cexit);
    CHECK(sc.kicks >= 5, "sig storm too few kicks=%ld", (long)sc.kicks);
    CHECK(wr == WAIT_OBJECT_0, "TMR-1 shobj: dead-owner lock deadlocked under 8ms signals (elapsed=%lu ms, kicks=%ld)",
          (unsigned long)wc.elapsed_ms, (long)sc.kicks);
    CHECK(wc.result == WAIT_OBJECT_0 || wc.result == WAIT_ABANDONED, "TMR-1 shobj wait result=%#lx", (unsigned long)wc.result);

    CloseHandle(child);
    CloseHandle(ready);
    CloseHandle(m);
}

static void test_tmr1_kmt(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    kmt_fn pCreateKm2  = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateKeyedMutex2");
    kmt_fn pDestroyKm  = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyKeyedMutex");
    kmt_fn pAcquireKm2 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTAcquireKeyedMutex2");
    kmt_fn pReleaseKm2 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTReleaseKeyedMutex2");
    CHECK(pCreateKm2 && pDestroyKm && pAcquireKm2 && pReleaseKm2, "missing D3DKMT keyed mutex exports");
    if (!pCreateKm2 || !pDestroyKm || !pAcquireKm2 || !pReleaseKm2) return;

    KMT_CREATE_KM2_ ckm;
    memset(&ckm, 0, sizeof ckm);
    ckm.InitialValue = 0;
    CHECK(pCreateKm2(&ckm) == ST_SUCCESS && ckm.hSharedHandle != 0 && ckm.hKeyedMutex != 0, "D3DKMTCreateKeyedMutex2");
    if (!ckm.hSharedHandle || !ckm.hKeyedMutex) return;

    HANDLE ready = CreateEventW(NULL, FALSE, FALSE, L"TitaniaTmr1KmtReady");
    CHECK(ready != NULL, "CreateEvent TitaniaTmr1KmtReady");

    char arg[64];
    snprintf(arg, sizeof arg, "die-kmt %u", ckm.hSharedHandle);
    HANDLE child = spawn_self(arg, "TT_TEST_KMT_SHM_DIE_MS", "80");
    CHECK(child != NULL, "spawn die-kmt child");
    if (!child) { CloseHandle(ready); pDestroyKm(&ckm.hKeyedMutex); return; }

    CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "die-kmt ready");
    Sleep(20); /* let child enter kmt_shm_lock and sleep 80ms holding shm->lock_futex */

    kmt_wait_ctx wc = { pAcquireKm2, pReleaseKm2, ckm.hKeyedMutex, -1, 0 };
    HANDLE waiter = CreateThread(NULL, 0, kmt_wait_proc, &wc, 0, NULL);
    CHECK(waiter != NULL, "kmt waiter thread");

    sig_storm_ctx sc = { waiter, 0, 0 };
    HANDLE storm = CreateThread(NULL, 0, sig_storm_proc, &sc, 0, NULL);
    CHECK(storm != NULL, "kmt sig storm thread");

    DWORD wr = WaitForSingleObject(waiter, 900);
    InterlockedExchange(&sc.stop, 1);
    WaitForSingleObject(storm, 2000);
    CloseHandle(storm);

    if (wr == WAIT_TIMEOUT) WaitForSingleObject(waiter, 3000);
    CloseHandle(waiter);

    DWORD cexit = 0;
    CHECK(WaitForSingleObject(child, 3000) == WAIT_OBJECT_0 && GetExitCodeProcess(child, &cexit), "die-kmt child exit");
    CHECK(cexit == 3, "die-kmt child exit=%lu want 3 (hook did not trigger)", (unsigned long)cexit);
    CHECK(sc.kicks >= 5, "kmt sig storm too few kicks=%ld", (long)sc.kicks);
    CHECK(wr == WAIT_OBJECT_0, "TMR-1 d3dkmt: dead-owner shm lock deadlocked under 8ms signals (elapsed=%lu ms, kicks=%ld)",
          (unsigned long)wc.elapsed_ms, (long)sc.kicks);
    CHECK(wc.st == ST_SUCCESS || wc.st == ST_ABANDONED_WAIT_0, "TMR-1 d3dkmt acquire st=%#lx", (unsigned long)wc.st);

    CloseHandle(child);
    CloseHandle(ready);
    pDestroyKm(&ckm.hKeyedMutex);
}

/* ============================================================================
 * 3. H7S-3: D3DKMTCreatePagingQueue monitored fence + CPU VA + cleanup
 * ============================================================================ */
static void test_h7s3(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    kmt_fn pCreatePQ   = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreatePagingQueue");
    kmt_fn pDestroyPQ  = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyPagingQueue");
    kmt_fn pDestroyDev = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    kmt_fn pCloseAd    = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    kmt_fn pSignalCpu  = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTSignalSynchronizationObjectFromCpu");
    kmt_fn pWaitCpu    = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTWaitForSynchronizationObjectFromCpu");
    kmt_fn pDestroySyn = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    CHECK(pCreatePQ && pDestroyPQ && pDestroyDev && pCloseAd && pSignalCpu && pWaitCpu && pDestroySyn,
          "missing D3DKMT paging queue / sync exports");
    if (!pCreatePQ || !pDestroyPQ || !pDestroyDev || !pCloseAd || !pSignalCpu || !pWaitCpu || !pDestroySyn) return;

    UINT ha = kmt_open_adapter(gdi);
    CHECK(ha != 0, "kmt_open_adapter");
    if (!ha) return;
    UINT hdev = kmt_create_device(gdi, ha);
    CHECK(hdev != 0, "kmt_create_device");
    if (!hdev) { KMT_CLOSEADAPTER_ ca = { ha }; pCloseAd(&ca); return; }

    /* Invalid device must fail */
    KMT_CREATE_PQ_ bad_pq;
    memset(&bad_pq, 0, sizeof bad_pq);
    bad_pq.hDevice = 0;
    CHECK(pCreatePQ(&bad_pq) == ST_INVALID_PARAMETER, "CreatePagingQueue(hDevice=0) should fail");
    bad_pq.hDevice = 0x7BAD0001u;
    CHECK(pCreatePQ(&bad_pq) == ST_INVALID_PARAMETER, "CreatePagingQueue(invalid hDevice) should fail");

    /* Guard-page probe: only 16 bytes writable before PAGE_NOACCESS -> must fail cleanly without crashing */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc guard test");
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect guard");
        BYTE *short_pq = pages + 4096 - 16; /* covers hDevice/Priority/hPagingQueue/hSyncObject, NOT FenceValueCPUVirtualAddress */
        memset(short_pq, 0, 16);
        memcpy(short_pq, &hdev, sizeof hdev);
        CHECK(pCreatePQ(short_pq) == ST_INVALID_PARAMETER, "CreatePagingQueue truncated buffer must fail probe");
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* Valid CreatePagingQueue */
    KMT_CREATE_PQ_ pq;
    memset(&pq, 0, sizeof pq);
    pq.hDevice = hdev;
    pq.Priority = 0;
    void *sentinel = (void *)(uintptr_t)0xDEADBEEFu;
    pq.FenceValueCPUVirtualAddress = sentinel;
    NTSTATUS_ st = pCreatePQ(&pq);
    CHECK(st == ST_SUCCESS, "CreatePagingQueue failed st=%#lx", (unsigned long)st);
    CHECK(pq.hPagingQueue != 0, "hPagingQueue is 0");
    CHECK(pq.hSyncObject != 0, "H7S-3: hSyncObject was left 0");
    CHECK(pq.FenceValueCPUVirtualAddress != NULL && pq.FenceValueCPUVirtualAddress != sentinel,
          "H7S-3: FenceValueCPUVirtualAddress untouched (%p)", pq.FenceValueCPUVirtualAddress);

    if (pq.hSyncObject && pq.FenceValueCPUVirtualAddress && pq.FenceValueCPUVirtualAddress != sentinel) {
        volatile UINT64 *fence_va = (volatile UINT64 *)pq.FenceValueCPUVirtualAddress;
        CHECK(*fence_va == 0, "initial paging fence=%llu want 0", (unsigned long long)*fence_va);

        /* Signal from CPU and observe through FenceValueCPUVirtualAddress + WaitFromCpu */
        UINT h_arr[1] = { pq.hSyncObject };
        UINT64 v_arr[1] = { 42 };
        KMT_SIGNAL_CPU_ sig = { hdev, 1, h_arr, v_arr, 0 };
        CHECK(pSignalCpu(&sig) == ST_SUCCESS, "SignalSynchronizationObjectFromCpu on paging fence");
        CHECK(*fence_va == 42, "paging fence=%llu want 42 after signal", (unsigned long long)*fence_va);

        KMT_WAIT_CPU_ wt = { hdev, 1, h_arr, v_arr, NULL, 0 };
        CHECK(pWaitCpu(&wt) == ST_SUCCESS, "WaitForSynchronizationObjectFromCpu on paging fence");
    }

    /* DestroyPagingQueue must destroy both hPagingQueue AND hSyncObject */
    uint32_t dpq = pq.hPagingQueue;
    CHECK(pDestroyPQ(&dpq) == ST_SUCCESS, "DestroyPagingQueue");
    CHECK(pDestroyPQ(&dpq) == ST_INVALID_PARAMETER, "double DestroyPagingQueue should fail");
    if (pq.hSyncObject) {
        UINT ds = pq.hSyncObject;
        CHECK(pDestroySyn(&ds) == ST_INVALID_PARAMETER, "H7S-3: paging queue hSyncObject leaked after DestroyPagingQueue");
    }

    /* Device teardown must destroy an un-destroyed paging queue AND its sync object */
    KMT_CREATE_PQ_ pq2;
    memset(&pq2, 0, sizeof pq2);
    pq2.hDevice = hdev;
    CHECK(pCreatePQ(&pq2) == ST_SUCCESS && pq2.hPagingQueue != 0 && pq2.hSyncObject != 0, "CreatePagingQueue #2");

    KMT_DESTROYDEVICE_ dd = { hdev };
    CHECK(pDestroyDev(&dd) == ST_SUCCESS, "DestroyDevice");
    uint32_t dpq2 = pq2.hPagingQueue;
    CHECK(pDestroyPQ(&dpq2) == ST_INVALID_PARAMETER, "pq2 leaked after DestroyDevice");
    if (pq2.hSyncObject) {
        UINT ds2 = pq2.hSyncObject;
        CHECK(pDestroySyn(&ds2) == ST_INVALID_PARAMETER, "pq2 sync leaked after DestroyDevice");
    }

    KMT_CLOSEADAPTER_ ca = { ha };
    pCloseAd(&ca);
}

/* ============================================================================
 * 4. H7S-4: D3DKMTDestroyDevice purges aux handles & context priority maps
 * ============================================================================ */
static void test_h7s4(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    kmt_fn pCreateCtx    = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateContext");
    kmt_fn pCreateCtxV   = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateContextVirtual");
    kmt_fn pDestroyCtx   = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyContext");
    kmt_fn pCreateHwCtx  = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateHwContext");
    kmt_fn pDestroyHwCtx = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyHwContext");
    kmt_fn pCreateHwQ    = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateHwQueue");
    kmt_fn pDestroyHwQ   = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyHwQueue");
    kmt_fn pCreatePQ     = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreatePagingQueue");
    kmt_fn pDestroyPQ    = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyPagingQueue");
    kmt_fn pSetPrio      = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTSetContextSchedulingPriority");
    kmt_fn pGetPrio      = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTGetContextSchedulingPriority");
    kmt_fn pSetInPrio    = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTSetContextInProcessSchedulingPriority");
    kmt_fn pGetInPrio    = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTGetContextInProcessSchedulingPriority");
    kmt_fn pDestroyDev   = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    kmt_fn pCloseAd      = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    CHECK(pCreateCtx && pCreateCtxV && pDestroyCtx && pCreateHwCtx && pDestroyHwCtx &&
          pCreateHwQ && pDestroyHwQ && pCreatePQ && pDestroyPQ &&
          pSetPrio && pGetPrio && pSetInPrio && pGetInPrio && pDestroyDev && pCloseAd,
          "missing D3DKMT H7S-4 exports");
    if (!pCreateCtx || !pDestroyDev || !pCloseAd) return;

    UINT ha = kmt_open_adapter(gdi);
    CHECK(ha != 0, "H7S-4 open adapter");
    if (!ha) return;
    UINT dev1 = kmt_create_device(gdi, ha);
    UINT dev2 = kmt_create_device(gdi, ha);
    CHECK(dev1 != 0 && dev2 != 0 && dev1 != dev2, "H7S-4 create devices");

    /* Children on dev1 */
    KMT_CREATE_CTX_ c1; memset(&c1, 0, sizeof c1); c1.hDevice = dev1;
    CHECK(pCreateCtx(&c1) == ST_SUCCESS && c1.hContext != 0, "CreateContext dev1");

    KMT_CREATE_CTX_ cv1; memset(&cv1, 0, sizeof cv1); cv1.hDevice = dev1;
    CHECK(pCreateCtxV(&cv1) == ST_SUCCESS && cv1.hContext != 0, "CreateContextVirtual dev1");

    KMT_CREATE_HWCTX_ hc1; memset(&hc1, 0, sizeof hc1); hc1.hDevice = dev1;
    CHECK(pCreateHwCtx(&hc1) == ST_SUCCESS && hc1.hHwContext != 0, "CreateHwContext dev1");

    KMT_CREATE_HWQ_ hq1; memset(&hq1, 0, sizeof hq1); hq1.hHwContext = hc1.hHwContext;
    CHECK(pCreateHwQ(&hq1) == ST_SUCCESS && hq1.hHwQueue != 0, "CreateHwQueue dev1");

    KMT_CREATE_PQ_ pq1; memset(&pq1, 0, sizeof pq1); pq1.hDevice = dev1;
    CHECK(pCreatePQ(&pq1) == ST_SUCCESS && pq1.hPagingQueue != 0, "CreatePagingQueue dev1");

    KMT_CTX_PRIO_ p1 = { c1.hContext, 7 }, ip1 = { c1.hContext, 4 };
    CHECK(pSetPrio(&p1) == ST_SUCCESS && pSetInPrio(&ip1) == ST_SUCCESS, "SetPrio dev1");

    /* Child on dev2 + legacy hDevice=0 context (must survive dev1 destruction) */
    KMT_CREATE_CTX_ c2; memset(&c2, 0, sizeof c2); c2.hDevice = dev2;
    CHECK(pCreateCtx(&c2) == ST_SUCCESS && c2.hContext != 0, "CreateContext dev2");
    KMT_CTX_PRIO_ p2 = { c2.hContext, 9 }, ip2 = { c2.hContext, 6 };
    CHECK(pSetPrio(&p2) == ST_SUCCESS && pSetInPrio(&ip2) == ST_SUCCESS, "SetPrio dev2");

    KMT_CREATE_CTX_ c0; memset(&c0, 0, sizeof c0); c0.hDevice = 0;
    CHECK(pCreateCtx(&c0) == ST_SUCCESS && c0.hContext != 0, "CreateContext hDevice=0 legacy");

    /* Destroy dev1 -> ALL dev1 aux handles & priority entries must be purged */
    KMT_DESTROYDEVICE_ dd1 = { dev1 };
    CHECK(pDestroyDev(&dd1) == ST_SUCCESS, "DestroyDevice(dev1)");

    /* Check priorities FIRST (before calling DestroyContext, which would erase them on golden) */
    p1.Priority = 99; ip1.Priority = 99;
    CHECK(pGetPrio(&p1) == ST_SUCCESS && p1.Priority == 0, "H7S-4: ctx_prio leaked (%d)", p1.Priority);
    CHECK(pGetInPrio(&ip1) == ST_SUCCESS && ip1.Priority == 0, "H7S-4: ctx_inproc_prio leaked (%d)", ip1.Priority);

    uint32_t h;
    h = c1.hContext;   CHECK(pDestroyCtx(&h) == ST_INVALID_PARAMETER, "H7S-4: Context leaked after DestroyDevice");
    h = cv1.hContext;  CHECK(pDestroyCtx(&h) == ST_INVALID_PARAMETER, "H7S-4: ContextVirtual leaked after DestroyDevice");
    h = hc1.hHwContext; CHECK(pDestroyHwCtx(&h) == ST_INVALID_PARAMETER, "H7S-4: HwContext leaked after DestroyDevice");
    h = hq1.hHwQueue;  CHECK(pDestroyHwQ(&h) == ST_INVALID_PARAMETER, "H7S-4: HwQueue leaked after DestroyDevice");
    h = pq1.hPagingQueue; CHECK(pDestroyPQ(&h) == ST_INVALID_PARAMETER, "H7S-4: PagingQueue leaked after DestroyDevice");

    /* dev2 and hDevice=0 children must be untouched */
    p2.Priority = 0; ip2.Priority = 0;
    CHECK(pGetPrio(&p2) == ST_SUCCESS && p2.Priority == 9, "dev2 ctx_prio corrupted (%d)", p2.Priority);
    CHECK(pGetInPrio(&ip2) == ST_SUCCESS && ip2.Priority == 6, "dev2 ctx_inproc_prio corrupted (%d)", ip2.Priority);

    KMT_DESTROYDEVICE_ dd2 = { dev2 };
    CHECK(pDestroyDev(&dd2) == ST_SUCCESS, "DestroyDevice(dev2)");
    h = c2.hContext; CHECK(pDestroyCtx(&h) == ST_INVALID_PARAMETER, "dev2 Context leaked after DestroyDevice");
    h = c0.hContext; CHECK(pDestroyCtx(&h) == ST_SUCCESS, "hDevice=0 Context erroneously purged by DestroyDevice");

    KMT_CLOSEADAPTER_ ca = { ha };
    pCloseAd(&ca);
}

/* ============================================================================
 * 5. LPF-7: unshared relative timers skip global timer_lock
 * ============================================================================ */
typedef struct {
    volatile LONG stop;
    LONGLONG (WINAPI *pClockStep)(LONGLONG);
} lpf7_storm_ctx;

static DWORD WINAPI lpf7_clock_storm(LPVOID arg)
{
    lpf7_storm_ctx *c = (lpf7_storm_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->pClockStep(0);
    }
    return 0;
}

static volatile LONG g_lpf7_apc_hits = 0;
static void CALLBACK lpf7_apc_cb(LPVOID arg, DWORD lo, DWORD hi)
{
    (void)arg; (void)lo; (void)hi;
    InterlockedIncrement(&g_lpf7_apc_hits);
}

static DWORD WINAPI lpf7_race_worker(LPVOID arg)
{
    (void)arg;
    /* Stress unlisted <-> listed transitions and concurrent timer_main expiry vs CloseHandle */
    for (int i = 0; i < 60; i++) {
        HANDLE t = CreateWaitableTimerW(NULL, TRUE, NULL);
        if (!t) continue;
        LARGE_INTEGER rel;
        rel.QuadPart = -10000LL; /* 1 ms */
        SetWaitableTimer(t, &rel, 0, (i & 1) ? lpf7_apc_cb : NULL, NULL, FALSE);
        if ((i & 3) == 0) CancelWaitableTimer(t);
        else if ((i & 3) == 1) Sleep(1);
        CloseHandle(t);
    }
    return 0;
}

static void test_lpf7(void)
{
    /* Part A: functional correctness of unshared relative timers + listed transitions */
    HANDLE t = CreateWaitableTimerW(NULL, TRUE, NULL);
    CHECK(t != NULL, "CreateWaitableTimerW");
    if (!t) return;

    LARGE_INTEGER due;
    due.QuadPart = -200000LL; /* 20 ms relative */
    CHECK(SetWaitableTimer(t, &due, 0, NULL, NULL, FALSE), "SetWaitableTimer rel");
    CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0, "unshared rel timer did not fire");

    due.QuadPart = -50000000LL; /* 5 s */
    CHECK(SetWaitableTimer(t, &due, 0, NULL, NULL, FALSE), "SetWaitableTimer cancel test");
    CHECK(CancelWaitableTimer(t), "CancelWaitableTimer");
    CHECK(WaitForSingleObject(t, 0) == WAIT_TIMEOUT, "cancelled timer signaled");

    /* Transition: unlisted -> listed (APC) -> unlisted (no APC) -> close */
    InterlockedExchange(&g_lpf7_apc_hits, 0);
    due.QuadPart = -100000LL; /* 10 ms */
    CHECK(SetWaitableTimer(t, &due, 0, lpf7_apc_cb, NULL, FALSE), "SetWaitableTimer APC");
    DWORD wr = WaitForSingleObjectEx(t, 2000, TRUE);
    if (wr == WAIT_OBJECT_0) SleepEx(0, TRUE);
    CHECK(g_lpf7_apc_hits >= 1, "listed APC timer did not fire (wr=%#lx, hits=%ld)", (unsigned long)wr, (long)g_lpf7_apc_hits);
    due.QuadPart = -200000LL;
    CHECK(SetWaitableTimer(t, &due, 0, NULL, NULL, FALSE), "SetWaitableTimer back to unlisted");
    CHECK(CancelWaitableTimer(t), "CancelWaitableTimer after APC");
    CloseHandle(t);

    /* Concurrent timer_main pop vs CloseHandle race stress */
    HANDLE rth[3];
    for (int i = 0; i < 3; i++) rth[i] = CreateThread(NULL, 0, lpf7_race_worker, NULL, 0, NULL);
    WaitForMultipleObjects(3, rth, TRUE, 4000);
    for (int i = 0; i < 3; i++) CloseHandle(rth[i]);

    /* Part B: timer_lock contention immunity for unshared relative timers.
     * Populate timer_heap with 2000 far-future absolute timers and hammer timer_lock via
     * TitaniaTestClockStep(0). Unshared relative SetWaitableTimer/CancelWaitableTimer/CloseHandle
     * must not stall behind timer_lock. */
    LONGLONG (WINAPI *pClockStep)(LONGLONG) =
        (LONGLONG (WINAPI *)(LONGLONG))(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaTestClockStep");
    CHECK(pClockStep != NULL && pClockStep(0) != -1, "TitaniaTestClockStep requires TITANIA_TEST_HOOKS=1");
    if (!pClockStep) return;

    enum { N_ABS = 2000 };
    HANDLE *abs_t = (HANDLE *)calloc(N_ABS, sizeof(HANDLE));
    CHECK(abs_t != NULL, "alloc abs_t");
    if (!abs_t) return;

    FILETIME ft_now;
    GetSystemTimeAsFileTime(&ft_now);
    ULARGE_INTEGER u;
    u.LowPart = ft_now.dwLowDateTime;
    u.HighPart = ft_now.dwHighDateTime;
    u.QuadPart += 36000000000ULL; /* +1 hour absolute FILETIME -> listed on timer_heap */
    LARGE_INTEGER abs_due;
    abs_due.QuadPart = (LONGLONG)u.QuadPart;

    for (int i = 0; i < N_ABS; i++) {
        abs_t[i] = CreateWaitableTimerW(NULL, TRUE, NULL);
        if (abs_t[i]) SetWaitableTimer(abs_t[i], &abs_due, 0, NULL, NULL, FALSE);
    }

    LARGE_INTEGER freq, q0, q1;
    QueryPerformanceFrequency(&freq);
    HANDLE rel_t = CreateWaitableTimerW(NULL, TRUE, NULL);
    CHECK(rel_t != NULL, "rel_t");
    LARGE_INTEGER rel_due;
    rel_due.QuadPart = -10000000LL; /* 1 s relative */

    /* Baseline: uncontended unshared relative Set+Cancel */
    enum { N_OPS = 8000 };
    QueryPerformanceCounter(&q0);
    for (int i = 0; i < N_OPS; i++) {
        SetWaitableTimer(rel_t, &rel_due, 0, NULL, NULL, FALSE);
        CancelWaitableTimer(rel_t);
    }
    QueryPerformanceCounter(&q1);
    double base_us = (double)(q1.QuadPart - q0.QuadPart) * 1e6 / (double)freq.QuadPart;

    /* Now hammer timer_lock with 2 threads running timer_clock_set over 2000 listed timers */
    lpf7_storm_ctx sc = { 0, pClockStep };
    HANDLE sth[2];
    sth[0] = CreateThread(NULL, 0, lpf7_clock_storm, &sc, 0, NULL);
    sth[1] = CreateThread(NULL, 0, lpf7_clock_storm, &sc, 0, NULL);
    Sleep(15);

    QueryPerformanceCounter(&q0);
    for (int i = 0; i < N_OPS; i++) {
        SetWaitableTimer(rel_t, &rel_due, 0, NULL, NULL, FALSE);
        CancelWaitableTimer(rel_t);
    }
    QueryPerformanceCounter(&q1);
    double cont_us = (double)(q1.QuadPart - q0.QuadPart) * 1e6 / (double)freq.QuadPart;

    /* Also measure create+arm+close under timer_lock storm */
    QueryPerformanceCounter(&q0);
    for (int i = 0; i < 400; i++) {
        HANDLE tmp = CreateWaitableTimerW(NULL, TRUE, NULL);
        if (tmp) {
            SetWaitableTimer(tmp, &rel_due, 0, NULL, NULL, FALSE);
            CloseHandle(tmp);
        }
    }
    QueryPerformanceCounter(&q1);
    double destroy_us = (double)(q1.QuadPart - q0.QuadPart) * 1e6 / (double)freq.QuadPart;

    InterlockedExchange(&sc.stop, 1);
    WaitForMultipleObjects(2, sth, TRUE, 3000);
    CloseHandle(sth[0]);
    CloseHandle(sth[1]);
    CloseHandle(rel_t);
    for (int i = 0; i < N_ABS; i++) if (abs_t[i]) CloseHandle(abs_t[i]);
    free(abs_t);

    double ratio = cont_us / (base_us > 1.0 ? base_us : 1.0);
    printf("lpf7: base=%.0fus cont=%.0fus ratio=%.2fx destroy400=%.0fus\n", base_us, cont_us, ratio, destroy_us);
    /* On golden, timer_lock contention under 2000-timer clock storm slows Set+Cancel by 5x-100x+.
     * Without timer_lock, ratio stays near ~1x-2x. */
    CHECK(ratio < 3.0,
          "LPF-7: unshared relative timers stalled on timer_lock (base=%.0fus cont=%.0fus ratio=%.2fx)",
          base_us, cont_us, ratio);
    CHECK(destroy_us < 15000.0,
          "LPF-7: unshared relative timer destroy stalled on timer_lock (destroy400=%.0fus)", destroy_us);
}

/* ============================================================================
 * Child modes & main
 * ============================================================================ */
int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "die-shobj") == 0) {
        HANDLE m = OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, L"TitaniaDieLocked80");
        HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"TitaniaTmr1ShobjReady");
        if (!m || !ready || !SetEvent(ready)) return 120;
        WaitForSingleObject(m, 0);
        return 121; /* not reached when TITANIA_TEST_HOOKS=1 -> _exit(3) */
    }
    if (argc >= 3 && strcmp(argv[1], "die-kmt") == 0) {
        UINT hShared = (UINT)strtoul(argv[2], NULL, 10);
        HMODULE gdi = LoadLibraryA("gdi32.dll");
        kmt_fn pOpenKm2    = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTOpenKeyedMutex2");
        kmt_fn pAcquireKm2 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTAcquireKeyedMutex2");
        HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"TitaniaTmr1KmtReady");
        if (!pOpenKm2 || !pAcquireKm2 || !ready) return 122;
        KMT_OPEN_KM2_ okm;
        memset(&okm, 0, sizeof okm);
        okm.hSharedHandle = hShared;
        if (pOpenKm2(&okm) != ST_SUCCESS || !okm.hKeyedMutex) return 123;
        SetEvent(ready);
        LONGLONG tmo = 0;
        KMT_ACQUIRE_KM2_ acq;
        memset(&acq, 0, sizeof acq);
        acq.hKeyedMutex = okm.hKeyedMutex;
        acq.Key = 0;
        acq.pTimeout = &tmo;
        pAcquireKm2(&acq);
        return 124; /* not reached when TT_TEST_KMT_SHM_DIE_MS hook triggers _exit(3) */
    }

    const char *mode = argc >= 2 ? argv[1] : "all";
    int run_all = strcmp(mode, "all") == 0;

    if (run_all || strcmp(mode, "dls2") == 0) test_dls2();
    if (run_all || strcmp(mode, "tmr1") == 0) { test_tmr1_shobj(); test_tmr1_kmt(); }
    if (run_all || strcmp(mode, "h7s3") == 0) test_h7s3();
    if (run_all || strcmp(mode, "h7s4") == 0) test_h7s4();
    if (run_all || strcmp(mode, "lpf7") == 0) test_lpf7();

    if (g_fail) {
        printf("TEST_H7_SYNC_D3DKMT_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H7_SYNC_D3DKMT_1440 %s OK\n", mode);
    return 0;
}
