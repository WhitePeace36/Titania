/*
 * PerfHunt 1 ABI & Algorithmic Scaling regression test (PH1-ABI-02, PH1-ABI-06, PH1-ABI-07p2, PH1-ABI-08p2/3):
 *   1. crypt32 I_Crypt*LruCache O(1) intrusive LRU + hash buckets + 64B SBO key:
 *      Create/Add/Find/FindData/Touch/Evict/Remove/Flush/Free/WalkAll/Disable+Enable,
 *      duplicate keys + EnumMatching ordering, 0B/64B/>64B keys, multi-rehash scaling.
 *   2. ntdll WorkerFactory 0-spill syscalls: Create/Release/Ready/Set/Query/Shutdown/Wait.
 *   3. ntdll/kernel32 XState + SRW + FeatureConfig TT_NOSP exports:
 *      InitializeContext/InitializeContext2/RtlLocateExtendedFeature/RtlSetExtendedFeaturesMask,
 *      RtlUpdateClonedSRWLock, RtlQuery*FeatureConfiguration*.
 *   4. shlwapi/user32 0-spill printf/path/str exports:
 *      wsprintfA/W, wnsprintfA/W, wvnsprintfA/W, PathIsRootW, PathRemoveBackslashW,
 *      StrToIntExA/W, IsChar*W, IsCharSpaceA, ChrCmpIA.
 *   5. advapi32/ntdll security 0-spill exports:
 *      IsValidSid, EqualSid, EqualPrefixSid, NtAllocateLocallyUniqueId.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <shlwapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL: %s (line %d, err=0x%lx)\n", msg, __LINE__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. crypt32 I_Crypt*LruCache ---- */
typedef struct {
    DWORD dwFlags;
    void *pfnHash;
    void (WINAPI *pfnOnRemoval)(void *, void *);
    DWORD cBuckets;
    DWORD cMaxEntries;
} LRU_CFG;

static int g_lru_removed_count = 0;
static void *g_lru_last_removed = NULL;
static void *g_lru_last_ctx = NULL;
static void WINAPI on_lru_removal(void *pvData, void *pvCtx)
{
    g_lru_removed_count++;
    g_lru_last_removed = pvData;
    g_lru_last_ctx = pvCtx;
}

static int g_walk_count = 0;
static BOOL WINAPI on_lru_walk(void *pvData, void *pvArg)
{
    (void)pvData;
    int *stop_at = (int *)pvArg;
    g_walk_count++;
    return (*stop_at > 0 && g_walk_count >= *stop_at) ? FALSE : TRUE;
}

static void test_crypt32_lru(void)
{
    HMODULE c32 = LoadLibraryA("crypt32.dll");
    CHECK(c32 != NULL, "LoadLibraryA(crypt32.dll)");
    if (!c32) return;

    typedef BOOL (WINAPI *fn_create_cache)(LRU_CFG *, void **);
    typedef BOOL (WINAPI *fn_create_entry)(void *, const DATA_BLOB *, void *, void **);
    typedef BOOL (WINAPI *fn_insert)(void *, void *);
    typedef void *(WINAPI *fn_find)(void *, const DATA_BLOB *);
    typedef void *(WINAPI *fn_find_data)(void *, const DATA_BLOB *, void **);
    typedef void (WINAPI *fn_release)(void *);
    typedef void (WINAPI *fn_remove)(void *, DWORD, void *);
    typedef void *(WINAPI *fn_enum)(void *);
    typedef void (WINAPI *fn_touch)(void *, DWORD);
    typedef void *(WINAPI *fn_get_data)(void *);
    typedef DATA_BLOB *(WINAPI *fn_get_id)(void *);
    typedef DWORD (WINAPI *fn_flush)(void *, DWORD, void *);
    typedef void *(WINAPI *fn_free)(void *, DWORD, void *);
    typedef void (WINAPI *fn_walk)(void *, BOOL (WINAPI *)(void *, void *), void *);
    typedef void (WINAPI *fn_disable)(void *);
    typedef void (WINAPI *fn_enable)(void *, void *);

    fn_create_cache pCreateCache = (fn_create_cache)GetProcAddress(c32, "I_CryptCreateLruCache");
    fn_create_entry pCreateEntry = (fn_create_entry)GetProcAddress(c32, "I_CryptCreateLruEntry");
    fn_insert       pInsert      = (fn_insert)GetProcAddress(c32, "I_CryptInsertLruEntry");
    fn_find         pFind        = (fn_find)GetProcAddress(c32, "I_CryptFindLruEntry");
    fn_find_data    pFindData    = (fn_find_data)GetProcAddress(c32, "I_CryptFindLruEntryData");
    fn_release      pRelease     = (fn_release)GetProcAddress(c32, "I_CryptReleaseLruEntry");
    fn_remove       pRemove      = (fn_remove)GetProcAddress(c32, "I_CryptRemoveLruEntry");
    fn_enum         pEnum        = (fn_enum)GetProcAddress(c32, "I_CryptEnumMatchingLruEntries");
    fn_touch        pTouch       = (fn_touch)GetProcAddress(c32, "I_CryptTouchLruEntry");
    fn_get_data     pGetData     = (fn_get_data)GetProcAddress(c32, "I_CryptGetLruEntryData");
    fn_get_id       pGetId       = (fn_get_id)GetProcAddress(c32, "I_CryptGetLruEntryIdentifier");
    fn_flush        pFlush       = (fn_flush)GetProcAddress(c32, "I_CryptFlushLruCache");
    fn_free         pFree        = (fn_free)GetProcAddress(c32, "I_CryptFreeLruCache");
    fn_walk         pWalk        = (fn_walk)GetProcAddress(c32, "I_CryptWalkAllLruCacheEntries");
    fn_disable      pDisable     = (fn_disable)GetProcAddress(c32, "I_CryptDisableLruOfEntries");
    fn_enable       pEnable      = (fn_enable)GetProcAddress(c32, "I_CryptEnableLruOfEntries");

    CHECK(pCreateCache && pCreateEntry && pInsert && pFind && pFindData &&
          pRelease && pRemove && pEnum && pTouch && pGetData && pGetId &&
          pFlush && pFree && pWalk && pDisable && pEnable, "crypt32 LRU exports present");
    if (!pCreateCache || !pCreateEntry || !pInsert || !pFind || !pFindData || !pRelease || !pRemove || !pEnum || !pTouch || !pGetData || !pGetId || !pFlush || !pFree) return;

    /* 1a. LRU eviction order + Find/FindData + callback */
    g_lru_removed_count = 0; g_lru_last_removed = NULL; g_lru_last_ctx = NULL;
    LRU_CFG cfg = { 0, NULL, on_lru_removal, 4, 3 };
    void *cache = NULL;
    CHECK(pCreateCache(&cfg, &cache) && cache != NULL, "I_CryptCreateLruCache max=3");

    const char *keys[4] = { "kA", "kB", "kC", "kD" };
    void *ents[4] = { 0 };
    for (int i = 0; i < 3; i++) {
        DATA_BLOB b = { 2, (BYTE *)keys[i] };
        CHECK(pCreateEntry(cache, &b, (void *)(uintptr_t)(0x100 + i), &ents[i]), "CreateEntry A..C");
        CHECK(pInsert(ents[i], NULL), "Insert A..C");
        pRelease(ents[i]);
    }
    /* Touch kA via FindData so order becomes B(LRU), C, A(MRU) */
    DATA_BLOB bA = { 2, (BYTE *)"kA" };
    void *hFound = NULL;
    void *dA = pFindData(cache, &bA, &hFound);
    CHECK(dA == (void *)(uintptr_t)0x100 && hFound != NULL, "FindData(kA) returns data & handle");
    if (hFound) {
        DATA_BLOB *id = pGetId(hFound);
        CHECK(id && id->cbData == 2 && memcmp(id->pbData, "kA", 2) == 0, "GetIdentifier(kA)");
        pRelease(hFound);
    }
    /* Insert kD -> evicts kB (LRU) */
    DATA_BLOB bD = { 2, (BYTE *)"kD" };
    CHECK(pCreateEntry(cache, &bD, (void *)(uintptr_t)0x103, &ents[3]), "CreateEntry D");
    CHECK(pInsert(ents[3], NULL), "Insert D triggers eviction");
    pRelease(ents[3]);
    CHECK(g_lru_removed_count == 1 && g_lru_last_removed == (void *)(uintptr_t)0x101,
          "LRU eviction evicted kB (0x101) and fired callback");
    DATA_BLOB bB = { 2, (BYTE *)"kB" };
    CHECK(pFind(cache, &bB) == NULL, "kB no longer in cache");
    CHECK(pFindData(cache, &bA, NULL) == (void *)(uintptr_t)0x100, "kA still in cache");
    CHECK(pFindData(cache, &bD, NULL) == (void *)(uintptr_t)0x103, "kD in cache");

    /* Disable LRU -> inserting 4th entry does NOT evict */
    pDisable(cache);
    DATA_BLOB bE = { 2, (BYTE *)"kE" };
    void *eE = NULL;
    CHECK(pCreateEntry(cache, &bE, (void *)(uintptr_t)0x104, &eE) && pInsert(eE, NULL), "Insert E while LRU disabled");
    pRelease(eE);
    CHECK(g_lru_removed_count == 1, "No eviction while LRU disabled");
    pEnable(cache, NULL);

    /* WalkAll */
    g_walk_count = 0;
    int stop_at = 2;
    pWalk(cache, on_lru_walk, &stop_at);
    CHECK(g_walk_count == 2, "WalkAll stops early when callback returns FALSE");

    /* Flush with removal context */
    g_lru_removed_count = 0;
    void *ctx_tag = (void *)(uintptr_t)0xCAFE;
    pFlush(cache, 0, ctx_tag);
    CHECK(g_lru_removed_count == 4 && g_lru_last_ctx == ctx_tag, "Flush removed all 4 entries with ctx");
    CHECK(pFind(cache, &bA) == NULL && pFind(cache, &bD) == NULL, "Cache empty after Flush");

    /* 1b. Duplicate keys + EnumMatching order + Touch reorder */
    const BYTE dup_key[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    DATA_BLOB bDup = { sizeof(dup_key), (BYTE *)dup_key };
    LRU_CFG cfg2 = { 0, NULL, on_lru_removal, 2, 0 }; /* unlimited */
    void *c2 = NULL;
    CHECK(pCreateCache(&cfg2, &c2) && c2 != NULL, "Create unlimited cache");
    void *d_ents[3] = { 0 };
    for (int i = 0; i < 3; i++) {
        CHECK(pCreateEntry(c2, &bDup, (void *)(uintptr_t)(0x200 + i), &d_ents[i]), "Create dup entry");
        CHECK(pInsert(d_ents[i], NULL), "Insert dup entry");
    }
    /* Find returns newest (0x202), EnumMatching yields 0x201 then 0x200 */
    void *m = pFind(c2, &bDup);
    CHECK(m != NULL && pGetData(m) == (void *)(uintptr_t)0x202, "Find dup returns MRU (0x202)");
    m = pEnum(m);
    CHECK(m != NULL && pGetData(m) == (void *)(uintptr_t)0x201, "EnumMatching #1 returns 0x201");
    m = pEnum(m);
    CHECK(m != NULL && pGetData(m) == (void *)(uintptr_t)0x200, "EnumMatching #2 returns 0x200");
    m = pEnum(m);
    CHECK(m == NULL, "EnumMatching #3 returns NULL");

    /* Touch 0x200 -> now Find returns 0x200, EnumMatching yields 0x202 then 0x201 */
    pTouch(d_ents[0], 0);
    m = pFind(c2, &bDup);
    CHECK(m != NULL && pGetData(m) == (void *)(uintptr_t)0x200, "After Touch, Find dup returns 0x200");
    m = pEnum(m);
    CHECK(m != NULL && pGetData(m) == (void *)(uintptr_t)0x202, "After Touch, EnumMatching #1 returns 0x202");
    m = pEnum(m);
    CHECK(m != NULL && pGetData(m) == (void *)(uintptr_t)0x201, "After Touch, EnumMatching #2 returns 0x201");
    m = pEnum(m);
    CHECK(m == NULL, "After Touch, EnumMatching #3 returns NULL");

    /* Remove middle entry with suppress flag */
    g_lru_removed_count = 0;
    pRemove(d_ents[1], 1 /* LRU_SUPPRESS_REMOVAL_NOTIFICATION */, NULL);
    for (int i = 0; i < 3; i++) pRelease(d_ents[i]);
    CHECK(g_lru_removed_count == 0, "Remove with suppress flag suppressed callback");

    /* 1c. Boundary key sizes: 0 B, 64 B (exact SBO), 160 B (>64 B heap fallback) */
    BYTE k64[64], k160[160];
    for (int i = 0; i < 64; i++) k64[i] = (BYTE)(i * 3 + 7);
    for (int i = 0; i < 160; i++) k160[i] = (BYTE)(i * 5 + 11);
    DATA_BLOB b0   = { 0, NULL };
    DATA_BLOB b64  = { 64, k64 };
    DATA_BLOB b160 = { 160, k160 };
    void *e0 = NULL, *e64 = NULL, *e160 = NULL;
    CHECK(pCreateEntry(c2, &b0,   (void *)(uintptr_t)0x300, &e0)   && pInsert(e0, NULL),   "Insert 0B key");
    CHECK(pCreateEntry(c2, &b64,  (void *)(uintptr_t)0x301, &e64)  && pInsert(e64, NULL),  "Insert 64B key");
    CHECK(pCreateEntry(c2, &b160, (void *)(uintptr_t)0x302, &e160) && pInsert(e160, NULL), "Insert 160B key");
    pRelease(e0); pRelease(e64); pRelease(e160);
    CHECK(pFindData(c2, &b0,   NULL) == (void *)(uintptr_t)0x300, "Find 0B key");
    CHECK(pFindData(c2, &b64,  NULL) == (void *)(uintptr_t)0x301, "Find 64B SBO key");
    CHECK(pFindData(c2, &b160, NULL) == (void *)(uintptr_t)0x302, "Find 160B heap key");

    /* 1d. Scaling / multi-rehash test (512 entries with cap 256) */
    LRU_CFG cfg3 = { 0, NULL, NULL, 1, 256 };
    void *c3 = NULL;
    CHECK(pCreateCache(&cfg3, &c3) && c3 != NULL, "Create scaling cache max=256");
    for (uint32_t i = 0; i < 512; i++) {
        BYTE kb[8];
        memcpy(kb, &i, 4);
        kb[4] = (BYTE)(i ^ 0x5A); kb[5] = (BYTE)(i >> 1); kb[6] = 0xAA; kb[7] = 0x55;
        DATA_BLOB b = { 8, kb };
        void *ent = NULL;
        CHECK(pCreateEntry(c3, &b, (void *)(uintptr_t)(0x1000 + i), &ent) && pInsert(ent, NULL), "Scale insert");
        pRelease(ent);
    }
    int evicted_ok = 1, kept_ok = 1;
    for (uint32_t i = 0; i < 256; i++) {
        BYTE kb[8];
        memcpy(kb, &i, 4);
        kb[4] = (BYTE)(i ^ 0x5A); kb[5] = (BYTE)(i >> 1); kb[6] = 0xAA; kb[7] = 0x55;
        DATA_BLOB b = { 8, kb };
        if (pFindData(c3, &b, NULL) != NULL) { evicted_ok = 0; break; }
    }
    for (uint32_t i = 256; i < 512; i++) {
        BYTE kb[8];
        memcpy(kb, &i, 4);
        kb[4] = (BYTE)(i ^ 0x5A); kb[5] = (BYTE)(i >> 1); kb[6] = 0xAA; kb[7] = 0x55;
        DATA_BLOB b = { 8, kb };
        if (pFindData(c3, &b, NULL) != (void *)(uintptr_t)(0x1000 + i)) { kept_ok = 0; break; }
    }
    CHECK(evicted_ok, "First 256 entries evicted across rehashes");
    CHECK(kept_ok, "Last 256 entries found after rehashes");

    pFree(c3, 0, NULL);
    pFree(c2, 1, NULL);
    pFree(cache, 1, NULL);
}

/* ---- 2. ntdll WorkerFactory ---- */
typedef struct {
    int64_t Timeout;
    int64_t RetryTimeout;
    int64_t IdleTimeout;
    BOOLEAN Paused;
    BOOLEAN TimerSet;
    BOOLEAN QueuedToExWorker;
    BOOLEAN MayCreate;
    BOOLEAN CreateInProgress;
    BOOLEAN InsertedIntoQueue;
    BOOLEAN Shutdown;
    ULONG BindingCount;
    ULONG ThreadMinimum;
    ULONG ThreadMaximum;
    ULONG PendingWorkerCount;
    ULONG WaitingWorkerCount;
    ULONG TotalWorkerCount;
    ULONG ReleaseCount;
    int64_t InfiniteWaitGoal;
    void *StartRoutine;
    void *StartParameter;
    HANDLE ProcessId;
    SIZE_T StackReserve;
    SIZE_T StackCommit;
    LONG LastThreadCreationStatus;
} WF_BASIC_INFO;

static void test_workerfactory(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll)");
    if (!nt) return;

    typedef LONG (WINAPI *fn_create)(HANDLE *, DWORD, const void *, HANDLE, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T);
    typedef LONG (WINAPI *fn_query)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef LONG (WINAPI *fn_set)(HANDLE, ULONG, const void *, ULONG);
    typedef LONG (WINAPI *fn_rel)(HANDLE);
    typedef LONG (WINAPI *fn_ready)(HANDLE);
    typedef LONG (WINAPI *fn_shut)(HANDLE, LONG *);
    typedef LONG (WINAPI *fn_wait)(HANDLE, void *, ULONG, ULONG *, void *);

    fn_create pCreate = (fn_create)GetProcAddress(nt, "NtCreateWorkerFactory");
    fn_query  pQuery  = (fn_query)GetProcAddress(nt, "NtQueryInformationWorkerFactory");
    fn_set    pSet    = (fn_set)GetProcAddress(nt, "NtSetInformationWorkerFactory");
    fn_rel    pRel    = (fn_rel)GetProcAddress(nt, "NtReleaseWorkerFactoryWorker");
    fn_ready  pReady  = (fn_ready)GetProcAddress(nt, "NtWorkerFactoryWorkerReady");
    fn_shut   pShut   = (fn_shut)GetProcAddress(nt, "NtShutdownWorkerFactory");
    fn_wait   pWait   = (fn_wait)GetProcAddress(nt, "NtWaitForWorkViaWorkerFactory");
    CHECK(pCreate && pQuery && pSet && pRel && pReady && pShut && pWait, "WorkerFactory exports present");
    if (!pCreate || !pQuery || !pSet || !pRel || !pReady || !pShut || !pWait) return;

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(iocp != NULL, "CreateIoCompletionPort");
    HANDLE wf = NULL;
    LONG st = pCreate(&wf, 0x000F003Fu, NULL, iocp, (HANDLE)(LONG_PTR)-1, (void *)(uintptr_t)0x1234, (void *)(uintptr_t)0x5678, 8, 65536, 4096);
    CHECK(st == 0 && wf != NULL, "NtCreateWorkerFactory");

    ULONG tmin = 2;
    CHECK(pSet(wf, 4 /* ThreadMinimum */, &tmin, sizeof(tmin)) == 0, "NtSetInformationWorkerFactory(ThreadMinimum)");
    ULONG paused = 1;
    CHECK(pSet(wf, 6 /* Paused */, &paused, sizeof(paused)) == 0, "NtSetInformationWorkerFactory(Paused=1)");
    paused = 0;
    CHECK(pSet(wf, 6 /* Paused */, &paused, sizeof(paused)) == 0, "NtSetInformationWorkerFactory(Paused=0)");

    CHECK(pRel(wf) == 0 && pRel(wf) == 0, "NtReleaseWorkerFactoryWorker x2");
    CHECK(pReady(wf) == 0, "NtWorkerFactoryWorkerReady");

    /* Invalid / pseudo handle error checks */
    CHECK((ULONG)pRel(NULL) == 0xC0000008u, "NtReleaseWorkerFactoryWorker(NULL) -> STATUS_INVALID_HANDLE");
    CHECK((ULONG)pReady((HANDLE)(LONG_PTR)-1) == 0xC0000024u, "NtWorkerFactoryWorkerReady(-1) -> STATUS_OBJECT_TYPE_MISMATCH");

    WF_BASIC_INFO bi;
    memset(&bi, 0, sizeof(bi));
    ULONG retlen = 0;
    st = pQuery(wf, 7 /* BasicInformation */, &bi, sizeof(bi), &retlen);
    CHECK(st == 0 && retlen == sizeof(bi), "NtQueryInformationWorkerFactory(BasicInformation)");
    CHECK(bi.ThreadMinimum == 2 && bi.ThreadMaximum == 8, "WF min/max");
    CHECK(bi.ReleaseCount == 2 && bi.TotalWorkerCount == 1 && bi.WaitingWorkerCount == 0, "WF release/total/waiting counts");
    CHECK(bi.Shutdown == FALSE && bi.Paused == FALSE, "WF not paused/shutdown");

    LONG pend = -1;
    CHECK(pShut(wf, &pend) == 0 && pend == 0, "NtShutdownWorkerFactory");
    BYTE pkts[64];
    ULONG got = 99;
    st = pWait(wf, pkts, 1, &got, NULL);
    CHECK(st == 0x00000102L /* STATUS_TIMEOUT */ && got == 0, "NtWaitForWorkViaWorkerFactory after shutdown -> STATUS_TIMEOUT");

    CloseHandle(wf);
    CloseHandle(iocp);
}

/* ---- 3. XState + SRW + FeatureConfiguration ---- */
#ifndef CONTEXT_XSTATE
#ifdef _WIN64
#define CONTEXT_XSTATE (0x00100040u)
#else
#define CONTEXT_XSTATE (0x00010040u)
#endif
#endif

static void test_xstate_srw_feat(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE nt  = GetModuleHandleA("ntdll.dll");
    CHECK(k32 && nt, "k32 & ntdll handles");

    typedef BOOL (WINAPI *fn_init_ctx)(void *, DWORD, CONTEXT **, DWORD *);
    typedef BOOL (WINAPI *fn_init_ctx2)(void *, DWORD, CONTEXT **, DWORD *, DWORD64);
    typedef LONG (WINAPI *fn_rtl_init_ext)(void *, ULONG, void **);
    typedef LONG (WINAPI *fn_rtl_init_ext2)(void *, ULONG, void **, ULONG64);
    typedef void *(WINAPI *fn_rtl_loc_leg)(void *, ULONG *);
    typedef DWORD64 (WINAPI *fn_get_feat)(void);
    typedef void *(WINAPI *fn_loc_ext)(void *, ULONG, ULONG *);
    typedef void (WINAPI *fn_set_mask)(void *, ULONG64);
    typedef ULONG64 (WINAPI *fn_get_mask)(void *);
    typedef void (WINAPI *fn_upd_srw)(void *, ULONG);
    typedef LONG (WINAPI *fn_qall)(ULONG, ULONG64 *, void *, SIZE_T *);
    typedef LONG (WINAPI *fn_qall_rt)(ULONG64 *, void *, SIZE_T *, void *, void *);
    typedef LONG (WINAPI *fn_qint)(ULONG, ULONG, ULONG64 *, void *);

    fn_init_ctx       pInitCtx     = (fn_init_ctx)GetProcAddress(k32, "InitializeContext");
    fn_init_ctx2      pInitCtx2    = (fn_init_ctx2)GetProcAddress(k32, "InitializeContext2");
    fn_rtl_init_ext   pRtlInitExt  = (fn_rtl_init_ext)GetProcAddress(nt, "RtlInitializeExtendedContext");
    fn_rtl_init_ext2  pRtlInitExt2 = (fn_rtl_init_ext2)GetProcAddress(nt, "RtlInitializeExtendedContext2");
    fn_rtl_loc_leg    pRtlLocLeg   = (fn_rtl_loc_leg)GetProcAddress(nt, "RtlLocateLegacyContext");
    fn_get_feat       pGetFeat     = (fn_get_feat)GetProcAddress(k32, "GetEnabledXStateFeatures");
    fn_loc_ext        pLocExt      = (fn_loc_ext)GetProcAddress(nt, "RtlLocateExtendedFeature");
    fn_set_mask       pSetMask     = (fn_set_mask)GetProcAddress(nt, "RtlSetExtendedFeaturesMask");
    fn_get_mask       pGetMask     = (fn_get_mask)GetProcAddress(nt, "RtlGetExtendedFeaturesMask");
    fn_upd_srw        pUpdSrw      = (fn_upd_srw)GetProcAddress(nt, "RtlUpdateClonedSRWLock");
    fn_qall           pQAll        = (fn_qall)GetProcAddress(nt, "RtlQueryAllFeatureConfigurations");
    fn_qall           pQAllInt     = (fn_qall)GetProcAddress(nt, "RtlQueryAllInternalFeatureConfigurations");
    fn_qall_rt        pQAllRt      = (fn_qall_rt)GetProcAddress(nt, "RtlQueryAllInternalRuntimeFeatureConfigurations");
    fn_qint           pQInt        = (fn_qint)GetProcAddress(nt, "RtlQueryInternalFeatureConfiguration");

    CHECK(pInitCtx && pInitCtx2 && pRtlInitExt && pRtlInitExt2 && pRtlLocLeg &&
          pGetFeat && pLocExt && pSetMask && pGetMask, "XState exports present");
    if (pInitCtx && pInitCtx2) {
        DWORD64 en = pGetFeat ? pGetFeat() : 0;
        DWORD flags = CONTEXT_FULL | ((en & 4ull) ? CONTEXT_XSTATE : 0u);
        DWORD need = 0;
        CONTEXT *ctx = NULL;
        BOOL ok = pInitCtx(NULL, flags, &ctx, &need);
        CHECK(!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need >= sizeof(CONTEXT), "InitializeContext size query");
        void *buf = calloc(1, need + 64);
        CHECK(buf != NULL, "alloc ctx buf");
        DWORD cap = need;
        ok = pInitCtx2(buf, flags, &ctx, &cap, ~0ull);
        CHECK(ok && ctx != NULL && cap == need, "InitializeContext2 succeeds");
        if (ok && (en & 4ull) && pLocExt && pSetMask && pGetMask) {
            void *ctx_ex = (void *)(ctx + 1);
            pSetMask(ctx_ex, 4ull);
            CHECK((pGetMask(ctx_ex) & 4ull) == 4ull, "RtlSet/GetExtendedFeaturesMask AVX");
            ULONG flen = 0;
            void *avx = pLocExt(ctx_ex, 2 /* XSTATE_AVX */, &flen);
            CHECK(avx != NULL && flen >= 128, "RtlLocateExtendedFeature(AVX)");
        }
        if (pRtlInitExt && pRtlInitExt2 && pRtlLocLeg) {
            void *ex1 = NULL, *ex2 = NULL;
            memset(buf, 0, need + 64);
            CHECK(pRtlInitExt(buf, flags, &ex1) == 0 && ex1 != NULL, "RtlInitializeExtendedContext succeeds");
            ULONG leg_len = 0;
            CONTEXT *leg = (CONTEXT *)pRtlLocLeg(ex1, &leg_len);
#ifdef _WIN64
            ULONG exp_leg_len = (ULONG)sizeof(CONTEXT);
#else
            ULONG exp_leg_len = (flags & 0x20u) ? (ULONG)sizeof(CONTEXT) : 0xCCu;
#endif
            CHECK(leg != NULL && leg->ContextFlags == flags && leg_len == exp_leg_len, "RtlLocateLegacyContext after RtlInitializeExtendedContext");
            memset(buf, 0, need + 64);
            CHECK(pRtlInitExt2(buf, flags, &ex2, ~0ull) == 0 && ex2 != NULL, "RtlInitializeExtendedContext2 succeeds");
            CHECK((ULONG)pRtlInitExt2(NULL, flags, &ex2, ~0ull) == 0xC000000Du, "RtlInitializeExtendedContext2(NULL buf) -> STATUS_INVALID_PARAMETER");
            CHECK((ULONG)pRtlInitExt(buf, flags, NULL) == 0xC000000Du, "RtlInitializeExtendedContext(NULL out) -> STATUS_INVALID_PARAMETER");
        }
        free(buf);
    }

    if (pUpdSrw) {
        ULONG_PTR srw = 0;
        pUpdSrw(&srw, 1);
        CHECK(srw != 0, "RtlUpdateClonedSRWLock(shared)");
        pUpdSrw(&srw, 0);
        CHECK(srw == 1, "RtlUpdateClonedSRWLock(exclusive)");
    }
    if (pQAll && pQAllInt && pQAllRt && pQInt) {
        ULONG64 stamp = 0;
        SIZE_T cnt = 99;
        CHECK(pQAll(0, &stamp, NULL, &cnt) == 0 && cnt == 0, "RtlQueryAllFeatureConfigurations");
        cnt = 99;
        CHECK(pQAllInt(0, &stamp, NULL, &cnt) == 0 && cnt == 0, "RtlQueryAllInternalFeatureConfigurations");
        cnt = 99;
        CHECK(pQAllRt(&stamp, NULL, &cnt, NULL, NULL) == 0 && cnt == 0, "RtlQueryAllInternalRuntimeFeatureConfigurations");
        ULONG cfg[3] = { 0 };
        CHECK((ULONG)pQInt(0x12345678u, 0, &stamp, cfg) == 0xC0000225u /* STATUS_NOT_FOUND */, "RtlQueryInternalFeatureConfiguration not found");
    }
}

/* ---- 4. shlwapi/user32 printf, path, str ---- */
static void test_shlwapi(void)
{
    char ba[128];
    WCHAR bw[128];
    int r = wsprintfA(ba, "val=%d hex=%#x str=%s", 42, 0x1a, "ok");
    CHECK(r > 0 && strcmp(ba, "val=42 hex=0x1a str=ok") == 0, "wsprintfA fast path");
    r = wsprintfA(ba, "z=%#x n=%s", 0, (const char *)NULL);
    CHECK(r > 0 && strcmp(ba, "z=0x0 n=") == 0, "wsprintfA slow rewrite path");

    r = wsprintfW(bw, L"val=%d str=%s", 77, L"hi");
    CHECK(r > 0 && wcscmp(bw, L"val=77 str=hi") == 0, "wsprintfW fast path");
    r = wsprintfW(bw, L"z=%#X n=%s", 0, (const WCHAR *)NULL);
    CHECK(r > 0 && wcscmp(bw, L"z=0X0 n=") == 0, "wsprintfW slow rewrite path");

    r = wnsprintfA(ba, sizeof(ba), "n=%u", 99u);
    CHECK(r == 4 && strcmp(ba, "n=99") == 0, "wnsprintfA");
    r = wnsprintfW(bw, 128, L"n=%u", 100u);
    CHECK(r == 5 && wcscmp(bw, L"n=100") == 0, "wnsprintfW");

    /* PathIsRootW & PathRemoveBackslashW */
    CHECK(PathIsRootW(L"C:\\") == TRUE, "PathIsRootW(C:\\)");
    CHECK(PathIsRootW(L"\\") == TRUE, "PathIsRootW(\\)");
    CHECK(PathIsRootW(L"\\\\server\\share") == TRUE, "PathIsRootW(\\\\server\\share)");
    CHECK(PathIsRootW(L"\\\\?\\C:\\") == TRUE, "PathIsRootW(\\\\?\\C:\\)");
    CHECK(PathIsRootW(L"C:\\dir") == FALSE, "PathIsRootW(C:\\dir) == FALSE");
    CHECK(PathIsRootW(L"C:\\dir\\") == FALSE, "PathIsRootW(C:\\dir\\) == FALSE");

    WCHAR p1[64];
    wcscpy(p1, L"C:\\dir\\");
    WCHAR *end1 = PathRemoveBackslashW(p1);
    CHECK(wcscmp(p1, L"C:\\dir") == 0 && *end1 == 0, "PathRemoveBackslashW strips trailing \\");
    wcscpy(p1, L"C:\\");
    PathRemoveBackslashW(p1);
    CHECK(wcscmp(p1, L"C:\\") == 0, "PathRemoveBackslashW preserves root \\");

    /* StrToIntExA/W */
    int iv = 0;
    CHECK(StrToIntExA("  -1234", 0, &iv) && iv == -1234, "StrToIntExA decimal");
    CHECK(StrToIntExA("0x1A2b", STIF_SUPPORT_HEX, &iv) && iv == 0x1A2B, "StrToIntExA hex");
    CHECK(!StrToIntExA("xyz", 0, &iv) && iv == 0, "StrToIntExA invalid");
    CHECK(StrToIntExW(L"\t+567", 0, &iv) && iv == 567, "StrToIntExW decimal");
    CHECK(StrToIntExW(L"0XFF", STIF_SUPPORT_HEX, &iv) && iv == 255, "StrToIntExW hex");

    /* IsChar*W, IsCharSpaceA, ChrCmpIA */
    HMODULE sh = LoadLibraryA("shlwapi.dll");
    typedef BOOL (WINAPI *fn_iscw)(WCHAR);
    typedef BOOL (WINAPI *fn_isca)(char);
    typedef BOOL (WINAPI *fn_cmpa)(WORD, WORD);
    fn_iscw pDigit  = (fn_iscw)GetProcAddress(sh, "IsCharDigitW");
    fn_iscw pSpaceW = (fn_iscw)GetProcAddress(sh, "IsCharSpaceW");
    fn_iscw pXDigit = (fn_iscw)GetProcAddress(sh, "IsCharXDigitW");
    fn_iscw pPunct  = (fn_iscw)GetProcAddress(sh, "IsCharPunctW");
    fn_iscw pCntrl  = (fn_iscw)GetProcAddress(sh, "IsCharCntrlW");
    fn_iscw pBlank  = (fn_iscw)GetProcAddress(sh, "IsCharBlankW");
    fn_isca pSpaceA = (fn_isca)GetProcAddress(sh, "IsCharSpaceA");
    fn_cmpa pCmpIA  = (fn_cmpa)GetProcAddress(sh, "ChrCmpIA");
    CHECK(pDigit && pSpaceW && pXDigit && pPunct && pCntrl && pBlank && pSpaceA && pCmpIA, "shlwapi IsChar/ChrCmp exports");
    if (pDigit && pSpaceW && pXDigit && pPunct && pCntrl && pBlank && pSpaceA && pCmpIA) {
        CHECK(pDigit(L'7') && !pDigit(L'a'), "IsCharDigitW");
        CHECK(pSpaceW(L' ') && pSpaceW(L'\t') && !pSpaceW(L'x'), "IsCharSpaceW");
        CHECK(pXDigit(L'f') && pXDigit(L'9') && !pXDigit(L'g'), "IsCharXDigitW");
        CHECK(pPunct(L'!') && !pPunct(L'A'), "IsCharPunctW");
        CHECK(pCntrl(L'\x07') && !pCntrl(L'A'), "IsCharCntrlW");
        CHECK(pBlank(L'\t') && !pBlank(L'\n'), "IsCharBlankW");
        CHECK(pSpaceA(' ') && !pSpaceA('Z'), "IsCharSpaceA");
        CHECK(pCmpIA('a', 'A') == 0 && pCmpIA('a', 'b') != 0, "ChrCmpIA");
    }
}

/* ---- 5. security SIDs & NtAllocateLocallyUniqueId ---- */
static void test_security(void)
{
    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID s1 = NULL, s2 = NULL, s3 = NULL, s0 = NULL;
    CHECK(AllocateAndInitializeSid(&nt_auth, 2, 21, 1000, 0, 0, 0, 0, 0, 0, &s1), "AllocSid s1");
    CHECK(AllocateAndInitializeSid(&nt_auth, 2, 21, 1000, 0, 0, 0, 0, 0, 0, &s2), "AllocSid s2");
    CHECK(AllocateAndInitializeSid(&nt_auth, 2, 21, 1001, 0, 0, 0, 0, 0, 0, &s3), "AllocSid s3");
    CHECK(AllocateAndInitializeSid(&nt_auth, 0, 0, 0, 0, 0, 0, 0, 0, 0, &s0), "AllocSid s0");

    CHECK(IsValidSid(s1) == TRUE, "IsValidSid(s1)");
    CHECK(IsValidSid(s0) == TRUE, "IsValidSid(s0)");
    CHECK(IsValidSid(NULL) == FALSE && GetLastError() == ERROR_INVALID_SID, "IsValidSid(NULL)");
    BYTE bad_rev[12] = { 2, 1, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0 };
    BYTE bad_cnt[12] = { 1, 16, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0 };
    CHECK(IsValidSid(bad_rev) == FALSE && IsValidSid(bad_cnt) == FALSE, "IsValidSid rejects bad rev/cnt");

    CHECK(EqualSid(s1, s2) == TRUE, "EqualSid(s1, s2) == TRUE");
    CHECK(EqualSid(s1, s3) == FALSE, "EqualSid(s1, s3) == FALSE");
    CHECK(EqualSid(s1, s0) == FALSE, "EqualSid(s1, s0) == FALSE");
    CHECK(EqualPrefixSid(s1, s3) == TRUE, "EqualPrefixSid(s1, s3) == TRUE");
    CHECK(EqualPrefixSid(s0, s0) == TRUE, "EqualPrefixSid(s0, s0) == TRUE");
    CHECK(EqualPrefixSid(s1, s0) == FALSE, "EqualPrefixSid(s1, s0) == FALSE");

    FreeSid(s1); FreeSid(s2); FreeSid(s3); FreeSid(s0);

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *fn_luid)(LUID *);
    fn_luid pLuid = (fn_luid)GetProcAddress(nt, "NtAllocateLocallyUniqueId");
    CHECK(pLuid != NULL, "NtAllocateLocallyUniqueId export");
    if (pLuid) {
        LUID l1 = { 0, 0 }, l2 = { 0, 0 };
        CHECK(pLuid(&l1) == 0 && pLuid(&l2) == 0, "NtAllocateLocallyUniqueId succeeds");
        CHECK(l1.LowPart != l2.LowPart || l1.HighPart != l2.HighPart, "LUIDs are unique");
        CHECK((ULONG)pLuid(NULL) == 0xC0000005u, "NtAllocateLocallyUniqueId(NULL) -> STATUS_ACCESS_VIOLATION");
    }
}

int main(void)
{
    test_crypt32_lru();
    test_workerfactory();
    test_xstate_srw_feat();
    test_shlwapi();
    test_security();
    if (g_fail) {
        printf("TEST_PH1_ABI_WF_CRYPT_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_PH1_ABI_WF_CRYPT_1440 OK\n");
    return 0;
}
