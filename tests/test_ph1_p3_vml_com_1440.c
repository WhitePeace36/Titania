/*
 * Regression test for PerfHunt 1 P3 (PH1-VML-17, PH1-VML-19, PH1-VML-20, PH1-COM-18):
 *   1. PH1-VML-17: sharded FastRwLock handle tables + 0-lookup freelist pop in
 *      Rtl*MemoryBlockLookaside & Rtl*MemoryZone (MT stress, reuse, reset, error/RO paths).
 *   2. PH1-VML-19: sharded FastRwLock RtlHashTable ownership + in-place RtlExpandHashTable
 *      without NodeSnap vector snapshot (MT create/insert/expand/lookup/delete, forged dir,
 *      cycle & RO rollback).
 *   3. PH1-VML-20: single reusable background worker thread in image_cache_map (batching
 *      multiple cold >=1 MiB DLLs into ~1s without N detached threads) + deduplicated realpath().
 *   4. PH1-COM-18: cached EVP_KDF_fetch (TLS1-PRF MT) + reused EVP_MD_CTX across KDF
 *      blocks/iterations (PBKDF2 MD2/MD4 fallback, SP800-108, SP800-56A, HKDF RFC 5869, CAPI_KDF).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

#ifndef NTSTATUS
typedef LONG NTSTATUS;
#endif
#define ST_SUCCESS                ((NTSTATUS)0x00000000L)
#define ST_ACCESS_VIOLATION       ((NTSTATUS)0xC0000005L)
#define ST_INVALID_PARAMETER      ((NTSTATUS)0xC000000DL)

/* ================================================================== 1. PH1-VML-17 */

typedef NTSTATUS (WINAPI *pfn_RtlCreateMla)(void **, ULONG, ULONG, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pfn_RtlDestroyMla)(void *);
typedef NTSTATUS (WINAPI *pfn_RtlAllocMla)(void *, ULONG, void **);
typedef NTSTATUS (WINAPI *pfn_RtlFreeMla)(void *, void *);
typedef NTSTATUS (WINAPI *pfn_RtlResetMla)(void *);

typedef NTSTATUS (WINAPI *pfn_RtlCreateMzone)(void **, SIZE_T, ULONG);
typedef NTSTATUS (WINAPI *pfn_RtlDestroyMzone)(void *);
typedef NTSTATUS (WINAPI *pfn_RtlAllocMzone)(void *, SIZE_T, void **);
typedef NTSTATUS (WINAPI *pfn_RtlResetMzone)(void *);

static pfn_RtlCreateMla    pCreateMla;
static pfn_RtlDestroyMla   pDestroyMla;
static pfn_RtlAllocMla     pAllocMla;
static pfn_RtlFreeMla      pFreeMla;
static pfn_RtlResetMla     pResetMla;
static pfn_RtlCreateMzone  pCreateMzone;
static pfn_RtlDestroyMzone pDestroyMzone;
static pfn_RtlAllocMzone   pAllocMzone;
static pfn_RtlResetMzone   pResetMzone;

typedef struct {
    int tid;
    void *shared_mla;
    void *shared_mz;
} MemWorkerArg;

static DWORD WINAPI mem_worker_proc(LPVOID param)
{
    MemWorkerArg *a = (MemWorkerArg *)param;
    void *mla = NULL;
    CHECK(pCreateMla(&mla, 0, 0, 32, 128) == ST_SUCCESS && mla != NULL,
          "tid=%d RtlCreateMemoryBlockLookaside failed", a->tid);
    if (mla) {
        void *ptrs[32];
        for (int round = 0; round < 40; round++) {
            for (int i = 0; i < 32; i++) {
                ptrs[i] = NULL;
                CHECK(pAllocMla(mla, 64, &ptrs[i]) == ST_SUCCESS && ptrs[i] != NULL,
                      "tid=%d alloc[%d] round=%d", a->tid, i, round);
                if (ptrs[i]) memset(ptrs[i], (unsigned char)(a->tid + i + round), 64);
            }
            for (int i = 0; i < 32; i++) {
                if (ptrs[i]) {
                    CHECK(pFreeMla(mla, ptrs[i]) == ST_SUCCESS,
                          "tid=%d free[%d] round=%d", a->tid, i, round);
                }
            }
        }
        /* Oversized allocation + free + double-free rejection + foreign ptr rejection */
        void *big = NULL;
        CHECK(pAllocMla(mla, 512, &big) == ST_SUCCESS && big != NULL, "tid=%d oversized alloc", a->tid);
        if (big) {
            memset(big, 0x5A, 512);
            CHECK(pFreeMla(mla, big) == ST_SUCCESS, "tid=%d oversized free", a->tid);
            CHECK(pFreeMla(mla, big) == ST_INVALID_PARAMETER, "tid=%d double free must fail", a->tid);
        }
        int dummy = 0;
        CHECK(pFreeMla(mla, &dummy) == ST_INVALID_PARAMETER, "tid=%d foreign ptr free", a->tid);

        /* Reset makes allocated blocks reusable */
        void *b1 = NULL, *b2 = NULL;
        CHECK(pAllocMla(mla, 64, &b1) == ST_SUCCESS && b1 != NULL, "tid=%d pre-reset alloc", a->tid);
        CHECK(pResetMla(mla) == ST_SUCCESS, "tid=%d reset mla", a->tid);
        CHECK(pAllocMla(mla, 64, &b2) == ST_SUCCESS && b2 != NULL, "tid=%d post-reset alloc", a->tid);
        CHECK(pFreeMla(mla, b2) == ST_SUCCESS, "tid=%d post-reset free", a->tid);

        CHECK(pDestroyMla(mla) == ST_SUCCESS, "tid=%d destroy mla", a->tid);
        CHECK(pDestroyMla(mla) == ST_INVALID_PARAMETER, "tid=%d double destroy mla", a->tid);
        void *after = NULL;
        CHECK(pAllocMla(mla, 64, &after) == ST_INVALID_PARAMETER, "tid=%d alloc destroyed mla", a->tid);
    }

    /* Shared lookaside contention */
    for (int i = 0; i < 64; i++) {
        void *p = NULL;
        CHECK(pAllocMla(a->shared_mla, 64, &p) == ST_SUCCESS && p != NULL, "tid=%d shared mla alloc", a->tid);
        if (p) {
            *(DWORD *)p = (DWORD)(a->tid * 1000 + i);
            CHECK(pFreeMla(a->shared_mla, p) == ST_SUCCESS, "tid=%d shared mla free", a->tid);
        }
    }

    /* Per-thread MemoryZone */
    void *mz = NULL;
    CHECK(pCreateMzone(&mz, 4096, 0) == ST_SUCCESS && mz != NULL, "tid=%d create mzone", a->tid);
    if (mz) {
        for (int i = 0; i < 40; i++) {
            void *p = NULL;
            CHECK(pAllocMzone(mz, 257, &p) == ST_SUCCESS && p != NULL, "tid=%d mzone alloc %d", a->tid, i);
            CHECK(((uintptr_t)p & 15u) == 0, "tid=%d mzone 16B alignment", a->tid);
            if (p) memset(p, 0x33, 257);
        }
        CHECK(pResetMzone(mz) == ST_SUCCESS, "tid=%d mzone reset", a->tid);
        void *p2 = NULL;
        CHECK(pAllocMzone(mz, 128, &p2) == ST_SUCCESS && p2 != NULL, "tid=%d mzone post-reset alloc", a->tid);
        CHECK(pDestroyMzone(mz) == ST_SUCCESS, "tid=%d destroy mzone", a->tid);
        CHECK(pDestroyMzone(mz) == ST_INVALID_PARAMETER, "tid=%d double destroy mzone", a->tid);
        void *after = NULL;
        CHECK(pAllocMzone(mz, 64, &after) == ST_INVALID_PARAMETER, "tid=%d alloc destroyed mzone", a->tid);
    }

    /* Shared MemoryZone contention */
    for (int i = 0; i < 32; i++) {
        void *p = NULL;
        CHECK(pAllocMzone(a->shared_mz, 48, &p) == ST_SUCCESS && p != NULL, "tid=%d shared mzone alloc", a->tid);
        if (p) *(DWORD *)p = (DWORD)a->tid;
    }
    return 0;
}

static void test_ph1_vml_17_mem_lookaside_zone(HMODULE nt)
{
    pCreateMla    = (pfn_RtlCreateMla)(void *)GetProcAddress(nt, "RtlCreateMemoryBlockLookaside");
    pDestroyMla   = (pfn_RtlDestroyMla)(void *)GetProcAddress(nt, "RtlDestroyMemoryBlockLookaside");
    pAllocMla     = (pfn_RtlAllocMla)(void *)GetProcAddress(nt, "RtlAllocateMemoryBlockLookaside");
    pFreeMla      = (pfn_RtlFreeMla)(void *)GetProcAddress(nt, "RtlFreeMemoryBlockLookaside");
    pResetMla     = (pfn_RtlResetMla)(void *)GetProcAddress(nt, "RtlResetMemoryBlockLookaside");
    pCreateMzone  = (pfn_RtlCreateMzone)(void *)GetProcAddress(nt, "RtlCreateMemoryZone");
    pDestroyMzone = (pfn_RtlDestroyMzone)(void *)GetProcAddress(nt, "RtlDestroyMemoryZone");
    pAllocMzone   = (pfn_RtlAllocMzone)(void *)GetProcAddress(nt, "RtlAllocateMemoryZone");
    pResetMzone   = (pfn_RtlResetMzone)(void *)GetProcAddress(nt, "RtlResetMemoryZone");
    CHECK(pCreateMla && pDestroyMla && pAllocMla && pFreeMla && pResetMla &&
          pCreateMzone && pDestroyMzone && pAllocMzone && pResetMzone, "PH1-VML-17 exports missing");
    if (!pCreateMla || !pCreateMzone) return;

    /* Invalid / misaligned / NULL handles rejected cleanly */
    void *blk = NULL;
    CHECK(pAllocMla(NULL, 64, &blk) == ST_INVALID_PARAMETER, "NULL mla handle");
    CHECK(pAllocMla((void *)(uintptr_t)0x1234, 64, &blk) == ST_INVALID_PARAMETER, "bogus mla handle");
    CHECK(pAllocMla((void *)(uintptr_t)0x5A000002u, 64, &blk) == ST_INVALID_PARAMETER, "unallocated mla id");
    CHECK(pAllocMzone(NULL, 64, &blk) == ST_INVALID_PARAMETER, "NULL mzone handle");
    CHECK(pAllocMzone((void *)(uintptr_t)0x5B000002u, 64, &blk) == ST_INVALID_PARAMETER, "unallocated mzone id");

    /* RO output pointer returns STATUS_ACCESS_VIOLATION cleanly */
    void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc RO");
    if (ro) {
        CHECK(pCreateMla((void **)ro, 0, 0, 32, 64) == ST_ACCESS_VIOLATION, "CreateMla RO out");
        CHECK(pCreateMzone((void **)ro, 4096, 0) == ST_ACCESS_VIOLATION, "CreateMzone RO out");
    }

    void *shared_mla = NULL, *shared_mz = NULL;
    CHECK(pCreateMla(&shared_mla, 0, 0, 32, 128) == ST_SUCCESS && shared_mla != NULL, "shared mla create");
    CHECK(pCreateMzone(&shared_mz, 4096, 0) == ST_SUCCESS && shared_mz != NULL, "shared mz create");
    if (ro && shared_mla && shared_mz) {
        CHECK(pAllocMla(shared_mla, 64, (void **)ro) == ST_ACCESS_VIOLATION, "AllocMla RO out");
        CHECK(pAllocMzone(shared_mz, 64, (void **)ro) == ST_ACCESS_VIOLATION, "AllocMzone RO out");
    }
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);

    /* Multi-threaded across shards + shared object */
    HANDLE th[8];
    MemWorkerArg args[8];
    for (int i = 0; i < 8; i++) {
        args[i].tid = i;
        args[i].shared_mla = shared_mla;
        args[i].shared_mz = shared_mz;
        th[i] = CreateThread(NULL, 0, mem_worker_proc, &args[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread mem_worker %d", i);
    }
    for (int i = 0; i < 8; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 15000) == WAIT_OBJECT_0, "mem_worker %d join", i);
            CloseHandle(th[i]);
        }
    }
    if (shared_mla) CHECK(pDestroyMla(shared_mla) == ST_SUCCESS, "destroy shared mla");
    if (shared_mz)  CHECK(pDestroyMzone(shared_mz) == ST_SUCCESS, "destroy shared mz");
}

/* ================================================================== 2. PH1-VML-19 */

typedef struct {
    LIST_ENTRY Linkage;
    ULONG_PTR  Signature;
} HT_ENTRY_T;

typedef struct {
    LIST_ENTRY *ChainHead;
    LIST_ENTRY *PrevLinkage;
    ULONG_PTR   Signature;
} HT_CONTEXT_T;

typedef struct {
    ULONG Flags, Shift, TableSize, Pivot, DivisorMask, NumEntries, NonEmptyBuckets, NumEnumerators;
    void *Directory;
} HT_TABLE_T;

typedef BOOLEAN     (WINAPI *pfn_RtlCreateHTEx)(HT_TABLE_T **, ULONG, ULONG, ULONG);
typedef void        (WINAPI *pfn_RtlDeleteHT)(HT_TABLE_T *);
typedef BOOLEAN     (WINAPI *pfn_RtlInsertHT)(HT_TABLE_T *, HT_ENTRY_T *, ULONG_PTR, HT_CONTEXT_T *);
typedef BOOLEAN     (WINAPI *pfn_RtlRemoveHT)(HT_TABLE_T *, HT_ENTRY_T *, HT_CONTEXT_T *);
typedef HT_ENTRY_T *(WINAPI *pfn_RtlLookupHT)(HT_TABLE_T *, ULONG_PTR, HT_CONTEXT_T *);
typedef HT_ENTRY_T *(WINAPI *pfn_RtlNextHT)(HT_TABLE_T *, HT_CONTEXT_T *);
typedef BOOLEAN     (WINAPI *pfn_RtlExpandHT)(HT_TABLE_T *);

static pfn_RtlCreateHTEx pCreateHTEx;
static pfn_RtlDeleteHT   pDeleteHT;
static pfn_RtlInsertHT   pInsertHT;
static pfn_RtlRemoveHT   pRemoveHT;
static pfn_RtlLookupHT   pLookupHT;
static pfn_RtlNextHT     pNextHT;
static pfn_RtlExpandHT   pExpandHT;

static DWORD WINAPI ht_worker_proc(LPVOID param)
{
    int tid = (int)(INT_PTR)param;
    /* Exercise both Titania-owned (ht==NULL) and caller-provided (ht!=NULL) tables across shards */
    for (int mode = 0; mode < 2; mode++) {
        HT_TABLE_T caller_ht;
        memset(&caller_ht, 0, sizeof caller_ht);
        HT_TABLE_T *ht = (mode == 0) ? NULL : &caller_ht;
        CHECK(pCreateHTEx(&ht, 128, 0, 0) && ht != NULL, "tid=%d mode=%d RtlCreateHashTableEx", tid, mode);
        if (!ht) continue;

        HT_ENTRY_T entries[300];
        memset(entries, 0, sizeof entries);
        for (int i = 0; i < 300; i++) {
            /* Mix unique and colliding signatures (every 10th shares a signature) */
            ULONG_PTR sig = (ULONG_PTR)((i % 10 == 0) ? (0x100000u + tid * 1000u + 7u) : (tid * 10000u + i * 3u + 1u));
            CHECK(pInsertHT(ht, &entries[i], sig, NULL), "tid=%d mode=%d insert %d", tid, mode, i);
        }
        CHECK(ht->NumEntries == 300, "tid=%d mode=%d NumEntries=%lu", tid, mode, (unsigned long)ht->NumEntries);

        /* Expand 128 -> 256 -> 512 -> 1024 without losing or corrupting any entry */
        for (int step = 0; step < 3; step++) {
            ULONG expect_sz = 256u << step;
            CHECK(pExpandHT(ht), "tid=%d mode=%d expand step %d", tid, mode, step);
            CHECK(ht->TableSize == expect_sz && ht->DivisorMask == expect_sz - 1u,
                  "tid=%d mode=%d TableSize=%lu expect=%lu", tid, mode, (unsigned long)ht->TableSize, (unsigned long)expect_sz);
            CHECK(ht->NumEntries == 300, "tid=%d mode=%d post-expand NumEntries=%lu", tid, mode, (unsigned long)ht->NumEntries);
            CHECK(ht->NonEmptyBuckets > 0 && ht->NonEmptyBuckets <= 300,
                  "tid=%d mode=%d NonEmptyBuckets=%lu", tid, mode, (unsigned long)ht->NonEmptyBuckets);
        }

        /* Verify every unique entry and all 30 colliding entries are intact */
        for (int i = 0; i < 300; i++) {
            if (i % 10 == 0) continue;
            ULONG_PTR sig = (ULONG_PTR)(tid * 10000u + i * 3u + 1u);
            HT_ENTRY_T *found = pLookupHT(ht, sig, NULL);
            CHECK(found == &entries[i], "tid=%d mode=%d lookup %d mismatch", tid, mode, i);
        }
        HT_CONTEXT_T ctx;
        memset(&ctx, 0, sizeof ctx);
        int dup_cnt = 0;
        for (HT_ENTRY_T *e = pLookupHT(ht, (ULONG_PTR)(0x100000u + tid * 1000u + 7u), &ctx);
             e != NULL; e = pNextHT(ht, &ctx)) {
            dup_cnt++;
        }
        CHECK(dup_cnt == 30, "tid=%d mode=%d colliding sig count=%d (expect 30)", tid, mode, dup_cnt);

        for (int i = 0; i < 300; i++) {
            CHECK(pRemoveHT(ht, &entries[i], NULL), "tid=%d mode=%d remove %d", tid, mode, i);
        }
        CHECK(ht->NumEntries == 0 && ht->NonEmptyBuckets == 0,
              "tid=%d mode=%d empty after remove (%lu/%lu)", tid, mode,
              (unsigned long)ht->NumEntries, (unsigned long)ht->NonEmptyBuckets);
        pDeleteHT(ht);
        if (mode == 1) CHECK(caller_ht.Directory == NULL, "tid=%d caller_ht.Directory cleared", tid);
        pDeleteHT(ht); /* idempotent double delete */
    }
    return 0;
}

typedef struct {
    HT_ENTRY_T *nodes[4];
    volatile LONG stop;
    int mode; /* 0 = 2-node cycle race, 1 = mid-chain RO page flip race */
} HtRaceCtx;

static DWORD WINAPI ht_race_mutator(LPVOID p)
{
    HtRaceCtx *c = (HtRaceCtx *)p;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (c->mode == 0) {
            LIST_ENTRY *saved = c->nodes[1]->Linkage.Flink;
            c->nodes[1]->Linkage.Flink = &c->nodes[0]->Linkage;
            Sleep(0);
            c->nodes[1]->Linkage.Flink = saved;
        } else {
            VirtualProtect(c->nodes[1], 4096, PAGE_READONLY, &oldp);
            Sleep(0);
            VirtualProtect(c->nodes[1], 4096, PAGE_READWRITE, &oldp);
        }
    }
    if (c->mode == 1) VirtualProtect(c->nodes[1], 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static DWORD WINAPI ht_race_expander(LPVOID p)
{
    HT_TABLE_T *ht = (HT_TABLE_T *)p;
    for (int it = 0; it < 200 && ht->TableSize < 8192; it++) {
        (void)pExpandHT(ht);
    }
    return 0;
}

static void test_ph1_vml_19_rtl_hashtable(HMODULE nt)
{
    pCreateHTEx = (pfn_RtlCreateHTEx)(void *)GetProcAddress(nt, "RtlCreateHashTableEx");
    pDeleteHT   = (pfn_RtlDeleteHT)(void *)GetProcAddress(nt, "RtlDeleteHashTable");
    pInsertHT   = (pfn_RtlInsertHT)(void *)GetProcAddress(nt, "RtlInsertEntryHashTable");
    pRemoveHT   = (pfn_RtlRemoveHT)(void *)GetProcAddress(nt, "RtlRemoveEntryHashTable");
    pLookupHT   = (pfn_RtlLookupHT)(void *)GetProcAddress(nt, "RtlLookupEntryHashTable");
    pNextHT     = (pfn_RtlNextHT)(void *)GetProcAddress(nt, "RtlGetNextEntryHashTable");
    pExpandHT   = (pfn_RtlExpandHT)(void *)GetProcAddress(nt, "RtlExpandHashTable");
    CHECK(pCreateHTEx && pDeleteHT && pInsertHT && pRemoveHT && pLookupHT && pNextHT && pExpandHT,
          "PH1-VML-19 exports missing");
    if (!pCreateHTEx || !pExpandHT) return;

    /* Forged table / directory rejection */
    LIST_ENTRY fake_dir[128];
    for (int i = 0; i < 128; i++) fake_dir[i].Flink = fake_dir[i].Blink = &fake_dir[i];
    HT_TABLE_T fake_ht;
    memset(&fake_ht, 0, sizeof fake_ht);
    fake_ht.Flags = 1;
    fake_ht.TableSize = 128;
    fake_ht.DivisorMask = 127;
    fake_ht.Directory = fake_dir;
    CHECK(!pExpandHT(&fake_ht), "forged dir rejected by RtlExpandHashTable");
    pDeleteHT(&fake_ht);
    CHECK(fake_ht.Directory == fake_dir, "forged dir untouched by RtlDeleteHashTable");

    /* Cycle detection rejects expand without mutating entries */
    HT_TABLE_T *cht = NULL;
    CHECK(pCreateHTEx(&cht, 128, 0, 0) && cht != NULL, "cycle test create");
    if (cht) {
        HT_ENTRY_T e1, e2;
        memset(&e1, 0, sizeof e1);
        memset(&e2, 0, sizeof e2);
        CHECK(pInsertHT(cht, &e1, 0x42, NULL) && pInsertHT(cht, &e2, 0x43, NULL), "cycle test insert");
        LIST_ENTRY saved = e1.Linkage;
        e1.Linkage.Flink = &e1.Linkage;
        CHECK(!pExpandHT(cht), "expand rejects self-cycle");
        e1.Linkage = saved;
        CHECK(pExpandHT(cht) && cht->TableSize == 256, "expand succeeds after cycle restored");
        CHECK(pLookupHT(cht, 0x42, NULL) == &e1 && pLookupHT(cht, 0x43, NULL) == &e2, "entries intact after expand");
        pDeleteHT(cht);
    }

    /* Multi-threaded stress across 8 threads */
    HANDLE th[8];
    for (int i = 0; i < 8; i++) {
        th[i] = CreateThread(NULL, 0, ht_worker_proc, (LPVOID)(INT_PTR)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread ht_worker %d", i);
    }
    for (int i = 0; i < 8; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 15000) == WAIT_OBJECT_0, "ht_worker %d join", i);
            CloseHandle(th[i]);
        }
    }

    /* Review regression #1: concurrent 2-node cycle + RO page flip during RtlExpandHashTable
     * must never hang in Pass 2 or rollback and must never leave freed nb pointers in ob. */
    {
        for (int rmode = 0; rmode < 2; rmode++) {
            HT_TABLE_T *rht = NULL;
            CHECK(pCreateHTEx(&rht, 128, 0, 0) && rht != NULL, "race mode=%d create", rmode);
            if (!rht) continue;
            HtRaceCtx rctx;
            memset(&rctx, 0, sizeof rctx);
            rctx.mode = rmode;
            BOOL pages_ok = TRUE;
            for (int k = 0; k < 4; k++) {
                rctx.nodes[k] = (HT_ENTRY_T *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                if (!rctx.nodes[k]) pages_ok = FALSE;
                else CHECK(pInsertHT(rht, rctx.nodes[k], 0x9999u, NULL), "race mode=%d insert %d", rmode, k);
            }
            if (pages_ok) {
                HANDLE tm = CreateThread(NULL, 0, ht_race_mutator, &rctx, 0, NULL);
                HANDLE te = CreateThread(NULL, 0, ht_race_expander, rht, 0, NULL);
                DWORD we = te ? WaitForSingleObject(te, 5000) : WAIT_FAILED;
                InterlockedExchange(&rctx.stop, 1);
                if (tm) { WaitForSingleObject(tm, 5000); CloseHandle(tm); }
                CHECK(we == WAIT_OBJECT_0, "race mode=%d RtlExpandHashTable hung/timed out (w=%lu)", rmode, (unsigned long)we);
                if (we != WAIT_OBJECT_0 && te) { TerminateThread(te, 1); WaitForSingleObject(te, 2000); }
                if (te) CloseHandle(te);
                /* After stopping the mutator, lookup & delete must not fault on any dangling nb pointer */
                (void)pLookupHT(rht, 0x9999u, NULL);
            }
            pDeleteHT(rht);
            for (int k = 0; k < 4; k++) {
                if (rctx.nodes[k]) VirtualFree(rctx.nodes[k], 0, MEM_RELEASE);
            }
        }
    }
}

/* ================================================================== 3. PH1-VML-20 */

static BOOL write_min_large_dll(const char *path, DWORD magic)
{
    /* Minimal valid PE32/PE32+ DLL: 4.5 KiB on disk, SizeOfImage = 1.125 MiB (> 1 MiB image cache threshold) */
    static BYTE img[0x1200];
    memset(img, 0, sizeof img);

    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;

    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL | IMAGE_FILE_LARGE_ADDRESS_AWARE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = 0x180000000ULL;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL | IMAGE_FILE_32BIT_MACHINE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt->OptionalHeader.ImageBase = 0x10000000U;
#endif
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(nt->OptionalHeader);
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.MajorOperatingSystemVersion = 6;
    nt->OptionalHeader.MajorSubsystemVersion = 6;
    nt->OptionalHeader.SizeOfImage = 0x120000; /* 1.125 MiB */
    nt->OptionalHeader.SizeOfHeaders = 0x200;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nt->OptionalHeader.DllCharacteristics = IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | IMAGE_DLLCHARACTERISTICS_NX_COMPAT;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;

    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec->Name, ".rdata", 6);
    sec->Misc.VirtualSize = 0x11F000;
    sec->VirtualAddress = 0x1000;
    sec->SizeOfRawData = 0x1000;
    sec->PointerToRawData = 0x200;
    sec->Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    memcpy(img + 0x200, &magic, sizeof magic);

    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(f, img, sizeof img, &wr, NULL) && wr == sizeof img;
    CloseHandle(f);
    return ok;
}

static int count_cache_files(const char *cache_unix, const char *suffix)
{
    char pat[MAX_PATH * 2];
    snprintf(pat, sizeof pat, "Z:%s/titania/images/*%s", cache_unix, suffix);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int n = 0;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) n++;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return n;
}

static void rm_tree_shallow(const char *win_dir)
{
    char pat[MAX_PATH * 2];
    snprintf(pat, sizeof pat, "%s\\*", win_dir);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, "..")) continue;
            char sub[MAX_PATH * 2];
            snprintf(sub, sizeof sub, "%s\\%s", win_dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) rm_tree_shallow(sub);
            else DeleteFileA(sub);
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryA(win_dir);
}

static void test_ph1_vml_20_image_cache(void)
{
    char cache_unix[MAX_PATH * 2] = { 0 };
    DWORD clen = GetEnvironmentVariableA("XDG_CACHE_HOME", cache_unix, sizeof cache_unix);
    CHECK(clen > 0 && clen < sizeof cache_unix, "XDG_CACHE_HOME not set");
    if (!clen) return;

    char tmp[MAX_PATH];
    DWORD n = GetTempPathA(sizeof tmp, tmp);
    CHECK(n > 0 && n < sizeof tmp - 64, "GetTempPathA failed");
    if (!n) return;

    DWORD pid = GetCurrentProcessId();
    char work_win[MAX_PATH * 2];
    snprintf(work_win, sizeof work_win, "%sph1_vml20_%lu", tmp, (unsigned long)pid);
    CHECK(CreateDirectoryA(work_win, NULL) || GetLastError() == ERROR_ALREADY_EXISTS, "mkdir work");

    for (int i = 0; i < 4; i++) {
        char dll[MAX_PATH * 2];
        snprintf(dll, sizeof dll, "%s\\ph1_vml20_%d.dll", work_win, i);
        CHECK(write_min_large_dll(dll, (DWORD)(0xA1440000u + i)), "write_min_large_dll[%d]", i);
    }
    Sleep(150); /* ctime_proof settle (>100ms) */

    int img_before = count_cache_files(cache_unix, ".img");
    HMODULE mods[4] = { 0 };
    for (int i = 0; i < 4; i++) {
        char path[MAX_PATH * 2];
        snprintf(path, sizeof path, "%s\\ph1_vml20_%d.dll", work_win, i);
        mods[i] = LoadLibraryA(path);
        CHECK(mods[i] != NULL, "LoadLibraryA(%s) failed err=%lu", path, (unsigned long)GetLastError());
        if (mods[i]) {
            DWORD got = *(const DWORD *)((const BYTE *)mods[i] + 0x1000);
            CHECK(got == (DWORD)(0xA1440000u + i), "DLL[%d] cookie=%#lx", i, (unsigned long)got);
            char mpath[MAX_PATH * 2] = { 0 };
            DWORD mlen = GetModuleFileNameA(mods[i], mpath, sizeof mpath);
            CHECK(mlen > 0 && strstr(mpath, "ph1_vml20_") != NULL, "GetModuleFileNameA[%d]=%s", i, mpath);
        }
    }

    /* All 4 cold DLLs queued onto 1 worker with due=t+1s must finish well under 3s (not 4+s sequential!) */
    DWORD t0 = GetTickCount();
    while ((count_cache_files(cache_unix, ".new") > 0 || count_cache_files(cache_unix, ".img") < img_before + 4) &&
           GetTickCount() - t0 < 3500) {
        Sleep(25);
    }
    DWORD elapsed = GetTickCount() - t0;
    int n_new = count_cache_files(cache_unix, ".new");
    int n_img = count_cache_files(cache_unix, ".img");
    CHECK(n_new == 0 && n_img >= img_before + 4,
          "PH1-VML-20 worker drain failed: .new=%d .img=%d (before=%d) elapsed=%lums",
          n_new, n_img, img_before, (unsigned long)elapsed);
    CHECK(elapsed < 3500, "PH1-VML-20 batching too slow (%lums)", (unsigned long)elapsed);

    for (int i = 0; i < 4; i++) {
        if (mods[i]) FreeLibrary(mods[i]);
    }
    /* Reload from .img cache */
    for (int i = 0; i < 4; i++) {
        char path[MAX_PATH * 2];
        snprintf(path, sizeof path, "%s\\ph1_vml20_%d.dll", work_win, i);
        HMODULE m = LoadLibraryA(path);
        CHECK(m != NULL && *(const DWORD *)((const BYTE *)m + 0x1000) == (DWORD)(0xA1440000u + i),
              "PH1-VML-20 warm reload[%d] failed", i);
        if (m) FreeLibrary(m);
    }

    /* Review regression #2: quick exit with a cold DLL (active image_cache_worker) must not stall */
    {
        char self[MAX_PATH], cmd[MAX_PATH * 3], dllq[MAX_PATH * 2];
        GetModuleFileNameA(NULL, self, sizeof self);
        snprintf(dllq, sizeof dllq, "%s\\ph1_vml20_quick.dll", work_win);
        CHECK(write_min_large_dll(dllq, 0xA1440099u), "write quick_exit cold dll");
        Sleep(150);
        snprintf(cmd, sizeof cmd, "\"%s\" quick_exit \"%s\"", self, dllq);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        DWORD qt0 = GetTickCount();
        BOOL qok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(qok, "quick_exit child spawn");
        if (qok) {
            DWORD qw = WaitForSingleObject(pi.hProcess, 3000);
            DWORD qel = GetTickCount() - qt0;
            DWORD qcode = 1;
            GetExitCodeProcess(pi.hProcess, &qcode);
            CHECK(qw == WAIT_OBJECT_0 && qcode == 0 && qel < 1800,
                  "quick_exit stalled/failed: w=%lu code=%lu elapsed=%lums",
                  (unsigned long)qw, (unsigned long)qcode, (unsigned long)qel);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    rm_tree_shallow(work_win);
}

/* ================================================================== 4. PH1-COM-18 */

typedef struct {
    ULONG cbBuffer;
    ULONG BufferType;
    void *pvBuffer;
} BC_BUF;

typedef struct {
    ULONG   ulVersion;
    ULONG   cBuffers;
    BC_BUF *pBuffers;
} BC_DESC;

enum {
    BC_KDF_HASH_ALGORITHM  = 0,
    BC_KDF_TLS_PRF_LABEL   = 4,
    BC_KDF_TLS_PRF_SEED    = 5,
    BC_KDF_ALGORITHMID     = 8,
    BC_KDF_PARTYUINFO      = 9,
    BC_KDF_PARTYVINFO      = 10,
    BC_KDF_LABEL           = 13,
    BC_KDF_CONTEXT         = 14,
    BC_KDF_SALT            = 15,
    BC_KDF_ITERATION_COUNT = 16,
    BC_KDF_HKDF_INFO       = 20,
};

typedef NTSTATUS (WINAPI *pfn_BCryptOpenAlgorithmProvider)(void **, LPCWSTR, LPCWSTR, ULONG);
typedef NTSTATUS (WINAPI *pfn_BCryptCloseAlgorithmProvider)(void *, ULONG);
typedef NTSTATUS (WINAPI *pfn_BCryptGenerateSymmetricKey)(void *, void **, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pfn_BCryptDestroyKey)(void *);
typedef NTSTATUS (WINAPI *pfn_BCryptSetProperty)(void *, LPCWSTR, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pfn_BCryptKeyDerivation)(void *, BC_DESC *, PUCHAR, ULONG, ULONG *, ULONG);

static pfn_BCryptOpenAlgorithmProvider  pBCOpenAlg;
static pfn_BCryptCloseAlgorithmProvider pBCCloseAlg;
static pfn_BCryptGenerateSymmetricKey   pBCGenKey;
static pfn_BCryptDestroyKey             pBCDestroyKey;
static pfn_BCryptSetProperty            pBCSetProp;
static pfn_BCryptKeyDerivation          pBCDerive;

typedef struct {
    void *tls12_alg;
    BYTE  expected[48];
} TlsWorkerArg;

static DWORD WINAPI tls_prf_worker(LPVOID param)
{
    TlsWorkerArg *a = (TlsWorkerArg *)param;
    BYTE secret[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    void *key = NULL;
    CHECK(pBCGenKey(a->tls12_alg, &key, NULL, 0, secret, sizeof secret, 0) == ST_SUCCESS && key != NULL,
          "TLS1.2 GenKey failed");
    if (!key) return 0;

    WCHAR hname[] = L"SHA256";
    BYTE label[] = "master secret";
    BYTE seed[32];
    for (int i = 0; i < 32; i++) seed[i] = (BYTE)(0x40 + i);
    BC_BUF bufs[3] = {
        { sizeof hname, BC_KDF_HASH_ALGORITHM, hname },
        { sizeof label - 1, BC_KDF_TLS_PRF_LABEL, label },
        { sizeof seed, BC_KDF_TLS_PRF_SEED, seed }
    };
    BC_DESC desc = { 0, 3, bufs };

    for (int i = 0; i < 32; i++) {
        BYTE out[48] = { 0 };
        ULONG got = 0;
        CHECK(pBCDerive(key, &desc, out, sizeof out, &got, 0) == ST_SUCCESS && got == sizeof out,
              "TLS1.2 KDF iter %d", i);
        CHECK(memcmp(out, a->expected, sizeof out) == 0, "TLS1.2 KDF output mismatch iter %d", i);
    }
    pBCDestroyKey(key);
    return 0;
}

static void test_ph1_com_18_cng_kdf(void)
{
    HMODULE bc = LoadLibraryA("bcrypt.dll");
    CHECK(bc != NULL, "LoadLibraryA(bcrypt.dll)");
    if (!bc) return;
    pBCOpenAlg    = (pfn_BCryptOpenAlgorithmProvider)(void *)GetProcAddress(bc, "BCryptOpenAlgorithmProvider");
    pBCCloseAlg   = (pfn_BCryptCloseAlgorithmProvider)(void *)GetProcAddress(bc, "BCryptCloseAlgorithmProvider");
    pBCGenKey     = (pfn_BCryptGenerateSymmetricKey)(void *)GetProcAddress(bc, "BCryptGenerateSymmetricKey");
    pBCDestroyKey = (pfn_BCryptDestroyKey)(void *)GetProcAddress(bc, "BCryptDestroyKey");
    pBCSetProp    = (pfn_BCryptSetProperty)(void *)GetProcAddress(bc, "BCryptSetProperty");
    pBCDerive     = (pfn_BCryptKeyDerivation)(void *)GetProcAddress(bc, "BCryptKeyDerivation");
    CHECK(pBCOpenAlg && pBCCloseAlg && pBCGenKey && pBCDestroyKey && pBCSetProp && pBCDerive,
          "PH1-COM-18 bcrypt exports missing");
    if (!pBCOpenAlg || !pBCDerive) return;

    /* 1. HKDF-SHA256 RFC 5869 Test Case 1 (exact known answer + multi-block >32 bytes) */
    {
        void *alg = NULL, *key = NULL;
        CHECK(pBCOpenAlg(&alg, L"HKDF", NULL, 0) == ST_SUCCESS && alg, "Open HKDF");
        BYTE ikm[22]; memset(ikm, 0x0b, sizeof ikm);
        BYTE salt[13] = { 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c };
        BYTE info[10] = { 0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9 };
        static const BYTE rfc5869_okm[42] = {
            0x3c,0xb2,0x5f,0x25,0xfa,0xac,0xd5,0x7a,0x90,0x43,0x4f,0x64,0xd0,0x36,0x2f,0x2a,
            0x2d,0x2d,0x0a,0x90,0xcf,0x1a,0x5a,0x4c,0x5d,0xb0,0x2d,0x56,0xec,0xc4,0xc5,0xbf,
            0x34,0x00,0x72,0x08,0xd5,0xb8,0x87,0x18,0x58,0x65
        };
        if (alg) {
            CHECK(pBCGenKey(alg, &key, NULL, 0, ikm, sizeof ikm, 0) == ST_SUCCESS && key, "HKDF GenKey");
            if (key) {
                WCHAR hname[] = L"SHA256";
                CHECK(pBCSetProp(key, L"HkdfHashAlgorithm", (PUCHAR)hname, sizeof hname, 0) == ST_SUCCESS, "HKDF set hash");
                CHECK(pBCSetProp(key, L"HkdfSaltAndFinalize", salt, sizeof salt, 0) == ST_SUCCESS, "HKDF finalize");
                BC_BUF b = { sizeof info, BC_KDF_HKDF_INFO, info };
                BC_DESC d = { 0, 1, &b };
                BYTE out[42] = { 0 };
                ULONG got = 0;
                CHECK(pBCDerive(key, &d, out, sizeof out, &got, 0) == ST_SUCCESS && got == 42, "HKDF derive 42B");
                CHECK(memcmp(out, rfc5869_okm, 42) == 0, "HKDF RFC 5869 TC1 mismatch");

                /* 4-block expansion (128 bytes) prefix must match 42B OKM */
                BYTE out128[128] = { 0 };
                CHECK(pBCDerive(key, &d, out128, sizeof out128, &got, 0) == ST_SUCCESS && got == 128, "HKDF derive 128B");
                CHECK(memcmp(out128, rfc5869_okm, 42) == 0, "HKDF 128B prefix mismatch");
                pBCDestroyKey(key);
            }
            pBCCloseAlg(alg, 0);
        }
    }

    /* 2. PBKDF2 fallback path (MD4 and MD2): multi-block + 200 iterations + long key (> block size) */
    {
        void *alg = NULL;
        CHECK(pBCOpenAlg(&alg, L"PBKDF2", NULL, 0) == ST_SUCCESS && alg, "Open PBKDF2");
        if (alg) {
            WCHAR hashes[2][8] = { L"MD4", L"MD2" };
            for (int hi = 0; hi < 2; hi++) {
                BYTE pw[80];
                for (int i = 0; i < 80; i++) pw[i] = (BYTE)(i * 7 + hi);
                BYTE salt[12] = "ph1-com-18!";
                ULONGLONG iter = 200;
                void *key = NULL;
                CHECK(pBCGenKey(alg, &key, NULL, 0, pw, sizeof pw, 0) == ST_SUCCESS && key, "PBKDF2[%d] GenKey", hi);
                if (key) {
                    BC_BUF bufs[3] = {
                        { (ULONG)((wcslen(hashes[hi]) + 1) * sizeof(WCHAR)), BC_KDF_HASH_ALGORITHM, hashes[hi] },
                        { sizeof salt, BC_KDF_SALT, salt },
                        { sizeof iter, BC_KDF_ITERATION_COUNT, &iter }
                    };
                    BC_DESC desc = { 0, 3, bufs };
                    BYTE o1[48] = { 0 }, o2[48] = { 0 }, o16[16] = { 0 };
                    ULONG g1 = 0, g2 = 0, g16 = 0;
                    CHECK(pBCDerive(key, &desc, o1, sizeof o1, &g1, 0) == ST_SUCCESS && g1 == 48, "PBKDF2[%d] 48B", hi);
                    CHECK(pBCDerive(key, &desc, o2, sizeof o2, &g2, 0) == ST_SUCCESS && g2 == 48, "PBKDF2[%d] 48B #2", hi);
                    CHECK(pBCDerive(key, &desc, o16, sizeof o16, &g16, 0) == ST_SUCCESS && g16 == 16, "PBKDF2[%d] 16B", hi);
                    CHECK(memcmp(o1, o2, 48) == 0, "PBKDF2[%d] determinism", hi);
                    CHECK(memcmp(o1, o16, 16) == 0, "PBKDF2[%d] block-1 prefix consistency", hi);
                    /* Blocks 1, 2, 3 must be distinct */
                    CHECK(memcmp(o1, o1 + 16, 16) != 0 && memcmp(o1 + 16, o1 + 32, 16) != 0,
                          "PBKDF2[%d] distinct blocks", hi);
                    pBCDestroyKey(key);
                }
            }
            pBCCloseAlg(alg, 0);
        }
    }

    /* 3. SP 800-108 CTR HMAC (multi-block 160B = 5 SHA256 blocks) */
    {
        void *alg = NULL, *key = NULL;
        CHECK(pBCOpenAlg(&alg, L"SP800_108_CTR_HMAC", NULL, 0) == ST_SUCCESS && alg, "Open SP800-108");
        if (alg) {
            BYTE ki[32]; for (int i = 0; i < 32; i++) ki[i] = (BYTE)(0xA0 + i);
            CHECK(pBCGenKey(alg, &key, NULL, 0, ki, sizeof ki, 0) == ST_SUCCESS && key, "SP800-108 GenKey");
            if (key) {
                WCHAR hname[] = L"SHA256";
                BYTE label[] = "ph1-label", ctx[] = "ph1-context";
                BC_BUF bufs[3] = {
                    { sizeof hname, BC_KDF_HASH_ALGORITHM, hname },
                    { sizeof label - 1, BC_KDF_LABEL, label },
                    { sizeof ctx - 1, BC_KDF_CONTEXT, ctx }
                };
                BC_DESC d = { 0, 3, bufs };
                BYTE a[160] = { 0 }, b[160] = { 0 };
                ULONG ga = 0, gb = 0;
                CHECK(pBCDerive(key, &d, a, sizeof a, &ga, 0) == ST_SUCCESS && ga == 160, "SP800-108 160B #1");
                CHECK(pBCDerive(key, &d, b, sizeof b, &gb, 0) == ST_SUCCESS && gb == 160, "SP800-108 160B #2");
                CHECK(memcmp(a, b, 160) == 0, "SP800-108 determinism");
                CHECK(memcmp(a, a + 32, 32) != 0 && memcmp(a + 64, a + 96, 32) != 0, "SP800-108 distinct blocks");
                pBCDestroyKey(key);
            }
            pBCCloseAlg(alg, 0);
        }
    }

    /* 4. SP 800-56A CONCAT (multi-block 96B = 3 SHA256 blocks) */
    {
        void *alg = NULL, *key = NULL;
        CHECK(pBCOpenAlg(&alg, L"SP800_56A_CONCAT", NULL, 0) == ST_SUCCESS && alg, "Open SP800-56A");
        if (alg) {
            BYTE z[32]; for (int i = 0; i < 32; i++) z[i] = (BYTE)(0x11 + i);
            CHECK(pBCGenKey(alg, &key, NULL, 0, z, sizeof z, 0) == ST_SUCCESS && key, "SP800-56A GenKey");
            if (key) {
                WCHAR hname[] = L"SHA256";
                BYTE aid[] = "ALG", pu[] = "PartyU", pv[] = "PartyV";
                BC_BUF bufs[4] = {
                    { sizeof hname, BC_KDF_HASH_ALGORITHM, hname },
                    { 3, BC_KDF_ALGORITHMID, aid },
                    { 6, BC_KDF_PARTYUINFO, pu },
                    { 6, BC_KDF_PARTYVINFO, pv }
                };
                BC_DESC d = { 0, 4, bufs };
                BYTE o96[96] = { 0 }, o32[32] = { 0 };
                ULONG g96 = 0, g32 = 0;
                CHECK(pBCDerive(key, &d, o96, sizeof o96, &g96, 0) == ST_SUCCESS && g96 == 96, "SP800-56A 96B");
                CHECK(pBCDerive(key, &d, o32, sizeof o32, &g32, 0) == ST_SUCCESS && g32 == 32, "SP800-56A 32B");
                CHECK(memcmp(o96, o32, 32) == 0, "SP800-56A block-1 consistency");
                CHECK(memcmp(o96, o96 + 32, 32) != 0 && memcmp(o96 + 32, o96 + 64, 32) != 0, "SP800-56A distinct blocks");
                pBCDestroyKey(key);
            }
            pBCCloseAlg(alg, 0);
        }
    }

    /* 5. CAPI_KDF stretched output (> SHA1 20B) */
    {
        void *alg = NULL, *key = NULL;
        CHECK(pBCOpenAlg(&alg, L"CAPI_KDF", NULL, 0) == ST_SUCCESS && alg, "Open CAPI_KDF");
        if (alg) {
            BYTE secret[] = "capi-kdf-secret-material";
            CHECK(pBCGenKey(alg, &key, NULL, 0, secret, sizeof secret - 1, 0) == ST_SUCCESS && key, "CAPI_KDF GenKey");
            if (key) {
                WCHAR hname[] = L"SHA1";
                BC_BUF b = { sizeof hname, BC_KDF_HASH_ALGORITHM, hname };
                BC_DESC d = { 0, 1, &b };
                BYTE o1[32] = { 0 }, o2[32] = { 0 };
                ULONG g1 = 0, g2 = 0;
                CHECK(pBCDerive(key, &d, o1, sizeof o1, &g1, 0) == ST_SUCCESS && g1 == 32, "CAPI_KDF 32B #1");
                CHECK(pBCDerive(key, &d, o2, sizeof o2, &g2, 0) == ST_SUCCESS && g2 == 32, "CAPI_KDF 32B #2");
                CHECK(memcmp(o1, o2, 32) == 0 && memcmp(o1, o1 + 20, 12) != 0, "CAPI_KDF stretched");
                pBCDestroyKey(key);
            }
            pBCCloseAlg(alg, 0);
        }
    }

    /* 6. TLS1.2 PRF (cached EVP_KDF_fetch) multi-threaded stress */
    {
        void *alg = NULL, *key = NULL;
        CHECK(pBCOpenAlg(&alg, L"TLS1_2_KDF", NULL, 0) == ST_SUCCESS && alg, "Open TLS1_2_KDF");
        if (alg) {
            TlsWorkerArg arg;
            memset(&arg, 0, sizeof arg);
            arg.tls12_alg = alg;
            BYTE secret[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
            CHECK(pBCGenKey(alg, &key, NULL, 0, secret, sizeof secret, 0) == ST_SUCCESS && key, "TLS1.2 ref GenKey");
            if (key) {
                WCHAR hname[] = L"SHA256";
                BYTE label[] = "master secret";
                BYTE seed[32];
                for (int i = 0; i < 32; i++) seed[i] = (BYTE)(0x40 + i);
                BC_BUF bufs[3] = {
                    { sizeof hname, BC_KDF_HASH_ALGORITHM, hname },
                    { sizeof label - 1, BC_KDF_TLS_PRF_LABEL, label },
                    { sizeof seed, BC_KDF_TLS_PRF_SEED, seed }
                };
                BC_DESC desc = { 0, 3, bufs };
                ULONG got = 0;
                CHECK(pBCDerive(key, &desc, arg.expected, sizeof arg.expected, &got, 0) == ST_SUCCESS && got == 48,
                      "TLS1.2 ref derive");
                pBCDestroyKey(key);

                HANDLE th[4];
                for (int i = 0; i < 4; i++) {
                    th[i] = CreateThread(NULL, 0, tls_prf_worker, &arg, 0, NULL);
                    CHECK(th[i] != NULL, "CreateThread tls_prf_worker %d", i);
                }
                for (int i = 0; i < 4; i++) {
                    if (th[i]) {
                        CHECK(WaitForSingleObject(th[i], 15000) == WAIT_OBJECT_0, "tls_prf_worker %d join", i);
                        CloseHandle(th[i]);
                    }
                }
            }
            pBCCloseAlg(alg, 0);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "quick_exit")) {
        HMODULE m = LoadLibraryA(argv[2]);
        if (!m) return 2;
        FreeLibrary(m);
        return 0;
    }
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll)");
    if (nt) {
        test_ph1_vml_17_mem_lookaside_zone(nt);
        test_ph1_vml_19_rtl_hashtable(nt);
    }
    test_ph1_vml_20_image_cache();
    test_ph1_com_18_cng_kdf();

    if (g_fails) {
        fprintf(stderr, "TEST_PH1_P3_VML_COM_1440 FAIL (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_PH1_P3_VML_COM_1440 OK\n");
    return 0;
}
