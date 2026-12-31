/*
 * Wave 895 regression & performance test: O(1) HeapWalk / RtlWalkHeap across 500+ LFH slabs
 * and multi-segment xheap backends (fixes 18.83s BDO XignCode HeapWalk freeze).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL [L%d]: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); g_fails++; } \
} while (0)

typedef LONG NTSTATUS;
typedef struct {
    void *lpData;
    SIZE_T cbData;
    BYTE cbOverhead;
    BYTE iRegionIndex;
    WORD wFlags;
    union {
        struct { HANDLE hMem; DWORD dwReserved[3]; } Block;
        struct { DWORD dwCommittedSize, dwUnCommittedSize; void *lpFirstBlock, *lpLastBlock; } Region;
    };
} RTL_HEAP_ENTRY_;
typedef NTSTATUS (WINAPI *fn_RtlWalkHeap)(HANDLE, void *);

#define TAG_MAGIC1 0x57383935u
#define TAG_MAGIC2 0x4C464857u
typedef struct {
    uint32_t m1;
    uint32_t m2;
    uint32_t idx;
    uint32_t pad;
} block_tag_t;

static double now_ms(void)
{
    LARGE_INTEGER freq, cnt;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&cnt);
    return (double)cnt.QuadPart * 1000.0 / (double)freq.QuadPart;
}

static void test_forged_lpdata(HANDLE ph, HANDLE priv, void *priv_blk, void *lfh_blk)
{
    PROCESS_HEAP_ENTRY e;
    int local_var = 0x12345678;

    /* Guaranteed unmapped 64 KiB-aligned address */
    void *unmapped = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(unmapped != NULL, "VirtualAlloc for unmapped probe");
    if (unmapped) {
        CHECK(VirtualFree(unmapped, 0, MEM_RELEASE), "VirtualFree unmapped probe");
        memset(&e, 0, sizeof e);
        e.lpData = (BYTE *)unmapped + 64;
        SetLastError(0);
        CHECK(!HeapWalk(ph, &e) && GetLastError() == ERROR_INVALID_PARAMETER, "forged unmapped lpData rejected");
    }

    /* Low address where lfh_slab_of(lpData) == NULL */
    memset(&e, 0, sizeof e);
    e.lpData = (void *)(ULONG_PTR)0x100;
    SetLastError(0);
    CHECK(!HeapWalk(ph, &e) && GetLastError() == ERROR_INVALID_PARAMETER, "forged low lpData (NULL slab) rejected");

    /* Unaligned bogus address */
    memset(&e, 0, sizeof e);
    e.lpData = (void *)(ULONG_PTR)0xDEADBEEFul;
    SetLastError(0);
    CHECK(!HeapWalk(ph, &e) && GetLastError() == ERROR_INVALID_PARAMETER, "forged 0xDEADBEEF rejected");

    /* Mid-stack addresses */
    memset(&e, 0, sizeof e);
    e.lpData = &local_var;
    SetLastError(0);
    CHECK(!HeapWalk(ph, &e) && GetLastError() == ERROR_INVALID_PARAMETER, "forged stack lpData rejected");

    memset(&e, 0, sizeof e);
    e.lpData = (BYTE *)&local_var + 3;
    SetLastError(0);
    CHECK(!HeapWalk(ph, &e) && GetLastError() == ERROR_INVALID_PARAMETER, "forged unaligned stack lpData rejected");

    /* Wrong-heap pointers in both directions */
    if (priv_blk) {
        memset(&e, 0, sizeof e);
        e.lpData = priv_blk;
        e.wFlags = PROCESS_HEAP_ENTRY_BUSY;
        SetLastError(0);
        CHECK(!HeapWalk(ph, &e) && GetLastError() == ERROR_INVALID_PARAMETER, "private heap block rejected on process heap");
    }
    if (priv && lfh_blk) {
        memset(&e, 0, sizeof e);
        e.lpData = lfh_blk;
        e.wFlags = PROCESS_HEAP_ENTRY_BUSY;
        SetLastError(0);
        CHECK(!HeapWalk(priv, &e) && GetLastError() == ERROR_INVALID_PARAMETER, "process LFH block rejected on private heap");
    }

    /* Interior non-slot offset and slab-header-without-REGION inside a live LFH slab */
    if (lfh_blk) {
        void *slab_base = (void *)((ULONG_PTR)lfh_blk & ~(ULONG_PTR)0xFFFF);
        memset(&e, 0, sizeof e);
        e.lpData = (BYTE *)lfh_blk + 8;
        e.wFlags = PROCESS_HEAP_ENTRY_BUSY;
        SetLastError(0);
        CHECK(!HeapWalk(ph, &e) && GetLastError() == ERROR_INVALID_PARAMETER, "misaligned interior LFH pointer rejected");

        memset(&e, 0, sizeof e);
        e.lpData = (BYTE *)slab_base + 16;
        e.wFlags = PROCESS_HEAP_ENTRY_BUSY;
        SetLastError(0);
        CHECK(!HeapWalk(ph, &e) && GetLastError() == ERROR_INVALID_PARAMETER, "LFH slab header without REGION rejected");
    }

    /* Forged self-looping lfh_slab on a 64 KiB VirtualAlloc page (stride=0 would SIGFPE if accepted) */
    void *fake_slab = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(fake_slab != NULL, "VirtualAlloc forged self-looping slab");
    if (fake_slab) {
        size_t *w = (size_t *)fake_slab;
        w[0] = (size_t)0x4C4648534C414253ull ^ (size_t)(ULONG_PTR)fake_slab; /* sig */
        w[1] = (size_t)(ULONG_PTR)ph;                                        /* heap */
        w[4] = (size_t)(ULONG_PTR)fake_slab;                                 /* next_all = self */
        w[5] = (size_t)(ULONG_PTR)fake_slab;                                 /* prev_all = self */
        /* cls=0, cap=0, stride=0, capacity=0 remain zeroed */
        memset(&e, 0, sizeof e);
        e.lpData = (BYTE *)fake_slab + 256;
        e.wFlags = PROCESS_HEAP_ENTRY_BUSY;
        SetLastError(0);
        CHECK(!HeapWalk(ph, &e) && GetLastError() == ERROR_INVALID_PARAMETER, "forged self-looping lfh_slab slot rejected");

        memset(&e, 0, sizeof e);
        e.lpData = fake_slab;
        e.wFlags = PROCESS_HEAP_REGION;
        SetLastError(0);
        CHECK(!HeapWalk(ph, &e) && GetLastError() == ERROR_INVALID_PARAMETER, "forged self-looping lfh_slab region rejected");
        VirtualFree(fake_slab, 0, MEM_RELEASE);
    }

    /* Private-heap segment header without REGION rejected safely */
    if (priv) {
        memset(&e, 0, sizeof e);
        e.lpData = priv;
        e.wFlags = PROCESS_HEAP_ENTRY_BUSY;
        SetLastError(0);
        CHECK(!HeapWalk(priv, &e) && GetLastError() == ERROR_INVALID_PARAMETER, "xseg header without REGION rejected");
    }
}

static void test_private_multiseg_and_heap32(void)
{
    HANDLE h = HeapCreate(0, 0, 0);
    CHECK(h != NULL, "HeapCreate private multi-segment");
    if (!h) return;

    /* Allocate 6 large sub-threshold blocks (<= VirtualMemoryThreshold: 508 KiB i386 / 1016 KiB x64)
     * to force multiple xseg segments, then free middle ones to test walk_seg invalidation */
    const SIZE_T blk_sz = sizeof(void *) == 8 ? 512 * 1024 : 384 * 1024;
    const SIZE_T grow_sz = sizeof(void *) == 8 ? 768 * 1024 : 448 * 1024;
    void *segs[6] = { 0 };
    for (int i = 0; i < 6; i++) {
        segs[i] = HeapAlloc(h, 0, blk_sz);
        CHECK(segs[i] != NULL, "private HeapAlloc multi-segment block");
    }

    /* First walk to populate walk_seg cache, then free segments 2 & 3 so an empty xseg is unlinked */
    PROCESS_HEAP_ENTRY e;
    memset(&e, 0, sizeof e);
    CHECK(HeapWalk(h, &e), "private HeapWalk start");
    HeapFree(h, 0, segs[2]); segs[2] = NULL;
    HeapFree(h, 0, segs[3]); segs[3] = NULL;

    /* Full walk after unlink + another alloc (xh_grow) */
    segs[2] = HeapAlloc(h, 0, grow_sz);
    CHECK(segs[2] != NULL, "private HeapAlloc grow block after unlink");

    int regions = 0, busy_found = 0;
    BYTE cur_reg = 0;
    memset(&e, 0, sizeof e);
    CHECK(HeapLock(h), "HeapLock private");
    while (HeapWalk(h, &e)) {
        if (e.wFlags & PROCESS_HEAP_REGION) {
            CHECK(e.iRegionIndex == (BYTE)regions, "private region index monotonic");
            cur_reg = e.iRegionIndex;
            regions++;
        } else {
            CHECK(e.iRegionIndex == cur_reg, "private block iRegionIndex matches region");
            if (e.wFlags & PROCESS_HEAP_ENTRY_BUSY) {
                for (int i = 0; i < 6; i++) if (segs[i] == e.lpData) busy_found++;
            }
        }
    }
    CHECK(GetLastError() == ERROR_NO_MORE_ITEMS, "private HeapWalk ends with ERROR_NO_MORE_ITEMS");
    CHECK(HeapUnlock(h), "HeapUnlock private");
    CHECK(regions >= 2, "private heap has multiple segments");
    CHECK(busy_found == 5, "all 5 live private blocks visited");

    /* Verify Heap32First / Heap32Next on private heap */
    HEAPENTRY32 he;
    memset(&he, 0, sizeof he);
    he.dwSize = sizeof he;
    int h32_found = 0, h32_total = 0;
    if (Heap32First(&he, GetCurrentProcessId(), (ULONG_PTR)h)) {
        do {
            h32_total++;
            if (he.dwFlags == LF32_FIXED) {
                for (int i = 0; i < 6; i++) if ((ULONG_PTR)segs[i] == he.dwAddress) h32_found++;
            }
        } while (Heap32Next(&he));
        CHECK(GetLastError() == ERROR_NO_MORE_FILES, "Heap32Next ends with ERROR_NO_MORE_FILES");
    } else {
        CHECK(0, "Heap32First private heap");
    }
    CHECK(h32_total >= 5 && h32_found == 5, "Heap32First/Next visited all 5 live private blocks");

    HeapDestroy(h);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);   /* avoid lazy GetProcessHeap() stdio buffer allocation between HeapWalk and RtlWalkHeap */
    HANDLE ph = GetProcessHeap();
    CHECK(ph != NULL, "GetProcessHeap");

    /* Allocate small LFH blocks across 32..512 B (creating >500 LFH slabs) plus large xseg blocks.
     * 512 B LFH class has stride 528 -> 123 slots/slab -> 64,000 x 512 B alone creates ~520 slabs.
     * Total footprint ~36 MiB, comfortably within both x64 and i386 address spaces. */
    static const struct { uint32_t count; uint32_t size; } plan[] = {
        {   500,    32 },
        {   500,    64 },
        {  1000,   128 },
        {  2000,   256 },
        { 64000,   512 },
        {     6, 262144 }, /* large xseg blocks (> 16 KiB LFH cutoff, spans multiple xsegs) */
    };
    uint32_t total_allocs = 0;
    for (size_t k = 0; k < sizeof(plan) / sizeof(plan[0]); k++) total_allocs += plan[k].count;

    void **ptrs = (void **)VirtualAlloc(NULL, total_allocs * sizeof(void *), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    uint32_t *sizes = (uint32_t *)VirtualAlloc(NULL, total_allocs * sizeof(uint32_t), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    uint8_t *live = (uint8_t *)VirtualAlloc(NULL, total_allocs, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    uint8_t *seen = (uint8_t *)VirtualAlloc(NULL, total_allocs, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(ptrs && sizes && live && seen, "VirtualAlloc tracking tables");
    if (!ptrs || !sizes || !live || !seen) return 1;

    uint32_t n = 0;
    for (size_t k = 0; k < sizeof(plan) / sizeof(plan[0]); k++) {
        for (uint32_t i = 0; i < plan[k].count; i++) {
            void *p = HeapAlloc(ph, 0, plan[k].size);
            if (!p) {
                printf("FAIL: HeapAlloc(%u) failed at %u\n", plan[k].size, n);
                g_fails++;
                break;
            }
            block_tag_t *t = (block_tag_t *)p;
            t->m1 = TAG_MAGIC1;
            t->m2 = TAG_MAGIC2;
            t->idx = n;
            t->pad = 0;
            ptrs[n] = p;
            sizes[n] = plan[k].size;
            live[n] = 1;
            n++;
        }
    }

    /* Allocate and free a dedicated 1024 B batch (~64 LFH slabs) to exercise slab_set backward-shift deletion */
    {
        void **churn = (void **)VirtualAlloc(NULL, 4000 * sizeof(void *), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(churn != NULL, "VirtualAlloc churn table");
        if (churn) {
            for (int i = 0; i < 4000; i++) churn[i] = HeapAlloc(ph, 0, 1024);
            for (int i = 0; i < 4000; i++) if (churn[i]) HeapFree(ph, 0, churn[i]);
            VirtualFree(churn, 0, MEM_RELEASE);
        }
    }

    /* Free a sparse subset (every 31st LFH block + 1 large xseg block) so both busy & free entries exist */
    uint32_t expected_live = 0;
    for (uint32_t i = 0; i < n; i++) {
        if ((i % 31 == 13) || (sizes[i] == 262144 && i == n - 3)) {
            ((block_tag_t *)ptrs[i])->m1 = 0;
            CHECK(HeapFree(ph, 0, ptrs[i]), "HeapFree sparse subset");
            live[i] = 0;
        } else {
            expected_live++;
        }
    }

    /* Create a tiny private heap for cross-heap forged-pointer testing */
    HANDLE priv = HeapCreate(0, 0, 0);
    void *priv_blk = priv ? HeapAlloc(priv, 0, 64) : NULL;
    void *sample_lfh = NULL;
    for (uint32_t i = 0; i < n; i++) {
        if (live[i] && sizes[i] <= 512) { sample_lfh = ptrs[i]; break; }
    }

    /* 1. Full HeapWalk under HeapLock(GetProcessHeap()) — verify correctness & O(1) speed */
    PROCESS_HEAP_ENTRY e;
    memset(&e, 0, sizeof e);
    uint32_t regions = 0, entries = 0, busy_cnt = 0, free_cnt = 0;
    uint32_t bad_flags = 0, bad_reg_idx = 0, bad_size = 0, dup_or_freed = 0;
    BYTE cur_reg = 0;

    CHECK(HeapLock(ph), "HeapLock(GetProcessHeap())");
    double t0 = now_ms();
    while (HeapWalk(ph, &e)) {
        entries++;
        if (e.wFlags & PROCESS_HEAP_REGION) {
            if (e.wFlags != PROCESS_HEAP_REGION) bad_flags++;
            if (e.iRegionIndex != (BYTE)regions) bad_reg_idx++;
            cur_reg = e.iRegionIndex;
            regions++;
        } else {
            if (e.wFlags != 0 && e.wFlags != PROCESS_HEAP_ENTRY_BUSY) bad_flags++;
            if (e.iRegionIndex != cur_reg) bad_reg_idx++;
            if (e.wFlags & PROCESS_HEAP_ENTRY_BUSY) {
                busy_cnt++;
                if (e.cbData >= sizeof(block_tag_t)) {
                    const block_tag_t *t = (const block_tag_t *)e.lpData;
                    if (t->m1 == TAG_MAGIC1 && t->m2 == TAG_MAGIC2 && t->idx < n && ptrs[t->idx] == e.lpData) {
                        if (e.cbData != sizes[t->idx]) bad_size++;
                        if (!live[t->idx] || seen[t->idx]) dup_or_freed++;
                        seen[t->idx]++;
                    }
                }
            } else {
                free_cnt++;
            }
        }
    }
    DWORD walk_err = GetLastError();
    double walk_ms = now_ms() - t0;
    CHECK(HeapUnlock(ph), "HeapUnlock(GetProcessHeap())");

    uint32_t matched_live = 0, missed_live = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (live[i]) {
            if (seen[i] == 1) matched_live++;
            else missed_live++;
        }
    }

    printf("HeapWalk: regions=%u entries=%u busy=%u free=%u matched=%u/%u time=%.2f ms\n",
           regions, entries, busy_cnt, free_cnt, matched_live, expected_live, walk_ms);

    CHECK(walk_err == ERROR_NO_MORE_ITEMS, "HeapWalk terminates with ERROR_NO_MORE_ITEMS");
    CHECK(regions >= 500, "HeapWalk visited >= 500 regions (LFH slabs + xsegs)");
    CHECK(bad_flags == 0, "all wFlags valid");
    CHECK(bad_reg_idx == 0, "all iRegionIndex monotonic and matching region");
    CHECK(bad_size == 0, "all tracked cbData exact");
    CHECK(dup_or_freed == 0, "no duplicate or freed tracked blocks reported busy");
    CHECK(missed_live == 0 && matched_live == expected_live, "100% of live LFH + xseg blocks visited");
    CHECK(free_cnt > 0, "free entries observed");
    CHECK(walk_ms < 500.0, "HeapWalk across 500+ LFH slabs completes in < 500 ms");

    /* 2. Forged/bogus lpData safety checks */
    test_forged_lpdata(ph, priv, priv_blk, sample_lfh);

    /* 3. RtlWalkHeap on the same 500+ slab process heap */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_RtlWalkHeap pRtlWalkHeap = nt ? (fn_RtlWalkHeap)(void *)GetProcAddress(nt, "RtlWalkHeap") : NULL;
    CHECK(pRtlWalkHeap != NULL, "ntdll!RtlWalkHeap resolved");
    if (pRtlWalkHeap) {
        RTL_HEAP_ENTRY_ re;
        memset(&re, 0, sizeof re);
        uint32_t rtl_regions = 0, rtl_entries = 0, rtl_bad_idx = 0;
        BYTE rtl_cur_reg = 0;
        NTSTATUS st = 0;
        CHECK(HeapLock(ph), "HeapLock for RtlWalkHeap");
        double rt0 = now_ms();
        while ((st = pRtlWalkHeap(ph, &re)) == 0) {
            rtl_entries++;
            if (re.wFlags & 0x0002u /* RTL_HEAP_ENTRY_REGION */) {
                if (re.iRegionIndex != (BYTE)rtl_regions) rtl_bad_idx++;
                rtl_cur_reg = re.iRegionIndex;
                rtl_regions++;
            } else {
                if (re.iRegionIndex != rtl_cur_reg) rtl_bad_idx++;
            }
        }
        double rtl_ms = now_ms() - rt0;
        CHECK(HeapUnlock(ph), "HeapUnlock for RtlWalkHeap");
        printf("RtlWalkHeap: regions=%u entries=%u status=0x%08lX time=%.2f ms\n",
               rtl_regions, rtl_entries, (unsigned long)st, rtl_ms);
        CHECK((ULONG)st == 0x8000001Au /* STATUS_NO_MORE_ENTRIES */, "RtlWalkHeap ends with STATUS_NO_MORE_ENTRIES");
        CHECK(rtl_regions >= 500, "RtlWalkHeap visited >= 500 regions");
        CHECK(rtl_entries == entries && rtl_regions == regions, "RtlWalkHeap matches HeapWalk region/entry counts");
        CHECK(rtl_bad_idx == 0, "RtlWalkHeap iRegionIndex monotonic");
        CHECK(rtl_ms < 500.0, "RtlWalkHeap across 500+ LFH slabs completes in < 500 ms");
    }

    /* 4. Multi-segment private heap + Heap32First/Heap32Next */
    test_private_multiseg_and_heap32();

    /* Cleanup */
    if (priv) HeapDestroy(priv);
    for (uint32_t i = 0; i < n; i++) {
        if (live[i]) HeapFree(ph, 0, ptrs[i]);
    }
    VirtualFree(ptrs, 0, MEM_RELEASE);
    VirtualFree(sizes, 0, MEM_RELEASE);
    VirtualFree(live, 0, MEM_RELEASE);
    VirtualFree(seen, 0, MEM_RELEASE);

    if (g_fails) {
        printf("WAVE_895 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_895 OK\n");
    return 0;
}
