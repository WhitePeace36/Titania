/*
 * test_h32_heap_lock_1440: Bug Hunt 32 Heap Contention / Scaling / File-Lock regressions
 *  1. H32-CONT-12: moveable Global/Local rwlock + atomic lock count + futex MEM_BUSY wait/wake
 *  2. H32-SC-13 (kernel32_heap): xh_keep / xh_kept_take / xh_kept_drop O(1) tail list maintenance
 *  3. HEAP-GROW-1 / HEAP3-1 / HEAP3-2: off-lock xh_grow_commit (incl. non-growable reserve & HeapLock)
 *     and off-lock xh_commit_more on vblk grow/shrink
 *  4. H32-SC-13 (file_lock): FlWakeSet O(1) wake deduplication & multi-waiter cancellation in
 *     tt_flocks_cancel (CancelIoEx / CloseHandle) and tt_flocks_cancel_sync (CancelSynchronousIo)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt " (gle=%lu)\n", __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        InterlockedIncrement(&g_fail); \
    } \
} while (0)

typedef PVOID (WINAPI *pRtlCreateHeap)(ULONG, PVOID, SIZE_T, SIZE_T, PVOID, PVOID);
typedef PVOID (WINAPI *pRtlDestroyHeap)(PVOID);

/* ---- 1. Moveable Global/Local handle rwlock + atomic lock count + MEM_BUSY stress ---- */
static void test_moveable_single(void)
{
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT | GMEM_DDESHARE, 256);
    CHECK(h != NULL, "GlobalAlloc moveable");
    if (!h) return;

    UINT fl = GlobalFlags(h);
    CHECK((fl & GMEM_DDESHARE) == GMEM_DDESHARE, "GMEM_DDESHARE preserved (fl=0x%x)", fl);
    CHECK((fl & GMEM_LOCKCOUNT) == 0, "initial lock count 0 (fl=0x%x)", fl);
    CHECK(GlobalSize(h) >= 256, "GlobalSize >= 256");

    void *p0 = NULL;
    for (int i = 0; i < 260; i++) {
        void *p = GlobalLock(h);
        CHECK(p != NULL, "GlobalLock #%d", i);
        if (i == 0) {
            p0 = p;
            CHECK(GlobalHandle(p) == h, "GlobalHandle matches");
            BYTE *b = (BYTE *)p;
            for (int j = 0; j < 256; j++) if (b[j] != 0) { CHECK(0, "zeroinit byte %d", j); break; }
            memset(b, 0x5A, 256);
        } else {
            CHECK(p == p0, "locked pointer stable");
        }
    }
    CHECK((GlobalFlags(h) & GMEM_LOCKCOUNT) == 0xFF, "lock count saturated at 255 (got %u)", GlobalFlags(h) & GMEM_LOCKCOUNT);

    for (int i = 0; i < 254; i++) {
        BOOL ok = GlobalUnlock(h);
        CHECK(ok == TRUE, "GlobalUnlock still locked #%d", i);
    }
    SetLastError(12345);
    CHECK(GlobalUnlock(h) == FALSE && GetLastError() == NO_ERROR, "final GlobalUnlock FALSE + NO_ERROR");
    SetLastError(0);
    CHECK(GlobalUnlock(h) == FALSE && GetLastError() == ERROR_NOT_LOCKED, "extra GlobalUnlock ERROR_NOT_LOCKED");

    /* Discard & re-allocate */
    HGLOBAL hd = GlobalReAlloc(h, 0, GMEM_MOVEABLE);
    CHECK(hd == h, "discard GlobalReAlloc");
    CHECK((GlobalFlags(h) & GMEM_DISCARDED) != 0, "GMEM_DISCARDED set");
    CHECK(GlobalSize(h) == 0, "discarded size 0");
    SetLastError(0);
    CHECK(GlobalLock(h) == NULL && GetLastError() == ERROR_DISCARDED, "lock discarded -> ERROR_DISCARDED");

    HGLOBAL hg = GlobalReAlloc(h, 512, GMEM_MOVEABLE | GMEM_ZEROINIT);
    CHECK(hg == h, "regrow discarded GlobalReAlloc");
    CHECK(GlobalSize(h) >= 512, "regrown size >= 512");
    BYTE *p1 = (BYTE *)GlobalLock(h);
    CHECK(p1 != NULL, "lock regrown");
    if (p1) {
        for (int j = 0; j < 512; j++) if (p1[j] != 0) { CHECK(0, "regrown zero byte %d", j); break; }
        GlobalUnlock(h);
    }

    CHECK(GlobalFree(h) == NULL, "GlobalFree");
    SetLastError(0);
    CHECK(GlobalLock(h) == NULL && GetLastError() == ERROR_INVALID_HANDLE, "lock freed -> ERROR_INVALID_HANDLE");
    SetLastError(0);
    CHECK(GlobalSize(h) == 0 && GetLastError() == ERROR_INVALID_HANDLE, "size freed -> ERROR_INVALID_HANDLE");
    SetLastError(0);
    CHECK(LocalUnlock(h) == FALSE && GetLastError() == ERROR_INVALID_HANDLE, "LocalUnlock freed -> FALSE + ERROR_INVALID_HANDLE");
    SetLastError(0);
    CHECK(GlobalUnlock(h) == TRUE && GetLastError() == ERROR_INVALID_HANDLE, "GlobalUnlock freed -> TRUE + ERROR_INVALID_HANDLE");
}

struct move_shared_ctx {
    HGLOBAL shared_h;
    HANDLE go;
    int tid;
};

static DWORD WINAPI move_shared_worker(LPVOID arg)
{
    struct move_shared_ctx *c = (struct move_shared_ctx *)arg;
    WaitForSingleObject(c->go, INFINITE);
    HGLOBAL mine = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 128 + (SIZE_T)c->tid * 32);
    CHECK(mine != NULL, "thread %d GlobalAlloc", c->tid);
    for (int i = 0; i < 400; i++) {
        /* Concurrent lock/unlock/size/flags/handle on the SAME handle (atomic m->lock under rdlock) */
        BYTE *ps = (BYTE *)GlobalLock(c->shared_h);
        CHECK(ps != NULL, "shared GlobalLock");
        if (ps) {
            CHECK(ps[0] == 0xA5, "shared payload intact");
            CHECK(GlobalHandle(ps) == c->shared_h, "shared GlobalHandle");
            CHECK(GlobalSize(c->shared_h) >= 512, "shared GlobalSize");
            CHECK((GlobalFlags(c->shared_h) & GMEM_LOCKCOUNT) >= 1, "shared lock count >= 1");
            GlobalUnlock(c->shared_h);
        }
        /* Plus per-thread handle ops */
        if (mine) {
            BYTE *pm = (BYTE *)GlobalLock(mine);
            CHECK(pm != NULL, "mine GlobalLock");
            if (pm) {
                pm[0] = (BYTE)c->tid;
                CHECK(GlobalSize(mine) >= 128, "mine GlobalSize");
                CHECK(GlobalHandle(pm) == mine, "mine GlobalHandle");
                GlobalUnlock(mine);
            }
        }
    }
    if (mine) CHECK(GlobalFree(mine) == NULL, "thread %d GlobalFree", c->tid);
    return 0;
}

#define BUSY_NH 8
struct move_busy_ctx {
    HGLOBAL hs[BUSY_NH];
    volatile LONG stop;
    HANDLE go;
    int tid;
};

/* Half the handles use GMEM_MOVEABLE (may relocate/free old block even while locked),
 * half omit GMEM_MOVEABLE (locked block must stay in place or fail ERROR_NOT_ENOUGH_MEMORY). */
#define BUSY_MOVE_N (BUSY_NH / 2)

static DWORD WINAPI move_busy_reader(LPVOID arg)
{
    struct move_busy_ctx *c = (struct move_busy_ctx *)arg;
    WaitForSingleObject(c->go, INFINITE);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        for (int i = 0; i < BUSY_NH; i++) {
            HGLOBAL h = c->hs[i];
            SIZE_T sz = GlobalSize(h);
            UINT fl = GlobalFlags(h);
            CHECK(fl != GMEM_INVALID_HANDLE, "busy reader GlobalFlags valid");
            BYTE *p = (BYTE *)GlobalLock(h);
            if (p) {
                CHECK(sz >= 64 || GlobalSize(h) >= 64, "busy reader size >= 64");
                /* Only dereference p on non-GMEM_MOVEABLE handles; GMEM_MOVEABLE intentionally relocates locked blocks. */
                if (i >= BUSY_MOVE_N) CHECK(p[0] == (BYTE)(0x30 + i), "busy reader sentinel byte");
                GlobalUnlock(h);
            } else {
                CHECK(0, "busy reader GlobalLock failed");
            }
        }
    }
    return 0;
}

static DWORD WINAPI move_busy_writer(LPVOID arg)
{
    struct move_busy_ctx *c = (struct move_busy_ctx *)arg;
    WaitForSingleObject(c->go, INFINITE);
    static const SIZE_T sizes[] = { 64, 4096, 32768, 131072, 256, 65536, 128 };
    for (int iter = 0; iter < 60; iter++) {
        int idx = (iter + c->tid * 3) % BUSY_NH;
        SIZE_T nsz = sizes[(iter + c->tid) % (sizeof(sizes) / sizeof(sizes[0]))];
        if (idx < BUSY_MOVE_N) {
            HGLOBAL r = GlobalReAlloc(c->hs[idx], nsz, GMEM_MOVEABLE | GMEM_ZEROINIT);
            CHECK(r == c->hs[idx], "busy writer GlobalReAlloc moveable idx=%d nsz=%lu", idx, (unsigned long)nsz);
        } else {
            SetLastError(0);
            HGLOBAL r = GlobalReAlloc(c->hs[idx], nsz, GMEM_ZEROINIT);
            CHECK(r == c->hs[idx] || (!r && GetLastError() == ERROR_NOT_ENOUGH_MEMORY),
                  "busy writer GlobalReAlloc pinned idx=%d nsz=%lu", idx, (unsigned long)nsz);
        }
        /* Also exercise concurrent alloc/free write-lock churn */
        HGLOBAL tmp = GlobalAlloc(GMEM_MOVEABLE, 200);
        if (tmp) {
            void *p = GlobalLock(tmp);
            if (p) GlobalUnlock(tmp);
            CHECK(GlobalFree(tmp) == NULL, "busy writer tmp free");
        }
    }
    return 0;
}

static void test_moveable_mt(void)
{
    HGLOBAL sh = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 512);
    CHECK(sh != NULL, "shared GlobalAlloc");
    if (!sh) return;
    BYTE *p = (BYTE *)GlobalLock(sh);
    if (p) { memset(p, 0xA5, 512); GlobalUnlock(sh); }

    HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th[8];
    struct move_shared_ctx ctx[8];
    for (int i = 0; i < 8; i++) {
        ctx[i].shared_h = sh; ctx[i].go = go; ctx[i].tid = i;
        th[i] = CreateThread(NULL, 0, move_shared_worker, &ctx[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread move_shared_worker %d", i);
    }
    SetEvent(go);
    CHECK(WaitForMultipleObjects(8, th, TRUE, 30000) == WAIT_OBJECT_0, "move_shared_worker join");
    for (int i = 0; i < 8; i++) CloseHandle(th[i]);
    CloseHandle(go);
    CHECK((GlobalFlags(sh) & GMEM_LOCKCOUNT) == 0, "final shared lock count == 0 (got %u)", GlobalFlags(sh) & GMEM_LOCKCOUNT);
    CHECK(GlobalFree(sh) == NULL, "shared GlobalFree");

    /* MEM_BUSY realloc vs concurrent readers/lockers */
    struct move_busy_ctx bctx;
    memset(&bctx, 0, sizeof(bctx));
    bctx.go = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < BUSY_NH; i++) {
        bctx.hs[i] = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 128);
        CHECK(bctx.hs[i] != NULL, "busy GlobalAlloc %d", i);
        BYTE *bp = (BYTE *)GlobalLock(bctx.hs[i]);
        if (bp) { bp[0] = (BYTE)(0x30 + i); GlobalUnlock(bctx.hs[i]); }
    }
    HANDLE readers[4], writers[2];
    struct move_busy_ctx wctx[2];
    for (int i = 0; i < 4; i++) readers[i] = CreateThread(NULL, 0, move_busy_reader, &bctx, 0, NULL);
    for (int i = 0; i < 2; i++) {
        wctx[i] = bctx; wctx[i].tid = i;
        writers[i] = CreateThread(NULL, 0, move_busy_writer, &wctx[i], 0, NULL);
    }
    SetEvent(bctx.go);
    CHECK(WaitForMultipleObjects(2, writers, TRUE, 30000) == WAIT_OBJECT_0, "move_busy_writer join");
    InterlockedExchange(&bctx.stop, 1);
    CHECK(WaitForMultipleObjects(4, readers, TRUE, 30000) == WAIT_OBJECT_0, "move_busy_reader join");
    for (int i = 0; i < 4; i++) CloseHandle(readers[i]);
    for (int i = 0; i < 2; i++) CloseHandle(writers[i]);
    CloseHandle(bctx.go);
    for (int i = 0; i < BUSY_NH; i++) {
        CHECK((GlobalFlags(bctx.hs[i]) & GMEM_LOCKCOUNT) == 0, "busy handle %d lock count 0", i);
        BYTE *bp = (BYTE *)GlobalLock(bctx.hs[i]);
        CHECK(bp != NULL && bp[0] == (BYTE)(0x30 + i), "busy handle %d final sentinel byte", i);
        if (bp) GlobalUnlock(bctx.hs[i]);
        CHECK(GlobalFree(bctx.hs[i]) == NULL, "busy GlobalFree %d", i);
    }
}

/* ---- 2. xh_keep / xh_kept_take / xh_kept_drop O(1) tail list stress ---- */
static void test_xh_keep_segments(void)
{
    HANDLE h1 = HeapCreate(0, 4096, 0);
    HANDLE h2 = HeapCreate(0, 4096, 0);
    HANDLE h3 = HeapCreate(0, 4096, 0);
    CHECK(h1 && h2 && h3, "HeapCreate x3");
    if (!h1 || !h2 || !h3) return;

    /* Allocate & free medium blocks across 3 heaps exceeding XH_KEEP (16 MiB) to exercise
     * xh_keep append, eviction from head, xh_kept_take (head/middle/tail), and xh_kept_drop. */
    void *a1[40], *a2[40], *a3[40];
    for (int round = 0; round < 3; round++) {
        for (int i = 0; i < 40; i++) {
            a1[i] = HeapAlloc(h1, HEAP_ZERO_MEMORY, 260 * 1024);
            a2[i] = HeapAlloc(h2, HEAP_ZERO_MEMORY, 260 * 1024);
            a3[i] = HeapAlloc(h3, HEAP_ZERO_MEMORY, 260 * 1024);
            CHECK(a1[i] && a2[i] && a3[i], "xh_keep round %d alloc %d", round, i);
            if (a1[i]) ((BYTE *)a1[i])[0] = (BYTE)(i + 1);
            if (a2[i]) ((BYTE *)a2[i])[0] = (BYTE)(i + 2);
            if (a3[i]) ((BYTE *)a3[i])[0] = (BYTE)(i + 3);
        }
        /* Free h1, h2, h3 interleaved so xh_kept holds interleaved gens */
        for (int i = 0; i < 40; i++) {
            CHECK(HeapFree(h1, 0, a1[i]), "free a1[%d]", i);
            CHECK(HeapFree(h2, 0, a2[i]), "free a2[%d]", i);
            CHECK(HeapFree(h3, 0, a3[i]), "free a3[%d]", i);
        }
        /* Take back from middle gen (h2) and tail gen (h3) */
        void *r2 = HeapAlloc(h2, 0, 260 * 1024);
        void *r3 = HeapAlloc(h3, 0, 260 * 1024);
        CHECK(r2 && r3, "xh_kept_take reuse round %d", round);
        if (r2) CHECK(HeapFree(h2, 0, r2), "free r2");
        if (r3) CHECK(HeapFree(h3, 0, r3), "free r3");
    }
    CHECK(HeapValidate(h1, 0, NULL), "HeapValidate h1");
    CHECK(HeapValidate(h2, 0, NULL), "HeapValidate h2");
    CHECK(HeapValidate(h3, 0, NULL), "HeapValidate h3");
    /* Destroy middle heap first (tests xh_kept_drop preserving remaining tail), then tail, then head */
    CHECK(HeapDestroy(h2), "HeapDestroy h2");
    void *r1 = HeapAlloc(h1, HEAP_ZERO_MEMORY, 260 * 1024);
    void *r3 = HeapAlloc(h3, HEAP_ZERO_MEMORY, 260 * 1024);
    CHECK(r1 && r3, "alloc after middle heap destroy");
    if (r1) HeapFree(h1, 0, r1);
    if (r3) HeapFree(h3, 0, r3);
    CHECK(HeapDestroy(h3), "HeapDestroy h3");
    CHECK(HeapDestroy(h1), "HeapDestroy h1");
}

/* ---- 3. Off-lock xh_grow_commit & xh_commit_more concurrent tests ---- */
struct grow_ctx {
    HANDLE heap;
    HANDLE go;
    int tid;
    int count;
    SIZE_T blk_sz;
    int free_half;
};

static DWORD WINAPI grow_commit_worker(LPVOID arg)
{
    struct grow_ctx *c = (struct grow_ctx *)arg;
    void **ptrs = (void **)calloc((size_t)c->count, sizeof(void *));
    CHECK(ptrs != NULL, "calloc ptrs");
    if (!ptrs) return 0;
    WaitForSingleObject(c->go, INFINITE);
    for (int i = 0; i < c->count; i++) {
        ptrs[i] = HeapAlloc(c->heap, HEAP_ZERO_MEMORY, c->blk_sz);
        CHECK(ptrs[i] != NULL, "grow_commit tid=%d i=%d sz=%lu", c->tid, i, (unsigned long)c->blk_sz);
        if (ptrs[i]) {
            BYTE tag = (BYTE)(c->tid * 17 + i + 1);
            ((BYTE *)ptrs[i])[0] = tag;
            ((BYTE *)ptrs[i])[c->blk_sz - 1] = (BYTE)(tag ^ 0xFF);
        }
        /* Interleave frees to race xh_release against s->committing */
        if (c->free_half && i > 0 && (i & 3) == 3 && ptrs[i - 2]) {
            CHECK(HeapFree(c->heap, 0, ptrs[i - 2]), "interleaved HeapFree");
            ptrs[i - 2] = NULL;
        }
    }
    for (int i = 0; i < c->count; i++) {
        if (!ptrs[i]) continue;
        BYTE tag = (BYTE)(c->tid * 17 + i + 1);
        CHECK(((BYTE *)ptrs[i])[0] == tag && ((BYTE *)ptrs[i])[c->blk_sz - 1] == (BYTE)(tag ^ 0xFF),
              "grow_commit payload intact tid=%d i=%d", c->tid, i);
        CHECK(HeapFree(c->heap, 0, ptrs[i]), "final HeapFree tid=%d i=%d", c->tid, i);
    }
    free(ptrs);
    return 0;
}

static DWORD WINAPI vblk_realloc_worker(LPVOID arg)
{
    struct grow_ctx *c = (struct grow_ctx *)arg;
    WaitForSingleObject(c->go, INFINITE);
    SIZE_T cur = 2 * 1024 * 1024;
    BYTE *p = (BYTE *)HeapAlloc(c->heap, HEAP_ZERO_MEMORY, cur);
    CHECK(p != NULL, "vblk initial HeapAlloc tid=%d", c->tid);
    if (!p) return 0;
    BYTE pat = (BYTE)(0x40 + c->tid);
    memset(p, pat, 4096);
    p[cur - 1] = (BYTE)(pat ^ 0xAA);

    /* Grow in 128 KiB steps (triggers xh_room reserve + off-lock xh_commit_more!) */
    for (int step = 0; step < 8; step++) {
        SIZE_T nxt = cur + 128 * 1024;
        BYTE *np = (BYTE *)HeapReAlloc(c->heap, HEAP_ZERO_MEMORY, p, nxt);
        CHECK(np != NULL, "vblk grow HeapReAlloc tid=%d step=%d", c->tid, step);
        if (!np) break;
        CHECK(np[0] == pat && np[4095] == pat && np[cur - 1] == (BYTE)(pat ^ 0xAA),
              "vblk grow preserved bytes tid=%d step=%d", c->tid, step);
        CHECK(np[cur] == 0 && np[nxt - 1] == 0, "vblk grow zeroed tail tid=%d step=%d", c->tid, step);
        p = np;
        cur = nxt;
        p[cur - 1] = (BYTE)(pat ^ 0xAA);
    }
    /* Shrink back down (off-lock decommit) then re-grow */
    SIZE_T shrunk = 1536 * 1024;
    BYTE *sp = (BYTE *)HeapReAlloc(c->heap, 0, p, shrunk);
    CHECK(sp != NULL, "vblk shrink HeapReAlloc tid=%d", c->tid);
    if (sp) {
        CHECK(sp[0] == pat && sp[4095] == pat, "vblk shrink preserved prefix");
        p = sp;
        BYTE *gp = (BYTE *)HeapReAlloc(c->heap, HEAP_ZERO_MEMORY, p, 2 * 1024 * 1024);
        CHECK(gp != NULL, "vblk re-grow after shrink tid=%d", c->tid);
        if (gp) {
            CHECK(gp[0] == pat && gp[shrunk] == 0 && gp[2 * 1024 * 1024 - 1] == 0, "vblk re-grow zeroed");
            p = gp;
        }
    }
    CHECK(HeapFree(c->heap, 0, p), "vblk HeapFree tid=%d", c->tid);
    return 0;
}

static void test_heap_grow_commit_and_vblk(void)
{
    /* 3a: Concurrent xh_grow_commit + interleaved frees on a growable private heap */
    HANDLE h = HeapCreate(0, 4096, 0);
    CHECK(h != NULL, "HeapCreate growable");
    if (h) {
        HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE th[8];
        struct grow_ctx ctx[8];
        for (int i = 0; i < 8; i++) {
            ctx[i].heap = h; ctx[i].go = go; ctx[i].tid = i;
            ctx[i].count = 64; ctx[i].blk_sz = 24000; ctx[i].free_half = 1;
            th[i] = CreateThread(NULL, 0, grow_commit_worker, &ctx[i], 0, NULL);
            CHECK(th[i] != NULL, "CreateThread grow_commit %d", i);
        }
        SetEvent(go);
        CHECK(WaitForMultipleObjects(8, th, TRUE, 30000) == WAIT_OBJECT_0, "grow_commit join");
        for (int i = 0; i < 8; i++) CloseHandle(th[i]);
        CloseHandle(go);
        CHECK(HeapValidate(h, 0, NULL), "HeapValidate after concurrent grow_commit");
        HeapCompact(h, 0);
        CHECK(HeapDestroy(h), "HeapDestroy growable");
    }

    /* 3b: Non-growable external_base RtlCreateHeap with uncommitted reserve: 6 threads racing
     * seg0 commit must NEVER spuriously fail OOM when total demand fits inside reserve! */
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pRtlCreateHeap rtl_create = ntdll ? (pRtlCreateHeap)GetProcAddress(ntdll, "RtlCreateHeap") : NULL;
    pRtlDestroyHeap rtl_destroy = ntdll ? (pRtlDestroyHeap)GetProcAddress(ntdll, "RtlDestroyHeap") : NULL;
    if (rtl_create && rtl_destroy) {
        SIZE_T res_sz = 4 * 1024 * 1024;
        void *base = VirtualAlloc(NULL, res_sz, MEM_RESERVE, PAGE_READWRITE);
        CHECK(base != NULL, "VirtualAlloc reserve for external_base heap");
        if (base) {
            HANDLE eh = rtl_create(0, base, res_sz, 16384, NULL, NULL);
            CHECK(eh != NULL, "RtlCreateHeap external_base");
            if (eh) {
                HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
                HANDLE th[6];
                struct grow_ctx ctx[6];
                /* 6 * 10 * 32 KiB = 1.92 MiB < 4 MiB reserve */
                for (int i = 0; i < 6; i++) {
                    ctx[i].heap = eh; ctx[i].go = go; ctx[i].tid = i;
                    ctx[i].count = 10; ctx[i].blk_sz = 32768; ctx[i].free_half = 0;
                    th[i] = CreateThread(NULL, 0, grow_commit_worker, &ctx[i], 0, NULL);
                    CHECK(th[i] != NULL, "CreateThread ext_base %d", i);
                }
                SetEvent(go);
                CHECK(WaitForMultipleObjects(6, th, TRUE, 30000) == WAIT_OBJECT_0, "ext_base join");
                for (int i = 0; i < 6; i++) CloseHandle(th[i]);
                CloseHandle(go);
                CHECK(HeapValidate(eh, 0, NULL), "HeapValidate ext_base");
                rtl_destroy(eh);
            }
            VirtualFree(base, 0, MEM_RELEASE);
        }
    }

    /* 3c: Concurrent vblk off-lock xh_commit_more + shrink + regular allocs on shared private heap */
    HANDLE vh = HeapCreate(0, 4096, 0);
    CHECK(vh != NULL, "HeapCreate vblk");
    if (vh) {
        HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE th[6];
        struct grow_ctx ctx[6];
        for (int i = 0; i < 4; i++) {
            ctx[i].heap = vh; ctx[i].go = go; ctx[i].tid = i;
            th[i] = CreateThread(NULL, 0, vblk_realloc_worker, &ctx[i], 0, NULL);
            CHECK(th[i] != NULL, "CreateThread vblk_realloc %d", i);
        }
        for (int i = 4; i < 6; i++) {
            ctx[i].heap = vh; ctx[i].go = go; ctx[i].tid = i;
            ctx[i].count = 40; ctx[i].blk_sz = 20000; ctx[i].free_half = 1;
            th[i] = CreateThread(NULL, 0, grow_commit_worker, &ctx[i], 0, NULL);
            CHECK(th[i] != NULL, "CreateThread vblk sibling %d", i);
        }
        SetEvent(go);
        CHECK(WaitForMultipleObjects(6, th, TRUE, 30000) == WAIT_OBJECT_0, "vblk stress join");
        for (int i = 0; i < 6; i++) CloseHandle(th[i]);
        CloseHandle(go);

        /* 3d: XH_INNER path (explicit HeapLock held during xh_grow_commit & xh_commit_more) */
        CHECK(HeapLock(vh), "HeapLock");
        void *in1 = HeapAlloc(vh, HEAP_ZERO_MEMORY, 48000);
        void *in2 = HeapAlloc(vh, HEAP_ZERO_MEMORY, 2 * 1024 * 1024);
        CHECK(in1 && in2, "HeapAlloc under HeapLock");
        if (in2) {
            in2 = HeapReAlloc(vh, HEAP_ZERO_MEMORY, in2, 2 * 1024 * 1024 + 256 * 1024);
            CHECK(in2 != NULL, "vblk grow under HeapLock");
            if (in2) HeapFree(vh, 0, in2);
        }
        if (in1) HeapFree(vh, 0, in1);
        CHECK(HeapUnlock(vh), "HeapUnlock");
        CHECK(HeapValidate(vh, 0, NULL), "HeapValidate vblk");
        CHECK(HeapDestroy(vh), "HeapDestroy vblk");
    }
}

/* ---- 4. file_lock FlWakeSet O(1) dedup + multi-file / multi-waiter cancel ---- */
#define FL_NFILES 64
#define FL_PER_FILE 3

struct sync_lock_ctx {
    HANDLE f;
    HANDLE started;
    BOOL ok;
    DWORD err;
};

static DWORD WINAPI sync_lock_waiter(LPVOID arg)
{
    struct sync_lock_ctx *c = (struct sync_lock_ctx *)arg;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    SetEvent(c->started);
    c->ok = LockFileEx(c->f, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ov);
    c->err = c->ok ? 0 : GetLastError();
    return 0;
}

static void test_file_lock_cancel(void)
{
    char dir[MAX_PATH];
    DWORD dlen = GetTempPathA(sizeof(dir), dir);
    CHECK(dlen > 0 && dlen < sizeof(dir) - 64, "GetTempPathA");
    if (!dlen) return;

    char paths[FL_NFILES][MAX_PATH];
    HANDLE h_hold[FL_NFILES], h_wait[FL_NFILES];
    OVERLAPPED ovs[FL_NFILES][FL_PER_FILE];
    HANDLE evs[FL_NFILES][FL_PER_FILE];
    memset(h_hold, 0, sizeof(h_hold));
    memset(h_wait, 0, sizeof(h_wait));
    memset(ovs, 0, sizeof(ovs));
    memset(evs, 0, sizeof(evs));

    DWORD pid = GetCurrentProcessId();
    for (int i = 0; i < FL_NFILES; i++) {
        snprintf(paths[i], sizeof(paths[i]), "%s\\tth32_fl_%lu_%d.tmp", dir, (unsigned long)pid, i);
        h_hold[i] = CreateFileA(paths[i], GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        h_wait[i] = CreateFileA(paths[i], GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(h_hold[i] != INVALID_HANDLE_VALUE && h_wait[i] != INVALID_HANDLE_VALUE, "CreateFileA #%d", i);
        if (h_hold[i] == INVALID_HANDLE_VALUE || h_wait[i] == INVALID_HANDLE_VALUE) continue;
        OVERLAPPED hov = {0};
        CHECK(LockFileEx(h_hold[i], LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &hov),
              "hold lock #%d", i);
        /* Queue FL_PER_FILE overlapped waiters on EACH file (exercises both multi-waiter dedup
         * on same tt_flocks AND >1 distinct tt_flocks in FlWakeSet::more). */
        for (int j = 0; j < FL_PER_FILE; j++) {
            evs[i][j] = CreateEventA(NULL, TRUE, FALSE, NULL);
            ovs[i][j].hEvent = evs[i][j];
            BOOL ok = LockFileEx(h_wait[i], LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ovs[i][j]);
            CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "pending overlapped lock [%d][%d]", i, j);
        }
    }

    /* Cancel half via CancelIoEx(h, NULL) (cancels all FL_PER_FILE waiters on same tt_flocks at once),
     * and half via CloseHandle(h) (cancels all waiters on handle close). */
    for (int i = 0; i < FL_NFILES; i++) {
        if (h_wait[i] == INVALID_HANDLE_VALUE) continue;
        if (i < FL_NFILES / 2) {
            CHECK(CancelIoEx(h_wait[i], NULL), "CancelIoEx #%d", i);
        } else {
            CHECK(CloseHandle(h_wait[i]), "CloseHandle cancel #%d", i);
            h_wait[i] = INVALID_HANDLE_VALUE;
        }
    }
    for (int i = 0; i < FL_NFILES; i++) {
        for (int j = 0; j < FL_PER_FILE; j++) {
            if (!evs[i][j]) continue;
            CHECK(WaitForSingleObject(evs[i][j], 10000) == WAIT_OBJECT_0, "cancelled waiter signaled [%d][%d]", i, j);
            if (h_wait[i] != INVALID_HANDLE_VALUE) {
                DWORD xfer = 0;
                BOOL ok = GetOverlappedResult(h_wait[i], &ovs[i][j], &xfer, FALSE);
                CHECK(!ok && GetLastError() == ERROR_OPERATION_ABORTED, "cancelled result [%d][%d]", i, j);
            }
            CloseHandle(evs[i][j]);
        }
        if (h_wait[i] != INVALID_HANDLE_VALUE) CloseHandle(h_wait[i]);
    }

    /* 4b: CancelSynchronousIo across multiple sync LockFileEx waiters on shared & distinct files */
    #define SYNC_N 16
    HANDLE sync_h[SYNC_N];
    HANDLE sync_th[SYNC_N];
    struct sync_lock_ctx sctx[SYNC_N];
    for (int i = 0; i < SYNC_N; i++) {
        /* Pair threads onto same file (i/2) so multiple waiters share tt_flocks, across 8 distinct files */
        sync_h[i] = CreateFileA(paths[i / 2], GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(sync_h[i] != INVALID_HANDLE_VALUE, "sync CreateFileA #%d", i);
        sctx[i].f = sync_h[i];
        sctx[i].started = CreateEventA(NULL, TRUE, FALSE, NULL);
        sctx[i].ok = TRUE; sctx[i].err = 0;
        sync_th[i] = CreateThread(NULL, 0, sync_lock_waiter, &sctx[i], 0, NULL);
        CHECK(sync_th[i] != NULL, "CreateThread sync_lock_waiter #%d", i);
    }
    for (int i = 0; i < SYNC_N; i++) WaitForSingleObject(sctx[i].started, 10000);
    Sleep(30);
    for (int i = 0; i < SYNC_N; i++) {
        /* Retry CancelSynchronousIo briefly in case a thread hadn't entered the kernel wait yet */
        for (int tries = 0; tries < 50; tries++) {
            if (CancelSynchronousIo(sync_th[i])) break;
            if (WaitForSingleObject(sync_th[i], 5) == WAIT_OBJECT_0) break;
        }
    }
    CHECK(WaitForMultipleObjects(SYNC_N, sync_th, TRUE, 15000) == WAIT_OBJECT_0, "sync_lock_waiter join");
    for (int i = 0; i < SYNC_N; i++) {
        CHECK(!sctx[i].ok && sctx[i].err == ERROR_OPERATION_ABORTED,
              "sync waiter #%d aborted (ok=%d err=%lu)", i, sctx[i].ok, (unsigned long)sctx[i].err);
        CloseHandle(sync_th[i]);
        CloseHandle(sctx[i].started);
        if (sync_h[i] != INVALID_HANDLE_VALUE) CloseHandle(sync_h[i]);
    }

    for (int i = 0; i < FL_NFILES; i++) {
        if (h_hold[i] != INVALID_HANDLE_VALUE) CloseHandle(h_hold[i]);
        DeleteFileA(paths[i]);
    }
}

int main(void)
{
    test_moveable_single();
    test_moveable_mt();
    test_xh_keep_segments();
    test_heap_grow_commit_and_vblk();
    test_file_lock_cancel();
    if (g_fail) {
        printf("TEST_H32_HEAP_LOCK_1440 FAILED (%ld failures)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_H32_HEAP_LOCK_1440 OK\n");
    return 0;
}
