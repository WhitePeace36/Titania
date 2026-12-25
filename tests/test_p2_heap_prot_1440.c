/*
 * Regression test for HEAP-PROT-2: Heap page-protection fault safety on >2 KiB blocks.
 * Verifies that PAGE_READONLY, PAGE_NOACCESS, and PAGE_GUARD on chunk headers, footers,
 * vblk fences, coalescing neighbors, and bin heads never cause a fatal host fault under
 * h->lock or wedge h->lock, and preserve clean guest AV (0xC0000005) / ERROR_NOACCESS
 * semantics on both x64 and i386.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

static jmp_buf g_jb;
static volatile int g_veh_mode; /* 0=pass, 1=unprotect+continue, 2=longjmp */
static volatile LONG g_faults;
static volatile DWORD g_fault_code;
static volatile ULONG_PTR g_fault_write;
static volatile ULONG_PTR g_fault_addr;
static void *volatile g_fault_page;

static LONG CALLBACK prot_veh(EXCEPTION_POINTERS *e)
{
    const EXCEPTION_RECORD *r = e->ExceptionRecord;
    DWORD code = r->ExceptionCode;
    if (code != EXCEPTION_ACCESS_VIOLATION && code != STATUS_GUARD_PAGE_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    if (!g_veh_mode) return EXCEPTION_CONTINUE_SEARCH;
    ULONG_PTR addr = r->NumberParameters >= 2 ? r->ExceptionInformation[1] : 0;
    if (g_fault_page && (addr & ~(ULONG_PTR)0xFFF) != ((ULONG_PTR)g_fault_page & ~(ULONG_PTR)0xFFF))
        return EXCEPTION_CONTINUE_SEARCH;
    g_faults++;
    g_fault_code = code;
    g_fault_write = r->NumberParameters >= 1 ? r->ExceptionInformation[0] : 99;
    g_fault_addr = addr;
    if (g_veh_mode == 1) {
        DWORD was = 0;
        if (code == EXCEPTION_ACCESS_VIOLATION)
            VirtualProtect((void *)(addr & ~(ULONG_PTR)0xFFF), 4096, PAGE_READWRITE, &was);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    g_veh_mode = 0;
    longjmp(g_jb, 1);
}

static DWORD state_of(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    return VirtualQuery(p, &mbi, sizeof mbi) ? mbi.State : 0;
}

static DWORD WINAPI lock_probe_thread(void *arg)
{
    HANDLE h = (HANDLE)arg;
    for (int i = 0; i < 8; i++) {
        void *q = HeapAlloc(h, 0, 24576);
        if (!q) return 1;
        memset(q, 0x5A, 24576);
        if (HeapSize(h, 0, q) != 24576) return 2;
        if (!HeapFree(h, 0, q)) return 3;
    }
    return 0;
}

static void verify_heap_not_wedged(HANDLE h, const char *ctx)
{
    HANDLE t = CreateThread(NULL, 64 * 1024, lock_probe_thread, h, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(t != NULL, "%s: CreateThread", ctx);
    if (t) {
        DWORD wr = WaitForSingleObject(t, 4000);
        DWORD ec = 99;
        GetExitCodeThread(t, &ec);
        CloseHandle(t);
        CHECK(wr == WAIT_OBJECT_0 && ec == 0, "%s: heap lock wedged or thread failed (wr=%lu ec=%lu)", ctx, wr, ec);
    }
}

/* 1. Own header page PAGE_READONLY on HeapFree (continue + unwind) & PAGE_NOACCESS / PAGE_GUARD */
static void test_own_page_free(HANDLE h, SIZE_T sz, const char *tag)
{
    DWORD was = 0;
    /* 1a: PAGE_READONLY + VEH unprotect+continue */
    BYTE *p = (BYTE *)HeapAlloc(h, 0, sz);
    CHECK(p != NULL, "%s: alloc1", tag);
    if (!p) return;
    memset(p, 0xA5, sz < 4096 ? sz : 4096);
    void *hdr_page = (void *)(((ULONG_PTR)p - 8) & ~(ULONG_PTR)0xFFF);
    CHECK(VirtualProtect(hdr_page, 4096, PAGE_READONLY, &was), "%s: protect RO", tag);
    CHECK(HeapSize(h, 0, p) == sz, "%s: HeapSize on PAGE_READONLY (%Iu)", tag, HeapSize(h, 0, p));

    g_faults = 0; g_fault_code = 0; g_fault_write = 99; g_fault_page = hdr_page; g_veh_mode = 1;
    BOOL ok = HeapFree(h, 0, p);
    g_veh_mode = 0; g_fault_page = NULL;
    CHECK(ok && g_faults == 1 && g_fault_code == EXCEPTION_ACCESS_VIOLATION && g_fault_write == 1,
          "%s: RO continue free ok=%d faults=%ld code=0x%lx wr=%Iu", tag, ok, g_faults, g_fault_code, g_fault_write);
    verify_heap_not_wedged(h, tag);

    /* 1b: PAGE_READONLY + VEH longjmp unwind (no unprotect inside handler) */
    p = (BYTE *)HeapAlloc(h, 0, sz);
    CHECK(p != NULL, "%s: alloc2", tag);
    if (!p) return;
    memset(p, 0x3C, sz < 4096 ? sz : 4096);
    hdr_page = (void *)(((ULONG_PTR)p - 8) & ~(ULONG_PTR)0xFFF);
    CHECK(VirtualProtect(hdr_page, 4096, PAGE_READONLY, &was), "%s: protect RO2", tag);

    g_faults = 0; g_fault_code = 0; g_fault_write = 99; g_fault_page = hdr_page; g_veh_mode = 2;
    int caught = 0;
    if (setjmp(g_jb) == 0) {
        HeapFree(h, 0, p);
    } else {
        caught = 1;
    }
    g_veh_mode = 0; g_fault_page = NULL;
    CHECK(caught && g_faults == 1 && g_fault_code == EXCEPTION_ACCESS_VIOLATION && g_fault_write == 1,
          "%s: RO unwind caught=%d faults=%ld code=0x%lx wr=%Iu", tag, caught, g_faults, g_fault_code, g_fault_write);
    /* Heap must remain unlocked and usable while p is STILL read-only! */
    verify_heap_not_wedged(h, tag);
    CHECK(VirtualProtect(hdr_page, 4096, PAGE_READWRITE, &was), "%s: restore RW2", tag);
    CHECK(HeapSize(h, 0, p) == sz && p[0] == 0x3C, "%s: block intact after unwind", tag);
    CHECK(HeapFree(h, 0, p), "%s: free after restore", tag);

    /* 1c: PAGE_NOACCESS -> clean ERROR_NOACCESS on HeapSize, HeapFree, HeapReAlloc */
    p = (BYTE *)HeapAlloc(h, 0, sz);
    CHECK(p != NULL, "%s: alloc3", tag);
    if (!p) return;
    memset(p, 0x7E, sz < 4096 ? sz : 4096);
    hdr_page = (void *)(((ULONG_PTR)p - 8) & ~(ULONG_PTR)0xFFF);
    CHECK(VirtualProtect(hdr_page, 4096, PAGE_NOACCESS, &was), "%s: protect NOACCESS", tag);
    SetLastError(0);
    CHECK(HeapSize(h, 0, p) == (SIZE_T)-1 && GetLastError() == ERROR_NOACCESS, "%s: HeapSize NOACCESS (%lu)", tag, GetLastError());
    SetLastError(0);
    CHECK(!HeapFree(h, 0, p) && GetLastError() == ERROR_NOACCESS, "%s: HeapFree NOACCESS (%lu)", tag, GetLastError());
    SetLastError(0);
    CHECK(HeapReAlloc(h, 0, p, sz + 4096) == NULL && GetLastError() == ERROR_NOACCESS, "%s: HeapReAlloc NOACCESS (%lu)", tag, GetLastError());
    verify_heap_not_wedged(h, tag);
    CHECK(VirtualProtect(hdr_page, 4096, PAGE_READWRITE, &was), "%s: restore RW3", tag);
    CHECK(HeapSize(h, 0, p) == sz && p[0] == 0x7E, "%s: intact after NOACCESS", tag);
    CHECK(HeapFree(h, 0, p), "%s: free after NOACCESS restore", tag);

    /* 1d: PAGE_GUARD on own header page -> survives cleanly */
    p = (BYTE *)HeapAlloc(h, 0, sz);
    CHECK(p != NULL, "%s: alloc4", tag);
    if (!p) return;
    hdr_page = (void *)(((ULONG_PTR)p - 8) & ~(ULONG_PTR)0xFFF);
    CHECK(VirtualProtect(hdr_page, 4096, PAGE_READWRITE | PAGE_GUARD, &was), "%s: protect GUARD", tag);
    g_faults = 0; g_fault_code = 0; g_fault_page = hdr_page; g_veh_mode = 1;
    ok = HeapFree(h, 0, p);
    g_veh_mode = 0; g_fault_page = NULL;
    if (!ok) {
        /* Guard was consumed by peek -> ERROR_NOACCESS; block is now unguarded and freeable */
        CHECK(GetLastError() == ERROR_NOACCESS, "%s: GUARD free err=%lu", tag, GetLastError());
        CHECK(HeapFree(h, 0, p), "%s: free after GUARD consumed", tag);
    }
    verify_heap_not_wedged(h, tag);
}

/* 2. HeapReAlloc on PAGE_READONLY own header page (grow/move + shrink, continue + unwind) */
static void test_own_page_realloc(HANDLE h, SIZE_T sz, const char *tag)
{
    DWORD was = 0;
    /* 2a: grow (moving) with VEH unprotect+continue */
    BYTE *p = (BYTE *)HeapAlloc(h, 0, sz);
    CHECK(p != NULL, "%s: realloc alloc1", tag);
    if (!p) return;
    memset(p, 0x42, sz);
    void *hdr_page = (void *)(((ULONG_PTR)p - 8) & ~(ULONG_PTR)0xFFF);
    CHECK(VirtualProtect(hdr_page, 4096, PAGE_READONLY, &was), "%s: realloc RO1", tag);
    g_faults = 0; g_fault_code = 0; g_fault_write = 99; g_fault_page = hdr_page; g_veh_mode = 1;
    BYTE *q = (BYTE *)HeapReAlloc(h, 0, p, sz * 2);
    g_veh_mode = 0; g_fault_page = NULL;
    CHECK(q != NULL && g_faults == 1 && g_fault_code == EXCEPTION_ACCESS_VIOLATION && g_fault_write == 1,
          "%s: realloc RO continue q=%p faults=%ld code=0x%lx wr=%Iu", tag, q, g_faults, g_fault_code, g_fault_write);
    if (q) {
        CHECK(HeapSize(h, 0, q) == sz * 2 && q[0] == 0x42 && q[sz - 1] == 0x42, "%s: realloc data preserved", tag);
        CHECK(HeapFree(h, 0, q), "%s: realloc free1", tag);
    }

    /* 2b: grow (moving) with VEH longjmp unwind -> lock not wedged, original block intact */
    p = (BYTE *)HeapAlloc(h, 0, sz);
    CHECK(p != NULL, "%s: realloc alloc2", tag);
    if (!p) return;
    memset(p, 0x69, sz);
    hdr_page = (void *)(((ULONG_PTR)p - 8) & ~(ULONG_PTR)0xFFF);
    CHECK(VirtualProtect(hdr_page, 4096, PAGE_READONLY, &was), "%s: realloc RO2", tag);
    g_faults = 0; g_fault_code = 0; g_fault_write = 99; g_fault_page = hdr_page; g_veh_mode = 2;
    int caught = 0;
    if (setjmp(g_jb) == 0) {
        HeapReAlloc(h, 0, p, sz * 2);
    } else {
        caught = 1;
    }
    g_veh_mode = 0; g_fault_page = NULL;
    CHECK(caught && g_faults == 1 && g_fault_code == EXCEPTION_ACCESS_VIOLATION && g_fault_write == 1,
          "%s: realloc RO unwind caught=%d faults=%ld code=0x%lx wr=%Iu", tag, caught, g_faults, g_fault_code, g_fault_write);
    verify_heap_not_wedged(h, tag);
    CHECK(VirtualProtect(hdr_page, 4096, PAGE_READWRITE, &was), "%s: realloc restore RW2", tag);
    CHECK(HeapSize(h, 0, p) == sz && p[0] == 0x69 && p[sz - 1] == 0x69, "%s: realloc original intact", tag);
    CHECK(HeapFree(h, 0, p), "%s: realloc free2", tag);
}

/* 3. vblk trailing fence page protected (PAGE_READONLY & PAGE_NOACCESS) */
static void test_vblk_fence_protected(HANDLE h, DWORD prot, const char *tag)
{
    SIZE_T sz = sizeof(void *) == 8 ? (2u << 20) : (1u << 20);
    BYTE *p = (BYTE *)HeapAlloc(h, 0, sz);
    CHECK(p != NULL, "%s: vblk alloc", tag);
    if (!p) return;
    p[0] = 0x11; p[sz - 1] = 0x22;
    void *last_page = (void *)(((ULONG_PTR)p + sz) & ~(ULONG_PTR)0xFFF);
    DWORD was = 0;
    CHECK(VirtualProtect(last_page, 4096, prot, &was), "%s: protect vblk fence", tag);
    CHECK(HeapFree(h, 0, p), "%s: HeapFree vblk with protected fence", tag);
    CHECK(state_of(p) == MEM_FREE, "%s: vblk MEM_FREE after free", tag);
    verify_heap_not_wedged(h, tag);
}

/* 4. Neighboring coalescing pages, XH_PINUSE write, bin-head links, footer page, HeapValidate/Compact */
static void test_neighbor_and_bin_protected(DWORD prot, const char *tag)
{
    HANDLE h = HeapCreate(0, 0, 0);
    CHECK(h != NULL, "%s: HeapCreate", tag);
    if (!h) return;
    /* Keep chunk pages off page 0 (h->lock, separate ticket HEAP-PROT-3). */
    void *pad = HeapAlloc(h, 0, 4096);
    CHECK(pad != NULL, "%s: pad", tag);

    /* Allocate enough 8 KiB blocks to guarantee 5 strictly adjacent chunks on distinct pages */
    enum { SZ = 8192, MAXB = 24 };
    BYTE *all[MAXB];
    int n = 0, base = -1;
    for (int i = 0; i < MAXB; i++) {
        all[i] = (BYTE *)HeapAlloc(h, 0, SZ);
        CHECK(all[i] != NULL, "%s: alloc %d", tag, i);
        n++;
        if (i >= 4) {
            int adj = 1;
            for (int k = i - 4; k < i; k++) {
                ULONG_PTR d = (ULONG_PTR)all[k + 1] - (ULONG_PTR)all[k];
                if (all[k + 1] <= all[k] || d > SZ + 64) adj = 0;
            }
            if (adj) { base = i - 4; break; }
        }
    }
    CHECK(base >= 0, "%s: found 5 adjacent 8 KiB blocks", tag);
    if (base >= 0) {
        BYTE *b0 = all[base], *b1 = all[base + 1], *b2 = all[base + 2], *b3 = all[base + 3], *b4 = all[base + 4];
        DWORD was = 0;

        /* 4a: Protect b2 (in-use next neighbor), free b1 -> xh_release must skip clearing XH_PINUSE on b2 */
        void *p_b2 = (void *)(((ULONG_PTR)b2 - 8) & ~(ULONG_PTR)0xFFF);
        CHECK(VirtualProtect(p_b2, 4096, prot, &was), "%s: protect b2", tag);
        CHECK(HeapFree(h, 0, b1), "%s: free b1 before protected b2", tag);
        all[base + 1] = NULL;

        /* 4b: Protect b1 (now FREE in bin! Also bin head for 8 KiB!), free b0 -> forward coalesce MUST NOT absorb
         * PAGE_READONLY b1 into a 16 KiB free chunk (Finding 3), and bin-head detach must survive cleanly. */
        void *p_b1 = (void *)(((ULONG_PTR)b1 - 8) & ~(ULONG_PTR)0xFFF);
        CHECK(VirtualProtect(p_b1, 4096, prot, &was), "%s: protect free b1 hdr", tag);
        CHECK(HeapFree(h, 0, b0), "%s: free b0 before protected free b1 (forward coalesce + bin head)", tag);
        all[base] = NULL;
        BYTE *z16 = (BYTE *)HeapAlloc(h, HEAP_ZERO_MEMORY, SZ * 2);
        CHECK(z16 != NULL, "%s: alloc 16 KiB ZERO after freeing b0 before protected b1", tag);
        if (z16) CHECK(HeapFree(h, 0, z16), "%s: free z16", tag);

        /* 4c: Free b3 (same size -> links into bin alongside protected b1), then protect b3's header page
         * (distinct from b4's header page 2 pages later) and free b4 (backward coalesce into protected free b3!). */
        CHECK(HeapFree(h, 0, b3), "%s: free b3", tag);
        all[base + 3] = NULL;
        void *p_b3 = (void *)(((ULONG_PTR)b3 - 8) & ~(ULONG_PTR)0xFFF);
        CHECK(VirtualProtect(p_b3, 4096, prot, &was), "%s: protect free b3 hdr", tag);
        CHECK(HeapFree(h, 0, b4), "%s: free b4 after protected free b3 (backward coalesce)", tag);
        all[base + 4] = NULL;

        /* 4d: Allocate 8 KiB while bin contains protected free chunks -> xh_take must skip/grow cleanly and return writable memory */
        BYTE *fresh = (BYTE *)HeapAlloc(h, 0, SZ);
        CHECK(fresh != NULL, "%s: HeapAlloc 8 KiB with protected bin entries", tag);
        if (fresh) {
            memset(fresh, 0xCC, SZ);
            CHECK(HeapFree(h, 0, fresh), "%s: free fresh", tag);
        }

        /* 4e: HeapValidate(NULL) and HeapCompact must not crash while pages are protected */
        (void)HeapValidate(h, 0, NULL);
        (void)HeapCompact(h, 0);

        /* Restore protections and verify heap stays healthy */
        CHECK(VirtualProtect(p_b2, 4096, PAGE_READWRITE, &was), "%s: restore b2", tag);
        CHECK(VirtualProtect(p_b1, 4096, PAGE_READWRITE, &was), "%s: restore b1", tag);
        CHECK(VirtualProtect(p_b3, 4096, PAGE_READWRITE, &was), "%s: restore b3", tag);
        verify_heap_not_wedged(h, tag);
    }

    /* 4f: Protect ONLY the last page (footer) of a 24 KiB block, then HeapFree -> must survive cleanly */
    BYTE *ft = (BYTE *)HeapAlloc(h, 0, 24576);
    CHECK(ft != NULL, "%s: alloc footer test", tag);
    if (ft) {
        DWORD was = 0;
        void *last = (void *)(((ULONG_PTR)ft + 24576 - 1) & ~(ULONG_PTR)0xFFF);
        CHECK(VirtualProtect(last, 4096, prot, &was), "%s: protect footer page", tag);
        CHECK(HeapFree(h, 0, ft), "%s: free block with protected footer page", tag);
        CHECK(VirtualProtect(last, 4096, PAGE_READWRITE, &was), "%s: restore footer page", tag);
        verify_heap_not_wedged(h, tag);
    }

    for (int i = 0; i < n; i++)
        if (all[i]) CHECK(HeapFree(h, 0, all[i]), "%s: cleanup free %d", tag, i);
    if (pad) CHECK(HeapFree(h, 0, pad), "%s: free pad", tag);
    CHECK(HeapValidate(h, 0, NULL), "%s: final HeapValidate", tag);
    CHECK(HeapDestroy(h), "%s: HeapDestroy", tag);
}

/* 5. Finding 1 & 2: tcache (<1 KiB i386 / <2 KiB x64) & xtb (>=16 KiB) exit-flush under heaps_lock and pop/put on protected pages */
struct tcache_exit_arg { HANDLE h; DWORD prot; void *prot_page; int big; };
static DWORD WINAPI tcache_exit_worker(void *arg)
{
    struct tcache_exit_arg *a = (struct tcache_exit_arg *)arg;
    SIZE_T sz = a->big ? 32768 : 512;
    BYTE *p = (BYTE *)HeapAlloc(a->h, 0, sz);
    if (!p) return 1;
    p[0] = 0x55;
    if (!HeapFree(a->h, 0, p)) return 2;
    void *pg = (void *)(((ULONG_PTR)p - 8) & ~(ULONG_PTR)0xFFF);
    DWORD was = 0;
    if (!VirtualProtect(pg, 4096, a->prot, &was)) return 3;
    a->prot_page = pg;
    /* Thread exits here -> xtc_thread_end -> xtc_flush / xtb_give under heaps_lock! */
    return 0;
}

static volatile LONG g_contend_here, g_contend_done;
static HANDLE g_contend_go, g_contend_next;
static DWORD WINAPI contend_worker(void *arg)
{
    HANDLE h = (HANDLE)arg;
    for (int r = 0; r < 9; r++) {
        InterlockedIncrement(&g_contend_here);
        WaitForSingleObject(g_contend_go, INFINITE);
        void *p = HeapAlloc(h, 0, 20000);
        if (p) HeapFree(h, 0, p);
        InterlockedIncrement(&g_contend_done);
        WaitForSingleObject(g_contend_next, INFINITE);
    }
    return 0;
}

static void contend_heap_lock(HANDLE h)
{
    enum { NTH = 8 };
    HANDLE th[NTH];
    g_contend_here = 0; g_contend_done = 0;
    g_contend_go = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_contend_next = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < NTH; i++)
        th[i] = CreateThread(NULL, 64 * 1024, contend_worker, h, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    for (int r = 0; r < 9; r++) {
        while (g_contend_here < NTH) SwitchToThread();
        ResetEvent(g_contend_next);
        g_contend_done = 0;
        HeapLock(h);
        SetEvent(g_contend_go);
        Sleep(2);
        HeapUnlock(h);
        while (g_contend_done < NTH) SwitchToThread();
        ResetEvent(g_contend_go);
        g_contend_here = 0;
        SetEvent(g_contend_next);
    }
    for (int i = 0; i < NTH; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 4000); CloseHandle(th[i]); }
    }
    CloseHandle(g_contend_go);
    CloseHandle(g_contend_next);
}

static void test_tcache_and_xtb_protected(DWORD prot, const char *tag)
{
    HANDLE h = HeapCreate(0, 0, 0);
    CHECK(h != NULL, "%s: HeapCreate", tag);
    if (!h) return;
    /* Pad well past page 0 so both 512 B and 32 KiB chunks lie off page 0 (h->lock).
     * Switch this thread's xtc_p to `h` (alternating sizes so LFH auto-enable does not trigger). */
    void *pad = HeapAlloc(h, 0, 8192);
    CHECK(pad != NULL, "%s: pad", tag);
    for (int i = 0; i < 66; i++) {
        void *w = HeapAlloc(h, 0, (i & 1) ? 128 : 192);
        if (w) HeapFree(h, 0, w);
    }

    /* 5a: tcache pop on protected 512 B chunk (PAGE_READONLY skips via xh_revive_safe without AV;
     * PAGE_NOACCESS raises clean off-lock guest AV per TLSC-2, handled by VEH continue). */
    BYTE *s = (BYTE *)HeapAlloc(h, 0, 512);
    CHECK(s != NULL, "%s: alloc 512", tag);
    if (s) {
        CHECK(HeapFree(h, 0, s), "%s: free 512 into tcache", tag);
        void *pg = (void *)(((ULONG_PTR)s - 8) & ~(ULONG_PTR)0xFFF);
        DWORD was = 0;
        CHECK(VirtualProtect(pg, 4096, prot, &was), "%s: protect tcache 512", tag);
        g_faults = 0; g_fault_code = 0; g_fault_page = pg; g_veh_mode = (prot == PAGE_NOACCESS) ? 1 : 0;
        BYTE *s2 = (BYTE *)HeapAlloc(h, HEAP_ZERO_MEMORY, 512);
        g_veh_mode = 0; g_fault_page = NULL;
        if (prot == PAGE_READONLY) {
            CHECK(s2 != NULL && s2 != s && g_faults == 0, "%s: RO tcache pop skips without AV", tag);
            CHECK(VirtualProtect(pg, 4096, PAGE_READWRITE, &was), "%s: restore tcache 512", tag);
        } else {
            CHECK(s2 != NULL && g_faults == 1 && g_fault_code == EXCEPTION_ACCESS_VIOLATION, "%s: NA tcache pop clean off-lock AV (TLSC-2)", tag);
        }
        if (s2) { s2[0] = 0x77; CHECK(HeapFree(h, 0, s2), "%s: free s2", tag); }
    }

    /* 5b: worker thread exit with protected <2 KiB tcache chunk (Finding 1: xtc_empty/xh_give under heaps_lock) */
    struct tcache_exit_arg a = { h, prot, NULL, 0 };
    HANDLE t = CreateThread(NULL, 64 * 1024, tcache_exit_worker, &a, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(t != NULL, "%s: CreateThread tcache_exit", tag);
    if (t) {
        DWORD wr = WaitForSingleObject(t, 4000), ec = 99;
        GetExitCodeThread(t, &ec);
        CloseHandle(t);
        CHECK(wr == WAIT_OBJECT_0 && ec == 0, "%s: tcache_exit wr=%lu ec=%lu", tag, wr, ec);
        if (a.prot_page) { DWORD was = 0; VirtualProtect(a.prot_page, 4096, PAGE_READWRITE, &was); }
    }

    /* 5c: Contend h->lock to activate xtb (>=16 KiB thread cache), then test xtb_take, xtb_put, and xtb_give */
    contend_heap_lock(h);
    BYTE *b = (BYTE *)HeapAlloc(h, 0, 32768);
    CHECK(b != NULL, "%s: alloc 32k", tag);
    if (b) {
        CHECK(HeapFree(h, 0, b), "%s: free 32k into xtb", tag);
        void *pg = (void *)(((ULONG_PTR)b - 8) & ~(ULONG_PTR)0xFFF);
        DWORD was = 0;
        CHECK(VirtualProtect(pg, 4096, prot, &was), "%s: protect xtb 32k", tag);
        BYTE *b2 = (BYTE *)HeapAlloc(h, HEAP_ZERO_MEMORY, 32768);
        CHECK(b2 != NULL && b2 != b, "%s: xtb_take skips protected 32k", tag);
        if (b2) { b2[0] = 0x88; CHECK(HeapFree(h, 0, b2), "%s: free b2", tag); }
        CHECK(VirtualProtect(pg, 4096, PAGE_READWRITE, &was), "%s: restore xtb 32k", tag);
    }
    if (prot == PAGE_READONLY) {
        BYTE *b3 = (BYTE *)HeapAlloc(h, 0, 32768);
        CHECK(b3 != NULL, "%s: alloc 32k for xtb_put RO", tag);
        if (b3) {
            void *pg = (void *)(((ULONG_PTR)b3 - 8) & ~(ULONG_PTR)0xFFF);
            DWORD was = 0;
            CHECK(VirtualProtect(pg, 4096, PAGE_READONLY, &was), "%s: protect b3 RO", tag);
            g_faults = 0; g_fault_code = 0; g_fault_write = 99; g_fault_page = pg; g_veh_mode = 1;
            BOOL ok = HeapFree(h, 0, b3);
            g_veh_mode = 0; g_fault_page = NULL;
            CHECK(ok && g_faults == 1 && g_fault_code == EXCEPTION_ACCESS_VIOLATION && g_fault_write == 1,
                  "%s: xtb_put RO clean guest AV ok=%d faults=%ld code=0x%lx wr=%Iu", tag, ok, g_faults, g_fault_code, g_fault_write);
        }
    }
    struct tcache_exit_arg ab = { h, prot, NULL, 1 };
    HANDLE tb = CreateThread(NULL, 64 * 1024, tcache_exit_worker, &ab, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(tb != NULL, "%s: CreateThread xtb_exit", tag);
    if (tb) {
        DWORD wr = WaitForSingleObject(tb, 4000), ec = 99;
        GetExitCodeThread(tb, &ec);
        CloseHandle(tb);
        CHECK(wr == WAIT_OBJECT_0 && ec == 0, "%s: xtb_exit wr=%lu ec=%lu", tag, wr, ec);
        if (ab.prot_page) { DWORD was = 0; VirtualProtect(ab.prot_page, 4096, PAGE_READWRITE, &was); }
    }

    verify_heap_not_wedged(h, tag);
    if (pad) CHECK(HeapFree(h, 0, pad), "%s: free pad", tag);
    CHECK(HeapDestroy(h), "%s: HeapDestroy", tag);
}

/* 6. Finding 4 (xh_split_raw), Finding 5 (xh_grow_commit RO fence), Finding 6 (fixed heap bin-head detach) */
static void test_split_grow_and_fixed(DWORD prot, const char *tag)
{
    /* 6a: Finding 6 — fixed-size heap with protected bin head still allocates writable successor in same bin */
    HANDLE fx = HeapCreate(0, 65536, 65536);
    CHECK(fx != NULL, "%s: fixed HeapCreate", tag);
    if (fx) {
        void *pad = HeapAlloc(fx, 0, 4096);
        BYTE *a = (BYTE *)HeapAlloc(fx, 0, 8192);
        void *sep = HeapAlloc(fx, 0, 4096);
        BYTE *b = (BYTE *)HeapAlloc(fx, 0, 8192);
        void *sep2 = HeapAlloc(fx, 0, 4096);
        CHECK(pad && a && sep && b && sep2, "%s: fixed allocs", tag);
        if (a && b) {
            CHECK(HeapFree(fx, 0, a), "%s: fixed free a", tag);
            CHECK(HeapFree(fx, 0, b), "%s: fixed free b (bin head -> a)", tag);
            void *p_b = (void *)(((ULONG_PTR)b - 8) & ~(ULONG_PTR)0xFFF);
            DWORD was = 0;
            CHECK(VirtualProtect(p_b, 4096, prot, &was), "%s: fixed protect bin head b", tag);
            BYTE *c = (BYTE *)HeapAlloc(fx, HEAP_ZERO_MEMORY, 8192);
            CHECK(c != NULL && c != b, "%s: fixed HeapAlloc reuses writable successor (not OOM)", tag);
            if (c) { c[0] = 0xAA; CHECK(HeapFree(fx, 0, c), "%s: fixed free c", tag); }
            CHECK(VirtualProtect(p_b, 4096, PAGE_READWRITE, &was), "%s: fixed restore b", tag);
        }
        if (sep2) HeapFree(fx, 0, sep2);
        if (sep) HeapFree(fx, 0, sep);
        if (pad) HeapFree(fx, 0, pad);
        CHECK(HeapValidate(fx, 0, NULL), "%s: fixed HeapValidate", tag);
        CHECK(HeapDestroy(fx), "%s: fixed HeapDestroy", tag);
    }

    /* 6b: Finding 4 — xh_split_raw shrinking a chunk right before a protected free chunk */
    HANDLE h = HeapCreate(0, 0, 0);
    CHECK(h != NULL, "%s: split HeapCreate", tag);
    if (h) {
        void *pad = HeapAlloc(h, 0, 4096);
        BYTE *s1 = (BYTE *)HeapAlloc(h, 0, 32768);
        BYTE *s2 = (BYTE *)HeapAlloc(h, 0, 8192);
        void *guard = HeapAlloc(h, 0, 4096);
        CHECK(pad && s1 && s2 && guard, "%s: split allocs", tag);
        if (s1 && s2) {
            CHECK(HeapFree(h, 0, s2), "%s: split free s2", tag);
            void *p_s2 = (void *)(((ULONG_PTR)s2 - 8) & ~(ULONG_PTR)0xFFF);
            DWORD was = 0;
            CHECK(VirtualProtect(p_s2, 4096, prot, &was), "%s: split protect s2", tag);
            void *r = HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, s1, 16384);
            (void)r;
            CHECK(VirtualProtect(p_s2, 4096, PAGE_READWRITE, &was), "%s: split restore s2", tag);
            CHECK(HeapFree(h, 0, s1), "%s: split free s1", tag);
        }
        if (guard) HeapFree(h, 0, guard);
        if (pad) HeapFree(h, 0, pad);
        CHECK(HeapValidate(h, 0, NULL), "%s: split HeapValidate", tag);
        CHECK(HeapDestroy(h), "%s: split HeapDestroy", tag);
    }

    /* 6c: Finding 5 — xh_grow_commit when old_fence page is protected */
    HANDLE gh = HeapCreate(0, 8192, 0);
    CHECK(gh != NULL, "%s: grow HeapCreate", tag);
    if (gh) {
        void *pad = HeapAlloc(gh, 0, 4096);
        /* Protect the page at gh + 4096 (last committed page of initial 8 KiB seg0 containing old_fence). */
        void *fence_pg = (BYTE *)gh + 4096;
        DWORD was = 0;
        CHECK(VirtualProtect(fence_pg, 4096, prot, &was), "%s: grow protect fence page", tag);
        BYTE *big = (BYTE *)HeapAlloc(gh, HEAP_ZERO_MEMORY, 20000);
        CHECK(big != NULL, "%s: grow alloc succeeds despite protected seg0 fence", tag);
        if (big) { big[0] = 0x12; CHECK(HeapFree(gh, 0, big), "%s: grow free big", tag); }
        CHECK(VirtualProtect(fence_pg, 4096, PAGE_READWRITE, &was), "%s: grow restore fence page", tag);
        if (pad) HeapFree(gh, 0, pad);
        CHECK(HeapValidate(gh, 0, NULL), "%s: grow HeapValidate", tag);
        CHECK(HeapDestroy(gh), "%s: grow HeapDestroy", tag);
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    void *vh = AddVectoredExceptionHandler(1, prot_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    HANDLE priv = HeapCreate(0, 0, 0);
    HANDLE ph = GetProcessHeap();
    /* Keep page 0 of priv and ph (xheap header / h->lock, separate ticket HEAP-PROT-3) distinct from test chunks. */
    void *priv_pad = HeapAlloc(priv, 0, 4096);
    void *ph_pad = HeapAlloc(ph, 0, 24576);
    CHECK(priv_pad != NULL && ph_pad != NULL, "page-0 pads");
    SIZE_T vblk_sz = sizeof(void *) == 8 ? (2u << 20) : (1u << 20);

    test_own_page_free(priv, 8192, "priv-8k");
    test_own_page_free(ph, 24576, "proc-24k");
    test_own_page_free(ph, vblk_sz, "proc-vblk");

    test_own_page_realloc(priv, 8192, "priv-8k");
    test_own_page_realloc(ph, 24576, "proc-24k");
    test_own_page_realloc(ph, vblk_sz, "proc-vblk");

    test_vblk_fence_protected(ph, PAGE_READONLY, "vblk-fence-RO");
    test_vblk_fence_protected(ph, PAGE_NOACCESS, "vblk-fence-NA");

    test_neighbor_and_bin_protected(PAGE_READONLY, "nbr-RO");
    test_neighbor_and_bin_protected(PAGE_NOACCESS, "nbr-NA");

    test_tcache_and_xtb_protected(PAGE_READONLY, "tc-RO");
    test_tcache_and_xtb_protected(PAGE_NOACCESS, "tc-NA");

    test_split_grow_and_fixed(PAGE_READONLY, "sgf-RO");
    test_split_grow_and_fixed(PAGE_NOACCESS, "sgf-NA");

    CHECK(HeapFree(priv, 0, priv_pad), "free priv_pad");
    CHECK(HeapFree(ph, 0, ph_pad), "free ph_pad");
    CHECK(HeapValidate(priv, 0, NULL), "priv HeapValidate");
    CHECK(HeapDestroy(priv), "priv HeapDestroy");
    CHECK(HeapValidate(ph, 0, NULL), "proc HeapValidate");

    RemoveVectoredExceptionHandler(vh);
    if (g_fail) { printf("TEST_P2_HEAP_PROT_1440 FAILED (%d)\n", g_fail); return 1; }
    printf("TEST_P2_HEAP_PROT_1440 OK\n");
    return 0;
}
