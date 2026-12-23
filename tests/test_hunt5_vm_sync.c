/* Wave 1422 (Hunt-5) regression tests:
 *  1. vm_free AVL stress: fragmented bottom-up & MEM_TOP_DOWN VirtualAlloc/VirtualFree, middle splits,
 *     neighbor coalescing, MEM_WRITE_WATCH flag preservation across splits/protects/decommits,
 *     GetWriteWatch/ResetWriteWatch TEB.LastStatusValue.
 *  2. GetCurrentProcessorNumberEx on PAGE_GUARD raises STATUS_GUARD_PAGE_VIOLATION (and NULL raises
 *     STATUS_ACCESS_VIOLATION); DuplicateHandle invalid sp/src/tp does NOT lift PAGE_GUARD on dst,
 *     and PAGE_GUARD on valid dup sets STATUS_GUARD_PAGE_VIOLATION in TEB.LastStatusValue.
 *  3. WaitForDebugEvent(ev_on_guard_page, 0) times out with ERROR_SEM_TIMEOUT WITHOUT lifting PAGE_GUARD,
 *     plus DebugActiveProcess / CheckRemoteDebuggerPresent TEB.LastStatusValue.
 *  4. IsProcessorFeaturePresent(63) reads live KUSER_SHARED_DATA.ProcessorFeatures[63] and rejects 64.
 *  5. GetCurrentThreadStackLimits correctness on main & worker threads.
 *  6. Multi-threaded GlobalAddAtom/FindAtom/DeleteAtom & local AddAtom/FindAtom/DeleteAtom.
 *  7. AWE AllocateUserPhysicalPages / MapUserPhysicalPages / FreeUserPhysicalPages (off-lock zeroing + realloc).
 *  8. Concurrent CiDirCache & dosdev_cache path translation + ETW EventEnabled + CursorIcon + APC timer rundown.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <evntprov.h>
#include <evntrace.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
static int g_checks;

#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

typedef LONG (WINAPI *RtlGetLastNtStatus_t)(void);
typedef LONG (WINAPI *NtFreeVirtualMemory_t)(HANDLE, PVOID *, PSIZE_T, ULONG);
static RtlGetLastNtStatus_t pRtlGetLastNtStatus;
static NtFreeVirtualMemory_t pNtFreeVirtualMemory;

static LONG last_ntstatus(void)
{
    return pRtlGetLastNtStatus ? pRtlGetLastNtStatus() : 0;
}

static BOOL page_has_guard(void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    if (!VirtualQuery(p, &mbi, sizeof mbi)) return FALSE;
    return (mbi.Protect & PAGE_GUARD) != 0;
}

/* ================================================================== 1. vm_free AVL + WriteWatch */
static void test_vm_free_avl_and_writewatch(void)
{
    /* Fragmented bottom-up + MEM_TOP_DOWN + coalescing stress */
    enum { N = 128 };
    void *ptrs[N];
    SIZE_T sizes[N];
    memset(ptrs, 0, sizeof ptrs);

    for (int i = 0; i < N; i++) {
        sizes[i] = (SIZE_T)(1 + (i % 4)) * 65536u;
        DWORD fl = MEM_RESERVE | MEM_COMMIT | ((i & 7) == 0 ? MEM_TOP_DOWN : 0);
        ptrs[i] = VirtualAlloc(NULL, sizes[i], fl, PAGE_READWRITE);
        CHECK(ptrs[i] != NULL, "alloc[%d] size=%zu failed err=%lu", i, (size_t)sizes[i], GetLastError());
        if (ptrs[i]) {
            ((volatile uint32_t *)ptrs[i])[0] = (uint32_t)(0xA0000000u + (uint32_t)i);
        }
    }
    /* Free odd indices to heavily fragment vm_free */
    for (int i = 1; i < N; i += 2) {
        if (ptrs[i]) {
            CHECK(VirtualFree(ptrs[i], 0, MEM_RELEASE), "free odd[%d]", i);
            ptrs[i] = NULL;
        }
    }
    /* Allocate larger spans (512 KiB) that must skip smaller holes, both bottom-up and top-down */
    void *big[16];
    for (int i = 0; i < 16; i++) {
        DWORD fl = MEM_RESERVE | MEM_COMMIT | ((i & 1) ? MEM_TOP_DOWN : 0);
        big[i] = VirtualAlloc(NULL, 512u * 1024u, fl, PAGE_READWRITE);
        CHECK(big[i] != NULL, "big[%d] failed err=%lu", i, GetLastError());
        if (big[i]) ((volatile uint32_t *)big[i])[0] = 0x55AA0000u + (uint32_t)i;
    }
    /* Verify top-down descending order for consecutive top-down allocations of equal size */
    void *td1 = VirtualAlloc(NULL, 128u * 1024u, MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN, PAGE_READWRITE);
    void *td2 = VirtualAlloc(NULL, 128u * 1024u, MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN, PAGE_READWRITE);
    CHECK(td1 && td2 && (uintptr_t)td2 < (uintptr_t)td1, "MEM_TOP_DOWN order td1=%p td2=%p", td1, td2);
    if (td1) VirtualFree(td1, 0, MEM_RELEASE);
    if (td2) VirtualFree(td2, 0, MEM_RELEASE);

    /* Free remaining blocks in interleaved order to exercise prev-only, next-only, and both-neighbor coalescing */
    for (int i = 0; i < N; i += 4) {
        if (ptrs[i]) { CHECK(VirtualFree(ptrs[i], 0, MEM_RELEASE), "free[%d]", i); ptrs[i] = NULL; }
    }
    for (int i = 2; i < N; i += 4) {
        if (ptrs[i]) { CHECK(VirtualFree(ptrs[i], 0, MEM_RELEASE), "free[%d]", i); ptrs[i] = NULL; }
    }
    for (int i = 0; i < 16; i++) {
        if (big[i]) { CHECK(VirtualFree(big[i], 0, MEM_RELEASE), "free big[%d]", i); big[i] = NULL; }
    }
    /* Middle-split test: allocate 3 * 64 KiB, partially release middle 64 KiB via NtFreeVirtualMemory */
    if (pNtFreeVirtualMemory) {
        uint8_t *blk = (uint8_t *)VirtualAlloc(NULL, 3u * 65536u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(blk != NULL, "split alloc");
        if (blk) {
            blk[0] = 0x11;
            blk[2u * 65536u] = 0x22;
            PVOID mid = blk + 65536u;
            SIZE_T msz = 65536u;
            LONG st = pNtFreeVirtualMemory(GetCurrentProcess(), &mid, &msz, MEM_RELEASE);
            CHECK(st == 0, "middle partial release st=%#lx", (unsigned long)st);
            /* Re-allocate inside the released middle hole */
            void *re = VirtualAlloc(blk + 65536u, 65536u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(re == blk + 65536u, "re-alloc middle hole got=%p want=%p", re, blk + 65536u);
            CHECK(blk[0] == 0x11 && blk[2u * 65536u] == 0x22, "head/tail preserved across split");
            if (re) VirtualFree(re, 0, MEM_RELEASE);
            CHECK(VirtualFree(blk, 0, MEM_RELEASE), "free split head");
            CHECK(VirtualFree(blk + 2u * 65536u, 0, MEM_RELEASE), "free split tail");
        }
    }

    /* MEM_WRITE_WATCH + region flag preservation + GetWriteWatch/ResetWriteWatch LastStatusValue */
    void *non_ww = VirtualAlloc(NULL, 65536u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(non_ww != NULL, "non_ww alloc");
    if (non_ww) {
        void *addrs[8];
        ULONG_PTR cnt = 8;
        ULONG gran = 0;
        UINT rc = GetWriteWatch(0, non_ww, 65536u, addrs, &cnt, &gran);
        CHECK(rc == ~0u && GetLastError() == ERROR_INVALID_PARAMETER &&
              (DWORD)last_ntstatus() == 0xC000000Du,
              "GetWriteWatch(non-ww) rc=%u err=%lu nt=%#lx", rc, GetLastError(), (unsigned long)last_ntstatus());

        rc = ResetWriteWatch(non_ww, 65536u);
        CHECK(rc == ~0u && GetLastError() == ERROR_INVALID_PARAMETER &&
              (DWORD)last_ntstatus() == 0xC000000Du,
              "ResetWriteWatch(non-ww) rc=%u err=%lu nt=%#lx", rc, GetLastError(), (unsigned long)last_ntstatus());

        rc = GetWriteWatch(0, non_ww, 65536u, addrs, NULL, &gran);
        CHECK(rc == ~0u && GetLastError() == ERROR_NOACCESS &&
              (DWORD)last_ntstatus() == 0xC0000005u,
              "GetWriteWatch(NULL count) rc=%u err=%lu nt=%#lx", rc, GetLastError(), (unsigned long)last_ntstatus());
    }

    uint8_t *ww = (uint8_t *)VirtualAlloc(NULL, 3u * 65536u, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (ww) {
        /* While a write-watch region is active, non-watched VirtualProtect/VirtualFree still work cleanly */
        if (non_ww) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(non_ww, 4096u, PAGE_READONLY, &oldp), "non_ww VirtualProtect while ww active");
            CHECK(VirtualProtect(non_ww, 4096u, PAGE_READWRITE, &oldp), "non_ww VirtualProtect restore");
        }
        /* Write page 0 and page 32 (in the 3rd 64K block), then split with VirtualProtect on page 0..1 */
        ww[0] = 0x42;
        ww[2u * 65536u] = 0x43;
        DWORD oldp = 0;
        CHECK(VirtualProtect(ww, 4096u, PAGE_READONLY, &oldp), "ww VirtualProtect RO");
        CHECK(VirtualProtect(ww, 4096u, PAGE_READWRITE, &oldp), "ww VirtualProtect RW");

        void *addrs[16];
        ULONG_PTR cnt = 16;
        ULONG gran = 0;
        UINT rc = GetWriteWatch(WRITE_WATCH_FLAG_RESET, ww, 3u * 65536u, addrs, &cnt, &gran);
        CHECK(rc == 0 && gran == 4096u && cnt == 2 &&
              addrs[0] == ww && addrs[1] == ww + 2u * 65536u,
              "ww GetWriteWatch after protect split rc=%u cnt=%lu", rc, (unsigned long)cnt);

        /* After RESET, 0 pages dirty */
        cnt = 16;
        rc = GetWriteWatch(0, ww, 3u * 65536u, addrs, &cnt, &gran);
        CHECK(rc == 0 && cnt == 0, "ww GetWriteWatch after reset cnt=%lu", (unsigned long)cnt);

        /* Decommit + re-commit page 0, then write it -> flag preserved, rearm worked */
        CHECK(VirtualFree(ww, 4096u, MEM_DECOMMIT), "ww decommit");
        CHECK(VirtualAlloc(ww, 4096u, MEM_COMMIT, PAGE_READWRITE) == ww, "ww recommit");
        ww[0] = 0x77;
        cnt = 16;
        rc = GetWriteWatch(WRITE_WATCH_FLAG_RESET, ww, 4096u, addrs, &cnt, &gran);
        CHECK(rc == 0 && cnt == 1 && addrs[0] == ww, "ww after decommit+recommit cnt=%lu", (unsigned long)cnt);

        /* Partial release of middle 64K preserves write-watch flag on tail */
        if (pNtFreeVirtualMemory) {
            PVOID mid = ww + 65536u;
            SIZE_T msz = 65536u;
            LONG st = pNtFreeVirtualMemory(GetCurrentProcess(), &mid, &msz, MEM_RELEASE);
            CHECK(st == 0, "ww middle partial release st=%#lx", (unsigned long)st);
            ww[2u * 65536u] = 0x99;
            CHECK(VirtualProtect(ww + 2u * 65536u, 4096u, PAGE_READONLY, &oldp), "ww tail protect");
            cnt = 16;
            rc = GetWriteWatch(WRITE_WATCH_FLAG_RESET, ww + 2u * 65536u, 65536u, addrs, &cnt, &gran);
            CHECK(rc == 0 && cnt == 1 && addrs[0] == ww + 2u * 65536u,
                  "ww tail after partial release rc=%u cnt=%lu", rc, (unsigned long)cnt);
            CHECK(VirtualFree(ww, 0, MEM_RELEASE), "ww free head");
            CHECK(VirtualFree(ww + 2u * 65536u, 0, MEM_RELEASE), "ww free tail");
        } else {
            CHECK(VirtualFree(ww, 0, MEM_RELEASE), "ww free");
        }
    } else {
        CHECK(GetLastError() == ERROR_NOT_SUPPORTED, "MEM_WRITE_WATCH unexpected err=%lu", GetLastError());
    }
    if (non_ww) VirtualFree(non_ww, 0, MEM_RELEASE);
}

/* ================================================================== 2. GetCurrentProcessorNumberEx + DuplicateHandle */
static jmp_buf g_exc_jmp;
static volatile DWORD g_exc_code;
static volatile int g_exc_use_jmp;
static volatile DWORD g_exc_seq[4];
static volatile int g_exc_seq_n;

static LONG CALLBACK exc_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == STATUS_GUARD_PAGE_VIOLATION || code == STATUS_ACCESS_VIOLATION) {
        g_exc_code = code;
        if (g_exc_seq_n < 4) g_exc_seq[g_exc_seq_n++] = code;
        if (g_exc_use_jmp == 2 && code == STATUS_GUARD_PAGE_VIOLATION) return EXCEPTION_CONTINUE_EXECUTION;
        if (g_exc_use_jmp) longjmp(g_exc_jmp, 1);
        if (code == STATUS_GUARD_PAGE_VIOLATION) return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_proc_number_and_duphandle(void)
{
    void *veh = AddVectoredExceptionHandler(1, exc_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    /* GetCurrentProcessorNumberEx on PAGE_GUARD raises STATUS_GUARD_PAGE_VIOLATION */
    PROCESSOR_NUMBER *gp = (PROCESSOR_NUMBER *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(gp != NULL, "guard page alloc");
    if (gp) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "arm PAGE_GUARD");
        g_exc_code = 0;
        g_exc_use_jmp = 0;
        GetCurrentProcessorNumberEx(gp);
        /* x86 drops the system call's status: no exception in any of the three cases (own-tests, x86: this check, the
         * NULL one and the straddling one all saw 0; q1440.procnum.GetCurrentProcessorNumberEx.null) */
        CHECK(g_exc_code == (sizeof(void *) == 8 ? STATUS_GUARD_PAGE_VIOLATION : 0), "GetCurrentProcessorNumberEx(guard) exc=%#lx", (unsigned long)g_exc_code);
        CHECK(gp->Group == 0 && gp->Reserved == 0, "GetCurrentProcessorNumberEx wrote Group=%u Reserved=%u", gp->Group, gp->Reserved);

        /* GetCurrentProcessorNumberEx(NULL) raises STATUS_ACCESS_VIOLATION (x64) */
        g_exc_code = 0;
        g_exc_use_jmp = 1;
        if (!setjmp(g_exc_jmp)) {
            GetCurrentProcessorNumberEx(NULL);
        }
        g_exc_use_jmp = 0;
        CHECK(g_exc_code == (sizeof(void *) == 8 ? STATUS_ACCESS_VIOLATION : 0), "GetCurrentProcessorNumberEx(NULL) exc=%#lx", (unsigned long)g_exc_code);

        /* Straddling PAGE_GUARD + PAGE_NOACCESS at base+0xFFE: delivers GUARD then AV without fatal host fault */
        uint8_t *strad = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(strad != NULL, "straddle 2-page alloc");
        if (strad) {
            CHECK(VirtualProtect(strad, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "strad guard p0");
            CHECK(VirtualProtect(strad + 4096, 4096, PAGE_NOACCESS, &oldp), "strad noaccess p1");
            g_exc_code = 0;
            g_exc_seq_n = 0;
            g_exc_use_jmp = 2;
            if (!setjmp(g_exc_jmp)) {
                GetCurrentProcessorNumberEx((PROCESSOR_NUMBER *)(strad + 0xFFE));
            }
            g_exc_use_jmp = 0;
            CHECK(sizeof(void *) == 4 ? g_exc_seq_n == 0 :
                  g_exc_seq_n == 2 &&
                  g_exc_seq[0] == STATUS_GUARD_PAGE_VIOLATION &&
                  g_exc_seq[1] == STATUS_ACCESS_VIOLATION,
                  "straddle exc seq n=%d [0]=%#lx [1]=%#lx", g_exc_seq_n, (unsigned long)g_exc_seq[0], (unsigned long)g_exc_seq[1]);
            VirtualFree(strad, 0, MEM_RELEASE);
        }

        /* DuplicateHandle: restricted sp/tp (no PROCESS_DUP_HANDLE) precedence & PAGE_GUARD preservation */
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL, "CreateEventW");
        HANDLE restricted = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
        CHECK(restricted != NULL, "OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)");
        if (restricted) {
            CHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "rearm PAGE_GUARD for restricted");
            HANDLE sentinel = (HANDLE)(uintptr_t)0x1234u;
            /* Restricted sp + invalid src + PAGE_GUARD dst -> ERROR_ACCESS_DENIED, guard intact */
            BOOL rok = DuplicateHandle(restricted, (HANDLE)(uintptr_t)0xDEADBEEFu, GetCurrentProcess(),
                                       (HANDLE *)gp, 0, FALSE, DUPLICATE_SAME_ACCESS);
            CHECK(!rok && GetLastError() == ERROR_ACCESS_DENIED && (DWORD)last_ntstatus() == 0xC0000022u,
                  "Dup(restricted sp, bad src) ok=%d err=%lu nt=%#lx", rok, GetLastError(), (unsigned long)last_ntstatus());
            CHECK(page_has_guard(gp), "Dup(restricted sp, bad src) lifted PAGE_GUARD!");

            /* Restricted sp + NULL tp + DUPLICATE_CLOSE_SOURCE + PAGE_GUARD dst -> ERROR_ACCESS_DENIED, guard intact, ev NOT closed */
            rok = DuplicateHandle(restricted, ev, NULL, (HANDLE *)gp, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
            CHECK(!rok && GetLastError() == ERROR_ACCESS_DENIED && (DWORD)last_ntstatus() == 0xC0000022u,
                  "Dup(restricted sp, NULL tp, CLOSE_SOURCE) ok=%d err=%lu nt=%#lx", rok, GetLastError(), (unsigned long)last_ntstatus());
            CHECK(page_has_guard(gp), "Dup(restricted sp, NULL tp, CLOSE_SOURCE) lifted PAGE_GUARD!");
            CHECK(SetEvent(ev), "ev must stay open when restricted sp denied DUPLICATE_CLOSE_SOURCE");

            /* Restricted tp + invalid src + normal dst -> ERROR_ACCESS_DENIED and dst NOT zeroed */
            rok = DuplicateHandle(GetCurrentProcess(), (HANDLE)(uintptr_t)0xDEADBEEFu, restricted,
                                  &sentinel, 0, FALSE, DUPLICATE_SAME_ACCESS);
            CHECK(!rok && GetLastError() == ERROR_ACCESS_DENIED && (DWORD)last_ntstatus() == 0xC0000022u &&
                  sentinel == (HANDLE)(uintptr_t)0x1234u,
                  "Dup(restricted tp, bad src) ok=%d err=%lu nt=%#lx dst=%p", rok, GetLastError(), (unsigned long)last_ntstatus(), sentinel);

            /* Restricted tp + invalid src + PAGE_GUARD dst -> ERROR_ACCESS_DENIED, guard intact */
            rok = DuplicateHandle(GetCurrentProcess(), (HANDLE)(uintptr_t)0xDEADBEEFu, restricted,
                                  (HANDLE *)gp, 0, FALSE, DUPLICATE_SAME_ACCESS);
            CHECK(!rok && GetLastError() == ERROR_ACCESS_DENIED && (DWORD)last_ntstatus() == 0xC0000022u,
                  "Dup(restricted tp, guard dst) ok=%d err=%lu nt=%#lx", rok, GetLastError(), (unsigned long)last_ntstatus());
            CHECK(page_has_guard(gp), "Dup(restricted tp, guard dst) lifted PAGE_GUARD!");

            /* Restricted tp + DUPLICATE_CLOSE_SOURCE on temp event -> ERROR_ACCESS_DENIED, guard intact, temp closed */
            HANDLE ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
            CHECK(ev2 != NULL, "CreateEventW ev2");
            if (ev2) {
                rok = DuplicateHandle(GetCurrentProcess(), ev2, restricted, (HANDLE *)gp, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
                CHECK(!rok && GetLastError() == ERROR_ACCESS_DENIED && (DWORD)last_ntstatus() == 0xC0000022u,
                      "Dup(restricted tp, CLOSE_SOURCE) ok=%d err=%lu nt=%#lx", rok, GetLastError(), (unsigned long)last_ntstatus());
                CHECK(page_has_guard(gp), "Dup(restricted tp, CLOSE_SOURCE) lifted PAGE_GUARD!");
                CHECK(!CloseHandle(ev2) && GetLastError() == ERROR_INVALID_HANDLE, "ev2 closed by DUPLICATE_CLOSE_SOURCE");
            }
            CloseHandle(restricted);
        }

        /* DuplicateHandle: invalid src/sp/tp MUST NOT lift PAGE_GUARD on dst */

        CHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "rearm PAGE_GUARD");
        BOOL ok = DuplicateHandle(GetCurrentProcess(), (HANDLE)(uintptr_t)0xDEADBEEFu, GetCurrentProcess(),
                                  (HANDLE *)gp, 0, FALSE, DUPLICATE_SAME_ACCESS);
        CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE && (DWORD)last_ntstatus() == 0xC0000008u,
              "Dup(bad src) ok=%d err=%lu nt=%#lx", ok, GetLastError(), (unsigned long)last_ntstatus());
        CHECK(page_has_guard(gp), "Dup(bad src) lifted PAGE_GUARD!");

        ok = DuplicateHandle((HANDLE)(uintptr_t)0xBAD0u, ev, GetCurrentProcess(),
                             (HANDLE *)gp, 0, FALSE, DUPLICATE_SAME_ACCESS);
        CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE && (DWORD)last_ntstatus() == 0xC0000008u,
              "Dup(bad sp) ok=%d err=%lu nt=%#lx", ok, GetLastError(), (unsigned long)last_ntstatus());
        CHECK(page_has_guard(gp), "Dup(bad sp) lifted PAGE_GUARD!");

        ok = DuplicateHandle(GetCurrentProcess(), ev, (HANDLE)(uintptr_t)0xBAD1u,
                             (HANDLE *)gp, 0, FALSE, DUPLICATE_SAME_ACCESS);
        CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE && (DWORD)last_ntstatus() == 0xC0000008u,
              "Dup(bad tp) ok=%d err=%lu nt=%#lx", ok, GetLastError(), (unsigned long)last_ntstatus());
        CHECK(page_has_guard(gp), "Dup(bad tp) lifted PAGE_GUARD!");

        /* DuplicateHandle: valid handles + PAGE_GUARD dst sets STATUS_GUARD_PAGE_VIOLATION in LastStatusValue */
        ok = DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(),
                             (HANDLE *)gp, 0, FALSE, DUPLICATE_SAME_ACCESS);
        CHECK(!ok && (DWORD)last_ntstatus() == (DWORD)STATUS_GUARD_PAGE_VIOLATION,
              "Dup(valid, guard dst) ok=%d err=%lu nt=%#lx", ok, GetLastError(), (unsigned long)last_ntstatus());
        CHECK(!page_has_guard(gp), "Dup(valid, guard dst) should have lifted PAGE_GUARD");

        /* Valid handles + unmapped dst sets STATUS_ACCESS_VIOLATION */
        ok = DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(),
                             (HANDLE *)(uintptr_t)0x1000u, 0, FALSE, DUPLICATE_SAME_ACCESS);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS && (DWORD)last_ntstatus() == 0xC0000005u,
              "Dup(valid, bad dst) ok=%d err=%lu nt=%#lx", ok, GetLastError(), (unsigned long)last_ntstatus());

        CloseHandle(ev);
        VirtualFree(gp, 0, MEM_RELEASE);
    }
    if (veh) RemoveVectoredExceptionHandler(veh);
}

/* ================================================================== 3. DebugAPI guard + LastStatusValue */
static void test_debugapi_guard_and_ntstatus(void)
{
    BOOL dbg = TRUE;
    BOOL ok = CheckRemoteDebuggerPresent((HANDLE)(uintptr_t)0xBAD0u, &dbg);
    CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE && (DWORD)last_ntstatus() == 0xC0000008u,
          "CheckRemoteDebuggerPresent(bad) ok=%d err=%lu nt=%#lx", ok, GetLastError(), (unsigned long)last_ntstatus());

    /* DebugActiveProcess(self) fails with ACCESS_DENIED and creates the thread's empty debug object */
    ok = DebugActiveProcess(GetCurrentProcessId());
    CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED && (DWORD)last_ntstatus() == 0xC0000022u,
          "DebugActiveProcess(self) ok=%d err=%lu nt=%#lx", ok, GetLastError(), (unsigned long)last_ntstatus());

    DEBUG_EVENT *evp = (DEBUG_EVENT *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(evp != NULL, "dbg guard page alloc");
    if (evp) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(evp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "dbg arm PAGE_GUARD");
        ok = WaitForDebugEvent(evp, 0);
        CHECK(!ok && GetLastError() == ERROR_SEM_TIMEOUT && (DWORD)last_ntstatus() == 0x00000102u,
              "WaitForDebugEvent(guard, 0) ok=%d err=%lu nt=%#lx", ok, GetLastError(), (unsigned long)last_ntstatus());
        CHECK(page_has_guard(evp), "WaitForDebugEvent(guard, 0) lifted PAGE_GUARD on timeout!");
        VirtualFree(evp, 0, MEM_RELEASE);
    }
}

/* ================================================================== 4. IsProcessorFeaturePresent(63/64) */
static void test_processor_features(void)
{
    const volatile uint8_t *kuser_pf = (const volatile uint8_t *)(uintptr_t)0x7FFE0274u;
    for (DWORD f = 0; f < 64; f++) {
        BOOL got = IsProcessorFeaturePresent(f);
        uint8_t kval = kuser_pf[f];
        CHECK((got != 0) == (kval != 0) && (DWORD)got == (DWORD)kval,
              "IsProcessorFeaturePresent(%lu)=%d != KUSER[%lu]=%u",
              (unsigned long)f, got, (unsigned long)f, (unsigned)kval);
    }
    CHECK(IsProcessorFeaturePresent(64) == 0, "IsProcessorFeaturePresent(64) != 0");
    CHECK(IsProcessorFeaturePresent(65) == 0, "IsProcessorFeaturePresent(65) != 0");
}

/* ================================================================== 5. GetCurrentThreadStackLimits */
static DWORD WINAPI stack_limit_worker(LPVOID param)
{
    volatile int local = 0;
    ULONG_PTR lo = 0, hi = 0;
    GetCurrentThreadStackLimits(&lo, &hi);
    uintptr_t sp = (uintptr_t)&local;
    if (!lo || hi <= lo || sp < lo || sp >= hi) return 1;
    *(int *)param = 1;
    return 0;
}

static void test_stack_limits(void)
{
    volatile int local = 0;
    ULONG_PTR lo = 0, hi = 0;
    GetCurrentThreadStackLimits(&lo, &hi);
    uintptr_t sp = (uintptr_t)&local;
    CHECK(lo != 0 && hi > lo && sp >= lo && sp < hi,
          "main stack limits lo=%p hi=%p sp=%p", (void *)lo, (void *)hi, (void *)sp);

    int ok = 0;
    HANDLE th = CreateThread(NULL, 0, stack_limit_worker, &ok, 0, NULL);
    CHECK(th != NULL, "CreateThread stack_limit_worker");
    if (th) {
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "join stack_limit_worker");
        DWORD ec = 99;
        GetExitCodeThread(th, &ec);
        CHECK(ec == 0 && ok == 1, "worker stack limits ec=%lu ok=%d", (unsigned long)ec, ok);
        CloseHandle(th);
    }
}

/* ================================================================== 6. Multi-threaded Global + Local Atoms */
static volatile LONG g_atom_errs;

static DWORD WINAPI atom_worker(LPVOID arg)
{
    int tid = (int)(intptr_t)arg;
    WCHAR name[64];
    for (int i = 0; i < 120; i++) {
        wsprintfW(name, L"Hunt5Atom_T%d_%d", tid, i % 16);
        ATOM ga = GlobalAddAtomW(name);
        if (!ga) { InterlockedIncrement(&g_atom_errs); continue; }
        ATOM gf = GlobalFindAtomW(name);
        if (gf != ga) InterlockedIncrement(&g_atom_errs);
        WCHAR buf[64];
        UINT gl = GlobalGetAtomNameW(ga, buf, 64);
        if (!gl || lstrcmpiW(buf, name) != 0) InterlockedIncrement(&g_atom_errs);
        GlobalDeleteAtom(ga);

        ATOM la = AddAtomW(name);
        if (!la) { InterlockedIncrement(&g_atom_errs); continue; }
        ATOM lf = FindAtomW(name);
        if (lf != la) InterlockedIncrement(&g_atom_errs);
        DeleteAtom(la);
    }
    return 0;
}

static void test_atoms_mt(void)
{
    g_atom_errs = 0;
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, atom_worker, (LPVOID)(intptr_t)i, 0, NULL);
    CHECK(WaitForMultipleObjects(4, th, TRUE, 30000) == WAIT_OBJECT_0, "atom workers join");
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(g_atom_errs == 0, "atom mt errors=%ld", (long)g_atom_errs);
}

/* ================================================================== 7. AWE off-lock zeroing + realloc */
static volatile LONG g_awe_errs;

static DWORD WINAPI awe_worker(LPVOID arg)
{
    (void)arg;
    for (int iter = 0; iter < 16; iter++) {
        ULONG_PTR np = 8;
        ULONG_PTR pfns[8] = {};
        if (!AllocateUserPhysicalPages(GetCurrentProcess(), &np, pfns) || np != 8) {
            InterlockedIncrement(&g_awe_errs);
            return 1;
        }
        ULONG_PTR fp = np;
        if (!FreeUserPhysicalPages(GetCurrentProcess(), &fp, pfns) || fp != 8) {
            InterlockedIncrement(&g_awe_errs);
            return 2;
        }
    }
    return 0;
}

static void test_awe_free_realloc(void)
{
    void *win = VirtualAlloc(NULL, 16u * 4096u, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
    CHECK(win != NULL, "AWE VirtualAlloc(MEM_PHYSICAL) err=%lu", GetLastError());
    if (!win) return;

    ULONG_PTR np = 16;
    ULONG_PTR pfns[16] = {};
    CHECK(AllocateUserPhysicalPages(GetCurrentProcess(), &np, pfns) && np == 16,
          "AllocateUserPhysicalPages np=%lu err=%lu", (unsigned long)np, GetLastError());
    CHECK(MapUserPhysicalPages(win, 16, pfns), "MapUserPhysicalPages err=%lu", GetLastError());
    memset(win, 0xA5, 16u * 4096u);
    CHECK(MapUserPhysicalPages(win, 16, NULL), "MapUserPhysicalPages unmap err=%lu", GetLastError());

    ULONG_PTR fp = 16;
    CHECK(FreeUserPhysicalPages(GetCurrentProcess(), &fp, pfns) && fp == 16,
          "FreeUserPhysicalPages fp=%lu err=%lu", (unsigned long)fp, GetLastError());

    /* Reallocate and verify pages were zeroed off-lock */
    np = 16;
    memset(pfns, 0, sizeof pfns);
    CHECK(AllocateUserPhysicalPages(GetCurrentProcess(), &np, pfns) && np == 16,
          "Re-AllocateUserPhysicalPages np=%lu", (unsigned long)np);
    CHECK(MapUserPhysicalPages(win, 16, pfns), "Re-MapUserPhysicalPages");
    int dirty = 0;
    const uint8_t *b = (const uint8_t *)win;
    for (size_t i = 0; i < 16u * 4096u; i++) if (b[i] != 0) { dirty++; break; }
    CHECK(dirty == 0, "reallocated AWE pages not zeroed!");
    CHECK(MapUserPhysicalPages(win, 16, NULL), "unmap2");
    fp = 16;
    CHECK(FreeUserPhysicalPages(GetCurrentProcess(), &fp, pfns) && fp == 16, "free2");
    VirtualFree(win, 0, MEM_RELEASE);

    /* Concurrent AWE alloc/free across 2 threads */
    g_awe_errs = 0;
    HANDLE th[2] = { CreateThread(NULL, 0, awe_worker, NULL, 0, NULL),
                     CreateThread(NULL, 0, awe_worker, NULL, 0, NULL) };
    CHECK(WaitForMultipleObjects(2, th, TRUE, 30000) == WAIT_OBJECT_0, "awe workers join");
    CloseHandle(th[0]); CloseHandle(th[1]);
    CHECK(g_awe_errs == 0, "awe mt errors=%ld", (long)g_awe_errs);
}

/* ================================================================== 8. CiDirCache + dosdev_cache + ETW + CursorIcon + Timer */
static WCHAR g_ci_dir[MAX_PATH];
static volatile LONG g_ci_errs;

static DWORD WINAPI ci_path_worker(LPVOID arg)
{
    int tid = (int)(intptr_t)arg;
    WCHAR p[MAX_PATH];
    WCHAR final_p[MAX_PATH];
    for (int i = 0; i < 80; i++) {
        wsprintfW(p, L"%ls\\%ls", g_ci_dir, ((i + tid) & 1) ? L"mixedcasefile.txt" : L"MIXEDCASEFILE.TXT");
        DWORD attr = GetFileAttributesW(p);
        if (attr == INVALID_FILE_ATTRIBUTES) { InterlockedIncrement(&g_ci_errs); continue; }
        if ((i & 7) == 0) {
            HANDLE f = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            if (f == INVALID_HANDLE_VALUE) { InterlockedIncrement(&g_ci_errs); continue; }
            DWORD n = GetFinalPathNameByHandleW(f, final_p, MAX_PATH, FILE_NAME_NORMALIZED);
            CloseHandle(f);
            if (!n) InterlockedIncrement(&g_ci_errs);
        }
    }
    return 0;
}

static void CALLBACK dummy_timer_apc(LPVOID arg, DWORD lo, DWORD hi)
{
    (void)arg; (void)lo; (void)hi;
}

static DWORD WINAPI apc_timer_exit_worker(LPVOID arg)
{
    HANDLE tm = (HANDLE)arg;
    LARGE_INTEGER due;
    due.QuadPart = -600000000LL; /* 60s from now -> must be cancelled on thread exit rundown */
    SetWaitableTimer(tm, &due, 0, dummy_timer_apc, NULL, FALSE);
    return 0;
}

static void test_path_etw_icon_timer(void)
{
    /* CiDirCache / dosdev_cache concurrent lookup */
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(g_ci_dir, L"%ls\\hunt5_ci_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_ci_dir, NULL);
    WCHAR fpath[MAX_PATH];
    wsprintfW(fpath, L"%ls\\MixedCaseFile.txt", g_ci_dir);
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create MixedCaseFile.txt");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    Sleep(80); /* >50ms so CiDirCache caches the directory */

    g_ci_errs = 0;
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, ci_path_worker, (LPVOID)(intptr_t)i, 0, NULL);
    CHECK(WaitForMultipleObjects(4, th, TRUE, 30000) == WAIT_OBJECT_0, "ci path workers join");
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(g_ci_errs == 0, "ci path mt errors=%ld", (long)g_ci_errs);
    DeleteFileW(fpath);
    RemoveDirectoryW(g_ci_dir);

    /* ETW provider register/enable/EventProviderEnabled/unregister */
    static const GUID prov_guid = { 0x142255aa, 0x1234, 0x4567, { 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67 } };
    REGHANDLE rh = 0;
    ULONG er = EventRegister(&prov_guid, NULL, NULL, &rh);
    CHECK(er == ERROR_SUCCESS && rh != 0, "EventRegister er=%lu", (unsigned long)er);
    if (er == ERROR_SUCCESS) {
        CHECK(!EventProviderEnabled(rh, 4, 1), "ETW disabled before session");
        struct { EVENT_TRACE_PROPERTIES p; WCHAR name[64]; } props;
        memset(&props, 0, sizeof props);
        props.p.Wnode.BufferSize = sizeof props;
        props.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props.p.LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        TRACEHANDLE sh = 0;
        ULONG sr = StartTraceW(&sh, L"Hunt5EtwSess", &props.p);
        CHECK(sr == ERROR_SUCCESS && sh != 0, "StartTraceW sr=%lu", (unsigned long)sr);
        if (sr == ERROR_SUCCESS) {
            CHECK(EnableTraceEx2(sh, &prov_guid, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 4, 0xFF, 0, 0, NULL) == ERROR_SUCCESS,
                  "EnableTraceEx2");
            CHECK(EventProviderEnabled(rh, 4, 0x10), "ETW enabled match (seqlock fast path)");
            CHECK(!EventProviderEnabled(rh, 5, 0x10), "ETW level filtered out");
            CHECK(!EventProviderEnabled(rh, 4, 0x100), "ETW keyword filtered out");
            ControlTraceW(sh, NULL, &props.p, EVENT_TRACE_CONTROL_STOP);
            CHECK(!EventProviderEnabled(rh, 4, 0x10), "ETW disabled after stop");
        }
        CHECK(EventUnregister(rh) == ERROR_SUCCESS, "EventUnregister");
    }

    /* CursorIcon atomic refs + rwlock */
    BYTE and_m[32 * 4] = {};
    BYTE xor_m[32 * 4] = {};
    HICON ic = CreateIcon(NULL, 32, 32, 1, 1, and_m, xor_m);
    CHECK(ic != NULL, "CreateIcon");
    if (ic) {
        ICONINFO ii;
        CHECK(GetIconInfo(ic, &ii), "GetIconInfo");
        if (ii.hbmColor) DeleteObject(ii.hbmColor);
        if (ii.hbmMask) DeleteObject(ii.hbmMask);
        HICON ic2 = CopyIcon(ic);
        CHECK(ic2 != NULL, "CopyIcon");
        if (ic2) CHECK(DestroyIcon(ic2), "DestroyIcon copy");
        CHECK(DestroyIcon(ic), "DestroyIcon orig");
    }

    /* Timer rundown with APC timer on exiting worker thread */
    HANDLE tm = CreateWaitableTimerW(NULL, TRUE, NULL);
    CHECK(tm != NULL, "CreateWaitableTimerW");
    if (tm) {
        HANDLE wth = CreateThread(NULL, 0, apc_timer_exit_worker, tm, 0, NULL);
        CHECK(wth != NULL, "CreateThread apc_timer_exit_worker");
        if (wth) {
            CHECK(WaitForSingleObject(wth, 10000) == WAIT_OBJECT_0, "join apc_timer_exit_worker");
            CloseHandle(wth);
        }
        CloseHandle(tm);
    }
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pRtlGetLastNtStatus = (RtlGetLastNtStatus_t)GetProcAddress(nt, "RtlGetLastNtStatus");
    pNtFreeVirtualMemory = (NtFreeVirtualMemory_t)GetProcAddress(nt, "NtFreeVirtualMemory");

    test_vm_free_avl_and_writewatch();
    test_proc_number_and_duphandle();
    test_debugapi_guard_and_ntstatus();
    test_processor_features();
    test_stack_limits();
    test_atoms_mt();
    test_awe_free_realloc();
    test_path_etw_icon_timer();

    if (g_fails) {
        printf("TEST_HUNT5_VM_SYNC FAILED: %d/%d failed\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_HUNT5_VM_SYNC OK (%d checks)\n", g_checks);
    return 0;
}
