/*
 * Regression tests for Hunt-12 Wave 4C:
 *   - H12K-4:  LFH in-place HeapReAlloc / RtlReAllocateHeap / realloc / HEAP_REALLOC_IN_PLACE_ONLY
 *              must respect HeapLock (s->heap->owner) on both process and private LFH heaps, while
 *              keeping owner re-entrancy and HEAP_NO_SERIALIZE bypass working cleanly.
 *   - H12K-10: HeapSetInformation (HeapCompatibilityInformation / HeapOptimizeResources) must probe
 *              guest HeapInformation pointers and handle unaligned inputs safely.
 *   - H12K-14: nls_geo.cpp (GetGeoInfoW/A/Ex, GetUserDefaultGeoName, SetUserGeoName) must probe
 *              guest input/output pointers, reject (NULL, len>0) per Win11 10.0.26100, and keep
 *              Win11 GetGeoInfoA short-buffer partial-write parity.
 *   - H12K-15: redist_dotnet.cpp single-file bundle header LEB128 length must reject i386 32-bit
 *              wraparound, >32-bit values, and unterminated 5-byte LEB128 encodings.
 *   - H12K-19: rtl_tree.cpp RtlInsertElementGenericTableFull{,Avl} must reject invalid
 *              TABLE_SEARCH_RESULT (and TableEmptyTree on non-empty table), and
 *              RtlDeleteElementGenericTable{,Avl,AvlEx} must allow NULL FreeRoutine.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

/* ---- H12K-15 apphost bundle marker slot in .data (non-zero so it exists on disk) ---- */
static volatile unsigned char g_bundle_slot[48] = {
    'I','1','2','K','1','5','M','K',
    0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,
    0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55, 0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,
    0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55, 0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55
};

/* =========================================================================
 * H12K-4: LFH in-place realloc HeapLock serialization
 * ========================================================================= */
typedef void *(WINAPI *RtlReAllocateHeap_t)(HANDLE, ULONG, void *, SIZE_T);
typedef void *(__cdecl *crt_malloc_t)(size_t);
typedef void *(__cdecl *crt_realloc_t)(void *, size_t);
typedef void (__cdecl *crt_free_t)(void *);

typedef struct {
    HANDLE heap;
    void *ptr;
    SIZE_T new_size;
    DWORD flags;
    int mode; /* 0=HeapReAlloc, 1=RtlReAllocateHeap, 2=ucrtbase!realloc */
    RtlReAllocateHeap_t pRtlReAlloc;
    crt_realloc_t pCrtRealloc;
    HANDLE go_ev;
    HANDLE entered_ev;
    HANDLE done_ev;
    void *res;
    DWORD gle;
} realloc_job_t;

static DWORD WINAPI realloc_worker(void *arg)
{
    realloc_job_t *j = (realloc_job_t *)arg;
    SetEvent(j->entered_ev);
    WaitForSingleObject(j->go_ev, 5000);
    SetLastError(0);
    if (j->mode == 0)
        j->res = HeapReAlloc(j->heap, j->flags, j->ptr, j->new_size);
    else if (j->mode == 1)
        j->res = j->pRtlReAlloc(j->heap, j->flags, j->ptr, j->new_size);
    else
        j->res = j->pCrtRealloc(j->ptr, j->new_size);
    j->gle = GetLastError();
    SetEvent(j->done_ev);
    return 0;
}

static void run_blocked_realloc_case(const char *label, HANDLE h, void *p, SIZE_T init_sz, SIZE_T new_sz,
                                     DWORD flags, int mode, RtlReAllocateHeap_t pRtlReAlloc,
                                     crt_realloc_t pCrtRealloc, int free_while_locked, int expect_zeroed)
{
    realloc_job_t job;
    memset(&job, 0, sizeof job);
    job.heap = h;
    job.ptr = p;
    job.new_size = new_sz;
    job.flags = flags;
    job.mode = mode;
    job.pRtlReAlloc = pRtlReAlloc;
    job.pCrtRealloc = pCrtRealloc;
    job.go_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    job.entered_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    job.done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);

    HANDLE th = CreateThread(NULL, 0, realloc_worker, &job, 0, NULL);
    CHECK(th != NULL, "%s: CreateThread", label);
    WaitForSingleObject(job.entered_ev, 5000);

    CHECK(HeapLock(h), "%s: HeapLock", label);
    SetEvent(job.go_ev);
    DWORD w = WaitForSingleObject(job.done_ev, 45);
    CHECK(w == WAIT_TIMEOUT, "%s: in-place realloc bypassed HeapLock (w=%lu)", label, w);
    CHECK(HeapSize(h, 0, p) == init_sz, "%s: block size mutated under HeapLock (%lu != %lu)",
          label, (unsigned long)HeapSize(h, 0, p), (unsigned long)init_sz);

    if (free_while_locked)
        CHECK(HeapFree(h, 0, p), "%s: owner HeapFree under HeapLock", label);

    CHECK(HeapUnlock(h), "%s: HeapUnlock", label);
    CHECK(WaitForSingleObject(job.done_ev, 5000) == WAIT_OBJECT_0, "%s: worker finished after unlock", label);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(job.go_ev);
    CloseHandle(job.entered_ev);
    CloseHandle(job.done_ev);

    if (free_while_locked) {
        CHECK(job.res == NULL && job.gle == ERROR_INVALID_PARAMETER,
              "%s: freed-while-blocked expected NULL/87 got %p/%lu", label, job.res, job.gle);
    } else {
        CHECK(job.res == p, "%s: expected in-place %p got %p (gle=%lu)", label, p, job.res, job.gle);
        CHECK(HeapSize(h, 0, p) == new_sz, "%s: post-unlock size %lu != %lu",
              label, (unsigned long)HeapSize(h, 0, p), (unsigned long)new_sz);
        if (expect_zeroed && new_sz > init_sz) {
            int nz = 0;
            for (SIZE_T i = init_sz; i < new_sz; i++)
                if (((BYTE *)p)[i] != 0) nz++;
            CHECK(nz == 0, "%s: grown tail [%lu..%lu) had %d non-zero bytes",
                  label, (unsigned long)init_sz, (unsigned long)new_sz, nz);
        }
    }
}

static volatile LONG g_guard_hits;
static volatile DWORD g_guard_code;
static volatile ULONG_PTR g_guard_addr;
static ULONG_PTR g_guard_expect_page;

static LONG CALLBACK h12k4_guard_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION &&
        ep->ExceptionRecord->NumberParameters >= 2 &&
        (ep->ExceptionRecord->ExceptionInformation[1] & ~(ULONG_PTR)0xFFF) == g_guard_expect_page) {
        InterlockedIncrement(&g_guard_hits);
        g_guard_code = ep->ExceptionRecord->ExceptionCode;
        g_guard_addr = ep->ExceptionRecord->ExceptionInformation[1];
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct {
    HGLOBAL hg;
    SIZE_T new_size;
    UINT flags;
    HANDLE go_ev;
    HANDLE entered_ev;
    HANDLE done_ev;
    HGLOBAL res;
    DWORD gle;
} grealloc_job_t;

static DWORD WINAPI grealloc_worker(void *arg)
{
    grealloc_job_t *j = (grealloc_job_t *)arg;
    SetEvent(j->entered_ev);
    WaitForSingleObject(j->go_ev, 5000);
    SetLastError(0);
    j->res = GlobalReAlloc(j->hg, j->new_size, j->flags);
    j->gle = GetLastError();
    SetEvent(j->done_ev);
    return 0;
}

static void test_h12k4_heaplock_realloc(void)
{
    HANDLE ph = GetProcessHeap();
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    RtlReAllocateHeap_t pRtlReAlloc = (RtlReAllocateHeap_t)GetProcAddress(ntdll, "RtlReAllocateHeap");
    crt_malloc_t pMalloc = ucrt ? (crt_malloc_t)GetProcAddress(ucrt, "malloc") : NULL;
    crt_realloc_t pRealloc = ucrt ? (crt_realloc_t)GetProcAddress(ucrt, "realloc") : NULL;
    crt_free_t pFree = ucrt ? (crt_free_t)GetProcAddress(ucrt, "free") : NULL;
    CHECK(pRtlReAlloc && pMalloc && pRealloc && pFree, "resolve RtlReAllocateHeap + ucrtbase");

    /* 4a: Owner re-entrancy under HeapLock (both regular and IN_PLACE|ZERO) */
    BYTE *p_own = (BYTE *)HeapAlloc(ph, 0, 64);
    CHECK(p_own != NULL, "alloc p_own");
    memset(p_own, 0xCC, 64);
    CHECK(HeapLock(ph), "4a HeapLock");
    BYTE *q = (BYTE *)HeapReAlloc(ph, 0, p_own, 32);
    CHECK(q == p_own && HeapSize(ph, 0, p_own) == 32, "4a owner shrink in-place");
    q = (BYTE *)HeapReAlloc(ph, HEAP_REALLOC_IN_PLACE_ONLY | HEAP_ZERO_MEMORY, p_own, 60);
    CHECK(q == p_own && HeapSize(ph, 0, p_own) == 60, "4a owner grow in-place zero");
    int nz = 0;
    for (int i = 32; i < 60; i++) if (p_own[i] != 0) nz++;
    CHECK(nz == 0, "4a owner grow zeroed [32..60) (nz=%d)", nz);
    CHECK(HeapUnlock(ph), "4a HeapUnlock");
    CHECK(HeapFree(ph, 0, p_own), "4a free p_own");

    /* 4b: HEAP_NO_SERIALIZE worker proceeds concurrently while HeapLock is held */
    void *p_ns = HeapAlloc(ph, 0, 64);
    {
        realloc_job_t job;
        memset(&job, 0, sizeof job);
        job.heap = ph; job.ptr = p_ns; job.new_size = 48; job.flags = HEAP_NO_SERIALIZE; job.mode = 0;
        job.go_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        job.entered_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        job.done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, realloc_worker, &job, 0, NULL);
        WaitForSingleObject(job.entered_ev, 5000);
        CHECK(HeapLock(ph), "4b HeapLock");
        SetEvent(job.go_ev);
        CHECK(WaitForSingleObject(job.done_ev, 2000) == WAIT_OBJECT_0 && job.res == p_ns,
              "4b HEAP_NO_SERIALIZE realloc proceeds under HeapLock");
        CHECK(HeapUnlock(ph), "4b HeapUnlock");
        WaitForSingleObject(th, 5000);
        CloseHandle(th); CloseHandle(job.go_ev); CloseHandle(job.entered_ev); CloseHandle(job.done_ev);
    }
    CHECK(HeapFree(ph, 0, p_ns), "4b free p_ns");

    /* 4c: HeapReAlloc fast path blocks under HeapLock */
    void *p_blk = HeapAlloc(ph, 0, 64);
    run_blocked_realloc_case("4c HeapReAlloc fast", ph, p_blk, 64, 48, 0, 0, pRtlReAlloc, pRealloc, 0, 0);
    CHECK(HeapFree(ph, 0, p_blk), "4c free");

    /* 4d: RtlReAllocateHeap(IN_PLACE_ONLY | ZERO_MEMORY) blocks under HeapLock and zeros [32..60) */
    BYTE *p_ip = (BYTE *)HeapAlloc(ph, 0, 64);
    memset(p_ip, 0xAA, 64);
    CHECK(HeapReAlloc(ph, HEAP_REALLOC_IN_PLACE_ONLY, p_ip, 32) == p_ip, "4d shrink to 32");
    run_blocked_realloc_case("4d RtlReAllocateHeap IN_PLACE|ZERO", ph, p_ip, 32, 60,
                             HEAP_REALLOC_IN_PLACE_ONLY | HEAP_ZERO_MEMORY, 1, pRtlReAlloc, pRealloc, 0, 1);
    CHECK(HeapFree(ph, 0, p_ip), "4d free");

    /* 4e: ucrtbase!realloc (tt_heap_realloc_ms) blocks under HeapLock */
    if (pMalloc && pRealloc && pFree) {
        void *p_crt = pMalloc(64);
        CHECK(p_crt != NULL, "4e malloc(64)");
        run_blocked_realloc_case("4e ucrtbase realloc", ph, p_crt, 64, 48, 0, 2, pRtlReAlloc, pRealloc, 0, 0);
        pFree(p_crt);
    }

    /* 4f: Block freed by HeapLock owner while worker is blocked on HeapReAlloc */
    void *p_freed = HeapAlloc(ph, 0, 64);
    run_blocked_realloc_case("4f freed while blocked", ph, p_freed, 64, 48, 0, 0, pRtlReAlloc, pRealloc, 1, 0);

    /* 4g: Private LFH heap HeapLock also serializes in-place HeapReAlloc */
    HANDLE priv = HeapCreate(0, 0, 0);
    CHECK(priv != NULL, "4g HeapCreate");
    if (priv) {
        void *warm[20];
        for (int i = 0; i < 20; i++) warm[i] = HeapAlloc(priv, 0, 48);
        for (int i = 0; i < 20; i++) HeapFree(priv, 0, warm[i]);
        void *p_priv = HeapAlloc(priv, 0, 48);
        run_blocked_realloc_case("4g private LFH HeapReAlloc", priv, p_priv, 48, 32, 0, 0, pRtlReAlloc, pRealloc, 0, 0);
        CHECK(HeapFree(priv, 0, p_priv), "4g free");
        CHECK(HeapDestroy(priv), "4g destroy");
    }

    /* 4h (Review R1 #1): PAGE_GUARD on page 2 of an LFH block under HeapLock must raise STATUS_GUARD_PAGE_VIOLATION */
    {
        BYTE *pg = (BYTE *)HeapAlloc(ph, 0, 8192);
        CHECK(pg != NULL, "4h HeapAlloc 8192");
        if (pg) {
            BYTE *p2 = (BYTE *)(((ULONG_PTR)pg + 4096u) & ~(ULONG_PTR)4095u);
            CHECK(p2 > pg && p2 < pg + 8192, "4h page-straddling LFH block");
            memset(pg, 0xBB, 8192);
            CHECK(HeapReAlloc(ph, HEAP_REALLOC_IN_PLACE_ONLY, pg, 16) == pg, "4h shrink to 16");
            DWORD oldp = 0;
            g_guard_hits = 0; g_guard_code = 0; g_guard_addr = 0;
            g_guard_expect_page = (ULONG_PTR)p2;
            PVOID vh = AddVectoredExceptionHandler(1, h12k4_guard_veh);
            CHECK(VirtualProtect(p2, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "4h VirtualProtect PAGE_GUARD");
            CHECK(HeapLock(ph), "4h HeapLock");
            BYTE *gr = (BYTE *)HeapReAlloc(ph, HEAP_REALLOC_IN_PLACE_ONLY | HEAP_ZERO_MEMORY, pg, 8192);
            CHECK(HeapUnlock(ph), "4h HeapUnlock");
            RemoveVectoredExceptionHandler(vh);
            CHECK(gr == pg && HeapSize(ph, 0, pg) == 8192, "4h grow resumed after guard");
            CHECK(g_guard_hits == 1 && g_guard_code == STATUS_GUARD_PAGE_VIOLATION &&
                  g_guard_addr == (ULONG_PTR)p2,
                  "4h guard fault raised (hits=%ld code=0x%lx addr=%p expect=%p)",
                  (long)g_guard_hits, (unsigned long)g_guard_code, (void *)g_guard_addr, (void *)p2);
            int nz = 0;
            for (int i = 16; i < 8192; i++) if (pg[i] != 0) nz++;
            CHECK(nz == 0, "4h grown tail [16..8192) fully zeroed (nz=%d)", nz);
            CHECK(HeapFree(ph, 0, pg), "4h free");
        }
    }

    /* 4i (Review R1 #3): GlobalReAlloc/LocalReAlloc moveable LFH handle blocks under HeapLock */
    for (int locked_handle = 0; locked_handle < 2; locked_handle++) {
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 64);
        CHECK(hg != NULL, "4i GlobalAlloc moveable (locked=%d)", locked_handle);
        if (hg) {
            BYTE *lp = (BYTE *)GlobalLock(hg);
            CHECK(lp != NULL, "4i GlobalLock");
            if (lp) memset(lp, 0xDD, 64);
            if (!locked_handle) GlobalUnlock(hg);

            grealloc_job_t gj;
            memset(&gj, 0, sizeof gj);
            gj.hg = hg;
            gj.new_size = 48;
            gj.flags = locked_handle ? 0 : GMEM_MOVEABLE;
            gj.go_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
            gj.entered_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
            gj.done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            HANDLE th = CreateThread(NULL, 0, grealloc_worker, &gj, 0, NULL);
            WaitForSingleObject(gj.entered_ev, 5000);

            CHECK(HeapLock(ph), "4i HeapLock (locked=%d)", locked_handle);
            SetEvent(gj.go_ev);
            DWORD w = WaitForSingleObject(gj.done_ev, 45);
            CHECK(w == WAIT_TIMEOUT, "4i moveable GlobalReAlloc bypassed HeapLock (locked=%d w=%lu)", locked_handle, w);
            CHECK(HeapSize(ph, 0, lp) == 64, "4i moveable block size mutated under HeapLock (%lu != 64)", (unsigned long)HeapSize(ph, 0, lp));
            CHECK(HeapUnlock(ph), "4i HeapUnlock (locked=%d)", locked_handle);

            CHECK(WaitForSingleObject(gj.done_ev, 5000) == WAIT_OBJECT_0, "4i worker finished");
            WaitForSingleObject(th, 5000);
            CloseHandle(th); CloseHandle(gj.go_ev); CloseHandle(gj.entered_ev); CloseHandle(gj.done_ev);
            CHECK(gj.res == hg && GlobalSize(hg) == 48, "4i post-unlock GlobalReAlloc res=%p sz=%lu",
                  gj.res, (unsigned long)GlobalSize(hg));
            if (locked_handle) GlobalUnlock(hg);
            CHECK(GlobalFree(hg) == NULL, "4i GlobalFree");
        }
    }

    if (ucrt) FreeLibrary(ucrt);
}

/* =========================================================================
 * H12K-10: HeapSetInformation guest pointer probes
 * ========================================================================= */
static void test_h12k10_heap_set_info(BYTE *rw_guard, BYTE *ro_page, void *unmapped)
{
    HANDLE ph = GetProcessHeap();
    HANDLE priv = HeapCreate(0, 0, 0);
    CHECK(priv != NULL, "H12K-10 HeapCreate");

    /* Class 0 (HeapCompatibilityInformation): unmapped & page-straddling pointers */
    SetLastError(0);
    CHECK(!HeapSetInformation(priv, HeapCompatibilityInformation, unmapped, sizeof(ULONG)) &&
          GetLastError() == ERROR_NOACCESS,
          "H12K-10 cls0 unmapped err=%lu", GetLastError());

    SetLastError(0);
    CHECK(!HeapSetInformation(priv, HeapCompatibilityInformation, rw_guard + 4094, sizeof(ULONG)) &&
          GetLastError() == ERROR_NOACCESS,
          "H12K-10 cls0 straddle err=%lu", GetLastError());

    /* Class 0 valid unaligned pointer (value 2 = LFH) */
    BYTE unaligned[16];
    memset(unaligned, 0, sizeof unaligned);
    ULONG val2 = 2;
    memcpy(unaligned + 1, &val2, sizeof val2);
    CHECK(HeapSetInformation(priv, HeapCompatibilityInformation, unaligned + 1, sizeof(ULONG)),
          "H12K-10 cls0 unaligned valid err=%lu", GetLastError());

    /* Class 3 (HeapOptimizeResources): unmapped & page-straddling pointers */
    SetLastError(0);
    CHECK(!HeapSetInformation(ph, (HEAP_INFORMATION_CLASS)3, unmapped, 8) &&
          GetLastError() == ERROR_NOACCESS,
          "H12K-10 cls3 unmapped err=%lu", GetLastError());

    ULONG v1 = 1;
    memcpy(rw_guard + 4092, &v1, 4); /* first 4 bytes valid=1, next 4 bytes in PAGE_NOACCESS */
    SetLastError(0);
    CHECK(!HeapSetInformation(ph, (HEAP_INFORMATION_CLASS)3, rw_guard + 4092, 8) &&
          GetLastError() == ERROR_NOACCESS,
          "H12K-10 cls3 straddle err=%lu", GetLastError());

    /* Class 3 valid unaligned 8-byte struct {1, 0} */
    ULONG opt[2] = { 1, 0 };
    memcpy(unaligned + 1, opt, 8);
    CHECK(HeapSetInformation(ph, (HEAP_INFORMATION_CLASS)3, unaligned + 1, 8),
          "H12K-10 cls3 unaligned valid err=%lu", GetLastError());

    /* Read-only valid pointer is still readable */
    (void)ro_page;
    HeapDestroy(priv);
}

/* =========================================================================
 * H12K-14: nls_geo.cpp guest pointer probes & Win11 parity
 * ========================================================================= */
static void test_h12k14_nls_geo(BYTE *rw_guard, BYTE *ro_page, void *unmapped)
{
    typedef int (WINAPI *GetGeoInfoEx_t)(const WCHAR *, GEOTYPE, WCHAR *, int);
    typedef int (WINAPI *GetUserDefaultGeoName_t)(WCHAR *, int);
    typedef BOOL (WINAPI *SetUserGeoName_t)(const WCHAR *);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    GetGeoInfoEx_t pEx = (GetGeoInfoEx_t)GetProcAddress(k32, "GetGeoInfoEx");
    GetUserDefaultGeoName_t pGetGeoName = (GetUserDefaultGeoName_t)GetProcAddress(k32, "GetUserDefaultGeoName");
    SetUserGeoName_t pSetGeoName = (SetUserGeoName_t)GetProcAddress(k32, "SetUserGeoName");
    CHECK(pEx && pGetGeoName && pSetGeoName, "resolve nls_geo exports");
    if (!pEx || !pGetGeoName || !pSetGeoName) return;

    /* GetGeoInfoW: read-only, unmapped, and (NULL, len>0) */
    SetLastError(0);
    CHECK(GetGeoInfoW(203, GEO_ISO2, (WCHAR *)ro_page, 8, 0) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetGeoInfoW ro_page err=%lu", GetLastError());
    SetLastError(0);
    CHECK(GetGeoInfoW(203, GEO_ISO2, (WCHAR *)unmapped, 8, 0) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetGeoInfoW unmapped err=%lu", GetLastError());
    SetLastError(0);
    CHECK(GetGeoInfoW(203, GEO_ISO2, NULL, 8, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetGeoInfoW NULL,8 err=%lu", GetLastError());

    /* GetGeoInfoA: read-only, unmapped, short read-only, (NULL, len>0), and Win11 short-buffer parity */
    SetLastError(0);
    CHECK(GetGeoInfoA(203, GEO_ISO2, (char *)ro_page, 8, 0) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetGeoInfoA ro_page err=%lu", GetLastError());
    SetLastError(0);
    CHECK(GetGeoInfoA(203, GEO_ISO2, (char *)ro_page, 2, 0) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetGeoInfoA short ro_page err=%lu", GetLastError());
    SetLastError(0);
    CHECK(GetGeoInfoA(203, GEO_ISO2, (char *)unmapped, 8, 0) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetGeoInfoA unmapped err=%lu", GetLastError());
    SetLastError(0);
    CHECK(GetGeoInfoA(203, GEO_ISO2, NULL, 8, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetGeoInfoA NULL,8 err=%lu", GetLastError());

    char abuf[8] = { 'X', 'X', 'Z', 0 };
    SetLastError(0);
    CHECK(GetGeoInfoA(203, GEO_ISO2, abuf, 2, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
          abuf[0] == 'R' && abuf[1] == 'U' && abuf[2] == 'Z',
          "GetGeoInfoA Win11 short-buffer partial write parity");
    CHECK(GetGeoInfoA(203, GEO_ISO2, abuf, 8, 0) == 3 && strcmp(abuf, "RU") == 0,
          "GetGeoInfoA valid");

    /* Unterminated WCHAR string "AR" at end of rw_guard right before PAGE_NOACCESS */
    WCHAR *unterm = (WCHAR *)(rw_guard + 4092);
    unterm[0] = L'A';
    unterm[1] = L'R';
    WCHAR wbuf[16];

    /* GetGeoInfoEx: unmapped location, unterminated page-boundary location, ro/unmapped/NULL out */
    SetLastError(0);
    CHECK(pEx((const WCHAR *)unmapped, GEO_ISO2, wbuf, 16) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetGeoInfoEx unmapped location err=%lu", GetLastError());
    SetLastError(0);
    CHECK(pEx(unterm, GEO_ISO2, wbuf, 16) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetGeoInfoEx unterminated location err=%lu", GetLastError());
    SetLastError(0);
    CHECK(pEx(L"AR", GEO_ISO2, (WCHAR *)ro_page, 16) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetGeoInfoEx ro_page out err=%lu", GetLastError());
    SetLastError(0);
    CHECK(pEx(L"AR", GEO_ISO2, NULL, 16) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetGeoInfoEx NULL,16 err=%lu", GetLastError());
    CHECK(pEx(L"AR", GEO_ISO3, wbuf, 16) == 4 && wcscmp(wbuf, L"ARG") == 0, "GetGeoInfoEx valid");

    /* GetUserDefaultGeoName: ro/unmapped out */
    SetLastError(0);
    CHECK(pGetGeoName((WCHAR *)ro_page, 8) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetUserDefaultGeoName ro_page err=%lu", GetLastError());
    SetLastError(0);
    CHECK(pGetGeoName((WCHAR *)unmapped, 8) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetUserDefaultGeoName unmapped err=%lu", GetLastError());
    CHECK(pGetGeoName(wbuf, 16) >= 3, "GetUserDefaultGeoName valid");

    /* SetUserGeoName: unmapped & unterminated page-boundary name */
    SetLastError(0);
    CHECK(!pSetGeoName((const WCHAR *)unmapped) && GetLastError() == ERROR_NOACCESS,
          "SetUserGeoName unmapped err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!pSetGeoName(unterm) && GetLastError() == ERROR_NOACCESS,
          "SetUserGeoName unterminated err=%lu", GetLastError());
}

/* =========================================================================
 * H12K-15: redist_dotnet.cpp single-file bundle LEB128 overflow
 * ========================================================================= */
static int run_bundle_case(const char *self_path, const char *tag,
                           const BYTE *leb, size_t leb_len, const BYTE *tail, size_t tail_len,
                           size_t rc_pair_off, int expect_match)
{
    static const BYTE kBundleSig[32] = {
        0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
        0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae
    };
    static const char kRcJson[] =
        "{\"runtimeOptions\":{\"framework\":{\"name\":\"Fake.H12K15.Wrap\",\"version\":\"1.0.0\"}}}";

    HANDLE hf = CreateFileA(self_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD fsz = GetFileSize(hf, NULL);
    BYTE *buf = (BYTE *)malloc(fsz + 512);
    DWORD rd = 0;
    BOOL rok = buf && ReadFile(hf, buf, fsz, &rd, NULL) && rd == fsz;
    CloseHandle(hf);
    if (!rok) { free(buf); return 0; }

    /* Locate g_bundle_slot marker in .data (volatile prevents folding into .text) */
    volatile BYTE mk0 = 'H';
    BYTE mk[8] = { (BYTE)(mk0 + 1), '1', '2', 'K', '1', '5', 'M', 'K' };
    DWORD slot_off = 0;
    for (DWORD i = 0; i + 48 <= fsz; i++) {
        if (memcmp(buf + i, mk, 8) == 0 && buf[i + 8] == 0x55 && buf[i + 47] == 0x55) { slot_off = i; break; }
    }
    if (!slot_off) { free(buf); CHECK(0, "%s: marker not found", tag); return 0; }

    /* Append runtimeconfig.json, then crafted bundle header */
    int64_t rc_off = (int64_t)fsz;
    int64_t rc_size = (int64_t)(sizeof(kRcJson) - 1);
    memcpy(buf + fsz, kRcJson, (size_t)rc_size);
    DWORD hoff = fsz + (DWORD)rc_size;

    BYTE hdr[128];
    memset(hdr, 0, sizeof hdr);
    uint32_t major = 6, minor = 0, fcnt = 1;
    memcpy(hdr + 0, &major, 4);
    memcpy(hdr + 4, &minor, 4);
    memcpy(hdr + 8, &fcnt, 4);
    memcpy(hdr + 12, leb, leb_len);
    if (tail_len) memcpy(hdr + 12 + leb_len, tail, tail_len);
    memcpy(hdr + rc_pair_off, &rc_off, 8);
    memcpy(hdr + rc_pair_off + 8, &rc_size, 8);
    DWORD hdr_len = (DWORD)(rc_pair_off + 16);
    memcpy(buf + hoff, hdr, hdr_len);
    DWORD total = hoff + hdr_len;

    int64_t hoff64 = (int64_t)hoff;
    memcpy(buf + slot_off + 8, &hoff64, 8);
    memcpy(buf + slot_off + 16, kBundleSig, 32);

    char tmpdir[MAX_PATH], child_exe[MAX_PATH];
    GetTempPathA(sizeof tmpdir, tmpdir);
    snprintf(child_exe, sizeof child_exe, "%sh12k15_%s_%lu.exe", tmpdir, tag, (unsigned long)GetCurrentProcessId());
    HANDLE wf = CreateFileA(child_exe, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    BOOL wok = (wf != INVALID_HANDLE_VALUE) && WriteFile(wf, buf, total, &wr, NULL) && wr == total;
    if (wf != INVALID_HANDLE_VALUE) CloseHandle(wf);
    free(buf);
    CHECK(wok, "%s: write child exe", tag);
    if (!wok) return 0;

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE pr = NULL, pw = NULL;
    CHECK(CreatePipe(&pr, &pw, &sa, 0), "%s: CreatePipe", tag);
    SetHandleInformation(pr, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = pw;

    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "\"%s\" --child", child_exe);
    char prev_vc[16] = "";
    DWORD prev_len = GetEnvironmentVariableA("TITANIA_VCREDIST", prev_vc, sizeof prev_vc);
    SetEnvironmentVariableA("TITANIA_VCREDIST", "1");
    BOOL cok = CreateProcessA(child_exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    SetEnvironmentVariableA("TITANIA_VCREDIST", prev_len ? prev_vc : "0");
    CloseHandle(pw);

    char errbuf[2048];
    DWORD used = 0, got = 0;
    if (cok) {
        while (used + 1 < sizeof errbuf && ReadFile(pr, errbuf + used, (DWORD)(sizeof errbuf - 1 - used), &got, NULL) && got)
            used += got;
        errbuf[used] = 0;
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    } else {
        errbuf[0] = 0;
    }
    CloseHandle(pr);
    DeleteFileA(child_exe);

    CHECK(cok, "%s: CreateProcessA", tag);
    int matched = strstr(errbuf, "Fake.H12K15.Wrap") != NULL;
    CHECK(matched == expect_match, "%s: expected match=%d got=%d (stderr=%s)", tag, expect_match, matched, errbuf);
    return 1;
}

static void test_h12k15_dotnet_bundle(void)
{
    char self_path[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, self_path, sizeof self_path);
    CHECK(n > 0 && n < sizeof self_path, "GetModuleFileNameA");
    if (!n) return;

    /* 15a: Valid bundle (len=2 "ab"): rc_pair at 12 + 1 + 2 + 16 = 31 */
    const BYTE leb_ok[] = { 0x02 };
    const BYTE tail_ok[] = { 'a', 'b' };
    run_bundle_case(self_path, "valid", leb_ok, sizeof leb_ok, tail_ok, sizeof tail_ok, 31, 1);

    /* 15b: i386 32-bit wraparound len=0xFFFFFFF0 -> (17 + 0xFFFFFFF0 + 16) mod 2^32 == 17 */
    const BYTE leb_wrap[] = { 0xF0, 0xFF, 0xFF, 0xFF, 0x0F };
    run_bundle_case(self_path, "wrap32", leb_wrap, sizeof leb_wrap, NULL, 0, 17, 0);

    /* 15c: Unterminated 5-byte LEB128 (all 0x80): unfixed loop exits with i=17, len=0 -> loc=33 */
    const BYTE leb_unterm[] = { 0x80, 0x80, 0x80, 0x80, 0x80 };
    run_bundle_case(self_path, "unterm5", leb_unterm, sizeof leb_unterm, NULL, 0, 33, 0);

    /* 15d: >32-bit LEB128 (bit 4 set in 5th byte -> 0x100000000, truncates to 0 on i386 -> loc=33) */
    const BYTE leb_gt32[] = { 0x80, 0x80, 0x80, 0x80, 0x10 };
    run_bundle_case(self_path, "gt32", leb_gt32, sizeof leb_gt32, NULL, 0, 33, 0);
}

/* =========================================================================
 * H12K-19: rtl_tree.cpp invalid res rejection + NULL FreeRoutine
 * ========================================================================= */
typedef struct SPL_ { struct SPL_ *Parent, *Left, *Right; } SPL_;
typedef struct GTAB_ {
    SPL_ *TableRoot; LIST_ENTRY InsertOrderList; LIST_ENTRY *OrderedPointer;
    ULONG WhichOrderedElement, NumberGenericTableElements;
    void *CompareRoutine, *AllocateRoutine, *FreeRoutine, *TableContext;
} GTAB_;
typedef struct BLK_ { struct BLK_ *Parent, *Left, *Right; signed char Balance; UCHAR Reserved[3]; } BLK_;
typedef struct ATAB_ {
    BLK_ BalancedRoot; void *OrderedPointer;
    ULONG WhichOrderedElement, NumberGenericTableElements, DepthOfTree;
    BLK_ *RestartKey; ULONG DeleteCount;
    void *CompareRoutine, *AllocateRoutine, *FreeRoutine, *TableContext;
} ATAB_;

static void *g_tree_ptrs[16];
static int g_tree_nptrs;
static int g_tree_alloc_calls;

static int WINAPI tree_cmp(void *t, void *a, void *b)
{
    (void)t;
    int x = *(int *)a, y = *(int *)b;
    return x < y ? 0 : x > y ? 1 : 2;
}
static void *WINAPI tree_alloc(void *t, ULONG n)
{
    (void)t;
    g_tree_alloc_calls++;
    void *p = malloc(n);
    if (g_tree_nptrs < 16) g_tree_ptrs[g_tree_nptrs++] = p;
    return p;
}
static void WINAPI tree_free(void *t, void *p) { (void)t; free(p); }

static void test_h12k19_rtl_tree(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    void (WINAPI *pInitG)(GTAB_ *, void *, void *, void *, void *) = (void *)GetProcAddress(ntdll, "RtlInitializeGenericTable");
    void *(WINAPI *pInsG)(GTAB_ *, void *, ULONG, BOOLEAN *) = (void *)GetProcAddress(ntdll, "RtlInsertElementGenericTable");
    void *(WINAPI *pInsFullG)(GTAB_ *, void *, ULONG, BOOLEAN *, void *, int) = (void *)GetProcAddress(ntdll, "RtlInsertElementGenericTableFull");
    void *(WINAPI *pLookG)(GTAB_ *, void *) = (void *)GetProcAddress(ntdll, "RtlLookupElementGenericTable");
    BOOLEAN (WINAPI *pDelG)(GTAB_ *, void *) = (void *)GetProcAddress(ntdll, "RtlDeleteElementGenericTable");
    ULONG (WINAPI *pNumG)(GTAB_ *) = (void *)GetProcAddress(ntdll, "RtlNumberGenericTableElements");

    void (WINAPI *pInitA)(ATAB_ *, void *, void *, void *, void *) = (void *)GetProcAddress(ntdll, "RtlInitializeGenericTableAvl");
    void *(WINAPI *pInsA)(ATAB_ *, void *, ULONG, BOOLEAN *) = (void *)GetProcAddress(ntdll, "RtlInsertElementGenericTableAvl");
    void *(WINAPI *pInsFullA)(ATAB_ *, void *, ULONG, BOOLEAN *, void *, int) = (void *)GetProcAddress(ntdll, "RtlInsertElementGenericTableFullAvl");
    void *(WINAPI *pLookA)(ATAB_ *, void *) = (void *)GetProcAddress(ntdll, "RtlLookupElementGenericTableAvl");
    BOOLEAN (WINAPI *pDelA)(ATAB_ *, void *) = (void *)GetProcAddress(ntdll, "RtlDeleteElementGenericTableAvl");
    void (WINAPI *pDelAEx)(ATAB_ *, void *) = (void *)GetProcAddress(ntdll, "RtlDeleteElementGenericTableAvlEx");
    ULONG (WINAPI *pNumA)(ATAB_ *) = (void *)GetProcAddress(ntdll, "RtlNumberGenericTableElementsAvl");

    CHECK(pInitG && pInsG && pInsFullG && pLookG && pDelG && pNumG &&
          pInitA && pInsA && pInsFullA && pLookA && pDelA && pDelAEx && pNumA, "resolve rtl_tree exports");
    if (!pInitG || !pInitA) return;

    /* 19a: Splay RtlInsertElementGenericTableFull invalid res & TableEmptyTree on non-empty */
    GTAB_ gt;
    pInitG(&gt, tree_cmp, tree_alloc, tree_free, NULL);
    int k10 = 10, k5 = 5, k99 = 99, k88 = 88;
    BOOLEAN isnew = FALSE;
    CHECK(pInsG(&gt, &k10, sizeof k10, &isnew) && isnew, "19a insert 10");
    CHECK(pInsG(&gt, &k5, sizeof k5, &isnew) && isnew, "19a insert 5");
    int before_allocs = g_tree_alloc_calls;
    isnew = TRUE;
    void *bad = pInsFullG(&gt, &k99, sizeof k99, &isnew, gt.TableRoot, 99);
    CHECK(bad == NULL && !isnew && g_tree_alloc_calls == before_allocs && pNumG(&gt) == 2,
          "19a invalid res=99 rejected (bad=%p isnew=%d n=%lu)", bad, isnew, pNumG(&gt));
    CHECK(pLookG(&gt, &k10) != NULL && pLookG(&gt, &k5) != NULL, "19a tree intact after res=99");

    isnew = TRUE;
    bad = pInsFullG(&gt, &k88, sizeof k88, &isnew, NULL, 0 /* TableEmptyTree */);
    CHECK(bad == NULL && !isnew && g_tree_alloc_calls == before_allocs && pNumG(&gt) == 2,
          "19a TableEmptyTree on non-empty rejected");
    CHECK(pLookG(&gt, &k10) != NULL && pLookG(&gt, &k5) != NULL, "19a tree intact after TableEmptyTree");
    CHECK(pDelG(&gt, &k10) && pDelG(&gt, &k5) && pNumG(&gt) == 0, "19a cleanup");

    /* 19b: AVL sibling RtlInsertElementGenericTableFullAvl invalid res & TableEmptyTree on non-empty */
    ATAB_ at;
    pInitA(&at, tree_cmp, tree_alloc, tree_free, NULL);
    int k20 = 20;
    CHECK(pInsA(&at, &k10, sizeof k10, &isnew) && isnew, "19b insert 10");
    CHECK(pInsA(&at, &k20, sizeof k20, &isnew) && isnew, "19b insert 20");
    before_allocs = g_tree_alloc_calls;
    isnew = TRUE;
    bad = pInsFullA(&at, &k99, sizeof k99, &isnew, at.BalancedRoot.Right, 99);
    CHECK(bad == NULL && !isnew && g_tree_alloc_calls == before_allocs && pNumA(&at) == 2,
          "19b AVL invalid res=99 rejected (bad=%p isnew=%d n=%lu)", bad, isnew, pNumA(&at));
    CHECK(pLookA(&at, &k10) != NULL && pLookA(&at, &k20) != NULL, "19b AVL intact after res=99");

    isnew = TRUE;
    bad = pInsFullA(&at, &k88, sizeof k88, &isnew, NULL, 0 /* TableEmptyTree */);
    CHECK(bad == NULL && !isnew && g_tree_alloc_calls == before_allocs && pNumA(&at) == 2,
          "19b AVL TableEmptyTree on non-empty rejected");
    CHECK(pLookA(&at, &k10) != NULL && pLookA(&at, &k20) != NULL, "19b AVL intact after TableEmptyTree");
    CHECK(pDelA(&at, &k10) && pDelA(&at, &k20) && pNumA(&at) == 0, "19b cleanup");

    /* 19c: NULL FreeRoutine in Splay + AVL delete + AVL Ex delete */
    g_tree_nptrs = 0;
    pInitG(&gt, tree_cmp, tree_alloc, NULL, NULL);
    int k42 = 42, k43 = 43;
    CHECK(pInsG(&gt, &k42, sizeof k42, &isnew) && isnew, "19c splay insert with NULL FreeRoutine");
    CHECK(pDelG(&gt, &k42) && pNumG(&gt) == 0, "19c RtlDeleteElementGenericTable NULL FreeRoutine");

    pInitA(&at, tree_cmp, tree_alloc, NULL, NULL);
    CHECK(pInsA(&at, &k42, sizeof k42, &isnew) && isnew, "19c avl insert 42");
    void *d43 = pInsA(&at, &k43, sizeof k43, &isnew);
    CHECK(d43 && isnew, "19c avl insert 43");
    CHECK(pDelA(&at, &k42) && pNumA(&at) == 1, "19c RtlDeleteElementGenericTableAvl NULL FreeRoutine");
    BLK_ *n43 = (BLK_ *)((char *)d43 - sizeof(BLK_));
    pDelAEx(&at, n43);
    CHECK(pNumA(&at) == 0, "19c RtlDeleteElementGenericTableAvlEx NULL FreeRoutine");
    for (int i = 0; i < g_tree_nptrs; i++) free(g_tree_ptrs[i]);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child") == 0)
        return (int)(g_bundle_slot[0] & 0); /* exit 0 immediately */

    /* Prepare probe pages: 2-page region [RW | NOACCESS], 1 RO page, 1 guaranteed unmapped low address */
    BYTE *rw_guard = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD oldp = 0;
    CHECK(rw_guard && VirtualProtect(rw_guard + 4096, 4096, PAGE_NOACCESS, &oldp), "alloc rw_guard");
    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(ro_page && VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp), "alloc ro_page");
    void *unmapped = (void *)(ULONG_PTR)0x10000;

    test_h12k4_heaplock_realloc();
    test_h12k15_dotnet_bundle();
    test_h12k19_rtl_tree();
    test_h12k10_heap_set_info(rw_guard, ro_page, unmapped);
    test_h12k14_nls_geo(rw_guard, ro_page, unmapped);

    VirtualFree(rw_guard, 0, MEM_RELEASE);
    VirtualFree(ro_page, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_H12_W4C_HEAP_MISC_1440 FAILED (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H12_W4C_HEAP_MISC_1440 OK\n");
    return 0;
}
