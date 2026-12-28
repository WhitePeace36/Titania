/* Bug Hunt 24 — Group A thread-private UnwindUndo(at_end=false) regression test:
 * Stresses SEH unwind + TerminateThread (while churning heap allocations) across:
 *   1. comctl32 DPA_Sort (dpa.cpp + merge_sort.h)
 *   2. crypt32 CertEnumSystemStore, CryptEnumOIDInfo, CryptEncodeObjectEx custom pfnAlloc
 *   3. ntdll RtlIsRangeAvailable & RtlFindRange (>16 overlapping ranges -> malloc heap_snap)
 *   4. winmm mmioOpenA custom MMIOPROC & msacm32 acmDriverAddW custom ACMDRVPROC
 *   5. ddraw DirectDrawEnumerateA (guest heap undo at_end=false)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

#define EXC_H24A 0xE024A001u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;
static DWORD g_seh_code = 0;

static LONG CALLBACK h24a_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXC_H24A)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid || !InterlockedCompareExchange(&g_seh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    g_seh_code = code;
    InterlockedExchange(&g_seh_armed, 0);
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    g_seh_code = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

typedef struct {
    int mode; /* 0 = normal, 1 = SEH raise, 2 = signal & spin for TerminateThread */
    HANDLE ev_ready;
    volatile LONG calls;
} CbCtx;

static void cb_spin_for_term(CbCtx *c)
{
    SetEvent(c->ev_ready);
    for (;;) {
        void *p = HeapAlloc(GetProcessHeap(), 0, 64);
        if (p) HeapFree(GetProcessHeap(), 0, p);
        Sleep(1);
    }
}

static void run_term_thread(LPTHREAD_START_ROUTINE fn, void *arg, HANDLE ev_ready, const char *label)
{
    ResetEvent(ev_ready);
    HANDLE th = CreateThread(NULL, 0, fn, arg, 0, NULL);
    CHECK(th != NULL, "%s: CreateThread failed", label);
    if (!th) return;
    DWORD w1 = WaitForSingleObject(ev_ready, 4000);
    CHECK(w1 == WAIT_OBJECT_0, "%s: worker did not enter callback (w=%lu)", label, (unsigned long)w1);
    CHECK(TerminateThread(th, 0x42), "%s: TerminateThread failed", label);
    DWORD w2 = WaitForSingleObject(th, 4000);
    CHECK(w2 == WAIT_OBJECT_0, "%s: worker did not exit after TerminateThread (w=%lu)", label, (unsigned long)w2);
    CloseHandle(th);
}

/* =========================================================================
 * 1. DPA_Sort (src/dpa.cpp:374 + src/merge_sort.h:20)
 * ========================================================================= */
typedef void *(WINAPI *pfn_DPA_Create)(int);
typedef int (WINAPI *pfn_DPA_InsertPtr)(void *, int, void *);
typedef int (CALLBACK *pfn_DPA_Compare)(void *, void *, LPARAM);
typedef BOOL (WINAPI *pfn_DPA_Sort)(void *, pfn_DPA_Compare, LPARAM);
typedef void *(WINAPI *pfn_DPA_GetPtr)(void *, INT_PTR);
typedef BOOL (WINAPI *pfn_DPA_Destroy)(void *);

static int CALLBACK dpa_cmp_cb(void *p1, void *p2, LPARAM lp)
{
    CbCtx *c = (CbCtx *)(uintptr_t)lp;
    InterlockedIncrement(&c->calls);
    if (c->mode == 1) RaiseException(EXC_H24A, 0, 0, NULL);
    if (c->mode == 2) cb_spin_for_term(c);
    uintptr_t a = (uintptr_t)p1, b = (uintptr_t)p2;
    return (a < b) ? -1 : (a > b ? 1 : 0);
}

typedef struct {
    pfn_DPA_Sort fn_sort;
    void *hdpa;
    CbCtx ctx;
} DpaTermArg;

static DWORD WINAPI dpa_term_worker(LPVOID arg)
{
    DpaTermArg *a = (DpaTermArg *)arg;
    a->fn_sort(a->hdpa, dpa_cmp_cb, (LPARAM)(uintptr_t)&a->ctx);
    return 0;
}

static void test_dpa_sort(void)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "LoadLibrary(comctl32.dll) failed");
    if (!cc) return;
    pfn_DPA_Create fn_create = (pfn_DPA_Create)GetProcAddress(cc, "DPA_Create");
    if (!fn_create) fn_create = (pfn_DPA_Create)GetProcAddress(cc, (LPCSTR)(uintptr_t)328);
    pfn_DPA_InsertPtr fn_ins = (pfn_DPA_InsertPtr)GetProcAddress(cc, "DPA_InsertPtr");
    if (!fn_ins) fn_ins = (pfn_DPA_InsertPtr)GetProcAddress(cc, (LPCSTR)(uintptr_t)334);
    pfn_DPA_Sort fn_sort = (pfn_DPA_Sort)GetProcAddress(cc, "DPA_Sort");
    if (!fn_sort) fn_sort = (pfn_DPA_Sort)GetProcAddress(cc, (LPCSTR)(uintptr_t)338);
    pfn_DPA_GetPtr fn_get = (pfn_DPA_GetPtr)GetProcAddress(cc, "DPA_GetPtr");
    if (!fn_get) fn_get = (pfn_DPA_GetPtr)GetProcAddress(cc, (LPCSTR)(uintptr_t)332);
    pfn_DPA_Destroy fn_dest = (pfn_DPA_Destroy)GetProcAddress(cc, "DPA_Destroy");
    if (!fn_dest) fn_dest = (pfn_DPA_Destroy)GetProcAddress(cc, (LPCSTR)(uintptr_t)329);
    CHECK(fn_create && fn_ins && fn_sort && fn_get && fn_dest, "DPA exports missing");
    if (!fn_create || !fn_ins || !fn_sort || !fn_get || !fn_dest) return;

    void *hdpa = fn_create(40);
    CHECK(hdpa != NULL, "DPA_Create failed");
    if (!hdpa) return;
    for (int i = 40; i >= 1; i--)
        fn_ins(hdpa, 0x7FFFFFFF, (void *)(uintptr_t)(i * 3));

    /* SEH unwind inside DPA_Sort comparator */
    CbCtx seh_ctx = { 1, NULL, 0 };
    int caught = 0;
    RUN_CATCH(caught, fn_sort(hdpa, dpa_cmp_cb, (LPARAM)(uintptr_t)&seh_ctx));
    CHECK(caught == 1 && g_seh_code == EXC_H24A, "DPA_Sort SEH unwind not caught");

    /* TerminateThread inside DPA_Sort comparator (multiple rounds) */
    DpaTermArg ta;
    ta.fn_sort = fn_sort;
    ta.hdpa = hdpa;
    ta.ctx.mode = 2;
    ta.ctx.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    ta.ctx.calls = 0;
    for (int r = 0; r < 3; r++)
        run_term_thread(dpa_term_worker, &ta, ta.ctx.ev_ready, "DPA_Sort");
    CloseHandle(ta.ctx.ev_ready);

    /* Normal sort afterwards works cleanly */
    CbCtx ok_ctx = { 0, NULL, 0 };
    CHECK(fn_sort(hdpa, dpa_cmp_cb, (LPARAM)(uintptr_t)&ok_ctx), "DPA_Sort normal failed");
    CHECK((uintptr_t)fn_get(hdpa, 0) == 3 && (uintptr_t)fn_get(hdpa, 39) == 120, "DPA_Sort order wrong");
    CHECK(fn_dest(hdpa), "DPA_Destroy failed");
}

/* =========================================================================
 * 2. crypt32: CertEnumSystemStore, CryptEnumOIDInfo, CryptEncodeObjectEx
 * ========================================================================= */
typedef BOOL (WINAPI *pfn_EnumSysCb)(const void *, DWORD, void *, void *, void *);
typedef BOOL (WINAPI *pfn_CertEnumSystemStore)(DWORD, void *, void *, pfn_EnumSysCb);
typedef BOOL (WINAPI *pfn_EnumOidCb)(const void *, void *);
typedef BOOL (WINAPI *pfn_CryptEnumOIDInfo)(DWORD, DWORD, void *, pfn_EnumOidCb);

typedef struct {
    DWORD cbSize;
    void *(WINAPI *pfnAlloc)(size_t);
    void (WINAPI *pfnFree)(void *);
} CryptEncodePara_;
typedef BOOL (WINAPI *pfn_CryptEncodeObjectEx)(DWORD, LPCSTR, const void *, DWORD,
                                               const CryptEncodePara_ *, void *, DWORD *);

static BOOL WINAPI sys_store_cb(const void *name, DWORD flags, void *info, void *res, void *arg)
{
    (void)name; (void)flags; (void)info; (void)res;
    CbCtx *c = (CbCtx *)arg;
    InterlockedIncrement(&c->calls);
    if (c->mode == 1) RaiseException(EXC_H24A, 0, 0, NULL);
    if (c->mode == 2) cb_spin_for_term(c);
    return TRUE;
}

static BOOL WINAPI oid_info_cb(const void *info, void *arg)
{
    (void)info;
    CbCtx *c = (CbCtx *)arg;
    InterlockedIncrement(&c->calls);
    if (c->mode == 1) RaiseException(EXC_H24A, 0, 0, NULL);
    if (c->mode == 2) cb_spin_for_term(c);
    return (c->calls < 4);
}

static CbCtx g_enc_alloc_ctx;
static void *WINAPI crypt_enc_alloc_cb(size_t sz)
{
    InterlockedIncrement(&g_enc_alloc_ctx.calls);
    if (g_enc_alloc_ctx.mode == 1) RaiseException(EXC_H24A, 0, 0, NULL);
    if (g_enc_alloc_ctx.mode == 2) cb_spin_for_term(&g_enc_alloc_ctx);
    return HeapAlloc(GetProcessHeap(), 0, sz);
}
static void WINAPI crypt_enc_free_cb(void *p)
{
    if (p) HeapFree(GetProcessHeap(), 0, p);
}

typedef struct {
    pfn_CertEnumSystemStore fn_sys;
    pfn_CryptEnumOIDInfo fn_oid;
    pfn_CryptEncodeObjectEx fn_enc;
    CbCtx ctx;
} CryptTermArg;

static DWORD WINAPI crypt_sys_term_worker(LPVOID arg)
{
    CryptTermArg *a = (CryptTermArg *)arg;
    a->fn_sys(0x00010000u /* CERT_SYSTEM_STORE_CURRENT_USER */, NULL, &a->ctx, sys_store_cb);
    return 0;
}

static DWORD WINAPI crypt_oid_term_worker(LPVOID arg)
{
    CryptTermArg *a = (CryptTermArg *)arg;
    a->fn_oid(0, 0, &a->ctx, oid_info_cb);
    return 0;
}

static DWORD WINAPI crypt_enc_term_worker(LPVOID arg)
{
    CryptTermArg *a = (CryptTermArg *)arg;
    CryptEncodePara_ ep = { sizeof(ep), crypt_enc_alloc_cb, crypt_enc_free_cb };
    DWORD val = 12345u;
    void *out = NULL;
    DWORD cb = 0;
    /* X509_INTEGER = (LPCSTR)27, CRYPT_ENCODE_ALLOC_FLAG = 0x8000 */
    a->fn_enc(1 /* X509_ASN_ENCODING */, (LPCSTR)(uintptr_t)27, &val, 0x8000u, &ep, &out, &cb);
    return 0;
}

static void test_crypt32_unwind_and_term(void)
{
    HMODULE c32 = LoadLibraryA("crypt32.dll");
    CHECK(c32 != NULL, "LoadLibrary(crypt32.dll) failed");
    if (!c32) return;
    pfn_CertEnumSystemStore fn_sys = (pfn_CertEnumSystemStore)GetProcAddress(c32, "CertEnumSystemStore");
    pfn_CryptEnumOIDInfo fn_oid = (pfn_CryptEnumOIDInfo)GetProcAddress(c32, "CryptEnumOIDInfo");
    pfn_CryptEncodeObjectEx fn_enc = (pfn_CryptEncodeObjectEx)GetProcAddress(c32, "CryptEncodeObjectEx");
    CHECK(fn_sys && fn_oid && fn_enc, "crypt32 exports missing");
    if (!fn_sys || !fn_oid || !fn_enc) return;

    /* CertEnumSystemStore: SEH + TerminateThread + normal */
    CbCtx c = { 1, NULL, 0 };
    int caught = 0;
    RUN_CATCH(caught, fn_sys(0x00010000u, NULL, &c, sys_store_cb));
    CHECK(caught == 1 && g_seh_code == EXC_H24A, "CertEnumSystemStore SEH not caught");

    CryptTermArg ta = { fn_sys, fn_oid, fn_enc, { 2, CreateEventW(NULL, TRUE, FALSE, NULL), 0 } };
    run_term_thread(crypt_sys_term_worker, &ta, ta.ctx.ev_ready, "CertEnumSystemStore");

    c.mode = 0; c.calls = 0;
    CHECK(fn_sys(0x00010000u, NULL, &c, sys_store_cb) && c.calls >= 1, "CertEnumSystemStore normal failed");

    /* CryptEnumOIDInfo: SEH + TerminateThread + normal */
    c.mode = 1; c.calls = 0;
    RUN_CATCH(caught, fn_oid(0, 0, &c, oid_info_cb));
    CHECK(caught == 1 && g_seh_code == EXC_H24A, "CryptEnumOIDInfo SEH not caught");

    run_term_thread(crypt_oid_term_worker, &ta, ta.ctx.ev_ready, "CryptEnumOIDInfo");

    c.mode = 0; c.calls = 0;
    fn_oid(0, 0, &c, oid_info_cb);
    CHECK(c.calls >= 1, "CryptEnumOIDInfo normal got 0 callbacks");

    /* CryptEncodeObjectEx custom pfnAlloc: SEH + TerminateThread + normal */
    CryptEncodePara_ ep = { sizeof(ep), crypt_enc_alloc_cb, crypt_enc_free_cb };
    DWORD val = 12345u;
    void *out = NULL;
    DWORD cb = 0;
    g_enc_alloc_ctx.mode = 1;
    g_enc_alloc_ctx.ev_ready = NULL;
    g_enc_alloc_ctx.calls = 0;
    RUN_CATCH(caught, fn_enc(1, (LPCSTR)(uintptr_t)27, &val, 0x8000u, &ep, &out, &cb));
    CHECK(caught == 1 && g_seh_code == EXC_H24A, "CryptEncodeObjectEx pfnAlloc SEH not caught");

    g_enc_alloc_ctx.mode = 2;
    g_enc_alloc_ctx.ev_ready = ta.ctx.ev_ready;
    g_enc_alloc_ctx.calls = 0;
    run_term_thread(crypt_enc_term_worker, &ta, ta.ctx.ev_ready, "CryptEncodeObjectEx");

    g_enc_alloc_ctx.mode = 0;
    g_enc_alloc_ctx.calls = 0;
    out = NULL; cb = 0;
    CHECK(fn_enc(1, (LPCSTR)(uintptr_t)27, &val, 0x8000u, &ep, &out, &cb) && out != NULL && cb > 0,
          "CryptEncodeObjectEx normal failed");
    if (out) HeapFree(GetProcessHeap(), 0, out);

    CloseHandle(ta.ctx.ev_ready);
}

/* =========================================================================
 * 3. ntdll Rtl*RangeList (src/ntdll_rtl_range.cpp:471, 532)
 * ========================================================================= */
typedef struct {
    LIST_ENTRY ListHead;
    ULONG Flags;
    ULONG Count;
    ULONG Stamp;
} RTL_RANGE_LIST_T;

typedef BOOLEAN (WINAPI *pfn_RangeConflict)(void *, void *);
typedef void (WINAPI *pfn_RtlInitializeRangeList)(RTL_RANGE_LIST_T *);
typedef void (WINAPI *pfn_RtlFreeRangeList)(RTL_RANGE_LIST_T *);
typedef LONG (WINAPI *pfn_RtlAddRange)(RTL_RANGE_LIST_T *, ULONGLONG, ULONGLONG, UCHAR, ULONG, void *, void *);
typedef LONG (WINAPI *pfn_RtlIsRangeAvailable)(RTL_RANGE_LIST_T *, ULONGLONG, ULONGLONG, ULONG, UCHAR,
                                               void *, pfn_RangeConflict, BOOLEAN *);
typedef LONG (WINAPI *pfn_RtlFindRange)(RTL_RANGE_LIST_T *, ULONGLONG, ULONGLONG, ULONG, ULONG, ULONG,
                                        UCHAR, void *, pfn_RangeConflict, ULONGLONG *);

static BOOLEAN WINAPI range_conflict_cb(void *ctx, void *range)
{
    (void)range;
    CbCtx *c = (CbCtx *)ctx;
    InterlockedIncrement(&c->calls);
    if (c->mode == 1) RaiseException(EXC_H24A, 0, 0, NULL);
    if (c->mode == 2) cb_spin_for_term(c);
    return FALSE; /* conflict persists */
}

typedef struct {
    pfn_RtlIsRangeAvailable fn_avail;
    pfn_RtlFindRange fn_find;
    RTL_RANGE_LIST_T *rl;
    CbCtx ctx;
} RangeTermArg;

static DWORD WINAPI range_avail_term_worker(LPVOID arg)
{
    RangeTermArg *a = (RangeTermArg *)arg;
    BOOLEAN av = FALSE;
    a->fn_avail(a->rl, 0, 1000, 0, 0, &a->ctx, range_conflict_cb, &av);
    return 0;
}

static DWORD WINAPI range_find_term_worker(LPVOID arg)
{
    RangeTermArg *a = (RangeTermArg *)arg;
    ULONGLONG st = 0;
    a->fn_find(a->rl, 0, 2000, 100, 1, 0, 0, &a->ctx, range_conflict_cb, &st);
    return 0;
}

static void test_rtl_range_list(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle(ntdll.dll) failed");
    if (!nt) return;
    pfn_RtlInitializeRangeList fn_init = (pfn_RtlInitializeRangeList)GetProcAddress(nt, "RtlInitializeRangeList");
    pfn_RtlFreeRangeList fn_free = (pfn_RtlFreeRangeList)GetProcAddress(nt, "RtlFreeRangeList");
    pfn_RtlAddRange fn_add = (pfn_RtlAddRange)GetProcAddress(nt, "RtlAddRange");
    pfn_RtlIsRangeAvailable fn_avail = (pfn_RtlIsRangeAvailable)GetProcAddress(nt, "RtlIsRangeAvailable");
    pfn_RtlFindRange fn_find = (pfn_RtlFindRange)GetProcAddress(nt, "RtlFindRange");
    CHECK(fn_init && fn_free && fn_add && fn_avail && fn_find, "Rtl*RangeList exports missing");
    if (!fn_init || !fn_free || !fn_add || !fn_avail || !fn_find) return;

    RTL_RANGE_LIST_T rl;
    memset(&rl, 0, sizeof(rl));
    fn_init(&rl);
    /* Insert 24 ranges in [0, 239] so >16 overlaps allocate malloc heap_snap */
    for (ULONGLONG i = 0; i < 24; i++) {
        LONG st = fn_add(&rl, i * 10, i * 10 + 9, 0, 0, NULL, (void *)(uintptr_t)(i + 1));
        CHECK(st == 0, "RtlAddRange %llu failed: 0x%lx", (unsigned long long)i, (unsigned long)st);
    }

    /* RtlIsRangeAvailable: SEH + TerminateThread + normal */
    CbCtx c = { 1, NULL, 0 };
    BOOLEAN av = TRUE;
    int caught = 0;
    RUN_CATCH(caught, fn_avail(&rl, 0, 500, 0, 0, &c, range_conflict_cb, &av));
    CHECK(caught == 1 && g_seh_code == EXC_H24A, "RtlIsRangeAvailable SEH not caught");

    RangeTermArg ta = { fn_avail, fn_find, &rl, { 2, CreateEventW(NULL, TRUE, FALSE, NULL), 0 } };
    run_term_thread(range_avail_term_worker, &ta, ta.ctx.ev_ready, "RtlIsRangeAvailable");

    c.mode = 0; c.calls = 0; av = TRUE;
    CHECK(fn_avail(&rl, 0, 500, 0, 0, &c, range_conflict_cb, &av) == 0 && !av,
          "RtlIsRangeAvailable normal failed");

    /* RtlFindRange: SEH + TerminateThread + normal */
    c.mode = 1; c.calls = 0;
    ULONGLONG found = 0;
    RUN_CATCH(caught, fn_find(&rl, 0, 2000, 500, 1, 0, 0, &c, range_conflict_cb, &found));
    CHECK(caught == 1 && g_seh_code == EXC_H24A, "RtlFindRange SEH not caught");

    run_term_thread(range_find_term_worker, &ta, ta.ctx.ev_ready, "RtlFindRange");

    c.mode = 0; c.calls = 0; found = 0;
    CHECK(fn_find(&rl, 0, 2000, 100, 1, 0, 0, &c, range_conflict_cb, &found) == 0 && found == 240,
          "RtlFindRange normal failed: found=%llu", (unsigned long long)found);

    CloseHandle(ta.ctx.ev_ready);
    fn_free(&rl);
}

/* =========================================================================
 * 4. mmioOpenA (src/mmio.cpp:665) & acmDriverAddW (src/msacm.cpp:1625)
 * ========================================================================= */
typedef LPMMIOPROC (WINAPI *pfn_mmioInstallIOProcA)(FOURCC, LPMMIOPROC, DWORD);
typedef HMMIO (WINAPI *pfn_mmioOpenA)(LPSTR, LPMMIOINFO, DWORD);
typedef MMRESULT (WINAPI *pfn_mmioClose)(HMMIO, UINT);

static CbCtx g_mmio_ctx;
static LRESULT CALLBACK h24a_mmio_proc(LPSTR lpmmioinfo, UINT uMsg, LPARAM lParam1, LPARAM lParam2)
{
    (void)lpmmioinfo; (void)lParam1; (void)lParam2;
    if (uMsg == MMIOM_OPEN) {
        InterlockedIncrement(&g_mmio_ctx.calls);
        if (g_mmio_ctx.mode == 1) RaiseException(EXC_H24A, 0, 0, NULL);
        if (g_mmio_ctx.mode == 2) cb_spin_for_term(&g_mmio_ctx);
        return MMSYSERR_NOERROR;
    }
    if (uMsg == MMIOM_CLOSE) return 0;
    return 0;
}

static DWORD WINAPI mmio_term_worker(LPVOID arg)
{
    pfn_mmioOpenA fn_open = (pfn_mmioOpenA)arg;
    char path[] = "test.H24A+dummy";
    fn_open(path, NULL, MMIO_READ);
    return 0;
}

typedef LRESULT (WINAPI *pfn_AcmDrvProc)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM);
typedef MMRESULT (WINAPI *pfn_acmDriverAddW)(HANDLE *, HINSTANCE, LPARAM, DWORD, DWORD);

static CbCtx g_acm_ctx;
static LRESULT WINAPI h24a_acm_drv_proc(DWORD_PTR id, HANDLE h, UINT msg, LPARAM l1, LPARAM l2)
{
    (void)id; (void)h; (void)l1; (void)l2;
    if (msg == 0x0001 /* DRV_LOAD */ || msg == 0x0002 /* DRV_ENABLE */) return 1;
    if (msg == 0x0003 /* DRV_OPEN */) {
        InterlockedIncrement(&g_acm_ctx.calls);
        if (g_acm_ctx.mode == 1) RaiseException(EXC_H24A, 0, 0, NULL);
        if (g_acm_ctx.mode == 2) cb_spin_for_term(&g_acm_ctx);
        return 0; /* refuse open cleanly */
    }
    return 0;
}

static DWORD WINAPI acm_term_worker(LPVOID arg)
{
    pfn_acmDriverAddW fn_add = (pfn_acmDriverAddW)arg;
    HANDLE hadid = NULL;
    fn_add(&hadid, GetModuleHandleW(NULL), (LPARAM)(uintptr_t)h24a_acm_drv_proc, 0, 3 /* ACM_DRIVERADDF_FUNCTION */);
    return 0;
}

static void test_mmio_and_acm(void)
{
    HMODULE wm = LoadLibraryA("winmm.dll");
    CHECK(wm != NULL, "LoadLibrary(winmm.dll) failed");
    if (wm) {
        pfn_mmioInstallIOProcA fn_inst = (pfn_mmioInstallIOProcA)GetProcAddress(wm, "mmioInstallIOProcA");
        pfn_mmioOpenA fn_open = (pfn_mmioOpenA)GetProcAddress(wm, "mmioOpenA");
        pfn_mmioClose fn_close = (pfn_mmioClose)GetProcAddress(wm, "mmioClose");
        CHECK(fn_inst && fn_open && fn_close, "mmio exports missing");
        if (fn_inst && fn_open && fn_close) {
            FOURCC fcc = mmioFOURCC('H', '2', '4', 'A');
            CHECK(fn_inst(fcc, h24a_mmio_proc, MMIO_INSTALLPROC) != NULL, "mmioInstallIOProcA failed");

            g_mmio_ctx.mode = 1; g_mmio_ctx.ev_ready = NULL; g_mmio_ctx.calls = 0;
            char path[] = "test.H24A+dummy";
            int caught = 0;
            RUN_CATCH(caught, fn_open(path, NULL, MMIO_READ));
            CHECK(caught == 1 && g_seh_code == EXC_H24A, "mmioOpenA SEH not caught");

            g_mmio_ctx.mode = 2;
            g_mmio_ctx.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
            g_mmio_ctx.calls = 0;
            run_term_thread(mmio_term_worker, (void *)fn_open, g_mmio_ctx.ev_ready, "mmioOpenA");
            CloseHandle(g_mmio_ctx.ev_ready);

            g_mmio_ctx.mode = 0; g_mmio_ctx.calls = 0;
            HMMIO hm = fn_open(path, NULL, MMIO_READ);
            CHECK(hm != NULL && g_mmio_ctx.calls == 1, "mmioOpenA normal failed");
            if (hm) CHECK(fn_close(hm, 0) == 0, "mmioClose failed");
            fn_inst(fcc, NULL, MMIO_REMOVEPROC);
        }
    }

    HMODULE acm = LoadLibraryA("msacm32.dll");
    CHECK(acm != NULL, "LoadLibrary(msacm32.dll) failed");
    if (acm) {
        pfn_acmDriverAddW fn_add = (pfn_acmDriverAddW)GetProcAddress(acm, "acmDriverAddW");
        CHECK(fn_add != NULL, "acmDriverAddW missing");
        if (fn_add) {
            HANDLE hadid = NULL;
            g_acm_ctx.mode = 1; g_acm_ctx.ev_ready = NULL; g_acm_ctx.calls = 0;
            int caught = 0;
            RUN_CATCH(caught, fn_add(&hadid, GetModuleHandleW(NULL),
                                     (LPARAM)(uintptr_t)h24a_acm_drv_proc, 0, 3));
            CHECK(caught == 1 && g_seh_code == EXC_H24A, "acmDriverAddW SEH not caught");

            g_acm_ctx.mode = 2;
            g_acm_ctx.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
            g_acm_ctx.calls = 0;
            run_term_thread(acm_term_worker, (void *)fn_add, g_acm_ctx.ev_ready, "acmDriverAddW");
            CloseHandle(g_acm_ctx.ev_ready);

            g_acm_ctx.mode = 0; g_acm_ctx.calls = 0;
            MMRESULT mr = fn_add(&hadid, GetModuleHandleW(NULL), (LPARAM)(uintptr_t)h24a_acm_drv_proc, 0, 3);
            CHECK(mr != MMSYSERR_NOERROR && g_acm_ctx.calls == 1, "acmDriverAddW normal refuse failed: mr=%u", mr);
        }
    }
}

/* =========================================================================
 * 5. DirectDrawEnumerateA (src/ddraw.cpp:6907)
 * ========================================================================= */
typedef BOOL (WINAPI *pfn_DDEnumCbA)(void *, LPSTR, LPSTR, LPVOID);
typedef HRESULT (WINAPI *pfn_DirectDrawEnumerateA)(pfn_DDEnumCbA, LPVOID);

static BOOL WINAPI dd_enum_cb(void *guid, LPSTR desc, LPSTR name, LPVOID ctx)
{
    (void)guid; (void)desc; (void)name;
    CbCtx *c = (CbCtx *)ctx;
    InterlockedIncrement(&c->calls);
    if (c->mode == 1) RaiseException(EXC_H24A, 0, 0, NULL);
    if (c->mode == 2) cb_spin_for_term(c);
    return TRUE;
}

typedef struct {
    pfn_DirectDrawEnumerateA fn_enum;
    CbCtx ctx;
} DdTermArg;

static DWORD WINAPI dd_term_worker(LPVOID arg)
{
    DdTermArg *a = (DdTermArg *)arg;
    a->fn_enum(dd_enum_cb, &a->ctx);
    return 0;
}

static void test_ddraw_enum(void)
{
    HMODULE dd = LoadLibraryA("ddraw.dll");
    CHECK(dd != NULL, "LoadLibrary(ddraw.dll) failed");
    if (!dd) return;
    pfn_DirectDrawEnumerateA fn_enum = (pfn_DirectDrawEnumerateA)GetProcAddress(dd, "DirectDrawEnumerateA");
    CHECK(fn_enum != NULL, "DirectDrawEnumerateA missing");
    if (!fn_enum) return;

    CbCtx c = { 1, NULL, 0 };
    int caught = 0;
    RUN_CATCH(caught, fn_enum(dd_enum_cb, &c));
    CHECK(caught == 1 && g_seh_code == EXC_H24A, "DirectDrawEnumerateA SEH not caught");

    DdTermArg ta = { fn_enum, { 2, CreateEventW(NULL, TRUE, FALSE, NULL), 0 } };
    run_term_thread(dd_term_worker, &ta, ta.ctx.ev_ready, "DirectDrawEnumerateA");
    CloseHandle(ta.ctx.ev_ready);

    c.mode = 0; c.calls = 0;
    CHECK(fn_enum(dd_enum_cb, &c) == 0 && c.calls >= 1, "DirectDrawEnumerateA normal failed");
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, h24a_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler failed");

    test_dpa_sort();
    test_crypt32_unwind_and_term();
    test_rtl_range_list();
    test_mmio_and_acm();
    test_ddraw_enum();

    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails == 0) {
        printf("TEST_H24_UNWIND_A_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H24_UNWIND_A_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
