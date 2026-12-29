/*
 * test_h29_core_iocp_nls_1440.c — Bug Hunt 29 & 30 Core/IOCP/Session/NLS/KernelBase regressions:
 *   1. H29-CMC-02 #1/#2: GetDynamicTimeZoneInformation & WTSIsChildSessionsEnabled bad/racing ptrs (no mutex deadlock)
 *   2. H29-NSRS-02 #2:   WindowsCreateStringReference/DuplicateString/CompareStringOrdinal/ConcatString bad ptrs
 *   3. H29-CMC-08 #2:    PcwRegisterCounterSet/PcwCreateQuery/PcwCreateNotifier bad handle out rollback + name unpin
 *   4. H30-CORE-02:      IOCP GetQueuedCompletionStatus(Ex) & NtRemoveIoCompletion(Ex) (count > 64) TerminateThread leak test
 *   5. H30-CORE-03:      RtlCreateUserStack bad INITIAL_TEB rollback
 *   6. H30-CORE-05:      CompareStringA/LCMapStringA/GetStringTypeExA/GetDateFormatA/GetTimeFormatA long-string paths
 *   7. H30-CORE-06:      GetDurationFormatEx (>2048), NlsDispatchAnsiEnumProc (>1024), DeriveCapabilitySidsFromName (>1024)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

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

typedef LONG NTSTATUS_;
#define ST_SUCCESS          ((NTSTATUS_)0x00000000L)
#define ST_ACCESS_VIOLATION ((NTSTATUS_)0xC0000005L)

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct {
    union { NTSTATUS_ Status; void *Pointer; };
    ULONG_PTR Information;
} IOSB_;

static void init_us(USTR_ *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (PWSTR)(uintptr_t)s;
}

static DWORD get_handle_count(void)
{
    DWORD cnt = 0;
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &cnt), "GetProcessHandleCount err=%lu", GetLastError());
    return cnt;
}

typedef struct {
    void *page;
    volatile LONG stop;
    volatile LONG started;
} FlipCtx;

static DWORD WINAPI page_flipper_thread(void *arg)
{
    FlipCtx *ctx = (FlipCtx *)arg;
    InterlockedExchange(&ctx->started, 1);
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        VirtualProtect(ctx->page, 4096, PAGE_READONLY, &oldp);
        SwitchToThread();
        VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
        SwitchToThread();
    }
    VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static HANDLE start_flipper(FlipCtx *ctx, void *page)
{
    ctx->page = page;
    ctx->stop = 0;
    ctx->started = 0;
    HANDLE t = CreateThread(NULL, 0, page_flipper_thread, ctx, 0, NULL);
    while (t && !InterlockedCompareExchange(&ctx->started, 0, 0)) SwitchToThread();
    return t;
}

static void stop_flipper(FlipCtx *ctx, HANDLE t)
{
    InterlockedExchange(&ctx->stop, 1);
    if (t) {
        WaitForSingleObject(t, 5000);
        CloseHandle(t);
    }
    DWORD oldp = 0;
    VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
}

/* ============================================================================
 * 1. H29-CMC-02 #1: GetDynamicTimeZoneInformation bad/racing ptr (no g_dtz_lock deadlock)
 * ============================================================================ */
static void test_dtz_no_deadlock(HMODULE k32, HMODULE kb, void *ro, void *na, void *rw)
{
    typedef DWORD (WINAPI *gdtz_fn)(DYNAMIC_TIME_ZONE_INFORMATION *);
    typedef BOOL  (WINAPI *sdtz_fn)(const DYNAMIC_TIME_ZONE_INFORMATION *);
    gdtz_fn pGet = (gdtz_fn)(void *)GetProcAddress(k32, "GetDynamicTimeZoneInformation");
    sdtz_fn pSet = (sdtz_fn)(void *)GetProcAddress(kb, "SetDynamicTimeZoneInformation");
    if (!pSet) pSet = (sdtz_fn)(void *)GetProcAddress(k32, "SetDynamicTimeZoneInformation");
    CHECK(pGet && pSet, "Get/SetDynamicTimeZoneInformation missing");
    if (!pGet || !pSet) return;

    DYNAMIC_TIME_ZONE_INFORMATION orig, custom, verify;
    memset(&orig, 0, sizeof orig);
    DWORD orig_r = pGet(&orig);
    CHECK(orig_r != (DWORD)-1, "initial GetDynamicTimeZoneInformation failed err=%lu", GetLastError());

    memset(&custom, 0, sizeof custom);
    custom.Bias = 60;
    wcscpy(custom.StandardName, L"TestStd");
    wcscpy(custom.DaylightName, L"TestDst");
    wcscpy(custom.TimeZoneKeyName, L"UTC");
    custom.DynamicDaylightTimeDisabled = TRUE;
    CHECK(pSet(&custom), "SetDynamicTimeZoneInformation failed err=%lu", GetLastError());

    SetLastError(0);
    CHECK(pGet(NULL) == (DWORD)-1 && GetLastError() == ERROR_INVALID_PARAMETER,
          "DTZ(NULL) err=%lu", GetLastError());
    SetLastError(0);
    CHECK(pGet((DYNAMIC_TIME_ZONE_INFORMATION *)ro) == (DWORD)-1 && GetLastError() == ERROR_NOACCESS,
          "DTZ(RO) err=%lu", GetLastError());
    SetLastError(0);
    CHECK(pGet((DYNAMIC_TIME_ZONE_INFORMATION *)na) == (DWORD)-1 && GetLastError() == ERROR_NOACCESS,
          "DTZ(NA) err=%lu", GetLastError());

    FlipCtx fc;
    HANDLE ft = start_flipper(&fc, rw);
    int faults = 0, oks = 0;
    for (int i = 0; i < 400; i++) {
        DWORD r = pGet((DYNAMIC_TIME_ZONE_INFORMATION *)rw);
        if (r == (DWORD)-1) faults++;
        else oks++;
    }
    stop_flipper(&fc, ft);
    CHECK(oks + faults == 400, "DTZ race completed (%d ok, %d fault)", oks, faults);

    /* Must not have deadlocked g_dtz_lock */
    memset(&verify, 0, sizeof verify);
    CHECK(pGet(&verify) != (DWORD)-1 && verify.Bias == 60,
          "post-race GetDynamicTimeZoneInformation bias=%ld err=%lu", (long)verify.Bias, GetLastError());

    /* Restore original */
    pSet(&orig);
}

/* ============================================================================
 * 2. H29-CMC-02 #2: WTSIsChildSessionsEnabled bad/racing ptr (no wts_srv_lock deadlock)
 * ============================================================================ */
static void test_wts_child_sessions_no_deadlock(void *ro, void *na, void *rw)
{
    HMODULE wts = LoadLibraryA("wtsapi32.dll");
    CHECK(wts != NULL, "LoadLibrary(wtsapi32.dll) failed err=%lu", GetLastError());
    if (!wts) return;
    typedef BOOL (WINAPI *wts_en_fn)(BOOL *);
    wts_en_fn pIsEn = (wts_en_fn)(void *)GetProcAddress(wts, "WTSIsChildSessionsEnabled");
    CHECK(pIsEn != NULL, "WTSIsChildSessionsEnabled missing");
    if (!pIsEn) { FreeLibrary(wts); return; }

    CHECK(!pIsEn(NULL), "WTSIsChildSessionsEnabled(NULL) should fail");
    CHECK(!pIsEn((BOOL *)ro), "WTSIsChildSessionsEnabled(RO) should fail");
    CHECK(!pIsEn((BOOL *)na), "WTSIsChildSessionsEnabled(NA) should fail");

    FlipCtx fc;
    HANDLE ft = start_flipper(&fc, rw);
    for (int i = 0; i < 400; i++) {
        (void)pIsEn((BOOL *)rw);
    }
    stop_flipper(&fc, ft);

    /* Must not have deadlocked wts_srv_lock */
    BOOL en = 123;
    CHECK(pIsEn(&en) && (en == TRUE || en == FALSE),
          "post-race WTSIsChildSessionsEnabled failed en=%d err=%lu", en, GetLastError());
    FreeLibrary(wts);
}

/* ============================================================================
 * 3. H29-NSRS-02 #2: Windows*String* bad pointers & rollback
 * ============================================================================ */
typedef void *HSTR_T;
typedef struct {
    uint32_t flags;
    uint32_t len;
    uint32_t reserved[2];
    const WCHAR *buf;
} HSTR_HDR_T;

static void test_hstring_probes(void *ro, void *na, void *rw)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary(combase.dll) failed err=%lu", GetLastError());
    if (!cb) return;

    typedef HRESULT (WINAPI *fn_create)(const WCHAR *, uint32_t, HSTR_T *);
    typedef HRESULT (WINAPI *fn_createref)(const WCHAR *, uint32_t, void *, HSTR_T *);
    typedef HRESULT (WINAPI *fn_dup)(HSTR_T, HSTR_T *);
    typedef HRESULT (WINAPI *fn_del)(HSTR_T);
    typedef HRESULT (WINAPI *fn_cmp)(HSTR_T, HSTR_T, int32_t *);
    typedef HRESULT (WINAPI *fn_cat)(HSTR_T, HSTR_T, HSTR_T *);
    typedef const WCHAR *(WINAPI *fn_raw)(HSTR_T, uint32_t *);

    fn_create    pCreate    = (fn_create)(void *)GetProcAddress(cb, "WindowsCreateString");
    fn_createref pCreateRef = (fn_createref)(void *)GetProcAddress(cb, "WindowsCreateStringReference");
    fn_dup       pDup       = (fn_dup)(void *)GetProcAddress(cb, "WindowsDuplicateString");
    fn_del       pDel       = (fn_del)(void *)GetProcAddress(cb, "WindowsDeleteString");
    fn_cmp       pCmp       = (fn_cmp)(void *)GetProcAddress(cb, "WindowsCompareStringOrdinal");
    fn_cat       pCat       = (fn_cat)(void *)GetProcAddress(cb, "WindowsConcatString");
    fn_raw       pRaw       = (fn_raw)(void *)GetProcAddress(cb, "WindowsGetStringRawBuffer");
    CHECK(pCreate && pCreateRef && pDup && pDel && pCmp && pCat && pRaw, "HSTRING exports missing");
    if (!pCreate || !pCreateRef || !pDup || !pDel || !pCmp || !pCat || !pRaw) { FreeLibrary(cb); return; }

    HSTR_HDR_T hdr;
    HSTR_T s1 = NULL, s2 = NULL, sref = NULL, sout = NULL;
    CHECK(pCreate(L"alpha", 5, &s1) == S_OK && s1 != NULL, "WindowsCreateString alpha");
    CHECK(pCreate(L"beta", 4, &s2) == S_OK && s2 != NULL, "WindowsCreateString beta");

    /* WindowsCreateStringReference bad ptrs */
    CHECK(pCreateRef(L"abc", 3, &hdr, (HSTR_T *)ro) == E_POINTER, "CreateRef(out=RO)");
    CHECK(pCreateRef(L"abc", 3, &hdr, (HSTR_T *)na) == E_POINTER, "CreateRef(out=NA)");
    CHECK(pCreateRef(L"abc", 3, ro, &sref) == E_POINTER, "CreateRef(hdr=RO)");
    CHECK(pCreateRef(L"abc", 3, na, &sref) == E_POINTER, "CreateRef(hdr=NA)");
    CHECK(pCreateRef((const WCHAR *)na, 3, &hdr, &sref) == E_POINTER, "CreateRef(s=NA, n=3)");
    CHECK(pCreateRef((const WCHAR *)na, 0, &hdr, &sref) == E_POINTER, "CreateRef(s=NA, n=0)");
    CHECK(pCreateRef(L"abc", 3, &hdr, &sref) == S_OK && sref == (HSTR_T)&hdr, "CreateRef valid");

    /* WindowsDuplicateString bad ptrs */
    CHECK(pDup(s1, (HSTR_T *)ro) == E_POINTER, "Dup(out=RO)");
    CHECK(pDup(s1, (HSTR_T *)na) == E_POINTER, "Dup(out=NA)");
    CHECK(pDup((HSTR_T)na, &sout) == E_POINTER, "Dup(h=NA)");
    CHECK(pDup((HSTR_T)ro, &sout) == E_POINTER, "Dup(h=RO non-ref)");
    CHECK(pDup(sref, &sout) == S_OK && sout != NULL && sout != sref, "Dup(ref) valid");
    pDel(sout); sout = NULL;

    /* WindowsCompareStringOrdinal bad ptrs */
    int32_t cmp = 99;
    CHECK(pCmp(s1, s2, (int32_t *)ro) == E_POINTER, "Cmp(r=RO)");
    CHECK(pCmp(s1, s2, (int32_t *)na) == E_POINTER, "Cmp(r=NA)");
    CHECK(pCmp((HSTR_T)na, s2, &cmp) == E_POINTER, "Cmp(a=NA)");
    CHECK(pCmp(s1, (HSTR_T)na, &cmp) == E_POINTER, "Cmp(b=NA)");
    HSTR_HDR_T bad_hdr = { 1, 4, { 0, 0 }, (const WCHAR *)na };
    CHECK(pCmp((HSTR_T)&bad_hdr, s2, &cmp) == E_POINTER, "Cmp(a.buf=NA)");
    CHECK(pCmp(s1, (HSTR_T)&bad_hdr, &cmp) == E_POINTER, "Cmp(b.buf=NA)");
    CHECK(pCmp(s1, s2, &cmp) == S_OK && cmp < 0, "Cmp(alpha, beta) < 0");
    CHECK(pCmp(s1, s1, &cmp) == S_OK && cmp == 0, "Cmp(alpha, alpha) == 0");

    /* WindowsConcatString bad ptrs + concurrent flip */
    CHECK(pCat(s1, s2, (HSTR_T *)ro) == E_POINTER, "Cat(out=RO)");
    CHECK(pCat(s1, s2, (HSTR_T *)na) == E_POINTER, "Cat(out=NA)");
    CHECK(pCat((HSTR_T)na, s2, &sout) == E_POINTER, "Cat(a=NA)");
    CHECK(pCat(s1, (HSTR_T)na, &sout) == E_POINTER, "Cat(b=NA)");
    CHECK(pCat(s1, s2, &sout) == S_OK && sout != NULL, "Cat valid");
    uint32_t rlen = 0;
    const WCHAR *raw = pRaw(sout, &rlen);
    CHECK(rlen == 9 && wcscmp(raw, L"alphabeta") == 0, "Cat content mismatch len=%u", rlen);
    pDel(sout); sout = NULL;

    FlipCtx fc;
    HANDLE ft = start_flipper(&fc, rw);
    for (int i = 0; i < 300; i++) {
        HSTR_T *slot = (HSTR_T *)rw;
        HRESULT hr = pCat(s1, s2, slot);
        if (hr == S_OK) {
            /* Safe read once flipper isn't blocking, or temporarily make RW after stopping;
             * actually slot might flip to RO (still readable!). */
            HSTR_T h = *slot;
            if (h) pDel(h);
        }
        hr = pDup(s1, slot);
        if (hr == S_OK) {
            HSTR_T h = *slot;
            if (h) pDel(h);
        }
    }
    stop_flipper(&fc, ft);

    pDel(s1);
    pDel(s2);
    FreeLibrary(cb);
}

/* ============================================================================
 * 4. H29-CMC-08 #2: PcwRegisterCounterSet / PcwCreateQuery / PcwCreateNotifier rollback
 * ============================================================================ */
static void test_pcw_rollback(HMODULE kb, HMODULE nt, void *ro, void *na, void *rw)
{
    typedef NTSTATUS_ (WINAPI *fn_reg)(HANDLE *, const USTR_ *, const void *);
    typedef NTSTATUS_ (WINAPI *fn_qry)(HANDLE *, const void *);
    typedef NTSTATUS_ (WINAPI *fn_not)(HANDLE *, const USTR_ *);

    fn_reg pReg = (fn_reg)(void *)GetProcAddress(kb, "PcwRegisterCounterSet");
    if (!pReg) pReg = (fn_reg)(void *)GetProcAddress(nt, "PcwRegisterCounterSet");
    fn_qry pQry = (fn_qry)(void *)GetProcAddress(kb, "PcwCreateQuery");
    if (!pQry) pQry = (fn_qry)(void *)GetProcAddress(nt, "PcwCreateQuery");
    fn_not pNot = (fn_not)(void *)GetProcAddress(kb, "PcwCreateNotifier");
    if (!pNot) pNot = (fn_not)(void *)GetProcAddress(nt, "PcwCreateNotifier");
    CHECK(pReg && pQry && pNot, "PCW exports missing");
    if (!pReg || !pQry || !pNot) return;

    USTR_ cname, nname;
    init_us(&cname, L"H29TestCounterSet_Rollback");
    init_us(&nname, L"H29TestNotifier_Rollback");

    DWORD h0 = get_handle_count();

    /* Direct bad output pointers */
    CHECK(pReg((HANDLE *)ro, &cname, NULL) == ST_ACCESS_VIOLATION, "PcwRegisterCounterSet(RO)");
    CHECK(pReg((HANDLE *)na, &cname, NULL) == ST_ACCESS_VIOLATION, "PcwRegisterCounterSet(NA)");
    CHECK(pQry((HANDLE *)ro, NULL) == ST_ACCESS_VIOLATION, "PcwCreateQuery(RO)");
    CHECK(pQry((HANDLE *)na, NULL) == ST_ACCESS_VIOLATION, "PcwCreateQuery(NA)");
    CHECK(pNot((HANDLE *)ro, &nname) == ST_ACCESS_VIOLATION, "PcwCreateNotifier(RO)");
    CHECK(pNot((HANDLE *)na, &nname) == ST_ACCESS_VIOLATION, "PcwCreateNotifier(NA)");

    /* Concurrent VirtualProtect race to hit post-tt_handle_alloc tt_poke_copy rollback */
    FlipCtx fc;
    HANDLE ft = start_flipper(&fc, rw);
    for (int i = 0; i < 400; i++) {
        HANDLE *slot = (HANDLE *)rw;
        if (pReg(slot, &cname, NULL) == ST_SUCCESS) {
            HANDLE h = *slot;
            if (h) CloseHandle(h);
        }
        if (pQry(slot, NULL) == ST_SUCCESS) {
            HANDLE h = *slot;
            if (h) CloseHandle(h);
        }
        if (pNot(slot, &nname) == ST_SUCCESS) {
            HANDLE h = *slot;
            if (h) CloseHandle(h);
        }
    }
    stop_flipper(&fc, ft);

    DWORD h1 = get_handle_count();
    CHECK(h1 == h0, "PCW handle leak on bad/racing out: before=%lu after=%lu", h0, h1);

    /* Verify cname was NOT permanently pinned in g_pcw_regs_by_name after fault rollbacks */
    HANDLE hreg = NULL;
    NTSTATUS_ st = pReg(&hreg, &cname, NULL);
    CHECK(st == ST_SUCCESS && hreg != NULL, "PcwRegisterCounterSet post-race failed st=0x%lx", (unsigned long)st);
    if (hreg) CloseHandle(hreg);
    CHECK(get_handle_count() == h0, "PCW final handle count mismatch");
}

/* ============================================================================
 * 5. H30-CORE-02: IOCP TerminateThread leak test (GQCS, GQCSEx>64, NtRemoveIoCompletion, NtRemoveIoCompletionEx>64)
 * ============================================================================ */
typedef struct {
    ULONG_PTR CompletionKey;
    ULONG_PTR CompletionValue;
    IOSB_ IoStatusBlock;
} FIOCI_T;

typedef struct {
    ULONG_PTR lpCompletionKey;
    OVERLAPPED *lpOverlapped;
    ULONG_PTR Internal;
    DWORD dwNumberOfBytesTransferred;
} OE_T;

typedef BOOL (WINAPI *fn_gqcsex)(HANDLE, OE_T *, ULONG, ULONG *, DWORD, BOOL);
typedef NTSTATUS_ (WINAPI *fn_ntrem)(HANDLE, ULONG_PTR *, void **, IOSB_ *, LONGLONG *);
typedef NTSTATUS_ (WINAPI *fn_ntremex)(HANDLE, FIOCI_T *, ULONG, ULONG *, LONGLONG *, BOOLEAN);

typedef struct {
    HANDLE port;
    int mode; /* 0=GQCS, 1=GQCSEx(>64), 2=NtRemove, 3=NtRemoveEx(>64) */
    volatile LONG entered;
    fn_gqcsex pGQCSEx;
    fn_ntrem pNtRem;
    fn_ntremex pNtRemEx;
    OE_T *oe_buf;
    FIOCI_T *fi_buf;
    ULONG batch;
} IocpWorkerArg;

static DWORD WINAPI iocp_wait_worker(void *arg)
{
    IocpWorkerArg *a = (IocpWorkerArg *)arg;
    InterlockedExchange(&a->entered, 1);
    if (a->mode == 0) {
        DWORD b = 0; ULONG_PTR k = 0; OVERLAPPED *ov = NULL;
        GetQueuedCompletionStatus(a->port, &b, &k, &ov, INFINITE);
    } else if (a->mode == 1) {
        ULONG rem = 0;
        a->pGQCSEx(a->port, a->oe_buf, a->batch, &rem, INFINITE, FALSE);
    } else if (a->mode == 2) {
        ULONG_PTR k = 0; void *ctx = NULL; IOSB_ io;
        a->pNtRem(a->port, &k, &ctx, &io, NULL);
    } else {
        ULONG wr = 0;
        a->pNtRemEx(a->port, a->fi_buf, a->batch, &wr, NULL, FALSE);
    }
    return 0;
}

static void test_iocp_terminate_no_leak(HMODULE k32, HMODULE nt)
{
    fn_gqcsex pGQCSEx = (fn_gqcsex)(void *)GetProcAddress(k32, "GetQueuedCompletionStatusEx");
    fn_ntrem pNtRem = (fn_ntrem)(void *)GetProcAddress(nt, "NtRemoveIoCompletion");
    fn_ntremex pNtRemEx = (fn_ntremex)(void *)GetProcAddress(nt, "NtRemoveIoCompletionEx");
    CHECK(pGQCSEx && pNtRem && pNtRemEx, "IOCP exports missing");
    if (!pGQCSEx || !pNtRem || !pNtRemEx) return;

    const ULONG batch = 256; /* > 64 -> triggers iocp_alloc_packets heap alloc */
    OE_T *oe_buf = (OE_T *)calloc(batch, sizeof(OE_T));
    FIOCI_T *fi_buf = (FIOCI_T *)calloc(batch, sizeof(FIOCI_T));
    CHECK(oe_buf && fi_buf, "calloc failed");
    if (!oe_buf || !fi_buf) return;

    DWORD h0 = get_handle_count();

    for (int mode = 0; mode < 4; mode++) {
        for (int iter = 0; iter < 4; iter++) {
            HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
            CHECK(port != NULL, "CreateIoCompletionPort failed mode=%d iter=%d", mode, iter);
            if (!port) continue;

            IocpWorkerArg w;
            memset(&w, 0, sizeof w);
            w.port = port;
            w.mode = mode;
            w.pGQCSEx = pGQCSEx;
            w.pNtRem = pNtRem;
            w.pNtRemEx = pNtRemEx;
            w.oe_buf = oe_buf;
            w.fi_buf = fi_buf;
            w.batch = batch;

            HANDLE th = CreateThread(NULL, 0, iocp_wait_worker, &w, 0, NULL);
            CHECK(th != NULL, "CreateThread failed");
            if (th) {
                while (!InterlockedCompareExchange(&w.entered, 0, 0)) SwitchToThread();
                Sleep(15); /* let worker enter port_remove_wait while port stays open */
                CHECK(TerminateThread(th, 0), "TerminateThread failed err=%lu", GetLastError());
                CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "WaitForSingleObject(th) timeout");
                CloseHandle(th);
            }
            CloseHandle(port);
        }
    }

    /* Trigger iocp_maybe_drain() + verify normal batch (> 64) dequeue still works cleanly */
    HANDLE p2 = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(p2 != NULL, "post-terminate CreateIoCompletionPort failed");
    if (p2) {
        for (ULONG i = 0; i < 70; i++) {
            CHECK(PostQueuedCompletionStatus(p2, i + 1, (ULONG_PTR)(0x100 + i), NULL),
                  "PostQueuedCompletionStatus %lu", (unsigned long)i);
        }
        ULONG rem = 0;
        CHECK(pGQCSEx(p2, oe_buf, batch, &rem, 1000, FALSE) && rem == 70,
              "GQCSEx batch>64 got %lu", (unsigned long)rem);
        CHECK(oe_buf[0].lpCompletionKey == 0x100 && oe_buf[69].lpCompletionKey == 0x145,
              "GQCSEx keys mismatch");

        for (ULONG i = 0; i < 70; i++) {
            CHECK(PostQueuedCompletionStatus(p2, i + 2, (ULONG_PTR)(0x200 + i), NULL),
                  "PostQueuedCompletionStatus2 %lu", (unsigned long)i);
        }
        ULONG wr = 0;
        LONGLONG to = -10000000LL;
        CHECK(pNtRemEx(p2, fi_buf, batch, &wr, &to, FALSE) == ST_SUCCESS && wr == 70,
              "NtRemoveIoCompletionEx batch>64 got %lu", (unsigned long)wr);
        CHECK(fi_buf[0].CompletionKey == 0x200 && fi_buf[69].CompletionKey == 0x245,
              "NtRemoveIoCompletionEx keys mismatch");
        CloseHandle(p2);
    }

    DWORD h1 = get_handle_count();
    CHECK(h1 == h0, "IOCP handle count mismatch before=%lu after=%lu", h0, h1);

    free(oe_buf);
    free(fi_buf);
}

/* ============================================================================
 * 6. H30-CORE-03: RtlCreateUserStack bad INITIAL_TEB rollback
 * ============================================================================ */
typedef struct {
    void *OldStackBase;
    void *OldStackLimit;
    void *StackBase;
    void *StackLimit;
    void *DeallocationStack;
} INITIAL_TEB_T;

static void test_rtl_create_user_stack(HMODULE nt, void *ro, void *na, void *rw)
{
    typedef NTSTATUS_ (WINAPI *fn_create_stack)(SIZE_T, SIZE_T, ULONG, SIZE_T, SIZE_T, INITIAL_TEB_T *);
    typedef void (WINAPI *fn_free_stack)(void *);
    fn_create_stack pCreate = (fn_create_stack)(void *)GetProcAddress(nt, "RtlCreateUserStack");
    fn_free_stack pFree = (fn_free_stack)(void *)GetProcAddress(nt, "RtlFreeUserStack");
    CHECK(pCreate && pFree, "RtlCreate/FreeUserStack missing");
    if (!pCreate || !pFree) return;

    CHECK(pCreate(0x4000, 0x100000, 0, 0x1000, 0x10000, (INITIAL_TEB_T *)ro) == ST_ACCESS_VIOLATION,
          "RtlCreateUserStack(RO)");
    CHECK(pCreate(0x4000, 0x100000, 0, 0x1000, 0x10000, (INITIAL_TEB_T *)na) == ST_ACCESS_VIOLATION,
          "RtlCreateUserStack(NA)");

    FlipCtx fc;
    HANDLE ft = start_flipper(&fc, rw);
    for (int i = 0; i < 40; i++) {
        INITIAL_TEB_T *slot = (INITIAL_TEB_T *)rw;
        if (pCreate(0x4000, 0x100000, 0, 0x1000, 0x10000, slot) == ST_SUCCESS) {
            void *base = slot->DeallocationStack;
            if (base) pFree(base);
        }
    }
    stop_flipper(&fc, ft);

    INITIAL_TEB_T teb;
    memset(&teb, 0, sizeof teb);
    CHECK(pCreate(0x4000, 0x100000, 0, 0x1000, 0x10000, &teb) == ST_SUCCESS && teb.DeallocationStack != NULL,
          "RtlCreateUserStack valid");
    if (teb.DeallocationStack) pFree(teb.DeallocationStack);
}

/* ============================================================================
 * 7. H30-CORE-05: NLS & GetDateFormatA/GetTimeFormatA long-string paths
 * ============================================================================ */
static void test_nls_long_strings(void)
{
    char bigA[800], bigB[800], mapped[800];
    memset(bigA, 'a', 700); bigA[700] = '\0';
    memset(bigB, 'A', 700); bigB[700] = '\0';

    CHECK(CompareStringA(MAKELCID(MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), SORT_DEFAULT),
                         NORM_IGNORECASE, bigA, -1, bigB, -1) == CSTR_EQUAL,
          "CompareStringA >256 failed err=%lu", GetLastError());

    int mn = LCMapStringA(MAKELCID(MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), SORT_DEFAULT),
                          LCMAP_UPPERCASE, bigA, -1, mapped, sizeof mapped);
    CHECK(mn == 701 && memcmp(mapped, bigB, 701) == 0,
          "LCMapStringA >256 failed mn=%d err=%lu", mn, GetLastError());

    WORD ctypes[800];
    memset(ctypes, 0, sizeof ctypes);
    CHECK(GetStringTypeExA(MAKELCID(MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), SORT_DEFAULT),
                           CT_CTYPE1, bigA, 700, ctypes) && (ctypes[0] & C1_LOWER) && (ctypes[699] & C1_LOWER),
          "GetStringTypeExA >256 failed err=%lu", GetLastError());

    /* GetDateFormatA / GetTimeFormatA with fmt > 512 chars */
    char longfmt[700];
    longfmt[0] = '\'';
    memset(longfmt + 1, 'X', 600);
    longfmt[601] = '\'';
    strcpy(longfmt + 602, "yyyy");
    SYSTEMTIME st = { 2026, 6, 1, 15, 13, 45, 30, 0 };
    char outbuf[700];
    int dn = GetDateFormatA(MAKELCID(MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), SORT_DEFAULT),
                            0, &st, longfmt, outbuf, sizeof outbuf);
    CHECK(dn == 605 && memcmp(outbuf + 600, "2026", 4) == 0,
          "GetDateFormatA >512 failed dn=%d err=%lu", dn, GetLastError());

    strcpy(longfmt + 602, "HH:mm");
    int tn = GetTimeFormatA(MAKELCID(MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), SORT_DEFAULT),
                            0, &st, longfmt, outbuf, sizeof outbuf);
    CHECK(tn == 606 && memcmp(outbuf + 600, "13:45", 5) == 0,
          "GetTimeFormatA >512 failed tn=%d err=%lu", tn, GetLastError());
}

/* ============================================================================
 * 8. H30-CORE-06: Removed caps in GetDurationFormatEx, NlsDispatchAnsiEnumProc, DeriveCapabilitySidsFromName
 * ============================================================================ */
static size_t g_enum_len1 = 0, g_enum_len2 = 0;
static BOOL WINAPI test_ansi_enum_cb3(DWORD v1, char *s1, char *s2, DWORD v2, LONG_PTR lp)
{
    (void)v1; (void)v2; (void)lp;
    g_enum_len1 = s1 ? strlen(s1) : 0;
    g_enum_len2 = s2 ? strlen(s2) : 0;
    return TRUE;
}

static void test_kernelbase_uncapped(HMODULE kb, void *ro)
{
    /* 8a. GetDurationFormatEx with lpFormat > 2048 WCHARs */
    typedef int (WINAPI *fn_dur)(const WCHAR *, DWORD, const SYSTEMTIME *, ULONGLONG, const WCHAR *, WCHAR *, int);
    fn_dur pDur = (fn_dur)(void *)GetProcAddress(kb, "GetDurationFormatEx");
    CHECK(pDur != NULL, "GetDurationFormatEx missing");
    if (pDur) {
        WCHAR fmt[3020];
        fmt[0] = L'\'';
        for (int i = 1; i <= 2600; i++) fmt[i] = L'Q';
        fmt[2601] = L'\'';
        wcscpy(fmt + 2602, L"hh:mm:ss");
        WCHAR out[3020];
        /* 1h 2m 3s = 3723s = 37230000000 * 100ns */
        int n = pDur(L"en-US", 0, NULL, 37230000000ULL, fmt, out, 3020);
        CHECK(n == 2609 && out[0] == L'Q' && wcscmp(out + 2600, L"01:02:03") == 0,
              "GetDurationFormatEx >2048 failed n=%d err=%lu", n, GetLastError());
    }

    /* 8b. NlsDispatchAnsiEnumProc with lpString1/lpString2 > 1024 WCHARs */
    typedef BOOL (WINAPI *fn_disp)(DWORD, void *, DWORD, const WCHAR *, const WCHAR *, DWORD, DWORD, LPARAM, DWORD);
    fn_disp pDisp = (fn_disp)(void *)GetProcAddress(kb, "NlsDispatchAnsiEnumProc");
    CHECK(pDisp != NULL, "NlsDispatchAnsiEnumProc missing");
    if (pDisp) {
        WCHAR s1[1600], s2[1700];
        for (int i = 0; i < 1500; i++) s1[i] = L'A';
        s1[1500] = 0;
        for (int i = 0; i < 1600; i++) s2[i] = L'B';
        s2[1600] = 0;
        g_enum_len1 = g_enum_len2 = 0;
        BOOL ok = pDisp(0x0409, (void *)test_ansi_enum_cb3, 0, s1, s2, 1, 2, 0, 3);
        CHECK(ok && g_enum_len1 == 1500 && g_enum_len2 == 1600,
              "NlsDispatchAnsiEnumProc >1024 failed ok=%d l1=%lu l2=%lu err=%lu",
              ok, (unsigned long)g_enum_len1, (unsigned long)g_enum_len2, GetLastError());
    }

    /* 8c. DeriveCapabilitySidsFromName with cap_name > 1024 WCHARs */
    typedef BOOL (WINAPI *fn_cap)(const WCHAR *, void ***, DWORD *, void ***, DWORD *);
    fn_cap pCap = (fn_cap)(void *)GetProcAddress(kb, "DeriveCapabilitySidsFromName");
    CHECK(pCap != NULL, "DeriveCapabilitySidsFromName missing");
    if (pCap) {
        WCHAR cap[2200];
        for (int i = 0; i < 2048; i++) cap[i] = L'C';
        cap[2048] = 0;
        void **gsids = NULL, **csids = NULL;
        DWORD gcnt = 0, ccnt = 0;
        BOOL ok = pCap(cap, &gsids, &gcnt, &csids, &ccnt);
        CHECK(ok && gcnt == 1 && ccnt == 1 && gsids && csids && gsids[0] && csids[0],
              "DeriveCapabilitySidsFromName >1024 failed ok=%d err=%lu", ok, GetLastError());
        if (ok) {
            if (gsids) { if (gsids[0]) LocalFree(gsids[0]); LocalFree(gsids); }
            if (csids) { if (csids[0]) LocalFree(csids[0]); LocalFree(csids); }
        }
        /* Bad output pointer must fail cleanly */
        CHECK(!pCap(L"internetClient", (void ***)ro, &gcnt, &csids, &ccnt),
              "DeriveCapabilitySidsFromName(RO) should fail");
    }
}

int main(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb  = GetModuleHandleA("kernelbase.dll");
    HMODULE nt  = GetModuleHandleA("ntdll.dll");
    CHECK(k32 && kb && nt, "core modules missing");

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *rw = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro && na && rw, "VirtualAlloc failed");
    if (ro && na && rw) {
        test_dtz_no_deadlock(k32, kb, ro, na, rw);
        test_wts_child_sessions_no_deadlock(ro, na, rw);
        test_hstring_probes(ro, na, rw);
        test_pcw_rollback(kb, nt, ro, na, rw);
        test_iocp_terminate_no_leak(k32, nt);
        test_rtl_create_user_stack(nt, ro, na, rw);
        test_nls_long_strings();
        test_kernelbase_uncapped(kb, ro);
    }
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    if (na) VirtualFree(na, 0, MEM_RELEASE);
    if (rw) VirtualFree(rw, 0, MEM_RELEASE);

    printf("test_h29_core_iocp_nls_1440: %d checks, %d failures\n", g_checks, g_fails);
    if (g_fails == 0) {
        printf("TEST_H29_CORE_IOCP_NLS_1440 OK\n");
        return 0;
    }
    return 1;
}
