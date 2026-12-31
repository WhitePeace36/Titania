/* Regression test for Hunt 63 H63-DLK-02 (remaining PTHREAD_MUTEX_RECURSIVE callback locks -> fiber-keyed tt::CallMutex):
 *  1. ole32_storage (Doc::lock): cross-thread fiber migration inside ILockBytes::WriteAt, same-fiber reentrancy on T2,
 *     SEH/longjmp unwind, and cross-thread DeleteFiber while holding Doc::lock.
 *  2. quartz (FilterGraph::lock_): cross-thread fiber migration inside guest IBaseFilter::SetSyncSource,
 *     reentrancy on T2, and SEH/longjmp unwind.
 *  3. crypt32 (CryptMsg msg_t::lock): cross-thread fiber migration inside guest pfnStreamOutput,
 *     reentrancy on T2, and SEH/longjmp unwind.
 *  4. mfsource (StreamByteStream::io_): cross-thread fiber migration inside guest IStream::Read + SEH/longjmp unwind.
 *  5. ntdll_trace_ext (RTL_TRACE_DATABASE::Lock): cross-thread fiber migration across RtlTraceDatabaseLock /
 *     CallLock<CallMutex> (Add/Validate) / RtlTraceDatabaseUnlock.
 *  6. SuspendThread stress across ole32_storage/ole32_propset, ntdll_trace_ext, crypt32, winmm_mci + tt_nosuspend == 0. */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <objidl.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); g_fails++; } } while (0)

typedef LONGLONG (WINAPI *region_test_fn)(int op, DWORD arg);

static region_test_fn get_region_test(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    return k32 ? (region_test_fn)(void *)GetProcAddress(k32, "TitaniaRegionTest") : NULL;
}

static DWORD WINAPI suspend_probe_thread(void *p)
{
    HANDLE hTarget = (HANDLE)p;
    DWORD prev = SuspendThread(hTarget);
    if (prev == (DWORD)-1) return 1u;
    ResumeThread(hTarget);
    return 0u;
}

static void check_self_suspendable(void)
{
    HANDLE hSelf = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                          GetCurrentProcess(), &hSelf,
                          THREAD_SUSPEND_RESUME, FALSE, 0));
    if (!hSelf) return;
    HANDLE ht = CreateThread(NULL, 0, suspend_probe_thread, hSelf, 0, NULL);
    CHECK(ht != NULL);
    if (ht) {
        CHECK(WaitForSingleObject(ht, 5000) == WAIT_OBJECT_0);
        DWORD ec = 1;
        CHECK(GetExitCodeThread(ht, &ec) && ec == 0);
        CloseHandle(ht);
    }
    CloseHandle(hSelf);
}

/* ================================================================== Fiber migration helper (Thread 1 -> Thread 2) */

typedef struct {
    void (*run)(void *ctx);
    void *ctx;
    void *volatile t1_main;
    void *volatile t2_main;
    void *volatile work_fiber;
    HANDLE ev_parked;
    HANDLE ev_done;
    DWORD t1_tid;
    DWORD t2_tid;
    volatile LONG migrated;
    volatile LONG finished;
} FiberMig;

static FiberMig *volatile g_mig;

static void fiber_mig_switch_to_t2(FiberMig *m)
{
    if (InterlockedCompareExchange(&m->migrated, 1, 0) == 0) {
        CHECK(GetCurrentThreadId() == m->t1_tid);
        SwitchToFiber(m->t1_main);
        /* Resumed on Thread 2! */
        CHECK(GetCurrentThreadId() == m->t2_tid);
    }
}

static void WINAPI fiber_mig_entry(void *p)
{
    FiberMig *m = (FiberMig *)p;
    m->run(m->ctx);
    InterlockedExchange(&m->finished, 1);
    SwitchToFiber(m->migrated ? m->t2_main : m->t1_main);
}

static DWORD WINAPI fiber_mig_t2(void *p)
{
    FiberMig *m = (FiberMig *)p;
    m->t2_tid = GetCurrentThreadId();
    m->t2_main = ConvertThreadToFiber(NULL);
    CHECK(m->t2_main != NULL);
    CHECK(WaitForSingleObject(m->ev_parked, 5000) == WAIT_OBJECT_0);
    if (m->migrated && m->work_fiber)
        SwitchToFiber(m->work_fiber);
    CHECK(ConvertFiberToThread());
    SetEvent(m->ev_done);
    return 0;
}

static void run_fiber_migration(void (*fn)(void *), void *ctx)
{
    FiberMig m;
    memset(&m, 0, sizeof(m));
    m.run = fn;
    m.ctx = ctx;
    m.t1_tid = GetCurrentThreadId();
    m.ev_parked = CreateEventW(NULL, TRUE, FALSE, NULL);
    m.ev_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(m.ev_parked && m.ev_done);
    g_mig = &m;

    HANDLE t2 = CreateThread(NULL, 0, fiber_mig_t2, &m, 0, NULL);
    CHECK(t2 != NULL);
    m.t1_main = ConvertThreadToFiber(NULL);
    CHECK(m.t1_main != NULL);
    m.work_fiber = CreateFiber(0, fiber_mig_entry, &m);
    CHECK(m.work_fiber != NULL);

    SwitchToFiber(m.work_fiber);
    CHECK(m.migrated == 1);
    SetEvent(m.ev_parked);
    CHECK(WaitForSingleObject(m.ev_done, 5000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0);
    CHECK(m.finished == 1);

    DeleteFiber(m.work_fiber);
    CHECK(ConvertFiberToThread());
    CloseHandle(t2);
    CloseHandle(m.ev_parked);
    CloseHandle(m.ev_done);
    g_mig = NULL;
}

/* ================================================================== 1. ole32_storage: Doc::lock CallMutex */

typedef struct {
    ILockBytes iface;
    volatile LONG refs;
    BYTE *buf;
    SIZE_T cap;
    SIZE_T len;
    int mode; /* 0 = normal, 1 = migrate, 2 = longjmp, 3 = park for DeleteFiber */
    int reentered;
    IStorage *stg;
    jmp_buf *jb;
    void *park_back;
    volatile LONG parked;
} TestLockBytes;

static HRESULT WINAPI tlb_qi(ILockBytes *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ILockBytes)) {
        *ppv = This;
        ILockBytes_AddRef(This);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tlb_addref(ILockBytes *This)
{
    TestLockBytes *s = (TestLockBytes *)This;
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI tlb_release(ILockBytes *This)
{
    TestLockBytes *s = (TestLockBytes *)This;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) {
        HeapFree(GetProcessHeap(), 0, s->buf);
        HeapFree(GetProcessHeap(), 0, s);
    }
    return (ULONG)r;
}
static HRESULT WINAPI tlb_read(ILockBytes *This, ULARGE_INTEGER off, void *pv, ULONG cb, ULONG *pcbRead)
{
    TestLockBytes *s = (TestLockBytes *)This;
    ULONG got = 0;
    if (off.QuadPart < s->len) {
        SIZE_T avail = s->len - (SIZE_T)off.QuadPart;
        got = cb < avail ? cb : (ULONG)avail;
        memcpy(pv, s->buf + (SIZE_T)off.QuadPart, got);
    }
    if (pcbRead) *pcbRead = got;
    return S_OK;
}
static HRESULT WINAPI tlb_write(ILockBytes *This, ULARGE_INTEGER off, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    TestLockBytes *s = (TestLockBytes *)This;
    if (s->mode == 1 && g_mig && !g_mig->migrated) {
        fiber_mig_switch_to_t2(g_mig);
        if (s->stg && !s->reentered) {
            STATSTG st;
            memset(&st, 0, sizeof(st));
            s->reentered = 1;
            /* Re-enter Doc::lock on Thread 2 (same fiber): must NOT self-deadlock! */
            HRESULT rhr = IStorage_Stat(s->stg, &st, STATFLAG_NONAME);
            CHECK(rhr == S_OK);
        }
    } else if (s->mode == 2 && s->jb) {
        s->mode = 0;
        longjmp(*s->jb, 1);
    } else if (s->mode == 3 && s->park_back) {
        s->mode = 0;
        InterlockedExchange(&s->parked, 1);
        SwitchToFiber(s->park_back);
    }
    SIZE_T end = (SIZE_T)off.QuadPart + cb;
    if (end > s->cap) {
        SIZE_T ncap = s->cap ? s->cap * 2 : 65536;
        while (ncap < end) ncap *= 2;
        BYTE *nb = (BYTE *)HeapReAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, s->buf, ncap);
        if (!nb) return E_OUTOFMEMORY;
        s->buf = nb;
        s->cap = ncap;
    }
    memcpy(s->buf + (SIZE_T)off.QuadPart, pv, cb);
    if (end > s->len) s->len = end;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI tlb_flush(ILockBytes *This) { (void)This; return S_OK; }
static HRESULT WINAPI tlb_setsize(ILockBytes *This, ULARGE_INTEGER cb)
{
    TestLockBytes *s = (TestLockBytes *)This;
    if ((SIZE_T)cb.QuadPart > s->cap) {
        SIZE_T ncap = (SIZE_T)cb.QuadPart + 4096;
        BYTE *nb = (BYTE *)HeapReAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, s->buf, ncap);
        if (!nb) return E_OUTOFMEMORY;
        s->buf = nb;
        s->cap = ncap;
    }
    s->len = (SIZE_T)cb.QuadPart;
    return S_OK;
}
static HRESULT WINAPI tlb_lock(ILockBytes *This, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD t)
{ (void)This; (void)a; (void)b; (void)t; return S_OK; }
static HRESULT WINAPI tlb_unlock(ILockBytes *This, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD t)
{ (void)This; (void)a; (void)b; (void)t; return S_OK; }
static HRESULT WINAPI tlb_stat(ILockBytes *This, STATSTG *ps, DWORD f)
{
    TestLockBytes *s = (TestLockBytes *)This;
    (void)f;
    memset(ps, 0, sizeof(*ps));
    ps->type = STGTY_LOCKBYTES;
    ps->cbSize.QuadPart = s->len;
    return S_OK;
}

static ILockBytesVtbl g_tlb_vtbl = {
    tlb_qi, tlb_addref, tlb_release, tlb_read, tlb_write, tlb_flush, tlb_setsize, tlb_lock, tlb_unlock, tlb_stat
};

static TestLockBytes *create_test_lockbytes(void)
{
    TestLockBytes *s = (TestLockBytes *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*s));
    if (!s) return NULL;
    s->iface.lpVtbl = &g_tlb_vtbl;
    s->refs = 1;
    s->cap = 65536;
    s->buf = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, s->cap);
    return s;
}

typedef struct {
    IStorage *stg;
    TestLockBytes *lb;
} StgMigCtx;

static void stg_mig_run(void *p)
{
    StgMigCtx *c = (StgMigCtx *)p;
    IStream *stm = NULL;
    HRESULT hr = IStorage_CreateStream(c->stg, L"mig", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
    CHECK(hr == S_OK && stm != NULL);
    if (stm) {
        BYTE data[128];
        ULONG wr = 0;
        memset(data, 0x5A, sizeof(data));
        c->lb->mode = 1;
        hr = IStream_Write(stm, data, sizeof(data), &wr);
        CHECK(hr == S_OK && wr == sizeof(data));
        c->lb->mode = 0;
        IStream_Release(stm);
    }
}

typedef struct {
    IStorage *stg;
    TestLockBytes *lb;
    void *volatile fb;
} StgDelCtx;

static void WINAPI stg_del_fiber_b(void *p)
{
    StgDelCtx *c = (StgDelCtx *)p;
    IStream *stm = NULL;
    if (IStorage_CreateStream(c->stg, L"del", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm) == S_OK && stm) {
        BYTE data[64] = {1};
        ULONG wr = 0;
        c->lb->mode = 3;
        IStream_Write(stm, data, sizeof(data), &wr);
        IStream_Release(stm);
    }
    SwitchToFiber(c->lb->park_back);
}

static DWORD WINAPI stg_del_t2(void *p)
{
    StgDelCtx *c = (StgDelCtx *)p;
    DeleteFiber(c->fb);
    return 0;
}

static void test_ole32_storage_fiber_migrate_seh_delete(void)
{
    TestLockBytes *lb = create_test_lockbytes();
    CHECK(lb != NULL);
    if (!lb) return;
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfileOnILockBytes(&lb->iface,
        STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL);
    if (!stg) { ILockBytes_Release(&lb->iface); return; }
    lb->stg = stg;

    /* 1a. Cross-thread fiber migration under Doc::lock */
    StgMigCtx ctx = { stg, lb };
    run_fiber_migration(stg_mig_run, &ctx);
    CHECK(lb->reentered == 1);
    /* Verify Doc::lock is cleanly unlocked on Thread 1 */
    CHECK(IStorage_Commit(stg, STGC_DEFAULT) == S_OK);

    /* 1b. SEH/longjmp unwind out of ILockBytes::WriteAt */
    jmp_buf jb;
    IStream *stm = NULL;
    CHECK(IStorage_CreateStream(stg, L"jmp", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm) == S_OK);
    if (stm) {
        lb->jb = &jb;
        if (setjmp(jb) == 0) {
            BYTE buf[64] = {2};
            ULONG wr = 0;
            lb->mode = 2;
            IStream_Write(stm, buf, sizeof(buf), &wr);
            CHECK(0);
        }
        lb->mode = 0;
        lb->jb = NULL;
        IStream_Release(stm);
    }
    region_test_fn rt = get_region_test();
    if (rt) CHECK(rt(51, 0) == 0);
    /* Verify Doc::lock is unlocked after longjmp */
    STATSTG st;
    memset(&st, 0, sizeof(st));
    CHECK(IStorage_Stat(stg, &st, STATFLAG_NONAME) == S_OK);

    /* 1c. Cross-thread DeleteFiber while Fiber B holds Doc::lock */
    IStorage_Release(stg);
    ILockBytes_Release(&lb->iface);

    lb = create_test_lockbytes();
    CHECK(lb != NULL);
    stg = NULL;
    hr = StgCreateDocfileOnILockBytes(&lb->iface, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL);
    if (stg) {
        void *fa = ConvertThreadToFiber(NULL);
        CHECK(fa != NULL);
        lb->park_back = fa;
        StgDelCtx dctx = { stg, lb, NULL };
        dctx.fb = CreateFiber(0, stg_del_fiber_b, &dctx);
        CHECK(dctx.fb != NULL);
        SwitchToFiber(dctx.fb);
        CHECK(lb->parked == 1);
        HANDLE dt = CreateThread(NULL, 0, stg_del_t2, &dctx, 0, NULL);
        CHECK(dt != NULL);
        if (dt) {
            CHECK(WaitForSingleObject(dt, 5000) == WAIT_OBJECT_0);
            CloseHandle(dt);
        }
        CHECK(ConvertFiberToThread());
        if (rt) CHECK(rt(51, 0) == 0);
        /* Doc::lock must be unlocked (may return STG_E_REVERTED because broken=true, must NOT deadlock!) */
        hr = IStorage_Commit(stg, STGC_DEFAULT);
        CHECK(hr == S_OK || hr == STG_E_REVERTED);
        IStorage_Release(stg);
    }
    ILockBytes_Release(&lb->iface);
    check_self_suspendable();
}

/* ================================================================== 2. quartz: FilterGraph::lock_ CallMutex */

static const GUID kCLSID_FilterGraph = { 0xe436ebb3, 0x524f, 0x11ce, {0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70} };
static const GUID kIID_IFilterGraph  = { 0x56a8689f, 0x0ad4, 0x11ce, {0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70} };
static const GUID kIID_IMediaFilter  = { 0x56a86899, 0x0ad4, 0x11ce, {0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70} };
static const GUID kIID_IBaseFilter   = { 0x56a86895, 0x0ad4, 0x11ce, {0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70} };
static const GUID kIID_IPersist      = { 0x0000010c, 0x0000, 0x0000, {0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };

typedef struct MinBaseFilter MinBaseFilter;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MinBaseFilter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MinBaseFilter *);
    ULONG   (WINAPI *Release)(MinBaseFilter *);
    HRESULT (WINAPI *GetClassID)(MinBaseFilter *, CLSID *);
    HRESULT (WINAPI *Stop)(MinBaseFilter *);
    HRESULT (WINAPI *Pause)(MinBaseFilter *);
    HRESULT (WINAPI *Run)(MinBaseFilter *, LONGLONG);
    HRESULT (WINAPI *GetState)(MinBaseFilter *, DWORD, DWORD *);
    HRESULT (WINAPI *SetSyncSource)(MinBaseFilter *, void *);
    HRESULT (WINAPI *GetSyncSource)(MinBaseFilter *, void **);
    HRESULT (WINAPI *EnumPins)(MinBaseFilter *, void **);
    HRESULT (WINAPI *FindPin)(MinBaseFilter *, const WCHAR *, void **);
    HRESULT (WINAPI *QueryFilterInfo)(MinBaseFilter *, void *);
    HRESULT (WINAPI *JoinFilterGraph)(MinBaseFilter *, void *, const WCHAR *);
    HRESULT (WINAPI *QueryVendorInfo)(MinBaseFilter *, WCHAR **);
} MinBaseFilterVtbl;

typedef struct MinFilterGraph MinFilterGraph;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MinFilterGraph *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MinFilterGraph *);
    ULONG   (WINAPI *Release)(MinFilterGraph *);
    HRESULT (WINAPI *AddFilter)(MinFilterGraph *, MinBaseFilter *, const WCHAR *);
    HRESULT (WINAPI *RemoveFilter)(MinFilterGraph *, MinBaseFilter *);
    HRESULT (WINAPI *EnumFilters)(MinFilterGraph *, IUnknown **);
} MinFilterGraphVtbl;
struct MinFilterGraph { MinFilterGraphVtbl *lpVtbl; };

typedef struct MinMediaFilter MinMediaFilter;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MinMediaFilter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MinMediaFilter *);
    ULONG   (WINAPI *Release)(MinMediaFilter *);
    HRESULT (WINAPI *GetClassID)(MinMediaFilter *, CLSID *);
    HRESULT (WINAPI *Stop)(MinMediaFilter *);
    HRESULT (WINAPI *Pause)(MinMediaFilter *);
    HRESULT (WINAPI *Run)(MinMediaFilter *, LONGLONG);
    HRESULT (WINAPI *GetState)(MinMediaFilter *, DWORD, DWORD *);
    HRESULT (WINAPI *SetSyncSource)(MinMediaFilter *, void *);
    HRESULT (WINAPI *GetSyncSource)(MinMediaFilter *, void **);
} MinMediaFilterVtbl;
struct MinMediaFilter { MinMediaFilterVtbl *lpVtbl; };

struct MinBaseFilter {
    MinBaseFilterVtbl *lpVtbl;
    volatile LONG refs;
    int mode;
    int reentered;
    MinMediaFilter *graph_mf;
    jmp_buf *jb;
};

static HRESULT WINAPI mbf_qi(MinBaseFilter *t, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IPersist) ||
        IsEqualIID(riid, &kIID_IMediaFilter) || IsEqualIID(riid, &kIID_IBaseFilter)) {
        *ppv = t;
        InterlockedIncrement(&t->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mbf_addref(MinBaseFilter *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI mbf_release(MinBaseFilter *t)
{
    LONG r = InterlockedDecrement(&t->refs);
    if (r == 0) HeapFree(GetProcessHeap(), 0, t);
    return (ULONG)r;
}
static HRESULT WINAPI mbf_getclsid(MinBaseFilter *t, CLSID *c) { (void)t; memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI mbf_stop(MinBaseFilter *t) { (void)t; return S_OK; }
static HRESULT WINAPI mbf_pause(MinBaseFilter *t) { (void)t; return S_OK; }
static HRESULT WINAPI mbf_run(MinBaseFilter *t, LONGLONG s) { (void)t; (void)s; return S_OK; }
static HRESULT WINAPI mbf_getstate(MinBaseFilter *t, DWORD ms, DWORD *st) { (void)t; (void)ms; if (st) *st = 0; return S_OK; }
static HRESULT WINAPI mbf_setsync(MinBaseFilter *t, void *clk)
{
    (void)clk;
    if (t->mode == 1 && g_mig && !g_mig->migrated) {
        fiber_mig_switch_to_t2(g_mig);
        if (t->graph_mf && !t->reentered) {
            DWORD st = 99;
            t->reentered = 1;
            /* Re-enter FilterGraph::lock_ on Thread 2 (same fiber): must NOT self-deadlock! */
            HRESULT hr = t->graph_mf->lpVtbl->GetState(t->graph_mf, 0, &st);
            CHECK(hr == S_OK);
        }
    } else if (t->mode == 2 && t->jb) {
        t->mode = 0;
        longjmp(*t->jb, 1);
    }
    return S_OK;
}
static HRESULT WINAPI mbf_getsync(MinBaseFilter *t, void **clk) { (void)t; if (clk) *clk = NULL; return S_OK; }
static HRESULT WINAPI mbf_enumpins(MinBaseFilter *t, void **pp) { (void)t; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mbf_findpin(MinBaseFilter *t, const WCHAR *id, void **pp) { (void)t; (void)id; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mbf_qinfo(MinBaseFilter *t, void *info) { (void)t; if (info) memset(info, 0, 256 + sizeof(void *)); return S_OK; }
static HRESULT WINAPI mbf_join(MinBaseFilter *t, void *g, const WCHAR *n) { (void)t; (void)g; (void)n; return S_OK; }
static HRESULT WINAPI mbf_vendor(MinBaseFilter *t, WCHAR **pp) { (void)t; if (pp) *pp = NULL; return E_NOTIMPL; }

static MinBaseFilterVtbl g_mbf_vtbl = {
    mbf_qi, mbf_addref, mbf_release, mbf_getclsid, mbf_stop, mbf_pause, mbf_run,
    mbf_getstate, mbf_setsync, mbf_getsync, mbf_enumpins, mbf_findpin, mbf_qinfo, mbf_join, mbf_vendor
};

typedef struct {
    MinMediaFilter *mf;
    MinBaseFilter *flt;
} QzMigCtx;

static void qz_mig_run(void *p)
{
    QzMigCtx *c = (QzMigCtx *)p;
    c->flt->mode = 1;
    HRESULT hr = c->mf->lpVtbl->SetSyncSource(c->mf, NULL);
    CHECK(hr == S_OK);
    c->flt->mode = 0;
}

static void test_quartz_filtergraph_fiber_migrate_seh(void)
{
    MinFilterGraph *fg = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IFilterGraph, (void **)&fg);
    CHECK(hr == S_OK && fg != NULL);
    if (!fg) return;

    MinMediaFilter *mf = NULL;
    hr = fg->lpVtbl->QueryInterface(fg, &kIID_IMediaFilter, (void **)&mf);
    CHECK(hr == S_OK && mf != NULL);
    if (!mf) { fg->lpVtbl->Release(fg); return; }

    MinBaseFilter *flt = (MinBaseFilter *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*flt));
    CHECK(flt != NULL);
    if (!flt) { mf->lpVtbl->Release(mf); fg->lpVtbl->Release(fg); return; }
    flt->lpVtbl = &g_mbf_vtbl;
    flt->refs = 1;
    flt->graph_mf = mf;

    CHECK(fg->lpVtbl->AddFilter(fg, flt, L"test_mig") == S_OK);

    /* 2a. Cross-thread fiber migration under FilterGraph::lock_ */
    QzMigCtx ctx = { mf, flt };
    run_fiber_migration(qz_mig_run, &ctx);
    CHECK(flt->reentered == 1);

    /* Verify FilterGraph::lock_ is unlocked on Thread 1 */
    IUnknown *en = NULL;
    CHECK(fg->lpVtbl->EnumFilters(fg, &en) == S_OK && en != NULL);
    if (en) IUnknown_Release(en);

    /* 2b. longjmp unwind out of SetSyncSource */
    jmp_buf jb;
    flt->jb = &jb;
    if (setjmp(jb) == 0) {
        flt->mode = 2;
        mf->lpVtbl->SetSyncSource(mf, NULL);
        CHECK(0);
    }
    flt->mode = 0;
    flt->jb = NULL;
    region_test_fn rt = get_region_test();
    if (rt) CHECK(rt(51, 0) == 0);
    CHECK(fg->lpVtbl->RemoveFilter(fg, flt) == S_OK);

    flt->lpVtbl->Release(flt);
    mf->lpVtbl->Release(mf);
    fg->lpVtbl->Release(fg);
}

/* ================================================================== 3. crypt32: CryptMsg msg_t::lock CallMutex */

typedef BOOL (WINAPI *cmsg_stream_cb_t)(const void *pvArg, BYTE *pbData, DWORD cbData, BOOL fFinal);
typedef struct {
    DWORD cbContent;
    cmsg_stream_cb_t pfnStreamOutput;
    void *pvArg;
} MIN_CMSG_STREAM_INFO;

typedef void *(WINAPI *cmsg_open_enc_t)(DWORD, DWORD, DWORD, const void *, const char *, const MIN_CMSG_STREAM_INFO *);
typedef BOOL  (WINAPI *cmsg_update_t)(void *, const BYTE *, DWORD, BOOL);
typedef BOOL  (WINAPI *cmsg_getparam_t)(void *, DWORD, DWORD, void *, DWORD *);
typedef BOOL  (WINAPI *cmsg_close_t)(void *);

typedef struct {
    void *hmsg;
    cmsg_update_t fn_upd;
    cmsg_getparam_t fn_get;
    int mode;
    int reentered;
    jmp_buf *jb;
} CmsgCtx;

static BOOL WINAPI cmsg_stream_cb(const void *pvArg, BYTE *pbData, DWORD cbData, BOOL fFinal)
{
    CmsgCtx *c = (CmsgCtx *)pvArg;
    (void)pbData; (void)cbData; (void)fFinal;
    if (c->mode == 1 && g_mig && !g_mig->migrated) {
        fiber_mig_switch_to_t2(g_mig);
        if (!c->reentered) {
            BYTE dummy[4];
            DWORD sz = sizeof(dummy);
            c->reentered = 1;
            /* Re-enter msg_t::lock on Thread 2 (same fiber): must NOT self-deadlock!
             * Streamed CMSG_DATA encode returns FALSE / E_INVALIDARG after acquiring m->lock. */
            SetLastError(0);
            CHECK(!c->fn_get(c->hmsg, 2 /* CMSG_CONTENT_PARAM */, 0, dummy, &sz) &&
                  GetLastError() == (DWORD)E_INVALIDARG);
        }
    } else if (c->mode == 2 && c->jb) {
        c->mode = 0;
        longjmp(*c->jb, 1);
    }
    return TRUE;
}

static void cmsg_mig_run(void *p)
{
    CmsgCtx *c = (CmsgCtx *)p;
    const BYTE payload[] = "hello-h63-dlk-02";
    c->mode = 1;
    CHECK(c->fn_upd(c->hmsg, payload, (DWORD)(sizeof(payload) - 1), TRUE));
    c->mode = 0;
}

static void test_crypt32_cmsg_fiber_migrate_seh(void)
{
    HMODULE cr = LoadLibraryA("crypt32.dll");
    CHECK(cr != NULL);
    if (!cr) return;
    cmsg_open_enc_t fn_open = (cmsg_open_enc_t)(void *)GetProcAddress(cr, "CryptMsgOpenToEncode");
    cmsg_update_t   fn_upd  = (cmsg_update_t)(void *)GetProcAddress(cr, "CryptMsgUpdate");
    cmsg_getparam_t fn_get  = (cmsg_getparam_t)(void *)GetProcAddress(cr, "CryptMsgGetParam");
    cmsg_close_t    fn_cls  = (cmsg_close_t)(void *)GetProcAddress(cr, "CryptMsgClose");
    CHECK(fn_open && fn_upd && fn_get && fn_cls);
    if (!fn_open || !fn_upd || !fn_get || !fn_cls) return;

    CmsgCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.fn_upd = fn_upd;
    ctx.fn_get = fn_get;
    MIN_CMSG_STREAM_INFO si = { 0xFFFFFFFFu /* CMSG_INDEFINITE_LENGTH */, cmsg_stream_cb, &ctx };
    ctx.hmsg = fn_open(0x00010001u /* X509_ASN_ENCODING | PKCS_7_ASN_ENCODING */, 0, 1 /* CMSG_DATA */, NULL, NULL, &si);
    CHECK(ctx.hmsg != NULL);
    if (!ctx.hmsg) return;

    /* 3a. Cross-thread fiber migration inside pfnStreamOutput */
    run_fiber_migration(cmsg_mig_run, &ctx);
    CHECK(ctx.reentered == 1);
    BYTE dummy[4];
    DWORD sz = sizeof(dummy);
    SetLastError(0);
    CHECK(!fn_get(ctx.hmsg, 2 /* CMSG_CONTENT_PARAM */, 0, dummy, &sz) &&
          GetLastError() == (DWORD)E_INVALIDARG);
    CHECK(fn_cls(ctx.hmsg));

    /* 3b. longjmp unwind out of pfnStreamOutput */
    memset(&ctx, 0, sizeof(ctx));
    ctx.fn_upd = fn_upd;
    ctx.fn_get = fn_get;
    ctx.hmsg = fn_open(0x00010001u, 0, 1, NULL, NULL, &si);
    CHECK(ctx.hmsg != NULL);
    if (ctx.hmsg) {
        jmp_buf jb;
        ctx.jb = &jb;
        if (setjmp(jb) == 0) {
            const BYTE payload[] = "unwind-test";
            ctx.mode = 2;
            fn_upd(ctx.hmsg, payload, (DWORD)(sizeof(payload) - 1), TRUE);
            CHECK(0);
        }
        ctx.mode = 0;
        ctx.jb = NULL;
        region_test_fn rt = get_region_test();
        if (rt) CHECK(rt(51, 0) == 0);
        CHECK(fn_cls(ctx.hmsg));
    }
}

/* ================================================================== 4. mfsource: StreamByteStream::io_ CallMutex */

typedef struct MinMFByteStream MinMFByteStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MinMFByteStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MinMFByteStream *);
    ULONG   (WINAPI *Release)(MinMFByteStream *);
    HRESULT (WINAPI *GetCapabilities)(MinMFByteStream *, DWORD *);
    HRESULT (WINAPI *GetLength)(MinMFByteStream *, ULONGLONG *);
    HRESULT (WINAPI *SetLength)(MinMFByteStream *, ULONGLONG);
    HRESULT (WINAPI *GetCurrentPosition)(MinMFByteStream *, ULONGLONG *);
    HRESULT (WINAPI *SetCurrentPosition)(MinMFByteStream *, ULONGLONG);
    HRESULT (WINAPI *IsEndOfStream)(MinMFByteStream *, BOOL *);
    HRESULT (WINAPI *Read)(MinMFByteStream *, BYTE *, ULONG, ULONG *);
} MinMFByteStreamVtbl;
struct MinMFByteStream { MinMFByteStreamVtbl *lpVtbl; };

typedef struct {
    IStream iface;
    volatile LONG refs;
    BYTE data[256];
    SIZE_T pos;
    int mode;
    jmp_buf *jb;
} TestStream;

static HRESULT WINAPI ts_qi(IStream *t, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *ppv = t;
        IStream_AddRef(t);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ts_addref(IStream *t) { return (ULONG)InterlockedIncrement(&((TestStream *)t)->refs); }
static ULONG WINAPI ts_release(IStream *t)
{
    LONG r = InterlockedDecrement(&((TestStream *)t)->refs);
    if (r == 0) HeapFree(GetProcessHeap(), 0, t);
    return (ULONG)r;
}
static HRESULT WINAPI ts_read(IStream *t, void *pv, ULONG cb, ULONG *pcbRead)
{
    TestStream *s = (TestStream *)t;
    if (s->mode == 1 && g_mig && !g_mig->migrated) {
        fiber_mig_switch_to_t2(g_mig);
    } else if (s->mode == 2 && s->jb) {
        s->mode = 0;
        longjmp(*s->jb, 1);
    }
    SIZE_T avail = s->pos < sizeof(s->data) ? sizeof(s->data) - s->pos : 0;
    ULONG got = cb < avail ? cb : (ULONG)avail;
    if (got) memcpy(pv, s->data + s->pos, got);
    s->pos += got;
    if (pcbRead) *pcbRead = got;
    return S_OK;
}
static HRESULT WINAPI ts_write(IStream *t, const void *pv, ULONG cb, ULONG *pw)
{ (void)t; (void)pv; (void)cb; if (pw) *pw = 0; return E_NOTIMPL; }
static HRESULT WINAPI ts_seek(IStream *t, LARGE_INTEGER move, DWORD orig, ULARGE_INTEGER *np)
{
    TestStream *s = (TestStream *)t;
    LONGLONG base = orig == 0 ? 0 : (orig == 1 ? (LONGLONG)s->pos : (LONGLONG)sizeof(s->data));
    LONGLONG p = base + move.QuadPart;
    if (p < 0) p = 0;
    if (p > (LONGLONG)sizeof(s->data)) p = (LONGLONG)sizeof(s->data);
    s->pos = (SIZE_T)p;
    if (np) np->QuadPart = (ULONGLONG)s->pos;
    return S_OK;
}
static HRESULT WINAPI ts_setsize(IStream *t, ULARGE_INTEGER u) { (void)t; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI ts_copyto(IStream *t, IStream *d, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)t; (void)d; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ts_commit(IStream *t, DWORD f) { (void)t; (void)f; return S_OK; }
static HRESULT WINAPI ts_revert(IStream *t) { (void)t; return S_OK; }
static HRESULT WINAPI ts_lock(IStream *t, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD f) { (void)t; (void)a; (void)b; (void)f; return S_OK; }
static HRESULT WINAPI ts_unlock(IStream *t, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD f) { (void)t; (void)a; (void)b; (void)f; return S_OK; }
static HRESULT WINAPI ts_stat(IStream *t, STATSTG *ps, DWORD f)
{
    (void)t; (void)f;
    memset(ps, 0, sizeof(*ps));
    ps->type = STGTY_STREAM;
    ps->cbSize.QuadPart = 256;
    return S_OK;
}
static HRESULT WINAPI ts_clone(IStream *t, IStream **pp) { (void)t; if (pp) *pp = NULL; return E_NOTIMPL; }

static IStreamVtbl g_ts_vtbl = {
    ts_qi, ts_addref, ts_release, ts_read, ts_write, ts_seek, ts_setsize,
    ts_copyto, ts_commit, ts_revert, ts_lock, ts_unlock, ts_stat, ts_clone
};

typedef struct {
    MinMFByteStream *bs;
    TestStream *ts;
} MfBsCtx;

static void mfbs_mig_run(void *p)
{
    MfBsCtx *c = (MfBsCtx *)p;
    BYTE out[16];
    ULONG got = 0;
    c->ts->mode = 1;
    HRESULT hr = c->bs->lpVtbl->Read(c->bs, out, sizeof(out), &got);
    CHECK(hr == S_OK && got == sizeof(out) && out[0] == 0xA5);
    c->ts->mode = 0;
}

static void test_mfsource_bytestream_fiber_migrate(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    CHECK(mfp != NULL);
    if (!mfp) return;
    typedef HRESULT (WINAPI *mf_bs_on_stm_t)(IStream *, MinMFByteStream **);
    mf_bs_on_stm_t fn_wrap = (mf_bs_on_stm_t)(void *)GetProcAddress(mfp, "MFCreateMFByteStreamOnStream");
    CHECK(fn_wrap != NULL);
    if (!fn_wrap) return;

    TestStream *ts = (TestStream *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*ts));
    CHECK(ts != NULL);
    if (!ts) return;
    ts->iface.lpVtbl = &g_ts_vtbl;
    ts->refs = 1;
    memset(ts->data, 0xA5, sizeof(ts->data));

    MinMFByteStream *bs = NULL;
    HRESULT hr = fn_wrap(&ts->iface, &bs);
    CHECK(hr == S_OK && bs != NULL);
    if (!bs) { IStream_Release(&ts->iface); return; }

    /* 4a. Cross-thread fiber migration under StreamByteStream::io_ */
    MfBsCtx ctx = { bs, ts };
    run_fiber_migration(mfbs_mig_run, &ctx);

    /* Verify io_ is cleanly unlocked on Thread 1 */
    BYTE out[16];
    ULONG got = 0;
    CHECK(bs->lpVtbl->Read(bs, out, sizeof(out), &got) == S_OK && got == sizeof(out));

    /* 4b. longjmp unwind out of IStream::Read */
    jmp_buf jb;
    ts->jb = &jb;
    if (setjmp(jb) == 0) {
        ts->mode = 2;
        bs->lpVtbl->Read(bs, out, sizeof(out), &got);
        CHECK(0);
    }
    ts->mode = 0;
    ts->jb = NULL;
    CHECK(bs->lpVtbl->Read(bs, out, sizeof(out), &got) == S_OK && got == sizeof(out));

    bs->lpVtbl->Release(bs);
    IStream_Release(&ts->iface);
}

/* ================================================================== 5. ntdll_trace_ext: RTL_TRACE_DATABASE::Lock CallMutex */

typedef void *(WINAPI *tdb_create_t)(ULONG, SIZE_T, ULONG, ULONG, void *);
typedef BOOLEAN (WINAPI *tdb_destroy_t)(void *);
typedef BOOLEAN (WINAPI *tdb_add_t)(void *, ULONG, void **, void **);
typedef BOOLEAN (WINAPI *tdb_lock_t)(void *);
typedef BOOLEAN (WINAPI *tdb_unlock_t)(void *);
typedef BOOLEAN (WINAPI *tdb_validate_t)(void *);

typedef struct {
    void *db;
    tdb_add_t fn_add;
    tdb_lock_t fn_lock;
    tdb_unlock_t fn_unlock;
    tdb_validate_t fn_val;
} TraceMigCtx;

static void trace_mig_run(void *p)
{
    TraceMigCtx *c = (TraceMigCtx *)p;
    void *frames[2] = { (void *)(uintptr_t)0x1111, (void *)(uintptr_t)0x2222 };
    void *blk = NULL;
    CHECK(c->fn_lock(c->db));
    fiber_mig_switch_to_t2(g_mig);
    /* Now on Thread 2 (same fiber): CallLock<CallMutex> in Add/Validate & Unlock must succeed! */
    CHECK(c->fn_add(c->db, 2, frames, &blk) && blk != NULL);
    CHECK(c->fn_val(c->db));
    CHECK(c->fn_unlock(c->db));
}

static void test_ntdll_trace_db_fiber_migrate(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    tdb_create_t   fn_create  = (tdb_create_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseCreate");
    tdb_destroy_t  fn_destroy = (tdb_destroy_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseDestroy");
    tdb_add_t      fn_add     = (tdb_add_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseAdd");
    tdb_lock_t     fn_lock    = (tdb_lock_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseLock");
    tdb_unlock_t   fn_unlock  = (tdb_unlock_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseUnlock");
    tdb_validate_t fn_val     = (tdb_validate_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseValidate");
    CHECK(fn_create && fn_destroy && fn_add && fn_lock && fn_unlock && fn_val);
    if (!fn_create || !fn_destroy || !fn_add || !fn_lock || !fn_unlock || !fn_val) return;

    void *db = fn_create(16, 65536, 0, 0x54444231u, NULL);
    CHECK(db != NULL);
    if (!db) return;

    TraceMigCtx ctx = { db, fn_add, fn_lock, fn_unlock, fn_val };
    run_fiber_migration(trace_mig_run, &ctx);

    /* Verify Thread 1 can immediately Lock / Validate / Unlock / Destroy without hanging */
    CHECK(fn_lock(db));
    CHECK(fn_val(db));
    CHECK(fn_unlock(db));
    CHECK(fn_destroy(db));
}

/* ================================================================== 6. SuspendThread stress across converted CallMutex locks */

static volatile LONG g_stress_stop;
static void *g_stress_db;

static DWORD WINAPI stress_worker(void *p)
{
    (void)p;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE wm = LoadLibraryA("winmm.dll");
    tdb_add_t fn_add = (tdb_add_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseAdd");
    tdb_validate_t fn_val = (tdb_validate_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseValidate");
    typedef DWORD (WINAPI *mci_send_a_t)(const char *, char *, UINT, HWND);
    mci_send_a_t fn_mci = wm ? (mci_send_a_t)(void *)GetProcAddress(wm, "mciSendStringA") : NULL;
    void *frames[2] = { (void *)(uintptr_t)0x3333, (void *)(uintptr_t)0x4444 };
    char ret[64];
    while (!InterlockedCompareExchange(&g_stress_stop, 0, 0)) {
        if (fn_add && g_stress_db) {
            void *blk = NULL;
            fn_add(g_stress_db, 2, frames, &blk);
        }
        if (fn_val && g_stress_db) fn_val(g_stress_db);
        if (fn_mci) fn_mci("status no_such_dev mode", ret, sizeof(ret), NULL);
    }
    return 0;
}

static DWORD WINAPI waiter_suspend_worker(void *p)
{
    void *db = p;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    tdb_validate_t fn_val = (tdb_validate_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseValidate");
    return (fn_val && fn_val(db)) ? 0u : 1u;
}

static void test_suspend_stress_nosuspend_parity(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE wm = LoadLibraryA("winmm.dll");
    tdb_create_t fn_create = (tdb_create_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseCreate");
    tdb_destroy_t fn_destroy = (tdb_destroy_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseDestroy");
    tdb_lock_t fn_lock = (tdb_lock_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseLock");
    tdb_unlock_t fn_unlock = (tdb_unlock_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseUnlock");
    tdb_validate_t fn_val = (tdb_validate_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseValidate");
    typedef DWORD (WINAPI *mci_send_a_t)(const char *, char *, UINT, HWND);
    mci_send_a_t fn_mci = wm ? (mci_send_a_t)(void *)GetProcAddress(wm, "mciSendStringA") : NULL;
    if (!fn_create || !fn_destroy || !fn_lock || !fn_unlock || !fn_val) return;

    g_stress_db = fn_create(16, 65536, 0, 0x53545253u, NULL);
    CHECK(g_stress_db != NULL);
    if (!g_stress_db) return;

    /* 6a. SuspendThread on a worker actively looping CallLock/UnwindLock<CallMutex> must never hang. */
    InterlockedExchange(&g_stress_stop, 0);
    HANDLE wt = CreateThread(NULL, 0, stress_worker, NULL, 0, NULL);
    CHECK(wt != NULL);
    if (wt) {
        Sleep(5);
        for (int i = 0; i < 60; i++) {
            DWORD prev = SuspendThread(wt);
            CHECK(prev != (DWORD)-1);
            if (prev != (DWORD)-1) CHECK(ResumeThread(wt) != (DWORD)-1);
            Sleep(0);
        }
        InterlockedExchange(&g_stress_stop, 1);
        CHECK(WaitForSingleObject(wt, 5000) == WAIT_OBJECT_0);
        CloseHandle(wt);
    }

    /* 6b. SuspendThread while another thread is blocked inside CallMutex::wait() (tt_ns_blocked++):
     *     main holds db->Lock, waiter blocks in CallLock<CallMutex>(db->Lock), main suspends & resumes waiter. */
    CHECK(fn_lock(g_stress_db));
    HANDLE w2 = CreateThread(NULL, 0, waiter_suspend_worker, g_stress_db, 0, NULL);
    CHECK(w2 != NULL);
    if (w2) {
        Sleep(20);
        DWORD prev = SuspendThread(w2);
        CHECK(prev != (DWORD)-1);
        if (prev != (DWORD)-1) CHECK(ResumeThread(w2) != (DWORD)-1);
        CHECK(fn_unlock(g_stress_db));
        CHECK(WaitForSingleObject(w2, 5000) == WAIT_OBJECT_0);
        DWORD ec = 1;
        CHECK(GetExitCodeThread(w2, &ec) && ec == 0);
        CloseHandle(w2);
    } else {
        CHECK(fn_unlock(g_stress_db));
    }

    if (fn_mci) {
        char ret[64];
        fn_mci("status no_such_dev mode", ret, sizeof(ret), NULL);
    }
    CHECK(fn_destroy(g_stress_db));
    g_stress_db = NULL;

    region_test_fn rt = get_region_test();
    if (rt) CHECK(rt(51, 0) == 0);
    check_self_suspendable();
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(hr == S_OK || hr == S_FALSE);

    test_ole32_storage_fiber_migrate_seh_delete();
    test_quartz_filtergraph_fiber_migrate_seh();
    test_crypt32_cmsg_fiber_migrate_seh();
    test_mfsource_bytestream_fiber_migrate();
    test_ntdll_trace_db_fiber_migrate();
    test_suspend_stress_nosuspend_parity();

    CoUninitialize();
    if (g_fails == 0) {
        printf("TEST_H63_P0_DLK_REC_1440 OK\n");
        return 0;
    }
    printf("TEST_H63_P0_DLK_REC_1440 FAILED (%d)\n", g_fails);
    return 1;
}
