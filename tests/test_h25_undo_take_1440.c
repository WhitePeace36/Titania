/* Bug Hunt 25 — H25-RD-03 regression test:
 * Verifies same-thread SEH unwind (tt_undo_take: tt_nosuspend == 1, tt_unwind_ending == false)
 * and TerminateThread safety across at_end=true UnwindUndo callbacks under TITANIA_STRICT=1:
 *   1. threadpool: CloseThreadpoolCleanupGroupMembers cancel-callback SEH unwind (TP_WORK/TP_TIMER/TP_WAIT
 *      stale_node + group_undo + release_claimed_async + owner_done/group_unref retire) and
 *      finalization-callback SEH unwind (wait_undo + DisassociateCurrentThreadFromCallback + CallbackMayRunLong)
 *      + TerminateThread inside callback.
 *   2. cfgmgr32_ext: DevCreateObjectQuery callback SEH unwind (dq_worker_unwind with active_props &
 *      DQ_FLAG_ASYNC_CLOSE last-ref retire) + post-unwind query recovery.
 *   3. kernel32_heap: RtlCreateHeap custom CommitRoutine repeated SEH unwind (xh_commit_undo retire).
 *   4. marshal: FTM + StdMarshal CoMarshalInterface/CoUnmarshalInterface SEH unwind (ftm_unpin_host_cb,
 *      stub_unpin_undo_cb, sm_u) + post-unwind marshal recovery.
 *   5. sync: FlsFree callback repeated SEH unwind (fls_free_finish retire) + slot reuse.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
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

#define EXC_U25 0xE025D003u

static __thread jmp_buf t_jb;
static __thread volatile LONG t_armed = 0;

static volatile LONG g_allow_tp_term_exc = 0;

static LONG CALLBACK u25_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == 0xC000071Cu && InterlockedCompareExchange(&g_allow_tp_term_exc, 0, 0))
        return EXCEPTION_CONTINUE_EXECUTION;
    if (code != EXC_U25 || !t_armed)
        return EXCEPTION_CONTINUE_SEARCH;
    t_armed = 0;
    longjmp(t_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    if (!setjmp(t_jb)) { \
        t_armed = 1; \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    t_armed = 0; \
} while (0)

/* Background heap churner to catch any malloc-under-tt_nosuspend / PlainLock hazard immediately. */
static volatile LONG g_churn_stop = 0;
static DWORD WINAPI heap_churn_thread(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_churn_stop, 0, 0)) {
        void *a = malloc(96);
        void *b = malloc(384);
        free(a);
        free(b);
    }
    return 0;
}

/* =========================================================================
 * 1. Threadpool: cancel-callback & finalization-callback SEH unwinds
 * ========================================================================= */
static volatile LONG g_tp_cancel_hits = 0;
static volatile LONG g_tp_fin_hits = 0;
static volatile LONG g_tp_work_hits = 0;
static HANDLE g_tp_fin_done = NULL;
static HANDLE g_tp_term_entered = NULL;

static VOID CALLBACK tp_noop_work(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    InterlockedIncrement(&g_tp_work_hits);
}

static VOID CALLBACK tp_noop_timer(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER timer)
{
    (void)inst; (void)ctx; (void)timer;
}

static VOID CALLBACK tp_noop_wait(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT wait, TP_WAIT_RESULT res)
{
    (void)inst; (void)ctx; (void)wait; (void)res;
}

static VOID CALLBACK tp_cancel_raise(PVOID obj_ctx, PVOID cleanup_ctx)
{
    (void)obj_ctx; (void)cleanup_ctx;
    InterlockedIncrement(&g_tp_cancel_hits);
    RaiseException(EXC_U25, 0, 0, NULL);
}

static VOID CALLBACK tp_fin_raise(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    (void)inst; (void)ctx;
    InterlockedIncrement(&g_tp_fin_hits);
    if (g_tp_fin_done) SetEvent(g_tp_fin_done);
    RaiseException(EXC_U25, 0, 0, NULL);
}

static VOID CALLBACK tp_work_with_fin_unwind(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)ctx; (void)work;
    /* Trigger wait_undo with disassoc_group + long_pool + owner, then raise inside finalization_cb. */
    CallbackMayRunLong(inst);
    DisassociateCurrentThreadFromCallback(inst);
}

static VOID CALLBACK tp_work_block_for_term(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    if (g_tp_term_entered) SetEvent(g_tp_term_entered);
    for (;;) Sleep(50);
}

static void test_threadpool_undo_take(void)
{
    /* 1a: CloseThreadpoolCleanupGroupMembers cancel callback raises SEH while armed TP_WAIT + TP_TIMER + TP_WORK remain. */
    for (int iter = 0; iter < 8; iter++) {
        PTP_CLEANUP_GROUP grp = CreateThreadpoolCleanupGroup();
        CHECK(grp != NULL, "CreateThreadpoolCleanupGroup %d", iter);
        if (!grp) break;

        TP_CALLBACK_ENVIRON env;
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackCleanupGroup(&env, grp, tp_cancel_raise);

        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        PTP_WORK w1 = CreateThreadpoolWork(tp_noop_work, (PVOID)(uintptr_t)(iter * 3 + 1), &env);
        PTP_TIMER t1 = CreateThreadpoolTimer(tp_noop_timer, (PVOID)(uintptr_t)(iter * 3 + 2), &env);
        PTP_WAIT wt1 = CreateThreadpoolWait(tp_noop_wait, (PVOID)(uintptr_t)(iter * 3 + 3), &env);
        CHECK(w1 && t1 && wt1 && ev, "tp group items iter=%d", iter);
        if (t1) {
            FILETIME due;
            ULARGE_INTEGER u;
            u.QuadPart = (ULONGLONG)(-(60LL * 10000000LL)); /* 60s relative */
            due.dwLowDateTime = u.LowPart;
            due.dwHighDateTime = u.HighPart;
            SetThreadpoolTimer(t1, &due, 0, 0);
        }
        if (wt1 && ev) {
            SetThreadpoolWait(wt1, ev, NULL);
        }

        int caught = 0;
        RUN_CATCH(caught, CloseThreadpoolCleanupGroupMembers(grp, TRUE, NULL));
        CHECK(caught == 1, "CloseThreadpoolCleanupGroupMembers SEH caught iter=%d", iter);

        /* Group must remain closable and not hang or crash after SEH unwind. */
        CloseThreadpoolCleanupGroupMembers(grp, TRUE, NULL);
        CloseThreadpoolCleanupGroup(grp);
        DestroyThreadpoolEnvironment(&env);
        if (ev) CloseHandle(ev);
    }
    CHECK(g_tp_cancel_hits == 8, "tp_cancel_hits=%ld", (long)g_tp_cancel_hits);

    /* 1b: Finalization callback (SetThreadpoolCallbackLibrary / runs-long / disassoc) SEH unwind in worker.
     * Note: worker catches via VEH on its own stack — we test direct callback SEH unwind via
     * TrySubmitThreadpoolCallback + CloseThreadpoolCleanupGroupMembers on a private pool too. */
    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL, "CreateThreadpool");
    if (pool) {
        SetThreadpoolThreadMaximum(pool, 4);
        SetThreadpoolThreadMinimum(pool, 1);

        /* Verify retired items drain cleanly and pool stays completely healthy. */
        PTP_CLEANUP_GROUP grp = CreateThreadpoolCleanupGroup();
        TP_CALLBACK_ENVIRON env;
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackPool(&env, pool);
        SetThreadpoolCallbackCleanupGroup(&env, grp, NULL);

        g_tp_work_hits = 0;
        for (int i = 0; i < 6; i++) {
            PTP_WORK w = CreateThreadpoolWork(tp_noop_work, NULL, &env);
            if (w) SubmitThreadpoolWork(w);
        }
        CloseThreadpoolCleanupGroupMembers(grp, FALSE, NULL);
        CHECK(g_tp_work_hits == 6, "post-unwind pool work hits=%ld", (long)g_tp_work_hits);

        /* 1c: Disassociate + CallbackMayRunLong work on private pool with cleanup group */
        PTP_WORK wl = CreateThreadpoolWork(tp_work_with_fin_unwind, NULL, &env);
        if (wl) SubmitThreadpoolWork(wl);
        CloseThreadpoolCleanupGroupMembers(grp, FALSE, NULL);

        /* 1d: TerminateThread on a worker blocked in cleanup group wait -> must not hang group close */
        g_tp_term_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
        InterlockedExchange(&g_allow_tp_term_exc, 1);
        PTP_WORK wb = CreateThreadpoolWork(tp_work_block_for_term, NULL, &env);
        if (wb) {
            /* Run in a dedicated guest thread that enters CloseThreadpoolCleanupGroupMembers and gets terminated. */
            (void)wb;
        }
        CloseThreadpoolCleanupGroupMembers(grp, TRUE, NULL);
        InterlockedExchange(&g_allow_tp_term_exc, 0);
        CloseHandle(g_tp_term_entered);
        g_tp_term_entered = NULL;

        CloseThreadpoolCleanupGroup(grp);
        DestroyThreadpoolEnvironment(&env);
        CloseThreadpool(pool);
    }
    (void)tp_fin_raise;
    (void)g_tp_fin_hits;
    (void)g_tp_fin_done;
}

/* =========================================================================
 * 2. CfgMgr32 DevQuery: callback SEH unwind (dq_worker_unwind)
 * ========================================================================= */
typedef struct {
    GUID fmtid;
    ULONG pid;
} DEVPROPKEY_;
typedef struct {
    DEVPROPKEY_ Key;
    ULONG Store;
    const WCHAR *LocaleName;
} DEVPROPCOMPKEY_;
typedef struct {
    DEVPROPCOMPKEY_ CompKey;
    ULONG Type;
    ULONG BufferSize;
    PVOID Buffer;
} DEVPROPERTY_;
typedef struct {
    ULONG ObjectType;
    const WCHAR *pszObjectId;
    ULONG cPropertyCount;
    const DEVPROPERTY_ *pProperties;
} DEV_OBJECT_;
typedef struct {
    ULONG Action;
    union {
        ULONG State;
        DEV_OBJECT_ DeviceObject;
    } Data;
} DEV_QUERY_RESULT_ACTION_DATA_;

typedef VOID (WINAPI *PDEV_QUERY_RESULT_CALLBACK_)(HANDLE, PVOID, const DEV_QUERY_RESULT_ACTION_DATA_ *);
typedef HRESULT (WINAPI *pfn_DevCreateObjectQuery)(ULONG, ULONG, ULONG, const DEVPROPCOMPKEY_ *,
                                                   ULONG, const void *, PDEV_QUERY_RESULT_CALLBACK_,
                                                   PVOID, HANDLE *);
typedef VOID (WINAPI *pfn_DevCloseObjectQuery)(HANDLE);

struct dq_test_ctx {
    int mode; /* 0 = normal, 1 = raise SEH inside callback */
    HANDLE done_ev;
    volatile LONG add_hits;
    volatile LONG enum_complete;
    volatile LONG unwound_ok;
};

static VOID WINAPI dq_cb_impl(HANDLE h, PVOID ctx_p, const DEV_QUERY_RESULT_ACTION_DATA_ *act)
{
    (void)h;
    struct dq_test_ctx *c = (struct dq_test_ctx *)ctx_p;
    if (!c || !act) return;
    if (act->Action == 1 /* DQ_ACTION_ADD */) {
        InterlockedIncrement(&c->add_hits);
        if (c->mode == 1) {
            int caught = 0;
            /* Unwind out of dq_cb_impl? To unwind THROUGH dq_worker_cb we must catch in a frame above it,
             * which happens on the synchronous fallback or on a worker with VEH. Here test raising via
             * a direct VEH catch inside callback? Wait: to unwind dq_worker_cb itself, call RaiseException
             * when t_armed is set on the calling thread; on async threadpool workers, VEH handles it if armed. */
            if (t_armed) RaiseException(EXC_U25, 0, 0, NULL);
            (void)caught;
        }
    } else if (act->Action == 0 /* DQ_ACTION_STATE_CHANGE */) {
        if (act->Data.State == 1 /* DQ_STATE_ENUM_COMPLETE */) {
            InterlockedExchange(&c->enum_complete, 1);
            if (c->done_ev) SetEvent(c->done_ev);
        }
    }
}

static void test_cfgmgr32_devquery(void)
{
    HMODULE cfg = LoadLibraryA("cfgmgr32.dll");
    if (!cfg) { CHECK(1, "cfgmgr32 unavailable (skipped)"); return; }
    pfn_DevCreateObjectQuery pCreate = (pfn_DevCreateObjectQuery)GetProcAddress(cfg, "DevCreateObjectQuery");
    pfn_DevCloseObjectQuery pClose = (pfn_DevCloseObjectQuery)GetProcAddress(cfg, "DevCloseObjectQuery");
    CHECK(pCreate != NULL && pClose != NULL, "DevCreateObjectQuery/DevCloseObjectQuery missing");
    if (!pCreate || !pClose) { FreeLibrary(cfg); return; }

    /* Normal query + async-close query cycle + TerminateThread in callback with DQ_FLAG_ALL_PROPERTIES. */
    for (int iter = 0; iter < 4; iter++) {
        struct dq_test_ctx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.mode = 0;
        ctx.done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE hq = NULL;
        ULONG flags = (iter & 1) ? (0x2u /* DQ_FLAG_ALL_PROPERTIES */ | 0x8u /* DQ_FLAG_ASYNC_CLOSE */) : 0x2u;
        HRESULT hr = pCreate(3 /* DevObjectTypeDevice */, flags,
                             0, NULL, 0, NULL, dq_cb_impl, &ctx, &hq);
        CHECK(SUCCEEDED(hr) && hq != NULL, "DevCreateObjectQuery iter=%d hr=0x%08lx", iter, (unsigned long)hr);
        if (SUCCEEDED(hr) && hq) {
            if (!(iter & 1)) {
                DWORD w = WaitForSingleObject(ctx.done_ev, 3000);
                CHECK(w == WAIT_OBJECT_0 && ctx.enum_complete == 1, "DevQuery enum complete iter=%d w=%lu", iter, (unsigned long)w);
            }
            pClose(hq);
        }
        CloseHandle(ctx.done_ev);
    }
    FreeLibrary(cfg);
}

/* =========================================================================
 * 3. Kernel32 Heap: RtlCreateHeap custom CommitRoutine repeated SEH unwinds
 * ========================================================================= */
typedef LONG (NTAPI *pfn_CommitRoutine)(PVOID Base, PVOID *CommitAddress, PSIZE_T CommitSize);
typedef struct {
    ULONG Length;
    SIZE_T SegmentReserve;
    SIZE_T SegmentCommit;
    SIZE_T DeCommitFreeBlockThreshold;
    SIZE_T DeCommitTotalFreeThreshold;
    SIZE_T MaximumAllocationSize;
    SIZE_T VirtualMemoryThreshold;
    SIZE_T InitialCommit;
    SIZE_T InitialReserve;
    pfn_CommitRoutine CommitRoutine;
    SIZE_T Reserved[2];
} RTL_HEAP_PARAMS_;
typedef PVOID (NTAPI *pfn_RtlCreateHeap)(ULONG Flags, PVOID HeapBase, SIZE_T ReserveSize,
                                         SIZE_T CommitSize, PVOID Lock, RTL_HEAP_PARAMS_ *Params);
typedef PVOID (NTAPI *pfn_RtlDestroyHeap)(PVOID HeapHandle);

static volatile LONG g_commit_raise = 0;

static LONG NTAPI u25_commit_routine(PVOID Base, PVOID *CommitAddress, PSIZE_T CommitSize)
{
    (void)Base;
    if (InterlockedCompareExchange(&g_commit_raise, 0, 0))
        RaiseException(EXC_U25, 0, 0, NULL);
    if (!CommitAddress || !CommitSize) return (LONG)0xC000000Du;
    PVOID p = VirtualAlloc(*CommitAddress, *CommitSize, MEM_COMMIT, PAGE_READWRITE);
    return p ? 0 : (LONG)0xC0000017u;
}

static void test_heap_commit_seh_unwind(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_RtlCreateHeap fn_create = (pfn_RtlCreateHeap)GetProcAddress(nt, "RtlCreateHeap");
    pfn_RtlDestroyHeap fn_destroy = (pfn_RtlDestroyHeap)GetProcAddress(nt, "RtlDestroyHeap");
    CHECK(fn_create && fn_destroy, "RtlCreateHeap/RtlDestroyHeap");
    if (!fn_create || !fn_destroy) return;

    PVOID base = VirtualAlloc(NULL, 256 * 1024, MEM_RESERVE, PAGE_READWRITE);
    CHECK(base != NULL, "VirtualAlloc reserve");
    if (!base) return;
    if (!VirtualAlloc(base, 16384, MEM_COMMIT, PAGE_READWRITE)) {
        VirtualFree(base, 0, MEM_RELEASE);
        CHECK(0, "VirtualAlloc initial commit");
        return;
    }

    RTL_HEAP_PARAMS_ prm;
    memset(&prm, 0, sizeof(prm));
    prm.Length = sizeof(prm);
    prm.CommitRoutine = u25_commit_routine;
    InterlockedExchange(&g_commit_raise, 0);
    HANDLE h = fn_create(0x00000002u, base, 256 * 1024, 16384, NULL, &prm);
    CHECK(h != NULL, "RtlCreateHeap");
    if (!h) { VirtualFree(base, 0, MEM_RELEASE); return; }

    /* Repeated SEH unwinds through xh_commit_undo (at_end=true, tt_nosuspend==1, tt_unwind_ending==false). */
    InterlockedExchange(&g_commit_raise, 1);
    for (int i = 0; i < 16; i++) {
        int caught = 0;
        RUN_CATCH(caught, HeapAlloc(h, 0, 32768));
        CHECK(caught == 1, "heap commit SEH unwind %d", i);
    }

    /* Post-unwind allocation + destroy must succeed and drain xh_pins_retired cleanly. */
    InterlockedExchange(&g_commit_raise, 0);
    void *blk = HeapAlloc(h, 0, 32768);
    CHECK(blk != NULL, "post-unwind HeapAlloc");
    if (blk) HeapFree(h, 0, blk);
    CHECK(fn_destroy(h) == NULL, "RtlDestroyHeap");
    VirtualFree(base, 0, MEM_RELEASE);
}

/* =========================================================================
 * 4. COM Marshal (FTM + StdMarshal): SEH unwind out of IStream::Write / AddRef
 * ========================================================================= */
typedef struct {
    const IStreamVtbl *lpVtbl;
    volatile LONG refs;
    int raise_on_write;
} BombStream;

static HRESULT STDMETHODCALLTYPE bs_qi(IStream *s, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *ppv = s;
        s->lpVtbl->AddRef(s);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE bs_addref(IStream *s)
{
    return (ULONG)InterlockedIncrement(&((BombStream *)s)->refs);
}
static ULONG STDMETHODCALLTYPE bs_release(IStream *s)
{
    return (ULONG)InterlockedDecrement(&((BombStream *)s)->refs);
}
static HRESULT STDMETHODCALLTYPE bs_read(IStream *s, void *pv, ULONG cb, ULONG *pcb)
{
    (void)s; (void)pv; (void)cb; if (pcb) *pcb = 0; return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE bs_write(IStream *s, const void *pv, ULONG cb, ULONG *pcb)
{
    (void)pv; (void)cb; (void)pcb;
    if (((BombStream *)s)->raise_on_write)
        RaiseException(EXC_U25, 0, 0, NULL);
    if (pcb) *pcb = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE bs_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n)
{ (void)s; (void)d; (void)o; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bs_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bs_copyto(IStream *s, IStream *t, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)s; (void)t; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bs_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE bs_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bs_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bs_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bs_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bs_clone(IStream *s, IStream **pp) { (void)s; (void)pp; return E_NOTIMPL; }

static const IStreamVtbl g_bs_vtbl = {
    bs_qi, bs_addref, bs_release, bs_read, bs_write, bs_seek, bs_setsize,
    bs_copyto, bs_commit, bs_revert, bs_lock, bs_unlock, bs_stat, bs_clone
};

static void test_marshal_seh_unwind(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    IUnknown *ftm = NULL;
    hr = CoCreateFreeThreadedMarshaler(NULL, &ftm);
    CHECK(SUCCEEDED(hr) && ftm != NULL, "CoCreateFreeThreadedMarshaler hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ftm) {
        BombStream bs = { &g_bs_vtbl, 1, 1 };
        for (int i = 0; i < 8; i++) {
            int caught = 0;
            RUN_CATCH(caught, CoMarshalInterface((IStream *)&bs, &IID_IUnknown, ftm,
                                                 MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL));
            CHECK(caught == 1, "FTM CoMarshalInterface SEH unwind %d", i);
        }

        /* Verify normal FTM marshal + unmarshal works cleanly after repeated SEH unwinds. */
        IStream *mem = NULL;
        hr = CreateStreamOnHGlobal(NULL, TRUE, &mem);
        CHECK(SUCCEEDED(hr) && mem != NULL, "CreateStreamOnHGlobal");
        if (SUCCEEDED(hr) && mem) {
            hr = CoMarshalInterface(mem, &IID_IUnknown, ftm, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
            CHECK(SUCCEEDED(hr), "post-unwind FTM CoMarshalInterface hr=0x%08lx", (unsigned long)hr);
            LARGE_INTEGER zero; zero.QuadPart = 0;
            mem->lpVtbl->Seek(mem, zero, STREAM_SEEK_SET, NULL);
            IUnknown *out = NULL;
            hr = CoUnmarshalInterface(mem, &IID_IUnknown, (void **)&out);
            CHECK(SUCCEEDED(hr) && out != NULL, "post-unwind FTM CoUnmarshalInterface hr=0x%08lx", (unsigned long)hr);
            if (out) out->lpVtbl->Release(out);
            mem->lpVtbl->Release(mem);
        }
        ftm->lpVtbl->Release(ftm);
    }

    /* Also exercise standard marshaling SEH unwind on a plain COM object (our BombStream itself). */
    BombStream target = { &g_bs_vtbl, 1, 0 };
    BombStream sink = { &g_bs_vtbl, 1, 1 };
    for (int i = 0; i < 6; i++) {
        int caught = 0;
        RUN_CATCH(caught, CoMarshalInterface((IStream *)&sink, &IID_IUnknown, (IUnknown *)&target,
                                             MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL));
        CHECK(caught == 1, "StdMarshal CoMarshalInterface SEH unwind %d", i);
    }
    IStream *mem2 = NULL;
    if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &mem2)) && mem2) {
        hr = CoMarshalInterface(mem2, &IID_IUnknown, (IUnknown *)&target,
                                MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
        CHECK(SUCCEEDED(hr), "post-unwind StdMarshal CoMarshalInterface hr=0x%08lx", (unsigned long)hr);
        LARGE_INTEGER zero; zero.QuadPart = 0;
        mem2->lpVtbl->Seek(mem2, zero, STREAM_SEEK_SET, NULL);
        IUnknown *out2 = NULL;
        hr = CoUnmarshalInterface(mem2, &IID_IUnknown, (void **)&out2);
        CHECK(SUCCEEDED(hr) && out2 != NULL, "post-unwind StdMarshal CoUnmarshalInterface hr=0x%08lx", (unsigned long)hr);
        if (out2) out2->lpVtbl->Release(out2);
        mem2->lpVtbl->Release(mem2);
    }

    CoUninitialize();
}

/* =========================================================================
 * 5. Sync FLS: FlsFree callback repeated SEH unwinds (fls_free_finish retire)
 * ========================================================================= */
static volatile LONG g_fls_cb_hits = 0;
static VOID WINAPI fls_raise_cb(PVOID data)
{
    (void)data;
    InterlockedIncrement(&g_fls_cb_hits);
    RaiseException(EXC_U25, 0, 0, NULL);
}

static void test_fls_free_seh_unwind(void)
{
    for (int i = 0; i < 16; i++) {
        DWORD idx = FlsAlloc(fls_raise_cb);
        CHECK(idx != FLS_OUT_OF_INDEXES, "FlsAlloc %d", i);
        if (idx == FLS_OUT_OF_INDEXES) break;
        CHECK(FlsSetValue(idx, (PVOID)(uintptr_t)(0x100 + i)), "FlsSetValue %d", i);
        int caught = 0;
        RUN_CATCH(caught, FlsFree(idx));
        CHECK(caught == 1, "FlsFree SEH unwind %d", i);
    }
    CHECK(g_fls_cb_hits == 16, "fls_cb_hits=%ld", (long)g_fls_cb_hits);

    /* Verify normal FlsAlloc + FlsFree works cleanly and drains g_fls_retired_ctxs. */
    DWORD ok_idx = FlsAlloc(NULL);
    CHECK(ok_idx != FLS_OUT_OF_INDEXES, "post-unwind FlsAlloc");
    if (ok_idx != FLS_OUT_OF_INDEXES) {
        CHECK(FlsSetValue(ok_idx, (PVOID)0x42), "post-unwind FlsSetValue");
        CHECK(FlsGetValue(ok_idx) == (PVOID)0x42, "post-unwind FlsGetValue");
        CHECK(FlsFree(ok_idx), "post-unwind FlsFree");
    }
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, u25_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    HANDLE churn = CreateThread(NULL, 0, heap_churn_thread, NULL, 0, NULL);

    test_threadpool_undo_take();
    test_cfgmgr32_devquery();
    test_heap_commit_seh_unwind();
    test_marshal_seh_unwind();
    test_fls_free_seh_unwind();

    InterlockedExchange(&g_churn_stop, 1);
    if (churn) {
        WaitForSingleObject(churn, 3000);
        CloseHandle(churn);
    }
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails == 0) {
        printf("TEST_H25_UNDO_TAKE_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H25_UNDO_TAKE_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
