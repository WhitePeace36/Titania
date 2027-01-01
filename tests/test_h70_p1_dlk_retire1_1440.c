/*
 * Bug Hunt 70 Domain-1 regression test (H70-DLK-05, H70-DLK-08):
 *   1. H70-DLK-05 (src/dstorage.cpp): Retiring DirectStorage CloseState / DsQueue
 *      under TerminateThread must NOT invoke guest D3D12 COM Release() / wfso on
 *      unrelated threads calling CloseHandle / ReadFile / WriteFile; unlocked
 *      DirectStorage entry points (DStorageGetFactory, SetStagingBufferSize, etc.)
 *      must drain retired items cleanly without leaks.
 *   2. H70-DLK-08 (src/d2d1.cpp): Retiring Direct2D SubmitBatch under TerminateThread
 *      must NOT acquire OwnCtxLock or invoke D3D11 SwapDeviceContextState / Unmap /
 *      Release() on unrelated threads calling CloseHandle / ReadFile / WriteFile;
 *      unlocked D2D1 entry points (Flush, D2D1CreateFactory, etc.) must drain
 *      retired batches cleanly without leaks.
 */
#define COBJMACROS
#define CINTERFACE
#include <windows.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
    } \
} while (0)

static int guid_eq(const GUID *a, const GUID *b) { return a && b && memcmp(a, b, sizeof(GUID)) == 0; }

/* ---- Unrelated I/O helper (triggers tt_retire_obj_drain via CloseHandle/ReadFile/WriteFile) ---- */
typedef struct {
    volatile DWORD *tid_slot;
} UnrelatedIoCtx;

static DWORD WINAPI unrelated_io_thread(void *arg)
{
    UnrelatedIoCtx *ctx = (UnrelatedIoCtx *)arg;
    InterlockedExchange((LONG *)ctx->tid_slot, (LONG)GetCurrentThreadId());
    for (int i = 0; i < 16; i++) {
        HANDLE r = NULL, w = NULL;
        if (CreatePipe(&r, &w, NULL, 0)) {
            char msg[4] = { 'p', 'i', 'n', 'g' };
            char buf[4] = { 0 };
            DWORD nw = 0, nr = 0;
            WriteFile(w, msg, sizeof msg, &nw, NULL);
            ReadFile(r, buf, sizeof buf, &nr, NULL);
            CloseHandle(w);
            CloseHandle(r);
        }
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (ev) CloseHandle(ev);
    }
    return 0;
}

static void run_unrelated_io(volatile DWORD *tid_slot)
{
    UnrelatedIoCtx ctx = { tid_slot };
    HANDLE th = CreateThread(NULL, 0, unrelated_io_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread(unrelated_io) failed");
    if (th) {
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "unrelated_io_thread timed out (deadlock?)");
        CloseHandle(th);
    }
    /* Also exercise CloseHandle/ReadFile on the main thread */
    HANDLE r = NULL, w = NULL;
    if (CreatePipe(&r, &w, NULL, 0)) {
        char b = 'x', o = 0;
        DWORD n = 0;
        WriteFile(w, &b, 1, &n, NULL);
        ReadFile(r, &o, 1, &n, NULL);
        CloseHandle(w);
        CloseHandle(r);
    }
}

/* =========================================================================
 * Part 1: H70-DLK-05 (src/dstorage.cpp)
 * ========================================================================= */
#define DS_SOURCE_MEMORY 1ULL
#define DS_PRIO_NORMAL   0

typedef struct {
    UINT32 NumSubmitThreads;
    INT32  NumBuiltInCpuDecompressionThreads;
    BOOL   ForceMappingLayer, DisableBypassIO, DisableTelemetry,
           DisableGpuDecompressionMetacommand, DisableGpuDecompression;
} DS_CONFIG;

typedef struct {
    UINT64 SourceType;
    UINT16 Capacity;
    INT8   Priority;
    const char *Name;
    void *Device;
} DS_QUEUE_DESC;

#define IUNK(T) \
    HRESULT (WINAPI *QueryInterface)(T *, REFIID, void **); \
    ULONG   (WINAPI *AddRef)(T *); \
    ULONG   (WINAPI *Release)(T *);

typedef struct IDStorageQueue2_t { const struct { IUNK(struct IDStorageQueue2_t)
    void   (WINAPI *EnqueueRequest)(struct IDStorageQueue2_t *, const void *);
    void   (WINAPI *EnqueueStatus)(struct IDStorageQueue2_t *, void *, UINT32);
    void   (WINAPI *EnqueueSignal)(struct IDStorageQueue2_t *, void *, UINT64);
    void   (WINAPI *Submit)(struct IDStorageQueue2_t *);
    void   (WINAPI *CancelRequestsWithTag)(struct IDStorageQueue2_t *, UINT64, UINT64);
    void   (WINAPI *Close)(struct IDStorageQueue2_t *);
    HANDLE (WINAPI *GetErrorEvent)(struct IDStorageQueue2_t *);
    void   (WINAPI *RetrieveErrorRecord)(struct IDStorageQueue2_t *, void *);
    void   (WINAPI *Query)(struct IDStorageQueue2_t *, void *);
    void   (WINAPI *EnqueueSetEvent)(struct IDStorageQueue2_t *, HANDLE);
    UINT32 (WINAPI *GetCompressionSupport)(struct IDStorageQueue2_t *, UINT8);
} *lpVtbl; } IDStorageQueue2_t;

typedef struct IDStorageFactory_t { const struct { IUNK(struct IDStorageFactory_t)
    HRESULT (WINAPI *CreateQueue)(struct IDStorageFactory_t *, const DS_QUEUE_DESC *, REFIID, void **);
    HRESULT (WINAPI *OpenFile)(struct IDStorageFactory_t *, const WCHAR *, REFIID, void **);
    HRESULT (WINAPI *CreateStatusArray)(struct IDStorageFactory_t *, UINT32, const char *, REFIID, void **);
    void    (WINAPI *SetDebugFlags)(struct IDStorageFactory_t *, UINT32);
    HRESULT (WINAPI *SetStagingBufferSize)(struct IDStorageFactory_t *, UINT32);
} *lpVtbl; } IDStorageFactory_t;

static const GUID kIID_IDStorageFactory =
    { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1 } };
static const GUID kIID_IDStorageQueue2 =
    { 0xb1c9d643, 0x3a49, 0x44a2, { 0xb4, 0x6f, 0x65, 0x36, 0x49, 0x47, 0x0d, 0x18 } };

typedef struct {
    void **vt;
    volatile LONG refs;
    volatile LONG release_calls;
    volatile LONG wrong_thread;
    int block_on_release;
    HANDLE ev_in_rel;
    HANDLE ev_block;
    volatile DWORD *unrelated_tid;
} MockDsFence;

static HRESULT WINAPI mdsf_qi(MockDsFence *f, REFIID riid, void **out) { (void)f; (void)riid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mdsf_addref(MockDsFence *f) { return (ULONG)InterlockedIncrement(&f->refs); }
static ULONG WINAPI mdsf_release(MockDsFence *f)
{
    InterlockedIncrement(&f->release_calls);
    if (f->unrelated_tid && GetCurrentThreadId() == (DWORD)InterlockedCompareExchange((LONG *)f->unrelated_tid, 0, 0))
        InterlockedIncrement(&f->wrong_thread);
    if (f->block_on_release) {
        f->block_on_release = 0;
        SetEvent(f->ev_in_rel);
        WaitForSingleObject(f->ev_block, INFINITE);
    }
    return (ULONG)InterlockedDecrement(&f->refs);
}
static HRESULT WINAPI mdsf_stub(MockDsFence *f) { (void)f; return S_OK; }
static HRESULT WINAPI mdsf_signal(MockDsFence *f, UINT64 v) { (void)f; (void)v; return S_OK; }
static void *g_mdsf_vt[12] = {
    (void *)mdsf_qi, (void *)mdsf_addref, (void *)mdsf_release,
    (void *)mdsf_stub, (void *)mdsf_stub, (void *)mdsf_stub, (void *)mdsf_stub,
    (void *)mdsf_stub, (void *)mdsf_stub, (void *)mdsf_stub, (void *)mdsf_signal,
    (void *)mdsf_stub
};

static DWORD WINAPI ds_close_thread(void *arg)
{
    IDStorageQueue2_t *q = (IDStorageQueue2_t *)arg;
    q->lpVtbl->Close(q);
    return 0;
}

static DWORD WINAPI ds_release_thread(void *arg)
{
    IDStorageQueue2_t *q = (IDStorageQueue2_t *)arg;
    q->lpVtbl->Release(q);
    return 0;
}

static void test_dstorage_retire_isolation(void)
{
    HMODULE hds = LoadLibraryA("dstorage.dll");
    CHECK(hds != NULL, "LoadLibraryA(dstorage.dll)");
    if (!hds) return;
    typedef HRESULT (WINAPI *pGetFactory)(REFIID, void **);
    typedef HRESULT (WINAPI *pSetCfg)(const DS_CONFIG *);
    pGetFactory fnGetFactory = (pGetFactory)GetProcAddress(hds, "DStorageGetFactory");
    pSetCfg fnSetCfg = (pSetCfg)GetProcAddress(hds, "DStorageSetConfiguration");
    CHECK(fnGetFactory && fnSetCfg, "dstorage exports");
    if (!fnGetFactory || !fnSetCfg) { FreeLibrary(hds); return; }

    IDStorageFactory_t *fac = NULL;
    HRESULT hr = fnGetFactory(&kIID_IDStorageFactory, (void **)&fac);
    CHECK(hr == S_OK && fac, "DStorageGetFactory hr=%#lx", (unsigned long)hr);
    if (!fac) { FreeLibrary(hds); return; }

    /* Sub-test 1a: Close() terminated mid-release_cmd_refs -> retires CloseState;
     * unrelated CloseHandle/ReadFile must NOT drain it; DStorageGetFactory must drain it. */
    {
        DS_QUEUE_DESC qd = { DS_SOURCE_MEMORY, 128, DS_PRIO_NORMAL, "h70_ds_a", NULL };
        IDStorageQueue2_t *q = NULL;
        hr = fac->lpVtbl->CreateQueue(fac, &qd, &kIID_IDStorageQueue2, (void **)&q);
        CHECK(hr == S_OK && q, "CreateQueue(1a) hr=%#lx", (unsigned long)hr);
        if (q) {
            volatile DWORD unrel_tid = 0;
            HANDLE ev_in = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE ev_blk = CreateEventW(NULL, TRUE, FALSE, NULL);
            MockDsFence f1 = { g_mdsf_vt, 1, 0, 0, 1, ev_in, ev_blk, &unrel_tid };
            MockDsFence f2 = { g_mdsf_vt, 1, 0, 0, 0, NULL, NULL, &unrel_tid };

            q->lpVtbl->EnqueueSignal(q, &f1, 1);
            q->lpVtbl->EnqueueSignal(q, &f2, 2);
            CHECK(f1.refs == 2 && f2.refs == 2, "expected AddRef on staged fences: %ld %ld", f1.refs, f2.refs);

            HANDLE th = CreateThread(NULL, 0, ds_close_thread, q, 0, NULL);
            CHECK(th != NULL, "CreateThread(ds_close_thread)");
            CHECK(WaitForSingleObject(ev_in, 5000) == WAIT_OBJECT_0, "f1->Release not entered");
            CHECK(TerminateThread(th, 1), "TerminateThread(ds_close_thread)");
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "terminated ds_close_thread did not exit");
            CloseHandle(th);

            /* Unrelated CloseHandle / ReadFile / WriteFile must NOT run close_state_drain */
            run_unrelated_io(&unrel_tid);
            CHECK(f2.release_calls == 0, "H70-DLK-05 REGRESSION: unrelated CloseHandle/ReadFile invoked guest fence Release (%ld)", f2.release_calls);
            CHECK(f2.wrong_thread == 0, "H70-DLK-05 REGRESSION: guest fence Release ran on unrelated thread");

            /* Unlocked DirectStorage entry point MUST drain retired CloseState cleanly */
            IDStorageFactory_t *fac2 = NULL;
            hr = fnGetFactory(&kIID_IDStorageFactory, (void **)&fac2);
            CHECK(hr == S_OK && fac2, "DStorageGetFactory drain hr=%#lx", (unsigned long)hr);
            if (fac2) fac2->lpVtbl->Release(fac2);
            CHECK(f2.release_calls == 1 && f2.refs == 1, "CloseState did not drain cleanly: calls=%ld refs=%ld", f2.release_calls, f2.refs);

            q->lpVtbl->Release(q);
            CloseHandle(ev_in);
            CloseHandle(ev_blk);
        }
    }

    /* Sub-test 1b: Release() to 0 terminated mid-close_impl -> retires CloseState + DsQueue;
     * unrelated CloseHandle/ReadFile must NOT drain it; SetStagingBufferSize must drain it and succeed. */
    {
        DS_QUEUE_DESC qd = { DS_SOURCE_MEMORY, 128, DS_PRIO_NORMAL, "h70_ds_b", NULL };
        IDStorageQueue2_t *q = NULL;
        hr = fac->lpVtbl->CreateQueue(fac, &qd, &kIID_IDStorageQueue2, (void **)&q);
        CHECK(hr == S_OK && q, "CreateQueue(1b) hr=%#lx", (unsigned long)hr);
        if (q) {
            volatile DWORD unrel_tid = 0;
            HANDLE ev_in = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE ev_blk = CreateEventW(NULL, TRUE, FALSE, NULL);
            MockDsFence f1 = { g_mdsf_vt, 1, 0, 0, 1, ev_in, ev_blk, &unrel_tid };
            MockDsFence f2 = { g_mdsf_vt, 1, 0, 0, 0, NULL, NULL, &unrel_tid };

            q->lpVtbl->EnqueueSignal(q, &f1, 10);
            q->lpVtbl->EnqueueSignal(q, &f2, 20);

            HANDLE th = CreateThread(NULL, 0, ds_release_thread, q, 0, NULL);
            CHECK(th != NULL, "CreateThread(ds_release_thread)");
            CHECK(WaitForSingleObject(ev_in, 5000) == WAIT_OBJECT_0, "f1(1b)->Release not entered");
            CHECK(TerminateThread(th, 1), "TerminateThread(ds_release_thread)");
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "terminated ds_release_thread did not exit");
            CloseHandle(th);

            run_unrelated_io(&unrel_tid);
            CHECK(f2.release_calls == 0, "H70-DLK-05 REGRESSION (1b): unrelated I/O invoked guest Release (%ld)", f2.release_calls);
            CHECK(f2.wrong_thread == 0, "H70-DLK-05 REGRESSION (1b): guest Release ran on unrelated thread");

            hr = fac->lpVtbl->SetStagingBufferSize(fac, 32u * 1024u * 1024u);
            CHECK(hr == S_OK, "SetStagingBufferSize after drain hr=%#lx", (unsigned long)hr);
            CHECK(f2.release_calls == 1 && f2.refs == 1, "1b drain incomplete: calls=%ld refs=%ld", f2.release_calls, f2.refs);

            CloseHandle(ev_in);
            CloseHandle(ev_blk);
        }
    }

    CHECK(fnSetCfg(NULL) == S_OK, "DStorageSetConfiguration(NULL) after all queues drained");
    fac->lpVtbl->Release(fac);
    FreeLibrary(hds);
}

/* =========================================================================
 * Part 2: H70-DLK-08 (src/d2d1.cpp)
 * ========================================================================= */
static const GUID kIID_IUnknown             = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_ID2D1Factory1        = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID kIID_ID3D11Device         = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID kIID_ID3D11Device1        = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID kIID_ID3D11DeviceContext1 = { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };
static const GUID kIID_IDXGIDevice          = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };

typedef struct MockD3D {
    void **vt;
    volatile LONG refs;
    int kind; /* 1=dev, 2=ctx, 3=res, 4=prev_state */
} MockD3D;

static void *g_dev_vt[64];
static void *g_ctx_vt[140];
static void *g_res_vt[8];
static void *g_pstate_vt[8];

static volatile LONG g_block_clear = 0;
static HANDLE g_ev_in_d3d = NULL;
static HANDLE g_ev_d3d_blk = NULL;
static volatile DWORD g_d2d_unrel_tid = 0;
static volatile LONG g_swap_restore_calls = 0;
static volatile LONG g_prev_state_releases = 0;
static volatile LONG g_d2d_wrong_thread = 0;
static MockD3D *g_active_prev_state = NULL;
static volatile LONG g_pstate_throw_on_rel = 0;

#define H70_TEST_EXC 0xE0007008u
static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h70_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != H70_TEST_EXC ||
        GetCurrentThreadId() != g_seh_tid || !g_seh_armed)
        return EXCEPTION_CONTINUE_SEARCH;
    g_seh_armed = 0;
    longjmp(g_seh_jb, 1);
}

static MockD3D *md3d_new(void **vt, int kind)
{
    MockD3D *o = (MockD3D *)calloc(1, sizeof *o);
    o->vt = vt;
    o->refs = 1;
    o->kind = kind;
    return o;
}
static ULONG WINAPI md3d_addref(MockD3D *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI md3d_release(MockD3D *o)
{
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) free(o);
    return (ULONG)r;
}
static ULONG WINAPI mpstate_release(MockD3D *o)
{
    InterlockedIncrement(&g_prev_state_releases);
    if (GetCurrentThreadId() == (DWORD)InterlockedCompareExchange((LONG *)&g_d2d_unrel_tid, 0, 0))
        InterlockedIncrement(&g_d2d_wrong_thread);
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) free(o);
    if (InterlockedExchange(&g_pstate_throw_on_rel, 0))
        RaiseException(H70_TEST_EXC, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI md3d_qi(MockD3D *o, REFIID iid, void **out)
{
    *out = NULL;
    if (guid_eq(iid, &kIID_IUnknown)) { md3d_addref(o); *out = o; return S_OK; }
    if (o->kind == 1 && (guid_eq(iid, &kIID_ID3D11Device) || guid_eq(iid, &kIID_ID3D11Device1) || guid_eq(iid, &kIID_IDXGIDevice))) {
        md3d_addref(o); *out = o; return S_OK;
    }
    if (o->kind == 2 && guid_eq(iid, &kIID_ID3D11DeviceContext1)) { md3d_addref(o); *out = o; return S_OK; }
    return E_NOINTERFACE;
}
static HRESULT WINAPI md3d_create4(MockD3D *d, const void *a, const void *b, void **out) { (void)d; (void)a; (void)b; *out = md3d_new(g_res_vt, 3); return S_OK; }
static HRESULT WINAPI md3d_create5(MockD3D *d, const void *a, SIZE_T b, void *c, void **out) { (void)d; (void)a; (void)b; (void)c; *out = md3d_new(g_res_vt, 3); return S_OK; }
static HRESULT WINAPI md3d_create3(MockD3D *d, const void *a, void **out) { (void)d; (void)a; *out = md3d_new(g_res_vt, 3); return S_OK; }
static UINT WINAPI md3d_fl(MockD3D *d) { (void)d; return 0xb000; }
static HRESULT WINAPI md3d_removed(MockD3D *d) { (void)d; return S_OK; }
static void WINAPI md3d_imm_ctx(MockD3D *d, void **out) { (void)d; *out = md3d_new(g_ctx_vt, 2); }
static HRESULT WINAPI md3d_ctx_state(MockD3D *d, UINT f, const UINT *fl, UINT n, UINT sdk, REFIID iid, UINT *ch, void **out)
{
    (void)d; (void)f; (void)fl; (void)n; (void)sdk; (void)iid;
    if (ch) *ch = 0xb000;
    *out = md3d_new(g_res_vt, 3);
    return S_OK;
}

/* Mock ID3D11DeviceContext1 methods (exact __stdcall arity for i386!) */
static void WINAPI mctx_v1(void *c) { (void)c; }
static void WINAPI mctx_v2(void *c, void *a) { (void)c; (void)a; }
static void WINAPI mctx_v2u(void *c, UINT a) { (void)c; (void)a; }
static void WINAPI mctx_v3(void *c, UINT a, const void *b) { (void)c; (void)a; (void)b; }
static void WINAPI mctx_v3uu(void *c, UINT a, UINT b) { (void)c; (void)a; (void)b; }
static void WINAPI mctx_v3pu(void *c, void *a, UINT b) { (void)c; (void)a; (void)b; }
static void WINAPI mctx_v3pp(void *c, void *a, void *b) { (void)c; (void)a; (void)b; }
static void WINAPI mctx_v4uup(void *c, UINT a, UINT b, void *const *p) { (void)c; (void)a; (void)b; (void)p; }
static void WINAPI mctx_v4ppu(void *c, void *a, void *const *b, UINT n) { (void)c; (void)a; (void)b; (void)n; }
static void WINAPI mctx_v4upp(void *c, UINT a, void *const *b, void *d) { (void)c; (void)a; (void)b; (void)d; }
static void WINAPI mctx_v4pfu(void *c, void *a, const float *b, UINT m) { (void)c; (void)a; (void)b; (void)m; }
static void WINAPI mctx_v5(void *c, UINT a, UINT b, UINT d, UINT e) { (void)c; (void)a; (void)b; (void)d; (void)e; }
static void WINAPI mctx_v7(void *c, void *a, UINT b, const void *d, const void *e, UINT f, UINT g) { (void)c; (void)a; (void)b; (void)d; (void)e; (void)f; (void)g; }
static void WINAPI mctx_v9(void *c, void *a, UINT b, UINT d, UINT e, UINT f, void *g, UINT h, const void *i) { (void)c; (void)a; (void)b; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i; }
static HRESULT WINAPI mctx_map(void *c, void *res, UINT sub, UINT mtype, UINT flags, void *mapped)
{ (void)c; (void)res; (void)sub; (void)mtype; (void)flags; (void)mapped; return E_FAIL; }
static void WINAPI mctx_clear_rtv(void *c, void *rtv, const float *col)
{
    (void)c; (void)rtv; (void)col;
    if (InterlockedExchange(&g_block_clear, 0)) {
        SetEvent(g_ev_in_d3d);
        WaitForSingleObject(g_ev_d3d_blk, INFINITE);
    }
}
static void WINAPI mctx_swap_state(void *c, void *new_state, void **prev_out)
{
    (void)c;
    if (prev_out) {
        MockD3D *ps = md3d_new(g_pstate_vt, 4);
        g_active_prev_state = ps;
        *prev_out = ps;
    } else {
        InterlockedIncrement(&g_swap_restore_calls);
        if (GetCurrentThreadId() == (DWORD)InterlockedCompareExchange((LONG *)&g_d2d_unrel_tid, 0, 0))
            InterlockedIncrement(&g_d2d_wrong_thread);
        (void)new_state;
    }
}

static void init_d3d_vtables(void)
{
    g_res_vt[0] = (void *)md3d_qi; g_res_vt[1] = (void *)md3d_addref; g_res_vt[2] = (void *)md3d_release;
    g_pstate_vt[0] = (void *)md3d_qi; g_pstate_vt[1] = (void *)md3d_addref; g_pstate_vt[2] = (void *)mpstate_release;

    g_dev_vt[0] = (void *)md3d_qi; g_dev_vt[1] = (void *)md3d_addref; g_dev_vt[2] = (void *)md3d_release;
    g_dev_vt[3] = (void *)md3d_create4; g_dev_vt[5] = (void *)md3d_create4;
    g_dev_vt[7] = (void *)md3d_create4; g_dev_vt[9] = (void *)md3d_create4;
    g_dev_vt[12] = (void *)md3d_create5; g_dev_vt[15] = (void *)md3d_create5;
    g_dev_vt[20] = (void *)md3d_create3; g_dev_vt[22] = (void *)md3d_create3; g_dev_vt[23] = (void *)md3d_create3;
    g_dev_vt[37] = (void *)md3d_fl; g_dev_vt[39] = (void *)md3d_removed;
    g_dev_vt[40] = (void *)md3d_imm_ctx; g_dev_vt[47] = (void *)md3d_ctx_state;

    g_ctx_vt[0] = (void *)md3d_qi; g_ctx_vt[1] = (void *)md3d_addref; g_ctx_vt[2] = (void *)md3d_release;
    g_ctx_vt[7] = (void *)mctx_v4uup; g_ctx_vt[8] = (void *)mctx_v4uup;
    g_ctx_vt[9] = (void *)mctx_v4ppu; g_ctx_vt[10] = (void *)mctx_v4uup;
    g_ctx_vt[11] = (void *)mctx_v4ppu; g_ctx_vt[13] = (void *)mctx_v3uu;
    g_ctx_vt[14] = (void *)mctx_map; g_ctx_vt[15] = (void *)mctx_v3pu;
    g_ctx_vt[16] = (void *)mctx_v4uup; g_ctx_vt[17] = (void *)mctx_v2;
    g_ctx_vt[21] = (void *)mctx_v5; g_ctx_vt[23] = (void *)mctx_v4ppu;
    g_ctx_vt[24] = (void *)mctx_v2u; g_ctx_vt[25] = (void *)mctx_v4uup;
    g_ctx_vt[33] = (void *)mctx_v4upp; g_ctx_vt[35] = (void *)mctx_v4pfu;
    g_ctx_vt[36] = (void *)mctx_v3pu; g_ctx_vt[43] = (void *)mctx_v2;
    g_ctx_vt[44] = (void *)mctx_v3; g_ctx_vt[45] = (void *)mctx_v3;
    g_ctx_vt[46] = (void *)mctx_v9; g_ctx_vt[47] = (void *)mctx_v3pp;
    g_ctx_vt[48] = (void *)mctx_v7; g_ctx_vt[50] = (void *)mctx_clear_rtv;
    g_ctx_vt[60] = (void *)mctx_v4ppu; g_ctx_vt[64] = (void *)mctx_v4ppu;
    g_ctx_vt[111] = (void *)mctx_v1; g_ctx_vt[131] = (void *)mctx_swap_state;
}

static DWORD WINAPI d2d_enddraw_thread(void *arg)
{
    ID2D1RenderTarget *rt = (ID2D1RenderTarget *)arg;
    ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
    return 0;
}

static ULONG peek_refs(void *u)
{
    IUnknown_AddRef((IUnknown *)u);
    return IUnknown_Release((IUnknown *)u);
}

static void test_d2d1_retire_isolation(void)
{
    init_d3d_vtables();
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibraryA(d2d1.dll)");
    if (!hd2d) return;
    typedef HRESULT (WINAPI *pD2D1CreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    pD2D1CreateFactory fnCreate = (pD2D1CreateFactory)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(fnCreate != NULL, "GetProcAddress(D2D1CreateFactory)");
    if (!fnCreate) { FreeLibrary(hd2d); return; }

    g_ev_in_d3d = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_ev_d3d_blk = CreateEventW(NULL, TRUE, FALSE, NULL);

    ID2D1Factory1 *fac = NULL;
    HRESULT hr = fnCreate(D2D1_FACTORY_TYPE_MULTI_THREADED, &kIID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) { FreeLibrary(hd2d); return; }

    MockD3D *mdev = md3d_new(g_dev_vt, 1);
    ID2D1Device *dev = NULL;
    hr = ID2D1Factory1_CreateDevice(fac, (IDXGIDevice *)mdev, &dev);
    CHECK(hr == S_OK && dev, "CreateDevice hr=%#lx", (unsigned long)hr);

    ID2D1DeviceContext *dc = NULL;
    ID2D1Bitmap1 *bmp = NULL;
    if (dev) {
        hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
        CHECK(hr == S_OK && dc, "CreateDeviceContext hr=%#lx", (unsigned long)hr);
    }
    if (dc) {
        D2D1_SIZE_U sz = { 16, 16 };
        D2D1_BITMAP_PROPERTIES1 bp;
        memset(&bp, 0, sizeof bp);
        bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
        bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
        bp.dpiX = 96.0f;
        bp.dpiY = 96.0f;
        bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
        hr = dc->lpVtbl->CreateBitmap(dc, sz, NULL, 0, &bp, &bmp);
        CHECK(hr == S_OK && bmp, "CreateBitmap(TARGET) hr=%#lx", (unsigned long)hr);
    }

    /* Sub-test 2a: TerminateThread mid-Device::submit() -> retires SubmitBatch;
     * unrelated CloseHandle/ReadFile must NOT call SwapDeviceContextState / Release;
     * unlocked dc->Flush() must drain it cleanly. */
    if (dc && bmp) {
        ID2D1DeviceContext_SetTarget(dc, (void *)bmp);
        D2D1_COLOR_F col = { 0.1f, 0.2f, 0.3f, 1.0f };
        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
        ID2D1RenderTarget_Clear((ID2D1RenderTarget *)dc, &col);

        ResetEvent(g_ev_in_d3d);
        InterlockedExchange(&g_swap_restore_calls, 0);
        InterlockedExchange(&g_prev_state_releases, 0);
        InterlockedExchange(&g_d2d_wrong_thread, 0);
        InterlockedExchange((LONG *)&g_d2d_unrel_tid, 0);
        InterlockedExchange(&g_block_clear, 1);

        HANDLE th = CreateThread(NULL, 0, d2d_enddraw_thread, dc, 0, NULL);
        CHECK(th != NULL, "CreateThread(d2d_enddraw_thread 2a)");
        CHECK(WaitForSingleObject(g_ev_in_d3d, 5000) == WAIT_OBJECT_0, "ClearRenderTargetView not entered (2a)");
        CHECK(TerminateThread(th, 1), "TerminateThread(d2d_enddraw_thread 2a)");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "terminated d2d_enddraw_thread(2a) did not exit");
        CloseHandle(th);

        run_unrelated_io(&g_d2d_unrel_tid);
        ULONG dev_refs_before_drain = peek_refs(dev);
        CHECK(g_swap_restore_calls == 0, "H70-DLK-08 REGRESSION (2a): unrelated CloseHandle/ReadFile called SwapDeviceContextState (%ld)", g_swap_restore_calls);
        CHECK(g_prev_state_releases == 0, "H70-DLK-08 REGRESSION (2a): unrelated CloseHandle/ReadFile released prev_state (%ld)", g_prev_state_releases);
        CHECK(g_d2d_wrong_thread == 0, "H70-DLK-08 REGRESSION (2a): D3D11 callback ran on unrelated thread");

        /* Unlocked D2D1 entry point MUST drain the retired SubmitBatch (dropping its dev ref + releasing prev_state) */
        ID2D1RenderTarget_Flush((ID2D1RenderTarget *)dc, NULL, NULL);
        ULONG dev_refs_after_drain = peek_refs(dev);
        CHECK(g_swap_restore_calls == 1, "2a Flush did not restore D3D11 state: %ld", g_swap_restore_calls);
        CHECK(g_prev_state_releases == 1, "2a Flush did not release prev_state: %ld", g_prev_state_releases);
        CHECK(dev_refs_after_drain + 1 == dev_refs_before_drain, "2a Flush did not drop SubmitBatch dev ref: before=%lu after=%lu",
              (unsigned long)dev_refs_before_drain, (unsigned long)dev_refs_after_drain);
        CHECK(g_d2d_wrong_thread == 0, "2a wrong_thread=%ld", g_d2d_wrong_thread);
    }

    /* Sub-test 2b: Second retired SubmitBatch drained via D2D1CreateFactory export */
    if (dev && bmp) {
        ID2D1DeviceContext *dc2 = NULL;
        hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc2);
        CHECK(hr == S_OK && dc2, "CreateDeviceContext(2b) hr=%#lx", (unsigned long)hr);
        if (dc2) {
            ID2D1DeviceContext_SetTarget(dc2, (void *)bmp);
            D2D1_COLOR_F col = { 0.4f, 0.5f, 0.6f, 1.0f };
            ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc2);
            ID2D1RenderTarget_Clear((ID2D1RenderTarget *)dc2, &col);

            ResetEvent(g_ev_in_d3d);
            InterlockedExchange(&g_swap_restore_calls, 0);
            InterlockedExchange(&g_prev_state_releases, 0);
            InterlockedExchange(&g_d2d_wrong_thread, 0);
            InterlockedExchange((LONG *)&g_d2d_unrel_tid, 0);
            InterlockedExchange(&g_block_clear, 1);

            HANDLE th = CreateThread(NULL, 0, d2d_enddraw_thread, dc2, 0, NULL);
            CHECK(th != NULL, "CreateThread(d2d_enddraw_thread 2b)");
            CHECK(WaitForSingleObject(g_ev_in_d3d, 5000) == WAIT_OBJECT_0, "ClearRenderTargetView not entered (2b)");
            CHECK(TerminateThread(th, 1), "TerminateThread(d2d_enddraw_thread 2b)");
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "terminated d2d_enddraw_thread(2b) did not exit");
            CloseHandle(th);

            run_unrelated_io(&g_d2d_unrel_tid);
            ULONG dev_refs_before_drain = peek_refs(dev);
            CHECK(g_swap_restore_calls == 0 && g_prev_state_releases == 0,
                  "H70-DLK-08 REGRESSION (2b): unrelated I/O drained batch (swap=%ld rel=%ld)",
                  g_swap_restore_calls, g_prev_state_releases);

            ID2D1Factory1 *fac2 = NULL;
            hr = fnCreate(D2D1_FACTORY_TYPE_SINGLE_THREADED, &kIID_ID2D1Factory1, NULL, (void **)&fac2);
            CHECK(hr == S_OK && fac2, "D2D1CreateFactory(2b) hr=%#lx", (unsigned long)hr);
            if (fac2) IUnknown_Release((IUnknown *)fac2);
            ULONG dev_refs_after_drain = peek_refs(dev);
            CHECK(g_swap_restore_calls == 1 && g_prev_state_releases == 1,
                  "2b D2D1CreateFactory did not drain batch (swap=%ld rel=%ld)",
                  g_swap_restore_calls, g_prev_state_releases);
            CHECK(dev_refs_after_drain + 1 == dev_refs_before_drain, "2b drain did not drop SubmitBatch dev ref: before=%lu after=%lu",
                  (unsigned long)dev_refs_before_drain, (unsigned long)dev_refs_after_drain);

            IUnknown_Release((IUnknown *)dc2);
        }
    }

    /* Sub-test 2c (review #6259): Guest SEH/longjmp during d2d_drain_retired_batches()
     * inside Device::destroy() must NOT leak the Device being destroyed (must destroy
     * and release its D3D11 device ref BEFORE draining retired batches). */
    if (dev && bmp) {
        g_seh_tid = GetCurrentThreadId();
        void *vh = AddVectoredExceptionHandler(1, h70_veh);
        ID2D1DeviceContext *dc3 = NULL;
        hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc3);
        CHECK(hr == S_OK && dc3, "CreateDeviceContext(2c) hr=%#lx", (unsigned long)hr);
        MockD3D *mdev_b = md3d_new(g_dev_vt, 1);
        ID2D1Device *dev_b = NULL;
        hr = ID2D1Factory1_CreateDevice(fac, (IDXGIDevice *)mdev_b, &dev_b);
        CHECK(hr == S_OK && dev_b, "CreateDevice(2c dev_b) hr=%#lx", (unsigned long)hr);
        CHECK(mdev_b->refs >= 2, "2c expected dev_b to hold mdev_b ref: %ld", mdev_b->refs);
        if (dc3 && dev_b) {
            ID2D1DeviceContext_SetTarget(dc3, (void *)bmp);
            D2D1_COLOR_F col = { 0.7f, 0.8f, 0.9f, 1.0f };
            ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc3);
            ID2D1RenderTarget_Clear((ID2D1RenderTarget *)dc3, &col);

            ResetEvent(g_ev_in_d3d);
            InterlockedExchange(&g_swap_restore_calls, 0);
            InterlockedExchange(&g_prev_state_releases, 0);
            InterlockedExchange(&g_d2d_wrong_thread, 0);
            InterlockedExchange(&g_block_clear, 1);

            HANDLE th = CreateThread(NULL, 0, d2d_enddraw_thread, dc3, 0, NULL);
            CHECK(th != NULL, "CreateThread(d2d_enddraw_thread 2c)");
            CHECK(WaitForSingleObject(g_ev_in_d3d, 5000) == WAIT_OBJECT_0, "ClearRenderTargetView not entered (2c)");
            CHECK(TerminateThread(th, 1), "TerminateThread(d2d_enddraw_thread 2c)");
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "terminated d2d_enddraw_thread(2c) did not exit");
            CloseHandle(th);

            /* Arm SEH throw inside retired batch's prev_state->Release(), then destroy dev_b */
            InterlockedExchange(&g_pstate_throw_on_rel, 1);
            int caught = 0;
            if (!setjmp(g_seh_jb)) {
                g_seh_armed = 1;
                IUnknown_Release((IUnknown *)dev_b);
            } else {
                caught = 1;
            }
            g_seh_armed = 0;
            dev_b = NULL;
            CHECK(caught == 1, "2c expected SEH throw during Device::destroy retired-batch drain");
            CHECK(mdev_b->refs == 1, "2c REGRESSION: Device::destroy leaked dev_b/mdev_b on SEH in drain (refs=%ld)", mdev_b->refs);
            /* Drain any remainder cleanly on next D2D1 call */
            ID2D1RenderTarget_Flush((ID2D1RenderTarget *)dc3, NULL, NULL);
            CHECK(g_swap_restore_calls == 1 && g_prev_state_releases == 1,
                  "2c batch drain state: swap=%ld rel=%ld", g_swap_restore_calls, g_prev_state_releases);
        }
        if (dev_b) IUnknown_Release((IUnknown *)dev_b);
        if (dc3) IUnknown_Release((IUnknown *)dc3);
        md3d_release(mdev_b);
        if (vh) RemoveVectoredExceptionHandler(vh);
    }

    if (bmp) IUnknown_Release((IUnknown *)bmp);
    if (dc) IUnknown_Release((IUnknown *)dc);
    if (dev) IUnknown_Release((IUnknown *)dev);
    IUnknown_Release((IUnknown *)fac);
    /* SelfPin/ComPin intentionally skip Release() under TerminateThread (tt_unwind_ending),
     * so dev stays pinned at 1 ref on mdev; verify mdev has no extra leaked refs beyond that. */
    CHECK(mdev->refs <= 2, "MockD3D device unexpected extra refs: %ld", mdev->refs);
    md3d_release(mdev);

    CloseHandle(g_ev_in_d3d);
    CloseHandle(g_ev_d3d_blk);
    FreeLibrary(hd2d);
}

int main(void)
{
    test_dstorage_retire_isolation();
    test_d2d1_retire_isolation();
    printf(g_fails ? "TEST_H70_P1_DLK_RETIRE1_1440 FAIL (%d)\n" : "TEST_H70_P1_DLK_RETIRE1_1440 OK\n", g_fails);
    return g_fails != 0;
}
