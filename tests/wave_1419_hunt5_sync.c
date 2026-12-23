/*
 * Wave 1419 (Hunt-5): Core Deadlocks, Suspend Safety & Sync Hygiene regression test.
 *   1. tt_mutex_unlock_unwind on a region mutex across both SEH RaiseException (tt_nosuspend==0) and direct
 *      longjmp (tt_nosuspend>0), plus GDI gdi_guard + tt_self_pid under concurrent SuspendThread.
 *   2. shcore_ext SharedMutex UnwindLock on guest IStream SEH unwind + SyncCompletedWaiter ev ownership.
 *   3. Concurrent pthread_once (actctx, user32 dpi_init, kernelbase EncodeRemotePointer, cfgmgr32) under SuspendThread.
 *   4. SetServiceStatus concurrent rapid transitions (monotonic generation io_lock flush).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objidl.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (err=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

typedef LONGLONG (WINAPI *pTitaniaRegionTest_t)(int op, DWORD arg);
static pTitaniaRegionTest_t g_region_test = NULL;

/* ------------------------------------------------------------------ 1. GDI SEH unwind + SuspendThread */
static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_tid = 0;
static volatile DWORD g_seh_want_code = 0;
static volatile LONG g_seh_caught = 0;

static LONG CALLBACK veh_catch_unwind(PEXCEPTION_POINTERS ep)
{
    if (GetCurrentThreadId() == g_seh_tid &&
        g_seh_want_code != 0 &&
        ep->ExceptionRecord->ExceptionCode == g_seh_want_code) {
        g_seh_want_code = 0;
        InterlockedIncrement(&g_seh_caught);
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void WINAPI cb_raise_unwind(void)
{
    RaiseException(0xE0001419u, 0, 0, NULL);
}

static void WINAPI cb_longjmp_unwind(void)
{
    longjmp(g_seh_jmp, 2);
}

static void test_region_mutex_unwind(void)
{
    if (!g_region_test) {
        CHECK(0, "TitaniaRegionTest unavailable (run with TITANIA_TEST_HOOKS=1)");
        return;
    }
    /* Path 1: SEH RaiseException under region-mutex UnwindLock -> dispatch_exception zeroes tt_nosuspend
     * before phase-2 unwind; tt_mutex_unlock_unwind must unlock mutex without underflowing tt_nosuspend to -1. */
    uintptr_t fn1 = (uintptr_t)cb_raise_unwind;
    PVOID vh = AddVectoredExceptionHandler(1, veh_catch_unwind);
    g_seh_caught = 0;
    g_seh_tid = GetCurrentThreadId();
    g_seh_want_code = 0xE0001419u;
    g_region_test(48, (DWORD)(fn1 & 0xFFFFFFFFu));
    if (setjmp(g_seh_jmp) == 0) {
        g_region_test(49, (DWORD)((uint64_t)fn1 >> 32));
    }
    g_seh_want_code = 0;
    g_seh_tid = 0;
    RemoveVectoredExceptionHandler(vh);
    CHECK(g_seh_caught == 1, "SEH unwind from region-mutex UnwindLock was not caught");
    LONGLONG rc1 = g_region_test(51, 0);
    CHECK(rc1 == 0, "region mutex locked or tt_nosuspend underflowed after SEH unwind: got %lld", (long long)rc1);

    /* Path 2: direct longjmp under region-mutex UnwindLock -> tt_nosuspend > 0 during unwind;
     * tt_mutex_unlock_unwind must unlock mutex AND leave the no-suspend region back to 0. */
    uintptr_t fn2 = (uintptr_t)cb_longjmp_unwind;
    int jumped = 0;
    g_region_test(48, (DWORD)(fn2 & 0xFFFFFFFFu));
    if (setjmp(g_seh_jmp) == 0) {
        g_region_test(49, (DWORD)((uint64_t)fn2 >> 32));
    } else {
        jumped = 1;
    }
    CHECK(jumped == 1, "direct longjmp unwind from region-mutex UnwindLock did not jump");
    LONGLONG rc2 = g_region_test(51, 0);
    CHECK(rc2 == 0, "region mutex locked or tt_nosuspend leaked after direct longjmp unwind: got %lld", (long long)rc2);
}

struct gdi_suspend_ctx {
    HANDLE ready_ev;
    HANDLE stop_ev;
    int pid_ok;
    LONGLONG region_after;
    int loop_iters;
};

static DWORD WINAPI gdi_suspend_worker(void *param)
{
    struct gdi_suspend_ctx *ctx = (struct gdi_suspend_ctx *)param;
    HDC hdc = CreateCompatibleDC(NULL);
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof bmi);
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 16;
    bmi.bmiHeader.biHeight = -16;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP hbm = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (hdc && hbm && bits) {
        HGDIOBJ old_bm = SelectObject(hdc, hbm);
        SetPixel(hdc, 0, 0, RGB(0x12, 0x34, 0x56));
        COLORREF c = GetPixel(hdc, 0, 0);
        ctx->pid_ok = (c == RGB(0x12, 0x34, 0x56));
        SelectObject(hdc, old_bm);
    }
    if (hbm) DeleteObject(hbm);
    if (hdc) DeleteDC(hdc);

    ctx->region_after = g_region_test ? g_region_test(0, 0) : 0;
    SetEvent(ctx->ready_ev);

    /* Tight GDI lock loop (gdi_guard + tt_self_pid via gdi_add) while main thread suspends/resumes us and acquires GDI. */
    while (WaitForSingleObject(ctx->stop_ev, 0) != WAIT_OBJECT_0) {
        HDC d = CreateCompatibleDC(NULL);
        if (d) DeleteDC(d);
        ctx->loop_iters++;
    }
    return 0;
}

static void test_gdi_suspend_and_self_pid(void)
{
    struct gdi_suspend_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, gdi_suspend_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread gdi_suspend_worker failed");
    if (!th) return;

    CHECK(WaitForSingleObject(ctx.ready_ev, 10000) == WAIT_OBJECT_0, "gdi_suspend_worker timed out before ready");
    CHECK(ctx.pid_ok == 1, "GDI DIB SetPixel/GetPixel failed");
    if (g_region_test) {
        CHECK(ctx.region_after == 0, "tt_nosuspend drifted after GDI ops: got %lld", (long long)ctx.region_after);
    }

    /* Suspend/resume worker while acquiring GDI lock from main thread: verifies gdi_guard region suspend safety. */
    for (int i = 0; i < 20; i++) {
        DWORD prev = SuspendThread(th);
        CHECK(prev != (DWORD)-1, "SuspendThread failed iter %d", i);
        HDC d = CreateCompatibleDC(NULL);
        CHECK(d != NULL, "CreateCompatibleDC while worker suspended failed iter %d", i);
        if (d) DeleteDC(d);
        DWORD rprev = ResumeThread(th);
        CHECK(rprev != (DWORD)-1, "ResumeThread failed iter %d", i);
        Sleep(1);
    }
    SetEvent(ctx.stop_ev);
    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "gdi_suspend_worker did not exit");
    CloseHandle(th);
    CloseHandle(ctx.ready_ev);
    CloseHandle(ctx.stop_ev);
}

/* ------------------------------------------------------------------ 2. shcore_ext UnwindLock + SyncCompletedWaiter */
static const GUID MY_IID_IRAS = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };
static const GUID MY_IID_IAsyncInfo = { 0x00000036, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID MY_IID_IBufferByteAccess = { 0x905a0fef, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };
static const GUID MY_IID_IInputStream = { 0x905a0fe2, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };
static const GUID MY_IID_IStream = { 0x0000000c, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

typedef HRESULT (WINAPI *pCreateRasOverStream_t)(IStream *, DWORD, REFIID, void **);
typedef HRESULT (WINAPI *pCreateStreamOverRas_t)(void *, REFIID, void **);

#define CUSTOM_SEH_CODE 0xE0001419u

typedef struct ThrowStream {
    IStream iface;
    LONG refs;
    BYTE data[64];
    UINT64 pos;
    volatile int throw_on_seek;
} ThrowStream;

static HRESULT WINAPI ts_QI(IStream *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &MY_IID_IStream)) {
        s->lpVtbl->AddRef(s);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ts_AddRef(IStream *s) { return (ULONG)InterlockedIncrement(&((ThrowStream *)s)->refs); }
static ULONG WINAPI ts_Release(IStream *s) { return (ULONG)InterlockedDecrement(&((ThrowStream *)s)->refs); }
static HRESULT WINAPI ts_Read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    ThrowStream *t = (ThrowStream *)s;
    ULONG avail = t->pos < sizeof(t->data) ? (ULONG)(sizeof(t->data) - t->pos) : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n) memcpy(pv, t->data + t->pos, n);
    t->pos += n;
    if (pcbRead) *pcbRead = n;
    return S_OK;
}
static HRESULT WINAPI ts_Write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    (void)s; (void)pv; (void)cb;
    if (pcbWritten) *pcbWritten = 0;
    return E_NOTIMPL;
}
static HRESULT WINAPI ts_Seek(IStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newPos)
{
    ThrowStream *t = (ThrowStream *)s;
    if (t->throw_on_seek) RaiseException(CUSTOM_SEH_CODE, 0, 0, NULL);
    INT64 base = origin == STREAM_SEEK_CUR ? (INT64)t->pos : (origin == STREAM_SEEK_END ? (INT64)sizeof(t->data) : 0);
    INT64 next = base + move.QuadPart;
    if (next < 0) return STG_E_INVALIDFUNCTION;
    t->pos = (UINT64)next;
    if (newPos) newPos->QuadPart = t->pos;
    return S_OK;
}
static HRESULT WINAPI ts_SetSize(IStream *s, ULARGE_INTEGER sz) { (void)s; (void)sz; return S_OK; }
static HRESULT WINAPI ts_CopyTo(IStream *s, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)s; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ts_Commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI ts_Revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ts_LockRegion(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ts_UnlockRegion(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ts_Stat(IStream *s, STATSTG *st, DWORD f)
{
    (void)s; (void)f;
    memset(st, 0, sizeof *st);
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = sizeof(((ThrowStream *)s)->data);
    st->grfMode = STGM_READWRITE;
    return S_OK;
}
static HRESULT WINAPI ts_Clone(IStream *s, IStream **pp) { (void)s; *pp = NULL; return E_NOTIMPL; }

static IStreamVtbl g_ts_vtbl = {
    ts_QI, ts_AddRef, ts_Release, ts_Read, ts_Write, ts_Seek, ts_SetSize,
    ts_CopyTo, ts_Commit, ts_Revert, ts_LockRegion, ts_UnlockRegion, ts_Stat, ts_Clone
};

typedef struct FakeComObj { void **vtbl; } FakeComObj;

struct ras_seek_ctx {
    FakeComObj *ras;
    HRESULT hr;
    UINT64 pos;
};

static DWORD WINAPI ras_seek_thread(void *param)
{
    struct ras_seek_ctx *c = (struct ras_seek_ctx *)param;
    typedef HRESULT (WINAPI *pSeek_t)(FakeComObj *, UINT64);
    typedef HRESULT (WINAPI *pGetPos_t)(FakeComObj *, UINT64 *);
    c->hr = ((pSeek_t)c->ras->vtbl[11])(c->ras, 24);
    if (SUCCEEDED(c->hr)) c->hr = ((pGetPos_t)c->ras->vtbl[10])(c->ras, &c->pos);
    return 0;
}

/* Custom async op + RAS for SyncCompletedWaiter event-ownership test */
typedef struct LateAsyncOp {
    void **vtbl;
    void **ai_vtbl;
    LONG refs;
    volatile int status;
    FakeComObj *buf;
    FakeComObj *handler;
    HANDLE after_return_ev;
    HANDLE worker_done_ev;
    HRESULT late_invoke_hr;
    DWORD late_invoke_err;
} LateAsyncOp;

static DWORD WINAPI late_op_worker(void *param)
{
    LateAsyncOp *op = (LateAsyncOp *)param;
    typedef HRESULT (WINAPI *pInvoke_t)(FakeComObj *, void *, int);
    typedef ULONG (WINAPI *pRel_t)(FakeComObj *);
    Sleep(15);
    op->status = 1; /* AsyncStatus::Completed */
    if (op->handler) {
        ((pInvoke_t)op->handler->vtbl[3])(op->handler, op, 1);
    }
    /* Wait until wait_winrt_op has woken up, called waiter->Release(), and returned to caller. */
    WaitForSingleObject(op->after_return_ev, 10000);
    /* Invoke a second time while still holding our COM ref: waiter->ev must still be valid (not closed early). */
    if (op->handler) {
        SetLastError(0);
        op->late_invoke_hr = ((pInvoke_t)op->handler->vtbl[3])(op->handler, op, 1);
        op->late_invoke_err = GetLastError();
        ((pRel_t)op->handler->vtbl[2])(op->handler);
        op->handler = NULL;
    }
    SetEvent(op->worker_done_ev);
    return 0;
}

static HRESULT WINAPI lop_QI(void *self, REFIID riid, void **out)
{
    LateAsyncOp *op = (LateAsyncOp *)self;
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &MY_IID_IAsyncInfo)) {
        InterlockedIncrement(&op->refs);
        *out = &op->ai_vtbl;
        return S_OK;
    }
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&op->refs);
        *out = op;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI lop_AddRef(void *self) { return (ULONG)InterlockedIncrement(&((LateAsyncOp *)self)->refs); }
static ULONG WINAPI lop_Release(void *self) { return (ULONG)InterlockedDecrement(&((LateAsyncOp *)self)->refs); }
static HRESULT WINAPI lop_Stub(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI lop_put_Completed(void *self, FakeComObj *h)
{
    LateAsyncOp *op = (LateAsyncOp *)self;
    typedef ULONG (WINAPI *pAddRef_t)(FakeComObj *);
    op->handler = h;
    if (h) ((pAddRef_t)h->vtbl[1])(h);
    HANDLE th = CreateThread(NULL, 0, late_op_worker, op, 0, NULL);
    if (th) CloseHandle(th);
    return S_OK;
}
static HRESULT WINAPI lop_GetResults(void *self, FakeComObj **out)
{
    LateAsyncOp *op = (LateAsyncOp *)self;
    typedef ULONG (WINAPI *pAddRef_t)(FakeComObj *);
    *out = op->buf;
    if (op->buf) ((pAddRef_t)op->buf->vtbl[1])(op->buf);
    return S_OK;
}

static LateAsyncOp *ai_to_op(void *ai) { return (LateAsyncOp *)((char *)ai - offsetof(LateAsyncOp, ai_vtbl)); }
static HRESULT WINAPI lai_QI(void *ai, REFIID riid, void **out) { return lop_QI(ai_to_op(ai), riid, out); }
static ULONG WINAPI lai_AddRef(void *ai) { return lop_AddRef(ai_to_op(ai)); }
static ULONG WINAPI lai_Release(void *ai) { return lop_Release(ai_to_op(ai)); }
static HRESULT WINAPI lai_get_Status(void *ai, int *st) { *st = ai_to_op(ai)->status; return S_OK; }
static HRESULT WINAPI lai_get_ErrorCode(void *ai, HRESULT *hr) { (void)ai; *hr = S_OK; return S_OK; }
static HRESULT WINAPI lai_Close(void *ai) { (void)ai; return S_OK; }

static void *g_lop_vtbl[12] = {
    (void *)lop_QI, (void *)lop_AddRef, (void *)lop_Release,
    (void *)lop_Stub, (void *)lop_Stub, (void *)lop_Stub,
    (void *)lop_Stub, (void *)lop_Stub, (void *)lop_put_Completed,
    (void *)lop_Stub, (void *)lop_GetResults, (void *)lop_Stub
};
static void *g_lai_vtbl[12] = {
    (void *)lai_QI, (void *)lai_AddRef, (void *)lai_Release,
    (void *)lop_Stub, (void *)lop_Stub, (void *)lop_Stub,
    (void *)lop_Stub, (void *)lai_get_Status, (void *)lai_get_ErrorCode,
    (void *)lop_Stub, (void *)lai_Close, (void *)lop_Stub
};

typedef struct FakeRas {
    void **vtbl;
    void **in_vtbl;
    LONG refs;
    LateAsyncOp op;
} FakeRas;

static HRESULT WINAPI fras_QI(void *self, REFIID riid, void **out)
{
    FakeRas *r = (FakeRas *)self;
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &MY_IID_IRAS)) {
        InterlockedIncrement(&r->refs);
        *out = r;
        return S_OK;
    }
    if (IsEqualGUID(riid, &MY_IID_IInputStream)) {
        InterlockedIncrement(&r->refs);
        *out = &r->in_vtbl;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fras_AddRef(void *self) { return (ULONG)InterlockedIncrement(&((FakeRas *)self)->refs); }
static ULONG WINAPI fras_Release(void *self) { return (ULONG)InterlockedDecrement(&((FakeRas *)self)->refs); }
static FakeRas *in_to_fras(void *in) { return (FakeRas *)((char *)in - offsetof(FakeRas, in_vtbl)); }
static HRESULT WINAPI fin_QI(void *in, REFIID riid, void **out) { return fras_QI(in_to_fras(in), riid, out); }
static ULONG WINAPI fin_AddRef(void *in) { return fras_AddRef(in_to_fras(in)); }
static ULONG WINAPI fin_Release(void *in) { return fras_Release(in_to_fras(in)); }
static HRESULT WINAPI fin_ReadAsync(void *in, FakeComObj *buf, UINT32 count, UINT32 opts, void **out_op)
{
    (void)opts;
    FakeRas *r = in_to_fras(in);
    typedef HRESULT (WINAPI *pQI_t)(FakeComObj *, REFIID, void **);
    typedef HRESULT (WINAPI *pBuf_t)(FakeComObj *, BYTE **);
    typedef HRESULT (WINAPI *pPutLen_t)(FakeComObj *, UINT32);
    typedef ULONG (WINAPI *pRel_t)(FakeComObj *);
    FakeComObj *ba = NULL;
    if (SUCCEEDED(((pQI_t)buf->vtbl[0])(buf, &MY_IID_IBufferByteAccess, (void **)&ba)) && ba) {
        BYTE *ptr = NULL;
        if (SUCCEEDED(((pBuf_t)ba->vtbl[3])(ba, &ptr)) && ptr) {
            UINT32 n = count < 4 ? count : 4;
            memcpy(ptr, "W141", n);
            ((pPutLen_t)buf->vtbl[8])(buf, n);
        }
        ((pRel_t)ba->vtbl[2])(ba);
    }
    r->op.buf = buf;
    r->op.status = 0; /* Started */
    InterlockedIncrement(&r->op.refs);
    *out_op = &r->op;
    return S_OK;
}
static HRESULT WINAPI fras_get_Size(void *self, UINT64 *v) { (void)self; *v = 4; return S_OK; }
static HRESULT WINAPI fras_get_Position(void *self, UINT64 *v) { (void)self; *v = 0; return S_OK; }
static HRESULT WINAPI fras_Seek(void *self, UINT64 v) { (void)self; (void)v; return S_OK; }

static void *g_fras_vtbl[16] = {
    (void *)fras_QI, (void *)fras_AddRef, (void *)fras_Release,
    (void *)lop_Stub, (void *)lop_Stub, (void *)lop_Stub,
    (void *)fras_get_Size, (void *)lop_Stub, (void *)lop_Stub,
    (void *)lop_Stub, (void *)fras_get_Position, (void *)fras_Seek,
    (void *)lop_Stub, (void *)lop_Stub, (void *)lop_Stub, (void *)lop_Stub
};
static void *g_fin_vtbl[8] = {
    (void *)fin_QI, (void *)fin_AddRef, (void *)fin_Release,
    (void *)lop_Stub, (void *)lop_Stub, (void *)lop_Stub,
    (void *)fin_ReadAsync, (void *)lop_Stub
};

static void test_shcore_unwind_and_waiter(void)
{
    HMODULE hsh = LoadLibraryW(L"shcore.dll");
    CHECK(hsh != NULL, "LoadLibraryW(shcore.dll) failed");
    if (!hsh) return;
    pCreateRasOverStream_t pCreateRas = (pCreateRasOverStream_t)GetProcAddress(hsh, "CreateRandomAccessStreamOverStream");
    pCreateStreamOverRas_t pCreateStm = (pCreateStreamOverRas_t)GetProcAddress(hsh, "CreateStreamOverRandomAccessStream");
    CHECK(pCreateRas && pCreateStm, "missing shcore stream interop exports");
    if (!pCreateRas || !pCreateStm) return;

    /* Part A: SharedMutex::mu UnwindLock on guest IStream::Seek SEH unwind */
    ThrowStream ts;
    memset(&ts, 0, sizeof ts);
    ts.iface.lpVtbl = &g_ts_vtbl;
    ts.refs = 1;
    memcpy(ts.data, "TitaniaWave1419", 15);

    FakeComObj *ras = NULL;
    HRESULT hr = pCreateRas(&ts.iface, 0, &MY_IID_IRAS, (void **)&ras);
    CHECK(SUCCEEDED(hr) && ras != NULL, "CreateRandomAccessStreamOverStream failed hr=0x%lx", (unsigned long)hr);
    if (ras) {
        typedef HRESULT (WINAPI *pSeek_t)(FakeComObj *, UINT64);
        typedef ULONG (WINAPI *pRel_t)(FakeComObj *);
        PVOID vh = AddVectoredExceptionHandler(1, veh_catch_unwind);
        g_seh_caught = 0;
        g_seh_tid = GetCurrentThreadId();
        g_seh_want_code = CUSTOM_SEH_CODE;
        ts.throw_on_seek = 1;
        if (setjmp(g_seh_jmp) == 0) {
            ((pSeek_t)ras->vtbl[11])(ras, 12);
        }
        ts.throw_on_seek = 0;
        g_seh_want_code = 0;
        g_seh_tid = 0;
        RemoveVectoredExceptionHandler(vh);
        CHECK(g_seh_caught == 1, "expected SEH catch from IStream::Seek");
        if (g_region_test) {
            LONGLONG rc = g_region_test(0, 0);
            CHECK(rc == 0, "tt_nosuspend underflowed after shcore UnwindLock unwind: %lld", (long long)rc);
        }

        /* Another thread must acquire io_mu->mu cleanly (proving UnwindLock released it on unwind). */
        struct ras_seek_ctx sctx = { ras, E_FAIL, 0 };
        HANDLE th = CreateThread(NULL, 0, ras_seek_thread, &sctx, 0, NULL);
        CHECK(th != NULL && WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "shcore io_mu deadlocked after SEH unwind");
        if (th) CloseHandle(th);
        CHECK(SUCCEEDED(sctx.hr) && sctx.pos == 24, "shcore Seek/get_Position after unwind failed hr=0x%lx pos=%llu",
              (unsigned long)sctx.hr, (unsigned long long)sctx.pos);
        ((pRel_t)ras->vtbl[2])(ras);
    }

    /* Part B: SyncCompletedWaiter owns ev until final Release (late Invoke after wait_winrt_op returns) */
    FakeRas fr;
    memset(&fr, 0, sizeof fr);
    fr.vtbl = g_fras_vtbl;
    fr.in_vtbl = g_fin_vtbl;
    fr.refs = 1;
    fr.op.vtbl = g_lop_vtbl;
    fr.op.ai_vtbl = g_lai_vtbl;
    fr.op.refs = 1;
    fr.op.after_return_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    fr.op.worker_done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    fr.op.late_invoke_hr = E_FAIL;

    IStream *stm = NULL;
    hr = pCreateStm(&fr, &MY_IID_IStream, (void **)&stm);
    CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStreamOverRandomAccessStream failed hr=0x%lx", (unsigned long)hr);
    if (stm) {
        char buf[8] = { 0 };
        ULONG got = 0;
        hr = stm->lpVtbl->Read(stm, buf, 4, &got);
        CHECK(SUCCEEDED(hr) && got == 4 && memcmp(buf, "W141", 4) == 0, "StreamOverRas Read failed hr=0x%lx got=%lu",
              (unsigned long)hr, (unsigned long)got);
        SetEvent(fr.op.after_return_ev);
        CHECK(WaitForSingleObject(fr.op.worker_done_ev, 5000) == WAIT_OBJECT_0, "late_op_worker timed out");
        CHECK(SUCCEEDED(fr.op.late_invoke_hr) && fr.op.late_invoke_err != ERROR_INVALID_HANDLE,
              "late Invoke on SyncCompletedWaiter failed hr=0x%lx err=%lu",
              (unsigned long)fr.op.late_invoke_hr, (unsigned long)fr.op.late_invoke_err);
        stm->lpVtbl->Release(stm);
    }
    CloseHandle(fr.op.after_return_ev);
    CloseHandle(fr.op.worker_done_ev);
}

/* ------------------------------------------------------------------ 3. Concurrent pthread_once under SuspendThread */
typedef HRESULT (WINAPI *pEncodeRemotePointer_t)(HANDLE, void *, void **);
typedef BOOL (WINAPI *pQueryActCtxSettingsW_t)(DWORD, HANDLE, const WCHAR *, const WCHAR *, WCHAR *, SIZE_T, SIZE_T *);
typedef HANDLE (WINAPI *pGetThreadDpiAwarenessContext_t)(void);
typedef DWORD (WINAPI *pCM_Get_Hardware_Profile_InfoW_t)(ULONG, void *, ULONG);

struct once_race_ctx {
    HANDLE go_ev;
    volatile LONG done_count;
    pEncodeRemotePointer_t pEnc;
    pQueryActCtxSettingsW_t pQAct;
    pGetThreadDpiAwarenessContext_t pGetDpi;
    pCM_Get_Hardware_Profile_InfoW_t pCmHw;
    int errors;
};

static DWORD WINAPI once_race_worker(void *param)
{
    struct once_race_ctx *c = (struct once_race_ctx *)param;
    WaitForSingleObject(c->go_ev, 10000);
    for (int i = 0; i < 16; i++) {
        if (c->pEnc) {
            void *enc = NULL;
            if (FAILED(c->pEnc(GetCurrentProcess(), (void *)(uintptr_t)0x12345678u, &enc)))
                InterlockedIncrement((volatile LONG *)&c->errors);
        }
        if (c->pQAct) {
            WCHAR buf[64];
            SIZE_T wr = 0;
            (void)c->pQAct(0, NULL, L"http://schemas.microsoft.com/SMI/2005/WindowsSettings", L"dpiAware", buf, 64, &wr);
        }
        if (c->pGetDpi) {
            if (!c->pGetDpi()) InterlockedIncrement((volatile LONG *)&c->errors);
        }
        if (c->pCmHw) {
            BYTE hwinfo[256];
            memset(hwinfo, 0, sizeof hwinfo);
            (void)c->pCmHw(0, hwinfo, 0);
        }
    }
    InterlockedIncrement(&c->done_count);
    return 0;
}

static void test_pthread_once_suspend_race(void)
{
    struct once_race_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HMODULE hkb = GetModuleHandleW(L"kernelbase.dll");
    HMODULE hk32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE hu32 = LoadLibraryW(L"user32.dll");
    HMODULE hcm = LoadLibraryW(L"cfgmgr32.dll");
    ctx.pEnc = hkb ? (pEncodeRemotePointer_t)GetProcAddress(hkb, "EncodeRemotePointer") : NULL;
    ctx.pQAct = hk32 ? (pQueryActCtxSettingsW_t)GetProcAddress(hk32, "QueryActCtxSettingsW") : NULL;
    ctx.pGetDpi = hu32 ? (pGetThreadDpiAwarenessContext_t)GetProcAddress(hu32, "GetThreadDpiAwarenessContext") : NULL;
    ctx.pCmHw = hcm ? (pCM_Get_Hardware_Profile_InfoW_t)GetProcAddress(hcm, "CM_Get_Hardware_Profile_InfoW") : NULL;

    HANDLE th[8];
    for (int i = 0; i < 8; i++) {
        th[i] = CreateThread(NULL, 0, once_race_worker, &ctx, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread once_race_worker %d failed", i);
    }
    SetEvent(ctx.go_ev);
    /* Rapidly suspend/resume all 8 workers while racing first-time pthread_once init. */
    for (int round = 0; round < 12 && ctx.done_count < 8; round++) {
        for (int i = 0; i < 8; i++) {
            if (!th[i]) continue;
            if (SuspendThread(th[i]) != (DWORD)-1) ResumeThread(th[i]);
        }
        Sleep(1);
    }
    DWORD w = WaitForMultipleObjects(8, th, TRUE, 15000);
    CHECK(w >= WAIT_OBJECT_0 && w < WAIT_OBJECT_0 + 8, "once_race workers hung/deadlocked under SuspendThread (done=%ld)", (long)ctx.done_count);
    CHECK(ctx.errors == 0, "once_race worker errors=%d", ctx.errors);
    for (int i = 0; i < 8; i++) if (th[i]) CloseHandle(th[i]);
    CloseHandle(ctx.go_ev);
}

/* ------------------------------------------------------------------ 4. SetServiceStatus rapid concurrent transitions */
#define SVC_NAME L"TitaniaWave1419Svc"
static SERVICE_STATUS_HANDLE g_sh = NULL;
static HANDLE g_svc_stop = NULL;

static DWORD WINAPI svc_ctrl_handler(DWORD code, DWORD type, void *data, void *ctx)
{
    (void)type; (void)data; (void)ctx;
    if (code == SERVICE_CONTROL_STOP) {
        SERVICE_STATUS ss = { SERVICE_WIN32_OWN_PROCESS, SERVICE_STOP_PENDING, 0, 0, 0, 1, 1000 };
        SetServiceStatus(g_sh, &ss);
        SetEvent(g_svc_stop);
        return NO_ERROR;
    }
    return NO_ERROR;
}

static DWORD WINAPI svc_hammer_thread(void *param)
{
    DWORD base = (DWORD)(uintptr_t)param;
    for (DWORD i = 1; i <= 64; i++) {
        SERVICE_STATUS ss = { SERVICE_WIN32_OWN_PROCESS, SERVICE_START_PENDING, 0, 0, 0, base + i, 2000 };
        SetServiceStatus(g_sh, &ss);
    }
    return 0;
}

static void WINAPI svc_main_fn(DWORD argc, WCHAR **argv)
{
    (void)argc; (void)argv;
    g_sh = RegisterServiceCtrlHandlerExW(SVC_NAME, svc_ctrl_handler, NULL);
    g_svc_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE t1 = CreateThread(NULL, 0, svc_hammer_thread, (void *)100, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, svc_hammer_thread, (void *)200, 0, NULL);
    if (t1) { WaitForSingleObject(t1, 10000); CloseHandle(t1); }
    if (t2) { WaitForSingleObject(t2, 10000); CloseHandle(t2); }
    SERVICE_STATUS run = { SERVICE_WIN32_OWN_PROCESS, SERVICE_RUNNING, SERVICE_ACCEPT_STOP, 0, 0, 1419, 0 };
    SetServiceStatus(g_sh, &run);
    WaitForSingleObject(g_svc_stop, 15000);
    SERVICE_STATUS stop = { SERVICE_WIN32_OWN_PROCESS, SERVICE_STOPPED, 0, 0, 0, 0, 0 };
    SetServiceStatus(g_sh, &stop);
}

static void test_service_status_concurrent(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "OpenSCManagerW failed");
    if (!scm) return;

    /* Cleanup any leftover from an interrupted run */
    SC_HANDLE old = OpenServiceW(scm, SVC_NAME, DELETE | SERVICE_STOP);
    if (old) {
        SERVICE_STATUS ss;
        ControlService(old, SERVICE_CONTROL_STOP, &ss);
        DeleteService(old);
        CloseServiceHandle(old);
    }

    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 16];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    wsprintfW(cmd, L"\"%ls\" svc", exe);
    SC_HANDLE svc = CreateServiceW(scm, SVC_NAME, SVC_NAME, SERVICE_ALL_ACCESS,
                                   SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                   cmd, NULL, NULL, NULL, NULL, NULL);
    CHECK(svc != NULL, "CreateServiceW failed");
    if (svc) {
        CHECK(StartServiceW(svc, 0, NULL), "StartServiceW failed");
        SERVICE_STATUS st;
        memset(&st, 0, sizeof st);
        for (int i = 0; i < 100; i++) {
            if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_RUNNING) break;
            Sleep(50);
        }
        /* Windows 10.0.26100.34034 (win-26100-q1440 run9, sweep130_win26100_{x64,x86}.tsv q1440.service.RUNNING.1419): the
         * checkpoint and wait hint of a state that is not pending read back as 0 */
        CHECK(st.dwCurrentState == SERVICE_RUNNING && st.dwCheckPoint == 0 && st.dwWaitHint == 0,
              "expected SERVICE_RUNNING cp=0 hint=0, got state=%lu cp=%lu hint=%lu", (unsigned long)st.dwCurrentState, (unsigned long)st.dwCheckPoint, (unsigned long)st.dwWaitHint);
        SERVICE_STATUS c_st;
        CHECK(ControlService(svc, SERVICE_CONTROL_STOP, &c_st), "ControlService STOP failed");
        for (int i = 0; i < 100; i++) {
            if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_STOPPED) break;
            Sleep(50);
        }
        CHECK(st.dwCurrentState == SERVICE_STOPPED, "expected SERVICE_STOPPED, got state=%lu", (unsigned long)st.dwCurrentState);
        DeleteService(svc);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "svc") == 0) {
        SERVICE_TABLE_ENTRYW tbl[] = { { (LPWSTR)SVC_NAME, svc_main_fn }, { NULL, NULL } };
        StartServiceCtrlDispatcherW(tbl);
        return 0;
    }

    g_region_test = (pTitaniaRegionTest_t)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "TitaniaRegionTest");

    test_region_mutex_unwind();
    test_gdi_suspend_and_self_pid();
    test_shcore_unwind_and_waiter();
    test_pthread_once_suspend_race();
    test_service_status_concurrent();

    if (g_fails) {
        printf("WAVE_1419_HUNT5_SYNC FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("WAVE_1419_HUNT5_SYNC OK\n");
    return 0;
}
