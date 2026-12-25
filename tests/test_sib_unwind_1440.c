/*
 * Regression test for SIB-UW-1..6, 8 (UnwindUndo at_end wrong-thread COM/Win32 execution &
 * tt_nosuspend leaks) and SIB-COM-10 (wgi.cpp dirty-*out Release after FAILED QI).
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <initguid.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

/* Verify that a worker thread does not hold a leaked tt_nosuspend count:
 * SuspendThread must stop it cleanly within 300ms. */
typedef struct {
    HANDLE h;
    HANDLE done;
    DWORD prev;
} SuspCheck;

static DWORD WINAPI susp_helper(void *p)
{
    SuspCheck *sc = (SuspCheck *)p;
    sc->prev = SuspendThread(sc->h);
    if (sc->prev != (DWORD)-1) ResumeThread(sc->h);
    SetEvent(sc->done);
    return 0;
}

static void check_thread_suspendable(HANDLE thr, const char *label)
{
    SuspCheck sc;
    sc.h = thr;
    sc.done = CreateEventA(NULL, TRUE, FALSE, NULL);
    sc.prev = (DWORD)-1;
    HANDLE h = CreateThread(NULL, 0, susp_helper, &sc, 0, NULL);
    DWORD w = WaitForSingleObject(sc.done, 500);
    CHECK(w == WAIT_OBJECT_0 && sc.prev != (DWORD)-1,
          "%s: thread not suspendable (wait=%lu prev=%lu — leaked tt_nosuspend?)",
          label, (unsigned long)w, (unsigned long)sc.prev);
    if (w == WAIT_OBJECT_0) WaitForSingleObject(h, 500);
    CloseHandle(h);
    CloseHandle(sc.done);
}

/* ============================================================================
 * 1. SIB-UW-1 + SIB-UW-2: video_device_handles.cpp (IMFDXGIDeviceManager)
 * ============================================================================ */

static const GUID kIID_ID3D11Device = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID kIID_ID3D11Texture2D = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c } };
static const GUID kIID_FakeQuery = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };

typedef struct FakeDevMgrVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CloseDeviceHandle)(void *, HANDLE);
    HRESULT (WINAPI *GetVideoService)(void *, HANDLE, REFIID, void **);
    HRESULT (WINAPI *LockDevice)(void *, HANDLE, REFIID, void **, BOOL);
    HRESULT (WINAPI *OpenDeviceHandle)(void *, HANDLE *);
    HRESULT (WINAPI *ResetDevice)(void *, IUnknown *, UINT);
    HRESULT (WINAPI *TestDevice)(void *, HANDLE);
    HRESULT (WINAPI *UnlockDevice)(void *, HANDLE, BOOL);
} FakeDevMgrVtbl;

typedef struct FakeDevMgr { FakeDevMgrVtbl *lpVtbl; } FakeDevMgr;

typedef struct FakeD3DDev FakeD3DDev;
typedef struct FakeD3DDevVtbl {
    HRESULT (WINAPI *QueryInterface)(FakeD3DDev *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeD3DDev *);
    ULONG   (WINAPI *Release)(FakeD3DDev *);
} FakeD3DDevVtbl;

struct FakeD3DDev {
    FakeD3DDevVtbl *lpVtbl;
    LONG refs;
    LONG rel_calls;
    DWORD last_rel_tid;
    int block_on_qi;
    int block_on_addref;
    HANDLE entered_ev;
    HANDLE never_ev;
    /* longjmp unwind mode */
    int jmp_on_qi;
    int jmp_on_addref;
    int jmp_on_rel;
    jmp_buf *jb;
    FakeDevMgr *reset_mgr;
    UINT reset_tok;
    FakeD3DDev *reset_to;
};

static HRESULT WINAPI fd_qi(FakeD3DDev *self, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_ID3D11Device) || IsEqualGUID(iid, &IID_IUnknown)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    if (IsEqualGUID(iid, &kIID_FakeQuery)) {
        if (self->block_on_qi) {
            SetEvent(self->entered_ev);
            WaitForSingleObject(self->never_ev, INFINITE);
        }
        if (self->jmp_on_qi) {
            self->jmp_on_qi = 0;
            if (self->reset_mgr && self->reset_to)
                self->reset_mgr->lpVtbl->ResetDevice(self->reset_mgr, (IUnknown *)self->reset_to, self->reset_tok);
            longjmp(*self->jb, 1);
        }
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI fd_addref(FakeD3DDev *self)
{
    if (self->block_on_addref) {
        self->block_on_addref = 0;
        SetEvent(self->entered_ev);
        WaitForSingleObject(self->never_ev, INFINITE);
    }
    if (self->jmp_on_addref) {
        self->jmp_on_addref = 0;
        if (self->reset_mgr && self->reset_to)
            self->reset_mgr->lpVtbl->ResetDevice(self->reset_mgr, (IUnknown *)self->reset_to, self->reset_tok);
        longjmp(*self->jb, 2);
    }
    return (ULONG)InterlockedIncrement(&self->refs);
}

static ULONG WINAPI fd_release(FakeD3DDev *self)
{
    self->last_rel_tid = GetCurrentThreadId();
    InterlockedIncrement(&self->rel_calls);
    LONG r = InterlockedDecrement(&self->refs);
    if (self->jmp_on_rel) {
        self->jmp_on_rel = 0;
        longjmp(*self->jb, 3);
    }
    return (ULONG)r;
}

static FakeD3DDevVtbl g_fd_vtbl = { fd_qi, fd_addref, fd_release };

typedef struct {
    FakeDevMgr *mgr;
    HANDLE h;
    int do_video_service;
    HANDLE ready_spin;
    volatile LONG spin;
    jmp_buf jb;
    FakeD3DDev *dev;
    DWORD tid;
} VdhThreadCtx;

static DWORD WINAPI vdh_lock_thread(void *p)
{
    VdhThreadCtx *c = (VdhThreadCtx *)p;
    void *out = NULL;
    c->tid = GetCurrentThreadId();
    if (c->do_video_service)
        c->mgr->lpVtbl->GetVideoService(c->mgr, c->h, &kIID_FakeQuery, &out);
    else
        c->mgr->lpVtbl->LockDevice(c->mgr, c->h, &kIID_FakeQuery, &out, FALSE);
    return 0;
}

static DWORD WINAPI vdh_jmp_thread(void *p)
{
    VdhThreadCtx *c = (VdhThreadCtx *)p;
    void *out = NULL;
    c->tid = GetCurrentThreadId();
    c->dev->jb = &c->jb;
    if (setjmp(c->jb) == 0) {
        if (c->do_video_service)
            c->mgr->lpVtbl->GetVideoService(c->mgr, c->h, &kIID_FakeQuery, &out);
        else
            c->mgr->lpVtbl->LockDevice(c->mgr, c->h, &kIID_FakeQuery, &out, FALSE);
    }
    /* Spin briefly until main checks SuspendThread(this) */
    SetEvent(c->ready_spin);
    while (InterlockedCompareExchange(&c->spin, 0, 0) == 0)
        YieldProcessor();
    return 0;
}

static void test_video_device_handles(void)
{
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    CHECK(mfplat != NULL, "LoadLibrary(mfplat.dll)");
    if (!mfplat) return;
    typedef HRESULT (WINAPI *create_mgr_t)(UINT *, void **);
    create_mgr_t pCreate = (create_mgr_t)GetProcAddress(mfplat, "MFCreateDXGIDeviceManager");
    CHECK(pCreate != NULL, "MFCreateDXGIDeviceManager");
    if (!pCreate) return;

    DWORD main_tid = GetCurrentThreadId();
    HANDLE never_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE entered_ev = CreateEventA(NULL, FALSE, FALSE, NULL);

    /* Case 2a: TerminateThread in LockDevice without ResetDevice -> unlocks handle, no guest Release on main */
    {
        UINT tok = 0;
        FakeDevMgr *mgr = NULL;
        CHECK(pCreate(&tok, (void **)&mgr) == S_OK && mgr != NULL, "SIB-UW-2a create mgr");
        FakeD3DDev dev1 = { &g_fd_vtbl, 1, 0, 0, 1, 0, entered_ev, never_ev, 0, 0, 0, NULL, NULL, 0, NULL };
        CHECK(mgr->lpVtbl->ResetDevice(mgr, (IUnknown *)&dev1, tok) == S_OK, "SIB-UW-2a ResetDevice");
        HANDLE h = NULL;
        CHECK(mgr->lpVtbl->OpenDeviceHandle(mgr, &h) == S_OK, "SIB-UW-2a OpenDeviceHandle");

        VdhThreadCtx ctx = { mgr, h, 0, NULL, 0, {0}, &dev1, 0 };
        HANDLE t = CreateThread(NULL, 0, vdh_lock_thread, &ctx, 0, NULL);
        CHECK(WaitForSingleObject(entered_ev, 3000) == WAIT_OBJECT_0, "SIB-UW-2a entered QI");
        dev1.block_on_qi = 0;
        LONG rel_before = dev1.rel_calls;
        CHECK(TerminateThread(t, 0) != 0, "SIB-UW-2a TerminateThread");
        WaitForSingleObject(t, 3000);
        CloseHandle(t);
        CHECK(dev1.rel_calls == rel_before, "SIB-UW-2a no guest Release on TerminateThread (%ld vs %ld)",
              (long)dev1.rel_calls, (long)rel_before);

        /* Handle must be unlocked by host_u so LockDevice(fBlock=FALSE) succeeds immediately */
        void *got = NULL;
        HRESULT hr = mgr->lpVtbl->LockDevice(mgr, h, &kIID_FakeQuery, &got, FALSE);
        CHECK(hr == S_OK && got == &dev1, "SIB-UW-2a handle unlocked after TerminateThread (hr=%#lx)", (unsigned long)hr);
        if (got) ((IUnknown *)got)->lpVtbl->Release((IUnknown *)got);
        mgr->lpVtbl->UnlockDevice(mgr, h, FALSE);
        mgr->lpVtbl->CloseDeviceHandle(mgr, h);
        mgr->lpVtbl->Release(mgr);
    }

    /* Case 2b: TerminateThread in LockDevice AFTER ResetDevice(dev2) -> dev1's last DevBox ref!
     * On golden, rollback runs unpin_dev -> dev1::Release() ON MAIN THREAD during TerminateThread! */
    {
        UINT tok = 0;
        FakeDevMgr *mgr = NULL;
        CHECK(pCreate(&tok, (void **)&mgr) == S_OK && mgr != NULL, "SIB-UW-2b create mgr");
        FakeD3DDev dev1 = { &g_fd_vtbl, 1, 0, 0, 1, 0, entered_ev, never_ev, 0, 0, 0, NULL, NULL, 0, NULL };
        FakeD3DDev dev2 = { &g_fd_vtbl, 1, 0, 0, 0, 0, entered_ev, never_ev, 0, 0, 0, NULL, NULL, 0, NULL };
        CHECK(mgr->lpVtbl->ResetDevice(mgr, (IUnknown *)&dev1, tok) == S_OK, "SIB-UW-2b ResetDevice(dev1)");
        HANDLE h = NULL;
        CHECK(mgr->lpVtbl->OpenDeviceHandle(mgr, &h) == S_OK, "SIB-UW-2b OpenDeviceHandle");

        VdhThreadCtx ctx = { mgr, h, 0, NULL, 0, {0}, &dev1, 0 };
        HANDLE t = CreateThread(NULL, 0, vdh_lock_thread, &ctx, 0, NULL);
        CHECK(WaitForSingleObject(entered_ev, 3000) == WAIT_OBJECT_0, "SIB-UW-2b entered QI");
        /* Replace device so T's pinned DevBox is the LAST ref to dev1 */
        CHECK(mgr->lpVtbl->ResetDevice(mgr, (IUnknown *)&dev2, tok) == S_OK, "SIB-UW-2b ResetDevice(dev2)");
        LONG rel_before = dev1.rel_calls;
        dev1.last_rel_tid = 0;
        CHECK(TerminateThread(t, 0) != 0, "SIB-UW-2b TerminateThread");
        WaitForSingleObject(t, 3000);
        CloseHandle(t);
        CHECK(dev1.rel_calls == rel_before && dev1.last_rel_tid != main_tid,
              "SIB-UW-2b dev1::Release must NOT run on main thread during TerminateThread (calls %ld->%ld tid=%lu main=%lu)",
              (long)rel_before, (long)dev1.rel_calls, (unsigned long)dev1.last_rel_tid, (unsigned long)main_tid);
        mgr->lpVtbl->CloseDeviceHandle(mgr, h);
        mgr->lpVtbl->Release(mgr);
    }

    /* Case 2c: longjmp unwind in LockDevice + nested longjmp in dev1::Release -> no tt_nosuspend leak, handle unlocked */
    {
        UINT tok = 0;
        FakeDevMgr *mgr = NULL;
        CHECK(pCreate(&tok, (void **)&mgr) == S_OK && mgr != NULL, "SIB-UW-2c create mgr");
        FakeD3DDev dev2 = { &g_fd_vtbl, 1, 0, 0, 0, 0, entered_ev, never_ev, 0, 0, 0, NULL, NULL, 0, NULL };
        FakeD3DDev dev1 = { &g_fd_vtbl, 1, 0, 0, 0, 0, entered_ev, never_ev, 1, 0, 1, NULL, mgr, tok, &dev2 };
        CHECK(mgr->lpVtbl->ResetDevice(mgr, (IUnknown *)&dev1, tok) == S_OK, "SIB-UW-2c ResetDevice");
        HANDLE h = NULL;
        CHECK(mgr->lpVtbl->OpenDeviceHandle(mgr, &h) == S_OK, "SIB-UW-2c OpenDeviceHandle");

        HANDLE ready_spin = CreateEventA(NULL, TRUE, FALSE, NULL);
        VdhThreadCtx ctx = { mgr, h, 0, ready_spin, 0, {0}, &dev1, 0 };
        HANDLE t = CreateThread(NULL, 0, vdh_jmp_thread, &ctx, 0, NULL);
        CHECK(WaitForSingleObject(ready_spin, 3000) == WAIT_OBJECT_0, "SIB-UW-2c jmp returned");
        CHECK(dev1.rel_calls >= 1 && dev1.last_rel_tid == ctx.tid,
              "SIB-UW-2c dev1::Release ran on worker (calls=%ld tid=%lu want=%lu)",
              (long)dev1.rel_calls, (unsigned long)dev1.last_rel_tid, (unsigned long)ctx.tid);
        check_thread_suspendable(t, "SIB-UW-2c LockDevice");
        InterlockedExchange(&ctx.spin, 1);
        WaitForSingleObject(t, 3000);
        CloseHandle(t);
        CloseHandle(ready_spin);
        mgr->lpVtbl->CloseDeviceHandle(mgr, h);
        mgr->lpVtbl->Release(mgr);
    }

    /* Case 2d: longjmp unwind in GetVideoService (device() pin_u) + nested longjmp in Release */
    {
        UINT tok = 0;
        FakeDevMgr *mgr = NULL;
        CHECK(pCreate(&tok, (void **)&mgr) == S_OK && mgr != NULL, "SIB-UW-2d create mgr");
        FakeD3DDev dev2 = { &g_fd_vtbl, 1, 0, 0, 0, 0, entered_ev, never_ev, 0, 0, 0, NULL, NULL, 0, NULL };
        FakeD3DDev dev1 = { &g_fd_vtbl, 1, 0, 0, 0, 0, entered_ev, never_ev, 0, 1, 1, NULL, mgr, tok, &dev2 };
        CHECK(mgr->lpVtbl->ResetDevice(mgr, (IUnknown *)&dev1, tok) == S_OK, "SIB-UW-2d ResetDevice");
        HANDLE h = NULL;
        CHECK(mgr->lpVtbl->OpenDeviceHandle(mgr, &h) == S_OK, "SIB-UW-2d OpenDeviceHandle");

        HANDLE ready_spin = CreateEventA(NULL, TRUE, FALSE, NULL);
        VdhThreadCtx ctx = { mgr, h, 1, ready_spin, 0, {0}, &dev1, 0 };
        HANDLE t = CreateThread(NULL, 0, vdh_jmp_thread, &ctx, 0, NULL);
        CHECK(WaitForSingleObject(ready_spin, 3000) == WAIT_OBJECT_0, "SIB-UW-2d jmp returned");
        CHECK(dev1.rel_calls >= 1 && dev1.last_rel_tid == ctx.tid,
              "SIB-UW-2d dev1::Release ran on worker (calls=%ld tid=%lu want=%lu)",
              (long)dev1.rel_calls, (unsigned long)dev1.last_rel_tid, (unsigned long)ctx.tid);
        check_thread_suspendable(t, "SIB-UW-2d GetVideoService");
        InterlockedExchange(&ctx.spin, 1);
        WaitForSingleObject(t, 3000);
        CloseHandle(t);
        CloseHandle(ready_spin);
        mgr->lpVtbl->CloseDeviceHandle(mgr, h);
        mgr->lpVtbl->Release(mgr);
    }

    /* Case 2e: LockDevice error-path rollback (QI returns E_NOINTERFACE) unlocks handle atomically under lock_ */
    {
        UINT tok = 0;
        FakeDevMgr *mgr = NULL;
        CHECK(pCreate(&tok, (void **)&mgr) == S_OK && mgr != NULL, "SIB-UW-2e create mgr");
        FakeD3DDev dev1 = { &g_fd_vtbl, 1, 0, 0, 0, 0, entered_ev, never_ev, 0, 0, 0, NULL, NULL, 0, NULL };
        CHECK(mgr->lpVtbl->ResetDevice(mgr, (IUnknown *)&dev1, tok) == S_OK, "SIB-UW-2e ResetDevice");
        HANDLE h = NULL;
        CHECK(mgr->lpVtbl->OpenDeviceHandle(mgr, &h) == S_OK, "SIB-UW-2e OpenDeviceHandle");
        static const GUID kIID_UnknownFail = { 0xdeadbeef, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00 } };
        void *out = NULL;
        CHECK(mgr->lpVtbl->LockDevice(mgr, h, &kIID_UnknownFail, &out, FALSE) == E_NOINTERFACE, "SIB-UW-2e failed QI");
        /* Handle must be unlocked immediately so subsequent LockDevice(fBlock=FALSE) succeeds */
        CHECK(mgr->lpVtbl->LockDevice(mgr, h, &kIID_FakeQuery, &out, FALSE) == S_OK && out == &dev1,
              "SIB-UW-2e handle unlocked after failed QI");
        if (out) ((IUnknown *)out)->lpVtbl->Release((IUnknown *)out);
        mgr->lpVtbl->UnlockDevice(mgr, h, FALSE);
        mgr->lpVtbl->CloseDeviceHandle(mgr, h);
        mgr->lpVtbl->Release(mgr);
    }

    CloseHandle(entered_ev);
    CloseHandle(never_ev);
}

/* ============================================================================
 * 2. SIB-UW-1 + SIB-UW-3: wmvcore.cpp (IWMWriterAdvanced::GetSink)
 * ============================================================================ */

static const GUID kIID_IWMWriterAdvanced = { 0x96406be3, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };

typedef struct WmaVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetSinkCount)(void *, DWORD *);
    HRESULT (WINAPI *GetSink)(void *, DWORD, IUnknown **);
    HRESULT (WINAPI *AddSink)(void *, IUnknown *);
    HRESULT (WINAPI *RemoveSink)(void *, IUnknown *);
} WmaVtbl;
typedef struct Wma { WmaVtbl *lpVtbl; } Wma;

typedef struct FakeSink FakeSink;
typedef struct FakeSinkVtbl {
    HRESULT (WINAPI *QueryInterface)(FakeSink *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeSink *);
    ULONG   (WINAPI *Release)(FakeSink *);
} FakeSinkVtbl;

struct FakeSink {
    FakeSinkVtbl *lpVtbl;
    LONG refs;
    LONG rel_calls;
    DWORD last_rel_tid;
    int block_on_addref;
    HANDLE entered_ev;
    HANDLE never_ev;
    int jmp_on_addref;
    int jmp_on_rel;
    jmp_buf *jb;
    Wma *remove_adv;
};

static HRESULT WINAPI fs_qi(FakeSink *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown)) { InterlockedIncrement(&s->refs); *out = s; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fs_addref(FakeSink *s)
{
    if (s->block_on_addref) {
        s->block_on_addref = 0;
        SetEvent(s->entered_ev);
        WaitForSingleObject(s->never_ev, INFINITE);
    }
    if (s->jmp_on_addref) {
        s->jmp_on_addref = 0;
        if (s->remove_adv) s->remove_adv->lpVtbl->RemoveSink(s->remove_adv, (IUnknown *)s);
        longjmp(*s->jb, 1);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI fs_release(FakeSink *s)
{
    s->last_rel_tid = GetCurrentThreadId();
    InterlockedIncrement(&s->rel_calls);
    LONG r = InterlockedDecrement(&s->refs);
    if (s->jmp_on_rel) {
        s->jmp_on_rel = 0;
        longjmp(*s->jb, 2);
    }
    return (ULONG)r;
}
static FakeSinkVtbl g_fs_vtbl = { fs_qi, fs_addref, fs_release };

typedef struct {
    Wma *adv;
    FakeSink *sink;
    HANDLE ready_spin;
    volatile LONG spin;
    jmp_buf jb;
    DWORD tid;
} WmvThreadCtx;

static DWORD WINAPI wmv_getsink_thread(void *p)
{
    WmvThreadCtx *c = (WmvThreadCtx *)p;
    IUnknown *out = NULL;
    c->tid = GetCurrentThreadId();
    c->adv->lpVtbl->GetSink(c->adv, 0, &out);
    if (out) out->lpVtbl->Release(out);
    return 0;
}

static DWORD WINAPI wmv_jmp_thread(void *p)
{
    WmvThreadCtx *c = (WmvThreadCtx *)p;
    IUnknown *out = NULL;
    c->tid = GetCurrentThreadId();
    c->sink->jb = &c->jb;
    if (setjmp(c->jb) == 0)
        c->adv->lpVtbl->GetSink(c->adv, 0, &out);
    SetEvent(c->ready_spin);
    while (InterlockedCompareExchange(&c->spin, 0, 0) == 0)
        YieldProcessor();
    return 0;
}

static void test_wmvcore_sink(void)
{
    HMODULE wmv = LoadLibraryA("wmvcore.dll");
    CHECK(wmv != NULL, "LoadLibrary(wmvcore.dll)");
    if (!wmv) return;
    typedef HRESULT (WINAPI *create_writer_t)(IUnknown *, void **);
    create_writer_t pCreate = (create_writer_t)GetProcAddress(wmv, "WMCreateWriter");
    CHECK(pCreate != NULL, "WMCreateWriter");
    if (!pCreate) return;

    DWORD main_tid = GetCurrentThreadId();
    HANDLE never_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE entered_ev = CreateEventA(NULL, FALSE, FALSE, NULL);

    /* Case 3a: TerminateThread in GetSink after RemoveSink retired the sink.
     * On golden, sink_reader_undo calls sink->Release() ON MAIN THREAD during TerminateThread! */
    {
        IUnknown *writer = NULL;
        CHECK(pCreate(NULL, (void **)&writer) == S_OK && writer != NULL, "SIB-UW-3a WMCreateWriter");
        Wma *adv = NULL;
        CHECK(writer->lpVtbl->QueryInterface(writer, &kIID_IWMWriterAdvanced, (void **)&adv) == S_OK && adv != NULL,
              "SIB-UW-3a QI IWMWriterAdvanced");

        FakeSink sink = { &g_fs_vtbl, 1, 0, 0, 0, entered_ev, never_ev, 0, 0, NULL, NULL };
        CHECK(adv->lpVtbl->AddSink(adv, (IUnknown *)&sink) == S_OK, "SIB-UW-3a AddSink");
        sink.block_on_addref = 1;

        WmvThreadCtx ctx = { adv, &sink, NULL, 0, {0}, 0 };
        HANDLE t = CreateThread(NULL, 0, wmv_getsink_thread, &ctx, 0, NULL);
        CHECK(WaitForSingleObject(entered_ev, 3000) == WAIT_OBJECT_0, "SIB-UW-3a entered sink::AddRef");
        /* Retire sink while sink_readers_ == 1 */
        CHECK(adv->lpVtbl->RemoveSink(adv, (IUnknown *)&sink) == S_OK, "SIB-UW-3a RemoveSink");
        CHECK(sink.rel_calls == 0, "SIB-UW-3a sink deferred to sink_retired_ (rel=%ld)", (long)sink.rel_calls);

        CHECK(TerminateThread(t, 0) != 0, "SIB-UW-3a TerminateThread");
        WaitForSingleObject(t, 3000);
        CloseHandle(t);
        CHECK(sink.rel_calls == 0 && sink.last_rel_tid != main_tid,
              "SIB-UW-3a sink::Release must NOT run during TerminateThread (calls=%ld tid=%lu main=%lu)",
              (long)sink.rel_calls, (unsigned long)sink.last_rel_tid, (unsigned long)main_tid);

        /* Destroying writer must cleanly drain sink_retired_ now */
        adv->lpVtbl->Release(adv);
        writer->lpVtbl->Release(writer);
        CHECK(sink.rel_calls == 1, "SIB-UW-3a ~Writer drained sink_retired_ (calls=%ld)", (long)sink.rel_calls);
    }

    /* Case 3b: longjmp unwind in GetSink + nested longjmp in retired sink::Release -> drained on worker, no tt_nosuspend leak */
    {
        IUnknown *writer = NULL;
        CHECK(pCreate(NULL, (void **)&writer) == S_OK && writer != NULL, "SIB-UW-3b WMCreateWriter");
        Wma *adv = NULL;
        CHECK(writer->lpVtbl->QueryInterface(writer, &kIID_IWMWriterAdvanced, (void **)&adv) == S_OK && adv != NULL,
              "SIB-UW-3b QI IWMWriterAdvanced");

        FakeSink sink = { &g_fs_vtbl, 1, 0, 0, 0, entered_ev, never_ev, 0, 0, NULL, adv };
        CHECK(adv->lpVtbl->AddSink(adv, (IUnknown *)&sink) == S_OK, "SIB-UW-3b AddSink");
        sink.jmp_on_addref = 1;
        sink.jmp_on_rel = 1;

        HANDLE ready_spin = CreateEventA(NULL, TRUE, FALSE, NULL);
        WmvThreadCtx ctx = { adv, &sink, ready_spin, 0, {0}, 0 };
        HANDLE t = CreateThread(NULL, 0, wmv_jmp_thread, &ctx, 0, NULL);
        CHECK(WaitForSingleObject(ready_spin, 3000) == WAIT_OBJECT_0, "SIB-UW-3b jmp returned");
        CHECK(sink.rel_calls == 1 && sink.last_rel_tid == ctx.tid,
              "SIB-UW-3b retired sink released on worker (calls=%ld tid=%lu want=%lu)",
              (long)sink.rel_calls, (unsigned long)sink.last_rel_tid, (unsigned long)ctx.tid);
        check_thread_suspendable(t, "SIB-UW-3b GetSink");
        InterlockedExchange(&ctx.spin, 1);
        WaitForSingleObject(t, 3000);
        CloseHandle(t);
        CloseHandle(ready_spin);

        DWORD cnt = 99;
        CHECK(adv->lpVtbl->GetSinkCount(adv, &cnt) == S_OK && cnt == 0, "SIB-UW-3b sink count 0 (%lu)", (unsigned long)cnt);
        adv->lpVtbl->Release(adv);
        writer->lpVtbl->Release(writer);
    }

    CloseHandle(entered_ev);
    CloseHandle(never_ev);
}

/* ============================================================================
 * 3. SIB-UW-1 + SIB-UW-4: mfdxgi.cpp (DxgiBuffer::Lock/Unlock)
 * ============================================================================ */

typedef struct MfBufVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Lock)(void *, BYTE **, DWORD *, DWORD *);
    HRESULT (WINAPI *Unlock)(void *);
} MfBufVtbl;
typedef struct MfBuf { MfBufVtbl *lpVtbl; } MfBuf;

typedef struct D3D11TexDesc {
    UINT Width, Height, MipLevels, ArraySize, Format, SampleCount, SampleQuality, Usage, BindFlags, CPUAccessFlags, MiscFlags;
} D3D11TexDesc;
typedef struct D3D11Mapped { void *pData; UINT RowPitch, DepthPitch; } D3D11Mapped;

typedef struct FakeCtx FakeCtx;
typedef struct FakeDev11 FakeDev11;
typedef struct FakeTex11 FakeTex11;

struct FakeCtx {
    void **lpVtbl;
    LONG refs;
    int block_on_map;
    HANDLE entered_ev;
    HANDLE never_ev;
    int jmp_on_map;
    jmp_buf *jb;
    MfBuf *drop_buf_on_map;
    BYTE pixels[64];
};
struct FakeDev11 {
    void **lpVtbl;
    LONG refs;
    FakeCtx *ctx;
};
struct FakeTex11 {
    void **lpVtbl;
    LONG refs;
    LONG rel_calls;
    DWORD last_rel_tid;
    int jmp_on_rel;
    jmp_buf *jb;
    FakeDev11 *dev;
};

static HRESULT WINAPI fctx_qi(FakeCtx *s, REFIID iid, void **out) { (void)s; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI fctx_addref(FakeCtx *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG   WINAPI fctx_release(FakeCtx *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fctx_map(FakeCtx *s, void *res, UINT sub, UINT type, UINT flags, D3D11Mapped *m)
{
    (void)res; (void)sub; (void)type; (void)flags;
    if (s->block_on_map) {
        s->block_on_map = 0;
        SetEvent(s->entered_ev);
        WaitForSingleObject(s->never_ev, INFINITE);
    }
    if (s->jmp_on_map) {
        s->jmp_on_map = 0;
        if (s->drop_buf_on_map) {
            MfBuf *b = s->drop_buf_on_map;
            s->drop_buf_on_map = NULL;
            b->lpVtbl->Release(b);
        }
        longjmp(*s->jb, 1);
    }
    m->pData = s->pixels;
    m->RowPitch = 16;
    m->DepthPitch = 64;
    return S_OK;
}
static void WINAPI fctx_unmap(FakeCtx *s, void *res, UINT sub) { (void)s; (void)res; (void)sub; }
static void WINAPI fctx_nop(void *s) { (void)s; }

static HRESULT WINAPI fdev_qi(FakeDev11 *s, REFIID iid, void **out) { (void)s; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI fdev_addref(FakeDev11 *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG   WINAPI fdev_release(FakeDev11 *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static void    WINAPI fdev_get_ctx(FakeDev11 *s, void **out) { InterlockedIncrement(&s->ctx->refs); *out = s->ctx; }

static HRESULT WINAPI ftex_qi(FakeTex11 *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_ID3D11Texture2D) || IsEqualGUID(iid, &IID_IUnknown)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ftex_addref(FakeTex11 *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ftex_release(FakeTex11 *s)
{
    s->last_rel_tid = GetCurrentThreadId();
    InterlockedIncrement(&s->rel_calls);
    LONG r = InterlockedDecrement(&s->refs);
    if (s->jmp_on_rel) {
        s->jmp_on_rel = 0;
        longjmp(*s->jb, 2);
    }
    return (ULONG)r;
}
static void WINAPI ftex_get_dev(FakeTex11 *s, void **out) { InterlockedIncrement(&s->dev->refs); *out = s->dev; }
static void WINAPI ftex_get_desc(FakeTex11 *s, D3D11TexDesc *d)
{
    (void)s;
    memset(d, 0, sizeof *d);
    d->Width = 4; d->Height = 4; d->MipLevels = 1; d->ArraySize = 1;
    d->Format = 87; /* DXGI_FORMAT_B8G8R8A8_UNORM */
    d->SampleCount = 1;
    d->Usage = 3; /* D3D11_USAGE_STAGING */
    d->CPUAccessFlags = 0x10000 | 0x20000; /* WRITE | READ */
}

static void *g_fctx_vtbl[50];
static void *g_fdev_vtbl[45];
static void *g_ftex_vtbl[12];

static void init_d3d_vtbls(void)
{
    for (int i = 0; i < 50; i++) g_fctx_vtbl[i] = (void *)fctx_nop;
    g_fctx_vtbl[0] = (void *)fctx_qi;
    g_fctx_vtbl[1] = (void *)fctx_addref;
    g_fctx_vtbl[2] = (void *)fctx_release;
    g_fctx_vtbl[14] = (void *)fctx_map;
    g_fctx_vtbl[15] = (void *)fctx_unmap;

    for (int i = 0; i < 45; i++) g_fdev_vtbl[i] = (void *)fctx_nop;
    g_fdev_vtbl[0] = (void *)fdev_qi;
    g_fdev_vtbl[1] = (void *)fdev_addref;
    g_fdev_vtbl[2] = (void *)fdev_release;
    g_fdev_vtbl[40] = (void *)fdev_get_ctx;

    for (int i = 0; i < 12; i++) g_ftex_vtbl[i] = (void *)fctx_nop;
    g_ftex_vtbl[0] = (void *)ftex_qi;
    g_ftex_vtbl[1] = (void *)ftex_addref;
    g_ftex_vtbl[2] = (void *)ftex_release;
    g_ftex_vtbl[3] = (void *)ftex_get_dev;
    g_ftex_vtbl[10] = (void *)ftex_get_desc;
}

typedef struct {
    MfBuf *buf;
    FakeCtx *ctx;
    FakeTex11 *tex;
    HANDLE ready_spin;
    volatile LONG spin;
    HANDLE done_ev;
    HRESULT hr;
    jmp_buf jb;
    DWORD tid;
} DxgiBufThreadCtx;

static DWORD WINAPI mfdxgi_lock_thread(void *p)
{
    DxgiBufThreadCtx *c = (DxgiBufThreadCtx *)p;
    BYTE *data = NULL;
    c->tid = GetCurrentThreadId();
    c->hr = c->buf->lpVtbl->Lock(c->buf, &data, NULL, NULL);
    if (c->hr == S_OK) c->buf->lpVtbl->Unlock(c->buf);
    if (c->done_ev) SetEvent(c->done_ev);
    return 0;
}

static DWORD WINAPI mfdxgi_jmp_thread(void *p)
{
    DxgiBufThreadCtx *c = (DxgiBufThreadCtx *)p;
    BYTE *data = NULL;
    c->tid = GetCurrentThreadId();
    c->ctx->jb = &c->jb;
    c->tex->jb = &c->jb;
    if (setjmp(c->jb) == 0)
        c->buf->lpVtbl->Lock(c->buf, &data, NULL, NULL);
    SetEvent(c->ready_spin);
    while (InterlockedCompareExchange(&c->spin, 0, 0) == 0)
        YieldProcessor();
    return 0;
}

static void test_mfdxgi_buffer(void)
{
    init_d3d_vtbls();
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    if (!mfplat) return;
    typedef HRESULT (WINAPI *create_sb_t)(REFIID, IUnknown *, UINT, BOOL, void **);
    create_sb_t pCreate = (create_sb_t)GetProcAddress(mfplat, "MFCreateDXGISurfaceBuffer");
    CHECK(pCreate != NULL, "MFCreateDXGISurfaceBuffer");
    if (!pCreate) return;

    DWORD main_tid = GetCurrentThreadId();
    HANDLE never_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE entered_ev = CreateEventA(NULL, FALSE, FALSE, NULL);

    /* Case 4a: TerminateThread inside DxgiBuffer::Lock after external ref dropped ->
     * On golden, finish_map_unwind calls self->Release() -> ~DxgiBuffer() -> tex->Release() ON MAIN THREAD! */
    {
        FakeCtx fctx = { g_fctx_vtbl, 1, 1, entered_ev, never_ev, 0, NULL, NULL, {0} };
        FakeDev11 fdev = { g_fdev_vtbl, 1, &fctx };
        FakeTex11 ftex = { g_ftex_vtbl, 1, 0, 0, 0, NULL, &fdev };
        MfBuf *buf = NULL;
        CHECK(pCreate(&kIID_ID3D11Texture2D, (IUnknown *)&ftex, 0, FALSE, (void **)&buf) == S_OK && buf != NULL,
              "SIB-UW-4a create surface buffer");

        DxgiBufThreadCtx tc = { buf, &fctx, &ftex, NULL, 0, NULL, E_FAIL, {0}, 0 };
        HANDLE t = CreateThread(NULL, 0, mfdxgi_lock_thread, &tc, 0, NULL);
        CHECK(WaitForSingleObject(entered_ev, 3000) == WAIT_OBJECT_0, "SIB-UW-4a entered Map");
        /* Drop main's external ref so T's internal AddRef is the last ref */
        buf->lpVtbl->Release(buf);
        LONG rel_before = ftex.rel_calls;
        ftex.last_rel_tid = 0;

        CHECK(TerminateThread(t, 0) != 0, "SIB-UW-4a TerminateThread");
        WaitForSingleObject(t, 3000);
        CloseHandle(t);
        CHECK(ftex.rel_calls == rel_before && ftex.last_rel_tid != main_tid,
              "SIB-UW-4a tex::Release must NOT run on main during TerminateThread (calls %ld->%ld tid=%lu main=%lu)",
              (long)rel_before, (long)ftex.rel_calls, (unsigned long)ftex.last_rel_tid, (unsigned long)main_tid);
    }

    /* Case 4b: TerminateThread inside DxgiBuffer::Lock unblocks waiting thread on map_cv_ */
    {
        FakeCtx fctx = { g_fctx_vtbl, 1, 1, entered_ev, never_ev, 0, NULL, NULL, {0} };
        FakeDev11 fdev = { g_fdev_vtbl, 1, &fctx };
        FakeTex11 ftex = { g_ftex_vtbl, 1, 0, 0, 0, NULL, &fdev };
        MfBuf *buf = NULL;
        CHECK(pCreate(&kIID_ID3D11Texture2D, (IUnknown *)&ftex, 0, FALSE, (void **)&buf) == S_OK && buf != NULL,
              "SIB-UW-4b create surface buffer");

        DxgiBufThreadCtx tc1 = { buf, &fctx, &ftex, NULL, 0, NULL, E_FAIL, {0}, 0 };
        HANDLE t1 = CreateThread(NULL, 0, mfdxgi_lock_thread, &tc1, 0, NULL);
        CHECK(WaitForSingleObject(entered_ev, 3000) == WAIT_OBJECT_0, "SIB-UW-4b t1 entered Map");

        HANDLE done2 = CreateEventA(NULL, TRUE, FALSE, NULL);
        DxgiBufThreadCtx tc2 = { buf, &fctx, &ftex, NULL, 0, done2, E_FAIL, {0}, 0 };
        HANDLE t2 = CreateThread(NULL, 0, mfdxgi_lock_thread, &tc2, 0, NULL);
        Sleep(20);
        CHECK(TerminateThread(t1, 0) != 0, "SIB-UW-4b TerminateThread(t1)");
        WaitForSingleObject(t1, 3000);
        CloseHandle(t1);
        CHECK(WaitForSingleObject(done2, 3000) == WAIT_OBJECT_0 && tc2.hr == S_OK,
              "SIB-UW-4b waiter t2 woke and locked cleanly (hr=%#lx)", (unsigned long)tc2.hr);
        WaitForSingleObject(t2, 3000);
        CloseHandle(t2);
        CloseHandle(done2);
        buf->lpVtbl->Release(buf);
    }

    /* Case 4c: longjmp unwind in DxgiBuffer::Lock + nested longjmp in tex::Release -> runs on worker, no tt_nosuspend leak */
    {
        FakeCtx fctx = { g_fctx_vtbl, 1, 0, entered_ev, never_ev, 1, NULL, NULL, {0} };
        FakeDev11 fdev = { g_fdev_vtbl, 1, &fctx };
        FakeTex11 ftex = { g_ftex_vtbl, 1, 0, 0, 1, NULL, &fdev };
        MfBuf *buf = NULL;
        CHECK(pCreate(&kIID_ID3D11Texture2D, (IUnknown *)&ftex, 0, FALSE, (void **)&buf) == S_OK && buf != NULL,
              "SIB-UW-4c create surface buffer");
        fctx.drop_buf_on_map = buf;

        HANDLE ready_spin = CreateEventA(NULL, TRUE, FALSE, NULL);
        DxgiBufThreadCtx tc = { buf, &fctx, &ftex, ready_spin, 0, NULL, E_FAIL, {0}, 0 };
        HANDLE t = CreateThread(NULL, 0, mfdxgi_jmp_thread, &tc, 0, NULL);
        CHECK(WaitForSingleObject(ready_spin, 3000) == WAIT_OBJECT_0, "SIB-UW-4c jmp returned");
        CHECK(ftex.rel_calls >= 1 && ftex.last_rel_tid == tc.tid,
              "SIB-UW-4c tex::Release ran on worker (calls=%ld tid=%lu want=%lu)",
              (long)ftex.rel_calls, (unsigned long)ftex.last_rel_tid, (unsigned long)tc.tid);
        check_thread_suspendable(t, "SIB-UW-4c DxgiBuffer::Lock");
        InterlockedExchange(&tc.spin, 1);
        WaitForSingleObject(t, 3000);
        CloseHandle(t);
        CloseHandle(ready_spin);
    }

    CloseHandle(entered_ev);
    CloseHandle(never_ev);
}

/* ============================================================================
 * 4. SIB-UW-1 + SIB-UW-6: rtworkq.cpp (SerialStepCallback::Invoke & run_mt)
 * ============================================================================ */

typedef struct RtwqCbVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetParameters)(void *, DWORD *, DWORD *);
    HRESULT (WINAPI *Invoke)(void *, void *);
} RtwqCbVtbl;

typedef struct FakeRtwqCb {
    RtwqCbVtbl *lpVtbl;
    LONG refs;
    int block_in_invoke;
    HANDLE entered_ev;
    HANDLE never_ev;
    HANDLE ran_ev;
    HANDLE rel_ev;
    DWORD worker_tid;
    LONG rel_calls;
    DWORD last_rel_tid;
    DWORD main_tid;
    LONG rel_on_main;
} FakeRtwqCb;

static HRESULT WINAPI rcb_qi(void *p, REFIID iid, void **out) { (void)iid; InterlockedIncrement(&((FakeRtwqCb *)p)->refs); *out = p; return S_OK; }
static ULONG   WINAPI rcb_addref(void *p) { return (ULONG)InterlockedIncrement(&((FakeRtwqCb *)p)->refs); }
static ULONG   WINAPI rcb_release(void *p)
{
    FakeRtwqCb *c = (FakeRtwqCb *)p;
    DWORD tid = GetCurrentThreadId();
    c->last_rel_tid = tid;
    InterlockedIncrement(&c->rel_calls);
    if (c->main_tid && tid == c->main_tid) InterlockedIncrement(&c->rel_on_main);
    LONG r = InterlockedDecrement(&c->refs);
    if (c->rel_ev) SetEvent(c->rel_ev);
    return (ULONG)r;
}
static HRESULT WINAPI rcb_getparams(void *p, DWORD *flags, DWORD *queue) { (void)p; if (flags) *flags = 0; if (queue) *queue = 1; return S_OK; }
static HRESULT WINAPI rcb_invoke(void *p, void *res)
{
    (void)res;
    FakeRtwqCb *c = (FakeRtwqCb *)p;
    c->worker_tid = GetCurrentThreadId();
    if (c->ran_ev) SetEvent(c->ran_ev);
    if (c->block_in_invoke) {
        SetEvent(c->entered_ev);
        WaitForSingleObject(c->never_ev, INFINITE);
    }
    return S_OK;
}
static RtwqCbVtbl g_rcb_vtbl = { rcb_qi, rcb_addref, rcb_release, rcb_getparams, rcb_invoke };

static void test_rtworkq_unwind(void)
{
    HMODULE rtwq = LoadLibraryA("rtworkq.dll");
    CHECK(rtwq != NULL, "LoadLibrary(rtworkq.dll)");
    if (!rtwq) return;
    typedef HRESULT (WINAPI *startup_t)(void);
    typedef HRESULT (WINAPI *shutdown_t)(void);
    typedef HRESULT (WINAPI *alloc_wq_t)(DWORD, DWORD *);
    typedef HRESULT (WINAPI *alloc_sq_t)(DWORD, DWORD *);
    typedef HRESULT (WINAPI *unlock_wq_t)(DWORD);
    typedef HRESULT (WINAPI *create_res_t)(IUnknown *, void *, IUnknown *, void **);
    typedef HRESULT (WINAPI *put_item_t)(DWORD, LONG, void *);

    startup_t pStartup = (startup_t)GetProcAddress(rtwq, "RtwqStartup");
    shutdown_t pShutdown = (shutdown_t)GetProcAddress(rtwq, "RtwqShutdown");
    alloc_wq_t pAllocWQ = (alloc_wq_t)GetProcAddress(rtwq, "RtwqAllocateWorkQueue");
    alloc_sq_t pAllocSQ = (alloc_sq_t)GetProcAddress(rtwq, "RtwqAllocateSerialWorkQueue");
    unlock_wq_t pUnlockWQ = (unlock_wq_t)GetProcAddress(rtwq, "RtwqUnlockWorkQueue");
    create_res_t pCreateRes = (create_res_t)GetProcAddress(rtwq, "RtwqCreateAsyncResult");
    put_item_t pPutItem = (put_item_t)GetProcAddress(rtwq, "RtwqPutWorkItem");
    CHECK(pStartup && pShutdown && pAllocWQ && pAllocSQ && pUnlockWQ && pCreateRes && pPutItem, "rtworkq exports");
    if (!pStartup || !pShutdown || !pAllocWQ || !pAllocSQ || !pUnlockWQ || !pCreateRes || !pPutItem) return;

    DWORD main_tid = GetCurrentThreadId();
    HANDLE never_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE entered_ev = CreateEventA(NULL, FALSE, FALSE, NULL);

    CHECK(pStartup() == S_OK, "SIB-UW-6 RtwqStartup");

    /* Case 6a: Serial queue on a WQ_WINDOW target queue (dedicated thread) with queued item2.
     * Unlock both tq and sq so sq->refs == 1 and target is gone.
     * On golden, TerminateThread runs serial_done + unref_queue ON MAIN THREAD -> calls cb2::Release() ON MAIN THREAD! */
    {
        DWORD tq = 0, sq = 0;
        CHECK(pAllocWQ(1 /* RTWQ_WINDOW_WORKQUEUE */, &tq) == S_OK, "SIB-UW-6a alloc window target queue");
        CHECK(pAllocSQ(tq, &sq) == S_OK, "SIB-UW-6a alloc serial queue");

        HANDLE rel2_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        static FakeRtwqCb cb1_6a;
        cb1_6a = (FakeRtwqCb){ &g_rcb_vtbl, 1, 1, entered_ev, never_ev, NULL, NULL, 0, 0, 0, main_tid, 0 };
        FakeRtwqCb cb2 = { &g_rcb_vtbl, 2, 0, NULL, NULL, NULL, rel2_ev, 0, 0, 0, main_tid, 0 };
        void *res1 = NULL, *res2 = NULL;
        CHECK(pCreateRes(NULL, &cb1_6a, NULL, &res1) == S_OK && res1 != NULL, "SIB-UW-6a create res1");
        CHECK(pCreateRes(NULL, &cb2, NULL, &res2) == S_OK && res2 != NULL, "SIB-UW-6a create res2");

        CHECK(pPutItem(sq, 0, res1) == S_OK, "SIB-UW-6a put item1");
        ((IUnknown *)res1)->lpVtbl->Release((IUnknown *)res1);
        CHECK(WaitForSingleObject(entered_ev, 3000) == WAIT_OBJECT_0, "SIB-UW-6a item1 entered Invoke");
        /* Queue item2 onto sq while item1 is running */
        CHECK(pPutItem(sq, 0, res2) == S_OK, "SIB-UW-6a put item2");
        ((IUnknown *)res2)->lpVtbl->Release((IUnknown *)res2);

        /* Unlock target queue tq twice (drops caller lock + serial queue's lock -> removes tq from user_queues)
         * and unlock sq (sq->refs == 1 via item1's SerialStepCallback; dispatch_serial_item fails and unref_queue hits ref 0!) */
        CHECK(pUnlockWQ(tq) == S_OK, "SIB-UW-6a unlock tq (1)");
        CHECK(pUnlockWQ(tq) == S_OK, "SIB-UW-6a unlock tq (2)");
        CHECK(pUnlockWQ(sq) == S_OK, "SIB-UW-6a unlock sq");

        HANDLE ht = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, cb1_6a.worker_tid);
        CHECK(ht != NULL, "SIB-UW-6a OpenThread(%lu)", (unsigned long)cb1_6a.worker_tid);
        if (ht) {
            CHECK(TerminateThread(ht, 0) != 0, "SIB-UW-6a TerminateThread");
            WaitForSingleObject(ht, 3000);
            CloseHandle(ht);
        }
        /* Wait for async worker handoff to finish releasing cb2 before cb2 leaves stack scope */
        CHECK(WaitForSingleObject(rel2_ev, 3000) == WAIT_OBJECT_0, "SIB-UW-6a async worker released cb2");
        CHECK(cb2.rel_calls >= 1 && cb2.rel_on_main == 0,
              "SIB-UW-6a cb2::Release must run off main thread (rel_on_main=%ld calls=%ld)",
              (long)cb2.rel_on_main, (long)cb2.rel_calls);
        CloseHandle(rel2_ev);
    }

    /* Case 6b: Live serial queue on WQ_WINDOW target — TerminateThread in item1 must advance item2 on a clean worker thread */
    {
        DWORD tq = 0, sq = 0;
        CHECK(pAllocWQ(1 /* RTWQ_WINDOW_WORKQUEUE */, &tq) == S_OK, "SIB-UW-6b alloc window target queue");
        CHECK(pAllocSQ(tq, &sq) == S_OK, "SIB-UW-6b alloc serial queue");
        HANDLE ran2 = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE rel2_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        static FakeRtwqCb cb1_6b;
        cb1_6b = (FakeRtwqCb){ &g_rcb_vtbl, 1, 1, entered_ev, never_ev, NULL, NULL, 0, 0, 0, main_tid, 0 };
        FakeRtwqCb cb2 = { &g_rcb_vtbl, 1, 0, NULL, NULL, ran2, rel2_ev, 0, 0, 0, main_tid, 0 };
        void *res1 = NULL, *res2 = NULL;
        CHECK(pCreateRes(NULL, &cb1_6b, NULL, &res1) == S_OK, "SIB-UW-6b res1");
        CHECK(pCreateRes(NULL, &cb2, NULL, &res2) == S_OK, "SIB-UW-6b res2");
        CHECK(pPutItem(sq, 0, res1) == S_OK, "SIB-UW-6b put item1");
        ((IUnknown *)res1)->lpVtbl->Release((IUnknown *)res1);
        CHECK(WaitForSingleObject(entered_ev, 3000) == WAIT_OBJECT_0, "SIB-UW-6b item1 entered Invoke");
        CHECK(pPutItem(sq, 0, res2) == S_OK, "SIB-UW-6b put item2");
        ((IUnknown *)res2)->lpVtbl->Release((IUnknown *)res2);

        HANDLE ht = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, cb1_6b.worker_tid);
        CHECK(ht != NULL, "SIB-UW-6b OpenThread");
        if (ht) {
            CHECK(TerminateThread(ht, 0) != 0, "SIB-UW-6b TerminateThread");
            WaitForSingleObject(ht, 3000);
            CloseHandle(ht);
        }
        CHECK(WaitForSingleObject(ran2, 3000) == WAIT_OBJECT_0, "SIB-UW-6b item2 ran after item1 terminated");
        CHECK(WaitForSingleObject(rel2_ev, 3000) == WAIT_OBJECT_0, "SIB-UW-6b item2 released cleanly");
        CHECK(cb2.worker_tid != main_tid && cb2.rel_on_main == 0, "SIB-UW-6b item2 ran off main thread");
        CHECK(pUnlockWQ(sq) == S_OK, "SIB-UW-6b unlock sq");
        CHECK(pUnlockWQ(tq) == S_OK, "SIB-UW-6b unlock tq");
        CloseHandle(ran2);
        CloseHandle(rel2_ev);
    }

    /* Case 6c: MT work queue — NtTerminateThread in run_mt must not hang RtwqShutdown */
    {
        typedef LONG (WINAPI *nt_term_t)(HANDLE, LONG);
        HMODULE ntdll = GetModuleHandleA("ntdll.dll");
        nt_term_t pNtTerm = ntdll ? (nt_term_t)GetProcAddress(ntdll, "NtTerminateThread") : NULL;
        DWORD mtq = 0;
        CHECK(pAllocWQ(2 /* RTWQ_MULTITHREADED_WORKQUEUE */, &mtq) == S_OK, "SIB-UW-6c alloc MT queue");
        static FakeRtwqCb cb_6c;
        cb_6c = (FakeRtwqCb){ &g_rcb_vtbl, 1, 1, entered_ev, never_ev, NULL, NULL, 0, 0, 0, main_tid, 0 };
        void *res = NULL;
        CHECK(pCreateRes(NULL, &cb_6c, NULL, &res) == S_OK, "SIB-UW-6c create res");
        CHECK(pPutItem(mtq, 0, res) == S_OK, "SIB-UW-6c put item");
        ((IUnknown *)res)->lpVtbl->Release((IUnknown *)res);
        CHECK(WaitForSingleObject(entered_ev, 3000) == WAIT_OBJECT_0, "SIB-UW-6c mt item entered Invoke");
        HANDLE ht = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, cb_6c.worker_tid);
        CHECK(ht != NULL && pNtTerm != NULL, "SIB-UW-6c OpenThread/NtTerminateThread");
        if (ht && pNtTerm) {
            CHECK(pNtTerm(ht, 0) == 0, "SIB-UW-6c NtTerminateThread");
            WaitForSingleObject(ht, 3000);
            CloseHandle(ht);
        }
        CHECK(pUnlockWQ(mtq) == S_OK, "SIB-UW-6c unlock mtq");
    }

    CHECK(pShutdown() == S_OK, "SIB-UW-6 RtwqShutdown cleanly returned");
    CloseHandle(entered_ev);
    CloseHandle(never_ev);
}

/* ============================================================================
 * 5. SIB-UW-8: dinput.cpp (EnumDevicesBySemantics + Device::release CreateWindowExW)
 * ============================================================================ */

static const GUID kIID_IDirectInput8W = { 0xBF798031, 0x483A, 0x4DA2, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };
static const GUID kGUID_SysKeyboard = { 0x6F1D2B61, 0xD5A0, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };

typedef struct DIActionW {
    UINT_PTR uAppData;
    DWORD dwSemantic;
    DWORD dwFlags;
    union { LPCWSTR lptszActionName; UINT uResIdString; };
    GUID guidInstance;
    DWORD dwObjID;
    DWORD dwHow;
} DIActionW;

typedef struct DIActionFormatW {
    DWORD dwSize;
    DWORD dwActionSize;
    DWORD dwDataSize;
    DWORD dwNumActions;
    DIActionW *rgoAction;
    GUID guidActionMap;
    DWORD dwGenre;
    DWORD dwBufferSize;
    LONG lAxisMin;
    LONG lAxisMax;
    HINSTANCE hInstString;
    FILETIME ftTimeStamp;
    DWORD dwCRC;
    WCHAR tszActionMap[260];
} DIActionFormatW;

typedef HRESULT (WINAPI *di_create_t)(HINSTANCE, DWORD, REFIID, void **, IUnknown *);

static volatile LONG g_cbt_watch;
static volatile LONG g_cbt_create_hits;

static LRESULT CALLBACK cbt_hook_proc(int code, WPARAM wParam, LPARAM lParam)
{
    if (code == HCBT_CREATEWND && InterlockedCompareExchange(&g_cbt_watch, 0, 0))
        InterlockedIncrement(&g_cbt_create_hits);
    return CallNextHookEx(NULL, code, wParam, lParam);
}

typedef struct {
    void *di;
    HANDLE entered_ev;
    HANDLE never_ev;
    int do_jmp;
    jmp_buf jb;
} DiThreadCtx;

typedef struct DIObjDataFormat {
    const GUID *pguid;
    DWORD dwOfs;
    DWORD dwType;
    DWORD dwFlags;
} DIObjDataFormat;

typedef struct DIDataFormat {
    DWORD dwSize;
    DWORD dwObjSize;
    DWORD dwFlags;
    DWORD dwDataSize;
    DWORD dwNumObjs;
    DIObjDataFormat *rgodf;
} DIDataFormat;

static DIObjDataFormat g_kbd_odf = { NULL, 0, 0x80000004 /* DIDFT_ANYINSTANCE | DIDFT_BUTTON */, 0 };
static DIDataFormat g_kbd_df = { sizeof(DIDataFormat), sizeof(DIObjDataFormat), 2 /* DIDF_RELAXIS */, 4, 1, &g_kbd_odf };

static BOOL WINAPI di_sem_cb(const void *inst, void *dev, DWORD flags, DWORD rem, void *ctx)
{
    (void)inst; (void)flags; (void)rem;
    DiThreadCtx *c = (DiThreadCtx *)ctx;
    /* SetDataFormat (slot 11), SetCooperativeLevel (slot 13), Acquire (slot 7) */
    typedef HRESULT (WINAPI *set_df_t)(void *, const DIDataFormat *);
    typedef HRESULT (WINAPI *set_coop_t)(void *, HWND, DWORD);
    typedef HRESULT (WINAPI *acquire_t)(void *);
    void **vt = *(void ***)dev;
    ((set_df_t)vt[11])(dev, &g_kbd_df);
    ((set_coop_t)vt[13])(dev, NULL, 2 /* DISCL_NONEXCLUSIVE */ | 8 /* DISCL_BACKGROUND */);
    ((acquire_t)vt[7])(dev);
    if (c->do_jmp) {
        HWND em = FindWindowW(L"DIEmWin", NULL);
        if (em) DestroyWindow(em);
        InterlockedExchange(&g_cbt_create_hits, 0);
        InterlockedExchange(&g_cbt_watch, 1);
        longjmp(c->jb, 1);
    }
    SetEvent(c->entered_ev);
    WaitForSingleObject(c->never_ev, INFINITE);
    return FALSE;
}

static DWORD WINAPI di_enum_thread(void *p)
{
    DiThreadCtx *c = (DiThreadCtx *)p;
    DIActionW act;
    memset(&act, 0, sizeof act);
    act.dwSemantic = 0x01000201;
    act.lptszActionName = L"Fire";
    DIActionFormatW af;
    memset(&af, 0, sizeof af);
    af.dwSize = sizeof af;
    af.dwActionSize = sizeof act;
    af.dwDataSize = 4;
    af.dwNumActions = 1;
    af.rgoAction = &act;
    af.guidActionMap = kIID_FakeQuery;
    af.dwGenre = 0x01000000;
    lstrcpyW(af.tszActionMap, L"SibTest");

    typedef HRESULT (WINAPI *enum_sem_t)(void *, LPCWSTR, DIActionFormatW *,
                                         BOOL (WINAPI *)(const void *, void *, DWORD, DWORD, void *),
                                         void *, DWORD);
    void **vt = *(void ***)c->di;
    /* IDirectInput8W slot 9 = EnumDevicesBySemantics */
    ((enum_sem_t)vt[9])(c->di, NULL, &af, di_sem_cb, c, 0 /* DIEDBSFL_ATTACHEDONLY */);
    return 0;
}

static void test_dinput_unwind(void)
{
    HMODULE di8 = LoadLibraryA("dinput8.dll");
    CHECK(di8 != NULL, "LoadLibrary(dinput8.dll)");
    if (!di8) return;
    di_create_t pCreate = (di_create_t)GetProcAddress(di8, "DirectInput8Create");
    CHECK(pCreate != NULL, "DirectInput8Create");
    if (!pCreate) return;

    void *di = NULL;
    CHECK(pCreate(GetModuleHandleA(NULL), 0x0800, &kIID_IDirectInput8W, &di, NULL) == S_OK && di != NULL,
          "SIB-UW-8 DirectInput8Create");
    if (!di) return;

    /* Create & acquire a persistent keyboard device on main thread so `any == true` in update_raw_input_for(KBD)
     * and main thread owns DIEmWin (so main can DestroyWindow it). */
    typedef HRESULT (WINAPI *create_dev_t)(void *, const GUID *, void **, IUnknown *);
    typedef HRESULT (WINAPI *set_df_t)(void *, const DIDataFormat *);
    typedef HRESULT (WINAPI *set_coop_t)(void *, HWND, DWORD);
    typedef HRESULT (WINAPI *acquire_t)(void *);
    typedef HRESULT (WINAPI *unacquire_t)(void *);
    void **dvt = *(void ***)di;
    void *kbd = NULL;
    CHECK(((create_dev_t)dvt[3])(di, &kGUID_SysKeyboard, &kbd, NULL) == S_OK && kbd != NULL, "SIB-UW-8 CreateDevice(KBD)");
    if (!kbd) { ((IUnknown *)di)->lpVtbl->Release((IUnknown *)di); return; }
    void **kvt = *(void ***)kbd;
    CHECK(((set_df_t)kvt[11])(kbd, &g_kbd_df) == S_OK, "SIB-UW-8 SetDataFormat");
    CHECK(((set_coop_t)kvt[13])(kbd, NULL, 2 | 8) == S_OK, "SIB-UW-8 SetCooperativeLevel");
    CHECK(((acquire_t)kvt[7])(kbd) == S_OK, "SIB-UW-8 Acquire(kbd)");

    HHOOK hook = SetWindowsHookExW(WH_CBT, cbt_hook_proc, NULL, GetCurrentThreadId());
    CHECK(hook != NULL, "SIB-UW-8 SetWindowsHookExW(WH_CBT)");

    HANDLE never_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE entered_ev = CreateEventA(NULL, FALSE, FALSE, NULL);

    /* Case 8a: TerminateThread inside EnumDevicesBySemanticsW after DIEmWin destroyed.
     * On golden, undo calls t->Release() -> Device::release() -> ensure_di_emwin() -> CreateWindowExW ON MAIN THREAD! */
    {
        DiThreadCtx tc = { di, entered_ev, never_ev, 0, {0} };
        HANDLE t = CreateThread(NULL, 0, di_enum_thread, &tc, 0, NULL);
        CHECK(WaitForSingleObject(entered_ev, 3000) == WAIT_OBJECT_0, "SIB-UW-8a entered EnumDevicesBySemanticsW");

        HWND em = FindWindowW(L"DIEmWin", NULL);
        if (em) DestroyWindow(em);

        InterlockedExchange(&g_cbt_create_hits, 0);
        InterlockedExchange(&g_cbt_watch, 1);
        CHECK(TerminateThread(t, 0) != 0, "SIB-UW-8a TerminateThread");
        WaitForSingleObject(t, 3000);
        InterlockedExchange(&g_cbt_watch, 0);
        CloseHandle(t);
        CHECK(g_cbt_create_hits == 0,
              "SIB-UW-8a Device::release must NOT call CreateWindowExW on TerminateThread (hits=%ld)",
              (long)g_cbt_create_hits);
    }

    /* Case 8b: longjmp unwind inside EnumDevicesBySemanticsW on main thread -> Device::release(allow_create=false) must NOT create DIEmWin */
    {
        DiThreadCtx tc = { di, entered_ev, never_ev, 1, {0} };
        InterlockedExchange(&g_cbt_create_hits, 0);
        if (setjmp(tc.jb) == 0)
            di_enum_thread(&tc);
        InterlockedExchange(&g_cbt_watch, 0);
        CHECK(g_cbt_create_hits == 0,
              "SIB-UW-8b Device::release must NOT call CreateWindowExW on longjmp unwind (hits=%ld)",
              (long)g_cbt_create_hits);
    }

    if (hook) UnhookWindowsHookEx(hook);
    ((unacquire_t)kvt[8])(kbd);
    ((IUnknown *)kbd)->lpVtbl->Release((IUnknown *)kbd);
    ((IUnknown *)di)->lpVtbl->Release((IUnknown *)di);
    CloseHandle(entered_ev);
    CloseHandle(never_ev);
}

/* ============================================================================
 * 6. SIB-UW-1 + SIB-UW-5 + SIB-COM-10: wgi.cpp (CustomGameControllerFactory)
 * ============================================================================ */

static const GUID kIID_IGameController = { 0x1BAF6522, 0x5F64, 0x42C5, { 0x82, 0x67, 0xB9, 0xFE, 0x22, 0x15, 0xBF, 0xBD } };
static const GUID kIID_IGameControllerInputSink = { 0x1FF6F922, 0xC640, 0x4C78, { 0xA8, 0x20, 0x9A, 0x71, 0x5C, 0x55, 0x8B, 0xCB } };
static const GUID kIID_ICustomGameControllerFactory = { 0x69A0AE5E, 0x758E, 0x4CBE, { 0xAC, 0xE6, 0x62, 0x15, 0x5F, 0xE9, 0x12, 0x6F } };
static const GUID kIID_IGameControllerFactoryManagerStatics = { 0x36CB66E3, 0xD0A1, 0x4986, { 0xA2, 0x4C, 0x40, 0xB1, 0x37, 0xDE, 0xBA, 0x9E } };
static const GUID kIID_IGameControllerFactoryManagerStatics2 = { 0xEACE5644, 0x19DF, 0x4115, { 0xB3, 0x2A, 0x27, 0x93, 0xE2, 0xAE, 0xA3, 0xBB } };
static const GUID kIID_IGamepadStatics = { 0x8BBCE529, 0xD49C, 0x39E9, { 0x95, 0x60, 0xE4, 0x7D, 0xDE, 0x96, 0xB7, 0xC8 } };
static const GUID kIID_IInspectable = { 0xAF86E2E0, 0xB12D, 0x4C6A, { 0x9C, 0x5A, 0xD7, 0xAA, 0x65, 0x10, 0x1E, 0x90 } };

typedef struct { IUnknownVtbl *lpVtbl; LONG refs; LONG rel_calls; DWORD last_rel_tid; } SentinelCom;
static HRESULT WINAPI sc_qi(IUnknown *p, REFIID iid, void **out) { (void)p; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI sc_addref(IUnknown *p) { return (ULONG)InterlockedIncrement(&((SentinelCom *)p)->refs); }
static ULONG   WINAPI sc_release(IUnknown *p)
{
    SentinelCom *s = (SentinelCom *)p;
    s->last_rel_tid = GetCurrentThreadId();
    InterlockedIncrement(&s->rel_calls);
    return (ULONG)InterlockedDecrement(&s->refs);
}
static IUnknownVtbl g_sc_vtbl = { sc_qi, sc_addref, sc_release };

/* Dirty-*out IInspectable for SIB-COM-10: writes sentinel into *out while returning E_NOINTERFACE */
typedef struct DirtyInspectable {
    void **lpVtbl;
    LONG refs;
    SentinelCom *dirty_gc;
    SentinelCom *dirty_sink;
} DirtyInspectable;

static HRESULT WINAPI di_obj_qi(DirtyInspectable *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IInspectable)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    if (IsEqualGUID(iid, &kIID_IGameController)) {
        *out = s->dirty_gc; /* dirty *out on failure! */
        return E_NOINTERFACE;
    }
    if (IsEqualGUID(iid, &kIID_IGameControllerInputSink)) {
        *out = s->dirty_sink; /* dirty *out on failure! */
        return E_NOINTERFACE;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI di_obj_addref(DirtyInspectable *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI di_obj_release(DirtyInspectable *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI di_obj_getiids(DirtyInspectable *s, ULONG *c, GUID **g) { (void)s; *c = 0; *g = NULL; return S_OK; }
static HRESULT WINAPI di_obj_getname(DirtyInspectable *s, void **n) { (void)s; *n = NULL; return S_OK; }
static HRESULT WINAPI di_obj_gettrust(DirtyInspectable *s, int *t) { (void)s; *t = 0; return S_OK; }
static void *g_di_obj_vtbl[6] = {
    (void *)di_obj_qi, (void *)di_obj_addref, (void *)di_obj_release,
    (void *)di_obj_getiids, (void *)di_obj_getname, (void *)di_obj_gettrust
};

/* Custom controller + sink for SIB-UW-5 */
typedef struct WgiCustomObj {
    void **lpVtbl;
    LONG refs;
    LONG suspended_calls;
    DWORD suspended_tid;
    LONG rel_calls;
    DWORD last_rel_tid;
    int jmp_on_addref;
    jmp_buf *jb;
} WgiCustomObj;

static HRESULT WINAPI wco_qi(WgiCustomObj *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IInspectable) ||
        IsEqualGUID(iid, &kIID_IGameController) || IsEqualGUID(iid, &kIID_IGameControllerInputSink)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI wco_addref(WgiCustomObj *s)
{
    if (s->jmp_on_addref) {
        s->jmp_on_addref = 0;
        longjmp(*s->jb, 1);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI wco_release(WgiCustomObj *s)
{
    s->last_rel_tid = GetCurrentThreadId();
    InterlockedIncrement(&s->rel_calls);
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI wco_getiids(WgiCustomObj *s, ULONG *c, GUID **g) { (void)s; *c = 0; *g = NULL; return S_OK; }
static HRESULT WINAPI wco_getname(WgiCustomObj *s, void **n) { (void)s; *n = NULL; return S_OK; }
static HRESULT WINAPI wco_gettrust(WgiCustomObj *s, int *t) { (void)s; *t = 0; return S_OK; }
static HRESULT WINAPI wco_resumed(WgiCustomObj *s, UINT64 ts) { (void)s; (void)ts; return S_OK; }
static HRESULT WINAPI wco_suspended(WgiCustomObj *s, UINT64 ts)
{
    (void)ts;
    s->suspended_tid = GetCurrentThreadId();
    InterlockedIncrement(&s->suspended_calls);
    return S_OK;
}
static void *g_wco_vtbl[8] = {
    (void *)wco_qi, (void *)wco_addref, (void *)wco_release,
    (void *)wco_getiids, (void *)wco_getname, (void *)wco_gettrust,
    (void *)wco_resumed, (void *)wco_suspended
};

typedef struct WgiFactory {
    void **lpVtbl;
    LONG refs;
    void *create_ret;
    int block_on_added;
    HANDLE added_ev;
    HANDLE never_ev;
    LONG removed_calls;
    DWORD removed_tid;
    LONG rel_calls;
    DWORD last_rel_tid;
} WgiFactory;

static HRESULT WINAPI wf_qi(WgiFactory *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IInspectable) || IsEqualGUID(iid, &kIID_ICustomGameControllerFactory)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI wf_addref(WgiFactory *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI wf_release(WgiFactory *s)
{
    s->last_rel_tid = GetCurrentThreadId();
    InterlockedIncrement(&s->rel_calls);
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI wf_getiids(WgiFactory *s, ULONG *c, GUID **g) { (void)s; *c = 0; *g = NULL; return S_OK; }
static HRESULT WINAPI wf_getname(WgiFactory *s, void **n) { (void)s; *n = NULL; return S_OK; }
static HRESULT WINAPI wf_gettrust(WgiFactory *s, int *t) { (void)s; *t = 0; return S_OK; }
static HRESULT WINAPI wf_create(WgiFactory *s, void *prov, void **out)
{
    (void)prov;
    IUnknown *u = (IUnknown *)s->create_ret;
    u->lpVtbl->AddRef(u);
    *out = u;
    return S_OK;
}
static HRESULT WINAPI wf_added(WgiFactory *s, void *gc)
{
    (void)gc;
    if (s->block_on_added) {
        s->block_on_added = 0;
        SetEvent(s->added_ev);
        WaitForSingleObject(s->never_ev, INFINITE);
    }
    return S_OK;
}
static HRESULT WINAPI wf_removed(WgiFactory *s, void *gc)
{
    (void)gc;
    s->removed_tid = GetCurrentThreadId();
    InterlockedIncrement(&s->removed_calls);
    return S_OK;
}
static void *g_wf_vtbl[9] = {
    (void *)wf_qi, (void *)wf_addref, (void *)wf_release,
    (void *)wf_getiids, (void *)wf_getname, (void *)wf_gettrust,
    (void *)wf_create, (void *)wf_added, (void *)wf_removed
};

/* Gamepad Removed event handler so we know reconcile() ran without sleeping */
typedef struct WgiEvHandler {
    void **lpVtbl;
    LONG refs;
    HANDLE ev;
} WgiEvHandler;

static HRESULT WINAPI weh_qi(WgiEvHandler *s, REFIID iid, void **out) { (void)iid; InterlockedIncrement(&s->refs); *out = s; return S_OK; }
static ULONG   WINAPI weh_addref(WgiEvHandler *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG   WINAPI weh_release(WgiEvHandler *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI weh_invoke(WgiEvHandler *s, void *sender, void *arg) { (void)sender; (void)arg; SetEvent(s->ev); return S_OK; }
static void *g_weh_vtbl[4] = { (void *)weh_qi, (void *)weh_addref, (void *)weh_release, (void *)weh_invoke };

typedef struct {
    void *fm_statics;
    WgiFactory *fac;
} WgiRegThreadCtx;

static DWORD WINAPI wgi_reg_xusb_thread(void *p)
{
    WgiRegThreadCtx *c = (WgiRegThreadCtx *)p;
    typedef HRESULT (WINAPI *reg_xusb_t)(void *, void *, int, int);
    void **vt = *(void ***)c->fm_statics;
    /* IGameControllerFactoryManagerStatics: 6=ForGip, 7=ForHardwareId, 8=ForXusbType */
    ((reg_xusb_t)vt[8])(c->fm_statics, c->fac, 1 /* XusbDeviceType_Gamepad */, 1 /* XusbDeviceSubtype_Gamepad */);
    return 0;
}

static void test_wgi_custom(void)
{
    char input_dir[MAX_PATH];
    if (!GetEnvironmentVariableA("TITANIA_INPUT_DIR", input_dir, sizeof input_dir))
        return; /* only runs when synthetic pad feeder is attached */

    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "SIB-UW-5 LoadLibrary(combase.dll)");
    if (!combase) return;

    typedef HRESULT (WINAPI *roinit_t)(int);
    typedef void    (WINAPI *rouninit_t)(void);
    typedef HRESULT (WINAPI *wcs_t)(const WCHAR *, UINT32, void **);
    typedef HRESULT (WINAPI *wds_t)(void *);
    typedef HRESULT (WINAPI *rogaf_t)(void *, REFIID, void **);
    roinit_t pRoInit = (roinit_t)GetProcAddress(combase, "RoInitialize");
    rouninit_t pRoUninit = (rouninit_t)GetProcAddress(combase, "RoUninitialize");
    wcs_t pCreateStr = (wcs_t)GetProcAddress(combase, "WindowsCreateString");
    wds_t pDeleteStr = (wds_t)GetProcAddress(combase, "WindowsDeleteString");
    rogaf_t pRoGet = (rogaf_t)GetProcAddress(combase, "RoGetActivationFactory");
    CHECK(pRoInit && pCreateStr && pDeleteStr && pRoGet, "SIB-UW-5 combase WinRT exports");
    if (!pRoInit || !pCreateStr || !pDeleteStr || !pRoGet) return;
    pRoInit(1 /* RO_INIT_MULTITHREADED */);

    void *hs_gp = NULL, *hs_fm = NULL;
    const WCHAR *s_gp = L"Windows.Gaming.Input.Gamepad";
    const WCHAR *s_fm = L"Windows.Gaming.Input.Custom.GameControllerFactoryManager";
    pCreateStr(s_gp, (UINT32)lstrlenW(s_gp), &hs_gp);
    pCreateStr(s_fm, (UINT32)lstrlenW(s_fm), &hs_fm);

    void *gp_statics = NULL, *fm_statics = NULL, *fm_statics2 = NULL;
    CHECK(pRoGet(hs_gp, &kIID_IGamepadStatics, &gp_statics) == S_OK && gp_statics, "SIB-UW-5 Gamepad statics");
    CHECK(pRoGet(hs_fm, &kIID_IGameControllerFactoryManagerStatics, &fm_statics) == S_OK && fm_statics, "SIB-UW-5 FactoryManager statics");
    CHECK(pRoGet(hs_fm, &kIID_IGameControllerFactoryManagerStatics2, &fm_statics2) == S_OK && fm_statics2, "SIB-UW-5 FactoryManager statics2");
    pDeleteStr(hs_gp);
    pDeleteStr(hs_fm);
    if (!gp_statics || !fm_statics || !fm_statics2) return;

    /* Register Gamepad.Added / Gamepad.Removed handlers and wait for synthetic Xbox 360 pad */
    HANDLE added_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE removed_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    WgiEvHandler h_add = { g_weh_vtbl, 1, added_ev };
    WgiEvHandler h_rem = { g_weh_vtbl, 1, removed_ev };
    typedef HRESULT (WINAPI *add_ev_t)(void *, void *, INT64 *);
    typedef HRESULT (WINAPI *get_list_t)(void *, void **);
    typedef HRESULT (WINAPI *vec_size_t)(void *, UINT32 *);
    typedef HRESULT (WINAPI *vec_at_t)(void *, UINT32, void **);
    void **gpvt = *(void ***)gp_statics;
    INT64 tok_add = 0, tok_rem = 0;
    /* IGamepadStatics: 6=add_GamepadAdded, 7=remove_GamepadAdded, 8=add_GamepadRemoved, 9=remove_GamepadRemoved, 10=get_Gamepads */
    ((add_ev_t)gpvt[6])(gp_statics, &h_add, &tok_add);
    ((add_ev_t)gpvt[8])(gp_statics, &h_rem, &tok_rem);

    /* Wait until synthetic pad appears (may already be present at init) */
    void *gp0 = NULL;
    for (int i = 0; i < 60 && !gp0; i++) {
        void *list = NULL;
        if (((get_list_t)gpvt[10])(gp_statics, &list) == S_OK && list) {
            UINT32 n = 0;
            void **lvt = *(void ***)list;
            /* IVectorView: 6=GetAt, 7=get_Size */
            if (((vec_size_t)lvt[7])(list, &n) == S_OK && n > 0)
                ((vec_at_t)lvt[6])(list, 0, &gp0);
            ((IUnknown *)list)->lpVtbl->Release((IUnknown *)list);
        }
        if (!gp0) WaitForSingleObject(added_ev, 50);
    }
    CHECK(gp0 != NULL, "SIB-UW-5 synthetic Xbox 360 pad present");
    if (!gp0) return;

    /* Case 5a (SIB-COM-10): RegisterCustomFactoryForHardwareId -> dirty *out on FAILED QI must NOT be Released.
     * Objects registered in WGI global custom_regs/custom_ctls are static so reconcile() never sees dead stack memory. */
    {
        static SentinelCom dirty_gc;
        static SentinelCom dirty_sink;
        static DirtyInspectable dirty_obj;
        static WgiFactory fac_hwid;
        dirty_gc = (SentinelCom){ &g_sc_vtbl, 10, 0, 0 };
        dirty_sink = (SentinelCom){ &g_sc_vtbl, 10, 0, 0 };
        dirty_obj = (DirtyInspectable){ g_di_obj_vtbl, 1, &dirty_gc, &dirty_sink };
        fac_hwid = (WgiFactory){ g_wf_vtbl, 1, &dirty_obj, 0, NULL, NULL, 0, 0, 0, 0 };

        typedef HRESULT (WINAPI *reg_hwid_t)(void *, void *, UINT16, UINT16);
        void **fmvt = *(void ***)fm_statics;
        CHECK(((reg_hwid_t)fmvt[7])(fm_statics, &fac_hwid, 0x045E, 0x028E) == S_OK, "SIB-COM-10 RegisterCustomFactoryForHardwareId");
        CHECK(dirty_gc.rel_calls == 0,
              "SIB-COM-10 dirty *out gc from E_NOINTERFACE QI must NOT be Released (rel=%ld)", (long)dirty_gc.rel_calls);
        CHECK(dirty_sink.rel_calls == 0,
              "SIB-COM-10 dirty *out sink from E_NOINTERFACE QI must NOT be Released (rel=%ld)", (long)dirty_sink.rel_calls);
    }

    /* Case 5b (SIB-UW-5): TryGetFactoryControllerFromGameController longjmp in gc::AddRef -> h_u releases cleanly without tt_nosuspend leak */
    /* First register an XUSB factory with our WgiCustomObj, and block inside OnGameControllerAdded so we can test TerminateThread too! */
    {
        DWORD main_tid = GetCurrentThreadId();
        HANDLE never_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE in_added_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        static WgiCustomObj wco;
        static WgiFactory fac_xusb;
        wco = (WgiCustomObj){ g_wco_vtbl, 1, 0, 0, 0, 0, 0, NULL };
        fac_xusb = (WgiFactory){ g_wf_vtbl, 1, &wco, 1, in_added_ev, never_ev, 0, 0, 0, 0 };

        WgiRegThreadCtx rctx = { fm_statics, &fac_xusb };
        HANDLE t = CreateThread(NULL, 0, wgi_reg_xusb_thread, &rctx, 0, NULL);
        CHECK(WaitForSingleObject(in_added_ev, 3000) == WAIT_OBJECT_0, "SIB-UW-5b entered OnGameControllerAdded");

        /* Test TryGetFactoryControllerFromGameController longjmp while custom controller is live */
        {
            jmp_buf jb;
            wco.jb = &jb;
            wco.jmp_on_addref = 1;
            void *got = NULL;
            typedef HRESULT (WINAPI *try_get_t)(void *, void *, void *, void **);
            void **fm2vt = *(void ***)fm_statics2;
            /* IGameControllerFactoryManagerStatics2: 6=TryGetFactoryControllerFromGameController */
            if (setjmp(jb) == 0)
                ((try_get_t)fm2vt[6])(fm_statics2, &fac_xusb, gp0, &got);
            CHECK(wco.jmp_on_addref == 0, "SIB-UW-5b TryGetFactoryController jumped from gc::AddRef");
        }

        /* Now signal the synthetic pad helper to unplug event10 and wait for Gamepad.Removed (meaning reconcile() set pending_remove = true) */
        char unplug_path[MAX_PATH];
        snprintf(unplug_path, sizeof unplug_path, "Z:%s/unplug", input_dir);
        HANDLE uf = CreateFileA(unplug_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (uf != INVALID_HANDLE_VALUE) CloseHandle(uf);
        CHECK(WaitForSingleObject(removed_ev, 3000) == WAIT_OBJECT_0, "SIB-UW-5b pad unplugged (pending_remove set)");

        LONG susp_before = wco.suspended_calls;
        LONG rem_before = fac_xusb.removed_calls;
        LONG wco_rel_before = wco.rel_calls;
        LONG fac_rel_before = fac_xusb.rel_calls;
        CHECK(TerminateThread(t, 0) != 0, "SIB-UW-5b TerminateThread");
        WaitForSingleObject(t, 3000);
        CloseHandle(t);

        CHECK(wco.suspended_calls == susp_before && wco.suspended_tid != main_tid,
              "SIB-UW-5b OnInputSuspended must NOT run on main during TerminateThread (calls %ld->%ld)",
              (long)susp_before, (long)wco.suspended_calls);
        CHECK(fac_xusb.removed_calls == rem_before && fac_xusb.removed_tid != main_tid,
              "SIB-UW-5b OnGameControllerRemoved must NOT run on main during TerminateThread (calls %ld->%ld)",
              (long)rem_before, (long)fac_xusb.removed_calls);
        CHECK(wco.rel_calls == wco_rel_before && fac_xusb.rel_calls == fac_rel_before,
              "SIB-UW-5b guest COM Release must NOT run on main during TerminateThread (wco %ld->%ld fac %ld->%ld)",
              (long)wco_rel_before, (long)wco.rel_calls, (long)fac_rel_before, (long)fac_xusb.rel_calls);

        CloseHandle(in_added_ev);
        CloseHandle(never_ev);
    }

    typedef HRESULT (WINAPI *rem_ev_t)(void *, INT64);
    ((rem_ev_t)gpvt[7])(gp_statics, tok_add);
    ((rem_ev_t)gpvt[9])(gp_statics, tok_rem);
    ((IUnknown *)gp0)->lpVtbl->Release((IUnknown *)gp0);
    ((IUnknown *)fm_statics2)->lpVtbl->Release((IUnknown *)fm_statics2);
    ((IUnknown *)fm_statics)->lpVtbl->Release((IUnknown *)fm_statics);
    ((IUnknown *)gp_statics)->lpVtbl->Release((IUnknown *)gp_statics);
    CloseHandle(added_ev);
    CloseHandle(removed_ev);
    if (pRoUninit) pRoUninit();
}

int main(void)
{
    test_video_device_handles();
    test_wmvcore_sink();
    test_mfdxgi_buffer();
    test_rtworkq_unwind();
    test_dinput_unwind();
    test_wgi_custom();

    if (g_fails) {
        printf("TEST_SIB_UNWIND_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_UNWIND_1440 OK\n");
    return 0;
}
