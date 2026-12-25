/*
 * Hunt-12 Wave 5A gaming/hot-path regression test:
 *   - H12T-3  (src/video_device_handles.cpp): VideoDeviceHandles COM slot probes, AppCall,
 *             and UnwindUndo rollback for H_LOCKED/locks_/saved_state/DevBox pin
 *   - H12T-4  (src/wgi.cpp): GameControllerFactoryManager COM probing, AppCall, and
 *             UnwindUndo for custom_creating/prov/cc/matched on SEH unwind
 *   - H12T-5  (src/dstorage.cpp): IDStorageFactory::OpenFile O_NONBLOCK + EINTR + S_ISFIFO rejection
 *   - H12T-8  (src/share.cpp): entry_lock/entry_unlock single tt_nosuspend level (SUSP-FUTEX-1 & suspend)
 *   - H12T-19 (src/d3d10.cpp): D3D10CreateStateBlock/CreateDevice/EffectImpl/SetResourceArray/GetResourceArray
 *             COM slot probing and AppCall
 *   - H12T-20 (src/etw.cpp): TraceEvent fast path (0 sessions / invalid handle), EventLog-System
 *             session 0x10001, StartTrace/ControlTrace lifecycle, and x64 XMM6-15 preservation
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <evntrace.h>
#include <d3d10effect.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "wave_1012_fx_blobs.h"

static volatile LONG g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (err=%lu)\n", GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#define TEST_SEH_CODE 0xE014405Au

/* ---- Dual-arch SEH helper (runs real RtlUnwindEx/RtlUnwind) ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static void *g_noaccess = NULL;

/* =========================================================================
 * 1. H12T-5: DirectStorage IDStorageFactory::OpenFile FIFO no-hang
 * ========================================================================= */
DEFINE_GUID(IID_IDStorageFactory_, 0x6924ea0c, 0xc3cd, 0x4826, 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1);
DEFINE_GUID(IID_IDStorageFile_,    0x5de95e7b, 0x955a, 0x4868, 0xa7, 0x3c, 0x24, 0x3b, 0x29, 0xf4, 0xb8, 0xda);

typedef struct IDStorageFactory_Mini IDStorageFactory_Mini;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDStorageFactory_Mini *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDStorageFactory_Mini *);
    ULONG   (WINAPI *Release)(IDStorageFactory_Mini *);
    HRESULT (WINAPI *CreateQueue)(IDStorageFactory_Mini *, const void *, REFIID, void **);
    HRESULT (WINAPI *OpenFile)(IDStorageFactory_Mini *, const WCHAR *, REFIID, void **);
} IDStorageFactory_MiniVtbl;
struct IDStorageFactory_Mini { const IDStorageFactory_MiniVtbl *lpVtbl; };

typedef struct {
    IDStorageFactory_Mini *fac;
    WCHAR path[MAX_PATH];
    HRESULT hr;
    IUnknown *file;
} DsOpenCtx;

static DWORD WINAPI ds_open_thread(LPVOID arg)
{
    DsOpenCtx *c = (DsOpenCtx *)arg;
    c->file = (IUnknown *)(uintptr_t)0x1234;
    c->hr = c->fac->lpVtbl->OpenFile(c->fac, c->path, &IID_IDStorageFile_, (void **)&c->file);
    return 0;
}

static void test_h12t5_dstorage(const char *fifo_arg)
{
    HMODULE mod = LoadLibraryA("dstorage.dll");
    CHECK(mod != NULL, "H12T-5: LoadLibrary(dstorage.dll)");
    if (!mod) return;
    typedef HRESULT (WINAPI *get_fac_t)(REFIID, void **);
    get_fac_t pGetFactory = (get_fac_t)(void *)GetProcAddress(mod, "DStorageGetFactory");
    CHECK(pGetFactory != NULL, "H12T-5: DStorageGetFactory");
    if (!pGetFactory) return;

    IDStorageFactory_Mini *fac = NULL;
    HRESULT hr = pGetFactory(&IID_IDStorageFactory_, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "H12T-5: DStorageGetFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    /* Regular file succeeds, directory returns ERROR_ACCESS_DENIED, missing returns ERROR_FILE_NOT_FOUND */
    WCHAR tmpdir[MAX_PATH], regpath[MAX_PATH], miss[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(regpath, MAX_PATH, L"%lsh12t5_reg_%lu.bin", tmpdir, GetCurrentProcessId());
    swprintf(miss, MAX_PATH, L"%lsh12t5_missing_%lu.bin", tmpdir, GetCurrentProcessId());
    HANDLE hf = CreateFileW(regpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "H12T-5: create regular file");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(hf, "hello", 5, &w, NULL);
        CloseHandle(hf);
    }
    IUnknown *f = NULL;
    hr = fac->lpVtbl->OpenFile(fac, regpath, &IID_IDStorageFile_, (void **)&f);
    CHECK(SUCCEEDED(hr) && f != NULL, "H12T-5: OpenFile regular hr=0x%08lx", (unsigned long)hr);
    if (f) f->lpVtbl->Release(f);
    DeleteFileW(regpath);

    f = NULL;
    hr = fac->lpVtbl->OpenFile(fac, tmpdir, &IID_IDStorageFile_, (void **)&f);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED) && f == NULL,
          "H12T-5: OpenFile dir hr=0x%08lx", (unsigned long)hr);

    f = NULL;
    hr = fac->lpVtbl->OpenFile(fac, miss, &IID_IDStorageFile_, (void **)&f);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && f == NULL,
          "H12T-5: OpenFile missing hr=0x%08lx", (unsigned long)hr);

    /* FIFO must NOT hang and must return a failure HRESULT */
    if (fifo_arg && fifo_arg[0]) {
        DsOpenCtx ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.fac = fac;
        MultiByteToWideChar(CP_UTF8, 0, fifo_arg, -1, ctx.path, MAX_PATH);
        HANDLE th = CreateThread(NULL, 0, ds_open_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "H12T-5: CreateThread");
        if (th) {
            DWORD wr = WaitForSingleObject(th, 1500);
            CHECK(wr == WAIT_OBJECT_0, "H12T-5: OpenFile(FIFO) hung > 1500ms (wr=%lu)", (unsigned long)wr);
            if (wr != WAIT_OBJECT_0) {
                TerminateThread(th, 1);
                WaitForSingleObject(th, 500);
            } else {
                CHECK(ctx.hr == E_INVALIDARG && ctx.file == NULL,
                      "H12T-5: OpenFile(FIFO) expected E_INVALIDARG got hr=0x%08lx file=%p",
                      (unsigned long)ctx.hr, (void *)ctx.file);
            }
            CloseHandle(th);
        }
    }
    fac->lpVtbl->Release(fac);
}

/* =========================================================================
 * 2. H12T-3: VideoDeviceHandles (IMFDXGIDeviceManager + IDirect3DDeviceManager9)
 * ========================================================================= */
DEFINE_GUID(IID_ID3D11Device_,     0xdb6f6ddb, 0xac77, 0x4e88, 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40);
DEFINE_GUID(IID_IDirect3DDevice9_, 0xd0223b96, 0xbf7a, 0x43fd, 0x92, 0xbd, 0xa4, 0x3b, 0x0d, 0x82, 0xb9, 0xeb);
DEFINE_GUID(IID_ThrowQI_,          0x12345678, 0x9abc, 0x4def, 0x80, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77);

#define E_VIDEO_DEVICE_LOCKED_ ((HRESULT)0x80041002L)

typedef struct IMFDXGIDeviceManager_Mini IMFDXGIDeviceManager_Mini;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFDXGIDeviceManager_Mini *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFDXGIDeviceManager_Mini *);
    ULONG   (WINAPI *Release)(IMFDXGIDeviceManager_Mini *);
    HRESULT (WINAPI *CloseDeviceHandle)(IMFDXGIDeviceManager_Mini *, HANDLE);
    HRESULT (WINAPI *GetVideoService)(IMFDXGIDeviceManager_Mini *, HANDLE, REFIID, void **);
    HRESULT (WINAPI *LockDevice)(IMFDXGIDeviceManager_Mini *, HANDLE, REFIID, void **, BOOL);
    HRESULT (WINAPI *OpenDeviceHandle)(IMFDXGIDeviceManager_Mini *, HANDLE *);
    HRESULT (WINAPI *ResetDevice)(IMFDXGIDeviceManager_Mini *, IUnknown *, UINT);
    HRESULT (WINAPI *TestDevice)(IMFDXGIDeviceManager_Mini *, HANDLE);
    HRESULT (WINAPI *UnlockDevice)(IMFDXGIDeviceManager_Mini *, HANDLE, BOOL);
} IMFDXGIDeviceManager_MiniVtbl;
struct IMFDXGIDeviceManager_Mini { const IMFDXGIDeviceManager_MiniVtbl *lpVtbl; };

typedef struct ID3DDevMgr9_Mini ID3DDevMgr9_Mini;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ID3DDevMgr9_Mini *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ID3DDevMgr9_Mini *);
    ULONG   (WINAPI *Release)(ID3DDevMgr9_Mini *);
    HRESULT (WINAPI *ResetDevice)(ID3DDevMgr9_Mini *, IUnknown *, UINT);
    HRESULT (WINAPI *OpenDeviceHandle)(ID3DDevMgr9_Mini *, HANDLE *);
    HRESULT (WINAPI *CloseDeviceHandle)(ID3DDevMgr9_Mini *, HANDLE);
    HRESULT (WINAPI *TestDevice)(ID3DDevMgr9_Mini *, HANDLE);
    HRESULT (WINAPI *LockDevice)(ID3DDevMgr9_Mini *, HANDLE, void **, BOOL);
    HRESULT (WINAPI *UnlockDevice)(ID3DDevMgr9_Mini *, HANDLE, BOOL);
    HRESULT (WINAPI *GetVideoService)(ID3DDevMgr9_Mini *, HANDLE, REFIID, void **);
} ID3DDevMgr9_MiniVtbl;
struct ID3DDevMgr9_Mini { const ID3DDevMgr9_MiniVtbl *lpVtbl; };

typedef struct {
    void *vtbl;
    volatile LONG refs;
    volatile LONG apply_calls;
} MockStateBlock9;

static HRESULT WINAPI sb9_qi(IUnknown *t, REFIID iid, void **out) { (void)t; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI sb9_addref(IUnknown *t) { return (ULONG)InterlockedIncrement(&((MockStateBlock9 *)t)->refs); }
static ULONG WINAPI sb9_release(IUnknown *t) { return (ULONG)InterlockedDecrement(&((MockStateBlock9 *)t)->refs); }
static HRESULT WINAPI sb9_stub(IUnknown *t) { (void)t; return S_OK; }
static HRESULT WINAPI sb9_apply(IUnknown *t) { InterlockedIncrement(&((MockStateBlock9 *)t)->apply_calls); return S_OK; }
static void *g_sb9_vtbl[6] = { (void *)sb9_qi, (void *)sb9_addref, (void *)sb9_release, (void *)sb9_stub, (void *)sb9_stub, (void *)sb9_apply };

typedef struct {
    void *vtbl;
    volatile LONG refs;
    int throw_qi_always;
    int throw_addref;
    MockStateBlock9 *sb;
} MockVideoDev;

static HRESULT WINAPI vdev_qi(IUnknown *t, REFIID iid, void **out)
{
    MockVideoDev *d = (MockVideoDev *)t;
    if (IsEqualGUID(iid, &IID_ThrowQI_) || d->throw_qi_always)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_ID3D11Device_) || IsEqualGUID(iid, &IID_IDirect3DDevice9_)) {
        InterlockedIncrement(&d->refs);
        *out = d;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI vdev_addref(IUnknown *t)
{
    MockVideoDev *d = (MockVideoDev *)t;
    if (d->throw_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&d->refs);
}
static ULONG WINAPI vdev_release(IUnknown *t)
{
    MockVideoDev *d = (MockVideoDev *)t;
    return (ULONG)InterlockedDecrement(&d->refs);
}
static HRESULT WINAPI vdev_create_sb(IUnknown *t, UINT type, void **out)
{
    (void)type;
    MockVideoDev *d = (MockVideoDev *)t;
    if (!d->sb) return E_FAIL;
    InterlockedIncrement(&d->sb->refs);
    *out = d->sb;
    return S_OK;
}
static void *g_vdev_vtbl[64];

typedef struct {
    IMFDXGIDeviceManager_Mini *mgr;
    HANDLE h;
    const GUID *iid;
    HRESULT hr;
    void *out;
} MfLockCall;

static void mf_lock_call(void *p)
{
    MfLockCall *c = (MfLockCall *)p;
    c->hr = c->mgr->lpVtbl->LockDevice(c->mgr, c->h, c->iid, &c->out, FALSE);
}
static void mf_getsvc_call(void *p)
{
    MfLockCall *c = (MfLockCall *)p;
    c->hr = c->mgr->lpVtbl->GetVideoService(c->mgr, c->h, c->iid, &c->out);
}
static DWORD WINAPI mf_other_thread_lock(LPVOID p)
{
    MfLockCall *c = (MfLockCall *)p;
    c->hr = c->mgr->lpVtbl->LockDevice(c->mgr, c->h, &IID_ID3D11Device_, &c->out, FALSE);
    if (SUCCEEDED(c->hr)) {
        if (c->out) ((IUnknown *)c->out)->lpVtbl->Release((IUnknown *)c->out);
        c->mgr->lpVtbl->UnlockDevice(c->mgr, c->h, FALSE);
    }
    return 0;
}

typedef struct {
    ID3DDevMgr9_Mini *mgr;
    HANDLE h;
    HRESULT hr;
    void *out;
} D3d9LockCall;

static void d3d9_lock_call(void *p)
{
    D3d9LockCall *c = (D3d9LockCall *)p;
    c->hr = c->mgr->lpVtbl->LockDevice(c->mgr, c->h, &c->out, FALSE);
}

typedef struct {
    IMFDXGIDeviceManager_Mini *mgr;
    HANDLE h;
    HANDLE started;
} MfBlockWaitCtx;

static DWORD WINAPI mf_blocking_waiter(LPVOID p)
{
    MfBlockWaitCtx *c = (MfBlockWaitCtx *)p;
    void *out = NULL;
    SetEvent(c->started);
    c->mgr->lpVtbl->LockDevice(c->mgr, c->h, &IID_ID3D11Device_, &out, TRUE);
    if (out) ((IUnknown *)out)->lpVtbl->Release((IUnknown *)out);
    c->mgr->lpVtbl->UnlockDevice(c->mgr, c->h, FALSE);
    return 0;
}

static void test_h12t3_video_device_handles(void)
{
    g_vdev_vtbl[0] = (void *)vdev_qi;
    g_vdev_vtbl[1] = (void *)vdev_addref;
    g_vdev_vtbl[2] = (void *)vdev_release;
    g_vdev_vtbl[59] = (void *)vdev_create_sb;

    /* Part A: IMFDXGIDeviceManager */
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    CHECK(mfp != NULL, "H12T-3: LoadLibrary(mfplat.dll)");
    if (mfp) {
        typedef HRESULT (WINAPI *create_dxgi_mgr_t)(UINT *, IMFDXGIDeviceManager_Mini **);
        create_dxgi_mgr_t pCreate = (create_dxgi_mgr_t)(void *)GetProcAddress(mfp, "MFCreateDXGIDeviceManager");
        CHECK(pCreate != NULL, "H12T-3: MFCreateDXGIDeviceManager");
        UINT token = 0;
        IMFDXGIDeviceManager_Mini *mgr = NULL;
        if (pCreate && SUCCEEDED(pCreate(&token, &mgr)) && mgr) {
            MockVideoDev dev = { g_vdev_vtbl, 1, 0, 0, NULL };
            CHECK(mgr->lpVtbl->ResetDevice(mgr, (IUnknown *)&dev, token) == S_OK, "H12T-3: MF ResetDevice");
            HANDLE h = NULL;
            CHECK(mgr->lpVtbl->OpenDeviceHandle(mgr, &h) == S_OK && h != NULL, "H12T-3: MF OpenDeviceHandle");

            /* 1. SEH unwind during LockDevice QueryInterface must roll back H_LOCKED + DevBox pin */
            MfLockCall lc = { mgr, h, &IID_ThrowQI_, S_OK, NULL };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(mf_lock_call, &lc, &sn);
            CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H12T-3: MF LockDevice unwind caught=%d code=0x%lx", caught, (unsigned long)sn.code);

            /* Second thread must NOT see E_VIDEO_DEVICE_LOCKED */
            MfLockCall tc = { mgr, h, &IID_ID3D11Device_, E_FAIL, NULL };
            HANDLE th = CreateThread(NULL, 0, mf_other_thread_lock, &tc, 0, NULL);
            CHECK(th != NULL, "H12T-3: MF worker thread");
            if (th) {
                CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "H12T-3: MF worker wait");
                CloseHandle(th);
            }
            CHECK(tc.hr == S_OK, "H12T-3: MF other-thread LockDevice after unwind hr=0x%08lx (stuck H_LOCKED?)", (unsigned long)tc.hr);

            /* 2. SEH unwind during GetVideoService -> device() AddRef must not leak DevBox pin */
            dev.throw_addref = 1;
            MfLockCall gc = { mgr, h, &IID_ID3D11Device_, S_OK, NULL };
            struct seh_node sn2 = { 0, 0 };
            caught = seh_call(mf_getsvc_call, &gc, &sn2);
            dev.throw_addref = 0;
            CHECK(caught == 1 && sn2.code == TEST_SEH_CODE, "H12T-3: MF GetVideoService AddRef unwind caught=%d", caught);

            /* 3. Corrupt device vtable after ResetDevice must fail gracefully without crashing */
            dev.vtbl = g_noaccess;
            void *bad_out = NULL;
            HRESULT hr = mgr->lpVtbl->LockDevice(mgr, h, &IID_ID3D11Device_, &bad_out, FALSE);
            CHECK(FAILED(hr), "H12T-3: MF LockDevice bad vtable expected failure got 0x%08lx", (unsigned long)hr);
            hr = mgr->lpVtbl->GetVideoService(mgr, h, &IID_ID3D11Device_, &bad_out);
            CHECK(FAILED(hr), "H12T-3: MF GetVideoService bad vtable expected failure got 0x%08lx", (unsigned long)hr);
            dev.vtbl = g_vdev_vtbl;

            /* 3b. TerminateThread on waiter blocked in LockDevice(block=TRUE) must not crash (rollback(nullptr)) */
            void *held_dev = NULL;
            CHECK(mgr->lpVtbl->LockDevice(mgr, h, &IID_ID3D11Device_, &held_dev, FALSE) == S_OK && held_dev == &dev,
                  "H12T-3: MF lock before blocked waiter");
            HANDLE ev_started = CreateEventW(NULL, TRUE, FALSE, NULL);
            MfBlockWaitCtx bw = { mgr, h, ev_started };
            HANDLE wt = CreateThread(NULL, 0, mf_blocking_waiter, &bw, 0, NULL);
            CHECK(ev_started && wt, "H12T-3: create blocked waiter");
            if (ev_started && wt) {
                CHECK(WaitForSingleObject(ev_started, 1000) == WAIT_OBJECT_0, "H12T-3: waiter started");
                Sleep(20);
                CHECK(TerminateThread(wt, 1) != 0, "H12T-3: TerminateThread blocked waiter");
                CHECK(WaitForSingleObject(wt, 1500) == WAIT_OBJECT_0, "H12T-3: waiter terminated");
                CloseHandle(wt);
            }
            if (ev_started) CloseHandle(ev_started);
            if (held_dev) ((IUnknown *)held_dev)->lpVtbl->Release((IUnknown *)held_dev);
            CHECK(mgr->lpVtbl->UnlockDevice(mgr, h, FALSE) == S_OK, "H12T-3: unlock after waiter terminated");
            /* Verify another thread can still lock & unlock cleanly */
            MfLockCall tc2 = { mgr, h, &IID_ID3D11Device_, E_FAIL, NULL };
            HANDLE th2 = CreateThread(NULL, 0, mf_other_thread_lock, &tc2, 0, NULL);
            if (th2) { WaitForSingleObject(th2, 2000); CloseHandle(th2); }
            CHECK(tc2.hr == S_OK, "H12T-3: relock after TerminateThread waiter hr=0x%08lx", (unsigned long)tc2.hr);

            /* 4. After closing handle and releasing manager, dev.refs must return to 1 (our local ref) */
            CHECK(mgr->lpVtbl->CloseDeviceHandle(mgr, h) == S_OK, "H12T-3: MF CloseDeviceHandle");
            mgr->lpVtbl->Release(mgr);
            CHECK(dev.refs == 1, "H12T-3: MF DevBox leaked! dev.refs=%ld (expected 1)", (long)dev.refs);
        }
    }

    /* Part B: IDirect3DDeviceManager9 (per_handle_ lock + saved_state rollback) */
    HMODULE dxv = LoadLibraryA("dxva2.dll");
    CHECK(dxv != NULL, "H12T-3: LoadLibrary(dxva2.dll)");
    if (dxv) {
        typedef HRESULT (WINAPI *create_d3d9_mgr_t)(UINT *, ID3DDevMgr9_Mini **);
        create_d3d9_mgr_t pCreate = (create_d3d9_mgr_t)(void *)GetProcAddress(dxv, "DXVA2CreateDirect3DDeviceManager9");
        CHECK(pCreate != NULL, "H12T-3: DXVA2CreateDirect3DDeviceManager9");
        UINT token = 0;
        ID3DDevMgr9_Mini *mgr = NULL;
        if (pCreate && SUCCEEDED(pCreate(&token, &mgr)) && mgr) {
            MockStateBlock9 sb = { g_sb9_vtbl, 1, 0 };
            MockVideoDev dev = { g_vdev_vtbl, 1, 0, 0, &sb };
            CHECK(mgr->lpVtbl->ResetDevice(mgr, (IUnknown *)&dev, token) == S_OK, "H12T-3: DXVA2 ResetDevice");
            HANDLE h = NULL;
            CHECK(mgr->lpVtbl->OpenDeviceHandle(mgr, &h) == S_OK && h != NULL, "H12T-3: DXVA2 OpenDeviceHandle");

            /* Lock + Unlock(save_state=TRUE) so slot holds saved_state */
            void *out = NULL;
            CHECK(mgr->lpVtbl->LockDevice(mgr, h, &out, FALSE) == S_OK && out == &dev, "H12T-3: DXVA2 initial LockDevice");
            if (out) ((IUnknown *)out)->lpVtbl->Release((IUnknown *)out);
            CHECK(mgr->lpVtbl->UnlockDevice(mgr, h, TRUE) == S_OK, "H12T-3: DXVA2 UnlockDevice(save_state=TRUE)");
            CHECK(sb.refs == 2, "H12T-3: DXVA2 saved state refs=%ld (expected 2)", (long)sb.refs);

            /* Next LockDevice throws in QueryInterface -> must roll back H_LOCKED AND restore saved_state! */
            dev.throw_qi_always = 1;
            D3d9LockCall dlc = { mgr, h, S_OK, NULL };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(d3d9_lock_call, &dlc, &sn);
            dev.throw_qi_always = 0;
            CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H12T-3: DXVA2 LockDevice unwind caught=%d", caught);

            /* Same-thread LockDevice must succeed (not E_VIDEO_DEVICE_LOCKED) AND apply+release restored saved_state! */
            out = NULL;
            HRESULT hr = mgr->lpVtbl->LockDevice(mgr, h, &out, FALSE);
            CHECK(hr == S_OK && out == &dev, "H12T-3: DXVA2 LockDevice after unwind hr=0x%08lx", (unsigned long)hr);
            if (out) ((IUnknown *)out)->lpVtbl->Release((IUnknown *)out);
            CHECK(sb.apply_calls == 1, "H12T-3: DXVA2 restored saved_state apply_calls=%ld (expected 1)", (long)sb.apply_calls);
            CHECK(sb.refs == 1, "H12T-3: DXVA2 saved_state leaked! sb.refs=%ld (expected 1)", (long)sb.refs);

            CHECK(mgr->lpVtbl->UnlockDevice(mgr, h, FALSE) == S_OK, "H12T-3: DXVA2 final unlock");
            CHECK(mgr->lpVtbl->CloseDeviceHandle(mgr, h) == S_OK, "H12T-3: DXVA2 CloseDeviceHandle");
            mgr->lpVtbl->Release(mgr);
            CHECK(dev.refs == 1, "H12T-3: DXVA2 DevBox leaked! dev.refs=%ld (expected 1)", (long)dev.refs);
        }
    }
}

/* =========================================================================
 * 3. H12T-4: WGI GameControllerFactoryManager COM probe + SEH unwind
 * ========================================================================= */
DEFINE_GUID(IID_IGameControllerFactoryManagerStatics_,  0x36CB66E3, 0xD0A1, 0x4986, 0xA2, 0x4C, 0x40, 0xB1, 0x37, 0xDE, 0xBA, 0x9E);
DEFINE_GUID(IID_IGameControllerFactoryManagerStatics2_, 0xEACE5644, 0x19DF, 0x4115, 0xB3, 0x2A, 0x27, 0x93, 0xE2, 0xAE, 0xA3, 0xBB);
DEFINE_GUID(IID_IRawGameControllerStatics_,             0xEB8D0792, 0xE95A, 0x4B19, 0xAF, 0xC7, 0x0A, 0x59, 0xF8, 0xBF, 0x75, 0x9E);
DEFINE_GUID(IID_IGameController_,                       0x1BAF6522, 0x5F64, 0x42C5, 0x82, 0x67, 0xB9, 0xFE, 0x22, 0x15, 0xBF, 0xBD);

typedef void *HSTRING_;
typedef struct IInspectable_Mini IInspectable_Mini;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IInspectable_Mini *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IInspectable_Mini *);
    ULONG   (WINAPI *Release)(IInspectable_Mini *);
    HRESULT (WINAPI *GetIids)(IInspectable_Mini *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IInspectable_Mini *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IInspectable_Mini *, int *);
} IInspectable_MiniVtbl;
struct IInspectable_Mini { const IInspectable_MiniVtbl *lpVtbl; };

typedef struct IVectorView_Mini IVectorView_Mini;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IVectorView_Mini *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IVectorView_Mini *);
    ULONG   (WINAPI *Release)(IVectorView_Mini *);
    HRESULT (WINAPI *GetIids)(IVectorView_Mini *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IVectorView_Mini *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IVectorView_Mini *, int *);
    HRESULT (WINAPI *GetAt)(IVectorView_Mini *, UINT32, IInspectable_Mini **);
    HRESULT (WINAPI *get_Size)(IVectorView_Mini *, UINT32 *);
} IVectorView_MiniVtbl;
struct IVectorView_Mini { const IVectorView_MiniVtbl *lpVtbl; };

typedef struct IRawStatics_Mini IRawStatics_Mini;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRawStatics_Mini *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRawStatics_Mini *);
    ULONG   (WINAPI *Release)(IRawStatics_Mini *);
    HRESULT (WINAPI *GetIids)(IRawStatics_Mini *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IRawStatics_Mini *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IRawStatics_Mini *, int *);
    HRESULT (WINAPI *add_Added)(IRawStatics_Mini *, void *, int64_t *);
    HRESULT (WINAPI *remove_Added)(IRawStatics_Mini *, int64_t);
    HRESULT (WINAPI *add_Removed)(IRawStatics_Mini *, void *, int64_t *);
    HRESULT (WINAPI *remove_Removed)(IRawStatics_Mini *, int64_t);
    HRESULT (WINAPI *get_List)(IRawStatics_Mini *, IVectorView_Mini **);
} IRawStatics_MiniVtbl;
struct IRawStatics_Mini { const IRawStatics_MiniVtbl *lpVtbl; };

typedef struct IFacMgr_Mini IFacMgr_Mini;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IFacMgr_Mini *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IFacMgr_Mini *);
    ULONG   (WINAPI *Release)(IFacMgr_Mini *);
    HRESULT (WINAPI *GetIids)(IFacMgr_Mini *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IFacMgr_Mini *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IFacMgr_Mini *, int *);
    HRESULT (WINAPI *RegisterGip)(IFacMgr_Mini *, void *, GUID);
    HRESULT (WINAPI *RegisterHwid)(IFacMgr_Mini *, void *, UINT16, UINT16);
    HRESULT (WINAPI *RegisterXusb)(IFacMgr_Mini *, void *, INT32, INT32);
} IFacMgr_MiniVtbl;
struct IFacMgr_Mini { const IFacMgr_MiniVtbl *lpVtbl; };

typedef struct IFacMgr2_Mini IFacMgr2_Mini;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IFacMgr2_Mini *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IFacMgr2_Mini *);
    ULONG   (WINAPI *Release)(IFacMgr2_Mini *);
    HRESULT (WINAPI *GetIids)(IFacMgr2_Mini *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IFacMgr2_Mini *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IFacMgr2_Mini *, int *);
    HRESULT (WINAPI *TryGetFactoryController)(IFacMgr2_Mini *, void *, void *, void **);
} IFacMgr2_MiniVtbl;
struct IFacMgr2_Mini { const IFacMgr2_MiniVtbl *lpVtbl; };

typedef struct {
    void *vtbl;
    volatile LONG refs;
    int no_gc_iface;
    int throw_addref;
} MockWgiGc;

static HRESULT WINAPI wgi_gc_qi(IUnknown *t, REFIID iid, void **out)
{
    MockWgiGc *g = (MockWgiGc *)t;
    if (IsEqualGUID(iid, &IID_IUnknown) || (!g->no_gc_iface && IsEqualGUID(iid, &IID_IGameController_))) {
        InterlockedIncrement(&g->refs);
        *out = t;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI wgi_gc_ar(IUnknown *t)
{
    MockWgiGc *g = (MockWgiGc *)t;
    if (g->throw_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&g->refs);
}
static ULONG WINAPI wgi_gc_rel(IUnknown *t) { return (ULONG)InterlockedDecrement(&((MockWgiGc *)t)->refs); }
static HRESULT WINAPI wgi_noop(IUnknown *t) { (void)t; return E_NOTIMPL; }
static void *g_wgi_gc_vtbl[16] = {
    (void *)wgi_gc_qi, (void *)wgi_gc_ar, (void *)wgi_gc_rel,
    (void *)wgi_noop, (void *)wgi_noop, (void *)wgi_noop
};

typedef struct {
    void *vtbl;
    volatile LONG refs;
    volatile LONG create_calls;
    volatile LONG added_calls;
    int throw_on_create;
    int throw_on_added;
    int throw_on_qi;
    MockWgiGc *gc;
} MockCustomFac;

static HRESULT WINAPI cfac_qi(IUnknown *t, REFIID iid, void **out)
{
    MockCustomFac *f = (MockCustomFac *)t;
    if (f->throw_on_qi) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (IsEqualGUID(iid, &IID_IUnknown)) {
        InterlockedIncrement(&f->refs);
        *out = t;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cfac_ar(IUnknown *t) { return (ULONG)InterlockedIncrement(&((MockCustomFac *)t)->refs); }
static ULONG WINAPI cfac_rel(IUnknown *t) { return (ULONG)InterlockedDecrement(&((MockCustomFac *)t)->refs); }
static HRESULT WINAPI cfac_create(IUnknown *t, IUnknown *prov, IUnknown **out)
{
    (void)prov;
    MockCustomFac *f = (MockCustomFac *)t;
    InterlockedIncrement(&f->create_calls);
    if (f->throw_on_create) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    InterlockedIncrement(&f->gc->refs);
    *out = (IUnknown *)f->gc;
    return S_OK;
}
static HRESULT WINAPI cfac_added(IUnknown *t, IUnknown *gc)
{
    (void)gc;
    MockCustomFac *f = (MockCustomFac *)t;
    InterlockedIncrement(&f->added_calls);
    if (f->throw_on_added) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI cfac_removed(IUnknown *t, IUnknown *gc) { (void)t; (void)gc; return S_OK; }
static void *g_cfac_vtbl[9] = {
    (void *)cfac_qi, (void *)cfac_ar, (void *)cfac_rel,
    (void *)wgi_noop, (void *)wgi_noop, (void *)wgi_noop,
    (void *)cfac_create, (void *)cfac_added, (void *)cfac_removed
};

typedef struct {
    IFacMgr_Mini *fm;
    void *fac;
    int is_xusb;
    HRESULT hr;
} WgiRegCall;

static void wgi_reg_call(void *p)
{
    WgiRegCall *c = (WgiRegCall *)p;
    if (c->is_xusb) c->hr = c->fm->lpVtbl->RegisterXusb(c->fm, c->fac, 1 /* Gamepad */, 1 /* Gamepad */);
    else c->hr = c->fm->lpVtbl->RegisterHwid(c->fm, c->fac, 0x045E, 0x028E);
}

typedef struct {
    IFacMgr2_Mini *fm2;
    void *fac;
    void *gc;
    void *out;
    HRESULT hr;
} WgiTryGetCall;

static void wgi_try_get_call(void *p)
{
    WgiTryGetCall *c = (WgiTryGetCall *)p;
    c->hr = c->fm2->lpVtbl->TryGetFactoryController(c->fm2, c->fac, c->gc, &c->out);
}

static void test_h12t4_wgi(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "H12T-4: LoadLibrary(combase.dll)");
    if (!cb) return;
    typedef HRESULT (WINAPI *wcs_t)(const WCHAR *, UINT32, HSTRING_ *);
    typedef HRESULT (WINAPI *wds_t)(HSTRING_);
    typedef HRESULT (WINAPI *rgaf_t)(HSTRING_, REFIID, void **);
    wcs_t pWcs = (wcs_t)(void *)GetProcAddress(cb, "WindowsCreateString");
    wds_t pWds = (wds_t)(void *)GetProcAddress(cb, "WindowsDeleteString");
    rgaf_t pRgaf = (rgaf_t)(void *)GetProcAddress(cb, "RoGetActivationFactory");
    CHECK(pWcs && pWds && pRgaf, "H12T-4: WinRT exports");
    if (!pWcs || !pWds || !pRgaf) return;

    const WCHAR *cls_fm = L"Windows.Gaming.Input.Custom.GameControllerFactoryManager";
    const WCHAR *cls_raw = L"Windows.Gaming.Input.RawGameController";
    HSTRING_ hs_fm = NULL, hs_raw = NULL;
    pWcs(cls_fm, (UINT32)wcslen(cls_fm), &hs_fm);
    pWcs(cls_raw, (UINT32)wcslen(cls_raw), &hs_raw);

    IFacMgr_Mini *fm = NULL;
    IFacMgr2_Mini *fm2 = NULL;
    IRawStatics_Mini *raw_s = NULL;
    CHECK(SUCCEEDED(pRgaf(hs_fm, &IID_IGameControllerFactoryManagerStatics_, (void **)&fm)) && fm, "H12T-4: FM statics");
    CHECK(SUCCEEDED(pRgaf(hs_fm, &IID_IGameControllerFactoryManagerStatics2_, (void **)&fm2)) && fm2, "H12T-4: FM statics2");
    CHECK(SUCCEEDED(pRgaf(hs_raw, &IID_IRawGameControllerStatics_, (void **)&raw_s)) && raw_s, "H12T-4: Raw statics");
    pWds(hs_fm);
    pWds(hs_raw);
    if (!fm || !fm2 || !raw_s) return;

    /* 1. Bad-vtable factory must return E_INVALIDARG cleanly without crashing */
    struct { void *vtbl; } bad_fac = { g_noaccess };
    HRESULT hr = fm->lpVtbl->RegisterHwid(fm, &bad_fac, 0x045E, 0x028E);
    CHECK(hr == E_INVALIDARG, "H12T-4: bad-vtable factory expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);

    /* 2. Wait briefly for synthetic pad (045e:028e) from TITANIA_INPUT_DIR */
    IInspectable_Mini *raw_ctl = NULL;
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 2000) {
        IVectorView_Mini *vv = NULL;
        if (SUCCEEDED(raw_s->lpVtbl->get_List(raw_s, &vv)) && vv) {
            UINT32 sz = 0;
            if (SUCCEEDED(vv->lpVtbl->get_Size(vv, &sz)) && sz > 0) {
                vv->lpVtbl->GetAt(vv, 0, &raw_ctl);
            }
            vv->lpVtbl->Release(vv);
            if (raw_ctl) break;
        }
        Sleep(10);
    }
    CHECK(raw_ctl != NULL, "H12T-4: synthetic pad did not appear in RawGameController list");
    if (raw_ctl) {
        /* 3. CreateGameController raises SEH -> custom_creating MUST be cleaned up so same factory can attach via XUSB! */
        static MockWgiGc gc1 = { g_wgi_gc_vtbl, 1, 0, 0 };
        static MockCustomFac fac1 = { g_cfac_vtbl, 1, 0, 0, 1, 0, 0, &gc1 };

        WgiRegCall rc = { fm, &fac1, 0, S_OK };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(wgi_reg_call, &rc, &sn);
        CHECK(caught == 1 && sn.code == TEST_SEH_CODE && fac1.create_calls == 1,
              "H12T-4: CreateGameController SEH unwind caught=%d calls=%ld", caught, (long)fac1.create_calls);

        /* Retry attaching SAME (fac1, dev) via RegisterXusb -> proves {fid, dev} was erased from custom_creating! */
        fac1.throw_on_create = 0;
        hr = fm->lpVtbl->RegisterXusb(fm, &fac1, 1 /* Gamepad */, 1 /* Gamepad */);
        CHECK(hr == S_OK && fac1.create_calls == 2 && fac1.added_calls == 1,
              "H12T-4: retry after CreateGameController unwind hr=0x%08lx create=%ld added=%ld (stuck custom_creating?)",
              (unsigned long)hr, (long)fac1.create_calls, (long)fac1.added_calls);

        void *got_gc = NULL;
        hr = fm2->lpVtbl->TryGetFactoryController(fm2, &fac1, raw_ctl, &got_gc);
        CHECK(hr == S_OK && got_gc == &gc1, "H12T-4: TryGetFactoryController hr=0x%08lx got=%p", (unsigned long)hr, got_gc);
        if (got_gc) ((IUnknown *)got_gc)->lpVtbl->Release((IUnknown *)got_gc);

        /* 4. OnGameControllerAdded raises SEH -> must unwind cleanly and still mark added_sent */
        static MockWgiGc gc2 = { g_wgi_gc_vtbl, 1, 0, 0 };
        static MockCustomFac fac2 = { g_cfac_vtbl, 1, 0, 0, 0, 1, 0, &gc2 };
        WgiRegCall rc2 = { fm, &fac2, 0, S_OK };
        struct seh_node sn2 = { 0, 0 };
        caught = seh_call(wgi_reg_call, &rc2, &sn2);
        CHECK(caught == 1 && sn2.code == TEST_SEH_CODE && fac2.added_calls == 1,
              "H12T-4: OnGameControllerAdded SEH unwind caught=%d added=%ld", caught, (long)fac2.added_calls);

        /* 5. TryGetFactoryControllerFromGameController with factory->QI(IID_IUnknown) raising SEH */
        static MockCustomFac fac_qi_throw = { g_cfac_vtbl, 1, 0, 0, 0, 0, 1, NULL };
        WgiTryGetCall tgc = { fm2, &fac_qi_throw, raw_ctl, NULL, S_OK };
        struct seh_node sn3 = { 0, 0 };
        caught = seh_call(wgi_try_get_call, &tgc, &sn3);
        CHECK(caught == 1 && sn3.code == TEST_SEH_CODE,
              "H12T-4: TryGetFactoryController factory QI SEH unwind caught=%d", caught);

        /* 6. CustomControllerWrap fallback when raw_obj->AddRef() raises SEH -> clean unwind + subsequent attach */
        static MockWgiGc gc3 = { g_wgi_gc_vtbl, 1, 1 /* no IGameController */, 1 /* throw AddRef */ };
        static MockCustomFac fac3 = { g_cfac_vtbl, 1, 0, 0, 0, 0, 0, &gc3 };
        WgiRegCall rc3 = { fm, &fac3, 0, S_OK };
        struct seh_node sn4 = { 0, 0 };
        caught = seh_call(wgi_reg_call, &rc3, &sn4);
        CHECK(caught == 1 && sn4.code == TEST_SEH_CODE && fac3.create_calls == 1,
              "H12T-4: CustomControllerWrap raw_obj->AddRef SEH unwind caught=%d create=%ld", caught, (long)fac3.create_calls);
        CHECK(gc3.refs == 1, "H12T-4: CustomControllerWrap unwind leaked raw_obj ref (refs=%ld)", (long)gc3.refs);

        gc3.throw_addref = 0;
        hr = fm->lpVtbl->RegisterXusb(fm, &fac3, 1 /* Gamepad */, 1 /* Gamepad */);
        CHECK(hr == S_OK && fac3.create_calls == 2 && fac3.added_calls == 1,
              "H12T-4: retry after CustomControllerWrap unwind hr=0x%08lx create=%ld added=%ld",
              (unsigned long)hr, (long)fac3.create_calls, (long)fac3.added_calls);
        void *got_wrap = NULL;
        hr = fm2->lpVtbl->TryGetFactoryController(fm2, &fac3, raw_ctl, &got_wrap);
        CHECK(hr == S_OK && got_wrap != NULL, "H12T-4: TryGetFactoryController wrapped hr=0x%08lx got=%p", (unsigned long)hr, got_wrap);
        if (got_wrap) ((IUnknown *)got_wrap)->lpVtbl->Release((IUnknown *)got_wrap);

        raw_ctl->lpVtbl->Release(raw_ctl);
    }
    fm->lpVtbl->Release(fm);
    fm2->lpVtbl->Release(fm2);
    raw_s->lpVtbl->Release(raw_s);
}

/* =========================================================================
 * 4. H12T-8: src/share.cpp entry_lock single tt_nosuspend (SUSP-FUTEX-1)
 * ========================================================================= */
typedef struct {
    const WCHAR *path;
    volatile LONG stop;
    volatile LONG iters;
} ShareContendCtx;

static DWORD WINAPI share_contend_worker(LPVOID arg)
{
    ShareContendCtx *ctx = (ShareContendCtx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        HANDLE h = CreateFileW(ctx->path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        InterlockedIncrement(&ctx->iters);
    }
    return 0;
}

static void test_h12t8_share_entry_lock(void)
{
    WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(fpath, MAX_PATH, L"%lsh12t8_share_%lu.dat", tmpdir, GetCurrentProcessId());
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "H12T-8: create test file");
    if (hf == INVALID_HANDLE_VALUE) return;
    CloseHandle(hf);

    ShareContendCtx ca = { fpath, 0, 0 }, cb = { fpath, 0, 0 }, cc = { fpath, 0, 0 };
    HANDLE ta = CreateThread(NULL, 0, share_contend_worker, &ca, 0, NULL);
    HANDLE tc = CreateThread(NULL, 0, share_contend_worker, &cc, 0, NULL);
    CHECK(ta && tc, "H12T-8: create workers");
    if (!ta || !tc) { DeleteFileW(fpath); return; }

    /* SuspendThread/ResumeThread churn while contending on entry_lock */
    for (int i = 0; i < 40; i++) {
        CHECK(SuspendThread(ta) != (DWORD)-1, "H12T-8: SuspendThread(ta)");
        CHECK(ResumeThread(ta) != (DWORD)-1, "H12T-8: ResumeThread(ta)");
    }

    /* 3-thread SUSP-FUTEX-1 test: kill middle waiter tb on entry_lock, verify tc never strands */
    int stalled = 0;
    for (int i = 0; i < 80; i++) {
        HANDLE tb = CreateThread(NULL, 0, share_contend_worker, &cb, 0, NULL);
        if (!tb) { CHECK(0, "H12T-8: create tb"); break; }
        LONG b0 = InterlockedCompareExchange(&cb.iters, 0, 0);
        for (int spin = 0; spin < 300 && InterlockedCompareExchange(&cb.iters, 0, 0) == b0; spin++)
            SwitchToThread();
        TerminateThread(tb, 1);
        WaitForSingleObject(tb, 1000);
        CloseHandle(tb);

        if ((i & 15) == 15) {
            LONG c0 = InterlockedCompareExchange(&cc.iters, 0, 0);
            DWORD t0 = GetTickCount();
            while (InterlockedCompareExchange(&cc.iters, 0, 0) == c0 && GetTickCount() - t0 < 500)
                Sleep(1);
            if (InterlockedCompareExchange(&cc.iters, 0, 0) == c0) {
                CHECK(0, "H12T-8: SUSP-FUTEX-1 stall on share entry_lock at round %d (c=%ld a=%ld)",
                      i, (long)c0, (long)InterlockedCompareExchange(&ca.iters, 0, 0));
                stalled = 1;
                break;
            }
        }
    }
    InterlockedExchange(&ca.stop, 1);
    InterlockedExchange(&cc.stop, 1);
    if (!stalled) {
        CHECK(WaitForSingleObject(ta, 1000) == WAIT_OBJECT_0, "H12T-8: join ta");
        CHECK(WaitForSingleObject(tc, 1000) == WAIT_OBJECT_0, "H12T-8: join tc");
    } else {
        TerminateThread(ta, 0); TerminateThread(tc, 0);
        WaitForSingleObject(ta, 500); WaitForSingleObject(tc, 500);
    }
    CloseHandle(ta);
    CloseHandle(tc);
    DeleteFileW(fpath);
}

/* =========================================================================
 * 5. H12T-19: src/d3d10.cpp COM vtable probing + AppCall
 * ========================================================================= */
typedef struct {
    void *vtbl;
    volatile LONG refs;
} MockD3d10Obj;

static HRESULT WINAPI d10_qi(IUnknown *t, REFIID iid, void **out) { (void)t; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI d10_ar(IUnknown *t) { return (ULONG)InterlockedIncrement(&((MockD3d10Obj *)t)->refs); }
static ULONG WINAPI d10_rel(IUnknown *t) { return (ULONG)InterlockedDecrement(&((MockD3d10Obj *)t)->refs); }
static void *g_d10_vtbl[3] = { (void *)d10_qi, (void *)d10_ar, (void *)d10_rel };

static void test_h12t19_d3d10(void)
{
    HMODULE mod = LoadLibraryA("d3d10.dll");
    CHECK(mod != NULL, "H12T-19: LoadLibrary(d3d10.dll)");
    if (!mod) return;

    typedef HRESULT (WINAPI *create_sb_t)(IUnknown *, D3D10_STATE_BLOCK_MASK *, ID3D10StateBlock **);
    typedef HRESULT (WINAPI *create_dev_t)(void *, UINT, HMODULE, UINT, UINT, void **);
    typedef HRESULT (WINAPI *create_fx_t)(void *, SIZE_T, UINT, void *, void *, ID3D10Effect **);
    create_sb_t pCreateSB = (create_sb_t)(void *)GetProcAddress(mod, "D3D10CreateStateBlock");
    create_dev_t pCreateDev = (create_dev_t)(void *)GetProcAddress(mod, "D3D10CreateDevice");
    create_fx_t pCreateFx = (create_fx_t)(void *)GetProcAddress(mod, "D3D10CreateEffectFromMemory");
    CHECK(pCreateSB && pCreateDev && pCreateFx, "H12T-19: d3d10 exports");
    if (!pCreateSB || !pCreateDev || !pCreateFx) return;

    /* 1. D3D10CreateStateBlock with bad-vtable device must return E_INVALIDARG without crashing */
    D3D10_STATE_BLOCK_MASK mask;
    memset(&mask, 0, sizeof mask);
    MockD3d10Obj bad_obj = { g_noaccess, 1 };
    ID3D10StateBlock *sb = (ID3D10StateBlock *)(uintptr_t)0x1234;
    HRESULT hr = pCreateSB((IUnknown *)&bad_obj, &mask, &sb);
    CHECK(hr == E_INVALIDARG && sb == NULL, "H12T-19: CreateStateBlock(bad vtable) hr=0x%08lx sb=%p", (unsigned long)hr, (void *)sb);

    /* 2. D3D10CreateDevice with bad-vtable adapter must return E_INVALIDARG without crashing */
    void *dev_out = NULL;
    hr = pCreateDev(&bad_obj, 0 /* HARDWARE */, NULL, 0, 29, &dev_out);
    CHECK(hr == E_INVALIDARG && dev_out == NULL, "H12T-19: CreateDevice(bad adapter) hr=0x%08lx", (unsigned long)hr);

    /* 3. StateBlock::GetDevice with corrupted device vtable must fail cleanly without crashing */
    MockD3d10Obj good_dev = { g_d10_vtbl, 1 };
    hr = pCreateSB((IUnknown *)&good_dev, &mask, &sb);
    CHECK(hr == S_OK && sb != NULL && good_dev.refs == 2, "H12T-19: CreateStateBlock(good) hr=0x%08lx refs=%ld", (unsigned long)hr, (long)good_dev.refs);
    if (sb) {
        ID3D10Device *got = NULL;
        good_dev.vtbl = g_noaccess;
        hr = sb->lpVtbl->GetDevice(sb, &got);
        CHECK(FAILED(hr) && got == NULL, "H12T-19: StateBlock::GetDevice(bad vtable) hr=0x%08lx", (unsigned long)hr);
        good_dev.vtbl = g_d10_vtbl;
        sb->lpVtbl->Release(sb);
        CHECK(good_dev.refs == 1, "H12T-19: StateBlock release refs=%ld", (long)good_dev.refs);
    }

    /* 4. D3D10CreateEffectFromMemory with bad-vtable device must fail cleanly without crashing */
    ID3D10Effect *fx = NULL;
    hr = pCreateFx((void *)fx_test_pool, sizeof fx_test_pool, 0, &bad_obj, NULL, &fx);
    CHECK(hr == E_INVALIDARG && fx == NULL, "H12T-19: CreateEffect(bad dev) hr=0x%08lx", (unsigned long)hr);

    /* 5. Effect SetResourceArray / GetResourceArray with bad-vtable SRV */
    hr = pCreateFx((void *)fx_test_pool, sizeof fx_test_pool, 0, &good_dev, NULL, &fx);
    CHECK(hr == S_OK && fx != NULL, "H12T-19: CreateEffect(good dev) hr=0x%08lx", (unsigned long)hr);
    if (fx) {
        ID3D10EffectVariable *var = fx->lpVtbl->GetVariableByName(fx, "s_texture");
        ID3D10EffectShaderResourceVariable *srv_var = var ? var->lpVtbl->AsShaderResource(var) : NULL;
        CHECK(srv_var != NULL && srv_var->lpVtbl->IsValid(srv_var), "H12T-19: s_texture AsShaderResource");
        if (srv_var) {
            ID3D10ShaderResourceView *bad_arr[1] = { (ID3D10ShaderResourceView *)&bad_obj };
            hr = srv_var->lpVtbl->SetResourceArray(srv_var, bad_arr, 0, 1);
            CHECK(hr == E_INVALIDARG, "H12T-19: SetResourceArray(bad SRV) hr=0x%08lx", (unsigned long)hr);

            MockD3d10Obj good_srv = { g_d10_vtbl, 1 };
            ID3D10ShaderResourceView *good_arr[1] = { (ID3D10ShaderResourceView *)&good_srv };
            CHECK(srv_var->lpVtbl->SetResourceArray(srv_var, good_arr, 0, 1) == S_OK && good_srv.refs == 2,
                  "H12T-19: SetResourceArray(good SRV) refs=%ld", (long)good_srv.refs);

            ID3D10ShaderResourceView *out_arr[1] = { NULL };
            good_srv.vtbl = g_noaccess;
            hr = srv_var->lpVtbl->GetResourceArray(srv_var, out_arr, 0, 1);
            CHECK(FAILED(hr), "H12T-19: GetResourceArray(bad vtable) hr=0x%08lx", (unsigned long)hr);
            good_srv.vtbl = g_d10_vtbl;

            CHECK(srv_var->lpVtbl->GetResourceArray(srv_var, out_arr, 0, 1) == S_OK && out_arr[0] == good_arr[0] && good_srv.refs == 3,
                  "H12T-19: GetResourceArray(good SRV) refs=%ld", (long)good_srv.refs);
            if (out_arr[0]) ((IUnknown *)out_arr[0])->lpVtbl->Release((IUnknown *)out_arr[0]);
            fx->lpVtbl->Release(fx);
            CHECK(good_srv.refs == 1 && good_dev.refs == 1,
                  "H12T-19: Effect release refs srv=%ld dev=%ld", (long)good_srv.refs, (long)good_dev.refs);
        } else {
            fx->lpVtbl->Release(fx);
        }
    }
}

/* =========================================================================
 * 6. H12T-20: src/etw.cpp tt_TraceEvent fast path + system/user session + XMM6-15
 * ========================================================================= */
#ifdef __x86_64__
static ULONG call_trace_event_check_xmm(ULONG (WINAPI *fn)(TRACEHANDLE, PEVENT_TRACE_HEADER),
                                        TRACEHANDLE h, PEVENT_TRACE_HEADER hdr, int *xmm_ok)
{
    uint64_t before[20], after[20];
    for (int i = 0; i < 20; i++) before[i] = 0x1122334455667700ULL + (uint64_t)i;
    memset(after, 0, sizeof after);
    __asm__ volatile(
        "movdqu 0(%0), %%xmm6\n\t"
        "movdqu 16(%0), %%xmm7\n\t"
        "movdqu 32(%0), %%xmm8\n\t"
        "movdqu 48(%0), %%xmm9\n\t"
        "movdqu 64(%0), %%xmm10\n\t"
        "movdqu 80(%0), %%xmm11\n\t"
        "movdqu 96(%0), %%xmm12\n\t"
        "movdqu 112(%0), %%xmm13\n\t"
        "movdqu 128(%0), %%xmm14\n\t"
        "movdqu 144(%0), %%xmm15\n\t"
        : : "r"(before)
        : "xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15");
    ULONG rc = fn(h, hdr);
    __asm__ volatile(
        "movdqu %%xmm6, 0(%0)\n\t"
        "movdqu %%xmm7, 16(%0)\n\t"
        "movdqu %%xmm8, 32(%0)\n\t"
        "movdqu %%xmm9, 48(%0)\n\t"
        "movdqu %%xmm10, 64(%0)\n\t"
        "movdqu %%xmm11, 80(%0)\n\t"
        "movdqu %%xmm12, 96(%0)\n\t"
        "movdqu %%xmm13, 112(%0)\n\t"
        "movdqu %%xmm14, 128(%0)\n\t"
        "movdqu %%xmm15, 144(%0)\n\t"
        : : "r"(after) : "memory");
    *xmm_ok = (memcmp(before, after, sizeof before) == 0);
    return rc;
}
#endif

static void test_h12t20_etw(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "H12T-20: LoadLibrary(advapi32.dll)");
    if (!adv) return;
    typedef ULONG (WINAPI *te_t)(TRACEHANDLE, PEVENT_TRACE_HEADER);
    typedef ULONG (WINAPI *st_t)(PTRACEHANDLE, LPCWSTR, PEVENT_TRACE_PROPERTIES);
    typedef ULONG (WINAPI *ct_t)(TRACEHANDLE, LPCWSTR, PEVENT_TRACE_PROPERTIES, ULONG);
    te_t pTraceEvent = (te_t)(void *)GetProcAddress(adv, "TraceEvent");
    st_t pStartTrace = (st_t)(void *)GetProcAddress(adv, "StartTraceW");
    ct_t pControlTrace = (ct_t)(void *)GetProcAddress(adv, "ControlTraceW");
    CHECK(pTraceEvent && pStartTrace && pControlTrace, "H12T-20: ETW exports");
    if (!pTraceEvent || !pStartTrace || !pControlTrace) return;

    EVENT_TRACE_HEADER hdr;
    memset(&hdr, 0, sizeof hdr);
    hdr.Size = sizeof hdr;
    hdr.Flags = WNODE_FLAG_TRACED_GUID;

    /* 1. NULL hdr -> ERROR_INVALID_PARAMETER (before handle check) */
    CHECK(pTraceEvent(0, NULL) == ERROR_INVALID_PARAMETER, "H12T-20: TraceEvent(0, NULL)");
    CHECK(pTraceEvent(0x10001ULL, NULL) == ERROR_INVALID_PARAMETER, "H12T-20: TraceEvent(sys, NULL)");

    /* 2. Invalid handle with 0 active user sessions -> lock-free fast path ERROR_INVALID_HANDLE */
    CHECK(pTraceEvent(0, &hdr) == ERROR_INVALID_HANDLE, "H12T-20: TraceEvent(0, hdr)");
#ifdef __x86_64__
    int xmm_ok = 0;
    CHECK(call_trace_event_check_xmm(pTraceEvent, 0x12345678ULL, &hdr, &xmm_ok) == ERROR_INVALID_HANDLE && xmm_ok,
          "H12T-20: fast path invalid handle + XMM6-15 ok=%d", xmm_ok);
    /* 3. Seeded EventLog-System handle (0x10001) must still succeed BEFORE any StartTrace/QueryAllTraces! */
    xmm_ok = 0;
    CHECK(call_trace_event_check_xmm(pTraceEvent, 0x10001ULL, &hdr, &xmm_ok) == ERROR_SUCCESS && xmm_ok,
          "H12T-20: system session 0x10001 + XMM6-15 ok=%d", xmm_ok);
#else
    CHECK(pTraceEvent(0x12345678ULL, &hdr) == ERROR_INVALID_HANDLE, "H12T-20: fast path invalid handle");
    CHECK(pTraceEvent(0x10001ULL, &hdr) == ERROR_SUCCESS, "H12T-20: system session 0x10001");
#endif

    /* 4. Start user session -> TraceEvent succeeds -> Stop session -> TraceEvent returns ERROR_INVALID_HANDLE */
    BYTE buf[sizeof(EVENT_TRACE_PROPERTIES) + 256];
    memset(buf, 0, sizeof buf);
    EVENT_TRACE_PROPERTIES *props = (EVENT_TRACE_PROPERTIES *)buf;
    props->Wnode.BufferSize = sizeof buf;
    props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    WCHAR sname[64];
    swprintf(sname, 64, L"H12T20_Sess_%lu", GetCurrentProcessId());
    TRACEHANDLE sh = 0;
    ULONG rc = pStartTrace(&sh, sname, props);
    CHECK(rc == ERROR_SUCCESS && sh != 0, "H12T-20: StartTraceW rc=%lu", (unsigned long)rc);
    if (rc == ERROR_SUCCESS && sh) {
        CHECK(pTraceEvent(sh, &hdr) == ERROR_SUCCESS, "H12T-20: TraceEvent(user session)");
        CHECK(pTraceEvent(0xdeadbeefULL, &hdr) == ERROR_INVALID_HANDLE, "H12T-20: TraceEvent(bad while active)");
        memset(buf, 0, sizeof buf);
        props->Wnode.BufferSize = sizeof buf;
        props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        rc = pControlTrace(sh, NULL, props, EVENT_TRACE_CONTROL_STOP);
        CHECK(rc == ERROR_SUCCESS, "H12T-20: ControlTraceW(STOP) rc=%lu", (unsigned long)rc);
        CHECK(pTraceEvent(sh, &hdr) == ERROR_INVALID_HANDLE, "H12T-20: TraceEvent(stopped session)");
    }
}

int main(int argc, char **argv)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!g_noaccess) return 1;

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    const char *fifo_arg = (argc > 1) ? argv[1] : NULL;
    test_h12t5_dstorage(fifo_arg);
    test_h12t3_video_device_handles();
    test_h12t4_wgi();
    test_h12t8_share_entry_lock();
    test_h12t19_d3d10();
    test_h12t20_etw();

    CoUninitialize();
    VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H12_W5A_GAMING_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    fprintf(stderr, "TEST_H12_W5A_GAMING_1440 FAILED (%ld failures)\n", (long)g_fails);
    return 1;
}
