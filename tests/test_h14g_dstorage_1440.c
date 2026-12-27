/*
 * Hunt-14 Priority #4A regression test (w1440-h14g-dstorage):
 *   - H14G-1  (P0): IDStorageFactory::CreateStatusArray uncapped capacity -> E_OUTOFMEMORY (no std::terminate)
 *   - H14G-4  (not-a-bug): real MS DirectStorage 1.2.3/1.4.0 (tests/dstorage.c:347) returns ERROR_OPERATION_ABORTED in GetHResult with FailureCount==0
 *   - H14G-5  (P1): DsD3D12Uploader unprobed mapped staging ptr + 32-bit src_off + row_bytes overflow
 *   - H14G-6  (P1): DsD3D12Uploader dirty *out release + GPU WAIT_TIMEOUT UAF prevention
 *   - H14G-7  (P1): DXVA2/DXVA-HD/OPM probes, tt_code_callable, TOCTOU surface rollback, SEH leaks
 *   - H14G-29 (P2): DXVA2 physical monitor probes & D3D9 COM AppCall/UnwindUndo SEH safety
 *   - H14G-46 (P3): DXCore / AvRt sanity (nothrow allocations)
 *   - H14G-47 (P3): dstorage EnqueueRequest file SEH leak, DirectML PrivateData/CommandQueue SEH leaks,
 *                   amdxc64 FfxApi SEH safety
 */
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>
#include <windows.h>
#include <initguid.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

#define TEST_SEH_CODE 0xE0001440u

static volatile LONG g_veh_armed;
static volatile DWORD g_veh_code;
static jmp_buf g_veh_jb;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed && ep->ExceptionRecord->ExceptionCode == TEST_SEH_CODE) {
        g_veh_armed = 0;
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_veh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *g_noaccess;
static void *g_rw_nx;

/* ================================================================== DirectStorage ABI */

#define DS_SOURCE_FILE   0ULL
#define DS_SOURCE_MEMORY 1ULL
#define DS_DST_MEMORY    0
#define DS_DST_BUFFER    1
#define DS_DST_TEXTURE   2
#define DS_DST_MULTI_SUB 3
#define DS_COMP_NONE     0
#define DS_PRIO_NORMAL   0
#define DS_MIN_QUEUE_CAP 0x80
#define DS_TYPES(src, dst) ((UINT64)(src) | ((UINT64)(dst) << 1))

typedef struct {
    UINT64 SourceType;
    UINT16 Capacity;
    INT8   Priority;
    const char *Name;
    void *Device;
} DS_QUEUE_DESC;

typedef struct {
    UINT8 CompressionFormat, GaclTransformType, Reserved1[6];
    UINT64 Types;
} DS_REQ_OPTIONS;

typedef struct { const void *Source; UINT32 Size; } DS_SRC_MEM;
typedef struct { void *Source; UINT64 Offset; UINT32 Size; } DS_SRC_FILE;
typedef union  { DS_SRC_MEM Memory; DS_SRC_FILE File; } DS_SRC;

typedef struct { UINT32 left, top, front, right, bottom, back; } DS_BOX;
typedef struct { UINT32 X, Y, Z, Subresource; } DS_TCOORD;
typedef struct { UINT32 NumTiles; BOOL UseBox; UINT32 Width; UINT16 Height, Depth; } DS_TSIZE;
typedef struct { void *Buffer; UINT32 Size; } DS_DST_MEM;
typedef struct { void *Resource; UINT64 Offset; UINT32 Size; } DS_DST_BUF;
typedef struct { void *Resource; UINT32 SubresourceIndex; DS_BOX Region; } DS_DST_TEX;
typedef struct { void *Resource; UINT32 FirstSubresource; } DS_DST_MSUB;
typedef struct { void *Resource; DS_TCOORD Start; DS_TSIZE Size; } DS_DST_TILES;
typedef union  { DS_DST_MEM Memory; DS_DST_BUF Buffer; DS_DST_TEX Texture; DS_DST_MSUB MSub; DS_DST_TILES Tiles; } DS_DST;

typedef struct {
    DS_REQ_OPTIONS Options;
    DS_SRC Source;
    DS_DST Destination;
    UINT32 UncompressedSize;
    UINT64 CancellationTag;
    const char *Name;
} DS_REQUEST;

typedef struct {
    HRESULT HResult;
    INT32 CommandType;
    union {
        struct { WCHAR Filename[MAX_PATH]; char RequestName[64]; DS_REQUEST Request; } Request;
        struct { void *StatusArray; UINT32 Index; } Status;
        struct { void *Fence; UINT64 Value; } Signal;
    };
} DS_ERROR_FIRST;

typedef struct {
    UINT32 FailureCount;
    DS_ERROR_FIRST FirstFailure;
} DS_ERROR_RECORD;

#define IUNK(T) \
    HRESULT (WINAPI *QueryInterface)(T *, REFIID, void **); \
    ULONG   (WINAPI *AddRef)(T *); \
    ULONG   (WINAPI *Release)(T *);

typedef struct IDStorageFile_ { const struct { IUNK(struct IDStorageFile_)
    void    (WINAPI *Close)(struct IDStorageFile_ *);
    HRESULT (WINAPI *GetFileInformation)(struct IDStorageFile_ *, BY_HANDLE_FILE_INFORMATION *);
} *lpVtbl; } IDStorageFile_;

typedef struct IDStorageStatusArray_ { const struct { IUNK(struct IDStorageStatusArray_)
    BOOLEAN (WINAPI *IsComplete)(struct IDStorageStatusArray_ *, UINT32);
    HRESULT (WINAPI *GetHResult)(struct IDStorageStatusArray_ *, UINT32);
} *lpVtbl; } IDStorageStatusArray_;

typedef struct IDStorageQueue2_ { const struct { IUNK(struct IDStorageQueue2_)
    void   (WINAPI *EnqueueRequest)(struct IDStorageQueue2_ *, const DS_REQUEST *);
    void   (WINAPI *EnqueueStatus)(struct IDStorageQueue2_ *, IDStorageStatusArray_ *, UINT32);
    void   (WINAPI *EnqueueSignal)(struct IDStorageQueue2_ *, void *, UINT64);
    void   (WINAPI *Submit)(struct IDStorageQueue2_ *);
    void   (WINAPI *CancelRequestsWithTag)(struct IDStorageQueue2_ *, UINT64, UINT64);
    void   (WINAPI *Close)(struct IDStorageQueue2_ *);
    HANDLE (WINAPI *GetErrorEvent)(struct IDStorageQueue2_ *);
    void   (WINAPI *RetrieveErrorRecord)(struct IDStorageQueue2_ *, DS_ERROR_RECORD *);
    void   (WINAPI *Query)(struct IDStorageQueue2_ *, void *);
    void   (WINAPI *EnqueueSetEvent)(struct IDStorageQueue2_ *, HANDLE);
    UINT32 (WINAPI *GetCompressionSupport)(struct IDStorageQueue2_ *, UINT8);
} *lpVtbl; } IDStorageQueue2_;

typedef struct IDStorageFactory_ { const struct { IUNK(struct IDStorageFactory_)
    HRESULT (WINAPI *CreateQueue)(struct IDStorageFactory_ *, const DS_QUEUE_DESC *, REFIID, void **);
    HRESULT (WINAPI *OpenFile)(struct IDStorageFactory_ *, const WCHAR *, REFIID, void **);
    HRESULT (WINAPI *CreateStatusArray)(struct IDStorageFactory_ *, UINT32, const char *, REFIID, void **);
    void    (WINAPI *SetDebugFlags)(struct IDStorageFactory_ *, UINT32);
    HRESULT (WINAPI *SetStagingBufferSize)(struct IDStorageFactory_ *, UINT32);
} *lpVtbl; } IDStorageFactory_;

DEFINE_GUID(IID_IDStorageFactory_, 0x6924ea0c, 0xc3cd, 0x4826, 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1);
DEFINE_GUID(IID_IDStorageFile_, 0x5de95e7b, 0x955a, 0x4868, 0xa7, 0x3c, 0x24, 0x3b, 0x29, 0xf4, 0xb8, 0xda);
DEFINE_GUID(IID_IDStorageQueue2_, 0xb1c9d643, 0x3a49, 0x44a2, 0xb4, 0x6f, 0x65, 0x36, 0x49, 0x47, 0x0d, 0x18);
DEFINE_GUID(IID_IDStorageStatusArray_, 0x82397587, 0x7cd5, 0x453b, 0xa0, 0x2e, 0x31, 0x37, 0x9b, 0xd6, 0x46, 0x56);

typedef struct {
    INT32 Dimension;
    UINT64 Alignment;
    UINT64 Width;
    UINT32 Height;
    UINT16 DepthOrArraySize;
    UINT16 MipLevels;
    INT32 Format;
    struct { UINT32 Count, Quality; } SampleDesc;
    INT32 Layout;
    INT32 Flags;
} DS_D3D12_RESOURCE_DESC;

typedef struct {
    UINT64 Offset;
    struct { INT32 Format; UINT32 Width, Height, Depth, RowPitch; } Footprint;
} DS_D3D12_PLACED_FOOTPRINT;

/* ---- Mock D3D12 objects for H14G-5, H14G-6, H14G-47 ---- */

typedef struct { const void *vtbl; LONG refs; volatile LONG released; } CanaryObj;
static HRESULT WINAPI can_qi(CanaryObj *t, REFIID r, void **p) { (void)t; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI can_ar(CanaryObj *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG   WINAPI can_rel(CanaryObj *t) { InterlockedIncrement(&t->released); return (ULONG)InterlockedDecrement(&t->refs); }
static const void *const canary_vtbl[3] = { (void *)can_qi, (void *)can_ar, (void *)can_rel };

typedef struct {
    const void *vtbl;
    LONG refs;
    int map_bad_ptr;
    int map_calls;
    uint8_t *buf;
    size_t size;
    int addref_throw;
} MockD3DRes;

static HRESULT WINAPI mdr_qi(MockD3DRes *t, REFIID r, void **p) { (void)t; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mdr_ar(MockD3DRes *t) {
    if (t->addref_throw) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&t->refs);
}
static ULONG   WINAPI mdr_rel(MockD3DRes *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI mdr_stub(MockD3DRes *t, ...) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI mdr_map(MockD3DRes *t, UINT sub, const void *rng, void **pp)
{
    (void)sub; (void)rng;
    InterlockedIncrement((LONG *)&t->map_calls);
    *pp = t->map_bad_ptr ? g_noaccess : t->buf;
    return S_OK;
}
static void WINAPI mdr_unmap(MockD3DRes *t, UINT sub, const void *rng) { (void)t; (void)sub; (void)rng; }
static DS_D3D12_RESOURCE_DESC *WINAPI mdr_get_desc(MockD3DRes *t, DS_D3D12_RESOURCE_DESC *out)
{
    (void)t;
    memset(out, 0, sizeof *out);
    out->Dimension = 3; /* TEXTURE2D */
    out->Width = 64;
    out->Height = 4;
    out->DepthOrArraySize = 1;
    out->MipLevels = 1;
    return out;
}
static const void *const mock_d3dres_vtbl[15] = {
    (void *)mdr_qi, (void *)mdr_ar, (void *)mdr_rel,
    (void *)mdr_stub, (void *)mdr_stub, (void *)mdr_stub, (void *)mdr_stub, (void *)mdr_stub,
    (void *)mdr_map, (void *)mdr_unmap, (void *)mdr_get_desc,
    (void *)mdr_stub, (void *)mdr_stub, (void *)mdr_stub, (void *)mdr_stub
};

typedef struct {
    const void *vtbl;
    LONG refs;
    volatile LONG hang_gpu;
    volatile UINT64 completed_val;
    HANDLE last_ev;
} MockD3DFence;

static HRESULT WINAPI mdf_qi(MockD3DFence *t, REFIID r, void **p) { (void)t; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mdf_ar(MockD3DFence *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG   WINAPI mdf_rel(MockD3DFence *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI mdf_stub(MockD3DFence *t, ...) { (void)t; return E_NOTIMPL; }
static UINT64  WINAPI mdf_val(MockD3DFence *t) { return t->completed_val; }
static HRESULT WINAPI mdf_set_ev(MockD3DFence *t, UINT64 v, HANDLE h)
{
    t->last_ev = h;
    if (!t->hang_gpu && t->completed_val >= v && h) SetEvent(h);
    return S_OK;
}
static HRESULT WINAPI mdf_sig(MockD3DFence *t, UINT64 v)
{
    if (!t->hang_gpu) {
        t->completed_val = v;
        if (t->last_ev) SetEvent(t->last_ev);
    }
    return S_OK;
}
static const void *const mock_d3dfence_vtbl[11] = {
    (void *)mdf_qi, (void *)mdf_ar, (void *)mdf_rel,
    (void *)mdf_stub, (void *)mdf_stub, (void *)mdf_stub, (void *)mdf_stub, (void *)mdf_stub,
    (void *)mdf_val, (void *)mdf_set_ev, (void *)mdf_sig
};

typedef struct { const void *vtbl; LONG refs; volatile LONG reset_calls; } MockCmdObj;
static HRESULT WINAPI mco_qi(MockCmdObj *t, REFIID r, void **p) { (void)t; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mco_ar(MockCmdObj *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG   WINAPI mco_rel(MockCmdObj *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI mco_ok(MockCmdObj *t) { (void)t; return S_OK; }
static HRESULT WINAPI mco_ca_reset(MockCmdObj *t) { InterlockedIncrement(&t->reset_calls); return S_OK; }
static HRESULT WINAPI mco_cl_reset(MockCmdObj *t, void *a, void *b) { (void)t; (void)a; (void)b; return S_OK; }
static void    WINAPI mco_exec(MockCmdObj *t, UINT n, void **l) { (void)t; (void)n; (void)l; }
static HRESULT WINAPI mco_cq_sig(MockCmdObj *t, MockD3DFence *f, UINT64 v) { (void)t; return mdf_sig(f, v); }
static void    WINAPI mco_copy_buf(MockCmdObj *t, void *d, UINT64 doff, void *s, UINT64 soff, UINT64 n)
{ (void)t; (void)d; (void)doff; (void)s; (void)soff; (void)n; }
static void    WINAPI mco_copy_tex(MockCmdObj *t, const void *d, UINT x, UINT y, UINT z, const void *s, const void *b)
{ (void)t; (void)d; (void)x; (void)y; (void)z; (void)s; (void)b; }

static const void *const mock_cq_vtbl[19] = {
    (void *)mco_qi, (void *)mco_ar, (void *)mco_rel,
    (void *)mco_ok, (void *)mco_ok, (void *)mco_ok, (void *)mco_ok, (void *)mco_ok,
    (void *)mco_ok, (void *)mco_ok, (void *)mco_exec, (void *)mco_ok, (void *)mco_ok, (void *)mco_ok,
    (void *)mco_cq_sig, (void *)mco_ok, (void *)mco_ok, (void *)mco_ok, (void *)mco_ok
};
static const void *const mock_ca_vtbl[9] = {
    (void *)mco_qi, (void *)mco_ar, (void *)mco_rel,
    (void *)mco_ok, (void *)mco_ok, (void *)mco_ok, (void *)mco_ok, (void *)mco_ok,
    (void *)mco_ca_reset
};
static const void *const mock_cl_vtbl[20] = {
    (void *)mco_qi, (void *)mco_ar, (void *)mco_rel,
    (void *)mco_ok, (void *)mco_ok, (void *)mco_ok, (void *)mco_ok, (void *)mco_ok,
    (void *)mco_ok, (void *)mco_ok, (void *)mco_cl_reset, (void *)mco_ok,
    (void *)mco_ok, (void *)mco_ok, (void *)mco_ok, (void *)mco_copy_buf,
    (void *)mco_copy_tex, (void *)mco_ok, (void *)mco_ok, (void *)mco_ok
};

typedef struct {
    const void *vtbl;
    LONG refs;
    int fail_ca_dirty;
    int huge_row_bytes;
    CanaryObj *dirty_canary;
    MockCmdObj *cq, *ca, *cl;
    MockD3DFence *fence;
    MockD3DRes *staging;
} MockD3DDev;

static HRESULT WINAPI mdv_qi(MockD3DDev *t, REFIID r, void **p) { (void)t; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mdv_ar(MockD3DDev *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG   WINAPI mdv_rel(MockD3DDev *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI mdv_stub(MockD3DDev *t, ...) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI mdv_create_cq(MockD3DDev *t, const void *d, REFIID r, void **p)
{ (void)d; (void)r; mco_ar(t->cq); *p = t->cq; return S_OK; }
static HRESULT WINAPI mdv_create_ca(MockD3DDev *t, INT32 ty, REFIID r, void **p)
{
    (void)ty; (void)r;
    if (t->fail_ca_dirty) {
        *p = t->dirty_canary; /* dirty *out on FAILED(hr) */
        return E_FAIL;
    }
    mco_ar(t->ca);
    *p = t->ca;
    return S_OK;
}
static HRESULT WINAPI mdv_create_cl(MockD3DDev *t, UINT32 m, INT32 ty, void *ca, void *pso, REFIID r, void **p)
{ (void)m; (void)ty; (void)ca; (void)pso; (void)r; mco_ar(t->cl); *p = t->cl; return S_OK; }
static HRESULT WINAPI mdv_create_res(MockD3DDev *t, const void *hp, INT32 hf, const void *rd, INT32 st, const void *cv, REFIID r, void **p)
{ (void)hp; (void)hf; (void)rd; (void)st; (void)cv; (void)r; mdr_ar(t->staging); *p = t->staging; return S_OK; }
static HRESULT WINAPI mdv_create_fe(MockD3DDev *t, UINT64 v, INT32 fl, REFIID r, void **p)
{ (void)v; (void)fl; (void)r; mdf_ar(t->fence); *p = t->fence; return S_OK; }
static void WINAPI mdv_get_fp(MockD3DDev *t, const DS_D3D12_RESOURCE_DESC *rd, UINT32 first, UINT32 cnt,
                              UINT64 base, DS_D3D12_PLACED_FOOTPRINT *fps, UINT32 *rows, UINT64 *rbytes, UINT64 *total)
{
    (void)rd; (void)first; (void)base;
    for (UINT32 i = 0; i < cnt; i++) {
        memset(&fps[i], 0, sizeof fps[i]);
        fps[i].Offset = 0;
        fps[i].Footprint.Width = 16;
        fps[i].Footprint.Height = 4;
        fps[i].Footprint.Depth = 1;
        fps[i].Footprint.RowPitch = 64;
        rows[i] = 4;
        rbytes[i] = t->huge_row_bytes ? 0xFFFFFFF0ULL : 16ULL;
    }
    *total = 256;
}

static const void *const mock_d3ddev_vtbl[39] = {
    (void *)mdv_qi, (void *)mdv_ar, (void *)mdv_rel,
    (void *)mdv_stub, (void *)mdv_stub, (void *)mdv_stub, (void *)mdv_stub, (void *)mdv_stub,
    (void *)mdv_create_cq, (void *)mdv_create_ca, (void *)mdv_stub, (void *)mdv_stub,
    (void *)mdv_create_cl, (void *)mdv_stub, (void *)mdv_stub, (void *)mdv_stub,
    (void *)mdv_stub, (void *)mdv_stub, (void *)mdv_stub, (void *)mdv_stub,
    (void *)mdv_stub, (void *)mdv_stub, (void *)mdv_stub, (void *)mdv_stub,
    (void *)mdv_stub, (void *)mdv_stub, (void *)mdv_stub, (void *)mdv_create_res,
    (void *)mdv_stub, (void *)mdv_stub, (void *)mdv_stub, (void *)mdv_stub,
    (void *)mdv_stub, (void *)mdv_stub, (void *)mdv_stub, (void *)mdv_stub,
    (void *)mdv_create_fe, (void *)mdv_stub, (void *)mdv_get_fp
};

static void wait_status(IDStorageStatusArray_ *sa, UINT32 idx)
{
    for (int i = 0; i < 400; i++) {
        if (sa->lpVtbl->IsComplete(sa, idx)) return;
        Sleep(5);
    }
}

typedef struct {
    MockD3DFence *fence;
    HANDLE stop_ev;
} UnhangArgs;

static DWORD WINAPI unhang_thread(void *arg)
{
    UnhangArgs *a = (UnhangArgs *)arg;
    if (WaitForSingleObject(a->stop_ev, 1000) == WAIT_TIMEOUT) {
        a->fence->hang_gpu = 0;
        a->fence->completed_val = 999;
        if (a->fence->last_ev) SetEvent(a->fence->last_ev);
    }
    return 0;
}

static void test_dstorage(void)
{
    HMODULE mod = LoadLibraryA("dstorage.dll");
    CHECK(mod != NULL, "LoadLibrary(dstorage.dll)");
    if (!mod) return;
    typedef HRESULT (WINAPI *pfn_get_factory)(REFIID, void **);
    pfn_get_factory get_factory = (pfn_get_factory)(void *)GetProcAddress(mod, "DStorageGetFactory");
    CHECK(get_factory != NULL, "DStorageGetFactory");
    if (!get_factory) return;

    IDStorageFactory_ *fac = NULL;
    HRESULT hr = get_factory(&IID_IDStorageFactory_, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "DStorageGetFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    /* H14G-1 (P0): zero rejected, >1M uncapped capacity succeeds (ab4daee7b), huge overflow fails cleanly without aborting */
    {
        const HRESULT E_DS_INDEX_BOUND_ = (HRESULT)0x89240016u;
        IDStorageStatusArray_ *sa = (IDStorageStatusArray_ *)(uintptr_t)0x1234;
        hr = fac->lpVtbl->CreateStatusArray(fac, 0, "zero", &IID_IDStorageStatusArray_, (void **)&sa);
        CHECK(hr == E_INVALIDARG && sa == NULL, "H14G-1 CreateStatusArray(0) hr=0x%08lx sa=%p", (unsigned long)hr, sa);

        const UINT32 uncapped = (1u << 20) + 1u;
        hr = fac->lpVtbl->CreateStatusArray(fac, uncapped, "uncapped", &IID_IDStorageStatusArray_, (void **)&sa);
        CHECK(hr == S_OK && sa != NULL, "H14G-1 CreateStatusArray(>1M) hr=0x%08lx", (unsigned long)hr);
        if (sa) {
            CHECK(sa->lpVtbl->IsComplete(sa, uncapped - 1u) == TRUE, "H14G-1 IsComplete(last)");
            CHECK(sa->lpVtbl->GetHResult(sa, uncapped - 1u) == S_OK, "H14G-1 GetHResult(last)");
            CHECK(sa->lpVtbl->GetHResult(sa, uncapped) == E_DS_INDEX_BOUND_, "H14G-1 GetHResult(oob)");
            sa->lpVtbl->Release(sa);
            sa = NULL;
        }

        sa = (IDStorageStatusArray_ *)(uintptr_t)0x1234;
        hr = fac->lpVtbl->CreateStatusArray(fac, 0x40000000u, "oom", &IID_IDStorageStatusArray_, (void **)&sa);
        if (sizeof(void *) == 4) {
            CHECK(hr == E_OUTOFMEMORY && sa == NULL, "H14G-1 i386 CreateStatusArray(0x40000000) hr=0x%08lx sa=%p", (unsigned long)hr, sa);
        } else {
            CHECK((hr == S_OK && sa != NULL) || (hr == E_OUTOFMEMORY && sa == NULL),
                  "H14G-1 x64 CreateStatusArray(0x40000000) hr=0x%08lx sa=%p", (unsigned long)hr, sa);
            if (sa) {
                CHECK(sa->lpVtbl->GetHResult(sa, 0x3FFFFFFFu) == S_OK, "H14G-1 huge GetHResult(last)");
                CHECK(sa->lpVtbl->GetHResult(sa, 0x40000000u) == E_DS_INDEX_BOUND_, "H14G-1 huge GetHResult(oob)");
                sa->lpVtbl->Release(sa);
                sa = NULL;
            }
        }

        hr = fac->lpVtbl->CreateStatusArray(fac, 4, "ok", &IID_IDStorageStatusArray_, (void **)&sa);
        CHECK(hr == S_OK && sa != NULL, "H14G-1 CreateStatusArray(4) hr=0x%08lx", (unsigned long)hr);
        if (sa) sa->lpVtbl->Release(sa);
    }

    /* H14G-4 (P1): CancelRequestsWithTag must not poison status array GetHResult */
    {
        DS_QUEUE_DESC qd = { DS_SOURCE_MEMORY, DS_MIN_QUEUE_CAP, DS_PRIO_NORMAL, "cancel_mem", NULL };
        IDStorageQueue2_ *q = NULL;
        IDStorageStatusArray_ *sa = NULL;
        hr = fac->lpVtbl->CreateQueue(fac, &qd, &IID_IDStorageQueue2_, (void **)&q);
        CHECK(hr == S_OK && q, "H14G-4 CreateQueue mem");
        hr = fac->lpVtbl->CreateStatusArray(fac, 2, "cancel_sa", &IID_IDStorageStatusArray_, (void **)&sa);
        CHECK(hr == S_OK && sa, "H14G-4 CreateStatusArray");
        if (q && sa) {
            uint8_t src[16] = { 1, 2, 3, 4 };
            uint8_t dst[16] = { 0 };
            DS_REQUEST req;
            memset(&req, 0, sizeof req);
            req.Options.Types = DS_TYPES(DS_SOURCE_MEMORY, DS_DST_MEMORY);
            req.Options.CompressionFormat = DS_COMP_NONE;
            req.Source.Memory.Source = src;
            req.Source.Memory.Size = sizeof src;
            req.Destination.Memory.Buffer = dst;
            req.Destination.Memory.Size = sizeof dst;
            req.UncompressedSize = sizeof src;
            req.CancellationTag = 0xCAFE1234ULL;

            q->lpVtbl->EnqueueRequest(q, &req);
            q->lpVtbl->CancelRequestsWithTag(q, 0xFFFFFFFFULL, 0xCAFE1234ULL);
            q->lpVtbl->EnqueueStatus(q, sa, 0);
            q->lpVtbl->Submit(q);
            wait_status(sa, 0);
            CHECK(sa->lpVtbl->IsComplete(sa, 0) != 0, "H14G-4 mem status complete");
            HRESULT shr = sa->lpVtbl->GetHResult(sa, 0);
            CHECK(shr == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED),
                  "H14G-4 MS dstorage parity cancelled mem GetHResult=0x%08lx (want ERROR_OPERATION_ABORTED)", (unsigned long)shr);
            DS_ERROR_RECORD er;
            memset(&er, 0, sizeof er);
            q->lpVtbl->RetrieveErrorRecord(q, &er);
            CHECK(er.FailureCount == 0, "H14G-4 FailureCount=%u", er.FailureCount);
        }
        if (sa) sa->lpVtbl->Release(sa);
        if (q) { q->lpVtbl->Close(q); q->lpVtbl->Release(q); }
    }

    /* H14G-4 + H14G-47 (FILE queue): EnqueueRequest SEH in res->AddRef() must not leak DsFile */
    {
        WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        swprintf(fpath, MAX_PATH, L"%lsh14g_ds_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            uint8_t payload[32] = "hello directstorage h14g test!!";
            DWORD wr = 0;
            WriteFile(hf, payload, sizeof payload, &wr, NULL);
            CloseHandle(hf);
        }

        IDStorageFile_ *dsf = NULL;
        hr = fac->lpVtbl->OpenFile(fac, fpath, &IID_IDStorageFile_, (void **)&dsf);
        CHECK(hr == S_OK && dsf, "OpenFile hr=0x%08lx", (unsigned long)hr);

        DS_QUEUE_DESC qd = { DS_SOURCE_FILE, DS_MIN_QUEUE_CAP, DS_PRIO_NORMAL, "file_q", NULL };
        IDStorageQueue2_ *q = NULL;
        IDStorageStatusArray_ *sa = NULL;
        hr = fac->lpVtbl->CreateQueue(fac, &qd, &IID_IDStorageQueue2_, (void **)&q);
        hr |= fac->lpVtbl->CreateStatusArray(fac, 2, "fsa", &IID_IDStorageStatusArray_, (void **)&sa);
        if (dsf && q && sa) {
            /* H14G-4 file cancel */
            uint8_t dst[32] = { 0 };
            DS_REQUEST req;
            memset(&req, 0, sizeof req);
            req.Options.Types = DS_TYPES(DS_SOURCE_FILE, DS_DST_MEMORY);
            req.Source.File.Source = dsf;
            req.Source.File.Size = sizeof dst;
            req.Destination.Memory.Buffer = dst;
            req.Destination.Memory.Size = sizeof dst;
            req.UncompressedSize = sizeof dst;
            req.CancellationTag = 0x7777ULL;
            q->lpVtbl->EnqueueRequest(q, &req);
            q->lpVtbl->CancelRequestsWithTag(q, 0xFFFFULL, 0x7777ULL);
            q->lpVtbl->EnqueueStatus(q, sa, 0);
            q->lpVtbl->Submit(q);
            wait_status(sa, 0);
            CHECK(sa->lpVtbl->GetHResult(sa, 0) == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED),
                  "H14G-4 MS dstorage parity cancelled file GetHResult=0x%08lx",
                  (unsigned long)sa->lpVtbl->GetHResult(sa, 0));

            /* H14G-47: EnqueueRequest with throwing D3D12 res->AddRef() must not leak dsf refcount */
            MockD3DRes throw_res;
            memset(&throw_res, 0, sizeof throw_res);
            throw_res.vtbl = mock_d3dres_vtbl;
            throw_res.refs = 1;
            throw_res.addref_throw = 1;

            DS_REQUEST r2;
            memset(&r2, 0, sizeof r2);
            r2.Options.Types = DS_TYPES(DS_SOURCE_FILE, DS_DST_BUFFER);
            r2.Source.File.Source = dsf;
            r2.Source.File.Size = 16;
            r2.Destination.Buffer.Resource = &throw_res;
            r2.Destination.Buffer.Size = 16;
            r2.UncompressedSize = 16;

            g_veh_code = 0;
            if (setjmp(g_veh_jb) == 0) {
                g_veh_armed = 1;
                q->lpVtbl->EnqueueRequest(q, &r2);
                g_veh_armed = 0;
            }
            CHECK(g_veh_code == TEST_SEH_CODE, "H14G-47 EnqueueRequest SEH triggered");
        }
        if (sa) sa->lpVtbl->Release(sa);
        if (q) { q->lpVtbl->Close(q); q->lpVtbl->Release(q); }
        if (dsf) {
            ULONG rem = dsf->lpVtbl->Release(dsf);
            CHECK(rem == 0, "H14G-47 DsFile refcount leaked after SEH in EnqueueRequest (rem=%lu)", (unsigned long)rem);
        }
        DeleteFileW(fpath);
    }

    /* H14G-6a (P1): DsD3D12Uploader dirty *out on CreateCommandAllocator failure must not be released */
    {
        CanaryObj dirty = { canary_vtbl, 1, 0 };
        MockCmdObj cq = { mock_cq_vtbl, 1, 0 }, ca = { mock_ca_vtbl, 1, 0 }, cl = { mock_cl_vtbl, 1, 0 };
        MockD3DFence fe = { mock_d3dfence_vtbl, 1, 0, 0, NULL };
        uint8_t stg_mem[4096] = { 0 };
        MockD3DRes stg = { mock_d3dres_vtbl, 1, 0, 0, stg_mem, sizeof stg_mem, 0 };
        MockD3DRes dst = { mock_d3dres_vtbl, 1, 0, 0, stg_mem, sizeof stg_mem, 0 };
        MockD3DDev dev = { mock_d3ddev_vtbl, 1, 1, 0, &dirty, &cq, &ca, &cl, &fe, &stg };

        DS_QUEUE_DESC qd = { DS_SOURCE_MEMORY, DS_MIN_QUEUE_CAP, DS_PRIO_NORMAL, "dirty_out", &dev };
        IDStorageQueue2_ *q = NULL;
        IDStorageStatusArray_ *sa = NULL;
        fac->lpVtbl->CreateQueue(fac, &qd, &IID_IDStorageQueue2_, (void **)&q);
        fac->lpVtbl->CreateStatusArray(fac, 1, "dsa", &IID_IDStorageStatusArray_, (void **)&sa);
        if (q && sa) {
            uint8_t src[16] = { 9 };
            DS_REQUEST req;
            memset(&req, 0, sizeof req);
            req.Options.Types = DS_TYPES(DS_SOURCE_MEMORY, DS_DST_BUFFER);
            req.Source.Memory.Source = src;
            req.Source.Memory.Size = sizeof src;
            req.Destination.Buffer.Resource = &dst;
            req.Destination.Buffer.Size = sizeof src;
            req.UncompressedSize = sizeof src;
            q->lpVtbl->EnqueueRequest(q, &req);
            q->lpVtbl->EnqueueStatus(q, sa, 0);
            q->lpVtbl->Submit(q);
            wait_status(sa, 0);
            CHECK(FAILED(sa->lpVtbl->GetHResult(sa, 0)), "H14G-6a upload failed cleanly");
            CHECK(dirty.released == 0, "H14G-6a dirty *out was released (%ld times)", (long)dirty.released);
        }
        if (sa) sa->lpVtbl->Release(sa);
        if (q) { q->lpVtbl->Close(q); q->lpVtbl->Release(q); }
    }

    /* H14G-5 (P1): unprobed mapped staging ptr + huge row_bytes overflow */
    {
        CanaryObj dirty = { canary_vtbl, 1, 0 };
        MockCmdObj cq = { mock_cq_vtbl, 1, 0 }, ca = { mock_ca_vtbl, 1, 0 }, cl = { mock_cl_vtbl, 1, 0 };
        MockD3DFence fe = { mock_d3dfence_vtbl, 1, 0, 0, NULL };
        uint8_t stg_mem[4096] = { 0 };
        MockD3DRes stg = { mock_d3dres_vtbl, 1, 1 /* map_bad_ptr */, 0, stg_mem, sizeof stg_mem, 0 };
        MockD3DRes dst = { mock_d3dres_vtbl, 1, 0, 0, stg_mem, sizeof stg_mem, 0 };
        MockD3DDev dev = { mock_d3ddev_vtbl, 1, 0, 1 /* huge_row_bytes */, &dirty, &cq, &ca, &cl, &fe, &stg };

        DS_QUEUE_DESC qd = { DS_SOURCE_MEMORY, DS_MIN_QUEUE_CAP, DS_PRIO_NORMAL, "h14g5", &dev };
        IDStorageQueue2_ *q = NULL;
        IDStorageStatusArray_ *sa = NULL;
        fac->lpVtbl->CreateQueue(fac, &qd, &IID_IDStorageQueue2_, (void **)&q);
        fac->lpVtbl->CreateStatusArray(fac, 4, "s5", &IID_IDStorageStatusArray_, (void **)&sa);
        if (q && sa) {
            uint8_t src[32];
            for (int i = 0; i < 32; i++) src[i] = (uint8_t)(0xA0 + i);

            /* 5a: Map() returns PAGE_NOACCESS -> must fail cleanly, no host SIGSEGV */
            DS_REQUEST req;
            memset(&req, 0, sizeof req);
            req.Options.Types = DS_TYPES(DS_SOURCE_MEMORY, DS_DST_BUFFER);
            req.Source.Memory.Source = src;
            req.Source.Memory.Size = sizeof src;
            req.Destination.Buffer.Resource = &dst;
            req.Destination.Buffer.Size = sizeof src;
            req.UncompressedSize = sizeof src;
            q->lpVtbl->EnqueueRequest(q, &req);
            q->lpVtbl->EnqueueStatus(q, sa, 0);
            q->lpVtbl->Submit(q);
            wait_status(sa, 0);
            CHECK(FAILED(sa->lpVtbl->GetHResult(sa, 0)), "H14G-5a bad mapped ptr hr=0x%08lx",
                  (unsigned long)sa->lpVtbl->GetHResult(sa, 0));

            /* 5b: valid staging buffer, huge row_bytes = 0xFFFFFFF0 -> no OOB read / 32-bit wrap */
            stg.map_bad_ptr = 0;
            memset(stg_mem, 0, sizeof stg_mem);
            DS_REQUEST treq;
            memset(&treq, 0, sizeof treq);
            treq.Options.Types = DS_TYPES(DS_SOURCE_MEMORY, DS_DST_TEXTURE);
            treq.Source.Memory.Source = src;
            treq.Source.Memory.Size = sizeof src;
            treq.Destination.Texture.Resource = &dst;
            treq.Destination.Texture.SubresourceIndex = 0;
            treq.Destination.Texture.Region.right = 16;
            treq.Destination.Texture.Region.bottom = 4;
            treq.Destination.Texture.Region.back = 1;
            treq.UncompressedSize = sizeof src;
            q->lpVtbl->EnqueueRequest(q, &treq);
            q->lpVtbl->EnqueueStatus(q, sa, 1);

            DS_REQUEST mreq;
            memset(&mreq, 0, sizeof mreq);
            mreq.Options.Types = DS_TYPES(DS_SOURCE_MEMORY, DS_DST_MULTI_SUB);
            mreq.Source.Memory.Source = src;
            mreq.Source.Memory.Size = sizeof src;
            mreq.Destination.MSub.Resource = &dst;
            mreq.Destination.MSub.FirstSubresource = 0;
            mreq.UncompressedSize = sizeof src;
            q->lpVtbl->EnqueueRequest(q, &mreq);
            q->lpVtbl->EnqueueStatus(q, sa, 2);

            q->lpVtbl->Submit(q);
            wait_status(sa, 2);
            CHECK(sa->lpVtbl->GetHResult(sa, 1) == S_OK, "H14G-5b tex huge row_bytes hr=0x%08lx",
                  (unsigned long)sa->lpVtbl->GetHResult(sa, 1));
            CHECK(sa->lpVtbl->GetHResult(sa, 2) == S_OK, "H14G-5b msub huge row_bytes hr=0x%08lx",
                  (unsigned long)sa->lpVtbl->GetHResult(sa, 2));
            CHECK(memcmp(stg_mem, src, sizeof src) == 0 && stg_mem[64] == 0,
                  "H14G-5b copied exactly 32 bytes without wraparound OOB read");
        }
        if (sa) sa->lpVtbl->Release(sa);
        if (q) { q->lpVtbl->Close(q); q->lpVtbl->Release(q); }
    }

    /* H14G-6b (P1): GPU WAIT_TIMEOUT must fail and refuse to reuse staging_/ca_ until GPU completes */
    {
        CanaryObj dirty = { canary_vtbl, 1, 0 };
        MockCmdObj cq = { mock_cq_vtbl, 1, 0 }, ca = { mock_ca_vtbl, 1, 0 }, cl = { mock_cl_vtbl, 1, 0 };
        MockD3DFence fe = { mock_d3dfence_vtbl, 1, 1 /* hang_gpu */, 0, NULL };
        uint8_t stg_mem[4096] = { 0 };
        MockD3DRes stg = { mock_d3dres_vtbl, 1, 0, 0, stg_mem, sizeof stg_mem, 0 };
        MockD3DRes dst = { mock_d3dres_vtbl, 1, 0, 0, stg_mem, sizeof stg_mem, 0 };
        MockD3DDev dev = { mock_d3ddev_vtbl, 1, 0, 0, &dirty, &cq, &ca, &cl, &fe, &stg };

        DS_QUEUE_DESC qd = { DS_SOURCE_MEMORY, DS_MIN_QUEUE_CAP, DS_PRIO_NORMAL, "gpu_timeout", &dev };
        IDStorageQueue2_ *q = NULL;
        IDStorageStatusArray_ *sa = NULL;
        fac->lpVtbl->CreateQueue(fac, &qd, &IID_IDStorageQueue2_, (void **)&q);
        fac->lpVtbl->CreateStatusArray(fac, 5, "tmo", &IID_IDStorageStatusArray_, (void **)&sa);
        if (q && sa) {
            HANDLE stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            UnhangArgs ua = { &fe, stop_ev };
            HANDLE th = CreateThread(NULL, 0, unhang_thread, &ua, 0, NULL);

            uint8_t src[16] = { 7 };
            DS_REQUEST req;
            memset(&req, 0, sizeof req);
            req.Options.Types = DS_TYPES(DS_SOURCE_MEMORY, DS_DST_BUFFER);
            req.Source.Memory.Source = src;
            req.Source.Memory.Size = sizeof src;
            req.Destination.Buffer.Resource = &dst;
            req.Destination.Buffer.Size = sizeof src;
            req.UncompressedSize = sizeof src;

            q->lpVtbl->EnqueueRequest(q, &req);
            q->lpVtbl->EnqueueStatus(q, sa, 0);
            q->lpVtbl->Submit(q);
            wait_status(sa, 0);
            HRESULT hr0 = sa->lpVtbl->GetHResult(sa, 0);
            CHECK(hr0 == HRESULT_FROM_WIN32(ERROR_TIMEOUT), "H14G-6b upload 1 timeout hr=0x%08lx (want 0x%08lx)",
                  (unsigned long)hr0, (unsigned long)HRESULT_FROM_WIN32(ERROR_TIMEOUT));

            int maps_before = stg.map_calls;
            LONG resets_before = ca.reset_calls;

            /* Upload #2 while GPU fence is still stuck behind: must NOT Map staging_ or Reset ca_! */
            q->lpVtbl->EnqueueRequest(q, &req);
            q->lpVtbl->EnqueueStatus(q, sa, 1);
            q->lpVtbl->Submit(q);
            wait_status(sa, 1);
            HRESULT hr1 = sa->lpVtbl->GetHResult(sa, 1);
            CHECK(hr1 == HRESULT_FROM_WIN32(ERROR_TIMEOUT), "H14G-6b upload 2 timeout hr=0x%08lx", (unsigned long)hr1);
            CHECK(stg.map_calls == maps_before && ca.reset_calls == resets_before,
                  "H14G-6b reused staging/ca while GPU in flight (maps %d->%d, resets %ld->%ld)",
                  maps_before, stg.map_calls, (long)resets_before, (long)ca.reset_calls);

            /* Stale auto-reset signal regression (R1 review): finish only upload #1 (val=1) and leave ev_ signaled
             * while keeping hang_gpu=1; upload #3 submits val=2 and MUST NOT treat the stale signal as S_OK! */
            fe.completed_val = 1;
            if (fe.last_ev) SetEvent(fe.last_ev);
            q->lpVtbl->EnqueueRequest(q, &req);
            q->lpVtbl->EnqueueStatus(q, sa, 2);
            q->lpVtbl->Submit(q);
            wait_status(sa, 2);
            HRESULT hr2 = sa->lpVtbl->GetHResult(sa, 2);
            CHECK(hr2 == HRESULT_FROM_WIN32(ERROR_TIMEOUT),
                  "H14G-6b stale signal upload 3 hr=0x%08lx (want ERROR_TIMEOUT)", (unsigned long)hr2);

            maps_before = stg.map_calls;
            resets_before = ca.reset_calls;
            /* Upload #4 while fence is still 1 < 2: must STILL refuse to reuse staging_/ca_ */
            q->lpVtbl->EnqueueRequest(q, &req);
            q->lpVtbl->EnqueueStatus(q, sa, 3);
            q->lpVtbl->Submit(q);
            wait_status(sa, 3);
            HRESULT hr3 = sa->lpVtbl->GetHResult(sa, 3);
            CHECK(hr3 == HRESULT_FROM_WIN32(ERROR_TIMEOUT),
                  "H14G-6b post-stale upload 4 hr=0x%08lx (want ERROR_TIMEOUT)", (unsigned long)hr3);
            CHECK(stg.map_calls == maps_before && ca.reset_calls == resets_before,
                  "H14G-6b stale signal allowed staging/ca reuse (maps %d->%d, resets %ld->%ld)",
                  maps_before, stg.map_calls, (long)resets_before, (long)ca.reset_calls);

            /* Now complete GPU fence -> upload #5 succeeds */
            fe.hang_gpu = 0;
            fe.completed_val = 999;
            if (fe.last_ev) SetEvent(fe.last_ev);
            SetEvent(stop_ev);
            if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
            CloseHandle(stop_ev);

            q->lpVtbl->EnqueueRequest(q, &req);
            q->lpVtbl->EnqueueStatus(q, sa, 4);
            q->lpVtbl->Submit(q);
            wait_status(sa, 4);
            CHECK(sa->lpVtbl->GetHResult(sa, 4) == S_OK, "H14G-6b upload 5 after GPU recovery hr=0x%08lx",
                  (unsigned long)sa->lpVtbl->GetHResult(sa, 4));
        }
        if (sa) sa->lpVtbl->Release(sa);
        if (q) { q->lpVtbl->Close(q); q->lpVtbl->Release(q); }
    }

    fac->lpVtbl->Release(fac);
}

/* ================================================================== DXVA2 / DXVA-HD / OPM (H14G-7, H14G-29) */

DEFINE_GUID(IID_IDirect3DDevice9__, 0xd0223b96, 0xbf7a, 0x43fd, 0x92, 0xbd, 0xa4, 0x3b, 0x0d, 0x82, 0xb9, 0xeb);
DEFINE_GUID(IID_IDirect3DDevice9Ex__, 0xb18b10ce, 0x2649, 0x405a, 0x87, 0x0f, 0x95, 0xf7, 0x77, 0xd4, 0x31, 0x3a);
DEFINE_GUID(IID_IDirectXVideoDecoderService__, 0xfc51a551, 0xd5e7, 0x11d9, 0xaf, 0x55, 0x00, 0x05, 0x4e, 0x43, 0xff, 0x02);

typedef struct { UINT Numerator, Denominator; } DXVAHD_RAT;
typedef struct {
    UINT InputFrameFormat;
    DXVAHD_RAT InputFrameRate;
    UINT InputWidth, InputHeight;
    DXVAHD_RAT OutputFrameRate;
    UINT OutputWidth, OutputHeight;
} DXVAHD_DESC;

typedef struct {
    void *cb[16];
} DXVAHDSW_CBS;

typedef struct IDirectXVideoDecoderService__ { const struct { IUNK(struct IDirectXVideoDecoderService__)
    HRESULT (WINAPI *CreateSurface)(struct IDirectXVideoDecoderService__ *, UINT, UINT, UINT, UINT, UINT, DWORD, DWORD, void **, HANDLE *);
} *lpVtbl; } IDirectXVideoDecoderService__;

typedef struct IDXVAHD_Device__ { const struct { IUNK(struct IDXVAHD_Device__)
    HRESULT (WINAPI *CreateVideoSurface)(struct IDXVAHD_Device__ *, UINT, UINT, UINT, UINT, DWORD, UINT, UINT, void **, HANDLE *);
} *lpVtbl; } IDXVAHD_Device__;

typedef struct IDirect3DDeviceManager9__ { const struct { IUNK(struct IDirect3DDeviceManager9__)
    HRESULT (WINAPI *ResetDevice)(struct IDirect3DDeviceManager9__ *, void *, UINT);
    HRESULT (WINAPI *OpenDeviceHandle)(struct IDirect3DDeviceManager9__ *, HANDLE *);
    HRESULT (WINAPI *CloseDeviceHandle)(struct IDirect3DDeviceManager9__ *, HANDLE);
    HRESULT (WINAPI *TestDevice)(struct IDirect3DDeviceManager9__ *, HANDLE);
    HRESULT (WINAPI *LockDevice)(struct IDirect3DDeviceManager9__ *, HANDLE, void **, BOOL);
    HRESULT (WINAPI *UnlockDevice)(struct IDirect3DDeviceManager9__ *, HANDLE, BOOL);
    HRESULT (WINAPI *GetVideoService)(struct IDirect3DDeviceManager9__ *, HANDLE, REFIID, void **);
} *lpVtbl; } IDirect3DDeviceManager9__;

typedef struct { const void *vtbl; LONG refs; int throw_get_mon; } MockD3D9Root;
static HRESULT WINAPI d9r_qi(MockD3D9Root *t, REFIID r, void **p) { (void)t; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI d9r_ar(MockD3D9Root *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG   WINAPI d9r_rel(MockD3D9Root *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI d9r_stub(MockD3D9Root *t, ...) { (void)t; return E_NOTIMPL; }
static HMONITOR WINAPI d9r_get_mon(MockD3D9Root *t, UINT a)
{
    (void)a;
    if (t->throw_get_mon) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return MonitorFromPoint((POINT){0, 0}, MONITOR_DEFAULTTOPRIMARY);
}
static const void *const mock_d3d9root_vtbl[16] = {
    (void *)d9r_qi, (void *)d9r_ar, (void *)d9r_rel,
    (void *)d9r_stub, (void *)d9r_stub, (void *)d9r_stub, (void *)d9r_stub, (void *)d9r_stub,
    (void *)d9r_stub, (void *)d9r_stub, (void *)d9r_stub, (void *)d9r_stub,
    (void *)d9r_stub, (void *)d9r_stub, (void *)d9r_stub, (void *)d9r_get_mon
};

typedef struct { const void *vtbl; LONG refs; int throw_apply; } MockSB9;
static HRESULT WINAPI sb9_qi(MockSB9 *t, REFIID r, void **p) { (void)t; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI sb9_ar(MockSB9 *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG   WINAPI sb9_rel(MockSB9 *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI sb9_stub(MockSB9 *t, ...) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI sb9_apply(MockSB9 *t) {
    if (t->throw_apply) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static const void *const mock_sb9_vtbl[6] = {
    (void *)sb9_qi, (void *)sb9_ar, (void *)sb9_rel, (void *)sb9_stub, (void *)sb9_stub, (void *)sb9_apply
};

typedef struct {
    const void *vtbl;
    LONG refs;
    MockD3D9Root *root;
    MockSB9 *sb;
    CanaryObj *surf0;
    CanaryObj *poison;
    void **guest_out_arr;
    int surf_calls;
    int fail_second_surf;
    int throw_second_surf;
    int throw_create_sb;
    int throw_addref_on_n;
    int addref_count;
} MockD3D9Dev;

static HRESULT WINAPI d9_qi(MockD3D9Dev *t, REFIID r, void **p)
{
    if (IsEqualGUID(r, &IID_IDirect3DDevice9__) || IsEqualGUID(r, &IID_IDirect3DDevice9Ex__)) {
        InterlockedIncrement(&t->refs);
        *p = t;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI d9_ar(MockD3D9Dev *t)
{
    int n = ++t->addref_count;
    if (t->throw_addref_on_n && n == t->throw_addref_on_n)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&t->refs);
}
static ULONG WINAPI d9_rel(MockD3D9Dev *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI d9_stub(MockD3D9Dev *t, ...) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI d9_get_d3d(MockD3D9Dev *t, void **out)
{
    InterlockedIncrement(&t->root->refs);
    *out = t->root;
    return S_OK;
}
static HRESULT WINAPI d9_get_cp(MockD3D9Dev *t, void *cp)
{
    (void)t;
    memset(cp, 0, 16);
    return S_OK;
}
static HRESULT WINAPI d9_create_offscreen(MockD3D9Dev *t, UINT w, UINT h, UINT fmt, UINT pool, void **s, HANDLE *sh)
{
    (void)w; (void)h; (void)fmt; (void)pool; (void)sh;
    int idx = t->surf_calls++;
    if (idx == 0) {
        InterlockedIncrement(&t->surf0->refs);
        *s = t->surf0;
        return S_OK;
    }
    if (t->guest_out_arr) t->guest_out_arr[0] = t->poison; /* TOCTOU mutation */
    if (t->throw_second_surf) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (t->fail_second_surf) return E_FAIL;
    InterlockedIncrement(&t->surf0->refs);
    *s = t->surf0;
    return S_OK;
}
static HRESULT WINAPI d9_create_sb(MockD3D9Dev *t, UINT type, void **sb)
{
    (void)type;
    if (t->throw_create_sb) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    InterlockedIncrement(&t->sb->refs);
    *sb = t->sb;
    return S_OK;
}

static const void *const mock_d3d9dev_vtbl[60] = {
    (void *)d9_qi, (void *)d9_ar, (void *)d9_rel,
    (void *)d9_stub, (void *)d9_stub, (void *)d9_stub,
    (void *)d9_get_d3d, /* 6 */
    (void *)d9_stub, (void *)d9_stub,
    (void *)d9_get_cp,  /* 9 */
    (void *)d9_stub, (void *)d9_stub, (void *)d9_stub, (void *)d9_stub, (void *)d9_stub,
    (void *)d9_stub, (void *)d9_stub, (void *)d9_stub, (void *)d9_stub, (void *)d9_stub,
    (void *)d9_stub, (void *)d9_stub, (void *)d9_stub, (void *)d9_stub, (void *)d9_stub,
    (void *)d9_stub, (void *)d9_stub, (void *)d9_stub,
    (void *)d9_stub,    /* 28: CreateRenderTarget */
    (void *)d9_stub, (void *)d9_stub, (void *)d9_stub, (void *)d9_stub, (void *)d9_stub,
    (void *)d9_stub, (void *)d9_stub,
    (void *)d9_create_offscreen, /* 36 */
    (void *)d9_stub, (void *)d9_stub, (void *)d9_stub, (void *)d9_stub, (void *)d9_stub,
    (void *)d9_stub, (void *)d9_stub, (void *)d9_stub, (void *)d9_stub, (void *)d9_stub,
    (void *)d9_stub, (void *)d9_stub, (void *)d9_stub, (void *)d9_stub, (void *)d9_stub,
    (void *)d9_stub, (void *)d9_stub, (void *)d9_stub, (void *)d9_stub, (void *)d9_stub,
    (void *)d9_stub, (void *)d9_stub,
    (void *)d9_create_sb /* 59 */
};

static HRESULT WINAPI dummy_sw_cb(void) { return S_OK; }

static HRESULT WINAPI plugin_bad_opt_cb(UINT sz, void *p)
{
    DXVAHDSW_CBS *c = (DXVAHDSW_CBS *)p;
    if (sz < sizeof *c) return E_INVALIDARG;
    for (int i = 0; i < 16; i++) c->cb[i] = (void *)dummy_sw_cb;
    c->cb[1] = g_rw_nx; /* optional ProposeVideoPrivateFormat non-executable */
    return S_OK;
}

static HRESULT WINAPI plugin_throw_seh(UINT sz, void *p)
{
    (void)sz; (void)p;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}

static void test_dxva2(void)
{
    HMODULE mod = LoadLibraryA("dxva2.dll");
    CHECK(mod != NULL, "LoadLibrary(dxva2.dll)");
    if (!mod) return;

    typedef HRESULT (WINAPI *pfn_hd_create)(void *, const DXVAHD_DESC *, UINT, void *, IDXVAHD_Device__ **);
    typedef HRESULT (WINAPI *pfn_opm_mon)(HMONITOR, UINT, ULONG *, void ***);
    typedef HRESULT (WINAPI *pfn_opm_dev)(void *, UINT, ULONG *, void ***);
    typedef HRESULT (WINAPI *pfn_create_svc)(void *, REFIID, void **);
    typedef HRESULT (WINAPI *pfn_create_dm)(UINT *, IDirect3DDeviceManager9__ **);
    typedef BOOL    (WINAPI *pfn_get_nmon_h)(HMONITOR, DWORD *);
    typedef HRESULT (WINAPI *pfn_get_nmon_d)(void *, DWORD *);
    typedef BOOL    (WINAPI *pfn_destroy_pm)(DWORD, void *);

    pfn_hd_create  pHDCreate  = (pfn_hd_create)(void *)GetProcAddress(mod, "DXVAHD_CreateDevice");
    pfn_opm_mon    pOPMMon    = (pfn_opm_mon)(void *)GetProcAddress(mod, "OPMGetVideoOutputsFromHMONITOR");
    pfn_opm_dev    pOPMDev    = (pfn_opm_dev)(void *)GetProcAddress(mod, "OPMGetVideoOutputsFromIDirect3DDevice9Object");
    pfn_create_svc pCreateSvc = (pfn_create_svc)(void *)GetProcAddress(mod, "DXVA2CreateVideoService");
    pfn_create_dm  pCreateDM  = (pfn_create_dm)(void *)GetProcAddress(mod, "DXVA2CreateDirect3DDeviceManager9");
    pfn_get_nmon_h pGetNMonH  = (pfn_get_nmon_h)(void *)GetProcAddress(mod, "GetNumberOfPhysicalMonitorsFromHMONITOR");
    pfn_get_nmon_d pGetNMonD  = (pfn_get_nmon_d)(void *)GetProcAddress(mod, "GetNumberOfPhysicalMonitorsFromIDirect3DDevice9");
    pfn_destroy_pm pDestroyPM = (pfn_destroy_pm)(void *)GetProcAddress(mod, "DestroyPhysicalMonitors");

    CHECK(pHDCreate && pOPMMon && pOPMDev && pCreateSvc && pCreateDM && pGetNMonH && pGetNMonD && pDestroyPM,
          "dxva2 exports present");
    if (!pHDCreate || !pOPMMon || !pOPMDev || !pCreateSvc || !pCreateDM || !pGetNMonH || !pGetNMonD || !pDestroyPM) return;

    MockD3D9Root root = { mock_d3d9root_vtbl, 1, 0 };
    MockSB9 sb = { mock_sb9_vtbl, 1, 0 };
    CanaryObj surf0 = { canary_vtbl, 1, 0 };
    CanaryObj poison = { canary_vtbl, 1, 0 };
    MockD3D9Dev dev;
    memset(&dev, 0, sizeof dev);
    dev.vtbl = mock_d3d9dev_vtbl;
    dev.refs = 1;
    dev.root = &root;
    dev.sb = &sb;
    dev.surf0 = &surf0;
    dev.poison = &poison;

    DXVAHD_DESC desc;
    memset(&desc, 0, sizeof desc);
    desc.InputWidth = 640; desc.InputHeight = 480;
    desc.OutputWidth = 640; desc.OutputHeight = 480;

    /* H14G-7a: DXVAHD_CreateDevice unprobed out/desc, non-callable plugin/cb, SEH leak */
    IDXVAHD_Device__ *hd = NULL;
    CHECK(pHDCreate(&dev, &desc, 0, NULL, (IDXVAHD_Device__ **)g_noaccess) == E_POINTER, "H14G-7a bad out");
    CHECK(pHDCreate(&dev, (const DXVAHD_DESC *)g_noaccess, 0, NULL, &hd) == E_POINTER, "H14G-7a bad desc");
    CHECK(pHDCreate(g_noaccess, &desc, 0, NULL, &hd) == E_INVALIDARG, "H14G-7a bad dev");
    CHECK(pHDCreate(&dev, &desc, 0, g_rw_nx, &hd) == E_INVALIDARG, "H14G-7a NX plugin");
    CHECK(dev.refs == 1, "H14G-7a dev refs clean after NX plugin (%ld)", (long)dev.refs);

    CHECK(pHDCreate(&dev, &desc, 0, (void *)plugin_bad_opt_cb, &hd) == E_INVALIDARG && !hd, "H14G-7a NX optional cb");
    CHECK(dev.refs == 1, "H14G-7a dev refs clean after NX optional cb (%ld)", (long)dev.refs);

    g_veh_code = 0;
    if (setjmp(g_veh_jb) == 0) {
        g_veh_armed = 1;
        pHDCreate(&dev, &desc, 0, (void *)plugin_throw_seh, &hd);
        g_veh_armed = 0;
    }
    CHECK(g_veh_code == TEST_SEH_CODE && dev.refs == 1,
          "H14G-7a DXVAHD_CreateDevice plugin SEH unwind dev.refs=%ld", (long)dev.refs);

    /* H14G-7b: OPM probes & device_monitor SEH unwind leak */
    HMONITOR mon = MonitorFromPoint((POINT){0, 0}, MONITOR_DEFAULTTOPRIMARY);
    ULONG n_opm = 0;
    void **arr_opm = NULL;
    CHECK(pOPMMon(mon, 1, (ULONG *)g_noaccess, &arr_opm) == E_POINTER, "H14G-7b OPM mon bad num_out");
    CHECK(pOPMMon(mon, 1, &n_opm, (void ***)g_noaccess) == E_POINTER, "H14G-7b OPM mon bad array_out");
    CHECK(pOPMDev(&dev, 1, (ULONG *)g_noaccess, &arr_opm) == E_POINTER, "H14G-7b OPM dev bad num_out");
    CHECK(pOPMDev(&dev, 1, &n_opm, (void ***)g_noaccess) == E_POINTER, "H14G-7b OPM dev bad array_out");
    CHECK(pOPMDev(g_noaccess, 1, &n_opm, &arr_opm) == E_INVALIDARG, "H14G-7b OPM bad dev");

    root.throw_get_mon = 1;
    g_veh_code = 0;
    if (setjmp(g_veh_jb) == 0) {
        g_veh_armed = 1;
        pOPMDev(&dev, 1, &n_opm, &arr_opm);
        g_veh_armed = 0;
    }
    root.throw_get_mon = 0;
    CHECK(g_veh_code == TEST_SEH_CODE && dev.refs == 1 && root.refs == 1,
          "H14G-7b OPM device_monitor SEH dev.refs=%ld root.refs=%ld", (long)dev.refs, (long)root.refs);

    /* H14G-7c: create_surfaces TOCTOU rollback + SEH leak */
    IDirectXVideoDecoderService__ *ds = NULL;
    CHECK(pCreateSvc(&dev, &IID_IDirectXVideoDecoderService__, (void **)&ds) == S_OK && ds, "DXVA2CreateVideoService");
    if (ds) {
        void *surfs[2] = { NULL, NULL };
        dev.guest_out_arr = surfs;
        dev.surf_calls = 0;
        dev.fail_second_surf = 1;
        dev.throw_second_surf = 0;
        surf0.refs = 1; surf0.released = 0;
        poison.refs = 1; poison.released = 0;

        HRESULT hr = ds->lpVtbl->CreateSurface(ds, 64, 64, 1, 21, 0, 0, 0, surfs, NULL);
        CHECK(hr == E_FAIL, "H14G-7c CreateSurface fail hr=0x%08lx", (unsigned long)hr);
        CHECK(surf0.refs == 1 && surf0.released == 1, "H14G-7c surf0 released (refs=%ld rel=%ld)",
              (long)surf0.refs, (long)surf0.released);
        CHECK(poison.released == 0, "H14G-7c TOCTOU poison NOT released (%ld)", (long)poison.released);

        /* SEH unwind on second surface must still release surf0 */
        dev.surf_calls = 0;
        dev.fail_second_surf = 0;
        dev.throw_second_surf = 1;
        surf0.refs = 1; surf0.released = 0;
        g_veh_code = 0;
        if (setjmp(g_veh_jb) == 0) {
            g_veh_armed = 1;
            ds->lpVtbl->CreateSurface(ds, 64, 64, 1, 21, 0, 0, 0, surfs, NULL);
            g_veh_armed = 0;
        }
        CHECK(g_veh_code == TEST_SEH_CODE && surf0.refs == 1 && surf0.released == 1,
              "H14G-7c CreateSurface SEH unwind surf0.refs=%ld rel=%ld", (long)surf0.refs, (long)surf0.released);
        dev.guest_out_arr = NULL;
        dev.throw_second_surf = 0;
        ds->lpVtbl->Release(ds);
    }

    /* H14G-7c: DxvahdDevice::CreateVideoSurface unprobed shared + TOCTOU */
    hd = NULL;
    CHECK(pHDCreate(&dev, &desc, 0, NULL, &hd) == S_OK && hd, "DXVAHD_CreateDevice ok");
    if (hd) {
        void *surfs[2] = { NULL, NULL };
        CHECK(hd->lpVtbl->CreateVideoSurface(hd, 64, 64, 21, 0, 0, 0, 1, surfs, (HANDLE *)g_noaccess) == E_POINTER,
              "H14G-7c CreateVideoSurface bad shared");
        dev.guest_out_arr = surfs;
        dev.surf_calls = 0;
        dev.fail_second_surf = 1;
        surf0.refs = 1; surf0.released = 0;
        poison.refs = 1; poison.released = 0;
        HRESULT hr = hd->lpVtbl->CreateVideoSurface(hd, 64, 64, 21, 0, 0, 0, 2, surfs, NULL);
        CHECK(hr == E_FAIL && surf0.refs == 1 && surf0.released == 1 && poison.released == 0,
              "H14G-7c CreateVideoSurface TOCTOU rollback hr=0x%08lx surf0=(%ld,%ld) poison=%ld",
              (unsigned long)hr, (long)surf0.refs, (long)surf0.released, (long)poison.released);
        dev.guest_out_arr = NULL;
        dev.fail_second_surf = 0;
        hd->lpVtbl->Release(hd);
    }

    /* H14G-29: Physical monitor probes & DestroyPhysicalMonitors huge size */
    {
        SetLastError(0);
        BOOL ok = pGetNMonH(mon, (DWORD *)g_noaccess);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS,
              "H14G-29 GetNumberOfPhysicalMonitorsFromHMONITOR bad n ok=%d err=%lu", ok, (unsigned long)GetLastError());
        CHECK(pGetNMonD(&dev, (DWORD *)g_noaccess) == E_POINTER,
              "H14G-29 GetNumberOfPhysicalMonitorsFromIDirect3DDevice9 bad n");
        SetLastError(0);
        ok = pDestroyPM(1, g_noaccess);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS,
              "H14G-29 DestroyPhysicalMonitors bad a ok=%d err=%lu", ok, (unsigned long)GetLastError());
        uint8_t dummy_pm[272] = { 0 };
        SetLastError(0);
        ok = pDestroyPM(0xFFFFFFFFu, dummy_pm);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS,
              "H14G-29 DestroyPhysicalMonitors huge count ok=%d err=%lu", ok, (unsigned long)GetLastError());
    }

    /* H14G-29: DeviceManager9 LockDevice/UnlockDevice/GetVideoService SEH unwinds */
    {
        UINT tok = 0;
        IDirect3DDeviceManager9__ *dm = NULL;
        CHECK(pCreateDM(&tok, &dm) == S_OK && dm, "DXVA2CreateDirect3DDeviceManager9");
        if (dm) {
            CHECK(dm->lpVtbl->ResetDevice(dm, &dev, tok) == S_OK, "ResetDevice");
            HANDLE hdev = NULL;
            CHECK(dm->lpVtbl->OpenDeviceHandle(dm, &hdev) == S_OK && hdev, "OpenDeviceHandle");

            /* UnlockDevice save_state SEH in CreateStateBlock must release d */
            void *locked = NULL;
            CHECK(dm->lpVtbl->LockDevice(dm, hdev, &locked, FALSE) == S_OK && locked, "LockDevice 1");
            if (locked) d9_rel((MockD3D9Dev *)locked);
            LONG refs_before = dev.refs;
            dev.throw_create_sb = 1;
            g_veh_code = 0;
            if (setjmp(g_veh_jb) == 0) {
                g_veh_armed = 1;
                dm->lpVtbl->UnlockDevice(dm, hdev, TRUE);
                g_veh_armed = 0;
            }
            dev.throw_create_sb = 0;
            CHECK(g_veh_code == TEST_SEH_CODE && dev.refs == refs_before,
                  "H14G-29 UnlockDevice CreateStateBlock SEH dev.refs=%ld want=%ld", (long)dev.refs, (long)refs_before);

            /* Normal UnlockDevice(TRUE) saving sb, then LockDevice with sb->Apply() raising SEH -> sb must not leak */
            sb.refs = 1;
            sb.throw_apply = 1;
            CHECK(dm->lpVtbl->UnlockDevice(dm, hdev, TRUE) == S_OK && sb.refs == 2,
                  "UnlockDevice(TRUE) saved sb.refs=%ld", (long)sb.refs);
            locked = NULL;
            g_veh_code = 0;
            if (setjmp(g_veh_jb) == 0) {
                g_veh_armed = 1;
                dm->lpVtbl->LockDevice(dm, hdev, &locked, FALSE);
                g_veh_armed = 0;
            }
            sb.throw_apply = 0;
            CHECK(g_veh_code == TEST_SEH_CODE && sb.refs == 1,
                  "H14G-29 LockDevice Apply SEH sb.refs=%ld (want 1)", (long)sb.refs);
            if (locked) d9_rel((MockD3D9Dev *)locked);
            dm->lpVtbl->UnlockDevice(dm, hdev, FALSE);

            /* GetVideoService SEH during DecoderService AddRef(d) must release d from h_.device */
            refs_before = dev.refs;
            dev.addref_count = 0;
            dev.throw_addref_on_n = 2; /* 1st AddRef is h_.device(), 2nd is DecoderService creation */
            void *svc = NULL;
            g_veh_code = 0;
            if (setjmp(g_veh_jb) == 0) {
                g_veh_armed = 1;
                dm->lpVtbl->GetVideoService(dm, hdev, &IID_IDirectXVideoDecoderService__, &svc);
                g_veh_armed = 0;
            }
            dev.throw_addref_on_n = 0;
            CHECK(g_veh_code == TEST_SEH_CODE && dev.refs == refs_before,
                  "H14G-29 GetVideoService SEH dev.refs=%ld want=%ld", (long)dev.refs, (long)refs_before);

            dm->lpVtbl->CloseDeviceHandle(dm, hdev);
            dm->lpVtbl->Release(dm);
        }
    }
    CHECK(dev.refs == 1, "dxva2 final dev.refs=%ld", (long)dev.refs);
}

/* ================================================================== DirectML (H14G-47) */

DEFINE_GUID(IID_ID3D12Device_, 0x189819f1, 0x1db6, 0x4b57, 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7);
DEFINE_GUID(IID_IDMLDevice_, 0x6dbd6437, 0x96fd, 0x423f, 0xa9, 0x8c, 0xae, 0x5e, 0x7c, 0x2a, 0x57, 0x3f);
DEFINE_GUID(IID_PRIV_TEST_, 0x12345678, 0x1111, 0x2222, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa);

typedef struct IDMLDevice_ { const struct { IUNK(struct IDMLDevice_)
    HRESULT (WINAPI *GetPrivateData)(struct IDMLDevice_ *, REFGUID, UINT *, void *);
    HRESULT (WINAPI *SetPrivateData)(struct IDMLDevice_ *, REFGUID, UINT, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(struct IDMLDevice_ *, REFGUID, const void *);
    HRESULT (WINAPI *SetName)(struct IDMLDevice_ *, LPCWSTR);
} *lpVtbl; } IDMLDevice_;

typedef struct { const void *vtbl; LONG refs; int throw_addref; int throw_qi; } MockDmlUnk;
static HRESULT WINAPI dmu_qi(MockDmlUnk *t, REFIID r, void **p)
{
    if (t->throw_qi) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (IsEqualGUID(r, &IID_ID3D12Device_)) {
        InterlockedIncrement(&t->refs);
        *p = t;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG   WINAPI dmu_ar(MockDmlUnk *t)
{
    if (t->throw_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&t->refs);
}
static ULONG WINAPI dmu_rel(MockDmlUnk *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static const void *const mock_dmu_vtbl[3] = { (void *)dmu_qi, (void *)dmu_ar, (void *)dmu_rel };

typedef struct { const void *vtbl; LONG refs; MockDmlUnk *dev; } MockDmlCQ;
static HRESULT WINAPI dmcq_qi(MockDmlCQ *t, REFIID r, void **p) { (void)t; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI dmcq_ar(MockDmlCQ *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG   WINAPI dmcq_rel(MockDmlCQ *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI dmcq_stub(MockDmlCQ *t, ...) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI dmcq_get_dev(MockDmlCQ *t, REFIID r, void **p)
{
    (void)r;
    InterlockedIncrement(&t->dev->refs);
    *p = t->dev;
    return S_OK;
}
static const void *const mock_dmcq_vtbl[8] = {
    (void *)dmcq_qi, (void *)dmcq_ar, (void *)dmcq_rel,
    (void *)dmcq_stub, (void *)dmcq_stub, (void *)dmcq_stub, (void *)dmcq_stub,
    (void *)dmcq_get_dev
};

static void test_directml(void)
{
    HMODULE mod = LoadLibraryA("DirectML.dll");
    CHECK(mod != NULL, "LoadLibrary(DirectML.dll)");
    if (!mod) return;

    typedef HRESULT (WINAPI *pfn_create)(void *, UINT, REFIID, void **);
    typedef HRESULT (WINAPI *pfn_create_cq)(void *, UINT, REFIID, void **);
    pfn_create pCreate = (pfn_create)(void *)GetProcAddress(mod, "DMLCreateDevice");
    pfn_create_cq pCreateCQ = (pfn_create_cq)(void *)GetProcAddress(mod, "DMLCreateDeviceFromD3D12CommandQueue");
    CHECK(pCreate && pCreateCQ, "DirectML exports");
    if (!pCreate || !pCreateCQ) return;

    /* H14G-47a: DMLCreateDeviceFromD3D12CommandQueue SEH in create_dml_device_impl must release d3d12 */
    MockDmlUnk dev = { mock_dmu_vtbl, 1, 0, 1 /* throw_qi */ };
    MockDmlCQ cq = { mock_dmcq_vtbl, 1, &dev };
    IDMLDevice_ *dml = NULL;
    g_veh_code = 0;
    if (setjmp(g_veh_jb) == 0) {
        g_veh_armed = 1;
        pCreateCQ(&cq, 0, &IID_IDMLDevice_, (void **)&dml);
        g_veh_armed = 0;
    }
    CHECK(g_veh_code == TEST_SEH_CODE && dev.refs == 1,
          "H14G-47 DirectML FromCQ SEH dev.refs=%ld (want 1)", (long)dev.refs);

    /* H14G-47b: PrivateDataStore::get SEH in AddRef must not leak ComBox pin */
    dev.throw_qi = 0;
    HRESULT hr = pCreate(&dev, 0, &IID_IDMLDevice_, (void **)&dml);
    CHECK(hr == S_OK && dml, "DMLCreateDevice hr=0x%08lx", (unsigned long)hr);
    if (dml) {
        MockDmlUnk priv = { mock_dmu_vtbl, 1, 0, 0 };
        CHECK(dml->lpVtbl->SetPrivateDataInterface(dml, &IID_PRIV_TEST_, &priv) == S_OK && priv.refs == 2,
              "SetPrivateDataInterface priv.refs=%ld", (long)priv.refs);
        priv.throw_addref = 1;
        void *out_p = NULL;
        UINT sz = sizeof(out_p);
        g_veh_code = 0;
        if (setjmp(g_veh_jb) == 0) {
            g_veh_armed = 1;
            dml->lpVtbl->GetPrivateData(dml, &IID_PRIV_TEST_, &sz, &out_p);
            g_veh_armed = 0;
        }
        priv.throw_addref = 0;
        CHECK(g_veh_code == TEST_SEH_CODE, "H14G-47 GetPrivateData SEH triggered");
        /* Clear stored interface: if ComBox pin was leaked on stack, priv.refs stays 2 instead of 1! */
        CHECK(dml->lpVtbl->SetPrivateDataInterface(dml, &IID_PRIV_TEST_, NULL) == S_OK, "clear private iface");
        CHECK(priv.refs == 1, "H14G-47 PrivateDataStore::get leaked ComBox pin (priv.refs=%ld want 1)", (long)priv.refs);
        dml->lpVtbl->Release(dml);
    }
    CHECK(dev.refs == 1, "DirectML final dev.refs=%ld", (long)dev.refs);
}

/* ================================================================== amdxc64 (H14G-47, x64 only) */

#ifdef _WIN64
DEFINE_GUID(IID_IAmdExtFfxApi_, 0xb58d6601, 0x7401, 0x4234, 0x81, 0x80, 0x6f, 0xeb, 0xfc, 0x0e, 0x48, 0x4c);

typedef struct { const void *vtbl; LONG refs; } ThrowOuter;
static HRESULT WINAPI to_qi(ThrowOuter *t, REFIID r, void **p)
{
    (void)t; (void)r; (void)p;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return E_NOINTERFACE;
}
static ULONG WINAPI to_ar(ThrowOuter *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI to_rel(ThrowOuter *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static const void *const throw_outer_vtbl[3] = { (void *)to_qi, (void *)to_ar, (void *)to_rel };

static void test_amd_gpu(void)
{
    HMODULE mod = LoadLibraryA("amdxc64.dll");
    if (!mod) return;
    typedef HRESULT (__cdecl *pfn_amd_create)(void *, REFIID, void **);
    pfn_amd_create pCreate = (pfn_amd_create)(void *)GetProcAddress(mod, "AmdExtD3DCreateInterface");
    CHECK(pCreate != NULL, "AmdExtD3DCreateInterface");
    if (!pCreate) return;

    ThrowOuter outer = { throw_outer_vtbl, 1 };
    void *out = (void *)(uintptr_t)0x1234;
    g_veh_code = 0;
    if (setjmp(g_veh_jb) == 0) {
        g_veh_armed = 1;
        pCreate(&outer, &IID_IAmdExtFfxApi_, &out);
        g_veh_armed = 0;
    }
    CHECK(g_veh_code == TEST_SEH_CODE && out == NULL, "H14G-47 AmdExtD3DCreateInterface SEH ok");
}
#endif

/* ================================================================== DXCore & AvRt sanity (H14G-46) */

DEFINE_GUID(IID_IDXCoreAdapterFactory_, 0x78ee5945, 0xc36e, 0x4b13, 0xa6, 0x69, 0x00, 0x5d, 0xd1, 0x1c, 0x0f, 0x06);

static void test_dxcore_avrt(void)
{
    HMODULE dx = LoadLibraryA("dxcore.dll");
    if (dx) {
        typedef HRESULT (WINAPI *pfn_dxc)(REFIID, void **);
        pfn_dxc pCreate = (pfn_dxc)(void *)GetProcAddress(dx, "DXCoreCreateAdapterFactory");
        if (pCreate) {
            IUnknown *fac = NULL;
            HRESULT hr = pCreate(&IID_IDXCoreAdapterFactory_, (void **)&fac);
            CHECK(hr == S_OK && fac != NULL, "H14G-46 DXCoreCreateAdapterFactory hr=0x%08lx", (unsigned long)hr);
            if (fac) fac->lpVtbl->Release(fac);
        }
    }
    HMODULE av = LoadLibraryA("avrt.dll");
    if (av) {
        typedef BOOL (WINAPI *pfn_tog)(HANDLE *, PLARGE_INTEGER, GUID *, PLARGE_INTEGER, LPCWSTR);
        typedef BOOL (WINAPI *pfn_del)(HANDLE);
        pfn_tog pCreate = (pfn_tog)(void *)GetProcAddress(av, "AvRtCreateThreadOrderingGroupExW");
        pfn_del pDel = (pfn_del)(void *)GetProcAddress(av, "AvRtDeleteThreadOrderingGroup");
        if (pCreate && pDel) {
            HANDLE h = NULL;
            LARGE_INTEGER period;
            period.QuadPart = 100000; /* 10 ms */
            GUID gid;
            memset(&gid, 0, sizeof gid);
            BOOL ok = pCreate(&h, &period, &gid, NULL, L"Audio");
            CHECK(ok && h != NULL, "H14G-46 AvRtCreateThreadOrderingGroupExW ok=%d err=%lu", ok, (unsigned long)GetLastError());
            if (ok && h) CHECK(pDel(h), "AvRtDeleteThreadOrderingGroup");
        }
    }
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_rw_nx    = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_noaccess && g_rw_nx, "VirtualAlloc helpers");
    if (!g_noaccess || !g_rw_nx) return 1;

    PVOID vh = AddVectoredExceptionHandler(1, test_veh);
    test_dstorage();
    test_dxva2();
    test_directml();
#ifdef _WIN64
    test_amd_gpu();
#endif
    test_dxcore_avrt();
    if (vh) RemoveVectoredExceptionHandler(vh);

    VirtualFree(g_noaccess, 0, MEM_RELEASE);
    VirtualFree(g_rw_nx, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_H14G_DSTORAGE_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H14G_DSTORAGE_1440 OK\n");
    return 0;
}
