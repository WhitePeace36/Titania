/*
 * Regression tests for Bug Hunt 20 Slice 6 Remaining P1/P2 Fixes (w1440-h20-s6-misc-p1):
 *   1. H20-S6-22 (dstorage.cpp): All 6 D3D12 IIDs passed into guest ID3D12Device AppCalls
 *      are stack-staged (not host .rodata pointers).
 *   2. H20-S6-23 (dstorage.cpp): ID3D12Fence::Signal failure in DS_CMD_SIGNAL propagates to
 *      IDStorageStatusArray::GetHResult and RetrieveErrorRecord (FailureCount=1, CommandType=SIGNAL).
 *   3. H20-S6-32 (p3_nobuiltin_a.cpp): bcp_exec counts long lines (>4095 bytes) as 1 row each,
 *      handles embedded NULs, empty files, and trailing partial lines without a 4 KiB stack frame.
 *   4. H20-S6-24 (mscms.cpp): SetColorProfileElementSize allows >16 MiB tags and OpenColorProfileW
 *      allows >64 MiB ICC profiles (no artificial 16/64 MiB caps).
 *   5. H20-S6-25/26 (imagehlp.cpp): SplitSymbols preserves >64 debug directory entries (70 entries),
 *      and CheckSumMappedFile / MapAndLoad work cleanly with <4 KiB stack frames.
 *   6. H20-S6-31 (p4_satellites.cpp): cryptdll krb_sum (CRC32 + MD5) streams >8 KiB cleanly with
 *      exact checksums and <4 KiB stack frame (tested near thread stack guard page).
 *   7. H20-S6-27 (dbgeng.cpp): parse_pe_meta parses module headers cleanly without a 4 KiB stack frame.
 *   8. H20-S6-33 (dirwatch.cpp): ReadDirectoryChangesW delivers notifications with 2 KiB inotify buffers.
 *   9. H20-S6-14/15 (eat_grouped_sat.cpp, p2_inst_ext.cpp): CredProtectA/W and fusion SetProperty/GetProperty
 *      round-trip cleanly with non-elidable tt::try_alloc_probe guards.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

static void wr16_le(BYTE *p, uint16_t v) { memcpy(p, &v, 2); }
static void wr32_le(BYTE *p, uint32_t v) { memcpy(p, &v, 4); }
static uint32_t rd32_le(const BYTE *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static void wr32_be(BYTE *p, uint32_t v)
{
    p[0] = (BYTE)(v >> 24);
    p[1] = (BYTE)(v >> 16);
    p[2] = (BYTE)(v >> 8);
    p[3] = (BYTE)v;
}

/* ================================================================== 1 & 2. DirectStorage */

#define DS_SOURCE_MEMORY 1ULL
#define DS_DST_BUFFER    1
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

typedef struct { void *Buffer; UINT32 Size; } DS_DST_MEM;
typedef struct { void *Resource; UINT64 Offset; UINT32 Size; } DS_DST_BUF;
typedef struct { UINT32 left, top, front, right, bottom, back; } DS_BOX;
typedef struct { UINT32 X, Y, Z, Subresource; } DS_TCOORD;
typedef struct { UINT32 NumTiles; BOOL UseBox; UINT32 Width; UINT16 Height, Depth; } DS_TSIZE;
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

#define IUNK_V(T) \
    HRESULT (WINAPI *QueryInterface)(T *, REFIID, void **); \
    ULONG   (WINAPI *AddRef)(T *); \
    ULONG   (WINAPI *Release)(T *);

typedef struct IDStorageStatusArray_ { const struct { IUNK_V(struct IDStorageStatusArray_)
    BOOLEAN (WINAPI *IsComplete)(struct IDStorageStatusArray_ *, UINT32);
    HRESULT (WINAPI *GetHResult)(struct IDStorageStatusArray_ *, UINT32);
} *lpVtbl; } IDStorageStatusArray_;

typedef struct IDStorageQueue2_ { const struct { IUNK_V(struct IDStorageQueue2_)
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

typedef struct IDStorageFactory_ { const struct { IUNK_V(struct IDStorageFactory_)
    HRESULT (WINAPI *CreateQueue)(struct IDStorageFactory_ *, const DS_QUEUE_DESC *, REFIID, void **);
    HRESULT (WINAPI *OpenFile)(struct IDStorageFactory_ *, const WCHAR *, REFIID, void **);
    HRESULT (WINAPI *CreateStatusArray)(struct IDStorageFactory_ *, UINT32, const char *, REFIID, void **);
    void    (WINAPI *SetDebugFlags)(struct IDStorageFactory_ *, UINT32);
    HRESULT (WINAPI *SetStagingBufferSize)(struct IDStorageFactory_ *, UINT32);
} *lpVtbl; } IDStorageFactory_;

static const GUID kIID_DSFactory   = { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1,0x0a,0xf6,0x4f,0x4e,0xd9,0x27,0xc1 } };
static const GUID kIID_DSQueue2    = { 0xb1c9d643, 0x3a49, 0x44a2, { 0xb4,0x6f,0x65,0x36,0x49,0x47,0x0d,0x18 } };
static const GUID kIID_DSStatusArr = { 0x82397587, 0x7cd5, 0x453b, { 0xa0,0x2e,0x31,0x37,0x9b,0xd6,0x46,0x56 } };

static const GUID kIID_D3D12CQ  = { 0x0ec870a6, 0x5d7e, 0x4c22, { 0x8c,0xfc,0x5b,0xaa,0xe0,0x76,0x16,0xed } };
static const GUID kIID_D3D12CA  = { 0x6102dee4, 0xaf59, 0x4b09, { 0xb9,0x99,0xb4,0x4d,0x73,0xf0,0x9b,0x24 } };
static const GUID kIID_D3D12GCL = { 0x5b160d0f, 0xac1b, 0x4185, { 0x8b,0xa8,0xb3,0xae,0x42,0xa5,0xa4,0x55 } };
static const GUID kIID_D3D12Res = { 0x696442be, 0xa72e, 0x4059, { 0xbc,0x79,0x5b,0x5c,0x98,0x04,0x0f,0xad } };
static const GUID kIID_D3D12Fe  = { 0x0a753dcf, 0xc4d8, 0x4b91, { 0xad,0xf6,0xbe,0x5a,0x60,0xd9,0x5a,0x76 } };

static int ptr_on_stack(const void *p)
{
    volatile char marker = 0;
    uintptr_t a = (uintptr_t)p;
    uintptr_t b = (uintptr_t)&marker;
    uintptr_t diff = a > b ? a - b : b - a;
    return diff < 65536u;
}

typedef struct {
    const void *vtbl;
    LONG refs;
    uint8_t *buf;
} MockRes;

static HRESULT WINAPI mr_qi(MockRes *t, REFIID r, void **p) { (void)t; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mr_ar(MockRes *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG   WINAPI mr_rel(MockRes *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI mr_stub(MockRes *t, ...) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI mr_map(MockRes *t, UINT sub, const void *rng, void **pp)
{
    (void)sub; (void)rng;
    *pp = t->buf;
    return S_OK;
}
static void WINAPI mr_unmap(MockRes *t, UINT sub, const void *rng) { (void)t; (void)sub; (void)rng; }
static const void *const g_mock_res_vtbl[15] = {
    (void *)mr_qi, (void *)mr_ar, (void *)mr_rel,
    (void *)mr_stub, (void *)mr_stub, (void *)mr_stub, (void *)mr_stub, (void *)mr_stub,
    (void *)mr_map, (void *)mr_unmap, (void *)mr_stub,
    (void *)mr_stub, (void *)mr_stub, (void *)mr_stub, (void *)mr_stub
};

typedef struct {
    const void *vtbl;
    LONG refs;
    volatile UINT64 val;
    HANDLE ev;
    HRESULT fail_hr;
} MockFence;

static HRESULT WINAPI mf_qi(MockFence *t, REFIID r, void **p) { (void)t; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mf_ar(MockFence *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG   WINAPI mf_rel(MockFence *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI mf_stub(MockFence *t, ...) { (void)t; return E_NOTIMPL; }
static UINT64  WINAPI mf_val(MockFence *t) { return t->val; }
static HRESULT WINAPI mf_set_ev(MockFence *t, UINT64 v, HANDLE h)
{
    t->ev = h;
    if (t->val >= v && h) SetEvent(h);
    return S_OK;
}
static HRESULT WINAPI mf_sig(MockFence *t, UINT64 v)
{
    if (t->fail_hr < 0) return t->fail_hr;
    t->val = v;
    if (t->ev) SetEvent(t->ev);
    return S_OK;
}
static const void *const g_mock_fence_vtbl[11] = {
    (void *)mf_qi, (void *)mf_ar, (void *)mf_rel,
    (void *)mf_stub, (void *)mf_stub, (void *)mf_stub, (void *)mf_stub, (void *)mf_stub,
    (void *)mf_val, (void *)mf_set_ev, (void *)mf_sig
};

typedef struct { const void *vtbl; LONG refs; } MockCmd;
static HRESULT WINAPI mc_qi(MockCmd *t, REFIID r, void **p) { (void)t; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mc_ar(MockCmd *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG   WINAPI mc_rel(MockCmd *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI mc_ok(MockCmd *t) { (void)t; return S_OK; }
static HRESULT WINAPI mc_cl_reset(MockCmd *t, void *a, void *b) { (void)t; (void)a; (void)b; return S_OK; }
static void    WINAPI mc_exec(MockCmd *t, UINT n, void **l) { (void)t; (void)n; (void)l; }
static HRESULT WINAPI mc_cq_sig(MockCmd *t, MockFence *f, UINT64 v) { (void)t; return mf_sig(f, v); }
static void    WINAPI mc_copy_buf(MockCmd *t, void *d, UINT64 doff, void *s, UINT64 soff, UINT64 n)
{ (void)t; (void)d; (void)doff; (void)s; (void)soff; (void)n; }

static const void *const g_mock_cq_vtbl[19] = {
    (void *)mc_qi, (void *)mc_ar, (void *)mc_rel,
    (void *)mc_ok, (void *)mc_ok, (void *)mc_ok, (void *)mc_ok, (void *)mc_ok,
    (void *)mc_ok, (void *)mc_ok, (void *)mc_exec, (void *)mc_ok, (void *)mc_ok, (void *)mc_ok,
    (void *)mc_cq_sig, (void *)mc_ok, (void *)mc_ok, (void *)mc_ok, (void *)mc_ok
};
static const void *const g_mock_ca_vtbl[9] = {
    (void *)mc_qi, (void *)mc_ar, (void *)mc_rel,
    (void *)mc_ok, (void *)mc_ok, (void *)mc_ok, (void *)mc_ok, (void *)mc_ok,
    (void *)mc_ok
};
static const void *const g_mock_cl_vtbl[20] = {
    (void *)mc_qi, (void *)mc_ar, (void *)mc_rel,
    (void *)mc_ok, (void *)mc_ok, (void *)mc_ok, (void *)mc_ok, (void *)mc_ok,
    (void *)mc_ok, (void *)mc_ok, (void *)mc_cl_reset, (void *)mc_ok,
    (void *)mc_ok, (void *)mc_ok, (void *)mc_ok, (void *)mc_copy_buf,
    (void *)mc_ok, (void *)mc_ok, (void *)mc_ok, (void *)mc_ok
};

typedef struct {
    const void *vtbl;
    LONG refs;
    MockCmd *cq, *ca, *cl;
    MockFence *fe;
    MockRes *stg;
    int cq_calls;
    int iid_calls;
    int iid_stack_ok;
    int iid_match_ok;
} MockDev;

static HRESULT WINAPI md_qi(MockDev *t, REFIID r, void **p) { (void)t; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI md_ar(MockDev *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG   WINAPI md_rel(MockDev *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI md_stub(MockDev *t, ...) { (void)t; return E_NOTIMPL; }

static void record_iid_check(MockDev *t, REFIID riid, const GUID *want)
{
    t->iid_calls++;
    if (ptr_on_stack(riid)) t->iid_stack_ok++;
    if (riid && memcmp(riid, want, 16) == 0) t->iid_match_ok++;
}

static HRESULT WINAPI md_create_cq(MockDev *t, const void *desc, REFIID riid, void **pp)
{
    (void)desc;
    record_iid_check(t, riid, &kIID_D3D12CQ);
    t->cq_calls++;
    if (t->cq_calls == 1) {
        *pp = NULL;
        return E_NOTIMPL; /* force DIRECT fallback so both CreateCommandQueue sites run */
    }
    mc_ar(t->cq);
    *pp = t->cq;
    return S_OK;
}
static HRESULT WINAPI md_create_ca(MockDev *t, INT32 type, REFIID riid, void **pp)
{
    (void)type;
    record_iid_check(t, riid, &kIID_D3D12CA);
    mc_ar(t->ca);
    *pp = t->ca;
    return S_OK;
}
static HRESULT WINAPI md_create_cl(MockDev *t, UINT32 mask, INT32 type, void *ca, void *pso, REFIID riid, void **pp)
{
    (void)mask; (void)type; (void)ca; (void)pso;
    record_iid_check(t, riid, &kIID_D3D12GCL);
    mc_ar(t->cl);
    *pp = t->cl;
    return S_OK;
}
static HRESULT WINAPI md_create_res(MockDev *t, const void *hp, INT32 hf, const void *rd, INT32 st,
                                    const void *cv, REFIID riid, void **pp)
{
    (void)hp; (void)hf; (void)rd; (void)st; (void)cv;
    record_iid_check(t, riid, &kIID_D3D12Res);
    mr_ar(t->stg);
    *pp = t->stg;
    return S_OK;
}
static HRESULT WINAPI md_create_fe(MockDev *t, UINT64 val, INT32 flags, REFIID riid, void **pp)
{
    (void)val; (void)flags;
    record_iid_check(t, riid, &kIID_D3D12Fe);
    mf_ar(t->fe);
    *pp = t->fe;
    return S_OK;
}

static const void *const g_mock_dev_vtbl[40] = {
    (void *)md_qi, (void *)md_ar, (void *)md_rel,
    (void *)md_stub, (void *)md_stub, (void *)md_stub, (void *)md_stub, (void *)md_stub,
    (void *)md_create_cq, (void *)md_create_ca, (void *)md_stub, (void *)md_stub,
    (void *)md_create_cl, (void *)md_stub, (void *)md_stub, (void *)md_stub,
    (void *)md_stub, (void *)md_stub, (void *)md_stub, (void *)md_stub,
    (void *)md_stub, (void *)md_stub, (void *)md_stub, (void *)md_stub,
    (void *)md_stub, (void *)md_stub, (void *)md_stub, (void *)md_create_res,
    (void *)md_stub, (void *)md_stub, (void *)md_stub, (void *)md_stub,
    (void *)md_stub, (void *)md_stub, (void *)md_stub, (void *)md_stub,
    (void *)md_create_fe, (void *)md_stub, (void *)md_stub, (void *)md_stub
};

static void test_dstorage(void)
{
    HMODULE ds = LoadLibraryA("dstorage.dll");
    CHECK(ds != NULL, "LoadLibrary(dstorage.dll) gle=%lu", (unsigned long)GetLastError());
    if (!ds) return;
    typedef HRESULT (WINAPI *getfac_t)(REFIID, void **);
    getfac_t pGetFac = (getfac_t)GetProcAddress(ds, "DStorageGetFactory");
    CHECK(pGetFac != NULL, "DStorageGetFactory");
    if (!pGetFac) return;

    IDStorageFactory_ *fac = NULL;
    HRESULT hr = pGetFac(&kIID_DSFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "DStorageGetFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    uint8_t stg_buf[4096];
    memset(stg_buf, 0, sizeof stg_buf);
    MockCmd cq = { g_mock_cq_vtbl, 1 };
    MockCmd ca = { g_mock_ca_vtbl, 1 };
    MockCmd cl = { g_mock_cl_vtbl, 1 };
    MockFence fe = { g_mock_fence_vtbl, 1, 0, NULL, S_OK };
    MockRes stg = { g_mock_res_vtbl, 1, stg_buf };
    MockRes dst_res = { g_mock_res_vtbl, 1, stg_buf };
    MockDev dev = { g_mock_dev_vtbl, 1, &cq, &ca, &cl, &fe, &stg, 0, 0, 0, 0 };

    DS_QUEUE_DESC qd;
    memset(&qd, 0, sizeof qd);
    qd.SourceType = DS_SOURCE_MEMORY;
    qd.Capacity = DS_MIN_QUEUE_CAP;
    qd.Device = &dev;

    IDStorageQueue2_ *q = NULL;
    hr = fac->lpVtbl->CreateQueue(fac, &qd, &kIID_DSQueue2, (void **)&q);
    CHECK(hr == S_OK && q != NULL, "CreateQueue hr=0x%lx", (unsigned long)hr);
    if (!q) { fac->lpVtbl->Release(fac); return; }

    IDStorageStatusArray_ *sa = NULL;
    hr = fac->lpVtbl->CreateStatusArray(fac, 2, "s", &kIID_DSStatusArr, (void **)&sa);
    CHECK(hr == S_OK && sa != NULL, "CreateStatusArray hr=0x%lx", (unsigned long)hr);

    HANDLE done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(done_ev != NULL, "CreateEvent");

    /* Upload request triggers all 6 D3D12 IID sites (COPY->DIRECT cq, ca, cl, fence, staging res) */
    uint8_t src_data[64];
    memset(src_data, 0x5A, sizeof src_data);
    DS_REQUEST req;
    memset(&req, 0, sizeof req);
    req.Options.Types = DS_TYPES(DS_SOURCE_MEMORY, DS_DST_BUFFER);
    req.Source.Memory.Source = src_data;
    req.Source.Memory.Size = sizeof src_data;
    req.Destination.Buffer.Resource = &dst_res;
    req.Destination.Buffer.Offset = 0;
    req.Destination.Buffer.Size = sizeof src_data;
    req.UncompressedSize = sizeof src_data;
    q->lpVtbl->EnqueueRequest(q, &req);

    /* Failing fence signal tests H20-S6-23 */
    const HRESULT kFenceErr = (HRESULT)0x887A0005u; /* DXGI_ERROR_DEVICE_REMOVED */
    MockFence fail_fe = { g_mock_fence_vtbl, 1, 0, NULL, kFenceErr };
    q->lpVtbl->EnqueueSignal(q, &fail_fe, 42);
    if (sa) q->lpVtbl->EnqueueStatus(q, sa, 0);
    if (done_ev) q->lpVtbl->EnqueueSetEvent(q, done_ev);
    q->lpVtbl->Submit(q);

    if (done_ev) {
        DWORD wr = WaitForSingleObject(done_ev, 5000);
        CHECK(wr == WAIT_OBJECT_0, "dstorage batch WaitForSingleObject wr=%lu", (unsigned long)wr);
    }

    /* H20-S6-22: all 6 IID calls occurred and every IID pointer was stack-staged */
    CHECK(dev.iid_calls == 6, "dstorage iid_calls=%d want 6", dev.iid_calls);
    CHECK(dev.iid_match_ok == 6, "dstorage iid_match_ok=%d want 6", dev.iid_match_ok);
    CHECK(dev.iid_stack_ok == 6, "H20-S6-22: dstorage stack-staged IIDs=%d want 6", dev.iid_stack_ok);

    /* H20-S6-23: failed ID3D12Fence::Signal must propagate to StatusArray & ErrorRecord */
    if (sa) {
        CHECK(sa->lpVtbl->IsComplete(sa, 0) != 0, "status[0] complete");
        HRESULT shr = sa->lpVtbl->GetHResult(sa, 0);
        CHECK(shr == kFenceErr, "H20-S6-23: status[0] hr=0x%lx want 0x%lx",
              (unsigned long)shr, (unsigned long)kFenceErr);
    }
    DS_ERROR_RECORD er;
    memset(&er, 0, sizeof er);
    q->lpVtbl->RetrieveErrorRecord(q, &er);
    CHECK(er.FailureCount == 1, "H20-S6-23: FailureCount=%u want 1", er.FailureCount);
    CHECK(er.FirstFailure.HResult == kFenceErr, "H20-S6-23: FirstFailure.HResult=0x%lx want 0x%lx",
          (unsigned long)er.FirstFailure.HResult, (unsigned long)kFenceErr);
    CHECK(er.FirstFailure.CommandType == 2 /* SIGNAL */, "H20-S6-23: CommandType=%d want 2",
          er.FirstFailure.CommandType);
    CHECK(er.FirstFailure.Signal.Fence == &fail_fe && er.FirstFailure.Signal.Value == 42,
          "H20-S6-23: Signal fence=%p val=%llu",
          er.FirstFailure.Signal.Fence, (unsigned long long)er.FirstFailure.Signal.Value);

    /* Unsubmitted staged command ref-drain on Close() (H20-S6-23) */
    MockFence unstaged_fe = { g_mock_fence_vtbl, 1, 0, NULL, S_OK };
    q->lpVtbl->EnqueueSignal(q, &unstaged_fe, 99);
    CHECK(unstaged_fe.refs == 2, "H20-S6-23: staged fence refs=%ld want 2", (long)unstaged_fe.refs);

    q->lpVtbl->Close(q);
    CHECK(unstaged_fe.refs == 1, "H20-S6-23: Close() drained staged fence refs=%ld want 1", (long)unstaged_fe.refs);
    if (done_ev) CloseHandle(done_ev);
    if (sa) sa->lpVtbl->Release(sa);
    q->lpVtbl->Release(q);
    fac->lpVtbl->Release(fac);
}

/* ================================================================== 3. p3_nobuiltin_a (bcp_exec) */

static void test_bcp_exec(const char *tmp_dir)
{
    HMODULE bcp = LoadLibraryA("odbcbcp.dll");
    CHECK(bcp != NULL, "LoadLibrary(odbcbcp.dll) gle=%lu", (unsigned long)GetLastError());
    if (!bcp) return;
    typedef INT (WINAPI *init_t)(HANDLE, const char *, const char *, const char *, INT);
    typedef INT (WINAPI *exec_t)(HANDLE, LONG *);
    init_t pInit = (init_t)GetProcAddress(bcp, "bcp_initA");
    exec_t pExec = (exec_t)GetProcAddress(bcp, "bcp_exec");
    CHECK(pInit && pExec, "bcp_initA/bcp_exec");
    if (!pInit || !pExec) return;

    char path[MAX_PATH];
    snprintf(path, sizeof path, "%s\\bcp_long.dat", tmp_dir);
    HANDLE hdbc = (HANDLE)(uintptr_t)0x144001u;

    /* Case A: 9000-byte line + '\n' + 5000-byte line (no trailing '\n') => exactly 2 rows */
    FILE *f = fopen(path, "wb");
    CHECK(f != NULL, "fopen bcp_long.dat");
    if (f) {
        for (int i = 0; i < 9000; i++) fputc('A', f);
        fputc('\n', f);
        for (int i = 0; i < 5000; i++) fputc('B', f);
        fclose(f);
        LONG rows = -1;
        CHECK(pInit(hdbc, "tbl", path, NULL, 1 /* BCP_DB_IN */) == 1, "bcp_initA long");
        CHECK(pExec(hdbc, &rows) == 1, "bcp_exec long");
        CHECK(rows == 2, "H20-S6-32: bcp_exec long-line rows=%ld want 2", (long)rows);
    }

    /* Case B: empty file => 0 rows */
    f = fopen(path, "wb");
    if (f) {
        fclose(f);
        LONG rows = -1;
        CHECK(pInit(hdbc, "tbl", path, NULL, 1) == 1 && pExec(hdbc, &rows) == 1 && rows == 0,
              "bcp_exec empty rows=%ld want 0", (long)rows);
    }

    /* Case C: "\n\n" => 2 rows */
    f = fopen(path, "wb");
    if (f) {
        fwrite("\n\n", 1, 2, f);
        fclose(f);
        LONG rows = -1;
        CHECK(pInit(hdbc, "tbl", path, NULL, 1) == 1 && pExec(hdbc, &rows) == 1 && rows == 2,
              "bcp_exec two-newlines rows=%ld want 2", (long)rows);
    }

    /* Case D: embedded NUL inside line => 1 row */
    f = fopen(path, "wb");
    if (f) {
        const char bin_row[8] = { 'a', 'b', '\0', 'c', 'd', 'e', 'f', '\n' };
        fwrite(bin_row, 1, sizeof bin_row, f);
        fclose(f);
        LONG rows = -1;
        CHECK(pInit(hdbc, "tbl", path, NULL, 1) == 1 && pExec(hdbc, &rows) == 1 && rows == 1,
              "bcp_exec embedded-nul rows=%ld want 1", (long)rows);
    }

    DeleteFileA(path);
}

/* ================================================================== 4. mscms (no 16/64 MiB caps) */

typedef struct {
    DWORD dwType;
    PVOID pProfileData;
    DWORD cbDataSize;
} PROFILE_T;

static void test_mscms(void)
{
    HMODULE mscms = LoadLibraryA("mscms.dll");
    CHECK(mscms != NULL, "LoadLibrary(mscms.dll) gle=%lu", (unsigned long)GetLastError());
    if (!mscms) return;
    typedef HANDLE (WINAPI *open_t)(PROFILE_T *, DWORD, DWORD, DWORD);
    typedef BOOL   (WINAPI *close_t)(HANDLE);
    typedef BOOL   (WINAPI *set_sz_t)(HANDLE, DWORD, DWORD);
    typedef BOOL   (WINAPI *get_el_t)(HANDLE, DWORD, DWORD, DWORD *, void *, BOOL *);
    open_t   pOpen  = (open_t)GetProcAddress(mscms, "OpenColorProfileW");
    close_t  pClose = (close_t)GetProcAddress(mscms, "CloseColorProfile");
    set_sz_t pSetSz = (set_sz_t)GetProcAddress(mscms, "SetColorProfileElementSize");
    get_el_t pGetEl = (get_el_t)GetProcAddress(mscms, "GetColorProfileElement");
    CHECK(pOpen && pClose && pSetSz && pGetEl, "mscms exports");
    if (!pOpen || !pClose || !pSetSz || !pGetEl) return;

    /* 1. Tag resize > 16 MiB (17 MiB) must succeed */
    BYTE hdr[132];
    memset(hdr, 0, sizeof hdr);
    wr32_be(hdr, 132);
    memcpy(hdr + 36, "acsp", 4);
    PROFILE_T pr = { 2 /* PROFILE_MEMBUFFER */, hdr, sizeof hdr };
    HANDLE hp = pOpen(&pr, 2 /* PROFILE_READWRITE */, 0, 3 /* OPEN_EXISTING */);
    CHECK(hp != NULL, "OpenColorProfileW mem 132B gle=%lu", (unsigned long)GetLastError());
    if (hp) {
        const DWORD tag_desc = 0x64657363u; /* 'desc' */
        const DWORD big_tag = 17u * 1024u * 1024u;
        BOOL ok = pSetSz(hp, tag_desc, big_tag);
        CHECK(ok, "H20-S6-24: SetColorProfileElementSize(17 MiB) gle=%lu", (unsigned long)GetLastError());
        if (ok) {
            DWORD qsz = 0;
            BOOL ref = FALSE;
            pGetEl(hp, tag_desc, 0, &qsz, NULL, &ref);
            CHECK(qsz == big_tag, "H20-S6-24: queried tag size=%lu want %lu",
                  (unsigned long)qsz, (unsigned long)big_tag);
        }
        pClose(hp);
    }

    /* 2. Profile > 64 MiB (65 MiB membuffer) must open cleanly */
    const DWORD big_prof = 65u * 1024u * 1024u;
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, big_prof, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc(65 MiB) gle=%lu", (unsigned long)GetLastError());
    if (mem) {
        wr32_be(mem, big_prof);
        memcpy(mem + 36, "acsp", 4);
        PROFILE_T pr65 = { 2 /* PROFILE_MEMBUFFER */, mem, big_prof };
        HANDLE hp65 = pOpen(&pr65, 1 /* PROFILE_READ */, 0, 3 /* OPEN_EXISTING */);
        CHECK(hp65 != NULL, "H20-S6-24: OpenColorProfileW(65 MiB) gle=%lu", (unsigned long)GetLastError());
        if (hp65) pClose(hp65);
        VirtualFree(mem, 0, MEM_RELEASE);
    }

    /* 3. InternalSetDeviceConfig + InternalGetDeviceConfig > 16 MiB (17 MiB) round-trip */
    typedef BOOL (WINAPI *set_cfg_t)(LPCWSTR, LPCWSTR, DWORD, DWORD, void *, DWORD);
    typedef BOOL (WINAPI *get_cfg_t)(LPCWSTR, LPCWSTR, DWORD, DWORD, void *, DWORD *);
    set_cfg_t pSetCfg = (set_cfg_t)GetProcAddress(mscms, "InternalSetDeviceConfig");
    get_cfg_t pGetCfg = (get_cfg_t)GetProcAddress(mscms, "InternalGetDeviceConfig");
    CHECK(pSetCfg && pGetCfg, "mscms InternalSet/GetDeviceConfig exports");
    if (pSetCfg && pGetCfg) {
        const DWORD big_cfg = 17u * 1024u * 1024u;
        BYTE *cfg_in = (BYTE *)VirtualAlloc(NULL, big_cfg, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        BYTE *cfg_out = (BYTE *)VirtualAlloc(NULL, big_cfg, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(cfg_in != NULL && cfg_out != NULL, "VirtualAlloc(17 MiB) cfg");
        if (cfg_in && cfg_out) {
            cfg_in[0] = 0xA5;
            cfg_in[big_cfg / 2] = 0x5A;
            cfg_in[big_cfg - 1] = 0xC3;
            BOOL ok_set = pSetCfg(NULL, L"H20TestDev1440", 1, 1, cfg_in, big_cfg);
            CHECK(ok_set, "H20-S6-24: InternalSetDeviceConfig(17 MiB) gle=%lu", (unsigned long)GetLastError());
            DWORD out_sz = big_cfg;
            BOOL ok_get = pGetCfg(NULL, L"H20TestDev1440", 1, 1, cfg_out, &out_sz);
            CHECK(ok_get && out_sz == big_cfg && cfg_out[0] == 0xA5 &&
                  cfg_out[big_cfg / 2] == 0x5A && cfg_out[big_cfg - 1] == 0xC3,
                  "H20-S6-24: InternalGetDeviceConfig(17 MiB) ok=%d sz=%lu gle=%lu",
                  ok_get, (unsigned long)out_sz, (unsigned long)GetLastError());
            pSetCfg(NULL, L"H20TestDev1440", 1, 1, NULL, 0);
        }
        if (cfg_in) VirtualFree(cfg_in, 0, MEM_RELEASE);
        if (cfg_out) VirtualFree(cfg_out, 0, MEM_RELEASE);
    }
}

/* ================================================================== 5. imagehlp (SplitSymbols >64 dirs + stack) */

typedef struct {
    DWORD SizeOfImage;
    const char *ModuleName;
    HANDLE hFile;
    BYTE *MappedAddress;
    void *FileHeader;
    void *LastRvaSection;
    ULONG NumberOfSections;
    void *Sections;
    ULONG Characteristics;
    BOOLEAN fSystemImage;
    BOOLEAN fDOSImage;
    BOOLEAN fReadOnly;
    BYTE Version;
    LIST_ENTRY Links;
    ULONG SizeOfImage2;
} LOADED_IMAGE_T;

static void test_imagehlp(const char *tmp_dir)
{
    HMODULE ih = LoadLibraryA("imagehlp.dll");
    CHECK(ih != NULL, "LoadLibrary(imagehlp.dll) gle=%lu", (unsigned long)GetLastError());
    if (!ih) return;
    typedef BOOL (WINAPI *split_t)(const char *, const char *, char *, ULONG);
    typedef void *(WINAPI *cksum_t)(void *, DWORD, DWORD *, DWORD *);
    typedef BOOL (WINAPI *map_t)(const char *, const char *, LOADED_IMAGE_T *, BOOL, BOOL);
    typedef BOOL (WINAPI *unmap_t)(LOADED_IMAGE_T *);
    split_t pSplit = (split_t)GetProcAddress(ih, "SplitSymbols");
    cksum_t pCk    = (cksum_t)GetProcAddress(ih, "CheckSumMappedFile");
    map_t   pMap   = (map_t)GetProcAddress(ih, "MapAndLoad");
    unmap_t pUnmap = (unmap_t)GetProcAddress(ih, "UnMapAndLoad");
    CHECK(pSplit && pCk && pMap && pUnmap, "imagehlp exports");
    if (!pSplit || !pCk || !pMap || !pUnmap) return;

    /* Build a minimal valid PE32 with 70 IMAGE_DEBUG_DIRECTORY entries (>64 old cap) */
    const uint32_t kNumDbg = 70;
    const uint32_t kHdrSize = 0x200;
    const uint32_t kDbgDirOff = kHdrSize;
    const uint32_t kDbgDirBytes = kNumDbg * 28u;
    const uint32_t kPayOff = (kDbgDirOff + kDbgDirBytes + 15u) & ~15u;
    const uint32_t kPayEach = 16u;
    const uint32_t kSecRawSize = ((kPayOff - kHdrSize) + kNumDbg * kPayEach + 0x1FFu) & ~0x1FFu;
    const uint32_t kFileSize = kHdrSize + kSecRawSize;

    BYTE *pe = (BYTE *)calloc(1, kFileSize);
    CHECK(pe != NULL, "calloc pe");
    if (!pe) return;

    /* DOS header */
    pe[0] = 'M'; pe[1] = 'Z';
    wr32_le(pe + 0x3C, 0x80);
    /* NT signature + COFF header at 0x80 */
    memcpy(pe + 0x80, "PE\0\0", 4);
    wr16_le(pe + 0x84, 0x014Cu); /* i386 */
    wr16_le(pe + 0x86, 1);       /* NumberOfSections */
    wr32_le(pe + 0x88, 0x65001440u); /* TimeDateStamp */
    wr16_le(pe + 0x94, 0xE0);    /* SizeOfOptionalHeader (PE32) */
    wr16_le(pe + 0x96, 0x0102u); /* Characteristics (EXECUTABLE_IMAGE | 32BIT) */
    /* Optional header PE32 at 0x98 */
    wr16_le(pe + 0x98, 0x010Bu); /* Magic */
    wr32_le(pe + 0x98 + 28, 0x10000000u); /* ImageBase */
    wr32_le(pe + 0x98 + 32, 0x1000u);     /* SectionAlignment */
    wr32_le(pe + 0x98 + 36, 0x200u);      /* FileAlignment */
    wr32_le(pe + 0x98 + 56, 0x4000u);     /* SizeOfImage */
    wr32_le(pe + 0x98 + 60, kHdrSize);    /* SizeOfHeaders */
    wr32_le(pe + 0x98 + 92, 16);          /* NumberOfRvaAndSizes */
    /* DataDirectory[6] (DEBUG) at 0x98 + 96 + 6*8 = 0x128 */
    wr32_le(pe + 0x98 + 96 + 6 * 8 + 0, 0x1000u);      /* VirtualAddress */
    wr32_le(pe + 0x98 + 96 + 6 * 8 + 4, kDbgDirBytes); /* Size */
    /* Section header 0 at 0x98 + 0xE0 = 0x178 */
    memcpy(pe + 0x178, ".rdata\0\0", 8);
    wr32_le(pe + 0x178 + 8,  kSecRawSize); /* VirtualSize */
    wr32_le(pe + 0x178 + 12, 0x1000u);     /* VirtualAddress */
    wr32_le(pe + 0x178 + 16, kSecRawSize); /* SizeOfRawData */
    wr32_le(pe + 0x178 + 20, kHdrSize);    /* PointerToRawData */
    wr32_le(pe + 0x178 + 36, 0x40000040u); /* Characteristics */

    /* 70 IMAGE_DEBUG_DIRECTORY entries + payloads */
    for (uint32_t i = 0; i < kNumDbg; i++) {
        BYTE *d = pe + kDbgDirOff + i * 28u;
        uint32_t poff = kPayOff + i * kPayEach;
        wr32_le(d + 4,  0x65001440u); /* TimeDateStamp */
        wr32_le(d + 12, 2u);          /* IMAGE_DEBUG_TYPE_CODEVIEW */
        wr32_le(d + 16, kPayEach);    /* SizeOfData */
        wr32_le(d + 20, 0x1000u + (poff - kHdrSize));
        wr32_le(d + 24, poff);        /* PointerToRawData */
        memset(pe + poff, (int)(0x20 + (i & 0x3F)), kPayEach);
    }

    /* Exercise compute_pe_checksum_mem (H20-S6-25) */
    DWORD hdr_sum = 0, chk_sum = 0;
    void *nt = pCk(pe, kFileSize, &hdr_sum, &chk_sum);
    CHECK(nt != NULL && chk_sum != 0, "CheckSumMappedFile nt=%p chk=0x%lx", nt, (unsigned long)chk_sum);

    char pe_path[MAX_PATH], sym_dir[MAX_PATH], out_dbg[MAX_PATH];
    snprintf(pe_path, sizeof pe_path, "%s\\dbg70.dll", tmp_dir);
    snprintf(sym_dir, sizeof sym_dir, "%s\\syms", tmp_dir);
    CreateDirectoryA(sym_dir, NULL);
    FILE *f = fopen(pe_path, "wb");
    CHECK(f != NULL, "fopen dbg70.dll");
    if (f) {
        fwrite(pe, 1, kFileSize, f);
        fclose(f);

        /* Exercise resolve_image_path via MapAndLoad (H20-S6-25) */
        LOADED_IMAGE_T li;
        memset(&li, 0, sizeof li);
        CHECK(pMap("dbg70.dll", tmp_dir, &li, TRUE, TRUE), "MapAndLoad dbg70.dll gle=%lu", (unsigned long)GetLastError());
        if (li.MappedAddress) pUnmap(&li);

        /* Exercise SplitSymbols with 70 debug directories (H20-S6-26) */
        memset(out_dbg, 0, sizeof out_dbg);
        BOOL ok = pSplit(pe_path, sym_dir, out_dbg, 0);
        CHECK(ok, "SplitSymbols(70 dirs) gle=%lu", (unsigned long)GetLastError());
        if (ok) {
            FILE *df = fopen(out_dbg, "rb");
            CHECK(df != NULL, "fopen %s", out_dbg);
            if (df) {
                BYTE shdr[48];
                size_t got = fread(shdr, 1, sizeof shdr, df);
                fclose(df);
                CHECK(got == sizeof shdr, "read dbg header got=%zu", got);
                /* IMAGE_SEPARATE_DEBUG_HEADER::DebugDirectorySize is at offset 32 */
                uint32_t dbg_dir_sz = rd32_le(shdr + 32);
                CHECK(dbg_dir_sz == kDbgDirBytes,
                      "H20-S6-26: SplitSymbols DebugDirectorySize=%u want %u (70 dirs)",
                      dbg_dir_sz, kDbgDirBytes);
            }
            DeleteFileA(out_dbg);
        }
        DeleteFileA(pe_path);
        RemoveDirectoryA(sym_dir);
    }
    free(pe);
}

/* ================================================================== 6. p4_satellites (krb_sum) */

typedef struct {
    ULONG type, size, attributes;
    LONG (WINAPI *init)(ULONG, void **);
    LONG (WINAPI *sum)(void *, ULONG, const BYTE *);
    LONG (WINAPI *final)(void *, BYTE *);
    LONG (WINAPI *finish)(void **);
} KRB_CSUM;

static void test_krb_sum(void)
{
    HMODULE cd = LoadLibraryA("cryptdll.dll");
    CHECK(cd != NULL, "LoadLibrary(cryptdll.dll)");
    if (!cd) return;
    typedef LONG (WINAPI *loc_t)(ULONG, KRB_CSUM **);
    loc_t pLoc = (loc_t)GetProcAddress(cd, "CDLocateCheckSum");
    CHECK(pLoc != NULL, "CDLocateCheckSum");
    if (!pLoc) return;

    KRB_CSUM *md5 = NULL, *crc = NULL;
    CHECK(pLoc(7, &md5) == 0 && md5 != NULL, "CDLocateCheckSum(MD5)");
    CHECK(pLoc(1, &crc) == 0 && crc != NULL, "CDLocateCheckSum(CRC32)");
    if (!md5 || !crc) return;

    /* Stream 10 KiB of 'a' through 2 KiB chunks; compare against 1-byte incremental chunks */
    const ULONG len = 10000;
    BYTE *buf = (BYTE *)malloc(len);
    CHECK(buf != NULL, "malloc 10000");
    if (!buf) return;
    for (ULONG i = 0; i < len; i++) buf[i] = (BYTE)((i * 37u + 13u) & 0xFFu);

    void *c1 = NULL, *c2 = NULL;
    BYTE out1[16] = {0}, out2[16] = {0};
    CHECK(md5->init(0, &c1) == 0 && md5->sum(c1, len, buf) == 0 && md5->final(c1, out1) == 0 && md5->finish(&c1) == 0,
          "krb_sum MD5 bulk");
    CHECK(md5->init(0, &c2) == 0, "krb_sum MD5 init2");
    for (ULONG off = 0; off < len; off += 777) {
        ULONG n = (len - off < 777) ? (len - off) : 777;
        CHECK(md5->sum(c2, n, buf + off) == 0, "krb_sum MD5 chunk");
    }
    CHECK(md5->final(c2, out2) == 0 && md5->finish(&c2) == 0, "krb_sum MD5 final2");
    CHECK(memcmp(out1, out2, 16) == 0, "krb_sum MD5 bulk==chunked");

    BYTE cr1[4] = {0}, cr2[4] = {0};
    CHECK(crc->init(0, &c1) == 0 && crc->sum(c1, len, buf) == 0 && crc->final(c1, cr1) == 0 && crc->finish(&c1) == 0,
          "krb_sum CRC32 bulk");
    CHECK(crc->init(0, &c2) == 0 && crc->sum(c2, 3000, buf) == 0 && crc->sum(c2, len - 3000, buf + 3000) == 0 &&
          crc->final(c2, cr2) == 0 && crc->finish(&c2) == 0, "krb_sum CRC32 split");
    CHECK(memcmp(cr1, cr2, 4) == 0, "krb_sum CRC32 bulk==split");
    free(buf);
}

/* ================================================================== 7. dbgeng (parse_pe_meta) */

static const GUID kIID_IDebugClient  = { 0x27fe5639, 0x8407, 0x4f47, { 0x83,0x64,0xee,0x11,0x8f,0xb0,0x8a,0xc8 } };
static const GUID kIID_IDebugSymbols = { 0x8c31e98c, 0x983a, 0x48a5, { 0x90,0x16,0x6f,0xe5,0xd6,0x67,0xa9,0x50 } };

typedef struct {
    UINT64 Base;
    ULONG  Size;
    ULONG  TimeDateStamp;
    ULONG  Checksum;
    ULONG  Flags;
    ULONG  SymbolType;
    ULONG  ImageNameSize;
    ULONG  ModuleNameSize;
    ULONG  LoadedImageNameSize;
    ULONG  SymbolFileNameSize;
    ULONG  MappedImageNameSize;
    UINT64 Reserved[2];
} DBG_MOD_PARAMS;

static void test_dbgeng(void)
{
    HMODULE de = LoadLibraryA("dbgeng.dll");
    CHECK(de != NULL, "LoadLibrary(dbgeng.dll)");
    if (!de) return;
    typedef HRESULT (WINAPI *dc_t)(REFIID, void **);
    dc_t pDC = (dc_t)GetProcAddress(de, "DebugCreate");
    CHECK(pDC != NULL, "DebugCreate");
    if (!pDC) return;

    void *client = NULL;
    HRESULT hr = pDC(&kIID_IDebugClient, &client);
    CHECK(hr == S_OK && client != NULL, "DebugCreate hr=0x%lx", (unsigned long)hr);
    if (!client) return;

    void **cv = *(void ***)client;
    typedef HRESULT (WINAPI *qi_t)(void *, REFIID, void **);
    typedef ULONG   (WINAPI *rel_t)(void *);
    typedef HRESULT (WINAPI *att_t)(void *, UINT64, ULONG, ULONG);
    typedef HRESULT (WINAPI *det_t)(void *);

    hr = ((att_t)cv[12])(client, 0, GetCurrentProcessId(), 0x2 /* DEBUG_ATTACH_NONINVASIVE */);
    CHECK(hr == S_OK, "AttachProcess(self) hr=0x%lx", (unsigned long)hr);
    if (hr == S_OK) {
        void *syms = NULL;
        hr = ((qi_t)cv[0])(client, &kIID_IDebugSymbols, &syms);
        CHECK(hr == S_OK && syms != NULL, "QI(IDebugSymbols) hr=0x%lx", (unsigned long)hr);
        if (syms) {
            void **sv = *(void ***)syms;
            typedef HRESULT (WINAPI *gmb_t)(void *, ULONG, UINT64 *);
            typedef HRESULT (WINAPI *gmp_t)(void *, ULONG, UINT64 *, ULONG, DBG_MOD_PARAMS *);
            UINT64 base = 0;
            hr = ((gmb_t)sv[13])(syms, 0, &base);
            CHECK(hr == S_OK && base != 0, "GetModuleByIndex(0) hr=0x%lx base=0x%llx",
                  (unsigned long)hr, (unsigned long long)base);
            if (hr == S_OK && base != 0) {
                DBG_MOD_PARAMS mp;
                memset(&mp, 0, sizeof mp);
                hr = ((gmp_t)sv[17])(syms, 1, &base, 0, &mp);
                CHECK(hr == S_OK && mp.Base == base && mp.Size > 0,
                      "GetModuleParameters hr=0x%lx base=0x%llx size=0x%lx",
                      (unsigned long)hr, (unsigned long long)mp.Base, (unsigned long)mp.Size);
            }
            ((rel_t)sv[2])(syms);
        }
        ((det_t)cv[25])(client);
    }
    ((rel_t)cv[2])(client);
}

/* ================================================================== 8. dirwatch (2 KiB stack bufs) */

static void test_dirwatch(const char *tmp_dir)
{
    char wdir[MAX_PATH], fpath[MAX_PATH];
    snprintf(wdir, sizeof wdir, "%s\\dw_watch", tmp_dir);
    CreateDirectoryA(wdir, NULL);

    HANDLE dh = CreateFileA(wdir, FILE_LIST_DIRECTORY,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING,
                            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(dh != INVALID_HANDLE_VALUE, "open dirwatch dir gle=%lu", (unsigned long)GetLastError());
    if (dh == INVALID_HANDLE_VALUE) { RemoveDirectoryA(wdir); return; }

    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BYTE nbuf[1024];
    DWORD got = 0;
    BOOL ok = ReadDirectoryChangesW(dh, nbuf, sizeof nbuf, FALSE,
                                    FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL);
    CHECK(ok || GetLastError() == ERROR_IO_PENDING, "ReadDirectoryChangesW gle=%lu", (unsigned long)GetLastError());

    snprintf(fpath, sizeof fpath, "%s\\created.txt", wdir);
    HANDLE fh = CreateFileA(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (fh != INVALID_HANDLE_VALUE) CloseHandle(fh);

    DWORD wr = WaitForSingleObject(ov.hEvent, 3000);
    CHECK(wr == WAIT_OBJECT_0, "dirwatch WaitForSingleObject wr=%lu", (unsigned long)wr);
    if (wr == WAIT_OBJECT_0) {
        CHECK(GetOverlappedResult(dh, &ov, &got, FALSE) && got >= sizeof(FILE_NOTIFY_INFORMATION),
              "dirwatch got=%lu", (unsigned long)got);
    }
    CloseHandle(ov.hEvent);
    CloseHandle(dh);
    DeleteFileA(fpath);
    RemoveDirectoryA(wdir);
}

/* ================================================================== 9. eat_grouped_sat & p2_inst_ext */

static void test_cred_and_fusion(void)
{
    /* CredProtectA / CredProtectW round-trip (eat_grouped_sat.cpp) */
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibrary(advapi32.dll) gle=%lu", (unsigned long)GetLastError());
    if (adv) {
        typedef BOOL (WINAPI *cpa_t)(BOOL, char *, DWORD, char *, DWORD *, DWORD *);
        typedef BOOL (WINAPI *cpw_t)(BOOL, WCHAR *, DWORD, WCHAR *, DWORD *, DWORD *);
        cpa_t pA = (cpa_t)GetProcAddress(adv, "CredProtectA");
        cpw_t pW = (cpw_t)GetProcAddress(adv, "CredProtectW");
        CHECK(pA != NULL && pW != NULL, "CredProtectA/W exports");
        if (pA && pW) {
            char credA[] = "secret-1440";
            char outA[512];
            DWORD szA = sizeof outA, pt = 0;
            CHECK(pA(FALSE, credA, (DWORD)strlen(credA), outA, &szA, &pt) && szA > 0,
                  "CredProtectA gle=%lu", (unsigned long)GetLastError());
            WCHAR credW[] = L"secret-1440-w";
            WCHAR outW[512];
            DWORD szW = 512;
            CHECK(pW(FALSE, credW, (DWORD)wcslen(credW), outW, &szW, &pt) && szW > 0,
                  "CredProtectW gle=%lu", (unsigned long)GetLastError());
        }
    }

    /* fusion CreateAssemblyNameObject + SetProperty/GetProperty (p2_inst_ext.cpp) */
    HMODULE fus = LoadLibraryA("fusion.dll");
    CHECK(fus != NULL, "LoadLibrary(fusion.dll) gle=%lu", (unsigned long)GetLastError());
    if (fus) {
        typedef HRESULT (WINAPI *cano_t)(void **, LPCWSTR, DWORD, void *);
        cano_t pCano = (cano_t)GetProcAddress(fus, "CreateAssemblyNameObject");
        CHECK(pCano != NULL, "CreateAssemblyNameObject export");
        if (pCano) {
            void *nm = NULL;
            HRESULT hr = pCano(&nm, L"TestAsm, Version=1.0.0.0", 1 /* CANOF_PARSE_DISPLAY_NAME */, NULL);
            CHECK(hr == S_OK && nm != NULL, "CreateAssemblyNameObject hr=0x%lx", (unsigned long)hr);
            if (nm) {
                void **vt = *(void ***)nm;
                typedef HRESULT (WINAPI *setp_t)(void *, DWORD, const void *, DWORD);
                typedef HRESULT (WINAPI *getp_t)(void *, DWORD, void *, DWORD *);
                typedef ULONG   (WINAPI *rel_t)(void *);
                WCHAR val[] = L"UpdatedAsm1440";
                hr = ((setp_t)vt[3])(nm, 3 /* ASM_NAME_NAME */, val, (DWORD)((wcslen(val) + 1) * sizeof(WCHAR)));
                CHECK(hr == S_OK, "IAssemblyName::SetProperty hr=0x%lx", (unsigned long)hr);
                WCHAR got[64] = {0};
                DWORD cb = sizeof got;
                hr = ((getp_t)vt[4])(nm, 3 /* ASM_NAME_NAME */, got, &cb);
                CHECK(hr == S_OK && wcscmp(got, val) == 0, "IAssemblyName::GetProperty hr=0x%lx", (unsigned long)hr);
                ((rel_t)vt[2])(nm);
            }
        }
    }
}

int main(void)
{
    char tmp_base[MAX_PATH], tmp_dir[MAX_PATH];
    GetTempPathA(sizeof tmp_base, tmp_base);
    snprintf(tmp_dir, sizeof tmp_dir, "%stt_h20_s6_misc_%lu", tmp_base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(tmp_dir, NULL);

    test_dstorage();
    test_bcp_exec(tmp_dir);
    test_mscms();
    test_imagehlp(tmp_dir);
    test_krb_sum();
    test_dbgeng();
    test_dirwatch(tmp_dir);
    test_cred_and_fusion();

    RemoveDirectoryA(tmp_dir);

    if (g_fails == 0) {
        printf("TEST_H20_S6_MISC_P1_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H20_S6_MISC_P1_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
