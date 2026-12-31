/*
 * Regression test for Hunt 62 P1/P2 performance fixes (H62-PRF-01..05):
 *   1. H62-PRF-01: DirectStorage batched GPU uploads, persistent staging map,
 *                  staging-overflow flush, GDeflate scratch reuse, error/cancel parity.
 *   2. H62-PRF-02: io_uring op & iocp pending freelist pooling (reuse + >128 overflow + cancel).
 *   3. H62-PRF-03: CreateCompatibleDC / DeleteDC fast-path recycle & XMM6-15 preservation.
 *   4. H62-PRF-04: Hot COM ::Release() fast-path (LiveCom, DirectInput) & XMM6-15 preservation.
 *   5. H62-PRF-05: tt_apc freelist (>64 burst + reuse) & partial BeginPaint/EndPaint inline paint_rgn.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

#ifdef __x86_64__
static void xmm_fill(unsigned char pat[10][16], unsigned char base)
{
    for (int r = 0; r < 10; r++)
        for (int b = 0; b < 16; b++)
            pat[r][b] = (unsigned char)(base + r * 17 + b);
}
/* Calls a 1-arg Win64 WINAPI function while XMM6..15 hold pat[], saving post-call XMM6..15 to out[]. */
static __attribute__((noinline)) uintptr_t xmm_call1(void *fn, uintptr_t arg1,
                                                     const unsigned char pat[10][16],
                                                     unsigned char out[10][16])
{
    uintptr_t ret;
    __asm__ __volatile__(
        "sub $40, %%rsp\n\t"
        "movdqu 0x00(%3), %%xmm6\n\t"
        "movdqu 0x10(%3), %%xmm7\n\t"
        "movdqu 0x20(%3), %%xmm8\n\t"
        "movdqu 0x30(%3), %%xmm9\n\t"
        "movdqu 0x40(%3), %%xmm10\n\t"
        "movdqu 0x50(%3), %%xmm11\n\t"
        "movdqu 0x60(%3), %%xmm12\n\t"
        "movdqu 0x70(%3), %%xmm13\n\t"
        "movdqu 0x80(%3), %%xmm14\n\t"
        "movdqu 0x90(%3), %%xmm15\n\t"
        "mov %2, %%rcx\n\t"
        "call *%1\n\t"
        "movdqu %%xmm6,  0x00(%4)\n\t"
        "movdqu %%xmm7,  0x10(%4)\n\t"
        "movdqu %%xmm8,  0x20(%4)\n\t"
        "movdqu %%xmm9,  0x30(%4)\n\t"
        "movdqu %%xmm10, 0x40(%4)\n\t"
        "movdqu %%xmm11, 0x50(%4)\n\t"
        "movdqu %%xmm12, 0x60(%4)\n\t"
        "movdqu %%xmm13, 0x70(%4)\n\t"
        "movdqu %%xmm14, 0x80(%4)\n\t"
        "movdqu %%xmm15, 0x90(%4)\n\t"
        "add $40, %%rsp\n\t"
        : "=a"(ret)
        : "r"(fn), "r"(arg1), "r"(pat), "r"(out)
        : "rcx","rdx","r8","r9","r10","r11",
          "xmm0","xmm1","xmm2","xmm3","xmm4","xmm5",
          "xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15","cc","memory");
    return ret;
}
#endif

/* ================================================================
 * 1. H62-PRF-01: DirectStorage Batched GPU Uploads + Staging Reuse
 * ================================================================ */

static const GUID IID_IDStorageFactory_   = { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1 } };
static const GUID IID_IDStorageQueue2_    = { 0xb1c9d643, 0x3a49, 0x44a2, { 0xb4, 0x6f, 0x65, 0x36, 0x49, 0x47, 0x0d, 0x18 } };
static const GUID IID_IDStorageFile_      = { 0x5de95e7b, 0x955a, 0x4868, { 0xa7, 0x3c, 0x24, 0x3b, 0x29, 0xf4, 0xb8, 0xda } };
static const GUID IID_IDStorageStatusArr_ = { 0x82397587, 0x7cd5, 0x453b, { 0xa0, 0x2e, 0x31, 0x37, 0x9b, 0xd6, 0x46, 0x56 } };
static const GUID IID_IDStorageCodec_     = { 0x84ef5121, 0x9b43, 0x4d03, { 0xb5, 0xc1, 0xcc, 0x34, 0x60, 0x6b, 0x26, 0x2d } };

enum {
    DS_SOURCE_FILE   = 0,
    DS_SOURCE_MEMORY = 1,
    DS_DST_MEMORY    = 0,
    DS_DST_BUFFER    = 1,
    DS_COMP_NONE     = 0,
    DS_COMP_GDEFLATE = 1,
    DS_PRIO_NORMAL   = 0,
    DS_MIN_QUEUE_CAP = 128,
};
#define DS_TYPES(src, dst) ((UINT64)((src) & 1u) | ((UINT64)((dst) & 0x7Fu) << 1))

typedef struct {
    UINT64 SourceType;
    UINT16 Capacity;
    INT8   Priority;
    const char *Name;
    void  *Device;
} DS_QUEUE_DESC;

typedef struct {
    UINT8  CompressionFormat;
    UINT8  Reserved1[7];
    UINT64 Types;
} DS_REQUEST_OPTIONS;

typedef struct {
    DS_REQUEST_OPTIONS Options;
    union {
        struct { void *Source; UINT32 Size; } Memory;
        struct { void *Source; UINT64 __attribute__((aligned(8))) Offset; UINT32 Size; } File;
    } Source;
    union {
        struct { void *Buffer; UINT32 Size; } Memory;
        struct { void *Resource; UINT64 __attribute__((aligned(8))) Offset; UINT32 Size; } Buffer;
        UINT64 Pad[5];
    } Destination;
    UINT32 UncompressedSize;
    UINT64 __attribute__((aligned(8))) CancellationTag;
    const char *Name;
} DS_REQUEST;
_Static_assert(sizeof(DS_REQUEST) == 104, "DS_REQUEST layout mismatch");

typedef struct {
    HRESULT HResult;
    INT32 CommandType;
    union {
        struct { WCHAR Filename[260]; char RequestName[64]; DS_REQUEST Request; } Request;
        UINT64 Pad[80];
    };
} DS_ERROR_FIRST;

typedef struct {
    UINT32 FailureCount;
    DS_ERROR_FIRST FirstFailure;
} DS_ERROR_RECORD;

typedef struct IDStorageFile_ IDStorageFile_;
typedef struct IDStorageFileVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IDStorageFile_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDStorageFile_ *);
    ULONG   (WINAPI *Release)(IDStorageFile_ *);
    void    (WINAPI *Close)(IDStorageFile_ *);
    HRESULT (WINAPI *GetFileInformation)(IDStorageFile_ *, BY_HANDLE_FILE_INFORMATION *);
} IDStorageFileVtbl_;
struct IDStorageFile_ { IDStorageFileVtbl_ *lpVtbl; };

typedef struct IDStorageStatusArray_ IDStorageStatusArray_;
typedef struct IDStorageStatusArrayVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IDStorageStatusArray_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDStorageStatusArray_ *);
    ULONG   (WINAPI *Release)(IDStorageStatusArray_ *);
    BOOL    (WINAPI *IsComplete)(IDStorageStatusArray_ *, UINT32);
    HRESULT (WINAPI *GetHResult)(IDStorageStatusArray_ *, UINT32);
} IDStorageStatusArrayVtbl_;
struct IDStorageStatusArray_ { IDStorageStatusArrayVtbl_ *lpVtbl; };

typedef struct IDStorageCodec_ IDStorageCodec_;
typedef struct IDStorageCodecVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IDStorageCodec_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDStorageCodec_ *);
    ULONG   (WINAPI *Release)(IDStorageCodec_ *);
    HRESULT (WINAPI *CompressBuffer)(IDStorageCodec_ *, const void *, SIZE_T, INT32, void *, SIZE_T, SIZE_T *);
    HRESULT (WINAPI *DecompressBuffer)(IDStorageCodec_ *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
    SIZE_T  (WINAPI *CompressBufferBound)(IDStorageCodec_ *, SIZE_T);
} IDStorageCodecVtbl_;
struct IDStorageCodec_ { IDStorageCodecVtbl_ *lpVtbl; };

typedef struct IDStorageQueue2_ IDStorageQueue2_;
typedef struct IDStorageQueue2Vtbl_ {
    HRESULT (WINAPI *QueryInterface)(IDStorageQueue2_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDStorageQueue2_ *);
    ULONG   (WINAPI *Release)(IDStorageQueue2_ *);
    void    (WINAPI *EnqueueRequest)(IDStorageQueue2_ *, const DS_REQUEST *);
    void    (WINAPI *EnqueueStatus)(IDStorageQueue2_ *, IDStorageStatusArray_ *, UINT32);
    void    (WINAPI *EnqueueSignal)(IDStorageQueue2_ *, void *, UINT64);
    void    (WINAPI *Submit)(IDStorageQueue2_ *);
    void    (WINAPI *CancelRequestsWithTag)(IDStorageQueue2_ *, UINT64, UINT64);
    void    (WINAPI *Close)(IDStorageQueue2_ *);
    HANDLE  (WINAPI *GetErrorEvent)(IDStorageQueue2_ *);
    void    (WINAPI *RetrieveErrorRecord)(IDStorageQueue2_ *, DS_ERROR_RECORD *);
    void    (WINAPI *Query)(IDStorageQueue2_ *, void *);
    void    (WINAPI *EnqueueSetEvent)(IDStorageQueue2_ *, HANDLE);
} IDStorageQueue2Vtbl_;
struct IDStorageQueue2_ { IDStorageQueue2Vtbl_ *lpVtbl; };

typedef struct IDStorageFactory_ IDStorageFactory_;
typedef struct IDStorageFactoryVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IDStorageFactory_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDStorageFactory_ *);
    ULONG   (WINAPI *Release)(IDStorageFactory_ *);
    HRESULT (WINAPI *CreateQueue)(IDStorageFactory_ *, const DS_QUEUE_DESC *, const GUID *, void **);
    HRESULT (WINAPI *OpenFile)(IDStorageFactory_ *, const WCHAR *, const GUID *, void **);
    HRESULT (WINAPI *CreateStatusArray)(IDStorageFactory_ *, UINT32, const char *, const GUID *, void **);
    void    (WINAPI *SetDebugFlags)(IDStorageFactory_ *, UINT32);
    HRESULT (WINAPI *SetStagingBufferSize)(IDStorageFactory_ *, UINT32);
} IDStorageFactoryVtbl_;
struct IDStorageFactory_ { IDStorageFactoryVtbl_ *lpVtbl; };

/* ---- Mock D3D12 objects for DirectStorage GPU upload batching verification ---- */

typedef struct {
    INT32 Dimension; UINT64 Alignment; UINT64 Width; UINT32 Height;
    UINT16 DepthOrArraySize; UINT16 MipLevels; INT32 Format;
    UINT32 SampleCount; UINT32 SampleQuality; INT32 Layout; INT32 Flags;
} MOCK_RES_DESC;

typedef struct {
    void **vtbl;
    LONG refs;
    uint8_t *buf;
    size_t cap;
    LONG map_calls;
    LONG unmap_calls;
} MockRes;

typedef struct {
    void **vtbl;
    LONG refs;
    UINT64 completed_val;
} MockFence;

typedef struct {
    void **vtbl;
    LONG refs;
    LONG reset_calls;
    LONG close_calls;
    LONG copy_buf_calls;
    BOOL is_open;
    /* Deferred copies recorded in the open command list, executed on ExecuteCommandLists */
    struct { MockRes *dst; UINT64 dst_off; MockRes *src; UINT64 src_off; UINT64 size; } ops[256];
    int op_count;
} MockCmdList;

typedef struct {
    void **vtbl;
    LONG refs;
    LONG reset_calls;
} MockCmdAlloc;

typedef struct {
    void **vtbl;
    LONG refs;
    LONG exec_calls;
    LONG signal_calls;
    HRESULT fail_signal_hr;
} MockCmdQueue;

typedef struct {
    void **vtbl;
    LONG refs;
    MockCmdQueue *cq;
    MockCmdAlloc *ca;
    MockCmdList  *cl;
    MockFence    *fe;
    MockRes      *stg;
} MockDev;

static HRESULT WINAPI mock_qi(void *self, const GUID *iid, void **out) { (void)self; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mock_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockRes *)self)->refs); }
static ULONG WINAPI mock_release(void *self) { return (ULONG)InterlockedDecrement(&((MockRes *)self)->refs); }
static HRESULT WINAPI mock_stub_ok(void *self) { (void)self; return S_OK; }

static HRESULT WINAPI mres_map(MockRes *self, UINT32 sub, const void *rng, void **out)
{
    (void)sub; (void)rng;
    InterlockedIncrement(&self->map_calls);
    if (!out) return E_POINTER;
    *out = self->buf;
    return S_OK;
}
static void WINAPI mres_unmap(MockRes *self, UINT32 sub, const void *rng)
{
    (void)sub; (void)rng;
    InterlockedIncrement(&self->unmap_calls);
}
static MOCK_RES_DESC *WINAPI mres_get_desc(MockRes *self, MOCK_RES_DESC *out)
{
    memset(out, 0, sizeof *out);
    out->Dimension = 1;
    out->Width = self->cap;
    out->Height = 1;
    out->DepthOrArraySize = 1;
    out->MipLevels = 1;
    return out;
}

static UINT64 WINAPI mfe_get_completed(MockFence *self) { return self->completed_val; }
static HRESULT WINAPI mfe_set_event(MockFence *self, UINT64 val, HANDLE ev)
{
    if (self->completed_val >= val && ev) SetEvent(ev);
    return S_OK;
}
static HRESULT WINAPI mfe_signal(MockFence *self, UINT64 val)
{
    self->completed_val = val;
    return S_OK;
}

static HRESULT WINAPI mca_reset(MockCmdAlloc *self)
{
    InterlockedIncrement(&self->reset_calls);
    return S_OK;
}

static HRESULT WINAPI mcl_close(MockCmdList *self)
{
    InterlockedIncrement(&self->close_calls);
    self->is_open = FALSE;
    return S_OK;
}
static HRESULT WINAPI mcl_reset(MockCmdList *self, void *ca, void *pso)
{
    (void)ca; (void)pso;
    InterlockedIncrement(&self->reset_calls);
    self->is_open = TRUE;
    self->op_count = 0;
    return S_OK;
}
static void WINAPI mcl_copy_buf(MockCmdList *self, MockRes *dst, UINT64 dst_off, MockRes *src, UINT64 src_off, UINT64 size)
{
    InterlockedIncrement(&self->copy_buf_calls);
    if (self->is_open && self->op_count < 256) {
        int idx = self->op_count++;
        self->ops[idx].dst = dst;
        self->ops[idx].dst_off = dst_off;
        self->ops[idx].src = src;
        self->ops[idx].src_off = src_off;
        self->ops[idx].size = size;
    }
}

static void WINAPI mcq_exec(MockCmdQueue *self, UINT32 n, MockCmdList **lists)
{
    InterlockedIncrement(&self->exec_calls);
    for (UINT32 i = 0; i < n; i++) {
        MockCmdList *cl = lists[i];
        for (int k = 0; k < cl->op_count; k++) {
            MockRes *d = cl->ops[k].dst;
            MockRes *s = cl->ops[k].src;
            UINT64 doff = cl->ops[k].dst_off;
            UINT64 soff = cl->ops[k].src_off;
            UINT64 sz   = cl->ops[k].size;
            if (d && s && doff + sz <= d->cap && soff + sz <= s->cap)
                memcpy(d->buf + doff, s->buf + soff, (size_t)sz);
        }
        cl->op_count = 0;
    }
}
static HRESULT WINAPI mcq_signal(MockCmdQueue *self, MockFence *fe, UINT64 val)
{
    InterlockedIncrement(&self->signal_calls);
    if (self->fail_signal_hr < 0) return self->fail_signal_hr;
    if (fe) fe->completed_val = val;
    return S_OK;
}

static HRESULT WINAPI mdev_create_cq(MockDev *self, const void *d, const GUID *iid, void **out)
{
    (void)d; (void)iid;
    mock_addref(self->cq);
    *out = self->cq;
    return S_OK;
}
static HRESULT WINAPI mdev_create_ca(MockDev *self, INT32 t, const GUID *iid, void **out)
{
    (void)t; (void)iid;
    mock_addref(self->ca);
    *out = self->ca;
    return S_OK;
}
static HRESULT WINAPI mdev_create_cl(MockDev *self, UINT32 m, INT32 t, void *ca, void *pso, const GUID *iid, void **out)
{
    (void)m; (void)t; (void)ca; (void)pso; (void)iid;
    mock_addref(self->cl);
    *out = self->cl;
    return S_OK;
}
static HRESULT WINAPI mdev_create_res(MockDev *self, const void *hp, INT32 hf, const MOCK_RES_DESC *rd, INT32 st, const void *cv, const GUID *iid, void **out)
{
    (void)hp; (void)hf; (void)st; (void)cv; (void)iid;
    if (rd && rd->Width > self->stg->cap) {
        /* Let smaller fallback succeed when staging mock is capped at 256 KiB */
        return E_OUTOFMEMORY;
    }
    mock_addref(self->stg);
    *out = self->stg;
    return S_OK;
}
static HRESULT WINAPI mdev_create_fe(MockDev *self, UINT64 v, INT32 fl, const GUID *iid, void **out)
{
    (void)v; (void)fl; (void)iid;
    mock_addref(self->fe);
    *out = self->fe;
    return S_OK;
}

static void *g_mres_vtbl[16];
static void *g_mfe_vtbl[16];
static void *g_mca_vtbl[16];
static void *g_mcl_vtbl[24];
static void *g_mcq_vtbl[20];
static void *g_mdev_vtbl[44];

static void init_mock_vtbls(void)
{
    for (int i = 0; i < 16; i++) g_mres_vtbl[i] = (void *)mock_stub_ok;
    g_mres_vtbl[0] = (void *)mock_qi; g_mres_vtbl[1] = (void *)mock_addref; g_mres_vtbl[2] = (void *)mock_release;
    g_mres_vtbl[8] = (void *)mres_map; g_mres_vtbl[9] = (void *)mres_unmap; g_mres_vtbl[10] = (void *)mres_get_desc;

    for (int i = 0; i < 16; i++) g_mfe_vtbl[i] = (void *)mock_stub_ok;
    g_mfe_vtbl[0] = (void *)mock_qi; g_mfe_vtbl[1] = (void *)mock_addref; g_mfe_vtbl[2] = (void *)mock_release;
    g_mfe_vtbl[8] = (void *)mfe_get_completed; g_mfe_vtbl[9] = (void *)mfe_set_event; g_mfe_vtbl[10] = (void *)mfe_signal;

    for (int i = 0; i < 16; i++) g_mca_vtbl[i] = (void *)mock_stub_ok;
    g_mca_vtbl[0] = (void *)mock_qi; g_mca_vtbl[1] = (void *)mock_addref; g_mca_vtbl[2] = (void *)mock_release;
    g_mca_vtbl[8] = (void *)mca_reset;

    for (int i = 0; i < 24; i++) g_mcl_vtbl[i] = (void *)mock_stub_ok;
    g_mcl_vtbl[0] = (void *)mock_qi; g_mcl_vtbl[1] = (void *)mock_addref; g_mcl_vtbl[2] = (void *)mock_release;
    g_mcl_vtbl[9] = (void *)mcl_close; g_mcl_vtbl[10] = (void *)mcl_reset; g_mcl_vtbl[15] = (void *)mcl_copy_buf;

    for (int i = 0; i < 20; i++) g_mcq_vtbl[i] = (void *)mock_stub_ok;
    g_mcq_vtbl[0] = (void *)mock_qi; g_mcq_vtbl[1] = (void *)mock_addref; g_mcq_vtbl[2] = (void *)mock_release;
    g_mcq_vtbl[10] = (void *)mcq_exec; g_mcq_vtbl[14] = (void *)mcq_signal;

    for (int i = 0; i < 44; i++) g_mdev_vtbl[i] = (void *)mock_stub_ok;
    g_mdev_vtbl[0] = (void *)mock_qi; g_mdev_vtbl[1] = (void *)mock_addref; g_mdev_vtbl[2] = (void *)mock_release;
    g_mdev_vtbl[8] = (void *)mdev_create_cq; g_mdev_vtbl[9] = (void *)mdev_create_ca;
    g_mdev_vtbl[12] = (void *)mdev_create_cl; g_mdev_vtbl[27] = (void *)mdev_create_res;
    g_mdev_vtbl[36] = (void *)mdev_create_fe;
}

static BOOL wait_status(IDStorageStatusArray_ *sa, UINT32 idx)
{
    for (int i = 0; i < 2000; i++) {
        if (sa->lpVtbl->IsComplete(sa, idx)) return TRUE;
        Sleep(1);
    }
    return sa->lpVtbl->IsComplete(sa, idx);
}

static void test_h62_prf_01_dstorage_batching(void)
{
    HMODULE hds = LoadLibraryA("dstorage.dll");
    CHECK(hds != NULL, "LoadLibrary(dstorage.dll)");
    if (!hds) return;
    HRESULT (WINAPI *pGetFactory)(const GUID *, void **) =
        (HRESULT (WINAPI *)(const GUID *, void **))(void *)GetProcAddress(hds, "DStorageGetFactory");
    HRESULT (WINAPI *pCreateCodec)(UINT8, UINT32, const GUID *, void **) =
        (HRESULT (WINAPI *)(UINT8, UINT32, const GUID *, void **))(void *)GetProcAddress(hds, "DStorageCreateCompressionCodec");
    CHECK(pGetFactory != NULL && pCreateCodec != NULL, "dstorage exports");
    if (!pGetFactory || !pCreateCodec) return;

    IDStorageFactory_ *fac = NULL;
    CHECK(pGetFactory(&IID_IDStorageFactory_, (void **)&fac) == S_OK && fac, "DStorageGetFactory");
    if (!fac) return;

    init_mock_vtbls();

    /* Allocate 4 MiB staging backing (with guard VirtualAlloc so out-of-bounds is caught) */
    const size_t STG_CAP = 4u * 1024u * 1024u;
    const size_t DST_CAP = 512u * 1024u;
    uint8_t *stg_buf = (uint8_t *)VirtualAlloc(NULL, STG_CAP, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    uint8_t *dst_buf = (uint8_t *)VirtualAlloc(NULL, DST_CAP, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(stg_buf && dst_buf, "VirtualAlloc mock buffers");
    if (!stg_buf || !dst_buf) { fac->lpVtbl->Release(fac); return; }

    MockRes stg = { g_mres_vtbl, 1, stg_buf, STG_CAP, 0, 0 };
    MockRes dst = { g_mres_vtbl, 1, dst_buf, DST_CAP, 0, 0 };
    MockFence fe = { g_mfe_vtbl, 1, 0 };
    MockCmdAlloc ca = { g_mca_vtbl, 1, 0 };
    MockCmdList cl = { g_mcl_vtbl, 1, 0, 0, 0, FALSE, {{0}}, 0 };
    MockCmdQueue cq = { g_mcq_vtbl, 1, 0, 0, S_OK };
    MockDev dev = { g_mdev_vtbl, 1, &cq, &ca, &cl, &fe, &stg };

    /* Create test file with 32 * 4 KiB = 128 KiB deterministic pattern */
    WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(fpath, L"%ls\\tt_h62_ds_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
    const size_t FILE_SZ = 32u * 4096u;
    uint8_t *orig = (uint8_t *)malloc(FILE_SZ);
    for (size_t i = 0; i < FILE_SZ; i++) orig[i] = (uint8_t)((i * 37u + 13u) ^ (i >> 8));
    HANDLE fh = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    CHECK(fh != INVALID_HANDLE_VALUE && WriteFile(fh, orig, (DWORD)FILE_SZ, &wr, NULL) && wr == FILE_SZ, "write ds file");
    if (fh != INVALID_HANDLE_VALUE) CloseHandle(fh);

    IDStorageFile_ *dsf = NULL;
    CHECK(fac->lpVtbl->OpenFile(fac, fpath, &IID_IDStorageFile_, (void **)&dsf) == S_OK && dsf, "OpenFile");
    IDStorageStatusArray_ *sa = NULL;
    CHECK(fac->lpVtbl->CreateStatusArray(fac, 8, "h62", &IID_IDStorageStatusArr_, (void **)&sa) == S_OK && sa, "CreateStatusArray");

    /* 1a: 32 consecutive FILE -> GPU BUFFER requests must batch into ONE ExecuteCommandLists + ONE Signal + ONE Map */
    DS_QUEUE_DESC qd = { DS_SOURCE_FILE, DS_MIN_QUEUE_CAP, DS_PRIO_NORMAL, "h62_file_gpu", &dev };
    IDStorageQueue2_ *q = NULL;
    CHECK(fac->lpVtbl->CreateQueue(fac, &qd, &IID_IDStorageQueue2_, (void **)&q) == S_OK && q, "CreateQueue FILE");
    if (q && dsf && sa) {
        memset(dst_buf, 0, DST_CAP);
        for (UINT32 k = 0; k < 32; k++) {
            DS_REQUEST r;
            memset(&r, 0, sizeof r);
            r.Options.Types = DS_TYPES(DS_SOURCE_FILE, DS_DST_BUFFER);
            r.Options.CompressionFormat = DS_COMP_NONE;
            r.Source.File.Source = dsf;
            r.Source.File.Offset = (UINT64)k * 4096u;
            r.Source.File.Size = 4096u;
            r.Destination.Buffer.Resource = &dst;
            r.Destination.Buffer.Offset = (UINT64)k * 4096u;
            r.Destination.Buffer.Size = 4096u;
            r.UncompressedSize = 4096u;
            q->lpVtbl->EnqueueRequest(q, &r);
        }
        q->lpVtbl->EnqueueStatus(q, sa, 0);
        q->lpVtbl->Submit(q);
        CHECK(wait_status(sa, 0) && sa->lpVtbl->GetHResult(sa, 0) == S_OK, "1a status hr=0x%lx", (unsigned long)sa->lpVtbl->GetHResult(sa, 0));
        CHECK(memcmp(dst_buf, orig, FILE_SZ) == 0, "1a all 32 chunks match byte-for-byte");
        CHECK(cl.copy_buf_calls == 32, "1a CopyBufferRegion=%ld (want 32)", (long)cl.copy_buf_calls);
        CHECK(cq.exec_calls == 1, "1a ExecuteCommandLists=%ld (want 1 batched submit!)", (long)cq.exec_calls);
        CHECK(cq.signal_calls == 1, "1a Signal=%ld (want 1)", (long)cq.signal_calls);
        CHECK(stg.map_calls == 1, "1a persistent Map=%ld (want 1)", (long)stg.map_calls);

        /* 1b: Second batch reuses persistent mapping (0 new Map calls, +1 ExecuteCommandLists) */
        memset(dst_buf, 0xCC, FILE_SZ);
        for (UINT32 k = 0; k < 16; k++) {
            DS_REQUEST r;
            memset(&r, 0, sizeof r);
            r.Options.Types = DS_TYPES(DS_SOURCE_FILE, DS_DST_BUFFER);
            r.Source.File.Source = dsf;
            r.Source.File.Offset = (UINT64)k * 4096u;
            r.Source.File.Size = 4096u;
            r.Destination.Buffer.Resource = &dst;
            r.Destination.Buffer.Offset = (UINT64)k * 4096u;
            r.Destination.Buffer.Size = 4096u;
            r.UncompressedSize = 4096u;
            q->lpVtbl->EnqueueRequest(q, &r);
        }
        q->lpVtbl->EnqueueStatus(q, sa, 1);
        q->lpVtbl->Submit(q);
        CHECK(wait_status(sa, 1) && sa->lpVtbl->GetHResult(sa, 1) == S_OK, "1b status");
        CHECK(memcmp(dst_buf, orig, 16u * 4096u) == 0, "1b data match");
        CHECK(cq.exec_calls == 2, "1b ExecuteCommandLists=%ld (want 2)", (long)cq.exec_calls);
        CHECK(stg.map_calls == 1, "1b persistent Map reused=%ld (want 1)", (long)stg.map_calls);

        /* 1c: Mid-batch error + cancel mixed with valid GPU requests */
        memset(dst_buf, 0, 16384);
        DS_REQUEST r0, r1, r2, r3;
        memset(&r0, 0, sizeof r0);
        r0.Options.Types = DS_TYPES(DS_SOURCE_FILE, DS_DST_BUFFER);
        r0.Source.File.Source = dsf; r0.Source.File.Offset = 0; r0.Source.File.Size = 4096;
        r0.Destination.Buffer.Resource = &dst; r0.Destination.Buffer.Offset = 0; r0.Destination.Buffer.Size = 4096;
        r0.UncompressedSize = 4096;
        r1 = r0; r1.Source.File.Offset = FILE_SZ - 100; r1.Source.File.Size = 4096; r1.Name = "h62_bad_eof"; /* past EOF */
        r2 = r0; r2.Destination.Buffer.Offset = 4096; r2.CancellationTag = 0x55; /* cancelled */
        r3 = r0; r3.Source.File.Offset = 8192; r3.Destination.Buffer.Offset = 8192;
        q->lpVtbl->EnqueueRequest(q, &r0);
        q->lpVtbl->EnqueueRequest(q, &r1);
        q->lpVtbl->EnqueueRequest(q, &r2);
        q->lpVtbl->EnqueueRequest(q, &r3);
        q->lpVtbl->CancelRequestsWithTag(q, 0xFF, 0x55);
        q->lpVtbl->EnqueueStatus(q, sa, 2);
        q->lpVtbl->Submit(q);
        CHECK(wait_status(sa, 2) && FAILED(sa->lpVtbl->GetHResult(sa, 2)), "1c mixed error status hr=0x%lx", (unsigned long)sa->lpVtbl->GetHResult(sa, 2));
        CHECK(memcmp(dst_buf, orig, 4096) == 0 && memcmp(dst_buf + 8192, orig + 8192, 4096) == 0, "1c valid requests before/after error delivered");
        int r2_zero = 1;
        for (int b = 0; b < 4096; b++) if (dst_buf[4096 + b] != 0) { r2_zero = 0; break; }
        CHECK(r2_zero, "1c cancelled request did not write dst");
        DS_ERROR_RECORD er; memset(&er, 0, sizeof er);
        q->lpVtbl->RetrieveErrorRecord(q, &er);
        CHECK(er.FailureCount == 1 && strcmp(er.FirstFailure.Request.RequestName, "h62_bad_eof") == 0,
              "1c error record count=%u name='%s'", er.FailureCount, er.FirstFailure.Request.RequestName);

        q->lpVtbl->Close(q);
        q->lpVtbl->Release(q);
        CHECK(stg.unmap_calls == stg.map_calls, "1d Unmap balanced with Map on queue close (%ld vs %ld)",
              (long)stg.unmap_calls, (long)stg.map_calls);
    }

    /* 1e: MEMORY -> GPU BUFFER batching + GDeflate scratch reuse */
    IDStorageCodec_ *codec = NULL;
    CHECK(pCreateCodec(DS_COMP_GDEFLATE, 0, &IID_IDStorageCodec_, (void **)&codec) == S_OK && codec, "CreateCodec GDEFLATE");
    if (codec) {
        size_t bound = codec->lpVtbl->CompressBufferBound(codec, 4096);
        uint8_t *comp = (uint8_t *)malloc(bound);
        SIZE_T comp_sz = 0;
        CHECK(codec->lpVtbl->CompressBuffer(codec, orig, 4096, 1, comp, bound, &comp_sz) == S_OK && comp_sz > 0, "CompressBuffer");

        cq.exec_calls = 0; cq.signal_calls = 0; cl.copy_buf_calls = 0; stg.map_calls = 0; stg.unmap_calls = 0;
        DS_QUEUE_DESC mqd = { DS_SOURCE_MEMORY, DS_MIN_QUEUE_CAP, DS_PRIO_NORMAL, "h62_mem_gpu", &dev };
        IDStorageQueue2_ *mq = NULL;
        CHECK(fac->lpVtbl->CreateQueue(fac, &mqd, &IID_IDStorageQueue2_, (void **)&mq) == S_OK && mq, "CreateQueue MEMORY");
        if (mq) {
            memset(dst_buf, 0, 16u * 4096u);
            for (UINT32 k = 0; k < 16; k++) {
                DS_REQUEST r;
                memset(&r, 0, sizeof r);
                r.Options.Types = DS_TYPES(DS_SOURCE_MEMORY, DS_DST_BUFFER);
                r.Options.CompressionFormat = DS_COMP_GDEFLATE;
                r.Source.Memory.Source = comp;
                r.Source.Memory.Size = (UINT32)comp_sz;
                r.Destination.Buffer.Resource = &dst;
                r.Destination.Buffer.Offset = (UINT64)k * 4096u;
                r.Destination.Buffer.Size = 4096u;
                r.UncompressedSize = 4096u;
                mq->lpVtbl->EnqueueRequest(mq, &r);
            }
            mq->lpVtbl->EnqueueStatus(mq, sa, 3);
            mq->lpVtbl->Submit(mq);
            CHECK(wait_status(sa, 3) && sa->lpVtbl->GetHResult(sa, 3) == S_OK, "1e GDeflate mem->gpu status");
            int all_ok = 1;
            for (UINT32 k = 0; k < 16; k++)
                if (memcmp(dst_buf + k * 4096u, orig, 4096u) != 0) all_ok = 0;
            CHECK(all_ok, "1e all 16 GDeflate GPU chunks match");
            CHECK(cq.exec_calls == 1 && cl.copy_buf_calls == 16 && stg.map_calls == 1,
                  "1e GDeflate batched exec=%ld copies=%ld maps=%ld",
                  (long)cq.exec_calls, (long)cl.copy_buf_calls, (long)stg.map_calls);
            mq->lpVtbl->Close(mq);
            mq->lpVtbl->Release(mq);
            CHECK(stg.unmap_calls == stg.map_calls, "1e Unmap balanced");
        }
        free(comp);
        codec->lpVtbl->Release(codec);
    }

    /* 1f: Staging overflow forces clean mid-batch flush (using 1 MiB cap + 3 * 512 KiB = 1.5 MiB) */
    {
        uint8_t *big_src = (uint8_t *)malloc(512u * 1024u);
        for (size_t i = 0; i < 512u * 1024u; i++) big_src[i] = (uint8_t)(i * 13u + 7u);
        uint8_t *big_dst = (uint8_t *)VirtualAlloc(NULL, 1536u * 1024u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        MockRes stg_small = { g_mres_vtbl, 1, stg_buf, 1024u * 1024u, 0, 0 }; /* 1 MiB cap -> forces fallback & mid-batch flush */
        MockRes dst_big = { g_mres_vtbl, 1, big_dst, 1536u * 1024u, 0, 0 };
        cq.exec_calls = 0; cq.signal_calls = 0; cl.copy_buf_calls = 0;
        MockDev dev2 = { g_mdev_vtbl, 1, &cq, &ca, &cl, &fe, &stg_small };
        DS_QUEUE_DESC mqd = { DS_SOURCE_MEMORY, DS_MIN_QUEUE_CAP, DS_PRIO_NORMAL, "h62_ovf", &dev2 };
        IDStorageQueue2_ *mq = NULL;
        CHECK(fac->lpVtbl->CreateQueue(fac, &mqd, &IID_IDStorageQueue2_, (void **)&mq) == S_OK && mq, "CreateQueue overflow");
        if (mq && big_dst) {
            for (UINT32 k = 0; k < 3; k++) {
                DS_REQUEST r;
                memset(&r, 0, sizeof r);
                r.Options.Types = DS_TYPES(DS_SOURCE_MEMORY, DS_DST_BUFFER);
                r.Source.Memory.Source = big_src;
                r.Source.Memory.Size = 512u * 1024u;
                r.Destination.Buffer.Resource = &dst_big;
                r.Destination.Buffer.Offset = (UINT64)k * 512u * 1024u;
                r.Destination.Buffer.Size = 512u * 1024u;
                r.UncompressedSize = 512u * 1024u;
                mq->lpVtbl->EnqueueRequest(mq, &r);
            }
            mq->lpVtbl->EnqueueStatus(mq, sa, 4);
            mq->lpVtbl->Submit(mq);
            CHECK(wait_status(sa, 4) && sa->lpVtbl->GetHResult(sa, 4) == S_OK, "1f overflow flush status");
            CHECK(memcmp(big_dst, big_src, 512u * 1024u) == 0 &&
                  memcmp(big_dst + 512u * 1024u, big_src, 512u * 1024u) == 0 &&
                  memcmp(big_dst + 1024u * 1024u, big_src, 512u * 1024u) == 0,
                  "1f all 3 x 512 KiB chunks match across staging flush");
            CHECK(cq.exec_calls == 2, "1f overflow flushed into 2 submits (got %ld)", (long)cq.exec_calls);
            mq->lpVtbl->Close(mq);
            mq->lpVtbl->Release(mq);
            CHECK(stg_small.unmap_calls == stg_small.map_calls, "1f Unmap balanced");
        }
        if (big_dst) VirtualFree(big_dst, 0, MEM_RELEASE);
        free(big_src);
    }

    /* 1g: Error-ordering parity — earlier failing deferred GPU upload must be recorded before a later failing request */
    if (dsf && sa) {
        MockCmdQueue cq_fail = { g_mcq_vtbl, 1, 0, 0, E_FAIL };
        MockRes stg_ord = { g_mres_vtbl, 1, stg_buf, STG_CAP, 0, 0 };
        MockDev dev_ord = { g_mdev_vtbl, 1, &cq_fail, &ca, &cl, &fe, &stg_ord };
        DS_QUEUE_DESC qdo = { DS_SOURCE_FILE, DS_MIN_QUEUE_CAP, DS_PRIO_NORMAL, "h62_err_order", &dev_ord };
        IDStorageQueue2_ *qo = NULL;
        CHECK(fac->lpVtbl->CreateQueue(fac, &qdo, &IID_IDStorageQueue2_, (void **)&qo) == S_OK && qo, "1g CreateQueue");
        if (qo) {
            DS_REQUEST r_gpu, r_eof;
            memset(&r_gpu, 0, sizeof r_gpu);
            r_gpu.Options.Types = DS_TYPES(DS_SOURCE_FILE, DS_DST_BUFFER);
            r_gpu.Source.File.Source = dsf; r_gpu.Source.File.Offset = 0; r_gpu.Source.File.Size = 4096;
            r_gpu.Destination.Buffer.Resource = &dst; r_gpu.Destination.Buffer.Offset = 0; r_gpu.Destination.Buffer.Size = 4096;
            r_gpu.UncompressedSize = 4096;
            r_gpu.Name = "h62_earlier_gpu";
            r_eof = r_gpu;
            r_eof.Source.File.Offset = FILE_SZ - 100;
            r_eof.Name = "h62_later_eof";
            qo->lpVtbl->EnqueueRequest(qo, &r_gpu);
            qo->lpVtbl->EnqueueRequest(qo, &r_eof);
            qo->lpVtbl->EnqueueStatus(qo, sa, 5);
            qo->lpVtbl->Submit(qo);
            CHECK(wait_status(sa, 5) && sa->lpVtbl->GetHResult(sa, 5) == E_FAIL,
                  "1g status hr=0x%lx (want E_FAIL from earlier GPU flush)", (unsigned long)sa->lpVtbl->GetHResult(sa, 5));
            DS_ERROR_RECORD er; memset(&er, 0, sizeof er);
            qo->lpVtbl->RetrieveErrorRecord(qo, &er);
            CHECK(er.FailureCount == 2 && er.FirstFailure.HResult == E_FAIL &&
                  strcmp(er.FirstFailure.Request.RequestName, "h62_earlier_gpu") == 0,
                  "1g first error count=%u hr=0x%lx name='%s'",
                  er.FailureCount, (unsigned long)er.FirstFailure.HResult, er.FirstFailure.Request.RequestName);
            qo->lpVtbl->Close(qo);
            qo->lpVtbl->Release(qo);
            CHECK(stg_ord.unmap_calls == stg_ord.map_calls, "1g Unmap balanced");
        }
    }

    /* H62-PRF-04 check on LiveCom (DsFile + DsStatusArray) Release() fast path + XMM preservation */
    if (dsf && sa) {
#ifdef __x86_64__
        unsigned char pat[10][16], got1[10][16], got2[10][16];
        xmm_fill(pat, 0x31);
        dsf->lpVtbl->AddRef(dsf);
        sa->lpVtbl->AddRef(sa);
        ULONG r1 = (ULONG)xmm_call1((void *)dsf->lpVtbl->Release, (uintptr_t)dsf, pat, got1);
        ULONG r2 = (ULONG)xmm_call1((void *)sa->lpVtbl->Release, (uintptr_t)sa, pat, got2);
        CHECK(r1 == 1 && r2 == 1, "LiveCom Release fast-path refcounts (%lu, %lu)", (unsigned long)r1, (unsigned long)r2);
        CHECK(memcmp(pat, got1, sizeof pat) == 0 && memcmp(pat, got2, sizeof pat) == 0,
              "LiveCom Release preserved XMM6-15");
#endif
        dsf->lpVtbl->Release(dsf);
        sa->lpVtbl->Release(sa);
    }
    fac->lpVtbl->Release(fac);
    DeleteFileW(fpath);
    free(orig);
    VirtualFree(stg_buf, 0, MEM_RELEASE);
    VirtualFree(dst_buf, 0, MEM_RELEASE);
}

/* ================================================================
 * 2. H62-PRF-02: io_uring op & iocp pending Freelist Pooling
 * ================================================================ */

static void test_h62_prf_02_uring_iocp_pools(void)
{
    /* Overlapped file reads > 128 concurrent + sequential reuse (exercises both freelist hit & >128 overflow) */
    WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(fpath, L"%ls\\tt_h62_io_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
    uint8_t data[4096];
    for (int i = 0; i < 4096; i++) data[i] = (uint8_t)(i * 7 + 5);
    HANDLE fw = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD nw = 0;
    CHECK(fw != INVALID_HANDLE_VALUE && WriteFile(fw, data, sizeof data, &nw, NULL) && nw == sizeof data, "write io file");
    if (fw != INVALID_HANDLE_VALUE) CloseHandle(fw);

    HANDLE hf = CreateFileW(fpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    HANDLE cp = CreateIoCompletionPort(hf, NULL, 0x1234, 1);
    CHECK(hf != INVALID_HANDLE_VALUE && cp != NULL, "open overlapped file + IOCP");
    if (hf != INVALID_HANDLE_VALUE && cp) {
        enum { NOPS = 160 }; /* > 128 OP_POOL_CAP */
        OVERLAPPED ovs[NOPS];
        uint8_t bufs[NOPS][256];
        int pending_n = 0;
        for (int round = 0; round < 2; round++) {
            pending_n = 0;
            for (int i = 0; i < NOPS; i++) {
                memset(&ovs[i], 0, sizeof ovs[i]);
                ovs[i].Offset = (DWORD)((i % 16) * 256);
                DWORD rd = 0;
                BOOL ok = ReadFile(hf, bufs[i], 256, &rd, &ovs[i]);
                if (ok || GetLastError() == ERROR_IO_PENDING) pending_n++;
                else CHECK(0, "ReadFile %d failed err=%lu", i, (unsigned long)GetLastError());
            }
            int got_n = 0;
            while (got_n < pending_n) {
                DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *pov = NULL;
                if (!GetQueuedCompletionStatus(cp, &bytes, &key, &pov, 5000)) {
                    CHECK(0, "GQCS timeout got=%d/%d", got_n, pending_n);
                    break;
                }
                int idx = (int)(pov - ovs);
                CHECK(key == 0x1234 && bytes == 256 && idx >= 0 && idx < NOPS &&
                      memcmp(bufs[idx], data + (idx % 16) * 256, 256) == 0,
                      "file overlapped round=%d idx=%d bytes=%lu", round, idx, (unsigned long)bytes);
                got_n++;
            }
        }
        CloseHandle(cp);
        CloseHandle(hf);
    }
    DeleteFileW(fpath);

    /* Overlapped named pipe: 80 pending reads (>64 PENDING_POOL_CAP), cancel half, fulfill half, then reuse pool */
    WCHAR pname[128];
    wsprintfW(pname, L"\\\\.\\pipe\\tt_h62_pipe_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 65536, 65536, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipe");
    if (srv != INVALID_HANDLE_VALUE) {
        OVERLAPPED cov; memset(&cov, 0, sizeof cov);
        cov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        BOOL cr = ConnectNamedPipe(srv, &cov);
        CHECK(cr || GetLastError() == ERROR_IO_PENDING, "ConnectNamedPipe");
        HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE, "open pipe client");
        if (cli != INVALID_HANDLE_VALUE) {
            DWORD tr = 0;
            CHECK(GetOverlappedResult(srv, &cov, &tr, TRUE), "ConnectNamedPipe complete");

            /* Queue 80 pending reads on srv (>64 pool cap), cancel them, then do 100 rapid ping-pongs */
            enum { POPS = 80 };
            OVERLAPPED povs[POPS];
            uint8_t pbufs[POPS][16];
            for (int i = 0; i < POPS; i++) {
                memset(&povs[i], 0, sizeof povs[i]);
                povs[i].hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                DWORD rd = 0;
                BOOL r = ReadFile(srv, pbufs[i], 16, &rd, &povs[i]);
                CHECK(!r && GetLastError() == ERROR_IO_PENDING, "pipe pend read %d", i);
            }
            CHECK(CancelIoEx(srv, NULL), "CancelIoEx pipe 80 ops");
            int cancelled_ok = 1;
            for (int i = 0; i < POPS; i++) {
                DWORD rd = 0;
                BOOL r = GetOverlappedResult(srv, &povs[i], &rd, TRUE);
                if (r || GetLastError() != ERROR_OPERATION_ABORTED) cancelled_ok = 0;
                CloseHandle(povs[i].hEvent);
            }
            CHECK(cancelled_ok, "all 80 pipe ops cancelled cleanly (overflow + freelist)");

            /* 100 sequential overlapped pending pipe reads -> exercises freelist reuse */
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            int seq_ok = 1;
            for (int i = 0; i < 100; i++) {
                OVERLAPPED rov; memset(&rov, 0, sizeof rov); rov.hEvent = ev;
                ResetEvent(ev);
                uint8_t inb[8] = {0}, outb[8];
                for (int b = 0; b < 8; b++) outb[b] = (uint8_t)(i + b);
                DWORD rd = 0, wr = 0;
                BOOL r = ReadFile(srv, inb, 8, &rd, &rov);
                if (!r && GetLastError() == ERROR_IO_PENDING) {
                    OVERLAPPED wov; memset(&wov, 0, sizeof wov);
                    WriteFile(cli, outb, 8, &wr, &wov);
                    if (!GetOverlappedResult(srv, &rov, &rd, TRUE) || rd != 8 || memcmp(inb, outb, 8) != 0)
                        seq_ok = 0;
                } else {
                    seq_ok = 0;
                }
            }
            CHECK(seq_ok, "100 sequential overlapped pipe pool-reused reads match");
            CloseHandle(ev);
            CloseHandle(cli);
        }
        CloseHandle(cov.hEvent);
        CloseHandle(srv);
    }
}

/* ================================================================
 * 3. H62-PRF-03: CreateCompatibleDC / DeleteDC Fast Path + XMM6-15
 * ================================================================ */

static void test_h62_prf_03_gdi_dc_fastpath(void)
{
    int dc_ok = 1;
#ifdef __x86_64__
    unsigned char pat[10][16], got1[10][16], got2[10][16];
    xmm_fill(pat, 0x5A);
    HMODULE hgdi = GetModuleHandleA("gdi32.dll");
    void *fn_create = hgdi ? (void *)GetProcAddress(hgdi, "CreateCompatibleDC") : (void *)CreateCompatibleDC;
    void *fn_delete = hgdi ? (void *)GetProcAddress(hgdi, "DeleteDC") : (void *)DeleteDC;
#endif
    for (int i = 0; i < 1000; i++) {
#ifdef __x86_64__
        HDC hdc = (HDC)xmm_call1(fn_create, 0, pat, got1);
        BOOL del = hdc ? (BOOL)xmm_call1(fn_delete, (uintptr_t)hdc, pat, got2) : FALSE;
        if (memcmp(pat, got1, sizeof pat) != 0 || memcmp(pat, got2, sizeof pat) != 0) { dc_ok = 0; break; }
#else
        HDC hdc = CreateCompatibleDC(NULL);
        BOOL del = hdc ? DeleteDC(hdc) : FALSE;
#endif
        if (!hdc || !del) { dc_ok = 0; break; }
    }
    CHECK(dc_ok, "1000 CreateCompatibleDC/DeleteDC recycled fast-path iterations + XMM6-15 intact");

    /* Verify recycled DC has clean default state (stock objects, default text color, no stale clip) */
    HDC d1 = CreateCompatibleDC(NULL);
    SetTextColor(d1, RGB(0x12, 0x34, 0x56));
    DeleteDC(d1);
    HDC d2 = CreateCompatibleDC(NULL);
    CHECK(d2 != NULL && GetTextColor(d2) == RGB(0, 0, 0), "recycled memdc reset text color (0x%lx)", (unsigned long)GetTextColor(d2));
    DeleteDC(d2);
}

/* ================================================================
 * 4. H62-PRF-04: DirectInput COM ::Release() Fast Path + XMM6-15
 * ================================================================ */

typedef struct IUnk_ IUnk_;
typedef struct IUnkVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IUnk_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IUnk_ *);
    ULONG   (WINAPI *Release)(IUnk_ *);
} IUnkVtbl_;
struct IUnk_ { IUnkVtbl_ *lpVtbl; };

static const GUID IID_IDirectInput8W_ = { 0xBF798031, 0x483A, 0x4DA2, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };

static void test_h62_prf_04_com_release(void)
{
    HMODULE hdi = LoadLibraryA("dinput8.dll");
    if (hdi) {
        HRESULT (WINAPI *pCreate)(HINSTANCE, DWORD, const GUID *, void **, void *) =
            (HRESULT (WINAPI *)(HINSTANCE, DWORD, const GUID *, void **, void *))(void *)GetProcAddress(hdi, "DirectInput8Create");
        if (pCreate) {
            IUnk_ *di = NULL;
            HRESULT hr = pCreate(GetModuleHandleW(NULL), 0x0800, &IID_IDirectInput8W_, (void **)&di, NULL);
            CHECK(hr == S_OK && di != NULL, "DirectInput8Create hr=0x%lx", (unsigned long)hr);
            if (di) {
#ifdef __x86_64__
                unsigned char pat[10][16], got[10][16];
                xmm_fill(pat, 0x73);
                for (int i = 0; i < 64; i++) di->lpVtbl->AddRef(di);
                int refs_ok = 1, xmm_ok = 1;
                for (int i = 64; i >= 1; i--) {
                    ULONG r = (ULONG)xmm_call1((void *)di->lpVtbl->Release, (uintptr_t)di, pat, got);
                    if (r != (ULONG)i) refs_ok = 0;
                    if (memcmp(pat, got, sizeof pat) != 0) xmm_ok = 0;
                }
                CHECK(refs_ok, "DInput8 Release refcount sequence");
                CHECK(xmm_ok, "DInput8 Release preserved XMM6-15");
#endif
                CHECK(di->lpVtbl->Release(di) == 0, "DInput8 final Release == 0");
            }
        }
        FreeLibrary(hdi);
    }
}

/* ================================================================
 * 5. H62-PRF-05: tt_apc Freelist & Partial BeginPaint/EndPaint
 * ================================================================ */

static LONG g_apc_count = 0;
static LONG g_apc_order_ok = 1;

static void CALLBACK test_apc_cb(ULONG_PTR param)
{
    LONG expected = InterlockedIncrement(&g_apc_count);
    if ((ULONG_PTR)expected != param) g_apc_order_ok = 0;
}

static int g_paint_cycles = 0;
static int g_paint_clip_ok = 1;
static RECT g_expected_clip = { 10, 20, 60, 80 };
static BOOL g_expect_partial = TRUE;

static LRESULT CALLBACK paint_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        if (dc) {
            RECT cb = {0};
            GetClipBox(dc, &cb);
            if (g_expect_partial) {
                if (cb.left != g_expected_clip.left || cb.top != g_expected_clip.top ||
                    cb.right != g_expected_clip.right || cb.bottom != g_expected_clip.bottom)
                    g_paint_clip_ok = 0;
            } else {
                if (cb.left != 0 || cb.top != 0 || cb.right != 200 || cb.bottom != 200)
                    g_paint_clip_ok = 0;
            }
            EndPaint(h, &ps);
            g_paint_cycles++;
        }
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static void test_h62_prf_05_apc_and_paint_rgn(void)
{
    /* 5a: Burst > 64 APCs (overflows APC_POOL_CAP=64) + second burst reusing freelist */
    for (int round = 0; round < 3; round++) {
        g_apc_count = 0;
        g_apc_order_ok = 1;
        for (int i = 1; i <= 100; i++) {
            CHECK(QueueUserAPC(test_apc_cb, GetCurrentThread(), (ULONG_PTR)i) != 0, "QueueUserAPC %d", i);
        }
        SleepEx(0, TRUE);
        CHECK(g_apc_count == 100 && g_apc_order_ok == 1,
              "APC round %d: count=%ld order_ok=%ld", round, (long)g_apc_count, (long)g_apc_order_ok);
    }

    /* 5b: 100 partial BeginPaint/EndPaint cycles + full-client cycle (inline paint_rgn_buf) */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = paint_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TT_H62_PAINT_CLS";
    RegisterClassW(&wc);
    RECT wr = { 0, 0, 200, 200 };
    AdjustWindowRect(&wr, WS_OVERLAPPEDWINDOW, FALSE);
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"h62", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              0, 0, wr.right - wr.left, wr.bottom - wr.top, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW for BeginPaint");
    if (hw) {
        /* Drain initial full paint */
        g_expect_partial = FALSE;
        UpdateWindow(hw);

        /* 100 partial-rect BeginPaint/EndPaint cycles */
        g_paint_cycles = 0;
        g_paint_clip_ok = 1;
        g_expect_partial = TRUE;
        for (int i = 0; i < 100; i++) {
            g_expected_clip.left = 10 + (i % 5);
            g_expected_clip.top = 20 + (i % 5);
            g_expected_clip.right = 60 + (i % 5);
            g_expected_clip.bottom = 80 + (i % 5);
            InvalidateRect(hw, &g_expected_clip, FALSE);
            UpdateWindow(hw);
        }
        CHECK(g_paint_cycles == 100 && g_paint_clip_ok == 1,
              "100 partial BeginPaint/EndPaint cycles=%d clip_ok=%d", g_paint_cycles, g_paint_clip_ok);

        /* Full-client invalidate must clear paint_rgn and clip to full 200x200 */
        g_expect_partial = FALSE;
        g_paint_cycles = 0;
        g_paint_clip_ok = 1;
        InvalidateRect(hw, NULL, FALSE);
        UpdateWindow(hw);
        CHECK(g_paint_cycles == 1 && g_paint_clip_ok == 1,
              "full BeginPaint after partial cycles=%d clip_ok=%d", g_paint_cycles, g_paint_clip_ok);

        DestroyWindow(hw);
    }
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

int main(void)
{
    test_h62_prf_01_dstorage_batching();
    test_h62_prf_02_uring_iocp_pools();
    test_h62_prf_03_gdi_dc_fastpath();
    test_h62_prf_04_com_release();
    test_h62_prf_05_apc_and_paint_rgn();

    if (g_fails) {
        printf("TEST_H62_P1_PERF_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H62_P1_PERF_1440 OK\n");
    return 0;
}
