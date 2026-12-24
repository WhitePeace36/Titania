/*
 * Phase 6 Wave 6C regression test: DirectStorage 1.2+ (dstorage.dll / dstoragecore.dll),
 * real batched io_uring file I/O (+ pread fallback), real GDeflate compression/decompression,
 * custom decompression queue, tag cancellation, error records, mock D3D12 buffer upload/fence,
 * and bad-pointer probing (dual-arch x86_64 + i386).
 */
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <windows.h>
#include <initguid.h>
#include "thread_wakes.h"
#include "linux_id.h"

/* ---- DirectStorage 1.2+ ABI definitions ---- */

#define DS_SOURCE_FILE   0ULL
#define DS_SOURCE_MEMORY 1ULL
#define DS_DST_MEMORY    0
#define DS_DST_BUFFER    1
#define DS_DST_TEXTURE   2
#define DS_COMP_NONE     0
#define DS_COMP_GDEFLATE 1
#define DS_COMP_CUSTOM_0 0x80
#define DS_PRIO_NORMAL   0
#define DS_MIN_QUEUE_CAP 0x80
#define DS_MAX_QUEUE_CAP 0x2000
#define DS_CMD_REQUEST   0
#define DS_COMP_SUPPORT_CPU_FALLBACK 0x04
#define DS_GET_REQ_SELECT_CUSTOM     0x01
#define DS_TYPES(src, dst) ((UINT64)(src) | ((UINT64)(dst) << 1))

#define E_DS_INVALID_QUEUE_CAPACITY    ((HRESULT)0x89240003L)
#define E_DS_END_OF_FILE               ((HRESULT)0x89240007L)
#define E_DS_FILE_NOT_OPEN             ((HRESULT)0x8924000AL)
#define E_DS_INVALID_DESTINATION_SIZE  ((HRESULT)0x8924000FL)
#define E_DS_INVALID_QUEUE_PRIORITY    ((HRESULT)0x89240013L)
#define E_DS_INVALID_SOURCE_TYPE       ((HRESULT)0x89240015L)
#define E_DS_INDEX_BOUND               ((HRESULT)0x89240016L)
#define E_DS_STAGING_BUFFER_LOCKED     ((HRESULT)0x8924001FL)
#define E_DS_INVALID_STAGING_BUFFER_SZ ((HRESULT)0x89240020L)
#define E_DS_DECOMPRESSION_ERROR       ((HRESULT)0x89240030L)
#define E_DS_ACCESS_VIOLATION          ((HRESULT)0x89240038L)

typedef struct {
    UINT32 NumSubmitThreads;
    INT32  NumBuiltInCpuDecompressionThreads;
    BOOL   ForceMappingLayer, DisableBypassIO, DisableTelemetry,
           DisableGpuDecompressionMetacommand, DisableGpuDecompression;
} DS_CONFIG;

typedef struct {
    UINT32 NumSubmitThreads;
    INT32  NumBuiltInCpuDecompressionThreads;
    BOOL   ForceMappingLayer, DisableBypassIO, DisableTelemetry,
           DisableGpuDecompressionMetacommand, DisableGpuDecompression,
           ForceFileBuffering;
} DS_CONFIG1;

typedef struct {
    UINT64 SourceType;
    UINT16 Capacity;
    INT8   Priority;
    const char *Name;
    void *Device;
} DS_QUEUE_DESC;

typedef struct {
    DS_QUEUE_DESC Desc;
    UINT16 EmptySlotCount, RequestCountUntilAutoSubmit;
} DS_QUEUE_INFO;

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

typedef struct {
    UINT64 Id;
    UINT8  CompressionFormat;
    UINT8  Reserved[3];
    UINT32 Flags;
    UINT64 SrcSize;
    const void *SrcBuffer;
    UINT64 DstSize;
    void  *DstBuffer;
} DS_CUSTOM_REQ;

typedef struct {
    UINT64  Id;
    HRESULT Result;
} DS_CUSTOM_RES;

_Static_assert(sizeof(DS_REQUEST) == 104, "DS_REQUEST size");
_Static_assert(sizeof(DS_ERROR_RECORD) == 704, "DS_ERROR_RECORD size");
_Static_assert(sizeof(DS_CUSTOM_REQ) == 48, "DS_CUSTOM_REQ size");
_Static_assert(sizeof(DS_CUSTOM_RES) == 16, "DS_CUSTOM_RES size");

#define IUNK(T) \
    HRESULT (WINAPI *QueryInterface)(T *, REFIID, void **); \
    ULONG   (WINAPI *AddRef)(T *); \
    ULONG   (WINAPI *Release)(T *);

typedef struct IDStorageFile { const struct { IUNK(struct IDStorageFile)
    void    (WINAPI *Close)(struct IDStorageFile *);
    HRESULT (WINAPI *GetFileInformation)(struct IDStorageFile *, BY_HANDLE_FILE_INFORMATION *);
} *lpVtbl; } IDStorageFile;

typedef struct IDStorageStatusArray { const struct { IUNK(struct IDStorageStatusArray)
    BOOLEAN (WINAPI *IsComplete)(struct IDStorageStatusArray *, UINT32);
    HRESULT (WINAPI *GetHResult)(struct IDStorageStatusArray *, UINT32);
} *lpVtbl; } IDStorageStatusArray;

typedef struct IDStorageQueue2 { const struct { IUNK(struct IDStorageQueue2)
    void   (WINAPI *EnqueueRequest)(struct IDStorageQueue2 *, const DS_REQUEST *);
    void   (WINAPI *EnqueueStatus)(struct IDStorageQueue2 *, IDStorageStatusArray *, UINT32);
    void   (WINAPI *EnqueueSignal)(struct IDStorageQueue2 *, void *, UINT64);
    void   (WINAPI *Submit)(struct IDStorageQueue2 *);
    void   (WINAPI *CancelRequestsWithTag)(struct IDStorageQueue2 *, UINT64, UINT64);
    void   (WINAPI *Close)(struct IDStorageQueue2 *);
    HANDLE (WINAPI *GetErrorEvent)(struct IDStorageQueue2 *);
    void   (WINAPI *RetrieveErrorRecord)(struct IDStorageQueue2 *, DS_ERROR_RECORD *);
    void   (WINAPI *Query)(struct IDStorageQueue2 *, DS_QUEUE_INFO *);
    void   (WINAPI *EnqueueSetEvent)(struct IDStorageQueue2 *, HANDLE);
    UINT32 (WINAPI *GetCompressionSupport)(struct IDStorageQueue2 *, UINT8);
} *lpVtbl; } IDStorageQueue2;

typedef struct IDStorageFactory { const struct { IUNK(struct IDStorageFactory)
    HRESULT (WINAPI *CreateQueue)(struct IDStorageFactory *, const DS_QUEUE_DESC *, REFIID, void **);
    HRESULT (WINAPI *OpenFile)(struct IDStorageFactory *, const WCHAR *, REFIID, void **);
    HRESULT (WINAPI *CreateStatusArray)(struct IDStorageFactory *, UINT32, const char *, REFIID, void **);
    void    (WINAPI *SetDebugFlags)(struct IDStorageFactory *, UINT32);
    HRESULT (WINAPI *SetStagingBufferSize)(struct IDStorageFactory *, UINT32);
} *lpVtbl; } IDStorageFactory;

typedef struct IDStorageCompressionCodec { const struct { IUNK(struct IDStorageCompressionCodec)
    HRESULT (WINAPI *CompressBuffer)(struct IDStorageCompressionCodec *, const void *, size_t, INT32, void *, size_t, size_t *);
    HRESULT (WINAPI *DecompressBuffer)(struct IDStorageCompressionCodec *, const void *, size_t, void *, size_t, size_t *);
    size_t  (WINAPI *CompressBufferBound)(struct IDStorageCompressionCodec *, size_t);
} *lpVtbl; } IDStorageCompressionCodec;

typedef struct IDStorageCustomDecompressionQueue1 { const struct { IUNK(struct IDStorageCustomDecompressionQueue1)
    HANDLE  (WINAPI *GetEvent)(struct IDStorageCustomDecompressionQueue1 *);
    HRESULT (WINAPI *GetRequests)(struct IDStorageCustomDecompressionQueue1 *, UINT32, DS_CUSTOM_REQ *, UINT32 *);
    HRESULT (WINAPI *SetRequestResults)(struct IDStorageCustomDecompressionQueue1 *, UINT32, const DS_CUSTOM_RES *);
    HRESULT (WINAPI *GetRequests1)(struct IDStorageCustomDecompressionQueue1 *, UINT32, UINT32, DS_CUSTOM_REQ *, UINT32 *);
} *lpVtbl; } IDStorageCustomDecompressionQueue1;

DEFINE_GUID(IID_IDStorageFactory, 0x6924ea0c, 0xc3cd, 0x4826, 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1);
DEFINE_GUID(IID_IDStorageFile, 0x5de95e7b, 0x955a, 0x4868, 0xa7, 0x3c, 0x24, 0x3b, 0x29, 0xf4, 0xb8, 0xda);
DEFINE_GUID(IID_IDStorageQueue, 0xcfdbd83f, 0x9e06, 0x4fda, 0x8e, 0xa5, 0x69, 0x04, 0x21, 0x37, 0xf4, 0x9b);
DEFINE_GUID(IID_IDStorageQueue1, 0xdd2f482c, 0x5eff, 0x41e8, 0x9c, 0x9e, 0xd2, 0x37, 0x4b, 0x27, 0x81, 0x28);
DEFINE_GUID(IID_IDStorageQueue2, 0xb1c9d643, 0x3a49, 0x44a2, 0xb4, 0x6f, 0x65, 0x36, 0x49, 0x47, 0x0d, 0x18);
DEFINE_GUID(IID_IDStorageStatusArray, 0x82397587, 0x7cd5, 0x453b, 0xa0, 0x2e, 0x31, 0x37, 0x9b, 0xd6, 0x46, 0x56);
DEFINE_GUID(IID_IDStorageCompressionCodec, 0x84ef5121, 0x9b43, 0x4d03, 0xb5, 0xc1, 0xcc, 0x34, 0x60, 0x6b, 0x26, 0x2d);
DEFINE_GUID(IID_IDStorageCustomDecompressionQueue, 0x97179b2f, 0x2c21, 0x49ca, 0x82, 0x91, 0x4e, 0x1b, 0xf4, 0xa1, 0x60, 0xdf);
DEFINE_GUID(IID_IDStorageCustomDecompressionQueue1, 0x0d47c6c9, 0xe61a, 0x4706, 0x93, 0xb4, 0x68, 0xbf, 0xe3, 0xf4, 0xaa, 0x4a);
DEFINE_GUID(IID_BOGUS, 0x11111111, 0x2222, 0x3333, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb);

static int fails;
#define ok(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static WCHAR tmpdir[MAX_PATH];
static void tmpname(WCHAR *out, const WCHAR *name) { swprintf(out, MAX_PATH, L"%ls%ls", tmpdir, name); }

static BOOL write_file(const WCHAR *path, const void *data, DWORD size)
{
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    DWORD w = 0;
    BOOL r = WriteFile(f, data, size, &w, NULL) && w == size;
    CloseHandle(f);
    return r;
}

static void fill_pattern(uint8_t *p, size_t n, unsigned seed)
{
    unsigned s = seed * 2654435761u + 1u;
    for (size_t i = 0; i < n; i++) {
        if ((i >> 11) % 3 == 0) { s ^= s << 13; s ^= s >> 17; s ^= s << 5; p[i] = (uint8_t)s; }
        else if ((i >> 11) % 3 == 1) p[i] = (uint8_t)"Titania DirectStorage GDeflate "[i % 31];
        else p[i] = (uint8_t)((i / 5 + seed) & 0xFF);
    }
}

static void fill_random(uint8_t *p, size_t n, unsigned seed)
{
    uint32_t s = seed ^ 0x9E3779B9u;
    for (size_t i = 0; i < n; i++) {
        s ^= s << 13; s ^= s >> 17; s ^= s << 5;
        p[i] = (uint8_t)(s >> 16);
    }
}

/* ---- Lightweight Mock ID3D12Fence & ID3D12Device/Resource for CPU-only GPU upload/signal verification ---- */

typedef struct MockFence {
    const void *vtbl;
    LONG refs;
    UINT64 value;
    HANDLE ev;
} MockFence;

static HRESULT WINAPI mf_qi(MockFence *This, REFIID riid, void **ppv) { (void)This; (void)riid; *ppv = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mf_addref(MockFence *This) { return (ULONG)InterlockedIncrement(&This->refs); }
static ULONG   WINAPI mf_release(MockFence *This) { return (ULONG)InterlockedDecrement(&This->refs); }
static HRESULT WINAPI mf_stub(MockFence *This, ...) { (void)This; return E_NOTIMPL; }
static UINT64  WINAPI mf_get_val(MockFence *This) { return This->value; }
static HRESULT WINAPI mf_set_ev(MockFence *This, UINT64 v, HANDLE h) { if (This->value >= v && h) SetEvent(h); return S_OK; }
static HRESULT WINAPI mf_signal(MockFence *This, UINT64 v) { This->value = v; if (This->ev) SetEvent(This->ev); return S_OK; }
static const void *const mock_fence_vtbl[11] = {
    (void *)mf_qi, (void *)mf_addref, (void *)mf_release,
    (void *)mf_stub, (void *)mf_stub, (void *)mf_stub, (void *)mf_stub, (void *)mf_stub,
    (void *)mf_get_val, (void *)mf_set_ev, (void *)mf_signal
};

typedef struct MockRes {
    const void *vtbl;
    LONG refs;
    uint8_t *buf;
    size_t size;
} MockRes;

static HRESULT WINAPI mr_qi(MockRes *This, REFIID r, void **p) { (void)This; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mr_addref(MockRes *This) { return (ULONG)InterlockedIncrement(&This->refs); }
static ULONG   WINAPI mr_release(MockRes *This) {
    LONG r = InterlockedDecrement(&This->refs);
    if (!r && This->buf) { free(This->buf); This->buf = NULL; free(This); }
    return (ULONG)r;
}
static HRESULT WINAPI mr_stub(MockRes *This, ...) { (void)This; return E_NOTIMPL; }
static HRESULT WINAPI mr_map(MockRes *This, UINT sub, const void *rng, void **pp) { (void)sub; (void)rng; *pp = This->buf; return S_OK; }
static void    WINAPI mr_unmap(MockRes *This, UINT sub, const void *rng) { (void)This; (void)sub; (void)rng; }
static void   *WINAPI mr_get_desc(MockRes *This, void *out) { memset(out, 0, 56); return out; }
static const void *const mock_res_vtbl[15] = {
    (void *)mr_qi, (void *)mr_addref, (void *)mr_release,
    (void *)mr_stub, (void *)mr_stub, (void *)mr_stub, (void *)mr_stub, (void *)mr_stub,
    (void *)mr_map, (void *)mr_unmap, (void *)mr_get_desc,
    (void *)mr_stub, (void *)mr_stub, (void *)mr_stub, (void *)mr_stub
};

typedef struct MockSimple { const void *vtbl; LONG refs; } MockSimple;
static HRESULT WINAPI ms_qi(MockSimple *t, REFIID r, void **p) { (void)t; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI ms_addref(MockSimple *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG   WINAPI ms_release(MockSimple *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI ms_ok(MockSimple *t) { (void)t; return S_OK; }
static HRESULT WINAPI ms_reset2(MockSimple *t, void *a, void *b) { (void)t; (void)a; (void)b; return S_OK; }
static void    WINAPI ms_exec(MockSimple *t, UINT n, void **l) { (void)t; (void)n; (void)l; }
static HRESULT WINAPI ms_cq_sig(MockSimple *t, MockFence *f, UINT64 v) { (void)t; return mf_signal(f, v); }
static void    WINAPI ms_copy_buf(MockSimple *t, MockRes *dst, UINT64 doff, MockRes *src, UINT64 soff, UINT64 n)
{
    (void)t;
    if (dst && src && doff + n <= dst->size && soff + n <= src->size)
        memcpy(dst->buf + doff, src->buf + soff, (size_t)n);
}

static MockSimple g_cq = { NULL, 1 }, g_ca = { NULL, 1 }, g_cl = { NULL, 1 };
static MockFence  g_dev_fence = { mock_fence_vtbl, 1, 0, NULL };

static const void *const mock_cq_vtbl[19] = {
    (void *)ms_qi, (void *)ms_addref, (void *)ms_release,
    (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok,
    (void *)ms_ok, (void *)ms_ok, (void *)ms_exec, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok,
    (void *)ms_cq_sig, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok
};
static const void *const mock_ca_vtbl[9] = {
    (void *)ms_qi, (void *)ms_addref, (void *)ms_release,
    (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok,
    (void *)ms_ok
};
static const void *const mock_cl_vtbl[20] = {
    (void *)ms_qi, (void *)ms_addref, (void *)ms_release,
    (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok,
    (void *)ms_ok, (void *)ms_ok, (void *)ms_reset2, (void *)ms_ok,
    (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_copy_buf,
    (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok
};

typedef struct MockDev { const void *vtbl; LONG refs; } MockDev;
static HRESULT WINAPI md_create_cq(MockDev *t, const void *d, REFIID r, void **p) { (void)t; (void)d; (void)r; ms_addref(&g_cq); *p = &g_cq; return S_OK; }
static HRESULT WINAPI md_create_ca(MockDev *t, INT32 ty, REFIID r, void **p) { (void)t; (void)ty; (void)r; ms_addref(&g_ca); *p = &g_ca; return S_OK; }
static HRESULT WINAPI md_create_cl(MockDev *t, UINT32 m, INT32 ty, void *ca, void *pso, REFIID r, void **p) { (void)t; (void)m; (void)ty; (void)ca; (void)pso; (void)r; ms_addref(&g_cl); *p = &g_cl; return S_OK; }
static HRESULT WINAPI md_create_res(MockDev *t, const void *hp, INT32 hf, const void *rd, INT32 st, const void *cv, REFIID r, void **p)
{
    (void)t; (void)hp; (void)hf; (void)st; (void)cv; (void)r;
    UINT64 width = 0;
    memcpy(&width, (const uint8_t *)rd + 16, sizeof width);
    MockRes *res = calloc(1, sizeof *res);
    res->vtbl = mock_res_vtbl;
    res->refs = 1;
    res->size = (size_t)width;
    res->buf = calloc(1, res->size ? res->size : 1);
    *p = res;
    return S_OK;
}
static HRESULT WINAPI md_create_fence(MockDev *t, UINT64 v, INT32 f, REFIID r, void **p) { (void)t; (void)v; (void)f; (void)r; mf_addref(&g_dev_fence); *p = &g_dev_fence; return S_OK; }
static void    WINAPI md_get_fp_invalid(MockDev *t, const void *rd, UINT32 first, UINT32 num, UINT64 base,
                                        void *fp, UINT32 *rows, UINT64 *rbytes, UINT64 *total)
{
    (void)t; (void)rd; (void)first; (void)num; (void)base; (void)fp;
    if (rows) *rows = 1;
    if (rbytes) *rbytes = 64;
    if (total) *total = UINT64_MAX;
}
static const void *const mock_dev_vtbl[40] = {
    (void *)ms_qi, (void *)ms_addref, (void *)ms_release,
    (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok,
    (void *)md_create_cq, (void *)md_create_ca, (void *)ms_ok, (void *)ms_ok, (void *)md_create_cl,
    (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok,
    (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok,
    (void *)md_create_res, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok, (void *)ms_ok,
    (void *)ms_ok, (void *)ms_ok, (void *)md_create_fence, (void *)ms_ok, (void *)md_get_fp_invalid, (void *)ms_ok
};

static DWORD WINAPI close_queue_thread(void *arg)
{
    IDStorageQueue2 *q = (IDStorageQueue2 *)arg;
    q->lpVtbl->Close(q);
    return 0;
}

/* ---- Custom Decompression Worker Thread ---- */

typedef struct CustomCtx {
    IDStorageCustomDecompressionQueue1 *cq;
    HANDLE stop_ev;
    HRESULT forced_hr;
    LONG handled;
} CustomCtx;

static DWORD WINAPI custom_decomp_thread(void *arg)
{
    CustomCtx *ctx = (CustomCtx *)arg;
    HANDLE ev = ctx->cq->lpVtbl->GetEvent(ctx->cq);
    HANDLE waits[2] = { ctx->stop_ev, ev };
    for (;;) {
        DWORD w = WaitForMultipleObjects(2, waits, FALSE, 5000);
        if (w == WAIT_OBJECT_0 || w == WAIT_TIMEOUT) break;
        DS_CUSTOM_REQ reqs[4];
        UINT32 n = 0;
        HRESULT hr = ctx->cq->lpVtbl->GetRequests1(ctx->cq, DS_GET_REQ_SELECT_CUSTOM, 4, reqs, &n);
        if (hr != S_OK || n == 0) continue;
        DS_CUSTOM_RES res[4];
        for (UINT32 i = 0; i < n; i++) {
            res[i].Id = reqs[i].Id;
            if (ctx->forced_hr < 0) {
                res[i].Result = ctx->forced_hr;
            } else if (reqs[i].CompressionFormat == DS_COMP_CUSTOM_0 && reqs[i].SrcSize == reqs[i].DstSize) {
                const uint8_t *s = (const uint8_t *)reqs[i].SrcBuffer;
                uint8_t *d = (uint8_t *)reqs[i].DstBuffer;
                for (UINT64 k = 0; k < reqs[i].DstSize; k++) d[k] = (uint8_t)(s[k] ^ 0xA5u);
                res[i].Result = S_OK;
            } else {
                res[i].Result = E_FAIL;
            }
            InterlockedIncrement(&ctx->handled);
        }
        ctx->cq->lpVtbl->SetRequestResults(ctx->cq, n, res);
    }
    if (ev) CloseHandle(ev);
    return 0;
}

/* Build a minimal valid fixed-Huffman (BTYPE=1) single-tile GDeflate vector encoding "HELLO" */
static size_t build_fixed_huffman_vector(uint8_t *out)
{
    /* RFC 1951 fixed Huffman: literals 0..143 are 8-bit codes 00110000..10111111 (bit-reversed LSB-first),
     * EOB (256) is 7-bit 0000000.
     * Lane 0: BFINAL=1, BTYPE=1 (3 bits: 0b011) followed by 'H' (0x48 -> 0x30+0x48 = 0x78 = 01111000 -> rev 00011110 = 0x1E)
     * Lane 1: 'E' (0x45 -> 0x75 = 01110101 -> rev 10101110 = 0xAE)
     * Lane 2: 'L' (0x4C -> 0x7C = 01111100 -> rev 00111110 = 0x3E)
     * Lane 3: 'L' -> 0x3E
     * Lane 4: 'O' (0x4F -> 0x7F = 01111111 -> rev 11111110 = 0xFE)
     * Lane 5: EOB (256) -> 7 bits of 0
     */
    memset(out, 0, 8 + 4 + 32 * 4);
    out[0] = 0x04; out[1] = 0xFB;
    out[2] = 1; out[3] = 0;                 /* num_tiles = 1 */
    uint32_t flags = 1u | (5u << 2);        /* tile_size_idx = 1 (64 KiB), last_tile_size = 5 */
    memcpy(out + 4, &flags, 4);
    uint32_t tsz = 32u * 4u;                /* 32 initial u32 words */
    memcpy(out + 8, &tsz, 4);
    uint32_t words[32];
    memset(words, 0, sizeof words);
    words[0] = 0x3u | (0x1Eu << 3);         /* BFINAL=1, BTYPE=1, then 'H' */
    words[1] = 0xAEu;                       /* 'E' */
    words[2] = 0x3Eu;                       /* 'L' */
    words[3] = 0x3Eu;                       /* 'L' */
    words[4] = 0xFEu;                       /* 'O' */
    words[5] = 0x00u;                       /* EOB (7 zero bits) */
    memcpy(out + 12, words, sizeof words);
    return 12 + sizeof words;
}

/* A decompression thread is terminated, or stands suspended, inside SetRequestResults right after it let go of the queue: Close
 * comes back all the same (bug: the request was off the list and not marked as done, nobody woke the queue's thread).
 * Needs TITANIA_TEST_HOOKS=1: the thread is held there. */
static IDStorageCustomDecompressionQueue1 *held_cq;
static DS_CUSTOM_RES held_res;
static volatile DWORD held_tid, held_back;
static DWORD WINAPI held_thread(void *arg)
{
    (void)arg;
    held_tid = GetCurrentThreadId();
    held_cq->lpVtbl->SetRequestResults(held_cq, 1, &held_res);
    held_back = 1;
    return 0;
}
static int test_ended(void)
{
    HRESULT (WINAPI *get)(REFIID, void **) = (void *)GetProcAddress(LoadLibraryA("dstorage.dll"), "DStorageGetFactory");
    LONGLONG (WINAPI *hook)(int, DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    static uint8_t src[4096], dst[4096];
    IDStorageFactory *factory = NULL;
    ok(get(&IID_IDStorageFactory, (void **)&factory) == S_OK, "DStorageGetFactory");
    ok(factory->lpVtbl->QueryInterface(factory, &IID_IDStorageCustomDecompressionQueue1, (void **)&held_cq) == S_OK, "the queue for custom formats");
    HANDLE ev = held_cq->lpVtbl->GetEvent(held_cq);
    ok(hook && !hook(65, 5000), "no test hook: is TITANIA_TEST_HOOKS set?");
    for (int suspend = 0; suspend < 2; suspend++) {
        const char *what = suspend ? "suspended" : "terminated";
        DS_QUEUE_DESC qd = { DS_SOURCE_MEMORY, 128, DS_PRIO_NORMAL, what, NULL };
        IDStorageQueue2 *q = NULL;
        ok(factory->lpVtbl->CreateQueue(factory, &qd, &IID_IDStorageQueue2, (void **)&q) == S_OK, "CreateQueue");
        DS_REQUEST r;
        memset(&r, 0, sizeof r);
        r.Options.CompressionFormat = DS_COMP_CUSTOM_0;
        r.Options.Types = DS_TYPES(DS_SOURCE_MEMORY, DS_DST_MEMORY);
        r.Source.Memory.Source = src;
        r.Source.Memory.Size = sizeof src;
        r.Destination.Memory.Buffer = dst;
        r.Destination.Memory.Size = sizeof dst;
        r.UncompressedSize = sizeof dst;
        q->lpVtbl->EnqueueRequest(q, &r);
        q->lpVtbl->Submit(q);
        DS_CUSTOM_REQ req; UINT32 n = 0;
        ok(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0 && held_cq->lpVtbl->GetRequests1(held_cq, DS_GET_REQ_SELECT_CUSTOM, 1, &req, &n) == S_OK && n == 1, "%s: no request", what);
        held_res = (DS_CUSTOM_RES){ req.Id, S_OK };
        held_tid = held_back = 0;
        HANDLE t = CreateThread(NULL, 0, held_thread, NULL, 0, NULL);
        while (!held_tid) SwitchToThread();
        char p[MAX_PATH], l[256], state = 0;
        snprintf(p, sizeof p, "Z:\\proc\\self\\task\\%lu\\status", linux_id(held_tid));
        while (state != 'S' && !held_back) {   /* until it sleeps in the call */
            SwitchToThread();
            FILE *f = fopen(p, "r");
            while (f && fgets(l, sizeof l, f)) if (sscanf(l, "State: %c", &state) == 1) break;
            if (f) fclose(f);
        }
        ok(state == 'S' && !held_back, "%s: the thread is not held", what);
        if (suspend) ok(SuspendThread(t) == 0, "SuspendThread %lu", GetLastError());
        else ok(TerminateThread(t, 7) && WaitForSingleObject(t, 3000) == WAIT_OBJECT_0, "TerminateThread %lu", GetLastError());
        HANDLE c = CreateThread(NULL, 0, close_queue_thread, q, 0, NULL);
        BOOL closed = WaitForSingleObject(c, 1500) == WAIT_OBJECT_0;
        ok(closed, "Close waits for ever: the thread that reported the result is %s", what);
        if (!closed) continue;
        CloseHandle(c);
        if (suspend) ok(ResumeThread(t) == 1 && WaitForSingleObject(t, 3000) == WAIT_OBJECT_0 && held_back, "the resumed thread does not come back");
        CloseHandle(t);
        q->lpVtbl->Release(q);
    }
    printf(fails ? "TEST_P6C_DSTORAGE_1440 FAIL (%d)\n" : "TEST_P6C_DSTORAGE_1440 OK\n", fails);
    if (fails) TerminateProcess(GetCurrentProcess(), 1);   /* (threads may still wait) */
    CloseHandle(ev);
    held_cq->lpVtbl->Release(held_cq);
    factory->lpVtbl->Release(factory);
    return 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "ended")) return test_ended();
    g_cq.vtbl = mock_cq_vtbl;
    g_ca.vtbl = mock_ca_vtbl;
    g_cl.vtbl = mock_cl_vtbl;
    GetTempPathW(MAX_PATH, tmpdir);

    /* 1. Load both dstorage.dll and dstoragecore.dll */
    HMODULE m_ds = LoadLibraryA("dstorage.dll");
    HMODULE m_core = LoadLibraryA("dstoragecore.dll");
    ok(m_ds != NULL, "LoadLibraryA(dstorage.dll) failed: %lu", GetLastError());
    ok(m_core != NULL, "LoadLibraryA(dstoragecore.dll) failed: %lu", GetLastError());
    if (!m_ds) { printf("TEST_P6C_DSTORAGE_1440 FAIL (%d)\n", fails); return 1; }

    HRESULT (WINAPI *pGetFactory)(REFIID, void **) = (void *)GetProcAddress(m_ds, "DStorageGetFactory");
    HRESULT (WINAPI *pSetCfg)(const DS_CONFIG *) = (void *)GetProcAddress(m_ds, "DStorageSetConfiguration");
    HRESULT (WINAPI *pSetCfg1)(const DS_CONFIG1 *) = (void *)GetProcAddress(m_ds, "DStorageSetConfiguration1");
    HRESULT (WINAPI *pCreateCodec)(UINT8, UINT32, REFIID, void **) = (void *)GetProcAddress(m_ds, "DStorageCreateCompressionCodec");
    ok(pGetFactory && pSetCfg && pSetCfg1 && pCreateCodec, "missing dstorage.dll exports");
    if (m_core) {
        ok(GetProcAddress(m_core, "DStorageGetFactory") != NULL, "dstoragecore.dll missing DStorageGetFactory");
        ok(GetProcAddress(m_core, "DStorageSetConfiguration1") != NULL, "dstoragecore.dll missing DStorageSetConfiguration1");
    }

    /* 2. Configuration & bad pointer probing */
    void *bad_ptr = (void *)(ULONG_PTR)0x1234;
    ok(pSetCfg(NULL) == S_OK, "DStorageSetConfiguration(NULL) should succeed");
    ok(pSetCfg((const DS_CONFIG *)bad_ptr) == E_POINTER, "DStorageSetConfiguration(bad_ptr) != E_POINTER");
    DS_CONFIG1 cfg1 = { 0 };
    cfg1.ForceFileBuffering = TRUE;
    cfg1.DisableBypassIO = FALSE;
    ok(pSetCfg1(&cfg1) == E_INVALIDARG, "ForceFileBuffering without DisableBypassIO should fail");
    cfg1.DisableBypassIO = TRUE;
    cfg1.NumBuiltInCpuDecompressionThreads = 2;
    ok(pSetCfg1(&cfg1) == S_OK, "DStorageSetConfiguration1 valid failed");

    IDStorageFactory *factory = (IDStorageFactory *)(ULONG_PTR)0xdead;
    ok(pGetFactory(&IID_IDStorageFactory, NULL) == E_POINTER, "GetFactory(NULL ppv)");
    ok(pGetFactory((REFIID)bad_ptr, (void **)&factory) == E_POINTER && factory == NULL, "GetFactory(bad riid)");
    factory = (IDStorageFactory *)(ULONG_PTR)0xdead;
    ok(pGetFactory(&IID_BOGUS, (void **)&factory) == E_NOINTERFACE && factory == NULL, "GetFactory(bogus iid)");
    ok(pGetFactory(&IID_IDStorageFactory, (void **)&factory) == S_OK && factory != NULL, "GetFactory(IDStorageFactory)");

    /* 3. GDeflate Codec: round-trip (empty, small, 64K, multi-tile 600K, random, fixed-Huffman vector, corrupt) */
    IDStorageCompressionCodec *codec = NULL;
    ok(pCreateCodec(0x55, 0, &IID_IDStorageCompressionCodec, (void **)&codec) == E_INVALIDARG && codec == NULL, "invalid codec format");
    ok(pCreateCodec(DS_COMP_GDEFLATE, 0, &IID_IDStorageCompressionCodec, (void **)&codec) == S_OK && codec != NULL, "create GDeflate codec");
    if (codec) {
        /* Empty */
        uint8_t c0[32]; size_t cs0 = 0, us0 = 99;
        ok(codec->lpVtbl->CompressBuffer(codec, NULL, 0, 0, c0, sizeof c0, &cs0) == S_OK && cs0 == 8 && c0[0] == 0x04 && c0[1] == 0xFB,
           "empty GDeflate compress: cs0=%zu hdr=%02x%02x", cs0, c0[0], c0[1]);
        ok(codec->lpVtbl->DecompressBuffer(codec, c0, cs0, NULL, 0, &us0) == S_OK && us0 == 0, "empty GDeflate decompress");

        /* Fixed-Huffman (BTYPE=1) hand-crafted GDeflate vector */
        uint8_t fh_vec[256], fh_out[16];
        size_t fh_len = build_fixed_huffman_vector(fh_vec), fh_got = 0;
        ok(codec->lpVtbl->DecompressBuffer(codec, fh_vec, fh_len, fh_out, sizeof fh_out, &fh_got) == S_OK
           && fh_got == 5 && !memcmp(fh_out, "HELLO", 5), "fixed-Huffman GDeflate vector failed (got=%zu)", fh_got);

        /* Multi-tile 600 KiB compressible payload across all 3 levels (0=default, 1=fastest, 2=best) */
        const size_t N = 600 * 1024;
        uint8_t *raw = malloc(N), *dec = malloc(N);
        fill_pattern(raw, N, 42);
        size_t bound = codec->lpVtbl->CompressBufferBound(codec, N);
        ok(bound > N, "CompressBufferBound(%zu) = %zu", N, bound);
        uint8_t *comp = malloc(bound);
        for (int lvl = 0; lvl <= 2; lvl++) {
            size_t csz = 0, usz = 0;
            HRESULT hr = codec->lpVtbl->CompressBuffer(codec, raw, N, lvl, comp, bound, &csz);
            ok(hr == S_OK && csz > 8 && csz < N && comp[0] == 0x04 && comp[1] == 0xFB,
               "CompressBuffer lvl=%d hr=%#lx csz=%zu", lvl, (unsigned long)hr, csz);
            uint16_t ntiles = (uint16_t)(comp[2] | ((uint16_t)comp[3] << 8));
            ok(ntiles == 10, "expected 10 tiles for 600 KiB, got %u", ntiles);
            memset(dec, 0xCC, N);
            hr = codec->lpVtbl->DecompressBuffer(codec, comp, csz, dec, N, &usz);
            ok(hr == S_OK && usz == N && !memcmp(dec, raw, N), "DecompressBuffer lvl=%d hr=%#lx usz=%zu", lvl, (unsigned long)hr, usz);
        }

        /* Exact 64 KiB single-tile boundary */
        size_t c64 = 0, u64 = 0;
        ok(codec->lpVtbl->CompressBuffer(codec, raw, 65536, 0, comp, bound, &c64) == S_OK, "64K compress");
        memset(dec, 0, 65536);
        ok(codec->lpVtbl->DecompressBuffer(codec, comp, c64, dec, 65536, &u64) == S_OK && u64 == 65536 && !memcmp(dec, raw, 65536),
           "64K round-trip");

        /* Incompressible random 140 KiB (3 tiles -> stored blocks) */
        const size_t NR = 140 * 1024;
        fill_random(raw, NR, 12345);
        size_t cr = 0, ur = 0;
        ok(codec->lpVtbl->CompressBuffer(codec, raw, NR, 0, comp, bound, &cr) == S_OK && cr <= bound, "random compress");
        memset(dec, 0, NR);
        ok(codec->lpVtbl->DecompressBuffer(codec, comp, cr, dec, NR, &ur) == S_OK && ur == NR && !memcmp(dec, raw, NR),
           "random round-trip");

        /* Corrupt / truncated / forged bitstream rejection + bad pointer probing */
        uint8_t bad_magic[16] = { 0x04, 0xAA, 1, 0, 1, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0 };
        size_t out_n = 0;
        ok(codec->lpVtbl->DecompressBuffer(codec, bad_magic, sizeof bad_magic, dec, 1024, &out_n) == E_DS_DECOMPRESSION_ERROR,
           "bad magic not rejected");
        ok(codec->lpVtbl->DecompressBuffer(codec, comp, 4, dec, NR, &out_n) == E_DS_DECOMPRESSION_ERROR, "truncated header");
        ok(codec->lpVtbl->DecompressBuffer(codec, comp, cr / 2, dec, NR, &out_n) == E_DS_DECOMPRESSION_ERROR, "truncated stream");
        ok(codec->lpVtbl->DecompressBuffer(codec, comp, cr, dec, NR - 1, &out_n) == E_DS_DECOMPRESSION_ERROR, "dst too small");
        /* Flip bytes inside compressed dynamic stream */
        fill_pattern(raw, 65536, 99);
        codec->lpVtbl->CompressBuffer(codec, raw, 65536, 0, comp, bound, &c64);
        for (size_t i = 20; i < c64; i += 29) comp[i] ^= 0xFF;
        ok(codec->lpVtbl->DecompressBuffer(codec, comp, c64, dec, 65536, &out_n) == E_DS_DECOMPRESSION_ERROR, "corrupt payload");
        /* Forged reserved bits & out-of-range tile offset */
        uint8_t forged[24] = { 0x04, 0xFB, 2, 0, 0x01, 0x00, 0xF0, 0xFF, 4, 0, 0, 0, 99, 0, 0, 0 };
        ok(codec->lpVtbl->DecompressBuffer(codec, forged, sizeof forged, dec, 131072, &out_n) == E_DS_DECOMPRESSION_ERROR, "forged header");
        size_t dummy_sz = 0;
        ok(codec->lpVtbl->CompressBuffer(codec, bad_ptr, 64, 0, comp, bound, &dummy_sz) == E_POINTER, "CompressBuffer bad src");
        ok(codec->lpVtbl->DecompressBuffer(codec, bad_ptr, 64, dec, 64, &out_n) == E_POINTER, "DecompressBuffer bad src");
        ok(codec->lpVtbl->DecompressBuffer(codec, comp, c64, bad_ptr, 64, &out_n) == E_POINTER, "DecompressBuffer bad dst");

        /* Review #7: CompressBufferBound overflow / >65535 tiles guard (x64 & i386) */
        if (sizeof(size_t) == 4) {
            ok(codec->lpVtbl->CompressBufferBound(codec, (size_t)0xFFFF8000u) == 0, "i386 wrap bound 0xFFFF8000");
            ok(codec->lpVtbl->CompressBufferBound(codec, (size_t)0xFFFFFFFFu) == 0, "i386 wrap bound 0xFFFFFFFF");
        } else {
            ok(codec->lpVtbl->CompressBufferBound(codec, (size_t)65536u * 65536u) == 0, "x64 >65535 tiles bound");
        }

        free(raw); free(dec); free(comp);
        codec->lpVtbl->Release(codec);
    }

    /* 4. OpenFile + GetFileInformation + error cases + configuration lock */
    const size_t FSIZE = 512 * 1024;
    uint8_t *fdata = malloc(FSIZE), *fdst = malloc(FSIZE);
    fill_pattern(fdata, FSIZE, 7);
    WCHAR fpath[MAX_PATH], missing[MAX_PATH];
    tmpname(fpath, L"p6c_ds_data.bin");
    tmpname(missing, L"p6c_ds_no_such.bin");
    ok(write_file(fpath, fdata, (DWORD)FSIZE), "write test file");

    IDStorageFile *file = NULL;
    ok(factory->lpVtbl->OpenFile(factory, NULL, &IID_IDStorageFile, (void **)&file) == E_INVALIDARG, "OpenFile(NULL)");
    ok(factory->lpVtbl->OpenFile(factory, (const WCHAR *)bad_ptr, &IID_IDStorageFile, (void **)&file) == E_POINTER, "OpenFile(bad_ptr)");
    ok(factory->lpVtbl->OpenFile(factory, missing, &IID_IDStorageFile, (void **)&file) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND),
       "OpenFile(missing)");
    ok(factory->lpVtbl->OpenFile(factory, L"C:\\p6c_no_such_dir_xyz\\a.bin", &IID_IDStorageFile, (void **)&file) == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND),
       "OpenFile(missing dir)");
    ok(factory->lpVtbl->OpenFile(factory, tmpdir, &IID_IDStorageFile, (void **)&file) == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED),
       "OpenFile(directory)");
    ok(factory->lpVtbl->OpenFile(factory, fpath, &IID_IDStorageFile, (void **)&file) == S_OK && file != NULL, "OpenFile(valid)");

    BY_HANDLE_FILE_INFORMATION bi;
    memset(&bi, 0xAA, sizeof bi);
    ok(file->lpVtbl->GetFileInformation(file, (BY_HANDLE_FILE_INFORMATION *)bad_ptr) == E_POINTER, "GetFileInfo(bad_ptr)");
    ok(file->lpVtbl->GetFileInformation(file, &bi) == S_OK && bi.nFileSizeLow == FSIZE && bi.nFileSizeHigh == 0,
       "GetFileInformation size=%lu", (unsigned long)bi.nFileSizeLow);

    /* Config must be locked while file is open */
    ok(pSetCfg(NULL) == E_DS_STAGING_BUFFER_LOCKED, "SetConfiguration while file open");

    /* 5. CreateQueue validation + StagingBufferSize */
    IDStorageQueue2 *q = NULL;
    DS_QUEUE_DESC qd = { DS_SOURCE_FILE, DS_MIN_QUEUE_CAP - 1, DS_PRIO_NORMAL, "badcap", NULL };
    ok(factory->lpVtbl->CreateQueue(factory, &qd, &IID_IDStorageQueue2, (void **)&q) == E_DS_INVALID_QUEUE_CAPACITY, "bad cap low");
    qd.Capacity = DS_MAX_QUEUE_CAP + 1;
    ok(factory->lpVtbl->CreateQueue(factory, &qd, &IID_IDStorageQueue2, (void **)&q) == E_DS_INVALID_QUEUE_CAPACITY, "bad cap high");
    qd.Capacity = 256; qd.SourceType = 99;
    ok(factory->lpVtbl->CreateQueue(factory, &qd, &IID_IDStorageQueue2, (void **)&q) == E_DS_INVALID_SOURCE_TYPE, "bad src type");
    qd.SourceType = DS_SOURCE_FILE; qd.Priority = 9;
    ok(factory->lpVtbl->CreateQueue(factory, &qd, &IID_IDStorageQueue2, (void **)&q) == E_DS_INVALID_QUEUE_PRIORITY, "bad priority");
    qd.Priority = DS_PRIO_NORMAL;
    ok(factory->lpVtbl->SetStagingBufferSize(factory, 0) == E_DS_INVALID_STAGING_BUFFER_SZ, "staging 0");
    ok(factory->lpVtbl->SetStagingBufferSize(factory, 16 * 1024 * 1024) == S_OK, "staging 16M");
    ok(factory->lpVtbl->CreateQueue(factory, &qd, &IID_IDStorageQueue2, (void **)&q) == S_OK && q != NULL, "CreateQueue(FILE)");
    ok(factory->lpVtbl->SetStagingBufferSize(factory, 32 * 1024 * 1024) == E_DS_STAGING_BUFFER_LOCKED, "staging locked with queue");
    ok(q->lpVtbl->GetCompressionSupport(q, DS_COMP_GDEFLATE) == DS_COMP_SUPPORT_CPU_FALLBACK, "GetCompressionSupport(GDEFLATE)");

    DS_QUEUE_INFO qi;
    memset(&qi, 0xCC, sizeof qi);
    q->lpVtbl->Query(q, &qi);
    ok(qi.Desc.Capacity == 256 && qi.Desc.SourceType == DS_SOURCE_FILE && qi.EmptySlotCount == 256,
       "Query cap=%u empty=%u", qi.Desc.Capacity, qi.EmptySlotCount);

    /* StatusArray */
    IDStorageStatusArray *st = NULL;
    ok(factory->lpVtbl->CreateStatusArray(factory, 0, NULL, &IID_IDStorageStatusArray, (void **)&st) == E_INVALIDARG, "StatusArray cap 0");
    ok(factory->lpVtbl->CreateStatusArray(factory, 8, "p6c", &IID_IDStorageStatusArray, (void **)&st) == S_OK && st != NULL, "CreateStatusArray");
    ok(st->lpVtbl->IsComplete(st, 0) && st->lpVtbl->GetHResult(st, 0) == S_OK, "StatusArray initial state");
    ok(!st->lpVtbl->IsComplete(st, 99) && st->lpVtbl->GetHResult(st, 99) == E_DS_INDEX_BOUND, "StatusArray OOB");

    /* 6. Batched 128 x 4 KiB FILE -> MEMORY reads + EnqueueStatus + EnqueueSetEvent + EnqueueSignal (mock fence) */
    memset(fdst, 0, FSIZE);
    for (UINT32 i = 0; i < 128; i++) {
        DS_REQUEST r;
        memset(&r, 0, sizeof r);
        r.Options.Types = DS_TYPES(DS_SOURCE_FILE, DS_DST_MEMORY);
        r.Source.File.Source = file;
        r.Source.File.Offset = (UINT64)i * 4096;
        r.Source.File.Size = 4096;
        r.Destination.Memory.Buffer = fdst + i * 4096;
        r.Destination.Memory.Size = 4096;
        r.UncompressedSize = 4096;
        q->lpVtbl->EnqueueRequest(q, &r);
    }
    q->lpVtbl->EnqueueStatus(q, st, 0);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    q->lpVtbl->EnqueueSetEvent(q, ev);
    MockFence fence = { mock_fence_vtbl, 1, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
    q->lpVtbl->EnqueueSignal(q, &fence, 0x123456789ABCDEF0ULL);
    q->lpVtbl->Submit(q);
    ok(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0, "batched read event timeout");
    ok(WaitForSingleObject(fence.ev, 10000) == WAIT_OBJECT_0 && fence.value == 0x123456789ABCDEF0ULL,
       "EnqueueSignal fence value=%#llx", (unsigned long long)fence.value);
    ok(st->lpVtbl->IsComplete(st, 0) && st->lpVtbl->GetHResult(st, 0) == S_OK, "batched read status=%#lx", (unsigned long)st->lpVtbl->GetHResult(st, 0));
    ok(!memcmp(fdst, fdata, FSIZE), "batched read data mismatch");

    /* 7. GDeflate compressed FILE -> MEMORY read */
    pCreateCodec(DS_COMP_GDEFLATE, 0, &IID_IDStorageCompressionCodec, (void **)&codec);
    size_t gbound = codec->lpVtbl->CompressBufferBound(codec, FSIZE), gcsz = 0;
    uint8_t *gcomp = malloc(gbound);
    ok(codec->lpVtbl->CompressBuffer(codec, fdata, FSIZE, 0, gcomp, gbound, &gcsz) == S_OK, "compress 512K");
    WCHAR gpath[MAX_PATH];
    tmpname(gpath, L"p6c_ds_gdeflate.bin");
    ok(write_file(gpath, gcomp, (DWORD)gcsz), "write gdeflate file");
    IDStorageFile *gfile = NULL;
    ok(factory->lpVtbl->OpenFile(factory, gpath, &IID_IDStorageFile, (void **)&gfile) == S_OK, "open gdeflate file");
    memset(fdst, 0, FSIZE);
    {
        DS_REQUEST r;
        memset(&r, 0, sizeof r);
        r.Options.CompressionFormat = DS_COMP_GDEFLATE;
        r.Options.Types = DS_TYPES(DS_SOURCE_FILE, DS_DST_MEMORY);
        r.Source.File.Source = gfile;
        r.Source.File.Size = (UINT32)gcsz;
        r.Destination.Memory.Buffer = fdst;
        r.Destination.Memory.Size = (UINT32)FSIZE;
        r.UncompressedSize = (UINT32)FSIZE;
        q->lpVtbl->EnqueueRequest(q, &r);
        q->lpVtbl->EnqueueStatus(q, st, 1);
        ResetEvent(ev);
        q->lpVtbl->EnqueueSetEvent(q, ev);
        q->lpVtbl->Submit(q);
        ok(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0, "gdeflate read timeout");
        ok(st->lpVtbl->IsComplete(st, 1) && st->lpVtbl->GetHResult(st, 1) == S_OK && !memcmp(fdst, fdata, FSIZE),
           "gdeflate FILE->MEMORY failed hr=%#lx", (unsigned long)st->lpVtbl->GetHResult(st, 1));
    }
    gfile->lpVtbl->Close(gfile); gfile->lpVtbl->Release(gfile);
    DeleteFileW(gpath); free(gcomp);
    codec->lpVtbl->Release(codec);

    /* 8. CancelRequestsWithTag */
    uint8_t *cbuf = calloc(1, 8 * 4096);
    for (int i = 0; i < 8; i++) {
        DS_REQUEST r;
        memset(&r, 0, sizeof r);
        r.Options.Types = DS_TYPES(DS_SOURCE_FILE, DS_DST_MEMORY);
        r.Source.File.Source = file;
        r.Source.File.Offset = (UINT64)i * 4096;
        r.Source.File.Size = 4096;
        r.Destination.Memory.Buffer = cbuf + i * 4096;
        r.Destination.Memory.Size = 4096;
        r.UncompressedSize = 4096;
        r.CancellationTag = 0x200ULL | (UINT64)(i & 1);
        q->lpVtbl->EnqueueRequest(q, &r);
    }
    q->lpVtbl->EnqueueStatus(q, st, 2);
    q->lpVtbl->CancelRequestsWithTag(q, 0xFFFULL, 0x201ULL);
    ResetEvent(ev);
    q->lpVtbl->EnqueueSetEvent(q, ev);
    q->lpVtbl->Submit(q);
    ok(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0, "cancel batch timeout");
    ok(st->lpVtbl->IsComplete(st, 2) && st->lpVtbl->GetHResult(st, 2) == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED),
       "cancel status hr=%#lx", (unsigned long)st->lpVtbl->GetHResult(st, 2));
    int cancel_ok = 1;
    for (int i = 0; i < 8; i++) {
        if (i & 1) {
            for (int j = 0; j < 4096; j++) if (cbuf[i * 4096 + j] != 0) cancel_ok = 0;
        } else if (memcmp(cbuf + i * 4096, fdata + i * 4096, 4096) != 0) cancel_ok = 0;
    }
    ok(cancel_ok, "CancelRequestsWithTag touched cancelled dst or missed uncancelled dst");
    free(cbuf);

    DS_ERROR_RECORD er;
    memset(&er, 0x55, sizeof er);
    q->lpVtbl->RetrieveErrorRecord(q, &er);
    ok(er.FailureCount == 0, "error record should be 0 after cancel, got %u", er.FailureCount);

    /* 9. Out-of-range read -> E_DSTORAGE_END_OF_FILE + GetErrorEvent + RetrieveErrorRecord */
    {
        DS_REQUEST r;
        memset(&r, 0, sizeof r);
        r.Options.Types = DS_TYPES(DS_SOURCE_FILE, DS_DST_MEMORY);
        r.Source.File.Source = file;
        r.Source.File.Offset = FSIZE - 64;
        r.Source.File.Size = 128;
        r.Destination.Memory.Buffer = fdst;
        r.Destination.Memory.Size = 128;
        r.UncompressedSize = 128;
        r.Name = "eof_req";
        q->lpVtbl->EnqueueRequest(q, &r);
        q->lpVtbl->EnqueueStatus(q, st, 3);
        ResetEvent(ev);
        q->lpVtbl->EnqueueSetEvent(q, ev);
        q->lpVtbl->Submit(q);
        ok(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0, "eof batch timeout");
        ok(st->lpVtbl->GetHResult(st, 3) == E_DS_END_OF_FILE, "eof status=%#lx", (unsigned long)st->lpVtbl->GetHResult(st, 3));
        /* Review #6: GetErrorEvent returns a caller-closable duplicate handle */
        HANDLE eev1 = q->lpVtbl->GetErrorEvent(q);
        ok(eev1 != NULL && WaitForSingleObject(eev1, 5000) == WAIT_OBJECT_0, "error event 1 not signaled");
        CloseHandle(eev1);
        HANDLE eev2 = q->lpVtbl->GetErrorEvent(q);
        ok(eev2 != NULL && WaitForSingleObject(eev2, 5000) == WAIT_OBJECT_0, "error event 2 broken after CloseHandle(eev1)");
        memset(&er, 0, sizeof er);
        q->lpVtbl->RetrieveErrorRecord(q, &er);
        ok(er.FailureCount == 1 && er.FirstFailure.HResult == E_DS_END_OF_FILE && er.FirstFailure.CommandType == DS_CMD_REQUEST,
           "error record count=%u hr=%#lx cmd=%d", er.FailureCount, (unsigned long)er.FirstFailure.HResult, er.FirstFailure.CommandType);
        ok(!strcmp(er.FirstFailure.Request.RequestName, "eof_req") && wcsstr(er.FirstFailure.Request.Filename, L"p6c_ds_data.bin") != NULL
           && er.FirstFailure.Request.Request.Source.File.Offset == FSIZE - 64, "error record metadata mismatch");
        ok(WaitForSingleObject(eev2, 0) == WAIT_TIMEOUT, "error event not reset after RetrieveErrorRecord");
        CloseHandle(eev2);
        q->lpVtbl->RetrieveErrorRecord(q, &er);
        ok(er.FailureCount == 0, "second RetrieveErrorRecord not zeroed");
    }

    /* Review #2c: Offset == -1ULL and > INT64_MAX must fail with E_DS_END_OF_FILE without reading byte 0 */
    {
        uint8_t zbuf[64];
        memset(zbuf, 0, sizeof zbuf);
        DS_REQUEST r;
        memset(&r, 0, sizeof r);
        r.Options.Types = DS_TYPES(DS_SOURCE_FILE, DS_DST_MEMORY);
        r.Source.File.Source = file;
        r.Source.File.Offset = ~0ULL;
        r.Source.File.Size = sizeof zbuf;
        r.Destination.Memory.Buffer = zbuf;
        r.Destination.Memory.Size = sizeof zbuf;
        r.UncompressedSize = sizeof zbuf;
        q->lpVtbl->EnqueueRequest(q, &r);
        q->lpVtbl->EnqueueStatus(q, st, 7);
        ResetEvent(ev);
        q->lpVtbl->EnqueueSetEvent(q, ev);
        q->lpVtbl->Submit(q);
        ok(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0, "off=-1 timeout");
        ok(st->lpVtbl->GetHResult(st, 7) == E_DS_END_OF_FILE, "off=-1 hr=%#lx", (unsigned long)st->lpVtbl->GetHResult(st, 7));
        int untouched = 1;
        for (size_t k = 0; k < sizeof zbuf; k++) if (zbuf[k] != 0) untouched = 0;
        ok(untouched, "off=-1ULL read into destination!");
        q->lpVtbl->RetrieveErrorRecord(q, &er);
    }

    /* Review #8: FILE request on MEMORY-source queue must fail with E_DS_INVALID_SOURCE_TYPE without touching dst */
    {
        DS_QUEUE_DESC mqd = { DS_SOURCE_MEMORY, 128, DS_PRIO_NORMAL, "memq", NULL };
        IDStorageQueue2 *mq = NULL;
        ok(factory->lpVtbl->CreateQueue(factory, &mqd, &IID_IDStorageQueue2, (void **)&mq) == S_OK && mq != NULL, "CreateQueue(MEMORY)");
        uint8_t mbuf[64];
        memset(mbuf, 0, sizeof mbuf);
        DS_REQUEST r;
        memset(&r, 0, sizeof r);
        r.Options.Types = DS_TYPES(DS_SOURCE_FILE, DS_DST_MEMORY);
        r.Source.File.Source = file;
        r.Source.File.Offset = 0;
        r.Source.File.Size = sizeof mbuf;
        r.Destination.Memory.Buffer = mbuf;
        r.Destination.Memory.Size = sizeof mbuf;
        r.UncompressedSize = sizeof mbuf;
        mq->lpVtbl->EnqueueRequest(mq, &r);
        mq->lpVtbl->EnqueueStatus(mq, st, 7);
        ResetEvent(ev);
        mq->lpVtbl->EnqueueSetEvent(mq, ev);
        mq->lpVtbl->Submit(mq);
        ok(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0, "memq wrong src timeout");
        ok(st->lpVtbl->GetHResult(st, 7) == E_DS_INVALID_SOURCE_TYPE, "memq FILE req hr=%#lx", (unsigned long)st->lpVtbl->GetHResult(st, 7));
        int untouched = 1;
        for (size_t k = 0; k < sizeof mbuf; k++) if (mbuf[k] != 0) untouched = 0;
        ok(untouched, "memq FILE req overwrote guest memory!");
        mq->lpVtbl->Close(mq); mq->lpVtbl->Release(mq);
    }

    /* Bad guest memory destination pointer fails cleanly without crashing */
    {
        DS_REQUEST r;
        memset(&r, 0, sizeof r);
        r.Options.Types = DS_TYPES(DS_SOURCE_FILE, DS_DST_MEMORY);
        r.Source.File.Source = file;
        r.Source.File.Offset = 0;
        r.Source.File.Size = 64;
        r.Destination.Memory.Buffer = bad_ptr;
        r.Destination.Memory.Size = 64;
        r.UncompressedSize = 64;
        q->lpVtbl->EnqueueRequest(q, &r);
        q->lpVtbl->EnqueueStatus(q, st, 4);
        ResetEvent(ev);
        q->lpVtbl->EnqueueSetEvent(q, ev);
        q->lpVtbl->Submit(q);
        ok(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0, "bad dst timeout");
        ok(st->lpVtbl->GetHResult(st, 4) == E_DS_ACCESS_VIOLATION, "bad dst hr=%#lx", (unsigned long)st->lpVtbl->GetHResult(st, 4));
        q->lpVtbl->RetrieveErrorRecord(q, &er);
    }

    /* 10. IDStorageCustomDecompressionQueue (v0 IID!) & IDStorageCustomDecompressionQueue1 round-trip */
    IDStorageCustomDecompressionQueue1 *cq0 = NULL, *cq1 = NULL;
    ok(factory->lpVtbl->QueryInterface(factory, &IID_IDStorageCustomDecompressionQueue, (void **)&cq0) == S_OK && cq0 != NULL,
       "QI IDStorageCustomDecompressionQueue (v0 IID)");
    if (cq0) cq0->lpVtbl->Release(cq0);
    ok(factory->lpVtbl->QueryInterface(factory, &IID_IDStorageCustomDecompressionQueue1, (void **)&cq1) == S_OK && cq1 != NULL,
       "QI IDStorageCustomDecompressionQueue1");
    if (cq1) {
        const size_t CN = 8192;
        uint8_t *plain = malloc(CN), *enc = malloc(CN), *outc = calloc(1, CN);
        fill_pattern(plain, CN, 77);
        for (size_t i = 0; i < CN; i++) enc[i] = (uint8_t)(plain[i] ^ 0xA5u);
        WCHAR cpath[MAX_PATH];
        tmpname(cpath, L"p6c_ds_custom.bin");
        ok(write_file(cpath, enc, (DWORD)CN), "write custom file");
        IDStorageFile *cfile = NULL;
        ok(factory->lpVtbl->OpenFile(factory, cpath, &IID_IDStorageFile, (void **)&cfile) == S_OK, "open custom file");

        CustomCtx cctx = { cq1, CreateEventW(NULL, TRUE, FALSE, NULL), S_OK, 0 };
        HANDLE cth = CreateThread(NULL, 0, custom_decomp_thread, &cctx, 0, NULL);
        DS_REQUEST r;
        memset(&r, 0, sizeof r);
        r.Options.CompressionFormat = DS_COMP_CUSTOM_0;
        r.Options.Types = DS_TYPES(DS_SOURCE_FILE, DS_DST_MEMORY);
        r.Source.File.Source = cfile;
        r.Source.File.Size = (UINT32)CN;
        r.Destination.Memory.Buffer = outc;
        r.Destination.Memory.Size = (UINT32)CN;
        r.UncompressedSize = (UINT32)CN;
        q->lpVtbl->EnqueueRequest(q, &r);
        q->lpVtbl->EnqueueStatus(q, st, 5);
        ResetEvent(ev);
        q->lpVtbl->EnqueueSetEvent(q, ev);
        q->lpVtbl->Submit(q);
        ok(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0, "custom decomp timeout");
        ok(st->lpVtbl->GetHResult(st, 5) == S_OK && cctx.handled == 1 && !memcmp(outc, plain, CN),
           "custom decomp hr=%#lx handled=%ld", (unsigned long)st->lpVtbl->GetHResult(st, 5), cctx.handled);

        SetEvent(cctx.stop_ev);
        WaitForSingleObject(cth, 5000);
        CloseHandle(cth);
        CloseHandle(cctx.stop_ev);
        cfile->lpVtbl->Close(cfile); cfile->lpVtbl->Release(cfile);
        DeleteFileW(cpath);
        free(plain); free(enc); free(outc);
        cq1->lpVtbl->Release(cq1);
    }

    /* 11. Mock D3D12 BUFFER destination upload via guest COM under tt::AppCall */
    {
        MockDev mdev = { mock_dev_vtbl, 1 };
        DS_QUEUE_DESC dqd = { DS_SOURCE_FILE, 128, DS_PRIO_NORMAL, "gpu_mock", &mdev };
        IDStorageQueue2 *gq = NULL;
        ok(factory->lpVtbl->CreateQueue(factory, &dqd, &IID_IDStorageQueue2, (void **)&gq) == S_OK && gq != NULL, "CreateQueue(mock dev)");
        MockRes *target = calloc(1, sizeof *target);
        target->vtbl = mock_res_vtbl;
        target->refs = 1;
        target->size = 4096;
        target->buf = calloc(1, 4096);
        DS_REQUEST r;
        memset(&r, 0, sizeof r);
        r.Options.Types = DS_TYPES(DS_SOURCE_FILE, DS_DST_BUFFER);
        r.Source.File.Source = file;
        r.Source.File.Offset = 4096;
        r.Source.File.Size = 4096;
        r.Destination.Buffer.Resource = target;
        r.Destination.Buffer.Offset = 0;
        r.Destination.Buffer.Size = 4096;
        r.UncompressedSize = 4096;
        gq->lpVtbl->EnqueueRequest(gq, &r);
        gq->lpVtbl->EnqueueStatus(gq, st, 6);
        ResetEvent(ev);
        gq->lpVtbl->EnqueueSetEvent(gq, ev);
        gq->lpVtbl->Submit(gq);
        ok(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0, "mock D3D12 buffer upload timeout");
        ok(st->lpVtbl->GetHResult(st, 6) == S_OK && !memcmp(target->buf, fdata + 4096, 4096),
           "mock D3D12 buffer upload hr=%#lx", (unsigned long)st->lpVtbl->GetHResult(st, 6));

        /* Review #9a: huge UncompressedSize with invalid GDeflate payload fails cleanly before allocating */
        memset(&r, 0, sizeof r);
        r.Options.CompressionFormat = DS_COMP_GDEFLATE;
        r.Options.Types = DS_TYPES(DS_SOURCE_FILE, DS_DST_BUFFER);
        r.Source.File.Source = file;
        r.Source.File.Offset = 0;
        r.Source.File.Size = 32;
        r.Destination.Buffer.Resource = target;
        r.Destination.Buffer.Size = 0x7FFFFFFFu;
        r.UncompressedSize = 0x7FFFFFFFu;
        gq->lpVtbl->EnqueueRequest(gq, &r);
        gq->lpVtbl->EnqueueStatus(gq, st, 7);
        ResetEvent(ev);
        gq->lpVtbl->EnqueueSetEvent(gq, ev);
        gq->lpVtbl->Submit(gq);
        ok(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0, "huge gdeflate reject timeout");
        ok(st->lpVtbl->GetHResult(st, 7) == E_DS_DECOMPRESSION_ERROR, "huge gdeflate hr=%#lx", (unsigned long)st->lpVtbl->GetHResult(st, 7));

        /* Review #9b: TEXTURE_REGION where GetCopyableFootprints returns UINT64_MAX fails cleanly */
        memset(&r, 0, sizeof r);
        r.Options.Types = DS_TYPES(DS_SOURCE_FILE, DS_DST_TEXTURE);
        r.Source.File.Source = file;
        r.Source.File.Offset = 0;
        r.Source.File.Size = 64;
        r.Destination.Texture.Resource = target;
        r.Destination.Texture.SubresourceIndex = 0;
        r.Destination.Texture.Region.right = 4;
        r.Destination.Texture.Region.bottom = 4;
        r.Destination.Texture.Region.back = 1;
        r.UncompressedSize = 64;
        gq->lpVtbl->EnqueueRequest(gq, &r);
        gq->lpVtbl->EnqueueStatus(gq, st, 7);
        ResetEvent(ev);
        gq->lpVtbl->EnqueueSetEvent(gq, ev);
        gq->lpVtbl->Submit(gq);
        ok(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0, "UINT64_MAX footprint timeout");
        ok(st->lpVtbl->GetHResult(st, 7) == E_INVALIDARG, "UINT64_MAX footprint hr=%#lx", (unsigned long)st->lpVtbl->GetHResult(st, 7));

        /* Review #4: Close() while guest thread holds dequeued custom-decompression SrcBuffer/DstBuffer (no UAF) */
        IDStorageCustomDecompressionQueue1 *cq_abort = NULL;
        ok(factory->lpVtbl->QueryInterface(factory, &IID_IDStorageCustomDecompressionQueue1, (void **)&cq_abort) == S_OK, "QI cq_abort");
        HANDLE cev = cq_abort->lpVtbl->GetEvent(cq_abort);
        memset(&r, 0, sizeof r);
        r.Options.CompressionFormat = DS_COMP_CUSTOM_0;
        r.Options.Types = DS_TYPES(DS_SOURCE_FILE, DS_DST_BUFFER);
        r.Source.File.Source = file;
        r.Source.File.Offset = 0;
        r.Source.File.Size = 4096;
        r.Destination.Buffer.Resource = target;
        r.Destination.Buffer.Size = 4096;
        r.UncompressedSize = 4096;
        gq->lpVtbl->EnqueueRequest(gq, &r);
        gq->lpVtbl->Submit(gq);
        ok(WaitForSingleObject(cev, 5000) == WAIT_OBJECT_0, "abort custom event not signaled");
        DS_CUSTOM_REQ areq; UINT32 an = 0;
        ok(cq_abort->lpVtbl->GetRequests1(cq_abort, DS_GET_REQ_SELECT_CUSTOM, 1, &areq, &an) == S_OK && an == 1, "dequeue abort custom req");
        /* the queue's thread sleeps until the program has decompressed (bug: it woke up 20 times a second to look for Close) */
        int wakes = thread_wakes_most(500);
        ok(wakes >= 0 && wakes <= 2, "a thread woke up %d times in half a second while the program decompresses", wakes);
        /* Review #5: concurrent Close() from two threads while custom decompression is still held by guest */
        HANDLE cth2 = CreateThread(NULL, 0, close_queue_thread, gq, 0, NULL);
        gq->lpVtbl->Close(gq);
        WaitForSingleObject(cth2, 5000);
        CloseHandle(cth2);
        /* Access SrcBuffer and DstBuffer AFTER Close() returned, then report completion */
        uint32_t sum = 0;
        const uint8_t *sp = (const uint8_t *)areq.SrcBuffer;
        uint8_t *dp = (uint8_t *)areq.DstBuffer;
        for (UINT64 k = 0; k < areq.SrcSize; k++) { sum += sp[k]; dp[k] = sp[k]; }
        ok(sum > 0, "custom abort SrcBuffer unexpectedly zero");
        DS_CUSTOM_RES ares = { areq.Id, S_OK };
        ok(cq_abort->lpVtbl->SetRequestResults(cq_abort, 1, &ares) == S_OK, "SetRequestResults after Close");
        CloseHandle(cev);
        cq_abort->lpVtbl->Release(cq_abort);

        gq->lpVtbl->Release(gq);
        ok(mdev.refs == 1, "MockDev ref leak: %ld", mdev.refs);
        ok(target->refs == 1, "MockRes ref leak: %ld", target->refs);
        mr_release(target);
    }

    /* 12. Cleanup & verify config unlocks after all files and queues close */
    q->lpVtbl->Close(q); q->lpVtbl->Release(q);
    ok(fence.refs == 1, "MockFence ref leak: %ld", fence.refs);
    CloseHandle(fence.ev);
    st->lpVtbl->Release(st);
    file->lpVtbl->Close(file);
    ok(file->lpVtbl->GetFileInformation(file, &bi) == E_DS_FILE_NOT_OPEN, "GetFileInformation after Close");
    file->lpVtbl->Release(file);
    ok(DeleteFileW(fpath), "DeleteFileW after Close failed: %lu", GetLastError());
    ok(pSetCfg(NULL) == S_OK, "SetConfiguration after all files/queues closed");
    CloseHandle(ev);
    factory->lpVtbl->Release(factory);
    free(fdata); free(fdst);

    printf(fails ? "TEST_P6C_DSTORAGE_1440 FAIL (%d)\n" : "TEST_P6C_DSTORAGE_1440 OK\n", fails);
    return fails != 0;
}
