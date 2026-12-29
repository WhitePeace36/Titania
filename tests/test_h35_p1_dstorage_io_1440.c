/*
 * Regression test for Bug Hunt 35 P1:
 *   - H35-PERF-03 (src/dstorage.cpp): reusable batch/io_uring scratch buffers,
 *     no unconditional IOSQE_ASYNC, O(1) vector swap, 0 BB0 XMM6-15 spills across
 *     Submit/Query/DecompressBuffer/QueryInterface/Cancel/RetrieveErrorRecord.
 *   - H35-PERF-06 (src/msvcrt_io.cpp): 0 BB0 XMM6-15 spills across hot CRT I/O
 *     exports (_read/_write/_lseek/_lseeki64/ftell/fflush/fread_s/fclose/clearerr/ungetc)
 *     + _lseek redundant SEEK_CUR elimination with exact >2GiB rollback parity.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>
#include <fcntl.h>
#include <io.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

static void check(int cond, const char *msg)
{
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        printf("FAIL: %s\n", msg);
    }
}

/* ---- XMM6-15 preservation harness (x86-64 Win64 ABI) ---- */
#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t kXmmCanary[10] = {
    { 0x0606060606060606ULL, 0xA6A6A6A6A6A6A6A6ULL },
    { 0x0707070707070707ULL, 0xA7A7A7A7A7A7A7A7ULL },
    { 0x0808080808080808ULL, 0xA8A8A8A8A8A8A8A8ULL },
    { 0x0909090909090909ULL, 0xA9A9A9A9A9A9A9A9ULL },
    { 0x0A0A0A0A0A0A0A0AULL, 0xAAAAAAAAAAAAAAAAULL },
    { 0x0B0B0B0B0B0B0B0BULL, 0xABABABABABABABABULL },
    { 0x0C0C0C0C0C0C0C0CULL, 0xACACACACACACACACULL },
    { 0x0D0D0D0D0D0D0D0DULL, 0xADADADADADADADADULL },
    { 0x0E0E0E0E0E0E0E0EULL, 0xAEAEAEAEAEAEAEAEULL },
    { 0x0F0F0F0F0F0F0F0FULL, 0xAFAFAFAFAFAFAFAFULL },
};

static __attribute__((noinline)) void load_xmm6_15(const xmm128_t *p)
{
    __asm__ volatile(
        "movups 0x00(%0), %%xmm6\n\t"
        "movups 0x10(%0), %%xmm7\n\t"
        "movups 0x20(%0), %%xmm8\n\t"
        "movups 0x30(%0), %%xmm9\n\t"
        "movups 0x40(%0), %%xmm10\n\t"
        "movups 0x50(%0), %%xmm11\n\t"
        "movups 0x60(%0), %%xmm12\n\t"
        "movups 0x70(%0), %%xmm13\n\t"
        "movups 0x80(%0), %%xmm14\n\t"
        "movups 0x90(%0), %%xmm15\n\t"
        :: "r"(p) : "memory");
}

static __attribute__((noinline)) void save_xmm6_15(xmm128_t *p)
{
    __asm__ volatile(
        "movups %%xmm6,  0x00(%0)\n\t"
        "movups %%xmm7,  0x10(%0)\n\t"
        "movups %%xmm8,  0x20(%0)\n\t"
        "movups %%xmm9,  0x30(%0)\n\t"
        "movups %%xmm10, 0x40(%0)\n\t"
        "movups %%xmm11, 0x50(%0)\n\t"
        "movups %%xmm12, 0x60(%0)\n\t"
        "movups %%xmm13, 0x70(%0)\n\t"
        "movups %%xmm14, 0x80(%0)\n\t"
        "movups %%xmm15, 0x90(%0)\n\t"
        :: "r"(p) : "memory");
}

#define XMM_GUARD_CALL(call_expr, label) do { \
    xmm128_t _saved[10], _after[10]; \
    save_xmm6_15(_saved); \
    load_xmm6_15(kXmmCanary); \
    (call_expr); \
    save_xmm6_15(_after); \
    load_xmm6_15(_saved); \
    check(memcmp(_after, kXmmCanary, sizeof(_after)) == 0, "XMM6-15 preserved: " label); \
} while (0)
#else
#define XMM_GUARD_CALL(call_expr, label) do { (call_expr); } while (0)
#endif

/* ---- DirectStorage ABI definitions ---- */
static const GUID kIID_IUnknown =
    { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IDStorageFactory =
    { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1 } };
static const GUID kIID_IDStorageFile =
    { 0x5de95e7b, 0x955a, 0x4868, { 0xa7, 0x3c, 0x24, 0x3b, 0x29, 0xf4, 0xb8, 0xda } };
static const GUID kIID_IDStorageQueue =
    { 0xcfdbd83f, 0x9e06, 0x4fda, { 0x8e, 0xa5, 0x69, 0x04, 0x21, 0x37, 0xf4, 0x9b } };
static const GUID kIID_IDStorageQueue1 =
    { 0xdd2f482c, 0x5eff, 0x41e8, { 0x9c, 0x9e, 0xd2, 0x37, 0x4b, 0x27, 0x81, 0x28 } };
static const GUID kIID_IDStorageStatusArray =
    { 0x82397587, 0x7cd5, 0x453b, { 0xa0, 0x2e, 0x31, 0x37, 0x9b, 0xd6, 0x46, 0x56 } };
static const GUID kIID_IDStorageCompressionCodec =
    { 0x84ef5121, 0x9b43, 0x4d03, { 0xb5, 0xc1, 0xcc, 0x34, 0x60, 0x6b, 0x26, 0x2d } };
static const GUID kIID_Bogus =
    { 0x11112222, 0x3333, 0x4444, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc } };

#define DS_SOURCE_FILE   0ULL
#define DS_DST_MEMORY    0U
#define DS_COMP_NONE     0U
#define DS_COMP_GDEFLATE 1U

#define E_DS_END_OF_FILE               ((HRESULT)0x89240007u)
#define E_DS_INVALID_DESTINATION_SIZE  ((HRESULT)0x8924000Fu)
#define E_DS_DECOMPRESSION_ERROR       ((HRESULT)0x89240030u)

typedef struct {
    UINT64 SourceType;
    UINT16 Capacity;
    INT8   Priority;
    const char *Name;
    void  *Device;
} DS_QUEUE_DESC;

typedef struct {
    DS_QUEUE_DESC Desc;
    UINT16 EmptySlotCount;
    UINT16 RequestCountUntilAutoSubmit;
} DS_QUEUE_INFO;

typedef struct {
    UINT8  CompressionFormat;
    UINT8  GaclTransformType;
    UINT8  Reserved1[6];
    UINT64 Types;
} DS_REQ_OPTIONS;

typedef struct { const void *Source; UINT32 Size; } DS_SRC_MEM;
typedef struct { void *Source; UINT64 Offset; UINT32 Size; } DS_SRC_FILE;
typedef union { DS_SRC_MEM Memory; DS_SRC_FILE File; } DS_SRC;

typedef struct { void *Buffer; UINT32 Size; } DS_DST_MEM;
typedef struct { BYTE raw[40]; } DS_DST_RAW;
typedef union { DS_DST_MEM Memory; DS_DST_RAW Raw; } DS_DST;

typedef struct {
    DS_REQ_OPTIONS Options;
    DS_SRC         Source;
    DS_DST         Destination;
    UINT32         UncompressedSize;
    UINT64         CancellationTag;
    const char    *Name;
} DS_REQUEST;

typedef struct {
    UINT32 FailureCount;
    UINT32 _pad0; /* FirstFailure is 8-byte aligned on both x64 and i386 (alignas(8)) */
    HRESULT HResult;
    INT32 CommandType;
    BYTE pad[704 - 16];
} DS_ERROR_RECORD;

typedef struct IDStorageFile_ IDStorageFile_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDStorageFile_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDStorageFile_ *);
    ULONG   (WINAPI *Release)(IDStorageFile_ *);
    void    (WINAPI *Close)(IDStorageFile_ *);
    HRESULT (WINAPI *GetFileInformation)(IDStorageFile_ *, BY_HANDLE_FILE_INFORMATION *);
} IDStorageFileVtbl_;
struct IDStorageFile_ { IDStorageFileVtbl_ *lpVtbl; };

typedef struct IDStorageStatusArray_ IDStorageStatusArray_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDStorageStatusArray_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDStorageStatusArray_ *);
    ULONG   (WINAPI *Release)(IDStorageStatusArray_ *);
    BOOL    (WINAPI *IsComplete)(IDStorageStatusArray_ *, UINT32);
    HRESULT (WINAPI *GetHResult)(IDStorageStatusArray_ *, UINT32);
} IDStorageStatusArrayVtbl_;
struct IDStorageStatusArray_ { IDStorageStatusArrayVtbl_ *lpVtbl; };

typedef struct IDStorageQueue1_ IDStorageQueue1_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDStorageQueue1_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDStorageQueue1_ *);
    ULONG   (WINAPI *Release)(IDStorageQueue1_ *);
    void    (WINAPI *EnqueueRequest)(IDStorageQueue1_ *, const DS_REQUEST *);
    void    (WINAPI *EnqueueStatus)(IDStorageQueue1_ *, IDStorageStatusArray_ *, UINT32);
    void    (WINAPI *EnqueueSignal)(IDStorageQueue1_ *, void *, UINT64);
    void    (WINAPI *Submit)(IDStorageQueue1_ *);
    void    (WINAPI *CancelRequestsWithTag)(IDStorageQueue1_ *, UINT64, UINT64);
    void    (WINAPI *Close)(IDStorageQueue1_ *);
    HANDLE  (WINAPI *GetErrorEvent)(IDStorageQueue1_ *);
    void    (WINAPI *RetrieveErrorRecord)(IDStorageQueue1_ *, DS_ERROR_RECORD *);
    void    (WINAPI *Query)(IDStorageQueue1_ *, DS_QUEUE_INFO *);
    void    (WINAPI *EnqueueSetEvent)(IDStorageQueue1_ *, HANDLE);
} IDStorageQueue1Vtbl_;
struct IDStorageQueue1_ { IDStorageQueue1Vtbl_ *lpVtbl; };

typedef struct IDStorageFactory_ IDStorageFactory_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDStorageFactory_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDStorageFactory_ *);
    ULONG   (WINAPI *Release)(IDStorageFactory_ *);
    HRESULT (WINAPI *CreateQueue)(IDStorageFactory_ *, const DS_QUEUE_DESC *, REFIID, void **);
    HRESULT (WINAPI *OpenFile)(IDStorageFactory_ *, const WCHAR *, REFIID, void **);
    HRESULT (WINAPI *CreateStatusArray)(IDStorageFactory_ *, UINT32, const char *, REFIID, void **);
    void    (WINAPI *SetDebugFlags)(IDStorageFactory_ *, UINT32);
    HRESULT (WINAPI *SetStagingBufferSize)(IDStorageFactory_ *, UINT32);
} IDStorageFactoryVtbl_;
struct IDStorageFactory_ { IDStorageFactoryVtbl_ *lpVtbl; };

typedef struct IDStorageCodec_ IDStorageCodec_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDStorageCodec_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDStorageCodec_ *);
    ULONG   (WINAPI *Release)(IDStorageCodec_ *);
    HRESULT (WINAPI *CompressBuffer)(IDStorageCodec_ *, const void *, SIZE_T, INT32, void *, SIZE_T, SIZE_T *);
    HRESULT (WINAPI *DecompressBuffer)(IDStorageCodec_ *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
    SIZE_T  (WINAPI *CompressBufferBound)(IDStorageCodec_ *, SIZE_T);
} IDStorageCodecVtbl_;
struct IDStorageCodec_ { IDStorageCodecVtbl_ *lpVtbl; };

typedef HRESULT (WINAPI *pfnDStorageGetFactory)(REFIID, void **);
typedef HRESULT (WINAPI *pfnDStorageCreateCompressionCodec)(UINT8, UINT32, REFIID, void **);

static void test_dstorage(void *noaccess)
{
    HMODULE hds = LoadLibraryA("dstorage.dll");
    check(hds != NULL, "LoadLibraryA(dstorage.dll)");
    if (!hds) return;

    pfnDStorageGetFactory pGetFactory = (pfnDStorageGetFactory)GetProcAddress(hds, "DStorageGetFactory");
    pfnDStorageCreateCompressionCodec pCreateCodec =
        (pfnDStorageCreateCompressionCodec)GetProcAddress(hds, "DStorageCreateCompressionCodec");
    check(pGetFactory && pCreateCodec, "dstorage exports found");
    if (!pGetFactory || !pCreateCodec) return;

    /* 1. DStorageGetFactory + QueryInterface + SetDebugFlags + bad pointers + XMM preservation */
    IDStorageFactory_ *fac = NULL;
    HRESULT hr = E_FAIL;
    XMM_GUARD_CALL(hr = pGetFactory(&kIID_IDStorageFactory, (void **)&fac), "DStorageGetFactory");
    check(hr == S_OK && fac != NULL, "DStorageGetFactory S_OK");

    void *dummy = (void *)(uintptr_t)0x1234;
    XMM_GUARD_CALL(hr = pGetFactory((REFIID)noaccess, &dummy), "DStorageGetFactory(bad riid)");
    check(hr == E_POINTER && dummy == NULL, "DStorageGetFactory bad riid zeroes *ppv");
    XMM_GUARD_CALL(hr = pGetFactory(&kIID_IDStorageFactory, (void **)noaccess), "DStorageGetFactory(bad ppv)");
    check(hr == E_POINTER, "DStorageGetFactory bad ppv");

    void *qi_out = (void *)(uintptr_t)0x5678;
    XMM_GUARD_CALL(hr = fac->lpVtbl->QueryInterface(fac, &kIID_Bogus, &qi_out), "Factory QI bogus");
    check(hr == E_NOINTERFACE && qi_out == NULL, "Factory QI bogus returns E_NOINTERFACE + NULL");
    XMM_GUARD_CALL(hr = fac->lpVtbl->QueryInterface(fac, &kIID_IUnknown, &qi_out), "Factory QI IUnknown");
    check(hr == S_OK && qi_out != NULL, "Factory QI IUnknown S_OK");
    if (qi_out) ((IDStorageFactory_ *)qi_out)->lpVtbl->Release((IDStorageFactory_ *)qi_out);
    XMM_GUARD_CALL(hr = fac->lpVtbl->QueryInterface(fac, (REFIID)noaccess, &qi_out), "Factory QI bad riid");
    check(hr == E_POINTER && qi_out == NULL, "Factory QI bad riid");
    XMM_GUARD_CALL(fac->lpVtbl->SetDebugFlags(fac, 0), "Factory SetDebugFlags");

    /* 2. GDeflate DecompressBuffer + XMM preservation + probe parity */
    IDStorageCodec_ *codec = NULL;
    check(pCreateCodec(DS_COMP_GDEFLATE, 2, &kIID_IDStorageCompressionCodec, (void **)&codec) == S_OK && codec,
          "DStorageCreateCompressionCodec S_OK");
    const SIZE_T kRawSz = 96 * 1024; /* multi-tile */
    BYTE *raw = (BYTE *)malloc(kRawSz);
    for (SIZE_T i = 0; i < kRawSz; i++) raw[i] = (BYTE)((i * 37u + (i >> 7)) & 0xFFu);
    SIZE_T bound = codec->lpVtbl->CompressBufferBound(codec, kRawSz);
    BYTE *comp = (BYTE *)malloc(bound);
    BYTE *decomp = (BYTE *)malloc(kRawSz);
    SIZE_T csz = 0, usz = 0;
    check(codec->lpVtbl->CompressBuffer(codec, raw, kRawSz, 1, comp, bound, &csz) == S_OK && csz > 8,
          "GDeflate CompressBuffer S_OK");
    memset(decomp, 0, kRawSz);
    XMM_GUARD_CALL(hr = codec->lpVtbl->DecompressBuffer(codec, comp, csz, decomp, kRawSz, &usz),
                   "DecompressBuffer valid");
    check(hr == S_OK && usz == kRawSz && memcmp(decomp, raw, kRawSz) == 0,
          "DecompressBuffer multi-tile roundtrip");
    /* NULL uncompressedDataSize */
    memset(decomp, 0, kRawSz);
    XMM_GUARD_CALL(hr = codec->lpVtbl->DecompressBuffer(codec, comp, csz, decomp, kRawSz, NULL),
                   "DecompressBuffer NULL out_size");
    check(hr == S_OK && memcmp(decomp, raw, kRawSz) == 0, "DecompressBuffer NULL out_size S_OK");
    /* Error & bad pointer paths */
    usz = 999;
    XMM_GUARD_CALL(hr = codec->lpVtbl->DecompressBuffer(codec, NULL, csz, decomp, kRawSz, &usz),
                   "DecompressBuffer NULL src");
    check(hr == E_POINTER && usz == 0, "DecompressBuffer NULL src -> E_POINTER + zero out");
    XMM_GUARD_CALL(hr = codec->lpVtbl->DecompressBuffer(codec, comp, csz, decomp, kRawSz, (SIZE_T *)noaccess),
                   "DecompressBuffer bad out_size");
    check(hr == E_POINTER, "DecompressBuffer bad out_size -> E_POINTER");
    XMM_GUARD_CALL(hr = codec->lpVtbl->DecompressBuffer(codec, noaccess, 64, decomp, kRawSz, &usz),
                   "DecompressBuffer bad src");
    check(hr == E_POINTER, "DecompressBuffer bad src -> E_POINTER");
    XMM_GUARD_CALL(hr = codec->lpVtbl->DecompressBuffer(codec, comp, csz, noaccess, kRawSz, &usz),
                   "DecompressBuffer bad dst");
    check(hr == E_POINTER, "DecompressBuffer bad dst -> E_POINTER");
    XMM_GUARD_CALL(hr = codec->lpVtbl->DecompressBuffer(codec, comp, 4, decomp, kRawSz, &usz),
                   "DecompressBuffer short hdr");
    check(hr == E_DS_DECOMPRESSION_ERROR, "DecompressBuffer <8 bytes -> E_DS_DECOMPRESSION_ERROR");

    /* 3. Create temp test file containing raw + GDeflate compressed payload */
    WCHAR tmp_dir[MAX_PATH], tmp_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"ds3", 0, tmp_path);
    HANDLE hf = CreateFileW(tmp_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    check(hf != INVALID_HANDLE_VALUE, "CreateFileW temp file");
    DWORD written = 0;
    WriteFile(hf, raw, (DWORD)kRawSz, &written, NULL);
    WriteFile(hf, comp, (DWORD)csz, &written, NULL);
    CloseHandle(hf);

    IDStorageFile_ *dsf = NULL;
    check(fac->lpVtbl->OpenFile(fac, tmp_path, &kIID_IDStorageFile, (void **)&dsf) == S_OK && dsf,
          "Factory OpenFile S_OK");

    DS_QUEUE_DESC qd = { DS_SOURCE_FILE, 256, 0, "h35_perf03", NULL };
    IDStorageQueue1_ *q = NULL;
    check(fac->lpVtbl->CreateQueue(fac, &qd, &kIID_IDStorageQueue1, (void **)&q) == S_OK && q,
          "Factory CreateQueue S_OK");

    IDStorageStatusArray_ *sa = NULL;
    check(fac->lpVtbl->CreateStatusArray(fac, 32, "sa35", &kIID_IDStorageStatusArray, (void **)&sa) == S_OK && sa,
          "Factory CreateStatusArray S_OK");

    /* QueryInterface on File, StatusArray, Queue, Codec with XMM guard */
    XMM_GUARD_CALL(hr = q->lpVtbl->QueryInterface(q, &kIID_IDStorageQueue, &qi_out), "Queue QI");
    check(hr == S_OK && qi_out != NULL, "Queue QI S_OK");
    if (qi_out) ((IDStorageQueue1_ *)qi_out)->lpVtbl->Release((IDStorageQueue1_ *)qi_out);
    XMM_GUARD_CALL(hr = dsf->lpVtbl->QueryInterface(dsf, &kIID_IDStorageFile, &qi_out), "File QI");
    check(hr == S_OK && qi_out != NULL, "File QI S_OK");
    if (qi_out) ((IDStorageFile_ *)qi_out)->lpVtbl->Release((IDStorageFile_ *)qi_out);
    XMM_GUARD_CALL(hr = sa->lpVtbl->QueryInterface(sa, &kIID_IDStorageStatusArray, &qi_out), "StatusArray QI");
    check(hr == S_OK && qi_out != NULL, "StatusArray QI S_OK");
    if (qi_out) ((IDStorageStatusArray_ *)qi_out)->lpVtbl->Release((IDStorageStatusArray_ *)qi_out);
    XMM_GUARD_CALL(hr = codec->lpVtbl->QueryInterface(codec, &kIID_IDStorageCompressionCodec, &qi_out), "Codec QI");
    check(hr == S_OK && qi_out != NULL, "Codec QI S_OK");
    if (qi_out) ((IDStorageCodec_ *)qi_out)->lpVtbl->Release((IDStorageCodec_ *)qi_out);

    /* Query / Submit (empty) / Cancel (empty) / RetrieveErrorRecord (clean) / GetErrorEvent */
    DS_QUEUE_INFO qi;
    memset(&qi, 0xCC, sizeof qi);
    XMM_GUARD_CALL(q->lpVtbl->Query(q, &qi), "Queue Query empty");
    check(qi.Desc.Capacity == 256 && qi.EmptySlotCount == 256 && qi.RequestCountUntilAutoSubmit == 128,
          "Queue Query initial counts");
    XMM_GUARD_CALL(q->lpVtbl->Query(q, NULL), "Queue Query NULL");
    XMM_GUARD_CALL(q->lpVtbl->Query(q, (DS_QUEUE_INFO *)noaccess), "Queue Query noaccess");
    XMM_GUARD_CALL(q->lpVtbl->Submit(q), "Queue Submit empty");
    XMM_GUARD_CALL(q->lpVtbl->CancelRequestsWithTag(q, 0xFF, 0x55), "Queue Cancel empty");

    DS_ERROR_RECORD er;
    memset(&er, 0x5A, sizeof er);
    XMM_GUARD_CALL(q->lpVtbl->RetrieveErrorRecord(q, &er), "Queue RetrieveErrorRecord clean");
    check(er.FailureCount == 0 && er.HResult == 0, "RetrieveErrorRecord zeroes clean record");
    XMM_GUARD_CALL(q->lpVtbl->RetrieveErrorRecord(q, (DS_ERROR_RECORD *)noaccess), "RetrieveErrorRecord noaccess");

    HANDLE err_ev = NULL;
    XMM_GUARD_CALL(err_ev = q->lpVtbl->GetErrorEvent(q), "Queue GetErrorEvent");
    check(err_ev != NULL, "GetErrorEvent non-null");
    if (err_ev) CloseHandle(err_ev);

    /* 4. Repeated multi-batch file reads (reuses hoisted worker_loop + DsUring scratch buffers + no IOSQE_ASYNC) */
    const int kBatches = 12;
    const int kBatchReqs = 16;
    const UINT32 kChunk = 2048;
    BYTE *out_bufs = (BYTE *)malloc((size_t)kBatchReqs * kChunk);
    BYTE *comp_dst = (BYTE *)malloc(kRawSz);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    int all_batches_ok = 1;

    for (int b = 0; b < kBatches; b++) {
        memset(out_bufs, 0xEE, (size_t)kBatchReqs * kChunk);
        memset(comp_dst, 0xDD, kRawSz);
        for (int r = 0; r < kBatchReqs; r++) {
            UINT64 off = (UINT64)((b * 7 + r * 3) % 40) * kChunk;
            DS_REQUEST req;
            memset(&req, 0, sizeof req);
            req.Options.CompressionFormat = DS_COMP_NONE;
            req.Options.Types = DS_SOURCE_FILE | ((UINT64)DS_DST_MEMORY << 1);
            req.Source.File.Source = dsf;
            req.Source.File.Offset = off;
            req.Source.File.Size = kChunk;
            req.Destination.Memory.Buffer = out_bufs + (size_t)r * kChunk;
            req.Destination.Memory.Size = kChunk;
            req.UncompressedSize = kChunk;
            q->lpVtbl->EnqueueRequest(q, &req);
        }
        /* Also mix a GDeflate compressed file read in every batch (tests bufs[] reuse & cleanup) */
        {
            DS_REQUEST creq;
            memset(&creq, 0, sizeof creq);
            creq.Options.CompressionFormat = DS_COMP_GDEFLATE;
            creq.Options.Types = DS_SOURCE_FILE | ((UINT64)DS_DST_MEMORY << 1);
            creq.Source.File.Source = dsf;
            creq.Source.File.Offset = kRawSz;
            creq.Source.File.Size = (UINT32)csz;
            creq.Destination.Memory.Buffer = comp_dst;
            creq.Destination.Memory.Size = (UINT32)kRawSz;
            creq.UncompressedSize = (UINT32)kRawSz;
            q->lpVtbl->EnqueueRequest(q, &creq);
        }

        if (b == 0) {
            XMM_GUARD_CALL(q->lpVtbl->Query(q, &qi), "Queue Query staged");
            check(qi.EmptySlotCount == 256 - (kBatchReqs + 1) &&
                  qi.RequestCountUntilAutoSubmit == 128 - (kBatchReqs + 1),
                  "Queue Query reflects staged_count_ and queued_reqs_");
        }

        q->lpVtbl->EnqueueStatus(q, sa, (UINT32)b);
        q->lpVtbl->EnqueueSetEvent(q, ev);
        XMM_GUARD_CALL(q->lpVtbl->Submit(q), "Queue Submit non-empty");

        DWORD wr = WaitForSingleObject(ev, 10000);
        if (wr != WAIT_OBJECT_0 || !sa->lpVtbl->IsComplete(sa, (UINT32)b) ||
            sa->lpVtbl->GetHResult(sa, (UINT32)b) != S_OK) {
            all_batches_ok = 0;
            break;
        }
        for (int r = 0; r < kBatchReqs; r++) {
            UINT64 off = (UINT64)((b * 7 + r * 3) % 40) * kChunk;
            if (memcmp(out_bufs + (size_t)r * kChunk, raw + off, kChunk) != 0) {
                all_batches_ok = 0;
                break;
            }
        }
        if (memcmp(comp_dst, raw, kRawSz) != 0) {
            all_batches_ok = 0;
            break;
        }
    }
    check(all_batches_ok, "12 multi-batch FILE+GDeflate Submit cycles matched byte-for-byte");

    /* 5. Back-to-back Submit() before worker drains + tag cancellation + error record */
    {
        BYTE b1[64], b2[64];
        memset(b1, 0x11, sizeof b1);
        memset(b2, 0x22, sizeof b2);
        DS_REQUEST r1, r2, rbad;
        memset(&r1, 0, sizeof r1);
        r1.Options.Types = DS_SOURCE_FILE | ((UINT64)DS_DST_MEMORY << 1);
        r1.Source.File.Source = dsf;
        r1.Source.File.Offset = 0;
        r1.Source.File.Size = 64;
        r1.Destination.Memory.Buffer = b1;
        r1.Destination.Memory.Size = 64;
        r1.UncompressedSize = 64;
        r1.CancellationTag = 0xAA01;

        r2 = r1;
        r2.Source.File.Offset = 64;
        r2.Destination.Memory.Buffer = b2;
        r2.CancellationTag = 0xBB02;

        q->lpVtbl->EnqueueRequest(q, &r1);
        q->lpVtbl->EnqueueRequest(q, &r2);
        XMM_GUARD_CALL(q->lpVtbl->CancelRequestsWithTag(q, 0xFF00, 0xAA00), "Cancel matching tag");
        q->lpVtbl->EnqueueStatus(q, sa, 20);
        q->lpVtbl->Submit(q);

        /* Enqueue an intentional EOF error in a second immediate Submit */
        rbad = r1;
        rbad.Source.File.Offset = (UINT64)kRawSz + (UINT64)csz + 4096;
        rbad.CancellationTag = 0xCC03;
        q->lpVtbl->EnqueueRequest(q, &rbad);
        q->lpVtbl->EnqueueStatus(q, sa, 21);
        q->lpVtbl->EnqueueSetEvent(q, ev);
        q->lpVtbl->Submit(q);

        check(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0, "Cancel+Error batch completed");
        check(sa->lpVtbl->IsComplete(sa, 20) && sa->lpVtbl->GetHResult(sa, 20) == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED),
              "Cancelled request reported ERROR_OPERATION_ABORTED");
        check(memcmp(b2, raw + 64, 64) == 0, "Uncancelled request in same batch succeeded");
        check(sa->lpVtbl->IsComplete(sa, 21) && sa->lpVtbl->GetHResult(sa, 21) == E_DS_END_OF_FILE,
              "Out-of-range file read reported E_DS_END_OF_FILE");

        memset(&er, 0, sizeof er);
        XMM_GUARD_CALL(q->lpVtbl->RetrieveErrorRecord(q, &er), "RetrieveErrorRecord after failure");
        check(er.FailureCount >= 1 && er.HResult == E_DS_END_OF_FILE, "RetrieveErrorRecord captured E_DS_END_OF_FILE");
        XMM_GUARD_CALL(q->lpVtbl->RetrieveErrorRecord(q, &er), "RetrieveErrorRecord cleared");
        check(er.FailureCount == 0, "RetrieveErrorRecord reset FailureCount to 0");
    }

    XMM_GUARD_CALL(q->lpVtbl->Close(q), "Queue Close");
    XMM_GUARD_CALL(q->lpVtbl->Submit(q), "Queue Submit after Close");

    CloseHandle(ev);
    free(out_bufs);
    free(comp_dst);
    free(raw);
    free(comp);
    free(decomp);
    sa->lpVtbl->Release(sa);
    q->lpVtbl->Release(q);
    dsf->lpVtbl->Close(dsf);
    dsf->lpVtbl->Release(dsf);
    codec->lpVtbl->Release(codec);
    fac->lpVtbl->Release(fac);
    DeleteFileW(tmp_path);
}

/* ---- CRT I/O (_lseek + XMM preservation across msvcrt & ucrtbase) ---- */
typedef int     (__cdecl *pfn_open)(const char *, int, ...);
typedef int     (__cdecl *pfn_close)(int);
typedef int     (__cdecl *pfn_read)(int, void *, unsigned);
typedef int     (__cdecl *pfn_write)(int, const void *, unsigned);
typedef long    (__cdecl *pfn_lseek)(int, long, int);
typedef int64_t (__cdecl *pfn_lseeki64)(int, int64_t, int);
typedef long    (__cdecl *pfn_tell)(int);
typedef int64_t (__cdecl *pfn_telli64)(int);
typedef int     (__cdecl *pfn_eof)(int);
typedef int     (__cdecl *pfn_commit)(int);
typedef long    (__cdecl *pfn_filelength)(int);
typedef int64_t (__cdecl *pfn_filelengthi64)(int);
typedef int     (__cdecl *pfn_pipe)(int *, unsigned, int);
typedef int *   (__cdecl *pfn_errno)(void);
typedef FILE *  (__cdecl *pfn_fopen)(const char *, const char *);
typedef int     (__cdecl *pfn_fclose)(FILE *);
typedef int     (__cdecl *pfn_fflush)(FILE *);
typedef long    (__cdecl *pfn_ftell)(FILE *);
typedef int64_t (__cdecl *pfn_ftelli64_nolock)(FILE *);
typedef int     (__cdecl *pfn_fseeki64_nolock)(FILE *, int64_t, int);
typedef size_t  (__cdecl *pfn_fwrite)(const void *, size_t, size_t, FILE *);
typedef size_t  (__cdecl *pfn_fread_s)(void *, size_t, size_t, size_t, FILE *);
typedef int     (__cdecl *pfn_ungetc)(int, FILE *);
typedef int     (__cdecl *pfn_ungetc_nolock)(int, FILE *);
typedef int     (__cdecl *pfn_fgetc)(FILE *);
typedef void    (__cdecl *pfn_clearerr)(FILE *);
typedef int     (__cdecl *pfn_clearerr_s)(FILE *);
typedef int     (__cdecl *pfn_feof)(FILE *);

static void test_crt_dll(const char *dll_name)
{
    HMODULE m = LoadLibraryA(dll_name);
    check(m != NULL, dll_name);
    if (!m) return;

    pfn_open            f_open   = (pfn_open)GetProcAddress(m, "_open");
    pfn_close           f_close  = (pfn_close)GetProcAddress(m, "_close");
    pfn_read            f_read   = (pfn_read)GetProcAddress(m, "_read");
    pfn_write           f_write  = (pfn_write)GetProcAddress(m, "_write");
    pfn_lseek           f_lseek  = (pfn_lseek)GetProcAddress(m, "_lseek");
    pfn_lseeki64        f_lseek64= (pfn_lseeki64)GetProcAddress(m, "_lseeki64");
    pfn_tell            f_tell   = (pfn_tell)GetProcAddress(m, "_tell");
    pfn_telli64         f_tell64 = (pfn_telli64)GetProcAddress(m, "_telli64");
    pfn_eof             f_eof    = (pfn_eof)GetProcAddress(m, "_eof");
    pfn_commit          f_commit = (pfn_commit)GetProcAddress(m, "_commit");
    pfn_filelength      f_flen   = (pfn_filelength)GetProcAddress(m, "_filelength");
    pfn_filelengthi64   f_flen64 = (pfn_filelengthi64)GetProcAddress(m, "_filelengthi64");
    pfn_pipe            f_pipe   = (pfn_pipe)GetProcAddress(m, "_pipe");
    pfn_errno           f_errno  = (pfn_errno)GetProcAddress(m, "_errno");
    pfn_fopen           f_fopen  = (pfn_fopen)GetProcAddress(m, "fopen");
    pfn_fclose          f_fclose = (pfn_fclose)GetProcAddress(m, "fclose");
    pfn_fflush          f_fflush = (pfn_fflush)GetProcAddress(m, "fflush");
    pfn_ftell           f_ftell  = (pfn_ftell)GetProcAddress(m, "ftell");
    pfn_ftelli64_nolock f_ft64nl = (pfn_ftelli64_nolock)GetProcAddress(m, "_ftelli64_nolock");
    pfn_fseeki64_nolock f_fs64nl = (pfn_fseeki64_nolock)GetProcAddress(m, "_fseeki64_nolock");
    pfn_fwrite          f_fwrite = (pfn_fwrite)GetProcAddress(m, "fwrite");
    pfn_fread_s         f_fread_s= (pfn_fread_s)GetProcAddress(m, "fread_s");
    pfn_ungetc          f_ungetc = (pfn_ungetc)GetProcAddress(m, "ungetc");
    pfn_ungetc_nolock   f_ug_nl  = (pfn_ungetc_nolock)GetProcAddress(m, "_ungetc_nolock");
    pfn_fgetc           f_fgetc  = (pfn_fgetc)GetProcAddress(m, "fgetc");
    pfn_clearerr        f_clr    = (pfn_clearerr)GetProcAddress(m, "clearerr");
    pfn_clearerr_s      f_clrs   = (pfn_clearerr_s)GetProcAddress(m, "clearerr_s");
    pfn_feof            f_feof   = (pfn_feof)GetProcAddress(m, "feof");

    check(f_open && f_close && f_read && f_write && f_lseek && f_lseek64 && f_tell && f_tell64 &&
          f_eof && f_commit && f_flen && f_flen64 && f_pipe && f_errno && f_fopen && f_fclose &&
          f_fflush && f_ftell && f_fwrite && f_fread_s && f_ungetc && f_fgetc && f_clr && f_clrs && f_feof,
          "all CRT I/O exports resolved");

    char tmp_dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp_dir);
    GetTempFileNameA(tmp_dir, "io3", 0, path);

    int fd = f_open(path, _O_RDWR | _O_CREAT | _O_TRUNC | _O_BINARY, 0600);
    check(fd >= 0, "_open temp file");
    if (fd < 0) return;

    /* 1. Low-level _write/_lseek/_lseeki64/_read/_tell/_eof/_commit/_filelength + errno preservation + XMM6-15 */
    const char payload[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const unsigned plen = (unsigned)(sizeof(payload) - 1);
    *f_errno() = 77;
    int nw = 0;
    XMM_GUARD_CALL(nw = f_write(fd, payload, plen), "_write");
    check(nw == (int)plen && *f_errno() == 77, "_write ok & preserved errno");

    long pos = -1;
    XMM_GUARD_CALL(pos = f_lseek(fd, 10, SEEK_SET), "_lseek SEEK_SET");
    check(pos == 10 && *f_errno() == 77, "_lseek(10, SEEK_SET) == 10 & preserved errno");

    XMM_GUARD_CALL(pos = f_lseek(fd, 5, SEEK_CUR), "_lseek SEEK_CUR +5");
    check(pos == 15 && *f_errno() == 77, "_lseek(+5, SEEK_CUR) == 15");

    XMM_GUARD_CALL(pos = f_lseek(fd, -3, SEEK_CUR), "_lseek SEEK_CUR -3");
    check(pos == 12 && *f_errno() == 77, "_lseek(-3, SEEK_CUR) == 12");

    XMM_GUARD_CALL(pos = f_tell(fd), "_tell");
    check(pos == 12 && *f_errno() == 77, "_tell == 12");

    char rbuf[64] = {0};
    int nr = 0;
    XMM_GUARD_CALL(nr = f_read(fd, rbuf, 10), "_read");
    check(nr == 10 && memcmp(rbuf, payload + 12, 10) == 0 && *f_errno() == 77, "_read data + errno");

    int64_t pos64 = -1;
    XMM_GUARD_CALL(pos64 = f_lseek64(fd, 0, SEEK_END), "_lseeki64 SEEK_END");
    check(pos64 == (int64_t)plen, "_lseeki64 SEEK_END == plen");

    int is_eof = 0, cm = -1;
    long fl = -1;
    int64_t fl64 = -1;
    XMM_GUARD_CALL(is_eof = f_eof(fd), "_eof");
    check(is_eof == 1, "_eof at end == 1");
    XMM_GUARD_CALL(cm = f_commit(fd), "_commit");
    check(cm == 0, "_commit == 0");
    XMM_GUARD_CALL(fl = f_flen(fd), "_filelength");
    check(fl == (long)plen, "_filelength == plen");
    XMM_GUARD_CALL(fl64 = f_flen64(fd), "_filelengthi64");
    check(fl64 == (int64_t)plen, "_filelengthi64 == plen");

    /* Negative SEEK_SET & invalid whence must fail with EINVAL and leave file position untouched */
    check(f_lseek(fd, 7, SEEK_SET) == 7, "seek to 7");
    *f_errno() = 0;
    check(f_lseek(fd, -1, SEEK_SET) == -1 && *f_errno() == EINVAL, "_lseek(-1, SEEK_SET) -> EINVAL");
    check(f_tell64(fd) == 7, "position unchanged after negative SEEK_SET");
    *f_errno() = 0;
    check(f_lseek(fd, 0, 99) == -1 && *f_errno() == EINVAL, "_lseek(0, 99) -> EINVAL");
    check(f_tell64(fd) == 7, "position unchanged after invalid whence");

    /* 2. >2 GiB sparse file _lseek overflow & exact rollback on SEEK_CUR (0, +off, -off) and SEEK_END */
    {
        const int64_t kHigh = 0x90000000LL; /* 2.25 GiB > 0x7FFFFFFF */
        check(f_lseek64(fd, kHigh, SEEK_SET) == kHigh, "_lseeki64 to 2.25 GiB");
        /* _tell / SEEK_CUR 0 at >2 GiB -> -1 / EINVAL, pos stays kHigh */
        *f_errno() = 0;
        check(f_lseek(fd, 0, SEEK_CUR) == -1 && *f_errno() == EINVAL, "_lseek(0, SEEK_CUR) >2GiB -> EINVAL");
        check(f_tell64(fd) == kHigh, "pos unchanged after _lseek(0, SEEK_CUR) >2GiB");
        /* SEEK_CUR -16 still > 2GiB -> -1 / EINVAL, rolled back to kHigh */
        *f_errno() = 0;
        check(f_lseek(fd, -16, SEEK_CUR) == -1 && *f_errno() == EINVAL, "_lseek(-16, SEEK_CUR) >2GiB -> EINVAL");
        check(f_tell64(fd) == kHigh, "pos rolled back to 2.25GiB after SEEK_CUR -16");
        /* SEEK_CUR +16 still > 2GiB -> -1 / EINVAL, rolled back to kHigh */
        *f_errno() = 0;
        check(f_lseek(fd, 16, SEEK_CUR) == -1 && *f_errno() == EINVAL, "_lseek(+16, SEEK_CUR) >2GiB -> EINVAL");
        check(f_tell64(fd) == kHigh, "pos rolled back to 2.25GiB after SEEK_CUR +16");

        /* Crossing 2 GiB from below via SEEK_CUR: start at 100, +0x7FFFFFFF -> 0x80000063 -> rollback to 100 */
        check(f_lseek(fd, 100, SEEK_SET) == 100, "_lseek(100, SEEK_SET) from >2GiB succeeds");
        *f_errno() = 0;
        check(f_lseek(fd, 0x7FFFFFFFL, SEEK_CUR) == -1 && *f_errno() == EINVAL,
              "_lseek(+0x7FFFFFFF, SEEK_CUR) crossing 2GiB -> EINVAL");
        check(f_tell64(fd) == 100, "pos rolled back to 100 after crossing 2GiB via SEEK_CUR");

        /* SEEK_END on >2 GiB sparse file -> -1 / EINVAL, rolled back to 100 */
        check(f_lseek64(fd, kHigh, SEEK_SET) == kHigh, "seek to kHigh to grow sparse file");
        char one = 'Z';
        check(f_write(fd, &one, 1) == 1, "write 1 byte at 2.25GiB (sparse)");
        check(f_lseek(fd, 100, SEEK_SET) == 100, "seek back to 100");
        *f_errno() = 0;
        check(f_lseek(fd, -10, SEEK_END) == -1 && *f_errno() == EINVAL, "_lseek(-10, SEEK_END) >2GiB -> EINVAL");
        check(f_tell64(fd) == 100, "pos rolled back to 100 after SEEK_END >2GiB");
    }

    int cl = -1;
    XMM_GUARD_CALL(cl = f_close(fd), "_close");
    check(cl == 0, "_close == 0");

    /* Pipe _lseek: SEEK_CUR 0 returns 0 on Win11 pipes; SEEK_SET / non-zero SEEK_CUR fail with -1 */
    int pfds[2] = { -1, -1 };
    if (f_pipe(pfds, 256, _O_BINARY) == 0) {
        check(f_lseek(pfds[0], 0, SEEK_SET) == -1, "_lseek(pipe, 0, SEEK_SET) == -1");
        check(f_lseek(pfds[0], 0, SEEK_CUR) == 0, "_lseek(pipe, 0, SEEK_CUR) == 0");
        check(f_lseek(pfds[0], 4, SEEK_CUR) == -1, "_lseek(pipe, 4, SEEK_CUR) == -1");
        f_close(pfds[0]);
        f_close(pfds[1]);
    }

    /* 3. Stdio streams: fopen, fwrite, fflush, ftell, _ftelli64_nolock (binary+text), fread_s, ungetc, clearerr, fclose */
    FILE *fp = f_fopen(path, "wb+");
    check(fp != NULL, "fopen wb+");
    if (fp) {
        check(f_fwrite("hello world\nsecond line\n", 1, 24, fp) == 24, "fwrite 24");
        int flr = -1;
        XMM_GUARD_CALL(flr = f_fflush(fp), "fflush");
        check(flr == 0, "fflush == 0");
        long ft = -1;
        XMM_GUARD_CALL(ft = f_ftell(fp), "ftell");
        check(ft == 24, "ftell == 24");

        if (f_fs64nl) {
            int sr = -1;
            XMM_GUARD_CALL(sr = f_fs64nl(fp, 0, SEEK_SET), "_fseeki64_nolock");
            check(sr == 0, "_fseeki64_nolock(0, SEEK_SET) == 0");
        } else {
            fseek(fp, 0, SEEK_SET);
        }

        char sbuf[32];
        memset(sbuf, 0, sizeof sbuf);
        size_t got = 0;
        XMM_GUARD_CALL(got = f_fread_s(sbuf, sizeof sbuf, 1, 12, fp), "fread_s ok");
        check(got == 12 && memcmp(sbuf, "hello world\n", 12) == 0, "fread_s 12 bytes");

        if (f_ft64nl) {
            int64_t t64 = -1;
            XMM_GUARD_CALL(t64 = f_ft64nl(fp), "_ftelli64_nolock");
            check(t64 == 12, "_ftelli64_nolock == 12");
        }

        int ug = -1;
        XMM_GUARD_CALL(ug = f_ungetc('X', fp), "ungetc");
        check(ug == 'X' && f_fgetc(fp) == 'X', "ungetc + fgetc");
        if (f_ug_nl) {
            XMM_GUARD_CALL(ug = f_ug_nl('Y', fp), "_ungetc_nolock");
            check(ug == 'Y' && f_fgetc(fp) == 'Y', "_ungetc_nolock + fgetc");
        }

        /* Read past EOF, then clearerr + clearerr_s */
        got = f_fread_s(sbuf, sizeof sbuf, 1, 30, fp);
        check(got == 12 && f_feof(fp) != 0, "fread_s hits EOF");
        XMM_GUARD_CALL(f_clr(fp), "clearerr");
        check(f_feof(fp) == 0, "clearerr cleared EOF");

        got = f_fread_s(sbuf, sizeof sbuf, 1, 10, fp);
        check(got == 0 && f_feof(fp) != 0, "EOF again");
        int cs = -1;
        XMM_GUARD_CALL(cs = f_clrs(fp), "clearerr_s");
        check(cs == 0 && f_feof(fp) == 0, "clearerr_s cleared EOF");

        /* fread_s ERANGE buffer zeroing on overflow (only test on msvcrt where invalid_param doesn't fastfail) */
        if (strcmp(dll_name, "msvcrt.dll") == 0) {
            if (f_fs64nl) f_fs64nl(fp, 0, SEEK_SET);
            char tiny[4] = { 'A', 'B', 'C', 'D' };
            *f_errno() = 0;
            got = f_fread_s(tiny, sizeof tiny, 1, 10, fp);
            check(got == 0 && *f_errno() == ERANGE && tiny[0] == 0 && tiny[3] == 0,
                  "fread_s ERANGE zeroes destination buffer");
        }

        int fcl = -1;
        XMM_GUARD_CALL(fcl = f_fclose(fp), "fclose");
        check(fcl == 0, "fclose == 0");
    }

    /* 4. Text-mode ftell with CRLF (verifies count_nl_bytes helper in tt__ftelli64_nolock) */
    FILE *tfp = f_fopen(path, "wt+");
    check(tfp != NULL, "fopen wt+");
    if (tfp) {
        check(f_fwrite("abc\ndef\nghi\n", 1, 12, tfp) == 12, "text fwrite 12");
        long tpos = -1;
        XMM_GUARD_CALL(tpos = f_ftell(tfp), "text ftell write buf");
        check(tpos == 15, "text ftell accounts for 3 CRLF expansions (12+3=15)");
        f_fflush(tfp);
        if (f_fs64nl) f_fs64nl(tfp, 0, SEEK_SET);
        char tbuf[16] = {0};
        check(f_fread_s(tbuf, sizeof tbuf, 1, 4, tfp) == 4 && memcmp(tbuf, "abc\n", 4) == 0, "text fread_s line 1");
        XMM_GUARD_CALL(tpos = f_ftell(tfp), "text ftell read buf");
        check(tpos == 5, "text ftell after reading 'abc\\n' == 5 (CRLF)");
        f_fclose(tfp);
    }

    DeleteFileA(path);
}

int main(void)
{
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    check(noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");

    test_dstorage(noaccess);
    test_crt_dll("msvcrt.dll");
    test_crt_dll("ucrtbase.dll");

    if (noaccess) VirtualFree(noaccess, 0, MEM_RELEASE);

    printf("test_h35_p1_dstorage_io_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_H35_P1_DSTORAGE_IO_1440 OK\n");
        return 0;
    }
    return 1;
}
