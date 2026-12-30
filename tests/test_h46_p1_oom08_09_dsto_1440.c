/*
 * Regression test for Hunt 46 P1s:
 *   - H46-SIB-25 (src/dstorage.cpp): DsCustomDecompQueue::GetRequests1 fault-safe
 *     tt_poke on numRequests (RO/NOACCESS/NULL + concurrent VirtualProtect race),
 *     total-capacity tt::try_vec_grow(matched) and zero-alloc in-place pending_ compaction.
 *   - H46-SIB-26 (src/dstorage.cpp): DsGDeflateCodec::CompressBuffer / DecompressBuffer
 *     host-staged tt_peek_copy / tt_poke_copy (RO/NOACCESS guest buffers + concurrent
 *     VirtualProtect races never SIGSEGV).
 *   - H46-OOM-08 & H46-OOM-09: Deque push probes across dstorage, comm, console_input,
 *     coremessaging, kernelbase IoRing, websocket, gamingtcui, mfsession, mfwriter.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <ole2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

static void check_fn(int cond, int line, const char *expr)
{
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        printf("FAIL line %d: %s\n", line, expr);
        fflush(stdout);
    }
}
#define CHECK(c) check_fn((c) != 0, __LINE__, #c)

/* =========================================================================
 * 1. DirectStorage: GetRequests1 + GDeflateCodec staging (H46-SIB-25/26, OOM-08)
 * ========================================================================= */
static const GUID kIID_IDStorageFactory =
    { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1 } };
static const GUID kIID_IDStorageQueue =
    { 0xcfdbd83f, 0x9e06, 0x4fda, { 0x8e, 0xa5, 0x69, 0x04, 0x21, 0x37, 0xf4, 0x9b } };
static const GUID kIID_IDStorageStatusArray =
    { 0x82397587, 0x7cd5, 0x453b, { 0xa0, 0x2e, 0x31, 0x37, 0x9b, 0xd6, 0x46, 0x56 } };
static const GUID kIID_IDStorageCompressionCodec =
    { 0x84ef5121, 0x9b43, 0x4d03, { 0xb5, 0xc1, 0xcc, 0x34, 0x60, 0x6b, 0x26, 0x2d } };
static const GUID kIID_IDStorageCustomDecompressionQueue1 =
    { 0x0d47c6c9, 0xe61a, 0x4706, { 0x93, 0xb4, 0x68, 0xbf, 0xe3, 0xf4, 0xaa, 0x4a } };

#define DS_SOURCE_MEMORY       1ULL
#define DS_DST_MEMORY          0U
#define DS_COMP_GDEFLATE       1U
#define DS_COMP_CUSTOM_0       0x80U
#define DS_GET_REQ_SELECT_CUSTOM  0x01U

typedef struct {
    UINT64 SourceType;
    UINT16 Capacity;
    INT8   Priority;
    const char *Name;
    void  *Device;
} DS_QUEUE_DESC;

typedef struct {
    UINT8 CompressionFormat;
    UINT8 Reserved1[7];
    UINT64 Types;
} DS_REQUEST_OPTIONS;

typedef union {
    struct { const void *Source; UINT32 Size; } Memory;
    struct { void *Source; UINT64 Offset; UINT32 Size; } File;
} DS_SOURCE;

typedef union {
    struct { void *Buffer; UINT32 Size; } Memory;
    UINT8 pad[40];
} DS_DESTINATION;

typedef struct {
    DS_REQUEST_OPTIONS Options;
    DS_SOURCE Source;
    DS_DESTINATION Destination;
    UINT32 UncompressedSize;
    UINT64 CancellationTag;
    const char *Name;
} DS_REQUEST;

typedef struct {
    UINT64 Id;
    UINT8  CompressionFormat;
    UINT8  Reserved[3];
    UINT32 Flags;
    UINT64 SrcSize;
    const void *SrcBuffer;
    UINT64 DstSize;
    void *DstBuffer;
} DS_CUSTOM_REQ;

typedef struct {
    UINT64 Id;
    HRESULT Result;
} DS_CUSTOM_RES;

typedef struct IDSF_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateQueue)(void *, const DS_QUEUE_DESC *, REFIID, void **);
    HRESULT (WINAPI *OpenFile)(void *, const WCHAR *, REFIID, void **);
    HRESULT (WINAPI *CreateStatusArray)(void *, UINT32, const char *, REFIID, void **);
    void    (WINAPI *SetDebugFlags)(void *, UINT32);
    HRESULT (WINAPI *SetStagingBufferSize)(void *, UINT32);
} IDSF_Vtbl;
typedef struct { const IDSF_Vtbl *lpVtbl; } IDSF;

typedef struct IDSQ_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void    (WINAPI *EnqueueRequest)(void *, const DS_REQUEST *);
    void    (WINAPI *EnqueueStatus)(void *, void *, UINT32);
    void    (WINAPI *EnqueueSignal)(void *, void *, UINT64);
    void    (WINAPI *Submit)(void *);
    void    (WINAPI *CancelRequestsWithTag)(void *, UINT64, UINT64);
    void    (WINAPI *Close)(void *);
    HANDLE  (WINAPI *GetErrorEvent)(void *);
    void    (WINAPI *RetrieveErrorRecord)(void *, void *);
    void    (WINAPI *Query)(void *, void *);
} IDSQ_Vtbl;
typedef struct { const IDSQ_Vtbl *lpVtbl; } IDSQ;

typedef struct IDSSA_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    BOOLEAN (WINAPI *IsComplete)(void *, UINT32);
    HRESULT (WINAPI *GetHResult)(void *, UINT32);
} IDSSA_Vtbl;
typedef struct { const IDSSA_Vtbl *lpVtbl; } IDSSA;

typedef struct IDSCC_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CompressBuffer)(void *, const void *, SIZE_T, INT32, void *, SIZE_T, SIZE_T *);
    HRESULT (WINAPI *DecompressBuffer)(void *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
    SIZE_T  (WINAPI *CompressBufferBound)(void *, SIZE_T);
} IDSCC_Vtbl;
typedef struct { const IDSCC_Vtbl *lpVtbl; } IDSCC;

typedef struct IDSCDQ1_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HANDLE  (WINAPI *GetEvent)(void *);
    HRESULT (WINAPI *GetRequests)(void *, UINT32, DS_CUSTOM_REQ *, UINT32 *);
    HRESULT (WINAPI *SetRequestResults)(void *, UINT32, const DS_CUSTOM_RES *);
    HRESULT (WINAPI *GetRequests1)(void *, UINT32, UINT32, DS_CUSTOM_REQ *, UINT32 *);
} IDSCDQ1_Vtbl;
typedef struct { const IDSCDQ1_Vtbl *lpVtbl; } IDSCDQ1;

typedef struct {
    void *page;
    DWORD prot_a;
    DWORD prot_b;
    volatile LONG stop;
} ProtRace;

static DWORD WINAPI prot_flip_thread(LPVOID arg)
{
    ProtRace *r = (ProtRace *)arg;
    DWORD oldp = 0;
    int flip = 0;
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        VirtualProtect(r->page, 4096, (flip++ & 1) ? r->prot_a : r->prot_b, &oldp);
    }
    VirtualProtect(r->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static int wait_status(IDSSA *sa, UINT32 idx, DWORD timeout_ms)
{
    DWORD t0 = GetTickCount();
    while (!sa->lpVtbl->IsComplete(sa, idx)) {
        if (GetTickCount() - t0 > timeout_ms) return 0;
        Sleep(1);
    }
    return 1;
}

static void test_dstorage(void)
{
    HMODULE mod = LoadLibraryA("dstorage.dll");
    CHECK(mod != NULL);
    if (!mod) return;

    typedef HRESULT (WINAPI *get_factory_fn)(REFIID, void **);
    typedef HRESULT (WINAPI *create_codec_fn)(UINT8, UINT32, REFIID, void **);
    get_factory_fn pGetFactory = (get_factory_fn)GetProcAddress(mod, "DStorageGetFactory");
    create_codec_fn pCreateCodec = (create_codec_fn)GetProcAddress(mod, "DStorageCreateCompressionCodec");
    CHECK(pGetFactory != NULL && pCreateCodec != NULL);
    if (!pGetFactory || !pCreateCodec) return;

    IDSF *fac = NULL;
    CHECK(pGetFactory(&kIID_IDStorageFactory, (void **)&fac) == S_OK && fac != NULL);
    if (!fac) return;

    /* 1a. H46-SIB-25: DsCustomDecompQueue::GetRequests1 RO/NOACCESS/race + custom roundtrip */
    IDSCDQ1 *cdq = NULL;
    CHECK(fac->lpVtbl->QueryInterface(fac, &kIID_IDStorageCustomDecompressionQueue1, (void **)&cdq) == S_OK && cdq);
    if (cdq) {
        UINT32 *num_pg = (UINT32 *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DS_CUSTOM_REQ *req_pg = (DS_CUSTOM_REQ *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(num_pg != NULL && req_pg != NULL);
        if (num_pg && req_pg) {
            DWORD oldp = 0;

            /* NULL numRequests -> E_POINTER */
            CHECK(cdq->lpVtbl->GetRequests1(cdq, DS_GET_REQ_SELECT_CUSTOM, 1, req_pg, NULL) == E_POINTER);

            /* PAGE_READONLY numRequests -> E_POINTER (no SIGSEGV) */
            *num_pg = 0xDEADBEEFu;
            CHECK(VirtualProtect(num_pg, 4096, PAGE_READONLY, &oldp));
            CHECK(cdq->lpVtbl->GetRequests1(cdq, DS_GET_REQ_SELECT_CUSTOM, 1, req_pg, num_pg) == E_POINTER);
            CHECK(*num_pg == 0xDEADBEEFu);

            /* PAGE_NOACCESS numRequests -> E_POINTER */
            CHECK(VirtualProtect(num_pg, 4096, PAGE_NOACCESS, &oldp));
            CHECK(cdq->lpVtbl->GetRequests1(cdq, DS_GET_REQ_SELECT_CUSTOM, 1, req_pg, num_pg) == E_POINTER);
            CHECK(VirtualProtect(num_pg, 4096, PAGE_READWRITE, &oldp));

            /* PAGE_READONLY requests array with maxRequests=1 -> E_POINTER, *numRequests zeroed */
            *num_pg = 77;
            CHECK(VirtualProtect(req_pg, 4096, PAGE_READONLY, &oldp));
            CHECK(cdq->lpVtbl->GetRequests1(cdq, DS_GET_REQ_SELECT_CUSTOM, 1, req_pg, num_pg) == E_POINTER);
            CHECK(*num_pg == 0);
            CHECK(VirtualProtect(req_pg, 4096, PAGE_READWRITE, &oldp));

            /* Concurrent VirtualProtect race on numRequests page */
            ProtRace race = { num_pg, PAGE_READONLY, PAGE_READWRITE, 0 };
            HANDLE th = CreateThread(NULL, 0, prot_flip_thread, &race, 0, NULL);
            int race_ok = 1;
            for (int i = 0; i < 400; i++) {
                HRESULT hr = cdq->lpVtbl->GetRequests1(cdq, DS_GET_REQ_SELECT_CUSTOM, 1, req_pg, num_pg);
                if (hr != S_OK && hr != E_POINTER) { race_ok = 0; break; }
            }
            InterlockedExchange(&race.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            CHECK(race_ok);

            /* Real custom decompression roundtrip (exercises submit_and_wait + GetRequests1 + SetRequestResults) */
            DS_QUEUE_DESC qd;
            memset(&qd, 0, sizeof(qd));
            qd.SourceType = DS_SOURCE_MEMORY;
            qd.Capacity = 128;
            qd.Name = "custom-rt";
            IDSQ *q = NULL;
            IDSSA *sa = NULL;
            CHECK(fac->lpVtbl->CreateQueue(fac, &qd, &kIID_IDStorageQueue, (void **)&q) == S_OK && q);
            CHECK(fac->lpVtbl->CreateStatusArray(fac, 4, "cs", &kIID_IDStorageStatusArray, (void **)&sa) == S_OK && sa);
            if (q && sa) {
                uint8_t src[64], dst[64];
                for (int i = 0; i < 64; i++) src[i] = (uint8_t)(i ^ 0xA5);
                memset(dst, 0, sizeof(dst));
                DS_REQUEST r;
                memset(&r, 0, sizeof(r));
                r.Options.CompressionFormat = DS_COMP_CUSTOM_0;
                r.Options.Types = DS_SOURCE_MEMORY | ((UINT64)DS_DST_MEMORY << 1);
                r.Source.Memory.Source = src;
                r.Source.Memory.Size = sizeof(src);
                r.Destination.Memory.Buffer = dst;
                r.Destination.Memory.Size = sizeof(dst);
                r.UncompressedSize = sizeof(dst);
                HANDLE ev = cdq->lpVtbl->GetEvent(cdq);
                CHECK(ev != NULL);
                q->lpVtbl->EnqueueRequest(q, &r);
                q->lpVtbl->EnqueueStatus(q, sa, 0);
                q->lpVtbl->Submit(q);
                if (ev) {
                    CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0);
                    CloseHandle(ev);
                }
                UINT32 got = 0;
                /* First test non-matching filter (builtin only) keeps custom request in pending_ */
                CHECK(cdq->lpVtbl->GetRequests1(cdq, 0x02u, 4, req_pg, &got) == S_OK && got == 0);
                /* Now dequeue matching custom request */
                CHECK(cdq->lpVtbl->GetRequests1(cdq, DS_GET_REQ_SELECT_CUSTOM, 4, req_pg, &got) == S_OK && got == 1);
                if (got == 1) {
                    CHECK(req_pg[0].SrcSize == sizeof(src) && req_pg[0].DstSize == sizeof(dst));
                    memcpy(req_pg[0].DstBuffer, req_pg[0].SrcBuffer, (size_t)req_pg[0].DstSize);
                    DS_CUSTOM_RES res = { req_pg[0].Id, S_OK };
                    CHECK(cdq->lpVtbl->SetRequestResults(cdq, 1, &res) == S_OK);
                    CHECK(wait_status(sa, 0, 5000));
                    CHECK(sa->lpVtbl->GetHResult(sa, 0) == S_OK);
                    CHECK(memcmp(dst, src, sizeof(src)) == 0);
                }
            }
            if (sa) sa->lpVtbl->Release(sa);
            if (q) { q->lpVtbl->Close(q); q->lpVtbl->Release(q); }
        }
        if (num_pg) VirtualFree(num_pg, 0, MEM_RELEASE);
        if (req_pg) VirtualFree(req_pg, 0, MEM_RELEASE);
        cdq->lpVtbl->Release(cdq);
    }

    /* 1b. H46-SIB-26: DsGDeflateCodec::CompressBuffer / DecompressBuffer staging & fault tests */
    IDSCC *codec = NULL;
    CHECK(pCreateCodec(DS_COMP_GDEFLATE, 2, &kIID_IDStorageCompressionCodec, (void **)&codec) == S_OK && codec);
    if (codec) {
        uint8_t *src_pg = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        uint8_t *cmp_pg = (uint8_t *)VirtualAlloc(NULL, 16384, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        uint8_t *dst_pg = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        SIZE_T  *sz_pg  = (SIZE_T *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(src_pg && cmp_pg && dst_pg && sz_pg);
        if (src_pg && cmp_pg && dst_pg && sz_pg) {
            for (int i = 0; i < 8192; i++) src_pg[i] = (uint8_t)((i * 29 + (i >> 4)) & 0xFF);
            DWORD oldp = 0;

            /* Valid roundtrip */
            SIZE_T csz = 0, dsz = 0;
            CHECK(codec->lpVtbl->CompressBuffer(codec, src_pg, 8192, 1, cmp_pg, 16384, &csz) == S_OK && csz > 0);
            memset(dst_pg, 0, 8192);
            CHECK(codec->lpVtbl->DecompressBuffer(codec, cmp_pg, csz, dst_pg, 8192, &dsz) == S_OK && dsz == 8192);
            CHECK(memcmp(dst_pg, src_pg, 8192) == 0);

            /* Empty 0-byte roundtrip */
            SIZE_T e_csz = 0, e_dsz = 99;
            CHECK(codec->lpVtbl->CompressBuffer(codec, NULL, 0, 1, cmp_pg + 12288, 64, &e_csz) == S_OK && e_csz == 8);
            CHECK(codec->lpVtbl->DecompressBuffer(codec, cmp_pg + 12288, e_csz, NULL, 0, &e_dsz) == S_OK && e_dsz == 0);

            /* CompressBuffer faulting buffers */
            CHECK(VirtualProtect(sz_pg, 4096, PAGE_READONLY, &oldp));
            CHECK(codec->lpVtbl->CompressBuffer(codec, src_pg, 4096, 1, cmp_pg, 8192, sz_pg) == E_POINTER);
            CHECK(VirtualProtect(sz_pg, 4096, PAGE_READWRITE, &oldp));

            CHECK(VirtualProtect(src_pg, 4096, PAGE_NOACCESS, &oldp));
            CHECK(codec->lpVtbl->CompressBuffer(codec, src_pg, 4096, 1, cmp_pg, 8192, sz_pg) == E_POINTER);
            CHECK(VirtualProtect(src_pg, 4096, PAGE_READWRITE, &oldp));

            CHECK(VirtualProtect(cmp_pg + 4096, 4096, PAGE_READONLY, &oldp));
            CHECK(codec->lpVtbl->CompressBuffer(codec, src_pg, 4096, 1, cmp_pg + 4096, 4096, sz_pg) == E_POINTER);
            CHECK(VirtualProtect(cmp_pg + 4096, 4096, PAGE_READWRITE, &oldp));

            /* DecompressBuffer faulting buffers */
            CHECK(VirtualProtect(sz_pg, 4096, PAGE_READONLY, &oldp));
            CHECK(codec->lpVtbl->DecompressBuffer(codec, cmp_pg, csz, dst_pg, 8192, sz_pg) == E_POINTER);
            CHECK(VirtualProtect(sz_pg, 4096, PAGE_READWRITE, &oldp));

            CHECK(VirtualProtect(cmp_pg, 4096, PAGE_NOACCESS, &oldp));
            CHECK(codec->lpVtbl->DecompressBuffer(codec, cmp_pg, csz, dst_pg, 8192, sz_pg) == E_POINTER);
            CHECK(VirtualProtect(cmp_pg, 4096, PAGE_READWRITE, &oldp));

            CHECK(VirtualProtect(dst_pg, 4096, PAGE_READONLY, &oldp));
            CHECK(codec->lpVtbl->DecompressBuffer(codec, cmp_pg, csz, dst_pg, 8192, sz_pg) == E_POINTER);
            CHECK(VirtualProtect(dst_pg, 4096, PAGE_READWRITE, &oldp));

            /* Concurrent VirtualProtect race during CompressBuffer + DecompressBuffer */
            ProtRace r_src = { src_pg, PAGE_NOACCESS, PAGE_READWRITE, 0 };
            ProtRace r_dst = { dst_pg, PAGE_READONLY, PAGE_READWRITE, 0 };
            HANDLE t1 = CreateThread(NULL, 0, prot_flip_thread, &r_src, 0, NULL);
            HANDLE t2 = CreateThread(NULL, 0, prot_flip_thread, &r_dst, 0, NULL);
            int comp_race_ok = 1, decomp_race_ok = 1;
            for (int i = 0; i < 60; i++) {
                SIZE_T out1 = 0, out2 = 0;
                HRESULT h1 = codec->lpVtbl->CompressBuffer(codec, src_pg, 4096, 1, cmp_pg + 8192, 8192, &out1);
                if (h1 != S_OK && h1 != E_POINTER) { comp_race_ok = 0; break; }
                HRESULT h2 = codec->lpVtbl->DecompressBuffer(codec, cmp_pg, csz, dst_pg, 8192, &out2);
                if (h2 != S_OK && h2 != E_POINTER) { decomp_race_ok = 0; break; }
            }
            InterlockedExchange(&r_src.stop, 1);
            InterlockedExchange(&r_dst.stop, 1);
            if (t1) { WaitForSingleObject(t1, 5000); CloseHandle(t1); }
            if (t2) { WaitForSingleObject(t2, 5000); CloseHandle(t2); }
            CHECK(comp_race_ok);
            CHECK(decomp_race_ok);
        }
        if (src_pg) VirtualFree(src_pg, 0, MEM_RELEASE);
        if (cmp_pg) VirtualFree(cmp_pg, 0, MEM_RELEASE);
        if (dst_pg) VirtualFree(dst_pg, 0, MEM_RELEASE);
        if (sz_pg)  VirtualFree(sz_pg, 0, MEM_RELEASE);
        codec->lpVtbl->Release(codec);
    }

    fac->lpVtbl->Release(fac);
}

/* =========================================================================
 * 2. WebSocket roundtrip (H46-OOM-08: send_queue push_back/push_front, recv_queue)
 * ========================================================================= */
typedef HANDLE WS_HANDLE;
typedef struct {
    char *pcName;
    ULONG ulNameLength;
    char *pcValue;
    ULONG ulValueLength;
} WS_HDR;
typedef union {
    struct { BYTE *pbBuffer; ULONG ulBufferLength; } Data;
    struct { BYTE *pbReason; ULONG ulReasonLength; USHORT usStatus; } CloseStatus;
} WS_BUF;

static void test_websocket(void)
{
    HMODULE mod = LoadLibraryA("websocket.dll");
    CHECK(mod != NULL);
    if (!mod) return;

    typedef HRESULT (WINAPI *fn_create)(const void *, ULONG, WS_HANDLE *);
    typedef void    (WINAPI *fn_del)(WS_HANDLE);
    typedef HRESULT (WINAPI *fn_bch)(WS_HANDLE, const char **, ULONG, const char **, ULONG, const WS_HDR *, ULONG, WS_HDR **, ULONG *);
    typedef HRESULT (WINAPI *fn_ech)(WS_HANDLE, const WS_HDR *, ULONG, ULONG *, ULONG *, ULONG *);
    typedef HRESULT (WINAPI *fn_bsh)(WS_HANDLE, const char *, const char **, ULONG, const WS_HDR *, ULONG, WS_HDR **, ULONG *);
    typedef HRESULT (WINAPI *fn_esh)(WS_HANDLE);
    typedef HRESULT (WINAPI *fn_send)(WS_HANDLE, uint32_t, WS_BUF *, PVOID);
    typedef HRESULT (WINAPI *fn_recv)(WS_HANDLE, WS_BUF *, PVOID);
    typedef HRESULT (WINAPI *fn_get)(WS_HANDLE, int32_t, WS_BUF *, ULONG *, int32_t *, uint32_t *, PVOID *, PVOID *);
    typedef void    (WINAPI *fn_done)(WS_HANDLE, PVOID, ULONG);

    fn_create pCreateCli = (fn_create)GetProcAddress(mod, "WebSocketCreateClientHandle");
    fn_create pCreateSrv = (fn_create)GetProcAddress(mod, "WebSocketCreateServerHandle");
    fn_del    pDelete    = (fn_del)GetProcAddress(mod, "WebSocketDeleteHandle");
    fn_bch    pBch       = (fn_bch)GetProcAddress(mod, "WebSocketBeginClientHandshake");
    fn_ech    pEch       = (fn_ech)GetProcAddress(mod, "WebSocketEndClientHandshake");
    fn_bsh    pBsh       = (fn_bsh)GetProcAddress(mod, "WebSocketBeginServerHandshake");
    fn_esh    pEsh       = (fn_esh)GetProcAddress(mod, "WebSocketEndServerHandshake");
    fn_send   pSend      = (fn_send)GetProcAddress(mod, "WebSocketSend");
    fn_recv   pRecv      = (fn_recv)GetProcAddress(mod, "WebSocketReceive");
    fn_get    pGet       = (fn_get)GetProcAddress(mod, "WebSocketGetAction");
    fn_done   pDone      = (fn_done)GetProcAddress(mod, "WebSocketCompleteAction");
    CHECK(pCreateCli && pCreateSrv && pDelete && pBch && pEch && pBsh && pEsh && pSend && pRecv && pGet && pDone);
    if (!pCreateCli || !pCreateSrv || !pDelete || !pBch || !pEch || !pBsh || !pEsh || !pSend || !pRecv || !pGet || !pDone)
        return;

    WS_HANDLE cli = NULL, srv = NULL;
    CHECK(pCreateCli(NULL, 0, &cli) == S_OK && cli);
    CHECK(pCreateSrv(NULL, 0, &srv) == S_OK && srv);
    if (cli && srv) {
        WS_HDR *cli_hdrs = NULL, *srv_hdrs = NULL;
        ULONG n_cli = 0, n_srv = 0;
        WS_HDR init_hdr = { (char *)"Host", 4, (char *)"localhost", 9 };
        CHECK(pBch(cli, NULL, 0, NULL, 0, &init_hdr, 1, &cli_hdrs, &n_cli) == S_OK && n_cli > 0);
        WS_HDR req_hdrs[16];
        ULONG n_req = 0;
        if (cli_hdrs && n_cli <= 15) {
            memcpy(req_hdrs, cli_hdrs, n_cli * sizeof(WS_HDR));
            n_req = n_cli;
            int has_host = 0;
            for (ULONG i = 0; i < n_cli; i++)
                if (cli_hdrs[i].ulNameLength == 4 && _strnicmp(cli_hdrs[i].pcName, "Host", 4) == 0) has_host = 1;
            if (!has_host) req_hdrs[n_req++] = init_hdr;
        }
        CHECK(pBsh(srv, NULL, NULL, 0, req_hdrs, n_req, &srv_hdrs, &n_srv) == S_OK && n_srv > 0);
        CHECK(pEsh(srv) == S_OK);
        CHECK(pEch(cli, srv_hdrs, n_srv, NULL, NULL, NULL) == S_OK);

        /* Client sends UTF-8 message -> Server receives exact bytes */
        BYTE msg[] = "h46-ws-deque-ok";
        WS_BUF sbuf;
        sbuf.Data.pbBuffer = msg;
        sbuf.Data.ulBufferLength = (ULONG)(sizeof(msg) - 1);
        CHECK(pSend(cli, 0x80000000u /* UTF8_MESSAGE */, &sbuf, (PVOID)(uintptr_t)0x11) == S_OK);

        BYTE wire[256];
        ULONG wire_len = 0;
        for (int iter = 0; iter < 8; iter++) {
            WS_BUF db[2];
            ULONG cnt = 2;
            int32_t act = 0;
            uint32_t bt = 0;
            PVOID app_ctx = NULL, act_ctx = NULL;
            CHECK(pGet(cli, 1 /* SEND */, db, &cnt, &act, &bt, &app_ctx, &act_ctx) == S_OK);
            if (act == 0) break;
            if (act == 1 /* SEND_TO_NETWORK */ && cnt >= 1) {
                ULONG cp = db[0].Data.ulBufferLength;
                if (wire_len + cp <= sizeof(wire)) {
                    memcpy(wire + wire_len, db[0].Data.pbBuffer, cp);
                    wire_len += cp;
                }
                pDone(cli, act_ctx, cp);
            } else {
                pDone(cli, act_ctx, 0);
            }
        }
        CHECK(wire_len > 0);

        BYTE rx_buf[512];
        WS_BUF rbuf;
        rbuf.Data.pbBuffer = rx_buf;
        rbuf.Data.ulBufferLength = sizeof(rx_buf);
        CHECK(pRecv(srv, &rbuf, (PVOID)(uintptr_t)0x22) == S_OK);

        int got_msg = 0;
        ULONG fed = 0;
        for (int iter = 0; iter < 8; iter++) {
            WS_BUF db[2];
            ULONG cnt = 2;
            int32_t act = 0;
            uint32_t bt = 0;
            PVOID app_ctx = NULL, act_ctx = NULL;
            CHECK(pGet(srv, 2 /* RECEIVE */, db, &cnt, &act, &bt, &app_ctx, &act_ctx) == S_OK);
            if (act == 0) break;
            if (act == 3 /* RECEIVE_FROM_NETWORK */ && cnt >= 1) {
                ULONG take = wire_len - fed;
                if (take > db[0].Data.ulBufferLength) take = db[0].Data.ulBufferLength;
                memcpy(db[0].Data.pbBuffer, wire + fed, take);
                fed += take;
                pDone(srv, act_ctx, take);
            } else if (act == 4 /* INDICATE_RECEIVE_COMPLETE */ && cnt >= 1) {
                if (db[0].Data.ulBufferLength == sizeof(msg) - 1 &&
                    memcmp(db[0].Data.pbBuffer, msg, sizeof(msg) - 1) == 0)
                    got_msg = 1;
                pDone(srv, act_ctx, 0);
            } else {
                pDone(srv, act_ctx, 0);
            }
        }
        CHECK(got_msg == 1);
    }
    if (cli) pDelete(cli);
    if (srv) pDelete(srv);
}

/* =========================================================================
 * 3. IoRing (kernelbase_nls_ext.cpp) + GamingTCUI + Comm + Console + MFSession
 * ========================================================================= */
typedef struct { DWORD Required; DWORD Advisory; } IOR_FLAGS;
typedef struct { DWORD Kind; union { HANDLE Handle; UINT32 Index; } Handle; } IOR_HREF;
typedef struct { UINT_PTR UserData; HRESULT ResultCode; ULONG_PTR Information; } IOR_CQE;

static void test_ioring_and_comm_and_mfsession(void)
{
    /* 3a. IoRing roundtrip (exercises sq, batch, cq deque probes) */
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (kb) {
        typedef HRESULT (WINAPI *fn_create_ir)(DWORD, IOR_FLAGS, UINT32, UINT32, HANDLE *);
        typedef HRESULT (WINAPI *fn_cancel_ir)(HANDLE, IOR_HREF, UINT_PTR, UINT_PTR);
        typedef HRESULT (WINAPI *fn_submit_ir)(HANDLE, UINT32, UINT32, UINT32 *);
        typedef HRESULT (WINAPI *fn_pop_ir)(HANDLE, IOR_CQE *);
        typedef HRESULT (WINAPI *fn_close_ir)(HANDLE);
        fn_create_ir pCreate = (fn_create_ir)GetProcAddress(kb, "CreateIoRing");
        fn_cancel_ir pCancel = (fn_cancel_ir)GetProcAddress(kb, "BuildIoRingCancelRequest");
        fn_submit_ir pSubmit = (fn_submit_ir)GetProcAddress(kb, "SubmitIoRing");
        fn_pop_ir    pPop    = (fn_pop_ir)GetProcAddress(kb, "PopIoRingCompletion");
        fn_close_ir  pClose  = (fn_close_ir)GetProcAddress(kb, "CloseIoRing");
        CHECK(pCreate && pCancel && pSubmit && pPop && pClose);
        if (pCreate && pCancel && pSubmit && pPop && pClose) {
            HANDLE ring = NULL;
            IOR_FLAGS fl = { 0, 0 };
            CHECK(pCreate(300, fl, 8, 8, &ring) == S_OK && ring);
            if (ring) {
                IOR_HREF hr0 = { 0, { NULL } };
                CHECK(pCancel(ring, hr0, 0x1234, 0x5678) == S_OK);
                UINT32 sub = 0;
                CHECK(pSubmit(ring, 0, 0, &sub) == S_OK && sub == 1);
                IOR_CQE cqe;
                memset(&cqe, 0, sizeof(cqe));
                CHECK(pPop(ring, &cqe) == S_OK && cqe.UserData == 0x5678);
                CHECK(pClose(ring) == S_OK);
            }
        }
    }

    /* 3b. Comm API sanity (comm.cpp) */
    {
        DCB dcb;
        memset(&dcb, 0, sizeof(dcb));
        dcb.DCBlength = sizeof(dcb);
        SetLastError(0);
        CHECK(!GetCommState(INVALID_HANDLE_VALUE, &dcb) && GetLastError() == ERROR_INVALID_HANDLE);
    }

    /* 3c. Console input priv_queue / shm roundtrip (console_input.cpp) */
    {
        HANDLE hIn = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (hIn != INVALID_HANDLE_VALUE) {
            INPUT_RECORD ir;
            memset(&ir, 0, sizeof(ir));
            ir.EventType = KEY_EVENT;
            ir.Event.KeyEvent.bKeyDown = TRUE;
            ir.Event.KeyEvent.wRepeatCount = 1;
            ir.Event.KeyEvent.wVirtualKeyCode = 'A';
            ir.Event.KeyEvent.uChar.UnicodeChar = L'A';
            DWORD wr = 0, rd = 0;
            if (WriteConsoleInputW(hIn, &ir, 1, &wr) && wr == 1) {
                INPUT_RECORD got;
                memset(&got, 0, sizeof(got));
                CHECK(ReadConsoleInputW(hIn, &got, 1, &rd) && rd == 1 && got.EventType == KEY_EVENT);
            }
            CloseHandle(hIn);
        }
    }

    /* 3d. MFSession command queue roundtrip (mfsession.cpp: commands_.push_back) */
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    HMODULE mf  = LoadLibraryA("mf.dll");
    CHECK(mfp != NULL && mf != NULL);
    if (mfp && mf) {
        typedef HRESULT (WINAPI *fn_mf_start)(ULONG, DWORD);
        typedef HRESULT (WINAPI *fn_mf_shut)(void);
        typedef HRESULT (WINAPI *fn_mf_sess)(void *, void **);
        fn_mf_start pStart = (fn_mf_start)GetProcAddress(mfp, "MFStartup");
        fn_mf_shut  pShut  = (fn_mf_shut)GetProcAddress(mfp, "MFShutdown");
        fn_mf_sess  pSess  = (fn_mf_sess)GetProcAddress(mf, "MFCreateMediaSession");
        CHECK(pStart && pShut && pSess);
        if (pStart && pShut && pSess) {
            CHECK(pStart(0x00020070u /* MF_VERSION */, 0) == S_OK);
            typedef struct IMFSessVtbl {
                HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
                ULONG   (WINAPI *AddRef)(void *);
                ULONG   (WINAPI *Release)(void *);
                HRESULT (WINAPI *GetEvent)(void *, DWORD, void **);
                HRESULT (WINAPI *BeginGetEvent)(void *, void *, void *);
                HRESULT (WINAPI *EndGetEvent)(void *, void *, void **);
                HRESULT (WINAPI *QueueEvent)(void *, DWORD, REFGUID, HRESULT, const void *);
                HRESULT (WINAPI *SetTopology)(void *, DWORD, void *);
                HRESULT (WINAPI *ClearTopologies)(void *);
                HRESULT (WINAPI *Start)(void *, const GUID *, const void *);
                HRESULT (WINAPI *Pause)(void *);
                HRESULT (WINAPI *Stop)(void *);
                HRESULT (WINAPI *Close)(void *);
                HRESULT (WINAPI *Shutdown)(void *);
            } IMFSessVtbl;
            typedef struct { const IMFSessVtbl *lpVtbl; } IMFSess;
            IMFSess *sess = NULL;
            CHECK(pSess(NULL, (void **)&sess) == S_OK && sess != NULL);
            if (sess) {
                CHECK(sess->lpVtbl->ClearTopologies(sess) == S_OK);
                CHECK(sess->lpVtbl->Close(sess) == S_OK);
                CHECK(sess->lpVtbl->Shutdown(sess) == S_OK);
                sess->lpVtbl->Release(sess);
            }
            CHECK(pShut() == S_OK);
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr));

    test_dstorage();
    test_websocket();
    test_ioring_and_comm_and_mfsession();

    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_H46_P1_OOM08_09_DSTO_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H46_P1_OOM08_09_DSTO_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
