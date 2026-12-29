/*
 * Regression test for Hunt 41/46 P1s:
 *   - H41-AMI-02 (src/dstorage.cpp): DsQueue worker_tid_ self-join check
 *     (Close / final Release from inside worker COM callback never deadlocks)
 *     + worker_entry / worker_loop UnwindUndo cleanup (ExitThread in callback
 *     never hangs join_worker).
 *   - H41-AMI-03 (src/dstorage.cpp): Fault-safe tt_probe_peek_copy /
 *     tt_probe_poke_copy and host-staged GDeflate decompression on DirectStorage
 *     worker thread (RO/NOACCESS buffers and concurrent VirtualProtect return
 *     E_DS_ACCESS_VIOLATION without host SIGSEGV).
 *   - H46-UNI-05 (src/msxml.cpp): read_byte_safearray locks/unlocks via
 *     SafeArrayAccessData/SafeArrayUnaccessData, probes pvData safely, and
 *     leaves no partial bytes on error.
 *   - H46-UNI-06 (src/oleaut32_typelib.cpp): fill_excepinfo guards IErrorInfo*
 *     and BSTRs with chained-SEH-safe UnwindUndo so SEH inside IErrorInfo
 *     methods or Release never leaks IErrorInfo* or double-releases.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <ole2.h>
#include <oleauto.h>
#include <msxml6.h>
#include <setjmp.h>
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

/* ---- SEH catch harness (x86_64 + i386 via VEH + setjmp/longjmp) ---- */
#define EXC_H46_TEST 0xE0460006u
#define EXC_H46_REL  0xE0460007u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;
static DWORD g_seh_code = 0;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXC_H46_TEST && code != EXC_H46_REL) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid || !InterlockedCompareExchange(&g_seh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    g_seh_code = code;
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    g_seh_code = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

/* =========================================================================
 * 1. DirectStorage (H41-AMI-02 + H41-AMI-03)
 * ========================================================================= */
static const GUID kIID_IDStorageFactory =
    { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1 } };
static const GUID kIID_IDStorageQueue =
    { 0xcfdbd83f, 0x9e06, 0x4fda, { 0x8e, 0xa5, 0x69, 0x04, 0x21, 0x37, 0xf4, 0x9b } };
static const GUID kIID_IDStorageStatusArray =
    { 0x82397587, 0x7cd5, 0x453b, { 0xa0, 0x2e, 0x31, 0x37, 0x9b, 0xd6, 0x46, 0x56 } };
static const GUID kIID_IDStorageCompressionCodec =
    { 0x84ef5121, 0x9b43, 0x4d03, { 0xb5, 0xc1, 0xcc, 0x34, 0x60, 0x6b, 0x26, 0x2d } };

#define DS_SOURCE_FILE   0ULL
#define DS_SOURCE_MEMORY 1ULL
#define DS_DST_MEMORY    0U
#define DS_COMP_NONE     0U
#define DS_COMP_GDEFLATE 1U
#define E_DS_ACCESS_VIOLATION ((HRESULT)0x89240038u)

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
    UINT64 Types; /* bit 0 = SourceType, bits 1..7 = DestType */
} DS_REQUEST_OPTIONS;

typedef union {
    struct { const void *Source; UINT32 Size; } Memory;
    struct { void *Source; UINT64 Offset; UINT32 Size; } File;
} DS_SOURCE;

typedef union {
    struct { void *Buffer; UINT32 Size; } Memory;
    struct { void *Resource; UINT64 Offset; UINT32 Size; } Buffer;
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

/* Mock guest ID3D12Fence (11 vtable slots; Signal is slot 10) */
typedef struct MockFence MockFence;
struct MockFenceVtbl {
    HRESULT (WINAPI *QueryInterface)(MockFence *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockFence *);
    ULONG   (WINAPI *Release)(MockFence *);
    void   *s3, *s4, *s5, *s6, *s7, *s8, *s9;
    HRESULT (WINAPI *Signal)(MockFence *, UINT64);
};
struct MockFence {
    const struct MockFenceVtbl *lpVtbl;
    volatile LONG refs;
    int mode; /* 1=Close, 2=final Release, 3=ExitThread */
    IDSQ *q;
    HANDLE done_ev;
    volatile LONG ran;
    volatile LONG release_calls;
};

static HRESULT WINAPI mf_qi(MockFence *f, REFIID r, void **p) { (void)f; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mf_addref(MockFence *f) { return (ULONG)InterlockedIncrement(&f->refs); }
static ULONG WINAPI mf_release(MockFence *f)
{
    InterlockedIncrement(&f->release_calls);
    return (ULONG)InterlockedDecrement(&f->refs);
}
static void WINAPI mf_stub(void) {}
static HRESULT WINAPI mf_signal(MockFence *f, UINT64 val)
{
    (void)val;
    InterlockedIncrement(&f->ran);
    if (f->mode == 1 && f->q) {
        f->q->lpVtbl->Close(f->q);
        if (f->done_ev) SetEvent(f->done_ev);
    } else if (f->mode == 2 && f->q) {
        IDSQ *q = f->q;
        f->q = NULL;
        q->lpVtbl->Release(q);
        if (f->done_ev) SetEvent(f->done_ev);
    } else if (f->mode == 3) {
        if (f->done_ev) SetEvent(f->done_ev);
        ExitThread(0);
    }
    return S_OK;
}
static const struct MockFenceVtbl g_mf_vtbl = {
    mf_qi, mf_addref, mf_release,
    (void *)mf_stub, (void *)mf_stub, (void *)mf_stub, (void *)mf_stub,
    (void *)mf_stub, (void *)mf_stub, (void *)mf_stub,
    mf_signal
};

static int wait_status(IDSSA *sa, UINT32 idx, DWORD timeout_ms)
{
    DWORD t0 = GetTickCount();
    while (!sa->lpVtbl->IsComplete(sa, idx)) {
        if (GetTickCount() - t0 > timeout_ms) return 0;
        Sleep(1);
    }
    return 1;
}

typedef struct {
    void *page;
    volatile LONG stop;
} ProtRaceCtx;

static DWORD WINAPI prot_race_thread(LPVOID arg)
{
    ProtRaceCtx *ctx = (ProtRaceCtx *)arg;
    DWORD oldp = 0;
    int flip = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        VirtualProtect(ctx->page, 4096, (flip++ & 1) ? PAGE_READONLY : PAGE_READWRITE, &oldp);
    }
    VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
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

    /* 1a. H41-AMI-02: Close() called from inside worker thread's Signal callback (no self-join deadlock) */
    {
        DS_QUEUE_DESC qd;
        memset(&qd, 0, sizeof(qd));
        qd.SourceType = DS_SOURCE_MEMORY;
        qd.Capacity = 128;
        qd.Name = "self-close";
        IDSQ *q = NULL;
        CHECK(fac->lpVtbl->CreateQueue(fac, &qd, &kIID_IDStorageQueue, (void **)&q) == S_OK && q);
        if (q) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            MockFence mf = { &g_mf_vtbl, 1, 1, q, ev, 0, 0 };
            q->lpVtbl->EnqueueSignal(q, &mf, 1);
            q->lpVtbl->Submit(q);
            CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0);
            CHECK(mf.ran == 1);
            q->lpVtbl->Close(q);
            q->lpVtbl->Release(q);
            CHECK(mf.refs == 1);
            CloseHandle(ev);
        }
    }

    /* 1b. H41-AMI-02: final Release() called from inside worker thread's Signal callback */
    {
        DS_QUEUE_DESC qd;
        memset(&qd, 0, sizeof(qd));
        qd.SourceType = DS_SOURCE_MEMORY;
        qd.Capacity = 128;
        qd.Name = "self-release";
        IDSQ *q = NULL;
        CHECK(fac->lpVtbl->CreateQueue(fac, &qd, &kIID_IDStorageQueue, (void **)&q) == S_OK && q);
        if (q) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            MockFence mf = { &g_mf_vtbl, 1, 2, q, ev, 0, 0 };
            q->lpVtbl->EnqueueSignal(q, &mf, 2);
            q->lpVtbl->Submit(q);
            CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0);
            CHECK(mf.ran == 1);
            /* Give worker thread a moment to drop its own alive_ref and exit cleanly */
            Sleep(30);
            CHECK(mf.refs == 1);
            CloseHandle(ev);
        }
    }

    /* 1c. H41-AMI-02: ExitThread(0) inside worker callback with trailing queued request does not hang join_worker() or corrupt heap */
    {
        DS_QUEUE_DESC qd;
        memset(&qd, 0, sizeof(qd));
        qd.SourceType = DS_SOURCE_MEMORY;
        qd.Capacity = 128;
        qd.Name = "worker-exit";
        IDSQ *q = NULL;
        CHECK(fac->lpVtbl->CreateQueue(fac, &qd, &kIID_IDStorageQueue, (void **)&q) == S_OK && q);
        if (q) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            MockFence mf = { &g_mf_vtbl, 1, 3, q, ev, 0, 0 };
            uint8_t dummy_src[64] = { 1 }, dummy_dst[64] = { 0 };
            DS_REQUEST trail;
            memset(&trail, 0, sizeof(trail));
            trail.Options.CompressionFormat = DS_COMP_NONE;
            trail.Options.Types = DS_SOURCE_MEMORY | ((UINT64)DS_DST_MEMORY << 1);
            trail.Source.Memory.Source = dummy_src;
            trail.Source.Memory.Size = sizeof(dummy_src);
            trail.Destination.Memory.Buffer = dummy_dst;
            trail.Destination.Memory.Size = sizeof(dummy_dst);
            trail.UncompressedSize = sizeof(dummy_dst);
            q->lpVtbl->EnqueueSignal(q, &mf, 3);
            q->lpVtbl->EnqueueRequest(q, &trail);
            q->lpVtbl->Submit(q);
            CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0);
            CHECK(mf.ran == 1);
            q->lpVtbl->Close(q);
            q->lpVtbl->Release(q);
            CloseHandle(ev);
        }
    }

    /* 1d. H41-AMI-03: Fault-safe memory copy + host-staged GDeflate + concurrent VirtualProtect */
    {
        DS_QUEUE_DESC qd;
        memset(&qd, 0, sizeof(qd));
        qd.SourceType = DS_SOURCE_MEMORY;
        qd.Capacity = 128;
        qd.Name = "fault-safe";
        IDSQ *q = NULL;
        IDSSA *sa = NULL;
        IDSCC *codec = NULL;
        CHECK(fac->lpVtbl->CreateQueue(fac, &qd, &kIID_IDStorageQueue, (void **)&q) == S_OK && q);
        CHECK(fac->lpVtbl->CreateStatusArray(fac, 8, "st", &kIID_IDStorageStatusArray, (void **)&sa) == S_OK && sa);
        CHECK(pCreateCodec(DS_COMP_GDEFLATE, 2, &kIID_IDStorageCompressionCodec, (void **)&codec) == S_OK && codec);
        if (q && sa && codec) {
            uint8_t *src_pg = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            uint8_t *dst_pg = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(src_pg != NULL && dst_pg != NULL);
            if (src_pg && dst_pg) {
                for (int i = 0; i < 4096; i++) src_pg[i] = (uint8_t)((i * 37 + 13) & 0xFF);
                DWORD oldp = 0;

                /* Uncompressed write to PAGE_READONLY destination -> E_DS_ACCESS_VIOLATION */
                CHECK(VirtualProtect(dst_pg, 4096, PAGE_READONLY, &oldp));
                DS_REQUEST req;
                memset(&req, 0, sizeof(req));
                req.Options.CompressionFormat = DS_COMP_NONE;
                req.Options.Types = DS_SOURCE_MEMORY | ((UINT64)DS_DST_MEMORY << 1);
                req.Source.Memory.Source = src_pg;
                req.Source.Memory.Size = 4096;
                req.Destination.Memory.Buffer = dst_pg;
                req.Destination.Memory.Size = 4096;
                req.UncompressedSize = 4096;
                q->lpVtbl->EnqueueRequest(q, &req);
                q->lpVtbl->EnqueueStatus(q, sa, 0);
                q->lpVtbl->Submit(q);
                CHECK(wait_status(sa, 0, 5000));
                CHECK(sa->lpVtbl->GetHResult(sa, 0) == E_DS_ACCESS_VIOLATION);

                /* Uncompressed read from PAGE_NOACCESS source -> E_DS_ACCESS_VIOLATION */
                CHECK(VirtualProtect(dst_pg, 4096, PAGE_READWRITE, &oldp));
                CHECK(VirtualProtect(src_pg, 4096, PAGE_NOACCESS, &oldp));
                q->lpVtbl->EnqueueRequest(q, &req);
                q->lpVtbl->EnqueueStatus(q, sa, 1);
                q->lpVtbl->Submit(q);
                CHECK(wait_status(sa, 1, 5000));
                CHECK(sa->lpVtbl->GetHResult(sa, 1) == E_DS_ACCESS_VIOLATION);
                CHECK(VirtualProtect(src_pg, 4096, PAGE_READWRITE, &oldp));

                /* GDeflate compress -> valid decompress + RO decompress + concurrent VirtualProtect race */
                SIZE_T bound = codec->lpVtbl->CompressBufferBound(codec, 4096);
                uint8_t *comp = (uint8_t *)malloc(bound);
                SIZE_T comp_sz = 0;
                CHECK(comp != NULL);
                if (comp) {
                    CHECK(codec->lpVtbl->CompressBuffer(codec, src_pg, 4096, 1, comp, bound, &comp_sz) == S_OK && comp_sz > 0);

                    DS_REQUEST greq;
                    memset(&greq, 0, sizeof(greq));
                    greq.Options.CompressionFormat = DS_COMP_GDEFLATE;
                    greq.Options.Types = DS_SOURCE_MEMORY | ((UINT64)DS_DST_MEMORY << 1);
                    greq.Source.Memory.Source = comp;
                    greq.Source.Memory.Size = (UINT32)comp_sz;
                    greq.Destination.Memory.Buffer = dst_pg;
                    greq.Destination.Memory.Size = 4096;
                    greq.UncompressedSize = 4096;

                    /* Valid GDeflate -> S_OK & exact payload */
                    memset(dst_pg, 0, 4096);
                    q->lpVtbl->EnqueueRequest(q, &greq);
                    q->lpVtbl->EnqueueStatus(q, sa, 2);
                    q->lpVtbl->Submit(q);
                    CHECK(wait_status(sa, 2, 5000));
                    CHECK(sa->lpVtbl->GetHResult(sa, 2) == S_OK);
                    CHECK(memcmp(dst_pg, src_pg, 4096) == 0);

                    /* RO destination GDeflate -> E_DS_ACCESS_VIOLATION */
                    CHECK(VirtualProtect(dst_pg, 4096, PAGE_READONLY, &oldp));
                    q->lpVtbl->EnqueueRequest(q, &greq);
                    q->lpVtbl->EnqueueStatus(q, sa, 3);
                    q->lpVtbl->Submit(q);
                    CHECK(wait_status(sa, 3, 5000));
                    CHECK(sa->lpVtbl->GetHResult(sa, 3) == E_DS_ACCESS_VIOLATION);
                    CHECK(VirtualProtect(dst_pg, 4096, PAGE_READWRITE, &oldp));

                    /* Concurrent VirtualProtect race during GDeflate + uncompressed copies */
                    ProtRaceCtx rctx = { dst_pg, 0 };
                    HANDLE rt = CreateThread(NULL, 0, prot_race_thread, &rctx, 0, NULL);
                    int race_ok = 1;
                    for (int iter = 0; iter < 30; iter++) {
                        q->lpVtbl->EnqueueRequest(q, (iter & 1) ? &greq : &req);
                        q->lpVtbl->EnqueueStatus(q, sa, 4);
                        q->lpVtbl->Submit(q);
                        if (!wait_status(sa, 4, 5000)) { race_ok = 0; break; }
                        HRESULT rhr = sa->lpVtbl->GetHResult(sa, 4);
                        if (rhr != S_OK && rhr != E_DS_ACCESS_VIOLATION) { race_ok = 0; break; }
                    }
                    InterlockedExchange(&rctx.stop, 1);
                    if (rt) { WaitForSingleObject(rt, 5000); CloseHandle(rt); }
                    CHECK(race_ok);

                    free(comp);
                }
            }
            if (src_pg) VirtualFree(src_pg, 0, MEM_RELEASE);
            if (dst_pg) VirtualFree(dst_pg, 0, MEM_RELEASE);
        }
        if (codec) codec->lpVtbl->Release(codec);
        if (sa) sa->lpVtbl->Release(sa);
        if (q) { q->lpVtbl->Close(q); q->lpVtbl->Release(q); }
    }

    fac->lpVtbl->Release(fac);
}

/* =========================================================================
 * 2. MSXML read_byte_safearray (H46-UNI-05)
 * ========================================================================= */
static const GUID kCLSID_DOMDocument30 =
    { 0xf5078f32, 0xc551, 0x11d3, { 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21 } };

static void test_msxml_safearray(void)
{
    IXMLDOMDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DOMDocument30, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IXMLDOMDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL);
    if (!doc) return;
    IXMLDOMDocument2_put_async(doc, VARIANT_FALSE);

    /* 2a. Valid 1D byte SAFEARRAY via IXMLDOMDocument2::load */
    {
        const char *xml = "<r>ok</r>";
        SAFEARRAYBOUND b = { (ULONG)strlen(xml), 0 };
        SAFEARRAY *sa = SafeArrayCreate(VT_UI1, 1, &b);
        CHECK(sa != NULL);
        if (sa) {
            void *pv = NULL;
            CHECK(SafeArrayAccessData(sa, &pv) == S_OK);
            memcpy(pv, xml, b.cElements);
            CHECK(SafeArrayUnaccessData(sa) == S_OK);
            CHECK(sa->cLocks == 0);

            VARIANT v;
            VariantInit(&v);
            v.vt = VT_ARRAY | VT_UI1;
            v.parray = sa;
            VARIANT_BOOL ok = VARIANT_FALSE;
            CHECK(IXMLDOMDocument2_load(doc, v, &ok) == S_OK && ok == VARIANT_TRUE);
            CHECK(sa->cLocks == 0);

            IXMLDOMElement *root = NULL;
            CHECK(IXMLDOMDocument2_get_documentElement(doc, &root) == S_OK && root != NULL);
            if (root) {
                BSTR txt = NULL;
                CHECK(IXMLDOMElement_get_text(root, &txt) == S_OK && txt && wcscmp(txt, L"ok") == 0);
                SysFreeString(txt);

                /* 2b. Valid 1D byte SAFEARRAY via put_nodeTypedValue (bin.base64) */
                BSTR dt = SysAllocString(L"bin.base64");
                CHECK(IXMLDOMElement_put_dataType(root, dt) == S_OK);
                SysFreeString(dt);

                const uint8_t payload[3] = { 'A', 'B', 'C' }; /* base64 "QUJD" */
                SAFEARRAYBOUND b2 = { 3, 0 };
                SAFEARRAY *sa2 = SafeArrayCreate(VT_UI1, 1, &b2);
                CHECK(sa2 != NULL);
                if (sa2) {
                    void *pv2 = NULL;
                    CHECK(SafeArrayAccessData(sa2, &pv2) == S_OK);
                    memcpy(pv2, payload, 3);
                    CHECK(SafeArrayUnaccessData(sa2) == S_OK);

                    VARIANT v2;
                    VariantInit(&v2);
                    v2.vt = VT_ARRAY | VT_UI1;
                    v2.parray = sa2;
                    CHECK(IXMLDOMElement_put_nodeTypedValue(root, v2) == S_OK);
                    CHECK(sa2->cLocks == 0);

                    BSTR b64 = NULL;
                    CHECK(IXMLDOMElement_get_text(root, &b64) == S_OK && b64 && wcscmp(b64, L"QUJD") == 0);
                    SysFreeString(b64);
                    SafeArrayDestroy(sa2);
                }

                /* 2c. Faulty byte SAFEARRAY (page 1 readable, page 2 PAGE_NOACCESS) -> fails cleanly, unlocks, keeps prior node text */
                uint8_t *two_pg = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(two_pg != NULL);
                if (two_pg) {
                    memset(two_pg, 0x5A, 4096);
                    DWORD oldp = 0;
                    CHECK(VirtualProtect(two_pg + 4096, 4096, PAGE_NOACCESS, &oldp));

                    SAFEARRAY bad_sa;
                    memset(&bad_sa, 0, sizeof(bad_sa));
                    bad_sa.cDims = 1;
                    bad_sa.cbElements = 1;
                    bad_sa.pvData = two_pg;
                    bad_sa.rgsabound[0].cElements = 8192;
                    bad_sa.rgsabound[0].lLbound = 0;

                    VARIANT vbad;
                    VariantInit(&vbad);
                    vbad.vt = VT_ARRAY | VT_UI1;
                    vbad.parray = &bad_sa;
                    CHECK(FAILED(IXMLDOMElement_put_nodeTypedValue(root, vbad)));
                    CHECK(bad_sa.cLocks == 0);

                    /* Prior valid value untouched (no partial bytes committed) */
                    BSTR still = NULL;
                    CHECK(IXMLDOMElement_get_text(root, &still) == S_OK && still && wcscmp(still, L"QUJD") == 0);
                    SysFreeString(still);

                    /* cLocks == 0xffff -> SafeArrayAccessData fails cleanly */
                    bad_sa.cLocks = 0xffff;
                    bad_sa.rgsabound[0].cElements = 16;
                    CHECK(FAILED(IXMLDOMElement_put_nodeTypedValue(root, vbad)));
                    CHECK(bad_sa.cLocks == 0xffff);

                    VirtualFree(two_pg, 0, MEM_RELEASE);
                }

                /* 2d. Empty 0-byte SAFEARRAY succeeds and clears content */
                {
                    SAFEARRAYBOUND b0 = { 0, 0 };
                    SAFEARRAY *sa0 = SafeArrayCreate(VT_UI1, 1, &b0);
                    CHECK(sa0 != NULL);
                    if (sa0) {
                        VARIANT v0;
                        VariantInit(&v0);
                        v0.vt = VT_ARRAY | VT_UI1;
                        v0.parray = sa0;
                        CHECK(IXMLDOMElement_put_nodeTypedValue(root, v0) == S_OK);
                        CHECK(sa0->cLocks == 0);
                        BSTR emp = NULL;
                        CHECK(IXMLDOMElement_get_text(root, &emp) == S_OK && emp && emp[0] == 0);
                        SysFreeString(emp);
                        SafeArrayDestroy(sa0);
                    }
                }

                IXMLDOMElement_Release(root);
            }
            SafeArrayDestroy(sa);
        }
    }

    IXMLDOMDocument2_Release(doc);
}

/* =========================================================================
 * 3. oleaut32_typelib fill_excepinfo SEH unwind (H46-UNI-06)
 * ========================================================================= */
typedef struct MockErrInfo MockErrInfo;
struct MockErrInfoVtbl {
    HRESULT (WINAPI *QueryInterface)(MockErrInfo *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockErrInfo *);
    ULONG   (WINAPI *Release)(MockErrInfo *);
    HRESULT (WINAPI *GetGUID)(MockErrInfo *, GUID *);
    HRESULT (WINAPI *GetSource)(MockErrInfo *, BSTR *);
    HRESULT (WINAPI *GetDescription)(MockErrInfo *, BSTR *);
    HRESULT (WINAPI *GetHelpFile)(MockErrInfo *, BSTR *);
    HRESULT (WINAPI *GetHelpContext)(MockErrInfo *, DWORD *);
};
struct MockErrInfo {
    const struct MockErrInfoVtbl *lpVtbl;
    volatile LONG refs;
    int throw_in_desc;
    int throw_in_release;
    volatile LONG release_calls;
};

static HRESULT WINAPI mei_qi(MockErrInfo *m, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IErrorInfo)) {
        InterlockedIncrement(&m->refs);
        *p = m;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mei_addref(MockErrInfo *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG WINAPI mei_release(MockErrInfo *m)
{
    InterlockedIncrement(&m->release_calls);
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->throw_in_release) RaiseException(EXC_H46_REL, 0, 0, NULL);
    return r;
}
static HRESULT WINAPI mei_guid(MockErrInfo *m, GUID *g) { (void)m; memset(g, 0, sizeof(*g)); return S_OK; }
static HRESULT WINAPI mei_src(MockErrInfo *m, BSTR *b) { (void)m; *b = SysAllocString(L"TestSrc"); return S_OK; }
static HRESULT WINAPI mei_desc(MockErrInfo *m, BSTR *b)
{
    if (m->throw_in_desc) RaiseException(EXC_H46_TEST, 0, 0, NULL);
    *b = SysAllocString(L"TestDesc");
    return S_OK;
}
static HRESULT WINAPI mei_help(MockErrInfo *m, BSTR *b) { (void)m; *b = SysAllocString(L"TestHelp"); return S_OK; }
static HRESULT WINAPI mei_ctx(MockErrInfo *m, DWORD *c) { (void)m; *c = 42; return S_OK; }

static const struct MockErrInfoVtbl g_mei_vtbl = {
    mei_qi, mei_addref, mei_release, mei_guid, mei_src, mei_desc, mei_help, mei_ctx
};

typedef struct MockTarget MockTarget;
struct MockTargetVtbl {
    HRESULT (WINAPI *s0)(MockTarget *);
    HRESULT (WINAPI *s1)(MockTarget *);
    HRESULT (WINAPI *s2)(MockTarget *);
    HRESULT (WINAPI *s3)(MockTarget *);
};
struct MockTarget {
    const struct MockTargetVtbl *lpVtbl;
    MockErrInfo *err;
};

static HRESULT WINAPI mt_fail(MockTarget *t)
{
    if (t->err) SetErrorInfo(0, (IErrorInfo *)t->err);
    return E_FAIL;
}
static const struct MockTargetVtbl g_mt_vtbl = { mt_fail, mt_fail, mt_fail, mt_fail };

static void test_typelib_excepinfo_seh(void)
{
    WCHAR tmpdir[MAX_PATH], tlb_path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 40);
    if (!n) return;
    swprintf(tlb_path, MAX_PATH, L"%ls\\h46_excep_%lu.tlb", tmpdir, (unsigned long)GetCurrentProcessId());

    ICreateTypeLib2 *ctl = NULL;
    SYSKIND sk = (sizeof(void *) == 8) ? SYS_WIN64 : SYS_WIN32;
    HRESULT hr = CreateTypeLib2(sk, tlb_path, &ctl);
    CHECK(hr == S_OK && ctl != NULL);
    if (!ctl) return;

    GUID lib_guid = { 0x46460006, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa } };
    GUID if_guid  = { 0x46460007, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xbb } };
    CHECK(ICreateTypeLib2_SetGuid(ctl, &lib_guid) == S_OK);
    CHECK(ICreateTypeLib2_SetName(ctl, (LPOLESTR)L"H46ExcepLib") == S_OK);

    ICreateTypeInfo *cti = NULL;
    CHECK(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"IH46Fail", TKIND_INTERFACE, &cti) == S_OK && cti != NULL);
    if (cti) {
        CHECK(ICreateTypeInfo_SetGuid(cti, &if_guid) == S_OK);
        FUNCDESC fd;
        memset(&fd, 0, sizeof(fd));
        fd.memid = 1;
        fd.funckind = FUNC_PUREVIRTUAL;
        fd.invkind = INVOKE_FUNC;
        fd.callconv = CC_STDCALL;
        fd.elemdescFunc.tdesc.vt = VT_HRESULT;
        CHECK(ICreateTypeInfo_AddFuncDesc(cti, 0, &fd) == S_OK);
        LPOLESTR names[1] = { (LPOLESTR)L"FailNow" };
        CHECK(ICreateTypeInfo_SetFuncAndParamNames(cti, 0, names, 1) == S_OK);
        CHECK(ICreateTypeInfo_LayOut(cti) == S_OK);
        ICreateTypeInfo_Release(cti);
    }
    CHECK(ICreateTypeLib2_SaveAllChanges(ctl) == S_OK);
    ICreateTypeLib2_Release(ctl);

    ITypeLib *tlb = NULL;
    CHECK(LoadTypeLibEx(tlb_path, REGKIND_NONE, &tlb) == S_OK && tlb != NULL);
    if (tlb) {
        ITypeInfo *ti = NULL;
        CHECK(ITypeLib_GetTypeInfo(tlb, 0, &ti) == S_OK && ti != NULL);
        if (ti) {
            DISPPARAMS dp;
            memset(&dp, 0, sizeof(dp));

            /* 3a. Normal fill_excepinfo path */
            {
                MockErrInfo mei = { &g_mei_vtbl, 1, 0, 0, 0 };
                MockTarget mt = { &g_mt_vtbl, &mei };
                EXCEPINFO ei;
                memset(&ei, 0, sizeof(ei));
                HRESULT ihr = ITypeInfo_Invoke(ti, &mt, 1, DISPATCH_METHOD, &dp, NULL, &ei, NULL);
                CHECK(ihr == DISP_E_EXCEPTION);
                CHECK(ei.scode == E_FAIL);
                CHECK(ei.bstrSource && wcscmp(ei.bstrSource, L"TestSrc") == 0);
                CHECK(ei.bstrDescription && wcscmp(ei.bstrDescription, L"TestDesc") == 0);
                CHECK(ei.bstrHelpFile && wcscmp(ei.bstrHelpFile, L"TestHelp") == 0);
                CHECK(ei.dwHelpContext == 42);
                CHECK(mei.refs == 1 && mei.release_calls == 1);
                SysFreeString(ei.bstrSource);
                SysFreeString(ei.bstrDescription);
                SysFreeString(ei.bstrHelpFile);
            }

            /* 3b. SEH raised inside IErrorInfo::GetDescription after GetSource allocated a BSTR */
            {
                MockErrInfo mei = { &g_mei_vtbl, 1, 1, 0, 0 };
                MockTarget mt = { &g_mt_vtbl, &mei };
                EXCEPINFO ei;
                memset(&ei, 0, sizeof(ei));
                int caught = 0;
                RUN_CATCH(caught, {
                    ITypeInfo_Invoke(ti, &mt, 1, DISPATCH_METHOD, &dp, NULL, &ei, NULL);
                });
                CHECK(caught == 1 && g_seh_code == EXC_H46_TEST);
                /* fill_excep_unwind MUST have released IErrorInfo* exactly once (zero leak!) */
                CHECK(mei.refs == 1 && mei.release_calls == 1);
            }

            /* 3c. Chained SEH: GetDescription throws AND IErrorInfo::Release also throws */
            {
                MockErrInfo mei = { &g_mei_vtbl, 1, 1, 1, 0 };
                MockTarget mt = { &g_mt_vtbl, &mei };
                EXCEPINFO ei;
                memset(&ei, 0, sizeof(ei));
                int caught = 0;
                RUN_CATCH(caught, {
                    ITypeInfo_Invoke(ti, &mt, 1, DISPATCH_METHOD, &dp, NULL, &ei, NULL);
                });
                CHECK(caught == 1);
                /* Even if Release throws, st->e was nulled before Release so it is called ONCE */
                CHECK(mei.refs == 1 && mei.release_calls == 1);
            }

            ITypeInfo_Release(ti);
        }
        ITypeLib_Release(tlb);
    }
    DeleteFileW(tlb_path);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr));
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(veh != NULL);

    test_dstorage();
    test_msxml_safearray();
    test_typelib_excepinfo_seh();

    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_H46_P1_DSTO_TLB_UNI_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H46_P1_DSTO_TLB_UNI_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
