/*
 * Hunt-16 P6 GPU/Media/Satellites Regression Tests:
 *   - H16O-2, H16O-11 (dstorage.cpp): DsQueue SelfPin across AddRef/Release, Close SEH unwind,
 *       ctor device AddRef SEH leak, DsBuf guest-range pointers on i386 non-LAA
 *   - H16O-9 (metafile.cpp): EnumMetaFile/EnumEnhMetaFile tt_code_callable NX check,
 *       guest-range callback pointers on i386 non-LAA, Win11 GdiIsPlayMetafileDC parity preserved
 *   - H16P-13 (atom.cpp): GlobalAddAtomW/GlobalFindAtomW/RegisterClipboardFormatWrapW bad-pointer probes
 *   - H16P-6, H16P-22 (p3_nobuiltin_c.cpp): JsCollectGarbage runtime pin vs JsDisposeRuntime,
 *       JsObjectToInspectable & JsCallFunction post-AppCall tt_poke + guest-range native_fn args
 *   - H16P-7, SIB-H16CB-8 (mf_video_classes.cpp): H264EncoderMFT SelfPin (SetInputType/ProcessInput/ProcessOutput),
 *       ProcessOutput & ReadWriteClassFactory::CreateInstanceFromObject post-AppCall tt_poke / riid snapshot
 *   - H16P-8, H16P-22, SIB-H16CB-8, SIB-H16CB-27, SIB-H16IO-25 (mf_dxva_ifaces.cpp):
 *       EndRegisterPlatformWorkQueueWithMMCSS, ClockConsumer Set/GetPresentationClock,
 *       MediaKeys::CreateSession post-AppCall tt_poke + guest-range kReq
 *   - SIB-H16CB-7, SIB-H16CB-26, SIB-H16IO-25 (mfsinks.cpp):
 *       Sink::SetPresentationClock SelfPin, TypeHandler::GetCurrentMediaType post-AppCall tt_poke,
 *       MFCreateMPEG4MediaSink & ArchiveMediaSink::AddStreamSink post-AppCall tt_poke
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mftransform.h>
#include <mferror.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stdout); } \
} while (0)

/* ---- Watchdog ---- */
static volatile LONG g_wd_done = 0;
static const char * volatile g_wd_stage = "init";
static HANDLE g_wd_ev = NULL;

static DWORD WINAPI watchdog_thread(void *arg)
{
    DWORD ms = (DWORD)(uintptr_t)arg;
    if (WaitForSingleObject(g_wd_ev, ms) == WAIT_TIMEOUT && !InterlockedCompareExchange(&g_wd_done, 0, 0)) {
        printf("FAIL: watchdog expired (%lu ms) at stage '%s'\n", (unsigned long)ms, g_wd_stage);
        fflush(stdout);
        TerminateProcess(GetCurrentProcess(), 2);
    }
    return 0;
}

/* ---- Thread-local VEH + setjmp helper ---- */
#define TEST_SEH_CODE 0xE0160F01u
static DWORD g_seh_tls = TLS_OUT_OF_INDEXES;

typedef struct {
    jmp_buf jb;
    volatile LONG armed;
    volatile int catch_av;
    volatile DWORD caught;
} SehCtx;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (g_seh_tls == TLS_OUT_OF_INDEXES) return EXCEPTION_CONTINUE_SEARCH;
    SehCtx *ctx = (SehCtx *)TlsGetValue(g_seh_tls);
    if (!ctx || !InterlockedCompareExchange(&ctx->armed, 0, 0) || !ep || !ep->ExceptionRecord)
        return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == TEST_SEH_CODE || (ctx->catch_av && code == EXCEPTION_ACCESS_VIOLATION)) {
        ctx->caught = code;
        InterlockedExchange(&ctx->armed, 0);
        longjmp(ctx->jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *alloc_guard_page(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}

static void lock_page_noaccess(void *p)
{
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_NOACCESS, &old);
}

static void unlock_page_rw(void *p)
{
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_READWRITE, &old);
}

/* ================================================================== 1. Metafile (H16O-9) */

static int g_mf_cb_calls = 0;
static int g_mf_ptr_bad = 0;

static int CALLBACK wmf_check_cb(HDC hdc, HANDLETABLE *ht, METARECORD *rec, int nobj, LPARAM lp)
{
    (void)hdc; (void)nobj; (void)lp;
    g_mf_cb_calls++;
#if !defined(_WIN64)
    if ((uintptr_t)ht >= 0x80000000u || (uintptr_t)rec >= 0x80000000u) g_mf_ptr_bad++;
#else
    if (!ht || !rec) g_mf_ptr_bad++;
#endif
    return 1;
}

static int CALLBACK emf_check_cb(HDC hdc, HANDLETABLE *ht, const ENHMETARECORD *rec, int nobj, LPARAM lp)
{
    (void)hdc; (void)nobj; (void)lp;
    g_mf_cb_calls++;
#if !defined(_WIN64)
    if ((uintptr_t)ht >= 0x80000000u || (uintptr_t)rec >= 0x80000000u) g_mf_ptr_bad++;
#else
    if (!ht || !rec) g_mf_ptr_bad++;
#endif
    return 1;
}

static void test_metafile_h16o9(void)
{
    g_wd_stage = "metafile_h16o9";
    HDC rec = CreateMetaFileW(NULL);
    CHECK(rec != NULL, "CreateMetaFileW");
    Rectangle(rec, 0, 0, 10, 10);
    HMETAFILE wmf = CloseMetaFile(rec);
    CHECK(wmf != NULL, "CloseMetaFile");

    HDC erec = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHECK(erec != NULL, "CreateEnhMetaFileW");
    Rectangle(erec, 0, 0, 10, 10);
    HENHMETAFILE emf = CloseEnhMetaFile(erec);
    CHECK(emf != NULL, "CloseEnhMetaFile");

    /* Non-executable callback must be refused cleanly via tt_code_callable without faulting */
    void *nx = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx != NULL, "VirtualAlloc nx");
    if (nx) {
        ((BYTE *)nx)[0] = 0xC3; /* ret */
        SehCtx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.catch_av = 1;
        TlsSetValue(g_seh_tls, &ctx);

        BOOL ok = TRUE;
        SetLastError(0);
        InterlockedExchange(&ctx.armed, 1);
        if (setjmp(ctx.jb) == 0) {
            ok = EnumMetaFile(NULL, wmf, (MFENUMPROC)nx, 0);
            InterlockedExchange(&ctx.armed, 0);
        }
        CHECK(ctx.caught == 0 && !ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "EnumMetaFile NX cb: caught=0x%lx ok=%d err=%lu", (unsigned long)ctx.caught, (int)ok, (unsigned long)GetLastError());

        ctx.caught = 0;
        ok = TRUE;
        SetLastError(0);
        InterlockedExchange(&ctx.armed, 1);
        if (setjmp(ctx.jb) == 0) {
            ok = EnumEnhMetaFile(NULL, emf, (ENHMFENUMPROC)nx, NULL, NULL);
            InterlockedExchange(&ctx.armed, 0);
        }
        CHECK(ctx.caught == 0 && !ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "EnumEnhMetaFile NX cb: caught=0x%lx ok=%d err=%lu", (unsigned long)ctx.caught, (int)ok, (unsigned long)GetLastError());

        TlsSetValue(g_seh_tls, NULL);
        VirtualFree(nx, 0, MEM_RELEASE);
    }

    /* Guest-range pointers passed to callbacks + Win11 GdiIsPlayMetafileDC parity */
    HDC dc1 = CreateCompatibleDC(NULL);
    HDC dc2 = CreateCompatibleDC(NULL);
    BOOL (WINAPI *pPlay)(HDC) = (BOOL (WINAPI *)(HDC))GetProcAddress(GetModuleHandleA("gdi32.dll"), "GdiIsPlayMetafileDC");
    g_mf_cb_calls = 0;
    g_mf_ptr_bad = 0;
    CHECK(EnumMetaFile(dc1, wmf, wmf_check_cb, 0) && g_mf_cb_calls > 0 && g_mf_ptr_bad == 0,
          "EnumMetaFile ptrs: calls=%d bad=%d", g_mf_cb_calls, g_mf_ptr_bad);
    CHECK(pPlay && pPlay(dc1) == TRUE, "Win11 WMF GdiIsPlayMetafileDC stays TRUE");

    RECT rc = { 0, 0, 16, 16 };
    g_mf_cb_calls = 0;
    g_mf_ptr_bad = 0;
    CHECK(EnumEnhMetaFile(dc2, emf, emf_check_cb, NULL, &rc) && g_mf_cb_calls > 0 && g_mf_ptr_bad == 0,
          "EnumEnhMetaFile ptrs: calls=%d bad=%d", g_mf_cb_calls, g_mf_ptr_bad);
    CHECK(pPlay && pPlay(dc2) == FALSE, "Win11 EMF GdiIsPlayMetafileDC returns FALSE");

    DeleteDC(dc1);
    DeleteDC(dc2);
    DeleteMetaFile(wmf);
    DeleteEnhMetaFile(emf);
}

/* ================================================================== 2. Chakra/JSRT (H16P-6, H16P-22) */

typedef void *JsRuntimeHandle;
typedef void *JsContextRef;
typedef void *JsValueRef;
typedef void *JsRef;
typedef UINT JsErrorCode;
typedef void (CALLBACK *JsBeforeCollectCallback)(void *callbackState);
typedef void (CALLBACK *JsObjectBeforeCollectCallback)(JsRef ref, void *callbackState);
typedef JsValueRef (CALLBACK *JsNativeFunction)(JsValueRef callee, BOOL isConstructCall,
                                                JsValueRef *arguments, unsigned short argumentCount,
                                                void *callbackState);

#define JS_NO_ERROR         0u
#define JS_ERR_NULL_ARG     0x10002u
#define JS_ERR_RUNTIME_USE  0x10007u

typedef JsErrorCode (WINAPI *pfn_JsCreateRuntime)(DWORD, void *, JsRuntimeHandle *);
typedef JsErrorCode (WINAPI *pfn_JsDisposeRuntime)(JsRuntimeHandle);
typedef JsErrorCode (WINAPI *pfn_JsCreateContext)(JsRuntimeHandle, JsContextRef *);
typedef JsErrorCode (WINAPI *pfn_JsSetCurrentContext)(JsContextRef);
typedef JsErrorCode (WINAPI *pfn_JsCollectGarbage)(JsRuntimeHandle);
typedef JsErrorCode (WINAPI *pfn_JsSetRuntimeBeforeCollectCallback)(JsRuntimeHandle, void *, JsBeforeCollectCallback);
typedef JsErrorCode (WINAPI *pfn_JsSetObjectBeforeCollectCallback)(JsRef, void *, JsObjectBeforeCollectCallback);
typedef JsErrorCode (WINAPI *pfn_JsCreateObject)(JsValueRef *);
typedef JsErrorCode (WINAPI *pfn_JsInspectableToObject)(IUnknown *, JsValueRef *);
typedef JsErrorCode (WINAPI *pfn_JsObjectToInspectable)(JsValueRef, IUnknown **);
typedef JsErrorCode (WINAPI *pfn_JsCreateFunction)(JsNativeFunction, void *, JsValueRef *);
typedef JsErrorCode (WINAPI *pfn_JsCallFunction)(JsValueRef, JsValueRef *, unsigned short, JsValueRef *);

static pfn_JsDisposeRuntime g_js_dispose = NULL;
static JsRuntimeHandle g_js_rt_for_bc = NULL;
static JsErrorCode g_js_dispose_in_bc = 0xFFFFFFFFu;
static int g_js_obj_bc_calls = 0;

static void CALLBACK js_rt_bc_cb(void *state)
{
    (void)state;
    if (g_js_dispose && g_js_rt_for_bc)
        g_js_dispose_in_bc = g_js_dispose(g_js_rt_for_bc);
}

static void CALLBACK js_obj_bc_cb(JsRef ref, void *state)
{
    (void)ref; (void)state;
    g_js_obj_bc_calls++;
}

typedef struct {
    IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    void *page_to_lock;
    int lock_on_addref;
} LockPageUnk;

static HRESULT STDMETHODCALLTYPE lpunk_qi(IUnknown *self, REFIID riid, void **ppv)
{
    (void)riid;
    if (!ppv) return E_POINTER;
    *ppv = self;
    self->lpVtbl->AddRef(self);
    return S_OK;
}
static ULONG STDMETHODCALLTYPE lpunk_addref(IUnknown *self)
{
    LockPageUnk *o = (LockPageUnk *)self;
    if (o->lock_on_addref && o->page_to_lock) {
        o->lock_on_addref = 0;
        lock_page_noaccess(o->page_to_lock);
    }
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG STDMETHODCALLTYPE lpunk_release(IUnknown *self)
{
    LockPageUnk *o = (LockPageUnk *)self;
    return (ULONG)InterlockedDecrement(&o->refs);
}
static IUnknownVtbl g_lpunk_vtbl = { lpunk_qi, lpunk_addref, lpunk_release };

static int g_js_native_ptr_bad = 0;
static JsValueRef CALLBACK js_native_lock_cb(JsValueRef callee, BOOL isConstruct,
                                             JsValueRef *arguments, unsigned short argumentCount,
                                             void *state)
{
    (void)isConstruct;
#if !defined(_WIN64)
    if (argumentCount > 0 && (uintptr_t)arguments >= 0x80000000u) g_js_native_ptr_bad++;
#else
    if (argumentCount > 0 && !arguments) g_js_native_ptr_bad++;
#endif
    if (state) lock_page_noaccess(state);
    return callee;
}

static void test_chakra_h16p6(void)
{
    g_wd_stage = "chakra_h16p6";
    HMODULE mod = LoadLibraryA("chakra.dll");
    CHECK(mod != NULL, "LoadLibrary chakra.dll");
    if (!mod) return;

    pfn_JsCreateRuntime pCreateRt = (pfn_JsCreateRuntime)GetProcAddress(mod, "JsCreateRuntime");
    pfn_JsDisposeRuntime pDisposeRt = (pfn_JsDisposeRuntime)GetProcAddress(mod, "JsDisposeRuntime");
    pfn_JsCreateContext pCreateCtx = (pfn_JsCreateContext)GetProcAddress(mod, "JsCreateContext");
    pfn_JsSetCurrentContext pSetCtx = (pfn_JsSetCurrentContext)GetProcAddress(mod, "JsSetCurrentContext");
    pfn_JsCollectGarbage pGC = (pfn_JsCollectGarbage)GetProcAddress(mod, "JsCollectGarbage");
    pfn_JsSetRuntimeBeforeCollectCallback pSetRtBc = (pfn_JsSetRuntimeBeforeCollectCallback)GetProcAddress(mod, "JsSetRuntimeBeforeCollectCallback");
    pfn_JsSetObjectBeforeCollectCallback pSetObjBc = (pfn_JsSetObjectBeforeCollectCallback)GetProcAddress(mod, "JsSetObjectBeforeCollectCallback");
    pfn_JsCreateObject pCreateObj = (pfn_JsCreateObject)GetProcAddress(mod, "JsCreateObject");
    pfn_JsInspectableToObject pInspToObj = (pfn_JsInspectableToObject)GetProcAddress(mod, "JsInspectableToObject");
    pfn_JsObjectToInspectable pObjToInsp = (pfn_JsObjectToInspectable)GetProcAddress(mod, "JsObjectToInspectable");
    pfn_JsCreateFunction pCreateFn = (pfn_JsCreateFunction)GetProcAddress(mod, "JsCreateFunction");
    pfn_JsCallFunction pCallFn = (pfn_JsCallFunction)GetProcAddress(mod, "JsCallFunction");
    CHECK(pCreateRt && pDisposeRt && pCreateCtx && pSetCtx && pGC && pSetRtBc && pSetObjBc &&
          pCreateObj && pInspToObj && pObjToInsp && pCreateFn && pCallFn, "chakra exports");

    /* 1. JsCollectGarbage pins rt so JsDisposeRuntime inside before_collect returns JsErrorRuntimeInUse */
    JsRuntimeHandle rt = NULL;
    JsContextRef ctx = NULL;
    JsValueRef obj = NULL;
    CHECK(pCreateRt(0, NULL, &rt) == JS_NO_ERROR && rt, "JsCreateRuntime");
    CHECK(pCreateCtx(rt, &ctx) == JS_NO_ERROR && ctx, "JsCreateContext");
    CHECK(pSetCtx(ctx) == JS_NO_ERROR, "JsSetCurrentContext");
    CHECK(pCreateObj(&obj) == JS_NO_ERROR && obj, "JsCreateObject");
    CHECK(pSetObjBc(obj, NULL, js_obj_bc_cb) == JS_NO_ERROR, "JsSetObjectBeforeCollectCallback");
    CHECK(pSetRtBc(rt, NULL, js_rt_bc_cb) == JS_NO_ERROR, "JsSetRuntimeBeforeCollectCallback");

    g_js_dispose = pDisposeRt;
    g_js_rt_for_bc = rt;
    g_js_dispose_in_bc = 0xFFFFFFFFu;
    g_js_obj_bc_calls = 0;

    /* Clear active context so only JsCollectGarbage's pin keeps rt alive against JsDisposeRuntime */
    CHECK(pSetCtx(NULL) == JS_NO_ERROR, "JsSetCurrentContext(NULL)");
    CHECK(pGC(rt) == JS_NO_ERROR, "JsCollectGarbage");
    CHECK(g_js_dispose_in_bc == JS_ERR_RUNTIME_USE,
          "JsDisposeRuntime inside JsCollectGarbage bc: got=0x%x want=0x%x",
          g_js_dispose_in_bc, JS_ERR_RUNTIME_USE);
    CHECK(g_js_obj_bc_calls == 1, "obj_bc called once on live object (got %d)", g_js_obj_bc_calls);

    /* 2. JsObjectToInspectable post-AppCall *inspectable fault rolls back AddRef */
    CHECK(pSetCtx(ctx) == JS_NO_ERROR, "re-set ctx");
    void *pg = alloc_guard_page();
    CHECK(pg != NULL, "alloc_guard_page chakra");
    if (pg) {
        LockPageUnk unk = { &g_lpunk_vtbl, 1, pg, 0 };
        JsValueRef jv = NULL;
        CHECK(pInspToObj((IUnknown *)&unk, &jv) == JS_NO_ERROR && jv, "JsInspectableToObject");
        LONG refs_before = unk.refs;
        unk.lock_on_addref = 1;
        JsErrorCode rc = pObjToInsp(jv, (IUnknown **)pg);
        CHECK(rc == JS_ERR_NULL_ARG, "JsObjectToInspectable locked out-page rc=0x%x", rc);
        CHECK(unk.refs == refs_before, "JsObjectToInspectable AddRef rollback: refs=%ld want=%ld",
              (long)unk.refs, (long)refs_before);

        /* 3. JsCallFunction post-AppCall *result fault + i386 guest-range arguments */
        unlock_page_rw(pg);
        JsValueRef fn = NULL;
        g_js_native_ptr_bad = 0;
        CHECK(pCreateFn(js_native_lock_cb, pg, &fn) == JS_NO_ERROR && fn, "JsCreateFunction");
        JsValueRef argv[1] = { obj };
        rc = pCallFn(fn, argv, 1, (JsValueRef *)pg);
        CHECK(rc == JS_ERR_NULL_ARG, "JsCallFunction locked result rc=0x%x", rc);
        CHECK(g_js_native_ptr_bad == 0, "JsCallFunction guest-range arguments bad=%d", g_js_native_ptr_bad);

        unlock_page_rw(pg);
        VirtualFree(pg, 0, MEM_RELEASE);
    }

    CHECK(pSetCtx(NULL) == JS_NO_ERROR, "clear ctx");
    /* If golden already disposed rt inside bc, don't double-dispose */
    if (g_js_dispose_in_bc == JS_ERR_RUNTIME_USE) {
        CHECK(pDisposeRt(rt) == JS_NO_ERROR, "JsDisposeRuntime after GC");
    }
}

/* ================================================================== 3. DirectStorage (H16O-2, H16O-11) */

static const GUID T_IID_IDStorageFactory = { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1,0x0a,0xf6,0x4f,0x4e,0xd9,0x27,0xc1 } };
static const GUID T_IID_IDStorageQueue   = { 0xcfdbd83f, 0x9e06, 0x4fda, { 0x8e,0xa5,0x69,0x04,0x21,0x37,0xf4,0x9b } };
static const GUID T_IID_IDStorageStatus  = { 0x82397587, 0x7cd5, 0x453b, { 0xa0,0x2e,0x31,0x37,0x9b,0xd6,0x46,0x56 } };
static const GUID T_IID_IDStorageCustomQ = { 0x97179b2f, 0x2c21, 0x49ca, { 0x82,0x91,0x4e,0x1b,0xf4,0xa1,0x60,0xdf } };

typedef struct {
    UINT64 SourceType;
    UINT16 Capacity;
    INT8   Priority;
    const char *Name;
    IUnknown *Device;
} T_DS_QUEUE_DESC;

typedef struct {
    UINT8  CompressionFormat;
    UINT8  GaclTransformType;
    UINT8  Reserved1[6];
    UINT64 Types;
} T_DS_REQ_OPT;

typedef struct {
    const void *Source;
    UINT32 Size;
} T_DS_SRC_MEM;

typedef struct {
    IUnknown *Source;
    UINT64 Offset;
    UINT32 Size;
} T_DS_SRC_FILE;

typedef union {
    T_DS_SRC_MEM Memory;
    T_DS_SRC_FILE File;
} T_DS_SRC;

typedef struct {
    void *Buffer;
    UINT32 Size;
} T_DS_DST_MEM;

typedef struct {
    IUnknown *Resource;
    UINT64 Offset;
    UINT32 Size;
} T_DS_DST_BUF;

typedef union {
    T_DS_DST_MEM Memory;
    T_DS_DST_BUF Buffer;
    BYTE pad[40];
} T_DS_DST;

typedef struct {
    T_DS_REQ_OPT Options;
    T_DS_SRC Source;
    T_DS_DST Destination;
    UINT32 UncompressedSize;
    UINT64 CancellationTag;
    const char *Name;
} T_DS_REQUEST;

typedef struct {
    UINT64 Id;
    UINT8  CompressionFormat;
    UINT8  Reserved[3];
    UINT32 Flags;
    UINT64 SrcSize;
    const void *SrcBuffer;
    UINT64 DstSize;
    void *DstBuffer;
} T_DS_CUSTOM_REQ;

typedef struct {
    UINT64 Id;
    HRESULT Result;
} T_DS_CUSTOM_RES;

typedef struct T_IDStorageFactory T_IDStorageFactory;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_IDStorageFactory *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(T_IDStorageFactory *);
    ULONG   (STDMETHODCALLTYPE *Release)(T_IDStorageFactory *);
    HRESULT (STDMETHODCALLTYPE *CreateQueue)(T_IDStorageFactory *, const T_DS_QUEUE_DESC *, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *OpenFile)(T_IDStorageFactory *, const WCHAR *, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *CreateStatusArray)(T_IDStorageFactory *, UINT32, const char *, REFIID, void **);
} T_IDStorageFactoryVtbl;
struct T_IDStorageFactory { T_IDStorageFactoryVtbl *lpVtbl; };

typedef struct T_IDStorageQueue T_IDStorageQueue;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_IDStorageQueue *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(T_IDStorageQueue *);
    ULONG   (STDMETHODCALLTYPE *Release)(T_IDStorageQueue *);
    void    (STDMETHODCALLTYPE *EnqueueRequest)(T_IDStorageQueue *, const T_DS_REQUEST *);
    void    (STDMETHODCALLTYPE *EnqueueStatus)(T_IDStorageQueue *, IUnknown *, UINT32);
    void    (STDMETHODCALLTYPE *EnqueueSignal)(T_IDStorageQueue *, IUnknown *, UINT64);
    void    (STDMETHODCALLTYPE *Submit)(T_IDStorageQueue *);
    void    (STDMETHODCALLTYPE *CancelRequestsWithTag)(T_IDStorageQueue *, UINT64, UINT64);
    void    (STDMETHODCALLTYPE *Close)(T_IDStorageQueue *);
} T_IDStorageQueueVtbl;
struct T_IDStorageQueue { T_IDStorageQueueVtbl *lpVtbl; };

typedef struct T_IDStorageCustomQ T_IDStorageCustomQ;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_IDStorageCustomQ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(T_IDStorageCustomQ *);
    ULONG   (STDMETHODCALLTYPE *Release)(T_IDStorageCustomQ *);
    HANDLE  (STDMETHODCALLTYPE *GetEvent)(T_IDStorageCustomQ *);
    HRESULT (STDMETHODCALLTYPE *GetRequests)(T_IDStorageCustomQ *, UINT32, T_DS_CUSTOM_REQ *, UINT32 *);
    HRESULT (STDMETHODCALLTYPE *SetRequestResults)(T_IDStorageCustomQ *, UINT32, const T_DS_CUSTOM_RES *);
} T_IDStorageCustomQVtbl;
struct T_IDStorageCustomQ { T_IDStorageCustomQVtbl *lpVtbl; };

typedef struct {
    void *slots[16];
} MockD3DVtbl;

typedef struct {
    MockD3DVtbl *lpVtbl;
    volatile LONG refs;
    int throw_on_addref;
    int throw_on_release;
    IUnknown *release_target_on_addref;
    IUnknown *release_target_on_release;
} MockD3DObj;

static HRESULT STDMETHODCALLTYPE md3d_qi(void *self, REFIID riid, void **ppv)
{
    (void)self; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE md3d_addref(void *self)
{
    MockD3DObj *o = (MockD3DObj *)self;
    if (o->throw_on_addref) {
        o->throw_on_addref = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    if (o->release_target_on_addref) {
        IUnknown *t = o->release_target_on_addref;
        o->release_target_on_addref = NULL;
        t->lpVtbl->Release(t);
    }
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG STDMETHODCALLTYPE md3d_release(void *self)
{
    MockD3DObj *o = (MockD3DObj *)self;
    ULONG r = (ULONG)InterlockedDecrement(&o->refs);
    if (o->release_target_on_release) {
        IUnknown *t = o->release_target_on_release;
        o->release_target_on_release = NULL;
        t->lpVtbl->Release(t);
    }
    if (o->throw_on_release) {
        o->throw_on_release = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return r;
}
static HRESULT STDMETHODCALLTYPE md3d_dummy(void *self) { (void)self; return S_OK; }

static MockD3DVtbl g_md3d_vtbl = {
    { (void *)md3d_qi, (void *)md3d_addref, (void *)md3d_release,
      (void *)md3d_dummy, (void *)md3d_dummy, (void *)md3d_dummy, (void *)md3d_dummy,
      (void *)md3d_dummy, (void *)md3d_dummy, (void *)md3d_dummy, (void *)md3d_dummy,
      (void *)md3d_dummy, (void *)md3d_dummy, (void *)md3d_dummy, (void *)md3d_dummy, (void *)md3d_dummy }
};

static void test_dstorage_h16o2_o11(void)
{
    g_wd_stage = "dstorage_h16o2_o11";
    HMODULE mod = LoadLibraryA("dstorage.dll");
    CHECK(mod != NULL, "LoadLibrary dstorage.dll");
    if (!mod) return;

    typedef HRESULT (WINAPI *pfn_DStorageGetFactory)(REFIID, void **);
    pfn_DStorageGetFactory pGetFac = (pfn_DStorageGetFactory)GetProcAddress(mod, "DStorageGetFactory");
    CHECK(pGetFac != NULL, "DStorageGetFactory export");
    if (!pGetFac) return;

    T_IDStorageFactory *fac = NULL;
    CHECK(pGetFac(&T_IID_IDStorageFactory, (void **)&fac) == S_OK && fac, "DStorageGetFactory");
    if (!fac) return;

    /* 1. CreateQueue ctor SEH unwind inside Device->AddRef must not leak factory ref */
    {
        ULONG base_refs = fac->lpVtbl->AddRef(fac);
        fac->lpVtbl->Release(fac);
        base_refs--;

        MockD3DObj dev;
        memset(&dev, 0, sizeof(dev));
        dev.lpVtbl = &g_md3d_vtbl;
        dev.refs = 1;
        dev.throw_on_addref = 1;

        T_DS_QUEUE_DESC desc;
        memset(&desc, 0, sizeof(desc));
        desc.SourceType = 1; /* MEMORY */
        desc.Capacity = 0x80;
        desc.Priority = 0;
        desc.Device = (IUnknown *)&dev;

        SehCtx ctx;
        memset(&ctx, 0, sizeof(ctx));
        TlsSetValue(g_seh_tls, &ctx);
        T_IDStorageQueue *q = NULL;
        InterlockedExchange(&ctx.armed, 1);
        if (setjmp(ctx.jb) == 0) {
            fac->lpVtbl->CreateQueue(fac, &desc, &T_IID_IDStorageQueue, (void **)&q);
            InterlockedExchange(&ctx.armed, 0);
        }
        TlsSetValue(g_seh_tls, NULL);
        CHECK(ctx.caught == TEST_SEH_CODE && q == NULL, "CreateQueue Device->AddRef SEH caught");

        ULONG after_refs = fac->lpVtbl->AddRef(fac);
        fac->lpVtbl->Release(fac);
        after_refs--;
        CHECK(after_refs == base_refs, "CreateQueue SEH factory refcount: after=%lu base=%lu",
              (unsigned long)after_refs, (unsigned long)base_refs);
    }

    /* 2. H16O-11: Custom decompression queue SrcBuffer is guest-addressable (< 2 GiB on i386 non-LAA) */
    {
        T_IDStorageCustomQ *cq = NULL;
        CHECK(fac->lpVtbl->QueryInterface(fac, &T_IID_IDStorageCustomQ, (void **)&cq) == S_OK && cq, "QI CustomDecompQ");
        T_DS_QUEUE_DESC desc;
        memset(&desc, 0, sizeof(desc));
        desc.SourceType = 1; /* MEMORY */
        desc.Capacity = 0x80;
        T_IDStorageQueue *q = NULL;
        CHECK(fac->lpVtbl->CreateQueue(fac, &desc, &T_IID_IDStorageQueue, (void **)&q) == S_OK && q, "CreateQueue mem");
        if (cq && q) {
            static BYTE src_data[16] = "H16O11_SRC_DATA";
            BYTE dst_data[16];
            memset(dst_data, 0, sizeof(dst_data));

            T_DS_REQUEST req;
            memset(&req, 0, sizeof(req));
            req.Options.CompressionFormat = 0x80; /* CUSTOM_0 */
            req.Options.Types = 1u | (0u << 1);   /* MEMORY -> MEMORY */
            req.Source.Memory.Source = src_data;
            req.Source.Memory.Size = 16;
            req.Destination.Memory.Buffer = dst_data;
            req.Destination.Memory.Size = 16;
            req.UncompressedSize = 16;

            HANDLE ev = cq->lpVtbl->GetEvent(cq);
            q->lpVtbl->EnqueueRequest(q, &req);
            q->lpVtbl->Submit(q);
            CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "CustomDecompQ event");
            T_DS_CUSTOM_REQ creq;
            UINT32 got = 0;
            memset(&creq, 0, sizeof(creq));
            CHECK(cq->lpVtbl->GetRequests(cq, 1, &creq, &got) == S_OK && got == 1, "GetRequests got=%u", got);
            if (got == 1) {
#if !defined(_WIN64)
                CHECK((uintptr_t)creq.SrcBuffer < 0x80000000u && (uintptr_t)creq.DstBuffer < 0x80000000u,
                      "i386 CustomDecompQ buffers < 2GiB: src=%p dst=%p", creq.SrcBuffer, creq.DstBuffer);
#else
                CHECK(creq.SrcBuffer != NULL && creq.DstBuffer != NULL, "x64 CustomDecompQ buffers non-null");
#endif
                memcpy(creq.DstBuffer, creq.SrcBuffer, 16);
                T_DS_CUSTOM_RES cres = { creq.Id, S_OK };
                CHECK(cq->lpVtbl->SetRequestResults(cq, 1, &cres) == S_OK, "SetRequestResults");
            }
            CloseHandle(ev);
            q->lpVtbl->Close(q);
            q->lpVtbl->Release(q);
            CHECK(memcmp(dst_data, src_data, 16) == 0, "CustomDecompQ payload round-trip");
            cq->lpVtbl->Release(cq);
        }
    }

    /* 3. H16O-2: Close() SEH unwind inside first leftover fence Release still releases second fence */
    {
        T_DS_QUEUE_DESC desc;
        memset(&desc, 0, sizeof(desc));
        desc.SourceType = 1;
        desc.Capacity = 0x80;
        T_IDStorageQueue *q = NULL;
        CHECK(fac->lpVtbl->CreateQueue(fac, &desc, &T_IID_IDStorageQueue, (void **)&q) == S_OK && q, "CreateQueue close-seh");
        if (q) {
            MockD3DObj f1, f2;
            memset(&f1, 0, sizeof(f1)); f1.lpVtbl = &g_md3d_vtbl; f1.refs = 1; f1.throw_on_release = 1;
            memset(&f2, 0, sizeof(f2)); f2.lpVtbl = &g_md3d_vtbl; f2.refs = 1;
            q->lpVtbl->EnqueueSignal(q, (IUnknown *)&f1, 1);
            q->lpVtbl->EnqueueSignal(q, (IUnknown *)&f2, 2);
            CHECK(f1.refs == 2 && f2.refs == 2, "staged fences AddRef'd");

            SehCtx ctx;
            memset(&ctx, 0, sizeof(ctx));
            TlsSetValue(g_seh_tls, &ctx);
            InterlockedExchange(&ctx.armed, 1);
            if (setjmp(ctx.jb) == 0) {
                q->lpVtbl->Close(q);
                InterlockedExchange(&ctx.armed, 0);
            }
            TlsSetValue(g_seh_tls, NULL);
            CHECK(ctx.caught == TEST_SEH_CODE, "Close() fence1 SEH caught");
            CHECK(f1.refs == 1 && f2.refs == 1, "Close() SEH released both fences: f1=%ld f2=%ld",
                  (long)f1.refs, (long)f2.refs);
            q->lpVtbl->Release(q);
        }
    }

    /* 4. H16O-2: EnqueueSignal & EnqueueRequest & Close SelfPin across re-entrant queue->Release() */
    {
        T_DS_QUEUE_DESC desc;
        memset(&desc, 0, sizeof(desc));
        desc.SourceType = 1;
        desc.Capacity = 0x80;

        T_IDStorageQueue *q1 = NULL;
        CHECK(fac->lpVtbl->CreateQueue(fac, &desc, &T_IID_IDStorageQueue, (void **)&q1) == S_OK && q1, "CreateQueue sig-uaf");
        if (q1) {
            MockD3DObj fence;
            memset(&fence, 0, sizeof(fence));
            fence.lpVtbl = &g_md3d_vtbl;
            fence.refs = 1;
            fence.release_target_on_addref = (IUnknown *)q1;
            q1->lpVtbl->EnqueueSignal(q1, (IUnknown *)&fence, 7);
            CHECK(fence.refs == 1, "EnqueueSignal SelfPin: fence released after queue teardown (refs=%ld)", (long)fence.refs);
        }

        T_IDStorageQueue *q2 = NULL;
        CHECK(fac->lpVtbl->CreateQueue(fac, &desc, &T_IID_IDStorageQueue, (void **)&q2) == S_OK && q2, "CreateQueue req-uaf");
        if (q2) {
            MockD3DObj res;
            memset(&res, 0, sizeof(res));
            res.lpVtbl = &g_md3d_vtbl;
            res.refs = 1;
            res.release_target_on_addref = (IUnknown *)q2;
            T_DS_REQUEST req;
            memset(&req, 0, sizeof(req));
            req.Options.Types = 1u | (1u << 1); /* MEMORY -> BUFFER */
            req.Destination.Buffer.Resource = (IUnknown *)&res;
            req.Destination.Buffer.Size = 16;
            req.UncompressedSize = 16;
            q2->lpVtbl->EnqueueRequest(q2, &req);
            CHECK(res.refs == 1, "EnqueueRequest SelfPin: res released after queue teardown (refs=%ld)", (long)res.refs);
        }

        T_IDStorageQueue *q3 = NULL;
        CHECK(fac->lpVtbl->CreateQueue(fac, &desc, &T_IID_IDStorageQueue, (void **)&q3) == S_OK && q3, "CreateQueue close-uaf");
        if (q3) {
            MockD3DObj fence;
            memset(&fence, 0, sizeof(fence));
            fence.lpVtbl = &g_md3d_vtbl;
            fence.refs = 1;
            q3->lpVtbl->EnqueueSignal(q3, (IUnknown *)&fence, 9);
            fence.release_target_on_release = (IUnknown *)q3;
            q3->lpVtbl->Close(q3);
            CHECK(fence.refs == 1, "Close SelfPin: completed without UAF (refs=%ld)", (long)fence.refs);
        }
    }

    /* 5. R1 #1: DsQueue::Release() SEH unwind inside fence Release still calls drop_alive_ref() */
    {
        ULONG base_refs = fac->lpVtbl->AddRef(fac);
        fac->lpVtbl->Release(fac);
        base_refs--;

        T_DS_QUEUE_DESC desc;
        memset(&desc, 0, sizeof(desc));
        desc.SourceType = 1;
        desc.Capacity = 0x80;
        T_IDStorageQueue *q = NULL;
        CHECK(fac->lpVtbl->CreateQueue(fac, &desc, &T_IID_IDStorageQueue, (void **)&q) == S_OK && q, "CreateQueue rel-seh");
        if (q) {
            MockD3DObj f1, f2;
            memset(&f1, 0, sizeof(f1)); f1.lpVtbl = &g_md3d_vtbl; f1.refs = 1; f1.throw_on_release = 1;
            memset(&f2, 0, sizeof(f2)); f2.lpVtbl = &g_md3d_vtbl; f2.refs = 1;
            q->lpVtbl->EnqueueSignal(q, (IUnknown *)&f1, 1);
            q->lpVtbl->EnqueueSignal(q, (IUnknown *)&f2, 2);

            SehCtx ctx;
            memset(&ctx, 0, sizeof(ctx));
            TlsSetValue(g_seh_tls, &ctx);
            InterlockedExchange(&ctx.armed, 1);
            if (setjmp(ctx.jb) == 0) {
                q->lpVtbl->Release(q);
                InterlockedExchange(&ctx.armed, 0);
            }
            TlsSetValue(g_seh_tls, NULL);
            CHECK(ctx.caught == TEST_SEH_CODE, "DsQueue::Release() fence SEH caught");
            CHECK(f1.refs == 1 && f2.refs == 1, "DsQueue::Release() SEH drained fences: f1=%ld f2=%ld",
                  (long)f1.refs, (long)f2.refs);

            ULONG after_refs = fac->lpVtbl->AddRef(fac);
            fac->lpVtbl->Release(fac);
            after_refs--;
            CHECK(after_refs == base_refs, "DsQueue::Release() SEH drop_alive_ref factory refs: after=%lu base=%lu",
                  (unsigned long)after_refs, (unsigned long)base_refs);
        }
    }

    fac->lpVtbl->Release(fac);
}

/* ================================================================== 4. MF Video Classes (H16P-7, SIB-H16CB-8) */

static const GUID T_CLSID_CMSH264EncoderMFT = { 0x6ca50344, 0x051a, 0x4ded, { 0x97,0x79,0xa4,0x33,0x05,0x16,0x5e,0x35 } };

typedef struct {
    void *slots[48];
} BigVtbl;

typedef struct {
    BigVtbl *lpVtbl;
    volatile LONG refs;
    IUnknown *release_on_call;
    void *lock_page_on_call;
    void *lock_page_on_addref;
    void *lock_page_on_release;
    GUID major;
    GUID sub;
    int fail_get_guid;
} MockMfObj;

static HRESULT STDMETHODCALLTYPE mmf_qi(void *self, REFIID riid, void **ppv)
{
    (void)self; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mmf_addref(void *self)
{
    MockMfObj *o = (MockMfObj *)self;
    if (o->release_on_call) {
        IUnknown *t = o->release_on_call;
        o->release_on_call = NULL;
        t->lpVtbl->Release(t);
    }
    if (o->lock_page_on_addref) {
        void *p = o->lock_page_on_addref;
        o->lock_page_on_addref = NULL;
        lock_page_noaccess(p);
    }
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG STDMETHODCALLTYPE mmf_release(void *self)
{
    MockMfObj *o = (MockMfObj *)self;
    if (o->lock_page_on_release) {
        void *p = o->lock_page_on_release;
        o->lock_page_on_release = NULL;
        lock_page_noaccess(p);
    }
    return (ULONG)InterlockedDecrement(&o->refs);
}
static HRESULT STDMETHODCALLTYPE mmf_get_guid(void *self, REFGUID key, GUID *val)
{
    MockMfObj *o = (MockMfObj *)self;
    if (o->release_on_call) {
        IUnknown *t = o->release_on_call;
        o->release_on_call = NULL;
        t->lpVtbl->Release(t);
    }
    if (o->lock_page_on_call) {
        void *p = o->lock_page_on_call;
        o->lock_page_on_call = NULL;
        lock_page_noaccess(p);
    }
    if (o->fail_get_guid) return MF_E_ATTRIBUTENOTFOUND;
    if (IsEqualGUID(key, &MF_MT_MAJOR_TYPE)) { *val = o->major; return S_OK; }
    if (IsEqualGUID(key, &MF_MT_SUBTYPE)) { *val = o->sub; return S_OK; }
    return MF_E_ATTRIBUTENOTFOUND;
}
static HRESULT STDMETHODCALLTYPE mmf_copy_all(void *self, IMFAttributes *dst)
{
    MockMfObj *o = (MockMfObj *)self;
    IMFAttributes_SetGUID(dst, &MF_MT_MAJOR_TYPE, &o->major);
    IMFAttributes_SetGUID(dst, &MF_MT_SUBTYPE, &o->sub);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mmf_get_buf_count(void *self, DWORD *cnt)
{
    MockMfObj *o = (MockMfObj *)self;
    if (o->lock_page_on_call) {
        void *p = o->lock_page_on_call;
        o->lock_page_on_call = NULL;
        lock_page_noaccess(p);
    }
    *cnt = 0;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mmf_add_buf(void *self, IMFMediaBuffer *b)
{
    (void)self; (void)b;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mmf_ok(void *self) { (void)self; return S_OK; }
static HRESULT STDMETHODCALLTYPE mmf_get_caps(void *self, DWORD *caps)
{
    MockMfObj *o = (MockMfObj *)self;
    if (o->lock_page_on_call) {
        void *p = o->lock_page_on_call;
        o->lock_page_on_call = NULL;
        lock_page_noaccess(p);
    }
    *caps = 0x00000003u; /* READABLE | WRITABLE */
    return S_OK;
}

static BigVtbl g_mock_mt_vtbl;
static BigVtbl g_mock_smp_vtbl;
static BigVtbl g_mock_bs_vtbl;

static const GUID T_IID_IMFGetService = { 0xfa993888, 0x4383, 0x415a, { 0xa9,0x30,0xdd,0x47,0x2a,0x8c,0xf6,0xf7 } };
static const GUID T_IID_IMFASFProfile = { 0xd267bf6a, 0x028b, 0x4e0d, { 0x90,0x3d,0x43,0xf0,0xef,0x82,0xd0,0xd4 } };
static const GUID T_TEST_SVC_GUID     = { 0x11223344, 0x5566, 0x7788, { 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01 } };

typedef struct {
    void *slots[4];
} MockGetSvcVtbl;
typedef struct {
    MockGetSvcVtbl *lpVtbl;
    volatile LONG refs;
    IUnknown *ret_obj;
    void *lock_page;
    int ptr_bad;
    int guid_ok;
} MockGetSvc;

static HRESULT STDMETHODCALLTYPE mgs_qi(void *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &T_IID_IMFGetService) || IsEqualGUID(riid, &IID_IUnknown)) {
        *ppv = self;
        InterlockedIncrement(&((MockGetSvc *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mgs_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockGetSvc *)self)->refs); }
static ULONG STDMETHODCALLTYPE mgs_release(void *self) { return (ULONG)InterlockedDecrement(&((MockGetSvc *)self)->refs); }
static HRESULT STDMETHODCALLTYPE mgs_get_svc(void *self, REFGUID svc, REFIID riid, void **ppv)
{
    MockGetSvc *o = (MockGetSvc *)self;
#if !defined(_WIN64)
    if ((uintptr_t)svc >= 0x80000000u || (uintptr_t)riid >= 0x80000000u) o->ptr_bad++;
#else
    if (!svc || !riid) o->ptr_bad++;
#endif
    if (svc && riid && IsEqualGUID(svc, &T_TEST_SVC_GUID) && IsEqualGUID(riid, &IID_IUnknown))
        o->guid_ok++;
    if (o->lock_page) {
        void *p = o->lock_page;
        o->lock_page = NULL;
        lock_page_noaccess(p);
    }
    if (!ppv) return E_POINTER;
    *ppv = o->ret_obj;
    if (o->ret_obj) o->ret_obj->lpVtbl->AddRef(o->ret_obj);
    return S_OK;
}
static MockGetSvcVtbl g_mgs_vtbl = { { (void *)mgs_qi, (void *)mgs_addref, (void *)mgs_release, (void *)mgs_get_svc } };

typedef struct {
    BigVtbl *lpVtbl;
    volatile LONG refs;
    int throw_on_release;
} MockAsfProf;

static HRESULT STDMETHODCALLTYPE map_qi(void *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &T_IID_IMFASFProfile) || IsEqualGUID(riid, &IID_IUnknown)) {
        *ppv = self;
        InterlockedIncrement(&((MockAsfProf *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE map_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockAsfProf *)self)->refs); }
static ULONG STDMETHODCALLTYPE map_release(void *self)
{
    MockAsfProf *o = (MockAsfProf *)self;
    ULONG r = (ULONG)InterlockedDecrement(&o->refs);
    if (o->throw_on_release) {
        o->throw_on_release = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return r;
}
static BigVtbl g_map_vtbl;

static void init_mf_vtbls(void)
{
    for (int i = 0; i < 48; i++) {
        g_mock_mt_vtbl.slots[i] = (void *)mmf_ok;
        g_mock_smp_vtbl.slots[i] = (void *)mmf_ok;
        g_mock_bs_vtbl.slots[i] = (void *)mmf_ok;
        g_map_vtbl.slots[i] = (void *)mmf_ok;
    }
    g_map_vtbl.slots[0] = (void *)map_qi;
    g_map_vtbl.slots[1] = (void *)map_addref;
    g_map_vtbl.slots[2] = (void *)map_release;
    g_mock_mt_vtbl.slots[0] = (void *)mmf_qi;
    g_mock_mt_vtbl.slots[1] = (void *)mmf_addref;
    g_mock_mt_vtbl.slots[2] = (void *)mmf_release;
    g_mock_mt_vtbl.slots[10] = (void *)mmf_get_guid;     /* IMFAttributes::GetGUID */
    g_mock_mt_vtbl.slots[32] = (void *)mmf_copy_all;     /* IMFAttributes::CopyAllItems */

    g_mock_smp_vtbl.slots[0] = (void *)mmf_qi;
    g_mock_smp_vtbl.slots[1] = (void *)mmf_addref;
    g_mock_smp_vtbl.slots[2] = (void *)mmf_release;
    g_mock_smp_vtbl.slots[39] = (void *)mmf_get_buf_count; /* IMFSample::GetBufferCount */
    g_mock_smp_vtbl.slots[42] = (void *)mmf_add_buf;       /* IMFSample::AddBuffer */

    g_mock_bs_vtbl.slots[0] = (void *)mmf_qi;
    g_mock_bs_vtbl.slots[1] = (void *)mmf_addref;
    g_mock_bs_vtbl.slots[2] = (void *)mmf_release;
    g_mock_bs_vtbl.slots[3] = (void *)mmf_get_caps;       /* IMFByteStream::GetCapabilities */
}

static void test_mf_video_h16p7(void)
{
    g_wd_stage = "mf_video_h16p7";
    /* 1. H264EncoderMFT::SetInputType SelfPin */
    {
        IMFTransform *mft = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_CMSH264EncoderMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
        CHECK(hr == S_OK && mft, "CoCreateInstance CMSH264EncoderMFT hr=0x%lx", (unsigned long)hr);
        if (mft) {
            MockMfObj mt;
            memset(&mt, 0, sizeof(mt));
            mt.lpVtbl = &g_mock_mt_vtbl;
            mt.refs = 1;
            mt.major = MFMediaType_Video;
            mt.sub = MFVideoFormat_NV12;
            mt.release_on_call = (IUnknown *)mft;
            hr = IMFTransform_SetInputType(mft, 0, (IMFMediaType *)&mt, 0);
            CHECK(hr == S_OK, "H264 SetInputType SelfPin survived hr=0x%lx", (unsigned long)hr);
        }
    }

    /* 2. H264EncoderMFT::ProcessInput SelfPin (SIB-H16CB-8) */
    {
        IMFTransform *mft = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_CMSH264EncoderMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
        CHECK(hr == S_OK && mft, "CoCreateInstance H264 #2");
        if (mft) {
            IMFMediaType *in_t = NULL, *out_t = NULL;
            MFCreateMediaType(&in_t);
            IMFAttributes_SetGUID((IMFAttributes *)in_t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
            IMFAttributes_SetGUID((IMFAttributes *)in_t, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
            MFCreateMediaType(&out_t);
            IMFAttributes_SetGUID((IMFAttributes *)out_t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
            IMFAttributes_SetGUID((IMFAttributes *)out_t, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
            CHECK(IMFTransform_SetInputType(mft, 0, in_t, 0) == S_OK, "SetInputType real");
            CHECK(IMFTransform_SetOutputType(mft, 0, out_t, 0) == S_OK, "SetOutputType real");

            MockMfObj smp;
            memset(&smp, 0, sizeof(smp));
            smp.lpVtbl = &g_mock_smp_vtbl;
            smp.refs = 1;
            smp.release_on_call = (IUnknown *)mft;
            hr = IMFTransform_ProcessInput(mft, 0, (IMFSample *)&smp, 0);
            CHECK(hr == S_OK && smp.refs == 1, "H264 ProcessInput SelfPin survived hr=0x%lx refs=%ld",
                  (unsigned long)hr, (long)smp.refs);

            IMFMediaType_Release(in_t);
            IMFMediaType_Release(out_t);
        }
    }

    /* 3. H264EncoderMFT::ProcessOutput post-AppCall tt_poke on bufs/status */
    {
        IMFTransform *mft = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_CMSH264EncoderMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
        CHECK(hr == S_OK && mft, "CoCreateInstance H264 #3");
        void *pg = alloc_guard_page();
        if (mft && pg) {
            IMFMediaType *in_t = NULL, *out_t = NULL;
            IMFSample *in_s = NULL;
            MFCreateMediaType(&in_t);
            IMFAttributes_SetGUID((IMFAttributes *)in_t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
            IMFAttributes_SetGUID((IMFAttributes *)in_t, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
            MFCreateMediaType(&out_t);
            IMFAttributes_SetGUID((IMFAttributes *)out_t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
            IMFAttributes_SetGUID((IMFAttributes *)out_t, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
            MFCreateSample(&in_s);
            IMFTransform_SetInputType(mft, 0, in_t, 0);
            IMFTransform_SetOutputType(mft, 0, out_t, 0);
            IMFTransform_ProcessInput(mft, 0, in_s, 0);

            MockMfObj out_s;
            memset(&out_s, 0, sizeof(out_s));
            out_s.lpVtbl = &g_mock_smp_vtbl;
            out_s.refs = 1;
            out_s.lock_page_on_call = pg;

            MFT_OUTPUT_DATA_BUFFER *bufs = (MFT_OUTPUT_DATA_BUFFER *)pg;
            DWORD *status = (DWORD *)((BYTE *)pg + 128);
            memset(bufs, 0, sizeof(*bufs));
            bufs[0].dwStreamID = 0;
            bufs[0].pSample = (IMFSample *)&out_s;
            *status = 0;

            hr = IMFTransform_ProcessOutput(mft, 0, 1, bufs, status);
            CHECK(hr == E_POINTER, "H264 ProcessOutput locked bufs/status hr=0x%lx", (unsigned long)hr);

            unlock_page_rw(pg);
            VirtualFree(pg, 0, MEM_RELEASE);
            IMFSample_Release(in_s);
            IMFMediaType_Release(in_t);
            IMFMediaType_Release(out_t);
            IMFTransform_Release(mft);
        }
    }

    /* 3b. R1 #9: ProcessOutput checks status before writing newly-created out_sample into bufs */
    {
        IMFTransform *mft = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_CMSH264EncoderMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
        void *pg_bufs = alloc_guard_page();
        void *pg_stat = alloc_guard_page();
        if (mft && pg_bufs && pg_stat) {
            IMFMediaType *in_t = NULL, *out_t = NULL;
            MFCreateMediaType(&in_t);
            IMFAttributes_SetGUID((IMFAttributes *)in_t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
            IMFAttributes_SetGUID((IMFAttributes *)in_t, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
            MFCreateMediaType(&out_t);
            IMFAttributes_SetGUID((IMFAttributes *)out_t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
            IMFAttributes_SetGUID((IMFAttributes *)out_t, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
            IMFTransform_SetInputType(mft, 0, in_t, 0);
            IMFTransform_SetOutputType(mft, 0, out_t, 0);

            MockMfObj in_s;
            memset(&in_s, 0, sizeof(in_s));
            in_s.lpVtbl = &g_mock_smp_vtbl;
            in_s.refs = 1;
            IMFTransform_ProcessInput(mft, 0, (IMFSample *)&in_s, 0);
            in_s.lock_page_on_release = pg_stat;

            MFT_OUTPUT_DATA_BUFFER *bufs = (MFT_OUTPUT_DATA_BUFFER *)pg_bufs;
            DWORD *status = (DWORD *)pg_stat;
            memset(bufs, 0, sizeof(*bufs));
            bufs[0].dwStreamID = 0;
            bufs[0].pSample = NULL;
            *status = 0;

            hr = IMFTransform_ProcessOutput(mft, 0, 1, bufs, status);
            CHECK(hr == E_POINTER && bufs[0].pSample == NULL,
                  "R1 #9 ProcessOutput status-first: hr=0x%lx pSample=%p", (unsigned long)hr, (void *)bufs[0].pSample);

            IMFMediaType_Release(in_t);
            IMFMediaType_Release(out_t);
            IMFTransform_Release(mft);
        }
        if (pg_stat) { unlock_page_rw(pg_stat); VirtualFree(pg_stat, 0, MEM_RELEASE); }
        if (pg_bufs) { unlock_page_rw(pg_bufs); VirtualFree(pg_bufs, 0, MEM_RELEASE); }
    }

    /* 4. R1 #5: MFGetMultipleServiceProviders passes guest-range guidService & riid (< 2GiB on i386) + rollback */
    {
        HMODULE mf = LoadLibraryA("mf.dll");
        typedef HRESULT (WINAPI *pfn_MFGetMulti)(IUnknown *, DWORD, const GUID *, IUnknown **);
        pfn_MFGetMulti pMulti = mf ? (pfn_MFGetMulti)GetProcAddress(mf, "MFGetMultipleServiceProviders") : NULL;
        CHECK(pMulti != NULL, "MFGetMultipleServiceProviders export");
        if (pMulti) {
            LockPageUnk ret_u = { &g_lpunk_vtbl, 1, NULL, 0 };
            MockGetSvc gs = { &g_mgs_vtbl, 1, (IUnknown *)&ret_u, NULL, 0, 0 };
            GUID svcs[1] = { T_TEST_SVC_GUID };
            IUnknown *provs[1] = { NULL };
            HRESULT hr = pMulti((IUnknown *)&gs, 1, svcs, provs);
            CHECK(hr == S_OK && provs[0] == (IUnknown *)&ret_u && gs.ptr_bad == 0 && gs.guid_ok == 1,
                  "R1 #5 MFGetMultipleServiceProviders guest ptrs: hr=0x%lx bad=%d ok=%d",
                  (unsigned long)hr, gs.ptr_bad, gs.guid_ok);
            if (provs[0]) provs[0]->lpVtbl->Release(provs[0]);
            CHECK(ret_u.refs == 1, "R1 #5 MFGetMultipleServiceProviders normal refcount: %ld", (long)ret_u.refs);

            void *pg = alloc_guard_page();
            if (pg) {
                gs.lock_page = pg;
                hr = pMulti((IUnknown *)&gs, 1, svcs, (IUnknown **)pg);
                CHECK(hr == E_POINTER && ret_u.refs == 1,
                      "R1 #5 MFGetMultipleServiceProviders locked providers rollback: hr=0x%lx refs=%ld",
                      (unsigned long)hr, (long)ret_u.refs);
                unlock_page_rw(pg);
                VirtualFree(pg, 0, MEM_RELEASE);
            }
        }
    }

    /* 5. R1 #6: ASFCreateStreamSelector holds sel in refs across refs.undo(asf_prof) SEH unwind */
    {
        HMODULE wmasf = LoadLibraryA("wmasf.dll");
        typedef HRESULT (WINAPI *pfn_AsfCreateSel)(void *, void **);
        pfn_AsfCreateSel pSel = wmasf ? (pfn_AsfCreateSel)GetProcAddress(wmasf, "ASFCreateStreamSelector") : NULL;
        CHECK(pSel != NULL, "ASFCreateStreamSelector export");
        if (pSel) {
            MockAsfProf prof;
            memset(&prof, 0, sizeof(prof));
            prof.lpVtbl = &g_map_vtbl;
            prof.refs = 1;
            prof.throw_on_release = 1;

            SehCtx ctx;
            memset(&ctx, 0, sizeof(ctx));
            TlsSetValue(g_seh_tls, &ctx);
            void *sel = NULL;
            InterlockedExchange(&ctx.armed, 1);
            if (setjmp(ctx.jb) == 0) {
                pSel(&prof, &sel);
                InterlockedExchange(&ctx.armed, 0);
            }
            TlsSetValue(g_seh_tls, NULL);
            CHECK(ctx.caught == TEST_SEH_CODE && sel == NULL && prof.refs == 1,
                  "R1 #6 ASFCreateStreamSelector SEH unwind: caught=0x%lx sel=%p refs=%ld",
                  (unsigned long)ctx.caught, sel, (long)prof.refs);
        }
    }
}

/* ================================================================== 5. MF DXVA Ifaces (H16P-8, H16P-22, SIB-H16CB-8/27, SIB-H16IO-25) */

static const GUID T_MF_WORKQUEUE_SERVICES    = { 0x8e37d489, 0x41e0, 0x413a, { 0x90,0x68,0x28,0x7c,0x88,0x6d,0x8d,0xda } };
static const GUID T_IID_IMFWorkQueueServices = { 0x35fe1bb8, 0xa3a9, 0x40fe, { 0xbb,0xec,0xeb,0x56,0x9c,0x9c,0xcc,0xa3 } };
static const GUID T_IID_IMFClockConsumer     = { 0x6ef2a662, 0x47c0, 0x4666, { 0xb1,0x3d,0xcb,0xb7,0x17,0xf2,0xfa,0x2c } };
static const GUID T_CLSID_MFMediaEngineClassFactory = { 0xb44392da, 0x499b, 0x446b, { 0xa4,0xcb,0x00,0x5f,0xea,0xd0,0xe6,0xd5 } };
static const GUID T_IID_IMFMediaEngineClassFactory  = { 0x4d645ace, 0x26aa, 0x4688, { 0x9b,0xe1,0xdf,0x35,0x16,0x99,0x0b,0x93 } };
static const GUID T_MF_MEDIA_ENGINE_CALLBACK        = { 0xc60381b8, 0x83a4, 0x41f8, { 0xa3,0xd0,0xde,0x05,0x07,0x68,0x49,0xa9 } };
static const GUID T_IID_IMFMediaSourceExtensionNotify = { 0xa7901327, 0x05dd, 0x4469, { 0xa7,0xb7,0x0e,0x01,0x97,0x9e,0x36,0x1d } };

typedef struct {
    void *slots[6];
} MockMseNotifyVtbl;
typedef struct {
    MockMseNotifyVtbl *lpVtbl;
    volatile LONG refs;
    int throw_on_release;
} MockMseNotify;

static HRESULT STDMETHODCALLTYPE mmn_qi(void *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &T_IID_IMFMediaSourceExtensionNotify) || IsEqualGUID(riid, &IID_IUnknown)) {
        *ppv = self;
        InterlockedIncrement(&((MockMseNotify *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mmn_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockMseNotify *)self)->refs); }
static ULONG STDMETHODCALLTYPE mmn_release(void *self)
{
    MockMseNotify *o = (MockMseNotify *)self;
    ULONG r = (ULONG)InterlockedDecrement(&o->refs);
    if (o->throw_on_release) {
        o->throw_on_release = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return r;
}
static void STDMETHODCALLTYPE mmn_void(void *self) { (void)self; }
static MockMseNotifyVtbl g_mmn_vtbl = {
    { (void *)mmn_qi, (void *)mmn_addref, (void *)mmn_release,
      (void *)mmn_void, (void *)mmn_void, (void *)mmn_void }
};

typedef struct T_IMFWorkQueueServices T_IMFWorkQueueServices;
typedef struct {
    void *slots[12];
} T_WqsVtbl;
struct T_IMFWorkQueueServices { T_WqsVtbl *lpVtbl; };

typedef struct T_IMFClockConsumer T_IMFClockConsumer;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_IMFClockConsumer *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(T_IMFClockConsumer *);
    ULONG   (STDMETHODCALLTYPE *Release)(T_IMFClockConsumer *);
    HRESULT (STDMETHODCALLTYPE *SetPresentationClock)(T_IMFClockConsumer *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *GetPresentationClock)(T_IMFClockConsumer *, IUnknown **);
} T_ClockConsumerVtbl;
struct T_IMFClockConsumer { T_ClockConsumerVtbl *lpVtbl; };

typedef struct T_IMFMediaKeys T_IMFMediaKeys;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_IMFMediaKeys *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(T_IMFMediaKeys *);
    ULONG   (STDMETHODCALLTYPE *Release)(T_IMFMediaKeys *);
    HRESULT (STDMETHODCALLTYPE *CreateSession)(T_IMFMediaKeys *, BSTR, const BYTE *, DWORD, const BYTE *, DWORD, IUnknown *, IUnknown **);
} T_MediaKeysVtbl;
struct T_IMFMediaKeys { T_MediaKeysVtbl *lpVtbl; };

typedef struct T_IMFMediaEngineClassFactory T_IMFMediaEngineClassFactory;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_IMFMediaEngineClassFactory *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(T_IMFMediaEngineClassFactory *);
    ULONG   (STDMETHODCALLTYPE *Release)(T_IMFMediaEngineClassFactory *);
    HRESULT (STDMETHODCALLTYPE *CreateInstance)(T_IMFMediaEngineClassFactory *, DWORD, IMFAttributes *, void **);
    HRESULT (STDMETHODCALLTYPE *CreateTimeRange)(T_IMFMediaEngineClassFactory *, void **);
    HRESULT (STDMETHODCALLTYPE *CreateError)(T_IMFMediaEngineClassFactory *, void **);
    HRESULT (STDMETHODCALLTYPE *CreateMediaSourceExtension)(T_IMFMediaEngineClassFactory *, DWORD, IMFAttributes *, void **);
    HRESULT (STDMETHODCALLTYPE *CreateMediaKeys)(T_IMFMediaEngineClassFactory *, BSTR, BSTR, T_IMFMediaKeys **);
} T_MecVtbl;
struct T_IMFMediaEngineClassFactory { T_MecVtbl *lpVtbl; };

typedef struct {
    void *slots[8];
} MockAsyncResVtbl;
typedef struct {
    MockAsyncResVtbl *lpVtbl;
    volatile LONG refs;
    void *lock_page;
} MockAsyncRes;

static HRESULT STDMETHODCALLTYPE mar_get_status(void *self)
{
    MockAsyncRes *o = (MockAsyncRes *)self;
    if (o->lock_page) {
        void *p = o->lock_page;
        o->lock_page = NULL;
        lock_page_noaccess(p);
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mar_get_object(void *self, IUnknown **obj)
{
    (void)self;
    if (obj) *obj = NULL;
    return E_NOINTERFACE;
}
static MockAsyncResVtbl g_mar_vtbl = {
    { (void *)mmf_qi, (void *)mmf_addref, (void *)mmf_release,
      (void *)mmf_ok, (void *)mar_get_status, (void *)mmf_ok, (void *)mar_get_object, (void *)mmf_ok }
};

typedef struct {
    void *slots[6];
} MockKeyNotifyVtbl;
typedef struct {
    MockKeyNotifyVtbl *lpVtbl;
    volatile LONG refs;
    void *lock_page_on_addref;
    int key_msg_called;
    int key_msg_ptr_bad;
} MockKeyNotify;

static ULONG STDMETHODCALLTYPE mkn_addref(void *self)
{
    MockKeyNotify *o = (MockKeyNotify *)self;
    if (o->lock_page_on_addref) {
        void *p = o->lock_page_on_addref;
        o->lock_page_on_addref = NULL;
        lock_page_noaccess(p);
    }
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG STDMETHODCALLTYPE mkn_release(void *self)
{
    MockKeyNotify *o = (MockKeyNotify *)self;
    return (ULONG)InterlockedDecrement(&o->refs);
}
static void STDMETHODCALLTYPE mkn_key_msg(void *self, BSTR url, const BYTE *msg, DWORD len)
{
    (void)url;
    MockKeyNotify *o = (MockKeyNotify *)self;
    o->key_msg_called++;
#if !defined(_WIN64)
    if (len > 0 && (uintptr_t)msg >= 0x80000000u) o->key_msg_ptr_bad++;
#else
    if (len > 0 && !msg) o->key_msg_ptr_bad++;
#endif
}
static void STDMETHODCALLTYPE mkn_void(void *self) { (void)self; }
static void STDMETHODCALLTYPE mkn_err(void *self, USHORT c, DWORD s) { (void)self; (void)c; (void)s; }
static MockKeyNotifyVtbl g_mkn_vtbl = {
    { (void *)mmf_qi, (void *)mkn_addref, (void *)mkn_release,
      (void *)mkn_key_msg, (void *)mkn_void, (void *)mkn_err }
};

static void test_mf_dxva_h16p8(void)
{
    g_wd_stage = "mf_dxva_h16p8";
    /* 1. EndRegisterPlatformWorkQueueWithMMCSS post-AppCall *taskid tt_poke (SIB-H16IO-25 / H16P-8) */
    {
        IMFMediaSession *sess = NULL;
        HRESULT hr = MFCreateMediaSession(NULL, &sess);
        CHECK(hr == S_OK && sess, "MFCreateMediaSession");
        if (sess) {
            T_IMFWorkQueueServices *wqs = NULL;
            hr = MFGetService((IUnknown *)sess, &T_MF_WORKQUEUE_SERVICES, &T_IID_IMFWorkQueueServices, (void **)&wqs);
            CHECK(hr == S_OK && wqs, "MFGetService IMFWorkQueueServices hr=0x%lx", (unsigned long)hr);
            void *pg = alloc_guard_page();
            if (wqs && pg) {
                MockAsyncRes ar = { &g_mar_vtbl, 1, pg };
                typedef HRESULT (STDMETHODCALLTYPE *end_reg_t)(T_IMFWorkQueueServices *, void *, DWORD *);
                end_reg_t fn = (end_reg_t)wqs->lpVtbl->slots[10];
                hr = fn(wqs, &ar, (DWORD *)pg);
                CHECK(hr == E_POINTER, "EndRegisterPlatformWorkQueueWithMMCSS locked taskid hr=0x%lx", (unsigned long)hr);
                unlock_page_rw(pg);
                VirtualFree(pg, 0, MEM_RELEASE);
            }
            if (wqs) ((IUnknown *)wqs)->lpVtbl->Release((IUnknown *)wqs);

            /* 2. ClockConsumer GetPresentationClock post-AppCall tt_poke + AddRef rollback (SIB-H16CB-27) */
            IMFMediaSink *ar_sink = NULL;
            hr = MFCreateAudioRenderer(NULL, &ar_sink);
            CHECK(hr == S_OK && ar_sink, "MFCreateAudioRenderer hr=0x%lx", (unsigned long)hr);
            T_IMFClockConsumer *cc = NULL;
            if (ar_sink) {
                hr = IMFMediaSink_QueryInterface(ar_sink, &T_IID_IMFClockConsumer, (void **)&cc);
                CHECK(hr == S_OK && cc, "QI IMFClockConsumer hr=0x%lx", (unsigned long)hr);
            }
            if (cc) {
                void *pg2 = alloc_guard_page();
                MockMfObj clk;
                memset(&clk, 0, sizeof(clk));
                clk.lpVtbl = &g_mock_mt_vtbl; /* has >= 16 slots */
                clk.refs = 1;
                CHECK(cc->lpVtbl->SetPresentationClock(cc, (IUnknown *)&clk) == S_OK, "ClockConsumer::SetPresentationClock");
                LONG refs_before = clk.refs;
                clk.lock_page_on_addref = pg2;
                hr = cc->lpVtbl->GetPresentationClock(cc, (IUnknown **)pg2);
                CHECK(hr == E_POINTER, "ClockConsumer::GetPresentationClock locked out hr=0x%lx", (unsigned long)hr);
                CHECK(clk.refs == refs_before, "ClockConsumer::GetPresentationClock AddRef rollback refs=%ld want=%ld",
                      (long)clk.refs, (long)refs_before);
                cc->lpVtbl->SetPresentationClock(cc, NULL);
                cc->lpVtbl->Release(cc);
                unlock_page_rw(pg2);
                VirtualFree(pg2, 0, MEM_RELEASE);
            }
            if (ar_sink) { IMFMediaSink_Shutdown(ar_sink); IMFMediaSink_Release(ar_sink); }
            IMFMediaSession_Shutdown(sess);
            IMFMediaSession_Release(sess);
        }
    }

    /* 3. MediaKeys::CreateSession post-AppCall *session tt_poke + guest-range kReq (H16P-8, H16P-22) */
    {
        T_IMFMediaEngineClassFactory *mec = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER,
                                      &T_IID_IMFMediaEngineClassFactory, (void **)&mec);
        CHECK(hr == S_OK && mec, "CoCreateInstance MediaEngineClassFactory hr=0x%lx", (unsigned long)hr);
        if (mec) {
            BSTR ks = SysAllocString(L"org.w3.clearkey");
            BSTR mime = SysAllocString(L"video/mp4");
            T_IMFMediaKeys *mk = NULL;
            hr = mec->lpVtbl->CreateMediaKeys(mec, ks, NULL, &mk);
            CHECK(hr == S_OK && mk, "CreateMediaKeys hr=0x%lx", (unsigned long)hr);
            if (mk) {
                /* 3a: kReq must be guest-range on i386 */
                MockKeyNotify kn = { &g_mkn_vtbl, 1, NULL, 0, 0 };
                IUnknown *ksess = NULL;
                hr = mk->lpVtbl->CreateSession(mk, mime, NULL, 0, NULL, 0, (IUnknown *)&kn, &ksess);
                CHECK(hr == S_OK && ksess && kn.key_msg_called == 1 && kn.key_msg_ptr_bad == 0,
                      "CreateSession kReq guest-range: hr=0x%lx calls=%d bad=%d",
                      (unsigned long)hr, kn.key_msg_called, kn.key_msg_ptr_bad);
                if (ksess) ksess->lpVtbl->Release(ksess);

                /* 3b: locked *session page during notify->AddRef */
                void *pg = alloc_guard_page();
                if (pg) {
                    MockKeyNotify kn2 = { &g_mkn_vtbl, 1, pg, 0, 0 };
                    hr = mk->lpVtbl->CreateSession(mk, mime, NULL, 0, NULL, 0, (IUnknown *)&kn2, (IUnknown **)pg);
                    CHECK(hr == E_POINTER && kn2.refs == 1,
                          "CreateSession locked *session: hr=0x%lx refs=%ld", (unsigned long)hr, (long)kn2.refs);
                    unlock_page_rw(pg);
                    VirtualFree(pg, 0, MEM_RELEASE);
                }
                mk->lpVtbl->Release(mk);
            }
            SysFreeString(mime);
            SysFreeString(ks);

            /* 4. R1 #7: CreateMediaSourceExtension holds mse in refs before refs.undo(notify) SEH unwind */
            {
                IMFAttributes *attrs = NULL;
                CHECK(MFCreateAttributes(&attrs, 1) == S_OK && attrs, "MFCreateAttributes for MSE");
                if (attrs) {
                    MockMseNotify mn = { &g_mmn_vtbl, 1, 0 };
                    CHECK(IMFAttributes_SetUnknown(attrs, &T_MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&mn) == S_OK, "SetUnknown MSE notify");
                    mn.throw_on_release = 1;

                    SehCtx ctx;
                    memset(&ctx, 0, sizeof(ctx));
                    TlsSetValue(g_seh_tls, &ctx);
                    void *mse = NULL;
                    InterlockedExchange(&ctx.armed, 1);
                    if (setjmp(ctx.jb) == 0) {
                        mec->lpVtbl->CreateMediaSourceExtension(mec, 0, attrs, &mse);
                        InterlockedExchange(&ctx.armed, 0);
                    }
                    TlsSetValue(g_seh_tls, NULL);
                    IMFAttributes_Release(attrs);
                    CHECK(ctx.caught == TEST_SEH_CODE && mse == NULL && mn.refs == 1,
                          "R1 #7 CreateMediaSourceExtension SEH unwind: caught=0x%lx mse=%p notify.refs=%ld",
                          (unsigned long)ctx.caught, mse, (long)mn.refs);
                }
            }

            mec->lpVtbl->Release(mec);
        }
    }
}

/* ================================================================== 6. MF Sinks (SIB-H16CB-7, SIB-H16CB-26, SIB-H16IO-25) */

static void test_mfsinks_h16(void)
{
    g_wd_stage = "mfsinks_h16";
    HMODULE mf = LoadLibraryA("mf.dll");
    CHECK(mf != NULL, "LoadLibrary mf.dll");
    if (!mf) return;

    typedef HRESULT (WINAPI *pfn_MFCreateMPEG4MediaSink)(IMFByteStream *, IMFMediaType *, IMFMediaType *, IMFMediaSink **);
    pfn_MFCreateMPEG4MediaSink pCreateMp4 = (pfn_MFCreateMPEG4MediaSink)GetProcAddress(mf, "MFCreateMPEG4MediaSink");
    CHECK(pCreateMp4 != NULL, "MFCreateMPEG4MediaSink export");
    if (pCreateMp4) {
        /* 1. tt_mfx_create_av_sink post-AppCall *out tt_poke (SIB-H16IO-25) */
        void *pg = alloc_guard_page();
        if (pg) {
            MockMfObj bs;
            memset(&bs, 0, sizeof(bs));
            bs.lpVtbl = &g_mock_bs_vtbl;
            bs.refs = 1;
            bs.lock_page_on_call = pg;
            HRESULT hr = pCreateMp4((IMFByteStream *)&bs, NULL, NULL, (IMFMediaSink **)pg);
            CHECK(hr == E_POINTER && bs.refs == 1,
                  "MFCreateMPEG4MediaSink locked *out: hr=0x%lx bs.refs=%ld", (unsigned long)hr, (long)bs.refs);
            unlock_page_rw(pg);
            VirtualFree(pg, 0, MEM_RELEASE);
        }

        /* 2. ArchiveMediaSink::AddStreamSink post-AppCall *out tt_poke (SIB-H16IO-25) */
        void *pg2 = alloc_guard_page();
        if (pg2) {
            MockMfObj bs;
            memset(&bs, 0, sizeof(bs));
            bs.lpVtbl = &g_mock_bs_vtbl;
            bs.refs = 1;
            IMFMediaSink *sink = NULL;
            HRESULT hr = pCreateMp4((IMFByteStream *)&bs, NULL, NULL, &sink);
            CHECK(hr == S_OK && sink, "MFCreateMPEG4MediaSink ok");
            if (sink) {
                MockMfObj mt;
                memset(&mt, 0, sizeof(mt));
                mt.lpVtbl = &g_mock_mt_vtbl;
                mt.refs = 1;
                mt.major = MFMediaType_Audio;
                mt.sub = MFAudioFormat_AAC;
                mt.lock_page_on_call = pg2;
                hr = IMFMediaSink_AddStreamSink(sink, 10, (IMFMediaType *)&mt, (IMFStreamSink **)pg2);
                CHECK(hr == E_POINTER, "ArchiveMediaSink::AddStreamSink locked *out hr=0x%lx", (unsigned long)hr);

                /* 3. ArchiveMediaSink::SetPresentationClock SelfPin (SIB-H16CB-7) */
                MockMfObj clk;
                memset(&clk, 0, sizeof(clk));
                clk.lpVtbl = &g_mock_mt_vtbl;
                clk.refs = 1;
                clk.release_on_call = (IUnknown *)sink;
                hr = IMFMediaSink_SetPresentationClock(sink, (IMFPresentationClock *)&clk);
                CHECK(hr == S_OK && clk.refs == 1,
                      "ArchiveMediaSink::SetPresentationClock SelfPin survived: hr=0x%lx clk.refs=%ld",
                      (unsigned long)hr, (long)clk.refs);
            }
            unlock_page_rw(pg2);
            VirtualFree(pg2, 0, MEM_RELEASE);
        }
    }
}

/* ================================================================== 7. Atom bad-pointer probes (H16P-13) */

static void test_atom_h16p13(void)
{
    g_wd_stage = "atom_h16p13";
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(na != NULL, "VirtualAlloc PAGE_NOACCESS for atom");
    if (!na) return;

    SetLastError(0);
    ATOM a1 = GlobalAddAtomW((LPCWSTR)na);
    CHECK(a1 == 0 && GetLastError() == ERROR_NOACCESS,
          "GlobalAddAtomW NOACCESS: a=%u err=%lu", (unsigned)a1, (unsigned long)GetLastError());

    SetLastError(0);
    ATOM a2 = GlobalFindAtomW((LPCWSTR)na);
    CHECK(a2 == 0 && GetLastError() == ERROR_NOACCESS,
          "GlobalFindAtomW NOACCESS: a=%u err=%lu", (unsigned)a2, (unsigned long)GetLastError());

    SetLastError(0);
    ATOM a3 = GlobalAddAtomExW((LPCWSTR)na, 0);
    CHECK(a3 == 0 && GetLastError() == ERROR_NOACCESS,
          "GlobalAddAtomExW NOACCESS: a=%u err=%lu", (unsigned)a3, (unsigned long)GetLastError());

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (ntdll) {
        typedef LONG (WINAPI *pfn_NtAtom)(const WCHAR *, ULONG, ATOM *);
        pfn_NtAtom pNtAdd = (pfn_NtAtom)GetProcAddress(ntdll, "NtAddAtom");
        pfn_NtAtom pNtFind = (pfn_NtAtom)GetProcAddress(ntdll, "NtFindAtom");
        ATOM out_a = 0;
        if (pNtAdd) {
            LONG st = pNtAdd((const WCHAR *)na, 16, &out_a);
            CHECK(st == (LONG)0xC0000005, "NtAddAtom NOACCESS st=0x%lx", (unsigned long)st);
        }
        if (pNtFind) {
            LONG st = pNtFind((const WCHAR *)na, 16, &out_a);
            CHECK(st == (LONG)0xC0000005, "NtFindAtom NOACCESS st=0x%lx", (unsigned long)st);
        }
    }

    /* Normal round-trip + >255-char rejection */
    ATOM g = GlobalAddAtomW(L"H16P13_ValidAtom");
    CHECK(g >= 0xC000 && GlobalFindAtomW(L"H16P13_ValidAtom") == g, "GlobalAddAtomW/FindAtomW round-trip");
    if (g >= 0xC000) GlobalDeleteAtom(g);

    WCHAR big[300];
    for (int i = 0; i < 260; i++) big[i] = L'A';
    big[260] = 0;
    SetLastError(0);
    CHECK(GlobalAddAtomW(big) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "GlobalAddAtomW >255 chars err=%lu", (unsigned long)GetLastError());

    VirtualFree(na, 0, MEM_RELEASE);
}

int main(void)
{
    g_wd_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE wd = CreateThread(NULL, 0, watchdog_thread, (void *)(uintptr_t)15000, 0, NULL);

    g_seh_tls = TlsAlloc();
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    init_mf_vtbls();

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);

    test_metafile_h16o9();
    test_chakra_h16p6();
    test_dstorage_h16o2_o11();
    test_mf_video_h16p7();
    test_mf_dxva_h16p8();
    test_mfsinks_h16();
    test_atom_h16p13();

    MFShutdown();
    CoUninitialize();

    RemoveVectoredExceptionHandler(veh);
    TlsFree(g_seh_tls);

    InterlockedExchange(&g_wd_done, 1);
    SetEvent(g_wd_ev);
    if (wd) { WaitForSingleObject(wd, 2000); CloseHandle(wd); }
    CloseHandle(g_wd_ev);

    if (g_fail == 0) {
        printf("TEST_H16OP_GPU_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H16OP_GPU_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
