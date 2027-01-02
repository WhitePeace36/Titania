/* Bug Hunt 24 — Wave B4 UnwindUndo(at_end=true) TerminateThread + SEH regression test:
 * Verifies lock-safe, heap-free at_end=true unwinds across:
 *   1. comctl32 DPA_EnumCallback / DSA_EnumCallback (dpa_unpin_undo / dsa_unpin_undo PlainLock + lazy sweep)
 *   2. dnsapi DnsServiceBrowse / DnsStartMulticastQuery (unwind_browse_end / unwind_query_end intrusive retire)
 *   3. rtworkq WQ_STANDARD / WQ_WINDOW / WQ_SERIAL (host_ended via pre-existing handover thread, no alloc/spawn)
 *   4. msacm32 acmDriverClose / acmDriverRemove (close_undo / on_unwind intrusive retire without std::set::erase)
 *   5. kernel32 FlsFree (fls_free_finish clears FLS_CB_FREEING_ & retires ctx without free)
 *   6. kernel32 mailslot ReadFile (mailslot_sync_undo retires sw + core ref without erase/delete)
 *   7. crypt32 I_CryptWalkAllLruCacheEntries (walk_undo retires zero-ref LRU entries without erase/delete)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

#define EXC_H24B4 0xE024B401u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;
static DWORD g_seh_code = 0;

static LONG CALLBACK h24b4_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == EXC_H24B4 &&
        InterlockedCompareExchange(&g_seh_armed, 0, 1) == 1 &&
        GetCurrentThreadId() == g_seh_tid) {
        g_seh_code = code;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static volatile LONG g_churn_stop = 0;
static DWORD WINAPI heap_churn_thread(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_churn_stop, 0, 0)) {
        void *a = malloc(64);
        void *b = malloc(256);
        free(a);
        free(b);
    }
    return 0;
}

/* ============================================================================
 * 1. comctl32 DPA / DSA: dpa_unpin_undo & dsa_unpin_undo
 * ============================================================================ */
typedef void *HDPA_;
typedef void *HDSA_;
typedef int (WINAPI *PFN_ENUM_)(void *, void *);

static HDPA_ (WINAPI *pDPA_Create)(int);
static BOOL  (WINAPI *pDPA_Destroy)(HDPA_);
static int   (WINAPI *pDPA_InsertPtr)(HDPA_, int, void *);
static void  (WINAPI *pDPA_EnumCallback)(HDPA_, PFN_ENUM_, void *);
static HDSA_ (WINAPI *pDSA_Create)(int, int);
static BOOL  (WINAPI *pDSA_Destroy)(HDSA_);
static int   (WINAPI *pDSA_InsertItem)(HDSA_, int, void *);
static void  (WINAPI *pDSA_EnumCallback)(HDSA_, PFN_ENUM_, void *);

typedef struct {
    void *arr;
    HANDLE ev_in;
    HANDLE ev_go;
    int is_dsa;
} DpaTermCtx;

static int WINAPI dpa_block_cb(void *item, void *data)
{
    (void)item;
    DpaTermCtx *c = (DpaTermCtx *)data;
    SetEvent(c->ev_in);
    WaitForSingleObject(c->ev_go, 5000);
    return 1;
}

static DWORD WINAPI dpa_worker_fn(void *arg)
{
    DpaTermCtx *c = (DpaTermCtx *)arg;
    if (c->is_dsa) pDSA_EnumCallback((HDSA_)c->arr, dpa_block_cb, c);
    else pDPA_EnumCallback((HDPA_)c->arr, dpa_block_cb, c);
    return 0;
}

static int WINAPI dpa_seh_cb(void *item, void *data)
{
    (void)item;
    DpaTermCtx *c = (DpaTermCtx *)data;
    if (c->is_dsa) pDSA_Destroy((HDSA_)c->arr);
    else pDPA_Destroy((HDPA_)c->arr);
    RaiseException(EXC_H24B4, 0, 0, NULL);
    return 1;
}

static void test_dpa_dsa_unwind(void)
{
    HMODULE h = LoadLibraryA("comctl32.dll");
    CHECK(h != NULL, "LoadLibrary comctl32");
    if (!h) return;
    pDPA_Create       = (void *)GetProcAddress(h, "DPA_Create");
    pDPA_Destroy      = (void *)GetProcAddress(h, "DPA_Destroy");
    pDPA_InsertPtr    = (void *)GetProcAddress(h, "DPA_InsertPtr");
    pDPA_EnumCallback = (void *)GetProcAddress(h, "DPA_EnumCallback");
    pDSA_Create       = (void *)GetProcAddress(h, "DSA_Create");
    pDSA_Destroy      = (void *)GetProcAddress(h, "DSA_Destroy");
    pDSA_InsertItem   = (void *)GetProcAddress(h, "DSA_InsertItem");
    pDSA_EnumCallback = (void *)GetProcAddress(h, "DSA_EnumCallback");
    CHECK(pDPA_Create && pDPA_Destroy && pDPA_InsertPtr && pDPA_EnumCallback &&
          pDSA_Create && pDSA_Destroy && pDSA_InsertItem && pDSA_EnumCallback, "comctl32 exports");
    if (!pDPA_Create || !pDSA_Create) return;

    HANDLE ev_in = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE ev_go = CreateEventW(NULL, TRUE, FALSE, NULL);

    /* TerminateThread while DPA & DSA are pinned + destroyed -> retired lazily without erase */
    for (int kind = 0; kind < 2; kind++) {
        for (int iter = 0; iter < 4; iter++) {
            void *arr = NULL;
            if (kind == 0) {
                arr = pDPA_Create(4);
                CHECK(arr != NULL, "DPA_Create iter %d", iter);
                pDPA_InsertPtr((HDPA_)arr, 0, (void *)(uintptr_t)0x1111);
            } else {
                int v = 42;
                arr = pDSA_Create(sizeof(int), 4);
                CHECK(arr != NULL, "DSA_Create iter %d", iter);
                pDSA_InsertItem((HDSA_)arr, 0, &v);
            }
            DpaTermCtx ctx = { arr, ev_in, ev_go, kind };
            HANDLE th = CreateThread(NULL, 0, dpa_worker_fn, &ctx, 0, NULL);
            CHECK(th != NULL, "dpa/dsa CreateThread");
            CHECK(WaitForSingleObject(ev_in, 2000) == WAIT_OBJECT_0, "dpa/dsa entered cb kind=%d", kind);
            /* Mark destroyed while pinned so unpin_undo hits pins==0 && destroyed && tt_unwind_ending */
            if (kind == 0) pDPA_Destroy((HDPA_)arr);
            else pDSA_Destroy((HDSA_)arr);
            CHECK(TerminateThread(th, 0) != 0, "TerminateThread dpa/dsa kind=%d", kind);
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "dpa/dsa thread ended");
            CloseHandle(th);
        }
        /* Fresh create triggers lazy sweep */
        if (kind == 0) {
            HDPA_ d = pDPA_Create(4);
            CHECK(d != NULL, "DPA_Create post-sweep");
            if (d) pDPA_Destroy(d);
        } else {
            HDSA_ s = pDSA_Create(sizeof(int), 4);
            CHECK(s != NULL, "DSA_Create post-sweep");
            if (s) pDSA_Destroy(s);
        }
    }

    /* SEH unwind out of DPA_EnumCallback and DSA_EnumCallback after destroy-in-callback */
    for (int kind = 0; kind < 2; kind++) {
        void *arr = NULL;
        if (kind == 0) {
            arr = pDPA_Create(4);
            pDPA_InsertPtr((HDPA_)arr, 0, (void *)(uintptr_t)0x2222);
        } else {
            int v = 99;
            arr = pDSA_Create(sizeof(int), 4);
            pDSA_InsertItem((HDSA_)arr, 0, &v);
        }
        DpaTermCtx ctx = { arr, NULL, NULL, kind };
        g_seh_tid = GetCurrentThreadId();
        g_seh_code = 0;
        int caught = 0;
        if (setjmp(g_seh_jb) == 0) {
            InterlockedExchange(&g_seh_armed, 1);
            if (kind == 0) pDPA_EnumCallback((HDPA_)arr, dpa_seh_cb, &ctx);
            else pDSA_EnumCallback((HDSA_)arr, dpa_seh_cb, &ctx);
            InterlockedExchange(&g_seh_armed, 0);
        } else {
            caught = 1;
        }
        CHECK(caught == 1 && g_seh_code == EXC_H24B4, "dpa/dsa SEH unwind kind=%d", kind);
    }

    CloseHandle(ev_in);
    CloseHandle(ev_go);
}

/* ============================================================================
 * 2. dnsapi: DnsServiceBrowse / DnsStartMulticastQuery unwind_browse_end / unwind_query_end
 * ============================================================================ */
typedef struct {
    WCHAR *pszInstanceName;
    WCHAR *pszHostName;
    DWORD *ip4Address;
    BYTE  *ip6Address;
    WORD wPort;
    WORD wPriority;
    WORD wWeight;
    DWORD dwPropertyCount;
    WCHAR **keys;
    WCHAR **values;
    DWORD dwInterfaceIndex;
} DNS_SVC_INST_;

typedef struct { void *reserved; } DNS_SVC_CANCEL_;

typedef void (WINAPI *PFN_DNS_BROWSE_CB_)(DWORD, void *, void *);
typedef void (WINAPI *PFN_DNS_REG_CB_)(DWORD, void *, DNS_SVC_INST_ *);

typedef struct {
    ULONG Version;
    ULONG InterfaceIndex;
    const WCHAR *QueryName;
    PFN_DNS_BROWSE_CB_ pBrowseCallback;
    void *pQueryContext;
} DNS_SVC_BROWSE_REQ_;

typedef struct {
    ULONG Version;
    ULONG InterfaceIndex;
    DNS_SVC_INST_ *pServiceInstance;
    PFN_DNS_REG_CB_ pRegisterCompletionCallback;
    void *pQueryContext;
    HANDLE hCredentials;
    BOOL unicastEnabled;
} DNS_SVC_REG_REQ_;

typedef struct {
    WCHAR nameBuf[256];
    WORD wType;
    void *pSubscription;
    void *pWnfCallbackParams;
    ULONG stateNameData[2];
} MDNS_Q_HANDLE_;

typedef void (WINAPI *PFN_MDNS_CB_)(void *, MDNS_Q_HANDLE_ *, void *);

typedef struct {
    ULONG Version;
    ULONG ulRefCount;
    const WCHAR *Query;
    WORD QueryType;
    ULONG64 QueryOptions __attribute__((aligned(8)));
    ULONG InterfaceIndex;
    PFN_MDNS_CB_ pQueryCallback;
    void *pQueryContext;
    BOOL fAnswerReceived;
    ULONG ulResendCount;
} MDNS_Q_REQ_;

typedef void (WINAPI *PFN_DnsFree_)(void *, int);
static PFN_DnsFree_ pDnsFree;
static void (WINAPI *pDnsServiceFreeInstance)(DNS_SVC_INST_ *);

typedef struct {
    HANDLE ev_in;
    HANDLE ev_go;
    volatile DWORD tid;
    volatile LONG hits;
} DnsTermCtx;

static void WINAPI dns_reg_cb(DWORD st, void *ctx, DNS_SVC_INST_ *inst)
{
    (void)st;
    if (inst && pDnsServiceFreeInstance) pDnsServiceFreeInstance(inst);
    if (ctx) SetEvent((HANDLE)ctx);
}

static void WINAPI dns_browse_block_cb(DWORD st, void *ctx, void *recs)
{
    DnsTermCtx *c = (DnsTermCtx *)ctx;
    if (recs && pDnsFree) pDnsFree(recs, 1 /* DnsFreeRecordList */);
    if (st == 0 && InterlockedIncrement(&c->hits) == 1) {
        c->tid = GetCurrentThreadId();
        SetEvent(c->ev_in);
        WaitForSingleObject(c->ev_go, 5000);
    }
}

static void WINAPI dns_mdns_block_cb(void *ctx, MDNS_Q_HANDLE_ *h, void *res)
{
    (void)h; (void)res;
    DnsTermCtx *c = (DnsTermCtx *)ctx;
    if (InterlockedIncrement(&c->hits) == 1) {
        c->tid = GetCurrentThreadId();
        SetEvent(c->ev_in);
        WaitForSingleObject(c->ev_go, 5000);
    }
}

static void test_dnsapi_unwind(void)
{
    HMODULE h = LoadLibraryA("dnsapi.dll");
    CHECK(h != NULL, "LoadLibrary dnsapi");
    if (!h) return;
    DWORD (WINAPI *pReg)(DNS_SVC_REG_REQ_ *, DNS_SVC_CANCEL_ *) = (void *)GetProcAddress(h, "DnsServiceRegister");
    DWORD (WINAPI *pDeReg)(DNS_SVC_REG_REQ_ *, DNS_SVC_CANCEL_ *) = (void *)GetProcAddress(h, "DnsServiceDeRegister");
    LONG  (WINAPI *pBrowse)(DNS_SVC_BROWSE_REQ_ *, DNS_SVC_CANCEL_ *) = (void *)GetProcAddress(h, "DnsServiceBrowse");
    LONG  (WINAPI *pBrowseCancel)(DNS_SVC_CANCEL_ *) = (void *)GetProcAddress(h, "DnsServiceBrowseCancel");
    LONG  (WINAPI *pMdnsStart)(MDNS_Q_REQ_ *, MDNS_Q_HANDLE_ *) = (void *)GetProcAddress(h, "DnsStartMulticastQuery");
    LONG  (WINAPI *pMdnsStop)(MDNS_Q_HANDLE_ *) = (void *)GetProcAddress(h, "DnsStopMulticastQuery");
    pDnsFree = (PFN_DnsFree_)(void *)GetProcAddress(h, "DnsFree");
    pDnsServiceFreeInstance = (void *)GetProcAddress(h, "DnsServiceFreeInstance");
    HMODULE hnt = GetModuleHandleW(L"ntdll.dll");
    NTSTATUS (WINAPI *pNtTermThread)(HANDLE, LONG) = hnt ? (void *)GetProcAddress(hnt, "NtTerminateThread") : NULL;
    CHECK(pReg && pDeReg && pBrowse && pBrowseCancel && pMdnsStart && pMdnsStop && pDnsFree && pNtTermThread, "dnsapi exports");
    if (!pReg || !pBrowse || !pMdnsStart || !pNtTermThread) return;

    DWORD ip4 = 0x0100007Fu; /* 127.0.0.1 */
    WCHAR inst_name[] = L"h24b4svc._h24b4._tcp.local";
    WCHAR host_name[] = L"h24b4host.local";
    DNS_SVC_INST_ inst = { 0 };
    inst.pszInstanceName = inst_name;
    inst.pszHostName = host_name;
    inst.ip4Address = &ip4;
    inst.wPort = 8080;

    HANDLE ev_reg = CreateEventW(NULL, TRUE, FALSE, NULL);
    DNS_SVC_REG_REQ_ rreq = { 0 };
    rreq.Version = 1;
    rreq.pServiceInstance = &inst;
    rreq.pRegisterCompletionCallback = dns_reg_cb;
    rreq.pQueryContext = ev_reg;
    DNS_SVC_CANCEL_ rcan = { 0 };
    DWORD rr = pReg(&rreq, &rcan);
    CHECK(rr == 9506 /* DNS_REQUEST_PENDING */, "DnsServiceRegister=%lu", (unsigned long)rr);
    CHECK(WaitForSingleObject(ev_reg, 2000) == WAIT_OBJECT_0, "DnsServiceRegister completed");

    /* 2a. TerminateThread browse_worker_thread inside callback -> unwind_browse_end */
    HANDLE ev_in = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE ev_go = CreateEventW(NULL, TRUE, FALSE, NULL);
    DnsTermCtx bctx = { ev_in, ev_go, 0, 0 };
    DNS_SVC_BROWSE_REQ_ breq = { 0 };
    breq.Version = 1;
    breq.QueryName = L"_h24b4._tcp.local";
    breq.pBrowseCallback = dns_browse_block_cb;
    breq.pQueryContext = &bctx;
    DNS_SVC_CANCEL_ bcan = { 0 };
    LONG br = pBrowse(&breq, &bcan);
    CHECK(br == 9506, "DnsServiceBrowse=%ld", (long)br);
    CHECK(WaitForSingleObject(ev_in, 2000) == WAIT_OBJECT_0, "browse callback entered");
    if (bctx.tid) {
        HANDLE ht = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, bctx.tid);
        CHECK(ht != NULL, "OpenThread browse worker");
        if (ht) {
            CHECK(pNtTermThread(ht, 0) == 0, "NtTerminateThread browse worker");
            CHECK(WaitForSingleObject(ht, 2000) == WAIT_OBJECT_0, "browse worker ended");
            CloseHandle(ht);
        }
    }
    CHECK(pBrowseCancel(&bcan) == 0, "DnsServiceBrowseCancel post-terminate");

    /* 2b. TerminateThread mdns_query_worker_thread inside callback -> unwind_query_end */
    DnsTermCtx qctx = { ev_in, ev_go, 0, 0 };
    MDNS_Q_REQ_ qreq = { 0 };
    qreq.Version = 1;
    qreq.Query = L"_h24b4._tcp.local";
    qreq.QueryType = 12 /* DNS_TYPE_PTR */;
    qreq.pQueryCallback = dns_mdns_block_cb;
    qreq.pQueryContext = &qctx;
    MDNS_Q_HANDLE_ qh;
    memset(&qh, 0, sizeof qh);
    LONG qr = pMdnsStart(&qreq, &qh);
    CHECK(qr == 0, "DnsStartMulticastQuery=%ld", (long)qr);
    CHECK(WaitForSingleObject(ev_in, 2000) == WAIT_OBJECT_0, "mdns callback entered");
    if (qctx.tid) {
        HANDLE ht = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, qctx.tid);
        CHECK(ht != NULL, "OpenThread mdns worker");
        if (ht) {
            CHECK(pNtTermThread(ht, 0) == 0, "NtTerminateThread mdns worker");
            CHECK(WaitForSingleObject(ht, 2000) == WAIT_OBJECT_0, "mdns worker ended");
            CloseHandle(ht);
        }
    }
    CHECK(pMdnsStop(&qh) == 0, "DnsStopMulticastQuery post-terminate");

    /* Clean deregister (also drains retired browse/query ops) */
    ResetEvent(ev_reg);
    CHECK(pDeReg(&rreq, NULL) == 9506, "DnsServiceDeRegister");
    CHECK(WaitForSingleObject(ev_reg, 2000) == WAIT_OBJECT_0, "DnsServiceDeRegister completed");

    CloseHandle(ev_reg);
    CloseHandle(ev_in);
    CloseHandle(ev_go);
}

/* ============================================================================
 * 3. rtworkq: WQ_STANDARD, WQ_WINDOW, WQ_SERIAL host_ended via handover thread
 * ============================================================================ */
typedef struct RtwqCbVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetParameters)(void *, DWORD *, DWORD *);
    HRESULT (WINAPI *Invoke)(void *, void *);
} RtwqCbVtbl_;

typedef struct {
    const RtwqCbVtbl_ *lpVtbl;
    LONG refs;
    int mode; /* 0 = signal ev_in, 1 = signal ev_in & block on ev_go, 2 = raise SEH */
    HANDLE ev_in;
    HANDLE ev_go;
    volatile DWORD tid;
} RtwqTestCb;

static HRESULT WINAPI rcb_qi(void *p, const GUID *iid, void **out)
{
    (void)iid;
    if (!out) return E_POINTER;
    *out = p;
    InterlockedIncrement(&((RtwqTestCb *)p)->refs);
    return S_OK;
}
static ULONG WINAPI rcb_addref(void *p) { return (ULONG)InterlockedIncrement(&((RtwqTestCb *)p)->refs); }
static ULONG WINAPI rcb_release(void *p) { return (ULONG)InterlockedDecrement(&((RtwqTestCb *)p)->refs); }
static HRESULT WINAPI rcb_params(void *p, DWORD *f, DWORD *q) { (void)p; if (f) *f = 0; if (q) *q = 0; return S_OK; }
static HRESULT WINAPI rcb_invoke(void *p, void *res)
{
    (void)res;
    RtwqTestCb *c = (RtwqTestCb *)p;
    c->tid = GetCurrentThreadId();
    if (c->ev_in) SetEvent(c->ev_in);
    if (c->mode == 1 && c->ev_go) WaitForSingleObject(c->ev_go, 5000);
    else if (c->mode == 2) ExitThread(0);
    return S_OK;
}
static const RtwqCbVtbl_ g_rtwq_vtbl = { rcb_qi, rcb_addref, rcb_release, rcb_params, rcb_invoke };

static void test_rtworkq_unwind(void)
{
    HMODULE h = LoadLibraryA("rtworkq.dll");
    CHECK(h != NULL, "LoadLibrary rtworkq");
    if (!h) return;
    HRESULT (WINAPI *pStartup)(void) = (void *)GetProcAddress(h, "RtwqStartup");
    HRESULT (WINAPI *pShutdown)(void) = (void *)GetProcAddress(h, "RtwqShutdown");
    HRESULT (WINAPI *pAllocWQ)(DWORD, DWORD *) = (void *)GetProcAddress(h, "RtwqAllocateWorkQueue");
    HRESULT (WINAPI *pAllocSQ)(DWORD, DWORD *) = (void *)GetProcAddress(h, "RtwqAllocateSerialWorkQueue");
    HRESULT (WINAPI *pUnlockWQ)(DWORD) = (void *)GetProcAddress(h, "RtwqUnlockWorkQueue");
    HRESULT (WINAPI *pCreateRes)(void *, void *, void *, void **) = (void *)GetProcAddress(h, "RtwqCreateAsyncResult");
    HRESULT (WINAPI *pPutItem)(DWORD, LONG, void *) = (void *)GetProcAddress(h, "RtwqPutWorkItem");
    HMODULE hnt = GetModuleHandleW(L"ntdll.dll");
    NTSTATUS (WINAPI *pNtTermThread)(HANDLE, LONG) = hnt ? (void *)GetProcAddress(hnt, "NtTerminateThread") : NULL;
    CHECK(pStartup && pShutdown && pAllocWQ && pAllocSQ && pUnlockWQ && pCreateRes && pPutItem && pNtTermThread, "rtworkq exports");
    if (!pStartup || !pAllocWQ || !pAllocSQ || !pNtTermThread) return;

    CHECK(pStartup() == S_OK, "RtwqStartup");
    HANDLE ev_in = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE ev_done2 = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE ev_go = CreateEventW(NULL, TRUE, FALSE, NULL);

    /* 3a: WQ_STANDARD (0), 3b: WQ_WINDOW (1), 3c: WQ_SERIAL over WQ_MULTITHREADED (2) */
    for (int kind = 0; kind < 3; kind++) {
        DWORD q = 0, target = 0;
        if (kind == 0) CHECK(pAllocWQ(0, &q) == S_OK && q, "alloc WQ_STANDARD");
        else if (kind == 1) CHECK(pAllocWQ(1, &q) == S_OK && q, "alloc WQ_WINDOW");
        else {
            CHECK(pAllocWQ(2, &target) == S_OK && target, "alloc WQ_MT target");
            CHECK(pAllocSQ(target, &q) == S_OK && q, "alloc WQ_SERIAL");
        }
        RtwqTestCb cb1 = { &g_rtwq_vtbl, 1, 1, ev_in, ev_go, 0 };
        RtwqTestCb cb2 = { &g_rtwq_vtbl, 1, 0, ev_done2, NULL, 0 };
        void *r1 = NULL, *r2 = NULL;
        CHECK(pCreateRes(NULL, &cb1, NULL, &r1) == S_OK && r1, "create r1 kind=%d", kind);
        CHECK(pCreateRes(NULL, &cb2, NULL, &r2) == S_OK && r2, "create r2 kind=%d", kind);
        CHECK(pPutItem(q, 0, r1) == S_OK, "put r1 kind=%d", kind);
        CHECK(WaitForSingleObject(ev_in, 2000) == WAIT_OBJECT_0, "item 1 entered kind=%d", kind);
        CHECK(pPutItem(q, 0, r2) == S_OK, "put r2 kind=%d", kind);

        HANDLE ht = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, cb1.tid);
        CHECK(ht != NULL, "OpenThread rtwq worker kind=%d", kind);
        if (ht) {
            CHECK(pNtTermThread(ht, 0) == 0, "NtTerminateThread rtwq worker kind=%d", kind);
            CHECK(WaitForSingleObject(ht, 2000) == WAIT_OBJECT_0, "rtwq worker ended kind=%d", kind);
            CloseHandle(ht);
        }
        CHECK(WaitForSingleObject(ev_done2, 2500) == WAIT_OBJECT_0,
              "rtwq item 2 ran via handover helper kind=%d", kind);
        ((const RtwqCbVtbl_ *const *)r1)[0]->Release(r1);
        ((const RtwqCbVtbl_ *const *)r2)[0]->Release(r2);
        CHECK(pUnlockWQ(q) == S_OK, "unlock q kind=%d", kind);
        if (target) CHECK(pUnlockWQ(target) == S_OK, "unlock target");
    }

    CHECK(pShutdown() == S_OK, "RtwqShutdown");
    CloseHandle(ev_in);
    CloseHandle(ev_done2);
    CloseHandle(ev_go);
}

/* ============================================================================
 * 4. msacm32: acmDriverClose (close_undo) & acmDriverRemove (on_unwind)
 * ============================================================================ */
static HANDLE g_acm_in = NULL;
static HANDLE g_acm_go = NULL;
static volatile LONG g_acm_block_msg = 0;
static volatile LONG g_acm_seh_close = 0;

static LRESULT WINAPI test_acm_proc(DWORD_PTR id, HANDLE hadid, UINT msg, LPARAM l1, LPARAM l2)
{
    (void)hadid; (void)l2;
    switch (msg) {
    case 0x0001 /* DRV_LOAD */: return 1;
    case 0x0002 /* DRV_ENABLE */: return 1;
    case 0x0003 /* DRV_OPEN */: return id ? id : 0x1234;
    case 0x0004 /* DRV_CLOSE */:
        if (InterlockedCompareExchange(&g_acm_seh_close, 0, 1) == 1)
            RaiseException(EXC_H24B4, 0, 0, NULL);
        if (InterlockedCompareExchange(&g_acm_block_msg, 0, 4) == 4) {
            SetEvent(g_acm_in);
            WaitForSingleObject(g_acm_go, 5000);
        }
        return 1;
    case 0x0005 /* DRV_DISABLE */: return 1;
    case 0x0006 /* DRV_FREE */:
        if (InterlockedCompareExchange(&g_acm_block_msg, 0, 6) == 6) {
            SetEvent(g_acm_in);
            WaitForSingleObject(g_acm_go, 5000);
        }
        return 1;
    case 0x600A /* ACMDM_DRIVER_DETAILS */:
        if (l1) {
            /* minimal DRIVERDETAILSW: cbStruct already filled by caller; zero cFormatTags */
            DWORD *dd = (DWORD *)l1;
            dd[1] = 0x63647561; /* 'audc' */
            dd[5] = 0;          /* fdwSupport */
            dd[6] = 0;          /* cFormatTags */
        }
        return 0;
    default:
        return 0;
    }
}

static MMRESULT (WINAPI *pAcmDriverAddW)(HANDLE *, HINSTANCE, LPARAM, DWORD, DWORD);
static MMRESULT (WINAPI *pAcmDriverRemove)(HANDLE, DWORD);
static MMRESULT (WINAPI *pAcmDriverOpen)(HANDLE *, HANDLE, DWORD);
static MMRESULT (WINAPI *pAcmDriverClose)(HANDLE, DWORD);

static DWORD WINAPI acm_close_worker(void *arg) { return pAcmDriverClose((HANDLE)arg, 0); }
static DWORD WINAPI acm_remove_worker(void *arg) { return pAcmDriverRemove((HANDLE)arg, 0); }

static void test_msacm_unwind(void)
{
    HMODULE h = LoadLibraryA("msacm32.dll");
    CHECK(h != NULL, "LoadLibrary msacm32");
    if (!h) return;
    pAcmDriverAddW   = (void *)GetProcAddress(h, "acmDriverAddW");
    pAcmDriverRemove = (void *)GetProcAddress(h, "acmDriverRemove");
    pAcmDriverOpen   = (void *)GetProcAddress(h, "acmDriverOpen");
    pAcmDriverClose  = (void *)GetProcAddress(h, "acmDriverClose");
    CHECK(pAcmDriverAddW && pAcmDriverRemove && pAcmDriverOpen && pAcmDriverClose, "msacm32 exports");
    if (!pAcmDriverAddW) return;

    g_acm_in = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_acm_go = CreateEventW(NULL, TRUE, FALSE, NULL);

    /* 4a: TerminateThread inside acmDriverClose DRV_CLOSE -> close_undo retires OpenDrv & drops fd->opens */
    HANDLE hadid = NULL, had = NULL;
    MMRESULT mr = pAcmDriverAddW(&hadid, GetModuleHandleW(NULL), (LPARAM)test_acm_proc, 0, 3 /* ACM_DRIVERADDF_FUNCTION */);
    CHECK(mr == 0 && hadid != NULL, "acmDriverAddW=%u", (unsigned)mr);
    if (mr == 0 && hadid) {
        mr = pAcmDriverOpen(&had, hadid, 0);
        CHECK(mr == 0 && had != NULL, "acmDriverOpen=%u", (unsigned)mr);
        if (mr == 0 && had) {
            InterlockedExchange(&g_acm_block_msg, 4);
            HANDLE th = CreateThread(NULL, 0, acm_close_worker, had, 0, NULL);
            CHECK(WaitForSingleObject(g_acm_in, 2000) == WAIT_OBJECT_0, "DRV_CLOSE entered");
            CHECK(TerminateThread(th, 0) != 0, "TerminateThread acmDriverClose");
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "acmDriverClose worker ended");
            CloseHandle(th);
            /* Retired OpenDrv must be treated as invalid handle AND fd->opens must be 0 so Remove succeeds */
            CHECK(pAcmDriverClose(had, 0) == MMSYSERR_INVALHANDLE, "acmDriverClose on retired handle -> INVALHANDLE");
        }
        /* 4b: TerminateThread inside acmDriverRemove DRV_FREE -> on_unwind clears remover/removes */
        InterlockedExchange(&g_acm_block_msg, 6);
        HANDLE th2 = CreateThread(NULL, 0, acm_remove_worker, hadid, 0, NULL);
        CHECK(WaitForSingleObject(g_acm_in, 2000) == WAIT_OBJECT_0, "DRV_FREE entered");
        CHECK(TerminateThread(th2, 0) != 0, "TerminateThread acmDriverRemove");
        CHECK(WaitForSingleObject(th2, 2000) == WAIT_OBJECT_0, "acmDriverRemove worker ended");
        CloseHandle(th2);
        /* Subsequent acmDriverRemove must not hang (remover was cleared by on_unwind) */
        CHECK(pAcmDriverRemove(hadid, 0) == 0, "acmDriverRemove after terminated remove");
    }

    /* 4c: SEH unwind out of acmDriverClose DRV_CLOSE */
    hadid = NULL; had = NULL;
    mr = pAcmDriverAddW(&hadid, GetModuleHandleW(NULL), (LPARAM)test_acm_proc, 0, 3);
    CHECK(mr == 0 && hadid != NULL, "acmDriverAddW SEH=%u", (unsigned)mr);
    if (mr == 0 && hadid) {
        mr = pAcmDriverOpen(&had, hadid, 0);
        CHECK(mr == 0 && had != NULL, "acmDriverOpen SEH=%u", (unsigned)mr);
        if (mr == 0 && had) {
            g_seh_tid = GetCurrentThreadId();
            g_seh_code = 0;
            int caught = 0;
            if (setjmp(g_seh_jb) == 0) {
                InterlockedExchange(&g_seh_armed, 1);
                InterlockedExchange(&g_acm_seh_close, 1);
                pAcmDriverClose(had, 0);
                InterlockedExchange(&g_seh_armed, 0);
            } else {
                caught = 1;
            }
            CHECK(caught == 1 && g_seh_code == EXC_H24B4, "acmDriverClose SEH unwind");
        }
        CHECK(pAcmDriverRemove(hadid, 0) == 0, "acmDriverRemove after SEH close");
    }

    CloseHandle(g_acm_in);
    CloseHandle(g_acm_go);
}

/* ============================================================================
 * 5. kernel32 FLS: FlsFree fls_free_finish
 * ============================================================================ */
static HANDLE g_fls_in = NULL;
static HANDLE g_fls_go = NULL;
static volatile LONG g_fls_mode = 0; /* 1 = block, 2 = SEH */

static void WINAPI test_fls_cb(void *val)
{
    (void)val;
    LONG m = InterlockedCompareExchange(&g_fls_mode, 0, 1);
    if (m == 1) {
        SetEvent(g_fls_in);
        WaitForSingleObject(g_fls_go, 5000);
        return;
    }
    if (InterlockedCompareExchange(&g_fls_mode, 0, 2) == 2)
        RaiseException(EXC_H24B4, 0, 0, NULL);
}

static DWORD WINAPI fls_free_worker(void *arg)
{
    DWORD slot = (DWORD)(uintptr_t)arg;
    FlsFree(slot);
    return 0;
}

static void test_fls_unwind(void)
{
    g_fls_in = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_fls_go = CreateEventW(NULL, TRUE, FALSE, NULL);

    /* TerminateThread inside FlsFree callback -> fls_free_finish clears FLS_CB_FREEING_ & retires ctx */
    for (int i = 0; i < 4; i++) {
        DWORD slot = FlsAlloc(test_fls_cb);
        CHECK(slot != FLS_OUT_OF_INDEXES, "FlsAlloc iter %d", i);
        CHECK(FlsSetValue(slot, (void *)(uintptr_t)(0x100 + i)), "FlsSetValue");
        InterlockedExchange(&g_fls_mode, 1);
        HANDLE th = CreateThread(NULL, 0, fls_free_worker, (void *)(uintptr_t)slot, 0, NULL);
        CHECK(WaitForSingleObject(g_fls_in, 2000) == WAIT_OBJECT_0, "FlsFree cb entered iter %d", i);
        CHECK(TerminateThread(th, 0) != 0, "TerminateThread FlsFree iter %d", i);
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "FlsFree worker ended");
        CloseHandle(th);
        /* Slot must no longer be stuck in FLS_CB_FREEING_: FlsFree(slot) must fail with INVALID_PARAMETER */
        SetLastError(0);
        CHECK(!FlsFree(slot) && GetLastError() == ERROR_INVALID_PARAMETER,
              "FLS slot cleared after TerminateThread iter %d (err=%lu)", i, (unsigned long)GetLastError());
    }

    /* SEH unwind out of FlsFree callback + drain retired ctxs */
    DWORD slot = FlsAlloc(test_fls_cb);
    CHECK(slot != FLS_OUT_OF_INDEXES, "FlsAlloc SEH");
    CHECK(FlsSetValue(slot, (void *)(uintptr_t)0x300), "FlsSetValue SEH");
    g_seh_tid = GetCurrentThreadId();
    g_seh_code = 0;
    int caught = 0;
    if (setjmp(g_seh_jb) == 0) {
        InterlockedExchange(&g_seh_armed, 1);
        InterlockedExchange(&g_fls_mode, 2);
        FlsFree(slot);
        InterlockedExchange(&g_seh_armed, 0);
    } else {
        caught = 1;
    }
    CHECK(caught == 1 && g_seh_code == EXC_H24B4, "FlsFree SEH unwind");
    DWORD slot2 = FlsAlloc(NULL);
    CHECK(slot2 != FLS_OUT_OF_INDEXES && FlsFree(slot2), "FlsAlloc/FlsFree post-terminate drain");

    CloseHandle(g_fls_in);
    CloseHandle(g_fls_go);
}

/* ============================================================================
 * 6. kernel32 mailslot: mailslot_sync_undo
 * ============================================================================ */
typedef struct {
    HANDLE slot;
    HANDLE ev_go;
} MailslotCtx;

static DWORD WINAPI mailslot_read_worker(void *arg)
{
    MailslotCtx *c = (MailslotCtx *)arg;
    BYTE buf[64];
    DWORD got = 0;
    SetEvent(c->ev_go);
    ReadFile(c->slot, buf, sizeof buf, &got, NULL);
    return 0;
}

static void test_mailslot_unwind(void)
{
    WCHAR name[128];
    DWORD pid = GetCurrentProcessId();
    HANDLE ev_go = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (int i = 0; i < 4; i++) {
        swprintf(name, 128, L"\\\\.\\mailslot\\h24_b4_%lu_%d", (unsigned long)pid, i);
        HANDLE ms = CreateMailslotW(name, 0, MAILSLOT_WAIT_FOREVER, NULL);
        CHECK(ms != INVALID_HANDLE_VALUE, "CreateMailslotW iter %d", i);
        if (ms == INVALID_HANDLE_VALUE) continue;
        MailslotCtx mc = { ms, ev_go };
        HANDLE th = CreateThread(NULL, 0, mailslot_read_worker, &mc, 0, NULL);
        CHECK(WaitForSingleObject(ev_go, 2000) == WAIT_OBJECT_0, "mailslot worker started");
        Sleep(20); /* let worker enter futex wait inside mailslot_read_core */
        CHECK(TerminateThread(th, 0) != 0, "TerminateThread mailslot reader iter %d", i);
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "mailslot reader ended");
        CloseHandle(th);
        CHECK(CloseHandle(ms), "CloseHandle mailslot iter %d", i);
    }
    /* Fresh mailslot write + read still works cleanly */
    swprintf(name, 128, L"\\\\.\\mailslot\\h24_b4_ok_%lu", (unsigned long)pid);
    HANDLE ms = CreateMailslotW(name, 0, 500, NULL);
    CHECK(ms != INVALID_HANDLE_VALUE, "CreateMailslotW post-terminate");
    if (ms != INVALID_HANDLE_VALUE) {
        HANDLE cli = CreateFileW(name, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW mailslot client");
        if (cli != INVALID_HANDLE_VALUE) {
            DWORD wr = 0, rd = 0;
            char out[8] = "b4ok", in[8] = { 0 };
            CHECK(WriteFile(cli, out, 4, &wr, NULL) && wr == 4, "WriteFile mailslot");
            CHECK(ReadFile(ms, in, sizeof in, &rd, NULL) && rd == 4 && memcmp(in, "b4ok", 4) == 0, "ReadFile mailslot");
            CloseHandle(cli);
        }
        CloseHandle(ms);
    }
    CloseHandle(ev_go);
}

/* ============================================================================
 * 7. crypt32_ext LRU: I_CryptWalkAllLruCacheEntries walk_undo
 * ============================================================================ */
typedef struct {
    DWORD dwFlags;
    void *pfnHash;
    void (WINAPI *pfnOnRemoval)(void *, void *);
    DWORD cBuckets;
    DWORD cMaxEntries;
} LRU_CFG_;

typedef struct { DWORD cbData; BYTE *pbData; } LRU_BLOB_;

static BOOL  (WINAPI *pCreateLruCache)(const LRU_CFG_ *, void **);
static BOOL  (WINAPI *pCreateLruEntry)(void *, const LRU_BLOB_ *, void *, void **);
static BOOL  (WINAPI *pInsertLruEntry)(void *, void *);
static void  (WINAPI *pRemoveLruEntry)(void *, DWORD, void *);
static void  (WINAPI *pReleaseLruEntry)(void *);
static void *(WINAPI *pGetLruEntryData)(void *);
static void  (WINAPI *pWalkAllLru)(void *, BOOL (WINAPI *)(void *, void *), void *);
static void *(WINAPI *pFreeLruCache)(void *, DWORD, void *);

typedef struct {
    void *cache;
    HANDLE ev_in;
    HANDLE ev_go;
    int do_seh;
} LruWalkCtx;

static BOOL WINAPI lru_walk_cb(void *data, void *arg)
{
    (void)data;
    LruWalkCtx *c = (LruWalkCtx *)arg;
    if (c->do_seh) {
        RaiseException(EXC_H24B4, 0, 0, NULL);
        return TRUE;
    }
    SetEvent(c->ev_in);
    WaitForSingleObject(c->ev_go, 5000);
    return TRUE;
}

static DWORD WINAPI lru_walk_worker(void *arg)
{
    LruWalkCtx *c = (LruWalkCtx *)arg;
    pWalkAllLru(c->cache, lru_walk_cb, c);
    return 0;
}

static void test_crypt32_lru_unwind(void)
{
    HMODULE h = LoadLibraryA("crypt32.dll");
    CHECK(h != NULL, "LoadLibrary crypt32");
    if (!h) return;
    pCreateLruCache  = (void *)GetProcAddress(h, "I_CryptCreateLruCache");
    pCreateLruEntry  = (void *)GetProcAddress(h, "I_CryptCreateLruEntry");
    pInsertLruEntry  = (void *)GetProcAddress(h, "I_CryptInsertLruEntry");
    pRemoveLruEntry  = (void *)GetProcAddress(h, "I_CryptRemoveLruEntry");
    pReleaseLruEntry = (void *)GetProcAddress(h, "I_CryptReleaseLruEntry");
    pGetLruEntryData = (void *)GetProcAddress(h, "I_CryptGetLruEntryData");
    pWalkAllLru      = (void *)GetProcAddress(h, "I_CryptWalkAllLruCacheEntries");
    pFreeLruCache    = (void *)GetProcAddress(h, "I_CryptFreeLruCache");
    CHECK(pCreateLruCache && pCreateLruEntry && pInsertLruEntry && pRemoveLruEntry &&
          pReleaseLruEntry && pGetLruEntryData && pWalkAllLru && pFreeLruCache, "crypt32 LRU exports");
    if (!pCreateLruCache || !pWalkAllLru) return;

    HANDLE ev_in = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE ev_go = CreateEventW(NULL, TRUE, FALSE, NULL);

    LRU_CFG_ cfg = { 0, NULL, NULL, 16, 64 };
    void *cache = NULL;
    CHECK(pCreateLruCache(&cfg, &cache) && cache != NULL, "I_CryptCreateLruCache");
    if (cache) {
        BYTE k1[4] = { 1, 2, 3, 4 };
        BYTE k2[4] = { 5, 6, 7, 8 };
        LRU_BLOB_ b1 = { 4, k1 }, b2 = { 4, k2 };
        void *e1 = NULL, *e2 = NULL;
        CHECK(pCreateLruEntry(cache, &b1, (void *)(uintptr_t)0xAA01, &e1) && e1, "create e1");
        CHECK(pCreateLruEntry(cache, &b2, (void *)(uintptr_t)0xAA02, &e2) && e2, "create e2");
        CHECK(pInsertLruEntry(e1, NULL) && pInsertLruEntry(e2, NULL), "insert e1/e2");
        /* Drop caller refs so only cache holds them */
        pReleaseLruEntry(e1);
        pReleaseLruEntry(e2);

        LruWalkCtx wc = { cache, ev_in, ev_go, 0 };
        HANDLE th = CreateThread(NULL, 0, lru_walk_worker, &wc, 0, NULL);
        CHECK(WaitForSingleObject(ev_in, 2000) == WAIT_OBJECT_0, "LRU walk entered cb");
        /* Remove both entries while walker holds their last refs, then TerminateThread walker */
        pRemoveLruEntry(e1, 1, NULL);
        pRemoveLruEntry(e2, 1, NULL);
        CHECK(TerminateThread(th, 0) != 0, "TerminateThread LRU walker");
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "LRU walker ended");
        CloseHandle(th);
        /* Retired entries must report dead (NULL data) and not crash on Release/FreeLruCache */
        CHECK(pGetLruEntryData(e1) == NULL && pGetLruEntryData(e2) == NULL, "retired LRU entries dead");

        /* SEH unwind out of I_CryptWalkAllLruCacheEntries */
        void *e3 = NULL;
        CHECK(pCreateLruEntry(cache, &b1, (void *)(uintptr_t)0xBB03, &e3) && e3, "create e3");
        CHECK(pInsertLruEntry(e3, NULL), "insert e3");
        pReleaseLruEntry(e3);
        LruWalkCtx sc = { cache, NULL, NULL, 1 };
        g_seh_tid = GetCurrentThreadId();
        g_seh_code = 0;
        int caught = 0;
        if (setjmp(g_seh_jb) == 0) {
            InterlockedExchange(&g_seh_armed, 1);
            pWalkAllLru(cache, lru_walk_cb, &sc);
            InterlockedExchange(&g_seh_armed, 0);
        } else {
            caught = 1;
        }
        CHECK(caught == 1 && g_seh_code == EXC_H24B4, "LRU walk SEH unwind");
        pFreeLruCache(cache, 1, NULL);
    }

    CloseHandle(ev_in);
    CloseHandle(ev_go);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    PVOID veh = AddVectoredExceptionHandler(1, h24b4_veh);
    HANDLE churn = CreateThread(NULL, 0, heap_churn_thread, NULL, 0, NULL);

    test_dpa_dsa_unwind();
    test_dnsapi_unwind();
    test_rtworkq_unwind();
    test_msacm_unwind();
    test_fls_unwind();
    test_mailslot_unwind();
    test_crypt32_lru_unwind();

    InterlockedExchange(&g_churn_stop, 1);
    if (churn) { WaitForSingleObject(churn, 2000); CloseHandle(churn); }
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails == 0)
        printf("TEST_H24_UNWIND_B4_1440 OK (%d checks)\n", g_checks);
    else
        printf("TEST_H24_UNWIND_B4_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return g_fails ? 1 : 0;
}
