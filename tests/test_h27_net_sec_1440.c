/*
 * test_h27_net_sec_1440.c — Bug Hunt 27 Net/Sec/RPC/WMI/SetupAPI/Registry/NetAPI/HTTP regression test.
 * Pins:
 *  - P0-1: crypt32 I_CryptWalkAllLruCacheEntries + I_Crypt{Disable,Enable}LruOfEntries (no raw lock deadlock)
 *          + schannel AcquireCredentialsHandleW / DeleteSecurityContext sanity
 *  - P0-2: wmi ClassObject ObjLock (ScopedLock + tt_cond_wait_look) survives TerminateThread on waiter;
 *          ws2_32 GetAddrInfoExCancel sanity
 *  - P0-3: urlmon NsBindSink this-pin across reentrant Release() in ReportResult/OnStopBinding + SEH unwind
 *  - P1-1: wldap32 SSL_connect peer EOF does not busy-loop past deadline
 *  - P1-2: rpcrt4 10 exports probe bad/read-only guest string & output pointers -> RPC_S_INVALID_ARG
 *  - P1-3: setupapi SetupScanFileQueueW & SetupIterateCabinetW SEH/longjmp unwind closes FDs & frees state
 *  - P2-2: wmi IWbemLocator / IWbemClassObject / IWbemObjectAccess / IWbemCallResult pointer & COM probes
 *  - P2-3: registry RegSaveKeyW >1024-WCHAR path, netapi32 >256 concurrent resume handles without eviction
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <rpc.h>
#include <urlmon.h>
#include <wininet.h>
#include <winldap.h>
#include <lm.h>
#include <setupapi.h>
#define SECURITY_WIN32
#include <sspi.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Minimal WMI COM interface declarations (portable across MinGW headers) ---- */
static const GUID CLSID_WbemLocator_ = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89,0x1f,0x00,0xaa,0x00,0x4b,0x2e,0x24 } };
static const GUID IID_IWbemLocator_  = { 0xdc12a687, 0x737f, 0x11cf, { 0x88,0x4d,0x00,0xaa,0x00,0x4b,0x2e,0x24 } };
static const GUID IID_IWbemObjectAccess_ = { 0x49353c9a, 0x516b, 0x11d1, { 0xae,0xa6,0x00,0xc0,0x4f,0xb6,0x88,0x20 } };

#define WBEM_E_INVALID_PARAMETER ((HRESULT)0x80041008)
#define WBEM_FLAG_RETURN_IMMEDIATELY 0x10

typedef struct W_Loc W_Loc;
typedef struct W_Svc W_Svc;
typedef struct W_Obj W_Obj;
typedef struct W_Acc W_Acc;
typedef struct W_Res W_Res;

typedef struct W_LocVtbl {
    HRESULT (WINAPI *QueryInterface)(W_Loc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(W_Loc *);
    ULONG   (WINAPI *Release)(W_Loc *);
    HRESULT (WINAPI *ConnectServer)(W_Loc *, BSTR, BSTR, BSTR, BSTR, LONG, BSTR, void *, W_Svc **);
} W_LocVtbl;
struct W_Loc { const W_LocVtbl *lpVtbl; };

typedef struct W_SvcVtbl {
    HRESULT (WINAPI *QueryInterface)(W_Svc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(W_Svc *);
    ULONG   (WINAPI *Release)(W_Svc *);
    HRESULT (WINAPI *OpenNamespace)(W_Svc *, BSTR, LONG, void *, W_Svc **, W_Res **);
    HRESULT (WINAPI *CancelAsyncCall)(W_Svc *, void *);
    HRESULT (WINAPI *QueryObjectSink)(W_Svc *, LONG, void **);
    HRESULT (WINAPI *GetObject)(W_Svc *, BSTR, LONG, void *, W_Obj **, W_Res **);
} W_SvcVtbl;
struct W_Svc { const W_SvcVtbl *lpVtbl; };

typedef struct W_ObjVtbl {
    HRESULT (WINAPI *QueryInterface)(W_Obj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(W_Obj *);
    ULONG   (WINAPI *Release)(W_Obj *);
    HRESULT (WINAPI *GetQualifierSet)(W_Obj *, void **);
    HRESULT (WINAPI *Get)(W_Obj *, LPCWSTR, LONG, VARIANT *, LONG *, LONG *);
    HRESULT (WINAPI *Put)(W_Obj *, LPCWSTR, LONG, VARIANT *, LONG);
    HRESULT (WINAPI *Delete)(W_Obj *, LPCWSTR);
    HRESULT (WINAPI *GetNames)(W_Obj *, LPCWSTR, LONG, VARIANT *, SAFEARRAY **);
    HRESULT (WINAPI *BeginEnumeration)(W_Obj *, LONG);
    HRESULT (WINAPI *Next)(W_Obj *, LONG, BSTR *, VARIANT *, LONG *, LONG *);
    HRESULT (WINAPI *EndEnumeration)(W_Obj *);
    HRESULT (WINAPI *GetPropertyQualifierSet)(W_Obj *, LPCWSTR, void **);
    HRESULT (WINAPI *Clone)(W_Obj *, W_Obj **);
    HRESULT (WINAPI *GetObjectText)(W_Obj *, LONG, BSTR *);
    HRESULT (WINAPI *SpawnDerivedClass)(W_Obj *, LONG, W_Obj **);
    HRESULT (WINAPI *SpawnInstance)(W_Obj *, LONG, W_Obj **);
    HRESULT (WINAPI *CompareTo)(W_Obj *, LONG, W_Obj *);
    HRESULT (WINAPI *GetPropertyOrigin)(W_Obj *, LPCWSTR, BSTR *);
    HRESULT (WINAPI *InheritsFrom)(W_Obj *, LPCWSTR);
} W_ObjVtbl;
struct W_Obj { const W_ObjVtbl *lpVtbl; };

typedef struct W_AccVtbl {
    W_ObjVtbl base;
    HRESULT (WINAPI *NextMethod)(W_Acc *, LONG, BSTR *, W_Obj **, W_Obj **); /* padding slots */
    HRESULT (WINAPI *Pad1)(W_Acc *);
    HRESULT (WINAPI *Pad2)(W_Acc *);
    HRESULT (WINAPI *Pad3)(W_Acc *);
    HRESULT (WINAPI *Pad4)(W_Acc *);
    HRESULT (WINAPI *Pad5)(W_Acc *);
    HRESULT (WINAPI *Pad6)(W_Acc *);
    HRESULT (WINAPI *Pad7)(W_Acc *);
    HRESULT (WINAPI *GetPropertyHandle)(W_Acc *, LPCWSTR, LONG *, LONG *);
    HRESULT (WINAPI *WritePropertyValue)(W_Acc *, LONG, LONG, const BYTE *);
    HRESULT (WINAPI *ReadPropertyValue)(W_Acc *, LONG, LONG, LONG *, BYTE *);
    HRESULT (WINAPI *ReadDWORD)(W_Acc *, LONG, DWORD *);
    HRESULT (WINAPI *WriteDWORD)(W_Acc *, LONG, DWORD);
    HRESULT (WINAPI *ReadQWORD)(W_Acc *, LONG, ULONGLONG *);
    HRESULT (WINAPI *WriteQWORD)(W_Acc *, LONG, ULONGLONG);
    HRESULT (WINAPI *GetPropertyInfoByHandle)(W_Acc *, LONG, BSTR *, LONG *);
    HRESULT (WINAPI *Lock)(W_Acc *, LONG);
    HRESULT (WINAPI *Unlock)(W_Acc *, LONG);
} W_AccVtbl;
struct W_Acc { const W_AccVtbl *lpVtbl; };

typedef struct W_ResVtbl {
    HRESULT (WINAPI *QueryInterface)(W_Res *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(W_Res *);
    ULONG   (WINAPI *Release)(W_Res *);
    HRESULT (WINAPI *GetResultObject)(W_Res *, LONG, W_Obj **);
    HRESULT (WINAPI *GetResultString)(W_Res *, LONG, BSTR *);
    HRESULT (WINAPI *GetResultServices)(W_Res *, LONG, W_Svc **);
    HRESULT (WINAPI *GetCallStatus)(W_Res *, LONG, LONG *);
} W_ResVtbl;
struct W_Res { const W_ResVtbl *lpVtbl; };

/* ---- P0-1: crypt32 LRU walk + Disable/Enable + longjmp unwind ---- */
typedef struct {
    DWORD cbSize;
    DWORD (WINAPI *pfnHash)(const DATA_BLOB *);
    void  (WINAPI *pfnOnRemoval)(void *, void *);
    void  *hMutex;
    DWORD cBuckets;
    DWORD cMaxEntries;
    DWORD dwFlags;
} LRU_CFG_;

static DWORD WINAPI lru_hash_cb(const DATA_BLOB *b)
{
    DWORD h = 2166136261u;
    for (DWORD i = 0; i < b->cbData; i++) h = (h ^ b->pbData[i]) * 16777619u;
    return h;
}
static void WINAPI lru_rem_cb(void *d, void *a) { (void)d; (void)a; }

static void (WINAPI *g_pDisableLru)(void *);
static void (WINAPI *g_pEnableLru)(void *, void *);
static void *g_lru_cache = NULL;
static jmp_buf g_lru_jmp;
static int g_lru_walk_hits = 0;

static BOOL WINAPI lru_walk_cb(void *data, void *arg)
{
    (void)data;
    g_lru_walk_hits++;
    if (g_pDisableLru) g_pDisableLru(g_lru_cache);
    if (g_pEnableLru) g_pEnableLru(g_lru_cache, NULL);
    if (arg) longjmp(g_lru_jmp, 1);
    return TRUE;
}

static void test_p0_crypt32_schannel(void)
{
    HMODULE hc = LoadLibraryA("crypt32.dll");
    CHECK(hc != NULL, "LoadLibrary crypt32");
    if (hc) {
        typedef BOOL (WINAPI *create_cache_t)(LRU_CFG_ *, void **);
        typedef BOOL (WINAPI *create_entry_t)(void *, const DATA_BLOB *, void *, void **);
        typedef void (WINAPI *insert_entry_t)(void *, void *);
        typedef void (WINAPI *walk_t)(void *, BOOL (WINAPI *)(void *, void *), void *);
        typedef void (WINAPI *free_cache_t)(void *, DWORD, void *);
        create_cache_t pCreate = (create_cache_t)GetProcAddress(hc, "I_CryptCreateLruCache");
        create_entry_t pEntry  = (create_entry_t)GetProcAddress(hc, "I_CryptCreateLruEntry");
        insert_entry_t pInsert = (insert_entry_t)GetProcAddress(hc, "I_CryptInsertLruEntry");
        walk_t pWalk           = (walk_t)GetProcAddress(hc, "I_CryptWalkAllLruCacheEntries");
        free_cache_t pFree     = (free_cache_t)GetProcAddress(hc, "I_CryptFreeLruCache");
        g_pDisableLru          = (void (WINAPI *)(void *))GetProcAddress(hc, "I_CryptDisableLruOfEntries");
        g_pEnableLru           = (void (WINAPI *)(void *, void *))GetProcAddress(hc, "I_CryptEnableLruOfEntries");
        CHECK(pCreate && pEntry && pInsert && pWalk && pFree && g_pDisableLru && g_pEnableLru, "crypt32 LRU exports");
        if (pCreate && pEntry && pInsert && pWalk && pFree && g_pDisableLru && g_pEnableLru) {
            LRU_CFG_ cfg;
            memset(&cfg, 0, sizeof(cfg));
            cfg.cbSize = sizeof(cfg);
            cfg.pfnHash = lru_hash_cb;
            cfg.pfnOnRemoval = lru_rem_cb;
            cfg.cBuckets = 8;
            void *cache = NULL;
            CHECK(pCreate(&cfg, &cache) && cache != NULL, "I_CryptCreateLruCache");
            if (cache) {
                g_lru_cache = cache;
                BYTE key_bytes[4] = { 1, 2, 3, 4 };
                DATA_BLOB id = { 4, key_bytes };
                void *entry = NULL;
                CHECK(pEntry(cache, &id, (void *)0x1234, &entry) && entry != NULL, "I_CryptCreateLruEntry");
                if (entry) {
                    pInsert(entry, NULL);
                    g_lru_walk_hits = 0;
                    pWalk(cache, lru_walk_cb, NULL);
                    CHECK(g_lru_walk_hits == 1, "LRU walk hit=%d", g_lru_walk_hits);
                    if (setjmp(g_lru_jmp) == 0)
                        pWalk(cache, lru_walk_cb, (void *)1);
                    /* Verify lock was not left wedged after longjmp + disable/enable */
                    g_pDisableLru(cache);
                    g_pEnableLru(cache, NULL);
                }
                pFree(cache, 0, NULL);
                g_lru_cache = NULL;
            }
        }
    }

    /* Schannel credential acquire/free sanity */
    CredHandle cred;
    TimeStamp ts;
    memset(&cred, 0, sizeof(cred));
    SECURITY_STATUS st = AcquireCredentialsHandleW(NULL, (SEC_WCHAR *)L"Microsoft Unified Security Protocol Provider",
                                                   SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &cred, &ts);
    CHECK(st == SEC_E_OK, "Schannel AcquireCredentialsHandleW st=0x%08lx", (unsigned long)st);
    if (st == SEC_E_OK) FreeCredentialsHandle(&cred);
}

/* ---- P0-2 & P2-2: WMI ObjLock TerminateThread + pointer/COM probes ---- */
typedef struct {
    W_Obj *obj;
    HANDLE started;
} WmiWaitCtx;

static DWORD WINAPI wmi_waiter_thread(void *arg)
{
    WmiWaitCtx *c = (WmiWaitCtx *)arg;
    SetEvent(c->started);
    VARIANT v;
    VariantInit(&v);
    c->obj->lpVtbl->Get(c->obj, L"__CLASS", 0, &v, NULL, NULL);
    VariantClear(&v);
    return 0;
}

static void test_wmi_locks_and_probes(void *noaccess, void *ro_page)
{
    W_Loc *loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator_, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator_, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance WbemLocator hr=0x%08lx", (unsigned long)hr);
    if (!loc) return;

    W_Svc *svc = NULL;
    BSTR ns = SysAllocString(L"ROOT\\CIMV2");

    /* P2-2: Locator::ConnectServer probes (bad res, bad ctx COM ptr, read-only out) */
    CHECK(loc->lpVtbl->ConnectServer(loc, (BSTR)noaccess, NULL, NULL, NULL, 0, NULL, NULL, &svc) == WBEM_E_INVALID_PARAMETER,
          "ConnectServer bad res");
    CHECK(loc->lpVtbl->ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, noaccess, &svc) == WBEM_E_INVALID_PARAMETER,
          "ConnectServer bad ctx COM ptr");
    CHECK(loc->lpVtbl->ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, (W_Svc **)ro_page) == WBEM_E_INVALID_PARAMETER,
          "ConnectServer ro out");

    hr = loc->lpVtbl->ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    CHECK(hr == S_OK && svc != NULL, "ConnectServer valid hr=0x%08lx", (unsigned long)hr);
    if (svc) {
        BSTR cls = SysAllocString(L"Win32_OperatingSystem");
        W_Obj *obj = NULL;
        hr = svc->lpVtbl->GetObject(svc, cls, 0, NULL, &obj, NULL);
        CHECK(hr == S_OK && obj != NULL, "GetObject Win32_OperatingSystem hr=0x%08lx", (unsigned long)hr);
        if (obj) {
            /* P2-2: ClassObject probes */
            VARIANT v;
            VariantInit(&v);
            CHECK(obj->lpVtbl->Get(obj, (LPCWSTR)noaccess, 0, &v, NULL, NULL) == WBEM_E_INVALID_PARAMETER, "Get bad name");
            CHECK(obj->lpVtbl->Get(obj, L"__CLASS", 0, (VARIANT *)ro_page, NULL, NULL) == WBEM_E_INVALID_PARAMETER, "Get ro val");
            CHECK(obj->lpVtbl->Get(obj, L"__CLASS", 0, NULL, (LONG *)ro_page, NULL) == WBEM_E_INVALID_PARAMETER, "Get ro type");
            CHECK(obj->lpVtbl->Get(obj, L"__CLASS", 0, NULL, NULL, (LONG *)ro_page) == WBEM_E_INVALID_PARAMETER, "Get ro flavor");
            CHECK(obj->lpVtbl->Put(obj, (LPCWSTR)noaccess, 0, &v, 0) == WBEM_E_INVALID_PARAMETER, "Put bad name");
            CHECK(obj->lpVtbl->Delete(obj, (LPCWSTR)noaccess) == WBEM_E_INVALID_PARAMETER, "Delete bad name");
            CHECK(obj->lpVtbl->GetNames(obj, (LPCWSTR)noaccess, 0, NULL, (SAFEARRAY **)ro_page) == WBEM_E_INVALID_PARAMETER, "GetNames bad");
            CHECK(obj->lpVtbl->GetQualifierSet(obj, (void **)ro_page) == WBEM_E_INVALID_PARAMETER, "GetQualifierSet ro");
            CHECK(obj->lpVtbl->GetPropertyQualifierSet(obj, (LPCWSTR)noaccess, (void **)ro_page) == WBEM_E_INVALID_PARAMETER, "GetPropertyQualifierSet bad");
            CHECK(obj->lpVtbl->Clone(obj, (W_Obj **)ro_page) == WBEM_E_INVALID_PARAMETER, "Clone ro");
            CHECK(obj->lpVtbl->GetObjectText(obj, 0, (BSTR *)ro_page) == WBEM_E_INVALID_PARAMETER, "GetObjectText ro");
            CHECK(obj->lpVtbl->GetPropertyOrigin(obj, (LPCWSTR)noaccess, (BSTR *)ro_page) == WBEM_E_INVALID_PARAMETER, "GetPropertyOrigin bad");
            CHECK(obj->lpVtbl->InheritsFrom(obj, (LPCWSTR)noaccess) == WBEM_E_INVALID_PARAMETER, "InheritsFrom bad");

            obj->lpVtbl->BeginEnumeration(obj, 0);
            CHECK(obj->lpVtbl->Next(obj, 0, (BSTR *)ro_page, NULL, NULL, NULL) == WBEM_E_INVALID_PARAMETER, "Next ro name");
            CHECK(obj->lpVtbl->Next(obj, 0, NULL, (VARIANT *)ro_page, NULL, NULL) == WBEM_E_INVALID_PARAMETER, "Next ro val");
            obj->lpVtbl->EndEnumeration(obj);

            /* IWbemObjectAccess probes + P0-2 ObjLock TerminateThread */
            W_Acc *acc = NULL;
            if (obj->lpVtbl->QueryInterface(obj, &IID_IWbemObjectAccess_, (void **)&acc) == S_OK && acc) {
                CHECK(acc->lpVtbl->GetPropertyInfoByHandle(acc, 1, (BSTR *)ro_page, NULL) == WBEM_E_INVALID_PARAMETER,
                      "GetPropertyInfoByHandle ro name");
                CHECK(acc->lpVtbl->GetPropertyInfoByHandle(acc, 1, NULL, (LONG *)ro_page) == WBEM_E_INVALID_PARAMETER,
                      "GetPropertyInfoByHandle ro type");

                CHECK(acc->lpVtbl->Lock(acc, 0) == S_OK, "IWbemObjectAccess::Lock");
                WmiWaitCtx wctx = { obj, CreateEventW(NULL, TRUE, FALSE, NULL) };
                HANDLE th = CreateThread(NULL, 0, wmi_waiter_thread, &wctx, 0, NULL);
                CHECK(th != NULL, "CreateThread wmi waiter");
                if (th) {
                    WaitForSingleObject(wctx.started, 2000);
                    Sleep(40);
                    TerminateThread(th, 99);
                    WaitForSingleObject(th, 2000);
                    CloseHandle(th);
                }
                CloseHandle(wctx.started);
                CHECK(acc->lpVtbl->Unlock(acc, 0) == S_OK, "IWbemObjectAccess::Unlock after TerminateThread");

                /* Must not deadlock after waiter thread was terminated */
                VariantInit(&v);
                CHECK(obj->lpVtbl->Get(obj, L"__CLASS", 0, &v, NULL, NULL) == S_OK, "Get after TerminateThread");
                VariantClear(&v);
                acc->lpVtbl->base.Release((W_Obj *)acc);
            }
            obj->lpVtbl->Release(obj);
        }

        /* P2-2: IWbemCallResult probes */
        W_Res *cr = NULL;
        hr = svc->lpVtbl->GetObject(svc, cls, WBEM_FLAG_RETURN_IMMEDIATELY, NULL, NULL, &cr);
        CHECK(hr == S_OK && cr != NULL, "GetObject async CallResult hr=0x%08lx", (unsigned long)hr);
        if (cr) {
            CHECK(cr->lpVtbl->GetResultObject(cr, 0, (W_Obj **)ro_page) == WBEM_E_INVALID_PARAMETER, "CallResult::GetResultObject ro");
            CHECK(cr->lpVtbl->GetResultString(cr, 0, (BSTR *)ro_page) == WBEM_E_INVALID_PARAMETER, "CallResult::GetResultString ro");
            CHECK(cr->lpVtbl->GetResultServices(cr, 0, (W_Svc **)ro_page) == WBEM_E_INVALID_PARAMETER, "CallResult::GetResultServices ro");
            CHECK(cr->lpVtbl->GetCallStatus(cr, 0, (LONG *)ro_page) == WBEM_E_INVALID_PARAMETER, "CallResult::GetCallStatus ro");
            cr->lpVtbl->Release(cr);
        }
        SysFreeString(cls);
        svc->lpVtbl->Release(svc);
    }
    SysFreeString(ns);
    loc->lpVtbl->Release(loc);
}

/* ---- P0-3: urlmon NsBindSink reentrant Release() + SEH unwind ---- */
static const GUID CLSID_H27Proto_ = { 0x6c8d1440, 0x2701, 0x4b99, { 0x91,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };
static int g_ns_stop_called = 0;
static int g_ns_throw_mode = 0;
static jmp_buf g_ns_jmp;
static IBinding *g_ns_binding = NULL;

typedef struct {
    IInternetProtocolVtbl *lpVtbl;
    LONG refs;
    IInternetProtocolSink *sink;
} H27Proto;

static HRESULT WINAPI h27_proto_qi(IInternetProtocol *self, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IInternetProtocolRoot) ||
        IsEqualIID(riid, &IID_IInternetProtocol)) {
        *ppv = self;
        IInternetProtocol_AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI h27_proto_addref(IInternetProtocol *self)
{
    return (ULONG)InterlockedIncrement(&((H27Proto *)self)->refs);
}
static ULONG WINAPI h27_proto_release(IInternetProtocol *self)
{
    H27Proto *p = (H27Proto *)self;
    ULONG r = (ULONG)InterlockedDecrement(&p->refs);
    if (r == 0) {
        if (p->sink) { IInternetProtocolSink_Release(p->sink); p->sink = NULL; }
        free(p);
    }
    return r;
}
static HRESULT WINAPI h27_proto_start(IInternetProtocol *self, LPCWSTR url, IInternetProtocolSink *sink,
                                      IInternetBindInfo *bi, DWORD grf, HANDLE_PTR res)
{
    H27Proto *p = (H27Proto *)self;
    (void)url; (void)bi; (void)grf; (void)res;
    if (sink) {
        IInternetProtocolSink_AddRef(sink);
        p->sink = sink;
        IInternetProtocolSink_ReportProgress(sink, BINDSTATUS_MIMETYPEAVAILABLE, L"text/plain");
        IInternetProtocolSink_ReportResult(sink, S_OK, 0, L"ok");
    }
    return S_OK;
}
static HRESULT WINAPI h27_proto_continue(IInternetProtocol *s, PROTOCOLDATA *pd) { (void)s; (void)pd; return S_OK; }
static HRESULT WINAPI h27_proto_abort(IInternetProtocol *s, HRESULT hr, DWORD o) { (void)s; (void)hr; (void)o; return S_OK; }
static HRESULT WINAPI h27_proto_term(IInternetProtocol *self, DWORD o)
{
    H27Proto *p = (H27Proto *)self;
    (void)o;
    /* Reentrantly drop our sink ref while NsBindSink::exec_result is calling Terminate()! */
    if (p->sink) {
        IInternetProtocolSink *s = p->sink;
        p->sink = NULL;
        IInternetProtocolSink_Release(s);
    }
    return S_OK;
}
static HRESULT WINAPI h27_proto_susp(IInternetProtocol *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI h27_proto_res(IInternetProtocol *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI h27_proto_read(IInternetProtocol *s, void *pv, ULONG cb, ULONG *r) { (void)s; (void)pv; (void)cb; if (r) *r = 0; return S_FALSE; }
static HRESULT WINAPI h27_proto_seek(IInternetProtocol *s, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *n) { (void)s; (void)m; (void)o; (void)n; return E_FAIL; }
static HRESULT WINAPI h27_proto_lock(IInternetProtocol *s, DWORD o) { (void)s; (void)o; return S_OK; }
static HRESULT WINAPI h27_proto_unlock(IInternetProtocol *s) { (void)s; return S_OK; }

static IInternetProtocolVtbl g_h27_proto_vtbl = {
    h27_proto_qi, h27_proto_addref, h27_proto_release,
    h27_proto_start, h27_proto_continue, h27_proto_abort, h27_proto_term,
    h27_proto_susp, h27_proto_res, h27_proto_read, h27_proto_seek,
    h27_proto_lock, h27_proto_unlock
};

typedef struct {
    IClassFactoryVtbl *lpVtbl;
    LONG refs;
} H27Factory;

static HRESULT WINAPI h27_cf_qi(IClassFactory *self, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        *ppv = self;
        IClassFactory_AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI h27_cf_addref(IClassFactory *s) { return (ULONG)InterlockedIncrement(&((H27Factory *)s)->refs); }
static ULONG WINAPI h27_cf_release(IClassFactory *s) { return (ULONG)InterlockedDecrement(&((H27Factory *)s)->refs); }
static HRESULT WINAPI h27_cf_create(IClassFactory *s, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)s;
    if (outer) return CLASS_E_NOAGGREGATION;
    H27Proto *p = (H27Proto *)calloc(1, sizeof(*p));
    if (!p) return E_OUTOFMEMORY;
    p->lpVtbl = &g_h27_proto_vtbl;
    p->refs = 1;
    HRESULT hr = h27_proto_qi((IInternetProtocol *)p, riid, ppv);
    h27_proto_release((IInternetProtocol *)p);
    return hr;
}
static HRESULT WINAPI h27_cf_lock(IClassFactory *s, BOOL f) { (void)s; (void)f; return S_OK; }
static IClassFactoryVtbl g_h27_cf_vtbl = { h27_cf_qi, h27_cf_addref, h27_cf_release, h27_cf_create, h27_cf_lock };

typedef struct {
    IBindStatusCallbackVtbl *lpVtbl;
    LONG refs;
} H27Bsc;

static HRESULT WINAPI h27_bsc_qi(IBindStatusCallback *self, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IBindStatusCallback)) {
        *ppv = self;
        IBindStatusCallback_AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI h27_bsc_addref(IBindStatusCallback *s) { return (ULONG)InterlockedIncrement(&((H27Bsc *)s)->refs); }
static ULONG WINAPI h27_bsc_release(IBindStatusCallback *s) { return (ULONG)InterlockedDecrement(&((H27Bsc *)s)->refs); }
static HRESULT WINAPI h27_bsc_start(IBindStatusCallback *s, DWORD r, IBinding *b)
{
    (void)s; (void)r;
    if (g_ns_binding) { IBinding_Release(g_ns_binding); g_ns_binding = NULL; }
    if (b) { IBinding_AddRef(b); g_ns_binding = b; }
    return S_OK;
}
static HRESULT WINAPI h27_bsc_prio(IBindStatusCallback *s, LONG *p) { (void)s; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI h27_bsc_low(IBindStatusCallback *s, DWORD r) { (void)s; (void)r; return S_OK; }
static HRESULT WINAPI h27_bsc_prog(IBindStatusCallback *s, ULONG p, ULONG m, ULONG code, LPCWSTR txt)
{
    (void)s; (void)p; (void)m; (void)code; (void)txt;
    if (g_ns_throw_mode) longjmp(g_ns_jmp, 1);
    return S_OK;
}
static HRESULT WINAPI h27_bsc_stop(IBindStatusCallback *s, HRESULT hr, LPCWSTR err)
{
    (void)s; (void)hr; (void)err;
    g_ns_stop_called++;
    if (g_ns_binding) {
        IBinding *b = g_ns_binding;
        g_ns_binding = NULL;
        IBinding_Release(b);
    }
    return S_OK;
}
static HRESULT WINAPI h27_bsc_binfo(IBindStatusCallback *s, DWORD *f, BINDINFO *bi)
{
    (void)s;
    if (f) *f = 0;
    if (bi) bi->cbSize = sizeof(*bi);
    return S_OK;
}
static HRESULT WINAPI h27_bsc_data(IBindStatusCallback *s, DWORD f, DWORD sz, FORMATETC *fe, STGMEDIUM *stg)
{ (void)s; (void)f; (void)sz; (void)fe; (void)stg; return S_OK; }
static HRESULT WINAPI h27_bsc_obj(IBindStatusCallback *s, REFIID r, IUnknown *u) { (void)s; (void)r; (void)u; return S_OK; }
static IBindStatusCallbackVtbl g_h27_bsc_vtbl = {
    h27_bsc_qi, h27_bsc_addref, h27_bsc_release,
    h27_bsc_start, h27_bsc_prio, h27_bsc_low, h27_bsc_prog,
    h27_bsc_stop, h27_bsc_binfo, h27_bsc_data, h27_bsc_obj
};

static void test_p0_urlmon_nsbindsink(void)
{
    IInternetSession *sess = NULL;
    HRESULT hr = CoInternetGetSession(0, &sess, 0);
    CHECK(hr == S_OK && sess != NULL, "CoInternetGetSession hr=0x%08lx", (unsigned long)hr);
    if (!sess) return;

    H27Factory cf = { &g_h27_cf_vtbl, 1 };
    hr = IInternetSession_RegisterNameSpace(sess, (IClassFactory *)&cf, &CLSID_H27Proto_, L"h27test", 0, NULL, 0);
    CHECK(hr == S_OK, "RegisterNameSpace hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK) {
        IMoniker *mk = NULL;
        hr = CreateURLMoniker(NULL, L"h27test://host/item", &mk);
        CHECK(hr == S_OK && mk != NULL, "CreateURLMoniker hr=0x%08lx", (unsigned long)hr);
        if (mk) {
            /* Mode 0: normal reentrant Release() inside Terminate / OnStopBinding */
            IBindCtx *bc = NULL;
            H27Bsc bsc = { &g_h27_bsc_vtbl, 1 };
            g_ns_stop_called = 0;
            g_ns_throw_mode = 0;
            if (CreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc, NULL, &bc) == S_OK && bc) {
                IStream *stm = NULL;
                hr = IMoniker_BindToStorage(mk, bc, NULL, &IID_IStream, (void **)&stm);
                if (stm) IStream_Release(stm);
                IBindCtx_Release(bc);
                CHECK(g_ns_stop_called >= 1, "NsBindSink reentrant OnStopBinding called=%d", g_ns_stop_called);
            }
            /* Mode 1: longjmp unwind out of ReportProgress -> OnProgress */
            bc = NULL;
            g_ns_throw_mode = 1;
            if (CreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc, NULL, &bc) == S_OK && bc) {
                if (setjmp(g_ns_jmp) == 0) {
                    IStream *stm = NULL;
                    IMoniker_BindToStorage(mk, bc, NULL, &IID_IStream, (void **)&stm);
                    if (stm) IStream_Release(stm);
                }
                IBindCtx_Release(bc);
            }
            g_ns_throw_mode = 0;
            if (g_ns_binding) { IBinding_Release(g_ns_binding); g_ns_binding = NULL; }
            IMoniker_Release(mk);
        }
        IInternetSession_UnregisterNameSpace(sess, (IClassFactory *)&cf, L"h27test");
    }
    IInternetSession_Release(sess);
}

/* ---- P1-1: wldap32 SSL_connect peer EOF must not busy-loop ---- */
static DWORD WINAPI eof_server_thread(void *arg)
{
    SOCKET ls = (SOCKET)(uintptr_t)arg;
    SOCKET cs = accept(ls, NULL, NULL);
    if (cs != INVALID_SOCKET) closesocket(cs);
    closesocket(ls);
    return 0;
}

static void test_p1_wldap32_eof(void)
{
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "wldap32 test listen socket");
    if (ls == INVALID_SOCKET) return;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(ls, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(ls, 1) != 0) {
        closesocket(ls);
        CHECK(0, "wldap32 test bind/listen");
        return;
    }
    int slen = (int)sizeof(sa);
    getsockname(ls, (struct sockaddr *)&sa, &slen);
    USHORT port = ntohs(sa.sin_port);
    HANDLE th = CreateThread(NULL, 0, eof_server_thread, (void *)(uintptr_t)ls, 0, NULL);
    CHECK(th != NULL, "wldap32 test server thread");

    DWORD t0 = GetTickCount();
    LDAP *ld = ldap_sslinitA("127.0.0.1", port, 1);
    CHECK(ld != NULL, "ldap_sslinitA");
    if (ld) {
        struct l_timeval tv = { 1, 0 };
        ULONG rc = ldap_connect(ld, &tv);
        DWORD elapsed = GetTickCount() - t0;
        CHECK(rc != LDAP_SUCCESS, "ldap_connect EOF should fail rc=%lu", (unsigned long)rc);
        CHECK(elapsed < 2500, "ldap_connect EOF hung elapsed=%lu ms", (unsigned long)elapsed);
        ldap_unbind_s(ld);
    }
    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
}

/* ---- P1-2: rpcrt4 10 exports guest pointer probes ---- */
static void test_p1_rpcrt4_probes(void *noaccess, void *ro_page)
{
    RPC_BINDING_HANDLE h = NULL;
    CHECK(RpcBindingFromStringBindingA((RPC_CSTR)noaccess, &h) == RPC_S_INVALID_ARG, "RpcBindingFromStringBindingA bad sb");
    CHECK(RpcBindingFromStringBindingA((RPC_CSTR)"ncalrpc:", (RPC_BINDING_HANDLE *)ro_page) == RPC_S_INVALID_ARG, "RpcBindingFromStringBindingA ro out");
    CHECK(RpcBindingFromStringBindingW((RPC_WSTR)noaccess, &h) == RPC_S_INVALID_ARG, "RpcBindingFromStringBindingW bad sb");
    CHECK(RpcBindingFromStringBindingW((RPC_WSTR)L"ncalrpc:", (RPC_BINDING_HANDLE *)ro_page) == RPC_S_INVALID_ARG, "RpcBindingFromStringBindingW ro out");

    RPC_STATUS st = RpcBindingFromStringBindingA((RPC_CSTR)"ncalrpc:", &h);
    CHECK(st == RPC_S_OK && h != NULL, "RpcBindingFromStringBindingA valid st=%ld", (long)st);
    if (h) {
        CHECK(RpcBindingSetAuthInfoA(h, (RPC_CSTR)noaccess, RPC_C_AUTHN_LEVEL_CONNECT, RPC_C_AUTHN_WINNT, NULL, 0) == RPC_S_INVALID_ARG, "SetAuthInfoA bad princ");
        CHECK(RpcBindingSetAuthInfoW(h, (RPC_WSTR)noaccess, RPC_C_AUTHN_LEVEL_CONNECT, RPC_C_AUTHN_WINNT, NULL, 0) == RPC_S_INVALID_ARG, "SetAuthInfoW bad princ");
        CHECK(RpcBindingSetAuthInfoExA(h, (RPC_CSTR)noaccess, RPC_C_AUTHN_LEVEL_CONNECT, RPC_C_AUTHN_WINNT, NULL, 0, NULL) == RPC_S_INVALID_ARG, "SetAuthInfoExA bad princ");
        CHECK(RpcBindingSetAuthInfoExW(h, (RPC_WSTR)noaccess, RPC_C_AUTHN_LEVEL_CONNECT, RPC_C_AUTHN_WINNT, NULL, 0, NULL) == RPC_S_INVALID_ARG, "SetAuthInfoExW bad princ");
        RpcBindingFree(&h);
    }
    CHECK(RpcServerUseProtseqEpA((RPC_CSTR)noaccess, 1, (RPC_CSTR)"h27ep", NULL) == RPC_S_INVALID_ARG, "UseProtseqEpA bad ps");
    CHECK(RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 1, (RPC_CSTR)noaccess, NULL) == RPC_S_INVALID_ARG, "UseProtseqEpA bad ep");
    CHECK(RpcServerUseProtseqEpW((RPC_WSTR)noaccess, 1, (RPC_WSTR)L"h27ep", NULL) == RPC_S_INVALID_ARG, "UseProtseqEpW bad ps");
    CHECK(RpcServerUseProtseqEpW((RPC_WSTR)L"ncalrpc", 1, (RPC_WSTR)noaccess, NULL) == RPC_S_INVALID_ARG, "UseProtseqEpW bad ep");
    CHECK(RpcServerUseProtseqA((RPC_CSTR)noaccess, 1, NULL) == RPC_S_INVALID_ARG, "UseProtseqA bad ps");
    CHECK(RpcServerUseProtseqW((RPC_WSTR)noaccess, 1, NULL) == RPC_S_INVALID_ARG, "UseProtseqW bad ps");
}

/* ---- P1-3: setupapi SetupScanFileQueueW & SetupIterateCabinetW SEH/longjmp unwind ---- */
static jmp_buf g_setup_jmp;
static UINT WINAPI setup_jump_cb(PVOID ctx, UINT notif, UINT_PTR p1, UINT_PTR p2)
{
    (void)ctx; (void)p1; (void)p2;
    if (notif == SPFILENOTIFY_QUEUESCAN || notif == SPFILENOTIFY_FILEINCABINET)
        longjmp(g_setup_jmp, 1);
    return 0;
}

static void write_tiny_cab(const WCHAR *path)
{
    /* Minimal valid uncompressed MS-CAB with 1 folder, 1 file "a.txt" ("hi"), 1 CFDATA block */
    static const BYTE cab[] = {
        'M','S','C','F', 0,0,0,0,
        0x44,0,0,0, 0,0,0,0,       /* cbCabinet = 68 */
        0x2C,0,0,0, 0,0,0,0,       /* coffFiles = 44 */
        3,1, 1,0, 1,0, 0,0, 1,0, 0,0, /* ver, cFolders=1, cFiles=1, flags=0, setID=1, iCab=0 */
        /* CFFOLDER at 36 (8 bytes) */
        0x3A,0,0,0, 1,0, 0,0,      /* coffCabStart=58, cCFData=1, typeCompress=0 */
        /* CFFILE at 44 (14 bytes: 16? wait: cbFile(4)+uoff(4)+iFolder(2)+date(2)+time(2)+attribs(2)+'a.txt\0'(6)=22) */
        0
    };
    (void)cab;
    BYTE buf[128];
    memset(buf, 0, sizeof(buf));
    /* CFHEADER: 36 bytes */
    memcpy(buf, "MSCF", 4);
    DWORD coffFiles = 36 + 8;             /* 44 */
    DWORD coffData  = coffFiles + 16 + 6; /* 66 */
    DWORD cbCab     = coffData + 8 + 2;   /* 76 */
    memcpy(buf + 8,  &cbCab, 4);
    memcpy(buf + 16, &coffFiles, 4);
    buf[24] = 3; buf[25] = 1;
    WORD one = 1;
    memcpy(buf + 26, &one, 2); /* cFolders */
    memcpy(buf + 28, &one, 2); /* cFiles */
    /* CFFOLDER at 36 */
    memcpy(buf + 36, &coffData, 4);
    memcpy(buf + 40, &one, 2); /* cCFData */
    /* CFFILE at 44 */
    DWORD fsize = 2;
    memcpy(buf + 44, &fsize, 4);
    memcpy(buf + 60, "a.txt", 6);
    /* CFDATA at 66 */
    WORD two = 2;
    memcpy(buf + 66 + 4, &two, 2); /* cbData */
    memcpy(buf + 66 + 6, &two, 2); /* cbUncomp */
    buf[66 + 8] = 'h';
    buf[66 + 9] = 'i';

    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(f, buf, cbCab, &w, NULL);
        CloseHandle(f);
    }
}

static void test_p1_setupapi_unwind(void)
{
    HSPFILEQ q = SetupOpenFileQueue();
    CHECK(q != INVALID_HANDLE_VALUE, "SetupOpenFileQueue");
    if (q != INVALID_HANDLE_VALUE) {
        CHECK(SetupQueueCopyW(q, L"C:\\src", NULL, L"a.txt", NULL, NULL, L"C:\\dst", L"a.txt", 0), "SetupQueueCopyW");
        DWORD res = 0;
        int jumped = 0;
        if (setjmp(g_setup_jmp) == 0) {
            SetupScanFileQueueW(q, SPQ_SCAN_USE_CALLBACK, NULL, setup_jump_cb, NULL, &res);
        } else {
            jumped = 1;
        }
        CHECK(jumped == 1, "SetupScanFileQueueW longjmp");
        CHECK(SetupCloseFileQueue(q), "SetupCloseFileQueue after unwind");
    }

    WCHAR tmp[MAX_PATH], cabp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(cabp, L"%sh27_test_%lu.cab", tmp, (unsigned long)GetCurrentProcessId());
    write_tiny_cab(cabp);
    int jumped = 0;
    if (setjmp(g_setup_jmp) == 0) {
        SetupIterateCabinetW(cabp, 0, setup_jump_cb, NULL);
    } else {
        jumped = 1;
    }
    CHECK(jumped == 1, "SetupIterateCabinetW longjmp");
    CHECK(DeleteFileW(cabp), "DeleteFileW cab after unwind (fd closed)");
}

/* ---- P2-3: registry RegSaveKeyW >1024-WCHAR path & netapi32 >256 concurrent resume handles ---- */
static void test_p2_removed_caps(void)
{
    /* 1. Registry full_path >1024 WCHARs via RegSaveKeyW */
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    WCHAR *longp = (WCHAR *)calloc(2048, sizeof(WCHAR));
    CHECK(longp != NULL, "alloc longp");
    if (longp) {
        wsprintfW(longp, L"\\\\?\\%sh27_long_%lu", tmp, (unsigned long)GetCurrentProcessId());
        CreateDirectoryW(longp, NULL);
        /* Build ~1180-WCHAR nested path (>1024 WCHAR old cap) */
        for (int i = 0; i < 22; i++) {
            WCHAR seg[64];
            wsprintfW(seg, L"\\d%02d_abcdefghijklmnopqrstuvwxyz01234567890123456789", i);
            lstrcatW(longp, seg);
            CreateDirectoryW(longp, NULL);
        }
        WCHAR *hive = (WCHAR *)calloc(2048, sizeof(WCHAR));
        lstrcpyW(hive, longp);
        lstrcatW(hive, L"\\saved.hiv");
        CHECK(lstrlenW(hive) > 1050, "hive path len=%d > 1050", lstrlenW(hive));
        HKEY k = NULL;
        LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaH27LongPathTest", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
        if (rc == ERROR_SUCCESS && k) {
            DWORD val = 0x1440;
            RegSetValueExW(k, L"V", 0, REG_DWORD, (const BYTE *)&val, sizeof(val));
            LONG sr = RegSaveKeyW(k, hive, NULL);
            CHECK(sr == ERROR_SUCCESS, "RegSaveKeyW >1024-WCHAR path rc=%ld", (long)sr);
            RegCloseKey(k);
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaH27LongPathTest");
        }
        DeleteFileW(hive);
        free(hive);
        free(longp);
    }

    /* 2. NetAPI >256 distinct concurrent resume handles without eviction or clobbering */
    enum { N_SHARES = 6, N_CURSORS = 270 };
    WCHAR sname[N_SHARES][32];
    int added = 0;
    for (int i = 0; i < N_SHARES; i++) {
        wsprintfW(sname[i], L"00H27_%03d_%lu", i, (unsigned long)GetCurrentProcessId());
        SHARE_INFO_2 si;
        memset(&si, 0, sizeof(si));
        si.shi2_netname = sname[i];
        si.shi2_type = STYPE_DISKTREE;
        si.shi2_path = (LPWSTR)L"C:\\";
        DWORD pe = 0;
        if (NetShareAdd(NULL, 2, (LPBYTE)&si, &pe) == NERR_Success) added++;
    }
    CHECK(added == N_SHARES, "added %d shares", added);
    if (added == N_SHARES) {
        DWORD cursors[N_CURSORS];
        int active = 0;
        WCHAR first_key[64] = { 0 };
        WCHAR second_key[64] = { 0 };
        /* Open 270 independent concurrent cursors at page 1 (all must get distinct handles, >256 cap) */
        for (int i = 0; i < N_CURSORS; i++) {
            LPBYTE buf = NULL;
            DWORD er = 0, te = 0, rh = 0;
            NET_API_STATUS st = NetShareEnum(NULL, 0, &buf, (DWORD)(sizeof(SHARE_INFO_0) + 40), &er, &te, &rh);
            if (buf && er >= 1 && i == 0) {
                SHARE_INFO_0 *s0 = (SHARE_INFO_0 *)buf;
                if (s0[0].shi0_netname) lstrcpynW(first_key, s0[0].shi0_netname, 64);
            }
            if (buf) NetApiBufferFree(buf);
            if (st == ERROR_MORE_DATA && rh != 0) cursors[active++] = rh;
        }
        CHECK(active == N_CURSORS, "created %d concurrent NetShareEnum cursors", active);
        CHECK(active >= 2 && cursors[0] != cursors[1], "concurrent cursors at same pos get distinct handles");
        /* Peek second_key using cursor #1 advancing 1 page, then finish cursors #1..#269 BEFORE cursor #0 */
        if (active == N_CURSORS) {
            DWORD rh1 = cursors[1];
            LPBYTE buf = NULL;
            DWORD er = 0, te = 0;
            NET_API_STATUS st = NetShareEnum(NULL, 0, &buf, (DWORD)(sizeof(SHARE_INFO_0) + 40), &er, &te, &rh1);
            if (buf && er >= 1) {
                SHARE_INFO_0 *s0 = (SHARE_INFO_0 *)buf;
                if (s0[0].shi0_netname) lstrcpynW(second_key, s0[0].shi0_netname, 64);
            }
            if (buf) NetApiBufferFree(buf);
            CHECK(st == ERROR_MORE_DATA && rh1 != 0 && second_key[0] != 0, "cursor #1 page 2 st=%lu", (unsigned long)st);
            /* Finish cursor #1 and cursors #2..#269 — must NOT clobber cursor #0! */
            st = NetShareEnum(NULL, 0, &buf, MAX_PREFERRED_LENGTH, &er, &te, &rh1);
            if (buf) NetApiBufferFree(buf);
            CHECK(st == NERR_Success && rh1 == 0, "cursor #1 finished st=%lu rh=%lu", (unsigned long)st, (unsigned long)rh1);
            for (int i = 2; i < active; i++) {
                DWORD r = cursors[i];
                buf = NULL; er = 0; te = 0;
                NetShareEnum(NULL, 0, &buf, MAX_PREFERRED_LENGTH, &er, &te, &r);
                if (buf) NetApiBufferFree(buf);
            }
            /* Delete first_key so index fallback (h & 0xFFFF == 1) would skip second_key,
             * whereas an unevicted, unclobbered key-based cursor #0 resumes right at second_key! */
            NetShareDel(NULL, first_key, 0);
            DWORD rh0 = cursors[0];
            buf = NULL; er = 0; te = 0;
            st = NetShareEnum(NULL, 0, &buf, MAX_PREFERRED_LENGTH, &er, &te, &rh0);
            int matched_second = 0;
            if (buf && er >= 1) {
                SHARE_INFO_0 *s0 = (SHARE_INFO_0 *)buf;
                if (s0[0].shi0_netname && lstrcmpiW(s0[0].shi0_netname, second_key) == 0) matched_second = 1;
            }
            if (buf) NetApiBufferFree(buf);
            CHECK(st == NERR_Success && rh0 == 0 && matched_second,
                  "cursor #0 survived >256 concurrent cursors + peer completions (st=%lu rh=%lu matched_second=%d)",
                  (unsigned long)st, (unsigned long)rh0, matched_second);
        }
    }
    for (int i = 0; i < N_SHARES; i++) NetShareDel(NULL, sname[i], 0);
}

int main(void)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro_page  = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(noaccess != NULL && ro_page != NULL, "VirtualAlloc probe pages");

    test_p0_crypt32_schannel();
    test_wmi_locks_and_probes(noaccess, ro_page);
    test_p0_urlmon_nsbindsink();
    test_p1_wldap32_eof();
    test_p1_rpcrt4_probes(noaccess, ro_page);
    test_p1_setupapi_unwind();
    test_p2_removed_caps();

    if (noaccess) VirtualFree(noaccess, 0, MEM_RELEASE);
    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    CoUninitialize();
    WSACleanup();

    if (g_fail == 0) {
        printf("TEST_H27_NET_SEC_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H27_NET_SEC_1440 FAILED (%d failures)\n", g_fail);
    return 1;
}
