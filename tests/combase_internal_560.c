/*
 * Topic 560 — combase.dll Wave CB-3 (final 34 exports -> 100.0% combase.dll) comprehensive test:
 *  - Verifies all 34 CB-3 exports resolve cleanly from combase.dll.
 *  - Exercises real Windows semantics for all 5 groups:
 *    1. Exception Filters (4)
 *    2. Class Cache & DDE (4)
 *    3. ObjRef / OXID / Standard Marshaling / Identity (8)
 *    4. Apartment / Call Control / Channel / STA & Stub Invoke (9)
 *    5. Surrogate / Disconnect / Window Prop / DragDrop / WOW / Hook (9)
 *  - Tests PAGE_NOACCESS / NULL bad-pointer paths across the entire surface.
 *  - Checks exact i386 ESP preservation (0 stack drift) across all calls.
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;
static void *g_noaccess = NULL;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); } \
} while (0)

#ifdef __i386__
static uintptr_t g_esp_mark = 0;
static inline uintptr_t read_esp(void)
{
    uintptr_t sp;
    __asm__ volatile("movl %%esp, %0" : "=r"(sp));
    return sp;
}
#define ESP_BEGIN() (g_esp_mark = read_esp())
#define ESP_CHECK(msg) do { uintptr_t _sp1 = read_esp(); CHECK(g_esp_mark == _sp1, msg); } while (0)
#else
#define ESP_BEGIN() ((void)0)
#define ESP_CHECK(msg) ((void)0)
#endif

/* ================================================================== ABI Structs & Typedefs */

typedef struct {
    DWORD dwContextMask;
    BOOL  fClaimFactory;
    DWORD dwContext;
    DWORD dwFlags;
    DWORD dwThreadId;
    DWORD dwRegistrationKey;
    IUnknown *punk;
} DDECLASSINFO_T;

#pragma pack(push, 4)
typedef struct {
    DWORD    flags;
    DWORD    cPublicRefs;
    uint64_t oxid;
    uint64_t oid;
    GUID     ipid;
} STDOBJREF_T;

typedef struct {
    USHORT wNumEntries;
    USHORT wSecurityOffset;
    USHORT aStringArray[2];
} DUALSTRINGARRAY_T;

typedef struct {
    DWORD signature;
    DWORD flags;
    GUID  iid;
    union {
        struct {
            STDOBJREF_T       std;
            DUALSTRINGARRAY_T saResAddr;
        } u_standard;
        struct {
            STDOBJREF_T       std;
            GUID              clsid;
            DUALSTRINGARRAY_T saResAddr;
        } u_handler;
        struct {
            GUID   clsid;
            ULONG  cbExtension;
            ULONG  size;
            BYTE  *pData;
        } u_custom;
    } u_objref;
} OBJREF_T;
#pragma pack(pop)

typedef struct {
    USHORT MajorVersion;
    USHORT MinorVersion;
} COMVERSION_T;

typedef struct {
    DWORD              dwTid;
    DWORD              dwPid;
    DWORD              dwAuthnHint;
    COMVERSION_T       version;
    GUID               ipidRemUnknown;
    DWORD              dwFlags;
    DUALSTRINGARRAY_T *psa;
} OXID_INFO_T;

typedef struct {
    void  *reserved1;
    ULONG  dataRepresentation;
    void  *Buffer;
    ULONG  cbBuffer;
    ULONG  iMethod;
    void  *reserved2[5];
    ULONG  rpcFlags;
} RPCOLEMESSAGE_T;

typedef struct IRpcChannelBuffer_T IRpcChannelBuffer_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRpcChannelBuffer_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRpcChannelBuffer_T *);
    ULONG   (WINAPI *Release)(IRpcChannelBuffer_T *);
    HRESULT (WINAPI *GetBuffer)(IRpcChannelBuffer_T *, RPCOLEMESSAGE_T *, REFIID);
    HRESULT (WINAPI *SendReceive)(IRpcChannelBuffer_T *, RPCOLEMESSAGE_T *, ULONG *);
    HRESULT (WINAPI *FreeBuffer)(IRpcChannelBuffer_T *, RPCOLEMESSAGE_T *);
    HRESULT (WINAPI *GetDestCtx)(IRpcChannelBuffer_T *, DWORD *, void **);
    HRESULT (WINAPI *IsConnected)(IRpcChannelBuffer_T *);
} IRpcChannelBuffer_Vtbl;
struct IRpcChannelBuffer_T { const IRpcChannelBuffer_Vtbl *lpVtbl; LONG refs; ULONG send_calls; };

typedef struct IRpcStubBuffer_T IRpcStubBuffer_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRpcStubBuffer_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRpcStubBuffer_T *);
    ULONG   (WINAPI *Release)(IRpcStubBuffer_T *);
    HRESULT (WINAPI *Connect)(IRpcStubBuffer_T *, IUnknown *);
    void    (WINAPI *Disconnect)(IRpcStubBuffer_T *);
    HRESULT (WINAPI *Invoke)(IRpcStubBuffer_T *, RPCOLEMESSAGE_T *, IRpcChannelBuffer_T *);
    IRpcStubBuffer_T *(WINAPI *IsIIDSupported)(IRpcStubBuffer_T *, REFIID);
    ULONG   (WINAPI *CountRefs)(IRpcStubBuffer_T *);
    HRESULT (WINAPI *DebugServerQueryInterface)(IRpcStubBuffer_T *, void **);
    void    (WINAPI *DebugServerRelease)(IRpcStubBuffer_T *, void *);
} IRpcStubBuffer_Vtbl;
struct IRpcStubBuffer_T {
    const IRpcStubBuffer_Vtbl *lpVtbl;
    LONG refs;
    ULONG invoke_calls;
    BOOL check_can_make_outcall;
    HRESULT outcall_sync_hr;
    HRESULT outcall_inputsync_hr;
};

typedef HRESULT (WINAPI *PFN_GCO)(const GUID *, const GUID *, void **);

/* Function pointer types for all 34 CB-3 exports */
typedef LONG    (WINAPI *fn_InternalAppInvokeExceptionFilter)(EXCEPTION_POINTERS *, void *, const GUID *, ULONG);
typedef LONG    (WINAPI *fn_InternalCallAsProxyExceptionFilter)(EXCEPTION_POINTERS *);
typedef LONG    (WINAPI *fn_InternalCallFrameExceptionFilter)(EXCEPTION_POINTERS *);
typedef LONG    (WINAPI *fn_InternalServerExceptionFilter)(EXCEPTION_POINTERS *);

typedef void    (WINAPI *fn_InternalCCFreeUnused)(DWORD);
typedef BOOL    (WINAPI *fn_InternalCCGetClassInformationForDde)(const GUID *, DDECLASSINFO_T *);
typedef BOOL    (WINAPI *fn_InternalCCGetClassInformationFromKey)(DDECLASSINFO_T *);
typedef BOOL    (WINAPI *fn_InternalCCSetDdeServerWindow)(DWORD, HWND);

typedef HRESULT (WINAPI *fn_InternalCompleteObjRef)(OBJREF_T *, const OXID_INFO_T *, const GUID *, BOOL *);
typedef HRESULT (WINAPI *fn_InternalCreateCAggId)(const GUID *, DWORD, IUnknown *, const GUID *, void **);
typedef HRESULT (WINAPI *fn_InternalCreateIdentityHandler)(IUnknown *, DWORD, void *, DWORD, const GUID *, void **);
typedef HRESULT (WINAPI *fn_InternalFillLocalOXIDInfo)(OBJREF_T *, OXID_INFO_T *);
typedef void    (WINAPI *fn_InternalFreeObjRef)(OBJREF_T *);
typedef HRESULT (WINAPI *fn_InternalMarshalObjRef)(OBJREF_T *, const GUID *, IUnknown *, DWORD, DWORD, void *);
typedef HRESULT (WINAPI *fn_InternalReleaseMarshalObjRef)(OBJREF_T *);
typedef HRESULT (WINAPI *fn_InternalUnmarshalObjRef)(OBJREF_T *, void **, BOOL);

typedef HRESULT (WINAPI *fn_InternalCMLSendReceive)(RPCOLEMESSAGE_T *, ULONG *, IRpcChannelBuffer_T *);
typedef HRESULT (WINAPI *fn_InternalCallerIsAppContainer)(BOOL *);
typedef HRESULT (WINAPI *fn_InternalCanMakeOutCall)(DWORD, const GUID *);
typedef HRESULT (WINAPI *fn_InternalDoATClassCreate)(PFN_GCO, const GUID *, const GUID *, IUnknown **);
typedef BOOL    (WINAPI *fn_InternalIsApartmentInitialized)(void);
typedef HRESULT (WINAPI *fn_InternalOleModalLoopBlockFn)(void);
typedef HRESULT (WINAPI *fn_InternalSTAInvoke)(RPCOLEMESSAGE_T *, DWORD, IRpcStubBuffer_T *, IRpcChannelBuffer_T *, void *, DWORD *);
typedef HRESULT (WINAPI *fn_InternalSetAptCallCtrlOnTlsIfRequired)(void);
typedef HRESULT (WINAPI *fn_InternalStubInvoke)(RPCOLEMESSAGE_T *, void *, IRpcStubBuffer_T *, IRpcChannelBuffer_T *, void *, DWORD *);

typedef HRESULT (WINAPI *fn_HkOleRegisterObject)(const GUID *, const GUID *, void *, BOOL);
typedef BOOL    (WINAPI *fn_InternalCoIsSurrogateProcess)(void);
typedef HRESULT (WINAPI *fn_InternalCoRegisterDisconnectCallback)(const GUID *, DWORD, IUnknown *, void *, void *, void **);
typedef HRESULT (WINAPI *fn_InternalCoRegisterSurrogatedObject)(IUnknown *);
typedef HRESULT (WINAPI *fn_InternalCoUnregisterDisconnectCallback)(void *);
typedef HRESULT (WINAPI *fn_InternalGetWindowPropInterface)(HWND, DWORD_PTR, BOOL, STDOBJREF_T *, OXID_INFO_T *);
typedef HRESULT (WINAPI *fn_InternalNotifyDDStartOrStop)(BOOL);
typedef HRESULT (WINAPI *fn_InternalRegisterWindowPropInterface)(HWND, const STDOBJREF_T *, const OXID_INFO_T *, DWORD_PTR *);
typedef void    (WINAPI *fn_InternalSetOleThunkWowPtr)(void *);

static fn_InternalCanMakeOutCall g_pCanMakeOutCall = NULL;

static const GUID IID_IUnknown_L  = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IMarshal_L  = { 0x00000003, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IStdId_L    = { 0x0000001B, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID CLSID_Test560   = { 0x56000001, 0x1234, 0x4567, { 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x02, 0x03, 0x04 } };
static const GUID CLSID_Unreg560  = { 0x56000099, 0x1234, 0x4567, { 0x89, 0xAB, 0xCD, 0xEF, 0x99, 0x98, 0x97, 0x96 } };
static const GUID IID_TestCustom  = { 0x56000002, 0x2222, 0x4444, { 0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44 } };

/* ================================================================== Mock COM Objects */

typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    IUnknown *inner;
} TestObj;

static HRESULT WINAPI testobj_qi(IUnknown *self, REFIID riid, void **ppv)
{
    TestObj *o = (TestObj *)self;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown_L) || IsEqualGUID(riid, &IID_TestCustom)) {
        InterlockedIncrement(&o->refs);
        *ppv = self;
        return S_OK;
    }
    if (o->inner) return IUnknown_QueryInterface(o->inner, riid, ppv);
    return E_NOINTERFACE;
}
static ULONG WINAPI testobj_addref(IUnknown *self)
{
    return (ULONG)InterlockedIncrement(&((TestObj *)self)->refs);
}
static ULONG WINAPI testobj_release(IUnknown *self)
{
    return (ULONG)InterlockedDecrement(&((TestObj *)self)->refs);
}
static const IUnknownVtbl g_testobj_vtbl = { testobj_qi, testobj_addref, testobj_release };

/* Mock IRpcChannelBuffer */
static HRESULT WINAPI chnl_qi(IRpcChannelBuffer_T *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown_L)) { InterlockedIncrement(&self->refs); *ppv = self; return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI chnl_addref(IRpcChannelBuffer_T *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI chnl_release(IRpcChannelBuffer_T *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI chnl_getbuf(IRpcChannelBuffer_T *self, RPCOLEMESSAGE_T *m, REFIID iid)
{
    (void)self; (void)m; (void)iid; return S_OK;
}
static HRESULT WINAPI chnl_sendrecv(IRpcChannelBuffer_T *self, RPCOLEMESSAGE_T *m, ULONG *status)
{
    self->send_calls++;
    if (status) *status = 0x1234u;
    if (m) m->cbBuffer = 42u;
    return S_OK;
}
static HRESULT WINAPI chnl_freebuf(IRpcChannelBuffer_T *self, RPCOLEMESSAGE_T *m) { (void)self; (void)m; return S_OK; }
static HRESULT WINAPI chnl_getdest(IRpcChannelBuffer_T *self, DWORD *ctx, void **pv)
{
    (void)self; if (ctx) *ctx = MSHCTX_INPROC; if (pv) *pv = NULL; return S_OK;
}
static HRESULT WINAPI chnl_isconn(IRpcChannelBuffer_T *self) { (void)self; return S_OK; }
static const IRpcChannelBuffer_Vtbl g_chnl_vtbl = {
    chnl_qi, chnl_addref, chnl_release, chnl_getbuf, chnl_sendrecv, chnl_freebuf, chnl_getdest, chnl_isconn
};

/* Mock IRpcStubBuffer */
static HRESULT WINAPI stub_qi(IRpcStubBuffer_T *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown_L)) { InterlockedIncrement(&self->refs); *ppv = self; return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI stub_addref(IRpcStubBuffer_T *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI stub_release(IRpcStubBuffer_T *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI stub_connect(IRpcStubBuffer_T *self, IUnknown *u) { (void)self; (void)u; return S_OK; }
static void WINAPI stub_disconnect(IRpcStubBuffer_T *self) { (void)self; }
static HRESULT WINAPI stub_invoke(IRpcStubBuffer_T *self, RPCOLEMESSAGE_T *m, IRpcChannelBuffer_T *c)
{
    (void)c;
    self->invoke_calls++;
    if (m) m->rpcFlags = 0xBEEFu;
    if (self->check_can_make_outcall && g_pCanMakeOutCall) {
        self->outcall_sync_hr      = g_pCanMakeOutCall(1u /* CALLCAT_SYNCHRONOUS */, &IID_IUnknown_L);
        self->outcall_inputsync_hr = g_pCanMakeOutCall(3u /* CALLCAT_INPUTSYNC */, &IID_IUnknown_L);
    }
    return S_OK;
}
static IRpcStubBuffer_T *WINAPI stub_isiid(IRpcStubBuffer_T *self, REFIID iid) { (void)self; (void)iid; return NULL; }
static ULONG WINAPI stub_countrefs(IRpcStubBuffer_T *self) { (void)self; return 1; }
static HRESULT WINAPI stub_dbgqi(IRpcStubBuffer_T *self, void **ppv) { (void)self; if (ppv) *ppv = NULL; return E_NOTIMPL; }
static void WINAPI stub_dbgrel(IRpcStubBuffer_T *self, void *pv) { (void)self; (void)pv; }
static const IRpcStubBuffer_Vtbl g_stub_vtbl = {
    stub_qi, stub_addref, stub_release, stub_connect, stub_disconnect,
    stub_invoke, stub_isiid, stub_countrefs, stub_dbgqi, stub_dbgrel
};

/* Mock DllGetClassObject for InternalDoATClassCreate */
static TestObj g_factory_obj = { &g_testobj_vtbl, 1, NULL };
static int g_gco_calls = 0;

static HRESULT WINAPI mock_dll_get_class_object(const GUID *rclsid, const GUID *riid, void **ppv)
{
    g_gco_calls++;
    if (!rclsid || !riid || !ppv) return E_INVALIDARG;
    if (!IsEqualGUID(rclsid, &CLSID_Test560)) return CLASS_E_CLASSNOTAVAILABLE;
    return IUnknown_QueryInterface((IUnknown *)&g_factory_obj, riid, ppv);
}

static void WINAPI mock_disconnect_cb(void *ctx) { (void)ctx; }

static int g_app_msg_seen = 0;
static LRESULT CALLBACK test_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_APP + 56) {
        g_app_msg_seen++;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

/* ================================================================== Main */

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");

    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL, "LoadLibraryA(combase.dll)");
    if (!hcb) return 1;

#define RESOLVE(name) fn_##name p##name = (fn_##name)GetProcAddress(hcb, #name); CHECK(p##name != NULL, "GetProcAddress(" #name ")")
    /* Group 1 (4) */
    RESOLVE(InternalAppInvokeExceptionFilter);
    RESOLVE(InternalCallAsProxyExceptionFilter);
    RESOLVE(InternalCallFrameExceptionFilter);
    RESOLVE(InternalServerExceptionFilter);
    /* Group 2 (4) */
    RESOLVE(InternalCCFreeUnused);
    RESOLVE(InternalCCGetClassInformationForDde);
    RESOLVE(InternalCCGetClassInformationFromKey);
    RESOLVE(InternalCCSetDdeServerWindow);
    /* Group 3 (8) */
    RESOLVE(InternalCompleteObjRef);
    RESOLVE(InternalCreateCAggId);
    RESOLVE(InternalCreateIdentityHandler);
    RESOLVE(InternalFillLocalOXIDInfo);
    RESOLVE(InternalFreeObjRef);
    RESOLVE(InternalMarshalObjRef);
    RESOLVE(InternalReleaseMarshalObjRef);
    RESOLVE(InternalUnmarshalObjRef);
    /* Group 4 (9) */
    RESOLVE(InternalCMLSendReceive);
    RESOLVE(InternalCallerIsAppContainer);
    RESOLVE(InternalCanMakeOutCall);
    RESOLVE(InternalDoATClassCreate);
    RESOLVE(InternalIsApartmentInitialized);
    RESOLVE(InternalOleModalLoopBlockFn);
    RESOLVE(InternalSTAInvoke);
    RESOLVE(InternalSetAptCallCtrlOnTlsIfRequired);
    RESOLVE(InternalStubInvoke);
    /* Group 5 (9) */
    RESOLVE(HkOleRegisterObject);
    RESOLVE(InternalCoIsSurrogateProcess);
    RESOLVE(InternalCoRegisterDisconnectCallback);
    RESOLVE(InternalCoRegisterSurrogatedObject);
    RESOLVE(InternalCoUnregisterDisconnectCallback);
    RESOLVE(InternalGetWindowPropInterface);
    RESOLVE(InternalNotifyDDStartOrStop);
    RESOLVE(InternalRegisterWindowPropInterface);
    RESOLVE(InternalSetOleThunkWowPtr);
#undef RESOLVE

    g_pCanMakeOutCall = pInternalCanMakeOutCall;

    /* ---- Pre-CoInitializeEx apartment state checks ---- */
    {
        ESP_BEGIN();
        BOOL apt_before = pInternalIsApartmentInitialized();
        ESP_CHECK("InternalIsApartmentInitialized pre-init ESP");
        CHECK(apt_before == FALSE, "InternalIsApartmentInitialized FALSE before CoInitializeEx");

        ESP_BEGIN();
        HRESULT hr_tls_pre = pInternalSetAptCallCtrlOnTlsIfRequired();
        ESP_CHECK("InternalSetAptCallCtrlOnTlsIfRequired pre-init ESP");
        CHECK(hr_tls_pre == CO_E_NOTINITIALIZED, "InternalSetAptCallCtrlOnTlsIfRequired CO_E_NOTINITIALIZED pre-init");

        ESP_BEGIN();
        HRESULT hr_out_pre = pInternalCanMakeOutCall(1u, &IID_IUnknown_L);
        ESP_CHECK("InternalCanMakeOutCall pre-init ESP");
        CHECK(hr_out_pre == CO_E_NOTINITIALIZED, "InternalCanMakeOutCall CO_E_NOTINITIALIZED pre-init");

        TestObj pre_obj = { &g_testobj_vtbl, 1, NULL };
        OBJREF_T pre_ref;
        memset(&pre_ref, 0, sizeof(pre_ref));
        ESP_BEGIN();
        HRESULT hr_m_pre = pInternalMarshalObjRef(&pre_ref, &IID_IUnknown_L, (IUnknown *)&pre_obj, 0, MSHCTX_INPROC, NULL);
        ESP_CHECK("InternalMarshalObjRef pre-init ESP");
        CHECK(hr_m_pre == CO_E_NOTINITIALIZED, "InternalMarshalObjRef CO_E_NOTINITIALIZED pre-init");

        ESP_BEGIN();
        BOOL surr_before = pInternalCoIsSurrogateProcess();
        ESP_CHECK("InternalCoIsSurrogateProcess initial ESP");
        CHECK(surr_before == FALSE, "InternalCoIsSurrogateProcess FALSE initially");
    }

    /* ---- Group 1: Exception Filters (4) ---- */
    {
        EXCEPTION_RECORD er_av;
        memset(&er_av, 0, sizeof(er_av));
        er_av.ExceptionCode = STATUS_ACCESS_VIOLATION;
        EXCEPTION_POINTERS ep_av = { &er_av, NULL };

        EXCEPTION_RECORD er_bp;
        memset(&er_bp, 0, sizeof(er_bp));
        er_bp.ExceptionCode = STATUS_BREAKPOINT;
        EXCEPTION_POINTERS ep_bp = { &er_bp, NULL };

        EXCEPTION_RECORD er_so;
        memset(&er_so, 0, sizeof(er_so));
        er_so.ExceptionCode = STATUS_STACK_OVERFLOW;
        EXCEPTION_POINTERS ep_so = { &er_so, NULL };

        EXCEPTION_POINTERS ep_bad_er = { (EXCEPTION_RECORD *)g_noaccess, NULL };

        ESP_BEGIN();
        CHECK(pInternalAppInvokeExceptionFilter(&ep_av, NULL, &IID_IUnknown_L, 3) == EXCEPTION_EXECUTE_HANDLER, "AppInvoke AV -> EXECUTE_HANDLER");
        ESP_CHECK("InternalAppInvokeExceptionFilter AV ESP");
        CHECK(pInternalAppInvokeExceptionFilter(&ep_bp, NULL, &IID_IUnknown_L, 3) == EXCEPTION_CONTINUE_SEARCH, "AppInvoke BP -> CONTINUE_SEARCH");
        CHECK(pInternalAppInvokeExceptionFilter(&ep_so, NULL, NULL, 0) == EXCEPTION_CONTINUE_SEARCH, "AppInvoke SO -> CONTINUE_SEARCH");
        CHECK(pInternalAppInvokeExceptionFilter(NULL, NULL, NULL, 0) == EXCEPTION_CONTINUE_SEARCH, "AppInvoke NULL -> CONTINUE_SEARCH");
        CHECK(pInternalAppInvokeExceptionFilter((EXCEPTION_POINTERS *)g_noaccess, NULL, (const GUID *)g_noaccess, 0) == EXCEPTION_CONTINUE_SEARCH, "AppInvoke NOACCESS -> CONTINUE_SEARCH");
        CHECK(pInternalAppInvokeExceptionFilter(&ep_bad_er, NULL, NULL, 0) == EXCEPTION_CONTINUE_SEARCH, "AppInvoke bad ER -> CONTINUE_SEARCH");

        ESP_BEGIN();
        CHECK(pInternalCallAsProxyExceptionFilter(&ep_av) == EXCEPTION_EXECUTE_HANDLER, "CallAsProxy AV -> EXECUTE_HANDLER");
        ESP_CHECK("InternalCallAsProxyExceptionFilter ESP");
        CHECK(pInternalCallAsProxyExceptionFilter(&ep_bp) == EXCEPTION_CONTINUE_SEARCH, "CallAsProxy BP -> CONTINUE_SEARCH");
        CHECK(pInternalCallAsProxyExceptionFilter((EXCEPTION_POINTERS *)g_noaccess) == EXCEPTION_CONTINUE_SEARCH, "CallAsProxy NOACCESS -> CONTINUE_SEARCH");

        ESP_BEGIN();
        CHECK(pInternalCallFrameExceptionFilter(&ep_av) == EXCEPTION_EXECUTE_HANDLER, "CallFrame AV -> EXECUTE_HANDLER");
        ESP_CHECK("InternalCallFrameExceptionFilter ESP");
        CHECK(pInternalCallFrameExceptionFilter(&ep_so) == EXCEPTION_CONTINUE_SEARCH, "CallFrame SO -> CONTINUE_SEARCH");
        CHECK(pInternalCallFrameExceptionFilter((EXCEPTION_POINTERS *)g_noaccess) == EXCEPTION_CONTINUE_SEARCH, "CallFrame NOACCESS -> CONTINUE_SEARCH");

        ESP_BEGIN();
        CHECK(pInternalServerExceptionFilter(&ep_av) == EXCEPTION_EXECUTE_HANDLER, "Server AV -> EXECUTE_HANDLER");
        ESP_CHECK("InternalServerExceptionFilter ESP");
        CHECK(pInternalServerExceptionFilter(&ep_bp) == EXCEPTION_CONTINUE_SEARCH, "Server BP -> CONTINUE_SEARCH");
        CHECK(pInternalServerExceptionFilter((EXCEPTION_POINTERS *)g_noaccess) == EXCEPTION_CONTINUE_SEARCH, "Server NOACCESS -> CONTINUE_SEARCH");
    }

    /* ---- Initialize STA apartment for Groups 2-5 ---- */
    HRESULT hr_init = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr_init), "CoInitializeEx(STA)");

    ESP_BEGIN();
    CHECK(pInternalIsApartmentInitialized() == TRUE, "InternalIsApartmentInitialized TRUE after CoInitializeEx");
    ESP_CHECK("InternalIsApartmentInitialized post-init ESP");

    ESP_BEGIN();
    CHECK(pInternalSetAptCallCtrlOnTlsIfRequired() == S_OK, "InternalSetAptCallCtrlOnTlsIfRequired S_OK");
    ESP_CHECK("InternalSetAptCallCtrlOnTlsIfRequired post-init ESP");

    /* Create a message-only window for DDE, modal loop, and window-prop tests */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc   = test_wndproc;
    wc.hInstance     = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TitaniaCB3TestWnd560";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"CB3", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW HWND_MESSAGE");

    /* ---- Group 2: Class Cache & DDE (4) ---- */
    {
        ESP_BEGIN();
        CHECK(pInternalCCSetDdeServerWindow(0, hwnd) == FALSE, "CCSetDdeServerWindow key=0 FALSE");
        ESP_CHECK("InternalCCSetDdeServerWindow key=0 ESP");
        CHECK(pInternalCCSetDdeServerWindow(0x5601u, (HWND)(uintptr_t)0xDEADBEEFu) == FALSE, "CCSetDdeServerWindow bad HWND FALSE");
        CHECK(pInternalCCSetDdeServerWindow(0x5601u, hwnd) == TRUE, "CCSetDdeServerWindow valid TRUE");

        DDECLASSINFO_T dde;
        memset(&dde, 0, sizeof(dde));
        dde.dwRegistrationKey = 0x5601u;
        ESP_BEGIN();
        CHECK(pInternalCCGetClassInformationFromKey(&dde) == TRUE, "CCGetClassInformationFromKey found TRUE");
        ESP_CHECK("InternalCCGetClassInformationFromKey ESP");
        CHECK(dde.dwRegistrationKey == 0x5601u && dde.dwThreadId == GetCurrentThreadId(), "CCGetClassInformationFromKey fields match");

        memset(&dde, 0, sizeof(dde));
        dde.dwRegistrationKey = 0x99999u;
        CHECK(pInternalCCGetClassInformationFromKey(&dde) == FALSE, "CCGetClassInformationFromKey missing FALSE");
        CHECK(pInternalCCGetClassInformationFromKey(NULL) == FALSE, "CCGetClassInformationFromKey NULL FALSE");
        CHECK(pInternalCCGetClassInformationFromKey((DDECLASSINFO_T *)g_noaccess) == FALSE, "CCGetClassInformationFromKey NOACCESS FALSE");

        /* Register a live COM class object and query via InternalCCGetClassInformationForDde */
        DWORD co_reg = 0;
        HRESULT hr_reg = CoRegisterClassObject(&CLSID_Test560, (IUnknown *)&g_factory_obj, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &co_reg);
        CHECK(hr_reg == S_OK && co_reg != 0, "CoRegisterClassObject for DDE test");

        memset(&dde, 0, sizeof(dde));
        dde.dwContextMask = CLSCTX_LOCAL_SERVER;
        dde.fClaimFactory = TRUE;
        ESP_BEGIN();
        BOOL got_dde = pInternalCCGetClassInformationForDde(&CLSID_Test560, &dde);
        ESP_CHECK("InternalCCGetClassInformationForDde ESP");
        CHECK(got_dde == TRUE && dde.punk != NULL, "CCGetClassInformationForDde claimed factory");
        if (dde.punk) IUnknown_Release(dde.punk);

        memset(&dde, 0, sizeof(dde));
        CHECK(pInternalCCGetClassInformationForDde(&CLSID_Unreg560, &dde) == FALSE, "CCGetClassInformationForDde unregistered FALSE");
        CHECK(pInternalCCGetClassInformationForDde((const GUID *)g_noaccess, &dde) == FALSE, "CCGetClassInformationForDde NOACCESS clsid FALSE");
        CHECK(pInternalCCGetClassInformationForDde(&CLSID_Test560, (DDECLASSINFO_T *)g_noaccess) == FALSE, "CCGetClassInformationForDde NOACCESS info FALSE");

        CHECK(pInternalCCSetDdeServerWindow(0x5601u, NULL) == TRUE, "CCSetDdeServerWindow clear TRUE");
        CHECK(pInternalCCSetDdeServerWindow(0x99999u, NULL) == FALSE, "CCSetDdeServerWindow clear unknown FALSE");
        CoRevokeClassObject(co_reg);

        ESP_BEGIN();
        pInternalCCFreeUnused(0);
        ESP_CHECK("InternalCCFreeUnused ESP");
    }

    /* ---- Group 3: ObjRef / OXID / Marshaling / Identity (8) ---- */
    {
        TestObj obj = { &g_testobj_vtbl, 1, NULL };
        OBJREF_T oref;
        memset(&oref, 0, sizeof(oref));

        /* Normal marshal -> FillLocalOXIDInfo -> CompleteObjRef -> Unmarshal -> consumed */
        ESP_BEGIN();
        HRESULT hr = pInternalMarshalObjRef(&oref, &IID_TestCustom, (IUnknown *)&obj, MSHLFLAGS_NORMAL, MSHCTX_INPROC, NULL);
        ESP_CHECK("InternalMarshalObjRef ESP");
        CHECK(hr == S_OK, "InternalMarshalObjRef NORMAL S_OK");
        CHECK(oref.signature == 0x574F454Du && oref.flags == 1u, "OBJREF MEOW/STANDARD header");
        CHECK(IsEqualGUID(&oref.iid, &IID_TestCustom), "OBJREF IID preserved");
        CHECK(obj.refs == 2, "InternalMarshalObjRef AddRefs object");

        OXID_INFO_T oxid;
        memset(&oxid, 0, sizeof(oxid));
        ESP_BEGIN();
        hr = pInternalFillLocalOXIDInfo(&oref, &oxid);
        ESP_CHECK("InternalFillLocalOXIDInfo ESP");
        CHECK(hr == S_OK && oxid.dwPid == GetCurrentProcessId() && oxid.dwTid == GetCurrentThreadId(), "InternalFillLocalOXIDInfo pid/tid");
        CHECK(oxid.version.MajorVersion == 5 && oxid.version.MinorVersion == 7, "InternalFillLocalOXIDInfo version 5.7");

        OBJREF_T oref2;
        memset(&oref2, 0, sizeof(oref2));
        BOOL is_local = FALSE;
        ESP_BEGIN();
        hr = pInternalCompleteObjRef(&oref2, &oxid, &IID_TestCustom, &is_local);
        ESP_CHECK("InternalCompleteObjRef ESP");
        CHECK(hr == S_OK && is_local == TRUE && oref2.signature == 0x574F454Du, "InternalCompleteObjRef local S_OK");

        void *unm = NULL;
        ESP_BEGIN();
        hr = pInternalUnmarshalObjRef(&oref, &unm, FALSE);
        ESP_CHECK("InternalUnmarshalObjRef ESP");
        CHECK(hr == S_OK && unm == (void *)&obj, "InternalUnmarshalObjRef returns original object");
        if (unm) IUnknown_Release((IUnknown *)unm);
        CHECK(obj.refs == 1, "Object refcount back to 1 after NORMAL unmarshal+release");

        unm = NULL;
        hr = pInternalUnmarshalObjRef(&oref, &unm, FALSE);
        CHECK(hr == CO_E_OBJNOTCONNECTED && unm == NULL, "Second NORMAL unmarshal returns CO_E_OBJNOTCONNECTED");

        /* TABLESTRONG marshal -> unmarshal twice -> ReleaseMarshalObjRef -> consumed */
        memset(&oref, 0, sizeof(oref));
        hr = pInternalMarshalObjRef(&oref, &IID_TestCustom, (IUnknown *)&obj, MSHLFLAGS_TABLESTRONG, MSHCTX_INPROC, NULL);
        CHECK(hr == S_OK && obj.refs == 2, "TABLESTRONG marshal S_OK");
        void *u1 = NULL, *u2 = NULL;
        CHECK(pInternalUnmarshalObjRef(&oref, &u1, TRUE) == S_OK && u1 == (void *)&obj, "TABLESTRONG unmarshal #1");
        CHECK(pInternalUnmarshalObjRef(&oref, &u2, TRUE) == S_OK && u2 == (void *)&obj, "TABLESTRONG unmarshal #2");
        if (u1) IUnknown_Release((IUnknown *)u1);
        if (u2) IUnknown_Release((IUnknown *)u2);
        CHECK(obj.refs == 2, "TABLESTRONG holds ref until release");

        ESP_BEGIN();
        hr = pInternalReleaseMarshalObjRef(&oref);
        ESP_CHECK("InternalReleaseMarshalObjRef ESP");
        CHECK(hr == S_OK && obj.refs == 1, "InternalReleaseMarshalObjRef releases ref");
        CHECK(pInternalReleaseMarshalObjRef(&oref) == CO_E_OBJNOTCONNECTED, "Double ReleaseMarshalObjRef -> CO_E_OBJNOTCONNECTED");

        ESP_BEGIN();
        pInternalFreeObjRef(&oref);
        ESP_CHECK("InternalFreeObjRef ESP");
        CHECK(oref.signature == 0 && oref.flags == 0, "InternalFreeObjRef clears header");
        pInternalFreeObjRef(NULL);
        pInternalFreeObjRef((OBJREF_T *)g_noaccess);

        /* Bad pointers on OBJREF APIs */
        CHECK(pInternalMarshalObjRef((OBJREF_T *)g_noaccess, &IID_IUnknown_L, (IUnknown *)&obj, 0, MSHCTX_INPROC, NULL) == E_INVALIDARG, "MarshalObjRef NOACCESS");
        CHECK(pInternalUnmarshalObjRef((OBJREF_T *)g_noaccess, &u1, FALSE) == E_INVALIDARG, "UnmarshalObjRef NOACCESS objref");
        CHECK(pInternalUnmarshalObjRef(&oref, (void **)g_noaccess, FALSE) == E_POINTER, "UnmarshalObjRef NOACCESS ppv");
        CHECK(pInternalFillLocalOXIDInfo(&oref, (OXID_INFO_T *)g_noaccess) == E_INVALIDARG, "FillLocalOXIDInfo NOACCESS");
        CHECK(pInternalCompleteObjRef((OBJREF_T *)g_noaccess, &oxid, &IID_IUnknown_L, &is_local) == E_INVALIDARG, "CompleteObjRef NOACCESS");
        CHECK(pInternalReleaseMarshalObjRef((OBJREF_T *)g_noaccess) == E_INVALIDARG, "ReleaseMarshalObjRef NOACCESS");

        /* InternalCreateIdentityHandler (non-aggregated & aggregated + IMarshal roundtrip) */
        IUnknown *id_unk = NULL;
        ESP_BEGIN();
        hr = pInternalCreateIdentityHandler(NULL, 0, NULL, GetCurrentThreadId(), &IID_IUnknown_L, (void **)&id_unk);
        ESP_CHECK("InternalCreateIdentityHandler ESP");
        CHECK(hr == S_OK && id_unk != NULL, "CreateIdentityHandler non-agg S_OK");
        if (id_unk) {
            IMarshal *pm = NULL;
            CHECK(IUnknown_QueryInterface(id_unk, &IID_IMarshal_L, (void **)&pm) == S_OK && pm != NULL, "IdentityHandler QI(IMarshal)");
            if (pm) {
                GUID uclsid;
                DWORD msz = 0;
                CHECK(IMarshal_GetUnmarshalClass(pm, &IID_IUnknown_L, id_unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &uclsid) == S_OK, "IdentityHandler GetUnmarshalClass");
                CHECK(IMarshal_GetMarshalSizeMax(pm, &IID_IUnknown_L, id_unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &msz) == S_OK && msz > 0, "IdentityHandler GetMarshalSizeMax");
                CHECK(IMarshal_GetUnmarshalClass(pm, &IID_IUnknown_L, id_unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, (GUID *)g_noaccess) == E_POINTER, "IdentityHandler GetUnmarshalClass NOACCESS");
                IMarshal_Release(pm);
            }
            IUnknown_Release(id_unk);
        }

        TestObj outer = { &g_testobj_vtbl, 1, NULL };
        void *bad_agg = NULL;
        CHECK(pInternalCreateIdentityHandler((IUnknown *)&outer, 0, NULL, 0, &IID_IMarshal_L, &bad_agg) == CLASS_E_NOAGGREGATION, "IdentityHandler agg non-IUnknown -> CLASS_E_NOAGGREGATION");
        IUnknown *inner_id = NULL;
        CHECK(pInternalCreateIdentityHandler((IUnknown *)&outer, 0, NULL, 0, &IID_IUnknown_L, (void **)&inner_id) == S_OK && inner_id != NULL, "IdentityHandler agg IUnknown S_OK");
        CHECK(outer.refs == 1, "IdentityHandler agg does not AddRef outer (zero cycle)");
        if (inner_id) {
            outer.inner = inner_id;
            IMarshal *pm = NULL;
            CHECK(IUnknown_QueryInterface((IUnknown *)&outer, &IID_IMarshal_L, (void **)&pm) == S_OK && pm != NULL, "Agg outer QI(IMarshal)");
            CHECK(outer.refs == 2, "Agg IMarshal AddRef delegates to outer");
            if (pm) {
                /* C2 regression: PAGE_NOACCESS pv into StdIdentityMarshalTearOff::MarshalInterface must return E_INVALIDARG */
                IStream *stm = NULL;
                if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm) {
                    CHECK(IMarshal_MarshalInterface(pm, stm, &IID_IUnknown_L, g_noaccess, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == E_INVALIDARG,
                          "C2: StdIdentity MarshalInterface NOACCESS pv -> E_INVALIDARG");
                    IStream_Release(stm);
                }
                IMarshal_Release(pm);
            }
            CHECK(outer.refs == 1, "Agg IMarshal Release delegates to outer");

            /* M6 regression: Aggregated QI(IID_IStdIdentity) must delegate AddRef/Release to outer */
            IUnknown *pstdid = NULL;
            CHECK(IUnknown_QueryInterface((IUnknown *)&outer, &IID_IStdId_L, (void **)&pstdid) == S_OK && pstdid != NULL, "M6: Agg outer QI(IStdIdentity)");
            CHECK(outer.refs == 2, "M6: Agg IStdIdentity AddRef delegates to outer");
            if (pstdid) IUnknown_Release(pstdid);
            CHECK(outer.refs == 1, "M6: Agg IStdIdentity Release delegates to outer");

            outer.inner = NULL;
            IUnknown_Release(inner_id);
        }
        CHECK(pInternalCreateIdentityHandler(NULL, 0, NULL, 0, &IID_IUnknown_L, (void **)g_noaccess) == E_POINTER, "IdentityHandler NOACCESS ppv");

        /* InternalCreateCAggId (non-aggregated & aggregated) */
        IUnknown *agg_unk = NULL;
        ESP_BEGIN();
        hr = pInternalCreateCAggId(&CLSID_Test560, 0, NULL, &IID_IStdId_L, (void **)&agg_unk);
        ESP_CHECK("InternalCreateCAggId ESP");
        CHECK(hr == S_OK && agg_unk != NULL, "CreateCAggId non-agg S_OK");
        if (agg_unk) {
            IMarshal *pm = NULL;
            CHECK(IUnknown_QueryInterface(agg_unk, &IID_IMarshal_L, (void **)&pm) == S_OK && pm != NULL, "CAggId QI(IMarshal)");
            if (pm) {
                /* C2 regression: PAGE_NOACCESS pv into AggIdMarshalTearOff::MarshalInterface must return E_INVALIDARG */
                IStream *stm = NULL;
                if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm) {
                    CHECK(IMarshal_MarshalInterface(pm, stm, &IID_IUnknown_L, g_noaccess, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == E_INVALIDARG,
                          "C2: AggId MarshalInterface NOACCESS pv -> E_INVALIDARG");
                    IStream_Release(stm);
                }
                IMarshal_Release(pm);
            }
            IUnknown_Release(agg_unk);
        }
        CHECK(pInternalCreateCAggId(&CLSID_Test560, 0, (IUnknown *)&outer, &IID_IMarshal_L, &bad_agg) == CLASS_E_NOAGGREGATION, "CreateCAggId agg non-IUnknown -> CLASS_E_NOAGGREGATION");
        IUnknown *inner_agg = NULL;
        CHECK(pInternalCreateCAggId(&CLSID_Test560, 0, (IUnknown *)&outer, &IID_IUnknown_L, (void **)&inner_agg) == S_OK && inner_agg != NULL, "CreateCAggId agg IUnknown S_OK");
        CHECK(outer.refs == 1, "CreateCAggId agg zero cycle");
        if (inner_agg) {
            outer.inner = inner_agg;
            IUnknown *pstdid = NULL;
            CHECK(IUnknown_QueryInterface((IUnknown *)&outer, &IID_IStdId_L, (void **)&pstdid) == S_OK && pstdid != NULL, "M6: CAggId Agg QI(IStdIdentity)");
            CHECK(outer.refs == 2, "M6: CAggId Agg IStdIdentity delegates AddRef to outer");
            if (pstdid) IUnknown_Release(pstdid);
            CHECK(outer.refs == 1, "M6: CAggId Agg IStdIdentity delegates Release to outer");
            outer.inner = NULL;
            IUnknown_Release(inner_agg);
        }
        CHECK(pInternalCreateCAggId((const GUID *)g_noaccess, 0, NULL, &IID_IUnknown_L, &bad_agg) == E_INVALIDARG, "CreateCAggId NOACCESS clsid");
        CHECK(pInternalCreateCAggId(&CLSID_Test560, 0, NULL, &IID_IUnknown_L, (void **)g_noaccess) == E_POINTER, "CreateCAggId NOACCESS ppv");

        /* M4 regression: compact 72-byte OBJREF_STANDARD abutting PAGE_NOACCESS guard page */
        {
            BYTE *two_pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(two_pages != NULL, "M4: VirtualAlloc 2 pages");
            if (two_pages) {
                DWORD oldp = 0;
                CHECK(VirtualProtect(two_pages + 4096, 4096, PAGE_NOACCESS, &oldp), "M4: guard page PAGE_NOACCESS");
                OBJREF_T *compact_ref = (OBJREF_T *)(two_pages + 4096 - 72);
                memset(compact_ref, 0, 72);
                CHECK(pInternalMarshalObjRef(compact_ref, &IID_TestCustom, (IUnknown *)&obj, MSHLFLAGS_TABLESTRONG, MSHCTX_INPROC, NULL) == S_OK,
                      "M4: InternalMarshalObjRef compact 72B abutting PAGE_NOACCESS");
                OXID_INFO_T compact_ox;
                memset(&compact_ox, 0, sizeof(compact_ox));
                CHECK(pInternalFillLocalOXIDInfo(compact_ref, &compact_ox) == S_OK,
                      "M4: InternalFillLocalOXIDInfo compact 72B");
                void *cu = NULL;
                CHECK(pInternalUnmarshalObjRef(compact_ref, &cu, FALSE) == S_OK && cu == (void *)&obj,
                      "M4: InternalUnmarshalObjRef compact 72B");
                if (cu) IUnknown_Release((IUnknown *)cu);
                CHECK(pInternalReleaseMarshalObjRef(compact_ref) == S_OK,
                      "M4: InternalReleaseMarshalObjRef compact 72B");
                BOOL loc = FALSE;
                CHECK(pInternalCompleteObjRef(compact_ref, &compact_ox, &IID_TestCustom, &loc) == S_OK && loc == TRUE,
                      "M4: InternalCompleteObjRef compact 72B");
                pInternalFreeObjRef(compact_ref);
                CHECK(compact_ref->signature == 0 && compact_ref->flags == 0, "M4: InternalFreeObjRef compact 72B");

                /* M4: InternalCompleteObjRef must NOT clobber OBJREF_CUSTOM into OBJREF_STANDARD */
                OBJREF_T cust_ref;
                memset(&cust_ref, 0, sizeof(cust_ref));
                cust_ref.signature = 0x574F454Du;
                cust_ref.flags = 4u; /* OBJREF_CUSTOM */
                CHECK(pInternalCompleteObjRef(&cust_ref, &compact_ox, &IID_TestCustom, &loc) == (HRESULT)0x8001011D,
                      "M4: InternalCompleteObjRef rejects OBJREF_CUSTOM without clobbering");
                CHECK(cust_ref.flags == 4u, "M4: OBJREF_CUSTOM flags preserved");

                /* M4: invalid DUALSTRINGARRAY (wSecurityOffset > wNumEntries) rejected */
                DUALSTRINGARRAY_T bad_dsa = { 2, 10, { 0, 0 } };
                compact_ox.psa = &bad_dsa;
                memset(compact_ref, 0, 72);
                CHECK(pInternalCompleteObjRef(compact_ref, &compact_ox, &IID_TestCustom, &loc) == E_INVALIDARG,
                      "M4: InternalCompleteObjRef rejects malformed DUALSTRINGARRAY");

                VirtualFree(two_pages, 0, MEM_RELEASE);
            }

            /* m9 regression: mutually exclusive TABLESTRONG|TABLEWEAK rejected; TABLEWEAK sets cPublicRefs=0 */
            OBJREF_T wk_ref;
            memset(&wk_ref, 0, sizeof(wk_ref));
            CHECK(pInternalMarshalObjRef(&wk_ref, &IID_TestCustom, (IUnknown *)&obj,
                                         MSHLFLAGS_TABLESTRONG | MSHLFLAGS_TABLEWEAK, MSHCTX_INPROC, NULL) == E_INVALIDARG,
                  "m9: TABLESTRONG|TABLEWEAK rejected");
            CHECK(pInternalMarshalObjRef(&wk_ref, &IID_TestCustom, (IUnknown *)&obj,
                                         MSHLFLAGS_TABLEWEAK, MSHCTX_INPROC, NULL) == S_OK,
                  "m9: TABLEWEAK marshal S_OK");
            CHECK(wk_ref.u_objref.u_standard.std.cPublicRefs == 0u && obj.refs == 1,
                  "m9: TABLEWEAK cPublicRefs=0 and holds no strong ref");
            CHECK(pInternalReleaseMarshalObjRef(&wk_ref) == S_OK && obj.refs == 1,
                  "m9: TABLEWEAK release S_OK without under-releasing obj");
        }
    }

    /* ---- Group 4: Apartment / Call Control / Channel / STA & Stub Invoke (9) ---- */
    {
        /* m10 regression: InternalCallerIsAppContainer must preserve LastError */
        BOOL is_ac = TRUE;
        SetLastError(0x13572468u);
        ESP_BEGIN();
        HRESULT hr = pInternalCallerIsAppContainer(&is_ac);
        ESP_CHECK("InternalCallerIsAppContainer ESP");
        CHECK(hr == S_OK && is_ac == FALSE, "InternalCallerIsAppContainer S_OK & FALSE");
        CHECK(GetLastError() == 0x13572468u, "m10: InternalCallerIsAppContainer preserves LastError");
        CHECK(pInternalCallerIsAppContainer(NULL) == E_POINTER, "InternalCallerIsAppContainer NULL -> E_POINTER");
        CHECK(pInternalCallerIsAppContainer((BOOL *)g_noaccess) == E_POINTER, "InternalCallerIsAppContainer NOACCESS -> E_POINTER");

        ESP_BEGIN();
        CHECK(pInternalCanMakeOutCall(1u, &IID_IUnknown_L) == S_OK, "CanMakeOutCall sync S_OK");
        ESP_CHECK("InternalCanMakeOutCall ESP");
        CHECK(pInternalCanMakeOutCall(99u, &IID_IUnknown_L) == E_INVALIDARG, "CanMakeOutCall invalid callcat");
        CHECK(pInternalCanMakeOutCall(1u, (const GUID *)g_noaccess) == E_INVALIDARG, "CanMakeOutCall NOACCESS riid");

        IRpcChannelBuffer_T chnl = { &g_chnl_vtbl, 1, 0 };
        IRpcStubBuffer_T stub = { &g_stub_vtbl, 1, 0, FALSE, S_OK, S_OK };
        RPCOLEMESSAGE_T msg;
        memset(&msg, 0, sizeof(msg));
        ULONG status = 0;

        ESP_BEGIN();
        hr = pInternalCMLSendReceive(&msg, &status, &chnl);
        ESP_CHECK("InternalCMLSendReceive ESP");
        CHECK(hr == S_OK && chnl.send_calls == 1 && status == 0x1234u && msg.cbBuffer == 42u, "CMLSendReceive dispatches SendReceive");
        CHECK(pInternalCMLSendReceive((RPCOLEMESSAGE_T *)g_noaccess, &status, &chnl) == E_INVALIDARG, "CMLSendReceive NOACCESS msg");
        CHECK(pInternalCMLSendReceive(&msg, (ULONG *)g_noaccess, &chnl) == E_INVALIDARG, "CMLSendReceive NOACCESS status");
        CHECK(pInternalCMLSendReceive(&msg, &status, (IRpcChannelBuffer_T *)g_noaccess) == E_INVALIDARG, "CMLSendReceive NOACCESS chnl");

        /* C1 regression: exact 6-arg Windows InternalStubInvoke (@24 on i386), pIPIDEntry untouched */
        DWORD fake_stdid = 0x11223344u;
        DWORD fake_ipid_entry = 0x55667788u;
        DWORD fault = 0xDEADBEEFu;
        ESP_BEGIN();
        hr = pInternalStubInvoke(&msg, &fake_stdid, &stub, &chnl, &fake_ipid_entry, &fault);
        ESP_CHECK("C1: InternalStubInvoke 6-arg @24 ESP");
        CHECK(hr == S_OK && stub.invoke_calls == 1 && fault == 0 && msg.rpcFlags == 0xBEEFu, "C1: InternalStubInvoke 6-arg dispatches Invoke");
        CHECK(fake_stdid == 0x11223344u && fake_ipid_entry == 0x55667788u, "C1: pStdId and pIPIDEntry untouched");
        CHECK(pInternalStubInvoke((RPCOLEMESSAGE_T *)g_noaccess, NULL, &stub, &chnl, NULL, &fault) == E_INVALIDARG, "StubInvoke NOACCESS msg");
        CHECK(pInternalStubInvoke(&msg, NULL, &stub, &chnl, NULL, (DWORD *)g_noaccess) == E_INVALIDARG, "StubInvoke NOACCESS fault");

        /* M7 regression: truncated vtable (NULL slot 5 Invoke) rejected cleanly */
        {
            void *trunc_vtbl[6] = { (void *)stub_qi, (void *)stub_addref, (void *)stub_release,
                                    (void *)stub_connect, (void *)stub_disconnect, NULL };
            struct { void **lpVtbl; } bad_stub = { trunc_vtbl };
            CHECK(pInternalStubInvoke(&msg, NULL, (IRpcStubBuffer_T *)&bad_stub, &chnl, NULL, &fault) == E_INVALIDARG,
                  "M7: StubInvoke rejects NULL vtable slot 5");
            CHECK(pInternalSTAInvoke(&msg, 1u, (IRpcStubBuffer_T *)&bad_stub, &chnl, NULL, &fault) == E_INVALIDARG,
                  "M7: STAInvoke rejects NULL vtable slot 5");
        }

        /* STAInvoke with CALLCAT_INPUTSYNC (3): nested sync outcall MUST be blocked with RPC_E_CANTCALLOUT_ININPUTSYNCCALL */
        stub.check_can_make_outcall = TRUE;
        stub.outcall_sync_hr = S_OK;
        stub.outcall_inputsync_hr = E_FAIL;
        fault = 0x1234u;
        ESP_BEGIN();
        hr = pInternalSTAInvoke(&msg, 3u /* CALLCAT_INPUTSYNC */, &stub, &chnl, NULL, &fault);
        ESP_CHECK("InternalSTAInvoke ESP");
        CHECK(hr == S_OK && stub.invoke_calls == 2 && fault == 0, "InternalSTAInvoke dispatches Invoke");
        CHECK(stub.outcall_sync_hr == (HRESULT)0x8001010D, "Nested sync outcall in INPUTSYNC blocked (RPC_E_CANTCALLOUT_ININPUTSYNCCALL)");
        CHECK(stub.outcall_inputsync_hr == S_OK, "Nested inputsync outcall in INPUTSYNC allowed");
        CHECK(pInternalCanMakeOutCall(1u, &IID_IUnknown_L) == S_OK, "Sync outcall allowed again after STAInvoke unwinds");
        CHECK(pInternalSTAInvoke((RPCOLEMESSAGE_T *)g_noaccess, 1u, &stub, &chnl, NULL, &fault) == E_INVALIDARG, "STAInvoke NOACCESS msg");
        CHECK(pInternalSTAInvoke(&msg, 1u, (IRpcStubBuffer_T *)g_noaccess, &chnl, NULL, &fault) == E_INVALIDARG, "STAInvoke NOACCESS stub");

        /* InternalDoATClassCreate */
        IUnknown *created = NULL;
        ESP_BEGIN();
        hr = pInternalDoATClassCreate(mock_dll_get_class_object, &CLSID_Test560, &IID_IUnknown_L, &created);
        ESP_CHECK("InternalDoATClassCreate ESP");
        CHECK(hr == S_OK && g_gco_calls == 1 && created == (IUnknown *)&g_factory_obj, "InternalDoATClassCreate invokes callback & returns object");
        if (created) IUnknown_Release(created);
        CHECK(pInternalDoATClassCreate(mock_dll_get_class_object, &CLSID_Test560, &IID_IUnknown_L, (IUnknown **)g_noaccess) == E_POINTER, "DoATClassCreate NOACCESS ppunk");
        CHECK(pInternalDoATClassCreate((PFN_GCO)g_noaccess, &CLSID_Test560, &IID_IUnknown_L, &created) == E_INVALIDARG, "DoATClassCreate NOACCESS pfn");
        CHECK(pInternalDoATClassCreate(mock_dll_get_class_object, (const GUID *)g_noaccess, &IID_IUnknown_L, &created) == E_INVALIDARG, "DoATClassCreate NOACCESS clsid");

        /* InternalOleModalLoopBlockFn */
        g_app_msg_seen = 0;
        PostMessageW(hwnd, WM_APP + 56, 0, 0);
        ESP_BEGIN();
        hr = pInternalOleModalLoopBlockFn();
        ESP_CHECK("InternalOleModalLoopBlockFn ESP");
        CHECK(hr == S_OK && g_app_msg_seen == 1, "InternalOleModalLoopBlockFn pumps queued message & returns S_OK");
    }

    /* ---- Group 5: Surrogate / Disconnect / WinProp / DragDrop / WOW / Hook (9) ---- */
    {
        TestObj obj = { &g_testobj_vtbl, 1, NULL };

        ESP_BEGIN();
        CHECK(pHkOleRegisterObject(&CLSID_Test560, &IID_IUnknown_L, &obj, TRUE) == S_OK, "HkOleRegisterObject S_OK");
        ESP_CHECK("HkOleRegisterObject ESP");
        CHECK(pHkOleRegisterObject(NULL, &IID_IUnknown_L, &obj, FALSE) == E_INVALIDARG, "HkOleRegisterObject NULL clsid");
        CHECK(pHkOleRegisterObject(&CLSID_Test560, (const GUID *)g_noaccess, &obj, FALSE) == E_INVALIDARG, "HkOleRegisterObject NOACCESS iid");
        CHECK(pHkOleRegisterObject(&CLSID_Test560, &IID_IUnknown_L, g_noaccess, FALSE) == E_INVALIDARG, "HkOleRegisterObject NOACCESS pvObject");

        /* Surrogate registration */
        ESP_BEGIN();
        CHECK(pInternalCoRegisterSurrogatedObject((IUnknown *)&obj) == S_OK, "CoRegisterSurrogatedObject S_OK");
        ESP_CHECK("InternalCoRegisterSurrogatedObject ESP");
        CHECK(obj.refs == 2, "CoRegisterSurrogatedObject holds ref");
        CHECK(pInternalCoRegisterSurrogatedObject((IUnknown *)&obj) == S_OK && obj.refs == 2, "CoRegisterSurrogatedObject deduplicates");
        CHECK(pInternalCoIsSurrogateProcess() == TRUE, "InternalCoIsSurrogateProcess TRUE after surrogate registration");
        CHECK(pInternalCoRegisterSurrogatedObject((IUnknown *)g_noaccess) == E_INVALIDARG, "CoRegisterSurrogatedObject NOACCESS");

        /* Disconnect callback */
        void *disc_cookie = NULL;
        LONG refs_before = obj.refs;
        ESP_BEGIN();
        HRESULT hr = pInternalCoRegisterDisconnectCallback(&IID_IUnknown_L, 0, (IUnknown *)&obj, (void *)mock_disconnect_cb, (void *)(uintptr_t)0x1111u, &disc_cookie);
        ESP_CHECK("InternalCoRegisterDisconnectCallback ESP");
        CHECK(hr == S_OK && disc_cookie != NULL && obj.refs == refs_before + 1, "CoRegisterDisconnectCallback S_OK + ref");
        void *bad_cookie = NULL;
        CHECK(pInternalCoRegisterDisconnectCallback(&IID_IUnknown_L, 0, (IUnknown *)&obj, (void *)mock_disconnect_cb, NULL, (void **)g_noaccess) == E_POINTER, "CoRegisterDisconnectCallback NOACCESS cookie");
        CHECK(pInternalCoRegisterDisconnectCallback(&IID_IUnknown_L, 0, (IUnknown *)&obj, g_noaccess, NULL, &bad_cookie) == E_INVALIDARG && bad_cookie == NULL, "CoRegisterDisconnectCallback NOACCESS cb");

        ESP_BEGIN();
        hr = pInternalCoUnregisterDisconnectCallback(disc_cookie);
        ESP_CHECK("InternalCoUnregisterDisconnectCallback ESP");
        CHECK(hr == S_OK && obj.refs == refs_before, "CoUnregisterDisconnectCallback S_OK + releases ref");
        CHECK(pInternalCoUnregisterDisconnectCallback(disc_cookie) == E_INVALIDARG, "Double CoUnregisterDisconnectCallback -> E_INVALIDARG");
        CHECK(pInternalCoUnregisterDisconnectCallback(NULL) == E_INVALIDARG, "CoUnregisterDisconnectCallback NULL -> E_INVALIDARG");

        /* WindowPropInterface register / get / revoke */
        STDOBJREF_T std_in;
        OXID_INFO_T ox_in;
        memset(&std_in, 0, sizeof(std_in));
        memset(&ox_in, 0, sizeof(ox_in));
        std_in.flags = 1; std_in.cPublicRefs = 5; std_in.oxid = 0x1122334455667788ULL; std_in.oid = 0xAABBCCDDEEFF0011ULL;
        std_in.ipid = IID_TestCustom;
        ox_in.dwPid = GetCurrentProcessId(); ox_in.dwTid = GetCurrentThreadId();
        ox_in.version.MajorVersion = 5; ox_in.version.MinorVersion = 7;

        DWORD_PTR wp_cookie = 0;
        ESP_BEGIN();
        hr = pInternalRegisterWindowPropInterface(hwnd, &std_in, &ox_in, &wp_cookie);
        ESP_CHECK("InternalRegisterWindowPropInterface ESP");
        CHECK(hr == S_OK && wp_cookie != 0, "RegisterWindowPropInterface S_OK");

        STDOBJREF_T std_out;
        OXID_INFO_T ox_out;
        memset(&std_out, 0, sizeof(std_out));
        memset(&ox_out, 0, sizeof(ox_out));
        ESP_BEGIN();
        hr = pInternalGetWindowPropInterface(hwnd, wp_cookie, FALSE, &std_out, &ox_out);
        ESP_CHECK("InternalGetWindowPropInterface ESP");
        CHECK(hr == S_OK && std_out.oxid == std_in.oxid && std_out.oid == std_in.oid && ox_out.dwPid == ox_in.dwPid, "GetWindowPropInterface non-revoke matches");

        memset(&std_out, 0, sizeof(std_out));
        CHECK(pInternalGetWindowPropInterface(hwnd, wp_cookie, TRUE, &std_out, &ox_out) == S_OK && std_out.oid == std_in.oid, "GetWindowPropInterface revoke S_OK");
        CHECK(pInternalGetWindowPropInterface(hwnd, wp_cookie, FALSE, &std_out, &ox_out) == E_FAIL, "GetWindowPropInterface after revoke -> E_FAIL");

        CHECK(pInternalRegisterWindowPropInterface(NULL, &std_in, &ox_in, &wp_cookie) == E_INVALIDARG, "RegisterWindowPropInterface NULL hwnd");
        CHECK(pInternalRegisterWindowPropInterface(hwnd, (const STDOBJREF_T *)g_noaccess, &ox_in, &wp_cookie) == E_INVALIDARG, "RegisterWindowPropInterface NOACCESS std");
        CHECK(pInternalRegisterWindowPropInterface(hwnd, &std_in, &ox_in, (DWORD_PTR *)g_noaccess) == E_POINTER, "RegisterWindowPropInterface NOACCESS cookie");
        CHECK(pInternalGetWindowPropInterface(hwnd, 1, FALSE, (STDOBJREF_T *)g_noaccess, &ox_out) == E_INVALIDARG, "GetWindowPropInterface NOACCESS std");
        CHECK(pInternalGetWindowPropInterface(hwnd, 1, FALSE, &std_out, (OXID_INFO_T *)g_noaccess) == E_INVALIDARG, "GetWindowPropInterface NOACCESS oxid");

        /* C3 regression: destroyed window rejected & recycled HWND cannot alias dead window;
         * DDE cache entry for destroyed window pruned cleanly */
        {
            HWND tmp_w = CreateWindowExW(0, wc.lpszClassName, L"CB3Tmp", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
            CHECK(tmp_w != NULL, "C3: CreateWindowExW tmp_w");
            DWORD_PTR tmp_ck = 0;
            CHECK(pInternalRegisterWindowPropInterface(tmp_w, &std_in, &ox_in, &tmp_ck) == S_OK && tmp_ck != 0,
                  "C3: RegisterWindowPropInterface on tmp_w");
            CHECK(pInternalCCSetDdeServerWindow(0x5602u, tmp_w) == TRUE, "C3: CCSetDdeServerWindow on tmp_w");
            DestroyWindow(tmp_w);

            CHECK(pInternalGetWindowPropInterface(tmp_w, tmp_ck, FALSE, &std_out, &ox_out) == E_INVALIDARG,
                  "C3: destroyed window rejected by InternalGetWindowPropInterface");

            DDECLASSINFO_T dde_dead;
            memset(&dde_dead, 0, sizeof(dde_dead));
            dde_dead.dwRegistrationKey = 0x5602u;
            CHECK(pInternalCCGetClassInformationFromKey(&dde_dead) == FALSE,
                  "C3: destroyed DDE window entry pruned from g_dde_cache");

            /* Creating a new window that may recycle tmp_w's HWND slot must NEVER inherit tmp_ck */
            HWND tmp_w2 = CreateWindowExW(0, wc.lpszClassName, L"CB3Tmp2", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
            CHECK(tmp_w2 != NULL, "C3: CreateWindowExW tmp_w2");
            CHECK(pInternalGetWindowPropInterface(tmp_w2, tmp_ck, FALSE, &std_out, &ox_out) == E_FAIL,
                  "C3: recycled/new HWND cannot alias dead window's registration");
            DestroyWindow(tmp_w2);
        }

        /* DragDrop start/stop */
        ESP_BEGIN();
        CHECK(pInternalNotifyDDStartOrStop(TRUE) == S_OK, "InternalNotifyDDStartOrStop(TRUE)");
        ESP_CHECK("InternalNotifyDDStartOrStop ESP");
        CHECK(pInternalNotifyDDStartOrStop(TRUE) == S_OK, "InternalNotifyDDStartOrStop(TRUE) nested");
        CHECK(pInternalNotifyDDStartOrStop(FALSE) == S_OK, "InternalNotifyDDStartOrStop(FALSE) #1");
        CHECK(pInternalNotifyDDStartOrStop(FALSE) == S_OK, "InternalNotifyDDStartOrStop(FALSE) #2");
        CHECK(pInternalNotifyDDStartOrStop(FALSE) == S_OK, "InternalNotifyDDStartOrStop(FALSE) underflow clamp");

        /* WOW thunk ptr */
        DWORD dummy_wow = 0x12345678u;
        ESP_BEGIN();
        pInternalSetOleThunkWowPtr(&dummy_wow);
        ESP_CHECK("InternalSetOleThunkWowPtr valid ESP");
        pInternalSetOleThunkWowPtr(g_noaccess);
        pInternalSetOleThunkWowPtr(NULL);
        ESP_CHECK("InternalSetOleThunkWowPtr NULL ESP");
    }

    DestroyWindow(hwnd);
    CoUninitialize();
    CHECK(pInternalIsApartmentInitialized() == FALSE, "InternalIsApartmentInitialized FALSE after CoUninitialize");

    VirtualFree(g_noaccess, 0, MEM_RELEASE);

    printf("combase_internal_560: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("COMBASE_INTERNAL_560 OK\n");
        return 0;
    }
    return 1;
}
