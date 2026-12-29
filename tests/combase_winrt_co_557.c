/*
 * Topic 557 — combase.dll Wave CB-2 (45 exports) comprehensive test:
 *  - Verifies all 45 CB-2 exports resolve cleanly from combase.dll.
 *  - Exercises real Windows semantics for all 5 groups:
 *    1. WinRT Ro* Error / Activation / Stack Inspection (10)
 *    2. WinRT Strings & Error Propagation (3)
 *    3. COM Call Cancellation, Marshaling, Security & Context (10)
 *    4. COM Context / ServiceDomain / Lifecycle / Verifier / Tracing (14)
 *    5. COM Legacy / TLS Cleanup / PropVariant / Catalog / FuncDescs (8)
 *  - Tests PAGE_NOACCESS / NULL bad-pointer paths across the surface.
 *  - Checks exact i386 ESP preservation (0 stack drift) across all calls.
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oaidl.h>
#include <propidl.h>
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

/* ================================================================== WinRT / COM Types */

typedef struct HSTRING__ *HSTRING;

typedef struct {
    union {
        void *Reserved1;
#ifdef _WIN64
        char Reserved2[24];
#else
        char Reserved2[20];
#endif
    } Reserved;
} HSTRING_HEADER_T;

typedef HRESULT (WINAPI *PINSPECT_MEM_CB)(void *context, UINT_PTR readAddress, UINT32 length, BYTE *buffer);

typedef struct IRestrictedErrorInfo_T IRestrictedErrorInfo_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRestrictedErrorInfo_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRestrictedErrorInfo_T *);
    ULONG   (WINAPI *Release)(IRestrictedErrorInfo_T *);
    HRESULT (WINAPI *GetErrorDetails)(IRestrictedErrorInfo_T *, BSTR *, HRESULT *, BSTR *, BSTR *);
    HRESULT (WINAPI *GetReference)(IRestrictedErrorInfo_T *, BSTR *);
} IRestrictedErrorInfo_Vtbl;
struct IRestrictedErrorInfo_T { const IRestrictedErrorInfo_Vtbl *lpVtbl; };

typedef struct IActivatableClassReg_T IActivatableClassReg_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActivatableClassReg_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActivatableClassReg_T *);
    ULONG   (WINAPI *Release)(IActivatableClassReg_T *);
    HRESULT (WINAPI *GetIids)(IActivatableClassReg_T *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IActivatableClassReg_T *, HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(IActivatableClassReg_T *, int *);
    HRESULT (WINAPI *get_ActivatableClassId)(IActivatableClassReg_T *, HSTRING *);
    HRESULT (WINAPI *get_ActivationType)(IActivatableClassReg_T *, int *);
    HRESULT (WINAPI *get_RegistrationScope)(IActivatableClassReg_T *, int *);
    HRESULT (WINAPI *get_RegisteredTrustLevel)(IActivatableClassReg_T *, int *);
    HRESULT (WINAPI *get_Attributes)(IActivatableClassReg_T *, void **);
} IActivatableClassReg_Vtbl;
struct IActivatableClassReg_T { const IActivatableClassReg_Vtbl *lpVtbl; };

typedef struct IDllServerActivatableReg_T IDllServerActivatableReg_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDllServerActivatableReg_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDllServerActivatableReg_T *);
    ULONG   (WINAPI *Release)(IDllServerActivatableReg_T *);
    HRESULT (WINAPI *GetIids)(IDllServerActivatableReg_T *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IDllServerActivatableReg_T *, HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(IDllServerActivatableReg_T *, int *);
    HRESULT (WINAPI *get_DllPath)(IDllServerActivatableReg_T *, HSTRING *);
    HRESULT (WINAPI *get_ThreadingType)(IDllServerActivatableReg_T *, int *);
} IDllServerActivatableReg_Vtbl;
struct IDllServerActivatableReg_T { const IDllServerActivatableReg_Vtbl *lpVtbl; };

typedef struct IComCatalog_T IComCatalog_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IComCatalog_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IComCatalog_T *);
    ULONG   (WINAPI *Release)(IComCatalog_T *);
    HRESULT (WINAPI *GetClassInfo)(IComCatalog_T *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *GetApplicationInfo)(IComCatalog_T *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *GetProcessInfo)(IComCatalog_T *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *GetServerGroupInfo)(IComCatalog_T *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *GetRetQueueInfo)(IComCatalog_T *, WCHAR *, REFIID, void **);
    HRESULT (WINAPI *GetApplicationInfoForExe)(IComCatalog_T *, WCHAR *, REFIID, void **);
    HRESULT (WINAPI *GetTypeLibrary)(IComCatalog_T *, REFGUID, DWORD, DWORD, REFIID, void **);
    HRESULT (WINAPI *GetInterfaceInfo)(IComCatalog_T *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *FlushCache)(IComCatalog_T *);
    HRESULT (WINAPI *GetClassInfoFromProgId)(IComCatalog_T *, WCHAR *, REFIID, void **);
} IComCatalog_Vtbl;
struct IComCatalog_T { const IComCatalog_Vtbl *lpVtbl; };

typedef struct IComCatalogSCM_T IComCatalogSCM_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IComCatalogSCM_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IComCatalogSCM_T *);
    ULONG   (WINAPI *Release)(IComCatalogSCM_T *);
    HRESULT (WINAPI *GetClassInfo)(IComCatalogSCM_T *, DWORD, void *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *GetApplicationInfo)(IComCatalogSCM_T *, void *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *GetProcessInfo)(IComCatalogSCM_T *, DWORD, void *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *GetServerGroupInfo)(IComCatalogSCM_T *, void *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *GetRetQueueInfo)(IComCatalogSCM_T *, void *, WCHAR *, REFIID, void **);
    HRESULT (WINAPI *GetApplicationInfoForExe)(IComCatalogSCM_T *, void *, WCHAR *, REFIID, void **);
    HRESULT (WINAPI *GetTypeLibrary)(IComCatalogSCM_T *, void *, REFGUID, DWORD, DWORD, REFIID, void **);
    HRESULT (WINAPI *GetInterfaceInfo)(IComCatalogSCM_T *, void *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *FlushCache)(IComCatalogSCM_T *);
    HRESULT (WINAPI *GetClassInfoFromProgId)(IComCatalogSCM_T *, void *, WCHAR *, REFIID, void **);
} IComCatalogSCM_Vtbl;
struct IComCatalogSCM_T { const IComCatalogSCM_Vtbl *lpVtbl; };

static const GUID IID_IRestrictedErrorInfo_L =
    { 0x82BA7092, 0x4C88, 0x427D, { 0xA7, 0xBC, 0x16, 0xDD, 0x93, 0xFE, 0xB6, 0x7E } };
static const GUID IID_IActivatableClassReg_L =
    { 0x60D27C8D, 0x5F61, 0x4CCE, { 0xB7, 0x51, 0x69, 0x0F, 0xAE, 0x66, 0xAA, 0x53 } };
static const GUID IID_IDllServerActivatableReg_L =
    { 0x00E9476E, 0x45E0, 0x4D97, { 0x9D, 0xA4, 0xFD, 0x29, 0x36, 0x74, 0xBE, 0xD4 } };
static const GUID IID_IActivationFactory_L =
    { 0x00000035, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_ICancelMethodCalls_L =
    { 0x00000029, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IMarshal_L =
    { 0x00000003, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IComCatalog_L =
    { 0x000001E0, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IComCatalogSCM_L =
    { 0x000001FD, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_WildcardSpoofCookie_L =
    { 0x7C9A4E21, 0x3F82, 0x4B6A, { 0x9E, 0x11, 0x2D, 0x5F, 0x8A, 0x43, 0xC1, 0x09 } };
static const GUID CLSID_TestUnmarshaler =
    { 0x55700001, 0x1111, 0x4444, { 0x88, 0x88, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 } };
static const GUID CLSID_TestUnregistered =
    { 0x55700099, 0x2222, 0x4444, { 0x88, 0x88, 0x99, 0x98, 0x97, 0x96, 0x95, 0x94 } };

/* ================================================================== Function Pointers */

typedef HRESULT (WINAPI *pfn_RoCaptureErrorContext)(HRESULT);
typedef void    (WINAPI *pfn_RoClearError)(void);
typedef void    (WINAPI *pfn_RoFailFastWithErrorContextInternal)(HRESULT, ULONG, void *);
typedef HRESULT (WINAPI *pfn_RoGetActivatableClassRegistration)(HSTRING, void **);
typedef HRESULT (WINAPI *pfn_RoGetMatchingRestrictedErrorInfo)(HRESULT, void **);
typedef HRESULT (WINAPI *pfn_RoInspectCapturedStackBackTrace)(UINT_PTR, USHORT, PINSPECT_MEM_CB, void *, UINT32 *, UINT_PTR *);
typedef HRESULT (WINAPI *pfn_RoInspectThreadErrorInfo)(UINT_PTR, USHORT, PINSPECT_MEM_CB, void *, UINT_PTR *);
typedef HRESULT (WINAPI *pfn_RoReportCapabilityCheckFailure)(HRESULT, UINT32, const WCHAR *, const WCHAR *);
typedef HRESULT (WINAPI *pfn_RoReportFailedDelegate)(IUnknown *, IUnknown *);
typedef HRESULT (WINAPI *pfn_RoResolveRestrictedErrorInfoReference)(const WCHAR *, void **);

typedef BOOL    (WINAPI *pfn_IsErrorPropagationEnabled)(void);
typedef HRESULT (WINAPI *pfn_WindowsInspectString)(UINT_PTR, USHORT, PINSPECT_MEM_CB, void *, UINT32 *, UINT_PTR *);
typedef HRESULT (WINAPI *pfn_WindowsReplaceString)(HSTRING, HSTRING, HSTRING, HSTRING *);

typedef HRESULT (WINAPI *pfn_CoAllowUnmarshalerCLSID)(REFCLSID);
typedef HRESULT (WINAPI *pfn_CoCancelCall)(DWORD, ULONG);
typedef HRESULT (WINAPI *pfn_CoDisconnectContext)(DWORD);
typedef HRESULT (WINAPI *pfn_CoGetCancelObject)(DWORD, REFIID, void **);
typedef HRESULT (WINAPI *pfn_CoGetStdMarshalEx)(IUnknown *, DWORD, IUnknown **);
typedef HRESULT (WINAPI *pfn_CoGetSystemSecurityPermissions)(DWORD, void **);
typedef HRESULT (WINAPI *pfn_CoInvalidateRemoteMachineBindings)(LPOLESTR);
typedef HRESULT (WINAPI *pfn_CoSetCancelObject)(IUnknown *);
typedef HRESULT (WINAPI *pfn_CoTestCancel)(void);
typedef HRESULT (WINAPI *pfn_DcomChannelSetHResult)(void *, ULONG *, HRESULT);

typedef HRESULT (WINAPI *pfn_CoCreateObjectInContext)(IUnknown *, IUnknown *, REFIID, void **);
typedef HRESULT (WINAPI *pfn_CoDeactivateObject)(IUnknown *, IUnknown **);
typedef HRESULT (WINAPI *pfn_CoGetApartmentID)(DWORD, DWORD *);
typedef HRESULT (WINAPI *pfn_CoGetClassVersion)(void *, DWORD *, DWORD *);
typedef HRESULT (WINAPI *pfn_CoGetModuleType)(LPCWSTR, int *);
typedef HRESULT (WINAPI *pfn_CoGetProcessIdentifier)(GUID *);
typedef HRESULT (WINAPI *pfn_CoPopServiceDomain)(IUnknown **);
typedef HRESULT (WINAPI *pfn_CoPushServiceDomain)(IUnknown *);
typedef HRESULT (WINAPI *pfn_CoReactivateObject)(IUnknown *, IUnknown *);
typedef HRESULT (WINAPI *pfn_CoRetireServer)(const GUID *);
typedef HRESULT (WINAPI *pfn_CoVrfCheckThreadState)(void *);
typedef HRESULT (WINAPI *pfn_CoVrfGetThreadState)(void **);
typedef void    (WINAPI *pfn_CoVrfReleaseThreadState)(void *);
typedef HRESULT (WINAPI *pfn_UpdateProcessTracing)(ULONG_PTR, BOOL);

typedef HRESULT (WINAPI *pfn_CLSIDFromOle1Class)(LPCWSTR, LPCLSID, BOOL);
typedef void    (WINAPI *pfn_CleanupOleStateInAllTls)(void);
typedef void    (WINAPI *pfn_ClearCleanupFlag)(DWORD);
typedef HRESULT (WINAPI *pfn_FreePropVariantArrayWorker)(ULONG, PROPVARIANT *, BOOL);
typedef HRESULT (WINAPI *pfn_GetCatalogHelper)(REFIID, void **);
typedef HRESULT (WINAPI *pfn_GetFuncDescs)(ITypeInfo *, FUNCDESC ***);
typedef HRESULT (WINAPI *pfn_ReleaseFuncDescs)(ITypeInfo *, FUNCDESC **);
typedef void    (WINAPI *pfn_SetCleanupFlag)(DWORD);

/* Existing combase helpers */
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(const WCHAR *, UINT32, HSTRING *);
typedef HRESULT (WINAPI *pfn_WindowsCreateStringReference)(const WCHAR *, UINT32, HSTRING_HEADER_T *, HSTRING *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTRING);
typedef const WCHAR *(WINAPI *pfn_WindowsGetStringRawBuffer)(HSTRING, UINT32 *);
typedef BOOL    (WINAPI *pfn_RoOriginateError)(HRESULT, HSTRING);
typedef HRESULT (WINAPI *pfn_GetRestrictedErrorInfo)(IRestrictedErrorInfo_T **);
typedef HRESULT (WINAPI *pfn_RoGetErrorReportingFlags)(UINT32 *);
typedef HRESULT (WINAPI *pfn_RoSetErrorReportingFlags)(UINT32);
typedef HRESULT (WINAPI *pfn_RoRegisterActivationFactories)(HSTRING *, void **, UINT32, void **);
typedef void    (WINAPI *pfn_RoRevokeActivationFactories)(void *);

/* ================================================================== Guest COM Test Objects */

typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    int id;
} DummyUnk;

static HRESULT WINAPI dummy_qi(IUnknown *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) {
        self->lpVtbl->AddRef(self);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(IUnknown *self) { return (ULONG)InterlockedIncrement(&((DummyUnk *)self)->refs); }
static ULONG WINAPI dummy_release(IUnknown *self) { return (ULONG)InterlockedDecrement(&((DummyUnk *)self)->refs); }
static const IUnknownVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };

/* Spoofed guest COM object answering QI for internal cookie IID (M10 regression) */
static HRESULT WINAPI spoof_qi(IUnknown *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_WildcardSpoofCookie_L)) {
        self->lpVtbl->AddRef(self);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static const IUnknownVtbl g_spoof_vtbl = { spoof_qi, dummy_addref, dummy_release };

/* Guest ICancelMethodCalls implementation */
typedef struct TestCancelObj TestCancelObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TestCancelObj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TestCancelObj *);
    ULONG   (WINAPI *Release)(TestCancelObj *);
    HRESULT (WINAPI *Cancel)(TestCancelObj *, ULONG);
    HRESULT (WINAPI *TestCancel)(TestCancelObj *);
} TestCancelVtbl;
struct TestCancelObj {
    const TestCancelVtbl *lpVtbl;
    LONG refs;
    int canceled;
    ULONG last_timeout;
};

static HRESULT WINAPI tco_qi(TestCancelObj *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ICancelMethodCalls_L)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tco_addref(TestCancelObj *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI tco_release(TestCancelObj *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI tco_cancel(TestCancelObj *self, ULONG sec)
{
    self->canceled = 1;
    self->last_timeout = sec;
    return S_OK;
}
static HRESULT WINAPI tco_test(TestCancelObj *self)
{
    return self->canceled ? (HRESULT)0x80010002 /* RPC_E_CALL_CANCELED */
                          : (HRESULT)0x80010115 /* RPC_S_CALLPENDING */;
}
static const TestCancelVtbl g_tco_vtbl = { tco_qi, tco_addref, tco_release, tco_cancel, tco_test };

/* Guest IActivationFactory for RoRegisterActivationFactories + RoGetActivatableClassRegistration */
typedef struct TestActFactory TestActFactory;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TestActFactory *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TestActFactory *);
    ULONG   (WINAPI *Release)(TestActFactory *);
    HRESULT (WINAPI *GetIids)(TestActFactory *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(TestActFactory *, HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(TestActFactory *, int *);
    HRESULT (WINAPI *ActivateInstance)(TestActFactory *, void **);
} TestActFactoryVtbl;
struct TestActFactory {
    const TestActFactoryVtbl *lpVtbl;
    LONG refs;
};
static HRESULT WINAPI taf_qi(TestActFactory *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IActivationFactory_L)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI taf_addref(TestActFactory *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI taf_release(TestActFactory *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI taf_iids(TestActFactory *s, ULONG *n, GUID **g) { (void)s; *n = 0; *g = NULL; return S_OK; }
static HRESULT WINAPI taf_name(TestActFactory *s, HSTRING *h) { (void)s; *h = NULL; return S_OK; }
static HRESULT WINAPI taf_trust(TestActFactory *s, int *t) { (void)s; *t = 0; return S_OK; }
static HRESULT WINAPI taf_act(TestActFactory *s, void **o) { (void)s; *o = NULL; return E_NOTIMPL; }
static const TestActFactoryVtbl g_taf_vtbl = { taf_qi, taf_addref, taf_release, taf_iids, taf_name, taf_trust, taf_act };
static TestActFactory g_test_factory = { &g_taf_vtbl, 1 };

static HRESULT WINAPI test_get_act_factory(HSTRING cls, void **out)
{
    (void)cls;
    InterlockedIncrement(&g_test_factory.refs);
    *out = &g_test_factory;
    return S_OK;
}

/* Guest minimal ITypeInfo for GetFuncDescs / ReleaseFuncDescs */
typedef struct {
    const ITypeInfoVtbl *lpVtbl;
    LONG refs;
    int released_count;
    TYPEATTR ta;
    FUNCDESC fds[2];
} TestTypeInfo;

static HRESULT WINAPI tti_qi(ITypeInfo *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITypeInfo)) {
        self->lpVtbl->AddRef(self);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tti_addref(ITypeInfo *self) { return (ULONG)InterlockedIncrement(&((TestTypeInfo *)self)->refs); }
static ULONG WINAPI tti_release(ITypeInfo *self) { return (ULONG)InterlockedDecrement(&((TestTypeInfo *)self)->refs); }
static HRESULT WINAPI tti_get_ta(ITypeInfo *self, TYPEATTR **out)
{
    TestTypeInfo *t = (TestTypeInfo *)self;
    *out = &t->ta;
    return S_OK;
}
static HRESULT WINAPI tti_get_tc(ITypeInfo *s, ITypeComp **o) { (void)s; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tti_get_fd(ITypeInfo *self, UINT idx, FUNCDESC **out)
{
    TestTypeInfo *t = (TestTypeInfo *)self;
    if (idx >= 2) return TYPE_E_ELEMENTNOTFOUND;
    *out = &t->fds[idx];
    return S_OK;
}
static HRESULT WINAPI tti_get_vd(ITypeInfo *s, UINT i, VARDESC **o) { (void)s; (void)i; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tti_get_names(ITypeInfo *s, MEMBERID m, BSTR *b, UINT mx, UINT *c) { (void)s;(void)m;(void)b;(void)mx;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI tti_get_ref(ITypeInfo *s, UINT i, HREFTYPE *h) { (void)s;(void)i;(void)h; return E_NOTIMPL; }
static HRESULT WINAPI tti_get_impl(ITypeInfo *s, UINT i, INT *f) { (void)s;(void)i;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI tti_get_ids(ITypeInfo *s, LPOLESTR *n, UINT c, MEMBERID *m) { (void)s;(void)n;(void)c;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI tti_invoke(ITypeInfo *s, PVOID p, MEMBERID m, WORD w, DISPPARAMS *d, VARIANT *v, EXCEPINFO *e, UINT *a) { (void)s;(void)p;(void)m;(void)w;(void)d;(void)v;(void)e;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI tti_doc(ITypeInfo *s, MEMBERID m, BSTR *n, BSTR *d, DWORD *hc, BSTR *hf) { (void)s;(void)m;(void)n;(void)d;(void)hc;(void)hf; return E_NOTIMPL; }
static HRESULT WINAPI tti_dll(ITypeInfo *s, MEMBERID m, INVOKEKIND i, BSTR *d, BSTR *n, WORD *o) { (void)s;(void)m;(void)i;(void)d;(void)n;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI tti_refti(ITypeInfo *s, HREFTYPE h, ITypeInfo **o) { (void)s;(void)h;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI tti_addr(ITypeInfo *s, MEMBERID m, INVOKEKIND i, PVOID *p) { (void)s;(void)m;(void)i;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI tti_create(ITypeInfo *s, IUnknown *u, REFIID r, PVOID *o) { (void)s;(void)u;(void)r;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI tti_mops(ITypeInfo *s, MEMBERID m, BSTR *b) { (void)s;(void)m;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI tti_tl(ITypeInfo *s, ITypeLib **tl, UINT *i) { (void)s;(void)tl;(void)i; return E_NOTIMPL; }
static void WINAPI tti_rel_ta(ITypeInfo *self, TYPEATTR *p) { (void)self; (void)p; }
static void WINAPI tti_rel_fd(ITypeInfo *self, FUNCDESC *p)
{
    TestTypeInfo *t = (TestTypeInfo *)self;
    if (p == &t->fds[0] || p == &t->fds[1]) t->released_count++;
}
static void WINAPI tti_rel_vd(ITypeInfo *self, VARDESC *p) { (void)self; (void)p; }

static const ITypeInfoVtbl g_tti_vtbl = {
    tti_qi, tti_addref, tti_release,
    tti_get_ta, tti_get_tc, tti_get_fd, tti_get_vd, tti_get_names, tti_get_ref,
    tti_get_impl, tti_get_ids, tti_invoke, tti_doc, tti_dll, tti_refti,
    tti_addr, tti_create, tti_mops, tti_tl, tti_rel_ta, tti_rel_fd, tti_rel_vd
};

/* Memory-read callbacks for RoInspect* and WindowsInspectString */
static HRESULT WINAPI rpm_read_cb(void *ctx, UINT_PTR addr, UINT32 len, BYTE *buf)
{
    int *calls = (int *)ctx;
    if (calls) (*calls)++;
    SIZE_T got = 0;
    if (!ReadProcessMemory(GetCurrentProcess(), (LPCVOID)addr, buf, len, &got) || got != len)
        return E_FAIL;
    return S_OK;
}

static HRESULT WINAPI failing_read_cb(void *ctx, UINT_PTR addr, UINT32 len, BYTE *buf)
{
    (void)ctx; (void)addr; (void)len; (void)buf;
    return E_ACCESSDENIED;
}

static UINT_PTR current_teb_addr(void)
{
#ifdef _WIN64
    UINT_PTR p = 0;
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(p));
    return p;
#else
    UINT_PTR p = 0;
    __asm__ volatile("movl %%fs:0x18, %0" : "=r"(p));
    return p;
#endif
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");

    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL, "LoadLibraryA(combase.dll)");
    if (!hcb) return 1;

    /* 1. Verify ALL 45 CB-2 exports resolve on combase.dll */
    static const char *const k_exports[45] = {
        "RoCaptureErrorContext", "RoClearError", "RoFailFastWithErrorContextInternal",
        "RoGetActivatableClassRegistration", "RoGetMatchingRestrictedErrorInfo",
        "RoInspectCapturedStackBackTrace", "RoInspectThreadErrorInfo",
        "RoReportCapabilityCheckFailure", "RoReportFailedDelegate",
        "RoResolveRestrictedErrorInfoReference",
        "IsErrorPropagationEnabled", "WindowsInspectString", "WindowsReplaceString",
        "CoAllowUnmarshalerCLSID", "CoCancelCall", "CoDisconnectContext",
        "CoGetCancelObject", "CoGetStdMarshalEx", "CoGetSystemSecurityPermissions",
        "CoInvalidateRemoteMachineBindings", "CoSetCancelObject", "CoTestCancel",
        "DcomChannelSetHResult",
        "CoCreateObjectInContext", "CoDeactivateObject", "CoGetApartmentID",
        "CoGetClassVersion", "CoGetModuleType", "CoGetProcessIdentifier",
        "CoPopServiceDomain", "CoPushServiceDomain", "CoReactivateObject",
        "CoRetireServer", "CoVrfCheckThreadState", "CoVrfGetThreadState",
        "CoVrfReleaseThreadState", "UpdateProcessTracing",
        "CLSIDFromOle1Class", "CleanupOleStateInAllTls", "ClearCleanupFlag",
        "FreePropVariantArrayWorker", "GetCatalogHelper", "GetFuncDescs",
        "ReleaseFuncDescs", "SetCleanupFlag"
    };
    for (int i = 0; i < 45; i++) {
        FARPROC p = GetProcAddress(hcb, k_exports[i]);
        if (!p) printf("MISSING EXPORT: %s\n", k_exports[i]);
        CHECK(p != NULL, k_exports[i]);
    }

#define LOAD(n) pfn_##n fn_##n = (pfn_##n)GetProcAddress(hcb, #n)
    LOAD(RoCaptureErrorContext);
    LOAD(RoClearError);
    LOAD(RoFailFastWithErrorContextInternal);
    LOAD(RoGetActivatableClassRegistration);
    LOAD(RoGetMatchingRestrictedErrorInfo);
    LOAD(RoInspectCapturedStackBackTrace);
    LOAD(RoInspectThreadErrorInfo);
    LOAD(RoReportCapabilityCheckFailure);
    LOAD(RoReportFailedDelegate);
    LOAD(RoResolveRestrictedErrorInfoReference);
    LOAD(IsErrorPropagationEnabled);
    LOAD(WindowsInspectString);
    LOAD(WindowsReplaceString);
    LOAD(CoAllowUnmarshalerCLSID);
    LOAD(CoCancelCall);
    LOAD(CoDisconnectContext);
    LOAD(CoGetCancelObject);
    LOAD(CoGetStdMarshalEx);
    LOAD(CoGetSystemSecurityPermissions);
    LOAD(CoInvalidateRemoteMachineBindings);
    LOAD(CoSetCancelObject);
    LOAD(CoTestCancel);
    LOAD(DcomChannelSetHResult);
    LOAD(CoCreateObjectInContext);
    LOAD(CoDeactivateObject);
    LOAD(CoGetApartmentID);
    LOAD(CoGetClassVersion);
    LOAD(CoGetModuleType);
    LOAD(CoGetProcessIdentifier);
    LOAD(CoPopServiceDomain);
    LOAD(CoPushServiceDomain);
    LOAD(CoReactivateObject);
    LOAD(CoRetireServer);
    LOAD(CoVrfCheckThreadState);
    LOAD(CoVrfGetThreadState);
    LOAD(CoVrfReleaseThreadState);
    LOAD(UpdateProcessTracing);
    LOAD(CLSIDFromOle1Class);
    LOAD(CleanupOleStateInAllTls);
    LOAD(ClearCleanupFlag);
    LOAD(FreePropVariantArrayWorker);
    LOAD(GetCatalogHelper);
    LOAD(GetFuncDescs);
    LOAD(ReleaseFuncDescs);
    LOAD(SetCleanupFlag);

    LOAD(WindowsCreateString);
    LOAD(WindowsCreateStringReference);
    LOAD(WindowsDeleteString);
    LOAD(WindowsGetStringRawBuffer);
    LOAD(RoOriginateError);
    LOAD(GetRestrictedErrorInfo);
    LOAD(RoGetErrorReportingFlags);
    LOAD(RoSetErrorReportingFlags);
    LOAD(RoRegisterActivationFactories);
    LOAD(RoRevokeActivationFactories);
#undef LOAD
    (void)fn_RoFailFastWithErrorContextInternal;

    /* Before CoInitializeEx: verify CO_E_NOTINITIALIZED on apartment-sensitive APIs */
    {
        DWORD apt_id = 123;
        ESP_BEGIN();
        HRESULT hr = fn_CoGetApartmentID(0, &apt_id);
        ESP_CHECK("CoGetApartmentID uninit ESP");
        CHECK(hr == CO_E_NOTINITIALIZED, "CoGetApartmentID before CoInit -> CO_E_NOTINITIALIZED");

        ESP_BEGIN();
        hr = fn_CoDisconnectContext(0);
        ESP_CHECK("CoDisconnectContext uninit ESP");
        CHECK(hr == CO_E_NOTINITIALIZED, "CoDisconnectContext before CoInit -> CO_E_NOTINITIALIZED");
    }

    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK, "CoInitializeEx(STA)");

    /* ======================== Group 1: WinRT Ro* Error / Activation / Stack Inspection */
    {
        USHORT mach =
#ifdef _WIN64
            IMAGE_FILE_MACHINE_AMD64;
#else
            IMAGE_FILE_MACHINE_I386;
#endif
        ESP_BEGIN();
        HRESULT hr = fn_RoCaptureErrorContext(E_FAIL);
        ESP_CHECK("RoCaptureErrorContext ESP");
        CHECK(hr == S_OK, "RoCaptureErrorContext(E_FAIL) == S_OK");

        int cb_calls = 0;
        UINT_PTR err_addr = 0;
        ESP_BEGIN();
        hr = fn_RoInspectThreadErrorInfo(current_teb_addr(), mach, rpm_read_cb, &cb_calls, &err_addr);
        ESP_CHECK("RoInspectThreadErrorInfo ESP");
        CHECK(hr == S_OK && err_addr != 0 && cb_calls >= 2, "RoInspectThreadErrorInfo succeeds via ReadProcessMemory");

        UINT32 frame_count = 0;
        UINT_PTR bt_addr = 0;
        ESP_BEGIN();
        hr = fn_RoInspectCapturedStackBackTrace(err_addr, mach, rpm_read_cb, &cb_calls, &frame_count, &bt_addr);
        ESP_CHECK("RoInspectCapturedStackBackTrace ESP");
        CHECK(hr == S_OK && frame_count >= 1 && bt_addr != 0, "RoInspectCapturedStackBackTrace returns frames");

        /* Failing callback propagates error */
        UINT_PTR bad_addr = 0;
        CHECK(fn_RoInspectThreadErrorInfo(current_teb_addr(), mach, failing_read_cb, NULL, &bad_addr) == E_ACCESSDENIED,
              "RoInspectThreadErrorInfo propagates callback error");
        CHECK(fn_RoInspectCapturedStackBackTrace(err_addr, mach, failing_read_cb, NULL, &frame_count, &bt_addr) == E_ACCESSDENIED,
              "RoInspectCapturedStackBackTrace propagates callback error");
        CHECK(fn_RoInspectThreadErrorInfo(current_teb_addr(), 0x1234, rpm_read_cb, NULL, &bad_addr) == E_INVALIDARG,
              "RoInspectThreadErrorInfo rejects invalid machine");
        CHECK(fn_RoInspectThreadErrorInfo(current_teb_addr(), mach, rpm_read_cb, NULL, (UINT_PTR *)g_noaccess) == E_INVALIDARG,
              "RoInspectThreadErrorInfo PAGE_NOACCESS out");
        CHECK(fn_RoInspectCapturedStackBackTrace(err_addr, mach, rpm_read_cb, NULL, (UINT32 *)g_noaccess, &bt_addr) == E_INVALIDARG,
              "RoInspectCapturedStackBackTrace PAGE_NOACCESS out");

        /* RoClearError clears both captured context and thread error info */
        HSTRING hmsg = NULL;
        fn_WindowsCreateString(L"TestErr", 7, &hmsg);
        fn_RoOriginateError(E_ACCESSDENIED, hmsg);
        fn_WindowsDeleteString(hmsg);

        ESP_BEGIN();
        fn_RoClearError();
        ESP_CHECK("RoClearError ESP");

        IRestrictedErrorInfo_T *rei = NULL;
        CHECK(fn_GetRestrictedErrorInfo(&rei) == S_FALSE && rei == NULL, "RoClearError cleared thread error info");
        CHECK(fn_RoInspectThreadErrorInfo(current_teb_addr(), mach, rpm_read_cb, NULL, &err_addr) == E_FAIL,
              "RoClearError cleared captured stack context");

        /* RoGetMatchingRestrictedErrorInfo + RoResolveRestrictedErrorInfoReference */
        ESP_BEGIN();
        hr = fn_RoGetMatchingRestrictedErrorInfo(E_ACCESSDENIED, (void **)&rei);
        ESP_CHECK("RoGetMatchingRestrictedErrorInfo ESP");
        CHECK(hr == S_OK && rei != NULL, "RoGetMatchingRestrictedErrorInfo creates matching error");
        if (rei) {
            BSTR desc = NULL, rdesc = NULL, sid = NULL, ref = NULL;
            HRESULT ehr = S_OK;
            CHECK(rei->lpVtbl->GetErrorDetails(rei, &desc, &ehr, &rdesc, &sid) == S_OK && ehr == E_ACCESSDENIED,
                  "Matching error HRESULT == E_ACCESSDENIED");
            CHECK(rei->lpVtbl->GetReference(rei, &ref) == S_OK && ref != NULL && ref[0] != 0,
                  "Matching error has non-empty reference");
            /* M6 regression: fault-safe write check on GetReference / GetErrorDetails */
            CHECK(rei->lpVtbl->GetReference(rei, (BSTR *)g_noaccess) == E_POINTER,
                  "M6: GetReference PAGE_NOACCESS -> E_POINTER");
            CHECK(rei->lpVtbl->GetErrorDetails(rei, (BSTR *)g_noaccess, &ehr, &rdesc, &sid) == E_POINTER,
                  "M6: GetErrorDetails PAGE_NOACCESS -> E_POINTER");
            if (ref) {
                IRestrictedErrorInfo_T *resolved = NULL;
                ESP_BEGIN();
                hr = fn_RoResolveRestrictedErrorInfoReference(ref, (void **)&resolved);
                ESP_CHECK("RoResolveRestrictedErrorInfoReference ESP");
                CHECK(hr == S_OK && resolved != NULL, "RoResolveRestrictedErrorInfoReference round-trip");
                if (resolved) {
                    BSTR d2 = NULL, r2 = NULL, s2 = NULL;
                    HRESULT e2 = S_OK;
                    CHECK(resolved->lpVtbl->GetErrorDetails(resolved, &d2, &e2, &r2, &s2) == S_OK && e2 == E_ACCESSDENIED,
                          "Resolved error details match");
                    SysFreeString(d2); SysFreeString(r2); SysFreeString(s2);
                    resolved->lpVtbl->Release(resolved);
                }
                SysFreeString(ref);
            }
            SysFreeString(desc); SysFreeString(rdesc); SysFreeString(sid);
            rei->lpVtbl->Release(rei);

            /* M7 regression: thread error slot preserved on repeat matching call */
            IRestrictedErrorInfo_T *rei2 = NULL, *rei3 = NULL;
            CHECK(fn_RoGetMatchingRestrictedErrorInfo(E_ACCESSDENIED, (void **)&rei2) == S_OK && rei2 != NULL,
                  "M7: repeat RoGetMatchingRestrictedErrorInfo preserves slot");
            CHECK(fn_RoGetMatchingRestrictedErrorInfo(E_ACCESSDENIED, (void **)&rei3) == S_OK && rei3 != NULL,
                  "M7: third RoGetMatchingRestrictedErrorInfo still returns matching object");
            if (rei2) rei2->lpVtbl->Release(rei2);
            if (rei3) rei3->lpVtbl->Release(rei3);
            fn_RoClearError();
        }
        CHECK(fn_RoGetMatchingRestrictedErrorInfo(E_FAIL, (void **)g_noaccess) == E_POINTER,
              "RoGetMatchingRestrictedErrorInfo PAGE_NOACCESS");
        CHECK(fn_RoResolveRestrictedErrorInfoReference(L"NoSuchRef", (void **)&rei) == E_INVALIDARG,
              "RoResolveRestrictedErrorInfoReference unknown ref");
        CHECK(fn_RoResolveRestrictedErrorInfoReference((const WCHAR *)g_noaccess, (void **)&rei) == E_INVALIDARG,
              "RoResolveRestrictedErrorInfoReference PAGE_NOACCESS ref");
        CHECK(fn_RoResolveRestrictedErrorInfoReference(L"x", (void **)g_noaccess) == E_POINTER,
              "RoResolveRestrictedErrorInfoReference PAGE_NOACCESS out");

        /* RoReportCapabilityCheckFailure */
        ESP_BEGIN();
        hr = fn_RoReportCapabilityCheckFailure(E_ACCESSDENIED, 0, L"Missing net cap", L"internetClient");
        ESP_CHECK("RoReportCapabilityCheckFailure ESP");
        CHECK(hr == S_OK, "RoReportCapabilityCheckFailure succeeds");
        rei = NULL;
        CHECK(fn_GetRestrictedErrorInfo(&rei) == S_OK && rei != NULL, "RoReportCapabilityCheckFailure set REI");
        if (rei) {
            BSTR desc = NULL, rdesc = NULL, sid = NULL;
            HRESULT ehr = S_OK;
            CHECK(rei->lpVtbl->GetErrorDetails(rei, &desc, &ehr, &rdesc, &sid) == S_OK &&
                  ehr == E_ACCESSDENIED && sid != NULL && wcscmp(sid, L"internetClient") == 0,
                  "RoReportCapabilityCheckFailure stores capability SID");
            SysFreeString(desc); SysFreeString(rdesc); SysFreeString(sid);

            /* RoReportFailedDelegate */
            DummyUnk del = { &g_dummy_vtbl, 1, 1 };
            ESP_BEGIN();
            hr = fn_RoReportFailedDelegate((IUnknown *)&del, (IUnknown *)rei);
            ESP_CHECK("RoReportFailedDelegate ESP");
            CHECK(hr == S_OK, "RoReportFailedDelegate succeeds");
            CHECK(fn_RoReportFailedDelegate(NULL, (IUnknown *)rei) == E_INVALIDARG, "RoReportFailedDelegate NULL delegate");
            CHECK(fn_RoReportFailedDelegate((IUnknown *)g_noaccess, (IUnknown *)rei) == E_INVALIDARG,
                  "RoReportFailedDelegate PAGE_NOACCESS delegate");
            rei->lpVtbl->Release(rei);
        }
        /* m11 regression: exact-length cchMax succeeds in RoReportCapabilityCheckFailure */
        CHECK(fn_RoReportCapabilityCheckFailure(E_ACCESSDENIED, 5, L"hello", L"internetClient") == S_OK,
              "m11: RoReportCapabilityCheckFailure exact cchMax=5 succeeds");
        fn_RoClearError();
        CHECK(fn_RoReportCapabilityCheckFailure(S_OK, 0, L"x", L"y") == E_INVALIDARG,
              "RoReportCapabilityCheckFailure rejects S_OK");
        CHECK(fn_RoReportCapabilityCheckFailure(E_FAIL, 0, (const WCHAR *)g_noaccess, NULL) == E_INVALIDARG,
              "RoReportCapabilityCheckFailure rejects PAGE_NOACCESS msg");

        /* RoGetActivatableClassRegistration (C3: exact vtable + separate IDllServerActivatableClassRegistration) */
        HSTRING hcls = NULL, hunk = NULL;
        fn_WindowsCreateString(L"Titania.Test557.CustomClass", 27, &hcls);
        fn_WindowsCreateString(L"Titania.Test557.NonExistent", 27, &hunk);
        void *fac_fn = (void *)test_get_act_factory;
        void *reg_cookie = NULL;
        CHECK(fn_RoRegisterActivationFactories(&hcls, &fac_fn, 1, &reg_cookie) == S_OK,
              "RoRegisterActivationFactories for test class");

        IActivatableClassReg_T *acr = NULL;
        ESP_BEGIN();
        hr = fn_RoGetActivatableClassRegistration(hcls, (void **)&acr);
        ESP_CHECK("RoGetActivatableClassRegistration ESP");
        CHECK(hr == S_OK && acr != NULL, "RoGetActivatableClassRegistration finds registered class");
        if (acr) {
            HSTRING cid = NULL, dpath = NULL, rcn = NULL;
            int atype = -1, rscope = -1, tlev = -1, rtlev = -1, thtype = -1;
            void *attrs = (void *)1;
            ESP_BEGIN();
            CHECK(acr->lpVtbl->get_ActivatableClassId(acr, &cid) == S_OK && cid != NULL, "get_ActivatableClassId");
            ESP_CHECK("get_ActivatableClassId ESP");
            if (cid) {
                const WCHAR *s = fn_WindowsGetStringRawBuffer(cid, NULL);
                CHECK(wcscmp(s, L"Titania.Test557.CustomClass") == 0, "ActivatableClassId text matches");
                fn_WindowsDeleteString(cid);
            }
            ESP_BEGIN();
            CHECK(acr->lpVtbl->get_ActivationType(acr, &atype) == S_OK && atype == 0, "C3: get_ActivationType == InProcess");
            ESP_CHECK("get_ActivationType ESP");
            ESP_BEGIN();
            CHECK(acr->lpVtbl->get_RegistrationScope(acr, &rscope) == S_OK && rscope == 0, "C3: get_RegistrationScope == Inbox");
            ESP_CHECK("get_RegistrationScope ESP");
            ESP_BEGIN();
            CHECK(acr->lpVtbl->get_RegisteredTrustLevel(acr, &rtlev) == S_OK && rtlev == 0, "C3: get_RegisteredTrustLevel == BaseTrust");
            ESP_CHECK("get_RegisteredTrustLevel ESP");
            CHECK(acr->lpVtbl->get_Attributes(acr, &attrs) == S_OK && attrs == NULL, "C3: get_Attributes");
            CHECK(acr->lpVtbl->GetRuntimeClassName(acr, &rcn) == S_OK && rcn != NULL, "GetRuntimeClassName");
            if (rcn) fn_WindowsDeleteString(rcn);
            CHECK(acr->lpVtbl->GetTrustLevel(acr, &tlev) == S_OK && tlev == 0, "GetTrustLevel");

            /* C3: separate IDllServerActivatableClassRegistration interface */
            IDllServerActivatableReg_T *dreg = NULL;
            CHECK(acr->lpVtbl->QueryInterface(acr, &IID_IDllServerActivatableReg_L, (void **)&dreg) == S_OK && dreg != NULL,
                  "C3: QI IDllServerActivatableClassRegistration");
            if (dreg) {
                ESP_BEGIN();
                CHECK(dreg->lpVtbl->get_DllPath(dreg, &dpath) == S_OK && dpath != NULL, "C3: IDllServer::get_DllPath");
                ESP_CHECK("get_DllPath ESP");
                if (dpath) fn_WindowsDeleteString(dpath);
                ESP_BEGIN();
                CHECK(dreg->lpVtbl->get_ThreadingType(dreg, &thtype) == S_OK && thtype == 0, "C3: IDllServer::get_ThreadingType");
                ESP_CHECK("get_ThreadingType ESP");
                dreg->lpVtbl->Release(dreg);
            }
            void *qi_out = NULL;
            CHECK(acr->lpVtbl->QueryInterface(acr, &IID_IActivatableClassReg_L, &qi_out) == S_OK && qi_out == acr,
                  "QI IActivatableClassRegistration");
            if (qi_out) ((IUnknown *)qi_out)->lpVtbl->Release((IUnknown *)qi_out);
            acr->lpVtbl->Release(acr);
        }
        fn_RoRevokeActivationFactories(reg_cookie);

        CHECK(fn_RoGetActivatableClassRegistration(hunk, (void **)&acr) == REGDB_E_CLASSNOTREG,
              "RoGetActivatableClassRegistration unknown class -> REGDB_E_CLASSNOTREG");
        CHECK(fn_RoGetActivatableClassRegistration((HSTRING)g_noaccess, (void **)&acr) == E_INVALIDARG,
              "RoGetActivatableClassRegistration PAGE_NOACCESS HSTRING");
        CHECK(fn_RoGetActivatableClassRegistration(hcls, (void **)g_noaccess) == E_POINTER,
              "RoGetActivatableClassRegistration PAGE_NOACCESS out");
        fn_WindowsDeleteString(hcls);
        fn_WindowsDeleteString(hunk);
    }

    /* ======================== Group 2: WinRT Strings & Error Propagation */
    {
        UINT32 orig_flags = 0;
        fn_RoGetErrorReportingFlags(&orig_flags);
        ESP_BEGIN();
        BOOL prop = fn_IsErrorPropagationEnabled();
        ESP_CHECK("IsErrorPropagationEnabled ESP");
        CHECK(prop == FALSE, "IsErrorPropagationEnabled unpackaged desktop == FALSE (Win11 26100)");
        fn_RoSetErrorReportingFlags(0x8); /* SUPPRESSSETERRORINFO */
        CHECK(fn_IsErrorPropagationEnabled() == FALSE, "IsErrorPropagationEnabled remains FALSE with suppress flag");
        fn_RoSetErrorReportingFlags(orig_flags);
        CHECK(fn_IsErrorPropagationEnabled() == FALSE, "IsErrorPropagationEnabled restored unpackaged == FALSE");

        /* WindowsInspectString */
        USHORT mach =
#ifdef _WIN64
            IMAGE_FILE_MACHINE_AMD64;
#else
            IMAGE_FILE_MACHINE_I386;
#endif
        HSTRING hs = NULL;
        fn_WindowsCreateString(L"InspectMe123", 12, &hs);
        UINT32 ilen = 0;
        UINT_PTR iaddr = 0;
        int cb_calls = 0;
        ESP_BEGIN();
        HRESULT hr = fn_WindowsInspectString((UINT_PTR)hs, mach, rpm_read_cb, &cb_calls, &ilen, &iaddr);
        ESP_CHECK("WindowsInspectString ESP");
        CHECK(hr == S_OK && ilen == 12 && iaddr == (UINT_PTR)fn_WindowsGetStringRawBuffer(hs, NULL) && cb_calls == 1,
              "WindowsInspectString reads real HSTRING via ReadProcessMemory");

        /* Empty (NULL) HSTRING */
        ilen = 99; iaddr = 99;
        CHECK(fn_WindowsInspectString(0, mach, rpm_read_cb, NULL, &ilen, &iaddr) == S_OK && ilen == 0 && iaddr == 0,
              "WindowsInspectString(NULL) -> S_OK, 0, 0");
        CHECK(fn_WindowsInspectString((UINT_PTR)hs, 0x9999, rpm_read_cb, NULL, &ilen, &iaddr) == E_INVALIDARG,
              "WindowsInspectString invalid machine");
#ifndef _WIN64
        CHECK(fn_WindowsInspectString((UINT_PTR)hs, IMAGE_FILE_MACHINE_AMD64, rpm_read_cb, NULL, &ilen, &iaddr) == E_INVALIDARG,
              "m12: 32-bit WindowsInspectString rejects AMD64 machine");
#endif
        /* m12 regression: malformed HSTRING (len > 0, buf == NULL) rejected */
        struct { uint32_t flags, len, r0, r1; uintptr_t buf; } bad_hstr = { 0, 5, 0, 0, 0 };
        CHECK(fn_WindowsInspectString((UINT_PTR)&bad_hstr, mach, rpm_read_cb, NULL, &ilen, &iaddr) == E_INVALIDARG,
              "m12: WindowsInspectString rejects malformed HSTRING (len>0, buf=0)");
        CHECK(fn_WindowsInspectString((UINT_PTR)hs, mach, rpm_read_cb, NULL, (UINT32 *)g_noaccess, &iaddr) == E_INVALIDARG,
              "WindowsInspectString PAGE_NOACCESS length");
        fn_WindowsDeleteString(hs);

        /* WindowsReplaceString */
        HSTRING hsrc = NULL, hold = NULL, hrep = NULL, hout = NULL;
        fn_WindowsCreateString(L"foo-bar-foo-baz-foo", 19, &hsrc);
        fn_WindowsCreateString(L"foo", 3, &hold);
        fn_WindowsCreateString(L"XY", 2, &hrep);

        /* C1 regression: needle longer than haystack (oldlen > slen) must NOT underflow or OOB read */
        {
            HSTRING hshort = NULL, hlong = NULL, hcopy = NULL;
            fn_WindowsCreateString(L"hi", 2, &hshort);
            fn_WindowsCreateString(L"much-longer-needle", 18, &hlong);
            ESP_BEGIN();
            hr = fn_WindowsReplaceString(hshort, hlong, hrep, &hcopy);
            ESP_CHECK("WindowsReplaceString(oldlen > slen) ESP");
            CHECK(hr == S_OK && hcopy != NULL, "C1: WindowsReplaceString(oldlen > slen) succeeds");
            if (hcopy) {
                UINT32 clen = 0;
                const WCHAR *cbuf = fn_WindowsGetStringRawBuffer(hcopy, &clen);
                CHECK(clen == 2 && wcscmp(cbuf, L"hi") == 0, "C1: WindowsReplaceString(oldlen > slen) returns copy");
                fn_WindowsDeleteString(hcopy);
            }
            fn_WindowsDeleteString(hshort);
            fn_WindowsDeleteString(hlong);
        }

        ESP_BEGIN();
        hr = fn_WindowsReplaceString(hsrc, hold, hrep, &hout);
        ESP_CHECK("WindowsReplaceString ESP");
        CHECK(hr == S_OK && hout != NULL, "WindowsReplaceString succeeds");
        if (hout) {
            UINT32 olen = 0;
            const WCHAR *obuf = fn_WindowsGetStringRawBuffer(hout, &olen);
            CHECK(olen == 16 && wcscmp(obuf, L"XY-bar-XY-baz-XY") == 0, "WindowsReplaceString output matches");
            fn_WindowsDeleteString(hout);
            hout = NULL;
        }
        /* Removal (replaceWith == NULL) */
        CHECK(fn_WindowsReplaceString(hsrc, hold, NULL, &hout) == S_OK && hout != NULL, "WindowsReplaceString remove");
        if (hout) {
            CHECK(wcscmp(fn_WindowsGetStringRawBuffer(hout, NULL), L"-bar--baz-") == 0, "WindowsReplaceString removal matches");
            fn_WindowsDeleteString(hout);
            hout = NULL;
        }
        CHECK(fn_WindowsReplaceString(NULL, hold, hrep, &hout) == S_OK && hout == NULL, "WindowsReplaceString empty source");
        CHECK(fn_WindowsReplaceString(hsrc, NULL, hrep, &hout) == E_INVALIDARG, "WindowsReplaceString empty needle");
        CHECK(fn_WindowsReplaceString((HSTRING)g_noaccess, hold, hrep, &hout) == E_INVALIDARG, "WindowsReplaceString PAGE_NOACCESS src");
        CHECK(fn_WindowsReplaceString(hsrc, hold, hrep, (HSTRING *)g_noaccess) == E_INVALIDARG, "WindowsReplaceString PAGE_NOACCESS out");
        fn_WindowsDeleteString(hsrc);
        fn_WindowsDeleteString(hold);
        fn_WindowsDeleteString(hrep);
    }

    /* ======================== Group 3: COM Call Cancellation, Marshaling, Security & Context */
    {
        ESP_BEGIN();
        HRESULT hr = fn_CoAllowUnmarshalerCLSID(&CLSID_TestUnmarshaler);
        ESP_CHECK("CoAllowUnmarshalerCLSID ESP");
        CHECK(hr == S_OK, "CoAllowUnmarshalerCLSID valid");
        CHECK(fn_CoAllowUnmarshalerCLSID(&CLSID_TestUnmarshaler) == S_OK, "CoAllowUnmarshalerCLSID duplicate");
        CHECK(fn_CoAllowUnmarshalerCLSID(NULL) == E_INVALIDARG, "CoAllowUnmarshalerCLSID NULL");
        CHECK(fn_CoAllowUnmarshalerCLSID((REFCLSID)g_noaccess) == E_INVALIDARG, "CoAllowUnmarshalerCLSID PAGE_NOACCESS");

        /* Cancel object lifecycle */
        ESP_BEGIN();
        hr = fn_CoTestCancel();
        ESP_CHECK("CoTestCancel ESP");
        CHECK(hr == (HRESULT)0x80010117 /* RPC_E_CALL_COMPLETE */, "CoTestCancel empty stack -> RPC_E_CALL_COMPLETE (Win11 26100)");

        void *cobj = NULL;
        ESP_BEGIN();
        hr = fn_CoGetCancelObject(0, &IID_ICancelMethodCalls_L, &cobj);
        ESP_CHECK("CoGetCancelObject empty ESP");
        CHECK(hr == E_NOINTERFACE && cobj == NULL, "CoGetCancelObject when none set -> E_NOINTERFACE");

        ESP_BEGIN();
        hr = fn_CoCancelCall(0, 10);
        ESP_CHECK("CoCancelCall empty ESP");
        CHECK(hr == (HRESULT)0x80010140 /* CO_E_CANCEL_DISABLED */, "CoCancelCall when none set -> CO_E_CANCEL_DISABLED");

        TestCancelObj tco = { &g_tco_vtbl, 1, 0, 0 };
        ESP_BEGIN();
        hr = fn_CoSetCancelObject((IUnknown *)&tco);
        ESP_CHECK("CoSetCancelObject push ESP");
        CHECK(hr == S_OK && tco.refs == 2, "CoSetCancelObject pushes and AddRefs");

        CHECK(fn_CoGetCancelObject(0, &IID_ICancelMethodCalls_L, &cobj) == S_OK && cobj == &tco,
              "CoGetCancelObject(0) returns cancel object");
        if (cobj) ((IUnknown *)cobj)->lpVtbl->Release((IUnknown *)cobj);

        CHECK(fn_CoGetCancelObject(GetCurrentThreadId(), &IID_ICancelMethodCalls_L, &cobj) == S_OK && cobj == &tco,
              "CoGetCancelObject(tid) returns cancel object");
        if (cobj) ((IUnknown *)cobj)->lpVtbl->Release((IUnknown *)cobj);

        CHECK(fn_CoTestCancel() == (HRESULT)0x80010115, "CoTestCancel before CoCancelCall -> RPC_S_CALLPENDING");
        CHECK(fn_CoCancelCall(0, 7) == S_OK && tco.canceled == 1 && tco.last_timeout == 7,
              "CoCancelCall invokes ICancelMethodCalls::Cancel(7)");
        CHECK(fn_CoTestCancel() == (HRESULT)0x80010002 /* RPC_E_CALL_CANCELED */,
              "CoTestCancel after CoCancelCall -> RPC_E_CALL_CANCELED");

        ESP_BEGIN();
        hr = fn_CoSetCancelObject(NULL);
        ESP_CHECK("CoSetCancelObject pop ESP");
        CHECK(hr == S_OK && tco.refs == 1, "CoSetCancelObject(NULL) pops and Releases");
        CHECK(fn_CoTestCancel() == (HRESULT)0x80010117, "CoTestCancel after pop -> RPC_E_CALL_COMPLETE (Win11 26100)");

        /* M9 regression: (a) non-ICancelMethodCalls object doesn't poison canceled state;
         * (b) canceling nested inner cancel object doesn't leak canceled state to outer */
        {
            DummyUnk nocmc = { &g_dummy_vtbl, 1, 99 };
            CHECK(fn_CoSetCancelObject((IUnknown *)&nocmc) == S_OK, "M9: push non-ICancelMethodCalls");
            CHECK(fn_CoCancelCall(0, 1) == E_NOINTERFACE, "M9: CoCancelCall on non-ICancelMethodCalls -> E_NOINTERFACE");
            CHECK(fn_CoTestCancel() == (HRESULT)0x80010115, "M9: CoTestCancel stays RPC_S_CALLPENDING after failed QI");
            CHECK(fn_CoSetCancelObject(NULL) == S_OK && nocmc.refs == 1, "M9: pop non-ICancelMethodCalls");

            TestCancelObj c1 = { &g_tco_vtbl, 1, 0, 0 };
            TestCancelObj c2 = { &g_tco_vtbl, 1, 0, 0 };
            CHECK(fn_CoSetCancelObject((IUnknown *)&c1) == S_OK, "M9: push outer c1");
            CHECK(fn_CoSetCancelObject((IUnknown *)&c2) == S_OK, "M9: push inner c2");
            CHECK(fn_CoCancelCall(0, 3) == S_OK && c2.canceled == 1 && c1.canceled == 0, "M9: cancel inner c2 only");
            CHECK(fn_CoTestCancel() == (HRESULT)0x80010002, "M9: inner c2 is canceled");
            CHECK(fn_CoSetCancelObject(NULL) == S_OK && c2.refs == 1, "M9: pop inner c2");
            CHECK(fn_CoTestCancel() == (HRESULT)0x80010115, "M9: outer c1 remains RPC_S_CALLPENDING");
            CHECK(fn_CoSetCancelObject(NULL) == S_OK && c1.refs == 1, "M9: pop outer c1");
        }

        CHECK(fn_CoSetCancelObject((IUnknown *)g_noaccess) == E_INVALIDARG, "CoSetCancelObject PAGE_NOACCESS");
        CHECK(fn_CoGetCancelObject(0, &IID_ICancelMethodCalls_L, (void **)g_noaccess) == E_POINTER, "CoGetCancelObject PAGE_NOACCESS out");
        CHECK(fn_CoGetCancelObject(0, (REFIID)g_noaccess, &cobj) == E_INVALIDARG, "CoGetCancelObject PAGE_NOACCESS iid");

        /* CoGetStdMarshalEx (C2: SMEXF_SERVER=0x01, SMEXF_HANDLER=0x02, zero outer refcount cycle) */
        DummyUnk outer = { &g_dummy_vtbl, 1, 42 };
        IUnknown *inner = NULL;
        ESP_BEGIN();
        hr = fn_CoGetStdMarshalEx((IUnknown *)&outer, 1 /* SMEXF_SERVER */, &inner);
        ESP_CHECK("CoGetStdMarshalEx ESP");
        CHECK(hr == S_OK && inner != NULL && outer.refs == 1, "C2: CoGetStdMarshalEx(SMEXF_SERVER) creates zero refcount cycle on outer");
        if (inner) {
            IUnknown *iu = NULL;
            CHECK(inner->lpVtbl->QueryInterface(inner, &IID_IUnknown, (void **)&iu) == S_OK && iu == inner,
                  "StdMarshalEx inner QI(IUnknown) returns non-delegating inner");
            if (iu) iu->lpVtbl->Release(iu);
            void *im = NULL;
            LONG before = outer.refs;
            CHECK(inner->lpVtbl->QueryInterface(inner, &IID_IMarshal_L, &im) == S_OK && im != NULL && outer.refs == before + 1,
                  "StdMarshalEx inner QI(IMarshal) delegates refcount to outer");
            if (im) ((IUnknown *)im)->lpVtbl->Release((IUnknown *)im);
            CHECK(outer.refs == before, "StdMarshalEx IMarshal Release delegates to outer");
            inner->lpVtbl->Release(inner);
            CHECK(outer.refs == 1, "C2: outer refcount remains 1 after inner Release");
        }
        CHECK(fn_CoGetStdMarshalEx((IUnknown *)&outer, 2 /* SMEXF_HANDLER */, &inner) == S_OK && inner != NULL && outer.refs == 1,
              "C2: CoGetStdMarshalEx(SMEXF_HANDLER=0x02) succeeds without ref cycle");
        if (inner) inner->lpVtbl->Release(inner);
        CHECK(fn_CoGetStdMarshalEx((IUnknown *)&outer, 0, &inner) == E_INVALIDARG, "C2: CoGetStdMarshalEx rejects 0");
        CHECK(fn_CoGetStdMarshalEx((IUnknown *)&outer, 3, &inner) == E_INVALIDARG, "C2: CoGetStdMarshalEx rejects 3");
        CHECK(fn_CoGetStdMarshalEx((IUnknown *)g_noaccess, 1, &inner) == E_INVALIDARG, "CoGetStdMarshalEx PAGE_NOACCESS outer");
        CHECK(fn_CoGetStdMarshalEx((IUnknown *)&outer, 1, (IUnknown **)g_noaccess) == E_POINTER, "CoGetStdMarshalEx PAGE_NOACCESS out");

        /* CoGetSystemSecurityPermissions */
        for (DWORD sd_type = 0; sd_type < 4; sd_type++) {
            void *sd = NULL;
            ESP_BEGIN();
            hr = fn_CoGetSystemSecurityPermissions(sd_type, &sd);
            ESP_CHECK("CoGetSystemSecurityPermissions ESP");
            CHECK(hr == S_OK && sd != NULL && IsValidSecurityDescriptor(sd), "CoGetSystemSecurityPermissions returns valid SD");
            if (sd) LocalFree(sd);
        }
        void *bad_sd = NULL;
        CHECK(fn_CoGetSystemSecurityPermissions(4, &bad_sd) == E_INVALIDARG, "CoGetSystemSecurityPermissions invalid COMSD");
        CHECK(fn_CoGetSystemSecurityPermissions(0, (void **)g_noaccess) == E_INVALIDARG, "CoGetSystemSecurityPermissions PAGE_NOACCESS");

        /* CoInvalidateRemoteMachineBindings */
        ESP_BEGIN();
        hr = fn_CoInvalidateRemoteMachineBindings(L"NONEXISTENT-MACHINE-557");
        ESP_CHECK("CoInvalidateRemoteMachineBindings ESP");
        CHECK(hr == (HRESULT)0x00080013 /* CO_S_MACHINENAMENOTFOUND */, "CoInvalidateRemoteMachineBindings unknown -> CO_S_MACHINENAMENOTFOUND");
        CHECK(fn_CoInvalidateRemoteMachineBindings(L"") == (HRESULT)0x00080013, "CoInvalidateRemoteMachineBindings empty cache");
        CHECK(fn_CoInvalidateRemoteMachineBindings(NULL) == E_INVALIDARG, "CoInvalidateRemoteMachineBindings NULL");
        CHECK(fn_CoInvalidateRemoteMachineBindings((LPOLESTR)g_noaccess) == E_INVALIDARG, "CoInvalidateRemoteMachineBindings PAGE_NOACCESS");

        /* CoDisconnectContext */
        ESP_BEGIN();
        hr = fn_CoDisconnectContext(0);
        ESP_CHECK("CoDisconnectContext ESP");
        CHECK(hr == S_OK, "CoDisconnectContext succeeds in STA");

        /* DcomChannelSetHResult */
        ULONG dummy_ul = 0;
        ESP_BEGIN();
        hr = fn_DcomChannelSetHResult(NULL, &dummy_ul, E_FAIL);
        ESP_CHECK("DcomChannelSetHResult ESP");
        CHECK(hr == S_OK, "DcomChannelSetHResult succeeds");
        CHECK(fn_DcomChannelSetHResult((void *)1, NULL, E_FAIL) == E_INVALIDARG, "DcomChannelSetHResult non-null pvReserved");
        CHECK(fn_DcomChannelSetHResult(NULL, (ULONG *)g_noaccess, E_FAIL) == E_INVALIDARG, "DcomChannelSetHResult PAGE_NOACCESS");
    }

    /* ======================== Group 4: Context / ServiceDomain / Lifecycle / Verifier / Tracing */
    {
        DummyUnk ctx1 = { &g_dummy_vtbl, 1, 101 };
        DummyUnk ctx2 = { &g_dummy_vtbl, 1, 102 };
        DummyUnk obj1 = { &g_dummy_vtbl, 1, 201 };

        /* CoVrfGetThreadState / Check / Release + ServiceDomain stack */
        void *vrf_state = NULL;
        ESP_BEGIN();
        HRESULT hr = fn_CoVrfGetThreadState(&vrf_state);
        ESP_CHECK("CoVrfGetThreadState ESP");
        CHECK(hr == S_OK && vrf_state != NULL, "CoVrfGetThreadState succeeds");

        ESP_BEGIN();
        hr = fn_CoVrfCheckThreadState(vrf_state);
        ESP_CHECK("CoVrfCheckThreadState ESP");
        CHECK(hr == S_OK, "CoVrfCheckThreadState clean -> S_OK");

        ESP_BEGIN();
        hr = fn_CoPushServiceDomain((IUnknown *)&ctx1);
        ESP_CHECK("CoPushServiceDomain ESP");
        CHECK(hr == S_OK && ctx1.refs == 2, "CoPushServiceDomain(ctx1)");
        CHECK(fn_CoPushServiceDomain((IUnknown *)&ctx2) == S_OK && ctx2.refs == 2, "CoPushServiceDomain(ctx2)");

        /* Verifier detects pushed service domain drift! */
        CHECK(fn_CoVrfCheckThreadState(vrf_state) == S_FALSE, "CoVrfCheckThreadState detects service domain drift -> S_FALSE");

        IUnknown *popped = NULL;
        ESP_BEGIN();
        hr = fn_CoPopServiceDomain(&popped);
        ESP_CHECK("CoPopServiceDomain ESP");
        CHECK(hr == S_OK && popped == (IUnknown *)&ctx2, "CoPopServiceDomain LIFO returns ctx2");
        if (popped) popped->lpVtbl->Release(popped);
        CHECK(ctx2.refs == 1, "ctx2 refcount balanced");

        CHECK(fn_CoPopServiceDomain(&popped) == S_OK && popped == (IUnknown *)&ctx1, "CoPopServiceDomain LIFO returns ctx1");
        if (popped) popped->lpVtbl->Release(popped);
        CHECK(ctx1.refs == 1, "ctx1 refcount balanced");
        CHECK(fn_CoPopServiceDomain(&popped) == E_UNEXPECTED, "CoPopServiceDomain empty stack -> E_UNEXPECTED");

        /* Back to clean state */
        CHECK(fn_CoVrfCheckThreadState(vrf_state) == S_OK, "CoVrfCheckThreadState back to S_OK after pop");

        ESP_BEGIN();
        fn_CoVrfReleaseThreadState(vrf_state);
        ESP_CHECK("CoVrfReleaseThreadState ESP");
        fn_CoVrfReleaseThreadState(NULL);
        fn_CoVrfReleaseThreadState(g_noaccess);
        /* M8 regression: forged guest buffer with VRF_STATE_MAGIC is NOT freed and rejected by Check */
        {
            DWORD *forged = (DWORD *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 64);
            CHECK(forged != NULL, "M8: alloc forged VRF buffer");
            if (forged) {
                forged[0] = 0x56524654u; /* 'VRFT' */
                CHECK(fn_CoVrfCheckThreadState(forged) == E_INVALIDARG, "M8: CoVrfCheckThreadState rejects forged buffer");
                fn_CoVrfReleaseThreadState(forged);
                CHECK(forged[0] == 0x56524654u, "M8: CoVrfReleaseThreadState leaves forged guest buffer untouched");
                HeapFree(GetProcessHeap(), 0, forged);
            }
        }
        CHECK(fn_CoVrfGetThreadState((void **)g_noaccess) == E_INVALIDARG, "CoVrfGetThreadState PAGE_NOACCESS");
        CHECK(fn_CoVrfCheckThreadState(g_noaccess) == E_INVALIDARG, "CoVrfCheckThreadState PAGE_NOACCESS");
        CHECK(fn_CoPushServiceDomain((IUnknown *)g_noaccess) == E_INVALIDARG, "CoPushServiceDomain PAGE_NOACCESS");
        CHECK(fn_CoPopServiceDomain((IUnknown **)g_noaccess) == E_INVALIDARG, "CoPopServiceDomain PAGE_NOACCESS");

        /* CoCreateObjectInContext */
        void *out_obj = NULL;
        ESP_BEGIN();
        hr = fn_CoCreateObjectInContext((IUnknown *)&obj1, (IUnknown *)&ctx1, &IID_IUnknown, &out_obj);
        ESP_CHECK("CoCreateObjectInContext ESP");
        CHECK(hr == S_OK && out_obj == &obj1 && ctx1.refs == 1, "CoCreateObjectInContext succeeds & pops temp context");
        if (out_obj) ((IUnknown *)out_obj)->lpVtbl->Release((IUnknown *)out_obj);
        CHECK(fn_CoCreateObjectInContext((IUnknown *)g_noaccess, NULL, &IID_IUnknown, &out_obj) == E_INVALIDARG,
              "CoCreateObjectInContext PAGE_NOACCESS pUnk");
        CHECK(fn_CoCreateObjectInContext((IUnknown *)&obj1, NULL, &IID_IUnknown, (void **)g_noaccess) == E_POINTER,
              "CoCreateObjectInContext PAGE_NOACCESS ppv");

        /* CoDeactivateObject / CoReactivateObject */
        IUnknown *cookie = NULL;
        ESP_BEGIN();
        hr = fn_CoDeactivateObject((IUnknown *)&obj1, &cookie);
        ESP_CHECK("CoDeactivateObject ESP");
        CHECK(hr == S_OK && cookie != NULL, "CoDeactivateObject returns cookie");

        /* Mismatched object fails */
        CHECK(fn_CoReactivateObject((IUnknown *)&ctx1, cookie) == E_INVALIDARG, "CoReactivateObject mismatched object");

        ESP_BEGIN();
        hr = fn_CoReactivateObject((IUnknown *)&obj1, cookie);
        ESP_CHECK("CoReactivateObject ESP");
        CHECK(hr == S_OK, "CoReactivateObject succeeds first time");
        CHECK(fn_CoReactivateObject((IUnknown *)&obj1, cookie) == E_UNEXPECTED, "CoReactivateObject rejects second reactivation");
        if (cookie) cookie->lpVtbl->Release(cookie);
        /* M10 regression: spoofed COM cookie answering QI(IID_TT_DeactivationCookie_) must be rejected */
        {
            DummyUnk spoof = { &g_spoof_vtbl, 1, 777 };
            CHECK(fn_CoReactivateObject((IUnknown *)&obj1, (IUnknown *)&spoof) == E_INVALIDARG && spoof.refs == 1,
                  "M10: CoReactivateObject rejects spoofed guest COM cookie");
        }
        CHECK(fn_CoDeactivateObject((IUnknown *)g_noaccess, &cookie) == E_INVALIDARG, "CoDeactivateObject PAGE_NOACCESS");
        CHECK(fn_CoDeactivateObject((IUnknown *)&obj1, (IUnknown **)g_noaccess) == E_POINTER, "CoDeactivateObject PAGE_NOACCESS out");
        CHECK(fn_CoReactivateObject((IUnknown *)&obj1, (IUnknown *)g_noaccess) == E_INVALIDARG, "CoReactivateObject PAGE_NOACCESS cookie");

        /* CoGetApartmentID */
        DWORD apt_id = 0x1234;
        ESP_BEGIN();
        hr = fn_CoGetApartmentID(0, &apt_id);
        ESP_CHECK("CoGetApartmentID ESP");
        CHECK(hr == E_INVALIDARG && apt_id == 0, "CoGetApartmentID(0) -> E_INVALIDARG, apt_id=0 (Win11 26100)");
        CHECK(fn_CoGetApartmentID(0xFFFFFFFFu /* APTTYPE_CURRENT */, &apt_id) == S_OK && apt_id != 0, "CoGetApartmentID(CURRENT) returns non-zero TID");
        CHECK(fn_CoGetApartmentID(1 /* APTTYPE_MTA */, &apt_id) == S_OK && apt_id == 0, "CoGetApartmentID(MTA) returns 0");
        CHECK(fn_CoGetApartmentID(99, &apt_id) == E_INVALIDARG, "CoGetApartmentID invalid type");
        CHECK(fn_CoGetApartmentID(0, (DWORD *)g_noaccess) == E_INVALIDARG, "CoGetApartmentID PAGE_NOACCESS");

        /* CoGetClassVersion */
        uCLSSPEC spec;
        memset(&spec, 0, sizeof(spec));
        spec.tyspec = TYSPEC_CLSID;
        spec.tagged_union.clsid = CLSID_TestUnregistered;
        DWORD vms = 7, vls = 7;
        ESP_BEGIN();
        hr = fn_CoGetClassVersion(&spec, &vms, &vls);
        ESP_CHECK("CoGetClassVersion ESP");
        CHECK(hr == REGDB_E_CLASSNOTREG && vms == 0 && vls == 0, "CoGetClassVersion unregistered -> REGDB_E_CLASSNOTREG");
        CHECK(fn_CoGetClassVersion(g_noaccess, &vms, &vls) == E_INVALIDARG, "CoGetClassVersion PAGE_NOACCESS spec");
        CHECK(fn_CoGetClassVersion(&spec, (DWORD *)g_noaccess, &vls) == E_INVALIDARG, "CoGetClassVersion PAGE_NOACCESS out");

        /* CoGetModuleType on current executable */
        WCHAR exe_path[MAX_PATH] = { 0 };
        DWORD nlen = GetModuleFileNameW(NULL, exe_path, MAX_PATH);
        CHECK(nlen > 0, "GetModuleFileNameW(NULL)");
        int mtype = 0;
        ESP_BEGIN();
        hr = fn_CoGetModuleType(exe_path, &mtype);
        ESP_CHECK("CoGetModuleType ESP");
#ifdef _WIN64
        CHECK(hr == S_OK && mtype == 2, "CoGetModuleType(self x64) == 2");
#else
        CHECK(hr == S_OK && mtype == 1, "CoGetModuleType(self i386) == 1");
#endif
        CHECK(fn_CoGetModuleType(L"C:\\nonexistent_file_557.dll", &mtype) == (HRESULT)0x80070002,
              "CoGetModuleType nonexistent file -> 0x80070002");
        /* m15 regression: non-PE file returns HRESULT_FROM_WIN32(ERROR_BAD_EXE_FORMAT) */
        {
            WCHAR tmp_dir[MAX_PATH] = { 0 }, tmp_file[MAX_PATH] = { 0 };
            if (GetTempPathW(MAX_PATH, tmp_dir) && GetTempFileNameW(tmp_dir, L"cb2", 0, tmp_file)) {
                HANDLE hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    DWORD wr = 0;
                    WriteFile(hf, "not a PE file", 13, &wr, NULL);
                    CloseHandle(hf);
                }
                CHECK(fn_CoGetModuleType(tmp_file, &mtype) == (HRESULT)0x800700C1,
                      "m15: CoGetModuleType non-PE -> ERROR_BAD_EXE_FORMAT (0x800700C1)");
                DeleteFileW(tmp_file);
            }
        }
        CHECK(fn_CoGetModuleType((LPCWSTR)g_noaccess, &mtype) == E_INVALIDARG, "CoGetModuleType PAGE_NOACCESS path");
        CHECK(fn_CoGetModuleType(exe_path, (int *)g_noaccess) == E_INVALIDARG, "CoGetModuleType PAGE_NOACCESS out");

        /* CoGetProcessIdentifier + CoRetireServer */
        GUID pid1 = { 0 }, pid2 = { 0 }, zero_g = { 0 };
        ESP_BEGIN();
        hr = fn_CoGetProcessIdentifier(&pid1);
        ESP_CHECK("CoGetProcessIdentifier ESP");
        CHECK(hr == S_OK && memcmp(&pid1, &zero_g, sizeof(GUID)) != 0, "CoGetProcessIdentifier non-zero");
        CHECK(fn_CoGetProcessIdentifier(&pid2) == S_OK && IsEqualGUID(&pid1, &pid2), "CoGetProcessIdentifier stable");
        CHECK(fn_CoGetProcessIdentifier((GUID *)g_noaccess) == E_INVALIDARG, "CoGetProcessIdentifier PAGE_NOACCESS");

        CHECK(fn_CoRetireServer(&CLSID_TestUnregistered) == E_INVALIDARG, "CoRetireServer mismatched GUID -> E_INVALIDARG");
        ESP_BEGIN();
        hr = fn_CoRetireServer(&pid1);
        ESP_CHECK("CoRetireServer ESP");
        CHECK(hr == S_OK, "CoRetireServer matching process GUID -> S_OK");
        CoResumeClassObjects();
        CHECK(fn_CoRetireServer((const GUID *)g_noaccess) == E_INVALIDARG, "CoRetireServer PAGE_NOACCESS");

        /* UpdateProcessTracing */
        ESP_BEGIN();
        hr = fn_UpdateProcessTracing(0x1, TRUE);
        ESP_CHECK("UpdateProcessTracing enable ESP");
        CHECK(hr == S_OK, "UpdateProcessTracing enable -> S_OK");
        CHECK(fn_UpdateProcessTracing(0x1, FALSE) == S_OK, "UpdateProcessTracing disable -> S_OK");
    }

    /* ======================== Group 5: Legacy / TLS Cleanup / PropVariant / Catalog / FuncDescs */
    {
        /* CLSIDFromOle1Class */
        GUID g1 = { 0 }, g2 = { 0 }, zero_g = { 0 };
        ESP_BEGIN();
        HRESULT hr = fn_CLSIDFromOle1Class(L"TitaniaOle1Class557", &g1, FALSE);
        ESP_CHECK("CLSIDFromOle1Class(FALSE) ESP");
        CHECK(hr == CO_E_CLASSSTRING, "CLSIDFromOle1Class(FALSE) unknown -> CO_E_CLASSSTRING");

        ESP_BEGIN();
        hr = fn_CLSIDFromOle1Class(L"TitaniaOle1Class557", &g1, TRUE);
        ESP_CHECK("CLSIDFromOle1Class(TRUE) ESP");
        CHECK(hr == S_OK && memcmp(&g1, &zero_g, sizeof(GUID)) != 0, "CLSIDFromOle1Class(TRUE) assigns CLSID");
        CHECK(fn_CLSIDFromOle1Class(L"TITANIAOLE1CLASS557", &g2, FALSE) == S_OK && IsEqualGUID(&g1, &g2),
              "CLSIDFromOle1Class caches assigned CLSID case-insensitively");
        CHECK(fn_CLSIDFromOle1Class((LPCWSTR)g_noaccess, &g1, TRUE) == CO_E_CLASSSTRING, "CLSIDFromOle1Class PAGE_NOACCESS name");
        CHECK(fn_CLSIDFromOle1Class(L"x", (LPCLSID)g_noaccess, TRUE) == E_INVALIDARG, "CLSIDFromOle1Class PAGE_NOACCESS out");

        /* FreePropVariantArrayWorker (C5: cyclic VT_VECTOR|VT_VARIANT, bad vt, PAGE_NOACCESS nested ptr) */
        PROPVARIANT pvs[2];
        memset(pvs, 0, sizeof(pvs));
        pvs[0].vt = VT_UI4;
        pvs[0].ulVal = 0x12345678u;
        pvs[1].vt = VT_LPWSTR;
        pvs[1].pwszVal = (LPWSTR)CoTaskMemAlloc(16);
        wcscpy(pvs[1].pwszVal, L"hello");
        ESP_BEGIN();
        hr = fn_FreePropVariantArrayWorker(2, pvs, FALSE);
        ESP_CHECK("FreePropVariantArrayWorker ESP");
        CHECK(hr == S_OK && pvs[0].vt == VT_EMPTY && pvs[1].vt == VT_EMPTY,
              "FreePropVariantArrayWorker clears PROPVARIANT array");
        /* C5: self-cyclic VT_VECTOR | VT_VARIANT must NOT stack-overflow or free stack pointer */
        {
            PROPVARIANT cyc;
            memset(&cyc, 0, sizeof(cyc));
            cyc.vt = VT_VECTOR | VT_VARIANT;
            cyc.capropvar.cElems = 1;
            cyc.capropvar.pElems = &cyc;
            CHECK(fn_FreePropVariantArrayWorker(1, &cyc, FALSE) == DISP_E_BADVARTYPE && cyc.vt == VT_EMPTY,
                  "C5: FreePropVariantArrayWorker rejects cyclic VT_VECTOR|VT_VARIANT -> DISP_E_BADVARTYPE");
        }
        /* C5: invalid vt propagates DISP_E_BADVARTYPE while still clearing valid siblings */
        {
            PROPVARIANT mix[2];
            memset(mix, 0, sizeof(mix));
            mix[0].vt = 0xFFFF;
            mix[1].vt = VT_UI4;
            mix[1].ulVal = 99;
            CHECK(fn_FreePropVariantArrayWorker(2, mix, FALSE) == DISP_E_BADVARTYPE && mix[0].vt == VT_EMPTY && mix[1].vt == VT_EMPTY,
                  "C5: FreePropVariantArrayWorker propagates DISP_E_BADVARTYPE and clears remaining elements");
        }
        /* C5: unmapped nested ca.p fails safely with E_INVALIDARG */
        {
            PROPVARIANT badv;
            memset(&badv, 0, sizeof(badv));
            badv.vt = VT_VECTOR | VT_UI4;
            badv.caul.cElems = 4;
            badv.caul.pElems = (ULONG *)g_noaccess;
            CHECK(fn_FreePropVariantArrayWorker(1, &badv, FALSE) == E_INVALIDARG && badv.vt == VT_EMPTY,
                  "C5: FreePropVariantArrayWorker probes nested ca.p -> E_INVALIDARG");
        }
        CHECK(fn_FreePropVariantArrayWorker(0, NULL, FALSE) == S_OK, "FreePropVariantArrayWorker(0, NULL) -> S_OK");
        CHECK(fn_FreePropVariantArrayWorker(1, (PROPVARIANT *)g_noaccess, FALSE) == E_INVALIDARG,
              "FreePropVariantArrayWorker PAGE_NOACCESS");

        /* GetCatalogHelper (C4: separate IComCatalog and 5-arg IComCatalogSCM vtables) */
        IComCatalog_T *cat = NULL;
        ESP_BEGIN();
        hr = fn_GetCatalogHelper(&IID_IComCatalog_L, (void **)&cat);
        ESP_CHECK("GetCatalogHelper ESP");
        CHECK(hr == S_OK && cat != NULL, "GetCatalogHelper returns IComCatalog");
        if (cat) {
            CHECK(cat->lpVtbl->FlushCache(cat) == S_OK, "IComCatalog::FlushCache == S_OK");
            void *ci = NULL;
            ESP_BEGIN();
            CHECK(cat->lpVtbl->GetClassInfo(cat, &CLSID_TestUnregistered, &IID_IUnknown, &ci) == REGDB_E_CLASSNOTREG,
                  "IComCatalog::GetClassInfo unregistered -> REGDB_E_CLASSNOTREG");
            ESP_CHECK("IComCatalog::GetClassInfo ESP");

            /* C4 regression: QI IComCatalogSCM and call 5-arg GetClassInfo with i386 ESP check */
            IComCatalogSCM_T *scm = NULL;
            CHECK(cat->lpVtbl->QueryInterface(cat, &IID_IComCatalogSCM_L, (void **)&scm) == S_OK && scm != NULL,
                  "C4: QI IComCatalogSCM returns separate tear-off");
            if (scm) {
                CHECK((void *)scm != (void *)cat, "C4: IComCatalogSCM pointer distinct from IComCatalog");
                ESP_BEGIN();
                CHECK(scm->lpVtbl->GetClassInfo(scm, 1, NULL, &CLSID_TestUnregistered, &IID_IUnknown, &ci) == REGDB_E_CLASSNOTREG,
                      "C4: IComCatalogSCM::GetClassInfo (5 args) -> REGDB_E_CLASSNOTREG");
                ESP_CHECK("C4: IComCatalogSCM::GetClassInfo ESP");
                ESP_BEGIN();
                CHECK(scm->lpVtbl->FlushCache(scm) == S_OK, "C4: IComCatalogSCM::FlushCache == S_OK");
                ESP_CHECK("C4: IComCatalogSCM::FlushCache ESP");
                scm->lpVtbl->Release(scm);
            }
            cat->lpVtbl->Release(cat);
        }
        CHECK(fn_GetCatalogHelper((REFIID)g_noaccess, (void **)&cat) == E_INVALIDARG, "GetCatalogHelper PAGE_NOACCESS iid");
        CHECK(fn_GetCatalogHelper(&IID_IComCatalog_L, (void **)g_noaccess) == E_POINTER, "GetCatalogHelper PAGE_NOACCESS out");

        /* GetFuncDescs / ReleaseFuncDescs */
        TestTypeInfo ti;
        memset(&ti, 0, sizeof(ti));
        ti.lpVtbl = &g_tti_vtbl;
        ti.refs = 1;
        ti.ta.cFuncs = 2;
        ti.fds[0].memid = 101;
        ti.fds[1].memid = 102;
        FUNCDESC **fds = NULL;
        ESP_BEGIN();
        hr = fn_GetFuncDescs((ITypeInfo *)&ti, &fds);
        ESP_CHECK("GetFuncDescs ESP");
        CHECK(hr == S_OK && fds != NULL && fds[0] == &ti.fds[0] && fds[1] == &ti.fds[1] &&
              fds[0]->memid == 101 && fds[1]->memid == 102,
              "GetFuncDescs extracts all FUNCDESCs from ITypeInfo");

        ESP_BEGIN();
        hr = fn_ReleaseFuncDescs((ITypeInfo *)&ti, fds);
        ESP_CHECK("ReleaseFuncDescs ESP");
        CHECK(hr == S_OK && ti.released_count == 2, "ReleaseFuncDescs releases all FUNCDESCs and array");
        CHECK(fn_GetFuncDescs((ITypeInfo *)g_noaccess, &fds) == E_INVALIDARG, "GetFuncDescs PAGE_NOACCESS ti");
        CHECK(fn_GetFuncDescs((ITypeInfo *)&ti, (FUNCDESC ***)g_noaccess) == E_POINTER, "GetFuncDescs PAGE_NOACCESS out");
        CHECK(fn_ReleaseFuncDescs((ITypeInfo *)g_noaccess, (FUNCDESC **)1) == E_INVALIDARG, "ReleaseFuncDescs PAGE_NOACCESS ti");

        /* SetCleanupFlag / ClearCleanupFlag / CleanupOleStateInAllTls */
        ESP_BEGIN();
        fn_SetCleanupFlag(0x3);
        ESP_CHECK("SetCleanupFlag ESP");
        ESP_BEGIN();
        fn_ClearCleanupFlag(0x1);
        ESP_CHECK("ClearCleanupFlag ESP");
        ESP_BEGIN();
        fn_CleanupOleStateInAllTls();
        ESP_CHECK("CleanupOleStateInAllTls ESP");
    }

    CoUninitialize();
    VirtualFree(g_noaccess, 0, MEM_RELEASE);

    printf("combase_winrt_co_557: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("COMBASE_WINRT_CO_557 OK\n");
        return 0;
    }
    return 1;
}
