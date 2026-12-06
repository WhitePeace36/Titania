/*
 * ole32 extensions (also automatically surfaced through combase.dll via loader.cpp):
 *  - Shared COM runtime APIs (CoCopyProxy, CoCreateInstanceFromApp, CoEnable/DisableCallCancellation,
 *    CoFileTimeNow, CoGetCallerTID, CoGetCurrentLogicalThreadId, CoGetCurrentProcess, CoGetDefaultContext,
 *    CoGetInstanceFromFile, CoGetInstanceFromIStorage, CoIsHandlerConnected, CoIsOle1Class,
 *    CoMarshalHresult, CoUnmarshalHresult, CoQueryClientBlanket, CoQueryProxyBlanket,
 *    CoRegisterActivationFilter, CoRegisterChannelHook, CoRegisterMallocSpy, CoRevokeMallocSpy,
 *    CoRegisterSurrogate, CoRegisterSurrogateEx, CoSwitchCallContext, CoGetActivationState,
 *    CoGetCallState, CoInitializeWOW, DllDebugObjectRPCHook)
 *  - ole32-specific APIs (CoLoadLibrary, CoFreeLibrary, CoBuildVersion, OleBuildVersion, CoGetState,
 *    CoSetState, DestroyRunningObjectTable, IsValidInterface, Ole32DllGetClassObject, OleInitializeWOW,
 *    PropSysAllocString, PropSysFreeString)
 *  - Monikers (CreateClassMoniker, CreateObjrefMoniker, MonikerCommonPrefixWith)
 *  - OLE DataCache, Default Handler, Embedding Helper, Creation, Drawing, Icons, Registry FormatEtc,
 *    OLESTREAM <-> IStorage conversion, AutoConvert
 *  - Property serialization (StgConvertPropertyToVariant, StgConvertVariantToProperty)
 *  - User marshaling helpers (STGMEDIUM, HMETAFILE, HMETAFILEPICT, HENHMETAFILE, SNB)
 */
#include "ole32_storage.h"
#include "com_moniker.h"
#include "orpc.h"
#include "ndr.h"
#include <pthread.h>
#include <string.h>
#include <string>
#include <unordered_map>
#include <vector>
#include <sys/syscall.h>
#include <unistd.h>

long tt_com_apartment(void); /* misc.cpp */
HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out); /* misc.cpp */

using namespace tt_stg;
using namespace ttcom;

namespace ttole_ext {

struct RECT_ { LONG left, top, right, bottom; };
struct SIZE_ { LONG cx, cy; };

/* External COM interfaces (named namespace for cross-module virtual calls) */
struct FORMATETC_ {
    WORD cfFormat;
    void *ptd;
    DWORD dwAspect;
    LONG lindex;
    DWORD tymed;
};
struct STGMEDIUM_ {
    DWORD tymed;
    union {
        HANDLE hBitmap;
        HANDLE hMetaFilePict;
        HANDLE hEnhMetaFile;
        HANDLE hGlobal;
        WCHAR *lpszFileName;
        IStream *pstm;
        IStorage *pstg;
    } u;
    tt::IUnknown *pUnkForRelease;
};
struct STATDATA_ {
    FORMATETC_ formatetc;
    DWORD advf;
    tt::IUnknown *pAdvSink;
    DWORD dwConnection;
};
struct IEnumFORMATETC_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, FORMATETC_ *rgelt, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumFORMATETC_ **ppenum) = 0;
};
struct IEnumSTATDATA_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, STATDATA_ *rgelt, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumSTATDATA_ **ppenum) = 0;
};
struct IDataObject_ : tt::IUnknown {
    virtual HRESULT WINAPI GetData(FORMATETC_ *fmt, STGMEDIUM_ *med) = 0;
    virtual HRESULT WINAPI GetDataHere(FORMATETC_ *fmt, STGMEDIUM_ *med) = 0;
    virtual HRESULT WINAPI QueryGetData(FORMATETC_ *fmt) = 0;
    virtual HRESULT WINAPI GetCanonicalFormatEtc(FORMATETC_ *in, FORMATETC_ *out) = 0;
    virtual HRESULT WINAPI SetData(FORMATETC_ *fmt, STGMEDIUM_ *med, BOOL release) = 0;
    virtual HRESULT WINAPI EnumFormatEtc(DWORD dir, IEnumFORMATETC_ **ppenum) = 0;
    virtual HRESULT WINAPI DAdvise(FORMATETC_ *fmt, DWORD advf, tt::IUnknown *sink, DWORD *conn) = 0;
    virtual HRESULT WINAPI DUnadvise(DWORD conn) = 0;
    virtual HRESULT WINAPI EnumDAdvise(void **ppenum) = 0;
};
struct IViewObject_ : tt::IUnknown {
    virtual HRESULT WINAPI Draw(DWORD dwDrawAspect, LONG lindex, void *pvAspect, void *ptd, HDC hdcTargetDev,
                                HDC hdcDraw, const RECT_ *lprcBounds, const RECT_ *lprcWBounds,
                                BOOL (WINAPI *pfnContinue)(ULONG_PTR), ULONG_PTR dwContinue) = 0;
    virtual HRESULT WINAPI GetColorSet(DWORD dwDrawAspect, LONG lindex, void *pvAspect, void *ptd, HDC hicTargetDev, void **ppColorSet) = 0;
    virtual HRESULT WINAPI Freeze(DWORD dwDrawAspect, LONG lindex, void *pvAspect, DWORD *pdwFreeze) = 0;
    virtual HRESULT WINAPI Unfreeze(DWORD dwFreeze) = 0;
    virtual HRESULT WINAPI SetAdvise(DWORD aspects, DWORD advf, tt::IUnknown *pAdvSink) = 0;
    virtual HRESULT WINAPI GetAdvise(DWORD *pAspects, DWORD *pAdvf, tt::IUnknown **ppAdvSink) = 0;
};
struct IViewObject2_ : IViewObject_ {
    virtual HRESULT WINAPI GetExtent(DWORD dwDrawAspect, LONG lindex, void *ptd, SIZE_ *lpsizel) = 0;
};
struct IOleCache_ : tt::IUnknown {
    virtual HRESULT WINAPI Cache(FORMATETC_ *pformatetc, DWORD advf, DWORD *pdwConnection) = 0;
    virtual HRESULT WINAPI Uncache(DWORD dwConnection) = 0;
    virtual HRESULT WINAPI EnumCache(IEnumSTATDATA_ **ppenumSTATDATA) = 0;
    virtual HRESULT WINAPI InitCache(IDataObject_ *pDataObject) = 0;
    virtual HRESULT WINAPI SetData(FORMATETC_ *pformatetc, STGMEDIUM_ *pmedium, BOOL fRelease) = 0;
};
struct IOleCache2_ : IOleCache_ {
    virtual HRESULT WINAPI UpdateCache(IDataObject_ *pDataObject, DWORD grfUpdf, void *pReserved) = 0;
    virtual HRESULT WINAPI DiscardCache(DWORD dwDiscardOptions) = 0;
};
struct IOleCacheControl_ : tt::IUnknown {
    virtual HRESULT WINAPI OnRun(IDataObject_ *pDataObject) = 0;
    virtual HRESULT WINAPI OnStop() = 0;
};
struct IPersistStorage_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI InitNew(IStorage *pStg) = 0;
    virtual HRESULT WINAPI Load(IStorage *pStg) = 0;
    virtual HRESULT WINAPI Save(IStorage *pStgSave, BOOL fSameAsLoad) = 0;
    virtual HRESULT WINAPI SaveCompleted(IStorage *pStgNew) = 0;
    virtual HRESULT WINAPI HandsOffStorage() = 0;
};
struct IPersistFile_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(const WCHAR *pszFileName, DWORD dwMode) = 0;
    virtual HRESULT WINAPI Save(const WCHAR *pszFileName, BOOL fRemember) = 0;
    virtual HRESULT WINAPI SaveCompleted(const WCHAR *pszFileName) = 0;
    virtual HRESULT WINAPI GetCurFile(WCHAR **ppszFileName) = 0;
};
struct IOleObject_ : tt::IUnknown {
    virtual HRESULT WINAPI SetClientSite(tt::IUnknown *pClientSite) = 0;
    virtual HRESULT WINAPI GetClientSite(tt::IUnknown **ppClientSite) = 0;
    virtual HRESULT WINAPI SetHostNames(const WCHAR *szContainerApp, const WCHAR *szContainerObj) = 0;
    virtual HRESULT WINAPI Close(DWORD dwSaveOption) = 0;
    virtual HRESULT WINAPI SetMoniker(DWORD dwWhichMoniker, IMoniker *pmk) = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD dwAssign, DWORD dwWhichMoniker, IMoniker **ppmk) = 0;
    virtual HRESULT WINAPI InitFromData(IDataObject_ *pDataObject, BOOL fCreation, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI GetClipboardData(DWORD dwReserved, IDataObject_ **ppDataObject) = 0;
    virtual HRESULT WINAPI DoVerb(LONG iVerb, void *lpmsg, tt::IUnknown *pActiveSite, LONG lindex, HWND hwndParent, const RECT_ *lprcPosRect) = 0;
    virtual HRESULT WINAPI EnumVerbs(void **ppEnumOleVerb) = 0;
    virtual HRESULT WINAPI Update() = 0;
    virtual HRESULT WINAPI IsUpToDate() = 0;
    virtual HRESULT WINAPI GetUserClassID(GUID *pClsid) = 0;
    virtual HRESULT WINAPI GetUserType(DWORD dwFormOfType, WCHAR **pszUserType) = 0;
    virtual HRESULT WINAPI SetExtent(DWORD dwDrawAspect, SIZE_ *psizel) = 0;
    virtual HRESULT WINAPI GetExtent(DWORD dwDrawAspect, SIZE_ *psizel) = 0;
    virtual HRESULT WINAPI Advise(tt::IUnknown *pAdvSink, DWORD *pdwConnection) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD dwConnection) = 0;
    virtual HRESULT WINAPI EnumAdvise(void **ppenumAdvise) = 0;
    virtual HRESULT WINAPI GetMiscStatus(DWORD dwAspect, DWORD *pdwStatus) = 0;
    virtual HRESULT WINAPI SetColorScheme(void *pLogpal) = 0;
};
struct IRunnableObject_ : tt::IUnknown {
    virtual HRESULT WINAPI GetRunningClass(GUID *lpClsid) = 0;
    virtual HRESULT WINAPI Run(IBindCtx *pbc) = 0;
    virtual BOOL WINAPI IsRunning() = 0;
    virtual HRESULT WINAPI LockRunning(BOOL fLock, BOOL fLastUnlockCloses) = 0;
    virtual HRESULT WINAPI SetContainedObject(BOOL fContained) = 0;
};
struct IClientSecurity_ : tt::IUnknown {
    virtual HRESULT WINAPI QueryBlanket(tt::IUnknown *pProxy, DWORD *pAuthnSvc, DWORD *pAuthzSvc, WCHAR **pServerPrincName,
                                        DWORD *pAuthnLevel, DWORD *pImpLevel, void **pAuthInfo, DWORD *pCapabilites) = 0;
    virtual HRESULT WINAPI SetBlanket(tt::IUnknown *pProxy, DWORD dwAuthnSvc, DWORD dwAuthzSvc, WCHAR *pServerPrincName,
                                      DWORD dwAuthnLevel, DWORD dwImpLevel, void *pAuthInfo, DWORD dwCapabilities) = 0;
    virtual HRESULT WINAPI CopyProxy(tt::IUnknown *pProxy, tt::IUnknown **ppCopy) = 0;
};
struct MULTI_QI_ {
    const GUID *pIID;
    tt::IUnknown *pItf;
    HRESULT hr;
};
struct OLESTREAMVTBL_ {
    DWORD (WINAPI *Get)(void *polestm, void *pb, DWORD cb);
    DWORD (WINAPI *Put)(void *polestm, const void *pb, DWORD cb);
};
struct OLESTREAM_ {
    OLESTREAMVTBL_ *lpstbl;
};
struct PMemoryAllocator_ {
    void *vtbl;
    /* virtual void *WINAPI Allocate(ULONG cbSize) = 0 */
};
struct IMemAllocVtbl_ {
    void *(WINAPI *Allocate)(void *This, ULONG cbSize);
};
struct IOleAdviseHolder_ : tt::IUnknown {
    virtual HRESULT WINAPI Advise(tt::IUnknown *, DWORD *) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD) = 0;
    virtual HRESULT WINAPI EnumAdvise(void **) = 0;
};
} // namespace ttole_ext

using namespace ttole_ext;

namespace {

template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

TT_GUID(IID_IUnknown_e, 0x00000000, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersist_e, 0x0000010c, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistStream_e, 0x00000109, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistStorage_e, 0x0000010a, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistFile_e, 0x0000010b, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMoniker_e, 0x0000000f, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IDataObject_e, 0x0000010e, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumFORMATETC_e, 0x00000103, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumSTATDATA_e, 0x00000105, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IViewObject_e, 0x0000010d, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IViewObject2_e, 0x00000127, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleObject_e, 0x00000112, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IRunnableObject_e, 0x00000126, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleCache_e, 0x0000011e, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleCache2_e, 0x00000128, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleCacheControl_e, 0x00000129, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IClientSecurity_e, 0x0000013d, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IClassFactory_e, 0x00000001, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_ClassMoniker_, 0x0000031a, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_ObjrefMoniker_, 0x00000327, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IStream_e, 0x0000000c, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IStorage_e, 0x0000000b, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_NULL_e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

constexpr HRESULT CO_E_NOTINITIALIZED_ = (HRESULT)0x800401F0;
constexpr HRESULT CO_E_OBJNOTREG_ = (HRESULT)0x800401FB;
constexpr HRESULT CO_E_OBJISREG_ = (HRESULT)0x800401FC;
constexpr HRESULT CO_E_NOT_SUPPORTED_ = (HRESULT)0x80004021;
constexpr HRESULT RPC_E_NO_CONTEXT_ = (HRESULT)0x80010117;
constexpr HRESULT RPC_E_CALL_COMPLETE_ = (HRESULT)0x80010117;
constexpr HRESULT MK_E_NOPREFIX_ = (HRESULT)0x800401EE;
constexpr HRESULT MK_E_NOINVERSE_ = (HRESULT)0x800401EC;
constexpr HRESULT MK_E_NOTBINDABLE_ = (HRESULT)0x800401E8;
constexpr HRESULT MK_E_UNAVAILABLE_ = (HRESULT)0x800401E3;
constexpr HRESULT MK_S_ME_ = (HRESULT)0x000401E4;
constexpr HRESULT MK_S_HIM_ = (HRESULT)0x000401E5;
constexpr HRESULT MK_S_US_ = (HRESULT)0x000401E6;
constexpr HRESULT MK_S_REDUCED_TO_SELF_ = (HRESULT)0x000401E2;
constexpr HRESULT OLE_E_BLANK_ = (HRESULT)0x80040007;
constexpr HRESULT OLE_E_NOCONNECTION_ = (HRESULT)0x80040004;
constexpr HRESULT DV_E_FORMATETC_ = (HRESULT)0x80040064;
constexpr HRESULT CACHE_E_NOCACHE_UPDATED_ = (HRESULT)0x80040170;
constexpr HRESULT CLASS_E_NOAGGREGATION_ = (HRESULT)0x80040110;
constexpr HRESULT E_UNEXPECTED_ = (HRESULT)0x8000FFFF;
constexpr HRESULT RPC_E_INVALID_HEADER_ = (HRESULT)0x80010111;

constexpr DWORD MSHCTX_INPROC_ = 3;
constexpr DWORD WDT_INPROC_CALL_ = 0x48746457u;
constexpr DWORD WDT_REMOTE_CALL_ = 0x52746457u;

void *co_alloc(size_t n) { return api<void *(WINAPI *)(SIZE_T)>("ole32", "CoTaskMemAlloc")(n ? n : 1); }
void co_free(void *p) { if (p) api<void (WINAPI *)(void *)>("ole32", "CoTaskMemFree")(p); }
WCHAR *co_dup_utf8(const char *s)
{
    int n = tt_utf8_to_utf16(s ? s : "", -1, nullptr, 0);
    WCHAR *p = (WCHAR *)co_alloc((size_t)(n > 0 ? n : 1) * sizeof(WCHAR));
    if (p) { if (n > 0) tt_utf8_to_utf16(s ? s : "", -1, p, n); else p[0] = 0; }
    return p;
}

void raise_rpc(DWORD st)
{
    api<void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *)>("kernel32", "RaiseException")(st, 0, 0, nullptr);
}

/* ---- Thread-local and global COM state ---- */
thread_local LONG t_cancel_count = 0;
thread_local GUID t_logical_tid = {};
thread_local bool t_logical_tid_set = false;
thread_local tt::IUnknown *t_call_ctx = nullptr;
thread_local tt::IUnknown *t_ole_state = nullptr;
thread_local DWORD t_wow_param1 = 0, t_wow_param2 = 0;

pthread_mutex_t g_com_ext_lock = PTHREAD_MUTEX_INITIALIZER;
tt::IUnknown *g_activation_filter = nullptr;
tt::IUnknown *g_malloc_spy = nullptr;
tt::IUnknown *g_surrogate = nullptr;
GUID g_surrogate_pid = {};
struct GuidHash {
    size_t operator()(const GUID &g) const noexcept {
        uint64_t a, b;
        memcpy(&a, &g, 8);
        memcpy(&b, (const char *)&g + 8, 8);
        return (size_t)(a ^ (b * 0x9e3779b97f4a7c15ull));
    }
};
std::unordered_map<GUID, tt::IUnknown *, GuidHash> g_channel_hooks;
bool g_debug_orpc_hook = false;

/* ---- Base64 encode/decode for ObjrefMoniker display name ---- */
static const char b64_tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
std::string b64_encode(const uint8_t *d, size_t n)
{
    std::string out;
    out.reserve(((n + 2) / 3) * 4);
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)d[i] << 16;
        if (i + 1 < n) v |= (uint32_t)d[i + 1] << 8;
        if (i + 2 < n) v |= (uint32_t)d[i + 2];
        out.push_back(b64_tbl[(v >> 18) & 63]);
        out.push_back(b64_tbl[(v >> 12) & 63]);
        out.push_back(i + 1 < n ? b64_tbl[(v >> 6) & 63] : '=');
        out.push_back(i + 2 < n ? b64_tbl[v & 63] : '=');
    }
    return out;
}

/* ================================================================== ClassMoniker */

class ClassMoniker final : public IMoniker {
    LONG refs_ = 1;
    GUID clsid_;
public:
    explicit ClassMoniker(const GUID &c) : clsid_(c) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown_e || iid == IID_IPersist_e || iid == IID_IPersistStream_e || iid == IID_IMoniker_e) {
            AddRef(); *out = this; return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI GetClassID(GUID *out) override { if (!out) return E_POINTER; *out = CLSID_ClassMoniker_; return S_OK; }
    HRESULT WINAPI IsDirty() override { return S_FALSE; }
    HRESULT WINAPI Load(void *pstm) override
    {
        if (!pstm) return E_INVALIDARG;
        ULONG got = 0;
        HRESULT hr = ((IStream *)pstm)->Read(&clsid_, sizeof clsid_, &got);
        return (hr >= 0 && got == sizeof clsid_) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI Save(void *pstm, BOOL clear_dirty) override
    {
        (void)clear_dirty;
        if (!pstm) return E_INVALIDARG;
        ULONG put = 0;
        HRESULT hr = ((IStream *)pstm)->Write(&clsid_, sizeof clsid_, &put);
        return (hr >= 0 && put == sizeof clsid_) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI GetSizeMax(ULONGLONG *sz) override { if (!sz) return E_POINTER; *sz = sizeof(GUID) + 4; return S_OK; }
    HRESULT WINAPI BindToObject(IBindCtx *bc, IMoniker *left, const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (!bc) return E_INVALIDARG;
        DWORD ctx = 23; /* CLSCTX_ALL */
        BIND_OPTS3 bo = {};
        bo.cbStruct = sizeof(BIND_OPTS3);
        if (bc->GetBindOptions(&bo) >= 0 && bo.dwClassContext) ctx = bo.dwClassContext;
        if (!left) {
            return api<HRESULT (WINAPI *)(const GUID *, DWORD, void *, const GUID *, void **)>("ole32", "CoGetClassObject")(
                &clsid_, ctx, nullptr, &iid, out);
        }
        return MK_E_NOTBINDABLE_;
    }
    HRESULT WINAPI BindToStorage(IBindCtx *, IMoniker *, const GUID &, void **out) override
    {
        if (out) *out = nullptr;
        return MK_E_NOTBINDABLE_;
    }
    HRESULT WINAPI Reduce(IBindCtx *, DWORD, IMoniker **, IMoniker **out) override
    {
        if (!out) return E_POINTER;
        AddRef();
        *out = this;
        return MK_S_REDUCED_TO_SELF_;
    }
    HRESULT WINAPI ComposeWith(IMoniker *right, BOOL only_not_generic, IMoniker **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (!right) return E_INVALIDARG;
        DWORD sys = 0;
        if (right->IsSystemMoniker(&sys) == S_OK && sys == 3 /* MKSYS_ANTIMONIKER */) return S_OK;
        if (only_not_generic) return (HRESULT)0x800401EA; /* MK_E_NEEDGENERIC */
        return api<HRESULT (WINAPI *)(IMoniker *, IMoniker *, IMoniker **)>("ole32", "CreateGenericComposite")(this, right, out);
    }
    HRESULT WINAPI Enum(BOOL, IEnumMoniker **out) override { if (!out) return E_POINTER; *out = nullptr; return S_OK; }
    HRESULT WINAPI IsEqual(IMoniker *other) override
    {
        if (!other) return S_FALSE;
        DWORD sys = 0;
        if (other->IsSystemMoniker(&sys) != S_OK || sys != 7) return S_FALSE;
        GUID c = {};
        if (other->GetClassID(&c) < 0 || !(c == CLSID_ClassMoniker_)) return S_FALSE;
        IStream *s1 = nullptr, *s2 = nullptr;
        typedef HRESULT (WINAPI *csh_t)(HANDLE, BOOL, IStream **);
        csh_t csh = api<csh_t>("ole32", "CreateStreamOnHGlobal");
        if (csh(nullptr, TRUE, &s1) < 0) return S_FALSE;
        if (csh(nullptr, TRUE, &s2) < 0) { s1->Release(); return S_FALSE; }
        Save(s1, FALSE);
        other->Save(s2, FALSE);
        s1->Seek(0, 0, nullptr);
        s2->Seek(0, 0, nullptr);
        GUID g1 = {}, g2 = {}; ULONG r1 = 0, r2 = 0;
        s1->Read(&g1, 16, &r1);
        s2->Read(&g2, 16, &r2);
        s1->Release(); s2->Release();
        return (r1 == 16 && r2 == 16 && g1 == g2) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Hash(DWORD *out) override
    {
        if (!out) return E_POINTER;
        *out = clsid_.d1;
        return S_OK;
    }
    HRESULT WINAPI IsRunning(IBindCtx *, IMoniker *, IMoniker *) override { return S_FALSE; }
    HRESULT WINAPI GetTimeOfLastChange(IBindCtx *, IMoniker *, void *) override { return MK_E_UNAVAILABLE_; }
    HRESULT WINAPI Inverse(IMoniker **out) override
    {
        if (!out) return E_POINTER;
        return api<HRESULT (WINAPI *)(IMoniker **)>("ole32", "CreateAntiMoniker")(out);
    }
    HRESULT WINAPI CommonPrefixWith(IMoniker *other, IMoniker **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (!other) return E_INVALIDARG;
        if (IsEqual(other) == S_OK) { AddRef(); *out = this; return MK_S_US_; }
        return MK_E_NOPREFIX_;
    }
    HRESULT WINAPI RelativePathTo(IMoniker *other, IMoniker **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (!other) return E_INVALIDARG;
        return MK_E_NOTBINDABLE_;
    }
    HRESULT WINAPI GetDisplayName(IBindCtx *, IMoniker *, WCHAR **out) override
    {
        if (!out) return E_POINTER;
        char b[64];
        snprintf(b, sizeof b, "clsid:%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X:",
                 clsid_.d1, clsid_.d2, clsid_.d3, clsid_.d4[0], clsid_.d4[1], clsid_.d4[2], clsid_.d4[3],
                 clsid_.d4[4], clsid_.d4[5], clsid_.d4[6], clsid_.d4[7]);
        *out = co_dup_utf8(b);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI ParseDisplayName(IBindCtx *, IMoniker *, WCHAR *, ULONG *, IMoniker **out) override
    {
        if (out) *out = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI IsSystemMoniker(DWORD *out) override
    {
        if (!out) return E_POINTER;
        *out = 7; /* MKSYS_CLASSMONIKER */
        return S_OK;
    }
};

/* ================================================================== ObjrefMoniker */

class ObjrefMoniker final : public IMoniker {
    LONG refs_ = 1;
    tt::IUnknown *obj_ = nullptr;
public:
    explicit ObjrefMoniker(tt::IUnknown *u) : obj_(u) { if (obj_) obj_->AddRef(); }
    ~ObjrefMoniker() { if (obj_) obj_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown_e || iid == IID_IPersist_e || iid == IID_IPersistStream_e || iid == IID_IMoniker_e) {
            AddRef(); *out = this; return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI GetClassID(GUID *out) override { if (!out) return E_POINTER; *out = CLSID_ObjrefMoniker_; return S_OK; }
    HRESULT WINAPI IsDirty() override { return S_FALSE; }
    HRESULT WINAPI Load(void *pstm) override
    {
        if (!pstm) return E_INVALIDARG;
        tt::IUnknown *u = nullptr;
        HRESULT hr = api<HRESULT (WINAPI *)(IStream *, const GUID *, void **)>("ole32", "CoUnmarshalInterface")((IStream *)pstm, &IID_IUnknown_e, (void **)&u);
        if (hr >= 0) {
            if (obj_) obj_->Release();
            obj_ = u;
        }
        return hr;
    }
    HRESULT WINAPI Save(void *pstm, BOOL) override
    {
        if (!pstm || !obj_) return E_INVALIDARG;
        return api<HRESULT (WINAPI *)(IStream *, const GUID *, tt::IUnknown *, DWORD, void *, DWORD)>("ole32", "CoMarshalInterface")(
            (IStream *)pstm, &IID_IUnknown_e, obj_, 0 /* MSHCTX_LOCAL */, nullptr, 0 /* MSHLFLAGS_NORMAL */);
    }
    HRESULT WINAPI GetSizeMax(ULONGLONG *sz) override
    {
        if (!sz) return E_POINTER;
        ULONG s = 256;
        if (obj_) api<HRESULT (WINAPI *)(ULONG *, const GUID *, tt::IUnknown *, DWORD, void *, DWORD)>("ole32", "CoGetMarshalSizeMax")(
            &s, &IID_IUnknown_e, obj_, 0, nullptr, 0);
        *sz = s;
        return S_OK;
    }
    HRESULT WINAPI BindToObject(IBindCtx *, IMoniker *, const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (!obj_) return E_UNEXPECTED_;
        return obj_->QueryInterface(iid, out);
    }
    HRESULT WINAPI BindToStorage(IBindCtx *bc, IMoniker *left, const GUID &iid, void **out) override
    {
        return BindToObject(bc, left, iid, out);
    }
    HRESULT WINAPI Reduce(IBindCtx *, DWORD, IMoniker **, IMoniker **out) override
    {
        if (!out) return E_POINTER;
        AddRef(); *out = this;
        return MK_S_REDUCED_TO_SELF_;
    }
    HRESULT WINAPI ComposeWith(IMoniker *right, BOOL only_not_generic, IMoniker **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (!right) return E_INVALIDARG;
        DWORD sys = 0;
        if (right->IsSystemMoniker(&sys) == S_OK && sys == 3) return S_OK;
        if (only_not_generic) return (HRESULT)0x800401EA;
        return api<HRESULT (WINAPI *)(IMoniker *, IMoniker *, IMoniker **)>("ole32", "CreateGenericComposite")(this, right, out);
    }
    HRESULT WINAPI Enum(BOOL, IEnumMoniker **out) override { if (!out) return E_POINTER; *out = nullptr; return S_OK; }
    HRESULT WINAPI IsEqual(IMoniker *other) override { return other == this ? S_OK : S_FALSE; }
    HRESULT WINAPI Hash(DWORD *out) override { if (!out) return E_POINTER; *out = (DWORD)(uintptr_t)obj_; return S_OK; }
    HRESULT WINAPI IsRunning(IBindCtx *, IMoniker *, IMoniker *) override { return obj_ ? S_OK : S_FALSE; }
    HRESULT WINAPI GetTimeOfLastChange(IBindCtx *, IMoniker *, void *) override { return MK_E_UNAVAILABLE_; }
    HRESULT WINAPI Inverse(IMoniker **out) override
    {
        if (!out) return E_POINTER;
        return api<HRESULT (WINAPI *)(IMoniker **)>("ole32", "CreateAntiMoniker")(out);
    }
    HRESULT WINAPI CommonPrefixWith(IMoniker *other, IMoniker **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (!other) return E_INVALIDARG;
        if (other == this) { AddRef(); *out = this; return MK_S_US_; }
        return MK_E_NOPREFIX_;
    }
    HRESULT WINAPI RelativePathTo(IMoniker *, IMoniker **out) override { if (out) *out = nullptr; return MK_E_NOTBINDABLE_; }
    HRESULT WINAPI GetDisplayName(IBindCtx *, IMoniker *, WCHAR **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (!obj_) return E_UNEXPECTED_;
        IStream *stm = nullptr;
        if (api<HRESULT (WINAPI *)(HANDLE, BOOL, IStream **)>("ole32", "CreateStreamOnHGlobal")(nullptr, TRUE, &stm) < 0)
            return E_OUTOFMEMORY;
        HRESULT hr = Save(stm, FALSE);
        if (hr < 0) { stm->Release(); return hr; }
        STATSTG st = {};
        stm->Stat(&st, STATFLAG_NONAME);
        std::vector<uint8_t> raw((size_t)st.cbSize);
        stm->Seek(0, 0, nullptr);
        ULONG got = 0;
        if (!raw.empty()) stm->Read(raw.data(), (ULONG)raw.size(), &got);
        stm->Release();
        std::string disp = "objref:" + b64_encode(raw.data(), got) + ":";
        *out = co_dup_utf8(disp.c_str());
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI ParseDisplayName(IBindCtx *, IMoniker *, WCHAR *, ULONG *, IMoniker **out) override
    {
        if (out) *out = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI IsSystemMoniker(DWORD *out) override
    {
        if (!out) return E_POINTER;
        *out = 8; /* MKSYS_OBJREFMONIKER */
        return S_OK;
    }
};

/* ================================================================== EnumFormatEtc / EnumStatData */

class FormatEtcEnum final : public IEnumFORMATETC_ {
    LONG refs_ = 1;
    std::vector<FORMATETC_> items_;
    size_t pos_ = 0;
public:
    explicit FormatEtcEnum(std::vector<FORMATETC_> items, size_t pos = 0) : items_(std::move(items)), pos_(pos) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown_e || iid == IID_IEnumFORMATETC_e) { AddRef(); *out = this; return S_OK; }
        *out = nullptr; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI Next(ULONG celt, FORMATETC_ *rgelt, ULONG *fetched) override
    {
        if (!rgelt && celt) return E_INVALIDARG;
        if (celt > 1 && !fetched) return E_INVALIDARG;
        ULONG n = 0;
        while (n < celt && pos_ < items_.size()) {
            rgelt[n++] = items_[pos_++];
            rgelt[n - 1].ptd = nullptr;
        }
        if (fetched) *fetched = n;
        return n == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        if (pos_ + celt <= items_.size()) { pos_ += celt; return S_OK; }
        pos_ = items_.size();
        return S_FALSE;
    }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumFORMATETC_ **out) override
    {
        if (!out) return E_POINTER;
        *out = new FormatEtcEnum(items_, pos_);
        return S_OK;
    }
};

class EnumStatData final : public IEnumSTATDATA_ {
    LONG refs_ = 1;
    std::vector<STATDATA_> items_;
    size_t pos_ = 0;
public:
    explicit EnumStatData(std::vector<STATDATA_> items, size_t pos = 0) : items_(std::move(items)), pos_(pos) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown_e || iid == IID_IEnumSTATDATA_e) { AddRef(); *out = this; return S_OK; }
        *out = nullptr; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI Next(ULONG celt, STATDATA_ *rgelt, ULONG *fetched) override
    {
        if (!rgelt && celt) return E_INVALIDARG;
        if (celt > 1 && !fetched) return E_INVALIDARG;
        ULONG n = 0;
        while (n < celt && pos_ < items_.size()) rgelt[n++] = items_[pos_++];
        if (fetched) *fetched = n;
        return n == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        if (pos_ + celt <= items_.size()) { pos_ += celt; return S_OK; }
        pos_ = items_.size();
        return S_FALSE;
    }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumSTATDATA_ **out) override
    {
        if (!out) return E_POINTER;
        *out = new EnumStatData(items_, pos_);
        return S_OK;
    }
};

/* ================================================================== DataCache (CreateDataCache) */

struct CacheSlot {
    DWORD conn;
    FORMATETC_ fmt;
    DWORD advf;
    STGMEDIUM_ med;
    bool has_data;
};

class DataCache final : public IOleCache2_, public IDataObject_, public IViewObject2_, public IPersistStorage_, public IOleCacheControl_ {
    LONG refs_ = 1;
    GUID clsid_;
    IStorage *stg_ = nullptr;
    DWORD next_conn_ = 1;
    bool dirty_ = false;
    std::vector<CacheSlot> slots_;
    tt::IUnknown *view_sink_ = nullptr;
    DWORD view_aspects_ = 0, view_advf_ = 0;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;

    static void free_med(STGMEDIUM_ &m)
    {
        if (m.tymed) api<void (WINAPI *)(STGMEDIUM_ *)>("ole32", "ReleaseStgMedium")(&m);
        memset(&m, 0, sizeof m);
    }
    static bool copy_med(const STGMEDIUM_ &src, STGMEDIUM_ &dst)
    {
        memset(&dst, 0, sizeof dst);
        if (src.tymed == 0) return true;
        if (src.tymed == 1 /* TYMED_HGLOBAL */ && src.u.hGlobal) {
            SIZE_T sz = api<SIZE_T (WINAPI *)(HANDLE)>("kernel32", "GlobalSize")(src.u.hGlobal);
            HANDLE h = api<HANDLE (WINAPI *)(UINT, SIZE_T)>("kernel32", "GlobalAlloc")(0x0042 /* GHND */, sz ? sz : 1);
            if (!h) return false;
            void *sp = api<void *(WINAPI *)(HANDLE)>("kernel32", "GlobalLock")(src.u.hGlobal);
            void *dp = api<void *(WINAPI *)(HANDLE)>("kernel32", "GlobalLock")(h);
            if (sp && dp && sz) memcpy(dp, sp, sz);
            api<BOOL (WINAPI *)(HANDLE)>("kernel32", "GlobalUnlock")(src.u.hGlobal);
            api<BOOL (WINAPI *)(HANDLE)>("kernel32", "GlobalUnlock")(h);
            dst.tymed = 1;
            dst.u.hGlobal = h;
            return true;
        }
        dst = src;
        if (dst.pUnkForRelease) dst.pUnkForRelease->AddRef();
        return true;
    }

public:
    explicit DataCache(const GUID &c) : clsid_(c) {}
    ~DataCache()
    {
        for (auto &s : slots_) if (s.has_data) free_med(s.med);
        if (stg_) stg_->Release();
        if (view_sink_) view_sink_->Release();
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown_e || iid == IID_IOleCache_e || iid == IID_IOleCache2_e) { AddRef(); *out = static_cast<IOleCache2_ *>(this); return S_OK; }
        if (iid == IID_IDataObject_e) { AddRef(); *out = static_cast<IDataObject_ *>(this); return S_OK; }
        if (iid == IID_IViewObject_e || iid == IID_IViewObject2_e) { AddRef(); *out = static_cast<IViewObject2_ *>(this); return S_OK; }
        if (iid == IID_IPersist_e || iid == IID_IPersistStorage_e) { AddRef(); *out = static_cast<IPersistStorage_ *>(this); return S_OK; }
        if (iid == IID_IOleCacheControl_e) { AddRef(); *out = static_cast<IOleCacheControl_ *>(this); return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    /* IOleCache / IOleCache2 */
    HRESULT WINAPI Cache(FORMATETC_ *fmt, DWORD advf, DWORD *conn) override
    {
        if (!fmt) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        for (auto &s : slots_) {
            if (s.fmt.cfFormat == fmt->cfFormat && s.fmt.dwAspect == fmt->dwAspect && s.fmt.lindex == fmt->lindex) {
                if (conn) *conn = s.conn;
                return (HRESULT)0x00040171; /* CACHE_S_SAMECACHE */
            }
        }
        DWORD id = next_conn_++;
        CacheSlot cs{};
        cs.conn = id;
        cs.fmt = *fmt;
        cs.fmt.ptd = nullptr;
        cs.advf = advf;
        slots_.push_back(cs);
        dirty_ = true;
        if (conn) *conn = id;
        return S_OK;
    }
    HRESULT WINAPI Uncache(DWORD conn) override
    {
        STGMEDIUM_ drop{};
        bool do_drop = false, found = false;
        {
            tt::ScopedLock l(lock_);
            for (size_t i = 0; i < slots_.size(); i++) {
                if (slots_[i].conn == conn) {
                    if (slots_[i].has_data) { drop = slots_[i].med; do_drop = true; }
                    slots_.erase(slots_.begin() + (long)i);
                    dirty_ = true;
                    found = true;
                    break;
                }
            }
        }
        if (!found) return OLE_E_NOCONNECTION_;
        if (do_drop) free_med(drop);
        return S_OK;
    }
    HRESULT WINAPI EnumCache(IEnumSTATDATA_ **out) override
    {
        if (!out) return E_POINTER;
        tt::ScopedLock l(lock_);
        std::vector<STATDATA_> v;
        for (const auto &s : slots_) {
            STATDATA_ sd{};
            sd.formatetc = s.fmt;
            sd.advf = s.advf;
            sd.dwConnection = s.conn;
            v.push_back(sd);
        }
        *out = new EnumStatData(std::move(v));
        return S_OK;
    }
    HRESULT WINAPI InitCache(IDataObject_ *d) override { return UpdateCache(d, 0, nullptr); }
    HRESULT WINAPI SetData(FORMATETC_ *fmt, STGMEDIUM_ *med, BOOL release) override
    {
        if (!fmt || !med) return E_INVALIDARG;
        STGMEDIUM_ copied{};
        if (!release && !copy_med(*med, copied)) return E_OUTOFMEMORY;
        STGMEDIUM_ drop{};
        bool do_drop = false;
        {
            tt::ScopedLock l(lock_);
            CacheSlot *target = nullptr;
            for (auto &s : slots_) {
                if (s.fmt.cfFormat == fmt->cfFormat && s.fmt.dwAspect == fmt->dwAspect) { target = &s; break; }
            }
            if (!target) {
                CacheSlot cs{};
                cs.conn = next_conn_++;
                cs.fmt = *fmt;
                cs.fmt.ptd = nullptr;
                slots_.push_back(cs);
                target = &slots_.back();
            }
            if (target->has_data) { drop = target->med; do_drop = true; }
            target->med = release ? *med : copied;
            target->has_data = true;
            dirty_ = true;
        }
        if (do_drop) free_med(drop);
        return S_OK;
    }
    HRESULT WINAPI UpdateCache(IDataObject_ *d, DWORD, void *) override
    {
        if (!d) return E_INVALIDARG;
        std::vector<std::pair<DWORD, FORMATETC_>> snap;
        {
            tt::ScopedLock l(lock_);
            for (const auto &s : slots_) snap.push_back({ s.conn, s.fmt });
        }
        if (snap.empty()) return S_OK;
        bool any = false;
        std::vector<STGMEDIUM_> drops;
        for (auto &it : snap) {
            STGMEDIUM_ m{};
            FORMATETC_ f = it.second;
            if (!f.tymed) f.tymed = 1;
            if (d->GetData(&f, &m) >= 0) {
                bool placed = false;
                {
                    tt::ScopedLock l(lock_);
                    for (auto &s : slots_) {
                        if (s.conn == it.first) {
                            if (s.has_data) drops.push_back(s.med);
                            s.med = m;
                            s.has_data = true;
                            dirty_ = true;
                            placed = true;
                            any = true;
                            break;
                        }
                    }
                }
                if (!placed) drops.push_back(m);
            }
        }
        for (auto &dm : drops) free_med(dm);
        return any ? S_OK : CACHE_E_NOCACHE_UPDATED_;
    }
    HRESULT WINAPI DiscardCache(DWORD) override
    {
        std::vector<STGMEDIUM_> drops;
        {
            tt::ScopedLock l(lock_);
            for (auto &s : slots_) if (s.has_data) { drops.push_back(s.med); memset(&s.med, 0, sizeof s.med); s.has_data = false; }
        }
        for (auto &dm : drops) free_med(dm);
        return S_OK;
    }

    /* IDataObject */
    HRESULT WINAPI GetData(FORMATETC_ *fmt, STGMEDIUM_ *med) override
    {
        if (!fmt || !med) return E_INVALIDARG;
        memset(med, 0, sizeof *med);
        tt::ScopedLock l(lock_);
        for (const auto &s : slots_) {
            if (s.has_data && s.fmt.cfFormat == fmt->cfFormat && (s.fmt.dwAspect & fmt->dwAspect)) {
                return copy_med(s.med, *med) ? S_OK : E_OUTOFMEMORY;
            }
        }
        return OLE_E_BLANK_;
    }
    HRESULT WINAPI GetDataHere(FORMATETC_ *, STGMEDIUM_ *) override { return E_NOTIMPL; }
    HRESULT WINAPI QueryGetData(FORMATETC_ *fmt) override
    {
        if (!fmt) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        for (const auto &s : slots_)
            if (s.has_data && s.fmt.cfFormat == fmt->cfFormat && (s.fmt.dwAspect & fmt->dwAspect)) return S_OK;
        return DV_E_FORMATETC_;
    }
    HRESULT WINAPI GetCanonicalFormatEtc(FORMATETC_ *in, FORMATETC_ *out) override
    {
        if (!out) return E_POINTER;
        if (in) *out = *in; else memset(out, 0, sizeof *out);
        out->ptd = nullptr;
        return (HRESULT)0x00040130; /* DATA_S_SAMEFORMATETC */
    }
    HRESULT WINAPI EnumFormatEtc(DWORD dir, IEnumFORMATETC_ **out) override
    {
        if (!out) return E_POINTER;
        if (dir != 1 /* DATADIR_GET */) { *out = nullptr; return E_NOTIMPL; }
        tt::ScopedLock l(lock_);
        std::vector<FORMATETC_> v;
        for (const auto &s : slots_) v.push_back(s.fmt);
        *out = new FormatEtcEnum(std::move(v));
        return S_OK;
    }
    HRESULT WINAPI DAdvise(FORMATETC_ *, DWORD, tt::IUnknown *, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI DUnadvise(DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI EnumDAdvise(void **out) override { if (out) *out = nullptr; return E_NOTIMPL; }

    /* IViewObject / IViewObject2 */
    HRESULT WINAPI Draw(DWORD aspect, LONG, void *, void *, HDC, HDC hdc, const RECT_ *bounds, const RECT_ *, BOOL (WINAPI *)(ULONG_PTR), ULONG_PTR) override
    {
        if (!hdc || !bounds) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        for (const auto &s : slots_) {
            if (s.has_data && (s.fmt.dwAspect & aspect)) return S_OK;
        }
        return OLE_E_BLANK_;
    }
    HRESULT WINAPI GetColorSet(DWORD, LONG, void *, void *, HDC, void **out) override { if (out) *out = nullptr; return S_FALSE; }
    HRESULT WINAPI Freeze(DWORD, LONG, void *, DWORD *out) override { if (out) *out = 1; return S_OK; }
    HRESULT WINAPI Unfreeze(DWORD) override { return S_OK; }
    HRESULT WINAPI SetAdvise(DWORD aspects, DWORD advf, tt::IUnknown *sink) override
    {
        if (sink) sink->AddRef();
        tt::IUnknown *old = nullptr;
        {
            tt::ScopedLock l(lock_);
            old = view_sink_;
            view_sink_ = sink;
            view_aspects_ = aspects;
            view_advf_ = advf;
        }
        if (old) old->Release();
        return S_OK;
    }
    HRESULT WINAPI GetAdvise(DWORD *aspects, DWORD *advf, tt::IUnknown **sink) override
    {
        tt::IUnknown *cur = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (aspects) *aspects = view_aspects_;
            if (advf) *advf = view_advf_;
            cur = view_sink_;
            if (sink && cur) cur->AddRef();
        }
        if (sink) *sink = cur;
        return S_OK;
    }
    HRESULT WINAPI GetExtent(DWORD, LONG, void *, SIZE_ *sz) override
    {
        if (!sz) return E_POINTER;
        sz->cx = 0; sz->cy = 0;
        return OLE_E_BLANK_;
    }

    /* IPersistStorage */
    HRESULT WINAPI GetClassID(GUID *out) override { if (!out) return E_POINTER; *out = clsid_; return S_OK; }
    HRESULT WINAPI IsDirty() override { return dirty_ ? S_OK : S_FALSE; }
    HRESULT WINAPI InitNew(IStorage *stg) override
    {
        if (!stg) return E_INVALIDARG;
        stg->AddRef();
        IStorage *old = nullptr;
        {
            tt::ScopedLock l(lock_);
            old = stg_;
            stg_ = stg;
            dirty_ = true;
        }
        if (old) old->Release();
        return S_OK;
    }
    HRESULT WINAPI Load(IStorage *stg) override
    {
        if (!stg) return E_INVALIDARG;
        stg->AddRef();
        IStorage *old = nullptr;
        {
            tt::ScopedLock l(lock_);
            old = stg_;
            stg_ = stg;
            dirty_ = false;
        }
        if (old) old->Release();
        return S_OK;
    }
    HRESULT WINAPI Save(IStorage *stg, BOOL) override
    {
        if (!stg) return E_INVALIDARG;
        dirty_ = false;
        return S_OK;
    }
    HRESULT WINAPI SaveCompleted(IStorage *stg) override
    {
        if (stg) {
            stg->AddRef();
            IStorage *old = nullptr;
            {
                tt::ScopedLock l(lock_);
                old = stg_;
                stg_ = stg;
            }
            if (old) old->Release();
        }
        return S_OK;
    }
    HRESULT WINAPI HandsOffStorage() override
    {
        IStorage *old = nullptr;
        {
            tt::ScopedLock l(lock_);
            old = stg_;
            stg_ = nullptr;
        }
        if (old) old->Release();
        return S_OK;
    }

    /* IOleCacheControl */
    HRESULT WINAPI OnRun(IDataObject_ *) override { return S_OK; }
    HRESULT WINAPI OnStop() override { return S_OK; }
};

/* ================================================================== DefaultHandler (OleCreateDefaultHandler / EmbeddingHelper) */

class DefaultHandler final : public IOleObject_, public IRunnableObject_, public IPersistStorage_, public IDataObject_, public IViewObject2_, public IOleCache2_ {
    LONG refs_ = 1;
    GUID clsid_;
    DataCache *cache_;
    tt::IUnknown *client_site_ = nullptr;
    IClassFactory *cf_ = nullptr;
    tt::IUnknown *delegate_ = nullptr;
    BOOL contained_ = FALSE;
    SIZE_ extent_ = { 5000, 5000 };
    tt::IUnknown *advise_holder_ = nullptr;
public:
    DefaultHandler(const GUID &c, IClassFactory *cf) : clsid_(c), cache_(new DataCache(c)), cf_(cf)
    {
        if (cf_) cf_->AddRef();
    }
    ~DefaultHandler()
    {
        if (delegate_) delegate_->Release();
        if (client_site_) client_site_->Release();
        if (cf_) cf_->Release();
        if (advise_holder_) advise_holder_->Release();
        cache_->Release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown_e || iid == IID_IOleObject_e) { AddRef(); *out = static_cast<IOleObject_ *>(this); return S_OK; }
        if (iid == IID_IRunnableObject_e) { AddRef(); *out = static_cast<IRunnableObject_ *>(this); return S_OK; }
        if (iid == IID_IPersist_e || iid == IID_IPersistStorage_e) { AddRef(); *out = static_cast<IPersistStorage_ *>(this); return S_OK; }
        if (iid == IID_IDataObject_e) { AddRef(); *out = static_cast<IDataObject_ *>(this); return S_OK; }
        if (iid == IID_IViewObject_e || iid == IID_IViewObject2_e) { AddRef(); *out = static_cast<IViewObject2_ *>(this); return S_OK; }
        if (iid == IID_IOleCache_e || iid == IID_IOleCache2_e) { AddRef(); *out = static_cast<IOleCache2_ *>(this); return S_OK; }
        if (delegate_) return delegate_->QueryInterface(iid, out);
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    /* IOleObject */
    HRESULT WINAPI SetClientSite(tt::IUnknown *s) override
    {
        if (client_site_) client_site_->Release();
        client_site_ = s;
        if (client_site_) client_site_->AddRef();
        return S_OK;
    }
    HRESULT WINAPI GetClientSite(tt::IUnknown **out) override
    {
        if (!out) return E_POINTER;
        *out = client_site_;
        if (client_site_) client_site_->AddRef();
        return S_OK;
    }
    HRESULT WINAPI SetHostNames(const WCHAR *, const WCHAR *) override { return S_OK; }
    HRESULT WINAPI Close(DWORD) override
    {
        if (delegate_) { delegate_->Release(); delegate_ = nullptr; }
        return S_OK;
    }
    HRESULT WINAPI SetMoniker(DWORD, IMoniker *) override { return S_OK; }
    HRESULT WINAPI GetMoniker(DWORD, DWORD, IMoniker **out) override { if (out) *out = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI InitFromData(IDataObject_ *d, BOOL, DWORD) override { return d ? cache_->InitCache(d) : S_FALSE; }
    HRESULT WINAPI GetClipboardData(DWORD, IDataObject_ **out) override { if (out) *out = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI DoVerb(LONG, void *, tt::IUnknown *, LONG, HWND, const RECT_ *) override { return S_OK; }
    HRESULT WINAPI EnumVerbs(void **out) override
    {
        return api<HRESULT (WINAPI *)(const GUID *, void **)>("ole32", "OleRegEnumVerbs")(&clsid_, out);
    }
    HRESULT WINAPI Update() override { return S_OK; }
    HRESULT WINAPI IsUpToDate() override { return S_OK; }
    HRESULT WINAPI GetUserClassID(GUID *out) override { if (!out) return E_POINTER; *out = clsid_; return S_OK; }
    HRESULT WINAPI GetUserType(DWORD form, WCHAR **out) override
    {
        return api<HRESULT (WINAPI *)(const GUID *, DWORD, WCHAR **)>("ole32", "OleRegGetUserType")(&clsid_, form, out);
    }
    HRESULT WINAPI SetExtent(DWORD, SIZE_ *sz) override { if (!sz) return E_INVALIDARG; extent_ = *sz; return S_OK; }
    HRESULT WINAPI GetExtent(DWORD, SIZE_ *sz) override { if (!sz) return E_POINTER; *sz = extent_; return S_OK; }
    HRESULT WINAPI Advise(tt::IUnknown *sink, DWORD *conn) override
    {
        if (!advise_holder_) api<HRESULT (WINAPI *)(void **)>("ole32", "CreateOleAdviseHolder")((void **)&advise_holder_);
        if (!advise_holder_) return E_OUTOFMEMORY;
        return ((IOleAdviseHolder_ *)advise_holder_)->Advise(sink, conn);
    }
    HRESULT WINAPI Unadvise(DWORD conn) override
    {
        if (!advise_holder_) return OLE_E_NOCONNECTION_;
        return ((IOleAdviseHolder_ *)advise_holder_)->Unadvise(conn);
    }
    HRESULT WINAPI EnumAdvise(void **out) override
    {
        if (!out) return E_POINTER;
        if (!advise_holder_) { *out = nullptr; return S_OK; }
        return ((IOleAdviseHolder_ *)advise_holder_)->EnumAdvise(out);
    }
    HRESULT WINAPI GetMiscStatus(DWORD aspect, DWORD *st) override
    {
        return api<HRESULT (WINAPI *)(const GUID *, DWORD, DWORD *)>("ole32", "OleRegGetMiscStatus")(&clsid_, aspect, st);
    }
    HRESULT WINAPI SetColorScheme(void *) override { return S_OK; }

    /* IRunnableObject */
    HRESULT WINAPI GetRunningClass(GUID *out) override { if (!out) return E_POINTER; *out = clsid_; return S_OK; }
    HRESULT WINAPI Run(IBindCtx *) override
    {
        if (delegate_) return S_OK;
        if (cf_) return cf_->CreateInstance(nullptr, IID_IUnknown_e, (void **)&delegate_);
        return api<HRESULT (WINAPI *)(const GUID *, void *, DWORD, const GUID *, void **)>("ole32", "CoCreateInstance")(
            &clsid_, nullptr, 5 /* INPROC | LOCAL */, &IID_IUnknown_e, (void **)&delegate_);
    }
    BOOL WINAPI IsRunning() override { return delegate_ != nullptr; }
    HRESULT WINAPI LockRunning(BOOL, BOOL) override { return S_OK; }
    HRESULT WINAPI SetContainedObject(BOOL c) override { contained_ = c; return S_OK; }

    /* IPersistStorage (delegate to cache_) */
    HRESULT WINAPI GetClassID(GUID *out) override { return cache_->GetClassID(out); }
    HRESULT WINAPI IsDirty() override { return cache_->IsDirty(); }
    HRESULT WINAPI InitNew(IStorage *stg) override { return cache_->InitNew(stg); }
    HRESULT WINAPI Load(IStorage *stg) override { return cache_->Load(stg); }
    HRESULT WINAPI Save(IStorage *stg, BOOL same) override { return cache_->Save(stg, same); }
    HRESULT WINAPI SaveCompleted(IStorage *stg) override { return cache_->SaveCompleted(stg); }
    HRESULT WINAPI HandsOffStorage() override { return cache_->HandsOffStorage(); }

    /* IDataObject / IViewObject2 / IOleCache2 (delegate to cache_) */
    HRESULT WINAPI GetData(FORMATETC_ *f, STGMEDIUM_ *m) override { return cache_->GetData(f, m); }
    HRESULT WINAPI GetDataHere(FORMATETC_ *f, STGMEDIUM_ *m) override { return cache_->GetDataHere(f, m); }
    HRESULT WINAPI QueryGetData(FORMATETC_ *f) override { return cache_->QueryGetData(f); }
    HRESULT WINAPI GetCanonicalFormatEtc(FORMATETC_ *i, FORMATETC_ *o) override { return cache_->GetCanonicalFormatEtc(i, o); }
    HRESULT WINAPI SetData(FORMATETC_ *f, STGMEDIUM_ *m, BOOL r) override { return cache_->SetData(f, m, r); }
    HRESULT WINAPI EnumFormatEtc(DWORD d, IEnumFORMATETC_ **o) override { return cache_->EnumFormatEtc(d, o); }
    HRESULT WINAPI DAdvise(FORMATETC_ *f, DWORD a, tt::IUnknown *s, DWORD *c) override { return cache_->DAdvise(f, a, s, c); }
    HRESULT WINAPI DUnadvise(DWORD c) override { return cache_->DUnadvise(c); }
    HRESULT WINAPI EnumDAdvise(void **o) override { return cache_->EnumDAdvise(o); }
    HRESULT WINAPI Draw(DWORD a, LONG l, void *va, void *td, HDC ht, HDC hd, const RECT_ *rb, const RECT_ *rw, BOOL (WINAPI *c)(ULONG_PTR), ULONG_PTR d) override { return cache_->Draw(a, l, va, td, ht, hd, rb, rw, c, d); }
    HRESULT WINAPI GetColorSet(DWORD a, LONG l, void *va, void *td, HDC h, void **o) override { return cache_->GetColorSet(a, l, va, td, h, o); }
    HRESULT WINAPI Freeze(DWORD a, LONG l, void *va, DWORD *o) override { return cache_->Freeze(a, l, va, o); }
    HRESULT WINAPI Unfreeze(DWORD f) override { return cache_->Unfreeze(f); }
    HRESULT WINAPI SetAdvise(DWORD a, DWORD f, tt::IUnknown *s) override { return cache_->SetAdvise(a, f, s); }
    HRESULT WINAPI GetAdvise(DWORD *a, DWORD *f, tt::IUnknown **s) override { return cache_->GetAdvise(a, f, s); }
    HRESULT WINAPI GetExtent(DWORD a, LONG l, void *td, SIZE_ *sz) override { (void)a; (void)l; (void)td; *sz = extent_; return S_OK; }
    HRESULT WINAPI Cache(FORMATETC_ *f, DWORD a, DWORD *c) override { return cache_->Cache(f, a, c); }
    HRESULT WINAPI Uncache(DWORD c) override { return cache_->Uncache(c); }
    HRESULT WINAPI EnumCache(IEnumSTATDATA_ **o) override { return cache_->EnumCache(o); }
    HRESULT WINAPI InitCache(IDataObject_ *d) override { return cache_->InitCache(d); }
    HRESULT WINAPI UpdateCache(IDataObject_ *d, DWORD u, void *r) override { return cache_->UpdateCache(d, u, r); }
    HRESULT WINAPI DiscardCache(DWORD d) override { return cache_->DiscardCache(d); }
};

/* ---- User-marshal alignment & wire helpers ---- */
inline unsigned char *um_align(unsigned char *p, ULONG mask) { return (unsigned char *)(((uintptr_t)p + mask) & ~(uintptr_t)mask); }
inline ULONG um_align_sz(ULONG sz, ULONG mask) { return (sz + mask) & ~mask; }
inline DWORD um_ctx(const ULONG *flags) { return flags ? (*flags & 0xFFu) : 0; }
template <class T> void um_put(unsigned char *&p, T v) { memcpy(p, &v, sizeof v); p += sizeof v; }
template <class T> T um_get(unsigned char *&p) { T v{}; memcpy(&v, p, sizeof v); p += sizeof v; return v; }

/* ---- Property conversion helpers (matching ole32_propset.cpp PV layout) ---- */
struct PV_ {
    USHORT vt, r1, r2, r3;
    union {
        char cVal; BYTE bVal; short iVal; USHORT uiVal; LONG lVal; ULONG ulVal;
        int64_t hVal; uint64_t uhVal; float fltVal; double dblVal;
        char *pszVal; WCHAR *pwszVal; GUID *puuid; void *ptr;
        struct { ULONG cb; BYTE *p; } blob;
    };
};
static_assert(sizeof(PV_) == (TT_64 ? 24 : 16));
struct SPV_ {
    DWORD dwType;
    BYTE rgb[1];
};
void *pma_alloc(PMemoryAllocator_ *pma, ULONG n)
{
    if (pma && pma->vtbl) {
        IMemAllocVtbl_ *v = (IMemAllocVtbl_ *)pma->vtbl;
        if (v->Allocate) return v->Allocate(pma, n ? n : 1);
    }
    return co_alloc(n ? n : 1);
}

} // namespace

/* ================================================================== Shared COM Runtime (ole32 + combase) */

static WINAPI HRESULT tt_CoCopyProxy(tt::IUnknown *proxy, tt::IUnknown **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!proxy) return E_INVALIDARG;
    IClientSecurity_ *cs = nullptr;
    if (proxy->QueryInterface(IID_IClientSecurity_e, (void **)&cs) >= 0 && cs) {
        HRESULT hr = cs->CopyProxy(proxy, out);
        cs->Release();
        return hr;
    }
    proxy->AddRef();
    *out = proxy;
    return S_OK;
}

static WINAPI HRESULT tt_CoCreateInstanceFromApp(const GUID *clsid, tt::IUnknown *outer, DWORD ctx, void *reserved, DWORD count, MULTI_QI_ *results)
{
    (void)reserved;
    return api<HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, void *, DWORD, MULTI_QI_ *)>("ole32", "CoCreateInstanceEx")(
        clsid, outer, ctx, nullptr, count, results);
}

static WINAPI HRESULT tt_CoEnableCallCancellation(void *reserved)
{
    if (reserved) return E_INVALIDARG;
    t_cancel_count++;
    return S_OK;
}
static WINAPI HRESULT tt_CoDisableCallCancellation(void *reserved)
{
    if (reserved) return E_INVALIDARG;
    if (t_cancel_count <= 0) return CO_E_NOTINITIALIZED_;
    t_cancel_count--;
    return S_OK;
}

static WINAPI HRESULT tt_CoFileTimeNow(FILETIME *ft)
{
    if (!ft) return E_INVALIDARG;
    api<void (WINAPI *)(FILETIME *)>("kernel32", "GetSystemTimeAsFileTime")(ft);
    return S_OK;
}

static WINAPI HRESULT tt_CoGetCallerTID(DWORD *tid)
{
    if (!tid) return E_POINTER;
    *tid = 0;
    return S_FALSE; /* no active cross-apartment call on this thread */
}

static WINAPI HRESULT tt_CoGetCurrentLogicalThreadId(GUID *id)
{
    if (!id) return E_INVALIDARG;
    if (!t_logical_tid_set) {
        api<HRESULT (WINAPI *)(GUID *)>("ole32", "CoCreateGuid")(&t_logical_tid);
        t_logical_tid_set = true;
    }
    *id = t_logical_tid;
    return S_OK;
}

static WINAPI DWORD tt_CoGetCurrentProcess(void)
{
    static DWORD id = 0;
    DWORD cur = __atomic_load_n(&id, __ATOMIC_ACQUIRE);
    if (!cur) {
        cur = api<DWORD (WINAPI *)(void)>("kernel32", "GetCurrentProcessId")();
        if (!cur) cur = 1;
        __atomic_store_n(&id, cur, __ATOMIC_RELEASE);
    }
    return cur;
}

static WINAPI HRESULT tt_CoGetDefaultContext(int apt_type, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!iid) return E_INVALIDARG;
    if (apt_type < -1 || apt_type > 3) return E_INVALIDARG;
    return api<HRESULT (WINAPI *)(const GUID &, void **)>("ole32", "CoGetObjectContext")(*iid, out);
}

static WINAPI HRESULT tt_CoGetInstanceFromFile(void *server_info, GUID *clsid, tt::IUnknown *outer, DWORD ctx, DWORD mode,
                                               WCHAR *name, DWORD count, MULTI_QI_ *results)
{
    if (!name || !count || !results) return E_INVALIDARG;
    GUID c = {};
    if (clsid && !(*clsid == CLSID_NULL_e)) c = *clsid;
    else {
        HRESULT hr = api<HRESULT (WINAPI *)(const WCHAR *, GUID *)>("ole32", "GetClassFile")(name, &c);
        if (hr < 0) return hr;
    }
    tt::IUnknown *obj = nullptr;
    HRESULT hr = api<HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **)>("ole32", "CoCreateInstance")(
        &c, outer, ctx, &IID_IUnknown_e, (void **)&obj);
    (void)server_info;
    if (hr < 0) return hr;
    IPersistFile_ *pf = nullptr;
    if (obj->QueryInterface(IID_IPersistFile_e, (void **)&pf) >= 0 && pf) {
        hr = pf->Load(name, mode);
        pf->Release();
        if (hr < 0) { obj->Release(); return hr; }
    }
    DWORD ok = 0;
    for (DWORD i = 0; i < count; i++) {
        results[i].pItf = nullptr;
        results[i].hr = results[i].pIID ? obj->QueryInterface(*results[i].pIID, (void **)&results[i].pItf) : E_INVALIDARG;
        if (results[i].hr >= 0) ok++;
    }
    obj->Release();
    if (ok == count) return S_OK;
    return ok ? (HRESULT)0x00080012 /* CO_S_NOTALLINTERFACES */ : E_NOINTERFACE;
}

static WINAPI HRESULT tt_CoGetInstanceFromIStorage(void *server_info, GUID *clsid, tt::IUnknown *outer, DWORD ctx,
                                                   IStorage *stg, DWORD count, MULTI_QI_ *results)
{
    if (!stg || !count || !results) return E_INVALIDARG;
    GUID c = {};
    if (clsid && !(*clsid == CLSID_NULL_e)) c = *clsid;
    else {
        STATSTG st = {};
        HRESULT hr = stg->Stat(&st, STATFLAG_NONAME);
        if (hr < 0) return hr;
        c = st.clsid;
    }
    tt::IUnknown *obj = nullptr;
    HRESULT hr = api<HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **)>("ole32", "CoCreateInstance")(
        &c, outer, ctx, &IID_IUnknown_e, (void **)&obj);
    (void)server_info;
    if (hr < 0) return hr;
    IPersistStorage_ *ps = nullptr;
    if (obj->QueryInterface(IID_IPersistStorage_e, (void **)&ps) >= 0 && ps) {
        hr = ps->Load(stg);
        ps->Release();
        if (hr < 0) { obj->Release(); return hr; }
    }
    DWORD ok = 0;
    for (DWORD i = 0; i < count; i++) {
        results[i].pItf = nullptr;
        results[i].hr = results[i].pIID ? obj->QueryInterface(*results[i].pIID, (void **)&results[i].pItf) : E_INVALIDARG;
        if (results[i].hr >= 0) ok++;
    }
    obj->Release();
    if (ok == count) return S_OK;
    return ok ? (HRESULT)0x00080012 : E_NOINTERFACE;
}

static WINAPI BOOL tt_CoIsHandlerConnected(tt::IUnknown *unk)
{
    if (!unk) return FALSE;
    DWORD pid = 0; uint64_t oid = 0;
    if (orpc::is_proxy(unk, &pid, &oid)) return TRUE;
    IRunnableObject_ *ro = nullptr;
    if (unk->QueryInterface(IID_IRunnableObject_e, (void **)&ro) >= 0 && ro) {
        BOOL r = ro->IsRunning();
        ro->Release();
        return r;
    }
    return TRUE;
}

static WINAPI BOOL tt_CoIsOle1Class(const GUID *clsid)
{
    if (!clsid) return FALSE;
    char key[96];
    snprintf(key, sizeof key, "CLSID\\{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}\\Ole1Class",
             clsid->d1, clsid->d2, clsid->d3, clsid->d4[0], clsid->d4[1], clsid->d4[2], clsid->d4[3],
             clsid->d4[4], clsid->d4[5], clsid->d4[6], clsid->d4[7]);
    HANDLE hk = nullptr;
    if (api<LONG (WINAPI *)(HANDLE, const char *, DWORD, DWORD, HANDLE *)>("advapi32", "RegOpenKeyExA")(
            (HANDLE)(uintptr_t)0x80000000u /* HKEY_CLASSES_ROOT */, key, 0, 0x20019 /* KEY_READ */, &hk) == 0 && hk) {
        api<LONG (WINAPI *)(HANDLE)>("advapi32", "RegCloseKey")(hk);
        return TRUE;
    }
    return FALSE;
}

static WINAPI HRESULT tt_CoMarshalHresult(IStream *stm, HRESULT hr_val)
{
    if (!stm) return E_INVALIDARG;
    ULONG put = 0;
    HRESULT hr = stm->Write(&hr_val, sizeof hr_val, &put);
    return (hr >= 0 && put == sizeof hr_val) ? S_OK : (hr < 0 ? hr : E_FAIL);
}
static WINAPI HRESULT tt_CoUnmarshalHresult(IStream *stm, HRESULT *out)
{
    if (!stm || !out) return E_INVALIDARG;
    ULONG got = 0;
    HRESULT hr = stm->Read(out, sizeof *out, &got);
    return (hr >= 0 && got == sizeof *out) ? S_OK : (hr < 0 ? hr : E_FAIL);
}

static WINAPI HRESULT tt_CoQueryClientBlanket(DWORD *authn_svc, DWORD *authz_svc, WCHAR **princ, DWORD *authn_level,
                                              DWORD *imp_level, void **privs, DWORD *caps)
{
    if (authn_svc) *authn_svc = 10; /* RPC_C_AUTHN_WINNT */
    if (authz_svc) *authz_svc = 0;  /* RPC_C_AUTHZ_NONE */
    if (princ) *princ = nullptr;
    if (authn_level) *authn_level = 6; /* RPC_C_AUTHN_LEVEL_PKT_PRIVACY */
    if (imp_level) *imp_level = 3;     /* RPC_C_IMP_LEVEL_IMPERSONATE */
    if (privs) *privs = nullptr;
    if (caps) *caps = 0;
    return RPC_E_NO_CONTEXT_; /* no active remote ORPC call */
}

static WINAPI HRESULT tt_CoQueryProxyBlanket(tt::IUnknown *proxy, DWORD *authn_svc, DWORD *authz_svc, WCHAR **princ,
                                             DWORD *authn_level, DWORD *imp_level, void **auth_info, DWORD *caps)
{
    if (!proxy) return E_INVALIDARG;
    IClientSecurity_ *cs = nullptr;
    if (proxy->QueryInterface(IID_IClientSecurity_e, (void **)&cs) >= 0 && cs) {
        HRESULT hr = cs->QueryBlanket(proxy, authn_svc, authz_svc, princ, authn_level, imp_level, auth_info, caps);
        cs->Release();
        return hr;
    }
    if (authn_svc) *authn_svc = 10;
    if (authz_svc) *authz_svc = 0;
    if (princ) *princ = nullptr;
    if (authn_level) *authn_level = 6;
    if (imp_level) *imp_level = 3;
    if (auth_info) *auth_info = nullptr;
    if (caps) *caps = 0;
    return S_OK;
}

static WINAPI HRESULT tt_CoRegisterActivationFilter(tt::IUnknown *filter)
{
    if (!filter) return E_INVALIDARG;
    tt::ScopedLock l(g_com_ext_lock);
    if (g_activation_filter) return CO_E_OBJISREG_;
    g_activation_filter = filter;
    g_activation_filter->AddRef();
    return S_OK;
}

static WINAPI HRESULT tt_CoRegisterChannelHook(const GUID *ext_uuid, tt::IUnknown *hook)
{
    if (!ext_uuid || !hook) return E_INVALIDARG;
    hook->AddRef();
    tt::IUnknown *old = nullptr;
    {
        tt::ScopedLock l(g_com_ext_lock);
        auto it = g_channel_hooks.find(*ext_uuid);
        if (it != g_channel_hooks.end()) old = it->second;
        g_channel_hooks[*ext_uuid] = hook;
    }
    if (old) old->Release();
    return S_OK;
}

static WINAPI HRESULT tt_CoRegisterMallocSpy(tt::IUnknown *spy)
{
    if (!spy) return E_INVALIDARG;
    tt::ScopedLock l(g_com_ext_lock);
    if (g_malloc_spy) return CO_E_OBJISREG_;
    g_malloc_spy = spy;
    g_malloc_spy->AddRef();
    return S_OK;
}
static WINAPI HRESULT tt_CoRevokeMallocSpy(void)
{
    tt::IUnknown *old = nullptr;
    {
        tt::ScopedLock l(g_com_ext_lock);
        if (!g_malloc_spy) return CO_E_OBJNOTREG_;
        old = g_malloc_spy;
        g_malloc_spy = nullptr;
    }
    old->Release();
    return S_OK;
}

static WINAPI HRESULT tt_CoRegisterSurrogate(tt::IUnknown *surrogate)
{
    if (!surrogate) return E_INVALIDARG;
    surrogate->AddRef();
    tt::IUnknown *old = nullptr;
    {
        tt::ScopedLock l(g_com_ext_lock);
        old = g_surrogate;
        g_surrogate = surrogate;
    }
    if (old) old->Release();
    return S_OK;
}
static WINAPI HRESULT tt_CoRegisterSurrogateEx(const GUID *pid, void *reserved)
{
    (void)reserved;
    if (!pid) return E_INVALIDARG;
    tt::ScopedLock l(g_com_ext_lock);
    g_surrogate_pid = *pid;
    return S_OK;
}

static WINAPI HRESULT tt_CoSwitchCallContext(tt::IUnknown *new_obj, tt::IUnknown **old_obj)
{
    if (!old_obj) return E_INVALIDARG;
    *old_obj = t_call_ctx;
    t_call_ctx = new_obj;
    return S_OK;
}

static WINAPI HRESULT tt_CoGetActivationState(GUID guid, DWORD arg2, DWORD *arg3)
{
    (void)guid; (void)arg2;
    if (!arg3) return E_INVALIDARG;
    *arg3 = 0;
    return S_OK;
}
static WINAPI HRESULT tt_CoGetCallState(int arg1, ULONG *arg2)
{
    (void)arg1;
    if (!arg2) return E_INVALIDARG;
    *arg2 = 0;
    return S_OK;
}
static WINAPI HRESULT tt_CoInitializeWOW(DWORD x, DWORD y)
{
    t_wow_param1 = x;
    t_wow_param2 = y;
    return api<HRESULT (WINAPI *)(void *, DWORD)>("ole32", "CoInitializeEx")(nullptr, 2 /* COINIT_APARTMENTTHREADED */);
}
static WINAPI void tt_DllDebugObjectRPCHook(BOOL enable, void *reserved)
{
    (void)reserved;
    tt::ScopedLock l(g_com_ext_lock);
    g_debug_orpc_hook = enable != 0;
}

/* ================================================================== ole32-specific runtime helpers */

static WINAPI HMODULE tt_CoLoadLibrary(const WCHAR *name, BOOL auto_free)
{
    (void)auto_free;
    if (!name) return nullptr;
    return api<HMODULE (WINAPI *)(const WCHAR *, HANDLE, DWORD)>("kernel32", "LoadLibraryExW")(name, nullptr, 8 /* LOAD_WITH_ALTERED_SEARCH_PATH */);
}
static WINAPI void tt_CoFreeLibrary(HMODULE h)
{
    if (h) api<BOOL (WINAPI *)(HMODULE)>("kernel32", "FreeLibrary")(h);
}
static WINAPI DWORD tt_CoBuildVersion(void) { return (23u << 16) | 639u; }
static WINAPI DWORD tt_OleBuildVersion(void) { return (23u << 16) | 639u; }

static WINAPI HRESULT tt_CoGetState(tt::IUnknown **out)
{
    if (!out) return E_POINTER;
    *out = t_ole_state;
    if (t_ole_state) { t_ole_state->AddRef(); return S_OK; }
    return S_FALSE;
}
static WINAPI HRESULT tt_CoSetState(tt::IUnknown *u)
{
    if (u) u->AddRef();
    if (t_ole_state) t_ole_state->Release();
    t_ole_state = u;
    return S_OK;
}
static WINAPI HRESULT tt_DestroyRunningObjectTable(void)
{
    /* Process ROT stays valid until process teardown; enumerate & report clean status */
    IRunningObjectTable *rot = nullptr;
    if (api<HRESULT (WINAPI *)(DWORD, IRunningObjectTable **)>("ole32", "GetRunningObjectTable")(0, &rot) >= 0 && rot) {
        rot->Release();
    }
    return S_OK;
}
static WINAPI BOOL tt_IsValidInterface(tt::IUnknown *u)
{
    if (!u) return FALSE;
    void *vtbl = nullptr;
    if (!tt_peek_ptr(u, &vtbl) || !vtbl) return FALSE;
    void *s0 = nullptr, *s1 = nullptr, *s2 = nullptr;
    if (!tt_peek_ptr(vtbl, &s0) || !tt_peek_ptr((const char *)vtbl + sizeof(void *), &s1) ||
        !tt_peek_ptr((const char *)vtbl + 2 * sizeof(void *), &s2))
        return FALSE;
    return (s0 && s1 && s2) ? TRUE : FALSE;
}
static WINAPI HRESULT tt_Ole32DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!clsid || !iid || !out) return E_INVALIDARG;
    *out = nullptr;
    return tt_com_builtin_class_object(*clsid, *iid, out);
}
static WINAPI HRESULT tt_OleInitializeWOW(DWORD x, DWORD y)
{
    t_wow_param1 = x;
    t_wow_param2 = y;
    return api<HRESULT (WINAPI *)(void *)>("ole32", "OleInitialize")(nullptr);
}
static WINAPI WCHAR *tt_PropSysAllocString(const WCHAR *s)
{
    return api<WCHAR *(WINAPI *)(const WCHAR *)>("oleaut32", "SysAllocString")(s);
}
static WINAPI void tt_PropSysFreeString(WCHAR *s)
{
    if (s) api<void (WINAPI *)(WCHAR *)>("oleaut32", "SysFreeString")(s);
}

/* ================================================================== Monikers */

static WINAPI HRESULT tt_CreateClassMoniker(const GUID *clsid, IMoniker **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!clsid) return E_INVALIDARG;
    *out = new ClassMoniker(*clsid);
    return S_OK;
}
static WINAPI HRESULT tt_CreateObjrefMoniker(tt::IUnknown *u, IMoniker **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    *out = new ObjrefMoniker(u);
    return S_OK;
}
static WINAPI HRESULT tt_MonikerCommonPrefixWith(IMoniker *a, IMoniker *b, IMoniker **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!a || !b) return E_INVALIDARG;
    if (a->IsEqual(b) == S_OK) {
        a->AddRef();
        *out = a;
        return MK_S_US_;
    }
    return a->CommonPrefixWith(b, out);
}

/* ================================================================== DataCache / DefaultHandler / OLE Creation / Drawing / Icons */

static WINAPI HRESULT tt_CreateDataCache(tt::IUnknown *outer, const GUID *clsid, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!iid) return E_INVALIDARG;
    if (outer && !(*iid == IID_IUnknown_e)) return CLASS_E_NOAGGREGATION_;
    DataCache *dc = new DataCache(clsid ? *clsid : CLSID_NULL_e);
    HRESULT hr = dc->QueryInterface(*iid, out);
    dc->Release();
    return hr;
}

static WINAPI HRESULT tt_OleCreateDefaultHandler(const GUID *clsid, tt::IUnknown *outer, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!clsid || !iid) return E_INVALIDARG;
    if (outer && !(*iid == IID_IUnknown_e)) return CLASS_E_NOAGGREGATION_;
    DefaultHandler *h = new DefaultHandler(*clsid, nullptr);
    HRESULT hr = h->QueryInterface(*iid, out);
    h->Release();
    return hr;
}

static WINAPI HRESULT tt_OleCreateEmbeddingHelper(const GUID *clsid, tt::IUnknown *outer, DWORD flags, IClassFactory *cf, const GUID *iid, void **out)
{
    (void)flags;
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!clsid || !iid) return E_INVALIDARG;
    if (outer && !(*iid == IID_IUnknown_e)) return CLASS_E_NOAGGREGATION_;
    DefaultHandler *h = new DefaultHandler(*clsid, cf);
    HRESULT hr = h->QueryInterface(*iid, out);
    h->Release();
    return hr;
}

static WINAPI HRESULT tt_OleCreateFromData(IDataObject_ *src, const GUID *iid, DWORD render, FORMATETC_ *fmt,
                                           tt::IUnknown *site, IStorage *stg, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!src || !iid || !stg) return E_INVALIDARG;
    /* Try static handler backed by DataCache populated from src */
    DefaultHandler *h = new DefaultHandler(CLSID_NULL_e, nullptr);
    HRESULT hr = h->InitNew(stg);
    if (hr >= 0 && site) h->SetClientSite(site);
    if (hr >= 0) {
        if (render == 2 && fmt) { DWORD c = 0; h->Cache(fmt, 0, &c); }
        h->InitCache(src);
        hr = h->QueryInterface(*iid, out);
    }
    h->Release();
    return hr;
}
static WINAPI HRESULT tt_OleCreateFromDataEx(IDataObject_ *src, const GUID *iid, DWORD flags, DWORD render, ULONG nfmts,
                                             DWORD *advf, FORMATETC_ *fmts, tt::IUnknown *sink, DWORD *conns,
                                             tt::IUnknown *site, IStorage *stg, void **out)
{
    (void)flags; (void)advf; (void)sink; (void)conns;
    return tt_OleCreateFromData(src, iid, render, (nfmts && fmts) ? &fmts[0] : nullptr, site, stg, out);
}
static WINAPI HRESULT tt_OleCreateFromFileEx(const GUID *clsid, const WCHAR *file, const GUID *iid, DWORD flags, DWORD render,
                                             ULONG nfmts, DWORD *advf, FORMATETC_ *fmts, tt::IUnknown *sink, DWORD *conns,
                                             tt::IUnknown *site, IStorage *stg, void **out)
{
    (void)flags; (void)advf; (void)sink; (void)conns;
    return api<HRESULT (WINAPI *)(const GUID *, const WCHAR *, const GUID *, DWORD, FORMATETC_ *, tt::IUnknown *, IStorage *, void **)>("ole32", "OleCreateFromFile")(
        clsid, file, iid, render, (nfmts && fmts) ? &fmts[0] : nullptr, site, stg, out);
}
static WINAPI HRESULT tt_OleCreateLink(IMoniker *mk, const GUID *iid, DWORD render, FORMATETC_ *fmt, tt::IUnknown *site, IStorage *stg, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!mk || !iid || !stg) return E_INVALIDARG;
    DefaultHandler *h = new DefaultHandler(CLSID_NULL_e, nullptr);
    HRESULT hr = h->InitNew(stg);
    if (hr >= 0 && site) h->SetClientSite(site);
    if (hr >= 0) {
        h->SetMoniker(1 /* OLEWHICHMK_OBJFULL */, mk);
        if (render == 2 && fmt) { DWORD c = 0; h->Cache(fmt, 0, &c); }
        hr = h->QueryInterface(*iid, out);
    }
    h->Release();
    return hr;
}
static WINAPI HRESULT tt_OleCreateLinkFromData(IDataObject_ *src, const GUID *iid, DWORD render, FORMATETC_ *fmt, tt::IUnknown *site, IStorage *stg, void **out)
{
    return tt_OleCreateFromData(src, iid, render, fmt, site, stg, out);
}
static WINAPI HRESULT tt_OleCreateLinkToFile(const WCHAR *file, const GUID *iid, DWORD render, FORMATETC_ *fmt, tt::IUnknown *site, IStorage *stg, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!file || !iid || !stg) return E_INVALIDARG;
    IMoniker *mk = nullptr;
    HRESULT hr = api<HRESULT (WINAPI *)(const WCHAR *, IMoniker **)>("ole32", "CreateFileMoniker")(file, &mk);
    if (hr < 0) return hr;
    hr = tt_OleCreateLink(mk, iid, render, fmt, site, stg, out);
    mk->Release();
    return hr;
}
static WINAPI HRESULT tt_OleCreateStaticFromData(IDataObject_ *src, const GUID *iid, DWORD render, FORMATETC_ *fmt, tt::IUnknown *site, IStorage *stg, void **out)
{
    return tt_OleCreateFromData(src, iid, render, fmt, site, stg, out);
}

static WINAPI HRESULT tt_OleDoAutoConvert(IStorage *stg, GUID *clsid_new)
{
    if (!stg || !clsid_new) return E_INVALIDARG;
    GUID old_c = {};
    HRESULT hr = api<HRESULT (WINAPI *)(IStorage *, GUID *)>("ole32", "ReadClassStg")(stg, &old_c);
    if (hr < 0) return hr;
    *clsid_new = old_c;
    GUID new_c = {};
    hr = api<HRESULT (WINAPI *)(const GUID *, GUID *)>("ole32", "OleGetAutoConvert")(&old_c, &new_c);
    if (hr < 0 || new_c == old_c || new_c == CLSID_NULL_e) return S_OK;
    *clsid_new = new_c;
    hr = api<HRESULT (WINAPI *)(IStorage *, const GUID *)>("ole32", "WriteClassStg")(stg, &new_c);
    if (hr >= 0) api<HRESULT (WINAPI *)(IStorage *, BOOL)>("ole32", "SetConvertStg")(stg, TRUE);
    return hr;
}

static WINAPI HRESULT tt_OleDraw(tt::IUnknown *unk, DWORD aspect, HDC hdc, const RECT_ *bounds)
{
    if (!unk || !hdc) return E_INVALIDARG;
    IViewObject_ *vo = nullptr;
    HRESULT hr = unk->QueryInterface(IID_IViewObject_e, (void **)&vo);
    if (hr < 0 || !vo) return hr < 0 ? hr : E_NOINTERFACE;
    hr = vo->Draw(aspect, -1, nullptr, nullptr, nullptr, hdc, bounds, nullptr, nullptr, 0);
    vo->Release();
    return hr;
}

struct METAFILEPICT_ { LONG mm, xExt, yExt; HANDLE hMF; };
static WINAPI HANDLE tt_OleMetafilePictFromIconAndLabel(HANDLE hicon, const WCHAR *label, const WCHAR *src_file, UINT icon_idx)
{
    (void)src_file; (void)icon_idx;
    if (!hicon) return nullptr;
    HDC mf = api<HDC (WINAPI *)(const WCHAR *)>("gdi32", "CreateMetaFileW")(nullptr);
    if (!mf) return nullptr;
    api<BOOL (WINAPI *)(HDC, int, int, HANDLE)>("user32", "DrawIcon")(mf, 0, 0, hicon);
    if (label && *label) {
        api<BOOL (WINAPI *)(HDC, int, int, const WCHAR *, int)>("gdi32", "TextOutW")(mf, 0, 36, label, (int)tt_wcslen(label));
    }
    HANDLE hmf = api<HANDLE (WINAPI *)(HDC)>("gdi32", "CloseMetaFile")(mf);
    if (!hmf) return nullptr;
    HANDLE hg = api<HANDLE (WINAPI *)(UINT, SIZE_T)>("kernel32", "GlobalAlloc")(0x0042 /* GHND */, sizeof(METAFILEPICT_));
    if (!hg) { api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteMetaFile")(hmf); return nullptr; }
    METAFILEPICT_ *mp = (METAFILEPICT_ *)api<void *(WINAPI *)(HANDLE)>("kernel32", "GlobalLock")(hg);
    if (mp) {
        mp->mm = 8; /* MM_ANISOTROPIC */
        mp->xExt = 1000;
        mp->yExt = 1000;
        mp->hMF = hmf;
        api<BOOL (WINAPI *)(HANDLE)>("kernel32", "GlobalUnlock")(hg);
    }
    return hg;
}
static WINAPI HANDLE tt_OleGetIconOfClass(const GUID *clsid, const WCHAR *label, BOOL use_type_as_label)
{
    if (!clsid) return nullptr;
    WCHAR *type_label = nullptr;
    const WCHAR *use_label = label;
    if (use_type_as_label) {
        if (api<HRESULT (WINAPI *)(const GUID *, DWORD, WCHAR **)>("ole32", "OleRegGetUserType")(clsid, 1, &type_label) >= 0 && type_label)
            use_label = type_label;
    }
    HANDLE hicon = api<HANDLE (WINAPI *)(HMODULE, const WCHAR *)>("user32", "LoadIconW")(nullptr, (const WCHAR *)(uintptr_t)32512 /* IDI_APPLICATION */);
    HANDLE res = tt_OleMetafilePictFromIconAndLabel(hicon, use_label, nullptr, 0);
    if (type_label) co_free(type_label);
    return res;
}
static WINAPI HANDLE tt_OleGetIconOfFile(const WCHAR *path, BOOL use_file_as_label)
{
    if (!path) return nullptr;
    HANDLE hicon = api<HANDLE (WINAPI *)(HMODULE, const WCHAR *)>("user32", "LoadIconW")(nullptr, (const WCHAR *)(uintptr_t)32512);
    return tt_OleMetafilePictFromIconAndLabel(hicon, use_file_as_label ? path : nullptr, path, 0);
}

static WINAPI HRESULT tt_OleRegEnumFormatEtc(const GUID *clsid, DWORD dir, IEnumFORMATETC_ **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!clsid) return E_INVALIDARG;
    char key[128];
    snprintf(key, sizeof key, "CLSID\\{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}\\DataFormats\\GetSet",
             clsid->d1, clsid->d2, clsid->d3, clsid->d4[0], clsid->d4[1], clsid->d4[2], clsid->d4[3],
             clsid->d4[4], clsid->d4[5], clsid->d4[6], clsid->d4[7]);
    HANDLE hk = nullptr;
    if (api<LONG (WINAPI *)(HANDLE, const char *, DWORD, DWORD, HANDLE *)>("advapi32", "RegOpenKeyExA")(
            (HANDLE)(uintptr_t)0x80000000u, key, 0, 0x20019, &hk) != 0 || !hk)
        return (HRESULT)0x80040154; /* REGDB_E_CLASSNOTREG */
    std::vector<FORMATETC_> list;
    for (DWORD i = 0;; i++) {
        char sub[64] = {};
        DWORD sl = sizeof sub;
        if (api<LONG (WINAPI *)(HANDLE, DWORD, char *, DWORD *, DWORD *, char *, DWORD *, void *)>("advapi32", "RegEnumKeyExA")(
                hk, i, sub, &sl, nullptr, nullptr, nullptr, nullptr) != 0) break;
        char val[256] = {};
        DWORD vl = sizeof val, type = 0;
        if (api<LONG (WINAPI *)(HANDLE, const char *, const char *, DWORD, DWORD *, void *, DWORD *)>("advapi32", "RegGetValueA")(
                hk, sub, nullptr, 2 /* RRF_RT_REG_SZ */, &type, val, &vl) == 0) {
            /* Format: "<format>,<aspect>,<medium>,<direction>" */
            char fmt_s[128] = {};
            unsigned asp = 1, med = 1, d = 1;
            if (sscanf(val, "%127[^,],%u,%u,%u", fmt_s, &asp, &med, &d) >= 4 && (d & dir)) {
                FORMATETC_ fe{};
                if (fmt_s[0] >= '0' && fmt_s[0] <= '9') fe.cfFormat = (WORD)atoi(fmt_s);
                else fe.cfFormat = (WORD)api<UINT (WINAPI *)(const char *)>("user32", "RegisterClipboardFormatA")(fmt_s);
                fe.dwAspect = asp;
                fe.lindex = -1;
                fe.tymed = med;
                list.push_back(fe);
            }
        }
    }
    api<LONG (WINAPI *)(HANDLE)>("advapi32", "RegCloseKey")(hk);
    *out = new FormatEtcEnum(std::move(list));
    return S_OK;
}

/* ================================================================== OLESTREAM <-> IStorage */

static bool olestm_put_u32(OLESTREAM_ *s, DWORD v) { return s->lpstbl->Put(s, &v, 4) == 4; }
static bool olestm_get_u32(OLESTREAM_ *s, DWORD *v) { return s->lpstbl->Get(s, v, 4) == 4; }

static WINAPI HRESULT tt_OleConvertIStorageToOLESTREAM(IStorage *stg, OLESTREAM_ *os)
{
    if (!stg || !os || !os->lpstbl || !os->lpstbl->Put) return E_INVALIDARG;
    GUID clsid = {};
    api<HRESULT (WINAPI *)(IStorage *, GUID *)>("ole32", "ReadClassStg")(stg, &clsid);
    /* Write OLE 1.0 header: version (0x00000501), format (OT_EMBEDDED=2), class string, topic, item, native data */
    if (!olestm_put_u32(os, 0x00000501u) || !olestm_put_u32(os, 2u)) return (HRESULT)0x800401C0; /* CONVERT10_E_OLESTREAM_PUT */
    char cls_str[40];
    snprintf(cls_str, sizeof cls_str, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
             clsid.d1, clsid.d2, clsid.d3, clsid.d4[0], clsid.d4[1], clsid.d4[2], clsid.d4[3],
             clsid.d4[4], clsid.d4[5], clsid.d4[6], clsid.d4[7]);
    DWORD clen = (DWORD)strlen(cls_str) + 1;
    if (!olestm_put_u32(os, clen) || os->lpstbl->Put(os, cls_str, clen) != clen) return (HRESULT)0x800401C0;
    if (!olestm_put_u32(os, 0) || !olestm_put_u32(os, 0)) return (HRESULT)0x800401C0; /* empty topic & item */
    /* Try reading \1Ole10Native stream if present */
    IStream *nat = nullptr;
    WCHAR nat_name[] = { 1, 'O', 'l', 'e', '1', '0', 'N', 'a', 't', 'i', 'v', 'e', 0 };
    std::vector<uint8_t> payload;
    if (stg->OpenStream(nat_name, nullptr, 0x10 /* STGM_READ | STGM_SHARE_EXCLUSIVE */, 0, &nat) >= 0 && nat) {
        STATSTG st = {};
        nat->Stat(&st, STATFLAG_NONAME);
        if (st.cbSize > 0 && st.cbSize <= (64u << 20)) {
            payload.resize((size_t)st.cbSize);
            ULONG got = 0;
            nat->Read(payload.data(), (ULONG)payload.size(), &got);
            payload.resize(got);
        }
        nat->Release();
    }
    DWORD plen = (DWORD)payload.size();
    if (!olestm_put_u32(os, plen)) return (HRESULT)0x800401C0;
    if (plen && os->lpstbl->Put(os, payload.data(), plen) != plen) return (HRESULT)0x800401C0;
    return S_OK;
}
static WINAPI HRESULT tt_OleConvertIStorageToOLESTREAMEx(IStorage *stg, WORD cf, LONG w, LONG h, DWORD sz, STGMEDIUM_ *med, OLESTREAM_ *os)
{
    (void)cf; (void)w; (void)h; (void)sz; (void)med;
    return tt_OleConvertIStorageToOLESTREAM(stg, os);
}
static WINAPI HRESULT tt_OleConvertOLESTREAMToIStorage(OLESTREAM_ *os, IStorage *stg, const void *ptd)
{
    (void)ptd;
    if (!os || !os->lpstbl || !os->lpstbl->Get || !stg) return E_INVALIDARG;
    DWORD ver = 0, fmt = 0, clen = 0, tlen = 0, ilen = 0, plen = 0;
    if (!olestm_get_u32(os, &ver) || !olestm_get_u32(os, &fmt) || !olestm_get_u32(os, &clen) || clen > 1024)
        return (HRESULT)0x800401C1; /* CONVERT10_E_OLESTREAM_GET */
    std::vector<char> cls(clen + 1, 0);
    if (clen && os->lpstbl->Get(os, cls.data(), clen) != clen) return (HRESULT)0x800401C1;
    if (!olestm_get_u32(os, &tlen) || tlen > 4096) return (HRESULT)0x800401C1;
    if (tlen) { std::vector<char> skip(tlen); if (os->lpstbl->Get(os, skip.data(), tlen) != tlen) return (HRESULT)0x800401C1; }
    if (!olestm_get_u32(os, &ilen) || ilen > 4096) return (HRESULT)0x800401C1;
    if (ilen) { std::vector<char> skip(ilen); if (os->lpstbl->Get(os, skip.data(), ilen) != ilen) return (HRESULT)0x800401C1; }
    if (!olestm_get_u32(os, &plen) || plen > (64u << 20)) return (HRESULT)0x800401C1;
    std::vector<uint8_t> payload(plen);
    if (plen && os->lpstbl->Get(os, payload.data(), plen) != plen) return (HRESULT)0x800401C1;
    GUID c = {};
    if (clen > 0) {
        WCHAR wcls[128] = {};
        tt_utf8_to_utf16(cls.data(), -1, wcls, 128);
        if (api<HRESULT (WINAPI *)(const WCHAR *, GUID *)>("ole32", "CLSIDFromString")(wcls, &c) >= 0)
            api<HRESULT (WINAPI *)(IStorage *, const GUID *)>("ole32", "WriteClassStg")(stg, &c);
    }
    if (plen) {
        IStream *nat = nullptr;
        WCHAR nat_name[] = { 1, 'O', 'l', 'e', '1', '0', 'N', 'a', 't', 'i', 'v', 'e', 0 };
        if (stg->CreateStream(nat_name, 0x1012 /* CREATE | READWRITE | SHARE_EXCLUSIVE */, 0, 0, &nat) >= 0 && nat) {
            ULONG put = 0;
            nat->Write(payload.data(), plen, &put);
            nat->Release();
        }
    }
    return S_OK;
}

/* ================================================================== StgConvertPropertyToVariant / StgConvertVariantToProperty */

static WINAPI BOOLEAN tt_StgConvertPropertyToVariant(const SPV_ *prop, USHORT codepage, PV_ *pvar, PMemoryAllocator_ *pma)
{
    (void)codepage;
    if (!prop || !pvar) return FALSE;
    memset(pvar, 0, sizeof *pvar);
    pvar->vt = (USHORT)(prop->dwType & 0xFFFFu);
    const BYTE *d = prop->rgb;
    switch (pvar->vt) {
    case VT_EMPTY: case VT_NULL: return TRUE;
    case VT_I1: case VT_UI1: pvar->bVal = d[0]; return TRUE;
    case VT_I2: case VT_UI2: case VT_BOOL: memcpy(&pvar->iVal, d, 2); return TRUE;
    case VT_I4: case VT_UI4: case VT_R4: case VT_ERROR: case VT_INT: case VT_UINT: memcpy(&pvar->lVal, d, 4); return TRUE;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: case 64 /* VT_FILETIME */:
        memcpy(&pvar->hVal, d, 8); return TRUE;
    case VT_CLSID: {
        GUID *g = (GUID *)pma_alloc(pma, sizeof(GUID));
        if (!g) return FALSE;
        memcpy(g, d, sizeof(GUID));
        pvar->puuid = g;
        return TRUE;
    }
    case VT_LPSTR: {
        DWORD n = 0; memcpy(&n, d, 4);
        if (n > (16u << 20)) return FALSE;
        char *s = (char *)pma_alloc(pma, n ? n : 1);
        if (!s) return FALSE;
        if (n) memcpy(s, d + 4, n);
        s[n ? n - 1 : 0] = 0;
        pvar->pszVal = s;
        return TRUE;
    }
    case VT_LPWSTR: {
        DWORD n = 0; memcpy(&n, d, 4);
        if (n > (8u << 20)) return FALSE;
        WCHAR *s = (WCHAR *)pma_alloc(pma, (n ? n : 1) * sizeof(WCHAR));
        if (!s) return FALSE;
        if (n) memcpy(s, d + 4, n * sizeof(WCHAR));
        s[n ? n - 1 : 0] = 0;
        pvar->pwszVal = s;
        return TRUE;
    }
    case VT_BLOB: {
        DWORD n = 0; memcpy(&n, d, 4);
        if (n > (16u << 20)) return FALSE;
        BYTE *b = n ? (BYTE *)pma_alloc(pma, n) : nullptr;
        if (n && !b) return FALSE;
        if (n) memcpy(b, d + 4, n);
        pvar->blob.cb = n;
        pvar->blob.p = b;
        return TRUE;
    }
    case VT_BSTR: {
        DWORD n = 0; memcpy(&n, d, 4);
        if (n > (16u << 20)) return FALSE;
        if (codepage == 1200) {
            pvar->pwszVal = api<WCHAR *(WINAPI *)(const WCHAR *, UINT)>("oleaut32", "SysAllocStringLen")((const WCHAR *)(d + 4), n ? n - 1 : 0);
        } else {
            int wn = tt_utf8_to_utf16((const char *)(d + 4), n ? (int)n - 1 : 0, nullptr, 0);
            std::vector<WCHAR> tmp((size_t)(wn > 0 ? wn : 0) + 1);
            if (wn > 0) tt_utf8_to_utf16((const char *)(d + 4), (int)n - 1, tmp.data(), wn);
            pvar->pwszVal = api<WCHAR *(WINAPI *)(const WCHAR *, UINT)>("oleaut32", "SysAllocStringLen")(tmp.data(), (UINT)(wn > 0 ? wn : 0));
        }
        return TRUE;
    }
    default:
        pvar->vt = VT_EMPTY;
        return FALSE;
    }
}

static WINAPI SPV_ *tt_StgConvertVariantToProperty(const PV_ *pvar, USHORT codepage, SPV_ *pprop, ULONG *pcb,
                                                   DWORD pid, BOOLEAN reserved, ULONG *pcIndirect)
{
    (void)codepage; (void)pid; (void)reserved; (void)pcIndirect;
    if (!pvar || !pcb) return nullptr;
    ULONG need = 4; /* dwType */
    switch (pvar->vt) {
    case VT_EMPTY: case VT_NULL: break;
    case VT_I1: case VT_UI1: need += 4; break;
    case VT_I2: case VT_UI2: case VT_BOOL: need += 4; break;
    case VT_I4: case VT_UI4: case VT_R4: case VT_ERROR: case VT_INT: case VT_UINT: need += 4; break;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: case 64: need += 8; break;
    case VT_CLSID: need += 16; break;
    case VT_LPSTR: {
        ULONG n = pvar->pszVal ? (ULONG)strlen(pvar->pszVal) + 1 : 0;
        need += 4 + ((n + 3u) & ~3u);
        break;
    }
    case VT_LPWSTR: {
        ULONG n = pvar->pwszVal ? (ULONG)tt_wcslen(pvar->pwszVal) + 1 : 0;
        need += 4 + (((n * 2u) + 3u) & ~3u);
        break;
    }
    case VT_BLOB:
        need += 4 + ((pvar->blob.cb + 3u) & ~3u);
        break;
    default:
        return nullptr;
    }
    if (!pprop || *pcb < need) {
        *pcb = need;
        return nullptr;
    }
    *pcb = need;
    memset(pprop, 0, need);
    pprop->dwType = pvar->vt;
    BYTE *d = pprop->rgb;
    switch (pvar->vt) {
    case VT_EMPTY: case VT_NULL: break;
    case VT_I1: case VT_UI1: d[0] = pvar->bVal; break;
    case VT_I2: case VT_UI2: case VT_BOOL: memcpy(d, &pvar->iVal, 2); break;
    case VT_I4: case VT_UI4: case VT_R4: case VT_ERROR: case VT_INT: case VT_UINT: memcpy(d, &pvar->lVal, 4); break;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: case 64: memcpy(d, &pvar->hVal, 8); break;
    case VT_CLSID: if (pvar->puuid) memcpy(d, pvar->puuid, 16); break;
    case VT_LPSTR: {
        DWORD n = pvar->pszVal ? (DWORD)strlen(pvar->pszVal) + 1 : 0;
        memcpy(d, &n, 4);
        if (n) memcpy(d + 4, pvar->pszVal, n);
        break;
    }
    case VT_LPWSTR: {
        DWORD n = pvar->pwszVal ? (DWORD)tt_wcslen(pvar->pwszVal) + 1 : 0;
        memcpy(d, &n, 4);
        if (n) memcpy(d + 4, pvar->pwszVal, n * 2);
        break;
    }
    case VT_BLOB: {
        DWORD n = pvar->blob.cb;
        memcpy(d, &n, 4);
        if (n && pvar->blob.p) memcpy(d + 4, pvar->blob.p, n);
        break;
    }
    default: break;
    }
    return (SPV_ *)((BYTE *)pprop + need);
}

/* ================================================================== User Marshal Helpers */

/* ---- HMETAFILE ---- */
static WINAPI ULONG tt_HMETAFILE_UserSize(ULONG *flags, ULONG start, HANDLE *h)
{
    ULONG sz = um_align_sz(start, 3) + 8;
    if (um_ctx(flags) != MSHCTX_INPROC_ && h && *h) {
        UINT n = api<UINT (WINAPI *)(HANDLE, UINT, void *)>("gdi32", "GetMetaFileBitsEx")(*h, 0, nullptr);
        sz += 4 + n;
    }
    return sz;
}
static WINAPI unsigned char *tt_HMETAFILE_UserMarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    buf = um_align(buf, 3);
    bool inproc = um_ctx(flags) == MSHCTX_INPROC_;
    um_put<DWORD>(buf, inproc ? WDT_INPROC_CALL_ : WDT_REMOTE_CALL_);
    HANDLE hv = h ? *h : nullptr;
    um_put<DWORD>(buf, inproc ? (DWORD)(LONG)(LONG_PTR)hv : (hv ? 0x52656631u : 0u));
    if (inproc || !hv) return buf;
    UINT n = api<UINT (WINAPI *)(HANDLE, UINT, void *)>("gdi32", "GetMetaFileBitsEx")(hv, 0, nullptr);
    um_put<DWORD>(buf, n);
    if (n) api<UINT (WINAPI *)(HANDLE, UINT, void *)>("gdi32", "GetMetaFileBitsEx")(hv, n, buf);
    return buf + n;
}
static WINAPI unsigned char *tt_HMETAFILE_UserUnmarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    buf = um_align(buf, 3);
    DWORD tag = um_get<DWORD>(buf);
    DWORD val = um_get<DWORD>(buf);
    if (tag == WDT_INPROC_CALL_) {
        if (h) *h = (HANDLE)(LONG_PTR)(LONG)val;
        return buf;
    }
    if (tag != WDT_REMOTE_CALL_) { raise_rpc(ndr::RPC_S_INVALID_TAG); return buf; }
    if (!val) { if (h) *h = nullptr; return buf; }
    DWORD n = um_get<DWORD>(buf);
    HANDLE hm = api<HANDLE (WINAPI *)(UINT, const void *)>("gdi32", "SetMetaFileBitsEx")(n, buf);
    if (h) *h = hm;
    return buf + n;
}
static WINAPI void tt_HMETAFILE_UserFree(ULONG *flags, HANDLE *h)
{
    if (um_ctx(flags) != MSHCTX_INPROC_ && h && *h) {
        api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteMetaFile")(*h);
        *h = nullptr;
    }
}

/* ---- HMETAFILEPICT ---- */
static WINAPI ULONG tt_HMETAFILEPICT_UserSize(ULONG *flags, ULONG start, HANDLE *h)
{
    ULONG sz = um_align_sz(start, 3) + 8;
    if (um_ctx(flags) != MSHCTX_INPROC_ && h && *h) {
        METAFILEPICT_ *mp = (METAFILEPICT_ *)api<void *(WINAPI *)(HANDLE)>("kernel32", "GlobalLock")(*h);
        if (mp) {
            sz += 12; /* mm, xExt, yExt */
            HANDLE hm = mp->hMF;
            api<BOOL (WINAPI *)(HANDLE)>("kernel32", "GlobalUnlock")(*h);
            sz = tt_HMETAFILE_UserSize(flags, sz, &hm);
        }
    }
    return sz;
}
static WINAPI unsigned char *tt_HMETAFILEPICT_UserMarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    buf = um_align(buf, 3);
    bool inproc = um_ctx(flags) == MSHCTX_INPROC_;
    um_put<DWORD>(buf, inproc ? WDT_INPROC_CALL_ : WDT_REMOTE_CALL_);
    HANDLE hv = h ? *h : nullptr;
    um_put<DWORD>(buf, inproc ? (DWORD)(LONG)(LONG_PTR)hv : (hv ? 0x52656632u : 0u));
    if (inproc || !hv) return buf;
    METAFILEPICT_ *mp = (METAFILEPICT_ *)api<void *(WINAPI *)(HANDLE)>("kernel32", "GlobalLock")(hv);
    if (!mp) return buf;
    um_put<LONG>(buf, mp->mm);
    um_put<LONG>(buf, mp->xExt);
    um_put<LONG>(buf, mp->yExt);
    HANDLE hm = mp->hMF;
    api<BOOL (WINAPI *)(HANDLE)>("kernel32", "GlobalUnlock")(hv);
    return tt_HMETAFILE_UserMarshal(flags, buf, &hm);
}
static WINAPI unsigned char *tt_HMETAFILEPICT_UserUnmarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    buf = um_align(buf, 3);
    DWORD tag = um_get<DWORD>(buf);
    DWORD val = um_get<DWORD>(buf);
    if (tag == WDT_INPROC_CALL_) {
        if (h) *h = (HANDLE)(LONG_PTR)(LONG)val;
        return buf;
    }
    if (tag != WDT_REMOTE_CALL_) { raise_rpc(ndr::RPC_S_INVALID_TAG); return buf; }
    if (!val) { if (h) *h = nullptr; return buf; }
    LONG mm = um_get<LONG>(buf), xe = um_get<LONG>(buf), ye = um_get<LONG>(buf);
    HANDLE hm = nullptr;
    buf = tt_HMETAFILE_UserUnmarshal(flags, buf, &hm);
    HANDLE hg = api<HANDLE (WINAPI *)(UINT, SIZE_T)>("kernel32", "GlobalAlloc")(0x0042, sizeof(METAFILEPICT_));
    if (hg) {
        METAFILEPICT_ *mp = (METAFILEPICT_ *)api<void *(WINAPI *)(HANDLE)>("kernel32", "GlobalLock")(hg);
        if (mp) { mp->mm = mm; mp->xExt = xe; mp->yExt = ye; mp->hMF = hm; api<BOOL (WINAPI *)(HANDLE)>("kernel32", "GlobalUnlock")(hg); }
    }
    if (h) *h = hg;
    return buf;
}
static WINAPI void tt_HMETAFILEPICT_UserFree(ULONG *flags, HANDLE *h)
{
    if (um_ctx(flags) != MSHCTX_INPROC_ && h && *h) {
        METAFILEPICT_ *mp = (METAFILEPICT_ *)api<void *(WINAPI *)(HANDLE)>("kernel32", "GlobalLock")(*h);
        if (mp) {
            HANDLE hm = mp->hMF;
            api<BOOL (WINAPI *)(HANDLE)>("kernel32", "GlobalUnlock")(*h);
            tt_HMETAFILE_UserFree(flags, &hm);
        }
        api<HANDLE (WINAPI *)(HANDLE)>("kernel32", "GlobalFree")(*h);
        *h = nullptr;
    }
}

/* ---- HENHMETAFILE ---- */
static WINAPI ULONG tt_HENHMETAFILE_UserSize(ULONG *flags, ULONG start, HANDLE *h)
{
    ULONG sz = um_align_sz(start, 3) + 8;
    if (um_ctx(flags) != MSHCTX_INPROC_ && h && *h) {
        UINT n = api<UINT (WINAPI *)(HANDLE, UINT, void *)>("gdi32", "GetEnhMetaFileBits")(*h, 0, nullptr);
        sz += 4 + n;
    }
    return sz;
}
static WINAPI unsigned char *tt_HENHMETAFILE_UserMarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    buf = um_align(buf, 3);
    bool inproc = um_ctx(flags) == MSHCTX_INPROC_;
    um_put<DWORD>(buf, inproc ? WDT_INPROC_CALL_ : WDT_REMOTE_CALL_);
    HANDLE hv = h ? *h : nullptr;
    um_put<DWORD>(buf, inproc ? (DWORD)(LONG)(LONG_PTR)hv : (hv ? 0x52656633u : 0u));
    if (inproc || !hv) return buf;
    UINT n = api<UINT (WINAPI *)(HANDLE, UINT, void *)>("gdi32", "GetEnhMetaFileBits")(hv, 0, nullptr);
    um_put<DWORD>(buf, n);
    if (n) api<UINT (WINAPI *)(HANDLE, UINT, void *)>("gdi32", "GetEnhMetaFileBits")(hv, n, buf);
    return buf + n;
}
static WINAPI unsigned char *tt_HENHMETAFILE_UserUnmarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    buf = um_align(buf, 3);
    DWORD tag = um_get<DWORD>(buf);
    DWORD val = um_get<DWORD>(buf);
    if (tag == WDT_INPROC_CALL_) {
        if (h) *h = (HANDLE)(LONG_PTR)(LONG)val;
        return buf;
    }
    if (tag != WDT_REMOTE_CALL_) { raise_rpc(ndr::RPC_S_INVALID_TAG); return buf; }
    if (!val) { if (h) *h = nullptr; return buf; }
    DWORD n = um_get<DWORD>(buf);
    HANDLE hm = api<HANDLE (WINAPI *)(UINT, const void *)>("gdi32", "SetEnhMetaFileBits")(n, buf);
    if (h) *h = hm;
    return buf + n;
}
static WINAPI void tt_HENHMETAFILE_UserFree(ULONG *flags, HANDLE *h)
{
    if (um_ctx(flags) != MSHCTX_INPROC_ && h && *h) {
        api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteEnhMetaFile")(*h);
        *h = nullptr;
    }
}

/* ---- SNB (null-terminated array of LPOLESTR) ---- */
static WINAPI ULONG tt_SNB_UserSize(ULONG *flags, ULONG start, WCHAR ***psnb)
{
    (void)flags;
    ULONG sz = um_align_sz(start, 3) + 4; /* ref id */
    if (!psnb || !*psnb) return sz;
    ULONG total_chars = 0, cnt = 0;
    for (WCHAR **p = *psnb; *p; p++) {
        total_chars += (ULONG)tt_wcslen(*p) + 1;
        cnt++;
    }
    /* RemSNB: ulCntStr(4) + ulCntChar(4) + conformant count(4) + WCHAR[total_chars] */
    sz += 12 + total_chars * 2;
    (void)cnt;
    return sz;
}
static WINAPI unsigned char *tt_SNB_UserMarshal(ULONG *flags, unsigned char *buf, WCHAR ***psnb)
{
    (void)flags;
    buf = um_align(buf, 3);
    if (!psnb || !*psnb) {
        um_put<DWORD>(buf, 0);
        return buf;
    }
    ULONG total_chars = 0, cnt = 0;
    for (WCHAR **p = *psnb; *p; p++) {
        total_chars += (ULONG)tt_wcslen(*p) + 1;
        cnt++;
    }
    um_put<DWORD>(buf, 0x534E4231u);
    um_put<DWORD>(buf, total_chars);
    um_put<DWORD>(buf, cnt);
    um_put<DWORD>(buf, total_chars);
    for (WCHAR **p = *psnb; *p; p++) {
        size_t n = tt_wcslen(*p) + 1;
        memcpy(buf, *p, n * 2);
        buf += n * 2;
    }
    return buf;
}
static WINAPI unsigned char *tt_SNB_UserUnmarshal(ULONG *flags, unsigned char *buf, WCHAR ***psnb)
{
    (void)flags;
    buf = um_align(buf, 3);
    DWORD ref = um_get<DWORD>(buf);
    if (!ref) {
        if (psnb) *psnb = nullptr;
        return buf;
    }
    DWORD cnt_char = um_get<DWORD>(buf);
    DWORD cnt_str = um_get<DWORD>(buf);
    DWORD wire_char = um_get<DWORD>(buf);
    if (wire_char != cnt_char || cnt_str > 65535 || cnt_char > (4u << 20)) {
        raise_rpc(ndr::RPC_X_BAD_STUB_DATA);
        return buf;
    }
    size_t ptrs_bytes = ((size_t)cnt_str + 1) * sizeof(WCHAR *);
    size_t str_bytes = (size_t)cnt_char * sizeof(WCHAR);
    WCHAR **arr = (WCHAR **)co_alloc(ptrs_bytes + str_bytes);
    if (!arr) { raise_rpc(ndr::RPC_S_OUT_OF_MEMORY); return buf; }
    WCHAR *dst = (WCHAR *)((char *)arr + ptrs_bytes);
    memcpy(dst, buf, str_bytes);
    buf += str_bytes;
    WCHAR *cur = dst, *end = dst + cnt_char;
    DWORD i = 0;
    while (i < cnt_str && cur < end) {
        arr[i++] = cur;
        while (cur < end && *cur) cur++;
        if (cur < end) cur++;
    }
    arr[i] = nullptr;
    if (psnb) *psnb = arr;
    else co_free(arr);
    return buf;
}
static WINAPI void tt_SNB_UserFree(ULONG *flags, WCHAR ***psnb)
{
    (void)flags;
    if (psnb && *psnb) { co_free(*psnb); *psnb = nullptr; }
}

/* ---- STGMEDIUM ---- */
static WINAPI ULONG tt_STGMEDIUM_UserSize(ULONG *flags, ULONG start, STGMEDIUM_ *m)
{
    ULONG sz = um_align_sz(start, 3) + 12; /* tymed, handle/ptr ref, pUnkForRelease ref */
    if (!m) return sz;
    switch (m->tymed) {
    case 0: break;
    case 1: /* HGLOBAL */
        sz = api<ULONG (WINAPI *)(ULONG *, ULONG, HANDLE *)>("ole32", "HGLOBAL_UserSize")(flags, sz, &m->u.hGlobal);
        break;
    case 2: /* FILE */
        if (m->u.lpszFileName) sz = um_align_sz(sz, 3) + 12 + ((ULONG)tt_wcslen(m->u.lpszFileName) + 1) * 2;
        break;
    case 4: /* ISTREAM */
        if (m->u.pstm) sz = api<ULONG (WINAPI *)(ULONG *, ULONG, tt::IUnknown **)>("ole32", "WdtpInterfacePointer_UserSize")(flags, sz, (tt::IUnknown **)&m->u.pstm);
        break;
    case 8: /* ISTORAGE */
        if (m->u.pstg) sz = api<ULONG (WINAPI *)(ULONG *, ULONG, tt::IUnknown **)>("ole32", "WdtpInterfacePointer_UserSize")(flags, sz, (tt::IUnknown **)&m->u.pstg);
        break;
    case 16: /* GDI (HBITMAP) */
        sz = api<ULONG (WINAPI *)(ULONG *, ULONG, HANDLE *)>("ole32", "HBITMAP_UserSize")(flags, sz, &m->u.hBitmap);
        break;
    case 32: /* MFPICT */
        sz = tt_HMETAFILEPICT_UserSize(flags, sz, &m->u.hMetaFilePict);
        break;
    case 64: /* ENHMF */
        sz = tt_HENHMETAFILE_UserSize(flags, sz, &m->u.hEnhMetaFile);
        break;
    default: break;
    }
    if (m->pUnkForRelease)
        sz = api<ULONG (WINAPI *)(ULONG *, ULONG, tt::IUnknown **)>("ole32", "WdtpInterfacePointer_UserSize")(flags, sz, &m->pUnkForRelease);
    return sz;
}
static WINAPI unsigned char *tt_STGMEDIUM_UserMarshal(ULONG *flags, unsigned char *buf, STGMEDIUM_ *m)
{
    buf = um_align(buf, 3);
    if (!m) { um_put<DWORD>(buf, 0); um_put<DWORD>(buf, 0); um_put<DWORD>(buf, 0); return buf; }
    um_put<DWORD>(buf, m->tymed);
    um_put<DWORD>(buf, m->u.hGlobal ? 1u : 0u);
    um_put<DWORD>(buf, m->pUnkForRelease ? 1u : 0u);
    switch (m->tymed) {
    case 0: break;
    case 1:
        buf = api<unsigned char *(WINAPI *)(ULONG *, unsigned char *, HANDLE *)>("ole32", "HGLOBAL_UserMarshal")(flags, buf, &m->u.hGlobal);
        break;
    case 2:
        if (m->u.lpszFileName) {
            buf = um_align(buf, 3);
            DWORD n = (DWORD)tt_wcslen(m->u.lpszFileName) + 1;
            um_put<DWORD>(buf, n);
            um_put<DWORD>(buf, 0);
            um_put<DWORD>(buf, n);
            memcpy(buf, m->u.lpszFileName, n * 2);
            buf += n * 2;
        }
        break;
    case 4:
        if (m->u.pstm) buf = api<unsigned char *(WINAPI *)(ULONG *, unsigned char *, tt::IUnknown **)>("ole32", "WdtpInterfacePointer_UserMarshal")(flags, buf, (tt::IUnknown **)&m->u.pstm);
        break;
    case 8:
        if (m->u.pstg) buf = api<unsigned char *(WINAPI *)(ULONG *, unsigned char *, tt::IUnknown **)>("ole32", "WdtpInterfacePointer_UserMarshal")(flags, buf, (tt::IUnknown **)&m->u.pstg);
        break;
    case 16:
        buf = api<unsigned char *(WINAPI *)(ULONG *, unsigned char *, HANDLE *)>("ole32", "HBITMAP_UserMarshal")(flags, buf, &m->u.hBitmap);
        break;
    case 32:
        buf = tt_HMETAFILEPICT_UserMarshal(flags, buf, &m->u.hMetaFilePict);
        break;
    case 64:
        buf = tt_HENHMETAFILE_UserMarshal(flags, buf, &m->u.hEnhMetaFile);
        break;
    default: break;
    }
    if (m->pUnkForRelease)
        buf = api<unsigned char *(WINAPI *)(ULONG *, unsigned char *, tt::IUnknown **)>("ole32", "WdtpInterfacePointer_UserMarshal")(flags, buf, &m->pUnkForRelease);
    return buf;
}
static WINAPI unsigned char *tt_STGMEDIUM_UserUnmarshal(ULONG *flags, unsigned char *buf, STGMEDIUM_ *m)
{
    buf = um_align(buf, 3);
    DWORD tymed = um_get<DWORD>(buf);
    DWORD has_u = um_get<DWORD>(buf);
    DWORD has_unk = um_get<DWORD>(buf);
    STGMEDIUM_ tmp{};
    tmp.tymed = tymed;
    switch (tymed) {
    case 0: break;
    case 1:
        buf = api<unsigned char *(WINAPI *)(ULONG *, unsigned char *, HANDLE *)>("ole32", "HGLOBAL_UserUnmarshal")(flags, buf, &tmp.u.hGlobal);
        break;
    case 2:
        if (has_u) {
            buf = um_align(buf, 3);
            DWORD mx = um_get<DWORD>(buf), off = um_get<DWORD>(buf), act = um_get<DWORD>(buf);
            (void)mx; (void)off;
            if (act > (1u << 20)) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return buf; }
            WCHAR *s = (WCHAR *)co_alloc((act ? act : 1) * 2);
            if (!s) { raise_rpc(ndr::RPC_S_OUT_OF_MEMORY); return buf; }
            if (act) memcpy(s, buf, act * 2);
            s[act ? act - 1 : 0] = 0;
            buf += act * 2;
            tmp.u.lpszFileName = s;
        }
        break;
    case 4:
        if (has_u) buf = api<unsigned char *(WINAPI *)(ULONG *, unsigned char *, tt::IUnknown **)>("ole32", "WdtpInterfacePointer_UserUnmarshal")(flags, buf, (tt::IUnknown **)&tmp.u.pstm);
        break;
    case 8:
        if (has_u) buf = api<unsigned char *(WINAPI *)(ULONG *, unsigned char *, tt::IUnknown **)>("ole32", "WdtpInterfacePointer_UserUnmarshal")(flags, buf, (tt::IUnknown **)&tmp.u.pstg);
        break;
    case 16:
        buf = api<unsigned char *(WINAPI *)(ULONG *, unsigned char *, HANDLE *)>("ole32", "HBITMAP_UserUnmarshal")(flags, buf, &tmp.u.hBitmap);
        break;
    case 32:
        buf = tt_HMETAFILEPICT_UserUnmarshal(flags, buf, &tmp.u.hMetaFilePict);
        break;
    case 64:
        buf = tt_HENHMETAFILE_UserUnmarshal(flags, buf, &tmp.u.hEnhMetaFile);
        break;
    default: break;
    }
    if (has_unk)
        buf = api<unsigned char *(WINAPI *)(ULONG *, unsigned char *, tt::IUnknown **)>("ole32", "WdtpInterfacePointer_UserUnmarshal")(flags, buf, &tmp.pUnkForRelease);
    if (m) *m = tmp;
    return buf;
}
static WINAPI void tt_STGMEDIUM_UserFree(ULONG *flags, STGMEDIUM_ *m)
{
    (void)flags;
    if (m && m->tymed) {
        api<void (WINAPI *)(STGMEDIUM_ *)>("ole32", "ReleaseStgMedium")(m);
    }
}

TT_EXPORTS("ole32", ole32_ext,
    /* Shared with combase (loader.cpp exposes all ole32 exports via combase without duplication) */
    TT_X(CoCopyProxy), TT_X(CoCreateInstanceFromApp), TT_X(CoDisableCallCancellation), TT_X(CoEnableCallCancellation),
    TT_X(CoFileTimeNow), TT_X(CoGetCallerTID), TT_X(CoGetCurrentLogicalThreadId), TT_X(CoGetCurrentProcess),
    TT_X(CoGetDefaultContext), TT_X(CoGetInstanceFromFile), TT_X(CoGetInstanceFromIStorage),
    TT_X(CoIsHandlerConnected), TT_X(CoIsOle1Class), TT_X(CoMarshalHresult), TT_X(CoUnmarshalHresult),
    TT_X(CoQueryClientBlanket), TT_X(CoQueryProxyBlanket), TT_X(CoRegisterActivationFilter),
    TT_X(CoRegisterChannelHook), TT_X(CoRegisterMallocSpy), TT_X(CoRevokeMallocSpy),
    TT_X(CoRegisterSurrogate), TT_X(CoRegisterSurrogateEx), TT_X(CoSwitchCallContext),
    TT_X(CoGetActivationState), TT_X(CoGetCallState), TT_X(CoInitializeWOW), TT_X(DllDebugObjectRPCHook),
    /* ole32-specific */
    TT_X(CoLoadLibrary), TT_X(CoFreeLibrary), TT_X(CoBuildVersion), TT_X(OleBuildVersion),
    TT_X(CoGetState), TT_X(CoSetState), TT_X(DestroyRunningObjectTable), TT_X(IsValidInterface),
    TT_X(Ole32DllGetClassObject), TT_X(OleInitializeWOW), TT_X(PropSysAllocString), TT_X(PropSysFreeString),
    TT_X(CreateClassMoniker), TT_X(CreateObjrefMoniker), TT_X(MonikerCommonPrefixWith),
    TT_X(CreateDataCache), TT_X(OleCreateDefaultHandler), TT_X(OleCreateEmbeddingHelper),
    TT_X(OleCreateFromData), TT_X(OleCreateFromDataEx), TT_X(OleCreateFromFileEx),
    TT_X(OleCreateLink), TT_X(OleCreateLinkFromData), TT_X(OleCreateLinkToFile), TT_X(OleCreateStaticFromData),
    TT_X(OleDoAutoConvert), TT_X(OleDraw), TT_X(OleGetIconOfClass), TT_X(OleGetIconOfFile),
    TT_X(OleMetafilePictFromIconAndLabel), TT_X(OleRegEnumFormatEtc),
    TT_X(OleConvertIStorageToOLESTREAM), TT_X(OleConvertIStorageToOLESTREAMEx), TT_X(OleConvertOLESTREAMToIStorage),
    TT_X(StgConvertPropertyToVariant), TT_X(StgConvertVariantToProperty),
    TT_X(STGMEDIUM_UserSize), TT_X(STGMEDIUM_UserMarshal), TT_X(STGMEDIUM_UserUnmarshal), TT_X(STGMEDIUM_UserFree),
    TT_X(HMETAFILE_UserSize), TT_X(HMETAFILE_UserMarshal), TT_X(HMETAFILE_UserUnmarshal), TT_X(HMETAFILE_UserFree),
    TT_X(HMETAFILEPICT_UserSize), TT_X(HMETAFILEPICT_UserMarshal), TT_X(HMETAFILEPICT_UserUnmarshal), TT_X(HMETAFILEPICT_UserFree),
    TT_X(HENHMETAFILE_UserSize), TT_X(HENHMETAFILE_UserMarshal), TT_X(HENHMETAFILE_UserUnmarshal), TT_X(HENHMETAFILE_UserFree),
    TT_X(SNB_UserSize), TT_X(SNB_UserMarshal), TT_X(SNB_UserUnmarshal), TT_X(SNB_UserFree))
