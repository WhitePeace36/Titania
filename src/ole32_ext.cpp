/*
 * ole32 extensions (also automatically surfaced through combase.dll via loader.cpp):
 *  - Shared COM runtime APIs (CoCopyProxy, CoCreateInstanceFromApp, CoEnable/DisableCallCancellation,
 *    CoFileTimeNow, CoGetCallerTID, CoGetCurrentLogicalThreadId, CoGetCurrentProcess, CoGetDefaultContext,
 *    CoGetInstanceFromFile, CoGetInstanceFromIStorage, CoIsHandlerConnected, CoIsOle1Class,
 *    CoMarshalHresult, CoUnmarshalHresult, CoQueryClientBlanket, CoQueryProxyBlanket,
 *    CoRegisterActivationFilter, CoRegisterChannelHook, CoRegisterMallocSpy, CoRevokeMallocSpy,
 *    CoRegisterSurrogate, CoRegisterSurrogateEx, CoSwitchCallContext, CoGetActivationState,
 *    CoGetCallState, CoInitializeWOW, DllDebugObjectRPCHook)
 *  - ole32-specific APIs (CoLoadLibrary, CoFreeLibrary, CoBuildVersion, OleBuildVersion,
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
#include "util/base64.h"
#include "util/builtin_api.h"
#include "util/call_refs.h"
#include "util/code_ptr.h"
#include "util/com_alloc.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/peek_len.h"
#include "util/k32_alloc.h"
#include "util/com_box.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/guid_hash.h"
#include "util/istream_read.h"
#include "util/oleaut_decl.h"
#include "util/try_alloc.h"
#include "util/wire_buf.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/retire_drain.h"
#include "util/com_cold.h"
#include "util/sysv_lock.h"
#include <limits.h>
#include <new>
#include <pthread.h>
#include <string.h>
extern "C" void tt_com_safe_disconnect(void *);
#include <string>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <sys/syscall.h>

extern "C" DWORD tt_moniker_anti_count(void *m);
extern "C" HRESULT tt_moniker_anti_create(DWORD n, void **out);
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
extern void tt_rot_clean_apartment(DWORD apt_id); /* com_runtime.cpp */
#include <unistd.h>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

WINAPI long tt_com_apartment(void); /* misc.cpp */
WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out); /* misc.cpp */
tt::IUnknown *tt_com_switch_call_context(tt::IUnknown *new_obj); /* misc.cpp */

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
struct IParseDisplayName_e : tt::IUnknown {
    virtual HRESULT WINAPI ParseDisplayName(IBindCtx *pbc, WCHAR *pszDisplayName, ULONG *pchEaten, IMoniker **ppmkOut) = 0;
};
struct IAdviseSink_ : tt::IUnknown {
    virtual void WINAPI OnDataChange(FORMATETC_ *fmt, STGMEDIUM_ *med) = 0;
    virtual void WINAPI OnViewChange(DWORD aspect, LONG lindex) = 0;
    virtual void WINAPI OnRename(IMoniker *mk) = 0;
    virtual void WINAPI OnSave() = 0;
    virtual void WINAPI OnClose() = 0;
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
#if TT_64
    void *(WINAPI *Allocate)(void *This, ULONG cbSize);
    void (WINAPI *Free)(void *This, void *p);
#else   /* a C++ class without a calling convention of its own */
    void *(__attribute__((thiscall)) *Allocate)(void *This, ULONG cbSize);
    void (__attribute__((thiscall)) *Free)(void *This, void *p);
#endif
};
struct IOleAdviseHolder_ : tt::IUnknown {
    virtual HRESULT WINAPI Advise(tt::IUnknown *, DWORD *) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD) = 0;
    virtual HRESULT WINAPI EnumAdvise(void **) = 0;
};
struct IDataAdviseHolder_e : tt::IUnknown {
    virtual HRESULT WINAPI Advise(IDataObject_ *data, FORMATETC_ *fmt, DWORD advf, tt::IUnknown *sink, DWORD *conn) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD conn) = 0;
    virtual HRESULT WINAPI EnumAdvise(void **out) = 0;
    virtual HRESULT WINAPI SendOnDataChange(IDataObject_ *data, DWORD reserved, DWORD advf) = 0;
};
struct IServerSecurity_ : tt::IUnknown {
    virtual HRESULT WINAPI QueryBlanket(DWORD *authn, DWORD *authz, WCHAR **princ, DWORD *level, DWORD *imp, void **privs, DWORD *caps) = 0;
    virtual HRESULT WINAPI ImpersonateClient() = 0;
    virtual HRESULT WINAPI RevertToSelf() = 0;
    virtual BOOL WINAPI IsImpersonating() = 0;
};
struct IMarshal_e : tt::IUnknown {
    virtual HRESULT WINAPI GetUnmarshalClass(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *clsid) = 0;
    virtual HRESULT WINAPI GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size) = 0;
    virtual HRESULT WINAPI MarshalInterface(void *pstm, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags) = 0;
    virtual HRESULT WINAPI UnmarshalInterface(void *pstm, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI ReleaseMarshalData(void *pstm) = 0;
    virtual HRESULT WINAPI DisconnectObject(DWORD reserved) = 0;
};

TT_DEFINE_CACHED_API(api)

static void *guest_copy_alloc(const void *src, size_t n)
{
    void *p = tt_heap_alloc(n ? n : 1, false);
    if (p && src && n) memcpy(p, src, n);
    return p;
}
static WCHAR *guest_wstr_alloc(const WCHAR *s, size_t chars)
{
    WCHAR *p = (WCHAR *)tt_heap_alloc((chars + 1) * sizeof(WCHAR), false);
    if (p) { if (chars) memcpy(p, s, chars * sizeof(WCHAR)); p[chars] = 0; }
    return p;
}

TT_GUID(IID_IUnknown_e, 0x00000000, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersist_e, 0x0000010c, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistStream_e, 0x00000109, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistStorage_e, 0x0000010a, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistFile_e, 0x0000010b, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMoniker_e, 0x0000000f, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IDataObject_e, 0x0000010e, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IAdviseSink_e, 0x0000010f, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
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
TT_GUID(IID_IServerSecurity_e, 0x0000013e, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IClassFactory_e, 0x00000001, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IROTData_, 0xf29f6bc0, 0x5021, 0x11ce, 0xaa, 0x15, 0x00, 0x00, 0x69, 0x01, 0x29, 0x3f);
TT_GUID(IID_IMarshal_e, 0x00000003, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_PointerMoniker_e, 0x00000306, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_ClassMoniker_, 0x0000031a, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_ObjrefMoniker_, 0x00000327, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
/* Private internal IID for safe ObjrefMoniker identity check (never exposed publicly) */
/* ObjrefMoniker live-instance registry (no private IID downcast) */
TT_GUID(IID_IStream_e, 0x0000000c, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IStorage_e, 0x0000000b, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_NULL_e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

constexpr HRESULT CO_E_NOTINITIALIZED_ = (HRESULT)0x800401F0;
constexpr HRESULT CO_E_OBJNOTREG_ = (HRESULT)0x800401FB;
constexpr HRESULT CO_E_OBJISREG_ = (HRESULT)0x800401FC;
constexpr HRESULT CO_E_OBJNOTCONNECTED_ = (HRESULT)0x800401FD;
constexpr HRESULT CO_E_NOT_SUPPORTED_ = (HRESULT)0x80004021;
constexpr HRESULT RPC_E_CALL_COMPLETE_ = (HRESULT)0x80010117;
constexpr HRESULT MK_E_NOPREFIX_ = (HRESULT)0x800401EE;
constexpr HRESULT MK_E_NOINVERSE_ = (HRESULT)0x800401EC;
constexpr HRESULT MK_E_NOTBINDABLE_ = (HRESULT)0x800401E8;
constexpr HRESULT MK_E_UNAVAILABLE_ = (HRESULT)0x800401E3;
constexpr HRESULT MK_S_ME_ = (HRESULT)0x000401E4;
constexpr HRESULT MK_S_HIM_ = (HRESULT)0x000401E5;
constexpr HRESULT MK_S_US_ = (HRESULT)0x000401E6;
constexpr HRESULT MK_S_REDUCED_TO_SELF_ = (HRESULT)0x000401E2;
constexpr HRESULT OLE_E_NOTRUNNING_ = (HRESULT)0x80040005;
constexpr HRESULT OLE_E_BLANK_ = (HRESULT)0x80040007;
constexpr HRESULT OLE_E_NOCONNECTION_ = (HRESULT)0x80040004;
constexpr HRESULT DV_E_FORMATETC_ = (HRESULT)0x80040064;
constexpr HRESULT DV_E_TYMED_ = (HRESULT)0x80040069;
constexpr HRESULT DV_E_CLIPFORMAT_ = (HRESULT)0x8004006A;
constexpr HRESULT CACHE_S_FORMATETC_NOTSUPPORTED_ = (HRESULT)0x00040170;
constexpr HRESULT CACHE_S_SAMECACHE_ = (HRESULT)0x00040171;
constexpr HRESULT CACHE_E_NOCACHE_UPDATED_ = (HRESULT)0x80040170;
constexpr HRESULT E_ABORT_ = (HRESULT)0x80004004;
TT_GUID(CLSID_Picture_Metafile_, 0x00000315, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_Picture_Dib_, 0x00000316, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_Picture_EnhMetafile_, 0x00000319, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
constexpr HRESULT CLASS_E_NOAGGREGATION_ = (HRESULT)0x80040110;
constexpr HRESULT E_UNEXPECTED_ = (HRESULT)0x8000FFFF;
constexpr HRESULT RPC_E_INVALID_HEADER_ = (HRESULT)0x80010111;

constexpr DWORD MSHCTX_INPROC_ = 3;
constexpr DWORD WDT_INPROC_CALL_ = 0x48746457u;
constexpr DWORD WDT_REMOTE_CALL_ = 0x52746457u;
constexpr DWORD WDT_INPROC64_CALL_ = 0x50746457u;

inline void *co_alloc(size_t n) { return tt_CoTaskMemAlloc(n ? n : 1); }
inline void co_free(void *p) { if (p) tt_CoTaskMemFree(p); }
inline WCHAR *co_dup_utf8(const char *s)
{
    int n = tt_utf8_to_utf16(s ? s : "", -1, nullptr, 0);
    WCHAR *p = (WCHAR *)co_alloc((size_t)(n > 0 ? n : 1) * sizeof(WCHAR));
    if (p) { if (n > 0) tt_utf8_to_utf16(s ? s : "", -1, p, n); else p[0] = 0; }
    return p;
}
inline WCHAR *co_dup_w(const WCHAR *s)
{
    if (!s) return nullptr;
    size_t n = tt_wcslen(s) + 1;
    WCHAR *p = (WCHAR *)co_alloc(n * sizeof(WCHAR));
    if (p) memcpy(p, s, n * sizeof(WCHAR));
    return p;
}

inline std::string b64_encode(const uint8_t *d, size_t n)
{
    return tt_base64_encode(d, n);
}

/* Ref-counted wrappers so DataCache/DefaultHandler never call guest AddRef/Release while holding mutexes */
using UnkBox = tt::ComBoxNode<tt::IUnknown>;
/* Non-composite (atomic) monikers return S_OK with *out = NULL per MSDN IMoniker::Enum. */
static HRESULT enum_atomic_moniker(IEnumMoniker **out, HRESULT null_hr)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return null_hr;
    *out = nullptr;
    return S_OK;
}
struct METAFILEPICT_ { LONG mm, xExt, yExt; HANDLE hMF; };
inline void release_med_full(STGMEDIUM_ &m)
{
    if (!m.tymed) return;
    api<void (WINAPI *)(STGMEDIUM_ *)>("ole32", "ReleaseStgMedium")(&m);
    memset(&m, 0, sizeof m);
}
struct MedBox {
    LONG refs = 1;
    STGMEDIUM_ med{};
    void add_ref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) TT_COM_COLD({
            STGMEDIUM_ old = med;
            delete this;
            release_med_full(old);
        });
    }
};

template <typename T>
static inline bool probe_poke_val(T *dst, T val)
{
    return tt_probe_poke_copy(dst, &val, sizeof(val));
}

/* ================================================================== ClassMoniker */

static HRESULT moniker_parse_display_name(IMoniker *self, IBindCtx *bc, IMoniker *left, WCHAR *name, ULONG *eaten, IMoniker **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    *out = nullptr;
    if (!eaten || !tt_mem_writable(eaten, sizeof *eaten)) return E_POINTER;
    *eaten = 0;
    if (!bc || !tt_probe_com_iface(bc, 8, true) || !name) return E_INVALIDARG;
    size_t nlen = 0;
    if (!tt_peek_len(name, &nlen)) return E_POINTER;
    tt::SelfPin<tt::IUnknown> pin(self);
    static constexpr GUID kIID_IParseDisplayName = { 0x0000011A, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    IParseDisplayName_e *pdn = nullptr;
    HRESULT hr = self->BindToObject(bc, left, kIID_IParseDisplayName, (void **)&pdn);
    if (hr < 0 || !pdn) return hr < 0 ? hr : E_NOINTERFACE;
    tt::CallRefs refs;
    refs.hold(pdn, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    if (!tt_probe_com_iface(pdn, 4, true)) return E_UNEXPECTED_;
    { tt::AppCall app; hr = pdn->ParseDisplayName(bc, name, eaten, out); }
    return hr;
}

class ClassMoniker final : public IMoniker, public IROTData {
    class MarshalTearOff final : public IMarshal_e {
        ClassMoniker *owner_;
    public:
        explicit MarshalTearOff(ClassMoniker *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetUnmarshalClass(const GUID &, void *, DWORD, void *, DWORD, GUID *clsid) override { return owner_->GetClassID(clsid); }
        HRESULT WINAPI TT_NOSP GetMarshalSizeMax(const GUID &, void *, DWORD, void *, DWORD, DWORD *size) override
        {
            if (!size || !tt_mem_writable(size, sizeof *size)) return E_POINTER;
            ULONGLONG s = 0;
            HRESULT hr = owner_->GetSizeMax(&s);
            if (hr < 0) return hr;
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(size), (DWORD)s) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI MarshalInterface(void *pstm, const GUID &, void *, DWORD, void *, DWORD) override { return owner_->Save(pstm, FALSE); }
        HRESULT WINAPI TT_NOSP UnmarshalInterface(void *pstm, const GUID &iid, void **out) override
        {
            if (!out || !probe_poke_val(out, (void *)nullptr)) return E_POINTER;
            const GUID *piid = tt_refiid_ptr(iid);
            GUID local_iid{};
            if (!piid || !tt_probe_peek_copy(&local_iid, piid, sizeof local_iid)) return E_POINTER;
            tt::SelfPin<tt::IUnknown> pin(static_cast<IMoniker *>(owner_));
            HRESULT hr = owner_->Load(pstm);
            if (hr < 0) return hr;
            void *res = nullptr;
            hr = owner_->QueryInterface(local_iid, &res);
            if (hr < 0) return hr;
            if (!probe_poke_val(out, res)) {
                if (res) static_cast<tt::IUnknown *>(res)->Release();
                return E_POINTER;
            }
            return S_OK;
        }
        HRESULT WINAPI ReleaseMarshalData(void *) override { return S_OK; }
        HRESULT WINAPI DisconnectObject(DWORD) override { return S_OK; }
    };
    LONG refs_ = 1;
    GUID clsid_;
    tt::TryBuf data_buf_;   /* NUL-terminated extra text behind CLSID (";extra data"); no part in comparisons */
    size_t data_wlen_ = 0;
    MarshalTearOff marshal_{ this };
    ULONG data_bytes() const { return data_wlen_ == 0 ? 0 : (ULONG)((data_wlen_ + 1u) * sizeof(WCHAR)); }
public:
    explicit ClassMoniker(const GUID &c) : clsid_(c) {}
    bool set_data(const char16_t *d, size_t n)
    {
        tt::TryBuf b;
        if (n) {
            size_t bytes = 0;
            if (n > UINT32_MAX / sizeof(WCHAR) - 1u || !tt::checked_mul(n, sizeof(WCHAR), &bytes)) return false;
            WCHAR nul = 0;
            if (!b.append(d, bytes) || !b.append(&nul, sizeof(nul))) return false;
        }
        data_buf_ = std::move(b);
        data_wlen_ = n;
        return true;
    }
    HRESULT WINAPI TT_NOSP __attribute__((noinline)) GetComparisonData(BYTE *data, ULONG max, ULONG *got) override
    {
        if (!data || !got) return E_POINTER;
        constexpr uint32_t need = (uint32_t)(2 * sizeof(GUID));
        if (max < need) return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), need) ? E_OUTOFMEMORY : E_POINTER;
        if (!tt_mem_writable(got, sizeof(*got))) return E_POINTER;
        GUID buf[2] = { CLSID_ClassMoniker_, clsid_ };
        if (!tt_probe_poke_copy(data, buf, sizeof(buf))) return E_POINTER;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), need) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_IUnknown_e || *piid == IID_IPersist_e || *piid == IID_IPersistStream_e || *piid == IID_IMoniker_e || *piid == CLSID_ClassMoniker_) {
            AddRef(); *out = static_cast<IMoniker *>(this); return S_OK;
        }
        if (*piid == IID_IROTData_) { AddRef(); *out = static_cast<IROTData *>(this); return S_OK; }
        if (*piid == IID_IMarshal_e) { AddRef(); *out = static_cast<IMarshal_e *>(&marshal_); return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI GetClassID(GUID *out) override
    {
        return (out && tt_probe_poke_copy(out, &CLSID_ClassMoniker_, sizeof(CLSID_ClassMoniker_))) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI IsDirty() override { return S_FALSE; }
    HRESULT WINAPI Load(void *pstm) override
    {
        if (!pstm || !tt_probe_com_iface(pstm, 5, true)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> pin(static_cast<IMoniker *>(this));
        /* the CLSID, the extra text's size in bytes and the text with its NUL */
        struct { GUID clsid; ULONG bytes; } h{};
        static_assert(sizeof h == 20);
        if (tt_istream_read_exact(pstm, &h, sizeof h, nullptr, E_FAIL, false, true) < 0 || (h.bytes & 1))
            return E_FAIL;
        tt::TryBuf acc;
        if (h.bytes) {
            HRESULT lhr = tt_istream_read_all(pstm, acc, h.bytes);
            if (lhr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
            if (lhr < 0 || acc.size() != h.bytes) return E_FAIL;
        }
        if (acc.size()) {
            size_t total_w = acc.size() / sizeof(WCHAR);
            size_t wlen = total_w;
            const WCHAR *wp = reinterpret_cast<const WCHAR *>(acc.data());
            while (wlen > 0 && wp[wlen - 1] == 0) wlen--;
            if (wlen > UINT32_MAX / sizeof(WCHAR) - 1u) return E_FAIL;
            if (wlen > 0 && wlen == total_w) {
                WCHAR nul = 0;
                if (!acc.append(&nul, sizeof(nul))) return E_OUTOFMEMORY;
            }
            clsid_ = h.clsid;
            if (wlen > 0) {
                data_buf_ = std::move(acc);
                data_wlen_ = wlen;
            } else {
                data_buf_ = tt::TryBuf();
                data_wlen_ = 0;
            }
        } else {
            clsid_ = h.clsid;
            data_buf_ = tt::TryBuf();
            data_wlen_ = 0;
        }
        return S_OK;
    }
    HRESULT WINAPI Save(void *pstm, BOOL clear_dirty) override
    {
        (void)clear_dirty;
        if (!pstm || !tt_probe_com_iface(pstm, 5, true)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> pin(static_cast<IMoniker *>(this));
        struct { GUID clsid; ULONG bytes; } h = { clsid_, data_bytes() };
        WCHAR *snap = nullptr;
        if (h.bytes) {
            snap = (WCHAR *)guest_copy_alloc(data_buf_.data(), h.bytes);
            if (!snap) return E_OUTOFMEMORY;
        }
        tt::UnwindUndo snap_u(snap, tt_heap_free);
        HRESULT hr = tt_istream_write_exact(pstm, &h, sizeof h, nullptr, E_FAIL, false, true);
        if (hr >= 0 && h.bytes)
            hr = tt_istream_write_exact(pstm, snap, h.bytes, nullptr, E_FAIL, false, true);
        snap_u.end();
        if (snap) tt_heap_free(snap);
        return hr >= 0 ? S_OK : (hr == E_OUTOFMEMORY ? E_OUTOFMEMORY : E_FAIL);
    }
    HRESULT WINAPI TT_NOSP GetSizeMax(ULONGLONG *sz) override
    {
        ULONGLONG v = sizeof(GUID) + 4 + data_bytes();
        return (sz && tt_probe_poke_copy(sz, &v, sizeof(v))) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP BindToObject(IBindCtx *bc, IMoniker *left, const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (!bc || !tt_probe_com_iface(bc, 8, true)) return E_INVALIDARG;
        GUID want = *piid;
        GUID cls = clsid_;
        AddRef();
        DWORD ctx = 23; /* CLSCTX_ALL */
        BIND_OPTS3 bo = {};
        bo.cbStruct = sizeof(BIND_OPTS3);
        HRESULT bhr = E_FAIL;
        { tt::AppCall app; bhr = bc->GetBindOptions(&bo); }
        if (bhr >= 0 && bo.dwClassContext) ctx = bo.dwClassContext;
        HRESULT hr = MK_E_NOTBINDABLE_;
        if (!left) {
            hr = api<HRESULT (WINAPI *)(const GUID *, DWORD, void *, const GUID *, void **)>("ole32", "CoGetClassObject")(
                &cls, ctx, nullptr, &want, out);
        }
        Release();
        return hr;
    }
    HRESULT WINAPI BindToStorage(IBindCtx *bc, IMoniker *left, const GUID &iid, void **out) override
    {
        if (!out) return E_INVALIDARG;
        HRESULT hr = BindToObject(bc, left, iid, out);
        if (left && hr == MK_E_NOTBINDABLE_) return E_NOTIMPL;
        /* Win11 26100 (S147-RP-16): unregistered CLSID returns HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND). */
        if (hr == (HRESULT)0x80040154 /* REGDB_E_CLASSNOTREG */) return (HRESULT)0x8007007E;
        return hr;
    }
    HRESULT WINAPI Reduce(IBindCtx *, DWORD, IMoniker **, IMoniker **out) override
    {
        if (!out) return E_POINTER;
        AddRef();
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IMoniker *>(this))) {
            Release();
            return E_POINTER;
        }
        return MK_S_REDUCED_TO_SELF_;
    }
    HRESULT WINAPI ComposeWith(IMoniker *right, BOOL only_not_generic, IMoniker **out) override
    {
        if (!out || !tt::com_clear(out)) return E_POINTER;
        if (!right || !tt_probe_com_iface(right, 23, true)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> pin(static_cast<IMoniker *>(this));
        DWORD sys = 0;
        HRESULT shr = E_FAIL;
        { tt::AppCall app; shr = right->IsSystemMoniker(&sys); }
        if (shr == S_OK && sys == 3 /* MKSYS_ANTIMONIKER */) {
            DWORD n = tt_moniker_anti_count(right);
            if (n <= 1) return S_OK;
            return tt_moniker_anti_create(n - 1, (void **)out);
        }
        if (only_not_generic) return (HRESULT)0x800401E2; /* MK_E_NEEDGENERIC */
        return api<HRESULT (WINAPI *)(IMoniker *, IMoniker *, IMoniker **)>("ole32", "CreateGenericComposite")(this, right, out);
    }
    HRESULT WINAPI Enum(BOOL, IEnumMoniker **out) override { return enum_atomic_moniker(out, E_INVALIDARG); }
    HRESULT WINAPI IsEqual(IMoniker *other) override
    {
        if (!other || !tt_probe_com_iface(other, 23, true)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> pin(static_cast<IMoniker *>(this));
        DWORD sys = 0;
        HRESULT shr = E_FAIL;
        { tt::AppCall app; shr = other->IsSystemMoniker(&sys); }
        if (shr != S_OK || sys != 7) return S_FALSE;
        GUID c = {};
        HRESULT chr = E_FAIL;
        { tt::AppCall app; chr = other->GetClassID(&c); }
        if (chr < 0 || !(c == CLSID_ClassMoniker_)) return S_FALSE;
        IStream *s1 = nullptr, *s2 = nullptr;
        typedef HRESULT (WINAPI *csh_t)(HANDLE, BOOL, IStream **);
        csh_t csh = api<csh_t>("ole32", "CreateStreamOnHGlobal");
        tt::CallRefs refs;
        if (csh(nullptr, TRUE, &s1) < 0 || !s1) return S_FALSE;
        refs.hold(s1);
        if (csh(nullptr, TRUE, &s2) < 0 || !s2) return S_FALSE;
        refs.hold(s2);
        Save(s1, FALSE);
        { tt::AppCall app; other->Save(s2, FALSE); }
        s1->Seek(0, 0, nullptr);
        s2->Seek(0, 0, nullptr);
        GUID g1 = {}, g2 = {}; ULONG r1 = 0, r2 = 0;
        s1->Read(&g1, 16, &r1);
        s2->Read(&g2, 16, &r2);
        return (r1 == 16 && r2 == 16 && g1 == g2) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Hash(DWORD *out) override
    {
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), clsid_.d1) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI IsRunning(IBindCtx *, IMoniker *, IMoniker *) override
    {
        /* Win11 26100 parity (ole32:moniker): ClassMoniker::IsRunning always returns E_NOTIMPL. */
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetTimeOfLastChange(IBindCtx *, IMoniker *, void *) override { return MK_E_UNAVAILABLE_; }
    HRESULT WINAPI Inverse(IMoniker **out) override
    {
        if (!out) return E_POINTER;
        return api<HRESULT (WINAPI *)(IMoniker **)>("ole32", "CreateAntiMoniker")(out);
    }
    HRESULT WINAPI TT_NOSP CommonPrefixWith(IMoniker *other, IMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        IMoniker *null_m = nullptr;
        if (!tt_mem_writable(out, sizeof *out) || !tt_probe_poke_copy(out, &null_m, sizeof null_m)) return E_POINTER;
        if (!other) return E_INVALIDARG;
        if (IsEqual(other) == S_OK) {
            AddRef();
            IMoniker *self_m = static_cast<IMoniker *>(this);
            if (!tt_probe_poke_copy(out, &self_m, sizeof self_m)) { Release(); return E_POINTER; }
            return MK_S_US_;
        }
        return MK_E_NOPREFIX_;
    }
    HRESULT WINAPI TT_NOSP RelativePathTo(IMoniker *other, IMoniker **out) override
    {
        IMoniker *null_m = nullptr;
        if (!out || !tt_mem_writable(out, sizeof *out) || !tt_probe_poke_copy(out, &null_m, sizeof null_m)) return E_POINTER;
        if (!other) return E_INVALIDARG;
        IMoniker *rel = nullptr;
        /* Windows answers with the generic walk (MK_S_HIM: the other moniker) */
        HRESULT hr = api<HRESULT (WINAPI *)(IMoniker *, IMoniker *, IMoniker **, BOOL)>("ole32", "MonikerRelativePathTo")(this, other, &rel, TRUE);
        if (hr >= 0 && !tt_probe_poke_copy(out, &rel, sizeof rel)) {
            tt::com_release_safe(rel);
            return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI GetDisplayName(IBindCtx *, IMoniker *, WCHAR **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        char b[64], g[40];
        tt_guid_format_a(clsid_, g, sizeof g, true, false);
        snprintf(b, sizeof b, "clsid:%s", g);
        size_t n = strlen(b), total_w = 0, total_b = 0;
        if (!tt::checked_add(n, data_wlen_, &total_w) || !tt::checked_add(total_w, (size_t)2u, &total_w) ||
            !tt::checked_mul(total_w, sizeof(WCHAR), &total_b) || total_b > UINT32_MAX) {
            return E_OUTOFMEMORY;
        }
        WCHAR *s = (WCHAR *)co_alloc((ULONG)total_b);
        if (!s) return E_OUTOFMEMORY;
        for (size_t k = 0; k < n; k++) s[k] = (WCHAR)b[k];
        if (data_wlen_) memcpy(s + n, data_buf_.data(), data_wlen_ * sizeof(WCHAR));
        s[n + data_wlen_] = ':';
        s[n + data_wlen_ + 1] = 0;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), s)) {
            co_free(s);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI ParseDisplayName(IBindCtx *bc, IMoniker *left, WCHAR *name, ULONG *eaten, IMoniker **out) override
    {
        return moniker_parse_display_name(static_cast<IMoniker *>(this), bc, left, name, eaten, out);
    }
    HRESULT WINAPI IsSystemMoniker(DWORD *out) override
    {
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), 7u /* MKSYS_CLASSMONIKER */) ? S_OK : E_POINTER;
    }
};

/* ================================================================== ObjrefMoniker */

class ObjrefMoniker final : public IMoniker {
    class MarshalTearOff final : public IMarshal_e {
        ObjrefMoniker *owner_;
    public:
        explicit MarshalTearOff(ObjrefMoniker *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetUnmarshalClass(const GUID &, void *, DWORD, void *, DWORD, GUID *clsid) override
        {
            if (!clsid) return E_INVALIDARG;
            if (!tt_mem_writable(clsid, sizeof *clsid)) return E_POINTER;
            *clsid = CLSID_ObjrefMoniker_;
            return S_OK;
        }
        HRESULT WINAPI TT_NOSP GetMarshalSizeMax(const GUID &, void *, DWORD dest, void *, DWORD flags, DWORD *size) override
        {
            if (!size) return E_INVALIDARG;
            if (!tt_mem_writable(size, sizeof *size)) return E_POINTER;
            tt::SelfPin<tt::IUnknown> pin(owner_);
            tt::IUnknown *u = owner_->obj_;
            if (!u || !tt::com_addref_safe(u)) return E_INVALIDARG;
            tt::UnwindUndo u_undo(u, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            ULONG s = 256;
            HRESULT hr = api<HRESULT (WINAPI *)(ULONG *, const GUID *, tt::IUnknown *, DWORD, void *, DWORD)>("ole32", "CoGetMarshalSizeMax")(
                &s, &IID_IUnknown_e, u, dest, nullptr, flags);
            u_undo.end();
            tt::com_release_safe(u);
            if (hr < 0) return hr;
            return probe_poke_val(size, (DWORD)s) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI TT_NOSP MarshalInterface(void *pstm, const GUID &, void *, DWORD dest, void *, DWORD flags) override
        {
            if (!pstm || !tt_probe_com_iface(pstm, 5, true)) return E_INVALIDARG;
            tt::SelfPin<tt::IUnknown> pin(owner_);
            tt::IUnknown *u = owner_->obj_;
            if (!u || !tt::com_addref_safe(u)) return E_INVALIDARG;
            tt::UnwindUndo u_undo(u, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            HRESULT hr = api<HRESULT (WINAPI *)(IStream *, const GUID *, tt::IUnknown *, DWORD, void *, DWORD)>("ole32", "CoMarshalInterface")(
                (IStream *)pstm, &IID_IUnknown_e, u, dest, nullptr, flags);
            u_undo.end();
            tt::com_release_safe(u);
            return hr;
        }
        HRESULT WINAPI TT_NOSP UnmarshalInterface(void *pstm, const GUID &iid, void **out) override
        {
            if (!out) return E_INVALIDARG;
            if (!probe_poke_val(out, (void *)nullptr)) return E_POINTER;
            const GUID *piid = tt_refiid_ptr(iid);
            GUID local_iid{};
            if (!piid || !tt_probe_peek_copy(&local_iid, piid, sizeof local_iid)) return E_POINTER;
            tt::SelfPin<tt::IUnknown> pin(owner_);
            HRESULT hr = owner_->Load(pstm);
            if (hr < 0) return hr;
            void *res = nullptr;
            hr = owner_->QueryInterface(local_iid, &res);
            if (hr < 0) return hr;
            if (!probe_poke_val(out, res)) {
                if (res) static_cast<tt::IUnknown *>(res)->Release();
                return E_POINTER;
            }
            return S_OK;
        }
        HRESULT WINAPI ReleaseMarshalData(void *pstm) override
        {
            if (!pstm) return E_INVALIDARG;
            return api<HRESULT (WINAPI *)(IStream *)>("ole32", "CoReleaseMarshalData")((IStream *)pstm);
        }
        HRESULT WINAPI DisconnectObject(DWORD) override { return S_OK; }
    };

    LONG refs_ = 1;
    tt::IUnknown *obj_ = nullptr;
    MarshalTearOff marshal_{this};
    struct LiveReg {
        pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
        std::unordered_map<const void *, ObjrefMoniker *> map;
        static LiveReg *get()
        {
            static LiveReg *r = nullptr;
            LiveReg *p = __atomic_load_n(&r, __ATOMIC_ACQUIRE);
            if (p) return p;
            LiveReg *n = new (std::nothrow) LiveReg();
            if (!n) return nullptr;
            if (!__atomic_compare_exchange_n(&r, &p, n, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                delete n;
                return p;
            }
            return n;
        }
    };
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    static ObjrefMoniker *acquire_live(const void *p)
    {
        if (!p) return nullptr;
        LiveReg *r = LiveReg::get();
        if (!r) return nullptr;
        tt::SysvScopedLock l(r->mu);
        auto it = r->map.find(p);
        if (it == r->map.end()) return nullptr;
        return it->second->try_addref() ? it->second : nullptr;
    }
    bool register_live()
    {
        LiveReg *r = LiveReg::get();
        if (!r) return false;
        tt::SysvScopedLock l(r->mu);
        if (!tt::try_hash_insert_probe(r->map)) return false;
        r->map.emplace(static_cast<IMoniker *>(this), this);
        if (!tt::try_hash_insert_probe(r->map)) {
            r->map.erase(static_cast<IMoniker *>(this));
            return false;
        }
        r->map.emplace(static_cast<IMarshal_e *>(&marshal_), this);
        return true;
    }
public:
    explicit ObjrefMoniker(tt::IUnknown *u) : obj_(u) {}
    static ObjrefMoniker *create(tt::IUnknown *u)
    {
        ObjrefMoniker *m = new (std::nothrow) ObjrefMoniker(u);
        if (!m) return nullptr;
        if (!m->register_live()) {
            m->obj_ = nullptr;
            delete m;
            return nullptr;
        }
        return m;
    }
    ~ObjrefMoniker()
    {
        if (LiveReg *r = LiveReg::get()) {
            tt::SysvScopedLock l(r->mu);
            r->map.erase(static_cast<IMoniker *>(this));
            r->map.erase(static_cast<IMarshal_e *>(&marshal_));
        }
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ObjrefMoniker *>(p);
        if (!self || tt_unwind_ending) return;
        if (LiveReg *r = LiveReg::get()) {
            tt::SysvScopedLock l(r->mu);
            r->map.erase(static_cast<IMoniker *>(self));
            r->map.erase(static_cast<IMarshal_e *>(&self->marshal_));
        }
        if (tt::IUnknown *u = self->obj_) {
            tt::UnwindUndo retry(self, destroy);
            self->obj_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(u);
            retry.end();
        }
        delete self;
    }
    tt::IUnknown *object_ptr() const { return obj_; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_mem_writable(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_IUnknown_e || *piid == IID_IPersistStream_e || *piid == IID_IMoniker_e ||
            *piid == CLSID_PointerMoniker_e || *piid == CLSID_ObjrefMoniker_) {
            AddRef(); *out = this; return S_OK;
        }
        if (*piid == IID_IMarshal_e) {
            AddRef(); *out = &marshal_; return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI GetClassID(GUID *out) override
    {
        return (out && tt_probe_poke_copy(out, &CLSID_ObjrefMoniker_, sizeof(CLSID_ObjrefMoniker_))) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI IsDirty() override { return S_FALSE; }
    HRESULT WINAPI Load(void *pstm) override
    {
        if (!pstm || !tt_probe_com_iface(pstm, 5, true)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> pin(this);
        tt::IUnknown *u = nullptr;
        HRESULT hr = api<HRESULT (WINAPI *)(IStream *, const GUID *, void **)>("ole32", "CoUnmarshalInterface")((IStream *)pstm, &IID_IUnknown_e, (void **)&u);
        if (hr >= 0) {
            tt::IUnknown *old = obj_;
            obj_ = u;
            if (old) tt::com_release_safe(old);
        }
        return hr;
    }
    HRESULT WINAPI Save(void *pstm, BOOL) override
    {
        if (!pstm || !obj_ || !tt_probe_com_iface(pstm, 6, true)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> pin(this);
        tt::IUnknown *u = obj_;
        if (!tt::com_addref_safe(u)) return E_INVALIDARG;
        tt::UnwindUndo u_undo(u, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        IStream *stm = (IStream *)pstm;
        uint64_t pos = 0;
        HRESULT shr = tt_istream_seek(stm, 0, 1 /* STREAM_SEEK_CUR */, &pos, true);
        bool have_pos = shr >= 0;
        auto cm = api<HRESULT (WINAPI *)(IStream *, const GUID *, tt::IUnknown *, DWORD, void *, DWORD)>("ole32", "CoMarshalInterface");
        HRESULT hr = cm(stm, &IID_IUnknown_e, u, 0 /* MSHCTX_LOCAL */, nullptr, 0 /* MSHLFLAGS_NORMAL */);
        if (hr == (HRESULT)0x8007000E /* E_OUTOFMEMORY */ && have_pos) {
            shr = tt_istream_seek(stm, (int64_t)pos, 0 /* STREAM_SEEK_SET */, nullptr, true);
            if (shr >= 0)
                hr = cm(stm, &IID_IUnknown_e, u, 3 /* MSHCTX_INPROC */, nullptr, 0 /* MSHLFLAGS_NORMAL */);
        }
        u_undo.end();
        tt::com_release_safe(u);
        return hr;
    }
    HRESULT WINAPI TT_NOSP GetSizeMax(ULONGLONG *sz) override
    {
        if (!sz || !tt_mem_writable(sz, sizeof(*sz))) return E_POINTER;
        tt::SelfPin<tt::IUnknown> pin(this);
        ULONG s = 256;
        tt::IUnknown *u = obj_;
        if (u && tt::com_addref_safe(u)) {
            tt::UnwindUndo u_undo(u, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            api<HRESULT (WINAPI *)(ULONG *, const GUID *, tt::IUnknown *, DWORD, void *, DWORD)>("ole32", "CoGetMarshalSizeMax")(
                &s, &IID_IUnknown_e, u, 0, nullptr, 0);
            u_undo.end();
            tt::com_release_safe(u);
        }
        ULONGLONG out_sz = s;
        return probe_poke_val(sz, out_sz) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP BindToObject(IBindCtx *, IMoniker *, const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
        if (!obj_ || !tt_probe_com_iface(obj_, 3, true)) return E_UNEXPECTED_;
        GUID g = *riid;
        tt::AppCall app;
        return obj_->QueryInterface(g, out);
    }
    HRESULT WINAPI BindToStorage(IBindCtx *bc, IMoniker *left, const GUID &iid, void **out) override
    {
        return BindToObject(bc, left, iid, out);
    }
    HRESULT WINAPI Reduce(IBindCtx *, DWORD, IMoniker **, IMoniker **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        AddRef(); *out = this;
        return MK_S_REDUCED_TO_SELF_;
    }
    HRESULT WINAPI ComposeWith(IMoniker *right, BOOL only_not_generic, IMoniker **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        if (!right || !tt_probe_com_iface(right, 23, true)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> pin(this);
        DWORD sys = 0;
        HRESULT shr = E_FAIL;
        { tt::AppCall app; shr = right->IsSystemMoniker(&sys); }
        if (shr == S_OK && sys == 3) {
            DWORD n = tt_moniker_anti_count(right);
            if (n <= 1) return S_OK;
            IMoniker *res = nullptr;
            HRESULT hr = tt_moniker_anti_create(n - 1, (void **)&res);
            if (hr < 0) return hr;
            if (!probe_poke_val(out, res)) { if (res) tt::com_release_safe(res); return E_POINTER; }
            return hr;
        }
        if (only_not_generic) return (HRESULT)0x800401E2; /* MK_E_NEEDGENERIC */
        IMoniker *res = nullptr;
        HRESULT hr = api<HRESULT (WINAPI *)(IMoniker *, IMoniker *, IMoniker **)>("ole32", "CreateGenericComposite")(this, right, &res);
        if (hr < 0) return hr;
        if (!probe_poke_val(out, res)) { if (res) tt::com_release_safe(res); return E_POINTER; }
        return hr;
    }
    HRESULT WINAPI Enum(BOOL, IEnumMoniker **out) override { return enum_atomic_moniker(out, E_POINTER); }
    HRESULT WINAPI IsEqual(IMoniker *other) override
    {
        if (!other || !tt_probe_com_iface(other, 23, true)) return E_INVALIDARG;
        if (other == this) return S_OK;
        tt::SelfPin<tt::IUnknown> pin(this);
        DWORD sys = 0;
        HRESULT shr = E_FAIL;
        { tt::AppCall app; shr = other->IsSystemMoniker(&sys); }
        if (shr != S_OK || sys != 8) return S_FALSE;
        GUID c = {};
        HRESULT chr = E_FAIL;
        { tt::AppCall app; chr = other->GetClassID(&c); }
        if (chr < 0 || !(c == CLSID_ObjrefMoniker_)) return S_FALSE;
        if (ObjrefMoniker *om = acquire_live(other)) {
            tt::CallRefs refs;
            refs.hold(om);
            tt::IUnknown *o1 = obj_;
            tt::IUnknown *o2 = om->object_ptr();
            bool same = false;
            if (!o1 && !o2) {
                same = true;
            } else if (o1 && o2) {
                if (o1 == o2) {
                    same = true;
                } else if (tt::com_addref_safe(o1)) {
                    refs.hold(o1, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                    if (tt::com_addref_safe(o2)) {
                        refs.hold(o2, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                        if (tt_probe_com_slots(o1, { 0 }) && tt_probe_com_slots(o2, { 0 })) {
                            GUID iunk = IID_IUnknown_e;
                            tt::IUnknown *u1 = nullptr, *u2 = nullptr;
                            HRESULT h1 = E_NOINTERFACE, h2 = E_NOINTERFACE;
                            { tt::AppCall app; h1 = o1->QueryInterface(iunk, (void **)&u1); }
                            if (h1 >= 0 && u1) {
                                refs.hold(u1, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                                { tt::AppCall app; h2 = o2->QueryInterface(iunk, (void **)&u2); }
                                if (h2 >= 0 && u2) {
                                    same = (u1 == u2);
                                    tt::com_release_safe(u2);
                                }
                            }
                        }
                    }
                }
            }
            return same ? S_OK : S_FALSE;
        }
        if (!obj_) return S_FALSE;
        typedef HRESULT (WINAPI *csh_t)(HANDLE, BOOL, IStream **);
        csh_t csh = api<csh_t>("ole32", "CreateStreamOnHGlobal");
        IStream *s1 = nullptr, *s2 = nullptr;
        tt::CallRefs refs;
        if (csh(nullptr, TRUE, &s1) < 0 || !s1) return S_FALSE;
        refs.hold(s1);
        if (csh(nullptr, TRUE, &s2) < 0 || !s2) return S_FALSE;
        refs.hold(s2);
        auto release_mdata = [](void *p) {
            IStream *s = static_cast<IStream *>(p);
            s->Seek(0, 0, nullptr);
            api<HRESULT (WINAPI *)(IStream *)>("ole32", "CoReleaseMarshalData")(s);
        };
        HRESULT hr1 = Save(s1, FALSE);
        if (hr1 >= 0) refs.hold(s1, release_mdata);
        HRESULT hr2 = E_FAIL;
        { tt::AppCall app; hr2 = other->Save(s2, FALSE); }
        if (hr2 >= 0) refs.hold(s2, release_mdata);
        bool eq = false;
        if (hr1 >= 0 && hr2 >= 0) {
            STATSTG st1 = {}, st2 = {};
            s1->Stat(&st1, STATFLAG_NONAME);
            s2->Stat(&st2, STATFLAG_NONAME);
            if (st1.cbSize == st2.cbSize && st1.cbSize > 0) {
                constexpr size_t kChunk = 65536u;
                uint8_t *b1 = (uint8_t *)malloc(kChunk);
                uint8_t *b2 = (uint8_t *)malloc(kChunk);
                if (b1 && b2) {
                    s1->Seek(0, 0, nullptr);
                    s2->Seek(0, 0, nullptr);
                    uint64_t left = st1.cbSize;
                    eq = true;
                    while (left > 0) {
                        ULONG want = left > kChunk ? (ULONG)kChunk : (ULONG)left;
                        ULONG g1 = 0, g2 = 0;
                        if (s1->Read(b1, want, &g1) < 0 || s2->Read(b2, want, &g2) < 0 ||
                            g1 != want || g2 != want || memcmp(b1, b2, want) != 0) {
                            eq = false;
                            break;
                        }
                        left -= want;
                    }
                }
                free(b1);
                free(b2);
            }
        }
        return eq ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Hash(DWORD *out) override
    {
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), (DWORD)(uintptr_t)obj_) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI IsRunning(IBindCtx *, IMoniker *, IMoniker *) override { return obj_ ? S_OK : S_FALSE; }
    HRESULT WINAPI GetTimeOfLastChange(IBindCtx *, IMoniker *, void *) override { return MK_E_UNAVAILABLE_; }
    HRESULT WINAPI Inverse(IMoniker **out) override
    {
        if (!out) return E_POINTER;
        return api<HRESULT (WINAPI *)(IMoniker **)>("ole32", "CreateAntiMoniker")(out);
    }
    HRESULT WINAPI TT_NOSP CommonPrefixWith(IMoniker *other, IMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        if (!other) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> pin(this);
        if (IsEqual(other) == S_OK) {
            AddRef();
            if (!probe_poke_val(out, static_cast<IMoniker *>(this))) { Release(); return E_POINTER; }
            return MK_S_US_;
        }
        return MK_E_NOPREFIX_;
    }
    HRESULT WINAPI RelativePathTo(IMoniker *, IMoniker **out) override { if (out && !tt::com_clear(out)) return E_POINTER; return MK_E_NOTBINDABLE_; }
    HRESULT WINAPI GetDisplayName(IBindCtx *, IMoniker *, WCHAR **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        if (!obj_) return E_UNEXPECTED_;
        tt::SelfPin<tt::IUnknown> pin(this);
        IStream *stm = nullptr;
        if (api<HRESULT (WINAPI *)(HANDLE, BOOL, IStream **)>("ole32", "CreateStreamOnHGlobal")(nullptr, TRUE, &stm) < 0 || !stm)
            return E_OUTOFMEMORY;
        tt::CallRefs refs;
        refs.hold(stm);
        auto release_mdata = [](void *p) {
            IStream *s = static_cast<IStream *>(p);
            s->Seek(0, 0, nullptr);
            api<HRESULT (WINAPI *)(IStream *)>("ole32", "CoReleaseMarshalData")(s);
        };
        struct MarshalGuard {
            IStream *s = nullptr;
            void (*fn)(void *) = nullptr;
            tt::UnwindUndo u;
            __attribute__((always_inline)) MarshalGuard(void (*f)(void *)) : fn(f), u(nullptr, f) {}
            __attribute__((always_inline)) void arm(IStream *stm) { s = stm; u.held(stm); }
            __attribute__((always_inline)) void disarm() { u.end(); s = nullptr; }
            __attribute__((always_inline)) ~MarshalGuard() { u.end(); if (s && fn) fn(s); }
        };
        MarshalGuard mg(release_mdata);
        HRESULT hr = Save(stm, FALSE);
        if (hr < 0) return hr;
        mg.arm(stm);
        STATSTG st = {};
        stm->Stat(&st, STATFLAG_NONAME);
        if (st.cbSize > (uint64_t)SIZE_MAX) return E_OUTOFMEMORY;
        tt::TryBuf raw;
        if (st.cbSize > 0) {
            stm->Seek(0, 0, nullptr);
            HRESULT rhr = tt_istream_read_all(stm, raw, st.cbSize, false, 3, true);
            if (rhr < 0) return rhr;
        }
        std::string disp = "objref:" + b64_encode((const uint8_t *)raw.data(), raw.size()) + ":";
        WCHAR *res = co_dup_utf8(disp.c_str());
        if (!res) return E_OUTOFMEMORY;
        if (!probe_poke_val(out, res)) {
            co_free(res);
            return E_POINTER;
        }
        mg.disarm();
        return S_OK;
    }
    HRESULT WINAPI ParseDisplayName(IBindCtx *bc, IMoniker *left, WCHAR *name, ULONG *eaten, IMoniker **out) override
    {
        return moniker_parse_display_name(this, bc, left, name, eaten, out);
    }
    HRESULT WINAPI IsSystemMoniker(DWORD *out) override
    {
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), 8u /* MKSYS_OBJREFMONIKER */) ? S_OK : E_POINTER;
    }
};

/* ================================================================== EnumFormatEtc / EnumStatData */

class FormatEtcEnum final : public IEnumFORMATETC_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<FORMATETC_> items_;
    size_t pos_ = 0;
public:
    explicit FormatEtcEnum(std::vector<FORMATETC_> items, size_t pos = 0) : items_(std::move(items)), pos_(pos)
    {
        for (auto &it : items_) it.ptd = nullptr;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_IUnknown_e || *piid == IID_IEnumFORMATETC_e) { AddRef(); *out = this; return S_OK; }
        *out = nullptr; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI TT_NOSP Next(ULONG celt, FORMATETC_ *rgelt, ULONG *fetched) override
    {
        if (!rgelt && celt) return E_INVALIDARG;
        if (celt > 1 && !fetched) return E_INVALIDARG;
        if (fetched && !tt_mem_writable(fetched, sizeof *fetched)) return E_POINTER;
        if (celt && !tt_mem_writable(rgelt, sizeof(FORMATETC_))) return E_POINTER;
        tt::ScopedLock l(mu_);
        size_t rem = items_.size() - pos_;
        ULONG n = (ULONG)((size_t)celt < rem ? (size_t)celt : rem);
        if (n > 0) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)n, sizeof(FORMATETC_), &bytes) ||
                !tt_mem_writable(rgelt, bytes) ||
                !tt_probe_poke_copy(rgelt, items_.data() + pos_, bytes))
                return E_POINTER;
        }
        if (fetched && !probe_poke_val(fetched, n)) return E_POINTER;
        pos_ += n;
        return n == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        tt::ScopedLock l(mu_);
        if ((size_t)celt > items_.size() - pos_) { pos_ = items_.size(); return S_FALSE; }
        pos_ += celt;
        return S_OK;
    }
    HRESULT WINAPI Reset() override { tt::ScopedLock l(mu_); pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumFORMATETC_ **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        size_t p;
        { tt::SysvScopedLock l(mu_); p = pos_; }
        std::vector<FORMATETC_> copy;
        if (!items_.empty()) {
            if (!tt::try_vec_grow(copy, items_.size())) return E_OUTOFMEMORY;
            copy.assign(items_.begin(), items_.end());
        }
        auto *c = new (std::nothrow) FormatEtcEnum(std::move(copy), p);
        if (!c) return E_OUTOFMEMORY;
        if (!probe_poke_val(out, static_cast<IEnumFORMATETC_ *>(c))) { c->Release(); return E_POINTER; }
        return S_OK;
    }
};

class EnumStatData final : public IEnumSTATDATA_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<STATDATA_> items_;
    size_t pos_ = 0;
public:
    explicit EnumStatData(std::vector<STATDATA_> items, size_t pos = 0) : items_(std::move(items)), pos_(pos) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_IUnknown_e || *piid == IID_IEnumSTATDATA_e) { AddRef(); *out = this; return S_OK; }
        *out = nullptr; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI TT_NOSP Next(ULONG celt, STATDATA_ *rgelt, ULONG *fetched) override
    {
        if (!rgelt && celt) return E_INVALIDARG;
        if (celt > 1 && !fetched) return E_INVALIDARG;
        if (fetched && !tt_mem_writable(fetched, sizeof *fetched)) return E_POINTER;
        if (celt && !tt_mem_writable(rgelt, sizeof(STATDATA_))) return E_POINTER;
        tt::ScopedLock l(mu_);
        size_t rem = items_.size() - pos_;
        ULONG n = (ULONG)((size_t)celt < rem ? (size_t)celt : rem);
        if (n > 0) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)n, sizeof(STATDATA_), &bytes) ||
                !tt_mem_writable(rgelt, bytes) ||
                !tt_probe_poke_copy(rgelt, items_.data() + pos_, bytes))
                return E_POINTER;
        }
        if (fetched && !probe_poke_val(fetched, n)) return E_POINTER;
        pos_ += n;
        return n == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        tt::ScopedLock l(mu_);
        if ((size_t)celt > items_.size() - pos_) { pos_ = items_.size(); return S_FALSE; }
        pos_ += celt;
        return S_OK;
    }
    HRESULT WINAPI Reset() override { tt::ScopedLock l(mu_); pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumSTATDATA_ **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        size_t p;
        { tt::SysvScopedLock l(mu_); p = pos_; }
        std::vector<STATDATA_> copy;
        if (!items_.empty()) {
            if (!tt::try_vec_grow(copy, items_.size())) return E_OUTOFMEMORY;
            copy.assign(items_.begin(), items_.end());
        }
        auto *c = new (std::nothrow) EnumStatData(std::move(copy), p);
        if (!c) return E_OUTOFMEMORY;
        if (!probe_poke_val(out, static_cast<IEnumSTATDATA_ *>(c))) { c->Release(); return E_POINTER; }
        return S_OK;
    }
};

/* ================================================================== DataCache (CreateDataCache) */

struct CacheSlot {
    DWORD conn;
    FORMATETC_ fmt;
    DWORD advf;
    MedBox *box;
    SIZE_ extent;
    std::u16string stream_name; /* non-empty when reloadable from stg_ */
    bool is_contents;           /* loaded from CONTENTS (CF_DIB) stream */
    DWORD dadvise_conn;         /* active DAdvise connection while OnRun */
};

struct METAFILEPICT_dc {
    LONG mm;
    LONG xExt;
    LONG yExt;
    HANDLE hMF;
};
struct BITMAPINFOHEADER_dc {
    DWORD biSize;
    LONG biWidth, biHeight;
    WORD biPlanes, biBitCount;
    DWORD biCompression, biSizeImage;
    LONG biXPelsPerMeter, biYPelsPerMeter;
    DWORD biClrUsed, biClrImportant;
};
static_assert(sizeof(BITMAPINFOHEADER_dc) == 40, "BITMAPINFOHEADER_dc");

class DataCache;

struct DataCacheInner final : tt::IUnknown {
    DataCache *o;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
};

struct DataCacheSink final : IAdviseSink_ {
    DataCache *o;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    void WINAPI OnDataChange(FORMATETC_ *fmt, STGMEDIUM_ *med) override;
    void WINAPI OnViewChange(DWORD, LONG) override {}
    void WINAPI OnRename(IMoniker *) override {}
    void WINAPI OnSave() override {}
    void WINAPI OnClose() override {}
};

[[gnu::noinline, gnu::noipa, gnu::used]] static bool WINAPI __attribute__((no_stack_protector)) poke_ptr_nc(void **dst, void *val) { return tt_poke(dst, val); }
[[gnu::noinline, gnu::noipa, gnu::used]] static bool WINAPI __attribute__((no_stack_protector)) poke_dw_nc(DWORD *dst, DWORD val) { return tt_poke(dst, val); }

class DataCache final : public IOleCache2_, public IDataObject_, public IViewObject2_, public IPersistStorage_, public IOleCacheControl_ {
    LONG refs_ = 1;
    tt::IUnknown *outer_ = nullptr; /* controlling unknown when aggregated, else nullptr */
    DataCacheInner inner_;
    DataCacheSink sink_;
    GUID clsid_;
    UnkBox *stg_ = nullptr;
    UnkBox *running_data_ = nullptr;
    DWORD next_conn_ = 2;
    bool dirty_ = false;
    std::vector<CacheSlot> slots_;
    UnkBox *view_sink_ = nullptr;
    DWORD view_aspects_ = 0, view_advf_ = 0;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;

    friend struct DataCacheInner;
    friend struct DataCacheSink;


    static bool copy_med(const STGMEDIUM_ &src, STGMEDIUM_ &dst)
    {
        memset(&dst, 0, sizeof dst);
        if (src.tymed == 0) return true;
        if (src.pUnkForRelease) {
            if (!tt_probe_com_iface(src.pUnkForRelease, 3, true)) return false;
            dst = src;
            { tt::AppCall app; dst.pUnkForRelease->AddRef(); }
            return true;
        }
        switch (src.tymed) {
        case 1: /* TYMED_HGLOBAL */
            if (src.u.hGlobal) {
                SIZE_T sz = tt_GlobalSize(src.u.hGlobal);
                HANDLE h = tt_GlobalAlloc(0x0042 /* GHND */, sz ? sz : 1);
                if (!h) return false;
                if (sz) {
                    void *sp = tt_GlobalLock(src.u.hGlobal);
                    void *dp = sp ? tt_GlobalLock(h) : nullptr;
                    if (!sp || !dp) {
                        if (dp) tt_GlobalUnlock(h);
                        if (sp) tt_GlobalUnlock(src.u.hGlobal);
                        tt_GlobalFree(h);
                        return false;
                    }
                    memcpy(dp, sp, sz);
                    tt_GlobalUnlock(src.u.hGlobal);
                    tt_GlobalUnlock(h);
                }
                dst.u.hGlobal = h;
            }
            dst.tymed = 1;
            return true;
        case 2: /* TYMED_FILE */
            dst.tymed = 2;
            if (src.u.lpszFileName) {
                std::u16string tmp_fn;
                if (!tt_read_guest_wstr(src.u.lpszFileName, tmp_fn)) { dst.tymed = 0; return false; }
                size_t bytes = (tmp_fn.size() + 1) * sizeof(WCHAR);
                dst.u.lpszFileName = (WCHAR *)co_alloc(bytes);
                if (!dst.u.lpszFileName) { dst.tymed = 0; return false; }
                memcpy(dst.u.lpszFileName, tmp_fn.c_str(), bytes);
            }
            return true;
        case 4: /* TYMED_ISTREAM */
            if (src.u.pstm && !tt_probe_com_iface(src.u.pstm, 3, true)) return false;
            dst.tymed = 4;
            dst.u.pstm = src.u.pstm;
            if (dst.u.pstm) { tt::AppCall app; dst.u.pstm->AddRef(); }
            return true;
        case 8: /* TYMED_ISTORAGE */
            if (src.u.pstg && !tt_probe_com_iface(src.u.pstg, 3, true)) return false;
            dst.tymed = 8;
            dst.u.pstg = src.u.pstg;
            if (dst.u.pstg) { tt::AppCall app; dst.u.pstg->AddRef(); }
            return true;
        case 16: /* TYMED_GDI */
            dst.tymed = 16;
            if (src.u.hBitmap) {
                dst.u.hBitmap = api<HANDLE (WINAPI *)(HANDLE, WORD, UINT)>("ole32", "OleDuplicateData")(src.u.hBitmap, 2 /* CF_BITMAP */, 0);
                if (!dst.u.hBitmap) { dst.tymed = 0; return false; }
            }
            return true;
        case 32: /* TYMED_MFPICT */
            dst.tymed = 32;
            if (src.u.hMetaFilePict) {
                dst.u.hMetaFilePict = api<HANDLE (WINAPI *)(HANDLE, WORD, UINT)>("ole32", "OleDuplicateData")(src.u.hMetaFilePict, 3 /* CF_METAFILEPICT */, 0);
                if (!dst.u.hMetaFilePict) { dst.tymed = 0; return false; }
            }
            return true;
        case 64: /* TYMED_ENHMF */
            dst.tymed = 64;
            if (src.u.hEnhMetaFile) {
                dst.u.hEnhMetaFile = api<HANDLE (WINAPI *)(HANDLE, WORD, UINT)>("ole32", "OleDuplicateData")(src.u.hEnhMetaFile, 14 /* CF_ENHMETAFILE */, 0);
                if (!dst.u.hEnhMetaFile) { dst.tymed = 0; return false; }
            }
            return true;
        default:
            return false;
        }
    }

    static HRESULT validate_cache_fmt(const FORMATETC_ &fmt)
    {
        if (fmt.dwAspect == 4 /* DVASPECT_ICON */) {
            if (fmt.cfFormat == 0) {
                if (fmt.tymed == 0 || (fmt.tymed & (1 | 16 | 32 | 64))) return S_OK;
                return DV_E_TYMED_;
            }
            if (fmt.cfFormat == 3 /* CF_METAFILEPICT */) {
                if (fmt.tymed == 32 /* TYMED_MFPICT */) return S_OK;
                return DV_E_TYMED_;
            }
            return DV_E_FORMATETC_;
        }
        if (fmt.cfFormat == 0) {
            /* wildcard/default presentation format */
            if (fmt.tymed == 0 || (fmt.tymed & (1 | 16 | 32 | 64))) return S_OK;
            return DV_E_TYMED_;
        }
        if ((fmt.cfFormat == 3 /* CF_METAFILEPICT */ && fmt.tymed == 32 /* TYMED_MFPICT */) ||
            (fmt.cfFormat == 2 /* CF_BITMAP */       && fmt.tymed == 16 /* TYMED_GDI */) ||
            (fmt.cfFormat == 8 /* CF_DIB */          && fmt.tymed == 1  /* TYMED_HGLOBAL */) ||
            (fmt.cfFormat == 14 /* CF_ENHMETAFILE */ && fmt.tymed == 64 /* TYMED_ENHMF */))
            return S_OK;
        if (fmt.tymed == 1 /* TYMED_HGLOBAL */) return CACHE_S_FORMATETC_NOTSUPPORTED_;
        return DV_E_TYMED_;
    }

    static bool static_picture_fmt(const GUID &c, WORD *cf, DWORD *tymed)
    {
        static const GUID CLSID_Pic_Meta    = { 0x00000315, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
        static const GUID CLSID_Pic_Dib     = { 0x00000316, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
        static const GUID CLSID_Pic_EnhMeta = { 0x00000319, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
        if (c == CLSID_Pic_Meta)    { *cf = 3;  *tymed = 32; return true; }
        if (c == CLSID_Pic_Dib)     { *cf = 8;  *tymed = 1;  return true; }
        if (c == CLSID_Pic_EnhMeta) { *cf = 14; *tymed = 64; return true; }
        return false;
    }
    bool ensure_static_slot_locked()
    {
        WORD scf = 0; DWORD stym = 0;
        if (!static_picture_fmt(clsid_, &scf, &stym)) return true;
        for (const auto &s : slots_) if (s.conn == 1 && s.fmt.dwAspect == 1 && s.fmt.cfFormat == scf) return true;
        if (!tt::try_vec_grow(slots_, slots_.size() + 1u)) return false;
        CacheSlot cs{};
        cs.conn = 1;
        cs.fmt = { scf, nullptr, 1 /* DVASPECT_CONTENT */, -1, stym };
        cs.advf = 0;
        slots_.insert(slots_.begin(), std::move(cs));
        dirty_ = true;
        return true;
    }

    static bool is_pres_fmt(WORD cf) { return cf == 0 || cf == 2 || cf == 3 || cf == 8 || cf == 14; }
    static bool is_dib_or_bm(WORD cf) { return cf == 2 || cf == 8; }
    /* plays a cached picture into bounds */
    static HRESULT draw_medium(const STGMEDIUM_ &m, HDC hdc, const RECT_ *rc)
    {
        LONG w = rc->right - rc->left, h = rc->bottom - rc->top;
        if (m.tymed == 64 /* TYMED_ENHMF */ && m.u.hEnhMetaFile)
            return api<BOOL (WINAPI *)(HDC, HANDLE, const RECT_ *)>("gdi32", "PlayEnhMetaFile")(hdc, m.u.hEnhMetaFile, rc) ? S_OK : E_FAIL;
        if (m.tymed == 32 /* TYMED_MFPICT */ && m.u.hMetaFilePict) {
            if (tt_GlobalSize(m.u.hMetaFilePict) < sizeof(METAFILEPICT_dc)) return E_FAIL;
            void *p = tt_GlobalLock(m.u.hMetaFilePict);
            if (!p) return E_FAIL;
            METAFILEPICT_dc mfp;
            memcpy(&mfp, p, sizeof mfp);
            tt_GlobalUnlock(m.u.hMetaFilePict);
            int saved = api<int (WINAPI *)(HDC)>("gdi32", "SaveDC")(hdc);
            api<int (WINAPI *)(HDC, int)>("gdi32", "SetMapMode")(hdc, mfp.mm);
            api<BOOL (WINAPI *)(HDC, int, int, void *)>("gdi32", "SetWindowExtEx")(hdc, mfp.xExt, mfp.yExt, nullptr);
            api<BOOL (WINAPI *)(HDC, int, int, void *)>("gdi32", "SetViewportOrgEx")(hdc, rc->left, rc->top, nullptr);
            api<BOOL (WINAPI *)(HDC, int, int, void *)>("gdi32", "SetViewportExtEx")(hdc, w, h, nullptr);
            BOOL ok = api<BOOL (WINAPI *)(HDC, HANDLE)>("gdi32", "PlayMetaFile")(hdc, mfp.hMF);
            api<BOOL (WINAPI *)(HDC, int)>("gdi32", "RestoreDC")(hdc, saved);
            return ok ? S_OK : E_FAIL;
        }
        if (m.tymed == 1 /* TYMED_HGLOBAL: a packed DIB */ && m.u.hGlobal) {
            SIZE_T sz = tt_GlobalSize(m.u.hGlobal);
            const uint8_t *p = (const uint8_t *)tt_GlobalLock(m.u.hGlobal);
            if (!p) return E_FAIL;
            HRESULT hr = E_FAIL;
            uint32_t hsz = 0, ncol = 0, comp = 0;
            int32_t bw = 0, bh = 0;
            uint16_t bpp = 0;
            if (sz >= 40) {
                memcpy(&hsz, p, 4); memcpy(&bw, p + 4, 4); memcpy(&bh, p + 8, 4); memcpy(&bpp, p + 14, 2);
                memcpy(&comp, p + 16, 4); memcpy(&ncol, p + 32, 4);
                if (!ncol && bpp <= 8) ncol = 1u << bpp;
                uint64_t off = (uint64_t)hsz + (comp == 3 /* BI_BITFIELDS */ && hsz == 40 ? 12 : 0) + 4ull * ncol;
                /* the bits must lie inside the block: rows for BI_RGB/BITFIELDS, biSizeImage for RLE */
                uint32_t img = 0; memcpy(&img, p + 20, 4);
                int64_t abs_bh = bh < 0 ? -(int64_t)bh : (int64_t)bh;
                uint64_t stride = ((((uint64_t)(bw > 0 ? bw : 0) * bpp + 31ull) / 32ull) * 4ull);
                uint64_t rows = 0;
                bool rows_ok = bw > 0 && abs_bh > 0 && abs_bh <= INT32_MAX &&
                               tt::checked_mul(stride, (uint64_t)abs_bh, &rows);
                uint64_t bits = (comp == 0 || comp == 3) ? rows : (uint64_t)img;
                if (hsz >= 40 && hsz <= sz && ncol <= 256 && bw > 0 && abs_bh > 0 && abs_bh <= INT32_MAX &&
                    ((comp != 0 && comp != 3) || rows_ok) && bits && off <= sz && bits <= sz - off &&
                    api<int (WINAPI *)(HDC, int, int, int, int, int, int, int, int, const void *, const void *, UINT, DWORD)>
                        ("gdi32", "StretchDIBits")(hdc, rc->left, rc->top, w, h, 0, 0, bw, (int)abs_bh, p + off, p,
                                                   0 /* DIB_RGB_COLORS */, 0x00CC0020 /* SRCCOPY */) != 0)
                    hr = S_OK;
            }
            tt_GlobalUnlock(m.u.hGlobal);
            return hr;
        }
        if (m.tymed == 16 /* TYMED_GDI */ && m.u.hBitmap) {
            BITMAP_dc bm = {};
            if (!api<int (WINAPI *)(HANDLE, int, void *)>("gdi32", "GetObjectW")(m.u.hBitmap, sizeof bm, &bm)) return E_FAIL;
            HDC mem = api<HDC (WINAPI *)(HDC)>("gdi32", "CreateCompatibleDC")(hdc);
            if (!mem) return E_FAIL;
            HANDLE old = api<HANDLE (WINAPI *)(HDC, HANDLE)>("gdi32", "SelectObject")(mem, m.u.hBitmap);
            if (!old) {   /* selected into another DC: no stock 1x1 stretch */
                api<BOOL (WINAPI *)(HDC)>("gdi32", "DeleteDC")(mem);
                return E_FAIL;
            }
            BOOL ok = api<BOOL (WINAPI *)(HDC, int, int, int, int, HDC, int, int, int, int, DWORD)>("gdi32", "StretchBlt")
                (hdc, rc->left, rc->top, w, h, mem, 0, 0, bm.bmWidth, bm.bmHeight, 0x00CC0020);
            api<HANDLE (WINAPI *)(HDC, HANDLE)>("gdi32", "SelectObject")(mem, old);
            api<BOOL (WINAPI *)(HDC)>("gdi32", "DeleteDC")(mem);
            return ok ? S_OK : E_FAIL;
        }
        return OLE_E_BLANK_;
    }

    struct BITMAP_dc {
        LONG bmType, bmWidth, bmHeight, bmWidthBytes;
        WORD bmPlanes, bmBitsPixel;
        void *bmBits;
    };

    static HANDLE dib_from_bitmap(HANDLE hbm)
    {
        if (!hbm) return nullptr;
        BITMAP_dc bm{};
        auto get_obj = api<int (WINAPI *)(HANDLE, int, void *)>("gdi32", "GetObjectW");
        auto create_dc = api<HDC (WINAPI *)(HDC)>("gdi32", "CreateCompatibleDC");
        auto delete_dc = api<BOOL (WINAPI *)(HDC)>("gdi32", "DeleteDC");
        auto get_dibits = api<int (WINAPI *)(HDC, HANDLE, UINT, UINT, void *, void *, UINT)>("gdi32", "GetDIBits");
        if (!get_obj || !create_dc || !delete_dc || !get_dibits) return nullptr;
        if (get_obj(hbm, (int)sizeof(bm), &bm) < (int)(sizeof(LONG) * 4 + sizeof(WORD) * 2)) return nullptr;
        if (bm.bmWidth <= 0 || bm.bmHeight == 0) return nullptr;
        uint32_t abs_h = (uint32_t)(bm.bmHeight < 0 ? -(int64_t)bm.bmHeight : (int64_t)bm.bmHeight);
        WORD bpp = bm.bmBitsPixel <= 1 ? 1 : bm.bmBitsPixel <= 4 ? 4 : bm.bmBitsPixel <= 8 ? 8 :
                   bm.bmBitsPixel <= 16 ? 16 : bm.bmBitsPixel <= 24 ? 24 : 32;
        size_t clr_sz = (bpp <= 8) ? ((size_t)1u << bpp) * 4u : 0u;
        size_t row_bits = 0, stride = 0, pix_sz = 0;
        if (!tt::checked_mul((size_t)(uint32_t)bm.bmWidth, (size_t)bpp, &row_bits)) return nullptr;
        if (row_bits > SIZE_MAX - 31u) return nullptr;
        stride = ((row_bits + 31u) / 32u) * 4u;
        if (!tt::checked_mul(stride, (size_t)abs_h, &pix_sz)) return nullptr;
        size_t hdr_clr = 0, total = 0;
        if (!tt::checked_add(sizeof(BITMAPINFOHEADER_dc), clr_sz, &hdr_clr) ||
            !tt::checked_add(hdr_clr, pix_sz, &total) || pix_sz > (size_t)UINT32_MAX) return nullptr;
        HANDLE hg = tt_GlobalAlloc(0x0042 /* GHND */, total);
        if (!hg) return nullptr;
        uint8_t *p = (uint8_t *)tt_GlobalLock(hg);
        if (!p) { tt_GlobalFree(hg); return nullptr; }
        BITMAPINFOHEADER_dc bih{};
        bih.biSize = sizeof(bih);
        bih.biWidth = bm.bmWidth;
        bih.biHeight = (LONG)abs_h;
        bih.biPlanes = 1;
        bih.biBitCount = bpp;
        bih.biCompression = 0 /* BI_RGB */;
        bih.biSizeImage = (DWORD)pix_sz;
        memcpy(p, &bih, sizeof(bih));
        HDC hdc = create_dc(nullptr);
        int lines = hdc ? get_dibits(hdc, hbm, 0, abs_h, p + sizeof(bih) + clr_sz, p, 0 /* DIB_RGB_COLORS */) : 0;
        if (hdc) delete_dc(hdc);
        tt_GlobalUnlock(hg);
        if (!lines) { tt_GlobalFree(hg); return nullptr; }
        return hg;
    }

    static HANDLE bitmap_from_dib(HANDLE hglob)
    {
        if (!hglob) return nullptr;
        auto create_dc = api<HDC (WINAPI *)(HDC)>("gdi32", "CreateCompatibleDC");
        auto delete_dc = api<BOOL (WINAPI *)(HDC)>("gdi32", "DeleteDC");
        auto create_dib = api<HANDLE (WINAPI *)(HDC, const void *, DWORD, const void *, const void *, UINT)>("gdi32", "CreateDIBitmap");
        if (!create_dc || !delete_dc || !create_dib) return nullptr;
        SIZE_T sz = tt_GlobalSize(hglob);
        if (sz < sizeof(BITMAPINFOHEADER_dc)) return nullptr;
        const uint8_t *p = (const uint8_t *)tt_GlobalLock(hglob);
        if (!p) return nullptr;
        BITMAPINFOHEADER_dc bih{};
        memcpy(&bih, p, sizeof(bih));
        HANDLE hbm = nullptr;
        if (bih.biSize >= sizeof(BITMAPINFOHEADER_dc) && bih.biSize <= sz) {
            size_t clr = 0;
            bool clr_ok = true;
            if (bih.biClrUsed) clr_ok = tt::checked_mul((size_t)bih.biClrUsed, (size_t)4u, &clr);
            else if (bih.biBitCount <= 8) clr = ((size_t)1u << bih.biBitCount) * 4u;
            else if (bih.biCompression == 3 /* BI_BITFIELDS */ && bih.biSize == 40) clr = 12u;
            if (clr_ok && clr <= sz - bih.biSize) {
                HDC hdc = create_dc(nullptr);
                if (hdc) {
                    hbm = create_dib(hdc, p, 4 /* CBM_INIT */, p + bih.biSize + clr, p, 0 /* DIB_RGB_COLORS */);
                    delete_dc(hdc);
                }
            }
        }
        tt_GlobalUnlock(hglob);
        return hbm;
    }

    static bool read_stream_all(IStream *stm, tt::TryBuf &out)
    {
        out = tt::TryBuf();
        if (!tt_probe_com_iface(stm, 5, true)) return false;
        auto *buf = new (std::nothrow) tt::TryBuf();
        if (!buf) return false;
        tt::UnwindUndo buf_u(buf, [](void *p) { delete static_cast<tt::TryBuf *>(p); }, false);
        constexpr size_t kChunk = 65536u;
        uint8_t *chunk = (uint8_t *)tt_heap_alloc(kChunk, false);
        if (!chunk) { buf_u.end(); delete buf; return false; }
        tt::UnwindUndo chunk_u(chunk, tt_heap_free, false);
        bool ok = true;
        for (;;) {
            ULONG got = 0;
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = stm->Read(chunk, (ULONG)kChunk, &got); }
            if (hr < 0 || got > kChunk) { ok = false; break; }
            if (!got) break;
            if (!buf->append(chunk, got)) { ok = false; break; }
            if (hr == S_FALSE) break;
        }
        chunk_u.end();
        tt_heap_free(chunk);
        buf_u.end();
        if (ok) out.swap(*buf);
        delete buf;
        return ok;
    }

    static bool write_stream_all(IStream *stm, const void *buf, size_t len)
    {
        if (!tt_probe_com_iface(stm, 5, true)) return false;
        if (!len) return true;
        size_t cap = len < 65536u ? len : 65536u;
        uint8_t *stage = (uint8_t *)tt_heap_alloc(cap, false);
        if (!stage) return false;
        tt::UnwindUndo stage_u(stage, tt_heap_free);
        const uint8_t *p = (const uint8_t *)buf;
        bool ok = true;
        while (len > 0) {
            ULONG chunk = len > cap ? (ULONG)cap : (ULONG)len;
            memcpy(stage, p, chunk);
            ULONG wr = 0;
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = stm->Write(stage, chunk, &wr); }
            if (hr < 0 || wr != chunk) { ok = false; break; }
            p += chunk;
            len -= chunk;
        }
        stage_u.end();
        tt_heap_free(stage);
        return ok;
    }

    static SIZE_ extent_of_med(const STGMEDIUM_ &med)
    {
        SIZE_ sz = { 0, 0 };
        if (med.tymed == 32 /* TYMED_MFPICT */ && med.u.hMetaFilePict &&
            tt_GlobalSize(med.u.hMetaFilePict) >= sizeof(METAFILEPICT_dc)) {
            void *p = tt_GlobalLock(med.u.hMetaFilePict);
            if (p) {
                METAFILEPICT_dc mfp;
                memcpy(&mfp, p, sizeof mfp);
                tt_GlobalUnlock(med.u.hMetaFilePict);
                if (mfp.xExt > 0 && mfp.yExt > 0) { sz.cx = mfp.xExt; sz.cy = mfp.yExt; }
            }
        }
        return sz;
    }

    static bool load_contents_dib(IStream *stm, MedBox **box_out, SIZE_ *ext_out)
    {
        tt::TryBuf raw;
        if (!read_stream_all(stm, raw) || raw.size() < 14 + sizeof(BITMAPINFOHEADER_dc)) return false;
        const uint8_t *rb = (const uint8_t *)raw.data();
        if (rb[0] != 'B' || rb[1] != 'M') return false;
        size_t dib_sz = raw.size() - 14;
        BITMAPINFOHEADER_dc bih;
        memcpy(&bih, rb + 14, sizeof bih);
        if (bih.biSize < sizeof(BITMAPINFOHEADER_dc) || bih.biSize > dib_sz) return false;
        LONG orig_xppm = bih.biXPelsPerMeter, orig_yppm = bih.biYPelsPerMeter;
        int64_t w = bih.biWidth < 0 ? -(int64_t)bih.biWidth : (int64_t)bih.biWidth;
        int64_t h = bih.biHeight < 0 ? -(int64_t)bih.biHeight : (int64_t)bih.biHeight;
        HDC hdc = api<HDC (WINAPI *)(HWND)>("user32", "GetDC")(nullptr);
        int logpx = hdc ? api<int (WINAPI *)(HDC, int)>("gdi32", "GetDeviceCaps")(hdc, 88 /* LOGPIXELSX */) : 96;
        int logpy = hdc ? api<int (WINAPI *)(HDC, int)>("gdi32", "GetDeviceCaps")(hdc, 90 /* LOGPIXELSY */) : 96;
        if (hdc) api<int (WINAPI *)(HWND, HDC)>("user32", "ReleaseDC")(nullptr, hdc);
        if (logpx <= 0) logpx = 96;
        if (logpy <= 0) logpy = 96;
        auto muldiv = api<int (WINAPI *)(int, int, int)>("kernel32", "MulDiv");
        if (orig_xppm == 0 || orig_yppm == 0) {
            bih.biXPelsPerMeter = muldiv(logpx, 10000, 254);
            bih.biYPelsPerMeter = muldiv(logpy, 10000, 254);
            ext_out->cx = (LONG)((w * 2540) / logpx);
            ext_out->cy = (LONG)((h * 2540) / logpy);
        } else {
            ext_out->cx = orig_xppm > 0 ? (LONG)((w * 100000 + orig_xppm / 2) / orig_xppm) : (LONG)((w * 2540) / logpx);
            ext_out->cy = orig_yppm > 0 ? (LONG)((h * 100000 + orig_yppm / 2) / orig_yppm) : (LONG)((h * 2540) / logpy);
        }
        HANDLE hg = tt_GlobalAlloc(0x0042 /* GHND */, dib_sz);
        if (!hg) return false;
        void *dp = tt_GlobalLock(hg);
        if (!dp) { tt_GlobalFree(hg); return false; }
        memcpy(dp, rb + 14, dib_sz);
        memcpy(dp, &bih, sizeof bih);
        tt_GlobalUnlock(hg);
        STGMEDIUM_ m{};
        m.tymed = 1 /* TYMED_HGLOBAL */;
        m.u.hGlobal = hg;
        *box_out = new (std::nothrow) MedBox{ 1, m };
        if (!*box_out) { release_med_full(m); return false; }
        return true;
    }

    static bool load_contents_metafile(IStream *stm, MedBox **box_out, SIZE_ *ext_out)
    {
        tt::TryBuf raw;
        if (!read_stream_all(stm, raw) || raw.size() <= 22) return false;
        const uint8_t *rb = (const uint8_t *)raw.data();
        uint32_t key = 0;
        memcpy(&key, rb, 4);
        if (key != 0x9AC6CDD7u) return false;
        int16_t left = 0, top = 0, right = 0, bottom = 0;
        uint16_t inch = 0;
        memcpy(&left, rb + 6, 2); memcpy(&top, rb + 8, 2);
        memcpy(&right, rb + 10, 2); memcpy(&bottom, rb + 12, 2);
        memcpy(&inch, rb + 14, 2);
        HANDLE hmf = api<HANDLE (WINAPI *)(UINT, const void *)>("gdi32", "SetMetaFileBitsEx")((UINT)(raw.size() - 22), rb + 22);
        if (!hmf) return false;
        HANDLE hg = tt_GlobalAlloc(0x0042, sizeof(METAFILEPICT_dc));
        if (!hg) { api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteMetaFile")(hmf); return false; }
        void *dp = tt_GlobalLock(hg);
        if (!dp) {
            tt_GlobalFree(hg);
            api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteMetaFile")(hmf);
            return false;
        }
        LONG w = inch ? (LONG)((int64_t)(right - left) * 2540 / inch) : 0;
        LONG h = inch ? (LONG)((int64_t)(bottom - top) * 2540 / inch) : 0;
        METAFILEPICT_dc mfp = { 8 /* MM_ANISOTROPIC */, w, h, hmf };
        memcpy(dp, &mfp, sizeof mfp);
        tt_GlobalUnlock(hg);
        STGMEDIUM_ m{};
        m.tymed = 32;
        m.u.hMetaFilePict = hg;
        *ext_out = { w, h };
        *box_out = new (std::nothrow) MedBox{ 1, m };
        if (!*box_out) { release_med_full(m); return false; }
        return true;
    }

    static bool load_contents_emf(IStream *stm, MedBox **box_out, SIZE_ *ext_out)
    {
        tt::TryBuf raw;
        if (!read_stream_all(stm, raw) || raw.size() < 4) return false;
        const uint8_t *rb = (const uint8_t *)raw.data();
        uint32_t hdr_sz = 0;
        memcpy(&hdr_sz, rb, 4);
        if (hdr_sz < 88 || (size_t)hdr_sz > raw.size() - 4) return false;
        size_t emf_off = 4u + hdr_sz;
        size_t emf_sz = raw.size() - emf_off;
        if (emf_sz < 44) return false;
        HANDLE hemf = api<HANDLE (WINAPI *)(UINT, const void *)>("gdi32", "SetEnhMetaFileBits")((UINT)emf_sz, rb + emf_off);
        if (!hemf) return false;
        STGMEDIUM_ m{};
        m.tymed = 64;
        m.u.hEnhMetaFile = hemf;
        *ext_out = { 0, 0 };
        *box_out = new (std::nothrow) MedBox{ 1, m };
        if (!*box_out) { release_med_full(m); return false; }
        return true;
    }

    static bool load_pres_stream(IStream *stm, FORMATETC_ *fmt_out, DWORD *advf_out, SIZE_ *ext_out, MedBox **box_out)
    {
        *box_out = nullptr;
        tt::TryBuf raw;
        if (!read_stream_all(stm, raw)) return false;
        const uint8_t *rb = (const uint8_t *)raw.data();
        size_t pos = 0;
        auto rd32 = [&](uint32_t &v) -> bool {
            if (raw.size() - pos < 4) return false;
            memcpy(&v, rb + pos, 4);
            pos += 4;
            return true;
        };
        uint32_t cf_len = 0;
        if (!rd32(cf_len)) return false;
        WORD cf = 0;
        if (cf_len == 0xFFFFFFFFu) {
            uint32_t cfv = 0;
            if (!rd32(cfv)) return false;
            cf = (WORD)cfv;
        } else if (cf_len == 0) {
            cf = 0;
        } else {
            if (cf_len > raw.size() - pos) return false;
            pos += cf_len;
        }
        uint32_t td_sz = 0;
        if (!rd32(td_sz) || td_sz < 4 || (size_t)(td_sz - 4) > raw.size() - pos) return false;
        pos += (size_t)(td_sz - 4);
        uint32_t aspect = 0, lidx = 0, advf = 0, rsv = 0, w = 0, h = 0, data_sz = 0;
        if (!rd32(aspect) || !rd32(lidx) || !rd32(advf)) return false;
        if (cf == 0) {
            *fmt_out = { 0, nullptr, aspect, (LONG)lidx, 1 /* TYMED_HGLOBAL */ };
            *advf_out = advf;
            *ext_out = { 0, 0 };
            return true;
        }
        if (!rd32(rsv) || !rd32(w) || !rd32(h) || !rd32(data_sz))
            return false;
        if ((size_t)data_sz > raw.size() - pos) return false;
        const uint8_t *payload = rb + pos;
        DWORD tymed = (cf == 3) ? 32u : (cf == 14) ? 64u : (cf == 2) ? 16u : 1u;
        if (data_sz == 0) {
            *fmt_out = { cf, nullptr, aspect, (LONG)lidx, tymed };
            *advf_out = advf;
            *ext_out = { (LONG)w, (LONG)h };
            return true;
        }

        STGMEDIUM_ m{};
        if (cf == 3 /* CF_METAFILEPICT */) {
            HANDLE hmf = api<HANDLE (WINAPI *)(UINT, const void *)>("gdi32", "SetMetaFileBitsEx")(data_sz, payload);
            if (!hmf) return false;
            HANDLE hg = tt_GlobalAlloc(0x0042, sizeof(METAFILEPICT_dc));
            if (!hg) { api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteMetaFile")(hmf); return false; }
            void *dp = tt_GlobalLock(hg);
            if (!dp) {
                tt_GlobalFree(hg);
                api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteMetaFile")(hmf);
                return false;
            }
            METAFILEPICT_dc mfp = { 8 /* MM_ANISOTROPIC */, (LONG)w, (LONG)h, hmf };
            memcpy(dp, &mfp, sizeof mfp);
            tt_GlobalUnlock(hg);
            m.tymed = 32;
            m.u.hMetaFilePict = hg;
        } else if (cf == 14 /* CF_ENHMETAFILE */) {
            /* Windows keeps an EMF presentation as Windows-metafile bits; EMF bits (" EMF") load as they are */
            bool emf_bits = data_sz >= 44 && payload[0] == 1 && !payload[1] && !payload[2] && !payload[3] && !memcmp(payload + 40, " EMF", 4);
            HANDLE hemf = emf_bits ? api<HANDLE (WINAPI *)(UINT, const void *)>("gdi32", "SetEnhMetaFileBits")(data_sz, payload)
                                   : api<HANDLE (WINAPI *)(UINT, const void *, HDC, const void *)>("gdi32", "SetWinMetaFileBits")(data_sz, payload, nullptr, nullptr);
            if (!hemf) return false;
            m.tymed = 64;
            m.u.hEnhMetaFile = hemf;
        } else {
            HANDLE hg = tt_GlobalAlloc(0x0042, data_sz);
            if (!hg) return false;
            void *dp = tt_GlobalLock(hg);
            if (!dp) {
                tt_GlobalFree(hg);
                return false;
            }
            memcpy(dp, payload, data_sz);
            tt_GlobalUnlock(hg);
            m.tymed = 1;
            m.u.hGlobal = hg;
        }
        *fmt_out = { cf, nullptr, aspect, (LONG)lidx, tymed };
        *advf_out = advf;
        *ext_out = { (LONG)w, (LONG)h };
        *box_out = new (std::nothrow) MedBox{ 1, m };
        if (!*box_out) { release_med_full(m); return false; }
        return true;
    }

    static bool extract_med_bytes(const STGMEDIUM_ &med, tt::TryBuf &out, SIZE_ &ext)
    {
        out = tt::TryBuf();
        if (med.tymed == 32 /* TYMED_MFPICT */ && med.u.hMetaFilePict) {
            if (tt_GlobalSize(med.u.hMetaFilePict) < sizeof(METAFILEPICT_dc))
                return false;
            void *p = tt_GlobalLock(med.u.hMetaFilePict);
            if (!p) return false;
            METAFILEPICT_dc mfp;
            memcpy(&mfp, p, sizeof mfp);
            tt_GlobalUnlock(med.u.hMetaFilePict);
            if (!mfp.hMF) return false;
            if (mfp.xExt > 0 && mfp.yExt > 0) { ext.cx = mfp.xExt; ext.cy = mfp.yExt; }
            UINT sz = api<UINT (WINAPI *)(HANDLE, UINT, void *)>("gdi32", "GetMetaFileBitsEx")(mfp.hMF, 0, nullptr);
            if (!sz) return false;
            uint8_t *tmp = (uint8_t *)malloc(sz);
            if (!tmp) return false;
            bool ok = api<UINT (WINAPI *)(HANDLE, UINT, void *)>("gdi32", "GetMetaFileBitsEx")(mfp.hMF, sz, tmp) == sz && out.append(tmp, sz);
            free(tmp);
            return ok;
        }
        if (med.tymed == 64 /* TYMED_ENHMF */ && med.u.hEnhMetaFile) {
            UINT sz = api<UINT (WINAPI *)(HANDLE, UINT, void *)>("gdi32", "GetEnhMetaFileBits")(med.u.hEnhMetaFile, 0, nullptr);
            if (!sz) return false;
            uint8_t *tmp = (uint8_t *)malloc(sz);
            if (!tmp) return false;
            bool ok = api<UINT (WINAPI *)(HANDLE, UINT, void *)>("gdi32", "GetEnhMetaFileBits")(med.u.hEnhMetaFile, sz, tmp) == sz && out.append(tmp, sz);
            free(tmp);
            return ok;
        }
        if (med.tymed == 1 /* TYMED_HGLOBAL */ && med.u.hGlobal) {
            SIZE_T sz = tt_GlobalSize(med.u.hGlobal);
            void *p = tt_GlobalLock(med.u.hGlobal);
            if (!p && sz) return false;
            bool ok = !sz || out.append(p, sz);
            if (p) tt_GlobalUnlock(med.u.hGlobal);
            return ok;
        }
        return false;
    }

    /* Reload a discarded slot on demand from stg_ (caller does NOT hold lock_) */
    WINAPI MedBox *ensure_slot_box(DWORD aspect, WORD cf_filter, SIZE_ *ext_out)
    {
        UnkBox *stg_box = nullptr;
        std::u16string sname;
        bool is_contents = false;
        WORD slot_cf = 0;
        DWORD slot_conn = 0;
        SIZE_ got_ext = { 0, 0 };
        MedBox *cached = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            for (const auto &s : slots_) {
                if (!(s.fmt.dwAspect & aspect)) continue;
                if (cf_filter && s.fmt.cfFormat != cf_filter && !(is_dib_or_bm(s.fmt.cfFormat) && is_dib_or_bm(cf_filter))) continue;
                if (s.box) {
                    s.box->add_ref();
                    got_ext = s.extent;
                    cached = s.box;
                    break;
                }
                if (stg_ && !s.stream_name.empty()) {
                    stg_box = stg_;
                    stg_box->pin();
                    sname = s.stream_name;
                    is_contents = s.is_contents;
                    slot_cf = s.fmt.cfFormat;
                    slot_conn = s.conn;
                    break;
                }
            }
        }
        if (cached) { if (ext_out) *ext_out = got_ext; return cached; }
        if (!stg_box) return nullptr;
        tt::SelfPin<DataCacheInner> pin(&inner_);
        tt::CallRefs refs;
        refs.hold(stg_box, [](void *p) { static_cast<UnkBox *>(p)->release(); });
        IStorage *stg_ref = static_cast<IStorage *>(stg_box->ptr);
        WCHAR *gname = nullptr;
        if (tt_probe_com_iface(stg_ref, 5, true))
            gname = guest_wstr_alloc((const WCHAR *)sname.c_str(), sname.size());
        std::u16string().swap(sname);
        IStream *stm = nullptr;
        MedBox *nb = nullptr;
        SIZE_ ext = { 0, 0 };
        HRESULT ohr = E_FAIL;
        if (gname) {
            refs.hold(gname, tt_heap_free);
            { tt::AppCall app; ohr = stg_ref->OpenStream(gname, nullptr, 0x10 /* STGM_READ | STGM_SHARE_EXCLUSIVE */, 0, &stm); }
            refs.undo(gname);
        }
        if (ohr >= 0 && stm) {
            refs.hold(stm, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            if (is_contents) {
                if (slot_cf == 8) load_contents_dib(stm, &nb, &ext);
                else if (slot_cf == 3) load_contents_metafile(stm, &nb, &ext);
                else if (slot_cf == 14) load_contents_emf(stm, &nb, &ext);
            } else {
                FORMATETC_ tmpf{}; DWORD tmpa = 0;
                load_pres_stream(stm, &tmpf, &tmpa, &ext, &nb);
            }
            if (nb) refs.hold(nb, [](void *p) { static_cast<MedBox *>(p)->release(); });
            refs.undo(stm);
        }
        refs.undo(stg_box);
        if (!nb) return nullptr;
        MedBox *ret = nullptr;
        MedBox *adopted = nullptr;
        SIZE_ ret_ext = { 0, 0 };
        {
            tt::SysvScopedLock l(lock_);
            for (auto &s : slots_) {
                if (s.conn == slot_conn) {
                    if (!s.box) {
                        s.box = nb;
                        s.extent = ext;
                        adopted = nb;
                        nb = nullptr;
                    }
                    ret = s.box;
                    ret->add_ref();
                    ret_ext = s.extent;
                    break;
                }
            }
        }
        if (adopted) refs.give(adopted);
        if (ret && ext_out) *ext_out = ret_ext;
        return ret;
    }

    void notify_view(DWORD aspect)
    {
        UnkBox *sb = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (view_sink_ && (view_aspects_ & aspect)) {
                sb = view_sink_;
                sb->pin();
            }
        }
        if (sb) {
            tt::UnwindUndo sb_u(sb, [](void *p) { static_cast<UnkBox *>(p)->release(); });
            if (tt_probe_com_iface(sb->ptr, 5, true)) { tt::AppCall app; static_cast<IAdviseSink_ *>(sb->ptr)->OnViewChange(aspect, -1); }
            sb_u.end();
            sb->release();
        }
    }

    HRESULT WINAPI __attribute__((no_stack_protector)) inner_qi(const GUID &iid, void **out)
    {
        if (!out || !poke_ptr_nc(out, nullptr)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID giid;
        if (!piid || !tt_probe_read_guid(piid, &giid)) return E_POINTER;
        if (giid == IID_IUnknown_e) {
            if (outer_) {
                inner_.AddRef();
                if (!poke_ptr_nc(out, &inner_)) { inner_.Release(); return E_POINTER; }
                return S_OK;
            }
            AddRef();
            if (!poke_ptr_nc(out, static_cast<IOleCache2_ *>(this))) { Release(); return E_POINTER; }
            return S_OK;
        }
        void *iface = nullptr;
        if (giid == IID_IOleCache_e || giid == IID_IOleCache2_e) iface = static_cast<IOleCache2_ *>(this);
        else if (giid == IID_IDataObject_e) iface = static_cast<IDataObject_ *>(this);
        else if (giid == IID_IViewObject_e || giid == IID_IViewObject2_e) iface = static_cast<IViewObject2_ *>(this);
        else if (giid == IID_IPersist_e || giid == IID_IPersistStorage_e) iface = static_cast<IPersistStorage_ *>(this);
        else if (giid == IID_IOleCacheControl_e) iface = static_cast<IOleCacheControl_ *>(this);
        if (iface) {
            AddRef();
            if (!poke_ptr_nc(out, iface)) { Release(); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG inner_addref() { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG inner_release() { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }

public:
    explicit DataCache(const GUID &c, tt::IUnknown *outer = nullptr) : outer_(outer), clsid_(c)
    {
        inner_.o = this;
        sink_.o = this;
        ensure_static_slot_locked();
    }
    ~DataCache()
    {
        OnStop();
        for (auto &s : slots_) if (s.box) s.box->release();
        if (stg_) stg_->release();
        if (view_sink_) view_sink_->release();
        pthread_mutex_destroy(&lock_);
    }

    tt::IUnknown *inner_unk() { return &inner_; }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!outer_) return inner_qi(iid, out);
        if (!tt_probe_com_iface(outer_, 3, true)) return E_UNEXPECTED_;
        HRESULT hr = E_NOINTERFACE;
        { tt::AppCall app; hr = outer_->QueryInterface(iid, out); }
        return hr;
    }
    ULONG WINAPI AddRef() override
    {
        if (!outer_) return inner_addref();
        if (!tt_probe_com_iface(outer_, 3, true)) return 0;
        ULONG r = 0;
        { tt::AppCall app; r = outer_->AddRef(); }
        return r;
    }
    ULONG WINAPI Release() override
    {
        if (!outer_) return inner_release();
        if (!tt_probe_com_iface(outer_, 3, true)) return 0;
        ULONG r = 0;
        { tt::AppCall app; r = outer_->Release(); }
        return r;
    }

    /* IOleCache / IOleCache2 */
    HRESULT WINAPI Cache(FORMATETC_ *fmt, DWORD advf, DWORD *conn) override
    {
        if (!fmt || !tt_mem_readable(fmt, sizeof(*fmt))) return E_INVALIDARG;
        if (conn && !tt_mem_writable(conn, sizeof(*conn))) return E_INVALIDARG;
        if (conn) *conn = 0;
        HRESULT vhr = validate_cache_fmt(*fmt);
        if (vhr < 0) return vhr;
        tt::SelfPin<DataCacheInner> pin(&inner_);
        DWORD new_conn = 0;
        UnkBox *run_box = nullptr;
        FORMATETC_ reg_fmt = *fmt;
        reg_fmt.ptd = nullptr;
        if (reg_fmt.cfFormat == 2 /* CF_BITMAP */) {
            reg_fmt.cfFormat = 8 /* CF_DIB */;
            reg_fmt.tymed = 1 /* TYMED_HGLOBAL */;
        } else if (reg_fmt.cfFormat == 0 && reg_fmt.dwAspect == 4 /* DVASPECT_ICON */) {
            reg_fmt.cfFormat = 3 /* CF_METAFILEPICT */;
            reg_fmt.tymed = 32 /* TYMED_MFPICT */;
        }
        {
            tt::SysvScopedLock l(lock_);
            WORD scf = 0; DWORD stym = 0;
            if (static_picture_fmt(clsid_, &scf, &stym)) {
                if (reg_fmt.dwAspect == 1 /* DVASPECT_CONTENT */) {
                    if (reg_fmt.cfFormat != scf && reg_fmt.cfFormat != 0) return DV_E_FORMATETC_;
                } else if (reg_fmt.dwAspect != 4 /* DVASPECT_ICON */) {
                    return DV_E_FORMATETC_;
                }
            }
            bool same = false;
            DWORD same_conn = 0;
            for (auto &s : slots_) {
                bool cf_match = (s.fmt.cfFormat == reg_fmt.cfFormat) ||
                                (is_dib_or_bm(s.fmt.cfFormat) && is_dib_or_bm(reg_fmt.cfFormat)) ||
                                (reg_fmt.cfFormat == 0 && is_pres_fmt(s.fmt.cfFormat)) ||
                                (s.fmt.cfFormat == 0 && is_pres_fmt(reg_fmt.cfFormat));
                if (cf_match && s.fmt.dwAspect == reg_fmt.dwAspect && s.fmt.lindex == reg_fmt.lindex) {
                    same = true;
                    same_conn = s.conn;
                    break;
                }
            }
            if (same) {
                new_conn = same_conn;
                vhr = CACHE_S_SAMECACHE_;
            } else {
                if (!tt::try_vec_grow(slots_, slots_.size() + 1u)) return E_OUTOFMEMORY;
                new_conn = next_conn_++;
                CacheSlot cs{};
                cs.conn = new_conn;
                cs.fmt = reg_fmt;
                cs.advf = advf;
                slots_.push_back(std::move(cs));
                dirty_ = true;
                if (running_data_ && !(advf & 0x08 /* ADVFCACHE_NOHANDLER */)) {
                    run_box = running_data_;
                    run_box->pin();
                }
            }
        }
        if (run_box) {
            tt::UnwindUndo rb_u(run_box, [](void *p) { static_cast<UnkBox *>(p)->release(); });
            IDataObject_ *run_d = static_cast<IDataObject_ *>(run_box->ptr);
            DWORD dconn = 0;
            HRESULT dhr = E_FAIL;
            if (tt_probe_com_iface(run_d, 10, true)) { tt::AppCall app; dhr = run_d->DAdvise(&reg_fmt, advf, &sink_, &dconn); }
            if (dhr >= 0) {
                bool installed = false;
                {
                    tt::SysvScopedLock l(lock_);
                    if (running_data_ == run_box) {
                        for (auto &s : slots_) {
                            if (s.conn == new_conn && !s.dadvise_conn) {
                                s.dadvise_conn = dconn;
                                installed = true;
                                break;
                            }
                        }
                    }
                }
                if (!installed && tt_probe_com_iface(run_d, 11, true)) { tt::AppCall app; run_d->DUnadvise(dconn); }
            }
            rb_u.end();
            run_box->release();
        }
        if (conn && !probe_poke_val(conn, new_conn)) return E_POINTER;
        return vhr;
    }
    HRESULT WINAPI Uncache(DWORD conn) override
    {
        MedBox *drop = nullptr;
        UnkBox *run_box = nullptr;
        DWORD dconn = 0;
        bool found = false;
        {
            tt::SysvScopedLock l(lock_);
            for (size_t i = 0; i < slots_.size(); i++) {
                if (slots_[i].conn == conn) {
                    drop = slots_[i].box;
                    dconn = slots_[i].dadvise_conn;
                    if (dconn && running_data_) { run_box = running_data_; run_box->pin(); }
                    slots_.erase(slots_.begin() + (long)i);
                    dirty_ = true;
                    found = true;
                    break;
                }
            }
        }
        if (!found) return OLE_E_NOCONNECTION_;
        tt::CallRefs refs;
        if (drop) refs.hold(drop, [](void *p) { static_cast<MedBox *>(p)->release(); });
        if (run_box) {
            refs.hold(run_box, [](void *p) { static_cast<UnkBox *>(p)->release(); });
            IDataObject_ *run_d = static_cast<IDataObject_ *>(run_box->ptr);
            if (tt_probe_com_iface(run_d, 11, true)) { tt::AppCall app; run_d->DUnadvise(dconn); }
        }
        return S_OK;
    }
    HRESULT WINAPI EnumCache(IEnumSTATDATA_ **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        std::vector<STATDATA_> v;
        {
            tt::SysvScopedLock l(lock_);
            size_t need = slots_.size();
            for (const auto &s : slots_) if (s.fmt.cfFormat == 8 /* CF_DIB */) need++;
            if (!tt::try_vec_grow(v, need)) return E_OUTOFMEMORY;
            for (const auto &s : slots_) {
                STATDATA_ sd{};
                sd.formatetc = s.fmt;
                sd.advf = s.advf;
                sd.dwConnection = s.conn;
                v.push_back(sd);
                if (s.fmt.cfFormat == 8 /* CF_DIB */) {
                    STATDATA_ bm{};
                    bm.formatetc = { 2 /* CF_BITMAP */, nullptr, s.fmt.dwAspect, s.fmt.lindex, 16 /* TYMED_GDI */ };
                    bm.advf = s.advf;
                    bm.dwConnection = s.conn;
                    v.push_back(bm);
                }
            }
        }
        auto *en = new (std::nothrow) EnumStatData(std::move(v));
        if (!en) return E_OUTOFMEMORY;
        IEnumSTATDATA_ *iface = en;
        if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) { en->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI InitCache(IDataObject_ *d) override { return UpdateCache(d, 0x7FFFFFFEu /* UPDFCACHE_ALLBUTNODATACACHE */, nullptr); }
    HRESULT WINAPI SetData(FORMATETC_ *fmt, STGMEDIUM_ *med, BOOL release) override
    {
        if (!fmt || !med) return E_INVALIDARG;
        FORMATETC_ flocal{};
        STGMEDIUM_ mlocal{};
        if (!tt_probe_peek_copy(&flocal, fmt, sizeof flocal) ||
            !tt_probe_peek_copy(&mlocal, med, sizeof mlocal))
            return E_INVALIDARG;
        tt::SelfPin<DataCacheInner> pin(&inner_);
        MedBox *drop = nullptr;
        bool matched = false;
        SIZE_ ext = extent_of_med(mlocal);
        {
            tt::SysvScopedLock l(lock_);
            for (auto &s : slots_) {
                bool cf_match = (s.fmt.cfFormat == flocal.cfFormat) ||
                                (is_dib_or_bm(s.fmt.cfFormat) && is_dib_or_bm(flocal.cfFormat)) ||
                                (s.fmt.cfFormat == 0 && is_pres_fmt(flocal.cfFormat));
                if (cf_match && s.fmt.dwAspect == flocal.dwAspect) { matched = true; break; }
            }
        }
        if (!matched) return OLE_E_BLANK_;
        STGMEDIUM_ stored{};
        bool converted_dib = false;
        if (flocal.cfFormat == 2 /* CF_BITMAP */ && mlocal.tymed == 16 /* TYMED_GDI */ && mlocal.u.hBitmap) {
            HANDLE dib = dib_from_bitmap(mlocal.u.hBitmap);
            if (dib) {
                stored.tymed = 1 /* TYMED_HGLOBAL */;
                stored.u.hGlobal = dib;
                converted_dib = true;
            }
        }
        if (!stored.tymed) {
            if (!release) {
                if (!copy_med(mlocal, stored)) return E_OUTOFMEMORY;
            } else {
                stored = mlocal;
            }
        }
        MedBox *nb = new (std::nothrow) MedBox{ 1, stored };
        if (!nb) {
            if (!release || converted_dib) release_med_full(stored);
            return E_OUTOFMEMORY;
        }
        matched = false;
        {
            tt::SysvScopedLock l(lock_);
            for (auto &s : slots_) {
                bool cf_match = (s.fmt.cfFormat == flocal.cfFormat) ||
                                (is_dib_or_bm(s.fmt.cfFormat) && is_dib_or_bm(flocal.cfFormat)) ||
                                (s.fmt.cfFormat == 0 && is_pres_fmt(flocal.cfFormat));
                if (cf_match && s.fmt.dwAspect == flocal.dwAspect) {
                    if (s.fmt.cfFormat == 0 && flocal.cfFormat) {
                        s.fmt.cfFormat = (flocal.cfFormat == 2) ? 8 : flocal.cfFormat;
                        s.fmt.tymed = (flocal.cfFormat == 2) ? 1 : flocal.tymed;
                    }
                    drop = s.box;
                    s.box = nb;
                    if (ext.cx || ext.cy) s.extent = ext;
                    dirty_ = true;
                    matched = true;
                    break;
                }
            }
        }
        if (!matched) { if (release && !converted_dib) delete nb; else nb->release(); return OLE_E_BLANK_; }
        if (drop) {
            tt::UnwindUndo drop_u(drop, [](void *p) { static_cast<MedBox *>(p)->release(); });
            if (release && converted_dib) {
                release_med_full(mlocal);
                STGMEDIUM_ zm{};
                (void)tt_probe_poke_copy(med, &zm, sizeof zm);
            }
            drop_u.end();
            drop->release();
        } else if (release && converted_dib) {
            release_med_full(mlocal);
            STGMEDIUM_ zm{};
            (void)tt_probe_poke_copy(med, &zm, sizeof zm);
        }
        notify_view(flocal.dwAspect);
        return S_OK;
    }
    HRESULT WINAPI UpdateCache(IDataObject_ *d, DWORD grfUpdf, void *) override
    {
        if (!d || !tt_probe_com_iface(d, 4, true)) return E_INVALIDARG;
        tt::SelfPin<DataCacheInner> pin(&inner_);
        struct SnapSlot { DWORD conn; FORMATETC_ fmt; DWORD advf; bool has_data; };
        struct UpdateWork {
            std::vector<SnapSlot> snap;
            std::vector<MedBox *> drops;
            static void drain(void *p)
            {
                auto *w = static_cast<UpdateWork *>(p);
                if (!w) return;
                if (!tt_unwind_ending) {
                    tt::UnwindUndo retry(w, drain);
                    while (!w->drops.empty()) {
                        MedBox *dm = w->drops.back();
                        w->drops.pop_back();
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        if (dm) dm->release();
                    }
                    retry.end();
                }
                delete w;
            }
        };
        auto *uw = new (std::nothrow) UpdateWork();
        if (!uw) return E_OUTOFMEMORY;
        tt::CallRefs refs;
        refs.hold(uw, UpdateWork::drain);
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(uw->snap, slots_.size()) || !tt::try_vec_grow(uw->drops, slots_.size()))
                return E_OUTOFMEMORY;
            for (const auto &s : slots_) uw->snap.push_back({ s.conn, s.fmt, s.advf, s.box != nullptr });
        }
        if (uw->snap.empty()) return S_OK;
        /* UPDFCACHE flags: NODATACACHE=0x1, ONSAVECACHE=0x2, ONSTOPCACHE=0x4, NORMALCACHE=0x8, IFBLANK=0x10, ONLYIFBLANK=0x80000000 */
        bool any = false;
        bool had_nonblank_kept = false;
        DWORD changed_aspects = 0;
        for (auto &it : uw->snap) {
            bool is_nodata = (it.advf & 0x1u /* ADVF_NODATA */) != 0;
            bool is_all = (grfUpdf & 0x7FFFFFFEu) == 0x7FFFFFFEu;
            bool is_ifblank = (grfUpdf & 0x80000000u) != 0 || ((grfUpdf & 0x10u) != 0 && !is_all);
            if (is_nodata) {
                if (!(grfUpdf & 0x1u /* UPDFCACHE_NODATACACHE */)) continue;
            } else if (grfUpdf && !(grfUpdf & (0x8u | 0x10u | 0x2u | 0x4u))) {
                continue;
            }
            if (is_ifblank && it.has_data) { had_nonblank_kept = true; continue; }
            STGMEDIUM_ m{};
            FORMATETC_ f = it.fmt;
            WORD got_cf = f.cfFormat;
            DWORD got_tymed = f.tymed;
            bool ok = false;
            if (f.cfFormat == 0) {
                static const struct { WORD cf; DWORD ty; } probes[] = {
                    { 3 /* CF_METAFILEPICT */, 32 },
                    { 14 /* CF_ENHMETAFILE */, 64 },
                    { 8 /* CF_DIB */, 1 },
                    { 2 /* CF_BITMAP */, 16 },
                };
                for (const auto &pr : probes) {
                    FORMATETC_ pf = f;
                    pf.cfFormat = pr.cf;
                    pf.tymed = pr.ty;
                    m = {};
                    HRESULT ghr = E_FAIL;
                    { tt::AppCall app; ghr = d->GetData(&pf, &m); }
                    if (ghr == S_OK && m.tymed != 0) {
                        got_cf = pr.cf;
                        got_tymed = m.tymed;
                        if (got_cf == 2 && m.tymed == 16 && m.u.hBitmap) {
                            HANDLE dib = dib_from_bitmap(m.u.hBitmap);
                            if (dib) {
                                release_med_full(m);
                                m = {};
                                m.tymed = 1;
                                m.u.hGlobal = dib;
                                got_cf = 8;
                                got_tymed = 1;
                            }
                        }
                        ok = true;
                        break;
                    }
                }
            } else {
                if (!f.tymed) f.tymed = 1;
                HRESULT ghr = E_FAIL;
                { tt::AppCall app; ghr = d->GetData(&f, &m); }
                if (ghr == S_OK && m.tymed != 0) {
                    got_cf = f.cfFormat;
                    got_tymed = m.tymed;
                    ok = true;
                } else if (f.cfFormat == 14 /* CF_ENHMETAFILE */) {
                    /* Win11: an EMF cache slot can also update from CF_METAFILEPICT via SetWinMetaFileBits */
                    FORMATETC_ mf = f;
                    mf.cfFormat = 3 /* CF_METAFILEPICT */;
                    mf.tymed = 32 /* TYMED_MFPICT */;
                    STGMEDIUM_ wm{};
                    HRESULT mhr = E_FAIL;
                    { tt::AppCall app; mhr = d->GetData(&mf, &wm); }
                    if (mhr == S_OK && wm.tymed == 32 && wm.u.hMetaFilePict) {
                        tt::TryBuf wbits;
                        SIZE_ wext = { 0, 0 };
                        if (extract_med_bytes(wm, wbits, wext) && wbits.size()) {
                            HANDLE hemf = api<HANDLE (WINAPI *)(UINT, const void *, HDC, const void *)>("gdi32", "SetWinMetaFileBits")(
                                (UINT)wbits.size(), wbits.data(), nullptr, nullptr);
                            if (hemf) {
                                m.tymed = 64;
                                m.u.hEnhMetaFile = hemf;
                                got_cf = 14;
                                got_tymed = 64;
                                ok = true;
                            }
                        }
                        release_med_full(wm);
                    }
                }
            }
            if (ok) {
                SIZE_ ext = extent_of_med(m);
                MedBox *nb = new (std::nothrow) MedBox{ 1, m };
                if (!nb) {
                    release_med_full(m);
                    refs.undo(uw);
                    if (changed_aspects) notify_view(changed_aspects);
                    return E_OUTOFMEMORY;
                }
                bool placed = false;
                bool drop_oom = false;
                {
                    tt::SysvScopedLock l(lock_);
                    for (auto &s : slots_) {
                        if (s.conn == it.conn) {
                            if (s.box && !tt::try_vec_grow(uw->drops, uw->drops.size() + 1u)) {
                                drop_oom = true;
                                break;
                            }
                            if (s.fmt.cfFormat == 0 && got_cf != 0) {
                                s.fmt.cfFormat = got_cf;
                                s.fmt.tymed = got_tymed;
                            }
                            if (s.box) uw->drops.push_back(s.box);
                            s.box = nb;
                            if (ext.cx || ext.cy) s.extent = ext;
                            dirty_ = true;
                            placed = true;
                            any = true;
                            changed_aspects |= s.fmt.dwAspect;
                            break;
                        }
                    }
                }
                if (drop_oom) {
                    nb->release();
                    refs.undo(uw);
                    if (changed_aspects) notify_view(changed_aspects);
                    return E_OUTOFMEMORY;
                }
                if (!placed) {
                    if (tt::try_vec_grow(uw->drops, uw->drops.size() + 1u)) uw->drops.push_back(nb);
                    else nb->release();
                }
            }
        }
        refs.undo(uw);
        if (changed_aspects) notify_view(changed_aspects);
        return (any || had_nonblank_kept) ? S_OK : CACHE_E_NOCACHE_UPDATED_;
    }
    HRESULT WINAPI DiscardCache(DWORD opts) override
    {
        for (;;) {
            MedBox *sbo[16];
            size_t n = 0;
            bool more = false;
            {
                tt::SysvScopedLock l(lock_);
                if (opts == 0 /* DISCARDCACHE_SAVEIFDIRTY */ && !stg_) return (HRESULT)0x80040012; /* OLE_E_NOSTORAGE */
                for (auto &s : slots_) {
                    if (s.box) {
                        if (n == 16u) { more = true; break; }
                        sbo[n++] = s.box;
                        s.box = nullptr;
                    }
                }
            }
            for (size_t i = 0; i < n; i++) sbo[i]->release();
            if (!more) break;
        }
        return S_OK;
    }

    /* IDataObject */
    HRESULT WINAPI GetData(FORMATETC_ *fmt, STGMEDIUM_ *med) override
    {
        if (!fmt || !med || !tt_mem_readable(fmt, sizeof *fmt) || !tt_mem_writable(med, sizeof *med)) return E_INVALIDARG;
        FORMATETC_ f{};
        if (!tt_probe_peek_copy(&f, fmt, sizeof f)) return E_INVALIDARG;
        STGMEDIUM_ zm{};
        if (!tt_probe_poke_copy(med, &zm, sizeof zm)) return E_INVALIDARG;
        if (f.cfFormat == 0) {
            tt::SysvScopedLock l(lock_);
            for (const auto &s : slots_) {
                if ((s.fmt.dwAspect & f.dwAspect) && s.box && s.fmt.cfFormat != 0)
                    return DV_E_CLIPFORMAT_;
            }
            return OLE_E_BLANK_;
        }
        MedBox *found = ensure_slot_box(f.dwAspect, f.cfFormat, nullptr);
        if (!found) return OLE_E_BLANK_;
        tt::UnwindUndo found_u(found, [](void *p) { static_cast<MedBox *>(p)->release(); });
        STGMEDIUM_ out_med{};
        bool ok = false;
        if (f.cfFormat == 2 /* CF_BITMAP */ && found->med.tymed == 1 /* TYMED_HGLOBAL */) {
            HANDLE hbm = bitmap_from_dib(found->med.u.hGlobal);
            if (hbm) { out_med.tymed = 16 /* TYMED_GDI */; out_med.u.hBitmap = hbm; ok = true; }
        } else if (f.cfFormat == 8 /* CF_DIB */ && found->med.tymed == 16 /* TYMED_GDI */) {
            HANDLE hg = dib_from_bitmap(found->med.u.hBitmap);
            if (hg) { out_med.tymed = 1 /* TYMED_HGLOBAL */; out_med.u.hGlobal = hg; ok = true; }
        } else {
            ok = copy_med(found->med, out_med);
        }
        if (!ok) {
            found_u.end();
            found->release();
            return E_OUTOFMEMORY;
        }
        if (!tt_mem_writable(med, sizeof *med) || !tt_probe_poke_copy(med, &out_med, sizeof out_med)) {
            release_med_full(out_med);
            found_u.end();
            found->release();
            return E_POINTER;
        }
        found_u.end();
        found->release();
        return S_OK;
    }
    HRESULT WINAPI GetDataHere(FORMATETC_ *fmt, STGMEDIUM_ *med) override
    {
        if (!fmt || !med || !tt_mem_readable(fmt, sizeof *fmt) || !tt_mem_writable(med, sizeof *med)) return E_INVALIDARG;
        FORMATETC_ flocal{};
        STGMEDIUM_ mlocal{};
        if (!tt_probe_peek_copy(&flocal, fmt, sizeof flocal) ||
            !tt_probe_peek_copy(&mlocal, med, sizeof mlocal))
            return E_INVALIDARG;
        if (mlocal.tymed != 1 /* TYMED_HGLOBAL */) return DV_E_TYMED_;
        if (!mlocal.u.hGlobal) return E_INVALIDARG;
        STGMEDIUM_ tmp = {};
        HRESULT hr = GetData(&flocal, &tmp);
        if (hr < 0) return hr;
        if (tmp.tymed != 1 /* TYMED_HGLOBAL */ || !tmp.u.hGlobal) {
            release_med_full(tmp);
            return DV_E_TYMED_;
        }
        SIZE_T src_sz = tt_GlobalSize(tmp.u.hGlobal);
        void *src_p = tt_GlobalLock(tmp.u.hGlobal);
        if (!src_p) { release_med_full(tmp); return E_OUTOFMEMORY; }
        HANDLE dst_h = mlocal.u.hGlobal;
        SIZE_T dst_sz = tt_GlobalSize(dst_h);
        if (dst_sz < src_sz) {
            if (!tt_mem_writable(&med->u.hGlobal, sizeof(HANDLE))) {
                tt_GlobalUnlock(tmp.u.hGlobal);
                release_med_full(tmp);
                return E_POINTER;
            }
            auto grealloc = api<HANDLE (WINAPI *)(HANDLE, SIZE_T, UINT)>("kernel32", "GlobalReAlloc");
            HANDLE nh = grealloc ? grealloc(dst_h, src_sz, 0x0002 /* GMEM_MOVEABLE */) : nullptr;
            if (!nh) { tt_GlobalUnlock(tmp.u.hGlobal); release_med_full(tmp); return (HRESULT)0x80030070 /* STG_E_MEDIUMFULL */; }
            if (!probe_poke_val(&med->u.hGlobal, nh)) {
                tt_GlobalUnlock(tmp.u.hGlobal);
                release_med_full(tmp);
                return E_POINTER;
            }
            dst_h = nh;
            dst_sz = tt_GlobalSize(dst_h);
        }
        void *dst_p = tt_GlobalLock(dst_h);
        if (!dst_p || dst_sz < src_sz) {
            if (dst_p) tt_GlobalUnlock(dst_h);
            tt_GlobalUnlock(tmp.u.hGlobal);
            release_med_full(tmp);
            return (HRESULT)0x80030070;
        }
        if (src_sz) memcpy(dst_p, src_p, src_sz);
        tt_GlobalUnlock(dst_h);
        tt_GlobalUnlock(tmp.u.hGlobal);
        release_med_full(tmp);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP __attribute__((noinline)) QueryGetData(FORMATETC_ *fmt) override
    {
        if (!fmt) return E_INVALIDARG;
        FORMATETC_ flocal{};
        if (!tt_probe_peek_copy(&flocal, fmt, sizeof(flocal))) return E_POINTER;
        tt::ScopedLock l(lock_);
        for (const auto &s : slots_)
            if ((s.box || (stg_ && !s.stream_name.empty())) &&
                (s.fmt.cfFormat == flocal.cfFormat || (is_dib_or_bm(s.fmt.cfFormat) && is_dib_or_bm(flocal.cfFormat))) &&
                (s.fmt.dwAspect & flocal.dwAspect))
                return S_OK;
        return DV_E_FORMATETC_;
    }
    HRESULT WINAPI TT_NOSP __attribute__((noinline)) GetCanonicalFormatEtc(FORMATETC_ *in, FORMATETC_ *out) override
    {
        if (!out) return E_POINTER;
        FORMATETC_ tmp{};
        if (in && !tt_probe_peek_copy(&tmp, in, sizeof(tmp))) return E_POINTER;
        tmp.ptd = nullptr;
        if (!tt_probe_poke_copy(out, &tmp, sizeof(tmp))) return E_POINTER;
        return (HRESULT)0x00040130; /* DATA_S_SAMEFORMATETC */
    }
    HRESULT WINAPI EnumFormatEtc(DWORD dir, IEnumFORMATETC_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (dir != 1 /* DATADIR_GET */) return E_NOTIMPL;
        std::vector<FORMATETC_> v;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(v, slots_.size())) return E_OUTOFMEMORY;
            for (const auto &s : slots_) v.push_back(s.fmt);
        }
        return tt::com_publish_owned(out, new (std::nothrow) FormatEtcEnum(std::move(v)));
    }
    /* the cache takes no data advises (Windows: OLE_E_ADVISENOTSUPPORTED), so no connection can be a known one */
    HRESULT WINAPI DAdvise(FORMATETC_ *, DWORD, tt::IUnknown *, DWORD *) override { return (HRESULT)0x80040003; }
    HRESULT WINAPI DUnadvise(DWORD) override { return OLE_E_NOCONNECTION_; }
    HRESULT WINAPI EnumDAdvise(void **out) override { if (out && !tt::com_clear(out)) return E_POINTER; return (HRESULT)0x80040003; }

    /* IViewObject / IViewObject2 */
    HRESULT WINAPI Draw(DWORD aspect, LONG, void *, void *, HDC, HDC hdc, const RECT_ *bounds, const RECT_ *, BOOL (WINAPI *pfnContinue)(ULONG_PTR), ULONG_PTR dwContinue) override
    {
        if (!hdc || !bounds || !tt_mem_readable(bounds, sizeof(*bounds))) return E_INVALIDARG;
        if (pfnContinue && !tt_code_callable((const void *)pfnContinue)) return E_INVALIDARG;
        RECT_ b_copy{};
        if (!tt_probe_peek_copy(&b_copy, bounds, sizeof b_copy)) return E_INVALIDARG;
        tt::SelfPin<DataCacheInner> pin(&inner_);
        /* only a picture format draws: a cached CF_TEXT or other data leaves the view blank (Windows) */
        static const WORD drawable[] = { 3 /* CF_METAFILEPICT */, 14 /* CF_ENHMETAFILE */, 8 /* CF_DIB, CF_BITMAP */ };
        MedBox *found = nullptr;
        for (WORD cf : drawable) if ((found = ensure_slot_box(aspect, cf, nullptr))) break;
        if (!found) return OLE_E_BLANK_;
        tt::UnwindUndo found_u(found, [](void *p) { static_cast<MedBox *>(p)->release(); });
        BOOL cont = TRUE;
        if (pfnContinue) { tt::AppCall app; cont = pfnContinue(dwContinue); }
        HRESULT hr = !cont ? E_ABORT_ : draw_medium(found->med, hdc, &b_copy);
        found_u.end();
        found->release();
        return hr;
    }
    HRESULT WINAPI GetColorSet(DWORD, LONG, void *, void *, HDC, void **out) override { if (out && !tt::com_clear(out)) return E_POINTER; return S_FALSE; }
    HRESULT WINAPI Freeze(DWORD aspect, LONG, void *, DWORD *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out)) || !probe_poke_val(out, (DWORD)0)) return E_POINTER;
        MedBox *found = ensure_slot_box(aspect, 0, nullptr);
        if (!found) { (void)probe_poke_val(out, (DWORD)0); return OLE_E_BLANK_; }
        found->release();
        if (!tt_mem_writable(out, sizeof(*out)) || !probe_poke_val(out, (DWORD)1)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI Unfreeze(DWORD) override { return S_OK; }
    HRESULT WINAPI SetAdvise(DWORD aspects, DWORD advf, tt::IUnknown *sink) override
    {
        if (sink && !tt_probe_com_iface(sink, 5, true)) return E_INVALIDARG;
        tt::SelfPin<DataCacheInner> pin(&inner_);
        if (sink) { tt::AppCall app; sink->AddRef(); }
        UnkBox *nb = sink ? new (std::nothrow) UnkBox(sink) : nullptr;
        if (sink && !nb) { { tt::AppCall app; sink->Release(); } return E_OUTOFMEMORY; }
        UnkBox *old = nullptr;
        bool prime = (sink != nullptr && (advf & 0x2u /* ADVF_PRIMEFIRST */) != 0);
        if (prime) nb->pin();
        {
            tt::SysvScopedLock l(lock_);
            old = view_sink_;
            view_sink_ = nb;
            view_aspects_ = aspects;
            view_advf_ = advf;
        }
        tt::UnwindUndo nb_u(prime ? nb : nullptr, [](void *p) { if (p) static_cast<UnkBox *>(p)->release(); });
        if (old) old->release();
        if (prime) {
            { tt::AppCall app; static_cast<IAdviseSink_ *>(nb->ptr)->OnViewChange(aspects, -1); }
            nb_u.end();
            nb->release();
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetAdvise(DWORD *aspects, DWORD *advf, tt::IUnknown **sink) override
    {
        if ((aspects && !tt_mem_writable(aspects, sizeof(*aspects))) ||
            (advf && !tt_mem_writable(advf, sizeof(*advf))) ||
            (sink && !tt_mem_writable(sink, sizeof(*sink))))
            return E_POINTER;
        if (sink) *sink = nullptr;
        UnkBox *b = nullptr;
        DWORD a = 0, f = 0;
        {
            tt::ScopedLock l(lock_);
            a = view_aspects_;
            f = view_advf_;
            if (sink && view_sink_) { b = view_sink_; b->pin(); }
        }
        tt::UnwindUndo b_u(b, [](void *p) { if (p) static_cast<UnkBox *>(p)->release(); });
        if (aspects && !probe_poke_val(aspects, a)) { b_u.end(); if (b) b->release(); return E_POINTER; }
        if (advf && !probe_poke_val(advf, f)) { b_u.end(); if (b) b->release(); return E_POINTER; }
        if (sink) {
            if (b) {
                { tt::AppCall app; b->ptr->AddRef(); }
                if (!probe_poke_val(sink, b->ptr)) {
                    tt::com_release_safe(b->ptr);
                    b_u.end();
                    b->release();
                    return E_POINTER;
                }
                b_u.end();
                b->release();
            } else if (!probe_poke_val(sink, (tt::IUnknown *)nullptr)) {
                return E_POINTER;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI GetExtent(DWORD aspect, LONG, void *, SIZE_ *sz) override
    {
        SIZE_ zsz = { 0, 0 };
        if (!sz || !tt_mem_writable(sz, sizeof(*sz)) || !tt_probe_poke_copy(sz, &zsz, sizeof zsz)) return E_POINTER;
        SIZE_ ext = { 0, 0 };
        MedBox *found = ensure_slot_box(aspect, 0, &ext);
        if (!found) return OLE_E_BLANK_;
        found->release();
        if (!tt_mem_writable(sz, sizeof(*sz)) || !tt_probe_poke_copy(sz, &ext, sizeof ext)) return E_POINTER;
        return S_OK;
    }

    /* IPersistStorage */
    HRESULT WINAPI GetClassID(GUID *out) override
    {
        return (out && tt_probe_poke_copy(out, &clsid_, sizeof(clsid_))) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI IsDirty() override { return dirty_ ? S_OK : S_FALSE; }
    HRESULT WINAPI InitNew(IStorage *stg) override
    {
        if (!stg || !tt_probe_com_iface(stg, 18, true)) return E_INVALIDARG;
        tt::SelfPin<DataCacheInner> pin(&inner_);
        {
            tt::SysvScopedLock l(lock_);
            if (stg_) return (HRESULT)0x800401F1; /* CO_E_ALREADYINITIALIZED */
        }
        STATSTG st{};
        HRESULT shr = E_FAIL;
        { tt::AppCall app; shr = stg->Stat(&st, STATFLAG_NONAME); }
        bool have_clsid = (shr >= 0 && !(st.clsid == CLSID_NULL_e));
        if (!tt::com_addref_safe(stg)) return E_INVALIDARG;
        UnkBox *nb = new (std::nothrow) UnkBox(stg);
        if (!nb) { tt::com_release_safe(stg); return E_OUTOFMEMORY; }
        bool already = false;
        bool oom = false;
        {
            tt::SysvScopedLock l(lock_);
            if (stg_) {
                already = true;
            } else {
                WORD scf = 0; DWORD stym = 0;
                if (have_clsid && static_picture_fmt(st.clsid, &scf, &stym) &&
                    !tt::try_vec_grow(slots_, slots_.size() + 1u)) {
                    oom = true;
                } else {
                    stg_ = nb;
                    if (have_clsid) {
                        /* Win11: when InitNew switches CLSID, demote previous static slot (conn==1) to back */
                        if (!(st.clsid == clsid_)) {
                            for (size_t i = 0; i < slots_.size(); i++) {
                                if (slots_[i].conn == 1) {
                                    std::rotate(slots_.begin() + (ptrdiff_t)i, slots_.begin() + (ptrdiff_t)i + 1, slots_.end());
                                    slots_.back().conn = next_conn_++;
                                    break;
                                }
                            }
                            clsid_ = st.clsid;
                        }
                        ensure_static_slot_locked();
                    }
                    dirty_ = true;
                }
            }
        }
        if (oom) {
            nb->release();
            return E_OUTOFMEMORY;
        }
        if (already) {
            nb->release();
            return (HRESULT)0x800401F1; /* CO_E_ALREADYINITIALIZED */
        }
        return S_OK;
    }
    HRESULT WINAPI Load(IStorage *stg) override
    {
        if (!stg || !tt_probe_com_iface(stg, 18, true)) return E_INVALIDARG;
        tt::SelfPin<DataCacheInner> pin(&inner_);
        GUID own_clsid;
        {
            tt::SysvScopedLock l(lock_);
            own_clsid = clsid_;
        }
        STATSTG st{};
        GUID stg_clsid = CLSID_NULL_e;
        HRESULT shr = E_FAIL;
        { tt::AppCall app; shr = stg->Stat(&st, STATFLAG_NONAME); }
        if (shr >= 0 && !(st.clsid == CLSID_NULL_e)) {
            stg_clsid = st.clsid;
            tt::SysvScopedLock l(lock_);
            clsid_ = st.clsid;
        }
        WORD own_scf = 0, stg_scf = 0; DWORD own_stym = 0, stg_stym = 0;
        bool own_is_static = static_picture_fmt(own_clsid, &own_scf, &own_stym);
        bool stg_is_static = static_picture_fmt(stg_clsid, &stg_scf, &stg_stym);
        struct LoadedSlotsDrain {
            static void drain(void *p)
            {
                auto *v = static_cast<std::vector<CacheSlot> *>(p);
                if (!v) return;
                if (!tt_unwind_ending) {
                    tt::UnwindUndo retry(v, drain);
                    while (!v->empty()) {
                        MedBox *mb = v->back().box;
                        v->pop_back();
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        if (mb) mb->release();
                    }
                    retry.end();
                }
                delete v;
            }
        };
        auto *loaded = new (std::nothrow) std::vector<CacheSlot>();
        if (!loaded) return E_OUTOFMEMORY;
        tt::CallRefs refs;
        refs.hold(loaded, LoadedSlotsDrain::drain);
        DWORD conn_id = 2;

        IEnumSTATSTG *en = nullptr;
        HRESULT ehr = E_FAIL;
        { tt::AppCall app; ehr = stg->EnumElements(0, nullptr, 0, &en); }
        if (ehr >= 0 && en && tt_probe_com_iface(en, 4, true)) {
            refs.hold(en, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            STATSTG el{};
            for (;;) {
                HRESULT nhr = S_FALSE;
                { tt::AppCall app; nhr = en->Next(1, &el, nullptr); }
                if (nhr != S_OK) break;
                WCHAR *el_name = el.pwcsName;
                if (el_name) refs.hold(el_name, [](void *p) { co_free(p); });
                size_t nlen = 0;
                if (el_name && el.type == 2 /* STGTY_STREAM */ && tt_safe_cwcsnlen(el_name, 32768, &nlen)) {
                    const WCHAR *nm = el_name;
                    static const WCHAR pfx[] = { 2, 'O', 'l', 'e', 'P', 'r', 'e', 's', 0 };
                    static const WCHAR wcontents[] = { 'C', 'O', 'N', 'T', 'E', 'N', 'T', 'S', 0 };
                    bool is_pres = (nlen >= 8 && memcmp(nm, pfx, 8 * sizeof(WCHAR)) == 0);
                    bool is_cont = (!is_pres && nlen == 8 && memcmp(nm, wcontents, 8 * sizeof(WCHAR)) == 0);
                    if (is_pres) {
                        IStream *stm = nullptr;
                        HRESULT ohr = E_FAIL;
                        { tt::AppCall app; ohr = stg->OpenStream(nm, nullptr, 0x10 /* STGM_READ | STGM_SHARE_EXCLUSIVE */, 0, &stm); }
                        if (ohr >= 0 && stm) {
                            refs.hold(stm, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                            FORMATETC_ f{}; DWORD advf = 0; SIZE_ ext = { 0, 0 }; MedBox *mb = nullptr;
                            if (load_pres_stream(stm, &f, &advf, &ext, &mb)) {
                                if ((own_is_static || stg_is_static) && f.dwAspect == 1 /* DVASPECT_CONTENT */) {
                                    if (mb) mb->release();
                                } else {
                                    CacheSlot cs{};
                                    cs.conn = conn_id++;
                                    cs.fmt = f;
                                    cs.advf = advf;
                                    cs.box = mb;
                                    cs.extent = ext;
                                    cs.stream_name.assign((const char16_t *)nm, nlen);
                                    loaded->push_back(std::move(cs));
                                }
                            }
                            refs.undo(stm);
                        }
                    } else if (is_cont && (own_is_static || stg_is_static)) {
                        WORD eff_scf = stg_is_static ? stg_scf : own_scf;
                        DWORD eff_stym = stg_is_static ? stg_stym : own_stym;
                        IStream *stm = nullptr;
                        HRESULT ohr = E_FAIL;
                        { tt::AppCall app; ohr = stg->OpenStream(nm, nullptr, 0x10, 0, &stm); }
                        if (ohr >= 0 && stm) {
                            refs.hold(stm, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                            MedBox *mb = nullptr; SIZE_ ext = { 0, 0 };
                            bool ok = false;
                            if (eff_scf == 8) ok = load_contents_dib(stm, &mb, &ext);
                            else if (eff_scf == 3) ok = load_contents_metafile(stm, &mb, &ext);
                            else if (eff_scf == 14) ok = load_contents_emf(stm, &mb, &ext);
                            if (ok) {
                                CacheSlot cs{};
                                cs.conn = 1;
                                cs.fmt = { eff_scf, nullptr, 1 /* DVASPECT_CONTENT */, -1, eff_stym };
                                cs.advf = 0;
                                cs.box = mb;
                                cs.extent = ext;
                                cs.stream_name.assign((const char16_t *)nm, nlen);
                                cs.is_contents = true;
                                loaded->insert(loaded->begin(), std::move(cs));
                            }
                            refs.undo(stm);
                        }
                    }
                }
                if (el_name) refs.undo(el_name);
                el = {};
            }
            refs.undo(en);
        } else if (ehr >= 0 && en) {
            tt::com_release_safe(en);
        }

        if (!tt::com_addref_safe(stg)) return E_INVALIDARG;
        UnkBox *nb = new (std::nothrow) UnkBox(stg);
        if (!nb) {
            tt::com_release_safe(stg);
            return E_OUTOFMEMORY;
        }
        struct PostLoad {
            UnkBox *old = nullptr;
            UnkBox *run_box = nullptr;
            std::vector<MedBox *> drops;
            std::vector<DWORD> old_dconns;
            std::vector<std::tuple<DWORD, FORMATETC_, DWORD>> new_adv;
            static void drain(void *p)
            {
                auto *w = static_cast<PostLoad *>(p);
                if (!w) return;
                if (!tt_unwind_ending) {
                    tt::UnwindUndo retry(w, drain);
                    if (UnkBox *rb = w->run_box) {
                        w->run_box = nullptr;
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        rb->release();
                    }
                    while (!w->drops.empty()) {
                        MedBox *dm = w->drops.back();
                        w->drops.pop_back();
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        if (dm) dm->release();
                    }
                    if (UnkBox *o = w->old) {
                        w->old = nullptr;
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        o->release();
                    }
                    retry.end();
                }
                delete w;
            }
        };
        auto *pl = new (std::nothrow) PostLoad();
        if (!pl) {
            nb->release();
            return E_OUTOFMEMORY;
        }
        refs.hold(pl, PostLoad::drain);
        bool load_oom = false;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(pl->drops, slots_.size()) ||
                !tt::try_vec_grow(pl->old_dconns, slots_.size()) ||
                (running_data_ && !tt::try_vec_grow(pl->new_adv, loaded->size()))) {
                load_oom = true;
            } else {
                pl->old = stg_;
                stg_ = nb;
                for (auto &s : slots_) {
                    if (s.box) pl->drops.push_back(s.box);
                    if (s.dadvise_conn) pl->old_dconns.push_back(s.dadvise_conn);
                }
                slots_.swap(*loaded);
                loaded->clear();
                next_conn_ = conn_id;
                dirty_ = false;
                if (running_data_) {
                    pl->run_box = running_data_;
                    pl->run_box->pin();
                    for (const auto &s : slots_)
                        if (!(s.advf & 0x08 /* ADVFCACHE_NOHANDLER */))
                            pl->new_adv.push_back({ s.conn, s.fmt, s.advf });
                }
            }
        }
        if (load_oom) {
            nb->release();
            return E_OUTOFMEMORY;
        }
        if (pl->run_box) {
            IDataObject_ *run_d = static_cast<IDataObject_ *>(pl->run_box->ptr);
            if (tt_probe_com_iface(run_d, 11, true)) {
                for (DWORD c : pl->old_dconns) { tt::AppCall app; run_d->DUnadvise(c); }
            }
            if (tt_probe_com_iface(run_d, 10, true)) {
                for (auto &it : pl->new_adv) {
                    DWORD dconn = 0;
                    FORMATETC_ f = std::get<1>(it);
                    HRESULT dhr = E_FAIL;
                    { tt::AppCall app; dhr = run_d->DAdvise(&f, std::get<2>(it), &sink_, &dconn); }
                    if (dhr >= 0) {
                        bool installed = false;
                        {
                            tt::SysvScopedLock l(lock_);
                            if (running_data_ == pl->run_box) {
                                for (auto &s : slots_) {
                                    if (s.conn == std::get<0>(it) && !s.dadvise_conn) {
                                        s.dadvise_conn = dconn;
                                        installed = true;
                                        break;
                                    }
                                }
                            }
                        }
                        if (!installed && tt_probe_com_iface(run_d, 11, true)) { tt::AppCall app; run_d->DUnadvise(dconn); }
                    }
                }
            }
        }
        return S_OK;
    }
    HRESULT WINAPI Save(IStorage *stg, BOOL fSameAsLoad) override
    {
        if (!stg || !tt_probe_com_iface(stg, 13, true)) return E_INVALIDARG;
        tt::SelfPin<DataCacheInner> pin(&inner_);
        struct SaveItem { DWORD conn; FORMATETC_ fmt; DWORD advf; SIZE_ extent; MedBox *box; };
        struct SaveWork {
            std::vector<SaveItem> items;
            tt::TryBuf payload;
            static void drain(void *p)
            {
                auto *w = static_cast<SaveWork *>(p);
                if (!w) return;
                if (!tt_unwind_ending) {
                    tt::UnwindUndo retry(w, drain);
                    while (!w->items.empty()) {
                        MedBox *mb = w->items.back().box;
                        w->items.pop_back();
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        if (mb) mb->release();
                    }
                    retry.end();
                }
                delete w;
            }
        };
        auto *sw = new (std::nothrow) SaveWork();
        if (!sw) return E_OUTOFMEMORY;
        tt::CallRefs refs;
        refs.hold(sw, SaveWork::drain);
        GUID cur_clsid;
        {
            tt::SysvScopedLock l(lock_);
            cur_clsid = clsid_;
            if (!tt::try_vec_grow(sw->items, slots_.size())) return E_OUTOFMEMORY;
            for (const auto &s : slots_) {
                if (s.box) s.box->add_ref();
                sw->items.push_back({ s.conn, s.fmt, s.advf, s.extent, s.box });
            }
        }
        WORD scf = 0; DWORD stym = 0;
        bool is_static = static_picture_fmt(cur_clsid, &scf, &stym);
        bool has_pres = false;
        for (const auto &it : sw->items) if (!(is_static && it.conn == 1 && it.fmt.dwAspect == 1)) { has_pres = true; break; }
        if (has_pres) {
            /* Win11 probes "\1Ole" and cleans up existing "\2OlePresNNN" streams before saving */
            static const WCHAR ole1_nm[] = { 1, 'O', 'l', 'e', 0 };
            IStream *ole_s = nullptr;
            HRESULT ohr = E_FAIL;
            if (WCHAR *g_ole1 = guest_wstr_alloc(ole1_nm, 4)) {
                tt::UnwindUndo g_u(g_ole1, tt_heap_free);
                { tt::AppCall app; ohr = stg->OpenStream(g_ole1, nullptr, 0x10 /* STGM_READ | STGM_SHARE_EXCLUSIVE */, 0, &ole_s); }
                g_u.end();
                tt_heap_free(g_ole1);
            }
            if (ohr >= 0 && ole_s) tt::com_release_safe(ole_s);
            for (unsigned d = 0; d < 100; d++) {
                char num[16];
                int nlen = snprintf(num, sizeof num, "%03u", d);
                WCHAR dname[32] = { 2, 'O', 'l', 'e', 'P', 'r', 'e', 's' };
                for (int k = 0; k < nlen && 8 + k < 31; k++) dname[8 + k] = (WCHAR)num[k];
                dname[8 + (nlen < 23 ? nlen : 23)] = 0;
                HRESULT dhr = E_FAIL;
                { tt::AppCall app; dhr = stg->DestroyElement(dname); }
                if (dhr != S_OK) break;
            }
        }
        unsigned idx = 0;
        for (auto &it : sw->items) {
            sw->payload = tt::TryBuf();
            if (is_static && it.conn == 1 && it.fmt.dwAspect == 1) {
                static const WCHAR wcontents[] = { 'C', 'O', 'N', 'T', 'E', 'N', 'T', 'S', 0 };
                IStream *stm = nullptr;
                HRESULT chr = E_FAIL;
                if (WCHAR *g_cont = guest_wstr_alloc(wcontents, 8)) {
                    tt::UnwindUndo g_u(g_cont, tt_heap_free);
                    { tt::AppCall app; chr = stg->CreateStream(g_cont, 0x1012 /* STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE */, 0, 0, &stm); }
                    g_u.end();
                    tt_heap_free(g_cont);
                }
                if (chr >= 0 && stm) {
                    refs.hold(stm, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                    SIZE_ ext = it.extent;
                    bool wrote_contents = false;
                    if (it.box && extract_med_bytes(it.box->med, sw->payload, ext) && sw->payload.size()) {
                        if (scf == 8 /* CF_DIB */ && sw->payload.size() >= sizeof(BITMAPINFOHEADER_dc) &&
                            sw->payload.size() <= (size_t)(UINT32_MAX - 14u)) {
                            BITMAPINFOHEADER_dc bih;
                            memcpy(&bih, sw->payload.data(), sizeof bih);
                            uint32_t ncol = bih.biClrUsed ? bih.biClrUsed : (bih.biBitCount <= 8 ? (1u << bih.biBitCount) : 0u);
                            uint32_t off_bits = 14u + bih.biSize + ncol * 4u + ((bih.biCompression == 3 && bih.biSize == 40) ? 12u : 0u);
                            uint32_t file_sz = (uint32_t)(14u + sw->payload.size());
                            uint8_t bfh[14] = { 'B', 'M' };
                            memcpy(bfh + 2, &file_sz, 4);
                            memcpy(bfh + 10, &off_bits, 4);
                            wrote_contents = write_stream_all(stm, bfh, sizeof bfh) &&
                                             write_stream_all(stm, sw->payload.data(), sw->payload.size());
                        } else if (scf == 3 /* CF_METAFILEPICT */) {
                            int16_t right = (int16_t)((int64_t)ext.cx * 576 / 2540);
                            int16_t bottom = (int16_t)((int64_t)ext.cy * 576 / 2540);
                            uint8_t apm[22] = {};
                            uint32_t magic = 0x9AC6CDD7u;
                            uint16_t inch = 576u;
                            memcpy(apm + 0, &magic, 4);
                            memcpy(apm + 10, &right, 2);
                            memcpy(apm + 12, &bottom, 2);
                            memcpy(apm + 14, &inch, 2);
                            uint16_t csum = 0;
                            for (int wi = 0; wi < 10; wi++) { uint16_t wv; memcpy(&wv, apm + wi * 2, 2); csum ^= wv; }
                            memcpy(apm + 20, &csum, 2);
                            wrote_contents = write_stream_all(stm, apm, sizeof apm) &&
                                             write_stream_all(stm, sw->payload.data(), sw->payload.size());
                        } else if (scf == 14 /* CF_ENHMETAFILE */ && sw->payload.size() >= 108) {
                            uint32_t ehsz = 108u;
                            wrote_contents = write_stream_all(stm, &ehsz, 4) &&
                                             write_stream_all(stm, sw->payload.data(), 108) &&
                                             write_stream_all(stm, sw->payload.data(), sw->payload.size());
                        }
                    }
                    if (wrote_contents) {
                        tt::SysvScopedLock l(lock_);
                        if (fSameAsLoad || (stg_ && stg == static_cast<IStorage *>(stg_->ptr))) {
                            for (auto &s : slots_) if (s.conn == it.conn) { s.stream_name = u"CONTENTS"; s.is_contents = true; break; }
                        }
                    }
                    refs.undo(stm);
                }
                if (it.box) { it.box->release(); it.box = nullptr; }
                continue;
            }
            SIZE_ ext = it.extent;
            if (it.box) {
                if (it.fmt.cfFormat == 14 /* CF_ENHMETAFILE */ && it.box->med.tymed == 64 && it.box->med.u.hEnhMetaFile) {
                    HDC hdc = api<HDC (WINAPI *)(HWND)>("user32", "GetDC")(nullptr);
                    auto get_wmf = api<UINT (WINAPI *)(HANDLE, UINT, void *, INT, HDC)>("gdi32", "GetWinMetaFileBits");
                    UINT sz = (get_wmf && hdc) ? get_wmf(it.box->med.u.hEnhMetaFile, 0, nullptr, 8 /* MM_ANISOTROPIC */, hdc) : 0;
                    if (sz) {
                        uint8_t *tmp = (uint8_t *)malloc(sz);
                        if (tmp) {
                            if (get_wmf(it.box->med.u.hEnhMetaFile, sz, tmp, 8, hdc) == sz) sw->payload.append(tmp, sz);
                            free(tmp);
                        }
                    }
                    if (hdc) api<int (WINAPI *)(HWND, HDC)>("user32", "ReleaseDC")(nullptr, hdc);
                } else {
                    extract_med_bytes(it.box->med, sw->payload, ext);
                }
            }
            char num[16];
            int nlen = snprintf(num, sizeof num, "%03u", idx);
            WCHAR name[32] = { 2, 'O', 'l', 'e', 'P', 'r', 'e', 's' };
            for (int k = 0; k < nlen && 8 + k < 31; k++) name[8 + k] = (WCHAR)num[k];
            name[8 + (nlen < 23 ? nlen : 23)] = 0;
            IStream *probe = nullptr;
            HRESULT phr = E_FAIL;
            { tt::AppCall app; phr = stg->OpenStream(name, nullptr, 0x12 /* STGM_READWRITE | STGM_SHARE_EXCLUSIVE */, 0, &probe); }
            if (phr >= 0 && probe) tt::com_release_safe(probe);
            IStream *stm = nullptr;
            HRESULT chr = E_FAIL;
            { tt::AppCall app; chr = stg->CreateStream(name, 0x12 /* STGM_READWRITE | STGM_SHARE_EXCLUSIVE */, 0, 0, &stm); }
            if (chr == (HRESULT)0x80030050 /* STG_E_FILEALREADYEXISTS */) {
                tt::AppCall app;
                chr = stg->CreateStream(name, 0x1012, 0, 0, &stm);
            }
            if (chr >= 0 && stm) {
                refs.hold(stm, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                bool wrote = false;
                if (it.fmt.cfFormat == 0) {
                    uint32_t hdr[5] = { 0u, 4u, it.fmt.dwAspect, (uint32_t)it.fmt.lindex, it.advf };
                    wrote = write_stream_all(stm, hdr, sizeof hdr);
                } else if (sw->payload.size() <= (size_t)UINT32_MAX) {
                    uint32_t hdr[10] = {
                        0xFFFFFFFFu, (uint32_t)it.fmt.cfFormat,
                        4u,
                        it.fmt.dwAspect, (uint32_t)it.fmt.lindex, it.advf, 0u,
                        (uint32_t)ext.cx, (uint32_t)ext.cy, (uint32_t)sw->payload.size()
                    };
                    wrote = write_stream_all(stm, hdr, sizeof hdr) &&
                            (!sw->payload.size() || write_stream_all(stm, sw->payload.data(), sw->payload.size()));
                }
                if (wrote) {
                    const char16_t *np = (const char16_t *)name;
                    size_t nlen = 0;
                    while (np[nlen]) nlen++;
                    std::u16string sname;
                    if (tt::try_str_reserve(sname, nlen)) {
                        sname.assign(np, nlen);
                        tt::SysvScopedLock l(lock_);
                        if (fSameAsLoad || (stg_ && stg == static_cast<IStorage *>(stg_->ptr))) {
                            for (auto &s : slots_) if (s.conn == it.conn) { s.stream_name = std::move(sname); s.is_contents = false; break; }
                        }
                    }
                }
                refs.undo(stm);
                idx++;
            }
            if (it.box) { it.box->release(); it.box = nullptr; }
        }
        if (fSameAsLoad) {
            tt::SysvScopedLock l(lock_);
            dirty_ = false;
        }
        return S_OK;
    }
    HRESULT WINAPI SaveCompleted(IStorage *stg) override
    {
        if (stg) {
            if (!tt_probe_com_iface(stg, 3, true)) return E_INVALIDARG;
            tt::SelfPin<DataCacheInner> pin(&inner_);
            UnkBox *nb = new (std::nothrow) UnkBox(stg);
            if (!nb) return E_OUTOFMEMORY;
            tt::UnwindUndo nb_u(nb, [](void *p) { delete static_cast<UnkBox *>(p); });
            { tt::AppCall app; stg->AddRef(); }
            UnkBox *old = nullptr;
            {
                tt::SysvScopedLock l(lock_);
                old = stg_;
                stg_ = nb;
                dirty_ = false;
                nb_u.end();
            }
            if (old) old->release();
        }
        return S_OK;
    }
    HRESULT WINAPI HandsOffStorage() override
    {
        UnkBox *old = nullptr;
        {
            tt::ScopedLock l(lock_);
            old = stg_;
            stg_ = nullptr;
        }
        if (old) old->release();
        return S_OK;
    }

    /* IOleCacheControl */
    HRESULT WINAPI OnRun(IDataObject_ *d) override
    {
        if (!d || !tt_probe_com_iface(d, 11, true)) return E_INVALIDARG;
        tt::SelfPin<DataCacheInner> pin(&inner_);
        OnStop();
        struct OnRunSnap {
            std::vector<DWORD> old_conns;
            std::vector<std::tuple<DWORD, FORMATETC_, DWORD>> snap;
        };
        auto *st = new (std::nothrow) OnRunSnap();
        if (!st) return E_OUTOFMEMORY;
        tt::UnwindUndo st_u(st, [](void *p) { delete static_cast<OnRunSnap *>(p); });
        UnkBox *run_box = new (std::nothrow) UnkBox(d); /* 1 for running_data_, 1 local across DAdvise loop */
        if (!run_box) { st_u.end(); delete st; return E_OUTOFMEMORY; }
        run_box->pin();
        tt::UnwindUndo rb_alloc_u(run_box, [](void *p) { delete static_cast<UnkBox *>(p); });
        { tt::AppCall app; d->AddRef(); }
        UnkBox *old_box = nullptr;
        bool run_oom = false;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(st->old_conns, slots_.size()) || !tt::try_vec_grow(st->snap, slots_.size())) {
                run_oom = true;
            } else {
                old_box = running_data_;
                running_data_ = run_box;
                rb_alloc_u.end();
                for (auto &s : slots_) {
                    if (s.dadvise_conn) { st->old_conns.push_back(s.dadvise_conn); s.dadvise_conn = 0; }
                    if (!(s.advf & 0x08 /* ADVFCACHE_NOHANDLER */)) st->snap.push_back({ s.conn, s.fmt, s.advf });
                }
            }
        }
        if (run_oom) {
            rb_alloc_u.end();
            run_box->release();
            run_box->release();
            st_u.end();
            delete st;
            return E_OUTOFMEMORY;
        }
        tt::UnwindUndo rb_u(run_box, [](void *p) { static_cast<UnkBox *>(p)->release(); });
        if (old_box) {
            tt::UnwindUndo ob_u(old_box, [](void *p) { static_cast<UnkBox *>(p)->release(); });
            IDataObject_ *od = static_cast<IDataObject_ *>(old_box->ptr);
            for (DWORD c : st->old_conns) { tt::AppCall app; od->DUnadvise(c); }
            ob_u.end();
            old_box->release();
        }
        if (tt_probe_com_iface(d, 10, true)) {
            for (auto &it : st->snap) {
                DWORD dconn = 0;
                FORMATETC_ f = std::get<1>(it);
                HRESULT dhr = E_FAIL;
                { tt::AppCall app; dhr = d->DAdvise(&f, std::get<2>(it), &sink_, &dconn); }
                if (dhr >= 0) {
                    bool installed = false;
                    {
                        tt::SysvScopedLock l(lock_);
                        if (running_data_ == run_box) {
                            for (auto &s : slots_) {
                                if (s.conn == std::get<0>(it) && !s.dadvise_conn) {
                                    s.dadvise_conn = dconn;
                                    installed = true;
                                    break;
                                }
                            }
                        }
                    }
                    if (!installed && tt_probe_com_iface(d, 11, true)) { tt::AppCall app; d->DUnadvise(dconn); }
                }
            }
        }
        rb_u.end();
        run_box->release();
        st_u.end();
        delete st;
        return S_OK;
    }
    HRESULT WINAPI OnStop() override
    {
        UnkBox *old_box = nullptr;
        auto *conns = new (std::nothrow) std::vector<DWORD>();
        {
            tt::SysvScopedLock l(lock_);
            old_box = running_data_;
            running_data_ = nullptr;
            if (conns) (void)tt::try_vec_grow(*conns, slots_.size());
            for (auto &s : slots_) {
                if (s.dadvise_conn) {
                    if (conns && tt::try_vec_grow(*conns, conns->size() + 1u)) conns->push_back(s.dadvise_conn);
                    s.dadvise_conn = 0;
                }
            }
        }
        tt::CallRefs refs;
        if (conns) refs.hold(conns, [](void *p) { delete static_cast<std::vector<DWORD> *>(p); });
        if (old_box) {
            refs.hold(old_box, [](void *p) { static_cast<UnkBox *>(p)->release(); });
            IDataObject_ *d = static_cast<IDataObject_ *>(old_box->ptr);
            if (conns && tt_probe_com_iface(d, 11, true)) {
                for (DWORD c : *conns) { tt::AppCall app; d->DUnadvise(c); }
            }
        }
        return S_OK;
    }
};

HRESULT WINAPI DataCacheInner::QueryInterface(const GUID &iid, void **out) { return o->inner_qi(iid, out); }
ULONG WINAPI DataCacheInner::AddRef() { return o->inner_addref(); }
ULONG WINAPI DataCacheInner::Release() { return o->inner_release(); }

HRESULT WINAPI DataCacheSink::QueryInterface(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_POINTER; }
    if (*piid == IID_IUnknown_e || *piid == IID_IAdviseSink_e) { *out = this; AddRef(); return S_OK; }
    *out = nullptr;
    return E_NOINTERFACE;
}
ULONG WINAPI DataCacheSink::AddRef() { return 1; }
ULONG WINAPI DataCacheSink::Release() { return 1; }
void WINAPI DataCacheSink::OnDataChange(FORMATETC_ *fmt, STGMEDIUM_ *med)
{
    if (fmt && med) o->SetData(fmt, med, FALSE);
}

/* ================================================================== DefaultHandler (OleCreateDefaultHandler / EmbeddingHelper) */

class DefaultHandler final : public IOleObject_, public IRunnableObject_, public IPersistStorage_, public IDataObject_, public IViewObject2_, public IOleCache2_ {
    class MarshalTearOff final : public IMarshal_e {
        DefaultHandler *owner_;
        [[gnu::noinline]] HRESULT WINAPI std_marshal(const GUID &iid, tt::IUnknown *unk, DWORD ctx, void *pvctx, DWORD flags, IMarshal_e **out) const
        {
            const GUID *piid = tt_refiid_ptr(iid);
            if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
            typedef HRESULT (WINAPI *gsm_t)(const GUID *, tt::IUnknown *, DWORD, void *, DWORD, IMarshal_e **);
            auto gsm = api<gsm_t>("ole32", "CoGetStandardMarshal");
            return gsm ? gsm(piid, unk, ctx, pvctx, flags, out) : E_FAIL;
        }
    public:
        explicit MarshalTearOff(DefaultHandler *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI TT_NOSP GetUnmarshalClass(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *clsid) override
        {
            if (!clsid || !tt_mem_writable(clsid, sizeof *clsid)) return E_POINTER;
            if (!owner_->IsRunning()) return CO_E_OBJNOTCONNECTED_;
            IMarshal_e *m = nullptr;
            HRESULT hr = std_marshal(iid, static_cast<IOleObject_ *>(owner_), ctx, pvctx, flags, &m);
            if (hr < 0) return hr;
            hr = m->GetUnmarshalClass(iid, pv, ctx, pvctx, flags, clsid);
            m->Release();
            return hr;
        }
        HRESULT WINAPI __attribute__((no_stack_protector)) GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size) override
        {
            if (!size || !poke_dw_nc(size, 0)) return E_POINTER;
            IMarshal_e *m = nullptr;
            HRESULT hr = std_marshal(iid, static_cast<IOleObject_ *>(owner_), ctx, pvctx, flags, &m);
            if (hr < 0) return hr;
            hr = m->GetMarshalSizeMax(iid, pv, ctx, pvctx, flags, size);
            m->Release();
            return hr;
        }
        HRESULT WINAPI __attribute__((no_stack_protector)) MarshalInterface(void *pstm, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags) override
        {
            if (!owner_->IsRunning()) return CO_E_OBJNOTCONNECTED_;
            IMarshal_e *m = nullptr;
            HRESULT hr = std_marshal(iid, static_cast<IOleObject_ *>(owner_), ctx, pvctx, flags, &m);
            if (hr < 0) return hr;
            hr = m->MarshalInterface(pstm, iid, pv, ctx, pvctx, flags);
            m->Release();
            return hr;
        }
        HRESULT WINAPI __attribute__((no_stack_protector)) UnmarshalInterface(void *pstm, const GUID &iid, void **out) override
        {
            if (!out || !poke_ptr_nc(out, nullptr)) return E_POINTER;
            IMarshal_e *m = nullptr;
            HRESULT hr = std_marshal(iid, nullptr, 0, nullptr, 0, &m);
            if (hr < 0) return hr;
            hr = m->UnmarshalInterface(pstm, iid, out);
            m->Release();
            return hr;
        }
        HRESULT WINAPI __attribute__((no_stack_protector)) ReleaseMarshalData(void *pstm) override
        {
            IMarshal_e *m = nullptr;
            HRESULT hr = std_marshal(IID_IUnknown_e, nullptr, 0, nullptr, 0, &m);
            if (hr < 0) return hr;
            hr = m->ReleaseMarshalData(pstm);
            m->Release();
            return hr;
        }
        HRESULT WINAPI __attribute__((no_stack_protector)) DisconnectObject(DWORD reserved) override
        {
            IMarshal_e *m = nullptr;
            HRESULT hr = std_marshal(IID_IUnknown_e, static_cast<IOleObject_ *>(owner_), 0, nullptr, 0, &m);
            if (hr < 0) return hr;
            hr = m->DisconnectObject(reserved);
            m->Release();
            return hr;
        }
    };
    LONG refs_ = 1;
    GUID clsid_;
    DataCache *cache_;
    MarshalTearOff marshal_{ this };
    UnkBox *client_site_ = nullptr;
    IClassFactory *cf_ = nullptr;
    UnkBox *delegate_ = nullptr;
    BOOL contained_ = FALSE;
    SIZE_ extent_ = { 5000, 5000 };
    UnkBox *advise_holder_ = nullptr;
    IDataAdviseHolder_e *data_holder_ = nullptr;   /* made by the first DAdvise, kept for the object's life */
    /* the data advises the running server serves: the holder's connection and the server's own for it (lock_) */
    struct Forwarded { DWORD held, remote; };
    std::vector<Forwarded> forwarded_;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;

    static IDataObject_ *data_of(UnkBox *b)
    {
        IDataObject_ *d = nullptr;
        if (b && tt_probe_com_iface(b->ptr, 3, true)) {
            HRESULT hr = E_NOINTERFACE;
            GUID giid = IID_IDataObject_e;
            { tt::AppCall app; hr = b->ptr->QueryInterface(giid, (void **)&d); }
            if (hr < 0 || !d) d = nullptr;
            else if (!tt_probe_com_iface(d, 11, true)) { if (tt_probe_com_iface(d, 3, true)) { tt::AppCall app; d->Release(); } d = nullptr; }
        }
        return d;
    }
    HRESULT forward_advise(IDataObject_ *srv, FORMATETC_ *f, DWORD advf, tt::IUnknown *sink, DWORD held)
    {
        tt::SelfPin<tt::IUnknown> pin(static_cast<IOleObject_ *>(this));
        DWORD remote = 0;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = srv->DAdvise(f, advf, sink, &remote); }
        if (hr >= 0) {
            bool pushed = false;
            {
                tt::SysvScopedLock l(lock_);
                if (tt::try_vec_grow(forwarded_, forwarded_.size() + 1u)) {
                    forwarded_.push_back({ held, remote });
                    pushed = true;
                }
            }
            if (!pushed) {
                if (tt_probe_com_iface(srv, 11, true)) { tt::AppCall app; srv->DUnadvise(remote); }
                return E_OUTOFMEMORY;
            }
        }
        return hr;
    }
    /* Run: the server takes over the advises made while it was not running. One it refuses stays a held one. */
    void connect_data(UnkBox *server)
    {
        IDataAdviseHolder_e *h = data_holder<true>(false);
        tt::CallRefs refs;
        IDataObject_ *srv = h ? data_of(server) : nullptr;
        if (!srv) return;
        refs.hold(srv, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        IEnumSTATDATA_ *e = nullptr;
        if (h->EnumAdvise((void **)&e) >= 0 && e) {
            refs.hold(e);
            for (STATDATA_ sd = {}; e->Next(1, &sd, nullptr) == S_OK; sd = {}) {
                if (sd.formatetc.ptd) refs.hold(sd.formatetc.ptd, [](void *p) { co_free(p); });
                if (sd.pAdvSink) refs.hold(sd.pAdvSink, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                if (sd.pAdvSink) forward_advise(srv, &sd.formatetc, sd.advf, sd.pAdvSink, sd.dwConnection);
                if (sd.pAdvSink) refs.undo(sd.pAdvSink);
                if (sd.formatetc.ptd) refs.undo(sd.formatetc.ptd);
            }
        }
    }
    /* Close and destruction: the server lets go of the sinks; the holder keeps them for the next Run */
    void disconnect_data(UnkBox *server)
    {
        auto *gone = new (std::nothrow) std::vector<Forwarded>();
        if (!gone) return;
        {
            tt::SysvScopedLock l(lock_);
            gone->swap(forwarded_);
        }
        if (gone->empty()) { delete gone; return; }
        tt::CallRefs refs;
        refs.hold(gone, [](void *p) { delete static_cast<std::vector<Forwarded> *>(p); });
        IDataObject_ *srv = data_of(server);
        if (!srv) return;
        refs.hold(srv, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        if (tt_probe_com_iface(srv, 11, true)) {
            for (const Forwarded &g : *gone) { tt::AppCall app; srv->DUnadvise(g.remote); }
        }
    }

    template <bool Sysv = false>
    IDataAdviseHolder_e *data_holder(bool create)
    {
        std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(lock_);
        if (!data_holder_ && create)
            api<HRESULT (WINAPI *)(IDataAdviseHolder_e **)>("ole32", "CreateDataAdviseHolder")(&data_holder_);
        return data_holder_;
    }
    template <bool Sysv = false>
    UnkBox *snap_box(UnkBox *&slot)
    {
        std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(lock_);
        if (slot) slot->pin();
        return slot;
    }
    bool is_running_sysv()
    {
        tt::SysvScopedLock l(lock_);
        return delegate_ != nullptr;
    }
public:
    DefaultHandler(const GUID &c, IClassFactory *cf, DataCache *cache) : clsid_(c), cache_(cache), cf_(cf) {}
    static DefaultHandler *create(const GUID &c, IClassFactory *cf)
    {
        if (cf && !tt::com_addref_safe(cf)) return nullptr;
        DataCache *dc = new (std::nothrow) DataCache(c);
        if (!dc) { if (cf) tt::com_release_safe(cf); return nullptr; }
        DefaultHandler *h = new (std::nothrow) DefaultHandler(c, cf, dc);
        if (!h) { dc->Release(); if (cf) tt::com_release_safe(cf); return nullptr; }
        return h;
    }
    ~DefaultHandler()
    {
        pthread_mutex_destroy(&lock_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DefaultHandler *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy);
            if (UnkBox *d = self->delegate_) {
                if (!self->forwarded_.empty()) self->disconnect_data(d);
                self->delegate_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                d->release();
            }
            if (UnkBox *cs = self->client_site_) {
                self->client_site_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                cs->release();
            }
            if (IClassFactory *cf = self->cf_) {
                self->cf_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(cf);
            }
            if (UnkBox *ah = self->advise_holder_) {
                self->advise_holder_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                ah->release();
            }
            if (IDataAdviseHolder_e *dh = self->data_holder_) {
                self->data_holder_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                dh->Release();
            }
            if (DataCache *c = self->cache_) {
                self->cache_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                c->Release();
            }
            retry.end();
        }
        delete self;
    }
    template <bool Sysv = false>
    HRESULT qi_impl(const GUID &iid, void **out)
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_IUnknown_e || *piid == IID_IOleObject_e) { AddRef(); *out = static_cast<IOleObject_ *>(this); return S_OK; }
        if (*piid == IID_IRunnableObject_e) { AddRef(); *out = static_cast<IRunnableObject_ *>(this); return S_OK; }
        if (*piid == IID_IPersist_e || *piid == IID_IPersistStorage_e) { AddRef(); *out = static_cast<IPersistStorage_ *>(this); return S_OK; }
        if (*piid == IID_IDataObject_e) { AddRef(); *out = static_cast<IDataObject_ *>(this); return S_OK; }
        if (*piid == IID_IViewObject_e || *piid == IID_IViewObject2_e) { AddRef(); *out = static_cast<IViewObject2_ *>(this); return S_OK; }
        if (*piid == IID_IOleCache_e || *piid == IID_IOleCache2_e) { AddRef(); *out = static_cast<IOleCache2_ *>(this); return S_OK; }
        if (*piid == IID_IMarshal_e) { AddRef(); *out = static_cast<IMarshal_e *>(&marshal_); return S_OK; }
        if (UnkBox *d = snap_box<Sysv>(delegate_)) {
            HRESULT hr = E_NOINTERFACE;
            if (tt_probe_com_iface(d->ptr, 3, true)) { tt::AppCall app; hr = d->ptr->QueryInterface(*piid, out); }
            d->release();
            return hr;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi_impl<false>(iid, out);
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    /* IOleObject */
    HRESULT WINAPI SetClientSite(tt::IUnknown *s) override
    {
        if (s && !tt_probe_com_iface(s, 3, true)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> pin(static_cast<IOleObject_ *>(this));
        if (s) { tt::AppCall app; s->AddRef(); }
        UnkBox *nb = s ? new (std::nothrow) UnkBox(s) : nullptr;
        if (s && !nb) { { tt::AppCall app; s->Release(); } return E_OUTOFMEMORY; }
        UnkBox *old = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            old = client_site_;
            client_site_ = nb;
        }
        if (old) old->release();
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetClientSite(tt::IUnknown **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        UnkBox *b = snap_box(client_site_);
        if (b) {
            tt::UnwindUndo b_u(b, [](void *p) { static_cast<UnkBox *>(p)->release(); });
            { tt::AppCall app; b->ptr->AddRef(); }
            if (!probe_poke_val(out, b->ptr)) {
                tt::com_release_safe(b->ptr);
                b_u.end();
                b->release();
                return E_POINTER;
            }
            b_u.end();
            b->release();
        } else if (!probe_poke_val(out, (tt::IUnknown *)nullptr)) {
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI SetHostNames(const WCHAR *, const WCHAR *) override { return S_OK; }
    HRESULT WINAPI Close(DWORD) override
    {
        UnkBox *old = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            old = delegate_;
            delegate_ = nullptr;
        }
        if (old) {
            tt::CallRefs refs;
            refs.hold(old, [](void *p) { static_cast<UnkBox *>(p)->release(); });
            disconnect_data(old);
        }
        return S_OK;
    }
    HRESULT WINAPI SetMoniker(DWORD, IMoniker *) override { return S_OK; }
    HRESULT WINAPI GetMoniker(DWORD, DWORD, IMoniker **out) override { if (!out) return E_INVALIDARG; if (!tt_poke_zero(out, sizeof(*out))) return E_POINTER; return E_FAIL; }
    HRESULT WINAPI InitFromData(IDataObject_ *d, BOOL, DWORD) override
    {
        if (!IsRunning()) return OLE_E_NOTRUNNING_;
        return d ? cache_->InitCache(d) : S_FALSE;
    }
    HRESULT WINAPI GetClipboardData(DWORD, IDataObject_ **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        if (!is_running_sysv()) return OLE_E_NOTRUNNING_;
        return cache_->QueryInterface(IID_IDataObject_e, (void **)out);
    }
    HRESULT WINAPI DoVerb(LONG, void *, tt::IUnknown *, LONG, HWND, const RECT_ *) override { return S_OK; }
    HRESULT WINAPI EnumVerbs(void **out) override
    {
        return api<HRESULT (WINAPI *)(const GUID *, void **)>("ole32", "OleRegEnumVerbs")(&clsid_, out);
    }
    HRESULT WINAPI Update() override
    {
        if (!IsRunning()) {
            HRESULT hr = Run(nullptr);
            if (hr < 0) return hr;
        }
        return S_OK;
    }
    HRESULT WINAPI IsUpToDate() override { return IsRunning() ? S_OK : OLE_E_NOTRUNNING_; }
    HRESULT WINAPI GetUserClassID(GUID *out) override
    {
        return (out && tt_probe_poke_copy(out, &clsid_, sizeof(clsid_))) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetUserType(DWORD form, WCHAR **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        WCHAR *tmp = nullptr;
        HRESULT hr = api<HRESULT (WINAPI *)(const GUID *, DWORD, WCHAR **)>("ole32", "OleRegGetUserType")(&clsid_, form, &tmp);
        if (hr >= 0) {
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), tmp)) {
                co_free(tmp);
                return E_POINTER;
            }
            return hr;
        }
        static const WCHAR wunk[] = { 'U','n','k','n','o','w','n',0 };
        WCHAR *s = (WCHAR *)co_alloc(sizeof(wunk));
        if (!s) return E_OUTOFMEMORY;
        memcpy(s, wunk, sizeof(wunk));
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), s)) {
            co_free(s);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetExtent(DWORD, SIZE_ *sz) override
    {
        if (!sz) return E_INVALIDARG;
        if (!IsRunning()) return OLE_E_NOTRUNNING_;
        SIZE_ s{};
        if (!tt_probe_peek_copy(&s, sz, sizeof(s))) return E_POINTER;
        tt::ScopedLock l(lock_);
        extent_ = s;
        return S_OK;
    }
    HRESULT WINAPI GetExtent(DWORD aspect, SIZE_ *sz) override
    {
        if (!sz) return E_POINTER;
        HRESULT chr = cache_->GetExtent(aspect, -1, nullptr, sz);
        if (chr == S_OK || chr == E_POINTER) return chr;
        SIZE_ s = {};
        bool blank = false;
        {
            tt::SysvScopedLock l(lock_);
            if (!delegate_) blank = true;
            else s = extent_;
        }
        if (!tt_probe_poke_copy(sz, &s, sizeof(s))) return E_POINTER;
        return blank ? OLE_E_BLANK_ : S_OK;
    }
    HRESULT WINAPI Advise(tt::IUnknown *sink, DWORD *conn) override
    {
        UnkBox *ah = snap_box<true>(advise_holder_);
        if (!ah) {
            tt::IUnknown *raw = nullptr;
            api<HRESULT (WINAPI *)(void **)>("ole32", "CreateOleAdviseHolder")((void **)&raw);
            if (!raw) return E_OUTOFMEMORY;
            UnkBox *nb = new (std::nothrow) UnkBox(raw);
            if (!nb) { raw->Release(); return E_OUTOFMEMORY; }
            UnkBox *drop = nullptr;
            {
                tt::SysvScopedLock l(lock_);
                if (!advise_holder_) { advise_holder_ = nb; ah = nb; ah->pin(); }
                else { ah = advise_holder_; ah->pin(); drop = nb; }
            }
            if (drop) drop->release();
        }
        HRESULT hr = ((IOleAdviseHolder_ *)ah->ptr)->Advise(sink, conn);
        ah->release();
        return hr;
    }
    HRESULT WINAPI Unadvise(DWORD conn) override
    {
        UnkBox *ah = snap_box(advise_holder_);
        if (!ah) return OLE_E_NOCONNECTION_;
        HRESULT hr = ((IOleAdviseHolder_ *)ah->ptr)->Unadvise(conn);
        ah->release();
        return hr;
    }
    HRESULT WINAPI EnumAdvise(void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        UnkBox *ah = snap_box(advise_holder_);
        if (!ah) return S_OK;
        HRESULT hr = ((IOleAdviseHolder_ *)ah->ptr)->EnumAdvise(out);
        ah->release();
        return hr;
    }
    HRESULT WINAPI GetMiscStatus(DWORD aspect, DWORD *st) override
    {
        return api<HRESULT (WINAPI *)(const GUID *, DWORD, DWORD *)>("ole32", "OleRegGetMiscStatus")(&clsid_, aspect, st);
    }
    HRESULT WINAPI SetColorScheme(void *) override { return IsRunning() ? S_OK : OLE_E_NOTRUNNING_; }

    /* IRunnableObject */
    HRESULT WINAPI GetRunningClass(GUID *out) override
    {
        return (out && tt_probe_poke_copy(out, &clsid_, sizeof(clsid_))) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Run(IBindCtx *) override
    {
        tt::SelfPin<tt::IUnknown> pin(static_cast<IOleObject_ *>(this));
        {
            tt::SysvScopedLock l(lock_);
            if (delegate_) return S_OK;
        }
        tt::IUnknown *d = nullptr;
        HRESULT hr;
        GUID iunk = IID_IUnknown_e;
        if (cf_) {
            if (!tt_probe_com_iface(cf_, 4, true)) return E_INVALIDARG;
            { tt::AppCall app; hr = cf_->CreateInstance(nullptr, iunk, (void **)&d); }
        } else {
            /* the default handler runs its object as a local server only (Windows: an in-process
             * registration alone gives REGDB_E_CLASSNOTREG) */
            auto cci = api<HRESULT (WINAPI *)(const GUID *, void *, DWORD, const GUID *, void **)>("ole32", "CoCreateInstance");
            hr = cci(&clsid_, nullptr, 4 /* CLSCTX_LOCAL_SERVER */, &iunk, (void **)&d);
        }
        if (hr < 0 || !d) return hr < 0 ? hr : E_FAIL;
        UnkBox *nb = new (std::nothrow) UnkBox(d);
        if (!nb) { tt::com_release_safe(d); return E_OUTOFMEMORY; }
        UnkBox *drop = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (!delegate_) { delegate_ = nb; nb->pin(); }
            else drop = nb;
        }
        if (drop) drop->release();
        else {
            tt::UnwindUndo nb_u(nb, [](void *p) { static_cast<UnkBox *>(p)->release(); });
            connect_data(nb);
            nb_u.end();
            nb->release();
        }
        return S_OK;
    }
    BOOL WINAPI IsRunning() override
    {
        tt::ScopedLock l(lock_);
        return delegate_ != nullptr;
    }
    HRESULT WINAPI LockRunning(BOOL, BOOL) override { return S_OK; }
    HRESULT WINAPI SetContainedObject(BOOL c) override { __atomic_store_n(&contained_, c, __ATOMIC_RELEASE); return S_OK; }

    /* IPersistStorage (delegate to cache_) */
    HRESULT WINAPI GetClassID(GUID *out) override { return cache_->GetClassID(out); }
    HRESULT WINAPI IsDirty() override { return cache_->IsDirty(); }
    HRESULT WINAPI InitNew(IStorage *stg) override { HRESULT hr = cache_->InitNew(stg); return hr < 0 ? hr : ole_stream(stg); }
    HRESULT WINAPI Load(IStorage *stg) override
    {
        HRESULT hr = cache_->Load(stg);
        if (hr >= 0) ole_stream(stg);   /* a storage opened for reading only stays without one */
        return hr;
    }
    /* every embedding's storage has an "\1Ole" stream (MS-OLEDS OLEStream); a new one is empty: version, no flags */
    static HRESULT WINAPI TT_NOSP ole_stream(IStorage *stg)
    {
        if (!stg || !tt_probe_com_iface(stg, 4, true)) return E_INVALIDARG;
        static const WCHAR name[] = { 1, 'O', 'l', 'e', 0 };
        static const DWORD header[5] = { 0x02000001, 0, 0, 0, 0 };
        WCHAR *g_name = guest_wstr_alloc(name, 4);
        if (!g_name) return E_OUTOFMEMORY;
        tt::UnwindUndo gn_u(g_name, tt_heap_free);
        IStream *s = nullptr;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = stg->CreateStream(g_name, 0x12 /* STGM_SHARE_EXCLUSIVE | STGM_READWRITE, not over one that is there */, 0, 0, &s); }
        gn_u.end();
        tt_heap_free(g_name);
        if (hr == (HRESULT)0x80030050 /* STG_E_FILEALREADYEXISTS */) return S_OK;
        if (hr < 0 || !s) return hr < 0 ? hr : E_FAIL;
        if (!tt_probe_com_iface(s, 5, true)) { tt::com_release_safe(s); return E_INVALIDARG; }
        tt::UnwindUndo s_u(s, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        void *g_hdr = guest_copy_alloc(header, sizeof header);
        if (!g_hdr) { s_u.end(); tt::com_release_safe(s); return E_OUTOFMEMORY; }
        tt::UnwindUndo gh_u(g_hdr, tt_heap_free);
        { tt::AppCall app; hr = s->Write(g_hdr, sizeof header, nullptr); }
        gh_u.end();
        tt_heap_free(g_hdr);
        s_u.end();
        tt::com_release_safe(s);
        return hr;
    }
    HRESULT WINAPI Save(IStorage *stg, BOOL same) override { return cache_->Save(stg, same); }
    HRESULT WINAPI SaveCompleted(IStorage *stg) override { return cache_->SaveCompleted(stg); }
    HRESULT WINAPI HandsOffStorage() override { return cache_->HandsOffStorage(); }

    /* IDataObject / IViewObject2 / IOleCache2 (delegate to cache_) */
    HRESULT WINAPI GetData(FORMATETC_ *f, STGMEDIUM_ *m) override { return cache_->GetData(f, m); }
    HRESULT WINAPI GetDataHere(FORMATETC_ *f, STGMEDIUM_ *m) override { return cache_->GetDataHere(f, m); }
    HRESULT WINAPI TT_NOSP __attribute__((noinline)) QueryGetData(FORMATETC_ *f) override
    {
        HRESULT hr = cache_->QueryGetData(f);
        if (hr < 0 && !IsRunning()) return OLE_E_NOTRUNNING_;
        return hr;
    }
    HRESULT WINAPI TT_NOSP __attribute__((noinline)) GetCanonicalFormatEtc(FORMATETC_ *i, FORMATETC_ *o) override { return cache_->GetCanonicalFormatEtc(i, o); }
    HRESULT WINAPI SetData(FORMATETC_ *f, STGMEDIUM_ *m, BOOL r) override { return cache_->SetData(f, m, r); }
    HRESULT WINAPI EnumFormatEtc(DWORD d, IEnumFORMATETC_ **o) override { return cache_->EnumFormatEtc(d, o); }
    /* The handler keeps the data advises itself (a data advise holder; the cache has none), so they outlive a
     * server. The notifications come from the server: a running one gets each advise at once, a later one in Run.
     * Without a server (or with one that has no IDataObject) an advise is held and stays silent. */
    HRESULT WINAPI DAdvise(FORMATETC_ *f, DWORD a, tt::IUnknown *s, DWORD *c) override
    {
        if (!f || !s || !c) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> pin(static_cast<IOleObject_ *>(this));
        IDataAdviseHolder_e *h = data_holder<true>(true);
        if (!h) return E_OUTOFMEMORY;
        tt::CallRefs refs;
        UnkBox *d = snap_box<true>(delegate_);
        if (d) refs.hold(d, [](void *p) { static_cast<UnkBox *>(p)->release(); });
        IDataObject_ *srv = data_of(d);
        if (d) refs.undo(d);
        if (srv) refs.hold(srv, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        /* a running server sends the first notification itself, from its live data: the holder must not too */
        HRESULT hr = h->Advise(static_cast<IDataObject_ *>(this), f, srv ? a & ~2u /* ADVF_PRIMEFIRST */ : a, s, c);
        if (hr >= 0 && srv && (hr = forward_advise(srv, f, a, s, *c)) < 0) { h->Unadvise(*c); *c = 0; }
        return hr;
    }
    HRESULT WINAPI DUnadvise(DWORD c) override
    {
        IDataAdviseHolder_e *h = data_holder<true>(false);
        if (!h) return OLE_E_NOCONNECTION_;
        HRESULT hr = h->Unadvise(c);
        DWORD remote = 0;
        bool found = false;
        {
            tt::SysvScopedLock l(lock_);
            for (size_t i = 0; i < forwarded_.size() && !found; i++)
                if (forwarded_[i].held == c) { remote = forwarded_[i].remote; forwarded_.erase(forwarded_.begin() + (long)i); found = true; }
        }
        if (found) {
            tt::CallRefs refs;
            UnkBox *d = snap_box<true>(delegate_);
            if (d) refs.hold(d, [](void *p) { static_cast<UnkBox *>(p)->release(); });
            if (IDataObject_ *srv = data_of(d)) {
                refs.hold(srv, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                if (tt_probe_com_iface(srv, 11, true)) { tt::AppCall app; srv->DUnadvise(remote); }
            }
        }
        return hr;
    }
    HRESULT WINAPI EnumDAdvise(void **o) override
    {
        if (!o) return E_POINTER;
        *o = nullptr;
        IDataAdviseHolder_e *h = data_holder(false);
        return h ? h->EnumAdvise(o) : S_OK;
    }
    HRESULT WINAPI Draw(DWORD a, LONG l, void *va, void *td, HDC ht, HDC hd, const RECT_ *rb, const RECT_ *rw, BOOL (WINAPI *c)(ULONG_PTR), ULONG_PTR d) override { return cache_->Draw(a, l, va, td, ht, hd, rb, rw, c, d); }
    HRESULT WINAPI GetColorSet(DWORD a, LONG l, void *va, void *td, HDC h, void **o) override { return cache_->GetColorSet(a, l, va, td, h, o); }
    HRESULT WINAPI Freeze(DWORD a, LONG l, void *va, DWORD *o) override { return cache_->Freeze(a, l, va, o); }
    HRESULT WINAPI Unfreeze(DWORD f) override { return cache_->Unfreeze(f); }
    HRESULT WINAPI SetAdvise(DWORD a, DWORD f, tt::IUnknown *s) override { return cache_->SetAdvise(a, f, s); }
    HRESULT WINAPI GetAdvise(DWORD *a, DWORD *f, tt::IUnknown **s) override { return cache_->GetAdvise(a, f, s); }
    HRESULT WINAPI GetExtent(DWORD a, LONG l, void *td, SIZE_ *sz) override
    {
        if (!sz) return E_POINTER;
        if (cache_->GetExtent(a, l, td, sz) == S_OK) return S_OK;
        SIZE_ ex;
        {
            tt::SysvScopedLock lk(lock_);
            if (!delegate_) { lk.unlock(); sz->cx = 0; sz->cy = 0; return OLE_E_BLANK_; }
            ex = extent_;
        }
        *sz = ex;
        return S_OK;
    }
    HRESULT WINAPI Cache(FORMATETC_ *f, DWORD a, DWORD *c) override { return cache_->Cache(f, a, c); }
    HRESULT WINAPI Uncache(DWORD c) override { return cache_->Uncache(c); }
    HRESULT WINAPI EnumCache(IEnumSTATDATA_ **o) override { return cache_->EnumCache(o); }
    HRESULT WINAPI InitCache(IDataObject_ *d) override { return cache_->InitCache(d); }
    HRESULT WINAPI UpdateCache(IDataObject_ *d, DWORD u, void *r) override { return cache_->UpdateCache(d, u, r); }
    HRESULT WINAPI DiscardCache(DWORD d) override { return cache_->DiscardCache(d); }
};

} // namespace ttole_ext

using namespace ttole_ext;

namespace {

void raise_rpc(DWORD st)
{
    api<void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *)>("kernel32", "RaiseException")(st, 0, 0, nullptr);
}

/* ---- Thread-local and global COM state ---- */
thread_local LONG t_cancel_count = 0;
thread_local GUID t_logical_tid = {};
thread_local bool t_logical_tid_set = false;
thread_local DWORD t_wow_param1 = 0, t_wow_param2 = 0;

pthread_mutex_t g_com_ext_lock = PTHREAD_MUTEX_INITIALIZER;
tt::IUnknown *g_activation_filter = nullptr;
tt::IUnknown *g_malloc_spy = nullptr;
bool g_malloc_spy_revoke_pending = false;
int g_malloc_spy_in_use = 0;
std::unordered_set<void *> g_malloc_spy_ptrs;
tt::IUnknown *g_surrogate = nullptr;
GUID g_surrogate_pid = {};
std::unordered_map<GUID, tt::IUnknown *, tt::GuidHash> g_channel_hooks;
bool g_debug_orpc_hook = false;

/* ---- User-marshal alignment & bounds-checked wire helpers (shared in util/wire_buf.h) ---- */
using tt::um_align;
using tt::align_len_checked;
using tt::add_len_checked;
using tt::um_put;
using tt::Wire;
using tt::buffer_end_of;
using tt::make_wire;
using tt::um_check_write;
inline DWORD um_ctx(const ULONG *flags) { return (flags && tt_mem_readable(flags, sizeof(ULONG))) ? (*flags & 0xFFFFu) : 0u; }
inline ULONG um_real_flags(const ULONG *flags) { return (flags && tt_mem_readable(flags, sizeof(ULONG))) ? *flags : 0u; }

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
void pma_free(PMemoryAllocator_ *pma, void *p)
{
    void *vtbl = nullptr;
    IMemAllocVtbl_ v = {};
    if (pma && tt_peek_copy(&vtbl, &pma->vtbl, sizeof(vtbl)) && vtbl && tt_peek_copy(&v, vtbl, sizeof(v))) {
        if (v.Allocate) {
            if (v.Free && tt_code_callable((const void *)v.Free)) { tt::AppCall app; v.Free(pma, p); }
            return;
        }
    }
    co_free(p);
}
void *pma_alloc(PMemoryAllocator_ *pma, ULONG n)
{
    if (pma) {
        void *vtbl = nullptr;
        if (!tt_peek_copy(&vtbl, &pma->vtbl, sizeof(vtbl))) return nullptr;
        if (vtbl) {
            IMemAllocVtbl_ v = {};
            if (!tt_peek_copy(&v, vtbl, sizeof(v))) return nullptr;
            if (v.Allocate) {
                if (!tt_code_callable((const void *)v.Allocate)) return nullptr;
                tt::AppCall app;
                return v.Allocate(pma, n ? n : 1);
            }
        }
    }
    return co_alloc(n ? n : 1);
}

} // namespace

int tt_ole32_malloc_spy_active = 0;

/* ================================================================== Shared COM Runtime (ole32 + combase) */

static WINAPI TT_NOSP HRESULT tt_CoCopyProxy(tt::IUnknown *proxy, tt::IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_INVALIDARG;
    *out = nullptr;
    if (!proxy || !tt_probe_com_iface(proxy, 3, true)) return E_INVALIDARG;
    IClientSecurity_ *cs = nullptr;
    HRESULT qhr = E_NOINTERFACE;
    GUID giid = IID_IClientSecurity_e;
    { tt::AppCall app; qhr = proxy->QueryInterface(giid, (void **)&cs); }
    if (qhr >= 0 && cs) {
        if (!tt_probe_com_iface(cs, 6, true)) { tt::com_release_safe(cs); return E_INVALIDARG; }
        tt::UnwindUndo cs_u(cs, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = cs->CopyProxy(proxy, out); }
        cs_u.end();
        tt::com_release_safe(cs);
        return hr;
    }
    { tt::AppCall app; proxy->AddRef(); }
    if (!tt_poke(out, proxy)) {
        tt::com_release_safe(proxy);
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_CoCreateInstanceFromApp(const GUID *clsid, tt::IUnknown *outer, DWORD ctx, void *reserved, DWORD count, MULTI_QI_ *results)
{
    if (reserved != nullptr || !clsid || !count || !results || !tt_mem_readable(clsid, sizeof(GUID))) {
        tt_set_last_error(0);
        return E_INVALIDARG;
    }
    bool fits = count <= SIZE_MAX / sizeof(MULTI_QI_) && tt_mem_writable(results, (size_t)count * sizeof(MULTI_QI_));
    for (DWORD i = 0; fits && i < count; i++) {
        if (!results[i].pIID) { tt_set_last_error(0); return E_INVALIDARG; }
    }
    if (tt_com_apartment() < 0) {
        tt_set_last_error(0);
        if (outer != nullptr) return E_INVALIDARG;
        return (HRESULT)0x800401F0;   /* before the context's bits and the array's size */
    }
    if (!fits || (ctx & ~0x87FFFFFFu)) { tt_set_last_error(0); return E_INVALIDARG; }
    return api<HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, void *, DWORD, MULTI_QI_ *)>("ole32", "CoCreateInstanceEx")(
        clsid, outer, ctx | 0x400000u /* CLSCTX_APPCONTAINER */, nullptr, count, results);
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
    if (t_cancel_count <= 0) { tt_set_last_error(0); return (HRESULT)0x80010140; }   /* CO_E_CANCEL_DISABLED */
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
    if (!tid || !tt_mem_writable(tid, sizeof(*tid))) return E_INVALIDARG;
    *tid = 0;
    return S_OK; /* Win11 26100: S_OK with *tid = 0 when no active cross-apartment call */
}

/* the calling thread's causality id, made at its first use (also IComThreadingInfo's, src/misc.cpp) */
GUID &tt_com_logical_tid(void)
{
    if (!t_logical_tid_set) {
        api<HRESULT (WINAPI *)(GUID *)>("ole32", "CoCreateGuid")(&t_logical_tid);
        t_logical_tid_set = true;
    }
    { extern void tt_ole_tls_set_uuid_initialized(void); tt_ole_tls_set_uuid_initialized(); }
    return t_logical_tid;
}
static WINAPI HRESULT tt_CoGetCurrentLogicalThreadId(GUID *id)
{
    if (!id || !tt_mem_writable(id, sizeof(*id))) return E_INVALIDARG;
    *id = tt_com_logical_tid();
    return S_OK;
}

static WINAPI DWORD tt_CoGetCurrentProcess(void)
{
    /* despite the name an id of the thread, and neither its thread id nor the process's */
    static DWORD last = 0x10000000;
    static thread_local DWORD id = __atomic_add_fetch(&last, 1, __ATOMIC_RELAXED);
    return id;
}

static WINAPI TT_NOSP HRESULT tt_CoGetDefaultContext(int apt_type, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (!tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    *out = nullptr;
    if (tt_com_apartment() < 0) return (HRESULT)0x800401F0;   /* CO_E_NOTINITIALIZED */
    GUID ig;
    if (!tt_probe_read_guid(iid, &ig)) return E_INVALIDARG;
    if (apt_type < -1 || apt_type > 3) return E_INVALIDARG;
    return api<HRESULT (WINAPI *)(const GUID &, void **)>("ole32", "CoGetObjectContext")(ig, out);
}

struct MqiBuf {
    DWORD count;
    bool committed;
    MULTI_QI_ items[1];
};
static void drain_mqi_buf(void *p)
{
    auto *m = static_cast<MqiBuf *>(p);
    if (!m) return;
    if (!tt_unwind_ending && !m->committed && m->count > 0) {
        tt::UnwindUndo retry(m, drain_mqi_buf, false, true);
        while (m->count > 0) {
            tt::IUnknown *u = m->items[--m->count].pItf;
            m->items[m->count].pItf = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (u) tt::com_release_safe(u);
        }
        retry.end();
    }
    tt_heap_free(m);
}

static WINAPI HRESULT tt_CoGetInstanceFromFile(void *server_info, GUID *clsid, tt::IUnknown *outer, DWORD ctx, DWORD mode,
                                               WCHAR *name, DWORD count, MULTI_QI_ *results)
{
    if (!name || !count || !results) return E_INVALIDARG;
    std::u16string name_snap;
    bool oom = false;
    if (!tt_peek_guest_wstr(name, name_snap, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
    size_t rbytes = 0, mb_bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(MULTI_QI_), &rbytes) || !tt_mem_writable(results, rbytes)) return E_INVALIDARG;
    if (!tt::checked_add(offsetof(MqiBuf, items), rbytes, &mb_bytes)) return E_OUTOFMEMORY;
    GUID c = {};
    if (clsid && !tt_peek_copy(&c, clsid, sizeof(c))) return E_INVALIDARG;
    auto *mbuf = static_cast<MqiBuf *>(tt_heap_alloc(mb_bytes, true));
    if (!mbuf) return E_OUTOFMEMORY;
    mbuf->count = count;
    mbuf->committed = true;   /* no owned pItf until the QI loop below */
    tt::CallRefs refs;
    refs.hold(mbuf, drain_mqi_buf);
    MULTI_QI_ *local_res = mbuf->items;
    if (!tt_peek_copy(local_res, results, rbytes)) return E_INVALIDARG;
    for (DWORD i = 0; i < count; i++) if (local_res[i].pItf) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return (HRESULT)0x800401F0;   /* CO_E_NOTINITIALIZED */
    auto fail_all = [&](HRESULT fhr) -> HRESULT {
        for (DWORD i = 0; i < count; i++) { local_res[i].pItf = nullptr; local_res[i].hr = fhr; }
        (void)tt_poke_copy(results, local_res, rbytes);
        return fhr;
    };
    for (DWORD i = 0; i < count; i++) { local_res[i].pItf = nullptr; local_res[i].hr = E_NOINTERFACE; }
    if (!tt_poke_copy(results, local_res, rbytes)) return E_INVALIDARG;
    if (c == CLSID_NULL_e) {
        HRESULT hr = api<HRESULT (WINAPI *)(const WCHAR *, GUID *)>("ole32", "GetClassFile")((const WCHAR *)name_snap.c_str(), &c);
        if (hr < 0) return hr;
    }
    std::u16string().swap(name_snap);   /* release before guest AppCalls / SEH unwind */
    tt::IUnknown *obj = nullptr;
    HRESULT hr = api<HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **)>("ole32", "CoCreateInstance")(
        &c, outer, ctx, &IID_IUnknown_e, (void **)&obj);
    (void)server_info;
    if (hr < 0) return fail_all(hr);
    if (!obj || !tt_probe_com_iface(obj, 3, true)) return fail_all(E_UNEXPECTED_);
    refs.hold(obj, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    IPersistFile_ *pf = nullptr;
    GUID giid = IID_IPersistFile_e;
    { tt::AppCall app; hr = obj->QueryInterface(giid, (void **)&pf); }
    if (hr >= 0 && pf) refs.hold(pf, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    if (hr < 0 || !pf || !tt_probe_com_iface(pf, 6, true)) {
        if (hr >= 0) hr = E_NOINTERFACE;
        return fail_all(hr);
    }
    { tt::AppCall app; hr = pf->Load(name, mode); }
    refs.undo(pf);
    if (hr < 0) return fail_all(hr);
    mbuf->committed = false;
    DWORD ok = 0;
    for (DWORD i = 0; i < count; i++) {
        local_res[i].pItf = nullptr;
        const GUID *piid = local_res[i].pIID;
        GUID req_iid{};
        if (piid && tt_peek_copy(&req_iid, piid, sizeof(req_iid))) {
            tt::AppCall app;
            local_res[i].hr = obj->QueryInterface(req_iid, (void **)&local_res[i].pItf);
        } else {
            local_res[i].hr = piid ? E_POINTER : E_INVALIDARG;
        }
        if (local_res[i].hr >= 0) ok++;
    }
    if (!tt_poke_copy(results, local_res, rbytes)) return E_POINTER;
    mbuf->committed = true;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (ok == count) return S_OK;
    return ok ? (HRESULT)0x00080012 /* CO_S_NOTALLINTERFACES */ : E_NOINTERFACE;
}

static WINAPI TT_NOSP HRESULT tt_CoGetInstanceFromIStorage(void *server_info, GUID *clsid, tt::IUnknown *outer, DWORD ctx,
                                                   IStorage *stg, DWORD count, MULTI_QI_ *results)
{
    if (!stg || !count || !results || !tt_probe_com_iface(stg, 18, true)) return E_INVALIDARG;
    size_t rbytes = 0, mb_bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(MULTI_QI_), &rbytes) || !tt_mem_writable(results, rbytes)) return E_INVALIDARG;
    if (!tt::checked_add(offsetof(MqiBuf, items), rbytes, &mb_bytes)) return E_OUTOFMEMORY;
    GUID c = {};
    if (clsid && !tt_peek_copy(&c, clsid, sizeof(c))) return E_INVALIDARG;
    auto *mbuf = static_cast<MqiBuf *>(tt_heap_alloc(mb_bytes, true));
    if (!mbuf) return E_OUTOFMEMORY;
    mbuf->count = count;
    mbuf->committed = true;
    tt::CallRefs refs;
    refs.hold(mbuf, drain_mqi_buf);
    MULTI_QI_ *local_res = mbuf->items;
    if (!tt_peek_copy(local_res, results, rbytes)) return E_INVALIDARG;
    for (DWORD i = 0; i < count; i++) { local_res[i].pItf = nullptr; local_res[i].hr = E_NOINTERFACE; }
    if (c == CLSID_NULL_e) {
        STATSTG st = {};
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = stg->Stat(&st, STATFLAG_NONAME); }
        if (hr < 0) return hr;
        c = st.clsid;
    }
    tt::IUnknown *obj = nullptr;
    HRESULT hr = api<HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **)>("ole32", "CoCreateInstance")(
        &c, outer, ctx, &IID_IUnknown_e, (void **)&obj);
    (void)server_info;
    if (hr < 0) return hr;
    if (!obj || !tt_probe_com_iface(obj, 3, true)) return E_UNEXPECTED_;
    refs.hold(obj, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    IPersistStorage_ *ps = nullptr;
    HRESULT qhr = E_NOINTERFACE;
    GUID giid = IID_IPersistStorage_e;
    { tt::AppCall app; qhr = obj->QueryInterface(giid, (void **)&ps); }
    if (qhr >= 0 && ps) {
        refs.hold(ps, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        if (!tt_probe_com_iface(ps, 7, true)) return E_NOINTERFACE;
        { tt::AppCall app; hr = ps->Load(stg); }
        refs.undo(ps);
        if (hr < 0) return hr;
    }
    mbuf->committed = false;
    DWORD ok = 0;
    for (DWORD i = 0; i < count; i++) {
        local_res[i].pItf = nullptr;
        const GUID *piid = local_res[i].pIID;
        GUID req_iid{};
        if (piid && tt_peek_copy(&req_iid, piid, sizeof(req_iid))) {
            tt::AppCall app;
            local_res[i].hr = obj->QueryInterface(req_iid, (void **)&local_res[i].pItf);
        } else {
            local_res[i].hr = piid ? E_POINTER : E_INVALIDARG;
        }
        if (local_res[i].hr >= 0) ok++;
    }
    if (!tt_poke_copy(results, local_res, rbytes)) return E_POINTER;
    mbuf->committed = true;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (ok == count) return S_OK;
    return ok ? (HRESULT)0x00080012 : E_NOINTERFACE;
}

static WINAPI BOOL tt_CoIsHandlerConnected(tt::IUnknown *unk)
{
    if (!unk || !tt_probe_com_iface(unk, 3, true)) return FALSE;
    DWORD pid = 0; uint64_t oid = 0;
    if (orpc::is_proxy(unk, &pid, &oid)) return TRUE;
    IRunnableObject_ *ro = nullptr;
    HRESULT qhr = E_NOINTERFACE;
    GUID giid = IID_IRunnableObject_e;
    { tt::AppCall app; qhr = unk->QueryInterface(giid, (void **)&ro); }
    if (qhr >= 0 && ro) {
        if (!tt_probe_com_iface(ro, 6, true)) { tt::com_release_safe(ro); return FALSE; }
        tt::UnwindUndo ro_u(ro, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        BOOL r = FALSE;
        { tt::AppCall app; r = ro->IsRunning(); }
        ro_u.end();
        tt::com_release_safe(ro);
        return r;
    }
    return TRUE;
}

static WINAPI BOOL tt_CoIsOle1Class(const GUID *clsid)
{
    GUID cg;
    if (!tt_probe_read_guid(clsid, &cg)) return FALSE;
    char key[96], g[40];
    tt_guid_format_a(cg, g, sizeof g, true, true);
    snprintf(key, sizeof key, "CLSID\\%s\\Ole1Class", g);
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
    if (!stm || !tt_probe_com_iface(stm, 5, true)) return E_INVALIDARG;
    return tt_istream_write_exact(stm, &hr_val, sizeof hr_val, nullptr, E_FAIL, false, true);
}
static WINAPI HRESULT tt_CoUnmarshalHresult(IStream *stm, HRESULT *out)
{
    if (!stm || !out || !tt_mem_writable(out, sizeof *out) || !tt_probe_com_iface(stm, 5, true)) return E_INVALIDARG;
    HRESULT val = 0;
    HRESULT hr = tt_istream_read_exact(stm, &val, sizeof val, nullptr, E_FAIL, false, true);
    if (hr >= 0) return tt_poke(out, val) ? S_OK : E_INVALIDARG;
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_CoQueryClientBlanket(DWORD *authn_svc, DWORD *authz_svc, WCHAR **princ, DWORD *authn_level,
                                              DWORD *imp_level, void **privs, DWORD *caps)
{
    IServerSecurity_ *ss = nullptr;
    HRESULT hr = api<HRESULT (WINAPI *)(const GUID &, void **)>("ole32", "CoGetCallContext")(IID_IServerSecurity_e, (void **)&ss);
    if (hr >= 0 && ss) {
        if (!tt_probe_com_iface(ss, 4, true)) { tt::com_release_safe(ss); return E_INVALIDARG; }
        tt::UnwindUndo ss_u(ss, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        { tt::AppCall app; hr = ss->QueryBlanket(authn_svc, authz_svc, princ, authn_level, imp_level, privs, caps); }
        ss_u.end();
        tt::com_release_safe(ss);
        return hr;
    }
    return hr < 0 ? hr : RPC_E_CALL_COMPLETE_; /* no active remote ORPC call: do not touch out-params */
}

static WINAPI TT_NOSP HRESULT tt_CoQueryProxyBlanket(tt::IUnknown *proxy, DWORD *authn_svc, DWORD *authz_svc, WCHAR **princ,
                                             DWORD *authn_level, DWORD *imp_level, void **auth_info, DWORD *caps)
{
    if (!proxy || !tt_probe_com_iface(proxy, 3, true)) return E_INVALIDARG;
    IClientSecurity_ *cs = nullptr;
    HRESULT qhr = E_NOINTERFACE;
    GUID giid = IID_IClientSecurity_e;
    { tt::AppCall app; qhr = proxy->QueryInterface(giid, (void **)&cs); }
    if (qhr >= 0 && cs) {
        if (!tt_probe_com_iface(cs, 4, true)) { tt::com_release_safe(cs); return E_INVALIDARG; }
        tt::UnwindUndo cs_u(cs, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = cs->QueryBlanket(proxy, authn_svc, authz_svc, princ, authn_level, imp_level, auth_info, caps); }
        cs_u.end();
        tt::com_release_safe(cs);
        return hr;
    }
    if ((authn_svc && !tt_poke(authn_svc, (DWORD)10)) ||
        (authz_svc && !tt_poke(authz_svc, (DWORD)0)) ||
        (princ && !tt_poke(princ, (WCHAR *)nullptr)) ||
        (authn_level && !tt_poke(authn_level, (DWORD)6)) ||
        (imp_level && !tt_poke(imp_level, (DWORD)3)) ||
        (auth_info && !tt_poke(auth_info, (void *)nullptr)) ||
        (caps && !tt_poke(caps, (DWORD)0)))
        return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_CoRegisterActivationFilter(tt::IUnknown *filter)
{
    if (!filter) return E_INVALIDARG;
    /* Win11 26100 (S148-RP-35): COM does not AddRef; re-registering the same pointer returns S_OK,
     * a different pointer returns CO_E_ACTIVATIONFILTER_ALREADY_REGISTERED (0x80004021). */
    tt::ScopedLock l(g_com_ext_lock);
    if (g_activation_filter == filter) return S_OK;
    if (g_activation_filter) return (HRESULT)0x80004021u;
    g_activation_filter = filter;
    return S_OK;
}

static WINAPI HRESULT tt_CoRegisterChannelHook(const GUID *ext_uuid, tt::IUnknown *hook)
{
    if (!ext_uuid || !hook || !tt_mem_readable(ext_uuid, sizeof(GUID)) || !tt_probe_com_iface(hook, 3, true)) return E_INVALIDARG;
    GUID id{};
    if (!tt_peek_copy(&id, ext_uuid, sizeof(GUID))) return E_INVALIDARG;
    { tt::AppCall app; hook->AddRef(); }
    tt::IUnknown *old = nullptr;
    {
        tt::SysvScopedLock l(g_com_ext_lock);
        auto it = g_channel_hooks.find(id);
        if (it != g_channel_hooks.end()) {
            old = it->second;
            it->second = hook;
        } else {
            if (!tt::try_hash_insert_probe(g_channel_hooks)) {
                l.unlock();
                tt::com_release_safe(hook);
                return E_OUTOFMEMORY;
            }
            g_channel_hooks.emplace(id, hook);
        }
    }
    if (old) { tt::AppCall app; old->Release(); }
    return S_OK;
}

static WINAPI HRESULT tt_CoRegisterMallocSpy(tt::IUnknown *spy)
{
    if (!spy || !tt_probe_com_iface(spy, 3, true)) return E_INVALIDARG;
    static const GUID IID_IMallocSpy_ = { 0x0000001d, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    GUID giid = IID_IMallocSpy_;
    void *im = nullptr;
    HRESULT qhr = E_NOINTERFACE;
    { tt::AppCall app; qhr = spy->QueryInterface(giid, &im); }
    if (qhr < 0 || !im) return E_INVALIDARG;
    /* Probe 15-slot vtable readability & IUnknown 0..2; IMallocSpy slots 3..14 are probed at call time (Win11 parity). */
    if (!tt_probe_com_iface(im, 15, false) || !tt_probe_com_slots(im, {}, true)) {
        tt::com_release_safe(static_cast<tt::IUnknown *>(im));
        return E_INVALIDARG;
    }
    tt::IUnknown *ms = (tt::IUnknown *)im;
    bool already = false;
    {
        tt::SysvScopedLock l(g_com_ext_lock);
        if (g_malloc_spy) already = true;
        else {
            g_malloc_spy = ms;
            g_malloc_spy_revoke_pending = false;
            g_malloc_spy_ptrs.clear();
            __atomic_store_n(&tt_ole32_malloc_spy_active, 1, __ATOMIC_RELEASE);
        }
    }
    if (already) { tt::com_release_safe(ms); return CO_E_OBJISREG_; }
    return S_OK;
}
static WINAPI HRESULT tt_CoRevokeMallocSpy(void)
{
    tt::IUnknown *old = nullptr;
    {
        tt::ScopedLock l(g_com_ext_lock);
        if (!g_malloc_spy) return CO_E_OBJNOTREG_;
        if (!g_malloc_spy_ptrs.empty() || g_malloc_spy_in_use > 0) {
            g_malloc_spy_revoke_pending = true;
            return (HRESULT)0x80070005u; /* E_ACCESSDENIED */
        }
        old = g_malloc_spy;
        g_malloc_spy = nullptr;
        g_malloc_spy_revoke_pending = false;
        __atomic_store_n(&tt_ole32_malloc_spy_active, 0, __ATOMIC_RELEASE);
    }
    tt::com_release_safe(old);
    return S_OK;
}
tt::IUnknown *tt_ole32_pin_malloc_spy(void)
{
    if (!__atomic_load_n(&tt_ole32_malloc_spy_active, __ATOMIC_ACQUIRE)) return nullptr;
    tt::SysvScopedLock l(g_com_ext_lock);
    if (!g_malloc_spy) return nullptr;   /* one whose revoke waits for its blocks still sees new ones (Windows 11) */
    g_malloc_spy_in_use++;
    return g_malloc_spy;
}
bool tt_ole32_malloc_spy_is_spied(void *p)
{
    if (!p) return false;
    tt::SysvScopedLock l(g_com_ext_lock);
    return g_malloc_spy_ptrs.find(p) != g_malloc_spy_ptrs.end();
}
void tt_ole32_malloc_spy_track_alloc(void *p)
{
    if (!p) return;
    tt::SysvScopedLock l(g_com_ext_lock);
    if (g_malloc_spy && tt::try_hash_insert_probe(g_malloc_spy_ptrs)) g_malloc_spy_ptrs.insert(p);
}
void tt_ole32_malloc_spy_track_free(void *p)
{
    if (!p) return;
    tt::SysvScopedLock l(g_com_ext_lock);
    g_malloc_spy_ptrs.erase(p);
}
void tt_ole32_unpin_malloc_spy(tt::IUnknown *s)
{
    if (!s) return;
    tt::IUnknown *drop = nullptr;
    {
        tt::SysvScopedLock l(g_com_ext_lock);
        if (--g_malloc_spy_in_use == 0 && g_malloc_spy && g_malloc_spy_revoke_pending && g_malloc_spy_ptrs.empty()) {
            drop = g_malloc_spy;
            g_malloc_spy = nullptr;
            g_malloc_spy_revoke_pending = false;
            __atomic_store_n(&tt_ole32_malloc_spy_active, 0, __ATOMIC_RELEASE);
        }
    }
    if (drop) tt::com_release_safe(drop);
}

static WINAPI HRESULT tt_CoRegisterSurrogate(tt::IUnknown *surrogate)
{
    if (!surrogate || !tt_probe_com_iface(surrogate, 3, true)) return E_INVALIDARG;
    { tt::AppCall app; surrogate->AddRef(); }
    tt::IUnknown *old = nullptr;
    {
        tt::ScopedLock l(g_com_ext_lock);
        old = g_surrogate;
        g_surrogate = surrogate;
    }
    if (old) { tt::AppCall app; old->Release(); }
    return S_OK;
}
static WINAPI HRESULT tt_CoRegisterSurrogateEx(const GUID *pid, void *reserved)
{
    if (!pid) return E_INVALIDARG;
    /* Probe pid outside lock; outside an initialized surrogate apartment Windows returns 0x800401F1 */
    if (tt_com_apartment() < 0 || reserved != nullptr || !tt_mem_readable(pid, sizeof(GUID))) return (HRESULT)0x800401F1;
    GUID local_pid;
    memcpy(&local_pid, pid, sizeof(local_pid));
    tt::ScopedLock l(g_com_ext_lock);
    g_surrogate_pid = local_pid;
    return S_OK;
}

bool tt_ole32_is_surrogate_registered(void)
{
    tt::SysvScopedLock l(g_com_ext_lock);
    static const GUID zero_guid{};
    return g_surrogate != nullptr || !(g_surrogate_pid == zero_guid);
}

static WINAPI HRESULT tt_CoSwitchCallContext(tt::IUnknown *new_obj, tt::IUnknown **old_obj)
{
    if (!old_obj || !tt_mem_writable(old_obj, sizeof(*old_obj))) return E_INVALIDARG;
    /* Do not require callable vtable slots at switch time (CoGetCallContext validates slot 0 at call time; Win11 parity). */
    if (new_obj && !tt_probe_com_iface(new_obj, 3, false)) return E_INVALIDARG;
    *old_obj = tt_com_switch_call_context(new_obj);
    return S_OK;
}

static WINAPI HRESULT tt_CoGetActivationState(GUID guid, DWORD arg2, DWORD *arg3)
{
    (void)guid; (void)arg2;
    if (!arg3 || !tt_mem_writable(arg3, sizeof(*arg3))) return E_INVALIDARG;
    *arg3 = 0;
    return S_OK;
}
static WINAPI HRESULT tt_CoGetCallState(int arg1, ULONG *arg2)
{
    if (!arg2 || (arg1 != 0 && arg1 != 1) || !tt_mem_writable(arg2, sizeof(ULONG))) return E_INVALIDARG;
    *arg2 = 0;
    return S_OK;
}
static WINAPI HRESULT tt_CoInitializeWOW(DWORD x, DWORD y)
{
    t_wow_param1 = x;
    t_wow_param2 = y;
    return api<HRESULT (WINAPI *)(void *, DWORD)>("ole32", "CoInitializeEx")(nullptr, 2 /* COINIT_APARTMENTTHREADED */);
}
static WINAPI BOOL tt_DllDebugObjectRPCHook(BOOL enable, void *reserved)
{
    (void)reserved;
    tt::ScopedLock l(g_com_ext_lock);
    g_debug_orpc_hook = enable != 0;
    return TRUE;
}

/* ================================================================== ole32-specific runtime helpers */

static WINAPI HMODULE tt_CoLoadLibrary(const WCHAR *name, BOOL auto_free)
{
    (void)auto_free;
    if (!name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    return api<HMODULE (WINAPI *)(const WCHAR *, HANDLE, DWORD)>("kernel32", "LoadLibraryExW")(name, nullptr, 8 /* LOAD_WITH_ALTERED_SEARCH_PATH */);
}
static WINAPI void tt_CoFreeLibrary(HMODULE h)
{
    if (h) api<BOOL (WINAPI *)(HMODULE)>("kernel32", "FreeLibrary")(h);
}
static WINAPI DWORD tt_CoBuildVersion(void) { return (23u << 16) | 824u; }
static WINAPI DWORD tt_OleBuildVersion(void) { return (23u << 16) | 824u; }

/* Win11 26100 CoSetState is a no-op returning S_OK without AddRef/Release (oracle pass 28); it exports no CoGetState. */
static WINAPI HRESULT tt_CoSetState(tt::IUnknown *) { return S_OK; }
static WINAPI TT_NOSP HRESULT tt_DestroyRunningObjectTable(void)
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
static WINAPI TT_NOSP HRESULT tt_Ole32DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    *out = nullptr;
    GUID cg, ig;
    if (!tt_probe_read_guid(clsid, &cg) || !tt_probe_read_guid(iid, &ig)) return E_INVALIDARG;
    return tt_com_builtin_class_object(cg, ig, out);
}
static WINAPI HRESULT tt_OleInitializeWOW(DWORD x, DWORD y)
{
    t_wow_param1 = x;
    t_wow_param2 = y;
    return api<HRESULT (WINAPI *)(void *)>("ole32", "OleInitialize")(nullptr);
}
static WINAPI WCHAR *tt_PropSysAllocString(const WCHAR *s)
{
    return tt_SysAllocString(s);
}
static WINAPI void tt_PropSysFreeString(WCHAR *s)
{
    if (s) tt_SysFreeString(s);
}

/* ================================================================== Monikers */

/* MkParseDisplayName's "clsid:" names: the CLSID, bare or in braces, text kept with the moniker, an optional ':' */
HRESULT tt_class_moniker_parse(const std::u16string &name, ULONG *eaten, IMoniker **out)
{
    std::u16string_view all(name), s = all.substr(6);   /* the caller saw the prefix */
    size_t end = s.find(u':');
    bool colon = end != s.npos;
    if (colon) s = s.substr(0, end);
    size_t total = 6 + s.size() + colon;
    bool braces = !s.empty() && s[0] == u'{';
    if (s.size() < 36u + braces * 2u || (braces && s[37] != u'}')) return (HRESULT)0x800401E4;   /* MK_E_SYNTAX */
    std::u16string g = u"{" + std::u16string(s.substr(braces, 36)) + u"}";
    GUID clsid;
    if ((s.size() - 36 - braces * 2 + 1) > UINT32_MAX / sizeof(WCHAR)) return (HRESULT)0x800401E4;   /* ULONG wire limit */
    if (api<HRESULT (WINAPI *)(const WCHAR *, GUID *)>("ole32", "IIDFromString")((const WCHAR *)g.c_str(), &clsid) < 0) return (HRESULT)0x800401E4;
    std::u16string_view tail = s.substr(36 + braces * 2);
    ClassMoniker *m = new (std::nothrow) ClassMoniker(clsid);
    if (!m) return E_OUTOFMEMORY;
    if (!m->set_data(tail.data(), tail.size())) { m->Release(); return E_OUTOFMEMORY; }
    *out = m;
    *eaten = (ULONG)total;
    return S_OK;
}
static WINAPI HRESULT tt_CreateClassMoniker(const GUID *clsid, IMoniker **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof *out)) return E_POINTER;
    *out = nullptr;
    if (!clsid) return E_INVALIDARG;
    GUID c;
    if (!tt_probe_read_guid(clsid, &c)) return E_POINTER;
    auto *mk = new (std::nothrow) ClassMoniker(c);
    if (!mk) return E_OUTOFMEMORY;
    IMoniker *iface = mk;
    if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) { mk->Release(); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_CreateObjrefMoniker(tt::IUnknown *u, IMoniker **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof *out)) return E_POINTER;
    *out = nullptr;
    if (u) {
        if (!tt_probe_com_iface(u, 3, true) || !tt::com_addref_safe(u)) return E_INVALIDARG;
    }
    ObjrefMoniker *m = ObjrefMoniker::create(u);
    if (!m) {
        if (u) tt::com_release_safe(u);
        return E_OUTOFMEMORY;
    }
    if (!tt_poke(out, static_cast<IMoniker *>(m))) {
        m->Release();
        return E_POINTER;
    }
    return S_OK;
}
static HRESULT make_class_moniker_cls(const GUID &iid, void **out)
{
    ClassMoniker *m = new (std::nothrow) ClassMoniker(CLSID_NULL_e);
    if (!m) return E_OUTOFMEMORY;
    HRESULT hr = m->QueryInterface(iid, out);
    m->Release();
    return hr;
}
static HRESULT make_objref_moniker_cls(const GUID &iid, void **out)
{
    ObjrefMoniker *m = ObjrefMoniker::create(nullptr);
    if (!m) return E_OUTOFMEMORY;
    HRESULT hr = m->QueryInterface(iid, out);
    m->Release();
    return hr;
}
TT_COM_CLASS(class_moniker, CLSID_ClassMoniker_, make_class_moniker_cls)
TT_COM_CLASS(objref_moniker, CLSID_ObjrefMoniker_, make_objref_moniker_cls)
/* MonikerCommonPrefixWith: the generic composite prefix walk (Windows; Wine's moniker.c tests). Two atomic
 * monikers have no generic prefix; when the first components already differ, a single atomic side asks
 * that component for its own prefix, two composites have none (S_OK, NULL). */
struct MonikerVec {
    std::vector<IMoniker *> v;
    size_t idx = 0;
};
static void moniker_vec_drain(void *p)
{
    auto *mv = static_cast<MonikerVec *>(p);
    if (!mv) return;
    tt::UnwindUndo u(mv, moniker_vec_drain);
    while (mv->idx < mv->v.size()) {
        IMoniker *m = mv->v[mv->idx++];
        if (m) tt::com_release_safe(m);
    }
    u.end();
    delete mv;
}
static void moniker_components(IMoniker *m, std::vector<IMoniker *> &v)
{
    if (!tt_probe_com_iface(m, 13, true)) return;
    IEnumMoniker *e = nullptr;
    HRESULT ehr = E_FAIL;
    { tt::AppCall app; ehr = m->Enum(TRUE, &e); }
    if (ehr >= 0 && e) {
        tt::UnwindUndo e_undo(e, [](void *p) { tt::com_release_safe(static_cast<IEnumMoniker *>(p)); });
        if (tt_probe_com_iface(e, 4, true)) {
            IMoniker *c = nullptr;
            for (;;) {
                HRESULT nhr = S_FALSE;
                { tt::AppCall app; nhr = e->Next(1, &c, nullptr); }
                if (nhr != S_OK || !c) break;
                if (!tt::try_vec_grow(v, v.size() + 1u)) {
                    tt::com_release_safe(c);
                    break;
                }
                v.push_back(c);
                c = nullptr;
            }
        }
        e_undo.end();
        tt::com_release_safe(e);
    }
    if (v.empty() && tt::try_vec_grow(v, 1u)) { { tt::AppCall app; m->AddRef(); } v.push_back(m); }
}
static WINAPI HRESULT tt_MonikerCommonPrefixWith(IMoniker *a, IMoniker *b, IMoniker **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    *out = nullptr;
    if (!a || !b) return MK_E_NOPREFIX_;
    if (!tt_probe_com_iface(a, 19, true) || !tt_probe_com_iface(b, 19, true)) return E_INVALIDARG;
    auto *ca_box = new (std::nothrow) MonikerVec();
    auto *cb_box = new (std::nothrow) MonikerVec();
    if (!ca_box || !cb_box) { delete ca_box; delete cb_box; return E_OUTOFMEMORY; }
    tt::UnwindUndo ca_undo(ca_box, moniker_vec_drain);
    tt::UnwindUndo cb_undo(cb_box, moniker_vec_drain);
    std::vector<IMoniker *> &ca = ca_box->v;
    std::vector<IMoniker *> &cb = cb_box->v;
    moniker_components(a, ca);
    moniker_components(b, cb);
    size_t k = 0;
    while (k < ca.size() && k < cb.size()) {
        if (!tt_probe_com_iface(ca[k], 14, true)) break;
        HRESULT eq = S_FALSE;
        { tt::AppCall app; eq = ca[k]->IsEqual(cb[k]); }
        if (eq != S_OK) break;
        k++;
    }
    HRESULT hr = S_OK;
    IMoniker *res = nullptr;
    bool wrote_out = false;
    tt::CallRefs acc_refs;
    auto rel_mk = [](void *p) { tt::com_release_safe(static_cast<IMoniker *>(p)); };
    if (ca.size() == 1 && cb.size() == 1) hr = MK_E_NOPREFIX_;
    else if (!k) {
        if (ca.size() == 1 || cb.size() == 1) {
            if (!ca.empty() && !cb.empty() && tt_probe_com_iface(ca[0], 19, true)) {
                { tt::AppCall app; hr = ca[0]->CommonPrefixWith(cb[0], out); }
                wrote_out = true;
                if (hr == MK_S_ME_ && ca.size() > 1) hr = S_OK;
                else if (hr == MK_S_HIM_ && cb.size() > 1) hr = S_OK;
                else if (hr == MK_S_US_) hr = (ca.size() == 1) ? MK_S_ME_ : MK_S_HIM_;
            } else {
                hr = MK_E_NOPREFIX_;
            }
        }
    }
    else if (k == ca.size() && k == cb.size()) hr = MK_S_US_;
    else if (k == ca.size()) { { tt::AppCall app; a->AddRef(); } res = a; acc_refs.hold(res, rel_mk); hr = MK_S_ME_; }
    else if (k == cb.size()) { { tt::AppCall app; b->AddRef(); } res = b; acc_refs.hold(res, rel_mk); hr = MK_S_HIM_; }
    if (hr >= 0 && k && !res && !wrote_out) {   /* a new composite of the k shared components */
        typedef HRESULT (WINAPI *cgc_t)(IMoniker *, IMoniker *, IMoniker **);
        cgc_t cgc = api<cgc_t>("ole32", "CreateGenericComposite");
        IMoniker *acc = ca[0];
        if (tt_probe_com_iface(acc, 3, true)) {
            { tt::AppCall app; acc->AddRef(); }
            acc_refs.hold(acc, rel_mk);
            for (size_t i = 1; i < k && acc; i++) {
                IMoniker *next = nullptr;
                if (!cgc || cgc(acc, ca[i], &next) < 0) next = nullptr;
                if (next) acc_refs.hold(next, rel_mk);
                acc_refs.undo(acc);
                acc = next;
            }
        } else {
            acc = nullptr;
        }
        if (!acc) hr = E_OUTOFMEMORY;
        res = acc;
    }
    if (!wrote_out && res) {
        if (tt_poke(out, res)) {
            acc_refs.give(res);
        } else {
            acc_refs.undo(res);
            hr = E_POINTER;
        }
    }
    cb_undo.end();
    moniker_vec_drain(cb_box);
    ca_undo.end();
    moniker_vec_drain(ca_box);
    return hr;
}

/* ================================================================== DataCache / DefaultHandler / OLE Creation / Drawing / Icons */

static WINAPI HRESULT tt_CreateDataCache(tt::IUnknown *outer, const GUID *clsid, const GUID *iid, void **out)
{
    if (!out) return E_INVALIDARG;
    void *z = nullptr;
    if (!tt_mem_writable(out, sizeof *out) || !tt_probe_poke_copy(out, &z, sizeof z)) return E_POINTER;
    GUID cg = CLSID_NULL_e, ig;
    if (!iid || !tt_probe_read_guid(iid, &ig)) return E_INVALIDARG;
    if (clsid && !tt_probe_read_guid(clsid, &cg)) return E_INVALIDARG;
    if (outer && (!(ig == IID_IUnknown_e) || !tt_probe_com_iface(outer, 3, true))) return E_INVALIDARG;
    DataCache *dc = new (std::nothrow) DataCache(cg, outer);
    if (!dc) return E_OUTOFMEMORY;
    if (outer) {
        void *unk = dc->inner_unk();
        if (!tt_probe_poke_copy(out, &unk, sizeof unk)) {
            dc->inner_unk()->Release();
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT hr = dc->QueryInterface(ig, out);
    dc->Release();
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_OleCreateDefaultHandler(const GUID *clsid, tt::IUnknown *outer, const GUID *iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    GUID cg, ig;
    if (!tt_probe_read_guid(clsid, &cg) || !tt_probe_read_guid(iid, &ig)) return E_INVALIDARG;
    if (outer && !(ig == IID_IUnknown_e)) return CLASS_E_NOAGGREGATION_;
    DefaultHandler *h = DefaultHandler::create(cg, nullptr);
    if (!h) return E_OUTOFMEMORY;
    HRESULT hr = h->QueryInterface(ig, out);
    h->Release();
    return hr;
}

static WINAPI HRESULT tt_OleCreateEmbeddingHelper(const GUID *clsid, tt::IUnknown *outer, DWORD flags, IClassFactory *cf, const GUID *iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    GUID cg, ig;
    if (!tt_probe_read_guid(clsid, &cg) || !tt_probe_read_guid(iid, &ig)) return E_INVALIDARG;
    if (cf && !tt_probe_com_iface(cf, 4, true)) return E_INVALIDARG;
    if (outer && !(ig == IID_IUnknown_e)) return CLASS_E_NOAGGREGATION_;
    DefaultHandler *h = DefaultHandler::create(cg, cf);
    if (!h) return E_OUTOFMEMORY;
    if (cf && !(flags & 0x00010000u /* EMBDHLP_DELAYCREATE */)) {
        HRESULT rhr = h->Run(nullptr);
        if (rhr < 0) { h->Release(); return rhr; }
    }
    HRESULT hr = h->qi_impl<true>(ig, out);
    h->Release();
    return hr;
}

static HRESULT handler_from_data(IDataObject_ *src, const GUID *iid, DWORD render, FORMATETC_ *fmt, tt::IUnknown *site,
                                 IStorage *stg, void **out)
{
    DefaultHandler *h = DefaultHandler::create(CLSID_NULL_e, nullptr);
    if (!h) return E_OUTOFMEMORY;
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
static WINAPI HRESULT tt_OleCreateFromData(IDataObject_ *src, const GUID *iid, DWORD render, FORMATETC_ *fmt,
                                           tt::IUnknown *site, IStorage *stg, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    *out = nullptr;
    GUID ig;
    if (!src || !tt_probe_read_guid(iid, &ig) || !stg || !tt_probe_com_iface(src, 6, true)) return E_INVALIDARG;
    /* Win11: OleCreateFromData only creates embedded objects from OLE embedding formats (not raw DIB/EMF). */
    auto reg_cf = api<UINT (WINAPI *)(const char *)>("user32", "RegisterClipboardFormatA");
    static const char *const emb_names[] = { "Embed Source", "Embedded Object", "FileNameW", "FileName" };
    bool has_embed = false;
    if (reg_cf) {
        for (const char *nm : emb_names) {
            UINT cf = reg_cf(nm);
            if (!cf) continue;
            FORMATETC_ qf = { (WORD)cf, nullptr, 1 /* DVASPECT_CONTENT */, -1, 1 | 8 /* TYMED_HGLOBAL | TYMED_ISTORAGE */ };
            HRESULT qhr = S_FALSE;
            { tt::AppCall app; qhr = src->QueryGetData(&qf); }
            if (qhr == S_OK) { has_embed = true; break; }
        }
    }
    if (!has_embed) return DV_E_FORMATETC_;
    return handler_from_data(src, &ig, render, fmt, site, stg, out);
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
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    *out = nullptr;
    GUID ig;
    if (!mk || !tt_probe_read_guid(iid, &ig) || !stg) return E_INVALIDARG;
    DefaultHandler *h = DefaultHandler::create(CLSID_NULL_e, nullptr);
    if (!h) return E_OUTOFMEMORY;
    HRESULT hr = h->InitNew(stg);
    if (hr >= 0 && site) h->SetClientSite(site);
    if (hr >= 0) {
        h->SetMoniker(1 /* OLEWHICHMK_OBJFULL */, mk);
        if (render == 2 && fmt) { DWORD c = 0; h->Cache(fmt, 0, &c); }
        hr = h->qi_impl<true>(ig, out);
    }
    h->Release();
    return hr;
}
/* OleCreateFromData's embed-format gate is not a link's (bug: DV_E_FORMATETC for every link source).
 * shortcut: no "Link Source" moniker is read from src, upgrade when a program needs the link bound to it */
static WINAPI HRESULT tt_OleCreateLinkFromData(IDataObject_ *src, const GUID *iid, DWORD render, FORMATETC_ *fmt, tt::IUnknown *site, IStorage *stg, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    *out = nullptr;
    GUID ig;
    if (!src || !tt_probe_read_guid(iid, &ig) || !stg) return E_INVALIDARG;
    return handler_from_data(src, &ig, render, fmt, site, stg, out);
}
static WINAPI TT_NOSP HRESULT tt_OleCreateLinkToFile(const WCHAR *file, const GUID *iid, DWORD render, FORMATETC_ *fmt, tt::IUnknown *site, IStorage *stg, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    *out = nullptr;
    GUID ig;
    size_t flen = 0;
    if (!file || !tt_peek_len(file, &flen) || !tt_probe_read_guid(iid, &ig) || !stg) return E_INVALIDARG;
    IMoniker *mk = nullptr;
    HRESULT hr = api<HRESULT (WINAPI *)(const WCHAR *, IMoniker **)>("ole32", "CreateFileMoniker")(file, &mk);
    if (hr < 0) return hr;
    hr = tt_OleCreateLink(mk, &ig, render, fmt, site, stg, out);
    mk->Release();
    return hr;
}
static WINAPI HRESULT tt_OleCreateStaticFromData(IDataObject_ *src, const GUID *iid, DWORD render, FORMATETC_ *fmt, tt::IUnknown *site, IStorage *stg, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    *out = nullptr;
    GUID ig;
    if (!src || !tt_probe_read_guid(iid, &ig) || !stg || !tt_probe_com_iface(src, 6, true)) return E_INVALIDARG;
    if (render == 2 /* OLERENDER_FORMAT */ && (!fmt || !tt_mem_readable(fmt, sizeof(*fmt)))) return E_INVALIDARG;
    FORMATETC_ chosen{};
    GUID clsid = CLSID_NULL_e;
    if (render == 2 && fmt) {
        if (!tt_probe_peek_copy(&chosen, fmt, sizeof chosen)) return E_INVALIDARG;
        if (chosen.cfFormat == 3 /* CF_METAFILEPICT */) clsid = CLSID_Picture_Metafile_;
        else if (chosen.cfFormat == 14 /* CF_ENHMETAFILE */) clsid = CLSID_Picture_EnhMetafile_;
        else if (chosen.cfFormat == 8 /* CF_DIB */ || chosen.cfFormat == 2 /* CF_BITMAP */) clsid = CLSID_Picture_Dib_;
        else return DV_E_CLIPFORMAT_;
    } else {
        static const struct { WORD cf; DWORD ty; const GUID *cid; } probes[] = {
            { 3, 32, &CLSID_Picture_Metafile_ },
            { 14, 64, &CLSID_Picture_EnhMetafile_ },
            { 8, 1, &CLSID_Picture_Dib_ },
            { 2, 16, &CLSID_Picture_Dib_ },
        };
        for (const auto &pr : probes) {
            FORMATETC_ pf = { pr.cf, nullptr, 1, -1, pr.ty };
            HRESULT qhr = S_FALSE;
            { tt::AppCall app; qhr = src->QueryGetData(&pf); }
            if (qhr == S_OK) { chosen = pf; clsid = *pr.cid; break; }
        }
        if (clsid == CLSID_NULL_e) return DV_E_CLIPFORMAT_;
    }
    api<HRESULT (WINAPI *)(IStorage *, const GUID *)>("ole32", "WriteClassStg")(stg, &clsid);
    DefaultHandler *h = DefaultHandler::create(clsid, nullptr);
    if (!h) return E_OUTOFMEMORY;
    HRESULT hr = h->InitNew(stg);
    if (hr >= 0 && site) h->SetClientSite(site);
    if (hr >= 0) {
        STGMEDIUM_ m{};
        { tt::AppCall app; hr = src->GetData(&chosen, &m); }
        if (hr >= 0) {
            hr = h->SetData(&chosen, &m, TRUE);
            if (hr < 0) api<void (WINAPI *)(STGMEDIUM_ *)>("ole32", "ReleaseStgMedium")(&m);
        }
        if (hr >= 0) {
            h->Save(stg, TRUE);
            h->SaveCompleted(nullptr);
            api<HRESULT (WINAPI *)(IStorage *, WORD, const WCHAR *)>("ole32", "WriteFmtUserTypeStg")(stg, chosen.cfFormat, nullptr);
            api<HRESULT (WINAPI *)(IStorage *, BOOL)>("ole32", "SetConvertStg")(stg, FALSE);
            hr = h->qi_impl<true>(ig, out);
        }
    }
    h->Release();
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_OleDoAutoConvert(IStorage *stg, GUID *clsid_new)
{
    if (!clsid_new || !tt_mem_writable(clsid_new, sizeof *clsid_new)) return E_INVALIDARG;
    *clsid_new = CLSID_NULL_e;
    if (!stg) return E_INVALIDARG;
    GUID old_c = {};
    HRESULT hr = api<HRESULT (WINAPI *)(IStorage *, GUID *)>("ole32", "ReadClassStg")(stg, &old_c);
    if (hr < 0) return hr;
    *clsid_new = old_c;
    GUID new_c = {};
    hr = api<HRESULT (WINAPI *)(const GUID *, GUID *)>("ole32", "OleGetAutoConvert")(&old_c, &new_c);
    if (hr < 0) return hr;
    if (new_c == old_c || new_c == CLSID_NULL_e) return S_OK;
    WORD cf = 0;
    WCHAR *user_type = nullptr;
    api<HRESULT (WINAPI *)(IStorage *, WORD *, WCHAR **)>("ole32", "ReadFmtUserTypeStg")(stg, &cf, &user_type);
    hr = api<HRESULT (WINAPI *)(IStorage *, const GUID *)>("ole32", "WriteClassStg")(stg, &new_c);
    if (hr >= 0) {
        api<HRESULT (WINAPI *)(IStorage *, WORD, const WCHAR *)>("ole32", "WriteFmtUserTypeStg")(stg, cf, user_type);
        api<HRESULT (WINAPI *)(IStorage *, BOOL)>("ole32", "SetConvertStg")(stg, TRUE);
        *clsid_new = new_c;
    }
    if (user_type) co_free(user_type);
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_OleDraw(tt::IUnknown *unk, DWORD aspect, HDC hdc, const RECT_ *bounds)
{
    if (!unk || !hdc || !tt_probe_com_iface(unk, 3, true)) return E_INVALIDARG;
    IViewObject_ *vo = nullptr;
    HRESULT hr = E_NOINTERFACE;
    GUID giid = IID_IViewObject_e;
    { tt::AppCall app; hr = unk->QueryInterface(giid, (void **)&vo); }
    if (hr < 0 || !vo) return hr < 0 ? hr : E_NOINTERFACE;
    if (!tt_probe_com_iface(vo, 4, true)) { tt::com_release_safe(vo); return E_INVALIDARG; }
    tt::UnwindUndo vo_u(vo, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    { tt::AppCall app; hr = vo->Draw(aspect, -1, nullptr, nullptr, nullptr, hdc, bounds, nullptr, nullptr, 0); }
    vo_u.end();
    tt::com_release_safe(vo);
    return hr;
}

static WINAPI HANDLE tt_OleMetafilePictFromIconAndLabel(HANDLE hicon, const WCHAR *label, const WCHAR *src_file, UINT icon_idx)
{
    (void)src_file; (void)icon_idx;
    if (!hicon) return nullptr;
    size_t llen = 0;
    if (label && !tt_peek_len(label, &llen)) return nullptr;
    HDC mf = api<HDC (WINAPI *)(const WCHAR *)>("gdi32", "CreateMetaFileW")(nullptr);
    if (!mf) return nullptr;
    api<BOOL (WINAPI *)(HDC, int, int, HANDLE)>("user32", "DrawIcon")(mf, 0, 0, hicon);
    if (label && llen) {
        api<BOOL (WINAPI *)(HDC, int, int, const WCHAR *, int)>("gdi32", "TextOutW")(mf, 0, 36, label, (int)(llen > (size_t)INT_MAX ? (size_t)INT_MAX : llen));
    }
    HANDLE hmf = api<HANDLE (WINAPI *)(HDC)>("gdi32", "CloseMetaFile")(mf);
    if (!hmf) return nullptr;
    HANDLE hg = tt_GlobalAlloc(0x0042 /* GHND */, sizeof(METAFILEPICT_));
    if (!hg) { api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteMetaFile")(hmf); return nullptr; }
    METAFILEPICT_ *mp = (METAFILEPICT_ *)tt_GlobalLock(hg);
    if (!mp) {
        tt_GlobalFree(hg);
        api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteMetaFile")(hmf);
        return nullptr;
    }
    mp->mm = 8; /* MM_ANISOTROPIC */
    mp->xExt = 1000;
    mp->yExt = 1000;
    mp->hMF = hmf;
    tt_GlobalUnlock(hg);
    return hg;
}
static WINAPI TT_NOSP HANDLE tt_OleGetIconOfClass(const GUID *clsid, const WCHAR *label, BOOL use_type_as_label)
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
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    GUID cg;
    if (!tt_probe_read_guid(clsid, &cg)) return E_INVALIDARG;
    char key[128], g[40];
    tt_guid_format_a(cg, g, sizeof g, true, true);
    snprintf(key, sizeof key, "CLSID\\%s\\DataFormats\\GetSet", g);
    HANDLE hk = nullptr;
    if (api<LONG (WINAPI *)(HANDLE, const char *, DWORD, DWORD, HANDLE *)>("advapi32", "RegOpenKeyExA")(
            (HANDLE)(uintptr_t)0x80000000u, key, 0, 0x20019, &hk) != 0 || !hk)
        return (HRESULT)0x80040154; /* REGDB_E_CLASSNOTREG */
    std::vector<FORMATETC_> list;
    auto reg_enum = api<LONG (WINAPI *)(HANDLE, DWORD, char *, DWORD *, DWORD *, char *, DWORD *, void *)>("advapi32", "RegEnumKeyExA");
    auto reg_get = api<LONG (WINAPI *)(HANDLE, const char *, const char *, DWORD, DWORD *, void *, DWORD *)>("advapi32", "RegGetValueA");
    std::vector<char> sub, val;
    for (DWORD i = 0;; i++) {
        size_t scap = 64;
        LONG erc = 0;
        for (;;) {
            if (!tt::try_vec_grow(sub, scap)) { erc = 14; break; }
            sub.assign(scap, 0);
            DWORD sl = (DWORD)scap;
            erc = reg_enum(hk, i, sub.data(), &sl, nullptr, nullptr, nullptr, nullptr);
            if (erc != 234 /* ERROR_MORE_DATA */) break;
            scap *= 2u;
        }
        if (erc != 0) break;
        size_t vcap = 256;
        LONG vrc = 0;
        for (;;) {
            if (!tt::try_vec_grow(val, vcap)) { vrc = 14; break; }
            val.assign(vcap, 0);
            DWORD vl = (DWORD)(vcap - 1), type = 0;
            vrc = reg_get(hk, sub.data(), nullptr, 2 /* RRF_RT_REG_SZ */, &type, val.data(), &vl);
            if (vrc != 234 /* ERROR_MORE_DATA */) break;
            size_t need = (size_t)vl + 2u;
            if (need <= vcap) need = vcap * 2u;
            vcap = need;
        }
        if (vrc == 0) {
            /* Format: "<format>,<aspect>,<medium>,<direction>" */
            const char *comma = strchr(val.data(), ',');
            unsigned asp = 1, med = 1, d = 1;
            if (comma && comma > val.data() && sscanf(comma + 1, "%u,%u,%u", &asp, &med, &d) == 3 && (d & dir)) {
                std::string fmt_s(val.data(), (size_t)(comma - val.data()));
                FORMATETC_ fe{};
                if (fmt_s[0] >= '0' && fmt_s[0] <= '9') fe.cfFormat = (WORD)atoi(fmt_s.c_str());
                else fe.cfFormat = (WORD)api<UINT (WINAPI *)(const char *)>("user32", "RegisterClipboardFormatA")(fmt_s.c_str());
                fe.dwAspect = asp;
                fe.lindex = -1;
                fe.tymed = med;
                list.push_back(fe);
            }
        }
    }
    api<LONG (WINAPI *)(HANDLE)>("advapi32", "RegCloseKey")(hk);
    auto *en = new (std::nothrow) FormatEtcEnum(std::move(list));
    if (!en) return E_OUTOFMEMORY;
    IEnumFORMATETC_ *iface = en;
    if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) { en->Release(); return E_POINTER; }
    return S_OK;
}

/* ================================================================== OLESTREAM <-> IStorage */

static DWORD olestm_put(OLESTREAM_ *s, DWORD (WINAPI *put_fn)(void *, const void *, DWORD), const void *buf, DWORD n)
{
    tt::AppCall app;
    return put_fn(s, buf, n);
}
static DWORD olestm_get(OLESTREAM_ *s, DWORD (WINAPI *get_fn)(void *, void *, DWORD), void *buf, DWORD n)
{
    tt::AppCall app;
    return get_fn(s, buf, n);
}
static bool olestm_put_u32(OLESTREAM_ *s, DWORD (WINAPI *put_fn)(void *, const void *, DWORD), DWORD v) { return olestm_put(s, put_fn, &v, 4) == 4; }
static bool olestm_get_u32(OLESTREAM_ *s, DWORD (WINAPI *get_fn)(void *, void *, DWORD), DWORD *v) { return olestm_get(s, get_fn, v, 4) == 4; }

static WINAPI HRESULT tt_OleConvertIStorageToOLESTREAM(IStorage *stg, OLESTREAM_ *os)
{
    if (!stg || !os) return E_INVALIDARG;
    OLESTREAMVTBL_ *vtbl = nullptr;
    if (!tt_peek_copy(&vtbl, &os->lpstbl, sizeof(vtbl)) || !vtbl) return E_INVALIDARG;
    decltype(vtbl->Put) put_fn = nullptr;
    if (!tt_peek_copy(&put_fn, &vtbl->Put, sizeof(put_fn)) || !put_fn || !tt_code_callable((const void *)put_fn))
        return E_INVALIDARG;
    GUID clsid = {};
    api<HRESULT (WINAPI *)(IStorage *, GUID *)>("ole32", "ReadClassStg")(stg, &clsid);
    /* Write OLE 1.0 header: version (0x00000501), format (OT_EMBEDDED=2), class string, topic, item, native data */
    if (!olestm_put_u32(os, put_fn, 0x00000501u) || !olestm_put_u32(os, put_fn, 2u)) return (HRESULT)0x800401C1; /* CONVERT10_E_OLESTREAM_PUT */
    char cls_str[40];
    tt_guid_format_a(clsid, cls_str, sizeof cls_str, true, true);
    DWORD clen = (DWORD)strlen(cls_str) + 1;
    if (!olestm_put_u32(os, put_fn, clen) || olestm_put(os, put_fn, cls_str, clen) != clen) return (HRESULT)0x800401C1;
    if (!olestm_put_u32(os, put_fn, 0) || !olestm_put_u32(os, put_fn, 0)) return (HRESULT)0x800401C1; /* empty topic & item */
    /* Try reading \1Ole10Native stream if present */
    IStream *nat = nullptr;
    WCHAR nat_name[] = { 1, 'O', 'l', 'e', '1', '0', 'N', 'a', 't', 'i', 'v', 'e', 0 };
    auto *payload = new (std::nothrow) tt::TryBuf();
    if (!payload) return E_OUTOFMEMORY;
    tt::UnwindUndo pay_u(payload, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
    if (tt_probe_com_iface(stg, 5, true)) {
        HRESULT ohr = E_FAIL;
        { tt::AppCall app; ohr = stg->OpenStream(nat_name, nullptr, 0x10 /* STGM_READ | STGM_SHARE_EXCLUSIVE */, 0, &nat); }
        if (ohr >= 0 && nat) {
            tt::UnwindUndo nat_u(nat, [](void *p) {
                if (tt_probe_com_iface(p, 3, true)) { tt::AppCall app; static_cast<IStream *>(p)->Release(); }
            });
            if (tt_probe_com_iface(nat, 13, true)) {
                STATSTG st = {};
                (void)tt_istream_stat(nat, &st, sizeof st, STATFLAG_NONAME, true);
                if (st.cbSize > 0xFFFFFFFFull) {
                    nat_u.end();
                    { tt::AppCall app; nat->Release(); }
                    pay_u.end();
                    delete payload;
                    return (HRESULT)0x80030070 /* STG_E_MEDIUMFULL */;
                }
                if (st.cbSize > 0 && tt_istream_read_all(nat, *payload, st.cbSize) == E_OUTOFMEMORY) {
                    nat_u.end();
                    { tt::AppCall app; nat->Release(); }
                    pay_u.end();
                    delete payload;
                    return E_OUTOFMEMORY;
                }
                nat_u.end();
                { tt::AppCall app; nat->Release(); }
            } else {
                nat_u.end();
                if (tt_probe_com_iface(nat, 3, true)) { tt::AppCall app; nat->Release(); }
            }
        }
    }
    DWORD plen = (DWORD)payload->size();
    HRESULT ret = S_OK;
    if (!olestm_put_u32(os, put_fn, plen)) {
        ret = (HRESULT)0x800401C1;
    } else if (plen) {
        size_t cap = plen < 65536u ? (size_t)plen : 65536u;
        uint8_t *gpay = (uint8_t *)tt_heap_alloc(cap, false);
        if (!gpay) {
            ret = E_OUTOFMEMORY;
        } else {
            tt::UnwindUndo gp_u(gpay, tt_heap_free);
            DWORD sent = 0;
            while (sent < plen) {
                DWORD chunk = (plen - sent) > (DWORD)cap ? (DWORD)cap : (plen - sent);
                memcpy(gpay, payload->data() + sent, chunk);
                if (olestm_put(os, put_fn, gpay, chunk) != chunk) { ret = (HRESULT)0x800401C1; break; }
                sent += chunk;
            }
            gp_u.end();
            tt_heap_free(gpay);
        }
    }
    pay_u.end();
    delete payload;
    return ret;
}
static WINAPI HRESULT tt_OleConvertIStorageToOLESTREAMEx(IStorage *stg, WORD cf, LONG w, LONG h, DWORD sz, STGMEDIUM_ *med, OLESTREAM_ *os)
{
    (void)cf; (void)w; (void)h; (void)sz; (void)med;
    return tt_OleConvertIStorageToOLESTREAM(stg, os);
}
static WINAPI HRESULT tt_OleConvertOLESTREAMToIStorage(OLESTREAM_ *os, IStorage *stg, const void *ptd)
{
    (void)ptd;
    if (!os || !stg) return E_INVALIDARG;
    OLESTREAMVTBL_ *vtbl = nullptr;
    if (!tt_peek_copy(&vtbl, &os->lpstbl, sizeof(vtbl)) || !vtbl) return E_INVALIDARG;
    decltype(vtbl->Get) get_fn = nullptr;
    if (!tt_peek_copy(&get_fn, &vtbl->Get, sizeof(get_fn)) || !get_fn || !tt_code_callable((const void *)get_fn))
        return E_INVALIDARG;
    DWORD ver = 0, fmt = 0, clen = 0, tlen = 0, ilen = 0, plen = 0;
    if (!olestm_get_u32(os, get_fn, &ver) || !olestm_get_u32(os, get_fn, &fmt) || !olestm_get_u32(os, get_fn, &clen))
        return (HRESULT)0x800401C0; /* CONVERT10_E_OLESTREAM_GET */
    auto olestm_skip = [&](DWORD n) -> bool {
        char skip[2048];
        while (n > 0) {
            DWORD ch = n > sizeof(skip) ? (DWORD)sizeof(skip) : n;
            if (olestm_get(os, get_fn, skip, ch) != ch) return false;
            n -= ch;
        }
        return true;
    };
    char cls_small[129] = {};
    if (clen) {
        DWORD keep = clen < 128 ? clen : 128;
        if (olestm_get(os, get_fn, cls_small, keep) != keep) return (HRESULT)0x800401C0;
        if (clen > keep && !olestm_skip(clen - keep)) return (HRESULT)0x800401C0;
    }
    if (!olestm_get_u32(os, get_fn, &tlen) || !olestm_skip(tlen)) return (HRESULT)0x800401C0;
    if (!olestm_get_u32(os, get_fn, &ilen) || !olestm_skip(ilen)) return (HRESULT)0x800401C0;
    if (!olestm_get_u32(os, get_fn, &plen)) return (HRESULT)0x800401C0;
    GUID c = {};
    if (clen > 0) {
        WCHAR wcls[128] = {};
        tt_utf8_to_utf16(cls_small, -1, wcls, 128);
        if (api<HRESULT (WINAPI *)(const WCHAR *, GUID *)>("ole32", "CLSIDFromString")(wcls, &c) >= 0)
            api<HRESULT (WINAPI *)(IStorage *, const GUID *)>("ole32", "WriteClassStg")(stg, &c);
    }
    HRESULT ret = S_OK;
    if (plen) {
        if (!tt_probe_com_iface(stg, 4, true)) return E_INVALIDARG;
        size_t cap = plen < 65536u ? (size_t)plen : 65536u;
        uint8_t *buf = (uint8_t *)tt_heap_alloc(cap, false);
        if (!buf) return E_OUTOFMEMORY;
        tt::UnwindUndo buf_u(buf, tt_heap_free);
        IStream *nat = nullptr;
        WCHAR nat_name[] = { 1, 'O', 'l', 'e', '1', '0', 'N', 'a', 't', 'i', 'v', 'e', 0 };
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = stg->CreateStream(nat_name, 0x1012 /* CREATE | READWRITE | SHARE_EXCLUSIVE */, 0, 0, &nat); }
        if (hr < 0 || !nat) { buf_u.end(); tt_heap_free(buf); return hr < 0 ? hr : E_FAIL; }
        tt::UnwindUndo nat_u(nat, [](void *p) {
            if (tt_probe_com_iface(p, 3, true)) { tt::AppCall app; static_cast<IStream *>(p)->Release(); }
        });
        if (!tt_probe_com_iface(nat, 5, true)) {
            nat_u.end();
            if (tt_probe_com_iface(nat, 3, true)) { tt::AppCall app; nat->Release(); }
            buf_u.end(); tt_heap_free(buf);
            return E_INVALIDARG;
        }
        DWORD left = plen;
        while (left > 0) {
            DWORD chunk = left > (DWORD)cap ? (DWORD)cap : left;
            if (olestm_get(os, get_fn, buf, chunk) != chunk) { ret = (HRESULT)0x800401C0; break; }
            hr = tt_istream_write_exact(nat, buf, chunk, nullptr, (HRESULT)0x8003001D /* STG_E_WRITEFAULT */, false, true);
            if (hr < 0) { ret = hr; break; }
            left -= chunk;
        }
        nat_u.end();
        { tt::AppCall app; nat->Release(); }
        buf_u.end();
        tt_heap_free(buf);
    }
    return ret;
}

/* ================================================================== StgConvertPropertyToVariant / StgConvertVariantToProperty */

/* a property's value (MS-OLEPS TypedPropertyValue without its type, at d) as a PROPVARIANT; false: malformed */
static bool prop_value(USHORT vt, const BYTE *d, USHORT codepage, PV_ *pvar, PMemoryAllocator_ *pma, size_t *wire_out = nullptr)
{
    memset(pvar, 0, sizeof *pvar);
    pvar->vt = vt;
    auto set_wire = [&](size_t raw) { if (wire_out) *wire_out = (raw + 3u) & ~(size_t)3u; };
    switch (vt) {
    case VT_EMPTY: case VT_NULL: set_wire(0); return TRUE;
    case VT_I1: case VT_UI1:
        if (!tt_mem_readable(d, 1)) return FALSE;
        pvar->bVal = d[0]; set_wire(1); return TRUE;
    case VT_I2: case VT_UI2: case VT_BOOL:
        if (!tt_mem_readable(d, 2)) return FALSE;
        memcpy(&pvar->iVal, d, 2); set_wire(2); return TRUE;
    case VT_I4: case VT_UI4: case VT_R4: case VT_ERROR: case VT_INT: case VT_UINT:
        if (!tt_mem_readable(d, 4)) return FALSE;
        memcpy(&pvar->lVal, d, 4); set_wire(4); return TRUE;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: case 64 /* VT_FILETIME */:
        if (!tt_mem_readable(d, 8)) return FALSE;
        memcpy(&pvar->hVal, d, 8); set_wire(8); return TRUE;
    case VT_CLSID: {
        if (!tt_mem_readable(d, sizeof(GUID))) return FALSE;
        GUID *g = (GUID *)pma_alloc(pma, sizeof(GUID));
        if (!g) return FALSE;
        memcpy(g, d, sizeof(GUID));
        pvar->puuid = g;
        set_wire(sizeof(GUID));
        return TRUE;
    }
    case VT_LPSTR: {
        if (!tt_mem_readable(d, 4)) return FALSE;
        DWORD n = 0; memcpy(&n, d, 4);
        size_t wire = 0;
        if (!tt::checked_add((size_t)4u, (size_t)n, &wire) || (n && !tt_mem_readable(d + 4, n))) return FALSE;
        char *s = (char *)pma_alloc(pma, n ? n : 1);
        if (!s) return FALSE;
        if (n) memcpy(s, d + 4, n);
        s[n ? n - 1 : 0] = 0;
        pvar->pszVal = s;
        set_wire(wire);
        return TRUE;
    }
    case VT_LPWSTR: {
        if (!tt_mem_readable(d, 4)) return FALSE;
        DWORD n = 0; memcpy(&n, d, 4);
        size_t wbytes = 0, wire = 0;
        if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &wbytes) || wbytes > (size_t)UINT32_MAX ||
            !tt::checked_add((size_t)4u, wbytes, &wire) || (n && !tt_mem_readable(d + 4, wbytes))) return FALSE;
        WCHAR *s = (WCHAR *)pma_alloc(pma, n ? (ULONG)wbytes : (ULONG)sizeof(WCHAR));
        if (!s) return FALSE;
        if (n) memcpy(s, d + 4, wbytes);
        s[n ? n - 1 : 0] = 0;
        pvar->pwszVal = s;
        set_wire(wire);
        return TRUE;
    }
    case VT_BLOB: {
        if (!tt_mem_readable(d, 4)) return FALSE;
        DWORD n = 0; memcpy(&n, d, 4);
        size_t wire = 0;
        if (!tt::checked_add((size_t)4u, (size_t)n, &wire) || (n && !tt_mem_readable(d + 4, n))) return FALSE;
        BYTE *b = n ? (BYTE *)pma_alloc(pma, n) : nullptr;
        if (n && !b) return FALSE;
        if (n) memcpy(b, d + 4, n);
        pvar->blob.cb = n;
        pvar->blob.p = b;
        set_wire(wire);
        return TRUE;
    }
    case VT_BSTR: {
        if (!tt_mem_readable(d, 4)) return FALSE;
        DWORD n = 0; memcpy(&n, d, 4);
        size_t wire = 0;
        if (!tt::checked_add((size_t)4u, (size_t)n, &wire) || (n && !tt_mem_readable(d + 4, n))) return FALSE;
        if (!n) {
            pvar->pwszVal = nullptr;
            set_wire(4u);
            return TRUE;
        }
        if (codepage == 1200) {
            /* MS-OLEPS CodePageString in UTF-16LE: n is byte count including trailing NUL WCHAR */
            UINT wlen = n / 2;
            const WCHAR *ws = (const WCHAR *)(d + 4);
            if (wlen > 0 && ws[wlen - 1] == 0) wlen--;
            pvar->pwszVal = tt_alloc_bstr(ws, wlen);
            if (!pvar->pwszVal) { pvar->vt = VT_EMPTY; return FALSE; }
            set_wire(wire);
            return TRUE;
        }
        if (n > (DWORD)INT_MAX) { pvar->vt = VT_EMPTY; return FALSE; }
        UINT cp = codepage ? (UINT)codepage : 0u /* CP_ACP */;
        int src_len = (int)n;
        if (src_len > 0 && d[4 + src_len - 1] == 0) src_len--;
        if (src_len == 0) {
            WCHAR empty = 0;
            pvar->pwszVal = tt_alloc_bstr(&empty, 0);
            if (!pvar->pwszVal) { pvar->vt = VT_EMPTY; return FALSE; }
            set_wire(4u + (size_t)n);
            return TRUE;
        }
        typedef int (WINAPI *mb2wc_t)(UINT, DWORD, const char *, int, WCHAR *, int);
        mb2wc_t mb2wc = api<mb2wc_t>("kernel32", "MultiByteToWideChar");
        int wn = mb2wc(cp, 0, (const char *)(d + 4), src_len, nullptr, 0);
        if (wn <= 0) { pvar->vt = VT_EMPTY; return FALSE; }
        WCHAR *tmp = (WCHAR *)malloc(((size_t)wn + 1) * sizeof(WCHAR));
        if (!tmp) { pvar->vt = VT_EMPTY; return FALSE; }
        int got_w = mb2wc(cp, 0, (const char *)(d + 4), src_len, tmp, wn);
        if (got_w <= 0 || got_w > wn) {
            free(tmp);
            pvar->vt = VT_EMPTY;
            return FALSE;
        }
        tmp[got_w] = 0;
        pvar->pwszVal = tt_alloc_bstr(tmp, (size_t)got_w);
        free(tmp);
        if (!pvar->pwszVal) { pvar->vt = VT_EMPTY; return FALSE; }
        set_wire(4u + (size_t)n);
        return TRUE;
    }
    default:
        pvar->vt = VT_EMPTY;
        return FALSE;
    }
}

/* the size of a vector element in memory and on the wire; 0: not a fixed-size type */
static size_t prop_elem_size(USHORT vt)
{
    switch (vt) {
    case VT_I1: case VT_UI1: return 1;
    case VT_I2: case VT_UI2: case VT_BOOL: return 2;
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_R4: case VT_ERROR: return 4;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: case 64 /* VT_FILETIME */: return 8;
    case VT_CLSID: return sizeof(GUID);
    default: return 0;
    }
}
struct PropVecGuard {
    BYTE *out;
    DWORD done;
    PMemoryAllocator_ *pma;
    USHORT base;
    size_t mem;
    bool string;
};
static void prop_vec_free_guard(void *p)
{
    PropVecGuard *g = static_cast<PropVecGuard *>(p);
    if (!g || tt_unwind_ending) return;
    tt::UnwindUndo retry(g, prop_vec_free_guard);
    BYTE *out = g->out;
    PMemoryAllocator_ *pma = g->pma;
    USHORT base = g->base;
    size_t mem = g->mem;
    bool string = g->string;
    if (out) {
        while (g->done) {
            DWORD i = --g->done;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            PV_ e = {};
            if (string) {
                e.vt = base;
                if (!tt_peek_copy(&e.ptr, out + i * mem, sizeof e.ptr)) continue;
            } else {
                if (!tt_peek_copy(&e, out + i * mem, sizeof e)) continue;
            }
            if (e.vt == VT_BSTR) tt_SysFreeString(e.pwszVal);
            else if (e.vt == VT_BLOB) pma_free(pma, e.blob.p);
            else if (e.vt == VT_LPSTR || e.vt == VT_LPWSTR || e.vt == VT_CLSID) pma_free(pma, e.ptr);
        }
        g->out = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        pma_free(pma, out);
    }
    retry.end();
    delete g;
}
/* VT_VECTOR: a count, then the elements: packed when of a fixed size, else each padded to 4; a VT_VARIANT's with its type */
static bool prop_vector(USHORT vt, const BYTE *d, USHORT codepage, PV_ *pvar, PMemoryAllocator_ *pma)
{
    memset(pvar, 0, sizeof *pvar);
    pvar->vt = vt;
    if (vt & ~(VT_VECTOR | VT_TYPEMASK)) return false;   /* no such type (VT_BYREF, VT_ARRAY): PropVariantClear could not free it */
    USHORT base = vt & VT_TYPEMASK;
    if (!tt_mem_readable(d, 4)) return false;
    DWORD n = 0;
    memcpy(&n, d, 4);
    d += 4;
    size_t es = prop_elem_size(base);
    bool string = base == VT_LPSTR || base == VT_LPWSTR || base == VT_BSTR;
    size_t mem = es ? es : string ? sizeof(void *) : base == VT_VARIANT ? sizeof(PV_) : 0;
    size_t alloc_bytes = 0;
    if (!mem || !tt::checked_mul((size_t)n, mem, &alloc_bytes) || alloc_bytes > (size_t)UINT32_MAX) return false;
    if (!n) return true;
    BYTE *out = (BYTE *)pma_alloc(pma, (ULONG)alloc_bytes);
    if (!out) return false;
    if (es) {
        size_t es_bytes = 0;
        if (!tt::checked_mul((size_t)n, es, &es_bytes) || !tt_mem_readable(d, es_bytes)) { pma_free(pma, out); return false; }
        memcpy(out, d, es_bytes);
    } else {
        PropVecGuard *g = new (std::nothrow) PropVecGuard{ out, 0, pma, base, mem, string };
        if (!g) { pma_free(pma, out); return false; }
        tt::UnwindUndo g_u(g, prop_vec_free_guard, false);
        for (DWORD i = 0; i < n; i++) {
            USHORT t = base;
            bool ok = true;
            if (base == VT_VARIANT) {
                if ((ok = tt_mem_readable(d, 4))) { memcpy(&t, d, 2); d += 4; ok = !(t & ~VT_TYPEMASK); }   /* no nested vectors */
            }
            PV_ v = {};
            size_t elem_wire = 0;
            if (!ok || !prop_value(t, d, codepage, &v, pma, &elem_wire)) {
                g_u.end();
                prop_vec_free_guard(g);
                return false;
            }
            if (string) memcpy(out + i * mem, &v.ptr, sizeof v.ptr);
            else memcpy(out + i * mem, &v, sizeof v);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            g->done = i + 1;
            d += elem_wire;
        }
        g_u.end();
        delete g;
    }
    pvar->blob.cb = n;   /* a counted array's layout: cElems, pElems */
    pvar->blob.p = out;
    return true;
}

static WINAPI BOOLEAN tt_StgConvertPropertyToVariant(const SPV_ *prop, USHORT codepage, PV_ *pvar, PMemoryAllocator_ *pma)
{
    if (!pvar || !tt_mem_writable(pvar, sizeof(*pvar))) return FALSE;
    pvar->vt = VT_EMPTY;   /* what a value that cannot be read leaves */
    if (!prop || !tt_mem_readable(prop, 4)) return FALSE;
    USHORT vt = (USHORT)(prop->dwType & 0xFFFFu);
    if (!(vt & VT_VECTOR ? prop_vector(vt, prop->rgb, codepage, pvar, pma) : prop_value(vt, prop->rgb, codepage, pvar, pma)))
        pvar->vt = VT_EMPTY;
    return FALSE;   /* TRUE only for an indirect property (a stream or storage of its own), never success */
}

static WINAPI SPV_ *tt_StgConvertVariantToProperty(const PV_ *pvar, USHORT codepage, SPV_ *pprop, ULONG *pcb,
                                                   DWORD pid, BOOLEAN reserved, ULONG *pcIndirect)
{
    (void)pid; (void)reserved; (void)pcIndirect;
    if (!pvar || !pcb || !tt_mem_readable(pvar, sizeof *pvar) || !tt_mem_writable(pcb, sizeof *pcb)) return nullptr;
    PV_ var{};
    ULONG in_cb = 0;
    if (!tt_peek_copy(&var, pvar, sizeof var) || !tt_peek_copy(&in_cb, pcb, sizeof in_cb)) return nullptr;
    uint64_t need = 4; /* dwType */
    BYTE clsid_snap[16] = {};
    bool have_clsid = false;
    tt::TryBuf lpstr_snap, lpwstr_snap, bstr_w, bstr_mb, blob_snap;
    UINT bstr_wlen = 0;
    switch (var.vt) {
    case VT_EMPTY: case VT_NULL: break;
    case VT_I1: case VT_UI1: need += 4; break;
    case VT_I2: case VT_UI2: case VT_BOOL: need += 4; break;
    case VT_I4: case VT_UI4: case VT_R4: case VT_ERROR: case VT_INT: case VT_UINT: need += 4; break;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: case 64: need += 8; break;
    case VT_CLSID:
        if (var.puuid) {
            if (!tt_mem_readable(var.puuid, 16) || !tt_peek_copy(clsid_snap, var.puuid, 16)) return nullptr;
            have_clsid = true;
        }
        need += 16;
        break;
    case VT_LPSTR: {
        uint64_t n = 0;
        if (var.pszVal) {
            size_t len = 0;
            if (!tt_peek_len(var.pszVal, &len) || len > 0x7FFFFFF0ull) return nullptr;
            if (!lpstr_snap.resize(len + 1)) return nullptr;
            if (len && !tt_peek_copy(lpstr_snap.data(), var.pszVal, len)) return nullptr;
            lpstr_snap.data()[len] = 0;
            n = (uint64_t)lpstr_snap.size();
        }
        need += 4ull + ((n + 3ull) & ~3ull);
        break;
    }
    case VT_LPWSTR: {
        uint64_t n = 0;
        if (var.pwszVal) {
            size_t len = 0;
            if (!tt_peek_len(var.pwszVal, &len) || len > 0x3FFFFFF0ull) return nullptr;
            if (!lpwstr_snap.resize((len + 1) * sizeof(WCHAR))) return nullptr;
            if (len && !tt_peek_copy(lpwstr_snap.data(), var.pwszVal, len * sizeof(WCHAR))) return nullptr;
            WCHAR nul = 0;
            memcpy(lpwstr_snap.data() + len * sizeof(WCHAR), &nul, sizeof(WCHAR));
            n = (uint64_t)(lpwstr_snap.size() / sizeof(WCHAR));
        }
        need += 4ull + (((n * 2ull) + 3ull) & ~3ull);
        break;
    }
    case VT_BSTR: {
        if (var.pwszVal) {
            uint32_t bstr_bytes = 0;
            if ((uintptr_t)var.pwszVal < 4 || !tt_mem_readable((const BYTE *)var.pwszVal - 4, 4) ||
                !tt_peek_copy(&bstr_bytes, (const BYTE *)var.pwszVal - 4, 4))
                return nullptr;
            bstr_wlen = bstr_bytes / 2u;
            size_t wbytes = 0;
            if (!tt::checked_mul((size_t)bstr_wlen, sizeof(WCHAR), &wbytes) || bstr_wlen > 0x3FFFFFF0u) return nullptr;
            if (bstr_wlen) {
                if (!tt_mem_readable(var.pwszVal, wbytes) || !bstr_w.resize(wbytes) ||
                    !tt_peek_copy(bstr_w.data(), var.pwszVal, wbytes))
                    return nullptr;
            }
            if (codepage == 1200) {
                uint64_t bytes = ((uint64_t)bstr_wlen + 1ull) * 2ull;
                need += 4ull + ((bytes + 3ull) & ~3ull);
            } else {
                UINT cp = codepage ? (UINT)codepage : 0u /* CP_ACP */;
                typedef int (WINAPI *wc2mb_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
                wc2mb_t wc2mb = api<wc2mb_t>("kernel32", "WideCharToMultiByte");
                int mb = bstr_wlen ? wc2mb(cp, 0, (const WCHAR *)bstr_w.data(), (int)bstr_wlen, nullptr, 0, nullptr, nullptr) : 0;
                if (bstr_wlen && mb <= 0) return nullptr;
                if ((uint64_t)mb + 1ull > 0x7FFFFFF0ull) return nullptr;
                char *tmp = (char *)malloc((size_t)mb + 1);
                if (!tmp) return nullptr;
                if (mb > 0) wc2mb(cp, 0, (const WCHAR *)bstr_w.data(), (int)bstr_wlen, tmp, mb, nullptr, nullptr);
                tmp[mb] = 0;
                bool ok = bstr_mb.append(tmp, (size_t)mb + 1);
                free(tmp);
                if (!ok) return nullptr;
                uint64_t bytes = (uint64_t)bstr_mb.size();
                need += 4ull + ((bytes + 3ull) & ~3ull);
            }
        } else {
            need += 4ull;
        }
        break;
    }
    case VT_BLOB: {
        uint64_t cb = var.blob.cb;
        if (cb > 0x7FFFFFF0ull) return nullptr;
        if (cb && var.blob.p) {
            if (!tt_mem_readable(var.blob.p, (size_t)cb) || !blob_snap.resize((size_t)cb) ||
                !tt_peek_copy(blob_snap.data(), var.blob.p, (size_t)cb))
                return nullptr;
        }
        need += 4ull + ((cb + 3ull) & ~3ull);
        break;
    }
    default:
        return nullptr;
    }
    if (need > 0x7FFFFFFFull) return nullptr;
    ULONG need32 = (ULONG)need;
    if (!pprop || in_cb < need32) {
        tt_poke_copy(pcb, &need32, sizeof need32);
        return nullptr;
    }
    if (!tt_mem_writable(pprop, (size_t)need)) return nullptr;
    tt::TryBuf out_buf;
    if (!out_buf.resize((size_t)need)) return nullptr;
    DWORD dw_type = var.vt;
    memcpy(out_buf.bytes(), &dw_type, 4);
    BYTE *d = out_buf.bytes() + 4;
    switch (var.vt) {
    case VT_EMPTY: case VT_NULL: break;
    case VT_I1: case VT_UI1: d[0] = var.bVal; break;
    case VT_I2: case VT_UI2: case VT_BOOL: memcpy(d, &var.iVal, 2); break;
    case VT_I4: case VT_UI4: case VT_R4: case VT_ERROR: case VT_INT: case VT_UINT: memcpy(d, &var.lVal, 4); break;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: case 64: memcpy(d, &var.hVal, 8); break;
    case VT_CLSID: if (have_clsid) memcpy(d, clsid_snap, 16); break;
    case VT_LPSTR: {
        DWORD n = (DWORD)lpstr_snap.size();
        memcpy(d, &n, 4);
        if (n) memcpy(d + 4, lpstr_snap.data(), n);
        break;
    }
    case VT_LPWSTR: {
        DWORD n = (DWORD)(lpwstr_snap.size() / sizeof(WCHAR));
        memcpy(d, &n, 4);
        if (n) memcpy(d + 4, lpwstr_snap.data(), lpwstr_snap.size());
        break;
    }
    case VT_BSTR: {
        if (!var.pwszVal) {
            DWORD n = 0; memcpy(d, &n, 4);
        } else if (codepage == 1200) {
            DWORD bytes = (bstr_wlen + 1u) * 2u;
            memcpy(d, &bytes, 4);
            if (bstr_wlen) memcpy(d + 4, bstr_w.data(), (size_t)bstr_wlen * 2);
            WCHAR nul = 0;
            memcpy(d + 4 + (size_t)bstr_wlen * 2, &nul, 2);
        } else {
            DWORD bytes = (DWORD)bstr_mb.size();
            memcpy(d, &bytes, 4);
            if (bytes) memcpy(d + 4, bstr_mb.data(), bytes);
        }
        break;
    }
    case VT_BLOB: {
        DWORD n = var.blob.cb;
        memcpy(d, &n, 4);
        if (blob_snap.size()) memcpy(d + 4, blob_snap.data(), blob_snap.size());
        break;
    }
    default: break;
    }
    if (!tt_poke_copy(pcb, &need32, sizeof need32) || !tt_poke_copy(pprop, out_buf.data(), (size_t)need))
        return nullptr;
    return pprop;
}

/* ================================================================== User Marshal Helpers */

/* ---- HMETAFILE ---- */
static ULONG hmetafile_size_e(ULONG *flags, ULONG start, HANDLE *h, DWORD *err)
{
    if (h && !tt_mem_readable(h, sizeof(*h))) { *err = ndr::RPC_X_BAD_STUB_DATA; return start; }
    ULONG sz = align_len_checked(start, 3, err);
    if (um_ctx(flags) == MSHCTX_INPROC_) {
        return add_len_checked(sz, 4ull + sizeof(HANDLE), err);
    }
    sz = add_len_checked(sz, 8ull, err);
    HANDLE hv = h ? *h : nullptr;
    if (!*err && hv) {
        UINT n = api<UINT (WINAPI *)(HANDLE, UINT, void *)>("gdi32", "GetMetaFileBitsEx")(hv, 0, nullptr);
        sz = add_len_checked(sz, 8ull + (uint64_t)n, err);
    }
    return sz;
}
static WINAPI ULONG tt_HMETAFILE_UserSize(ULONG *flags, ULONG start, HANDLE *h)
{
    DWORD err = 0;
    ULONG sz = hmetafile_size_e(flags, start, h, &err);
    if (err) raise_rpc(err);
    return sz;
}
static WINAPI unsigned char *tt_HMETAFILE_UserMarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    if (!buf || (h && !tt_mem_readable(h, sizeof(*h)))) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
    unsigned char *raw_buf = buf;
    buf = um_align(buf, 3);
    bool inproc = um_ctx(flags) == MSHCTX_INPROC_;
    HANDLE hv = h ? *h : nullptr;
    if (inproc) {
        if (!um_check_write(flags, raw_buf, buf, 4u + sizeof(HANDLE))) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
        um_put<DWORD>(buf, sizeof(HANDLE) == 8 ? WDT_INPROC64_CALL_ : WDT_INPROC_CALL_);
        um_put<HANDLE>(buf, hv);
        return buf;
    }
    if (!hv) {
        if (!um_check_write(flags, raw_buf, buf, 8u)) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
        um_put<DWORD>(buf, WDT_REMOTE_CALL_);
        um_put<DWORD>(buf, 0u);
        return buf;
    }
    UINT n = api<UINT (WINAPI *)(HANDLE, UINT, void *)>("gdi32", "GetMetaFileBitsEx")(hv, 0, nullptr);
    size_t need_bytes = 0;
    if (!tt::checked_add((size_t)16u, (size_t)n, &need_bytes) || !um_check_write(flags, raw_buf, buf, need_bytes)) {
        raise_rpc(ndr::RPC_X_BAD_STUB_DATA);
        return nullptr;
    }
    um_put<DWORD>(buf, WDT_REMOTE_CALL_);
    DWORD ref = (DWORD)(ULONG_PTR)hv;
    if (!ref) ref = 0x52656631u;
    um_put<DWORD>(buf, ref);
    um_put<DWORD>(buf, n);
    um_put<DWORD>(buf, n);
    if (n) api<UINT (WINAPI *)(HANDLE, UINT, void *)>("gdi32", "GetMetaFileBitsEx")(hv, n, buf);
    return buf + n;
}
static void hmetafile_unmarshal_w(ULONG *flags, Wire &w, HANDLE *h)
{
    (void)flags;
    if (h && !tt_mem_writable(h, sizeof(*h))) { w.fail(ndr::RPC_X_BAD_STUB_DATA); return; }
    if (!w.align(3)) return;
    DWORD tag = 0;
    if (!w.get(tag)) return;
    if (tag == WDT_INPROC64_CALL_ && sizeof(HANDLE) == 8) {
        HANDLE hv = nullptr;
        if (w.get(hv) && h) *h = hv;
        return;
    }
    if (tag == WDT_INPROC_CALL_) {
        DWORD val = 0;
        if (w.get(val) && h) *h = (HANDLE)(LONG_PTR)(LONG)val;
        return;
    }
    if (tag != WDT_REMOTE_CALL_) { w.fail(ndr::RPC_S_INVALID_TAG); return; }
    DWORD val = 0;
    if (!w.get(val)) return;
    if (!val) { if (h) *h = nullptr; return; }
    DWORD n_conf = 0, n = 0;
    if (!w.get(n_conf) || !w.get(n)) return;
    if (n_conf != n || !w.need(n)) { w.fail(ndr::RPC_X_BAD_STUB_DATA); return; }
    HANDLE hm = api<HANDLE (WINAPI *)(UINT, const void *)>("gdi32", "SetMetaFileBitsEx")(n, w.p);
    w.p += n;
    if (h) *h = hm;
    else if (hm) api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteMetaFile")(hm);
}
static WINAPI unsigned char *tt_HMETAFILE_UserUnmarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    Wire w = make_wire(flags, buf);
    hmetafile_unmarshal_w(flags, w, h);
    if (w.err) raise_rpc(w.err);
    return w.p;
}
static WINAPI void tt_HMETAFILE_UserFree(ULONG *flags, HANDLE *h)
{
    if (um_ctx(flags) != MSHCTX_INPROC_ && h && tt_mem_writable(h, sizeof(*h)) && *h) {
        HANDLE hv = *h;
        *h = nullptr;
        api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteMetaFile")(hv);
    }
}

/* ---- HMETAFILEPICT ---- */
static ULONG hmetafilepict_size_e(ULONG *flags, ULONG start, HANDLE *h, DWORD *err)
{
    if (h && !tt_mem_readable(h, sizeof(*h))) { *err = ndr::RPC_X_BAD_STUB_DATA; return start; }
    ULONG sz = align_len_checked(start, 3, err);
    if (um_ctx(flags) == MSHCTX_INPROC_) {
        return add_len_checked(sz, 4ull + sizeof(HANDLE), err);
    }
    sz = add_len_checked(sz, 8ull, err);
    HANDLE hv = h ? *h : nullptr;
    if (!*err && hv && tt_GlobalSize(hv) >= sizeof(METAFILEPICT_)) {
        METAFILEPICT_ *mp = (METAFILEPICT_ *)tt_GlobalLock(hv);
        if (mp) {
            sz = add_len_checked(sz, 16ull, err); /* mm, xExt, yExt, "User" ptr prefix */
            HANDLE hm = mp->hMF;
            tt_GlobalUnlock(hv);
            sz = hmetafile_size_e(flags, sz, &hm, err);
        }
    }
    return sz;
}
static WINAPI ULONG tt_HMETAFILEPICT_UserSize(ULONG *flags, ULONG start, HANDLE *h)
{
    DWORD err = 0;
    ULONG sz = hmetafilepict_size_e(flags, start, h, &err);
    if (err) raise_rpc(err);
    return sz;
}
static WINAPI unsigned char *tt_HMETAFILEPICT_UserMarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    if (!buf || (h && !tt_mem_readable(h, sizeof(*h)))) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
    unsigned char *raw_buf = buf;
    buf = um_align(buf, 3);
    bool inproc = um_ctx(flags) == MSHCTX_INPROC_;
    HANDLE hv = h ? *h : nullptr;
    if (inproc) {
        if (!um_check_write(flags, raw_buf, buf, 4u + sizeof(HANDLE))) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
        um_put<DWORD>(buf, sizeof(HANDLE) == 8 ? WDT_INPROC64_CALL_ : WDT_INPROC_CALL_);
        um_put<HANDLE>(buf, hv);
        return buf;
    }
    /* Lock hv and snapshot METAFILEPICT BEFORE writing so a failed lock or short buffer never leaks the lock */
    METAFILEPICT_ snap = {};
    bool have_mp = false;
    if (hv && tt_GlobalSize(hv) >= sizeof(METAFILEPICT_)) {
        if (METAFILEPICT_ *mp = (METAFILEPICT_ *)tt_GlobalLock(hv)) {
            memcpy(&snap, mp, sizeof(snap));
            tt_GlobalUnlock(hv);
            have_mp = true;
        }
    }
    if (!have_mp) {
        if (!um_check_write(flags, raw_buf, buf, 8u)) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
        um_put<DWORD>(buf, WDT_REMOTE_CALL_);
        um_put<DWORD>(buf, 0u);
        return buf;
    }
    if (!um_check_write(flags, raw_buf, buf, 24u)) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
    um_put<DWORD>(buf, WDT_REMOTE_CALL_);
    DWORD ref = (DWORD)(ULONG_PTR)hv;
    if (!ref) ref = 0x52656631u;
    um_put<DWORD>(buf, ref);
    um_put<LONG>(buf, snap.mm);
    um_put<LONG>(buf, snap.xExt);
    um_put<LONG>(buf, snap.yExt);
    um_put<DWORD>(buf, 0x72657355u /* "User" USER_MARSHAL_PTR_PREFIX */);
    HANDLE hm = snap.hMF;
    return tt_HMETAFILE_UserMarshal(flags, buf, &hm);
}
static void hmetafilepict_unmarshal_w(ULONG *flags, Wire &w, HANDLE *h)
{
    if (h && !tt_mem_writable(h, sizeof(*h))) { w.fail(ndr::RPC_X_BAD_STUB_DATA); return; }
    if (!w.align(3)) return;
    DWORD tag = 0;
    if (!w.get(tag)) return;
    if (tag == WDT_INPROC64_CALL_ && sizeof(HANDLE) == 8) {
        HANDLE hv = nullptr;
        if (w.get(hv) && h) *h = hv;
        return;
    }
    if (tag == WDT_INPROC_CALL_) {
        DWORD val = 0;
        if (w.get(val) && h) *h = (HANDLE)(LONG_PTR)(LONG)val;
        return;
    }
    if (tag != WDT_REMOTE_CALL_) { w.fail(ndr::RPC_S_INVALID_TAG); return; }
    DWORD val = 0;
    if (!w.get(val)) return;
    if (!val) { if (h) *h = nullptr; return; }
    LONG mm = 0, xe = 0, ye = 0;
    DWORD hmf_ptr = 0;
    if (!w.get(mm) || !w.get(xe) || !w.get(ye) || !w.get(hmf_ptr)) return;
    HANDLE hm = nullptr;
    if (hmf_ptr) hmetafile_unmarshal_w(flags, w, &hm);
    if (w.err) {
        if (hm) api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteMetaFile")(hm);
        return;
    }
    if (!h) {
        if (hm) api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteMetaFile")(hm);
        return;
    }
    HANDLE hg = tt_GlobalAlloc(0x0042, sizeof(METAFILEPICT_));
    if (!hg) {
        if (hm) api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteMetaFile")(hm);
        w.fail(ndr::RPC_S_OUT_OF_MEMORY);
        return;
    }
    METAFILEPICT_ *mp = (METAFILEPICT_ *)tt_GlobalLock(hg);
    if (!mp) {
        tt_GlobalFree(hg);
        if (hm) api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteMetaFile")(hm);
        w.fail(ndr::RPC_S_OUT_OF_MEMORY);
        return;
    }
    mp->mm = mm; mp->xExt = xe; mp->yExt = ye; mp->hMF = hm;
    tt_GlobalUnlock(hg);
    *h = hg;
}
static WINAPI unsigned char *tt_HMETAFILEPICT_UserUnmarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    Wire w = make_wire(flags, buf);
    hmetafilepict_unmarshal_w(flags, w, h);
    if (w.err) raise_rpc(w.err);
    return w.p;
}
static WINAPI TT_NOSP void tt_HMETAFILEPICT_UserFree(ULONG *flags, HANDLE *h)
{
    if (um_ctx(flags) != MSHCTX_INPROC_ && h && tt_mem_writable(h, sizeof(*h)) && *h) {
        HANDLE hv = *h;
        *h = nullptr;
        if (tt_GlobalSize(hv) >= sizeof(METAFILEPICT_)) {
            METAFILEPICT_ *mp = (METAFILEPICT_ *)tt_GlobalLock(hv);
            if (mp) {
                HANDLE hm = mp->hMF;
                tt_GlobalUnlock(hv);
                tt_HMETAFILE_UserFree(flags, &hm);
            }
        }
        tt_GlobalFree(hv);
    }
}

/* ---- HENHMETAFILE ---- */
static ULONG henhmetafile_size_e(ULONG *flags, ULONG start, HANDLE *h, DWORD *err)
{
    if (h && !tt_mem_readable(h, sizeof(*h))) { *err = ndr::RPC_X_BAD_STUB_DATA; return start; }
    ULONG sz = align_len_checked(start, 3, err);
    if (um_ctx(flags) == MSHCTX_INPROC_) {
        return add_len_checked(sz, 4ull + sizeof(HANDLE), err);
    }
    sz = add_len_checked(sz, 8ull, err);
    HANDLE hv = h ? *h : nullptr;
    if (!*err && hv) {
        UINT n = api<UINT (WINAPI *)(HANDLE, UINT, void *)>("gdi32", "GetEnhMetaFileBits")(hv, 0, nullptr);
        sz = add_len_checked(sz, 8ull + (uint64_t)n, err);
    }
    return sz;
}
static WINAPI ULONG tt_HENHMETAFILE_UserSize(ULONG *flags, ULONG start, HANDLE *h)
{
    if (!h && !flags) return start;
    DWORD err = 0;
    ULONG sz = henhmetafile_size_e(flags, start, h, &err);
    if (err) raise_rpc(err);
    return sz;
}
static WINAPI unsigned char *tt_HENHMETAFILE_UserMarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    if (!h && !flags) return buf;
    if (!buf || (h && !tt_mem_readable(h, sizeof(*h)))) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
    unsigned char *raw_buf = buf;
    buf = um_align(buf, 3);
    bool inproc = um_ctx(flags) == MSHCTX_INPROC_;
    HANDLE hv = h ? *h : nullptr;
    if (inproc) {
        if (!um_check_write(flags, raw_buf, buf, 4u + sizeof(HANDLE))) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
        um_put<DWORD>(buf, sizeof(HANDLE) == 8 ? WDT_INPROC64_CALL_ : WDT_INPROC_CALL_);
        um_put<HANDLE>(buf, hv);
        return buf;
    }
    if (!hv) {
        if (!um_check_write(flags, raw_buf, buf, 8u)) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
        um_put<DWORD>(buf, WDT_REMOTE_CALL_);
        um_put<DWORD>(buf, 0u);
        return buf;
    }
    UINT n = api<UINT (WINAPI *)(HANDLE, UINT, void *)>("gdi32", "GetEnhMetaFileBits")(hv, 0, nullptr);
    size_t need_bytes = 0;
    if (!tt::checked_add((size_t)16u, (size_t)n, &need_bytes) || !um_check_write(flags, raw_buf, buf, need_bytes)) {
        raise_rpc(ndr::RPC_X_BAD_STUB_DATA);
        return nullptr;
    }
    um_put<DWORD>(buf, WDT_REMOTE_CALL_);
    DWORD ref = (DWORD)(ULONG_PTR)hv;
    if (!ref) ref = 0x52656631u;
    um_put<DWORD>(buf, ref);
    um_put<DWORD>(buf, n);
    um_put<DWORD>(buf, n);
    if (n) api<UINT (WINAPI *)(HANDLE, UINT, void *)>("gdi32", "GetEnhMetaFileBits")(hv, n, buf);
    return buf + n;
}
static void henhmetafile_unmarshal_w(ULONG *flags, Wire &w, HANDLE *h)
{
    (void)flags;
    if (h && !tt_mem_writable(h, sizeof(*h))) { w.fail(ndr::RPC_X_BAD_STUB_DATA); return; }
    if (!w.align(3)) return;
    DWORD tag = 0;
    if (!w.get(tag)) return;
    if (tag == WDT_INPROC64_CALL_ && sizeof(HANDLE) == 8) {
        HANDLE hv = nullptr;
        if (w.get(hv) && h) *h = hv;
        return;
    }
    if (tag == WDT_INPROC_CALL_) {
        DWORD val = 0;
        if (w.get(val) && h) *h = (HANDLE)(LONG_PTR)(LONG)val;
        return;
    }
    if (tag != WDT_REMOTE_CALL_) { w.fail(ndr::RPC_S_INVALID_TAG); return; }
    DWORD val = 0;
    if (!w.get(val)) return;
    if (!val) { if (h) *h = nullptr; return; }
    DWORD n_conf = 0, n = 0;
    if (!w.get(n_conf) || !w.get(n)) return;
    if (n_conf != n || !w.need(n)) { w.fail(ndr::RPC_X_BAD_STUB_DATA); return; }
    HANDLE hm = api<HANDLE (WINAPI *)(UINT, const void *)>("gdi32", "SetEnhMetaFileBits")(n, w.p);
    w.p += n;
    if (h) *h = hm;
    else if (hm) api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteEnhMetaFile")(hm);
}
static WINAPI unsigned char *tt_HENHMETAFILE_UserUnmarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    Wire w = make_wire(flags, buf);
    henhmetafile_unmarshal_w(flags, w, h);
    if (w.err) raise_rpc(w.err);
    return w.p;
}
static WINAPI void tt_HENHMETAFILE_UserFree(ULONG *flags, HANDLE *h)
{
    if (um_ctx(flags) != MSHCTX_INPROC_ && h && tt_mem_writable(h, sizeof(*h)) && *h) {
        HANDLE hv = *h;
        *h = nullptr;
        api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteEnhMetaFile")(hv);
    }
}

/* ---- SNB (null-terminated array of LPOLESTR) ---- */
static void *um_alloc(const ULONG *flags, size_t n)
{
    USER_MARSHAL_CB_ cb{};
    if (flags && tt_mem_readable(flags, sizeof(cb)) && tt_peek_copy(&cb, flags, sizeof cb)) {
        MIDL_STUB_MESSAGE_ sm{};
        if (cb.Signature == 0x55535243u && cb.pStubMsg &&
            tt_mem_readable(cb.pStubMsg, sizeof(sm)) && tt_peek_copy(&sm, cb.pStubMsg, sizeof sm)) {
            auto alloc_fn = sm.pfnAllocate;
            if (alloc_fn) {
                if (!tt_code_callable((const void *)alloc_fn)) return nullptr;
                tt::AppCall app;
                return alloc_fn(n);
            }
        }
    }
    return co_alloc(n);
}
static void um_free(const ULONG *flags, void *p)
{
    if (!p) return;
    USER_MARSHAL_CB_ cb{};
    if (flags && tt_mem_readable(flags, sizeof(cb)) && tt_peek_copy(&cb, flags, sizeof cb)) {
        MIDL_STUB_MESSAGE_ sm{};
        if (cb.Signature == 0x55535243u && cb.pStubMsg &&
            tt_mem_readable(cb.pStubMsg, sizeof(sm)) && tt_peek_copy(&sm, cb.pStubMsg, sizeof sm)) {
            auto free_fn = sm.pfnFree;
            if (free_fn) {
                if (tt_code_callable((const void *)free_fn)) {
                    tt::AppCall app;
                    free_fn(p);
                }
                return;
            }
        }
    }
    co_free(p);
}
static WINAPI ULONG tt_SNB_UserSize(ULONG *flags, ULONG start, WCHAR ***psnb)
{
    (void)flags;
    DWORD err = 0;
    /* RemSNB wire header: ulCntStr(4) + ulCntChar(4) + conformant count(4) = 12 bytes even for NULL */
    ULONG sz = add_len_checked(align_len_checked(start, 3, &err), 12ull, &err);
    if (!err && psnb) {
        WCHAR **snb = nullptr;
        if (!tt_mem_readable(psnb, sizeof(*psnb)) || !tt_peek_copy(&snb, psnb, sizeof(snb))) {
            err = ndr::RPC_X_BAD_STUB_DATA;
        } else {
            if (snb) {
                uint64_t total_chars = 0, cnt = 0;
                for (WCHAR **p = snb; ; p++) {
                    const WCHAR *s = nullptr;
                    if (!tt_mem_readable(p, sizeof(*p)) || !tt_peek_copy(&s, p, sizeof(s))) { err = ndr::RPC_X_BAD_STUB_DATA; break; }
                    if (!s) break;
                    size_t slen = 0;
                    if (!tt_peek_len(s, &slen)) { err = ndr::RPC_X_BAD_STUB_DATA; break; }
                    if (cnt >= UINT32_MAX || (uint64_t)slen + 1ull > (uint64_t)UINT32_MAX - total_chars) {
                        err = ndr::RPC_S_INVALID_BOUND;
                        break;
                    }
                    total_chars += (uint64_t)slen + 1ull;
                    cnt++;
                }
                if (!err) sz = add_len_checked(sz, total_chars * 2ull, &err);
            }
        }
    }
    if (err) raise_rpc(err);
    return sz;
}
static WINAPI unsigned char *tt_SNB_UserMarshal(ULONG *flags, unsigned char *buf, WCHAR ***psnb)
{
    if (!buf) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
    unsigned char *raw_buf = buf;
    buf = um_align(buf, 3);
    WCHAR **snb = nullptr;
    if (psnb) {
        if (!tt_mem_readable(psnb, sizeof(*psnb)) || !tt_peek_copy(&snb, psnb, sizeof(snb))) {
            raise_rpc(ndr::RPC_X_BAD_STUB_DATA);
            return buf;
        }
    }
    if (!snb) {
        if (!um_check_write(flags, raw_buf, buf, 12)) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return buf; }
        DWORD z3[3] = { 0, 0, 0 };
        if (!tt_poke_copy(buf, z3, sizeof z3)) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return buf; }
        return buf + sizeof z3;
    }
    /* Snapshot strings once into a bounded host buffer to prevent guest TOCTOU length growth;
     * defer raise_rpc until after TryBuf is destroyed so SEH unwind cannot leak snap. */
    DWORD err = 0;
    {
        tt::TryBuf snap;
        uint64_t total_chars = 0, cnt = 0;
        for (WCHAR **p = snb; ; p++) {
            const WCHAR *s = nullptr;
            if (!tt_mem_readable(p, sizeof(*p)) || !tt_peek_copy(&s, p, sizeof(s))) { err = ndr::RPC_X_BAD_STUB_DATA; break; }
            if (!s) break;
            size_t slen = 0;
            if (!tt_peek_len(s, &slen)) { err = ndr::RPC_X_BAD_STUB_DATA; break; }
            if (cnt >= UINT32_MAX || (uint64_t)slen + 1ull > (uint64_t)UINT32_MAX - total_chars) {
                err = ndr::RPC_S_INVALID_BOUND;
                break;
            }
            /* Copy fault-safely from guest and stop at any concurrent NUL so cnt matches NUL-terminated entries. */
            size_t copied = 0;
            bool ended = false;
            WCHAR chunk[512];
            while (copied < slen && !ended) {
                size_t want = slen - copied;
                if (want > 512) want = 512;
                if (!tt_peek_copy(chunk, s + copied, want * sizeof(WCHAR))) {
                    err = ndr::RPC_X_BAD_STUB_DATA;
                    break;
                }
                size_t take = 0;
                while (take < want && chunk[take] != 0) take++;
                if (take && !snap.append(chunk, take * sizeof(WCHAR))) {
                    err = ndr::RPC_S_OUT_OF_MEMORY;
                    break;
                }
                copied += take;
                if (take < want) ended = true;
            }
            if (err) break;
            WCHAR nul = 0;
            if (!snap.append(&nul, sizeof(nul))) { err = ndr::RPC_S_OUT_OF_MEMORY; break; }
            total_chars += (uint64_t)copied + 1ull;
            cnt++;
        }
        if (!err && !um_check_write(flags, raw_buf, buf, 12 + snap.size()))
            err = ndr::RPC_X_BAD_STUB_DATA;
        if (!err) {
            /* Windows RemSNB: ulCntStr = total WCHARs, ulCntChar = string count, then conformant WCHAR count */
            DWORD hdr[3] = { (DWORD)total_chars, (DWORD)cnt, (DWORD)total_chars };
            if (!tt_poke_copy(buf, hdr, sizeof hdr) ||
                (snap.size() && !tt_poke_copy(buf + sizeof hdr, snap.data(), snap.size()))) {
                err = ndr::RPC_X_BAD_STUB_DATA;
            } else {
                buf += sizeof hdr + snap.size();
            }
        }
    }
    if (err) raise_rpc(err);
    return buf;
}
static void snb_unmarshal_w(const ULONG *flags, Wire &w, WCHAR ***psnb)
{
    if (psnb && !tt_mem_writable(psnb, sizeof(*psnb))) { w.fail(ndr::RPC_X_BAD_STUB_DATA); return; }
    if (!w.align(3)) return;
    DWORD cnt_char = 0, cnt_str = 0, wire_char = 0;
    if (!w.get(cnt_char) || !w.get(cnt_str) || !w.get(wire_char)) return;
    if (wire_char != cnt_char) {
        w.fail(ndr::RPC_X_BAD_STUB_DATA);
        return;
    }
    if (cnt_char == 0 && cnt_str == 0) {
        if (psnb) *psnb = nullptr;
        return;
    }
    size_t str_bytes = 0, ptrs_bytes = 0, total_alloc = 0;
    if (!tt::checked_mul((size_t)cnt_char, sizeof(WCHAR), &str_bytes) ||
        cnt_str == UINT32_MAX ||
        !tt::checked_mul((size_t)cnt_str + 1u, sizeof(WCHAR *), &ptrs_bytes) ||
        !tt::checked_add(ptrs_bytes, str_bytes, &total_alloc)) {
        w.fail(ndr::RPC_X_BAD_STUB_DATA);
        return;
    }
    if (!w.need(str_bytes)) return;
    /* Verify NUL termination of the last string so arr[i] pointers can never read OOB */
    if (cnt_str > 0) {
        WCHAR last = 1;
        if (cnt_char == 0 || !tt_probe_peek_copy(&last, w.p + str_bytes - sizeof(WCHAR), sizeof(WCHAR)) || last != 0) {
            w.fail(ndr::RPC_X_BAD_STUB_DATA);
            return;
        }
    }
    WCHAR **arr = (WCHAR **)um_alloc(flags, total_alloc);
    if (!arr) { w.fail(ndr::RPC_S_OUT_OF_MEMORY); return; }
    WCHAR *dst = (WCHAR *)((char *)arr + ptrs_bytes);
    if (str_bytes) {
        if (!tt_probe_peek_copy(dst, w.p, str_bytes)) {
            um_free(flags, arr);
            w.fail(ndr::RPC_X_BAD_STUB_DATA);
            return;
        }
        if (cnt_str > 0) dst[cnt_char - 1] = 0;
    }
    w.p += str_bytes;
    WCHAR *cur = dst, *end = dst + cnt_char;
    DWORD i = 0;
    while (i < cnt_str && cur < end) {
        arr[i++] = cur;
        while (cur < end && *cur) cur++;
        if (cur < end) cur++;
    }
    arr[i] = nullptr;
    if (psnb) *psnb = arr;
    else um_free(flags, arr);
}
static WINAPI unsigned char *tt_SNB_UserUnmarshal(ULONG *flags, unsigned char *buf, WCHAR ***psnb)
{
    Wire w = make_wire(flags, buf);
    snb_unmarshal_w(flags, w, psnb);
    if (w.err) raise_rpc(w.err);
    return w.p;
}
static WINAPI void tt_SNB_UserFree(ULONG *flags, WCHAR ***psnb)
{
    if (psnb && tt_mem_writable(psnb, sizeof(*psnb)) && *psnb) { um_free(flags, *psnb); *psnb = nullptr; }
}

/* ---- STGMEDIUM ---- */
typedef ULONG (WINAPI *wdtp_size_t)(ULONG *, ULONG, ULONG, tt::IUnknown *, const GUID &);
typedef unsigned char *(WINAPI *wdtp_marshal_t)(ULONG *, ULONG, unsigned char *, tt::IUnknown *, const GUID &);
typedef unsigned char *(WINAPI *wdtp_unmarshal_t)(ULONG *, unsigned char *, tt::IUnknown **, const GUID &);

static WINAPI ULONG tt_STGMEDIUM_UserSize(ULONG *flags, ULONG start, STGMEDIUM_ *m)
{
    if (m && !tt_mem_readable(m, sizeof(*m))) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return start; }
    STGMEDIUM_ snap = {};
    if (m) memcpy(&snap, m, sizeof(snap));
    DWORD err = 0;
    /* tymed, content ref (not on the wire for TYMED_NULL), pUnkForRelease ref */
    ULONG sz = add_len_checked(align_len_checked(start, 3, &err), (m && !snap.tymed) ? 8ull : 12ull, &err);
    if (err) { raise_rpc(err); return sz; }
    if (!m) return sz;
    ULONG real_flags = um_real_flags(flags);
    switch (snap.tymed) {
    case 0: break;
    case 1: /* HGLOBAL */
        sz = api<ULONG (WINAPI *)(ULONG *, ULONG, HANDLE *)>("ole32", "HGLOBAL_UserSize")(flags, sz, &snap.u.hGlobal);
        break;
    case 2: /* FILE */
        if (snap.u.lpszFileName) {
            size_t flen = 0;
            if (!tt_peek_len(snap.u.lpszFileName, &flen) || flen >= UINT32_MAX) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return sz; }
            sz = align_len_checked(sz, 3, &err);
            sz = add_len_checked(sz, 12ull + ((uint64_t)flen + 1ull) * 2ull, &err);
        }
        break;
    case 4: /* ISTREAM */
        if (snap.u.pstm) sz = api<wdtp_size_t>("ole32", "WdtpInterfacePointer_UserSize")(flags, real_flags, sz, snap.u.pstm, IID_IStream_e);
        break;
    case 8: /* ISTORAGE */
        if (snap.u.pstg) sz = api<wdtp_size_t>("ole32", "WdtpInterfacePointer_UserSize")(flags, real_flags, sz, snap.u.pstg, IID_IStorage_e);
        break;
    case 16: /* GDI (HBITMAP) */
        sz = api<ULONG (WINAPI *)(ULONG *, ULONG, HANDLE *)>("ole32", "HBITMAP_UserSize")(flags, sz, &snap.u.hBitmap);
        break;
    case 32: /* MFPICT */
        sz = hmetafilepict_size_e(flags, sz, &snap.u.hMetaFilePict, &err);
        break;
    case 64: /* ENHMF */
        sz = henhmetafile_size_e(flags, sz, &snap.u.hEnhMetaFile, &err);
        break;
    default: break;
    }
    if (err) { raise_rpc(err); return sz; }
    if (snap.pUnkForRelease)
        sz = api<wdtp_size_t>("ole32", "WdtpInterfacePointer_UserSize")(flags, real_flags, sz, snap.pUnkForRelease, IID_IUnknown_e);
    return sz;
}
static WINAPI unsigned char *tt_STGMEDIUM_UserMarshal(ULONG *flags, unsigned char *buf, STGMEDIUM_ *m)
{
    if (!buf || (m && !tt_mem_readable(m, sizeof(*m)))) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
    unsigned char *raw_buf = buf;
    buf = um_align(buf, 3);
    if (!m) {
        if (!um_check_write(flags, raw_buf, buf, 12u)) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
        um_put<DWORD>(buf, 0); um_put<DWORD>(buf, 0); um_put<DWORD>(buf, 0);
        return buf;
    }
    STGMEDIUM_ snap = {};
    memcpy(&snap, m, sizeof(snap));
    size_t hdr_need = snap.tymed ? 12u : 8u;
    if (!um_check_write(flags, raw_buf, buf, hdr_need)) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
    ULONG real_flags = um_real_flags(flags);
    um_put<DWORD>(buf, snap.tymed);
    if (snap.tymed) um_put<DWORD>(buf, snap.u.hGlobal ? 1u : 0u);
    um_put<DWORD>(buf, snap.pUnkForRelease ? 1u : 0u);
    switch (snap.tymed) {
    case 0: break;
    case 1:
        buf = api<unsigned char *(WINAPI *)(ULONG *, unsigned char *, HANDLE *)>("ole32", "HGLOBAL_UserMarshal")(flags, buf, &snap.u.hGlobal);
        break;
    case 2:
        if (snap.u.lpszFileName) {
            size_t slen = 0, bytes = 0, need_w = 0;
            if (!tt_peek_len(snap.u.lpszFileName, &slen) || slen >= UINT32_MAX ||
                !tt::checked_mul(slen + 1u, sizeof(WCHAR), &bytes) ||
                !tt::checked_add((size_t)12u, bytes, &need_w)) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
            buf = um_align(buf, 3);
            DWORD n = (DWORD)(slen + 1u);
            if (!um_check_write(flags, raw_buf, buf, need_w)) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
            tt::TryBuf fsnap;
            WCHAR nul = 0;
            if ((slen && !fsnap.append(snap.u.lpszFileName, slen * sizeof(WCHAR))) || !fsnap.append(&nul, sizeof(WCHAR))) {
                fsnap = tt::TryBuf();
                raise_rpc(ndr::RPC_S_OUT_OF_MEMORY);
                return nullptr;
            }
            um_put<DWORD>(buf, n);
            um_put<DWORD>(buf, 0);
            um_put<DWORD>(buf, n);
            memcpy(buf, fsnap.data(), fsnap.size());
            buf += fsnap.size();
        }
        break;
    case 4:
        if (snap.u.pstm) buf = api<wdtp_marshal_t>("ole32", "WdtpInterfacePointer_UserMarshal")(flags, real_flags, buf, snap.u.pstm, IID_IStream_e);
        break;
    case 8:
        if (snap.u.pstg) buf = api<wdtp_marshal_t>("ole32", "WdtpInterfacePointer_UserMarshal")(flags, real_flags, buf, snap.u.pstg, IID_IStorage_e);
        break;
    case 16:
        buf = api<unsigned char *(WINAPI *)(ULONG *, unsigned char *, HANDLE *)>("ole32", "HBITMAP_UserMarshal")(flags, buf, &snap.u.hBitmap);
        break;
    case 32:
        buf = tt_HMETAFILEPICT_UserMarshal(flags, buf, &snap.u.hMetaFilePict);
        break;
    case 64:
        buf = tt_HENHMETAFILE_UserMarshal(flags, buf, &snap.u.hEnhMetaFile);
        break;
    default: break;
    }
    if (snap.pUnkForRelease)
        buf = api<wdtp_marshal_t>("ole32", "WdtpInterfacePointer_UserMarshal")(flags, real_flags, buf, snap.pUnkForRelease, IID_IUnknown_e);
    return buf;
}
static void release_um_payload_ctx(DWORD ctx, STGMEDIUM_ &med)
{
    DWORD ty = med.tymed;
    if (!ty) return;
    STGMEDIUM_ local = med;
    med.tymed = 0;
    med.u.hGlobal = nullptr;
    if (ty == 4 /* TYMED_ISTREAM */) {
        if (local.u.pstm && tt_probe_com_iface(local.u.pstm, 3, true)) { tt::AppCall app; local.u.pstm->Release(); }
    } else if (ty == 8 /* TYMED_ISTORAGE */) {
        if (local.u.pstg && tt_probe_com_iface(local.u.pstg, 3, true)) { tt::AppCall app; local.u.pstg->Release(); }
    } else if (ty == 2 /* TYMED_FILE */) {
        if (!local.pUnkForRelease && local.u.lpszFileName) co_free(local.u.lpszFileName);
    } else if ((ty == 1 || ty == 16 || ty == 32 || ty == 64) &&
               ctx != MSHCTX_INPROC_ && !local.pUnkForRelease) {
        local.pUnkForRelease = nullptr;
        release_med_full(local);
    }
}
static WINAPI unsigned char *tt_STGMEDIUM_UserUnmarshal(ULONG *flags, unsigned char *buf, STGMEDIUM_ *m)
{
    if (m && !tt_mem_writable(m, sizeof(*m))) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return buf; }
    Wire w = make_wire(flags, buf);
    DWORD tymed = 0, has_u = 0, has_unk = 0;
    /* a TYMED_NULL medium carries no content reference: tymed, pUnkForRelease ref only */
    if (!w.align(3) || !w.get(tymed) || (tymed && !w.get(has_u)) || !w.get(has_unk)) {
        raise_rpc(w.err ? w.err : ndr::RPC_X_BAD_STUB_DATA);
        return w.p;
    }
    struct UmTmp { DWORD ctx; STGMEDIUM_ med; };
    UmTmp *ut = new (std::nothrow) UmTmp{ um_ctx(flags), {} };
    if (!ut) { raise_rpc(ndr::RPC_S_OUT_OF_MEMORY); return w.p; }
    tt::UnwindUndo ut_u(ut, [](void *p) {
        UmTmp local = *static_cast<UmTmp *>(p);
        delete static_cast<UmTmp *>(p);
        tt::IUnknown *unk = local.med.pUnkForRelease;
        local.med.pUnkForRelease = nullptr;
        tt::UnwindUndo unk_u(unk, [](void *q) {
            if (q && tt_probe_com_iface(q, 3, true)) { tt::AppCall app; static_cast<tt::IUnknown *>(q)->Release(); }
        });
        release_um_payload_ctx(local.ctx, local.med);
        unk_u.end();
        if (unk && tt_probe_com_iface(unk, 3, true)) { tt::AppCall app; unk->Release(); }
    });
    ut->med.tymed = tymed;
    switch (tymed) {
    case 0: break;
    case 1:
        w.p = api<unsigned char *(WINAPI *)(ULONG *, unsigned char *, HANDLE *)>("ole32", "HGLOBAL_UserUnmarshal")(flags, w.p, &ut->med.u.hGlobal);
        break;
    case 2:
        if (has_u) {
            DWORD mx = 0, off = 0, act = 0;
            if (!w.align(3) || !w.get(mx) || !w.get(off) || !w.get(act)) break;
            (void)mx; (void)off;
            size_t fbytes = 0;
            if (!tt::checked_mul((size_t)act, sizeof(WCHAR), &fbytes) || !w.need(fbytes)) { w.fail(ndr::RPC_X_BAD_STUB_DATA); break; }
            WCHAR *s = (WCHAR *)co_alloc(act ? fbytes : sizeof(WCHAR));
            if (!s) { w.fail(ndr::RPC_S_OUT_OF_MEMORY); break; }
            if (act) memcpy(s, w.p, fbytes);
            s[act ? act - 1 : 0] = 0;
            w.p += fbytes;
            ut->med.u.lpszFileName = s;
        }
        break;
    case 4:
        if (has_u) w.p = api<wdtp_unmarshal_t>("ole32", "WdtpInterfacePointer_UserUnmarshal")(flags, w.p, (tt::IUnknown **)&ut->med.u.pstm, IID_IStream_e);
        break;
    case 8:
        if (has_u) w.p = api<wdtp_unmarshal_t>("ole32", "WdtpInterfacePointer_UserUnmarshal")(flags, w.p, (tt::IUnknown **)&ut->med.u.pstg, IID_IStorage_e);
        break;
    case 16:
        w.p = api<unsigned char *(WINAPI *)(ULONG *, unsigned char *, HANDLE *)>("ole32", "HBITMAP_UserUnmarshal")(flags, w.p, &ut->med.u.hBitmap);
        break;
    case 32:
        hmetafilepict_unmarshal_w(flags, w, &ut->med.u.hMetaFilePict);
        break;
    case 64:
        henhmetafile_unmarshal_w(flags, w, &ut->med.u.hEnhMetaFile);
        break;
    default: break;
    }
    if (w.err) {
        UmTmp local = *ut;
        ut_u.end();
        delete ut;
        release_um_payload_ctx(local.ctx, local.med);
        raise_rpc(w.err);
        return w.p;
    }
    if (has_unk)
        w.p = api<wdtp_unmarshal_t>("ole32", "WdtpInterfacePointer_UserUnmarshal")(flags, w.p, &ut->med.pUnkForRelease, IID_IUnknown_e);
    if (m) {
        /* Release old payload independently of pUnkForRelease (RPC unmarshals payload and pUnkForRelease separately). */
        release_um_payload_ctx(ut->ctx, *m);
        if (!has_unk) ut->med.pUnkForRelease = m->pUnkForRelease;
        else if (tt::IUnknown *old_unk = m->pUnkForRelease) {
            m->pUnkForRelease = nullptr;
            tt::com_release_safe(old_unk);
        }
        *m = ut->med;
        ut_u.end();
        delete ut;
    } else {
        release_um_payload_ctx(ut->ctx, ut->med);
        tt::IUnknown *unk = ut->med.pUnkForRelease;
        ut_u.end();
        delete ut;
        if (unk && tt_probe_com_iface(unk, 3, true)) { tt::AppCall app; unk->Release(); }
    }
    return w.p;
}
static WINAPI void tt_STGMEDIUM_UserFree(ULONG *flags, STGMEDIUM_ *m)
{
    if (!m || !tt_mem_writable(m, sizeof(*m))) return;
    if (!m->tymed) {   /* nothing but the owner to let go */
        if (tt::IUnknown *unk = m->pUnkForRelease) {
            m->pUnkForRelease = nullptr;
            tt::com_release_safe(unk);
        }
        return;
    }
    if (um_ctx(flags) == MSHCTX_INPROC_ && !m->pUnkForRelease && (m->tymed == 1 || m->tymed == 16 || m->tymed == 32 || m->tymed == 64)) {
        memset(m, 0, sizeof *m);
        return;
    }
    /* RPC user-free releases independently unmarshaled IStream/IStorage payloads even when pUnkForRelease is set. */
    if (m->pUnkForRelease && (m->tymed == 4 || m->tymed == 8)) {
        if (m->tymed == 4 && m->u.pstm) {
            tt::IUnknown *p = m->u.pstm;
            m->u.pstm = nullptr;
            tt::com_release_safe(p);
        }
        if (m->tymed == 8 && m->u.pstg) {
            tt::IUnknown *p = m->u.pstg;
            m->u.pstg = nullptr;
            tt::com_release_safe(p);
        }
    }
    release_med_full(*m);
}

/* ---- HMONITOR (shared with combase) ---- */
static WINAPI ULONG tt_HMONITOR_UserSize(ULONG *flags, ULONG start, HANDLE *h)
{
    (void)h;
    DWORD err = 0;
    ULONG sz = align_len_checked(start, 3, &err);
    if (um_ctx(flags) == MSHCTX_INPROC_) {
        sz = add_len_checked(sz, 4ull + sizeof(HANDLE), &err);
    } else {
        sz = add_len_checked(sz, 8ull, &err);
    }
    if (err) raise_rpc(err);
    return sz;
}
static WINAPI unsigned char *tt_HMONITOR_UserMarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    if (!buf) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
    unsigned char *raw_buf = buf;
    buf = um_align(buf, 3);
    HANDLE hv = (h && tt_mem_readable(h, sizeof *h)) ? *h : nullptr;
    if (um_ctx(flags) == MSHCTX_INPROC_) {
        if (!um_check_write(flags, raw_buf, buf, 4u + sizeof(HANDLE))) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
        um_put<DWORD>(buf, sizeof(HANDLE) == 8 ? WDT_INPROC64_CALL_ : WDT_INPROC_CALL_);
        um_put<HANDLE>(buf, hv);
        return buf;
    }
    if (!um_check_write(flags, raw_buf, buf, 8u)) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
    um_put<DWORD>(buf, WDT_INPROC_CALL_);
    um_put<DWORD>(buf, (DWORD)(ULONG_PTR)hv);
    return buf;
}
static WINAPI TT_NOSP unsigned char *tt_HMONITOR_UserUnmarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    Wire w = make_wire(flags, buf);
    if (!w.align(3)) { raise_rpc(w.err); return w.p; }
    DWORD tag = 0;
    if (!w.get(tag)) { raise_rpc(w.err); return w.p; }
    if (tag == WDT_INPROC64_CALL_ && sizeof(HANDLE) == 8) {
        HANDLE hv = nullptr;
        if (w.get(hv) && h && tt_mem_writable(h, sizeof *h)) *h = hv;
    } else if (tag == WDT_INPROC_CALL_) {
        DWORD val = 0;
        if (w.get(val) && h && tt_mem_writable(h, sizeof *h)) *h = (HANDLE)(LONG_PTR)(LONG)val;
    } else {
        w.fail(ndr::RPC_S_INVALID_TAG);
    }
    if (w.err) raise_rpc(w.err);
    return w.p;
}
static WINAPI void tt_HMONITOR_UserFree(ULONG *, HANDLE *) {}

/* ---- HRGN (shared with combase) ---- */
static WINAPI ULONG tt_HRGN_UserSize(ULONG *flags, ULONG start, HANDLE *h)
{
    DWORD err = 0;
    ULONG sz = align_len_checked(start, 3, &err);
    if (um_ctx(flags) == MSHCTX_INPROC_) {
        sz = add_len_checked(sz, 4ull + sizeof(HANDLE), &err);
        if (err) raise_rpc(err);
        return sz;
    }
    sz = add_len_checked(sz, 8ull, &err);
    HANDLE hv = (h && tt_mem_readable(h, sizeof *h)) ? *h : nullptr;
    if (!err && hv) {
        auto get_rgn = api<DWORD (WINAPI *)(HANDLE, DWORD, void *)>("gdi32", "GetRegionData");
        DWORD n = get_rgn ? get_rgn(hv, 0, nullptr) : 0;
        sz = add_len_checked(sz, 4ull + (uint64_t)n, &err);
    }
    if (err) raise_rpc(err);
    return sz;
}
static WINAPI unsigned char *tt_HRGN_UserMarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    if (!buf) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
    unsigned char *raw_buf = buf;
    buf = um_align(buf, 3);
    HANDLE hv = (h && tt_mem_readable(h, sizeof *h)) ? *h : nullptr;
    if (um_ctx(flags) == MSHCTX_INPROC_) {
        if (!um_check_write(flags, raw_buf, buf, 4u + sizeof(HANDLE))) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
        um_put<DWORD>(buf, sizeof(HANDLE) == 8 ? WDT_INPROC64_CALL_ : WDT_INPROC_CALL_);
        um_put<HANDLE>(buf, hv);
        return buf;
    }
    if (!hv) {
        if (!um_check_write(flags, raw_buf, buf, 8u)) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
        um_put<DWORD>(buf, WDT_REMOTE_CALL_);
        um_put<DWORD>(buf, 0u);
        return buf;
    }
    auto get_rgn = api<DWORD (WINAPI *)(HANDLE, DWORD, void *)>("gdi32", "GetRegionData");
    DWORD n = get_rgn ? get_rgn(hv, 0, nullptr) : 0;
    size_t need_r = 0;
    if (!tt::checked_add((size_t)12u, (size_t)n, &need_r) || !um_check_write(flags, raw_buf, buf, need_r)) {
        raise_rpc(ndr::RPC_X_BAD_STUB_DATA);
        return nullptr;
    }
    um_put<DWORD>(buf, WDT_REMOTE_CALL_);
    um_put<DWORD>(buf, 0x52676E31u);
    um_put<DWORD>(buf, n);
    if (n && get_rgn) get_rgn(hv, n, buf);
    return buf + n;
}
static WINAPI unsigned char *tt_HRGN_UserUnmarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    Wire w = make_wire(flags, buf);
    if (!w.align(3)) { raise_rpc(w.err); return w.p; }
    DWORD tag = 0;
    if (!w.get(tag)) { raise_rpc(w.err); return w.p; }
    if (tag == WDT_INPROC64_CALL_ && sizeof(HANDLE) == 8) {
        HANDLE hv = nullptr;
        if (w.get(hv) && h && tt_mem_writable(h, sizeof *h)) *h = hv;
    } else if (tag == WDT_INPROC_CALL_) {
        DWORD val = 0;
        if (w.get(val) && h && tt_mem_writable(h, sizeof *h)) *h = (HANDLE)(LONG_PTR)(LONG)val;
    } else if (tag == WDT_REMOTE_CALL_) {
        DWORD present = 0;
        if (w.get(present)) {
            if (!present) {
                if (h && tt_mem_writable(h, sizeof *h)) *h = nullptr;
            } else {
                DWORD n = 0;
                if (w.get(n)) {
                    if (!w.need(n)) {
                        w.fail(ndr::RPC_X_BAD_STUB_DATA);
                    } else {
                        auto ext_create = api<HANDLE (WINAPI *)(const void *, DWORD, const void *)>("gdi32", "ExtCreateRegion");
                        HANDLE hrgn = (ext_create && n >= 32) ? ext_create(nullptr, n, w.p) : nullptr;
                        w.p += n;
                        if (h && tt_mem_writable(h, sizeof *h)) *h = hrgn;
                        else if (hrgn) api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteObject")(hrgn);
                    }
                }
            }
        }
    } else {
        w.fail(ndr::RPC_S_INVALID_TAG);
    }
    if (w.err) raise_rpc(w.err);
    return w.p;
}
static WINAPI void tt_HRGN_UserFree(ULONG *flags, HANDLE *h)
{
    if (um_ctx(flags) != MSHCTX_INPROC_ && h && tt_mem_writable(h, sizeof *h) && *h) {
        api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteObject")(*h);
        *h = nullptr;
    }
}

/* ---- *User*Ext delegates to ole32 usrmarshal ---- */
#define DEFINE_UM_EXT(TYPE) \
    static WINAPI ULONG tt_##TYPE##_UserSizeExt(ULONG *f, ULONG s, void *p) \
    { auto fn = api<ULONG (WINAPI *)(ULONG *, ULONG, void *)>("ole32", #TYPE "_UserSize"); return fn ? fn(f, s, p) : s; } \
    static WINAPI unsigned char *tt_##TYPE##_UserMarshalExt(ULONG *f, unsigned char *b, void *p) \
    { auto fn = api<unsigned char *(WINAPI *)(ULONG *, unsigned char *, void *)>("ole32", #TYPE "_UserMarshal"); return fn ? fn(f, b, p) : b; } \
    static WINAPI unsigned char *tt_##TYPE##_UserUnmarshalExt(ULONG *f, unsigned char *b, void *p) \
    { auto fn = api<unsigned char *(WINAPI *)(ULONG *, unsigned char *, void *)>("ole32", #TYPE "_UserUnmarshal"); return fn ? fn(f, b, p) : b; } \
    static WINAPI void tt_##TYPE##_UserFreeExt(ULONG *f, void *p) \
    { auto fn = api<void (WINAPI *)(ULONG *, void *)>("ole32", #TYPE "_UserFree"); if (fn) fn(f, p); }

DEFINE_UM_EXT(CLIPFORMAT)
DEFINE_UM_EXT(HPALETTE)
DEFINE_UM_EXT(HWND)
#undef DEFINE_UM_EXT

/* ================================================================== CStdStubBuffer2 & CStdAsyncStubBuffer (shared w/ combase) */

struct IRpcStubBuf_e : tt::IUnknown {
    virtual HRESULT WINAPI Connect(tt::IUnknown *pUnkServer) = 0;
    virtual void WINAPI Disconnect() = 0;
    virtual HRESULT WINAPI Invoke(void *pRpcMsg, void *pChannel) = 0;
    virtual IRpcStubBuf_e *WINAPI IsIIDSupported(const GUID *riid) = 0;
    virtual ULONG WINAPI CountRefs() = 0;
    virtual HRESULT WINAPI DebugServerQueryInterface(void **ppv) = 0;
    virtual void WINAPI DebugServerRelease(void *pv) = 0;
};
struct CStdStubBuf_e {
    const void *lpVtbl;
    LONG RefCount;
    tt::IUnknown *pvServerObject;
    const void *pCallFactoryVtbl;
    const GUID *pAsyncIID;
    tt::IUnknown *pPSFactory;
    const void *pStubVtbl;
};
struct DelegatingStub_e {
    const void *const *lpForwardingVtbl;
    IRpcStubBuf_e *base_stub;
    CStdStubBuf_e stub;
};
static inline DelegatingStub_e *deleg_stub_e(void *This)
{
    return (DelegatingStub_e *)((char *)This - offsetof(DelegatingStub_e, stub));
}
TT_GUID(IID_ISynchronize_e, 0x00000030, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ICallFactory_e, 0x1c733a30, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);

static WINAPI HRESULT tt_CStdStubBuffer2_QueryInterface(void *This, const GUID *iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    *out = nullptr;
    if (!This || !iid || !tt_mem_readable(iid, sizeof(GUID))) return E_INVALIDARG;
    auto fn = api<HRESULT (WINAPI *)(void *, const GUID *, void **)>("rpcrt4", "CStdStubBuffer_QueryInterface");
    HRESULT hr = fn ? fn(This, iid, out) : E_NOINTERFACE;
    if (hr >= 0) return hr;
    CStdStubBuf_e *s = (CStdStubBuf_e *)This;
    if (*iid == IID_ICallFactory_e && tt_mem_readable(s, sizeof *s) && s->pCallFactoryVtbl) {
        auto addref = api<ULONG (WINAPI *)(void *)>("rpcrt4", "CStdStubBuffer_AddRef");
        if (addref) addref(This);
        *out = &s->pCallFactoryVtbl;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static WINAPI TT_NOSP HRESULT tt_CStdStubBuffer2_Connect(void *This, tt::IUnknown *server)
{
    if (!This) return E_INVALIDARG;
    auto fn = api<HRESULT (WINAPI *)(void *, tt::IUnknown *)>("rpcrt4", "CStdStubBuffer_Connect");
    HRESULT hr = fn ? fn(This, server) : E_NOTIMPL;
    if (hr < 0) return hr;
    DelegatingStub_e *d = deleg_stub_e(This);
    IRpcStubBuf_e *base = nullptr;
    if (tt_peek_copy(&base, &d->base_stub, sizeof(base)) && base) {
        if (!tt_probe_com_slots(base, { 3 }, true)) return E_INVALIDARG;
        tt::AppCall app;
        hr = base->Connect((tt::IUnknown *)&d->lpForwardingVtbl);
    }
    return hr;
}
static WINAPI void tt_CStdStubBuffer2_Disconnect(void *This)
{
    if (!This) return;
    DelegatingStub_e *d = deleg_stub_e(This);
    IRpcStubBuf_e *base = nullptr;
    if (tt_peek_copy(&base, &d->base_stub, sizeof(base)) && base) {
        tt_com_safe_disconnect(base);
    }
    auto fn = api<void (WINAPI *)(void *)>("rpcrt4", "CStdStubBuffer_Disconnect");
    if (fn) fn(This);
}
static WINAPI TT_NOSP ULONG tt_CStdStubBuffer2_CountRefs(void *This)
{
    if (!This) return 0;
    auto fn = api<ULONG (WINAPI *)(void *)>("rpcrt4", "CStdStubBuffer_CountRefs");
    ULONG n = fn ? fn(This) : 0;
    DelegatingStub_e *d = deleg_stub_e(This);
    IRpcStubBuf_e *base = nullptr;
    if (tt_peek_copy(&base, &d->base_stub, sizeof(base)) && base && tt_probe_com_slots(base, { 7 }, true)) {
        tt::AppCall app;
        n += base->CountRefs();
    }
    return n;
}
static WINAPI HRESULT tt_CStdAsyncStubBuffer_QueryInterface(void *This, const GUID *iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    *out = nullptr;
    if (!This || !iid || !tt_mem_readable(iid, sizeof(GUID))) return E_INVALIDARG;
    if (*iid == IID_ISynchronize_e) {
        auto addref = api<ULONG (WINAPI *)(void *)>("rpcrt4", "CStdStubBuffer_AddRef");
        if (addref) addref(This);
        *out = This;
        return S_OK;
    }
    return tt_CStdStubBuffer2_QueryInterface(This, iid, out);
}
static WINAPI ULONG tt_CStdAsyncStubBuffer_AddRef(void *This)
{
    auto fn = api<ULONG (WINAPI *)(void *)>("rpcrt4", "CStdStubBuffer_AddRef");
    return fn ? fn(This) : 0;
}
static WINAPI ULONG tt_CStdAsyncStubBuffer_Release(void *This)
{
    if (!This || !tt_mem_writable(This, sizeof(CStdStubBuf_e))) return 0;
    CStdStubBuf_e *s = (CStdStubBuf_e *)This;
    auto fn = api<ULONG (WINAPI *)(void *, void *)>("rpcrt4", "NdrCStdStubBuffer_Release");
    if (fn) return fn(This, s->pPSFactory);
    LONG r = __atomic_sub_fetch(&s->RefCount, 1, __ATOMIC_ACQ_REL);
    return r > 0 ? (ULONG)r : 0;
}
static WINAPI HRESULT tt_CStdAsyncStubBuffer_Connect(void *This, tt::IUnknown *server)
{
    auto fn = api<HRESULT (WINAPI *)(void *, tt::IUnknown *)>("rpcrt4", "CStdStubBuffer_Connect");
    return fn ? fn(This, server) : E_NOTIMPL;
}
static WINAPI void tt_CStdAsyncStubBuffer_Disconnect(void *This)
{
    auto fn = api<void (WINAPI *)(void *)>("rpcrt4", "CStdStubBuffer_Disconnect");
    if (fn) fn(This);
}
static WINAPI HRESULT tt_CStdAsyncStubBuffer_Invoke(void *This, void *msg, void *channel)
{
    auto fn = api<HRESULT (WINAPI *)(void *, void *, void *)>("rpcrt4", "CStdStubBuffer_Invoke");
    return fn ? fn(This, msg, channel) : E_NOTIMPL;
}
static WINAPI HRESULT tt_CStdAsyncStubBuffer2_Connect(void *This, tt::IUnknown *server)
{
    return tt_CStdStubBuffer2_Connect(This, server);
}
static WINAPI void tt_CStdAsyncStubBuffer2_Disconnect(void *This)
{
    tt_CStdStubBuffer2_Disconnect(This);
}
static WINAPI ULONG tt_CStdAsyncStubBuffer2_Release(void *This)
{
    if (!This || !tt_mem_writable(This, sizeof(CStdStubBuf_e))) return 0;
    CStdStubBuf_e *s = (CStdStubBuf_e *)This;
    auto fn = api<ULONG (WINAPI *)(void *, void *)>("rpcrt4", "NdrCStdStubBuffer2_Release");
    if (fn) return fn(This, s->pPSFactory);
    return tt_CStdAsyncStubBuffer_Release(This);
}

/* ================================================================== ComPs_NdrDll* & Ole*Ext / Direct Forwarders */

static WINAPI HRESULT tt_ComPs_NdrDllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv,
    const void **pProxyFileList, const GUID *pclsid, void *pPSFactoryBuffer)
{
    if (ppv && tt_mem_writable(ppv, sizeof *ppv)) *ppv = nullptr;
    auto fn = api<HRESULT (WINAPI *)(const GUID *, const GUID *, void **, const void **, const GUID *, void *)>("rpcrt4", "NdrDllGetClassObject");
    return fn ? fn(rclsid, riid, ppv, pProxyFileList, pclsid, pPSFactoryBuffer) : E_NOTIMPL;
}
static WINAPI HRESULT tt_ComPs_NdrDllCanUnloadNow(void *pPSFactoryBuffer)
{
    auto fn = api<HRESULT (WINAPI *)(void *)>("rpcrt4", "NdrDllCanUnloadNow");
    return fn ? fn(pPSFactoryBuffer) : S_FALSE;
}
static WINAPI HRESULT tt_ComPs_NdrDllRegisterProxy(HMODULE hDll, const void **pProxyFileList, const GUID *pclsid,
    const GUID **rgiidNoCallFrame, const GUID **rgiidNoMarshal)
{
    (void)rgiidNoCallFrame; (void)rgiidNoMarshal;
    auto fn = api<HRESULT (WINAPI *)(HMODULE, const void **, const GUID *)>("rpcrt4", "NdrDllRegisterProxy");
    return fn ? fn(hDll, pProxyFileList, pclsid) : E_NOTIMPL;
}
static WINAPI HRESULT tt_ComPs_NdrDllUnregisterProxy(HMODULE hDll, const void **pProxyFileList, const GUID *pclsid,
    const GUID **rgiidNoCallFrame, const GUID **rgiidNoMarshal)
{
    (void)rgiidNoCallFrame; (void)rgiidNoMarshal;
    auto fn = api<HRESULT (WINAPI *)(HMODULE, const void **, const GUID *)>("rpcrt4", "NdrDllUnregisterProxy");
    return fn ? fn(hDll, pProxyFileList, pclsid) : E_NOTIMPL;
}

static WINAPI HRESULT tt_OleCreateFontIndirectExt(void *pFontDesc, const GUID *riid, void **lplpvObj)
{
    if (lplpvObj && tt_mem_writable(lplpvObj, sizeof *lplpvObj)) *lplpvObj = nullptr;
    auto fn = api<HRESULT (WINAPI *)(void *, const GUID *, void **)>("oleaut32", "OleCreateFontIndirect");
    return fn ? fn(pFontDesc, riid, lplpvObj) : E_NOTIMPL;
}
static WINAPI HRESULT tt_OleCreatePictureIndirectExt(void *pPictDesc, const GUID *riid, BOOL fOwn, void **lplpvObj)
{
    if (lplpvObj && tt_mem_writable(lplpvObj, sizeof *lplpvObj)) *lplpvObj = nullptr;
    auto fn = api<HRESULT (WINAPI *)(void *, const GUID *, BOOL, void **)>("oleaut32", "OleCreatePictureIndirect");
    return fn ? fn(pPictDesc, riid, fOwn, lplpvObj) : E_NOTIMPL;
}
static WINAPI HRESULT tt_OleCreatePropertyFrameIndirectExt(void *lpParams)
{
    auto fn = api<HRESULT (WINAPI *)(void *)>("oleaut32", "OleCreatePropertyFrameIndirect");
    return fn ? fn(lpParams) : E_NOTIMPL;
}
static WINAPI HANDLE tt_OleIconToCursorExt(HANDLE hinstExe, HANDLE hIcon)
{
    auto fn = api<HANDLE (WINAPI *)(HANDLE, HANDLE)>("oleaut32", "OleIconToCursor");
    return fn ? fn(hinstExe, hIcon) : nullptr;
}
static WINAPI HRESULT tt_OleLoadPictureExt(void *lpstream, LONG lSize, BOOL fRunmode, const GUID *riid,
    DWORD xSizeDesired, DWORD ySizeDesired, DWORD dwFlags, void **lplpvObj)
{
    if (lplpvObj && tt_mem_writable(lplpvObj, sizeof *lplpvObj)) *lplpvObj = nullptr;
    auto fn = api<HRESULT (WINAPI *)(void *, LONG, BOOL, const GUID *, DWORD, DWORD, DWORD, void **)>("oleaut32", "OleLoadPictureEx");
    return fn ? fn(lpstream, lSize, fRunmode, riid, xSizeDesired, ySizeDesired, dwFlags, lplpvObj) : E_NOTIMPL;
}
static WINAPI HRESULT tt_OleLoadPictureFileExt(PV_ varFileName, DWORD xSizeDesired, DWORD ySizeDesired, DWORD dwFlags,
    void **lplpdispPicture)
{
    if (lplpdispPicture && tt_mem_writable(lplpdispPicture, sizeof *lplpdispPicture)) *lplpdispPicture = nullptr;
    auto fn = api<HRESULT (WINAPI *)(PV_, DWORD, DWORD, DWORD, void **)>("oleaut32", "OleLoadPictureFileEx");
    return fn ? fn(varFileName, xSizeDesired, ySizeDesired, dwFlags, lplpdispPicture) : E_NOTIMPL;
}
static WINAPI HRESULT tt_OleLoadPicturePathExt(WCHAR *szURLorPath, tt::IUnknown *punkCaller, DWORD dwReserved,
    DWORD clrReserved, const GUID *riid, void **ppvRet)
{
    if (ppvRet && tt_mem_writable(ppvRet, sizeof *ppvRet)) *ppvRet = nullptr;
    auto fn = api<HRESULT (WINAPI *)(WCHAR *, tt::IUnknown *, DWORD, DWORD, const GUID *, void **)>("oleaut32", "OleLoadPicturePath");
    return fn ? fn(szURLorPath, punkCaller, dwReserved, clrReserved, riid, ppvRet) : E_NOTIMPL;
}
static WINAPI HRESULT tt_OleSavePictureFileExt(void *lpdispPicture, WCHAR *bstrFileName)
{
    auto fn = api<HRESULT (WINAPI *)(void *, WCHAR *)>("oleaut32", "OleSavePictureFile");
    return fn ? fn(lpdispPicture, bstrFileName) : E_NOTIMPL;
}
static WINAPI HRESULT tt_OleTranslateColorExt(DWORD clr, HANDLE hpal, DWORD *lpcolorref)
{
    auto fn = api<HRESULT (WINAPI *)(DWORD, HANDLE, DWORD *)>("oleaut32", "OleTranslateColor");
    return fn ? fn(clr, hpal, lpcolorref) : E_NOTIMPL;
}
static WINAPI HRESULT tt_RegisterActiveObjectExt(tt::IUnknown *punk, const GUID *rclsid, DWORD dwFlags, DWORD *pdwRegister)
{
    auto fn = api<HRESULT (WINAPI *)(tt::IUnknown *, const GUID *, DWORD, DWORD *)>("oleaut32", "RegisterActiveObject");
    return fn ? fn(punk, rclsid, dwFlags, pdwRegister) : E_NOTIMPL;
}
static WINAPI HRESULT tt_RevokeActiveObjectExt(DWORD dwRegister, void *pvReserved)
{
    auto fn = api<HRESULT (WINAPI *)(DWORD, void *)>("oleaut32", "RevokeActiveObject");
    return fn ? fn(dwRegister, pvReserved) : E_NOTIMPL;
}
static WINAPI HRESULT tt_GetActiveObjectExt(const GUID *rclsid, void *pvReserved, tt::IUnknown **ppunk)
{
    if (ppunk && tt_mem_writable(ppunk, sizeof *ppunk)) *ppunk = nullptr;
    auto fn = api<HRESULT (WINAPI *)(const GUID *, void *, tt::IUnknown **)>("oleaut32", "GetActiveObject");
    return fn ? fn(rclsid, pvReserved, ppunk) : E_NOTIMPL;
}
static WINAPI HRESULT tt_PropVariantChangeType(void *ppropvarDest, const void *propvarSrc, int flags, USHORT vt)
{
    auto fn = api<HRESULT (WINAPI *)(void *, const void *, int, USHORT)>("propsys", "PropVariantChangeType");
    return fn ? fn(ppropvarDest, propvarSrc, flags, vt) : E_NOTIMPL;
}
static WINAPI UINT tt_CoGetSystemWow64DirectoryW(WCHAR *lpBuffer, UINT uSize)
{
    auto fn = api<UINT (WINAPI *)(WCHAR *, UINT)>("kernel32", "GetSystemWow64DirectoryW");
    return fn ? fn(lpBuffer, uSize) : 0;
}
static WINAPI HRESULT tt_CoGetComCatalog(const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof *ppv)) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    auto fn = api<HRESULT (WINAPI *)(const GUID *, void **)>("combase", "GetCatalogHelper");
    return fn ? fn(riid, ppv) : E_NOINTERFACE;
}
static WINAPI HRESULT tt_StdTypesGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    return tt_Ole32DllGetClassObject(clsid, iid, out);
}
static WINAPI HRESULT tt_StdTypesRegisterServer() { return S_OK; }
static WINAPI HRESULT tt_DllGetClassObjectWOW(const GUID *clsid, const GUID *iid, void **out)
{
    return tt_Ole32DllGetClassObject(clsid, iid, out);
}

/* ================================================================== DVTD 16 <-> 32 Conversion */

struct DVTARGETDEVICE_e {
    DWORD tdSize;
    WORD tdDriverNameOffset;
    WORD tdDeviceNameOffset;
    WORD tdPortNameOffset;
    WORD tdExtDevmodeOffset;
    BYTE tdData[1];
};
struct DVTDINFO_e {
    UINT cbConvertSize;
    UINT cchDrvName;
    UINT cchDevName;
    UINT cchPortName;
};

static size_t dvtd_astr_cch(const BYTE *base, DWORD tdSize, WORD off)
{
    if (!off || off >= tdSize) return 0;
    size_t n = 0;
    while (off + n < tdSize && base[off + n] != 0) n++;
    return n + 1;
}
static size_t dvtd_wstr_cch(const BYTE *base, DWORD tdSize, WORD off)
{
    if (!off || tdSize < (size_t)off + 2u) return 0;
    size_t max_chars = ((size_t)tdSize - (size_t)off) / 2u;
    size_t n = 0;
    while (n < max_chars) {
        WCHAR ch = 0;
        memcpy(&ch, base + off + n * 2u, 2);
        if (!ch) break;
        n++;
    }
    return n + 1;
}
static size_t dvtd_dm16_to_32_size(const BYTE *dm, size_t rem)
{
    if (rem < 40) return rem;
    WORD dm_sz = 0, dm_extra = 0;
    memcpy(&dm_sz, dm + 36, 2);
    memcpy(&dm_extra, dm + 38, 2);
    size_t base = dm_sz < rem ? (size_t)dm_sz : rem;
    size_t extra = (base + dm_extra <= rem) ? (size_t)dm_extra : (rem - base);
    size_t add = 0;
    if (base > 0) add += (base < 32 ? base : 32);
    if (base > 70) add += ((base - 70) < 32 ? (base - 70) : 32);
    return base + add + extra;
}
static size_t dvtd_dm32_to_16_size(const BYTE *dm, size_t rem)
{
    if (rem < 72) return rem;
    WORD dm_sz = 0, dm_extra = 0;
    memcpy(&dm_sz, dm + 68, 2);
    memcpy(&dm_extra, dm + 70, 2);
    size_t base = dm_sz < rem ? (size_t)dm_sz : rem;
    size_t extra = (base + dm_extra <= rem) ? (size_t)dm_extra : (rem - base);
    size_t sub = 0;
    if (base >= 64) sub += 32;
    if (base >= 166) sub += 32;
    else if (base > 102) sub += (base - 102) / 2;
    return (base > sub ? base - sub : 0) + extra;
}
static HRESULT dvtd_snapshot(const DVTARGETDEVICE_e *src, tt::TryBuf &snap, DWORD &td_size)
{
    if (!src || !tt_mem_readable(src, offsetof(DVTARGETDEVICE_e, tdData))) return E_INVALIDARG;
    td_size = 0;
    memcpy(&td_size, &src->tdSize, sizeof(td_size));
    if (td_size < offsetof(DVTARGETDEVICE_e, tdData) || !tt_mem_readable(src, td_size))
        return E_INVALIDARG;
    if (!snap.append(src, td_size)) return E_OUTOFMEMORY;
    return S_OK;
}
static HRESULT dvtd16_info_snap(const BYTE *b, DWORD td_size, DVTDINFO_e *info)
{
    DVTARGETDEVICE_e hdr = {};
    memcpy(&hdr, b, offsetof(DVTARGETDEVICE_e, tdData));
    DVTDINFO_e out = {};
    out.cchDrvName = (UINT)dvtd_astr_cch(b, td_size, hdr.tdDriverNameOffset);
    out.cchDevName = (UINT)dvtd_astr_cch(b, td_size, hdr.tdDeviceNameOffset);
    out.cchPortName = (UINT)dvtd_astr_cch(b, td_size, hdr.tdPortNameOffset);
    size_t sz = offsetof(DVTARGETDEVICE_e, tdData)
              + ((size_t)out.cchDrvName + out.cchDevName + out.cchPortName) * sizeof(WCHAR);
    if (sz > 0xFFFFu) return E_INVALIDARG;
    if (hdr.tdExtDevmodeOffset && hdr.tdExtDevmodeOffset < td_size) {
        sz = (sz + 3u) & ~3u;
        if (sz > 0xFFFFu) return E_INVALIDARG;
        sz += dvtd_dm16_to_32_size(b + hdr.tdExtDevmodeOffset, td_size - hdr.tdExtDevmodeOffset);
    }
    out.cbConvertSize = (UINT)sz;
    *info = out;
    return S_OK;
}
static HRESULT dvtd32_info_snap(const BYTE *b, DWORD td_size, DVTDINFO_e *info)
{
    DVTARGETDEVICE_e hdr = {};
    memcpy(&hdr, b, offsetof(DVTARGETDEVICE_e, tdData));
    DVTDINFO_e out = {};
    out.cchDrvName = (UINT)dvtd_wstr_cch(b, td_size, hdr.tdDriverNameOffset);
    out.cchDevName = (UINT)dvtd_wstr_cch(b, td_size, hdr.tdDeviceNameOffset);
    out.cchPortName = (UINT)dvtd_wstr_cch(b, td_size, hdr.tdPortNameOffset);
    size_t sz = offsetof(DVTARGETDEVICE_e, tdData)
              + (size_t)out.cchDrvName + out.cchDevName + out.cchPortName;
    if (sz > 0xFFFFu) return E_INVALIDARG;
    if (hdr.tdExtDevmodeOffset && hdr.tdExtDevmodeOffset < td_size) {
        sz = (sz + 3u) & ~3u;
        if (sz > 0xFFFFu) return E_INVALIDARG;
        sz += dvtd_dm32_to_16_size(b + hdr.tdExtDevmodeOffset, td_size - hdr.tdExtDevmodeOffset);
    }
    out.cbConvertSize = (UINT)sz;
    *info = out;
    return S_OK;
}
static WINAPI HRESULT tt_UtGetDvtd16Info(const DVTARGETDEVICE_e *pdvtd16, DVTDINFO_e *info)
{
    if (!info || !tt_mem_writable(info, sizeof *info)) return E_INVALIDARG;
    tt::TryBuf snap;
    DWORD td_size = 0;
    HRESULT hr = dvtd_snapshot(pdvtd16, snap, td_size);
    if (hr < 0) return hr;
    return dvtd16_info_snap((const BYTE *)snap.data(), td_size, info);
}
static WINAPI HRESULT tt_UtGetDvtd32Info(const DVTARGETDEVICE_e *pdvtd32, DVTDINFO_e *info)
{
    if (!info || !tt_mem_writable(info, sizeof *info)) return E_INVALIDARG;
    tt::TryBuf snap;
    DWORD td_size = 0;
    HRESULT hr = dvtd_snapshot(pdvtd32, snap, td_size);
    if (hr < 0) return hr;
    return dvtd32_info_snap((const BYTE *)snap.data(), td_size, info);
}
static WINAPI HRESULT tt_UtConvertDvtd16toDvtd32(const DVTARGETDEVICE_e *src, const DVTDINFO_e *info, DVTARGETDEVICE_e *dst)
{
    if (!src || !info || !dst || !tt_mem_readable(info, sizeof *info)) return E_INVALIDARG;
    DVTDINFO_e info_snap = {};
    memcpy(&info_snap, info, sizeof(info_snap));
    tt::TryBuf snap;
    DWORD td_size = 0;
    HRESULT hr = dvtd_snapshot(src, snap, td_size);
    if (hr < 0) return hr;
    const BYTE *sb = (const BYTE *)snap.data();
    DVTDINFO_e chk = {};
    hr = dvtd16_info_snap(sb, td_size, &chk);
    if (hr < 0) return hr;
    if (info_snap.cbConvertSize < chk.cbConvertSize || !tt_mem_writable(dst, chk.cbConvertSize)) return E_INVALIDARG;
    DVTARGETDEVICE_e shdr = {};
    memcpy(&shdr, sb, offsetof(DVTARGETDEVICE_e, tdData));
    memset(dst, 0, chk.cbConvertSize);
    BYTE *db = (BYTE *)dst;
    size_t pos = offsetof(DVTARGETDEVICE_e, tdData);
    auto copy_a2w = [&](WORD src_off, UINT cch, WORD &dst_off) -> bool {
        if (!src_off || !cch || src_off >= td_size) { dst_off = 0; return true; }
        if (pos > 0xFFFFu) return false;
        dst_off = (WORD)pos;
        for (UINT i = 0; i + 1 < cch && src_off + i < td_size; i++) {
            WCHAR w = (WCHAR)sb[src_off + i];
            memcpy(db + pos + i * 2, &w, 2);
        }
        WCHAR nul = 0;
        memcpy(db + pos + (cch - 1) * 2, &nul, 2);
        pos += (size_t)cch * 2;
        return true;
    };
    if (!copy_a2w(shdr.tdDriverNameOffset, chk.cchDrvName, dst->tdDriverNameOffset) ||
        !copy_a2w(shdr.tdDeviceNameOffset, chk.cchDevName, dst->tdDeviceNameOffset) ||
        !copy_a2w(shdr.tdPortNameOffset, chk.cchPortName, dst->tdPortNameOffset))
        return E_INVALIDARG;
    if (shdr.tdExtDevmodeOffset && shdr.tdExtDevmodeOffset < td_size) {
        pos = (pos + 3u) & ~3u;
        if (pos > 0xFFFFu) return E_INVALIDARG;
        dst->tdExtDevmodeOffset = (WORD)pos;
        const BYTE *dm = sb + shdr.tdExtDevmodeOffset;
        size_t rem = td_size - shdr.tdExtDevmodeOffset;
        BYTE *out = db + pos;
        if (rem < 40) {
            memcpy(out, dm, rem);
            pos += rem;
        } else {
            WORD dm_sz = 0, dm_extra = 0;
            memcpy(&dm_sz, dm + 36, 2);
            memcpy(&dm_extra, dm + 38, 2);
            size_t base = dm_sz < rem ? (size_t)dm_sz : rem;
            size_t extra = (base + dm_extra <= rem) ? (size_t)dm_extra : (rem - base);
            size_t dpos = 0;
            size_t dev_n = base < 32 ? base : 32;
            for (size_t i = 0; i < dev_n; i++) { WCHAR w = (WCHAR)dm[i]; memcpy(out + dpos + i * 2, &w, 2); }
            dpos += dev_n * 2;
            if (base > 32) {
                size_t mid = (base < 70 ? base : 70) - 32;
                memcpy(out + dpos, dm + 32, mid);
                dpos += mid;
            }
            if (base > 70) {
                size_t form_n = (base < 102 ? base : 102) - 70;
                for (size_t i = 0; i < form_n; i++) { WCHAR w = (WCHAR)dm[70 + i]; memcpy(out + dpos + i * 2, &w, 2); }
                dpos += form_n * 2;
            }
            if (base > 102) {
                size_t tail = base - 102;
                memcpy(out + dpos, dm + 102, tail);
                dpos += tail;
            }
            WORD new_sz = (WORD)dpos;
            WORD new_extra = (WORD)extra;
            if (dpos >= 72) { memcpy(out + 68, &new_sz, 2); memcpy(out + 70, &new_extra, 2); }
            if (extra) { memcpy(out + dpos, dm + base, extra); dpos += extra; }
            pos += dpos;
        }
    }
    dst->tdSize = (DWORD)pos;
    return S_OK;
}
static WINAPI HRESULT tt_UtConvertDvtd32toDvtd16(const DVTARGETDEVICE_e *src, const DVTDINFO_e *info, DVTARGETDEVICE_e *dst)
{
    if (!src || !info || !dst || !tt_mem_readable(info, sizeof *info)) return E_INVALIDARG;
    DVTDINFO_e info_snap = {};
    memcpy(&info_snap, info, sizeof(info_snap));
    tt::TryBuf snap;
    DWORD td_size = 0;
    HRESULT hr = dvtd_snapshot(src, snap, td_size);
    if (hr < 0) return hr;
    const BYTE *sb = (const BYTE *)snap.data();
    DVTDINFO_e chk = {};
    hr = dvtd32_info_snap(sb, td_size, &chk);
    if (hr < 0) return hr;
    if (info_snap.cbConvertSize < chk.cbConvertSize || !tt_mem_writable(dst, chk.cbConvertSize)) return E_INVALIDARG;
    DVTARGETDEVICE_e shdr = {};
    memcpy(&shdr, sb, offsetof(DVTARGETDEVICE_e, tdData));
    memset(dst, 0, chk.cbConvertSize);
    BYTE *db = (BYTE *)dst;
    size_t pos = offsetof(DVTARGETDEVICE_e, tdData);
    auto copy_w2a = [&](WORD src_off, UINT cch, WORD &dst_off) -> bool {
        if (!src_off || !cch || (size_t)src_off + 2 > td_size) { dst_off = 0; return true; }
        if (pos > 0xFFFFu) return false;
        dst_off = (WORD)pos;
        for (UINT i = 0; i + 1 < cch && (size_t)src_off + (i + 1) * 2 <= td_size; i++) {
            WCHAR w = 0;
            memcpy(&w, sb + src_off + i * 2, 2);
            db[pos + i] = w < 0x80 ? (BYTE)w : (BYTE)'?';
        }
        db[pos + cch - 1] = 0;
        pos += cch;
        return true;
    };
    if (!copy_w2a(shdr.tdDriverNameOffset, chk.cchDrvName, dst->tdDriverNameOffset) ||
        !copy_w2a(shdr.tdDeviceNameOffset, chk.cchDevName, dst->tdDeviceNameOffset) ||
        !copy_w2a(shdr.tdPortNameOffset, chk.cchPortName, dst->tdPortNameOffset))
        return E_INVALIDARG;
    if (shdr.tdExtDevmodeOffset && shdr.tdExtDevmodeOffset < td_size) {
        pos = (pos + 3u) & ~3u;
        if (pos > 0xFFFFu) return E_INVALIDARG;
        dst->tdExtDevmodeOffset = (WORD)pos;
        const BYTE *dm = sb + shdr.tdExtDevmodeOffset;
        size_t rem = td_size - shdr.tdExtDevmodeOffset;
        BYTE *out = db + pos;
        if (rem < 72) {
            memcpy(out, dm, rem);
            pos += rem;
        } else {
            WORD dm_sz = 0, dm_extra = 0;
            memcpy(&dm_sz, dm + 68, 2);
            memcpy(&dm_extra, dm + 70, 2);
            size_t base = dm_sz < rem ? (size_t)dm_sz : rem;
            size_t extra = (base + dm_extra <= rem) ? (size_t)dm_extra : (rem - base);
            size_t dpos = 0;
            for (size_t i = 0; i < 32 && (i + 1) * 2 <= base; i++) {
                WCHAR w = 0; memcpy(&w, dm + i * 2, 2);
                out[dpos++] = w < 0x80 ? (BYTE)w : (BYTE)'?';
            }
            if (base > 64) {
                size_t mid = (base < 102 ? base : 102) - 64;
                memcpy(out + dpos, dm + 64, mid);
                dpos += mid;
            }
            if (base > 102) {
                size_t form_w = ((base < 166 ? base : 166) - 102) / 2;
                for (size_t i = 0; i < form_w; i++) {
                    WCHAR w = 0; memcpy(&w, dm + 102 + i * 2, 2);
                    out[dpos++] = w < 0x80 ? (BYTE)w : (BYTE)'?';
                }
            }
            if (base > 166) {
                size_t tail = base - 166;
                memcpy(out + dpos, dm + 166, tail);
                dpos += tail;
            }
            WORD new_sz = (WORD)dpos;
            WORD new_extra = (WORD)extra;
            if (dpos >= 40) { memcpy(out + 36, &new_sz, 2); memcpy(out + 38, &new_extra, 2); }
            if (extra) { memcpy(out + dpos, dm + base, extra); dpos += extra; }
            pos += dpos;
        }
    }
    dst->tdSize = (DWORD)pos;
    return S_OK;
}

/* ================================================================== String Streams, Storage & Property Helpers */

static WINAPI HRESULT tt_ReadStringStream(IStream *pstm, WCHAR **ppsz)
{
    if (!ppsz || !tt_mem_writable(ppsz, sizeof *ppsz)) return E_POINTER;
    *ppsz = nullptr;
    if (!pstm || !tt_probe_com_iface(pstm, 5, true)) return E_INVALIDARG;
    DWORD cb = 0;
    HRESULT hr = tt_istream_read_exact(pstm, &cb, sizeof cb, nullptr, (HRESULT)0x8003001E /* STG_E_READFAULT */, false, true);
    if (hr < 0) return hr;
    if (cb == 0) return S_OK;
    if (cb & 1) return (HRESULT)0x8003001E;
    tt::TryBuf raw;
    hr = tt_istream_read_all(pstm, raw, cb);
    if (hr < 0) return hr;
    if (raw.size() != cb) return (HRESULT)0x8003001E;
    WCHAR *s = (WCHAR *)co_alloc(cb);
    if (!s) return E_OUTOFMEMORY;
    memcpy(s, raw.data(), cb);
    s[cb / sizeof(WCHAR) - 1] = 0;
    if (!tt_poke(ppsz, s)) {
        tt_CoTaskMemFree(s);
        return E_POINTER;
    }
    return S_OK;
}
static WINAPI HRESULT tt_WriteStringStream(IStream *pstm, const WCHAR *psz)
{
    if (!pstm || !tt_probe_com_iface(pstm, 5, true)) return E_INVALIDARG;
    DWORD cb = 0;
    if (psz) {
        size_t len = 0;
        if (!tt_peek_len(psz, &len)) return E_POINTER;
        uint64_t bytes = ((uint64_t)len + 1ull) * sizeof(WCHAR);
        if (bytes > (uint64_t)UINT32_MAX) return E_INVALIDARG;
        cb = (DWORD)bytes;
    }
    HRESULT hr = tt_istream_write_exact(pstm, &cb, sizeof cb, nullptr, (HRESULT)0x8003001D /* STG_E_WRITEFAULT */, false, true);
    if (hr < 0) return hr;
    if (!cb) return S_OK;
    return tt_istream_write_exact(pstm, psz, cb, nullptr, (HRESULT)0x8003001D, /*src_is_guest=*/true, true);
}
static WINAPI ULONG tt_StgPropertyLengthAsVariant(const SPV_ *pProp, ULONG cbProp, USHORT CodePage, BYTE bReserved)
{
    (void)CodePage; (void)bReserved;
    if (!pProp || cbProp < 4 || !tt_mem_readable(pProp, 4)) return 0;
    DWORD vt = pProp->dwType;
    const BYTE *d = pProp->rgb;
    ULONG avail = cbProp - 4;
    auto total_pv = [](uint64_t extra) -> ULONG {
        uint64_t t = sizeof(PV_) + extra;
        return t > 0xFFFFFFFFull ? 0 : (ULONG)t;
    };
    switch (vt) {
    case VT_EMPTY: case VT_NULL:
        return (ULONG)sizeof(PV_);
    case VT_I1: case VT_UI1: case VT_I2: case VT_UI2: case VT_BOOL:
    case VT_I4: case VT_UI4: case VT_R4: case VT_ERROR: case VT_INT: case VT_UINT:
        return avail >= 4 ? (ULONG)sizeof(PV_) : 0;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: case 64 /* VT_FILETIME */:
        return avail >= 8 ? (ULONG)sizeof(PV_) : 0;
    case VT_CLSID:
        return avail >= 16 ? total_pv(sizeof(GUID)) : 0;
    case VT_LPSTR: case VT_BLOB: case VT_BSTR: {
        if (avail < 4 || !tt_mem_readable(d, 4)) return 0;
        DWORD n = 0; memcpy(&n, d, 4);
        if ((uint64_t)n + 4ull > avail) return 0;
        return total_pv(n ? (uint64_t)n : 1ull);
    }
    case VT_LPWSTR: {
        if (avail < 4 || !tt_mem_readable(d, 4)) return 0;
        DWORD n = 0; memcpy(&n, d, 4);
        if ((uint64_t)n * 2ull + 4ull > avail) return 0;
        return total_pv((n ? (uint64_t)n : 1ull) * sizeof(WCHAR));
    }
    default:
        return total_pv(avail);
    }
}
namespace tt_ole32_propset_ext {
struct IPropertyStorage_ext_ : tt::IUnknown {
    virtual HRESULT WINAPI ReadMultiple(ULONG n, const void *spec, void *out) = 0;
    virtual HRESULT WINAPI WriteMultiple(ULONG n, const void *spec, const void *in, ULONG first) = 0;
    virtual HRESULT WINAPI DeleteMultiple(ULONG n, const void *spec) = 0;
    virtual HRESULT WINAPI ReadPropertyNames(ULONG n, const ULONG *ids, WCHAR **names) = 0;
    virtual HRESULT WINAPI WritePropertyNames(ULONG n, const ULONG *ids, WCHAR *const *names) = 0;
    virtual HRESULT WINAPI DeletePropertyNames(ULONG n, const ULONG *ids) = 0;
    virtual HRESULT WINAPI Commit(DWORD flags) = 0;
};
struct IPropertySetStorage_ext_ : tt::IUnknown {
    virtual HRESULT WINAPI Create(const GUID *fmtid, const GUID *clsid, DWORD flags, DWORD mode, IPropertyStorage_ext_ **out) = 0;
    virtual HRESULT WINAPI Open(const GUID *fmtid, DWORD mode, IPropertyStorage_ext_ **out) = 0;
    virtual HRESULT WINAPI Delete(const GUID *fmtid) = 0;
};
} // namespace tt_ole32_propset_ext

using tt_ole32_propset_ext::IPropertyStorage_ext_;
using tt_ole32_propset_ext::IPropertySetStorage_ext_;

static WINAPI TT_NOSP HRESULT tt_ReadStorageProperties(IStorage *pStg, const GUID *fmtid, DWORD flags, ULONG cProps, const void *rgpspec, void *rgvar)
{
    (void)flags;
    if (!pStg || !tt_mem_readable(pStg, sizeof(void *))) {
        ULONG_PTR info[2] = { 0u, (ULONG_PTR)pStg };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return E_INVALIDARG;
    }
    if (!fmtid || !tt_mem_readable(fmtid, sizeof(GUID))) return E_INVALIDARG;
    size_t spec_bytes = 0, pv_bytes = 0;
    if (cProps && (!rgpspec || !rgvar ||
                   !tt::checked_mul((size_t)cProps, (size_t)(TT_64 ? 16 : 8), &spec_bytes) || !tt_mem_readable(rgpspec, spec_bytes) ||
                   !tt::checked_mul((size_t)cProps, (size_t)(TT_64 ? 24 : 16), &pv_bytes) || !tt_mem_writable(rgvar, pv_bytes)))
        return E_INVALIDARG;
    auto create_pss = api<HRESULT (WINAPI *)(IStorage *, DWORD, void **)>("ole32", "StgCreatePropSetStg");
    if (!create_pss) return E_NOTIMPL;
    IPropertySetStorage_ext_ *pss = nullptr;
    HRESULT hr = create_pss(pStg, 0, (void **)&pss);
    if (hr < 0 || !pss) return hr < 0 ? hr : E_NOINTERFACE;
    tt::CallRefs refs;
    refs.hold(pss);
    IPropertyStorage_ext_ *ps = nullptr;
    hr = pss->Open(fmtid, 0x00000010u /* STGM_READ | STGM_SHARE_EXCLUSIVE */, &ps);
    if (hr >= 0 && ps) {
        refs.hold(ps);
        hr = ps->ReadMultiple(cProps, rgpspec, rgvar);
    }
    return hr;
}
static WINAPI TT_NOSP HRESULT tt_WriteStorageProperties(IStorage *pStg, ULONG cProps, const void *rgpspec, const void *rgvar)
{
    if (!pStg || !tt_mem_readable(pStg, sizeof(void *))) {
        ULONG_PTR info[2] = { 0u, (ULONG_PTR)pStg };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return E_INVALIDARG;
    }
    size_t spec_bytes = 0, pv_bytes = 0;
    if (cProps && (!rgpspec || !rgvar ||
                   !tt::checked_mul((size_t)cProps, (size_t)(TT_64 ? 16 : 8), &spec_bytes) || !tt_mem_readable(rgpspec, spec_bytes) ||
                   !tt::checked_mul((size_t)cProps, (size_t)(TT_64 ? 24 : 16), &pv_bytes) || !tt_mem_readable(rgvar, pv_bytes)))
        return E_INVALIDARG;
    auto create_pss = api<HRESULT (WINAPI *)(IStorage *, DWORD, void **)>("ole32", "StgCreatePropSetStg");
    if (!create_pss) return E_NOTIMPL;
    static const GUID kFmtSummary = { 0xF29F85E0u, 0x4FF9u, 0x1068u, { 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9 } };
    IPropertySetStorage_ext_ *pss = nullptr;
    HRESULT hr = create_pss(pStg, 0, (void **)&pss);
    if (hr < 0 || !pss) return hr < 0 ? hr : E_NOINTERFACE;
    tt::CallRefs refs;
    refs.hold(pss);
    IPropertyStorage_ext_ *ps = nullptr;
    hr = pss->Open(&kFmtSummary, 0x00000012u /* STGM_READWRITE | STGM_SHARE_EXCLUSIVE */, &ps);
    if (hr == (HRESULT)0x80030002u /* STG_E_FILENOTFOUND */)
        hr = pss->Create(&kFmtSummary, nullptr, 0, 0x00000012u /* STGM_READWRITE | STGM_SHARE_EXCLUSIVE */, &ps);
    if (hr >= 0 && ps) {
        refs.hold(ps);
        hr = ps->WriteMultiple(cProps, rgpspec, rgvar, 2u /* PID_FIRST_USABLE */);
        if (hr >= 0) hr = ps->Commit(0);
    }
    return hr;
}
static WINAPI TT_NOSP HRESULT tt_StgOpenStorageOnHandle(HANDLE hStream, DWORD grfMode, void *reserved1, void *reserved2, const GUID *riid, void **ppObjectOpen)
{
    if (!ppObjectOpen || !tt_mem_writable(ppObjectOpen, sizeof *ppObjectOpen)) return E_POINTER;
    *ppObjectOpen = nullptr;
    if (!hStream || hStream == (HANDLE)(intptr_t)-1 || reserved1 || reserved2 || !riid || !tt_mem_readable(riid, sizeof(GUID)))
        return (HRESULT)0x80030057; /* STG_E_INVALIDPARAMETER */
    auto get_size = api<BOOL (WINAPI *)(HANDLE, int64_t *)>("kernel32", "GetFileSizeEx");
    auto set_pos = api<BOOL (WINAPI *)(HANDLE, int64_t, int64_t *, DWORD)>("kernel32", "SetFilePointerEx");
    auto read_file = api<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *)>("kernel32", "ReadFile");
    auto create_lb = api<HRESULT (WINAPI *)(HANDLE, BOOL, void **)>("ole32", "CreateILockBytesOnHGlobal");
    auto open_lb = api<HRESULT (WINAPI *)(void *, void *, DWORD, void *, DWORD, IStorage **)>("ole32", "StgOpenStorageOnILockBytes");
    if (!get_size || !set_pos || !read_file || !create_lb || !open_lb)
        return E_NOTIMPL;
    int64_t fsz = 0;
    if (!get_size(hStream, &fsz) || fsz < 0) return (HRESULT)0x80030006; /* STG_E_INVALIDHANDLE */
    if ((uint64_t)fsz > (uint64_t)SIZE_MAX) return E_OUTOFMEMORY;
    HANDLE hmem = tt_GlobalAlloc(0x0002 /* GMEM_MOVEABLE */, (SIZE_T)(fsz ? fsz : 1));
    if (!hmem) return E_OUTOFMEMORY;
    void *ptr = tt_GlobalLock(hmem);
    if (!ptr) { tt_GlobalFree(hmem); return E_OUTOFMEMORY; }
    int64_t orig = 0;
    set_pos(hStream, 0, &orig, 1 /* FILE_CURRENT */);
    set_pos(hStream, 0, nullptr, 0 /* FILE_BEGIN */);
    uint64_t total = 0;
    while (total < (uint64_t)fsz) {
        DWORD chunk = (DWORD)(((uint64_t)fsz - total) > 65536u ? 65536u : ((uint64_t)fsz - total));
        DWORD got = 0;
        if (!read_file(hStream, (BYTE *)ptr + total, chunk, &got, nullptr) || !got) break;
        total += got;
    }
    set_pos(hStream, orig, nullptr, 0 /* FILE_BEGIN */);
    tt_GlobalUnlock(hmem);
    void *lb = nullptr;
    HRESULT hr = create_lb(hmem, TRUE, &lb);
    if (hr < 0 || !lb) { tt_GlobalFree(hmem); return hr < 0 ? hr : E_OUTOFMEMORY; }
    IStorage *stg = nullptr;
    hr = open_lb(lb, nullptr, grfMode, nullptr, 0, &stg);
    ((tt::IUnknown *)lb)->Release();
    if (hr < 0 || !stg) return hr;
    hr = stg->QueryInterface(*riid, ppObjectOpen);
    stg->Release();
    return hr;
}

/* ================================================================== OLE1 Ex2, ROT, Clipboard, MessageDispatcher, Interceptors, Misc */

static WINAPI HRESULT tt_OleConvertOLESTREAMToIStorage2(OLESTREAM_ *lpolestream, IStorage *pstg, const void *ptd,
    DWORD opt, void *pvCallbackContext, void *pQueryConvertOLELinkCallback)
{
    (void)opt; (void)pvCallbackContext; (void)pQueryConvertOLELinkCallback;
    return tt_OleConvertOLESTREAMToIStorage(lpolestream, pstg, ptd);
}
static WINAPI HRESULT tt_OleConvertOLESTREAMToIStorageEx2(OLESTREAM_ *lpolestream, IStorage *pstg, WORD *pcfFormat,
    LONG *plWidth, LONG *plHeight, DWORD *pdwSize, STGMEDIUM_ *pmedium,
    DWORD opt, void *pvCallbackContext, void *pQueryConvertOLELinkCallback)
{
    (void)opt; (void)pvCallbackContext; (void)pQueryConvertOLELinkCallback;
    return api<HRESULT (WINAPI *)(OLESTREAM_ *, IStorage *, WORD *, LONG *, LONG *, DWORD *, STGMEDIUM_ *)>("ole32", "OleConvertOLESTREAMToIStorageEx")(
        lpolestream, pstg, pcfFormat, plWidth, plHeight, pdwSize, pmedium);
}
static WINAPI HRESULT tt_MonikerLoadTypeLib(const WCHAR *szFile, void **ppTypeLib)
{
    if (!ppTypeLib || !tt_mem_writable(ppTypeLib, sizeof *ppTypeLib)) return E_POINTER;
    *ppTypeLib = nullptr;
    if (!szFile) return E_INVALIDARG;
    auto fn = api<HRESULT (WINAPI *)(const WCHAR *, void **)>("oleaut32", "LoadTypeLib");
    return fn ? fn(szFile, ppTypeLib) : E_NOTIMPL;
}
static WINAPI TT_NOSP HRESULT tt_GetObjectFromRotByPath(const WCHAR *szPath, tt::IUnknown **ppunk)
{
    if (!ppunk || !tt_mem_writable(ppunk, sizeof *ppunk)) return E_POINTER;
    *ppunk = nullptr;
    if (!szPath) return E_INVALIDARG;
    auto create_fm = api<HRESULT (WINAPI *)(const WCHAR *, IMoniker **)>("ole32", "CreateFileMoniker");
    auto get_rot = api<HRESULT (WINAPI *)(DWORD, IRunningObjectTable **)>("ole32", "GetRunningObjectTable");
    if (!create_fm || !get_rot) return E_NOTIMPL;
    IMoniker *mk = nullptr;
    HRESULT hr = create_fm(szPath, &mk);
    if (hr < 0 || !mk) return hr < 0 ? hr : E_FAIL;
    IRunningObjectTable *rot = nullptr;
    hr = get_rot(0, &rot);
    if (hr >= 0 && rot) {
        hr = rot->GetObject(mk, ppunk);
        rot->Release();
    }
    mk->Release();
    return hr;
}
static WINAPI HRESULT tt_CleanROTForApartment(DWORD dwAptId)
{
    /* Win11 26100 (p8s4): dwAptId == 0 and foreign thread IDs return S_OK without revoking ROT entries. */
    if (!dwAptId) return S_OK;
    auto gtid = api<DWORD (WINAPI *)(void)>("kernel32", "GetCurrentThreadId");
    DWORD cur_tid = gtid ? gtid() : 0;
    if (!cur_tid || dwAptId != cur_tid) return S_OK;
    tt_rot_clean_apartment(dwAptId);
    return S_OK;
}
static WINAPI HRESULT tt_OleGetClipboardWithEnterpriseInfo(IDataObject_ **ppDataObj, WCHAR **pwstrDataObjectEnterpriseId,
    DWORD *pdwSourceDescription, WCHAR **pwstrSourceDescription, WCHAR **pwstrEnterpriseId)
{
    if (!ppDataObj || !tt_mem_writable(ppDataObj, sizeof *ppDataObj)) return E_POINTER;
    *ppDataObj = nullptr;
    if (pwstrDataObjectEnterpriseId && tt_mem_writable(pwstrDataObjectEnterpriseId, sizeof *pwstrDataObjectEnterpriseId))
        *pwstrDataObjectEnterpriseId = nullptr;
    if (pdwSourceDescription && tt_mem_writable(pdwSourceDescription, sizeof *pdwSourceDescription))
        *pdwSourceDescription = 0;
    if (pwstrSourceDescription && tt_mem_writable(pwstrSourceDescription, sizeof *pwstrSourceDescription))
        *pwstrSourceDescription = nullptr;
    if (pwstrEnterpriseId && tt_mem_writable(pwstrEnterpriseId, sizeof *pwstrEnterpriseId))
        *pwstrEnterpriseId = nullptr;
    auto fn = api<HRESULT (WINAPI *)(IDataObject_ **)>("ole32", "OleGetClipboard");
    return fn ? fn(ppDataObj) : E_NOTIMPL;
}
static WINAPI HRESULT tt_OleGetPackageClipboardOwner(DWORD *pdwOwner)
{
    if (!pdwOwner || !tt_mem_writable(pdwOwner, sizeof *pdwOwner)) return E_INVALIDARG;
    *pdwOwner = 0;
    return S_OK;
}
static WINAPI HRESULT tt_OleReleaseEnumVerbCache() { return S_OK; }
static WINAPI void tt_ClipboardProcessUninitialize()
{
    auto fn = api<HRESULT (WINAPI *)(void)>("ole32", "OleFlushClipboard");
    if (fn) fn();
}

struct MsgDispSlot {
    tt_thread *owner = nullptr;   /* pinned via tt_thread_ref */
    uint64_t serial = 0;
    tt::IUnknown *disp = nullptr;
    MsgDispSlot *prev = nullptr, *next = nullptr;
};
static pthread_mutex_t g_msg_disp_lock = PTHREAD_MUTEX_INITIALIZER;
static MsgDispSlot *g_msg_disp_head = nullptr;
static MsgDispSlot *g_msg_disp_retired = nullptr;
static MsgDispSlot *g_msg_disp_dead = nullptr;
static void msg_disp_drain_hook(void);
TT_RETIRE_DRAIN_HOOK(g_ole32_msg_disp_drain_hook, msg_disp_drain_hook)

static void msg_disp_repush_dead(void *p)
{
    auto *list = static_cast<MsgDispSlot *>(p);
    if (!list) return;
    MsgDispSlot *tail = list;
    while (tail->next) tail = tail->next;
    MsgDispSlot *head = __atomic_load_n(&g_msg_disp_dead, __ATOMIC_RELAXED);
    do { tail->next = head; }
    while (!__atomic_compare_exchange_n(&g_msg_disp_dead, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_ole32_msg_disp_drain_hook);
}

static void msg_disp_release_safe(tt::IUnknown *p)
{
    if (p && !tt_unwind_ending && tt_thread_has_teb() && tt_probe_com_iface(p, 3, true)) {
        tt::AppCall app;
        p->Release();
    }
}
/* 100% host-only drain hook: moves dead threads' dispatchers onto g_msg_disp_retired in one lock. */
static void msg_disp_drain_hook(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_msg_disp_head, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&g_msg_disp_dead, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_ole32_msg_disp_drain_hook);
        return;
    }
    tt::UnwindUndo repush_u(nullptr, msg_disp_repush_dead, /*at_end=*/true);
    MsgDispSlot *dead = nullptr;
    bool any_live = false;
    {
        tt::SysvScopedLock l(g_msg_disp_lock);
        dead = __atomic_exchange_n(&g_msg_disp_dead, (MsgDispSlot *)nullptr, __ATOMIC_ACQ_REL);
        for (MsgDispSlot *s = g_msg_disp_head; s; ) {
            MsgDispSlot *nx = s->next;
            if (s->owner && __atomic_load_n(&s->owner->finished, __ATOMIC_ACQUIRE) != 0) {
                if (s->prev) s->prev->next = s->next; else g_msg_disp_head = s->next;
                if (s->next) s->next->prev = s->prev;
                s->prev = nullptr;
                s->next = dead;
                dead = s;
            }
            s = nx;
        }
        any_live = (g_msg_disp_head != nullptr);
        repush_u.held(dead);
    }
    while (dead) {
        MsgDispSlot *cur = dead;
        if (tt_thread *owner = cur->owner) {
            cur->owner = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_thread_unref(owner);
        }
        if (cur->disp) {
            tt::SysvScopedLock l(g_msg_disp_lock);
            dead = cur->next;
            cur->next = g_msg_disp_retired;
            __atomic_store_n(&g_msg_disp_retired, cur, __ATOMIC_RELEASE);
            repush_u.held(dead);
        } else {
            {
                tt::NoStop ns;
                dead = cur->next;
                cur->next = nullptr;
                repush_u.held(dead);
            }
            delete cur;
        }
    }
    repush_u.end();
    if (any_live) tt_retire_drain_mark(&g_ole32_msg_disp_drain_hook);
}
static void msg_disp_drain_retired(void)
{
    msg_disp_drain_hook();
    if (__builtin_expect(!__atomic_load_n(&g_msg_disp_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_unwind_ending || tt_nosuspend != 0 || !tt_thread_has_teb(), 0)) return;
    for (;;) {
        MsgDispSlot *s = nullptr;
        {
            tt::SysvScopedLock l(g_msg_disp_lock);
            s = g_msg_disp_retired;
            if (s) __atomic_store_n(&g_msg_disp_retired, s->next, __ATOMIC_RELEASE);
        }
        if (!s) break;
        tt::IUnknown *disp = s->disp;
        s->disp = nullptr;
        delete s;
        msg_disp_release_safe(disp);
    }
}
struct MsgDispTls {
    uint64_t serial = 0;
    MsgDispSlot *slot = nullptr;
    ~MsgDispTls()
    {
        if (!slot) return;
        MsgDispSlot *target = slot;
        slot = nullptr;
        tt_thread *ow = nullptr;
        MsgDispSlot *to_del = nullptr;
        tt::IUnknown *direct_disp = nullptr;
        {
            tt::SysvScopedLock l(g_msg_disp_lock);
            for (MsgDispSlot *s = g_msg_disp_head; s; s = s->next) {
                if (s == target && s->serial == serial) {
                    if (s->prev) s->prev->next = s->next; else g_msg_disp_head = s->next;
                    if (s->next) s->next->prev = s->prev;
                    s->prev = s->next = nullptr;
                    ow = s->owner;
                    s->owner = nullptr;
                    bool finished = ow && __atomic_load_n(&ow->finished, __ATOMIC_ACQUIRE) != 0;
                    if (s->disp) {
                        if (!finished && !tt_unwind_ending && tt_thread_has_teb()) {
                            direct_disp = s->disp;
                            s->disp = nullptr;
                            to_del = s;
                        } else {
                            s->next = g_msg_disp_retired;
                            __atomic_store_n(&g_msg_disp_retired, s, __ATOMIC_RELEASE);
                        }
                    } else {
                        to_del = s;
                    }
                    break;
                }
            }
        }
        if (ow) tt_thread_unref(ow);
        delete to_del;
        if (direct_disp) msg_disp_release_safe(direct_disp);
    }
};
static thread_local MsgDispTls g_tls_msg_dispatcher;
static WINAPI void tt_CoSetMessageDispatcher(tt::IUnknown *pMsgDisp)
{
    msg_disp_drain_retired();
    if (pMsgDisp && !tt_probe_com_iface(pMsgDisp, 3, true)) return;
    if (pMsgDisp) { tt::AppCall app; pMsgDisp->AddRef(); }
    MsgDispSlot *fresh_slot = nullptr;
    if (pMsgDisp && !g_tls_msg_dispatcher.slot) {
        fresh_slot = new (std::nothrow) MsgDispSlot();
        if (!fresh_slot) {
            msg_disp_release_safe(pMsgDisp);
            return;
        }
    }
    tt::IUnknown *old = nullptr;
    bool mark_hook = false;
    {
        tt::NoStop ns;
        MsgDispSlot *slot = g_tls_msg_dispatcher.slot;
        if (pMsgDisp) {
            if (!slot) {
                slot = fresh_slot;
                fresh_slot = nullptr;
                tt_thread *me = tt_thread_has_teb() ? tt_current() : nullptr;
                if (me) tt_thread_ref(me);
                uint64_t ser = me ? me->serial : ((uint64_t)(uintptr_t)pthread_self() | (1ull << 63));
                slot->owner = me;
                slot->serial = ser;
                slot->disp = pMsgDisp;
                {
                    tt::SysvScopedLock l(g_msg_disp_lock);
                    slot->next = g_msg_disp_head;
                    if (g_msg_disp_head) g_msg_disp_head->prev = slot;
                    g_msg_disp_head = slot;
                }
                g_tls_msg_dispatcher.serial = ser;
                g_tls_msg_dispatcher.slot = slot;
                mark_hook = (me != nullptr);
            } else {
                tt::SysvScopedLock l(g_msg_disp_lock);
                old = slot->disp;
                slot->disp = pMsgDisp;
            }
        } else if (slot) {
            g_tls_msg_dispatcher.slot = nullptr;
            tt_thread *ow = nullptr;
            {
                tt::SysvScopedLock l(g_msg_disp_lock);
                if (slot->prev) slot->prev->next = slot->next; else g_msg_disp_head = slot->next;
                if (slot->next) slot->next->prev = slot->prev;
                slot->prev = slot->next = nullptr;
                old = slot->disp;
                slot->disp = nullptr;
                ow = slot->owner;
                slot->owner = nullptr;
            }
            if (ow) tt_thread_unref(ow);
            delete slot;
        }
    }
    delete fresh_slot;
    if (mark_hook) tt_retire_drain_mark(&g_ole32_msg_disp_drain_hook);
    msg_disp_release_safe(old);
}
static WINAPI void tt_CoHandlePriorityEventsFromMessagePump()
{
    msg_disp_drain_retired();
    if (!g_tls_msg_dispatcher.slot || !g_tls_msg_dispatcher.slot->disp) return;
    struct MSG_p { HWND hwnd; UINT msg; WPARAM wp; LPARAM lp; DWORD time; LONG x, y; };
    MSG_p msg = {};
    auto peek = api<BOOL (WINAPI *)(MSG_p *, HWND, UINT, UINT, UINT)>("user32", "PeekMessageW");
    if (peek) peek(&msg, nullptr, 0, 0, 0 /* PM_NOREMOVE */);
}
/* where ole32's forwarders of these three lead on Windows */
TT_EXPORTS("combase", ole32_ext_combase,
    { "#110", (void *)tt_CoSetMessageDispatcher },
    { "#111", (void *)tt_CoHandlePriorityEventsFromMessagePump },
    { "#112", (void *)tt_CoRegisterChannelHook })
static WINAPI HRESULT tt_IsRoInitializeASTAAllowedInDesktop(BOOL *pfAllowed)
{
    if (!pfAllowed || !tt_mem_writable(pfAllowed, sizeof *pfAllowed)) return E_INVALIDARG;
    *pfAllowed = TRUE;
    return S_OK;
}
static WINAPI HRESULT tt_CoCheckElevationEnabled(BOOL *pEnabled)
{
    if (!pEnabled || !tt_mem_writable(pEnabled, sizeof *pEnabled)) return E_INVALIDARG;
    *pEnabled = TRUE;
    return S_OK;
}
static WINAPI HRESULT tt_CoAicGetTokenForCOM(HWND, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *,
    const WCHAR *, DWORD, DWORD, DWORD, DWORD, DWORD, HANDLE *pToken)
{
    if (pToken && tt_mem_writable(pToken, sizeof *pToken)) *pToken = nullptr;
    return (HRESULT)0x80070005u; /* E_ACCESSDENIED */
}
static WINAPI HRESULT tt_CoGetInterceptor(const GUID *iidIntercepted, tt::IUnknown *punkOuter, const GUID *iid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof *ppv)) return E_POINTER;
    *ppv = nullptr;
    if (!iidIntercepted || !iid || !tt_mem_readable(iidIntercepted, sizeof(GUID)) || !tt_mem_readable(iid, sizeof(GUID)))
        return E_INVALIDARG;
    (void)punkOuter;
    return E_NOINTERFACE;
}
static WINAPI HRESULT tt_CoGetInterceptorForOle32(const GUID *iidIntercepted, tt::IUnknown *punkOuter, const GUID *iid, void **ppv)
{
    return tt_CoGetInterceptor(iidIntercepted, punkOuter, iid, ppv);
}
static WINAPI HRESULT tt_CoGetInterceptorFromTypeInfo(const GUID *iidIntercepted, tt::IUnknown *punkOuter, void *typeInfo, const GUID *iid, void **ppv)
{
    (void)typeInfo;
    return tt_CoGetInterceptor(iidIntercepted, punkOuter, iid, ppv);
}
static WINAPI HRESULT tt_CoTryGetInterceptorForAppModelVirtualization(const GUID *iidIntercepted, tt::IUnknown *punkOuter, const GUID *iid, void **ppv)
{
    return tt_CoGetInterceptor(iidIntercepted, punkOuter, iid, ppv);
}
static WINAPI HRESULT tt_ole32_CoInstall(IBindCtx *pbc, DWORD dwFlags, void *pClassSpec, void *pQuery, WCHAR *pszCodeBase)
{
    typedef HRESULT (WINAPI *CoInstall_t)(IBindCtx *, DWORD, void *, void *, WCHAR *);
    static void *s_coinstall;
    auto fn = (CoInstall_t)tt_cached_builtin(&s_coinstall, "urlmon", "CoInstall");
    if (fn) return fn(pbc, dwFlags, pClassSpec, pQuery, pszCodeBase);
    return pClassSpec ? (HRESULT)0x80040154 /* REGDB_E_CLASSNOTREG */ : E_INVALIDARG;
}
class StdProgressIndicatorObj final : public tt::IUnknown {
    LONG refs_ = 1;
    tt::IUnknown *caller_ = nullptr;
public:
    explicit StdProgressIndicatorObj(tt::IUnknown *c) : caller_(c) {}
    ~StdProgressIndicatorObj() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<StdProgressIndicatorObj *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy);
            if (tt::IUnknown *c = self->caller_) {
                self->caller_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(c);
            }
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        static constexpr GUID kIBSC = { 0x79eac9c1, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } };
        if (*piid == IID_IUnknown_e || *piid == kIBSC) { AddRef(); *out = this; return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) destroy(this); return (ULONG)r; }
    virtual HRESULT WINAPI OnStartBinding(DWORD, void *) { return S_OK; }
    virtual HRESULT WINAPI GetPriority(LONG *p) { if (p && tt_mem_writable(p, sizeof *p)) *p = 0; return S_OK; }
    virtual HRESULT WINAPI OnLowResource(DWORD) { return S_OK; }
    virtual HRESULT WINAPI OnProgress(ULONG, ULONG, ULONG, const WCHAR *) { return S_OK; }
    virtual HRESULT WINAPI OnStopBinding(HRESULT, const WCHAR *) { return S_OK; }
    virtual HRESULT WINAPI GetBindInfo(DWORD *f, void *pbindinfo)
    {
        if (f) {
            if (!tt_mem_writable(f, sizeof *f)) return E_POINTER;
            *f = 0;
        }
        if (pbindinfo) {
            if (!tt_mem_readable(pbindinfo, sizeof(ULONG))) return E_POINTER;
            ULONG cb = 0;
            memcpy(&cb, pbindinfo, sizeof(ULONG));
            if (cb < sizeof(ULONG)) return E_INVALIDARG;
            constexpr size_t kBindInfoSz = TT_64 ? 128u : 84u;
            size_t z = cb < kBindInfoSz ? (size_t)cb : kBindInfoSz;
            if (!tt_mem_writable(pbindinfo, z)) return E_POINTER;
            if (z > sizeof(ULONG)) memset(reinterpret_cast<uint8_t *>(pbindinfo) + sizeof(ULONG), 0, z - sizeof(ULONG));
        }
        return S_OK;
    }
    virtual HRESULT WINAPI OnDataAvailable(DWORD, DWORD, void *, void *) { return S_OK; }
    virtual HRESULT WINAPI OnObjectAvailable(const GUID &, tt::IUnknown *) { return S_OK; }
};
static WINAPI HRESULT tt_CreateStdProgressIndicator(HWND, const WCHAR *, tt::IUnknown *pIbscCaller, tt::IUnknown **ppIbsc)
{
    if (!ppIbsc || !tt_mem_writable(ppIbsc, sizeof *ppIbsc)) return E_INVALIDARG;
    *ppIbsc = nullptr;
    if (pIbscCaller) {
        if (!tt_probe_com_iface(pIbscCaller, 3, true)) return E_INVALIDARG;
        { tt::AppCall app; pIbscCaller->AddRef(); }
    }
    auto *obj = new (std::nothrow) StdProgressIndicatorObj(pIbscCaller);
    if (!obj) {
        if (pIbscCaller) tt::com_release_safe(pIbscCaller);
        return E_OUTOFMEMORY;
    }
    if (!tt_poke(ppIbsc, static_cast<tt::IUnknown *>(obj))) {
        obj->Release();
        return E_POINTER;
    }
    return S_OK;
}
static LONG g_ole_dde_inited = 0;
static WINAPI HRESULT tt_CheckInitDde(BOOL fRegister)
{
    __atomic_store_n(&g_ole_dde_inited, fRegister ? 1 : 0, __ATOMIC_RELEASE);
    return S_OK;
}
static WINAPI HRESULT tt_DdeBindToObject(const WCHAR *, const GUID *, BOOL, const GUID *, void **ppv)
{
    if (ppv && tt_mem_writable(ppv, sizeof *ppv)) *ppv = nullptr;
    return MK_E_UNAVAILABLE_;
}
static WINAPI void tt_DeletePatternAndExtensionTables() {}
static ULONG_PTR g_dd_fdt = 0;
static WINAPI HRESULT tt_DragDropSetFDT(ULONG_PTR fdt)
{
    __atomic_store_n(&g_dd_fdt, fdt, __ATOMIC_RELEASE);
    return S_OK;
}
static WINAPI const WCHAR *tt_FindExt(const WCHAR *pszPath)
{
    if (!pszPath) return nullptr;
    const WCHAR *dot = nullptr;
    const WCHAR *p = pszPath;
    for (;; p++) {
        WCHAR c = 0;
        if (!tt_peek_u16(p, &c)) return nullptr;
        if (!c) return dot ? dot : p;
        if (c == '.') dot = p;
        else if (c == '\\' || c == '/' || c == ':') dot = nullptr;
    }
}
static HMODULE g_oleaut_mod = nullptr;
static WINAPI void tt_SetOleautModule(HMODULE hmod) { __atomic_store_n(&g_oleaut_mod, hmod, __ATOMIC_RELEASE); }
static void *g_wow_thunk_global_ptr = nullptr;
static WINAPI void tt_SetWOWThunkGlobalPtr(void *ptr) { __atomic_store_n(&g_wow_thunk_global_ptr, ptr, __ATOMIC_RELEASE); }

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
    /* Shared with combase: HMONITOR/HRGN user-marshal & CStdStubBuffer2/CStdAsyncStubBuffer */
    TT_X(HMONITOR_UserSize), TT_X(HMONITOR_UserMarshal), TT_X(HMONITOR_UserUnmarshal), TT_X(HMONITOR_UserFree),
    { "HMONITOR_UserSize64", (void *)tt_HMONITOR_UserSize }, { "HMONITOR_UserMarshal64", (void *)tt_HMONITOR_UserMarshal },
    { "HMONITOR_UserUnmarshal64", (void *)tt_HMONITOR_UserUnmarshal }, { "HMONITOR_UserFree64", (void *)tt_HMONITOR_UserFree },
    TT_X(HRGN_UserSize), TT_X(HRGN_UserMarshal), TT_X(HRGN_UserUnmarshal), TT_X(HRGN_UserFree),
    TT_X(CStdStubBuffer2_QueryInterface), TT_X(CStdStubBuffer2_Connect), TT_X(CStdStubBuffer2_Disconnect), TT_X(CStdStubBuffer2_CountRefs),
    TT_X(CStdAsyncStubBuffer_QueryInterface), TT_X(CStdAsyncStubBuffer_AddRef), TT_X(CStdAsyncStubBuffer_Release),
    TT_X(CStdAsyncStubBuffer_Connect), TT_X(CStdAsyncStubBuffer_Disconnect), TT_X(CStdAsyncStubBuffer_Invoke),
    TT_X(CStdAsyncStubBuffer2_Connect), TT_X(CStdAsyncStubBuffer2_Disconnect), TT_X(CStdAsyncStubBuffer2_Release),
    /* ole32-specific */
    TT_X(CoLoadLibrary), TT_X(CoFreeLibrary), TT_X(CoBuildVersion), TT_X(OleBuildVersion),
    TT_X(CoSetState), TT_X(DestroyRunningObjectTable), TT_X(IsValidInterface),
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
    { "STGMEDIUM_UserSize64", (void *)tt_STGMEDIUM_UserSize }, { "STGMEDIUM_UserMarshal64", (void *)tt_STGMEDIUM_UserMarshal },
    { "STGMEDIUM_UserUnmarshal64", (void *)tt_STGMEDIUM_UserUnmarshal }, { "STGMEDIUM_UserFree64", (void *)tt_STGMEDIUM_UserFree },
    { "STGMEDIUM_UserSizeExt", (void *)tt_STGMEDIUM_UserSize }, { "STGMEDIUM_UserMarshalExt", (void *)tt_STGMEDIUM_UserMarshal },
    { "STGMEDIUM_UserUnmarshalExt", (void *)tt_STGMEDIUM_UserUnmarshal }, { "STGMEDIUM_UserFreeExt", (void *)tt_STGMEDIUM_UserFree },
    TT_X(HMETAFILE_UserSize), TT_X(HMETAFILE_UserMarshal), TT_X(HMETAFILE_UserUnmarshal), TT_X(HMETAFILE_UserFree),
    { "HMETAFILE_UserSize64", (void *)tt_HMETAFILE_UserSize }, { "HMETAFILE_UserMarshal64", (void *)tt_HMETAFILE_UserMarshal },
    { "HMETAFILE_UserUnmarshal64", (void *)tt_HMETAFILE_UserUnmarshal }, { "HMETAFILE_UserFree64", (void *)tt_HMETAFILE_UserFree },
    TT_X(HMETAFILEPICT_UserSize), TT_X(HMETAFILEPICT_UserMarshal), TT_X(HMETAFILEPICT_UserUnmarshal), TT_X(HMETAFILEPICT_UserFree),
    { "HMETAFILEPICT_UserSize64", (void *)tt_HMETAFILEPICT_UserSize }, { "HMETAFILEPICT_UserMarshal64", (void *)tt_HMETAFILEPICT_UserMarshal },
    { "HMETAFILEPICT_UserUnmarshal64", (void *)tt_HMETAFILEPICT_UserUnmarshal }, { "HMETAFILEPICT_UserFree64", (void *)tt_HMETAFILEPICT_UserFree },
    TT_X(HENHMETAFILE_UserSize), TT_X(HENHMETAFILE_UserMarshal), TT_X(HENHMETAFILE_UserUnmarshal), TT_X(HENHMETAFILE_UserFree),
    { "HENHMETAFILE_UserSize64", (void *)tt_HENHMETAFILE_UserSize }, { "HENHMETAFILE_UserMarshal64", (void *)tt_HENHMETAFILE_UserMarshal },
    { "HENHMETAFILE_UserUnmarshal64", (void *)tt_HENHMETAFILE_UserUnmarshal }, { "HENHMETAFILE_UserFree64", (void *)tt_HENHMETAFILE_UserFree },
    TT_X(SNB_UserSize), TT_X(SNB_UserMarshal), TT_X(SNB_UserUnmarshal), TT_X(SNB_UserFree),
    { "SNB_UserSize64", (void *)tt_SNB_UserSize }, { "SNB_UserMarshal64", (void *)tt_SNB_UserMarshal },
    { "SNB_UserUnmarshal64", (void *)tt_SNB_UserUnmarshal }, { "SNB_UserFree64", (void *)tt_SNB_UserFree },
    TT_X(CLIPFORMAT_UserSizeExt), TT_X(CLIPFORMAT_UserMarshalExt), TT_X(CLIPFORMAT_UserUnmarshalExt), TT_X(CLIPFORMAT_UserFreeExt),
    TT_X(HPALETTE_UserSizeExt), TT_X(HPALETTE_UserMarshalExt), TT_X(HPALETTE_UserUnmarshalExt), TT_X(HPALETTE_UserFreeExt),
    TT_X(HWND_UserSizeExt), TT_X(HWND_UserMarshalExt), TT_X(HWND_UserUnmarshalExt), TT_X(HWND_UserFreeExt),
    { "HWND_UserSize64Ext", (void *)tt_HWND_UserSizeExt }, { "HWND_UserMarshal64Ext", (void *)tt_HWND_UserMarshalExt },
    { "HWND_UserUnmarshal64Ext", (void *)tt_HWND_UserUnmarshalExt }, { "HWND_UserFree64Ext", (void *)tt_HWND_UserFreeExt },
    TT_X(ComPs_NdrDllGetClassObject), TT_X(ComPs_NdrDllCanUnloadNow), TT_X(ComPs_NdrDllRegisterProxy), TT_X(ComPs_NdrDllUnregisterProxy),
    TT_X(OleCreateFontIndirectExt), TT_X(OleCreatePictureIndirectExt), TT_X(OleCreatePropertyFrameIndirectExt),
    TT_X(OleIconToCursorExt), TT_X(OleLoadPictureExt), TT_X(OleLoadPictureFileExt), TT_X(OleLoadPicturePathExt),
    TT_X(OleSavePictureFileExt), TT_X(OleTranslateColorExt),
    TT_X(RegisterActiveObjectExt), TT_X(RevokeActiveObjectExt), TT_X(GetActiveObjectExt),
    TT_X(PropVariantChangeType), TT_X(CoGetSystemWow64DirectoryW), TT_X(CoGetComCatalog),
    TT_X(StdTypesGetClassObject), TT_X(StdTypesRegisterServer), TT_X(DllGetClassObjectWOW),
    TT_X(UtGetDvtd16Info), TT_X(UtGetDvtd32Info), TT_X(UtConvertDvtd16toDvtd32), TT_X(UtConvertDvtd32toDvtd16),
    TT_X(ReadStringStream), TT_X(WriteStringStream), TT_X(StgPropertyLengthAsVariant),
    TT_X(ReadStorageProperties), TT_X(WriteStorageProperties), TT_X(StgOpenStorageOnHandle),
    TT_X(OleConvertOLESTREAMToIStorage2), TT_X(OleConvertOLESTREAMToIStorageEx2),
    TT_X(MonikerLoadTypeLib), TT_X(GetObjectFromRotByPath), TT_X(CleanROTForApartment),
    TT_X(OleGetClipboardWithEnterpriseInfo), TT_X(OleGetPackageClipboardOwner),
    TT_X(OleReleaseEnumVerbCache), TT_X(ClipboardProcessUninitialize),
    TT_X(CoSetMessageDispatcher), TT_X(CoHandlePriorityEventsFromMessagePump),
    TT_X(IsRoInitializeASTAAllowedInDesktop), TT_X(CoCheckElevationEnabled), TT_X(CoAicGetTokenForCOM),
    TT_X(CoGetInterceptor), TT_X(CoGetInterceptorForOle32), TT_X(CoGetInterceptorFromTypeInfo),
    TT_X(CoTryGetInterceptorForAppModelVirtualization), { "CoInstall", (void *)tt_ole32_CoInstall }, TT_X(CreateStdProgressIndicator),
    TT_X(CheckInitDde), TT_X(DdeBindToObject), TT_X(DeletePatternAndExtensionTables),
    TT_X(DragDropSetFDT), TT_X(FindExt), TT_X(SetOleautModule), TT_X(SetWOWThunkGlobalPtr))
