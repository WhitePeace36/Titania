/*
 * urlmon: URL monikers, RFC 3986 IUri/IUriBuilder, async bind contexts, format enumerators,
 * CoInternet URL/security/zone/feature-control APIs, MIME sniffer (FindMimeFromData),
 * InternetSession, and misc urlmon helpers.
 *
 * FindMimeFromData follows Windows ("MIME Type Detection in Internet Explorer"):
 *  - no buffer (or 0 bytes): the proposed type if there is one, else the URL's extension's
 *    HKCR\.ext "Content Type"; E_FAIL when neither gives a type.
 *  - a proposed type the sniffer does not know (image/jpeg, application/json, ...) is returned as is.
 *    text/plain and application/octet-stream count as no proposal (FMFD_RESPECTTEXTPLAIN keeps
 *    text/plain).
 *  - a known proposal whose signature the data has wins; otherwise the data's own signature. HTML and
 *    XML (anywhere in the scanned bytes) are only looked for when nothing or one of them was proposed.
 *  - no signature: text/plain for text, application/octet-stream for binary data (with a proposal: the
 *    proposal, or text/plain when text runs up to an HTML/XML tag); an extension with a registered
 *    "Content Type" the sniffer does not detect itself (text/css, not text/html) replaces either.
 * Only the first 256 bytes are scanned (as Windows) and no check reads past cbSize.
 */
#include "titania.h"
#include "util/unwind_lock.h"
#include "util/sysv_lock.h"
#include "util/plain_lock.h"
#include "util/istream_read.h"
#include "util/box_vec.h"
#include "com.h"
#include "com_server.h"
#include "orpc.h"
#include "oleauto.h"
#include "util/oleaut_decl.h"
#include "p2_web_ifaces.h"
#include "com_moniker.h"
#include "util/ascii.h"
#include "util/close_error.h"
#include "util/fd_io.h"
#include "util/file_save.h"
#include "util/fnv1a.h"
#include "util/guest_copy.h"
#include "util/poke_rollback.h"
#include "util/guid.h"
#include "util/host_io.h"
#include "util/save_beside.h"
#include "util/str_conv.h"
#include "util/url_pct.h"
#include "util/as_process.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/call_refs.h"
#include "util/guest_probe.h"
#include "util/com_publish.h"
template <typename T>
static inline __attribute__((always_inline)) bool zero_out(T **out) { return tt::com_clear(out); }
#include "util/host_clock.h"
#include "util/io_threads.h"
#include "util/lru_map.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/retire_drain.h"
#include "util/k32_alloc.h"
#include "util/reg_list.h"
#include "util/token_serial.h"
#include "util/try_shared.h"
#include <deque>
extern WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
uint64_t tt_reg_generation(void);   /* src/registry.cpp: moves with every write to the registry */
#include <limits>
#include <map>
#include <memory>
#include <new>
#include <pthread.h>
#include <stddef.h>
#include <sys/stat.h>
#include <array>
#include <unordered_map>
#include <string>
#include <vector>

/* ================================================================== COM interfaces & ABI structs
 * (Outside anonymous namespace per CLAUDE.md: COM interfaces called on/by guest objects.) */

struct DVTARGETDEVICE_ {
    DWORD tdSize;
    WORD tdDriverNameOffset;
    WORD tdDeviceNameOffset;
    WORD tdPortNameOffset;
    WORD tdExtDevmodeOffset;
    BYTE tdData[1];
};

struct FORMATETC_ {
    WORD cfFormat;
    DVTARGETDEVICE_ *ptd;
    DWORD dwAspect;
    LONG lindex;
    DWORD tymed;
};
static_assert(sizeof(FORMATETC_) == (TT_64 ? 32 : 20));
static_assert(offsetof(FORMATETC_, ptd) == (TT_64 ? 8 : 4));
static_assert(offsetof(FORMATETC_, dwAspect) == (TT_64 ? 16 : 8));

struct STGMEDIUM_ {
    DWORD tymed;
    void *h;
    tt::IUnknown *pUnkForRelease;
};
static_assert(sizeof(STGMEDIUM_) == (TT_64 ? 24 : 12));
static_assert(offsetof(STGMEDIUM_, h) == (TT_64 ? 8 : 4));
static_assert(offsetof(STGMEDIUM_, pUnkForRelease) == (TT_64 ? 16 : 8));

struct SECURITY_ATTRIBUTES_ {
    DWORD nLength;
    void *lpSecurityDescriptor;
    BOOL bInheritHandle;
};
static_assert(sizeof(SECURITY_ATTRIBUTES_) == (TT_64 ? 24 : 12));

struct BINDINFO_ {
    ULONG cbSize;
    WCHAR *szExtraInfo;
    STGMEDIUM_ stgmedData;
    DWORD grfBindInfoF;
    DWORD dwBindVerb;
    WCHAR *szCustomVerb;
    DWORD cbstgmedData;
    DWORD dwOptions;
    DWORD dwOptionsFlags;
    DWORD dwCodePage;
    SECURITY_ATTRIBUTES_ securityAttributes;
    GUID iid;
    tt::IUnknown *pUnk;
    DWORD dwReserved;
};
static_assert(sizeof(BINDINFO_) == (TT_64 ? 128 : 84));
static_assert(offsetof(BINDINFO_, stgmedData) == (TT_64 ? 16 : 8));
static_assert(offsetof(BINDINFO_, securityAttributes) == (TT_64 ? 72 : 48));
static_assert(offsetof(BINDINFO_, iid) == (TT_64 ? 96 : 60));
static_assert(offsetof(BINDINFO_, pUnk) == (TT_64 ? 112 : 76));
static_assert(offsetof(BINDINFO_, dwReserved) == (TT_64 ? 120 : 80));

struct ZONEATTRIBUTES_ {
    ULONG cbSize;
    WCHAR szDisplayName[260];
    WCHAR szDescription[200];
    WCHAR szIconPath[260];
    DWORD dwTemplateMinLevel;
    DWORD dwTemplateRecommended;
    DWORD dwTemplateCurrentLevel;
    DWORD dwFlags;
};
static_assert(sizeof(ZONEATTRIBUTES_) == 1460);

struct SOFTDISTINFO_ {
    ULONG cbSize;
    DWORD dwFlags;
    DWORD dwAdState;
    WCHAR *szTitle;
    WCHAR *szAbstract;
    WCHAR *szHREF;
    DWORD dwInstalledVersionMS;
    DWORD dwInstalledVersionLS;
    DWORD dwUpdateVersionMS;
    DWORD dwUpdateVersionLS;
    DWORD dwAdvertisedVersionMS;
    DWORD dwAdvertisedVersionLS;
    DWORD dwReserved;
};
static_assert(sizeof(SOFTDISTINFO_) == (TT_64 ? 72 : 52));

struct uCLSSPEC_ {
    DWORD tyspec;
    union {
        GUID clsid;
        WCHAR *pFileExt;
        WCHAR *pMimeType;
        WCHAR *pProgId;
        WCHAR *pFileName;
        struct { WCHAR *pPackageName; GUID PolicyId; } ByName;
        struct { GUID ObjectId; GUID PolicyId; } ByObjectId;
    } tagged_union;
};
static_assert(sizeof(uCLSSPEC_) == (TT_64 ? 40 : 36));

struct IStream_um : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
    virtual HRESULT WINAPI Seek(LONGLONG dlibMove, DWORD dwOrigin, ULONGLONG *plibNewPosition) = 0;
    virtual HRESULT WINAPI SetSize(ULONGLONG libNewSize) = 0;
    virtual HRESULT WINAPI CopyTo(IStream_um *pstm, ULONGLONG cb, ULONGLONG *pcbRead, ULONGLONG *pcbWritten) = 0;
    virtual HRESULT WINAPI Commit(DWORD grfCommitFlags) = 0;
    virtual HRESULT WINAPI Revert() = 0;
    virtual HRESULT WINAPI LockRegion(ULONGLONG libOffset, ULONGLONG cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI UnlockRegion(ULONGLONG libOffset, ULONGLONG cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI Stat(void *pstatstg, DWORD grfStatFlag) = 0;
    virtual HRESULT WINAPI Clone(IStream_um **ppstm) = 0;
};

struct IEnumString_um : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, WCHAR **rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumString_um **ppenum) = 0;
};

struct IEnumFORMATETC_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, FORMATETC_ *rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumFORMATETC_ **ppenum) = 0;
};

struct IUri_ : tt::IUnknown {
    virtual HRESULT WINAPI GetPropertyBSTR(DWORD uriProp, BSTR *pbstrProperty, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetPropertyLength(DWORD uriProp, DWORD *pcchProperty, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetPropertyDWORD(DWORD uriProp, DWORD *pdwProperty, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI HasProperty(DWORD uriProp, BOOL *pfHasProperty) = 0;
    virtual HRESULT WINAPI GetAbsoluteUri(BSTR *pbstrAbsoluteUri) = 0;
    virtual HRESULT WINAPI GetAuthority(BSTR *pbstrAuthority) = 0;
    virtual HRESULT WINAPI GetDisplayUri(BSTR *pbstrDisplayString) = 0;
    virtual HRESULT WINAPI GetDomain(BSTR *pbstrDomain) = 0;
    virtual HRESULT WINAPI GetExtension(BSTR *pbstrExtension) = 0;
    virtual HRESULT WINAPI GetFragment(BSTR *pbstrFragment) = 0;
    virtual HRESULT WINAPI GetHost(BSTR *pbstrHost) = 0;
    virtual HRESULT WINAPI GetPassword(BSTR *pbstrPassword) = 0;
    virtual HRESULT WINAPI GetPath(BSTR *pbstrPath) = 0;
    virtual HRESULT WINAPI GetPathAndQuery(BSTR *pbstrPathAndQuery) = 0;
    virtual HRESULT WINAPI GetQuery(BSTR *pbstrQuery) = 0;
    virtual HRESULT WINAPI GetRawUri(BSTR *pbstrRawUri) = 0;
    virtual HRESULT WINAPI GetSchemeName(BSTR *pbstrSchemeName) = 0;
    virtual HRESULT WINAPI GetUserInfo(BSTR *pbstrUserInfo) = 0;
    virtual HRESULT WINAPI GetUserName(BSTR *pbstrUserName) = 0;
    virtual HRESULT WINAPI GetHostType(DWORD *pdwHostType) = 0;
    virtual HRESULT WINAPI GetPort(DWORD *pdwPort) = 0;
    virtual HRESULT WINAPI GetScheme(DWORD *pdwScheme) = 0;
    virtual HRESULT WINAPI GetZone(DWORD *pdwZone) = 0;
    virtual HRESULT WINAPI GetProperties(DWORD *pdwFlags) = 0;
    virtual HRESULT WINAPI IsEqual(IUri_ *pUri, BOOL *pfEqual) = 0;
};

struct IUriPriv_ : IUri_ {
    virtual HRESULT WINAPI GetPropertyRaw(DWORD uriProp, const WCHAR **ppwzProperty, DWORD *pcchProperty, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetPropertyLengthRaw(DWORD uriProp, DWORD *pcchProperty, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetPropertyDWORDPriv(DWORD uriProp, DWORD *pdwProperty, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetPropertiesEffect(DWORD *pdwFlags) = 0;
    virtual HRESULT WINAPI GetDomainName(const WCHAR **ppwzDomain, DWORD *pcchDomain) = 0;
    virtual HRESULT WINAPI GetHash(DWORD *pdwHash) = 0;
    virtual HRESULT WINAPI GetCreateFlags(DWORD *pdwCreateFlags) = 0;
};

struct IUriBuilder_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateUriSimple(DWORD dwAllowEncodingPropertyMask, ULONG_PTR dwReserved, IUri_ **ppIUri) = 0;
    virtual HRESULT WINAPI CreateUri(DWORD dwCreateFlags, DWORD dwAllowEncodingPropertyMask, ULONG_PTR dwReserved, IUri_ **ppIUri) = 0;
    virtual HRESULT WINAPI CreateUriWithFlags(DWORD dwCreateFlags, DWORD dwUriBuilderFlags, DWORD dwAllowEncodingPropertyMask, ULONG_PTR dwReserved, IUri_ **ppIUri) = 0;
    virtual HRESULT WINAPI GetIUri(IUri_ **ppIUri) = 0;
    virtual HRESULT WINAPI SetIUri(IUri_ *pIUri) = 0;
    virtual HRESULT WINAPI GetFragment(DWORD *pcchFragment, const WCHAR **ppwzFragment) = 0;
    virtual HRESULT WINAPI GetHost(DWORD *pcchHost, const WCHAR **ppwzHost) = 0;
    virtual HRESULT WINAPI GetPassword(DWORD *pcchPassword, const WCHAR **ppwzPassword) = 0;
    virtual HRESULT WINAPI GetPath(DWORD *pcchPath, const WCHAR **ppwzPath) = 0;
    virtual HRESULT WINAPI GetPort(BOOL *pfHasPort, DWORD *pdwPort) = 0;
    virtual HRESULT WINAPI GetQuery(DWORD *pcchQuery, const WCHAR **ppwzQuery) = 0;
    virtual HRESULT WINAPI GetSchemeName(DWORD *pcchSchemeName, const WCHAR **ppwzSchemeName) = 0;
    virtual HRESULT WINAPI GetUserName(DWORD *pcchUserName, const WCHAR **ppwzUserName) = 0;
    virtual HRESULT WINAPI SetFragment(const WCHAR *pwzNewValue) = 0;
    virtual HRESULT WINAPI SetHost(const WCHAR *pwzNewValue) = 0;
    virtual HRESULT WINAPI SetPassword(const WCHAR *pwzNewValue) = 0;
    virtual HRESULT WINAPI SetPath(const WCHAR *pwzNewValue) = 0;
    virtual HRESULT WINAPI SetPort(BOOL fHasPort, DWORD dwNewValue) = 0;
    virtual HRESULT WINAPI SetQuery(const WCHAR *pwzNewValue) = 0;
    virtual HRESULT WINAPI SetSchemeName(const WCHAR *pwzNewValue) = 0;
    virtual HRESULT WINAPI SetUserName(const WCHAR *pwzNewValue) = 0;
    virtual HRESULT WINAPI RemoveProperties(DWORD dwPropertyMask) = 0;
    virtual HRESULT WINAPI HasBeenModified(BOOL *pfModified) = 0;
};

struct IUriContainer_ : tt::IUnknown {
    virtual HRESULT WINAPI GetIUri(IUri_ **ppIUri) = 0;
};

struct IPersistStream_um : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pclsid) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(void *stm) = 0;
    virtual HRESULT WINAPI Save(void *stm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) = 0;
};

struct IMarshal_um : tt::IUnknown {
    virtual HRESULT WINAPI GetUnmarshalClass(const GUID &riid, void *pv, DWORD dwDestContext, void *pvDestContext, DWORD mshlflags, GUID *pCid) = 0;
    virtual HRESULT WINAPI GetMarshalSizeMax(const GUID &riid, void *pv, DWORD dwDestContext, void *pvDestContext, DWORD mshlflags, DWORD *pSize) = 0;
    virtual HRESULT WINAPI MarshalInterface(void *pStm, const GUID &riid, void *pv, DWORD dwDestContext, void *pvDestContext, DWORD mshlflags) = 0;
    virtual HRESULT WINAPI UnmarshalInterface(void *pStm, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI ReleaseMarshalData(void *pStm) = 0;
    virtual HRESULT WINAPI DisconnectObject(DWORD dwReserved) = 0;
};

struct IBinding_ : tt::IUnknown {
    virtual HRESULT WINAPI Abort() = 0;
    virtual HRESULT WINAPI Suspend() = 0;
    virtual HRESULT WINAPI Resume() = 0;
    virtual HRESULT WINAPI SetPriority(LONG nPriority) = 0;
    virtual HRESULT WINAPI GetPriority(LONG *pnPriority) = 0;
    virtual HRESULT WINAPI GetBindResult(GUID *pclsidProtocol, DWORD *pdwResult, WCHAR **pszResult, DWORD *pdwReserved) = 0;
};

struct IBindStatusCallback_ : tt::IUnknown {
    virtual HRESULT WINAPI OnStartBinding(DWORD dwReserved, IBinding_ *pib) = 0;
    virtual HRESULT WINAPI GetPriority(LONG *pnPriority) = 0;
    virtual HRESULT WINAPI OnLowResource(DWORD reserved) = 0;
    virtual HRESULT WINAPI OnProgress(ULONG ulProgress, ULONG ulProgressMax, ULONG ulStatusCode, const WCHAR *szStatusText) = 0;
    virtual HRESULT WINAPI OnStopBinding(HRESULT hresult, const WCHAR *szError) = 0;
    virtual HRESULT WINAPI GetBindInfo(DWORD *grfBINDF, BINDINFO_ *pbindinfo) = 0;
    virtual HRESULT WINAPI OnDataAvailable(DWORD grfBSCF, DWORD dwSize, FORMATETC_ *pformatetc, STGMEDIUM_ *pstgmed) = 0;
    virtual HRESULT WINAPI OnObjectAvailable(const GUID *riid, tt::IUnknown *punk) = 0;
};

struct IBindStatusCallbackEx_ : IBindStatusCallback_ {
    virtual HRESULT WINAPI GetBindInfoEx(DWORD *grfBINDF, BINDINFO_ *pbindinfo, DWORD *grfBINDF2, DWORD *pdwReserved) = 0;
};

struct IBindStatusCallbackHolder_um : IBindStatusCallbackEx_ {
    /* Marker/internal interface for IID_IBindStatusCallbackHolder (79eac9cc-...) */
};

struct IServiceProvider_um : tt::IUnknown {
    virtual HRESULT WINAPI QueryService(const GUID *guidService, const GUID *riid, void **ppvObject) = 0;
};

struct IAuthenticate_um : tt::IUnknown {
    virtual HRESULT WINAPI Authenticate(HWND *phwnd, WCHAR **pszUsername, WCHAR **pszPassword) = 0;
};

struct IHttpNegotiate_um : tt::IUnknown {
    virtual HRESULT WINAPI BeginningTransaction(const WCHAR *szURL, const WCHAR *szHeaders, DWORD dwReserved, WCHAR **pszAdditionalHeaders) = 0;
    virtual HRESULT WINAPI OnResponse(DWORD dwResponseCode, const WCHAR *szResponseHeaders, const WCHAR *szRequestHeaders, WCHAR **pszAdditionalRequestHeaders) = 0;
};

struct IHttpNegotiate2_um : IHttpNegotiate_um {
    virtual HRESULT WINAPI GetRootSecurityId(BYTE *pbSecurityId, DWORD *pcbSecurityId, ULONG_PTR dwReserved) = 0;
};

struct IInternetBindInfo_um : tt::IUnknown {
    virtual HRESULT WINAPI GetBindInfo(DWORD *grfBINDF, BINDINFO_ *pbindinfo) = 0;
    virtual HRESULT WINAPI GetBindString(ULONG ulStringType, WCHAR **ppwzStr, ULONG cEl, ULONG *pcElFetched) = 0;
};

struct PROTOCOLDATA_um {
    DWORD grfFlags;
    DWORD dwState;
    void *pData;
    ULONG cbData;
};

struct IInternetProtocolSink_um : tt::IUnknown {
    virtual HRESULT WINAPI Switch(PROTOCOLDATA_um *pProtocolData) = 0;
    virtual HRESULT WINAPI ReportProgress(ULONG ulStatusCode, const WCHAR *szStatusText) = 0;
    virtual HRESULT WINAPI ReportData(DWORD grfBSCF, ULONG ulProgress, ULONG ulProgressMax) = 0;
    virtual HRESULT WINAPI ReportResult(HRESULT hrResult, DWORD dwError, const WCHAR *szResult) = 0;
};

struct IInternetProtocolRoot_um : tt::IUnknown {
    virtual HRESULT WINAPI Start(const WCHAR *szUrl, IInternetProtocolSink_um *pOIProtSink,
                                 IInternetBindInfo_um *pOIBindInfo, DWORD grfPI, ULONG_PTR dwReserved) = 0;
    virtual HRESULT WINAPI Continue(PROTOCOLDATA_um *pProtocolData) = 0;
    virtual HRESULT WINAPI Abort(HRESULT hrReason, DWORD dwOptions) = 0;
    virtual HRESULT WINAPI Terminate(DWORD dwOptions) = 0;
    virtual HRESULT WINAPI Suspend() = 0;
    virtual HRESULT WINAPI Resume() = 0;
};

struct IInternetProtocol_um : IInternetProtocolRoot_um {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Seek(int64_t dlibMove, DWORD dwOrigin, uint64_t *plibNewPosition) = 0;
    virtual HRESULT WINAPI LockRequest(DWORD dwOptions) = 0;
    virtual HRESULT WINAPI UnlockRequest() = 0;
};

struct IInternetProtocolEx_um : IInternetProtocol_um {
    virtual HRESULT WINAPI StartEx(IUri_ *pUri, IInternetProtocolSink_um *pOIProtSink,
                                   IInternetBindInfo_um *pOIBindInfo, DWORD grfPI, ULONG_PTR dwReserved) = 0;
};

struct IBindCallbackRedirect_um : tt::IUnknown {
    virtual HRESULT WINAPI Redirect(const WCHAR *lpcUrl, int16_t *vbCancel) = 0;
};

struct PROTOCOLFILTERDATA_um {
    DWORD cbSize;
    IInternetProtocolSink_um *pProtocolSink;
    IInternetProtocol_um *pProtocol;
    tt::IUnknown *pUnk;
    DWORD dwFilterFlags;
};
static_assert(sizeof(PROTOCOLFILTERDATA_um) == (TT_64 ? 40 : 20));

struct IInternetPriority_um : tt::IUnknown {
    virtual HRESULT WINAPI SetPriority(LONG nPriority) = 0;
    virtual HRESULT WINAPI GetPriority(LONG *pnPriority) = 0;
};

struct IClassFactory_um : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *pUnkOuter, const GUID &riid, void **ppvObject) = 0;
    virtual HRESULT WINAPI LockServer(BOOL fLock) = 0;
};

struct IPersistMoniker_um : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(BOOL fFullyAvailable, ttcom::IMoniker *pimkName, ttcom::IBindCtx *pibc, DWORD grfMode) = 0;
    virtual HRESULT WINAPI Save(ttcom::IMoniker *pimkName, ttcom::IBindCtx *pbc, BOOL fRemember) = 0;
    virtual HRESULT WINAPI SaveCompleted(ttcom::IMoniker *pimkName, ttcom::IBindCtx *pibc) = 0;
    virtual HRESULT WINAPI GetCurMoniker(ttcom::IMoniker **ppimkName) = 0;
};

struct IMonikerProp_um : tt::IUnknown {
    virtual HRESULT WINAPI PutProperty(DWORD mkp, const WCHAR *val) = 0;
};

struct IWindowForBindingUI_um : tt::IUnknown {
    virtual HRESULT WINAPI GetWindow(const GUID &rguidReason, HWND *phwnd) = 0;
};

struct STATSTG_um {
    WCHAR *pwcsName;
    DWORD type;
    uint64_t cbSize;
    uint64_t mtime, ctime, atime;
    DWORD grfMode, grfLocksSupported;
    GUID clsid;
    DWORD grfStateBits, reserved;
};

struct IInternetSecurityManager_ : tt::IUnknown {
    virtual HRESULT WINAPI SetSecuritySite(tt::IUnknown *pSite) = 0;
    virtual HRESULT WINAPI GetSecuritySite(tt::IUnknown **ppSite) = 0;
    virtual HRESULT WINAPI MapUrlToZone(const WCHAR *pwszUrl, DWORD *pdwZone, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetSecurityId(const WCHAR *pwszUrl, BYTE *pbSecurityId, DWORD *pcbSecurityId, ULONG_PTR dwReserved) = 0;
    virtual HRESULT WINAPI ProcessUrlAction(const WCHAR *pwszUrl, DWORD dwAction, BYTE *pPolicy, DWORD cbPolicy,
                                            BYTE *pContext, DWORD cbContext, DWORD dwFlags, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI QueryCustomPolicy(const WCHAR *pwszUrl, const GUID *guidKey, BYTE **ppPolicy, DWORD *pcbPolicy,
                                             BYTE *pContext, DWORD cbContext, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI SetZoneMapping(DWORD dwZone, const WCHAR *lpszPattern, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetZoneMappings(DWORD dwZone, IEnumString_um **ppenumString, DWORD dwFlags) = 0;
};

struct IInternetSecurityManagerEx_ : IInternetSecurityManager_ {
    virtual HRESULT WINAPI ProcessUrlActionEx(const WCHAR *pwszUrl, DWORD dwAction, BYTE *pPolicy, DWORD cbPolicy,
                                              BYTE *pContext, DWORD cbContext, DWORD dwFlags, DWORD dwReserved, DWORD *pdwOutFlags) = 0;
};

struct IInternetSecurityManagerEx2_ : IInternetSecurityManagerEx_ {
    virtual HRESULT WINAPI MapUrlToZoneEx2(IUri_ *pUri, DWORD *pdwZone, DWORD dwFlags, WCHAR **ppwszMappedUrl, DWORD *pdwOutFlags) = 0;
    virtual HRESULT WINAPI ProcessUrlActionEx2(IUri_ *pUri, DWORD dwAction, BYTE *pPolicy, DWORD cbPolicy,
                                               BYTE *pContext, DWORD cbContext, DWORD dwFlags, ULONG_PTR dwReserved, DWORD *pdwOutFlags) = 0;
    virtual HRESULT WINAPI GetSecurityIdEx2(IUri_ *pUri, BYTE *pbSecurityId, DWORD *pcbSecurityId, ULONG_PTR dwReserved) = 0;
    virtual HRESULT WINAPI QueryCustomPolicyEx2(IUri_ *pUri, const GUID *guidKey, BYTE **ppPolicy, DWORD *pcbPolicy,
                                                BYTE *pContext, DWORD cbContext, ULONG_PTR dwReserved) = 0;
};

struct IInternetZoneManager_ : tt::IUnknown {
    virtual HRESULT WINAPI GetZoneAttributes(DWORD dwZone, ZONEATTRIBUTES_ *pZoneAttributes) = 0;
    virtual HRESULT WINAPI SetZoneAttributes(DWORD dwZone, ZONEATTRIBUTES_ *pZoneAttributes) = 0;
    virtual HRESULT WINAPI GetZoneCustomPolicy(DWORD dwZone, const GUID *guidKey, BYTE **ppPolicy, DWORD *pcbPolicy, DWORD urlZoneReg) = 0;
    virtual HRESULT WINAPI SetZoneCustomPolicy(DWORD dwZone, const GUID *guidKey, BYTE *pPolicy, DWORD cbPolicy, DWORD urlZoneReg) = 0;
    virtual HRESULT WINAPI GetZoneActionPolicy(DWORD dwZone, DWORD dwAction, BYTE *pPolicy, DWORD cbPolicy, DWORD urlZoneReg) = 0;
    virtual HRESULT WINAPI SetZoneActionPolicy(DWORD dwZone, DWORD dwAction, BYTE *pPolicy, DWORD cbPolicy, DWORD urlZoneReg) = 0;
    virtual HRESULT WINAPI PromptAction(DWORD dwAction, HWND hwndParent, const WCHAR *pwszUrl, const WCHAR *pwszText, DWORD dwPromptFlags) = 0;
    virtual HRESULT WINAPI LogAction(DWORD dwAction, const WCHAR *pwszUrl, const WCHAR *pwszText, DWORD dwLogFlags) = 0;
    virtual HRESULT WINAPI CreateZoneEnumerator(DWORD *pdwEnum, DWORD *pdwCount, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetZoneAt(DWORD dwEnum, DWORD dwIndex, DWORD *pdwZone) = 0;
    virtual HRESULT WINAPI DestroyZoneEnumerator(DWORD dwEnum) = 0;
    virtual HRESULT WINAPI CopyTemplatePoliciesToZone(DWORD dwTemplate, DWORD dwZone, DWORD dwReserved) = 0;
};

struct IInternetZoneManagerEx_ : IInternetZoneManager_ {
    virtual HRESULT WINAPI GetZoneActionPolicyEx(DWORD dwZone, DWORD dwAction, BYTE *pPolicy, DWORD cbPolicy, DWORD urlZoneReg, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI SetZoneActionPolicyEx(DWORD dwZone, DWORD dwAction, BYTE *pPolicy, DWORD cbPolicy, DWORD urlZoneReg, DWORD dwFlags) = 0;
};

struct IInternetZoneManagerEx2_ : IInternetZoneManagerEx_ {
    virtual HRESULT WINAPI GetZoneAttributesEx(DWORD dwZone, ZONEATTRIBUTES_ *pZoneAttributes, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetZoneSecurityState(DWORD dwZoneIndex, BOOL fRespectPolicy, DWORD *pdwState, BOOL *pfPolicyEncountered) = 0;
    virtual HRESULT WINAPI GetIESecurityState(BOOL fRespectPolicy, DWORD *pdwState, BOOL *pfPolicyEncountered, BOOL fNoCache) = 0;
    virtual HRESULT WINAPI FixUnsecureSettings() = 0;
};

struct IInternetSession_ : tt::IUnknown {
    virtual HRESULT WINAPI RegisterNameSpace(tt::IUnknown *pCF, const GUID *rclsid, const WCHAR *pwzProtocol,
                                             ULONG cPatterns, const WCHAR *const *ppwzPatterns, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI UnregisterNameSpace(tt::IUnknown *pCF, const WCHAR *pszProtocol) = 0;
    virtual HRESULT WINAPI RegisterMimeFilter(tt::IUnknown *pCF, const GUID *rclsid, const WCHAR *pwzType) = 0;
    virtual HRESULT WINAPI UnregisterMimeFilter(tt::IUnknown *pCF, const WCHAR *pwzType) = 0;
    virtual HRESULT WINAPI CreateBinding(tt::IUnknown *pBC, const WCHAR *szUrl, tt::IUnknown *pUnkOuter,
                                         tt::IUnknown **ppUnk, tt::IUnknown **ppOInetProt, DWORD dwOption) = 0;
    virtual HRESULT WINAPI SetSessionOption(DWORD dwOption, void *pBuffer, DWORD dwBufferLength, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI GetSessionOption(DWORD dwOption, void *pBuffer, DWORD *pdwBufferLength, DWORD dwReserved) = 0;
};

struct IHlinkFrame_ : tt::IUnknown {
    virtual HRESULT WINAPI SetBrowseContext(tt::IUnknown *pihlbc) = 0;
    virtual HRESULT WINAPI GetBrowseContext(tt::IUnknown **ppihlbc) = 0;
    virtual HRESULT WINAPI Navigate(DWORD grfHLNF, ttcom::IBindCtx *pbc, IBindStatusCallback_ *pibsc, tt::IUnknown *pihlNavigate) = 0;
    virtual HRESULT WINAPI OnNavigate(DWORD grfHLNF, ttcom::IMoniker *pimkTarget, const WCHAR *pwzLocation, const WCHAR *pwzFriendlyName, DWORD dwreserved) = 0;
    virtual HRESULT WINAPI UpdateHlink(ULONG uHLID, ttcom::IMoniker *pimkTarget, const WCHAR *pwzLocation, const WCHAR *pwzFriendlyName) = 0;
};

struct IMediaTypeClassBag_ : tt::IUnknown {
    virtual HRESULT WINAPI SetClass(const char *mime, const GUID *clsid) = 0;
    virtual HRESULT WINAPI GetClass(const char *mime, GUID *clsid) = 0;
};

struct IInternetProtocolInfo_um : tt::IUnknown {
    virtual HRESULT WINAPI ParseUrl(const WCHAR *pwzUrl, DWORD ParseAction, DWORD dwParseFlags,
                                    WCHAR *pwzResult, DWORD cchResult, DWORD *pcchResult, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI CombineUrl(const WCHAR *pwzBaseUrl, const WCHAR *pwzRelativeUrl, DWORD dwCombineFlags,
                                      WCHAR *pwzResult, DWORD cchResult, DWORD *pcchResult, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI CompareUrl(const WCHAR *pwzUrl1, const WCHAR *pwzUrl2, DWORD dwCompareFlags) = 0;
    virtual HRESULT WINAPI QueryInfo(const WCHAR *pwzUrl, DWORD OueryOption, DWORD dwQueryFlags,
                                     void *pBuffer, DWORD cbBuffer, DWORD *pcbBuf, DWORD dwReserved) = 0;
};

/* Forward declarations of internal exports used across sections */
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

static WINAPI HRESULT tt_FindMimeFromData(void *bc, const WCHAR *url, const void *buf, DWORD size, const WCHAR *proposed, DWORD flags, WCHAR **out, DWORD reserved);
static WINAPI HRESULT tt_CreateUri(const WCHAR *pwzURI, DWORD dwFlags, ULONG_PTR dwReserved, IUri_ **ppURI);
static WINAPI HRESULT tt_CoInternetCombineUrlEx(IUri_ *pBaseUri, const WCHAR *pwzRelativeUrl, DWORD dwCombineFlags, IUri_ **ppCombinedUri, ULONG_PTR dwReserved);
static WINAPI HRESULT tt_CoInternetCombineIUri(IUri_ *pBaseUri, IUri_ *pRelativeUri, DWORD dwCombineFlags, IUri_ **ppCombinedUri, ULONG_PTR dwReserved);
static WINAPI HRESULT tt_CoInternetGetSecurityUrlEx(IUri_ *pUri, IUri_ **ppSecUri, DWORD psuAction, ULONG_PTR dwReserved);
static WINAPI HRESULT tt_RegisterBindStatusCallback(ttcom::IBindCtx *pBC, IBindStatusCallback_ *pBSCb, IBindStatusCallback_ **ppBSCBPrev, DWORD dwReserved);
static WINAPI HRESULT tt_RegisterFormatEnumerator(ttcom::IBindCtx *pBC, IEnumFORMATETC_ *pEFetc, DWORD reserved);
static WINAPI HRESULT tt_CreateURLMonikerEx(ttcom::IMoniker *pMkCtx, const WCHAR *szURL, ttcom::IMoniker **ppmk, DWORD dwFlags);
static WINAPI HRESULT tt_CopyStgMedium(const STGMEDIUM_ *pcstgmedSrc, STGMEDIUM_ *pstgmedDest);
static WINAPI void tt_ReleaseBindInfo(BINDINFO_ *pbindinfo);
static WINAPI HRESULT tt_GetClassFileOrMime(ttcom::IBindCtx *pBC, const WCHAR *szFilename, void *pBuffer, DWORD cbSize, const WCHAR *szMime, DWORD dwReserved, GUID *pclsid);

namespace {

inline bool SUCCEEDED(HRESULT hr) { return hr >= 0; }
inline bool FAILED(HRESULT hr) { return hr < 0; }

/* ================================================================== GUIDs & constants */

TT_GUID(IID_IEnumString_um, 0x00000101, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumFORMATETC_, 0x00000103, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersist_, 0x0000010C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistStream_, 0x00000109, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMarshal_um, 0x00000003, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_MkProtocol_um, 0x79EAC9E6, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(CLSID_HttpProtocol_um, 0x79EAC9E2, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(CLSID_FtpProtocol_um, 0x79EAC9E3, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(CLSID_HttpsProtocol_um, 0x79EAC9E5, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(CLSID_FileProtocol_um, 0x79EAC9E7, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(CLSID_AboutProtocol_um, 0x3050F406, 0x98B5, 0x11CF, 0xBB, 0x82, 0x00, 0xAA, 0x00, 0xBD, 0xCE, 0x0B);
TT_GUID(IID_IBindCtx_um, 0x0000000E, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IAsyncBindCtx_um, 0x79EAC9D4, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IMoniker_, 0x0000000F, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ISequentialStream_, 0x0C733A30, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
TT_GUID(IID_IStream_, 0x0000000C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IUri_, 0xA39EE748, 0x6A27, 0x4817, 0xA6, 0xF2, 0x13, 0x91, 0x4B, 0xEF, 0x58, 0x90);
TT_GUID(IID_IUriPriv_, 0x50295B0C, 0x6B79, 0x4935, 0xAE, 0xD8, 0x05, 0xD8, 0x0E, 0xC8, 0x6A, 0x60);
TT_GUID(IID_IUriBuilder_, 0x4221B2E1, 0x8955, 0x46C0, 0xBD, 0x5B, 0xDE, 0x98, 0x97, 0x56, 0x5D, 0xE7);
TT_GUID(IID_IUriContainer_, 0xA158A630, 0xED6F, 0x45FB, 0xB9, 0x87, 0xF6, 0x86, 0x76, 0xF5, 0x77, 0x52);
TT_GUID(IID_IBinding_, 0x79EAC9C0, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IBindStatusCallback_, 0x79EAC9C1, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IBindStatusCallbackEx_, 0xAAA74EF9, 0x8EE7, 0x4659, 0x88, 0xD9, 0xF8, 0xC5, 0x04, 0xDA, 0x73, 0xCC);
TT_GUID(IID_IBindStatusCallbackHolder_, 0x79EAC9CC, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IServiceProvider_um, 0x6D5140C1, 0x7436, 0x11CE, 0x80, 0x34, 0x00, 0xAA, 0x00, 0x60, 0x09, 0xFA);
TT_GUID(IID_IAuthenticate_um, 0x79EAC9D0, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IHttpNegotiate_um, 0x79EAC9D2, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IHttpNegotiate2_um, 0x4F9F9FCB, 0xE0F4, 0x48EB, 0xB7, 0xAB, 0xFA, 0x2E, 0xA9, 0x36, 0x5C, 0xB4);
TT_GUID(IID_IInternetBindInfo_um, 0x79EAC9E1, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IInternetProtocolRoot_um, 0x79EAC9E3, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IInternetProtocol_um, 0x79EAC9E4, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IInternetProtocolEx_um, 0xC7A98E66, 0x1010, 0x492C, 0xA1, 0xC8, 0xC8, 0x09, 0xE1, 0xF7, 0x59, 0x05);
TT_GUID(IID_IBindCallbackRedirect_um, 0x11C81BC2, 0x121E, 0x4ED5, 0xB9, 0xC4, 0xB4, 0x30, 0xBD, 0x54, 0xF2, 0xC0);
TT_GUID(IID_IInternetProtocolSink_um, 0x79EAC9E5, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IInternetPriority_um, 0x79EAC9EB, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IInternetProtocolInfo_um, 0x79EAC9EC, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IClassFactory_um, 0x00000001, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IHlinkFrame_, 0x79EAC9C5, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IAsyncMoniker_, 0x79EAC9D3, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(CLSID_StdURLMoniker_, 0x79EAC9E0, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IInternetSession_, 0x79EAC9E7, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IInternetSecurityManager_, 0x79EAC9EE, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IInternetSecurityManagerEx_, 0xF164EDF1, 0xCC7C, 0x4F0D, 0x9A, 0x94, 0x34, 0x22, 0x26, 0x25, 0xC3, 0x93);
TT_GUID(IID_IInternetSecurityManagerEx2_, 0xF1E50292, 0xA795, 0x4117, 0x8E, 0x09, 0x2B, 0x56, 0x0A, 0x72, 0xAC, 0x60);
TT_GUID(IID_IInternetZoneManager_, 0x79EAC9EF, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IInternetZoneManagerEx_, 0xA4C23339, 0x8E06, 0x431E, 0x9B, 0xF4, 0x7E, 0x71, 0x1C, 0x08, 0x56, 0x48);
TT_GUID(IID_IInternetZoneManagerEx2_, 0xEDC17559, 0xDD5D, 0x4846, 0x8E, 0xEF, 0x8B, 0xEC, 0xBA, 0x5A, 0x4A, 0xBF);
TT_GUID(CLSID_InternetSecurityManager_, 0x7B8A2D94, 0x0AC9, 0x11D1, 0x89, 0x6C, 0x00, 0xC0, 0x4F, 0xB6, 0xBF, 0xC4);
TT_GUID(CLSID_InternetZoneManager_, 0x7B8A2D95, 0x0AC9, 0x11D1, 0x89, 0x6C, 0x00, 0xC0, 0x4F, 0xB6, 0xBF, 0xC4);
TT_GUID(IID_IMediaTypeClassBag_, 0x79EAC9F9, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x76);

constexpr HRESULT E_FAIL_ = (HRESULT)0x80004005;
constexpr HRESULT E_INVALIDARG_ = (HRESULT)0x80070057;
constexpr HRESULT E_UNEXPECTED_ = (HRESULT)0x8000FFFF;
constexpr HRESULT E_OUTOFMEMORY_ = (HRESULT)0x8007000E;
constexpr HRESULT HRESULT_INSUF_BUF_ = (HRESULT)0x8007007A;
constexpr HRESULT HRESULT_MOD_NOT_FOUND_ = (HRESULT)0x8007007E;
constexpr HRESULT DV_E_TYMED_ = (HRESULT)0x80040069;
constexpr HRESULT MK_S_REDUCED_TO_SELF_ = (HRESULT)0x000401E2;
constexpr HRESULT MK_S_HIM_ = (HRESULT)0x000401E5;
constexpr HRESULT MK_S_US_ = (HRESULT)0x000401E6;
constexpr HRESULT MK_E_NEEDGENERIC_ = (HRESULT)0x800401E2;
constexpr HRESULT MK_E_UNAVAILABLE_ = (HRESULT)0x800401E3;
constexpr HRESULT MK_E_SYNTAX_ = (HRESULT)0x800401E4;
constexpr HRESULT MK_E_INVALIDEXTENSION_ = (HRESULT)0x800401E6;
constexpr HRESULT MK_E_CANTOPENFILE_ = (HRESULT)0x800401EA;
constexpr HRESULT MK_E_NOINVERSE_ = (HRESULT)0x800401EC;
constexpr HRESULT MK_E_NOPREFIX_ = (HRESULT)0x800401EE;
constexpr HRESULT STG_E_READFAULT_ = (HRESULT)0x8003001E;
constexpr HRESULT INET_E_INVALID_URL_ = (HRESULT)0x800C0002;
constexpr HRESULT INET_E_CANNOT_CONNECT_ = (HRESULT)0x800C0004;
constexpr HRESULT INET_E_RESOURCE_NOT_FOUND_ = (HRESULT)0x800C0005;
constexpr HRESULT INET_E_DOWNLOAD_FAILURE_ = (HRESULT)0x800C0008;
constexpr HRESULT INET_E_DATA_NOT_AVAILABLE_ = (HRESULT)0x800C0007;
constexpr HRESULT INET_E_UNKNOWN_PROTOCOL_ = (HRESULT)0x800C000D;
constexpr HRESULT INET_E_DEFAULT_ACTION_ = (HRESULT)0x800C0011;
constexpr HRESULT INET_E_QUERYOPTION_UNKNOWN_ = (HRESULT)0x800C0013;

constexpr DWORD FMFD_RESPECTTEXTPLAIN = 0x10, FMFD_RETURNUPDATEDIMGMIMES = 0x20;
constexpr DWORD SCAN_MAX = 256;

constexpr DWORD URLZONE_LOCAL_MACHINE_ = 0, URLZONE_INTRANET_ = 1, URLZONE_TRUSTED_ = 2,
                URLZONE_INTERNET_ = 3, URLZONE_UNTRUSTED_ = 4, URLZONE_INVALID_ = 0xFFFFFFFFu;
constexpr DWORD URLPOLICY_ALLOW_ = 0, URLPOLICY_QUERY_ = 1, URLPOLICY_DISALLOW_ = 3;

constexpr DWORD MKSYS_URLMONIKER_ = 6;

enum : DWORD {
    Uri_PROPERTY_ABSOLUTE_URI_ = 0,
    Uri_PROPERTY_AUTHORITY_ = 1,
    Uri_PROPERTY_DISPLAY_URI_ = 2,
    Uri_PROPERTY_DOMAIN_ = 3,
    Uri_PROPERTY_EXTENSION_ = 4,
    Uri_PROPERTY_FRAGMENT_ = 5,
    Uri_PROPERTY_HOST_ = 6,
    Uri_PROPERTY_PASSWORD_ = 7,
    Uri_PROPERTY_PATH_ = 8,
    Uri_PROPERTY_PATH_AND_QUERY_ = 9,
    Uri_PROPERTY_QUERY_ = 10,
    Uri_PROPERTY_RAW_URI_ = 11,
    Uri_PROPERTY_SCHEME_NAME_ = 12,
    Uri_PROPERTY_USER_INFO_ = 13,
    Uri_PROPERTY_USER_NAME_ = 14,
    Uri_PROPERTY_HOST_TYPE_ = 15,
    Uri_PROPERTY_PORT_ = 16,
    Uri_PROPERTY_SCHEME_ = 17,
    Uri_PROPERTY_ZONE_ = 18,
    Uri_PROPERTY_COUNT_ = 19,
};

enum : DWORD {
    Uri_HOST_UNKNOWN_ = 0,
    Uri_HOST_DNS_ = 1,
    Uri_HOST_IPV4_ = 2,
    Uri_HOST_IPV6_ = 3,
    Uri_HOST_IDN_ = 4,
};

enum : DWORD {
    URL_SCHEME_UNKNOWN_ = 0,
    URL_SCHEME_FTP_ = 1,
    URL_SCHEME_HTTP_ = 2,
    URL_SCHEME_GOPHER_ = 3,
    URL_SCHEME_MAILTO_ = 4,
    URL_SCHEME_NEWS_ = 5,
    URL_SCHEME_NNTP_ = 6,
    URL_SCHEME_TELNET_ = 7,
    URL_SCHEME_WAIS_ = 8,
    URL_SCHEME_FILE_ = 9,
    URL_SCHEME_MK_ = 10,
    URL_SCHEME_HTTPS_ = 11,
    URL_SCHEME_SHELL_ = 12,
    URL_SCHEME_SNEWS_ = 13,
    URL_SCHEME_LOCAL_ = 14,
    URL_SCHEME_JAVASCRIPT_ = 15,
    URL_SCHEME_VBSCRIPT_ = 16,
    URL_SCHEME_ABOUT_ = 17,
    URL_SCHEME_RES_ = 18,
    URL_SCHEME_MSHELP_ = 21,
    URL_SCHEME_WILDCARD_ = 23,
    URL_SCHEME_SEARCH_MS_ = 24,
    URL_SCHEME_SEARCH_ = 25,
};

constexpr DWORD Uri_CREATE_ALLOW_RELATIVE_ = 0x1;
constexpr DWORD Uri_CREATE_ALLOW_IMPLICIT_WILDCARD_SCHEME_ = 0x2;
constexpr DWORD Uri_CREATE_ALLOW_IMPLICIT_FILE_SCHEME_ = 0x4;
constexpr DWORD Uri_CREATE_NOFRAG_ = 0x8;
constexpr DWORD Uri_CREATE_NO_CANONICALIZE_ = 0x10;
constexpr DWORD Uri_CREATE_FILE_USE_DOS_PATH_ = 0x20;
constexpr DWORD Uri_CREATE_DECODE_EXTRA_INFO_ = 0x40;
constexpr DWORD Uri_CREATE_NO_DECODE_EXTRA_INFO_ = 0x80;
constexpr DWORD Uri_CREATE_CANONICALIZE_ = 0x100;
constexpr DWORD Uri_CREATE_CRACK_UNKNOWN_SCHEMES_ = 0x200;
constexpr DWORD Uri_CREATE_NO_CRACK_UNKNOWN_SCHEMES_ = 0x400;
constexpr DWORD Uri_CREATE_PRE_PROCESS_HTML_URI_ = 0x800;
constexpr DWORD Uri_CREATE_NO_PRE_PROCESS_HTML_URI_ = 0x1000;
constexpr DWORD Uri_CREATE_IE_SETTINGS_ = 0x2000;
constexpr DWORD Uri_CREATE_NO_IE_SETTINGS_ = 0x4000;
constexpr DWORD Uri_CREATE_NO_ENCODE_FORBIDDEN_CHARACTERS_ = 0x8000;
constexpr DWORD Uri_DISPLAY_NO_FRAGMENT_ = 0x1;
constexpr DWORD Uri_PUNYCODE_IDN_HOST_ = 0x2;
constexpr DWORD Uri_DISPLAY_IDN_HOST_ = 0x4;
constexpr DWORD UriBuilder_USE_ORIGINAL_FLAGS_ = 0x1;

constexpr DWORD URL_UNESCAPE_ = 0x10000000;
constexpr DWORD URL_ESCAPE_UNSAFE_ = 0x20000000;
constexpr DWORD URL_ESCAPE_SPACES_ONLY_ = 0x04000000;
constexpr DWORD URL_DONT_SIMPLIFY_ = 0x08000000;
constexpr DWORD URL_DONT_ESCAPE_EXTRA_INFO_ = 0x02000000;
constexpr DWORD URL_ESCAPE_PERCENT_ = 0x00001000;
constexpr DWORD URL_FILE_USE_PATHURL_ = 0x00010000;
constexpr HRESULT STRSAFE_E_INSUFFICIENT_BUFFER_ = (HRESULT)0x8007007Au;

constexpr DWORD URL_MK_LEGACY_ = 0;
constexpr DWORD URL_MK_UNIFORM_ = 1;
constexpr DWORD URL_MK_NO_CANONICALIZE_ = 2;

constexpr DWORD TYMED_NULL_ = 0, TYMED_HGLOBAL_ = 1, TYMED_FILE_ = 2, TYMED_ISTREAM_ = 4,
                TYMED_ISTORAGE_ = 8, TYMED_GDI_ = 16, TYMED_MFPICT_ = 32, TYMED_ENHMF_ = 64;

constexpr DWORD URLMON_OPTION_USERAGENT_ = 0x10000001;
constexpr DWORD URLMON_OPTION_USERAGENT_REFRESH_ = 0x10000002;
constexpr DWORD URLMON_OPTION_URL_ENCODING_ = 0x10000004;
constexpr DWORD URLMON_OPTION_USE_BINDSTRINGCREDS_ = 0x10000008;
constexpr DWORD URLMON_OPTION_USE_BROWSERAPPSDOCUMENTS_ = 0x10000010;

constexpr DWORD FEATURE_ENTRY_COUNT_ = 28;
constexpr DWORD FEATURE_ZONE_ELEVATION_ = 1;
constexpr DWORD SET_FEATURE_ON_THREAD_ = 0x1;
constexpr DWORD SET_FEATURE_ON_PROCESS_ = 0x2;
constexpr DWORD SET_FEATURE_IN_REGISTRY_ = 0x4;
constexpr DWORD SET_FEATURE_ON_THREAD_LOCALMACHINE_ = 0x8;
constexpr DWORD SET_FEATURE_ON_THREAD_INTRANET_ = 0x10;
constexpr DWORD SET_FEATURE_ON_THREAD_TRUSTED_ = 0x20;
constexpr DWORD SET_FEATURE_ON_THREAD_INTERNET_ = 0x40;
constexpr DWORD SET_FEATURE_ON_THREAD_RESTRICTED_ = 0x80;

constexpr DWORD GET_FEATURE_FROM_THREAD_ = 0x1;
constexpr DWORD GET_FEATURE_FROM_PROCESS_ = 0x2;
constexpr DWORD GET_FEATURE_FROM_REGISTRY_ = 0x4;
constexpr DWORD GET_FEATURE_FROM_THREAD_LOCALMACHINE_ = 0x8;
constexpr DWORD GET_FEATURE_FROM_THREAD_INTRANET_ = 0x10;
constexpr DWORD GET_FEATURE_FROM_THREAD_TRUSTED_ = 0x20;
constexpr DWORD GET_FEATURE_FROM_THREAD_INTERNET_ = 0x40;
constexpr DWORD GET_FEATURE_FROM_THREAD_RESTRICTED_ = 0x80;

#define UM_API(dll, name) ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })

template <class T>
struct LiveComMap {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<const void *, T *> map;
    static inline LiveComMap *s_inst_ = nullptr;
    static WINAPI __attribute__((noinline, cold)) LiveComMap *init_slow()
    {
        alignas(LiveComMap) static unsigned char buf[sizeof(LiveComMap)];
        static LiveComMap *m = new (buf) LiveComMap();
        __atomic_store_n(&s_inst_, m, __ATOMIC_RELEASE);
        return m;
    }
    static inline LiveComMap &instance()
    {
        LiveComMap *p = __atomic_load_n(&s_inst_, __ATOMIC_ACQUIRE);
        return __builtin_expect(p != nullptr, 1) ? *p : *init_slow();
    }
    bool add(const void *k, T *o)
    {
        tt::SysvScopedLock l(mu);
        if (map.find(k) == map.end() && !tt::try_hash_insert_probe(map)) return false;
        map[k] = o;
        return true;
    }
    void remove(const void *k) { tt::SysvScopedLock l(mu); map.erase(k); }
    T *acquire(const void *k)
    {
        if (!k) return nullptr;
        tt::SysvScopedLock l(mu);
        auto it = map.find(k);
        if (it == map.end()) return nullptr;
        return it->second->try_addref() ? it->second : nullptr;
    }
};

/* Non-throwing refcounted COM slot (member storage) & SEH-unwind-safe stack pin.
 * ComBoxNode deletes its host node before invoking guest Release(), and ComPin's
 * UnwindUndo uses at_end=false with heap node pointer (never a stack address). */
template <class T>
struct ComSlot {
    tt::ComBoxNode<T> *n_ = nullptr;
    ComSlot() = default;
    explicit ComSlot(tt::ComBoxNode<T> *n) noexcept : n_(n) {}
    ComSlot(const ComSlot &o) noexcept : n_(o.n_) { if (n_) n_->pin(); }
    ComSlot(ComSlot &&o) noexcept : n_(o.n_) { o.n_ = nullptr; }
    ComSlot &operator=(const ComSlot &o)
    {
        if (n_ != o.n_) {
            auto *old = n_;
            n_ = o.n_;
            if (n_) n_->pin();
            if (old) old->release();
        }
        return *this;
    }
    ComSlot &operator=(ComSlot &&o) noexcept
    {
        if (this != &o) {
            auto *old = n_;
            n_ = o.n_;
            o.n_ = nullptr;
            if (old) old->release();
        }
        return *this;
    }
    ~ComSlot() { reset(); }
    void reset() { auto *old = n_; n_ = nullptr; if (old) old->release(); }
    tt::ComBoxNode<T> *pin_node() const noexcept { if (n_) n_->pin(); return n_; }
    tt::ComBoxNode<T> *take_node() noexcept { auto *r = n_; n_ = nullptr; return r; }
    void set_node(tt::ComBoxNode<T> *n) noexcept { n_ = n; }
    T *get() const noexcept { return n_ ? n_->ptr : nullptr; }
    explicit operator bool() const noexcept { return n_ != nullptr; }
    static ComSlot retain(T *p) { return ComSlot(tt::ComBoxNode<T>::retain(p)); }
    static ComSlot adopt(T *p) { return ComSlot(tt::ComBoxNode<T>::adopt(p)); }
};

template <class T>
struct ComPin {
    tt::ComBoxNode<T> *n_ = nullptr;
    tt::UnwindUndo undo_;
    static void drop(void *p) { if (p) static_cast<tt::ComBoxNode<T> *>(p)->release(); }
    __attribute__((always_inline)) explicit ComPin(tt::ComBoxNode<T> *n = nullptr)
        : n_(n), undo_(n, drop) {}
    __attribute__((always_inline)) ~ComPin()
    {
        auto *old = n_;
        n_ = nullptr;
        undo_.end();
        if (old) old->release();
    }
    void hold(tt::ComBoxNode<T> *n) noexcept
    {
        n_ = n;
        undo_.held(n);
    }
    tt::ComBoxNode<T> *take() noexcept
    {
        auto *r = n_;
        n_ = nullptr;
        undo_.held(nullptr);
        return r;
    }
    tt::ComBoxNode<T> *pin_node() const noexcept { if (n_) n_->pin(); return n_; }
    void reset()
    {
        auto *old = n_;
        n_ = nullptr;
        undo_.held(nullptr);
        if (old) old->release();
    }
    T *get() const noexcept { return n_ ? n_->ptr : nullptr; }
    T *operator->() const noexcept { return n_->ptr; }
    explicit operator bool() const noexcept { return n_ != nullptr; }
    ComPin(const ComPin &) = delete;
    ComPin &operator=(const ComPin &) = delete;
};

/* Heap-backed RAII box is tt::Box<T> (src/util/box_vec.h). */

/* Guest-heap staging buffer guarded by UnwindUndo(tt_heap_free) for outbound guest COM calls
 * (avoids host .rodata/STL pointers > 2 GiB on non-LAA i386 and SEH unwind leaks). */
struct GuestBuf {
    void *p = nullptr;
    tt::UnwindUndo undo_;
    static void drop(void *x) { if (x) tt_heap_free(x); }
    __attribute__((always_inline)) GuestBuf() : undo_(nullptr, drop) {}
    __attribute__((always_inline)) ~GuestBuf() { reset(); }
    void *alloc(size_t n)
    {
        reset();
        p = tt_heap_alloc(n ? n : 1, false);
        if (p) undo_.held(p);
        return p;
    }
    void *copy(const void *src, size_t n)
    {
        if (!alloc(n)) return nullptr;
        if (n && src) memcpy(p, src, n);
        return p;
    }
    WCHAR *set_w(const char16_t *s, size_t n)
    {
        size_t bytes = 0;
        if (!tt::checked_mul(n + 1, sizeof(WCHAR), &bytes)) return nullptr;
        auto *w = static_cast<WCHAR *>(alloc(bytes));
        if (!w) return nullptr;
        if (n && s) memcpy(w, s, n * sizeof(WCHAR));
        w[n] = 0;
        return w;
    }
    WCHAR *set_w(const std::u16string &s) { return set_w(s.data(), s.size()); }
    WCHAR *set_w_lit(const char16_t *s) { return set_w(s, s ? std::char_traits<char16_t>::length(s) : 0); }
    char *set_a(const std::string &s)
    {
        auto *a = static_cast<char *>(alloc(s.size() + 1));
        if (!a) return nullptr;
        if (!s.empty()) memcpy(a, s.data(), s.size());
        a[s.size()] = 0;
        return a;
    }
    void reset()
    {
        void *old = p;
        p = nullptr;
        undo_.held(nullptr);
        if (old) tt_heap_free(old);
    }
    WCHAR *w() const noexcept { return static_cast<WCHAR *>(p); }
    char *a() const noexcept { return static_cast<char *>(p); }
    GuestBuf(const GuestBuf &) = delete;
    GuestBuf &operator=(const GuestBuf &) = delete;
};

static HRESULT um_bsc_progress(IBindStatusCallback_ *bsc, ULONG prog, ULONG maxp, ULONG code, const char16_t *s, size_t n)
{
    if (!bsc || !tt_probe_com_slots(bsc, { 6 }, false)) return S_OK;
    GuestBuf gs;
    const WCHAR *w = nullptr;
    if (s) {
        w = gs.set_w(s, n);
        if (!w) return E_OUTOFMEMORY_;
    }
    tt::AppCall app;
    return bsc->OnProgress(prog, maxp, code, w);
}
static inline HRESULT um_bsc_progress(IBindStatusCallback_ *bsc, ULONG prog, ULONG maxp, ULONG code, const std::u16string &s)
{
    return um_bsc_progress(bsc, prog, maxp, code, s.data(), s.size());
}
static inline HRESULT um_bsc_progress_lit(IBindStatusCallback_ *bsc, ULONG prog, ULONG maxp, ULONG code, const char16_t *lit)
{
    return um_bsc_progress(bsc, prog, maxp, code, lit, lit ? std::char_traits<char16_t>::length(lit) : 0);
}
static HRESULT um_bsc_stop(IBindStatusCallback_ *bsc, HRESULT hr, const std::u16string &res)
{
    if (!bsc || !tt_probe_com_slots(bsc, { 7 }, false)) return S_OK;
    GuestBuf gs;
    const WCHAR *w = nullptr;
    if (!res.empty()) {
        w = gs.set_w(res);
        if (!w) return E_OUTOFMEMORY_;
    }
    tt::AppCall app;
    return bsc->OnStopBinding(hr, w);
}
static HRESULT um_mp_put(IMonikerProp_um *mp, DWORD prop, const std::u16string &val)
{
    if (!mp || !tt_probe_com_slots(mp, { 3 }, false)) return E_FAIL_;
    GuestBuf gs;
    WCHAR *w = gs.set_w(val);
    if (!w) return E_OUTOFMEMORY_;
    tt::AppCall app;
    return mp->PutProperty(prop, w);
}
static HRESULT um_hn_begin(IHttpNegotiate_um *hn, const std::u16string &url, WCHAR **extra)
{
    if (!hn || !tt_probe_com_slots(hn, { 3 }, false)) return E_FAIL_;
    GuestBuf gu, ge;
    WCHAR *wu = gu.set_w(url);
    WCHAR *we = ge.set_w_lit(u"");
    if (!wu || !we) return E_OUTOFMEMORY_;
    tt::AppCall app;
    return hn->BeginningTransaction(wu, we, 0, extra);
}
static HRESULT um_hn_resp(IHttpNegotiate_um *hn, DWORD status, const std::u16string &hdrs, WCHAR **extra)
{
    if (!hn || !tt_probe_com_slots(hn, { 4 }, false)) return E_FAIL_;
    GuestBuf gh;
    WCHAR *wh = gh.set_w(hdrs);
    if (!wh) return E_OUTOFMEMORY_;
    tt::AppCall app;
    return hn->OnResponse(status, wh, nullptr, extra);
}

/* Stack-local guest COM QI/QS/CreateInstance helpers (avoid host .rodata / host-heap GUIDs on i386 non-LAA) */
static inline void um_rel_unk(void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }
static inline void um_cotask_free(void *p) { if (p) tt_CoTaskMemFree(p); }

template <class Obj, class Out>
static inline HRESULT um_qi_local(Obj *obj, const GUID &iid, Out **out)
{
    *out = nullptr;
    if (!obj || !tt_probe_com_slots(obj, { 0 }, false)) return E_NOINTERFACE;
    GUID g = iid;
    void *res = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = obj->QueryInterface(g, &res); }
    *out = static_cast<Out *>(res);
    return hr;
}

template <class Out>
static inline HRESULT um_qs_local(IServiceProvider_um *sp, const GUID &svc, const GUID &iid, Out **out)
{
    *out = nullptr;
    if (!sp || !tt_probe_com_slots(sp, { 3 }, false)) return E_NOINTERFACE;
    GUID gs = svc, gi = iid;
    void *res = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = sp->QueryService(&gs, &gi, &res); }
    *out = static_cast<Out *>(res);
    return hr;
}

template <class Out>
static inline HRESULT um_cf_create_local(IClassFactory_um *cf, tt::IUnknown *outer, const GUID &iid, Out **out)
{
    *out = nullptr;
    if (!cf || !tt_probe_com_slots(cf, { 3 }, false)) return E_FAIL_;
    GUID g = iid;
    void *res = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = cf->CreateInstance(outer, g, &res); }
    *out = static_cast<Out *>(res);
    return hr;
}

/* Safe guest string reading helpers (uncapped by default; max_len > 0 enforces an explicit caller bound) */
bool read_guest_wstr(const WCHAR *p, std::u16string &out, size_t max_len = 0)
{
    out.clear();
    if (!p) return false;
    size_t len = 0;
    if (max_len > 0) {
        if (!tt_safe_wcsnlen(p, max_len + 1, &len) || len > max_len) return false;
    } else {
        if (!tt_peek_len(p, &len)) return false;
    }
    if (len == 0) return true;
    tt::TryBuf tb;
    WCHAR chunk[1024];
    size_t off = 0;
    while (off < len) {
        size_t take = (len - off) < 1024 ? (len - off) : 1024;
        if (!tt_peek_copy(chunk, p + off, take * sizeof(WCHAR))) return false;
        if (!tb.append(chunk, take * sizeof(WCHAR))) return false;
        off += take;
    }
    if (!tt::try_str_reserve(out, len)) return false;
    out.assign(reinterpret_cast<const char16_t *>(tb.data()), len);
    return true;
}

bool read_guest_astr(const char *p, std::string &out, size_t max_len = 0)
{
    out.clear();
    if (!p) return false;
    size_t len = 0;
    if (max_len > 0) {
        if (!tt_safe_strnlen(p, 1, max_len + 1, &len) || len > max_len) return false;
    } else {
        if (!tt_peek_len(p, &len)) return false;
    }
    if (len == 0) return true;
    tt::TryBuf tb;
    char chunk[1024];
    size_t off = 0;
    while (off < len) {
        size_t take = (len - off) < sizeof(chunk) ? (len - off) : sizeof(chunk);
        if (!tt_peek_copy(chunk, p + off, take)) return false;
        if (!tb.append(chunk, take)) return false;
        off += take;
    }
    if (!tt::try_str_reserve(out, len)) return false;
    out.assign(reinterpret_cast<const char *>(tb.data()), len);
    return true;
}

HRESULT copy_wstr_result(const std::u16string &src, WCHAR *dst, DWORD cchDst, DWORD *pcchOut)
{
    if (pcchOut && !tt_mem_writable(pcchOut, sizeof(DWORD))) return E_POINTER;
    if (src.size() >= (size_t)UINT32_MAX) return E_OUTOFMEMORY_;
    DWORD need = (DWORD)(src.size() + 1);
    if (!dst || cchDst < need) {
        if (pcchOut) (void)tt_probe_poke_copy(pcchOut, &need, sizeof need);
        return E_POINTER;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &bytes)) return E_OUTOFMEMORY_;
    WCHAR nul = 0;
    if ((!src.empty() && !tt_probe_poke_copy(dst, src.data(), src.size() * sizeof(WCHAR))) ||
        !tt_probe_poke_copy(dst + src.size(), &nul, sizeof nul))
        return E_POINTER;
    DWORD len = (DWORD)src.size();
    if (pcchOut && !tt_probe_poke_copy(pcchOut, &len, sizeof len)) return E_POINTER;
    return S_OK;
}

/* ================================================================== FindMimeFromData */

typedef bool (*filter_fn)(const BYTE *, DWORD);

bool starts(const BYTE *b, DWORD n, const char *sig, DWORD len) { return n >= len && !memcmp(b, sig, len); }
bool at(const BYTE *b, DWORD n, DWORD off, const char *sig, DWORD len) { return n >= off + len && !memcmp(b + off, sig, len); }

/* Signatures as Windows checks them (Wine's FindMimeFromData tests): most need at least one byte after the
 * signature ("MZ" alone is text), HTML and XML are matched at any offset with a minimum remaining size. */
bool ieq(const BYTE *b, const char *lower, DWORD len)
{
    for (DWORD i = 0; i < len; i++) { BYTE c = b[i]; if (c >= 'A' && c <= 'Z') c = (BYTE)(c + 32); if (c != (BYTE)lower[i]) return false; }
    return true;
}
/* case-insensitive "<tag" at b followed by a delimiter (or the end of the bytes) */
bool tag_at(const BYTE *b, DWORD n, const char *tag)
{
    DWORD len = (DWORD)strlen(tag);
    if (n < len || !ieq(b, tag, len)) return false;
    if (n == len) return true;
    BYTE d = b[len];
    return d == ' ' || d == '\t' || d == '\r' || d == '\n' || d == '>' || d == '=';   /* "<a href=" */
}
bool html_at(const BYTE *b, DWORD n)
{
    static const char *const tags[] = { "<title", "<script", "<table", "<a href", "<img", "<plaintext", "<pre", "<!doctype html" };
    if (n < 6 || b[0] != '<') return false;
    if (ieq(b, "<html", 5) || ieq(b, "<head", 5) || ieq(b, "<body", 5)) return true;   /* "<HTMLblah" counts too */
    for (const char *t : tags) if (tag_at(b, n, t)) return true;
    return false;
}
bool xml_at(const BYTE *b, DWORD n) { return n >= 7 && b[0] == '<' && b[1] == '?' && ieq(b + 2, "xml", 3); }

bool is_rtf(const BYTE *b, DWORD n) { return n > 5 && starts(b, n, "{\\rtf", 5); }
bool is_aiff(const BYTE *b, DWORD n) { return starts(b, n, "FORM", 4) && (at(b, n, 8, "AIFF", 4) || at(b, n, 8, "AIFC", 4)); }
bool is_au(const BYTE *b, DWORD n) { return n > 4 && starts(b, n, ".snd", 4); }
bool is_wav(const BYTE *b, DWORD n) { return n > 12 && starts(b, n, "RIFF", 4) && at(b, n, 8, "WAVE", 4); }
bool is_mid(const BYTE *b, DWORD n) { return starts(b, n, "MThd", 4); }
bool is_gif(const BYTE *b, DWORD n) { return n >= 6 && ieq(b, "gif8", 4) && (b[4] == '7' || b[4] == '9') && (b[5] | 0x20) == 'a'; }
bool is_jpeg(const BYTE *b, DWORD n) { return n > 2 && starts(b, n, "\xFF\xD8", 2); }
bool is_tiff(const BYTE *b, DWORD n) { return n > 3 && (starts(b, n, "II\x2A", 3) || starts(b, n, "MM\0\x2A", 4)); }
bool is_png(const BYTE *b, DWORD n) { return starts(b, n, "\x89PNG\r\n\x1A\n", 8); }
bool is_bmp(const BYTE *b, DWORD n) { return n >= 14 && starts(b, n, "BM", 2) && at(b, n, 6, "\0\0\0\0", 4); }
bool is_emf(const BYTE *b, DWORD n) { return starts(b, n, "\x01\0\0\0", 4) && at(b, n, 40, " EMF", 4); }
bool is_wmf(const BYTE *b, DWORD n) { return starts(b, n, "\xD7\xCD\xC6\x9A", 4) || starts(b, n, "\x01\0\x09\0\0\x03", 6); }
bool is_avi(const BYTE *b, DWORD n) { return n > 12 && starts(b, n, "RIFF", 4) && at(b, n, 8, "AVI ", 4); }
bool is_mpeg(const BYTE *b, DWORD n) { return n > 4 && (starts(b, n, "\0\0\x01\xBA", 4) || starts(b, n, "\0\0\x01\xB3", 4)); }
bool is_ps(const BYTE *b, DWORD n) { return n > 2 && starts(b, n, "%!", 2); }
bool is_pdf(const BYTE *b, DWORD n) { return n > 4 && starts(b, n, "%PDF", 4); }
bool is_zip(const BYTE *b, DWORD n) { return n > 2 && starts(b, n, "PK", 2); }
bool is_gzip(const BYTE *b, DWORD n) { return n > 2 && starts(b, n, "\x1F\x8B", 2); }
bool is_compress(const BYTE *b, DWORD n) { return n > 2 && starts(b, n, "\x1F\x9D", 2); }
bool is_java(const BYTE *b, DWORD n) { return n > 4 && starts(b, n, "\xCA\xFE\xBA\xBE", 4); }
bool is_exe(const BYTE *b, DWORD n) { return n > 2 && starts(b, n, "MZ", 2); }

struct mime_filter { const char16_t *mime; filter_fn match; };
const mime_filter filters[] = {
    { u"image/gif", is_gif }, { u"image/pjpeg", is_jpeg }, { u"image/tiff", is_tiff }, { u"image/x-png", is_png },
    { u"image/bmp", is_bmp }, { u"image/x-emf", is_emf }, { u"image/x-wmf", is_wmf }, { u"audio/x-aiff", is_aiff },
    { u"audio/basic", is_au }, { u"audio/wav", is_wav }, { u"audio/mid", is_mid }, { u"video/avi", is_avi },
    { u"video/mpeg", is_mpeg }, { u"application/postscript", is_ps }, { u"application/pdf", is_pdf },
    { u"application/x-zip-compressed", is_zip }, { u"application/x-gzip-compressed", is_gzip },
    { u"application/x-compressed", is_compress }, { u"application/java", is_java }, { u"application/x-msdownload", is_exe },
    { u"text/richtext", is_rtf },
};
const mime_filter any_pos[] = { { u"text/html", html_at }, { u"text/xml", xml_at } };
const char16_t TEXT_PLAIN[] = u"text/plain", OCTET[] = u"application/octet-stream";

WCHAR fold(WCHAR c) { return c >= 'A' && c <= 'Z' ? (WCHAR)(c + 32) : c; }
bool weq(const WCHAR *a, const char16_t *b) { for (; *a && fold(*a) == fold((WCHAR)*b); a++, b++) {} return fold(*a) == fold((WCHAR)*b); }

bool text_char(BYTE c) { return c >= 0x20 || c == '\t' || c == '\n' || c == '\r'; }
/* the last byte is not looked at (a final NUL or control byte keeps text text) */
bool is_text(const BYTE *b, DWORD n)
{
    for (DWORD i = 0; i + 1 < n; i++) if (!text_char(b[i])) return false;
    return true;
}
bool sniffable(const WCHAR *mime);

HRESULT dup_co_wstr(const WCHAR *s, WCHAR **out)
{
    WCHAR *p = tt_co_wcsdup_alloc(s);
    if (!p) return E_OUTOFMEMORY_;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), p)) {
        tt_CoTaskMemFree(p);
        return E_POINTER;
    }
    return S_OK;
}

bool type_of_extension(const WCHAR *url, std::u16string &out)
{
    out.clear();
    if (!url) return false;
    size_t end = 0;
    while (url[end] && url[end] != '?' && url[end] != '#') end++;
    size_t dot = end;
    while (dot > 0 && url[dot - 1] != '.' && url[dot - 1] != '/' && url[dot - 1] != '\\' && url[dot - 1] != ':') dot--;
    if (!dot || url[dot - 1] != '.' || dot == end) return false;
    size_t ext_len = end - dot + 1;
    std::u16string ext;
    if (!tt::try_str_reset_resize(ext, ext_len)) return false;
    memcpy(&ext[0], url + dot - 1, ext_len * sizeof(WCHAR));
    auto get = (LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *))UM_API("advapi32", "RegGetValueW");
    if (!get) return false;
    DWORD cap_chars = 128;
    for (;;) {
        if (!tt::try_str_reset_resize(out, cap_chars)) return false;
        DWORD bytes = cap_chars * (DWORD)sizeof(WCHAR);
        LONG rc = get((HANDLE)(ULONG_PTR)0x80000000 /* HKEY_CLASSES_ROOT */, (const WCHAR *)ext.c_str(), (const WCHAR *)u"Content Type",
                      2 /* RRF_RT_REG_SZ */, nullptr, &out[0], &bytes);
        if (rc == 0) {
            size_t len = 0;
            while (len < out.size() && out[len] != 0) len++;
            out.resize(len);
            return !out.empty();
        }
        if (rc != 234 /* ERROR_MORE_DATA */) {
            out.clear();
            return false;
        }
        DWORD max_chars = UINT32_MAX / (DWORD)sizeof(WCHAR);
        DWORD need_chars = bytes / (DWORD)sizeof(WCHAR) + 2u;
        if (need_chars <= cap_chars) {
            if (cap_chars > max_chars / 2u) { out.clear(); return false; }
            need_chars = cap_chars * 2u;
        }
        if (need_chars > max_chars) { out.clear(); return false; }
        cap_chars = need_chars;
    }
}

const char16_t *sniff(const BYTE *b, DWORD n, const WCHAR *proposed, DWORD flags)
{
    const char16_t *ret = nullptr;
    int any_idx = -1;
    bool known = false;
    if (proposed) {
        for (int i = 0; i < (int)(sizeof any_pos / sizeof *any_pos) && !known; i++)
            if (weq(proposed, any_pos[i].mime)) {
                known = true; any_idx = i;
                for (DWORD off = 0; off < n && !ret; off++) if (any_pos[i].match(b + off, n - off)) ret = any_pos[i].mime;
            }
        for (const mime_filter &f : filters)
            if (!known && weq(proposed, f.mime)) { known = true; if (f.match(b, n)) ret = f.mime; }
        if (!known) return nullptr;
    }
    if (!ret && (!proposed || any_idx >= 0))
        for (DWORD off = 0; off < n && !ret; off++)
            for (const mime_filter &f : any_pos) if (f.match(b + off, n - off)) { ret = f.mime; break; }
    for (const mime_filter &f : filters) if (!ret && f.match(b, n)) ret = f.mime;
    if (!ret) ret = is_text(b, n) ? TEXT_PLAIN : OCTET;
    if (any_idx >= 0 && ret == TEXT_PLAIN) ret = any_pos[any_idx].mime;   /* HTML/XML proposed, text: take it */
    else if (proposed && ret == OCTET) {
        /* binary with a proposal: text up to an HTML/XML tag makes it text/plain, else the proposal stands */
        for (DWORD off = 0; off < n && ret == OCTET && text_char(b[off]); off++)
            for (const mime_filter &f : any_pos) if (f.match(b + off, n - off)) { ret = TEXT_PLAIN; break; }
        if (ret == OCTET) return (const char16_t *)proposed;
    }
    if (flags & FMFD_RETURNUPDATEDIMGMIMES) {
        if (ret == filters[1].mime) ret = u"image/jpeg";
        else if (ret == filters[3].mime) ret = u"image/png";
    }
    return ret;
}

/* a type the sniffer itself detects: an extension saying so is not trusted over the data */
bool sniffable(const WCHAR *mime)
{
    for (const mime_filter &f : any_pos) if (weq(mime, f.mime)) return true;
    for (const mime_filter &f : filters) if (weq(mime, f.mime)) return true;
    return false;
}

/* ================================================================== URL/URI helpers & RFC 3986 parser */

bool is_ascii_alpha(char16_t c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }
bool is_ascii_digit(char16_t c) { return c >= '0' && c <= '9'; }
bool is_ascii_hex(char16_t c) { return tt_hex_val(c) >= 0; }

std::string ascii_lower(const WCHAR *s, size_t n)
{
    std::string out(n, '?');
    for (size_t i = 0; i < n; i++) {
        uint32_t c = tt_ascii_tolower((uint16_t)s[i]);
        if (c < 128u) out[i] = (char)c;
    }
    return out;
}

std::u16string percent_encode_str(const std::u16string &in, bool spaces_only, bool encode_extra)
{
    return tt_pct_encode_pred(in, [spaces_only](char16_t c) {
        if (spaces_only) return c == ' ';
        return c <= 0x20 || c == 0x7F || c == '<' || c == '>' || c == '"' ||
               c == '{' || c == '}' || c == '|' || c == '^' || c == '`';
    }, !encode_extra);
}

std::u16string percent_encode_dos_path(const std::u16string &in)
{
    return tt_pct_encode_pred(in, [](char16_t c) {
        return c == '%' || c <= 0x20 || c == 0x7F || c == '<' || c == '>' || c == '"' ||
               c == '{' || c == '}' || c == '|' || c == '^' || c == '`';
    });
}

std::u16string decode_unreserved_str(const std::u16string &in)
{
    return tt_pct_decode_unreserved(in);
}

std::u16string percent_decode_str(const std::u16string &in, bool decode_extra)
{
    return tt_pct_decode_units(in, !decode_extra);
}

DWORD scheme_id_from_name(const std::u16string &low)
{
    if (low == u"ftp") return URL_SCHEME_FTP_;
    if (low == u"http") return URL_SCHEME_HTTP_;
    if (low == u"gopher") return URL_SCHEME_GOPHER_;
    if (low == u"mailto") return URL_SCHEME_MAILTO_;
    if (low == u"news") return URL_SCHEME_NEWS_;
    if (low == u"nntp") return URL_SCHEME_NNTP_;
    if (low == u"telnet") return URL_SCHEME_TELNET_;
    if (low == u"wais") return URL_SCHEME_WAIS_;
    if (low == u"file") return URL_SCHEME_FILE_;
    if (low == u"mk") return URL_SCHEME_MK_;
    if (low == u"https") return URL_SCHEME_HTTPS_;
    if (low == u"shell") return URL_SCHEME_SHELL_;
    if (low == u"snews") return URL_SCHEME_SNEWS_;
    if (low == u"local") return URL_SCHEME_LOCAL_;
    if (low == u"javascript") return URL_SCHEME_JAVASCRIPT_;
    if (low == u"vbscript") return URL_SCHEME_VBSCRIPT_;
    if (low == u"about") return URL_SCHEME_ABOUT_;
    if (low == u"res") return URL_SCHEME_RES_;
    if (low == u"ms-help") return URL_SCHEME_MSHELP_;
    if (low == u"*") return URL_SCHEME_WILDCARD_;
    if (low == u"search-ms") return URL_SCHEME_SEARCH_MS_;
    if (low == u"search") return URL_SCHEME_SEARCH_;
    return URL_SCHEME_UNKNOWN_;
}

bool default_port_for_scheme(DWORD scheme, DWORD *port)
{
    switch (scheme) {
    case URL_SCHEME_FTP_:    *port = 21;  return true;
    case URL_SCHEME_HTTP_:   *port = 80;  return true;
    case URL_SCHEME_GOPHER_: *port = 70;  return true;
    case URL_SCHEME_NNTP_:   *port = 119; return true;
    case URL_SCHEME_TELNET_: *port = 23;  return true;
    case URL_SCHEME_WAIS_:   *port = 210; return true;
    case URL_SCHEME_HTTPS_:  *port = 443; return true;
    case URL_SCHEME_SNEWS_:  *port = 563; return true;
    default: return false;
    }
}

bool is_hierarchical_known_scheme(DWORD scheme)
{
    switch (scheme) {
    case URL_SCHEME_FTP_:
    case URL_SCHEME_HTTP_:
    case URL_SCHEME_GOPHER_:
    case URL_SCHEME_NNTP_:
    case URL_SCHEME_TELNET_:
    case URL_SCHEME_WAIS_:
    case URL_SCHEME_FILE_:
    case URL_SCHEME_HTTPS_:
    case URL_SCHEME_SNEWS_:
    case URL_SCHEME_RES_:
        return true;
    default:
        return false;
    }
}

bool is_ipv4_host(const std::u16string &h)
{
    if (h.empty()) return false;
    int parts = 0;
    size_t i = 0;
    while (i < h.size()) {
        if (parts >= 4) return false;
        size_t start = i;
        uint32_t val = 0;
        while (i < h.size() && is_ascii_digit(h[i])) {
            val = val * 10 + (uint32_t)(h[i] - '0');
            if (val > 255) return false;
            i++;
        }
        if (i == start) return false;
        parts++;
        if (i < h.size()) {
            if (h[i] != '.') return false;
            i++;
            if (i == h.size()) return false;
        }
    }
    return parts == 4;
}

bool is_ipv6_inner(const std::u16string &h)
{
    if (h.size() < 2) return false;
    std::u16string addr = h;
    size_t pct = addr.find('%');
    if (pct != std::u16string::npos) {
        if (pct + 1 >= addr.size()) return false;
        for (size_t i = pct + 1; i < addr.size(); i++) {
            char16_t c = addr[i];
            if (!is_ascii_alpha(c) && !is_ascii_digit(c) && c != '-' && c != '_' && c != '.') return false;
        }
        addr.resize(pct);
    }
    size_t dc = addr.find(u"::");
    if (dc != std::u16string::npos && addr.find(u"::", dc + 2) != std::u16string::npos) return false;
    auto count_groups = [](const std::u16string &s, bool allow_ipv4, int &cnt) -> bool {
        if (s.empty()) return true;
        size_t i = 0;
        while (i <= s.size()) {
            size_t col = s.find(':', i);
            size_t end = (col == std::u16string::npos) ? s.size() : col;
            if (end == i) return false;
            std::u16string seg = s.substr(i, end - i);
            if (seg.find('.') != std::u16string::npos) {
                if (!allow_ipv4 || col != std::u16string::npos || !is_ipv4_host(seg)) return false;
                cnt += 2;
                return true;
            }
            if (seg.size() > 4) return false;
            for (char16_t c : seg) if (!is_ascii_hex(c)) return false;
            cnt++;
            if (col == std::u16string::npos) break;
            i = col + 1;
            if (i == s.size()) return false;
        }
        return true;
    };
    int groups = 0;
    if (dc == std::u16string::npos) {
        if (!count_groups(addr, true, groups)) return false;
        return groups == 8;
    }
    if (!count_groups(addr.substr(0, dc), false, groups)) return false;
    if (!count_groups(addr.substr(dc + 2), true, groups)) return false;
    return groups <= 7;
}

bool is_ipv6_host(const std::u16string &h)
{
    if (h.size() >= 4 && h.front() == '[' && h.back() == ']')
        return is_ipv6_inner(h.substr(1, h.size() - 2));
    return false;
}

std::u16string canonicalize_ipv6_inner(const std::u16string &raw)
{
    std::u16string low = tt_u16_ascii_lower(raw);
    std::u16string zone;
    size_t pct = low.find('%');
    if (pct != std::u16string::npos) {
        zone = low.substr(pct);
        low.resize(pct);
    }

    bool has_v4 = false;
    uint16_t v4_hi = 0, v4_lo = 0;
    std::u16string hex_part = low;
    if (low.find('.') != std::u16string::npos) {
        size_t last_col = low.rfind(':');
        if (last_col == std::u16string::npos) return low + zone;
        std::u16string v4 = low.substr(last_col + 1);
        uint32_t oct[4] = {};
        int no = 0;
        size_t p = 0;
        while (p < v4.size() && no < 4) {
            size_t dot = v4.find('.', p);
            size_t end = (dot == std::u16string::npos) ? v4.size() : dot;
            if (end == p) return low + zone;
            uint32_t val = 0;
            for (size_t k = p; k < end; k++) {
                if (!is_ascii_digit(v4[k])) return low + zone;
                val = val * 10 + (uint32_t)(v4[k] - '0');
                if (val > 255) return low + zone;
            }
            oct[no++] = val;
            if (dot == std::u16string::npos) break;
            p = dot + 1;
        }
        if (no != 4) return low + zone;
        v4_hi = (uint16_t)((oct[0] << 8) | oct[1]);
        v4_lo = (uint16_t)((oct[2] << 8) | oct[3]);
        has_v4 = true;
        if (last_col > 0 && low[last_col - 1] == ':')
            hex_part = low.substr(0, last_col + 1);
        else
            hex_part = low.substr(0, last_col);
    }

    uint16_t words[8] = {};
    int max_words = has_v4 ? 6 : 8;
    int left_cnt = 0, right_cnt = 0;
    uint16_t right_words[8] = {};
    size_t dc = hex_part.find(u"::");
    auto parse_part = [](const std::u16string &s, uint16_t *arr, int &cnt, int lim) -> bool {
        if (s.empty()) return true;
        size_t i = 0;
        while (i <= s.size()) {
            size_t col = s.find(':', i);
            size_t end = (col == std::u16string::npos) ? s.size() : col;
            if (end == i || end - i > 4 || cnt >= lim) return false;
            uint32_t v = 0;
            for (size_t k = i; k < end; k++) {
                int hv = tt_hex_val(s[k]);
                if (hv < 0) return false;
                v = (v << 4) | (uint32_t)hv;
            }
            arr[cnt++] = (uint16_t)v;
            if (col == std::u16string::npos) break;
            i = col + 1;
        }
        return true;
    };
    if (dc != std::u16string::npos) {
        if (hex_part.find(u"::", dc + 2) != std::u16string::npos) return low + zone;
        if (!parse_part(hex_part.substr(0, dc), words, left_cnt, max_words)) return low + zone;
        if (!parse_part(hex_part.substr(dc + 2), right_words, right_cnt, max_words)) return low + zone;
        if (left_cnt + right_cnt >= max_words) return low + zone;
        for (int i = 0; i < right_cnt; i++) words[max_words - right_cnt + i] = right_words[i];
    } else {
        if (!parse_part(hex_part, words, left_cnt, max_words) || left_cnt != max_words) return low + zone;
    }
    if (has_v4) {
        words[6] = v4_hi;
        words[7] = v4_lo;
    }

    bool keep_v4 = has_v4 && (
        (words[0] == 0 && words[1] == 0 && words[2] == 0 && words[3] == 0 && words[4] == 0 && words[5] == 0 &&
         (words[6] != 0 || words[7] > 1)) ||
        (words[0] == 0 && words[1] == 0 && words[2] == 0 && words[3] == 0 && words[4] == 0 && words[5] == 0xffff) ||
        (words[0] == 0 && words[1] == 0 && words[2] == 0 && words[3] == 0 && (words[4] == 0 || words[4] == 0x0200) && words[5] == 0x5efe));
    int fmt_words = keep_v4 ? 6 : 8;

    int best_s = -1, best_len = 0;
    for (int i = 0; i < fmt_words; ) {
        if (words[i] != 0) { i++; continue; }
        int j = i;
        while (j < fmt_words && words[j] == 0) j++;
        if (j - i > best_len) { best_s = i; best_len = j - i; }
        i = j;
    }
    if (best_len < 2) { best_s = -1; best_len = 0; }

    static const char16_t hx[] = u"0123456789abcdef";
    std::u16string out;
    for (int i = 0; i < fmt_words; ) {
        if (i == best_s) {
            out += u"::";
            i += best_len;
            continue;
        }
        if (i > 0 && !(best_s >= 0 && i == best_s + best_len)) out.push_back(':');
        uint16_t v = words[i];
        char16_t buf[4];
        int n = 0;
        do { buf[n++] = hx[v & 0xF]; v >>= 4; } while (v);
        while (n > 0) out.push_back(buf[--n]);
        i++;
    }
    if (keep_v4) {
        if (out.empty() || out.back() != ':') out.push_back(':');
        char v4buf[32];
        snprintf(v4buf, sizeof v4buf, "%u.%u.%u.%u",
                 (words[6] >> 8) & 0xFFu, words[6] & 0xFFu, (words[7] >> 8) & 0xFFu, words[7] & 0xFFu);
        out += tt_ascii_to_u16(v4buf);
    }
    return out + zone;
}

bool is_ipvfuture_host(const std::u16string &h)
{
    if (h.size() < 6 || h.front() != '[' || h.back() != ']') return false;
    if (h[1] != 'v' && h[1] != 'V') return false;
    size_t dot = h.find('.', 2);
    if (dot == std::u16string::npos || dot == 2 || dot + 2 >= h.size()) return false;
    for (size_t i = 2; i < dot; i++) if (!is_ascii_hex(h[i])) return false;
    for (size_t i = dot + 1; i + 1 < h.size(); i++) {
        char16_t c = h[i];
        if (!is_ascii_alpha(c) && !is_ascii_digit(c) && c != '-' && c != '.' && c != '_' && c != '~' &&
            c != '!' && c != '$' && c != '&' && c != '\'' && c != '(' && c != ')' &&
            c != '*' && c != '+' && c != ',' && c != ';' && c != '=' && c != ':')
            return false;
    }
    return true;
}

bool canonicalize_ipv4_host(const std::u16string &h, std::u16string &out)
{
    if (h.empty() || h.front() == '.' || h.back() == '.') return false;
    uint32_t parts[4] = {};
    int np = 0;
    size_t i = 0;
    while (i < h.size()) {
        if (np >= 4) return false;
        size_t dot = h.find('.', i);
        size_t end = (dot == std::u16string::npos) ? h.size() : dot;
        if (end == i) return false;
        uint64_t val = 0;
        if (end - i >= 2 && h[i] == '0' && (h[i + 1] == 'x' || h[i + 1] == 'X')) {
            if (end - i == 2) return false;
            for (size_t k = i + 2; k < end; k++) {
                int hv = tt_hex_val(h[k]);
                if (hv < 0) return false;
                val = (val << 4) | (uint64_t)hv;
                if (val > 0xFFFFFFFFull) return false;
            }
        } else if (end - i >= 2 && h[i] == '0') {
            for (size_t k = i + 1; k < end; k++) {
                if (h[k] < '0' || h[k] > '7') return false;
                val = (val << 3) | (uint64_t)(h[k] - '0');
                if (val > 0xFFFFFFFFull) return false;
            }
        } else {
            for (size_t k = i; k < end; k++) {
                if (!is_ascii_digit(h[k])) return false;
                val = val * 10 + (uint64_t)(h[k] - '0');
                if (val > 0xFFFFFFFFull) return false;
            }
        }
        parts[np++] = (uint32_t)val;
        if (dot == std::u16string::npos) break;
        i = dot + 1;
    }
    uint32_t ip = 0;
    if (np == 1) {
        ip = parts[0];
    } else if (np == 2) {
        if (parts[0] > 255u || parts[1] > 0xFFFFFFu) return false;
        ip = (parts[0] << 24) | parts[1];
    } else if (np == 3) {
        if (parts[0] > 255u || parts[1] > 255u || parts[2] > 0xFFFFu) return false;
        ip = (parts[0] << 24) | (parts[1] << 16) | parts[2];
    } else {
        if (parts[0] > 255u || parts[1] > 255u || parts[2] > 255u || parts[3] > 255u) return false;
        ip = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
    }
    char buf[32];
    snprintf(buf, sizeof buf, "%u.%u.%u.%u", (ip >> 24) & 255u, (ip >> 16) & 255u, (ip >> 8) & 255u, ip & 255u);
    out = tt_ascii_to_u16(buf);
    return true;
}

/* Windows shows a host's punycode labels in Unicode (Win11 26100: http://xn--bcher-kva.example/ has the host
 * bücher.example, type Uri_HOST_IDN); a label that does not decode leaves the host as it is */
std::u16string idn_display_host(const std::u16string &h)
{
    if (h.find(u"xn--") == std::u16string::npos) return h;
    auto to_unicode = reinterpret_cast<int (WINAPI *)(DWORD, const WCHAR *, int, WCHAR *, int)>(UM_API("kernel32", "IdnToUnicode"));
    WCHAR buf[256];
    int n = to_unicode ? to_unicode(0, (const WCHAR *)h.data(), (int)h.size(), buf, 256) : 0;
    return n > 0 ? std::u16string((const char16_t *)buf, (size_t)n) : h;
}

DWORD classify_host(const std::u16string &h)
{
    if (h.empty()) return Uri_HOST_UNKNOWN_;
    if (is_ipvfuture_host(h)) return Uri_HOST_UNKNOWN_;
    if (is_ipv6_host(h) || is_ipv6_inner(h)) return Uri_HOST_IPV6_;
    std::u16string ipv4_tmp;
    if (is_ipv4_host(h) || canonicalize_ipv4_host(h, ipv4_tmp)) return Uri_HOST_IPV4_;
    for (char16_t c : h) if (c >= 0x80) return Uri_HOST_IDN_;
    std::u16string low = tt_u16_ascii_lower(h);
    if (low.find(u"xn--") != std::u16string::npos && idn_display_host(low) != low)
        return Uri_HOST_IDN_;
    return Uri_HOST_DNS_;
}

bool has_invalid_pct(const std::u16string &s)
{
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '%') {
            if (i + 2 >= s.size() || tt_hex_val(s[i + 1]) < 0 || tt_hex_val(s[i + 2]) < 0)
                return true;
            i += 2;
        }
    }
    return false;
}

/* RFC 3986 Section 5.2.4 remove_dot_segments (preserves empty segments like "//") */
std::u16string remove_dot_segments(const std::u16string &path)
{
    if (path.empty()) return path;
    bool leading_slash = (path[0] == '/');
    bool trailing_slash = false;
    std::vector<std::u16string> segs;
    size_t i = leading_slash ? 1 : 0;
    while (i <= path.size()) {
        size_t slash = path.find('/', i);
        bool at_end = (slash == std::u16string::npos);
        size_t end = at_end ? path.size() : slash;
        std::u16string seg = path.substr(i, end - i);
        if (seg == u".") {
            if (at_end) trailing_slash = true;
        } else if (seg == u"..") {
            if (!segs.empty() && segs.back() != u"..") {
                segs.pop_back();
            } else if (!leading_slash) {
                segs.push_back(seg);
            }
            if (at_end) trailing_slash = true;
        } else if (at_end && seg.empty()) {
            trailing_slash = true;
        } else {
            segs.push_back(std::move(seg));
        }
        if (at_end) break;
        i = slash + 1;
    }
    std::u16string out;
    if (leading_slash) out.push_back('/');
    for (size_t k = 0; k < segs.size(); k++) {
        if (k > 0) out.push_back('/');
        out += segs[k];
    }
    if (trailing_slash && !segs.empty()) out.push_back('/');
    if (out.empty() && leading_slash) out = u"/";
    return out;
}

bool compute_domain(const std::u16string &host, DWORD host_type, std::u16string &domain)
{
    if (host_type != Uri_HOST_DNS_ && host_type != Uri_HOST_IDN_) return false;
    size_t end = host.size();
    while (end > 0 && host[end - 1] == '.') end--;
    if (end == 0) return false;
    size_t last_dot = host.rfind('.', end - 1);
    if (last_dot == std::u16string::npos) return false;
    size_t tld_len = end - last_dot - 1;
    if (last_dot == 0) {
        if (end <= 1) return false;
        if (tld_len == 2) return false;
        domain = host.substr(0, end);
        return true;
    }
    size_t prev_dot = host.rfind('.', last_dot - 1);
    size_t sld_start = (prev_dot == std::u16string::npos) ? 0 : prev_dot + 1;
    std::u16string sld = tt_u16_ascii_lower(host.substr(sld_start, last_dot - sld_start));
    bool two_level_cctld = (tld_len <= 2) &&
        (sld == u"co" || sld == u"com" || sld == u"edu" || sld == u"gov" ||
         sld == u"mil" || sld == u"net" || sld == u"org");
    if (two_level_cctld) {
        if (prev_dot == std::u16string::npos || prev_dot == 0) return false;
        size_t third_dot = host.rfind('.', prev_dot - 1);
        domain = (third_dot == std::u16string::npos) ? host.substr(0, end)
                                                     : host.substr(third_dot + 1, end - third_dot - 1);
        return !domain.empty();
    }
    if (prev_dot == std::u16string::npos) {
        domain = host.substr(0, end);
    } else {
        domain = host.substr(prev_dot + 1, end - prev_dot - 1);
    }
    return !domain.empty();
}

bool compute_extension(const std::u16string &path, std::u16string &ext)
{
    if (path.empty()) return false;
    size_t slash = path.find_last_of(u"/\\");
    size_t seg_start = (slash == std::u16string::npos) ? 0 : slash + 1;
    if (seg_start >= path.size()) return false;
    size_t dot = path.rfind('.');
    if (dot == std::u16string::npos || dot < seg_start) return false;
    if (dot + 1 >= path.size()) {
        if (dot == seg_start) { ext = u"."; return true; }
        return false;
    }
    if (dot == seg_start && path.size() - seg_start == 2 && path[dot + 1] == '.') return false;
    ext = path.substr(dot);
    return true;
}

static std::u16string remove_mk_dot_segments(const std::u16string &path)
{
    struct Seg { std::u16string text; char16_t sep; };
    std::vector<Seg> segs;
    size_t i = 0;
    while (i < path.size()) {
        size_t sep_pos = path.find_first_of(u"/\\", i);
        bool at_end = (sep_pos == std::u16string::npos);
        size_t end = at_end ? path.size() : sep_pos;
        std::u16string seg = path.substr(i, end - i);
        char16_t sep = at_end ? 0 : path[sep_pos];
        if (seg == u".") {
            /* drop */
        } else if (seg == u"..") {
            if (!segs.empty()) segs.pop_back();
        } else {
            segs.push_back({ std::move(seg), sep });
        }
        if (at_end) break;
        i = sep_pos + 1;
    }
    std::u16string out;
    for (size_t k = 0; k < segs.size(); k++) {
        out += segs[k].text;
        if (k + 1 < segs.size() || segs[k].sep) {
            if (segs[k].sep) out.push_back(segs[k].sep);
        }
    }
    return out;
}

/* Normalize file:// (host, path) into a Windows DOS/UNC path */
std::u16string file_uri_to_dos_path(const std::u16string &host, const std::u16string &path)
{
    std::u16string dos;
    if (path.size() >= 2 && path[0] == '\\' && path[1] == '\\') {
        /* Already a UNC DOS path (e.g. produced with Uri_CREATE_FILE_USE_DOS_PATH) */
        dos = path;
    } else if (!host.empty()) {
        std::u16string hlow = tt_u16_ascii_lower(host);
        bool drive_path = (path.size() >= 3 && path[0] == '/' && is_ascii_alpha(path[1]) && (path[2] == ':' || path[2] == '|')) ||
                          (path.size() >= 2 && is_ascii_alpha(path[0]) && (path[1] == ':' || path[1] == '|'));
        if (hlow == u"localhost" && drive_path) {
            dos = (path[0] == '/') ? path.substr(1) : path;
        } else {
            dos = u"\\\\" + host;
            if (!path.empty() && path[0] != '/' && path[0] != '\\') dos.push_back('\\');
            dos += path;
        }
    } else if (path.size() >= 3 && path[0] == '/' && is_ascii_alpha(path[1]) && (path[2] == ':' || path[2] == '|')) {
        dos = path.substr(1);
    } else {
        dos = path;
    }
    if (dos.size() >= 2 && is_ascii_alpha(dos[0]) && dos[1] == '|') dos[1] = ':';
    for (char16_t &c : dos) if (c == '/') c = '\\';
    return percent_decode_str(dos, true);
}

/* Normalize a file:// URI path (which may be a DOS/UNC path from Uri_CREATE_FILE_USE_DOS_PATH)
 * back to a slash-prefixed URI path without duplicating //host */
std::u16string normalize_file_uri_path(const std::u16string &host, const std::u16string &path)
{
    std::u16string p = path;
    for (char16_t &c : p) if (c == '\\') c = '/';
    if (!host.empty() && p.size() >= 2 + host.size() && p[0] == '/' && p[1] == '/') {
        std::u16string pfx = tt_u16_ascii_lower(p.substr(2, host.size()));
        if (pfx == tt_u16_ascii_lower(host) &&
            (p.size() == 2 + host.size() || p[2 + host.size()] == '/')) {
            p = p.substr(2 + host.size());
        }
    }
    if (!p.empty() && p[0] != '/') p.insert(p.begin(), '/');
    return p;
}

bool parse_url_parts(const WCHAR *url, std::string *scheme, std::string *host, DWORD *zone)
{
    while (*url == ' ' || *url == '\t') url++;
    if (!*url) return false;
    if (((url[0] >= 'A' && url[0] <= 'Z') || (url[0] >= 'a' && url[0] <= 'z')) && url[1] == ':' &&
        (url[2] == '\\' || url[2] == '/')) {
        *scheme = "file"; *host = ""; *zone = URLZONE_LOCAL_MACHINE_;
        return true;
    }
    if (url[0] == '\\' && url[1] == '\\') {
        const WCHAR *p = url + 2, *e = p;
        while (*e && *e != '\\' && *e != '/') e++;
        if (e == p) return false;
        *scheme = "file";
        *host = ascii_lower(p, (size_t)(e - p));
        if (*host == "localhost" || *host == "127.0.0.1" || *host == "[::1]") *zone = URLZONE_LOCAL_MACHINE_;
        else *zone = host->find('.') == std::string::npos ? URLZONE_INTRANET_ : URLZONE_INTERNET_;
        return true;
    }
    const WCHAR *colon = nullptr;
    for (const WCHAR *p = url; *p; p++) {
        if (*p == ':') { colon = p; break; }
        if (*p == '/' || *p == '\\' || *p == '?' || *p == '#') break;
    }
    if (!colon || colon == url) return false;
    *scheme = ascii_lower(url, (size_t)(colon - url));
    const WCHAR *rest = colon + 1;
    if (*scheme == "file") {
        if ((rest[0] == '/' || rest[0] == '\\') && (rest[1] == '/' || rest[1] == '\\')) {
            rest += 2;
            if ((rest[0] == '/' || rest[0] == '\\') && (rest[1] == '/' || rest[1] == '\\')) {
                while (*rest == '/' || *rest == '\\') rest++;
            } else if (rest[0] == '/' || rest[0] == '\\') {
                *host = ""; *zone = URLZONE_LOCAL_MACHINE_; return true;
            }
            if (((rest[0] >= 'A' && rest[0] <= 'Z') || (rest[0] >= 'a' && rest[0] <= 'z')) &&
                (rest[1] == ':' || rest[1] == '|') && (rest[2] == 0 || rest[2] == '/' || rest[2] == '\\')) {
                *host = ""; *zone = URLZONE_LOCAL_MACHINE_; return true;
            }
            const WCHAR *e = rest;
            while (*e && *e != '/' && *e != '\\') e++;
            *host = ascii_lower(rest, (size_t)(e - rest));
            if (host->empty() || *host == "localhost" || *host == "127.0.0.1" || *host == "[::1]") {
                *host = ""; *zone = URLZONE_LOCAL_MACHINE_;
            } else {
                *zone = host->find('.') == std::string::npos ? URLZONE_INTRANET_ : URLZONE_INTERNET_;
            }
            return true;
        }
        *host = ""; *zone = URLZONE_LOCAL_MACHINE_;
        return true;
    }
    if (*scheme == "res") {
        *host = ""; *zone = URLZONE_LOCAL_MACHINE_;
        return true;
    }
    if (rest[0] == '/' && rest[1] == '/') {
        rest += 2;
        const WCHAR *auth_end = rest;
        while (*auth_end && *auth_end != '/' && *auth_end != '\\' && *auth_end != '?' && *auth_end != '#') auth_end++;
        const WCHAR *h = rest;
        for (const WCHAR *p = rest; p < auth_end; p++) if (*p == '@') h = p + 1;
        const WCHAR *he = auth_end;
        if (h < auth_end && *h == '[') {
            const WCHAR *rb = h;
            while (rb < auth_end && *rb != ']') rb++;
            he = rb < auth_end ? rb + 1 : auth_end;
        } else {
            for (const WCHAR *p = h; p < auth_end; p++) if (*p == ':') { he = p; break; }
        }
        if (he == h) return false;
        *host = ascii_lower(h, (size_t)(he - h));
        if (host->find('.') == std::string::npos && (*host)[0] != '[')
            *zone = URLZONE_INTRANET_;
        else
            *zone = URLZONE_INTERNET_;
        return true;
    }
    *host = "";
    *zone = (*scheme == "res" || *scheme == "mk") ? URLZONE_LOCAL_MACHINE_ : URLZONE_INTERNET_;
    return true;
}

struct ParsedUri {
    DWORD flags = 0;
    DWORD prop_mask = 0;
    std::u16string str[15];   /* indexed by Uri_PROPERTY 0..14 */
    DWORD dw[4] = {};         /* indexed by Uri_PROPERTY - 15 (host_type, port, scheme, zone) */
    bool is_relative = false;
    bool has_slashes = false;
    bool has_explicit_port = false;

    void set_str(DWORD prop, const std::u16string &val)
    {
        str[prop] = val;
        prop_mask |= (1u << prop);
    }
    void set_dw(DWORD prop, DWORD val)
    {
        dw[prop - 15] = val;
        prop_mask |= (1u << prop);
    }
    bool has(DWORD prop) const { return prop < Uri_PROPERTY_COUNT_ && (prop_mask & (1u << prop)) != 0; }
};

bool is_dos_drive_path(const std::u16string &s)
{
    return s.size() >= 2 && is_ascii_alpha(s[0]) && s[1] == ':' &&
           (s.size() == 2 || s[2] == '\\' || s[2] == '/');
}

bool is_unc_path(const std::u16string &s)
{
    return s.size() >= 3 && s[0] == '\\' && s[1] == '\\' && s[2] != '\\' && s[2] != '/';
}

enum : unsigned {
    PARSE_URI_FROM_BUILDER_   = 1u << 0,
    PARSE_URI_NO_SCHEME_      = 1u << 1,
    PARSE_URI_REL_USERINFO_   = 1u << 2,
    PARSE_URI_BUILDER_FRAG_   = 1u << 3,
    PARSE_URI_HAS_HOST_       = 1u << 4,
    PARSE_URI_FROM_COMBINE_   = 1u << 5,
    PARSE_URI_HIDE_DEF_PORT_  = 1u << 6,
    PARSE_URI_ALLOW_BS_AUTH_  = 1u << 7,
};

static DWORD normalize_uri_create_flags(DWORD dwFlags)
{
    if (!(dwFlags & (Uri_CREATE_CANONICALIZE_ | Uri_CREATE_NO_CANONICALIZE_)))
        dwFlags |= Uri_CREATE_CANONICALIZE_;
    if (!(dwFlags & (Uri_CREATE_DECODE_EXTRA_INFO_ | Uri_CREATE_NO_DECODE_EXTRA_INFO_)))
        dwFlags |= Uri_CREATE_DECODE_EXTRA_INFO_;
    if (!(dwFlags & (Uri_CREATE_CRACK_UNKNOWN_SCHEMES_ | Uri_CREATE_NO_CRACK_UNKNOWN_SCHEMES_)))
        dwFlags |= Uri_CREATE_CRACK_UNKNOWN_SCHEMES_;
    if (!(dwFlags & (Uri_CREATE_PRE_PROCESS_HTML_URI_ | Uri_CREATE_NO_PRE_PROCESS_HTML_URI_)))
        dwFlags |= Uri_CREATE_PRE_PROCESS_HTML_URI_;
    if (!(dwFlags & (Uri_CREATE_IE_SETTINGS_ | Uri_CREATE_NO_IE_SETTINGS_)))
        dwFlags |= Uri_CREATE_NO_IE_SETTINGS_;
    return dwFlags;
}

HRESULT parse_uri(const std::u16string &input, DWORD dwFlags, ParsedUri &u, unsigned builder_hints = 0)
{
    const bool from_builder = (builder_hints & PARSE_URI_FROM_BUILDER_) != 0;
    if (dwFlags & 0x80000000u) return E_OUTOFMEMORY_;
    if ((dwFlags & Uri_CREATE_CANONICALIZE_) && (dwFlags & Uri_CREATE_NO_CANONICALIZE_)) return E_INVALIDARG_;
    if ((dwFlags & Uri_CREATE_DECODE_EXTRA_INFO_) && (dwFlags & Uri_CREATE_NO_DECODE_EXTRA_INFO_)) return E_INVALIDARG_;
    if ((dwFlags & Uri_CREATE_CRACK_UNKNOWN_SCHEMES_) && (dwFlags & Uri_CREATE_NO_CRACK_UNKNOWN_SCHEMES_)) return E_INVALIDARG_;
    if ((dwFlags & Uri_CREATE_PRE_PROCESS_HTML_URI_) && (dwFlags & Uri_CREATE_NO_PRE_PROCESS_HTML_URI_)) return E_INVALIDARG_;
    if ((dwFlags & Uri_CREATE_IE_SETTINGS_) && (dwFlags & Uri_CREATE_NO_IE_SETTINGS_)) return E_INVALIDARG_;

    u = ParsedUri{};
    u.flags = normalize_uri_create_flags(dwFlags);
    bool canon = (dwFlags & Uri_CREATE_NO_CANONICALIZE_) == 0;
    bool decode_extra = (dwFlags & Uri_CREATE_NO_DECODE_EXTRA_INFO_) == 0;
    bool encode_forbidden = canon && (dwFlags & Uri_CREATE_NO_ENCODE_FORBIDDEN_CHARACTERS_) == 0;

    /* Trim leading/trailing ASCII whitespace and strip embedded HT/CR/LF unless disabled */
    size_t b = 0, e = input.size();
    std::u16string s;
    if ((dwFlags & Uri_CREATE_NO_PRE_PROCESS_HTML_URI_) == 0) {
        while (b < e && (input[b] == ' ' || input[b] == '\t' || input[b] == '\r' || input[b] == '\n')) b++;
        while (e > b && (input[e - 1] == ' ' || input[e - 1] == '\t' || input[e - 1] == '\r' || input[e - 1] == '\n')) e--;
        s.reserve(e - b);
        for (size_t i = b; i < e; i++) {
            char16_t ch = input[i];
            if (ch != '\t' && ch != '\r' && ch != '\n') s.push_back(ch);
        }
    } else {
        s = input.substr(b, e - b);
    }
    u.set_str(Uri_PROPERTY_RAW_URI_, s);

    if (s.empty()) {
        if (dwFlags & Uri_CREATE_ALLOW_RELATIVE_) {
            u.is_relative = true;
            u.set_dw(Uri_PROPERTY_SCHEME_, URL_SCHEME_UNKNOWN_);
            u.set_dw(Uri_PROPERTY_HOST_TYPE_, Uri_HOST_UNKNOWN_);
            u.set_str(Uri_PROPERTY_ABSOLUTE_URI_, u"");
            u.set_str(Uri_PROPERTY_DISPLAY_URI_, u"");
            u.set_str(Uri_PROPERTY_PATH_, u"");
            u.set_str(Uri_PROPERTY_PATH_AND_QUERY_, u"");
            return S_OK;
        }
        return E_INVALIDARG_;
    }

    /* DOS drive path (C:\...) or UNC path (\\server\share) -> implicit file:// URI */
    if (is_dos_drive_path(s) || is_unc_path(s)) {
        if (!(dwFlags & Uri_CREATE_ALLOW_IMPLICIT_FILE_SCHEME_)) return E_INVALIDARG_;
        bool unc = is_unc_path(s);
        u.set_str(Uri_PROPERTY_SCHEME_NAME_, u"file");
        u.set_dw(Uri_PROPERTY_SCHEME_, URL_SCHEME_FILE_);
        u.has_slashes = true;

        std::u16string host, path, query, fragment;
        std::u16string main_part = s;
        bool use_dos = (dwFlags & Uri_CREATE_FILE_USE_DOS_PATH_) != 0;
        if (use_dos) {
            size_t qpos = main_part.find('?');
            if (qpos != std::u16string::npos) {
                std::u16string qf = main_part.substr(qpos);
                main_part = main_part.substr(0, qpos);
                size_t hash = (dwFlags & Uri_CREATE_NOFRAG_) ? std::u16string::npos : qf.find('#');
                if (hash != std::u16string::npos) {
                    fragment = qf.substr(hash);
                    if (canon && decode_extra) fragment = decode_unreserved_str(fragment);
                    u.set_str(Uri_PROPERTY_FRAGMENT_, fragment);
                    query = qf.substr(0, hash);
                } else {
                    query = qf;
                }
                if (canon && decode_extra) query = decode_unreserved_str(query);
                u.set_str(Uri_PROPERTY_QUERY_, query);
            }
        }

        if (unc) {
            size_t slash = main_part.find_first_of(u"\\/", 2);
            if (slash == std::u16string::npos) {
                host = main_part.substr(2);
                path = u"/";
            } else {
                host = main_part.substr(2, slash - 2);
                path = main_part.substr(slash);
            }
            if (canon) host = tt_u16_ascii_lower(host);
            for (char16_t &c : path) if (c == '\\') c = '/';
            if (canon) path = remove_dot_segments(path);
            if (!host.empty()) {
                u.set_str(Uri_PROPERTY_HOST_, host);
                u.set_str(Uri_PROPERTY_AUTHORITY_, host);
            }
            DWORD ht = classify_host(host);
            u.set_dw(Uri_PROPERTY_HOST_TYPE_, ht);
            std::u16string dom;
            if (compute_domain(host, ht, dom)) u.set_str(Uri_PROPERTY_DOMAIN_, dom);
        } else {
            u.set_dw(Uri_PROPERTY_HOST_TYPE_, Uri_HOST_UNKNOWN_);
            path = main_part;
            for (char16_t &c : path) if (c == '\\') c = '/';
            if (path.size() == 2) path.push_back('/');
            if (canon) {
                std::u16string sub = remove_dot_segments(path.substr(2));
                path = path.substr(0, 2) + sub;
            }
            if (path.empty() || path[0] != '/') path.insert(path.begin(), '/');
        }

        std::u16string url_path = ((dwFlags & Uri_CREATE_NO_ENCODE_FORBIDDEN_CHARACTERS_) == 0) ? percent_encode_dos_path(path) : path;
        std::u16string stored_path = url_path;
        if (use_dos) {
            if (unc) {
                stored_path = u"\\\\" + host + path;
            } else {
                stored_path = (path.size() >= 3 && path[0] == '/') ? path.substr(1) : path;
            }
            for (char16_t &c : stored_path) if (c == '/') c = '\\';
        }
        u.set_str(Uri_PROPERTY_PATH_, stored_path);
        u.set_str(Uri_PROPERTY_PATH_AND_QUERY_, stored_path + query);
        std::u16string ext;
        if (compute_extension(stored_path, ext)) u.set_str(Uri_PROPERTY_EXTENSION_, ext);

        std::u16string abs = use_dos
            ? (u"file://" + stored_path + query + fragment)
            : (u"file://" + host + url_path + query + fragment);
        u.set_str(Uri_PROPERTY_ABSOLUTE_URI_, abs);
        u.set_str(Uri_PROPERTY_DISPLAY_URI_, abs);
        return S_OK;
    }

    /* Check for scheme: (ALPHA / DIGIT) *( ALPHA / DIGIT / "+" / "-" / "." ) ":" */
    size_t pos = 0;
    size_t colon = std::u16string::npos;
    if (!(builder_hints & PARSE_URI_NO_SCHEME_)) {
        if (is_ascii_alpha(s[0]) || is_ascii_digit(s[0])) {
            for (size_t i = 1; i < s.size(); i++) {
                char16_t c = s[i];
                if (c == ':') { colon = i; break; }
                if (!is_ascii_alpha(c) && !is_ascii_digit(c) && c != '+' && c != '-' && c != '.') break;
            }
        } else if (s[0] == '*' && s.size() >= 2 && s[1] == ':') {
            colon = 1;
        }
    }

    DWORD scheme_id = URL_SCHEME_UNKNOWN_;
    std::u16string scheme_name;
    bool implicit_wildcard_slashes = false;
    if (colon != std::u16string::npos) {
        scheme_name = canon ? tt_u16_ascii_lower(s.substr(0, colon)) : s.substr(0, colon);
        scheme_id = scheme_id_from_name(tt_u16_ascii_lower(scheme_name));
        u.set_str(Uri_PROPERTY_SCHEME_NAME_, scheme_name);
        u.set_dw(Uri_PROPERTY_SCHEME_, scheme_id);
        pos = colon + 1;
    } else if ((dwFlags & Uri_CREATE_ALLOW_IMPLICIT_WILDCARD_SCHEME_) &&
               s.size() >= 2 && s[0] == '/' && s[1] == '/') {
        scheme_name = u"*";
        scheme_id = URL_SCHEME_WILDCARD_;
        u.set_str(Uri_PROPERTY_SCHEME_NAME_, scheme_name);
        u.set_dw(Uri_PROPERTY_SCHEME_, scheme_id);
        implicit_wildcard_slashes = true;
        pos = 0;
    } else if (dwFlags & Uri_CREATE_ALLOW_RELATIVE_) {
        u.is_relative = true;
        u.set_dw(Uri_PROPERTY_SCHEME_, URL_SCHEME_UNKNOWN_);
        u.set_dw(Uri_PROPERTY_HOST_TYPE_, Uri_HOST_UNKNOWN_);
        pos = 0;
    } else if (dwFlags & Uri_CREATE_ALLOW_IMPLICIT_WILDCARD_SCHEME_) {
        scheme_name = u"*";
        scheme_id = URL_SCHEME_WILDCARD_;
        u.set_str(Uri_PROPERTY_SCHEME_NAME_, scheme_name);
        u.set_dw(Uri_PROPERTY_SCHEME_, scheme_id);
        pos = 0;
    } else if (dwFlags & Uri_CREATE_ALLOW_IMPLICIT_FILE_SCHEME_) {
        std::u16string path = s;
        for (char16_t &c : path) if (c == '\\') c = '/';
        if (path.empty() || path[0] != '/') path.insert(path.begin(), '/');
        if (canon) path = remove_dot_segments(path);
        std::u16string url_path = encode_forbidden ? percent_encode_str(path, false, false) : path;
        std::u16string stored_path = url_path;
        if (dwFlags & Uri_CREATE_FILE_USE_DOS_PATH_) {
            stored_path = path;
            for (char16_t &c : stored_path) if (c == '/') c = '\\';
        }
        u.set_str(Uri_PROPERTY_SCHEME_NAME_, u"file");
        u.set_dw(Uri_PROPERTY_SCHEME_, URL_SCHEME_FILE_);
        u.set_dw(Uri_PROPERTY_HOST_TYPE_, Uri_HOST_UNKNOWN_);
        u.set_str(Uri_PROPERTY_PATH_, stored_path);
        u.set_str(Uri_PROPERTY_PATH_AND_QUERY_, stored_path);
        std::u16string ext;
        if (compute_extension(stored_path, ext)) u.set_str(Uri_PROPERTY_EXTENSION_, ext);
        std::u16string abs = (dwFlags & Uri_CREATE_FILE_USE_DOS_PATH_) ? (u"file://" + stored_path) : (u"file://" + url_path);
        u.set_str(Uri_PROPERTY_ABSOLUTE_URI_, abs);
        u.set_str(Uri_PROPERTY_DISPLAY_URI_, abs);
        return S_OK;
    } else {
        return E_INVALIDARG_;
    }

    /* Split fragment (#...) from the remainder (file:// and opaque script schemes treat '#' as part of path) */
    std::u16string rest = s.substr(pos);
    bool is_opaque_script = (scheme_id == URL_SCHEME_JAVASCRIPT_ || scheme_id == URL_SCHEME_VBSCRIPT_);
    bool is_unknown_scheme = (!u.is_relative && scheme_id == URL_SCHEME_UNKNOWN_);
    if (scheme_id == URL_SCHEME_MAILTO_ && rest.size() >= 2 && rest[0] == '/' && rest[1] == '/') {
        rest = rest.substr(2);
    }
    std::u16string fragment, query;
    bool allow_file_frag = (builder_hints & PARSE_URI_BUILDER_FRAG_) != 0;
    size_t hash = ((scheme_id == URL_SCHEME_FILE_ && !allow_file_frag) || is_opaque_script || (dwFlags & Uri_CREATE_NOFRAG_))
                      ? std::u16string::npos : (allow_file_frag && scheme_id == URL_SCHEME_FILE_ ? rest.rfind('#') : rest.find('#'));
    if (hash != std::u16string::npos) {
        fragment = rest.substr(hash);
        if (decode_extra && !u.is_relative && !is_unknown_scheme && scheme_id != URL_SCHEME_WILDCARD_ &&
            !(builder_hints & PARSE_URI_FROM_COMBINE_) && has_invalid_pct(fragment))
            return E_INVALIDARG_;
        if (decode_extra && !is_unknown_scheme) fragment = decode_unreserved_str(fragment);
        if (encode_forbidden && decode_extra && !is_unknown_scheme) fragment = percent_encode_str(fragment, false, true);
        u.set_str(Uri_PROPERTY_FRAGMENT_, fragment);
        rest = rest.substr(0, hash);
    }

    /* Check for hierarchical authority (//...) */
    bool is_wildcard_auth = (scheme_id == URL_SCHEME_WILDCARD_ && !implicit_wildcard_slashes);
    bool crack_hier = !u.is_relative && !is_opaque_script && scheme_id != URL_SCHEME_MAILTO_ && !implicit_wildcard_slashes &&
        (is_hierarchical_known_scheme(scheme_id) || scheme_id == URL_SCHEME_RES_ || is_wildcard_auth ||
         ((dwFlags & Uri_CREATE_NO_CRACK_UNKNOWN_SCHEMES_) == 0 && rest.size() >= 2 && rest[0] == '/' && rest[1] == '/'));
    bool rel_has_auth = u.is_relative && rest.size() >= 2 && rest[0] == '/' && rest[1] == '/';

    std::u16string user, pass, userinfo, host, path, raw_port_str, ace_host;   /* ace_host: an IDN host's punycode form */
    bool has_user = false, has_pass = false, has_host = false;
    DWORD port = 0;
    bool has_port = false;

    if (crack_hier || rel_has_auth) {
        size_t p = 0;
        if (rest.size() >= 2 && rest[0] == '/' && rest[1] == '/') {
            u.has_slashes = true;
            p = 2;
        } else if (is_hierarchical_known_scheme(scheme_id) &&
                   rest.size() >= 2 && (rest[0] == '/' || rest[0] == '\\') && (rest[1] == '/' || rest[1] == '\\')) {
            u.has_slashes = true;
            p = 2;
        } else if (scheme_id != URL_SCHEME_FILE_ && !u.is_relative) {
            /* e.g. http:example.com/foo or *:www.winehq.org/test without // */
            u.has_slashes = false;
        }

        /* Extract query from remainder after authority */
        size_t auth_end = p;
        bool file_drive_after_slashes = false;
        auto is_file_drive = [](const std::u16string &sub) -> bool {
            return sub.size() >= 2 && is_ascii_alpha(sub[0]) && (sub[1] == ':' || sub[1] == '|') &&
                   (sub.size() == 2 || sub[2] == '\\' || sub[2] == '/');
        };
        if (u.has_slashes && scheme_id == URL_SCHEME_FILE_) {
            if (p + 2 <= rest.size() && (rest[p] == '/' || rest[p] == '\\') && (rest[p + 1] == '/' || rest[p + 1] == '\\')) {
                p += 2;
                auth_end = p;
            }
            if (is_file_drive(rest.substr(p))) {
                /* 2-slash or 4-slash DOS drive form (file://C:/foo, file://C|/foo, file://\\C:\foo, file:////C:/foo) */
                file_drive_after_slashes = true;
                auth_end = p;
            }
        }
        if (!file_drive_after_slashes && (u.has_slashes || is_wildcard_auth)) {
            bool stop_on_bs = (scheme_id != URL_SCHEME_RES_ && !is_unknown_scheme);
            while (auth_end < rest.size() && rest[auth_end] != '/' && rest[auth_end] != '?' &&
                   (!stop_on_bs || rest[auth_end] != '\\'))
                auth_end++;
            if (!canon && !(builder_hints & PARSE_URI_ALLOW_BS_AUTH_) &&
                is_hierarchical_known_scheme(scheme_id) && scheme_id != URL_SCHEME_FILE_ &&
                auth_end < rest.size() && rest[auth_end] == '\\')
                return E_INVALIDARG_;
            std::u16string auth = rest.substr(p, auth_end - p);
            std::u16string hostport = auth;

            /* userinfo@ */
            size_t at_pos = auth.rfind('@');
            if (at_pos != std::u16string::npos && scheme_id != URL_SCHEME_FILE_ && scheme_id != URL_SCHEME_RES_) {
                userinfo = auth.substr(0, at_pos);
                hostport = auth.substr(at_pos + 1);
                size_t cpos = userinfo.find(':');
                if (cpos != std::u16string::npos) {
                    user = userinfo.substr(0, cpos);
                    pass = userinfo.substr(cpos + 1);
                    if (canon && !is_unknown_scheme) {
                        user = decode_unreserved_str(user);
                        pass = decode_unreserved_str(pass);
                    }
                    if (encode_forbidden && !is_unknown_scheme) {
                        user = percent_encode_str(user, false, false);
                        pass = percent_encode_str(pass, false, false);
                    }
                    userinfo = user + u":" + pass;
                    has_user = !user.empty();
                    has_pass = true;
                } else {
                    if (canon && !is_unknown_scheme) userinfo = decode_unreserved_str(userinfo);
                    if (encode_forbidden && !is_unknown_scheme) userinfo = percent_encode_str(userinfo, false, false);
                    user = userinfo;
                    has_user = true;
                }
            }

            /* host[:port] */
            auto parse_port_str = [&](const std::u16string &ps, uint32_t &out_pv) -> bool {
                uint64_t pv = 0;
                uint64_t limit = from_builder ? 0xFFFFFFFFull : 65535ull;
                for (char16_t ch : ps) {
                    if (!is_ascii_digit(ch)) return false;
                    pv = pv * 10 + (uint64_t)(ch - '0');
                    if (pv > limit) return false;
                }
                out_pv = (uint32_t)pv;
                return true;
            };
            bool parsed_bracket = false;
            if (!hostport.empty() && hostport[0] == '[') {
                size_t rb = hostport.find(']');
                if (rb != std::u16string::npos) {
                    std::u16string cand = hostport.substr(0, rb + 1);
                    bool vfut = is_ipvfuture_host(cand);
                    bool v6 = !vfut && is_ipv6_host(cand);
                    if (v6 || vfut) {
                        std::u16string parsed_h = v6
                            ? ((canon && !is_unknown_scheme) ? canonicalize_ipv6_inner(cand.substr(1, cand.size() - 2)) : cand.substr(1, cand.size() - 2))
                            : cand;
                        if (rb + 1 == hostport.size()) {
                            host = std::move(parsed_h);
                            has_host = true;
                            parsed_bracket = true;
                        } else if (hostport[rb + 1] == ':') {
                            std::u16string ps = hostport.substr(rb + 2);
                            uint32_t pv = 0;
                            if (ps.empty()) {
                                host = std::move(parsed_h);
                                has_host = true;
                                parsed_bracket = true;
                            } else if (parse_port_str(ps, pv)) {
                                host = std::move(parsed_h);
                                has_host = true;
                                port = pv;
                                raw_port_str = ps;
                                has_port = true;
                                u.has_explicit_port = true;
                                parsed_bracket = true;
                            } else if (scheme_id != URL_SCHEME_UNKNOWN_) {
                                return E_INVALIDARG_;
                            }
                        } else if (scheme_id != URL_SCHEME_UNKNOWN_ && !from_builder) {
                            return E_INVALIDARG_;
                        }
                    } else if (scheme_id != URL_SCHEME_UNKNOWN_ && !from_builder &&
                               (rb + 1 == hostport.size() || hostport[rb + 1] == ':')) {
                        return E_INVALIDARG_;
                    }
                }
            }
            if (!parsed_bracket && !hostport.empty()) {
                if (!u.is_relative && !is_unknown_scheme && scheme_id != URL_SCHEME_FILE_ &&
                    scheme_id != URL_SCHEME_RES_ && scheme_id != URL_SCHEME_WILDCARD_ && has_invalid_pct(hostport))
                    return E_INVALIDARG_;
                size_t cpos = hostport.rfind(':');
                bool allow_port = (cpos != std::u16string::npos && scheme_id != URL_SCHEME_FILE_ && scheme_id != URL_SCHEME_RES_ &&
                                   hostport.find(']', cpos) == std::u16string::npos &&
                                   (!is_unknown_scheme || hostport.find(':') == cpos));
                if (allow_port) {
                    std::u16string ps = hostport.substr(cpos + 1);
                    uint32_t pv = 0;
                    if (ps.empty()) {
                        host = is_unknown_scheme ? hostport : hostport.substr(0, cpos);
                    } else if (parse_port_str(ps, pv)) {
                        host = hostport.substr(0, cpos);
                        port = pv;
                        raw_port_str = ps;
                        has_port = true;
                        u.has_explicit_port = true;
                    } else if (scheme_id == URL_SCHEME_UNKNOWN_ || hostport[0] == '[' || from_builder) {
                        host = hostport;
                    } else {
                        return E_INVALIDARG_;
                    }
                } else {
                    host = hostport;
                }
                if (canon && scheme_id != URL_SCHEME_RES_ && !is_unknown_scheme) {
                    host = tt_u16_ascii_lower(decode_unreserved_str(host));
                    if (scheme_id != URL_SCHEME_FILE_ && scheme_id != URL_SCHEME_WILDCARD_) {
                        /* Win11 IDN host path (Nameprep RFC 3454 C.1.1/C.2.1/C.2.2) rejects C1 controls
                         * and rejects ASCII spaces/controls whenever the host contains non-ASCII chars. */
                        bool has_non_ascii = false;
                        for (char16_t ch : host) { if (ch >= 0x80) { has_non_ascii = true; break; } }
                        if (has_non_ascii) {
                            for (char16_t ch : host) {
                                if (ch <= 0x20 || ch == 0x7F || (ch >= 0x80 && ch <= 0x9F))
                                    return E_INVALIDARG_;
                            }
                        }
                    }
                    std::u16string ipv4_canon;
                    if (canonicalize_ipv4_host(host, ipv4_canon)) host = std::move(ipv4_canon);
                    if (std::u16string uni = idn_display_host(host); uni != host) { ace_host = std::move(host); host = std::move(uni); }
                    if (encode_forbidden) host = tt_u16_ascii_lower(percent_encode_str(host, false, true));   /* Win11: host %XX hex is lowercase */
                }
                if (scheme_id == URL_SCHEME_RES_) {
                    for (char16_t ch : host) {
                        if (ch == '<' || ch == '>' || ch == '"') return E_INVALIDARG_;
                    }
                }
                if (scheme_id == URL_SCHEME_FILE_ && tt_u16_ascii_lower(host) == u"localhost") {
                    host.clear();
                }
                has_host = !host.empty();
            } else if ((builder_hints & PARSE_URI_HAS_HOST_) && u.has_slashes && hostport.empty()) {
                has_host = true;
            }
        }

        std::u16string pq = rest.substr(auth_end);
        size_t qpos = pq.find('?');
        if (qpos != std::u16string::npos) {
            query = pq.substr(qpos);
            if (decode_extra && !u.is_relative && !is_unknown_scheme && scheme_id != URL_SCHEME_FILE_ &&
                scheme_id != URL_SCHEME_WILDCARD_ && !(builder_hints & PARSE_URI_FROM_COMBINE_) && has_invalid_pct(query))
                return E_INVALIDARG_;
            if (decode_extra && !is_unknown_scheme) query = decode_unreserved_str(query);
            if (encode_forbidden && decode_extra && !is_unknown_scheme) query = percent_encode_str(query, false, true);
            path = pq.substr(0, qpos);
        } else {
            path = pq;
        }

        bool use_dos_file = (scheme_id == URL_SCHEME_FILE_ && (dwFlags & Uri_CREATE_FILE_USE_DOS_PATH_));
        if ((builder_hints & PARSE_URI_FROM_COMBINE_) && canon &&
            (scheme_id == URL_SCHEME_HTTP_ || scheme_id == URL_SCHEME_HTTPS_ || scheme_id == URL_SCHEME_FTP_) &&
            has_invalid_pct(path)) {
            return E_INVALIDARG_;
        }
        if (scheme_id == URL_SCHEME_RES_ && canon && has_invalid_pct(path)) {
            return E_INVALIDARG_;
        }
        if (use_dos_file && !(builder_hints & PARSE_URI_FROM_COMBINE_)) {
            for (char16_t ch : path) {
                if (ch == '<' || ch == '>' || ch == '"') return E_INVALIDARG_;
            }
        }
        if (file_drive_after_slashes && path.size() >= 2 && path[1] == '|') {
            path[1] = ':';
        } else if (scheme_id == URL_SCHEME_FILE_ && !has_host && path.size() >= 3 &&
                   (path[0] == '/' || path[0] == '\\') && is_ascii_alpha(path[1]) && path[2] == '|' &&
                   (path.size() == 3 || path[3] == '/' || path[3] == '\\')) {
            path[2] = ':';
        }
        /* Normalize path */
        if (canon) {
            if (use_dos_file) {
                if (!file_drive_after_slashes) path = percent_decode_str(path, true);
            } else if (scheme_id == URL_SCHEME_FILE_ && !file_drive_after_slashes) {
                /* Win11 file: URLs decode unreserved + %23 ('#') and escape stray '%' as %25. */
                std::u16string fp;
                fp.reserve(path.size());
                for (size_t i = 0; i < path.size(); i++) {
                    if (path[i] == '%') {
                        if (i + 2 < path.size() && tt_hex_val(path[i + 1]) >= 0 && tt_hex_val(path[i + 2]) >= 0) {
                            char16_t ch = (char16_t)((tt_hex_val(path[i + 1]) << 4) | tt_hex_val(path[i + 2]));
                            bool dec = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                                       (ch >= '0' && ch <= '9') || ch == '-' || ch == '.' || ch == '_' || ch == '~' || ch == '#';
                            if (dec) { fp.push_back(ch); i += 2; continue; }
                            fp.push_back('%'); fp.push_back(path[i + 1]); fp.push_back(path[i + 2]); i += 2; continue;
                        }
                        fp += u"%25";
                        continue;
                    }
                    fp.push_back(path[i]);
                }
                path = std::move(fp);
            } else if (!file_drive_after_slashes && !is_unknown_scheme) {
                path = decode_unreserved_str(path);
            }
            if (!is_unknown_scheme) {
                for (char16_t &c : path) if (c == '\\') c = '/';
            }
        } else if (scheme_id == URL_SCHEME_FILE_) {
            for (char16_t &c : path) if (c == '\\') c = '/';
        }
        if (file_drive_after_slashes && !path.empty() && path[0] != '/') {
            path.insert(path.begin(), '/');
        }
        if (canon && u.has_slashes && has_host && path.empty() && scheme_id != URL_SCHEME_FILE_) {
            path = u"/";
        }
        bool skip_dot_removal = is_wildcard_auth ||
            (scheme_id == URL_SCHEME_FILE_ && (!u.has_slashes || (use_dos_file && file_drive_after_slashes)));
        if (canon && !path.empty() && !skip_dot_removal) {
            path = remove_dot_segments(path);
        }
        if (!use_dos_file && scheme_id != URL_SCHEME_RES_) {
            if (file_drive_after_slashes && (dwFlags & Uri_CREATE_NO_ENCODE_FORBIDDEN_CHARACTERS_) == 0 && !path.empty()) {
                path = percent_encode_dos_path(path);
            } else if (encode_forbidden && !is_unknown_scheme && !path.empty()) {
                path = percent_encode_str(path, false, scheme_id == URL_SCHEME_FILE_);
            } else if (canon && scheme_id == URL_SCHEME_FILE_ && !path.empty()) {
                /* Win11 still encodes '"' in canonical file: URLs even with NO_ENCODE_FORBIDDEN_CHARACTERS. */
                std::u16string fp;
                fp.reserve(path.size());
                for (char16_t c : path) {
                    if (c == '"') fp += u"%22";
                    else fp.push_back(c);
                }
                path = std::move(fp);
            }
        }

        /* Default port for known hierarchical schemes */
        DWORD def_port = 0;
        bool has_def_port = default_port_for_scheme(scheme_id, &def_port);
        if (!has_port && has_def_port && (has_host || !u.has_slashes)) {
            port = def_port;
            has_port = true;
        }

        if (has_user) u.set_str(Uri_PROPERTY_USER_NAME_, user);
        if (has_pass) u.set_str(Uri_PROPERTY_PASSWORD_, pass);
        if (has_user || has_pass) u.set_str(Uri_PROPERTY_USER_INFO_, userinfo);

        std::u16string host_auth;
        if (has_host) {
            u.set_str(Uri_PROPERTY_HOST_, host);
            DWORD ht = (scheme_id == URL_SCHEME_RES_) ? Uri_HOST_UNKNOWN_ : classify_host(host);
            u.set_dw(Uri_PROPERTY_HOST_TYPE_, ht);
            std::u16string dom;
            if (compute_domain(host, ht, dom)) u.set_str(Uri_PROPERTY_DOMAIN_, dom);
            host_auth = (ht == Uri_HOST_IPV6_ && !host.empty() && host.front() != '[') ? (u"[" + host + u"]") : host;

            /* Build authority string */
            std::u16string auth_out;
            if (has_user || has_pass) auth_out += userinfo + u"@";
            auth_out += host_auth;
            if (has_port && (!has_def_port || port != def_port || (u.has_explicit_port && !canon && !(builder_hints & PARSE_URI_HIDE_DEF_PORT_)))) {
                auth_out.push_back(':');
                auth_out += (!canon && !raw_port_str.empty()) ? raw_port_str : tt_ascii_to_u16(std::to_string(port).c_str());
            }
            u.set_str(Uri_PROPERTY_AUTHORITY_, auth_out);
        } else {
            u.set_dw(Uri_PROPERTY_HOST_TYPE_, Uri_HOST_UNKNOWN_);
        }

        if (has_port) u.set_dw(Uri_PROPERTY_PORT_, port);

        /* Handle file:// DOS path option */
        std::u16string prop_path = path;
        if (use_dos_file) {
            if (host.empty() && path.size() >= 3 && path[0] == '/' && is_ascii_alpha(path[1]) && path[2] == ':') {
                prop_path = path.substr(1);
            }
            for (char16_t &c : prop_path) if (c == '/') c = '\\';
        }
        if (!prop_path.empty() || (!u.is_relative && canon)) {
            u.set_str(Uri_PROPERTY_PATH_, prop_path);
        }
        if (!query.empty()) u.set_str(Uri_PROPERTY_QUERY_, query);
        if (!prop_path.empty() || !query.empty() || (!u.is_relative && canon)) {
            u.set_str(Uri_PROPERTY_PATH_AND_QUERY_, prop_path + query);
        }
        std::u16string ext;
        if (compute_extension(prop_path, ext)) u.set_str(Uri_PROPERTY_EXTENSION_, ext);

        /* Build absolute & display URIs */
        std::u16string abs_auth, disp_auth;
        if (has_host) {
            bool nonempty_ui = !user.empty() || !pass.empty() || is_unknown_scheme || !canon;
            if ((has_user || has_pass) && nonempty_ui) {
                abs_auth += userinfo + u"@";
                if (is_unknown_scheme) disp_auth += userinfo + u"@";
            }
            abs_auth += host_auth;
            disp_auth += ace_host.empty() ? host_auth : ace_host;   /* Win11: PARSE_FRIENDLY shows the punycode */
            if (has_port && (!has_def_port || port != def_port || (u.has_explicit_port && !canon))) {
                std::u16string ps = u":" + ((!canon && !raw_port_str.empty()) ? raw_port_str : tt_ascii_to_u16(std::to_string(port).c_str()));
                abs_auth += ps;
                disp_auth += ps;
            }
        }
        if (!u.is_relative) {
            if (!u.has_slashes && is_hierarchical_known_scheme(scheme_id)) {
                /* Known hierarchical schemes without "//" (e.g. http:foo, file:c:\foo) have DisplayUri only. */
                std::u16string disp = scheme_name + u":" + (use_dos_file ? prop_path : path) + query + fragment;
                u.set_str(Uri_PROPERTY_DISPLAY_URI_, disp);
            } else if (use_dos_file) {
                std::u16string abs = !host.empty()
                    ? (u"file://\\\\" + host + prop_path + query + fragment)
                    : (u"file://" + prop_path + query + fragment);
                u.set_str(Uri_PROPERTY_ABSOLUTE_URI_, abs);
                u.set_str(Uri_PROPERTY_DISPLAY_URI_, abs);
            } else {
                std::u16string abs = scheme_name + u":";
                std::u16string disp = scheme_name + u":";
                if (scheme_id == URL_SCHEME_WILDCARD_) {
                    abs += abs_auth;
                    disp += disp_auth;
                } else if (u.has_slashes) {
                    abs += u"//";
                    disp += u"//";
                    abs += abs_auth;
                    disp += disp_auth;
                }
                abs += path + query + fragment;
                disp += path + query + fragment;
                u.set_str(Uri_PROPERTY_ABSOLUTE_URI_, abs);
                u.set_str(Uri_PROPERTY_DISPLAY_URI_, disp);
            }
        } else {
            std::u16string disp;
            if (u.has_slashes) disp += u"//" + disp_auth;
            disp += path + query + fragment;
            u.set_str(Uri_PROPERTY_ABSOLUTE_URI_, disp);
            u.set_str(Uri_PROPERTY_DISPLAY_URI_, disp);
        }
    } else {
        /* Non-hierarchical or simple relative URI */
        std::u16string rel_prefix;
        if ((builder_hints & PARSE_URI_REL_USERINFO_) && u.is_relative) {
            size_t slash = rest.find_first_of(u"/?");
            size_t at = rest.find('@');
            if (at != std::u16string::npos && (slash == std::u16string::npos || at < slash)) {
                std::u16string ui = rest.substr(0, at);
                rel_prefix = ui + u"@";
                rest = rest.substr(at + 1);
                u.set_str(Uri_PROPERTY_AUTHORITY_, rel_prefix);
                u.set_str(Uri_PROPERTY_USER_INFO_, ui);
                size_t cp = ui.find(':');
                if (cp != std::u16string::npos) {
                    if (cp > 0) u.set_str(Uri_PROPERTY_USER_NAME_, ui.substr(0, cp));
                    u.set_str(Uri_PROPERTY_PASSWORD_, ui.substr(cp + 1));
                } else if (!ui.empty()) {
                    u.set_str(Uri_PROPERTY_USER_NAME_, ui);
                }
            }
        }
        size_t qpos = is_opaque_script ? std::u16string::npos : rest.find('?');
        if (qpos != std::u16string::npos) {
            query = rest.substr(qpos);
            path = rest.substr(0, qpos);
        } else {
            path = rest;
        }
        if (u.is_relative && canon) {
            for (char16_t &c : path) if (c == '\\') c = '/';
        } else if (implicit_wildcard_slashes) {
            if (encode_forbidden) path = percent_encode_str(path, false, false);
            u.set_str(Uri_PROPERTY_AUTHORITY_, u"");
            u.set_str(Uri_PROPERTY_HOST_, u"");
        } else if (!u.is_relative && is_unknown_scheme && path.size() >= 2 && path[0] == '/' && path[1] == '/') {
            path = u"/." + path;
        } else if (!u.is_relative && !is_unknown_scheme && !is_opaque_script && scheme_id != URL_SCHEME_WILDCARD_ &&
                   has_invalid_pct(path)) {
            return E_INVALIDARG_;
        }
        if (scheme_id == URL_SCHEME_NEWS_) {
            path = decode_unreserved_str(path);
            if (encode_forbidden) path = percent_encode_str(path, false, false);
        } else if (scheme_id == URL_SCHEME_MAILTO_) {
            if (encode_forbidden) path = percent_encode_str(path, false, false);
        } else if (scheme_id == URL_SCHEME_MK_) {
            if (canon) path = remove_mk_dot_segments(path);
            if (encode_forbidden) path = percent_encode_str(path, true, false);
        }
        u.set_dw(Uri_PROPERTY_HOST_TYPE_, Uri_HOST_UNKNOWN_);
        bool set_empty_path = !u.is_relative && !(scheme_id == URL_SCHEME_MAILTO_ && path.empty());
        if (!path.empty() || set_empty_path) u.set_str(Uri_PROPERTY_PATH_, path);
        if (!query.empty()) u.set_str(Uri_PROPERTY_QUERY_, query);
        if (!path.empty() || !query.empty() || set_empty_path) u.set_str(Uri_PROPERTY_PATH_AND_QUERY_, path + query);
        std::u16string ext;
        if (!is_opaque_script && compute_extension(path, ext)) u.set_str(Uri_PROPERTY_EXTENSION_, ext);

        if (!u.is_relative) {
            std::u16string abs = scheme_name + u":" + path + query + fragment;
            u.set_str(Uri_PROPERTY_ABSOLUTE_URI_, abs);
            u.set_str(Uri_PROPERTY_DISPLAY_URI_, abs);
        } else {
            std::u16string disp = rel_prefix + path + query + fragment;
            u.set_str(Uri_PROPERTY_ABSOLUTE_URI_, disp);
            u.set_str(Uri_PROPERTY_DISPLAY_URI_, disp);
        }
    }

    return S_OK;
}

static bool com_vtbl_ok(const void *obj, size_t nslots);
static bool read_guest_bstr_um(BSTR b, std::u16string &out)
{
    out.clear();
    if (!b) return false;
    if ((uintptr_t)b < 4 || !tt_mem_readable((const uint8_t *)b - 4, 4 + sizeof(WCHAR))) return false;
    uint32_t bytes = 0;
    if (!tt_probe_peek_copy(&bytes, (const uint8_t *)b - 4, 4)) return false;
    size_t len = bytes / 2;
    if (len) {
        size_t nbytes = 0;
        if (!tt::checked_mul(len, sizeof(WCHAR), &nbytes) || !tt_mem_readable(b, nbytes)) return false;
        if (!tt_probe_try_resize_str(out, len)) return false;
        if (!tt_probe_peek_copy(&out[0], b, nbytes)) { out.clear(); return false; }
    }
    return true;
}
static void free_guest_bstr_um(BSTR b)
{
    if (b && (uintptr_t)b >= 4 && tt_mem_readable((const uint8_t *)b - 4, 4 + sizeof(WCHAR)))
        tt_SysFreeString(b);
}

class UriObj final : public tt::Com<UriObj, IUriPriv_> {
    class PersistStreamTearOff final : public IPersistStream_um {
        UriObj *owner_;
    public:
        explicit PersistStreamTearOff(UriObj *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetClassID(GUID *pclsid) override
        {
            static const GUID kCLSID_CUri = { 0xdf2fce13, 0x25ec, 0x45bb, { 0x9d,0x4c,0xce,0xcd,0x47,0xc2,0x43,0x0c } };
            if (!pclsid) return E_POINTER;
            return tt_poke_copy(pclsid, &kCLSID_CUri, sizeof(GUID)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI IsDirty() override { return S_FALSE; }
        HRESULT WINAPI Load(void *stm) override
        {
            auto *s = (IStream_um *)stm;
            if (!tt_probe_com_slots(s, { 3 }, false)) return E_POINTER;
            tt::CallRefs self_ref;
            owner_->AddRef();
            self_ref.hold(owner_);
            DWORD hdr[7] = {};
            HRESULT hr = tt_istream_read_exact(s, hdr, sizeof(hdr), nullptr, E_FAIL_);
            if (FAILED(hr)) return hr;
            DWORD prop_count = 0;
            hr = tt_istream_read_exact(s, &prop_count, sizeof(prop_count), nullptr, E_FAIL_);
            if (FAILED(hr)) return hr;
            tt::Box<tt::TryBuf> raw_buf;
            if (!raw_buf) return E_OUTOFMEMORY_;
            bool have_raw = false;
            for (DWORD i = 0; i < prop_count; i++) {
                DWORD ph[2] = {};
                hr = tt_istream_read_exact(s, ph, sizeof(ph), nullptr, E_FAIL_);
                if (FAILED(hr)) return hr;
                DWORD prop_id = ph[0], prop_bytes = ph[1];
                if (prop_id == Uri_PROPERTY_RAW_URI_ && prop_bytes >= sizeof(WCHAR) && (prop_bytes % sizeof(WCHAR)) == 0) {
                    hr = tt_istream_read_all(s, *raw_buf, prop_bytes);
                    if (FAILED(hr)) return hr;
                    if (raw_buf->size() != prop_bytes) return E_FAIL_;
                    have_raw = true;
                } else {
                    BYTE skip[256];
                    DWORD rem = prop_bytes;
                    while (rem > 0) {
                        DWORD chunk = rem < sizeof(skip) ? rem : (DWORD)sizeof(skip);
                        hr = tt_istream_read_exact(s, skip, chunk, nullptr, E_FAIL_);
                        if (FAILED(hr)) return hr;
                        rem -= chunk;
                    }
                }
            }
            if (!have_raw) return E_FAIL_;
            size_t raw_n = raw_buf->size() / sizeof(WCHAR);
            const char16_t *rp = reinterpret_cast<const char16_t *>(raw_buf->data());
            while (raw_n > 0 && rp[raw_n - 1] == 0) raw_n--;
            std::u16string raw;
            if (!tt::try_str_reset_resize(raw, raw_n)) return E_OUTOFMEMORY_;
            if (raw_n) memcpy(&raw[0], rp, raw_n * sizeof(char16_t));
            raw_buf->reset();
            ParsedUri parsed;
            hr = parse_uri(raw, hdr[3], parsed);
            if (FAILED(hr)) return hr;
            owner_->set_parsed(std::move(parsed));
            return S_OK;
        }
        size_t collect_save_props(DWORD out[10]) const
        {
            size_t n = 0;
            const ParsedUri &u = owner_->u_;
            DWORD scheme = u.has(Uri_PROPERTY_SCHEME_) ? u.dw[Uri_PROPERTY_SCHEME_ - 15] : URL_SCHEME_UNKNOWN_;
            if (scheme == URL_SCHEME_HTTP_ || scheme == URL_SCHEME_FTP_ || scheme == URL_SCHEME_HTTPS_) {
                static const DWORD kOrder[] = {
                    Uri_PROPERTY_RAW_URI_, Uri_PROPERTY_FRAGMENT_, Uri_PROPERTY_HOST_,
                    Uri_PROPERTY_PASSWORD_, Uri_PROPERTY_PATH_, Uri_PROPERTY_PORT_,
                    Uri_PROPERTY_QUERY_, Uri_PROPERTY_SCHEME_NAME_, Uri_PROPERTY_USER_NAME_
                };
                for (DWORD p : kOrder) if (u.has(p)) out[n++] = p;
            } else if (u.has(Uri_PROPERTY_RAW_URI_)) {
                out[n++] = Uri_PROPERTY_RAW_URI_;
            }
            return n;
        }
        HRESULT save_impl(void *stm, bool for_marshal)
        {
            auto *s = (IStream_um *)stm;
            if (!tt_probe_com_slots(s, { 4 }, false)) return E_POINTER;
            tt::CallRefs self_ref;
            owner_->AddRef();
            self_ref.hold(owner_);
            DWORD props[10];
            size_t nprops = collect_save_props(props);
            DWORD scheme = owner_->u_.has(Uri_PROPERTY_SCHEME_) ? owner_->u_.dw[Uri_PROPERTY_SCHEME_ - 15] : URL_SCHEME_UNKNOWN_;
            bool extra_empty_path = for_marshal && !owner_->u_.has(Uri_PROPERTY_PATH_) &&
                (scheme == URL_SCHEME_HTTP_ || scheme == URL_SCHEME_FTP_ || scheme == URL_SCHEME_HTTPS_);
            uint64_t total = 8 * sizeof(DWORD);
            for (size_t i = 0; i < nprops; i++) {
                DWORD p = props[i];
                if (p <= Uri_PROPERTY_USER_NAME_) {
                    const auto &sv = owner_->u_.str[p];
                    if (sv.size() > (0x7fffffffu / sizeof(WCHAR)) - 1u) return E_OUTOFMEMORY_;
                    total += 2 * sizeof(DWORD) + (uint64_t)(sv.size() + 1) * sizeof(WCHAR);
                } else {
                    total += 3 * sizeof(DWORD);
                }
            }
            if (extra_empty_path) total += 3 * sizeof(DWORD);
            if (total > 0x7ffffffdu) return E_OUTOFMEMORY_;
            tt::Box<tt::TryBuf> out;
            if (!out) return E_OUTOFMEMORY_;
            DWORD hdr[7] = { (DWORD)total + 2, 0, 0, owner_->u_.flags, 0, 0, 0 };
            DWORD count = (DWORD)nprops + (extra_empty_path ? 1u : 0u);
            if (!out->append(hdr, sizeof(hdr)) || !out->append(&count, sizeof(count))) return E_OUTOFMEMORY_;
            for (size_t i = 0; i < nprops; i++) {
                DWORD p = props[i];
                if (p <= Uri_PROPERTY_USER_NAME_) {
                    const auto &sv = owner_->u_.str[p];
                    DWORD pb = (DWORD)((sv.size() + 1) * sizeof(WCHAR));
                    DWORD ph[2] = { p, pb };
                    if (!out->append(ph, sizeof(ph)) || !out->append(sv.c_str(), pb)) return E_OUTOFMEMORY_;
                } else {
                    DWORD ph[3] = { p, sizeof(DWORD), owner_->u_.dw[p - 15] };
                    if (!out->append(ph, sizeof(ph))) return E_OUTOFMEMORY_;
                }
            }
            if (extra_empty_path) {
                static const WCHAR kSlash[2] = { '/', 0 };
                DWORD ph[2] = { Uri_PROPERTY_PATH_, (DWORD)sizeof(kSlash) };
                if (!out->append(ph, sizeof(ph)) || !out->append(kSlash, sizeof(kSlash))) return E_OUTOFMEMORY_;
            }
            return tt_istream_write_exact(s, out->data(), out->size(), nullptr, E_FAIL_);
        }
        HRESULT WINAPI Save(void *stm, BOOL) override { return save_impl(stm, false); }
        uint64_t size_max_impl(bool for_marshal) const
        {
            DWORD props[10];
            size_t nprops = collect_save_props(props);
            DWORD scheme = owner_->u_.has(Uri_PROPERTY_SCHEME_) ? owner_->u_.dw[Uri_PROPERTY_SCHEME_ - 15] : URL_SCHEME_UNKNOWN_;
            bool extra_empty_path = for_marshal && !owner_->u_.has(Uri_PROPERTY_PATH_) &&
                (scheme == URL_SCHEME_HTTP_ || scheme == URL_SCHEME_FTP_ || scheme == URL_SCHEME_HTTPS_);
            uint64_t written = 8 * sizeof(DWORD);
            for (size_t i = 0; i < nprops; i++) {
                DWORD p = props[i];
                if (p <= Uri_PROPERTY_USER_NAME_)
                    written += 2 * sizeof(DWORD) + (uint64_t)(owner_->u_.str[p].size() + 1) * sizeof(WCHAR);
                else
                    written += 3 * sizeof(DWORD);
            }
            if (extra_empty_path) written += 3 * sizeof(DWORD);
            return written + 2;
        }
        HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) override
        {
            if (!pcbSize || !tt_mem_writable(pcbSize, sizeof(uint64_t))) return E_POINTER;
            uint64_t sz = size_max_impl(false);
            return tt_poke_copy(pcbSize, &sz, sizeof sz) ? S_OK : E_POINTER;
        }
    };

    class MarshalTearOff final : public IMarshal_um {
        UriObj *owner_;
        static bool valid_ctx(DWORD dwDestContext, DWORD mshlflags)
        {
            return (dwDestContext == 0 /* MSHCTX_LOCAL */ || dwDestContext == 3 /* MSHCTX_INPROC */) &&
                   mshlflags == 0 /* MSHLFLAGS_NORMAL */;
        }
    public:
        explicit MarshalTearOff(UriObj *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetUnmarshalClass(const GUID &riid, void *pv, DWORD dwDestContext, void *pvDestContext, DWORD mshlflags, GUID *pCid) override
        {
            (void)riid; (void)pv; (void)pvDestContext;
            if (!pCid || !tt_mem_writable(pCid, sizeof(GUID))) return E_POINTER;
            if (!valid_ctx(dwDestContext, mshlflags)) return E_INVALIDARG_;
            return owner_->pstm_.GetClassID(pCid);
        }
        HRESULT WINAPI GetMarshalSizeMax(const GUID &riid, void *pv, DWORD dwDestContext, void *pvDestContext, DWORD mshlflags, DWORD *pSize) override
        {
            (void)riid; (void)pv; (void)pvDestContext;
            if (!pSize || !tt_mem_writable(pSize, sizeof(DWORD))) return E_POINTER;
            if (!valid_ctx(dwDestContext, mshlflags)) return E_INVALIDARG_;
            uint64_t psize = owner_->pstm_.size_max_impl(true);
            if (psize > 0x7fffffffu - 2 * sizeof(DWORD)) return E_OUTOFMEMORY_;
            return tt::com_poke_u32_ms(pSize, (DWORD)(psize + 2 * sizeof(DWORD))) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI MarshalInterface(void *pStm, const GUID &riid, void *pv, DWORD dwDestContext, void *pvDestContext, DWORD mshlflags) override
        {
            (void)riid; (void)pv; (void)pvDestContext;
            auto *s = (IStream_um *)pStm;
            if (!tt_probe_com_slots(s, { 4 }, false)) return E_POINTER;
            if (!valid_ctx(dwDestContext, mshlflags)) return E_INVALIDARG_;
            tt::CallRefs self_ref;
            owner_->AddRef();
            self_ref.hold(owner_);
            uint64_t psize = owner_->pstm_.size_max_impl(true);
            if (psize > 0x7fffffffu - 2 * sizeof(DWORD)) return E_OUTOFMEMORY_;
            DWORD mhdr[2] = { (DWORD)(psize + 2 * sizeof(DWORD)), dwDestContext };
            HRESULT hr = tt_istream_write_exact(s, mhdr, sizeof(mhdr), nullptr, E_FAIL_);
            if (FAILED(hr)) return hr;
            return owner_->pstm_.save_impl(pStm, true);
        }
        HRESULT WINAPI UnmarshalInterface(void *pStm, const GUID &riid, void **ppv) override
        {
            if (!ppv) return E_POINTER;
            if (!tt::com_clear(ppv)) return E_POINTER;
            auto *s = (IStream_um *)pStm;
            if (!tt_probe_com_slots(s, { 3 }, false)) return E_POINTER;
            tt::CallRefs self_ref;
            owner_->AddRef();
            self_ref.hold(owner_);
            DWORD mhdr[2] = {};
            HRESULT hr = tt_istream_read_exact(s, mhdr, sizeof(mhdr), nullptr, E_FAIL_);
            if (FAILED(hr)) return hr;
            hr = owner_->pstm_.Load(pStm);
            if (FAILED(hr)) return hr;
            return owner_->QueryInterface(riid, ppv);
        }
        HRESULT WINAPI ReleaseMarshalData(void *pStm) override
        {
            if (!pStm) return E_POINTER;
            return S_OK;
        }
        HRESULT WINAPI DisconnectObject(DWORD dwReserved) override
        {
            (void)dwReserved;
            return S_OK;
        }
    };

    ParsedUri u_;
    std::u16string display_no_frag_;
    pthread_mutex_t raw_mu_ = PTHREAD_MUTEX_INITIALIZER;
    WCHAR *raw_str_[Uri_PROPERTY_USER_NAME_ + 2] = {};
    PersistStreamTearOff pstm_{ this };
    MarshalTearOff marshal_{ this };

    void clear_raw()
    {
        tt::SysvScopedLock l(raw_mu_);
        for (WCHAR *&p : raw_str_) {
            if (p) { tt_heap_free(p); p = nullptr; }
        }
    }

    WCHAR *get_raw_str(size_t slot, const std::u16string &s)
    {
        WCHAR *p = __atomic_load_n(&raw_str_[slot], __ATOMIC_ACQUIRE);
        if (p) return p;
        tt::SysvScopedLock l(raw_mu_);
        p = raw_str_[slot];
        if (!p) {
            size_t bytes = 0;
            if (!tt::checked_mul(s.size() + 1u, sizeof(WCHAR), &bytes)) return nullptr;
            p = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
            if (!p) return nullptr;
            if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
            p[s.size()] = 0;
            __atomic_store_n(&raw_str_[slot], p, __ATOMIC_RELEASE);
        }
        return p;
    }

    void set_parsed(ParsedUri u)
    {
        clear_raw();
        u_ = std::move(u);
        display_no_frag_.clear();
        if (u_.has(Uri_PROPERTY_DISPLAY_URI_)) {
            const auto &d = u_.str[Uri_PROPERTY_DISPLAY_URI_];
            const auto &f = u_.str[Uri_PROPERTY_FRAGMENT_];
            if (u_.has(Uri_PROPERTY_FRAGMENT_) && d.size() >= f.size() &&
                d.compare(d.size() - f.size(), f.size(), f) == 0)
                display_no_frag_ = d.substr(0, d.size() - f.size());
            else
                display_no_frag_ = d;
        }
    }

    static std::u16string punycode_encode_label(const std::u16string &label)
    {
        bool has_non_ascii = false;
        for (char16_t c : label) if (c >= 0x80) { has_non_ascii = true; break; }
        if (!has_non_ascii) return label;
        std::vector<uint32_t> cps;
        for (size_t i = 0; i < label.size(); i++) {
            uint32_t cp = label[i];
            if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < label.size() &&
                label[i + 1] >= 0xDC00 && label[i + 1] <= 0xDFFF) {
                cp = 0x10000u + (((cp - 0xD800u) << 10) | (label[i + 1] - 0xDC00u));
                i++;
            }
            cps.push_back(cp);
        }
        std::u16string out = u"xn--";
        size_t b = 0;
        for (uint32_t cp : cps) {
            if (cp < 0x80) { out.push_back((char16_t)cp); b++; }
        }
        if (b > 0) out.push_back('-');
        size_t h = b, n = 128, delta = 0, bias = 72;
        auto enc_digit = [](uint32_t d) -> char16_t { return (char16_t)(d < 26 ? ('a' + d) : ('0' + (d - 26))); };
        while (h < cps.size()) {
            uint32_t m = 0xFFFFFFFFu;
            for (uint32_t cp : cps) if (cp >= n && cp < m) m = cp;
            if (m == 0xFFFFFFFFu) break;
            if ((uint64_t)(m - n) > (0x7FFFFFFFu - delta) / (h + 1)) return label;
            delta += (size_t)(m - n) * (h + 1);
            n = m;
            for (uint32_t cp : cps) {
                if (cp < n) {
                    if (++delta == 0) return label;
                } else if (cp == n) {
                    size_t q = delta;
                    for (size_t k = 36; ; k += 36) {
                        size_t t = (k <= bias) ? 1 : (k >= bias + 26 ? 26 : k - bias);
                        if (q < t) { out.push_back(enc_digit((uint32_t)q)); break; }
                        out.push_back(enc_digit((uint32_t)(t + ((q - t) % (36 - t)))));
                        q = (q - t) / (36 - t);
                    }
                    size_t ad = (h == b) ? (delta / 700) : (delta / 2);
                    ad += ad / (h + 1);
                    size_t ak = 0;
                    while (ad > 455) { ad /= 35; ak += 36; }
                    bias = ak + (36 * ad) / (ad + 38);
                    delta = 0;
                    h++;
                }
            }
            delta++;
            n++;
        }
        return out;
    }

    static std::u16string punycode_encode_host(const std::u16string &host)
    {
        bool any = false;
        for (char16_t c : host) if (c >= 0x80) { any = true; break; }
        if (!any) return host;
        std::u16string res;
        size_t pos = 0;
        while (pos <= host.size()) {
            size_t dot = host.find('.', pos);
            std::u16string lbl = (dot == std::u16string::npos) ? host.substr(pos) : host.substr(pos, dot - pos);
            if (pos > 0) res.push_back('.');
            res += punycode_encode_label(lbl);
            if (dot == std::u16string::npos) break;
            pos = dot + 1;
        }
        return res;
    }

    static bool valid_str_prop_flags(DWORD uriProp, DWORD dwFlags)
    {
        if (dwFlags == 0) return true;
        if (dwFlags & ~(Uri_DISPLAY_NO_FRAGMENT_ | Uri_PUNYCODE_IDN_HOST_ | Uri_DISPLAY_IDN_HOST_))
            return false;
        if (dwFlags & Uri_DISPLAY_NO_FRAGMENT_) {
            if (uriProp != Uri_PROPERTY_DISPLAY_URI_) return false;
            if (dwFlags & (Uri_PUNYCODE_IDN_HOST_ | Uri_DISPLAY_IDN_HOST_)) return false;
            return true;
        }
        /* Uri_PUNYCODE_IDN_HOST / Uri_DISPLAY_IDN_HOST are valid only on ABSOLUTE_URI, DOMAIN, HOST */
        if ((dwFlags & Uri_PUNYCODE_IDN_HOST_) && (dwFlags & Uri_DISPLAY_IDN_HOST_)) return false;
        return uriProp == Uri_PROPERTY_ABSOLUTE_URI_ || uriProp == Uri_PROPERTY_DOMAIN_ || uriProp == Uri_PROPERTY_HOST_;
    }

    std::u16string get_str_val(DWORD prop, DWORD dwFlags) const
    {
        if (prop == Uri_PROPERTY_DISPLAY_URI_ && (dwFlags & Uri_DISPLAY_NO_FRAGMENT_) && u_.has(Uri_PROPERTY_FRAGMENT_))
            return display_no_frag_;
        if ((dwFlags & (Uri_PUNYCODE_IDN_HOST_ | Uri_DISPLAY_IDN_HOST_)) && u_.has(Uri_PROPERTY_HOST_)) {
            const std::u16string &host = u_.str[Uri_PROPERTY_HOST_];
            std::u16string phost = punycode_encode_host(host);
            if (phost != host) {
                if (prop == Uri_PROPERTY_HOST_) return phost;
                if (prop == Uri_PROPERTY_DOMAIN_) return punycode_encode_host(u_.str[Uri_PROPERTY_DOMAIN_]);
                if (prop == Uri_PROPERTY_ABSOLUTE_URI_) {
                    std::u16string abs = u_.str[Uri_PROPERTY_ABSOLUTE_URI_];
                    size_t sl = abs.find(u"://");
                    if (sl != std::u16string::npos) {
                        size_t hpos = abs.find(host, sl + 3);
                        if (hpos != std::u16string::npos) {
                            abs.replace(hpos, host.size(), phost);
                            if ((dwFlags & Uri_PUNYCODE_IDN_HOST_) && u_.has(Uri_PROPERTY_USER_INFO_) && hpos == sl + 3) {
                                abs.insert(sl + 3, u_.str[Uri_PROPERTY_USER_INFO_] + u"@");
                            }
                        }
                    }
                    return abs;
                }
            }
        }
        return u_.str[prop];
    }

public:
    explicit UriObj(ParsedUri u)
    {
        set_parsed(std::move(u));
    }
    ~UriObj()
    {
        clear_raw();
        pthread_mutex_destroy(&raw_mu_);
    }
    const ParsedUri &parsed() const { return u_; }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_POINTER;
        HRESULT hr = qi(g, out, { &IID_IUri_, &IID_IUriPriv_ });
        if (hr == S_OK) return S_OK;
        if (g == IID_IPersist_ || g == IID_IPersistStream_)
            return tt::com_publish(out, static_cast<IPersistStream_um *>(&pstm_), this);
        if (g == IID_IMarshal_um)
            return tt::com_publish(out, static_cast<IMarshal_um *>(&marshal_), this);
        return tt_p2_web_uri_qi(this, static_cast<IUri_ *>(this), g, out);
    }

    HRESULT WINAPI GetPropertyBSTR(DWORD uriProp, BSTR *pbstrProperty, DWORD dwFlags) override
    {
        if (!pbstrProperty) return E_POINTER;
        if (!tt::com_clear(pbstrProperty)) return E_POINTER;
        /* a number property has no string: S_FALSE and "" for the zone and one the URI lacks (Win11: the port of
         * file:, javascript: and *: URIs), E_INVALIDARG otherwise */
        if (uriProp == Uri_PROPERTY_ZONE_ || (uriProp >= Uri_PROPERTY_HOST_TYPE_ && uriProp < Uri_PROPERTY_ZONE_ && !u_.has(uriProp))) {
            if (dwFlags != 0) return E_INVALIDARG_;
            BSTR empty = tt_SysAllocStringLen(nullptr, 0);
            if (!empty) return E_OUTOFMEMORY_;
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pbstrProperty), empty)) { tt_SysFreeString(empty); return E_POINTER; }
            return S_FALSE;
        }
        if (uriProp > Uri_PROPERTY_USER_NAME_) return E_INVALIDARG_;
        if (!valid_str_prop_flags(uriProp, dwFlags)) return E_INVALIDARG_;
        if (!u_.has(uriProp)) {
            BSTR empty = tt_SysAllocStringLen(nullptr, 0);
            if (!empty) return E_OUTOFMEMORY_;
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pbstrProperty), empty)) { tt_SysFreeString(empty); return E_POINTER; }
            return S_FALSE;
        }
        std::u16string val = get_str_val(uriProp, dwFlags);
        BSTR b = tt_alloc_bstr(val);
        if (!b) return E_OUTOFMEMORY_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pbstrProperty), b)) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }

    HRESULT WINAPI GetPropertyLength(DWORD uriProp, DWORD *pcchProperty, DWORD dwFlags) override
    {
        if (!pcchProperty) return E_INVALIDARG_;
        if (!tt_mem_writable(pcchProperty, sizeof(DWORD))) return E_POINTER;
        if (uriProp > Uri_PROPERTY_USER_NAME_) return E_INVALIDARG_;
        if (!valid_str_prop_flags(uriProp, dwFlags)) {
            if (!tt::com_poke_u32_ms(pcchProperty, 0u)) return E_POINTER;
            return E_INVALIDARG_;
        }
        if (!u_.has(uriProp)) {
            if (!tt::com_poke_u32_ms(pcchProperty, 0u)) return E_POINTER;
            return S_FALSE;
        }
        std::u16string val = get_str_val(uriProp, dwFlags);
        return tt::com_poke_u32_ms(pcchProperty, (DWORD)val.size()) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI GetPropertyDWORD(DWORD uriProp, DWORD *pdwProperty, DWORD dwFlags) override
    {
        if (!pdwProperty) return E_INVALIDARG_;
        if (!tt::com_poke_u32_ms(pdwProperty, 0u)) return E_POINTER;
        if (uriProp < Uri_PROPERTY_HOST_TYPE_ || uriProp > Uri_PROPERTY_ZONE_ || dwFlags != 0) return E_INVALIDARG_;
        if (uriProp == Uri_PROPERTY_ZONE_) {
            /* Win11 26100 parity (urlmon:uri): default IUri::GetPropertyDWORD(Uri_PROPERTY_ZONE) returns E_NOTIMPL + URLZONE_INVALID. */
            if (!tt::com_poke_u32_ms(pdwProperty, (DWORD)-1)) return E_POINTER;
            return E_NOTIMPL;
        }
        if (!u_.has(uriProp)) return S_FALSE;
        return tt::com_poke_u32_ms(pdwProperty, u_.dw[uriProp - 15]) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI HasProperty(DWORD uriProp, BOOL *pfHasProperty) override
    {
        if (!pfHasProperty) return E_INVALIDARG_;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfHasProperty), u_.has(uriProp) ? 1u : 0u) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI GetAbsoluteUri(BSTR *out) override { return GetPropertyBSTR(Uri_PROPERTY_ABSOLUTE_URI_, out, 0); }
    HRESULT WINAPI GetAuthority(BSTR *out) override { return GetPropertyBSTR(Uri_PROPERTY_AUTHORITY_, out, 0); }
    HRESULT WINAPI GetDisplayUri(BSTR *out) override { return GetPropertyBSTR(Uri_PROPERTY_DISPLAY_URI_, out, 0); }
    HRESULT WINAPI GetDomain(BSTR *out) override { return GetPropertyBSTR(Uri_PROPERTY_DOMAIN_, out, 0); }
    HRESULT WINAPI GetExtension(BSTR *out) override { return GetPropertyBSTR(Uri_PROPERTY_EXTENSION_, out, 0); }
    HRESULT WINAPI GetFragment(BSTR *out) override { return GetPropertyBSTR(Uri_PROPERTY_FRAGMENT_, out, 0); }
    HRESULT WINAPI GetHost(BSTR *out) override { return GetPropertyBSTR(Uri_PROPERTY_HOST_, out, 0); }
    HRESULT WINAPI GetPassword(BSTR *out) override { return GetPropertyBSTR(Uri_PROPERTY_PASSWORD_, out, 0); }
    HRESULT WINAPI GetPath(BSTR *out) override { return GetPropertyBSTR(Uri_PROPERTY_PATH_, out, 0); }
    HRESULT WINAPI GetPathAndQuery(BSTR *out) override { return GetPropertyBSTR(Uri_PROPERTY_PATH_AND_QUERY_, out, 0); }
    HRESULT WINAPI GetQuery(BSTR *out) override { return GetPropertyBSTR(Uri_PROPERTY_QUERY_, out, 0); }
    HRESULT WINAPI GetRawUri(BSTR *out) override { return GetPropertyBSTR(Uri_PROPERTY_RAW_URI_, out, 0); }
    HRESULT WINAPI GetSchemeName(BSTR *out) override { return GetPropertyBSTR(Uri_PROPERTY_SCHEME_NAME_, out, 0); }
    HRESULT WINAPI GetUserInfo(BSTR *out) override { return GetPropertyBSTR(Uri_PROPERTY_USER_INFO_, out, 0); }
    HRESULT WINAPI GetUserName(BSTR *out) override { return GetPropertyBSTR(Uri_PROPERTY_USER_NAME_, out, 0); }
    HRESULT WINAPI GetHostType(DWORD *out) override { return GetPropertyDWORD(Uri_PROPERTY_HOST_TYPE_, out, 0); }
    HRESULT WINAPI GetPort(DWORD *out) override { return GetPropertyDWORD(Uri_PROPERTY_PORT_, out, 0); }
    HRESULT WINAPI GetScheme(DWORD *out) override { return GetPropertyDWORD(Uri_PROPERTY_SCHEME_, out, 0); }
    HRESULT WINAPI GetZone(DWORD *out) override { return GetPropertyDWORD(Uri_PROPERTY_ZONE_, out, 0); }

    HRESULT WINAPI GetProperties(DWORD *pdwFlags) override
    {
        if (!pdwFlags) return E_INVALIDARG_;
        return tt::com_poke_u32_ms(pdwFlags, u_.prop_mask) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI IsEqual(IUri_ *pUri, BOOL *pfEqual) override
    {
        if (!pfEqual || !tt_mem_writable(pfEqual, sizeof(BOOL))) return E_POINTER;
        BOOL eq = FALSE;
        if (!pUri) return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfEqual), 0u) ? S_OK : E_POINTER;
        if (pUri == static_cast<IUri_ *>(this)) return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfEqual), 1u) ? S_OK : E_POINTER;
        if (!tt_probe_com_slots(pUri, { 7, 9, 18, 24 }, true)) return E_INVALIDARG_;

        tt::SelfPin<IUri_> self_pin(this);

        /* Canonicalize both URIs to default canonical form for Win11 IsEqual parity
         * (handles NO_CANONICALIZE, FILE_USE_DOS_PATH, default port, and file: case insensitivity). */
        auto canon_str = [](IUri_ *u_if, DWORD &scheme_out, bool guest) -> std::pair<bool, std::u16string> {
            scheme_out = URL_SCHEME_UNKNOWN_;
            if (guest) { tt::AppCall app; u_if->GetScheme(&scheme_out); }
            else u_if->GetScheme(&scheme_out);
            BSTR raw = nullptr;
            HRESULT hr = E_FAIL_;
            if (guest) { tt::AppCall app; hr = u_if->GetRawUri(&raw); }
            else hr = u_if->GetRawUri(&raw);
            if (hr == S_OK && raw) {
                std::u16string s;
                bool ok = read_guest_bstr_um(raw, s);
                free_guest_bstr_um(raw);
                if (ok) {
                    ParsedUri cp;
                    if (SUCCEEDED(parse_uri(s, Uri_CREATE_CANONICALIZE_ | Uri_CREATE_ALLOW_RELATIVE_ | Uri_CREATE_ALLOW_IMPLICIT_FILE_SCHEME_, cp))) {
                        if (cp.has(Uri_PROPERTY_SCHEME_)) scheme_out = cp.dw[Uri_PROPERTY_SCHEME_ - 15];
                        if (cp.has(Uri_PROPERTY_ABSOLUTE_URI_)) return { true, cp.str[Uri_PROPERTY_ABSOLUTE_URI_] };
                        if (cp.has(Uri_PROPERTY_DISPLAY_URI_)) return { true, cp.str[Uri_PROPERTY_DISPLAY_URI_] };
                    }
                }
            } else if (raw) {
                free_guest_bstr_um(raw);
            }
            BSTR b = nullptr;
            hr = E_FAIL_;
            if (guest) { tt::AppCall app; hr = u_if->GetAbsoluteUri(&b); }
            else hr = u_if->GetAbsoluteUri(&b);
            if (hr == S_OK && b) {
                std::u16string s;
                bool ok = read_guest_bstr_um(b, s);
                free_guest_bstr_um(b);
                if (ok) return { true, std::move(s) };
            } else if (b) {
                free_guest_bstr_um(b);
            }
            b = nullptr;
            hr = E_FAIL_;
            if (guest) { tt::AppCall app; hr = u_if->GetDisplayUri(&b); }
            else hr = u_if->GetDisplayUri(&b);
            if (hr == S_OK && b) {
                std::u16string s;
                bool ok = read_guest_bstr_um(b, s);
                free_guest_bstr_um(b);
                if (ok) return { true, std::move(s) };
            } else if (b) {
                free_guest_bstr_um(b);
            }
            return { false, {} };
        };
        /* Call guest pUri first while no host std::u16string is live on the stack across AppCall */
        DWORD sa = URL_SCHEME_UNKNOWN_, sb = URL_SCHEME_UNKNOWN_;
        auto cb = canon_str(pUri, sb, true);
        auto ca = canon_str(static_cast<IUri_ *>(this), sa, false);
        if (ca.first && cb.first) {
            if (sa == URL_SCHEME_FILE_ && sb == URL_SCHEME_FILE_)
                eq = (tt_u16_ascii_lower(ca.second) == tt_u16_ascii_lower(cb.second)) ? TRUE : FALSE;
            else
                eq = (ca.second == cb.second) ? TRUE : FALSE;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfEqual), (uint32_t)eq) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI GetPropertyRaw(DWORD uriProp, const WCHAR **ppwzProperty, DWORD *pcchProperty, DWORD dwFlags) override
    {
        if ((ppwzProperty && !tt_mem_writable(ppwzProperty, sizeof(*ppwzProperty))) ||
            (pcchProperty && !tt_mem_writable(pcchProperty, sizeof(*pcchProperty))))
            return E_POINTER;
        if (ppwzProperty && !tt::com_clear(const_cast<WCHAR **>(ppwzProperty))) return E_POINTER;
        if (pcchProperty && !tt::com_poke_u32_ms(pcchProperty, 0u)) return E_POINTER;
        if (!ppwzProperty || !pcchProperty) return E_POINTER;
        if (uriProp > Uri_PROPERTY_USER_NAME_) return E_INVALIDARG_;
        if (uriProp != Uri_PROPERTY_DISPLAY_URI_ && dwFlags != 0) return E_INVALIDARG_;
        if (!u_.has(uriProp)) return S_FALSE;
        const bool no_frag = (uriProp == Uri_PROPERTY_DISPLAY_URI_ && (dwFlags & Uri_DISPLAY_NO_FRAGMENT_) &&
                              u_.has(Uri_PROPERTY_FRAGMENT_));
        const std::u16string &s = no_frag ? display_no_frag_ : u_.str[uriProp];
        WCHAR *raw = get_raw_str(no_frag ? (size_t)(Uri_PROPERTY_USER_NAME_ + 1) : (size_t)uriProp, s);
        if (!raw) return E_OUTOFMEMORY_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(const_cast<WCHAR **>(ppwzProperty)), raw) ||
            !tt::com_poke_u32_ms(pcchProperty, (DWORD)s.size()))
            return E_POINTER;
        return S_OK;
    }

    HRESULT WINAPI GetPropertyLengthRaw(DWORD uriProp, DWORD *pcchProperty, DWORD dwFlags) override
    {
        return GetPropertyLength(uriProp, pcchProperty, dwFlags);
    }

    HRESULT WINAPI GetPropertyDWORDPriv(DWORD uriProp, DWORD *pdwProperty, DWORD dwFlags) override
    {
        return GetPropertyDWORD(uriProp, pdwProperty, dwFlags);
    }

    HRESULT WINAPI GetPropertiesEffect(DWORD *pdwFlags) override
    {
        return GetProperties(pdwFlags);
    }

    HRESULT WINAPI GetDomainName(const WCHAR **ppwzDomain, DWORD *pcchDomain) override
    {
        return GetPropertyRaw(Uri_PROPERTY_DOMAIN_, ppwzDomain, pcchDomain, 0);
    }

    HRESULT WINAPI GetHash(DWORD *pdwHash) override
    {
        if (!pdwHash || !tt_mem_writable(pdwHash, sizeof(DWORD))) return E_POINTER;
        const std::u16string &s = u_.has(Uri_PROPERTY_ABSOLUTE_URI_) ? u_.str[Uri_PROPERTY_ABSOLUTE_URI_]
                                                                     : u_.str[Uri_PROPERTY_DISPLAY_URI_];
        DWORD h = TT_FNV1A_32_OFFSET;
        for (char16_t c : s) {
            h ^= (DWORD)c;
            h *= TT_FNV1A_32_PRIME;
        }
        return tt::com_poke_u32_ms(pdwHash, h) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI GetCreateFlags(DWORD *pdwCreateFlags) override
    {
        if (!pdwCreateFlags) return E_POINTER;
        return tt::com_poke_u32_ms(pdwCreateFlags, u_.flags) ? S_OK : E_POINTER;
    }
};

/* Helper: extract a string property from any IUri */
static bool com_vtbl_ok(const void *obj, size_t nslots)
{
    return tt_probe_com_iface(obj, nslots, true);
}

bool iuri_get_str(IUri_ *uri, DWORD prop, std::u16string &out)
{
    if (!tt_probe_com_slots(uri, { 3 }, true)) { out.clear(); return false; }
    BSTR b = nullptr;
    HRESULT hr = E_FAIL_;
    { tt::AppCall app; hr = uri->GetPropertyBSTR(prop, &b, 0); }
    if (hr == S_OK && b) {
        bool ok = read_guest_bstr_um(b, out);
        free_guest_bstr_um(b);
        return ok;
    }
    if (b) free_guest_bstr_um(b);
    out.clear();
    return false;
}

class UriBuilderObj final : public tt::Com<UriBuilderObj, IUriBuilder_> {
    struct Fields {
        bool has_scheme = false, has_host = false, has_port = false, has_user = false,
             has_pass = false, has_path = false, has_query = false, has_frag = false;
        bool has_orig_flags = false;
        std::u16string scheme, host, user, pass, path, query, frag;
        DWORD port = 0, orig_flags = 0;
    };

    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    ComSlot<IUri_> base_;
    bool has_scheme_ = false, has_host_ = false, has_port_ = false, has_user_ = false,
         has_pass_ = false, has_path_ = false, has_query_ = false, has_frag_ = false;
    bool has_orig_flags_ = false;
    BOOL has_port_val_ = FALSE;
    bool modified_ = false;
    std::u16string scheme_, host_, user_, pass_, path_, query_, frag_;
    DWORD port_ = 0, orig_flags_ = 0;

    static Fields extract_fields(IUri_ *uri)
    {
        /* on the heap under an UnwindUndo: an IUri that raises leaves no strings behind */
        Fields *fp = new (std::nothrow) Fields();
        if (!fp) return Fields();
        tt::UnwindUndo f_u(fp, [](void *p) { delete static_cast<Fields *>(p); });
        Fields &f = *fp;
        if (uri) {
            f.has_scheme = iuri_get_str(uri, Uri_PROPERTY_SCHEME_NAME_, f.scheme);
            f.has_host = iuri_get_str(uri, Uri_PROPERTY_HOST_, f.host);
            f.has_user = iuri_get_str(uri, Uri_PROPERTY_USER_NAME_, f.user);
            f.has_pass = iuri_get_str(uri, Uri_PROPERTY_PASSWORD_, f.pass);
            f.has_path = iuri_get_str(uri, Uri_PROPERTY_PATH_, f.path);
            f.has_query = iuri_get_str(uri, Uri_PROPERTY_QUERY_, f.query);
            f.has_frag = iuri_get_str(uri, Uri_PROPERTY_FRAGMENT_, f.frag);
            BOOL bport = FALSE;
            HRESULT hphr = E_FAIL_;
            if (tt_probe_com_slots(uri, { 6, 23, 24 }, true)) { tt::AppCall app; hphr = uri->HasProperty(Uri_PROPERTY_PORT_, &bport); }   /* GetPort, GetScheme below */
            if (SUCCEEDED(hphr) && bport) {
                DWORD p = 0;
                HRESULT gphr;
                { tt::AppCall app; gphr = uri->GetPort(&p); }
                if (gphr == S_OK) {
                    DWORD sid = URL_SCHEME_UNKNOWN_, def_p = 0;
                    { tt::AppCall app; uri->GetScheme(&sid); }
                    bool explicit_p = true;
                    if (default_port_for_scheme(sid, &def_p) && p == def_p) {
                        std::u16string auth;
                        explicit_p = false;
                        if (iuri_get_str(uri, Uri_PROPERTY_AUTHORITY_, auth)) {
                            size_t at = auth.rfind('@');
                            std::u16string hp = (at != std::u16string::npos) ? auth.substr(at + 1) : auth;
                            size_t rb = hp.rfind(']');
                            size_t col = hp.rfind(':');
                            if (col != std::u16string::npos && (rb == std::u16string::npos || col > rb))
                                explicit_p = true;
                        }
                    }
                    f.port = p;
                    if (explicit_p) f.has_port = true;
                }
            }
            IUriPriv_ *priv = nullptr;
            HRESULT qhr = um_qi_local(uri, IID_IUriPriv_, &priv);
            if (SUCCEEDED(qhr) && priv) {
                tt::CallRefs refs;
                refs.hold(priv, um_rel_unk);
                DWORD cf = 0;
                if (tt_probe_com_slots(priv, { 34 }, false)) {
                    HRESULT cfhr;
                    { tt::AppCall app; cfhr = priv->GetCreateFlags(&cf); }
                    if (SUCCEEDED(cfhr)) { f.has_orig_flags = true; f.orig_flags = cf; }
                }
            }
        }
        Fields out = std::move(f);
        f_u.end();
        delete fp;
        return out;
    }

    void apply_fields_locked(Fields &&f)
    {
        has_scheme_ = f.has_scheme; scheme_ = std::move(f.scheme);
        has_host_ = f.has_host; host_ = std::move(f.host);
        has_port_ = f.has_port; has_port_val_ = f.has_port ? TRUE : FALSE; port_ = f.port;
        has_user_ = f.has_user; user_ = std::move(f.user);
        has_pass_ = f.has_pass; pass_ = std::move(f.pass);
        has_path_ = f.has_path; path_ = std::move(f.path);
        has_query_ = f.has_query; query_ = std::move(f.query);
        has_frag_ = f.has_frag; frag_ = std::move(f.frag);
        has_orig_flags_ = f.has_orig_flags; orig_flags_ = f.orig_flags;
        modified_ = false;
    }

    HRESULT get_field(bool has, const std::u16string &val, DWORD *pcch, const WCHAR **ppwz)
    {
        if (!pcch || !ppwz) {
            if (pcch && tt_mem_writable(pcch, sizeof(DWORD))) (void)tt::com_poke_u32_ms(pcch, 0u);
            if (ppwz && tt_mem_writable(ppwz, sizeof(const WCHAR *))) (void)tt::com_clear(const_cast<WCHAR **>(ppwz));
            return E_POINTER;
        }
        if (!tt_mem_writable(pcch, sizeof(DWORD)) || !tt_mem_writable(ppwz, sizeof(const WCHAR *)))
            return E_POINTER;
        if (!has) {
            if (!tt::com_poke_u32_ms(pcch, 0u) || !tt::com_clear(const_cast<WCHAR **>(ppwz))) return E_POINTER;
            return S_FALSE;
        }
        if (!tt::com_poke_u32_ms(pcch, (DWORD)val.size()) ||
            !tt::com_poke_ptr_ms(reinterpret_cast<void **>(const_cast<WCHAR **>(ppwz)), const_cast<WCHAR *>(reinterpret_cast<const WCHAR *>(val.c_str()))))
            return E_POINTER;
        return S_OK;
    }

public:
    explicit UriBuilderObj(ComSlot<IUri_> base, Fields f) : base_(std::move(base))
    {
        if (base_) apply_fields_locked(std::move(f));
    }
    static UriBuilderObj *create(IUri_ *base)
    {
        ComPin<IUri_> pin;
        if (base) {
            pin.hold(tt::ComBoxNode<IUri_>::retain(base));
            if (!pin) return nullptr;
        }
        Fields f = pin ? extract_fields(pin.get()) : Fields{};
        return new (std::nothrow) UriBuilderObj(ComSlot<IUri_>(pin.take()), std::move(f));
    }
    ~UriBuilderObj()
    {
        base_.reset();
        pthread_mutex_destroy(&lock_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IUriBuilder_ }); }

    HRESULT WINAPI CreateUriSimple(DWORD dwAllowEncodingPropertyMask, ULONG_PTR dwReserved, IUri_ **ppIUri) override
    {
        return CreateUriWithFlags(Uri_CREATE_CANONICALIZE_, UriBuilder_USE_ORIGINAL_FLAGS_, dwAllowEncodingPropertyMask, dwReserved, ppIUri);
    }

    HRESULT WINAPI CreateUri(DWORD dwCreateFlags, DWORD dwAllowEncodingPropertyMask, ULONG_PTR dwReserved, IUri_ **ppIUri) override
    {
        if (dwCreateFlags == (DWORD)-1)
            return CreateUriWithFlags(Uri_CREATE_CANONICALIZE_, UriBuilder_USE_ORIGINAL_FLAGS_, dwAllowEncodingPropertyMask, dwReserved, ppIUri);
        return CreateUriWithFlags(dwCreateFlags, 0, dwAllowEncodingPropertyMask, dwReserved, ppIUri);
    }

    HRESULT WINAPI CreateUriWithFlags(DWORD dwCreateFlags, DWORD dwUriBuilderFlags, DWORD dwAllowEncodingPropertyMask,
                                      ULONG_PTR dwReserved, IUri_ **ppIUri) override
    {
        if (!ppIUri) return E_POINTER;
        if (!zero_out(ppIUri)) return E_POINTER;
        if (dwReserved != 0) return E_INVALIDARG_;

        ComPin<IUri_> keep;
        pthread_mutex_lock(&lock_);
        bool reuse_base = !modified_ && base_ &&
            ((dwUriBuilderFlags & UriBuilder_USE_ORIGINAL_FLAGS_) ||
             (has_orig_flags_ && normalize_uri_create_flags(dwCreateFlags) == orig_flags_));
        if (reuse_base) {
            keep.hold(base_.pin_node());
            pthread_mutex_unlock(&lock_);
            if (!tt_probe_com_slots(keep.get(), { 1 }, false)) return E_FAIL_;
            { tt::AppCall app; keep->AddRef(); }
            return tt::com_publish_guest_owned(ppIUri, keep.get());
        }
        if (dwAllowEncodingPropertyMask != 0) {
            /* Win11 26100 parity (wave_1296, urlmon:uri): IUriBuilder rejects non-zero dwAllowEncodingPropertyMask with E_NOTIMPL. */
            pthread_mutex_unlock(&lock_);
            return E_NOTIMPL;
        }
        bool hs = has_scheme_, hh = has_host_, hp = has_port_, hu = has_user_, hpw = has_pass_, hpa = has_path_, hq = has_query_, hf = has_frag_;
        std::u16string s = scheme_, h = host_, u = user_, pw = pass_, pa = path_, q = query_, f = frag_;
        DWORD port = port_;
        DWORD eff_flags = ((dwUriBuilderFlags & UriBuilder_USE_ORIGINAL_FLAGS_) && has_orig_flags_) ? orig_flags_ : dwCreateFlags;
        pthread_mutex_unlock(&lock_);

        DWORD flags = eff_flags;
        DWORD sid = hs ? scheme_id_from_name(tt_u16_ascii_lower(s)) : URL_SCHEME_UNKNOWN_;
        if (!hs && !(flags & Uri_CREATE_ALLOW_RELATIVE_)) return INET_E_INVALID_URL_;
        if (hs) {
            bool ok_sc = (s == u"*");
            if (!ok_sc && !s.empty() && (is_ascii_alpha(s[0]) || is_ascii_digit(s[0]))) {
                ok_sc = true;
                for (size_t i = 1; i < s.size(); i++) {
                    char16_t c = s[i];
                    if (!is_ascii_alpha(c) && !is_ascii_digit(c) && c != '+' && c != '-' && c != '.') { ok_sc = false; break; }
                }
            }
            if (!ok_sc) return INET_E_INVALID_URL_;
        }
        if (hs && sid == URL_SCHEME_FILE_ && (hu || hpw)) return INET_E_INVALID_URL_;
        if (hu && u.find_first_of(u":@/?#") != std::u16string::npos) return INET_E_INVALID_URL_;
        if (hpw && pw.find_first_of(u"@/?#") != std::u16string::npos) return INET_E_INVALID_URL_;
        if (hh && h.find_first_of(u"/?#") != std::u16string::npos) return INET_E_INVALID_URL_;
        if (hpa && pa.find_first_of(u"?#") != std::u16string::npos) return INET_E_INVALID_URL_;
        if (hq && q.find('#') != std::u16string::npos) return INET_E_INVALID_URL_;

        std::u16string out;
        if (hs) {
            out += s;
            out.push_back(':');
        }
        bool use_slashes = hh || (hs && (sid == URL_SCHEME_FILE_ || is_hierarchical_known_scheme(sid)));
        if (use_slashes) {
            out += u"//";
            if (hu || hpw) {
                if (hu) out += u;
                if (hpw) { out.push_back(':'); out += pw; }
                out.push_back('@');
            }
            if (hh) {
                if (classify_host(h) == Uri_HOST_IPV6_ && !h.empty() && h.front() != '[') {
                    out.push_back('['); out += h; out.push_back(']');
                } else {
                    out += h;
                }
            }
            DWORD def_port = 0;
            bool has_def_port = hs && default_port_for_scheme(sid, &def_port);
            bool omit_def_port = has_def_port && port == def_port && (eff_flags & Uri_CREATE_NO_CANONICALIZE_) == 0;
            if (hp && hh && !omit_def_port) {
                out.push_back(':');
                out += tt_ascii_to_u16(std::to_string(port).c_str());
            }
        } else if (hu || hpw) {
            if (hu) out += u;
            if (hpw) { out.push_back(':'); out += pw; }
            out.push_back('@');
        }
        if (hpa && !pa.empty()) {
            if (hs && sid == URL_SCHEME_FILE_) {
                pa = normalize_file_uri_path(hh ? h : std::u16string(), pa);
            }
            if (use_slashes && pa[0] != '/' && pa[0] != '\\') out.push_back('/');
            out += pa;
        } else if (use_slashes && hh && sid != URL_SCHEME_FILE_) {
            out.push_back('/');
        }
        if (hq) {
            if (q.empty() || q[0] != '?') out.push_back('?');
            out += q;
        }
        if (hf) {
            if (f.empty() || f[0] != '#') out.push_back('#');
            out += f;
        }

        unsigned hints = PARSE_URI_FROM_BUILDER_;
        if (!hs) hints |= PARSE_URI_NO_SCHEME_;
        if (!use_slashes && (hu || hpw)) hints |= PARSE_URI_REL_USERINFO_;
        if (hf) hints |= PARSE_URI_BUILDER_FRAG_;
        if (hh) hints |= PARSE_URI_HAS_HOST_;
        ParsedUri pu;
        HRESULT hr = parse_uri(out, flags, pu, hints);
        if (FAILED(hr)) return hr;
        auto *obj = new (std::nothrow) UriObj(std::move(pu));
        return tt::com_publish_owned(ppIUri, static_cast<IUri_ *>(obj), obj);
    }

    HRESULT WINAPI GetIUri(IUri_ **ppIUri) override
    {
        if (!ppIUri) return E_POINTER;
        if (!zero_out(ppIUri)) return E_POINTER;
        ComPin<IUri_> keep;
        pthread_mutex_lock(&lock_);
        keep.hold(base_.pin_node());
        pthread_mutex_unlock(&lock_);
        if (keep) {
            if (!tt_probe_com_slots(keep.get(), { 1 }, false)) return E_FAIL_;
            tt::AppCall app;
            keep->AddRef();
        }
        return tt::com_publish_guest_owned(ppIUri, keep.get());
    }

    HRESULT WINAPI SetIUri(IUri_ *pIUri) override
    {
        if (pIUri && !com_vtbl_ok(pIUri, 25)) return E_INVALIDARG_;
        pthread_mutex_lock(&lock_);
        if (pIUri == base_.get()) {
            pthread_mutex_unlock(&lock_);
            return S_OK;
        }
        pthread_mutex_unlock(&lock_);
        ComPin<IUri_> next(tt::ComBoxNode<IUri_>::retain(pIUri));
        if (pIUri && !next) return E_OUTOFMEMORY_;
        Fields f = extract_fields(next.get());
        ComPin<IUri_> old;
        pthread_mutex_lock(&lock_);
        old.hold(base_.take_node());
        base_.set_node(next.take());
        apply_fields_locked(std::move(f));
        pthread_mutex_unlock(&lock_);
        old.reset();
        return S_OK;
    }

    HRESULT WINAPI GetFragment(DWORD *pcch, const WCHAR **ppwz) override
    {
        pthread_mutex_lock(&lock_);
        HRESULT hr = get_field(has_frag_, frag_, pcch, ppwz);
        pthread_mutex_unlock(&lock_);
        return hr;
    }
    HRESULT WINAPI GetHost(DWORD *pcch, const WCHAR **ppwz) override
    {
        pthread_mutex_lock(&lock_);
        HRESULT hr = get_field(has_host_, host_, pcch, ppwz);
        pthread_mutex_unlock(&lock_);
        return hr;
    }
    HRESULT WINAPI GetPassword(DWORD *pcch, const WCHAR **ppwz) override
    {
        pthread_mutex_lock(&lock_);
        HRESULT hr = get_field(has_pass_, pass_, pcch, ppwz);
        pthread_mutex_unlock(&lock_);
        return hr;
    }
    HRESULT WINAPI GetPath(DWORD *pcch, const WCHAR **ppwz) override
    {
        pthread_mutex_lock(&lock_);
        HRESULT hr = get_field(has_path_, path_, pcch, ppwz);
        pthread_mutex_unlock(&lock_);
        return hr;
    }
    HRESULT WINAPI GetPort(BOOL *pfHasPort, DWORD *pdwPort) override
    {
        if (!pfHasPort || !pdwPort) {
            if (pfHasPort && tt_mem_writable(pfHasPort, sizeof(BOOL))) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfHasPort), 0u);
            if (pdwPort && tt_mem_writable(pdwPort, sizeof(DWORD))) (void)tt::com_poke_u32_ms(pdwPort, 0u);
            return E_POINTER;
        }
        if (!tt_mem_writable(pfHasPort, sizeof(BOOL)) || !tt_mem_writable(pdwPort, sizeof(DWORD)))
            return E_POINTER;
        pthread_mutex_lock(&lock_);
        BOOL hp = has_port_val_;
        DWORD pv = port_;
        pthread_mutex_unlock(&lock_);
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfHasPort), (uint32_t)hp) ||
            !tt::com_poke_u32_ms(pdwPort, pv))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetQuery(DWORD *pcch, const WCHAR **ppwz) override
    {
        pthread_mutex_lock(&lock_);
        HRESULT hr = get_field(has_query_, query_, pcch, ppwz);
        pthread_mutex_unlock(&lock_);
        return hr;
    }
    HRESULT WINAPI GetSchemeName(DWORD *pcch, const WCHAR **ppwz) override
    {
        pthread_mutex_lock(&lock_);
        HRESULT hr = get_field(has_scheme_, scheme_, pcch, ppwz);
        pthread_mutex_unlock(&lock_);
        return hr;
    }
    HRESULT WINAPI GetUserName(DWORD *pcch, const WCHAR **ppwz) override
    {
        pthread_mutex_lock(&lock_);
        HRESULT hr = get_field(has_user_, user_, pcch, ppwz);
        pthread_mutex_unlock(&lock_);
        return hr;
    }

    HRESULT WINAPI SetFragment(const WCHAR *pwzNewValue) override
    {
        std::u16string v;
        if (pwzNewValue && !read_guest_wstr(pwzNewValue, v)) return E_INVALIDARG_;
        if (pwzNewValue && (v.empty() || v[0] != '#')) v.insert(v.begin(), '#');
        pthread_mutex_lock(&lock_);
        has_frag_ = (pwzNewValue != nullptr);
        frag_ = std::move(v);
        modified_ = true;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI SetHost(const WCHAR *pwzNewValue) override
    {
        std::u16string v;
        if (!pwzNewValue || !read_guest_wstr(pwzNewValue, v)) return E_INVALIDARG_;
        pthread_mutex_lock(&lock_);
        has_host_ = true;
        host_ = std::move(v);
        modified_ = true;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI SetPassword(const WCHAR *pwzNewValue) override
    {
        std::u16string v;
        if (pwzNewValue && !read_guest_wstr(pwzNewValue, v)) return E_INVALIDARG_;
        pthread_mutex_lock(&lock_);
        has_pass_ = (pwzNewValue != nullptr);
        pass_ = std::move(v);
        modified_ = true;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI SetPath(const WCHAR *pwzNewValue) override
    {
        std::u16string v;
        if (pwzNewValue && !read_guest_wstr(pwzNewValue, v)) return E_INVALIDARG_;
        pthread_mutex_lock(&lock_);
        has_path_ = (pwzNewValue != nullptr);
        path_ = std::move(v);
        modified_ = true;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI SetPort(BOOL fHasPort, DWORD dwNewValue) override
    {
        pthread_mutex_lock(&lock_);
        has_port_ = (fHasPort != FALSE);
        has_port_val_ = fHasPort;
        port_ = dwNewValue;
        modified_ = true;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI SetQuery(const WCHAR *pwzNewValue) override
    {
        std::u16string v;
        if (pwzNewValue && !read_guest_wstr(pwzNewValue, v)) return E_INVALIDARG_;
        if (pwzNewValue && (v.empty() || v[0] != '?')) v.insert(v.begin(), '?');
        pthread_mutex_lock(&lock_);
        has_query_ = (pwzNewValue != nullptr);
        query_ = std::move(v);
        modified_ = true;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI SetSchemeName(const WCHAR *pwzNewValue) override
    {
        std::u16string v;
        if (!pwzNewValue || !read_guest_wstr(pwzNewValue, v) || v.empty()) return E_INVALIDARG_;
        pthread_mutex_lock(&lock_);
        has_scheme_ = true;
        scheme_ = std::move(v);
        modified_ = true;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI SetUserName(const WCHAR *pwzNewValue) override
    {
        std::u16string v;
        if (pwzNewValue && !read_guest_wstr(pwzNewValue, v)) return E_INVALIDARG_;
        pthread_mutex_lock(&lock_);
        has_user_ = (pwzNewValue != nullptr);
        user_ = std::move(v);
        modified_ = true;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI RemoveProperties(DWORD dwPropertyMask) override
    {
        /* Valid mask: all properties in [0..18] except ABSOLUTE_URI, DISPLAY_URI, RAW_URI, SCHEME_NAME, HOST_TYPE, SCHEME, ZONE. */
        if (dwPropertyMask & ~0x000167FAu) return E_INVALIDARG_;
        pthread_mutex_lock(&lock_);
        if (dwPropertyMask & (1u << Uri_PROPERTY_HOST_)) { has_host_ = false; host_.clear(); modified_ = true; }
        if (dwPropertyMask & (1u << Uri_PROPERTY_PORT_)) { has_port_ = false; has_port_val_ = FALSE; port_ = 0; modified_ = true; }
        if (dwPropertyMask & (1u << Uri_PROPERTY_USER_NAME_)) { has_user_ = false; user_.clear(); modified_ = true; }
        if (dwPropertyMask & (1u << Uri_PROPERTY_PASSWORD_)) { has_pass_ = false; pass_.clear(); modified_ = true; }
        if (dwPropertyMask & (1u << Uri_PROPERTY_PATH_)) { has_path_ = false; path_.clear(); modified_ = true; }
        if (dwPropertyMask & (1u << Uri_PROPERTY_QUERY_)) { has_query_ = false; query_.clear(); modified_ = true; }
        if (dwPropertyMask & (1u << Uri_PROPERTY_FRAGMENT_)) { has_frag_ = false; frag_.clear(); modified_ = true; }
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI HasBeenModified(BOOL *pfModified) override
    {
        if (!pfModified || !tt_mem_writable(pfModified, sizeof(BOOL))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        BOOL m = modified_ ? TRUE : FALSE;
        pthread_mutex_unlock(&lock_);
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfModified), (uint32_t)m) ? S_OK : E_POINTER;
    }
};

/* ================================================================== StringEnum, SecurityManager, ZoneManager, InternetSession */

class StringEnum final : public tt::Com<StringEnum, IEnumString_um> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::u16string> items_;
    size_t pos_ = 0;
public:
    StringEnum(std::vector<std::u16string> items, size_t pos = 0) : items_(std::move(items)), pos_(pos) {}
    ~StringEnum() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumString_um }); }
    HRESULT WINAPI Next(ULONG celt, WCHAR **rgelt, ULONG *fetched) override
    {
        if (fetched && !tt_mem_writable(fetched, sizeof(ULONG))) return E_POINTER;
        if (celt == 0) {
            if (fetched && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(fetched), 0u)) return E_POINTER;
            return S_OK;
        }
        if (!rgelt) {
            if (fetched && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(fetched), 0u)) return E_POINTER;
            return E_POINTER;
        }
        if (celt > 1 && !fetched) return E_INVALIDARG_;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)celt, sizeof(WCHAR *), &bytes) || !tt_mem_writable(rgelt, bytes))
            return E_POINTER;
        if (fetched && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(fetched), 0u)) return E_POINTER;

        pthread_mutex_lock(&lock_);
        size_t start_pos = pos_;
        size_t rem = items_.size() - pos_;
        size_t take = (size_t)celt < rem ? (size_t)celt : rem;
        pos_ += take;
        pthread_mutex_unlock(&lock_);

        std::vector<WCHAR *> tmp;
        if (take && !tt::try_vec_grow(tmp, take)) {
            pthread_mutex_lock(&lock_);
            if (pos_ == start_pos + take) pos_ = start_pos;
            pthread_mutex_unlock(&lock_);
            return E_OUTOFMEMORY_;
        }
        for (size_t i = 0; i < take; i++) {
            const auto &s = items_[start_pos + i];
            WCHAR *p = tt_co_wcsdup_alloc((const WCHAR *)s.c_str());
            if (!p) {
                for (WCHAR *q : tmp) tt_CoTaskMemFree(q);
                pthread_mutex_lock(&lock_);
                if (pos_ == start_pos + take) pos_ = start_pos;
                pthread_mutex_unlock(&lock_);
                return E_OUTOFMEMORY_;
            }
            tmp.push_back(p);
        }

        ULONG n = (ULONG)tmp.size();
        size_t copy_bytes = tmp.size() * sizeof(WCHAR *);
        bool ok = !fetched || tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(fetched), (uint32_t)n);
        bool attempted_out = false;
        if (ok && copy_bytes) {
            attempted_out = true;
            ok = tt_poke_copy(rgelt, tmp.data(), copy_bytes);
        }
        if (!ok) {
            if (fetched) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(fetched), 0u);
            if (attempted_out) tt_poke_zero_rollback(rgelt, copy_bytes);
            pthread_mutex_lock(&lock_);
            if (pos_ == start_pos + take) pos_ = start_pos;
            pthread_mutex_unlock(&lock_);
            for (WCHAR *q : tmp) tt_CoTaskMemFree(q);
            return E_POINTER;
        }
        return n == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        pthread_mutex_lock(&lock_);
        size_t rem = items_.size() - pos_;
        if (celt > rem) { pos_ = items_.size(); pthread_mutex_unlock(&lock_); return S_FALSE; }
        pos_ += celt;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI Reset() override
    {
        pthread_mutex_lock(&lock_);
        pos_ = 0;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI Clone(IEnumString_um **ppenum) override
    {
        if (!ppenum) return E_POINTER;
        if (!tt::com_clear(ppenum)) return E_POINTER;
        pthread_mutex_lock(&lock_);
        std::vector<std::u16string> copy = items_;
        size_t p = pos_;
        pthread_mutex_unlock(&lock_);
        auto *e = new (std::nothrow) StringEnum(std::move(copy), p);
        return tt::com_publish_owned(ppenum, static_cast<IEnumString_um *>(e), e);
    }
};

static bool resolve_pluggable_security_url(const std::u16string &in_url, DWORD psuAction, std::u16string &out_url);

/* ---- IE Zone registry helpers (advapi32 lookup, lazy HKCU default population) ---- */
typedef LONG (WINAPI *pRegCreateKeyExW_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
typedef LONG (WINAPI *pRegOpenKeyExW_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *pRegQueryValueExW_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *pRegSetValueExW_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *pRegCloseKey_t)(HANDLE);

static size_t um_wlen(const WCHAR *s) { size_t n = 0; while (s && s[n]) n++; return n; }
static const HANDLE HKEY_CU_UM = (HANDLE)(ULONG_PTR)0x80000001u;
static const HANDLE HKEY_LM_UM = (HANDLE)(ULONG_PTR)0x80000002u;
constexpr DWORD KEY_READ_UM = 0x20019u;
constexpr DWORD KEY_WRITE_UM = 0x20006u;

static pthread_once_t g_ie_zones_once = PTHREAD_ONCE_INIT;

struct DefaultZoneDef {
    const char16_t *name, *desc, *icon;
    DWORD min_lvl, rec_lvl, cur_lvl, flags;
};
static const DefaultZoneDef g_default_zones[5] = {
    { u"Computer", u"Your computer", u"shell32.dll#0016", 0x10000, 0x10000, 0x10000, 0x20 },
    { u"Local intranet", u"This zone contains all Web sites that are on your organization's intranet.", u"shell32.dll#0018", 0x10000, 0x10500, 0x10500, 0x9B },
    { u"Trusted sites", u"This zone contains Web sites that you trust not to damage your computer or data.", u"inetcpl.cpl#00004480", 0x10000, 0x11000, 0x11000, 0x47 },
    { u"Internet", u"This zone contains all Web sites you haven't placed in other zones", u"inetcpl.cpl#001313", 0x11000, 0x11500, 0x11500, 0x01 },
    { u"Restricted sites", u"This zone contains Web sites that could potentially damage your computer or data.", u"inetcpl.cpl#00004481", 0x12000, 0x12000, 0x12000, 0x03 },
};

static const struct { DWORD action; DWORD pol[5]; } k_win11_zone_pols[] = {
    /* Zones: 0=LocalMachine, 1=Intranet, 2=Trusted, 3=Internet, 4=Untrusted */
    { 0x1001, { 0, 1, 1, 1, 3 } }, /* URLACTION_DOWNLOAD_SIGNED_ACTIVEX */
    { 0x1004, { 0, 3, 1, 3, 3 } }, /* URLACTION_DOWNLOAD_UNSIGNED_ACTIVEX */
    { 0x1200, { 0, 0, 0, 0, 3 } }, /* URLACTION_ACTIVEX_RUN */
    { 0x1201, { 0, 3, 1, 3, 3 } }, /* URLACTION_ACTIVEX_OVERRIDE_OBJECT_SAFETY */
    { 0x1203, { 3, 3, 3, 3, 3 } }, /* URLACTION_ACTIVEX_OVERRIDE_SCRIPT_SAFETY */
    { 0x1204, { 0, 1, 0, 3, 3 } }, /* URLACTION_ACTIVEX_OVERRIDE_DATA_SAFETY */
    { 0x1206, { 0, 0, 0, 3, 3 } }, /* URLACTION_ACTIVEX_ALLOW_TDC */
    { 0x1208, { 0, 0, 0, 0, 3 } }, /* URLACTION_ACTIVEX_NO_WEBOC_SCRIPT */
    { 0x1209, { 0, 3, 3, 3, 3 } }, /* URLACTION_ACTIVEX_OVERRIDE_REPURPOSEDETECTION */
    { 0x120A, { 0, 3, 3, 3, 3 } }, /* URLACTION_ACTIVEX_OVERRIDE_OPTIN */
    { 0x120B, { 0, 0, 0, 3, 3 } }, /* URLACTION_ACTIVEX_SCRIPTLET_RUN */
    { 0x120C, { 0, 0, 0, 3, 3 } }, /* URLACTION_ACTIVEX_DYNSRC_VIDEO_AND_ANIMATION */
    { 0x1400, { 0, 0, 0, 0, 3 } }, /* URLACTION_SCRIPT_RUN */
    { 0x1401, { 3, 3, 3, 3, 3 } }, /* URLACTION_SCRIPT_OVERRIDE_SAFETY */
    { 0x1402, { 0, 0, 0, 0, 3 } }, /* URLACTION_SCRIPT_JAVA_USE */
    { 0x1405, { 0, 0, 0, 0, 3 } }, /* URLACTION_SCRIPT_SAFE_ACTIVEX */
    { 0x1406, { 0, 1, 1, 3, 3 } }, /* URLACTION_CROSS_DOMAIN_DATA */
    { 0x1407, { 0, 0, 0, 1, 3 } }, /* URLACTION_SCRIPT_PASTE */
    { 0x1408, { 0, 0, 0, 0, 3 } }, /* URLACTION_ALLOW_XDOMAIN_SUBFRAME_RESIZE */
    { 0x1409, { 3, 3, 3, 0, 0 } }, /* URLACTION_SCRIPT_XSSFILTER */
    { 0x1601, { 0, 0, 0, 0, 1 } }, /* URLACTION_HTML_SUBMIT_FORMS */
    { 0x1604, { 0, 0, 0, 0, 1 } }, /* URLACTION_HTML_FONT_DOWNLOAD */
    { 0x1605, { 0, 0, 0, 0, 3 } }, /* URLACTION_HTML_JAVA_RUN */
    { 0x1606, { 0, 0, 0, 0, 3 } }, /* URLACTION_HTML_USERDATA_SAVE */
    { 0x1607, { 0, 0, 0, 0, 3 } }, /* URLACTION_HTML_SUBFRAME_NAVIGATE */
    { 0x1608, { 0, 0, 0, 0, 3 } }, /* URLACTION_HTML_META_REFRESH */
    { 0x1609, { 0, 1, 1, 1, 1 } }, /* URLACTION_HTML_MIXED_CONTENT */
    { 0x160A, { 0, 0, 0, 3, 3 } }, /* URLACTION_HTML_INCLUDE_FILE_PATH */
    { 0x1800, { 0, 1, 1, 1, 3 } }, /* URLACTION_SHELL_INSTALL_DTITEMS */
    { 0x1802, { 0, 0, 0, 0, 1 } }, /* URLACTION_SHELL_MOVE_OR_COPY */
    { 0x1803, { 0, 0, 0, 0, 3 } }, /* URLACTION_SHELL_FILE_DOWNLOAD */
    { 0x1804, { 0, 0, 0, 1, 3 } }, /* URLACTION_SHELL_VERB */
    { 0x1805, { 0, 0, 0, 1, 3 } }, /* URLACTION_SHELL_WEBVIEW_VERB */
    { 0x1806, { 0, 0, 1, 1, 3 } }, /* URLACTION_SHELL_SHELLEXECUTE / EXECUTE_HIGHRISK */
    { 0x1807, { 0, 0, 0, 1, 3 } }, /* URLACTION_SHELL_EXECUTE_MODRISK */
    { 0x1808, { 0, 0, 0, 0, 1 } }, /* URLACTION_SHELL_EXECUTE_LOWRISK */
    { 0x1809, { 3, 3, 3, 0, 0 } }, /* URLACTION_SHELL_POPUPMGR */
    { 0x180A, { 0, 0, 0, 3, 3 } }, /* URLACTION_SHELL_RTF_OBJECTS_LOAD */
    { 0x180B, { 0, 0, 0, 3, 3 } }, /* URLACTION_SHELL_ENHANCED_DRAGDROP_SECURITY */
    { 0x180C, { 0, 0, 0, 0, 0 } }, /* URLACTION_SHELL_EXTENSIONSECURITY */
    { 0x180D, { 0, 0, 0, 0, 3 } }, /* URLACTION_SHELL_SECURE_DRAGSOURCE */
    { 0x180E, { 0, 0, 0, 3, 3 } }, /* URLACTION_SHELL_REMOTEQUERY */
    { 0x180F, { 0, 0, 0, 3, 3 } }, /* URLACTION_SHELL_PREVIEW */
    { 0x1810, { 0, 0, 0, 3, 3 } }, /* URLACTION_SHELL_SHARE */
    { 0x1811, { 0, 0, 0, 3, 3 } }, /* URLACTION_SHELL_ALLOW_CROSS_SITE_SHARE */
    { 0x1A00, { 0x00000000u, 0x00020000u, 0x00020000u, 0x00020000u, 0x00030000u } }, /* URLACTION_CREDENTIALS_USE */
    { 0x1A02, { 0, 0, 0, 0, 3 } }, /* URLACTION_COOKIES */
    { 0x1A03, { 0, 0, 0, 0, 3 } }, /* URLACTION_COOKIES_SESSION */
    { 0x1A04, { 0, 0, 0, 3, 3 } }, /* URLACTION_CLIENT_CERT_PROMPT */
    { 0x1A05, { 0, 0, 0, 0, 3 } }, /* URLACTION_COOKIES_THIRD_PARTY */
    { 0x1A06, { 0, 0, 0, 0, 3 } }, /* URLACTION_COOKIES_SESSION_THIRD_PARTY */
    { 0x1A10, { 0, 0, 0, 1, 3 } }, /* URLACTION_COOKIES_ENABLED */
    { 0x1C00, { 0x00010000u, 0x00010000u, 0x00020000u, 0x00010000u, 0x00000000u } }, /* URLACTION_JAVA_PERMISSIONS */
    { 0x1E05, { 0x00030000u, 0x00020000u, 0x00020000u, 0x00020000u, 0x00010000u } }, /* URLACTION_CHANNEL_SOFTDIST_PERMISSIONS */
    { 0x2000, { 0, 0, 0, 0, 0x00010000u } }, /* URLACTION_BEHAVIOR_RUN */
    { 0x2001, { 0, 0, 0, 0, 3 } }, /* URLACTION_MANAGED_SIGNED */
    { 0x2004, { 0, 0, 0, 3, 3 } }, /* URLACTION_MANAGED_UNSIGNED */
    { 0x2005, { 0, 0, 0, 0, 3 } }, /* URLACTION_DOTNET_USERCONTROLS */
    { 0x2007, { 0, 0, 0, 3, 3 } }, /* URLACTION_ACTIVEX_CONFIRM_NOOBJECTSAFETY */
    { 0x2100, { 0, 0, 0, 0, 3 } }, /* URLACTION_FEATURE_MIME_SNIFFING */
    { 0x2101, { 0, 0, 0, 3, 3 } }, /* URLACTION_FEATURE_ZONE_ELEVATION */
    { 0x2102, { 3, 3, 3, 0, 0 } }, /* URLACTION_FEATURE_WINDOW_RESTRICTIONS */
    { 0x2103, { 0, 0, 0, 3, 3 } }, /* URLACTION_FEATURE_SCRIPT_STATUS_BAR */
    { 0x2104, { 3, 3, 3, 0, 0 } }, /* URLACTION_FEATURE_FORCE_ADDR_AND_STATUS */
    { 0x2105, { 0, 0, 0, 3, 3 } }, /* URLACTION_FEATURE_BLOCK_INPUT_PROMPTS */
    { 0x2106, { 0, 0, 0, 3, 3 } }, /* URLACTION_FEATURE_DATA_BINDING */
    { 0x2107, { 0, 0, 0, 3, 3 } }, /* URLACTION_FEATURE_CROSSDOMAIN_FOCUS_CHANGE */
    { 0x2200, { 0, 3, 0, 3, 3 } }, /* URLACTION_AUTOMATIC_DOWNLOAD_UI */
    { 0x2201, { 0, 3, 0, 3, 3 } }, /* URLACTION_AUTOMATIC_ACTIVEX_UI */
    { 0x2300, { 0, 1, 1, 1, 1 } }, /* URLACTION_ALLOW_RESTRICTEDPROTOCOLS */
    { 0x2301, { 3, 3, 3, 0, 0 } }, /* URLACTION_ALLOW_APEVALUATION */
    { 0x2400, { 0, 0, 0, 0, 3 } }, /* URLACTION_WINDOWS_BROWSER_APPLICATIONS */
    { 0x2401, { 0, 0, 0, 0, 3 } }, /* URLACTION_XPS_DOCUMENTS */
    { 0x2402, { 0, 0, 0, 0, 3 } }, /* URLACTION_LOOSE_XAML */
    { 0x2500, { 3, 3, 3, 0, 0 } }, /* URLACTION_LOWRIGHTS */
    { 0x2600, { 0, 0, 0, 0, 3 } }, /* URLACTION_WINFX_SETUP */
    { 0x2700, { 3, 3, 3, 0, 0 } }, /* URLACTION_INPRIVATE_BLOCKING */
    { 0x2701, { 0, 0, 0, 0, 3 } }, /* URLACTION_ALLOW_AUDIO_VIDEO */
    { 0x2702, { 3, 3, 3, 0, 0 } }, /* URLACTION_ALLOW_ACTIVEX_FILTERING */
    { 0x2703, { 0, 0, 0, 3, 3 } }, /* URLACTION_ALLOW_STRUCTURED_STORAGE_SNIFFING */
    { 0x2704, { 0, 0, 0, 3, 3 } }, /* URLACTION_ALLOW_AUDIO_VIDEO_PLUGINS */
    { 0x2708, { 0, 0, 0, 3, 3 } }, /* URLACTION_ALLOW_CROSSDOMAIN_DROP_WITHIN_WINDOW */
    { 0x2709, { 0, 0, 0, 3, 3 } }, /* URLACTION_ALLOW_CROSSDOMAIN_DROP_ACROSS_WINDOWS */
    { 0x270B, { 0, 0, 0, 3, 3 } }, /* URLACTION_ALLOW_RENDER_LEGACY_DXTFILTERS */
    { 0x270C, { 0, 0, 0, 0, 0 } }, /* URLACTION_ALLOW_ANTIMALWARE_SCANNING_OF_ACTIVEX */
    { 0x270D, { 0, 0, 0, 3, 3 } }, /* URLACTION_ALLOW_CSS_EXPRESSIONS */
};

static bool win11_default_zone_policy(DWORD zone, DWORD action, DWORD *out_pol)
{
    if (zone > URLZONE_UNTRUSTED_) return false;
    for (const auto &e : k_win11_zone_pols) {
        if (e.action == action) { *out_pol = e.pol[zone]; return true; }
    }
    return false;
}

static void ensure_ie_zones_reg_once()
{
    tt::AsProcess self;
    auto fn_create = (pRegCreateKeyExW_t)UM_API("advapi32", "RegCreateKeyExW");
    auto fn_query  = (pRegQueryValueExW_t)UM_API("advapi32", "RegQueryValueExW");
    auto fn_set    = (pRegSetValueExW_t)UM_API("advapi32", "RegSetValueExW");
    auto fn_close  = (pRegCloseKey_t)UM_API("advapi32", "RegCloseKey");
    if (!fn_create || !fn_query || !fn_set || !fn_close) return;

    auto set_sz_if_missing = [&](HANDLE hk, const char16_t *name, const char16_t *val) {
        DWORD ty = 0, cb = 0;
        if (fn_query(hk, (const WCHAR *)name, nullptr, &ty, nullptr, &cb) == 0) return;
        size_t len = 0;
        while (val[len]) len++;
        fn_set(hk, (const WCHAR *)name, 0, 1 /* REG_SZ */, (const BYTE *)val, (DWORD)((len + 1) * sizeof(WCHAR)));
    };
    auto set_dw_if_missing = [&](HANDLE hk, const char16_t *name, DWORD val) {
        DWORD ty = 0, cb = 0;
        if (fn_query(hk, (const WCHAR *)name, nullptr, &ty, nullptr, &cb) == 0) return;
        fn_set(hk, (const WCHAR *)name, 0, 4 /* REG_DWORD */, (const BYTE *)&val, sizeof(DWORD));
    };

    /* Seed ZoneMap\Domains only on initial prefix creation (when Zones\0 is absent);
     * if a caller explicitly deletes ZoneMap later, Windows does not recreate it (RUN18 AM). */
    auto fn_open = (pRegOpenKeyExW_t)UM_API("advapi32", "RegOpenKeyExW");
    bool zones_existed = false;
    if (fn_open) {
        HANDLE z0 = nullptr;
        if (fn_open(HKEY_CU_UM, (const WCHAR *)u"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Zones\\0",
                    0, KEY_READ_UM, &z0) == 0 && z0) {
            zones_existed = true;
            fn_close(z0);
        }
    }
    HANDLE hk = nullptr;
    if (!zones_existed &&
        fn_create(HKEY_CU_UM, (const WCHAR *)u"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\Domains",
                  0, nullptr, 0, KEY_READ_UM | KEY_WRITE_UM, nullptr, &hk, nullptr) == 0 && hk) {
        fn_close(hk);
    }

    HANDLE zone_roots[2] = { HKEY_CU_UM, HKEY_LM_UM };
    for (int ri = 0; ri < 2; ri++) {
        for (int i = 0; i < 5; i++) {
            std::u16string path = u"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Zones\\";
            path.push_back((char16_t)(u'0' + i));
            HANDLE zk = nullptr;
            if (fn_create(zone_roots[ri], (const WCHAR *)path.c_str(), 0, nullptr, 0,
                          KEY_READ_UM | KEY_WRITE_UM, nullptr, &zk, nullptr) == 0 && zk) {
                set_sz_if_missing(zk, u"DisplayName", g_default_zones[i].name);
                set_sz_if_missing(zk, u"Description", g_default_zones[i].desc);
                set_sz_if_missing(zk, u"Icon", g_default_zones[i].icon);
                set_dw_if_missing(zk, u"MinLevel", g_default_zones[i].min_lvl);
                set_dw_if_missing(zk, u"RecommendedLevel", g_default_zones[i].rec_lvl);
                set_dw_if_missing(zk, u"CurrentLevel", g_default_zones[i].cur_lvl);
                set_dw_if_missing(zk, u"Flags", g_default_zones[i].flags);
                for (const auto &p : k_win11_zone_pols) {
                    char abuf[16];
                    snprintf(abuf, sizeof abuf, "%X", (unsigned)p.action);
                    std::u16string vn = tt_ascii_to_u16(abuf);
                    set_dw_if_missing(zk, vn.c_str(), p.pol[i]);
                }
                fn_close(zk);
            }
        }
    }
}

static void ensure_ie_zones_reg()
{
    pthread_once(&g_ie_zones_once, ensure_ie_zones_reg_once);
}

static bool ie_security_hklm_only()
{
    auto fn_open  = (pRegOpenKeyExW_t)UM_API("advapi32", "RegOpenKeyExW");
    auto fn_query = (pRegQueryValueExW_t)UM_API("advapi32", "RegQueryValueExW");
    auto fn_close = (pRegCloseKey_t)UM_API("advapi32", "RegCloseKey");
    if (!fn_open || !fn_query || !fn_close) return false;
    HANDLE hk = nullptr;
    if (fn_open(HKEY_LM_UM, (const WCHAR *)u"Software\\Policies\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
                0, KEY_READ_UM, &hk) != 0 || !hk)
        return false;
    DWORD ty = 0, val = 0, cb = sizeof(val);
    LONG r = fn_query(hk, (const WCHAR *)u"Security_HKLM_only", nullptr, &ty, (BYTE *)&val, &cb);
    fn_close(hk);
    return r == 0 && ty == 4 /* REG_DWORD */ && cb == sizeof(val) && val != 0;
}

static bool reg_read_zone_policy(DWORD zone, DWORD action, DWORD urlZoneReg, DWORD *out_pol)
{
    if (action == 0x1401 /* URLACTION_SCRIPT_OVERRIDE_SAFETY */ ||
        action == 0x1203 /* URLACTION_ACTIVEX_OVERRIDE_SCRIPT_SAFETY */) {
        *out_pol = URLPOLICY_DISALLOW_;
        return true;
    }
    ensure_ie_zones_reg();
    auto fn_open  = (pRegOpenKeyExW_t)UM_API("advapi32", "RegOpenKeyExW");
    auto fn_query = (pRegQueryValueExW_t)UM_API("advapi32", "RegQueryValueExW");
    auto fn_close = (pRegCloseKey_t)UM_API("advapi32", "RegCloseKey");
    if (!fn_open || !fn_query || !fn_close)
        return win11_default_zone_policy(zone, action, out_pol);
    char zbuf[32], abuf[16];
    snprintf(zbuf, sizeof zbuf, "%u", (unsigned)zone);
    snprintf(abuf, sizeof abuf, "%X", (unsigned)action);
    std::u16string znum = tt_ascii_to_u16(zbuf);
    std::u16string pol_sub = u"Software\\Policies\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Zones\\" + znum;
    std::u16string std_sub = u"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Zones\\" + znum;
    std::u16string vname = tt_ascii_to_u16(abuf);

    const bool hklm_only = ie_security_hklm_only();
    struct Probe { HANDLE root; const std::u16string *sub; };
    Probe probes[4];
    int nprobes = 0;
    if (urlZoneReg == 2 /* URLZONEREG_HKLM */) {
        probes[nprobes++] = { HKEY_LM_UM, &pol_sub };
        probes[nprobes++] = { HKEY_LM_UM, &std_sub };
    } else if (urlZoneReg == 1 /* URLZONEREG_HKCU */) {
        probes[nprobes++] = { HKEY_CU_UM, &pol_sub };
        probes[nprobes++] = { HKEY_CU_UM, &std_sub };
    } else {
        probes[nprobes++] = { HKEY_LM_UM, &pol_sub };
        if (!hklm_only) probes[nprobes++] = { HKEY_CU_UM, &pol_sub };
        if (!hklm_only) probes[nprobes++] = { HKEY_CU_UM, &std_sub };
        probes[nprobes++] = { HKEY_LM_UM, &std_sub };
    }
    for (int i = 0; i < nprobes; i++) {
        HANDLE hk = nullptr;
        if (fn_open(probes[i].root, (const WCHAR *)probes[i].sub->c_str(), 0, KEY_READ_UM, &hk) == 0 && hk) {
            DWORD ty = 0, val = 0, cb = sizeof(DWORD);
            LONG r = fn_query(hk, (const WCHAR *)vname.c_str(), nullptr, &ty, (BYTE *)&val, &cb);
            fn_close(hk);
            if (r == 0 && ty == 4 /* REG_DWORD */ && cb == sizeof(DWORD)) {
                *out_pol = val;
                return true;
            }
        }
    }
    return false;
}

static bool is_known_zonemap_scheme(const std::string &scheme)
{
    return scheme == "http" || scheme == "https" || scheme == "ftp" ||
           scheme == "file" || scheme == "gopher" || scheme == "*";
}

struct ZoneMapDomainEntry {
    std::unordered_map<std::string, DWORD> schemes;
    std::unordered_map<std::string, std::unordered_map<std::string, DWORD>> subs;
};

struct ZoneMapRangeEntry {
    uint32_t lo = 0;
    uint32_t hi = 0;
    std::unordered_map<std::string, DWORD> schemes;
};

struct ZoneMapStore {
    std::unordered_map<std::string, ZoneMapDomainEntry> domains;
    std::vector<ZoneMapRangeEntry> ranges;
    std::unordered_map<std::string, DWORD> proto_defaults;
    bool has_intranet_name = false;
    bool intranet_name = true;
    void clear() {
        domains.clear();
        ranges.clear();
        proto_defaults.clear();
        has_intranet_name = false;
        intranet_name = true;
    }
};

static bool parse_ipv4_pattern(std::string_view s, bool allow_wild, uint32_t *lo_out, uint32_t *hi_out)
{
    uint32_t lo = 0, hi = 0;
    size_t pos = 0;
    bool seen_wild = false;
    for (int i = 0; i < 4; i++) {
        size_t dot = (i < 3) ? s.find('.', pos) : s.size();
        if (i < 3 && dot == std::string_view::npos) return false;
        std::string_view part = s.substr(pos, dot - pos);
        if (part.empty()) return false;
        uint32_t olo = 0, ohi = 0;
        if (allow_wild && part == "*") {
            seen_wild = true;
            olo = 0; ohi = 255;
        } else {
            if (seen_wild) return false;
            if (part.size() > 3) return false;
            uint32_t v = 0;
            for (char c : part) {
                if (c < '0' || c > '9') return false;
                v = v * 10u + (uint32_t)(c - '0');
            }
            if (v > 255) return false;
            olo = ohi = v;
        }
        lo = (lo << 8) | olo;
        hi = (hi << 8) | ohi;
        pos = dot + 1;
    }
    if (pos != s.size() + 1) return false;
    *lo_out = lo;
    *hi_out = hi;
    return true;
}

static bool parse_zonemap_ipv4_range(const std::string &s, uint32_t *lo_out, uint32_t *hi_out)
{
    std::string_view sv(s);
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) sv.remove_prefix(1);
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t')) sv.remove_suffix(1);
    size_t dash = sv.find('-');
    if (dash != std::string_view::npos) {
        std::string_view a = sv.substr(0, dash), b = sv.substr(dash + 1);
        while (!a.empty() && (a.back() == ' ' || a.back() == '\t')) a.remove_suffix(1);
        while (!b.empty() && (b.front() == ' ' || b.front() == '\t')) b.remove_prefix(1);
        uint32_t a1 = 0, a2 = 0, b1 = 0, b2 = 0;
        if (!parse_ipv4_pattern(a, false, &a1, &a2) || !parse_ipv4_pattern(b, false, &b1, &b2) || a1 > b1)
            return false;
        *lo_out = a1;
        *hi_out = b1;
        return true;
    }
    return parse_ipv4_pattern(sv, true, lo_out, hi_out);
}

static pthread_mutex_t g_zonemap_mu = PTHREAD_MUTEX_INITIALIZER;
static bool g_zonemap_loaded = false;
static bool g_zonemap_hklm_only = false;
static uint64_t g_ns_generation = 0;
/* [0]=HKLM Policies, [1]=HKCU Policies, [2]=HKCU User, [3]=HKLM Machine */
alignas(std::array<ZoneMapStore, 4>) static unsigned char g_zonemap_cache_buf[sizeof(std::array<ZoneMapStore, 4>)];
static auto &g_zonemap_cache = *new (g_zonemap_cache_buf) std::array<ZoneMapStore, 4>();
static bool g_zonemap_refused = false;      /* a key of it could not be read ... */
static uint64_t g_zonemap_refused_gen = 0;  /* ... when the registry was at this change (tt_reg_generation) */

/* 0 or why the key cannot be read */
static LONG load_zonemap_values(HANDLE hk, std::unordered_map<std::string, DWORD> &dst, std::string *range_out = nullptr)
{
    std::vector<tt_reg_item> items;
    LONG err = tt_reg_list_values(hk, items);
    for (const auto &it : items) {
        if (it.name.empty()) continue;
        std::string low;
        if (!tt::try_str_reserve(low, it.name.size())) continue;
        for (char16_t ch : it.name)
            low.push_back((ch >= u'A' && ch <= u'Z') ? (char)(ch + 32) : (ch < 128 ? (char)ch : '?'));
        if (range_out && low == ":range" && (it.type == 1 /* REG_SZ */ || it.type == 2 /* REG_EXPAND_SZ */) && it.data.size() >= sizeof(WCHAR)) {
            const char16_t *rp = reinterpret_cast<const char16_t *>(it.data.data());
            size_t wc = it.data.size() / sizeof(WCHAR);
            while (wc > 0 && rp[wc - 1] == 0) wc--;
            range_out->clear();
            if (tt::try_str_reserve(*range_out, wc)) {
                for (size_t i = 0; i < wc; i++)
                    range_out->push_back(rp[i] < 128 ? (char)rp[i] : '?');
            }
            continue;
        }
        DWORD val;
        if (it.type != 4 /* REG_DWORD */ || it.data.size() != sizeof val) continue;
        memcpy(&val, it.data.data(), sizeof val);
        auto dit = dst.find(low);
        if (dit != dst.end()) dit->second = val;
        else if (tt::try_hash_insert_probe(dst)) dst.emplace(std::move(low), val);
    }
    return err;
}

/* What the caller may do with the Internet Settings decides what the security manager answers (Win11 26100, q1440.zone.*):
 * ZONES_NO_MAP    ZoneMap may not be read and written (its rights, a restricted token, Low integrity): nothing of it applies, and
 *                 localhost is Internet
 * ZONES_NO_ZONES  Zones may not be read: a mapped host is E_UNEXPECTED, and no zone has a policy
 * ZONES_NOTHING   neither (an anonymous token, identification level): the same, and other hosts have no zone and no security id */
enum ZonesAccess { ZONES_ALL, ZONES_NO_MAP, ZONES_NO_ZONES, ZONES_NOTHING };
static ZonesAccess g_zones_access = ZONES_ALL;   /* the process's; under g_zonemap_mu */
static ZonesAccess zones_access()   /* the calling thread's */
{
    auto refused = [](const char16_t *key, DWORD access) {
        HANDLE k = nullptr;
        LONG err = ((pRegOpenKeyExW_t)UM_API("advapi32", "RegOpenKeyExW"))(HKEY_CU_UM, (const WCHAR *)key, 0, access, &k);
        if (!err) ((pRegCloseKey_t)UM_API("advapi32", "RegCloseKey"))(k);
        /* only a key that is not there refuses nobody, also when that is because the registry cannot be read (not tt_reg_gone; bug: no
         * host had a zone) */
        return err && err != 2 /* ERROR_FILE_NOT_FOUND */ && err != 1018 /* ERROR_KEY_DELETED */;
    };
#define TT_IE_SETTINGS u"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
    if (refused(TT_IE_SETTINGS, KEY_READ_UM)) return ZONES_NOTHING;
    if (refused(TT_IE_SETTINGS u"\\ZoneMap", KEY_READ_UM | KEY_WRITE_UM)) return ZONES_NO_MAP;
    return refused(TT_IE_SETTINGS u"\\Zones", KEY_READ_UM) ? ZONES_NO_ZONES : ZONES_ALL;
}

/* ... of a thread that impersonates: its last answer, while the token and the registry are the same */
static ZonesAccess impersonated_zones_access()
{
    static thread_local struct { uint64_t token, gen; ZonesAccess access; } last;
    const uint64_t token = tt_impersonation_serial(), gen = tt_reg_generation();   /* before the reading */
    if (!token || last.token != token || last.gen != gen) last = { token, gen, zones_access() };
    return last.access;
}

/* The zone map of the process, whomever the calling thread impersonates. A key that is there but cannot be read counts as
 * not there (Win11 26100); the map is read again once the registry has changed. */
static void ensure_zonemap_cache_loaded_locked()
{
    if (g_zonemap_loaded && (!g_zonemap_refused || g_zonemap_refused_gen == tt_reg_generation())) return;
    tt::AsProcess self;
    g_zonemap_loaded = true;
    g_zonemap_refused = false;
    g_zonemap_refused_gen = tt_reg_generation();   /* before the reading */
    auto fn_open     = (pRegOpenKeyExW_t)UM_API("advapi32", "RegOpenKeyExW");
    auto fn_query    = (pRegQueryValueExW_t)UM_API("advapi32", "RegQueryValueExW");
    auto fn_close    = (pRegCloseKey_t)UM_API("advapi32", "RegCloseKey");
    g_zones_access = zones_access();
    if (g_zones_access != ZONES_ALL) g_zonemap_refused = true;
    g_zonemap_hklm_only = ie_security_hklm_only();
    auto ok = [](LONG err) { if (err && !tt_reg_gone(err)) g_zonemap_refused = true; return !err; };

    /* Check IEHarden (ESC) to select EscDomains vs Domains */
    auto read_dw = [&](HANDLE root, const char16_t *sub, const char16_t *name, DWORD *out) -> bool {
        HANDLE hk = nullptr;
        if (!fn_open || !fn_query || !fn_close || fn_open(root, (const WCHAR *)sub, 0, KEY_READ_UM, &hk) != 0 || !hk)
            return false;
        DWORD ty = 0, val = 0, cb = sizeof(val);
        LONG r = fn_query(hk, (const WCHAR *)name, nullptr, &ty, (BYTE *)&val, &cb);
        fn_close(hk);
        if (r == 0 && ty == 4 && cb == sizeof(val)) { *out = val; return true; }
        return false;
    };
    DWORD ieh = 0;
    bool esc_on = false;
    if (!g_zonemap_hklm_only && read_dw(HKEY_CU_UM, TT_IE_SETTINGS u"\\ZoneMap", u"IEHarden", &ieh))
        esc_on = (ieh != 0);
    else if (read_dw(HKEY_LM_UM, TT_IE_SETTINGS u"\\ZoneMap", u"IEHarden", &ieh))
        esc_on = (ieh != 0);
    const std::u16string_view dom_sub = esc_on ? u"\\EscDomains" : u"\\Domains";

    static const struct { HANDLE root; const char16_t *base; } stores[4] = {
        { HKEY_LM_UM, u"Software\\Policies\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap" },
        { HKEY_CU_UM, u"Software\\Policies\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap" },
        { HKEY_CU_UM, u"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap" },
        { HKEY_LM_UM, u"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap" },
    };
    for (int ri = 0; ri < 4; ri++) {
        auto &st = g_zonemap_cache[ri];
        st.clear();
        const std::u16string_view base = stores[ri].base;
        DWORD iname = 0;
        if (read_dw(stores[ri].root, stores[ri].base, u"IntranetName", &iname)) {
            st.has_intranet_name = true;
            st.intranet_name = (iname != 0);
        }

        /* Domains (or EscDomains when IEHarden != 0) */
        HANDLE hdoms = nullptr;
        std::vector<std::u16string> domains, subs;
        std::u16string dpath;
        if (tt::try_str_reserve(dpath, base.size() + dom_sub.size())) {
            dpath.assign(base);
            dpath.append(dom_sub);
        }
        if (!dpath.empty() && ok(fn_open(stores[ri].root, (const WCHAR *)dpath.c_str(), 0, KEY_READ_UM, &hdoms))) {
            ok(tt_reg_list_keys(hdoms, domains));
            for (const auto &dname : domains) {
                HANDLE hd = nullptr;
                if (!ok(fn_open(hdoms, (const WCHAR *)dname.c_str(), 0, KEY_READ_UM, &hd))) continue;
                ZoneMapDomainEntry entry;
                ok(load_zonemap_values(hd, entry.schemes));
                subs.clear();
                ok(tt_reg_list_keys(hd, subs));
                for (const auto &sname : subs) {
                    HANDLE hs = nullptr;
                    if (!ok(fn_open(hd, (const WCHAR *)sname.c_str(), 0, KEY_READ_UM, &hs))) continue;
                    std::string sk;
                    if (tt::try_str_reserve(sk, sname.size())) {
                        for (char16_t ch : sname) sk.push_back((ch >= u'A' && ch <= u'Z') ? (char)(ch + 32) : (ch < 128 ? (char)ch : '?'));
                        auto sit = entry.subs.find(sk);
                        if (sit != entry.subs.end()) {
                            ok(load_zonemap_values(hs, sit->second));
                        } else if (tt::try_hash_insert_probe(entry.subs)) {
                            auto &m = entry.subs[std::move(sk)];
                            ok(load_zonemap_values(hs, m));
                        }
                    }
                    fn_close(hs);
                }
                fn_close(hd);
                std::string dk;
                if (tt::try_str_reserve(dk, dname.size())) {
                    for (char16_t ch : dname) dk.push_back((ch >= u'A' && ch <= u'Z') ? (char)(ch + 32) : (ch < 128 ? (char)ch : '?'));
                    auto dit = st.domains.find(dk);
                    if (dit != st.domains.end()) dit->second = std::move(entry);
                    else if (tt::try_hash_insert_probe(st.domains)) st.domains.emplace(std::move(dk), std::move(entry));
                }
            }
            fn_close(hdoms);
        }

        /* Ranges (IPv4 ranges under ZoneMap\Ranges\*) */
        HANDLE hrng = nullptr;
        std::u16string rpath;
        if (tt::try_str_reserve(rpath, base.size() + 7u)) {
            rpath.assign(base);
            rpath.append(u"\\Ranges", 7u);
        }
        if (!rpath.empty() && fn_open(stores[ri].root, (const WCHAR *)rpath.c_str(), 0, KEY_READ_UM, &hrng) == 0 && hrng) {
            std::vector<std::u16string> rkeys;
            tt_reg_list_keys(hrng, rkeys);
            for (const auto &rk : rkeys) {
                HANDLE hr = nullptr;
                if (fn_open(hrng, (const WCHAR *)rk.c_str(), 0, KEY_READ_UM, &hr) != 0 || !hr) continue;
                ZoneMapRangeEntry re;
                std::string rstr;
                load_zonemap_values(hr, re.schemes, &rstr);
                fn_close(hr);
                if (!rstr.empty() && !re.schemes.empty() && parse_zonemap_ipv4_range(rstr, &re.lo, &re.hi) &&
                    tt::try_vec_grow(st.ranges, st.ranges.size() + 1u))
                    st.ranges.push_back(std::move(re));
            }
            fn_close(hrng);
        }

        /* ProtocolDefaults */
        HANDLE hpd = nullptr;
        std::u16string ppath;
        if (tt::try_str_reserve(ppath, base.size() + 17u)) {
            ppath.assign(base);
            ppath.append(u"\\ProtocolDefaults", 17u);
        }
        if (!ppath.empty() && fn_open(stores[ri].root, (const WCHAR *)ppath.c_str(), 0, KEY_READ_UM, &hpd) == 0 && hpd) {
            load_zonemap_values(hpd, st.proto_defaults);
            fn_close(hpd);
        }
    }
}

static void invalidate_zonemap_cache()
{
    pthread_mutex_lock(&g_zonemap_mu);
    g_zonemap_loaded = false;
    pthread_mutex_unlock(&g_zonemap_mu);
}

static bool lookup_scheme_in_map(const std::unordered_map<std::string, DWORD> &m, const std::string &scheme, DWORD *out_zone)
{
    auto it = m.find(scheme);
    if (it != m.end()) { *out_zone = it->second; return true; }
    if (scheme != "*") {
        it = m.find("*");
        if (it != m.end()) { *out_zone = it->second; return true; }
    }
    return false;
}

static bool impersonates() { return tt_thread_has_teb() && __builtin_expect(__atomic_load_n(&tt_current()->imp_token, __ATOMIC_ACQUIRE) != nullptr, 0); }
static ZonesAccess caller_zones_access()
{
    ensure_ie_zones_reg();
    if (impersonates()) return impersonated_zones_access();
    tt::SysvScopedLock l(g_zonemap_mu);
    ensure_zonemap_cache_loaded_locked();
    return g_zones_access;
}

static bool reg_lookup_zonemap_domain(const std::string &scheme, const std::string &host, DWORD *out_zone,
                                      ZonesAccess *access, bool *out_intranet_name = nullptr,
                                      bool *out_has_proto_def = nullptr, DWORD *out_proto_def = nullptr)
{
    if (out_intranet_name) *out_intranet_name = true;
    if (out_has_proto_def) *out_has_proto_def = false;
    if (scheme == "file" && host.empty()) return false;
    ensure_ie_zones_reg();
    const bool imp = impersonates();
    if (imp) *access = impersonated_zones_access();
    pthread_mutex_lock(&g_zonemap_mu);
    ensure_zonemap_cache_loaded_locked();
    if (!imp) *access = g_zones_access;

    const bool known = !host.empty() && is_known_zonemap_scheme(scheme);
    uint32_t ip = 0, ip_hi = 0;
    const bool is_ip = known && parse_ipv4_pattern(host, false, &ip, &ip_hi);
    bool got_iname = false, got_pdef = false;

    for (int ri = 0; ri < 4; ri++) {
        if (g_zonemap_hklm_only && (ri == 1 || ri == 2)) continue;
        if (*access == ZONES_NO_MAP && ri == 2) continue;
        const auto &st = g_zonemap_cache[ri];
        if (!got_iname && st.has_intranet_name) {
            got_iname = true;
            if (out_intranet_name) *out_intranet_name = st.intranet_name;
        }
        if (!got_pdef && !scheme.empty() && !st.proto_defaults.empty()) {
            auto pit = st.proto_defaults.find(scheme);
            if (pit != st.proto_defaults.end()) {
                got_pdef = true;
                if (out_has_proto_def) *out_has_proto_def = true;
                if (out_proto_def) *out_proto_def = pit->second;
            }
        }
        if (!known) continue;

        const auto &doms = st.domains;
        if (!doms.empty()) {
            /* 1. Exact domain key match (direct scheme or explicit '*' subkey) */
            auto it_exact = doms.find(host);
            if (it_exact != doms.end()) {
                if (lookup_scheme_in_map(it_exact->second.schemes, scheme, out_zone)) {
                    pthread_mutex_unlock(&g_zonemap_mu);
                    return true;
                }
                auto it_star = it_exact->second.subs.find("*");
                if (it_star != it_exact->second.subs.end() && lookup_scheme_in_map(it_star->second, scheme, out_zone)) {
                    pthread_mutex_unlock(&g_zonemap_mu);
                    return true;
                }
            }

            /* 2. Split host = sub + "." + dom */
            std::string dom, sub, wpat;
            for (size_t pos = host.find('.'); pos != std::string::npos; pos = host.find('.', pos + 1)) {
                size_t dlen = host.size() - (pos + 1);
                if (!dlen) continue;
                if (!tt::try_str_reserve(dom, dlen)) continue;
                dom.assign(host, pos + 1, dlen);
                auto it_dom = doms.find(dom);
                if (it_dom == doms.end()) continue;
                const ZoneMapDomainEntry &entry = it_dom->second;

                /* 2a. Exact subdomain subkey */
                sub.clear();
                if (!entry.subs.empty() && pos > 0 && tt::try_str_reserve(sub, pos))
                    sub.assign(host, 0, pos);
                auto it_sub = sub.empty() ? entry.subs.end() : entry.subs.find(sub);
                if (it_sub != entry.subs.end() && lookup_scheme_in_map(it_sub->second, scheme, out_zone)) {
                    pthread_mutex_unlock(&g_zonemap_mu);
                    return true;
                }
                /* 2b. Wildcard subdomain subkeys ("*.rest") */
                for (size_t sp = sub.find('.'); sp != std::string::npos; sp = sub.find('.', sp + 1)) {
                    size_t rlen = sub.size() - (sp + 1);
                    size_t wlen = 0;
                    if (__builtin_add_overflow((size_t)2u, rlen, &wlen) || !tt::try_str_reserve(wpat, wlen)) continue;
                    wpat.assign("*.", 2u);
                    wpat.append(sub, sp + 1, rlen);
                    auto it_w = entry.subs.find(wpat);
                    if (it_w != entry.subs.end() && lookup_scheme_in_map(it_w->second, scheme, out_zone)) {
                        pthread_mutex_unlock(&g_zonemap_mu);
                        return true;
                    }
                }
                /* 2c. Explicit wildcard "*" subkey under domain (e.g. Domains\example.com\*) */
                auto it_star = entry.subs.find("*");
                if (it_star != entry.subs.end() && lookup_scheme_in_map(it_star->second, scheme, out_zone)) {
                    pthread_mutex_unlock(&g_zonemap_mu);
                    return true;
                }
                /* 2d. Implicit wildcard on 2-label domain keys (e.g. "yabadaba.do" matches "google.yabadaba.do") */
                size_t d1 = dom.find('.');
                if (d1 != std::string::npos && dom.find('.', d1 + 1) == std::string::npos) {
                    if (lookup_scheme_in_map(entry.schemes, scheme, out_zone)) {
                        pthread_mutex_unlock(&g_zonemap_mu);
                        return true;
                    }
                }
            }
        }

        /* 3. IPv4 Ranges under ZoneMap\Ranges */
        if (is_ip && !st.ranges.empty()) {
            for (const auto &re : st.ranges) {
                if (ip >= re.lo && ip <= re.hi && lookup_scheme_in_map(re.schemes, scheme, out_zone)) {
                    pthread_mutex_unlock(&g_zonemap_mu);
                    return true;
                }
            }
        }
    }
    pthread_mutex_unlock(&g_zonemap_mu);
    return false;
}

class SecurityManager final : public tt::Com<SecurityManager, IInternetSecurityManagerEx2_> {
    LONG own_refs_ = 1;
    struct Mapping { DWORD zone; std::u16string pat; std::string pat_low; };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    ComSlot<tt::IUnknown> site_;
    static constexpr size_t SECURL_CACHE_MAX = 1024;
    std::vector<Mapping> mappings_;
    tt::LruMap<std::u16string, std::u16string> securl_cache_;
    uint64_t securl_cache_gen_ = 0;

    bool match_mapping_locked(const std::string &scheme, const std::string &host, DWORD *out_zone)
    {
        for (const auto &m : mappings_) {
            const std::string &p = m.pat_low;
            size_t sep = p.find("://");
            std::string pat_host;
            if (sep != std::string::npos) {
                if (p.compare(0, sep, scheme) != 0) continue;
                pat_host = p.substr(sep + 3);
            } else {
                pat_host = p;
            }
            if (pat_host == host) { *out_zone = m.zone; return true; }
            if (pat_host.size() > 2 && pat_host[0] == '*' && pat_host[1] == '.') {
                std::string apex = pat_host.substr(2);   /* "example.com" */
                std::string suf = pat_host.substr(1);    /* ".example.com" */
                if (host == apex ||
                    (host.size() >= suf.size() && host.compare(host.size() - suf.size(), suf.size(), suf) == 0)) {
                    *out_zone = m.zone; return true;
                }
            }
        }
        return false;
    }

    static DWORD zone_for(ZonesAccess access, bool mapped, const std::string &scheme, DWORD z, bool *refused)
    {
        if (__builtin_expect(access == ZONES_ALL, 1)) return z;
        if (access == ZONES_NO_MAP) return !mapped && z == URLZONE_INTRANET_ && scheme != "file" ? (DWORD)URLZONE_INTERNET_ : z;
        if (mapped && refused) *refused = true;
        return mapped || access == ZONES_NOTHING ? (DWORD)URLZONE_INVALID_ : z;
    }

    /* why the caller gets no security id (ZonesAccess); refused, z: from compute_zone_and_secid */
    static HRESULT secid_refused(bool refused, DWORD z)
    {
        if (caller_zones_access() == ZONES_NOTHING) return z == URLZONE_INVALID_ ? E_INVALIDARG_ : E_UNEXPECTED_;
        return refused ? E_UNEXPECTED_ : S_OK;
    }

    /* *refused: the caller may not read the zone the host is mapped to */
    bool compute_zone_and_secid(const std::u16string &raw_url, bool is_ex2, DWORD *out_zone,
                                std::string *out_secid, bool *secid_valid, const WCHAR *domain_override, bool *refused = nullptr)
    {
        if (secid_valid) *secid_valid = false;
        std::u16string resolved;
        bool hit = false;
        uint64_t ns_gen = __atomic_load_n(&g_ns_generation, __ATOMIC_ACQUIRE);
        pthread_mutex_lock(&lock_);
        if (securl_cache_gen_ != ns_gen) {
            securl_cache_.clear();
            securl_cache_gen_ = ns_gen;
        }
        if (std::u16string *cached = securl_cache_.find(raw_url)) {
            if (tt::try_str_reserve(resolved, cached->size())) {
                resolved = *cached;
                hit = true;
            }
        }
        pthread_mutex_unlock(&lock_);
        if (!hit) {
            resolve_pluggable_security_url(raw_url, 2 /* PSU_SECURITY_URL_ONLY */, resolved);
            uint64_t cur_gen = __atomic_load_n(&g_ns_generation, __ATOMIC_ACQUIRE);
            pthread_mutex_lock(&lock_);
            if (cur_gen == ns_gen) {
                if (securl_cache_gen_ != cur_gen) {
                    securl_cache_.clear();
                    securl_cache_gen_ = cur_gen;
                }
                size_t n1 = 0, n2 = 0, n3 = 0, total_chars = 0, extra = 0;
                if (!__builtin_add_overflow(raw_url.size(), (size_t)1u, &n1) &&
                    !__builtin_mul_overflow(n1, (size_t)2u, &n2) &&
                    !__builtin_add_overflow(resolved.size(), (size_t)1u, &n3) &&
                    !__builtin_add_overflow(n2, n3, &total_chars) &&
                    !__builtin_mul_overflow(total_chars, sizeof(char16_t), &extra))
                    securl_cache_.try_put(raw_url, resolved, SECURL_CACHE_MAX, extra);
            }
            pthread_mutex_unlock(&lock_);
        }

        /* Handle relative URI in Ex2 (e.g. "index.htm" or "/file/testing/test.test") */
        const WCHAR *u = (const WCHAR *)resolved.c_str();
        while (*u == ' ' || *u == '\t') u++;
        if (!*u) { *out_zone = URLZONE_INVALID_; return false; }

        bool is_dos = (((u[0] >= 'A' && u[0] <= 'Z') || (u[0] >= 'a' && u[0] <= 'z')) && u[1] == ':' && (u[2] == '\\' || u[2] == '/'));
        bool is_unc = (u[0] == '\\' && u[1] == '\\');
        const WCHAR *colon = nullptr;
        if (!is_dos && !is_unc) {
            for (const WCHAR *p = u; *p; p++) {
                if (*p == ':') { colon = p; break; }
                if (*p == '/' || *p == '\\' || *p == '?' || *p == '#') break;
            }
        }
        if (!is_dos && !is_unc && (!colon || colon == u)) {
            if (!is_ex2) { *out_zone = URLZONE_INVALID_; return false; }
            /* Relative URI in Ex2 -> zone = INTERNET (3); secid = "*:" + rel if not starting with '/' */
            *out_zone = URLZONE_INTERNET_;
            if (u[0] != '/' && u[0] != '\\') {
                if (out_secid) *out_secid = "*:" + ascii_lower(u, um_wlen(u));
                if (secid_valid) *secid_valid = true;
            }
            return true;
        }

        std::string scheme, host;
        DWORD z = URLZONE_INVALID_;
        if (!is_dos && !is_unc) {
            scheme = ascii_lower(u, (size_t)(colon - u));
            const WCHAR *rest = colon + 1;
            /* Known hierarchical scheme without "//" (e.g. "http:google.com", "http:/google.com") */
            if ((scheme == "http" || scheme == "https" || scheme == "ftp" || scheme == "gopher") &&
                !(rest[0] == '/' && rest[1] == '/')) {
                *out_zone = URLZONE_INVALID_;
                return true; /* MapUrlToZone returns S_OK with URLZONE_INVALID; GetSecurityId returns E_INVALIDARG */
            }
            /* Wildcard scheme "*" */
            if (scheme == "*") {
                if (rest[0] == '/' && rest[1] == '/') {
                    rest += 2;
                    const WCHAR *e = rest;
                    while (*e && *e != '/' && *e != '\\' && *e != '?' && *e != '#') e++;
                    host = ascii_lower(rest, (size_t)(e - rest));
                } else if (rest[0] != '/' && rest[0] != '\\') {
                    const WCHAR *e = rest;
                    while (*e && *e != '/' && *e != '\\' && *e != '?' && *e != '#') e++;
                    host = ascii_lower(rest, (size_t)(e - rest));
                }
                z = URLZONE_INTERNET_;
                pthread_mutex_lock(&lock_);
                bool mapped = match_mapping_locked(scheme, host, &z);
                pthread_mutex_unlock(&lock_);
                ZonesAccess access = ZONES_ALL;
                if (!mapped) mapped = reg_lookup_zonemap_domain(scheme, host, &z, &access);
                *out_zone = zone_for(access, mapped, scheme, z, refused);
                if (!host.empty()) {
                    if (out_secid) *out_secid = "*:" + host;
                    if (secid_valid) *secid_valid = true;
                }
                return true;
            }
        }

        if (!parse_url_parts(u, &scheme, &host, &z)) {
            *out_zone = URLZONE_INVALID_;
            return false;
        }
        pthread_mutex_lock(&lock_);
        bool mapped = match_mapping_locked(scheme, host, &z);
        pthread_mutex_unlock(&lock_);
        ZonesAccess access = ZONES_ALL;
        bool intranet_name = true, has_proto_def = false;
        DWORD proto_def = URLZONE_INTERNET_;
        if (!mapped) {
            mapped = reg_lookup_zonemap_domain(scheme, host, &z, &access, &intranet_name, &has_proto_def, &proto_def);
            if (!mapped) {
                if (z == URLZONE_INTRANET_ && scheme != "file" && !intranet_name)
                    z = URLZONE_INTERNET_;
                if (has_proto_def && z == URLZONE_INTERNET_ && scheme != "file")
                    z = proto_def;
            }
        }
        *out_zone = zone_for(access, mapped, scheme, z, refused);

        if (out_secid || secid_valid) {
            std::string id;
            if (scheme == "res" || scheme == "file") {
                id = "file:" + host;
            } else if (scheme == "http" || scheme == "https" || scheme == "ftp" || scheme == "gopher") {
                std::string eff_host = host;
                size_t dlen = 0;
                if (domain_override && tt_peek_len(domain_override, &dlen) && dlen > 0) {
                    std::string dom = ascii_lower(domain_override, dlen);
                    if (!dom.empty() && (eff_host == dom ||
                        (eff_host.size() > dom.size() && eff_host[eff_host.size() - dom.size() - 1] == '.' &&
                         eff_host.compare(eff_host.size() - dom.size(), dom.size(), dom) == 0))) {
                        eff_host = dom;
                    }
                }
                id = scheme + ":" + eff_host;
            } else if (scheme == "about") {
                const WCHAR *rest = colon ? colon + 1 : u;
                id = "about:" + ascii_lower(rest, um_wlen(rest));
            } else {
                /* Unknown schemes (e.g. zip://testing.com/, zip:testing.com/testing): full lowercase URL */
                id = ascii_lower(u, um_wlen(u));
            }
            if (out_secid) *out_secid = std::move(id);
            if (secid_valid) *secid_valid = true;
        }
        return true;
    }

public:
    SecurityManager() { ensure_ie_zones_reg(); }
    ~SecurityManager()
    {
        pthread_mutex_destroy(&lock_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SecurityManager *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        if (auto *n = self->site_.take_node()) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            n->release();
        }
        retry.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(SecurityManager *self) { destroy(self); }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = qi(iid, out, { &IID_IInternetSecurityManager_, &IID_IInternetSecurityManagerEx_, &IID_IInternetSecurityManagerEx2_ });
        if (hr == E_NOINTERFACE && out && tt_mem_writable(out, sizeof(void *)) && tt_mem_readable(&iid, sizeof(GUID)))
            return tt_p2_web_secmgr_qi(this, nullptr, iid, out);
        return hr;
    }
    HRESULT WINAPI SetSecuritySite(tt::IUnknown *pSite) override
    {
        tt::CallRefs self_ref;
        AddRef();
        self_ref.hold(this);
        ComPin<tt::IUnknown> next;
        if (pSite && tt::com_addref_safe(pSite)) {
            next.hold(tt::ComBoxNode<tt::IUnknown>::adopt(pSite));
            if (!next) return E_OUTOFMEMORY_;
        }
        ComPin<tt::IUnknown> old;
        pthread_mutex_lock(&lock_);
        old.hold(site_.take_node());
        site_.set_node(next.take());
        pthread_mutex_unlock(&lock_);
        old.reset();
        return S_OK;
    }
    HRESULT WINAPI GetSecuritySite(tt::IUnknown **ppSite) override
    {
        if (!ppSite) return E_POINTER;
        if (!zero_out(ppSite)) return E_POINTER;
        ComPin<tt::IUnknown> keep;
        pthread_mutex_lock(&lock_);
        keep.hold(site_.pin_node());
        pthread_mutex_unlock(&lock_);
        if (keep) {
            if (!tt_probe_com_slots(keep.get(), { 1 }, false)) return E_FAIL_;
            tt::AppCall app;
            keep->AddRef();
        }
        return tt::com_publish_guest_owned(ppSite, keep.get());
    }
    HRESULT WINAPI MapUrlToZone(const WCHAR *pwszUrl, DWORD *pdwZone, DWORD dwFlags) override
    {
        (void)dwFlags;
        if (!pdwZone || !tt_mem_writable(pdwZone, sizeof(DWORD))) return E_POINTER;
        DWORD z = URLZONE_INVALID_;
        std::u16string url_s;
        bool refused = false;
        HRESULT hr = pwszUrl && read_guest_wstr(pwszUrl, url_s) && compute_zone_and_secid(url_s, false, &z, nullptr, nullptr, nullptr, &refused) ? S_OK : E_INVALIDARG_;
        if (!tt::com_poke_u32_ms(pdwZone, z)) return E_POINTER;
        return refused ? E_UNEXPECTED_ : hr;
    }
    HRESULT WINAPI GetSecurityId(const WCHAR *pwszUrl, BYTE *pbSecurityId, DWORD *pcbSecurityId, ULONG_PTR dwReserved) override
    {
        if (!pwszUrl || !pbSecurityId || !pcbSecurityId) return E_INVALIDARG_;
        if (!tt_mem_writable(pcbSecurityId, sizeof(DWORD))) return E_POINTER;
        std::u16string url_s;
        if (!read_guest_wstr(pwszUrl, url_s)) return E_INVALIDARG_;
        std::string id;
        DWORD z = URLZONE_INVALID_;
        bool ok_id = false, refused = false;
        if (!compute_zone_and_secid(url_s, false, &z, &id, &ok_id, (const WCHAR *)dwReserved, &refused) || !ok_id)
            return E_INVALIDARG_;
        if (HRESULT hr = secid_refused(refused, z)) return hr;
        DWORD need = (DWORD)id.size() + 4;
        DWORD cap = 0;
        if (!tt_peek_copy(&cap, pcbSecurityId, sizeof cap)) return E_POINTER;
        if (!tt::com_poke_u32_ms(pcbSecurityId, need)) return E_POINTER;
        if (cap < need) return HRESULT_INSUF_BUF_;
        if (!tt_mem_writable(pbSecurityId, need)) return E_POINTER;
        if ((id.size() && !tt_poke_copy(pbSecurityId, id.data(), id.size())) ||
            !tt_poke_copy(pbSecurityId + id.size(), &z, 4))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI ProcessUrlAction(const WCHAR *pwszUrl, DWORD dwAction, BYTE *pPolicy, DWORD cbPolicy,
                                    BYTE *pContext, DWORD cbContext, DWORD dwFlags, DWORD dwReserved) override
    {
        (void)pContext; (void)cbContext; (void)dwFlags; (void)dwReserved;
        if (!pwszUrl || !pPolicy) return E_INVALIDARG_;
        if (cbPolicy >= sizeof(DWORD) && !tt_mem_writable(pPolicy, sizeof(DWORD))) return E_POINTER;
        DWORD z = URLZONE_INTERNET_;
        HRESULT hr = MapUrlToZone(pwszUrl, &z, 0);
        DWORD policy = URLPOLICY_DISALLOW_;
        if ((hr >= 0 || hr == E_UNEXPECTED_) && caller_zones_access() >= ZONES_NO_ZONES) {
            if (cbPolicy >= sizeof(DWORD) && !tt_poke_copy(pPolicy, &policy, sizeof policy)) return E_POINTER;
            return hr < 0 ? hr : E_INVALIDARG_;
        }
        if (hr < 0) return hr;
        policy = URLPOLICY_ALLOW_;
        if (!reg_read_zone_policy(z, dwAction, 0 /* URLZONEREG_DEFAULT */, &policy))
            return E_FAIL_;
        if (cbPolicy >= sizeof(DWORD) && !tt_poke_copy(pPolicy, &policy, sizeof policy)) return E_POINTER;
        return policy == URLPOLICY_DISALLOW_ ? S_FALSE : S_OK;
    }
    HRESULT WINAPI QueryCustomPolicy(const WCHAR *pwszUrl, const GUID *guidKey, BYTE **ppPolicy, DWORD *pcbPolicy,
                                     BYTE *pContext, DWORD cbContext, DWORD dwReserved) override
    {
        (void)pwszUrl; (void)guidKey; (void)pContext; (void)cbContext; (void)dwReserved;
        if ((ppPolicy && !tt_mem_writable(ppPolicy, sizeof(BYTE *))) ||
            (pcbPolicy && !tt_mem_writable(pcbPolicy, sizeof(DWORD))))
            return E_POINTER;
        if (ppPolicy && !tt::com_clear(ppPolicy)) return E_POINTER;
        if (pcbPolicy && !tt::com_poke_u32_ms(pcbPolicy, 0u)) return E_POINTER;
        return E_NOTFOUND;
    }
    HRESULT WINAPI SetZoneMapping(DWORD dwZone, const WCHAR *lpszPattern, DWORD dwFlags) override
    {
        if (dwZone > URLZONE_UNTRUSTED_ || !lpszPattern || dwFlags > 1) return E_INVALIDARG_;
        std::u16string pat;
        if (!read_guest_wstr(lpszPattern, pat) || pat.empty()) return E_INVALIDARG_;
        std::string low = ascii_lower((const WCHAR *)pat.c_str(), pat.size());
        pthread_mutex_lock(&lock_);
        if (dwFlags == 0 /* SZM_CREATE */) {
            bool found = false;
            for (auto &m : mappings_) if (m.pat_low == low) { m.zone = dwZone; m.pat = std::move(pat); found = true; break; }
            if (!found) {
                if (!tt::try_vec_grow(mappings_, mappings_.size() + 1u)) {
                    pthread_mutex_unlock(&lock_);
                    return E_OUTOFMEMORY_;
                }
                mappings_.push_back({ dwZone, std::move(pat), std::move(low) });
            }
        } else {
            for (size_t i = 0; i < mappings_.size(); i++)
                if (mappings_[i].zone == dwZone && mappings_[i].pat_low == low) {
                    mappings_.erase(mappings_.begin() + (ptrdiff_t)i);
                    break;
                }
        }
        securl_cache_.clear();
        pthread_mutex_unlock(&lock_);
        invalidate_zonemap_cache();
        return S_OK;
    }
    HRESULT WINAPI GetZoneMappings(DWORD dwZone, IEnumString_um **ppenumString, DWORD dwFlags) override
    {
        if (!ppenumString) return E_POINTER;
        if (!zero_out(ppenumString)) return E_POINTER;
        if (dwZone > URLZONE_UNTRUSTED_ || dwFlags != 0) return E_INVALIDARG_;
        std::vector<std::u16string> list;
        pthread_mutex_lock(&lock_);
        for (const auto &m : mappings_) {
            if (m.zone != dwZone) continue;
            std::u16string cp;
            if (!tt::try_str_reserve(cp, m.pat.size()) || !tt::try_vec_grow(list, list.size() + 1u)) {
                pthread_mutex_unlock(&lock_);
                return E_OUTOFMEMORY_;
            }
            cp.assign(m.pat);
            list.push_back(std::move(cp));
        }
        pthread_mutex_unlock(&lock_);
        auto *e = new (std::nothrow) StringEnum(std::move(list));
        return tt::com_publish_owned(ppenumString, static_cast<IEnumString_um *>(e), e);
    }
    HRESULT WINAPI ProcessUrlActionEx(const WCHAR *pwszUrl, DWORD dwAction, BYTE *pPolicy, DWORD cbPolicy,
                                      BYTE *pContext, DWORD cbContext, DWORD dwFlags, DWORD dwReserved, DWORD *pdwOutFlags) override
    {
        if (pdwOutFlags && !tt::com_poke_u32_ms(pdwOutFlags, 0u)) return E_POINTER;
        return ProcessUrlAction(pwszUrl, dwAction, pPolicy, cbPolicy, pContext, cbContext, dwFlags, dwReserved);
    }
    HRESULT WINAPI MapUrlToZoneEx2(IUri_ *pUri, DWORD *pdwZone, DWORD dwFlags, WCHAR **ppwszMappedUrl, DWORD *pdwOutFlags) override
    {
        (void)dwFlags;
        if ((ppwszMappedUrl && !tt_mem_writable(ppwszMappedUrl, sizeof(WCHAR *))) ||
            (pdwOutFlags && !tt_mem_writable(pdwOutFlags, sizeof(DWORD))) ||
            (pdwZone && !tt_mem_writable(pdwZone, sizeof(DWORD))))
            return E_POINTER;
        if (ppwszMappedUrl && !tt::com_clear(ppwszMappedUrl)) return E_POINTER;
        if (pdwOutFlags && !tt::com_poke_u32_ms(pdwOutFlags, 0u)) return E_POINTER;
        if (!pdwZone) return E_INVALIDARG_;
        DWORD z = URLZONE_INVALID_;
        if (!pUri) {
            if (!tt::com_poke_u32_ms(pdwZone, z)) return E_POINTER;
            return E_INVALIDARG_;
        }
        std::u16string url;
        if (!iuri_get_str(pUri, Uri_PROPERTY_ABSOLUTE_URI_, url) &&
            !iuri_get_str(pUri, Uri_PROPERTY_DISPLAY_URI_, url))
            iuri_get_str(pUri, Uri_PROPERTY_RAW_URI_, url);
        bool refused = false, ok = compute_zone_and_secid(url, true, &z, nullptr, nullptr, nullptr, &refused);
        if (!tt::com_poke_u32_ms(pdwZone, z)) return E_POINTER;
        if (!ok) return E_INVALIDARG_;
        /* no mapped URL, and this flag with every zone (Win11 26100, q1440.zone.MapUrlToZoneEx2.*) */
        const DWORD found = 0x80000000;
        if (pdwOutFlags && z != URLZONE_INVALID_ && !tt::com_poke_u32_ms(pdwOutFlags, found)) return E_POINTER;
        return refused ? E_UNEXPECTED_ : S_OK;
    }
    HRESULT WINAPI ProcessUrlActionEx2(IUri_ *pUri, DWORD dwAction, BYTE *pPolicy, DWORD cbPolicy,
                                       BYTE *pContext, DWORD cbContext, DWORD dwFlags, ULONG_PTR dwReserved, DWORD *pdwOutFlags) override
    {
        if (!pUri) return E_INVALIDARG_;
        std::u16string url;
        if (!iuri_get_str(pUri, Uri_PROPERTY_ABSOLUTE_URI_, url)) iuri_get_str(pUri, Uri_PROPERTY_DISPLAY_URI_, url);
        return ProcessUrlActionEx((const WCHAR *)url.c_str(), dwAction, pPolicy, cbPolicy, pContext, cbContext, dwFlags, (DWORD)dwReserved, pdwOutFlags);
    }
    HRESULT WINAPI GetSecurityIdEx2(IUri_ *pUri, BYTE *pbSecurityId, DWORD *pcbSecurityId, ULONG_PTR dwReserved) override
    {
        if (!pUri || !pcbSecurityId) return E_INVALIDARG_;
        /* no buffer: S_OK with the size untouched (Win11 26100; Wine's sec_mgr.c 1816 expects E_INVALIDARG) */
        if (!pbSecurityId) return S_OK;
        if (!tt_mem_writable(pcbSecurityId, sizeof(DWORD))) return E_POINTER;
        std::u16string url;
        if (!iuri_get_str(pUri, Uri_PROPERTY_ABSOLUTE_URI_, url) &&
            !iuri_get_str(pUri, Uri_PROPERTY_DISPLAY_URI_, url))
            iuri_get_str(pUri, Uri_PROPERTY_RAW_URI_, url);
        std::string id;
        DWORD z = URLZONE_INVALID_;
        bool ok_id = false, refused = false;
        if (!compute_zone_and_secid(url, true, &z, &id, &ok_id, (const WCHAR *)dwReserved, &refused) || !ok_id)
            return E_INVALIDARG_;
        if (HRESULT hr = secid_refused(refused, z)) return hr;
        DWORD need = (DWORD)id.size() + 4;
        DWORD cap = 0;
        if (!tt_peek_copy(&cap, pcbSecurityId, sizeof cap)) return E_POINTER;
        if (!tt::com_poke_u32_ms(pcbSecurityId, need)) return E_POINTER;
        if (cap < need) return HRESULT_INSUF_BUF_;
        if (!tt_mem_writable(pbSecurityId, need)) return E_POINTER;
        if ((id.size() && !tt_poke_copy(pbSecurityId, id.data(), id.size())) ||
            !tt_poke_copy(pbSecurityId + id.size(), &z, 4))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI QueryCustomPolicyEx2(IUri_ *pUri, const GUID *guidKey, BYTE **ppPolicy, DWORD *pcbPolicy,
                                        BYTE *pContext, DWORD cbContext, ULONG_PTR dwReserved) override
    {
        if (!pUri) return E_INVALIDARG_;
        std::u16string url;
        if (!iuri_get_str(pUri, Uri_PROPERTY_ABSOLUTE_URI_, url)) iuri_get_str(pUri, Uri_PROPERTY_DISPLAY_URI_, url);
        return QueryCustomPolicy((const WCHAR *)url.c_str(), guidKey, ppPolicy, pcbPolicy, pContext, cbContext, (DWORD)dwReserved);
    }
};

class ZoneManager final : public tt::Com<ZoneManager, IInternetZoneManagerEx2_> {
    struct ActionPol { DWORD action; DWORD policy; };
    struct CustomPol { GUID key; tt::TryBuf data; };
    struct ZoneData {
        ZONEATTRIBUTES_ attr;
        std::vector<ActionPol> actions;
        std::vector<CustomPol> custom;
    };
    struct EnumEntry {
        DWORD id;
        std::vector<DWORD> zones;
    };

    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    ZoneData zones_[5] = {};
    std::vector<EnumEntry> enums_;
    DWORD next_enum_ = 1;

    static void copy_u16_buf(WCHAR *dst, size_t cap, const char16_t *src)
    {
        size_t i = 0;
        while (i + 1 < cap && src[i]) { dst[i] = (WCHAR)src[i]; i++; }
        dst[i] = 0;
    }

public:
    ZoneManager()
    {
        ensure_ie_zones_reg();
        for (int i = 0; i < 5; i++) {
            zones_[i].attr.cbSize = sizeof(ZONEATTRIBUTES_);
            copy_u16_buf(zones_[i].attr.szDisplayName, 260, g_default_zones[i].name);
            copy_u16_buf(zones_[i].attr.szDescription, 200, g_default_zones[i].desc);
            copy_u16_buf(zones_[i].attr.szIconPath, 260, g_default_zones[i].icon);
            zones_[i].attr.dwTemplateMinLevel = g_default_zones[i].min_lvl;
            zones_[i].attr.dwTemplateRecommended = g_default_zones[i].rec_lvl;
            zones_[i].attr.dwTemplateCurrentLevel = g_default_zones[i].cur_lvl;
            zones_[i].attr.dwFlags = g_default_zones[i].flags;
        }
    }
    ~ZoneManager() { pthread_mutex_destroy(&lock_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IInternetZoneManager_, &IID_IInternetZoneManagerEx_, &IID_IInternetZoneManagerEx2_ });
    }

    HRESULT WINAPI GetZoneAttributes(DWORD dwZone, ZONEATTRIBUTES_ *pZoneAttributes) override
    {
        return GetZoneAttributesEx(dwZone, pZoneAttributes, 0);
    }

    HRESULT WINAPI SetZoneAttributes(DWORD dwZone, ZONEATTRIBUTES_ *pZoneAttributes) override
    {
        if (!pZoneAttributes) return E_INVALIDARG_;
        if (!tt_mem_readable(pZoneAttributes, sizeof(ZONEATTRIBUTES_))) return E_POINTER;
        ZONEATTRIBUTES_ copy;
        memcpy(&copy, pZoneAttributes, sizeof copy);
        copy.cbSize = sizeof(ZONEATTRIBUTES_);
        copy.szDisplayName[259] = 0;
        copy.szDescription[199] = 0;
        copy.szIconPath[259] = 0;
        if (dwZone <= URLZONE_UNTRUSTED_) {
            pthread_mutex_lock(&lock_);
            zones_[dwZone].attr = copy;
            pthread_mutex_unlock(&lock_);
        }
        /* Persist to existing registry key without creating a new key (Win11 26100) */
        auto fn_open  = (pRegOpenKeyExW_t)UM_API("advapi32", "RegOpenKeyExW");
        auto fn_set   = (pRegSetValueExW_t)UM_API("advapi32", "RegSetValueExW");
        auto fn_close = (pRegCloseKey_t)UM_API("advapi32", "RegCloseKey");
        if (fn_open && fn_set && fn_close) {
            char zbuf[32];
            snprintf(zbuf, sizeof zbuf, "%u", (unsigned)dwZone);
            std::u16string sub = u"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Zones\\" + tt_ascii_to_u16(zbuf);
            HANDLE hk = nullptr;
            if (fn_open(HKEY_CU_UM, (const WCHAR *)sub.c_str(), 0, KEY_WRITE_UM, &hk) == 0 && hk) {
                fn_set(hk, (const WCHAR *)u"DisplayName", 0, 1, (const BYTE *)copy.szDisplayName,
                       (DWORD)((um_wlen(copy.szDisplayName) + 1) * sizeof(WCHAR)));
                fn_set(hk, (const WCHAR *)u"Description", 0, 1, (const BYTE *)copy.szDescription,
                       (DWORD)((um_wlen(copy.szDescription) + 1) * sizeof(WCHAR)));
                fn_set(hk, (const WCHAR *)u"Icon", 0, 1, (const BYTE *)copy.szIconPath,
                       (DWORD)((um_wlen(copy.szIconPath) + 1) * sizeof(WCHAR)));
                fn_set(hk, (const WCHAR *)u"MinLevel", 0, 4, (const BYTE *)&copy.dwTemplateMinLevel, sizeof(DWORD));
                fn_set(hk, (const WCHAR *)u"RecommendedLevel", 0, 4, (const BYTE *)&copy.dwTemplateRecommended, sizeof(DWORD));
                fn_set(hk, (const WCHAR *)u"CurrentLevel", 0, 4, (const BYTE *)&copy.dwTemplateCurrentLevel, sizeof(DWORD));
                fn_set(hk, (const WCHAR *)u"Flags", 0, 4, (const BYTE *)&copy.dwFlags, sizeof(DWORD));
                fn_close(hk);
            }
        }
        return S_OK;
    }

    HRESULT WINAPI GetZoneCustomPolicy(DWORD dwZone, const GUID *guidKey, BYTE **ppPolicy, DWORD *pcbPolicy, DWORD urlZoneReg) override
    {
        (void)urlZoneReg;
        if (!guidKey || !ppPolicy || !pcbPolicy) return E_INVALIDARG_;
        if (!tt_mem_readable(guidKey, sizeof(GUID)) ||
            !tt_mem_writable(ppPolicy, sizeof(*ppPolicy)) ||
            !tt_mem_writable(pcbPolicy, sizeof(*pcbPolicy)))
            return E_POINTER;
        if (!zero_out(ppPolicy) || !tt::com_poke_u32_ms(pcbPolicy, 0u))
            return E_POINTER;
        if (dwZone > URLZONE_UNTRUSTED_) return E_INVALIDARG_;

        GUID k;
        if (!tt_peek_copy(&k, guidKey, sizeof k)) return E_POINTER;
        tt::TryBuf found;
        bool ok = false;
        bool oom = false;
        pthread_mutex_lock(&lock_);
        for (const auto &c : zones_[dwZone].custom) {
            if (c.key == k) {
                if (c.data.size() && !found.append(c.data.data(), c.data.size())) oom = true;
                ok = true;
                break;
            }
        }
        pthread_mutex_unlock(&lock_);
        if (oom) return E_OUTOFMEMORY_;
        if (!ok) return E_NOTFOUND;
        BYTE *buf = (BYTE *)tt_CoTaskMemAlloc(found.size() ? found.size() : 1);
        if (!buf) return E_OUTOFMEMORY_;
        if (found.size()) memcpy(buf, found.data(), found.size());
        DWORD sz = (DWORD)found.size();
        if (!tt::com_poke_u32_ms(pcbPolicy, sz)) { tt_CoTaskMemFree(buf); return E_POINTER; }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppPolicy), buf)) {
            (void)tt::com_poke_u32_ms(pcbPolicy, 0u);
            tt_CoTaskMemFree(buf);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI SetZoneCustomPolicy(DWORD dwZone, const GUID *guidKey, BYTE *pPolicy, DWORD cbPolicy, DWORD urlZoneReg) override
    {
        (void)urlZoneReg;
        if (dwZone > URLZONE_UNTRUSTED_ || !guidKey || (cbPolicy && !pPolicy)) return E_INVALIDARG_;
        if (!tt_mem_readable(guidKey, sizeof(GUID)) || (cbPolicy && !tt_mem_readable(pPolicy, cbPolicy)))
            return E_POINTER;
        GUID k;
        if (!tt_peek_copy(&k, guidKey, sizeof k)) return E_POINTER;
        tt::TryBuf data;
        if (cbPolicy) {
            /* Stage in 2 KiB fault-safe chunks (< 4 KiB guard page) to avoid large unprobed stack frames and survive concurrent unmaps */
            BYTE chunk[2048];
            DWORD off = 0;
            while (off < cbPolicy) {
                DWORD n = cbPolicy - off < sizeof(chunk) ? cbPolicy - off : (DWORD)sizeof(chunk);
                if (!tt_peek_copy(chunk, pPolicy + off, n)) return E_POINTER;
                if (!data.append(chunk, n)) return E_OUTOFMEMORY_;
                off += n;
            }
        }
        pthread_mutex_lock(&lock_);
        bool updated = false;
        for (auto &c : zones_[dwZone].custom) {
            if (c.key == k) { c.data = std::move(data); updated = true; break; }
        }
        if (!updated) {
            if (!tt::try_vec_grow(zones_[dwZone].custom, zones_[dwZone].custom.size() + 1u)) {
                pthread_mutex_unlock(&lock_);
                return E_OUTOFMEMORY_;
            }
            zones_[dwZone].custom.push_back({ k, std::move(data) });
        }
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI GetZoneActionPolicy(DWORD dwZone, DWORD dwAction, BYTE *pPolicy, DWORD cbPolicy, DWORD urlZoneReg) override
    {
        return GetZoneActionPolicyEx(dwZone, dwAction, pPolicy, cbPolicy, urlZoneReg, 0);
    }

    HRESULT WINAPI SetZoneActionPolicy(DWORD dwZone, DWORD dwAction, BYTE *pPolicy, DWORD cbPolicy, DWORD urlZoneReg) override
    {
        return SetZoneActionPolicyEx(dwZone, dwAction, pPolicy, cbPolicy, urlZoneReg, 0);
    }

    HRESULT WINAPI PromptAction(DWORD dwAction, HWND hwndParent, const WCHAR *pwszUrl, const WCHAR *pwszText, DWORD dwPromptFlags) override
    {
        (void)dwAction; (void)hwndParent; (void)pwszUrl; (void)pwszText; (void)dwPromptFlags;
        return S_OK;
    }

    HRESULT WINAPI LogAction(DWORD dwAction, const WCHAR *pwszUrl, const WCHAR *pwszText, DWORD dwLogFlags) override
    {
        (void)dwAction; (void)pwszUrl; (void)pwszText; (void)dwLogFlags;
        return S_OK;
    }

    HRESULT WINAPI CreateZoneEnumerator(DWORD *pdwEnum, DWORD *pdwCount, DWORD dwFlags) override
    {
        if (!pdwEnum || !pdwCount || dwFlags != 0) return E_INVALIDARG_;
        if (!tt_mem_writable(pdwEnum, sizeof(DWORD)) || !tt_mem_writable(pdwCount, sizeof(DWORD))) return E_POINTER;
        std::vector<DWORD> zones;
        if (!tt::try_vec_grow(zones, 5u)) return E_OUTOFMEMORY_;
        for (DWORD i = 0; i < 5u; i++) zones.push_back(i);
        pthread_mutex_lock(&lock_);
        if (!tt::try_vec_grow(enums_, enums_.size() + 1u)) {
            pthread_mutex_unlock(&lock_);
            return E_OUTOFMEMORY_;
        }
        DWORD id = next_enum_++;
        if (id == 0) id = next_enum_++;
        enums_.push_back({ id, std::move(zones) });
        pthread_mutex_unlock(&lock_);
        if (!tt::com_poke_u32_ms(pdwEnum, id) || !tt::com_poke_u32_ms(pdwCount, 5u)) {
            DestroyZoneEnumerator(id);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI GetZoneAt(DWORD dwEnum, DWORD dwIndex, DWORD *pdwZone) override
    {
        if (!pdwZone || !tt_mem_writable(pdwZone, sizeof(DWORD))) return E_INVALIDARG_;
        pthread_mutex_lock(&lock_);
        for (const auto &e : enums_) {
            if (e.id == dwEnum) {
                if (dwIndex >= e.zones.size()) { pthread_mutex_unlock(&lock_); return E_INVALIDARG_; }
                DWORD z = e.zones[dwIndex];
                pthread_mutex_unlock(&lock_);
                return tt::com_poke_u32_ms(pdwZone, z) ? S_OK : E_POINTER;
            }
        }
        pthread_mutex_unlock(&lock_);
        return E_INVALIDARG_;
    }

    HRESULT WINAPI DestroyZoneEnumerator(DWORD dwEnum) override
    {
        pthread_mutex_lock(&lock_);
        for (size_t i = 0; i < enums_.size(); i++) {
            if (enums_[i].id == dwEnum) {
                enums_.erase(enums_.begin() + (ptrdiff_t)i);
                pthread_mutex_unlock(&lock_);
                return S_OK;
            }
        }
        pthread_mutex_unlock(&lock_);
        return E_INVALIDARG_;
    }

    HRESULT WINAPI CopyTemplatePoliciesToZone(DWORD dwTemplate, DWORD dwZone, DWORD dwReserved) override
    {
        if (dwZone > URLZONE_UNTRUSTED_ || dwReserved != 0) return E_INVALIDARG_;
        pthread_mutex_lock(&lock_);
        zones_[dwZone].attr.dwTemplateCurrentLevel = dwTemplate;
        zones_[dwZone].actions.clear();
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI GetZoneActionPolicyEx(DWORD dwZone, DWORD dwAction, BYTE *pPolicy, DWORD cbPolicy, DWORD urlZoneReg, DWORD dwFlags) override
    {
        (void)dwFlags;
        if (dwZone > URLZONE_UNTRUSTED_ || !pPolicy || cbPolicy < sizeof(DWORD)) return E_INVALIDARG_;
        if (!tt_mem_writable(pPolicy, cbPolicy)) return E_POINTER;
        DWORD pol = 0;
        bool found = false;
        pthread_mutex_lock(&lock_);
        for (const auto &a : zones_[dwZone].actions) {
            if (a.action == dwAction) { pol = a.policy; found = true; break; }
        }
        pthread_mutex_unlock(&lock_);
        if (!found && !reg_read_zone_policy(dwZone, dwAction, urlZoneReg, &pol))
            return E_FAIL_;
        return tt_poke_copy(pPolicy, &pol, sizeof pol) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI SetZoneActionPolicyEx(DWORD dwZone, DWORD dwAction, BYTE *pPolicy, DWORD cbPolicy, DWORD urlZoneReg, DWORD dwFlags) override
    {
        (void)urlZoneReg; (void)dwFlags;
        if (dwZone > URLZONE_UNTRUSTED_ || !pPolicy || cbPolicy < sizeof(DWORD)) return E_INVALIDARG_;
        if (!tt_mem_readable(pPolicy, cbPolicy)) return E_POINTER;
        DWORD pol = 0;
        if (!tt_peek_copy(&pol, pPolicy, sizeof pol)) return E_POINTER;
        pthread_mutex_lock(&lock_);
        bool found = false;
        for (auto &a : zones_[dwZone].actions) {
            if (a.action == dwAction) { a.policy = pol; found = true; break; }
        }
        if (!found) {
            if (!tt::try_vec_grow(zones_[dwZone].actions, zones_[dwZone].actions.size() + 1u)) {
                pthread_mutex_unlock(&lock_);
                return E_OUTOFMEMORY_;
            }
            zones_[dwZone].actions.push_back({ dwAction, pol });
        }
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI GetZoneAttributesEx(DWORD dwZone, ZONEATTRIBUTES_ *pZoneAttributes, DWORD dwFlags) override
    {
        (void)dwFlags;
        if (!pZoneAttributes) return E_INVALIDARG_;
        if (dwZone > URLZONE_UNTRUSTED_) return E_FAIL_;
        if (!tt_mem_writable(pZoneAttributes, sizeof(ZONEATTRIBUTES_))) return E_POINTER;
        DWORD saved_cb = 0;
        if (!tt_peek_copy(&saved_cb, &pZoneAttributes->cbSize, sizeof saved_cb)) return E_POINTER;
        ZONEATTRIBUTES_ copy;
        pthread_mutex_lock(&lock_);
        copy = zones_[dwZone].attr;
        pthread_mutex_unlock(&lock_);
        copy.cbSize = saved_cb; /* IE8+/Win11 leaves caller's cbSize untouched */
        return tt_poke_copy(pZoneAttributes, &copy, sizeof copy) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI GetZoneSecurityState(DWORD dwZoneIndex, BOOL fRespectPolicy, DWORD *pdwState, BOOL *pfPolicyEncountered) override
    {
        (void)fRespectPolicy;
        if (dwZoneIndex > URLZONE_UNTRUSTED_ || !pdwState) return E_INVALIDARG_;
        if (!tt_mem_writable(pdwState, sizeof(DWORD)) ||
            (pfPolicyEncountered && !tt_mem_writable(pfPolicyEncountered, sizeof(BOOL))))
            return E_POINTER;
        if (!tt::com_poke_u32_ms(pdwState, 0u /* SECURITY_IE_STATE_GREEN */)) return E_POINTER;
        if (pfPolicyEncountered && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfPolicyEncountered), 0u)) return E_POINTER;
        return S_OK;
    }

    HRESULT WINAPI GetIESecurityState(BOOL fRespectPolicy, DWORD *pdwState, BOOL *pfPolicyEncountered, BOOL fNoCache) override
    {
        (void)fRespectPolicy; (void)fNoCache;
        if (!pdwState || !tt_mem_writable(pdwState, sizeof(DWORD))) return E_INVALIDARG_;
        if (pfPolicyEncountered && !tt_mem_writable(pfPolicyEncountered, sizeof(BOOL))) return E_POINTER;
        if (!tt::com_poke_u32_ms(pdwState, 0u)) return E_POINTER;
        if (pfPolicyEncountered && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfPolicyEncountered), 0u)) return E_POINTER;
        return S_OK;
    }

    HRESULT WINAPI FixUnsecureSettings() override { return S_OK; }
};

struct NsEntry {
    ComSlot<tt::IUnknown> cf;
    GUID clsid;
    std::string key;
};

class InternetSession;
static bool session_find_namespace(InternetSession &sess, const std::string &scheme_lo,
                                   tt::IUnknown **cf_out, GUID *clsid_out);
static bool session_find_mime_filter(InternetSession &sess, const std::string &mime_lo,
                                     tt::IUnknown **cf_out, GUID *clsid_out);

class BindProtocolObj final : public IInternetProtocolEx_um {
    static constexpr DWORD PI_MIMEVERIFICATION_ = 0x00000010u;
    static constexpr DWORD PI_APARTMENTTHREADED_ = 0x00000100u;
    static constexpr DWORD PI_FILTER_MODE_      = 0x00000002u;
    static constexpr DWORD PI_FORCE_ASYNC_      = 0x00000004u;
    static constexpr DWORD BSCF_FIRST_          = 0x00000001u;
    static constexpr DWORD BSCF_INTERMEDIATE_   = 0x00000002u;
    static constexpr DWORD BSCF_LAST_           = 0x00000004u;
    static constexpr DWORD BSCF_DATAFULLYAVAIL_ = 0x00000008u;
    static constexpr HRESULT INET_E_REDIRECT_FAILED_ = (HRESULT)0x800C0014u;
    static constexpr DWORD BINDINFO_OPTIONS_DISABLEAUTOREDIRECTS_ = 0x40000000u;
    static constexpr int MAX_REDIRECTS_ = 10; /* Win11 urlmon default redirect limit (pinned by wave_1306_urlmon_closure) */

    /* Separate COM object handed to a MIME filter as both pfd.pProtocol and pOIProtSink.
     * Does NOT hold a permanent ref on BindProtocolObj (avoiding cycles); detached under mu_
     * on Terminate/redirect/destructor and pins owner briefly per call. */
    class FilterProtocolShim final : public IInternetProtocol_um {
        struct ShimSink final : IInternetProtocolSink_um {
            FilterProtocolShim *s;
            explicit ShimSink(FilterProtocolShim *o) : s(o) {}
            HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return s->QueryInterface(iid, out); }
            ULONG WINAPI AddRef() override { return s->AddRef(); }
            ULONG WINAPI Release() override { return s->Release(); }
            HRESULT WINAPI Switch(PROTOCOLDATA_um *pd) override
            {
                BindProtocolObj *o = s->acquire_owner();
                if (!o) return E_FAIL_;
                tt::CallRefs refs;
                refs.hold(o);
                return o->handle_sink_switch(pd);
            }
            HRESULT WINAPI ReportProgress(ULONG code, const WCHAR *text) override
            {
                BindProtocolObj *o = s->acquire_owner();
                if (!o) return S_OK;
                tt::CallRefs refs;
                refs.hold(o);
                return o->handle_sink_progress(code, text, true);
            }
            HRESULT WINAPI ReportData(DWORD bscf, ULONG prog, ULONG maxp) override
            {
                BindProtocolObj *o = s->acquire_owner();
                if (!o) return S_OK;
                tt::CallRefs refs;
                refs.hold(o);
                return o->handle_sink_data(bscf, prog, maxp);
            }
            HRESULT WINAPI ReportResult(HRESULT hr_in, DWORD err, const WCHAR *res) override
            {
                BindProtocolObj *o = s->acquire_owner();
                if (!o) return S_OK;
                tt::CallRefs refs;
                refs.hold(o);
                return o->handle_sink_result(hr_in, err, res);
            }
        } sink_{ this };
        LONG refs_ = 1;
        pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
        BindProtocolObj *owner_;

        BindProtocolObj *acquire_owner()
        {
            pthread_mutex_lock(&mu_);
            BindProtocolObj *o = owner_;
            if (o && !o->try_pin()) o = nullptr;
            pthread_mutex_unlock(&mu_);
            return o;
        }
    public:
        explicit FilterProtocolShim(BindProtocolObj *o) : owner_(o) {}
        ~FilterProtocolShim() { pthread_mutex_destroy(&mu_); }
        void detach()
        {
            pthread_mutex_lock(&mu_);
            owner_ = nullptr;
            pthread_mutex_unlock(&mu_);
        }
        IInternetProtocolSink_um *sink_iface() { return &sink_; }
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            if (!out) return E_POINTER;
            if (!zero_out(out)) return E_POINTER;
            const GUID *piid = tt_refiid_ptr(iid);
            if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
            if (*piid == IID_IUnknown || *piid == IID_IInternetProtocolRoot_um || *piid == IID_IInternetProtocol_um)
                return tt::com_publish(out, static_cast<IInternetProtocol_um *>(this), this);
            if (*piid == IID_IInternetProtocolSink_um)
                return tt::com_publish(out, static_cast<IInternetProtocolSink_um *>(&sink_), this);
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI [[gnu::noinline]] Release() override
        {
            LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
            if (!r) delete this;
            return (ULONG)r;
        }
        template <size_t Slot, class Fn>
        HRESULT call_inner(HRESULT fallback, Fn &&fn)
        {
            BindProtocolObj *o = acquire_owner();
            if (!o) return fallback;
            tt::CallRefs refs;
            refs.hold(o);
            IInternetProtocol_um *in = o->acquire_inner_raw();
            if (!in) return fallback;
            refs.hold(in, [](void *p) { tt::com_release_safe(static_cast<IInternetProtocol_um *>(p)); });
            if (!tt_probe_com_slots(in, { Slot }, false)) return fallback;
            tt::AppCall app;
            return fn(in);
        }
        HRESULT WINAPI Start(const WCHAR *, IInternetProtocolSink_um *, IInternetBindInfo_um *, DWORD, ULONG_PTR) override { return E_NOTIMPL; }
        HRESULT WINAPI Continue(PROTOCOLDATA_um *pd) override
        {
            BindProtocolObj *o = acquire_owner();
            if (!o) return E_FAIL_;
            tt::CallRefs refs;
            refs.hold(o);
            return o->continue_inner(pd);
        }
        HRESULT WINAPI Abort(HRESULT hr_in, DWORD opt) override
        {
            return call_inner<5>(S_OK, [&](IInternetProtocol_um *in) { return in->Abort(hr_in, opt); });
        }
        HRESULT WINAPI Terminate(DWORD opt) override
        {
            (void)opt;
            return call_inner<6>(S_OK, [](IInternetProtocol_um *in) { return in->Terminate(0); });
        }
        HRESULT WINAPI Suspend() override
        {
            return call_inner<7>(E_NOTIMPL, [](IInternetProtocol_um *in) { return in->Suspend(); });
        }
        HRESULT WINAPI Resume() override
        {
            return call_inner<8>(E_NOTIMPL, [](IInternetProtocol_um *in) { return in->Resume(); });
        }
        HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override
        {
            BindProtocolObj *o = acquire_owner();
            if (!o) {
                if (pcbRead && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbRead), 0u)) return E_POINTER;
                return S_FALSE;
            }
            tt::CallRefs refs;
            refs.hold(o);
            return o->read_inner_with_buf(pv, cb, pcbRead);
        }
        HRESULT WINAPI Seek(int64_t m, DWORD d, uint64_t *np) override
        {
            return call_inner<10>(E_NOTIMPL, [&](IInternetProtocol_um *in) { return in->Seek(m, d, np); });
        }
        HRESULT WINAPI LockRequest(DWORD opt) override
        {
            return call_inner<11>(S_OK, [&](IInternetProtocol_um *in) { return in->LockRequest(opt); });
        }
        HRESULT WINAPI UnlockRequest() override
        {
            return call_inner<12>(S_OK, [](IInternetProtocol_um *in) { return in->UnlockRequest(); });
        }
    };

    LONG refs_ = 1;
    bool try_pin()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0 && cur < 0x20000000L) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    InternetSession *sess_;
    LONG prio_ = 0;
    DWORD grf_pi_ = 0;
    int redirect_count_ = 0;
    std::u16string cur_url_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cont_cv_ = PTHREAD_COND_INITIALIZER;
    std::vector<pid_t> cont_tids_;

    void drop_ended_cont_locked()
    {
        for (size_t i = 0; i < cont_tids_.size(); ) {
            if (tt_thread_tid_stopped(cont_tids_[i], false))
                cont_tids_.erase(cont_tids_.begin() + (ptrdiff_t)i);
            else
                i++;
        }
    }
    bool has_other_cont_locked() const
    {
        pid_t self = tt_current()->tid;
        for (pid_t t : cont_tids_) if (t != self) return true;
        return false;
    }
    ComSlot<tt::IUnknown> inner_unk_;
    ComSlot<IInternetProtocol_um> inner_;
    ComSlot<IInternetProtocol_um> filter_proto_;
    ComSlot<IInternetProtocolSink_um> filter_sink_;
    FilterProtocolShim *filter_shim_ = nullptr;
    ComSlot<IInternetProtocolSink_um> outer_sink_;
    ComSlot<IInternetBindInfo_um> outer_bi_;
    ComSlot<IBindCallbackRedirect_um> redirect_cb_;
    std::vector<PROTOCOLDATA_um *> switch_copies_;

    bool reported_result_ = false;
    bool terminated_ = false;
    bool aborted_ = false;
    bool mime_verified_ = false;
    bool need_sniff_ = false;
    bool first_data_sent_ = false;
    bool sniff_eof_ = false;
    int in_sniff_read_ = 0;
    int in_outer_report_data_ = 0;
    bool has_pending_res_ = false;
    HRESULT pending_res_hr_ = S_OK;
    DWORD pending_res_err_ = 0;
    std::u16string pending_res_str_;
    bool pending_res_has_str_ = false;
    std::u16string proposed_mime_;
    uint8_t sniff_buf_[2048] = {};
    ULONG sniff_len_ = 0;
    ULONG sniff_pos_ = 0;
    ULONG last_prog_ = 0;
    ULONG last_max_ = 0;

    struct BindInfoTearOff final : IInternetBindInfo_um {
        BindProtocolObj *p;
        explicit BindInfoTearOff(BindProtocolObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetBindInfo(DWORD *grfBINDF, BINDINFO_ *pbindinfo) override
        {
            tt::CallRefs refs;
            p->AddRef();
            refs.hold(p);
            ComPin<IInternetBindInfo_um> bi;
            ComPin<IInternetProtocolSink_um> sink;
            pthread_mutex_lock(&p->mu_);
            bi.hold(p->outer_bi_.pin_node());
            sink.hold(p->outer_sink_.pin_node());
            bool have_rcb = (bool)p->redirect_cb_;
            pthread_mutex_unlock(&p->mu_);
            if (!bi || !com_vtbl_ok(bi.get(), 4)) return E_FAIL_;
            HRESULT hr = E_FAIL_;
            { tt::AppCall app; hr = bi->GetBindInfo(grfBINDF, pbindinfo); }
            if (!have_rcb && SUCCEEDED(hr) && pbindinfo && tt_mem_readable(pbindinfo, sizeof(BINDINFO_)) &&
                (pbindinfo->dwOptions & BINDINFO_OPTIONS_DISABLEAUTOREDIRECTS_) && sink && com_vtbl_ok(sink.get(), 3)) {
                IServiceProvider_um *sp = nullptr;
                HRESULT qhr = um_qi_local(sink.get(), IID_IServiceProvider_um, &sp);
                if (SUCCEEDED(qhr) && sp) {
                    refs.hold(sp, um_rel_unk);
                    if (com_vtbl_ok(sp, 4)) {
                        IBindCallbackRedirect_um *rcb = nullptr;
                        HRESULT shr = um_qs_local(sp, IID_IBindCallbackRedirect_um, IID_IBindCallbackRedirect_um, &rcb);
                        if (SUCCEEDED(shr) && rcb && com_vtbl_ok(rcb, 4)) {
                            ComPin<IBindCallbackRedirect_um> sp_rcb(tt::ComBoxNode<IBindCallbackRedirect_um>::adopt(rcb));
                            if (sp_rcb) {
                                ComPin<IBindCallbackRedirect_um> old_rcb;
                                pthread_mutex_lock(&p->mu_);
                                old_rcb.hold(p->redirect_cb_.take_node());
                                p->redirect_cb_.set_node(sp_rcb.take());
                                pthread_mutex_unlock(&p->mu_);
                                old_rcb.reset();
                            }
                        } else if (SUCCEEDED(shr) && rcb) {
                            tt::com_release_safe(rcb);
                        }
                    }
                }
            }
            return hr;
        }
        HRESULT WINAPI GetBindString(ULONG ulStringType, WCHAR **ppwzStr, ULONG cEl, ULONG *pcElFetched) override
        {
            ComPin<IInternetBindInfo_um> bi;
            pthread_mutex_lock(&p->mu_);
            bi.hold(p->outer_bi_.pin_node());
            pthread_mutex_unlock(&p->mu_);
            if (!bi || !com_vtbl_ok(bi.get(), 5)) return E_NOINTERFACE;
            HRESULT hr = E_NOINTERFACE;
            { tt::AppCall app; hr = bi->GetBindString(ulStringType, ppwzStr, cEl, pcElFetched); }
            return hr;
        }
    } bi_to_{ this };

    struct SinkTearOff final : IInternetProtocolSink_um {
        BindProtocolObj *p;
        explicit SinkTearOff(BindProtocolObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI Switch(PROTOCOLDATA_um *pd) override
        {
            tt::CallRefs self_ref;
            p->AddRef();
            self_ref.hold(p);
            ComPin<IInternetProtocolSink_um> fs;
            pthread_mutex_lock(&p->mu_);
            fs.hold(p->filter_sink_.pin_node());
            pthread_mutex_unlock(&p->mu_);
            if (fs && com_vtbl_ok(fs.get(), 4)) { HRESULT hr; { tt::AppCall app; hr = fs->Switch(pd); } return hr; }
            fs.reset();
            return p->handle_sink_switch(pd);
        }
        HRESULT WINAPI ReportProgress(ULONG code, const WCHAR *text) override
        {
            tt::CallRefs self_ref;
            p->AddRef();
            self_ref.hold(p);
            ComPin<IInternetProtocolSink_um> fs;
            pthread_mutex_lock(&p->mu_);
            fs.hold(p->filter_sink_.pin_node());
            pthread_mutex_unlock(&p->mu_);
            if (fs && com_vtbl_ok(fs.get(), 5)) { HRESULT hr; { tt::AppCall app; hr = fs->ReportProgress(code, text); } return hr; }
            fs.reset();
            return p->handle_sink_progress(code, text, false);
        }
        HRESULT WINAPI ReportData(DWORD bscf, ULONG prog, ULONG maxp) override
        {
            tt::CallRefs self_ref;
            p->AddRef();
            self_ref.hold(p);
            ComPin<IInternetProtocolSink_um> fs;
            pthread_mutex_lock(&p->mu_);
            fs.hold(p->filter_sink_.pin_node());
            pthread_mutex_unlock(&p->mu_);
            if (fs && com_vtbl_ok(fs.get(), 6)) { HRESULT hr; { tt::AppCall app; hr = fs->ReportData(bscf, prog, maxp); } return hr; }
            fs.reset();
            return p->handle_sink_data(bscf, prog, maxp);
        }
        HRESULT WINAPI ReportResult(HRESULT hr, DWORD err, const WCHAR *res) override
        {
            tt::CallRefs self_ref;
            p->AddRef();
            self_ref.hold(p);
            ComPin<IInternetProtocolSink_um> fs;
            pthread_mutex_lock(&p->mu_);
            fs.hold(p->filter_sink_.pin_node());
            pthread_mutex_unlock(&p->mu_);
            if (fs && hr != INET_E_REDIRECT_FAILED_ && com_vtbl_ok(fs.get(), 7)) {
                HRESULT r; { tt::AppCall app; r = fs->ReportResult(hr, err, res); } return r;
            }
            fs.reset();
            return p->handle_sink_result(hr, err, res);
        }
    } sink_to_{ this };

    struct PrioTearOff final : IInternetPriority_um {
        BindProtocolObj *p;
        explicit PrioTearOff(BindProtocolObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI SetPriority(LONG n) override
        {
            pthread_mutex_lock(&p->mu_);
            p->prio_ = n;
            pthread_mutex_unlock(&p->mu_);
            return S_OK;
        }
        HRESULT WINAPI GetPriority(LONG *pn) override
        {
            if (!pn || !tt_mem_writable(pn, sizeof(LONG))) return E_POINTER;
            pthread_mutex_lock(&p->mu_);
            LONG v = p->prio_;
            pthread_mutex_unlock(&p->mu_);
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pn), (uint32_t)v) ? S_OK : E_POINTER;
        }
    } prio_to_{ this };

    struct ServiceProvTearOff final : IServiceProvider_um {
        BindProtocolObj *p;
        explicit ServiceProvTearOff(BindProtocolObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI QueryService(const GUID *guidService, const GUID *riid, void **ppv) override
        {
            if (!ppv) return E_POINTER;
            if (!tt::com_clear(ppv)) return E_POINTER;
            GUID gs{}, ri{};
            if (!guidService || !riid || !tt_probe_read_guid(guidService, &gs) || !tt_probe_read_guid(riid, &ri))
                return E_POINTER;
            ComPin<IInternetProtocolSink_um> sink;
            ComPin<IInternetBindInfo_um> bi;
            pthread_mutex_lock(&p->mu_);
            sink.hold(p->outer_sink_.pin_node());
            bi.hold(p->outer_bi_.pin_node());
            pthread_mutex_unlock(&p->mu_);
            auto try_sp = [&](tt::IUnknown *u, void **out_local) -> HRESULT {
                *out_local = nullptr;
                if (!u || !com_vtbl_ok(u, 3)) return E_NOINTERFACE;
                IServiceProvider_um *sp = nullptr;
                HRESULT qhr = um_qi_local(u, IID_IServiceProvider_um, &sp);
                if (SUCCEEDED(qhr) && sp) {
                    tt::CallRefs refs;
                    refs.hold(sp, um_rel_unk);
                    return um_qs_local(sp, gs, ri, out_local);
                }
                return E_NOINTERFACE;
            };
            void *res = nullptr;
            HRESULT hr = try_sp(sink.get(), &res);
            if (!(SUCCEEDED(hr) && res)) {
                if (res) { tt::com_release_safe(static_cast<tt::IUnknown *>(res)); res = nullptr; }
                hr = try_sp(bi.get(), &res);
            }
            if (SUCCEEDED(hr) && res) {
                if (!tt::com_poke_ptr_ms(ppv, res)) {
                    tt::com_release_safe(static_cast<tt::IUnknown *>(res));
                    return E_POINTER;
                }
                return hr;
            }
            if (res) tt::com_release_safe(static_cast<tt::IUnknown *>(res));
            return E_NOINTERFACE;
        }
    } sp_to_{ this };

    tt::ComBoxNode<IInternetProtocol_um> *pin_inner()
    {
        pthread_mutex_lock(&mu_);
        auto *r = inner_.pin_node();
        pthread_mutex_unlock(&mu_);
        return r;
    }

    IInternetProtocol_um *acquire_inner_raw()
    {
        ComPin<IInternetProtocol_um> sp(pin_inner());
        IInternetProtocol_um *p = sp.get();
        return (p && tt::com_addref_safe(p)) ? p : nullptr;
    }

    IInternetProtocol_um *acquire_filter_proto_raw()
    {
        ComPin<IInternetProtocol_um> sp;
        pthread_mutex_lock(&mu_);
        sp.hold(filter_proto_.pin_node());
        pthread_mutex_unlock(&mu_);
        IInternetProtocol_um *p = sp.get();
        return (p && tt::com_addref_safe(p)) ? p : nullptr;
    }

    tt::ComBoxNode<IInternetProtocol_um> *pin_active_proto()
    {
        pthread_mutex_lock(&mu_);
        auto *r = filter_proto_ ? filter_proto_.pin_node() : inner_.pin_node();
        pthread_mutex_unlock(&mu_);
        return r;
    }

    IInternetProtocol_um *acquire_active_proto_raw()
    {
        ComPin<IInternetProtocol_um> sp(pin_active_proto());
        IInternetProtocol_um *p = sp.get();
        return (p && tt::com_addref_safe(p)) ? p : nullptr;
    }

    template <size_t Slot, class Fn>
    HRESULT call_active_proto(HRESULT fallback, Fn &&fn)
    {
        IInternetProtocol_um *p = acquire_active_proto_raw();
        if (!p) return fallback;
        tt::CallRefs refs;
        refs.hold(p, [](void *x) { tt::com_release_safe(static_cast<IInternetProtocol_um *>(x)); });
        if (!tt_probe_com_slots(p, { Slot }, false)) return fallback;
        tt::AppCall app;
        return fn(p);
    }

    tt::ComBoxNode<tt::IUnknown> *pin_inner_unk()
    {
        pthread_mutex_lock(&mu_);
        auto *r = inner_unk_.pin_node();
        pthread_mutex_unlock(&mu_);
        return r;
    }

    void free_switch_copy(PROTOCOLDATA_um *pd)
    {
        if (!pd) return;
        PROTOCOLDATA_um *drop = nullptr;
        pthread_mutex_lock(&mu_);
        for (size_t i = 0; i < switch_copies_.size(); i++) {
            if (switch_copies_[i] == pd) {
                drop = switch_copies_[i];
                switch_copies_.erase(switch_copies_.begin() + (ptrdiff_t)i);
                break;
            }
        }
        pthread_mutex_unlock(&mu_);
        if (drop) tt_heap_free(drop);
    }

    struct ContToken {
        BindProtocolObj *obj;
        pid_t tid;
        ContToken *next_retired = nullptr;
        static inline ContToken *retired_head = nullptr;
        static void repush_retired(void *p)
        {
            auto *rem = static_cast<ContToken *>(p);
            if (!rem) return;
            ContToken *tail = rem;
            while (tail->next_retired) tail = tail->next_retired;
            ContToken *h = __atomic_load_n(&retired_head, __ATOMIC_RELAXED);
            do { tail->next_retired = h; }
            while (!__atomic_compare_exchange_n(&retired_head, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
            tt_retire_drain_mark(&cont_drain_hook_);
        }
        static WINAPI __attribute__((noinline, cold)) void drain_retired_slow()
        {
            if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
                tt_retire_drain_mark(&cont_drain_hook_);
                return;
            }
            tt::UnwindUndo repush(nullptr, repush_retired, /*at_end=*/true);
            ContToken *list = nullptr;
            {
                tt::NoStop ns;
                list = __atomic_exchange_n(&retired_head, (ContToken *)nullptr, __ATOMIC_ACQ_REL);
                repush.held(list);
            }
            while (list) {
                ContToken *n = nullptr;
                {
                    tt::NoStop ns;
                    n = list->next_retired;
                    repush.held(n);
                    list->next_retired = nullptr;
                }
                delete list;
                list = n;
            }
            repush.end();
        }
        static inline void drain_retired()
        {
            if (__builtin_expect(__atomic_load_n(&retired_head, __ATOMIC_ACQUIRE) != nullptr, 0))
                drain_retired_slow();
        }
        static void retire(ContToken *tok)
        {
            ContToken *h = __atomic_load_n(&retired_head, __ATOMIC_RELAXED);
            do { tok->next_retired = h; }
            while (!__atomic_compare_exchange_n(&retired_head, &h, tok, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        }
    };

    static inline tt_retire_drain_hook cont_drain_hook_ = {
        [] { ContToken::drain_retired(); }, nullptr, 0u, 0u
    };

    static void unwind_continue(void *p)
    {
        auto *tok = static_cast<ContToken *>(p);
        if (!tok) return;
        BindProtocolObj *self_obj = tok->obj;
        pid_t self = tok->tid;
        tt_mutex_lock_plain(&self_obj->mu_);
        for (size_t i = self_obj->cont_tids_.size(); i > 0; i--) {
            if (self_obj->cont_tids_[i - 1] == self) {
                self_obj->cont_tids_.erase(self_obj->cont_tids_.begin() + (ptrdiff_t)(i - 1));
                break;
            }
        }
        pthread_cond_broadcast(&self_obj->cont_cv_);
        tt_mutex_unlock_plain(&self_obj->mu_);
        ContToken::retire(tok);
        tt_retire_drain_mark(&cont_drain_hook_);
    }

    HRESULT continue_inner(PROTOCOLDATA_um *pd)
    {
        ContToken::drain_retired();
        /* Track in-flight Continue() so cross-thread Terminate() waits before resetting inner_,
         * while same-thread redirects inside Continue() can tear down and destroy the old
         * aggregated protocol immediately before Continue() returns. */
        tt::CallRefs self_ref;
        AddRef();
        self_ref.hold(this);

        IInternetProtocol_um *raw = nullptr;
        ComPin<tt::IUnknown> iu;
        pid_t self = tt_current()->tid;
        ContToken *tok = nullptr;
        bool oom = false;
        tt::UnwindUndo cont_u(nullptr, unwind_continue, /*at_end=*/true);
        {
            tt::SysvScopedLock lk(mu_);
            raw = inner_.get();
            if (raw) {
                tok = new (std::nothrow) ContToken{ this, self, nullptr };
                if (!tok || !tt::try_vec_grow(cont_tids_, cont_tids_.size() + 1)) {
                    delete tok;
                    tok = nullptr;
                    oom = true;
                } else {
                    cont_tids_.push_back(self);
                    cont_u.held(tok);
                }
            } else {
                iu.hold(inner_unk_.pin_node());
            }
        }
        if (oom) {
            free_switch_copy(pd);
            return E_OUTOFMEMORY;
        }

        HRESULT hr = E_FAIL_;
        if (raw) {
            if (com_vtbl_ok(raw, 5)) { tt::AppCall app; hr = raw->Continue(pd); }
            {
                tt::SysvScopedLock lk(mu_);
                for (size_t i = cont_tids_.size(); i > 0; i--) {
                    if (cont_tids_[i - 1] == self) {
                        cont_tids_.erase(cont_tids_.begin() + (ptrdiff_t)(i - 1));
                        break;
                    }
                }
                pthread_cond_broadcast(&cont_cv_);
                cont_u.end();
                ContToken::retire(tok);
                tt_retire_drain_mark(&cont_drain_hook_);
            }
            ContToken::drain_retired();
        } else if (iu && com_vtbl_ok(iu.get(), 3)) {
            IInternetProtocol_um *p = nullptr;
            HRESULT qhr = um_qi_local(iu.get(), IID_IInternetProtocol_um, &p);
            if (SUCCEEDED(qhr) && p) {
                self_ref.hold(p, um_rel_unk);
                if (com_vtbl_ok(p, 5)) { tt::AppCall app; hr = p->Continue(pd); }
                self_ref.undo(p);
            }
        }
        free_switch_copy(pd);
        return hr;
    }

    static void dec_outer_report_data(void *p)
    {
        auto *self = static_cast<BindProtocolObj *>(p);
        tt::PlainLock lk(self->mu_);
        if (self->in_outer_report_data_ > 0) self->in_outer_report_data_--;
    }
    static void dec_sniff_read(void *p)
    {
        auto *self = static_cast<BindProtocolObj *>(p);
        tt::PlainLock lk(self->mu_);
        if (self->in_sniff_read_ > 0) self->in_sniff_read_--;
    }

    HRESULT read_inner_with_buf(void *pv, ULONG cb, ULONG *pcbRead)
    {
        if (pcbRead && !tt_mem_writable(pcbRead, sizeof(ULONG))) return E_POINTER;
        if (cb > 0 && (!pv || !tt_mem_writable(pv, cb))) return E_POINTER;
        if (pcbRead && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbRead), 0u)) return E_POINTER;
        tt::CallRefs self_ref;
        AddRef();
        self_ref.hold(this);

        ComPin<IInternetProtocol_um> in;
        pthread_mutex_lock(&mu_);
        bool in_sniff = (in_sniff_read_ > 0);
        ULONG space = (sniff_len_ < sizeof(sniff_buf_)) ? (ULONG)(sizeof(sniff_buf_) - sniff_len_) : 0;
        in.hold(inner_.pin_node());
        bool is_term = terminated_;
        pthread_mutex_unlock(&mu_);

        if (in_sniff) {
            if (cb == 0) return S_OK;
            ULONG want = (space < cb) ? space : cb;
            uint8_t tmp[sizeof(sniff_buf_)];
            ULONG r2 = 0;
            HRESULT hr = S_FALSE;
            if (in && want > 0 && com_vtbl_ok(in.get(), 10)) { tt::AppCall app; hr = in->Read(tmp, want, &r2); }
            if (r2 > want) r2 = want;
            if (r2 > 0) {
                if (!tt_poke_copy(pv, tmp, r2)) return E_POINTER;
                pthread_mutex_lock(&mu_);
                ULONG cur_sp = (sniff_len_ < sizeof(sniff_buf_)) ? (ULONG)(sizeof(sniff_buf_) - sniff_len_) : 0;
                if (r2 <= cur_sp) {
                    memcpy(sniff_buf_ + sniff_len_, tmp, r2);
                    sniff_len_ += r2;
                }
                pthread_mutex_unlock(&mu_);
            }
            if (pcbRead && !tt_poke(pcbRead, r2)) return E_POINTER;
            return hr;
        }

        ULONG total = 0;
        if (cb > 0) {
            uint8_t local_take[sizeof(sniff_buf_)];
            ULONG take = 0;
            pthread_mutex_lock(&mu_);
            if (sniff_pos_ < sniff_len_) {
                ULONG avail = sniff_len_ - sniff_pos_;
                take = (cb < avail) ? cb : avail;
                memcpy(local_take, sniff_buf_ + sniff_pos_, take);
                sniff_pos_ += take;
                if (sniff_pos_ == sniff_len_) { sniff_pos_ = 0; sniff_len_ = 0; }
            }
            pthread_mutex_unlock(&mu_);
            if (take > 0) {
                if (!tt_poke_copy(pv, local_take, take)) return E_POINTER;
                total = take;
                if (total == cb) {
                    if (pcbRead && !tt_poke(pcbRead, total)) return E_POINTER;
                    return S_OK;
                }
            }
        }
        if (!in || !com_vtbl_ok(in.get(), 10)) {
            if (pcbRead && !tt_poke(pcbRead, total)) return E_POINTER;
            if (total > 0) return S_OK;
            return is_term ? (HRESULT)0x80004004u /* E_ABORT */ : S_FALSE;
        }
        ULONG r2 = 0;
        HRESULT hr = E_FAIL_;
        { tt::AppCall app; hr = in->Read((BYTE *)pv + total, cb - total, &r2); }
        if (r2 <= cb - total) total += r2;
        if (pcbRead && !tt_poke(pcbRead, total)) return E_POINTER;
        if (total > 0 && (hr == (HRESULT)0x8000000Au /* E_PENDING */ || hr == S_FALSE)) return S_OK;
        return hr;
    }

    HRESULT call_outer_report_data(IInternetProtocolSink_um *s, DWORD bscf, ULONG prog, ULONG maxp)
    {
        if (!com_vtbl_ok(s, 6)) return E_FAIL_;
        tt::CallRefs self_ref;
        AddRef();
        self_ref.hold(this);

        tt::UnwindUndo rd_undo(nullptr, dec_outer_report_data, /*at_end=*/true);
        {
            tt::SysvScopedLock lk(mu_);
            in_outer_report_data_++;
            rd_undo.held(this);
        }

        HRESULT hr = E_FAIL_;
        { tt::AppCall app; hr = s->ReportData(bscf, prog, maxp); }

        rd_undo.back();
        bool flush = false;
        HRESULT phr = S_OK;
        DWORD perr = 0;
        bool hstr = false;
        GuestBuf gstr;
        {
            std::u16string pstr;
            {
                tt::SysvScopedLock lk(mu_);
                in_outer_report_data_--;
                rd_undo.end();
                if (in_outer_report_data_ == 0 && has_pending_res_) {
                    has_pending_res_ = false;
                    flush = true;
                    phr = pending_res_hr_;
                    perr = pending_res_err_;
                    hstr = pending_res_has_str_;
                    pstr = std::move(pending_res_str_);
                }
            }
            if (flush && hstr) gstr.set_w(pstr);
        }
        if (flush) handle_sink_result(phr, perr, hstr ? gstr.w() : nullptr);
        return hr;
    }

    HRESULT handle_sink_switch(PROTOCOLDATA_um *pd)
    {
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        IInternetProtocolSink_um *raw_s = nullptr;
        {
            ComPin<IInternetProtocolSink_um> s;
            pthread_mutex_lock(&mu_);
            s.hold(outer_sink_.pin_node());
            pthread_mutex_unlock(&mu_);
            if (s && tt::com_addref_safe(s.get())) raw_s = s.get();
        }
        if (raw_s) refs.hold(raw_s, um_rel_unk);
        if (!raw_s || !com_vtbl_ok(raw_s, 4)) return continue_inner(pd);
        if (!pd || !tt_mem_readable(pd, sizeof(PROTOCOLDATA_um))) {
            HRESULT hr; { tt::AppCall app; hr = raw_s->Switch(pd); } return hr;
        }
        PROTOCOLDATA_um snap{};
        if (!tt_peek_copy(&snap, pd, sizeof(snap))) {
            HRESULT hr; { tt::AppCall app; hr = raw_s->Switch(pd); } return hr;
        }
        size_t payload_sz = 0;
        if (snap.pData && snap.cbData > 0 && tt_mem_readable(snap.pData, snap.cbData))
            payload_sz = snap.cbData;
        size_t total_sz = 0;
        if (!tt::checked_add(sizeof(PROTOCOLDATA_um), payload_sz, &total_sz))
            return E_OUTOFMEMORY_;
        auto *gpd = static_cast<PROTOCOLDATA_um *>(tt_heap_alloc(total_sz, true));
        if (!gpd) return E_OUTOFMEMORY_;
        *gpd = snap;
        if (payload_sz > 0) {
            BYTE *dst = reinterpret_cast<BYTE *>(gpd + 1);
            if (tt_peek_copy(dst, snap.pData, payload_sz))
                gpd->pData = dst;
        }
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(switch_copies_, switch_copies_.size() + 1u)) {
            pthread_mutex_unlock(&mu_);
            tt_heap_free(gpd);
            return E_OUTOFMEMORY_;
        }
        switch_copies_.push_back(gpd);
        pthread_mutex_unlock(&mu_);
        HRESULT hr = E_FAIL_;
        { tt::AppCall app; hr = raw_s->Switch(gpd); }
        return hr;
    }

    bool try_install_mime_filter(const std::u16string &mime_u16, bool from_verified)
    {
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);

        tt::IUnknown *cf_unk = nullptr;
        GUID clsid = {};
        {
            tt::Box<std::string> mime_lo;
            if (!mime_lo) return false;
            *mime_lo = ascii_lower((const WCHAR *)mime_u16.c_str(), mime_u16.size());
            if (!session_find_mime_filter(*sess_, *mime_lo, &cf_unk, &clsid) || !cf_unk) return false;
        }
        refs.hold(cf_unk, um_rel_unk);
        IInternetProtocol_um *fp = nullptr;
        auto *cf = reinterpret_cast<IClassFactory_um *>(cf_unk);
        HRESULT hr = E_FAIL_;
        if (com_vtbl_ok(cf, 4)) hr = um_cf_create_local(cf, nullptr, IID_IInternetProtocol_um, &fp);
        if (SUCCEEDED(hr) && fp) refs.hold(fp, um_rel_unk);
        refs.undo(cf_unk);
        if (FAILED(hr) || !fp || !com_vtbl_ok(fp, 13)) return false;

        refs.give(fp);
        ComPin<IInternetProtocol_um> sp_fp(tt::ComBoxNode<IInternetProtocol_um>::adopt(fp));
        if (!sp_fp) return false;

        GuestBuf gmime;
        WCHAR *gmime_w = gmime.set_w(mime_u16);
        if (!gmime_w) return false;

        auto *shim = new (std::nothrow) FilterProtocolShim(this);
        if (!shim) return false;
        refs.hold(shim, [](void *p) {
            auto *sh = static_cast<FilterProtocolShim *>(p);
            sh->detach();
            sh->Release();
        });

        IInternetProtocolSink_um *fs = nullptr;
        HRESULT qhr = um_qi_local(sp_fp.get(), IID_IInternetProtocolSink_um, &fs);
        if (FAILED(qhr) || !com_vtbl_ok(fs, 7)) {
            if (SUCCEEDED(qhr) && fs) tt::com_release_safe(fs);
            fs = nullptr;
        }

        ComPin<IInternetProtocolSink_um> sp_fs(tt::ComBoxNode<IInternetProtocolSink_um>::adopt(fs));
        if (fs && !sp_fs) return false;
        ComPin<IInternetProtocolSink_um> os;
        pthread_mutex_lock(&mu_);
        if (filter_proto_) {
            pthread_mutex_unlock(&mu_);
            return false;
        }
        filter_proto_.set_node(sp_fp.pin_node());
        filter_sink_.set_node(sp_fs.take());
        filter_shim_ = shim;
        refs.give(shim);
        os.hold(outer_sink_.pin_node());
        if (from_verified) {
            mime_verified_ = true;
            need_sniff_ = false;
        } else {
            mime_verified_ = false;
            need_sniff_ = (grf_pi_ & PI_MIMEVERIFICATION_) != 0;
            proposed_mime_.clear();
        }
        pthread_mutex_unlock(&mu_);

        PROTOCOLFILTERDATA_um pfd = {};
        pfd.cbSize = sizeof(pfd);
        pfd.pProtocol = static_cast<IInternetProtocol_um *>(shim);
        { tt::AppCall app; hr = sp_fp->Start(gmime_w, shim->sink_iface(), &bi_to_, PI_FILTER_MODE_ | PI_FORCE_ASYNC_, (ULONG_PTR)&pfd); }
        if (FAILED(hr)) {
            ComPin<IInternetProtocol_um> drop_fp;
            ComPin<IInternetProtocolSink_um> drop_fs;
            FilterProtocolShim *drop_shim = nullptr;
            pthread_mutex_lock(&mu_);
            if (filter_proto_.n_ == sp_fp.n_) {
                drop_fp.hold(filter_proto_.take_node());
                drop_fs.hold(filter_sink_.take_node());
                drop_shim = filter_shim_;
                filter_shim_ = nullptr;
            }
            pthread_mutex_unlock(&mu_);
            if (drop_shim) { drop_shim->detach(); drop_shim->Release(); }
            drop_fs.reset();
            drop_fp.reset();
            return false;
        }
        if (os && com_vtbl_ok(os.get(), 5)) {
            { tt::AppCall app; os->ReportProgress(25 /* BINDSTATUS_LOADINGMIMEHANDLER */, nullptr); }
            if (from_verified) {
                tt::AppCall app;
                os->ReportProgress(13 /* BINDSTATUS_MIMETYPEAVAILABLE */, gmime_w);
            }
        }
        return true;
    }

    HRESULT handle_sink_progress(ULONG code, const WCHAR *text, bool from_filter)
    {
        ComPin<IInternetProtocolSink_um> s;
        pthread_mutex_lock(&mu_);
        s.hold(outer_sink_.pin_node());
        bool verified = mime_verified_;
        bool has_filter = (bool)filter_proto_;
        DWORD gpi = grf_pi_;
        pthread_mutex_unlock(&mu_);
        if (!s || !com_vtbl_ok(s.get(), 5)) return S_OK;

        if (code == 4 /* BINDSTATUS_BEGINDOWNLOADDATA */) {
            pthread_mutex_lock(&mu_);
            ULONG lp = last_prog_, lm = last_max_;
            pthread_mutex_unlock(&mu_);
            return call_outer_report_data(s.get(), BSCF_FIRST_ | BSCF_DATAFULLYAVAIL_, lp, lm);
        }

        if (code == 22 /* BINDSTATUS_VERIFIEDMIMETYPEAVAILABLE */) {
            {
                tt::Box<std::u16string> m;
                if (!m) return E_OUTOFMEMORY_;
                if (text) read_guest_wstr(text, *m);
                if (!from_filter && !has_filter && !m->empty() && try_install_mime_filter(*m, true))
                    return S_OK;
                pthread_mutex_lock(&mu_);
                mime_verified_ = true;
                need_sniff_ = false;
                proposed_mime_ = std::move(*m);
                pthread_mutex_unlock(&mu_);
            }
            HRESULT hr; { tt::AppCall app; hr = s->ReportProgress(13 /* BINDSTATUS_MIMETYPEAVAILABLE */, text); } return hr;
        }

        if (code == 13 /* BINDSTATUS_MIMETYPEAVAILABLE */) {
            {
                tt::Box<std::u16string> m;
                if (!m) return E_OUTOFMEMORY_;
                if (text) read_guest_wstr(text, *m);
                if (!from_filter && !has_filter && !m->empty() && try_install_mime_filter(*m, false))
                    return S_OK;
                if (!verified && (gpi & PI_MIMEVERIFICATION_)) {
                    pthread_mutex_lock(&mu_);
                    proposed_mime_ = std::move(*m);
                    need_sniff_ = true;
                    pthread_mutex_unlock(&mu_);
                    return S_OK;
                }
            }
            HRESULT hr; { tt::AppCall app; hr = s->ReportProgress(code, text); } return hr;
        }

        HRESULT hr; { tt::AppCall app; hr = s->ReportProgress(code, text); } return hr;
    }

    HRESULT handle_sink_data(DWORD bscf, ULONG prog, ULONG maxp)
    {
        tt::CallRefs self_ref;
        AddRef();
        self_ref.hold(this);
        ComPin<IInternetProtocolSink_um> s;
        pthread_mutex_lock(&mu_);
        last_prog_ = prog;
        last_max_ = maxp;
        s.hold(outer_sink_.pin_node());
        bool sniffing = need_sniff_;
        bool nested_with_buf = (in_sniff_read_ > 0 && sniff_len_ > 0);
        if (sniffing && nested_with_buf && (bscf & BSCF_LAST_)) sniff_eof_ = true;
        pthread_mutex_unlock(&mu_);
        if (!s) return S_OK;

        if (sniffing) {
            /* If we are already inside a sniff Read() and already have buffered bytes, do NOT re-entrantly
             * call inner->Read() again: forward the re-entrant ReportData (e.g. ReportData2) directly and
             * let the outer sniff Read() finish and sniff with the full buffer. */
            if (nested_with_buf)
                return call_outer_report_data(s.get(), bscf, prog, maxp);

            /* Sniffing always reads from the underlying inner protocol (even with a MIME filter in no_mime mode). */
            ComPin<IInternetProtocol_um> in_p;
            pthread_mutex_lock(&mu_);
            in_p.hold(inner_.pin_node());
            ULONG space = (sniff_len_ < sizeof(sniff_buf_)) ? (ULONG)(sizeof(sniff_buf_) - sniff_len_) : 0;
            pthread_mutex_unlock(&mu_);

            if (in_p && space > 0 && com_vtbl_ok(in_p.get(), 10)) {
                tt::UnwindUndo sn_undo(nullptr, dec_sniff_read, /*at_end=*/true);
                {
                    tt::SysvScopedLock lk(mu_);
                    in_sniff_read_++;
                    sn_undo.held(this);
                }

                uint8_t tmp[sizeof(sniff_buf_)];
                ULONG got = 0;
                HRESULT rhr = E_FAIL_;
                { tt::AppCall app; rhr = in_p->Read(tmp, space, &got); }

                sn_undo.back();
                {
                    tt::SysvScopedLock lk(mu_);
                    in_sniff_read_--;
                    sn_undo.end();
                    ULONG cur_sp = (sniff_len_ < sizeof(sniff_buf_)) ? (ULONG)(sizeof(sniff_buf_) - sniff_len_) : 0;
                    if (got > 0 && got <= cur_sp) {
                        memcpy(sniff_buf_ + sniff_len_, tmp, got);
                        sniff_len_ += got;
                    }
                    if (rhr == S_FALSE) sniff_eof_ = true;
                }
            }

            /* Re-check need_sniff_: a re-entrant ReportData(BSCF_LAST) inside Read may have already sniffed */
            uint8_t local_sniff[sizeof(sniff_buf_)];
            ULONG local_len = 0;
            bool do_sniff = false;
            bool send_short_eof = false;
            std::u16string url_copy, prop_copy;
            DWORD out_bscf = bscf;
            pthread_mutex_lock(&mu_);
            if (bscf & BSCF_LAST_) sniff_eof_ = true;
            if (need_sniff_) {
                bool ready = (sniff_len_ >= 201u) || sniff_eof_ || (bscf & BSCF_LAST_);
                if (ready) {
                    need_sniff_ = false;
                    mime_verified_ = true;
                    do_sniff = true;
                    local_len = sniff_len_;
                    if (local_len > 0) memcpy(local_sniff, sniff_buf_, local_len);
                    url_copy = cur_url_;
                    prop_copy = proposed_mime_;
                    if (in_sniff_read_ == 0 && !first_data_sent_) {
                        first_data_sent_ = true;
                        out_bscf = BSCF_FIRST_;
                    }
                }
            } else if (in_sniff_read_ == 0 && !first_data_sent_) {
                first_data_sent_ = true;
                send_short_eof = true;
                local_len = sniff_len_;
                out_bscf = BSCF_FIRST_ | (sniff_eof_ ? (BSCF_LAST_ | BSCF_DATAFULLYAVAIL_) : 0u);
            }
            pthread_mutex_unlock(&mu_);

            if (do_sniff) {
                WCHAR *sniffed = nullptr;
                HRESULT mhr = tt_FindMimeFromData(nullptr,
                    url_copy.empty() ? nullptr : (const WCHAR *)url_copy.c_str(),
                    local_sniff, local_len,
                    prop_copy.empty() ? nullptr : (const WCHAR *)prop_copy.c_str(),
                    0, &sniffed, 0);
                std::u16string().swap(url_copy);
                GuestBuf gmime;
                const WCHAR *report_mime = nullptr;
                if (SUCCEEDED(mhr) && sniffed) {
                    report_mime = sniffed;
                } else if (!prop_copy.empty()) {
                    report_mime = gmime.set_w(prop_copy);
                }
                std::u16string().swap(prop_copy);
                {
                    tt::UnwindUndo sn_free(sniffed, [](void *p) { if (p) tt_CoTaskMemFree(p); });
                    if (report_mime && com_vtbl_ok(s.get(), 5)) { tt::AppCall app; s->ReportProgress(13 /* BINDSTATUS_MIMETYPEAVAILABLE */, report_mime); }
                    sn_free.end();
                }
                if (sniffed) tt_CoTaskMemFree(sniffed);
                gmime.reset();
                return call_outer_report_data(s.get(), out_bscf, prog, maxp);
            }

            if (send_short_eof)
                return call_outer_report_data(s.get(), out_bscf, local_len, local_len);
            return S_OK;
        }

        pthread_mutex_lock(&mu_);
        if (in_sniff_read_ == 0 && !first_data_sent_) first_data_sent_ = true;
        pthread_mutex_unlock(&mu_);
        return call_outer_report_data(s.get(), bscf, prog, maxp);
    }

    HRESULT handle_sink_result(HRESULT hr, DWORD err, const WCHAR *res)
    {
        std::u16string res_copy;
        bool has_res_str = false;
        if (res && read_guest_wstr(res, res_copy)) has_res_str = true;

        ComPin<IInternetProtocolSink_um> s;
        ComPin<IInternetBindInfo_um> bi;
        ComPin<IBindCallbackRedirect_um> rcb;
        pthread_mutex_lock(&mu_);
        s.hold(outer_sink_.pin_node());
        bi.hold(outer_bi_.pin_node());
        rcb.hold(redirect_cb_.pin_node());
        bool already = reported_result_ || terminated_;
        DWORD gpi = grf_pi_;
        if (!already && in_outer_report_data_ > 0 && (gpi & PI_APARTMENTTHREADED_) && hr != INET_E_REDIRECT_FAILED_) {
            pending_res_hr_ = hr;
            pending_res_err_ = err;
            pending_res_has_str_ = has_res_str;
            pending_res_str_ = std::move(res_copy);
            has_pending_res_ = true;
            pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        auto scheme_of = [](const std::u16string &u) -> std::string {
            size_t b = 0;
            while (b < u.size() && u[b] <= 0x20u) b++;
            size_t c = u.find(u':', b);
            if (c == std::u16string::npos || c == b) return {};
            return ascii_lower((const WCHAR *)(u.c_str() + b), c - b);
        };
        bool unsafe_redir = false;
        {
            std::string from_sc = scheme_of(cur_url_);
            std::string to_sc = scheme_of(res_copy);
            unsafe_redir = (from_sc == "http" || from_sc == "https") &&
                           (to_sc != "http" && to_sc != "https");
        }
        bool can_redirect = (!already && !unsafe_redir && hr == INET_E_REDIRECT_FAILED_ && has_res_str && !res_copy.empty() && s && bi &&
                             redirect_count_ < MAX_REDIRECTS_);
        if (can_redirect) redirect_count_++;
        pthread_mutex_unlock(&mu_);

        if (already) return E_FAIL_;

        if (can_redirect) {
            GuestBuf gres;
            WCHAR *gres_w = gres.set_w(res_copy);
            std::u16string().swap(res_copy);
            if (!gres_w) return E_OUTOFMEMORY_;
            if (rcb && com_vtbl_ok(rcb.get(), 4)) {
                int16_t cancel = 0;
                HRESULT rhr = E_FAIL_;
                { tt::AppCall app; rhr = rcb->Redirect(gres_w, &cancel); }
                if (FAILED(rhr) || cancel != 0) {
                    pthread_mutex_lock(&mu_);
                    reported_result_ = true;
                    pthread_mutex_unlock(&mu_);
                    if (!com_vtbl_ok(s.get(), 7)) return E_FAIL_;
                    HRESULT rr; { tt::AppCall app; rr = s->ReportResult(hr, err, res); } return rr;
                }
            }
            if (com_vtbl_ok(s.get(), 5)) { tt::AppCall app; s->ReportProgress(3 /* BINDSTATUS_REDIRECTING */, gres_w); }

            /* Tear down old protocol completely (including inner_unk_ so destructor runs before restart) */
            {
                ComPin<IInternetProtocol_um> old_active(pin_active_proto());
                if (old_active && com_vtbl_ok(old_active.get(), 7)) { tt::AppCall app; old_active->Terminate(0); }
            }
            ComPin<IInternetProtocol_um> o_in, o_fp;
            ComPin<IInternetProtocolSink_um> o_fs;
            ComPin<tt::IUnknown> o_unk;
            FilterProtocolShim *o_shim = nullptr;
            std::vector<PROTOCOLDATA_um *> o_copies;
            {
                tt::SysvScopedLock lk(mu_);
                while (has_other_cont_locked() && !tt_process_is_terminating() && !tt_process_only_exiter()) {
                    drop_ended_cont_locked();
                    if (!has_other_cont_locked()) break;
                    tt_cond_wait_look(&cont_cv_, &mu_);
                }
                o_fp.hold(filter_proto_.take_node());
                o_fs.hold(filter_sink_.take_node());
                o_shim = filter_shim_; filter_shim_ = nullptr;
                o_in.hold(inner_.take_node());
                o_unk.hold(inner_unk_.take_node());
                o_copies.swap(switch_copies_);
                mime_verified_ = false;
                need_sniff_ = false;
                first_data_sent_ = false;
                sniff_eof_ = false;
                sniff_len_ = 0;
                sniff_pos_ = 0;
                proposed_mime_.clear();
            }
            for (PROTOCOLDATA_um *sc : o_copies) tt_heap_free(sc);
            std::vector<PROTOCOLDATA_um *>().swap(o_copies);
            if (o_shim) { o_shim->detach(); o_shim->Release(); }
            o_fp.reset(); o_fs.reset();
            o_in.reset(); o_unk.reset();

            HRESULT rshr = start_internal(gres_w, nullptr, s.get(), bi.get(), gpi, 0, true);
            if (FAILED(rshr)) {
                bool need_rep = false;
                pthread_mutex_lock(&mu_);
                if (!reported_result_) { reported_result_ = true; need_rep = true; }
                pthread_mutex_unlock(&mu_);
                if (need_rep && com_vtbl_ok(s.get(), 7)) { tt::AppCall app; s->ReportResult(rshr, 0, nullptr); }
            }
            return rshr;
        }

        std::u16string().swap(res_copy);
        pthread_mutex_lock(&mu_);
        reported_result_ = true;
        pthread_mutex_unlock(&mu_);
        if (!s || !com_vtbl_ok(s.get(), 7)) return S_OK;
        HRESULT rhr; { tt::AppCall app; rhr = s->ReportResult(hr, err, res); } return rhr;
    }

    HRESULT start_internal(const WCHAR *szUrl, IUri_ *pUri, IInternetProtocolSink_um *pOIProtSink,
                           IInternetBindInfo_um *pOIBindInfo, DWORD grfPI, ULONG_PTR dwReserved, bool is_redirect)
    {
        if (!pOIProtSink || !pOIBindInfo || !com_vtbl_ok(pOIProtSink, 7) || !com_vtbl_ok(pOIBindInfo, 5)) return E_INVALIDARG_;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);

        struct StartBufs { std::u16string u; std::string scheme_lo; };
        tt::Box<StartBufs> bufs;
        if (!bufs) return E_OUTOFMEMORY_;
        if (pUri) {
            if (!iuri_get_str(pUri, Uri_PROPERTY_RAW_URI_, bufs->u)) iuri_get_str(pUri, Uri_PROPERTY_ABSOLUTE_URI_, bufs->u);
        } else if (szUrl) {
            if (!read_guest_wstr(szUrl, bufs->u)) return E_INVALIDARG_;
        } else {
            return E_INVALIDARG_;
        }
        size_t colon = bufs->u.find(u':');
        if (colon == std::u16string::npos || colon == 0) return INET_E_UNKNOWN_PROTOCOL_;
        bufs->scheme_lo = ascii_lower((const WCHAR *)bufs->u.c_str(), colon);

        auto rel_unk = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
        IInternetProtocol_um *proto = nullptr;
        tt::IUnknown *agg_unk = nullptr;
        GUID clsid = {};

        IServiceProvider_um *sp = nullptr;
        HRESULT sqhr = um_qi_local(pOIProtSink, IID_IServiceProvider_um, &sp);
        if (SUCCEEDED(sqhr) && sp) {
            refs.hold(sp, rel_unk);
            if (com_vtbl_ok(sp, 4)) {
                HRESULT qsr = um_qs_local(sp, IID_IInternetProtocol_um, IID_IInternetProtocol_um, &proto);
                if (FAILED(qsr)) proto = nullptr;
                else if (proto) refs.hold(proto, rel_unk);
            }
            refs.undo(sp);
        }

        if (!proto) {
            tt::IUnknown *cf_unk = nullptr;
            if (!session_find_namespace(*sess_, bufs->scheme_lo, &cf_unk, &clsid)) {
                const GUID *builtin = nullptr;
                if (bufs->scheme_lo == "http")       builtin = &CLSID_HttpProtocol_um;
                else if (bufs->scheme_lo == "https") builtin = &CLSID_HttpsProtocol_um;
                else if (bufs->scheme_lo == "ftp")   builtin = &CLSID_FtpProtocol_um;
                else if (bufs->scheme_lo == "file")  builtin = &CLSID_FileProtocol_um;
                else if (bufs->scheme_lo == "about") builtin = &CLSID_AboutProtocol_um;
                else if (bufs->scheme_lo == "mk")    builtin = &CLSID_MkProtocol_um;
                if (!builtin || FAILED(::tt_com_builtin_class_object(*builtin, IID_IClassFactory_um, (void **)&cf_unk)) || !cf_unk)
                    return (HRESULT)0x800401E4 /* MK_E_SYNTAX */;
                clsid = *builtin;
            }
            refs.hold(cf_unk, rel_unk);
            auto *cf = reinterpret_cast<IClassFactory_um *>(cf_unk);
            HRESULT hr = E_FAIL_;
            if (com_vtbl_ok(cf, 4)) {
                hr = um_cf_create_local(cf, static_cast<IInternetBindInfo_um *>(&bi_to_), IID_IUnknown, &agg_unk);
                if (SUCCEEDED(hr) && agg_unk) {
                    refs.hold(agg_unk, rel_unk);
                    if (com_vtbl_ok(agg_unk, 3)) {
                        hr = um_qi_local(agg_unk, IID_IInternetProtocol_um, &proto);
                        if (SUCCEEDED(hr) && proto) {
                            refs.hold(proto, rel_unk);
                        } else {
                            refs.undo(agg_unk);
                            agg_unk = nullptr;
                        }
                    } else {
                        refs.undo(agg_unk);
                        agg_unk = nullptr;
                        hr = E_FAIL_;
                    }
                } else if (hr == (HRESULT)0x80040110 /* CLASS_E_NOAGGREGATION */) {
                    hr = um_cf_create_local(cf, nullptr, IID_IInternetProtocol_um, &proto);
                    if (SUCCEEDED(hr) && proto) refs.hold(proto, rel_unk);
                }
            }
            refs.undo(cf_unk);
            if (FAILED(hr) || !proto) return FAILED(hr) ? hr : E_FAIL_;
        }
        if (!com_vtbl_ok(proto, 13)) return E_FAIL_;

        /* Perform all guest AddRef() calls while every ref is still tracked in refs (SEH unwind-safe). */
        { tt::AppCall app; pOIProtSink->AddRef(); }
        refs.hold(pOIProtSink, rel_unk);
        { tt::AppCall app; pOIBindInfo->AddRef(); }
        refs.hold(pOIBindInfo, rel_unk);

        IInternetProtocol_um *raw_proto = proto;
        tt::IUnknown *raw_qtarget = agg_unk ? agg_unk : static_cast<tt::IUnknown *>(raw_proto);
        if (raw_proto && tt::com_addref_safe(raw_proto))
            refs.hold(raw_proto, [](void *p) { tt::com_release_safe(static_cast<IInternetProtocol_um *>(p)); });
        if (raw_qtarget && raw_qtarget != static_cast<tt::IUnknown *>(raw_proto) && tt::com_addref_safe(raw_qtarget))
            refs.hold(raw_qtarget, rel_unk);

        /* Note: for aggregated proto, agg_unk->QI(IInternetProtocol) incremented outer refcount by 1
         * (matching Win11 obj_refcount == 5, outer_ref == 1); Terminate() releases inner_ to drop it back to 4/0
         * while keeping inner_unk_ alive until ~BindProtocolObj(). No guest calls between ComBoxNode setup and move. */
        if (agg_unk) refs.give(agg_unk);
        ComPin<tt::IUnknown> sp_agg(tt::ComBoxNode<tt::IUnknown>::adopt(agg_unk));
        refs.give(proto);
        ComPin<IInternetProtocol_um> sp_proto(tt::ComBoxNode<IInternetProtocol_um>::adopt(proto));
        refs.give(pOIProtSink);
        ComPin<IInternetProtocolSink_um> sp_sink(tt::ComBoxNode<IInternetProtocolSink_um>::adopt(pOIProtSink));
        refs.give(pOIBindInfo);
        ComPin<IInternetBindInfo_um> sp_bi(tt::ComBoxNode<IInternetBindInfo_um>::adopt(pOIBindInfo));
        if ((agg_unk && !sp_agg) || !sp_proto || !sp_sink || !sp_bi) return E_OUTOFMEMORY_;

        GuestBuf gu, gclsid;
        if (!gu.set_w(bufs->u)) return E_OUTOFMEMORY_;
        {
            std::u16string clsid_str = tt_guid_format_w(clsid);
            if (!gclsid.set_w(clsid_str)) return E_OUTOFMEMORY_;
        }

        ComPin<tt::IUnknown> old_agg;
        ComPin<IInternetProtocol_um> old_in;
        ComPin<IInternetProtocolSink_um> old_s;
        ComPin<IInternetBindInfo_um> old_bi;
        LONG pr = 0;
        pthread_mutex_lock(&mu_);
        old_agg.hold(inner_unk_.take_node()); inner_unk_.set_node(sp_agg.take());
        old_in.hold(inner_.take_node()); inner_.set_node(sp_proto.take());
        old_s.hold(outer_sink_.take_node()); outer_sink_.set_node(sp_sink.take());
        old_bi.hold(outer_bi_.take_node()); outer_bi_.set_node(sp_bi.take());
        grf_pi_ = grfPI;
        cur_url_ = std::move(bufs->u);
        if (!is_redirect) redirect_count_ = 0;
        reported_result_ = false;
        terminated_ = false;
        aborted_ = false;
        pr = prio_;
        pthread_mutex_unlock(&mu_);
        std::string().swap(bufs->scheme_lo);
        old_in.reset(); old_agg.reset(); old_s.reset(); old_bi.reset();
        if (tt_probe_com_slots(pOIProtSink, { 4 }, false)) {
            tt::AppCall app;
            pOIProtSink->ReportProgress(20 /* BINDSTATUS_PROTOCOLCLASSID */, gclsid.w());
        }
        gclsid.reset();

        if (!is_redirect && pr != 0 && raw_qtarget) {
            IInternetPriority_um *ip = nullptr;
            HRESULT qhr = com_vtbl_ok(raw_qtarget, 3) ? um_qi_local(raw_qtarget, IID_IInternetPriority_um, &ip) : E_NOINTERFACE;
            if (SUCCEEDED(qhr) && ip) {
                refs.hold(ip, um_rel_unk);
                if (tt_probe_com_slots(ip, { 3 }, false)) { tt::AppCall app; ip->SetPriority(pr); }
                refs.undo(ip);
            }
        }

        HRESULT hr = S_OK;
        IInternetProtocolEx_um *proto_ex = nullptr;
        HRESULT qex = (raw_qtarget && com_vtbl_ok(raw_qtarget, 3)) ? um_qi_local(raw_qtarget, IID_IInternetProtocolEx_um, &proto_ex) : E_NOINTERFACE;
        if (SUCCEEDED(qex) && proto_ex) {
            refs.hold(proto_ex, [](void *p) { tt::com_release_safe(static_cast<IInternetProtocolEx_um *>(p)); });
            if (tt_probe_com_slots(proto_ex, { 13 }, false)) {
                IUri_ *use_uri = pUri;
                IUri_ *created_uri = nullptr;
                if (!use_uri) {
                    if (SUCCEEDED(tt_CreateUri(gu.w(), Uri_CREATE_FILE_USE_DOS_PATH_, 0, &created_uri)) && created_uri) {
                        refs.hold(created_uri);
                        use_uri = created_uri;
                    }
                }
                DWORD inner_pi = grfPI & PI_FORCE_ASYNC_;
                if (use_uri) {
                    tt::AppCall app;
                    hr = proto_ex->StartEx(use_uri, &sink_to_, &bi_to_, inner_pi, dwReserved);
                } else if (raw_proto && tt_probe_com_slots(raw_proto, { 3 }, false)) {
                    tt::AppCall app;
                    hr = raw_proto->Start(gu.w(), &sink_to_, &bi_to_, inner_pi, dwReserved);
                } else {
                    hr = E_FAIL_;
                }
                if (created_uri) refs.undo(created_uri);
                refs.undo(proto_ex);
            } else {
                refs.undo(proto_ex);
                if (raw_proto && tt_probe_com_slots(raw_proto, { 3 }, false)) {
                    tt::AppCall app;
                    hr = raw_proto->Start(gu.w(), &sink_to_, &bi_to_, grfPI & PI_FORCE_ASYNC_, dwReserved);
                } else {
                    hr = E_FAIL_;
                }
            }
        } else if (raw_proto && tt_probe_com_slots(raw_proto, { 3 }, false)) {
            tt::AppCall app;
            hr = raw_proto->Start(gu.w(), &sink_to_, &bi_to_, grfPI & PI_FORCE_ASYNC_, dwReserved);
        } else {
            hr = E_FAIL_;
        }

        if (FAILED(hr) && hr != (HRESULT)0x8000000Au /* E_PENDING */) {
            ComPin<IInternetProtocol_um> d_in;
            ComPin<tt::IUnknown> d_agg;
            ComPin<IInternetProtocolSink_um> d_s;
            ComPin<IInternetBindInfo_um> d_bi;
            pthread_mutex_lock(&mu_);
            if (!reported_result_ && inner_.get() == raw_proto) {
                d_in.hold(inner_.take_node());
                d_agg.hold(inner_unk_.take_node());
                d_s.hold(outer_sink_.take_node());
                d_bi.hold(outer_bi_.take_node());
            }
            pthread_mutex_unlock(&mu_);
            d_in.reset(); d_agg.reset(); d_s.reset(); d_bi.reset();
        }
        return hr;
    }

public:
    explicit BindProtocolObj(InternetSession *sess) : sess_(sess) {}
    ~BindProtocolObj()
    {
        for (PROTOCOLDATA_um *c : switch_copies_) tt_heap_free(c);
        switch_copies_.clear();
        pthread_cond_destroy(&cont_cv_);
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<BindProtocolObj *>(p);
        if (!self || tt_unwind_ending) return;
        /* Detach filter_shim_ FIRST while refs_ is still 0 so no concurrent caller can pin this,
         * then pin refcount above try_pin()'s ceiling so teardown Release() calls never re-enter destroy. */
        if (self->filter_shim_) self->filter_shim_->detach();
        __atomic_store_n(&self->refs_, 0x40000000L, __ATOMIC_RELEASE);
        tt::UnwindUndo retry(self, destroy, false, true);
        auto drop_slot = [](auto &slot) {
            if (auto *n = slot.take_node()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                n->release();
            }
        };
        drop_slot(self->filter_proto_);
        drop_slot(self->filter_sink_);
        if (auto *fs = self->filter_shim_) {
            self->filter_shim_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            fs->Release();
        }
        drop_slot(self->inner_);
        drop_slot(self->inner_unk_);
        drop_slot(self->outer_sink_);
        drop_slot(self->outer_bi_);
        drop_slot(self->redirect_cb_);
        retry.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(BindProtocolObj *self) { destroy(self); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown || *piid == IID_IInternetProtocolRoot_um ||
            *piid == IID_IInternetProtocol_um || *piid == IID_IInternetProtocolEx_um)
            return tt::com_publish(out, static_cast<IInternetProtocolEx_um *>(this), this);
        if (*piid == IID_IInternetBindInfo_um) return tt::com_publish(out, static_cast<IInternetBindInfo_um *>(&bi_to_), this);
        if (*piid == IID_IInternetProtocolSink_um) return tt::com_publish(out, static_cast<IInternetProtocolSink_um *>(&sink_to_), this);
        if (*piid == IID_IInternetPriority_um) return tt::com_publish(out, static_cast<IInternetPriority_um *>(&prio_to_), this);
        if (*piid == IID_IServiceProvider_um) return tt::com_publish(out, static_cast<IServiceProvider_um *>(&sp_to_), this);
        ComPin<tt::IUnknown> iu(pin_inner_unk());
        if (iu && com_vtbl_ok(iu.get(), 3)) { HRESULT hr; { tt::AppCall app; hr = iu->QueryInterface(iid, out); } return hr; }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Start(const WCHAR *szUrl, IInternetProtocolSink_um *pOIProtSink,
                         IInternetBindInfo_um *pOIBindInfo, DWORD grfPI, ULONG_PTR dwReserved) override
    {
        return start_internal(szUrl, nullptr, pOIProtSink, pOIBindInfo, grfPI, dwReserved, false);
    }
    HRESULT WINAPI StartEx(IUri_ *pUri, IInternetProtocolSink_um *pOIProtSink,
                           IInternetBindInfo_um *pOIBindInfo, DWORD grfPI, ULONG_PTR dwReserved) override
    {
        if (!pUri) return E_INVALIDARG_;
        return start_internal(nullptr, pUri, pOIProtSink, pOIBindInfo, grfPI, dwReserved, false);
    }
    HRESULT WINAPI Continue(PROTOCOLDATA_um *pd) override
    {
        return continue_inner(pd);
    }
    HRESULT WINAPI Abort(HRESULT hr, DWORD opt) override
    {
        pthread_mutex_lock(&mu_);
        if (aborted_) { pthread_mutex_unlock(&mu_); return S_OK; }
        aborted_ = true;
        pthread_mutex_unlock(&mu_);
        return call_active_proto<5>(S_OK, [&](IInternetProtocol_um *p) { return p->Abort(hr, opt); });
    }
    HRESULT WINAPI Terminate(DWORD opt) override
    {
        (void)opt;
        tt::CallRefs self_ref;
        AddRef();
        self_ref.hold(this);
        ComPin<IInternetProtocol_um> target_sp;
        pthread_mutex_lock(&mu_);
        bool can_term = reported_result_ || aborted_;
        target_sp.hold(filter_proto_ ? filter_proto_.pin_node() : inner_.pin_node());
        pthread_mutex_unlock(&mu_);
        if (!can_term) return E_FAIL_;

        HRESULT hr = S_OK;
        IInternetProtocol_um *target = target_sp.get();
        if (target && !tt::com_addref_safe(target)) target = nullptr;
        target_sp.reset();
        if (target) {
            tt::CallRefs refs;
            refs.hold(target, [](void *p) { tt::com_release_safe(static_cast<IInternetProtocol_um *>(p)); });
            if (tt_probe_com_slots(target, { 6 }, false)) {
                tt::AppCall app;
                hr = target->Terminate(0);
            }
        }

        ComPin<IInternetProtocol_um> old_in, old_fp;
        ComPin<IInternetProtocolSink_um> old_s, old_fs;
        ComPin<IInternetBindInfo_um> old_bi;
        ComPin<IBindCallbackRedirect_um> old_rcb;
        FilterProtocolShim *old_shim = nullptr;
        std::vector<PROTOCOLDATA_um *> old_copies;
        {
            tt::SysvScopedLock lk(mu_);
            while (has_other_cont_locked() && !tt_process_is_terminating() && !tt_process_only_exiter()) {
                drop_ended_cont_locked();
                if (!has_other_cont_locked()) break;
                tt_cond_wait_look(&cont_cv_, &mu_);
            }
            terminated_ = true;
            old_fp.hold(filter_proto_.take_node());
            old_fs.hold(filter_sink_.take_node());
            old_shim = filter_shim_; filter_shim_ = nullptr;
            /* For aggregated inner, release inner_ so outer_ref drops 1->0, keeping inner_unk_ for ~BindProtocolObj */
            if (inner_unk_) old_in.hold(inner_.take_node());
            old_s.hold(outer_sink_.take_node());
            old_bi.hold(outer_bi_.take_node());
            old_rcb.hold(redirect_cb_.take_node());
            old_copies.swap(switch_copies_);
        }
        for (PROTOCOLDATA_um *sc : old_copies) tt_heap_free(sc);
        std::vector<PROTOCOLDATA_um *>().swap(old_copies);
        if (old_shim) { old_shim->detach(); old_shim->Release(); }
        old_fp.reset(); old_fs.reset();
        old_in.reset(); old_s.reset(); old_bi.reset(); old_rcb.reset();
        return hr;
    }
    HRESULT WINAPI Suspend() override { return call_active_proto<7>(E_NOTIMPL, [](IInternetProtocol_um *p) { return p->Suspend(); }); }
    HRESULT WINAPI Resume() override { return call_active_proto<8>(E_NOTIMPL, [](IInternetProtocol_um *p) { return p->Resume(); }); }
    HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override
    {
        if (pcbRead && !tt_mem_writable(pcbRead, sizeof(ULONG))) return E_POINTER;
        if (IInternetProtocol_um *fp = acquire_filter_proto_raw()) {
            tt::CallRefs refs;
            refs.hold(fp, [](void *p) { tt::com_release_safe(static_cast<IInternetProtocol_um *>(p)); });
            if (pcbRead && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbRead), 0u)) return E_POINTER;
            if (!tt_probe_com_slots(fp, { 9 }, false)) return E_FAIL_;
            tt::AppCall app;
            return fp->Read(pv, cb, pcbRead);
        }
        return read_inner_with_buf(pv, cb, pcbRead);
    }
    HRESULT WINAPI Seek(int64_t dlibMove, DWORD dwOrigin, uint64_t *plibNewPosition) override
    {
        return call_active_proto<10>(E_NOTIMPL, [&](IInternetProtocol_um *p) { return p->Seek(dlibMove, dwOrigin, plibNewPosition); });
    }
    HRESULT WINAPI LockRequest(DWORD opt) override { return call_active_proto<11>(S_OK, [&](IInternetProtocol_um *p) { return p->LockRequest(opt); }); }
    HRESULT WINAPI UnlockRequest() override { return call_active_proto<12>(S_OK, [](IInternetProtocol_um *p) { return p->UnlockRequest(); }); }
};

class InternetSession final : public IInternetSession_ {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<NsEntry> ns_, mime_;
    std::unordered_map<DWORD, std::shared_ptr<const tt::TryBuf>> opts_;
public:
    bool find_namespace(const std::string &scheme_lo, tt::IUnknown **cf_out, GUID *clsid_out)
    {
        ComPin<tt::IUnknown> keep;
        GUID g = {};
        pthread_mutex_lock(&lock_);
        for (size_t i = ns_.size(); i > 0; i--) {
            if (ns_[i - 1].key == scheme_lo) {
                keep.hold(ns_[i - 1].cf.pin_node());
                g = ns_[i - 1].clsid;
                break;
            }
        }
        pthread_mutex_unlock(&lock_);
        if (!keep || !tt_probe_com_slots(keep.get(), { 1 }, false)) return false;
        { tt::AppCall app; keep->AddRef(); }
        *cf_out = keep.get();
        if (clsid_out) *clsid_out = g;
        return true;
    }
    bool find_mime_filter(const std::string &mime_lo, tt::IUnknown **cf_out, GUID *clsid_out)
    {
        ComPin<tt::IUnknown> keep;
        GUID g = {};
        pthread_mutex_lock(&lock_);
        for (size_t i = mime_.size(); i > 0; i--) {
            if (mime_[i - 1].key == mime_lo) {
                keep.hold(mime_[i - 1].cf.pin_node());
                g = mime_[i - 1].clsid;
                break;
            }
        }
        pthread_mutex_unlock(&lock_);
        if (!keep || !tt_probe_com_slots(keep.get(), { 1 }, false)) return false;
        { tt::AppCall app; keep->AddRef(); }
        *cf_out = keep.get();
        if (clsid_out) *clsid_out = g;
        return true;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown || *piid == IID_IInternetSession_)
            return tt::com_publish(out, static_cast<IInternetSession_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return 2; }
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI RegisterNameSpace(tt::IUnknown *pCF, const GUID *rclsid, const WCHAR *pwzProtocol,
                                     ULONG cPatterns, const WCHAR *const *ppwzPatterns, DWORD dwReserved) override
    {
        (void)cPatterns; (void)ppwzPatterns; (void)dwReserved;
        if (!pCF || !rclsid || !pwzProtocol) return E_INVALIDARG_;
        if (!tt_mem_readable(rclsid, sizeof(GUID))) return E_POINTER;
        std::u16string proto;
        if (!read_guest_wstr(pwzProtocol, proto) || proto.empty()) return E_INVALIDARG_;
        std::string key = ascii_lower((const WCHAR *)proto.c_str(), proto.size());
        GUID g = {};
        memcpy(&g, rclsid, sizeof g);
        ComSlot<tt::IUnknown> ref = ComSlot<tt::IUnknown>::retain(pCF);
        if (!ref && tt_probe_com_slots(pCF, { 1 }, false)) return E_OUTOFMEMORY_;
        pthread_mutex_lock(&lock_);
        if (!tt::try_vec_grow(ns_, ns_.size() + 1u)) {
            pthread_mutex_unlock(&lock_);
            return E_OUTOFMEMORY_;
        }
        ns_.push_back({ std::move(ref), g, std::move(key) });
        pthread_mutex_unlock(&lock_);
        __atomic_add_fetch(&g_ns_generation, 1, __ATOMIC_RELEASE);
        return S_OK;
    }
    HRESULT WINAPI UnregisterNameSpace(tt::IUnknown *pCF, const WCHAR *pszProtocol) override
    {
        if (!pCF || !pszProtocol) return E_INVALIDARG_;
        std::u16string proto;
        if (!read_guest_wstr(pszProtocol, proto)) return E_INVALIDARG_;
        std::string key = ascii_lower((const WCHAR *)proto.c_str(), proto.size());
        ComPin<tt::IUnknown> drop;
        pthread_mutex_lock(&lock_);
        for (size_t i = ns_.size(); i > 0; i--) {
            if (ns_[i - 1].cf.get() == pCF && ns_[i - 1].key == key) {
                drop.hold(ns_[i - 1].cf.take_node());
                ns_.erase(ns_.begin() + (ptrdiff_t)(i - 1));
                break;
            }
        }
        pthread_mutex_unlock(&lock_);
        __atomic_add_fetch(&g_ns_generation, 1, __ATOMIC_RELEASE);
        drop.reset();
        return S_OK;
    }
    HRESULT WINAPI RegisterMimeFilter(tt::IUnknown *pCF, const GUID *rclsid, const WCHAR *pwzType) override
    {
        if (!pCF || !rclsid || !pwzType) return E_INVALIDARG_;
        if (!tt_mem_readable(rclsid, sizeof(GUID))) return E_POINTER;
        std::u16string mime;
        if (!read_guest_wstr(pwzType, mime) || mime.empty()) return E_INVALIDARG_;
        std::string key = ascii_lower((const WCHAR *)mime.c_str(), mime.size());
        GUID g = {};
        memcpy(&g, rclsid, sizeof g);
        ComSlot<tt::IUnknown> ref = ComSlot<tt::IUnknown>::retain(pCF);
        if (!ref && tt_probe_com_slots(pCF, { 1 }, false)) return E_OUTOFMEMORY_;
        pthread_mutex_lock(&lock_);
        if (!tt::try_vec_grow(mime_, mime_.size() + 1u)) {
            pthread_mutex_unlock(&lock_);
            return E_OUTOFMEMORY_;
        }
        mime_.push_back({ std::move(ref), g, std::move(key) });
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI UnregisterMimeFilter(tt::IUnknown *pCF, const WCHAR *pwzType) override
    {
        if (!pCF || !pwzType) return E_INVALIDARG_;
        std::u16string mime;
        if (!read_guest_wstr(pwzType, mime)) return E_INVALIDARG_;
        std::string key = ascii_lower((const WCHAR *)mime.c_str(), mime.size());
        ComPin<tt::IUnknown> drop;
        pthread_mutex_lock(&lock_);
        for (size_t i = 0; i < mime_.size(); i++) {
            if (mime_[i].cf.get() == pCF && mime_[i].key == key) {
                drop.hold(mime_[i].cf.take_node());
                mime_.erase(mime_.begin() + (ptrdiff_t)i);
                break;
            }
        }
        pthread_mutex_unlock(&lock_);
        drop.reset();
        return S_OK;
    }
    HRESULT WINAPI CreateBinding(tt::IUnknown *pBC, const WCHAR *szUrl, tt::IUnknown *pUnkOuter,
                                 tt::IUnknown **ppUnk, tt::IUnknown **ppOInetProt, DWORD dwOption) override
    {
        (void)pBC; (void)pUnkOuter; (void)dwOption;
        if ((ppUnk && !tt_mem_writable(ppUnk, sizeof(tt::IUnknown *))) ||
            (ppOInetProt && !tt_mem_writable(ppOInetProt, sizeof(tt::IUnknown *))))
            return E_POINTER;
        if (ppUnk && !zero_out(ppUnk)) return E_POINTER;
        if (ppOInetProt && !zero_out(ppOInetProt)) return E_POINTER;
        if (!szUrl || !ppOInetProt) return E_INVALIDARG_;
        std::u16string u;
        if (!read_guest_wstr(szUrl, u)) return E_INVALIDARG_;
        auto *bp = new (std::nothrow) BindProtocolObj(this);
        return tt::com_publish_owned(ppOInetProt, static_cast<IInternetProtocol_um *>(bp), bp);
    }
    HRESULT WINAPI SetSessionOption(DWORD dwOption, void *pBuffer, DWORD dwBufferLength, DWORD dwReserved) override
    {
        if (dwReserved != 0) return E_INVALIDARG_;
        if (dwOption == URLMON_OPTION_USERAGENT_ || dwOption == URLMON_OPTION_USERAGENT_REFRESH_ ||
            dwOption == URLMON_OPTION_URL_ENCODING_) {
            auto fn = (HRESULT (WINAPI *)(DWORD, void *, DWORD, DWORD))UM_API("urlmon", "UrlMkSetSessionOption");
            return fn ? fn(dwOption, pBuffer, dwBufferLength, dwReserved) : E_FAIL_;
        }
        if (dwBufferLength > 0 && (!pBuffer || !tt_mem_readable(pBuffer, dwBufferLength))) return E_INVALIDARG_;
        tt::TryBuf tb;
        if (dwBufferLength > 0) {
            BYTE chunk[2048];
            DWORD off = 0;
            while (off < dwBufferLength) {
                DWORD n = (dwBufferLength - off) < sizeof(chunk) ? (dwBufferLength - off) : (DWORD)sizeof(chunk);
                if (!tt_peek_copy(chunk, static_cast<const BYTE *>(pBuffer) + off, n)) return E_POINTER;
                if (!tb.append(chunk, n)) return E_OUTOFMEMORY_;
                off += n;
            }
        }
        auto val = tt::try_make_shared<tt::TryBuf>(std::move(tb));
        if (!val) return E_OUTOFMEMORY_;
        std::shared_ptr<const tt::TryBuf> old;
        pthread_mutex_lock(&lock_);
        auto it = opts_.find(dwOption);
        if (it != opts_.end()) {
            old = std::move(it->second);
            it->second = std::move(val);
        } else {
            if (!tt::try_hash_insert_probe(opts_)) {
                pthread_mutex_unlock(&lock_);
                return E_OUTOFMEMORY_;
            }
            opts_.emplace(dwOption, std::move(val));
        }
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI GetSessionOption(DWORD dwOption, void *pBuffer, DWORD *pdwBufferLength, DWORD dwReserved) override
    {
        if (dwReserved != 0 || !pdwBufferLength) return E_INVALIDARG_;
        if (!tt_mem_writable(pdwBufferLength, sizeof(DWORD))) return E_POINTER;
        DWORD cap = 0;
        if (!tt_peek_copy(&cap, pdwBufferLength, sizeof cap)) return E_POINTER;
        if (dwOption == URLMON_OPTION_USERAGENT_ || dwOption == URLMON_OPTION_URL_ENCODING_) {
            auto fn = (HRESULT (WINAPI *)(DWORD, void *, DWORD, DWORD *, DWORD))UM_API("urlmon", "UrlMkGetSessionOption");
            return fn ? fn(dwOption, pBuffer, cap, pdwBufferLength, dwReserved) : E_FAIL_;
        }
        std::shared_ptr<const tt::TryBuf> val;
        pthread_mutex_lock(&lock_);
        auto it = opts_.find(dwOption);
        if (it != opts_.end()) val = it->second;
        pthread_mutex_unlock(&lock_);
        if (!val) return E_INVALIDARG_;
        DWORD need = (DWORD)val->size();
        if (!tt::com_poke_u32_ms(pdwBufferLength, need)) return E_POINTER;
        if (!pBuffer || cap < need) return E_OUTOFMEMORY_;
        if (need > 0 && !tt_poke_copy(pBuffer, val->data(), need)) return E_POINTER;
        return S_OK;
    }
};

static bool session_find_namespace(InternetSession &sess, const std::string &scheme_lo,
                                   tt::IUnknown **cf_out, GUID *clsid_out)
{
    return sess.find_namespace(scheme_lo, cf_out, clsid_out);
}

static bool session_find_mime_filter(InternetSession &sess, const std::string &mime_lo,
                                     tt::IUnknown **cf_out, GUID *clsid_out)
{
    return sess.find_mime_filter(mime_lo, cf_out, clsid_out);
}

InternetSession g_session;

/* ================================================================== Feature Control Table */

pthread_mutex_t g_feat_lock = PTHREAD_MUTEX_INITIALIZER;
/* 0 = unset, 1 = disabled, 2 = enabled */
uint8_t g_proc_features[FEATURE_ENTRY_COUNT_] = {};

struct ThreadFeatureState {
    uint8_t thread_val[FEATURE_ENTRY_COUNT_];
    uint8_t zone_val[5][FEATURE_ENTRY_COUNT_];
};
__thread ThreadFeatureState g_tls_features = {};

bool default_feature_enabled(DWORD feat)
{
    switch (feat) {
    case 0:  /* FEATURE_OBJECT_CACHING */
    case 6:  /* FEATURE_BEHAVIORS */
    case 7:  /* FEATURE_DISABLE_MK_PROTOCOL */
    case 18: /* FEATURE_GET_URL_DOM_FILEPATH_UNENCODED */
    case 22: /* FEATURE_DISABLE_LEGACY_COMPRESSION */
    case 24: /* FEATURE_XMLHTTP */
        return true;
    default:
        return false;
    }
}

static const char *const kFeatureRegNames[FEATURE_ENTRY_COUNT_] = {
    "FEATURE_OBJECT_CACHING",
    "FEATURE_ZONE_ELEVATION",
    "FEATURE_MIME_HANDLING",
    "FEATURE_MIME_SNIFFING",
    "FEATURE_WINDOW_RESTRICTIONS",
    "FEATURE_WEBOC_POPUPMANAGEMENT",
    "FEATURE_BEHAVIORS",
    "FEATURE_DISABLE_MK_PROTOCOL",
    "FEATURE_LOCALMACHINE_LOCKDOWN",
    "FEATURE_SECURITYBAND",
    "FEATURE_RESTRICT_ACTIVEXINSTALL",
    "FEATURE_VALIDATE_NAVIGATE_URL",
    "FEATURE_RESTRICT_FILEDOWNLOAD",
    "FEATURE_ADDON_MANAGEMENT",
    "FEATURE_PROTOCOL_LOCKDOWN",
    "FEATURE_HTTP_USERNAME_PASSWORD_DISABLE",
    "FEATURE_SAFE_BINDTOOBJECT",
    "FEATURE_UNC_SAVEDFILECHECK",
    "FEATURE_GET_URL_DOM_FILEPATH_UNENCODED",
    "FEATURE_TABBED_BROWSING",
    "FEATURE_SSLUX",
    "FEATURE_DISABLE_NAVIGATION_SOUNDS",
    "FEATURE_DISABLE_LEGACY_COMPRESSION",
    "FEATURE_FORCE_ADDR_AND_STATUS",
    "FEATURE_XMLHTTP",
    "FEATURE_DISABLE_TELNET_PROTOCOL",
    "FEATURE_FEEDS",
    "FEATURE_BLOCK_INPUT_PROMPTS",
};

static pthread_once_t g_ie_feat_reg_once = PTHREAD_ONCE_INIT;

static void ensure_ie_feature_reg_once()
{
    auto fn_create = (pRegCreateKeyExW_t)UM_API("advapi32", "RegCreateKeyExW");
    auto fn_close  = (pRegCloseKey_t)UM_API("advapi32", "RegCloseKey");
    if (!fn_create || !fn_close) return;
    HANDLE hk = nullptr;
    const char16_t *kLmZoneElev = u"Software\\Microsoft\\Internet Explorer\\Main\\FeatureControl\\FEATURE_ZONE_ELEVATION";
    if (fn_create(HKEY_LM_UM, (const WCHAR *)kLmZoneElev, 0, nullptr, 0, KEY_WRITE_UM, nullptr, &hk, nullptr) == 0 && hk)
        fn_close(hk);
}

static void ensure_ie_feature_reg()
{
    pthread_once(&g_ie_feat_reg_once, ensure_ie_feature_reg_once);
}

static bool read_feature_from_reg(DWORD feat, bool *out_enabled)
{
    if (feat >= FEATURE_ENTRY_COUNT_) return false;
    auto fn_open  = (pRegOpenKeyExW_t)UM_API("advapi32", "RegOpenKeyExW");
    auto fn_query = (pRegQueryValueExW_t)UM_API("advapi32", "RegQueryValueExW");
    auto fn_close = (pRegCloseKey_t)UM_API("advapi32", "RegCloseKey");
    auto fn_gmfn  = reinterpret_cast<DWORD (WINAPI *)(void *, WCHAR *, DWORD)>(UM_API("kernel32", "GetModuleFileNameW"));
    if (!fn_open || !fn_query || !fn_close) return false;

    std::u16string exe_name;
    if (fn_gmfn) {
        WCHAR mod[520] = {};
        DWORD n = fn_gmfn(nullptr, mod, 520);
        if (n > 0 && n < 520) {
            const WCHAR *slash = nullptr;
            for (DWORD i = 0; i < n; i++) if (mod[i] == '\\' || mod[i] == '/') slash = mod + i;
            const WCHAR *base = slash ? (slash + 1) : mod;
            exe_name.assign((const char16_t *)base);
        }
    }

    std::u16string sub = u"Software\\Microsoft\\Internet Explorer\\Main\\FeatureControl\\";
    sub += tt_ascii_to_u16(kFeatureRegNames[feat]);
    const HANDLE roots[2] = { HKEY_CU_UM, HKEY_LM_UM };
    const char16_t *kStar = u"*";

    auto query_in = [&](HANDLE root, const char16_t *valname) -> bool {
        if (!valname || !*valname) return false;
        HANDLE hk = nullptr;
        if (fn_open(root, (const WCHAR *)sub.c_str(), 0, KEY_READ_UM, &hk) != 0 || !hk) return false;
        DWORD ty = 0, val = 0, cb = sizeof(DWORD);
        LONG r = fn_query(hk, (const WCHAR *)valname, nullptr, &ty, (BYTE *)&val, &cb);
        fn_close(hk);
        if (r == 0 && ty == 4 /* REG_DWORD */ && cb == sizeof(DWORD)) {
            *out_enabled = (val != 0);
            return true;
        }
        return false;
    };

    if (!exe_name.empty()) {
        for (HANDLE root : roots) if (query_in(root, exe_name.c_str())) return true;
    }
    for (HANDLE root : roots) if (query_in(root, kStar)) return true;
    return false;
}

/* ================================================================== Session User Agent & Options */

pthread_mutex_t g_ua_lock = PTHREAD_MUTEX_INITIALIZER;
std::string g_user_agent;
DWORD g_url_encoding = 0;

/* ObtainUserAgentString(option): IE7 compatible for versions up to 7 (and any UAS_EXACTLEGACY other than 7), "MSIE 8.0"
 * for 8, Mozilla/5.0 "MSIE 9.0"/"10.0" for 9 and 10, IE11's "like Gecko" from 11; UAS_EXACTLEGACY|7 is IE7's own
 * string without Trident. A session user agent (UrlMkSetSessionOption) replaces versions below 7. */
std::string ua_for_version(DWORD option)
{
    constexpr DWORD UAS_EXACTLEGACY = 0x1000;
    DWORD v = option & ~UAS_EXACTLEGACY;
    bool exact_ie7 = (option & UAS_EXACTLEGACY) && v == 7;
    if ((option & UAS_EXACTLEGACY) && !exact_ie7) v = 0;
    pthread_mutex_lock(&g_ua_lock);
    std::string custom = g_user_agent;
    pthread_mutex_unlock(&g_ua_lock);
    if (!custom.empty() && v < 7) return custom;
    const char *plat = TT_64 ? "Windows NT 10.0; Win64; x64; " : "Windows NT 10.0; WOW64; ";
    char b[256];
    if (exact_ie7) snprintf(b, sizeof b, "Mozilla/4.0 (compatible; MSIE 7.0; %s.NET4.0C; .NET4.0E)", plat);
    else if (v >= 11) snprintf(b, sizeof b, "Mozilla/5.0 (%sTrident/7.0; rv:11.0) like Gecko", plat);
    else if (v >= 9) snprintf(b, sizeof b, "Mozilla/5.0 (compatible; MSIE %u.0; %sTrident/7.0)", (unsigned)v, plat);
    else snprintf(b, sizeof b, "Mozilla/4.0 (compatible; MSIE %u.0; %sTrident/7.0; .NET4.0C; .NET4.0E)", v == 8 ? 8u : 7u, plat);
    return b;
}
std::string get_current_ua() { return ua_for_version(0); }

/* ================================================================== Format Enumerator (IEnumFORMATETC) */

class FormatEnumerator final : public tt::Com<FormatEnumerator, IEnumFORMATETC_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::shared_ptr<const tt::TryBuf> items_;
    size_t pos_ = 0;
    size_t count() const { return items_ ? items_->size() / sizeof(FORMATETC_) : 0; }
    const FORMATETC_ *data() const { return items_ ? reinterpret_cast<const FORMATETC_ *>(items_->data()) : nullptr; }
public:
    FormatEnumerator(std::shared_ptr<const tt::TryBuf> items, size_t pos = 0) : items_(std::move(items)), pos_(pos) {}
    ~FormatEnumerator()
    {
        pthread_mutex_destroy(&lock_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumFORMATETC_ }); }

    HRESULT WINAPI Next(ULONG celt, FORMATETC_ *rgelt, ULONG *pceltFetched) override
    {
        if (pceltFetched && !tt_poke(pceltFetched, (ULONG)0)) return E_POINTER;
        if (celt == 0) return S_OK;
        if (!rgelt) return E_INVALIDARG_;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)celt, sizeof(FORMATETC_), &bytes) || !tt_mem_writable(rgelt, bytes))
            return E_POINTER;

        pthread_mutex_lock(&lock_);
        size_t rem = count() - pos_;
        ULONG n = (ULONG)((size_t)celt < rem ? (size_t)celt : rem);
        if (n) {
            if (!tt_poke_copy(rgelt, data() + pos_, (size_t)n * sizeof(FORMATETC_))) {
                pthread_mutex_unlock(&lock_);
                return E_POINTER;
            }
            pos_ += n;
        }
        pthread_mutex_unlock(&lock_);
        if (pceltFetched && !tt_poke(pceltFetched, n)) return E_POINTER;
        return n == celt ? S_OK : S_FALSE;
    }

    HRESULT WINAPI Skip(ULONG celt) override
    {
        pthread_mutex_lock(&lock_);
        size_t tot = count();
        size_t rem = tot - pos_;
        if (celt > rem) { pos_ = tot; pthread_mutex_unlock(&lock_); return S_FALSE; }
        pos_ += celt;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI Reset() override
    {
        pthread_mutex_lock(&lock_);
        pos_ = 0;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI Clone(IEnumFORMATETC_ **ppenum) override
    {
        if (!ppenum) return E_INVALIDARG_;
        if (!tt::com_clear(ppenum)) return E_POINTER;
        pthread_mutex_lock(&lock_);
        auto copy = items_;
        size_t p = pos_;
        pthread_mutex_unlock(&lock_);
        auto *e = new (std::nothrow) FormatEnumerator(std::move(copy), p);
        return tt::com_publish_owned(ppenum, static_cast<IEnumFORMATETC_ *>(e), e);
    }
};

/* ================================================================== URL Moniker & IBinding */

/* a download's temp file: deleted when the last stream reading it goes */
struct SpillFile {
    std::u16string path;
    ~SpillFile() { if (auto df = reinterpret_cast<BOOL (WINAPI *)(const WCHAR *)>(UM_API("kernel32", "DeleteFileW"))) df((const WCHAR *)path.c_str()); }
};

class UrlBindStream final : public tt::Com<UrlBindStream, IStream_um> {
    IStream_um *inner_;
    std::u16string cache_name_;
    std::shared_ptr<SpillFile> spill_;   /* destroyed after ~UrlBindStream released inner_: closed before deleted */
    bool async_stream_ = false;
public:
    explicit UrlBindStream(IStream_um *inner, std::u16string cache_name = {}, std::shared_ptr<SpillFile> spill = {}, bool async_stream = false)
        : inner_(inner), cache_name_(std::move(cache_name)), spill_(std::move(spill)), async_stream_(async_stream) {}
    ~UrlBindStream() { if (inner_) inner_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IStream_, &IID_ISequentialStream_ }); }
    HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override
    {
        if (pcbRead && !tt_mem_writable(pcbRead, sizeof(ULONG))) return E_POINTER;
        ULONG got = 0;
        HRESULT hr = inner_->Read(pv, cb, &got);
        if (pcbRead && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbRead), (uint32_t)got)) return E_POINTER;
        if (hr == S_OK && cb > 0 && got == 0) return S_FALSE;
        return hr;
    }
    HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) override
    {
        (void)pv; (void)cb; (void)pcbWritten;
        return (HRESULT)0x80030005 /* STG_E_ACCESSDENIED */;
    }
    HRESULT WINAPI Seek(LONGLONG dlibMove, DWORD dwOrigin, ULONGLONG *plibNewPosition) override
    {
        if (dwOrigin > 2 /* STREAM_SEEK_END */) return E_FAIL_;
        return inner_->Seek(dlibMove, dwOrigin, plibNewPosition);
    }
    HRESULT WINAPI SetSize(ULONGLONG libNewSize) override { return inner_->SetSize(libNewSize); }
    HRESULT WINAPI CopyTo(IStream_um *pstm, ULONGLONG cb, ULONGLONG *pcbRead, ULONGLONG *pcbWritten) override { return inner_->CopyTo(pstm, cb, pcbRead, pcbWritten); }
    HRESULT WINAPI Commit(DWORD grfCommitFlags) override { (void)grfCommitFlags; return E_NOTIMPL; }
    HRESULT WINAPI Revert() override { return E_NOTIMPL; }
    HRESULT WINAPI LockRegion(ULONGLONG libOffset, ULONGLONG cb, DWORD dwLockType) override { return inner_->LockRegion(libOffset, cb, dwLockType); }
    HRESULT WINAPI UnlockRegion(ULONGLONG libOffset, ULONGLONG cb, DWORD dwLockType) override { return inner_->UnlockRegion(libOffset, cb, dwLockType); }
    HRESULT WINAPI Stat(void *pstatstg, DWORD grfStatFlag) override
    {
        if (!pstatstg || !tt_mem_writable(pstatstg, sizeof(STATSTG_um))) return E_FAIL_;
        STATSTG_um st{};
        HRESULT hr = inner_->Stat(&st, 1 /* STATFLAG_NONAME */);
        if (FAILED(hr)) return hr;
        st.pwcsName = nullptr;
        if (grfStatFlag == 0 /* STATFLAG_DEFAULT */ && !cache_name_.empty()) {
            size_t cb = (cache_name_.size() + 1) * sizeof(WCHAR);
            WCHAR *buf = (WCHAR *)tt_CoTaskMemAlloc(cb);
            if (buf) {
                memcpy(buf, cache_name_.c_str(), cb);
                st.pwcsName = buf;
            }
        }
        if (async_stream_) st.cbSize = 0;
        st.grfMode = (st.cbSize != 0) ? 0x80000000u /* GENERIC_READ */ : 0u;
        st.grfLocksSupported = 0;
        st.grfStateBits = 0;
        st.reserved = 0;
        if (!tt_poke_copy(pstatstg, &st, sizeof(st))) {
            if (st.pwcsName) tt_CoTaskMemFree(st.pwcsName);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI Clone(IStream_um **ppstm) override
    {
        if (!ppstm) return E_POINTER;
        if (!tt::com_clear(ppstm)) return E_POINTER;
        IStream_um *c = nullptr;
        HRESULT hr = inner_->Clone(&c);
        if (FAILED(hr) || !c) return FAILED(hr) ? hr : E_OUTOFMEMORY_;
        auto *w = new (std::nothrow) UrlBindStream(c, cache_name_, spill_, async_stream_);
        if (!w) { c->Release(); return E_OUTOFMEMORY_; }
        return tt::com_publish_owned(ppstm, static_cast<IStream_um *>(w), w);
    }
};

TT_GUID(IID_IPersistMoniker_um, 0x79EAC9C9, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IMonikerProp_um, 0xA5CA5F7F, 0x1847, 0x4D87, 0x9C, 0x5B, 0x91, 0x85, 0x09, 0xF7, 0x51, 0x1D);
TT_GUID(IID_IWindowForBindingUI_um, 0x79EAC9D5, 0xBAFA, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_ICodeInstall_um, 0x79EAC9D1, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(CLSID_HTMLDocument_um, 0x25336920, 0x03F9, 0x11CF, 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13);

class NsBindSink;
class SpillBody;
static bool clsid_from_mime(const std::u16string &mime, GUID *out);

class SimpleBinding final : public IBinding_ {
    LONG refs_ = 1;
    LONG prio_ = 0;
    int aborted_ = 0;
    int allow_http_info_ = 0;
    DWORD http_status_ = 0;
    GUID proto_clsid_ = {};
    DWORD result_ = 0;
    std::shared_ptr<SpillBody> cached_body_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    ComSlot<NsBindSink> active_sink_;
    ComSlot<IInternetProtocol_um> proto_;

    struct BindingSinkTearOff final : IInternetProtocolSink_um {
        SimpleBinding *p;
        explicit BindingSinkTearOff(SimpleBinding *b) : p(b) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI Switch(PROTOCOLDATA_um *pd) override { (void)pd; return E_FAIL_; }
        HRESULT WINAPI ReportProgress(ULONG ulStatusCode, const WCHAR *szStatusText) override;
        HRESULT WINAPI ReportData(DWORD grfBSCF, ULONG ulProgress, ULONG ulProgressMax) override;
        HRESULT WINAPI ReportResult(HRESULT hrResult, DWORD dwError, const WCHAR *szResult) override;
    } sink_to_{ this };
public:
    SimpleBinding()
    {
        auto &lm = LiveComMap<SimpleBinding>::instance();
        lm.add(static_cast<IBinding_ *>(this), this);
        lm.add(static_cast<IInternetProtocolSink_um *>(&sink_to_), this);
    }
    ~SimpleBinding();
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(SimpleBinding *self) { destroy(self); }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    bool is_aborted() const { return __atomic_load_n(&aborted_, __ATOMIC_ACQUIRE) != 0; }
    void enable_http_info() { __atomic_store_n(&allow_http_info_, 1, __ATOMIC_RELEASE); }
    void set_http_status(DWORD s) { __atomic_store_n(&http_status_, s, __ATOMIC_RELEASE); }
    void set_result(const GUID &clsid, DWORD res) { proto_clsid_ = clsid; result_ = res; }
    void set_cached_body(std::shared_ptr<SpillBody> b) { cached_body_ = std::move(b); }
    SpillBody *cached_body() const { return cached_body_.get(); }
    void set_active_sink(NsBindSink *s);
    tt::ComBoxNode<NsBindSink> *pin_active_sink();
    bool has_active_sink();
    NsBindSink *acquire_active_sink_raw();
    void set_proto(IInternetProtocol_um *p);
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI Abort() override;
    HRESULT WINAPI Suspend() override { return S_OK; }
    HRESULT WINAPI Resume() override { return S_OK; }
    HRESULT WINAPI SetPriority(LONG nPriority) override { __atomic_store_n(&prio_, nPriority, __ATOMIC_RELEASE); return S_OK; }
    HRESULT WINAPI GetPriority(LONG *pnPriority) override
    {
        if (!pnPriority) return E_POINTER;
        LONG p = __atomic_load_n(&prio_, __ATOMIC_ACQUIRE);
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pnPriority), (uint32_t)p) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetBindResult(GUID *pclsidProtocol, DWORD *pdwResult, WCHAR **pszResult, DWORD *pdwReserved) override
    {
        if (!pclsidProtocol || !pdwResult || !pszResult || pdwReserved) return E_INVALIDARG_;
        if (!tt_mem_writable(pclsidProtocol, sizeof(GUID)) || !tt_mem_writable(pdwResult, sizeof(DWORD)) ||
            !tt_mem_writable(pszResult, sizeof(WCHAR *)))
            return E_POINTER;
        if (!tt::com_clear(pszResult) ||
            !tt_poke_copy(pclsidProtocol, &proto_clsid_, sizeof(GUID)) ||
            !tt::com_poke_u32_ms(pdwResult, result_))
            return E_POINTER;
        return S_OK;
    }
};

class UrlMoniker;

/* Tear-off for IUriContainer so UrlMoniker stays single-inheritance (com.h rule) and reads live uri_ */
class UrlMonikerUriContainer final : public tt::Com<UrlMonikerUriContainer, IUriContainer_> {
    UrlMoniker *owner_;
public:
    explicit UrlMonikerUriContainer(UrlMoniker *owner);
    ~UrlMonikerUriContainer();
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI GetIUri(IUri_ **ppIUri) override;
};

/* Helper: obtain IBindStatusCallback registered on a bind context */
static IBindStatusCallback_ *snapshot_bsc_holder(tt::IUnknown *unk);

IBindStatusCallback_ *get_bsc_from_bc(ttcom::IBindCtx *pbc)
{
    if (!tt_probe_com_slots(pbc, { 10 }, false)) return nullptr;
    tt::IUnknown *unk = nullptr;
    char16_t key[] = u"_BSCB_Holder_";
    HRESULT hr;
    { tt::AppCall app; hr = pbc->GetObjectParam((WCHAR *)key, &unk); }
    if (FAILED(hr) || !unk) return nullptr;
    IBindStatusCallback_ *bsc = snapshot_bsc_holder(unk);
    if (tt_probe_com_slots(unk, { 2 }, false)) { tt::AppCall app; unk->Release(); }
    return bsc;
}

static IStream_um *build_stream_from_bytes(const std::vector<BYTE> &body, const std::u16string &cache_name = {}, bool async_stream = false)
{
    auto csh = reinterpret_cast<HRESULT (WINAPI *)(HANDLE, BOOL, IStream_um **)>(UM_API("ole32", "CreateStreamOnHGlobal"));
    if (!csh) return nullptr;
    HANDLE hMem = tt_GlobalAlloc(0x0002 /* GMEM_MOVEABLE */, body.empty() ? 1 : body.size());
    if (!hMem) return nullptr;
    if (!body.empty()) {
        void *ptr = tt_GlobalLock(hMem);
        if (!ptr) { tt_GlobalFree(hMem); return nullptr; }
        memcpy(ptr, body.data(), body.size());
        tt_GlobalUnlock(hMem);
    }
    IStream_um *raw = nullptr;
    if (FAILED(csh(hMem, TRUE, &raw)) || !raw) { tt_GlobalFree(hMem); return nullptr; }
    if (body.empty()) raw->SetSize(0);
    IStream_um *stm = new (std::nothrow) UrlBindStream(raw, cache_name, {}, async_stream);
    if (!stm) { raw->Release(); return nullptr; }
    return stm;
}

/* progress and OnDataAvailable sizes are 32-bit: a larger body reports the maximum */
static ULONG ulong_size(ULONGLONG n) { return (ULONG)std::min<ULONGLONG>(n, 0xFFFFFFFFu); }

/* a read-only stream on a file, for bodies too big for memory; *size gets the file's size */
static IStream_um *open_file_stream(const std::u16string &path, std::shared_ptr<SpillFile> spill, ULONGLONG *size, const std::u16string &cache_name = {}, bool async_stream = false)
{
    auto shc = reinterpret_cast<HRESULT (WINAPI *)(const WCHAR *, DWORD, DWORD, BOOL, IStream_um *, IStream_um **)>(UM_API("shlwapi", "SHCreateStreamOnFileEx"));
    IStream_um *raw = nullptr;
    if (path.empty() || !shc || FAILED(shc((const WCHAR *)path.c_str(), 0x40 /* STGM_READ | STGM_SHARE_DENY_NONE */, 0x80, FALSE, nullptr, &raw)) || !raw)
        return nullptr;
    STATSTG_um st{};
    if (FAILED(raw->Stat(&st, 1 /* STATFLAG_NONAME */))) { raw->Release(); return nullptr; }
    *size = st.cbSize;
    IStream_um *stm = new (std::nothrow) UrlBindStream(raw, cache_name, std::move(spill), async_stream);
    if (!stm) raw->Release();
    return stm;
}

/* Create a unique temp file in GetTempPathW without MAX_PATH (260) stack limits so long Z: paths work. */
static bool create_temp_file_u16(const char16_t *prefix, DWORD attrs, std::u16string &out_path, HANDLE *out_handle)
{
    static std::atomic<unsigned> g_tmp_seq{ 0 };
    auto gtp = reinterpret_cast<DWORD (WINAPI *)(DWORD, WCHAR *)>(UM_API("kernel32", "GetTempPathW"));
    auto cf = reinterpret_cast<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>(UM_API("kernel32", "CreateFileW"));
    auto ch = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(UM_API("kernel32", "CloseHandle"));
    if (!gtp || !cf || (!out_handle && !ch)) return false;
    std::u16string dir;
    bool got_dir = false;
    for (int tries = 0; tries < 4; tries++) {
        DWORD need = gtp(0, nullptr);
        if (!need || need == UINT32_MAX) return false;
        if (!tt::try_str_reset_resize(dir, (size_t)need + 1)) return false;
        DWORD got = gtp(need + 1, (WCHAR *)dir.data());
        if (!got) return false;
        if (got <= need) { dir.resize(got); got_dir = true; break; }
    }
    if (!got_dir || dir.empty()) return false;
    if (dir.back() != u'\\' && dir.back() != u'/') {
        if (!tt::try_str_reserve(dir, dir.size() + 1)) return false;
        dir.push_back(u'\\');
    }
    unsigned pid = (unsigned)getpid();
    for (int tries = 0; tries < 256; tries++) {
        unsigned seq = g_tmp_seq.fetch_add(1, std::memory_order_relaxed);
        char tail[48];
        int tl = snprintf(tail, sizeof tail, "%x_%x.tmp", pid, seq);
        if (tl <= 0) return false;
        std::u16string cand;
        size_t pfx_len = 0;
        while (prefix && prefix[pfx_len]) pfx_len++;
        if (!tt::try_str_reserve(cand, dir.size() + pfx_len + (size_t)tl)) return false;
        cand.assign(dir);
        if (pfx_len) cand.append(prefix, pfx_len);
        for (int i = 0; i < tl; i++) cand.push_back((char16_t)(unsigned char)tail[i]);
        HANDLE h = cf((const WCHAR *)cand.c_str(), 0x40000000u /* GENERIC_WRITE */, 1 /* FILE_SHARE_READ */,
                      nullptr, 1 /* CREATE_NEW */, attrs, nullptr);
        if (h != (HANDLE)(LONG_PTR)-1) {
            out_path = std::move(cand);
            if (out_handle) *out_handle = h;
            else if (ch) ch(h);
            return true;
        }
        DWORD err = tt_get_last_error();
        if (err != 80u /* ERROR_FILE_EXISTS */ && err != 183u /* ERROR_ALREADY_EXISTS */) return false;
    }
    return false;
}

/* A download body: in memory up to 16 MiB, then in a temp file (Windows also streams downloads from a file),
   so a large download is neither truncated nor held in memory */
class SpillBody {
    static constexpr size_t MEM_MAX = 16u << 20;
    std::vector<BYTE> mem_;
    std::shared_ptr<SpillFile> file_;
    HANDLE h_ = (HANDLE)(LONG_PTR)-1;
    ULONGLONG size_ = 0;
    bool write(const BYTE *p, size_t n)
    {
        while (n) {
            DWORD part = (DWORD)std::min<size_t>(n, 1u << 30), wr = 0;
            if (!tt_file_write_host(h_, p, part, &wr) || wr != part) return false;
            p += part; n -= part;
        }
        return true;
    }
    bool spill()
    {
        std::u16string path;
        HANDLE h = (HANDLE)(LONG_PTR)-1;
        if (!create_temp_file_u16(u"url", 0x100 /* FILE_ATTRIBUTE_TEMPORARY */, path, &h)) return false;
        auto f = tt::try_make_shared<SpillFile>();
        if (!f) {
            if (auto ch = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(UM_API("kernel32", "CloseHandle"))) ch(h);
            if (auto df = reinterpret_cast<BOOL (WINAPI *)(const WCHAR *)>(UM_API("kernel32", "DeleteFileW"))) df((const WCHAR *)path.c_str());
            return false;
        }
        f->path = std::move(path);   /* create_temp_file_u16 created it: ~SpillFile deletes it */
        h_ = h;
        file_ = std::move(f);
        if (!write(mem_.data(), mem_.size())) { close(); file_.reset(); return false; }
        std::vector<BYTE>().swap(mem_);
        return true;
    }
    void close()
    {
        if (h_ == (HANDLE)(LONG_PTR)-1) return;
        if (auto ch = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(UM_API("kernel32", "CloseHandle"))) ch(h_);
        h_ = (HANDLE)(LONG_PTR)-1;
    }
public:
    SpillBody() = default;
    SpillBody(const SpillBody &) = delete;
    SpillBody &operator=(const SpillBody &) = delete;
    ~SpillBody() { close(); }
    ULONGLONG size() const { return size_; }
    /* false: the temp file could not be created or written (disk full) */
    bool append(const BYTE *p, DWORD n)
    {
        if (!file_ && (n > MEM_MAX || mem_.size() > MEM_MAX - n) && !spill()) return false;
        if (file_) { if (!write(p, n)) return false; }
        else {
            size_t need = 0;
            if (!tt::checked_add(mem_.size(), (size_t)n, &need) || !tt::try_vec_grow(mem_, need)) return false;
            mem_.insert(mem_.end(), p, p + n);
        }
        size_ += n;
        return true;
    }
    /* what is here so far; append goes on afterwards */
    IStream_um *make_stream(const std::u16string &cache_name = {}, bool async_stream = false)
    {
        if (!file_) return build_stream_from_bytes(mem_, cache_name, async_stream);
        ULONGLONG sz = 0;
        IStream_um *stm = open_file_stream(file_->path, file_, &sz, cache_name, async_stream);
        if (stm && sz != size_) { stm->Release(); return nullptr; }
        return stm;
    }
    std::u16string materialize_file()
    {
        if (!file_ && !spill()) return {};
        close();
        return file_->path;
    }
};

static pthread_mutex_t g_http_found_mu = PTHREAD_MUTEX_INITIALIZER;
alignas(std::vector<std::string>) static unsigned char g_http_found_hosts_buf[sizeof(std::vector<std::string>)];
static std::vector<std::string> *g_http_found_hosts = nullptr;
static bool http_host_first_find(const std::u16string &host_u16)
{
    if (host_u16.empty()) return false;
    std::string key = ascii_lower((const WCHAR *)host_u16.c_str(), host_u16.size());
    pthread_mutex_lock(&g_http_found_mu);
    if (!g_http_found_hosts) g_http_found_hosts = new (g_http_found_hosts_buf) std::vector<std::string>();
    bool first = true;
    for (const auto &s : *g_http_found_hosts) { if (s == key) { first = false; break; } }
    if (first && g_http_found_hosts->size() < 256 &&
        tt::try_vec_grow(*g_http_found_hosts, g_http_found_hosts->size() + 1u))
        g_http_found_hosts->push_back(std::move(key));
    pthread_mutex_unlock(&g_http_found_mu);
    return first;
}

static std::u16string http_extract_mime_and_raw(HANDLE hUrl,
    BOOL (WINAPI *hquery)(HANDLE, DWORD, void *, DWORD *, DWORD *),
    std::u16string &raw_hdrs_out, ULONG &cl_out)
{
    cl_out = 0;
    raw_hdrs_out.clear();
    std::u16string mime = u"text/html";
    if (!hquery) return mime;
    DWORD rlen = 0;
    hquery(hUrl, 22 /* HTTP_QUERY_RAW_HEADERS_CRLF */, nullptr, &rlen, nullptr);
    if (rlen > 0) {
        size_t alloc_bytes = 0;
        if (tt::checked_add((size_t)rlen, 2 * sizeof(WCHAR), &alloc_bytes)) {
            auto *rbuf = static_cast<WCHAR *>(calloc(1, alloc_bytes));
            if (rbuf) {
                DWORD got = (DWORD)alloc_bytes;
                if (hquery(hUrl, 22, rbuf, &got, nullptr))
                    raw_hdrs_out.assign(reinterpret_cast<const char16_t *>(rbuf), got / sizeof(WCHAR));
                free(rbuf);
            }
        }
    }
    WCHAR ct[256] = {};
    DWORD ctlen = sizeof(ct);
    if (hquery(hUrl, 1 /* HTTP_QUERY_CONTENT_TYPE */, ct, &ctlen, nullptr) && ctlen > 0) {
        std::u16string s((const char16_t *)ct, ctlen / sizeof(WCHAR));
        size_t semi = s.find(';');
        if (semi != std::u16string::npos) s.resize(semi);
        while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.pop_back();
        if (!s.empty()) mime = std::move(s);
    }
    DWORD cl = 0, clsz = sizeof(cl);
    if (hquery(hUrl, 5 | 0x20000000u /* HTTP_QUERY_CONTENT_LENGTH | NUMBER */, &cl, &clsz, nullptr))
        cl_out = cl;
    return mime;
}

/* Stream a local file directly into SpillBody (no whole-file RAM copy or artificial size cap). */
static bool stream_file_to_spill(const std::u16string &path, SpillBody &body, BYTE *sniff, DWORD sniff_cap, DWORD *sniff_got)
{
    if (sniff_got) *sniff_got = 0;
    if (path.empty()) return false;
    auto cf = reinterpret_cast<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>(UM_API("kernel32", "CreateFileW"));
    auto ch = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(UM_API("kernel32", "CloseHandle"));
    if (!cf || !ch) return false;
    HANDLE h = cf((const WCHAR *)path.c_str(), 0x80000000u /* GENERIC_READ */, 7 /* FILE_SHARE_READ|WRITE|DELETE */,
                  nullptr, 3 /* OPEN_EXISTING */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    if (h == (HANDLE)(LONG_PTR)-1) return false;
    BYTE buf[2048];
    DWORD sg = 0;
    bool ok = true;
    for (;;) {
        DWORD rd = 0;
        if (!tt_file_read_host(h, buf, sizeof(buf), &rd)) { ok = false; break; }
        if (rd == 0) break;
        if (sniff && sg < sniff_cap) {
            DWORD take = std::min<DWORD>(rd, sniff_cap - sg);
            memcpy(sniff + sg, buf, take);
            sg += take;
        }
        if (!body.append(buf, rd)) { ok = false; break; }
    }
    ch(h);
    if (sniff_got) *sniff_got = sg;
    return ok;
}

static WORD mime_clipformat(const std::u16string &mime)
{
    if (mime.empty()) return 0;
    auto regcfw = reinterpret_cast<UINT (WINAPI *)(const WCHAR *)>(UM_API("user32", "RegisterClipboardFormatW"));
    if (regcfw) return (WORD)regcfw((const WCHAR *)mime.c_str());
    return 0;
}

/* Protocol sink/bindinfo bridge for UrlMoniker::BindToStorage with RegisterNameSpace handlers */
class NsBindSink final : public IInternetProtocolSink_um {
    LONG refs_ = 1;
    enum TaskKind { TK_SWITCH, TK_PROGRESS, TK_DATA, TK_RESULT };
    struct Task {
        TaskKind kind;
        PROTOCOLDATA_um pd{};
        ULONG code = 0;
        std::u16string text;
        DWORD bscf = 0;
        ULONG prog = 0;
        ULONG maxp = 0;
        HRESULT hr = S_OK;
        DWORD err = 0;
    };

    IBindStatusCallback_ *bsc_;
    IBindStatusCallback_ *storage_bsc_ = nullptr;
    SimpleBinding *bind_;
    IInternetProtocol_um *proto_;
    GUID clsid_;
    std::u16string url_;
    DWORD bindf_;
    pthread_t main_tid_;
    bool main_pinned_ = false;
    bool on_main() const { return main_pinned_ ? (tt_pin_count(this) != 0) : pthread_equal(pthread_self(), main_tid_); }
    int in_continue_ = 0;
    int in_callback_ = 0;
    int in_read_ = 0;
    static void dec_in_read(void *p) { if (auto *s = static_cast<NsBindSink *>(p)) __atomic_sub_fetch(&s->in_read_, 1, __ATOMIC_ACQ_REL); }
    static void dec_in_cb(void *p) { if (auto *s = static_cast<NsBindSink *>(p)) __atomic_sub_fetch(&s->in_callback_, 1, __ATOMIC_ACQ_REL); }
    static void dec_in_cont(void *p) { if (auto *s = static_cast<NsBindSink *>(p)) __atomic_sub_fetch(&s->in_continue_, 1, __ATOMIC_ACQ_REL); }
    bool in_reentrant() const
    {
        return __atomic_load_n(&in_continue_, __ATOMIC_ACQUIRE) != 0 ||
               __atomic_load_n(&in_callback_, __ATOMIC_ACQUIRE) != 0 ||
               __atomic_load_n(&in_read_, __ATOMIC_ACQUIRE) != 0;
    }
    static void clear_bind_sink(void *p) { auto *b = static_cast<SimpleBinding *>(p); b->set_active_sink(nullptr); b->Release(); }
    static void revoke_cbinding_ctx(void *p)
    {
        auto *bc = static_cast<ttcom::IBindCtx *>(p);
        if (!bc || tt_unwind_ending) return;
        tt::UnwindUndo rel_u(bc, [](void *x) {
            if (!tt_unwind_ending) tt::com_release_safe(static_cast<ttcom::IBindCtx *>(x));
        });
        if (tt_probe_com_slots(bc, { 12 }, false)) {
            char16_t k[] = u"CBinding Context";
            tt::AppCall app;
            bc->RevokeObjectParam((WCHAR *)k);
        }
        rel_u.end();
        tt::com_release_safe(bc);
    }
    bool began_ = false;
    bool locked_ = false;
    bool stopped_ = false;
    bool bsc_stopped_ = false;
    bool storage_stopped_ = false;
    bool aborted_ = false;
    bool done_ = false;
    bool obj_mode_ = false;
    bool want_file_ = false;
    bool obj_started_ = false;
    bool obj_created_ = false;
    bool direct_bind_ = false;
    bool mime_sent_ = false;
    bool cache_sent_ = false;
    bool data_delivered_ = false;
    bool data_finished_ = false;
    DWORD last_bscf_ = 0;
    ULONG last_maxp_ = 0;
    ttcom::IMoniker *moniker_ = nullptr;
    ttcom::IBindCtx *pbc_ = nullptr;
    DWORD scheme_ = URL_SCHEME_UNKNOWN_;
    GUID riid_{};
    tt::IUnknown *obj_ = nullptr;
    HRESULT obj_hr_ = S_OK;
    HRESULT result_hr_ = S_OK;
    std::u16string mime_;
    std::u16string cache_file_;
    std::u16string redirect_url_;
    std::shared_ptr<SpillBody> body_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv_ = PTHREAD_COND_INITIALIZER;
    std::deque<Task> q_;

    struct BindInfoTO final : IInternetBindInfo_um {
        NsBindSink *p;
        explicit BindInfoTO(NsBindSink *s) : p(s) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetBindInfo(DWORD *grfBINDF, BINDINFO_ *pbindinfo) override
        {
            if (!grfBINDF || !tt_mem_writable(grfBINDF, sizeof(DWORD))) return E_INVALIDARG_;
            ULONG cb = 0;
            if (!pbindinfo || !tt_peek_copy(&cb, &pbindinfo->cbSize, sizeof cb)) return E_INVALIDARG_;
            if (cb < sizeof(ULONG) || cb > sizeof(BINDINFO_) || !tt_mem_writable(pbindinfo, cb)) return E_INVALIDARG_;
            BINDINFO_ bi = {};
            bi.cbSize = cb;
            if (p->obj_mode_ && cb >= offsetof(BINDINFO_, dwOptions) + sizeof(DWORD))
                bi.dwOptions = 0x100000u;
            bool std_stream_scheme =
                (p->url_.size() >= 7 && ascii_lower((const WCHAR *)p->url_.c_str(), 7) == "http://") ||
                (p->url_.size() >= 8 && ascii_lower((const WCHAR *)p->url_.c_str(), 8) == "https://") ||
                (p->url_.size() >= 7 && ascii_lower((const WCHAR *)p->url_.c_str(), 7) == "file://");
            DWORD nf = (p->want_file_ || !std_stream_scheme ||
                        !((p->bindf_ & 0x00000002u /* BINDF_ASYNCSTORAGE */) &&
                          (p->bindf_ & 0x00000080u /* BINDF_PULLDATA */)))
                ? 0x00000040u /* BINDF_NEEDFILE */ : 0u;
            DWORD bindf = p->bindf_ | 0x00100000u /* BINDF_FROMURLMON */ | nf;
            if (!tt_poke_copy(pbindinfo, &bi, cb)) return E_INVALIDARG_;
            if (!tt_poke_copy(grfBINDF, &bindf, sizeof bindf)) return E_INVALIDARG_;
            return S_OK;
        }
        HRESULT WINAPI GetBindString(ULONG ulStringType, WCHAR **ppwzStr, ULONG cEl, ULONG *pcElFetched) override
        {
            if (ulStringType == 2 /* BINDSTRING_ACCEPT_MIMES */) {
                if (!ppwzStr || !pcElFetched || cEl == 0 ||
                    !tt_mem_writable(ppwzStr, sizeof(*ppwzStr)) ||
                    !tt_mem_writable(pcElFetched, sizeof(*pcElFetched)) ||
                    !zero_out(ppwzStr) ||
                    !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcElFetched), 0u))
                    return E_INVALIDARG_;
                WCHAR *s = (WCHAR *)tt_CoTaskMemAlloc(4 * sizeof(WCHAR));
                if (!s) return E_OUTOFMEMORY_;
                s[0] = '*'; s[1] = '/'; s[2] = '*'; s[3] = 0;
                if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcElFetched), 1u)) { tt_CoTaskMemFree(s); return E_INVALIDARG_; }
                if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppwzStr), s)) {
                    (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcElFetched), 0u);
                    tt_CoTaskMemFree(s);
                    return E_INVALIDARG_;
                }
                return S_OK;
            }
            return E_NOINTERFACE;
        }
    } bi_to_{ this };

    struct ServiceProvTO final : IServiceProvider_um {
        NsBindSink *p;
        explicit ServiceProvTO(NsBindSink *s) : p(s) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI QueryService(const GUID *guidService, const GUID *riid, void **ppv) override
        {
            if (!ppv) return E_POINTER;
            if (!tt::com_clear(ppv)) return E_POINTER;
            GUID gsvc{}, giid{};
            if (!guidService || !riid || !tt_peek_copy(&gsvc, guidService, sizeof gsvc) || !tt_peek_copy(&giid, riid, sizeof giid))
                return E_POINTER;
            if (giid == IID_IHttpNegotiate_um || giid == IID_IHttpNegotiate2_um)
                return tt::com_publish(ppv, static_cast<IHttpNegotiate2_um *>(&p->http_to_), p);
            tt::CallRefs refs;
            p->AddRef();
            refs.hold(p);
            IBindStatusCallback_ *bsc = p->bsc_;
            if (bsc && tt::com_addref_safe(bsc)) {
                refs.hold(bsc, um_rel_unk);
                IServiceProvider_um *sp = nullptr;
                if (SUCCEEDED(um_qi_local(bsc, IID_IServiceProvider_um, &sp)) && sp) {
                    refs.hold(sp, um_rel_unk);
                    void *res = nullptr;
                    HRESULT hr = um_qs_local(sp, gsvc, giid, &res);
                    refs.undo(sp);
                    if (SUCCEEDED(hr) && res) {
                        refs.hold(res, um_rel_unk);
                        if (!tt_poke(ppv, res)) return E_POINTER;
                        refs.give(res);
                        return hr;
                    }
                }
                void *res = nullptr;
                HRESULT qhr = um_qi_local(bsc, giid, &res);
                if (SUCCEEDED(qhr) && res) {
                    refs.hold(res, um_rel_unk);
                    if (!tt_poke(ppv, res)) return E_POINTER;
                    refs.give(res);
                }
                return qhr;
            }
            return E_NOINTERFACE;
        }
    } sp_to_{ this };

    struct HttpNegTO final : IHttpNegotiate2_um {
        NsBindSink *p;
        explicit HttpNegTO(NsBindSink *s) : p(s) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI BeginningTransaction(const WCHAR *szURL, const WCHAR *szHeaders, DWORD dwReserved, WCHAR **pszAdditionalHeaders) override
        {
            tt::CallRefs refs;
            p->AddRef();
            refs.hold(p);
            WCHAR *local_hdrs = nullptr;
            HRESULT hr = S_OK;
            IBindStatusCallback_ *bsc = p->bsc_;
            if (bsc && tt::com_addref_safe(bsc)) {
                refs.hold(bsc, um_rel_unk);
                IHttpNegotiate_um *hn = nullptr;
                if (SUCCEEDED(um_qi_local(bsc, IID_IHttpNegotiate_um, &hn)) && hn) {
                    refs.hold(hn, um_rel_unk);
                    if (tt_probe_com_slots(hn, { 3 }, false)) {
                        tt::AppCall app;
                        hr = hn->BeginningTransaction(szURL, szHeaders, dwReserved, &local_hdrs);
                    }
                    if (local_hdrs) refs.hold(local_hdrs, um_cotask_free);
                    refs.undo(hn);
                }
            }
            if (pszAdditionalHeaders) {
                if (!tt_poke(pszAdditionalHeaders, local_hdrs)) return E_POINTER;
                if (local_hdrs) refs.give(local_hdrs);
            }
            return hr;
        }
        HRESULT WINAPI OnResponse(DWORD dwResponseCode, const WCHAR *szResponseHeaders, const WCHAR *szRequestHeaders, WCHAR **pszAdditionalRequestHeaders) override
        {
            tt::CallRefs refs;
            p->AddRef();
            refs.hold(p);
            WCHAR *local_hdrs = nullptr;
            HRESULT hr = S_OK;
            IBindStatusCallback_ *bsc = p->bsc_;
            if (bsc && tt::com_addref_safe(bsc)) {
                refs.hold(bsc, um_rel_unk);
                IHttpNegotiate_um *hn = nullptr;
                if (SUCCEEDED(um_qi_local(bsc, IID_IHttpNegotiate_um, &hn)) && hn) {
                    refs.hold(hn, um_rel_unk);
                    if (tt_probe_com_slots(hn, { 4 }, false)) {
                        tt::AppCall app;
                        hr = hn->OnResponse(dwResponseCode, szResponseHeaders, szRequestHeaders, &local_hdrs);
                    }
                    if (local_hdrs) refs.hold(local_hdrs, um_cotask_free);
                    refs.undo(hn);
                }
            }
            if (pszAdditionalRequestHeaders) {
                if (!tt_poke(pszAdditionalRequestHeaders, local_hdrs)) return E_POINTER;
                if (local_hdrs) refs.give(local_hdrs);
            }
            return hr;
        }
        HRESULT WINAPI GetRootSecurityId(BYTE *pbSecurityId, DWORD *pcbSecurityId, ULONG_PTR dwReserved) override
        {
            tt::CallRefs refs;
            p->AddRef();
            refs.hold(p);
            IBindStatusCallback_ *bsc = p->bsc_;
            if (bsc && tt::com_addref_safe(bsc)) {
                refs.hold(bsc, um_rel_unk);
                IHttpNegotiate2_um *hn2 = nullptr;
                if (SUCCEEDED(um_qi_local(bsc, IID_IHttpNegotiate2_um, &hn2)) && hn2) {
                    refs.hold(hn2, um_rel_unk);
                    HRESULT hr = E_FAIL_;
                    if (tt_probe_com_slots(hn2, { 5 }, false)) {
                        tt::AppCall app;
                        hr = hn2->GetRootSecurityId(pbSecurityId, pcbSecurityId, dwReserved);
                    }
                    return hr;
                }
            }
            return E_FAIL_;
        }
    } http_to_{ this };

    bool enqueue(Task &&t)
    {
        tt::SysvScopedLock lk(mu_);
        if (!tt::try_deque_push_ok(q_)) return false;
        q_.push_back(std::move(t));
        pthread_cond_signal(&cv_);
        return true;
    }
    bool has_pending()
    {
        tt::SysvScopedLock lk(mu_);
        return !q_.empty();
    }

    void exec_progress(ULONG code, const std::u16string &text)
    {
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        if (data_finished_) {
            /* Win11: ITS protocol reports BEGINDOWNLOADDATA after data completion, prompting one final Read() */
            if (code == 4 /* BINDSTATUS_BEGINDOWNLOADDATA */ && proto_ && tt_probe_com_slots(proto_, { 9 }, false)) {
                BYTE tmp[64];
                ULONG got = 0;
                tt::UnwindUndo r_undo(nullptr, dec_in_read, /*at_end=*/true);
                {
                    tt::NoStop ns;
                    __atomic_add_fetch(&in_read_, 1, __ATOMIC_ACQ_REL);
                    r_undo.held(this);
                }
                { tt::AppCall app; proto_->Read(tmp, sizeof tmp, &got); }
                r_undo.back();
                {
                    tt::NoStop ns;
                    __atomic_sub_fetch(&in_read_, 1, __ATOMIC_ACQ_REL);
                    r_undo.end();
                }
            }
            return;
        }
        if (stopped_) return;
        if (code == 20 /* BINDSTATUS_PROTOCOLCLASSID */) {
            if (!text.empty()) {
                auto cfs = reinterpret_cast<HRESULT (WINAPI *)(const WCHAR *, GUID *)>(UM_API("ole32", "CLSIDFromString"));
                GUID g = {};
                if (cfs && SUCCEEDED(cfs((const WCHAR *)text.c_str(), &g))) clsid_ = g;
            }
            return;
        }
        if (code == 30 /* BINDSTATUS_DIRECTBIND */) { direct_bind_ = true; return; }
        if (code == 33 /* BINDSTATUS_ACCEPTRANGES */) return;
        if (code == 3 /* BINDSTATUS_REDIRECTING */) redirect_url_ = text;
        if (code == 14 /* BINDSTATUS_CACHEFILENAMEAVAILABLE */) {
            if (!text.empty()) cache_file_ = text;
            return; /* Win11: deferred until ReportData after BEGINDOWNLOADDATA */
        }
        if (code == 13 /* BINDSTATUS_MIMETYPEAVAILABLE */) {
            if (!text.empty()) mime_ = text;
            if (direct_bind_) return; /* Win11: DIRECTBIND suppresses MIMETYPEAVAILABLE */
            mime_sent_ = true;
        }
        if (code == 22 /* BINDSTATUS_VERIFIEDMIMETYPEAVAILABLE */) {
            if (!text.empty()) mime_ = text;
            mime_sent_ = true;
        }
        IBindStatusCallback_ *target = (obj_mode_ && obj_started_) ? storage_bsc_ : bsc_;
        if (!target || !tt_probe_com_slots(target, { 6 }, false)) return;
        ULONG out_code = (code == 22 /* BINDSTATUS_VERIFIEDMIMETYPEAVAILABLE */) ? 13 /* BINDSTATUS_MIMETYPEAVAILABLE */ : code;
        HRESULT phr;
        {
            tt::UnwindUndo cb_undo(nullptr, dec_in_cb, /*at_end=*/true);
            {
                tt::NoStop ns;
                __atomic_add_fetch(&in_callback_, 1, __ATOMIC_ACQ_REL);
                cb_undo.held(this);
            }
            phr = text.empty() ? um_bsc_progress_lit(target, 0, 0, out_code, u"")
                               : um_bsc_progress(target, 0, 0, out_code, text);
            cb_undo.back();
            {
                tt::NoStop ns;
                __atomic_sub_fetch(&in_callback_, 1, __ATOMIC_ACQ_REL);
                cb_undo.end();
            }
        }
        if (phr == (HRESULT)0x80004004 /* E_ABORT */ && !bind_->is_aborted()) {
            aborted_ = true;
            bind_->Abort();
        } else if (bind_->is_aborted()) {
            aborted_ = true;
        }
    }

    void deliver_data_to(IBindStatusCallback_ *target, DWORD bscf, ULONG maxp, bool is_last, bool sent_dl_progress = false)
    {
        if (!target) return;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        DWORD sz = ulong_size(body_->size());
        tt::UnwindUndo cb_undo(nullptr, dec_in_cb, /*at_end=*/true);
        {
            tt::NoStop ns;
            __atomic_add_fetch(&in_callback_, 1, __ATOMIC_ACQ_REL);
            cb_undo.held(this);
        }
        {
            tt::CallRefs refs;
            if (want_file_ && !cache_file_.empty()) {
                if (is_last) {
                    um_bsc_progress(target, sz, sz, 6 /* BINDSTATUS_ENDDOWNLOADDATA */, url_);
                } else if (!sent_dl_progress) {
                    um_bsc_progress(target, sz, maxp, 5 /* BINDSTATUS_DOWNLOADINGDATA */, url_);
                }
                if (!bind_->is_aborted()) {
                    FORMATETC_ fe = {};
                    fe.cfFormat = direct_bind_ ? 0 : mime_clipformat(mime_);
                    fe.dwAspect = 1; fe.lindex = -1; fe.tymed = TYMED_FILE_;
                    STGMEDIUM_ stg = {};
                    stg.tymed = TYMED_FILE_;
                    WCHAR *h_alloc = tt_co_wcsdup_alloc((const WCHAR *)cache_file_.c_str());
                    stg.h = h_alloc;
                    if (h_alloc) refs.hold(h_alloc, [](void *p) { tt_CoTaskMemFree(p); });
                    bind_->AddRef();
                    refs.hold(bind_);
                    stg.pUnkForRelease = bind_;
                    data_delivered_ = true;
                    if (tt_probe_com_slots(target, { 9 }, false)) { tt::AppCall app; target->OnDataAvailable(bscf, sz, &fe, &stg); }
                }
            } else {
                IStream_um *stm = build_delivery_stream(&sz);
                if (stm) refs.hold(stm);
                if (is_last) {
                    um_bsc_progress(target, sz, sz, 6 /* BINDSTATUS_ENDDOWNLOADDATA */, url_);
                } else if (!sent_dl_progress) {
                    um_bsc_progress(target, sz, maxp, 5 /* BINDSTATUS_DOWNLOADINGDATA */, url_);
                }
                if (stm && !bind_->is_aborted()) {
                    FORMATETC_ fe = {};
                    fe.cfFormat = direct_bind_ ? 0 : mime_clipformat(mime_);
                    fe.dwAspect = 1; fe.lindex = -1; fe.tymed = TYMED_ISTREAM_;
                    STGMEDIUM_ stg = {};
                    stg.tymed = TYMED_ISTREAM_;
                    stg.h = stm;
                    stm->AddRef();
                    refs.hold(stm);
                    stg.pUnkForRelease = stm;
                    data_delivered_ = true;
                    if (tt_probe_com_slots(target, { 9 }, false)) { tt::AppCall app; target->OnDataAvailable(bscf, sz, &fe, &stg); }
                }
            }
        }
        cb_undo.back();
        {
            tt::NoStop ns;
            __atomic_sub_fetch(&in_callback_, 1, __ATOMIC_ACQ_REL);
            cb_undo.end();
        }
        if (bind_->is_aborted()) aborted_ = true;
    }

    void start_object_binding(DWORD bscf, ULONG maxp, bool is_last)
    {
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        obj_started_ = true;
        last_bscf_ = bscf;
        last_maxp_ = maxp;
        if (bsc_ && tt_probe_com_slots(bsc_, { 6 }, false)) {
            if (!mime_sent_ && !direct_bind_ && !mime_.empty()) {
                mime_sent_ = true;
                um_bsc_progress(bsc_, 0, 0, 13 /* BINDSTATUS_MIMETYPEAVAILABLE */, mime_);
            }
            um_bsc_progress(bsc_, 0, maxp, 4 /* BINDSTATUS_BEGINDOWNLOADDATA */, url_);
            if (!cache_file_.empty() && !cache_sent_) {
                cache_sent_ = true;
                um_bsc_progress(bsc_, 0, 0, 14 /* BINDSTATUS_CACHEFILENAMEAVAILABLE */, cache_file_);
            }
            if (is_last) {
                DWORD sz = ulong_size(body_->size());
                um_bsc_progress(bsc_, sz, sz, 6 /* BINDSTATUS_ENDDOWNLOADDATA */, url_);
            }
        }
        GUID clsid = {};
        HRESULT hr = S_OK;
        if (!clsid_from_mime(mime_, &clsid)) {
            hr = (HRESULT)0x80040154 /* REGDB_E_CLASSNOTREG */;
        } else {
            GuestBuf gclsid;
            {
                std::u16string clsid_s = tt_guid_format_w(clsid);
                gclsid.set_w(clsid_s);
            }
            if (bsc_ && tt_probe_com_slots(bsc_, { 6 }, false)) {
                if (gclsid.w()) { tt::AppCall app; bsc_->OnProgress(0, 0, 12 /* BINDSTATUS_CLASSIDAVAILABLE */, gclsid.w()); }
                { tt::AppCall app; bsc_->OnProgress(0, 0, 15 /* BINDSTATUS_BEGINSYNCOPERATION */, nullptr); }
            }
            auto cci = reinterpret_cast<HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **)>(UM_API("ole32", "CoCreateInstance"));
            tt::IUnknown *unk = nullptr;
            hr = cci ? cci(&clsid, nullptr, 5 /* CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER */, &IID_IUnknown, (void **)&unk)
                     : (HRESULT)0x80040154;
            if (SUCCEEDED(hr) && unk) {
                tt::CallRefs refs;
                refs.hold(unk, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                IMonikerProp_um *mp = nullptr;
                HRESULT mhr = um_qi_local(unk, IID_IMonikerProp_um, &mp);
                if (SUCCEEDED(mhr) && mp) {
                    refs.hold(mp, um_rel_unk);
                    if (tt_probe_com_slots(mp, { 3 }, false)) {
                        if (!mime_.empty()) um_mp_put(mp, 0 /* MIMETYPEPROP */, mime_);
                        if (gclsid.w()) { tt::AppCall app; mp->PutProperty(2 /* CLASSIDPROP */, gclsid.w()); }
                    }
                    refs.undo(mp);
                }
                IPersistMoniker_um *pm = nullptr;
                hr = um_qi_local(unk, IID_IPersistMoniker_um, &pm);
                if (SUCCEEDED(hr) && pm) {
                    refs.hold(pm, um_rel_unk);
                    bind_->set_active_sink(this);
                    bind_->AddRef();
                    refs.hold(bind_, clear_bind_sink);
                    bool reg_ctx = false;
                    char16_t cb_key[] = u"CBinding Context";
                    if (pbc_ && tt_probe_com_slots(pbc_, { 9 }, false)) {
                        HRESULT rhr;
                        { tt::AppCall app; rhr = pbc_->RegisterObjectParam((WCHAR *)cb_key, bind_); }
                        if (SUCCEEDED(rhr) && tt::com_addref_safe(pbc_)) {
                            refs.hold(pbc_, revoke_cbinding_ctx);
                            reg_ctx = true;
                        }
                    }
                    BOOL fully_avail = (scheme_ != URL_SCHEME_HTTP_ && scheme_ != URL_SCHEME_HTTPS_) ? TRUE : FALSE;
                    if (tt_probe_com_slots(pm, { 5 }, false)) { tt::AppCall app; hr = pm->Load(fully_avail, moniker_, pbc_, 0x12 /* STGM_READWRITE | STGM_SHARE_EXCLUSIVE */); }
                    else hr = E_FAIL_;
                    if (reg_ctx) refs.undo(pbc_);
                    refs.undo(bind_);
                    if (SUCCEEDED(hr)) hr = um_qi_local(pm, riid_, &obj_);
                    refs.undo(pm);
                }
            }
            if (bsc_ && tt_probe_com_slots(bsc_, { 6 }, false)) { tt::AppCall app; bsc_->OnProgress(0, 0, 16 /* BINDSTATUS_ENDSYNCOPERATION */, nullptr); }
        }
        obj_hr_ = hr;
        obj_created_ = true;
        if (is_last) data_finished_ = true;
        if (SUCCEEDED(hr) && obj_) {
            if (bindf_ & 1u /* BINDF_ASYNCHRONOUS */) {
                if (bsc_) {
                    if (tt_probe_com_slots(bsc_, { 10 }, false)) { GUID local_riid = riid_; tt::AppCall app; bsc_->OnObjectAvailable(&local_riid, obj_); }
                    bsc_stopped_ = true;
                    if (tt_probe_com_slots(bsc_, { 7 }, false)) { tt::AppCall app; bsc_->OnStopBinding(S_OK, nullptr); }
                }
                tt::IUnknown *drop = obj_;
                obj_ = nullptr;
                tt::com_release_safe(drop);
            }
        } else {
            if (obj_) { tt::IUnknown *drop = obj_; obj_ = nullptr; tt::com_release_safe(drop); }
            if (bsc_) {
                bsc_stopped_ = true;
                if (tt_probe_com_slots(bsc_, { 7 }, false)) { tt::AppCall app; bsc_->OnStopBinding(hr, nullptr); }
            }
        }
    }

    void exec_data(DWORD bscf, ULONG prog, ULONG maxp)
    {
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        if (data_finished_) {
            if (proto_ && tt_probe_com_slots(proto_, { 9 }, false)) {
                BYTE tmp[64];
                ULONG got = 0;
                tt::UnwindUndo r_undo(nullptr, dec_in_read, /*at_end=*/true);
                {
                    tt::NoStop ns;
                    __atomic_add_fetch(&in_read_, 1, __ATOMIC_ACQ_REL);
                    r_undo.held(this);
                }
                { tt::AppCall app; proto_->Read(tmp, sizeof tmp, &got); }
                r_undo.back();
                {
                    tt::NoStop ns;
                    __atomic_sub_fetch(&in_read_, 1, __ATOMIC_ACQ_REL);
                    r_undo.end();
                }
            }
            return;
        }
        if (stopped_ || !proto_) return;
        bool is_last = ((bscf & (0x4u /* BSCF_LASTDATANOTIFICATION */ | 0x8u /* BSCF_DATAFULLYAVAILABLE */)) != 0);
        bool sent_dl = false;
        /* Win11: intermediate DOWNLOADINGDATA fires before Read so IBinding::Abort inside OnProgress skips Read/OnDataAvailable */
        if (!obj_mode_ && began_ && !is_last && bsc_) {
            sent_dl = true;
            if (tt_probe_com_slots(bsc_, { 6 }, false)) {
                tt::UnwindUndo cb_undo(nullptr, dec_in_cb, /*at_end=*/true);
                {
                    tt::NoStop ns;
                    __atomic_add_fetch(&in_callback_, 1, __ATOMIC_ACQ_REL);
                    cb_undo.held(this);
                }
                um_bsc_progress(bsc_, prog, maxp, 5 /* BINDSTATUS_DOWNLOADINGDATA */, url_);
                cb_undo.back();
                {
                    tt::NoStop ns;
                    __atomic_sub_fetch(&in_callback_, 1, __ATOMIC_ACQ_REL);
                    cb_undo.end();
                }
            }
            if (bind_->is_aborted()) { aborted_ = true; return; }
        }
        BYTE chunk[2048];
        HRESULT rhr = S_OK;
        bool overflow = false;
        {
            tt::UnwindUndo r_undo(nullptr, dec_in_read, /*at_end=*/true);
            {
                tt::NoStop ns;
                __atomic_add_fetch(&in_read_, 1, __ATOMIC_ACQ_REL);
                r_undo.held(this);
            }
            for (int iters = 0; (is_last || iters < 16384) && proto_ && !stopped_; iters++) {   /* (after the last report nobody comes back for a rest) */
                ULONG got = 0;
                if (!tt_probe_com_slots(proto_, { 9 }, false)) break;
                { tt::AppCall app; rhr = proto_->Read(chunk, sizeof chunk, &got); }
                if (got > 0 && got <= sizeof(chunk)) {
                    if (!body_->append(chunk, got)) { overflow = true; break; }
                }
                if (rhr == (HRESULT)0x8000000A /* E_PENDING */ || rhr == S_FALSE || FAILED(rhr) || got == 0 || got > sizeof(chunk))
                    break;
            }
            r_undo.back();
            {
                tt::NoStop ns;
                __atomic_sub_fetch(&in_read_, 1, __ATOMIC_ACQ_REL);
                r_undo.end();
            }
        }
        if (stopped_) return;
        if (overflow) {   /* no room on the disk either: the bind fails, never a truncated success */
            if (proto_ && !aborted_) {
                aborted_ = true;
                if (tt_probe_com_slots(proto_, { 5 }, false)) { tt::AppCall app; proto_->Abort(E_OUTOFMEMORY_, 0); }
            }
            if (!stopped_) exec_result(E_OUTOFMEMORY_, std::u16string());
            return;
        }
        if (obj_mode_) {
            if (!obj_started_) {
                start_object_binding(bscf, maxp, is_last);
                return;
            }
            if (storage_bsc_ && !storage_stopped_)
                deliver_data_to(storage_bsc_, bscf, maxp, is_last, sent_dl);
            return;
        }
        if (!began_) {
            began_ = true;
            sent_dl = true; /* Win11: BEGINDOWNLOADDATA covers the first chunk; do not follow with DOWNLOADINGDATA */
            if (bsc_ && tt_probe_com_slots(bsc_, { 6 }, false)) {
                tt::UnwindUndo cb_undo(nullptr, dec_in_cb, /*at_end=*/true);
                {
                    tt::NoStop ns;
                    __atomic_add_fetch(&in_callback_, 1, __ATOMIC_ACQ_REL);
                    cb_undo.held(this);
                }
                if (!mime_sent_ && !direct_bind_ && !mime_.empty()) {
                    mime_sent_ = true;
                    um_bsc_progress(bsc_, 0, 0, 13 /* BINDSTATUS_MIMETYPEAVAILABLE */, mime_);
                }
                um_bsc_progress(bsc_, 0, maxp, 4 /* BINDSTATUS_BEGINDOWNLOADDATA */, url_);
                if (!cache_file_.empty() && !cache_sent_ && !bind_->is_aborted()) {
                    cache_sent_ = true;
                    um_bsc_progress(bsc_, 0, 0, 14 /* BINDSTATUS_CACHEFILENAMEAVAILABLE */, cache_file_);
                }
                cb_undo.back();
                {
                    tt::NoStop ns;
                    __atomic_sub_fetch(&in_callback_, 1, __ATOMIC_ACQ_REL);
                    cb_undo.end();
                }
            }
            if (bind_->is_aborted()) { aborted_ = true; return; }
            if (!locked_ && proto_) {
                if (tt_probe_com_slots(proto_, { 11 }, false)) { tt::AppCall app; proto_->LockRequest(0); }
                locked_ = true;
            }
        }
        deliver_data_to(bsc_, bscf, maxp, is_last, sent_dl);
        if (is_last && !stopped_ && !bsc_stopped_ && !aborted_ && !bind_->is_aborted()) {
            data_finished_ = true;
            bsc_stopped_ = true;
            bind_->set_result(GUID{}, S_OK);
            if (bsc_ && tt_probe_com_slots(bsc_, { 7 }, false)) { tt::AppCall app; bsc_->OnStopBinding(S_OK, nullptr); }
        }
    }

    static void done_at_end(void *p)
    {
        auto *self = static_cast<NsBindSink *>(p);
        if (!self) return;
        tt::PlainLock lk(self->mu_);
        self->done_ = true;
        pthread_cond_broadcast(&self->cv_);
    }

    void exec_result(HRESULT hr, const std::u16string &res)
    {
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        if (stopped_) return;
        stopped_ = true;
        tt::UnwindUndo done_undo(this, done_at_end, true);
        result_hr_ = hr;
        bind_->set_result(hr == S_OK ? GUID{} : clsid_, (DWORD)hr);
        if (!obj_mode_) {
            if (bsc_ && !bsc_stopped_) {
                bsc_stopped_ = true;
                um_bsc_stop(bsc_, hr, res);
            }
        } else {
            if (storage_bsc_ && !storage_stopped_) {
                storage_stopped_ = true;
                um_bsc_stop(storage_bsc_, hr, res);
            }
            if (!obj_created_ && FAILED(hr) && bsc_ && !bsc_stopped_) {
                obj_created_ = true;
                obj_hr_ = hr;
                bsc_stopped_ = true;
                um_bsc_stop(bsc_, hr, res);
            }
        }
        IInternetProtocol_um *drop_proto = proto_;
        proto_ = nullptr;
        if (drop_proto) {
            tt::CallRefs refs;
            refs.hold(drop_proto, [](void *p) { tt::com_release_safe(static_cast<IInternetProtocol_um *>(p)); });
            if (locked_ && tt_probe_com_slots(drop_proto, { 12 }, false)) { tt::AppCall app; drop_proto->UnlockRequest(); }
            if (tt_probe_com_slots(drop_proto, { 6 }, false)) { tt::AppCall app; drop_proto->Terminate(0); }
        }
        {
            tt::SysvScopedLock lk(mu_);
            done_ = true;
            pthread_cond_broadcast(&cv_);
            done_undo.end();
        }
    }

public:
    /* Adopts already-acquired refs on bsc/bind/proto so no guest COM call runs inside new. */
    NsBindSink(IBindStatusCallback_ *bsc, SimpleBinding *bind, IInternetProtocol_um *proto,
               const GUID &clsid, const std::u16string &url, DWORD bindf, std::shared_ptr<SpillBody> body,
               bool obj_mode = false, bool want_file = false)
        : bsc_(bsc), bind_(bind), proto_(proto), clsid_(clsid), url_(url), bindf_(bindf),
          main_tid_(pthread_self()), obj_mode_(obj_mode), want_file_(want_file), body_(std::move(body)) {}

    static NsBindSink *create(IBindStatusCallback_ *bsc, SimpleBinding *bind, IInternetProtocol_um *proto,
                              const GUID &clsid, const std::u16string &url, DWORD bindf, bool obj_mode = false, bool want_file = false)
    {
        tt::CallRefs refs;
        IBindStatusCallback_ *bsc_ref = nullptr;
        if (bsc && tt::com_addref_safe(bsc)) {
            bsc_ref = bsc;
            refs.hold(bsc_ref, [](void *p) { tt::com_release_safe(static_cast<IBindStatusCallback_ *>(p)); });
        }
        if (bind) { bind->AddRef(); refs.hold(bind); }
        IInternetProtocol_um *proto_ref = nullptr;
        if (proto && tt::com_addref_safe(proto)) {
            proto_ref = proto;
            refs.hold(proto_ref, [](void *p) { tt::com_release_safe(static_cast<IInternetProtocol_um *>(p)); });
        }
        auto body = tt::try_make_shared<SpillBody>();
        if (!body) return nullptr;
        using SinkTask = decltype(std::declval<NsBindSink>().q_)::value_type;
        constexpr size_t ns_probe = sizeof(NsBindSink) + (sizeof(SinkTask) > 512u ? sizeof(SinkTask) : 512u) + 32u * sizeof(void *);
        auto *s = tt::try_alloc_probe(ns_probe) ? new (std::nothrow) NsBindSink(bsc_ref, bind, proto_ref, clsid, url, bindf, std::move(body), obj_mode, want_file) : nullptr;
        if (!s) return nullptr;
        if (proto_ref) refs.give(proto_ref);
        if (bind) refs.give(bind);
        if (bsc_ref) refs.give(bsc_ref);
        return s;
    }
    void set_obj_context(ttcom::IMoniker *m, ttcom::IBindCtx *pbc, DWORD scheme, const GUID &riid)
    {
        moniker_ = m; pbc_ = pbc; scheme_ = scheme; riid_ = riid;
    }
    void clear_obj_context() { moniker_ = nullptr; pbc_ = nullptr; }
    bool obj_created() const { return obj_created_; }
    HRESULT obj_hr() const { return obj_hr_; }
    tt::IUnknown *take_obj() { tt::IUnknown *o = obj_; obj_ = nullptr; return o; }
    HRESULT bind_storage_from_load(IBindStatusCallback_ *bsc, const std::u16string &url_str, IStream_um **ppStm)
    {
        if (storage_bsc_) {
            IBindStatusCallback_ *old = storage_bsc_;
            storage_bsc_ = nullptr;
            tt::com_release_safe(old);
        }
        if (bsc && tt::com_addref_safe(bsc)) storage_bsc_ = bsc;
        if (proto_ && !locked_) {
            if (tt_probe_com_slots(proto_, { 11 }, false)) { tt::AppCall app; proto_->LockRequest(0); }
            locked_ = true;
        }
        DWORD sz = 0;
        IStream_um *stm = build_delivery_stream(&sz);
        if (!stm) return E_OUTOFMEMORY_;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        refs.hold(stm);
        bool finish_now = (scheme_ != URL_SCHEME_HTTP_ && scheme_ != URL_SCHEME_HTTPS_) || done_ || ((last_bscf_ & 0x4u) != 0);
        if (storage_bsc_) {
            if (tt_probe_com_slots(storage_bsc_, { 3 }, false)) { tt::AppCall app; storage_bsc_->OnStartBinding(0xff, bind_); }
            if (tt_probe_com_slots(storage_bsc_, { 6 }, false)) {
                if (!redirect_url_.empty()) um_bsc_progress(storage_bsc_, 0, 0, 3 /* BINDSTATUS_REDIRECTING */, redirect_url_);
                um_bsc_progress(storage_bsc_, 0, last_maxp_ ? last_maxp_ : sz, 4 /* BINDSTATUS_BEGINDOWNLOADDATA */, url_str);
                if (scheme_ == URL_SCHEME_FILE_ && !cache_file_.empty()) um_bsc_progress(storage_bsc_, 0, 0, 14 /* BINDSTATUS_CACHEFILENAMEAVAILABLE */, cache_file_);
                if (finish_now) um_bsc_progress(storage_bsc_, sz, sz, 6 /* BINDSTATUS_ENDDOWNLOADDATA */, url_str);
            }
            FORMATETC_ fe = {};
            fe.cfFormat = mime_clipformat(mime_);
            fe.dwAspect = 1; fe.lindex = -1; fe.tymed = TYMED_ISTREAM_;
            STGMEDIUM_ stg = {};
            stg.tymed = TYMED_ISTREAM_;
            stg.h = stm;
            stm->AddRef();
            refs.hold(stm);
            stg.pUnkForRelease = stm;
            if (tt_probe_com_slots(storage_bsc_, { 9 }, false)) {
                tt::AppCall app;
                storage_bsc_->OnDataAvailable(finish_now ? 0x5u : ((last_bscf_ & ~0x8u) | 0x1u), sz, &fe, &stg);
            }
            refs.undo(stm);
            if (finish_now) {
                storage_stopped_ = true;
                if (tt_probe_com_slots(storage_bsc_, { 7 }, false)) { tt::AppCall app; storage_bsc_->OnStopBinding(S_OK, nullptr); }
            }
        }
        if (!tt_poke(ppStm, stm)) return E_POINTER;
        refs.give(stm);
        return S_OK;
    }
    const std::u16string &mime() const { return mime_; }
    const std::u16string &cache_file() const { return cache_file_; }
    std::shared_ptr<SpillBody> take_body() { return body_; }
    static void destroy_cb(void *x)
    {
        auto *self = static_cast<NsBindSink *>(x);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(self, destroy_cb);
            if (auto *o = self->obj_) { self->obj_ = nullptr; tt::com_release_safe(o); }
            if (auto *sb = self->storage_bsc_) { self->storage_bsc_ = nullptr; tt::com_release_safe(sb); }
            if (auto *pr = self->proto_) { self->proto_ = nullptr; tt::com_release_safe(pr); }
            if (auto *b = self->bind_) { self->bind_ = nullptr; b->Release(); }
            if (auto *bs = self->bsc_) { self->bsc_ = nullptr; tt::com_release_safe(bs); }
            cont.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(NsBindSink *p) { destroy_cb(p); }
    ~NsBindSink()
    {
        pthread_cond_destroy(&cv_);
        pthread_mutex_destroy(&mu_);
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_cold(this);
        return (ULONG)r;
    }

    IInternetBindInfo_um *bind_info() { return &bi_to_; }
    bool is_done()
    {
        tt::SysvScopedLock lk(mu_);
        return done_;
    }
    HRESULT result_hr() const { return result_hr_; }
    bool data_delivered() const { return data_delivered_; }
    bool aborted() const { return aborted_; }

    IStream_um *build_delivery_stream(DWORD *out_sz)
    {
        bool async_stm = (bindf_ & 1u /* BINDF_ASYNCHRONOUS */) != 0;
        if (!async_stm && !cache_file_.empty()) {
            ULONGLONG sz = 0;
            if (IStream_um *stm = open_file_stream(cache_file_, {}, &sz, cache_file_, false)) {
                if (out_sz) *out_sz = ulong_size(sz);
                return stm;
            }
        }
        if (out_sz) *out_sz = ulong_size(body_->size());
        return body_->make_stream(cache_file_, async_stm);
    }

    void force_stop(HRESULT hr, HRESULT stop_cb_hr)
    {
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        if (stopped_) return;
        stopped_ = true;
        tt::UnwindUndo done_undo(this, done_at_end, true);
        result_hr_ = hr;
        bind_->set_result(hr == S_OK ? GUID{} : clsid_, (DWORD)hr);
        if (!obj_mode_ && bsc_ && !bsc_stopped_) {
            bsc_stopped_ = true;
            if (tt_probe_com_slots(bsc_, { 7 }, false)) { tt::AppCall app; bsc_->OnStopBinding(stop_cb_hr, nullptr); }
        }
        IInternetProtocol_um *drop_proto = proto_;
        proto_ = nullptr;
        if (drop_proto) {
            tt::CallRefs refs;
            refs.hold(drop_proto, [](void *p) { tt::com_release_safe(static_cast<IInternetProtocol_um *>(p)); });
            if (locked_ && tt_probe_com_slots(drop_proto, { 12 }, false)) { tt::AppCall app; drop_proto->UnlockRequest(); }
            if (tt_probe_com_slots(drop_proto, { 6 }, false)) { tt::AppCall app; drop_proto->Terminate(0); }
        }
        {
            tt::SysvScopedLock lk(mu_);
            done_ = true;
            pthread_cond_broadcast(&cv_);
            done_undo.end();
        }
    }
    void force_stop(HRESULT hr) { exec_result(hr, std::u16string()); }

    bool pump_once(int timeout_ms)
    {
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        Task *t = new (std::nothrow) Task();
        if (!t) return false;
        tt::UnwindUndo t_undo(t, [](void *p) { delete static_cast<Task *>(p); });
        bool have = false;
        bool d = false;
        int64_t deadline_ns = -1;
        if (timeout_ms >= 0) {
            tt_host_time now = tt_host_clock(CLOCK_MONOTONIC);
            int64_t now_ns = now.sec * 1000000000LL + now.nsec;
            uint64_t add_ns = (uint64_t)timeout_ms * 1000000ULL;
            if (now_ns >= 0 && add_ns <= (uint64_t)(std::numeric_limits<int64_t>::max() - now_ns))
                deadline_ns = now_ns + (int64_t)add_ns;
        }
        {
            tt::SysvScopedLock lk(mu_);
            while (q_.empty() && !done_ && !tt_process_is_terminating() && !tt_process_only_exiter()) {
                if (!tt_cond_wait_look(&cv_, &mu_, deadline_ns)) break;
            }
            if (!q_.empty()) {
                *t = std::move(q_.front());
                q_.pop_front();
                have = true;
            }
            d = done_;
        }
        if (!have) {
            t_undo.end();
            delete t;
            return d;
        }
        switch (t->kind) {
        case TK_SWITCH:
            if (!stopped_ && proto_ && tt_probe_com_slots(proto_, { 4 }, false)) {
                PROTOCOLDATA_um pd = t->pd;
                tt::UnwindUndo c_undo(nullptr, dec_in_cont, /*at_end=*/true);
                {
                    tt::NoStop ns;
                    __atomic_add_fetch(&in_continue_, 1, __ATOMIC_ACQ_REL);
                    c_undo.held(this);
                }
                { tt::AppCall app; proto_->Continue(&pd); }
                c_undo.back();
                {
                    tt::NoStop ns;
                    __atomic_sub_fetch(&in_continue_, 1, __ATOMIC_ACQ_REL);
                    c_undo.end();
                }
            }
            break;
        case TK_PROGRESS:
            exec_progress(t->code, t->text);
            break;
        case TK_DATA:
            exec_data(t->bscf, t->prog, t->maxp);
            break;
        case TK_RESULT:
            exec_result(t->hr, t->text);
            break;
        }
        t_undo.end();
        delete t;
        return true;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown || *piid == IID_IInternetProtocolSink_um)
            return tt::com_publish(out, static_cast<IInternetProtocolSink_um *>(this), this);
        if (*piid == IID_IInternetBindInfo_um) return tt::com_publish(out, static_cast<IInternetBindInfo_um *>(&bi_to_), this);
        if (*piid == IID_IServiceProvider_um) return tt::com_publish(out, static_cast<IServiceProvider_um *>(&sp_to_), this);
        if (*piid == IID_IHttpNegotiate_um || *piid == IID_IHttpNegotiate2_um)
            return tt::com_publish(out, static_cast<IHttpNegotiate2_um *>(&http_to_), this);
        return E_NOINTERFACE;
    }
    void set_main_pinned(bool v) { main_pinned_ = v; }
    HRESULT WINAPI Switch(PROTOCOLDATA_um *pd) override
    {
        if (!(bindf_ & 1u /* BINDF_ASYNCHRONOUS */) && on_main()) return E_FAIL_;
        if (!pd || !tt_mem_readable(pd, sizeof(PROTOCOLDATA_um))) return E_INVALIDARG_;
        Task t{};
        t.kind = TK_SWITCH;
        memcpy(&t.pd, pd, sizeof(PROTOCOLDATA_um));
        return enqueue(std::move(t)) ? S_OK : E_OUTOFMEMORY_;
    }
    HRESULT WINAPI ReportProgress(ULONG ulStatusCode, const WCHAR *szStatusText) override
    {
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        std::u16string *s = nullptr;
        tt::UnwindUndo s_undo((void *)nullptr, [](void *p) { delete static_cast<std::u16string *>(p); });
        {
            std::u16string tmp;
            if (szStatusText) read_guest_wstr(szStatusText, tmp);
            if (!on_main() || in_reentrant() || has_pending()) {
                Task t{};
                t.kind = TK_PROGRESS;
                t.code = ulStatusCode;
                t.text = std::move(tmp);
                return enqueue(std::move(t)) ? S_OK : E_OUTOFMEMORY_;
            }
            s = new (std::nothrow) std::u16string(std::move(tmp));
            if (!s) return E_OUTOFMEMORY;
            s_undo.held(s);
        }
        exec_progress(ulStatusCode, *s);
        s_undo.end();
        delete s;
        return S_OK;
    }
    HRESULT WINAPI ReportData(DWORD grfBSCF, ULONG ulProgress, ULONG ulProgressMax) override
    {
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        if (!on_main() || in_reentrant() || has_pending()) {
            Task t{};
            t.kind = TK_DATA;
            t.bscf = grfBSCF;
            t.prog = ulProgress;
            t.maxp = ulProgressMax;
            return enqueue(std::move(t)) ? S_OK : E_OUTOFMEMORY_;
        }
        exec_data(grfBSCF, ulProgress, ulProgressMax);
        return S_OK;
    }
    HRESULT WINAPI ReportResult(HRESULT hrResult, DWORD dwError, const WCHAR *szResult) override
    {
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        std::u16string *s = nullptr;
        tt::UnwindUndo s_undo((void *)nullptr, [](void *p) { delete static_cast<std::u16string *>(p); });
        {
            std::u16string tmp;
            if (szResult) read_guest_wstr(szResult, tmp);
            if (!on_main() || in_reentrant() || has_pending()) {
                Task t{};
                t.kind = TK_RESULT;
                t.hr = hrResult;
                t.err = dwError;
                t.text = std::move(tmp);
                return enqueue(std::move(t)) ? S_OK : E_OUTOFMEMORY_;
            }
            s = new (std::nothrow) std::u16string(std::move(tmp));
            if (!s) return E_OUTOFMEMORY;
            s_undo.held(s);
        }
        exec_result(hrResult, *s);
        s_undo.end();
        delete s;
        return S_OK;
    }
};

SimpleBinding::~SimpleBinding()
{
    pthread_mutex_destroy(&mu_);
}
[[gnu::noinline, gnu::cold]] void SimpleBinding::destroy(void *p)
{
    auto *self = static_cast<SimpleBinding *>(p);
    if (!self || tt_unwind_ending) return;
    auto &lm = LiveComMap<SimpleBinding>::instance();
    lm.remove(static_cast<IBinding_ *>(self));
    lm.remove(static_cast<IInternetProtocolSink_um *>(&self->sink_to_));
    tt::UnwindUndo retry(self, destroy, false, true);
    if (auto *n = self->proto_.take_node()) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        n->release();
    }
    if (auto *n = self->active_sink_.take_node()) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        n->release();
    }
    retry.end();
    delete self;
}
void SimpleBinding::set_active_sink(NsBindSink *s)
{
    ComPin<NsBindSink> next(tt::ComBoxNode<NsBindSink>::retain(s));
    ComPin<NsBindSink> old;
    pthread_mutex_lock(&mu_);
    old.hold(active_sink_.take_node());
    active_sink_.set_node(next.take());
    pthread_mutex_unlock(&mu_);
}
tt::ComBoxNode<NsBindSink> *SimpleBinding::pin_active_sink()
{
    pthread_mutex_lock(&mu_);
    auto *s = active_sink_.pin_node();
    pthread_mutex_unlock(&mu_);
    return s;
}
bool SimpleBinding::has_active_sink()
{
    pthread_mutex_lock(&mu_);
    bool r = (bool)active_sink_;
    pthread_mutex_unlock(&mu_);
    return r;
}
NsBindSink *SimpleBinding::acquire_active_sink_raw()
{
    ComPin<NsBindSink> sp(pin_active_sink());
    NsBindSink *s = sp.get();
    if (s) s->AddRef();
    return s;
}
void SimpleBinding::set_proto(IInternetProtocol_um *p)
{
    ComPin<IInternetProtocol_um> next(tt::ComBoxNode<IInternetProtocol_um>::retain(p));
    ComPin<IInternetProtocol_um> old;
    pthread_mutex_lock(&mu_);
    old.hold(proto_.take_node());
    proto_.set_node(next.take());
    pthread_mutex_unlock(&mu_);
}
HRESULT WINAPI SimpleBinding::Abort()
{
    if (__atomic_exchange_n(&aborted_, 1, __ATOMIC_ACQ_REL) != 0) return E_FAIL_;
    IInternetProtocol_um *raw = nullptr;
    {
        ComPin<IInternetProtocol_um> p;
        pthread_mutex_lock(&mu_);
        p.hold(proto_.pin_node());
        pthread_mutex_unlock(&mu_);
        raw = p.get();
        if (raw && !tt::com_addref_safe(raw)) raw = nullptr;
    }
    if (raw) {
        tt::CallRefs refs;
        refs.hold(raw, [](void *x) { tt::com_release_safe(static_cast<IInternetProtocol_um *>(x)); });
        if (tt_probe_com_slots(raw, { 5 }, false)) {
            tt::AppCall app;
            raw->Abort((HRESULT)0x80004004 /* E_ABORT */, 0);
        }
    }
    return S_OK;
}

HRESULT WINAPI SimpleBinding::BindingSinkTearOff::ReportProgress(ULONG ulStatusCode, const WCHAR *szStatusText)
{
    NsBindSink *s = p->acquire_active_sink_raw();
    if (!s) return E_FAIL_;
    tt::CallRefs refs;
    refs.hold(s);
    return s->ReportProgress(ulStatusCode, szStatusText);
}
HRESULT WINAPI SimpleBinding::BindingSinkTearOff::ReportData(DWORD grfBSCF, ULONG ulProgress, ULONG ulProgressMax)
{
    NsBindSink *s = p->acquire_active_sink_raw();
    if (!s) return E_FAIL_;
    tt::CallRefs refs;
    refs.hold(s);
    return s->ReportData(grfBSCF, ulProgress, ulProgressMax);
}
HRESULT WINAPI SimpleBinding::BindingSinkTearOff::ReportResult(HRESULT hrResult, DWORD dwError, const WCHAR *szResult)
{
    NsBindSink *s = p->acquire_active_sink_raw();
    if (!s) return E_FAIL_;
    tt::CallRefs refs;
    refs.hold(s);
    return s->ReportResult(hrResult, dwError, szResult);
}

HRESULT WINAPI SimpleBinding::QueryInterface(const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    if (!zero_out(out)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
    if (*piid == IID_IUnknown || *piid == IID_IBinding_)
        return tt::com_publish(out, static_cast<IBinding_ *>(this), this);
    if (*piid == IID_IInternetProtocolSink_um && has_active_sink())
        return tt::com_publish(out, static_cast<IInternetProtocolSink_um *>(&sink_to_), this);
    if (__atomic_load_n(&allow_http_info_, __ATOMIC_ACQUIRE) != 0)
        return tt_p2_web_binding_qi(this, nullptr, __atomic_load_n(&http_status_, __ATOMIC_ACQUIRE), nullptr, nullptr, *piid, out);
    return E_NOINTERFACE;
}

static void detach_simple_binding(void *p)
{
    auto *b = static_cast<SimpleBinding *>(p);
    b->set_active_sink(nullptr);
    b->set_proto(nullptr);
    b->Release();
}

static void clear_sink_obj_ctx(void *p)
{
    auto *s = static_cast<NsBindSink *>(p);
    s->clear_obj_context();
    s->Release();
}

static void revoke_cbinding_ctx_param(void *p)
{
    auto *bc = static_cast<ttcom::IBindCtx *>(p);
    if (!bc || tt_unwind_ending) return;
    tt::UnwindUndo rel_u(bc, [](void *x) {
        if (!tt_unwind_ending) tt::com_release_safe(static_cast<ttcom::IBindCtx *>(x));
    });
    if (tt_probe_com_slots(bc, { 12 }, false)) {
        char16_t k[] = u"CBinding Context";
        tt::AppCall app;
        bc->RevokeObjectParam((WCHAR *)k);
    }
    rel_u.end();
    tt::com_release_safe(bc);
}

static HRESULT bind_via_protocol(const std::u16string &url_str, IBindStatusCallback_ *bsc,
                                 DWORD bindf, bool have_bindinfo,
                                 IInternetProtocol_um *proto, const GUID &proto_clsid, bool want_file, void **ppvObj)
{
    tt::CallRefs refs;
    if (bsc) refs.hold(bsc, [](void *p) { tt::com_release_safe(static_cast<IBindStatusCallback_ *>(p)); });
    if (proto) refs.hold(proto, [](void *p) { tt::com_release_safe(static_cast<IInternetProtocol_um *>(p)); });

    if (!bsc && !have_bindinfo)
        bindf |= 0x80u /* BINDF_PULLDATA */;
    if (bsc && !have_bindinfo && tt_probe_com_slots(bsc, { 8 }, false)) {
        BINDINFO_ bi = {};
        bi.cbSize = sizeof(bi);
        { tt::AppCall app; bsc->GetBindInfo(&bindf, &bi); }
        tt_ReleaseBindInfo(&bi);
    }
    SimpleBinding *bind = new (std::nothrow) SimpleBinding();
    if (!bind) return E_OUTOFMEMORY_;
    refs.hold(bind);
    auto *sink = NsBindSink::create(bsc, bind, proto, proto_clsid, url_str, bindf, false, want_file);
    if (!sink) return E_OUTOFMEMORY_;
    refs.hold(sink);
    bool sink_pinned = tt_pin_add(sink);
    if (sink_pinned) sink->set_main_pinned(true);
    tt::UnwindUndo sink_pin_undo(sink_pinned ? (void *)sink : nullptr, [](void *p) {
        if (p) tt_pin_drop(p);
    }, /*at_end=*/true);
    struct SinkPinDrop {
        void *p;
        tt::UnwindUndo &u;
        void drop() { if (p) { void *q = p; p = nullptr; u.end(); tt_pin_drop(q); } }
        ~SinkPinDrop() { drop(); }
    } sink_pin_guard{ sink_pinned ? (void *)sink : nullptr, sink_pin_undo };
    bind->set_active_sink(sink);
    bind->set_proto(proto);
    bind->AddRef();
    refs.hold(bind, detach_simple_binding);
    if (bsc) {
        HRESULT sh = S_OK;
        if (tt_probe_com_slots(bsc, { 3 }, false)) { tt::AppCall app; sh = bsc->OnStartBinding(0xff, bind); }
        if (FAILED(sh) || bind->is_aborted()) {
            HRESULT err = FAILED(sh) ? sh : (HRESULT)0x80004004;
            bind->set_result(GUID{}, (DWORD)err);
            if (tt_probe_com_slots(bsc, { 7 }, false)) { tt::AppCall app; bsc->OnStopBinding(err, nullptr); }
            return err;
        }
    }

    HRESULT shr = E_FAIL_;
    if (proto && tt_probe_com_slots(proto, { 3 }, false)) {
        GuestBuf gu;
        WCHAR *wu = gu.set_w(url_str);
        if (!wu) return E_OUTOFMEMORY_;
        tt::AppCall app;
        shr = proto->Start(wu, sink, sink->bind_info(), 0, 0);
    }
    if (FAILED(shr) && shr != (HRESULT)0x8000000A /* E_PENDING */) {
        /* Win11: direct Start() failure delivers OnStopBinding(S_OK) while returning Start's error HR (unless aborted) */
        if (!sink->is_done()) sink->force_stop(shr, (sink->aborted() || bind->is_aborted()) ? shr : S_OK);
    } else {
        while (!sink->is_done()) {
            if (!sink->pump_once(5000)) {
                sink->force_stop(INET_E_DOWNLOAD_FAILURE_);
                break;
            }
        }
    }

    refs.undo(bind); /* detach_simple_binding */
    HRESULT final_hr = sink->result_hr();
    bool has_cache = !sink->cache_file().empty();
    bool delivered = sink->data_delivered();
    bool was_aborted = sink->aborted();
    bool is_async = (bindf & 1u /* BINDF_ASYNCHRONOUS */) != 0;
    bool is_file_url = url_str.size() >= 7 && ascii_lower((const WCHAR *)url_str.c_str(), 7) == "file://";
    bool need_stream = (SUCCEEDED(final_hr) || (was_aborted && delivered && SUCCEEDED(shr))) &&
                       (!want_file || (is_async && has_cache && !is_file_url && delivered)) &&
                       (delivered || (final_hr == S_OK && !is_async));
    IStream_um *stm = need_stream ? sink->build_delivery_stream(nullptr) : nullptr;
    if (stm) refs.hold(stm);
    if (FAILED(final_hr)) {
        if (was_aborted && delivered && SUCCEEDED(shr) && stm) {
            if (!tt_poke(ppvObj, static_cast<void *>(stm))) return E_POINTER;
            refs.give(stm);
            return S_OK;
        }
        if (is_async && want_file && !delivered && final_hr == INET_E_DATA_NOT_AVAILABLE_) {
            if (!tt_poke(ppvObj, (void *)nullptr)) return E_POINTER;
            return (HRESULT)0x000401E8 /* MK_S_ASYNCHRONOUS */;
        }
        return final_hr;
    }
    if (!delivered && (final_hr == S_FALSE || is_async)) {
        if (!tt_poke(ppvObj, (void *)nullptr)) return E_POINTER;
        return final_hr == S_FALSE ? S_OK : (HRESULT)0x000401E8 /* MK_S_ASYNCHRONOUS */;
    }
    if (want_file && has_cache && (!is_async || is_file_url || !delivered)) {
        if (!tt_poke(ppvObj, (void *)nullptr)) return E_POINTER;
        return is_async ? (HRESULT)0x000401E8 /* MK_S_ASYNCHRONOUS */ : S_OK;
    }
    if (!stm) return E_OUTOFMEMORY_;
    if (!tt_poke(ppvObj, static_cast<void *>(stm))) return E_POINTER;
    refs.give(stm);
    return S_OK;
}

static bool clsid_from_mime(const std::u16string &mime, GUID *out)
{
    if (!mime.empty()) {
        std::u16string key = u"MIME\\Database\\Content Type\\" + mime;
        auto rgv = reinterpret_cast<LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *)>(UM_API("advapi32", "RegGetValueW"));
        auto cfs = reinterpret_cast<HRESULT (WINAPI *)(const WCHAR *, GUID *)>(UM_API("ole32", "CLSIDFromString"));
        if (rgv && cfs) {
            WCHAR val[64] = {};
            DWORD cb = sizeof val;
            if (rgv((HANDLE)(ULONG_PTR)0x80000000u /* HKCR */, (const WCHAR *)key.c_str(), (const WCHAR *)u"CLSID", 2 /* RRF_RT_REG_SZ */, nullptr, val, &cb) == 0 && val[0]) {
                if (SUCCEEDED(cfs(val, out))) return true;
            }
        }
        std::string lo = ascii_lower((const WCHAR *)mime.c_str(), mime.size());
        if (lo == "text/html" || lo == "text/plain") { *out = CLSID_HTMLDocument_um; return true; }
    } else {
        *out = CLSID_HTMLDocument_um;
        return true;
    }
    return false;
}

static HRESULT bind_object_via_protocol(ttcom::IMoniker *moniker, ttcom::IBindCtx *pbc, DWORD scheme,
                                        const std::u16string &url_str, IBindStatusCallback_ *bsc,
                                        DWORD bindf, IInternetProtocol_um *proto, const GUID &proto_clsid,
                                        const GUID &riid, void **ppvResult)
{
    tt::CallRefs refs;
    if (bsc) refs.hold(bsc, [](void *p) { tt::com_release_safe(static_cast<IBindStatusCallback_ *>(p)); });
    if (proto) refs.hold(proto, [](void *p) { tt::com_release_safe(static_cast<IInternetProtocol_um *>(p)); });

    SimpleBinding *bind = new (std::nothrow) SimpleBinding();
    if (!bind) return E_OUTOFMEMORY_;
    refs.hold(bind);
    if (bsc) {
        HRESULT sh = S_OK;
        if (tt_probe_com_slots(bsc, { 3 }, false)) { tt::AppCall app; sh = bsc->OnStartBinding(0xff, bind); }
        if (FAILED(sh) || bind->is_aborted()) {
            HRESULT err = FAILED(sh) ? sh : (HRESULT)0x80004004;
            bind->set_result(GUID{}, (DWORD)err);
            if (tt_probe_com_slots(bsc, { 7 }, false)) { tt::AppCall app; bsc->OnStopBinding(err, nullptr); }
            return err;
        }
    }
    auto *sink = NsBindSink::create(bsc, bind, proto, proto_clsid, url_str, bindf, true);
    if (!sink) {
        if (bsc && tt_probe_com_slots(bsc, { 7 }, false)) { tt::AppCall app; bsc->OnStopBinding(E_OUTOFMEMORY_, nullptr); }
        return E_OUTOFMEMORY_;
    }
    refs.hold(sink);
    bool sink_pinned = tt_pin_add(sink);
    if (sink_pinned) sink->set_main_pinned(true);
    tt::UnwindUndo sink_pin_undo(sink_pinned ? (void *)sink : nullptr, [](void *p) {
        if (p) tt_pin_drop(p);
    }, /*at_end=*/true);
    struct SinkPinDrop {
        void *p;
        tt::UnwindUndo &u;
        void drop() { if (p) { void *q = p; p = nullptr; u.end(); tt_pin_drop(q); } }
        ~SinkPinDrop() { drop(); }
    } sink_pin_guard{ sink_pinned ? (void *)sink : nullptr, sink_pin_undo };
    sink->set_obj_context(moniker, pbc, scheme, riid);
    sink->AddRef();
    refs.hold(sink, clear_sink_obj_ctx);

    HRESULT shr = E_FAIL_;
    if (proto && tt_probe_com_slots(proto, { 3 }, false)) {
        GuestBuf gu;
        WCHAR *wu = gu.set_w(url_str);
        if (!wu) return E_OUTOFMEMORY_;
        tt::AppCall app;
        shr = proto->Start(wu, sink, sink->bind_info(), 0, 0);
    }
    if (FAILED(shr) && shr != (HRESULT)0x8000000A /* E_PENDING */) {
        if (!sink->is_done()) sink->force_stop(shr);
    } else {
        while (!sink->is_done()) {
            if (!sink->pump_once(5000)) {
                sink->force_stop(INET_E_DOWNLOAD_FAILURE_);
                break;
            }
        }
    }
    refs.undo(sink); /* clear_sink_obj_ctx */

    if (sink->obj_created()) {
        HRESULT ohr = sink->obj_hr();
        tt::IUnknown *obj = sink->take_obj();
        if (obj) refs.hold(obj, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        sink_pin_guard.drop();
        refs.undo(sink);
        if (proto) refs.undo(proto);
        HRESULT ret_hr = ohr;
        if (SUCCEEDED(ohr)) {
            if (bindf & 1u /* BINDF_ASYNCHRONOUS */) {
                if (!tt_poke(ppvResult, (void *)nullptr)) return E_POINTER;
                ret_hr = (HRESULT)0x000401E8 /* MK_S_ASYNCHRONOUS */;
            } else if (obj) {
                if (bsc && tt_probe_com_slots(bsc, { 7 }, false)) { tt::AppCall app; bsc->OnStopBinding(S_OK, nullptr); }
                if (!tt_poke(ppvResult, static_cast<void *>(obj))) return E_POINTER;
                refs.give(obj);
                ret_hr = S_OK;
            }
        }
        return ret_hr;
    }

    HRESULT hr = sink->result_hr();
    tt::Box<std::u16string> mime;
    if (!mime) return E_OUTOFMEMORY_;
    *mime = sink->mime();
    bind->set_cached_body(sink->take_body());
    sink_pin_guard.drop();
    refs.undo(sink);
    if (proto) refs.undo(proto);

    tt::IUnknown *obj = nullptr;
    if (SUCCEEDED(hr)) {
        GUID clsid = {};
        if (!clsid_from_mime(*mime, &clsid)) {
            hr = (HRESULT)0x80040154 /* REGDB_E_CLASSNOTREG */;
        } else {
            auto cci = reinterpret_cast<HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **)>(UM_API("ole32", "CoCreateInstance"));
            tt::IUnknown *unk = nullptr;
            hr = cci ? cci(&clsid, nullptr, 5 /* CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER */, &IID_IUnknown, (void **)&unk)
                     : (HRESULT)0x80040154;
            if (SUCCEEDED(hr) && unk) {
                refs.hold(unk, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                IMonikerProp_um *mp = nullptr;
                HRESULT mhr = um_qi_local(unk, IID_IMonikerProp_um, &mp);
                if (SUCCEEDED(mhr) && mp) {
                    refs.hold(mp, um_rel_unk);
                    if (tt_probe_com_slots(mp, { 3 }, false)) {
                        if (!mime->empty()) um_mp_put(mp, 0 /* MIMETYPEPROP */, *mime);
                        *mime = tt_guid_format_w(clsid);
                        um_mp_put(mp, 2 /* CLASSIDPROP */, *mime);
                    }
                    refs.undo(mp);
                }
                IPersistMoniker_um *pm = nullptr;
                hr = um_qi_local(unk, IID_IPersistMoniker_um, &pm);
                if (SUCCEEDED(hr) && pm) {
                    refs.hold(pm, um_rel_unk);
                    bool reg_ctx = false;
                    char16_t cb_key[] = u"CBinding Context";
                    if (pbc && tt_probe_com_slots(pbc, { 9 }, false)) {
                        HRESULT rhr;
                        { tt::AppCall app; rhr = pbc->RegisterObjectParam((WCHAR *)cb_key, bind); }
                        if (SUCCEEDED(rhr) && tt::com_addref_safe(pbc)) {
                            refs.hold(pbc, revoke_cbinding_ctx_param);
                            reg_ctx = true;
                        }
                    }
                    BOOL fully_avail = (scheme != URL_SCHEME_HTTP_ && scheme != URL_SCHEME_HTTPS_) ? TRUE : FALSE;
                    if (tt_probe_com_slots(pm, { 5 }, false)) { tt::AppCall app; hr = pm->Load(fully_avail, moniker, pbc, 0x12 /* STGM_READWRITE | STGM_SHARE_EXCLUSIVE */); }
                    else hr = E_FAIL_;
                    if (reg_ctx) refs.undo(pbc);
                    if (SUCCEEDED(hr)) {
                        hr = um_qi_local(pm, riid, &obj);
                        if (SUCCEEDED(hr) && obj) refs.hold(obj, um_rel_unk);
                    }
                    refs.undo(pm);
                }
                refs.undo(unk);
            }
        }
    }

    HRESULT ret_hr = hr;
    if (SUCCEEDED(hr) && obj) {
        if (bindf & 1u /* BINDF_ASYNCHRONOUS */) {
            if (bsc) {
                GUID local_riid = riid;
                if (tt_probe_com_slots(bsc, { 10 }, false)) { tt::AppCall app; bsc->OnObjectAvailable(&local_riid, obj); }
                if (tt_probe_com_slots(bsc, { 7 }, false)) { tt::AppCall app; bsc->OnStopBinding(S_OK, nullptr); }
            }
            if (!tt_poke(ppvResult, (void *)nullptr)) return E_POINTER;
            ret_hr = (HRESULT)0x000401E8 /* MK_S_ASYNCHRONOUS */;
        } else {
            if (bsc && tt_probe_com_slots(bsc, { 7 }, false)) { tt::AppCall app; bsc->OnStopBinding(S_OK, nullptr); }
            if (!tt_poke(ppvResult, static_cast<void *>(obj))) return E_POINTER;
            refs.give(obj);
            ret_hr = S_OK;
        }
    } else {
        if (bsc && tt_probe_com_slots(bsc, { 7 }, false)) { tt::AppCall app; bsc->OnStopBinding(hr, nullptr); }
    }
    return ret_hr;
}

class NsAggOuter final : public tt::Com<NsAggOuter, tt::IUnknown> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, {});
    }
};

static HRESULT bind_via_namespace(IBindStatusCallback_ *bsc, DWORD bindf, bool have_bindinfo,
                                  const std::u16string &url_str,
                                  tt::IUnknown *ns_cf_unk, const GUID &ns_clsid, bool want_file, void **ppvObj)
{
    tt::CallRefs refs;
    if (bsc) refs.hold(bsc, um_rel_unk);
    if (ns_cf_unk) refs.hold(ns_cf_unk, um_rel_unk);
    auto *cf = reinterpret_cast<IClassFactory_um *>(ns_cf_unk);
    IInternetProtocol_um *proto = nullptr;
    auto *outer = new (std::nothrow) NsAggOuter();
    if (outer) refs.hold(outer);
    tt::IUnknown *agg_unk = nullptr;
    HRESULT hr = E_OUTOFMEMORY_;
    if (outer && cf) {
        hr = um_cf_create_local(cf, outer, IID_IUnknown, &agg_unk);
        if (SUCCEEDED(hr) && agg_unk) {
            refs.hold(agg_unk, um_rel_unk);
            hr = um_qi_local(agg_unk, IID_IInternetProtocol_um, &proto);
            if (SUCCEEDED(hr) && proto) {
                refs.hold(proto, um_rel_unk);
            } else {
                refs.undo(agg_unk);
                agg_unk = nullptr;
            }
        } else if (hr == (HRESULT)0x80040110 /* CLASS_E_NOAGGREGATION */) {
            hr = um_cf_create_local(cf, nullptr, IID_IInternetProtocol_um, &proto);
            if (SUCCEEDED(hr) && proto) refs.hold(proto, um_rel_unk);
        }
    }
    if (ns_cf_unk) refs.undo(ns_cf_unk);
    if (FAILED(hr) || !proto) return FAILED(hr) ? hr : E_FAIL_;
    if (bsc) refs.give(bsc);
    refs.give(proto);
    return bind_via_protocol(url_str, bsc, bindf, have_bindinfo, proto, ns_clsid, want_file, ppvObj);
}

class UrlMoniker final : public tt::Com<UrlMoniker, ttcom::IMoniker> {
    friend class UrlMonikerUriContainer;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    ComSlot<IUri_> uri_;

    IUri_ *get_uri_ref()
    {
        ComPin<IUri_> keep;
        pthread_mutex_lock(&lock_);
        keep.hold(uri_.pin_node());
        pthread_mutex_unlock(&lock_);
        if (keep && tt::com_addref_safe(keep.get())) return keep.get();
        return nullptr;
    }

    std::u16string get_url_string()
    {
        IUri_ *u = get_uri_ref();
        std::u16string s;
        if (u) {
            if (!iuri_get_str(u, Uri_PROPERTY_ABSOLUTE_URI_, s))
                iuri_get_str(u, Uri_PROPERTY_DISPLAY_URI_, s);
            u->Release();
        }
        return s;
    }

public:
    explicit UrlMoniker(ComSlot<IUri_> uri = {}) : uri_(std::move(uri)) {}
    ~UrlMoniker()
    {
        uri_.reset();
        pthread_mutex_destroy(&lock_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown || *piid == IID_IPersist_ || *piid == IID_IPersistStream_ ||
            *piid == IID_IMoniker_ || *piid == IID_IAsyncMoniker_)
            return tt::com_publish(out, static_cast<ttcom::IMoniker *>(this), this);
        if (*piid == IID_IUriContainer_) {
            auto *uc = new (std::nothrow) UrlMonikerUriContainer(this);
            return tt::com_publish_owned(out, static_cast<IUriContainer_ *>(uc), uc);
        }
        {
            std::u16string u = get_url_string();
            HRESULT hr = tt_p2_web_moniker_proto_qi(this, u.empty() ? nullptr : (const WCHAR *)u.c_str(),
                                                    200, nullptr, nullptr, *piid, out);
            if (hr == S_OK) return S_OK;
        }
        return tt_com_qi_ftm(this, *piid, out);
    }

    HRESULT WINAPI GetClassID(GUID *c) override
    {
        if (!c) return E_POINTER;
        return tt_poke_copy(c, &CLSID_StdURLMoniker_, sizeof(GUID)) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI IsDirty() override { return S_FALSE; }

    HRESULT WINAPI Load(void *stm) override
    {
        IStream_um *s = (IStream_um *)stm;
        if (!tt_probe_com_slots(s, { 3 }, false)) return E_POINTER;
        tt::CallRefs self_ref;
        AddRef();
        self_ref.hold(this);
        DWORD cb = 0;
        HRESULT hr = tt_istream_read_exact(s, &cb, sizeof(cb), nullptr, STG_E_READFAULT_);
        if (hr < 0) return hr;
        if (cb < 2 || (cb & 1)) return E_FAIL_;
        tt::Box<tt::TryBuf> tb;
        if (!tb) return E_OUTOFMEMORY_;
        hr = tt_istream_read_all(s, *tb, cb);
        if (hr < 0) return hr;
        if (tb->size() != cb) return STG_E_READFAULT_;
        WCHAR nul = 0;
        if (!tb->append(&nul, sizeof nul)) return E_OUTOFMEMORY_;
        WCHAR *wp = reinterpret_cast<WCHAR *>(tb->data());
        size_t wn = cb / sizeof(WCHAR);
        while (wn > 0 && wp[wn - 1] == 0) wn--;
        wp[wn] = 0;
        IUri_ *new_uri = nullptr;
        hr = tt_CreateUri(wp, Uri_CREATE_CANONICALIZE_ | Uri_CREATE_ALLOW_RELATIVE_, 0, &new_uri);
        if (hr < 0) return hr;
        ComPin<IUri_> next(tt::ComBoxNode<IUri_>::adopt(new_uri));
        if (!next) return E_OUTOFMEMORY_;
        ComPin<IUri_> old;
        pthread_mutex_lock(&lock_);
        old.hold(uri_.take_node());
        uri_.set_node(next.take());
        pthread_mutex_unlock(&lock_);
        old.reset();
        return S_OK;
    }

    HRESULT WINAPI Save(void *stm, BOOL fClearDirty) override
    {
        (void)fClearDirty;
        IStream_um *s = (IStream_um *)stm;
        if (!tt_probe_com_slots(s, { 4 }, false)) return E_POINTER;
        tt::Box<std::u16string> ubox;
        if (!ubox) return E_OUTOFMEMORY_;
        *ubox = get_url_string();
        size_t cb_sz = 0;
        if (!tt::checked_add(ubox->size(), (size_t)1, &cb_sz) ||
            !tt::checked_mul(cb_sz, sizeof(WCHAR), &cb_sz) || cb_sz > UINT32_MAX)
            return E_OUTOFMEMORY_;
        DWORD cb = (DWORD)cb_sz;
        HRESULT hr = tt_istream_write_exact(s, &cb, sizeof(cb), nullptr, STG_E_READFAULT_);
        if (hr < 0) return hr;
        return tt_istream_write_exact(s, ubox->c_str(), cb, nullptr, STG_E_READFAULT_);
    }

    HRESULT WINAPI GetSizeMax(ULONGLONG *pcbSize) override
    {
        if (!pcbSize || !tt_mem_writable(pcbSize, sizeof(ULONGLONG))) return E_POINTER;
        std::u16string u = get_url_string();
        ULONGLONG sz = sizeof(DWORD) + (ULONGLONG)(u.size() + 1) * sizeof(WCHAR);
        return tt_poke_copy(pcbSize, &sz, sizeof sz) ? S_OK : E_POINTER;
    }

    static HRESULT um_bsc_start(IBindStatusCallback_ *bsc, IBinding_ *bind)
    {
        if (!bsc || !tt_probe_com_slots(bsc, { 3 }, false)) return S_OK;
        tt::AppCall app;
        return bsc->OnStartBinding(0xff, bind);
    }
    static void um_bsc_stop0(IBindStatusCallback_ *bsc, HRESULT hr)
    {
        if (!bsc || !tt_probe_com_slots(bsc, { 7 }, false)) return;
        tt::AppCall app;
        bsc->OnStopBinding(hr, nullptr);
    }
    static void um_bsc_data_call(IBindStatusCallback_ *bsc, DWORD bscf, DWORD sz, FORMATETC_ *fe, STGMEDIUM_ *stg)
    {
        if (!bsc || !tt_probe_com_slots(bsc, { 9 }, false)) return;
        tt::AppCall app;
        bsc->OnDataAvailable(bscf, sz, fe, stg);
    }
    static void um_bsc_obj_call(IBindStatusCallback_ *bsc, const GUID &riid, tt::IUnknown *obj)
    {
        if (!bsc || !tt_probe_com_slots(bsc, { 10 }, false)) return;
        GUID g = riid;
        tt::AppCall app;
        bsc->OnObjectAvailable(&g, obj);
    }
    static void um_close_inet(void *h)
    {
        auto iclose = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(UM_API("wininet", "InternetCloseHandle"));
        if (iclose && h) iclose(h);
    }
    static void um_close_k32(void *h)
    {
        auto ch = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(UM_API("kernel32", "CloseHandle"));
        if (ch && h) ch(h);
    }
    struct BindWork {
        std::u16string url_str;
        std::u16string scheme_u16;
        std::u16string dos;
        std::u16string mime;
        std::u16string host_u16;
        std::u16string raw_hdrs;
        std::u16string clsid_s;
        std::u16string file_path;
        std::u16string after;
        SpillBody body;
    };
    static void free_bind_work(void *p) { delete static_cast<BindWork *>(p); }

    HRESULT WINAPI __attribute__((no_stack_protector)) BindToObject(ttcom::IBindCtx *pbc, ttcom::IMoniker *pmkToLeft, const GUID &riid, void **ppvResult) override
    {
        if (!ppvResult || !zero_out(ppvResult)) return E_POINTER;
        return bind_to_object_body(pbc, pmkToLeft, riid, ppvResult);
    }
    HRESULT WINAPI [[gnu::noinline]] bind_to_object_body(ttcom::IBindCtx *pbc, ttcom::IMoniker *pmkToLeft, const GUID &riid, void **ppvResult)
    {
        (void)pmkToLeft;
        const GUID *piid = tt_refiid_ptr(riid);
        GUID local_riid = {};
        if (!piid || !tt_peek_copy(&local_riid, piid, sizeof(GUID))) return E_POINTER;
        if (!pbc) return E_INVALIDARG_;
        if (local_riid == IID_IStream_) return BindToStorage(pbc, pmkToLeft, local_riid, ppvResult);

        tt::CallRefs refs;
        AddRef();
        refs.hold(this);

        IUri_ *u = get_uri_ref();
        if (!u) return MK_E_SYNTAX_;
        refs.hold(u, um_rel_unk);

        auto *wk = new (std::nothrow) BindWork();
        if (!wk) return E_OUTOFMEMORY_;
        refs.hold(wk, free_bind_work);
        wk->mime = u"text/html";

        DWORD scheme = URL_SCHEME_UNKNOWN_;
        if (tt_probe_com_slots(u, { 24 }, false)) { tt::AppCall app; u->GetScheme(&scheme); }
        if (!iuri_get_str(u, Uri_PROPERTY_ABSOLUTE_URI_, wk->url_str)) iuri_get_str(u, Uri_PROPERTY_DISPLAY_URI_, wk->url_str);
        iuri_get_str(u, Uri_PROPERTY_SCHEME_NAME_, wk->scheme_u16);
        refs.undo(u);

        IBindStatusCallback_ *bsc = get_bsc_from_bc(pbc);
        if (bsc) refs.hold(bsc, um_rel_unk);
        DWORD pre_bindf = 0;
        if (bsc) {
            if (tt_probe_com_slots(bsc, { 8 }, false)) {
                auto *bi = static_cast<BINDINFO_ *>(tt_heap_alloc(sizeof(BINDINFO_), true));
                if (!bi) return E_OUTOFMEMORY_;
                refs.hold(bi, [](void *p) {
                    auto *b = static_cast<BINDINFO_ *>(p);
                    tt_ReleaseBindInfo(b);
                    tt_heap_free(b);
                });
                bi->cbSize = sizeof(BINDINFO_);
                { tt::AppCall app; bsc->GetBindInfo(&pre_bindf, bi); }
                refs.undo(bi);
            }

            IInternetProtocol_um *custom_proto = nullptr;
            if (FAILED(um_qi_local(bsc, IID_IInternetProtocol_um, &custom_proto)))
                custom_proto = nullptr;
            if (!custom_proto) {
                IServiceProvider_um *sp = nullptr;
                if (SUCCEEDED(um_qi_local(bsc, IID_IServiceProvider_um, &sp)) && sp) {
                    refs.hold(sp, um_rel_unk);
                    if (FAILED(um_qs_local(sp, IID_IInternetProtocol_um, IID_IInternetProtocol_um, &custom_proto)))
                        custom_proto = nullptr;
                    refs.undo(sp);
                }
            }
            if (custom_proto) {
                refs.hold(custom_proto, um_rel_unk);
                refs.give(bsc);
                refs.give(custom_proto);
                return bind_object_via_protocol(this, pbc, scheme, wk->url_str, bsc, pre_bindf, custom_proto, GUID{}, local_riid, ppvResult);
            }
        }

        if (!wk->scheme_u16.empty()) {
            tt::IUnknown *ns_cf = nullptr;
            GUID ns_clsid = {};
            bool found_ns = false;
            {
                std::string scheme_lo = ascii_lower((const WCHAR *)wk->scheme_u16.c_str(), wk->scheme_u16.size());
                found_ns = g_session.find_namespace(scheme_lo, &ns_cf, &ns_clsid);
            }
            if (found_ns) {
                refs.hold(ns_cf, um_rel_unk);
                auto *cf = reinterpret_cast<IClassFactory_um *>(ns_cf);
                IInternetProtocol_um *proto = nullptr;
                HRESULT hr = um_cf_create_local(cf, nullptr, IID_IInternetProtocol_um, &proto);
                refs.undo(ns_cf);
                if (SUCCEEDED(hr) && proto) {
                    refs.hold(proto, um_rel_unk);
                    if (bsc) refs.give(bsc);
                    refs.give(proto);
                    return bind_object_via_protocol(this, pbc, scheme, wk->url_str, bsc, pre_bindf, proto, ns_clsid, local_riid, ppvResult);
                }
                return FAILED(hr) ? hr : E_FAIL_;
            }
        }

        if (scheme == URL_SCHEME_FILE_ || scheme == URL_SCHEME_ABOUT_ ||
            scheme == URL_SCHEME_HTTP_ || scheme == URL_SCHEME_HTTPS_) {
            SimpleBinding *bind = new (std::nothrow) SimpleBinding();
            if (!bind) return E_OUTOFMEMORY_;
            refs.hold(bind);
            auto body_sp = tt::try_make_shared<SpillBody>();
            if (!body_sp) return E_OUTOFMEMORY_;
            SpillBody *body = body_sp.get();
            bind->set_cached_body(std::move(body_sp));
            const GUID &proto_clsid = (scheme == URL_SCHEME_FILE_) ? CLSID_FileProtocol_um
                : (scheme == URL_SCHEME_ABOUT_) ? CLSID_AboutProtocol_um
                : (scheme == URL_SCHEME_HTTPS_) ? CLSID_HttpsProtocol_um : CLSID_HttpProtocol_um;
            if (scheme == URL_SCHEME_HTTP_ || scheme == URL_SCHEME_HTTPS_) {
                if (IUri_ *u2 = get_uri_ref()) {
                    refs.hold(u2, um_rel_unk);
                    iuri_get_str(u2, Uri_PROPERTY_HOST_, wk->host_u16);
                    refs.undo(u2);
                }
                auto iopen = reinterpret_cast<HANDLE (WINAPI *)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD)>(UM_API("wininet", "InternetOpenW"));
                auto iopenurl = reinterpret_cast<HANDLE (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD_PTR)>(UM_API("wininet", "InternetOpenUrlW"));
                auto hquery = reinterpret_cast<BOOL (WINAPI *)(HANDLE, DWORD, void *, DWORD *, DWORD *)>(UM_API("wininet", "HttpQueryInfoW"));
                auto iread = reinterpret_cast<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *)>(UM_API("wininet", "InternetReadFile"));
                auto iclose = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(UM_API("wininet", "InternetCloseHandle"));
                if (!iopen || !iopenurl || !iread || !iclose) return INET_E_CANNOT_CONNECT_;
                if (bsc) {
                    HRESULT sh = um_bsc_start(bsc, bind);
                    if (FAILED(sh) || bind->is_aborted()) {
                        HRESULT err = FAILED(sh) ? sh : (HRESULT)0x80004004;
                        bind->set_result(GUID{}, (DWORD)err);
                        um_bsc_stop0(bsc, err);
                        return err;
                    }
                    bind->enable_http_info();
                    IHttpNegotiate_um *hn = nullptr;
                    if (SUCCEEDED(um_qi_local(bsc, IID_IHttpNegotiate_um, &hn)) && hn) {
                        refs.hold(hn, um_rel_unk);
                        WCHAR *extra_hdrs = nullptr;
                        HRESULT bthr = um_hn_begin(hn, wk->url_str, &extra_hdrs);
                        if (extra_hdrs) tt_CoTaskMemFree(extra_hdrs);
                        refs.undo(hn);
                        if (FAILED(bthr) || bind->is_aborted()) {
                            HRESULT err = FAILED(bthr) ? bthr : (HRESULT)0x80004004;
                            bind->set_result(proto_clsid, (DWORD)err);
                            um_bsc_stop0(bsc, err);
                            return err;
                        }
                    }
                    IHttpNegotiate2_um *hn2 = nullptr;
                    if (SUCCEEDED(um_qi_local(bsc, IID_IHttpNegotiate2_um, &hn2)) && hn2) {
                        refs.hold(hn2, um_rel_unk);
                        BYTE sec_id[512] = {};
                        DWORD sec_len = sizeof(sec_id);
                        if (tt_probe_com_slots(hn2, { 5 }, false)) { tt::AppCall app; hn2->GetRootSecurityId(sec_id, &sec_len, 0); }
                        refs.undo(hn2);
                    }
                    if (http_host_first_find(wk->host_u16))
                        um_bsc_progress(bsc, 0, 0, 1 /* BINDSTATUS_FINDINGRESOURCE */, wk->host_u16);
                    if (!bind->is_aborted())
                        um_bsc_progress(bsc, 0, 0, 2 /* BINDSTATUS_CONNECTING */, wk->url_str);
                    if (!bind->is_aborted())
                        um_bsc_progress_lit(bsc, 0, 0, 11 /* BINDSTATUS_SENDINGREQUEST */, u"");
                    if (bind->is_aborted()) {
                        bind->set_result(proto_clsid, (DWORD)0x80004004);
                        um_bsc_stop0(bsc, (HRESULT)0x80004004);
                        return (pre_bindf & 1u /* BINDF_ASYNCHRONOUS */) ? (HRESULT)0x000401E8 /* MK_S_ASYNCHRONOUS */ : (HRESULT)0x80004004;
                    }
                }
                GuestBuf gua, gurl;
                if (!gua.set_w(tt_ascii_to_u16(get_current_ua())) || !gurl.set_w(wk->url_str)) return E_OUTOFMEMORY_;
                HANDLE hInet = iopen(gua.w(), 0, nullptr, nullptr, 0);
                if (hInet) refs.hold(hInet, um_close_inet);
                HANDLE hUrl = hInet ? iopenurl(hInet, gurl.w(), nullptr, 0, 0x80000000u, 0) : nullptr;
                gua.reset(); gurl.reset();
                if (!hUrl) {
                    DWORD le = tt_get_last_error();
                    if (hInet) refs.undo(hInet);
                    HRESULT err = (le == 12007) ? (HRESULT)0x80072EE7 : INET_E_RESOURCE_NOT_FOUND_;
                    if (bsc) {
                        bind->set_result(proto_clsid, (DWORD)err);
                        um_bsc_stop0(bsc, err);
                    }
                    return err;
                }
                refs.hold(hUrl, um_close_inet);
                DWORD status = 200, scb = sizeof(status);
                if (hquery && hquery(hUrl, 0x20000013u, &status, &scb, nullptr))
                    bind->set_http_status(status);
                else
                    bind->set_http_status(200);
                ULONG cl_val = 0;
                wk->mime = http_extract_mime_and_raw(hUrl, hquery, wk->raw_hdrs, cl_val);
                if (bsc) {
                    IHttpNegotiate_um *hn = nullptr;
                    if (SUCCEEDED(um_qi_local(bsc, IID_IHttpNegotiate_um, &hn)) && hn) {
                        refs.hold(hn, um_rel_unk);
                        WCHAR *extra_req = nullptr;
                        um_hn_resp(hn, status, wk->raw_hdrs, &extra_req);
                        if (extra_req) tt_CoTaskMemFree(extra_req);
                        refs.undo(hn);
                    }
                    if (bind->is_aborted()) {
                        refs.undo(hUrl); refs.undo(hInet);
                        bind->set_result(proto_clsid, (DWORD)0x80004004);
                        um_bsc_stop0(bsc, (HRESULT)0x80004004);
                        return (pre_bindf & 1u /* BINDF_ASYNCHRONOUS */) ? (HRESULT)0x000401E8 : (HRESULT)0x80004004;
                    }
                }
                if (status >= 400) {
                    refs.undo(hUrl); refs.undo(hInet);
                    HRESULT err = (status == 404) ? INET_E_RESOURCE_NOT_FOUND_ : INET_E_DOWNLOAD_FAILURE_;
                    if (bsc) { bind->set_result(proto_clsid, (DWORD)err); um_bsc_stop0(bsc, err); }
                    return err;
                }
                if (bsc) {
                    um_bsc_progress(bsc, 0, 0, 13 /* BINDSTATUS_MIMETYPEAVAILABLE */, wk->mime);
                    if (!bind->is_aborted())
                        um_bsc_progress(bsc, 0, cl_val, 4 /* BINDSTATUS_BEGINDOWNLOADDATA */, wk->url_str);
                    if (bind->is_aborted()) {
                        refs.undo(hUrl); refs.undo(hInet);
                        bind->set_result(proto_clsid, (DWORD)0x80004004);
                        um_bsc_stop0(bsc, (HRESULT)0x80004004);
                        return (pre_bindf & 1u /* BINDF_ASYNCHRONOUS */) ? (HRESULT)0x000401E8 : (HRESULT)0x80004004;
                    }
                }
                BYTE chunk[2048];
                bool read_err = false, overflow = false;
                for (;;) {
                    DWORD got = 0;
                    if (!iread(hUrl, chunk, sizeof chunk, &got)) { read_err = true; break; }
                    if (got == 0) break;
                    if (got > sizeof chunk || !body->append(chunk, got)) { overflow = true; break; }
                }
                refs.undo(hUrl); refs.undo(hInet);
                if (read_err || overflow) {
                    HRESULT err = overflow ? E_OUTOFMEMORY_ : INET_E_DOWNLOAD_FAILURE_;
                    if (bsc) { bind->set_result(proto_clsid, (DWORD)err); um_bsc_stop0(bsc, err); }
                    return err;
                }
                if (bsc) {
                    um_bsc_progress(bsc, ulong_size(body->size()), ulong_size(body->size()), 6 /* BINDSTATUS_ENDDOWNLOADDATA */, wk->url_str);
                    if (bind->is_aborted()) {
                        bind->set_result(proto_clsid, (DWORD)0x80004004);
                        um_bsc_stop0(bsc, (HRESULT)0x80004004);
                        return (pre_bindf & 1u /* BINDF_ASYNCHRONOUS */) ? (HRESULT)0x000401E8 : (HRESULT)0x80004004;
                    }
                }
            } else if (scheme == URL_SCHEME_FILE_) {
                if (IUri_ *u2 = get_uri_ref()) {
                    refs.hold(u2, um_rel_unk);
                    iuri_get_str(u2, Uri_PROPERTY_PATH_, wk->file_path);
                    iuri_get_str(u2, Uri_PROPERTY_HOST_, wk->host_u16);
                    refs.undo(u2);
                }
                wk->dos = file_uri_to_dos_path(wk->host_u16, wk->file_path);
                BYTE sniff_buf[SCAN_MAX];
                DWORD sniff_len = 0;
                bool file_ok = stream_file_to_spill(wk->dos, *body, sniff_buf, SCAN_MAX, &sniff_len);
                if (!file_ok) {
                    if (bsc) {
                        um_bsc_start(bsc, bind);
                        bind->set_result(proto_clsid, (DWORD)INET_E_RESOURCE_NOT_FOUND_);
                        um_bsc_stop0(bsc, INET_E_RESOURCE_NOT_FOUND_);
                    }
                    return INET_E_RESOURCE_NOT_FOUND_;
                }
                wk->mime = u"application/octet-stream";
                if (wk->url_str.size() >= 4) {
                    std::string tail = ascii_lower((const WCHAR *)wk->url_str.c_str() + (wk->url_str.size() >= 5 ? wk->url_str.size() - 5 : 0),
                                                   wk->url_str.size() >= 5 ? 5 : wk->url_str.size());
                    if (tail == ".html" || (tail.size() >= 4 && tail.compare(tail.size() - 4, 4, ".htm") == 0))
                        wk->mime = u"text/html";
                    else if (tail.size() >= 4 && tail.compare(tail.size() - 4, 4, ".txt") == 0)
                        wk->mime = u"text/plain";
                }
                WCHAR *found_mime = nullptr;
                if (SUCCEEDED(tt_FindMimeFromData(nullptr, (const WCHAR *)wk->url_str.c_str(),
                                                  sniff_len ? sniff_buf : nullptr, sniff_len,
                                                  nullptr, 0, &found_mime, 0)) && found_mime) {
                    std::u16string fm;
                    if (read_guest_wstr(found_mime, fm) && !fm.empty()) wk->mime = fm;
                    tt_CoTaskMemFree(found_mime);
                }
            } else {
                size_t col = wk->url_str.find(':');
                if (col != std::u16string::npos) wk->after = wk->url_str.substr(col + 1);
                std::string lo = ascii_lower((const WCHAR *)wk->after.c_str(), wk->after.size());
                std::string txt = (lo == "blank" || lo.empty()) ? "<HTML></HTML>" : std::string(wk->after.begin(), wk->after.end());
                body->append((const BYTE *)txt.data(), (DWORD)txt.size());
            }

            if (bsc && (scheme == URL_SCHEME_FILE_ || scheme == URL_SCHEME_ABOUT_)) {
                HRESULT sh = um_bsc_start(bsc, bind);
                if (FAILED(sh) || bind->is_aborted()) {
                    HRESULT err = FAILED(sh) ? sh : (HRESULT)0x80004004;
                    bind->set_result(GUID{}, (DWORD)err);
                    um_bsc_stop0(bsc, err);
                    return err;
                }
                if (scheme == URL_SCHEME_FILE_)
                    um_bsc_progress_lit(bsc, 0, 0, 11 /* BINDSTATUS_SENDINGREQUEST */, u"");
                um_bsc_progress(bsc, 0, 0, 13 /* BINDSTATUS_MIMETYPEAVAILABLE */, wk->mime);
                um_bsc_progress(bsc, 0, ulong_size(body->size()), 4 /* BINDSTATUS_BEGINDOWNLOADDATA */, wk->url_str);
                if (scheme == URL_SCHEME_FILE_ && !wk->dos.empty())
                    um_bsc_progress(bsc, 0, 0, 14 /* BINDSTATUS_CACHEFILENAMEAVAILABLE */, wk->dos);
            }
            GUID clsid = {};
            HRESULT hr = S_OK;
            tt::IUnknown *obj = nullptr;
            if (bsc && tt_probe_com_slots(bsc, { 6 }, false)) { tt::AppCall app; bsc->OnProgress(0, 0, 15 /* BINDSTATUS_BEGINSYNCOPERATION */, nullptr); }
            if (!clsid_from_mime(wk->mime, &clsid)) {
                if (bsc) {
                    IWindowForBindingUI_um *wui = nullptr;
                    if (SUCCEEDED(um_qi_local(bsc, IID_IWindowForBindingUI_um, &wui)) && wui) {
                        refs.hold(wui, um_rel_unk);
                    } else {
                        wui = nullptr;
                        IServiceProvider_um *sp = nullptr;
                        if (SUCCEEDED(um_qi_local(bsc, IID_IServiceProvider_um, &sp)) && sp) {
                            refs.hold(sp, um_rel_unk);
                            if (SUCCEEDED(um_qs_local(sp, IID_IWindowForBindingUI_um, IID_IWindowForBindingUI_um, &wui)) && wui)
                                refs.hold(wui, um_rel_unk);
                            else
                                wui = nullptr;
                            refs.undo(sp);
                        }
                    }
                    if (wui) {
                        HWND hwnd = nullptr;
                        GUID g_ci = IID_ICodeInstall_um;
                        if (tt_probe_com_slots(wui, { 3 }, false)) { tt::AppCall app; wui->GetWindow(g_ci, &hwnd); }
                        refs.undo(wui);
                    }
                }
                hr = (HRESULT)0x80040154 /* REGDB_E_CLASSNOTREG */;
            } else {
                wk->clsid_s = tt_guid_format_w(clsid);
                if (bsc) um_bsc_progress(bsc, 0, 0, 12 /* BINDSTATUS_CLASSIDAVAILABLE */, wk->clsid_s);
                auto cci = reinterpret_cast<HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **)>(UM_API("ole32", "CoCreateInstance"));
                tt::IUnknown *unk = nullptr;
                GUID g_unk = IID_IUnknown;
                hr = cci ? cci(&clsid, nullptr, 5, &g_unk, (void **)&unk) : (HRESULT)0x80040154;
                if (SUCCEEDED(hr) && unk) {
                    refs.hold(unk, um_rel_unk);
                    IMonikerProp_um *mp = nullptr;
                    if (SUCCEEDED(um_qi_local(unk, IID_IMonikerProp_um, &mp)) && mp) {
                        refs.hold(mp, um_rel_unk);
                        if (!wk->mime.empty()) um_mp_put(mp, 0 /* MIMETYPEPROP */, wk->mime);
                        um_mp_put(mp, 2 /* CLASSIDPROP */, wk->clsid_s);
                        refs.undo(mp);
                    }
                    IPersistMoniker_um *pm = nullptr;
                    hr = um_qi_local(unk, IID_IPersistMoniker_um, &pm);
                    if (SUCCEEDED(hr) && pm) {
                        refs.hold(pm, um_rel_unk);
                        bool reg_ctx = false;
                        char16_t cb_key[] = u"CBinding Context";
                        if (tt_probe_com_slots(pbc, { 9 }, false)) {
                            HRESULT rhr;
                            { tt::AppCall app; rhr = pbc->RegisterObjectParam((WCHAR *)cb_key, bind); }
                            if (SUCCEEDED(rhr) && tt::com_addref_safe(pbc)) {
                                refs.hold(pbc, revoke_cbinding_ctx_param);
                                reg_ctx = true;
                            }
                        }
                        if (tt_probe_com_slots(pm, { 5 }, false)) { tt::AppCall app; hr = pm->Load(TRUE, this, pbc, 0x12); }
                        else hr = E_FAIL_;
                        if (reg_ctx) refs.undo(pbc);
                        if (SUCCEEDED(hr)) {
                            hr = um_qi_local(pm, local_riid, &obj);
                            if (SUCCEEDED(hr) && obj) refs.hold(obj, um_rel_unk);
                        }
                        refs.undo(pm);
                    }
                    refs.undo(unk);
                }
            }
            if (bsc && tt_probe_com_slots(bsc, { 6 }, false)) { tt::AppCall app; bsc->OnProgress(0, 0, 16 /* BINDSTATUS_ENDSYNCOPERATION */, nullptr); }
            HRESULT ret_hr = hr;
            if (SUCCEEDED(hr) && obj) {
                bind->set_result(GUID{}, S_OK);
                if (pre_bindf & 1u /* BINDF_ASYNCHRONOUS */) {
                    if (bsc) {
                        um_bsc_obj_call(bsc, local_riid, obj);
                        um_bsc_stop0(bsc, S_OK);
                    }
                    if (!tt_poke(ppvResult, (void *)nullptr)) return E_POINTER;
                    ret_hr = (HRESULT)0x000401E8 /* MK_S_ASYNCHRONOUS */;
                } else {
                    if (bsc) {
                        um_bsc_obj_call(bsc, local_riid, obj);
                        um_bsc_stop0(bsc, S_OK);
                    }
                    if (!tt_poke(ppvResult, static_cast<void *>(obj))) return E_POINTER;
                    refs.give(obj);
                    ret_hr = S_OK;
                }
            } else {
                bind->set_result(hr == (HRESULT)0x80040154 /* REGDB_E_CLASSNOTREG */ ? GUID{} : proto_clsid, (DWORD)hr);
                if (bsc) um_bsc_stop0(bsc, hr);
            }
            return ret_hr;
        }

        HRESULT err = MK_E_UNAVAILABLE_;
        if (bsc) {
            SimpleBinding *bind = new (std::nothrow) SimpleBinding();
            if (bind) {
                refs.hold(bind);
                um_bsc_start(bsc, bind);
                bind->set_result(GUID{}, (DWORD)err);
                um_bsc_stop0(bsc, err);
            } else {
                um_bsc_stop0(bsc, err);
            }
        }
        return err;
    }

    HRESULT WINAPI __attribute__((no_stack_protector)) BindToStorage(ttcom::IBindCtx *pbc, ttcom::IMoniker *pmkToLeft, const GUID &riid, void **ppvObj) override
    {
        if (!ppvObj) return E_INVALIDARG_;
        if (!zero_out(ppvObj)) return E_POINTER;
        return bind_to_storage_body(pbc, pmkToLeft, riid, ppvObj);
    }
    HRESULT WINAPI [[gnu::noinline]] bind_to_storage_body(ttcom::IBindCtx *pbc, ttcom::IMoniker *pmkToLeft, const GUID &riid, void **ppvObj)
    {
        (void)pmkToLeft;
        const GUID *piid = tt_refiid_ptr(riid);
        GUID local_riid = {};
        if (!piid || !tt_peek_copy(&local_riid, piid, sizeof(GUID))) return E_POINTER;
        if (!pbc) return E_INVALIDARG_;
        if (!(local_riid == IID_IStream_ || local_riid == IID_IUnknown)) return E_NOINTERFACE;
        bool want_file = (local_riid == IID_IUnknown);

        tt::CallRefs refs;
        AddRef();
        refs.hold(this);

        IUri_ *u = get_uri_ref();
        if (!u) return MK_E_SYNTAX_;
        refs.hold(u, um_rel_unk);

        auto *wk = new (std::nothrow) BindWork();
        if (!wk) return E_OUTOFMEMORY_;
        refs.hold(wk, free_bind_work);

        DWORD scheme = URL_SCHEME_UNKNOWN_;
        if (tt_probe_com_slots(u, { 24 }, false)) { tt::AppCall app; u->GetScheme(&scheme); }
        if (!iuri_get_str(u, Uri_PROPERTY_ABSOLUTE_URI_, wk->url_str)) iuri_get_str(u, Uri_PROPERTY_DISPLAY_URI_, wk->url_str);

        IBindStatusCallback_ *bsc = get_bsc_from_bc(pbc);
        if (bsc) refs.hold(bsc, um_rel_unk);
        DWORD pre_bindf = 0;
        bool have_bindinfo = false;
        if (bsc) {
            if (tt_probe_com_slots(bsc, { 8 }, false)) {
                auto *bi = static_cast<BINDINFO_ *>(tt_heap_alloc(sizeof(BINDINFO_), true));
                if (!bi) return E_OUTOFMEMORY_;
                refs.hold(bi, [](void *p) {
                    auto *b = static_cast<BINDINFO_ *>(p);
                    tt_ReleaseBindInfo(b);
                    tt_heap_free(b);
                });
                bi->cbSize = sizeof(BINDINFO_);
                { tt::AppCall app; bsc->GetBindInfo(&pre_bindf, bi); }
                refs.undo(bi);
            }
            have_bindinfo = true;
        }

        if (tt_probe_com_slots(pbc, { 10 }, false)) {
            char16_t cb_key[] = u"CBinding Context";
            tt::IUnknown *cb_unk = nullptr;
            HRESULT ghr;
            { tt::AppCall app; ghr = pbc->GetObjectParam((WCHAR *)cb_key, &cb_unk); }
            if (SUCCEEDED(ghr) && cb_unk) {
                refs.hold(cb_unk, um_rel_unk);
                if (SimpleBinding *cb_bind = LiveComMap<SimpleBinding>::instance().acquire(cb_unk)) {
                    refs.hold(cb_bind);
                    NsBindSink *active_raw = nullptr;
                    {
                        ComPin<NsBindSink> active(cb_bind->pin_active_sink());
                        if (active) { active->AddRef(); active_raw = active.get(); }
                    }
                    if (active_raw) {
                        refs.hold(active_raw);
                        refs.undo(cb_unk);
                        refs.undo(u);
                        IStream_um *stm = nullptr;
                        HRESULT shr = active_raw->bind_storage_from_load(bsc, wk->url_str, &stm);
                        if (stm) refs.hold(stm);
                        if (FAILED(shr) || !stm) return FAILED(shr) ? shr : E_OUTOFMEMORY_;
                        if (!tt_poke(ppvObj, static_cast<void *>(stm))) return E_POINTER;
                        refs.give(stm);
                        return S_OK;
                    }
                    if (SpillBody *cached = cb_bind->cached_body()) {
                        refs.undo(cb_unk);
                        refs.undo(u);
                        IStream_um *stm = cached->make_stream();
                        if (stm) refs.hold(stm);
                        DWORD sz = ulong_size(cached->size());
                        if (bsc) {
                            um_bsc_start(bsc, cb_bind);
                            um_bsc_progress(bsc, 0, sz, 4 /* BINDSTATUS_BEGINDOWNLOADDATA */, wk->url_str);
                            um_bsc_progress(bsc, sz, sz, 6 /* BINDSTATUS_ENDDOWNLOADDATA */, wk->url_str);
                            if (stm) {
                                FORMATETC_ fe = {};
                                fe.dwAspect = 1; fe.lindex = -1; fe.tymed = TYMED_ISTREAM_;
                                STGMEDIUM_ stg = {};
                                stg.tymed = TYMED_ISTREAM_;
                                stg.h = stm;
                                stm->AddRef();
                                refs.hold(stm);
                                stg.pUnkForRelease = stm;
                                um_bsc_data_call(bsc, 0x5 /* BSCF_FIRSTDATANOTIFICATION | BSCF_LASTDATANOTIFICATION */, sz, &fe, &stg);
                                refs.undo(stm);
                            }
                            um_bsc_stop0(bsc, stm ? S_OK : E_OUTOFMEMORY_);
                        }
                        if (!stm) return E_OUTOFMEMORY_;
                        if (!tt_poke(ppvObj, static_cast<void *>(stm))) return E_POINTER;
                        refs.give(stm);
                        return S_OK;
                    }
                    refs.undo(cb_bind);
                }
                refs.undo(cb_unk);
            }
        }

        if (bsc) {
            IInternetProtocol_um *custom_proto = nullptr;
            if (FAILED(um_qi_local(bsc, IID_IInternetProtocol_um, &custom_proto)))
                custom_proto = nullptr;
            if (!custom_proto) {
                IServiceProvider_um *sp = nullptr;
                if (SUCCEEDED(um_qi_local(bsc, IID_IServiceProvider_um, &sp)) && sp) {
                    refs.hold(sp, um_rel_unk);
                    if (FAILED(um_qs_local(sp, IID_IInternetProtocol_um, IID_IInternetProtocol_um, &custom_proto)))
                        custom_proto = nullptr;
                    refs.undo(sp);
                }
            }
            if (custom_proto) {
                refs.hold(custom_proto, um_rel_unk);
                refs.undo(u);
                refs.give(bsc);
                refs.give(custom_proto);
                /* Win11 26100 urlmon sets m_clsidProtocol = IID_IInternetProtocolRoot (0x79EAC9E3, identical to
                 * CLSID_FtpProtocol) when binding via BSC::QI(IID_IInternetProtocol); verified by url.c:1853. */
                return bind_via_protocol(wk->url_str, bsc, pre_bindf, true, custom_proto, CLSID_FtpProtocol_um, want_file, ppvObj);
            }
        }

        if (iuri_get_str(u, Uri_PROPERTY_SCHEME_NAME_, wk->scheme_u16) && !wk->scheme_u16.empty()) {
            tt::IUnknown *ns_cf = nullptr;
            GUID ns_clsid = {};
            bool found_ns = false;
            {
                std::string scheme_lo = ascii_lower((const WCHAR *)wk->scheme_u16.c_str(), wk->scheme_u16.size());
                found_ns = g_session.find_namespace(scheme_lo, &ns_cf, &ns_clsid);
            }
            if (found_ns) {
                refs.undo(u);
                if (bsc) refs.give(bsc);
                return bind_via_namespace(bsc, pre_bindf, have_bindinfo, wk->url_str, ns_cf, ns_clsid, want_file, ppvObj);
            }
        }

        if (scheme == URL_SCHEME_FILE_) {
            {
                std::u16string path, host;
                iuri_get_str(u, Uri_PROPERTY_PATH_, path);
                iuri_get_str(u, Uri_PROPERTY_HOST_, host);
                refs.undo(u);
                wk->dos = file_uri_to_dos_path(host, path);
            }

            auto cf = reinterpret_cast<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>(UM_API("kernel32", "CreateFileW"));
            auto gfs = reinterpret_cast<DWORD (WINAPI *)(HANDLE, DWORD *)>(UM_API("kernel32", "GetFileSize"));
            auto ch = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(UM_API("kernel32", "CloseHandle"));
            auto csh = reinterpret_cast<HRESULT (WINAPI *)(HANDLE, BOOL, IStream_um **)>(UM_API("ole32", "CreateStreamOnHGlobal"));
            if (!cf || !gfs || !ch || !csh) return E_FAIL_;

            HANDLE hFile = cf((const WCHAR *)wk->dos.c_str(), 0x80000000u /* GENERIC_READ */, 1 /* FILE_SHARE_READ */,
                              nullptr, 3 /* OPEN_EXISTING */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
            if (hFile == (HANDLE)(LONG_PTR)-1) return INET_E_RESOURCE_NOT_FOUND_;
            refs.hold(hFile, um_close_k32);
            DWORD hi = 0;
            DWORD lo = gfs(hFile, &hi);
            DWORD got = 0;
            IStream_um *stm = nullptr;
            if (hi != 0 || lo > 0x4000000) {   /* too big for memory: stream the file itself */
                refs.undo(hFile);
                ULONGLONG fsz = 0;
                stm = open_file_stream(wk->dos, {}, &fsz);
                if (!stm) return E_OUTOFMEMORY_;
                refs.hold(stm);
                got = ulong_size(fsz);
            } else {
                HANDLE hMem = tt_GlobalAlloc(0x0002 /* GMEM_MOVEABLE */, lo ? lo : 1);
                if (!hMem) return E_OUTOFMEMORY_;
                refs.hold(hMem, [](void *p) { tt_GlobalFree(p); });
                BOOL ok = TRUE;
                if (lo > 0) {
                    void *ptr = tt_GlobalLock(hMem);
                    if (!ptr) return E_OUTOFMEMORY_;
                    ok = tt_file_read_host(hFile, ptr, lo, &got);
                    tt_GlobalUnlock(hMem);
                }
                refs.undo(hFile);
                if (!ok) return INET_E_RESOURCE_NOT_FOUND_;

                IStream_um *raw_stm = nullptr;
                HRESULT hr = csh(hMem, TRUE, &raw_stm);
                if (FAILED(hr) || !raw_stm) return FAILED(hr) ? hr : E_OUTOFMEMORY_;
                refs.give(hMem);
                refs.hold(raw_stm, um_rel_unk);
                if (lo == 0 || got != lo) raw_stm->SetSize(got);
                stm = new (std::nothrow) UrlBindStream(raw_stm);
                if (!stm) return E_OUTOFMEMORY_;
                refs.give(raw_stm);
                refs.hold(stm);
            }

            /* Notify registered IBindStatusCallback strictly outside any locks */
            if (bsc) {
                SimpleBinding *bind = new (std::nothrow) SimpleBinding();
                if (!bind) return E_OUTOFMEMORY_;
                refs.hold(bind);
                HRESULT sh = um_bsc_start(bsc, bind);
                if (FAILED(sh) || bind->is_aborted()) {
                    HRESULT err = FAILED(sh) ? sh : (HRESULT)0x80004004 /* E_ABORT */;
                    bind->set_result(GUID{}, (DWORD)err);
                    um_bsc_stop0(bsc, err);
                    return err;
                }
                if (um_bsc_progress_lit(bsc, 0, 0, 11 /* BINDSTATUS_SENDINGREQUEST */, u"") == (HRESULT)0x80004004)
                    bind->Abort();
                wk->mime = u"application/octet-stream";
                if (wk->url_str.size() >= 4) {
                    std::string tail = ascii_lower((const WCHAR *)wk->url_str.c_str() + (wk->url_str.size() >= 5 ? wk->url_str.size() - 5 : 0),
                                                   wk->url_str.size() >= 5 ? 5 : wk->url_str.size());
                    if (tail == ".html" || (tail.size() >= 4 && tail.compare(tail.size() - 4, 4, ".htm") == 0))
                        wk->mime = u"text/html";
                }
                if (!bind->is_aborted() && um_bsc_progress(bsc, 0, 0, 13 /* BINDSTATUS_MIMETYPEAVAILABLE */, wk->mime) == (HRESULT)0x80004004)
                    bind->Abort();
                if (!bind->is_aborted() && um_bsc_progress(bsc, 0, got, 4 /* BINDSTATUS_BEGINDOWNLOADDATA */, wk->url_str) == (HRESULT)0x80004004)
                    bind->Abort();
                if (!bind->is_aborted() && um_bsc_progress(bsc, 0, 0, 14 /* BINDSTATUS_CACHEFILENAMEAVAILABLE */, wk->dos) == (HRESULT)0x80004004)
                    bind->Abort();
                if (!bind->is_aborted() && um_bsc_progress(bsc, got, got, 6 /* BINDSTATUS_ENDDOWNLOADDATA */, wk->url_str) == (HRESULT)0x80004004)
                    bind->Abort();
                if (bind->is_aborted()) {
                    bind->set_result(CLSID_FileProtocol_um, (DWORD)0x80004004);
                    um_bsc_stop0(bsc, (HRESULT)0x80004004 /* E_ABORT */);
                    return (HRESULT)0x80004004;
                }
                FORMATETC_ fe = {};
                fe.cfFormat = mime_clipformat(wk->mime);
                fe.dwAspect = 1; fe.lindex = -1;
                STGMEDIUM_ stg = {};
                if (want_file) {
                    fe.tymed = TYMED_FILE_;
                    stg.tymed = TYMED_FILE_;
                    stg.h = tt_co_wcsdup_alloc((const WCHAR *)wk->dos.c_str());
                    if (stg.h) refs.hold(stg.h, um_cotask_free);
                    bind->AddRef();
                    refs.hold(bind);
                    stg.pUnkForRelease = bind;
                    um_bsc_data_call(bsc, 0x1 | 0x4 | 0x8 /* FIRST | LAST | FULLYAVAILABLE */, got, &fe, &stg);
                    refs.undo(bind);
                    if (stg.h) refs.undo(stg.h);
                } else {
                    fe.tymed = TYMED_ISTREAM_;
                    stg.tymed = TYMED_ISTREAM_;
                    stg.h = stm;
                    stm->AddRef();
                    refs.hold(stm);
                    stg.pUnkForRelease = stm;
                    um_bsc_data_call(bsc, 0x1 | 0x4 | 0x8 /* FIRST | LAST | FULLYAVAILABLE */, got, &fe, &stg);
                    refs.undo(stm);
                }
                bind->set_result(GUID{}, S_OK);
                um_bsc_stop0(bsc, S_OK);
            }

            if (want_file)
                return (pre_bindf & 1u /* BINDF_ASYNCHRONOUS */) ? (HRESULT)0x000401E8 /* MK_S_ASYNCHRONOUS */ : S_OK;
            if (!tt_poke(ppvObj, static_cast<void *>(stm))) return E_POINTER;
            refs.give(stm);
            return S_OK;
        }
        if (scheme == URL_SCHEME_HTTP_ || scheme == URL_SCHEME_HTTPS_) {
            iuri_get_str(u, Uri_PROPERTY_HOST_, wk->host_u16);
            refs.undo(u);
            auto iopen = reinterpret_cast<HANDLE (WINAPI *)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD)>(UM_API("wininet", "InternetOpenW"));
            auto iopenurl = reinterpret_cast<HANDLE (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD_PTR)>(UM_API("wininet", "InternetOpenUrlW"));
            auto hquery = reinterpret_cast<BOOL (WINAPI *)(HANDLE, DWORD, void *, DWORD *, DWORD *)>(UM_API("wininet", "HttpQueryInfoW"));
            auto iread = reinterpret_cast<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *)>(UM_API("wininet", "InternetReadFile"));
            auto iclose = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(UM_API("wininet", "InternetCloseHandle"));
            if (!iopen || !iopenurl || !iread || !iclose) return INET_E_CANNOT_CONNECT_;

            const GUID &proto_clsid = (scheme == URL_SCHEME_HTTPS_) ? CLSID_HttpsProtocol_um : CLSID_HttpProtocol_um;
            SimpleBinding *bind = nullptr;
            if (bsc) {
                bind = new (std::nothrow) SimpleBinding();
                if (!bind) return E_OUTOFMEMORY_;
                refs.hold(bind);
                HRESULT sh = um_bsc_start(bsc, bind);
                if (FAILED(sh) || bind->is_aborted()) {
                    HRESULT err = FAILED(sh) ? sh : (HRESULT)0x80004004;
                    bind->set_result(GUID{}, (DWORD)err);
                    um_bsc_stop0(bsc, err);
                    return err;
                }
                bind->enable_http_info();
                IHttpNegotiate_um *hn = nullptr;
                if (SUCCEEDED(um_qi_local(bsc, IID_IHttpNegotiate_um, &hn)) && hn) {
                    refs.hold(hn, um_rel_unk);
                    WCHAR *extra_hdrs = nullptr;
                    HRESULT bthr = um_hn_begin(hn, wk->url_str, &extra_hdrs);
                    if (extra_hdrs) tt_CoTaskMemFree(extra_hdrs);
                    refs.undo(hn);
                    if (FAILED(bthr) || bind->is_aborted()) {
                        HRESULT err = FAILED(bthr) ? bthr : (HRESULT)0x80004004;
                        bind->set_result(proto_clsid, (DWORD)err);
                        um_bsc_stop0(bsc, err);
                        return err;
                    }
                }
                IHttpNegotiate2_um *hn2 = nullptr;
                if (SUCCEEDED(um_qi_local(bsc, IID_IHttpNegotiate2_um, &hn2)) && hn2) {
                    refs.hold(hn2, um_rel_unk);
                    BYTE sec_id[512] = {};
                    DWORD sec_len = sizeof(sec_id);
                    if (tt_probe_com_slots(hn2, { 5 }, false)) { tt::AppCall app; hn2->GetRootSecurityId(sec_id, &sec_len, 0); }
                    refs.undo(hn2);
                }
                if (http_host_first_find(wk->host_u16))
                    um_bsc_progress(bsc, 0, 0, 1 /* BINDSTATUS_FINDINGRESOURCE */, wk->host_u16);
                if (!bind->is_aborted())
                    um_bsc_progress(bsc, 0, 0, 2 /* BINDSTATUS_CONNECTING */, wk->url_str);
                if (!bind->is_aborted())
                    um_bsc_progress_lit(bsc, 0, 0, 11 /* BINDSTATUS_SENDINGREQUEST */, u"");
                if (bind->is_aborted()) {
                    bind->set_result(proto_clsid, (DWORD)0x80004004);
                    um_bsc_stop0(bsc, (HRESULT)0x80004004);
                    return (pre_bindf & 1u /* BINDF_ASYNCHRONOUS */) ? (HRESULT)0x000401E8 /* MK_S_ASYNCHRONOUS */ : (HRESULT)0x80004004;
                }
            }

            GuestBuf gua, gurl;
            if (!gua.set_w(tt_ascii_to_u16(get_current_ua())) || !gurl.set_w(wk->url_str)) return E_OUTOFMEMORY_;
            HANDLE hInet = iopen(gua.w(), 0 /* INTERNET_OPEN_TYPE_PRECONFIG */, nullptr, nullptr, 0);
            gua.reset();
            if (!hInet) {
                if (bsc) {
                    bind->set_result(proto_clsid, (DWORD)INET_E_CANNOT_CONNECT_);
                    um_bsc_stop0(bsc, INET_E_CANNOT_CONNECT_);
                }
                return INET_E_CANNOT_CONNECT_;
            }
            refs.hold(hInet, um_close_inet);
            HANDLE hUrl = iopenurl(hInet, gurl.w(), nullptr, 0, 0x80000000u /* INTERNET_FLAG_RELOAD */, 0);
            gurl.reset();
            if (!hUrl) {
                DWORD le = tt_get_last_error();
                refs.undo(hInet);
                HRESULT err = (le == 12007 /* ERROR_INTERNET_NAME_NOT_RESOLVED */)
                    ? (HRESULT)0x80072EE7 /* HRESULT_FROM_WIN32(ERROR_INTERNET_NAME_NOT_RESOLVED) */
                    : INET_E_RESOURCE_NOT_FOUND_;
                if (bsc) {
                    bind->set_result(proto_clsid, (DWORD)err);
                    um_bsc_stop0(bsc, err);
                }
                return err;
            }
            refs.hold(hUrl, um_close_inet);
            DWORD status = 200, cb = sizeof status;
            if (hquery && hquery(hUrl, 0x20000013u /* HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER */, &status, &cb, nullptr)) {
                if (bind) bind->set_http_status(status);
            } else if (bind) {
                bind->set_http_status(200);
            }
            ULONG cl_val = 0;
            wk->mime = http_extract_mime_and_raw(hUrl, hquery, wk->raw_hdrs, cl_val);
            if (bsc) {
                IHttpNegotiate_um *hn = nullptr;
                if (SUCCEEDED(um_qi_local(bsc, IID_IHttpNegotiate_um, &hn)) && hn) {
                    refs.hold(hn, um_rel_unk);
                    WCHAR *extra_req = nullptr;
                    um_hn_resp(hn, status, wk->raw_hdrs, &extra_req);
                    if (extra_req) tt_CoTaskMemFree(extra_req);
                    refs.undo(hn);
                }
            }
            if (status >= 400) {
                refs.undo(hUrl); refs.undo(hInet);
                HRESULT err = (status == 404) ? INET_E_RESOURCE_NOT_FOUND_ : INET_E_DOWNLOAD_FAILURE_;
                if (bsc) {
                    bind->set_result(proto_clsid, (DWORD)err);
                    um_bsc_stop0(bsc, err);
                }
                return err;
            }
            if (bsc) {
                um_bsc_progress(bsc, 0, 0, 13 /* BINDSTATUS_MIMETYPEAVAILABLE */, wk->mime);
                if (!bind->is_aborted())
                    um_bsc_progress(bsc, 0, cl_val, 4 /* BINDSTATUS_BEGINDOWNLOADDATA */, wk->url_str);
                if (bind->is_aborted()) {
                    refs.undo(hUrl); refs.undo(hInet);
                    bind->set_result(proto_clsid, (DWORD)0x80004004);
                    um_bsc_stop0(bsc, (HRESULT)0x80004004);
                    return (pre_bindf & 1u /* BINDF_ASYNCHRONOUS */) ? (HRESULT)0x000401E8 /* MK_S_ASYNCHRONOUS */ : (HRESULT)0x80004004;
                }
            }

            BYTE chunk[2048];
            bool aborted = false;
            bool overflow = false;
            bool read_err = false;
            for (;;) {
                DWORD got = 0;
                if (!iread(hUrl, chunk, sizeof chunk, &got)) {
                    read_err = true;
                    break;
                }
                if (got == 0) break;
                if (got > sizeof chunk || !wk->body.append(chunk, got)) {
                    overflow = true;
                    break;
                }
                if (bsc) {
                    um_bsc_progress(bsc, ulong_size(wk->body.size()), cl_val, 5 /* BINDSTATUS_DOWNLOADINGDATA */, wk->url_str);
                    if (bind->is_aborted()) { aborted = true; break; }
                }
            }
            refs.undo(hUrl); refs.undo(hInet);

            if (aborted || overflow || read_err) {
                HRESULT err = aborted ? (HRESULT)0x80004004 : (overflow ? E_OUTOFMEMORY_ : INET_E_DOWNLOAD_FAILURE_);
                if (bsc) {
                    bind->set_result(proto_clsid, (DWORD)err);
                    um_bsc_stop0(bsc, err);
                }
                return (aborted && (pre_bindf & 1u /* BINDF_ASYNCHRONOUS */)) ? (HRESULT)0x000401E8 /* MK_S_ASYNCHRONOUS */ : err;
            }

            if (want_file && bsc) wk->file_path = wk->body.materialize_file();
            IStream_um *stm = wk->body.make_stream();
            if (!stm) {
                if (bsc) {
                    bind->set_result(proto_clsid, (DWORD)E_OUTOFMEMORY_);
                    um_bsc_stop0(bsc, E_OUTOFMEMORY_);
                }
                return E_OUTOFMEMORY_;
            }
            refs.hold(stm);
            if (bsc) {
                um_bsc_progress(bsc, ulong_size(wk->body.size()), ulong_size(wk->body.size()), 6 /* BINDSTATUS_ENDDOWNLOADDATA */, wk->url_str);
                if (bind->is_aborted()) {
                    bind->set_result(proto_clsid, (DWORD)0x80004004);
                    um_bsc_stop0(bsc, (HRESULT)0x80004004);
                    return (pre_bindf & 1u /* BINDF_ASYNCHRONOUS */) ? (HRESULT)0x000401E8 /* MK_S_ASYNCHRONOUS */ : (HRESULT)0x80004004;
                }
                FORMATETC_ fe = {};
                fe.cfFormat = mime_clipformat(wk->mime);
                fe.dwAspect = 1; fe.lindex = -1;
                STGMEDIUM_ stg = {};
                if (want_file && !wk->file_path.empty()) {
                    fe.tymed = TYMED_FILE_;
                    stg.tymed = TYMED_FILE_;
                    stg.h = tt_co_wcsdup_alloc((const WCHAR *)wk->file_path.c_str());
                    if (stg.h) refs.hold(stg.h, um_cotask_free);
                    stm->AddRef();
                    refs.hold(stm);
                    stg.pUnkForRelease = stm;
                    um_bsc_data_call(bsc, 0x1 | 0x4 | 0x8, ulong_size(wk->body.size()), &fe, &stg);
                    refs.undo(stm);
                    if (stg.h) refs.undo(stg.h);
                } else {
                    fe.tymed = TYMED_ISTREAM_;
                    stg.tymed = TYMED_ISTREAM_;
                    stg.h = stm;
                    stm->AddRef();
                    refs.hold(stm);
                    stg.pUnkForRelease = stm;
                    um_bsc_data_call(bsc, 0x1 | 0x4 | 0x8, ulong_size(wk->body.size()), &fe, &stg);
                    refs.undo(stm);
                }
                bind->set_result(GUID{}, S_OK);
                um_bsc_stop0(bsc, S_OK);
            }
            if (want_file)
                return (pre_bindf & 1u /* BINDF_ASYNCHRONOUS */) ? (HRESULT)0x000401E8 /* MK_S_ASYNCHRONOUS */ : S_OK;
            if (!tt_poke(ppvObj, static_cast<void *>(stm))) return E_POINTER;
            refs.give(stm);
            return S_OK;
        }
        if (scheme == URL_SCHEME_ABOUT_) {
            size_t col = wk->url_str.find(':');
            if (col != std::u16string::npos) wk->after = wk->url_str.substr(col + 1);
            refs.undo(u);
            if (wk->after.empty() || !bsc) {
                if (bsc) {
                    SimpleBinding *bind = new (std::nothrow) SimpleBinding();
                    if (bind) {
                        refs.hold(bind);
                        um_bsc_start(bsc, bind);
                        bind->set_result(CLSID_AboutProtocol_um, (DWORD)INET_E_DATA_NOT_AVAILABLE_);
                        um_bsc_stop0(bsc, INET_E_DATA_NOT_AVAILABLE_);
                    }
                }
                return INET_E_DATA_NOT_AVAILABLE_;
            }
            if (want_file) {
                SimpleBinding *bind = new (std::nothrow) SimpleBinding();
                if (bind) {
                    refs.hold(bind);
                    um_bsc_start(bsc, bind);
                    if (pre_bindf & 1u /* BINDF_ASYNCHRONOUS */) {
                        um_bsc_progress_lit(bsc, 0, 0, 13 /* BINDSTATUS_MIMETYPEAVAILABLE */, u"text/html");
                        um_bsc_progress(bsc, 0, 0, 4 /* BINDSTATUS_BEGINDOWNLOADDATA */, wk->url_str);
                        um_bsc_progress(bsc, 0, 0, 6 /* BINDSTATUS_ENDDOWNLOADDATA */, wk->url_str);
                    }
                    bind->set_result(CLSID_AboutProtocol_um, (DWORD)INET_E_DATA_NOT_AVAILABLE_);
                    um_bsc_stop0(bsc, INET_E_DATA_NOT_AVAILABLE_);
                }
                return (pre_bindf & 1u /* BINDF_ASYNCHRONOUS */) ? (HRESULT)0x000401E8 /* MK_S_ASYNCHRONOUS */ : INET_E_DATA_NOT_AVAILABLE_;
            }
            IStream_um *stm = nullptr;
            DWORD body_sz = 0;
            {
                std::string lo = ascii_lower((const WCHAR *)wk->after.c_str(), wk->after.size());
                std::string txt = (lo == "blank") ? "<HTML></HTML>" : std::string(wk->after.begin(), wk->after.end());
                std::vector<BYTE> body(txt.begin(), txt.end());
                body_sz = (DWORD)body.size();
                stm = build_stream_from_bytes(body);
            }
            if (!stm) return E_OUTOFMEMORY_;
            refs.hold(stm);
            if (bsc) {
                SimpleBinding *bind = new (std::nothrow) SimpleBinding();
                if (!bind) return E_OUTOFMEMORY_;
                refs.hold(bind);
                HRESULT sh = um_bsc_start(bsc, bind);
                if (FAILED(sh) || bind->is_aborted()) {
                    HRESULT err = FAILED(sh) ? sh : (HRESULT)0x80004004;
                    bind->set_result(GUID{}, (DWORD)err);
                    um_bsc_stop0(bsc, err);
                    return err;
                }
                um_bsc_progress_lit(bsc, 0, 0, 13 /* BINDSTATUS_MIMETYPEAVAILABLE */, u"text/html");
                um_bsc_progress(bsc, 0, body_sz, 4 /* BINDSTATUS_BEGINDOWNLOADDATA */, wk->url_str);
                um_bsc_progress(bsc, body_sz, body_sz, 6 /* BINDSTATUS_ENDDOWNLOADDATA */, wk->url_str);
                FORMATETC_ fe = {};
                fe.cfFormat = mime_clipformat(u"text/html");
                fe.dwAspect = 1; fe.lindex = -1; fe.tymed = TYMED_ISTREAM_;
                STGMEDIUM_ stg = {};
                stg.tymed = TYMED_ISTREAM_;
                stg.h = stm;
                stm->AddRef();
                refs.hold(stm);
                stg.pUnkForRelease = stm;
                um_bsc_data_call(bsc, 0x1 | 0x4 | 0x8, body_sz, &fe, &stg);
                refs.undo(stm);
                bind->set_result(GUID{}, S_OK);
                um_bsc_stop0(bsc, S_OK);
            }
            if (!tt_poke(ppvObj, static_cast<void *>(stm))) return E_POINTER;
            refs.give(stm);
            return S_OK;
        }
        if (scheme == URL_SCHEME_UNKNOWN_ && wk->scheme_u16.empty()) return INET_E_UNKNOWN_PROTOCOL_;
        return INET_E_CANNOT_CONNECT_;
    }

    HRESULT WINAPI Reduce(ttcom::IBindCtx *pbc, DWORD dwReduceHowFar, ttcom::IMoniker **ppmkToLeft, ttcom::IMoniker **ppmkReduced) override
    {
        (void)dwReduceHowFar; (void)ppmkToLeft;
        if (!pbc || !ppmkReduced) return E_INVALIDARG_;
        if (!tt_mem_writable(ppmkReduced, sizeof(ttcom::IMoniker *))) return E_POINTER;
        HRESULT hr = tt::com_publish(ppmkReduced, static_cast<ttcom::IMoniker *>(this), this);
        return FAILED(hr) ? hr : MK_S_REDUCED_TO_SELF_;
    }

    HRESULT WINAPI ComposeWith(ttcom::IMoniker *pmkRight, BOOL fOnlyIfNotGeneric, ttcom::IMoniker **ppmkComposite) override
    {
        if (!ppmkComposite) return E_INVALIDARG_;
        if (!tt::com_clear(ppmkComposite)) return E_POINTER;
        if (!pmkRight || !tt_probe_com_iface(pmkRight, 23, true)) return E_INVALIDARG_;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        struct ComposeStage { DWORD sys; WCHAR *right_url; };
        GuestBuf gbuf;
        auto *st = static_cast<ComposeStage *>(gbuf.alloc(sizeof(ComposeStage)));
        if (!st) return E_OUTOFMEMORY_;
        st->sys = 0;
        st->right_url = nullptr;
        HRESULT shr = E_FAIL;
        { tt::AppCall app; shr = pmkRight->IsSystemMoniker(&st->sys); }
        if (SUCCEEDED(shr) && st->sys == MKSYS_URLMONIKER_) {
            HRESULT dhr = E_FAIL;
            { tt::AppCall app; dhr = pmkRight->GetDisplayName(nullptr, nullptr, &st->right_url); }
            if (SUCCEEDED(dhr) && st->right_url) {
                WCHAR *right_url = st->right_url;
                refs.hold(right_url, [](void *p) { tt_CoTaskMemFree(p); });
                return tt_CreateURLMonikerEx(this, right_url, ppmkComposite, URL_MK_UNIFORM_);
            }
        }
        if (fOnlyIfNotGeneric) return MK_E_NEEDGENERIC_;
        auto cgc = reinterpret_cast<HRESULT (WINAPI *)(ttcom::IMoniker *, ttcom::IMoniker *, ttcom::IMoniker **)>(UM_API("ole32", "CreateGenericComposite"));
        return cgc ? cgc(this, pmkRight, ppmkComposite) : MK_E_NEEDGENERIC_;
    }

/* Non-composite (atomic) monikers return S_OK with *ppenumMoniker = NULL per MSDN IMoniker::Enum. */
static HRESULT enum_atomic_url_moniker(ttcom::IEnumMoniker **ppenumMoniker)
{
    if (!ppenumMoniker) return E_INVALIDARG_;
    return tt::com_clear(ppenumMoniker) ? S_OK : E_POINTER;
}

    HRESULT WINAPI Enum(BOOL fForward, ttcom::IEnumMoniker **ppenumMoniker) override
    {
        (void)fForward;
        return enum_atomic_url_moniker(ppenumMoniker);
    }

    HRESULT WINAPI IsEqual(ttcom::IMoniker *pmkOther) override
    {
        if (!pmkOther || !tt_probe_com_iface(pmkOther, 23, true)) return E_INVALIDARG_;
        if (pmkOther == static_cast<ttcom::IMoniker *>(this)) return S_OK;
        auto rel_unk = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        struct IsEqStage { DWORD sys; GUID iid; void *uc; IUri_ *other_uri; BOOL eq; WCHAR *other_name; };
        GuestBuf gbuf;
        auto *st = static_cast<IsEqStage *>(gbuf.alloc(sizeof(IsEqStage)));
        if (!st) return E_OUTOFMEMORY_;
        memset(st, 0, sizeof(*st));
        st->iid = IID_IUriContainer_;
        HRESULT shr = E_FAIL;
        { tt::AppCall app; shr = pmkOther->IsSystemMoniker(&st->sys); }
        if (FAILED(shr) || st->sys != MKSYS_URLMONIKER_) return S_FALSE;
        HRESULT qhr = E_NOINTERFACE;
        { tt::AppCall app; qhr = pmkOther->QueryInterface(st->iid, &st->uc); }
        if (SUCCEEDED(qhr) && st->uc) {
            auto *uc = static_cast<IUriContainer_ *>(st->uc);
            refs.hold(uc, rel_unk);
            if (!tt_probe_com_iface(uc, 4, true)) return E_INVALIDARG_;
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = uc->GetIUri(&st->other_uri); }
            IUri_ *other_uri = SUCCEEDED(hr) ? st->other_uri : nullptr;
            if (other_uri) refs.hold(other_uri, rel_unk);
            refs.undo(uc);
            if (other_uri) {
                if (!tt_probe_com_iface(other_uri, 3, true)) return E_INVALIDARG_;
                IUri_ *my_uri = get_uri_ref();
                if (my_uri) {
                    refs.hold(my_uri, rel_unk);
                    if (tt_probe_com_slots(my_uri, { 27 }, false)) {
                        tt::AppCall app;
                        my_uri->IsEqual(other_uri, &st->eq);
                    }
                }
                return st->eq ? S_OK : S_FALSE;
            }
        }
        HRESULT dhr = E_FAIL;
        { tt::AppCall app; dhr = pmkOther->GetDisplayName(nullptr, nullptr, &st->other_name); }
        if (SUCCEEDED(dhr) && st->other_name) {
            WCHAR *other_name = st->other_name;
            refs.hold(other_name, [](void *p) { tt_CoTaskMemFree(p); });
            std::u16string mine = get_url_string();
            std::u16string other_s;
            return (read_guest_wstr(other_name, other_s) && mine == other_s) ? S_OK : S_FALSE;
        }
        return S_FALSE;
    }

    HRESULT WINAPI Hash(DWORD *pdwHash) override
    {
        if (!pdwHash || !tt_mem_writable(pdwHash, sizeof(DWORD))) return E_INVALIDARG_;
        std::u16string s = get_url_string();
        DWORD h = 0;
        for (char16_t c : s) h = h * 31u + (DWORD)tt_ascii_tolower(c);
        return tt::com_poke_u32_ms(pdwHash, h) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI IsRunning(ttcom::IBindCtx *pbc, ttcom::IMoniker *pmkToLeft, ttcom::IMoniker *pmkNewlyRunning) override
    {
        (void)pbc; (void)pmkToLeft;
        if (pmkNewlyRunning && IsEqual(pmkNewlyRunning) == S_OK) return S_OK;
        return S_FALSE;
    }

    HRESULT WINAPI GetTimeOfLastChange(ttcom::IBindCtx *pbc, ttcom::IMoniker *pmkToLeft, void *pFileTime) override
    {
        (void)pbc; (void)pmkToLeft; (void)pFileTime;
        return MK_E_UNAVAILABLE_;
    }

    HRESULT WINAPI Inverse(ttcom::IMoniker **ppmk) override
    {
        if (!ppmk) return E_INVALIDARG_;
        if (!tt::com_clear(ppmk)) return E_POINTER;
        return MK_E_NOINVERSE_;
    }

    HRESULT WINAPI CommonPrefixWith(ttcom::IMoniker *pmkOther, ttcom::IMoniker **ppmkPrefix) override
    {
        if (!ppmkPrefix) return E_INVALIDARG_;
        if (!tt::com_clear(ppmkPrefix)) return E_POINTER;
        if (!pmkOther) return E_INVALIDARG_;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        if (IsEqual(pmkOther) == S_OK) {
            HRESULT hr = tt::com_publish(ppmkPrefix, static_cast<ttcom::IMoniker *>(this), this);
            return FAILED(hr) ? hr : MK_S_US_;
        }
        return MK_E_NOPREFIX_;
    }

    HRESULT WINAPI RelativePathTo(ttcom::IMoniker *pmkOther, ttcom::IMoniker **ppmkRelPath) override
    {
        if (!ppmkRelPath) return E_INVALIDARG_;
        if (!tt::com_clear(ppmkRelPath)) return E_POINTER;
        if (!pmkOther || !tt_probe_com_iface(pmkOther, 3, true)) return E_INVALIDARG_;
        { tt::AppCall app; pmkOther->AddRef(); }
        HRESULT hr = tt::com_publish_guest_owned(ppmkRelPath, pmkOther);
        return FAILED(hr) ? hr : MK_S_HIM_;
    }

    HRESULT WINAPI GetDisplayName(ttcom::IBindCtx *pbc, ttcom::IMoniker *pmkToLeft, WCHAR **ppszDisplayName) override
    {
        (void)pbc; (void)pmkToLeft;
        if (!ppszDisplayName) return E_INVALIDARG_;
        if (!zero_out(ppszDisplayName)) return E_INVALIDARG_;
        IUri_ *u = get_uri_ref();
        if (!u) return E_OUTOFMEMORY_;
        std::u16string s;
        if (!iuri_get_str(u, Uri_PROPERTY_DISPLAY_URI_, s)) iuri_get_str(u, Uri_PROPERTY_RAW_URI_, s);
        u->Release();
        WCHAR *dup = tt_co_wcsdup_alloc((const WCHAR *)s.c_str());
        if (!dup) return E_OUTOFMEMORY_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszDisplayName), dup)) {
            tt_CoTaskMemFree(dup);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI ParseDisplayName(ttcom::IBindCtx *pbc, ttcom::IMoniker *pmkToLeft, WCHAR *pszDisplayName,
                                    ULONG *pchEaten, ttcom::IMoniker **ppmkOut) override
    {
        (void)pbc; (void)pmkToLeft;
        if (!pszDisplayName || !pchEaten || !ppmkOut) return E_INVALIDARG_;
        if (!tt_mem_writable(pchEaten, sizeof(ULONG)) || !tt_mem_writable(ppmkOut, sizeof(ttcom::IMoniker *)))
            return E_POINTER;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pchEaten), 0u) || !tt::com_clear(ppmkOut))
            return E_POINTER;
        std::u16string disp;
        if (!read_guest_wstr(pszDisplayName, disp)) return E_INVALIDARG_;
        ttcom::IMoniker *mk = nullptr;
        HRESULT hr = tt_CreateURLMonikerEx(this, (const WCHAR *)disp.c_str(), &mk, URL_MK_UNIFORM_);
        if (SUCCEEDED(hr) && mk) {
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pchEaten), (uint32_t)disp.size())) {
                tt::com_release_safe(mk);
                return E_POINTER;
            }
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppmkOut), mk)) {
                (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pchEaten), 0u);
                tt::com_release_safe(mk);
                return E_POINTER;
            }
        }
        return hr;
    }

    HRESULT WINAPI IsSystemMoniker(DWORD *pdwMksys) override
    {
        if (!pdwMksys) return E_INVALIDARG_;
        return tt::com_poke_u32_ms(pdwMksys, MKSYS_URLMONIKER_) ? S_OK : E_INVALIDARG_;
    }
};

UrlMonikerUriContainer::UrlMonikerUriContainer(UrlMoniker *owner) : owner_(owner)
{
    if (owner_) owner_->AddRef();
}
UrlMonikerUriContainer::~UrlMonikerUriContainer()
{
    if (owner_) owner_->Release();
}
HRESULT WINAPI UrlMonikerUriContainer::QueryInterface(const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    if (!zero_out(out)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
    if (*piid == IID_IUriContainer_) return tt::com_publish(out, static_cast<IUriContainer_ *>(this), this);
    return owner_ ? owner_->QueryInterface(*piid, out) : E_NOINTERFACE;
}
HRESULT WINAPI UrlMonikerUriContainer::GetIUri(IUri_ **ppIUri)
{
    if (!ppIUri) return E_POINTER;
    if (!tt::com_clear(ppIUri)) return E_POINTER;
    IUri_ *u = owner_ ? owner_->get_uri_ref() : nullptr;
    if (!u) return S_FALSE;
    return tt::com_publish_guest_owned(ppIUri, u);
}

/* Helper: extract IUri from a context moniker (either via IUriContainer or GetDisplayName) */
HRESULT uri_from_moniker(ttcom::IMoniker *mk, IUri_ **out)
{
    *out = nullptr;
    if (!mk) return S_OK;
    if (!tt_probe_com_slots(mk, { 0, 20 }, false)) return E_INVALIDARG_;
    auto rel_unk = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
    tt::CallRefs refs;
    struct UfmStage { GUID iid; void *uc; IUri_ *u; WCHAR *disp; };
    GuestBuf gbuf;
    auto *st = static_cast<UfmStage *>(gbuf.alloc(sizeof(UfmStage)));
    if (!st) return E_OUTOFMEMORY_;
    memset(st, 0, sizeof(*st));
    st->iid = IID_IUriContainer_;
    HRESULT qhr = E_NOINTERFACE;
    { tt::AppCall app; qhr = mk->QueryInterface(st->iid, &st->uc); }
    if (SUCCEEDED(qhr) && st->uc) {
        auto *uc = static_cast<IUriContainer_ *>(st->uc);
        refs.hold(uc, rel_unk);
        HRESULT hr = E_FAIL_;
        if (tt_probe_com_slots(uc, { 3 }, false)) { tt::AppCall app; hr = uc->GetIUri(&st->u); }
        IUri_ *u = st->u;
        if (SUCCEEDED(hr) && u) refs.hold(u, rel_unk);
        refs.undo(uc);
        if (SUCCEEDED(hr) && u) {
            if (!tt_probe_poke_copy(out, &u, sizeof(u))) return E_POINTER;
            refs.give(u);
            return S_OK;
        }
    }
    HRESULT hr = E_FAIL_;
    { tt::AppCall app; hr = mk->GetDisplayName(nullptr, nullptr, &st->disp); }
    WCHAR *disp = st->disp;
    if (FAILED(hr) || !disp) return FAILED(hr) ? hr : E_FAIL_;
    refs.hold(disp, [](void *p) { tt_CoTaskMemFree(p); });
    return tt_CreateUri(disp, Uri_CREATE_CANONICALIZE_ | Uri_CREATE_ALLOW_RELATIVE_ | Uri_CREATE_ALLOW_IMPLICIT_FILE_SCHEME_, 0, out);
}

/* Helper: COM identity comparison (IUnknown pointers) */
bool com_same_object(tt::IUnknown *a, tt::IUnknown *b)
{
    if (a == b) return true;
    if (!a || !b || !com_vtbl_ok(a, 3) || !com_vtbl_ok(b, 3)) return false;
    tt::CallRefs refs;
    tt::IUnknown *ua = nullptr, *ub = nullptr;
    HRESULT h1 = um_qi_local(a, IID_IUnknown, &ua);
    if (FAILED(h1) || !ua) return false;
    refs.hold(ua, um_rel_unk);
    HRESULT h2 = um_qi_local(b, IID_IUnknown, &ub);
    if (FAILED(h2) || !ub) return false;
    refs.hold(ub, um_rel_unk);
    return ua == ub;
}

/* Helper: RFC 3986 relative resolution */
static IInternetProtocolInfo_um *find_protocol_info(const std::u16string &scheme)
{
    if (scheme.empty()) return nullptr;
    std::string key = ascii_lower((const WCHAR *)scheme.c_str(), scheme.size());
    tt::IUnknown *cf = nullptr;
    GUID clsid = {};
    if (!g_session.find_namespace(key, &cf, &clsid) || !cf) return nullptr;
    tt::CallRefs refs;
    refs.hold(cf, um_rel_unk);
    IInternetProtocolInfo_um *info = nullptr;
    HRESULT qhr = um_qi_local(cf, IID_IInternetProtocolInfo_um, &info);
    if (FAILED(qhr) || !info) {
        info = nullptr;
        auto *icf = reinterpret_cast<IClassFactory_um *>(cf);
        um_cf_create_local(icf, nullptr, IID_IInternetProtocolInfo_um, &info);
    }
    if (info) refs.hold(info, um_rel_unk);
    refs.undo(cf);
    if (info) refs.give(info);
    return info;
}

static bool resolve_pluggable_security_url(const std::u16string &in_url, DWORD psuAction, std::u16string &out_url)
{
    auto rel_unk = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
    std::u16string cur = in_url;
    bool changed = false;
    for (int hop = 0; hop < 10; hop++) {
        size_t col = cur.find(u':');
        if (col == std::u16string::npos || col == 0) break;
        std::u16string sc = cur.substr(0, col);
        IInternetProtocolInfo_um *pinfo = find_protocol_info(sc);
        if (!pinfo) {
            if (ascii_lower((const WCHAR *)sc.c_str(), sc.size()) == "res") {
                size_t p = col + 1;
                while (p < cur.size() && (cur[p] == u'/' || cur[p] == u'\\')) p++;
                size_t slash = cur.find(u'/', p);
                std::u16string mod = (slash != std::u16string::npos) ? cur.substr(p, slash - p) : cur.substr(p);
                if (!mod.empty()) {
                    if (mod.size() >= 2 && mod[1] == u':')
                        cur = u"file://" + mod;
                    else
                        cur = u"file://C:\\windows\\system32\\" + mod;
                    changed = true;
                }
            }
            break;
        }
        tt::CallRefs refs;
        refs.hold(pinfo, rel_unk);
        if (!tt_probe_com_slots(pinfo, { 3 }, false)) break;
        DWORD cap = (DWORD)cur.size() + 1;
        GuestBuf gcur, gbuf;
        if (!gcur.set_w(cur) || !gbuf.alloc((size_t)(cap + 1) * sizeof(WCHAR))) break;
        memset(gbuf.p, 0, (size_t)(cap + 1) * sizeof(WCHAR));
        std::u16string().swap(sc);
        std::u16string().swap(cur);
        DWORD got = 0;
        HRESULT hr = E_FAIL_;
        { tt::AppCall app; hr = pinfo->ParseUrl(gcur.w(), 3 /* PARSE_SECURITY_URL */, 0,
                                                gbuf.w(), cap, &got, 0); }
        if (hr == S_FALSE && got > cap) {
            cap = got;
            size_t alloc_bytes = 0;
            if (!tt::checked_mul((size_t)cap + 1u, sizeof(WCHAR), &alloc_bytes) || !gbuf.alloc(alloc_bytes)) {
                read_guest_wstr(gcur.w(), cur);
                break;
            }
            memset(gbuf.p, 0, alloc_bytes);
            tt::AppCall app;
            hr = pinfo->ParseUrl(gcur.w(), 3 /* PARSE_SECURITY_URL */, 0,
                                 gbuf.w(), cap, &got, 0);
        }
        refs.undo(pinfo);
        read_guest_wstr(gcur.w(), cur);
        if (hr != S_OK) break;
        std::u16string next;
        if (!read_guest_wstr(gbuf.w(), next) || next.empty()) break;
        changed = true;
        if (next == cur) break;
        cur = std::move(next);
    }
    if (psuAction == 1 /* PSU_DEFAULT */) {
        size_t col = cur.find(u':');
        if (col != std::u16string::npos && col > 0) {
            std::u16string sc = cur.substr(0, col);
            if (IInternetProtocolInfo_um *pinfo = find_protocol_info(sc)) {
                tt::CallRefs refs;
                refs.hold(pinfo, rel_unk);
                if (tt_probe_com_slots(pinfo, { 3 }, false)) {
                    DWORD cap = (DWORD)cur.size() + 1;
                    GuestBuf gcur, gbuf;
                    if (gcur.set_w(cur) && gbuf.alloc((size_t)(cap + 1) * sizeof(WCHAR))) {
                        memset(gbuf.p, 0, (size_t)(cap + 1) * sizeof(WCHAR));
                        std::u16string().swap(sc);
                        std::u16string().swap(cur);
                        DWORD got = 0;
                        HRESULT hr = E_FAIL_;
                        { tt::AppCall app; hr = pinfo->ParseUrl(gcur.w(), 17 /* PARSE_SECURITY_DOMAIN */, 0,
                                                                gbuf.w(), cap, &got, 0); }
                        if (hr == S_FALSE && got > cap) {
                            cap = got;
                            size_t alloc_bytes = 0;
                            if (tt::checked_mul((size_t)cap + 1u, sizeof(WCHAR), &alloc_bytes) && gbuf.alloc(alloc_bytes)) {
                                memset(gbuf.p, 0, alloc_bytes);
                                tt::AppCall app;
                                hr = pinfo->ParseUrl(gcur.w(), 17 /* PARSE_SECURITY_DOMAIN */, 0,
                                                     gbuf.w(), cap, &got, 0);
                            } else {
                                hr = E_OUTOFMEMORY_;
                            }
                        }
                        read_guest_wstr(gcur.w(), cur);
                        if (hr == S_OK) {
                            std::u16string dom;
                            if (read_guest_wstr(gbuf.w(), dom) && !dom.empty()) {
                                cur = std::move(dom);
                                changed = true;
                            }
                        }
                    }
                }
            }
        }
    }
    out_url = std::move(cur);
    return changed;
}

HRESULT combine_uris_impl(IUri_ *base, IUri_ *rel, DWORD dwCombineFlags, IUri_ **ppOut)
{
    if (!ppOut || !tt::com_clear(ppOut)) return E_INVALIDARG_;
    if (!base || !rel) return E_INVALIDARG_;
    if (!tt_probe_com_slots(base, { 3, 6, 23 }, false) || !tt_probe_com_slots(rel, { 3, 6, 23 }, false))
        return E_INVALIDARG_;

    struct CombineUriStrings {
        std::u16string b_scheme, b_host, b_user, b_pass, b_path, b_query, b_url, r_url, b_abs;
        std::u16string r_scheme, r_host, r_user, r_pass, r_path, r_query, r_frag, abs, raw;
    };
    tt::Box<CombineUriStrings> s;
    if (!s) return E_OUTOFMEMORY_;
    auto &b_scheme = s->b_scheme;
    auto &b_host = s->b_host;
    auto &b_user = s->b_user;
    auto &b_pass = s->b_pass;
    auto &b_path = s->b_path;
    auto &b_query = s->b_query;
    bool b_has_scheme = iuri_get_str(base, Uri_PROPERTY_SCHEME_NAME_, b_scheme);
    if (b_has_scheme) {
        if (IInternetProtocolInfo_um *pinfo = find_protocol_info(b_scheme)) {
            tt::CallRefs refs;
            refs.hold(pinfo, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            if (tt_probe_com_slots(pinfo, { 4 }, false)) {
                GuestBuf gb, gr, gcbuf;
                if (!iuri_get_str(base, Uri_PROPERTY_ABSOLUTE_URI_, s->b_url)) iuri_get_str(base, Uri_PROPERTY_RAW_URI_, s->b_url);
                if (!iuri_get_str(rel, Uri_PROPERTY_RAW_URI_, s->r_url)) iuri_get_str(rel, Uri_PROPERTY_DISPLAY_URI_, s->r_url);
                if (!gb.set_w(s->b_url) || !gr.set_w(s->r_url) || !gcbuf.alloc(2085 * sizeof(WCHAR))) return E_OUTOFMEMORY_;
                gcbuf.w()[0] = 0;
                DWORD clen = 0;
                HRESULT phr = INET_E_DEFAULT_ACTION_;
                { tt::AppCall app; phr = pinfo->CombineUrl(gb.w(), gr.w(),
                                                           dwCombineFlags, gcbuf.w(), 2085 /* INTERNET_MAX_URL_LENGTH + 1 */, &clen, 0); }
                refs.undo(pinfo);
                if (phr == S_OK) {
                    gcbuf.w()[2084] = 0;
                    DWORD cf = (dwCombineFlags & URL_DONT_SIMPLIFY_) ? Uri_CREATE_NO_CANONICALIZE_ : Uri_CREATE_CANONICALIZE_;
                    return tt_CreateUri(gcbuf.w(), cf | Uri_CREATE_ALLOW_RELATIVE_, 0, ppOut);
                }
                if (phr != INET_E_DEFAULT_ACTION_ && FAILED(phr)) return phr;
            }
        }
    }

    auto &r_scheme = s->r_scheme;
    auto &r_host = s->r_host;
    auto &r_user = s->r_user;
    auto &r_pass = s->r_pass;
    auto &r_path = s->r_path;
    auto &r_query = s->r_query;
    auto &r_frag = s->r_frag;
    bool r_has_scheme = iuri_get_str(rel, Uri_PROPERTY_SCHEME_NAME_, r_scheme);
    bool r_has_host = iuri_get_str(rel, Uri_PROPERTY_HOST_, r_host);
    bool r_has_user = iuri_get_str(rel, Uri_PROPERTY_USER_NAME_, r_user);
    bool r_has_pass = iuri_get_str(rel, Uri_PROPERTY_PASSWORD_, r_pass);
    bool r_has_path = iuri_get_str(rel, Uri_PROPERTY_PATH_, r_path);
    bool r_has_query = iuri_get_str(rel, Uri_PROPERTY_QUERY_, r_query);
    iuri_get_str(rel, Uri_PROPERTY_FRAGMENT_, r_frag);
    BOOL r_has_port = FALSE;
    DWORD r_port = 0;
    { tt::AppCall app; rel->HasProperty(Uri_PROPERTY_PORT_, &r_has_port); }
    if (r_has_port) { tt::AppCall app; rel->GetPort(&r_port); }

    DWORD create_flags = (dwCombineFlags & URL_DONT_SIMPLIFY_) ? Uri_CREATE_NO_CANONICALIZE_ : Uri_CREATE_CANONICALIZE_;
    if (dwCombineFlags & URL_DONT_ESCAPE_EXTRA_INFO_) create_flags |= Uri_CREATE_NO_DECODE_EXTRA_INFO_;
    if ((dwCombineFlags & URL_UNESCAPE_) && !(dwCombineFlags & (URL_ESCAPE_UNSAFE_ | URL_ESCAPE_SPACES_ONLY_)))
        create_flags |= Uri_CREATE_NO_ENCODE_FORBIDDEN_CHARACTERS_;

    /* If rel has a scheme, it overrides base */
    if (r_has_scheme) {
        auto &abs = s->abs;
        auto &raw = s->raw;
        if (!iuri_get_str(rel, Uri_PROPERTY_ABSOLUTE_URI_, abs)) iuri_get_str(rel, Uri_PROPERTY_DISPLAY_URI_, abs);
        bool have_raw = iuri_get_str(rel, Uri_PROPERTY_RAW_URI_, raw);
        if (dwCombineFlags & URL_UNESCAPE_) abs = percent_decode_str(abs, !(dwCombineFlags & URL_DONT_ESCAPE_EXTRA_INFO_));
        if (dwCombineFlags & URL_ESCAPE_UNSAFE_) abs = percent_encode_str(abs, false, !(dwCombineFlags & URL_DONT_ESCAPE_EXTRA_INFO_));
        else if (dwCombineFlags & URL_ESCAPE_SPACES_ONLY_) abs = percent_encode_str(abs, true, !(dwCombineFlags & URL_DONT_ESCAPE_EXTRA_INFO_));
        ParsedUri pu;
        HRESULT hr = parse_uri(abs, create_flags, pu);
        if (FAILED(hr)) return hr;
        if (have_raw && !(dwCombineFlags & (URL_UNESCAPE_ | URL_ESCAPE_UNSAFE_ | URL_ESCAPE_SPACES_ONLY_)))
            pu.set_str(Uri_PROPERTY_RAW_URI_, raw);
        auto *obj = new (std::nothrow) UriObj(std::move(pu));
        return tt::com_publish_owned(ppOut, static_cast<IUri_ *>(obj), obj);
    }

    bool b_has_host = iuri_get_str(base, Uri_PROPERTY_HOST_, b_host);
    bool b_has_user = iuri_get_str(base, Uri_PROPERTY_USER_NAME_, b_user);
    bool b_has_pass = iuri_get_str(base, Uri_PROPERTY_PASSWORD_, b_pass);
    bool b_has_path = iuri_get_str(base, Uri_PROPERTY_PATH_, b_path);
    bool b_has_query = iuri_get_str(base, Uri_PROPERTY_QUERY_, b_query);
    BOOL b_has_port = FALSE;
    DWORD b_port = 0;
    { tt::AppCall app; base->HasProperty(Uri_PROPERTY_PORT_, &b_has_port); }
    if (b_has_port) { tt::AppCall app; base->GetPort(&b_port); }
    bool b_has_slashes = false;
    if (b_has_scheme && (iuri_get_str(base, Uri_PROPERTY_ABSOLUTE_URI_, s->b_abs) || iuri_get_str(base, Uri_PROPERTY_DISPLAY_URI_, s->b_abs))) {
        if (s->b_abs.size() >= b_scheme.size() + 3 && s->b_abs.compare(b_scheme.size(), 3, u"://") == 0)
            b_has_slashes = true;
    }

    DWORD sid = b_has_scheme ? scheme_id_from_name(tt_u16_ascii_lower(b_scheme)) : URL_SCHEME_UNKNOWN_;
    std::u16string t_scheme = b_scheme;
    std::u16string t_host, t_user, t_pass, t_path, t_query, t_frag = r_frag;
    bool t_has_host = false, t_has_user = false, t_has_pass = false, t_has_port = false;
    DWORD t_port = 0;

    auto simplify_for_scheme = [&](const std::u16string &p) -> std::u16string {
        if (dwCombineFlags & URL_DONT_SIMPLIFY_) return p;
        if (sid == URL_SCHEME_FILE_ && !t_has_host && p.size() >= 3 && p[0] == '/' && is_ascii_alpha(p[1]) && p[2] == ':') {
            return p.substr(0, 3) + remove_dot_segments(p.substr(3));
        }
        return remove_dot_segments(p);
    };

    if (r_has_host) {
        t_host = r_host; t_has_host = true;
        t_user = r_user; t_has_user = r_has_user;
        t_pass = r_pass; t_has_pass = r_has_pass;
        t_port = r_port; t_has_port = (r_has_port != FALSE);
        t_path = simplify_for_scheme(r_path);
        t_query = r_query;
    } else {
        t_host = b_host; t_has_host = b_has_host;
        t_user = b_user; t_has_user = b_has_user;
        t_pass = b_pass; t_has_pass = b_has_pass;
        t_port = b_port; t_has_port = (b_has_port != FALSE);

        if (!r_has_path || r_path.empty()) {
            t_path = b_path;
            t_query = r_has_query ? r_query : (b_has_query ? b_query : std::u16string());
        } else {
            std::u16string rp = r_path;
            if (sid != URL_SCHEME_FILE_ && !(dwCombineFlags & URL_DONT_ESCAPE_EXTRA_INFO_))
                rp = decode_unreserved_str(rp);
            for (char16_t &c : rp) if (c == '\\') c = '/';
            if (rp[0] == '/') {
                if (b_has_scheme && sid == URL_SCHEME_FILE_ &&
                    !b_has_host && b_path.size() >= 3 && b_path[0] == '/' && is_ascii_alpha(b_path[1]) && b_path[2] == ':') {
                    std::u16string drv = b_path.substr(0, 3);
                    t_path = drv + ((dwCombineFlags & URL_DONT_SIMPLIFY_) ? rp : remove_dot_segments(rp));
                } else if (sid == URL_SCHEME_MK_) {
                    size_t cc = b_path.find(u"::");
                    if (cc != std::u16string::npos) {
                        t_path = b_path.substr(0, cc + 2) + rp;
                    } else {
                        size_t col = (!b_path.empty() && b_path[0] == '@') ? b_path.find(':') : std::u16string::npos;
                        t_path = (col != std::u16string::npos) ? (b_path.substr(0, col + 1) + rp) : rp;
                    }
                    if (!(dwCombineFlags & URL_DONT_SIMPLIFY_)) t_path = remove_mk_dot_segments(t_path);
                } else {
                    t_path = simplify_for_scheme(rp);
                }
            } else {
                /* Merge relative path with base path */
                std::u16string merged;
                if (b_has_host && (!b_has_path || b_path.empty())) {
                    merged = u"/" + rp;
                } else if (sid == URL_SCHEME_MK_) {
                    std::u16string bp = b_path;
                    size_t cc = bp.find(u"::");
                    if (cc != std::u16string::npos) {
                        for (size_t k = cc + 2; k < bp.size(); k++) if (bp[k] == '\\') bp[k] = '/';
                    }
                    size_t slash = bp.find_last_of(u"/\\");
                    if (slash != std::u16string::npos) {
                        merged = bp.substr(0, slash) + u"/" + rp;
                    } else {
                        merged = rp;
                    }
                    t_path = (dwCombineFlags & URL_DONT_SIMPLIFY_) ? merged : remove_mk_dot_segments(merged);
                } else {
                    size_t slash = b_path.rfind('/');
                    if (slash != std::u16string::npos) merged = b_path.substr(0, slash + 1) + rp;
                    else merged = rp;
                }
                if (sid != URL_SCHEME_MK_) t_path = simplify_for_scheme(merged);
            }
            t_query = r_query;
        }
    }

    DWORD def_port = 0;
    bool has_def_port = default_port_for_scheme(sid, &def_port);

    std::u16string out;
    if (b_has_scheme) { out += t_scheme; out.push_back(':'); }
    bool use_slashes = t_has_host || b_has_slashes || (b_has_scheme && sid == URL_SCHEME_FILE_);
    bool keep_explicit_port = false;
    if (use_slashes) {
        out += u"//";
        if (t_has_user || t_has_pass) {
            if (t_has_user) out += t_user;
            if (t_has_pass) { out.push_back(':'); out += t_pass; }
            out.push_back('@');
        }
        if (t_has_host) {
            if (classify_host(t_host) == Uri_HOST_IPV6_ && !t_host.empty() && t_host.front() != '[') {
                out.push_back('['); out += t_host; out.push_back(']');
            } else {
                out += t_host;
            }
        }
        /* Windows CoInternetCombineIUri with URL_DONT_SIMPLIFY preserves the base/rel URI's
         * port (including default port like :80) in ABSOLUTE_URI/DISPLAY_URI/RAW_URI while
         * omitting it from AUTHORITY (verified against Wine urlmon/tests/uri.c:7194-7256). */
        keep_explicit_port = t_has_port && t_has_host && ((dwCombineFlags & URL_DONT_SIMPLIFY_) != 0);
        if (t_has_port && t_has_host && (!has_def_port || t_port != def_port || keep_explicit_port)) {
            out.push_back(':');
            out += tt_ascii_to_u16(std::to_string(t_port).c_str());
        }
    }
    if (use_slashes && t_has_host && t_path.empty() && !t_query.empty() && sid != URL_SCHEME_FILE_)
        t_path = u"/";
    if (use_slashes && !t_path.empty() && t_path[0] != '/') out.push_back('/');
    out += t_path + t_query + t_frag;

    if (dwCombineFlags & URL_UNESCAPE_) out = percent_decode_str(out, !(dwCombineFlags & URL_DONT_ESCAPE_EXTRA_INFO_));
    if (dwCombineFlags & URL_ESCAPE_UNSAFE_) out = percent_encode_str(out, false, !(dwCombineFlags & URL_DONT_ESCAPE_EXTRA_INFO_));
    else if (dwCombineFlags & URL_ESCAPE_SPACES_ONLY_) out = percent_encode_str(out, true, !(dwCombineFlags & URL_DONT_ESCAPE_EXTRA_INFO_));

    if (dwCombineFlags & URL_FILE_USE_PATHURL_) {
        create_flags |= Uri_CREATE_FILE_USE_DOS_PATH_;
        if (b_has_scheme && sid == URL_SCHEME_FILE_) {
            std::u16string dp = t_path;
            if (t_has_host) dp = u"\\\\" + t_host + dp;
            else if (dp.size() >= 3 && dp[0] == '/' && is_ascii_alpha(dp[1]) && dp[2] == ':') dp = dp.substr(1);
            for (char16_t &c : dp) if (c == '/') c = '\\';
            out = u"file://" + dp + t_query + t_frag;
        }
    }
    if (!b_has_scheme) create_flags |= Uri_CREATE_ALLOW_RELATIVE_;
    unsigned hints = PARSE_URI_FROM_COMBINE_ | (keep_explicit_port ? PARSE_URI_HIDE_DEF_PORT_ : 0u);
    ParsedUri pu;
    HRESULT hr = parse_uri(out, create_flags, pu, hints);
    if (FAILED(hr)) return hr;
    auto *obj = new (std::nothrow) UriObj(std::move(pu));
    return tt::com_publish_owned(ppOut, static_cast<IUri_ *>(obj), obj);
}

/* Builtin COM factories for CoCreateInstance */
HRESULT make_std_url_moniker(const GUID &iid, void **out)
{
    UrlMoniker *m = new (std::nothrow) UrlMoniker();
    if (!m) return E_OUTOFMEMORY_;
    HRESULT hr = m->QueryInterface(iid, out);
    m->Release();
    return hr;
}

HRESULT make_security_manager(const GUID &iid, void **out)
{
    SecurityManager *sm = new (std::nothrow) SecurityManager();
    if (!sm) return E_OUTOFMEMORY_;
    HRESULT hr = sm->QueryInterface(iid, out);
    sm->Release();
    return hr;
}

HRESULT make_zone_manager(const GUID &iid, void **out)
{
    ZoneManager *zm = new (std::nothrow) ZoneManager();
    if (!zm) return E_OUTOFMEMORY_;
    HRESULT hr = zm->QueryInterface(iid, out);
    zm->Release();
    return hr;
}

} /* namespace */

/* ================================================================== Exported APIs */

static WINAPI HRESULT tt_FindMimeFromData(void *bc, const WCHAR *url, const void *buf, DWORD size, const WCHAR *proposed, DWORD flags,
                                          WCHAR **out, DWORD reserved)
{
    (void)bc; (void)reserved;
    if (!out || !tt_mem_writable(out, sizeof(WCHAR *))) return E_INVALIDARG_;
    if (buf || proposed || !url) {
        if (!tt::com_clear(out)) return E_INVALIDARG_;
    }
    if (!url && !buf) return E_INVALIDARG_;
    tt_set_last_error(ERROR_FILE_NOT_FOUND);
    bool fault_ro = false;
    ULONG_PTR fault_addr = 0;
    HRESULT res = E_FAIL_;
    {
        std::u16string url_s, prop_s;
        const WCHAR *url_p = nullptr, *prop_p = nullptr;
        if (url) {
            if (!read_guest_wstr(url, url_s)) return E_INVALIDARG_;
            url_p = (const WCHAR *)url_s.c_str();
        }
        if (proposed) {
            if (!read_guest_wstr(proposed, prop_s)) return E_INVALIDARG_;
            if (!size) {
                size_t semi = prop_s.find(u';');
                if (semi != std::u16string::npos) {
                    while (semi > 0 && (prop_s[semi - 1] == u' ' || prop_s[semi - 1] == u'\t')) semi--;
                    prop_s.resize(semi);
                }
            }
            if (!prop_s.empty()) prop_p = (const WCHAR *)prop_s.c_str();
        }
        std::u16string reg;
        if (!buf) {
            if (prop_p) return dup_co_wstr(prop_p, out);
            return type_of_extension(url_p, reg) ? dup_co_wstr((const WCHAR *)reg.c_str(), out) : E_FAIL_;
        }
        if (!size) return prop_p ? dup_co_wstr(prop_p, out) : E_FAIL_;
        DWORD scan_len = size < SCAN_MAX ? size : SCAN_MAX;
        if (!tt_mem_readable(buf, scan_len)) return E_INVALIDARG_;
        if (!tt_mem_writable(const_cast<void *>(buf), scan_len)) {
            /* Win11 26100 CContentAnalyzer::SampleData writes in-place to pBuffer[scan_len - 1]
             * (sweep22 commit 723fd3570, sweep105 D1 case 0), faulting on read-only buffers.
             * Destroy url_s/prop_s before raising so SEH unwinding does not leak them. */
            fault_ro = true;
            fault_addr = (ULONG_PTR)buf + (ULONG_PTR)(scan_len - 1);
            res = E_INVALIDARG_;
        } else if (prop_p && weq(prop_p, TEXT_PLAIN) && (flags & FMFD_RESPECTTEXTPLAIN)) {
            res = dup_co_wstr(prop_p, out);
        } else {
            if (prop_p && (weq(prop_p, TEXT_PLAIN) || weq(prop_p, OCTET))) prop_p = nullptr;
            const char16_t *t = sniff((const BYTE *)buf, scan_len, prop_p, flags);
            if (!t) res = dup_co_wstr(prop_p, out);
            else if ((t == TEXT_PLAIN || t == OCTET) && type_of_extension(url_p, reg) && !sniffable((const WCHAR *)reg.c_str()))
                res = dup_co_wstr((const WCHAR *)reg.c_str(), out);
            else res = dup_co_wstr((const WCHAR *)t, out);
        }
    }
    if (fault_ro) {
        ULONG_PTR info[2] = { 1 /* write */, fault_addr };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return E_INVALIDARG_;
    }
    return res;
}

/* ---- IUri & IUriBuilder ---- */

static bool uri_has_exclusive_conflict(DWORD dwFlags)
{
    return ((dwFlags & Uri_CREATE_CANONICALIZE_) && (dwFlags & Uri_CREATE_NO_CANONICALIZE_)) ||
           ((dwFlags & Uri_CREATE_DECODE_EXTRA_INFO_) && (dwFlags & Uri_CREATE_NO_DECODE_EXTRA_INFO_)) ||
           ((dwFlags & Uri_CREATE_CRACK_UNKNOWN_SCHEMES_) && (dwFlags & Uri_CREATE_NO_CRACK_UNKNOWN_SCHEMES_)) ||
           ((dwFlags & Uri_CREATE_PRE_PROCESS_HTML_URI_) && (dwFlags & Uri_CREATE_NO_PRE_PROCESS_HTML_URI_)) ||
           ((dwFlags & Uri_CREATE_IE_SETTINGS_) && (dwFlags & Uri_CREATE_NO_IE_SETTINGS_));
}

static WINAPI HRESULT tt_CreateUri(const WCHAR *pwzURI, DWORD dwFlags, ULONG_PTR dwReserved, IUri_ **ppURI)
{
    if (!uri_has_exclusive_conflict(dwFlags)) tt_set_last_error(ERROR_FILE_NOT_FOUND);
    if (!ppURI || !zero_out(ppURI)) return E_INVALIDARG_;
    if (dwReserved != 0 || !pwzURI) return E_INVALIDARG_;
    std::u16string s;
    if (!read_guest_wstr(pwzURI, s)) return E_INVALIDARG_;
    ParsedUri u;
    HRESULT hr = parse_uri(s, dwFlags, u);
    if (FAILED(hr)) return hr;
    auto *obj = new (std::nothrow) UriObj(std::move(u));
    return tt::com_publish_owned(ppURI, static_cast<IUri_ *>(obj), obj);
}

static WINAPI HRESULT tt_CreateUriWithFragment(const WCHAR *pwzURI, const WCHAR *pwzFragment, DWORD dwFlags, ULONG_PTR dwReserved, IUri_ **ppURI)
{
    if (!uri_has_exclusive_conflict(dwFlags)) tt_set_last_error(ERROR_FILE_NOT_FOUND);
    if (!ppURI || !zero_out(ppURI)) return E_INVALIDARG_;
    if (dwReserved != 0 || !pwzURI) return E_INVALIDARG_;
    std::u16string u;
    if (!read_guest_wstr(pwzURI, u)) return E_INVALIDARG_;
    if (pwzFragment) {
        std::u16string f;
        if (!read_guest_wstr(pwzFragment, f)) return E_INVALIDARG_;
        if (u.find('#') != std::u16string::npos) return E_INVALIDARG_;
        if (f.empty() || f[0] != '#') u.push_back('#');
        u += f;
    }
    return tt_CreateUri((const WCHAR *)u.c_str(), dwFlags, 0, ppURI);
}

static WINAPI HRESULT tt_CreateUriFromMultiByteString(const char *pszANSIInputUri, DWORD dwEncodingFlags, DWORD dwCodePage,
                                                     DWORD dwCreateFlags, ULONG_PTR dwReserved, IUri_ **ppUri)
{
    (void)dwEncodingFlags;
    if (!ppUri || !zero_out(ppUri)) return E_INVALIDARG_;
    if (dwReserved != 0 || !pszANSIInputUri) return E_INVALIDARG_;
    std::string a;
    if (!read_guest_astr(pszANSIInputUri, a)) return E_INVALIDARG_;
    if (a.empty()) return tt_CreateUri((const WCHAR *)u"", dwCreateFlags, 0, ppUri);

    auto mb2wc = reinterpret_cast<int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int)>(UM_API("kernel32", "MultiByteToWideChar"));
    if (!mb2wc) return E_FAIL_;
    UINT cp = dwCodePage ? dwCodePage : 0 /* CP_ACP */;
    int n = mb2wc(cp, 0, a.data(), (int)a.size(), nullptr, 0);
    if (n <= 0) return E_INVALIDARG_;
    std::u16string w((size_t)n, 0);
    mb2wc(cp, 0, a.data(), (int)a.size(), (WCHAR *)w.data(), n);
    return tt_CreateUri((const WCHAR *)w.c_str(), dwCreateFlags, 0, ppUri);
}

static WINAPI HRESULT tt_CreateIUriBuilder(IUri_ *pIUri, DWORD dwFlags, ULONG_PTR dwReserved, IUriBuilder_ **ppIUriBuilder)
{
    if (!ppIUriBuilder) return E_POINTER;
    if (!zero_out(ppIUriBuilder)) return E_POINTER;
    if (dwFlags != 0 || dwReserved != 0) return E_INVALIDARG_;
    if (pIUri) {
        if (!com_vtbl_ok(pIUri, 27)) return E_INVALIDARG_;
        DWORD props = 0;
        HRESULT hr = E_FAIL_;
        { tt::AppCall app; hr = pIUri->GetProperties(&props); }
        if (hr == (HRESULT)0x8000FFFFu /* E_UNEXPECTED */) return hr;
    }
    auto *obj = UriBuilderObj::create(pIUri);
    return tt::com_publish_owned(ppIUriBuilder, static_cast<IUriBuilder_ *>(obj), obj);
}

/* ---- Security Manager, Zone Manager, Internet Session ---- */

static WINAPI HRESULT tt_CoInternetCreateSecurityManager(tt::IUnknown *pSP, IInternetSecurityManager_ **ppSM, DWORD dwReserved)
{
    (void)pSP;
    if (!ppSM) return E_INVALIDARG_;
    if (!tt::com_clear(ppSM)) return E_INVALIDARG_;
    if (dwReserved != 0) return E_INVALIDARG_;
    auto *obj = new (std::nothrow) SecurityManager();
    return tt::com_publish_owned(ppSM, static_cast<IInternetSecurityManager_ *>(obj), obj);
}

static WINAPI HRESULT tt_CoInternetCreateZoneManager(tt::IUnknown *pSP, IInternetZoneManager_ **ppZM, DWORD dwReserved)
{
    (void)pSP; (void)dwReserved;
    if (!ppZM) return E_INVALIDARG_;
    if (!tt::com_clear(ppZM)) return E_INVALIDARG_;
    auto *obj = new (std::nothrow) ZoneManager();
    return tt::com_publish_owned(ppZM, static_cast<IInternetZoneManager_ *>(obj), obj);
}

static WINAPI HRESULT tt_CoInternetGetSession(DWORD dwSessionMode, IInternetSession_ **ppIInternetSession, DWORD dwReserved)
{
    if (!ppIInternetSession) return E_INVALIDARG_;
    if (!tt::com_clear(ppIInternetSession)) return E_INVALIDARG_;
    if (dwSessionMode != 0 || dwReserved != 0) return E_INVALIDARG_;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppIInternetSession), static_cast<IInternetSession_ *>(&g_session)) ? S_OK : E_POINTER;
}

/* ---- CoInternet* URL / Security / Query / Feature Control APIs ---- */

static HRESULT parse_iuri(IUri_ *pIUri, DWORD ParseAction, DWORD dwFlags, WCHAR *pwzResult,
                          DWORD cchResult, DWORD *pcchResult, ULONG_PTR dwReserved, bool from_parse_iuri = false)
{
    if (!pcchResult || !tt_mem_writable(pcchResult, sizeof(DWORD))) return E_POINTER;
    if (from_parse_iuri && !tt::com_poke_u32_ms(pcchResult, 0u)) return E_POINTER;
    if (!pIUri || !tt_probe_com_slots(pIUri, { 3, 24 }, false) || dwReserved != 0) return E_INVALIDARG_;

    struct ParseIuriBufs { std::u16string out, a, b; };
    tt::Box<ParseIuriBufs> pb;
    if (!pb) return E_OUTOFMEMORY_;

    if (from_parse_iuri) {
        if (iuri_get_str(pIUri, Uri_PROPERTY_SCHEME_NAME_, pb->a)) {
            if (IInternetProtocolInfo_um *pinfo = find_protocol_info(pb->a)) {
                tt::CallRefs refs;
                refs.hold(pinfo, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                if (tt_probe_com_slots(pinfo, { 3 }, false)) {
                    GuestBuf gu;
                    pb->b.clear();
                    if (!iuri_get_str(pIUri, Uri_PROPERTY_ABSOLUTE_URI_, pb->b)) iuri_get_str(pIUri, Uri_PROPERTY_RAW_URI_, pb->b);
                    if (!gu.set_w(pb->b)) return E_OUTOFMEMORY_;
                    pb->a.clear();
                    pb->b.clear();
                    HRESULT phr = INET_E_DEFAULT_ACTION_;
                    { tt::AppCall app; phr = pinfo->ParseUrl(gu.w(), ParseAction, dwFlags,
                                                             pwzResult, cchResult, pcchResult, 0); }
                    if (phr != INET_E_DEFAULT_ACTION_) return phr;
                }
            }
        }
    }

    std::u16string &out = pb->out;
    switch (ParseAction) {
    case 1: /* PARSE_CANONICALIZE */
        if (!iuri_get_str(pIUri, Uri_PROPERTY_ABSOLUTE_URI_, out)) iuri_get_str(pIUri, Uri_PROPERTY_DISPLAY_URI_, out);
        if (!(dwFlags & URL_DONT_SIMPLIFY_) && !out.empty()) {
            ParsedUri pu;
            if (parse_uri(out, Uri_CREATE_CANONICALIZE_, pu) == S_OK &&
                pu.has(Uri_PROPERTY_ABSOLUTE_URI_) && !pu.str[Uri_PROPERTY_ABSOLUTE_URI_].empty())
                out = std::move(pu.str[Uri_PROPERTY_ABSOLUTE_URI_]);
        }
        if ((dwFlags & URL_UNESCAPE_) && !(from_parse_iuri && (dwFlags & URL_ESCAPE_UNSAFE_)))
            out = percent_decode_str(out, !(dwFlags & URL_DONT_ESCAPE_EXTRA_INFO_));
        if (dwFlags & URL_ESCAPE_PERCENT_) {
            std::u16string ep;
            ep.reserve(out.size());
            for (char16_t c : out) {
                if (c == '%') ep += u"%25";
                else ep.push_back(c);
            }
            out = std::move(ep);
        }
        if (dwFlags & URL_ESCAPE_UNSAFE_) {
            if (from_parse_iuri) {
                /* Win11 CoInternetParseIUri(PARSE_CANONICALIZE, URL_ESCAPE_UNSAFE) encodes unsafe chars except space. */
                out = tt_pct_encode_pred(out, [](char16_t c) {
                    return c < 0x20 || c == 0x7F || c == '<' || c == '>' || c == '"' ||
                           c == '{' || c == '}' || c == '|' || c == '^' || c == '`';
                }, (dwFlags & URL_DONT_ESCAPE_EXTRA_INFO_) != 0);
            } else {
                out = percent_encode_str(out, false, !(dwFlags & URL_DONT_ESCAPE_EXTRA_INFO_));
            }
        } else if (dwFlags & URL_ESCAPE_SPACES_ONLY_) {
            out = percent_encode_str(out, true, !(dwFlags & URL_DONT_ESCAPE_EXTRA_INFO_));
        }
        break;
    case 2: /* PARSE_FRIENDLY */
        if (!iuri_get_str(pIUri, Uri_PROPERTY_DISPLAY_URI_, out)) iuri_get_str(pIUri, Uri_PROPERTY_RAW_URI_, out);
        break;
    case 3: /* PARSE_SECURITY_URL */ {
        if (!iuri_get_str(pIUri, Uri_PROPERTY_SCHEME_NAME_, pb->a)) return E_FAIL_;
        pb->b = tt_u16_ascii_lower(pb->a);
        if (pb->b != u"res" && pb->b != u"about" && pb->b != u"mk" && pb->b != u"its" && pb->b != u"mhtml")
            return E_FAIL_;
        IUri_ *sec = nullptr;
        HRESULT hr = tt_CoInternetGetSecurityUrlEx(pIUri, &sec, 1 /* PSU_DEFAULT */, 0);
        if (FAILED(hr) || !sec) return FAILED(hr) ? hr : E_FAIL_;
        tt::CallRefs refs;
        refs.hold(sec, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        if (!iuri_get_str(sec, Uri_PROPERTY_ABSOLUTE_URI_, out)) iuri_get_str(sec, Uri_PROPERTY_DISPLAY_URI_, out);
        break;
    }
    case 4: /* PARSE_ROOTDOCUMENT */ {
        DWORD sid = URL_SCHEME_UNKNOWN_;
        { tt::AppCall app; pIUri->GetScheme(&sid); }
        if ((sid != URL_SCHEME_HTTP_ && sid != URL_SCHEME_HTTPS_ && sid != URL_SCHEME_FTP_ && sid != URL_SCHEME_GOPHER_) ||
            !iuri_get_str(pIUri, Uri_PROPERTY_SCHEME_NAME_, pb->a) || !iuri_get_str(pIUri, Uri_PROPERTY_AUTHORITY_, pb->b)) {
            if (from_parse_iuri) { out.clear(); break; }
            return E_FAIL_;
        }
        out = pb->a + u"://" + pb->b + u"/";
        break;
    }
    case 5: /* PARSE_DOCUMENT */ {
        if (from_parse_iuri) {
            DWORD sid = URL_SCHEME_UNKNOWN_;
            { tt::AppCall app; pIUri->GetScheme(&sid); }
            if ((sid != URL_SCHEME_HTTP_ && sid != URL_SCHEME_HTTPS_ && sid != URL_SCHEME_FTP_ && sid != URL_SCHEME_GOPHER_) ||
                !iuri_get_str(pIUri, Uri_PROPERTY_AUTHORITY_, pb->a)) {
                out.clear();
                break;
            }
        }
        if (!iuri_get_str(pIUri, Uri_PROPERTY_ABSOLUTE_URI_, out) &&
            !iuri_get_str(pIUri, Uri_PROPERTY_DISPLAY_URI_, out))
            return E_FAIL_;
        size_t hash = out.find('#');
        if (hash != std::u16string::npos) out.resize(hash);
        break;
    }
    case 6:  /* PARSE_ANCHOR */
    case 16: /* PARSE_LOCATION */
        iuri_get_str(pIUri, Uri_PROPERTY_FRAGMENT_, out);
        break;
    case 7:  /* PARSE_ENCODE_IS_UNESCAPE */
    case 19: /* PARSE_UNESCAPE */
        if (!iuri_get_str(pIUri, Uri_PROPERTY_RAW_URI_, out)) iuri_get_str(pIUri, Uri_PROPERTY_DISPLAY_URI_, out);
        out = percent_decode_str(out, !(dwFlags & URL_DONT_ESCAPE_EXTRA_INFO_));
        break;
    case 8:  /* PARSE_DECODE_IS_ESCAPE */
    case 18: /* PARSE_ESCAPE */
        if (!iuri_get_str(pIUri, Uri_PROPERTY_RAW_URI_, out)) iuri_get_str(pIUri, Uri_PROPERTY_DISPLAY_URI_, out);
        out = percent_encode_str(out, (dwFlags & URL_ESCAPE_SPACES_ONLY_) != 0, !(dwFlags & URL_DONT_ESCAPE_EXTRA_INFO_));
        break;
    case 9: /* PARSE_PATH_FROM_URL */ {
        DWORD scheme = URL_SCHEME_UNKNOWN_;
        { tt::AppCall app; pIUri->GetScheme(&scheme); }
        if (scheme != URL_SCHEME_FILE_) return E_INVALIDARG_;
        iuri_get_str(pIUri, Uri_PROPERTY_HOST_, pb->a);
        iuri_get_str(pIUri, Uri_PROPERTY_PATH_, pb->b);
        out = file_uri_to_dos_path(pb->a, pb->b);
        break;
    }
    case 10: /* PARSE_URL_FROM_PATH */
        if (!iuri_get_str(pIUri, Uri_PROPERTY_ABSOLUTE_URI_, out)) {
            if (from_parse_iuri) out.clear();
            else return E_FAIL_;
        }
        break;
    case 11: /* PARSE_MIME */ {
        if (!iuri_get_str(pIUri, Uri_PROPERTY_ABSOLUTE_URI_, pb->a)) iuri_get_str(pIUri, Uri_PROPERTY_RAW_URI_, pb->a);
        WCHAR *mime = nullptr;
        HRESULT hr = tt_FindMimeFromData(nullptr, (const WCHAR *)pb->a.c_str(), nullptr, 0, nullptr, 0, &mime, 0);
        if (FAILED(hr) || !mime) return E_FAIL_;
        out.assign((const char16_t *)mime, tt_wcslen(mime));
        tt_CoTaskMemFree(mime);
        break;
    }
    case 12: /* PARSE_SERVER */
        if (from_parse_iuri) return E_FAIL_;
        [[fallthrough]];
    case 14: /* PARSE_SITE */ {
        DWORD sid = URL_SCHEME_UNKNOWN_;
        { tt::AppCall app; pIUri->GetScheme(&sid); }
        if (!iuri_get_str(pIUri, Uri_PROPERTY_HOST_, out)) {
            if (sid == URL_SCHEME_FILE_ || from_parse_iuri) out.clear();
            else return E_FAIL_;
        }
        break;
    }
    case 15: /* PARSE_DOMAIN */ {
        if (from_parse_iuri) {
            if (!iuri_get_str(pIUri, Uri_PROPERTY_DOMAIN_, out)) out.clear();
            break;
        }
        DWORD sid = URL_SCHEME_UNKNOWN_;
        { tt::AppCall app; pIUri->GetScheme(&sid); }
        if (!iuri_get_str(pIUri, Uri_PROPERTY_HOST_, out)) {
            if (sid == URL_SCHEME_FILE_) out.clear();
            else return E_FAIL_;
        }
        break;
    }
    case 13: /* PARSE_SCHEMA */
        if (!iuri_get_str(pIUri, Uri_PROPERTY_SCHEME_NAME_, out)) out.clear();
        break;
    case 17: /* PARSE_SECURITY_DOMAIN */ {
        if (from_parse_iuri) return E_FAIL_;
        if (!iuri_get_str(pIUri, Uri_PROPERTY_SCHEME_NAME_, pb->a)) return E_FAIL_;
        if (iuri_get_str(pIUri, Uri_PROPERTY_HOST_, pb->b) && !pb->b.empty())
            out = pb->a + u"://" + pb->b;
        else
            out = pb->a + u":";
        break;
    }
    default:
        return INET_E_DEFAULT_ACTION_;
    }

    if (out.size() >= (size_t)UINT32_MAX) return E_OUTOFMEMORY_;
    DWORD len = (DWORD)out.size();
    if (!pwzResult || cchResult <= len) {
        if (from_parse_iuri && ParseAction == 1 && (dwFlags & URL_UNESCAPE_) && !(dwFlags & URL_ESCAPE_UNSAFE_) && pwzResult && cchResult > 0) {
            if (!tt_poke(pcchResult, (DWORD)0)) return E_POINTER;
            return S_OK;
        }
        if (!tt_poke(pcchResult, len)) return E_POINTER;
        return STRSAFE_E_INSUFFICIENT_BUFFER_;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)(len + 1), sizeof(WCHAR), &bytes)) return E_OUTOFMEMORY_;
    WCHAR nul = 0;
    if ((len > 0 && !tt_poke_copy(pwzResult, out.data(), len * sizeof(WCHAR))) ||
        !tt_poke_copy(pwzResult + len, &nul, sizeof nul) || !tt_poke(pcchResult, len))
        return E_POINTER;
    return S_OK;
}

/* CoInternetParseIUri has no size query: a NULL or empty buffer is E_INVALIDARG for every action (Win11 26100);
 * CoInternetParseUrl, which shares the body, keeps its own */
static WINAPI HRESULT tt_CoInternetParseIUri(IUri_ *pIUri, DWORD ParseAction, DWORD dwFlags, WCHAR *pwzResult,
                                             DWORD cchResult, DWORD *pcchResult, ULONG_PTR dwReserved)
{
    if (pcchResult && (!pwzResult || !cchResult) && tt_mem_writable(pcchResult, sizeof(DWORD))) {
        if (!tt::com_poke_u32_ms(pcchResult, 0u)) return E_POINTER;
        return E_INVALIDARG_;
    }
    return parse_iuri(pIUri, ParseAction, dwFlags, pwzResult, cchResult, pcchResult, dwReserved, true);
}

static WINAPI HRESULT tt_CoInternetParseUrl(const WCHAR *pwzUrl, DWORD ParseAction, DWORD dwFlags, WCHAR *pszResult,
                                            DWORD cchResult, DWORD *pcchResult, DWORD dwReserved)
{
    (void)dwReserved;
    if (!pwzUrl || !pszResult || !pcchResult) return E_INVALIDARG_;
    if (!tt_mem_writable(pcchResult, sizeof(DWORD))) return E_POINTER;
    struct ParseUrlBufs { std::u16string raw, sc; };
    tt::Box<ParseUrlBufs> pub;
    if (!pub) return E_OUTOFMEMORY_;
    std::u16string &raw = pub->raw;
    if (!read_guest_wstr(pwzUrl, raw)) return E_INVALIDARG_;

    /* Consult registered pluggable protocol IInternetProtocolInfo::ParseUrl first */
    {
        size_t col = raw.find(u':');
        if (col != std::u16string::npos && col > 0) {
            pub->sc = raw.substr(0, col);
            if (IInternetProtocolInfo_um *pinfo = find_protocol_info(pub->sc)) {
                tt::CallRefs refs;
                refs.hold(pinfo, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                if (tt_probe_com_slots(pinfo, { 3 }, false)) {
                    GuestBuf graw;
                    if (!graw.set_w(raw)) return E_OUTOFMEMORY_;
                    pub->sc.clear();
                    HRESULT phr = INET_E_DEFAULT_ACTION_;
                    { tt::AppCall app; phr = pinfo->ParseUrl(graw.w(), ParseAction, dwFlags,
                                                             pszResult, cchResult, pcchResult, dwReserved); }
                    if (phr != INET_E_DEFAULT_ACTION_ && phr != E_NOTIMPL) return phr;
                }
            }
        }
    }

    /* Win11 CoInternetParseUrl returns E_FAIL for PARSE_FRIENDLY/DOCUMENT/ANCHOR (supported by CoInternetParseIUri). */
    if (ParseAction == 2 || ParseAction == 5 || ParseAction == 6) {
        if (!tt_poke(pcchResult, (DWORD)0)) return E_POINTER;
        return E_FAIL_;
    }

    if (ParseAction == 7 || ParseAction == 19) {
        return copy_wstr_result(percent_decode_str(raw, !(dwFlags & URL_DONT_ESCAPE_EXTRA_INFO_)), pszResult, cchResult, pcchResult);
    }
    if (ParseAction == 8 || ParseAction == 18) {
        return copy_wstr_result(percent_encode_str(raw, (dwFlags & URL_ESCAPE_SPACES_ONLY_) != 0, !(dwFlags & URL_DONT_ESCAPE_EXTRA_INFO_)),
                                pszResult, cchResult, pcchResult);
    }

    if (ParseAction == 15 /* PARSE_DOMAIN */) {
        /* Win11 CoInternetParseUrl(PARSE_DOMAIN) preserves original host case while accepting '\' after host when dwFlags == 0. */
        ParsedUri pu;
        unsigned hints = (dwFlags & URL_DONT_SIMPLIFY_) ? 0u : PARSE_URI_ALLOW_BS_AUTH_;
        HRESULT hr = parse_uri(raw, Uri_CREATE_NO_CANONICALIZE_ | Uri_CREATE_ALLOW_RELATIVE_, pu, hints);
        if (FAILED(hr)) return hr;
        if (pu.has(Uri_PROPERTY_HOST_))
            return copy_wstr_result(pu.str[Uri_PROPERTY_HOST_], pszResult, cchResult, pcchResult);
        if (pu.has(Uri_PROPERTY_SCHEME_) && pu.dw[Uri_PROPERTY_SCHEME_ - 15] == URL_SCHEME_FILE_)
            return copy_wstr_result(std::u16string{}, pszResult, cchResult, pcchResult);
        if (!tt_poke(pcchResult, (DWORD)0)) return E_POINTER;
        return E_FAIL_;
    }

    if (ParseAction == 10 /* PARSE_URL_FROM_PATH */) {
        auto fn = TT_BUILTIN_FN("shlwapi", UrlCreateFromPathW, HRESULT, const WCHAR *, WCHAR *, DWORD *, DWORD);
        if (!fn) return E_FAIL_;
        size_t cap = 0;
        if (!tt::checked_mul(raw.size(), (size_t)3, &cap) || cap > (size_t)UINT32_MAX - 64) return E_OUTOFMEMORY_;
        cap += 32;
        if (cap < 64) cap = 64;
        std::vector<WCHAR> tmp;
        if (!tt::try_vec_grow(tmp, cap)) return E_OUTOFMEMORY_;
        tmp.resize(cap);
        DWORD n = (DWORD)tmp.size();
        DWORD saved_gle = tt_get_last_error();
        HRESULT hr = fn((const WCHAR *)raw.c_str(), tmp.data(), &n, 0);
        if (hr == E_POINTER && n > tmp.size()) {
            if (n >= UINT32_MAX || !tt::try_vec_grow(tmp, (size_t)n + 1)) {
                tt_set_last_error(saved_gle);
                return E_OUTOFMEMORY_;
            }
            tmp.resize((size_t)n + 1);
            n = (DWORD)tmp.size();
            hr = fn((const WCHAR *)raw.c_str(), tmp.data(), &n, 0);
        }
        tt_set_last_error(saved_gle);
        if (FAILED(hr)) return hr;
        std::u16string res;
        if (!tt::try_str_reset_resize(res, n)) return E_OUTOFMEMORY_;
        if (n) memcpy(res.data(), tmp.data(), (size_t)n * sizeof(WCHAR));
        HRESULT chr = copy_wstr_result(res, pszResult, cchResult, pcchResult);
        return FAILED(chr) ? chr : hr;
    }

    DWORD cflags = (dwFlags & URL_DONT_SIMPLIFY_) ? Uri_CREATE_NO_CANONICALIZE_ : Uri_CREATE_CANONICALIZE_;
    cflags |= Uri_CREATE_ALLOW_RELATIVE_;

    IUri_ *uri = nullptr;
    DWORD saved_gle = tt_get_last_error();
    HRESULT hr = tt_CreateUri((const WCHAR *)raw.c_str(), cflags, 0, &uri);
    if (FAILED(hr) || !uri) { tt_set_last_error(saved_gle); return FAILED(hr) ? hr : E_FAIL_; }
    if (ParseAction == 4 /* PARSE_ROOTDOCUMENT */) {
        /* Win11 CoInternetParseUrl(PARSE_ROOTDOCUMENT) emits scheme://host without :port or userinfo (unlike CoInternetParseIUri). */
        std::u16string scheme, host;
        DWORD sid = URL_SCHEME_UNKNOWN_, ht = Uri_HOST_UNKNOWN_;
        uri->GetScheme(&sid);
        if ((sid != URL_SCHEME_HTTP_ && sid != URL_SCHEME_HTTPS_ && sid != URL_SCHEME_FTP_ && sid != URL_SCHEME_GOPHER_) ||
            !iuri_get_str(uri, Uri_PROPERTY_SCHEME_NAME_, scheme) || !iuri_get_str(uri, Uri_PROPERTY_HOST_, host) || host.empty()) {
            hr = E_FAIL_;
        } else {
            uri->GetHostType(&ht);
            std::u16string out = (ht == Uri_HOST_IPV6_ && host.front() != u'[')
                                     ? (scheme + u"://[" + host + u"]")
                                     : (scheme + u"://" + host);
            hr = copy_wstr_result(out, pszResult, cchResult, pcchResult);
        }
        uri->Release();
        tt_set_last_error(saved_gle);
        return hr;
    }
    hr = parse_iuri(uri, ParseAction, dwFlags, pszResult, cchResult, pcchResult, 0);
    uri->Release();
    if (hr == INET_E_DEFAULT_ACTION_) { tt_set_last_error(saved_gle); return E_FAIL_; }
    if (hr == STRSAFE_E_INSUFFICIENT_BUFFER_) {
        DWORD cur = 0;
        if (tt_peek_copy(&cur, pcchResult, sizeof cur) && cur < UINT32_MAX)
            (void)tt::com_poke_u32_ms(pcchResult, cur + 1u);
        tt_set_last_error(saved_gle);
        return E_POINTER;
    }
    tt_set_last_error(saved_gle);
    return hr;
}

static WINAPI HRESULT tt_CoInternetCombineIUri(IUri_ *pBaseUri, IUri_ *pRelativeUri, DWORD dwCombineFlags,
                                               IUri_ **ppCombinedUri, ULONG_PTR dwReserved)
{
    if (!pBaseUri || !pRelativeUri || dwReserved != 0) {
        if (ppCombinedUri && tt_mem_writable(ppCombinedUri, sizeof(IUri_ *))) (void)tt::com_clear(ppCombinedUri);
        return E_INVALIDARG_;
    }
    if (!ppCombinedUri || !tt::com_clear(ppCombinedUri)) return E_INVALIDARG_;
    return combine_uris_impl(pBaseUri, pRelativeUri, dwCombineFlags, ppCombinedUri);
}

static WINAPI HRESULT tt_CoInternetCombineUrlEx(IUri_ *pBaseUri, const WCHAR *pwzRelativeUrl, DWORD dwCombineFlags,
                                                IUri_ **ppCombinedUri, ULONG_PTR dwReserved)
{
    if (!ppCombinedUri) return E_POINTER;
    if (!tt::com_clear(ppCombinedUri)) return E_POINTER;
    if (!pwzRelativeUrl) return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
    if (!pBaseUri || dwReserved != 0) return E_INVALIDARG_;
    IUri_ *rel = nullptr;
    DWORD rflags = Uri_CREATE_ALLOW_RELATIVE_ | Uri_CREATE_ALLOW_IMPLICIT_FILE_SCHEME_ |
                   ((dwCombineFlags & URL_DONT_SIMPLIFY_) ? Uri_CREATE_NO_CANONICALIZE_ : Uri_CREATE_CANONICALIZE_) |
                   ((dwCombineFlags & URL_DONT_ESCAPE_EXTRA_INFO_) ? Uri_CREATE_NO_DECODE_EXTRA_INFO_ : 0u);
    HRESULT hr = tt_CreateUri(pwzRelativeUrl, rflags, 0, &rel);
    if (FAILED(hr) || !rel) return FAILED(hr) ? hr : E_FAIL_;
    hr = combine_uris_impl(pBaseUri, rel, dwCombineFlags, ppCombinedUri);
    rel->Release();
    return hr;
}

static WINAPI HRESULT tt_CoInternetCombineUrl(const WCHAR *pwzBaseUrl, const WCHAR *pwzRelativeUrl, DWORD dwCombineFlags,
                                              WCHAR *pszResult, DWORD cchResult, DWORD *pcchResult, DWORD dwReserved)
{
    (void)dwReserved;
    tt_set_last_error(ERROR_FILE_NOT_FOUND);
    if (!pwzBaseUrl || !pwzRelativeUrl || !pcchResult) return E_INVALIDARG_;
    if (!tt_mem_writable(pcchResult, sizeof(DWORD))) return E_POINTER;
    IUri_ *base = nullptr, *comb = nullptr;
    DWORD bflags = Uri_CREATE_ALLOW_IMPLICIT_FILE_SCHEME_ | Uri_CREATE_ALLOW_RELATIVE_ |
                   ((dwCombineFlags & URL_DONT_SIMPLIFY_) ? Uri_CREATE_NO_CANONICALIZE_ : Uri_CREATE_CANONICALIZE_);
    HRESULT hr = tt_CreateUri(pwzBaseUrl, bflags, 0, &base);
    if (FAILED(hr) || !base) return FAILED(hr) ? hr : E_FAIL_;
    hr = tt_CoInternetCombineUrlEx(base, pwzRelativeUrl, dwCombineFlags, &comb, 0);
    base->Release();
    if (FAILED(hr) || !comb) return FAILED(hr) ? hr : E_FAIL_;
    std::u16string res;
    if (!iuri_get_str(comb, Uri_PROPERTY_ABSOLUTE_URI_, res)) iuri_get_str(comb, Uri_PROPERTY_DISPLAY_URI_, res);
    comb->Release();
    hr = copy_wstr_result(res, pszResult, cchResult, pcchResult);
    return (hr == HRESULT_INSUF_BUF_ || hr == STRSAFE_E_INSUFFICIENT_BUFFER_) ? E_POINTER : hr;
}

static WINAPI HRESULT tt_CoInternetCompareUrl(const WCHAR *pwzUrl1, const WCHAR *pwzUrl2, DWORD dwFlags)
{
    if (!pwzUrl1 || !pwzUrl2) return E_INVALIDARG_;
    std::u16string s1, s2;
    if (!read_guest_wstr(pwzUrl1, s1) || !read_guest_wstr(pwzUrl2, s2)) return E_INVALIDARG_;
    bool eq = (dwFlags & 0x1u /* NORM_IGNORECASE */) ? (tt_u16_ascii_lower(s1) == tt_u16_ascii_lower(s2)) : (s1 == s2);
    return eq ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_CoInternetGetProtocolFlags(const WCHAR *pwzUrl, DWORD *pdwFlags, DWORD dwReserved)
{
    (void)pwzUrl; (void)pdwFlags; (void)dwReserved;
    /* Win11 26100 & MSDN: CoInternetGetProtocolFlags is unimplemented and returns E_NOTIMPL without touching *pdwFlags. */
    return E_NOTIMPL;
}

static WINAPI HRESULT tt_CoInternetQueryInfo(const WCHAR *pwzUrl, DWORD QueryOptions, DWORD dwQueryFlags,
                                             void *pvBuffer, DWORD cbBuffer, DWORD *pcbBuffer, DWORD dwReserved)
{
    (void)dwQueryFlags;
    if (!pwzUrl) return E_INVALIDARG_;
    if (dwReserved != 0) return E_FAIL_;
    if (pcbBuffer && !tt_mem_writable(pcbBuffer, sizeof(DWORD))) return E_POINTER;
    std::u16string raw;
    if (!read_guest_wstr(pwzUrl, raw)) return E_INVALIDARG_;

    std::string scheme, host;
    DWORD zone = URLZONE_INTERNET_;
    parse_url_parts((const WCHAR *)raw.c_str(), &scheme, &host, &zone);

    auto write_dw = [&](DWORD val) -> HRESULT {
        DWORD need = sizeof(DWORD);
        if (pcbBuffer && !tt::com_poke_u32_ms(pcbBuffer, need)) return E_POINTER;
        if (!pvBuffer || cbBuffer < need) return E_FAIL_;   /* Windows: E_FAIL, not ERROR_INSUFFICIENT_BUFFER */
        if (!tt_poke_copy(pvBuffer, &val, sizeof val)) return E_POINTER;
        return S_OK;
    };

    switch (QueryOptions) {
    case 4: /* QUERY_CONTENT_TYPE */ {
        WCHAR *mime = nullptr;
        HRESULT hr = tt_FindMimeFromData(nullptr, (const WCHAR *)raw.c_str(), nullptr, 0, nullptr, 0, &mime, 0);
        if (FAILED(hr) || !mime) return E_FAIL_;
        DWORD bytes = (DWORD)((tt_wcslen(mime) + 1) * sizeof(WCHAR));
        if (pcbBuffer && !tt::com_poke_u32_ms(pcbBuffer, bytes)) { tt_CoTaskMemFree(mime); return E_POINTER; }
        if (!pvBuffer || cbBuffer < bytes) { tt_CoTaskMemFree(mime); return HRESULT_INSUF_BUF_; }
        if (!tt_poke_copy(pvBuffer, mime, bytes)) { tt_CoTaskMemFree(mime); return E_POINTER; }
        tt_CoTaskMemFree(mime);
        return S_OK;
    }
    case 6:  /* QUERY_RECOMBINE */
        return write_dw(1);
    case 7:  /* QUERY_CAN_NAVIGATE */
        return write_dw((scheme == "http" || scheme == "https" || scheme == "ftp" ||
                         scheme == "file" || scheme == "about" || scheme == "res") ? 1 : 0);
    case 8:  /* QUERY_USES_NETWORK */
        return write_dw((scheme == "http" || scheme == "https" || scheme == "ftp" ||
                         scheme == "gopher" || scheme == "nntp" || scheme == "snews" || scheme == "telnet") ? 1 : 0);
    case 9:  /* QUERY_IS_CACHED */
    case 10: /* QUERY_IS_INSTALLEDENTRY */
    case 11: /* QUERY_IS_CACHED_OR_MAPPED */
        return write_dw(0);
    case 12: /* QUERY_USES_CACHE */
        return write_dw((scheme == "http" || scheme == "https" || scheme == "ftp") ? 1 : 0);
    case 13: /* QUERY_IS_SECURE */
        return write_dw((scheme == "https" || scheme == "snews") ? 1 : 0);
    case 14: /* QUERY_IS_SAFE */
        return write_dw((scheme == "http" || scheme == "https" || scheme == "ftp" ||
                         scheme == "file" || scheme == "about") ? 1 : 0);
    case 15: /* QUERY_USES_HISTORYFOLDER */
        return write_dw((scheme == "http" || scheme == "https" || scheme == "ftp" || scheme == "file") ? 1 : 0);
    case 16: /* QUERY_IS_CACHED_AND_USABLE_OFFLINE */
        return write_dw(scheme == "file" ? 1 : 0);
    default:
        return scheme.empty() ? E_FAIL_ : INET_E_QUERYOPTION_UNKNOWN_;
    }
}

static WINAPI HRESULT tt_CoInternetGetSecurityUrlEx(IUri_ *pUri, IUri_ **ppSecUri, DWORD psuAction, ULONG_PTR dwReserved)
{
    if (!pUri || !ppSecUri || dwReserved != 0)
        return E_INVALIDARG_;
    if (psuAction != 1 /* PSU_DEFAULT */ && psuAction != 2 /* PSU_SECURITY_URL_ONLY */) {
        if (tt_mem_writable(ppSecUri, sizeof(IUri_ *))) (void)tt::com_clear(ppSecUri);
        return E_NOTIMPL;
    }
    if (!tt::com_clear(ppSecUri)) return E_INVALIDARG_;
    if (!tt_probe_com_slots(pUri, { 3, 6, 23 }, false)) return E_INVALIDARG_;

    struct SecUrlBufs { std::u16string scheme, host, path, query, raw, userinfo, resolved; };
    tt::Box<SecUrlBufs> sb;
    if (!sb) return E_OUTOFMEMORY_;
    std::u16string &scheme = sb->scheme, &host = sb->host, &path = sb->path,
                   &query = sb->query, &raw = sb->raw, &userinfo = sb->userinfo;
    bool has_scheme = iuri_get_str(pUri, Uri_PROPERTY_SCHEME_NAME_, scheme);
    bool has_host = iuri_get_str(pUri, Uri_PROPERTY_HOST_, host);
    iuri_get_str(pUri, Uri_PROPERTY_PATH_, path);
    iuri_get_str(pUri, Uri_PROPERTY_QUERY_, query);
    if (!iuri_get_str(pUri, Uri_PROPERTY_ABSOLUTE_URI_, raw) &&
        !iuri_get_str(pUri, Uri_PROPERTY_DISPLAY_URI_, raw))
        iuri_get_str(pUri, Uri_PROPERTY_RAW_URI_, raw);
    bool has_userinfo = iuri_get_str(pUri, Uri_PROPERTY_USER_INFO_, userinfo);

    if (!has_scheme) {
        /* Relative URI -> "*:" + raw URI (Win11 26100) */
        if (raw.empty()) return INET_E_INVALID_URL_;
        std::u16string sec = u"*:" + raw;
        return tt_CreateUri((const WCHAR *)sec.c_str(), Uri_CREATE_CANONICALIZE_, 0, ppSecUri);
    }

    /* Check pluggable protocol IInternetProtocolInfo::ParseUrl(PARSE_SECURITY_URL / PARSE_SECURITY_DOMAIN) */
    if (resolve_pluggable_security_url(raw, psuAction, sb->resolved)) {
        return tt_CreateUri((const WCHAR *)sb->resolved.c_str(), Uri_CREATE_CANONICALIZE_, 0, ppSecUri);
    }

    DWORD sid = scheme_id_from_name(tt_u16_ascii_lower(scheme));
    if (sid == URL_SCHEME_FILE_ && !has_host) {
        /* Relative file: URI without host or root/drive (e.g. "file:some file.jpg") -> E_INVALIDARG */
        bool has_drive = path.size() >= 2 &&
                         ((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) &&
                         (path[1] == ':' || path[1] == '|');
        if (path.empty() || (path[0] != '/' && path[0] != '\\' && !has_drive))
            return E_INVALIDARG_;
    }

    BOOL has_port = FALSE;
    DWORD port = 0, def_port = 0;
    { tt::AppCall app; pUri->HasProperty(Uri_PROPERTY_PORT_, &has_port); }
    if (has_port) { tt::AppCall app; pUri->GetPort(&port); }
    bool has_def_port = default_port_for_scheme(sid, &def_port);

    std::u16string sec = scheme + u":";
    if (has_host || sid == URL_SCHEME_FILE_) {
        sec += u"//";
        if (sid == URL_SCHEME_UNKNOWN_ && has_userinfo && !userinfo.empty()) {
            sec += userinfo;
            sec.push_back('@');
        }
        sec += host;
        if (has_port && has_host && (!has_def_port || port != def_port)) {
            sec.push_back(':');
            sec += tt_ascii_to_u16(std::to_string(port).c_str());
        }
    }
    if (sid == URL_SCHEME_FILE_) {
        path = normalize_file_uri_path(host, path);
    }
    sec += path + query;
    return tt_CreateUri((const WCHAR *)sec.c_str(), Uri_CREATE_CANONICALIZE_, 0, ppSecUri);
}

static WINAPI HRESULT tt_CoInternetGetSecurityUrl(const WCHAR *pwszUrl, WCHAR **ppwszSecUrl, DWORD psuAction, DWORD dwReserved)
{
    (void)dwReserved;
    if (!ppwszSecUrl || !tt::com_clear(ppwszSecUrl)) return E_INVALIDARG_;
    if (!pwszUrl || (psuAction != 1 && psuAction != 2)) return E_INVALIDARG_;
    struct SecStrBufs { std::u16string raw, resolved; };
    tt::Box<SecStrBufs> sb;
    if (!sb) return E_OUTOFMEMORY_;
    std::u16string &raw = sb->raw;
    if (!read_guest_wstr(pwszUrl, raw)) return E_INVALIDARG_;

    if (resolve_pluggable_security_url(raw, psuAction, sb->resolved))
        return dup_co_wstr((const WCHAR *)sb->resolved.c_str(), ppwszSecUrl);

    IUri_ *uri = nullptr;
    HRESULT hr = tt_CreateUri((const WCHAR *)raw.c_str(), Uri_CREATE_CANONICALIZE_ | Uri_CREATE_ALLOW_RELATIVE_, 0, &uri);
    if (FAILED(hr) || !uri) return dup_co_wstr((const WCHAR *)raw.c_str(), ppwszSecUrl);
    std::u16string scheme, host;
    bool has_scheme = iuri_get_str(uri, Uri_PROPERTY_SCHEME_NAME_, scheme);
    bool has_host = iuri_get_str(uri, Uri_PROPERTY_HOST_, host);
    DWORD sid = URL_SCHEME_UNKNOWN_;
    uri->GetScheme(&sid);
    uri->Release();
    if (psuAction == 1 /* PSU_DEFAULT */ && has_scheme && has_host && !host.empty() &&
        host.find('*') == std::u16string::npos &&
        (sid == URL_SCHEME_HTTP_ || sid == URL_SCHEME_HTTPS_ || sid == URL_SCHEME_FTP_ || sid == URL_SCHEME_GOPHER_)) {
        std::u16string out = scheme + u":" + host;
        return dup_co_wstr((const WCHAR *)out.c_str(), ppwszSecUrl);
    }
    return dup_co_wstr((const WCHAR *)raw.c_str(), ppwszSecUrl);
}

static WINAPI HRESULT tt_CompareSecurityIds(BYTE *pbSecurityId1, DWORD dwLen1, BYTE *pbSecurityId2, DWORD dwLen2, DWORD dwReserved)
{
    if (!pbSecurityId1 || !pbSecurityId2 || dwLen1 == 0 || dwLen2 == 0 || dwReserved != 0) return E_INVALIDARG_;
    if (!tt_mem_readable(pbSecurityId1, dwLen1)) return E_POINTER;
    if (!tt_mem_readable(pbSecurityId2, dwLen2)) return E_POINTER;
    if (dwLen1 != dwLen2) return S_FALSE;
    return memcmp(pbSecurityId1, pbSecurityId2, dwLen1) == 0 ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_CoInternetSetFeatureEnabled(DWORD FeatureEntry, DWORD dwFlags, BOOL fEnable)
{
    if (FeatureEntry >= FEATURE_ENTRY_COUNT_) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return E_FAIL_; }
    if (dwFlags == 0) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return S_OK; }
    uint8_t state = fEnable ? 2 : 1;
    bool handled = false;
    if (dwFlags & SET_FEATURE_ON_PROCESS_) {
        pthread_mutex_lock(&g_feat_lock);
        g_proc_features[FeatureEntry] = state;
        pthread_mutex_unlock(&g_feat_lock);
        handled = true;
    }
    if (dwFlags & SET_FEATURE_ON_THREAD_) {
        g_tls_features.thread_val[FeatureEntry] = state;
        handled = true;
    }
    if (dwFlags & SET_FEATURE_ON_THREAD_LOCALMACHINE_) { g_tls_features.zone_val[0][FeatureEntry] = state; handled = true; }
    if (dwFlags & SET_FEATURE_ON_THREAD_INTRANET_)     { g_tls_features.zone_val[1][FeatureEntry] = state; handled = true; }
    if (dwFlags & SET_FEATURE_ON_THREAD_TRUSTED_)      { g_tls_features.zone_val[2][FeatureEntry] = state; handled = true; }
    if (dwFlags & SET_FEATURE_ON_THREAD_INTERNET_)     { g_tls_features.zone_val[3][FeatureEntry] = state; handled = true; }
    if (dwFlags & SET_FEATURE_ON_THREAD_RESTRICTED_)   { g_tls_features.zone_val[4][FeatureEntry] = state; handled = true; }
    if (dwFlags & SET_FEATURE_IN_REGISTRY_) handled = true;
    if (!handled) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return E_FAIL_; }
    tt_set_last_error((dwFlags & (SET_FEATURE_ON_THREAD_ | SET_FEATURE_ON_THREAD_LOCALMACHINE_)) ? 0 : ERROR_FILE_NOT_FOUND);
    return S_OK;
}

static WINAPI HRESULT tt_CoInternetIsFeatureEnabled(DWORD FeatureEntry, DWORD dwFlags)
{
    if (FeatureEntry >= FEATURE_ENTRY_COUNT_) return E_FAIL_;
    if (dwFlags & GET_FEATURE_FROM_THREAD_LOCALMACHINE_) {
        uint8_t s = g_tls_features.zone_val[0][FeatureEntry];
        if (s) return s == 2 ? S_OK : S_FALSE;
    }
    if (dwFlags & GET_FEATURE_FROM_THREAD_INTRANET_) {
        uint8_t s = g_tls_features.zone_val[1][FeatureEntry];
        if (s) return s == 2 ? S_OK : S_FALSE;
    }
    if (dwFlags & GET_FEATURE_FROM_THREAD_TRUSTED_) {
        uint8_t s = g_tls_features.zone_val[2][FeatureEntry];
        if (s) return s == 2 ? S_OK : S_FALSE;
    }
    if (dwFlags & GET_FEATURE_FROM_THREAD_INTERNET_) {
        uint8_t s = g_tls_features.zone_val[3][FeatureEntry];
        if (s) return s == 2 ? S_OK : S_FALSE;
    }
    if (dwFlags & GET_FEATURE_FROM_THREAD_RESTRICTED_) {
        uint8_t s = g_tls_features.zone_val[4][FeatureEntry];
        if (s) return s == 2 ? S_OK : S_FALSE;
    }
    if (dwFlags & GET_FEATURE_FROM_THREAD_) {
        uint8_t s = g_tls_features.thread_val[FeatureEntry];
        if (s) return s == 2 ? S_OK : S_FALSE;
    }
    if (dwFlags & (GET_FEATURE_FROM_PROCESS_ | GET_FEATURE_FROM_THREAD_ | GET_FEATURE_FROM_REGISTRY_) || dwFlags == 0) {
        ensure_ie_feature_reg();
        pthread_mutex_lock(&g_feat_lock);
        uint8_t s = g_proc_features[FeatureEntry];
        pthread_mutex_unlock(&g_feat_lock);
        if (!s) {
            bool en = default_feature_enabled(FeatureEntry);
            read_feature_from_reg(FeatureEntry, &en);
            uint8_t nv = en ? 2 : 1;
            pthread_mutex_lock(&g_feat_lock);
            if (!g_proc_features[FeatureEntry]) g_proc_features[FeatureEntry] = nv;
            s = g_proc_features[FeatureEntry];
            pthread_mutex_unlock(&g_feat_lock);
        }
        return s == 2 ? S_OK : S_FALSE;
    }
    return default_feature_enabled(FeatureEntry) ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_CoInternetIsFeatureEnabledForUrl(DWORD FeatureEntry, DWORD dwFlags, const WCHAR *szURL,
                                                          IInternetSecurityManager_ *pSecMgr)
{
    (void)pSecMgr;
    if (FeatureEntry >= FEATURE_ENTRY_COUNT_) return E_FAIL_;
    DWORD zone = URLZONE_INTERNET_;
    bool have_zone = false;
    if (szURL) {
        std::u16string url_s;
        if (read_guest_wstr(szURL, url_s) && !url_s.empty()) {
            std::string sc, ho;
            if (parse_url_parts((const WCHAR *)url_s.c_str(), &sc, &ho, &zone) && zone <= URLZONE_UNTRUSTED_)
                have_zone = true;
        }
    }
    constexpr DWORD THREAD_ZONE_MASK =
        GET_FEATURE_FROM_THREAD_ | GET_FEATURE_FROM_THREAD_LOCALMACHINE_ | GET_FEATURE_FROM_THREAD_INTRANET_ |
        GET_FEATURE_FROM_THREAD_TRUSTED_ | GET_FEATURE_FROM_THREAD_INTERNET_ | GET_FEATURE_FROM_THREAD_RESTRICTED_;
    if (have_zone && (dwFlags == 0 || (dwFlags & THREAD_ZONE_MASK))) {
        uint8_t zs = g_tls_features.zone_val[zone][FeatureEntry];
        if (zs) return zs == 2 ? S_OK : S_FALSE;
    }
    return tt_CoInternetIsFeatureEnabled(FeatureEntry, dwFlags);
}

static WINAPI HRESULT tt_CoInternetIsFeatureEnabledForIUri(DWORD FeatureEntry, DWORD dwFlags, IUri_ *pIUri,
                                                           IInternetSecurityManagerEx2_ *pSecMgr)
{
    if (FeatureEntry >= FEATURE_ENTRY_COUNT_) return E_FAIL_;
    std::u16string url;
    if (pIUri) {
        if (!iuri_get_str(pIUri, Uri_PROPERTY_ABSOLUTE_URI_, url)) iuri_get_str(pIUri, Uri_PROPERTY_DISPLAY_URI_, url);
    }
    return tt_CoInternetIsFeatureEnabledForUrl(FeatureEntry, dwFlags, url.empty() ? nullptr : (const WCHAR *)url.c_str(), pSecMgr);
}

static WINAPI HRESULT tt_CoInternetIsFeatureZoneElevationEnabled(const WCHAR *szFromURL, const WCHAR *szToURL,
                                                                 IInternetSecurityManager_ *pSecMgr, DWORD dwFlags)
{
    (void)pSecMgr;
    HRESULT feat = tt_CoInternetIsFeatureEnabledForUrl(FEATURE_ZONE_ELEVATION_, dwFlags, szFromURL, nullptr);
    if (feat != S_OK) return S_FALSE;
    if (!szFromURL || !szToURL) return S_FALSE;
    std::u16string from_s, to_s;
    if (!read_guest_wstr(szFromURL, from_s) || !read_guest_wstr(szToURL, to_s)) return S_FALSE;
    DWORD z_from = URLZONE_INTERNET_, z_to = URLZONE_INTERNET_;
    std::string sc, ho;
    if (!parse_url_parts((const WCHAR *)from_s.c_str(), &sc, &ho, &z_from)) return S_FALSE;
    if (!parse_url_parts((const WCHAR *)to_s.c_str(), &sc, &ho, &z_to)) return S_FALSE;
    /* Lower zone index = higher privilege (LOCAL_MACHINE=0 < INTRANET=1 < TRUSTED=2 < INTERNET=3 < UNTRUSTED=4) */
    return (z_to < z_from) ? S_OK : S_FALSE;
}

/* ---- Format Enumerator & BindInfo / StgMedium ---- */

static WINAPI HRESULT tt_CreateFormatEnumerator(UINT cfmtetc, FORMATETC_ *rgfmtetc, IEnumFORMATETC_ **ppenumfmtetc)
{
    if (!ppenumfmtetc || !zero_out(ppenumfmtetc)) return E_INVALIDARG_;
    if (!rgfmtetc) return E_INVALIDARG_;
    if (cfmtetc == 0) return E_FAIL_;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)cfmtetc, sizeof(FORMATETC_), &bytes) || !tt_mem_readable(rgfmtetc, bytes))
        return E_POINTER;

    tt::TryBuf tb;
    FORMATETC_ chunk[64];
    size_t off = 0;
    while (off < (size_t)cfmtetc) {
        size_t take = ((size_t)cfmtetc - off) < 64 ? ((size_t)cfmtetc - off) : 64;
        if (!tt_peek_copy(chunk, rgfmtetc + off, take * sizeof(FORMATETC_))) return E_POINTER;
        if (!tb.append(chunk, take * sizeof(FORMATETC_))) return E_OUTOFMEMORY_;
        off += take;
    }
    auto items = tt::try_make_shared<tt::TryBuf>(std::move(tb));
    if (!items) return E_OUTOFMEMORY_;
    auto *e = new (std::nothrow) FormatEnumerator(std::move(items));
    return tt::com_publish_owned(ppenumfmtetc, static_cast<IEnumFORMATETC_ *>(e), e);
}

static WINAPI HRESULT tt_RegisterFormatEnumerator(ttcom::IBindCtx *pBC, IEnumFORMATETC_ *pEFetc, DWORD reserved)
{
    if (!pBC || !pEFetc || reserved != 0) return E_INVALIDARG_;
    if (!tt_probe_com_slots(pBC, { 9 }, false)) return E_INVALIDARG_;
    char16_t key[] = u"_EnumFORMATETC_";
    tt::AppCall app;
    return pBC->RegisterObjectParam((WCHAR *)key, pEFetc);
}

static WINAPI HRESULT tt_RevokeFormatEnumerator(ttcom::IBindCtx *pBC, IEnumFORMATETC_ *pEFetc)
{
    if (!pBC) return E_INVALIDARG_;
    if (!tt_probe_com_slots(pBC, { 10 }, false)) return E_INVALIDARG_;
    char16_t key[] = u"_EnumFORMATETC_";
    tt::IUnknown *cur = nullptr;
    HRESULT ghr;
    { tt::AppCall app; ghr = pBC->GetObjectParam((WCHAR *)key, &cur); }
    if (FAILED(ghr) || !cur) return E_FAIL_;
    tt::CallRefs refs;
    refs.hold(cur, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    if (pEFetc && !com_same_object(cur, pEFetc)) return E_FAIL_;
    refs.undo(cur);
    if (!tt_probe_com_slots(pBC, { 12 }, false)) return E_INVALIDARG_;
    tt::AppCall app;
    return pBC->RevokeObjectParam((WCHAR *)key);
}

static WINAPI HRESULT tt_CopyStgMedium(const STGMEDIUM_ *pcstgmedSrc, STGMEDIUM_ *pstgmedDest)
{
    if (!pcstgmedSrc || !pstgmedDest) return E_POINTER;
    if (!tt_mem_readable(pcstgmedSrc, sizeof(STGMEDIUM_)) || !tt_mem_writable(pstgmedDest, sizeof(STGMEDIUM_)))
        return E_POINTER;

    STGMEDIUM_ src;
    if (!tt_peek_copy(&src, pcstgmedSrc, sizeof src)) return E_POINTER;
    STGMEDIUM_ dst = {};
    dst.tymed = src.tymed;

    /* Validate tymed first */
    switch (src.tymed) {
    case TYMED_NULL_:
    case TYMED_HGLOBAL_:
    case TYMED_FILE_:
    case TYMED_ISTREAM_:
    case TYMED_ISTORAGE_:
    case TYMED_GDI_:
    case TYMED_MFPICT_:
    case TYMED_ENHMF_:
        break;
    default:
        return DV_E_TYMED_;
    }

    /* When pUnkForRelease owns the storage medium, share src.h and only AddRef pUnkForRelease so
     * ole32!ReleaseStgMedium frees the shared medium cleanly with zero handle or refcount leaks. */
    if (src.pUnkForRelease) {
        if (!tt_probe_com_slots(src.pUnkForRelease, { 1 }, false)) return E_INVALIDARG_;
        dst.h = src.h;
        dst.pUnkForRelease = src.pUnkForRelease;
        { tt::AppCall app; dst.pUnkForRelease->AddRef(); }
        if (!tt_poke_copy(pstgmedDest, &dst, sizeof dst)) {
            tt::com_release_safe(dst.pUnkForRelease);
            return E_POINTER;
        }
        return S_OK;
    }

    switch (src.tymed) {
    case TYMED_NULL_:
        return tt_poke_copy(pstgmedDest, &src, sizeof src) ? S_OK : E_POINTER;
    case TYMED_HGLOBAL_:
        if (src.h) {
            auto sle = reinterpret_cast<void (WINAPI *)(DWORD)>(UM_API("kernel32", "SetLastError"));
            auto gle = reinterpret_cast<DWORD (WINAPI *)(void)>(UM_API("kernel32", "GetLastError"));
            if (sle) sle(0);
            SIZE_T sz = tt_GlobalSize(src.h);
            if (sz == 0 && gle && gle() != 0) return E_INVALIDARG_;
            HANDLE nh = tt_GlobalAlloc(0 /* GMEM_FIXED */, sz);
            if (!nh) return E_OUTOFMEMORY_;
            if (sz > 0) {
                void *sp = tt_GlobalLock(src.h);
                if (!sp) { tt_GlobalFree(nh); return E_OUTOFMEMORY_; }
                void *dp = tt_GlobalLock(nh);
                if (!dp) { tt_GlobalUnlock(src.h); tt_GlobalFree(nh); return E_OUTOFMEMORY_; }
                memcpy(dp, sp, sz);
                tt_GlobalUnlock(nh);
                tt_GlobalUnlock(src.h);
            }
            dst.h = nh;
        }
        break;
    case TYMED_FILE_:
        if (src.h) {
            std::u16string path;
            if (!read_guest_wstr((const WCHAR *)src.h, path)) return E_INVALIDARG_;
            WCHAR *copy = tt_co_wcsdup_alloc((const WCHAR *)path.c_str());
            if (!copy) return E_OUTOFMEMORY_;
            dst.h = copy;
        }
        break;
    case TYMED_ISTREAM_:
    case TYMED_ISTORAGE_:
        dst.h = src.h;
        if (dst.h) {
            if (!tt_probe_com_slots(dst.h, { 1 }, false)) return E_INVALIDARG_;
            tt::AppCall app;
            ((tt::IUnknown *)dst.h)->AddRef();
        }
        break;
    case TYMED_GDI_:
    case TYMED_MFPICT_:
    case TYMED_ENHMF_: {
        if (src.h) {
            auto dup = reinterpret_cast<HANDLE (WINAPI *)(HANDLE, WORD, UINT)>(UM_API("ole32", "OleDuplicateData"));
            WORD fmt = (src.tymed == TYMED_GDI_) ? 2 /* CF_BITMAP */ :
                       (src.tymed == TYMED_MFPICT_) ? 3 /* CF_METAFILEPICT */ : 14 /* CF_ENHMETAFILE */;
            dst.h = dup ? dup(src.h, fmt, 0) : nullptr;
            if (!dst.h) return E_OUTOFMEMORY_;
        }
        break;
    }
    }

    if (!tt_poke_copy(pstgmedDest, &dst, sizeof dst)) {
        if (auto rel = reinterpret_cast<void (WINAPI *)(STGMEDIUM_ *)>(UM_API("ole32", "ReleaseStgMedium")))
            rel(&dst);
        else if ((dst.tymed == TYMED_ISTREAM_ || dst.tymed == TYMED_ISTORAGE_) && dst.h)
            tt::com_release_safe(static_cast<tt::IUnknown *>(dst.h));
        return E_POINTER;
    }
    return S_OK;
}

extern bool tt_ole32_malloc_spy_is_spied(void *);

static WINAPI void tt_ReleaseBindInfo(BINDINFO_ *pbindinfo)
{
    if (!pbindinfo || !tt_mem_readable(pbindinfo, sizeof(ULONG))) return;
    ULONG sz = 0;
    if (!tt_peek_copy(&sz, &pbindinfo->cbSize, sizeof sz)) return;
    if (sz < sizeof(ULONG) || sz > 0x1000 || !tt_mem_writable(pbindinfo, sz)) return;

    if (sz >= offsetof(BINDINFO_, szExtraInfo) + sizeof(WCHAR *)) {
        WCHAR *extra = nullptr;
        if (tt_peek_copy(&extra, &pbindinfo->szExtraInfo, sizeof extra) &&
            extra && (tt_ole32_malloc_spy_is_spied(extra) || tt_heap_size(extra) != (size_t)-1))
            tt_CoTaskMemFree(extra);
    }
    if (sz >= offsetof(BINDINFO_, stgmedData) + sizeof(STGMEDIUM_)) {
        auto rel = reinterpret_cast<void (WINAPI *)(STGMEDIUM_ *)>(UM_API("ole32", "ReleaseStgMedium"));
        STGMEDIUM_ m;
        if (tt_peek_copy(&m, &pbindinfo->stgmedData, sizeof m)) {
            if (rel) rel(&m);
            (void)tt_poke_copy(&pbindinfo->stgmedData, &m, sizeof m);
        }
    }
    if (sz >= offsetof(BINDINFO_, szCustomVerb) + sizeof(WCHAR *)) {
        WCHAR *verb = nullptr;
        if (tt_peek_copy(&verb, &pbindinfo->szCustomVerb, sizeof verb) &&
            verb && (tt_ole32_malloc_spy_is_spied(verb) || tt_heap_size(verb) != (size_t)-1))
            tt_CoTaskMemFree(verb);
    }
    if (sz >= offsetof(BINDINFO_, pUnk) + sizeof(tt::IUnknown *)) {
        tt::IUnknown *unk = nullptr;
        if (tt_peek_copy(&unk, &pbindinfo->pUnk, sizeof unk) && tt_probe_com_slots(unk, { 2 }, false)) {
            tt::AppCall app;
            unk->Release();
        }
    }
    (void)tt_poke_zero(pbindinfo, sz);
    (void)tt_poke_copy(&pbindinfo->cbSize, &sz, sizeof sz);
}

static WINAPI HRESULT tt_CopyBindInfo(const BINDINFO_ *pcbiSrc, BINDINFO_ *pbiDest)
{
    if (!pcbiSrc || !pbiDest) return E_POINTER;

    ULONG src_sz = 0, dst_sz = 0;
    if (!tt_peek_copy(&src_sz, &pcbiSrc->cbSize, sizeof src_sz) ||
        !tt_peek_copy(&dst_sz, &pbiDest->cbSize, sizeof dst_sz))
        return E_POINTER;
    /* a source smaller than its cbSize field is fine (Windows copies what there is and zeroes the rest) */
    if (!src_sz || dst_sz < sizeof(ULONG) || src_sz > 0x1000 || dst_sz > 0x1000) return E_INVALIDARG_;
    if (!tt_mem_readable(pcbiSrc, src_sz) || !tt_mem_writable(pbiDest, dst_sz)) return E_POINTER;

    /* Stage the deep copy in a single UnwindUndo-guarded heap buffer (at_end=false)
     * so self-aliasing, post-AppCall read-only flips on pbiDest, and SEH unwinds
     * across COM AppCalls never leak buffers or owned fields, while keeping CallRefs
     * within its 4-slot inline buffer. */
    BYTE *db = (BYTE *)calloc(1, dst_sz);
    if (!db) return E_OUTOFMEMORY_;
    tt::UnwindUndo db_u(db, free, false);
    struct DbFree {
        tt::UnwindUndo &u;
        BYTE *p;
        ~DbFree() { u.end(); free(p); }
    } db_guard{ db_u, db };
    tt::CallRefs refs;

    ULONG copy_sz = src_sz < dst_sz ? src_sz : dst_sz;
    if (!tt_peek_copy(db, pcbiSrc, copy_sz)) return E_POINTER;
    memcpy(db + offsetof(BINDINFO_, cbSize), &dst_sz, sizeof dst_sz);

    /* Extract source pointer/struct fields before clearing owned slots in db */
    WCHAR *src_extra = nullptr;
    STGMEDIUM_ src_m = {};
    WCHAR *src_verb = nullptr;
    tt::IUnknown *src_unk = nullptr;
    bool has_extra = copy_sz >= offsetof(BINDINFO_, szExtraInfo) + sizeof(WCHAR *);
    bool has_med   = copy_sz >= offsetof(BINDINFO_, stgmedData) + sizeof(STGMEDIUM_);
    bool has_verb  = copy_sz >= offsetof(BINDINFO_, szCustomVerb) + sizeof(WCHAR *);
    bool has_unk   = copy_sz >= offsetof(BINDINFO_, pUnk) + sizeof(tt::IUnknown *);
    if (has_extra) memcpy(&src_extra, db + offsetof(BINDINFO_, szExtraInfo), sizeof src_extra);
    if (has_med)   memcpy(&src_m, db + offsetof(BINDINFO_, stgmedData), sizeof src_m);
    if (has_verb)  memcpy(&src_verb, db + offsetof(BINDINFO_, szCustomVerb), sizeof src_verb);
    if (has_unk)   memcpy(&src_unk, db + offsetof(BINDINFO_, pUnk), sizeof src_unk);

    /* Clear owned pointer slots before deep-copying */
    if (dst_sz >= offsetof(BINDINFO_, szExtraInfo) + sizeof(WCHAR *))
        memset(db + offsetof(BINDINFO_, szExtraInfo), 0, sizeof(WCHAR *));
    if (dst_sz >= offsetof(BINDINFO_, stgmedData) + sizeof(STGMEDIUM_))
        memset(db + offsetof(BINDINFO_, stgmedData), 0, sizeof(STGMEDIUM_));
    if (dst_sz >= offsetof(BINDINFO_, szCustomVerb) + sizeof(WCHAR *))
        memset(db + offsetof(BINDINFO_, szCustomVerb), 0, sizeof(WCHAR *));
    if (dst_sz >= offsetof(BINDINFO_, pUnk) + sizeof(tt::IUnknown *))
        memset(db + offsetof(BINDINFO_, pUnk), 0, sizeof(tt::IUnknown *));
    if (dst_sz >= offsetof(BINDINFO_, securityAttributes) + sizeof(SECURITY_ATTRIBUTES_))   /* never copied (Windows) */
        memset(db + offsetof(BINDINFO_, securityAttributes), 0, sizeof(SECURITY_ATTRIBUTES_));

    WCHAR *dup_extra = nullptr;
    WCHAR *dup_verb = nullptr;
    STGMEDIUM_ *med_box = nullptr;
    tt::IUnknown *owned_unk = nullptr;

    if (has_extra && src_extra) {
        std::u16string s;
        if (!read_guest_wstr(src_extra, s)) return E_INVALIDARG_;
        dup_extra = tt_co_wcsdup_alloc((const WCHAR *)s.c_str());
        if (!dup_extra) return E_OUTOFMEMORY_;
        refs.hold(dup_extra, [](void *p) { tt_CoTaskMemFree(p); });
        memcpy(db + offsetof(BINDINFO_, szExtraInfo), &dup_extra, sizeof dup_extra);
    }
    if (has_med) {
        STGMEDIUM_ dst_m = {};
        HRESULT hr = tt_CopyStgMedium(&src_m, &dst_m);
        if (FAILED(hr)) return hr;
        if (dst_m.tymed != TYMED_NULL_) {
            med_box = new (std::nothrow) STGMEDIUM_(dst_m);
            if (!med_box) {
                if (auto rel = reinterpret_cast<void (WINAPI *)(STGMEDIUM_ *)>(UM_API("ole32", "ReleaseStgMedium"))) rel(&dst_m);
                return E_OUTOFMEMORY_;
            }
            refs.hold(med_box, [](void *p) {
                auto *m = static_cast<STGMEDIUM_ *>(p);
                STGMEDIUM_ copy = *m;
                delete m;
                if (auto rel = reinterpret_cast<void (WINAPI *)(STGMEDIUM_ *)>(UM_API("ole32", "ReleaseStgMedium"))) rel(&copy);
            });
        }
        memcpy(db + offsetof(BINDINFO_, stgmedData), &dst_m, sizeof dst_m);
    }
    if (has_verb && src_verb) {
        std::u16string s;
        if (!read_guest_wstr(src_verb, s)) return E_INVALIDARG_;
        dup_verb = tt_co_wcsdup_alloc((const WCHAR *)s.c_str());
        if (!dup_verb) return E_OUTOFMEMORY_;
        refs.hold(dup_verb, [](void *p) { tt_CoTaskMemFree(p); });
        memcpy(db + offsetof(BINDINFO_, szCustomVerb), &dup_verb, sizeof dup_verb);
    }
    if (has_unk && src_unk) {
        if (!tt_probe_com_slots(src_unk, { 1 }, false)) return E_INVALIDARG_;
        { tt::AppCall app; src_unk->AddRef(); }
        owned_unk = src_unk;
        refs.hold(owned_unk, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        memcpy(db + offsetof(BINDINFO_, pUnk), &owned_unk, sizeof owned_unk);
    }
    if (!tt_poke_copy(pbiDest, db, dst_sz)) return E_POINTER;
    if (owned_unk) refs.give(owned_unk);
    if (dup_verb) refs.give(dup_verb);
    if (med_box) { refs.give(med_box); delete med_box; }
    if (dup_extra) refs.give(dup_extra);
    return S_OK;
}

/* ---- Async BindCtx & URL Monikers ---- */

namespace {

class BindStatusCallbackHolder final : public IBindStatusCallbackHolder_um {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    ComSlot<IBindStatusCallback_> cb_;
    ComSlot<IServiceProvider_um> sp_;

    HRESULT query_target(const GUID &sid, const GUID &iid, void **ppv)
    {
        if (!ppv || !tt_poke(ppv, (void *)nullptr)) return E_POINTER;
        GUID local_sid = sid, local_iid = iid;
        tt::CallRefs refs;
        IBindStatusCallback_ *raw_cb = nullptr;
        IServiceProvider_um *raw_sp = nullptr;
        {
            ComPin<IBindStatusCallback_> cb;
            ComPin<IServiceProvider_um> sp;
            pthread_mutex_lock(&mu_);
            cb.hold(cb_.pin_node());
            sp.hold(sp_.pin_node());
            pthread_mutex_unlock(&mu_);
            if (cb && tt::com_addref_safe(cb.get())) raw_cb = cb.get();
            if (sp && tt::com_addref_safe(sp.get())) raw_sp = sp.get();
        }
        if (raw_cb) refs.hold(raw_cb, um_rel_unk);
        if (raw_sp) refs.hold(raw_sp, um_rel_unk);
        if (!raw_cb) return E_NOINTERFACE;
        void *res = nullptr;
        HRESULT hr = um_qi_local(raw_cb, local_iid, &res);
        if (SUCCEEDED(hr) && res) {
            refs.hold(res, um_rel_unk);
            if (!tt_poke(ppv, res)) return E_POINTER;
            refs.give(res);
            return hr;
        }
        if (raw_sp) {
            hr = um_qs_local(raw_sp, local_sid, local_iid, &res);
            if (SUCCEEDED(hr) && res) {
                refs.hold(res, um_rel_unk);
                if (!tt_poke(ppv, res)) return E_POINTER;
                refs.give(res);
                return hr;
            }
        }
        return E_NOINTERFACE;
    }

    struct ServiceProviderTearOff final : IServiceProvider_um {
        BindStatusCallbackHolder *p;
        explicit ServiceProviderTearOff(BindStatusCallbackHolder *h) : p(h) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI QueryService(const GUID *sid, const GUID *riid, void **ppv) override
        {
            if (!ppv) return E_POINTER;
            if (!tt::com_clear(ppv)) return E_POINTER;
            if (!sid || !riid || !tt_mem_readable(sid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
                return E_INVALIDARG_;
            if ((*sid == IID_IHttpNegotiate_um && *riid == IID_IHttpNegotiate_um) ||
                (*sid == IID_IHttpNegotiate2_um && (*riid == IID_IHttpNegotiate2_um || *riid == IID_IHttpNegotiate_um)) ||
                (*sid == IID_IAuthenticate_um && *riid == IID_IAuthenticate_um)) {
                return p->QueryInterface(*riid, ppv);
            }
            return p->query_target(*sid, *riid, ppv);
        }
    } sp_tearoff_{ this };

    struct HttpNegotiateTearOff final : IHttpNegotiate2_um {
        BindStatusCallbackHolder *p;
        explicit HttpNegotiateTearOff(BindStatusCallbackHolder *h) : p(h) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI BeginningTransaction(const WCHAR *szURL, const WCHAR *szHeaders, DWORD dwReserved, WCHAR **pszAdditionalHeaders) override
        {
            WCHAR *local_hdrs = nullptr;
            HRESULT hr = S_OK;
            IHttpNegotiate_um *hn = nullptr;
            if (SUCCEEDED(p->query_target(IID_IHttpNegotiate_um, IID_IHttpNegotiate_um, (void **)&hn)) && hn) {
                tt::CallRefs refs;
                refs.hold(hn, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
                if (tt_probe_com_slots(hn, { 3 }, false)) { tt::AppCall app; hr = hn->BeginningTransaction(szURL, szHeaders, dwReserved, &local_hdrs); }
            }
            if (!pszAdditionalHeaders || !tt_poke(pszAdditionalHeaders, local_hdrs)) {
                if (local_hdrs) tt_CoTaskMemFree(local_hdrs);
            }
            return hr;
        }
        HRESULT WINAPI OnResponse(DWORD dwResponseCode, const WCHAR *szResponseHeaders, const WCHAR *szRequestHeaders, WCHAR **pszAdditionalRequestHeaders) override
        {
            WCHAR *local_hdrs = nullptr;
            HRESULT hr = S_OK;
            IHttpNegotiate_um *hn = nullptr;
            if (SUCCEEDED(p->query_target(IID_IHttpNegotiate_um, IID_IHttpNegotiate_um, (void **)&hn)) && hn) {
                tt::CallRefs refs;
                refs.hold(hn, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
                if (tt_probe_com_slots(hn, { 4 }, false)) { tt::AppCall app; hr = hn->OnResponse(dwResponseCode, szResponseHeaders, szRequestHeaders, &local_hdrs); }
            }
            if (!pszAdditionalRequestHeaders || !tt_poke(pszAdditionalRequestHeaders, local_hdrs)) {
                if (local_hdrs) tt_CoTaskMemFree(local_hdrs);
            }
            return hr;
        }
        HRESULT WINAPI GetRootSecurityId(BYTE *pbSecurityId, DWORD *pcbSecurityId, ULONG_PTR dwReserved) override
        {
            IHttpNegotiate2_um *hn2 = nullptr;
            if (SUCCEEDED(p->query_target(IID_IHttpNegotiate2_um, IID_IHttpNegotiate2_um, (void **)&hn2)) && hn2) {
                tt::CallRefs refs;
                refs.hold(hn2, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
                HRESULT hr = E_NOTIMPL;
                if (tt_probe_com_slots(hn2, { 5 }, false)) { tt::AppCall app; hr = hn2->GetRootSecurityId(pbSecurityId, pcbSecurityId, dwReserved); }
                return hr;
            }
            return E_NOTIMPL;
        }
    } http_tearoff_{ this };

    struct AuthenticateTearOff final : IAuthenticate_um {
        BindStatusCallbackHolder *p;
        explicit AuthenticateTearOff(BindStatusCallbackHolder *h) : p(h) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI Authenticate(HWND *phwnd, WCHAR **pszUsername, WCHAR **pszPassword) override
        {
            IAuthenticate_um *au = nullptr;
            if (SUCCEEDED(p->query_target(IID_IAuthenticate_um, IID_IAuthenticate_um, (void **)&au)) && au) {
                tt::CallRefs refs;
                refs.hold(au, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
                HRESULT hr = E_FAIL_;
                if (tt_probe_com_slots(au, { 3 }, false)) { tt::AppCall app; hr = au->Authenticate(phwnd, pszUsername, pszPassword); }
                return hr;
            }
            return E_FAIL_;
        }
    } auth_tearoff_{ this };

    struct InternetBindInfoTearOff final : IInternetBindInfo_um {
        BindStatusCallbackHolder *p;
        explicit InternetBindInfoTearOff(BindStatusCallbackHolder *h) : p(h) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetBindInfo(DWORD *grfBINDF, BINDINFO_ *pbindinfo) override { return p->GetBindInfo(grfBINDF, pbindinfo); }
        HRESULT WINAPI GetBindString(ULONG ulStringType, WCHAR **ppwzStr, ULONG cEl, ULONG *pcElFetched) override
        {
            ComPin<IBindStatusCallback_> cb(p->pin_cb());
            IInternetBindInfo_um *bi = nullptr;
            HRESULT qhr = cb ? um_qi_local(cb.get(), IID_IInternetBindInfo_um, &bi) : E_NOINTERFACE;
            if (SUCCEEDED(qhr) && bi) {
                tt::CallRefs refs;
                refs.hold(bi, [](void *x) { tt::com_release_safe(static_cast<IInternetBindInfo_um *>(x)); });
                HRESULT hr = E_NOINTERFACE;
                if (tt_probe_com_slots(bi, { 4 }, false)) { tt::AppCall app; hr = bi->GetBindString(ulStringType, ppwzStr, cEl, pcElFetched); }
                return hr;
            }
            return E_NOINTERFACE;
        }
    } bindinfo_tearoff_{ this };

    void register_live()
    {
        auto &lm = LiveComMap<BindStatusCallbackHolder>::instance();
        lm.add(static_cast<IBindStatusCallbackHolder_um *>(this), this);
        lm.add(static_cast<IServiceProvider_um *>(&sp_tearoff_), this);
        lm.add(static_cast<IHttpNegotiate2_um *>(&http_tearoff_), this);
        lm.add(static_cast<IAuthenticate_um *>(&auth_tearoff_), this);
        lm.add(static_cast<IInternetBindInfo_um *>(&bindinfo_tearoff_), this);
    }
    void unregister_live()
    {
        auto &lm = LiveComMap<BindStatusCallbackHolder>::instance();
        lm.remove(static_cast<IBindStatusCallbackHolder_um *>(this));
        lm.remove(static_cast<IServiceProvider_um *>(&sp_tearoff_));
        lm.remove(static_cast<IHttpNegotiate2_um *>(&http_tearoff_));
        lm.remove(static_cast<IAuthenticate_um *>(&auth_tearoff_));
        lm.remove(static_cast<IInternetBindInfo_um *>(&bindinfo_tearoff_));
    }

public:
    static BindStatusCallbackHolder *create(IBindStatusCallback_ *cb)
    {
        tt::CallRefs refs;
        IBindStatusCallback_ *cb_raw = nullptr;
        IServiceProvider_um *sp_raw = nullptr;
        if (cb && tt::com_addref_safe(cb)) {
            cb_raw = cb;
            refs.hold(cb_raw, [](void *p) { tt::com_release_safe(static_cast<IBindStatusCallback_ *>(p)); });
            if (tt_probe_com_slots(cb_raw, { 0 }, false)) {
                HRESULT qhr = um_qi_local(cb_raw, IID_IServiceProvider_um, &sp_raw);
                if (SUCCEEDED(qhr) && sp_raw)
                    refs.hold(sp_raw, um_rel_unk);
                else
                    sp_raw = nullptr;
            }
        }
        if (cb_raw) refs.give(cb_raw);
        ComPin<IBindStatusCallback_> cb_sp(cb_raw ? tt::ComBoxNode<IBindStatusCallback_>::adopt(cb_raw) : nullptr);
        if (cb_raw && !cb_sp) return nullptr;
        if (sp_raw) refs.give(sp_raw);
        ComPin<IServiceProvider_um> sp_sp(sp_raw ? tt::ComBoxNode<IServiceProvider_um>::adopt(sp_raw) : nullptr);
        if (sp_raw && !sp_sp) return nullptr;
        return new (std::nothrow) BindStatusCallbackHolder(ComSlot<IBindStatusCallback_>(cb_sp.take()), ComSlot<IServiceProvider_um>(sp_sp.take()));
    }
    BindStatusCallbackHolder(ComSlot<IBindStatusCallback_> cb, ComSlot<IServiceProvider_um> sp)
        : cb_(std::move(cb)), sp_(std::move(sp)) { register_live(); }
    ~BindStatusCallbackHolder()
    {
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<BindStatusCallbackHolder *>(p);
        if (!self || tt_unwind_ending) return;
        self->unregister_live();
        tt::UnwindUndo retry(self, destroy, false, true);
        if (auto *n = self->sp_.take_node()) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            n->release();
        }
        if (auto *n = self->cb_.take_node()) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            n->release();
        }
        retry.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(BindStatusCallbackHolder *self) { destroy(self); }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    tt::ComBoxNode<IBindStatusCallback_> *pin_cb()
    {
        pthread_mutex_lock(&mu_);
        auto *cb = cb_.pin_node();
        pthread_mutex_unlock(&mu_);
        return cb;
    }
    IBindStatusCallback_ *acquire_cb_raw()
    {
        ComPin<IBindStatusCallback_> sp(pin_cb());
        IBindStatusCallback_ *p = sp.get();
        return (p && tt::com_addref_safe(p)) ? p : nullptr;
    }
    std::pair<ComSlot<IBindStatusCallback_>, ComSlot<IServiceProvider_um>> snapshot_ptrs()
    {
        pthread_mutex_lock(&mu_);
        auto res = std::make_pair(ComSlot<IBindStatusCallback_>(cb_.pin_node()),
                                  ComSlot<IServiceProvider_um>(sp_.pin_node()));
        pthread_mutex_unlock(&mu_);
        return res;
    }

    HRESULT replace_callback(IBindStatusCallback_ *next, IBindStatusCallback_ **old_out)
    {
        IBindStatusCallback_ *null_cb = nullptr;
        if (!old_out || !tt_probe_poke_copy(old_out, &null_cb, sizeof(null_cb))) return E_POINTER;
        tt::CallRefs refs;
        IBindStatusCallback_ *cb_raw = nullptr;
        IServiceProvider_um *sp_raw = nullptr;
        if (next && tt::com_addref_safe(next)) {
            cb_raw = next;
            refs.hold(cb_raw, [](void *p) { tt::com_release_safe(static_cast<IBindStatusCallback_ *>(p)); });
            if (tt_probe_com_slots(cb_raw, { 0 }, false)) {
                HRESULT qhr = um_qi_local(cb_raw, IID_IServiceProvider_um, &sp_raw);
                if (SUCCEEDED(qhr) && sp_raw)
                    refs.hold(sp_raw, um_rel_unk);
                else
                    sp_raw = nullptr;
            }
        }
        if (cb_raw) refs.give(cb_raw);
        ComPin<IBindStatusCallback_> new_cb(cb_raw ? tt::ComBoxNode<IBindStatusCallback_>::adopt(cb_raw) : nullptr);
        if (cb_raw && !new_cb) return E_OUTOFMEMORY_;
        if (sp_raw) refs.give(sp_raw);
        ComPin<IServiceProvider_um> new_sp(sp_raw ? tt::ComBoxNode<IServiceProvider_um>::adopt(sp_raw) : nullptr);
        if (sp_raw && !new_sp) return E_OUTOFMEMORY_;
        ComPin<IBindStatusCallback_> old_cb;
        ComPin<IServiceProvider_um> old_sp;
        pthread_mutex_lock(&mu_);
        old_cb.hold(cb_.take_node());
        old_sp.hold(sp_.take_node());
        cb_.set_node(new_cb.take());
        sp_.set_node(new_sp.take());
        pthread_mutex_unlock(&mu_);
        IBindStatusCallback_ *ret = old_cb.get();
        if (ret && tt::com_addref_safe(ret)) refs.hold(ret, [](void *p) { tt::com_release_safe(static_cast<IBindStatusCallback_ *>(p)); });
        else ret = nullptr;
        old_sp.reset();
        old_cb.reset();
        if (!tt_probe_poke_copy(old_out, &ret, sizeof(ret))) return E_POINTER;
        if (ret) refs.give(ret);
        return S_OK;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown || *piid == IID_IBindStatusCallback_ || *piid == IID_IBindStatusCallbackEx_ ||
            *piid == IID_IBindStatusCallbackHolder_)
            return tt::com_publish(out, static_cast<IBindStatusCallbackHolder_um *>(this), this);
        if (*piid == IID_IServiceProvider_um) return tt::com_publish(out, static_cast<IServiceProvider_um *>(&sp_tearoff_), this);
        if (*piid == IID_IHttpNegotiate_um || *piid == IID_IHttpNegotiate2_um)
            return tt::com_publish(out, static_cast<IHttpNegotiate2_um *>(&http_tearoff_), this);
        if (*piid == IID_IAuthenticate_um) return tt::com_publish(out, static_cast<IAuthenticate_um *>(&auth_tearoff_), this);
        if (*piid == IID_IInternetBindInfo_um) return tt::com_publish(out, static_cast<IInternetBindInfo_um *>(&bindinfo_tearoff_), this);
        if (*piid == IID_IInternetProtocol_um) return query_target(IID_IInternetProtocol_um, IID_IInternetProtocol_um, out);
        return E_NOINTERFACE;
    }

    template <size_t Slot, class Fn>
    HRESULT call_cb(Fn &&fn)
    {
        IBindStatusCallback_ *cb = acquire_cb_raw();
        if (!cb) return S_OK;
        tt::CallRefs refs;
        refs.hold(cb, [](void *p) { tt::com_release_safe(static_cast<IBindStatusCallback_ *>(p)); });
        if (!tt_probe_com_slots(cb, { Slot }, false)) return S_OK;
        tt::AppCall app;
        return fn(cb);
    }

    HRESULT WINAPI OnStartBinding(DWORD dwReserved, IBinding_ *pib) override { (void)dwReserved; return call_cb<3>([&](IBindStatusCallback_ *cb) { return cb->OnStartBinding(0xff, pib); }); }
    HRESULT WINAPI GetPriority(LONG *pnPriority) override { return call_cb<4>([&](IBindStatusCallback_ *cb) { return cb->GetPriority(pnPriority); }); }
    HRESULT WINAPI OnLowResource(DWORD reserved) override { return call_cb<5>([&](IBindStatusCallback_ *cb) { return cb->OnLowResource(reserved); }); }
    HRESULT WINAPI OnProgress(ULONG ulProgress, ULONG ulProgressMax, ULONG ulStatusCode, const WCHAR *szStatusText) override
    {
        return call_cb<6>([&](IBindStatusCallback_ *cb) { return cb->OnProgress(ulProgress, ulProgressMax, ulStatusCode, szStatusText); });
    }
    HRESULT WINAPI OnStopBinding(HRESULT hresult, const WCHAR *szError) override { return call_cb<7>([&](IBindStatusCallback_ *cb) { return cb->OnStopBinding(hresult, szError); }); }
    HRESULT WINAPI GetBindInfo(DWORD *grfBINDF, BINDINFO_ *pbindinfo) override
    {
        IBindStatusCallback_ *cb = acquire_cb_raw();
        if (!cb) return S_OK;
        tt::CallRefs refs;
        refs.hold(cb, [](void *p) { tt::com_release_safe(static_cast<IBindStatusCallback_ *>(p)); });
        IBindStatusCallbackEx_ *ex = nullptr;
        HRESULT qhr = um_qi_local(cb, IID_IBindStatusCallbackEx_, &ex);
        if (SUCCEEDED(qhr) && ex) {
            refs.hold(ex, [](void *p) { tt::com_release_safe(static_cast<IBindStatusCallbackEx_ *>(p)); });
            DWORD bindf2 = 0, res = 0;
            HRESULT hr = E_NOTIMPL;
            if (tt_probe_com_slots(ex, { 11 }, false)) { tt::AppCall app; hr = ex->GetBindInfoEx(grfBINDF, pbindinfo, &bindf2, &res); }
            return hr;
        }
        if (!tt_probe_com_slots(cb, { 8 }, false)) return S_OK;
        tt::AppCall app;
        return cb->GetBindInfo(grfBINDF, pbindinfo);
    }
    HRESULT WINAPI OnDataAvailable(DWORD grfBSCF, DWORD dwSize, FORMATETC_ *pformatetc, STGMEDIUM_ *pstgmed) override
    {
        return call_cb<9>([&](IBindStatusCallback_ *cb) { return cb->OnDataAvailable(grfBSCF, dwSize, pformatetc, pstgmed); });
    }
    HRESULT WINAPI OnObjectAvailable(const GUID *riid, tt::IUnknown *punk) override
    {
        return call_cb<10>([&](IBindStatusCallback_ *cb) { return cb->OnObjectAvailable(riid, punk); });
    }
    HRESULT WINAPI GetBindInfoEx(DWORD *grfBINDF, BINDINFO_ *pbindinfo, DWORD *grfBINDF2, DWORD *pdwReserved) override
    {
        IBindStatusCallback_ *cb = acquire_cb_raw();
        if (!cb) return S_OK;
        tt::CallRefs refs;
        refs.hold(cb, [](void *p) { tt::com_release_safe(static_cast<IBindStatusCallback_ *>(p)); });
        IBindStatusCallbackEx_ *ex = nullptr;
        HRESULT qhr = um_qi_local(cb, IID_IBindStatusCallbackEx_, &ex);
        if (SUCCEEDED(qhr) && ex) {
            refs.hold(ex, [](void *p) { tt::com_release_safe(static_cast<IBindStatusCallbackEx_ *>(p)); });
            HRESULT hr = E_NOTIMPL;
            if (tt_probe_com_slots(ex, { 11 }, false)) { tt::AppCall app; hr = ex->GetBindInfoEx(grfBINDF, pbindinfo, grfBINDF2, pdwReserved); }
            return hr;
        }
        if (!tt_probe_com_slots(cb, { 8 }, false)) return S_OK;
        tt::AppCall app;
        return cb->GetBindInfo(grfBINDF, pbindinfo);
    }
};

class AsyncBindCtxObj final : public tt::Com<AsyncBindCtxObj, ttcom::IBindCtx> {
    LONG own_refs_ = 1;
    ttcom::IBindCtx *inner_;
public:
    /* Adopts an already-AddRef'd inner IBindCtx (pre-retained before operator new). */
    explicit AsyncBindCtxObj(ttcom::IBindCtx *owned_inner) : inner_(owned_inner) {}
    ~AsyncBindCtxObj() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<AsyncBindCtxObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (auto *in = self->inner_) {
            self->inner_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::UnwindUndo retry(self, destroy, false, true);
            tt::com_release_safe(in);
            retry.end();
        }
        delete self;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(AsyncBindCtxObj *self) { destroy(self); }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown || *piid == IID_IBindCtx_um || *piid == IID_IAsyncBindCtx_um)
            return tt::com_publish(out, static_cast<ttcom::IBindCtx *>(this), this);
        return E_NOINTERFACE;
    }
    HRESULT WINAPI RegisterObjectBound(tt::IUnknown *obj) override { tt::AppCall app; return inner_->RegisterObjectBound(obj); }
    HRESULT WINAPI RevokeObjectBound(tt::IUnknown *obj) override { tt::AppCall app; return inner_->RevokeObjectBound(obj); }
    HRESULT WINAPI ReleaseBoundObjects() override { tt::AppCall app; return inner_->ReleaseBoundObjects(); }
    HRESULT WINAPI SetBindOptions(ttcom::BIND_OPTS3 *opts) override { tt::AppCall app; return inner_->SetBindOptions(opts); }
    HRESULT WINAPI GetBindOptions(ttcom::BIND_OPTS3 *opts) override { tt::AppCall app; return inner_->GetBindOptions(opts); }
    HRESULT WINAPI GetRunningObjectTable(ttcom::IRunningObjectTable **out) override { tt::AppCall app; return inner_->GetRunningObjectTable(out); }
    HRESULT WINAPI RegisterObjectParam(WCHAR *key, tt::IUnknown *obj) override { tt::AppCall app; return inner_->RegisterObjectParam(key, obj); }
    HRESULT WINAPI GetObjectParam(WCHAR *key, tt::IUnknown **out) override { tt::AppCall app; return inner_->GetObjectParam(key, out); }
    HRESULT WINAPI EnumObjectParam(ttcom::IEnumString **out) override { tt::AppCall app; return inner_->EnumObjectParam(out); }
    HRESULT WINAPI RevokeObjectParam(WCHAR *key) override { tt::AppCall app; return inner_->RevokeObjectParam(key); }
};

static IBindStatusCallback_ *snapshot_bsc_holder(tt::IUnknown *unk)
{
    if (!unk) return nullptr;
    if (BindStatusCallbackHolder *h = LiveComMap<BindStatusCallbackHolder>::instance().acquire(unk)) {
        auto [cb, sp] = h->snapshot_ptrs();
        auto *snap = new (std::nothrow) BindStatusCallbackHolder(std::move(cb), std::move(sp));
        h->Release();
        return snap ? static_cast<IBindStatusCallback_ *>(snap) : nullptr;
    }
    if (!com_vtbl_ok(unk, 3)) return nullptr;
    IBindStatusCallback_ *bsc = nullptr;
    HRESULT qhr = um_qi_local(unk, IID_IBindStatusCallback_, &bsc);
    if (FAILED(qhr)) bsc = nullptr;
    return bsc;
}

} /* namespace */

static WINAPI HRESULT tt_RegisterBindStatusCallback(ttcom::IBindCtx *pBC, IBindStatusCallback_ *pBSCb,
                                                   IBindStatusCallback_ **ppBSCBPrev, DWORD dwReserved)
{
    if (ppBSCBPrev && !tt::com_clear(ppBSCBPrev)) return E_POINTER;
    if (!pBC || !pBSCb || dwReserved != 0) return E_INVALIDARG_;
    if (!tt_probe_com_slots(pBC, { 10 }, false)) return E_INVALIDARG_;

    tt::CallRefs refs;
    char16_t key[] = u"_BSCB_Holder_";
    tt::IUnknown *prev = nullptr;
    IBindStatusCallback_ *prev_bsc = nullptr;
    HRESULT ghr;
    { tt::AppCall app; ghr = pBC->GetObjectParam((WCHAR *)key, &prev); }
    if (SUCCEEDED(ghr) && prev) {
        refs.hold(prev, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        if (BindStatusCallbackHolder *h = LiveComMap<BindStatusCallbackHolder>::instance().acquire(prev)) {
            refs.hold(h);
            IBindStatusCallback_ *old_cb = nullptr;
            HRESULT rhr = h->replace_callback(pBSCb, &old_cb);
            if (FAILED(rhr)) return rhr;
            if (old_cb) refs.hold(old_cb, [](void *p) { tt::com_release_safe(static_cast<IBindStatusCallback_ *>(p)); });
            refs.undo(h);
            refs.undo(prev);
            if (ppBSCBPrev) {
                if (!tt_poke(ppBSCBPrev, old_cb)) return E_POINTER;
                if (old_cb) refs.give(old_cb);
            }
            return S_OK;
        }
        if (com_vtbl_ok(prev, 3)) {
            tt::IUnknown *guest_holder = nullptr;
            HRESULT qhr = um_qi_local(prev, IID_IBindStatusCallbackHolder_, &guest_holder);
            if (SUCCEEDED(qhr) && guest_holder)
                tt::com_release_safe(guest_holder);
            if (ppBSCBPrev) {
                qhr = um_qi_local(prev, IID_IBindStatusCallback_, &prev_bsc);
                if (SUCCEEDED(qhr) && prev_bsc)
                    refs.hold(prev_bsc, um_rel_unk);
                else
                    prev_bsc = nullptr;
            }
        }
        refs.undo(prev);
    }

    if (!tt_probe_com_slots(pBC, { 9 }, false)) return E_INVALIDARG_;
    auto *holder = BindStatusCallbackHolder::create(pBSCb);
    if (!holder) return E_OUTOFMEMORY_;
    refs.hold(holder);
    HRESULT hr;
    { tt::AppCall app; hr = pBC->RegisterObjectParam((WCHAR *)key, static_cast<IBindStatusCallbackHolder_um *>(holder)); }
    refs.undo(holder);
    if (SUCCEEDED(hr) && ppBSCBPrev) {
        if (!tt_poke(ppBSCBPrev, prev_bsc)) return E_POINTER;
        if (prev_bsc) refs.give(prev_bsc);
    }
    return hr;
}

static WINAPI HRESULT tt_RevokeBindStatusCallback(ttcom::IBindCtx *pBC, IBindStatusCallback_ *pBSCb)
{
    if (!pBC || !pBSCb) return E_INVALIDARG_;
    if (!tt_probe_com_slots(pBC, { 10 }, false)) return E_INVALIDARG_;
    char16_t key[] = u"_BSCB_Holder_";
    tt::IUnknown *cur = nullptr;
    HRESULT ghr;
    { tt::AppCall app; ghr = pBC->GetObjectParam((WCHAR *)key, &cur); }
    if (FAILED(ghr) || !cur) return S_OK;
    tt::CallRefs refs;
    refs.hold(cur, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    bool match = false;
    if (BindStatusCallbackHolder *h = LiveComMap<BindStatusCallbackHolder>::instance().acquire(cur)) {
        refs.hold(h);
        IBindStatusCallback_ *cb = h->acquire_cb_raw();
        if (cb) refs.hold(cb, [](void *p) { tt::com_release_safe(static_cast<IBindStatusCallback_ *>(p)); });
        match = (cb && com_same_object(cb, pBSCb)) || com_same_object(cur, pBSCb);
        if (cb) refs.undo(cb);
        refs.undo(h);
    } else {
        match = com_same_object(cur, pBSCb);
    }
    refs.undo(cur);
    if (!match) return E_FAIL_;
    if (!tt_probe_com_slots(pBC, { 12 }, false)) return E_INVALIDARG_;
    tt::AppCall app;
    return pBC->RevokeObjectParam((WCHAR *)key);
}

static WINAPI HRESULT tt_CreateAsyncBindCtxEx(ttcom::IBindCtx *pbc, DWORD dwOptions, IBindStatusCallback_ *pBSCb,
                                              IEnumFORMATETC_ *pEnum, ttcom::IBindCtx **ppBC, DWORD reserved)
{
    (void)dwOptions;
    if (!ppBC || !tt_mem_writable(ppBC, sizeof(ttcom::IBindCtx *))) return E_INVALIDARG_;
    if (reserved != 0) return E_INVALIDARG_;
    if (pbc && !com_vtbl_ok(pbc, 13)) return E_INVALIDARG_;
    if (!tt::com_clear(ppBC)) return E_POINTER;

    tt::CallRefs refs;
    ttcom::IBindCtx *inner = nullptr;
    if (pbc) {
        inner = pbc;
        { tt::AppCall app; inner->AddRef(); }
        refs.hold(inner, [](void *p) { tt::com_release_safe(static_cast<ttcom::IBindCtx *>(p)); });
    } else {
        auto cbc = reinterpret_cast<HRESULT (WINAPI *)(DWORD, ttcom::IBindCtx **)>(UM_API("ole32", "CreateBindCtx"));
        if (!cbc) return E_FAIL_;
        HRESULT hr = cbc(0, &inner);
        if (FAILED(hr) || !inner) return FAILED(hr) ? hr : E_OUTOFMEMORY_;
        refs.hold(inner, [](void *p) { tt::com_release_safe(static_cast<ttcom::IBindCtx *>(p)); });
        ttcom::BIND_OPTS3 opts = {};
        opts.cbStruct = sizeof opts;
        opts.grfFlags = 1;    /* BIND_MAYBOTHERUSER */
        opts.grfMode  = 0x12; /* STGM_READWRITE | STGM_SHARE_EXCLUSIVE */
        inner->SetBindOptions(&opts);
    }

    auto *async_bc = new (std::nothrow) AsyncBindCtxObj(inner);
    if (!async_bc) return E_OUTOFMEMORY_;
    refs.give(inner);
    refs.hold(async_bc);

    if (pBSCb) {
        HRESULT hr = tt_RegisterBindStatusCallback(async_bc, pBSCb, nullptr, 0);
        if (FAILED(hr)) return hr;
    }
    if (pEnum) {
        HRESULT hr = tt_RegisterFormatEnumerator(async_bc, pEnum, 0);
        if (FAILED(hr)) return hr;
    }
    if (!tt_poke(ppBC, static_cast<ttcom::IBindCtx *>(async_bc))) return E_POINTER;
    refs.give(async_bc);
    return S_OK;
}

static WINAPI HRESULT tt_CreateAsyncBindCtx(DWORD reserved, IBindStatusCallback_ *pBSCb, IEnumFORMATETC_ *pEFetc,
                                            ttcom::IBindCtx **ppBC)
{
    if (!ppBC || !tt_mem_writable(ppBC, sizeof(ttcom::IBindCtx *))) return E_INVALIDARG_;
    if (reserved != 0 || !pBSCb) return E_INVALIDARG_;
    if (!tt::com_clear(ppBC)) return E_POINTER;
    auto cbc = reinterpret_cast<HRESULT (WINAPI *)(DWORD, ttcom::IBindCtx **)>(UM_API("ole32", "CreateBindCtx"));
    if (!cbc) return E_FAIL_;
    ttcom::IBindCtx *bc = nullptr;
    HRESULT hr = cbc(0, &bc);
    if (FAILED(hr) || !bc) return FAILED(hr) ? hr : E_OUTOFMEMORY_;
    tt::CallRefs refs;
    refs.hold(bc, [](void *p) { tt::com_release_safe(static_cast<ttcom::IBindCtx *>(p)); });
    ttcom::BIND_OPTS3 opts = {};
    opts.cbStruct = sizeof opts;
    opts.grfFlags = 1;    /* BIND_MAYBOTHERUSER */
    opts.grfMode  = 0x12; /* STGM_READWRITE | STGM_SHARE_EXCLUSIVE */
    bc->SetBindOptions(&opts);
    hr = tt_RegisterBindStatusCallback(bc, pBSCb, nullptr, 0);
    if (FAILED(hr)) return hr;
    if (pEFetc) {
        hr = tt_RegisterFormatEnumerator(bc, pEFetc, 0);
        if (FAILED(hr)) return hr;
    }
    if (!tt_poke(ppBC, bc)) return E_POINTER;
    refs.give(bc);
    return S_OK;
}

static WINAPI HRESULT tt_CreateURLMonikerEx(ttcom::IMoniker *pMkCtx, const WCHAR *szURL, ttcom::IMoniker **ppmk, DWORD dwFlags)
{
    if (!ppmk || !zero_out(ppmk)) return E_INVALIDARG_;
    if (!szURL && !pMkCtx) return E_INVALIDARG_;
    if (dwFlags != URL_MK_LEGACY_ && dwFlags != URL_MK_UNIFORM_ && dwFlags != URL_MK_NO_CANONICALIZE_)
        return E_INVALIDARG_;

    std::u16string url_s;
    if (szURL && !read_guest_wstr(szURL, url_s)) return E_INVALIDARG_;
    GuestBuf gurl;
    WCHAR *url_w = nullptr;
    bool has_url = szURL && !url_s.empty();
    if (has_url) {
        url_w = gurl.set_w(url_s);
        if (!url_w) return E_OUTOFMEMORY_;
    } else if (!pMkCtx) {
        url_w = gurl.set_w_lit(u"");
        if (!url_w) return E_OUTOFMEMORY_;
    }
    std::u16string().swap(url_s);

    DWORD uri_flags = (dwFlags == URL_MK_NO_CANONICALIZE_) ? Uri_CREATE_NO_CANONICALIZE_
                      : (dwFlags == URL_MK_LEGACY_ ? (Uri_CREATE_CANONICALIZE_ | Uri_CREATE_FILE_USE_DOS_PATH_)
                                                   : Uri_CREATE_CANONICALIZE_);
    auto rel_unk = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
    tt::CallRefs refs;
    IUri_ *final_uri = nullptr;
    HRESULT hr = S_OK;

    if (pMkCtx) {
        IUri_ *base = nullptr;
        hr = uri_from_moniker(pMkCtx, &base);
        if (FAILED(hr) || !base) return FAILED(hr) ? hr : MK_E_SYNTAX_;
        refs.hold(base, rel_unk);
        if (!has_url) {
            final_uri = base;
        } else {
            DWORD combine_flags = (dwFlags == URL_MK_NO_CANONICALIZE_) ? URL_DONT_SIMPLIFY_
                                  : (dwFlags == URL_MK_LEGACY_ ? URL_FILE_USE_PATHURL_ : 0u);
            hr = tt_CoInternetCombineUrlEx(base, url_w, combine_flags, &final_uri, 0);
            if (SUCCEEDED(hr) && final_uri) refs.hold(final_uri, rel_unk);
            refs.undo(base);
            if (FAILED(hr) || !final_uri) return FAILED(hr) ? hr : MK_E_SYNTAX_;
        }
    } else {
        hr = tt_CreateUri(url_w, uri_flags | Uri_CREATE_ALLOW_RELATIVE_ | Uri_CREATE_ALLOW_IMPLICIT_FILE_SCHEME_, 0, &final_uri);
        if (FAILED(hr) || !final_uri) return FAILED(hr) ? hr : MK_E_SYNTAX_;
        refs.hold(final_uri, rel_unk);
    }

    refs.give(final_uri);
    ComPin<IUri_> u_pin(tt::ComBoxNode<IUri_>::adopt(final_uri));
    if (!u_pin) return E_OUTOFMEMORY;
    UrlMoniker *mk = new (std::nothrow) UrlMoniker(ComSlot<IUri_>(u_pin.take()));
    return tt::com_publish_owned(ppmk, static_cast<ttcom::IMoniker *>(mk), mk);
}

static WINAPI HRESULT tt_CreateURLMoniker(ttcom::IMoniker *pMkCtx, const WCHAR *szURL, ttcom::IMoniker **ppmk)
{
    return tt_CreateURLMonikerEx(pMkCtx, szURL, ppmk, URL_MK_LEGACY_);
}

static WINAPI HRESULT tt_CreateURLMonikerEx2(ttcom::IMoniker *pMkCtx, IUri_ *pUri, ttcom::IMoniker **ppmk, DWORD dwFlags)
{
    if (!ppmk || !zero_out(ppmk)) return E_INVALIDARG_;
    if (!pUri || !tt_probe_com_iface(pUri, 3, true)) return E_INVALIDARG_;
    if (dwFlags != URL_MK_LEGACY_ && dwFlags != URL_MK_UNIFORM_ && dwFlags != URL_MK_NO_CANONICALIZE_)
        return E_INVALIDARG_;

    auto rel_unk = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
    tt::CallRefs refs;
    IUri_ *final_uri = nullptr;
    if (pMkCtx) {
        IUri_ *base = nullptr;
        HRESULT hr = uri_from_moniker(pMkCtx, &base);
        if (FAILED(hr) || !base) return FAILED(hr) ? hr : MK_E_SYNTAX_;
        refs.hold(base, rel_unk);
        DWORD combine_flags = (dwFlags == URL_MK_NO_CANONICALIZE_) ? URL_DONT_SIMPLIFY_
                              : (dwFlags == URL_MK_LEGACY_ ? URL_FILE_USE_PATHURL_ : 0u);
        hr = tt_CoInternetCombineIUri(base, pUri, combine_flags, &final_uri, 0);
        if (SUCCEEDED(hr) && final_uri) refs.hold(final_uri, rel_unk);
        refs.undo(base);
        if (FAILED(hr) || !final_uri) return FAILED(hr) ? hr : MK_E_SYNTAX_;
    } else {
        final_uri = pUri;
        { tt::AppCall app; final_uri->AddRef(); }
        refs.hold(final_uri, rel_unk);
    }

    refs.give(final_uri);
    ComPin<IUri_> u_pin(tt::ComBoxNode<IUri_>::adopt(final_uri));
    if (!u_pin) return E_OUTOFMEMORY;
    UrlMoniker *mk = new (std::nothrow) UrlMoniker(ComSlot<IUri_>(u_pin.take()));
    return tt::com_publish_owned(ppmk, static_cast<ttcom::IMoniker *>(mk), mk);
}

static WINAPI HRESULT tt_IsAsyncMoniker(ttcom::IMoniker *pmk)
{
    if (!pmk || !tt_probe_com_iface(pmk, 3, true)) return E_INVALIDARG_;
    tt::IUnknown *unk = nullptr;
    HRESULT hr = um_qi_local(pmk, IID_IAsyncMoniker_, &unk);
    if (SUCCEEDED(hr) && unk) {
        if (tt_probe_com_iface(unk, 3, true)) { tt::AppCall app; unk->Release(); }
        return S_OK;
    }
    return S_FALSE;
}

static WINAPI HRESULT tt_IsValidURL(ttcom::IBindCtx *pBC, const WCHAR *szURL, DWORD dwReserved)
{
    (void)pBC;
    if (dwReserved != 0 || !szURL) return E_INVALIDARG_;
    std::u16string s;
    if (!read_guest_wstr(szURL, s)) return E_INVALIDARG_;
    if (s.empty()) return S_FALSE;
    IUri_ *uri = nullptr;
    HRESULT hr = tt_CreateUri((const WCHAR *)s.c_str(), Uri_CREATE_CANONICALIZE_, 0, &uri);
    if (FAILED(hr) || !uri) return S_FALSE;
    BOOL has_abs = FALSE;
    uri->HasProperty(Uri_PROPERTY_ABSOLUTE_URI_, &has_abs);
    uri->Release();
    return has_abs ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_MkParseDisplayNameEx(ttcom::IBindCtx *pbc, const WCHAR *szDisplayName, ULONG *pchEaten, ttcom::IMoniker **ppmk)
{
    if (!pbc || !szDisplayName || !pchEaten || !ppmk) return E_INVALIDARG_;
    if (!tt_mem_writable(pchEaten, sizeof(ULONG)) || !tt_mem_writable(ppmk, sizeof(ttcom::IMoniker *)))
        return E_POINTER;

    std::u16string disp;
    if (!read_guest_wstr(szDisplayName, disp) || disp.empty()) return E_INVALIDARG_;

    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pchEaten), 0u) || !tt::com_clear(ppmk))
        return E_POINTER;

    /* Recognize only known/registered URL schemes as URL monikers (so "clsid:..." delegates to ole32!MkParseDisplayName
     * and unregistered schemes fail instead of silently producing a URL moniker). */
    size_t colon = std::u16string::npos;
    if (is_ascii_alpha(disp[0])) {
        for (size_t i = 1; i < disp.size(); i++) {
            char16_t c = disp[i];
            if (c == ':') { colon = i; break; }
            if (!is_ascii_alpha(c) && !is_ascii_digit(c) && c != '+' && c != '-' && c != '.') break;
        }
    }
    if (colon != std::u16string::npos && colon >= 2) {
        std::string sc = ascii_lower((const WCHAR *)disp.c_str(), colon);
        bool is_url_scheme = (sc == "http" || sc == "https" || sc == "ftp" || sc == "file" ||
                              sc == "gopher" || sc == "res" || sc == "about" || sc == "mk" ||
                              sc == "its" || sc == "mailto" || sc == "javascript" || sc == "vbscript" ||
                              sc == "news" || sc == "snews" || sc == "nntp" || sc == "telnet" ||
                              sc == "data" || sc == "mhtml" || sc == "blob");
        if (!is_url_scheme) {
            tt::IUnknown *cf = nullptr;
            if (g_session.find_namespace(sc, &cf, nullptr) && cf) {
                tt::com_release_safe(cf);
                is_url_scheme = true;
            }
        }
        if (is_url_scheme) {
            ttcom::IMoniker *mk = nullptr;
            HRESULT hr = tt_CreateURLMonikerEx(nullptr, (const WCHAR *)disp.c_str(), &mk, URL_MK_LEGACY_);
            if (SUCCEEDED(hr) && mk) {
                if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pchEaten), (uint32_t)disp.size())) {
                    tt::com_release_safe(mk);
                    return E_POINTER;
                }
                if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppmk), mk)) {
                    (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pchEaten), 0u);
                    tt::com_release_safe(mk);
                    return E_POINTER;
                }
                return S_OK;
            }
        }
    }

    auto mkp = reinterpret_cast<HRESULT (WINAPI *)(ttcom::IBindCtx *, const WCHAR *, ULONG *, ttcom::IMoniker **)>(UM_API("ole32", "MkParseDisplayName"));
    return mkp ? mkp(pbc, szDisplayName, pchEaten, ppmk) : MK_E_SYNTAX_;
}

static WINAPI HRESULT tt_BindAsyncMoniker(ttcom::IMoniker *pmk, DWORD grfOpt, IBindStatusCallback_ *pbsc,
                                          const GUID *iidResult, void **ppvResult)
{
    (void)grfOpt;
    if (!ppvResult || !tt::com_clear(ppvResult)) return E_INVALIDARG_;
    if (!pmk || !tt_probe_com_slots(pmk, { 8 }, false) || !iidResult || !tt_mem_readable(iidResult, sizeof(GUID))) return E_INVALIDARG_;

    ttcom::IBindCtx *bc = nullptr;
    HRESULT hr = tt_CreateAsyncBindCtxEx(nullptr, 0, pbsc, nullptr, &bc, 0);
    if (FAILED(hr) || !bc) return FAILED(hr) ? hr : E_OUTOFMEMORY_;
    tt::CallRefs refs;
    refs.hold(bc, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    GUID iid;
    memcpy(&iid, iidResult, sizeof iid);
    { tt::AppCall app; hr = pmk->BindToObject(bc, nullptr, iid, ppvResult); }
    return hr;
}

/* ---- Session Options, User Agent, Media Types, ClassFileOrMime, Hlink & Misc ---- */

static WINAPI HRESULT tt_MapBrowserEmulationModeToUserAgent(const DWORD *arg, WCHAR **ua)
{
    if (!ua || !tt::com_clear(ua)) return E_INVALIDARG_;
    if (!arg || !tt_mem_readable(arg, sizeof(DWORD))) return E_INVALIDARG_;
    DWORD ver = 0;
    if (!tt_peek_copy(&ver, arg, sizeof ver)) return E_INVALIDARG_;
    pthread_mutex_lock(&g_ua_lock);
    bool custom = !g_user_agent.empty();
    std::string s = custom ? g_user_agent : std::string();
    pthread_mutex_unlock(&g_ua_lock);
    if (!custom) {
        if (ver != 5 && ver < 7) return E_FAIL_;
        s = ua_for_version(ver);
    }
    std::u16string w = tt_ascii_to_u16(s.c_str());
    return dup_co_wstr((const WCHAR *)w.c_str(), ua);
}

static WINAPI HRESULT tt_ObtainUserAgentString(DWORD dwOption, char *pszUAOut, DWORD *cbSize)
{
    if (dwOption > 0xFFFFu || !pszUAOut || !cbSize) return E_INVALIDARG_;
    if (!tt_mem_writable(cbSize, sizeof(DWORD))) return E_POINTER;

    std::string ua = ua_for_version(dwOption);
    DWORD need = (DWORD)(ua.size() + 1);
    DWORD cap = 0;
    if (!tt_peek_copy(&cap, cbSize, sizeof cap)) return E_POINTER;
    if (cap < need) {
        if (!tt::com_poke_u32_ms(cbSize, need)) return E_POINTER;
        return E_OUTOFMEMORY_;
    }
    if (!tt_poke_copy(pszUAOut, ua.c_str(), need)) return E_POINTER;
    if (!tt::com_poke_u32_ms(cbSize, need)) return E_POINTER;
    return S_OK;
}

static WINAPI HRESULT tt_UrlMkGetSessionOption(DWORD dwOption, void *pBuffer, DWORD dwBufferLength,
                                               DWORD *pdwBufferLengthOut, DWORD dwReserved)
{
    if (!pdwBufferLengthOut || dwReserved != 0) return E_INVALIDARG_;
    if (!tt_mem_writable(pdwBufferLengthOut, sizeof(DWORD))) return E_POINTER;

    if (dwOption == URLMON_OPTION_USERAGENT_) {
        /* Windows answers E_OUTOFMEMORY even when it copied the user agent; a big enough size without a buffer
         * is E_INVALIDARG */
        std::string ua = get_current_ua();
        DWORD need = (DWORD)(ua.size() + 1);
        if (!tt::com_poke_u32_ms(pdwBufferLengthOut, need)) return E_POINTER;
        if (dwBufferLength < need) return E_OUTOFMEMORY_;
        if (!pBuffer) return E_INVALIDARG_;
        if (!tt_poke_copy(pBuffer, ua.c_str(), need)) return E_POINTER;
        return E_OUTOFMEMORY_;
    }
    if (dwOption == URLMON_OPTION_URL_ENCODING_) {
        DWORD need = sizeof(DWORD);
        if (!pBuffer || dwBufferLength < need) return E_INVALIDARG_;   /* size left as it was */
        if (!tt::com_poke_u32_ms(pdwBufferLengthOut, need)) return E_POINTER;
        pthread_mutex_lock(&g_ua_lock);
        DWORD enc = g_url_encoding;
        pthread_mutex_unlock(&g_ua_lock);
        if (!tt_poke_copy(pBuffer, &enc, sizeof enc)) return E_POINTER;
        return S_OK;
    }
    return E_INVALIDARG_;
}

static WINAPI HRESULT tt_UrlMkSetSessionOption(DWORD dwOption, void *pBuffer, DWORD dwBufferLength, DWORD dwReserved)
{
    if (dwReserved != 0) return E_INVALIDARG_;
    if (dwOption == URLMON_OPTION_USERAGENT_) {
        if (!pBuffer || dwBufferLength == 0) return E_INVALIDARG_;
        if (!tt_mem_readable(pBuffer, dwBufferLength)) return E_POINTER;
        tt::TryBuf tb;
        char chunk[2048];
        DWORD off = 0;
        while (off < dwBufferLength) {
            DWORD n = (dwBufferLength - off) < sizeof(chunk) ? (dwBufferLength - off) : (DWORD)sizeof(chunk);
            if (!tt_peek_copy(chunk, static_cast<const char *>(pBuffer) + off, n)) return E_POINTER;
            DWORD stop = 0;
            while (stop < n && chunk[stop]) stop++;
            if (stop > 0 && !tb.append(chunk, stop)) return E_OUTOFMEMORY_;
            if (stop < n) break;
            off += n;
        }
        std::string ua(reinterpret_cast<const char *>(tb.data()), tb.size());
        pthread_mutex_lock(&g_ua_lock);
        g_user_agent = std::move(ua);
        pthread_mutex_unlock(&g_ua_lock);
        return S_OK;
    }
    if (dwOption == URLMON_OPTION_USERAGENT_REFRESH_) {
        pthread_mutex_lock(&g_ua_lock);
        g_user_agent.clear();
        pthread_mutex_unlock(&g_ua_lock);
        return S_OK;
    }
    if (dwOption == URLMON_OPTION_URL_ENCODING_) {
        if (!pBuffer || dwBufferLength < sizeof(DWORD)) return E_INVALIDARG_;
        if (!tt_mem_readable(pBuffer, sizeof(DWORD))) return E_POINTER;
        DWORD enc = 0;
        memcpy(&enc, pBuffer, sizeof enc);
        pthread_mutex_lock(&g_ua_lock);
        g_url_encoding = enc;
        pthread_mutex_unlock(&g_ua_lock);
        return S_OK;
    }
    if (dwOption == URLMON_OPTION_USE_BINDSTRINGCREDS_ || dwOption == URLMON_OPTION_USE_BROWSERAPPSDOCUMENTS_)
        return S_OK;
    return E_INVALIDARG_;
}

struct HIT_LOGGING_INFO_ {
    DWORD dwStructSize;
    char *lpszLoggedUrlName;
    WORD StartTime[8];
    WORD EndTime[8];
    char *lpszExtendedInfo;
};
static_assert(sizeof(HIT_LOGGING_INFO_) == (TT_64 ? 56 : 44));

static pthread_mutex_t g_urlmon_ext_lock = PTHREAD_MUTEX_INITIALIZER;
static std::map<std::string, WORD> g_media_type_cf;
static std::map<std::string, GUID> g_media_type_cls_global;
struct SoftDistAdState {
    DWORD ad_state = 0;
    DWORD ver_ms = 0;
    DWORD ver_ls = 0;
};
static std::map<std::u16string, SoftDistAdState> g_softdist_ads;
static std::vector<std::string> g_hit_log_urls;
static DWORD g_zones_reinit_gen = 1;

static std::string to_lower_ascii_str(const std::string &s)
{
    std::string out = s;
    for (char &c : out) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    return out;
}

class MediaTypeClassBagImpl final : public tt::Com<MediaTypeClassBagImpl, IMediaTypeClassBag_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::map<std::string, GUID> map_;
public:
    ~MediaTypeClassBagImpl() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown || *piid == IID_IMediaTypeClassBag_)
            return tt::com_publish(out, static_cast<IMediaTypeClassBag_ *>(this), this);
        return E_NOINTERFACE;
    }
    HRESULT WINAPI SetClass(const char *mime, const GUID *clsid) override
    {
        std::string m;
        GUID g{};
        if (!mime || !clsid || !read_guest_astr(mime, m) || !tt_probe_peek_copy(&g, clsid, sizeof g))
            return E_INVALIDARG_;
        pthread_mutex_lock(&mu_);
        auto it = map_.find(m);
        if (it != map_.end()) {
            it->second = g;
        } else {
            if (!tt::try_alloc_probe(sizeof(decltype(map_)::value_type) + 64u)) {
                pthread_mutex_unlock(&mu_);
                return E_OUTOFMEMORY_;
            }
            map_.emplace(std::move(m), g);
        }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetClass(const char *mime, GUID *clsid) override
    {
        std::string m;
        if (!mime || !clsid || !read_guest_astr(mime, m) || !tt_mem_writable(clsid, sizeof(GUID)))
            return E_INVALIDARG_;
        GUID g{};
        bool found = false;
        pthread_mutex_lock(&mu_);
        auto it = map_.find(m);
        if (it != map_.end()) { g = it->second; found = true; }
        pthread_mutex_unlock(&mu_);
        if (!found) return E_FAIL_;
        return tt_poke_copy(clsid, &g, sizeof(GUID)) ? S_OK : E_POINTER;
    }
};

static bool probe_bindctx(ttcom::IBindCtx *pBC)
{
    if (!pBC || !tt_mem_readable(pBC, sizeof(void *))) return false;
    void *vt = nullptr;
    memcpy(&vt, pBC, sizeof vt);
    return vt && tt_mem_readable(vt, 13 * sizeof(void *));
}

static WINAPI HRESULT tt_RegisterMediaTypes(UINT ctypes, const char *const *rgszTypes, WORD *rgcfTypes)
{
    if (ctypes == 0 || !rgszTypes || !rgcfTypes) return E_INVALIDARG_;
    size_t ptr_bytes = 0, cf_bytes = 0;
    if (!tt::checked_mul((size_t)ctypes, sizeof(const char *), &ptr_bytes) || !tt_mem_readable(rgszTypes, ptr_bytes))
        return E_POINTER;
    if (!tt::checked_mul((size_t)ctypes, sizeof(WORD), &cf_bytes) || !tt_mem_writable(rgcfTypes, cf_bytes))
        return E_POINTER;
    auto regcf = reinterpret_cast<UINT (WINAPI *)(const char *)>(UM_API("user32", "RegisterClipboardFormatA"));
    if (!regcf) return E_FAIL_;
    for (UINT i = 0; i < ctypes; i++) {
        const char *name = nullptr;
        if (!tt_peek_copy(&name, rgszTypes + i, sizeof name)) return E_POINTER;
        if (!name) return E_INVALIDARG_;
        std::string name_s;
        if (!read_guest_astr(name, name_s) || name_s.empty()) return E_POINTER;
        UINT cf = regcf(name_s.c_str());
        if (!cf) return E_FAIL_;
        WORD w = (WORD)cf;
        if (!tt_poke_copy(rgcfTypes + i, &w, sizeof w)) return E_POINTER;
        std::string low = to_lower_ascii_str(name_s);
        pthread_mutex_lock(&g_urlmon_ext_lock);
        auto mit = g_media_type_cf.find(low);
        if (mit != g_media_type_cf.end()) {
            mit->second = w;
        } else {
            if (!tt::try_alloc_probe(sizeof(decltype(g_media_type_cf)::value_type) + 64u)) {
                pthread_mutex_unlock(&g_urlmon_ext_lock);
                return E_OUTOFMEMORY_;
            }
            g_media_type_cf.emplace(std::move(low), w);
        }
        pthread_mutex_unlock(&g_urlmon_ext_lock);
    }
    return S_OK;
}

static WINAPI HRESULT tt_FindMediaType(const char *rgszTypes, WORD *rgcfTypes)
{
    if (!rgszTypes || !rgcfTypes) return E_INVALIDARG_;
    if (!tt_mem_writable(rgcfTypes, sizeof(WORD))) return E_POINTER;
    std::string name_s;
    if (!read_guest_astr(rgszTypes, name_s) || name_s.empty()) return E_INVALIDARG_;
    std::string low = to_lower_ascii_str(name_s);
    {
        pthread_mutex_lock(&g_urlmon_ext_lock);
        auto it = g_media_type_cf.find(low);
        if (it != g_media_type_cf.end()) {
            WORD w = it->second;
            pthread_mutex_unlock(&g_urlmon_ext_lock);
            return tt_poke_copy(rgcfTypes, &w, sizeof w) ? S_OK : E_POINTER;
        }
        pthread_mutex_unlock(&g_urlmon_ext_lock);
    }
    auto regcf = reinterpret_cast<UINT (WINAPI *)(const char *)>(UM_API("user32", "RegisterClipboardFormatA"));
    if (!regcf) return E_FAIL_;
    UINT cf = regcf(name_s.c_str());
    if (!cf) return E_FAIL_;
    WORD w = (WORD)cf;
    if (!tt_poke_copy(rgcfTypes, &w, sizeof w)) return E_POINTER;
    pthread_mutex_lock(&g_urlmon_ext_lock);
    auto mit = g_media_type_cf.find(low);
    if (mit != g_media_type_cf.end()) mit->second = w;
    else if (tt::try_alloc_probe(sizeof(decltype(g_media_type_cf)::value_type) + 64u))
        g_media_type_cf.emplace(std::move(low), w);
    pthread_mutex_unlock(&g_urlmon_ext_lock);
    return S_OK;
}

static WINAPI HRESULT tt_RegisterMediaTypeClass(ttcom::IBindCtx *pBC, UINT ctypes, const char *const *rgszTypes,
                                                const GUID *rgclsID, DWORD reserved)
{
    if (reserved != 0 || ctypes == 0 || !rgszTypes || !rgclsID) return E_INVALIDARG_;
    if (pBC && !probe_bindctx(pBC)) return E_POINTER;
    size_t ptr_bytes = 0, cls_bytes = 0;
    if (!tt::checked_mul((size_t)ctypes, sizeof(const char *), &ptr_bytes) || !tt_mem_readable(rgszTypes, ptr_bytes))
        return E_POINTER;
    if (!tt::checked_mul((size_t)ctypes, sizeof(GUID), &cls_bytes) || !tt_mem_readable(rgclsID, cls_bytes))
        return E_POINTER;
    std::vector<std::pair<std::string, GUID>> items;
    for (UINT i = 0; i < ctypes; i++) {
        const char *name = nullptr;
        if (!tt_peek_copy(&name, rgszTypes + i, sizeof name)) return E_POINTER;
        if (!name) return E_INVALIDARG_;
        std::string s;
        if (!read_guest_astr(name, s) || s.empty()) return E_POINTER;
        GUID g = {};
        if (!tt_peek_copy(&g, rgclsID + i, sizeof g)) return E_POINTER;
        items.emplace_back(to_lower_ascii_str(s), g);
    }
    if (pBC) {
        if (!tt_probe_com_slots(pBC, { 10 }, false)) return E_POINTER;
        auto *hitems = new (std::nothrow) std::vector<std::pair<std::string, GUID>>(std::move(items));
        if (!hitems) return E_OUTOFMEMORY_;
        tt::UnwindUndo items_undo(hitems, [](void *p) { delete static_cast<std::vector<std::pair<std::string, GUID>> *>(p); });
        GuestBuf gkey, gtype, gstage;
        WCHAR *key_w = gkey.set_w_lit(u"_TT_MEDIA_TYPE_CLASSES_");
        struct RegStage { GUID iid; tt::IUnknown *unk; void *bag; GUID g; };
        auto *st = static_cast<RegStage *>(gstage.alloc(sizeof(RegStage)));
        if (!key_w || !st) { items_undo.end(); delete hitems; return E_OUTOFMEMORY_; }
        memset(st, 0, sizeof(*st));
        st->iid = IID_IMediaTypeClassBag_;
        tt::CallRefs refs;
        IMediaTypeClassBag_ *bag = nullptr;
        HRESULT ghr;
        { tt::AppCall app; ghr = pBC->GetObjectParam(key_w, &st->unk); }
        if (SUCCEEDED(ghr) && st->unk) {
            tt::IUnknown *unk = st->unk;
            refs.hold(unk, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            HRESULT qhr = E_NOINTERFACE;
            if (tt_probe_com_slots(unk, { 0 }, false)) { tt::AppCall app; qhr = unk->QueryInterface(st->iid, &st->bag); }
            if (SUCCEEDED(qhr) && st->bag) {
                bag = static_cast<IMediaTypeClassBag_ *>(st->bag);
                refs.hold(bag, [](void *p) { tt::com_release_safe(static_cast<IMediaTypeClassBag_ *>(p)); });
            }
            refs.undo(unk);
        }
        if (!bag) {
            if (!tt_probe_com_slots(pBC, { 9 }, false)) { items_undo.end(); delete hitems; return E_POINTER; }
            MediaTypeClassBagImpl *nb = new (std::nothrow) MediaTypeClassBagImpl();
            if (!nb) { items_undo.end(); delete hitems; return E_OUTOFMEMORY_; }
            tt::UnwindUndo drop_nb(nb, [](void *p) { ((MediaTypeClassBagImpl *)p)->Release(); }, false);
            HRESULT hr;
            { tt::AppCall app; hr = pBC->RegisterObjectParam(key_w, nb); }
            drop_nb.end();
            if (FAILED(hr)) { nb->Release(); items_undo.end(); delete hitems; return hr; }
            bag = nb;
            refs.hold(bag, [](void *p) { tt::com_release_safe(static_cast<IMediaTypeClassBag_ *>(p)); });
        }
        if (tt_probe_com_slots(bag, { 3 }, false)) {
            for (const auto &it : *hitems) {
                char *ta = gtype.set_a(it.first);
                if (!ta) { items_undo.end(); delete hitems; return E_OUTOFMEMORY_; }
                st->g = it.second;
                { tt::AppCall app; bag->SetClass(ta, &st->g); }
            }
        }
        items_undo.end();
        delete hitems;
        return S_OK;
    }
    pthread_mutex_lock(&g_urlmon_ext_lock);
    for (auto &it : items) {
        auto mit = g_media_type_cls_global.find(it.first);
        if (mit != g_media_type_cls_global.end()) {
            mit->second = it.second;
        } else {
            if (!tt::try_alloc_probe(sizeof(decltype(g_media_type_cls_global)::value_type) + 64u)) {
                pthread_mutex_unlock(&g_urlmon_ext_lock);
                return E_OUTOFMEMORY_;
            }
            g_media_type_cls_global.emplace(std::move(it.first), it.second);
        }
    }
    pthread_mutex_unlock(&g_urlmon_ext_lock);
    return S_OK;
}

static WINAPI HRESULT tt_FindMediaTypeClass(ttcom::IBindCtx *pBC, const char *szType, GUID *pclsID, DWORD reserved)
{
    if (reserved != 0 || !szType || !pclsID) return E_INVALIDARG_;
    if (pBC && !probe_bindctx(pBC)) return E_POINTER;
    if (!tt_poke_zero(pclsID, sizeof(GUID))) return E_POINTER;
    struct FindStrBufs { std::string type_s, low; std::u16string wtype; };
    tt::Box<FindStrBufs> fb;
    if (!fb) return E_OUTOFMEMORY_;
    if (!read_guest_astr(szType, fb->type_s) || fb->type_s.empty()) return E_INVALIDARG_;
    fb->low = to_lower_ascii_str(fb->type_s);
    if (pBC) {
        if (!tt_probe_com_slots(pBC, { 10 }, false)) return E_POINTER;
        GuestBuf gkey, glow, gstage;
        WCHAR *key_w = gkey.set_w_lit(u"_TT_MEDIA_TYPE_CLASSES_");
        char *low_a = glow.set_a(fb->low);
        struct FindStage { GUID iid; tt::IUnknown *unk; void *bag; GUID g; };
        auto *st = static_cast<FindStage *>(gstage.alloc(sizeof(FindStage)));
        if (!key_w || !low_a || !st) return E_OUTOFMEMORY_;
        memset(st, 0, sizeof(*st));
        st->iid = IID_IMediaTypeClassBag_;
        HRESULT ghr;
        { tt::AppCall app; ghr = pBC->GetObjectParam(key_w, &st->unk); }
        if (SUCCEEDED(ghr) && st->unk) {
            tt::IUnknown *unk = st->unk;
            auto rel_unk = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
            tt::CallRefs refs;
            refs.hold(unk, rel_unk);
            HRESULT qhr = E_NOINTERFACE;
            if (tt_probe_com_slots(unk, { 0 }, false)) { tt::AppCall app; qhr = unk->QueryInterface(st->iid, &st->bag); }
            if (SUCCEEDED(qhr) && st->bag) {
                auto *bag = static_cast<IMediaTypeClassBag_ *>(st->bag);
                refs.hold(bag, rel_unk);
                HRESULT hr = E_FAIL_;
                if (tt_probe_com_slots(bag, { 4 }, false)) { tt::AppCall app; hr = bag->GetClass(low_a, &st->g); }
                if (SUCCEEDED(hr)) {
                    GUID g = st->g;
                    if (!tt_poke_copy(pclsID, &g, sizeof g)) return E_POINTER;
                    return S_OK;
                }
            }
        }
    }
    {
        pthread_mutex_lock(&g_urlmon_ext_lock);
        auto it = g_media_type_cls_global.find(fb->low);
        if (it != g_media_type_cls_global.end()) {
            GUID g = it->second;
            pthread_mutex_unlock(&g_urlmon_ext_lock);
            if (!tt_poke_copy(pclsID, &g, sizeof g)) return E_POINTER;
            return S_OK;
        }
        pthread_mutex_unlock(&g_urlmon_ext_lock);
    }
    fb->wtype = tt_ascii_to_u16(fb->low.c_str());
    return tt_GetClassFileOrMime(pBC, nullptr, nullptr, 0, (const WCHAR *)fb->wtype.c_str(), 0, pclsID);
}

static WINAPI HRESULT tt_GetClassFileOrMime(ttcom::IBindCtx *pBC, const WCHAR *szFilename, void *pBuffer, DWORD cbSize,
                                            const WCHAR *szMime, DWORD dwReserved, GUID *pclsid)
{
    (void)dwReserved;
    if (!pclsid || !tt_poke_zero(pclsid, sizeof(GUID))) return E_INVALIDARG_;
    if (!szFilename && (!pBuffer || !cbSize) && !szMime) return E_INVALIDARG_;

    std::u16string filename_s, mime_in;
    const WCHAR *fn_p = nullptr, *mime_p = nullptr;
    if (szFilename) {
        if (!read_guest_wstr(szFilename, filename_s)) return E_INVALIDARG_;
        fn_p = (const WCHAR *)filename_s.c_str();
    }
    if (szMime) {
        if (!read_guest_wstr(szMime, mime_in)) return E_INVALIDARG_;
        mime_p = (const WCHAR *)mime_in.c_str();
    }

    std::u16string mime_s;
    WCHAR *detected = nullptr;
    if (SUCCEEDED(tt_FindMimeFromData(pBC, fn_p, pBuffer, cbSize, mime_p, 0, &detected, 0)) && detected) {
        mime_s.assign((const char16_t *)detected, tt_wcslen(detected));
        tt_CoTaskMemFree(detected);
    } else if (szMime) {
        mime_s = mime_in;
    }
    if (!mime_s.empty()) {
        /* Look up HKCR\MIME\Database\Content Type\<mime> -> CLSID */
        std::u16string key = u"MIME\\Database\\Content Type\\" + mime_s;

        auto regget = reinterpret_cast<LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *)>(UM_API("advapi32", "RegGetValueW"));
        auto clsid_from_str = reinterpret_cast<HRESULT (WINAPI *)(const WCHAR *, GUID *)>(UM_API("ole32", "CLSIDFromString"));
        if (regget && clsid_from_str) {
            WCHAR clsid_str[64] = {};
            DWORD bytes = sizeof clsid_str;
            if (!regget((HANDLE)(ULONG_PTR)0x80000000 /* HKEY_CLASSES_ROOT */, (const WCHAR *)key.c_str(),
                        (const WCHAR *)u"CLSID", 2 /* RRF_RT_REG_SZ */, nullptr, clsid_str, &bytes) && clsid_str[0]) {
                GUID g = {};
                if (SUCCEEDED(clsid_from_str(clsid_str, &g)))
                    return tt_poke_copy(pclsid, &g, sizeof g) ? S_OK : E_POINTER;
            }
        }
    }

    if (fn_p) {
        auto gcf = reinterpret_cast<HRESULT (WINAPI *)(const WCHAR *, GUID *)>(UM_API("ole32", "GetClassFile"));
        if (gcf) {
            GUID g = {};
            if (SUCCEEDED(gcf(fn_p, &g)))
                return tt_poke_copy(pclsid, &g, sizeof g) ? S_OK : E_POINTER;
        }
    }
    tt_set_last_error(ERROR_FILE_NOT_FOUND);
    return REGDB_E_CLASSNOTREG;
}

static WINAPI HRESULT tt_HlinkSimpleNavigateToMoniker(ttcom::IMoniker *pmkTarget, const WCHAR *szLocation,
                                                      const WCHAR *szTargetFrameName, tt::IUnknown *pUnk,
                                                      ttcom::IBindCtx *pbc, IBindStatusCallback_ *pbsc,
                                                      DWORD grfHLNF, DWORD dwReserved)
{
    (void)szLocation; (void)szTargetFrameName;
    if (dwReserved != 0) return E_INVALIDARG_;
    if (!pmkTarget && !szLocation) return E_INVALIDARG_;
    auto rel_unk = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
    tt::CallRefs refs;
    if (pUnk) {
        if (!tt_probe_com_iface(pUnk, 3, true)) return E_INVALIDARG_;
        IHlinkFrame_ *frame = nullptr;
        HRESULT qhr = um_qi_local(pUnk, IID_IHlinkFrame_, &frame);
        if (SUCCEEDED(qhr) && frame) {
            refs.hold(frame, rel_unk);
            if (!tt_probe_com_iface(frame, 6, true)) return E_INVALIDARG_;
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = frame->Navigate(grfHLNF, pbc, pbsc, nullptr); }
            return hr;
        }
    }
    if (pmkTarget) {
        if (!tt_probe_com_iface(pmkTarget, 10, true)) return E_INVALIDARG_;
        if (pbc && !tt_probe_com_iface(pbc, 13, true)) return E_INVALIDARG_;
        if (pbsc && !tt_probe_com_iface(pbsc, 3, true)) return E_INVALIDARG_;
        ttcom::IBindCtx *bc = pbc;
        if (!bc) {
            auto cbc = reinterpret_cast<HRESULT (WINAPI *)(DWORD, ttcom::IBindCtx **)>(UM_API("ole32", "CreateBindCtx"));
            if (!cbc || FAILED(cbc(0, &bc)) || !bc) return E_FAIL_;
            refs.hold(bc, rel_unk);
        }
        if (pbsc) tt_RegisterBindStatusCallback(bc, pbsc, nullptr, 0);
        tt::IUnknown *obj = nullptr;
        HRESULT hr = E_FAIL_;
        GUID g_unk = IID_IUnknown;
        { tt::AppCall app; hr = pmkTarget->BindToObject(bc, nullptr, g_unk, (void **)&obj); }
        if (obj) refs.hold(obj, rel_unk);
        return hr;
    }
    return E_FAIL_;
}

static WINAPI HRESULT tt_HlinkSimpleNavigateToString(const WCHAR *szTarget, const WCHAR *szLocation,
                                                     const WCHAR *szTargetFrameName, tt::IUnknown *pUnk,
                                                     ttcom::IBindCtx *pbc, IBindStatusCallback_ *pbsc,
                                                     DWORD grfHLNF, DWORD dwReserved)
{
    if (dwReserved != 0) return E_INVALIDARG_;
    if (!szTarget && !szLocation) return E_INVALIDARG_;
    if (pUnk && !com_vtbl_ok(pUnk, 1)) return E_INVALIDARG_;
    tt::CallRefs refs;
    ttcom::IMoniker *mk = nullptr;
    if (szTarget) {
        std::u16string target_s;
        if (!read_guest_wstr(szTarget, target_s)) return E_INVALIDARG_;
        if (!target_s.empty()) {
            HRESULT hr = tt_CreateURLMonikerEx(nullptr, (const WCHAR *)target_s.c_str(), &mk, URL_MK_LEGACY_);
            if (FAILED(hr)) return hr;
            if (mk) refs.hold(mk, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        }
    }
    return tt_HlinkSimpleNavigateToMoniker(mk, szLocation, szTargetFrameName, pUnk, pbc, pbsc, grfHLNF, dwReserved);
}

static WINAPI HRESULT tt_HlinkNavigateString(tt::IUnknown *pUnk, const WCHAR *szTarget)
{
    return tt_HlinkSimpleNavigateToString(szTarget, nullptr, nullptr, pUnk, nullptr, nullptr, 0, 0);
}

static WINAPI HRESULT tt_HlinkNavigateMoniker(tt::IUnknown *pUnk, ttcom::IMoniker *pmkTarget)
{
    return tt_HlinkSimpleNavigateToMoniker(pmkTarget, nullptr, nullptr, pUnk, nullptr, nullptr, 0, 0);
}

static HRESULT hlink_nav_dir(tt::IUnknown *pUnk, DWORD hlnf)
{
    if (!pUnk || !tt_probe_com_iface(pUnk, 3, true)) return E_INVALIDARG_;
    IHlinkFrame_ *frame = nullptr;
    HRESULT qhr = um_qi_local(pUnk, IID_IHlinkFrame_, &frame);
    if (FAILED(qhr) || !frame) return FAILED(qhr) ? qhr : E_NOINTERFACE;
    tt::CallRefs refs;
    refs.hold(frame, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    if (!tt_probe_com_iface(frame, 6, true)) return E_INVALIDARG_;
    HRESULT hr = E_FAIL_;
    { tt::AppCall app; hr = frame->Navigate(hlnf, nullptr, nullptr, nullptr); }
    return hr;
}

static WINAPI HRESULT tt_HlinkGoBack(tt::IUnknown *pUnk)
{
    return hlink_nav_dir(pUnk, 0x00000010u /* HLNF_NAVIGATINGBACK */);
}

static WINAPI HRESULT tt_HlinkGoForward(tt::IUnknown *pUnk)
{
    return hlink_nav_dir(pUnk, 0x00000020u /* HLNF_NAVIGATINGFORWARD */);
}

static WINAPI HRESULT tt_CoGetClassObjectFromURL(const GUID *rCLASSID, const WCHAR *szCODE, DWORD dwFileVersionMS,
                                                 DWORD dwFileVersionLS, const WCHAR *szTYPE, ttcom::IBindCtx *pBindCtx,
                                                 DWORD dwClsContext, void *pvReserved, const GUID *riid, void **ppv)
{
    (void)szCODE; (void)dwFileVersionMS; (void)dwFileVersionLS; (void)szTYPE; (void)pBindCtx;
    if (!ppv) return E_INVALIDARG_;
    if (!tt::com_clear(ppv)) return E_INVALIDARG_;
    if (!rCLASSID || !riid) return E_INVALIDARG_;
    if (pvReserved != nullptr) { tt_set_last_error(0); return (HRESULT)0x8000FFFFu; /* E_UNEXPECTED */ }
    if (!tt_mem_readable(rCLASSID, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID))) return E_POINTER;

    auto cgco = reinterpret_cast<HRESULT (WINAPI *)(const GUID *, DWORD, void *, const GUID *, void **)>(UM_API("ole32", "CoGetClassObject"));
    if (cgco) {
        DWORD ctx = dwClsContext ? dwClsContext : 0x17 /* CLSCTX_ALL */;
        HRESULT hr = cgco(rCLASSID, ctx, nullptr, riid, ppv);
        if (SUCCEEDED(hr)) return hr;
    }
    return REGDB_E_CLASSNOTREG;
}

static WINAPI HRESULT tt_FaultInIEFeature(HWND hWnd, uCLSSPEC_ *pClassSpec, void *pQuery, DWORD dwFlags)
{
    (void)hWnd; (void)pQuery; (void)dwFlags;
    if (!pClassSpec || !tt_mem_readable(pClassSpec, sizeof(DWORD))) return E_INVALIDARG_;
    DWORD tyspec = 0;
    memcpy(&tyspec, &pClassSpec->tyspec, sizeof tyspec);
    if (tyspec > 6u /* TYSPEC_PACKAGENAME */) return E_INVALIDARG_;
    if (tyspec == 0 /* TYSPEC_CLSID */ && tt_mem_readable(pClassSpec, sizeof(uCLSSPEC_))) {
        auto cgco = reinterpret_cast<HRESULT (WINAPI *)(const GUID *, DWORD, void *, const GUID *, void **)>(UM_API("ole32", "CoGetClassObject"));
        if (cgco) {
            GUID clsid;
            memcpy(&clsid, &pClassSpec->tagged_union.clsid, sizeof clsid);
            tt::IUnknown *cf = nullptr;
            if (SUCCEEDED(cgco(&clsid, 0x17, nullptr, &IID_IClassFactory, (void **)&cf)) && cf) {
                cf->Release();
                return S_OK;
            }
        }
    }
    return S_FALSE;
}

static bool read_reg_dword_um(HANDLE root, const char16_t *subkey, const char16_t *val_name, DWORD *out)
{
    auto regget = reinterpret_cast<LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *)>(UM_API("advapi32", "RegGetValueW"));
    if (!regget) return false;
    DWORD v = 0, cb = sizeof v;
    LONG r = regget(root, (const WCHAR *)subkey, (const WCHAR *)val_name, 0x00000010 /* RRF_RT_REG_DWORD */, nullptr, &v, &cb);
    if (r == 0 && cb == sizeof v) {
        *out = v;
        return true;
    }
    return false;
}

static WINAPI BOOL tt_IsLoggingEnabledW(const WCHAR *pwszUrl)
{
    if (!pwszUrl) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string url;
    if (!read_guest_wstr(pwszUrl, url) || url.empty()) { tt_set_last_error(0); return FALSE; }

    DWORD val = 0;
    const HANDLE hkcu = (HANDLE)(ULONG_PTR)0x80000001u;
    const HANDLE hklm = (HANDLE)(ULONG_PTR)0x80000002u;
    static const char16_t kInet[] = u"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    if (read_reg_dword_um(hkcu, kInet, u"UrlLogging", &val) ||
        read_reg_dword_um(hkcu, kInet, u"EnableLogging", &val) ||
        read_reg_dword_um(hklm, kInet, u"UrlLogging", &val) ||
        read_reg_dword_um(hklm, kInet, u"EnableLogging", &val))
        return val != 0 ? TRUE : FALSE;
    tt_set_last_error(0);
    return FALSE;
}

static WINAPI BOOL tt_IsLoggingEnabledA(const char *pszUrl)
{
    if (!pszUrl) { tt_set_last_error(0); return FALSE; }
    std::string a;
    if (!read_guest_astr(pszUrl, a) || a.empty()) { tt_set_last_error(0); return FALSE; }
    auto mb2wc = reinterpret_cast<int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int)>(UM_API("kernel32", "MultiByteToWideChar"));
    if (!mb2wc) { tt_set_last_error(0); return FALSE; }
    int need = mb2wc(0 /* CP_ACP */, 0, a.c_str(), -1, nullptr, 0);
    if (need <= 0) { tt_set_last_error(0); return FALSE; }
    std::u16string w((size_t)need, 0);
    if (mb2wc(0, 0, a.c_str(), -1, (WCHAR *)w.data(), need) <= 0) { tt_set_last_error(0); return FALSE; }
    return tt_IsLoggingEnabledW((const WCHAR *)w.c_str());
}

static WINAPI HRESULT tt_AsyncInstallDistributionUnit(const WCHAR *szDistUnit, const WCHAR *szTYPE, const WCHAR *szExt,
                                                      DWORD dwFileVersionMS, DWORD dwFileVersionLS, const WCHAR *szURL,
                                                      ttcom::IBindCtx *pbc, void *pvReserved, DWORD flags)
{
    (void)szDistUnit; (void)szTYPE; (void)szExt; (void)dwFileVersionMS; (void)dwFileVersionLS;
    (void)szURL; (void)pbc; (void)flags;
    if (pvReserved != nullptr) return E_INVALIDARG_;
    return E_NOTIMPL;
}

static WINAPI HRESULT tt_GetSoftwareUpdateInfo(const WCHAR *szDistUnit, SOFTDISTINFO_ *psdi)
{
    if (!szDistUnit || !psdi) return E_INVALIDARG_;
    if (!tt_mem_readable(psdi, sizeof(ULONG))) return E_POINTER;
    ULONG sz = 0;
    if (!tt_peek_copy(&sz, &psdi->cbSize, sizeof sz)) return E_POINTER;
    if (sz < sizeof(SOFTDISTINFO_) || !tt_mem_writable(psdi, sizeof(SOFTDISTINFO_))) return E_INVALIDARG_;
    std::u16string unit;
    if (!read_guest_wstr(szDistUnit, unit)) return E_INVALIDARG_;
    SoftDistAdState found_state{};
    bool found = false;
    pthread_mutex_lock(&g_urlmon_ext_lock);
    auto it = g_softdist_ads.find(unit);
    if (it != g_softdist_ads.end()) {
        found_state = it->second;
        found = true;
    }
    pthread_mutex_unlock(&g_urlmon_ext_lock);
    if (found) {
        if (!tt_poke(&psdi->dwAdState, found_state.ad_state) ||
            !tt_poke(&psdi->dwAdvertisedVersionMS, found_state.ver_ms) ||
            !tt_poke(&psdi->dwAdvertisedVersionLS, found_state.ver_ls))
            return E_POINTER;
        return S_OK;
    }
    return S_FALSE;
}

static WINAPI HRESULT tt_SetSoftwareUpdateAdvertisementState(const WCHAR *szDistUnit, DWORD dwAdState,
                                                             DWORD dwAdvertisedVersionMS, DWORD dwAdvertisedVersionLS)
{
    if (!szDistUnit || dwAdState > 3u) return E_INVALIDARG_;
    std::u16string unit;
    if (!read_guest_wstr(szDistUnit, unit) || unit.empty()) return E_INVALIDARG_;
    pthread_mutex_lock(&g_urlmon_ext_lock);
    auto sit = g_softdist_ads.find(unit);
    if (sit != g_softdist_ads.end()) {
        sit->second = SoftDistAdState{ dwAdState, dwAdvertisedVersionMS, dwAdvertisedVersionLS };
    } else {
        if (!tt::try_alloc_probe(sizeof(decltype(g_softdist_ads)::value_type) + 64u)) {
            pthread_mutex_unlock(&g_urlmon_ext_lock);
            return E_OUTOFMEMORY_;
        }
        g_softdist_ads.emplace(std::move(unit), SoftDistAdState{ dwAdState, dwAdvertisedVersionMS, dwAdvertisedVersionLS });
    }
    pthread_mutex_unlock(&g_urlmon_ext_lock);
    return S_OK;
}

static WINAPI HRESULT tt_Extract(void *dest, const char *szCabName)
{
    if (szCabName && tt_mem_readable(szCabName, 1) && szCabName[0] == '\0') {
        tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return (HRESULT)0x80070003u;
    }
    auto fn = reinterpret_cast<LONG (WINAPI *)(void *, const char *)>(UM_API("cabinet", "Extract"));
    if (!fn) return E_NOTIMPL;
    HRESULT hr = (HRESULT)fn(dest, szCabName);
    if (hr == (HRESULT)0x80070002u && szCabName && tt_mem_readable(szCabName, 1)) {
        if (char *u = tt_win_to_unix(szCabName)) {
            std::string up = u;
            free(u);
            size_t sl = up.find_last_of('/');
            struct stat pst;
            if (sl != std::string::npos && sl > 0 && stat(up.substr(0, sl).c_str(), &pst) != 0) {
                tt_set_last_error(ERROR_PATH_NOT_FOUND);
                return (HRESULT)0x80070003u;
            }
        }
    }
    return hr;
}

/* IsInternetESCEnabledLocal (-noname #108): is IE Enhanced Security Configuration on for this user (ZoneMap
 * "IEHarden", which Server's ESC setting writes; client Windows has none, so off) */
static WINAPI BOOL tt_IsInternetESCEnabledLocal(void)
{
    DWORD val = 0;
    const HANDLE hkcu = (HANDLE)(ULONG_PTR)0x80000001u;
    const HANDLE hklm = (HANDLE)(ULONG_PTR)0x80000002u;
    static const char16_t kZoneMap[] = u"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap";
    if (!ie_security_hklm_only() && read_reg_dword_um(hkcu, kZoneMap, u"IEHarden", &val))
        return val != 0;
    return read_reg_dword_um(hklm, kZoneMap, u"IEHarden", &val) && val != 0;
}

/* IsProtectedModeURL (-noname #111): Win11 26100 (no Internet Explorer) keeps only a stub that ignores its URL and
 * returns 1 (S_FALSE) for every input, NULL too. Its i386 build pops no argument (stdcall@0): declared without
 * parameters so stack cleanup matches Windows for callers that use the SDK prototype (live sweep85 oracle). */
static WINAPI HRESULT tt_IsProtectedModeURL(void) { return 1 /* S_FALSE */; }

static WINAPI BOOL tt_ShouldShowIntranetWarningSecband(DWORD dwReserved)
{
    DWORD val = 0;
    const HANDLE hkcu = (HANDLE)(ULONG_PTR)0x80000001u;
    const HANDLE hklm = (HANDLE)(ULONG_PTR)0x80000002u;
    static const char16_t kMain[] = u"Software\\Microsoft\\Internet Explorer\\Main";
    static const char16_t kZoneMap[] = u"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap";
    if (read_reg_dword_um(hkcu, kMain, u"WarnOnIntranet", &val) ||
        read_reg_dword_um(hklm, kMain, u"WarnOnIntranet", &val))
        return val != 0 ? TRUE : FALSE;
    if (dwReserved == 0 && read_reg_dword_um(hkcu, kZoneMap, u"AutoDetect", &val))
        return val != 0 ? TRUE : FALSE;
    return FALSE;
}

static WINAPI HRESULT tt_GetIUriPriv(IUri_ *pIUri, void **ppIUriPriv)
{
    if (!ppIUriPriv) return E_POINTER;
    if (!zero_out(ppIUriPriv)) return E_POINTER;
    if (!pIUri || !tt_probe_com_iface(pIUri, 3, true)) return E_INVALIDARG_;
    void *res = nullptr;
    HRESULT hr = um_qi_local(pIUri, IID_IUriPriv_, &res);
    if (SUCCEEDED(hr) && res) return tt::com_publish_guest_owned(ppIUriPriv, static_cast<tt::IUnknown *>(res));
    return hr;
}

/* Proxy IBindStatusCallback used by URLOpenBlockingStream / URLOpenStream / URLOpenPullStream / URLDownloadToFile */
class ProxyUrlBsc final : public tt::Com<ProxyUrlBsc, IBindStatusCallback_> {
    LONG own_refs_ = 1;
    IBindStatusCallback_ *inner_;
    IBinding_ *binding_ = nullptr;
    DWORD bindf_;
    bool blocking_;
    bool download_file_;
public:
    /* Adopts an already-AddRef'd inner callback (pre-retained before operator new). */
    ProxyUrlBsc(IBindStatusCallback_ *owned_inner, DWORD bindf, bool blocking, bool download_file = false)
        : inner_(owned_inner), bindf_(bindf), blocking_(blocking), download_file_(download_file) {}
    ~ProxyUrlBsc() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ProxyUrlBsc *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        if (auto *b = self->binding_) {
            self->binding_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(b);
        }
        if (auto *in = self->inner_) {
            self->inner_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(in);
        }
        retry.end();
        delete self;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(ProxyUrlBsc *self) { destroy(self); }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown || *piid == IID_IBindStatusCallback_)
            return tt::com_publish(out, static_cast<IBindStatusCallback_ *>(this), this);
        if (*piid == IID_IBindStatusCallbackEx_) {
            if (download_file_) return E_NOINTERFACE;
            if (!inner_) return E_NOINTERFACE;
            tt::AppCall app;
            return inner_->QueryInterface(iid, out);
        }
        if (*piid == IID_IServiceProvider_um ||
            *piid == IID_IInternetProtocol_um || *piid == IID_IHttpNegotiate_um ||
            *piid == IID_IHttpNegotiate2_um || *piid == IID_IAuthenticate_um) {
            if (!inner_) return E_NOINTERFACE;
            tt::AppCall app;
            return inner_->QueryInterface(iid, out);
        }
        return tt_p2_web_bsc_qi(this, bindf_, nullptr, iid, out);
    }
    HRESULT WINAPI OnStartBinding(DWORD dwReserved, IBinding_ *pib) override
    {
        if (pib && !tt_probe_com_iface(pib, 4, true)) return E_INVALIDARG_;
        tt::CallRefs self_ref;
        AddRef();
        self_ref.hold(this);
        if (binding_) { IBinding_ *old = binding_; binding_ = nullptr; tt::com_release_safe(old); }
        if (pib) { { tt::AppCall app; pib->AddRef(); } binding_ = pib; }
        if (!inner_) return S_OK;
        HRESULT hr = S_OK;
        { tt::AppCall app; hr = inner_->OnStartBinding(dwReserved, pib); }
        if (download_file_ && hr == E_NOTIMPL) return S_OK;
        return hr;
    }
    HRESULT WINAPI GetPriority(LONG *pnPriority) override
    {
        if (!inner_) return S_OK;
        tt::AppCall app;
        return inner_->GetPriority(pnPriority);
    }
    HRESULT WINAPI OnLowResource(DWORD reserved) override
    {
        if (!inner_) return S_OK;
        tt::AppCall app;
        return inner_->OnLowResource(reserved);
    }
    HRESULT WINAPI OnProgress(ULONG ulProgress, ULONG ulProgressMax, ULONG ulStatusCode, const WCHAR *szStatusText) override
    {
        if (!inner_) return S_OK;
        tt::CallRefs self_ref;
        AddRef();
        self_ref.hold(this);
        HRESULT hr = S_OK;
        { tt::AppCall app; hr = inner_->OnProgress(ulProgress, ulProgressMax, ulStatusCode, szStatusText); }
        if (download_file_ && hr == (HRESULT)0x80004004 /* E_ABORT */ && binding_) {
            tt::AppCall app;
            binding_->Abort();
        }
        return hr;
    }
    HRESULT WINAPI OnStopBinding(HRESULT hresult, const WCHAR *szError) override
    {
        tt::CallRefs self_ref;
        AddRef();
        self_ref.hold(this);
        HRESULT hr = S_OK;
        if (inner_) { tt::AppCall app; hr = inner_->OnStopBinding(hresult, szError); }
        if (binding_) { IBinding_ *old = binding_; binding_ = nullptr; tt::com_release_safe(old); }
        return hr;
    }
    HRESULT WINAPI GetBindInfo(DWORD *grfBINDF, BINDINFO_ *pbindinfo) override
    {
        if (inner_) {
            tt::CallRefs self_ref;
            AddRef();
            self_ref.hold(this);
            HRESULT hr = S_OK;
            { tt::AppCall app; hr = inner_->GetBindInfo(grfBINDF, pbindinfo); }
            DWORD f = 0;
            if (grfBINDF && tt_probe_peek_copy(&f, grfBINDF, sizeof f)) {
                if (blocking_) f &= ~(DWORD)(0x1 | 0x2 | 0x80); /* strip BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE | BINDF_PULLDATA */
                if (download_file_) {
                    f &= ~(DWORD)(0x1 | 0x2); /* strip BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE */
                    f |= 0x80u /* BINDF_PULLDATA */;
                }
                tt_probe_poke_copy(grfBINDF, &f, sizeof f);
            }
            return hr;
        }
        if (grfBINDF && tt_mem_writable(grfBINDF, sizeof(DWORD))) {
            (void)tt_poke_copy(grfBINDF, &bindf_, sizeof bindf_);
        }
        ULONG sz = 0;
        if (pbindinfo && tt_peek_copy(&sz, &pbindinfo->cbSize, sizeof sz) &&
            sz >= sizeof(ULONG) && sz <= sizeof(BINDINFO_) && tt_mem_writable(pbindinfo, sz)) {
            BINDINFO_ bi = {};
            bi.cbSize = sz;
            (void)tt_poke_copy(pbindinfo, &bi, sz);
        }
        return S_OK;
    }
    HRESULT WINAPI OnDataAvailable(DWORD grfBSCF, DWORD dwSize, FORMATETC_ *pformatetc, STGMEDIUM_ *pstgmed) override
    {
        if (blocking_ || download_file_) return S_OK;
        if (!inner_) return S_OK;
        tt::AppCall app;
        return inner_->OnDataAvailable(grfBSCF, dwSize, pformatetc, pstgmed);
    }
    HRESULT WINAPI OnObjectAvailable(const GUID *riid, tt::IUnknown *punk) override
    {
        if (!inner_) return S_OK;
        tt::AppCall app;
        return inner_->OnObjectAvailable(riid, punk);
    }
};

static bool acp_to_u16_um(const char *s, std::u16string &out, bool *oom = nullptr)
{
    if (oom) *oom = false;
    std::string a;
    if (!tt_peek_guest_astr(s, a, false, oom)) return false;
    if (a.empty()) { out.clear(); return true; }
    auto mb2wc = reinterpret_cast<int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int)>(UM_API("kernel32", "MultiByteToWideChar"));
    if (!mb2wc) return false;
    int need = mb2wc(0 /* CP_ACP */, 0, a.c_str(), (int)a.size(), nullptr, 0);
    if (need <= 0) return false;
    if (!tt::try_str_reset_resize(out, (size_t)need)) {
        if (oom) *oom = true;
        return false;
    }
    if (mb2wc(0, 0, a.c_str(), (int)a.size(), (WCHAR *)out.data(), need) <= 0) return false;
    return true;
}

static HRESULT url_open_stream_impl(const WCHAR *szURL, DWORD bindf, IBindStatusCallback_ *lpfnCB, IStream_um **ppStream, bool blocking = false, bool download_file = false)
{
    if (!tt::com_clear(ppStream)) return E_POINTER;
    tt::CallRefs refs;
    ttcom::IMoniker *mk = nullptr;
    HRESULT hr = E_FAIL_;
    {
        std::u16string url_s;
        if (!read_guest_wstr(szURL, url_s) || url_s.empty()) return E_INVALIDARG_;
        hr = tt_CreateURLMonikerEx(nullptr, (const WCHAR *)url_s.c_str(), &mk, URL_MK_LEGACY_);
    }
    if (FAILED(hr) || !mk) return FAILED(hr) ? hr : E_FAIL_;
    refs.hold(mk, [](void *p) { tt::com_release_safe(static_cast<ttcom::IMoniker *>(p)); });

    auto cbc = reinterpret_cast<HRESULT (WINAPI *)(DWORD, ttcom::IBindCtx **)>(UM_API("ole32", "CreateBindCtx"));
    if (!cbc) return E_FAIL_;
    ttcom::IBindCtx *pbc = nullptr;
    hr = cbc(0, &pbc);
    if (FAILED(hr) || !pbc) return FAILED(hr) ? hr : E_OUTOFMEMORY_;
    refs.hold(pbc, [](void *p) { tt::com_release_safe(static_cast<ttcom::IBindCtx *>(p)); });

    IBindStatusCallback_ *inner_cb = (lpfnCB && tt_probe_com_iface(lpfnCB, 11, true)) ? lpfnCB : nullptr;
    if (inner_cb) {
        { tt::AppCall app; inner_cb->AddRef(); }
        refs.hold(inner_cb, [](void *p) { tt::com_release_safe(static_cast<IBindStatusCallback_ *>(p)); });
    }
    ProxyUrlBsc *proxy = new (std::nothrow) ProxyUrlBsc(inner_cb, bindf, blocking, download_file);
    if (!proxy) return E_OUTOFMEMORY_;
    if (inner_cb) refs.give(inner_cb);
    refs.hold(proxy);
    hr = tt_RegisterBindStatusCallback(pbc, proxy, nullptr, 0);
    refs.undo(proxy);
    if (FAILED(hr)) return hr;

    hr = mk->BindToStorage(pbc, nullptr, IID_IStream_, (void **)ppStream);
    if (hr == (HRESULT)0x8000000A /* E_PENDING */) hr = S_OK;
    return hr;
}

static WINAPI HRESULT tt_URLOpenBlockingStreamW(tt::IUnknown *pCaller, const WCHAR *szURL, IStream_um **ppStream,
                                                DWORD dwReserved, IBindStatusCallback_ *lpfnCB)
{
    (void)pCaller; (void)dwReserved;
    if (!ppStream) return E_INVALIDARG_;
    if (!tt::com_clear(ppStream)) return E_INVALIDARG_;
    if (!szURL) return E_INVALIDARG_;
    return url_open_stream_impl(szURL, 0, lpfnCB, ppStream, true);
}

static WINAPI HRESULT tt_URLOpenBlockingStreamA(tt::IUnknown *pCaller, const char *szURL, IStream_um **ppStream,
                                                DWORD dwReserved, IBindStatusCallback_ *lpfnCB)
{
    if (!ppStream || !tt::com_clear(ppStream)) return E_INVALIDARG_;
    if (!szURL) return E_INVALIDARG_;
    tt::Box<std::u16string> wurl;
    if (!wurl) return E_OUTOFMEMORY_;
    bool oom = false;
    if (!acp_to_u16_um(szURL, *wurl, &oom)) return oom ? E_OUTOFMEMORY_ : E_INVALIDARG_;
    return tt_URLOpenBlockingStreamW(pCaller, (const WCHAR *)wurl->c_str(), ppStream, dwReserved, lpfnCB);
}

static WINAPI HRESULT tt_URLOpenStreamW(tt::IUnknown *pCaller, const WCHAR *szURL, DWORD dwReserved,
                                        IBindStatusCallback_ *lpfnCB)
{
    (void)pCaller; (void)dwReserved;
    if (!szURL) return E_INVALIDARG_;
    IStream_um *stm = nullptr;
    HRESULT hr = url_open_stream_impl(szURL, 0x1 /* BINDF_ASYNCHRONOUS */, lpfnCB, &stm);
    if (stm) stm->Release();
    return hr;
}

static WINAPI HRESULT tt_URLOpenStreamA(tt::IUnknown *pCaller, const char *szURL, DWORD dwReserved,
                                        IBindStatusCallback_ *lpfnCB)
{
    if (!szURL) return E_INVALIDARG_;
    tt::Box<std::u16string> wurl;
    if (!wurl) return E_OUTOFMEMORY_;
    bool oom = false;
    if (!acp_to_u16_um(szURL, *wurl, &oom)) return oom ? E_OUTOFMEMORY_ : E_INVALIDARG_;
    return tt_URLOpenStreamW(pCaller, (const WCHAR *)wurl->c_str(), dwReserved, lpfnCB);
}

static WINAPI HRESULT tt_URLOpenPullStreamW(tt::IUnknown *pCaller, const WCHAR *szURL, DWORD dwReserved,
                                            IBindStatusCallback_ *lpfnCB)
{
    (void)pCaller; (void)dwReserved;
    if (!szURL) return E_INVALIDARG_;
    IStream_um *stm = nullptr;
    HRESULT hr = url_open_stream_impl(szURL, 0x1 | 0x80 /* BINDF_ASYNCHRONOUS | BINDF_PULLDATA */, lpfnCB, &stm);
    if (stm) stm->Release();
    return hr;
}

static WINAPI HRESULT tt_URLOpenPullStreamA(tt::IUnknown *pCaller, const char *szURL, DWORD dwReserved,
                                            IBindStatusCallback_ *lpfnCB)
{
    if (!szURL) return E_INVALIDARG_;
    tt::Box<std::u16string> wurl;
    if (!wurl) return E_OUTOFMEMORY_;
    bool oom = false;
    if (!acp_to_u16_um(szURL, *wurl, &oom)) return oom ? E_OUTOFMEMORY_ : E_INVALIDARG_;
    return tt_URLOpenPullStreamW(pCaller, (const WCHAR *)wurl->c_str(), dwReserved, lpfnCB);
}

static WINAPI HRESULT tt_URLDownloadW(tt::IUnknown *pCaller, const WCHAR *szURL, DWORD dwType,
                                      IBindStatusCallback_ *lpfnCB, DWORD dwReserved)
{
    (void)pCaller; (void)dwType; (void)dwReserved;
    if (!szURL) return E_INVALIDARG_;
    IStream_um *stm = nullptr;
    HRESULT hr = url_open_stream_impl(szURL, 0, lpfnCB, &stm);
    if (stm) stm->Release();
    return hr;
}

static WINAPI HRESULT tt_URLDownloadA(tt::IUnknown *pCaller, const char *szURL, DWORD dwType,
                                      IBindStatusCallback_ *lpfnCB, DWORD dwReserved)
{
    if (!szURL) return E_INVALIDARG_;
    tt::Box<std::u16string> wurl;
    if (!wurl) return E_OUTOFMEMORY_;
    bool oom = false;
    if (!acp_to_u16_um(szURL, *wurl, &oom)) return oom ? E_OUTOFMEMORY_ : E_INVALIDARG_;
    return tt_URLDownloadW(pCaller, (const WCHAR *)wurl->c_str(), dwType, lpfnCB, dwReserved);
}

static WINAPI HRESULT tt_AsyncGetClassBits(const GUID *rclsid, const WCHAR *pszTYPE, const WCHAR *pszExt,
                                           DWORD dwFileVersionMS, DWORD dwFileVersionLS, const WCHAR *pszCodeBase,
                                           ttcom::IBindCtx *pbc, DWORD dwClassContext, void *pvReserved,
                                           const GUID *riid, DWORD flags)
{
    (void)dwFileVersionMS; (void)dwFileVersionLS; (void)pbc; (void)dwClassContext; (void)flags;
    if (pvReserved != nullptr) return E_INVALIDARG_;
    if (!rclsid || !tt_mem_readable(rclsid, sizeof(GUID))) return E_INVALIDARG_;
    if (riid && !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
    std::u16string tmp;
    if (pszTYPE && !read_guest_wstr(pszTYPE, tmp)) return E_INVALIDARG_;
    if (pszExt && !read_guest_wstr(pszExt, tmp)) return E_INVALIDARG_;
    if (pszCodeBase && !read_guest_wstr(pszCodeBase, tmp)) return E_INVALIDARG_;
    /* Check whether class is already locally registered */
    auto cogco = reinterpret_cast<HRESULT (WINAPI *)(const GUID *, DWORD, void *, const GUID *, void **)>(UM_API("ole32", "CoGetClassObject"));
    if (cogco) {
        void *cf = nullptr;
        static const GUID kIUnk = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        HRESULT hr = cogco(rclsid, dwClassContext ? dwClassContext : 1 /* CLSCTX_INPROC_SERVER */, nullptr, riid ? riid : &kIUnk, &cf);
        if (SUCCEEDED(hr) && cf) {
            static_cast<tt::IUnknown *>(cf)->Release();
            return S_OK;
        }
    }
    return (HRESULT)0x80040154 /* REGDB_E_CLASSNOTREG */;
}

static WINAPI DWORD tt_CDLGetLongPathNameW(WCHAR *lpszLongPath, const WCHAR *lpszShortPath, DWORD cchBuffer)
{
    if (!lpszShortPath) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    std::u16string short_s;
    if (!read_guest_wstr(lpszShortPath, short_s)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (cchBuffer > 0) {
        size_t bytes = 0;
        if (!lpszLongPath || !tt::checked_mul((size_t)cchBuffer, sizeof(WCHAR), &bytes) || !tt_mem_writable(lpszLongPath, bytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    }
    auto glpn = reinterpret_cast<DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD)>(UM_API("kernel32", "GetLongPathNameW"));
    if (glpn) {
        DWORD r = glpn((const WCHAR *)short_s.c_str(), lpszLongPath, cchBuffer);
        if (r > 0) return r;
    }
    /* Fallback: return short path unchanged when file is absent */
    DWORD need = (DWORD)(short_s.size() + 1);
    if (!lpszLongPath || cchBuffer < need) return need;
    WCHAR nul = 0;
    if ((!short_s.empty() && !tt_poke_copy(lpszLongPath, short_s.data(), short_s.size() * sizeof(WCHAR))) ||
        !tt_poke_copy(lpszLongPath + short_s.size(), &nul, sizeof nul)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return (DWORD)short_s.size();
}

static WINAPI DWORD tt_CDLGetLongPathNameA(char *lpszLongPath, const char *lpszShortPath, DWORD cchBuffer)
{
    if (!lpszShortPath) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    std::string short_s;
    if (!read_guest_astr(lpszShortPath, short_s)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (cchBuffer > 0 && (!lpszLongPath || !tt_mem_writable(lpszLongPath, cchBuffer))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    auto glpn = reinterpret_cast<DWORD (WINAPI *)(const char *, char *, DWORD)>(UM_API("kernel32", "GetLongPathNameA"));
    if (glpn) {
        DWORD r = glpn(short_s.c_str(), lpszLongPath, cchBuffer);
        if (r > 0) return r;
    }
    DWORD need = (DWORD)(short_s.size() + 1);
    if (!lpszLongPath || cchBuffer < need) return need;
    if (!tt_poke_copy(lpszLongPath, short_s.c_str(), need)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return (DWORD)short_s.size();
}

static WINAPI HRESULT tt_CoInstall(ttcom::IBindCtx *pbc, DWORD dwFlags, uCLSSPEC_ *pClassSpec,
                                   void *pQuery, WCHAR *pszCodeBase)
{
    (void)dwFlags; (void)pQuery;
    if (!pbc) {
        /* Win11 26100: CoInstall dereferences pbc without NULL check -> STATUS_ACCESS_VIOLATION. */
        ULONG_PTR info[2] = { 0, 0 };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return E_INVALIDARG_;
    }
    if (!pClassSpec || !tt_mem_readable(pClassSpec, sizeof(uCLSSPEC_))) return E_INVALIDARG_;
    if (pszCodeBase) {
        std::u16string cb;
        if (!read_guest_wstr(pszCodeBase, cb)) return E_INVALIDARG_;
    }
    uCLSSPEC_ spec = {};
    memcpy(&spec, pClassSpec, sizeof spec);
    if (spec.tyspec == 0 /* TYSPEC_CLSID */) {
        auto cogco = reinterpret_cast<HRESULT (WINAPI *)(const GUID *, DWORD, void *, const GUID *, void **)>(UM_API("ole32", "CoGetClassObject"));
        if (cogco) {
            void *cf = nullptr;
            static const GUID kIUnk = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
            HRESULT hr = cogco(&spec.tagged_union.clsid, 1, nullptr, &kIUnk, &cf);
            if (SUCCEEDED(hr) && cf) {
                static_cast<tt::IUnknown *>(cf)->Release();
                return S_OK;
            }
        }
    }
    return (HRESULT)0x80040154 /* REGDB_E_CLASSNOTREG */;
}

static WINAPI HRESULT tt_PrivateCoInstall(ttcom::IBindCtx *pbc, DWORD dwFlags, uCLSSPEC_ *pClassSpec,
                                          void *pQuery, WCHAR *pszCodeBase)
{
    return tt_CoInstall(pbc, dwFlags, pClassSpec, pQuery, pszCodeBase);
}

static WINAPI HRESULT tt_GetClassURL(const WCHAR *szURL, GUID *pClsID)
{
    if (!szURL || !pClsID) return E_INVALIDARG_;
    if (!tt_mem_writable(pClsID, sizeof(GUID))) return E_POINTER;
    return tt_GetClassFileOrMime(nullptr, szURL, nullptr, 0, nullptr, 0, pClsID);
}

static WINAPI HRESULT tt_GetComponentIDFromCLSSPEC(uCLSSPEC_ *pClassspec, char **ppszComponentID)
{
    if (!pClassspec || !ppszComponentID) return E_INVALIDARG_;
    if (!tt_mem_readable(pClassspec, sizeof(uCLSSPEC_))) return E_POINTER;
    if (!tt::com_clear(ppszComponentID)) return E_POINTER;
    uCLSSPEC_ spec = {};
    if (!tt_peek_copy(&spec, pClassspec, sizeof spec)) return E_POINTER;
    std::string id;
    if (spec.tyspec == 0 /* TYSPEC_CLSID */) {
        id = tt_guid_format_a(spec.tagged_union.clsid, true, true);
    } else if (spec.tyspec == 1 || spec.tyspec == 2 || spec.tyspec == 3 || spec.tyspec == 4) {
        const WCHAR *ws = spec.tagged_union.pFileExt;
        std::u16string u;
        if (!ws || !read_guest_wstr(ws, u) || u.empty()) return E_INVALIDARG_;
        id = ascii_lower((const WCHAR *)u.c_str(), u.size());
    } else {
        return E_INVALIDARG_;
    }
    char *out = (char *)tt_CoTaskMemAlloc(id.size() + 1);
    if (!out) return E_OUTOFMEMORY_;
    memcpy(out, id.c_str(), id.size() + 1);
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszComponentID), out)) { tt_CoTaskMemFree(out); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_GetMarkOfTheWeb(const char *pszUrl, const char *pszFile, DWORD dwFlags, char **ppszMark)
{
    (void)pszFile; (void)dwFlags;
    if (!pszUrl || !ppszMark) return E_INVALIDARG_;
    if (!tt::com_clear(ppszMark)) return E_POINTER;
    std::string url;
    if (!read_guest_astr(pszUrl, url) || url.empty() || url.size() > 9999) return E_INVALIDARG_;
    char hdr[64];
    snprintf(hdr, sizeof hdr, "<!-- saved from url=(%04u)", (unsigned)url.size());
    std::string mark = std::string(hdr) + url + " -->\r\n";
    char *out = (char *)tt_CoTaskMemAlloc(mark.size() + 1);
    if (!out) return E_OUTOFMEMORY_;
    memcpy(out, mark.c_str(), mark.size() + 1);
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszMark), out)) { tt_CoTaskMemFree(out); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_IEInstallScope(DWORD *pdwScope)
{
    if (!pdwScope) return E_INVALIDARG_;
    return tt::com_poke_u32_ms(pdwScope, 1u /* INSTALLSCOPE_MACHINE / GLOBAL */) ? S_OK : E_INVALIDARG_;
}

static WINAPI HRESULT tt_IsJITInProgress(void)
{
    return S_FALSE;
}

static WINAPI DWORD tt_UrlMkBuildVersion(void)
{
    return 0x000B0000u; /* IE 11 / Win10 urlmon build version */
}

static WINAPI BOOL tt_WriteHitLogging(const HIT_LOGGING_INFO_ *lpLogginginfo)
{
    if (!lpLogginginfo || !tt_mem_readable(lpLogginginfo, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD sz = 0;
    memcpy(&sz, &lpLogginginfo->dwStructSize, sizeof sz);
    if (sz < sizeof(HIT_LOGGING_INFO_) || !tt_mem_readable(lpLogginginfo, sizeof(HIT_LOGGING_INFO_))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    HIT_LOGGING_INFO_ info = {};
    memcpy(&info, lpLogginginfo, sizeof info);
    std::string url;
    if (!info.lpszLoggedUrlName || !read_guest_astr(info.lpszLoggedUrlName, url) || url.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (info.lpszExtendedInfo) {
        std::string ext;
        if (!read_guest_astr(info.lpszExtendedInfo, ext)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    pthread_mutex_lock(&g_urlmon_ext_lock);
    if (g_hit_log_urls.size() == g_hit_log_urls.capacity()) {
        size_t next_cap = g_hit_log_urls.capacity() ? g_hit_log_urls.capacity() * 2 : 16;
        size_t bytes = 0;
        if (next_cap < g_hit_log_urls.size() + 1 ||
            !tt::checked_mul(next_cap, sizeof(std::string), &bytes) ||
            !tt::try_alloc_probe(bytes)) {
            pthread_mutex_unlock(&g_urlmon_ext_lock);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_hit_log_urls.reserve(next_cap);
    }
    g_hit_log_urls.push_back(std::move(url));
    pthread_mutex_unlock(&g_urlmon_ext_lock);
    return TRUE;
}

static WINAPI HRESULT tt_ZonesReInit(DWORD dwReserved)
{
    if (dwReserved != 0) return E_INVALIDARG_;
    __atomic_add_fetch(&g_zones_reinit_gen, 1, __ATOMIC_ACQ_REL);
    return S_OK;
}

static DWORD url_download_share_check(const char *unix_path)
{
    struct stat st;
    bool dir = false;
    if (tt_link_mark_get(unix_path, nullptr, &dir) && dir) return 267;   /* ERROR_DIRECTORY */
    return stat(unix_path, &st) ? 0 : tt_share_check(st.st_dev, st.st_ino, 0x00010002u /* DELETE | FILE_WRITE_DATA */, 0);
}

static WINAPI HRESULT tt_URLDownloadToFileW(tt::IUnknown *pCaller, const WCHAR *szURL, const WCHAR *szFileName,
                                            DWORD dwReserved, IBindStatusCallback_ *lpfnCB)
{
    (void)pCaller; (void)dwReserved;
    if (!szURL || !szFileName) return E_INVALIDARG_;
    struct DlBufs { std::u16string url_s, file_s; };
    tt::Box<DlBufs> db;
    if (!db) return E_OUTOFMEMORY_;
    std::u16string &url_s = db->url_s, &file_s = db->file_s;
    if (!read_guest_wstr(szURL, url_s) || url_s.empty()) return E_INVALIDARG_;
    if (!read_guest_wstr(szFileName, file_s) || file_s.empty()) return E_INVALIDARG_;

    IStream_um *stm = nullptr;
    HRESULT hr = url_open_stream_impl((const WCHAR *)url_s.c_str(), 0, lpfnCB, &stm, false, true);
    if (FAILED(hr) || !stm) return FAILED(hr) ? hr : E_FAIL_;

    auto cf = reinterpret_cast<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>(UM_API("kernel32", "CreateFileW"));
    auto ch = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(UM_API("kernel32", "CloseHandle"));
    auto df = reinterpret_cast<BOOL (WINAPI *)(const WCHAR *)>(UM_API("kernel32", "DeleteFileW"));
    auto gfa = reinterpret_cast<DWORD (WINAPI *)(const WCHAR *)>(UM_API("kernel32", "GetFileAttributesW"));
    if (!cf || !ch) { stm->Release(); return E_FAIL_; }

    /* TDA-1: preserve an existing regular file by downloading to a sibling temp file first,
     * atomically renaming over target only on full success. Read-only/hidden/system/dir/locked
     * targets fall through to CreateFileW so Win32 refusal semantics are preserved. */
    std::string local_unix, beside;
    int lfd = -1;
    DWORD existing_attrs = gfa ? gfa((const WCHAR *)file_s.c_str()) : 0xFFFFFFFFu;
    bool may_beside = (existing_attrs != 0xFFFFFFFFu) &&
                      !(existing_attrs & (0x1u /* READONLY */ | 0x2u /* HIDDEN */ | 0x4u /* SYSTEM */ | 0x10u /* DIRECTORY */));
    if (may_beside) {
        std::string u8 = tt_u16_to_utf8(file_s);
        char *up = tt_win_to_unix(u8.c_str());
        if (up) {
            local_unix = up;
            free(up);
            if (url_download_share_check(local_unix.c_str())) {
                stm->Release();
                return INET_E_CANNOT_CONNECT_;
            }
            lfd = tt_save_beside(local_unix, beside);
        }
    }

    if (lfd >= 0) {
        (void)tt_istream_seek(stm, 0, 0 /* STREAM_SEEK_SET */, nullptr);
        BYTE buf[2048];
        HRESULT write_hr = S_OK;
        for (;;) {
            size_t rd = 0;
            HRESULT rhr = tt_istream_read_exact(stm, buf, sizeof buf, &rd, S_FALSE);
            if (FAILED(rhr)) { write_hr = rhr; break; }
            if (rd && !tt_write_all_fd(lfd, buf, rd)) { write_hr = E_FAIL_; break; }
            if (rd == 0 || rhr == S_FALSE) break;
        }
        if (SUCCEEDED(write_hr) && tt_fd_close_error(lfd)) write_hr = E_FAIL_;
        if (close(lfd) && SUCCEEDED(write_hr)) write_hr = E_FAIL_;
        stm->Release();
        if (SUCCEEDED(write_hr)) {
            if (url_download_share_check(local_unix.c_str()) || rename(beside.c_str(), local_unix.c_str()) != 0)
                write_hr = E_FAIL_;
        }
        if (FAILED(write_hr)) {
            unlink(beside.c_str());
            return write_hr;
        }
        return S_OK;
    }

    HANDLE hFile = cf((const WCHAR *)file_s.c_str(), 0x40000000u /* GENERIC_WRITE */, 0, nullptr,
                      2 /* CREATE_ALWAYS */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    if (hFile == (HANDLE)(LONG_PTR)-1) {
        stm->Release();
        return INET_E_CANNOT_CONNECT_;
    }
    bool existed = (tt_get_last_error() == 183u /* ERROR_ALREADY_EXISTS */);

    /* Reset stream to start in case a callback read from it */
    (void)tt_istream_seek(stm, 0, 0 /* STREAM_SEEK_SET */, nullptr);
    BYTE buf[2048];
    HRESULT write_hr = S_OK;
    for (;;) {
        size_t rd = 0;
        HRESULT rhr = tt_istream_read_exact(stm, buf, sizeof buf, &rd, S_FALSE);
        if (FAILED(rhr)) { write_hr = rhr; break; }
        if (rd) {
            DWORD wr = 0;
            if (!tt_file_write_host(hFile, buf, (DWORD)rd, &wr) || wr != (DWORD)rd) {
                write_hr = E_FAIL_;
                break;
            }
        }
        if (rd == 0 || rhr == S_FALSE) break;
    }
    if (SUCCEEDED(write_hr) && tt_handle_close_error(hFile)) write_hr = E_FAIL_;
    ch(hFile);
    stm->Release();
    if (FAILED(write_hr)) {
        if (!existed && df) df((const WCHAR *)file_s.c_str());
        return write_hr;
    }
    return S_OK;
}

static WINAPI HRESULT tt_URLDownloadToFileA(tt::IUnknown *pCaller, const char *szURL, const char *szFileName,
                                            DWORD dwReserved, IBindStatusCallback_ *lpfnCB)
{
    if (!szURL || !szFileName) return E_INVALIDARG_;
    struct DlABufs { std::u16string wurl, wfile; };
    tt::Box<DlABufs> db;
    if (!db) return E_OUTOFMEMORY_;
    bool oom = false;
    if (!acp_to_u16_um(szURL, db->wurl, &oom) || !acp_to_u16_um(szFileName, db->wfile, &oom))
        return oom ? E_OUTOFMEMORY_ : E_INVALIDARG_;
    return tt_URLDownloadToFileW(pCaller, (const WCHAR *)db->wurl.c_str(), (const WCHAR *)db->wfile.c_str(), dwReserved, lpfnCB);
}

static HRESULT url_download_to_cache_file_u16(tt::IUnknown *pCaller, const std::u16string &url_s,
                                              std::u16string &out_path, bool *out_cached, DWORD dwReserved, IBindStatusCallback_ *lpfnCB)
{
    if (out_cached) *out_cached = false;
    auto create_cache = reinterpret_cast<BOOL (WINAPI *)(const WCHAR *, DWORD, const WCHAR *, WCHAR *, DWORD)>(UM_API("wininet", "CreateUrlCacheEntryW"));
    auto commit_cache = reinterpret_cast<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, FILETIME, FILETIME, DWORD, WCHAR *, DWORD, const WCHAR *, const WCHAR *)>(UM_API("wininet", "CommitUrlCacheEntryW"));
    auto df = reinterpret_cast<BOOL (WINAPI *)(const WCHAR *)>(UM_API("kernel32", "DeleteFileW"));

    struct CacheBufs { std::u16string ext, cache_path; };
    tt::Box<CacheBufs> cb;
    if (!cb) return E_OUTOFMEMORY_;
    std::u16string &ext = cb->ext, &cache_path = cb->cache_path;

    /* Extract optional extension from URL path */
    size_t qpos = url_s.find_first_of(u"?#");
    size_t endp = qpos == std::u16string::npos ? url_s.size() : qpos;
    size_t slash = url_s.rfind('/', endp);
    size_t bslash = url_s.rfind('\\', endp);
    size_t sep = slash == std::u16string::npos ? bslash : (bslash == std::u16string::npos ? slash : (slash > bslash ? slash : bslash));
    size_t dot = url_s.rfind('.', endp);
    if (dot != std::u16string::npos && (sep == std::u16string::npos || dot > sep) && dot + 1 < endp && endp - dot <= 16)
        ext = url_s.substr(dot + 1, endp - dot - 1);

    bool have_cache = false;
    if (create_cache) {
        std::unique_ptr<WCHAR[]> buf(new (std::nothrow) WCHAR[4096]);
        if (!buf) return E_OUTOFMEMORY_;
        buf[0] = 0;
        if (create_cache((const WCHAR *)url_s.c_str(), 0, ext.empty() ? nullptr : (const WCHAR *)ext.c_str(), buf.get(), 0)) {
            size_t clen = tt_wcslen(buf.get());
            if (!tt::try_str_reset_resize(cache_path, clen)) {
                if (df) df(buf.get());
                return E_OUTOFMEMORY_;
            }
            memcpy(cache_path.data(), buf.get(), clen * sizeof(WCHAR));
            have_cache = true;
        }
    }
    if (!have_cache) {
        if (!create_temp_file_u16(u"url", 0x80 /* FILE_ATTRIBUTE_NORMAL */, cache_path, nullptr))
            return E_FAIL_;
    }

    HRESULT hr = tt_URLDownloadToFileW(pCaller, (const WCHAR *)url_s.c_str(), (const WCHAR *)cache_path.c_str(), dwReserved, lpfnCB);
    if (FAILED(hr)) {
        if (df) df((const WCHAR *)cache_path.c_str());
        return hr;
    }

    if (have_cache && commit_cache) {
        FILETIME z = {};
        WCHAR hdr[] = { 'H','T','T','P','/','1','.','0',' ','2','0','0',' ','O','K','\r','\n','\r','\n',0 };
        commit_cache((const WCHAR *)url_s.c_str(), (const WCHAR *)cache_path.c_str(), z, z, 1 /* NORMAL_CACHE_ENTRY */, hdr, 19, nullptr, nullptr);
    }

    out_path = std::move(cache_path);
    if (out_cached) *out_cached = have_cache;
    return S_OK;
}

static WINAPI HRESULT tt_URLDownloadToCacheFileW(tt::IUnknown *pCaller, const WCHAR *szURL, WCHAR *szFileName,
                                                 DWORD cchFileName, DWORD dwReserved, IBindStatusCallback_ *lpfnCB)
{
    if (!szURL || !szFileName || cchFileName == 0) return E_INVALIDARG_;
    size_t out_bytes = 0;
    if (!tt::checked_mul((size_t)cchFileName, sizeof(WCHAR), &out_bytes) || !tt_mem_writable(szFileName, out_bytes))
        return E_POINTER;

    struct CacheWBufs { std::u16string url_s, cache_path; };
    tt::Box<CacheWBufs> wb;
    if (!wb) return E_OUTOFMEMORY_;
    if (!read_guest_wstr(szURL, wb->url_s) || wb->url_s.empty()) return E_INVALIDARG_;

    bool cached = false;
    HRESULT hr = url_download_to_cache_file_u16(pCaller, wb->url_s, wb->cache_path, &cached, dwReserved, lpfnCB);
    if (FAILED(hr)) return hr;

    if (wb->cache_path.size() + 1 > (size_t)cchFileName) {
        if (!cached) {
            if (auto df = reinterpret_cast<BOOL (WINAPI *)(const WCHAR *)>(UM_API("kernel32", "DeleteFileW")))
                df((const WCHAR *)wb->cache_path.c_str());
        }
        return HRESULT_INSUF_BUF_;
    }
    if (!tt_poke_copy(szFileName, wb->cache_path.c_str(), (wb->cache_path.size() + 1) * sizeof(WCHAR))) {
        if (!cached) {
            if (auto df = reinterpret_cast<BOOL (WINAPI *)(const WCHAR *)>(UM_API("kernel32", "DeleteFileW")))
                df((const WCHAR *)wb->cache_path.c_str());
        }
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_URLDownloadToCacheFileA(tt::IUnknown *pCaller, const char *szURL, char *szFileName,
                                                 DWORD cchFileName, DWORD dwReserved, IBindStatusCallback_ *lpfnCB)
{
    if (!szURL || !szFileName || cchFileName == 0) return E_INVALIDARG_;
    if (!tt_mem_writable(szFileName, cchFileName)) return E_POINTER;
    struct CacheABufs { std::u16string wurl, wpath; };
    tt::Box<CacheABufs> ab;
    if (!ab) return E_OUTOFMEMORY_;
    bool oom = false;
    if (!acp_to_u16_um(szURL, ab->wurl, &oom)) return oom ? E_OUTOFMEMORY_ : E_INVALIDARG_;
    if (ab->wurl.empty()) return E_INVALIDARG_;
    bool cached = false;
    HRESULT hr = url_download_to_cache_file_u16(pCaller, ab->wurl, ab->wpath, &cached, dwReserved, lpfnCB);
    if (FAILED(hr)) return hr;
    auto drop_temp = [&]() {
        if (!cached) {
            if (auto df = reinterpret_cast<BOOL (WINAPI *)(const WCHAR *)>(UM_API("kernel32", "DeleteFileW")))
                df((const WCHAR *)ab->wpath.c_str());
        }
    };
    auto wc2mb = reinterpret_cast<int (WINAPI *)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *)>(UM_API("kernel32", "WideCharToMultiByte"));
    if (!wc2mb) { drop_temp(); return E_FAIL_; }
    int need = wc2mb(0 /* CP_ACP */, 0, (const WCHAR *)ab->wpath.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (need <= 0 || (DWORD)need > cchFileName) { drop_temp(); return HRESULT_INSUF_BUF_; }
    if (wc2mb(0, 0, (const WCHAR *)ab->wpath.c_str(), -1, szFileName, need, nullptr, nullptr) <= 0) { drop_temp(); return E_FAIL_; }
    return S_OK;
}

/* ================================================================== Win26100 urlmon completeness (+41 -> 100%) */
namespace {
constexpr const char16_t *k_uri_prop_names[19] = {
    u"ABSOLUTE_URI", u"AUTHORITY", u"DISPLAY_URI", u"DOMAIN", u"EXTENSION",
    u"FRAGMENT", u"HOST", u"PASSWORD", u"PATH", u"PATH_AND_QUERY",
    u"QUERY", u"RAW_URI", u"SCHEME_NAME", u"USER_INFO", u"USER_NAME",
    u"HOST_TYPE", u"PORT", u"SCHEME", u"ZONE"
};
std::atomic<DWORD> g_um_feature_gen{ 1 };
std::atomic<DWORD> g_um_mobile_compat{ 0 };
std::atomic<int> g_um_mobile_desktop{ 0 };
std::atomic<int> g_um_restrict_h2{ 0 };
pthread_mutex_t g_um_perm_sm_mu = PTHREAD_MUTEX_INITIALIZER;
IInternetSecurityManager_ *g_um_perm_sm = nullptr;

bool um_safe_wstr(const WCHAR *s, std::u16string &out)
{
    return read_guest_wstr(s, out);
}
} // namespace

static WINAPI BOOL tt_IsDWORDProperty(DWORD prop) { return (prop >= 15u && prop <= 18u) ? TRUE : FALSE; }
static WINAPI BOOL tt_IsStringProperty(DWORD prop) { return prop <= 14u ? TRUE : FALSE; }
static WINAPI const WCHAR *tt_GetPropertyName(DWORD prop)
{
    return prop < 19u ? (const WCHAR *)k_uri_prop_names[prop] : nullptr;
}
static WINAPI BOOL tt_GetPropertyFromName(const WCHAR *name, DWORD *prop)
{
    if (!prop || !tt::com_poke_u32_ms(prop, 0u)) return FALSE;
    std::u16string nm;
    if (!um_safe_wstr(name, nm) || nm.empty()) return FALSE;
    for (DWORD i = 0; i < 19u; i++) {
        const char16_t *k = k_uri_prop_names[i];
        size_t kl = 0; while (k[kl]) kl++;
        if (kl != nm.size()) continue;
        bool eq = true;
        for (size_t j = 0; j < kl; j++) {
            char16_t a = nm[j];
            if (a >= 'a' && a <= 'z') a = (char16_t)(a - 32);
            if (a != k[j]) { eq = false; break; }
        }
        if (eq) return tt::com_poke_u32_ms(prop, i) ? TRUE : FALSE;
    }
    return FALSE;
}
static WINAPI HRESULT tt_GetPortFromUrlScheme(DWORD scheme, DWORD *port)
{
    if (!port) return E_POINTER;
    if (!tt::com_poke_u32_ms(port, 0u)) return E_POINTER;
    DWORD p = 0;
    switch (scheme) {
    case 1: p = 21; break;   /* FTP */
    case 2: p = 80; break;   /* HTTP */
    case 3: p = 70; break;   /* GOPHER */
    case 5: p = 119; break;  /* NNTP */
    case 6: p = 23; break;   /* TELNET */
    case 7: p = 210; break;  /* WAIS */
    case 11: p = 443; break; /* HTTPS */
    default: return S_FALSE;
    }
    return tt::com_poke_u32_ms(port, p) ? S_OK : E_POINTER;
}
static WINAPI HRESULT tt_GetZoneFromAlternateDataStreamEx(const WCHAR *path, DWORD *zone)
{
    if (!zone || !tt::com_poke_u32_ms(zone, 0u /* URLZONE_LOCAL_MACHINE */)) return E_POINTER;
    std::u16string p;
    if (!um_safe_wstr(path, p) || p.empty()) return E_INVALIDARG_;
    return S_OK;
}
static WINAPI BOOL tt_FileBearsMarkOfTheWeb(const WCHAR *path, WCHAR **url_out)
{
    if (url_out && tt_mem_writable(url_out, sizeof *url_out)) (void)tt::com_clear(url_out);
    std::u16string p;
    if (!um_safe_wstr(path, p) || p.empty()) return FALSE;
    return FALSE;
}
static WINAPI HRESULT tt_CreateUriPriv(const WCHAR *uri, const WCHAR *frag, DWORD flags, DWORD ext_flags,
                                       DWORD_PTR reserved, DWORD cp, DWORD_PTR ctx, IUri_ **out)
{
    (void)ext_flags; (void)cp; (void)ctx;
    if (!out) return E_POINTER;
    if (!tt::com_clear(out)) return E_POINTER;
    if (frag) return tt_CreateUriWithFragment(uri, frag, flags, reserved, out);
    return tt_CreateUri(uri, flags, reserved, out);
}
static WINAPI HRESULT tt_GetIUriPriv2(IUri_ *uri, void **out) { return tt_GetIUriPriv(uri, out); }
static WINAPI HRESULT tt_CoInternetCanonicalizeIUri(IUri_ *uri, DWORD flags, IUri_ **out)
{
    (void)flags;
    if (!out) return E_POINTER;
    if (!tt::com_clear(out)) return E_POINTER;
    if (!uri || !tt_probe_com_iface(uri, 3, true)) return E_INVALIDARG_;
    { tt::AppCall app; uri->AddRef(); }
    return tt::com_publish_guest_owned(out, uri);
}
static WINAPI DWORD tt_GetIDNFlagsForUri(IUri_ *uri) { (void)uri; return 0; }
static WINAPI BOOL tt_ShouldDisplayPunycodeForUri(IUri_ *uri) { (void)uri; return FALSE; }
static WINAPI HRESULT tt_GetLabelsFromNamedHost(const WCHAR *host, DWORD host_len, WCHAR *out, DWORD *out_len, DWORD *label_cnt)
{
    if ((label_cnt && !tt_mem_writable(label_cnt, sizeof *label_cnt)) ||
        !out_len || !tt_mem_writable(out_len, sizeof *out_len))
        return E_POINTER;
    if (label_cnt && !tt::com_poke_u32_ms(label_cnt, 0u)) return E_POINTER;
    size_t host_bytes = 0;
    if (!host || !host_len || host_len == UINT32_MAX ||
        !tt::checked_mul((size_t)host_len, sizeof(WCHAR), &host_bytes) ||
        !tt_mem_readable(host, host_bytes))
        return E_INVALIDARG_;
    DWORD labels = 1;
    for (DWORD i = 0; i < host_len; i++) if (host[i] == '.') labels++;
    if (label_cnt && !tt::com_poke_u32_ms(label_cnt, labels)) return E_POINTER;
    DWORD cap = 0;
    if (!tt_peek_copy(&cap, out_len, sizeof cap)) return E_POINTER;
    DWORD need = host_len + 1;
    if (!out || cap < need) {
        if (!tt::com_poke_u32_ms(out_len, need)) return E_POINTER;
        return HRESULT_INSUF_BUF_;
    }
    WCHAR nul = 0;
    if (!tt_poke_copy(out, host, (size_t)host_len * sizeof(WCHAR)) ||
        !tt_poke_copy(out + host_len, &nul, sizeof nul) ||
        !tt::com_poke_u32_ms(out_len, need))
        return E_POINTER;
    return S_OK;
}
static WINAPI HRESULT tt_IntlPercentEncodeNormalize(const WCHAR *in, DWORD in_len, WCHAR *out, DWORD *out_len)
{
    if (!out_len || !tt_mem_writable(out_len, sizeof *out_len)) return E_POINTER;
    if (!in) return E_INVALIDARG_;
    /* Genuine 32-bit byte-length / DWORD out_len overflow bound (in_len * sizeof(WCHAR) > UINT32_MAX) */
    if (in_len > (UINT32_MAX - 1u) / sizeof(WCHAR)) return E_OUTOFMEMORY;
    if (in_len && !tt_mem_readable(in, (size_t)in_len * sizeof(WCHAR))) return E_INVALIDARG_;
    std::u16string res = tt_pct_encode_pred(reinterpret_cast<const char16_t *>(in), in_len, [](char16_t c) {
        return c < 0x80 && (c < 0x20 || c == 0x7F || c == ' ' || c == '"' || c == '<' || c == '>' || c == '`');
    });
    if (res.size() >= (size_t)UINT32_MAX) return E_OUTOFMEMORY;
    DWORD cap = 0;
    if (!tt_peek_copy(&cap, out_len, sizeof cap)) return E_POINTER;
    DWORD need = (DWORD)res.size() + 1;
    if (!out || cap < need) {
        if (!tt::com_poke_u32_ms(out_len, need)) return E_POINTER;
        return HRESULT_INSUF_BUF_;
    }
    WCHAR nul = 0;
    if ((!res.empty() && !tt_poke_copy(out, res.data(), res.size() * sizeof(WCHAR))) ||
        !tt_poke_copy(out + res.size(), &nul, sizeof nul) ||
        !tt::com_poke_u32_ms(out_len, need))
        return E_POINTER;
    return S_OK;
}
static WINAPI HRESULT tt_GetAddSitesFileUrl(WCHAR *buf)
{
    static const WCHAR kNul = 0;
    if (buf && !tt_poke_copy(buf, &kNul, sizeof kNul)) return E_POINTER;
    return E_NOTIMPL;
}
static WINAPI void tt_CoInternetFeatureSettingsChanged(void) { g_um_feature_gen.fetch_add(1, std::memory_order_acq_rel); }
static WINAPI HRESULT tt_CoInternetGetMobileBrowserAppCompatMode(DWORD *mode)
{
    if (!mode) return E_POINTER;
    return tt::com_poke_u32_ms(mode, g_um_mobile_compat.load(std::memory_order_acquire)) ? S_OK : E_POINTER;
}
static WINAPI HRESULT tt_CoInternetSetMobileBrowserAppCompatMode(DWORD mode)
{
    g_um_mobile_compat.store(mode, std::memory_order_release);
    return S_OK;
}
static WINAPI HRESULT tt_CoInternetGetMobileBrowserForceDesktopMode(BOOL *force)
{
    if (!force) return E_POINTER;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(force), g_um_mobile_desktop.load(std::memory_order_acquire) ? 1u : 0u) ? S_OK : E_POINTER;
}
static WINAPI HRESULT tt_CoInternetSetMobileBrowserForceDesktopMode(BOOL force)
{
    g_um_mobile_desktop.store(force ? 1 : 0, std::memory_order_release);
    return S_OK;
}
static WINAPI HRESULT tt_CompatFlagsFromClsid(const GUID *clsid, DWORD *flags, DWORD *misc)
{
    if ((flags && !tt_mem_writable(flags, sizeof *flags)) ||
        (misc && !tt_mem_writable(misc, sizeof *misc)))
        return E_POINTER;
    if (flags && !tt::com_poke_u32_ms(flags, 0u)) return E_POINTER;
    if (misc && !tt::com_poke_u32_ms(misc, 0u)) return E_POINTER;
    if (!clsid || !tt_mem_readable(clsid, sizeof *clsid)) return E_INVALIDARG_;
    return S_OK;
}
static WINAPI void *tt_GetUrlmonThreadNotificationHwnd(void) { return nullptr; }
static WINAPI const WCHAR *tt_IEGetUserPrivateNamespaceName(void)
{
    static const char16_t k_ns[] = u"Local\\IEUserPrivateNamespace";
    return (const WCHAR *)k_ns;
}
static WINAPI DWORD tt_IECompatLogCSSFix(const WCHAR *url, DWORD code, DWORD flags)
{
    (void)url; (void)code; (void)flags;
    return 0;
}
static WINAPI BOOL tt_IsIntranetAvailable(void) { return TRUE; }
static WINAPI HRESULT tt_RegisterWebPlatformPermanentSecurityManager(IInternetSecurityManager_ *mgr)
{
    if (!mgr || !tt_probe_com_iface(mgr, 3, true)) return E_INVALIDARG_;
    { tt::AppCall app; mgr->AddRef(); }
    pthread_mutex_lock(&g_um_perm_sm_mu);
    IInternetSecurityManager_ *old = g_um_perm_sm;
    g_um_perm_sm = mgr;
    pthread_mutex_unlock(&g_um_perm_sm_mu);
    if (old) { tt::AppCall app; old->Release(); }
    return S_OK;
}
static WINAPI HRESULT tt_UnregisterWebPlatformPermanentSecurityManager(void)
{
    pthread_mutex_lock(&g_um_perm_sm_mu);
    IInternetSecurityManager_ *old = g_um_perm_sm;
    g_um_perm_sm = nullptr;
    pthread_mutex_unlock(&g_um_perm_sm_mu);
    if (old) { tt::AppCall app; old->Release(); }
    return S_OK;
}
static WINAPI HRESULT tt_RestrictHTTP2(BOOL restrict_h2)
{
    g_um_restrict_h2.store(restrict_h2 ? 1 : 0, std::memory_order_release);
    return S_OK;
}
static WINAPI HRESULT tt_SetAccessForIEAppContainer(HANDLE obj, DWORD obj_type, DWORD access)
{
    (void)obj_type; (void)access;
    if (!obj) return E_INVALIDARG_;
    return S_OK;
}
static WINAPI HRESULT tt_UrlmonCleanupCurrentThread(void) { return S_OK; }
static WINAPI HRESULT tt_QueryAssociations(DWORD flags, DWORD assoc_str, const WCHAR *assoc, void *out)
{
    if (!out || !tt::com_clear(reinterpret_cast<void **>(out))) return E_POINTER;
    std::u16string a;
    if (!assoc || !um_safe_wstr(assoc, a) || a.empty()) return E_INVALIDARG_;
    auto aqs = reinterpret_cast<HRESULT (WINAPI *)(DWORD, int, const WCHAR *, const WCHAR *, WCHAR *, DWORD *)>(UM_API("shlwapi", "AssocQueryStringW"));
    if (!aqs) return E_FAIL_;
    DWORD cch = 0;
    HRESULT hr = aqs(flags, (int)assoc_str, (const WCHAR *)a.c_str(), nullptr, nullptr, &cch);
    if (hr < 0 && hr != S_FALSE && hr != (HRESULT)0x8007007Au /* ERROR_INSUFFICIENT_BUFFER */) return hr;
    size_t alloc_bytes = 0;
    if (cch == 0 || !tt::checked_mul((size_t)cch, sizeof(WCHAR), &alloc_bytes)) return E_FAIL_;
    WCHAR *buf = (WCHAR *)tt_CoTaskMemAlloc(alloc_bytes);
    if (!buf) return E_OUTOFMEMORY;
    hr = aqs(flags, (int)assoc_str, (const WCHAR *)a.c_str(), nullptr, buf, &cch);
    if (hr < 0) { tt_CoTaskMemFree(buf); return hr; }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), buf)) { tt_CoTaskMemFree(buf); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_QueryClsidAssociation(DWORD flags, const WCHAR *assoc, GUID *clsid_out)
{
    (void)flags;
    if (!clsid_out || !tt_poke_zero(clsid_out, sizeof *clsid_out)) return E_POINTER;
    std::u16string a;
    if (!um_safe_wstr(assoc, a) || a.empty()) return E_INVALIDARG_;
    return E_FAIL_;
}
static WINAPI HRESULT tt_ShowTrustAlertDialog(void *parent, IInternetSecurityManager_ *sm, const WCHAR *url, DWORD flags)
{
    (void)parent; (void)sm; (void)url; (void)flags;
    return S_FALSE;
}
static WINAPI HRESULT tt_CAuthenticateHostUI_CreateInstance(tt::IUnknown *outer, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (!tt::com_clear(out)) return E_POINTER;
    if (outer) return (HRESULT)0x80040110u /* CLASS_E_NOAGGREGATION */;
    if (!iid || !tt_mem_readable(iid, sizeof *iid)) return E_INVALIDARG_;
    return E_NOINTERFACE;
}
static WINAPI HRESULT tt_CORPolicyProvider(void *prov_data)
{
    if (!prov_data || !tt_mem_readable(prov_data, sizeof(DWORD))) return E_INVALIDARG_;
    return S_OK;
}
extern WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
static LONG g_urlmon_live_objs = 0;
void tt_urlmon_obj_addref(void) { __atomic_add_fetch(&g_urlmon_live_objs, 1, __ATOMIC_RELAXED); }
void tt_urlmon_obj_release(void) { __atomic_sub_fetch(&g_urlmon_live_objs, 1, __ATOMIC_RELEASE); }
static WINAPI HRESULT tt_DllCanUnloadNow(void) { return __atomic_load_n(&g_urlmon_live_objs, __ATOMIC_ACQUIRE) == 0 ? S_OK : S_FALSE; }
static WINAPI HRESULT tt_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (!tt::com_clear(out)) return E_POINTER;
    if (!clsid || !iid || !tt_mem_readable(clsid, sizeof *clsid) || !tt_mem_readable(iid, sizeof *iid))
        return E_INVALIDARG_;
    HRESULT hr = tt_com_builtin_class_object(*clsid, *iid, out);
    return hr == (HRESULT)0x80040154u /* REGDB_E_CLASSNOTREG */ ? (HRESULT)0x80040111u /* CLASS_E_CLASSNOTAVAILABLE */ : hr;
}
static WINAPI HRESULT tt_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_DllRegisterServerEx(void) { return S_OK; }
static WINAPI HRESULT tt_DllUnregisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_DllInstall(BOOL install, const WCHAR *cmdline) { (void)install; (void)cmdline; return S_OK; }

/* ---- Cross-apartment IBindStatusCallback / IBindStatusCallbackEx proxy (outside anon ns) ---- */

class BscMarshalProxy final : public IBindStatusCallbackEx_ {
    LONG refs_ = 1;
    IBindStatusCallback_ *target_;
    IBindStatusCallbackEx_ *target_ex_ = nullptr;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<tt::IUnknown *> held_unks_;

    static WCHAR *dup_co_wstr_safe(const WCHAR *s)
    {
        if (!s) return nullptr;
        std::u16string tmp;
        if (!read_guest_wstr(s, tmp)) return nullptr;
        return tt_co_wcsdup_alloc((const WCHAR *)tmp.c_str());
    }

    static void free_stub_bi(void *p)
    {
        auto *b = static_cast<BINDINFO_ *>(p);
        if (!b) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(b, free_stub_bi);
            if (b->szExtraInfo) {
                WCHAR *s = b->szExtraInfo;
                b->szExtraInfo = nullptr;
                tt_CoTaskMemFree(s);
            }
            if (b->szCustomVerb) {
                WCHAR *s = b->szCustomVerb;
                b->szCustomVerb = nullptr;
                tt_CoTaskMemFree(s);
            }
            if (b->stgmedData.tymed != TYMED_NULL_) {
                STGMEDIUM_ med = b->stgmedData;
                b->stgmedData = {};
                if (auto rsm = reinterpret_cast<void (WINAPI *)(STGMEDIUM_ *)>(UM_API("ole32", "ReleaseStgMedium")))
                    rsm(&med);
            }
            cont.end();
        }
        tt_heap_free(b);
    }

    HRESULT call_get_bind_info(bool is_ex, DWORD *grfBINDF, BINDINFO_ *pbindinfo, DWORD *grfBINDF2, DWORD *pdwReserved)
    {
        if (!grfBINDF || !pbindinfo || !tt_mem_writable(grfBINDF, sizeof(DWORD))) return E_INVALIDARG_;
        if (!tt_mem_readable(pbindinfo, sizeof(ULONG))) return E_POINTER;
        ULONG cb = 0;
        memcpy(&cb, &pbindinfo->cbSize, sizeof cb);
        if (cb < sizeof(ULONG)) return E_INVALIDARG_;
        size_t copy_sz = cb < sizeof(BINDINFO_) ? (size_t)cb : sizeof(BINDINFO_);
        if (!tt_mem_writable(pbindinfo, copy_sz)) return E_POINTER;

        BINDINFO_ orig = {};
        memcpy(&orig, pbindinfo, copy_sz);

        const bool has_extra = (copy_sz >= offsetof(BINDINFO_, szExtraInfo) + sizeof(WCHAR *));
        const bool has_verb  = (copy_sz >= offsetof(BINDINFO_, szCustomVerb) + sizeof(WCHAR *));

        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        auto *stub_bi = static_cast<BINDINFO_ *>(tt_heap_alloc(sizeof(BINDINFO_), true));
        if (!stub_bi) return E_OUTOFMEMORY_;
        refs.hold(stub_bi, free_stub_bi);
        stub_bi->cbSize = sizeof(BINDINFO_);
        stub_bi->szExtraInfo  = has_extra ? dup_co_wstr_safe(orig.szExtraInfo) : nullptr;
        stub_bi->grfBindInfoF = orig.grfBindInfoF;
        stub_bi->dwBindVerb   = orig.dwBindVerb;
        stub_bi->szCustomVerb = has_verb ? dup_co_wstr_safe(orig.szCustomVerb) : nullptr;
        stub_bi->cbstgmedData = orig.cbstgmedData;

        HRESULT hr;
        {
            tt::AppCall app;
            hr = is_ex ? target_ex_->GetBindInfoEx(grfBINDF, stub_bi, grfBINDF2, pdwReserved)
                       : target_->GetBindInfo(grfBINDF, stub_bi);
        }

        if (SUCCEEDED(hr)) {
            BINDINFO_ out_bi = orig;
            out_bi.cbSize       = orig.cbSize;
            out_bi.szExtraInfo  = has_extra ? dup_co_wstr_safe(stub_bi->szExtraInfo) : nullptr;
            if (out_bi.szExtraInfo) refs.hold(out_bi.szExtraInfo, [](void *p) { tt_CoTaskMemFree(p); });
            out_bi.grfBindInfoF = stub_bi->grfBindInfoF;
            out_bi.dwBindVerb   = stub_bi->dwBindVerb;
            out_bi.szCustomVerb = has_verb ? dup_co_wstr_safe(stub_bi->szCustomVerb) : nullptr;
            if (out_bi.szCustomVerb) refs.hold(out_bi.szCustomVerb, [](void *p) { tt_CoTaskMemFree(p); });
            out_bi.cbstgmedData = stub_bi->cbstgmedData;
            out_bi.dwOptions      = stub_bi->dwOptions;
            out_bi.dwOptionsFlags = stub_bi->dwOptionsFlags;
            out_bi.dwCodePage     = stub_bi->dwCodePage;
            out_bi.iid  = {};
            out_bi.pUnk = nullptr;
            if (stub_bi->stgmedData.tymed != TYMED_NULL_) {
                out_bi.stgmedData = {};
                if (stub_bi->stgmedData.tymed != TYMED_ISTREAM_ && stub_bi->stgmedData.tymed != TYMED_HGLOBAL_) {
                    STGMEDIUM_ copied = {};
                    if (SUCCEEDED(tt_CopyStgMedium(&stub_bi->stgmedData, &copied)))
                        out_bi.stgmedData = copied;
                }
            } else {
                out_bi.stgmedData.tymed = TYMED_NULL_;
                out_bi.stgmedData.h = nullptr;
            }
            if (!tt_probe_poke_copy(pbindinfo, &out_bi, copy_sz)) {
                if (out_bi.stgmedData.tymed != TYMED_NULL_) {
                    if (auto rsm = reinterpret_cast<void (WINAPI *)(STGMEDIUM_ *)>(UM_API("ole32", "ReleaseStgMedium")))
                        rsm(&out_bi.stgmedData);
                }
                return E_POINTER;
            }
            if (out_bi.szExtraInfo) refs.give(out_bi.szExtraInfo);
            if (out_bi.szCustomVerb) refs.give(out_bi.szCustomVerb);
        }
        return hr;
    }

    static void drain_held_vec(void *p)
    {
        auto *vec = static_cast<std::vector<tt::IUnknown *> *>(p);
        if (!vec) return;
        if (!tt_unwind_ending && !vec->empty()) {
            tt::UnwindUndo retry(vec, drain_held_vec, false, true);
            while (!vec->empty()) {
                tt::IUnknown *u = vec->back();
                vec->pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(u);
            }
            retry.end();
        }
        delete vec;
    }

    void release_held_unks()
    {
        auto *drop = new (std::nothrow) std::vector<tt::IUnknown *>();
        if (drop) {
            tt::UnwindUndo du(drop, drain_held_vec, false, true);
            pthread_mutex_lock(&lock_);
            drop->swap(held_unks_);
            pthread_mutex_unlock(&lock_);
            du.end();
            drain_held_vec(drop);
            return;
        }
        for (;;) {
            tt::IUnknown *u = nullptr;
            pthread_mutex_lock(&lock_);
            if (!held_unks_.empty()) { u = held_unks_.back(); held_unks_.pop_back(); }
            pthread_mutex_unlock(&lock_);
            if (!u) break;
            tt::com_release_safe(u);
        }
    }

public:
    BscMarshalProxy(IBindStatusCallback_ *owned, IBindStatusCallbackEx_ *owned_ex)
        : target_(owned), target_ex_(owned_ex) {}
    ~BscMarshalProxy() { pthread_mutex_destroy(&lock_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<BscMarshalProxy *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        while (!self->held_unks_.empty()) {
            tt::IUnknown *u = self->held_unks_.back();
            self->held_unks_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(u);
        }
        if (auto *tex = self->target_ex_) {
            self->target_ex_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(tex);
        }
        if (auto *t = self->target_) {
            self->target_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(t);
        }
        retry.end();
        delete self;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(BscMarshalProxy *self) { destroy(self); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG_;
        if (*piid == IID_IUnknown || *piid == IID_IBindStatusCallback_ || *piid == orpc::IID_TitaniaInprocProxy)
            return tt::com_publish(out, static_cast<IBindStatusCallback_ *>(this), this);
        if (*piid == IID_IBindStatusCallbackEx_) {
            if (!target_ex_) return E_NOINTERFACE;
            return tt::com_publish(out, static_cast<IBindStatusCallbackEx_ *>(this), this);
        }
        if (!target_) return E_NOINTERFACE;
        tt::AppCall app;
        return target_->QueryInterface(*piid, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI OnStartBinding(DWORD dwReserved, IBinding_ *pib) override { tt::AppCall app; return target_->OnStartBinding(dwReserved, pib); }
    HRESULT WINAPI GetPriority(LONG *pnPriority) override { tt::AppCall app; return target_->GetPriority(pnPriority); }
    HRESULT WINAPI OnLowResource(DWORD reserved) override { tt::AppCall app; return target_->OnLowResource(reserved); }
    HRESULT WINAPI OnProgress(ULONG p, ULONG pm, ULONG sc, const WCHAR *st) override { tt::AppCall app; return target_->OnProgress(p, pm, sc, st); }
    HRESULT WINAPI OnStopBinding(HRESULT hr, const WCHAR *err) override
    {
        tt::CallRefs self_ref;
        AddRef();
        self_ref.hold(this);
        HRESULT r;
        { tt::AppCall app; r = target_->OnStopBinding(hr, err); }
        release_held_unks();
        return r;
    }
    HRESULT WINAPI GetBindInfo(DWORD *grfBINDF, BINDINFO_ *pbindinfo) override
    {
        return call_get_bind_info(false, grfBINDF, pbindinfo, nullptr, nullptr);
    }
    HRESULT WINAPI OnDataAvailable(DWORD grfBSCF, DWORD dwSize, FORMATETC_ *pformatetc, STGMEDIUM_ *pstgmed) override
    {
        tt::CallRefs self_ref;
        AddRef();
        self_ref.hold(this);
        if (!pstgmed || !tt_mem_readable(pstgmed, sizeof(STGMEDIUM_))) {
            tt::AppCall app;
            return target_->OnDataAvailable(grfBSCF, dwSize, pformatetc, pstgmed);
        }
        STGMEDIUM_ in_m = {};
        memcpy(&in_m, pstgmed, sizeof in_m);
        STGMEDIUM_ m = {};
        m.tymed = in_m.tymed;
        m.pUnkForRelease = in_m.pUnkForRelease;
        if (in_m.tymed != TYMED_NULL_) {
            m.h = in_m.h;
            if (in_m.pUnkForRelease && tt_probe_com_slots(in_m.pUnkForRelease, { 1 }, false)) {
                pthread_mutex_lock(&lock_);
                bool seen = false;
                for (tt::IUnknown *u : held_unks_) if (u == in_m.pUnkForRelease) { seen = true; break; }
                pthread_mutex_unlock(&lock_);
                if (!seen) {
                    { tt::AppCall app; in_m.pUnkForRelease->AddRef(); }
                    bool undo = false, oom = false;
                    pthread_mutex_lock(&lock_);
                    for (tt::IUnknown *u : held_unks_) if (u == in_m.pUnkForRelease) { undo = true; break; }
                    if (!undo) {
                        if (!tt::try_vec_grow(held_unks_, held_unks_.size() + 1u)) {
                            undo = true;
                            oom = true;
                        } else {
                            held_unks_.push_back(in_m.pUnkForRelease);
                        }
                    }
                    pthread_mutex_unlock(&lock_);
                    if (undo && tt_probe_com_slots(in_m.pUnkForRelease, { 2 }, false)) { tt::AppCall app; in_m.pUnkForRelease->Release(); }
                    if (oom) return E_OUTOFMEMORY_;
                }
            }
        }
        GuestBuf gm;
        auto *gm_p = static_cast<STGMEDIUM_ *>(gm.copy(&m, sizeof(m)));
        if (!gm_p) return E_OUTOFMEMORY_;
        tt::AppCall app;
        return target_->OnDataAvailable(grfBSCF, dwSize, pformatetc, gm_p);
    }
    HRESULT WINAPI OnObjectAvailable(const GUID *riid, tt::IUnknown *punk) override { tt::AppCall app; return target_->OnObjectAvailable(riid, punk); }
    HRESULT WINAPI GetBindInfoEx(DWORD *grfBINDF, BINDINFO_ *pbindinfo, DWORD *grfBINDF2, DWORD *pdwReserved) override
    {
        if (!target_ex_) return E_NOINTERFACE;
        return call_get_bind_info(true, grfBINDF, pbindinfo, grfBINDF2, pdwReserved);
    }
};

HRESULT tt_urlmon_wrap_bsc_proxy(tt::IUnknown *itf, const GUID &iid, void **out)
{
    if (!itf || !out) return E_INVALIDARG_;
    if (iid != IID_IBindStatusCallback_ && iid != IID_IBindStatusCallbackEx_) return E_NOINTERFACE;
    if (!tt_probe_com_slots(itf, { 0 }, false)) return E_INVALIDARG_;
    auto rel_unk = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
    struct BscQiStage { GUID iid; void *out; };
    GuestBuf gbuf;
    auto *st = static_cast<BscQiStage *>(gbuf.alloc(sizeof(BscQiStage)));
    if (!st) return E_OUTOFMEMORY_;
    st->iid = IID_IBindStatusCallback_;
    st->out = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = itf->QueryInterface(st->iid, &st->out); }
    auto *got = static_cast<IBindStatusCallback_ *>(st->out);
    if (FAILED(hr) || !got) return FAILED(hr) ? hr : E_NOINTERFACE;
    tt::CallRefs refs;
    refs.hold(got, rel_unk);
    IBindStatusCallbackEx_ *ex = nullptr;
    if (tt_probe_com_slots(got, { 0 }, false)) {
        st->iid = IID_IBindStatusCallbackEx_;
        st->out = nullptr;
        HRESULT qhr;
        { tt::AppCall app; qhr = got->QueryInterface(st->iid, &st->out); }
        if (SUCCEEDED(qhr) && st->out) {
            ex = static_cast<IBindStatusCallbackEx_ *>(st->out);
            refs.hold(ex, rel_unk);
        }
    }
    auto *px = new (std::nothrow) BscMarshalProxy(got, ex);
    if (!px) return E_OUTOFMEMORY_;
    refs.give(got);
    if (ex) refs.give(ex);
    hr = px->QueryInterface(iid, out);
    px->Release();
    return hr;
}

/* ================================================================== COM Class & Export Registrations */

TT_COM_CLASS(urlmon_std_url_moniker, CLSID_StdURLMoniker_, make_std_url_moniker)
TT_COM_CLASS(urlmon_security_manager, CLSID_InternetSecurityManager_, make_security_manager)
TT_COM_CLASS(urlmon_zone_manager, CLSID_InternetZoneManager_, make_zone_manager)

TT_EXPORTS("urlmon", urlmon_mime,
    TT_X(FindMimeFromData),
    TT_X(CoInternetCreateSecurityManager),
    TT_X(CoInternetCreateZoneManager),
    TT_X(CoInternetGetSession),
    TT_X(CreateUri),
    TT_X(CreateUriWithFragment),
    TT_X(CreateUriFromMultiByteString),
    TT_X(CreateIUriBuilder),
    TT_X(CreateURLMoniker),
    TT_X(CreateURLMonikerEx),
    TT_X(CreateURLMonikerEx2),
    TT_X(MkParseDisplayNameEx),
    TT_X(IsAsyncMoniker),
    TT_X(IsValidURL),
    TT_X(CreateAsyncBindCtx),
    TT_X(CreateAsyncBindCtxEx),
    TT_X(BindAsyncMoniker),
    TT_X(RegisterBindStatusCallback),
    TT_X(RevokeBindStatusCallback),
    TT_X(CreateFormatEnumerator),
    TT_X(RegisterFormatEnumerator),
    TT_X(RevokeFormatEnumerator),
    TT_X(CopyBindInfo),
    TT_X(CopyStgMedium),
    TT_X(ReleaseBindInfo),
    TT_X(GetClassFileOrMime),
    TT_X(ObtainUserAgentString),
    TT_X(MapBrowserEmulationModeToUserAgent),
    TT_X(UrlMkGetSessionOption),
    TT_X(UrlMkSetSessionOption),
    TT_X(RegisterMediaTypes),
    TT_X(HlinkSimpleNavigateToString),
    TT_X(HlinkSimpleNavigateToMoniker),
    TT_X(HlinkNavigateString),
    TT_X(HlinkNavigateMoniker),
    TT_X(HlinkGoBack),
    TT_X(HlinkGoForward),
    TT_X(CoInternetParseUrl),
    TT_X(CoInternetParseIUri),
    TT_X(CoInternetCombineUrl),
    TT_X(CoInternetCombineUrlEx),
    TT_X(CoInternetCombineIUri),
    TT_X(CoInternetCompareUrl),
    TT_X(CoInternetQueryInfo),
    TT_X(CoInternetGetProtocolFlags),
    TT_X(CoInternetGetSecurityUrl),
    TT_X(CoInternetGetSecurityUrlEx),
    TT_X(CompareSecurityIds),
    TT_X(CoInternetSetFeatureEnabled),
    TT_X(CoInternetIsFeatureEnabled),
    TT_X(CoInternetIsFeatureEnabledForUrl),
    TT_X(CoInternetIsFeatureEnabledForIUri),
    TT_X(CoInternetIsFeatureZoneElevationEnabled),
    TT_X(CoGetClassObjectFromURL),
    TT_X(FaultInIEFeature),
    TT_X(IsLoggingEnabledA),
    TT_X(IsLoggingEnabledW),
    TT_X(AsyncInstallDistributionUnit),
    TT_X(GetSoftwareUpdateInfo),
    TT_X(Extract),
    TT_X(ShouldShowIntranetWarningSecband),
    TT_X(GetIUriPriv),
    TT_X(URLOpenBlockingStreamA),
    TT_X(URLOpenBlockingStreamW),
    TT_X(URLOpenStreamA),
    TT_X(URLOpenStreamW),
    TT_X(URLOpenPullStreamA),
    TT_X(URLOpenPullStreamW),
    TT_X(URLDownloadA),
    TT_X(URLDownloadW),
    TT_X(URLDownloadToFileA),
    TT_X(URLDownloadToFileW),
    TT_X(URLDownloadToCacheFileA),
    TT_X(URLDownloadToCacheFileW),
    TT_X(AsyncGetClassBits),
    TT_X(CDLGetLongPathNameA),
    TT_X(CDLGetLongPathNameW),
    TT_X(CoInstall),
    TT_X(PrivateCoInstall),
    TT_X(FindMediaType),
    TT_X(FindMediaTypeClass),
    TT_X(RegisterMediaTypeClass),
    TT_X(GetClassURL),
    TT_X(GetComponentIDFromCLSSPEC),
    TT_X(GetMarkOfTheWeb),
    TT_X(IEInstallScope),
    TT_X(IsJITInProgress),
    TT_X(SetSoftwareUpdateAdvertisementState),
    TT_X(UrlMkBuildVersion),
    TT_X(WriteHitLogging),
    TT_X(ZonesReInit),
    TT_X(FileBearsMarkOfTheWeb), TT_X(GetPortFromUrlScheme), TT_X(GetPropertyFromName), TT_X(GetPropertyName),
    TT_X(IsDWORDProperty), TT_X(IsStringProperty), TT_X(CAuthenticateHostUI_CreateInstance), TT_X(CORPolicyProvider),
    TT_X(CoInternetCanonicalizeIUri), TT_X(CoInternetFeatureSettingsChanged),
    TT_X(CoInternetGetMobileBrowserAppCompatMode), TT_X(CoInternetGetMobileBrowserForceDesktopMode),
    TT_X(CoInternetSetMobileBrowserAppCompatMode), TT_X(CoInternetSetMobileBrowserForceDesktopMode),
    TT_X(CompatFlagsFromClsid), TT_X(CreateUriPriv), TT_X(DllCanUnloadNow), TT_X(DllGetClassObject),
    TT_X(DllInstall), TT_X(DllRegisterServer), TT_X(DllRegisterServerEx), TT_X(DllUnregisterServer),
    TT_X(GetAddSitesFileUrl), TT_X(GetIDNFlagsForUri), TT_X(GetIUriPriv2), TT_X(GetLabelsFromNamedHost),
    TT_X(GetUrlmonThreadNotificationHwnd), TT_X(GetZoneFromAlternateDataStreamEx),
    TT_X(IEGetUserPrivateNamespaceName), TT_X(IntlPercentEncodeNormalize), TT_X(IsIntranetAvailable),
    TT_X(QueryAssociations), TT_X(QueryClsidAssociation),
    TT_X(RegisterWebPlatformPermanentSecurityManager), TT_X(RestrictHTTP2),
    TT_X(SetAccessForIEAppContainer), TT_X(ShouldDisplayPunycodeForUri), TT_X(ShowTrustAlertDialog),
    TT_X(UnregisterWebPlatformPermanentSecurityManager), TT_X(UrlmonCleanupCurrentThread), TT_X(IECompatLogCSSFix),
    /* ordinal-only (no name on Windows either) */
    { "#108", (void *)tt_IsInternetESCEnabledLocal }, { "#111", (void *)tt_IsProtectedModeURL })
