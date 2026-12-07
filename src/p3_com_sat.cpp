/*
 * P3-3 COM Satellite DLLs (10 isolated builtins, 60 REAL-Wine exports):
 *   - olecli32 (15): 4 OLE2 forwarders to ole32 + 11 OLE 1.0 client library APIs
 *   - coml2    (12): COM Structured Storage forwarders to ole32
 *   - olesvr32  (9): OLE 1.0 server & server-document registration/blocking APIs
 *   - iprop     (8): Property storage & PropVariant forwarders to ole32
 *   - olepro32  (7): OLE property/font/picture/cursor/color forwarders to oleaut32
 *   - wintypes  (3): RoIsApiContractMajorVersionPresent, RoParseTypeName, RoResolveNamespace
 *   - xolehlp   (3): DtcGetTransactionManager[ExA/ExW] (CDECL) with real COM ITransactionDispenser
 *   - actxprxy  (1): GetProxyDllInfo
 *   - mtxdm     (1): GetDispenserManager (CDECL) with real COM IDispenserManager / IHolder
 *   - rometadata(1): MetaDataGetDispenser with real COM IMetaDataDispenserEx / IMetaDataImport
 */
#include "oleauto.h"
#include "winrt.h"
#include <dirent.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <wctype.h>
#include <map>
#include <new>
#include <set>
#include <string>
#include <vector>

/* External-linkage COM interfaces for satellite DLLs (prevents GCC IPA devirtualization on guest pointers) */
namespace tt_com_sat {

struct XACTTRANSINFO_ {
    BYTE uow[16];
    LONG isoLevel;
    ULONG isoFlags;
    DWORD grfTCSupported;
    DWORD grfRMSupported;
    DWORD grfTCSupportedRetaining;
    DWORD grfRMSupportedRetaining;
};
struct XACTOPT_ { ULONG ulTimeout; char szDescription[40]; };

struct ITransaction_ : tt::IUnknown {
    virtual HRESULT WINAPI Commit(BOOL fRetaining, DWORD grfTC, DWORD grfRM) = 0;
    virtual HRESULT WINAPI Abort(void *pboidReason, BOOL fRetaining, BOOL fAsync) = 0;
    virtual HRESULT WINAPI GetTransactionInfo(XACTTRANSINFO_ *pinfo) = 0;
};
struct ITransactionOptions_ : tt::IUnknown {
    virtual HRESULT WINAPI SetOptions(XACTOPT_ *pOptions) = 0;
    virtual HRESULT WINAPI GetOptions(XACTOPT_ *pOptions) = 0;
};
struct ITransactionDispenser_ : tt::IUnknown {
    virtual HRESULT WINAPI GetOptionsObject(ITransactionOptions_ **ppOptions) = 0;
    virtual HRESULT WINAPI BeginTransaction(tt::IUnknown *punkOuter, LONG isoLevel, ULONG isoFlags,
                                            ITransactionOptions_ *pOptions, ITransaction_ **ppTransaction) = 0;
};

struct IHolder_ : tt::IUnknown {
    virtual HRESULT WINAPI AllocResource(ULONG_PTR typid, ULONG_PTR *resid) = 0;
    virtual HRESULT WINAPI FreeResource(ULONG_PTR resid) = 0;
    virtual HRESULT WINAPI TrackResource(ULONG_PTR resid) = 0;
    virtual HRESULT WINAPI TrackResourceS(const WCHAR *resid) = 0;
    virtual HRESULT WINAPI UntrackResource(ULONG_PTR resid, BOOL destroy) = 0;
    virtual HRESULT WINAPI UntrackResourceS(const WCHAR *resid, BOOL destroy) = 0;
    virtual HRESULT WINAPI Close() = 0;
    virtual HRESULT WINAPI RequestDestroyResource(ULONG_PTR resid) = 0;
};
struct IDispenserManager_ : tt::IUnknown {
    virtual HRESULT WINAPI RegisterDispenser(tt::IUnknown *driver, const WCHAR *trackName, IHolder_ **holder) = 0;
    virtual HRESULT WINAPI GetContext(ULONG_PTR *instId, ULONG_PTR *txId) = 0;
};

/* Full 62-method IMetaDataImport interface matching Windows SDK cor.h / rometadataapi.idl vtable order */
struct IMetaDataImport_ : tt::IUnknown {
    virtual void WINAPI CloseEnum(void *hEnum) = 0;                                                                                          /* 3 */
    virtual HRESULT WINAPI CountEnum(void *hEnum, ULONG *pulCount) = 0;                                                                      /* 4 */
    virtual HRESULT WINAPI ResetEnum(void *hEnum, ULONG ulPos) = 0;                                                                          /* 5 */
    virtual HRESULT WINAPI EnumTypeDefs(void **phEnum, uint32_t *rTypeDefs, ULONG cMax, ULONG *pcTypeDefs) = 0;                              /* 6 */
    virtual HRESULT WINAPI EnumInterfaceImpls(void **phEnum, uint32_t td, uint32_t *rImpls, ULONG cMax, ULONG *pcImpls) = 0;                 /* 7 */
    virtual HRESULT WINAPI EnumTypeRefs(void **phEnum, uint32_t *rTypeRefs, ULONG cMax, ULONG *pcTypeRefs) = 0;                              /* 8 */
    virtual HRESULT WINAPI FindTypeDefByName(const WCHAR *szTypeDef, uint32_t tkEnclosingClass, uint32_t *ptd) = 0;                          /* 9 */
    virtual HRESULT WINAPI GetScopeProps(WCHAR *szName, ULONG cchName, ULONG *pchName, GUID *pmvid) = 0;                                     /* 10 */
    virtual HRESULT WINAPI GetModuleFromScope(uint32_t *pmd) = 0;                                                                            /* 11 */
    virtual HRESULT WINAPI GetTypeDefProps(uint32_t td, WCHAR *szTypeDef, ULONG cchTypeDef, ULONG *pchTypeDef, DWORD *pdwTypeDefFlags, uint32_t *ptkExtends) = 0; /* 12 */
    virtual HRESULT WINAPI GetInterfaceImplProps(uint32_t iiImpl, uint32_t *pClass, uint32_t *ptkIface) = 0;                                 /* 13 */
    virtual HRESULT WINAPI GetTypeRefProps(uint32_t tr, uint32_t *ptkResolutionScope, WCHAR *szName, ULONG cchName, ULONG *pchName) = 0;     /* 14 */
    virtual HRESULT WINAPI ResolveTypeRef(uint32_t tr, const GUID &riid, tt::IUnknown **ppIScope, uint32_t *ptd) = 0;                        /* 15 */
    virtual HRESULT WINAPI EnumMembers(void **phEnum, uint32_t cl, uint32_t *rMembers, ULONG cMax, ULONG *pcTokens) = 0;                     /* 16 */
    virtual HRESULT WINAPI EnumMembersWithName(void **phEnum, uint32_t cl, const WCHAR *szName, uint32_t *rMembers, ULONG cMax, ULONG *pcTokens) = 0; /* 17 */
    virtual HRESULT WINAPI EnumMethods(void **phEnum, uint32_t cl, uint32_t *rMethods, ULONG cMax, ULONG *pcTokens) = 0;                     /* 18 */
    virtual HRESULT WINAPI EnumMethodsWithName(void **phEnum, uint32_t cl, const WCHAR *szName, uint32_t *rMethods, ULONG cMax, ULONG *pcTokens) = 0; /* 19 */
    virtual HRESULT WINAPI EnumFields(void **phEnum, uint32_t cl, uint32_t *rFields, ULONG cMax, ULONG *pcTokens) = 0;                       /* 20 */
    virtual HRESULT WINAPI EnumFieldsWithName(void **phEnum, uint32_t cl, const WCHAR *szName, uint32_t *rFields, ULONG cMax, ULONG *pcTokens) = 0; /* 21 */
    virtual HRESULT WINAPI EnumParams(void **phEnum, uint32_t mb, uint32_t *rParams, ULONG cMax, ULONG *pcTokens) = 0;                       /* 22 */
    virtual HRESULT WINAPI EnumMemberRefs(void **phEnum, uint32_t tkParent, uint32_t *rMemberRefs, ULONG cMax, ULONG *pcTokens) = 0;         /* 23 */
    virtual HRESULT WINAPI EnumMethodImpls(void **phEnum, uint32_t td, uint32_t *rMethodBody, uint32_t *rMethodDecl, ULONG cMax, ULONG *pcTokens) = 0; /* 24 */
    virtual HRESULT WINAPI EnumPermissionSets(void **phEnum, uint32_t tk, DWORD dwActions, uint32_t *rPermission, ULONG cMax, ULONG *pcTokens) = 0; /* 25 */
    virtual HRESULT WINAPI FindMember(uint32_t td, const WCHAR *szName, const uint8_t *pvSigBlob, ULONG cbSigBlob, uint32_t *pmb) = 0;       /* 26 */
    virtual HRESULT WINAPI FindMethod(uint32_t td, const WCHAR *szName, const uint8_t *pvSigBlob, ULONG cbSigBlob, uint32_t *pmb) = 0;       /* 27 */
    virtual HRESULT WINAPI FindField(uint32_t td, const WCHAR *szName, const uint8_t *pvSigBlob, ULONG cbSigBlob, uint32_t *pmb) = 0;        /* 28 */
    virtual HRESULT WINAPI FindMemberRef(uint32_t td, const WCHAR *szName, const uint8_t *pvSigBlob, ULONG cbSigBlob, uint32_t *pmr) = 0;    /* 29 */
    virtual HRESULT WINAPI GetMethodProps(uint32_t mb, uint32_t *pClass, WCHAR *szMethod, ULONG cchMethod, ULONG *pchMethod, DWORD *pdwAttr,
                                          const uint8_t **ppvSigBlob, ULONG *pcbSigBlob, ULONG *pulCodeRVA, DWORD *pdwImplFlags) = 0;        /* 30 */
    virtual HRESULT WINAPI GetMemberRefProps(uint32_t mr, uint32_t *ptk, WCHAR *szMember, ULONG cchMember, ULONG *pchMember,
                                             const uint8_t **ppvSigBlob, ULONG *pbSig) = 0;                                                  /* 31 */
    virtual HRESULT WINAPI EnumProperties(void **phEnum, uint32_t td, uint32_t *rProperties, ULONG cMax, ULONG *pcProperties) = 0;           /* 32 */
    virtual HRESULT WINAPI EnumEvents(void **phEnum, uint32_t td, uint32_t *rEvents, ULONG cMax, ULONG *pcEvents) = 0;                       /* 33 */
    virtual HRESULT WINAPI GetEventProps(uint32_t ev, uint32_t *pClass, const WCHAR *szEvent, ULONG cchEvent, ULONG *pchEvent,
                                         DWORD *pdwEventFlags, uint32_t *ptkEventType, uint32_t *pmdAddOn, uint32_t *pmdRemoveOn,
                                         uint32_t *pmdFire, uint32_t *rmdOtherMethod, ULONG cMax, ULONG *pcOtherMethod) = 0;                 /* 34 */
    virtual HRESULT WINAPI EnumMethodSemantics(void **phEnum, uint32_t mb, uint32_t *rEventProp, ULONG cMax, ULONG *pcEventProp) = 0;        /* 35 */
    virtual HRESULT WINAPI GetMethodSemantics(uint32_t mb, uint32_t tkEventProp, DWORD *pdwSemanticsFlags) = 0;                              /* 36 */
    virtual HRESULT WINAPI GetClassLayout(uint32_t td, DWORD *pdwPackSize, void *rFieldOffset, ULONG cMax, ULONG *pcFieldOffset, ULONG *pulClassSize) = 0; /* 37 */
    virtual HRESULT WINAPI GetFieldMarshal(uint32_t tk, const uint8_t **ppvNativeType, ULONG *pcbNativeType) = 0;                            /* 38 */
    virtual HRESULT WINAPI GetRVA(uint32_t tk, ULONG *pulCodeRVA, DWORD *pdwImplFlags) = 0;                                                  /* 39 */
    virtual HRESULT WINAPI GetPermissionSetProps(uint32_t pm, DWORD *pdwAction, const void **ppvPermission, ULONG *pcbPermission) = 0;       /* 40 */
    virtual HRESULT WINAPI GetSigFromToken(uint32_t mdSig, const uint8_t **ppvSig, ULONG *pcbSig) = 0;                                       /* 41 */
    virtual HRESULT WINAPI GetModuleRefProps(uint32_t mur, WCHAR *szName, ULONG cchName, ULONG *pchName) = 0;                                /* 42 */
    virtual HRESULT WINAPI EnumModuleRefs(void **phEnum, uint32_t *rModuleRefs, ULONG cmax, ULONG *pcModuleRefs) = 0;                        /* 43 */
    virtual HRESULT WINAPI GetTypeSpecFromToken(uint32_t typespec, const uint8_t **ppvSig, ULONG *pcbSig) = 0;                               /* 44 */
    virtual HRESULT WINAPI GetNameFromToken(uint32_t tk, const char **pszUtf8NamePtr) = 0;                                                   /* 45 */
    virtual HRESULT WINAPI EnumUnresolvedMethods(void **phEnum, uint32_t *rMethods, ULONG cMax, ULONG *pcTokens) = 0;                        /* 46 */
    virtual HRESULT WINAPI GetUserString(uint32_t stk, WCHAR *szString, ULONG cchString, ULONG *pchString) = 0;                              /* 47 */
    virtual HRESULT WINAPI GetPinvokeMap(uint32_t tk, DWORD *pdwMappingFlags, WCHAR *szImportName, ULONG cchImportName, ULONG *pchImportName, uint32_t *pmrImportDLL) = 0; /* 48 */
    virtual HRESULT WINAPI EnumSignatures(void **phEnum, uint32_t *rSignatures, ULONG cmax, ULONG *pcSignatures) = 0;                        /* 49 */
    virtual HRESULT WINAPI EnumTypeSpecs(void **phEnum, uint32_t *rTypeSpecs, ULONG cmax, ULONG *pcTypeSpecs) = 0;                           /* 50 */
    virtual HRESULT WINAPI EnumUserStrings(void **phEnum, uint32_t *rStrings, ULONG cmax, ULONG *pcStrings) = 0;                             /* 51 */
    virtual HRESULT WINAPI GetParamForMethodIndex(uint32_t md, ULONG ulParamSeq, uint32_t *ppd) = 0;                                         /* 52 */
    virtual HRESULT WINAPI EnumCustomAttributes(void **phEnum, uint32_t tk, uint32_t tkType, uint32_t *rCustomAttributes, ULONG cMax, ULONG *pcCustomAttributes) = 0; /* 53 */
    virtual HRESULT WINAPI GetCustomAttributeProps(uint32_t cv, uint32_t *ptkObj, uint32_t *ptkType, const void **ppBlob, ULONG *pcbSize) = 0; /* 54 */
    virtual HRESULT WINAPI FindTypeRef(uint32_t tkResolutionScope, const WCHAR *szName, uint32_t *ptr) = 0;                                  /* 55 */
    virtual HRESULT WINAPI GetMemberProps(uint32_t mb, uint32_t *pClass, WCHAR *szMember, ULONG cchMember, ULONG *pchMember, DWORD *pdwAttr,
                                          const uint8_t **ppvSigBlob, ULONG *pcbSigBlob, ULONG *pulCodeRVA, DWORD *pdwImplFlags,
                                          DWORD *pdwCPlusTypeFlag, const void **ppValue, ULONG *pcchValue) = 0;                              /* 56 */
    virtual HRESULT WINAPI GetFieldProps(uint32_t mb, uint32_t *pClass, WCHAR *szField, ULONG cchField, ULONG *pchField, DWORD *pdwAttr,
                                         const uint8_t **ppvSigBlob, ULONG *pcbSigBlob, DWORD *pdwCPlusTypeFlag, const void **ppValue, ULONG *pcchValue) = 0; /* 57 */
    virtual HRESULT WINAPI GetPropertyProps(uint32_t prop, uint32_t *pClass, const WCHAR *szProperty, ULONG cchProperty, ULONG *pchProperty,
                                            DWORD *pdwPropFlags, const uint8_t **ppvSig, ULONG *pbSig, DWORD *pdwCPlusTypeFlag,
                                            const void **ppDefaultValue, ULONG *pcchDefaultValue, uint32_t *pmdSetter, uint32_t *pmdGetter,
                                            uint32_t *rmdOtherMethod, ULONG cMax, ULONG *pcOtherMethod) = 0;                                 /* 58 */
    virtual HRESULT WINAPI GetParamProps(uint32_t tk, uint32_t *pmd, ULONG *pulSequence, WCHAR *szName, ULONG cchName, ULONG *pchName,
                                         DWORD *pdwAttr, DWORD *pdwCPlusTypeFlag, const void **ppValue, ULONG *pcchValue) = 0;               /* 59 */
    virtual HRESULT WINAPI GetCustomAttributeByName(uint32_t tkObj, const WCHAR *szName, const void **ppData, ULONG *pcbData) = 0;           /* 60 */
    virtual BOOL WINAPI IsValidToken(uint32_t tk) = 0;                                                                                       /* 61 */
    virtual HRESULT WINAPI GetNestedClassProps(uint32_t tdNestedClass, uint32_t *ptdEnclosingClass) = 0;                                     /* 62 */
    virtual HRESULT WINAPI GetNativeCallConvFromSig(const void *pvSig, ULONG cbSig, ULONG *pCallConv) = 0;                                   /* 63 */
    virtual HRESULT WINAPI IsGlobal(uint32_t pd, int *pbGlobal) = 0;                                                                         /* 64 */
};

struct IMetaDataDispenserEx_ : tt::IUnknown {
    virtual HRESULT WINAPI DefineScope(const GUID &rclsid, DWORD dwCreateFlags, const GUID &riid, tt::IUnknown **ppIUnk) = 0;
    virtual HRESULT WINAPI OpenScope(const WCHAR *szScope, DWORD dwOpenFlags, const GUID &riid, tt::IUnknown **ppIUnk) = 0;
    virtual HRESULT WINAPI OpenScopeOnMemory(const void *pData, ULONG cbData, DWORD dwOpenFlags, const GUID &riid, tt::IUnknown **ppIUnk) = 0;
    virtual HRESULT WINAPI SetOption(const GUID &optionid, const VARIANT *value) = 0;
    virtual HRESULT WINAPI GetOption(const GUID &optionid, VARIANT *pvalue) = 0;
    virtual HRESULT WINAPI OpenScopeOnITypeInfo(ITypeInfo *pITI, DWORD dwOpenFlags, const GUID &riid, tt::IUnknown **ppIUnk) = 0;
    virtual HRESULT WINAPI GetCORSystemDirectory(WCHAR *szBuffer, DWORD cchBuffer, DWORD *pchBuffer) = 0;
    virtual HRESULT WINAPI FindAssembly(const WCHAR *szAppBase, const WCHAR *szPrivateBin, const WCHAR *szGlobalBin,
                                        const WCHAR *szAssemblyName, WCHAR *szName, ULONG cchName, ULONG *pcName) = 0;
    virtual HRESULT WINAPI FindAssemblyModule(const WCHAR *szAppBase, const WCHAR *szPrivateBin, const WCHAR *szGlobalBin,
                                              const WCHAR *szAssemblyName, const WCHAR *szModuleName, WCHAR *szName, ULONG cchName, ULONG *pcName) = 0;
};

} // namespace tt_com_sat

using tt_com_sat::XACTTRANSINFO_;
using tt_com_sat::XACTOPT_;
using tt_com_sat::ITransaction_;
using tt_com_sat::ITransactionOptions_;
using tt_com_sat::ITransactionDispenser_;
using tt_com_sat::IHolder_;
using tt_com_sat::IDispenserManager_;
using tt_com_sat::IMetaDataImport_;
using tt_com_sat::IMetaDataDispenserEx_;

namespace {

template <class F> F sat_api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

void *sat_cotask_alloc(size_t n)
{
    auto fn = sat_api<void *(WINAPI *)(SIZE_T)>("ole32", "CoTaskMemAlloc");
    return fn ? fn(n) : nullptr;
}
void sat_cotask_free(void *p)
{
    if (!p) return;
    auto fn = sat_api<void (WINAPI *)(void *)>("ole32", "CoTaskMemFree");
    if (fn) fn(p);
}

/* ================================================================== olecli32 (15 exports) */

/* OLE 1.0 status codes */
enum : LONG {
    OLE_OK                 = 0,
    OLE_ERROR_OBJECT       = 23,
    OLE_ERROR_STATIC       = 25,
    OLE_ERROR_HANDLE       = 18,
    OLE_ERROR_BLANK        = 15,
    OLE_ERROR_NAME         = 22,
    OLE_ERROR_FORMAT       = 28,
    OLE_ERROR_MEMORY       = 3,
    OLE_ERROR_GENERIC      = 1,
    OLE_ERROR_PROTOCOL     = 4,
    OLE_ERROR_CLIPBOARD    = 21,
    OLE_ERROR_NOT_OPEN     = 13,
};
enum : LONG {
    OT_LINK     = 1,
    OT_EMBEDDED = 2,
    OT_STATIC   = 3,
};

struct OleClientDoc {
    LONG_PTR handle;
    std::string cls;
    std::string name;
    bool saved;
};
struct OleCliObj;

/* Windows OLE 1.0 OLEOBJECTVTBL layout (ole.h) */
struct OLEOBJECTVTBL_ {
    void *(WINAPI *QueryProtocol)(void *, const char *);
    LONG (WINAPI *Release)(void *);
    LONG (WINAPI *Show)(void *, BOOL);
    LONG (WINAPI *DoVerb)(void *, UINT, BOOL, BOOL);
    LONG (WINAPI *GetData)(void *, UINT, HANDLE *);
    LONG (WINAPI *SetData)(void *, UINT, HANDLE);
    LONG (WINAPI *SetTargetDevice)(void *, HANDLE);
    LONG (WINAPI *SetBounds)(void *, const void *);
    UINT (WINAPI *EnumFormats)(void *, UINT);
    LONG (WINAPI *SetColorScheme)(void *, const void *);
    LONG (WINAPI *Delete)(void *);
    LONG (WINAPI *SetHostNames)(void *, const char *, const char *);
    LONG (WINAPI *SaveToStream)(void *, void *);
    LONG (WINAPI *Clone)(void *, void *, LONG_PTR, const char *, void **);
    LONG (WINAPI *CopyFromLink)(void *, void *, LONG_PTR, const char *, void **);
    LONG (WINAPI *Equal)(void *, void *);
    LONG (WINAPI *CopyToClipboard)(void *);
    LONG (WINAPI *Draw)(void *, HANDLE, const void *, const void *, HANDLE);
    LONG (WINAPI *Activate)(void *, UINT, BOOL, BOOL, HANDLE, const void *);
    LONG (WINAPI *Execute)(void *, HANDLE, UINT);
    LONG (WINAPI *Close)(void *);
    LONG (WINAPI *Update)(void *);
    LONG (WINAPI *Reconnect)(void *);
    LONG (WINAPI *ObjectConvert)(void *, const char *, void *, LONG_PTR, const char *, void **);
    LONG (WINAPI *GetLinkUpdateOptions)(void *, DWORD *);
    LONG (WINAPI *SetLinkUpdateOptions)(void *, DWORD);
    LONG (WINAPI *Rename)(void *, const char *);
    LONG (WINAPI *QueryName)(void *, char *, UINT *);
    LONG (WINAPI *QueryType)(void *, LONG *);
    LONG (WINAPI *QueryBounds)(void *, void *);
    LONG (WINAPI *QuerySize)(void *, DWORD *);
    LONG (WINAPI *QueryOpen)(void *);
    LONG (WINAPI *QueryOutOfDate)(void *);
    LONG (WINAPI *QueryReleaseStatus)(void *);
    LONG (WINAPI *QueryReleaseError)(void *);
    LONG (WINAPI *QueryReleaseMethod)(void *);
    LONG (WINAPI *RequestData)(void *, UINT);
    LONG (WINAPI *ObjectLong)(void *, UINT, LONG *);
    LONG (WINAPI *ChangeData)(void *, HANDLE, void *, BOOL);
};

struct OleCliObj {
    const OLEOBJECTVTBL_ *lpvtbl; /* MUST be offset 0 per Windows OLEOBJECT */
    LONG type;
    LONG_PTR lh_doc;
    std::string name;
    std::string host_app;
    std::string host_doc;
};

static pthread_mutex_t g_olecli_lock = PTHREAD_MUTEX_INITIALIZER;
static std::map<LONG_PTR, OleClientDoc> g_olecli_docs;
static std::set<OleCliObj *> g_olecli_objs;
static LONG_PTR g_olecli_next_lh = 1000;

static WINAPI LONG tt_OleQueryType(void *pObj, LONG *plType);
static WINAPI LONG tt_OleSetHostNames(void *pObj, const char *pszClient, const char *pszClientObj);

static WINAPI void *olecli_vt_QueryProtocol(void *pObj, const char *) { return pObj; }
static WINAPI LONG olecli_vt_Release(void *pObj)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    OleCliObj *obj = (OleCliObj *)pObj;
    {
        tt::ScopedLock l(g_olecli_lock);
        auto it = g_olecli_objs.find(obj);
        if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
        g_olecli_objs.erase(it);
    }
    delete obj;
    return OLE_OK;
}
static WINAPI LONG olecli_vt_NotImpl1(void *) { return OLE_ERROR_GENERIC; }
static WINAPI LONG olecli_vt_Show(void *, BOOL) { return OLE_OK; }
static WINAPI LONG olecli_vt_DoVerb(void *, UINT, BOOL, BOOL) { return OLE_OK; }
static WINAPI LONG olecli_vt_GetData(void *, UINT, HANDLE *ph) { if (ph) *ph = nullptr; return OLE_ERROR_FORMAT; }
static WINAPI LONG olecli_vt_SetData(void *, UINT, HANDLE) { return OLE_OK; }
static WINAPI LONG olecli_vt_SetTargetDevice(void *, HANDLE) { return OLE_OK; }
static WINAPI LONG olecli_vt_SetBounds(void *, const void *) { return OLE_OK; }
static WINAPI UINT olecli_vt_EnumFormats(void *, UINT) { return 0; }
static WINAPI LONG olecli_vt_SetColorScheme(void *, const void *) { return OLE_OK; }
static WINAPI LONG olecli_vt_SaveToStream(void *, void *) { return OLE_ERROR_GENERIC; }
static WINAPI LONG olecli_vt_Clone(void *, void *, LONG_PTR, const char *, void **pp) { if (pp) *pp = nullptr; return OLE_ERROR_GENERIC; }
static WINAPI LONG olecli_vt_Equal(void *a, void *b) { return (a == b) ? OLE_OK : OLE_ERROR_GENERIC; }
static WINAPI LONG olecli_vt_Draw(void *, HANDLE, const void *, const void *, HANDLE) { return OLE_OK; }
static WINAPI LONG olecli_vt_Activate(void *, UINT, BOOL, BOOL, HANDLE, const void *) { return OLE_OK; }
static WINAPI LONG olecli_vt_Execute(void *, HANDLE, UINT) { return OLE_OK; }
static WINAPI LONG olecli_vt_Ok1(void *) { return OLE_OK; }
static WINAPI LONG olecli_vt_Convert(void *, const char *, void *, LONG_PTR, const char *, void **pp) { if (pp) *pp = nullptr; return OLE_ERROR_GENERIC; }
static WINAPI LONG olecli_vt_GetLinkOpt(void *, DWORD *p) { if (p) *p = 0; return OLE_OK; }
static WINAPI LONG olecli_vt_SetLinkOpt(void *, DWORD) { return OLE_OK; }
static WINAPI LONG olecli_vt_Rename(void *pObj, const char *sz)
{
    if (!pObj || !sz) return OLE_ERROR_NAME;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    (*it)->name = sz;
    return OLE_OK;
}
static WINAPI LONG olecli_vt_QueryName(void *pObj, char *buf, UINT *pcb)
{
    if (!pObj || !pcb) return OLE_ERROR_OBJECT;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    size_t need = (*it)->name.size() + 1;
    if (!buf || *pcb < need) { *pcb = (UINT)need; return OLE_ERROR_MEMORY; }
    memcpy(buf, (*it)->name.c_str(), need);
    *pcb = (UINT)need;
    return OLE_OK;
}
static WINAPI LONG olecli_vt_QueryBounds(void *, void *) { return OLE_ERROR_BLANK; }
static WINAPI LONG olecli_vt_QuerySize(void *, DWORD *p) { if (p) *p = 0; return OLE_OK; }
static WINAPI LONG olecli_vt_QueryOpen(void *) { return OLE_ERROR_NOT_OPEN; }
static WINAPI LONG olecli_vt_RequestData(void *, UINT) { return OLE_ERROR_FORMAT; }
static WINAPI LONG olecli_vt_ObjectLong(void *, UINT, LONG *) { return OLE_OK; }
static WINAPI LONG olecli_vt_ChangeData(void *, HANDLE, void *, BOOL) { return OLE_OK; }

static const OLEOBJECTVTBL_ g_olecli_vtbl = {
    olecli_vt_QueryProtocol,
    olecli_vt_Release,
    olecli_vt_Show,
    olecli_vt_DoVerb,
    olecli_vt_GetData,
    olecli_vt_SetData,
    olecli_vt_SetTargetDevice,
    olecli_vt_SetBounds,
    olecli_vt_EnumFormats,
    olecli_vt_SetColorScheme,
    olecli_vt_Release, /* Delete */
    tt_OleSetHostNames,
    olecli_vt_SaveToStream,
    olecli_vt_Clone,
    olecli_vt_Clone, /* CopyFromLink */
    olecli_vt_Equal,
    olecli_vt_Ok1, /* CopyToClipboard */
    olecli_vt_Draw,
    olecli_vt_Activate,
    olecli_vt_Execute,
    olecli_vt_Ok1, /* Close */
    olecli_vt_Ok1, /* Update */
    olecli_vt_Ok1, /* Reconnect */
    olecli_vt_Convert,
    olecli_vt_GetLinkOpt,
    olecli_vt_SetLinkOpt,
    olecli_vt_Rename,
    olecli_vt_QueryName,
    tt_OleQueryType,
    olecli_vt_QueryBounds,
    olecli_vt_QuerySize,
    olecli_vt_QueryOpen,
    olecli_vt_NotImpl1, /* QueryOutOfDate */
    olecli_vt_Ok1, /* QueryReleaseStatus */
    olecli_vt_Ok1, /* QueryReleaseError */
    olecli_vt_Ok1, /* QueryReleaseMethod */
    olecli_vt_RequestData,
    olecli_vt_ObjectLong,
    olecli_vt_ChangeData,
};

static WINAPI HRESULT tt_olecli_OleCreate(const GUID *rclsid, const GUID *riid, DWORD renderopt,
                                          void *pFormatEtc, void *pClientSite, void *pStg, void **ppvObj)
{
    auto fn = sat_api<HRESULT (WINAPI *)(const GUID *, const GUID *, DWORD, void *, void *, void *, void **)>("ole32", "OleCreate");
    return fn ? fn(rclsid, riid, renderopt, pFormatEtc, pClientSite, pStg, ppvObj) : E_NOTIMPL;
}

static WINAPI HRESULT tt_olecli_OleCreateFromFile(const GUID *rclsid, const WCHAR *lpszFileName, const GUID *riid,
                                                  DWORD renderopt, void *lpFormatEtc, void *pClientSite, void *pStg, void **ppvObj)
{
    auto fn = sat_api<HRESULT (WINAPI *)(const GUID *, const WCHAR *, const GUID *, DWORD, void *, void *, void *, void **)>("ole32", "OleCreateFromFile");
    return fn ? fn(rclsid, lpszFileName, riid, renderopt, lpFormatEtc, pClientSite, pStg, ppvObj) : E_NOTIMPL;
}

static WINAPI HRESULT tt_olecli_OleLoadFromStream(void *pStm, const GUID *iid, void **ppvObj)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *, const GUID *, void **)>("ole32", "OleLoadFromStream");
    return fn ? fn(pStm, iid, ppvObj) : E_NOTIMPL;
}

static WINAPI HRESULT tt_olecli_OleSaveToStream(void *pPStm, void *pStm)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *, void *)>("ole32", "OleSaveToStream");
    return fn ? fn(pPStm, pStm) : E_NOTIMPL;
}

static WINAPI LONG tt_OleRegisterClientDoc(const char *pszClass, const char *pszDoc, LONG reserved, LONG_PTR *plhDoc)
{
    (void)reserved;
    if (!pszClass || !pszDoc || !plhDoc) return OLE_ERROR_NAME;
    tt::ScopedLock l(g_olecli_lock);
    LONG_PTR lh = ++g_olecli_next_lh;
    g_olecli_docs[lh] = OleClientDoc{ lh, pszClass, pszDoc, false };
    *plhDoc = lh;
    return OLE_OK;
}

static WINAPI LONG tt_OleRenameClientDoc(LONG_PTR lhDoc, const char *pszNewName)
{
    if (!pszNewName) return OLE_ERROR_NAME;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_docs.find(lhDoc);
    if (it == g_olecli_docs.end()) return OLE_ERROR_HANDLE;
    it->second.name = pszNewName;
    return OLE_OK;
}

static WINAPI LONG tt_OleRevokeClientDoc(LONG_PTR lhDoc)
{
    std::vector<OleCliObj *> to_delete;
    {
        tt::ScopedLock l(g_olecli_lock);
        auto it = g_olecli_docs.find(lhDoc);
        if (it == g_olecli_docs.end()) return OLE_ERROR_HANDLE;
        g_olecli_docs.erase(it);
        for (auto oit = g_olecli_objs.begin(); oit != g_olecli_objs.end();) {
            if ((*oit)->lh_doc == lhDoc) {
                to_delete.push_back(*oit);
                oit = g_olecli_objs.erase(oit);
            } else {
                ++oit;
            }
        }
    }
    for (OleCliObj *o : to_delete) delete o;
    return OLE_OK;
}

static WINAPI LONG tt_OleSavedClientDoc(LONG_PTR lhDoc)
{
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_docs.find(lhDoc);
    if (it == g_olecli_docs.end()) return OLE_ERROR_HANDLE;
    it->second.saved = true;
    return OLE_OK;
}

static WINAPI BOOL tt_OleIsDcMeta(HANDLE hdc)
{
    if (!hdc) return FALSE;
    auto got = sat_api<DWORD (WINAPI *)(HANDLE)>("gdi32", "GetObjectType");
    if (!got) return FALSE;
    DWORD t = got(hdc);
    return (t == 4 /* OBJ_METADC */ || t == 12 /* OBJ_ENHMETADC */) ? TRUE : FALSE;
}

static WINAPI LONG tt_OleQueryCreateFromClip(const char *pszProtocol, LONG renderopt, ULONG cfFormat)
{
    (void)renderopt;
    if (!pszProtocol || !*pszProtocol) return OLE_ERROR_PROTOCOL;
    if (cfFormat) {
        auto iscfa = sat_api<BOOL (WINAPI *)(UINT)>("user32", "IsClipboardFormatAvailable");
        if (iscfa && iscfa(cfFormat)) return OLE_OK;
        return OLE_ERROR_FORMAT;
    }
    auto ccf = sat_api<int (WINAPI *)(void)>("user32", "CountClipboardFormats");
    return (ccf && ccf() > 0) ? OLE_OK : OLE_ERROR_FORMAT;
}

static WINAPI LONG tt_OleQueryLinkFromClip(const char *pszProtocol, LONG renderopt, ULONG cfFormat)
{
    return tt_OleQueryCreateFromClip(pszProtocol, renderopt, cfFormat);
}

static WINAPI LONG tt_OleCreateFromClip(const char *pszProtocol, void *pClient, LONG_PTR lhDoc,
                                        const char *pszObjName, void **ppObj, LONG renderopt, ULONG cfFormat)
{
    (void)pClient;
    if (!pszProtocol || !ppObj) return OLE_ERROR_OBJECT;
    *ppObj = nullptr;
    {
        tt::ScopedLock l(g_olecli_lock);
        if (g_olecli_docs.find(lhDoc) == g_olecli_docs.end()) return OLE_ERROR_HANDLE;
    }
    LONG q = tt_OleQueryCreateFromClip(pszProtocol, renderopt, cfFormat);
    if (q != OLE_OK) return q;
    OleCliObj *obj = new (std::nothrow) OleCliObj();
    if (!obj) return OLE_ERROR_MEMORY;
    obj->lpvtbl = &g_olecli_vtbl;
    obj->type = !strcasecmp(pszProtocol, "Static") ? OT_STATIC : OT_EMBEDDED;
    obj->lh_doc = lhDoc;
    if (pszObjName) obj->name = pszObjName;
    {
        tt::ScopedLock l(g_olecli_lock);
        if (g_olecli_docs.find(lhDoc) == g_olecli_docs.end()) {
            delete obj;
            return OLE_ERROR_HANDLE;
        }
        g_olecli_objs.insert(obj);
    }
    *ppObj = obj;
    return OLE_OK;
}

static WINAPI LONG tt_OleCreateLinkFromClip(const char *pszProtocol, void *pClient, LONG_PTR lhDoc,
                                            const char *pszObjName, void **ppObj, LONG renderopt, ULONG cfFormat)
{
    (void)pClient;
    if (!pszProtocol || !ppObj) return OLE_ERROR_OBJECT;
    *ppObj = nullptr;
    {
        tt::ScopedLock l(g_olecli_lock);
        if (g_olecli_docs.find(lhDoc) == g_olecli_docs.end()) return OLE_ERROR_HANDLE;
    }
    LONG q = tt_OleQueryLinkFromClip(pszProtocol, renderopt, cfFormat);
    if (q != OLE_OK) return q;
    OleCliObj *obj = new (std::nothrow) OleCliObj();
    if (!obj) return OLE_ERROR_MEMORY;
    obj->lpvtbl = &g_olecli_vtbl;
    obj->type = OT_LINK;
    obj->lh_doc = lhDoc;
    if (pszObjName) obj->name = pszObjName;
    {
        tt::ScopedLock l(g_olecli_lock);
        if (g_olecli_docs.find(lhDoc) == g_olecli_docs.end()) {
            delete obj;
            return OLE_ERROR_HANDLE;
        }
        g_olecli_objs.insert(obj);
    }
    *ppObj = obj;
    return OLE_OK;
}

static WINAPI LONG tt_OleQueryType(void *pObj, LONG *plType)
{
    if (!pObj || !plType) return OLE_ERROR_OBJECT;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    *plType = (*it)->type;
    return OLE_OK;
}

static WINAPI LONG tt_OleSetHostNames(void *pObj, const char *pszClient, const char *pszClientObj)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    if ((*it)->type == OT_STATIC) return OLE_ERROR_STATIC;
    if (pszClient) (*it)->host_app = pszClient;
    if (pszClientObj) (*it)->host_doc = pszClientObj;
    return OLE_OK;
}

/* ================================================================== coml2 (12 exports) */

static WINAPI HRESULT tt_coml2_CreateILockBytesOnHGlobal(HANDLE hg, BOOL del, void **out)
{
    auto fn = sat_api<HRESULT (WINAPI *)(HANDLE, BOOL, void **)>("ole32", "CreateILockBytesOnHGlobal");
    return fn ? fn(hg, del, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_GetHGlobalFromILockBytes(void *lb, HANDLE *out)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *, HANDLE *)>("ole32", "GetHGlobalFromILockBytes");
    return fn ? fn(lb, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_FmtIdToPropStgName(const GUID *fmtid, WCHAR *name)
{
    auto fn = sat_api<HRESULT (WINAPI *)(const GUID *, WCHAR *)>("ole32", "FmtIdToPropStgName");
    return fn ? fn(fmtid, name) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_PropStgNameToFmtId(const WCHAR *name, GUID *fmtid)
{
    auto fn = sat_api<HRESULT (WINAPI *)(const WCHAR *, GUID *)>("ole32", "PropStgNameToFmtId");
    return fn ? fn(name, fmtid) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_GetConvertStg(void *stg)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *)>("ole32", "GetConvertStg");
    return fn ? fn(stg) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_ReadClassStg(void *stg, GUID *clsid)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *, GUID *)>("ole32", "ReadClassStg");
    return fn ? fn(stg, clsid) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_WriteClassStg(void *stg, const GUID *clsid)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *, const GUID *)>("ole32", "WriteClassStg");
    return fn ? fn(stg, clsid) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_ReadClassStm(void *stm, GUID *clsid)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *, GUID *)>("ole32", "ReadClassStm");
    return fn ? fn(stm, clsid) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_WriteClassStm(void *stm, const GUID *clsid)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *, const GUID *)>("ole32", "WriteClassStm");
    return fn ? fn(stm, clsid) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgCreatePropSetStg(void *stg, DWORD reserved, void **out)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *, DWORD, void **)>("ole32", "StgCreatePropSetStg");
    return fn ? fn(stg, reserved, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgIsStorageFile(const WCHAR *fn_path)
{
    auto fn = sat_api<HRESULT (WINAPI *)(const WCHAR *)>("ole32", "StgIsStorageFile");
    return fn ? fn(fn_path) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgIsStorageILockBytes(void *lb)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *)>("ole32", "StgIsStorageILockBytes");
    return fn ? fn(lb) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_Coml2DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof *ppv)) return E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !tt_mem_readable(rclsid, sizeof *rclsid) || !riid || !tt_mem_readable(riid, sizeof *riid))
        return E_INVALIDARG;
    auto fn = sat_api<HRESULT (WINAPI *)(const GUID *, const GUID *, void **)>("ole32", "DllGetClassObject");
    return fn ? fn(rclsid, riid, ppv) : (HRESULT)0x80040111 /* CLASS_E_CLASSNOTAVAILABLE */;
}
static WINAPI HRESULT tt_coml2_StgCreateDocfile(const WCHAR *name, DWORD mode, DWORD reserved, void **out)
{
    auto fn = sat_api<HRESULT (WINAPI *)(const WCHAR *, DWORD, DWORD, void **)>("ole32", "StgCreateDocfile");
    return fn ? fn(name, mode, reserved, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgCreateDocfileOnILockBytes(void *lb, DWORD mode, DWORD reserved, void **out)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *, DWORD, DWORD, void **)>("ole32", "StgCreateDocfileOnILockBytes");
    return fn ? fn(lb, mode, reserved, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgCreatePropStg(void *unk, const GUID *fmtid, const GUID *clsid, DWORD flags, DWORD reserved, void **out)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *, const GUID *, const GUID *, DWORD, DWORD, void **)>("ole32", "StgCreatePropStg");
    return fn ? fn(unk, fmtid, clsid, flags, reserved, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgCreateStorageEx(const WCHAR *name, DWORD mode, DWORD fmt, DWORD attrs, void *opt, void *sd, const GUID *iid, void **out)
{
    auto fn = sat_api<HRESULT (WINAPI *)(const WCHAR *, DWORD, DWORD, DWORD, void *, void *, const GUID *, void **)>("ole32", "StgCreateStorageEx");
    return fn ? fn(name, mode, fmt, attrs, opt, sd, iid, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgOpenPropStg(void *unk, const GUID *fmtid, DWORD flags, DWORD reserved, void **out)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *, const GUID *, DWORD, DWORD, void **)>("ole32", "StgOpenPropStg");
    return fn ? fn(unk, fmtid, flags, reserved, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgOpenStorage(const WCHAR *name, void *priority, DWORD mode, void *exclude, DWORD reserved, void **out)
{
    auto fn = sat_api<HRESULT (WINAPI *)(const WCHAR *, void *, DWORD, void *, DWORD, void **)>("ole32", "StgOpenStorage");
    return fn ? fn(name, priority, mode, exclude, reserved, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgOpenStorageEx(const WCHAR *name, DWORD mode, DWORD fmt, DWORD attrs, void *opt, void *sd, const GUID *iid, void **out)
{
    auto fn = sat_api<HRESULT (WINAPI *)(const WCHAR *, DWORD, DWORD, DWORD, void *, void *, const GUID *, void **)>("ole32", "StgOpenStorageEx");
    return fn ? fn(name, mode, fmt, attrs, opt, sd, iid, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgOpenStorageOnILockBytes(void *lb, void *priority, DWORD mode, void *exclude, DWORD reserved, void **out)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *, void *, DWORD, void *, DWORD, void **)>("ole32", "StgOpenStorageOnILockBytes");
    return fn ? fn(lb, priority, mode, exclude, reserved, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgSetTimes(const WCHAR *name, const void *c, const void *a, const void *m)
{
    auto fn = sat_api<HRESULT (WINAPI *)(const WCHAR *, const void *, const void *, const void *)>("ole32", "StgSetTimes");
    return fn ? fn(name, c, a, m) : E_NOTIMPL;
}

/* ================================================================== olesvr32 (9 exports) */

struct OleServerEntry {
    LONG_PTR handle;
    std::string cls;
    void *vtbl_srvr;
    HANDLE hinst;
    LONG use;
    bool blocked;
};
struct OleServerDocEntry {
    LONG_PTR handle;
    LONG_PTR srvr_handle;
    std::string name;
    void *vtbl_doc;
    bool saved;
};
static pthread_mutex_t g_olesvr_lock = PTHREAD_MUTEX_INITIALIZER;
static std::map<LONG_PTR, OleServerEntry> g_olesvr_servers;
static std::map<LONG_PTR, OleServerDocEntry> g_olesvr_docs;
static LONG_PTR g_olesvr_next = 2000;

static WINAPI LONG tt_OleRegisterServer(const char *pszClass, void *pServer, LONG_PTR *plhSrvr, HANDLE hInst, LONG use)
{
    if (!pszClass || !pServer || !plhSrvr) return OLE_ERROR_NAME;
    tt::ScopedLock l(g_olesvr_lock);
    LONG_PTR lh = ++g_olesvr_next;
    g_olesvr_servers[lh] = OleServerEntry{ lh, pszClass, pServer, hInst, use, false };
    *plhSrvr = lh;
    return OLE_OK;
}

static WINAPI LONG tt_OleRevokeServer(LONG_PTR lhSrvr)
{
    tt::ScopedLock l(g_olesvr_lock);
    auto it = g_olesvr_servers.find(lhSrvr);
    if (it == g_olesvr_servers.end()) return OLE_ERROR_HANDLE;
    for (auto dit = g_olesvr_docs.begin(); dit != g_olesvr_docs.end();) {
        if (dit->second.srvr_handle == lhSrvr) dit = g_olesvr_docs.erase(dit);
        else ++dit;
    }
    g_olesvr_servers.erase(it);
    return OLE_OK;
}

static WINAPI LONG tt_OleBlockServer(LONG_PTR lhSrvr)
{
    tt::ScopedLock l(g_olesvr_lock);
    auto it = g_olesvr_servers.find(lhSrvr);
    if (it == g_olesvr_servers.end()) return OLE_ERROR_HANDLE;
    it->second.blocked = true;
    return OLE_OK;
}

static WINAPI LONG tt_OleUnblockServer(LONG_PTR lhSrvr, BOOL *pfMore)
{
    if (pfMore) *pfMore = FALSE;
    tt::ScopedLock l(g_olesvr_lock);
    auto it = g_olesvr_servers.find(lhSrvr);
    if (it == g_olesvr_servers.end()) return OLE_ERROR_HANDLE;
    it->second.blocked = false;
    return OLE_OK;
}

static WINAPI LONG tt_OleRegisterServerDoc(LONG_PTR lhSrvr, const char *pszDocName, void *pDoc, LONG_PTR *plhDoc)
{
    if (!pszDocName || !pDoc || !plhDoc) return OLE_ERROR_NAME;
    tt::ScopedLock l(g_olesvr_lock);
    if (g_olesvr_servers.find(lhSrvr) == g_olesvr_servers.end()) return OLE_ERROR_HANDLE;
    LONG_PTR lh = ++g_olesvr_next;
    g_olesvr_docs[lh] = OleServerDocEntry{ lh, lhSrvr, pszDocName, pDoc, false };
    *plhDoc = lh;
    return OLE_OK;
}

static WINAPI LONG tt_OleRevokeServerDoc(LONG_PTR lhDoc)
{
    tt::ScopedLock l(g_olesvr_lock);
    auto it = g_olesvr_docs.find(lhDoc);
    if (it == g_olesvr_docs.end()) return OLE_ERROR_HANDLE;
    g_olesvr_docs.erase(it);
    return OLE_OK;
}

static WINAPI LONG tt_OleRenameServerDoc(LONG_PTR lhDoc, const char *pszNewName)
{
    if (!pszNewName) return OLE_ERROR_NAME;
    tt::ScopedLock l(g_olesvr_lock);
    auto it = g_olesvr_docs.find(lhDoc);
    if (it == g_olesvr_docs.end()) return OLE_ERROR_HANDLE;
    it->second.name = pszNewName;
    return OLE_OK;
}

static WINAPI LONG tt_OleRevertServerDoc(LONG_PTR lhDoc)
{
    tt::ScopedLock l(g_olesvr_lock);
    auto it = g_olesvr_docs.find(lhDoc);
    if (it == g_olesvr_docs.end()) return OLE_ERROR_HANDLE;
    it->second.saved = false;
    return OLE_OK;
}

static WINAPI LONG tt_OleSavedServerDoc(LONG_PTR lhDoc)
{
    tt::ScopedLock l(g_olesvr_lock);
    auto it = g_olesvr_docs.find(lhDoc);
    if (it == g_olesvr_docs.end()) return OLE_ERROR_HANDLE;
    it->second.saved = true;
    return OLE_OK;
}

/* ================================================================== iprop (8 exports) */

static WINAPI HRESULT tt_iprop_FmtIdToPropStgName(const GUID *f, WCHAR *n) { return tt_coml2_FmtIdToPropStgName(f, n); }
static WINAPI HRESULT tt_iprop_PropStgNameToFmtId(const WCHAR *n, GUID *f) { return tt_coml2_PropStgNameToFmtId(n, f); }
static WINAPI HRESULT tt_iprop_StgCreatePropSetStg(void *s, DWORD r, void **o) { return tt_coml2_StgCreatePropSetStg(s, r, o); }

static WINAPI HRESULT tt_iprop_FreePropVariantArray(ULONG n, void *arr)
{
    auto fn = sat_api<HRESULT (WINAPI *)(ULONG, void *)>("ole32", "FreePropVariantArray");
    return fn ? fn(n, arr) : E_NOTIMPL;
}
static WINAPI HRESULT tt_iprop_PropVariantClear(void *p)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *)>("ole32", "PropVariantClear");
    return fn ? fn(p) : E_NOTIMPL;
}
static WINAPI HRESULT tt_iprop_PropVariantCopy(void *d, const void *s)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *, const void *)>("ole32", "PropVariantCopy");
    return fn ? fn(d, s) : E_NOTIMPL;
}
static WINAPI HRESULT tt_iprop_StgCreatePropStg(void *unk, const GUID *fmtid, const GUID *clsid, DWORD flags, DWORD reserved, void **out)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *, const GUID *, const GUID *, DWORD, DWORD, void **)>("ole32", "StgCreatePropStg");
    return fn ? fn(unk, fmtid, clsid, flags, reserved, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_iprop_StgOpenPropStg(void *unk, const GUID *fmtid, DWORD flags, DWORD reserved, void **out)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *, const GUID *, DWORD, DWORD, void **)>("ole32", "StgOpenPropStg");
    return fn ? fn(unk, fmtid, flags, reserved, out) : E_NOTIMPL;
}

/* ================================================================== olepro32 (7 exports) */

static WINAPI HRESULT tt_olepro_OleCreateFontIndirect(void *fd, const GUID *riid, void **out)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *, const GUID *, void **)>("oleaut32", "OleCreateFontIndirect");
    return fn ? fn(fd, riid, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_olepro_OleCreatePictureIndirect(void *pd, const GUID *riid, BOOL own, void **out)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *, const GUID *, BOOL, void **)>("oleaut32", "OleCreatePictureIndirect");
    return fn ? fn(pd, riid, own, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_olepro_OleCreatePropertyFrame(HANDLE hw, UINT x, UINT y, const WCHAR *cap, ULONG co, void **ppu,
                                                       ULONG cp, GUID *pcls, LCID lcid, DWORD r1, void *r2)
{
    auto fn = sat_api<HRESULT (WINAPI *)(HANDLE, UINT, UINT, const WCHAR *, ULONG, void **, ULONG, GUID *, LCID, DWORD, void *)>("oleaut32", "OleCreatePropertyFrame");
    return fn ? fn(hw, x, y, cap, co, ppu, cp, pcls, lcid, r1, r2) : E_NOTIMPL;
}
static WINAPI HRESULT tt_olepro_OleCreatePropertyFrameIndirect(void *p)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *)>("oleaut32", "OleCreatePropertyFrameIndirect");
    return fn ? fn(p) : E_NOTIMPL;
}
static WINAPI HANDLE tt_olepro_OleIconToCursor(HANDLE hi, HANDLE hicon)
{
    auto fn = sat_api<HANDLE (WINAPI *)(HANDLE, HANDLE)>("oleaut32", "OleIconToCursor");
    return fn ? fn(hi, hicon) : nullptr;
}
static WINAPI HRESULT tt_olepro_OleLoadPicture(void *stm, LONG sz, BOOL run, const GUID *riid, void **out)
{
    auto fn = sat_api<HRESULT (WINAPI *)(void *, LONG, BOOL, const GUID *, void **)>("oleaut32", "OleLoadPicture");
    return fn ? fn(stm, sz, run, riid, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_olepro_OleTranslateColor(DWORD clr, HANDLE hpal, DWORD *out)
{
    auto fn = sat_api<HRESULT (WINAPI *)(DWORD, HANDLE, DWORD *)>("oleaut32", "OleTranslateColor");
    return fn ? fn(clr, hpal, out) : E_NOTIMPL;
}

/* ================================================================== wintypes (3 exports) */

constexpr HRESULT RO_E_METADATA_NAME_NOT_FOUND_      = (HRESULT)0x8000000F;
constexpr HRESULT RO_E_METADATA_INVALID_TYPE_FORMAT_ = (HRESULT)0x80000018;

static bool wcs_eq_ascii(const WCHAR *w, const char *a)
{
    if (!w || !a) return false;
    while (*w && *a) {
        if (*w != (WCHAR)(unsigned char)*a) return false;
        w++; a++;
    }
    return *w == 0 && *a == 0;
}

static WINAPI HRESULT tt_RoIsApiContractMajorVersionPresent(const WCHAR *name, uint16_t majorVersion, BOOL *present)
{
    if (!name || !present) return E_INVALIDARG;
    *present = FALSE;
    /* Known Windows 10 22H2 (19045) WinRT API contracts */
    static const struct { const char *contract; uint16_t max_major; } known[] = {
        { "Windows.Foundation.UniversalApiContract", 15 },
        { "Windows.Foundation.FoundationContract", 4 },
        { "Windows.ApplicationModel.FullTrustAppContract", 2 },
        { "Windows.ApplicationModel.Calls.CallsPhoneContract", 6 },
        { "Windows.ApplicationModel.StartupTaskContract", 3 },
        { "Windows.Gaming.XboxLive.StorageApiContract", 1 },
        { "Windows.Networking.Connectivity.WwanContract", 2 },
        { "Windows.Services.Store.StoreContract", 4 },
        { "Windows.System.Profile.SystemManufacturers.SystemManufacturersContract", 3 },
        { "Windows.UI.Core.CoreWindowDialogsContract", 1 },
    };
    for (const auto &k : known) {
        if (wcs_eq_ascii(name, k.contract)) {
            *present = (majorVersion <= k.max_major) ? TRUE : FALSE;
            return S_OK;
        }
    }
    return S_OK;
}

/* Recursive-descent parser for WinRT parameterized type names:
 *   e.g. "Windows.Foundation.Collections.IVector`1<Windows.Foundation.IAsyncOperation`1<Int32>>"
 *   yields parts: ["Windows.Foundation.Collections.IVector`1", "Windows.Foundation.IAsyncOperation`1", "Int32"] */
static bool parse_winrt_type(const WCHAR *&p, const WCHAR *end, std::vector<std::basic_string<WCHAR>> &parts, int depth)
{
    if (depth > 32) return false;
    while (p < end && (*p == ' ' || *p == '\t')) p++;
    if (p >= end) return false;

    const WCHAR *start = p;
    int arity = 0;
    bool has_tick = false;
    bool prev_dot = false;
    bool saw_ident = false;
    while (p < end) {
        WCHAR c = *p;
        if (c == '<' || c == '>' || c == ',' || c == ' ' || c == '\t') break;
        if (c == '`') {
            if (has_tick || !saw_ident || prev_dot) return false;
            has_tick = true;
            p++;
            if (p >= end || *p < '1' || *p > '9') return false;
            while (p < end && *p >= '0' && *p <= '9') {
                arity = arity * 10 + (*p - '0');
                if (arity > 64) return false;
                p++;
            }
            /* Nothing identifier-like may follow the arity digits */
            if (p < end && *p != '<' && *p != '>' && *p != ',' && *p != ' ' && *p != '\t') return false;
            break;
        }
        if (c == '.') {
            if (!saw_ident || prev_dot) return false;
            prev_dot = true;
            p++;
            continue;
        }
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
            saw_ident = true;
            prev_dot = false;
            p++;
        } else {
            return false;
        }
    }
    if (p == start || !saw_ident || prev_dot) return false;
    parts.emplace_back(start, (size_t)(p - start));

    while (p < end && (*p == ' ' || *p == '\t')) p++;
    if (has_tick) {
        if (p >= end || *p != '<') return false;
        p++;
        for (int i = 0; i < arity; i++) {
            if (i > 0) {
                while (p < end && (*p == ' ' || *p == '\t')) p++;
                if (p >= end || *p != ',') return false;
                p++;
            }
            if (!parse_winrt_type(p, end, parts, depth + 1)) return false;
        }
        while (p < end && (*p == ' ' || *p == '\t')) p++;
        if (p >= end || *p != '>') return false;
        p++;
    } else if (p < end && *p == '<') {
        return false; /* generic arguments without `N arity */
    }
    return true;
}

static WINAPI HRESULT tt_RoParseTypeName(HSTRING typeName, DWORD *partsCount, HSTRING **typeNameParts)
{
    if (!partsCount || !typeNameParts) return E_INVALIDARG;
    *partsCount = 0;
    *typeNameParts = nullptr;
    uint32_t len = 0;
    const WCHAR *buf = tt_hstring_buffer(typeName, &len);
    if (!buf || !len) return RO_E_METADATA_INVALID_TYPE_FORMAT_;

    std::vector<std::basic_string<WCHAR>> parts;
    const WCHAR *p = buf;
    const WCHAR *end = buf + len;
    if (!parse_winrt_type(p, end, parts, 0)) return RO_E_METADATA_INVALID_TYPE_FORMAT_;
    while (p < end && (*p == ' ' || *p == '\t')) p++;
    if (p != end || parts.empty()) return RO_E_METADATA_INVALID_TYPE_FORMAT_;

    HSTRING *arr = (HSTRING *)sat_cotask_alloc(parts.size() * sizeof(HSTRING));
    if (!arr) return E_OUTOFMEMORY;
    memset(arr, 0, parts.size() * sizeof(HSTRING));
    for (size_t i = 0; i < parts.size(); i++) {
        HRESULT hr = tt_hstring_create((const char16_t *)parts[i].c_str(), &arr[i]);
        if (hr < 0) {
            for (size_t j = 0; j < i; j++) tt_hstring_delete(arr[j]);
            sat_cotask_free(arr);
            return hr;
        }
    }
    *partsCount = (DWORD)parts.size();
    *typeNameParts = arr;
    return S_OK;
}

static void free_hstring_array(HSTRING *arr, size_t count)
{
    if (!arr) return;
    for (size_t i = 0; i < count; i++) {
        if (arr[i]) tt_hstring_delete(arr[i]);
    }
    sat_cotask_free(arr);
}

static WINAPI HRESULT tt_RoResolveNamespace(HSTRING name, HSTRING windowsMetaDataDir, DWORD packageGraphDirsCount,
                                            const HSTRING *packageGraphDirs, DWORD *metaDataFilePathsCount,
                                            HSTRING **metaDataFilePaths, DWORD *subNamespacesCount, HSTRING **subNamespaces)
{
    if ((metaDataFilePathsCount == nullptr) != (metaDataFilePaths == nullptr)) return E_INVALIDARG;
    if ((subNamespacesCount == nullptr) != (subNamespaces == nullptr)) return E_INVALIDARG;
    if (!metaDataFilePathsCount && !subNamespacesCount) return E_INVALIDARG;
    if (metaDataFilePathsCount) { *metaDataFilePathsCount = 0; *metaDataFilePaths = nullptr; }
    if (subNamespacesCount) { *subNamespacesCount = 0; *subNamespaces = nullptr; }
    if (packageGraphDirsCount && !packageGraphDirs) return E_INVALIDARG;

    uint32_t nlen = 0;
    const WCHAR *nbuf = tt_hstring_buffer(name, &nlen);
    if (!nbuf || !nlen) return E_INVALIDARG;
    std::basic_string<WCHAR> ns(nbuf, nlen);

    /* Collect candidate search directories */
    std::vector<std::basic_string<WCHAR>> dirs;
    uint32_t wlen = 0;
    const WCHAR *wbuf = tt_hstring_buffer(windowsMetaDataDir, &wlen);
    if (wbuf && wlen) dirs.emplace_back(wbuf, wlen);
    for (DWORD i = 0; i < packageGraphDirsCount; i++) {
        uint32_t dlen = 0;
        const WCHAR *dbuf = tt_hstring_buffer(packageGraphDirs[i], &dlen);
        if (dbuf && dlen) dirs.emplace_back(dbuf, dlen);
    }

    /* Search for exact or prefix-matching <Namespace>.winmd files */
    std::vector<std::basic_string<WCHAR>> found_files;
    std::basic_string<WCHAR> cur = ns;
    while (!cur.empty() && found_files.empty()) {
        for (const auto &d : dirs) {
            std::basic_string<WCHAR> cand = d;
            if (!cand.empty() && cand.back() != '\\' && cand.back() != '/') cand.push_back('\\');
            cand += cur;
            static const WCHAR ext[] = { '.','w','i','n','m','d',0 };
            cand += ext;
            char *u = tt_w2u(cand.c_str(), -1);
            char *up = u ? tt_win_to_unix(u) : nullptr;
            free(u);
            if (up) {
                struct stat st;
                if (stat(up, &st) == 0 && S_ISREG(st.st_mode)) found_files.push_back(cand);
                free(up);
            }
        }
        size_t dot = cur.rfind('.');
        if (dot == std::basic_string<WCHAR>::npos) break;
        cur.resize(dot);
    }

    /* Known builtin Windows.* subnamespaces */
    std::vector<std::u16string> subs;
    if (wcs_eq_ascii(ns.c_str(), "Windows")) {
        subs = { u"Foundation", u"System", u"UI", u"Gaming", u"Networking", u"ApplicationModel", u"Graphics", u"Media" };
    } else if (wcs_eq_ascii(ns.c_str(), "Windows.Foundation")) {
        subs = { u"Collections", u"Metadata", u"Numerics" };
    } else if (wcs_eq_ascii(ns.c_str(), "Windows.UI")) {
        subs = { u"Core", u"Composition", u"Input", u"ViewManagement" };
    }

    if (found_files.empty() && subs.empty()) return RO_E_METADATA_NAME_NOT_FOUND_;

    HSTRING *files_arr = nullptr;
    size_t files_cnt = 0;
    HSTRING *subs_arr = nullptr;
    size_t subs_cnt = 0;

    if (metaDataFilePathsCount && !found_files.empty()) {
        files_arr = (HSTRING *)sat_cotask_alloc(found_files.size() * sizeof(HSTRING));
        if (!files_arr) return E_OUTOFMEMORY;
        memset(files_arr, 0, found_files.size() * sizeof(HSTRING));
        files_cnt = found_files.size();
        for (size_t i = 0; i < found_files.size(); i++) {
            HRESULT hr = tt_hstring_create((const char16_t *)found_files[i].c_str(), &files_arr[i]);
            if (hr < 0) {
                free_hstring_array(files_arr, files_cnt);
                return hr;
            }
        }
    }
    if (subNamespacesCount && !subs.empty()) {
        subs_arr = (HSTRING *)sat_cotask_alloc(subs.size() * sizeof(HSTRING));
        if (!subs_arr) {
            free_hstring_array(files_arr, files_cnt);
            return E_OUTOFMEMORY;
        }
        memset(subs_arr, 0, subs.size() * sizeof(HSTRING));
        subs_cnt = subs.size();
        for (size_t i = 0; i < subs.size(); i++) {
            HRESULT hr = tt_hstring_create(subs[i].c_str(), &subs_arr[i]);
            if (hr < 0) {
                free_hstring_array(files_arr, files_cnt);
                free_hstring_array(subs_arr, subs_cnt);
                return hr;
            }
        }
    }
    if (metaDataFilePathsCount && files_arr) {
        *metaDataFilePathsCount = (DWORD)files_cnt;
        *metaDataFilePaths = files_arr;
    }
    if (subNamespacesCount && subs_arr) {
        *subNamespacesCount = (DWORD)subs_cnt;
        *subNamespaces = subs_arr;
    }
    return S_OK;
}

/* ================================================================== xolehlp (3 CDECL exports) */

TT_GUID(IID_ITransaction_,         0x0FB15084, 0xAF41, 0x11CE, 0xBD, 0x2B, 0x20, 0x4C, 0x4F, 0x4F, 0x50, 0x20);
TT_GUID(IID_ITransactionDispenser_,0x3A6AD9E1, 0x23B9, 0x11CF, 0xAD, 0x60, 0x00, 0xAA, 0x00, 0xA7, 0x4C, 0xCD);
TT_GUID(IID_ITransactionOptions_,  0x3A6AD9E0, 0x23B9, 0x11CF, 0xAD, 0x60, 0x00, 0xAA, 0x00, 0xA7, 0x4C, 0xCD);
TT_GUID(IID_ITransactionImportWhereabouts_, 0x0141FDA4, 0x8FC0, 0x11CE, 0xBD, 0x18, 0x20, 0x4C, 0x4F, 0x4F, 0x50, 0x20);

constexpr HRESULT XACT_E_NOTRANSACTION_ = (HRESULT)0x8004D00E;
constexpr HRESULT XACT_E_NOTSUPPORTED_  = (HRESULT)0x8004D00F;

struct DtcTransactionImpl final : ITransaction_ {
    LONG refs = 1;
    XACTTRANSINFO_ info = {};
    LONG state = 0; /* 0 = active, 1 = completed */
    DtcTransactionImpl(LONG isoLevel, ULONG isoFlags)
    {
        static volatile ULONG seq = 1;
        ULONG s = (ULONG)__atomic_add_fetch(&seq, 1, __ATOMIC_RELAXED);
        memcpy(info.uow, &s, 4);
        info.isoLevel = isoLevel;
        info.isoFlags = isoFlags;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_ITransaction_) { AddRef(); *out = static_cast<ITransaction_ *>(this); return S_OK; }
        *out = nullptr; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI Commit(BOOL fRetaining, DWORD, DWORD) override
    {
        if (fRetaining) return XACT_E_NOTSUPPORTED_;
        if (__atomic_exchange_n(&state, 1, __ATOMIC_ACQ_REL) != 0) return XACT_E_NOTRANSACTION_;
        return S_OK;
    }
    HRESULT WINAPI Abort(void *, BOOL fRetaining, BOOL) override
    {
        if (fRetaining) return XACT_E_NOTSUPPORTED_;
        if (__atomic_exchange_n(&state, 1, __ATOMIC_ACQ_REL) != 0) return XACT_E_NOTRANSACTION_;
        return S_OK;
    }
    HRESULT WINAPI GetTransactionInfo(XACTTRANSINFO_ *pinfo) override
    {
        if (!pinfo) return E_INVALIDARG;
        *pinfo = info;
        return S_OK;
    }
};

struct DtcOptionsImpl final : ITransactionOptions_ {
    LONG refs = 1;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    XACTOPT_ opt = { 60000, "Titania DTC" };
    ~DtcOptionsImpl() { pthread_mutex_destroy(&lock); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_ITransactionOptions_) { AddRef(); *out = static_cast<ITransactionOptions_ *>(this); return S_OK; }
        *out = nullptr; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI SetOptions(XACTOPT_ *p) override
    {
        if (!p) return E_INVALIDARG;
        tt::ScopedLock l(lock);
        opt = *p;
        return S_OK;
    }
    HRESULT WINAPI GetOptions(XACTOPT_ *p) override
    {
        if (!p) return E_INVALIDARG;
        tt::ScopedLock l(lock);
        *p = opt;
        return S_OK;
    }
};

struct DtcDispenserImpl final : ITransactionDispenser_ {
    LONG refs = 1;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_ITransactionDispenser_) { AddRef(); *out = static_cast<ITransactionDispenser_ *>(this); return S_OK; }
        *out = nullptr; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetOptionsObject(ITransactionOptions_ **ppOptions) override
    {
        if (!ppOptions) return E_INVALIDARG;
        *ppOptions = new (std::nothrow) DtcOptionsImpl();
        return *ppOptions ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI BeginTransaction(tt::IUnknown *punkOuter, LONG isoLevel, ULONG isoFlags,
                                    ITransactionOptions_ *, ITransaction_ **ppTx) override
    {
        if (punkOuter) return (HRESULT)0x80040110; /* CLASS_E_NOAGGREGATION */
        if (!ppTx) return E_INVALIDARG;
        *ppTx = new (std::nothrow) DtcTransactionImpl(isoLevel, isoFlags);
        return *ppTx ? S_OK : E_OUTOFMEMORY;
    }
};

static CDECL HRESULT tt_DtcGetTransactionManager(const char *pszHost, const char *pszTmName, const GUID *riid,
                                                 DWORD dwReserved1, WORD wcbReserved2, void *pvReserved2, void **ppv)
{
    (void)pszHost; (void)pszTmName; (void)dwReserved1; (void)wcbReserved2; (void)pvReserved2;
    if (!riid || !ppv) return E_INVALIDARG;
    *ppv = nullptr;
    DtcDispenserImpl *d = new (std::nothrow) DtcDispenserImpl();
    if (!d) return E_OUTOFMEMORY;
    HRESULT hr = d->QueryInterface(*riid, ppv);
    d->Release();
    return hr;
}

static CDECL HRESULT tt_DtcGetTransactionManagerExA(const char *pszHost, const char *pszTmName, const GUID *riid,
                                                    DWORD grfOptions, void *pvConfigParams, void **ppv)
{
    (void)grfOptions; (void)pvConfigParams;
    return tt_DtcGetTransactionManager(pszHost, pszTmName, riid, 0, 0, nullptr, ppv);
}

static CDECL HRESULT tt_DtcGetTransactionManagerExW(const WCHAR *pszHost, const WCHAR *pszTmName, const GUID *riid,
                                                    DWORD grfOptions, void *pvConfigParams, void **ppv)
{
    (void)pszHost; (void)pszTmName; (void)grfOptions; (void)pvConfigParams;
    return tt_DtcGetTransactionManager(nullptr, nullptr, riid, 0, 0, nullptr, ppv);
}

/* ================================================================== actxprxy (1 export) */

TT_GUID(CLSID_ActxPrxyPSFactory_, 0xB8DA6310, 0xE19B, 0x11D0, 0x93, 0x3C, 0x00, 0xA0, 0xC9, 0x0D, 0xCA, 0xA9);
static const void *const g_actxprxy_pfi_list[] = { nullptr };

static WINAPI void tt_GetProxyDllInfo(const void ***ppProxyFileInfo, const GUID **ppClsid)
{
    if (ppProxyFileInfo) *ppProxyFileInfo = (const void **)g_actxprxy_pfi_list;
    if (ppClsid) *ppClsid = &CLSID_ActxPrxyPSFactory_;
}

/* ================================================================== mtxdm (1 CDECL export) */

TT_GUID(IID_IDispenserManager_, 0x5CB31E10, 0x2B5F, 0x11CF, 0xBE, 0x10, 0x00, 0xAA, 0x00, 0xA2, 0xFA, 0x25);
TT_GUID(IID_IHolder_,           0xBF6A1850, 0x2B45, 0x11CF, 0xBE, 0x10, 0x00, 0xAA, 0x00, 0xA2, 0xFA, 0x25);

struct MtxHolderImpl final : IHolder_ {
    LONG refs = 1;
    tt::IUnknown *driver;
    explicit MtxHolderImpl(tt::IUnknown *d) : driver(d) { if (driver) driver->AddRef(); }
    ~MtxHolderImpl() { if (driver) driver->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_IHolder_) { AddRef(); *out = static_cast<IHolder_ *>(this); return S_OK; }
        *out = nullptr; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI AllocResource(ULONG_PTR, ULONG_PTR *resid) override
    {
        if (!resid) return E_INVALIDARG;
        static volatile ULONG_PTR next_id = 1;
        *resid = __atomic_add_fetch(&next_id, 1, __ATOMIC_RELAXED);
        return S_OK;
    }
    HRESULT WINAPI FreeResource(ULONG_PTR) override { return S_OK; }
    HRESULT WINAPI TrackResource(ULONG_PTR) override { return S_OK; }
    HRESULT WINAPI TrackResourceS(const WCHAR *) override { return S_OK; }
    HRESULT WINAPI UntrackResource(ULONG_PTR, BOOL) override { return S_OK; }
    HRESULT WINAPI UntrackResourceS(const WCHAR *, BOOL) override { return S_OK; }
    HRESULT WINAPI Close() override { return S_OK; }
    HRESULT WINAPI RequestDestroyResource(ULONG_PTR) override { return S_OK; }
};

struct MtxDispenserManagerImpl final : IDispenserManager_ {
    LONG refs = 1;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_IDispenserManager_) { AddRef(); *out = static_cast<IDispenserManager_ *>(this); return S_OK; }
        *out = nullptr; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI RegisterDispenser(tt::IUnknown *driver, const WCHAR *, IHolder_ **holder) override
    {
        if (!driver || !holder) return E_INVALIDARG;
        *holder = new (std::nothrow) MtxHolderImpl(driver);
        return *holder ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetContext(ULONG_PTR *instId, ULONG_PTR *txId) override
    {
        if (instId) *instId = (ULONG_PTR)(uintptr_t)this;
        if (txId) *txId = 0;
        return S_OK;
    }
};

static CDECL HRESULT tt_GetDispenserManager(void **ppDispenserManager)
{
    if (!ppDispenserManager) return E_INVALIDARG;
    *ppDispenserManager = new (std::nothrow) MtxDispenserManagerImpl();
    return *ppDispenserManager ? S_OK : E_OUTOFMEMORY;
}

/* ================================================================== rometadata (1 export) */

TT_GUID(CLSID_CorMetaDataDispenser_, 0xE5CB7A31, 0x7512, 0x11D2, 0x89, 0xCE, 0x00, 0x80, 0xC7, 0x92, 0xE5, 0xD8);
TT_GUID(IID_IMetaDataDispenser_,     0x809C652E, 0x7396, 0x11D2, 0x97, 0x71, 0x00, 0xA0, 0xC9, 0xB4, 0xD5, 0x0C);
TT_GUID(IID_IMetaDataDispenserEx_,   0x31BCFCE2, 0xDAFB, 0x11D2, 0x9F, 0x81, 0x00, 0xC0, 0x4F, 0x79, 0xA0, 0xA3);
TT_GUID(IID_IMetaDataImport_,        0x7DAC8207, 0xD3AE, 0x4C75, 0x9B, 0x67, 0x92, 0x80, 0x1A, 0x49, 0x7D, 0x44);

constexpr HRESULT CLDB_E_FILE_CORRUPT_     = (HRESULT)0x80131107;
constexpr HRESULT CLDB_E_RECORD_NOTFOUND_  = (HRESULT)0x80131130;
constexpr size_t  ROMD_MAX_SCOPE_BYTES     = 64u << 20;

struct MetaDataImportImpl final : IMetaDataImport_ {
    LONG refs = 1;
    uint8_t *image = nullptr;
    size_t image_size = 0;
    std::basic_string<WCHAR> scope_name;
    GUID mvid = {};

    MetaDataImportImpl()
    {
        static const WCHAR def_name[] = { 'T','i','t','a','n','i','a','S','c','o','p','e',0 };
        scope_name = def_name;
    }
    ~MetaDataImportImpl() { free(image); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_IMetaDataImport_) { AddRef(); *out = static_cast<IMetaDataImport_ *>(this); return S_OK; }
        *out = nullptr; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    void WINAPI CloseEnum(void *) override {}
    HRESULT WINAPI CountEnum(void *, ULONG *c) override { if (c) *c = 0; return S_OK; }
    HRESULT WINAPI ResetEnum(void *, ULONG) override { return S_OK; }
    HRESULT WINAPI EnumTypeDefs(void **, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI EnumInterfaceImpls(void **, uint32_t, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI EnumTypeRefs(void **, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI FindTypeDefByName(const WCHAR *, uint32_t, uint32_t *ptd) override { if (ptd) *ptd = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetScopeProps(WCHAR *szName, ULONG cchName, ULONG *pchName, GUID *pmvid) override
    {
        ULONG need = (ULONG)scope_name.size() + 1;
        if (pchName) *pchName = need;
        if (pmvid) *pmvid = mvid;
        if (szName && cchName > 0) {
            ULONG copy = (need <= cchName) ? scope_name.size() : (cchName - 1);
            if (copy) memcpy(szName, scope_name.data(), copy * sizeof(WCHAR));
            szName[copy] = 0;
        }
        return S_OK;
    }
    HRESULT WINAPI GetModuleFromScope(uint32_t *pmd) override
    {
        if (!pmd) return E_INVALIDARG;
        *pmd = 0x00000001u; /* mdtModule | 1 */
        return S_OK;
    }
    HRESULT WINAPI GetTypeDefProps(uint32_t, WCHAR *, ULONG, ULONG *p, DWORD *, uint32_t *) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetInterfaceImplProps(uint32_t, uint32_t *, uint32_t *) override { return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetTypeRefProps(uint32_t, uint32_t *, WCHAR *, ULONG, ULONG *p) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI ResolveTypeRef(uint32_t, const GUID &, tt::IUnknown **pp, uint32_t *ptd) override
    {
        if (pp) *pp = nullptr;
        if (ptd) *ptd = 0;
        return CLDB_E_RECORD_NOTFOUND_;
    }
    HRESULT WINAPI EnumMembers(void **, uint32_t, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI EnumMembersWithName(void **, uint32_t, const WCHAR *, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI EnumMethods(void **, uint32_t, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI EnumMethodsWithName(void **, uint32_t, const WCHAR *, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI EnumFields(void **, uint32_t, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI EnumFieldsWithName(void **, uint32_t, const WCHAR *, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI EnumParams(void **, uint32_t, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI EnumMemberRefs(void **, uint32_t, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI EnumMethodImpls(void **, uint32_t, uint32_t *, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI EnumPermissionSets(void **, uint32_t, DWORD, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI FindMember(uint32_t, const WCHAR *, const uint8_t *, ULONG, uint32_t *p) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI FindMethod(uint32_t, const WCHAR *, const uint8_t *, ULONG, uint32_t *p) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI FindField(uint32_t, const WCHAR *, const uint8_t *, ULONG, uint32_t *p) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI FindMemberRef(uint32_t, const WCHAR *, const uint8_t *, ULONG, uint32_t *p) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetMethodProps(uint32_t, uint32_t *, WCHAR *, ULONG, ULONG *p, DWORD *, const uint8_t **, ULONG *, ULONG *, DWORD *) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetMemberRefProps(uint32_t, uint32_t *, WCHAR *, ULONG, ULONG *p, const uint8_t **, ULONG *) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI EnumProperties(void **, uint32_t, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI EnumEvents(void **, uint32_t, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI GetEventProps(uint32_t, uint32_t *, const WCHAR *, ULONG, ULONG *p, DWORD *, uint32_t *, uint32_t *, uint32_t *, uint32_t *, uint32_t *, ULONG, ULONG *po) override
    {
        if (p) *p = 0;
        if (po) *po = 0;
        return CLDB_E_RECORD_NOTFOUND_;
    }
    HRESULT WINAPI EnumMethodSemantics(void **, uint32_t, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI GetMethodSemantics(uint32_t, uint32_t, DWORD *p) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetClassLayout(uint32_t, DWORD *, void *, ULONG, ULONG *pc, ULONG *) override { if (pc) *pc = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetFieldMarshal(uint32_t, const uint8_t **, ULONG *p) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetRVA(uint32_t, ULONG *, DWORD *) override { return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetPermissionSetProps(uint32_t, DWORD *, const void **, ULONG *p) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetSigFromToken(uint32_t, const uint8_t **, ULONG *p) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetModuleRefProps(uint32_t, WCHAR *, ULONG, ULONG *p) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI EnumModuleRefs(void **, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI GetTypeSpecFromToken(uint32_t, const uint8_t **, ULONG *p) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetNameFromToken(uint32_t, const char **p) override { if (p) *p = nullptr; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI EnumUnresolvedMethods(void **, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI GetUserString(uint32_t, WCHAR *, ULONG, ULONG *p) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetPinvokeMap(uint32_t, DWORD *, WCHAR *, ULONG, ULONG *p, uint32_t *) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI EnumSignatures(void **, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI EnumTypeSpecs(void **, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI EnumUserStrings(void **, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI GetParamForMethodIndex(uint32_t, ULONG, uint32_t *p) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI EnumCustomAttributes(void **, uint32_t, uint32_t, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI GetCustomAttributeProps(uint32_t, uint32_t *, uint32_t *, const void **, ULONG *p) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI FindTypeRef(uint32_t, const WCHAR *, uint32_t *p) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetMemberProps(uint32_t, uint32_t *, WCHAR *, ULONG, ULONG *p, DWORD *, const uint8_t **, ULONG *, ULONG *, DWORD *, DWORD *, const void **, ULONG *) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetFieldProps(uint32_t, uint32_t *, WCHAR *, ULONG, ULONG *p, DWORD *, const uint8_t **, ULONG *, DWORD *, const void **, ULONG *) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetPropertyProps(uint32_t, uint32_t *, const WCHAR *, ULONG, ULONG *p, DWORD *, const uint8_t **, ULONG *, DWORD *, const void **, ULONG *, uint32_t *, uint32_t *, uint32_t *, ULONG, ULONG *po) override
    {
        if (p) *p = 0;
        if (po) *po = 0;
        return CLDB_E_RECORD_NOTFOUND_;
    }
    HRESULT WINAPI GetParamProps(uint32_t, uint32_t *, ULONG *, WCHAR *, ULONG, ULONG *p, DWORD *, DWORD *, const void **, ULONG *) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetCustomAttributeByName(uint32_t, const WCHAR *, const void **, ULONG *p) override { if (p) *p = 0; return S_FALSE; }
    BOOL WINAPI IsValidToken(uint32_t tk) override { return (tk == 0x00000001u) ? TRUE : FALSE; }
    HRESULT WINAPI GetNestedClassProps(uint32_t, uint32_t *p) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetNativeCallConvFromSig(const void *, ULONG, ULONG *p) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI IsGlobal(uint32_t, int *pbGlobal) override { if (pbGlobal) *pbGlobal = 0; return S_OK; }
};

struct RoOptSlot {
    LONG refs = 1;
    VARIANT val;
    RoOptSlot() { tt_VariantInit(&val); }
    ~RoOptSlot() { tt_VariantClear(&val); }
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release() { if (!__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL)) delete this; }
};

struct RoMetaDataDispenserImpl final : IMetaDataDispenserEx_ {
    LONG refs = 1;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::pair<GUID, RoOptSlot *>> options;
    ~RoMetaDataDispenserImpl()
    {
        for (auto &kv : options) kv.second->release();
        pthread_mutex_destroy(&lock);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_IMetaDataDispenser_ || iid == IID_IMetaDataDispenserEx_) {
            AddRef(); *out = static_cast<IMetaDataDispenserEx_ *>(this); return S_OK;
        }
        *out = nullptr; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI DefineScope(const GUID &, DWORD, const GUID &riid, tt::IUnknown **ppIUnk) override
    {
        if (!ppIUnk) return E_INVALIDARG;
        *ppIUnk = nullptr;
        MetaDataImportImpl *m = new (std::nothrow) MetaDataImportImpl();
        if (!m) return E_OUTOFMEMORY;
        HRESULT hr = m->QueryInterface(riid, (void **)ppIUnk);
        m->Release();
        return hr;
    }
    HRESULT WINAPI OpenScope(const WCHAR *szScope, DWORD, const GUID &riid, tt::IUnknown **ppIUnk) override
    {
        if (!szScope || !ppIUnk) return E_INVALIDARG;
        *ppIUnk = nullptr;
        char *u = tt_w2u(szScope, -1);
        char *up = u ? tt_win_to_unix(u) : nullptr;
        free(u);
        if (!up) return (HRESULT)0x80070002; /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
        FILE *fp = fopen(up, "rbe");
        free(up);
        if (!fp) return (HRESULT)0x80070002;
        struct stat st;
        if (fstat(fileno(fp), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || (uint64_t)st.st_size > ROMD_MAX_SCOPE_BYTES) {
            fclose(fp);
            return CLDB_E_FILE_CORRUPT_;
        }
        size_t sz = (size_t)st.st_size;
        uint8_t *buf = (uint8_t *)malloc(sz);
        if (!buf) { fclose(fp); return E_OUTOFMEMORY; }
        size_t rd = fread(buf, 1, sz, fp);
        fclose(fp);
        if (rd == 0) { free(buf); return CLDB_E_FILE_CORRUPT_; }
        MetaDataImportImpl *m = new (std::nothrow) MetaDataImportImpl();
        if (!m) { free(buf); return E_OUTOFMEMORY; }
        m->image = buf;
        m->image_size = rd;
        m->scope_name = szScope;
        HRESULT hr = m->QueryInterface(riid, (void **)ppIUnk);
        m->Release();
        return hr;
    }
    HRESULT WINAPI OpenScopeOnMemory(const void *pData, ULONG cbData, DWORD, const GUID &riid, tt::IUnknown **ppIUnk) override
    {
        if (!pData || !cbData || !ppIUnk) return E_INVALIDARG;
        *ppIUnk = nullptr;
        if ((size_t)cbData > ROMD_MAX_SCOPE_BYTES) return CLDB_E_FILE_CORRUPT_;
        if (!tt_mem_readable(pData, (size_t)cbData)) return E_POINTER;
        uint8_t *buf = (uint8_t *)malloc((size_t)cbData);
        if (!buf) return E_OUTOFMEMORY;
        memcpy(buf, pData, (size_t)cbData);
        MetaDataImportImpl *m = new (std::nothrow) MetaDataImportImpl();
        if (!m) { free(buf); return E_OUTOFMEMORY; }
        m->image = buf;
        m->image_size = (size_t)cbData;
        HRESULT hr = m->QueryInterface(riid, (void **)ppIUnk);
        m->Release();
        return hr;
    }
    HRESULT WINAPI SetOption(const GUID &optionid, const VARIANT *value) override
    {
        if (!value) return E_INVALIDARG;
        RoOptSlot *ns = new (std::nothrow) RoOptSlot();
        if (!ns) return E_OUTOFMEMORY;
        HRESULT hr = tt_VariantCopy(&ns->val, value);
        if (hr < 0) { ns->release(); return hr; }
        RoOptSlot *old = nullptr;
        {
            tt::ScopedLock l(lock);
            bool found = false;
            for (auto &kv : options) {
                if (kv.first == optionid) {
                    old = kv.second;
                    kv.second = ns;
                    found = true;
                    break;
                }
            }
            if (!found) options.push_back({ optionid, ns });
        }
        if (old) old->release();
        return S_OK;
    }
    HRESULT WINAPI GetOption(const GUID &optionid, VARIANT *pvalue) override
    {
        if (!pvalue) return E_INVALIDARG;
        tt_VariantInit(pvalue);
        RoOptSlot *slot = nullptr;
        {
            tt::ScopedLock l(lock);
            for (const auto &kv : options) {
                if (kv.first == optionid) {
                    slot = kv.second;
                    slot->addref();
                    break;
                }
            }
        }
        if (!slot) return E_INVALIDARG;
        HRESULT hr = tt_VariantCopy(pvalue, &slot->val);
        slot->release();
        return hr;
    }
    HRESULT WINAPI OpenScopeOnITypeInfo(ITypeInfo *, DWORD, const GUID &, tt::IUnknown **ppIUnk) override
    {
        if (ppIUnk) *ppIUnk = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetCORSystemDirectory(WCHAR *szBuffer, DWORD cchBuffer, DWORD *pchBuffer) override
    {
        static const WCHAR dir[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',0 };
        DWORD need = (DWORD)tt_wcslen(dir) + 1;
        if (pchBuffer) *pchBuffer = need;
        if (!szBuffer || cchBuffer < need) return (HRESULT)0x8007007A; /* ERROR_INSUFFICIENT_BUFFER */
        memcpy(szBuffer, dir, need * sizeof(WCHAR));
        return S_OK;
    }
    HRESULT WINAPI FindAssembly(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, WCHAR *, ULONG, ULONG *) override { return E_NOTIMPL; }
    HRESULT WINAPI FindAssemblyModule(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, WCHAR *, ULONG, ULONG *) override { return E_NOTIMPL; }
};

static WINAPI HRESULT tt_MetaDataGetDispenser(const GUID *rclsid, const GUID *riid, void **obj)
{
    if (!rclsid || !riid || !obj) return E_INVALIDARG;
    *obj = nullptr;
    if (!(*rclsid == CLSID_CorMetaDataDispenser_)) return (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
    RoMetaDataDispenserImpl *d = new (std::nothrow) RoMetaDataDispenserImpl();
    if (!d) return E_OUTOFMEMORY;
    HRESULT hr = d->QueryInterface(*riid, obj);
    d->Release();
    return hr;
}

} // namespace

/* ================================================================== Isolated Export Tables (10 DLLs, 60 exports) */

TT_EXPORTS("olecli32", olecli32,
    { "OleCreate", (void *)tt_olecli_OleCreate },
    { "OleCreateFromFile", (void *)tt_olecli_OleCreateFromFile },
    { "OleLoadFromStream", (void *)tt_olecli_OleLoadFromStream },
    { "OleSaveToStream", (void *)tt_olecli_OleSaveToStream },
    TT_X(OleCreateFromClip), TT_X(OleCreateLinkFromClip), TT_X(OleIsDcMeta),
    TT_X(OleQueryCreateFromClip), TT_X(OleQueryLinkFromClip), TT_X(OleQueryType),
    TT_X(OleRegisterClientDoc), TT_X(OleRenameClientDoc), TT_X(OleRevokeClientDoc),
    TT_X(OleSavedClientDoc), TT_X(OleSetHostNames))

TT_EXPORTS("coml2", coml2,
    { "Coml2DllGetClassObject", (void *)tt_coml2_Coml2DllGetClassObject },
    { "CreateILockBytesOnHGlobal", (void *)tt_coml2_CreateILockBytesOnHGlobal },
    { "FmtIdToPropStgName", (void *)tt_coml2_FmtIdToPropStgName },
    { "GetConvertStg", (void *)tt_coml2_GetConvertStg },
    { "GetHGlobalFromILockBytes", (void *)tt_coml2_GetHGlobalFromILockBytes },
    { "PropStgNameToFmtId", (void *)tt_coml2_PropStgNameToFmtId },
    { "ReadClassStg", (void *)tt_coml2_ReadClassStg },
    { "ReadClassStm", (void *)tt_coml2_ReadClassStm },
    { "StgCreateDocfile", (void *)tt_coml2_StgCreateDocfile },
    { "StgCreateDocfileOnILockBytes", (void *)tt_coml2_StgCreateDocfileOnILockBytes },
    { "StgCreatePropSetStg", (void *)tt_coml2_StgCreatePropSetStg },
    { "StgCreatePropStg", (void *)tt_coml2_StgCreatePropStg },
    { "StgCreateStorageEx", (void *)tt_coml2_StgCreateStorageEx },
    { "StgIsStorageFile", (void *)tt_coml2_StgIsStorageFile },
    { "StgIsStorageILockBytes", (void *)tt_coml2_StgIsStorageILockBytes },
    { "StgOpenPropStg", (void *)tt_coml2_StgOpenPropStg },
    { "StgOpenStorage", (void *)tt_coml2_StgOpenStorage },
    { "StgOpenStorageEx", (void *)tt_coml2_StgOpenStorageEx },
    { "StgOpenStorageOnILockBytes", (void *)tt_coml2_StgOpenStorageOnILockBytes },
    { "StgSetTimes", (void *)tt_coml2_StgSetTimes },
    { "WriteClassStg", (void *)tt_coml2_WriteClassStg },
    { "WriteClassStm", (void *)tt_coml2_WriteClassStm })

TT_EXPORTS("olesvr32", olesvr32,
    TT_X(OleBlockServer), TT_X(OleRegisterServer), TT_X(OleRegisterServerDoc),
    TT_X(OleRenameServerDoc), TT_X(OleRevertServerDoc), TT_X(OleRevokeServer),
    TT_X(OleRevokeServerDoc), TT_X(OleSavedServerDoc), TT_X(OleUnblockServer))

TT_EXPORTS("wintypes", wintypes,
    TT_X(RoIsApiContractMajorVersionPresent), TT_X(RoParseTypeName), TT_X(RoResolveNamespace))

TT_EXPORTS("olepro32", olepro32,
    { "OleCreateFontIndirect", (void *)tt_olepro_OleCreateFontIndirect },
    { "OleCreatePictureIndirect", (void *)tt_olepro_OleCreatePictureIndirect },
    { "OleCreatePropertyFrame", (void *)tt_olepro_OleCreatePropertyFrame },
    { "OleCreatePropertyFrameIndirect", (void *)tt_olepro_OleCreatePropertyFrameIndirect },
    { "OleIconToCursor", (void *)tt_olepro_OleIconToCursor },
    { "OleLoadPicture", (void *)tt_olepro_OleLoadPicture },
    { "OleTranslateColor", (void *)tt_olepro_OleTranslateColor })

TT_EXPORTS("iprop", iprop,
    { "FmtIdToPropStgName", (void *)tt_iprop_FmtIdToPropStgName },
    { "FreePropVariantArray", (void *)tt_iprop_FreePropVariantArray },
    { "PropStgNameToFmtId", (void *)tt_iprop_PropStgNameToFmtId },
    { "PropVariantClear", (void *)tt_iprop_PropVariantClear },
    { "PropVariantCopy", (void *)tt_iprop_PropVariantCopy },
    { "StgCreatePropSetStg", (void *)tt_iprop_StgCreatePropSetStg },
    { "StgCreatePropStg", (void *)tt_iprop_StgCreatePropStg },
    { "StgOpenPropStg", (void *)tt_iprop_StgOpenPropStg })

TT_EXPORTS("xolehlp", xolehlp,
    TT_X(DtcGetTransactionManager), TT_X(DtcGetTransactionManagerExA), TT_X(DtcGetTransactionManagerExW))

TT_EXPORTS("actxprxy", actxprxy,
    TT_X(GetProxyDllInfo))

TT_EXPORTS("mtxdm", mtxdm,
    TT_X(GetDispenserManager))

TT_EXPORTS("rometadata", rometadata,
    TT_X(MetaDataGetDispenser))
