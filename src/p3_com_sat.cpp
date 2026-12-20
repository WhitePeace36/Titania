/*
 * P3-3 COM Satellite DLLs (10 isolated builtins, 110 REAL-Wine exports):
 *   - olecli32 (56): 4 OLE2 forwarders to ole32 + 52 OLE 1.0 client library APIs
 *   - coml2    (22): COM Structured Storage forwarders to ole32
 *   - olesvr32 (12): OLE 1.0 server & server-document registration/blocking APIs
 *   - iprop     (8): Property storage & PropVariant forwarders to ole32
 *   - olepro32  (7): OLE property/font/picture/cursor/color forwarders to oleaut32
 *   - wintypes  (8): RoIsApiContract*, RoParseTypeName, RoResolveNamespace, RoGetMetaDataFile,
 *                    RoGetBufferMarshaler, RoCreateNonAgilePropertySet, RoCreatePropertySetSerializer
 *   - xolehlp   (3): DtcGetTransactionManager[ExA/ExW] (CDECL) with real COM ITransactionDispenser
 *   - actxprxy  (1): GetProxyDllInfo
 *   - mtxdm     (1): GetDispenserManager (CDECL) with real COM IDispenserManager / IHolder
 *   - rometadata(1): MetaDataGetDispenser with real COM IMetaDataDispenserEx / IMetaDataImport
 */
#include "oleauto.h"
#include "util/endian.h"
#include "util/pe_view.h"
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
#include <memory>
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

struct IMetaDataImport2_ : IMetaDataImport_ {
    virtual HRESULT WINAPI EnumGenericParams(void **phEnum, uint32_t tk, uint32_t *rGenericParams, ULONG cMax, ULONG *pcGenericParams) = 0;
    virtual HRESULT WINAPI GetGenericParamProps(uint32_t gp, ULONG *pulParamSeq, DWORD *pdwParamFlags, uint32_t *ptOwner, DWORD *reserved,
                                                WCHAR *wzName, ULONG cchName, ULONG *pchName) = 0;
    virtual HRESULT WINAPI GetMethodSpecProps(uint32_t mi, uint32_t *tkParent, const uint8_t **ppvSigBlob, ULONG *pcbSigBlob) = 0;
    virtual HRESULT WINAPI EnumGenericParamConstraints(void **phEnum, uint32_t tk, uint32_t *rConstraints, ULONG cMax, ULONG *pcConstraints) = 0;
    virtual HRESULT WINAPI GetGenericParamConstraintProps(uint32_t gpc, uint32_t *ptGenericParam, uint32_t *ptkConstraintType) = 0;
    virtual HRESULT WINAPI GetPEKind(DWORD *pdwPEKind, DWORD *pdwMachine) = 0;
    virtual HRESULT WINAPI GetVersionString(WCHAR *pwzBuf, DWORD ccBufSize, DWORD *pccBufSize) = 0;
    virtual HRESULT WINAPI EnumMethodSpecs(void **phEnum, uint32_t tk, uint32_t *rMethodSpecs, ULONG cMax, ULONG *pcMethodSpecs) = 0;
};

struct IMetaDataTables_ : tt::IUnknown {
    virtual HRESULT WINAPI GetStringHeapSize(ULONG *pcbStrings) = 0;
    virtual HRESULT WINAPI GetBlobHeapSize(ULONG *pcbBlobs) = 0;
    virtual HRESULT WINAPI GetGuidHeapSize(ULONG *pcbGuids) = 0;
    virtual HRESULT WINAPI GetUserStringHeapSize(ULONG *pcbBlobs) = 0;
    virtual HRESULT WINAPI GetNumTables(ULONG *pcTables) = 0;
    virtual HRESULT WINAPI GetTableIndex(ULONG token, ULONG *pixTbl) = 0;
    virtual HRESULT WINAPI GetTableInfo(ULONG ixTbl, ULONG *pcbRow, ULONG *pcRows, ULONG *pcCols, ULONG *piKey, const char **ppName) = 0;
    virtual HRESULT WINAPI GetColumnInfo(ULONG ixTbl, ULONG ixCol, ULONG *poCol, ULONG *pcbCol, ULONG *pType, const char **ppName) = 0;
    virtual HRESULT WINAPI GetCodedTokenInfo(ULONG ixCdTkn, ULONG *pcTokens, const ULONG **ppTokens, const char **ppName) = 0;
    virtual HRESULT WINAPI GetRow(ULONG ixTbl, ULONG rid, const uint8_t **ppRow) = 0;
    virtual HRESULT WINAPI GetColumn(ULONG ixTbl, ULONG ixCol, ULONG rid, ULONG *pVal) = 0;
    virtual HRESULT WINAPI GetString(ULONG ixString, const char **ppString) = 0;
    virtual HRESULT WINAPI GetBlob(ULONG ixBlob, ULONG *pcbData, const uint8_t **ppData) = 0;
    virtual HRESULT WINAPI GetGuid(ULONG ixGuid, const GUID **ppGUID) = 0;
    virtual HRESULT WINAPI GetUserString(ULONG ixUserString, ULONG *pcbData, const uint8_t **ppData) = 0;
    virtual HRESULT WINAPI GetNextString(ULONG ixString, ULONG *pNext) = 0;
    virtual HRESULT WINAPI GetNextBlob(ULONG ixBlob, ULONG *pNext) = 0;
    virtual HRESULT WINAPI GetNextGuid(ULONG ixGuid, ULONG *pNext) = 0;
    virtual HRESULT WINAPI GetNextUserString(ULONG ixUserString, ULONG *pNext) = 0;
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

/* External-linkage WinRT / COM interfaces for wintypes.dll */
struct IMarshal_wt_ : tt::IUnknown {
    virtual HRESULT WINAPI GetUnmarshalClass(const GUID &riid, void *pv, DWORD dwDestContext, void *pvDestContext, DWORD mshlflags, GUID *pCid) = 0;
    virtual HRESULT WINAPI GetMarshalSizeMax(const GUID &riid, void *pv, DWORD dwDestContext, void *pvDestContext, DWORD mshlflags, DWORD *pSize) = 0;
    virtual HRESULT WINAPI MarshalInterface(void *pStm, const GUID &riid, void *pv, DWORD dwDestContext, void *pvDestContext, DWORD mshlflags) = 0;
    virtual HRESULT WINAPI UnmarshalInterface(void *pStm, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI ReleaseMarshalData(void *pStm) = 0;
    virtual HRESULT WINAPI DisconnectObject(DWORD dwReserved) = 0;
};

struct IMapView_PropertySet_wt_ : tt::IInspectable {
    virtual HRESULT WINAPI Lookup(HSTRING key, tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI get_Size(UINT32 *size) = 0;
    virtual HRESULT WINAPI HasKey(HSTRING key, BOOLEAN *found) = 0;
    virtual HRESULT WINAPI Split(IMapView_PropertySet_wt_ **first, IMapView_PropertySet_wt_ **second) = 0;
};

struct IMap_PropertySet_wt_ : tt::IInspectable {
    virtual HRESULT WINAPI Lookup(HSTRING key, tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI get_Size(UINT32 *size) = 0;
    virtual HRESULT WINAPI HasKey(HSTRING key, BOOLEAN *found) = 0;
    virtual HRESULT WINAPI GetView(IMapView_PropertySet_wt_ **view) = 0;
    virtual HRESULT WINAPI Insert(HSTRING key, tt::IInspectable *value, BOOLEAN *replaced) = 0;
    virtual HRESULT WINAPI Remove(HSTRING key) = 0;
    virtual HRESULT WINAPI Clear() = 0;
};

struct IPropertySetSerializer_wt_ : tt::IInspectable {
    virtual HRESULT WINAPI Serialize(tt::IInspectable *propertySet, void **buffer) = 0;
    virtual HRESULT WINAPI Deserialize(tt::IInspectable *propertySet, void *buffer) = 0;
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
using tt_com_sat::IMetaDataImport2_;
using tt_com_sat::IMetaDataTables_;
using tt_com_sat::IMetaDataDispenserEx_;
using tt_com_sat::IMarshal_wt_;
using tt_com_sat::IMapView_PropertySet_wt_;
using tt_com_sat::IMap_PropertySet_wt_;
using tt_com_sat::IPropertySetSerializer_wt_;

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

/* ================================================================== olecli32 (56 exports) */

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
    OLE_ERROR_STREAM       = 5,
    OLE_ERROR_CLIPBOARD    = 21,
    OLE_ERROR_NOT_OPEN     = 13,
    OLE_ERROR_NOT_LINK     = 24,
    OLE_ERROR_NOT_EQUAL    = 17,
    OLE_ERROR_OPTION       = 14,
    OLE_ERROR_OUTOFDATE    = 51,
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

struct RECT_ { LONG left, top, right, bottom; };
struct OleCliObj {
    const OLEOBJECTVTBL_ *lpvtbl; /* MUST be offset 0 per Windows OLEOBJECT */
    LONG type;
    LONG_PTR lh_doc;
    std::string cls;
    std::string name;
    std::string host_app;
    std::string host_doc;
    std::string source_file;
    std::string source_item;
    RECT_ bounds = {};
    bool has_bounds = false;
    bool is_open = false;
    bool out_of_date = false;
    DWORD link_update_opt = 0; /* oleupdate_always */
    HANDLE target_dev = nullptr;
    LONG last_error = OLE_OK;
    LONG last_method = 0; /* OLE_NONE */
    UINT last_verb = 0;
    std::map<UINT, HANDLE> formats;
};

static pthread_mutex_t g_olecli_lock = PTHREAD_MUTEX_INITIALIZER;
static std::map<LONG_PTR, OleClientDoc> g_olecli_docs;
static std::set<OleCliObj *> g_olecli_objs;
static std::map<LONG_PTR, OleCliObj *> g_olecli_srv_locks;
static LONG_PTR g_olecli_next_lh = 1000;

static bool olecli_read_cstr(const char *p, std::string &out, size_t max_len = 4096)
{
    if (!p) return false;
    size_t len = 0;
    if (!tt_safe_strnlen(p, 1, max_len + 1, &len) || len > max_len) return false;
    out.assign(p, len);
    return true;
}

static WINAPI LONG tt_OleQueryType(void *pObj, LONG *plType);
static WINAPI LONG tt_OleSetHostNames(void *pObj, const char *pszClient, const char *pszClientObj);
static WINAPI void *tt_OleQueryProtocol(void *pObj, const char *pszProtocol);
static WINAPI LONG tt_OleRelease(void *pObj);
static WINAPI LONG tt_OleDelete(void *pObj);
static WINAPI LONG tt_OleGetData(void *pObj, UINT cfFormat, HANDLE *phData);
static WINAPI LONG tt_OleSetData(void *pObj, UINT cfFormat, HANDLE hData);
static WINAPI LONG tt_OleSetTargetDevice(void *pObj, HANDLE htd);
static WINAPI LONG tt_OleSetBounds(void *pObj, const RECT_ *prc);
static WINAPI LONG tt_OleQueryBounds(void *pObj, RECT_ *prc);
static WINAPI UINT tt_OleEnumFormats(void *pObj, UINT cfFormat);
static WINAPI LONG tt_OleSetColorScheme(void *pObj, const void *lpLogPal);
static WINAPI LONG tt_OleClone(void *pObj, void *pClient, LONG_PTR lhDoc, const char *pszObjName, void **ppObj);
static WINAPI LONG tt_OleEqual(void *pObj1, void *pObj2);
static WINAPI LONG tt_OleCopyToClipboard(void *pObj);
static WINAPI LONG tt_OleDraw(void *pObj, HANDLE hdc, const RECT_ *prcBounds, const RECT_ *prcWBounds, HANDLE hdcFormat);
static WINAPI LONG tt_OleActivate(void *pObj, UINT iVerb, BOOL fShow, BOOL fTakeFocus, HANDLE hwnd, const RECT_ *prcBounds);
static WINAPI LONG tt_OleExecute(void *pObj, HANDLE hCmds, UINT wReserved);
static WINAPI LONG tt_OleClose(void *pObj);
static WINAPI LONG tt_OleUpdate(void *pObj);
static WINAPI LONG tt_OleReconnect(void *pObj);
static WINAPI LONG tt_OleObjectConvert(void *pObj, const char *pszProtocol, void *pClient, LONG_PTR lhDoc, const char *pszObjName, void **ppObj);
static WINAPI LONG tt_OleGetLinkUpdateOptions(void *pObj, DWORD *pOpt);
static WINAPI LONG tt_OleSetLinkUpdateOptions(void *pObj, DWORD opt);
static WINAPI LONG tt_OleRename(void *pObj, const char *pszNewName);
static WINAPI LONG tt_OleQueryName(void *pObj, char *lpBuf, UINT *lpcbBuf);
static WINAPI LONG tt_OleQuerySize(void *pObj, DWORD *pdwSize);
static WINAPI LONG tt_OleQueryOpen(void *pObj);
static WINAPI LONG tt_OleQueryOutOfDate(void *pObj);
static WINAPI LONG tt_OleQueryReleaseStatus(void *pObj);
static WINAPI LONG tt_OleQueryReleaseError(void *pObj);
static WINAPI LONG tt_OleQueryReleaseMethod(void *pObj);
static WINAPI LONG tt_OleRequestData(void *pObj, UINT cfFormat);

static WINAPI LONG olecli_vt_Show(void *pObj, BOOL) { tt::ScopedLock l(g_olecli_lock); return g_olecli_objs.count((OleCliObj *)pObj) ? OLE_OK : OLE_ERROR_OBJECT; }
static WINAPI LONG olecli_vt_DoVerb(void *pObj, UINT iVerb, BOOL fShow, BOOL fTakeFocus)
{
    return tt_OleActivate(pObj, iVerb, fShow, fTakeFocus, nullptr, nullptr);
}
static WINAPI LONG olecli_vt_SaveToStream(void *pObj, void *) { tt::ScopedLock l(g_olecli_lock); return g_olecli_objs.count((OleCliObj *)pObj) ? OLE_OK : OLE_ERROR_OBJECT; }
static WINAPI LONG olecli_vt_CopyFromLink5(void *pObj, void *pClient, LONG_PTR lhDoc, const char *pszObjName, void **ppObj)
{
    return tt_OleClone(pObj, pClient, lhDoc, pszObjName, ppObj);
}
static WINAPI LONG olecli_vt_ObjectLong(void *pObj, UINT, LONG *) { tt::ScopedLock l(g_olecli_lock); return g_olecli_objs.count((OleCliObj *)pObj) ? OLE_OK : OLE_ERROR_OBJECT; }
static WINAPI LONG olecli_vt_ChangeData(void *pObj, HANDLE, void *, BOOL) { tt::ScopedLock l(g_olecli_lock); return g_olecli_objs.count((OleCliObj *)pObj) ? OLE_OK : OLE_ERROR_OBJECT; }

static const OLEOBJECTVTBL_ g_olecli_vtbl = {
    tt_OleQueryProtocol,
    tt_OleRelease,
    olecli_vt_Show,
    olecli_vt_DoVerb,
    tt_OleGetData,
    tt_OleSetData,
    tt_OleSetTargetDevice,
    (LONG (WINAPI *)(void *, const void *))tt_OleSetBounds,
    tt_OleEnumFormats,
    tt_OleSetColorScheme,
    tt_OleDelete,
    tt_OleSetHostNames,
    olecli_vt_SaveToStream,
    tt_OleClone,
    olecli_vt_CopyFromLink5,
    tt_OleEqual,
    tt_OleCopyToClipboard,
    (LONG (WINAPI *)(void *, HANDLE, const void *, const void *, HANDLE))tt_OleDraw,
    (LONG (WINAPI *)(void *, UINT, BOOL, BOOL, HANDLE, const void *))tt_OleActivate,
    tt_OleExecute,
    tt_OleClose,
    tt_OleUpdate,
    tt_OleReconnect,
    tt_OleObjectConvert,
    tt_OleGetLinkUpdateOptions,
    tt_OleSetLinkUpdateOptions,
    tt_OleRename,
    tt_OleQueryName,
    tt_OleQueryType,
    (LONG (WINAPI *)(void *, void *))tt_OleQueryBounds,
    tt_OleQuerySize,
    tt_OleQueryOpen,
    tt_OleQueryOutOfDate,
    tt_OleQueryReleaseStatus,
    tt_OleQueryReleaseError,
    tt_OleQueryReleaseMethod,
    tt_OleRequestData,
    olecli_vt_ObjectLong,
    olecli_vt_ChangeData,
};

static WINAPI LONG tt_olecli_OleCreate(const char *pszProtocol, void *pClient, const char *pszClass,
                                       LONG_PTR lhDoc, const char *pszObjName, void **ppObj,
                                       LONG renderopt, UINT cfFormat)
{
    (void)pClient; (void)renderopt; (void)cfFormat;
    if (!ppObj || !tt_mem_writable(ppObj, sizeof(*ppObj))) return OLE_ERROR_OBJECT;
    *ppObj = nullptr;
    std::string proto, cls, name;
    if (!olecli_read_cstr(pszProtocol, proto) || proto.empty()) return OLE_ERROR_PROTOCOL;
    if (!olecli_read_cstr(pszClass, cls) || cls.empty()) return OLE_ERROR_NAME;
    if (pszObjName && !olecli_read_cstr(pszObjName, name)) return OLE_ERROR_NAME;
    OleCliObj *obj = new (std::nothrow) OleCliObj();
    if (!obj) return OLE_ERROR_MEMORY;
    obj->lpvtbl = &g_olecli_vtbl;
    obj->type = !strcasecmp(proto.c_str(), "Static") ? OT_STATIC : OT_EMBEDDED;
    obj->lh_doc = lhDoc;
    obj->cls = std::move(cls);
    obj->name = std::move(name);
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

static WINAPI LONG tt_olecli_OleCreateFromFile(const char *pszProtocol, void *pClient, const char *pszClass,
                                               const char *pszFile, LONG_PTR lhDoc, const char *pszObjName,
                                               void **ppObj, LONG renderopt, UINT cfFormat)
{
    (void)pClient; (void)renderopt; (void)cfFormat;
    if (!ppObj || !tt_mem_writable(ppObj, sizeof(*ppObj))) return OLE_ERROR_OBJECT;
    *ppObj = nullptr;
    std::string proto, cls, file, name;
    if (!olecli_read_cstr(pszProtocol, proto) || proto.empty()) return OLE_ERROR_PROTOCOL;
    if (pszClass && !olecli_read_cstr(pszClass, cls)) return OLE_ERROR_NAME;
    if (!olecli_read_cstr(pszFile, file) || file.empty()) return OLE_ERROR_NAME;
    if (pszObjName && !olecli_read_cstr(pszObjName, name)) return OLE_ERROR_NAME;
    OleCliObj *obj = new (std::nothrow) OleCliObj();
    if (!obj) return OLE_ERROR_MEMORY;
    obj->lpvtbl = &g_olecli_vtbl;
    obj->type = !strcasecmp(proto.c_str(), "Static") ? OT_STATIC : OT_EMBEDDED;
    obj->lh_doc = lhDoc;
    obj->cls = std::move(cls);
    obj->source_file = std::move(file);
    obj->name = std::move(name);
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

/* OLE 1.0 OleLoadFromStream(LPOLESTREAM, LPCSTR, LPOLECLIENT, LHCLIENTDOC, LPCSTR, LPOLEOBJECT *) */
static WINAPI LONG tt_olecli_OleLoadFromStream(void *lpStream, const char *lpszProtocol, void *lpClient,
                                               LONG_PTR lhClientDoc, const char *lpszObjName, void **ppObj)
{
    (void)lpClient;
    if (!ppObj || !tt_mem_writable(ppObj, sizeof(*ppObj))) return OLE_ERROR_OBJECT;
    *ppObj = nullptr;
    if (!lpStream || !tt_mem_readable(lpStream, sizeof(void *))) return OLE_ERROR_STREAM;
    std::string proto, name;
    if (!olecli_read_cstr(lpszProtocol, proto) || proto.empty()) return OLE_ERROR_PROTOCOL;
    if (lpszObjName && !olecli_read_cstr(lpszObjName, name)) return OLE_ERROR_NAME;
    OleCliObj *obj = new (std::nothrow) OleCliObj();
    if (!obj) return OLE_ERROR_MEMORY;
    obj->lpvtbl = &g_olecli_vtbl;
    obj->type = !strcasecmp(proto.c_str(), "Static") ? OT_STATIC : OT_EMBEDDED;
    obj->lh_doc = lhClientDoc;
    obj->name = std::move(name);
    {
        tt::ScopedLock l(g_olecli_lock);
        if (g_olecli_docs.find(lhClientDoc) == g_olecli_docs.end()) {
            delete obj;
            return OLE_ERROR_HANDLE;
        }
        g_olecli_objs.insert(obj);
    }
    *ppObj = obj;
    return OLE_OK;
}

/* OLE 1.0 OleSaveToStream(LPOLEOBJECT, LPOLESTREAM), distinct from ole32's OLE 2.0 OleSaveToStream */
static WINAPI LONG tt_olecli_OleSaveToStream(void *lpObject, void *lpStream)
{
    {
        tt::ScopedLock l(g_olecli_lock);
        if (!lpObject || !g_olecli_objs.count((OleCliObj *)lpObject)) return OLE_ERROR_NOT_OPEN; /* 0x0d */
    }
    if (!lpStream || !tt_mem_readable(lpStream, sizeof(void *))) return OLE_ERROR_NOT_OPEN;
    return OLE_OK;
}

static WINAPI LONG tt_OleRegisterClientDoc(const char *pszClass, const char *pszDoc, LONG reserved, LONG_PTR *plhDoc)
{
    (void)reserved;
    if (!plhDoc || !tt_mem_writable(plhDoc, sizeof(*plhDoc))) return OLE_ERROR_NAME;
    std::string cls, doc;
    if (!olecli_read_cstr(pszClass, cls) || !olecli_read_cstr(pszDoc, doc)) return OLE_ERROR_NAME;
    LONG_PTR lh = 0;
    {
        tt::ScopedLock l(g_olecli_lock);
        lh = ++g_olecli_next_lh;
        g_olecli_docs[lh] = OleClientDoc{ lh, std::move(cls), std::move(doc), false };
    }
    *plhDoc = lh;
    return OLE_OK;
}

static WINAPI LONG tt_OleRenameClientDoc(LONG_PTR lhDoc, const char *pszNewName)
{
    std::string name;
    if (!olecli_read_cstr(pszNewName, name)) return OLE_ERROR_NAME;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_docs.find(lhDoc);
    if (it == g_olecli_docs.end()) return OLE_ERROR_HANDLE;
    it->second.name = std::move(name);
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
        for (auto lit = g_olecli_srv_locks.begin(); lit != g_olecli_srv_locks.end();) {
            if (!lit->second || lit->second->lh_doc == lhDoc) lit = g_olecli_srv_locks.erase(lit);
            else ++lit;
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
    if ((ULONG)renderopt > 2u) return OLE_ERROR_BLANK; /* 0x0f (Win11 OLE_ERROR_OPTION) */
    std::string proto;
    if (!olecli_read_cstr(pszProtocol, proto) || proto.empty()) return 0x10; /* Win11 OLE_ERROR_PROTOCOL/NAME */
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
    {
        tt::ScopedLock l(g_olecli_lock);
        if (g_olecli_docs.find(lhDoc) == g_olecli_docs.end()) return OLE_ERROR_HANDLE;
    }
    if (!ppObj || !tt_mem_writable(ppObj, sizeof(*ppObj))) return OLE_ERROR_OBJECT;
    *ppObj = nullptr;
    std::string proto, name;
    if (!olecli_read_cstr(pszProtocol, proto) || proto.empty()) return OLE_ERROR_PROTOCOL;
    if (pszObjName && !olecli_read_cstr(pszObjName, name)) return OLE_ERROR_NAME;
    LONG q = tt_OleQueryCreateFromClip(proto.c_str(), renderopt, cfFormat);
    if (q != OLE_OK) return q;
    OleCliObj *obj = new (std::nothrow) OleCliObj();
    if (!obj) return OLE_ERROR_MEMORY;
    obj->lpvtbl = &g_olecli_vtbl;
    obj->type = !strcasecmp(proto.c_str(), "Static") ? OT_STATIC : OT_EMBEDDED;
    obj->lh_doc = lhDoc;
    obj->name = std::move(name);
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
    {
        tt::ScopedLock l(g_olecli_lock);
        if (g_olecli_docs.find(lhDoc) == g_olecli_docs.end()) return OLE_ERROR_HANDLE;
    }
    if (!ppObj || !tt_mem_writable(ppObj, sizeof(*ppObj))) return OLE_ERROR_OBJECT;
    *ppObj = nullptr;
    std::string proto, name;
    if (!olecli_read_cstr(pszProtocol, proto) || proto.empty()) return OLE_ERROR_PROTOCOL;
    if (pszObjName && !olecli_read_cstr(pszObjName, name)) return OLE_ERROR_NAME;
    LONG q = tt_OleQueryLinkFromClip(proto.c_str(), renderopt, cfFormat);
    if (q != OLE_OK) return q;
    OleCliObj *obj = new (std::nothrow) OleCliObj();
    if (!obj) return OLE_ERROR_MEMORY;
    obj->lpvtbl = &g_olecli_vtbl;
    obj->type = OT_LINK;
    obj->lh_doc = lhDoc;
    obj->name = std::move(name);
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
    if (!pObj || !plType || !tt_mem_writable(plType, sizeof(*plType))) return OLE_ERROR_OBJECT;
    LONG type = 0;
    {
        tt::ScopedLock l(g_olecli_lock);
        auto it = g_olecli_objs.find((OleCliObj *)pObj);
        if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
        type = (*it)->type;
    }
    *plType = type;
    return OLE_OK;
}

static WINAPI LONG tt_OleSetHostNames(void *pObj, const char *pszClient, const char *pszClientObj)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    std::string app, doc;
    if (pszClient && !olecli_read_cstr(pszClient, app)) return OLE_ERROR_NAME;
    if (pszClientObj && !olecli_read_cstr(pszClientObj, doc)) return OLE_ERROR_NAME;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    if ((*it)->type == OT_STATIC) return OLE_ERROR_STATIC;
    if (pszClient) (*it)->host_app = std::move(app);
    if (pszClientObj) (*it)->host_doc = std::move(doc);
    return OLE_OK;
}

static WINAPI int tt_olecli_WEP(int nExitType)
{
    if (nExitType != 0 && nExitType != 1) return 0;
    return 1;
}

static WINAPI DWORD tt_OleQueryClientVersion(void)
{
    return 0x00000100u; /* OLE 1.0 client (major 1, minor 0) */
}

static WINAPI LONG tt_OleRelease(void *pObj)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    OleCliObj *obj = (OleCliObj *)pObj;
    {
        tt::ScopedLock l(g_olecli_lock);
        auto it = g_olecli_objs.find(obj);
        if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
        g_olecli_objs.erase(it);
        for (auto lit = g_olecli_srv_locks.begin(); lit != g_olecli_srv_locks.end();) {
            if (lit->second == obj) lit = g_olecli_srv_locks.erase(lit);
            else ++lit;
        }
    }
    delete obj;
    return OLE_OK;
}

static WINAPI LONG tt_OleDelete(void *pObj)
{
    return tt_OleRelease(pObj);
}

static WINAPI LONG tt_OleRevertClientDoc(LONG_PTR lhDoc)
{
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_docs.find(lhDoc);
    if (it == g_olecli_docs.end()) return OLE_ERROR_HANDLE;
    it->second.saved = false;
    return OLE_OK;
}

static WINAPI LONG tt_OleEnumObjects(LONG_PTR lhDoc, void **ppObj)
{
    if (!ppObj || !tt_mem_writable(ppObj, sizeof(*ppObj))) return OLE_ERROR_OBJECT;
    void *cur = *ppObj;
    void *next = nullptr;
    {
        tt::ScopedLock l(g_olecli_lock);
        if (g_olecli_docs.find(lhDoc) == g_olecli_docs.end()) return OLE_ERROR_HANDLE;
        bool take_next = (cur == nullptr);
        for (OleCliObj *o : g_olecli_objs) {
            if (o->lh_doc != lhDoc) continue;
            if (take_next) {
                next = o;
                break;
            }
            if ((void *)o == cur) take_next = true;
        }
    }
    *ppObj = next;
    return OLE_OK;
}

static WINAPI LONG tt_OleClone(void *pObj, void *pClient, LONG_PTR lhDoc, const char *pszObjName, void **ppObj)
{
    (void)pClient;
    if (!ppObj || !tt_mem_writable(ppObj, sizeof(*ppObj))) return OLE_ERROR_OBJECT;
    *ppObj = nullptr;
    if (!pObj) return OLE_ERROR_OBJECT;
    std::string new_name;
    if (pszObjName && !olecli_read_cstr(pszObjName, new_name)) return OLE_ERROR_NAME;
    OleCliObj *copy = nullptr;
    {
        tt::ScopedLock l(g_olecli_lock);
        if (g_olecli_docs.find(lhDoc) == g_olecli_docs.end()) return OLE_ERROR_HANDLE;
        auto it = g_olecli_objs.find((OleCliObj *)pObj);
        if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
        copy = new (std::nothrow) OleCliObj(**it);
        if (!copy) return OLE_ERROR_MEMORY;
        copy->lpvtbl = &g_olecli_vtbl;
        copy->lh_doc = lhDoc;
        if (pszObjName) copy->name = std::move(new_name);
        g_olecli_objs.insert(copy);
    }
    *ppObj = copy;
    return OLE_OK;
}

static WINAPI LONG tt_OleCopyFromLink(void *pObj, const char *pszProtocol, void *pClient,
                                      LONG_PTR lhDoc, const char *pszObjName, void **ppObj)
{
    (void)pClient;
    if (!ppObj || !tt_mem_writable(ppObj, sizeof(*ppObj))) return OLE_ERROR_OBJECT;
    *ppObj = nullptr;
    std::string proto, name;
    if (!olecli_read_cstr(pszProtocol, proto) || proto.empty()) return OLE_ERROR_PROTOCOL;
    if (pszObjName && !olecli_read_cstr(pszObjName, name)) return OLE_ERROR_NAME;
    if (!pObj) return OLE_ERROR_OBJECT;
    OleCliObj *copy = nullptr;
    {
        tt::ScopedLock l(g_olecli_lock);
        if (g_olecli_docs.find(lhDoc) == g_olecli_docs.end()) return OLE_ERROR_HANDLE;
        auto it = g_olecli_objs.find((OleCliObj *)pObj);
        if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
        if ((*it)->type != OT_LINK) return OLE_ERROR_NOT_LINK;
        copy = new (std::nothrow) OleCliObj(**it);
        if (!copy) return OLE_ERROR_MEMORY;
        copy->lpvtbl = &g_olecli_vtbl;
        copy->type = OT_EMBEDDED;
        copy->lh_doc = lhDoc;
        if (pszObjName) copy->name = std::move(name);
        g_olecli_objs.insert(copy);
    }
    *ppObj = copy;
    return OLE_OK;
}

static WINAPI LONG tt_OleEqual(void *pObj1, void *pObj2)
{
    if (!pObj1 || !pObj2) return OLE_ERROR_OBJECT;
    tt::ScopedLock l(g_olecli_lock);
    auto i1 = g_olecli_objs.find((OleCliObj *)pObj1);
    auto i2 = g_olecli_objs.find((OleCliObj *)pObj2);
    if (i1 == g_olecli_objs.end() || i2 == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    const OleCliObj *a = *i1, *b = *i2;
    if (a == b) return OLE_OK;
    if (a->type == b->type && a->cls == b->cls && a->source_file == b->source_file &&
        a->formats == b->formats)
        return OLE_OK;
    return OLE_ERROR_NOT_EQUAL;
}

static WINAPI LONG tt_OleCopyToClipboard(void *pObj)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    tt::ScopedLock l(g_olecli_lock);
    if (g_olecli_objs.find((OleCliObj *)pObj) == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    return OLE_OK;
}

static WINAPI LONG tt_OleSetTargetDevice(void *pObj, HANDLE htd)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    if ((*it)->type == OT_STATIC) return OLE_ERROR_STATIC;
    (*it)->target_dev = htd;
    return OLE_OK;
}

static WINAPI LONG tt_OleSetBounds(void *pObj, const RECT_ *prc)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    if (!prc || !tt_mem_readable(prc, sizeof(RECT_))) return OLE_ERROR_GENERIC;
    RECT_ rc = {};
    memcpy(&rc, prc, sizeof rc);
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    if ((*it)->type == OT_STATIC) return OLE_ERROR_STATIC;
    (*it)->bounds = rc;
    (*it)->has_bounds = true;
    return OLE_OK;
}

static WINAPI LONG tt_OleQueryBounds(void *pObj, RECT_ *prc)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    if (!prc || !tt_mem_writable(prc, sizeof(RECT_))) return OLE_ERROR_GENERIC;
    RECT_ rc = {};
    {
        tt::ScopedLock l(g_olecli_lock);
        auto it = g_olecli_objs.find((OleCliObj *)pObj);
        if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
        if (!(*it)->has_bounds) return OLE_ERROR_BLANK;
        rc = (*it)->bounds;
    }
    memcpy(prc, &rc, sizeof(RECT_));
    return OLE_OK;
}

static WINAPI LONG tt_OleDraw(void *pObj, HANDLE hdc, const RECT_ *prcBounds, const RECT_ *prcWBounds, HANDLE hdcFormat)
{
    (void)hdcFormat;
    if (!pObj) return OLE_ERROR_OBJECT;
    if (prcBounds && !tt_mem_readable(prcBounds, sizeof(RECT_))) return OLE_ERROR_GENERIC;
    if (prcWBounds && !tt_mem_readable(prcWBounds, sizeof(RECT_))) return OLE_ERROR_GENERIC;
    if (!hdc) return OLE_ERROR_HANDLE;
    auto got = sat_api<DWORD (WINAPI *)(HANDLE)>("gdi32", "GetObjectType");
    if (got && got(hdc) == 0) return OLE_ERROR_HANDLE;
    tt::ScopedLock l(g_olecli_lock);
    if (g_olecli_objs.find((OleCliObj *)pObj) == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    return OLE_OK;
}

static WINAPI LONG tt_OleQueryOpen(void *pObj)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    if ((*it)->type == OT_STATIC) return OLE_ERROR_STATIC;
    return (*it)->is_open ? OLE_OK : OLE_ERROR_NOT_OPEN;
}

static WINAPI LONG tt_OleActivate(void *pObj, UINT iVerb, BOOL fShow, BOOL fTakeFocus, HANDLE hwnd, const RECT_ *prcBounds)
{
    (void)fShow; (void)fTakeFocus; (void)hwnd;
    if (!pObj) return OLE_ERROR_OBJECT;
    if (prcBounds && !tt_mem_readable(prcBounds, sizeof(RECT_))) return OLE_ERROR_GENERIC;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    if ((*it)->type == OT_STATIC) return OLE_ERROR_STATIC;
    (*it)->is_open = true;
    (*it)->last_verb = iVerb;
    return OLE_OK;
}

static WINAPI LONG tt_OleUpdate(void *pObj)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    if ((*it)->type == OT_STATIC) return OLE_ERROR_STATIC;
    (*it)->out_of_date = false;
    return OLE_OK;
}

static WINAPI LONG tt_OleReconnect(void *pObj)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    if ((*it)->type == OT_STATIC) return OLE_ERROR_STATIC;
    (*it)->is_open = true;
    return OLE_OK;
}

static WINAPI LONG tt_OleGetLinkUpdateOptions(void *pObj, DWORD *pOpt)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    if (!pOpt || !tt_mem_writable(pOpt, sizeof(*pOpt))) return OLE_ERROR_OPTION;
    DWORD opt = 0;
    {
        tt::ScopedLock l(g_olecli_lock);
        auto it = g_olecli_objs.find((OleCliObj *)pObj);
        if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
        if ((*it)->type != OT_LINK) return OLE_ERROR_NOT_LINK;
        opt = (*it)->link_update_opt;
    }
    *pOpt = opt;
    return OLE_OK;
}

static WINAPI LONG tt_OleSetLinkUpdateOptions(void *pObj, DWORD opt)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    if (opt > 2u) return OLE_ERROR_OPTION;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    if ((*it)->type != OT_LINK) return OLE_ERROR_NOT_LINK;
    (*it)->link_update_opt = opt;
    return OLE_OK;
}

static WINAPI UINT tt_OleEnumFormats(void *pObj, UINT cfFormat)
{
    if (!pObj) return 0;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return 0;
    const auto &fmts = (*it)->formats;
    if (fmts.empty()) return 0;
    if (cfFormat == 0) return fmts.begin()->first;
    auto fit = fmts.upper_bound(cfFormat);
    return (fit != fmts.end()) ? fit->first : 0;
}

static WINAPI LONG tt_OleClose(void *pObj)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    (*it)->is_open = false;
    return OLE_OK;
}

static WINAPI LONG tt_OleGetData(void *pObj, UINT cfFormat, HANDLE *phData)
{
    if (!phData || !tt_mem_writable(phData, sizeof(*phData))) return OLE_ERROR_GENERIC;
    *phData = nullptr;
    if (!pObj) return OLE_ERROR_OBJECT;
    HANDLE data = nullptr;
    {
        tt::ScopedLock l(g_olecli_lock);
        auto it = g_olecli_objs.find((OleCliObj *)pObj);
        if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
        auto fit = (*it)->formats.find(cfFormat);
        if (fit == (*it)->formats.end()) return OLE_ERROR_FORMAT;
        data = fit->second;
    }
    *phData = data;
    return OLE_OK;
}

static WINAPI LONG tt_OleSetData(void *pObj, UINT cfFormat, HANDLE hData)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    if (cfFormat == 0) return OLE_ERROR_FORMAT;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    (*it)->formats[cfFormat] = hData;
    return OLE_OK;
}

static WINAPI void *tt_OleQueryProtocol(void *pObj, const char *pszProtocol)
{
    if (!pObj) return nullptr;
    std::string proto;
    if (!olecli_read_cstr(pszProtocol, proto)) return nullptr;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return nullptr;
    if (!strcasecmp(proto.c_str(), "Static")) return pObj;
    if (!strcasecmp(proto.c_str(), "StdFileEditing") && (*it)->type != OT_STATIC) return pObj;
    return nullptr;
}

static WINAPI LONG tt_OleQueryOutOfDate(void *pObj)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    return (*it)->out_of_date ? OLE_ERROR_OUTOFDATE : OLE_OK;
}

static WINAPI LONG tt_OleObjectConvert(void *pObj, const char *pszProtocol, void *pClient,
                                        LONG_PTR lhDoc, const char *pszObjName, void **ppObj)
{
    (void)pClient;
    if (!ppObj || !tt_mem_writable(ppObj, sizeof(*ppObj))) return OLE_ERROR_OBJECT;
    *ppObj = nullptr;
    std::string proto, name;
    if (!olecli_read_cstr(pszProtocol, proto) || proto.empty()) return OLE_ERROR_PROTOCOL;
    if (pszObjName && !olecli_read_cstr(pszObjName, name)) return OLE_ERROR_NAME;
    if (!pObj) return OLE_ERROR_OBJECT;
    OleCliObj *conv = nullptr;
    {
        tt::ScopedLock l(g_olecli_lock);
        if (g_olecli_docs.find(lhDoc) == g_olecli_docs.end()) return OLE_ERROR_HANDLE;
        auto it = g_olecli_objs.find((OleCliObj *)pObj);
        if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
        conv = new (std::nothrow) OleCliObj(**it);
        if (!conv) return OLE_ERROR_MEMORY;
        conv->lpvtbl = &g_olecli_vtbl;
        conv->type = !strcasecmp(proto.c_str(), "Static") ? OT_STATIC : OT_EMBEDDED;
        conv->lh_doc = lhDoc;
        if (pszObjName) conv->name = std::move(name);
        g_olecli_objs.insert(conv);
    }
    *ppObj = conv;
    return OLE_OK;
}

static WINAPI LONG tt_OleCreateFromTemplate(const char *pszProtocol, void *pClient, const char *pszTemplate,
                                            LONG_PTR lhDoc, const char *pszObjName, void **ppObj,
                                            LONG renderopt, UINT cfFormat)
{
    (void)pClient; (void)renderopt; (void)cfFormat;
    if (!ppObj || !tt_mem_writable(ppObj, sizeof(*ppObj))) return OLE_ERROR_OBJECT;
    *ppObj = nullptr;
    std::string proto, tmpl, name;
    if (!olecli_read_cstr(pszProtocol, proto) || proto.empty()) return OLE_ERROR_PROTOCOL;
    if (!olecli_read_cstr(pszTemplate, tmpl) || tmpl.empty()) return OLE_ERROR_NAME;
    if (pszObjName && !olecli_read_cstr(pszObjName, name)) return OLE_ERROR_NAME;
    OleCliObj *obj = new (std::nothrow) OleCliObj();
    if (!obj) return OLE_ERROR_MEMORY;
    obj->lpvtbl = &g_olecli_vtbl;
    obj->type = !strcasecmp(proto.c_str(), "Static") ? OT_STATIC : OT_EMBEDDED;
    obj->lh_doc = lhDoc;
    obj->source_file = std::move(tmpl);
    obj->name = std::move(name);
    {
        tt::ScopedLock l(g_olecli_lock);
        if (g_olecli_docs.find(lhDoc) == g_olecli_docs.end()) { delete obj; return OLE_ERROR_HANDLE; }
        g_olecli_objs.insert(obj);
    }
    *ppObj = obj;
    return OLE_OK;
}

static WINAPI LONG tt_OleCreateLinkFromFile(const char *pszProtocol, void *pClient, const char *pszClass,
                                            const char *pszFile, const char *pszItem, LONG_PTR lhDoc,
                                            const char *pszObjName, void **ppObj, LONG renderopt, UINT cfFormat)
{
    (void)pClient; (void)renderopt; (void)cfFormat;
    if (!ppObj || !tt_mem_writable(ppObj, sizeof(*ppObj))) return OLE_ERROR_OBJECT;
    *ppObj = nullptr;
    std::string proto, cls, file, item, name;
    if (!olecli_read_cstr(pszProtocol, proto) || proto.empty()) return OLE_ERROR_PROTOCOL;
    if (!olecli_read_cstr(pszFile, file) || file.empty()) return OLE_ERROR_NAME;
    if (pszClass && !olecli_read_cstr(pszClass, cls)) return OLE_ERROR_NAME;
    if (pszItem && !olecli_read_cstr(pszItem, item)) return OLE_ERROR_NAME;
    if (pszObjName && !olecli_read_cstr(pszObjName, name)) return OLE_ERROR_NAME;
    OleCliObj *obj = new (std::nothrow) OleCliObj();
    if (!obj) return OLE_ERROR_MEMORY;
    obj->lpvtbl = &g_olecli_vtbl;
    obj->type = OT_LINK;
    obj->lh_doc = lhDoc;
    obj->cls = std::move(cls);
    obj->source_file = std::move(file);
    obj->source_item = std::move(item);
    obj->name = std::move(name);
    {
        tt::ScopedLock l(g_olecli_lock);
        if (g_olecli_docs.find(lhDoc) == g_olecli_docs.end()) { delete obj; return OLE_ERROR_HANDLE; }
        g_olecli_objs.insert(obj);
    }
    *ppObj = obj;
    return OLE_OK;
}

static WINAPI LONG tt_OleCreateInvisible(const char *pszProtocol, void *pClient, const char *pszClass,
                                         LONG_PTR lhDoc, const char *pszObjName, void **ppObj,
                                         LONG renderopt, UINT cfFormat, BOOL fActivate)
{
    (void)pClient; (void)renderopt; (void)cfFormat;
    if (!ppObj || !tt_mem_writable(ppObj, sizeof(*ppObj))) return OLE_ERROR_OBJECT;
    *ppObj = nullptr;
    std::string proto, cls, name;
    if (!olecli_read_cstr(pszProtocol, proto) || proto.empty()) return OLE_ERROR_PROTOCOL;
    if (!olecli_read_cstr(pszClass, cls) || cls.empty()) return OLE_ERROR_NAME;
    if (pszObjName && !olecli_read_cstr(pszObjName, name)) return OLE_ERROR_NAME;
    OleCliObj *obj = new (std::nothrow) OleCliObj();
    if (!obj) return OLE_ERROR_MEMORY;
    obj->lpvtbl = &g_olecli_vtbl;
    obj->type = !strcasecmp(proto.c_str(), "Static") ? OT_STATIC : OT_EMBEDDED;
    obj->lh_doc = lhDoc;
    obj->cls = std::move(cls);
    obj->name = std::move(name);
    obj->is_open = (fActivate != 0);
    {
        tt::ScopedLock l(g_olecli_lock);
        if (g_olecli_docs.find(lhDoc) == g_olecli_docs.end()) { delete obj; return OLE_ERROR_HANDLE; }
        g_olecli_objs.insert(obj);
    }
    *ppObj = obj;
    return OLE_OK;
}

static WINAPI LONG tt_OleQueryReleaseStatus(void *pObj)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    tt::ScopedLock l(g_olecli_lock);
    return g_olecli_objs.count((OleCliObj *)pObj) ? OLE_OK : OLE_ERROR_OBJECT;
}

static WINAPI LONG tt_OleQueryReleaseError(void *pObj)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    return (*it)->last_error;
}

static WINAPI LONG tt_OleQueryReleaseMethod(void *pObj)
{
    if (!pObj) return 0; /* OLE_NONE */
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return 0;
    return (*it)->last_method;
}

static WINAPI LONG tt_OleRename(void *pObj, const char *pszNewName)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    std::string name;
    if (!olecli_read_cstr(pszNewName, name) || name.empty()) return OLE_ERROR_NAME;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    (*it)->name = std::move(name);
    return OLE_OK;
}

static WINAPI LONG tt_OleQueryName(void *pObj, char *lpBuf, UINT *lpcbBuf)
{
    if (!lpcbBuf || !tt_mem_writable(lpcbBuf, sizeof(*lpcbBuf))) return OLE_ERROR_OBJECT;
    if (!pObj) return OLE_ERROR_OBJECT;
    UINT cur = *lpcbBuf;
    std::string name;
    {
        tt::ScopedLock l(g_olecli_lock);
        auto it = g_olecli_objs.find((OleCliObj *)pObj);
        if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
        name = (*it)->name;
    }
    size_t need = name.size() + 1;
    if (!lpBuf || cur < need) {
        *lpcbBuf = (UINT)need;
        return OLE_ERROR_MEMORY;
    }
    if (!tt_mem_writable(lpBuf, need)) return OLE_ERROR_MEMORY;
    memcpy(lpBuf, name.c_str(), need);
    *lpcbBuf = (UINT)need;
    return OLE_OK;
}

static WINAPI LONG tt_OleSetColorScheme(void *pObj, const void *lpLogPal)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    if (!lpLogPal || !tt_mem_readable(lpLogPal, 4)) return OLE_ERROR_GENERIC;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    if ((*it)->type == OT_STATIC) return OLE_ERROR_STATIC;
    return OLE_OK;
}

static WINAPI LONG tt_OleRequestData(void *pObj, UINT cfFormat)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    if (cfFormat == 0) return OLE_ERROR_FORMAT;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    return (*it)->formats.count(cfFormat) ? OLE_OK : OLE_ERROR_FORMAT;
}

static WINAPI LONG tt_OleLockServer(void *pObj, LONG_PTR *plhSrvr)
{
    if (!plhSrvr || !tt_mem_writable(plhSrvr, sizeof(*plhSrvr))) return OLE_ERROR_OBJECT;
    *plhSrvr = 0;
    if (!pObj) return OLE_ERROR_OBJECT;
    LONG_PTR lh = 0;
    {
        tt::ScopedLock l(g_olecli_lock);
        auto it = g_olecli_objs.find((OleCliObj *)pObj);
        if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
        if ((*it)->type == OT_STATIC) return OLE_ERROR_STATIC;
        lh = ++g_olecli_next_lh;
        g_olecli_srv_locks[lh] = *it;
    }
    *plhSrvr = lh;
    return OLE_OK;
}

static WINAPI LONG tt_OleUnlockServer(LONG_PTR lhSrvr)
{
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_srv_locks.find(lhSrvr);
    if (it == g_olecli_srv_locks.end()) return OLE_ERROR_HANDLE;
    g_olecli_srv_locks.erase(it);
    return OLE_OK;
}

static WINAPI LONG tt_OleQuerySize(void *pObj, DWORD *pdwSize)
{
    if (!pdwSize || !tt_mem_writable(pdwSize, sizeof(*pdwSize))) return OLE_ERROR_OBJECT;
    *pdwSize = 0;
    if (!pObj) return OLE_ERROR_OBJECT;
    DWORD sz = 0;
    {
        tt::ScopedLock l(g_olecli_lock);
        auto it = g_olecli_objs.find((OleCliObj *)pObj);
        if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
        sz = (DWORD)(sizeof(OleCliObj) + (*it)->name.size() + (*it)->cls.size() + (*it)->formats.size() * 16);
    }
    *pdwSize = sz;
    return OLE_OK;
}

static WINAPI LONG tt_OleExecute(void *pObj, HANDLE hCmds, UINT wReserved)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    if (wReserved != 0 || !hCmds) return OLE_ERROR_GENERIC;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    if ((*it)->type == OT_STATIC) return OLE_ERROR_STATIC;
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

/* ================================================================== olesvr32 (12 exports) */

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
    if (!pServer || !plhSrvr || !tt_mem_writable(plhSrvr, sizeof(*plhSrvr))) return OLE_ERROR_NAME;
    std::string cls;
    if (!olecli_read_cstr(pszClass, cls)) return OLE_ERROR_NAME;
    LONG_PTR lh = 0;
    {
        tt::ScopedLock l(g_olesvr_lock);
        lh = ++g_olesvr_next;
        g_olesvr_servers[lh] = OleServerEntry{ lh, std::move(cls), pServer, hInst, use, false };
    }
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
    if (pfMore && !tt_mem_writable(pfMore, sizeof(*pfMore))) return OLE_ERROR_HANDLE;
    {
        tt::ScopedLock l(g_olesvr_lock);
        auto it = g_olesvr_servers.find(lhSrvr);
        if (it == g_olesvr_servers.end()) return OLE_ERROR_HANDLE;
        it->second.blocked = false;
    }
    if (pfMore) *pfMore = FALSE;
    return OLE_OK;
}

static WINAPI LONG tt_OleRegisterServerDoc(LONG_PTR lhSrvr, const char *pszDocName, void *pDoc, LONG_PTR *plhDoc)
{
    if (!pszDocName || !pDoc || !plhDoc || !tt_mem_writable(plhDoc, sizeof(*plhDoc))) return OLE_ERROR_NAME;
    std::string doc_name;
    if (!olecli_read_cstr(pszDocName, doc_name)) return OLE_ERROR_NAME;
    LONG_PTR lh = 0;
    {
        tt::ScopedLock l(g_olesvr_lock);
        if (g_olesvr_servers.find(lhSrvr) == g_olesvr_servers.end()) return OLE_ERROR_HANDLE;
        lh = ++g_olesvr_next;
        g_olesvr_docs[lh] = OleServerDocEntry{ lh, lhSrvr, std::move(doc_name), pDoc, false };
    }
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
    std::string new_name;
    if (!olecli_read_cstr(pszNewName, new_name)) return OLE_ERROR_NAME;
    tt::ScopedLock l(g_olesvr_lock);
    auto it = g_olesvr_docs.find(lhDoc);
    if (it == g_olesvr_docs.end()) return OLE_ERROR_HANDLE;
    it->second.name = std::move(new_name);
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

static WINAPI int tt_olesvr_WEP(int nExitType)
{
    if (nExitType != 0 && nExitType != 1) return 0;
    return 1;
}

static WINAPI DWORD tt_OleQueryServerVersion(void)
{
    return 0x00000100u; /* OLE 1.0 server (major 1, minor 0) */
}

static WINAPI LONG tt_OleRevokeObject(void *pClient)
{
    if (!pClient || !tt_mem_readable(pClient, sizeof(void *))) return OLE_ERROR_OBJECT;
    tt::ScopedLock l(g_olesvr_lock);
    for (auto it = g_olesvr_docs.begin(); it != g_olesvr_docs.end();) {
        if (it->second.vtbl_doc == pClient) it = g_olesvr_docs.erase(it);
        else ++it;
    }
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

/* ================================================================== wintypes (8 exports) */

constexpr HRESULT RO_E_METADATA_NAME_NOT_FOUND_      = (HRESULT)0x8000000F;
constexpr HRESULT RO_E_METADATA_INVALID_TYPE_FORMAT_ = (HRESULT)0x80000011;

static bool wcs_eq_ascii(const WCHAR *w, const char *a)
{
    if (!w || !a) return false;
    while (*w && *a) {
        if (*w != (WCHAR)(unsigned char)*a) return false;
        w++; a++;
    }
    return *w == 0 && *a == 0;
}

/* Canonical Windows 11 24H2 (10.0.26100) WinRT API contract table (shared with winrt_classes_ext.cpp) */
static constexpr struct { const char *contract; uint16_t max_major; uint16_t max_minor; } kWinrtApiContracts[] = {
    { "Windows.Foundation.UniversalApiContract", 19, 0 },
    { "Windows.Foundation.FoundationContract", 4, 0 },
    { "Windows.ApplicationModel.FullTrustAppContract", 2, 0 },
    { "Windows.ApplicationModel.Calls.CallsPhoneContract", 6, 0 },
    { "Windows.ApplicationModel.StartupTaskContract", 3, 0 },
    { "Windows.Gaming.XboxLive.StorageApiContract", 1, 0 },
    { "Windows.Networking.Connectivity.WwanContract", 2, 0 },
    { "Windows.Services.Store.StoreContract", 4, 0 },
    { "Windows.System.Profile.SystemManufacturers.SystemManufacturersContract", 3, 0 },
    { "Windows.Security.Isolation.IsolatedWindowsEnvironmentContract", 1, 0 },
    { "Windows.UI.Core.CoreWindowDialogsContract", 1, 0 },
    { "Windows.Devices.Printers.PrintersContract", 1, 0 },
};

extern "C" {
bool tt_winrt_check_api_contract_a(const char *name, uint16_t major, uint16_t minor)
{
    if (!name) return false;
    for (const auto &k : kWinrtApiContracts) {
        if (strcmp(name, k.contract) == 0)
            return major < k.max_major || (major == k.max_major && minor <= k.max_minor);
    }
    return false;
}
}

static WINAPI HRESULT tt_RoIsApiContractPresent(const WCHAR *name, uint16_t majorVersion, uint16_t minorVersion, BOOL *present);

static WINAPI HRESULT tt_RoIsApiContractMajorVersionPresent(const WCHAR *name, uint16_t majorVersion, BOOL *present)
{
    return tt_RoIsApiContractPresent(name, majorVersion, 0, present);
}

/* Recursive-descent parser for WinRT parameterized type names:
 *   e.g. "Windows.Foundation.Collections.IVector`1<Windows.Foundation.IAsyncOperation`1<Int32>>"
 *   yields parts: ["Windows.Foundation.Collections.IVector`1", "Windows.Foundation.IAsyncOperation`1", "Int32"] */
static bool parse_winrt_type(const WCHAR *&p, const WCHAR *end, std::vector<std::basic_string<WCHAR>> &parts, int depth)
{
    if (depth > 32) return false;
    if (depth > 0) {
        while (p < end && (*p == ' ' || *p == '\t')) p++;
    }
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
            /* Win11 RoParseTypeName accepts only single-digit arity 1..9 */
            if (p >= end || *p < '1' || *p > '9') return false;
            arity = *p - '0';
            p++;
            /* Nothing identifier-like may follow the arity digit */
            if (p < end && *p != '<' && *p != '>' && *p != ',' && *p != ' ' && *p != '\t') return false;
            break;
        }
        if (c == '.') {
            if (!saw_ident || prev_dot) return false;
            prev_dot = true;
            p++;
            continue;
        }
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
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
    if (!tt_mem_writable(partsCount, sizeof(*partsCount)) || !tt_mem_writable(typeNameParts, sizeof(*typeNameParts)))
        return E_POINTER;
    *partsCount = 0;
    *typeNameParts = nullptr;
    uint32_t len = 0;
    const WCHAR *buf = tt_hstring_buffer(typeName, &len);
    if (!buf || !len) return E_INVALIDARG;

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
    /* Windows zeros every writable non-NULL output parameter even when returning E_INVALIDARG */
    bool bad_out = false;
    if (metaDataFilePathsCount) {
        if (tt_mem_writable(metaDataFilePathsCount, sizeof(*metaDataFilePathsCount))) *metaDataFilePathsCount = 0;
        else bad_out = true;
    }
    if (metaDataFilePaths) {
        if (tt_mem_writable(metaDataFilePaths, sizeof(*metaDataFilePaths))) *metaDataFilePaths = nullptr;
        else bad_out = true;
    }
    if (subNamespacesCount) {
        if (tt_mem_writable(subNamespacesCount, sizeof(*subNamespacesCount))) *subNamespacesCount = 0;
        else bad_out = true;
    }
    if (subNamespaces) {
        if (tt_mem_writable(subNamespaces, sizeof(*subNamespaces))) *subNamespaces = nullptr;
        else bad_out = true;
    }
    if (bad_out) return E_POINTER;

    if ((metaDataFilePathsCount == nullptr) != (metaDataFilePaths == nullptr)) return E_INVALIDARG;
    if ((subNamespacesCount == nullptr) != (subNamespaces == nullptr)) return E_INVALIDARG;
    if (!metaDataFilePathsCount && !subNamespacesCount) return E_INVALIDARG;
    if (packageGraphDirsCount) {
        if (!packageGraphDirs) return E_INVALIDARG;
        size_t dir_bytes = 0;
        if (!tt::checked_mul((size_t)packageGraphDirsCount, sizeof(HSTRING), &dir_bytes) ||
            !tt_mem_readable(packageGraphDirs, dir_bytes))
            return E_POINTER;
    }

    uint32_t nlen = 0;
    const WCHAR *nbuf = tt_hstring_buffer(name, &nlen);
    if (!nbuf || !nlen) return E_INVALIDARG;
    for (uint32_t i = 0; i < nlen; i++) {
        if (nbuf[i] == 0) return E_INVALIDARG;
    }
    std::basic_string<WCHAR> ns(nbuf, nlen);
    if (ns.front() == '.' || ns.back() == '.') return RO_E_METADATA_NAME_NOT_FOUND_;
    for (size_t i = 0; i < ns.size(); i++) {
        if (ns[i] == '\\' || ns[i] == '/' || ns[i] == ':' || (i > 0 && ns[i] == '.' && ns[i - 1] == '.'))
            return RO_E_METADATA_NAME_NOT_FOUND_;
    }

    /* Collect candidate search directories */
    std::vector<std::basic_string<WCHAR>> dirs;
    uint32_t wlen = 0;
    const WCHAR *wbuf = tt_hstring_buffer(windowsMetaDataDir, &wlen);
    bool explicit_dirs = false;
    if (wbuf && wlen) { dirs.emplace_back(wbuf, wlen); explicit_dirs = true; }
    for (DWORD i = 0; i < packageGraphDirsCount; i++) {
        uint32_t dlen = 0;
        const WCHAR *dbuf = tt_hstring_buffer(packageGraphDirs[i], &dlen);
        if (dbuf && dlen) { dirs.emplace_back(dbuf, dlen); explicit_dirs = true; }
    }
    static const WCHAR kDefaultWinMdDir[] = {
        'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
        'W','i','n','M','e','t','a','d','a','t','a',0
    };
    if (!explicit_dirs) dirs.emplace_back(kDefaultWinMdDir);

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

    /* Fall back to canonical Windows 11 System32\WinMetadata\.winmd map when prefix has no physical .winmd files */
    if (found_files.empty() && !explicit_dirs) {
        static const char *const kSystemWinMd[] = {
            "Windows.AI", "Windows.ApplicationModel", "Windows.Data", "Windows.Devices",
            "Windows.Foundation", "Windows.Gaming", "Windows.Globalization", "Windows.Graphics",
            "Windows.Management", "Windows.Media", "Windows.Networking", "Windows.Perception",
            "Windows.Security", "Windows.Services", "Windows.Storage", "Windows.System",
            "Windows.UI", "Windows.UI.Xaml", "Windows.Web",
        };
        cur = ns;
        while (!cur.empty() && found_files.empty()) {
            for (const char *wmd : kSystemWinMd) {
                if (wcs_eq_ascii(cur.c_str(), wmd)) {
                    std::basic_string<WCHAR> cand(kDefaultWinMdDir);
                    cand.push_back('\\');
                    cand += cur;
                    static const WCHAR ext[] = { '.','w','i','n','m','d',0 };
                    cand += ext;
                    found_files.push_back(std::move(cand));
                    break;
                }
            }
            size_t dot = cur.rfind('.');
            if (dot == std::basic_string<WCHAR>::npos) break;
            cur.resize(dot);
        }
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

TT_GUID(IID_IMarshal_wt_,               0x00000003, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_RoBufferMarshaler_wt_,    0x88378355, 0x6280, 0x4C3D, 0xB8, 0x60, 0x5E, 0x2F, 0xAF, 0x56, 0xF3, 0x66);
TT_GUID(IID_IPropertySet_wt_,           0x8A43ED9F, 0xF4E6, 0x4421, 0xAC, 0xF9, 0x1D, 0xAB, 0x29, 0x86, 0x82, 0x0C);
TT_GUID(IID_IMap_HSTRING_Object_wt_,    0x1B0D3570, 0x0877, 0x5EC2, 0x8A, 0x2C, 0x3B, 0x95, 0x39, 0x50, 0x6A, 0xCA);
TT_GUID(IID_IMapView_HSTRING_Object_wt_,0xBB78502A, 0xF79D, 0x54FA, 0x92, 0xC9, 0x90, 0xC5, 0x03, 0x9F, 0xDF, 0x7E);
TT_GUID(IID_IPropertySetSerializer_wt_, 0x6E8E1C19, 0x196F, 0x492D, 0x98, 0x10, 0xC2, 0xB2, 0xD5, 0xF5, 0xB0, 0x5C);

static bool probe_com_vtable(const void *obj, size_t min_slots)
{
    if (!obj || !tt_mem_readable(obj, sizeof(void *))) return false;
    void *vt = nullptr;
    memcpy(&vt, obj, sizeof vt);
    return vt && tt_mem_readable(vt, min_slots * sizeof(void *));
}

static WINAPI HRESULT tt_RoIsApiContractPresent(const WCHAR *name, uint16_t majorVersion, uint16_t minorVersion, BOOL *present)
{
    if (!name || !present || !tt_mem_writable(present, sizeof(*present))) return E_INVALIDARG;
    size_t nlen = 0;
    if (!tt_safe_wcsnlen(name, 512, &nlen) || nlen == 0 || nlen >= 512) return E_INVALIDARG;
    *present = FALSE;
    for (const auto &k : kWinrtApiContracts) {
        if (wcs_eq_ascii(name, k.contract)) {
            if (majorVersion < k.max_major || (majorVersion == k.max_major && minorVersion <= k.max_minor))
                *present = TRUE;
            return S_OK;
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_RoGetMetaDataFile(HSTRING name, IMetaDataDispenserEx_ *metaDataDispenser,
                                           HSTRING *metaDataFilePath, IMetaDataImport_ **metaDataImport,
                                           uint32_t *typeDefToken)
{
    if (!metaDataFilePath && !metaDataImport && !typeDefToken) return E_INVALIDARG;
    if (typeDefToken && !metaDataImport) return E_INVALIDARG;
    if (metaDataFilePath) {
        if (!tt_mem_writable(metaDataFilePath, sizeof(*metaDataFilePath))) return E_POINTER;
        *metaDataFilePath = nullptr;
    }
    if (metaDataImport) {
        if (!tt_mem_writable(metaDataImport, sizeof(*metaDataImport))) return E_POINTER;
        *metaDataImport = nullptr;
    }
    if (typeDefToken) {
        if (!tt_mem_writable(typeDefToken, sizeof(*typeDefToken))) return E_POINTER;
        *typeDefToken = 0;
    }
    uint32_t nlen = 0;
    const WCHAR *nbuf = tt_hstring_buffer(name, &nlen);
    if (!nbuf || !nlen) return E_INVALIDARG;

    /* Split namespace from type name and check C:\Windows\System32\WinMetadata */
    std::basic_string<WCHAR> full(nbuf, nlen);
    size_t dot = full.rfind('.');
    if (dot == std::basic_string<WCHAR>::npos || dot == 0 || dot + 1 >= full.size())
        return RO_E_METADATA_INVALID_TYPE_FORMAT_;
    std::basic_string<WCHAR> ns = full.substr(0, dot);
    HSTRING h_ns = nullptr, h_dir = nullptr;
    HRESULT hr = tt_hstring_create((const char16_t *)ns.c_str(), &h_ns);
    if (hr < 0) return hr;
    hr = tt_hstring_create(u"C:\\Windows\\System32\\WinMetadata", &h_dir);
    if (hr < 0) { tt_hstring_delete(h_ns); return hr; }
    DWORD fcnt = 0;
    HSTRING *files = nullptr;
    hr = tt_RoResolveNamespace(h_ns, h_dir, 0, nullptr, &fcnt, &files, nullptr, nullptr);
    tt_hstring_delete(h_ns);
    tt_hstring_delete(h_dir);
    if (hr < 0 || fcnt == 0 || !files) {
        free_hstring_array(files, fcnt);
        return RO_E_METADATA_NAME_NOT_FOUND_;
    }
    HSTRING chosen = files[0];
    files[0] = nullptr;
    free_hstring_array(files, fcnt);
    if (metaDataImport) {
        uint32_t flen = 0;
        const WCHAR *fbuf = tt_hstring_buffer(chosen, &flen);
        IMetaDataDispenserEx_ *disp = metaDataDispenser;
        bool own_disp = false;
        if (disp && !probe_com_vtable(disp, 5)) {
            tt_hstring_delete(chosen);
            return E_POINTER;
        }
        if (!disp) {
            auto mdd = sat_api<HRESULT (WINAPI *)(const GUID *, const GUID *, void **)>("rometadata", "MetaDataGetDispenser");
            static const GUID kClsid = { 0xE5CB7A31, 0x7512, 0x11D2, { 0x89, 0xCE, 0x00, 0x80, 0xC7, 0x92, 0xE5, 0xD8 } };
            static const GUID kIid   = { 0x31BCFCE2, 0xDAFB, 0x11D2, { 0x9F, 0x81, 0x00, 0xC0, 0x4F, 0x79, 0xA0, 0xA3 } };
            if (mdd && mdd(&kClsid, &kIid, (void **)&disp) == S_OK && disp) own_disp = true;
        }
        if (disp && fbuf) {
            static const GUID kImpIid = { 0x7DAC8207, 0xD3AE, 0x4C75, { 0x9B, 0x67, 0x92, 0x80, 0x1A, 0x49, 0x7D, 0x44 } };
            tt::IUnknown *unk = nullptr;
            hr = disp->OpenScope(fbuf, 0, kImpIid, &unk);
            if (own_disp) disp->Release();
            if (hr < 0 || !unk) {
                tt_hstring_delete(chosen);
                return RO_E_METADATA_NAME_NOT_FOUND_;
            }
            *metaDataImport = static_cast<IMetaDataImport_ *>(unk);
        } else {
            if (own_disp && disp) disp->Release();
            tt_hstring_delete(chosen);
            return RO_E_METADATA_NAME_NOT_FOUND_;
        }
    }
    if (metaDataFilePath) *metaDataFilePath = chosen;
    else tt_hstring_delete(chosen);
    if (typeDefToken && metaDataImport && *metaDataImport) {
        uint32_t tok = 0;
        if ((*metaDataImport)->FindTypeDefByName(full.c_str(), 0, &tok) == S_OK && tok != 0)
            *typeDefToken = tok;
        else
            *typeDefToken = 0x02000001u; /* mdtTypeDef | 1 fallback for stub scope */
    }
    return S_OK;
}

struct RoBufferMarshalerImpl final : IMarshal_wt_ {
    LONG refs = 1;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        if (*piid == IID_IUnknown || *piid == IID_IMarshal_wt_) {
            AddRef(); *out = static_cast<IMarshal_wt_ *>(this); return S_OK;
        }
        *out = nullptr; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetUnmarshalClass(const GUID &, void *, DWORD, void *, DWORD, GUID *pCid) override
    {
        if (!pCid || !tt_mem_writable(pCid, sizeof(*pCid))) return E_INVALIDARG;
        *pCid = CLSID_RoBufferMarshaler_wt_;
        return S_OK;
    }
    HRESULT WINAPI GetMarshalSizeMax(const GUID &, void *, DWORD, void *, DWORD, DWORD *pSize) override
    {
        if (!pSize || !tt_mem_writable(pSize, sizeof(*pSize))) return E_INVALIDARG;
        *pSize = sizeof(uint32_t) * 2;
        return S_OK;
    }
    HRESULT WINAPI MarshalInterface(void *pStm, const GUID &, void *pv, DWORD, void *, DWORD) override
    {
        if (!pStm || !pv) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI UnmarshalInterface(void *pStm, const GUID &, void **ppv) override
    {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
        *ppv = nullptr;
        if (!pStm) return E_INVALIDARG;
        return E_FAIL;
    }
    HRESULT WINAPI ReleaseMarshalData(void *pStm) override { return pStm ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI DisconnectObject(DWORD) override { return S_OK; }
};

static WINAPI HRESULT tt_RoGetBufferMarshaler(IMarshal_wt_ **bufferMarshaler)
{
    if (!bufferMarshaler || !tt_mem_writable(bufferMarshaler, sizeof(*bufferMarshaler)))
        return E_POINTER;
    RoBufferMarshalerImpl *m = new (std::nothrow) RoBufferMarshalerImpl();
    if (!m) { *bufferMarshaler = nullptr; return E_OUTOFMEMORY; }
    *bufferMarshaler = m;
    return S_OK;
}

struct RoPropertySetViewImpl final : IMapView_PropertySet_wt_ {
    LONG refs = 1;
    std::map<std::u16string, tt::IInspectable *> entries;
    explicit RoPropertySetViewImpl(std::map<std::u16string, tt::IInspectable *> snap)
        : entries(std::move(snap)) {}
    ~RoPropertySetViewImpl()
    {
        for (auto &kv : entries) if (kv.second) kv.second->Release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IMapView_HSTRING_Object_wt_) {
            AddRef(); *out = static_cast<IMapView_PropertySet_wt_ *>(this); return S_OK;
        }
        *out = nullptr; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override
    {
        return tt_winrt_iids(count, iids, { &IID_IMapView_HSTRING_Object_wt_ });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override
    {
        if (!name || !tt_mem_writable(name, sizeof(*name))) return E_POINTER;
        return tt_hstring_create(u"Windows.Foundation.Collections.IMapView`2<String, Object>", name);
    }
    HRESULT WINAPI GetTrustLevel(int *level) override
    {
        if (!level || !tt_mem_writable(level, sizeof(*level))) return E_POINTER;
        *level = 0;
        return S_OK;
    }
    HRESULT WINAPI Lookup(HSTRING key, tt::IInspectable **value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        *value = nullptr;
        uint32_t len = 0;
        const WCHAR *buf = tt_hstring_buffer(key, &len);
        std::u16string k = buf ? std::u16string((const char16_t *)buf, len) : std::u16string();
        auto it = entries.find(k);
        if (it == entries.end()) return E_BOUNDS;
        if (it->second) it->second->AddRef();
        *value = it->second;
        return S_OK;
    }
    HRESULT WINAPI get_Size(UINT32 *size) override
    {
        if (!size || !tt_mem_writable(size, sizeof(*size))) return E_POINTER;
        *size = (UINT32)entries.size();
        return S_OK;
    }
    HRESULT WINAPI HasKey(HSTRING key, BOOLEAN *found) override
    {
        if (!found || !tt_mem_writable(found, sizeof(*found))) return E_POINTER;
        uint32_t len = 0;
        const WCHAR *buf = tt_hstring_buffer(key, &len);
        std::u16string k = buf ? std::u16string((const char16_t *)buf, len) : std::u16string();
        *found = entries.count(k) ? 1 : 0;
        return S_OK;
    }
    HRESULT WINAPI Split(IMapView_PropertySet_wt_ **first, IMapView_PropertySet_wt_ **second) override
    {
        if (!first || !tt_mem_writable(first, sizeof(*first))) return E_POINTER;
        if (!second || !tt_mem_writable(second, sizeof(*second))) return E_POINTER;
        *first = nullptr;
        *second = nullptr;
        if (entries.size() < 2) return S_OK;
        size_t mid = entries.size() / 2;
        std::map<std::u16string, tt::IInspectable *> left, right;
        size_t idx = 0;
        for (const auto &kv : entries) {
            if (kv.second) kv.second->AddRef();
            if (idx < mid) left.emplace(kv.first, kv.second);
            else right.emplace(kv.first, kv.second);
            idx++;
        }
        RoPropertySetViewImpl *v1 = new (std::nothrow) RoPropertySetViewImpl(std::move(left));
        RoPropertySetViewImpl *v2 = new (std::nothrow) RoPropertySetViewImpl(std::move(right));
        if (!v1 || !v2) {
            if (v1) v1->Release();
            if (v2) v2->Release();
            return E_OUTOFMEMORY;
        }
        *first = v1;
        *second = v2;
        return S_OK;
    }
};

struct RoPropertySetImpl final : IMap_PropertySet_wt_ {
    struct InspBox {
        LONG refs = 1;
        tt::IInspectable *p;
        explicit InspBox(tt::IInspectable *u) : p(u) {}
        void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
        void unpin()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                if (p) p->Release();
                delete this;
            }
        }
    };
    class InspRef {
        InspBox *b_ = nullptr;
    public:
        InspRef() = default;
        explicit InspRef(InspBox *b) : b_(b) {}
        InspRef(const InspRef &o) : b_(o.b_) { if (b_) b_->pin(); }
        InspRef(InspRef &&o) noexcept : b_(o.b_) { o.b_ = nullptr; }
        InspRef &operator=(const InspRef &o) { if (this != &o) { if (o.b_) o.b_->pin(); reset(); b_ = o.b_; } return *this; }
        InspRef &operator=(InspRef &&o) noexcept { if (this != &o) { reset(); b_ = o.b_; o.b_ = nullptr; } return *this; }
        ~InspRef() { reset(); }
        void reset() { InspBox *old = b_; b_ = nullptr; if (old) old->unpin(); }
        explicit operator bool() const { return b_ != nullptr; }
        InspBox *operator->() const { return b_; }
    };
    LONG refs = 1;
    pthread_mutex_t lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
    std::map<std::u16string, InspRef> entries;
    ~RoPropertySetImpl()
    {
        entries.clear();
        pthread_mutex_destroy(&lock);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IPropertySet_wt_ || *piid == IID_IMap_HSTRING_Object_wt_) {
            AddRef(); *out = static_cast<IMap_PropertySet_wt_ *>(this); return S_OK;
        }
        /* Non-agile property set intentionally does NOT expose IAgileObject */
        *out = nullptr; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override
    {
        return tt_winrt_iids(count, iids, { &IID_IPropertySet_wt_, &IID_IMap_HSTRING_Object_wt_ });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override
    {
        if (!name || !tt_mem_writable(name, sizeof(*name))) return E_POINTER;
        return tt_hstring_create(u"Windows.Foundation.Collections.PropertySet", name);
    }
    HRESULT WINAPI GetTrustLevel(int *level) override
    {
        if (!level || !tt_mem_writable(level, sizeof(*level))) return E_POINTER;
        *level = 0 /* BaseTrust */;
        return S_OK;
    }
    HRESULT WINAPI Lookup(HSTRING key, tt::IInspectable **value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        *value = nullptr;
        uint32_t len = 0;
        const WCHAR *buf = tt_hstring_buffer(key, &len);
        std::u16string k = buf ? std::u16string((const char16_t *)buf, len) : std::u16string();
        InspRef box;
        {
            tt::ScopedLock l(lock);
            auto it = entries.find(k);
            if (it == entries.end()) return E_BOUNDS;
            box = it->second;
        }
        tt::IInspectable *found = box ? box->p : nullptr;
        if (found) found->AddRef();
        *value = found;
        return S_OK;
    }
    HRESULT WINAPI get_Size(UINT32 *size) override
    {
        if (!size || !tt_mem_writable(size, sizeof(*size))) return E_POINTER;
        UINT32 n = 0;
        {
            tt::ScopedLock l(lock);
            n = (UINT32)entries.size();
        }
        *size = n;
        return S_OK;
    }
    HRESULT WINAPI HasKey(HSTRING key, BOOLEAN *found) override
    {
        if (!found || !tt_mem_writable(found, sizeof(*found))) return E_POINTER;
        uint32_t len = 0;
        const WCHAR *buf = tt_hstring_buffer(key, &len);
        std::u16string k = buf ? std::u16string((const char16_t *)buf, len) : std::u16string();
        BOOLEAN has = 0;
        {
            tt::ScopedLock l(lock);
            has = entries.count(k) ? 1 : 0;
        }
        *found = has;
        return S_OK;
    }
    HRESULT WINAPI GetView(IMapView_PropertySet_wt_ **view) override
    {
        if (!view || !tt_mem_writable(view, sizeof(*view))) return E_POINTER;
        *view = nullptr;
        std::vector<std::pair<std::u16string, InspRef>> items;
        {
            tt::ScopedLock l(lock);
            items.reserve(entries.size());
            for (const auto &kv : entries) items.emplace_back(kv.first, kv.second);
        }
        std::map<std::u16string, tt::IInspectable *> snap;
        for (const auto &it : items) {
            tt::IInspectable *p = it.second ? it.second->p : nullptr;
            if (p) p->AddRef();
            snap.emplace(it.first, p);
        }
        RoPropertySetViewImpl *v = new (std::nothrow) RoPropertySetViewImpl(std::move(snap));
        if (!v) {
            for (auto &kv : snap) if (kv.second) kv.second->Release();
            return E_OUTOFMEMORY;
        }
        *view = v;
        return S_OK;
    }
    HRESULT WINAPI Insert(HSTRING key, tt::IInspectable *value, BOOLEAN *replaced) override
    {
        if (replaced && !tt_mem_writable(replaced, sizeof(*replaced))) return E_POINTER;
        uint32_t len = 0;
        const WCHAR *buf = tt_hstring_buffer(key, &len);
        std::u16string k = buf ? std::u16string((const char16_t *)buf, len) : std::u16string();
        InspRef nbox;
        if (value) {
            InspBox *raw = new (std::nothrow) InspBox(value);
            if (!raw) return E_OUTOFMEMORY;
            value->AddRef();
            nbox = InspRef(raw);
        }
        InspRef old;
        bool was = false;
        {
            tt::ScopedLock l(lock);
            auto it = entries.find(k);
            if (it != entries.end()) {
                was = true;
                old = std::move(it->second);
                it->second = std::move(nbox);
            } else {
                entries.emplace(std::move(k), std::move(nbox));
            }
        }
        old.reset();
        if (replaced) *replaced = was ? 1 : 0;
        return S_OK;
    }
    HRESULT WINAPI Remove(HSTRING key) override
    {
        uint32_t len = 0;
        const WCHAR *buf = tt_hstring_buffer(key, &len);
        std::u16string k = buf ? std::u16string((const char16_t *)buf, len) : std::u16string();
        InspRef old;
        {
            tt::ScopedLock l(lock);
            auto it = entries.find(k);
            if (it == entries.end()) return E_BOUNDS;
            old = std::move(it->second);
            entries.erase(it);
        }
        old.reset();
        return S_OK;
    }
    HRESULT WINAPI Clear() override
    {
        std::vector<InspRef> to_rel;
        {
            tt::ScopedLock l(lock);
            to_rel.reserve(entries.size());
            for (auto &kv : entries) if (kv.second) to_rel.push_back(std::move(kv.second));
            entries.clear();
        }
        to_rel.clear();
        return S_OK;
    }
};

static WINAPI HRESULT tt_RoCreateNonAgilePropertySet(tt::IInspectable **ppPropertySet)
{
    if (!ppPropertySet || !tt_mem_writable(ppPropertySet, sizeof(*ppPropertySet)))
        return E_POINTER;
    RoPropertySetImpl *ps = new (std::nothrow) RoPropertySetImpl();
    if (!ps) { *ppPropertySet = nullptr; return E_OUTOFMEMORY; }
    *ppPropertySet = ps;
    return S_OK;
}

struct RoPropertySetSerializerImpl final : IPropertySetSerializer_wt_ {
    LONG refs = 1;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IPropertySetSerializer_wt_) {
            AddRef(); *out = static_cast<IPropertySetSerializer_wt_ *>(this); return S_OK;
        }
        *out = nullptr; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override
    {
        return tt_winrt_iids(count, iids, { &IID_IPropertySetSerializer_wt_ });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override
    {
        if (!name || !tt_mem_writable(name, sizeof(*name))) return E_POINTER;
        return tt_hstring_create(u"Windows.Storage.Streams.PropertySetSerializer", name);
    }
    HRESULT WINAPI GetTrustLevel(int *level) override
    {
        if (!level || !tt_mem_writable(level, sizeof(*level))) return E_POINTER;
        *level = 0;
        return S_OK;
    }
    HRESULT WINAPI Serialize(tt::IInspectable *propertySet, void **buffer) override
    {
        if (!buffer || !tt_mem_writable(buffer, sizeof(*buffer))) return E_POINTER;
        *buffer = nullptr;
        if (!propertySet) return E_INVALIDARG;
        if (!probe_com_vtable(propertySet, 3)) return E_POINTER;
        void *ps = nullptr;
        HRESULT hr = propertySet->QueryInterface(IID_IPropertySet_wt_, &ps);
        if (hr < 0 || !ps) return E_INVALIDARG;
        static_cast<tt::IUnknown *>(ps)->Release();
        return E_FAIL;
    }
    HRESULT WINAPI Deserialize(tt::IInspectable *propertySet, void *buffer) override
    {
        if (!propertySet || !buffer) return E_INVALIDARG;
        if (!probe_com_vtable(propertySet, 3)) return E_POINTER;
        void *ps = nullptr;
        HRESULT hr = propertySet->QueryInterface(IID_IPropertySet_wt_, &ps);
        if (hr < 0 || !ps) return E_INVALIDARG;
        static_cast<tt::IUnknown *>(ps)->Release();
        return E_FAIL;
    }
};

static WINAPI HRESULT tt_RoCreatePropertySetSerializer(IPropertySetSerializer_wt_ **ppSerializer)
{
    if (!ppSerializer || !tt_mem_writable(ppSerializer, sizeof(*ppSerializer)))
        return E_POINTER;
    RoPropertySetSerializerImpl *ser = new (std::nothrow) RoPropertySetSerializerImpl();
    if (!ser) { *ppSerializer = nullptr; return E_OUTOFMEMORY; }
    *ppSerializer = ser;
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
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        if (*piid == IID_IUnknown || *piid == IID_ITransaction_) { AddRef(); *out = static_cast<ITransaction_ *>(this); return S_OK; }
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
    XACTOPT_ opt = { 60000, "Microsoft DTC" };
    ~DtcOptionsImpl() { pthread_mutex_destroy(&lock); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        if (*piid == IID_IUnknown || *piid == IID_ITransactionOptions_) { AddRef(); *out = static_cast<ITransactionOptions_ *>(this); return S_OK; }
        *out = nullptr; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI SetOptions(XACTOPT_ *p) override
    {
        if (!p || !tt_mem_readable(p, sizeof(*p))) return E_INVALIDARG;
        XACTOPT_ local{};
        memcpy(&local, p, sizeof(local));
        tt::ScopedLock l(lock);
        opt = local;
        return S_OK;
    }
    HRESULT WINAPI GetOptions(XACTOPT_ *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_INVALIDARG;
        XACTOPT_ local{};
        {
            tt::ScopedLock l(lock);
            local = opt;
        }
        memcpy(p, &local, sizeof(local));
        return S_OK;
    }
};

struct DtcDispenserImpl final : ITransactionDispenser_ {
    LONG refs = 1;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        if (*piid == IID_IUnknown || *piid == IID_ITransactionDispenser_) { AddRef(); *out = static_cast<ITransactionDispenser_ *>(this); return S_OK; }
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
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        if (*piid == IID_IUnknown || *piid == IID_IHolder_) { AddRef(); *out = static_cast<IHolder_ *>(this); return S_OK; }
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
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        if (*piid == IID_IUnknown || *piid == IID_IDispenserManager_) { AddRef(); *out = static_cast<IDispenserManager_ *>(this); return S_OK; }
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
TT_GUID(IID_IMetaDataImport2_,       0xFCE5EFA0, 0x8BBA, 0x4F8E, 0xA0, 0x36, 0x8F, 0x20, 0x22, 0xB0, 0x84, 0x66);
TT_GUID(IID_IMetaDataTables_,        0xD8F579AB, 0x402D, 0x4B8E, 0x82, 0xD9, 0x5D, 0x63, 0xB1, 0x06, 0x5C, 0x68);

constexpr HRESULT CLDB_E_NO_DATA_          = (HRESULT)0x8013110B;
constexpr HRESULT CLDB_E_FILE_CORRUPT_     = (HRESULT)0x8013110E;
constexpr HRESULT CLDB_E_RECORD_NOTFOUND_  = (HRESULT)0x80131130;
constexpr size_t  ROMD_MAX_SCOPE_BYTES     = 64u << 20;

/* ECMA-335 II.22 metadata tables & streams parser (strictly bounds-checked) */
namespace romd_ecma {

constexpr ULONG kNumTables = 45;
constexpr ULONG kUSHORT = 97, kULONG = 99, kBYTE = 100, kSTRING = 101, kGUID = 102, kBLOB = 103;
constexpr ULONG kCT_TypeDefOrRef = 64, kCT_HasConstant = 65, kCT_HasCustomAttribute = 66, kCT_HasFieldMarshal = 67;
constexpr ULONG kCT_HasDeclSecurity = 68, kCT_MemberRefParent = 69, kCT_HasSemantics = 70, kCT_MethodDefOrRef = 71;
constexpr ULONG kCT_MemberForwarded = 72, kCT_Implementation = 73, kCT_CustomAttributeType = 74;
constexpr ULONG kCT_ResolutionScope = 75, kCT_TypeOrMethodDef = 76;

struct ColDef { ULONG type; const char *name; };
struct TblSchema { const char *name; ULONG key; ULONG ncols; ColDef cols[9]; };

static const TblSchema kSchemas[kNumTables] = {
    { "Module", 0xFFFFFFFFu, 5, { {kUSHORT,"Generation"}, {kSTRING,"Name"}, {kGUID,"Mvid"}, {kGUID,"EncId"}, {kGUID,"EncBaseId"} } },
    { "TypeRef", 0xFFFFFFFFu, 3, { {kCT_ResolutionScope,"ResolutionScope"}, {kSTRING,"Name"}, {kSTRING,"Namespace"} } },
    { "TypeDef", 0xFFFFFFFFu, 6, { {kULONG,"Flags"}, {kSTRING,"Name"}, {kSTRING,"Namespace"}, {kCT_TypeDefOrRef,"Extends"}, {4,"FieldList"}, {6,"MethodList"} } },
    { "FieldPtr", 0xFFFFFFFFu, 1, { {4,"Field"} } },
    { "Field", 0xFFFFFFFFu, 3, { {kUSHORT,"Flags"}, {kSTRING,"Name"}, {kBLOB,"Signature"} } },
    { "MethodPtr", 0xFFFFFFFFu, 1, { {6,"Method"} } },
    { "Method", 0xFFFFFFFFu, 6, { {kULONG,"RVA"}, {kUSHORT,"ImplFlags"}, {kUSHORT,"Flags"}, {kSTRING,"Name"}, {kBLOB,"Signature"}, {8,"ParamList"} } },
    { "ParamPtr", 0xFFFFFFFFu, 1, { {8,"Param"} } },
    { "Param", 0xFFFFFFFFu, 3, { {kUSHORT,"Flags"}, {kUSHORT,"Sequence"}, {kSTRING,"Name"} } },
    { "InterfaceImpl", 0, 2, { {2,"Class"}, {kCT_TypeDefOrRef,"Interface"} } },
    { "MemberRef", 0xFFFFFFFFu, 3, { {kCT_MemberRefParent,"Class"}, {kSTRING,"Name"}, {kBLOB,"Signature"} } },
    { "Constant", 1, 3, { {kBYTE,"Type"}, {kCT_HasConstant,"Parent"}, {kBLOB,"Value"} } },
    { "CustomAttribute", 0, 3, { {kCT_HasCustomAttribute,"Parent"}, {kCT_CustomAttributeType,"Type"}, {kBLOB,"Value"} } },
    { "FieldMarshal", 0, 2, { {kCT_HasFieldMarshal,"Parent"}, {kBLOB,"NativeType"} } },
    { "DeclSecurity", 1, 3, { {kUSHORT,"Action"}, {kCT_HasDeclSecurity,"Parent"}, {kBLOB,"PermissionSet"} } },
    { "ClassLayout", 2, 3, { {kUSHORT,"PackingSize"}, {kULONG,"ClassSize"}, {2,"Parent"} } },
    { "FieldLayout", 1, 2, { {kULONG,"OffSet"}, {4,"Field"} } },
    { "StandAloneSig", 0xFFFFFFFFu, 1, { {kBLOB,"Signature"} } },
    { "EventMap", 0xFFFFFFFFu, 2, { {2,"Parent"}, {20,"EventList"} } },
    { "EventPtr", 0xFFFFFFFFu, 1, { {20,"Event"} } },
    { "Event", 0xFFFFFFFFu, 3, { {kUSHORT,"EventFlags"}, {kSTRING,"Name"}, {kCT_TypeDefOrRef,"EventType"} } },
    { "PropertyMap", 0xFFFFFFFFu, 2, { {2,"Parent"}, {23,"PropertyList"} } },
    { "PropertyPtr", 0xFFFFFFFFu, 1, { {23,"Property"} } },
    { "Property", 0xFFFFFFFFu, 3, { {kUSHORT,"PropFlags"}, {kSTRING,"Name"}, {kBLOB,"Type"} } },
    { "MethodSemantics", 2, 3, { {kUSHORT,"Semantic"}, {6,"Method"}, {kCT_HasSemantics,"Association"} } },
    { "MethodImpl", 0, 3, { {2,"Class"}, {kCT_MethodDefOrRef,"MethodBody"}, {kCT_MethodDefOrRef,"MethodDeclaration"} } },
    { "ModuleRef", 0xFFFFFFFFu, 1, { {kSTRING,"Name"} } },
    { "TypeSpec", 0xFFFFFFFFu, 1, { {kBLOB,"Signature"} } },
    { "ImplMap", 1, 4, { {kUSHORT,"MappingFlags"}, {kCT_MemberForwarded,"MemberForwarded"}, {kSTRING,"ImportName"}, {26,"ImportScope"} } },
    { "FieldRVA", 1, 2, { {kULONG,"RVA"}, {4,"Field"} } },
    { "ENCLog", 0xFFFFFFFFu, 2, { {kULONG,"Token"}, {kULONG,"FuncCode"} } },
    { "ENCMap", 0xFFFFFFFFu, 1, { {kULONG,"Token"} } },
    { "Assembly", 0xFFFFFFFFu, 9, { {kULONG,"HashAlgId"}, {kUSHORT,"MajorVersion"}, {kUSHORT,"MinorVersion"}, {kUSHORT,"BuildNumber"}, {kUSHORT,"RevisionNumber"}, {kULONG,"Flags"}, {kBLOB,"PublicKey"}, {kSTRING,"Name"}, {kSTRING,"Locale"} } },
    { "AssemblyProcessor", 0xFFFFFFFFu, 1, { {kULONG,"Processor"} } },
    { "AssemblyOS", 0xFFFFFFFFu, 3, { {kULONG,"OSPlatformId"}, {kULONG,"OSMajorVersion"}, {kULONG,"OSMinorVersion"} } },
    { "AssemblyRef", 0xFFFFFFFFu, 9, { {kUSHORT,"MajorVersion"}, {kUSHORT,"MinorVersion"}, {kUSHORT,"BuildNumber"}, {kUSHORT,"RevisionNumber"}, {kULONG,"Flags"}, {kBLOB,"PublicKeyOrToken"}, {kSTRING,"Name"}, {kSTRING,"Locale"}, {kBLOB,"HashValue"} } },
    { "AssemblyRefProcessor", 0xFFFFFFFFu, 2, { {kULONG,"Processor"}, {35,"AssemblyRef"} } },
    { "AssemblyRefOS", 0xFFFFFFFFu, 4, { {kULONG,"OSPlatformId"}, {kULONG,"OSMajorVersion"}, {kULONG,"OSMinorVersion"}, {35,"AssemblyRef"} } },
    { "File", 0xFFFFFFFFu, 3, { {kULONG,"Flags"}, {kSTRING,"Name"}, {kBLOB,"HashValue"} } },
    { "ExportedType", 0xFFFFFFFFu, 5, { {kULONG,"Flags"}, {kULONG,"TypeDefId"}, {kSTRING,"TypeName"}, {kSTRING,"TypeNamespace"}, {kCT_Implementation,"Implementation"} } },
    { "ManifestResource", 0xFFFFFFFFu, 4, { {kULONG,"Offset"}, {kULONG,"Flags"}, {kSTRING,"Name"}, {kCT_Implementation,"Implementation"} } },
    { "NestedClass", 0, 2, { {2,"NestedClass"}, {2,"EnclosingClass"} } },
    { "GenericParam", 2, 4, { {kUSHORT,"Number"}, {kUSHORT,"Flags"}, {kCT_TypeOrMethodDef,"Owner"}, {kSTRING,"Name"} } },
    { "MethodSpec", 0xFFFFFFFFu, 2, { {kCT_MethodDefOrRef,"Method"}, {kBLOB,"Instantiation"} } },
    { "GenericParamConstraint", 0, 2, { {42,"Owner"}, {kCT_TypeDefOrRef,"Constraint"} } },
};

static inline uint16_t rd16(const uint8_t *p) { return tt_rd16_le(p); }
static inline uint32_t rd32(const uint8_t *p) { return tt_rd32_le(p); }
static inline uint64_t rd64(const uint8_t *p) { return tt_rd64_le(p); }

static bool decode_compressed_uint(const uint8_t *base, size_t size, size_t pos, uint32_t *val, size_t *consumed)
{
    if (pos >= size) return false;
    uint8_t b0 = base[pos];
    if ((b0 & 0x80u) == 0) { *val = b0; *consumed = 1; return true; }
    if ((b0 & 0xC0u) == 0x80u) {
        if (pos + 2 > size) return false;
        *val = (((uint32_t)(b0 & 0x3Fu)) << 8) | base[pos + 1];
        *consumed = 2;
        return true;
    }
    if ((b0 & 0xE0u) == 0xC0u) {
        if (pos + 4 > size) return false;
        *val = (((uint32_t)(b0 & 0x1Fu)) << 24) | ((uint32_t)base[pos + 1] << 16) |
               ((uint32_t)base[pos + 2] << 8) | base[pos + 3];
        *consumed = 4;
        return true;
    }
    return false;
}

struct ParsedMeta {
    bool valid = false;
    const uint8_t *str_heap = nullptr; size_t str_size = 0;
    const uint8_t *blob_heap = nullptr; size_t blob_size = 0;
    const uint8_t *guid_heap = nullptr; size_t guid_size = 0;
    const uint8_t *us_heap = nullptr; size_t us_size = 0;
    const char *version = nullptr; size_t version_len = 0;   /* the BSJB header's version string */
    uint8_t heap_sizes = 0;
    ULONG rows[kNumTables] = {};
    ULONG row_size[kNumTables] = {};
    const uint8_t *tbl_data[kNumTables] = {};
    ULONG col_off[kNumTables][9] = {};
    ULONG col_sz[kNumTables][9] = {};

    ULONG coded_size(ULONG ct) const
    {
        static const struct { ULONG bits; ULONG cnt; ULONG tbls[22]; } kCT[] = {
            { 2, 3,  { 2, 1, 27 } },                                                 /* TypeDefOrRef */
            { 2, 3,  { 4, 8, 23 } },                                                 /* HasConstant */
            { 5, 22, { 6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43 } }, /* HasCustomAttribute */
            { 1, 2,  { 4, 8 } },                                                     /* HasFieldMarshal */
            { 2, 3,  { 2, 6, 32 } },                                                 /* HasDeclSecurity */
            { 3, 5,  { 2, 1, 26, 6, 27 } },                                          /* MemberRefParent */
            { 1, 2,  { 20, 23 } },                                                   /* HasSemantics */
            { 1, 2,  { 6, 10 } },                                                    /* MethodDefOrRef */
            { 1, 2,  { 4, 6 } },                                                     /* MemberForwarded */
            { 2, 3,  { 38, 35, 39 } },                                               /* Implementation */
            { 3, 2,  { 6, 10 } },                                                    /* CustomAttributeType */
            { 2, 4,  { 0, 26, 35, 1 } },                                             /* ResolutionScope */
            { 1, 2,  { 2, 6 } },                                                     /* TypeOrMethodDef */
        };
        if (ct < 64 || ct > 76) return 2;
        const auto &def = kCT[ct - 64];
        ULONG limit = 1u << (16 - def.bits);
        for (ULONG i = 0; i < def.cnt; ++i)
            if (def.tbls[i] < kNumTables && rows[def.tbls[i]] >= limit) return 4;
        return 2;
    }

    bool parse(const uint8_t *img, size_t sz)
    {
        if (!img || sz < 16) return false;
        size_t md_off = 0, md_sz = sz;
        if (rd32(img) != 0x424A5342u) { /* Not raw BSJB -> parse PE + CLR header */
            tt_pe_view pe{};
            uint32_t cor_rva = 0, cor_sz = 0;
            if (!tt_pe_parse(img, sz, &pe) || !tt_pe_dir(&pe, 14u, &cor_rva, &cor_sz) || !cor_rva || cor_sz < 16u)
                return false;
            size_t cor_off = tt_pe_rva_to_off(&pe, cor_rva, 16u);
            if (cor_off == TT_PE_NO_OFF) return false;
            uint32_t meta_rva = rd32(img + cor_off + 8);
            uint32_t meta_sz  = rd32(img + cor_off + 12);
            if (!meta_rva || meta_sz < 16u) return false;
            md_off = tt_pe_rva_to_off(&pe, meta_rva, meta_sz);
            if (md_off == TT_PE_NO_OFF) return false;
            md_sz = meta_sz;
        }
        const uint8_t *md = img + md_off;
        if (md_sz < 16 || rd32(md) != 0x424A5342u) return false;
        uint32_t ver_len = rd32(md + 12);
        size_t pos = 0, aligned = 0, hdr_end = 0;
        /* checked all the way: on i386 16 + ver_len + 3 wraps (H4) */
        if (!tt::checked_add((size_t)16u, (size_t)ver_len, &pos) || !tt::checked_add(pos, (size_t)3u, &aligned)) return false;
        pos = aligned & ~size_t(3u);
        if (!tt::checked_add(pos, (size_t)4u, &hdr_end) || hdr_end > md_sz) return false;
        version = (const char *)md + 16;
        version_len = strnlen(version, ver_len);
        uint16_t nstreams = rd16(md + pos + 2);
        pos += 4u;
        const uint8_t *tbl_stream = nullptr;
        size_t tbl_stream_sz = 0;
        for (uint16_t i = 0; i < nstreams; ++i) {
            if (pos + 8u > md_sz) return false;
            uint32_t soff = rd32(md + pos);
            uint32_t ssz  = rd32(md + pos + 4);
            pos += 8u;
            size_t nstart = pos;
            while (pos < md_sz && md[pos] != 0) pos++;
            if (pos >= md_sz) return false;
            const char *sname = (const char *)(md + nstart);
            pos++;
            pos = (pos + 3u) & ~size_t(3u);
            size_t send = 0;
            if (!tt::checked_add((size_t)soff, (size_t)ssz, &send) || send > md_sz) return false;
            if (strcmp(sname, "#~") == 0 || strcmp(sname, "#-") == 0) { tbl_stream = md + soff; tbl_stream_sz = ssz; }
            else if (strcmp(sname, "#Strings") == 0) { str_heap = md + soff; str_size = ssz; }
            else if (strcmp(sname, "#Blob") == 0)    { blob_heap = md + soff; blob_size = ssz; }
            else if (strcmp(sname, "#GUID") == 0)    { guid_heap = md + soff; guid_size = ssz; }
            else if (strcmp(sname, "#US") == 0)      { us_heap = md + soff; us_size = ssz; }
        }
        if (!tbl_stream || tbl_stream_sz < 24u) return false;
        heap_sizes = tbl_stream[6];
        uint64_t valid_mask = rd64(tbl_stream + 8);
        size_t tpos = 24u;
        for (ULONG t = 0; t < 64; ++t) {
            if (valid_mask & (1ULL << t)) {
                if (tpos + 4u > tbl_stream_sz) return false;
                uint32_t rc = rd32(tbl_stream + tpos);
                tpos += 4u;
                if (t < kNumTables) rows[t] = rc;
            }
        }
        for (ULONG t = 0; t < kNumTables; ++t) {
            ULONG off = 0;
            for (ULONG c = 0; c < kSchemas[t].ncols; ++c) {
                ULONG ty = kSchemas[t].cols[c].type;
                ULONG csz = 2;
                if (ty == kULONG) csz = 4;
                else if (ty == kUSHORT) csz = 2;
                else if (ty == kBYTE) csz = 2; /* Constant.Type is 1 byte + 1 byte padding = 2 bytes in #~ */
                else if (ty == kSTRING) csz = (heap_sizes & 1u) ? 4 : 2;
                else if (ty == kGUID)   csz = (heap_sizes & 2u) ? 4 : 2;
                else if (ty == kBLOB)   csz = (heap_sizes & 4u) ? 4 : 2;
                else if (ty >= 64 && ty <= 76) csz = coded_size(ty);
                else if (ty < kNumTables) csz = (rows[ty] >= 65536u) ? 4 : 2;
                col_off[t][c] = off;
                col_sz[t][c] = (ty == kBYTE) ? 1 : csz;
                off += csz;
            }
            row_size[t] = off;
            size_t tbl_bytes = 0;
            if (!tt::checked_mul((size_t)rows[t], (size_t)row_size[t], &tbl_bytes)) return false;
            size_t tbl_end = 0;
            if (!tt::checked_add(tpos, tbl_bytes, &tbl_end) || tbl_end > tbl_stream_sz) return false;
            tbl_data[t] = rows[t] ? (tbl_stream + tpos) : nullptr;
            tpos = tbl_end;
        }
        valid = true;
        return true;
    }
};

} // namespace romd_ecma

struct MetaDataImportImpl final : IMetaDataImport2_ {
    LONG refs = 1;
    uint8_t *image = nullptr;
    size_t image_size = 0;
    std::basic_string<WCHAR> scope_name;
    GUID mvid = {};
    romd_ecma::ParsedMeta meta;

    struct TablesTearOff final : IMetaDataTables_ {
        MetaDataImportImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return outer->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetStringHeapSize(ULONG *pcb) override { if (!pcb || !tt_mem_writable(pcb, sizeof(*pcb))) return E_POINTER; *pcb = (ULONG)outer->meta.str_size; return S_OK; }
        HRESULT WINAPI GetBlobHeapSize(ULONG *pcb) override { if (!pcb || !tt_mem_writable(pcb, sizeof(*pcb))) return E_POINTER; *pcb = (ULONG)outer->meta.blob_size; return S_OK; }
        HRESULT WINAPI GetGuidHeapSize(ULONG *pcb) override { if (!pcb || !tt_mem_writable(pcb, sizeof(*pcb))) return E_POINTER; *pcb = (ULONG)outer->meta.guid_size; return S_OK; }
        HRESULT WINAPI GetUserStringHeapSize(ULONG *pcb) override { if (!pcb || !tt_mem_writable(pcb, sizeof(*pcb))) return E_POINTER; *pcb = (ULONG)outer->meta.us_size; return S_OK; }
        HRESULT WINAPI GetNumTables(ULONG *pc) override { if (!pc || !tt_mem_writable(pc, sizeof(*pc))) return E_POINTER; *pc = romd_ecma::kNumTables; return S_OK; }
        HRESULT WINAPI GetTableIndex(ULONG token, ULONG *pix) override
        {
            if (!pix || !tt_mem_writable(pix, sizeof(*pix))) return E_POINTER;
            ULONG idx = (token >> 24) & 0xFFu;
            if (idx >= romd_ecma::kNumTables) return E_INVALIDARG;
            *pix = idx;
            return S_OK;
        }
        HRESULT WINAPI GetTableInfo(ULONG ix, ULONG *pcbRow, ULONG *pcRows, ULONG *pcCols, ULONG *piKey, const char **ppName) override
        {
            if (ix >= romd_ecma::kNumTables) return E_INVALIDARG;
            if (pcbRow) { if (!tt_mem_writable(pcbRow, sizeof(*pcbRow))) return E_POINTER; *pcbRow = outer->meta.row_size[ix]; }
            if (pcRows) { if (!tt_mem_writable(pcRows, sizeof(*pcRows))) return E_POINTER; *pcRows = outer->meta.rows[ix]; }
            if (pcCols) { if (!tt_mem_writable(pcCols, sizeof(*pcCols))) return E_POINTER; *pcCols = romd_ecma::kSchemas[ix].ncols; }
            if (piKey)  { if (!tt_mem_writable(piKey, sizeof(*piKey))) return E_POINTER; *piKey = romd_ecma::kSchemas[ix].key; }
            if (ppName) { if (!tt_mem_writable(ppName, sizeof(*ppName))) return E_POINTER; *ppName = romd_ecma::kSchemas[ix].name; }
            return S_OK;
        }
        HRESULT WINAPI GetColumnInfo(ULONG ixTbl, ULONG ixCol, ULONG *poCol, ULONG *pcbCol, ULONG *pType, const char **ppName) override
        {
            if (ixTbl >= romd_ecma::kNumTables || ixCol >= romd_ecma::kSchemas[ixTbl].ncols) return E_INVALIDARG;
            if (poCol)  { if (!tt_mem_writable(poCol, sizeof(*poCol))) return E_POINTER; *poCol = outer->meta.col_off[ixTbl][ixCol]; }
            if (pcbCol) { if (!tt_mem_writable(pcbCol, sizeof(*pcbCol))) return E_POINTER; *pcbCol = outer->meta.col_sz[ixTbl][ixCol]; }
            if (pType)  { if (!tt_mem_writable(pType, sizeof(*pType))) return E_POINTER; *pType = romd_ecma::kSchemas[ixTbl].cols[ixCol].type; }
            if (ppName) { if (!tt_mem_writable(ppName, sizeof(*ppName))) return E_POINTER; *ppName = romd_ecma::kSchemas[ixTbl].cols[ixCol].name; }
            return S_OK;
        }
        HRESULT WINAPI GetCodedTokenInfo(ULONG, ULONG *pcTokens, const ULONG **ppTokens, const char **ppName) override
        {
            if (pcTokens) { if (!tt_mem_writable(pcTokens, sizeof(*pcTokens))) return E_POINTER; *pcTokens = 0; }
            if (ppTokens) { if (!tt_mem_writable(ppTokens, sizeof(*ppTokens))) return E_POINTER; *ppTokens = nullptr; }
            if (ppName) { if (!tt_mem_writable(ppName, sizeof(*ppName))) return E_POINTER; *ppName = nullptr; }
            return E_NOTIMPL;
        }
        HRESULT WINAPI GetRow(ULONG ixTbl, ULONG rid, const uint8_t **ppRow) override
        {
            if (!ppRow || !tt_mem_writable(ppRow, sizeof(*ppRow))) return E_POINTER;
            *ppRow = nullptr;
            if (ixTbl >= romd_ecma::kNumTables || rid == 0 || rid > outer->meta.rows[ixTbl] || !outer->meta.tbl_data[ixTbl])
                return E_INVALIDARG;
            *ppRow = outer->meta.tbl_data[ixTbl] + (size_t)(rid - 1) * outer->meta.row_size[ixTbl];
            return S_OK;
        }
        HRESULT WINAPI GetColumn(ULONG ixTbl, ULONG ixCol, ULONG rid, ULONG *pVal) override
        {
            if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
            *pVal = 0;
            if (ixTbl >= romd_ecma::kNumTables || ixCol >= romd_ecma::kSchemas[ixTbl].ncols ||
                rid == 0 || rid > outer->meta.rows[ixTbl] || !outer->meta.tbl_data[ixTbl])
                return E_INVALIDARG;
            const uint8_t *row = outer->meta.tbl_data[ixTbl] + (size_t)(rid - 1) * outer->meta.row_size[ixTbl];
            ULONG off = outer->meta.col_off[ixTbl][ixCol];
            ULONG csz = outer->meta.col_sz[ixTbl][ixCol];
            if (csz == 1) *pVal = row[off];
            else if (csz == 2) *pVal = romd_ecma::rd16(row + off);
            else if (csz == 4) *pVal = romd_ecma::rd32(row + off);
            else return E_INVALIDARG;
            return S_OK;
        }
        HRESULT WINAPI GetString(ULONG ix, const char **ppStr) override
        {
            if (!ppStr || !tt_mem_writable(ppStr, sizeof(*ppStr))) return E_POINTER;
            *ppStr = nullptr;
            if (!outer->meta.str_heap || ix >= outer->meta.str_size) return CLDB_E_RECORD_NOTFOUND_;
            const uint8_t *p = outer->meta.str_heap + ix;
            if (!memchr(p, 0, outer->meta.str_size - ix)) return CLDB_E_FILE_CORRUPT_;
            *ppStr = (const char *)p;
            return S_OK;
        }
        HRESULT WINAPI GetBlob(ULONG ix, ULONG *pcb, const uint8_t **ppData) override
        {
            if (!pcb || !tt_mem_writable(pcb, sizeof(*pcb)) || !ppData || !tt_mem_writable(ppData, sizeof(*ppData))) return E_POINTER;
            *pcb = 0; *ppData = nullptr;
            if (!outer->meta.blob_heap || ix >= outer->meta.blob_size) return CLDB_E_RECORD_NOTFOUND_;
            uint32_t blen = 0; size_t c = 0;
            if (!romd_ecma::decode_compressed_uint(outer->meta.blob_heap, outer->meta.blob_size, ix, &blen, &c)) return CLDB_E_FILE_CORRUPT_;
            size_t end = 0;
            if (!tt::checked_add((size_t)ix + c, (size_t)blen, &end) || end > outer->meta.blob_size) return CLDB_E_FILE_CORRUPT_;
            *pcb = blen;
            *ppData = outer->meta.blob_heap + ix + c;
            return S_OK;
        }
        HRESULT WINAPI GetGuid(ULONG ix, const GUID **ppGuid) override
        {
            if (!ppGuid || !tt_mem_writable(ppGuid, sizeof(*ppGuid))) return E_POINTER;
            *ppGuid = nullptr;
            if (!outer->meta.guid_heap || ix == 0) return E_INVALIDARG;
            size_t off = 0, end = 0;
            if (!tt::checked_mul((size_t)(ix - 1), sizeof(GUID), &off) ||
                !tt::checked_add(off, sizeof(GUID), &end) || end > outer->meta.guid_size)
                return CLDB_E_RECORD_NOTFOUND_;
            *ppGuid = (const GUID *)(outer->meta.guid_heap + off);
            return S_OK;
        }
        HRESULT WINAPI GetUserString(ULONG ix, ULONG *pcb, const uint8_t **ppData) override
        {
            if (!pcb || !tt_mem_writable(pcb, sizeof(*pcb)) || !ppData || !tt_mem_writable(ppData, sizeof(*ppData))) return E_POINTER;
            *pcb = 0; *ppData = nullptr;
            if (!outer->meta.us_heap || ix >= outer->meta.us_size) return CLDB_E_RECORD_NOTFOUND_;
            uint32_t blen = 0; size_t c = 0;
            if (!romd_ecma::decode_compressed_uint(outer->meta.us_heap, outer->meta.us_size, ix, &blen, &c)) return CLDB_E_FILE_CORRUPT_;
            size_t end = 0;
            if (!tt::checked_add((size_t)ix + c, (size_t)blen, &end) || end > outer->meta.us_size) return CLDB_E_FILE_CORRUPT_;
            *pcb = blen;
            *ppData = outer->meta.us_heap + ix + c;
            return S_OK;
        }
        HRESULT WINAPI GetNextString(ULONG ix, ULONG *pNext) override
        {
            if (!pNext || !tt_mem_writable(pNext, sizeof(*pNext))) return E_POINTER;
            *pNext = 0;
            if (!outer->meta.str_heap || ix >= outer->meta.str_size) return S_FALSE;
            const uint8_t *z = (const uint8_t *)memchr(outer->meta.str_heap + ix, 0, outer->meta.str_size - ix);
            if (!z) return S_FALSE;
            size_t nxt = (size_t)(z - outer->meta.str_heap) + 1;
            if (nxt >= outer->meta.str_size) return S_FALSE;
            *pNext = (ULONG)nxt;
            return S_OK;
        }
        HRESULT WINAPI GetNextBlob(ULONG ix, ULONG *pNext) override
        {
            if (!pNext || !tt_mem_writable(pNext, sizeof(*pNext))) return E_POINTER;
            *pNext = 0;
            if (!outer->meta.blob_heap || ix >= outer->meta.blob_size) return S_FALSE;
            uint32_t blen = 0; size_t c = 0;
            if (!romd_ecma::decode_compressed_uint(outer->meta.blob_heap, outer->meta.blob_size, ix, &blen, &c)) return S_FALSE;
            size_t nxt = 0;
            if (!tt::checked_add((size_t)ix + c, (size_t)blen, &nxt) || nxt >= outer->meta.blob_size) return S_FALSE;
            *pNext = (ULONG)nxt;
            return S_OK;
        }
        HRESULT WINAPI GetNextGuid(ULONG ix, ULONG *pNext) override
        {
            if (!pNext || !tt_mem_writable(pNext, sizeof(*pNext))) return E_POINTER;
            *pNext = 0;
            /* 1-based: index n is valid while n * 16 <= the heap's size (M2: no i386 overflow, no partial last GUID) */
            if (!outer->meta.guid_heap || ix >= outer->meta.guid_size / sizeof(GUID)) return S_FALSE;
            *pNext = ix + 1;
            return S_OK;
        }
        HRESULT WINAPI GetNextUserString(ULONG ix, ULONG *pNext) override
        {
            if (!pNext || !tt_mem_writable(pNext, sizeof(*pNext))) return E_POINTER;
            *pNext = 0;
            if (!outer->meta.us_heap || ix >= outer->meta.us_size) return S_FALSE;
            uint32_t blen = 0; size_t c = 0;
            if (!romd_ecma::decode_compressed_uint(outer->meta.us_heap, outer->meta.us_size, ix, &blen, &c)) return S_FALSE;
            size_t nxt = 0;
            if (!tt::checked_add((size_t)ix + c, (size_t)blen, &nxt) || nxt >= outer->meta.us_size) return S_FALSE;
            *pNext = (ULONG)nxt;
            return S_OK;
        }
    };
    TablesTearOff tables_;

    MetaDataImportImpl()
    {
        static const WCHAR def_name[] = { 'T','i','t','a','n','i','a','S','c','o','p','e',0 };
        scope_name = def_name;
        tables_.outer = this;
    }
    ~MetaDataImportImpl() { free(image); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(*piid))) return E_INVALIDARG;
        GUID id = *piid;
        if (id == IID_IUnknown || id == IID_IMetaDataImport_ || id == IID_IMetaDataImport2_) {
            AddRef(); *out = static_cast<IMetaDataImport2_ *>(this); return S_OK;
        }
        if (id == IID_IMetaDataTables_) {
            AddRef(); *out = static_cast<IMetaDataTables_ *>(&tables_); return S_OK;
        }
        return E_NOINTERFACE;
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
    /* IMetaDataImport2 */
    HRESULT WINAPI EnumGenericParams(void **, uint32_t, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI GetGenericParamProps(uint32_t, ULONG *, DWORD *, uint32_t *, DWORD *, WCHAR *, ULONG, ULONG *p) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetMethodSpecProps(uint32_t, uint32_t *, const uint8_t **, ULONG *p) override { if (p) *p = 0; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI EnumGenericParamConstraints(void **, uint32_t, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
    HRESULT WINAPI GetGenericParamConstraintProps(uint32_t, uint32_t *, uint32_t *) override { return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetPEKind(DWORD *pdwPEKind, DWORD *pdwMachine) override
    {
        if (pdwPEKind) { if (!tt_mem_writable(pdwPEKind, sizeof(*pdwPEKind))) return E_POINTER; *pdwPEKind = 1 /* peILonly */; }
        if (pdwMachine) { if (!tt_mem_writable(pdwMachine, sizeof(*pdwMachine))) return E_POINTER; *pdwMachine = 0x014Cu; }
        return S_OK;
    }
    HRESULT WINAPI GetVersionString(WCHAR *pwzBuf, DWORD ccBufSize, DWORD *pccBufSize) override
    {
        static const char dflt[] = "WindowsRuntime 1.4";
        const char *v = meta.version_len ? meta.version : dflt;
        DWORD need = (DWORD)(meta.version_len ? meta.version_len : sizeof dflt - 1) + 1;
        if (pccBufSize) { if (!tt_mem_writable(pccBufSize, sizeof(*pccBufSize))) return E_POINTER; *pccBufSize = need; }
        if (pwzBuf && ccBufSize > 0) {
            size_t bytes = 0;   /* on i386 ccBufSize * 2 wraps (R2-M1) */
            if (!tt::checked_mul((size_t)ccBufSize, sizeof(WCHAR), &bytes) || !tt_mem_writable(pwzBuf, bytes)) return E_POINTER;
            DWORD copy = (need <= ccBufSize) ? need - 1 : ccBufSize - 1;
            for (DWORD i = 0; i < copy; ++i) pwzBuf[i] = (WCHAR)(uint8_t)v[i];
            pwzBuf[copy] = 0;
        }
        return S_OK;
    }
    HRESULT WINAPI EnumMethodSpecs(void **, uint32_t, uint32_t *, ULONG, ULONG *c) override { if (c) *c = 0; return S_FALSE; }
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
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        if (*piid == IID_IUnknown || *piid == IID_IMetaDataDispenser_ || *piid == IID_IMetaDataDispenserEx_) {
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
        if (!m->meta.parse(buf, rd)) { m->Release(); return CLDB_E_FILE_CORRUPT_; }
        HRESULT hr = m->QueryInterface(riid, (void **)ppIUnk);
        m->Release();
        return hr;
    }
    HRESULT WINAPI OpenScopeOnMemory(const void *pData, ULONG cbData, DWORD, const GUID &riid, tt::IUnknown **ppIUnk) override
    {
        if (!ppIUnk || !tt_mem_writable(ppIUnk, sizeof(*ppIUnk))) return E_INVALIDARG;
        *ppIUnk = nullptr;
        if (!pData) return E_FAIL;
        if (!cbData) return CLDB_E_NO_DATA_;
        if ((size_t)cbData > ROMD_MAX_SCOPE_BYTES) return CLDB_E_FILE_CORRUPT_;
        if (!tt_mem_readable(pData, (size_t)cbData)) return E_POINTER;
        uint8_t *buf = (uint8_t *)malloc((size_t)cbData);
        if (!buf) return E_OUTOFMEMORY;
        memcpy(buf, pData, (size_t)cbData);
        MetaDataImportImpl *m = new (std::nothrow) MetaDataImportImpl();
        if (!m) { free(buf); return E_OUTOFMEMORY; }
        m->image = buf;
        m->image_size = (size_t)cbData;
        if (!m->meta.parse(buf, (size_t)cbData)) { m->Release(); return CLDB_E_FILE_CORRUPT_; }
        HRESULT hr = m->QueryInterface(riid, (void **)ppIUnk);
        m->Release();
        return hr;
    }
    HRESULT WINAPI SetOption(const GUID &optionid, const VARIANT *value) override
    {
        const GUID *popt = tt_refiid_ptr(optionid);
        if (!popt || !tt_mem_readable(popt, sizeof(GUID)) || !value) return E_INVALIDARG;
        GUID opt_id = *popt;
        RoOptSlot *ns = new (std::nothrow) RoOptSlot();
        if (!ns) return E_OUTOFMEMORY;
        HRESULT hr = tt_VariantCopy(&ns->val, value);
        if (hr < 0) { ns->release(); return hr; }
        RoOptSlot *old = nullptr;
        {
            tt::ScopedLock l(lock);
            bool found = false;
            for (auto &kv : options) {
                if (kv.first == opt_id) {
                    old = kv.second;
                    kv.second = ns;
                    found = true;
                    break;
                }
            }
            if (!found) options.push_back({ opt_id, ns });
        }
        if (old) old->release();
        return S_OK;
    }
    HRESULT WINAPI GetOption(const GUID &optionid, VARIANT *pvalue) override
    {
        const GUID *popt = tt_refiid_ptr(optionid);
        if (!popt || !tt_mem_readable(popt, sizeof(GUID)) || !pvalue) return E_INVALIDARG;
        GUID opt_id = *popt;
        tt_VariantInit(pvalue);
        RoOptSlot *slot = nullptr;
        {
            tt::ScopedLock l(lock);
            for (const auto &kv : options) {
                if (kv.first == opt_id) {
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

/* ================================================================== Isolated Export Tables (10 DLLs, 110 exports) */

TT_EXPORTS("olecli32", olecli32,
    { "WEP", (void *)tt_olecli_WEP },
    { "OleCreate", (void *)tt_olecli_OleCreate },
    { "OleCreateFromFile", (void *)tt_olecli_OleCreateFromFile },
    { "OleLoadFromStream", (void *)tt_olecli_OleLoadFromStream },
    { "OleSaveToStream", (void *)tt_olecli_OleSaveToStream },
    TT_X(OleActivate), TT_X(OleClone), TT_X(OleClose), TT_X(OleCopyFromLink),
    TT_X(OleCopyToClipboard), TT_X(OleCreateFromClip), TT_X(OleCreateFromTemplate),
    TT_X(OleCreateInvisible), TT_X(OleCreateLinkFromClip), TT_X(OleCreateLinkFromFile),
    TT_X(OleDelete), TT_X(OleDraw), TT_X(OleEnumFormats), TT_X(OleEnumObjects),
    TT_X(OleEqual), TT_X(OleExecute), TT_X(OleGetData), TT_X(OleGetLinkUpdateOptions),
    TT_X(OleIsDcMeta), TT_X(OleLockServer), TT_X(OleObjectConvert), TT_X(OleQueryBounds),
    TT_X(OleQueryClientVersion), TT_X(OleQueryCreateFromClip), TT_X(OleQueryLinkFromClip),
    TT_X(OleQueryName), TT_X(OleQueryOpen), TT_X(OleQueryOutOfDate), TT_X(OleQueryProtocol),
    TT_X(OleQueryReleaseError), TT_X(OleQueryReleaseMethod), TT_X(OleQueryReleaseStatus),
    TT_X(OleQuerySize), TT_X(OleQueryType), TT_X(OleReconnect), TT_X(OleRegisterClientDoc),
    TT_X(OleRelease), TT_X(OleRename), TT_X(OleRenameClientDoc), TT_X(OleRequestData),
    TT_X(OleRevertClientDoc), TT_X(OleRevokeClientDoc), TT_X(OleSavedClientDoc),
    TT_X(OleSetBounds), TT_X(OleSetColorScheme), TT_X(OleSetData), TT_X(OleSetHostNames),
    TT_X(OleSetLinkUpdateOptions), TT_X(OleSetTargetDevice), TT_X(OleUnlockServer),
    TT_X(OleUpdate))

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
    { "WEP", (void *)tt_olesvr_WEP },
    TT_X(OleBlockServer), TT_X(OleQueryServerVersion), TT_X(OleRegisterServer),
    TT_X(OleRegisterServerDoc), TT_X(OleRenameServerDoc), TT_X(OleRevertServerDoc),
    TT_X(OleRevokeObject), TT_X(OleRevokeServer), TT_X(OleRevokeServerDoc),
    TT_X(OleSavedServerDoc), TT_X(OleUnblockServer))

TT_EXPORTS("wintypes", wintypes,
    TT_X(RoCreateNonAgilePropertySet), TT_X(RoCreatePropertySetSerializer),
    TT_X(RoGetBufferMarshaler), TT_X(RoGetMetaDataFile),
    TT_X(RoIsApiContractMajorVersionPresent), TT_X(RoIsApiContractPresent),
    TT_X(RoParseTypeName), TT_X(RoResolveNamespace))

static WINAPI HRESULT tt_olepro_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    /* Win11 26100 SysWOW64 olepro32!DllGetClassObject returns E_UNEXPECTED (0x8000FFFF). */
    return (HRESULT)0x8000FFFF;
}
static WINAPI HRESULT tt_olepro_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_olepro_DllRegisterServer(void) { return S_OK; }

static WINAPI HRESULT tt_actxprxy_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    return (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
}
static WINAPI HRESULT tt_actxprxy_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_actxprxy_DllRegisterServer(void) { return S_OK; }

TT_EXPORTS("olepro32", olepro32,
    { "DllCanUnloadNow", (void *)tt_olepro_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_olepro_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_olepro_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_olepro_DllRegisterServer },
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
    { "DllCanUnloadNow", (void *)tt_actxprxy_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_actxprxy_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_actxprxy_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_actxprxy_DllRegisterServer },
    TT_X(GetProxyDllInfo))

TT_EXPORTS("dispex", dispex,
    { "DllCanUnloadNow", (void *)tt_actxprxy_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_actxprxy_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_actxprxy_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_actxprxy_DllRegisterServer })

TT_EXPORTS("mtxdm", mtxdm,
    TT_X(GetDispenserManager))

TT_EXPORTS("rometadata", rometadata,
    TT_X(MetaDataGetDispenser))
