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
#include "oaidl.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/call_refs.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/sysv_lock.h"
#include "util/unwind_undo.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/pe_view.h"
#include "util/try_alloc.h"
#include "winrt.h"
#include "util/com_cold.h"
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <wctype.h>
#include <map>
#include <memory>
#include <new>
#include <set>
#include <unordered_map>
#include <unordered_set>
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
    virtual HRESULT WINAPI GetEventProps(uint32_t ev, uint32_t *pClass, WCHAR *szEvent, ULONG cchEvent, ULONG *pchEvent,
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
    virtual HRESULT WINAPI GetPropertyProps(uint32_t prop, uint32_t *pClass, WCHAR *szProperty, ULONG cchProperty, ULONG *pchProperty,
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

struct ASSEMBLYMETADATA_ {
    uint16_t usMajorVersion;
    uint16_t usMinorVersion;
    uint16_t usBuildNumber;
    uint16_t usRevisionNumber;
    WCHAR *szLocale;
    ULONG cbLocale;
    ULONG *rProcessor;
    ULONG ulProcessor;
    void *rOS;
    ULONG ulOS;
};

struct IMetaDataAssemblyImport_ : tt::IUnknown {
    virtual HRESULT WINAPI GetAssemblyProps(uint32_t mda, const void **ppbPublicKey, ULONG *pcbPublicKey, ULONG *pulHashAlgId,
                                            WCHAR *szName, ULONG cchName, ULONG *pchName, ASSEMBLYMETADATA_ *pMetaData, DWORD *pdwAssemblyFlags) = 0;
    virtual HRESULT WINAPI GetAssemblyRefProps(uint32_t mdar, const void **ppbPublicKeyOrToken, ULONG *pcbPublicKeyOrToken,
                                               WCHAR *szName, ULONG cchName, ULONG *pchName, ASSEMBLYMETADATA_ *pMetaData,
                                               const void **ppbHashValue, ULONG *pcbHashValue, DWORD *pdwAssemblyRefFlags) = 0;
    virtual HRESULT WINAPI GetFileProps(uint32_t mdf, WCHAR *szName, ULONG cchName, ULONG *pchName,
                                        const void **ppbHashValue, ULONG *pcbHashValue, DWORD *pdwFileFlags) = 0;
    virtual HRESULT WINAPI GetExportedTypeProps(uint32_t mdct, WCHAR *szName, ULONG cchName, ULONG *pchName,
                                                uint32_t *ptkImplementation, uint32_t *ptkTypeDef, DWORD *pdwExportedTypeFlags) = 0;
    virtual HRESULT WINAPI GetManifestResourceProps(uint32_t mdmr, WCHAR *szName, ULONG cchName, ULONG *pchName,
                                                    uint32_t *ptkImplementation, DWORD *pdwOffset, DWORD *pdwResourceFlags) = 0;
    virtual HRESULT WINAPI EnumAssemblyRefs(void **phEnum, uint32_t *rAssemblyRefs, ULONG cMax, ULONG *pcTokens) = 0;
    virtual HRESULT WINAPI EnumFiles(void **phEnum, uint32_t *rFiles, ULONG cMax, ULONG *pcTokens) = 0;
    virtual HRESULT WINAPI EnumExportedTypes(void **phEnum, uint32_t *rExportedTypes, ULONG cMax, ULONG *pcTokens) = 0;
    virtual HRESULT WINAPI EnumManifestResources(void **phEnum, uint32_t *rManifestResources, ULONG cMax, ULONG *pcTokens) = 0;
    virtual HRESULT WINAPI GetAssemblyFromScope(uint32_t *ptkAssembly) = 0;
    virtual HRESULT WINAPI FindExportedTypeByName(const WCHAR *szName, uint32_t mdtExportedType, uint32_t *ptkExportedType) = 0;
    virtual HRESULT WINAPI FindManifestResourceByName(const WCHAR *szName, uint32_t *ptkManifestResource) = 0;
    virtual void WINAPI CloseEnum(void *hEnum) = 0;
    virtual HRESULT WINAPI FindAssembliesByName(const WCHAR *szAppBase, const WCHAR *szPrivateBin, const WCHAR *szAssemblyName,
                                                tt::IUnknown **ppIUnk, ULONG cMax, ULONG *pcAssemblies) = 0;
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

struct IAsmCache_md_ : tt::IUnknown {
    virtual HRESULT WINAPI UninstallAssembly(DWORD, const WCHAR *, const void *, ULONG *) = 0;
    virtual HRESULT WINAPI QueryAssemblyInfo(DWORD, const WCHAR *, void *) = 0;
};
struct ASM_INFO_md_ {
    ULONG cb;
    DWORD flags;
    alignas(8) uint64_t kb;
    WCHAR *buf;
    ULONG cch;
};
static_assert(sizeof(ASM_INFO_md_) == (TT_64 ? 32 : 24));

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
using tt_com_sat::ASSEMBLYMETADATA_;
using tt_com_sat::IMetaDataAssemblyImport_;
using tt_com_sat::IMetaDataDispenserEx_;
using tt_com_sat::IMarshal_wt_;
using tt_com_sat::IMapView_PropertySet_wt_;
using tt_com_sat::IMap_PropertySet_wt_;
using tt_com_sat::IPropertySetSerializer_wt_;

namespace {

#define SAT_API(dll, name, ...) ((__VA_ARGS__)({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); }))
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

static inline __attribute__((always_inline)) bool sat_poke_u8(uint8_t *dst, uint8_t v)
{
    uintptr_t a = reinterpret_cast<uintptr_t>(dst);
    return a != 0 && tt_probe_poke_u8(dst, v);
}
template <typename T>
static inline __attribute__((always_inline)) bool sat_poke_cptr(const T **dst, const void *val)
{
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(const_cast<T **>(dst)), const_cast<void *>(val));
}
template <typename T>
static inline __attribute__((always_inline)) bool sat_clear_cptr(const T **dst)
{
    return tt::com_clear(const_cast<T **>(dst));
}
static inline __attribute__((always_inline)) HRESULT sat_publish_hstring(HSTRING *out, const char16_t *s)
{
    if (!tt::com_clear(out)) return E_POINTER;
    HSTRING h = nullptr;
    HRESULT hr = tt_hstring_create(s, &h);
    if (hr < 0) return hr;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), h)) {
        if (h) tt_hstring_delete(h);
        return E_POINTER;
    }
    return S_OK;
}

void *sat_cotask_alloc(size_t n) { return tt_CoTaskMemAlloc(n); }
void sat_cotask_free(void *p) { if (p) tt_CoTaskMemFree(p); }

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
    uint64_t gen = 0;
    std::map<UINT, HANDLE> formats;
};

static pthread_mutex_t g_olecli_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<LONG_PTR, OleClientDoc> g_olecli_docs;
static std::unordered_set<OleCliObj *> g_olecli_objs;
static std::unordered_map<LONG_PTR, OleCliObj *> g_olecli_srv_locks;
static LONG_PTR g_olecli_next_lh = 1000;
static uint64_t g_olecli_gen = 0;

static LONG olecli_publish_obj(OleCliObj *obj, LONG_PTR lhDoc, void **ppObj)
{
    uint64_t my_gen = 0;
    {
        tt::SysvScopedLock l(g_olecli_lock);
        if (g_olecli_docs.find(lhDoc) == g_olecli_docs.end()) {
            l.unlock();
            delete obj;
            return OLE_ERROR_HANDLE;
        }
        if (!tt::try_hash_insert_probe(g_olecli_objs)) {
            l.unlock();
            delete obj;
            return OLE_ERROR_MEMORY;
        }
        my_gen = ++g_olecli_gen;
        obj->gen = my_gen;
        g_olecli_objs.insert(obj);
    }
    if (!tt::com_poke_ptr_ms(ppObj, obj)) {
        bool owned = false;
        {
            tt::SysvScopedLock l(g_olecli_lock);
            auto it = g_olecli_objs.find(obj);
            if (it != g_olecli_objs.end() && (*it)->gen == my_gen) {
                g_olecli_objs.erase(it);
                owned = true;
            }
        }
        if (owned) delete obj;
        return OLE_ERROR_OBJECT;
    }
    return OLE_OK;
}
static LONG olecli_poke_registered_obj(OleCliObj *obj, uint64_t my_gen, void **ppObj)
{
    if (!tt::com_poke_ptr_ms(ppObj, obj)) {
        bool owned = false;
        {
            tt::SysvScopedLock l(g_olecli_lock);
            auto it = g_olecli_objs.find(obj);
            if (it != g_olecli_objs.end() && (*it)->gen == my_gen) {
                g_olecli_objs.erase(it);
                owned = true;
            }
        }
        if (owned) delete obj;
        return OLE_ERROR_OBJECT;
    }
    return OLE_OK;
}

static bool olecli_read_cstr(const char *p, std::string &out)
{
    return tt_peek_guest_astr(p, out);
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
    if (!tt::com_clear(ppObj)) return OLE_ERROR_OBJECT;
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
    return olecli_publish_obj(obj, lhDoc, ppObj);
}

static WINAPI LONG tt_olecli_OleCreateFromFile(const char *pszProtocol, void *pClient, const char *pszClass,
                                               const char *pszFile, LONG_PTR lhDoc, const char *pszObjName,
                                               void **ppObj, LONG renderopt, UINT cfFormat)
{
    (void)pClient; (void)renderopt; (void)cfFormat;
    if (!tt::com_clear(ppObj)) return OLE_ERROR_OBJECT;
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
    return olecli_publish_obj(obj, lhDoc, ppObj);
}

/* OLE 1.0 OleLoadFromStream(LPOLESTREAM, LPCSTR, LPOLECLIENT, LHCLIENTDOC, LPCSTR, LPOLEOBJECT *) */
static WINAPI LONG tt_olecli_OleLoadFromStream(void *lpStream, const char *lpszProtocol, void *lpClient,
                                               LONG_PTR lhClientDoc, const char *lpszObjName, void **ppObj)
{
    (void)lpClient;
    if (!tt::com_clear(ppObj)) return OLE_ERROR_OBJECT;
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
    return olecli_publish_obj(obj, lhClientDoc, ppObj);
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
        tt::SysvScopedLock l(g_olecli_lock);
        if (!tt::try_hash_insert_probe(g_olecli_docs)) return OLE_ERROR_MEMORY;
        lh = ++g_olecli_next_lh;
        g_olecli_docs[lh] = OleClientDoc{ lh, std::move(cls), std::move(doc), false };
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(plhDoc), reinterpret_cast<void *>(lh))) {
        tt::SysvScopedLock l(g_olecli_lock);
        g_olecli_docs.erase(lh);
        return OLE_ERROR_NAME;
    }
    return OLE_OK;
}

static WINAPI LONG tt_OleRenameClientDoc(LONG_PTR lhDoc, const char *pszNewName)
{
    std::string name;
    if (!olecli_read_cstr(pszNewName, name)) return OLE_ERROR_NAME;
    tt::SysvScopedLock l(g_olecli_lock);
    auto it = g_olecli_docs.find(lhDoc);
    if (it == g_olecli_docs.end()) return OLE_ERROR_HANDLE;
    it->second.name = std::move(name);
    return OLE_OK;
}

static WINAPI LONG tt_OleRevokeClientDoc(LONG_PTR lhDoc)
{
    bool first = true;
    for (;;) {
        OleCliObj *batch[32];
        size_t n = 0;
        {
            tt::SysvScopedLock l(g_olecli_lock);
            if (first) {
                auto it = g_olecli_docs.find(lhDoc);
                if (it == g_olecli_docs.end()) return OLE_ERROR_HANDLE;
                g_olecli_docs.erase(it);
                for (auto lit = g_olecli_srv_locks.begin(); lit != g_olecli_srv_locks.end();) {
                    if (!lit->second || lit->second->lh_doc == lhDoc) lit = g_olecli_srv_locks.erase(lit);
                    else ++lit;
                }
                first = false;
            }
            for (auto oit = g_olecli_objs.begin(); oit != g_olecli_objs.end() && n < 32;) {
                if ((*oit)->lh_doc == lhDoc) {
                    batch[n++] = *oit;
                    oit = g_olecli_objs.erase(oit);
                } else {
                    ++oit;
                }
            }
        }
        for (size_t i = 0; i < n; ++i) delete batch[i];
        if (n < 32) break;
    }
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
    auto got = SAT_API("gdi32", "GetObjectType", DWORD (WINAPI *)(HANDLE));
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
        auto iscfa = SAT_API("user32", "IsClipboardFormatAvailable", BOOL (WINAPI *)(UINT));
        if (iscfa && iscfa(cfFormat)) return OLE_OK;
        return OLE_ERROR_FORMAT;
    }
    auto ccf = SAT_API("user32", "CountClipboardFormats", int (WINAPI *)(void));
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
        tt::SysvScopedLock l(g_olecli_lock);
        if (g_olecli_docs.find(lhDoc) == g_olecli_docs.end()) return OLE_ERROR_HANDLE;
    }
    if (!tt::com_clear(ppObj)) return OLE_ERROR_OBJECT;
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
    return olecli_publish_obj(obj, lhDoc, ppObj);
}

static WINAPI LONG tt_OleCreateLinkFromClip(const char *pszProtocol, void *pClient, LONG_PTR lhDoc,
                                            const char *pszObjName, void **ppObj, LONG renderopt, ULONG cfFormat)
{
    (void)pClient;
    {
        tt::SysvScopedLock l(g_olecli_lock);
        if (g_olecli_docs.find(lhDoc) == g_olecli_docs.end()) return OLE_ERROR_HANDLE;
    }
    if (!tt::com_clear(ppObj)) return OLE_ERROR_OBJECT;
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
    return olecli_publish_obj(obj, lhDoc, ppObj);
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
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(plType), static_cast<uint32_t>(type)) ? OLE_OK : OLE_ERROR_OBJECT;
}

static WINAPI LONG tt_OleSetHostNames(void *pObj, const char *pszClient, const char *pszClientObj)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    std::string app, doc;
    if (pszClient && !olecli_read_cstr(pszClient, app)) return OLE_ERROR_NAME;
    if (pszClientObj && !olecli_read_cstr(pszClientObj, doc)) return OLE_ERROR_NAME;
    tt::SysvScopedLock l(g_olecli_lock);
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
        tt::SysvScopedLock l(g_olecli_lock);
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

static WINAPI LONG TT_NOSP tt_OleEnumObjects(LONG_PTR lhDoc, void **ppObj)
{
    void *cur = nullptr;
    if (!ppObj || !tt_mem_writable(ppObj, sizeof(*ppObj)) || !tt_peek_copy(&cur, ppObj, sizeof(cur))) return OLE_ERROR_OBJECT;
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
    return tt::com_poke_ptr_ms(ppObj, next) ? OLE_OK : OLE_ERROR_OBJECT;
}

static OleCliObj *olecli_clone_obj_locked(const OleCliObj &src, bool skip_name)
{
    OleCliObj *dst = new (std::nothrow) OleCliObj();
    if (!dst) return nullptr;
    auto copy_str = [](std::string &out, const std::string &in) -> bool {
        if (!tt::try_str_reserve(out, in.size())) return false;
        out.assign(in);
        return true;
    };
    dst->lpvtbl = src.lpvtbl;
    dst->type = src.type;
    dst->lh_doc = src.lh_doc;
    dst->bounds = src.bounds;
    dst->has_bounds = src.has_bounds;
    dst->is_open = src.is_open;
    dst->out_of_date = src.out_of_date;
    dst->link_update_opt = src.link_update_opt;
    dst->target_dev = src.target_dev;
    dst->last_error = src.last_error;
    dst->last_method = src.last_method;
    dst->last_verb = src.last_verb;
    dst->gen = src.gen;
    if (!copy_str(dst->cls, src.cls) ||
        (!skip_name && !copy_str(dst->name, src.name)) ||
        !copy_str(dst->host_app, src.host_app) ||
        !copy_str(dst->host_doc, src.host_doc) ||
        !copy_str(dst->source_file, src.source_file) ||
        !copy_str(dst->source_item, src.source_item)) {
        delete dst;
        return nullptr;
    }
    for (const auto &kv : src.formats) {
        if (!tt::try_alloc_probe(sizeof(std::pair<const UINT, HANDLE>) + 64u)) {
            delete dst;
            return nullptr;
        }
        dst->formats.emplace(kv.first, kv.second);
    }
    return dst;
}

static WINAPI LONG tt_OleClone(void *pObj, void *pClient, LONG_PTR lhDoc, const char *pszObjName, void **ppObj)
{
    (void)pClient;
    if (!tt::com_clear(ppObj)) return OLE_ERROR_OBJECT;
    if (!pObj) return OLE_ERROR_OBJECT;
    std::string new_name;
    if (pszObjName && !olecli_read_cstr(pszObjName, new_name)) return OLE_ERROR_NAME;
    OleCliObj *copy = nullptr;
    uint64_t my_gen = 0;
    {
        tt::SysvScopedLock l(g_olecli_lock);
        if (g_olecli_docs.find(lhDoc) == g_olecli_docs.end()) return OLE_ERROR_HANDLE;
        auto it = g_olecli_objs.find((OleCliObj *)pObj);
        if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
        copy = olecli_clone_obj_locked(**it, pszObjName != nullptr);
        if (!copy) return OLE_ERROR_MEMORY;
        if (!tt::try_hash_insert_probe(g_olecli_objs)) { delete copy; return OLE_ERROR_MEMORY; }
        copy->lpvtbl = &g_olecli_vtbl;
        copy->lh_doc = lhDoc;
        if (pszObjName) copy->name = std::move(new_name);
        my_gen = ++g_olecli_gen;
        copy->gen = my_gen;
        g_olecli_objs.insert(copy);
    }
    return olecli_poke_registered_obj(copy, my_gen, ppObj);
}

static WINAPI LONG tt_OleCopyFromLink(void *pObj, const char *pszProtocol, void *pClient,
                                      LONG_PTR lhDoc, const char *pszObjName, void **ppObj)
{
    (void)pClient;
    if (!tt::com_clear(ppObj)) return OLE_ERROR_OBJECT;
    std::string proto, name;
    if (!olecli_read_cstr(pszProtocol, proto) || proto.empty()) return OLE_ERROR_PROTOCOL;
    if (pszObjName && !olecli_read_cstr(pszObjName, name)) return OLE_ERROR_NAME;
    if (!pObj) return OLE_ERROR_OBJECT;
    OleCliObj *copy = nullptr;
    uint64_t my_gen = 0;
    {
        tt::SysvScopedLock l(g_olecli_lock);
        if (g_olecli_docs.find(lhDoc) == g_olecli_docs.end()) return OLE_ERROR_HANDLE;
        auto it = g_olecli_objs.find((OleCliObj *)pObj);
        if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
        if ((*it)->type != OT_LINK) return OLE_ERROR_NOT_LINK;
        copy = olecli_clone_obj_locked(**it, pszObjName != nullptr);
        if (!copy) return OLE_ERROR_MEMORY;
        if (!tt::try_hash_insert_probe(g_olecli_objs)) { delete copy; return OLE_ERROR_MEMORY; }
        copy->lpvtbl = &g_olecli_vtbl;
        copy->type = OT_EMBEDDED;
        copy->lh_doc = lhDoc;
        if (pszObjName) copy->name = std::move(name);
        my_gen = ++g_olecli_gen;
        copy->gen = my_gen;
        g_olecli_objs.insert(copy);
    }
    return olecli_poke_registered_obj(copy, my_gen, ppObj);
}

static WINAPI LONG tt_OleEqual(void *pObj1, void *pObj2)
{
    if (!pObj1 || !pObj2) return OLE_ERROR_OBJECT;
    tt::SysvScopedLock l(g_olecli_lock);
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

static WINAPI LONG TT_NOSP tt_OleSetBounds(void *pObj, const RECT_ *prc)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    RECT_ rc = {};
    if (!prc || !tt_probe_peek_copy(&rc, prc, sizeof rc)) return OLE_ERROR_GENERIC;
    tt::ScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    if ((*it)->type == OT_STATIC) return OLE_ERROR_STATIC;
    (*it)->bounds = rc;
    (*it)->has_bounds = true;
    return OLE_OK;
}

static WINAPI LONG TT_NOSP tt_OleQueryBounds(void *pObj, RECT_ *prc)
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
    return tt_poke_copy(prc, &rc, sizeof(RECT_)) ? OLE_OK : OLE_ERROR_GENERIC;
}

static WINAPI LONG tt_OleDraw(void *pObj, HANDLE hdc, const RECT_ *prcBounds, const RECT_ *prcWBounds, HANDLE hdcFormat)
{
    (void)hdcFormat;
    if (!pObj) return OLE_ERROR_OBJECT;
    if (prcBounds && !tt_mem_readable(prcBounds, sizeof(RECT_))) return OLE_ERROR_GENERIC;
    if (prcWBounds && !tt_mem_readable(prcWBounds, sizeof(RECT_))) return OLE_ERROR_GENERIC;
    if (!hdc) return OLE_ERROR_HANDLE;
    auto got = SAT_API("gdi32", "GetObjectType", DWORD (WINAPI *)(HANDLE));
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
    return tt::com_poke_u32_ms(pOpt, opt) ? OLE_OK : OLE_ERROR_OPTION;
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
    if (!tt::com_clear(phData)) return OLE_ERROR_GENERIC;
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
    return tt::com_poke_ptr_ms(phData, data) ? OLE_OK : OLE_ERROR_GENERIC;
}

static WINAPI LONG tt_OleSetData(void *pObj, UINT cfFormat, HANDLE hData)
{
    if (!pObj) return OLE_ERROR_OBJECT;
    if (cfFormat == 0) return OLE_ERROR_FORMAT;
    tt::SysvScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    auto &fmts = (*it)->formats;
    auto fit = fmts.find(cfFormat);
    if (fit != fmts.end()) {
        fit->second = hData;
    } else {
        if (!tt::try_alloc_probe(sizeof(std::remove_reference_t<decltype(fmts)>::value_type) + sizeof(void *) * 4u + 64u))
            return OLE_ERROR_MEMORY;
        fmts.emplace(cfFormat, hData);
    }
    return OLE_OK;
}

static WINAPI void *tt_OleQueryProtocol(void *pObj, const char *pszProtocol)
{
    if (!pObj) return nullptr;
    std::string proto;
    if (!olecli_read_cstr(pszProtocol, proto)) return nullptr;
    tt::SysvScopedLock l(g_olecli_lock);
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
    if (!tt::com_clear(ppObj)) return OLE_ERROR_OBJECT;
    std::string proto, name;
    if (!olecli_read_cstr(pszProtocol, proto) || proto.empty()) return OLE_ERROR_PROTOCOL;
    if (pszObjName && !olecli_read_cstr(pszObjName, name)) return OLE_ERROR_NAME;
    if (!pObj) return OLE_ERROR_OBJECT;
    OleCliObj *conv = nullptr;
    uint64_t my_gen = 0;
    {
        tt::SysvScopedLock l(g_olecli_lock);
        if (g_olecli_docs.find(lhDoc) == g_olecli_docs.end()) return OLE_ERROR_HANDLE;
        auto it = g_olecli_objs.find((OleCliObj *)pObj);
        if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
        conv = olecli_clone_obj_locked(**it, pszObjName != nullptr);
        if (!conv) return OLE_ERROR_MEMORY;
        if (!tt::try_hash_insert_probe(g_olecli_objs)) { delete conv; return OLE_ERROR_MEMORY; }
        conv->lpvtbl = &g_olecli_vtbl;
        conv->type = !strcasecmp(proto.c_str(), "Static") ? OT_STATIC : OT_EMBEDDED;
        conv->lh_doc = lhDoc;
        if (pszObjName) conv->name = std::move(name);
        my_gen = ++g_olecli_gen;
        conv->gen = my_gen;
        g_olecli_objs.insert(conv);
    }
    return olecli_poke_registered_obj(conv, my_gen, ppObj);
}

static WINAPI LONG tt_OleCreateFromTemplate(const char *pszProtocol, void *pClient, const char *pszTemplate,
                                            LONG_PTR lhDoc, const char *pszObjName, void **ppObj,
                                            LONG renderopt, UINT cfFormat)
{
    (void)pClient; (void)renderopt; (void)cfFormat;
    if (!tt::com_clear(ppObj)) return OLE_ERROR_OBJECT;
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
    return olecli_publish_obj(obj, lhDoc, ppObj);
}

static WINAPI LONG tt_OleCreateLinkFromFile(const char *pszProtocol, void *pClient, const char *pszClass,
                                            const char *pszFile, const char *pszItem, LONG_PTR lhDoc,
                                            const char *pszObjName, void **ppObj, LONG renderopt, UINT cfFormat)
{
    (void)pClient; (void)renderopt; (void)cfFormat;
    if (!tt::com_clear(ppObj)) return OLE_ERROR_OBJECT;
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
    return olecli_publish_obj(obj, lhDoc, ppObj);
}

static WINAPI LONG tt_OleCreateInvisible(const char *pszProtocol, void *pClient, const char *pszClass,
                                         LONG_PTR lhDoc, const char *pszObjName, void **ppObj,
                                         LONG renderopt, UINT cfFormat, BOOL fActivate)
{
    (void)pClient; (void)renderopt; (void)cfFormat;
    if (!tt::com_clear(ppObj)) return OLE_ERROR_OBJECT;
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
    return olecli_publish_obj(obj, lhDoc, ppObj);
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
    tt::SysvScopedLock l(g_olecli_lock);
    auto it = g_olecli_objs.find((OleCliObj *)pObj);
    if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
    (*it)->name = std::move(name);
    return OLE_OK;
}

static WINAPI LONG tt_OleQueryName(void *pObj, char *lpBuf, UINT *lpcbBuf)
{
    UINT cur = 0;
    if (!lpcbBuf || !tt_mem_writable(lpcbBuf, sizeof(*lpcbBuf)) || !tt_peek_copy(&cur, lpcbBuf, sizeof(cur))) return OLE_ERROR_OBJECT;
    if (!pObj) return OLE_ERROR_OBJECT;
    std::string name;
    {
        tt::SysvScopedLock l(g_olecli_lock);
        auto it = g_olecli_objs.find((OleCliObj *)pObj);
        if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
        name = (*it)->name;
    }
    size_t need = name.size() + 1;
    if (!lpBuf || cur < need) {
        (void)tt::com_poke_u32_ms(lpcbBuf, (UINT)need);
        return OLE_ERROR_MEMORY;
    }
    if (!tt_poke_copy(lpBuf, name.c_str(), need)) return OLE_ERROR_MEMORY;
    return tt::com_poke_u32_ms(lpcbBuf, (UINT)need) ? OLE_OK : OLE_ERROR_OBJECT;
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
    if (!tt::com_clear(reinterpret_cast<void **>(plhSrvr))) return OLE_ERROR_OBJECT;
    if (!pObj) return OLE_ERROR_OBJECT;
    LONG_PTR lh = 0;
    {
        tt::SysvScopedLock l(g_olecli_lock);
        auto it = g_olecli_objs.find((OleCliObj *)pObj);
        if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
        if ((*it)->type == OT_STATIC) return OLE_ERROR_STATIC;
        if (!tt::try_hash_insert_probe(g_olecli_srv_locks)) return OLE_ERROR_MEMORY;
        lh = ++g_olecli_next_lh;
        g_olecli_srv_locks[lh] = *it;
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(plhSrvr), reinterpret_cast<void *>(lh))) {
        tt::SysvScopedLock l(g_olecli_lock);
        g_olecli_srv_locks.erase(lh);
        return OLE_ERROR_OBJECT;
    }
    return OLE_OK;
}

static WINAPI LONG tt_OleUnlockServer(LONG_PTR lhSrvr)
{
    tt::SysvScopedLock l(g_olecli_lock);
    auto it = g_olecli_srv_locks.find(lhSrvr);
    if (it == g_olecli_srv_locks.end()) return OLE_ERROR_HANDLE;
    g_olecli_srv_locks.erase(it);
    return OLE_OK;
}

static WINAPI LONG tt_OleQuerySize(void *pObj, DWORD *pdwSize)
{
    if (!tt::com_poke_u32_ms(pdwSize, 0u)) return OLE_ERROR_OBJECT;
    if (!pObj) return OLE_ERROR_OBJECT;
    DWORD sz = 0;
    {
        tt::ScopedLock l(g_olecli_lock);
        auto it = g_olecli_objs.find((OleCliObj *)pObj);
        if (it == g_olecli_objs.end()) return OLE_ERROR_OBJECT;
        sz = (DWORD)(sizeof(OleCliObj) + (*it)->name.size() + (*it)->cls.size() + (*it)->formats.size() * 16);
    }
    return tt::com_poke_u32_ms(pdwSize, sz) ? OLE_OK : OLE_ERROR_OBJECT;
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
    auto fn = SAT_API("ole32", "CreateILockBytesOnHGlobal", HRESULT (WINAPI *)(HANDLE, BOOL, void **));
    return fn ? fn(hg, del, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_GetHGlobalFromILockBytes(void *lb, HANDLE *out)
{
    auto fn = SAT_API("ole32", "GetHGlobalFromILockBytes", HRESULT (WINAPI *)(void *, HANDLE *));
    return fn ? fn(lb, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_FmtIdToPropStgName(const GUID *fmtid, WCHAR *name)
{
    auto fn = SAT_API("ole32", "FmtIdToPropStgName", HRESULT (WINAPI *)(const GUID *, WCHAR *));
    return fn ? fn(fmtid, name) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_PropStgNameToFmtId(const WCHAR *name, GUID *fmtid)
{
    auto fn = SAT_API("ole32", "PropStgNameToFmtId", HRESULT (WINAPI *)(const WCHAR *, GUID *));
    return fn ? fn(name, fmtid) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_GetConvertStg(void *stg)
{
    auto fn = SAT_API("ole32", "GetConvertStg", HRESULT (WINAPI *)(void *));
    return fn ? fn(stg) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_ReadClassStg(void *stg, GUID *clsid)
{
    auto fn = SAT_API("ole32", "ReadClassStg", HRESULT (WINAPI *)(void *, GUID *));
    return fn ? fn(stg, clsid) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_WriteClassStg(void *stg, const GUID *clsid)
{
    auto fn = SAT_API("ole32", "WriteClassStg", HRESULT (WINAPI *)(void *, const GUID *));
    return fn ? fn(stg, clsid) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_ReadClassStm(void *stm, GUID *clsid)
{
    auto fn = SAT_API("ole32", "ReadClassStm", HRESULT (WINAPI *)(void *, GUID *));
    return fn ? fn(stm, clsid) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_WriteClassStm(void *stm, const GUID *clsid)
{
    auto fn = SAT_API("ole32", "WriteClassStm", HRESULT (WINAPI *)(void *, const GUID *));
    return fn ? fn(stm, clsid) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgCreatePropSetStg(void *stg, DWORD reserved, void **out)
{
    auto fn = SAT_API("ole32", "StgCreatePropSetStg", HRESULT (WINAPI *)(void *, DWORD, void **));
    return fn ? fn(stg, reserved, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgIsStorageFile(const WCHAR *fn_path)
{
    auto fn = SAT_API("ole32", "StgIsStorageFile", HRESULT (WINAPI *)(const WCHAR *));
    return fn ? fn(fn_path) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgIsStorageILockBytes(void *lb)
{
    auto fn = SAT_API("ole32", "StgIsStorageILockBytes", HRESULT (WINAPI *)(void *));
    return fn ? fn(lb) : E_NOTIMPL;
}
static WINAPI HRESULT TT_NOSP tt_coml2_Coml2DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID c{}, i{};
    if (!tt_probe_read_guid(rclsid, &c) || !tt_probe_read_guid(riid, &i))
        return E_INVALIDARG;
    auto fn = SAT_API("ole32", "DllGetClassObject", HRESULT (WINAPI *)(const GUID *, const GUID *, void **));
    return fn ? fn(&c, &i, ppv) : (HRESULT)0x80040111 /* CLASS_E_CLASSNOTAVAILABLE */;
}
static WINAPI HRESULT tt_coml2_StgCreateDocfile(const WCHAR *name, DWORD mode, DWORD reserved, void **out)
{
    auto fn = SAT_API("ole32", "StgCreateDocfile", HRESULT (WINAPI *)(const WCHAR *, DWORD, DWORD, void **));
    return fn ? fn(name, mode, reserved, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgCreateDocfileOnILockBytes(void *lb, DWORD mode, DWORD reserved, void **out)
{
    auto fn = SAT_API("ole32", "StgCreateDocfileOnILockBytes", HRESULT (WINAPI *)(void *, DWORD, DWORD, void **));
    return fn ? fn(lb, mode, reserved, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgCreatePropStg(void *unk, const GUID *fmtid, const GUID *clsid, DWORD flags, DWORD reserved, void **out)
{
    auto fn = SAT_API("ole32", "StgCreatePropStg", HRESULT (WINAPI *)(void *, const GUID *, const GUID *, DWORD, DWORD, void **));
    return fn ? fn(unk, fmtid, clsid, flags, reserved, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgCreateStorageEx(const WCHAR *name, DWORD mode, DWORD fmt, DWORD attrs, void *opt, void *sd, const GUID *iid, void **out)
{
    auto fn = SAT_API("ole32", "StgCreateStorageEx", HRESULT (WINAPI *)(const WCHAR *, DWORD, DWORD, DWORD, void *, void *, const GUID *, void **));
    return fn ? fn(name, mode, fmt, attrs, opt, sd, iid, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgOpenPropStg(void *unk, const GUID *fmtid, DWORD flags, DWORD reserved, void **out)
{
    auto fn = SAT_API("ole32", "StgOpenPropStg", HRESULT (WINAPI *)(void *, const GUID *, DWORD, DWORD, void **));
    return fn ? fn(unk, fmtid, flags, reserved, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgOpenStorage(const WCHAR *name, void *priority, DWORD mode, void *exclude, DWORD reserved, void **out)
{
    auto fn = SAT_API("ole32", "StgOpenStorage", HRESULT (WINAPI *)(const WCHAR *, void *, DWORD, void *, DWORD, void **));
    return fn ? fn(name, priority, mode, exclude, reserved, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgOpenStorageEx(const WCHAR *name, DWORD mode, DWORD fmt, DWORD attrs, void *opt, void *sd, const GUID *iid, void **out)
{
    auto fn = SAT_API("ole32", "StgOpenStorageEx", HRESULT (WINAPI *)(const WCHAR *, DWORD, DWORD, DWORD, void *, void *, const GUID *, void **));
    return fn ? fn(name, mode, fmt, attrs, opt, sd, iid, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgOpenStorageOnILockBytes(void *lb, void *priority, DWORD mode, void *exclude, DWORD reserved, void **out)
{
    auto fn = SAT_API("ole32", "StgOpenStorageOnILockBytes", HRESULT (WINAPI *)(void *, void *, DWORD, void *, DWORD, void **));
    return fn ? fn(lb, priority, mode, exclude, reserved, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_coml2_StgSetTimes(const WCHAR *name, const void *c, const void *a, const void *m)
{
    auto fn = SAT_API("ole32", "StgSetTimes", HRESULT (WINAPI *)(const WCHAR *, const void *, const void *, const void *));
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
static std::unordered_map<LONG_PTR, OleServerEntry> g_olesvr_servers;
static std::unordered_map<LONG_PTR, OleServerDocEntry> g_olesvr_docs;
static LONG_PTR g_olesvr_next = 2000;

static WINAPI LONG tt_OleRegisterServer(const char *pszClass, void *pServer, LONG_PTR *plhSrvr, HANDLE hInst, LONG use)
{
    if (!pServer || !plhSrvr || !tt_mem_writable(plhSrvr, sizeof(*plhSrvr))) return OLE_ERROR_NAME;
    std::string cls;
    if (!olecli_read_cstr(pszClass, cls)) return OLE_ERROR_NAME;
    LONG_PTR lh = 0;
    {
        tt::SysvScopedLock l(g_olesvr_lock);
        if (!tt::try_hash_insert_probe(g_olesvr_servers)) return OLE_ERROR_MEMORY;
        lh = ++g_olesvr_next;
        g_olesvr_servers[lh] = OleServerEntry{ lh, std::move(cls), pServer, hInst, use, false };
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(plhSrvr), reinterpret_cast<void *>(lh))) {
        tt::SysvScopedLock l(g_olesvr_lock);
        g_olesvr_servers.erase(lh);
        return OLE_ERROR_NAME;
    }
    return OLE_OK;
}

static WINAPI LONG tt_OleRevokeServer(LONG_PTR lhSrvr)
{
    tt::SysvScopedLock l(g_olesvr_lock);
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
    if (pfMore && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfMore), 0u)) return OLE_ERROR_HANDLE;
    return OLE_OK;
}

static WINAPI LONG tt_OleRegisterServerDoc(LONG_PTR lhSrvr, const char *pszDocName, void *pDoc, LONG_PTR *plhDoc)
{
    if (!pszDocName || !pDoc || !plhDoc || !tt_mem_writable(plhDoc, sizeof(*plhDoc))) return OLE_ERROR_NAME;
    std::string doc_name;
    if (!olecli_read_cstr(pszDocName, doc_name)) return OLE_ERROR_NAME;
    LONG_PTR lh = 0;
    {
        tt::SysvScopedLock l(g_olesvr_lock);
        if (g_olesvr_servers.find(lhSrvr) == g_olesvr_servers.end()) return OLE_ERROR_HANDLE;
        if (!tt::try_hash_insert_probe(g_olesvr_docs)) return OLE_ERROR_MEMORY;
        lh = ++g_olesvr_next;
        g_olesvr_docs[lh] = OleServerDocEntry{ lh, lhSrvr, std::move(doc_name), pDoc, false };
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(plhDoc), reinterpret_cast<void *>(lh))) {
        tt::SysvScopedLock l(g_olesvr_lock);
        g_olesvr_docs.erase(lh);
        return OLE_ERROR_NAME;
    }
    return OLE_OK;
}

static WINAPI LONG tt_OleRevokeServerDoc(LONG_PTR lhDoc)
{
    tt::SysvScopedLock l(g_olesvr_lock);
    auto it = g_olesvr_docs.find(lhDoc);
    if (it == g_olesvr_docs.end()) return OLE_ERROR_HANDLE;
    g_olesvr_docs.erase(it);
    return OLE_OK;
}

static WINAPI LONG tt_OleRenameServerDoc(LONG_PTR lhDoc, const char *pszNewName)
{
    std::string new_name;
    if (!olecli_read_cstr(pszNewName, new_name)) return OLE_ERROR_NAME;
    tt::SysvScopedLock l(g_olesvr_lock);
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
    tt::SysvScopedLock l(g_olesvr_lock);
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
    auto fn = SAT_API("ole32", "FreePropVariantArray", HRESULT (WINAPI *)(ULONG, void *));
    return fn ? fn(n, arr) : E_NOTIMPL;
}
static WINAPI HRESULT tt_iprop_PropVariantClear(void *p) { return tt_PropVariantClear((PROPVARIANT *)p); }
static WINAPI HRESULT tt_iprop_PropVariantCopy(void *d, const void *s) { return tt_PropVariantCopy((PROPVARIANT *)d, (const PROPVARIANT *)s); }
static WINAPI HRESULT tt_iprop_StgCreatePropStg(void *unk, const GUID *fmtid, const GUID *clsid, DWORD flags, DWORD reserved, void **out)
{
    auto fn = SAT_API("ole32", "StgCreatePropStg", HRESULT (WINAPI *)(void *, const GUID *, const GUID *, DWORD, DWORD, void **));
    return fn ? fn(unk, fmtid, clsid, flags, reserved, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_iprop_StgOpenPropStg(void *unk, const GUID *fmtid, DWORD flags, DWORD reserved, void **out)
{
    auto fn = SAT_API("ole32", "StgOpenPropStg", HRESULT (WINAPI *)(void *, const GUID *, DWORD, DWORD, void **));
    return fn ? fn(unk, fmtid, flags, reserved, out) : E_NOTIMPL;
}

/* ================================================================== olepro32 (7 exports) */

static WINAPI HRESULT tt_olepro_OleCreateFontIndirect(void *fd, const GUID *riid, void **out)
{
    auto fn = SAT_API("oleaut32", "OleCreateFontIndirect", HRESULT (WINAPI *)(void *, const GUID *, void **));
    return fn ? fn(fd, riid, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_olepro_OleCreatePictureIndirect(void *pd, const GUID *riid, BOOL own, void **out)
{
    auto fn = SAT_API("oleaut32", "OleCreatePictureIndirect", HRESULT (WINAPI *)(void *, const GUID *, BOOL, void **));
    return fn ? fn(pd, riid, own, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_olepro_OleCreatePropertyFrame(HANDLE hw, UINT x, UINT y, const WCHAR *cap, ULONG co, void **ppu,
                                                       ULONG cp, GUID *pcls, LCID lcid, DWORD r1, void *r2)
{
    auto fn = SAT_API("oleaut32", "OleCreatePropertyFrame", HRESULT (WINAPI *)(HANDLE, UINT, UINT, const WCHAR *, ULONG, void **, ULONG, GUID *, LCID, DWORD, void *));
    return fn ? fn(hw, x, y, cap, co, ppu, cp, pcls, lcid, r1, r2) : E_NOTIMPL;
}
static WINAPI HRESULT tt_olepro_OleCreatePropertyFrameIndirect(void *p)
{
    auto fn = SAT_API("oleaut32", "OleCreatePropertyFrameIndirect", HRESULT (WINAPI *)(void *));
    return fn ? fn(p) : E_NOTIMPL;
}
static WINAPI HANDLE tt_olepro_OleIconToCursor(HANDLE hi, HANDLE hicon)
{
    auto fn = SAT_API("oleaut32", "OleIconToCursor", HANDLE (WINAPI *)(HANDLE, HANDLE));
    return fn ? fn(hi, hicon) : nullptr;
}
static WINAPI HRESULT tt_olepro_OleLoadPicture(void *stm, LONG sz, BOOL run, const GUID *riid, void **out)
{
    auto fn = SAT_API("oleaut32", "OleLoadPicture", HRESULT (WINAPI *)(void *, LONG, BOOL, const GUID *, void **));
    return fn ? fn(stm, sz, run, riid, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_olepro_OleTranslateColor(DWORD clr, HANDLE hpal, DWORD *out)
{
    auto fn = SAT_API("oleaut32", "OleTranslateColor", HRESULT (WINAPI *)(DWORD, HANDLE, DWORD *));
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

/* Iterative parser for WinRT parameterized type names:
 *   e.g. "Windows.Foundation.Collections.IVector`1<Windows.Foundation.IAsyncOperation`1<Int32>>"
 *   yields parts: ["Windows.Foundation.Collections.IVector`1", "Windows.Foundation.IAsyncOperation`1", "Int32"] */
static HRESULT parse_winrt_type(const WCHAR *&p, const WCHAR *end, std::vector<std::basic_string<WCHAR>> &parts)
{
    std::vector<int> stack;
    for (;;) {
        if (!stack.empty()) {
            while (p < end && (*p == ' ' || *p == '\t')) p++;
        }
        if (p >= end) return RO_E_METADATA_INVALID_TYPE_FORMAT_;

        const WCHAR *start = p;
        int arity = 0;
        bool has_tick = false;
        bool prev_dot = false;
        bool saw_ident = false;
        while (p < end) {
            WCHAR c = *p;
            if (c == '<' || c == '>' || c == ',' || c == ' ' || c == '\t') break;
            if (c == '`') {
                if (has_tick || !saw_ident || prev_dot) return RO_E_METADATA_INVALID_TYPE_FORMAT_;
                has_tick = true;
                p++;
                /* Win11 RoParseTypeName accepts only single-digit arity 1..9 */
                if (p >= end || *p < '1' || *p > '9') return RO_E_METADATA_INVALID_TYPE_FORMAT_;
                arity = *p - '0';
                p++;
                /* Nothing identifier-like may follow the arity digit */
                if (p < end && *p != '<' && *p != '>' && *p != ',' && *p != ' ' && *p != '\t')
                    return RO_E_METADATA_INVALID_TYPE_FORMAT_;
                break;
            }
            if (c == '.') {
                if (!saw_ident || prev_dot) return RO_E_METADATA_INVALID_TYPE_FORMAT_;
                prev_dot = true;
                p++;
                continue;
            }
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
                saw_ident = true;
                prev_dot = false;
                p++;
            } else {
                return RO_E_METADATA_INVALID_TYPE_FORMAT_;
            }
        }
        if (p == start || !saw_ident || prev_dot) return RO_E_METADATA_INVALID_TYPE_FORMAT_;
        std::basic_string<WCHAR> tok;
        size_t tlen = (size_t)(p - start);
        if (!tt::try_str_reset_resize(tok, tlen)) return E_OUTOFMEMORY;
        memcpy(&tok[0], start, tlen * sizeof(WCHAR));
        if (!tt::try_vec_grow(parts, parts.size() + 1u)) return E_OUTOFMEMORY;
        parts.push_back(std::move(tok));

        while (p < end && (*p == ' ' || *p == '\t')) p++;
        if (has_tick) {
            if (p >= end || *p != '<') return RO_E_METADATA_INVALID_TYPE_FORMAT_;
            p++;
            if (!tt::try_vec_grow(stack, stack.size() + 1u)) return E_OUTOFMEMORY;
            stack.push_back(arity);
            continue;
        }
        if (p < end && *p == '<') return RO_E_METADATA_INVALID_TYPE_FORMAT_; /* generic arguments without `N arity */

        while (!stack.empty()) {
            if (--stack.back() > 0) {
                while (p < end && (*p == ' ' || *p == '\t')) p++;
                if (p >= end || *p != ',') return RO_E_METADATA_INVALID_TYPE_FORMAT_;
                p++;
                break;
            }
            while (p < end && (*p == ' ' || *p == '\t')) p++;
            if (p >= end || *p != '>') return RO_E_METADATA_INVALID_TYPE_FORMAT_;
            p++;
            stack.pop_back();
        }
        if (stack.empty()) return S_OK;
    }
}

static void free_hstring_array(HSTRING *arr, size_t count);

static WINAPI HRESULT tt_RoParseTypeName(HSTRING typeName, DWORD *partsCount, HSTRING **typeNameParts)
{
    if (!partsCount || !typeNameParts) return E_INVALIDARG;
    if (!tt_mem_writable(partsCount, sizeof(*partsCount)) ||
        !tt_mem_writable(typeNameParts, sizeof(*typeNameParts)))
        return E_POINTER;
    if (!tt::com_poke_u32_ms(partsCount, 0u) || !tt::com_clear(typeNameParts))
        return E_POINTER;
    uint32_t len = 0;
    const WCHAR *buf = tt_hstring_buffer(typeName, &len);
    if (!buf || !len) return E_INVALIDARG;

    std::vector<std::basic_string<WCHAR>> parts;
    const WCHAR *p = buf;
    const WCHAR *end = buf + len;
    HRESULT phr = parse_winrt_type(p, end, parts);
    if (phr < 0) return phr;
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
    DWORD cnt = (DWORD)parts.size();
    if (!tt::com_poke_u32_ms(partsCount, cnt)) {
        free_hstring_array(arr, parts.size());
        return E_POINTER;
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(typeNameParts), arr)) {
        (void)tt::com_poke_u32_ms(partsCount, 0u);
        free_hstring_array(arr, parts.size());
        return E_POINTER;
    }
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
    /* Validate all non-NULL out-params before clearing any so a bad trailing param never clobbers earlier ones. */
    if ((metaDataFilePathsCount && !tt_mem_writable(metaDataFilePathsCount, sizeof(*metaDataFilePathsCount))) ||
        (metaDataFilePaths && !tt_mem_writable(metaDataFilePaths, sizeof(*metaDataFilePaths))) ||
        (subNamespacesCount && !tt_mem_writable(subNamespacesCount, sizeof(*subNamespacesCount))) ||
        (subNamespaces && !tt_mem_writable(subNamespaces, sizeof(*subNamespaces))))
        return E_POINTER;
    if (metaDataFilePathsCount && !tt::com_poke_u32_ms(metaDataFilePathsCount, 0u)) return E_POINTER;
    if (metaDataFilePaths && !tt::com_clear(metaDataFilePaths)) return E_POINTER;
    if (subNamespacesCount && !tt::com_poke_u32_ms(subNamespacesCount, 0u)) return E_POINTER;
    if (subNamespaces && !tt::com_clear(subNamespaces)) return E_POINTER;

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
        HSTRING hs = nullptr;
        if (!tt_peek_copy(&hs, packageGraphDirs + i, sizeof(hs))) return E_POINTER;
        uint32_t dlen = 0;
        const WCHAR *dbuf = tt_hstring_buffer(hs, &dlen);
        if (dbuf && dlen) { dirs.emplace_back(dbuf, dlen); explicit_dirs = true; }
    }
    /* WOW64: the metadata lives in the 64-bit system32 only (Windows 26100 answers through SysNative: wintypes.c:1217) */
    const WCHAR *kDefaultWinMdDir = (const WCHAR *)(TT_64 ? u"C:\\Windows\\System32\\WinMetadata" : u"C:\\Windows\\SysNative\\WinMetadata");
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
        if (!tt::com_poke_u32_ms(metaDataFilePathsCount, (DWORD)files_cnt) ||
            !tt::com_poke_ptr_ms(reinterpret_cast<void **>(metaDataFilePaths), files_arr)) {
            (void)tt::com_poke_u32_ms(metaDataFilePathsCount, 0u);
            (void)tt::com_clear(metaDataFilePaths);
            free_hstring_array(files_arr, files_cnt);
            free_hstring_array(subs_arr, subs_cnt);
            return E_POINTER;
        }
    }
    if (subNamespacesCount && subs_arr) {
        if (!tt::com_poke_u32_ms(subNamespacesCount, (DWORD)subs_cnt) ||
            !tt::com_poke_ptr_ms(reinterpret_cast<void **>(subNamespaces), subs_arr)) {
            if (metaDataFilePathsCount && files_arr) {
                (void)tt::com_poke_u32_ms(metaDataFilePathsCount, 0u);
                (void)tt::com_clear(metaDataFilePaths);
                free_hstring_array(files_arr, files_cnt);
            }
            (void)tt::com_poke_u32_ms(subNamespacesCount, 0u);
            (void)tt::com_clear(subNamespaces);
            free_hstring_array(subs_arr, subs_cnt);
            return E_POINTER;
        }
    }
    return S_OK;
}

TT_GUID(IID_IMarshal_wt_,               0x00000003, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_RoBufferMarshaler_wt_,    0x88378355, 0x6280, 0x4C3D, 0xB8, 0x60, 0x5E, 0x2F, 0xAF, 0x56, 0xF3, 0x66);
TT_GUID(IID_IPropertySet_wt_,           0x8A43ED9F, 0xF4E6, 0x4421, 0xAC, 0xF9, 0x1D, 0xAB, 0x29, 0x86, 0x82, 0x0C);
TT_GUID(IID_IMap_HSTRING_Object_wt_,    0x1B0D3570, 0x0877, 0x5EC2, 0x8A, 0x2C, 0x3B, 0x95, 0x39, 0x50, 0x6A, 0xCA);
TT_GUID(IID_IMapView_HSTRING_Object_wt_,0xBB78502A, 0xF79D, 0x54FA, 0x92, 0xC9, 0x90, 0xC5, 0x03, 0x9F, 0xDF, 0x7E);
TT_GUID(IID_IPropertySetSerializer_wt_, 0x6E8E1C19, 0x196F, 0x492D, 0x98, 0x10, 0xC2, 0xB2, 0xD5, 0xF5, 0xB0, 0x5C);

static WINAPI HRESULT tt_RoIsApiContractPresent(const WCHAR *name, uint16_t majorVersion, uint16_t minorVersion, BOOL *present)
{
    if (!name || !present || !tt_mem_writable(present, sizeof(*present))) return E_INVALIDARG;
    std::u16string snap;
    bool oom = false;
    if (!tt_peek_guest_wstr(name, snap, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    if (snap.empty()) return E_INVALIDARG;
    uint32_t found = 0u;
    for (const auto &k : kWinrtApiContracts) {
        if (wcs_eq_ascii((const WCHAR *)snap.c_str(), k.contract)) {
            if (majorVersion < k.max_major || (majorVersion == k.max_major && minorVersion <= k.max_minor))
                found = 1u;
            break;
        }
    }
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(present), found) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_RoGetMetaDataFile(HSTRING name, IMetaDataDispenserEx_ *metaDataDispenser,
                                           HSTRING *metaDataFilePath, IMetaDataImport_ **metaDataImport,
                                           uint32_t *typeDefToken)
{
    if (!metaDataFilePath && !metaDataImport && !typeDefToken) return E_INVALIDARG;
    if (typeDefToken && !metaDataImport) return E_INVALIDARG;
    if ((metaDataFilePath && !tt_mem_writable(metaDataFilePath, sizeof(*metaDataFilePath))) ||
        (metaDataImport && !tt_mem_writable(metaDataImport, sizeof(*metaDataImport))) ||
        (typeDefToken && !tt_mem_writable(typeDefToken, sizeof(*typeDefToken))))
        return E_POINTER;
    if (metaDataFilePath && !tt::com_clear(metaDataFilePath)) return E_POINTER;
    if (metaDataImport && !tt::com_clear(metaDataImport)) return E_POINTER;
    if (typeDefToken && !tt::com_poke_u32_ms(typeDefToken, 0u)) return E_POINTER;
    uint32_t nlen = 0;
    const WCHAR *nbuf = tt_hstring_buffer(name, &nlen);
    if (!nbuf || !nlen) return E_INVALIDARG;

    /* Split namespace from type name and check C:\Windows\System32\WinMetadata */
    tt::CallRefs refs;
    WCHAR *g_full = nullptr;
    HSTRING h_ns = nullptr, h_dir = nullptr;
    {
        std::basic_string<WCHAR> full(nbuf, nlen);
        size_t dot = full.rfind('.');
        if (dot == std::basic_string<WCHAR>::npos || dot == 0 || dot + 1 >= full.size())
            return RO_E_METADATA_INVALID_TYPE_FORMAT_;
        std::basic_string<WCHAR> ns = full.substr(0, dot);
        HRESULT nhr = tt_hstring_create((const char16_t *)ns.c_str(), &h_ns);
        if (nhr < 0) return nhr;
        g_full = static_cast<WCHAR *>(tt_heap_alloc((full.size() + 1) * sizeof(WCHAR), false));
        if (!g_full) { tt_hstring_delete(h_ns); return E_OUTOFMEMORY; }
        memcpy(g_full, full.c_str(), (full.size() + 1) * sizeof(WCHAR));
        refs.hold(g_full, tt_heap_free);
    }
    HRESULT hr = tt_hstring_create(TT_64 ? u"C:\\Windows\\System32\\WinMetadata" : u"C:\\Windows\\SysNative\\WinMetadata", &h_dir);   /* as RoResolveNamespace */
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
    refs.hold(chosen, [](void *p) { if (p) tt_hstring_delete((HSTRING)p); });
    tt::IUnknown *imp_unk = nullptr;
    if (metaDataImport) {
        uint32_t flen = 0;
        const WCHAR *fbuf = tt_hstring_buffer(chosen, &flen);
        IMetaDataDispenserEx_ *disp = metaDataDispenser;
        bool own_disp = false;
        if (disp && !tt_probe_com_slots(disp, {4}))
            return E_POINTER;
        if (!disp) {
            auto mdd = SAT_API("rometadata", "MetaDataGetDispenser", HRESULT (WINAPI *)(const GUID *, const GUID *, void **));
            static const GUID kClsid = { 0xE5CB7A31, 0x7512, 0x11D2, { 0x89, 0xCE, 0x00, 0x80, 0xC7, 0x92, 0xE5, 0xD8 } };
            static const GUID kIid   = { 0x31BCFCE2, 0xDAFB, 0x11D2, { 0x9F, 0x81, 0x00, 0xC0, 0x4F, 0x79, 0xA0, 0xA3 } };
            if (mdd && mdd(&kClsid, &kIid, (void **)&disp) == S_OK && disp) {
                own_disp = true;
                refs.hold(disp, [](void *p) { tt::com_release_safe(static_cast<IMetaDataDispenserEx_ *>(p)); });
            }
        }
        if (disp && fbuf) {
            static const GUID kImpIid = { 0x7DAC8207, 0xD3AE, 0x4C75, { 0x9B, 0x67, 0x92, 0x80, 0x1A, 0x49, 0x7D, 0x44 } };
            auto *g_iid = static_cast<GUID *>(tt_heap_alloc(sizeof(GUID), false));
            if (!g_iid) return E_OUTOFMEMORY;
            *g_iid = kImpIid;
            refs.hold(g_iid, tt_heap_free);
            { tt::AppCall app; hr = disp->OpenScope(fbuf, 0, *g_iid, &imp_unk); }
            refs.undo(g_iid);
            if (own_disp) refs.undo(disp);
            if (hr < 0 || !imp_unk)
                return RO_E_METADATA_NAME_NOT_FOUND_;
            refs.hold(imp_unk, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        } else {
            return RO_E_METADATA_NAME_NOT_FOUND_;
        }
    }
    uint32_t out_tok = 0x02000001u;
    if (typeDefToken && metaDataImport && imp_unk) {
        uint32_t tok = 0;
        HRESULT fhr = E_FAIL;
        auto *imp = static_cast<IMetaDataImport_ *>(imp_unk);
        if (tt_probe_com_slots(imp, {9})) {
            tt::AppCall app;
            fhr = imp->FindTypeDefByName(g_full, 0, &tok);
        }
        if (fhr == S_OK && tok != 0)
            out_tok = tok;
    }
    if (typeDefToken && !tt::com_poke_u32_ms(typeDefToken, out_tok)) return E_POINTER;
    if (metaDataImport && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(metaDataImport), static_cast<IMetaDataImport_ *>(imp_unk))) {
        if (typeDefToken) (void)tt::com_poke_u32_ms(typeDefToken, 0u);
        return E_POINTER;
    }
    if (metaDataFilePath && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(metaDataFilePath), chosen)) {
        if (metaDataImport) (void)tt::com_clear(metaDataImport);
        if (typeDefToken) (void)tt::com_poke_u32_ms(typeDefToken, 0u);
        return E_POINTER;
    }
    if (metaDataImport && imp_unk) refs.give(imp_unk);
    if (metaDataFilePath) refs.give(chosen);
    return S_OK;
}

struct RoBufferMarshalerImpl final : IMarshal_wt_ {
    LONG refs = 1;
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID id{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IMarshal_wt_)
            return tt::com_publish(out, static_cast<IMarshal_wt_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetUnmarshalClass(const GUID &, void *, DWORD, void *, DWORD, GUID *pCid) override
    {
        if (!pCid || !tt_poke_copy(pCid, &CLSID_RoBufferMarshaler_wt_, sizeof(*pCid))) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI GetMarshalSizeMax(const GUID &, void *, DWORD, void *, DWORD, DWORD *pSize) override
    {
        return tt::com_poke_u32_ms(pSize, static_cast<uint32_t>(sizeof(uint32_t) * 2)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI MarshalInterface(void *pStm, const GUID &, void *pv, DWORD, void *, DWORD) override
    {
        if (!pStm || !pv) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI UnmarshalInterface(void *pStm, const GUID &, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        if (!pStm) return E_INVALIDARG;
        return E_FAIL;
    }
    HRESULT WINAPI ReleaseMarshalData(void *pStm) override { return pStm ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI DisconnectObject(DWORD) override { return S_OK; }
};

static WINAPI HRESULT tt_RoGetBufferMarshaler(IMarshal_wt_ **bufferMarshaler)
{
    if (!bufferMarshaler || !tt::com_clear(bufferMarshaler)) return E_POINTER;
    return tt::com_publish_owned(bufferMarshaler, new (std::nothrow) RoBufferMarshalerImpl());
}

struct RoPropertySetViewImpl final : IMapView_PropertySet_wt_ {
    LONG refs = 1;
    std::map<std::u16string, tt::IInspectable *> entries;
    explicit RoPropertySetViewImpl(std::map<std::u16string, tt::IInspectable *> snap)
        : entries(std::move(snap)) {}
    ~RoPropertySetViewImpl() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<RoPropertySetViewImpl *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->entries.empty()) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->entries.empty()) {
                auto it = self->entries.begin();
                tt::IInspectable *val = it->second;
                self->entries.erase(it);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (val) tt::com_release_safe(val);
            }
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID id{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IMapView_HSTRING_Object_wt_)
            return tt::com_publish(out, static_cast<IMapView_PropertySet_wt_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this)); return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override
    {
        return tt_winrt_iids(count, iids, { &IID_IMapView_HSTRING_Object_wt_ });
    }
    HRESULT WINAPI TT_NOSP GetRuntimeClassName(HSTRING *name) override
    {
        return sat_publish_hstring(name, u"Windows.Foundation.Collections.IMapView`2<String, Object>");
    }
    HRESULT WINAPI GetTrustLevel(int *level) override
    {
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(level), 0u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Lookup(HSTRING key, tt::IInspectable **value) override
    {
        if (!tt::com_clear(value)) return E_POINTER;
        tt::IInspectable *found = nullptr;
        {
            uint32_t len = 0;
            const WCHAR *buf = tt_hstring_buffer(key, &len);
            std::u16string k = buf ? std::u16string((const char16_t *)buf, len) : std::u16string();
            auto it = entries.find(k);
            if (it == entries.end()) return E_BOUNDS;
            found = it->second;
        }
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        if (found) {
            if (!tt::com_addref_safe(found)) return E_FAIL;
            refs.hold(found, [](void *p) { tt::com_release_safe(static_cast<tt::IInspectable *>(p)); });
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(value), found)) return E_POINTER;
        if (found) refs.give(found);
        return S_OK;
    }
    HRESULT WINAPI get_Size(UINT32 *size) override
    {
        return tt::com_poke_u32_ms(size, (UINT32)entries.size()) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI HasKey(HSTRING key, BOOLEAN *found) override
    {
        if (!found || !tt_mem_writable(found, sizeof(*found))) return E_POINTER;
        uint32_t len = 0;
        const WCHAR *buf = tt_hstring_buffer(key, &len);
        std::u16string k = buf ? std::u16string((const char16_t *)buf, len) : std::u16string();
        return sat_poke_u8(found, entries.count(k) ? 1u : 0u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Split(IMapView_PropertySet_wt_ **first, IMapView_PropertySet_wt_ **second) override
    {
        if (!first || !second || !tt_mem_writable(first, sizeof(*first)) || !tt_mem_writable(second, sizeof(*second)))
            return E_POINTER;
        if (!tt::com_clear(first) || !tt::com_clear(second)) return E_POINTER;
        if (entries.size() < 2) return S_OK;
        size_t mid = entries.size() / 2;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        using EntryMap = std::map<std::u16string, tt::IInspectable *>;
        auto *left = new (std::nothrow) EntryMap();
        if (left) refs.hold(left, [](void *p) { delete static_cast<EntryMap *>(p); });
        auto *right = new (std::nothrow) EntryMap();
        if (right) refs.hold(right, [](void *p) { delete static_cast<EntryMap *>(p); });
        if (!left || !right) return E_OUTOFMEMORY;
        size_t idx = 0;
        for (const auto &kv : entries) {
            tt::IInspectable *val = nullptr;
            if (kv.second && tt::com_addref_safe(kv.second)) {
                val = kv.second;
                refs.hold(val, [](void *p) { tt::com_release_safe(static_cast<tt::IInspectable *>(p)); });
            }
            if (idx < mid) left->emplace(kv.first, val);
            else right->emplace(kv.first, val);
            idx++;
        }
        RoPropertySetViewImpl *v1 = new (std::nothrow) RoPropertySetViewImpl(std::move(*left));
        RoPropertySetViewImpl *v2 = new (std::nothrow) RoPropertySetViewImpl(std::move(*right));
        if (!v1 || !v2) {
            if (v1) { v1->entries.clear(); v1->Release(); }
            if (v2) { v2->entries.clear(); v2->Release(); }
            return E_OUTOFMEMORY;
        }
        for (const auto &kv : v1->entries) if (kv.second) refs.give(kv.second);
        for (const auto &kv : v2->entries) if (kv.second) refs.give(kv.second);
        refs.hold(v1);
        refs.hold(v2);
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(first), static_cast<IMapView_PropertySet_wt_ *>(v1))) return E_POINTER;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(second), static_cast<IMapView_PropertySet_wt_ *>(v2))) {
            (void)tt::com_clear(first);
            return E_POINTER;
        }
        refs.give(v2);
        refs.give(v1);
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
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) TT_COM_COLD({
                tt::IInspectable *u = p;
                delete this;
                tt::com_release_safe(u);
            });
        }
    };
    class InspRef {
        InspBox *b_ = nullptr;
    public:
        InspRef() = default;
        explicit InspRef(InspBox *b) : b_(b) {}
        InspRef(const InspRef &o) : b_(o.b_) { if (b_) b_->pin(); }
        InspRef(InspRef &&o) noexcept : b_(o.b_) { o.b_ = nullptr; }
        InspRef &operator=(const InspRef &o) { if (b_ != o.b_) { InspBox *old = b_; b_ = o.b_; if (b_) b_->pin(); if (old) old->unpin(); } return *this; }
        InspRef &operator=(InspRef &&o) noexcept { if (this != &o) { InspBox *old = b_; b_ = o.b_; o.b_ = nullptr; if (old) old->unpin(); } return *this; }
        ~InspRef() { reset(); }
        void reset() { InspBox *old = b_; b_ = nullptr; if (old) old->unpin(); }
        InspBox *detach() noexcept { InspBox *r = b_; b_ = nullptr; return r; }
        explicit operator bool() const { return b_ != nullptr; }
        InspBox *operator->() const { return b_; }
    };
    LONG refs = 1;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::map<std::u16string, InspRef> entries;
    ~RoPropertySetImpl()
    {
        pthread_mutex_destroy(&lock);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<RoPropertySetImpl *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        while (!self->entries.empty()) {
            auto it = self->entries.begin();
            InspBox *b = it->second.detach();
            self->entries.erase(it);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (b) b->unpin();
        }
        retry.end();
        delete self;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID id{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IPropertySet_wt_ || id == IID_IMap_HSTRING_Object_wt_)
            return tt::com_publish(out, static_cast<IMap_PropertySet_wt_ *>(this), this);
        /* Non-agile property set intentionally does NOT expose IAgileObject */
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override
    {
        return tt_winrt_iids(count, iids, { &IID_IPropertySet_wt_, &IID_IMap_HSTRING_Object_wt_ });
    }
    HRESULT WINAPI TT_NOSP GetRuntimeClassName(HSTRING *name) override
    {
        return sat_publish_hstring(name, u"Windows.Foundation.Collections.PropertySet");
    }
    HRESULT WINAPI GetTrustLevel(int *level) override
    {
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(level), 0u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Lookup(HSTRING key, tt::IInspectable **value) override
    {
        if (!tt::com_clear(value)) return E_POINTER;
        InspBox *braw = nullptr;
        {
            uint32_t len = 0;
            const WCHAR *buf = tt_hstring_buffer(key, &len);
            std::u16string k = buf ? std::u16string((const char16_t *)buf, len) : std::u16string();
            tt::SysvScopedLock l(lock);
            auto it = entries.find(k);
            if (it == entries.end()) return E_BOUNDS;
            InspRef tmp = it->second;
            braw = tmp.detach();
        }
        tt::CallRefs refs;
        if (braw) refs.hold(braw, [](void *p) { static_cast<InspBox *>(p)->unpin(); });
        tt::IInspectable *found = braw ? braw->p : nullptr;
        if (found) {
            if (!tt::com_addref_safe(found)) return E_FAIL;
            refs.hold(found, [](void *p) { tt::com_release_safe(static_cast<tt::IInspectable *>(p)); });
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(value), found)) return E_POINTER;
        if (found) refs.give(found);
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
        return tt::com_poke_u32_ms(size, n) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI HasKey(HSTRING key, BOOLEAN *found) override
    {
        if (!found || !tt_mem_writable(found, sizeof(*found))) return E_POINTER;
        uint32_t len = 0;
        const WCHAR *buf = tt_hstring_buffer(key, &len);
        std::u16string k = buf ? std::u16string((const char16_t *)buf, len) : std::u16string();
        BOOLEAN has = 0;
        {
            tt::SysvScopedLock l(lock);
            has = entries.count(k) ? 1 : 0;
        }
        return sat_poke_u8(found, has) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetView(IMapView_PropertySet_wt_ **view) override
    {
        if (!tt::com_clear(view)) return E_POINTER;
        using ItemVec = std::vector<std::pair<std::u16string, InspRef>>;
        using EntryMap = std::map<std::u16string, tt::IInspectable *>;
        struct ItemDrain {
            static void run(void *p)
            {
                auto *iv = static_cast<ItemVec *>(p);
                if (!iv) return;
                if (!tt_unwind_ending && !iv->empty()) {
                    tt::UnwindUndo retry(iv, run);
                    while (!iv->empty()) {
                        InspRef r = std::move(iv->back().second);
                        iv->pop_back();
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        r = InspRef{};
                    }
                    retry.end();
                }
                delete iv;
            }
        };
        RoPropertySetViewImpl *v = nullptr;
        {
            tt::CallRefs refs;
            auto *items = new (std::nothrow) ItemVec();
            if (!items) return E_OUTOFMEMORY;
            refs.hold(items, ItemDrain::run);
            bool oom = false;
            {
                tt::SysvScopedLock l(lock);
                if (!tt::try_vec_grow(*items, entries.size())) {
                    oom = true;
                } else {
                    for (const auto &kv : entries) {
                        if (!tt::try_alloc_probe(kv.first.size() * sizeof(char16_t) + 32)) { oom = true; break; }
                        items->emplace_back(kv.first, kv.second);
                    }
                }
            }
            if (oom) return E_OUTOFMEMORY;
            auto *snap = new (std::nothrow) EntryMap();
            if (!snap) return E_OUTOFMEMORY;
            refs.hold(snap, [](void *p) { delete static_cast<EntryMap *>(p); });
            for (const auto &it : *items) {
                tt::IInspectable *p = it.second ? it.second->p : nullptr;
                tt::IInspectable *val = nullptr;
                if (p && tt::com_addref_safe(p)) {
                    val = p;
                    refs.hold(val, [](void *q) { tt::com_release_safe(static_cast<tt::IInspectable *>(q)); });
                }
                if (!tt::try_alloc_probe(sizeof(std::pair<const std::u16string, tt::IInspectable *>) + 64 + it.first.size() * sizeof(char16_t)))
                    return E_OUTOFMEMORY;
                snap->emplace(it.first, val);
            }
            v = new (std::nothrow) RoPropertySetViewImpl(std::move(*snap));
            if (!v) return E_OUTOFMEMORY;
            refs.hold(v);
            for (const auto &kv : v->entries) if (kv.second) refs.give(kv.second);
            refs.undo(snap);
            refs.undo(items);
            refs.give(v);
        }
        return tt::com_publish_owned(view, v);
    }
    HRESULT WINAPI Insert(HSTRING key, tt::IInspectable *value, BOOLEAN *replaced) override
    {
        if (replaced && !tt_mem_writable(replaced, sizeof(*replaced))) return E_POINTER;
        uint32_t len = 0;
        const WCHAR *buf = tt_hstring_buffer(key, &len);
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        auto *k = new (std::nothrow) std::u16string(buf ? (const char16_t *)buf : u"", buf ? len : 0);
        if (!k) return E_OUTOFMEMORY;
        refs.hold(k, [](void *p) { delete static_cast<std::u16string *>(p); });
        InspBox *nraw = nullptr;
        if (value) {
            if (!tt_probe_com_slots(value, {}) || !tt::com_addref_safe(value)) return E_INVALIDARG;
            nraw = new (std::nothrow) InspBox(value);
            if (!nraw) { tt::com_release_safe(value); return E_OUTOFMEMORY; }
            refs.hold(nraw, [](void *p) { static_cast<InspBox *>(p)->unpin(); });
        }
        InspBox *old_raw = nullptr;
        bool was = false;
        {
            tt::SysvScopedLock l(lock);
            auto it = entries.find(*k);
            if (it != entries.end()) {
                was = true;
                old_raw = it->second.detach();
                it->second = InspRef(nraw);
            } else {
                if (!tt::try_alloc_probe(sizeof(std::pair<const std::u16string, InspRef>) + 64u))
                    return E_OUTOFMEMORY;
                entries.emplace(std::move(*k), InspRef(nraw));
            }
        }
        if (nraw) refs.give(nraw);
        if (old_raw) old_raw->unpin();
        if (replaced && !sat_poke_u8(replaced, was ? 1u : 0u)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI Remove(HSTRING key) override
    {
        InspBox *old_raw = nullptr;
        {
            uint32_t len = 0;
            const WCHAR *buf = tt_hstring_buffer(key, &len);
            std::u16string k = buf ? std::u16string((const char16_t *)buf, len) : std::u16string();
            tt::SysvScopedLock l(lock);
            auto it = entries.find(k);
            if (it == entries.end()) return E_BOUNDS;
            old_raw = it->second.detach();
            entries.erase(it);
        }
        if (old_raw) old_raw->unpin();
        return S_OK;
    }
    static void drain_entry_map(void *p)
    {
        auto *m = static_cast<decltype(entries) *>(p);
        if (!m) return;
        if (!tt_unwind_ending && !m->empty()) {
            tt::UnwindUndo retry(m, drain_entry_map, false, true);
            while (!m->empty()) {
                auto it = m->begin();
                InspBox *b = it->second.detach();
                m->erase(it);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (b) b->unpin();
            }
            retry.end();
        }
        delete m;
    }
    HRESULT WINAPI Clear() override
    {
        if (auto *drop = new (std::nothrow) decltype(entries)()) {
            tt::UnwindUndo du(drop, drain_entry_map, false, true);
            {
                tt::SysvScopedLock l(lock);
                drop->swap(entries);
            }
            du.end();
            drain_entry_map(drop);
            return S_OK;
        }
        for (;;) {
            InspBox *b = nullptr;
            {
                tt::SysvScopedLock l(lock);
                if (entries.empty()) break;
                auto it = entries.begin();
                b = it->second.detach();
                entries.erase(it);
            }
            if (b) b->unpin();
        }
        return S_OK;
    }
};

static WINAPI HRESULT tt_RoCreateNonAgilePropertySet(tt::IInspectable **ppPropertySet)
{
    if (!ppPropertySet || !tt::com_clear(ppPropertySet)) return E_POINTER;
    return tt::com_publish_owned(ppPropertySet, new (std::nothrow) RoPropertySetImpl());
}

struct RoPropertySetSerializerImpl final : IPropertySetSerializer_wt_ {
    LONG refs = 1;
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID id{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IPropertySetSerializer_wt_)
            return tt::com_publish(out, static_cast<IPropertySetSerializer_wt_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override
    {
        return tt_winrt_iids(count, iids, { &IID_IPropertySetSerializer_wt_ });
    }
    HRESULT WINAPI TT_NOSP GetRuntimeClassName(HSTRING *name) override
    {
        return sat_publish_hstring(name, u"Windows.Storage.Streams.PropertySetSerializer");
    }
    HRESULT WINAPI GetTrustLevel(int *level) override
    {
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(level), 0u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP Serialize(tt::IInspectable *propertySet, void **buffer) override
    {
        if (!buffer || !tt::com_clear(buffer)) return E_POINTER;
        if (!propertySet) return E_INVALIDARG;
        if (!tt_probe_com_slots(propertySet, {})) return E_POINTER;
        void *ps = nullptr;
        GUID giid = IID_IPropertySet_wt_;
        asm volatile("" : "+m"(giid));
        HRESULT hr;
        { tt::AppCall app; hr = propertySet->QueryInterface(giid, &ps); }
        if (hr < 0 || !ps) return E_INVALIDARG;
        tt::com_release_safe(static_cast<tt::IUnknown *>(ps));
        return E_FAIL;
    }
    HRESULT WINAPI Deserialize(tt::IInspectable *propertySet, void *buffer) override
    {
        if (!propertySet || !buffer) return E_INVALIDARG;
        if (!tt_probe_com_slots(propertySet, {})) return E_POINTER;
        void *ps = nullptr;
        GUID giid = IID_IPropertySet_wt_;
        asm volatile("" : "+m"(giid));
        HRESULT hr;
        { tt::AppCall app; hr = propertySet->QueryInterface(giid, &ps); }
        if (hr < 0 || !ps) return E_INVALIDARG;
        tt::com_release_safe(static_cast<tt::IUnknown *>(ps));
        return E_FAIL;
    }
};

static WINAPI HRESULT tt_RoCreatePropertySetSerializer(IPropertySetSerializer_wt_ **ppSerializer)
{
    if (!ppSerializer || !tt::com_clear(ppSerializer)) return E_POINTER;
    return tt::com_publish_owned(ppSerializer, new (std::nothrow) RoPropertySetSerializerImpl());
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
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID id{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_ITransaction_)
            return tt::com_publish(out, static_cast<ITransaction_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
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
        if (!pinfo || !tt_poke_copy(pinfo, &info, sizeof(info))) return E_INVALIDARG;
        return S_OK;
    }
};

struct DtcOptionsImpl final : ITransactionOptions_ {
    LONG refs = 1;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    XACTOPT_ opt = { 60000, "Microsoft DTC" };
    ~DtcOptionsImpl() { pthread_mutex_destroy(&lock); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID id{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_ITransactionOptions_)
            return tt::com_publish(out, static_cast<ITransactionOptions_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI SetOptions(XACTOPT_ *p) override
    {
        XACTOPT_ local{};
        if (!p || !tt_peek_copy(&local, p, sizeof(local))) return E_INVALIDARG;
        tt::SysvScopedLock l(lock);
        opt = local;
        return S_OK;
    }
    HRESULT WINAPI GetOptions(XACTOPT_ *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_INVALIDARG;
        XACTOPT_ local{};
        {
            tt::SysvScopedLock l(lock);
            local = opt;
        }
        return tt_poke_copy(p, &local, sizeof(local)) ? S_OK : E_INVALIDARG;
    }
};

struct DtcDispenserImpl final : ITransactionDispenser_ {
    LONG refs = 1;
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID id{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_ITransactionDispenser_)
            return tt::com_publish(out, static_cast<ITransactionDispenser_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetOptionsObject(ITransactionOptions_ **ppOptions) override
    {
        if (!tt::com_clear(ppOptions)) return E_INVALIDARG;
        return tt::com_publish_owned(ppOptions, new (std::nothrow) DtcOptionsImpl());
    }
    HRESULT WINAPI BeginTransaction(tt::IUnknown *punkOuter, LONG isoLevel, ULONG isoFlags,
                                    ITransactionOptions_ *, ITransaction_ **ppTx) override
    {
        if (punkOuter) return (HRESULT)0x80040110; /* CLASS_E_NOAGGREGATION */
        if (!tt::com_clear(ppTx)) return E_INVALIDARG;
        return tt::com_publish_owned(ppTx, new (std::nothrow) DtcTransactionImpl(isoLevel, isoFlags));
    }
};

static CDECL HRESULT tt_DtcGetTransactionManager(const char *pszHost, const char *pszTmName, const GUID *riid,
                                                 DWORD dwReserved1, WORD wcbReserved2, void *pvReserved2, void **ppv)
{
    (void)pszHost; (void)pszTmName; (void)dwReserved1; (void)wcbReserved2; (void)pvReserved2;
    GUID iid{};
    if (!tt_probe_read_guid(riid, &iid) || !tt::com_clear(ppv)) return E_INVALIDARG;
    DtcDispenserImpl *d = new (std::nothrow) DtcDispenserImpl();
    if (!d) return E_OUTOFMEMORY;
    HRESULT hr = d->QueryInterface(iid, ppv);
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
    if (ppProxyFileInfo)
        (void)tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppProxyFileInfo), const_cast<void **>(g_actxprxy_pfi_list));
    if (ppClsid)
        (void)sat_poke_cptr(ppClsid, &CLSID_ActxPrxyPSFactory_);
}

/* ================================================================== mtxdm (1 CDECL export) */

TT_GUID(IID_IDispenserManager_, 0x5CB31E10, 0x2B5F, 0x11CF, 0xBE, 0x10, 0x00, 0xAA, 0x00, 0xA2, 0xFA, 0x25);
TT_GUID(IID_IHolder_,           0xBF6A1850, 0x2B45, 0x11CF, 0xBE, 0x10, 0x00, 0xAA, 0x00, 0xA2, 0xFA, 0x25);

struct MtxHolderImpl final : IHolder_ {
    LONG refs = 1;
    tt::IUnknown *driver;
    explicit MtxHolderImpl(tt::IUnknown *d) : driver(d) {}
    ~MtxHolderImpl() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<MtxHolderImpl *>(p);
        if (!self || tt_unwind_ending) return;
        tt::IUnknown *d = self->driver;
        self->driver = nullptr;
        delete self;
        if (d) tt::com_release_safe(d);
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID id{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IHolder_)
            return tt::com_publish(out, static_cast<IHolder_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this)); return (ULONG)r; }
    HRESULT WINAPI AllocResource(ULONG_PTR, ULONG_PTR *resid) override
    {
        if (!tt_probe_write_obj(resid)) return E_INVALIDARG;
        static volatile ULONG_PTR next_id = 1;
        ULONG_PTR id = __atomic_add_fetch(&next_id, 1, __ATOMIC_RELAXED);
        return tt::com_poke_ptr_ms(reinterpret_cast<void **>(resid), reinterpret_cast<void *>(id)) ? S_OK : E_INVALIDARG;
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
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID id{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IDispenserManager_)
            return tt::com_publish(out, static_cast<IDispenserManager_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI RegisterDispenser(tt::IUnknown *driver, const WCHAR *, IHolder_ **holder) override
    {
        if (!tt::com_clear(holder)) return E_INVALIDARG;
        if (!driver || !tt_probe_com_slots(driver, {})) return E_INVALIDARG;
        if (!tt::com_addref_safe(driver)) return E_INVALIDARG;
        tt::UnwindUndo drv_undo(driver, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        auto *h = new (std::nothrow) MtxHolderImpl(driver);
        if (!h) {
            drv_undo.end();
            tt::com_release_safe(driver);
            return E_OUTOFMEMORY;
        }
        drv_undo.end();
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(holder), static_cast<IHolder_ *>(h))) {
            h->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI GetContext(ULONG_PTR *instId, ULONG_PTR *txId) override
    {
        if ((instId && !tt_probe_write_obj(instId)) || (txId && !tt_probe_write_obj(txId))) return E_POINTER;
        if (instId && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(instId), this)) return E_POINTER;
        if (txId && !tt::com_clear(reinterpret_cast<void **>(txId))) return E_POINTER;
        return S_OK;
    }
};

static CDECL HRESULT tt_GetDispenserManager(void **ppDispenserManager)
{
    if (!tt::com_clear(ppDispenserManager)) return E_INVALIDARG;
    auto *dm = new (std::nothrow) MtxDispenserManagerImpl();
    return tt::com_publish_owned(ppDispenserManager, static_cast<IDispenserManager_ *>(dm), dm);
}

/* ================================================================== rometadata (1 export) */

TT_GUID(CLSID_CorMetaDataDispenser_, 0xE5CB7A31, 0x7512, 0x11D2, 0x89, 0xCE, 0x00, 0x80, 0xC7, 0x92, 0xE5, 0xD8);
TT_GUID(IID_IMetaDataDispenser_,     0x809C652E, 0x7396, 0x11D2, 0x97, 0x71, 0x00, 0xA0, 0xC9, 0xB4, 0xD5, 0x0C);
TT_GUID(IID_IMetaDataDispenserEx_,   0x31BCFCE2, 0xDAFB, 0x11D2, 0x9F, 0x81, 0x00, 0xC0, 0x4F, 0x79, 0xA0, 0xA3);
TT_GUID(IID_IMetaDataImport_,        0x7DAC8207, 0xD3AE, 0x4C75, 0x9B, 0x67, 0x92, 0x80, 0x1A, 0x49, 0x7D, 0x44);
TT_GUID(IID_IMetaDataImport2_,       0xFCE5EFA0, 0x8BBA, 0x4F8E, 0xA0, 0x36, 0x8F, 0x20, 0x22, 0xB0, 0x84, 0x66);
TT_GUID(IID_IMetaDataTables_,        0xD8F579AB, 0x402D, 0x4B8E, 0x82, 0xD9, 0x5D, 0x63, 0xB1, 0x06, 0x5C, 0x68);
TT_GUID(IID_IMetaDataAssemblyImport_,0xEE62470B, 0xE94B, 0x424E, 0x9B, 0x7C, 0x2F, 0x00, 0xC9, 0x24, 0x9F, 0x93);

constexpr HRESULT CLDB_S_TRUNCATION_       = (HRESULT)0x00131106;
constexpr HRESULT CLDB_E_NO_DATA_          = (HRESULT)0x8013110B;
constexpr HRESULT CLDB_E_FILE_CORRUPT_     = (HRESULT)0x8013110E;
constexpr HRESULT CLDB_E_RECORD_NOTFOUND_  = (HRESULT)0x80131130;

/* ECMA-335 II.22 metadata tables & streams parser (strictly bounds-checked) */
namespace romd_ecma {

constexpr ULONG kNumTables = 45;
constexpr ULONG kSHORT = 96, kUSHORT = 97, kULONG = 99, kBYTE = 100, kSTRING = 101, kGUID = 102, kBLOB = 103;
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
    { "DeclSecurity", 1, 3, { {kSHORT,"Action"}, {kCT_HasDeclSecurity,"Parent"}, {kBLOB,"PermissionSet"} } },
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

[[gnu::always_inline]] static inline bool decode_compressed_uint(const uint8_t *base, size_t size, size_t pos, uint32_t *val, size_t *consumed)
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

    struct CodedDef { ULONG bits; ULONG cnt; ULONG tbls[22]; };
    static const CodedDef *coded_def(ULONG ct)
    {
        static const CodedDef kCT[] = {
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
            { 3, 4,  { 0xFF, 0xFF, 6, 10 } },                                        /* CustomAttributeType (tags 2=MethodDef, 3=MemberRef) */
            { 2, 4,  { 0, 26, 35, 1 } },                                             /* ResolutionScope */
            { 1, 2,  { 2, 6 } },                                                     /* TypeOrMethodDef */
        };
        if (ct < 64 || ct > 76) return nullptr;
        return &kCT[ct - 64];
    }

    ULONG coded_size(ULONG ct) const
    {
        const CodedDef *def = coded_def(ct);
        if (!def) return 2;
        ULONG limit = 1u << (16 - def->bits);
        for (ULONG i = 0; i < def->cnt; ++i)
            if (def->tbls[i] < kNumTables && rows[def->tbls[i]] >= limit) return 4;
        return 2;
    }

    ULONG decode_coded_token(ULONG ct, ULONG raw) const
    {
        const CodedDef *def = coded_def(ct);
        if (!def) return 0;
        ULONG tag = raw & ((1u << def->bits) - 1u);
        ULONG rid = raw >> def->bits;
        if (tag >= def->cnt || def->tbls[tag] >= kNumTables || rid > 0x00FFFFFFu) return 0;
        return (def->tbls[tag] << 24) | rid;
    }

    bool get_col_raw(ULONG tbl, ULONG col, ULONG rid, ULONG *out) const
    {
        if (tbl >= kNumTables || col >= kSchemas[tbl].ncols || rid == 0 || rid > rows[tbl] || !tbl_data[tbl])
            return false;
        const uint8_t *row = tbl_data[tbl] + (size_t)(rid - 1) * row_size[tbl];
        ULONG off = col_off[tbl][col];
        ULONG csz = col_sz[tbl][col];
        if (csz == 1) *out = row[off];
        else if (csz == 2) *out = rd16(row + off);
        else if (csz == 4) *out = rd32(row + off);
        else return false;
        return true;
    }

    bool get_col_val(ULONG tbl, ULONG col, ULONG rid, ULONG *out) const
    {
        ULONG raw = 0;
        if (!get_col_raw(tbl, col, rid, &raw)) return false;
        ULONG ty = kSchemas[tbl].cols[col].type;
        *out = (ty >= 64 && ty <= 76) ? decode_coded_token(ty, raw) : raw;
        return true;
    }

    const char *get_str(ULONG ix) const
    {
        if (!str_heap || ix >= str_size) return "";
        const uint8_t *p = str_heap + ix;
        if (!memchr(p, 0, str_size - ix)) return "";
        return (const char *)p;
    }

    bool get_blob(ULONG ix, const uint8_t **data, ULONG *len) const
    {
        if (!blob_heap || ix >= blob_size) return false;
        uint32_t blen = 0; size_t c = 0;
        if (!decode_compressed_uint(blob_heap, blob_size, ix, &blen, &c)) return false;
        size_t end = 0;
        if (!tt::checked_add((size_t)ix + c, (size_t)blen, &end) || end > blob_size) return false;
        *data = blob_heap + ix + c;
        *len = blen;
        return true;
    }

    std::string type_full_name(ULONG ns_ix, ULONG name_ix) const
    {
        const char *ns = get_str(ns_ix);
        const char *nm = get_str(name_ix);
        if (ns[0]) {
            std::string s(ns);
            s.push_back('.');
            s += nm;
            return s;
        }
        return std::string(nm);
    }

    void typedef_list_range(ULONG td_rid, ULONG col, ULONG target_tbl, ULONG *out_start, ULONG *out_end) const
    {
        ULONG s = 1, e = rows[target_tbl] + 1;
        if (td_rid == 0 || td_rid > rows[2] || !get_col_raw(2, col, td_rid, &s)) { *out_start = 1; *out_end = 1; return; }
        if (td_rid < rows[2]) get_col_raw(2, col, td_rid + 1, &e);
        if (s < 1) s = 1;
        if (e > rows[target_tbl] + 1) e = rows[target_tbl] + 1;
        if (e < s) e = s;
        *out_start = s;
        *out_end = e;
    }

    ULONG owner_typedef_for_list(ULONG target_rid, ULONG col, ULONG target_tbl) const
    {
        for (ULONG td = 1; td <= rows[2]; ++td) {
            ULONG s = 1, e = 1;
            typedef_list_range(td, col, target_tbl, &s, &e);
            if (target_rid >= s && target_rid < e) return td;
        }
        return 0;
    }

    void typedef_prop_range(ULONG td_rid, ULONG *out_start, ULONG *out_end) const
    {
        *out_start = 1; *out_end = 1;
        for (ULONG pm = 1; pm <= rows[21]; ++pm) {
            ULONG parent = 0, pl = 0;
            if (get_col_raw(21, 0, pm, &parent) && parent == td_rid && get_col_raw(21, 1, pm, &pl)) {
                ULONG e = rows[23] + 1;
                if (pm < rows[21]) get_col_raw(21, 1, pm + 1, &e);
                if (pl < 1) pl = 1;
                if (e > rows[23] + 1) e = rows[23] + 1;
                if (e < pl) e = pl;
                *out_start = pl;
                *out_end = e;
                return;
            }
        }
    }

    ULONG owner_typedef_for_prop(ULONG prop_rid) const
    {
        for (ULONG pm = 1; pm <= rows[21]; ++pm) {
            ULONG parent = 0, pl = 0;
            if (!get_col_raw(21, 0, pm, &parent) || !get_col_raw(21, 1, pm, &pl)) continue;
            ULONG e = rows[23] + 1;
            if (pm < rows[21]) get_col_raw(21, 1, pm + 1, &e);
            if (prop_rid >= pl && prop_rid < e) return parent;
        }
        return 0;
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
            else if (strcmp(sname, "#Strings") == 0) {
                str_heap = md + soff; str_size = ssz;
                /* Win11 rometadata trims 4-byte stream padding NULs from #Strings heap size */
                while (str_size > 1 && str_heap[str_size - 1] == 0 && str_heap[str_size - 2] == 0) str_size--;
            }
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
                if (t < kNumTables) {
                    if (rc > 0x00FFFFFFu) return false;
                    rows[t] = rc;
                }
            }
        }
        for (ULONG t = 0; t < kNumTables; ++t) {
            ULONG off = 0;
            for (ULONG c = 0; c < kSchemas[t].ncols; ++c) {
                ULONG ty = kSchemas[t].cols[c].type;
                ULONG csz = 2;
                if (ty == kULONG) csz = 4;
                else if (ty == kUSHORT || ty == kSHORT) csz = 2;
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
        HRESULT WINAPI GetStringHeapSize(ULONG *pcb) override { return tt::com_poke_u32_ms(pcb, (ULONG)outer->meta.str_size) ? S_OK : E_POINTER; }
        HRESULT WINAPI GetBlobHeapSize(ULONG *pcb) override { return tt::com_poke_u32_ms(pcb, (ULONG)outer->meta.blob_size) ? S_OK : E_POINTER; }
        HRESULT WINAPI GetGuidHeapSize(ULONG *pcb) override { return tt::com_poke_u32_ms(pcb, (ULONG)outer->meta.guid_size) ? S_OK : E_POINTER; }
        HRESULT WINAPI GetUserStringHeapSize(ULONG *pcb) override { return tt::com_poke_u32_ms(pcb, (ULONG)outer->meta.us_size) ? S_OK : E_POINTER; }
        HRESULT WINAPI GetNumTables(ULONG *pc) override { return tt::com_poke_u32_ms(pc, romd_ecma::kNumTables) ? S_OK : E_POINTER; }
        HRESULT WINAPI GetTableIndex(ULONG token, ULONG *pix) override
        {
            if (!pix || !tt_mem_writable(pix, sizeof(*pix))) return E_POINTER;
            ULONG idx = (token >> 24) & 0xFFu;
            if (idx >= romd_ecma::kNumTables) return E_INVALIDARG;
            return tt::com_poke_u32_ms(pix, idx) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI GetTableInfo(ULONG ix, ULONG *pcbRow, ULONG *pcRows, ULONG *pcCols, ULONG *piKey, const char **ppName) override
        {
            if (ix >= romd_ecma::kNumTables) return E_INVALIDARG;
            if ((pcbRow && !tt_mem_writable(pcbRow, sizeof(*pcbRow))) ||
                (pcRows && !tt_mem_writable(pcRows, sizeof(*pcRows))) ||
                (pcCols && !tt_mem_writable(pcCols, sizeof(*pcCols))) ||
                (piKey  && !tt_mem_writable(piKey, sizeof(*piKey))) ||
                (ppName && !tt_mem_writable(ppName, sizeof(*ppName))))
                return E_POINTER;
            if (pcbRow && !tt::com_poke_u32_ms(pcbRow, outer->meta.row_size[ix])) return E_POINTER;
            if (pcRows && !tt::com_poke_u32_ms(pcRows, outer->meta.rows[ix])) return E_POINTER;
            if (pcCols && !tt::com_poke_u32_ms(pcCols, romd_ecma::kSchemas[ix].ncols)) return E_POINTER;
            if (piKey  && !tt::com_poke_u32_ms(piKey, romd_ecma::kSchemas[ix].key)) return E_POINTER;
            if (ppName && !sat_poke_cptr(ppName, romd_ecma::kSchemas[ix].name)) return E_POINTER;
            return S_OK;
        }
        HRESULT WINAPI GetColumnInfo(ULONG ixTbl, ULONG ixCol, ULONG *poCol, ULONG *pcbCol, ULONG *pType, const char **ppName) override
        {
            if (ixTbl >= romd_ecma::kNumTables || ixCol >= romd_ecma::kSchemas[ixTbl].ncols) return E_INVALIDARG;
            if ((poCol  && !tt_mem_writable(poCol, sizeof(*poCol))) ||
                (pcbCol && !tt_mem_writable(pcbCol, sizeof(*pcbCol))) ||
                (pType  && !tt_mem_writable(pType, sizeof(*pType))) ||
                (ppName && !tt_mem_writable(ppName, sizeof(*ppName))))
                return E_POINTER;
            if (poCol  && !tt::com_poke_u32_ms(poCol, outer->meta.col_off[ixTbl][ixCol])) return E_POINTER;
            if (pcbCol && !tt::com_poke_u32_ms(pcbCol, outer->meta.col_sz[ixTbl][ixCol])) return E_POINTER;
            if (pType  && !tt::com_poke_u32_ms(pType, romd_ecma::kSchemas[ixTbl].cols[ixCol].type)) return E_POINTER;
            if (ppName && !sat_poke_cptr(ppName, romd_ecma::kSchemas[ixTbl].cols[ixCol].name)) return E_POINTER;
            return S_OK;
        }
        HRESULT WINAPI GetCodedTokenInfo(ULONG ixCdTkn, ULONG *pcTokens, const ULONG **ppTokens, const char **ppName) override
        {
            ULONG idx = ixCdTkn;
            if (idx >= 64u && idx <= 76u) idx -= 64u;
            else if (idx >= 13u) return E_INVALIDARG;
            if ((pcTokens && !tt_mem_writable(pcTokens, sizeof(*pcTokens))) ||
                (ppTokens && !tt_mem_writable(ppTokens, sizeof(*ppTokens))) ||
                (ppName   && !tt_mem_writable(ppName, sizeof(*ppName))))
                return E_POINTER;
            struct CodedTokenEntry {
                const char *name;
                ULONG count;
                ULONG tokens[22];
            };
            static const CodedTokenEntry kCodedInfo[13] = {
                { "TypeDefOrRef",        3,  { 0x02000000u, 0x01000000u, 0x1B000000u } },
                { "HasConstant",         3,  { 0x04000000u, 0x08000000u, 0x17000000u } },
                { "HasCustomAttribute",  22, { 0x06000000u, 0x04000000u, 0x01000000u, 0x02000000u, 0x08000000u,
                                               0x09000000u, 0x0A000000u, 0x00000000u, 0x0E000000u, 0x17000000u,
                                               0x14000000u, 0x11000000u, 0x1A000000u, 0x1B000000u, 0x20000000u,
                                               0x23000000u, 0x26000000u, 0x27000000u, 0x28000000u, 0x2A000000u,
                                               0x2C000000u, 0x2B000000u } },
                { "HasFieldMarshal",     2,  { 0x04000000u, 0x08000000u } },
                { "HasDeclSecurity",     3,  { 0x02000000u, 0x06000000u, 0x20000000u } },
                { "MemberRefParent",     5,  { 0x02000000u, 0x01000000u, 0x1A000000u, 0x06000000u, 0x1B000000u } },
                { "HasSemantics",        2,  { 0x14000000u, 0x17000000u } },
                { "MethodDefOrRef",      2,  { 0x06000000u, 0x0A000000u } },
                { "MemberForwarded",     2,  { 0x04000000u, 0x06000000u } },
                { "Implementation",      3,  { 0x26000000u, 0x23000000u, 0x27000000u } },
                { "CustomAttributeType", 4,  { 0x00000000u, 0x00000000u, 0x06000000u, 0x0A000000u } },
                { "ResolutionScope",     4,  { 0x00000000u, 0x1A000000u, 0x23000000u, 0x01000000u } },
                { "TypeOrMethodDef",     2,  { 0x02000000u, 0x06000000u } },
            };
            if (pcTokens && !tt::com_poke_u32_ms(pcTokens, kCodedInfo[idx].count)) return E_POINTER;
            if (ppTokens && !sat_poke_cptr(ppTokens, kCodedInfo[idx].tokens)) return E_POINTER;
            if (ppName   && !sat_poke_cptr(ppName, kCodedInfo[idx].name)) return E_POINTER;
            return S_OK;
        }
        HRESULT WINAPI GetRow(ULONG ixTbl, ULONG rid, const uint8_t **ppRow) override
        {
            if (!sat_clear_cptr(ppRow)) return E_POINTER;
            if (ixTbl >= romd_ecma::kNumTables || rid == 0 || rid > outer->meta.rows[ixTbl] || !outer->meta.tbl_data[ixTbl])
                return E_INVALIDARG;
            const uint8_t *row = outer->meta.tbl_data[ixTbl] + (size_t)(rid - 1) * outer->meta.row_size[ixTbl];
            return sat_poke_cptr(ppRow, row) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI GetColumn(ULONG ixTbl, ULONG ixCol, ULONG rid, ULONG *pVal) override
        {
            if (!tt::com_poke_u32_ms(pVal, 0u)) return E_POINTER;
            ULONG val = 0;
            if (!outer->meta.get_col_val(ixTbl, ixCol, rid, &val)) return E_INVALIDARG;
            return tt::com_poke_u32_ms(pVal, val) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI GetString(ULONG ix, const char **ppStr) override
        {
            if (!ppStr || !sat_clear_cptr(ppStr)) return E_POINTER;
            if (!outer->meta.str_heap || ix >= outer->meta.str_size) return CLDB_E_RECORD_NOTFOUND_;
            const uint8_t *p = outer->meta.str_heap + ix;
            if (!memchr(p, 0, outer->meta.str_size - ix)) return CLDB_E_FILE_CORRUPT_;
            return sat_poke_cptr(ppStr, p) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI TT_NOSP GetBlob(ULONG ix, ULONG *pcb, const uint8_t **ppData) override
        {
            if (!pcb || !tt_mem_writable(pcb, sizeof(*pcb)) || !ppData || !tt_mem_writable(ppData, sizeof(*ppData))) return E_POINTER;
            if (!tt::com_poke_u32_ms(pcb, 0u) || !sat_clear_cptr(ppData)) return E_POINTER;
            if (!outer->meta.blob_heap || ix >= outer->meta.blob_size) return CLDB_E_RECORD_NOTFOUND_;
            uint32_t blen = 0; size_t c = 0;
            if (!romd_ecma::decode_compressed_uint(outer->meta.blob_heap, outer->meta.blob_size, ix, &blen, &c)) return CLDB_E_FILE_CORRUPT_;
            size_t end = 0;
            if (!tt::checked_add((size_t)ix + c, (size_t)blen, &end) || end > outer->meta.blob_size) return CLDB_E_FILE_CORRUPT_;
            if (!tt::com_poke_u32_ms(pcb, blen)) return E_POINTER;
            if (!sat_poke_cptr(ppData, outer->meta.blob_heap + ix + c)) {
                (void)tt::com_poke_u32_ms(pcb, 0u);
                return E_POINTER;
            }
            return S_OK;
        }
        HRESULT WINAPI GetGuid(ULONG ix, const GUID **ppGuid) override
        {
            if (!ppGuid || !sat_clear_cptr(ppGuid)) return E_POINTER;
            if (!outer->meta.guid_heap || ix == 0) return E_INVALIDARG;
            size_t off = 0, end = 0;
            if (!tt::checked_mul((size_t)(ix - 1), sizeof(GUID), &off) ||
                !tt::checked_add(off, sizeof(GUID), &end) || end > outer->meta.guid_size)
                return CLDB_E_RECORD_NOTFOUND_;
            return sat_poke_cptr(ppGuid, outer->meta.guid_heap + off) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI TT_NOSP GetUserString(ULONG ix, ULONG *pcb, const uint8_t **ppData) override
        {
            if (!pcb || !tt_mem_writable(pcb, sizeof(*pcb)) || !ppData || !tt_mem_writable(ppData, sizeof(*ppData))) return E_POINTER;
            if (!tt::com_poke_u32_ms(pcb, 0u) || !sat_clear_cptr(ppData)) return E_POINTER;
            if (!outer->meta.us_heap || ix >= outer->meta.us_size) return CLDB_E_RECORD_NOTFOUND_;
            uint32_t blen = 0; size_t c = 0;
            if (!romd_ecma::decode_compressed_uint(outer->meta.us_heap, outer->meta.us_size, ix, &blen, &c)) return CLDB_E_FILE_CORRUPT_;
            size_t end = 0;
            if (!tt::checked_add((size_t)ix + c, (size_t)blen, &end) || end > outer->meta.us_size) return CLDB_E_FILE_CORRUPT_;
            if (!tt::com_poke_u32_ms(pcb, blen)) return E_POINTER;
            if (!sat_poke_cptr(ppData, outer->meta.us_heap + ix + c)) {
                (void)tt::com_poke_u32_ms(pcb, 0u);
                return E_POINTER;
            }
            return S_OK;
        }
        HRESULT WINAPI GetNextString(ULONG ix, ULONG *pNext) override
        {
            if (!pNext || !tt::com_poke_u32_ms(pNext, 0u)) return E_POINTER;
            if (!outer->meta.str_heap || ix >= outer->meta.str_size) return S_FALSE;
            const uint8_t *z = (const uint8_t *)memchr(outer->meta.str_heap + ix, 0, outer->meta.str_size - ix);
            if (!z) return S_FALSE;
            size_t nxt = (size_t)(z - outer->meta.str_heap) + 1;
            if (nxt >= outer->meta.str_size) return S_FALSE;
            return tt::com_poke_u32_ms(pNext, (ULONG)nxt) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI GetNextBlob(ULONG ix, ULONG *pNext) override
        {
            if (!tt::com_poke_u32_ms(pNext, 0u)) return E_POINTER;
            if (!outer->meta.blob_heap || ix >= outer->meta.blob_size) return S_FALSE;
            uint32_t blen = 0; size_t c = 0;
            if (!romd_ecma::decode_compressed_uint(outer->meta.blob_heap, outer->meta.blob_size, ix, &blen, &c)) return S_FALSE;
            size_t nxt = 0;
            if (!tt::checked_add((size_t)ix + c, (size_t)blen, &nxt) || nxt >= outer->meta.blob_size) return S_FALSE;
            return tt::com_poke_u32_ms(pNext, (ULONG)nxt) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI GetNextGuid(ULONG ix, ULONG *pNext) override
        {
            if (!tt::com_poke_u32_ms(pNext, 0u)) return E_POINTER;
            /* 1-based: index n is valid while n * 16 <= the heap's size (M2: no i386 overflow, no partial last GUID) */
            if (!outer->meta.guid_heap || ix >= outer->meta.guid_size / sizeof(GUID)) return S_FALSE;
            return tt::com_poke_u32_ms(pNext, ix + 1) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI GetNextUserString(ULONG ix, ULONG *pNext) override
        {
            if (!tt::com_poke_u32_ms(pNext, 0u)) return E_POINTER;
            if (!outer->meta.us_heap || ix >= outer->meta.us_size) return S_FALSE;
            uint32_t blen = 0; size_t c = 0;
            if (!romd_ecma::decode_compressed_uint(outer->meta.us_heap, outer->meta.us_size, ix, &blen, &c)) return S_FALSE;
            size_t nxt = 0;
            if (!tt::checked_add((size_t)ix + c, (size_t)blen, &nxt) || nxt >= outer->meta.us_size) return S_FALSE;
            return tt::com_poke_u32_ms(pNext, (ULONG)nxt) ? S_OK : E_POINTER;
        }
    };
    struct CorEnum {
        uintptr_t id = 0;
        std::vector<uint32_t> tokens;
        size_t pos = 0;
    };
    pthread_mutex_t enum_lock_ = PTHREAD_MUTEX_INITIALIZER;
    uintptr_t next_enum_id_ = 1;
    std::vector<CorEnum *> enums_;

    static HRESULT copy_utf8_to_wbuf(const char *src, WCHAR *buf, ULONG cchBuf, ULONG *pchOut)
    {
        if (pchOut && !tt_mem_writable(pchOut, sizeof(*pchOut))) return E_POINTER;
        size_t bytes = 0;
        if (buf && cchBuf > 0 && (!tt::checked_mul((size_t)cchBuf, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes)))
            return E_POINTER;
        if (!src) src = "";
        int wlen = tt_utf8_to_utf16(src, -1, nullptr, 0);
        ULONG need = (wlen > 0) ? (ULONG)wlen : 1u;
        if (pchOut && !tt::com_poke_u32_ms(pchOut, need)) return E_POINTER;
        if (!buf || cchBuf == 0) return S_OK;
        std::unique_ptr<WCHAR[]> tmp(new (std::nothrow) WCHAR[need]);
        if (!tmp) return E_OUTOFMEMORY;
        if (wlen > 0) tt_utf8_to_utf16(src, -1, tmp.get(), wlen);
        else tmp[0] = 0;
        if (cchBuf < need) {
            tmp[cchBuf - 1] = 0;
            if (!tt_poke_copy(buf, tmp.get(), (size_t)cchBuf * sizeof(WCHAR))) return E_POINTER;
            return CLDB_S_TRUNCATION_;
        }
        return tt_poke_copy(buf, tmp.get(), (size_t)need * sizeof(WCHAR)) ? S_OK : E_POINTER;
    }

    static bool wstr_to_utf8(const WCHAR *ws, std::string &out)
    {
        std::u16string snap;
        if (!tt_peek_guest_wstr(ws, snap) || snap.size() > (size_t)INT_MAX) return false;
        if (snap.empty()) { out.clear(); return true; }
        char *u = tt_w2u((const WCHAR *)snap.c_str(), (int)snap.size());
        std::u16string().swap(snap);
        if (!u) return false;
        size_t ulen = strlen(u);
        if (ulen > out.max_size()) { free(u); return false; }
        void *probe = malloc(ulen + 1);
        asm volatile("" : "+r"(probe) :: "memory");
        if (!probe) { free(u); return false; }
        free(probe);
        std::string(u, ulen).swap(out);
        free(u);
        return true;
    }

    template <typename Fn>
    HRESULT enum_step(void **phEnum, uint32_t *out, ULONG cMax, ULONG *pcTokens, Fn &&populate)
    {
        void *h = nullptr;
        if (!phEnum || !tt_mem_writable(phEnum, sizeof(*phEnum)) || !tt_peek_copy(&h, phEnum, sizeof(h))) return E_POINTER;
        if (pcTokens && !tt_mem_writable(pcTokens, sizeof(*pcTokens))) return E_POINTER;
        if (cMax > 0) {
            size_t bytes = 0;
            if (!out || !tt::checked_mul((size_t)cMax, sizeof(uint32_t), &bytes) || !tt_mem_writable(out, bytes))
                return E_INVALIDARG;
        }
        if (pcTokens && !tt::com_poke_u32_ms(pcTokens, 0u)) return E_POINTER;
        CorEnum *new_enum = nullptr;
        if (!h) {
            new_enum = new (std::nothrow) CorEnum();
            if (!new_enum) return E_OUTOFMEMORY;
            populate(new_enum->tokens);
        }
        std::vector<uint32_t> batch;
        bool valid = false;
        bool oom = false;
        uintptr_t new_id = 0;
        {
            tt::SysvScopedLock l(enum_lock_);
            CorEnum *e = nullptr;
            if (new_enum) {
                e = new_enum;
            } else {
                uintptr_t hid = (uintptr_t)h;
                for (CorEnum *p : enums_) { if (p->id == hid) { e = p; break; } }
            }
            if (e) {
                size_t avail = (e->pos < e->tokens.size()) ? (e->tokens.size() - e->pos) : 0;
                size_t n = std::min((size_t)cMax, avail);
                if ((new_enum && !tt::try_vec_grow(enums_, enums_.size() + 1)) ||
                    (n > 0 && !tt::try_vec_grow(batch, n))) {
                    oom = true;
                } else {
                    valid = true;
                    if (new_enum) {
                        if (!next_enum_id_) next_enum_id_ = 1;
                        new_id = next_enum_id_++;
                        new_enum->id = new_id;
                        enums_.push_back(new_enum);
                    }
                    if (n > 0) {
                        batch.assign(e->tokens.begin() + (ptrdiff_t)e->pos, e->tokens.begin() + (ptrdiff_t)(e->pos + n));
                        e->pos += n;
                    }
                }
            }
        }
        if (oom) { delete new_enum; return E_OUTOFMEMORY; }
        if (!valid) return E_INVALIDARG;
        if (!batch.empty() && !tt_poke_copy(out, batch.data(), batch.size() * sizeof(uint32_t))) {
            if (new_enum) CloseEnum((void *)new_id);
            return E_POINTER;
        }
        if (pcTokens && !tt::com_poke_u32_ms(pcTokens, (ULONG)batch.size())) {
            if (new_enum) CloseEnum((void *)new_id);
            return E_POINTER;
        }
        if (new_enum && !tt::com_poke_ptr_ms(phEnum, (void *)new_id)) {
            if (pcTokens) (void)tt::com_poke_u32_ms(pcTokens, 0u);
            CloseEnum((void *)new_id);
            return E_POINTER;
        }
        return batch.empty() ? S_FALSE : S_OK;
    }

    [[gnu::noinline]] bool lookup_constant(uint32_t parent_tok, DWORD *pType, const void **ppVal, ULONG *pcchVal) const
    {
        if (pType && !tt::com_poke_u32_ms(pType, 1u /* ELEMENT_TYPE_VOID */)) return false;
        if (ppVal && !sat_clear_cptr(ppVal)) return false;
        if (pcchVal && !tt::com_poke_u32_ms(pcchVal, 0u)) return false;
        for (ULONG r = 1; r <= meta.rows[11]; ++r) {
            ULONG p = 0;
            if (!meta.get_col_val(11, 1, r, &p) || p != parent_tok) continue;
            ULONG cty = 0, vix = 0;
            meta.get_col_raw(11, 0, r, &cty);
            meta.get_col_raw(11, 2, r, &vix);
            const uint8_t *vdata = nullptr;
            ULONG vlen = 0;
            if (!meta.get_blob(vix, &vdata, &vlen)) return true;
            if (pType && !tt::com_poke_u32_ms(pType, cty)) return false;
            if (ppVal && !sat_poke_cptr(ppVal, vdata)) return false;
            /* Win11: pcchValue is non-zero only for ELEMENT_TYPE_STRING (0x0E) */
            if (pcchVal && !tt::com_poke_u32_ms(pcchVal, (cty == 0x0Eu) ? (vlen / 2u) : 0u)) return false;
            return true;
        }
        return true;
    }

    std::string custom_attr_type_name(uint32_t ctor_tok) const
    {
        ULONG tbl = (ctor_tok >> 24) & 0xFFu;
        ULONG rid = ctor_tok & 0x00FFFFFFu;
        uint32_t cls = 0;
        if (tbl == 10 /* MemberRef */) {
            ULONG c = 0;
            if (meta.get_col_val(10, 0, rid, &c)) cls = c;
        } else if (tbl == 6 /* MethodDef */) {
            ULONG td = meta.owner_typedef_for_list(rid, 5, 6);
            if (td) cls = 0x02000000u | td;
        }
        ULONG ctbl = (cls >> 24) & 0xFFu;
        ULONG crid = cls & 0x00FFFFFFu;
        if (ctbl == 1 /* TypeRef */ || ctbl == 2 /* TypeDef */) {
            ULONG nix = 0, nsix = 0;
            if (meta.get_col_raw(ctbl, 1, crid, &nix) && meta.get_col_raw(ctbl, 2, crid, &nsix))
                return meta.type_full_name(nsix, nix);
        }
        return {};
    }

    struct AssemblyImportTearOff final : IMetaDataAssemblyImport_ {
        MetaDataImportImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return outer->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        static HRESULT fill_assembly_metadata(ASSEMBLYMETADATA_ *pMetaData, ULONG maj, ULONG min, ULONG bld, ULONG rev, const char *loc)
        {
            if (!pMetaData) return S_OK;
            ASSEMBLYMETADATA_ snap{};
            if (!tt_mem_writable(pMetaData, sizeof(*pMetaData)) || !tt_peek_copy(&snap, pMetaData, sizeof snap)) return E_POINTER;
            snap.usMajorVersion = (uint16_t)maj;
            snap.usMinorVersion = (uint16_t)min;
            snap.usBuildNumber = (uint16_t)bld;
            snap.usRevisionNumber = (uint16_t)rev;
            HRESULT hr_loc = S_OK;
            if (loc && loc[0]) {
                ULONG out_cch = 0;
                hr_loc = copy_utf8_to_wbuf(loc, snap.szLocale, snap.cbLocale, &out_cch);
                if (hr_loc < 0) return hr_loc;
                snap.cbLocale = out_cch;
            } else {
                snap.cbLocale = 0;
            }
            snap.ulProcessor = 0;
            snap.ulOS = 0;
            if (!tt_poke_copy(pMetaData, &snap, sizeof snap)) return E_POINTER;
            return hr_loc;
        }
        HRESULT WINAPI GetAssemblyProps(uint32_t mda, const void **ppbPublicKey, ULONG *pcbPublicKey, ULONG *pulHashAlgId,
                                        WCHAR *szName, ULONG cchName, ULONG *pchName, ASSEMBLYMETADATA_ *pMetaData, DWORD *pdwAssemblyFlags) override
        {
            if ((mda >> 24) != 32u || (mda & 0x00FFFFFFu) == 0 || (mda & 0x00FFFFFFu) > outer->meta.rows[32])
                return CLDB_E_RECORD_NOTFOUND_;
            size_t name_bytes = 0;
            if ((ppbPublicKey && !tt_mem_writable(ppbPublicKey, sizeof(*ppbPublicKey))) ||
                (pcbPublicKey && !tt_mem_writable(pcbPublicKey, sizeof(*pcbPublicKey))) ||
                (pulHashAlgId && !tt_mem_writable(pulHashAlgId, sizeof(*pulHashAlgId))) ||
                (pdwAssemblyFlags && !tt_mem_writable(pdwAssemblyFlags, sizeof(*pdwAssemblyFlags))) ||
                (pMetaData && !tt_mem_writable(pMetaData, sizeof(*pMetaData))) ||
                (pchName && !tt_mem_writable(pchName, sizeof(*pchName))) ||
                (szName && cchName > 0 && (!tt::checked_mul((size_t)cchName, sizeof(WCHAR), &name_bytes) || !tt_mem_writable(szName, name_bytes))))
                return E_POINTER;
            ULONG rid = mda & 0x00FFFFFFu;
            ULONG halg = 0, maj = 0, min = 0, bld = 0, rev = 0, flg = 0, pkix = 0, nix = 0, lix = 0;
            outer->meta.get_col_raw(32, 0, rid, &halg);
            outer->meta.get_col_raw(32, 1, rid, &maj);
            outer->meta.get_col_raw(32, 2, rid, &min);
            outer->meta.get_col_raw(32, 3, rid, &bld);
            outer->meta.get_col_raw(32, 4, rid, &rev);
            outer->meta.get_col_raw(32, 5, rid, &flg);
            outer->meta.get_col_raw(32, 6, rid, &pkix);
            outer->meta.get_col_raw(32, 7, rid, &nix);
            outer->meta.get_col_raw(32, 8, rid, &lix);
            const uint8_t *pk = nullptr; ULONG pklen = 0;
            outer->meta.get_blob(pkix, &pk, &pklen);
            HRESULT hr_loc = fill_assembly_metadata(pMetaData, maj, min, bld, rev, outer->meta.get_str(lix));
            if (hr_loc < 0) return hr_loc;
            if (ppbPublicKey && !sat_poke_cptr(ppbPublicKey, pk)) return E_POINTER;
            if (pcbPublicKey && !tt::com_poke_u32_ms(pcbPublicKey, pklen)) return E_POINTER;
            if (pulHashAlgId && !tt::com_poke_u32_ms(pulHashAlgId, halg)) return E_POINTER;
            if (pdwAssemblyFlags && !tt::com_poke_u32_ms(pdwAssemblyFlags, flg)) return E_POINTER;
            HRESULT hr_name = copy_utf8_to_wbuf(outer->meta.get_str(nix), szName, cchName, pchName);
            return (hr_name == S_OK && hr_loc == CLDB_S_TRUNCATION_) ? CLDB_S_TRUNCATION_ : hr_name;
        }
        HRESULT WINAPI GetAssemblyRefProps(uint32_t mdar, const void **ppbPublicKeyOrToken, ULONG *pcbPublicKeyOrToken,
                                           WCHAR *szName, ULONG cchName, ULONG *pchName, ASSEMBLYMETADATA_ *pMetaData,
                                           const void **ppbHashValue, ULONG *pcbHashValue, DWORD *pdwAssemblyRefFlags) override
        {
            if ((mdar >> 24) != 35u || (mdar & 0x00FFFFFFu) == 0 || (mdar & 0x00FFFFFFu) > outer->meta.rows[35])
                return CLDB_E_RECORD_NOTFOUND_;
            size_t name_bytes = 0;
            if ((ppbPublicKeyOrToken && !tt_mem_writable(ppbPublicKeyOrToken, sizeof(*ppbPublicKeyOrToken))) ||
                (pcbPublicKeyOrToken && !tt_mem_writable(pcbPublicKeyOrToken, sizeof(*pcbPublicKeyOrToken))) ||
                (ppbHashValue && !tt_mem_writable(ppbHashValue, sizeof(*ppbHashValue))) ||
                (pcbHashValue && !tt_mem_writable(pcbHashValue, sizeof(*pcbHashValue))) ||
                (pdwAssemblyRefFlags && !tt_mem_writable(pdwAssemblyRefFlags, sizeof(*pdwAssemblyRefFlags))) ||
                (pMetaData && !tt_mem_writable(pMetaData, sizeof(*pMetaData))) ||
                (pchName && !tt_mem_writable(pchName, sizeof(*pchName))) ||
                (szName && cchName > 0 && (!tt::checked_mul((size_t)cchName, sizeof(WCHAR), &name_bytes) || !tt_mem_writable(szName, name_bytes))))
                return E_POINTER;
            ULONG rid = mdar & 0x00FFFFFFu;
            ULONG maj = 0, min = 0, bld = 0, rev = 0, flg = 0, pkix = 0, nix = 0, lix = 0, hix = 0;
            outer->meta.get_col_raw(35, 0, rid, &maj);
            outer->meta.get_col_raw(35, 1, rid, &min);
            outer->meta.get_col_raw(35, 2, rid, &bld);
            outer->meta.get_col_raw(35, 3, rid, &rev);
            outer->meta.get_col_raw(35, 4, rid, &flg);
            outer->meta.get_col_raw(35, 5, rid, &pkix);
            outer->meta.get_col_raw(35, 6, rid, &nix);
            outer->meta.get_col_raw(35, 7, rid, &lix);
            outer->meta.get_col_raw(35, 8, rid, &hix);
            const uint8_t *pk = nullptr; ULONG pklen = 0;
            outer->meta.get_blob(pkix, &pk, &pklen);
            const uint8_t *hv = nullptr; ULONG hvlen = 0;
            outer->meta.get_blob(hix, &hv, &hvlen);
            HRESULT hr_loc = fill_assembly_metadata(pMetaData, maj, min, bld, rev, outer->meta.get_str(lix));
            if (hr_loc < 0) return hr_loc;
            if (ppbPublicKeyOrToken && !sat_poke_cptr(ppbPublicKeyOrToken, pk)) return E_POINTER;
            if (pcbPublicKeyOrToken && !tt::com_poke_u32_ms(pcbPublicKeyOrToken, pklen)) return E_POINTER;
            if (ppbHashValue && !sat_poke_cptr(ppbHashValue, hv)) return E_POINTER;
            if (pcbHashValue && !tt::com_poke_u32_ms(pcbHashValue, hvlen)) return E_POINTER;
            if (pdwAssemblyRefFlags && !tt::com_poke_u32_ms(pdwAssemblyRefFlags, flg)) return E_POINTER;
            HRESULT hr_name = copy_utf8_to_wbuf(outer->meta.get_str(nix), szName, cchName, pchName);
            return (hr_name == S_OK && hr_loc == CLDB_S_TRUNCATION_) ? CLDB_S_TRUNCATION_ : hr_name;
        }
        HRESULT WINAPI GetFileProps(uint32_t, WCHAR *, ULONG, ULONG *p, const void **, ULONG *, DWORD *) override
        {
            if (p && !tt::com_poke_u32_ms(p, 0u)) return E_POINTER;
            return CLDB_E_RECORD_NOTFOUND_;
        }
        HRESULT WINAPI GetExportedTypeProps(uint32_t, WCHAR *, ULONG, ULONG *p, uint32_t *, uint32_t *, DWORD *) override
        {
            if (p && !tt::com_poke_u32_ms(p, 0u)) return E_POINTER;
            return CLDB_E_RECORD_NOTFOUND_;
        }
        HRESULT WINAPI GetManifestResourceProps(uint32_t, WCHAR *, ULONG, ULONG *p, uint32_t *, DWORD *, DWORD *) override
        {
            if (p && !tt::com_poke_u32_ms(p, 0u)) return E_POINTER;
            return CLDB_E_RECORD_NOTFOUND_;
        }
        HRESULT WINAPI EnumAssemblyRefs(void **phEnum, uint32_t *rRefs, ULONG cMax, ULONG *pc) override
        {
            return outer->enum_step(phEnum, rRefs, cMax, pc, [&](std::vector<uint32_t> &toks) {
                for (ULONG r = 1; r <= outer->meta.rows[35]; ++r) toks.push_back((35u << 24) | r);
            });
        }
        HRESULT WINAPI EnumFiles(void **phEnum, uint32_t *rFiles, ULONG cMax, ULONG *pc) override
        {
            return outer->enum_step(phEnum, rFiles, cMax, pc, [&](std::vector<uint32_t> &toks) {
                for (ULONG r = 1; r <= outer->meta.rows[38]; ++r) toks.push_back((38u << 24) | r);
            });
        }
        HRESULT WINAPI EnumExportedTypes(void **phEnum, uint32_t *rTypes, ULONG cMax, ULONG *pc) override
        {
            return outer->enum_step(phEnum, rTypes, cMax, pc, [&](std::vector<uint32_t> &toks) {
                for (ULONG r = 1; r <= outer->meta.rows[39]; ++r) toks.push_back((39u << 24) | r);
            });
        }
        HRESULT WINAPI EnumManifestResources(void **phEnum, uint32_t *rRsrcs, ULONG cMax, ULONG *pc) override
        {
            return outer->enum_step(phEnum, rRsrcs, cMax, pc, [&](std::vector<uint32_t> &toks) {
                for (ULONG r = 1; r <= outer->meta.rows[40]; ++r) toks.push_back((40u << 24) | r);
            });
        }
        HRESULT WINAPI GetAssemblyFromScope(uint32_t *ptk) override
        {
            if (outer->meta.rows[32] == 0)
                return tt::com_poke_u32_ms(ptk, 0u) ? CLDB_E_RECORD_NOTFOUND_ : E_POINTER;
            return tt::com_poke_u32_ms(ptk, (32u << 24) | 1u) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI FindExportedTypeByName(const WCHAR *, uint32_t, uint32_t *p) override
        {
            if (p && !tt::com_poke_u32_ms(p, 0u)) return E_POINTER;
            return CLDB_E_RECORD_NOTFOUND_;
        }
        HRESULT WINAPI FindManifestResourceByName(const WCHAR *, uint32_t *p) override
        {
            if (p && !tt::com_poke_u32_ms(p, 0u)) return E_POINTER;
            return CLDB_E_RECORD_NOTFOUND_;
        }
        void WINAPI CloseEnum(void *h) override { outer->CloseEnum(h); }
        HRESULT WINAPI FindAssembliesByName(const WCHAR *szAppBase, const WCHAR *szPrivateBin,
                                            const WCHAR *szAssemblyName, tt::IUnknown **ppIUnk,
                                            ULONG cMax, ULONG *pcAssemblies) override;
    };
    AssemblyImportTearOff asm_import_;
    TablesTearOff tables_;

    MetaDataImportImpl()
    {
        static const WCHAR def_name[] = { 'T','i','t','a','n','i','a','S','c','o','p','e',0 };
        scope_name = def_name;
        tables_.outer = this;
        asm_import_.outer = this;
    }
    ~MetaDataImportImpl()
    {
        for (CorEnum *e : enums_) delete e;
        pthread_mutex_destroy(&enum_lock_);
        free(image);
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID id{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IMetaDataImport_ || id == IID_IMetaDataImport2_)
            return tt::com_publish(out, static_cast<IMetaDataImport2_ *>(this), this);
        if (id == IID_IMetaDataTables_)
            return tt::com_publish(out, static_cast<IMetaDataTables_ *>(&tables_), this);
        if (id == IID_IMetaDataAssemblyImport_)
            return tt::com_publish(out, static_cast<IMetaDataAssemblyImport_ *>(&asm_import_), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }

    void WINAPI CloseEnum(void *h) override
    {
        if (!h) return;
        uintptr_t hid = (uintptr_t)h;
        CorEnum *del = nullptr;
        {
            tt::SysvScopedLock l(enum_lock_);
            for (auto it = enums_.begin(); it != enums_.end(); ++it) {
                if ((*it)->id == hid) { del = *it; enums_.erase(it); break; }
            }
        }
        delete del;
    }
    HRESULT WINAPI CountEnum(void *h, ULONG *c) override
    {
        if (!tt::com_poke_u32_ms(c, 0u)) return E_POINTER;
        if (!h) return S_OK;
        uintptr_t hid = (uintptr_t)h;
        ULONG cnt = 0;
        bool found = false;
        {
            tt::ScopedLock l(enum_lock_);
            for (CorEnum *p : enums_) {
                if (p->id == hid) { cnt = (ULONG)p->tokens.size(); found = true; break; }
            }
        }
        if (!found) return E_INVALIDARG;
        return tt::com_poke_u32_ms(c, cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI ResetEnum(void *h, ULONG pos) override
    {
        if (!h) return S_OK;
        uintptr_t hid = (uintptr_t)h;
        tt::ScopedLock l(enum_lock_);
        for (CorEnum *p : enums_) {
            if (p->id == hid) { p->pos = std::min((size_t)pos, p->tokens.size()); return S_OK; }
        }
        return E_INVALIDARG;
    }
    HRESULT WINAPI EnumTypeDefs(void **phEnum, uint32_t *rTypeDefs, ULONG cMax, ULONG *pc) override
    {
        return enum_step(phEnum, rTypeDefs, cMax, pc, [&](std::vector<uint32_t> &toks) {
            /* ECMA-335: row 1 is <Module> and omitted from EnumTypeDefs */
            for (ULONG r = 2; r <= meta.rows[2]; ++r) toks.push_back(0x02000000u | r);
        });
    }
    HRESULT WINAPI EnumInterfaceImpls(void **phEnum, uint32_t td, uint32_t *rImpls, ULONG cMax, ULONG *pc) override
    {
        return enum_step(phEnum, rImpls, cMax, pc, [&](std::vector<uint32_t> &toks) {
            if ((td >> 24) != 2u || (td & 0x00FFFFFFu) == 0) return;
            ULONG td_rid = td & 0x00FFFFFFu;
            for (ULONG r = 1; r <= meta.rows[9]; ++r) {
                ULONG cls = 0;
                if (meta.get_col_raw(9, 0, r, &cls) && cls == td_rid)
                    toks.push_back(0x09000000u | r);
            }
        });
    }
    HRESULT WINAPI EnumTypeRefs(void **phEnum, uint32_t *rTypeRefs, ULONG cMax, ULONG *pc) override
    {
        return enum_step(phEnum, rTypeRefs, cMax, pc, [&](std::vector<uint32_t> &toks) {
            for (ULONG r = 1; r <= meta.rows[1]; ++r) toks.push_back(0x01000000u | r);
        });
    }
    HRESULT WINAPI FindTypeDefByName(const WCHAR *szTypeDef, uint32_t tkEnclosing, uint32_t *ptd) override
    {
        if (!szTypeDef || !tt::com_poke_u32_ms(ptd, 0u)) return E_INVALIDARG;
        std::string target;
        if (!wstr_to_utf8(szTypeDef, target)) return E_INVALIDARG;
        if (tkEnclosing != 0) {
            if ((tkEnclosing >> 24) != 2u || (tkEnclosing & 0x00FFFFFFu) == 0) return CLDB_E_RECORD_NOTFOUND_;
            ULONG enc_rid = tkEnclosing & 0x00FFFFFFu;
            for (ULONG r = 1; r <= meta.rows[41]; ++r) {
                ULONG nrid = 0, erid = 0;
                if (!meta.get_col_raw(41, 0, r, &nrid) || !meta.get_col_raw(41, 1, r, &erid) || erid != enc_rid) continue;
                ULONG nix = 0;
                if (meta.get_col_raw(2, 1, nrid, &nix) && target == meta.get_str(nix))
                    return tt::com_poke_u32_ms(ptd, 0x02000000u | (nrid & 0x00FFFFFFu)) ? S_OK : E_POINTER;
            }
            return CLDB_E_RECORD_NOTFOUND_;
        }
        for (ULONG r = 1; r <= meta.rows[2]; ++r) {
            ULONG nix = 0, nsix = 0;
            if (!meta.get_col_raw(2, 1, r, &nix) || !meta.get_col_raw(2, 2, r, &nsix)) continue;
            if (meta.type_full_name(nsix, nix) == target)
                return tt::com_poke_u32_ms(ptd, 0x02000000u | r) ? S_OK : E_POINTER;
        }
        return CLDB_E_RECORD_NOTFOUND_;
    }
    HRESULT WINAPI GetScopeProps(WCHAR *szName, ULONG cchName, ULONG *pchName, GUID *pmvid) override
    {
        size_t name_bytes = 0;
        if ((pmvid && !tt_mem_writable(pmvid, sizeof(*pmvid))) ||
            (pchName && !tt_mem_writable(pchName, sizeof(*pchName))) ||
            (szName && cchName > 0 && (!tt::checked_mul((size_t)cchName, sizeof(WCHAR), &name_bytes) || !tt_mem_writable(szName, name_bytes))))
            return E_POINTER;
        if (pmvid) {
            ULONG mix = 0;
            const GUID *g = nullptr;
            if (meta.rows[0] >= 1 && meta.get_col_raw(0, 2, 1, &mix) && mix > 0 &&
                tables_.GetGuid(mix, &g) == S_OK && g) {
                if (!tt_poke_copy(pmvid, g, sizeof(GUID))) return E_POINTER;
            } else {
                if (!tt_poke_copy(pmvid, &mvid, sizeof(GUID))) return E_POINTER;
            }
        }
        if (meta.rows[0] >= 1) {
            ULONG nix = 0;
            if (meta.get_col_raw(0, 1, 1, &nix))
                return copy_utf8_to_wbuf(meta.get_str(nix), szName, cchName, pchName);
        }
        ULONG need = (ULONG)scope_name.size() + 1;
        if (pchName && !tt::com_poke_u32_ms(pchName, need)) return E_POINTER;
        if (szName && cchName > 0) {
            ULONG copy = (need <= cchName) ? (ULONG)scope_name.size() : (cchName - 1);
            if (copy && !tt_poke_copy(szName, scope_name.data(), (size_t)copy * sizeof(WCHAR))) return E_POINTER;
            if (!tt_probe_poke_u16(&szName[copy], 0u)) return E_POINTER;
            if (cchName < need) return CLDB_S_TRUNCATION_;
        }
        return S_OK;
    }
    HRESULT WINAPI GetModuleFromScope(uint32_t *pmd) override
    {
        return tt::com_poke_u32_ms(pmd, 0x00000001u /* mdtModule | 1 */) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetTypeDefProps(uint32_t td, WCHAR *szTypeDef, ULONG cchTypeDef, ULONG *pchTypeDef, DWORD *pdwTypeDefFlags, uint32_t *ptkExtends) override
    {
        if ((td >> 24) != 2u || (td & 0x00FFFFFFu) == 0 || (td & 0x00FFFFFFu) > meta.rows[2])
            return CLDB_E_RECORD_NOTFOUND_;
        size_t name_bytes = 0;
        if ((pdwTypeDefFlags && !tt_mem_writable(pdwTypeDefFlags, sizeof(*pdwTypeDefFlags))) ||
            (ptkExtends && !tt_mem_writable(ptkExtends, sizeof(*ptkExtends))) ||
            (pchTypeDef && !tt_mem_writable(pchTypeDef, sizeof(*pchTypeDef))) ||
            (szTypeDef && cchTypeDef > 0 && (!tt::checked_mul((size_t)cchTypeDef, sizeof(WCHAR), &name_bytes) || !tt_mem_writable(szTypeDef, name_bytes))))
            return E_POINTER;
        ULONG rid = td & 0x00FFFFFFu;
        ULONG flags = 0, nix = 0, nsix = 0, ext = 0;
        meta.get_col_raw(2, 0, rid, &flags);
        meta.get_col_raw(2, 1, rid, &nix);
        meta.get_col_raw(2, 2, rid, &nsix);
        meta.get_col_val(2, 3, rid, &ext);
        if (pdwTypeDefFlags && !tt::com_poke_u32_ms(pdwTypeDefFlags, flags)) return E_POINTER;
        if (ptkExtends) {
            /* Win11: nil Extends returns mdTypeRefNil (0x01000000) */
            if (!tt::com_poke_u32_ms(ptkExtends, ((ext & 0x00FFFFFFu) == 0) ? 0x01000000u : ext)) return E_POINTER;
        }
        std::string full = meta.type_full_name(nsix, nix);
        return copy_utf8_to_wbuf(full.c_str(), szTypeDef, cchTypeDef, pchTypeDef);
    }
    HRESULT WINAPI GetInterfaceImplProps(uint32_t iiImpl, uint32_t *pClass, uint32_t *ptkIface) override
    {
        if ((iiImpl >> 24) != 9u || (iiImpl & 0x00FFFFFFu) == 0 || (iiImpl & 0x00FFFFFFu) > meta.rows[9])
            return CLDB_E_RECORD_NOTFOUND_;
        if ((pClass && !tt_mem_writable(pClass, sizeof(*pClass))) ||
            (ptkIface && !tt_mem_writable(ptkIface, sizeof(*ptkIface))))
            return E_POINTER;
        ULONG rid = iiImpl & 0x00FFFFFFu;
        ULONG cls = 0, iface = 0;
        meta.get_col_raw(9, 0, rid, &cls);
        meta.get_col_val(9, 1, rid, &iface);
        if (pClass && !tt::com_poke_u32_ms(pClass, 0x02000000u | (cls & 0x00FFFFFFu))) return E_POINTER;
        if (ptkIface && !tt::com_poke_u32_ms(ptkIface, iface)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetTypeRefProps(uint32_t tr, uint32_t *ptkScope, WCHAR *szName, ULONG cchName, ULONG *pchName) override
    {
        if ((tr >> 24) != 1u || (tr & 0x00FFFFFFu) == 0 || (tr & 0x00FFFFFFu) > meta.rows[1])
            return CLDB_E_RECORD_NOTFOUND_;
        size_t name_bytes = 0;
        if ((ptkScope && !tt_mem_writable(ptkScope, sizeof(*ptkScope))) ||
            (pchName && !tt_mem_writable(pchName, sizeof(*pchName))) ||
            (szName && cchName > 0 && (!tt::checked_mul((size_t)cchName, sizeof(WCHAR), &name_bytes) || !tt_mem_writable(szName, name_bytes))))
            return E_POINTER;
        ULONG rid = tr & 0x00FFFFFFu;
        ULONG scope = 0, nix = 0, nsix = 0;
        meta.get_col_val(1, 0, rid, &scope);
        meta.get_col_raw(1, 1, rid, &nix);
        meta.get_col_raw(1, 2, rid, &nsix);
        if (ptkScope && !tt::com_poke_u32_ms(ptkScope, scope)) return E_POINTER;
        std::string full = meta.type_full_name(nsix, nix);
        return copy_utf8_to_wbuf(full.c_str(), szName, cchName, pchName);
    }
    HRESULT WINAPI ResolveTypeRef(uint32_t, const GUID &, tt::IUnknown **pp, uint32_t *ptd) override
    {
        if ((pp && !tt_mem_writable(pp, sizeof(*pp))) || (ptd && !tt_mem_writable(ptd, sizeof(*ptd))))
            return E_POINTER;
        if (pp && !tt::com_clear(pp)) return E_POINTER;
        if (ptd && !tt::com_poke_u32_ms(ptd, 0u)) return E_POINTER;
        return CLDB_E_RECORD_NOTFOUND_;
    }
    HRESULT WINAPI EnumMembers(void **phEnum, uint32_t cl, uint32_t *rMembers, ULONG cMax, ULONG *pc) override
    {
        return EnumMembersWithName(phEnum, cl, nullptr, rMembers, cMax, pc);
    }
    [[gnu::noinline]] HRESULT WINAPI EnumMembersWithName(void **phEnum, uint32_t cl, const WCHAR *szName, uint32_t *rMembers, ULONG cMax, ULONG *pc) override
    {
        std::string filter;
        bool has_filter = false;
        if (szName) {
            if (!wstr_to_utf8(szName, filter)) return E_INVALIDARG;
            has_filter = true;
        }
        return enum_step(phEnum, rMembers, cMax, pc, [&](std::vector<uint32_t> &toks) {
            ULONG td_rid = (cl == 0) ? 1u : (((cl >> 24) == 2u) ? (cl & 0x00FFFFFFu) : 0u);
            if (td_rid == 0 || td_rid > meta.rows[2]) return;
            ULONG ms = 1, me = 1, fs = 1, fe = 1;
            meta.typedef_list_range(td_rid, 5, 6, &ms, &me);
            for (ULONG r = ms; r < me; ++r) {
                ULONG nix = 0;
                if (has_filter && (!meta.get_col_raw(6, 3, r, &nix) || filter != meta.get_str(nix))) continue;
                toks.push_back(0x06000000u | r);
            }
            meta.typedef_list_range(td_rid, 4, 4, &fs, &fe);
            for (ULONG r = fs; r < fe; ++r) {
                ULONG nix = 0;
                if (has_filter && (!meta.get_col_raw(4, 1, r, &nix) || filter != meta.get_str(nix))) continue;
                toks.push_back(0x04000000u | r);
            }
        });
    }
    HRESULT WINAPI EnumMethods(void **phEnum, uint32_t cl, uint32_t *rMethods, ULONG cMax, ULONG *pc) override
    {
        return EnumMethodsWithName(phEnum, cl, nullptr, rMethods, cMax, pc);
    }
    [[gnu::noinline]] HRESULT WINAPI EnumMethodsWithName(void **phEnum, uint32_t cl, const WCHAR *szName, uint32_t *rMethods, ULONG cMax, ULONG *pc) override
    {
        std::string filter;
        bool has_filter = false;
        if (szName) {
            if (!wstr_to_utf8(szName, filter)) return E_INVALIDARG;
            has_filter = true;
        }
        return enum_step(phEnum, rMethods, cMax, pc, [&](std::vector<uint32_t> &toks) {
            ULONG td_rid = (cl == 0) ? 1u : (((cl >> 24) == 2u) ? (cl & 0x00FFFFFFu) : 0u);
            if (td_rid == 0 || td_rid > meta.rows[2]) return;
            ULONG ms = 1, me = 1;
            meta.typedef_list_range(td_rid, 5, 6, &ms, &me);
            for (ULONG r = ms; r < me; ++r) {
                ULONG nix = 0;
                if (has_filter && (!meta.get_col_raw(6, 3, r, &nix) || filter != meta.get_str(nix))) continue;
                toks.push_back(0x06000000u | r);
            }
        });
    }
    HRESULT WINAPI EnumFields(void **phEnum, uint32_t cl, uint32_t *rFields, ULONG cMax, ULONG *pc) override
    {
        return EnumFieldsWithName(phEnum, cl, nullptr, rFields, cMax, pc);
    }
    [[gnu::noinline]] HRESULT WINAPI EnumFieldsWithName(void **phEnum, uint32_t cl, const WCHAR *szName, uint32_t *rFields, ULONG cMax, ULONG *pc) override
    {
        std::string filter;
        bool has_filter = false;
        if (szName) {
            if (!wstr_to_utf8(szName, filter)) return E_INVALIDARG;
            has_filter = true;
        }
        return enum_step(phEnum, rFields, cMax, pc, [&](std::vector<uint32_t> &toks) {
            ULONG td_rid = (cl == 0) ? 1u : (((cl >> 24) == 2u) ? (cl & 0x00FFFFFFu) : 0u);
            if (td_rid == 0 || td_rid > meta.rows[2]) return;
            ULONG fs = 1, fe = 1;
            meta.typedef_list_range(td_rid, 4, 4, &fs, &fe);
            for (ULONG r = fs; r < fe; ++r) {
                ULONG nix = 0;
                if (has_filter && (!meta.get_col_raw(4, 1, r, &nix) || filter != meta.get_str(nix))) continue;
                toks.push_back(0x04000000u | r);
            }
        });
    }
    HRESULT WINAPI EnumParams(void **phEnum, uint32_t mb, uint32_t *rParams, ULONG cMax, ULONG *pc) override
    {
        return enum_step(phEnum, rParams, cMax, pc, [&](std::vector<uint32_t> &toks) {
            if ((mb >> 24) != 6u || (mb & 0x00FFFFFFu) == 0 || (mb & 0x00FFFFFFu) > meta.rows[6]) return;
            ULONG mrid = mb & 0x00FFFFFFu;
            ULONG ps = 1, pe = meta.rows[8] + 1;
            if (!meta.get_col_raw(6, 5, mrid, &ps)) return;
            if (mrid < meta.rows[6]) meta.get_col_raw(6, 5, mrid + 1, &pe);
            if (ps < 1) ps = 1;
            if (pe > meta.rows[8] + 1) pe = meta.rows[8] + 1;
            for (ULONG r = ps; r < pe; ++r) toks.push_back(0x08000000u | r);
        });
    }
    HRESULT WINAPI EnumMemberRefs(void **phEnum, uint32_t tkParent, uint32_t *rMemberRefs, ULONG cMax, ULONG *pc) override
    {
        return enum_step(phEnum, rMemberRefs, cMax, pc, [&](std::vector<uint32_t> &toks) {
            for (ULONG r = 1; r <= meta.rows[10]; ++r) {
                ULONG cls = 0;
                if (tkParent == 0 || (meta.get_col_val(10, 0, r, &cls) && cls == tkParent))
                    toks.push_back(0x0A000000u | r);
            }
        });
    }
    HRESULT WINAPI EnumMethodImpls(void **, uint32_t, uint32_t *, uint32_t *, ULONG, ULONG *c) override { if (c && !tt::com_poke_u32_ms(c, 0u)) return E_POINTER; return S_FALSE; }
    HRESULT WINAPI EnumPermissionSets(void **, uint32_t, DWORD, uint32_t *, ULONG, ULONG *c) override { if (c && !tt::com_poke_u32_ms(c, 0u)) return E_POINTER; return S_FALSE; }
    HRESULT WINAPI FindMember(uint32_t td, const WCHAR *szName, const uint8_t *pvSig, ULONG cbSig, uint32_t *pmb) override
    {
        if (!szName || !pmb || !tt_mem_writable(pmb, sizeof(*pmb))) return E_INVALIDARG;
        HRESULT hr = FindMethod(td, szName, pvSig, cbSig, pmb);
        if (hr == S_OK) return S_OK;
        return FindField(td, szName, pvSig, cbSig, pmb);
    }
    [[gnu::noinline]] HRESULT WINAPI FindMethod(uint32_t td, const WCHAR *szName, const uint8_t *pvSig, ULONG cbSig, uint32_t *pmb) override
    {
        if (!szName || !pmb || !tt_mem_writable(pmb, sizeof(*pmb))) return E_INVALIDARG;
        tt::TryBuf sig_buf;
        if (cbSig > 0) {
            if (!pvSig || !tt_mem_readable(pvSig, cbSig)) return E_INVALIDARG;
            if (!sig_buf.resize(cbSig)) return E_OUTOFMEMORY;
            if (!tt_peek_copy(sig_buf.bytes(), pvSig, cbSig)) return E_INVALIDARG;
        }
        if (!tt::com_poke_u32_ms(pmb, 0u)) return E_POINTER;
        std::string target;
        if (!wstr_to_utf8(szName, target)) return E_INVALIDARG;
        ULONG td_rid = (td == 0) ? 1u : (((td >> 24) == 2u) ? (td & 0x00FFFFFFu) : 0u);
        if (td_rid == 0 || td_rid > meta.rows[2]) return CLDB_E_RECORD_NOTFOUND_;
        ULONG ms = 1, me = 1;
        meta.typedef_list_range(td_rid, 5, 6, &ms, &me);
        for (ULONG r = ms; r < me; ++r) {
            ULONG nix = 0, six = 0;
            if (!meta.get_col_raw(6, 3, r, &nix) || target != meta.get_str(nix)) continue;
            if (cbSig > 0) {
                const uint8_t *sdata = nullptr; ULONG slen = 0;
                if (!meta.get_col_raw(6, 4, r, &six) || !meta.get_blob(six, &sdata, &slen) ||
                    slen != cbSig || memcmp(sdata, sig_buf.data(), cbSig) != 0)
                    continue;
            }
            return tt::com_poke_u32_ms(pmb, 0x06000000u | r) ? S_OK : E_POINTER;
        }
        return CLDB_E_RECORD_NOTFOUND_;
    }
    [[gnu::noinline]] HRESULT WINAPI FindField(uint32_t td, const WCHAR *szName, const uint8_t *pvSig, ULONG cbSig, uint32_t *pmb) override
    {
        if (!szName || !pmb || !tt_mem_writable(pmb, sizeof(*pmb))) return E_INVALIDARG;
        tt::TryBuf sig_buf;
        if (cbSig > 0) {
            if (!pvSig || !tt_mem_readable(pvSig, cbSig)) return E_INVALIDARG;
            if (!sig_buf.resize(cbSig)) return E_OUTOFMEMORY;
            if (!tt_peek_copy(sig_buf.bytes(), pvSig, cbSig)) return E_INVALIDARG;
        }
        if (!tt::com_poke_u32_ms(pmb, 0u)) return E_POINTER;
        std::string target;
        if (!wstr_to_utf8(szName, target)) return E_INVALIDARG;
        ULONG td_rid = (td == 0) ? 1u : (((td >> 24) == 2u) ? (td & 0x00FFFFFFu) : 0u);
        if (td_rid == 0 || td_rid > meta.rows[2]) return CLDB_E_RECORD_NOTFOUND_;
        ULONG fs = 1, fe = 1;
        meta.typedef_list_range(td_rid, 4, 4, &fs, &fe);
        for (ULONG r = fs; r < fe; ++r) {
            ULONG nix = 0, six = 0;
            if (!meta.get_col_raw(4, 1, r, &nix) || target != meta.get_str(nix)) continue;
            if (cbSig > 0) {
                const uint8_t *sdata = nullptr; ULONG slen = 0;
                if (!meta.get_col_raw(4, 2, r, &six) || !meta.get_blob(six, &sdata, &slen) ||
                    slen != cbSig || memcmp(sdata, sig_buf.data(), cbSig) != 0)
                    continue;
            }
            return tt::com_poke_u32_ms(pmb, 0x04000000u | r) ? S_OK : E_POINTER;
        }
        return CLDB_E_RECORD_NOTFOUND_;
    }
    HRESULT WINAPI FindMemberRef(uint32_t td, const WCHAR *szName, const uint8_t *pvSig, ULONG cbSig, uint32_t *pmr) override
    {
        if (!szName || !pmr || !tt_mem_writable(pmr, sizeof(*pmr))) return E_INVALIDARG;
        tt::TryBuf sig_buf;
        if (cbSig > 0) {
            if (!pvSig || !tt_mem_readable(pvSig, cbSig)) return E_INVALIDARG;
            if (!sig_buf.resize(cbSig)) return E_OUTOFMEMORY;
            if (!tt_peek_copy(sig_buf.bytes(), pvSig, cbSig)) return E_INVALIDARG;
        }
        if (!tt::com_poke_u32_ms(pmr, 0u)) return E_POINTER;
        std::string target;
        if (!wstr_to_utf8(szName, target)) return E_INVALIDARG;
        for (ULONG r = 1; r <= meta.rows[10]; ++r) {
            ULONG cls = 0, nix = 0, six = 0;
            if (td != 0 && (!meta.get_col_val(10, 0, r, &cls) || cls != td)) continue;
            if (!meta.get_col_raw(10, 1, r, &nix) || target != meta.get_str(nix)) continue;
            if (cbSig > 0) {
                const uint8_t *sdata = nullptr; ULONG slen = 0;
                if (!meta.get_col_raw(10, 2, r, &six) || !meta.get_blob(six, &sdata, &slen) ||
                    slen != cbSig || memcmp(sdata, sig_buf.data(), cbSig) != 0)
                    continue;
            }
            return tt::com_poke_u32_ms(pmr, 0x0A000000u | r) ? S_OK : E_POINTER;
        }
        return CLDB_E_RECORD_NOTFOUND_;
    }
    HRESULT WINAPI GetMethodProps(uint32_t mb, uint32_t *pClass, WCHAR *szMethod, ULONG cchMethod, ULONG *pchMethod,
                                  DWORD *pdwAttr, const uint8_t **ppvSigBlob, ULONG *pcbSigBlob, ULONG *pulCodeRVA, DWORD *pdwImplFlags) override
    {
        if ((mb >> 24) != 6u || (mb & 0x00FFFFFFu) == 0 || (mb & 0x00FFFFFFu) > meta.rows[6])
            return CLDB_E_RECORD_NOTFOUND_;
        size_t name_bytes = 0;
        if ((pClass && !tt_mem_writable(pClass, sizeof(*pClass))) ||
            (pdwAttr && !tt_mem_writable(pdwAttr, sizeof(*pdwAttr))) ||
            (pdwImplFlags && !tt_mem_writable(pdwImplFlags, sizeof(*pdwImplFlags))) ||
            (pulCodeRVA && !tt_mem_writable(pulCodeRVA, sizeof(*pulCodeRVA))) ||
            (ppvSigBlob && !tt_mem_writable(ppvSigBlob, sizeof(*ppvSigBlob))) ||
            (pcbSigBlob && !tt_mem_writable(pcbSigBlob, sizeof(*pcbSigBlob))) ||
            (pchMethod && !tt_mem_writable(pchMethod, sizeof(*pchMethod))) ||
            (szMethod && cchMethod > 0 && (!tt::checked_mul((size_t)cchMethod, sizeof(WCHAR), &name_bytes) || !tt_mem_writable(szMethod, name_bytes))))
            return E_POINTER;
        ULONG rid = mb & 0x00FFFFFFu;
        ULONG rva = 0, impl = 0, flags = 0, nix = 0, six = 0;
        meta.get_col_raw(6, 0, rid, &rva);
        meta.get_col_raw(6, 1, rid, &impl);
        meta.get_col_raw(6, 2, rid, &flags);
        meta.get_col_raw(6, 3, rid, &nix);
        meta.get_col_raw(6, 4, rid, &six);
        if (pClass) {
            ULONG td = meta.owner_typedef_for_list(rid, 5, 6);
            if (!tt::com_poke_u32_ms(pClass, td ? (0x02000000u | td) : 0x02000000u)) return E_POINTER;
        }
        if (pdwAttr && !tt::com_poke_u32_ms(pdwAttr, flags)) return E_POINTER;
        if (pdwImplFlags && !tt::com_poke_u32_ms(pdwImplFlags, impl)) return E_POINTER;
        if (pulCodeRVA && !tt::com_poke_u32_ms(pulCodeRVA, rva)) return E_POINTER;
        if (ppvSigBlob || pcbSigBlob) {
            const uint8_t *sdata = nullptr; ULONG slen = 0;
            meta.get_blob(six, &sdata, &slen);
            if (ppvSigBlob && !sat_poke_cptr(ppvSigBlob, sdata)) return E_POINTER;
            if (pcbSigBlob && !tt::com_poke_u32_ms(pcbSigBlob, slen)) return E_POINTER;
        }
        return copy_utf8_to_wbuf(meta.get_str(nix), szMethod, cchMethod, pchMethod);
    }
    HRESULT WINAPI GetMemberRefProps(uint32_t mr, uint32_t *ptk, WCHAR *szMember, ULONG cchMember, ULONG *pchMember,
                                     const uint8_t **ppvSigBlob, ULONG *pbSig) override
    {
        if ((mr >> 24) != 10u || (mr & 0x00FFFFFFu) == 0 || (mr & 0x00FFFFFFu) > meta.rows[10])
            return CLDB_E_RECORD_NOTFOUND_;
        size_t name_bytes = 0;
        if ((ptk && !tt_mem_writable(ptk, sizeof(*ptk))) ||
            (ppvSigBlob && !tt_mem_writable(ppvSigBlob, sizeof(*ppvSigBlob))) ||
            (pbSig && !tt_mem_writable(pbSig, sizeof(*pbSig))) ||
            (pchMember && !tt_mem_writable(pchMember, sizeof(*pchMember))) ||
            (szMember && cchMember > 0 && (!tt::checked_mul((size_t)cchMember, sizeof(WCHAR), &name_bytes) || !tt_mem_writable(szMember, name_bytes))))
            return E_POINTER;
        ULONG rid = mr & 0x00FFFFFFu;
        ULONG cls = 0, nix = 0, six = 0;
        meta.get_col_val(10, 0, rid, &cls);
        meta.get_col_raw(10, 1, rid, &nix);
        meta.get_col_raw(10, 2, rid, &six);
        if (ptk && !tt::com_poke_u32_ms(ptk, cls)) return E_POINTER;
        if (ppvSigBlob || pbSig) {
            const uint8_t *sdata = nullptr; ULONG slen = 0;
            meta.get_blob(six, &sdata, &slen);
            if (ppvSigBlob && !sat_poke_cptr(ppvSigBlob, sdata)) return E_POINTER;
            if (pbSig && !tt::com_poke_u32_ms(pbSig, slen)) return E_POINTER;
        }
        return copy_utf8_to_wbuf(meta.get_str(nix), szMember, cchMember, pchMember);
    }
    HRESULT WINAPI EnumProperties(void **phEnum, uint32_t td, uint32_t *rProps, ULONG cMax, ULONG *pc) override
    {
        return enum_step(phEnum, rProps, cMax, pc, [&](std::vector<uint32_t> &toks) {
            if ((td >> 24) != 2u || (td & 0x00FFFFFFu) == 0) return;
            ULONG ps = 1, pe = 1;
            meta.typedef_prop_range(td & 0x00FFFFFFu, &ps, &pe);
            for (ULONG r = ps; r < pe; ++r) toks.push_back(0x17000000u | r);
        });
    }
    HRESULT WINAPI EnumEvents(void **, uint32_t, uint32_t *, ULONG, ULONG *c) override
    {
        if (c && !tt::com_poke_u32_ms(c, 0u)) return E_POINTER;
        return S_FALSE;
    }
    HRESULT WINAPI GetEventProps(uint32_t, uint32_t *, WCHAR *, ULONG, ULONG *p, DWORD *, uint32_t *, uint32_t *, uint32_t *, uint32_t *, uint32_t *, ULONG, ULONG *po) override
    {
        if ((p && !tt_mem_writable(p, sizeof(*p))) || (po && !tt_mem_writable(po, sizeof(*po)))) return E_POINTER;
        if (p && !tt::com_poke_u32_ms(p, 0u)) return E_POINTER;
        if (po && !tt::com_poke_u32_ms(po, 0u)) return E_POINTER;
        return CLDB_E_RECORD_NOTFOUND_;
    }
    HRESULT WINAPI EnumMethodSemantics(void **, uint32_t, uint32_t *, ULONG, ULONG *c) override
    {
        if (c && !tt::com_poke_u32_ms(c, 0u)) return E_POINTER;
        return S_FALSE;
    }
    HRESULT WINAPI GetMethodSemantics(uint32_t, uint32_t, DWORD *p) override
    {
        if (p && !tt::com_poke_u32_ms(p, 0u)) return E_POINTER;
        return CLDB_E_RECORD_NOTFOUND_;
    }
    HRESULT WINAPI GetClassLayout(uint32_t, DWORD *, void *, ULONG, ULONG *pc, ULONG *) override
    {
        if (pc && !tt::com_poke_u32_ms(pc, 0u)) return E_POINTER;
        return CLDB_E_RECORD_NOTFOUND_;
    }
    HRESULT WINAPI GetFieldMarshal(uint32_t, const uint8_t **, ULONG *p) override
    {
        if (p && !tt::com_poke_u32_ms(p, 0u)) return E_POINTER;
        return CLDB_E_RECORD_NOTFOUND_;
    }
    HRESULT WINAPI GetRVA(uint32_t, ULONG *, DWORD *) override { return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetPermissionSetProps(uint32_t, DWORD *, const void **, ULONG *p) override
    {
        if (p && !tt::com_poke_u32_ms(p, 0u)) return E_POINTER;
        return CLDB_E_RECORD_NOTFOUND_;
    }
    HRESULT WINAPI GetSigFromToken(uint32_t mdSig, const uint8_t **ppvSig, ULONG *pcbSig) override
    {
        if ((mdSig >> 24) != 17u || (mdSig & 0x00FFFFFFu) == 0 || (mdSig & 0x00FFFFFFu) > meta.rows[17])
            return CLDB_E_RECORD_NOTFOUND_;
        if ((ppvSig && !tt_mem_writable(ppvSig, sizeof(*ppvSig))) ||
            (pcbSig && !tt_mem_writable(pcbSig, sizeof(*pcbSig))))
            return E_POINTER;
        ULONG six = 0;
        meta.get_col_raw(17, 0, mdSig & 0x00FFFFFFu, &six);
        const uint8_t *sdata = nullptr; ULONG slen = 0;
        if (!meta.get_blob(six, &sdata, &slen)) return CLDB_E_FILE_CORRUPT_;
        if (ppvSig && !sat_poke_cptr(ppvSig, sdata)) return E_POINTER;
        if (pcbSig && !tt::com_poke_u32_ms(pcbSig, slen)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetModuleRefProps(uint32_t mur, WCHAR *szName, ULONG cchName, ULONG *pchName) override
    {
        if ((mur >> 24) != 26u || (mur & 0x00FFFFFFu) == 0 || (mur & 0x00FFFFFFu) > meta.rows[26])
            return CLDB_E_RECORD_NOTFOUND_;
        ULONG nix = 0;
        meta.get_col_raw(26, 0, mur & 0x00FFFFFFu, &nix);
        return copy_utf8_to_wbuf(meta.get_str(nix), szName, cchName, pchName);
    }
    HRESULT WINAPI EnumModuleRefs(void **phEnum, uint32_t *rModuleRefs, ULONG cmax, ULONG *pc) override
    {
        return enum_step(phEnum, rModuleRefs, cmax, pc, [&](std::vector<uint32_t> &toks) {
            for (ULONG r = 1; r <= meta.rows[26]; ++r) toks.push_back((26u << 24) | r);
        });
    }
    HRESULT WINAPI GetTypeSpecFromToken(uint32_t typespec, const uint8_t **ppvSig, ULONG *pcbSig) override
    {
        if ((typespec >> 24) != 27u || (typespec & 0x00FFFFFFu) == 0 || (typespec & 0x00FFFFFFu) > meta.rows[27])
            return CLDB_E_RECORD_NOTFOUND_;
        if ((ppvSig && !tt_mem_writable(ppvSig, sizeof(*ppvSig))) ||
            (pcbSig && !tt_mem_writable(pcbSig, sizeof(*pcbSig))))
            return E_POINTER;
        ULONG six = 0;
        meta.get_col_raw(27, 0, typespec & 0x00FFFFFFu, &six);
        const uint8_t *sdata = nullptr; ULONG slen = 0;
        if (!meta.get_blob(six, &sdata, &slen)) return CLDB_E_FILE_CORRUPT_;
        if (ppvSig && !sat_poke_cptr(ppvSig, sdata)) return E_POINTER;
        if (pcbSig && !tt::com_poke_u32_ms(pcbSig, slen)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetNameFromToken(uint32_t tk, const char **pszUtf8NamePtr) override
    {
        if (!pszUtf8NamePtr || !sat_clear_cptr(pszUtf8NamePtr)) return E_POINTER;
        ULONG tbl = (tk >> 24) & 0xFFu;
        ULONG rid = tk & 0x00FFFFFFu;
        ULONG name_col = 0xFFFFFFFFu;
        switch (tbl) {
            case 0: case 1: case 2: case 4: case 10: case 20: case 23: name_col = 1; break;
            case 6: case 42: name_col = 3; break;
            case 8: name_col = 2; break;
            case 26: name_col = 0; break;
            case 32: name_col = 7; break;
            case 35: name_col = 6; break;
            default: return CLDB_E_RECORD_NOTFOUND_;
        }
        ULONG nix = 0;
        if (!meta.get_col_raw(tbl, name_col, rid, &nix)) return CLDB_E_RECORD_NOTFOUND_;
        return sat_poke_cptr(pszUtf8NamePtr, meta.get_str(nix)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI EnumUnresolvedMethods(void **, uint32_t *, ULONG, ULONG *c) override { if (c && !tt::com_poke_u32_ms(c, 0u)) return E_POINTER; return S_FALSE; }
    HRESULT WINAPI GetUserString(uint32_t, WCHAR *, ULONG, ULONG *p) override { if (p && !tt::com_poke_u32_ms(p, 0u)) return E_POINTER; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI GetPinvokeMap(uint32_t, DWORD *, WCHAR *, ULONG, ULONG *p, uint32_t *) override { if (p && !tt::com_poke_u32_ms(p, 0u)) return E_POINTER; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI EnumSignatures(void **, uint32_t *, ULONG, ULONG *c) override { if (c && !tt::com_poke_u32_ms(c, 0u)) return E_POINTER; return S_FALSE; }
    HRESULT WINAPI EnumTypeSpecs(void **phEnum, uint32_t *rSpecs, ULONG cmax, ULONG *pc) override
    {
        return enum_step(phEnum, rSpecs, cmax, pc, [&](std::vector<uint32_t> &toks) {
            for (ULONG r = 1; r <= meta.rows[27]; ++r) toks.push_back((27u << 24) | r);
        });
    }
    HRESULT WINAPI EnumUserStrings(void **, uint32_t *, ULONG, ULONG *c) override { if (c && !tt::com_poke_u32_ms(c, 0u)) return E_POINTER; return S_FALSE; }
    HRESULT WINAPI GetParamForMethodIndex(uint32_t, ULONG, uint32_t *p) override { if (p && !tt::com_poke_u32_ms(p, 0u)) return E_POINTER; return CLDB_E_RECORD_NOTFOUND_; }
    HRESULT WINAPI EnumCustomAttributes(void **phEnum, uint32_t tk, uint32_t tkType, uint32_t *rAttrs, ULONG cMax, ULONG *pc) override
    {
        /* Win11: nil parent or CustomAttribute parent returns S_FALSE before touching *phEnum */
        if ((tk & 0x00FFFFFFu) == 0 || ((tk >> 24) & 0xFFu) == 12u) {
            if (pc && !tt::com_poke_u32_ms(pc, 0u)) return E_POINTER;
            return S_FALSE;
        }
        return enum_step(phEnum, rAttrs, cMax, pc, [&](std::vector<uint32_t> &toks) {
            for (ULONG r = 1; r <= meta.rows[12]; ++r) {
                ULONG p = 0, ct = 0;
                if (!meta.get_col_val(12, 0, r, &p) || p != tk) continue;
                if (tkType != 0) {
                    if (!meta.get_col_val(12, 1, r, &ct)) continue;
                    if ((tkType & 0x00FFFFFFu) == 0) {
                        if ((ct & 0xFF000000u) != tkType) continue;
                    } else if (ct != tkType) continue;
                }
                toks.push_back(0x0C000000u | r);
            }
        });
    }
    HRESULT WINAPI GetCustomAttributeProps(uint32_t cv, uint32_t *ptkObj, uint32_t *ptkType, const void **ppBlob, ULONG *pcbSize) override
    {
        if ((cv >> 24) != 12u || (cv & 0x00FFFFFFu) == 0 || (cv & 0x00FFFFFFu) > meta.rows[12])
            return CLDB_E_RECORD_NOTFOUND_;
        if ((ptkObj && !tt_mem_writable(ptkObj, sizeof(*ptkObj))) ||
            (ptkType && !tt_mem_writable(ptkType, sizeof(*ptkType))) ||
            (ppBlob && !tt_mem_writable(ppBlob, sizeof(*ppBlob))) ||
            (pcbSize && !tt_mem_writable(pcbSize, sizeof(*pcbSize))))
            return E_POINTER;
        ULONG rid = cv & 0x00FFFFFFu;
        ULONG obj = 0, ty = 0, bix = 0;
        meta.get_col_val(12, 0, rid, &obj);
        meta.get_col_val(12, 1, rid, &ty);
        meta.get_col_raw(12, 2, rid, &bix);
        if (ptkObj && !tt::com_poke_u32_ms(ptkObj, obj)) return E_POINTER;
        if (ptkType && !tt::com_poke_u32_ms(ptkType, ty)) return E_POINTER;
        if (ppBlob || pcbSize) {
            const uint8_t *bdata = nullptr; ULONG blen = 0;
            meta.get_blob(bix, &bdata, &blen);
            if (ppBlob && !sat_poke_cptr(ppBlob, bdata)) return E_POINTER;
            if (pcbSize && !tt::com_poke_u32_ms(pcbSize, blen)) return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI FindTypeRef(uint32_t tkScope, const WCHAR *szName, uint32_t *ptr) override
    {
        if (!szName || !tt::com_poke_u32_ms(ptr, 0u)) return E_INVALIDARG;
        std::string target;
        if (!wstr_to_utf8(szName, target)) return E_INVALIDARG;
        for (ULONG r = 1; r <= meta.rows[1]; ++r) {
            ULONG scope = 0, nix = 0, nsix = 0;
            if (!meta.get_col_val(1, 0, r, &scope) || scope != tkScope) continue;
            if (!meta.get_col_raw(1, 1, r, &nix) || !meta.get_col_raw(1, 2, r, &nsix)) continue;
            if (meta.type_full_name(nsix, nix) == target)
                return tt::com_poke_u32_ms(ptr, 0x01000000u | r) ? S_OK : E_POINTER;
        }
        return CLDB_E_RECORD_NOTFOUND_;
    }
    HRESULT WINAPI GetMemberProps(uint32_t mb, uint32_t *pClass, WCHAR *szMember, ULONG cchMember, ULONG *pchMember, DWORD *pdwAttr,
                                  const uint8_t **ppvSigBlob, ULONG *pcbSigBlob, ULONG *pulCodeRVA, DWORD *pdwImplFlags,
                                  DWORD *pdwCPlusTypeFlag, const void **ppValue, ULONG *pcchValue) override
    {
        if ((mb >> 24) == 6u) {
            if ((mb & 0x00FFFFFFu) == 0 || (mb & 0x00FFFFFFu) > meta.rows[6]) return CLDB_E_RECORD_NOTFOUND_;
            if ((pdwCPlusTypeFlag && !tt_mem_writable(pdwCPlusTypeFlag, sizeof(*pdwCPlusTypeFlag))) ||
                (ppValue && !tt_mem_writable(ppValue, sizeof(*ppValue))) ||
                (pcchValue && !tt_mem_writable(pcchValue, sizeof(*pcchValue))))
                return E_POINTER;
            HRESULT hr = GetMethodProps(mb, pClass, szMember, cchMember, pchMember, pdwAttr, ppvSigBlob, pcbSigBlob, pulCodeRVA, pdwImplFlags);
            if (hr >= 0) {
                if (pdwCPlusTypeFlag && !tt::com_poke_u32_ms(pdwCPlusTypeFlag, 1u)) return E_POINTER;
                if (ppValue && !sat_clear_cptr(ppValue)) return E_POINTER;
                if (pcchValue && !tt::com_poke_u32_ms(pcchValue, 0u)) return E_POINTER;
            }
            return hr;
        }
        if ((mb >> 24) == 4u) {
            if ((mb & 0x00FFFFFFu) == 0 || (mb & 0x00FFFFFFu) > meta.rows[4]) return CLDB_E_RECORD_NOTFOUND_;
            if ((pulCodeRVA && !tt_mem_writable(pulCodeRVA, sizeof(*pulCodeRVA))) ||
                (pdwImplFlags && !tt_mem_writable(pdwImplFlags, sizeof(*pdwImplFlags))))
                return E_POINTER;
            HRESULT hr = GetFieldProps(mb, pClass, szMember, cchMember, pchMember, pdwAttr, ppvSigBlob, pcbSigBlob, pdwCPlusTypeFlag, ppValue, pcchValue);
            if (hr >= 0) {
                if (pulCodeRVA && !tt::com_poke_u32_ms(pulCodeRVA, 0u)) return E_POINTER;
                if (pdwImplFlags && !tt::com_poke_u32_ms(pdwImplFlags, 0u)) return E_POINTER;
            }
            return hr;
        }
        return CLDB_E_RECORD_NOTFOUND_;
    }
    HRESULT WINAPI GetFieldProps(uint32_t mb, uint32_t *pClass, WCHAR *szField, ULONG cchField, ULONG *pchField, DWORD *pdwAttr,
                                 const uint8_t **ppvSigBlob, ULONG *pcbSigBlob, DWORD *pdwCPlusTypeFlag, const void **ppValue, ULONG *pcchValue) override
    {
        if ((mb >> 24) != 4u || (mb & 0x00FFFFFFu) == 0 || (mb & 0x00FFFFFFu) > meta.rows[4])
            return CLDB_E_RECORD_NOTFOUND_;
        size_t name_bytes = 0;
        if ((pClass && !tt_mem_writable(pClass, sizeof(*pClass))) ||
            (pdwAttr && !tt_mem_writable(pdwAttr, sizeof(*pdwAttr))) ||
            (ppvSigBlob && !tt_mem_writable(ppvSigBlob, sizeof(*ppvSigBlob))) ||
            (pcbSigBlob && !tt_mem_writable(pcbSigBlob, sizeof(*pcbSigBlob))) ||
            (pdwCPlusTypeFlag && !tt_mem_writable(pdwCPlusTypeFlag, sizeof(*pdwCPlusTypeFlag))) ||
            (ppValue && !tt_mem_writable(ppValue, sizeof(*ppValue))) ||
            (pcchValue && !tt_mem_writable(pcchValue, sizeof(*pcchValue))) ||
            (pchField && !tt_mem_writable(pchField, sizeof(*pchField))) ||
            (szField && cchField > 0 && (!tt::checked_mul((size_t)cchField, sizeof(WCHAR), &name_bytes) || !tt_mem_writable(szField, name_bytes))))
            return E_POINTER;
        ULONG rid = mb & 0x00FFFFFFu;
        ULONG flags = 0, nix = 0, six = 0;
        meta.get_col_raw(4, 0, rid, &flags);
        meta.get_col_raw(4, 1, rid, &nix);
        meta.get_col_raw(4, 2, rid, &six);
        if (pClass) {
            ULONG td = meta.owner_typedef_for_list(rid, 4, 4);
            if (!tt::com_poke_u32_ms(pClass, td ? (0x02000000u | td) : 0x02000000u)) return E_POINTER;
        }
        if (pdwAttr && !tt::com_poke_u32_ms(pdwAttr, flags)) return E_POINTER;
        if (ppvSigBlob || pcbSigBlob) {
            const uint8_t *sdata = nullptr; ULONG slen = 0;
            meta.get_blob(six, &sdata, &slen);
            if (ppvSigBlob && !sat_poke_cptr(ppvSigBlob, sdata)) return E_POINTER;
            if (pcbSigBlob && !tt::com_poke_u32_ms(pcbSigBlob, slen)) return E_POINTER;
        }
        if (!lookup_constant(mb, pdwCPlusTypeFlag, ppValue, pcchValue)) return E_POINTER;
        return copy_utf8_to_wbuf(meta.get_str(nix), szField, cchField, pchField);
    }
    HRESULT WINAPI GetPropertyProps(uint32_t prop, uint32_t *pClass, WCHAR *szProperty, ULONG cchProperty, ULONG *pchProperty,
                                    DWORD *pdwPropFlags, const uint8_t **ppvSig, ULONG *pbSig, DWORD *pdwCPlusTypeFlag,
                                    const void **ppDefaultValue, ULONG *pcchDefaultValue, uint32_t *pmdSetter, uint32_t *pmdGetter,
                                    uint32_t *rmdOtherMethod, ULONG cMax, ULONG *pcOtherMethod) override
    {
        if ((prop >> 24) != 23u || (prop & 0x00FFFFFFu) == 0 || (prop & 0x00FFFFFFu) > meta.rows[23])
            return CLDB_E_RECORD_NOTFOUND_;
        size_t name_bytes = 0, other_bytes = 0;
        if ((pClass && !tt_mem_writable(pClass, sizeof(*pClass))) ||
            (pdwPropFlags && !tt_mem_writable(pdwPropFlags, sizeof(*pdwPropFlags))) ||
            (ppvSig && !tt_mem_writable(ppvSig, sizeof(*ppvSig))) ||
            (pbSig && !tt_mem_writable(pbSig, sizeof(*pbSig))) ||
            (pdwCPlusTypeFlag && !tt_mem_writable(pdwCPlusTypeFlag, sizeof(*pdwCPlusTypeFlag))) ||
            (ppDefaultValue && !tt_mem_writable(ppDefaultValue, sizeof(*ppDefaultValue))) ||
            (pcchDefaultValue && !tt_mem_writable(pcchDefaultValue, sizeof(*pcchDefaultValue))) ||
            (pmdSetter && !tt_mem_writable(pmdSetter, sizeof(*pmdSetter))) ||
            (pmdGetter && !tt_mem_writable(pmdGetter, sizeof(*pmdGetter))) ||
            (pcOtherMethod && !tt_mem_writable(pcOtherMethod, sizeof(*pcOtherMethod))) ||
            (rmdOtherMethod && cMax > 0 && (!tt::checked_mul((size_t)cMax, sizeof(uint32_t), &other_bytes) || !tt_mem_writable(rmdOtherMethod, other_bytes))) ||
            (pchProperty && !tt_mem_writable(pchProperty, sizeof(*pchProperty))) ||
            (szProperty && cchProperty > 0 && (!tt::checked_mul((size_t)cchProperty, sizeof(WCHAR), &name_bytes) || !tt_mem_writable(szProperty, name_bytes))))
            return E_POINTER;
        ULONG rid = prop & 0x00FFFFFFu;
        ULONG flags = 0, nix = 0, six = 0;
        meta.get_col_raw(23, 0, rid, &flags);
        meta.get_col_raw(23, 1, rid, &nix);
        meta.get_col_raw(23, 2, rid, &six);
        if (pClass) {
            ULONG td = meta.owner_typedef_for_prop(rid);
            if (!tt::com_poke_u32_ms(pClass, td ? (0x02000000u | td) : 0x02000000u)) return E_POINTER;
        }
        if (pdwPropFlags && !tt::com_poke_u32_ms(pdwPropFlags, flags)) return E_POINTER;
        if (ppvSig || pbSig) {
            const uint8_t *sdata = nullptr; ULONG slen = 0;
            meta.get_blob(six, &sdata, &slen);
            if (ppvSig && !sat_poke_cptr(ppvSig, sdata)) return E_POINTER;
            if (pbSig && !tt::com_poke_u32_ms(pbSig, slen)) return E_POINTER;
        }
        if (!lookup_constant(prop, pdwCPlusTypeFlag, ppDefaultValue, pcchDefaultValue)) return E_POINTER;
        uint32_t setter = 0x06000000u, getter = 0x06000000u;
        std::vector<uint32_t> others;
        for (ULONG r = 1; r <= meta.rows[24]; ++r) {
            ULONG sem = 0, mrid = 0, assoc = 0;
            if (!meta.get_col_val(24, 2, r, &assoc) || assoc != prop) continue;
            meta.get_col_raw(24, 0, r, &sem);
            meta.get_col_raw(24, 1, r, &mrid);
            uint32_t mtok = 0x06000000u | (mrid & 0x00FFFFFFu);
            if (sem & 0x0001u) setter = mtok;
            else if (sem & 0x0002u) getter = mtok;
            else if (sem & 0x0004u) others.push_back(mtok);
        }
        if (pmdSetter && !tt::com_poke_u32_ms(pmdSetter, setter)) return E_POINTER;
        if (pmdGetter && !tt::com_poke_u32_ms(pmdGetter, getter)) return E_POINTER;
        ULONG copied = 0;
        if (rmdOtherMethod && cMax > 0) {
            copied = (ULONG)std::min((size_t)cMax, others.size());
            if (copied && !tt_poke_copy(rmdOtherMethod, others.data(), copied * sizeof(uint32_t))) return E_POINTER;
        }
        if (pcOtherMethod && !tt::com_poke_u32_ms(pcOtherMethod, copied)) return E_POINTER;
        return copy_utf8_to_wbuf(meta.get_str(nix), szProperty, cchProperty, pchProperty);
    }
    HRESULT WINAPI GetParamProps(uint32_t tk, uint32_t *pmd, ULONG *pulSeq, WCHAR *szName, ULONG cchName, ULONG *pchName,
                                 DWORD *pdwAttr, DWORD *pdwCPlusTypeFlag, const void **ppValue, ULONG *pcchValue) override
    {
        if ((tk >> 24) != 8u || (tk & 0x00FFFFFFu) == 0 || (tk & 0x00FFFFFFu) > meta.rows[8])
            return CLDB_E_RECORD_NOTFOUND_;
        size_t name_bytes = 0;
        if ((pmd && !tt_mem_writable(pmd, sizeof(*pmd))) ||
            (pulSeq && !tt_mem_writable(pulSeq, sizeof(*pulSeq))) ||
            (pdwAttr && !tt_mem_writable(pdwAttr, sizeof(*pdwAttr))) ||
            (pdwCPlusTypeFlag && !tt_mem_writable(pdwCPlusTypeFlag, sizeof(*pdwCPlusTypeFlag))) ||
            (ppValue && !tt_mem_writable(ppValue, sizeof(*ppValue))) ||
            (pcchValue && !tt_mem_writable(pcchValue, sizeof(*pcchValue))) ||
            (pchName && !tt_mem_writable(pchName, sizeof(*pchName))) ||
            (szName && cchName > 0 && (!tt::checked_mul((size_t)cchName, sizeof(WCHAR), &name_bytes) || !tt_mem_writable(szName, name_bytes))))
            return E_POINTER;
        ULONG rid = tk & 0x00FFFFFFu;
        ULONG flags = 0, seq = 0, nix = 0;
        meta.get_col_raw(8, 0, rid, &flags);
        meta.get_col_raw(8, 1, rid, &seq);
        meta.get_col_raw(8, 2, rid, &nix);
        if (pmd) {
            ULONG owner = 0;
            for (ULONG m = 1; m <= meta.rows[6]; ++m) {
                ULONG ps = 1, pe = meta.rows[8] + 1;
                meta.get_col_raw(6, 5, m, &ps);
                if (m < meta.rows[6]) meta.get_col_raw(6, 5, m + 1, &pe);
                if (rid >= ps && rid < pe) { owner = m; break; }
            }
            if (!tt::com_poke_u32_ms(pmd, owner ? (0x06000000u | owner) : 0x06000000u)) return E_POINTER;
        }
        if (pulSeq && !tt::com_poke_u32_ms(pulSeq, seq)) return E_POINTER;
        if (pdwAttr && !tt::com_poke_u32_ms(pdwAttr, flags)) return E_POINTER;
        if (!lookup_constant(tk, pdwCPlusTypeFlag, ppValue, pcchValue)) return E_POINTER;
        return copy_utf8_to_wbuf(meta.get_str(nix), szName, cchName, pchName);
    }
    HRESULT WINAPI GetCustomAttributeByName(uint32_t tkObj, const WCHAR *szName, const void **ppData, ULONG *pcbData) override
    {
        if ((ppData && !tt_mem_writable(ppData, sizeof(*ppData))) ||
            (pcbData && !tt_mem_writable(pcbData, sizeof(*pcbData))))
            return E_POINTER;
        if (ppData && !sat_clear_cptr(ppData)) return E_POINTER;
        if (pcbData && !tt::com_poke_u32_ms(pcbData, 0u)) return E_POINTER;
        if (!szName || (tkObj & 0x00FFFFFFu) == 0 || ((tkObj >> 24) & 0xFFu) == 12u) return S_FALSE;
        std::string target;
        if (!wstr_to_utf8(szName, target)) return S_FALSE;
        for (ULONG r = 1; r <= meta.rows[12]; ++r) {
            ULONG p = 0, ct = 0, bix = 0;
            if (!meta.get_col_val(12, 0, r, &p) || p != tkObj) continue;
            if (!meta.get_col_val(12, 1, r, &ct)) continue;
            if (custom_attr_type_name(ct) != target) continue;
            meta.get_col_raw(12, 2, r, &bix);
            const uint8_t *bdata = nullptr; ULONG blen = 0;
            meta.get_blob(bix, &bdata, &blen);
            if (ppData && !sat_poke_cptr(ppData, bdata)) return E_POINTER;
            if (pcbData && !tt::com_poke_u32_ms(pcbData, blen)) return E_POINTER;
            return S_OK;
        }
        return S_FALSE;
    }
    BOOL WINAPI IsValidToken(uint32_t tk) override
    {
        ULONG tbl = (tk >> 24) & 0xFFu;
        ULONG rid = tk & 0x00FFFFFFu;
        if (tk == 1u) return TRUE;   /* GetModuleFromScope's token, also in a new scope (no tables) */
        if (tbl == 0x70u) return (meta.us_heap && rid < meta.us_size) ? TRUE : FALSE;
        if (tbl < romd_ecma::kNumTables) return (rid >= 1 && rid <= meta.rows[tbl]) ? TRUE : FALSE;
        return FALSE;
    }
    HRESULT WINAPI GetNestedClassProps(uint32_t tdNested, uint32_t *ptdEnclosing) override
    {
        if (!tt::com_poke_u32_ms(ptdEnclosing, 0u)) return E_POINTER;
        if ((tdNested >> 24) != 2u || (tdNested & 0x00FFFFFFu) == 0) return CLDB_E_RECORD_NOTFOUND_;
        ULONG nrid = tdNested & 0x00FFFFFFu;
        for (ULONG r = 1; r <= meta.rows[41]; ++r) {
            ULONG nr = 0, er = 0;
            if (meta.get_col_raw(41, 0, r, &nr) && nr == nrid && meta.get_col_raw(41, 1, r, &er))
                return tt::com_poke_u32_ms(ptdEnclosing, 0x02000000u | (er & 0x00FFFFFFu)) ? S_OK : E_POINTER;
        }
        return CLDB_E_RECORD_NOTFOUND_;
    }
    HRESULT WINAPI TT_NOSP GetNativeCallConvFromSig(const void *pvSig, ULONG cbSig, ULONG *pCallConv) override
    {
        uint8_t raw = 0;
        if (!pvSig || cbSig == 0 || !pCallConv || !tt_peek_copy(&raw, pvSig, 1) || !tt_mem_writable(pCallConv, sizeof(*pCallConv)))
            return E_INVALIDARG;
        uint8_t cc = raw & 0x0Fu;
        ULONG val = 0x0100u /* pmCallConvWinapi */;
        switch (cc) {
            case 1: val = 0x0200u /* pmCallConvCdecl */; break;
            case 2: val = 0x0300u /* pmCallConvStdcall */; break;
            case 3: val = 0x0400u /* pmCallConvThiscall */; break;
            case 4: val = 0x0500u /* pmCallConvFastcall */; break;
            default: break;
        }
        return tt::com_poke_u32_ms(pCallConv, val) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI IsGlobal(uint32_t, int *pbGlobal) override
    {
        if (pbGlobal && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pbGlobal), 0u)) return E_POINTER;
        return S_OK;
    }
    /* IMetaDataImport2 */
    HRESULT WINAPI EnumGenericParams(void **phEnum, uint32_t tk, uint32_t *rParams, ULONG cMax, ULONG *pc) override
    {
        return enum_step(phEnum, rParams, cMax, pc, [&](std::vector<uint32_t> &toks) {
            for (ULONG r = 1; r <= meta.rows[42]; ++r) {
                ULONG owner = 0;
                if (meta.get_col_val(42, 2, r, &owner) && owner == tk)
                    toks.push_back((42u << 24) | r);
            }
        });
    }
    HRESULT WINAPI GetGenericParamProps(uint32_t gp, ULONG *pulSeq, DWORD *pdwFlags, uint32_t *ptOwner, DWORD *reserved,
                                        WCHAR *wzName, ULONG cchName, ULONG *pchName) override
    {
        (void)reserved; /* Win11: reserved out-param is left untouched */
        if ((gp >> 24) != 42u || (gp & 0x00FFFFFFu) == 0 || (gp & 0x00FFFFFFu) > meta.rows[42])
            return CLDB_E_RECORD_NOTFOUND_;
        size_t name_bytes = 0;
        if ((pulSeq && !tt_mem_writable(pulSeq, sizeof(*pulSeq))) ||
            (pdwFlags && !tt_mem_writable(pdwFlags, sizeof(*pdwFlags))) ||
            (ptOwner && !tt_mem_writable(ptOwner, sizeof(*ptOwner))) ||
            (pchName && !tt_mem_writable(pchName, sizeof(*pchName))) ||
            (wzName && cchName > 0 && (!tt::checked_mul((size_t)cchName, sizeof(WCHAR), &name_bytes) || !tt_mem_writable(wzName, name_bytes))))
            return E_POINTER;
        ULONG rid = gp & 0x00FFFFFFu;
        ULONG seq = 0, flags = 0, owner = 0, nix = 0;
        meta.get_col_raw(42, 0, rid, &seq);
        meta.get_col_raw(42, 1, rid, &flags);
        meta.get_col_val(42, 2, rid, &owner);
        meta.get_col_raw(42, 3, rid, &nix);
        if (pulSeq && !tt::com_poke_u32_ms(pulSeq, seq)) return E_POINTER;
        if (pdwFlags && !tt::com_poke_u32_ms(pdwFlags, flags)) return E_POINTER;
        if (ptOwner && !tt::com_poke_u32_ms(ptOwner, owner)) return E_POINTER;
        return copy_utf8_to_wbuf(meta.get_str(nix), wzName, cchName, pchName);
    }
    HRESULT WINAPI GetMethodSpecProps(uint32_t mi, uint32_t *tkParent, const uint8_t **ppvSigBlob, ULONG *pcbSigBlob) override
    {
        if ((mi >> 24) != 43u || (mi & 0x00FFFFFFu) == 0 || (mi & 0x00FFFFFFu) > meta.rows[43])
            return CLDB_E_RECORD_NOTFOUND_;
        if ((tkParent && !tt_mem_writable(tkParent, sizeof(*tkParent))) ||
            (ppvSigBlob && !tt_mem_writable(ppvSigBlob, sizeof(*ppvSigBlob))) ||
            (pcbSigBlob && !tt_mem_writable(pcbSigBlob, sizeof(*pcbSigBlob))))
            return E_POINTER;
        ULONG rid = mi & 0x00FFFFFFu;
        ULONG parent = 0, bix = 0;
        meta.get_col_val(43, 0, rid, &parent);
        meta.get_col_raw(43, 1, rid, &bix);
        if (tkParent && !tt::com_poke_u32_ms(tkParent, parent)) return E_POINTER;
        if (ppvSigBlob || pcbSigBlob) {
            const uint8_t *sdata = nullptr; ULONG slen = 0;
            meta.get_blob(bix, &sdata, &slen);
            if (ppvSigBlob && !sat_poke_cptr(ppvSigBlob, sdata)) return E_POINTER;
            if (pcbSigBlob && !tt::com_poke_u32_ms(pcbSigBlob, slen)) return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI EnumGenericParamConstraints(void **phEnum, uint32_t tk, uint32_t *rCons, ULONG cMax, ULONG *pc) override
    {
        return enum_step(phEnum, rCons, cMax, pc, [&](std::vector<uint32_t> &toks) {
            if ((tk >> 24) != 42u || (tk & 0x00FFFFFFu) == 0) return;
            ULONG gprid = tk & 0x00FFFFFFu;
            for (ULONG r = 1; r <= meta.rows[44]; ++r) {
                ULONG own = 0;
                if (meta.get_col_raw(44, 0, r, &own) && own == gprid)
                    toks.push_back((44u << 24) | r);
            }
        });
    }
    HRESULT WINAPI GetGenericParamConstraintProps(uint32_t gpc, uint32_t *ptParam, uint32_t *ptkCons) override
    {
        if ((gpc >> 24) != 44u || (gpc & 0x00FFFFFFu) == 0 || (gpc & 0x00FFFFFFu) > meta.rows[44])
            return CLDB_E_RECORD_NOTFOUND_;
        if ((ptParam && !tt_mem_writable(ptParam, sizeof(*ptParam))) ||
            (ptkCons && !tt_mem_writable(ptkCons, sizeof(*ptkCons))))
            return E_POINTER;
        ULONG rid = gpc & 0x00FFFFFFu;
        ULONG own = 0, con = 0;
        meta.get_col_raw(44, 0, rid, &own);
        meta.get_col_val(44, 1, rid, &con);
        if (ptParam && !tt::com_poke_u32_ms(ptParam, (42u << 24) | (own & 0x00FFFFFFu))) return E_POINTER;
        if (ptkCons && !tt::com_poke_u32_ms(ptkCons, con)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetPEKind(DWORD *pdwPEKind, DWORD *pdwMachine) override
    {
        if ((pdwPEKind && !tt_mem_writable(pdwPEKind, sizeof(*pdwPEKind))) ||
            (pdwMachine && !tt_mem_writable(pdwMachine, sizeof(*pdwMachine))))
            return E_POINTER;
        if (pdwPEKind && !tt::com_poke_u32_ms(pdwPEKind, 1u /* peILonly */)) return E_POINTER;
        if (pdwMachine && !tt::com_poke_u32_ms(pdwMachine, 0x014Cu)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetVersionString(WCHAR *pwzBuf, DWORD ccBufSize, DWORD *pccBufSize) override
    {
        static const char dflt[] = "WindowsRuntime 1.4";
        const char *v = meta.version_len ? meta.version : dflt;
        DWORD need = (DWORD)(meta.version_len ? meta.version_len : sizeof dflt - 1) + 1;
        size_t bytes = 0;
        if ((pccBufSize && !tt_mem_writable(pccBufSize, sizeof(*pccBufSize))) ||
            (pwzBuf && ccBufSize > 0 && (!tt::checked_mul((size_t)ccBufSize, sizeof(WCHAR), &bytes) || !tt_mem_writable(pwzBuf, bytes))))
            return E_POINTER;
        if (pccBufSize && !tt::com_poke_u32_ms(pccBufSize, need)) return E_POINTER;
        if (pwzBuf && ccBufSize > 0) {
            DWORD copy = (need <= ccBufSize) ? need - 1 : ccBufSize - 1;
            for (DWORD i = 0; i < copy; ++i)
                if (!tt_probe_poke_u16(&pwzBuf[i], (WCHAR)(uint8_t)v[i])) return E_POINTER;
            if (!tt_probe_poke_u16(&pwzBuf[copy], 0u)) return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI EnumMethodSpecs(void **, uint32_t, uint32_t *, ULONG, ULONG *c) override { if (c && !tt::com_poke_u32_ms(c, 0u)) return E_POINTER; return S_FALSE; }
};

struct RoOptSlot {
    LONG refs = 1;
    VARIANT val;
    RoOptSlot() { tt_VariantInit(&val); }
    ~RoOptSlot() { tt_VariantClear(&val); }
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release() { if (!__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL)) TT_COM_DELETE_THIS(); }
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
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID id{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IMetaDataDispenser_ || id == IID_IMetaDataDispenserEx_)
            return tt::com_publish(out, static_cast<IMetaDataDispenserEx_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI DefineScope(const GUID &, DWORD, const GUID &riid, tt::IUnknown **ppIUnk) override
    {
        if (!ppIUnk) return E_INVALIDARG;
        if (!tt::com_clear(ppIUnk)) return E_POINTER;
        MetaDataImportImpl *m = new (std::nothrow) MetaDataImportImpl();
        if (!m) return E_OUTOFMEMORY;
        HRESULT hr = m->QueryInterface(riid, (void **)ppIUnk);
        m->Release();
        return hr;
    }
    static bool is_system_foundation_winmd(const WCHAR *szScope)
    {
        std::u16string snap;
        if (!tt_peek_guest_wstr(szScope, snap) || snap.empty()) return false;
        std::string s;
        if (!tt::try_str_reserve(s, snap.size())) return false;
        for (char16_t ch : snap) {
            WCHAR c = (WCHAR)ch;
            if (c == '/') c = '\\';
            if (c >= 'A' && c <= 'Z') c = (WCHAR)(c - 'A' + 'a');
            s.push_back(c < 128 ? (char)c : '?');
        }
        static const char kSuffix[] = "\\winmetadata\\windows.foundation.winmd";
        const size_t slen = sizeof(kSuffix) - 1;
        return s.size() >= slen && s.compare(s.size() - slen, slen, kSuffix) == 0;
    }

    /* Real ECMA-335 BSJB metadata image for Windows.Foundation.winmd when prefix lacks physical WinMetadata */
    static uint8_t *build_windows_foundation_winmd(size_t *out_sz)
    {
        std::vector<uint8_t> strs(1, 0), blobs(1, 0), guids(16, 0), tbls;
        auto push16 = [](std::vector<uint8_t> &v, uint16_t x) {
            v.push_back((uint8_t)(x & 0xFFu)); v.push_back((uint8_t)(x >> 8));
        };
        auto push32 = [](std::vector<uint8_t> &v, uint32_t x) {
            for (int i = 0; i < 4; ++i) v.push_back((uint8_t)((x >> (8 * i)) & 0xFFu));
        };
        auto push64 = [&](std::vector<uint8_t> &v, uint64_t x) {
            push32(v, (uint32_t)x); push32(v, (uint32_t)(x >> 32));
        };
        auto add_str = [&](const char *s) -> uint16_t {
            uint16_t off = (uint16_t)strs.size();
            strs.insert(strs.end(), (const uint8_t *)s, (const uint8_t *)s + strlen(s) + 1);
            return off;
        };
        auto add_blob = [&](std::initializer_list<uint8_t> b) -> uint16_t {
            uint16_t off = (uint16_t)blobs.size();
            blobs.push_back((uint8_t)b.size());
            blobs.insert(blobs.end(), b.begin(), b.end());
            return off;
        };
        guids[0] = 0x57; guids[1] = 0x46; guids[2] = 0x4E; guids[3] = 0x44; /* non-zero Mvid */
        uint16_t s_mod   = add_str("Windows.Foundation.winmd");
        uint16_t s_gmod  = add_str("<Module>");
        uint16_t s_nscol = add_str("Windows.Foundation.Collections");
        uint16_t s_kvp   = add_str("IKeyValuePair`2");
        uint16_t s_map   = add_str("IMap`2");
        uint16_t s_omap  = add_str("IObservableMap`2");
        uint16_t s_iter  = add_str("IIterable`1");
        uint16_t s_pset  = add_str("IPropertySet");
        uint16_t s_K     = add_str("K");
        uint16_t s_V     = add_str("V");
        uint16_t s_T     = add_str("T");
        while (strs.size() & 3u) strs.push_back(0);
        /* TypeSpecs: TypeRef 1=IKeyValuePair`2 (coded=5), 2=IMap`2 (9), 3=IObservableMap`2 (13), 4=IIterable`1 (17) */
        uint16_t b_map  = add_blob({ 0x15, 0x12, 9,  2, 0x0E, 0x1C });
        uint16_t b_omap = add_blob({ 0x15, 0x12, 13, 2, 0x0E, 0x1C });
        uint16_t b_iter = add_blob({ 0x15, 0x12, 17, 1, 0x15, 0x12, 5, 2, 0x0E, 0x1C });
        while (blobs.size() & 3u) blobs.push_back(0);
        /* #~ header: tables 0(Module), 1(TypeRef), 2(TypeDef), 9(InterfaceImpl), 27(TypeSpec), 42(GenericParam) */
        const uint64_t valid = (1ULL << 0) | (1ULL << 1) | (1ULL << 2) | (1ULL << 9) | (1ULL << 27) | (1ULL << 42);
        push32(tbls, 0);
        tbls.push_back(2); tbls.push_back(0); tbls.push_back(0); tbls.push_back(1);
        push64(tbls, valid);
        push64(tbls, valid);
        push32(tbls, 1); /* Module */
        push32(tbls, 4); /* TypeRef */
        push32(tbls, 6); /* TypeDef */
        push32(tbls, 3); /* InterfaceImpl */
        push32(tbls, 3); /* TypeSpec */
        push32(tbls, 7); /* GenericParam */
        /* Table 0: Module (1 row) */
        push16(tbls, 0); push16(tbls, s_mod); push16(tbls, 1); push16(tbls, 0); push16(tbls, 0);
        /* Table 1: TypeRef (4 rows, ResolutionScope = Module|1 -> (1<<2)|0 = 4) */
        const uint16_t tr_names[4] = { s_kvp, s_map, s_omap, s_iter };
        for (uint16_t nm : tr_names) { push16(tbls, 4); push16(tbls, nm); push16(tbls, s_nscol); }
        /* Table 2: TypeDef (6 rows) */
        const uint32_t kIfaceFlags = 0x000040A1u; /* tdPublic | tdInterface | tdAbstract | tdWindowsRuntime */
        push32(tbls, 0); push16(tbls, s_gmod); push16(tbls, 0); push16(tbls, 0); push16(tbls, 1); push16(tbls, 1);
        const uint16_t td_names[5] = { s_pset, s_kvp, s_map, s_omap, s_iter };
        for (uint16_t nm : td_names) { push32(tbls, kIfaceFlags); push16(tbls, nm); push16(tbls, s_nscol); push16(tbls, 0); push16(tbls, 1); push16(tbls, 1); }
        /* Table 9: InterfaceImpl (IPropertySet = TypeDef 2 -> TypeSpec 1, 2, 3 coded as (rid<<2)|2) */
        for (uint16_t r = 1; r <= 3; ++r) { push16(tbls, 2); push16(tbls, (uint16_t)((r << 2) | 2)); }
        /* Table 27: TypeSpec (3 rows) */
        push16(tbls, b_map); push16(tbls, b_omap); push16(tbls, b_iter);
        /* Table 42: GenericParam (Owner = TypeDef rid coded as (rid<<1)|0: 3=IKeyValuePair`2->6, 4=IMap`2->8, 5=IObservableMap`2->10, 6=IIterable`1->12) */
        const struct { uint16_t num; uint16_t own; uint16_t nm; } gps[7] = {
            { 0, 6, s_K }, { 1, 6, s_V }, { 0, 8, s_K }, { 1, 8, s_V },
            { 0, 10, s_K }, { 1, 10, s_V }, { 0, 12, s_T },
        };
        for (const auto &g : gps) { push16(tbls, g.num); push16(tbls, 0); push16(tbls, g.own); push16(tbls, g.nm); }
        while (tbls.size() & 3u) tbls.push_back(0);
        /* Assemble BSJB root + 4 stream headers */
        std::vector<uint8_t> img;
        push32(img, 0x424A5342u);
        push16(img, 1); push16(img, 1); push32(img, 0);
        static const char kVer[] = "WindowsRuntime 1.4\0"; /* 20 bytes incl 2 NULs */
        push32(img, 20);
        img.insert(img.end(), (const uint8_t *)kVer, (const uint8_t *)kVer + 20);
        push16(img, 0); push16(img, 4);
        struct Stm { const char *name; const std::vector<uint8_t> *data; } stms[4] = {
            { "#~", &tbls }, { "#Strings", &strs }, { "#GUID", &guids }, { "#Blob", &blobs }
        };
        size_t hdr_sz = img.size();
        for (const auto &st : stms) {
            size_t nlen = (strlen(st.name) + 1 + 3) & ~size_t(3);
            hdr_sz += 8 + nlen;
        }
        uint32_t cur_off = (uint32_t)hdr_sz;
        for (const auto &st : stms) {
            push32(img, cur_off);
            push32(img, (uint32_t)st.data->size());
            size_t n = strlen(st.name) + 1;
            img.insert(img.end(), (const uint8_t *)st.name, (const uint8_t *)st.name + n);
            while (img.size() & 3u) img.push_back(0);
            cur_off += (uint32_t)st.data->size();
        }
        for (const auto &st : stms) img.insert(img.end(), st.data->begin(), st.data->end());
        uint8_t *out = (uint8_t *)malloc(img.size());
        if (!out) return nullptr;
        memcpy(out, img.data(), img.size());
        *out_sz = img.size();
        return out;
    }

    /* Extract only the ECMA-335 BSJB metadata slice from either a raw BSJB or a PE/WinMD of any size. */
    template <class ReadAtFn>
    static HRESULT extract_scope_bsjb(uint64_t total_sz, ReadAtFn &&read_at, uint8_t **out_buf, size_t *out_sz,
                                      HRESULT read_err = CLDB_E_FILE_CORRUPT_)
    {
        *out_buf = nullptr;
        *out_sz = 0;
        if (total_sz < 16u) return CLDB_E_FILE_CORRUPT_;
        bool io_err = false;
        auto safe_read = [&](uint64_t off, void *dst, size_t n) -> bool {
            if (!read_at(off, dst, n)) { io_err = true; return false; }
            return true;
        };
        uint8_t magic[4] = {};
        if (!safe_read(0u, magic, 4u)) return read_err;
        uint64_t md_off = 0, md_sz = total_sz;
        if (tt_rd32_le(magic) != 0x424A5342u) {
            uint32_t cor_rva = 0, cor_sz = 0, lfanew = 0;
            uint16_t nsec = 0, opt_sz = 0;
            if (!tt_pe_read_dir_at(total_sz, safe_read, 14u, &cor_rva, &cor_sz, &lfanew, &nsec, &opt_sz))
                return io_err ? read_err : CLDB_E_FILE_CORRUPT_;
            if (!cor_rva || cor_sz < 16u) return CLDB_E_FILE_CORRUPT_;
            uint8_t sohdr_raw[4] = {};
            uint64_t opt_off = (uint64_t)lfanew + 24u;
            uint32_t size_of_headers = 0u;
            if (opt_sz >= 64u) {
                if (!safe_read(opt_off + 60u, sohdr_raw, 4u)) return read_err;
                size_of_headers = tt_rd32_le(sohdr_raw);
            }
            uint64_t sec_off = opt_off + (uint64_t)opt_sz;
            uint64_t sec_bytes = (uint64_t)nsec * 40u;
            if (sec_off > total_sz || sec_bytes > total_sz - sec_off) return CLDB_E_FILE_CORRUPT_;
            std::unique_ptr<uint8_t, decltype(&free)> sec_tbl(sec_bytes ? (uint8_t *)malloc((size_t)sec_bytes) : nullptr, free);
            if (sec_bytes > 0) {
                if (!sec_tbl) return E_OUTOFMEMORY;
                if (!safe_read(sec_off, sec_tbl.get(), (size_t)sec_bytes)) return read_err;
            }
            auto rva_to_off = [&](uint32_t rva, uint32_t need, uint64_t *foff_out) -> bool {
                if (rva < size_of_headers) {
                    if ((uint64_t)rva <= total_sz && (uint64_t)need <= total_sz - rva) {
                        *foff_out = (uint64_t)rva;
                        return true;
                    }
                    return false;
                }
                for (uint16_t i = 0; i < nsec; i++) {
                    const uint8_t *sh = sec_tbl.get() + (size_t)i * 40u;
                    uint32_t vsize   = tt_pe_rd32(sh + 8u);
                    uint32_t va      = tt_pe_rd32(sh + 12u);
                    uint32_t raw_sz  = tt_pe_rd32(sh + 16u);
                    uint32_t raw_ptr = tt_pe_rd32(sh + 20u);
                    uint32_t span    = vsize > raw_sz ? vsize : raw_sz;
                    if (rva >= va && (rva - va) < span) {
                        uint32_t delta = rva - va;
                        if (delta >= raw_sz || need > raw_sz - delta) return false;
                        uint64_t foff = (uint64_t)raw_ptr + (uint64_t)delta;
                        if (foff > total_sz || (uint64_t)need > total_sz - foff) return false;
                        *foff_out = foff;
                        return true;
                    }
                }
                return false;
            };
            uint64_t cor_off = 0;
            if (!rva_to_off(cor_rva, 16u, &cor_off)) return CLDB_E_FILE_CORRUPT_;
            uint8_t clr[16] = {};
            if (!safe_read(cor_off, clr, sizeof(clr))) return read_err;
            uint32_t meta_rva = tt_rd32_le(clr + 8u);
            uint32_t meta_sz  = tt_rd32_le(clr + 12u);
            if (!meta_rva || meta_sz < 16u) return CLDB_E_FILE_CORRUPT_;
            if (!rva_to_off(meta_rva, meta_sz, &md_off)) return CLDB_E_FILE_CORRUPT_;
            uint8_t md_magic[4] = {};
            if (!safe_read(md_off, md_magic, 4u)) return read_err;
            if (tt_rd32_le(md_magic) != 0x424A5342u) return CLDB_E_FILE_CORRUPT_;
            md_sz = meta_sz;
        }
        if (md_sz < 16u || md_sz > (uint64_t)SIZE_MAX) return E_OUTOFMEMORY;
        uint8_t *buf = (uint8_t *)malloc((size_t)md_sz);
        if (!buf) return E_OUTOFMEMORY;
        size_t done = 0;
        while (done < (size_t)md_sz) {
            size_t chunk = (size_t)md_sz - done;
            if (chunk > 65536u) chunk = 65536u;
            if (!safe_read(md_off + (uint64_t)done, buf + done, chunk)) {
                free(buf);
                return read_err;
            }
            done += chunk;
        }
        *out_buf = buf;
        *out_sz = (size_t)md_sz;
        return S_OK;
    }

    HRESULT WINAPI OpenScope(const WCHAR *szScope, DWORD, const GUID &riid, tt::IUnknown **ppIUnk) override
    {
        if (!tt::com_clear(ppIUnk)) return E_INVALIDARG;
        size_t slen = 0;
        if (!szScope || !tt_peek_len(szScope, &slen)) return E_INVALIDARG;
        if (slen > (size_t)INT_MAX) return E_OUTOFMEMORY;
        size_t sbytes = 0;
        if (!tt::checked_mul(slen + 1, sizeof(WCHAR), &sbytes)) return E_OUTOFMEMORY;
        std::unique_ptr<WCHAR, decltype(&free)> scope_buf((WCHAR *)malloc(sbytes), free);
        if (!scope_buf) return E_OUTOFMEMORY;
        if (!tt_peek_copy(scope_buf.get(), szScope, slen * sizeof(WCHAR))) return E_INVALIDARG;
        scope_buf.get()[slen] = 0;
        char *u = tt_w2u(scope_buf.get(), (int)slen);
        char *up = u ? tt_win_to_unix(u) : nullptr;
        free(u);
        uint8_t *buf = nullptr;
        size_t rd = 0;
        int fd = -1;
        if (up) {
            do { fd = open(up, O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
        }
        free(up);
        if (fd >= 0) {
            struct stat st;
            if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
                close(fd);
                return CLDB_E_FILE_CORRUPT_;
            }
            HRESULT ehr = extract_scope_bsjb(
                (uint64_t)st.st_size,
                [fd](uint64_t off, void *dst, size_t n) -> bool { return tt_pread_all(fd, dst, n, off); },
                &buf, &rd, CLDB_E_FILE_CORRUPT_);
            close(fd);
            if (ehr < 0) return ehr;
        } else if (is_system_foundation_winmd(scope_buf.get())) {
            buf = build_windows_foundation_winmd(&rd);
            if (!buf) return E_OUTOFMEMORY;
        } else {
            return (HRESULT)0x80070002; /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
        }
        MetaDataImportImpl *m = new (std::nothrow) MetaDataImportImpl();
        if (!m) { free(buf); return E_OUTOFMEMORY; }
        m->image = buf;
        m->image_size = rd;
        if (slen > m->scope_name.max_size()) { m->Release(); return E_OUTOFMEMORY; }
        void *sprobe = malloc(sbytes);
        asm volatile("" : "+r"(sprobe) :: "memory");
        if (!sprobe) { m->Release(); return E_OUTOFMEMORY; }
        free(sprobe);
        std::basic_string<WCHAR>(scope_buf.get(), slen).swap(m->scope_name);
        if (!m->meta.parse(buf, rd)) { m->Release(); return CLDB_E_FILE_CORRUPT_; }
        HRESULT hr = m->QueryInterface(riid, (void **)ppIUnk);
        m->Release();
        return hr;
    }
    HRESULT WINAPI OpenScopeOnMemory(const void *pData, ULONG cbData, DWORD, const GUID &riid, tt::IUnknown **ppIUnk) override
    {
        if (!tt::com_clear(ppIUnk)) return E_INVALIDARG;
        if (!pData) return E_FAIL;
        if (!cbData) return CLDB_E_NO_DATA_;
        const uint8_t *base = (const uint8_t *)pData;
        uint8_t *buf = nullptr;
        size_t rd = 0;
        HRESULT ehr = extract_scope_bsjb(
            (uint64_t)cbData,
            [base, cbData](uint64_t off, void *dst, size_t n) -> bool {
                if (off > (uint64_t)cbData || n > (uint64_t)cbData - off) return false;
                return tt_peek_copy(dst, base + (size_t)off, n);
            },
            &buf, &rd, E_POINTER);
        if (ehr < 0) return ehr;
        MetaDataImportImpl *m = new (std::nothrow) MetaDataImportImpl();
        if (!m) { free(buf); return E_OUTOFMEMORY; }
        m->image = buf;
        m->image_size = rd;
        if (!m->meta.parse(buf, rd)) { m->Release(); return CLDB_E_FILE_CORRUPT_; }
        HRESULT hr = m->QueryInterface(riid, (void **)ppIUnk);
        m->Release();
        return hr;
    }
    HRESULT WINAPI SetOption(const GUID &optionid, const VARIANT *value) override
    {
        GUID opt_id{};
        if (!tt_probe_read_guid(tt_refiid_ptr(optionid), &opt_id) || !value) return E_INVALIDARG;
        if (!tt_mem_readable(value, sizeof(VARIANT))) return E_POINTER;
        RoOptSlot *ns = new (std::nothrow) RoOptSlot();
        if (!ns) return E_OUTOFMEMORY;
        tt::SelfPin<RoMetaDataDispenserImpl> self_pin(this);
        tt::UnwindUndo ns_undo(ns, [](void *p) { if (p) static_cast<RoOptSlot *>(p)->release(); });
        HRESULT hr = tt_VariantCopy(&ns->val, value);
        if (hr < 0) { ns_undo.end(); ns->release(); return hr; }
        RoOptSlot *old = nullptr;
        bool oom = false;
        {
            tt::SysvScopedLock l(lock);
            bool found = false;
            for (auto &kv : options) {
                if (kv.first == opt_id) {
                    old = kv.second;
                    kv.second = ns;
                    found = true;
                    break;
                }
            }
            if (!found) {
                if (!tt::try_vec_grow(options, options.size() + 1)) oom = true;
                else options.push_back({ opt_id, ns });
            }
            if (!oom) ns_undo.end();
        }
        if (oom) { ns_undo.end(); ns->release(); return E_OUTOFMEMORY; }
        if (old) old->release();
        return S_OK;
    }
    HRESULT WINAPI GetOption(const GUID &optionid, VARIANT *pvalue) override
    {
        GUID opt_id{};
        if (!tt_probe_read_guid(tt_refiid_ptr(optionid), &opt_id) || !pvalue) return E_INVALIDARG;
        if (!tt_poke_zero(pvalue, sizeof(VARIANT))) return E_POINTER;
        RoOptSlot *slot = nullptr;
        {
            tt::SysvScopedLock l(lock);
            for (const auto &kv : options) {
                if (kv.first == opt_id) {
                    slot = kv.second;
                    slot->addref();
                    break;
                }
            }
        }
        if (!slot) return E_INVALIDARG;
        tt::UnwindUndo slot_undo(slot, [](void *p) { if (p) static_cast<RoOptSlot *>(p)->release(); });
        VARIANT tmp;
        tt_VariantInit(&tmp);
        HRESULT hr = tt_VariantCopy(&tmp, &slot->val);
        slot_undo.end();
        slot->release();
        if (hr < 0) return hr;
        if (!tt_poke_copy(pvalue, &tmp, sizeof(tmp))) {
            tt_VariantClear(&tmp);
            return E_POINTER;
        }
        return S_OK;
    }
    static bool read_opt_wstr_md(const WCHAR *s, std::basic_string<WCHAR> &out)
    {
        out.clear();
        if (!s) return true;
        std::u16string snap;
        if (!tt_peek_guest_wstr(s, snap)) return false;
        if (!snap.empty()) {
            if (!tt::try_str_reset_resize(out, snap.size())) return false;
            memcpy(&out[0], snap.data(), snap.size() * sizeof(WCHAR));
        }
        return true;
    }

    static bool file_exists_win_md(const std::basic_string<WCHAR> &win_path)
    {
        if (win_path.empty()) return false;
        char *u = tt_w2u(win_path.c_str(), (int)win_path.size());
        char *up = u ? tt_win_to_unix(u) : nullptr;
        free(u);
        if (!up) return false;
        struct stat st{};
        bool ok = (stat(up, &st) == 0 && S_ISREG(st.st_mode));
        free(up);
        return ok;
    }

    static std::basic_string<WCHAR> join_path_md(const std::basic_string<WCHAR> &dir, const std::basic_string<WCHAR> &rel)
    {
        if (dir.empty()) return rel;
        std::basic_string<WCHAR> r = dir;
        if (r.back() != '\\' && r.back() != '/') r.push_back('\\');
        r += rel;
        return r;
    }

    static bool is_abs_win_md(const std::basic_string<WCHAR> &p)
    {
        return (p.size() >= 2 && p[1] == ':') ||
               (p.size() >= 2 && (p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/'));
    }

    static void split_semicolon_md(const std::basic_string<WCHAR> &s, std::vector<std::basic_string<WCHAR>> &out)
    {
        size_t i = 0;
        while (i < s.size()) {
            size_t j = s.find((WCHAR)';', i);
            if (j == std::basic_string<WCHAR>::npos) j = s.size();
            if (j > i) out.push_back(s.substr(i, j - i));
            i = j + 1;
        }
    }

    static void collect_search_dirs_md(const std::basic_string<WCHAR> &app_base,
                                       const std::basic_string<WCHAR> &priv_bin,
                                       const std::basic_string<WCHAR> &glob_bin,
                                       std::vector<std::basic_string<WCHAR>> &dirs)
    {
        if (!app_base.empty()) dirs.push_back(app_base);
        std::vector<std::basic_string<WCHAR>> parts;
        split_semicolon_md(priv_bin, parts);
        for (const auto &p : parts)
            dirs.push_back((is_abs_win_md(p) || app_base.empty()) ? p : join_path_md(app_base, p));
        parts.clear();
        split_semicolon_md(glob_bin, parts);
        for (const auto &p : parts) dirs.push_back(p);
        static const WCHAR kWinMeta[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\','W','i','n','M','e','t','a','d','a','t','a',0 };
        static const WCHAR kSys32[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2',0 };
        dirs.emplace_back(kWinMeta);
        dirs.emplace_back(kSys32);
    }

    static bool probe_gac_path_md(const std::basic_string<WCHAR> &asm_name, std::basic_string<WCHAR> &out)
    {
        auto create_cache = SAT_API("fusion", "CreateAssemblyCache", HRESULT (WINAPI *)(tt_com_sat::IAsmCache_md_ **, DWORD));
        if (!create_cache) return false;
        tt_com_sat::IAsmCache_md_ *cache = nullptr;
        if (create_cache(&cache, 0) < 0 || !cache) return false;
        std::basic_string<WCHAR> dyn(512, 0);
        tt_com_sat::ASM_INFO_md_ info{};
        info.cb = sizeof(info);
        info.buf = &dyn[0];
        info.cch = 512;
        HRESULT hr = cache->QueryAssemblyInfo(0, asm_name.c_str(), &info);
        if (hr == (HRESULT)0x8007007A && info.cch > 512) {
            dyn.assign(info.cch, 0);
            info.buf = &dyn[0];
            hr = cache->QueryAssemblyInfo(0, asm_name.c_str(), &info);
        }
        cache->Release();
        if (hr < 0 || dyn.empty() || !dyn[0]) return false;
        size_t z = dyn.find((WCHAR)0);
        if (z != std::basic_string<WCHAR>::npos) dyn.resize(z);
        out = std::move(dyn);
        return !out.empty();
    }

    static bool find_assembly_file_md(const std::basic_string<WCHAR> &app_base,
                                      const std::basic_string<WCHAR> &priv_bin,
                                      const std::basic_string<WCHAR> &glob_bin,
                                      const std::basic_string<WCHAR> &asm_name,
                                      std::basic_string<WCHAR> &found)
    {
        found.clear();
        if (asm_name.empty()) return false;
        std::basic_string<WCHAR> simple = asm_name;
        size_t comma = simple.find((WCHAR)',');
        if (comma != std::basic_string<WCHAR>::npos) simple.resize(comma);
        while (!simple.empty() && (simple.back() == ' ' || simple.back() == '\t')) simple.pop_back();
        if (simple.empty()) return false;

        if (is_abs_win_md(simple) && file_exists_win_md(simple)) {
            found = simple;
            return true;
        }

        std::vector<std::basic_string<WCHAR>> dirs;
        collect_search_dirs_md(app_base, priv_bin, glob_bin, dirs);

        static const WCHAR kDll[] = { '.','d','l','l',0 };
        static const WCHAR kExe[] = { '.','e','x','e',0 };
        static const WCHAR kWinmd[] = { '.','w','i','n','m','d',0 };
        const WCHAR *exts[4] = { nullptr, kDll, kExe, kWinmd };

        for (const auto &d : dirs) {
            for (const WCHAR *ext : exts) {
                std::basic_string<WCHAR> cand = join_path_md(d, ext ? (simple + ext) : simple);
                if (file_exists_win_md(cand)) { found = std::move(cand); return true; }
            }
            std::basic_string<WCHAR> sub = join_path_md(join_path_md(d, simple), simple + kDll);
            if (file_exists_win_md(sub)) { found = std::move(sub); return true; }
        }

        if (probe_gac_path_md(asm_name, found) || (simple != asm_name && probe_gac_path_md(simple, found)))
            return true;
        return false;
    }

    HRESULT WINAPI OpenScopeOnITypeInfo(ITypeInfo *, DWORD, const GUID &, tt::IUnknown **) override
    {
        /* Win11 26100 rometadata.dll returns E_NOTIMPL even on NULL (S150-RP-20). */
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetCORSystemDirectory(WCHAR *szBuffer, DWORD cchBuffer, DWORD *pchBuffer) override
    {
        (void)szBuffer; (void)cchBuffer; (void)pchBuffer;
        /* Win11 26100 rometadata.dll returns E_NOTIMPL (S146-RP-16). */
        return E_NOTIMPL;
    }
    HRESULT WINAPI FindAssembly(const WCHAR *, const WCHAR *, const WCHAR *,
                                const WCHAR *, WCHAR *, ULONG, ULONG *) override
    {
        /* Win11 26100 rometadata.dll returns E_NOTIMPL (S150-RP-20). */
        return E_NOTIMPL;
    }
    HRESULT WINAPI FindAssemblyModule(const WCHAR *, const WCHAR *, const WCHAR *,
                                      const WCHAR *, const WCHAR *,
                                      WCHAR *, ULONG, ULONG *) override
    {
        /* Win11 26100 rometadata.dll returns E_NOTIMPL (S150-RP-20). */
        return E_NOTIMPL;
    }
};

HRESULT WINAPI MetaDataImportImpl::AssemblyImportTearOff::FindAssembliesByName(
    const WCHAR *szAppBase, const WCHAR *szPrivateBin, const WCHAR *szAssemblyName,
    tt::IUnknown **ppIUnk, ULONG cMax, ULONG *pcAssemblies)
{
    size_t out_bytes = 0;
    if (!pcAssemblies || !tt_mem_writable(pcAssemblies, sizeof(*pcAssemblies))) return E_POINTER;
    if (cMax > 0 && (!ppIUnk || !tt::checked_mul((size_t)cMax, sizeof(*ppIUnk), &out_bytes) ||
                     !tt_mem_writable(ppIUnk, out_bytes)))
        return E_POINTER;
    if (!tt::com_poke_u32_ms(pcAssemblies, 0u)) return E_POINTER;
    std::basic_string<WCHAR> app_base, priv_bin, asm_name;
    if (!szAssemblyName || !RoMetaDataDispenserImpl::read_opt_wstr_md(szAssemblyName, asm_name) || asm_name.empty())
        return E_INVALIDARG;
    if (!RoMetaDataDispenserImpl::read_opt_wstr_md(szAppBase, app_base) ||
        !RoMetaDataDispenserImpl::read_opt_wstr_md(szPrivateBin, priv_bin))
        return E_INVALIDARG;

    std::basic_string<WCHAR> found;
    if (!RoMetaDataDispenserImpl::find_assembly_file_md(app_base, priv_bin, {}, asm_name, found))
        return (HRESULT)0x80070002;

    if (cMax == 0)
        return tt::com_poke_u32_ms(pcAssemblies, 1u) ? S_OK : E_POINTER;

    auto *disp = new (std::nothrow) RoMetaDataDispenserImpl();
    if (!disp) return E_OUTOFMEMORY;
    tt::IUnknown *scope = nullptr;
    HRESULT hr = disp->OpenScope(found.c_str(), 0, IID_IMetaDataAssemblyImport_, &scope);
    disp->Release();
    if (hr < 0 || !scope) return hr < 0 ? hr : E_FAIL;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppIUnk), scope)) {
        scope->Release();
        return E_POINTER;
    }
    if (!tt::com_poke_u32_ms(pcAssemblies, 1u)) {
        (void)tt::com_clear(ppIUnk);
        scope->Release();
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT TT_NOSP tt_MetaDataGetDispenser(const GUID *rclsid, const GUID *riid, void **obj)
{
    if (!rclsid || !riid || !obj) return E_INVALIDARG;
    if (!tt::com_clear(obj)) return E_POINTER;
    GUID clsid{}, iid{};
    if (!tt_probe_read_guid(rclsid, &clsid) || !tt_probe_read_guid(riid, &iid)) return E_POINTER;
    if (!(clsid == CLSID_CorMetaDataDispenser_)) return (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
    RoMetaDataDispenserImpl *d = new (std::nothrow) RoMetaDataDispenserImpl();
    if (!d) return E_OUTOFMEMORY;
    HRESULT hr = d->QueryInterface(iid, obj);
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

static WINAPI HRESULT TT_NOSP tt_olepro_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!tt_probe_read_guid(rclsid) || !tt_probe_read_guid(riid))
        return E_INVALIDARG;
    /* Win11 26100 SysWOW64 olepro32!DllGetClassObject returns E_UNEXPECTED (0x8000FFFF). */
    return (HRESULT)0x8000FFFF;
}
static WINAPI HRESULT tt_olepro_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_olepro_DllRegisterServer(void) { return S_OK; }

static WINAPI HRESULT TT_NOSP tt_actxprxy_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!tt_probe_read_guid(rclsid) || !tt_probe_read_guid(riid))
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
