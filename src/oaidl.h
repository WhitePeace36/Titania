/* oaidl.h types (layouts as the SDK) shared by the type library code (oleaut32_typelib.cpp, oleaut32_hash.cpp) and
 * IRecordInfo (oleaut32_record.cpp, oleaut32.cpp) */
#pragma once
#include "oleauto.h"

typedef LONG MEMBERID;
typedef DWORD HREFTYPE;
struct ARRAYDESC;
struct TYPEDESC { union { TYPEDESC *lptdesc; ARRAYDESC *lpadesc; HREFTYPE hreftype; }; VARTYPE vt; };
struct ARRAYDESC { TYPEDESC tdescElem; USHORT cDims; SAFEARRAYBOUND rgbounds[1]; };
struct IDLDESC { ULONG_PTR dwReserved; USHORT wIDLFlags; };
struct PARAMDESCEX { ULONG cBytes; VARIANT varDefaultValue; };
struct PARAMDESC { PARAMDESCEX *pparamdescex; USHORT wParamFlags; };
struct ELEMDESC { TYPEDESC tdesc; union { IDLDESC idldesc; PARAMDESC paramdesc; }; };
struct TYPEATTR {
    GUID guid; LCID lcid; DWORD dwReserved; MEMBERID memidConstructor, memidDestructor; WCHAR *lpstrSchema;
    ULONG cbSizeInstance; int typekind; WORD cFuncs, cVars, cImplTypes, cbSizeVft, cbAlignment, wTypeFlags;
    WORD wMajorVerNum, wMinorVerNum; TYPEDESC tdescAlias; IDLDESC idldescType;
};
struct FUNCDESC {
    MEMBERID memid; SCODE *lprgscode; ELEMDESC *lprgelemdescParam; int funckind, invkind, callconv;
    SHORT cParams, cParamsOpt, oVft, cScodes; ELEMDESC elemdescFunc; WORD wFuncFlags;
};
struct VARDESC { MEMBERID memid; WCHAR *lpstrSchema; union { ULONG oInst; VARIANT *lpvarValue; }; ELEMDESC elemdescVar; WORD wVarFlags; int varkind; };
struct TLIBATTR { GUID guid; LCID lcid; int syskind; WORD wMajorVerNum, wMinorVerNum, wLibFlags; };
struct CUSTDATAITEM { GUID guid; VARIANT varValue; };
struct CUSTDATA { DWORD cCustData; CUSTDATAITEM *prgCustData; };
static_assert(sizeof(TYPEDESC) == (TT_64 ? 16 : 8) && sizeof(ELEMDESC) == (TT_64 ? 32 : 16), "oaidl layouts");
static_assert(sizeof(TYPEATTR) == (TT_64 ? 96 : 76) && sizeof(FUNCDESC) == (TT_64 ? 88 : 52), "oaidl layouts");
static_assert(sizeof(VARDESC) == (TT_64 ? 64 : 36) && sizeof(PARAMDESCEX) == (TT_64 ? 32 : 24), "oaidl layouts");

struct ITypeLib;
struct ITypeComp;
union BINDPTR { FUNCDESC *lpfuncdesc; VARDESC *lpvardesc; ITypeComp *lptcomp; };
/* global (external linkage): Titania calls these on objects of other implementations too (CreateStdDispatch,
 * RegisterTypeLib, DispInvoke get them from programs) */
struct ITypeInfo : tt::IUnknown {
    virtual HRESULT WINAPI GetTypeAttr(TYPEATTR **) = 0;
    virtual HRESULT WINAPI GetTypeComp(ITypeComp **) = 0;
    virtual HRESULT WINAPI GetFuncDesc(UINT, FUNCDESC **) = 0;
    virtual HRESULT WINAPI GetVarDesc(UINT, VARDESC **) = 0;
    virtual HRESULT WINAPI GetNames(MEMBERID, BSTR *, UINT, UINT *) = 0;
    virtual HRESULT WINAPI GetRefTypeOfImplType(UINT, HREFTYPE *) = 0;
    virtual HRESULT WINAPI GetImplTypeFlags(UINT, INT *) = 0;
    virtual HRESULT WINAPI GetIDsOfNames(WCHAR **, UINT, MEMBERID *) = 0;
    virtual HRESULT WINAPI Invoke(void *, MEMBERID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) = 0;
    virtual HRESULT WINAPI GetDocumentation(MEMBERID, BSTR *, BSTR *, DWORD *, BSTR *) = 0;
    virtual HRESULT WINAPI GetDllEntry(MEMBERID, int, BSTR *, BSTR *, WORD *) = 0;
    virtual HRESULT WINAPI GetRefTypeInfo(HREFTYPE, ITypeInfo **) = 0;
    virtual HRESULT WINAPI AddressOfMember(MEMBERID, int, void **) = 0;
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *, const GUID &, void **) = 0;
    virtual HRESULT WINAPI GetMops(MEMBERID, BSTR *) = 0;
    virtual HRESULT WINAPI GetContainingTypeLib(ITypeLib **, UINT *) = 0;
    virtual void WINAPI ReleaseTypeAttr(TYPEATTR *) = 0;
    virtual void WINAPI ReleaseFuncDesc(FUNCDESC *) = 0;
    virtual void WINAPI ReleaseVarDesc(VARDESC *) = 0;
};
struct ITypeInfo2 : ITypeInfo {
    virtual HRESULT WINAPI GetTypeKind(int *) = 0;
    virtual HRESULT WINAPI GetTypeFlags(ULONG *) = 0;
    virtual HRESULT WINAPI GetFuncIndexOfMemId(MEMBERID, int, UINT *) = 0;
    virtual HRESULT WINAPI GetVarIndexOfMemId(MEMBERID, UINT *) = 0;
    virtual HRESULT WINAPI GetCustData(const GUID &, VARIANT *) = 0;
    virtual HRESULT WINAPI GetFuncCustData(UINT, const GUID &, VARIANT *) = 0;
    virtual HRESULT WINAPI GetParamCustData(UINT, UINT, const GUID &, VARIANT *) = 0;
    virtual HRESULT WINAPI GetVarCustData(UINT, const GUID &, VARIANT *) = 0;
    virtual HRESULT WINAPI GetImplTypeCustData(UINT, const GUID &, VARIANT *) = 0;
    virtual HRESULT WINAPI GetDocumentation2(MEMBERID, LCID, BSTR *, DWORD *, BSTR *) = 0;
    virtual HRESULT WINAPI GetAllCustData(CUSTDATA *) = 0;
    virtual HRESULT WINAPI GetAllFuncCustData(UINT, CUSTDATA *) = 0;
    virtual HRESULT WINAPI GetAllParamCustData(UINT, UINT, CUSTDATA *) = 0;
    virtual HRESULT WINAPI GetAllVarCustData(UINT, CUSTDATA *) = 0;
    virtual HRESULT WINAPI GetAllImplTypeCustData(UINT, CUSTDATA *) = 0;
};
struct ITypeLib : tt::IUnknown {
    virtual UINT WINAPI GetTypeInfoCount() = 0;
    virtual HRESULT WINAPI GetTypeInfo(UINT, ITypeInfo **) = 0;
    virtual HRESULT WINAPI GetTypeInfoType(UINT, int *) = 0;
    virtual HRESULT WINAPI GetTypeInfoOfGuid(const GUID &, ITypeInfo **) = 0;
    virtual HRESULT WINAPI GetLibAttr(TLIBATTR **) = 0;
    virtual HRESULT WINAPI GetTypeComp(ITypeComp **) = 0;
    virtual HRESULT WINAPI GetDocumentation(INT, BSTR *, BSTR *, DWORD *, BSTR *) = 0;
    virtual HRESULT WINAPI IsName(WCHAR *, ULONG, BOOL *) = 0;
    virtual HRESULT WINAPI FindName(WCHAR *, ULONG, ITypeInfo **, MEMBERID *, USHORT *) = 0;
    virtual void WINAPI ReleaseTLibAttr(TLIBATTR *) = 0;
};
struct ITypeLib2 : ITypeLib {
    virtual HRESULT WINAPI GetCustData(const GUID &, VARIANT *) = 0;
    virtual HRESULT WINAPI GetLibStatistics(ULONG *, ULONG *) = 0;
    virtual HRESULT WINAPI GetDocumentation2(INT, LCID, BSTR *, DWORD *, BSTR *) = 0;
    virtual HRESULT WINAPI GetAllCustData(CUSTDATA *) = 0;
};
struct ITypeComp : tt::IUnknown {
    virtual HRESULT WINAPI Bind(WCHAR *, ULONG, WORD, ITypeInfo **, int *, BINDPTR *) = 0;
    virtual HRESULT WINAPI BindType(WCHAR *, ULONG, ITypeInfo **, ITypeComp **) = 0;
};
struct IErrorInfo : tt::IUnknown {
    virtual HRESULT WINAPI GetGUID(GUID *) = 0;
    virtual HRESULT WINAPI GetSource(BSTR *) = 0;
    virtual HRESULT WINAPI GetDescription(BSTR *) = 0;
    virtual HRESULT WINAPI GetHelpFile(BSTR *) = 0;
    virtual HRESULT WINAPI GetHelpContext(DWORD *) = 0;
};

/* IRecordInfo (oleaut32_record.cpp): a record (user-defined type) of a type library */
struct IRecordInfo : tt::IUnknown {
    virtual HRESULT WINAPI RecordInit(void *) = 0;
    virtual HRESULT WINAPI RecordClear(void *) = 0;
    virtual HRESULT WINAPI RecordCopy(void *, void *) = 0;
    virtual HRESULT WINAPI GetGuid(GUID *) = 0;
    virtual HRESULT WINAPI GetName(BSTR *) = 0;
    virtual HRESULT WINAPI GetSize(ULONG *) = 0;
    virtual HRESULT WINAPI GetTypeInfo(ITypeInfo **) = 0;
    virtual HRESULT WINAPI GetField(void *, const WCHAR *, VARIANT *) = 0;
    virtual HRESULT WINAPI GetFieldNoCopy(void *, const WCHAR *, VARIANT *, void **) = 0;
    virtual HRESULT WINAPI PutField(ULONG, void *, const WCHAR *, VARIANT *) = 0;
    virtual HRESULT WINAPI PutFieldNoCopy(ULONG, void *, const WCHAR *, VARIANT *) = 0;
    virtual HRESULT WINAPI GetFieldNames(ULONG *, BSTR *) = 0;
    virtual BOOL WINAPI IsMatchingType(IRecordInfo *) = 0;
    virtual void *WINAPI RecordCreate() = 0;
    virtual HRESULT WINAPI RecordCreateCopy(void *, void **) = 0;
    virtual HRESULT WINAPI RecordDestroy(void *) = 0;
};
extern "C" WINAPI HRESULT tt_GetRecordInfoFromTypeInfo(ITypeInfo *ti, IRecordInfo **out);
bool tt_record_fits(IRecordInfo *src, ITypeInfo *dti, IRecordInfo *dri = nullptr);   /* oleaut32_record.cpp (review 164 F4) */
extern "C" WINAPI ULONG tt_LHashValOfNameSysA(int syskind, LCID lcid, const char *s);   /* oleaut32_hash.cpp */
bool tt_oa_vt_valid(VARTYPE vt);   /* a type VariantClear accepts (oleaut32.cpp) */
extern "C" WINAPI HRESULT tt_VariantCopyInd(VARIANT *dst, const VARIANT *src);
