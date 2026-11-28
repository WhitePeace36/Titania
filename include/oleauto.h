/*
 * OLE Automation types shared by oleaut32 and builtin COM servers (msxml): BSTR, VARIANT,
 * SAFEARRAY, IDispatch. Layouts follow the Windows SDK (oaidl.h, oleauto.h) for x64.
 */
#pragma once
#include "titania.h"
#include "com.h"

typedef WCHAR *BSTR;
typedef unsigned short VARTYPE;
typedef short VARIANT_BOOL;
typedef DOUBLE DATE;
typedef LONG SCODE;
typedef LONG DISPID;
typedef DWORD LCID;
#define VARIANT_TRUE ((VARIANT_BOOL)-1)
#define VARIANT_FALSE ((VARIANT_BOOL)0)

/* VT_* values are in com.h */
using tt::IUnknown;

/* oleaut32 / VariantChangeType error codes */
#define DISP_E_BADVARTYPE      ((HRESULT)0x80020008)
#define DISP_E_TYPEMISMATCH    ((HRESULT)0x80020005)
#define DISP_E_OVERFLOW        ((HRESULT)0x8002000A)
#define DISP_E_BADINDEX        ((HRESULT)0x8002000B)
#define DISP_E_ARRAYISLOCKED   ((HRESULT)0x8002000D)
#define DISP_E_UNKNOWNNAME     ((HRESULT)0x80020006)
#define DISP_E_MEMBERNOTFOUND  ((HRESULT)0x80020003)
#define TYPE_E_CANTLOADLIBRARY ((HRESULT)0x80029C4A)
#define TYPE_E_LIBNOTREGISTERED ((HRESULT)0x8002801D)

struct CY_ { LONGLONG int64; };
struct DECIMAL_ { WORD wReserved; BYTE scale, sign; ULONG Hi32; ULONGLONG Lo64; };
struct SAFEARRAY;
struct IDispatch;

struct VARIANT {
    union {
        struct {
            VARTYPE vt;
            WORD wReserved1, wReserved2, wReserved3;
            union {
                LONGLONG llVal; LONG lVal; BYTE bVal; SHORT iVal; float fltVal; DOUBLE dblVal; VARIANT_BOOL boolVal;
                SCODE scode; CY_ cyVal; DATE date; BSTR bstrVal; IUnknown *punkVal; IDispatch *pdispVal;
                SAFEARRAY *parray; char cVal; USHORT uiVal; ULONG ulVal; ULONGLONG ullVal; INT intVal; UINT uintVal;
                void *byref; VARIANT *pvarVal; BSTR *pbstrVal; LONG *plVal; VARIANT_BOOL *pboolVal;
                struct { void *pvRecord; IUnknown *pRecInfo; } rec;
            };
        };
        DECIMAL_ decVal;
    };
};
static_assert(sizeof(VARIANT) == (TT_64 ? 24 : 16), "VARIANT is 24 bytes on x64, 16 on x86");
typedef VARIANT VARIANTARG;

struct SAFEARRAYBOUND { ULONG cElements; LONG lLbound; };
struct SAFEARRAY {
    USHORT cDims, fFeatures;
    ULONG cbElements, cLocks;
    void *pvData;
    SAFEARRAYBOUND rgsabound[1];    /* stored last dimension first */
};
enum : USHORT {
    FADF_AUTO = 0x1, FADF_STATIC = 0x2, FADF_EMBEDDED = 0x4, FADF_FIXEDSIZE = 0x10, FADF_RECORD = 0x20,
    FADF_HAVEIID = 0x40, FADF_HAVEVARTYPE = 0x80, FADF_BSTR = 0x100, FADF_UNKNOWN = 0x200, FADF_DISPATCH = 0x400,
    FADF_VARIANT = 0x800,
};

struct DISPPARAMS { VARIANTARG *rgvarg; DISPID *rgdispidNamedArgs; UINT cArgs, cNamedArgs; };
struct EXCEPINFO {
    WORD wCode, wReserved; BSTR bstrSource, bstrDescription, bstrHelpFile; DWORD dwHelpContext;
    void *pvReserved; HRESULT (WINAPI *pfnDeferredFillIn)(EXCEPINFO *); SCODE scode;
};
struct ITypeInfo;
struct IDispatch : IUnknown {
    virtual HRESULT WINAPI GetTypeInfoCount(UINT *n) = 0;
    virtual HRESULT WINAPI GetTypeInfo(UINT i, LCID lcid, ITypeInfo **ti) = 0;
    virtual HRESULT WINAPI GetIDsOfNames(const GUID &iid, WCHAR **names, UINT n, LCID lcid, DISPID *ids) = 0;
    virtual HRESULT WINAPI Invoke(DISPID id, const GUID &iid, LCID lcid, WORD flags, DISPPARAMS *p, VARIANT *res,
                                  EXCEPINFO *ei, UINT *argerr) = 0;
};

/* builtin oleaut32 entry points usable from other Titania modules (ms_abi) */
extern "C" {
WINAPI BSTR tt_SysAllocString(const WCHAR *s);
WINAPI BSTR tt_SysAllocStringLen(const WCHAR *s, UINT n);
WINAPI void tt_SysFreeString(BSTR s);
WINAPI UINT tt_SysStringLen(BSTR s);
WINAPI void tt_VariantInit(VARIANT *v);
WINAPI HRESULT tt_VariantClear(VARIANT *v);
WINAPI HRESULT tt_VariantCopy(VARIANT *dst, const VARIANT *src);
WINAPI HRESULT tt_VariantChangeType(VARIANT *dst, const VARIANT *src, USHORT flags, VARTYPE vt);
}
