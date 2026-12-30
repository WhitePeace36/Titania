/*
 * Shared WMI COM interfaces, GUIDs, status codes and helpers used by wbemprox (src/wmi.cpp),
 * wmiutils (src/wmiutils.cpp) and wbemdisp (src/wbemdisp.cpp).
 *
 * All COM interfaces live in the named namespace `ttwmi` (never an anonymous namespace: CLAUDE.md
 * requires external linkage for interfaces Titania calls on program objects such as IWbemObjectSink).
 */
#pragma once
#include "oleauto.h"
#include "util/ascii.h"
#include "util/str_conv.h"
#include "util/oleaut_decl.h"
#include <ctype.h>
#include <string>
#include <vector>

#ifndef SUCCEEDED
#define SUCCEEDED(hr) (((HRESULT)(hr)) >= 0)
#endif
#ifndef FAILED
#define FAILED(hr) (((HRESULT)(hr)) < 0)
#endif

namespace ttwmi {

/* ------------------------------------------------------------------ WBEM status codes */

constexpr HRESULT WBEM_NO_ERROR                    = (HRESULT)0;
constexpr HRESULT WBEM_S_NO_ERROR                  = (HRESULT)0;
constexpr HRESULT WBEM_S_SAME                      = (HRESULT)0;
constexpr HRESULT WBEM_S_FALSE                     = (HRESULT)1;
constexpr HRESULT WBEM_S_ALREADY_EXISTS            = (HRESULT)0x00040001;
constexpr HRESULT WBEM_S_RESET_TO_DEFAULT          = (HRESULT)0x00040002;
constexpr HRESULT WBEM_S_DIFFERENT                 = (HRESULT)0x00040003;
constexpr HRESULT WBEM_S_TIMEDOUT                  = (HRESULT)0x00040004;
constexpr HRESULT WBEM_S_NO_MORE_DATA              = (HRESULT)0x00040005;
constexpr HRESULT WBEM_S_OPERATION_CANCELLED       = (HRESULT)0x00040006;
constexpr HRESULT WBEM_S_PENDING                   = (HRESULT)0x00040007;
constexpr HRESULT WBEM_S_DUPLICATE_OBJECTS         = (HRESULT)0x00040008;
constexpr HRESULT WBEM_S_ACCESS_DENIED             = (HRESULT)0x00040009;
constexpr HRESULT WBEM_S_PARTIAL_RESULTS           = (HRESULT)0x00040010;

constexpr HRESULT WBEM_E_FAILED                    = (HRESULT)0x80041001;
constexpr HRESULT WBEM_E_NOT_FOUND                 = (HRESULT)0x80041002;
constexpr HRESULT WBEM_E_ACCESS_DENIED             = (HRESULT)0x80041003;
constexpr HRESULT WBEM_E_PROVIDER_FAILURE          = (HRESULT)0x80041004;
constexpr HRESULT WBEM_E_TYPE_MISMATCH             = (HRESULT)0x80041005;
constexpr HRESULT WBEM_E_OUT_OF_MEMORY             = (HRESULT)0x80041006;
constexpr HRESULT WBEM_E_INVALID_CONTEXT           = (HRESULT)0x80041007;
constexpr HRESULT WBEM_E_INVALID_PARAMETER         = (HRESULT)0x80041008;
constexpr HRESULT WBEM_E_NOT_AVAILABLE             = (HRESULT)0x80041009;
constexpr HRESULT WBEM_E_CRITICAL_ERROR            = (HRESULT)0x8004100a;
constexpr HRESULT WBEM_E_INVALID_STREAM            = (HRESULT)0x8004100b;
constexpr HRESULT WBEM_E_NOT_SUPPORTED             = (HRESULT)0x8004100c;
constexpr HRESULT WBEM_E_INVALID_SUPERCLASS        = (HRESULT)0x8004100d;
constexpr HRESULT WBEM_E_INVALID_NAMESPACE         = (HRESULT)0x8004100e;
constexpr HRESULT WBEM_E_INVALID_OBJECT            = (HRESULT)0x8004100f;
constexpr HRESULT WBEM_E_INVALID_CLASS             = (HRESULT)0x80041010;
constexpr HRESULT WBEM_E_INVALID_OPERATION         = (HRESULT)0x80041016;
constexpr HRESULT WBEM_E_INVALID_QUERY             = (HRESULT)0x80041017;
constexpr HRESULT WBEM_E_INVALID_QUERY_TYPE        = (HRESULT)0x80041018;
constexpr HRESULT WBEM_E_ALREADY_EXISTS            = (HRESULT)0x80041019;
constexpr HRESULT WBEM_E_UNEXPECTED                = (HRESULT)0x8004101d;
constexpr HRESULT WBEM_E_ILLEGAL_OPERATION         = (HRESULT)0x8004101e;
constexpr HRESULT WBEM_E_INVALID_SYNTAX            = (HRESULT)0x80041021;
constexpr HRESULT WBEM_E_READ_ONLY                 = (HRESULT)0x80041023;
constexpr HRESULT WBEM_E_INVALID_CIM_TYPE          = (HRESULT)0x8004102d;
constexpr HRESULT WBEM_E_INVALID_METHOD            = (HRESULT)0x8004102e;
constexpr HRESULT WBEM_E_SYSTEM_PROPERTY           = (HRESULT)0x80041030;
constexpr HRESULT WBEM_E_INVALID_PROPERTY          = (HRESULT)0x80041031;
constexpr HRESULT WBEM_E_CALL_CANCELLED            = (HRESULT)0x80041032;
constexpr HRESULT WBEM_E_INVALID_OBJECT_PATH       = (HRESULT)0x8004103a;
constexpr HRESULT WBEM_E_BUFFER_TOO_SMALL          = (HRESULT)0x8004103c;
constexpr HRESULT WBEM_E_INVALID_QUALIFIER         = (HRESULT)0x80041042;
constexpr HRESULT WBEM_E_INVALID_FLAVOR            = (HRESULT)0x80041046;
constexpr HRESULT WBEM_E_METHOD_NOT_IMPLEMENTED    = (HRESULT)0x80041055;
constexpr HRESULT WBEM_E_UNPARSABLE_QUERY          = (HRESULT)0x80041058;
constexpr HRESULT WBEM_E_TIMED_OUT                 = (HRESULT)0x80041069;
constexpr HRESULT WBEM_E_INVALID_HANDLE_REQUEST    = (HRESULT)0x80041072;

/* ------------------------------------------------------------------ CIM types & flags */

enum : LONG {
    CIM_ILLEGAL    = 0xfff,
    CIM_EMPTY      = 0,
    CIM_SINT16     = 2,
    CIM_SINT32     = 3,
    CIM_REAL32     = 4,
    CIM_REAL64     = 5,
    CIM_STRING     = 8,
    CIM_BOOLEAN    = 11,
    CIM_OBJECT     = 13,
    CIM_SINT8      = 16,
    CIM_UINT8      = 17,
    CIM_UINT16     = 18,
    CIM_UINT32     = 19,
    CIM_SINT64     = 20,
    CIM_UINT64     = 21,
    CIM_DATETIME   = 101,
    CIM_REFERENCE  = 102,
    CIM_CHAR16     = 103,
    CIM_FLAG_ARRAY = 0x2000,
};

enum : LONG {
    WBEM_STATUS_COMPLETE     = 0,
    WBEM_STATUS_REQUIREMENTS = 1,
    WBEM_STATUS_PROGRESS     = 2,
};

enum : LONG {
    WBEM_GENUS_CLASS    = 1,
    WBEM_GENUS_INSTANCE = 2,
};

enum : LONG {
    WBEM_FLAG_RETURN_IMMEDIATELY = 0x10,
    WBEM_FLAG_FORWARD_ONLY       = 0x20,
    WBEM_FLAG_NO_ERROR_OBJECT    = 0x40,
    WBEM_FLAG_SEND_STATUS        = 0x80,
    WBEM_FLAG_ENSURE_LOCATABLE   = 0x100,
    WBEM_FLAG_DIRECT_READ        = 0x200,
};

enum : LONG {
    WBEM_FLAG_KEYS_ONLY       = 0x4,
    WBEM_FLAG_REFS_ONLY       = 0x8,
    WBEM_FLAG_LOCAL_ONLY      = 0x10,
    WBEM_FLAG_PROPAGATED_ONLY = 0x20,
    WBEM_FLAG_SYSTEM_ONLY     = 0x30,
    WBEM_FLAG_NONSYSTEM_ONLY  = 0x40,
    WBEM_MASK_CONDITION_ORIGIN = 0x70,
};

enum : LONG {
    WBEM_FLAVOR_DONT_PROPAGATE                  = 0x0,
    WBEM_FLAVOR_FLAG_PROPAGATE_TO_INSTANCE      = 0x1,
    WBEM_FLAVOR_FLAG_PROPAGATE_TO_DERIVED_CLASS = 0x2,
    WBEM_FLAVOR_NOT_OVERRIDABLE                 = 0x10,
    WBEM_FLAVOR_ORIGIN_LOCAL                    = 0x0,
    WBEM_FLAVOR_ORIGIN_PROPAGATED               = 0x20,
    WBEM_FLAVOR_ORIGIN_SYSTEM                   = 0x40,
    WBEM_FLAVOR_MASK_ORIGIN                     = 0x60,
    WBEM_FLAVOR_AMENDED                         = 0x80,
};

enum : LONG {
    WBEM_FLAG_REFRESH_AUTO_RECONNECT    = 0,
    WBEM_FLAG_REFRESH_NO_AUTO_RECONNECT = 1,
};

enum : ULONG {
    WBEMPATH_CREATE_ACCEPT_RELATIVE   = 0x1,
    WBEMPATH_CREATE_ACCEPT_ABSOLUTE   = 0x2,
    WBEMPATH_CREATE_ACCEPT_ALL        = 0x4,
    WBEMPATH_TREAT_SINGLE_IDENT_AS_NS = 0x8,
};

enum : LONG {
    WBEMPATH_COMPRESSED                    = 0x1,
    WBEMPATH_GET_RELATIVE_ONLY             = 0x2,
    WBEMPATH_GET_SERVER_TOO                = 0x4,
    WBEMPATH_GET_SERVER_AND_NAMESPACE_ONLY = 0x8,
    WBEMPATH_GET_NAMESPACE_ONLY            = 0x10,
    WBEMPATH_GET_ORIGINAL                  = 0x20,
};

enum : ULONGLONG {
    WBEMPATH_INFO_ANON_LOCAL_MACHINE    = 0x1,
    WBEMPATH_INFO_HAS_MACHINE_NAME      = 0x2,
    WBEMPATH_INFO_IS_CLASS_REF          = 0x4,
    WBEMPATH_INFO_IS_INST_REF           = 0x8,
    WBEMPATH_INFO_HAS_SUBSCOPES         = 0x10,
    WBEMPATH_INFO_IS_COMPOUND           = 0x20,
    WBEMPATH_INFO_HAS_V2_REF_PATHS      = 0x40,
    WBEMPATH_INFO_HAS_IMPLIED_KEY       = 0x80,
    WBEMPATH_INFO_CONTAINS_SINGLETON    = 0x100,
    WBEMPATH_INFO_V1_COMPLIANT          = 0x200,
    WBEMPATH_INFO_V2_COMPLIANT          = 0x400,
    WBEMPATH_INFO_CIM_COMPLIANT         = 0x800,
    WBEMPATH_INFO_IS_SINGLETON          = 0x1000,
    WBEMPATH_INFO_IS_PARENT             = 0x2000,
    WBEMPATH_INFO_SERVER_NAMESPACE_ONLY = 0x4000,
    WBEMPATH_INFO_NATIVE_PATH           = 0x8000,
    WBEMPATH_INFO_WMI_PATH              = 0x10000,
    WBEMPATH_INFO_PATH_HAD_SERVER       = 0x20000,
};

/* ------------------------------------------------------------------ GUIDs */

TT_GUID(CLSID_WbemLocator,               0x4590f811, 0x1d3a, 0x11d0, 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24);
TT_GUID(CLSID_WbemAdministrativeLocator, 0xcb8555cc, 0x9128, 0x11d1, 0xad, 0x9b, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff);
TT_GUID(CLSID_WbemContext,               0x674b6698, 0xee92, 0x11d0, 0xad, 0x71, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff);
TT_GUID(CLSID_WbemRefresher,             0xc71566f2, 0x561e, 0x11d1, 0xad, 0x87, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff);
TT_GUID(CLSID_UnsecuredApartment,        0x49bd2028, 0x1523, 0x11d1, 0xad, 0x79, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff);
TT_GUID(CLSID_WbemClassObject,           0x9a653086, 0x174f, 0x11d2, 0xb5, 0xf9, 0x00, 0x10, 0x4b, 0x70, 0x3e, 0xfd);
TT_GUID(CLSID_WbemDefPath,               0xcf4cc405, 0xe2c5, 0x4ddd, 0xb3, 0xce, 0x5e, 0x75, 0x82, 0xd8, 0xc9, 0xfa);
TT_GUID(CLSID_WbemStatusCode,            0xeb87e1bd, 0x3233, 0x11d2, 0xae, 0xc9, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20);

TT_GUID(IID_IWbemLocator,                0xdc12a687, 0x737f, 0x11cf, 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24);
TT_GUID(IID_IWbemServices,               0x9556dc99, 0x828c, 0x11cf, 0xa3, 0x7e, 0x00, 0xaa, 0x00, 0x32, 0x40, 0xc7);
TT_GUID(IID_IEnumWbemClassObject,        0x027947e1, 0xd731, 0x11ce, 0xa3, 0x57, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01);
TT_GUID(IID_IWbemClassObject,            0xdc12a681, 0x737f, 0x11cf, 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24);
TT_GUID(IID_IWbemObjectAccess,           0x49353c9a, 0x516b, 0x11d1, 0xae, 0xa6, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20);
TT_GUID(IID_IWbemQualifierSet,           0xdc12a680, 0x737f, 0x11cf, 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24);
TT_GUID(IID_IWbemContext,                0x44aca674, 0xe8fc, 0x11d0, 0xa0, 0x7c, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20);
TT_GUID(IID_IWbemCallResult,             0x44aca675, 0xe8fc, 0x11d0, 0xa0, 0x7c, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20);
TT_GUID(IID_IWbemObjectSink,             0x7c857801, 0x7381, 0x11cf, 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24);
TT_GUID(IID_IWbemRefresher,              0x49353c99, 0x516b, 0x11d1, 0xae, 0xa6, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20);
TT_GUID(IID_IWbemConfigureRefresher,     0x49353c92, 0x516b, 0x11d1, 0xae, 0xa6, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20);
TT_GUID(IID_IWbemHiPerfEnum,             0x2705c288, 0x79ae, 0x11d2, 0xb3, 0x48, 0x00, 0x10, 0x5a, 0x1f, 0x81, 0x77);
TT_GUID(IID_IUnsecuredApartment,         0x1cfaba8c, 0x1523, 0x11d1, 0xad, 0x79, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff);
TT_GUID(IID_IWbemUnsecuredApartment,     0x31739d04, 0x3471, 0x4cf4, 0x9a, 0x7c, 0x57, 0xa4, 0x4a, 0xe7, 0x19, 0x56);
TT_GUID(IID_IWbemStatusCodeText,         0xeb87e1bc, 0x3233, 0x11d2, 0xae, 0xc9, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20);
TT_GUID(IID_IWbemPath,                   0x3bc15af2, 0x736c, 0x477e, 0x9e, 0x51, 0x23, 0x8a, 0xf8, 0x66, 0x7d, 0xcc);
TT_GUID(IID_IWbemPathKeyList,            0x9ae62877, 0x7544, 0x4bb0, 0xaa, 0x26, 0xa1, 0x38, 0x24, 0x65, 0x9e, 0xd6);
TT_GUID(IID_IClientSecurity,             0x0000013d, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

/* ------------------------------------------------------------------ COM interfaces (exact Windows vtable order) */

struct IWbemQualifierSet;
struct IWbemClassObject;
struct IWbemObjectAccess;
struct IEnumWbemClassObject;
struct IWbemContext;
struct IWbemObjectSink;
struct IWbemCallResult;
struct IWbemServices;

struct IWbemQualifierSet : tt::IUnknown {
    virtual HRESULT WINAPI Get(LPCWSTR name, LONG flags, VARIANT *val, LONG *flavor) = 0;
    virtual HRESULT WINAPI Put(LPCWSTR name, VARIANT *val, LONG flavor) = 0;
    virtual HRESULT WINAPI Delete(LPCWSTR name) = 0;
    virtual HRESULT WINAPI GetNames(LONG flags, SAFEARRAY **names) = 0;
    virtual HRESULT WINAPI BeginEnumeration(LONG flags) = 0;
    virtual HRESULT WINAPI Next(LONG flags, BSTR *name, VARIANT *val, LONG *flavor) = 0;
    virtual HRESULT WINAPI EndEnumeration() = 0;
};

struct IWbemClassObject : tt::IUnknown {
    virtual HRESULT WINAPI GetQualifierSet(IWbemQualifierSet **q) = 0;
    virtual HRESULT WINAPI Get(LPCWSTR name, LONG flags, VARIANT *val, LONG *type, LONG *flavor) = 0;
    virtual HRESULT WINAPI Put(LPCWSTR name, LONG flags, VARIANT *val, LONG type) = 0;
    virtual HRESULT WINAPI Delete(LPCWSTR name) = 0;
    virtual HRESULT WINAPI GetNames(LPCWSTR qual, LONG flags, VARIANT *qv, SAFEARRAY **names) = 0;
    virtual HRESULT WINAPI BeginEnumeration(LONG flags) = 0;
    virtual HRESULT WINAPI Next(LONG flags, BSTR *name, VARIANT *val, LONG *type, LONG *flavor) = 0;
    virtual HRESULT WINAPI EndEnumeration() = 0;
    virtual HRESULT WINAPI GetPropertyQualifierSet(LPCWSTR p, IWbemQualifierSet **q) = 0;
    virtual HRESULT WINAPI Clone(IWbemClassObject **copy) = 0;
    virtual HRESULT WINAPI GetObjectText(LONG flags, BSTR *text) = 0;
    virtual HRESULT WINAPI SpawnDerivedClass(LONG flags, IWbemClassObject **o) = 0;
    virtual HRESULT WINAPI SpawnInstance(LONG flags, IWbemClassObject **o) = 0;
    virtual HRESULT WINAPI CompareTo(LONG flags, IWbemClassObject *o) = 0;
    virtual HRESULT WINAPI GetPropertyOrigin(LPCWSTR name, BSTR *cls) = 0;
    virtual HRESULT WINAPI InheritsFrom(LPCWSTR ancestor) = 0;
    virtual HRESULT WINAPI GetMethod(LPCWSTR n, LONG f, IWbemClassObject **in, IWbemClassObject **out) = 0;
    virtual HRESULT WINAPI PutMethod(LPCWSTR n, LONG f, IWbemClassObject *in, IWbemClassObject *out) = 0;
    virtual HRESULT WINAPI DeleteMethod(LPCWSTR n) = 0;
    virtual HRESULT WINAPI BeginMethodEnumeration(LONG f) = 0;
    virtual HRESULT WINAPI NextMethod(LONG f, BSTR *n, IWbemClassObject **in, IWbemClassObject **out) = 0;
    virtual HRESULT WINAPI EndMethodEnumeration() = 0;
    virtual HRESULT WINAPI GetMethodQualifierSet(LPCWSTR m, IWbemQualifierSet **q) = 0;
    virtual HRESULT WINAPI GetMethodOrigin(LPCWSTR m, BSTR *cls) = 0;
};

struct IWbemObjectAccess : IWbemClassObject {
    virtual HRESULT WINAPI GetPropertyHandle(LPCWSTR name, LONG *type, LONG *handle) = 0;
    virtual HRESULT WINAPI WritePropertyValue(LONG handle, LONG num_bytes, const BYTE *data) = 0;
    virtual HRESULT WINAPI ReadPropertyValue(LONG handle, LONG buf_size, LONG *num_bytes, BYTE *data) = 0;
    virtual HRESULT WINAPI ReadDWORD(LONG handle, DWORD *pdw) = 0;
    virtual HRESULT WINAPI WriteDWORD(LONG handle, DWORD dw) = 0;
    virtual HRESULT WINAPI ReadQWORD(LONG handle, ULONGLONG *pqw) = 0;
    virtual HRESULT WINAPI WriteQWORD(LONG handle, ULONGLONG qw) = 0;
    virtual HRESULT WINAPI GetPropertyInfoByHandle(LONG handle, BSTR *name, LONG *type) = 0;
    virtual HRESULT WINAPI Lock(LONG flags) = 0;
    virtual HRESULT WINAPI Unlock(LONG flags) = 0;
};

struct IWbemContext : tt::IUnknown {
    virtual HRESULT WINAPI Clone(IWbemContext **copy) = 0;
    virtual HRESULT WINAPI GetNames(LONG flags, SAFEARRAY **names) = 0;
    virtual HRESULT WINAPI BeginEnumeration(LONG flags) = 0;
    virtual HRESULT WINAPI Next(LONG flags, BSTR *name, VARIANT *val) = 0;
    virtual HRESULT WINAPI EndEnumeration() = 0;
    virtual HRESULT WINAPI SetValue(LPCWSTR name, LONG flags, VARIANT *val) = 0;
    virtual HRESULT WINAPI GetValue(LPCWSTR name, LONG flags, VARIANT *val) = 0;
    virtual HRESULT WINAPI DeleteValue(LPCWSTR name, LONG flags) = 0;
    virtual HRESULT WINAPI DeleteAll() = 0;
};

struct IWbemObjectSink : tt::IUnknown {
    virtual HRESULT WINAPI Indicate(LONG count, IWbemClassObject **objs) = 0;
    virtual HRESULT WINAPI SetStatus(LONG flags, HRESULT hr, BSTR param, IWbemClassObject *obj) = 0;
};

struct IWbemCallResult : tt::IUnknown {
    virtual HRESULT WINAPI GetResultObject(LONG timeout, IWbemClassObject **obj) = 0;
    virtual HRESULT WINAPI GetResultString(LONG timeout, BSTR *str) = 0;
    virtual HRESULT WINAPI GetResultServices(LONG timeout, IWbemServices **svc) = 0;
    virtual HRESULT WINAPI GetCallStatus(LONG timeout, LONG *status) = 0;
};

struct IEnumWbemClassObject : tt::IUnknown {
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Next(LONG timeout, ULONG count, IWbemClassObject **objs, ULONG *returned) = 0;
    virtual HRESULT WINAPI NextAsync(ULONG count, IWbemObjectSink *sink) = 0;
    virtual HRESULT WINAPI Clone(IEnumWbemClassObject **e) = 0;
    virtual HRESULT WINAPI Skip(LONG timeout, ULONG count) = 0;
};

struct IClientSecurity : tt::IUnknown {
    virtual HRESULT WINAPI QueryBlanket(tt::IUnknown *proxy, DWORD *authn_svc, DWORD *authz_svc, WCHAR **princ, DWORD *authn_lvl, DWORD *imp_lvl, void **auth_info, DWORD *caps) = 0;
    virtual HRESULT WINAPI SetBlanket(tt::IUnknown *proxy, DWORD authn_svc, DWORD authz_svc, WCHAR *princ, DWORD authn_lvl, DWORD imp_lvl, void *auth_info, DWORD caps) = 0;
    virtual HRESULT WINAPI CopyProxy(tt::IUnknown *proxy, tt::IUnknown **copy) = 0;
};

struct IWbemServices : tt::IUnknown {
    virtual HRESULT WINAPI OpenNamespace(BSTR ns, LONG f, IWbemContext *ctx, IWbemServices **out, IWbemCallResult **res) = 0;
    virtual HRESULT WINAPI CancelAsyncCall(IWbemObjectSink *sink) = 0;
    virtual HRESULT WINAPI QueryObjectSink(LONG f, IWbemObjectSink **sink) = 0;
    virtual HRESULT WINAPI GetObject(BSTR path, LONG f, IWbemContext *ctx, IWbemClassObject **obj, IWbemCallResult **res) = 0;
    virtual HRESULT WINAPI GetObjectAsync(BSTR path, LONG f, IWbemContext *ctx, IWbemObjectSink *sink) = 0;
    virtual HRESULT WINAPI PutClass(IWbemClassObject *o, LONG f, IWbemContext *ctx, IWbemCallResult **res) = 0;
    virtual HRESULT WINAPI PutClassAsync(IWbemClassObject *o, LONG f, IWbemContext *ctx, IWbemObjectSink *sink) = 0;
    virtual HRESULT WINAPI DeleteClass(BSTR c, LONG f, IWbemContext *ctx, IWbemCallResult **res) = 0;
    virtual HRESULT WINAPI DeleteClassAsync(BSTR c, LONG f, IWbemContext *ctx, IWbemObjectSink *sink) = 0;
    virtual HRESULT WINAPI CreateClassEnum(BSTR s, LONG f, IWbemContext *ctx, IEnumWbemClassObject **e) = 0;
    virtual HRESULT WINAPI CreateClassEnumAsync(BSTR s, LONG f, IWbemContext *ctx, IWbemObjectSink *sink) = 0;
    virtual HRESULT WINAPI PutInstance(IWbemClassObject *o, LONG f, IWbemContext *ctx, IWbemCallResult **res) = 0;
    virtual HRESULT WINAPI PutInstanceAsync(IWbemClassObject *o, LONG f, IWbemContext *ctx, IWbemObjectSink *sink) = 0;
    virtual HRESULT WINAPI DeleteInstance(BSTR p, LONG f, IWbemContext *ctx, IWbemCallResult **res) = 0;
    virtual HRESULT WINAPI DeleteInstanceAsync(BSTR p, LONG f, IWbemContext *ctx, IWbemObjectSink *sink) = 0;
    virtual HRESULT WINAPI CreateInstanceEnum(BSTR c, LONG f, IWbemContext *ctx, IEnumWbemClassObject **e) = 0;
    virtual HRESULT WINAPI CreateInstanceEnumAsync(BSTR c, LONG f, IWbemContext *ctx, IWbemObjectSink *sink) = 0;
    virtual HRESULT WINAPI ExecQuery(BSTR lang, BSTR q, LONG f, IWbemContext *ctx, IEnumWbemClassObject **e) = 0;
    virtual HRESULT WINAPI ExecQueryAsync(BSTR lang, BSTR q, LONG f, IWbemContext *ctx, IWbemObjectSink *sink) = 0;
    virtual HRESULT WINAPI ExecNotificationQuery(BSTR lang, BSTR q, LONG f, IWbemContext *ctx, IEnumWbemClassObject **e) = 0;
    virtual HRESULT WINAPI ExecNotificationQueryAsync(BSTR lang, BSTR q, LONG f, IWbemContext *ctx, IWbemObjectSink *sink) = 0;
    virtual HRESULT WINAPI ExecMethod(BSTR p, BSTR m, LONG f, IWbemContext *ctx, IWbemClassObject *in, IWbemClassObject **out, IWbemCallResult **res) = 0;
    virtual HRESULT WINAPI ExecMethodAsync(BSTR p, BSTR m, LONG f, IWbemContext *ctx, IWbemClassObject *in, IWbemObjectSink *sink) = 0;
};

struct IWbemLocator : tt::IUnknown {
    virtual HRESULT WINAPI ConnectServer(BSTR res, BSTR user, BSTR pw, BSTR locale, LONG flags, BSTR auth, IWbemContext *ctx, IWbemServices **out) = 0;
};

struct IUnsecuredApartment : tt::IUnknown {
    virtual HRESULT WINAPI CreateObjectStub(tt::IUnknown *object, tt::IUnknown **stub) = 0;
};

struct IWbemUnsecuredApartment : IUnsecuredApartment {
    virtual HRESULT WINAPI CreateSinkStub(IWbemObjectSink *sink, DWORD flags, LPCWSTR reserved, IWbemObjectSink **stub) = 0;
};

struct IWbemRefresher : tt::IUnknown {
    virtual HRESULT WINAPI Refresh(LONG flags) = 0;
};

struct IWbemHiPerfEnum : tt::IUnknown {
    virtual HRESULT WINAPI AddObjects(LONG flags, ULONG count, LONG *ids, IWbemObjectAccess **objs) = 0;
    virtual HRESULT WINAPI RemoveObjects(LONG flags, ULONG count, LONG *ids) = 0;
    virtual HRESULT WINAPI GetObjects(LONG flags, ULONG count, IWbemObjectAccess **objs, ULONG *returned) = 0;
    virtual HRESULT WINAPI RemoveAll(LONG flags) = 0;
};

struct IWbemConfigureRefresher : tt::IUnknown {
    virtual HRESULT WINAPI AddObjectByPath(IWbemServices *ns, LPCWSTR path, LONG flags, IWbemContext *ctx, IWbemClassObject **out, LONG *id) = 0;
    virtual HRESULT WINAPI AddObjectByTemplate(IWbemServices *ns, IWbemClassObject *tmpl, LONG flags, IWbemContext *ctx, IWbemClassObject **out, LONG *id) = 0;
    virtual HRESULT WINAPI AddRefresher(IWbemRefresher *refresher, LONG flags, LONG *id) = 0;
    virtual HRESULT WINAPI Remove(LONG id, LONG flags) = 0;
    virtual HRESULT WINAPI AddEnum(IWbemServices *ns, LPCWSTR cls, LONG flags, IWbemContext *ctx, IWbemHiPerfEnum **out, LONG *id) = 0;
};

struct IWbemStatusCodeText : tt::IUnknown {
    virtual HRESULT WINAPI GetErrorCodeText(HRESULT res, LCID lcid, LONG flags, BSTR *text) = 0;
    virtual HRESULT WINAPI GetFacilityCodeText(HRESULT res, LCID lcid, LONG flags, BSTR *text) = 0;
};

struct IWbemPathKeyList : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(ULONG *count) = 0;
    virtual HRESULT WINAPI SetKey(LPCWSTR name, ULONG flags, ULONG cim_type, void *val) = 0;
    virtual HRESULT WINAPI SetKey2(LPCWSTR name, ULONG flags, ULONG cim_type, VARIANT *val) = 0;
    virtual HRESULT WINAPI GetKey(ULONG idx, ULONG flags, ULONG *name_len, LPWSTR name, ULONG *val_len, void *val, ULONG *cim_type) = 0;
    virtual HRESULT WINAPI GetKey2(ULONG idx, ULONG flags, ULONG *name_len, LPWSTR name, VARIANT *val, ULONG *cim_type) = 0;
    virtual HRESULT WINAPI RemoveKey(LPCWSTR name, ULONG flags) = 0;
    virtual HRESULT WINAPI RemoveAllKeys(ULONG flags) = 0;
    virtual HRESULT WINAPI MakeSingleton(BYTE set) = 0;
    virtual HRESULT WINAPI GetInfo(ULONG req, ULONGLONG *resp) = 0;
    virtual HRESULT WINAPI GetText(LONG flags, ULONG *len, LPWSTR text) = 0;
};

struct IWbemPath : tt::IUnknown {
    virtual HRESULT WINAPI SetText(ULONG mode, LPCWSTR path) = 0;
    virtual HRESULT WINAPI GetText(LONG flags, ULONG *len, LPWSTR text) = 0;
    virtual HRESULT WINAPI GetInfo(ULONG req, ULONGLONG *resp) = 0;
    virtual HRESULT WINAPI SetServer(LPCWSTR name) = 0;
    virtual HRESULT WINAPI GetServer(ULONG *len, LPWSTR name) = 0;
    virtual HRESULT WINAPI GetNamespaceCount(ULONG *count) = 0;
    virtual HRESULT WINAPI SetNamespaceAt(ULONG idx, LPCWSTR name) = 0;
    virtual HRESULT WINAPI GetNamespaceAt(ULONG idx, ULONG *len, LPWSTR name) = 0;
    virtual HRESULT WINAPI RemoveNamespaceAt(ULONG idx) = 0;
    virtual HRESULT WINAPI RemoveAllNamespaces() = 0;
    virtual HRESULT WINAPI GetScopeCount(ULONG *count) = 0;
    virtual HRESULT WINAPI SetScope(ULONG idx, LPWSTR cls) = 0;
    virtual HRESULT WINAPI SetScopeFromText(ULONG idx, LPWSTR text) = 0;
    virtual HRESULT WINAPI GetScope(ULONG idx, ULONG *cls_len, LPWSTR cls, IWbemPathKeyList **keys) = 0;
    virtual HRESULT WINAPI GetScopeAsText(ULONG idx, ULONG *len, LPWSTR text) = 0;
    virtual HRESULT WINAPI RemoveScope(ULONG idx) = 0;
    virtual HRESULT WINAPI RemoveAllScopes() = 0;
    virtual HRESULT WINAPI SetClassName(LPCWSTR name) = 0;
    virtual HRESULT WINAPI GetClassName(ULONG *len, LPWSTR name) = 0;
    virtual HRESULT WINAPI GetKeyList(IWbemPathKeyList **out) = 0;
    virtual HRESULT WINAPI CreateClassPart(LONG flags, LPCWSTR name) = 0;
    virtual HRESULT WINAPI DeleteClassPart(LONG flags) = 0;
    virtual BOOL WINAPI IsRelative(LPWSTR machine, LPWSTR ns) = 0;
    virtual BOOL WINAPI IsRelativeOrChild(LPWSTR machine, LPWSTR ns, LONG flags) = 0;
    virtual BOOL WINAPI IsLocal(LPCWSTR machine) = 0;
    virtual BOOL WINAPI IsSameClassName(LPCWSTR cls) = 0;
};

/* ------------------------------------------------------------------ shared helpers */

inline BSTR bstr(const std::u16string &s) { return tt_alloc_bstr(s); }
inline std::u16string u16(const std::string &s) { return tt_utf8_to_u16(s); }
inline std::string u8(const WCHAR *s) { return tt_u16_to_utf8(s); }
inline BSTR bstr_u8(const std::string &s) { return bstr(u16(s)); }

inline bool ieq(const std::string &a, const std::string &b) { return tt_ascii_ieq(a, b); }
inline bool ieq_u16(const std::u16string &a, const std::u16string &b) { return tt_u16_ieq(a, b); }

inline const char *cim_type_name(LONG cim)
{
    switch (cim & ~CIM_FLAG_ARRAY) {
    case CIM_SINT8:     return "sint8";
    case CIM_UINT8:     return "uint8";
    case CIM_SINT16:    return "sint16";
    case CIM_UINT16:    return "uint16";
    case CIM_SINT32:    return "sint32";
    case CIM_UINT32:    return "uint32";
    case CIM_SINT64:    return "sint64";
    case CIM_UINT64:    return "uint64";
    case CIM_REAL32:    return "real32";
    case CIM_REAL64:    return "real64";
    case CIM_BOOLEAN:   return "boolean";
    case CIM_STRING:    return "string";
    case CIM_DATETIME:  return "datetime";
    case CIM_REFERENCE: return "ref";
    case CIM_CHAR16:    return "char16";
    case CIM_OBJECT:    return "object";
    default:            return "string";
    }
}

/* SafeArray of BSTRs helper shared across IWbemClassObject, IWbemQualifierSet, IWbemContext */
inline HRESULT make_bstr_safearray(const std::vector<std::u16string> &items, SAFEARRAY **out)
{
    if (!out) return WBEM_E_INVALID_PARAMETER;
    typedef SAFEARRAY *(WINAPI *sacv_t)(USHORT, LONG, ULONG);
    typedef HRESULT (WINAPI *sape_t)(SAFEARRAY *, LONG *, void *);
    typedef HRESULT (WINAPI *sad_t)(SAFEARRAY *);
    static void *create_slot, *put_slot, *destroy_slot;
    auto create = (sacv_t)tt_cached_builtin(&create_slot, "oleaut32", "SafeArrayCreateVector");
    auto put = (sape_t)tt_cached_builtin(&put_slot, "oleaut32", "SafeArrayPutElement");
    auto destroy = (sad_t)tt_cached_builtin(&destroy_slot, "oleaut32", "SafeArrayDestroy");
    SAFEARRAY *sa = create(VT_BSTR, 0, (ULONG)items.size());
    if (!sa) return WBEM_E_OUT_OF_MEMORY;
    for (LONG i = 0; i < (LONG)items.size(); i++) {
        BSTR b = bstr(items[(size_t)i]);
        HRESULT hr = put(sa, &i, b);
        tt_SysFreeString(b);
        if (hr < 0) { destroy(sa); *out = nullptr; return hr; }
    }
    *out = sa;
    return S_OK;
}

/* Deep copy a program's VARIANT, dereferencing VT_VARIANT|VT_BYREF chains with cycle detection: every level and the BSTR
 * are probed, and each level is read once (what is checked is what is copied) */
inline HRESULT variant_copy_ind(VARIANT *dst, const VARIANT *src)
{
    if (!dst || !src || !tt_mem_readable(src, sizeof(VARIANT))) return E_INVALIDARG;
    VARIANT s;
    memcpy(&s, src, sizeof s);
    const VARIANT *slow = src;
    bool advance_slow = false;
    while (s.vt == (VT_VARIANT | VT_BYREF)) {
        const VARIANT *next = s.pvarVal;
        if (!next || next == slow || !tt_mem_readable(next, sizeof(VARIANT))) return E_INVALIDARG;
        memcpy(&s, next, sizeof s);
        if (advance_slow) {
            VARIANT sv;
            if (!tt_mem_readable(slow, sizeof(VARIANT))) return E_INVALIDARG;
            memcpy(&sv, slow, sizeof sv);
            if (sv.vt != (VT_VARIANT | VT_BYREF) || !sv.pvarVal) return E_INVALIDARG;
            slow = sv.pvarVal;
            if (next == slow) return E_INVALIDARG;
        }
        advance_slow = !advance_slow;
    }
    if ((s.vt & VT_BYREF) && !s.byref) return E_INVALIDARG;
    if ((s.vt & ~VT_BYREF) == VT_BSTR) {   /* VariantCopy reads the length before the string */
        BSTR b = s.bstrVal;
        if (s.vt & VT_BYREF) {
            if (!tt_mem_readable(s.byref, sizeof b)) return E_INVALIDARG;
            memcpy(&b, s.byref, sizeof b);
            s.vt = VT_BSTR;
            s.bstrVal = b;
        }
        if (b) {
            UINT n;
            if ((uintptr_t)b < 4 || !tt_mem_readable((const BYTE *)b - 4, 4)) return E_INVALIDARG;
            memcpy(&n, (const BYTE *)b - 4, 4);
            if (n > SIZE_MAX - sizeof(WCHAR) || !tt_mem_readable(b, (size_t)n + sizeof(WCHAR))) return E_INVALIDARG;
        }
    }
    return (s.vt & VT_BYREF) ? tt_VariantCopyInd(dst, &s) : tt_VariantCopy(dst, &s);
}

} // namespace ttwmi
