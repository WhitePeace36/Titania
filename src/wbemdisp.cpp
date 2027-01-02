/*
 * wbemdisp.dll builtin: WMI Scripting COM / IDispatch layer over wbemprox + wmiutils.
 *   - CLSID_SWbemLocator       (WbemScripting.SWbemLocator)      -> ISWbemLocator
 *   - CLSID_SWbemNamedValueSet (WbemScripting.SWbemNamedValueSet)-> ISWbemNamedValueSet
 *   - CLSID_WinMGMTS           (WINMGMTS)                        -> IParseDisplayName ("winmgmts:...")
 *
 * Every dual interface supports both direct vtable calls and late-bound IDispatch
 * (GetIDsOfNames / Invoke), including dynamic WMI property access on ISWbemObject.
 */
#include "wmi_internal.h"
#include "util/sysv_lock.h"
#include "com.h"
#include "oaidl.h"
#include "com_moniker.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/com_cold.h"
#include "util/unwind_undo.h"
#include "util/com_box.h"
#include <memory>
#include <new>
#include <pthread.h>
#include <string>
#include <unordered_map>
#include <vector>

using namespace ttwmi;

namespace ttwbemdisp {

using tt::StackGuid;

/* ------------------------------------------------------------------ GUIDs */

TT_GUID(CLSID_SWbemLocator,       0x76a64158, 0xcb41, 0x11d1, 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
TT_GUID(CLSID_SWbemNamedValueSet, 0x9aed384e, 0xce8b, 0x11d1, 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
TT_GUID(CLSID_SWbemObjectPath,    0x5791bc26, 0xce9c, 0x11d1, 0x97, 0xbf, 0x00, 0x00, 0xf8, 0x1e, 0x84, 0x9c);
TT_GUID(CLSID_WinMGMTS,           0x172bddf8, 0xceea, 0x11d1, 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);

TT_GUID(IID_IDispatch_,           0x00020400, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ITypeInfo_,           0x00020401, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumVARIANT_,        0x00020404, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IObjectSafety_,       0xcb5bdc81, 0x93c1, 0x11cf, 0x8f, 0x20, 0x00, 0x80, 0x5f, 0x2c, 0xd0, 0x64);

TT_GUID(IID_ISWbemEventSource,    0x27d54d92, 0x0ebe, 0x11d2, 0x8b, 0x22, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
TT_GUID(IID_ISWbemLocator,        0x76a6415b, 0xcb41, 0x11d1, 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
TT_GUID(IID_ISWbemMethod,         0x422e8e90, 0xd955, 0x11d1, 0x8b, 0x09, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
TT_GUID(IID_ISWbemMethodSet,      0xc93ba292, 0xd955, 0x11d1, 0x8b, 0x09, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
TT_GUID(IID_ISWbemNamedValue,     0x76a64164, 0xcb41, 0x11d1, 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
TT_GUID(IID_ISWbemNamedValueSet,  0xcf2376ea, 0xce8c, 0x11d1, 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
TT_GUID(IID_ISWbemObject,         0x76a6415a, 0xcb41, 0x11d1, 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
TT_GUID(IID_ISWbemObjectPath,     0x5791bc27, 0xce9c, 0x11d1, 0x97, 0xbf, 0x00, 0x00, 0xf8, 0x1e, 0x84, 0x9c);
TT_GUID(IID_ISWbemObjectSet,      0x76a6415f, 0xcb41, 0x11d1, 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
TT_GUID(IID_ISWbemPrivilege,      0x26ee67bd, 0x5804, 0x11d2, 0x8b, 0x4a, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
TT_GUID(IID_ISWbemPrivilegeSet,   0x26ee67bf, 0x5804, 0x11d2, 0x8b, 0x4a, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
TT_GUID(IID_ISWbemProperty,       0x1a388f98, 0xd4ba, 0x11d1, 0x8b, 0x09, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
TT_GUID(IID_ISWbemPropertySet,    0xdea0a7b2, 0xd4ba, 0x11d1, 0x8b, 0x09, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
TT_GUID(IID_ISWbemQualifier,      0x79b05932, 0xd3b7, 0x11d1, 0x8b, 0x06, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
TT_GUID(IID_ISWbemQualifierSet,   0x9b16ed16, 0xd3df, 0x11d1, 0x8b, 0x08, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
TT_GUID(IID_ISWbemSecurity,       0xb54d66e6, 0x2287, 0x11d2, 0x8b, 0x33, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
TT_GUID(IID_ISWbemServices,       0x76a6415c, 0xcb41, 0x11d1, 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);

constexpr DISPID DISPID_VALUE_       = 0;
constexpr DISPID DISPID_UNKNOWN_     = -1;
constexpr DISPID DISPID_PROPERTYPUT_ = -3;
constexpr DISPID DISPID_NEWENUM_     = -4;
constexpr WORD DISPATCH_METHOD_      = 1;
constexpr WORD DISPATCH_PROPERTYGET_ = 2;
constexpr WORD DISPATCH_PROPERTYPUT_ = 4;
constexpr WORD DISPATCH_PROPERTYPUTREF_ = 8;
constexpr HRESULT DISP_E_BADPARAMCOUNT_   = (HRESULT)0x8002000e;
constexpr HRESULT DISP_E_PARAMNOTFOUND_   = (HRESULT)0x80020004;
constexpr HRESULT DISP_E_BADINDEX_        = (HRESULT)0x8002000b;
constexpr HRESULT TYPE_E_ELEMENTNOTFOUND_ = (HRESULT)0x8002802b;
constexpr HRESULT TYPE_E_LIBNOTREGISTERED_= (HRESULT)0x8002801d;
constexpr HRESULT TYPE_E_BADMODULEKIND_   = (HRESULT)0x800288bd;
constexpr HRESULT WBEM_S_TIMEDOUT_        = (HRESULT)0x00040004;

/* ------------------------------------------------------------------ dual interfaces (exact wbemdisp.idl vtable order) */

struct ISWbemSecurity;
struct IObjectSafety_ : tt::IUnknown {
    virtual HRESULT WINAPI GetInterfaceSafetyOptions(const GUID &riid, DWORD *supported, DWORD *enabled) = 0;
    virtual HRESULT WINAPI SetInterfaceSafetyOptions(const GUID &riid, DWORD mask, DWORD enabled) = 0;
};
struct ISWbemPrivilegeSet;
struct ISWbemPrivilege;
struct ISWbemNamedValueSet;
struct ISWbemNamedValue;
struct ISWbemQualifierSet;
struct ISWbemQualifier;
struct ISWbemPropertySet;
struct ISWbemProperty;
struct ISWbemMethodSet;
struct ISWbemMethod;
struct ISWbemObjectPath;
struct ISWbemObject;
struct ISWbemObjectSet;
struct ISWbemEventSource;
struct ISWbemServices;
struct ISWbemLocator;

struct IEnumVARIANT_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, VARIANT *rgvar, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumVARIANT_ **ppenum) = 0;
};

struct ISWbemPrivilege : IDispatch {
    virtual HRESULT WINAPI get_IsEnabled(VARIANT_BOOL *enabled) = 0;
    virtual HRESULT WINAPI put_IsEnabled(VARIANT_BOOL enabled) = 0;
    virtual HRESULT WINAPI get_Name(BSTR *name) = 0;
    virtual HRESULT WINAPI get_DisplayName(BSTR *name) = 0;
    virtual HRESULT WINAPI get_Identifier(LONG *priv) = 0;
};

struct ISWbemPrivilegeSet : IDispatch {
    virtual HRESULT WINAPI get__NewEnum(tt::IUnknown **unk) = 0;
    virtual HRESULT WINAPI Item(LONG priv, ISWbemPrivilege **out) = 0;
    virtual HRESULT WINAPI get_Count(LONG *count) = 0;
    virtual HRESULT WINAPI Add(LONG priv, VARIANT_BOOL enabled, ISWbemPrivilege **out) = 0;
    virtual HRESULT WINAPI Remove(LONG priv) = 0;
    virtual HRESULT WINAPI DeleteAll() = 0;
    virtual HRESULT WINAPI AddAsString(BSTR priv_str, VARIANT_BOOL enabled, ISWbemPrivilege **out) = 0;
};

struct ISWbemEventSource : IDispatch {
    virtual HRESULT WINAPI NextEvent(LONG timeout_ms, ISWbemObject **obj) = 0;
    virtual HRESULT WINAPI get_Security_(ISWbemSecurity **sec) = 0;
};

struct ISWbemSecurity : IDispatch {
    virtual HRESULT WINAPI get_ImpersonationLevel(LONG *level) = 0;
    virtual HRESULT WINAPI put_ImpersonationLevel(LONG level) = 0;
    virtual HRESULT WINAPI get_AuthenticationLevel(LONG *level) = 0;
    virtual HRESULT WINAPI put_AuthenticationLevel(LONG level) = 0;
    virtual HRESULT WINAPI get_Privileges(ISWbemPrivilegeSet **privs) = 0;
};

struct ISWbemNamedValue : IDispatch {
    virtual HRESULT WINAPI get_Value(VARIANT *val) = 0;
    virtual HRESULT WINAPI put_Value(VARIANT *val) = 0;
    virtual HRESULT WINAPI get_Name(BSTR *name) = 0;
};

struct ISWbemNamedValueSet : IDispatch {
    virtual HRESULT WINAPI get__NewEnum(tt::IUnknown **unk) = 0;
    virtual HRESULT WINAPI Item(BSTR name, LONG flags, ISWbemNamedValue **val) = 0;
    virtual HRESULT WINAPI get_Count(LONG *count) = 0;
    virtual HRESULT WINAPI Add(BSTR name, VARIANT *val, LONG flags, ISWbemNamedValue **out) = 0;
    virtual HRESULT WINAPI Remove(BSTR name, LONG flags) = 0;
    virtual HRESULT WINAPI Clone(ISWbemNamedValueSet **out) = 0;
    virtual HRESULT WINAPI DeleteAll() = 0;
};

struct ISWbemQualifier : IDispatch {
    virtual HRESULT WINAPI get_Value(VARIANT *val) = 0;
    virtual HRESULT WINAPI put_Value(VARIANT *val) = 0;
    virtual HRESULT WINAPI get_Name(BSTR *name) = 0;
    virtual HRESULT WINAPI get_IsLocal(VARIANT_BOOL *is_local) = 0;
    virtual HRESULT WINAPI get_PropagatesToSubclass(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI put_PropagatesToSubclass(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_PropagatesToInstance(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI put_PropagatesToInstance(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_IsOverridable(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI put_IsOverridable(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_IsAmended(VARIANT_BOOL *v) = 0;
};

struct ISWbemQualifierSet : IDispatch {
    virtual HRESULT WINAPI get__NewEnum(tt::IUnknown **unk) = 0;
    virtual HRESULT WINAPI Item(BSTR name, LONG flags, ISWbemQualifier **q) = 0;
    virtual HRESULT WINAPI get_Count(LONG *count) = 0;
    virtual HRESULT WINAPI Add(BSTR name, VARIANT *val, VARIANT_BOOL to_sub, VARIANT_BOOL to_inst, VARIANT_BOOL overridable, LONG flags, ISWbemQualifier **out) = 0;
    virtual HRESULT WINAPI Remove(BSTR name, LONG flags) = 0;
};

struct ISWbemProperty : IDispatch {
    virtual HRESULT WINAPI get_Value(VARIANT *val) = 0;
    virtual HRESULT WINAPI put_Value(VARIANT *val) = 0;
    virtual HRESULT WINAPI get_Name(BSTR *name) = 0;
    virtual HRESULT WINAPI get_IsLocal(VARIANT_BOOL *is_local) = 0;
    virtual HRESULT WINAPI get_Origin(BSTR *origin) = 0;
    virtual HRESULT WINAPI get_CIMType(LONG *cim) = 0;
    virtual HRESULT WINAPI get_Qualifiers_(ISWbemQualifierSet **quals) = 0;
    virtual HRESULT WINAPI get_IsArray(VARIANT_BOOL *is_array) = 0;
};

struct ISWbemPropertySet : IDispatch {
    virtual HRESULT WINAPI get__NewEnum(tt::IUnknown **unk) = 0;
    virtual HRESULT WINAPI Item(BSTR name, LONG flags, ISWbemProperty **prop) = 0;
    virtual HRESULT WINAPI get_Count(LONG *count) = 0;
    virtual HRESULT WINAPI Add(BSTR name, LONG cim, VARIANT_BOOL is_array, LONG flags, ISWbemProperty **prop) = 0;
    virtual HRESULT WINAPI Remove(BSTR name, LONG flags) = 0;
};

struct ISWbemMethod : IDispatch {
    virtual HRESULT WINAPI get_Name(BSTR *name) = 0;
    virtual HRESULT WINAPI get_Origin(BSTR *origin) = 0;
    virtual HRESULT WINAPI get_InParameters(ISWbemObject **in_params) = 0;
    virtual HRESULT WINAPI get_OutParameters(ISWbemObject **out_params) = 0;
    virtual HRESULT WINAPI get_Qualifiers_(ISWbemQualifierSet **quals) = 0;
};

struct ISWbemMethodSet : IDispatch {
    virtual HRESULT WINAPI get__NewEnum(tt::IUnknown **unk) = 0;
    virtual HRESULT WINAPI Item(BSTR name, LONG flags, ISWbemMethod **method) = 0;
    virtual HRESULT WINAPI get_Count(LONG *count) = 0;
};

struct ISWbemObjectPath : IDispatch {
    virtual HRESULT WINAPI get_Path(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Path(BSTR v) = 0;
    virtual HRESULT WINAPI get_RelPath(BSTR *v) = 0;
    virtual HRESULT WINAPI put_RelPath(BSTR v) = 0;
    virtual HRESULT WINAPI get_Server(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Server(BSTR v) = 0;
    virtual HRESULT WINAPI get_Namespace(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Namespace(BSTR v) = 0;
    virtual HRESULT WINAPI get_ParentNamespace(BSTR *v) = 0;
    virtual HRESULT WINAPI get_DisplayName(BSTR *v) = 0;
    virtual HRESULT WINAPI put_DisplayName(BSTR v) = 0;
    virtual HRESULT WINAPI get_Class(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Class(BSTR v) = 0;
    virtual HRESULT WINAPI get_IsClass(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI SetAsClass() = 0;
    virtual HRESULT WINAPI get_IsSingleton(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI SetAsSingleton() = 0;
    virtual HRESULT WINAPI get_Keys(ISWbemNamedValueSet **keys) = 0;
    virtual HRESULT WINAPI get_Security_(ISWbemSecurity **sec) = 0;
    virtual HRESULT WINAPI get_Locale(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Locale(BSTR v) = 0;
    virtual HRESULT WINAPI get_Authority(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Authority(BSTR v) = 0;
};

struct ISWbemObject : IDispatch {
    virtual HRESULT WINAPI Put_(LONG flags, IDispatch *nvs, ISWbemObjectPath **path) = 0;
    virtual HRESULT WINAPI PutAsync_(IDispatch *sink, LONG flags, IDispatch *nvs, IDispatch *ctx) = 0;
    virtual HRESULT WINAPI Delete_(LONG flags, IDispatch *nvs) = 0;
    virtual HRESULT WINAPI DeleteAsync_(IDispatch *sink, LONG flags, IDispatch *nvs, IDispatch *ctx) = 0;
    virtual HRESULT WINAPI Instances_(LONG flags, IDispatch *nvs, ISWbemObjectSet **set) = 0;
    virtual HRESULT WINAPI InstancesAsync_(IDispatch *sink, LONG flags, IDispatch *nvs, IDispatch *ctx) = 0;
    virtual HRESULT WINAPI Subclasses_(LONG flags, IDispatch *nvs, ISWbemObjectSet **set) = 0;
    virtual HRESULT WINAPI SubclassesAsync_(IDispatch *sink, LONG flags, IDispatch *nvs, IDispatch *ctx) = 0;
    virtual HRESULT WINAPI Associators_(BSTR a, BSTR rc, BSTR rr, BSTR r, VARIANT_BOOL co, VARIANT_BOOL so, BSTR raq, BSTR rq, LONG flags, IDispatch *nvs, ISWbemObjectSet **set) = 0;
    virtual HRESULT WINAPI AssociatorsAsync_(IDispatch *sink, BSTR a, BSTR rc, BSTR rr, BSTR r, VARIANT_BOOL co, VARIANT_BOOL so, BSTR raq, BSTR rq, LONG flags, IDispatch *nvs, IDispatch *ctx) = 0;
    virtual HRESULT WINAPI References_(BSTR rc, BSTR r, VARIANT_BOOL co, VARIANT_BOOL so, BSTR rq, LONG flags, IDispatch *nvs, ISWbemObjectSet **set) = 0;
    virtual HRESULT WINAPI ReferencesAsync_(IDispatch *sink, BSTR rc, BSTR r, VARIANT_BOOL co, VARIANT_BOOL so, BSTR rq, LONG flags, IDispatch *nvs, IDispatch *ctx) = 0;
    virtual HRESULT WINAPI ExecMethod_(BSTR method, IDispatch *in, LONG flags, IDispatch *nvs, ISWbemObject **out) = 0;
    virtual HRESULT WINAPI ExecMethodAsync_(IDispatch *sink, BSTR method, IDispatch *in, LONG flags, IDispatch *nvs, IDispatch *ctx) = 0;
    virtual HRESULT WINAPI Clone_(ISWbemObject **out) = 0;
    virtual HRESULT WINAPI GetObjectText_(LONG flags, BSTR *text) = 0;
    virtual HRESULT WINAPI SpawnDerivedClass_(LONG flags, ISWbemObject **out) = 0;
    virtual HRESULT WINAPI SpawnInstance_(LONG flags, ISWbemObject **out) = 0;
    virtual HRESULT WINAPI CompareTo_(IDispatch *other, LONG flags, VARIANT_BOOL *res) = 0;
    virtual HRESULT WINAPI get_Qualifiers_(ISWbemQualifierSet **q) = 0;
    virtual HRESULT WINAPI get_Properties_(ISWbemPropertySet **p) = 0;
    virtual HRESULT WINAPI get_Methods_(ISWbemMethodSet **m) = 0;
    virtual HRESULT WINAPI get_Derivation_(VARIANT *arr) = 0;
    virtual HRESULT WINAPI get_Path_(ISWbemObjectPath **path) = 0;
    virtual HRESULT WINAPI get_Security_(ISWbemSecurity **sec) = 0;
};

struct ISWbemObjectSet : IDispatch {
    virtual HRESULT WINAPI get__NewEnum(tt::IUnknown **unk) = 0;
    virtual HRESULT WINAPI Item(BSTR path, LONG flags, ISWbemObject **obj) = 0;
    virtual HRESULT WINAPI get_Count(LONG *count) = 0;
    virtual HRESULT WINAPI get_Security_(ISWbemSecurity **sec) = 0;
    virtual HRESULT WINAPI ItemIndex(LONG idx, ISWbemObject **obj) = 0;
};

struct ISWbemServices : IDispatch {
    virtual HRESULT WINAPI Get(BSTR path, LONG flags, IDispatch *nvs, ISWbemObject **obj) = 0;
    virtual HRESULT WINAPI GetAsync(IDispatch *sink, BSTR path, LONG flags, IDispatch *nvs, IDispatch *ctx) = 0;
    virtual HRESULT WINAPI Delete(BSTR path, LONG flags, IDispatch *nvs) = 0;
    virtual HRESULT WINAPI DeleteAsync(IDispatch *sink, BSTR path, LONG flags, IDispatch *nvs, IDispatch *ctx) = 0;
    virtual HRESULT WINAPI InstancesOf(BSTR cls, LONG flags, IDispatch *nvs, ISWbemObjectSet **set) = 0;
    virtual HRESULT WINAPI InstancesOfAsync(IDispatch *sink, BSTR cls, LONG flags, IDispatch *nvs, IDispatch *ctx) = 0;
    virtual HRESULT WINAPI SubclassesOf(BSTR sup, LONG flags, IDispatch *nvs, ISWbemObjectSet **set) = 0;
    virtual HRESULT WINAPI SubclassesOfAsync(IDispatch *sink, BSTR sup, LONG flags, IDispatch *nvs, IDispatch *ctx) = 0;
    virtual HRESULT WINAPI ExecQuery(BSTR query, BSTR lang, LONG flags, IDispatch *nvs, ISWbemObjectSet **set) = 0;
    virtual HRESULT WINAPI ExecQueryAsync(IDispatch *sink, BSTR query, BSTR lang, LONG flags, IDispatch *nvs, IDispatch *ctx) = 0;
    virtual HRESULT WINAPI AssociatorsOf(BSTR p, BSTR a, BSTR rc, BSTR rr, BSTR r, VARIANT_BOOL co, VARIANT_BOOL so, BSTR raq, BSTR rq, LONG flags, IDispatch *nvs, ISWbemObjectSet **set) = 0;
    virtual HRESULT WINAPI AssociatorsOfAsync(IDispatch *sink, BSTR p, BSTR a, BSTR rc, BSTR rr, BSTR r, VARIANT_BOOL co, VARIANT_BOOL so, BSTR raq, BSTR rq, LONG flags, IDispatch *nvs, IDispatch *ctx) = 0;
    virtual HRESULT WINAPI ReferencesTo(BSTR p, BSTR rc, BSTR r, VARIANT_BOOL co, VARIANT_BOOL so, BSTR rq, LONG flags, IDispatch *nvs, ISWbemObjectSet **set) = 0;
    virtual HRESULT WINAPI ReferencesToAsync(IDispatch *sink, BSTR p, BSTR rc, BSTR r, VARIANT_BOOL co, VARIANT_BOOL so, BSTR rq, LONG flags, IDispatch *nvs, IDispatch *ctx) = 0;
    virtual HRESULT WINAPI ExecNotificationQuery(BSTR q, BSTR lang, LONG flags, IDispatch *nvs, ISWbemEventSource **es) = 0;
    virtual HRESULT WINAPI ExecNotificationQueryAsync(IDispatch *sink, BSTR q, BSTR lang, LONG flags, IDispatch *nvs, IDispatch *ctx) = 0;
    virtual HRESULT WINAPI ExecMethod(BSTR p, BSTR m, IDispatch *in, LONG flags, IDispatch *nvs, ISWbemObject **out) = 0;
    virtual HRESULT WINAPI ExecMethodAsync(IDispatch *sink, BSTR p, BSTR m, IDispatch *in, LONG flags, IDispatch *nvs, IDispatch *ctx) = 0;
    virtual HRESULT WINAPI get_Security_(ISWbemSecurity **sec) = 0;
};

struct ISWbemLocator : IDispatch {
    virtual HRESULT WINAPI ConnectServer(BSTR server, BSTR ns, BSTR user, BSTR pw, BSTR locale, BSTR auth, LONG flags, IDispatch *nvs, ISWbemServices **svc) = 0;
    virtual HRESULT WINAPI get_Security_(ISWbemSecurity **sec) = 0;
};

} // namespace ttwbemdisp

using namespace ttwbemdisp;

namespace {

/* ------------------------------------------------------------------ IDispatch helpers */

struct disp_entry { const char *name; DISPID id; };
static bool probe_bstr_copy(BSTR b, std::u16string *out);

template <class T> static bool wb_poke(T *dst, const T &v) { return dst && tt_probe_poke_copy(dst, &v, sizeof v); }
template <class T> static HRESULT wb_poke_com(T **dst, T *obj, HRESULT bad = E_POINTER)
{
    if (!obj) return E_OUTOFMEMORY;
    if (!dst || !tt_probe_poke_copy(dst, &obj, sizeof obj)) { obj->Release(); return bad; }
    return S_OK;
}
static HRESULT wb_poke_bstr(BSTR *dst, BSTR b, HRESULT bad = E_POINTER)
{
    if (!b) return E_OUTOFMEMORY;
    if (!dst || !tt_probe_poke_copy(dst, &b, sizeof b)) { tt_SysFreeString(b); return bad; }
    return S_OK;
}

static WINAPI HRESULT lookup_dispid(const disp_entry *tab, size_t n, WCHAR **names, UINT count, DISPID *ids)
{
    if (!names || !count || !ids) return E_INVALIDARG;
    if (!tt_probe_read_array(names, count, sizeof(WCHAR *)) || !tt_probe_write_array(ids, count, sizeof(DISPID)))
        return E_POINTER;
    DISPID unk = DISPID_UNKNOWN_;
    for (UINT i = 0; i < count; i++) if (!wb_poke(&ids[i], unk)) return E_POINTER;
    WCHAR *n0 = nullptr;
    if (!tt_probe_peek_copy(&n0, &names[0], sizeof n0)) return E_POINTER;
    if (!n0) return DISP_E_UNKNOWNNAME;
    std::u16string nm16;
    if (!probe_bstr_copy(n0, &nm16)) return E_POINTER;
    std::string nm = u8((LPCWSTR)nm16.c_str());
    for (size_t i = 0; i < n; i++) {
        if (ieq(nm, tab[i].name)) {
            if (!wb_poke(&ids[0], tab[i].id)) return E_POINTER;
            return count == 1 ? S_OK : DISP_E_UNKNOWNNAME;
        }
    }
    return DISP_E_UNKNOWNNAME;
}

class SWbemTypeInfo final : public tt::Com<SWbemTypeInfo, ITypeInfo> {
    GUID iid_;
    const char *iface_name_;
    const disp_entry *tab_;
    size_t count_;

    static BSTR bstr_ascii(const char *s)
    {
        if (!s) return tt_SysAllocString((const WCHAR *)u"");
        size_t len = strlen(s);
        BSTR b = tt_alloc_bstr(nullptr, len);
        if (!b) return nullptr;
        for (size_t i = 0; i < len; i++) b[i] = (WCHAR)(unsigned char)s[i];
        return b;
    }
public:
    SWbemTypeInfo(const GUID &iid, const char *iface_name, const disp_entry *tab, size_t n)
        : iid_(iid), iface_name_(iface_name), tab_(tab), count_(n) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ITypeInfo_ }); }
    HRESULT WINAPI GetTypeAttr(TYPEATTR **ppTypeAttr) override
    {
        if (!wb_poke(ppTypeAttr, (TYPEATTR *)nullptr)) return E_POINTER;
        auto *ta = (TYPEATTR *)tt_heap_alloc(sizeof(TYPEATTR), true);
        if (!ta) return E_OUTOFMEMORY;
        ta->guid = iid_;
        ta->typekind = 4; /* TKIND_DISPATCH */
        ta->cFuncs = (WORD)count_;
        ta->cVars = 0;
        ta->cImplTypes = 0;
        ta->cbSizeVft = (WORD)(7 * sizeof(void *));
        ta->cbAlignment = (WORD)sizeof(void *);
        ta->wTypeFlags = 0x0040 | 0x1000; /* TYPEFLAG_FDUAL | TYPEFLAG_FDISPATCHABLE */
        if (!wb_poke(ppTypeAttr, ta)) { tt_heap_free(ta); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetTypeComp(ITypeComp **p) override
    {
        if (!wb_poke(p, (ITypeComp *)nullptr)) return E_POINTER;
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetFuncDesc(UINT idx, FUNCDESC **p) override
    {
        if (!wb_poke(p, (FUNCDESC *)nullptr)) return E_POINTER;
        if (idx >= count_) return TYPE_E_ELEMENTNOTFOUND_;
        auto *fd = (FUNCDESC *)tt_heap_alloc(sizeof(FUNCDESC), true);
        if (!fd) return E_OUTOFMEMORY;
        fd->memid = tab_[idx].id;
        fd->funckind = 4; /* FUNC_DISPATCH */
        fd->invkind = 1;  /* INVOKE_FUNC */
        fd->callconv = 4; /* CC_STDCALL */
        fd->elemdescFunc.tdesc.vt = VT_VARIANT;
        if (!wb_poke(p, fd)) { tt_heap_free(fd); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetVarDesc(UINT, VARDESC **p) override
    {
        if (!wb_poke(p, (VARDESC *)nullptr)) return E_POINTER;
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetNames(MEMBERID memid, BSTR *rgBstrNames, UINT cMaxNames, UINT *pcNames) override
    {
        if (!wb_poke(pcNames, (UINT)0)) return E_POINTER;
        if (cMaxNames && (!rgBstrNames || !tt_probe_write_array(rgBstrNames, cMaxNames, sizeof(BSTR)))) return E_POINTER;
        for (size_t i = 0; i < count_; i++) {
            if (tab_[i].id == memid) {
                if (cMaxNames > 0) {
                    BSTR b = bstr_ascii(tab_[i].name);
                    HRESULT hr = wb_poke_bstr(&rgBstrNames[0], b);
                    if (hr < 0) return hr;
                    if (!wb_poke(pcNames, (UINT)1)) {
                        wb_poke(&rgBstrNames[0], (BSTR)nullptr);
                        tt_SysFreeString(b);
                        return E_POINTER;
                    }
                }
                return S_OK;
            }
        }
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetRefTypeOfImplType(UINT, HREFTYPE *p) override
    {
        if (!wb_poke(p, (HREFTYPE)0)) return E_POINTER;
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetImplTypeFlags(UINT, INT *p) override
    {
        if (!wb_poke(p, (INT)0)) return E_POINTER;
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetIDsOfNames(WCHAR **names, UINT count, MEMBERID *ids) override
    {
        if (!names || !count || !ids) return E_INVALIDARG;
        if (!tt_probe_read_array(names, count, sizeof(WCHAR *)) || !tt_probe_write_array(ids, count, sizeof(MEMBERID)))
            return E_POINTER;
        return lookup_dispid(tab_, count_, names, count, ids);
    }
    HRESULT WINAPI Invoke(void *pvInst, MEMBERID memid, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        if (!pvInst || !tt_probe_com_iface(pvInst, 7, true)) return E_INVALIDARG;
        static const GUID kGuidNull = {};
        StackGuid sg(kGuidNull);
        if (!sg) return E_OUTOFMEMORY;
        tt::AppCall app;
        return ((IDispatch *)pvInst)->Invoke(memid, sg, 0, flags, dp, res, ei, argerr);
    }
    HRESULT WINAPI GetDocumentation(MEMBERID memid, BSTR *pName, BSTR *pDoc, DWORD *pHelpCtx, BSTR *pHelpFile) override
    {
        if (pName && !wb_poke(pName, (BSTR)nullptr)) return E_POINTER;
        if (pDoc && !wb_poke(pDoc, (BSTR)nullptr)) return E_POINTER;
        if (pHelpCtx && !wb_poke(pHelpCtx, (DWORD)0)) return E_POINTER;
        if (pHelpFile && !wb_poke(pHelpFile, (BSTR)nullptr)) return E_POINTER;
        if (memid == -1 /* MEMBERID_NIL */) {
            if (pName) return wb_poke_bstr(pName, bstr_ascii(iface_name_));
            return S_OK;
        }
        for (size_t i = 0; i < count_; i++) {
            if (tab_[i].id == memid) {
                if (pName) return wb_poke_bstr(pName, bstr_ascii(tab_[i].name));
                return S_OK;
            }
        }
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetDllEntry(MEMBERID, int, BSTR *a, BSTR *b, WORD *c) override
    {
        if (a && !wb_poke(a, (BSTR)nullptr)) return E_POINTER;
        if (b && !wb_poke(b, (BSTR)nullptr)) return E_POINTER;
        if (c && !wb_poke(c, (WORD)0)) return E_POINTER;
        return TYPE_E_BADMODULEKIND_;
    }
    HRESULT WINAPI GetRefTypeInfo(HREFTYPE, ITypeInfo **p) override
    {
        if (!wb_poke(p, (ITypeInfo *)nullptr)) return E_POINTER;
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI AddressOfMember(MEMBERID, int, void **p) override
    {
        if (!wb_poke(p, (void *)nullptr)) return E_POINTER;
        return TYPE_E_BADMODULEKIND_;
    }
    HRESULT WINAPI CreateInstance(tt::IUnknown *, const GUID &, void **p) override
    {
        if (!wb_poke(p, (void *)nullptr)) return E_POINTER;
        return TYPE_E_BADMODULEKIND_;
    }
    HRESULT WINAPI GetMops(MEMBERID memid, BSTR *p) override
    {
        if (!wb_poke(p, (BSTR)nullptr)) return E_POINTER;
        if (memid == -1) return S_OK;
        for (size_t i = 0; i < count_; i++) {
            if (tab_[i].id == memid) return S_OK;
        }
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetContainingTypeLib(ITypeLib **p, UINT *idx) override
    {
        if (p && !wb_poke(p, (ITypeLib *)nullptr)) return E_POINTER;
        if (idx && !wb_poke(idx, (UINT)0)) return E_POINTER;
        return TYPE_E_LIBNOTREGISTERED_;
    }
    void WINAPI ReleaseTypeAttr(TYPEATTR *p) override { if (p) tt_heap_free(p); }
    void WINAPI ReleaseFuncDesc(FUNCDESC *p) override { if (p) tt_heap_free(p); }
    void WINAPI ReleaseVarDesc(VARDESC *p) override { if (p) tt_heap_free(p); }
};

static WINAPI HRESULT make_wbem_typeinfo(UINT iTInfo, const GUID &iid, const char *name, const disp_entry *tab, size_t n, ITypeInfo **ti)
{
    if (!wb_poke(ti, (ITypeInfo *)nullptr)) return E_POINTER;
    if (iTInfo != 0) return DISP_E_BADINDEX_;
    auto *t = new (std::nothrow) SWbemTypeInfo(iid, name, tab, n);
    return wb_poke_com(ti, static_cast<ITypeInfo *>(t));
}

struct DispSnap {
    static constexpr UINT kMaxPos = 14;
    UINT cArgs = 0;
    VARIANT pos[kMaxPos];   /* positional args 0..min(cArgs, kMaxPos)-1, reversed from rgvarg */
    VARIANT arg0;           /* rgvarg[0], for disp_put_arg */
    bool init(const DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *argerr, HRESULT *hr_out)
    {
        if ((res && !tt_probe_write_obj(res)) || (ei && !tt_probe_write_obj(ei)) ||
            (argerr && !tt_probe_write_obj(argerr))) {
            *hr_out = E_POINTER;
            return false;
        }
        if (!p) return true;
        DISPPARAMS dp = {};
        if (!tt_peek_copy(&dp, p, sizeof dp)) { *hr_out = E_INVALIDARG; return false; }
        if (dp.cNamedArgs > dp.cArgs ||
            !tt_probe_read_array(dp.rgdispidNamedArgs, dp.cNamedArgs, sizeof(DISPID))) {
            *hr_out = E_INVALIDARG;
            return false;
        }
        if (!dp.cArgs) return true;
        if (!dp.rgvarg || !tt_probe_read_array(dp.rgvarg, dp.cArgs, sizeof(VARIANT))) {
            *hr_out = E_INVALIDARG;
            return false;
        }
        if (!tt_peek_copy(&arg0, &dp.rgvarg[0], sizeof(VARIANT))) { *hr_out = E_INVALIDARG; return false; }
        UINT n = dp.cArgs < kMaxPos ? dp.cArgs : kMaxPos;
        for (UINT i = 0; i < n; i++) {
            if (!tt_peek_copy(&pos[i], &dp.rgvarg[dp.cArgs - 1 - i], sizeof(VARIANT))) {
                *hr_out = E_INVALIDARG;
                return false;
            }
        }
        cArgs = dp.cArgs;
        return true;
    }
};

static bool disp_arg(const DispSnap &s, UINT idx, VARIANT *out)
{
    if (idx >= s.cArgs || idx >= DispSnap::kMaxPos) return false;
    VARIANT cur = s.pos[idx];
    for (int d = 0;; d++) {   /* every level of the program's by-ref chain is snapshotted once */
        if (cur.vt != (VT_VARIANT | VT_BYREF)) break;
        if (d == 8 || !cur.pvarVal || !tt_peek_copy(&cur, cur.pvarVal, sizeof(VARIANT))) return false;
    }
    if ((cur.vt & VT_BYREF) && !cur.byref) return false;
    if (cur.vt == VT_ERROR && (HRESULT)cur.scode == DISP_E_PARAMNOTFOUND_) return false;
    if (cur.vt == VT_EMPTY) return false;
    *out = cur;
    return true;
}

static HRESULT disp_put_arg(const DispSnap &s, VARIANT *out)
{
    if (s.cArgs < 1) return DISP_E_BADPARAMCOUNT_;
    return variant_copy_ind(out, &s.arg0);
}

struct BstrGuard {
    BSTR b = nullptr;
    tt::UnwindUndo u_;
    static void drop(void *p) { if (p) tt_SysFreeString(static_cast<BSTR>(p)); }
    __attribute__((always_inline)) explicit BstrGuard(BSTR s = nullptr) : b(s), u_(s, drop) {}
    __attribute__((always_inline)) ~BstrGuard() { u_.end(); if (b) tt_SysFreeString(b); }
    void reset(BSTR s = nullptr) { BSTR old = b; b = s; u_.held(s); if (old) tt_SysFreeString(old); }
    BSTR detach() { BSTR r = b; b = nullptr; u_.held(nullptr); return r; }
    BstrGuard(const BstrGuard &) = delete;
    BstrGuard &operator=(const BstrGuard &) = delete;
};

template <class T>
struct OwnComGuard {
    T *p = nullptr;
    tt::UnwindUndo u_;
    static void drop(void *x) { if (x && !tt_unwind_ending) tt::com_release_safe(static_cast<T *>(x)); }
    __attribute__((always_inline)) explicit OwnComGuard(T *v = nullptr) : p(v), u_(v, drop) {}
    __attribute__((always_inline)) ~OwnComGuard()
    {
        u_.back();
        u_.end();
        T *old = p;
        p = nullptr;
        if (old && !tt_unwind_ending) tt::com_release_safe(old);
    }
    void reset(T *v = nullptr)
    {
        T *old = p;
        p = v;
        u_.held(v);
        if (old && !tt_unwind_ending) tt::com_release_safe(old);
    }
    T *detach() { T *r = p; p = nullptr; u_.held(nullptr); return r; }
    OwnComGuard(const OwnComGuard &) = delete;
    OwnComGuard &operator=(const OwnComGuard &) = delete;
};

struct BoxVar {
    VARIANT *v = nullptr;
    tt::UnwindUndo u_;
    static void drop(void *p)
    {
        if (!p) return;
        auto *vp = static_cast<VARIANT *>(p);
        VARIANT tmp = *vp;
        delete vp;
        if (!tt_unwind_ending) tt_VariantClear(&tmp);
    }
    __attribute__((always_inline)) BoxVar() : u_(nullptr, drop)
    {
        v = new (std::nothrow) VARIANT;
        if (v) { tt_VariantInit(v); u_.held(v); }
    }
    __attribute__((always_inline)) ~BoxVar()
    {
        u_.back();
        u_.end();
        if (v) {
            VARIANT tmp = *v;
            delete v;
            v = nullptr;
            if (!tt_unwind_ending) tt_VariantClear(&tmp);
        }
    }
    BoxVar(const BoxVar &) = delete;
    BoxVar &operator=(const BoxVar &) = delete;
};

static bool disp_arg_bstr(const DispSnap &s, UINT idx, BSTR *out, bool *owned)
{
    *out = nullptr; *owned = false;
    VARIANT v;
    if (!disp_arg(s, idx, &v)) return true;
    if (v.vt == VT_BSTR || v.vt == (VT_BSTR | VT_BYREF)) {
        BSTR b = v.bstrVal;
        if (v.vt == (VT_BSTR | VT_BYREF)) {
            void *p;
            if (!tt_peek_ptr(v.pbstrVal, &p)) return false;
            b = (BSTR)p;
        }
        if (!b) return true;
        std::u16string snap;
        if (!tt_peek_guest_wstr(b, snap) || snap.size() > (size_t)UINT_MAX) return false;
        size_t nul = snap.find(u'\0');
        if (nul != std::u16string::npos) snap.resize(nul);
        BSTR copy = tt_alloc_bstr(snap);
        if (!copy) return false;
        *out = copy;
        *owned = true;
        return true;
    }
    BoxVar ind;
    if (!ind.v || FAILED(variant_copy_ind(ind.v, &v))) return false;
    VARIANT tmp; tt_VariantInit(&tmp);
    bool ok = SUCCEEDED(tt_VariantChangeType(&tmp, ind.v, 0, VT_BSTR));
    if (ok) { *out = tmp.bstrVal; *owned = true; }
    return ok;
}

struct DispBstr {
    BSTR b = nullptr;
    bool owned = false;
    bool ok = true;
    tt::UnwindUndo on_unwind_;
    static void free_bstr_undo(void *p) { if (p) tt_SysFreeString((BSTR)p); }
    __attribute__((always_inline)) DispBstr(const DispSnap &dp, UINT idx, bool required = false)
        : on_unwind_(nullptr, free_bstr_undo)
    {
        ok = disp_arg_bstr(dp, idx, &b, &owned) && (!required || b != nullptr);
        if (owned && b) on_unwind_.held(b);
    }
    __attribute__((always_inline)) ~DispBstr()
    {
        on_unwind_.end();
        if (owned) tt_SysFreeString(b);
    }
    DispBstr(const DispBstr &) = delete;
    DispBstr &operator=(const DispBstr &) = delete;
    operator BSTR() const { return b; }
};

static LONG disp_arg_long(const DispSnap &s, UINT idx, LONG def = 0)
{
    VARIANT v;
    if (!disp_arg(s, idx, &v)) return def;
    if (v.vt == VT_I4 || v.vt == VT_INT) return v.lVal;
    BoxVar ind;
    if (!ind.v || FAILED(variant_copy_ind(ind.v, &v))) return def;
    VARIANT tmp; tt_VariantInit(&tmp);
    LONG out = SUCCEEDED(tt_VariantChangeType(&tmp, ind.v, 0, VT_I4)) ? tmp.lVal : def;
    return out;
}

static IDispatch *disp_arg_disp(const DispSnap &s, UINT idx)
{
    VARIANT v;
    if (!disp_arg(s, idx, &v)) return nullptr;
    if (v.vt == VT_DISPATCH) return v.pdispVal;
    if (v.vt == (VT_DISPATCH | VT_BYREF)) { void *d; return tt_peek_ptr(v.byref, &d) ? (IDispatch *)d : nullptr; }
    return nullptr;
}

static HRESULT set_result_disp(VARIANT *res, IDispatch *d)
{
    if (!res) { if (d) d->Release(); return S_OK; }
    VARIANT v; tt_VariantInit(&v);
    v.vt = VT_DISPATCH;
    v.pdispVal = d;   /* transfers caller's reference */
    if (!wb_poke(res, v)) { if (d) d->Release(); return E_POINTER; }
    return S_OK;
}

static HRESULT set_result_unk(VARIANT *res, tt::IUnknown *u)
{
    if (!res) { if (u) u->Release(); return S_OK; }
    VARIANT v; tt_VariantInit(&v);
    v.vt = VT_UNKNOWN;
    v.punkVal = u;    /* transfers caller's reference */
    if (!wb_poke(res, v)) { if (u) u->Release(); return E_POINTER; }
    return S_OK;
}

static HRESULT set_result_bstr(VARIANT *res, BSTR b)
{
    if (!res) { tt_SysFreeString(b); return S_OK; }
    VARIANT v; tt_VariantInit(&v);
    v.vt = VT_BSTR;
    v.bstrVal = b;
    if (!wb_poke(res, v)) { tt_SysFreeString(b); return E_POINTER; }
    return S_OK;
}

static HRESULT set_result_i4(VARIANT *res, LONG val)
{
    if (!res) return S_OK;
    VARIANT v; tt_VariantInit(&v);
    v.vt = VT_I4;
    v.lVal = val;
    return wb_poke(res, v) ? S_OK : E_POINTER;
}

static HRESULT set_result_bool(VARIANT *res, VARIANT_BOOL val)
{
    if (!res) return S_OK;
    VARIANT v; tt_VariantInit(&v);
    v.vt = VT_BOOL;
    v.boolVal = val;
    return wb_poke(res, v) ? S_OK : E_POINTER;
}

/* ------------------------------------------------------------------ IEnumVARIANT over dispatch snapshot */

class VariantEnum final : public tt::Com<VariantEnum, IEnumVARIANT_> {
    LONG own_refs_ = 1;
    std::vector<VARIANT> items_;
    size_t pos_ = 0;
public:
    explicit VariantEnum(std::vector<VARIANT> items, size_t pos = 0) : items_(std::move(items)), pos_(pos) {}
    ~VariantEnum() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<VariantEnum *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->items_.empty()) {
            tt::UnwindUndo retry(self, destroy, false, true);
            drain_variant_vec(&self->items_);
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumVARIANT_ }); }
    static void drain_variant_vec(std::vector<VARIANT> *v)
    {
        while (!v->empty()) {
            VARIANT e = v->back();
            v->pop_back();
            if (!tt_unwind_ending) tt_VariantClear(&e);
        }
    }
    static void drop_variant_vec(void *x)
    {
        auto *v = static_cast<std::vector<VARIANT> *>(x);
        if (!v) return;
        if (!tt_unwind_ending && !v->empty()) {
            tt::UnwindUndo rearm(v, drop_variant_vec);
            drain_variant_vec(v);
            rearm.end();
        }
        delete v;
    }
    HRESULT WINAPI Next(ULONG celt, VARIANT *rgvar, ULONG *fetched) override
    {
        if (fetched && !tt_mem_writable(fetched, sizeof(ULONG))) return E_POINTER;
        if (!rgvar) {
            if (fetched && !tt_poke_zero(fetched, sizeof(*fetched))) return E_POINTER;
            return S_FALSE;
        }
        size_t cb = 0;
        if (celt && (!tt::checked_mul((size_t)celt, sizeof(VARIANT), &cb) ||
                     !tt_mem_writable(rgvar, cb) || !tt_poke_zero(rgvar, cb))) return E_POINTER;
        tt::SelfPin<VariantEnum> self_pin(this);
        auto *staged = new (std::nothrow) std::vector<VARIANT>();
        if (!staged) return E_OUTOFMEMORY;
        tt::UnwindUndo staged_u(staged, drop_variant_vec);
        size_t avail = items_.size() - pos_;
        size_t want = (size_t)celt < avail ? (size_t)celt : avail;
        if (want && !tt::try_vec_grow(*staged, want)) {
            staged_u.end();
            delete staged;
            return E_OUTOFMEMORY;
        }
        size_t cur = pos_;
        ULONG n = 0;
        while (n < celt && cur < items_.size()) {
            VARIANT tmp;
            tt_VariantInit(&tmp);
            HRESULT hr = tt_VariantCopy(&tmp, &items_[cur++]);
            if (FAILED(hr)) {
                drain_variant_vec(staged);
                staged_u.end();
                delete staged;
                if (fetched) (void)tt_poke_zero(fetched, sizeof(*fetched));
                return hr;
            }
            staged->push_back(tmp);
            n++;
        }
        if (n && !tt_poke_copy(rgvar, staged->data(), (size_t)n * sizeof(VARIANT))) {
            (void)tt_poke_zero(rgvar, (size_t)n * sizeof(VARIANT));
            if (fetched) (void)tt_poke_zero(fetched, sizeof(*fetched));
            drain_variant_vec(staged);
            staged_u.end();
            delete staged;
            return E_POINTER;
        }
        if (fetched && !tt_poke_copy(fetched, &n, sizeof(n))) {
            if (n) (void)tt_poke_zero(rgvar, (size_t)n * sizeof(VARIANT));
            drain_variant_vec(staged);
            staged_u.end();
            delete staged;
            return E_POINTER;
        }
        pos_ = cur;
        staged_u.end();
        delete staged;
        return n == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        size_t left = items_.size() - pos_;
        pos_ += celt < left ? celt : left;
        return celt <= left ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumVARIANT_ **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        tt::SelfPin<VariantEnum> self_pin(this);
        auto *copy = new (std::nothrow) std::vector<VARIANT>();
        if (!copy) return E_OUTOFMEMORY;
        tt::UnwindUndo copy_u(copy, drop_variant_vec);
        if (!items_.empty() && !tt::try_vec_grow(*copy, items_.size())) {
            copy_u.end();
            delete copy;
            return E_OUTOFMEMORY;
        }
        for (size_t i = 0; i < items_.size(); i++) {
            VARIANT tmp;
            tt_VariantInit(&tmp);
            HRESULT hr = tt_VariantCopy(&tmp, &items_[i]);
            if (FAILED(hr)) {
                drain_variant_vec(copy);
                copy_u.end();
                delete copy;
                return hr;
            }
            copy->push_back(tmp);
        }
        auto *cl = new (std::nothrow) VariantEnum(std::move(*copy), pos_);
        if (!cl) {
            drain_variant_vec(copy);
            copy_u.end();
            delete copy;
            return E_OUTOFMEMORY;
        }
        copy_u.end();
        delete copy;
        IEnumVARIANT_ *out_p = static_cast<IEnumVARIANT_ *>(cl);
        if (!tt_poke_copy(out, &out_p, sizeof(out_p))) {
            cl->Release();
            return E_POINTER;
        }
        return S_OK;
    }
};

/* ------------------------------------------------------------------ ISWbemPrivilege / ISWbemPrivilegeSet / ISWbemSecurity */

struct wbem_priv_desc { LONG id; const char *name; const char *display; };
static const wbem_priv_desc kWbemPrivs[] = {
    { 1,  "SeCreateTokenPrivilege",            "Create a token object" },
    { 2,  "SeAssignPrimaryTokenPrivilege",     "Replace a process level token" },
    { 3,  "SeLockMemoryPrivilege",             "Lock pages in memory" },
    { 4,  "SeIncreaseQuotaPrivilege",          "Adjust memory quotas for a process" },
    { 5,  "SeMachineAccountPrivilege",         "Add workstations to domain" },
    { 6,  "SeTcbPrivilege",                    "Act as part of the operating system" },
    { 7,  "SeSecurityPrivilege",               "Manage auditing and security log" },
    { 8,  "SeTakeOwnershipPrivilege",          "Take ownership of files or other objects" },
    { 9,  "SeLoadDriverPrivilege",             "Load and unload device drivers" },
    { 10, "SeSystemProfilePrivilege",          "Profile system performance" },
    { 11, "SeSystemtimePrivilege",             "Change the system time" },
    { 12, "SeProfileSingleProcessPrivilege",   "Profile single process" },
    { 13, "SeIncreaseBasePriorityPrivilege",   "Increase scheduling priority" },
    { 14, "SeCreatePagefilePrivilege",         "Create a pagefile" },
    { 15, "SeCreatePermanentPrivilege",        "Create permanent shared objects" },
    { 16, "SeBackupPrivilege",                 "Back up files and directories" },
    { 17, "SeRestorePrivilege",                "Restore files and directories" },
    { 18, "SeShutdownPrivilege",               "Shut down the system" },
    { 19, "SeDebugPrivilege",                  "Debug programs" },
    { 20, "SeAuditPrivilege",                  "Generate security audits" },
    { 21, "SeSystemEnvironmentPrivilege",      "Modify firmware environment values" },
    { 22, "SeChangeNotifyPrivilege",           "Bypass traverse checking" },
    { 23, "SeRemoteShutdownPrivilege",         "Force shutdown from a remote system" },
    { 24, "SeUndockPrivilege",                 "Remove computer from docking station" },
    { 25, "SeSyncAgentPrivilege",              "Synchronize directory service data" },
    { 26, "SeEnableDelegationPrivilege",       "Enable computer and user accounts to be trusted for delegation" },
    { 27, "SeManageVolumePrivilege",           "Perform volume maintenance tasks" },
};

static const wbem_priv_desc *find_priv_by_id(LONG id)
{
    for (const auto &p : kWbemPrivs) if (p.id == id) return &p;
    return nullptr;
}

static const wbem_priv_desc *find_priv_by_name(const std::string &s)
{
    for (const auto &p : kWbemPrivs) {
        if (ieq(s, p.name)) return &p;
        std::string full(p.name);
        if (full.size() > 11) {
            std::string short_nm = full.substr(2, full.size() - 11);
            if (ieq(s, short_nm)) return &p;
        }
    }
    return nullptr;
}

struct WbemPrivState {
    LONG id;
    VARIANT_BOOL enabled;
    WbemPrivState(LONG i, VARIANT_BOOL e) : id(i), enabled(e ? VARIANT_TRUE : VARIANT_FALSE) {}
};

class SWbemPrivilege final : public tt::Com<SWbemPrivilege, ISWbemPrivilege> {
    std::shared_ptr<WbemPrivState> st_;
    static const disp_entry *disp_tab(size_t *n)
    {
        static const disp_entry t[] = {
            { "IsEnabled", DISPID_VALUE_ }, { "Name", 1 }, { "DisplayName", 2 }, { "Identifier", 3 }
        };
        *n = 4; return t;
    }
    static BSTR bstr_a(const char *s)
    {
        std::u16string u;
        for (const char *p = s; p && *p; ++p) u.push_back((unsigned char)*p);
        return tt_alloc_bstr(u);
    }
public:
    explicit SWbemPrivilege(std::shared_ptr<WbemPrivState> st) : st_(std::move(st)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ISWbemPrivilege, &IID_IDispatch_ }); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override { size_t n = 0; const auto *t = disp_tab(&n); return make_wbem_typeinfo(i, IID_ISWbemPrivilege, "ISWbemPrivilege", t, n, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override { size_t cnt = 0; const auto *t = disp_tab(&cnt); return lookup_dispid(t, cnt, names, n, ids); }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        tt::SelfPin<SWbemPrivilege> self_pin(this);
        DispSnap dp; HRESULT phr = S_OK;
        if (!dp.init(p, res, ei, argerr, &phr)) return phr;
        if (id == DISPID_VALUE_) {
            if (flags & DISPATCH_PROPERTYPUT_) return put_IsEnabled(disp_arg_long(dp, 0, 0) ? VARIANT_TRUE : VARIANT_FALSE);
            VARIANT_BOOL v = VARIANT_FALSE; HRESULT hr = get_IsEnabled(&v); if (SUCCEEDED(hr)) hr = set_result_bool(res, v); return hr;
        }
        if (id == 1) { BSTR b = nullptr; HRESULT hr = get_Name(&b); if (SUCCEEDED(hr)) hr = set_result_bstr(res, b); return hr; }
        if (id == 2) { BSTR b = nullptr; HRESULT hr = get_DisplayName(&b); if (SUCCEEDED(hr)) hr = set_result_bstr(res, b); return hr; }
        if (id == 3) { LONG v = 0; HRESULT hr = get_Identifier(&v); if (SUCCEEDED(hr)) hr = set_result_i4(res, v); return hr; }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI get_IsEnabled(VARIANT_BOOL *v) override { if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER; *v = __atomic_load_n(&st_->enabled, __ATOMIC_ACQUIRE); return S_OK; }
    HRESULT WINAPI put_IsEnabled(VARIANT_BOOL v) override { __atomic_store_n(&st_->enabled, v ? VARIANT_TRUE : VARIANT_FALSE, __ATOMIC_RELEASE); return S_OK; }
    HRESULT WINAPI get_Name(BSTR *name) override
    {
        if (!name || !tt_mem_writable(name, sizeof(BSTR))) return E_POINTER;
        const auto *d = find_priv_by_id(st_->id);
        return wb_poke_bstr(name, bstr_a(d ? d->name : ""));
    }
    HRESULT WINAPI get_DisplayName(BSTR *name) override
    {
        if (!name || !tt_mem_writable(name, sizeof(BSTR))) return E_POINTER;
        const auto *d = find_priv_by_id(st_->id);
        return wb_poke_bstr(name, bstr_a(d ? d->display : ""));
    }
    HRESULT WINAPI get_Identifier(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = st_->id; return S_OK; }
};

class SWbemPrivilegeSet final : public tt::Com<SWbemPrivilegeSet, ISWbemPrivilegeSet> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::shared_ptr<WbemPrivState>> items_;
    static const disp_entry *disp_tab(size_t *n)
    {
        static const disp_entry t[] = {
            { "_NewEnum", DISPID_NEWENUM_ }, { "Item", DISPID_VALUE_ }, { "Count", 1 },
            { "Add", 2 }, { "Remove", 3 }, { "DeleteAll", 4 }, { "AddAsString", 5 }
        };
        *n = 7; return t;
    }
public:
    ~SWbemPrivilegeSet()
    {
        pthread_mutex_destroy(&lock_);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ISWbemPrivilegeSet, &IID_IDispatch_ }); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override { size_t n = 0; const auto *t = disp_tab(&n); return make_wbem_typeinfo(i, IID_ISWbemPrivilegeSet, "ISWbemPrivilegeSet", t, n, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override { size_t cnt = 0; const auto *t = disp_tab(&cnt); return lookup_dispid(t, cnt, names, n, ids); }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        tt::SelfPin<SWbemPrivilegeSet> self_pin(this);
        DispSnap dp; HRESULT phr = S_OK;
        if (!dp.init(p, res, ei, argerr, &phr)) return phr;
        switch (id) {
        case DISPID_NEWENUM_: { tt::IUnknown *u = nullptr; HRESULT hr = get__NewEnum(&u); if (SUCCEEDED(hr)) hr = set_result_unk(res, u); return hr; }
        case DISPID_VALUE_: { ISWbemPrivilege *pr = nullptr; HRESULT hr = Item(disp_arg_long(dp, 0, 0), &pr); if (SUCCEEDED(hr)) hr = set_result_disp(res, pr); return hr; }
        case 1: { LONG c = 0; HRESULT hr = get_Count(&c); if (SUCCEEDED(hr)) hr = set_result_i4(res, c); return hr; }
        case 2: { ISWbemPrivilege *pr = nullptr; HRESULT hr = Add(disp_arg_long(dp, 0, 0), disp_arg_long(dp, 1, VARIANT_TRUE) ? VARIANT_TRUE : VARIANT_FALSE, &pr); if (SUCCEEDED(hr)) hr = set_result_disp(res, pr); return hr; }
        case 3: return Remove(disp_arg_long(dp, 0, 0));
        case 4: return DeleteAll();
        case 5: {
            DispBstr s(dp, 0, true);
            if (!s.ok) return DISP_E_TYPEMISMATCH;
            ISWbemPrivilege *pr = nullptr;
            HRESULT hr = AddAsString(s, disp_arg_long(dp, 1, VARIANT_TRUE) ? VARIANT_TRUE : VARIANT_FALSE, &pr);
            if (SUCCEEDED(hr)) hr = set_result_disp(res, pr);
            return hr;
        }
        default: return DISP_E_MEMBERNOTFOUND;
        }
    }
    HRESULT WINAPI get__NewEnum(tt::IUnknown **unk) override
    {
        if (!unk || !tt_mem_writable(unk, sizeof(void *))) return E_POINTER;
        *unk = nullptr;
        std::vector<std::shared_ptr<WbemPrivState>> copy;
        pthread_mutex_lock(&lock_);
        copy = items_;
        pthread_mutex_unlock(&lock_);
        std::vector<VARIANT> snap;
        snap.reserve(copy.size());
        for (auto &st : copy) {
            auto *p = new (std::nothrow) SWbemPrivilege(st);
            if (!p) { for (auto &v : snap) tt_VariantClear(&v); return E_OUTOFMEMORY; }
            VARIANT v; tt_VariantInit(&v);
            v.vt = VT_DISPATCH;
            v.pdispVal = p;
            snap.push_back(v);
        }
        auto *e = new (std::nothrow) VariantEnum(std::move(snap));
        if (!e) { for (auto &v : snap) tt_VariantClear(&v); return E_OUTOFMEMORY; }
        *unk = e;
        return S_OK;
    }
    HRESULT WINAPI Item(LONG priv, ISWbemPrivilege **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        std::shared_ptr<WbemPrivState> found;
        pthread_mutex_lock(&lock_);
        for (auto &st : items_) {
            if (st->id == priv) { found = st; break; }
        }
        pthread_mutex_unlock(&lock_);
        if (!found) return WBEM_E_NOT_FOUND;
        auto *p = new (std::nothrow) SWbemPrivilege(std::move(found));
        if (!p) return E_OUTOFMEMORY;
        *out = p;
        return S_OK;
    }
    HRESULT WINAPI get_Count(LONG *count) override
    {
        if (!count || !tt_mem_writable(count, sizeof(LONG))) return E_POINTER;
        LONG n = 0;
        pthread_mutex_lock(&lock_);
        n = (LONG)items_.size();
        pthread_mutex_unlock(&lock_);
        *count = n;
        return S_OK;
    }
    HRESULT WINAPI Add(LONG priv, VARIANT_BOOL enabled, ISWbemPrivilege **out) override
    {
        if (out) {
            if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = nullptr;
        }
        if (!find_priv_by_id(priv)) return WBEM_E_INVALID_PARAMETER;
        std::shared_ptr<WbemPrivState> st;
        pthread_mutex_lock(&lock_);
        for (auto &it : items_) {
            if (it->id == priv) {
                __atomic_store_n(&it->enabled, enabled ? VARIANT_TRUE : VARIANT_FALSE, __ATOMIC_RELEASE);
                st = it;
                break;
            }
        }
        if (!st) {
            st = tt::try_make_shared<WbemPrivState>(priv, enabled);
            if (!st || !tt::try_vec_grow(items_, items_.size() + 1u)) {
                pthread_mutex_unlock(&lock_);
                return E_OUTOFMEMORY;
            }
            items_.push_back(st);
        }
        pthread_mutex_unlock(&lock_);
        if (out) {
            auto *p = new (std::nothrow) SWbemPrivilege(std::move(st));
            if (!p) return E_OUTOFMEMORY;
            *out = p;
        }
        return S_OK;
    }
    HRESULT WINAPI Remove(LONG priv) override
    {
        bool found = false;
        pthread_mutex_lock(&lock_);
        for (auto it = items_.begin(); it != items_.end(); ++it) {
            if ((*it)->id == priv) { items_.erase(it); found = true; break; }
        }
        pthread_mutex_unlock(&lock_);
        return found ? S_OK : WBEM_E_NOT_FOUND;
    }
    HRESULT WINAPI DeleteAll() override
    {
        std::vector<std::shared_ptr<WbemPrivState>> drop;
        pthread_mutex_lock(&lock_);
        drop.swap(items_);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI AddAsString(BSTR priv_str, VARIANT_BOOL enabled, ISWbemPrivilege **out) override
    {
        if (out) {
            if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = nullptr;
        }
        if (!priv_str) return WBEM_E_INVALID_PARAMETER;
        std::u16string snap;
        if (!tt_peek_guest_wstr(priv_str, snap)) return WBEM_E_INVALID_PARAMETER;
        size_t nul = snap.find(u'\0');
        if (nul != std::u16string::npos) snap.resize(nul);
        if (snap.empty()) return WBEM_E_INVALID_PARAMETER;
        const auto *d = find_priv_by_name(u8((const WCHAR *)snap.c_str()));
        if (!d) return WBEM_E_INVALID_PARAMETER;
        return Add(d->id, enabled, out);
    }
};

class SWbemSecurity final : public tt::Com<SWbemSecurity, ISWbemSecurity> {
    LONG imp_ = 3;   /* wbemImpersonationLevelImpersonate */
    bool has_auth_;
    LONG auth_;
    SWbemPrivilegeSet *privs_ = nullptr;
    static const disp_entry *disp_tab(size_t *n)
    {
        static const disp_entry t[] = { { "ImpersonationLevel", 1 }, { "AuthenticationLevel", 2 }, { "Privileges", 3 } };
        *n = 3; return t;
    }
public:
    explicit SWbemSecurity(bool has_auth = true, LONG auth = 6 /* wbemAuthenticationLevelPktPrivacy */)
        : has_auth_(has_auth), auth_(auth), privs_(new (std::nothrow) SWbemPrivilegeSet()) {}
    ~SWbemSecurity() { if (privs_) privs_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ISWbemSecurity, &IID_IDispatch_ }); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override { size_t n = 0; const auto *t = disp_tab(&n); return make_wbem_typeinfo(i, IID_ISWbemSecurity, "ISWbemSecurity", t, n, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        size_t cnt = 0; const auto *t = disp_tab(&cnt);
        return lookup_dispid(t, cnt, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        tt::SelfPin<SWbemSecurity> self_pin(this);
        DispSnap dp; HRESULT phr = S_OK;
        if (!dp.init(p, res, ei, argerr, &phr)) return phr;
        if (id == 1) {
            if (flags & DISPATCH_PROPERTYPUT_) return put_ImpersonationLevel(disp_arg_long(dp, 0, imp_));
            LONG v = 0; HRESULT hr = get_ImpersonationLevel(&v); if (SUCCEEDED(hr)) hr = set_result_i4(res, v); return hr;
        }
        if (id == 2) {
            if (flags & DISPATCH_PROPERTYPUT_) return put_AuthenticationLevel(disp_arg_long(dp, 0, auth_));
            LONG v = 0; HRESULT hr = get_AuthenticationLevel(&v); if (SUCCEEDED(hr)) hr = set_result_i4(res, v); return hr;
        }
        if (id == 3) { ISWbemPrivilegeSet *ps = nullptr; HRESULT hr = get_Privileges(&ps); if (SUCCEEDED(hr)) hr = set_result_disp(res, (IDispatch *)ps); return hr; }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI get_ImpersonationLevel(LONG *l) override { return wb_poke(l, imp_) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_ImpersonationLevel(LONG l) override { imp_ = l; return S_OK; }
    HRESULT WINAPI get_AuthenticationLevel(LONG *l) override
    {
        if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER;
        if (!has_auth_) return WBEM_E_FAILED;
        return wb_poke(l, auth_) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI put_AuthenticationLevel(LONG l) override { auth_ = l; has_auth_ = true; return S_OK; }
    HRESULT WINAPI get_Privileges(ISWbemPrivilegeSet **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        if (!privs_) { *p = nullptr; return E_OUTOFMEMORY; }
        privs_->AddRef();
        *p = privs_;
        return S_OK;
    }
};

/* ------------------------------------------------------------------ ISWbemNamedValue / ISWbemNamedValueSet */

class SWbemNamedValue final : public tt::Com<SWbemNamedValue, ISWbemNamedValue> {
    IWbemContext *ctx_;
    BSTR name_;
public:
    SWbemNamedValue(IWbemContext *ctx, BSTR name) : ctx_(ctx), name_(tt_SysAllocString(name)) { ctx_->AddRef(); }
    ~SWbemNamedValue() { ctx_->Release(); tt_SysFreeString(name_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ISWbemNamedValue, &IID_IDispatch_ }); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        static const disp_entry tab[] = { { "Value", DISPID_VALUE_ }, { "Name", 2 } };
        return make_wbem_typeinfo(i, IID_ISWbemNamedValue, "ISWbemNamedValue", tab, 2, ti);
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const disp_entry tab[] = { { "Value", DISPID_VALUE_ }, { "Name", 2 } };
        return lookup_dispid(tab, 2, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        tt::SelfPin<SWbemNamedValue> self_pin(this);
        DispSnap dp; HRESULT phr = S_OK;
        if (!dp.init(p, res, ei, argerr, &phr)) return phr;
        if (id == DISPID_VALUE_) {
            if (flags & (DISPATCH_PROPERTYPUT_ | DISPATCH_PROPERTYPUTREF_)) {
                BoxVar v;
                if (!v.v) return E_OUTOFMEMORY;
                HRESULT hr = disp_put_arg(dp, v.v);
                if (SUCCEEDED(hr)) hr = put_Value(v.v);
                return hr;
            }
            if (!res) return S_OK;
            return get_Value(res);
        }
        if (id == 2) { BSTR b = nullptr; HRESULT hr = get_Name(&b); if (SUCCEEDED(hr)) hr = set_result_bstr(res, b); return hr; }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI get_Value(VARIANT *val) override
    {
        if (!val || !tt_mem_writable(val, sizeof(*val))) return WBEM_E_INVALID_PARAMETER;
        VARIANT tmp; tt_VariantInit(&tmp);
        HRESULT hr = ctx_->GetValue(name_, 0, &tmp);
        if (SUCCEEDED(hr) && !wb_poke(val, tmp)) { tt_VariantClear(&tmp); return WBEM_E_INVALID_PARAMETER; }
        return hr;
    }
    HRESULT WINAPI put_Value(VARIANT *val) override
    {
        VARIANT tmp;
        if (!val || !tt_probe_peek_copy(&tmp, val, sizeof tmp)) return WBEM_E_INVALID_PARAMETER;
        return ctx_->SetValue(name_, 0, &tmp);
    }
    HRESULT WINAPI get_Name(BSTR *name) override
    {
        if (!name || !tt_mem_writable(name, sizeof(*name))) return WBEM_E_INVALID_PARAMETER;
        return wb_poke_bstr(name, tt_SysAllocString(name_), WBEM_E_INVALID_PARAMETER);
    }
};

class SWbemNamedValueSet;
static pthread_mutex_t g_live_nvs_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<const void *, SWbemNamedValueSet *> g_live_nvs;
static void *g_nvs_vtbl = nullptr;

class SWbemNamedValueSet final : public ISWbemNamedValueSet {
    LONG refs_ = 1;
    IWbemContext *ctx_ = nullptr;
    explicit SWbemNamedValueSet(IWbemContext *ctx = nullptr) : ctx_(ctx)
    {
        __atomic_store_n(&g_nvs_vtbl, *(void **)static_cast<ISWbemNamedValueSet *>(this), __ATOMIC_RELEASE);
        if (ctx_) ctx_->AddRef();
        else tt_com_create(CLSID_WbemContext, IID_IWbemContext, (void **)&ctx_);
    }
    bool publish()
    {
        tt::SysvScopedLock l(g_live_nvs_lock);
        const void *k = static_cast<const void *>(static_cast<ISWbemNamedValueSet *>(this));
        if (g_live_nvs.find(k) == g_live_nvs.end() && !tt::try_hash_insert_probe(g_live_nvs))
            return false;
        g_live_nvs[k] = this;
        return true;
    }
    void unpublish()
    {
        tt::SysvScopedLock l(g_live_nvs_lock);
        g_live_nvs.erase(static_cast<const void *>(static_cast<ISWbemNamedValueSet *>(this)));
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
public:
    static SWbemNamedValueSet *create(IWbemContext *ctx = nullptr)
    {
        auto *o = new (std::nothrow) SWbemNamedValueSet(ctx);
        if (o && !o->publish()) { o->Release(); return nullptr; }
        return o;
    }
    static void *own_vtbl() { return __atomic_load_n(&g_nvs_vtbl, __ATOMIC_ACQUIRE); }
    static tt::ComPtr<SWbemNamedValueSet> acquire(const void *p)
    {
        if (!p) return {};
        tt::SysvScopedLock l(g_live_nvs_lock);
        auto it = g_live_nvs.find(p);
        if (it == g_live_nvs.end()) return {};
        return it->second->try_addref() ? tt::ComPtr<SWbemNamedValueSet>(it->second) : tt::ComPtr<SWbemNamedValueSet>();
    }
    ~SWbemNamedValueSet() { unpublish(); if (ctx_) ctx_->Release(); }
    IWbemContext *context() const { return ctx_; }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID id{};
        if (!piid || !tt_peek_copy(&id, piid, sizeof id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_ISWbemNamedValueSet || id == IID_IDispatch_) {
            void *res = static_cast<ISWbemNamedValueSet *>(this);
            AddRef();
            if (!tt_poke_copy(out, &res, sizeof res)) { Release(); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) {
            unpublish();
            delete this;
        }
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        static const disp_entry tab[] = {
            { "_NewEnum", DISPID_NEWENUM_ }, { "Item", DISPID_VALUE_ }, { "Count", 1 },
            { "Add", 2 }, { "Remove", 3 }, { "Clone", 4 }, { "DeleteAll", 5 }
        };
        return make_wbem_typeinfo(i, IID_ISWbemNamedValueSet, "ISWbemNamedValueSet", tab, 7, ti);
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const disp_entry tab[] = {
            { "_NewEnum", DISPID_NEWENUM_ }, { "Item", DISPID_VALUE_ }, { "Count", 1 },
            { "Add", 2 }, { "Remove", 3 }, { "Clone", 4 }, { "DeleteAll", 5 }
        };
        return lookup_dispid(tab, 7, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        tt::SelfPin<SWbemNamedValueSet> self_pin(this);
        DispSnap dp; HRESULT phr = S_OK;
        if (!dp.init(p, res, ei, argerr, &phr)) return phr;
        switch (id) {
        case DISPID_NEWENUM_: { tt::IUnknown *u = nullptr; HRESULT hr = get__NewEnum(&u); if (SUCCEEDED(hr)) hr = set_result_unk(res, u); return hr; }
        case DISPID_VALUE_: {
            DispBstr nm(dp, 0, true);
            if (!nm.ok) return DISP_E_TYPEMISMATCH;
            ISWbemNamedValue *nv = nullptr;
            HRESULT hr = Item(nm, disp_arg_long(dp, 1, 0), &nv);
            if (SUCCEEDED(hr)) hr = set_result_disp(res, nv);
            return hr;
        }
        case 1: { LONG c = 0; HRESULT hr = get_Count(&c); if (SUCCEEDED(hr)) hr = set_result_i4(res, c); return hr; }
        case 2: {
            DispBstr nm(dp, 0, true);
            if (!nm.ok) return DISP_E_TYPEMISMATCH;
            VARIANT arg_v;
            BoxVar val;
            if (!val.v) return E_OUTOFMEMORY;
            HRESULT hr = disp_arg(dp, 1, &arg_v) ? variant_copy_ind(val.v, &arg_v) : S_OK;
            ISWbemNamedValue *nv = nullptr;
            if (SUCCEEDED(hr)) hr = Add(nm, val.v, disp_arg_long(dp, 2, 0), &nv);
            if (SUCCEEDED(hr)) hr = set_result_disp(res, nv);
            return hr;
        }
        case 3: {
            DispBstr nm(dp, 0, true);
            if (!nm.ok) return DISP_E_TYPEMISMATCH;
            return Remove(nm, disp_arg_long(dp, 1, 0));
        }
        case 4: { ISWbemNamedValueSet *c = nullptr; HRESULT hr = Clone(&c); if (SUCCEEDED(hr)) hr = set_result_disp(res, c); return hr; }
        case 5: return DeleteAll();
        default: return DISP_E_MEMBERNOTFOUND;
        }
    }
    HRESULT WINAPI get__NewEnum(tt::IUnknown **unk) override
    {
        if (!unk || !tt_poke_zero(unk, sizeof(*unk))) return E_POINTER;
        std::vector<VARIANT> items;
        if (ctx_ && SUCCEEDED(ctx_->BeginEnumeration(0))) {
            BSTR nm = nullptr; VARIANT v;
            while (ctx_->Next(0, &nm, &v) == S_OK) {
                tt_VariantClear(&v);
                if (nm) {
                    if (!tt::try_vec_grow(items, items.size() + 1)) {
                        tt_SysFreeString(nm); ctx_->EndEnumeration();
                        for (auto &it : items) tt_VariantClear(&it);
                        return E_OUTOFMEMORY;
                    }
                    auto *nv = new (std::nothrow) SWbemNamedValue(ctx_, nm);
                    tt_SysFreeString(nm); nm = nullptr;
                    if (!nv) { ctx_->EndEnumeration(); for (auto &it : items) tt_VariantClear(&it); return E_OUTOFMEMORY; }
                    VARIANT dv; tt_VariantInit(&dv); dv.vt = VT_DISPATCH;
                    dv.pdispVal = nv;
                    items.push_back(dv);
                }
            }
            ctx_->EndEnumeration();
        }
        auto *ve = new (std::nothrow) VariantEnum(std::move(items));
        if (!ve) { for (auto &it : items) tt_VariantClear(&it); return E_OUTOFMEMORY; }
        return wb_poke_com(unk, static_cast<tt::IUnknown *>(ve));
    }
    HRESULT WINAPI Item(BSTR name, LONG flags, ISWbemNamedValue **val) override
    {
        if (!name || !val || flags != 0 || !tt_poke_zero(val, sizeof(*val))) return WBEM_E_INVALID_PARAMETER;
        std::u16string nm;
        if (!probe_bstr_copy(name, &nm)) return WBEM_E_INVALID_PARAMETER;
        if (!ctx_) return WBEM_E_FAILED;
        VARIANT v; tt_VariantInit(&v);
        HRESULT hr = ctx_->GetValue((LPCWSTR)nm.c_str(), 0, &v);
        tt_VariantClear(&v);
        if (FAILED(hr)) return hr;
        return wb_poke_com(val, static_cast<ISWbemNamedValue *>(new (std::nothrow) SWbemNamedValue(ctx_, (BSTR)nm.c_str())), WBEM_E_INVALID_PARAMETER);
    }
    HRESULT WINAPI get_Count(LONG *count) override
    {
        if (!count || !tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        LONG n = 0;
        if (ctx_ && SUCCEEDED(ctx_->BeginEnumeration(0))) {
            while (ctx_->Next(0, nullptr, nullptr) == S_OK) n++;
            ctx_->EndEnumeration();
        }
        return wb_poke(count, n) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Add(BSTR name, VARIANT *val, LONG flags, ISWbemNamedValue **out) override
    {
        if (!name || !val || !out || flags != 0 || !tt_poke_zero(out, sizeof(*out))) return WBEM_E_INVALID_PARAMETER;
        VARIANT sv;
        if (!tt_probe_peek_copy(&sv, val, sizeof sv)) return WBEM_E_INVALID_PARAMETER;
        std::u16string nm;
        if (!probe_bstr_copy(name, &nm)) return WBEM_E_INVALID_PARAMETER;
        if (!ctx_) return WBEM_E_FAILED;
        HRESULT hr = ctx_->SetValue((LPCWSTR)nm.c_str(), 0, &sv);
        if (FAILED(hr)) return hr;
        return wb_poke_com(out, static_cast<ISWbemNamedValue *>(new (std::nothrow) SWbemNamedValue(ctx_, (BSTR)nm.c_str())), WBEM_E_INVALID_PARAMETER);
    }
    HRESULT WINAPI Remove(BSTR name, LONG flags) override
    {
        if (!name || flags != 0) return WBEM_E_INVALID_PARAMETER;
        std::u16string nm;
        if (!probe_bstr_copy(name, &nm)) return WBEM_E_INVALID_PARAMETER;
        if (!ctx_) return WBEM_E_FAILED;
        return ctx_->DeleteValue((LPCWSTR)nm.c_str(), 0);
    }
    HRESULT WINAPI Clone(ISWbemNamedValueSet **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        if (!ctx_) return WBEM_E_FAILED;
        IWbemContext *copy = nullptr;
        HRESULT hr = ctx_->Clone(&copy);
        if (FAILED(hr) || !copy) return FAILED(hr) ? hr : WBEM_E_FAILED;
        ISWbemNamedValueSet *res = SWbemNamedValueSet::create(copy);
        copy->Release();
        return wb_poke_com(out, res);
    }
    HRESULT WINAPI DeleteAll() override { return ctx_ ? ctx_->DeleteAll() : S_OK; }
};

/* ------------------------------------------------------------------ ISWbemQualifier / ISWbemQualifierSet */

class SWbemQualifier final : public tt::Com<SWbemQualifier, ISWbemQualifier> {
    IWbemQualifierSet *qset_;
    BSTR name_;
public:
    SWbemQualifier(IWbemQualifierSet *qs, BSTR name) : qset_(qs), name_(tt_SysAllocString(name)) { qset_->AddRef(); }
    ~SWbemQualifier() { qset_->Release(); tt_SysFreeString(name_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ISWbemQualifier, &IID_IDispatch_ }); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        static const disp_entry tab[] = { { "Value", DISPID_VALUE_ }, { "Name", 1 }, { "IsLocal", 2 } };
        return make_wbem_typeinfo(i, IID_ISWbemQualifier, "ISWbemQualifier", tab, 3, ti);
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const disp_entry tab[] = { { "Value", DISPID_VALUE_ }, { "Name", 1 }, { "IsLocal", 2 } };
        return lookup_dispid(tab, 3, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        tt::SelfPin<SWbemQualifier> self_pin(this);
        DispSnap dp; HRESULT phr = S_OK;
        if (!dp.init(p, res, ei, argerr, &phr)) return phr;
        if (id == DISPID_VALUE_) {
            if (flags & (DISPATCH_PROPERTYPUT_ | DISPATCH_PROPERTYPUTREF_)) {
                BoxVar v;
                if (!v.v) return E_OUTOFMEMORY;
                HRESULT hr = disp_put_arg(dp, v.v);
                if (SUCCEEDED(hr)) hr = put_Value(v.v);
                return hr;
            }
            return res ? get_Value(res) : S_OK;
        }
        if (id == 1) { BSTR b = nullptr; HRESULT hr = get_Name(&b); if (SUCCEEDED(hr)) hr = set_result_bstr(res, b); return hr; }
        if (id == 2) { VARIANT_BOOL b = 0; HRESULT hr = get_IsLocal(&b); if (SUCCEEDED(hr)) hr = set_result_bool(res, b); return hr; }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI get_Value(VARIANT *val) override
    {
        if (!val || !tt_mem_writable(val, sizeof(*val))) return E_POINTER;
        VARIANT tmp; tt_VariantInit(&tmp);
        HRESULT hr = qset_->Get(name_, 0, &tmp, nullptr);
        if (SUCCEEDED(hr) && !wb_poke(val, tmp)) { tt_VariantClear(&tmp); return E_POINTER; }
        return hr;
    }
    HRESULT WINAPI put_Value(VARIANT *val) override
    {
        VARIANT tmp;
        if (!val || !tt_probe_peek_copy(&tmp, val, sizeof tmp)) return WBEM_E_INVALID_PARAMETER;
        return qset_->Put(name_, &tmp, 0);
    }
    HRESULT WINAPI get_Name(BSTR *name) override
    {
        if (!name || !tt_mem_writable(name, sizeof(*name))) return E_POINTER;
        return wb_poke_bstr(name, tt_SysAllocString(name_));
    }
    HRESULT WINAPI get_IsLocal(VARIANT_BOOL *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        LONG fl = 0;
        HRESULT hr = qset_->Get(name_, 0, nullptr, &fl);
        if (SUCCEEDED(hr)) {
            VARIANT_BOOL b = ((fl & WBEM_FLAVOR_MASK_ORIGIN) == WBEM_FLAVOR_ORIGIN_LOCAL) ? VARIANT_TRUE : VARIANT_FALSE;
            if (!wb_poke(v, b)) return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI get_PropagatesToSubclass(VARIANT_BOOL *v) override { return wb_poke(v, (VARIANT_BOOL)VARIANT_TRUE) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_PropagatesToSubclass(VARIANT_BOOL) override { return S_OK; }
    HRESULT WINAPI get_PropagatesToInstance(VARIANT_BOOL *v) override { return wb_poke(v, (VARIANT_BOOL)VARIANT_TRUE) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_PropagatesToInstance(VARIANT_BOOL) override { return S_OK; }
    HRESULT WINAPI get_IsOverridable(VARIANT_BOOL *v) override { return wb_poke(v, (VARIANT_BOOL)VARIANT_TRUE) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_IsOverridable(VARIANT_BOOL) override { return S_OK; }
    HRESULT WINAPI get_IsAmended(VARIANT_BOOL *v) override { return wb_poke(v, (VARIANT_BOOL)VARIANT_FALSE) ? S_OK : E_POINTER; }
};

class SWbemQualifierSet final : public tt::Com<SWbemQualifierSet, ISWbemQualifierSet> {
    IWbemQualifierSet *qset_;
public:
    explicit SWbemQualifierSet(IWbemQualifierSet *qs) : qset_(qs) { qset_->AddRef(); }
    ~SWbemQualifierSet() { qset_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ISWbemQualifierSet, &IID_IDispatch_ }); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        static const disp_entry tab[] = { { "_NewEnum", DISPID_NEWENUM_ }, { "Item", DISPID_VALUE_ }, { "Count", 1 }, { "Add", 2 }, { "Remove", 3 } };
        return make_wbem_typeinfo(i, IID_ISWbemQualifierSet, "ISWbemQualifierSet", tab, 5, ti);
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const disp_entry tab[] = { { "_NewEnum", DISPID_NEWENUM_ }, { "Item", DISPID_VALUE_ }, { "Count", 1 }, { "Add", 2 }, { "Remove", 3 } };
        return lookup_dispid(tab, 5, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        tt::SelfPin<SWbemQualifierSet> self_pin(this);
        DispSnap dp; HRESULT phr = S_OK;
        if (!dp.init(p, res, ei, argerr, &phr)) return phr;
        switch (id) {
        case DISPID_NEWENUM_: { tt::IUnknown *u = nullptr; HRESULT hr = get__NewEnum(&u); if (SUCCEEDED(hr)) hr = set_result_unk(res, u); return hr; }
        case DISPID_VALUE_: {
            DispBstr nm(dp, 0, true);
            if (!nm.ok) return DISP_E_TYPEMISMATCH;
            ISWbemQualifier *q = nullptr;
            HRESULT hr = Item(nm, disp_arg_long(dp, 1, 0), &q);
            if (SUCCEEDED(hr)) hr = set_result_disp(res, q);
            return hr;
        }
        case 1: { LONG c = 0; HRESULT hr = get_Count(&c); if (SUCCEEDED(hr)) hr = set_result_i4(res, c); return hr; }
        case 2: {
            DispBstr nm(dp, 0, true);
            if (!nm.ok) return DISP_E_TYPEMISMATCH;
            VARIANT arg_v;
            BoxVar val;
            if (!val.v) return E_OUTOFMEMORY;
            HRESULT hr = disp_arg(dp, 1, &arg_v) ? variant_copy_ind(val.v, &arg_v) : S_OK;
            ISWbemQualifier *q = nullptr;
            if (SUCCEEDED(hr)) {
                VARIANT_BOOL ps = disp_arg_long(dp, 2, 1) ? VARIANT_TRUE : VARIANT_FALSE;
                VARIANT_BOOL pi = disp_arg_long(dp, 3, 1) ? VARIANT_TRUE : VARIANT_FALSE;
                VARIANT_BOOL ov = disp_arg_long(dp, 4, 1) ? VARIANT_TRUE : VARIANT_FALSE;
                hr = Add(nm, val.v, ps, pi, ov, disp_arg_long(dp, 5, 0), &q);
            }
            if (SUCCEEDED(hr)) hr = set_result_disp(res, q);
            return hr;
        }
        case 3: {
            DispBstr nm(dp, 0, true);
            if (!nm.ok) return DISP_E_TYPEMISMATCH;
            return Remove(nm, disp_arg_long(dp, 1, 0));
        }
        default: return DISP_E_MEMBERNOTFOUND;
        }
    }
    HRESULT WINAPI get__NewEnum(tt::IUnknown **unk) override
    {
        if (!unk || !tt_poke_zero(unk, sizeof(*unk))) return E_POINTER;
        std::vector<VARIANT> items;
        if (SUCCEEDED(qset_->BeginEnumeration(0))) {
            BSTR nm = nullptr;
            while (qset_->Next(0, &nm, nullptr, nullptr) == S_OK) {
                if (nm) {
                    if (!tt::try_vec_grow(items, items.size() + 1)) {
                        tt_SysFreeString(nm); qset_->EndEnumeration();
                        for (auto &it : items) tt_VariantClear(&it);
                        return E_OUTOFMEMORY;
                    }
                    auto *q = new (std::nothrow) SWbemQualifier(qset_, nm);
                    tt_SysFreeString(nm); nm = nullptr;
                    if (!q) { qset_->EndEnumeration(); for (auto &it : items) tt_VariantClear(&it); return E_OUTOFMEMORY; }
                    VARIANT v; tt_VariantInit(&v); v.vt = VT_DISPATCH;
                    v.pdispVal = q;
                    items.push_back(v);
                }
            }
            qset_->EndEnumeration();
        }
        auto *ve = new (std::nothrow) VariantEnum(std::move(items));
        if (!ve) { for (auto &it : items) tt_VariantClear(&it); return E_OUTOFMEMORY; }
        return wb_poke_com(unk, static_cast<tt::IUnknown *>(ve));
    }
    HRESULT WINAPI Item(BSTR name, LONG flags, ISWbemQualifier **q) override
    {
        if (!name || !q || flags != 0 || !tt_poke_zero(q, sizeof(*q))) return WBEM_E_INVALID_PARAMETER;
        std::u16string nm;
        if (!probe_bstr_copy(name, &nm)) return WBEM_E_INVALID_PARAMETER;
        HRESULT hr = qset_->Get((LPCWSTR)nm.c_str(), 0, nullptr, nullptr);
        if (FAILED(hr)) return hr;
        return wb_poke_com(q, static_cast<ISWbemQualifier *>(new (std::nothrow) SWbemQualifier(qset_, (BSTR)nm.c_str())), WBEM_E_INVALID_PARAMETER);
    }
    HRESULT WINAPI get_Count(LONG *count) override
    {
        if (!count || !tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        LONG n = 0;
        if (SUCCEEDED(qset_->BeginEnumeration(0))) {
            while (qset_->Next(0, nullptr, nullptr, nullptr) == S_OK) n++;
            qset_->EndEnumeration();
        }
        return wb_poke(count, n) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Add(BSTR name, VARIANT *val, VARIANT_BOOL, VARIANT_BOOL, VARIANT_BOOL, LONG, ISWbemQualifier **out) override
    {
        if (out && !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        VARIANT sv;
        if (!name || !val || !tt_probe_peek_copy(&sv, val, sizeof sv)) return WBEM_E_INVALID_PARAMETER;
        std::u16string nm;
        if (!probe_bstr_copy(name, &nm)) return WBEM_E_INVALID_PARAMETER;
        HRESULT hr = qset_->Put((LPCWSTR)nm.c_str(), &sv, 0);
        if (SUCCEEDED(hr) && out)
            return wb_poke_com(out, static_cast<ISWbemQualifier *>(new (std::nothrow) SWbemQualifier(qset_, (BSTR)nm.c_str())));
        return hr;
    }
    HRESULT WINAPI Remove(BSTR name, LONG) override
    {
        std::u16string nm;
        if (!name || !probe_bstr_copy(name, &nm)) return WBEM_E_INVALID_PARAMETER;
        return qset_->Delete((LPCWSTR)nm.c_str());
    }
};

/* ------------------------------------------------------------------ ISWbemProperty / ISWbemPropertySet */

class SWbemProperty final : public tt::Com<SWbemProperty, ISWbemProperty> {
    IWbemClassObject *obj_;
    BSTR name_;
public:
    SWbemProperty(IWbemClassObject *obj, BSTR name) : obj_(obj), name_(tt_SysAllocString(name)) { obj_->AddRef(); }
    ~SWbemProperty() { obj_->Release(); tt_SysFreeString(name_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ISWbemProperty, &IID_IDispatch_ }); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        static const disp_entry tab[] = {
            { "Value", DISPID_VALUE_ }, { "Name", 1 }, { "IsLocal", 2 }, { "Origin", 3 },
            { "CIMType", 4 }, { "Qualifiers_", 5 }, { "IsArray", 6 }
        };
        return make_wbem_typeinfo(i, IID_ISWbemProperty, "ISWbemProperty", tab, 7, ti);
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const disp_entry tab[] = {
            { "Value", DISPID_VALUE_ }, { "Name", 1 }, { "IsLocal", 2 }, { "Origin", 3 },
            { "CIMType", 4 }, { "Qualifiers_", 5 }, { "IsArray", 6 }
        };
        return lookup_dispid(tab, 7, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        tt::SelfPin<SWbemProperty> self_pin(this);
        DispSnap dp; HRESULT phr = S_OK;
        if (!dp.init(p, res, ei, argerr, &phr)) return phr;
        switch (id) {
        case DISPID_VALUE_:
            if (flags & (DISPATCH_PROPERTYPUT_ | DISPATCH_PROPERTYPUTREF_)) {
                BoxVar v;
                if (!v.v) return E_OUTOFMEMORY;
                HRESULT hr = disp_put_arg(dp, v.v);
                if (SUCCEEDED(hr)) hr = put_Value(v.v);
                return hr;
            }
            return res ? get_Value(res) : S_OK;
        case 1: { BSTR b = nullptr; HRESULT hr = get_Name(&b); if (SUCCEEDED(hr)) hr = set_result_bstr(res, b); return hr; }
        case 2: { VARIANT_BOOL b = 0; HRESULT hr = get_IsLocal(&b); if (SUCCEEDED(hr)) hr = set_result_bool(res, b); return hr; }
        case 3: { BSTR b = nullptr; HRESULT hr = get_Origin(&b); if (SUCCEEDED(hr)) hr = set_result_bstr(res, b); return hr; }
        case 4: { LONG c = 0; HRESULT hr = get_CIMType(&c); if (SUCCEEDED(hr)) hr = set_result_i4(res, c); return hr; }
        case 5: { ISWbemQualifierSet *q = nullptr; HRESULT hr = get_Qualifiers_(&q); if (SUCCEEDED(hr)) hr = set_result_disp(res, q); return hr; }
        case 6: { VARIANT_BOOL b = 0; HRESULT hr = get_IsArray(&b); if (SUCCEEDED(hr)) hr = set_result_bool(res, b); return hr; }
        default: return DISP_E_MEMBERNOTFOUND;
        }
    }
    HRESULT WINAPI get_Value(VARIANT *val) override
    {
        if (!val || !tt_mem_writable(val, sizeof(*val))) return WBEM_E_INVALID_PARAMETER;
        VARIANT tmp; tt_VariantInit(&tmp);
        HRESULT hr = obj_->Get(name_, 0, &tmp, nullptr, nullptr);
        if (SUCCEEDED(hr) && !wb_poke(val, tmp)) { tt_VariantClear(&tmp); return WBEM_E_INVALID_PARAMETER; }
        return hr;
    }
    HRESULT WINAPI put_Value(VARIANT *val) override
    {
        VARIANT tmp;
        if (!val || !tt_probe_peek_copy(&tmp, val, sizeof tmp)) return WBEM_E_INVALID_PARAMETER;
        return obj_->Put(name_, 0, &tmp, 0);
    }
    HRESULT WINAPI get_Name(BSTR *name) override
    {
        if (!name || !tt_mem_writable(name, sizeof(*name))) return E_POINTER;
        return wb_poke_bstr(name, tt_SysAllocString(name_));
    }
    HRESULT WINAPI get_IsLocal(VARIANT_BOOL *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        LONG fl = 0;
        HRESULT hr = obj_->Get(name_, 0, nullptr, nullptr, &fl);
        if (SUCCEEDED(hr)) {
            VARIANT_BOOL b = ((fl & WBEM_FLAVOR_MASK_ORIGIN) == WBEM_FLAVOR_ORIGIN_LOCAL) ? VARIANT_TRUE : VARIANT_FALSE;
            if (!wb_poke(v, b)) return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI get_Origin(BSTR *origin) override
    {
        if (!origin || !tt_poke_zero(origin, sizeof(*origin))) return E_POINTER;
        BSTR b = nullptr;
        HRESULT hr = obj_->GetPropertyOrigin(name_, &b);
        if (SUCCEEDED(hr) && b) return wb_poke_bstr(origin, b);
        return hr;
    }
    HRESULT WINAPI get_CIMType(LONG *cim) override
    {
        if (!cim || !tt_mem_writable(cim, sizeof(*cim))) return E_POINTER;
        LONG t = 0;
        HRESULT hr = obj_->Get(name_, 0, nullptr, &t, nullptr);
        if (SUCCEEDED(hr)) {
            LONG out_t = t & ~CIM_FLAG_ARRAY;
            if (!wb_poke(cim, out_t)) return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI get_Qualifiers_(ISWbemQualifierSet **quals) override
    {
        if (!quals || !tt_poke_zero(quals, sizeof(*quals))) return E_POINTER;
        IWbemQualifierSet *qs = nullptr;
        HRESULT hr = obj_->GetPropertyQualifierSet(name_, &qs);
        if (FAILED(hr) || !qs) return FAILED(hr) ? hr : WBEM_E_FAILED;
        ISWbemQualifierSet *res = new (std::nothrow) SWbemQualifierSet(qs);
        qs->Release();
        return wb_poke_com(quals, res);
    }
    HRESULT WINAPI get_IsArray(VARIANT_BOOL *is_array) override
    {
        if (!is_array || !tt_mem_writable(is_array, sizeof(*is_array))) return E_POINTER;
        LONG t = 0;
        HRESULT hr = obj_->Get(name_, 0, nullptr, &t, nullptr);
        if (SUCCEEDED(hr)) {
            VARIANT_BOOL b = (t & CIM_FLAG_ARRAY) ? VARIANT_TRUE : VARIANT_FALSE;
            if (!wb_poke(is_array, b)) return E_POINTER;
        }
        return hr;
    }
};

class SWbemPropertySet final : public tt::Com<SWbemPropertySet, ISWbemPropertySet> {
    IWbemClassObject *obj_;
public:
    explicit SWbemPropertySet(IWbemClassObject *obj) : obj_(obj) { obj_->AddRef(); }
    ~SWbemPropertySet() { obj_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ISWbemPropertySet, &IID_IDispatch_ }); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        static const disp_entry tab[] = {
            { "_NewEnum", DISPID_NEWENUM_ }, { "Item", DISPID_VALUE_ }, { "Count", 1 }, { "Add", 2 }, { "Remove", 3 }
        };
        return make_wbem_typeinfo(i, IID_ISWbemPropertySet, "ISWbemPropertySet", tab, 5, ti);
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const disp_entry tab[] = {
            { "_NewEnum", DISPID_NEWENUM_ }, { "Item", DISPID_VALUE_ }, { "Count", 1 }, { "Add", 2 }, { "Remove", 3 }
        };
        return lookup_dispid(tab, 5, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        tt::SelfPin<SWbemPropertySet> self_pin(this);
        DispSnap dp; HRESULT phr = S_OK;
        if (!dp.init(p, res, ei, argerr, &phr)) return phr;
        switch (id) {
        case DISPID_NEWENUM_: { tt::IUnknown *u = nullptr; HRESULT hr = get__NewEnum(&u); if (SUCCEEDED(hr)) hr = set_result_unk(res, u); return hr; }
        case DISPID_VALUE_: {
            DispBstr nm(dp, 0, true);
            if (!nm.ok) return DISP_E_TYPEMISMATCH;
            ISWbemProperty *pr = nullptr;
            HRESULT hr = Item(nm, disp_arg_long(dp, 1, 0), &pr);
            if (SUCCEEDED(hr)) hr = set_result_disp(res, pr);
            return hr;
        }
        case 1: { LONG c = 0; HRESULT hr = get_Count(&c); if (SUCCEEDED(hr)) hr = set_result_i4(res, c); return hr; }
        case 2: {
            DispBstr nm(dp, 0, true);
            if (!nm.ok) return DISP_E_TYPEMISMATCH;
            ISWbemProperty *pr = nullptr;
            HRESULT hr = Add(nm, disp_arg_long(dp, 1, CIM_STRING), disp_arg_long(dp, 2, 0) ? VARIANT_TRUE : VARIANT_FALSE, disp_arg_long(dp, 3, 0), &pr);
            if (SUCCEEDED(hr)) hr = set_result_disp(res, pr);
            return hr;
        }
        case 3: {
            DispBstr nm(dp, 0, true);
            if (!nm.ok) return DISP_E_TYPEMISMATCH;
            return Remove(nm, disp_arg_long(dp, 1, 0));
        }
        default: return DISP_E_MEMBERNOTFOUND;
        }
    }
    HRESULT WINAPI get__NewEnum(tt::IUnknown **unk) override
    {
        if (!unk || !tt_poke_zero(unk, sizeof(*unk))) return E_POINTER;
        std::vector<VARIANT> items;
        if (SUCCEEDED(obj_->BeginEnumeration(WBEM_FLAG_NONSYSTEM_ONLY))) {
            BSTR nm = nullptr;
            while (obj_->Next(0, &nm, nullptr, nullptr, nullptr) == S_OK) {
                if (nm) {
                    if (!tt::try_vec_grow(items, items.size() + 1)) {
                        tt_SysFreeString(nm); obj_->EndEnumeration();
                        for (auto &it : items) tt_VariantClear(&it);
                        return E_OUTOFMEMORY;
                    }
                    auto *p = new (std::nothrow) SWbemProperty(obj_, nm);
                    tt_SysFreeString(nm); nm = nullptr;
                    if (!p) { obj_->EndEnumeration(); for (auto &it : items) tt_VariantClear(&it); return E_OUTOFMEMORY; }
                    VARIANT v; tt_VariantInit(&v); v.vt = VT_DISPATCH;
                    v.pdispVal = p;
                    items.push_back(v);
                }
            }
            obj_->EndEnumeration();
        }
        auto *ve = new (std::nothrow) VariantEnum(std::move(items));
        if (!ve) { for (auto &it : items) tt_VariantClear(&it); return E_OUTOFMEMORY; }
        return wb_poke_com(unk, static_cast<tt::IUnknown *>(ve));
    }
    HRESULT WINAPI Item(BSTR name, LONG flags, ISWbemProperty **prop) override
    {
        if (!name || !prop || flags != 0 || !tt_poke_zero(prop, sizeof(*prop))) return WBEM_E_INVALID_PARAMETER;
        std::u16string nm;
        if (!probe_bstr_copy(name, &nm)) return WBEM_E_INVALID_PARAMETER;
        HRESULT hr = obj_->Get((LPCWSTR)nm.c_str(), 0, nullptr, nullptr, nullptr);
        if (FAILED(hr)) return hr;
        return wb_poke_com(prop, static_cast<ISWbemProperty *>(new (std::nothrow) SWbemProperty(obj_, (BSTR)nm.c_str())), WBEM_E_INVALID_PARAMETER);
    }
    HRESULT WINAPI get_Count(LONG *count) override
    {
        if (!count || !tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        VARIANT v; tt_VariantInit(&v);
        HRESULT hr = obj_->Get((LPCWSTR)u"__PROPERTY_COUNT", 0, &v, nullptr, nullptr);
        LONG out_c = (SUCCEEDED(hr) && v.vt == VT_I4) ? v.lVal : 0;
        tt_VariantClear(&v);
        if (!wb_poke(count, out_c)) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI Add(BSTR name, LONG cim, VARIANT_BOOL is_array, LONG flags, ISWbemProperty **prop) override
    {
        if (prop && !tt_poke_zero(prop, sizeof(*prop))) return E_POINTER;
        if (!name || flags != 0) return WBEM_E_INVALID_PARAMETER;
        std::u16string nm;
        if (!probe_bstr_copy(name, &nm)) return WBEM_E_INVALID_PARAMETER;
        VARIANT v; tt_VariantInit(&v); v.vt = VT_NULL;
        HRESULT hr = obj_->Put((LPCWSTR)nm.c_str(), 0, &v, cim | (is_array ? CIM_FLAG_ARRAY : 0));
        if (SUCCEEDED(hr) && prop)
            return wb_poke_com(prop, static_cast<ISWbemProperty *>(new (std::nothrow) SWbemProperty(obj_, (BSTR)nm.c_str())));
        return hr;
    }
    HRESULT WINAPI Remove(BSTR name, LONG flags) override
    {
        if (!name || flags != 0) return WBEM_E_INVALID_PARAMETER;
        std::u16string nm;
        if (!probe_bstr_copy(name, &nm)) return WBEM_E_INVALID_PARAMETER;
        return obj_->Delete((LPCWSTR)nm.c_str());
    }
};

/* ------------------------------------------------------------------ ISWbemObjectPath */

static bool probe_bstr_copy(BSTR b, std::u16string *out);

class SWbemObjectPath final : public tt::Com<SWbemObjectPath, ISWbemObjectPath> {
    struct KeyItem {
        std::u16string name;
        std::u16string sval;
        LONGLONG ival = 0;
        VARTYPE vt = VT_EMPTY;
    };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string path_, relpath_, server_, ns_, cls_, locale_, auth_;
    std::vector<KeyItem> keys_;
    bool is_class_ = false, is_singleton_ = false;

    static std::u16string read_wpath_text(IWbemPath *wp, LONG fl)
    {
        ULONG len = 0;
        if (wp->GetText(fl, &len, nullptr) != S_OK || len <= 1) return u"";
        std::u16string buf(len - 1, 0);
        if (wp->GetText(fl, &len, (LPWSTR)buf.data()) != S_OK) return u"";
        return buf;
    }

    static bool try_assign_u16(std::u16string &dst, const char16_t *p, size_t n)
    {
        if (!tt::try_str_reserve(dst, n)) return false;
        dst.assign(p, n);
        return true;
    }

    static bool try_build_path(const std::u16string &srv_in, const std::u16string &ns,
                               const std::u16string &rel, std::u16string &out)
    {
        if (!srv_in.empty() || !ns.empty()) {
            const char16_t *sp = srv_in.empty() ? u"." : srv_in.data();
            size_t sl = srv_in.empty() ? 1u : srv_in.size();
            size_t total = 2u;
            if (__builtin_add_overflow(total, sl, &total) ||
                (!ns.empty() && (__builtin_add_overflow(total, (size_t)1u, &total) || __builtin_add_overflow(total, ns.size(), &total))) ||
                (!rel.empty() && (__builtin_add_overflow(total, (size_t)1u, &total) || __builtin_add_overflow(total, rel.size(), &total))) ||
                !tt::try_str_reserve(out, total))
                return false;
            out.assign(u"\\\\", 2u);
            out.append(sp, sl);
            if (!ns.empty()) { out.push_back(u'\\'); out.append(ns); }
            if (!rel.empty()) { out.push_back(u':'); out.append(rel); }
            return true;
        }
        return try_assign_u16(out, rel.data(), rel.size());
    }

    bool rebuild_path_locked()
    {
        std::u16string next;
        if (!try_build_path(server_, ns_, relpath_, next)) return false;
        path_.swap(next);
        return true;
    }

    static void extract_keys_from_wbem_path(IWbemPath *wp, std::vector<KeyItem> &keys)
    {
        IWbemPathKeyList *kl = nullptr;
        if (SUCCEEDED(wp->GetKeyList(&kl)) && kl) {
            ULONG kc = 0;
            if (SUCCEEDED(kl->GetCount(&kc))) {
                for (ULONG i = 0; i < kc; i++) {
                    ULONG nlen = 0, cim = 0;
                    VARIANT kv; tt_VariantInit(&kv);
                    if (SUCCEEDED(kl->GetKey2(i, 0, &nlen, nullptr, &kv, &cim))) {
                        KeyItem item;
                        if (nlen > 1) {
                            item.name.resize(nlen - 1);
                            VARIANT kv2; tt_VariantInit(&kv2);
                            if (SUCCEEDED(kl->GetKey2(i, 0, &nlen, (LPWSTR)item.name.data(), &kv2, &cim))) {
                                tt_VariantClear(&kv);
                                kv = kv2;
                            } else {
                                tt_VariantClear(&kv2);
                                item.name.clear();
                            }
                        }
                        item.vt = kv.vt;
                        if (kv.vt == VT_BSTR && kv.bstrVal) item.sval = (const char16_t *)kv.bstrVal;
                        else if (kv.vt == VT_BOOL) item.ival = kv.boolVal;
                        else if (kv.vt == VT_I4) item.ival = kv.lVal;
                        keys.push_back(std::move(item));
                    }
                    tt_VariantClear(&kv);
                }
            }
            kl->Release();
        }
    }

    HRESULT parse_via_wbem_path(const std::u16string &text, ULONG mode, bool full_path)
    {
        IWbemPath *wp = nullptr;
        HRESULT hr = tt_com_create(CLSID_WbemDefPath, IID_IWbemPath, (void **)&wp);
        if (FAILED(hr) || !wp) return WBEM_E_FAILED;
        hr = wp->SetText(mode, (LPCWSTR)text.c_str());
        if (FAILED(hr)) {
            wp->Release();
            return WBEM_E_FAILED;
        }
        std::u16string srv;
        ULONG slen = 0;
        bool has_srv = false;
        if (wp->GetServer(&slen, nullptr) == S_OK && slen > 0) {
            has_srv = true;
            if (slen > 1) {
                srv.resize(slen - 1);
                if (wp->GetServer(&slen, (LPWSTR)srv.data()) != S_OK) srv.clear();
            }
        }
        ULONG nsc = 0;
        wp->GetNamespaceCount(&nsc);
        if (!full_path && (has_srv || nsc > 0)) {
            wp->Release();
            return WBEM_E_FAILED;
        }
        std::u16string ns = read_wpath_text(wp, WBEMPATH_GET_NAMESPACE_ONLY);
        std::u16string rel = read_wpath_text(wp, WBEMPATH_GET_RELATIVE_ONLY);
        std::u16string cls;
        ULONG clen = 0;
        if (wp->GetClassName(&clen, nullptr) == S_OK && clen > 1) {
            cls.resize(clen - 1);
            if (wp->GetClassName(&clen, (LPWSTR)cls.data()) != S_OK) cls.clear();
        }
        ULONGLONG info = 0;
        wp->GetInfo(0, &info);
        bool is_cls = (info & WBEMPATH_INFO_IS_CLASS_REF) != 0;
        bool is_sgl = (info & WBEMPATH_INFO_IS_SINGLETON) != 0;

        std::vector<KeyItem> keys;
        extract_keys_from_wbem_path(wp, keys);
        std::u16string canon = read_wpath_text(wp, (has_srv || !ns.empty()) ? WBEMPATH_GET_SERVER_TOO : WBEMPATH_GET_RELATIVE_ONLY);
        wp->Release();

        if (full_path && canon.empty() && !try_assign_u16(canon, text.data(), text.size()))
            return E_OUTOFMEMORY;

        tt::SysvScopedLock l(lock_);
        if (full_path) {
            server_ = std::move(srv);
            ns_ = std::move(ns);
            cls_ = std::move(cls);
            relpath_ = std::move(rel);
            is_class_ = is_cls;
            is_singleton_ = is_sgl;
            keys_ = std::move(keys);
            path_ = std::move(canon);
        } else {
            std::u16string next_path;
            if (!try_build_path(server_, ns_, rel, next_path)) return E_OUTOFMEMORY;
            cls_ = std::move(cls);
            relpath_ = std::move(rel);
            is_class_ = is_cls;
            is_singleton_ = is_sgl;
            keys_ = std::move(keys);
            path_ = std::move(next_path);
        }
        return S_OK;
    }

public:
    SWbemObjectPath() = default;
    ~SWbemObjectPath() { pthread_mutex_destroy(&lock_); }
    explicit SWbemObjectPath(IWbemClassObject *obj)
    {
        auto rd = [&](const char16_t *p) -> std::u16string {
            VARIANT v; tt_VariantInit(&v);
            std::u16string r;
            if (SUCCEEDED(obj->Get((LPCWSTR)p, 0, &v, nullptr, nullptr)) && v.vt == VT_BSTR && v.bstrVal)
                r = (const char16_t *)v.bstrVal;
            tt_VariantClear(&v);
            return r;
        };
        path_ = rd(u"__PATH");
        relpath_ = rd(u"__RELPATH");
        server_ = rd(u"__SERVER");
        ns_ = rd(u"__NAMESPACE");
        cls_ = rd(u"__CLASS");
        VARIANT g; tt_VariantInit(&g);
        if (SUCCEEDED(obj->Get((LPCWSTR)u"__GENUS", 0, &g, nullptr, nullptr)) && g.vt == VT_I4)
            is_class_ = (g.lVal == WBEM_GENUS_CLASS);
        tt_VariantClear(&g);
        if (relpath_.size() >= 2 && relpath_.compare(relpath_.size() - 2, 2, u"=@") == 0) is_singleton_ = true;
        if (!relpath_.empty() && !is_class_ && !is_singleton_) {
            IWbemPath *wp = nullptr;
            if (SUCCEEDED(tt_com_create(CLSID_WbemDefPath, IID_IWbemPath, (void **)&wp)) && wp) {
                if (SUCCEEDED(wp->SetText(WBEMPATH_CREATE_ACCEPT_RELATIVE, (LPCWSTR)relpath_.c_str())))
                    extract_keys_from_wbem_path(wp, keys_);
                wp->Release();
            }
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ISWbemObjectPath, &IID_IDispatch_ }); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        static const disp_entry tab[] = {
            { "Path", DISPID_VALUE_ }, { "RelPath", 1 }, { "Server", 2 }, { "Namespace", 3 },
            { "ParentNamespace", 4 }, { "DisplayName", 5 }, { "Class", 6 }, { "IsClass", 7 },
            { "SetAsClass", 8 }, { "IsSingleton", 9 }, { "SetAsSingleton", 10 }, { "Keys", 11 },
            { "Security_", 12 }, { "Locale", 13 }, { "Authority", 14 }
        };
        return make_wbem_typeinfo(i, IID_ISWbemObjectPath, "ISWbemObjectPath", tab, 15, ti);
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const disp_entry tab[] = {
            { "Path", DISPID_VALUE_ }, { "RelPath", 1 }, { "Server", 2 }, { "Namespace", 3 },
            { "ParentNamespace", 4 }, { "DisplayName", 5 }, { "Class", 6 }, { "IsClass", 7 },
            { "SetAsClass", 8 }, { "IsSingleton", 9 }, { "SetAsSingleton", 10 }, { "Keys", 11 },
            { "Security_", 12 }, { "Locale", 13 }, { "Authority", 14 }
        };
        return lookup_dispid(tab, sizeof tab / sizeof *tab, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        tt::SelfPin<SWbemObjectPath> self_pin(this);
        DispSnap dp; HRESULT phr = S_OK;
        if (!dp.init(p, res, ei, argerr, &phr)) return phr;
        if (flags & (DISPATCH_PROPERTYPUT_ | DISPATCH_PROPERTYPUTREF_)) {
            BoxVar v;
            if (!v.v) return E_OUTOFMEMORY;
            HRESULT hr = disp_put_arg(dp, v.v);
            if (FAILED(hr)) return hr;
            BSTR s = nullptr;
            BstrGuard own_s;
            if (v.v->vt == VT_BSTR) s = v.v->bstrVal;
            else {
                VARIANT tmp; tt_VariantInit(&tmp);
                if (FAILED(tt_VariantChangeType(&tmp, v.v, 0, VT_BSTR))) return DISP_E_TYPEMISMATCH;
                own_s.reset(tmp.bstrVal);
                s = own_s.b;
            }
            switch (id) {
            case DISPID_VALUE_: hr = put_Path(s); break;
            case 1:  hr = put_RelPath(s); break;
            case 2:  hr = put_Server(s); break;
            case 3:  hr = put_Namespace(s); break;
            case 5:  hr = put_DisplayName(s); break;
            case 6:  hr = put_Class(s); break;
            case 13: hr = put_Locale(s); break;
            case 14: hr = put_Authority(s); break;
            default: hr = DISP_E_MEMBERNOTFOUND; break;
            }
            return hr;
        }
        BSTR b = nullptr; HRESULT hr = DISP_E_MEMBERNOTFOUND;
        switch (id) {
        case DISPID_VALUE_: hr = get_Path(&b); break;
        case 1:  hr = get_RelPath(&b); break;
        case 2:  hr = get_Server(&b); break;
        case 3:  hr = get_Namespace(&b); break;
        case 4:  hr = get_ParentNamespace(&b); break;
        case 5:  hr = get_DisplayName(&b); break;
        case 6:  hr = get_Class(&b); break;
        case 7:  { VARIANT_BOOL v = 0; hr = get_IsClass(&v); if (SUCCEEDED(hr)) hr = set_result_bool(res, v); return hr; }
        case 8:  return SetAsClass();
        case 9:  { VARIANT_BOOL v = 0; hr = get_IsSingleton(&v); if (SUCCEEDED(hr)) hr = set_result_bool(res, v); return hr; }
        case 10: return SetAsSingleton();
        case 11: { ISWbemNamedValueSet *k = nullptr; hr = get_Keys(&k); if (SUCCEEDED(hr)) hr = set_result_disp(res, k); return hr; }
        case 12: { ISWbemSecurity *s = nullptr; hr = get_Security_(&s); if (SUCCEEDED(hr)) hr = set_result_disp(res, s); return hr; }
        case 13: hr = get_Locale(&b); break;
        case 14: hr = get_Authority(&b); break;
        default: return DISP_E_MEMBERNOTFOUND;
        }
        if (SUCCEEDED(hr)) hr = set_result_bstr(res, b);
        return hr;
    }
    HRESULT WINAPI get_Path(BSTR *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        std::u16string s;
        { tt::SysvScopedLock l(lock_); if (!try_assign_u16(s, path_.data(), path_.size())) return E_OUTOFMEMORY; }
        return wb_poke_bstr(v, bstr(s));
    }
    HRESULT WINAPI put_Path(BSTR v) override
    {
        std::u16string in;
        if (!probe_bstr_copy(v, &in)) return E_INVALIDARG;
        if (in.empty()) {
            tt::SysvScopedLock l(lock_);
            path_.clear(); relpath_.clear(); server_.clear(); ns_.clear(); cls_.clear();
            keys_.clear(); is_class_ = false; is_singleton_ = false;
            return S_OK;
        }
        return parse_via_wbem_path(in, WBEMPATH_CREATE_ACCEPT_ALL, true);
    }
    HRESULT WINAPI get_RelPath(BSTR *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        std::u16string s;
        { tt::SysvScopedLock l(lock_); if (!try_assign_u16(s, relpath_.data(), relpath_.size())) return E_OUTOFMEMORY; }
        return wb_poke_bstr(v, bstr(s));
    }
    HRESULT WINAPI put_RelPath(BSTR v) override
    {
        std::u16string in;
        if (!probe_bstr_copy(v, &in)) return E_INVALIDARG;
        if (in.empty()) {
            tt::SysvScopedLock l(lock_);
            std::u16string empty_rel, next_path;
            if (!try_build_path(server_, ns_, empty_rel, next_path)) return E_OUTOFMEMORY;
            relpath_.clear(); cls_.clear(); keys_.clear(); is_class_ = false; is_singleton_ = false;
            path_ = std::move(next_path);
            return S_OK;
        }
        return parse_via_wbem_path(in, WBEMPATH_CREATE_ACCEPT_RELATIVE, false);
    }
    HRESULT WINAPI get_Server(BSTR *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        std::u16string s;
        { tt::SysvScopedLock l(lock_); if (!try_assign_u16(s, server_.data(), server_.size())) return E_OUTOFMEMORY; }
        return wb_poke_bstr(v, bstr(s));
    }
    HRESULT WINAPI put_Server(BSTR v) override
    {
        std::u16string in;
        if (!probe_bstr_copy(v, &in)) return E_INVALIDARG;
        tt::SysvScopedLock l(lock_);
        std::u16string next_path;
        if (!try_build_path(in, ns_, relpath_, next_path)) return E_OUTOFMEMORY;
        server_ = std::move(in);
        path_ = std::move(next_path);
        return S_OK;
    }
    HRESULT WINAPI get_Namespace(BSTR *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        std::u16string s;
        { tt::SysvScopedLock l(lock_); if (!try_assign_u16(s, ns_.data(), ns_.size())) return E_OUTOFMEMORY; }
        return wb_poke_bstr(v, bstr(s));
    }
    HRESULT WINAPI put_Namespace(BSTR v) override
    {
        std::u16string in;
        if (!probe_bstr_copy(v, &in)) return E_INVALIDARG;
        tt::SysvScopedLock l(lock_);
        std::u16string next_path;
        if (!try_build_path(server_, in, relpath_, next_path)) return E_OUTOFMEMORY;
        ns_ = std::move(in);
        path_ = std::move(next_path);
        return S_OK;
    }
    HRESULT WINAPI get_ParentNamespace(BSTR *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        std::u16string parent;
        {
            tt::SysvScopedLock l(lock_);
            size_t s = ns_.find_last_of(u'\\');
            if (s != std::u16string::npos && !try_assign_u16(parent, ns_.data(), s)) return E_OUTOFMEMORY;
        }
        return wb_poke_bstr(v, bstr(parent));
    }
    HRESULT WINAPI get_DisplayName(BSTR *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        std::u16string s;
        {
            tt::SysvScopedLock l(lock_);
            size_t need = 0;
            if (__builtin_add_overflow((size_t)9u, path_.size(), &need) || !tt::try_str_reserve(s, need))
                return E_OUTOFMEMORY;
            s.assign(u"winmgmts:", 9u);
            s.append(path_);
        }
        return wb_poke_bstr(v, bstr(s));
    }
    HRESULT WINAPI put_DisplayName(BSTR v) override
    {
        std::u16string in;
        if (!probe_bstr_copy(v, &in)) return E_INVALIDARG;
        size_t pos = 0;
        if (in.size() >= 9 && ieq_u16(in.substr(0, 9), u"winmgmts:")) {
            pos = 9;
            while (pos < in.size() && (in[pos] == u'{' || in[pos] == u'[')) {
                char16_t endch = (in[pos] == u'{') ? u'}' : u']';
                size_t close = in.find(endch, pos);
                if (close == std::u16string::npos) return WBEM_E_FAILED;
                pos = close + 1;
            }
            if (pos < in.size() && in[pos] == u'!') pos++;
        }
        std::u16string rest = in.substr(pos);
        if (rest.empty()) {
            tt::SysvScopedLock l(lock_);
            path_.clear(); relpath_.clear(); server_.clear(); ns_.clear(); cls_.clear();
            keys_.clear(); is_class_ = false; is_singleton_ = false;
            return S_OK;
        }
        return parse_via_wbem_path(rest, WBEMPATH_CREATE_ACCEPT_ALL, true);
    }
    HRESULT WINAPI get_Class(BSTR *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        std::u16string s;
        { tt::SysvScopedLock l(lock_); if (!try_assign_u16(s, cls_.data(), cls_.size())) return E_OUTOFMEMORY; }
        return wb_poke_bstr(v, bstr(s));
    }
    HRESULT WINAPI put_Class(BSTR v) override
    {
        std::u16string in;
        if (!probe_bstr_copy(v, &in)) return E_INVALIDARG;
        tt::SysvScopedLock l(lock_);
        std::u16string next_rel, next_path;
        bool next_is_class = is_class_, next_is_sgl = is_singleton_, clear_keys = false;
        if (in.empty()) {
            clear_keys = true; next_is_class = false; next_is_sgl = false;
        } else if (is_singleton_) {
            size_t need = 0;
            if (__builtin_add_overflow(in.size(), (size_t)2u, &need) || !tt::try_str_reserve(next_rel, need))
                return E_OUTOFMEMORY;
            next_rel.assign(in);
            next_rel.append(u"=@", 2u);
        } else if (keys_.empty()) {
            if (!try_assign_u16(next_rel, in.data(), in.size())) return E_OUTOFMEMORY;
            next_is_class = true;
        } else {
            size_t sep = relpath_.find_first_of(u".=");
            size_t tail_len = (sep != std::u16string::npos) ? (relpath_.size() - sep) : 0u;
            size_t need = 0;
            if (__builtin_add_overflow(in.size(), tail_len, &need) || !tt::try_str_reserve(next_rel, need))
                return E_OUTOFMEMORY;
            next_rel.assign(in);
            if (tail_len) next_rel.append(relpath_.data() + sep, tail_len);
        }
        if (!try_build_path(server_, ns_, next_rel, next_path)) return E_OUTOFMEMORY;
        cls_ = std::move(in);
        relpath_ = std::move(next_rel);
        path_ = std::move(next_path);
        is_class_ = next_is_class;
        is_singleton_ = next_is_sgl;
        if (clear_keys) keys_.clear();
        return S_OK;
    }
    HRESULT WINAPI get_IsClass(VARIANT_BOOL *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        bool ic = false;
        { tt::ScopedLock l(lock_); ic = is_class_; }
        *v = ic ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI SetAsClass() override
    {
        tt::SysvScopedLock l(lock_);
        std::u16string next_rel, next_path;
        if (!try_assign_u16(next_rel, cls_.data(), cls_.size()) ||
            !try_build_path(server_, ns_, next_rel, next_path))
            return E_OUTOFMEMORY;
        is_class_ = true;
        is_singleton_ = false;
        keys_.clear();
        relpath_ = std::move(next_rel);
        path_ = std::move(next_path);
        return S_OK;
    }
    HRESULT WINAPI get_IsSingleton(VARIANT_BOOL *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        bool is = false;
        { tt::ScopedLock l(lock_); is = is_singleton_; }
        *v = is ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI SetAsSingleton() override
    {
        tt::SysvScopedLock l(lock_);
        std::u16string next_rel, next_path;
        if (!cls_.empty()) {
            size_t need = 0;
            if (__builtin_add_overflow(cls_.size(), (size_t)2u, &need) || !tt::try_str_reserve(next_rel, need))
                return E_OUTOFMEMORY;
            next_rel.assign(cls_);
            next_rel.append(u"=@", 2u);
        }
        if (!try_build_path(server_, ns_, next_rel, next_path)) return E_OUTOFMEMORY;
        is_singleton_ = true;
        is_class_ = false;
        keys_.clear();
        relpath_ = std::move(next_rel);
        path_ = std::move(next_path);
        return S_OK;
    }
    HRESULT WINAPI get_Keys(ISWbemNamedValueSet **k) override
    {
        if (!k || !tt_mem_writable(k, sizeof(*k))) return E_POINTER;
        *k = nullptr;
        std::vector<KeyItem> snap;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(snap, keys_.size())) return E_OUTOFMEMORY;
            for (const auto &item : keys_) {
                KeyItem copy;
                copy.vt = item.vt;
                copy.ival = item.ival;
                if (!try_assign_u16(copy.name, item.name.data(), item.name.size()) ||
                    !try_assign_u16(copy.sval, item.sval.data(), item.sval.size()))
                    return E_OUTOFMEMORY;
                snap.push_back(std::move(copy));
            }
        }
        SWbemNamedValueSet *nvs = SWbemNamedValueSet::create();
        if (!nvs) return E_OUTOFMEMORY;
        if (IWbemContext *ctx = nvs->context()) {
            for (const auto &item : snap) {
                VARIANT kv; tt_VariantInit(&kv);
                kv.vt = item.vt;
                if (item.vt == VT_BSTR) kv.bstrVal = bstr(item.sval);
                else if (item.vt == VT_BOOL) kv.boolVal = (VARIANT_BOOL)item.ival;
                else if (item.vt == VT_I4) kv.lVal = (LONG)item.ival;
                ctx->SetValue((LPCWSTR)item.name.c_str(), 0, &kv);
                tt_VariantClear(&kv);
            }
        }
        *k = nvs;
        return S_OK;
    }
    HRESULT WINAPI get_Security_(ISWbemSecurity **s) override
    {
        if (!s || !tt_mem_writable(s, sizeof(*s))) return E_POINTER;
        return wb_poke_com(s, static_cast<ISWbemSecurity *>(new (std::nothrow) SWbemSecurity()));
    }
    HRESULT WINAPI get_Locale(BSTR *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        std::u16string s;
        { tt::SysvScopedLock l(lock_); s = locale_; }
        return wb_poke_bstr(v, bstr(s));
    }
    HRESULT WINAPI put_Locale(BSTR v) override
    {
        std::u16string in;
        if (!probe_bstr_copy(v, &in)) return E_INVALIDARG;
        tt::SysvScopedLock l(lock_);
        locale_ = std::move(in);
        return S_OK;
    }
    HRESULT WINAPI get_Authority(BSTR *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        std::u16string s;
        { tt::SysvScopedLock l(lock_); s = auth_; }
        return wb_poke_bstr(v, bstr(s));
    }
    HRESULT WINAPI put_Authority(BSTR v) override
    {
        std::u16string in;
        if (!probe_bstr_copy(v, &in)) return E_INVALIDARG;
        tt::SysvScopedLock l(lock_);
        auth_ = std::move(in);
        return S_OK;
    }
};

/* ------------------------------------------------------------------ ISWbemObject (with dynamic WMI property IDispatch) */

constexpr DISPID DYN_METHOD_BASE = 0x01000001;
constexpr DISPID DYN_PROP_BASE   = 0x01800001;

class SWbemObject;
static pthread_mutex_t g_live_obj_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<const void *, SWbemObject *> g_live_objs;
static void *g_obj_vtbl = nullptr;

static bool probe_bstr_copy(BSTR b, std::u16string *out)
{
    if (!b) { out->clear(); return true; }
    return tt_peek_cstr_u16(b, *out, 0x7FFFFFFFu, false) == TT_PROBE_STR_OK;
}

static bool wql_append(std::u16string &q, const char16_t *p, size_t n)
{
    size_t need = 0;
    if (!tt::checked_add(q.size(), n, &need) || !tt::try_str_reserve(q, need)) return false;
    q.append(p, n);
    return true;
}

static HRESULT build_assoc_wql(BSTR path, BSTR assoc_cls, BSTR res_cls, BSTR res_role, BSTR role,
                               VARIANT_BOOL classes_only, VARIANT_BOOL schema_only, BSTR req_assoc_q, BSTR req_q,
                               BSTR *out_bstr)
{
    *out_bstr = nullptr;
    std::u16string sp;
    if (!probe_bstr_copy(path, &sp)) return WBEM_E_INVALID_PARAMETER;
    std::u16string q;
    if (!wql_append(q, u"ASSOCIATORS OF {", 16) || !wql_append(q, sp.data(), sp.size()) || !wql_append(q, u"}", 1))
        return E_OUTOFMEMORY;
    bool has_where = false;
    auto add_kv = [&](const char16_t *k, size_t klen, BSTR v) -> HRESULT {
        std::u16string sv;
        if (!probe_bstr_copy(v, &sv)) return WBEM_E_INVALID_PARAMETER;
        if (sv.empty()) return S_OK;
        const char16_t *sep = has_where ? u" " : u" WHERE ";
        size_t slen = has_where ? 1 : 7;
        if (!wql_append(q, sep, slen) || !wql_append(q, k, klen) || !wql_append(q, sv.data(), sv.size()))
            return E_OUTOFMEMORY;
        has_where = true;
        return S_OK;
    };
    HRESULT hr;
    if (FAILED(hr = add_kv(u"AssocClass=", 11, assoc_cls)) ||
        FAILED(hr = add_kv(u"ResultClass=", 12, res_cls)) ||
        FAILED(hr = add_kv(u"ResultRole=", 11, res_role)) ||
        FAILED(hr = add_kv(u"Role=", 5, role)) ||
        FAILED(hr = add_kv(u"RequiredAssocQualifier=", 23, req_assoc_q)) ||
        FAILED(hr = add_kv(u"RequiredQualifier=", 18, req_q)))
        return hr;
    if (classes_only) {
        const char16_t *s = has_where ? u" ClassDefsOnly" : u" WHERE ClassDefsOnly";
        if (!wql_append(q, s, has_where ? 14 : 20)) return E_OUTOFMEMORY;
        has_where = true;
    }
    if (schema_only) {
        const char16_t *s = has_where ? u" SchemaOnly" : u" WHERE SchemaOnly";
        if (!wql_append(q, s, has_where ? 11 : 17)) return E_OUTOFMEMORY;
    }
    return wb_poke_bstr(out_bstr, tt_alloc_bstr(q));
}

static HRESULT build_refs_wql(BSTR path, BSTR res_cls, BSTR role,
                              VARIANT_BOOL classes_only, VARIANT_BOOL schema_only, BSTR req_q,
                              BSTR *out_bstr)
{
    *out_bstr = nullptr;
    std::u16string sp;
    if (!probe_bstr_copy(path, &sp)) return WBEM_E_INVALID_PARAMETER;
    std::u16string q;
    if (!wql_append(q, u"REFERENCES OF {", 15) || !wql_append(q, sp.data(), sp.size()) || !wql_append(q, u"}", 1))
        return E_OUTOFMEMORY;
    bool has_where = false;
    auto add_kv = [&](const char16_t *k, size_t klen, BSTR v) -> HRESULT {
        std::u16string sv;
        if (!probe_bstr_copy(v, &sv)) return WBEM_E_INVALID_PARAMETER;
        if (sv.empty()) return S_OK;
        const char16_t *sep = has_where ? u" " : u" WHERE ";
        size_t slen = has_where ? 1 : 7;
        if (!wql_append(q, sep, slen) || !wql_append(q, k, klen) || !wql_append(q, sv.data(), sv.size()))
            return E_OUTOFMEMORY;
        has_where = true;
        return S_OK;
    };
    HRESULT hr;
    if (FAILED(hr = add_kv(u"ResultClass=", 12, res_cls)) ||
        FAILED(hr = add_kv(u"Role=", 5, role)) ||
        FAILED(hr = add_kv(u"RequiredQualifier=", 18, req_q)))
        return hr;
    if (classes_only) {
        const char16_t *s = has_where ? u" ClassDefsOnly" : u" WHERE ClassDefsOnly";
        if (!wql_append(q, s, has_where ? 14 : 20)) return E_OUTOFMEMORY;
        has_where = true;
    }
    if (schema_only) {
        const char16_t *s = has_where ? u" SchemaOnly" : u" WHERE SchemaOnly";
        if (!wql_append(q, s, has_where ? 11 : 17)) return E_OUTOFMEMORY;
    }
    return wb_poke_bstr(out_bstr, tt_alloc_bstr(q));
}

static bool invoke_disp_guarded(IDispatch *sink, DISPID id, DISPPARAMS *dp)
{
    struct Ctx { IDispatch *sink; DISPID id; DISPPARAMS *dp; } ctx{ sink, id, dp };
    DWORD ex = 0;
    return tt_seh_guard([](void *arg) {
        static const GUID kGuidNull = {};
        auto *c = (Ctx *)arg;
        StackGuid sg(kGuidNull);
        if (!sg) return;
        tt::AppCall app;
        c->sink->Invoke(c->id, sg, 0, DISPATCH_METHOD_, c->dp, nullptr, nullptr, nullptr);
    }, &ctx, nullptr, nullptr, &ex);
}

static bool addref_disp_guarded(IDispatch *d)
{
    if (!d || !tt_probe_com_iface(d, 3, true)) return false;
    DWORD ex = 0;
    return tt_seh_guard([](void *arg) { tt::AppCall app; ((IDispatch *)arg)->AddRef(); }, d, nullptr, nullptr, &ex);
}

static void release_disp_guarded(IDispatch *d)
{
    if (!d || !tt_probe_com_iface(d, 3, true)) return;
    DWORD ex = 0;
    tt_seh_guard([](void *arg) { tt::AppCall app; ((IDispatch *)arg)->Release(); }, d, nullptr, nullptr, &ex);
}

class SWbemSinkBridge final : public tt::Com<SWbemSinkBridge, IWbemObjectSink> {
    LONG own_refs_ = 1;
    IDispatch *sink_;
    IDispatch *ctx_;
    IWbemServices *svc_;
public:
    /* sink_/ctx_ only when referenced: an exception out of the program's AddRef is swallowed as by release_disp_guarded */
    SWbemSinkBridge(IDispatch *sink, IDispatch *ctx, IWbemServices *svc)
        : sink_(addref_disp_guarded(sink) ? sink : nullptr), ctx_(addref_disp_guarded(ctx) ? ctx : nullptr), svc_(svc)
    {
        if (svc_) svc_->AddRef();
    }
    ~SWbemSinkBridge() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SWbemSinkBridge *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        if (IDispatch *s = self->sink_) {
            self->sink_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            release_disp_guarded(s);
        }
        if (IDispatch *c = self->ctx_) {
            self->ctx_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            release_disp_guarded(c);
        }
        if (IWbemServices *sv = self->svc_) {
            self->svc_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(sv);
        }
        retry.end();
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWbemObjectSink }); }
    HRESULT WINAPI Indicate(LONG count, IWbemClassObject **objs) override;
    HRESULT WINAPI SetStatus(LONG flags, HRESULT hr_res, BSTR str_param, IWbemClassObject *obj_param) override;
};

class SWbemObject final : public ISWbemObject {
    LONG refs_ = 1;
    IWbemClassObject *obj_;
    IWbemServices *svc_;
    std::vector<std::u16string> dyn_props_;
    std::vector<std::u16string> dyn_methods_;
    pthread_mutex_t dyn_lock_ = PTHREAD_MUTEX_INITIALIZER;
    explicit SWbemObject(IWbemClassObject *obj, IWbemServices *svc = nullptr) : obj_(obj), svc_(svc)
    {
        __atomic_store_n(&g_obj_vtbl, *(void **)static_cast<ISWbemObject *>(this), __ATOMIC_RELEASE);
        obj_->AddRef();
        if (svc_) svc_->AddRef();
    }
    BSTR self_path_or_class()
    {
        VARIANT v; tt_VariantInit(&v);
        if (SUCCEEDED(obj_->Get((LPCWSTR)u"__RELPATH", 0, &v, nullptr, nullptr)) && v.vt == VT_BSTR && v.bstrVal && *v.bstrVal) {
            BSTR b = tt_SysAllocString(v.bstrVal);
            tt_VariantClear(&v);
            return b;
        }
        tt_VariantClear(&v);
        if (SUCCEEDED(obj_->Get((LPCWSTR)u"__CLASS", 0, &v, nullptr, nullptr)) && v.vt == VT_BSTR && v.bstrVal && *v.bstrVal) {
            BSTR b = tt_SysAllocString(v.bstrVal);
            tt_VariantClear(&v);
            return b;
        }
        tt_VariantClear(&v);
        return nullptr;
    }
    bool publish()
    {
        tt::SysvScopedLock l(g_live_obj_lock);
        const void *k = static_cast<const void *>(static_cast<ISWbemObject *>(this));
        if (g_live_objs.find(k) == g_live_objs.end() && !tt::try_hash_insert_probe(g_live_objs))
            return false;
        g_live_objs[k] = this;
        return true;
    }
    void unpublish()
    {
        tt::SysvScopedLock l(g_live_obj_lock);
        g_live_objs.erase(static_cast<const void *>(static_cast<ISWbemObject *>(this)));
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
public:
    static SWbemObject *create(IWbemClassObject *obj, IWbemServices *svc = nullptr)
    {
        auto *o = new (std::nothrow) SWbemObject(obj, svc);
        if (o && !o->publish()) { o->Release(); return nullptr; }
        return o;
    }
    static void *own_vtbl() { return __atomic_load_n(&g_obj_vtbl, __ATOMIC_ACQUIRE); }
    static tt::ComPtr<SWbemObject> acquire(const void *p)
    {
        if (!p) return {};
        tt::SysvScopedLock l(g_live_obj_lock);
        auto it = g_live_objs.find(p);
        if (it == g_live_objs.end()) return {};
        return it->second->try_addref() ? tt::ComPtr<SWbemObject>(it->second) : tt::ComPtr<SWbemObject>();
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SWbemObject *>(p);
        if (!self || tt_unwind_ending) return;
        self->unpublish();
        tt::UnwindUndo retry(self, destroy, false, true);
        if (IWbemClassObject *o = self->obj_) {
            self->obj_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(o);
        }
        if (IWbemServices *s = self->svc_) {
            self->svc_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(s);
        }
        retry.end();
        delete self;
    }
    ~SWbemObject() { unpublish(); pthread_mutex_destroy(&dyn_lock_); }
    IWbemClassObject *inner() const { return obj_; }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID id{};
        if (!piid || !tt_peek_copy(&id, piid, sizeof id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_ISWbemObject || id == IID_IDispatch_) {
            void *res = static_cast<ISWbemObject *>(this);
            AddRef();
            if (!tt_poke_copy(out, &res, sizeof res)) { Release(); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        static const disp_entry tab[] = {
            { "Put_", 1 }, { "PutAsync_", 2 }, { "Delete_", 3 }, { "DeleteAsync_", 4 },
            { "Instances_", 5 }, { "InstancesAsync_", 6 }, { "Subclasses_", 7 }, { "SubclassesAsync_", 8 },
            { "Associators_", 9 }, { "AssociatorsAsync_", 10 }, { "References_", 11 }, { "ReferencesAsync_", 12 },
            { "ExecMethod_", 13 }, { "ExecMethodAsync_", 14 }, { "Clone_", 15 }, { "GetObjectText_", 16 },
            { "SpawnDerivedClass_", 17 }, { "SpawnInstance_", 18 }, { "CompareTo_", 19 },
            { "Qualifiers_", 20 }, { "Properties_", 21 }, { "Methods_", 22 },
            { "Derivation_", 23 }, { "Path_", 24 }, { "Security_", 25 },
        };
        return make_wbem_typeinfo(i, IID_ISWbemObject, "ISWbemObject", tab, sizeof tab / sizeof *tab, ti);
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT count, LCID, DISPID *ids) override
    {
        if (!names || !count || !ids) return E_INVALIDARG;
        static const disp_entry tab[] = {
            { "Put_", 1 }, { "PutAsync_", 2 }, { "Delete_", 3 }, { "DeleteAsync_", 4 },
            { "Instances_", 5 }, { "InstancesAsync_", 6 }, { "Subclasses_", 7 }, { "SubclassesAsync_", 8 },
            { "Associators_", 9 }, { "AssociatorsAsync_", 10 }, { "References_", 11 }, { "ReferencesAsync_", 12 },
            { "ExecMethod_", 13 }, { "ExecMethodAsync_", 14 }, { "Clone_", 15 }, { "GetObjectText_", 16 },
            { "SpawnDerivedClass_", 17 }, { "SpawnInstance_", 18 }, { "CompareTo_", 19 },
            { "Qualifiers_", 20 }, { "Properties_", 21 }, { "Methods_", 22 },
            { "Derivation_", 23 }, { "Path_", 24 }, { "Security_", 25 },
        };
        HRESULT lhr = lookup_dispid(tab, sizeof tab / sizeof *tab, names, count, ids);
        if (lhr == S_OK || lhr == E_POINTER || lhr == E_INVALIDARG) return lhr;
        WCHAR *n0 = nullptr;
        if (!tt_probe_peek_copy(&n0, &names[0], sizeof n0)) return E_POINTER;
        if (!n0) return DISP_E_UNKNOWNNAME;
        std::u16string nm16;
        if (!probe_bstr_copy(n0, &nm16)) return E_POINTER;
        /* Dynamic WMI property lookup on the underlying IWbemClassObject */
        if (SUCCEEDED(obj_->Get((LPCWSTR)nm16.c_str(), 0, nullptr, nullptr, nullptr))) {
            std::u16string pn = nm16;
            pthread_mutex_lock(&dyn_lock_);
            DISPID found = DISPID_UNKNOWN_;
            for (size_t i = 0; i < dyn_props_.size(); i++) {
                if (ieq_u16(dyn_props_[i], pn)) { found = DYN_PROP_BASE + (DISPID)i; break; }
            }
            if (found == DISPID_UNKNOWN_) {
                if (!tt::try_vec_grow(dyn_props_, dyn_props_.size() + 1)) {
                    pthread_mutex_unlock(&dyn_lock_);
                    return E_OUTOFMEMORY;
                }
                found = DYN_PROP_BASE + (DISPID)dyn_props_.size();
                dyn_props_.push_back(std::move(pn));
            }
            pthread_mutex_unlock(&dyn_lock_);
            if (!wb_poke(&ids[0], found)) return E_POINTER;
            return count == 1 ? S_OK : DISP_E_UNKNOWNNAME;
        }
        /* Dynamic WMI method lookup on the underlying IWbemClassObject */
        if (SUCCEEDED(obj_->GetMethod((LPCWSTR)nm16.c_str(), 0, nullptr, nullptr))) {
            std::u16string mn = std::move(nm16);
            pthread_mutex_lock(&dyn_lock_);
            DISPID found = DISPID_UNKNOWN_;
            for (size_t i = 0; i < dyn_methods_.size(); i++) {
                if (ieq_u16(dyn_methods_[i], mn)) { found = DYN_METHOD_BASE + (DISPID)i; break; }
            }
            if (found == DISPID_UNKNOWN_) {
                if (!tt::try_vec_grow(dyn_methods_, dyn_methods_.size() + 1)) {
                    pthread_mutex_unlock(&dyn_lock_);
                    return E_OUTOFMEMORY;
                }
                found = DYN_METHOD_BASE + (DISPID)dyn_methods_.size();
                dyn_methods_.push_back(std::move(mn));
            }
            pthread_mutex_unlock(&dyn_lock_);
            if (!wb_poke(&ids[0], found)) return E_POINTER;
            return count == 1 ? S_OK : DISP_E_UNKNOWNNAME;
        }
        return DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        tt::SelfPin<SWbemObject> self_pin(this);
        DispSnap dp; HRESULT phr = S_OK;
        if (!dp.init(p, res, ei, argerr, &phr)) return phr;
        if (id >= DYN_PROP_BASE) {
            size_t idx = (size_t)(id - DYN_PROP_BASE);
            BSTR pn_raw = nullptr;
            {
                std::u16string tmp;
                pthread_mutex_lock(&dyn_lock_);
                if (idx >= dyn_props_.size()) { pthread_mutex_unlock(&dyn_lock_); return DISP_E_MEMBERNOTFOUND; }
                if (!tt::try_str_reserve(tmp, dyn_props_[idx].size())) { pthread_mutex_unlock(&dyn_lock_); return E_OUTOFMEMORY; }
                tmp = dyn_props_[idx];
                pthread_mutex_unlock(&dyn_lock_);
                pn_raw = tt_alloc_bstr(tmp);
            }
            if (!pn_raw) return E_OUTOFMEMORY;
            BstrGuard pn(pn_raw);
            if (flags & (DISPATCH_PROPERTYPUT_ | DISPATCH_PROPERTYPUTREF_)) {
                BoxVar v;
                if (!v.v) return E_OUTOFMEMORY;
                HRESULT hr = disp_put_arg(dp, v.v);
                if (SUCCEEDED(hr)) hr = obj_->Put(pn.b, 0, v.v, 0);
                return hr;
            }
            if (!res) return S_OK;
            BoxVar out_v;
            if (!out_v.v) return E_OUTOFMEMORY;
            HRESULT hr = obj_->Get(pn.b, 0, out_v.v, nullptr, nullptr);
            if (SUCCEEDED(hr)) {
                VARIANT staged = *out_v.v;
                if (!wb_poke(res, staged)) return E_POINTER;
                tt_VariantInit(out_v.v);
            }
            return hr;
        }
        if (id >= DYN_METHOD_BASE) {
            size_t idx = (size_t)(id - DYN_METHOD_BASE);
            BSTR m_raw = nullptr;
            {
                std::u16string mn;
                pthread_mutex_lock(&dyn_lock_);
                if (idx >= dyn_methods_.size()) { pthread_mutex_unlock(&dyn_lock_); return DISP_E_MEMBERNOTFOUND; }
                if (!tt::try_str_reserve(mn, dyn_methods_[idx].size())) { pthread_mutex_unlock(&dyn_lock_); return E_OUTOFMEMORY; }
                mn = dyn_methods_[idx];
                pthread_mutex_unlock(&dyn_lock_);
                m_raw = tt_alloc_bstr(mn);
            }
            if (!m_raw) return E_OUTOFMEMORY;
            BstrGuard m(m_raw);
            OwnComGuard<ISWbemObject> in_disp;
            if (dp.cArgs > 0) {
                IWbemClassObject *in_sig_raw = nullptr;
                if (SUCCEEDED(obj_->GetMethod(m.b, 0, &in_sig_raw, nullptr)) && in_sig_raw) {
                    OwnComGuard<IWbemClassObject> in_sig(in_sig_raw);
                    IWbemClassObject *in_inst_raw = nullptr;
                    if (SUCCEEDED(in_sig.p->SpawnInstance(0, &in_inst_raw)) && in_inst_raw) {
                        OwnComGuard<IWbemClassObject> in_inst(in_inst_raw);
                        if (SUCCEEDED(in_sig.p->BeginEnumeration(WBEM_FLAG_NONSYSTEM_ONLY))) {
                            struct EnumEnd {
                                IWbemClassObject *sig;
                                tt::UnwindUndo u_;
                                static void drop(void *x) { if (x && !tt_unwind_ending) static_cast<IWbemClassObject *>(x)->EndEnumeration(); }
                                __attribute__((always_inline)) explicit EnumEnd(IWbemClassObject *s) : sig(s), u_(s, drop) {}
                                __attribute__((always_inline)) ~EnumEnd()
                                {
                                    u_.back();
                                    u_.end();
                                    IWbemClassObject *old = sig;
                                    sig = nullptr;
                                    if (old && !tt_unwind_ending) old->EndEnumeration();
                                }
                            } enum_end(in_sig.p);
                            UINT ai = 0;
                            while (ai < dp.cArgs) {
                                BSTR pname_raw = nullptr;
                                if (in_sig.p->Next(0, &pname_raw, nullptr, nullptr, nullptr) != S_OK || !pname_raw) {
                                    if (pname_raw) tt_SysFreeString(pname_raw);
                                    break;
                                }
                                BstrGuard pname(pname_raw);
                                VARIANT av;
                                if (disp_arg(dp, ai, &av)) {
                                    BoxVar iv;
                                    if (iv.v && SUCCEEDED(variant_copy_ind(iv.v, &av)))
                                        in_inst.p->Put(pname.b, 0, iv.v, 0);
                                }
                                ai++;
                            }
                        }
                        in_disp.reset(SWbemObject::create(in_inst.p, svc_));
                    }
                }
            }
            ISWbemObject *out_raw = nullptr;
            HRESULT hr = ExecMethod_(m.b, in_disp.p, 0, nullptr, &out_raw);
            OwnComGuard<ISWbemObject> out_obj(out_raw);
            if (SUCCEEDED(hr) && out_obj.p && res) {
                tt::ComPtr<SWbemObject> ours = SWbemObject::acquire(out_obj.p);
                BoxVar rv;
                if (ours && rv.v && SUCCEEDED(ours->inner()->Get((LPCWSTR)u"ReturnValue", 0, rv.v, nullptr, nullptr))) {
                    VARIANT staged = *rv.v;
                    if (!wb_poke(res, staged)) return E_POINTER;
                    tt_VariantInit(rv.v);
                } else {
                    return set_result_disp(res, out_obj.detach());
                }
            }
            return hr;
        }
        switch (id) {
        case 1: { ISWbemObjectPath *op = nullptr; HRESULT hr = Put_(disp_arg_long(dp, 0, 0), disp_arg_disp(dp, 1), &op); if (SUCCEEDED(hr)) hr = set_result_disp(res, op); return hr; }
        case 2: return PutAsync_(disp_arg_disp(dp, 0), disp_arg_long(dp, 1, 0), disp_arg_disp(dp, 2), disp_arg_disp(dp, 3));
        case 3: return Delete_(disp_arg_long(dp, 0, 0), disp_arg_disp(dp, 1));
        case 4: return DeleteAsync_(disp_arg_disp(dp, 0), disp_arg_long(dp, 1, 0), disp_arg_disp(dp, 2), disp_arg_disp(dp, 3));
        case 5: { ISWbemObjectSet *s = nullptr; HRESULT hr = Instances_(disp_arg_long(dp, 0, WBEM_FLAG_RETURN_IMMEDIATELY), disp_arg_disp(dp, 1), &s); if (SUCCEEDED(hr)) hr = set_result_disp(res, s); return hr; }
        case 6: return InstancesAsync_(disp_arg_disp(dp, 0), disp_arg_long(dp, 1, 0), disp_arg_disp(dp, 2), disp_arg_disp(dp, 3));
        case 7: { ISWbemObjectSet *s = nullptr; HRESULT hr = Subclasses_(disp_arg_long(dp, 0, WBEM_FLAG_RETURN_IMMEDIATELY), disp_arg_disp(dp, 1), &s); if (SUCCEEDED(hr)) hr = set_result_disp(res, s); return hr; }
        case 8: return SubclassesAsync_(disp_arg_disp(dp, 0), disp_arg_long(dp, 1, 0), disp_arg_disp(dp, 2), disp_arg_disp(dp, 3));
        case 9: {
            DispBstr a(dp, 0), rc(dp, 1), rr(dp, 2), r(dp, 3), raq(dp, 6), rq(dp, 7);
            if (!a.ok || !rc.ok || !rr.ok || !r.ok || !raq.ok || !rq.ok) return DISP_E_TYPEMISMATCH;
            ISWbemObjectSet *s = nullptr;
            HRESULT hr = Associators_(a, rc, rr, r, disp_arg_long(dp, 4, 0) ? VARIANT_TRUE : VARIANT_FALSE,
                                      disp_arg_long(dp, 5, 0) ? VARIANT_TRUE : VARIANT_FALSE, raq, rq,
                                      disp_arg_long(dp, 8, WBEM_FLAG_RETURN_IMMEDIATELY), disp_arg_disp(dp, 9), &s);
            if (SUCCEEDED(hr)) hr = set_result_disp(res, s);
            return hr;
        }
        case 10: {
            DispBstr a(dp, 1), rc(dp, 2), rr(dp, 3), r(dp, 4), raq(dp, 7), rq(dp, 8);
            if (!a.ok || !rc.ok || !rr.ok || !r.ok || !raq.ok || !rq.ok) return DISP_E_TYPEMISMATCH;
            return AssociatorsAsync_(disp_arg_disp(dp, 0), a, rc, rr, r,
                                     disp_arg_long(dp, 5, 0) ? VARIANT_TRUE : VARIANT_FALSE,
                                     disp_arg_long(dp, 6, 0) ? VARIANT_TRUE : VARIANT_FALSE, raq, rq,
                                     disp_arg_long(dp, 9, 0), disp_arg_disp(dp, 10), disp_arg_disp(dp, 11));
        }
        case 11: {
            DispBstr rc(dp, 0), r(dp, 1), rq(dp, 4);
            if (!rc.ok || !r.ok || !rq.ok) return DISP_E_TYPEMISMATCH;
            ISWbemObjectSet *s = nullptr;
            HRESULT hr = References_(rc, r, disp_arg_long(dp, 2, 0) ? VARIANT_TRUE : VARIANT_FALSE,
                                     disp_arg_long(dp, 3, 0) ? VARIANT_TRUE : VARIANT_FALSE, rq,
                                     disp_arg_long(dp, 5, WBEM_FLAG_RETURN_IMMEDIATELY), disp_arg_disp(dp, 6), &s);
            if (SUCCEEDED(hr)) hr = set_result_disp(res, s);
            return hr;
        }
        case 12: {
            DispBstr rc(dp, 1), r(dp, 2), rq(dp, 5);
            if (!rc.ok || !r.ok || !rq.ok) return DISP_E_TYPEMISMATCH;
            return ReferencesAsync_(disp_arg_disp(dp, 0), rc, r,
                                    disp_arg_long(dp, 3, 0) ? VARIANT_TRUE : VARIANT_FALSE,
                                    disp_arg_long(dp, 4, 0) ? VARIANT_TRUE : VARIANT_FALSE, rq,
                                    disp_arg_long(dp, 6, 0), disp_arg_disp(dp, 7), disp_arg_disp(dp, 8));
        }
        case 13: {
            DispBstr method(dp, 0, true);
            if (!method.ok) return DISP_E_TYPEMISMATCH;
            ISWbemObject *o = nullptr;
            HRESULT hr = ExecMethod_(method, disp_arg_disp(dp, 1), disp_arg_long(dp, 2, 0), disp_arg_disp(dp, 3), &o);
            if (SUCCEEDED(hr)) hr = set_result_disp(res, o);
            return hr;
        }
        case 14: {
            DispBstr m(dp, 1, true);
            if (!m.ok) return DISP_E_TYPEMISMATCH;
            return ExecMethodAsync_(disp_arg_disp(dp, 0), m, disp_arg_disp(dp, 2), disp_arg_long(dp, 3, 0), disp_arg_disp(dp, 4), disp_arg_disp(dp, 5));
        }
        case 15: { ISWbemObject *c = nullptr; HRESULT hr = Clone_(&c); if (SUCCEEDED(hr)) hr = set_result_disp(res, c); return hr; }
        case 16: { BSTR t = nullptr; HRESULT hr = GetObjectText_(disp_arg_long(dp, 0, 0), &t); if (SUCCEEDED(hr)) hr = set_result_bstr(res, t); return hr; }
        case 17: { ISWbemObject *c = nullptr; HRESULT hr = SpawnDerivedClass_(disp_arg_long(dp, 0, 0), &c); if (SUCCEEDED(hr)) hr = set_result_disp(res, c); return hr; }
        case 18: { ISWbemObject *c = nullptr; HRESULT hr = SpawnInstance_(disp_arg_long(dp, 0, 0), &c); if (SUCCEEDED(hr)) hr = set_result_disp(res, c); return hr; }
        case 19: { VARIANT_BOOL vb = VARIANT_FALSE; HRESULT hr = CompareTo_(disp_arg_disp(dp, 0), disp_arg_long(dp, 1, 0), &vb); if (SUCCEEDED(hr)) hr = set_result_bool(res, vb); return hr; }
        case 20: { ISWbemQualifierSet *q = nullptr; HRESULT hr = get_Qualifiers_(&q); if (SUCCEEDED(hr)) hr = set_result_disp(res, q); return hr; }
        case 21: { ISWbemPropertySet *ps = nullptr; HRESULT hr = get_Properties_(&ps); if (SUCCEEDED(hr)) hr = set_result_disp(res, ps); return hr; }
        case 22: { ISWbemMethodSet *ms = nullptr; HRESULT hr = get_Methods_(&ms); if (SUCCEEDED(hr)) hr = set_result_disp(res, ms); return hr; }
        case 23: { return res ? get_Derivation_(res) : S_OK; }
        case 24: { ISWbemObjectPath *op = nullptr; HRESULT hr = get_Path_(&op); if (SUCCEEDED(hr)) hr = set_result_disp(res, op); return hr; }
        case 25: { ISWbemSecurity *s = nullptr; HRESULT hr = get_Security_(&s); if (SUCCEEDED(hr)) hr = set_result_disp(res, s); return hr; }
        default: return DISP_E_MEMBERNOTFOUND;
        }
    }
    HRESULT WINAPI Put_(LONG, IDispatch *, ISWbemObjectPath **p) override { if (p && tt_mem_writable(p, sizeof(void *))) *p = nullptr; return WBEM_E_ACCESS_DENIED; }
    HRESULT WINAPI PutAsync_(IDispatch *sink, LONG flags, IDispatch *nvs, IDispatch *ctx) override;
    HRESULT WINAPI Delete_(LONG, IDispatch *) override { return WBEM_E_ACCESS_DENIED; }
    HRESULT WINAPI DeleteAsync_(IDispatch *sink, LONG flags, IDispatch *nvs, IDispatch *ctx) override;
    HRESULT WINAPI Instances_(LONG flags, IDispatch *nvs, ISWbemObjectSet **s) override;
    HRESULT WINAPI InstancesAsync_(IDispatch *sink, LONG flags, IDispatch *nvs, IDispatch *ctx) override;
    HRESULT WINAPI Subclasses_(LONG flags, IDispatch *nvs, ISWbemObjectSet **s) override;
    HRESULT WINAPI SubclassesAsync_(IDispatch *sink, LONG flags, IDispatch *nvs, IDispatch *ctx) override;
    HRESULT WINAPI Associators_(BSTR a, BSTR rc, BSTR rr, BSTR r, VARIANT_BOOL co, VARIANT_BOOL so, BSTR raq, BSTR rq, LONG flags, IDispatch *nvs, ISWbemObjectSet **s) override;
    HRESULT WINAPI AssociatorsAsync_(IDispatch *sink, BSTR a, BSTR rc, BSTR rr, BSTR r, VARIANT_BOOL co, VARIANT_BOOL so, BSTR raq, BSTR rq, LONG flags, IDispatch *nvs, IDispatch *ctx) override;
    HRESULT WINAPI References_(BSTR rc, BSTR r, VARIANT_BOOL co, VARIANT_BOOL so, BSTR rq, LONG flags, IDispatch *nvs, ISWbemObjectSet **s) override;
    HRESULT WINAPI ReferencesAsync_(IDispatch *sink, BSTR rc, BSTR r, VARIANT_BOOL co, VARIANT_BOOL so, BSTR rq, LONG flags, IDispatch *nvs, IDispatch *ctx) override;
    HRESULT WINAPI ExecMethod_(BSTR method, IDispatch *in, LONG flags, IDispatch *nvs, ISWbemObject **o) override;
    HRESULT WINAPI ExecMethodAsync_(IDispatch *sink, BSTR method, IDispatch *in, LONG flags, IDispatch *nvs, IDispatch *ctx) override;
    HRESULT WINAPI Clone_(ISWbemObject **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        IWbemClassObject *c = nullptr;
        HRESULT hr = obj_->Clone(&c);
        if (FAILED(hr) || !c) return FAILED(hr) ? hr : WBEM_E_FAILED;
        ISWbemObject *res = SWbemObject::create(c, svc_);
        c->Release();
        return wb_poke_com(out, res);
    }
    HRESULT WINAPI GetObjectText_(LONG flags, BSTR *text) override
    {
        if (!text || !tt_poke_zero(text, sizeof(*text))) return E_POINTER;
        BSTR b = nullptr;
        HRESULT hr = obj_->GetObjectText(flags, &b);
        if (SUCCEEDED(hr) && b) return wb_poke_bstr(text, b);
        return hr;
    }
    HRESULT WINAPI SpawnDerivedClass_(LONG flags, ISWbemObject **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        IWbemClassObject *c = nullptr;
        HRESULT hr = obj_->SpawnDerivedClass(flags, &c);
        if (FAILED(hr) || !c) return FAILED(hr) ? hr : WBEM_E_FAILED;
        ISWbemObject *res = SWbemObject::create(c, svc_);
        c->Release();
        return wb_poke_com(out, res);
    }
    HRESULT WINAPI SpawnInstance_(LONG flags, ISWbemObject **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        IWbemClassObject *c = nullptr;
        HRESULT hr = obj_->SpawnInstance(flags, &c);
        if (FAILED(hr) || !c) return FAILED(hr) ? hr : WBEM_E_FAILED;
        ISWbemObject *res = SWbemObject::create(c, svc_);
        c->Release();
        return wb_poke_com(out, res);
    }
    HRESULT WINAPI CompareTo_(IDispatch *other, LONG flags, VARIANT_BOOL *res) override
    {
        if (!res || !tt_mem_writable(res, sizeof(*res))) return E_POINTER;
        if (!other) return E_INVALIDARG;
        tt::ComPtr<SWbemObject> ours = SWbemObject::acquire(other);
        if (!ours) return E_INVALIDARG;   /* never asked for an interface: what a foreign object hands out cannot be released safely */
        HRESULT hr = obj_->CompareTo(flags, ours->inner());
        if (FAILED(hr)) return hr;
        VARIANT_BOOL b = (hr == WBEM_S_SAME) ? VARIANT_TRUE : VARIANT_FALSE;
        return wb_poke(res, b) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_Qualifiers_(ISWbemQualifierSet **q) override
    {
        if (!q || !tt_poke_zero(q, sizeof(*q))) return E_POINTER;
        IWbemQualifierSet *qs = nullptr;
        HRESULT hr = obj_->GetQualifierSet(&qs);
        if (FAILED(hr) || !qs) return FAILED(hr) ? hr : WBEM_E_FAILED;
        ISWbemQualifierSet *res = new (std::nothrow) SWbemQualifierSet(qs);
        qs->Release();
        return wb_poke_com(q, res);
    }
    HRESULT WINAPI get_Properties_(ISWbemPropertySet **p) override
    {
        if (!p || !tt_poke_zero(p, sizeof(*p))) return E_POINTER;
        return wb_poke_com(p, static_cast<ISWbemPropertySet *>(new (std::nothrow) SWbemPropertySet(obj_)));
    }
    HRESULT WINAPI get_Methods_(ISWbemMethodSet **m) override;
    HRESULT WINAPI get_Derivation_(VARIANT *arr) override
    {
        if (!arr || !tt_mem_writable(arr, sizeof(*arr))) return E_POINTER;
        VARIANT tmp; tt_VariantInit(&tmp);
        HRESULT hr = obj_->Get((LPCWSTR)u"__DERIVATION", 0, &tmp, nullptr, nullptr);
        if (SUCCEEDED(hr) && !wb_poke(arr, tmp)) { tt_VariantClear(&tmp); return E_POINTER; }
        return hr;
    }
    HRESULT WINAPI get_Path_(ISWbemObjectPath **path) override
    {
        if (!path || !tt_poke_zero(path, sizeof(*path))) return E_POINTER;
        return wb_poke_com(path, static_cast<ISWbemObjectPath *>(new (std::nothrow) SWbemObjectPath(obj_)));
    }
    HRESULT WINAPI get_Security_(ISWbemSecurity **sec) override
    {
        if (!sec || !tt_poke_zero(sec, sizeof(*sec))) return E_POINTER;
        return wb_poke_com(sec, static_cast<ISWbemSecurity *>(new (std::nothrow) SWbemSecurity()));
    }
};

/* ------------------------------------------------------------------ ISWbemMethod / ISWbemMethodSet */

class SWbemMethod final : public tt::Com<SWbemMethod, ISWbemMethod> {
    IWbemClassObject *obj_;
    BSTR name_;
public:
    SWbemMethod(IWbemClassObject *obj, BSTR name) : obj_(obj), name_(tt_SysAllocString(name)) { obj_->AddRef(); }
    ~SWbemMethod() { obj_->Release(); tt_SysFreeString(name_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ISWbemMethod, &IID_IDispatch_ }); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        static const disp_entry tab[] = {
            { "Name", 1 }, { "Origin", 2 }, { "InParameters", 3 }, { "OutParameters", 4 }, { "Qualifiers_", 5 }
        };
        return make_wbem_typeinfo(i, IID_ISWbemMethod, "ISWbemMethod", tab, 5, ti);
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const disp_entry tab[] = {
            { "Name", 1 }, { "Origin", 2 }, { "InParameters", 3 }, { "OutParameters", 4 }, { "Qualifiers_", 5 }
        };
        return lookup_dispid(tab, 5, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        DispSnap dp; HRESULT phr = S_OK;
        if (!dp.init(p, res, ei, argerr, &phr)) return phr;
        switch (id) {
        case 1: { BSTR s = nullptr; HRESULT hr = get_Name(&s); if (SUCCEEDED(hr)) hr = set_result_bstr(res, s); return hr; }
        case 2: { BSTR s = nullptr; HRESULT hr = get_Origin(&s); if (SUCCEEDED(hr)) hr = set_result_bstr(res, s); return hr; }
        case 3: { ISWbemObject *o = nullptr; HRESULT hr = get_InParameters(&o); if (SUCCEEDED(hr)) hr = set_result_disp(res, o); return hr; }
        case 4: { ISWbemObject *o = nullptr; HRESULT hr = get_OutParameters(&o); if (SUCCEEDED(hr)) hr = set_result_disp(res, o); return hr; }
        case 5: { ISWbemQualifierSet *q = nullptr; HRESULT hr = get_Qualifiers_(&q); if (SUCCEEDED(hr)) hr = set_result_disp(res, q); return hr; }
        default: return DISP_E_MEMBERNOTFOUND;
        }
    }
    HRESULT WINAPI get_Name(BSTR *name) override
    {
        if (!name || !tt_mem_writable(name, sizeof(*name))) return E_POINTER;
        return wb_poke_bstr(name, tt_SysAllocString(name_));
    }
    HRESULT WINAPI get_Origin(BSTR *origin) override
    {
        if (!origin || !tt_poke_zero(origin, sizeof(*origin))) return E_POINTER;
        BSTR b = nullptr;
        HRESULT hr = obj_->GetMethodOrigin(name_, &b);
        if (SUCCEEDED(hr) && b) return wb_poke_bstr(origin, b);
        return hr;
    }
    HRESULT WINAPI get_InParameters(ISWbemObject **in_params) override
    {
        if (!in_params || !tt_poke_zero(in_params, sizeof(*in_params))) return E_POINTER;
        IWbemClassObject *in = nullptr;
        HRESULT hr = obj_->GetMethod(name_, 0, &in, nullptr);
        if (FAILED(hr)) return hr;
        if (in) {
            ISWbemObject *res = SWbemObject::create(in);
            in->Release();
            return wb_poke_com(in_params, res);
        }
        return S_OK;
    }
    HRESULT WINAPI get_OutParameters(ISWbemObject **out_params) override
    {
        if (!out_params || !tt_poke_zero(out_params, sizeof(*out_params))) return E_POINTER;
        IWbemClassObject *out = nullptr;
        HRESULT hr = obj_->GetMethod(name_, 0, nullptr, &out);
        if (FAILED(hr)) return hr;
        if (out) {
            ISWbemObject *res = SWbemObject::create(out);
            out->Release();
            return wb_poke_com(out_params, res);
        }
        return S_OK;
    }
    HRESULT WINAPI get_Qualifiers_(ISWbemQualifierSet **quals) override
    {
        if (!quals || !tt_poke_zero(quals, sizeof(*quals))) return E_POINTER;
        IWbemQualifierSet *qs = nullptr;
        HRESULT hr = obj_->GetMethodQualifierSet(name_, &qs);
        if (FAILED(hr) || !qs) return FAILED(hr) ? hr : WBEM_E_FAILED;
        ISWbemQualifierSet *res = new (std::nothrow) SWbemQualifierSet(qs);
        qs->Release();
        return wb_poke_com(quals, res);
    }
};

class SWbemMethodSet final : public tt::Com<SWbemMethodSet, ISWbemMethodSet> {
    IWbemClassObject *obj_;
public:
    explicit SWbemMethodSet(IWbemClassObject *obj) : obj_(obj) { obj_->AddRef(); }
    ~SWbemMethodSet() { obj_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ISWbemMethodSet, &IID_IDispatch_ }); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        static const disp_entry tab[] = { { "_NewEnum", DISPID_NEWENUM_ }, { "Item", DISPID_VALUE_ }, { "Count", 1 } };
        return make_wbem_typeinfo(i, IID_ISWbemMethodSet, "ISWbemMethodSet", tab, 3, ti);
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const disp_entry tab[] = { { "_NewEnum", DISPID_NEWENUM_ }, { "Item", DISPID_VALUE_ }, { "Count", 1 } };
        return lookup_dispid(tab, 3, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        tt::SelfPin<SWbemMethodSet> self_pin(this);
        DispSnap dp; HRESULT phr = S_OK;
        if (!dp.init(p, res, ei, argerr, &phr)) return phr;
        switch (id) {
        case DISPID_NEWENUM_: { tt::IUnknown *u = nullptr; HRESULT hr = get__NewEnum(&u); if (SUCCEEDED(hr)) hr = set_result_unk(res, u); return hr; }
        case DISPID_VALUE_: {
            DispBstr nm(dp, 0, true);
            if (!nm.ok) return DISP_E_TYPEMISMATCH;
            ISWbemMethod *m = nullptr;
            HRESULT hr = Item(nm, disp_arg_long(dp, 1, 0), &m);
            if (SUCCEEDED(hr)) hr = set_result_disp(res, m);
            return hr;
        }
        case 1: { LONG c = 0; HRESULT hr = get_Count(&c); if (SUCCEEDED(hr)) hr = set_result_i4(res, c); return hr; }
        default: return DISP_E_MEMBERNOTFOUND;
        }
    }
    HRESULT WINAPI get__NewEnum(tt::IUnknown **unk) override
    {
        if (!unk || !tt_poke_zero(unk, sizeof(*unk))) return E_POINTER;
        std::vector<VARIANT> items;
        if (SUCCEEDED(obj_->BeginMethodEnumeration(0))) {
            BSTR nm = nullptr;
            while (obj_->NextMethod(0, &nm, nullptr, nullptr) == S_OK) {
                if (nm) {
                    if (!tt::try_vec_grow(items, items.size() + 1)) {
                        tt_SysFreeString(nm); obj_->EndMethodEnumeration();
                        for (auto &it : items) tt_VariantClear(&it);
                        return E_OUTOFMEMORY;
                    }
                    auto *m = new (std::nothrow) SWbemMethod(obj_, nm);
                    tt_SysFreeString(nm); nm = nullptr;
                    if (!m) { obj_->EndMethodEnumeration(); for (auto &it : items) tt_VariantClear(&it); return E_OUTOFMEMORY; }
                    VARIANT v; tt_VariantInit(&v); v.vt = VT_DISPATCH;
                    v.pdispVal = m;
                    items.push_back(v);
                }
            }
            obj_->EndMethodEnumeration();
        }
        auto *ve = new (std::nothrow) VariantEnum(std::move(items));
        if (!ve) { for (auto &it : items) tt_VariantClear(&it); return E_OUTOFMEMORY; }
        return wb_poke_com(unk, static_cast<tt::IUnknown *>(ve));
    }
    HRESULT WINAPI Item(BSTR name, LONG flags, ISWbemMethod **method) override
    {
        if (!name || !method || flags != 0 || !tt_poke_zero(method, sizeof(*method))) return WBEM_E_INVALID_PARAMETER;
        std::u16string nm;
        if (!probe_bstr_copy(name, &nm)) return WBEM_E_INVALID_PARAMETER;
        HRESULT hr = obj_->GetMethod((LPCWSTR)nm.c_str(), 0, nullptr, nullptr);
        if (FAILED(hr)) return hr;
        return wb_poke_com(method, static_cast<ISWbemMethod *>(new (std::nothrow) SWbemMethod(obj_, (BSTR)nm.c_str())), WBEM_E_INVALID_PARAMETER);
    }
    HRESULT WINAPI get_Count(LONG *count) override
    {
        if (!count || !tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        LONG n = 0;
        if (SUCCEEDED(obj_->BeginMethodEnumeration(0))) {
            while (obj_->NextMethod(0, nullptr, nullptr, nullptr) == S_OK) n++;
            obj_->EndMethodEnumeration();
        }
        return wb_poke(count, n) ? S_OK : E_POINTER;
    }
};

HRESULT WINAPI SWbemObject::get_Methods_(ISWbemMethodSet **m)
{
    if (!m || !tt_poke_zero(m, sizeof(*m))) return E_POINTER;
    return wb_poke_com(m, static_cast<ISWbemMethodSet *>(new (std::nothrow) SWbemMethodSet(obj_)));
}

/* ------------------------------------------------------------------ ISWbemObjectSet */

class SWbemObjectSet final : public tt::Com<SWbemObjectSet, ISWbemObjectSet> {
    LONG own_refs_ = 1;
    std::vector<IWbemClassObject *> objs_;
    IWbemServices *svc_ = nullptr;
    HRESULT err_ = S_OK;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SWbemObjectSet *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        while (!self->objs_.empty()) {
            IWbemClassObject *o = self->objs_.back();
            self->objs_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (o) tt::com_release_safe(o);
        }
        if (IWbemServices *s = self->svc_) {
            self->svc_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(s);
        }
        retry.end();
        delete self;
    }
public:
    explicit SWbemObjectSet(IEnumWbemClassObject *en, IWbemServices *svc = nullptr) : svc_(svc)
    {
        if (svc_) svc_->AddRef();
        if (!en) return;
        for (;;) {
            IWbemClassObject *o = nullptr; ULONG got = 0;
            HRESULT hr = en->Next(-1 /* WBEM_INFINITE */, 1, &o, &got);
            if (FAILED(hr)) { err_ = hr; break; }
            if (got == 0 || !o) break;
            objs_.push_back(o);
            if (hr == WBEM_S_FALSE) break;
        }
    }
    ~SWbemObjectSet() = default;
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ISWbemObjectSet, &IID_IDispatch_ }); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        static const disp_entry tab[] = {
            { "_NewEnum", DISPID_NEWENUM_ }, { "Item", DISPID_VALUE_ }, { "Count", 1 },
            { "Security_", 4 }, { "ItemIndex", 5 }
        };
        return make_wbem_typeinfo(i, IID_ISWbemObjectSet, "ISWbemObjectSet", tab, 5, ti);
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const disp_entry tab[] = {
            { "_NewEnum", DISPID_NEWENUM_ }, { "Item", DISPID_VALUE_ }, { "Count", 1 },
            { "Security_", 4 }, { "ItemIndex", 5 }
        };
        return lookup_dispid(tab, 5, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        tt::SelfPin<SWbemObjectSet> self_pin(this);
        DispSnap dp; HRESULT phr = S_OK;
        if (!dp.init(p, res, ei, argerr, &phr)) return phr;
        switch (id) {
        case DISPID_NEWENUM_: { tt::IUnknown *u = nullptr; HRESULT hr = get__NewEnum(&u); if (SUCCEEDED(hr)) hr = set_result_unk(res, u); return hr; }
        case DISPID_VALUE_: {
            DispBstr path(dp, 0, true);
            if (!path.ok) return DISP_E_TYPEMISMATCH;
            ISWbemObject *o = nullptr;
            HRESULT hr = Item(path, disp_arg_long(dp, 1, 0), &o);
            if (SUCCEEDED(hr)) hr = set_result_disp(res, o);
            return hr;
        }
        case 1: { LONG c = 0; HRESULT hr = get_Count(&c); if (SUCCEEDED(hr)) hr = set_result_i4(res, c); return hr; }
        case 4: { ISWbemSecurity *s = nullptr; HRESULT hr = get_Security_(&s); if (SUCCEEDED(hr)) hr = set_result_disp(res, s); return hr; }
        case 5: { ISWbemObject *o = nullptr; HRESULT hr = ItemIndex(disp_arg_long(dp, 0, -1), &o); if (SUCCEEDED(hr)) hr = set_result_disp(res, o); return hr; }
        default: return DISP_E_MEMBERNOTFOUND;
        }
    }
    HRESULT WINAPI get__NewEnum(tt::IUnknown **unk) override
    {
        if (!unk || !tt_poke_zero(unk, sizeof(*unk))) return E_POINTER;
        if (FAILED(err_)) return err_;
        std::vector<VARIANT> items;
        if (!objs_.empty() && !tt::try_vec_grow(items, objs_.size())) return E_OUTOFMEMORY;
        for (IWbemClassObject *o : objs_) {
            auto *so = SWbemObject::create(o, svc_);
            if (!so) { for (auto &it : items) tt_VariantClear(&it); return E_OUTOFMEMORY; }
            VARIANT v; tt_VariantInit(&v); v.vt = VT_DISPATCH;
            v.pdispVal = so;
            items.push_back(v);
        }
        auto *ve = new (std::nothrow) VariantEnum(std::move(items));
        if (!ve) { for (auto &it : items) tt_VariantClear(&it); return E_OUTOFMEMORY; }
        return wb_poke_com(unk, static_cast<tt::IUnknown *>(ve));
    }
    HRESULT WINAPI Item(BSTR path, LONG flags, ISWbemObject **obj) override
    {
        if (!path || !obj || flags != 0 || !tt_poke_zero(obj, sizeof(*obj))) return WBEM_E_INVALID_PARAMETER;
        std::u16string target;
        if (!probe_bstr_copy(path, &target)) return WBEM_E_INVALID_PARAMETER;
        if (FAILED(err_)) return err_;
        for (IWbemClassObject *o : objs_) {
            VARIANT v; tt_VariantInit(&v);
            if (SUCCEEDED(o->Get((LPCWSTR)u"__RELPATH", 0, &v, nullptr, nullptr)) && v.vt == VT_BSTR && v.bstrVal) {
                if (ieq_u16(target, (const char16_t *)v.bstrVal)) {
                    tt_VariantClear(&v);
                    return wb_poke_com(obj, static_cast<ISWbemObject *>(SWbemObject::create(o, svc_)), WBEM_E_INVALID_PARAMETER);
                }
            }
            tt_VariantClear(&v);
        }
        return WBEM_E_NOT_FOUND;
    }
    HRESULT WINAPI get_Count(LONG *count) override
    {
        if (!count || !tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        if (FAILED(err_)) return err_;
        LONG n = (LONG)objs_.size();
        return wb_poke(count, n) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_Security_(ISWbemSecurity **sec) override
    {
        if (!sec || !tt_poke_zero(sec, sizeof(*sec))) return E_POINTER;
        return wb_poke_com(sec, static_cast<ISWbemSecurity *>(new (std::nothrow) SWbemSecurity()));
    }
    HRESULT WINAPI ItemIndex(LONG idx, ISWbemObject **obj) override
    {
        if (!obj || !tt_poke_zero(obj, sizeof(*obj))) return E_POINTER;
        if (FAILED(err_)) return err_;
        if (idx < 0 || (size_t)idx >= objs_.size()) return WBEM_E_NOT_FOUND;
        return wb_poke_com(obj, static_cast<ISWbemObject *>(SWbemObject::create(objs_[(size_t)idx], svc_)));
    }
};

/* ------------------------------------------------------------------ ISWbemServices */

struct CtxGuard {
    struct Init { IWbemContext *p; bool foreign; };
    IWbemContext *p = nullptr;
    bool foreign = false;
    tt::UnwindUndo on_unwind_;
    static void release_own_ctx(void *a) { if (a) static_cast<IWbemContext *>(a)->Release(); }
    static void release_foreign_ctx(void *a)
    {
        auto *ctx = static_cast<IWbemContext *>(a);
        if (!ctx || tt_unwind_ending || !tt_probe_com_iface(ctx, 3, true)) return;
        DWORD ex = 0;
        tt_seh_guard([](void *x) { tt::AppCall app; static_cast<IWbemContext *>(x)->Release(); },
                     ctx, nullptr, nullptr, &ex);
    }
    static Init acquire_ctx(IDispatch *nvs)
    {
        if (!nvs) return { nullptr, false };
        if (auto ours = SWbemNamedValueSet::acquire(nvs)) {
            IWbemContext *c = ours->context();
            if (c) c->AddRef();
            return { c, false };
        }
        void *vt = nullptr;
        void *own = SWbemNamedValueSet::own_vtbl();
        if (!tt_probe_com_iface(nvs, 3, true) || !tt_peek_ptr(nvs, &vt) || (own && vt == own))
            return { nullptr, false };   /* (never asked for ISWbemNamedValueSet: see CompareTo_) */
        struct Q { IDispatch *d; IWbemContext *ctx; HRESULT hr; } q{ nvs, nullptr, E_NOINTERFACE };
        DWORD ex = 0;   /* swallowed: no caller's local is left behind by an exception out of the program's QueryInterface */
        if (!tt_seh_guard([](void *arg) { auto *c = (Q *)arg; StackGuid sg(IID_IWbemContext); if (!sg) { c->hr = E_OUTOFMEMORY; return; } tt::AppCall app; c->hr = c->d->QueryInterface(sg, (void **)&c->ctx); },
                          &q, nullptr, nullptr, &ex)) return { nullptr, false };
        if (SUCCEEDED(q.hr) && q.ctx && tt_probe_com_iface(q.ctx, 3, true))
            return { q.ctx, true };
        return { nullptr, false };
    }
    __attribute__((always_inline)) explicit CtxGuard(Init in)
        : p(in.p), foreign(in.foreign), on_unwind_(in.p, in.foreign ? release_foreign_ctx : release_own_ctx) {}
    __attribute__((always_inline)) explicit CtxGuard(IDispatch *nvs) : CtxGuard(acquire_ctx(nvs)) {}
    __attribute__((always_inline)) ~CtxGuard()
    {
        on_unwind_.back();
        on_unwind_.end();
        IWbemContext *old = p;
        p = nullptr;
        if (old) (foreign ? release_foreign_ctx : release_own_ctx)(old);
    }
    CtxGuard(const CtxGuard &) = delete;
    CtxGuard &operator=(const CtxGuard &) = delete;
};

class SWbemServices final : public tt::Com<SWbemServices, ISWbemServices> {
    IWbemServices *svc_;
public:
    explicit SWbemServices(IWbemServices *svc) : svc_(svc) { svc_->AddRef(); }
    ~SWbemServices() { svc_->Release(); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ISWbemServices, &IID_IDispatch_ }); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        static const disp_entry tab[] = {
            { "Get", 1 }, { "GetAsync", 2 }, { "Delete", 3 }, { "DeleteAsync", 4 },
            { "InstancesOf", 5 }, { "InstancesOfAsync", 6 }, { "SubclassesOf", 7 }, { "SubclassesOfAsync", 8 },
            { "ExecQuery", 9 }, { "ExecQueryAsync", 10 }, { "AssociatorsOf", 11 }, { "AssociatorsOfAsync", 12 },
            { "ReferencesTo", 13 }, { "ReferencesToAsync", 14 }, { "ExecNotificationQuery", 15 },
            { "ExecNotificationQueryAsync", 16 }, { "ExecMethod", 17 }, { "ExecMethodAsync", 18 }, { "Security_", 19 }
        };
        return make_wbem_typeinfo(i, IID_ISWbemServices, "ISWbemServices", tab, sizeof tab / sizeof *tab, ti);
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const disp_entry tab[] = {
            { "Get", 1 }, { "GetAsync", 2 }, { "Delete", 3 }, { "DeleteAsync", 4 },
            { "InstancesOf", 5 }, { "InstancesOfAsync", 6 }, { "SubclassesOf", 7 }, { "SubclassesOfAsync", 8 },
            { "ExecQuery", 9 }, { "ExecQueryAsync", 10 }, { "AssociatorsOf", 11 }, { "AssociatorsOfAsync", 12 },
            { "ReferencesTo", 13 }, { "ReferencesToAsync", 14 }, { "ExecNotificationQuery", 15 },
            { "ExecNotificationQueryAsync", 16 }, { "ExecMethod", 17 }, { "ExecMethodAsync", 18 }, { "Security_", 19 }
        };
        return lookup_dispid(tab, sizeof tab / sizeof *tab, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        tt::SelfPin<SWbemServices> self_pin(this);
        DispSnap dp; HRESULT phr = S_OK;
        if (!dp.init(p, res, ei, argerr, &phr)) return phr;
        switch (id) {
        case 1: {
            DispBstr path(dp, 0);
            if (!path.ok) return DISP_E_TYPEMISMATCH;
            ISWbemObject *o = nullptr;
            HRESULT hr = Get(path, disp_arg_long(dp, 1, 0), disp_arg_disp(dp, 2), &o);
            if (SUCCEEDED(hr)) hr = set_result_disp(res, o);
            return hr;
        }
        case 2: {
            DispBstr path(dp, 1);
            if (!path.ok) return DISP_E_TYPEMISMATCH;
            return GetAsync(disp_arg_disp(dp, 0), path, disp_arg_long(dp, 2, 0), disp_arg_disp(dp, 3), disp_arg_disp(dp, 4));
        }
        case 3: {
            DispBstr path(dp, 0, true);
            if (!path.ok) return DISP_E_TYPEMISMATCH;
            return Delete(path, disp_arg_long(dp, 1, 0), disp_arg_disp(dp, 2));
        }
        case 4: {
            DispBstr path(dp, 1, true);
            if (!path.ok) return DISP_E_TYPEMISMATCH;
            return DeleteAsync(disp_arg_disp(dp, 0), path, disp_arg_long(dp, 2, 0), disp_arg_disp(dp, 3), disp_arg_disp(dp, 4));
        }
        case 5: {
            DispBstr cls(dp, 0, true);
            if (!cls.ok) return DISP_E_TYPEMISMATCH;
            ISWbemObjectSet *s = nullptr;
            HRESULT hr = InstancesOf(cls, disp_arg_long(dp, 1, WBEM_FLAG_RETURN_IMMEDIATELY), disp_arg_disp(dp, 2), &s);
            if (SUCCEEDED(hr)) hr = set_result_disp(res, s);
            return hr;
        }
        case 6: {
            DispBstr cls(dp, 1, true);
            if (!cls.ok) return DISP_E_TYPEMISMATCH;
            return InstancesOfAsync(disp_arg_disp(dp, 0), cls, disp_arg_long(dp, 2, 0), disp_arg_disp(dp, 3), disp_arg_disp(dp, 4));
        }
        case 7: {
            DispBstr sup(dp, 0);
            if (!sup.ok) return DISP_E_TYPEMISMATCH;
            ISWbemObjectSet *s = nullptr;
            HRESULT hr = SubclassesOf(sup, disp_arg_long(dp, 1, WBEM_FLAG_RETURN_IMMEDIATELY), disp_arg_disp(dp, 2), &s);
            if (SUCCEEDED(hr)) hr = set_result_disp(res, s);
            return hr;
        }
        case 8: {
            DispBstr sup(dp, 1);
            if (!sup.ok) return DISP_E_TYPEMISMATCH;
            return SubclassesOfAsync(disp_arg_disp(dp, 0), sup, disp_arg_long(dp, 2, 0), disp_arg_disp(dp, 3), disp_arg_disp(dp, 4));
        }
        case 9: {
            DispBstr q(dp, 0, true), lang(dp, 1);
            if (!q.ok || !lang.ok) return DISP_E_TYPEMISMATCH;
            ISWbemObjectSet *s = nullptr;
            HRESULT hr = ExecQuery(q, lang, disp_arg_long(dp, 2, WBEM_FLAG_RETURN_IMMEDIATELY), disp_arg_disp(dp, 3), &s);
            if (SUCCEEDED(hr)) hr = set_result_disp(res, s);
            return hr;
        }
        case 10: {
            DispBstr q(dp, 1, true), lang(dp, 2);
            if (!q.ok || !lang.ok) return DISP_E_TYPEMISMATCH;
            return ExecQueryAsync(disp_arg_disp(dp, 0), q, lang, disp_arg_long(dp, 3, 0), disp_arg_disp(dp, 4), disp_arg_disp(dp, 5));
        }
        case 11: {
            DispBstr path(dp, 0, true), a(dp, 1), rc(dp, 2), rr(dp, 3), r(dp, 4), raq(dp, 7), rq(dp, 8);
            if (!path.ok || !a.ok || !rc.ok || !rr.ok || !r.ok || !raq.ok || !rq.ok) return DISP_E_TYPEMISMATCH;
            ISWbemObjectSet *s = nullptr;
            HRESULT hr = AssociatorsOf(path, a, rc, rr, r,
                                       disp_arg_long(dp, 5, 0) ? VARIANT_TRUE : VARIANT_FALSE,
                                       disp_arg_long(dp, 6, 0) ? VARIANT_TRUE : VARIANT_FALSE, raq, rq,
                                       disp_arg_long(dp, 9, WBEM_FLAG_RETURN_IMMEDIATELY), disp_arg_disp(dp, 10), &s);
            if (SUCCEEDED(hr)) hr = set_result_disp(res, s);
            return hr;
        }
        case 12: {
            DispBstr path(dp, 1, true), a(dp, 2), rc(dp, 3), rr(dp, 4), r(dp, 5), raq(dp, 8), rq(dp, 9);
            if (!path.ok || !a.ok || !rc.ok || !rr.ok || !r.ok || !raq.ok || !rq.ok) return DISP_E_TYPEMISMATCH;
            return AssociatorsOfAsync(disp_arg_disp(dp, 0), path, a, rc, rr, r,
                                      disp_arg_long(dp, 6, 0) ? VARIANT_TRUE : VARIANT_FALSE,
                                      disp_arg_long(dp, 7, 0) ? VARIANT_TRUE : VARIANT_FALSE, raq, rq,
                                      disp_arg_long(dp, 10, 0), disp_arg_disp(dp, 11), disp_arg_disp(dp, 12));
        }
        case 13: {
            DispBstr path(dp, 0, true), rc(dp, 1), r(dp, 2), rq(dp, 5);
            if (!path.ok || !rc.ok || !r.ok || !rq.ok) return DISP_E_TYPEMISMATCH;
            ISWbemObjectSet *s = nullptr;
            HRESULT hr = ReferencesTo(path, rc, r,
                                      disp_arg_long(dp, 3, 0) ? VARIANT_TRUE : VARIANT_FALSE,
                                      disp_arg_long(dp, 4, 0) ? VARIANT_TRUE : VARIANT_FALSE, rq,
                                      disp_arg_long(dp, 6, WBEM_FLAG_RETURN_IMMEDIATELY), disp_arg_disp(dp, 7), &s);
            if (SUCCEEDED(hr)) hr = set_result_disp(res, s);
            return hr;
        }
        case 14: {
            DispBstr path(dp, 1, true), rc(dp, 2), r(dp, 3), rq(dp, 6);
            if (!path.ok || !rc.ok || !r.ok || !rq.ok) return DISP_E_TYPEMISMATCH;
            return ReferencesToAsync(disp_arg_disp(dp, 0), path, rc, r,
                                     disp_arg_long(dp, 4, 0) ? VARIANT_TRUE : VARIANT_FALSE,
                                     disp_arg_long(dp, 5, 0) ? VARIANT_TRUE : VARIANT_FALSE, rq,
                                     disp_arg_long(dp, 7, 0), disp_arg_disp(dp, 8), disp_arg_disp(dp, 9));
        }
        case 15: {
            DispBstr q(dp, 0, true), lang(dp, 1);
            if (!q.ok || !lang.ok) return DISP_E_TYPEMISMATCH;
            ISWbemEventSource *es = nullptr;
            HRESULT hr = ExecNotificationQuery(q, lang, disp_arg_long(dp, 2, WBEM_FLAG_RETURN_IMMEDIATELY | WBEM_FLAG_FORWARD_ONLY), disp_arg_disp(dp, 3), &es);
            if (SUCCEEDED(hr)) hr = set_result_disp(res, es);
            return hr;
        }
        case 16: {
            DispBstr q(dp, 1, true), lang(dp, 2);
            if (!q.ok || !lang.ok) return DISP_E_TYPEMISMATCH;
            return ExecNotificationQueryAsync(disp_arg_disp(dp, 0), q, lang, disp_arg_long(dp, 3, 0), disp_arg_disp(dp, 4), disp_arg_disp(dp, 5));
        }
        case 17: {
            DispBstr path(dp, 0, true), method(dp, 1, true);
            if (!path.ok || !method.ok) return DISP_E_TYPEMISMATCH;
            ISWbemObject *o = nullptr;
            HRESULT hr = ExecMethod(path, method, disp_arg_disp(dp, 2), disp_arg_long(dp, 3, 0), disp_arg_disp(dp, 4), &o);
            if (SUCCEEDED(hr)) hr = set_result_disp(res, o);
            return hr;
        }
        case 18: {
            DispBstr path(dp, 1, true), method(dp, 2, true);
            if (!path.ok || !method.ok) return DISP_E_TYPEMISMATCH;
            return ExecMethodAsync(disp_arg_disp(dp, 0), path, method, disp_arg_disp(dp, 3), disp_arg_long(dp, 4, 0), disp_arg_disp(dp, 5), disp_arg_disp(dp, 6));
        }
        case 19: { ISWbemSecurity *s = nullptr; HRESULT hr = get_Security_(&s); if (SUCCEEDED(hr)) hr = set_result_disp(res, s); return hr; }
        default: return DISP_E_MEMBERNOTFOUND;
        }
    }
    HRESULT WINAPI Get(BSTR path, LONG flags, IDispatch *nvs, ISWbemObject **obj) override
    {
        tt::SelfPin<SWbemServices> self_pin(this);
        if (!obj || !tt_poke_zero(obj, sizeof(*obj))) return E_POINTER;
        std::u16string sp;
        if (!probe_bstr_copy(path, &sp)) return WBEM_E_INVALID_PARAMETER;
        BSTR p_safe = path ? tt_alloc_bstr(sp) : nullptr;
        if (path && !p_safe) return E_OUTOFMEMORY;
        CtxGuard ctx(nvs);
        IWbemClassObject *co = nullptr;
        HRESULT hr = svc_->GetObject(p_safe, flags & ~WBEM_FLAG_RETURN_IMMEDIATELY, ctx.p, &co, nullptr);
        tt_SysFreeString(p_safe);
        if (FAILED(hr) || !co) return FAILED(hr) ? hr : WBEM_E_NOT_FOUND;
        ISWbemObject *res = SWbemObject::create(co, svc_);
        co->Release();
        return wb_poke_com(obj, res);
    }
    HRESULT WINAPI GetAsync(IDispatch *sink, BSTR path, LONG flags, IDispatch *nvs, IDispatch *ctx_d) override
    {
        tt::SelfPin<SWbemServices> self_pin(this);
        if (!sink || !tt_probe_com_iface(sink, 7, true)) return WBEM_E_INVALID_PARAMETER;
        std::u16string sp;
        if (!probe_bstr_copy(path, &sp)) return WBEM_E_INVALID_PARAMETER;
        BSTR p_safe = path ? tt_alloc_bstr(sp) : nullptr;
        if (path && !p_safe) return E_OUTOFMEMORY;
        auto *br = new (std::nothrow) SWbemSinkBridge(sink, ctx_d, svc_);
        if (!br) { tt_SysFreeString(p_safe); return E_OUTOFMEMORY; }
        CtxGuard ctx(nvs);
        HRESULT hr = svc_->GetObjectAsync(p_safe, flags, ctx.p, br);
        tt_SysFreeString(p_safe);
        br->Release();
        return hr;
    }
    HRESULT WINAPI Delete(BSTR path, LONG flags, IDispatch *nvs) override
    {
        tt::SelfPin<SWbemServices> self_pin(this);
        std::u16string sp;
        if (!probe_bstr_copy(path, &sp)) return WBEM_E_INVALID_PARAMETER;
        BSTR p_safe = path ? tt_alloc_bstr(sp) : nullptr;
        if (path && !p_safe) return E_OUTOFMEMORY;
        CtxGuard ctx(nvs);
        HRESULT hr = svc_->DeleteInstance(p_safe, flags, ctx.p, nullptr);
        tt_SysFreeString(p_safe);
        return hr;
    }
    HRESULT WINAPI DeleteAsync(IDispatch *sink, BSTR path, LONG flags, IDispatch *nvs, IDispatch *ctx_d) override
    {
        tt::SelfPin<SWbemServices> self_pin(this);
        if (!sink || !tt_probe_com_iface(sink, 7, true)) return WBEM_E_INVALID_PARAMETER;
        std::u16string sp;
        if (!probe_bstr_copy(path, &sp)) return WBEM_E_INVALID_PARAMETER;
        BSTR p_safe = path ? tt_alloc_bstr(sp) : nullptr;
        if (path && !p_safe) return E_OUTOFMEMORY;
        auto *br = new (std::nothrow) SWbemSinkBridge(sink, ctx_d, svc_);
        if (!br) { tt_SysFreeString(p_safe); return E_OUTOFMEMORY; }
        CtxGuard ctx(nvs);
        HRESULT hr = svc_->DeleteInstanceAsync(p_safe, flags, ctx.p, br);
        tt_SysFreeString(p_safe);
        br->Release();
        return hr;
    }
    HRESULT WINAPI InstancesOf(BSTR cls, LONG flags, IDispatch *nvs, ISWbemObjectSet **set) override
    {
        tt::SelfPin<SWbemServices> self_pin(this);
        if (!set || !tt_poke_zero(set, sizeof(*set))) return E_POINTER;
        std::u16string sc;
        if (!probe_bstr_copy(cls, &sc)) return WBEM_E_INVALID_PARAMETER;
        BSTR c_safe = cls ? tt_alloc_bstr(sc) : nullptr;
        if (cls && !c_safe) return E_OUTOFMEMORY;
        CtxGuard ctx(nvs);
        IEnumWbemClassObject *en = nullptr;
        HRESULT hr = svc_->CreateInstanceEnum(c_safe, flags, ctx.p, &en);
        tt_SysFreeString(c_safe);
        if (FAILED(hr) || !en) return FAILED(hr) ? hr : WBEM_E_FAILED;
        ISWbemObjectSet *res = new (std::nothrow) SWbemObjectSet(en, svc_);
        en->Release();
        return wb_poke_com(set, res);
    }
    HRESULT WINAPI InstancesOfAsync(IDispatch *sink, BSTR cls, LONG flags, IDispatch *nvs, IDispatch *ctx_d) override
    {
        tt::SelfPin<SWbemServices> self_pin(this);
        if (!sink || !tt_probe_com_iface(sink, 7, true)) return WBEM_E_INVALID_PARAMETER;
        std::u16string sc;
        if (!probe_bstr_copy(cls, &sc)) return WBEM_E_INVALID_PARAMETER;
        BSTR c_safe = cls ? tt_alloc_bstr(sc) : nullptr;
        if (cls && !c_safe) return E_OUTOFMEMORY;
        auto *br = new (std::nothrow) SWbemSinkBridge(sink, ctx_d, svc_);
        if (!br) { tt_SysFreeString(c_safe); return E_OUTOFMEMORY; }
        CtxGuard ctx(nvs);
        HRESULT hr = svc_->CreateInstanceEnumAsync(c_safe, flags, ctx.p, br);
        tt_SysFreeString(c_safe);
        br->Release();
        return hr;
    }
    HRESULT WINAPI SubclassesOf(BSTR sup, LONG flags, IDispatch *nvs, ISWbemObjectSet **set) override
    {
        tt::SelfPin<SWbemServices> self_pin(this);
        if (!set || !tt_poke_zero(set, sizeof(*set))) return E_POINTER;
        std::u16string ss;
        if (!probe_bstr_copy(sup, &ss)) return WBEM_E_INVALID_PARAMETER;
        BSTR s_safe = sup ? tt_alloc_bstr(ss) : nullptr;
        if (sup && !s_safe) return E_OUTOFMEMORY;
        CtxGuard ctx(nvs);
        IEnumWbemClassObject *en = nullptr;
        HRESULT hr = svc_->CreateClassEnum(s_safe, flags, ctx.p, &en);
        tt_SysFreeString(s_safe);
        if (FAILED(hr) && hr != E_NOTIMPL) return hr;
        ISWbemObjectSet *res = new (std::nothrow) SWbemObjectSet(en, svc_);
        if (en) en->Release();
        return wb_poke_com(set, res);
    }
    HRESULT WINAPI SubclassesOfAsync(IDispatch *sink, BSTR sup, LONG flags, IDispatch *nvs, IDispatch *ctx_d) override
    {
        tt::SelfPin<SWbemServices> self_pin(this);
        if (!sink || !tt_probe_com_iface(sink, 7, true)) return WBEM_E_INVALID_PARAMETER;
        std::u16string ss;
        if (!probe_bstr_copy(sup, &ss)) return WBEM_E_INVALID_PARAMETER;
        BSTR s_safe = sup ? tt_alloc_bstr(ss) : nullptr;
        if (sup && !s_safe) return E_OUTOFMEMORY;
        auto *br = new (std::nothrow) SWbemSinkBridge(sink, ctx_d, svc_);
        if (!br) { tt_SysFreeString(s_safe); return E_OUTOFMEMORY; }
        CtxGuard ctx(nvs);
        HRESULT hr = svc_->CreateClassEnumAsync(s_safe, flags, ctx.p, br);
        tt_SysFreeString(s_safe);
        if (hr == E_NOTIMPL) { br->SetStatus(0, S_OK, nullptr, nullptr); hr = S_OK; }
        br->Release();
        return hr;
    }
    HRESULT WINAPI ExecQuery(BSTR query, BSTR lang, LONG flags, IDispatch *nvs, ISWbemObjectSet **set) override
    {
        tt::SelfPin<SWbemServices> self_pin(this);
        if (!set || !tt_poke_zero(set, sizeof(*set))) return E_POINTER;
        std::u16string sq, sl;
        if (!query || !probe_bstr_copy(query, &sq) || !probe_bstr_copy(lang, &sl))
            return WBEM_E_INVALID_PARAMETER;
        BSTR q_safe = tt_alloc_bstr(sq);
        BSTR wql = sl.empty() ? tt_SysAllocString((const WCHAR *)u"WQL")
                              : tt_alloc_bstr(sl);
        if (!q_safe || !wql) { tt_SysFreeString(q_safe); tt_SysFreeString(wql); return E_OUTOFMEMORY; }
        CtxGuard ctx(nvs);
        IEnumWbemClassObject *en = nullptr;
        HRESULT hr = svc_->ExecQuery(wql, q_safe, flags, ctx.p, &en);
        tt_SysFreeString(wql);
        tt_SysFreeString(q_safe);
        if (FAILED(hr) || !en) return FAILED(hr) ? hr : WBEM_E_FAILED;
        ISWbemObjectSet *res = new (std::nothrow) SWbemObjectSet(en, svc_);
        en->Release();
        return wb_poke_com(set, res);
    }
    HRESULT WINAPI ExecQueryAsync(IDispatch *sink, BSTR query, BSTR lang, LONG flags, IDispatch *nvs, IDispatch *ctx_d) override
    {
        tt::SelfPin<SWbemServices> self_pin(this);
        if (!sink || !tt_probe_com_iface(sink, 7, true)) return WBEM_E_INVALID_PARAMETER;
        std::u16string sq, sl;
        if (!query || !probe_bstr_copy(query, &sq) || !probe_bstr_copy(lang, &sl))
            return WBEM_E_INVALID_PARAMETER;
        BSTR q_safe = tt_alloc_bstr(sq);
        BSTR wql = sl.empty() ? tt_SysAllocString((const WCHAR *)u"WQL")
                              : tt_alloc_bstr(sl);
        if (!q_safe || !wql) { tt_SysFreeString(q_safe); tt_SysFreeString(wql); return E_OUTOFMEMORY; }
        auto *br = new (std::nothrow) SWbemSinkBridge(sink, ctx_d, svc_);
        if (!br) { tt_SysFreeString(wql); tt_SysFreeString(q_safe); return E_OUTOFMEMORY; }
        CtxGuard ctx(nvs);
        HRESULT hr = svc_->ExecQueryAsync(wql, q_safe, flags, ctx.p, br);
        tt_SysFreeString(wql);
        tt_SysFreeString(q_safe);
        br->Release();
        return hr;
    }
    HRESULT WINAPI AssociatorsOf(BSTR path, BSTR assoc_cls, BSTR res_cls, BSTR res_role, BSTR role,
                                 VARIANT_BOOL classes_only, VARIANT_BOOL schema_only, BSTR req_assoc_q, BSTR req_q,
                                 LONG flags, IDispatch *nvs, ISWbemObjectSet **set) override
    {
        tt::SelfPin<SWbemServices> self_pin(this);
        if (!set || !tt_poke_zero(set, sizeof(*set))) return E_POINTER;
        std::u16string sp;
        if (!path || !probe_bstr_copy(path, &sp) || sp.empty()) return WBEM_E_INVALID_PARAMETER;
        BSTR q = nullptr;
        HRESULT hr = build_assoc_wql(path, assoc_cls, res_cls, res_role, role, classes_only, schema_only, req_assoc_q, req_q, &q);
        if (FAILED(hr)) return hr;
        hr = ExecQuery(q, nullptr, flags, nvs, set);
        tt_SysFreeString(q);
        return hr;
    }
    HRESULT WINAPI AssociatorsOfAsync(IDispatch *sink, BSTR path, BSTR assoc_cls, BSTR res_cls, BSTR res_role, BSTR role,
                                      VARIANT_BOOL classes_only, VARIANT_BOOL schema_only, BSTR req_assoc_q, BSTR req_q,
                                      LONG flags, IDispatch *nvs, IDispatch *ctx_d) override
    {
        tt::SelfPin<SWbemServices> self_pin(this);
        std::u16string sp;
        if (!sink || !tt_probe_com_iface(sink, 7, true) || !path || !probe_bstr_copy(path, &sp) || sp.empty())
            return WBEM_E_INVALID_PARAMETER;
        BSTR q = nullptr;
        HRESULT hr = build_assoc_wql(path, assoc_cls, res_cls, res_role, role, classes_only, schema_only, req_assoc_q, req_q, &q);
        if (FAILED(hr)) return hr;
        hr = ExecQueryAsync(sink, q, nullptr, flags, nvs, ctx_d);
        tt_SysFreeString(q);
        return hr;
    }
    HRESULT WINAPI ReferencesTo(BSTR path, BSTR res_cls, BSTR role,
                                VARIANT_BOOL classes_only, VARIANT_BOOL schema_only, BSTR req_q,
                                LONG flags, IDispatch *nvs, ISWbemObjectSet **set) override
    {
        tt::SelfPin<SWbemServices> self_pin(this);
        if (!set || !tt_poke_zero(set, sizeof(*set))) return E_POINTER;
        std::u16string sp;
        if (!path || !probe_bstr_copy(path, &sp) || sp.empty()) return WBEM_E_INVALID_PARAMETER;
        BSTR q = nullptr;
        HRESULT hr = build_refs_wql(path, res_cls, role, classes_only, schema_only, req_q, &q);
        if (FAILED(hr)) return hr;
        hr = ExecQuery(q, nullptr, flags, nvs, set);
        tt_SysFreeString(q);
        return hr;
    }
    HRESULT WINAPI ReferencesToAsync(IDispatch *sink, BSTR path, BSTR res_cls, BSTR role,
                                     VARIANT_BOOL classes_only, VARIANT_BOOL schema_only, BSTR req_q,
                                     LONG flags, IDispatch *nvs, IDispatch *ctx_d) override
    {
        tt::SelfPin<SWbemServices> self_pin(this);
        std::u16string sp;
        if (!sink || !tt_probe_com_iface(sink, 7, true) || !path || !probe_bstr_copy(path, &sp) || sp.empty())
            return WBEM_E_INVALID_PARAMETER;
        BSTR q = nullptr;
        HRESULT hr = build_refs_wql(path, res_cls, role, classes_only, schema_only, req_q, &q);
        if (FAILED(hr)) return hr;
        hr = ExecQueryAsync(sink, q, nullptr, flags, nvs, ctx_d);
        tt_SysFreeString(q);
        return hr;
    }
    HRESULT WINAPI ExecNotificationQuery(BSTR q, BSTR lang, LONG flags, IDispatch *nvs, ISWbemEventSource **es) override;
    HRESULT WINAPI ExecNotificationQueryAsync(IDispatch *sink, BSTR q, BSTR lang, LONG flags, IDispatch *nvs, IDispatch *ctx_d) override
    {
        tt::SelfPin<SWbemServices> self_pin(this);
        if (!sink || !tt_probe_com_iface(sink, 7, true)) return WBEM_E_INVALID_PARAMETER;
        std::u16string sq, sl;
        if (!q || !probe_bstr_copy(q, &sq) || !probe_bstr_copy(lang, &sl))
            return WBEM_E_INVALID_PARAMETER;
        BSTR q_safe = tt_alloc_bstr(sq);
        BSTR wql = sl.empty() ? tt_SysAllocString((const WCHAR *)u"WQL")
                              : tt_alloc_bstr(sl);
        if (!q_safe || !wql) { tt_SysFreeString(q_safe); tt_SysFreeString(wql); return E_OUTOFMEMORY; }
        auto *br = new (std::nothrow) SWbemSinkBridge(sink, ctx_d, svc_);
        if (!br) { tt_SysFreeString(wql); tt_SysFreeString(q_safe); return E_OUTOFMEMORY; }
        CtxGuard ctx(nvs);
        HRESULT hr = svc_->ExecNotificationQueryAsync(wql, q_safe, flags, ctx.p, br);
        tt_SysFreeString(wql);
        tt_SysFreeString(q_safe);
        br->Release();
        return hr;
    }
    HRESULT WINAPI ExecMethod(BSTR path, BSTR method, IDispatch *in, LONG flags, IDispatch *nvs, ISWbemObject **out) override
    {
        tt::SelfPin<SWbemServices> self_pin(this);
        if (out && !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        std::u16string sp, sm;
        if (!path || !method || !probe_bstr_copy(path, &sp) || !probe_bstr_copy(method, &sm) || sp.empty() || sm.empty())
            return WBEM_E_INVALID_PARAMETER;
        BSTR p_safe = tt_alloc_bstr(sp);
        BSTR m_safe = tt_alloc_bstr(sm);
        if (!p_safe || !m_safe) { tt_SysFreeString(p_safe); tt_SysFreeString(m_safe); return E_OUTOFMEMORY; }
        CtxGuard ctx(nvs);
        IWbemClassObject *in_co = nullptr;
        tt::ComPtr<SWbemObject> in_obj = SWbemObject::acquire(in);
        if (in_obj) in_co = in_obj->inner();
        IWbemClassObject *out_co = nullptr;
        HRESULT hr = svc_->ExecMethod(p_safe, m_safe, flags, ctx.p, in_co, out ? &out_co : nullptr, nullptr);
        tt_SysFreeString(p_safe);
        tt_SysFreeString(m_safe);
        if (SUCCEEDED(hr) && out && out_co) {
            ISWbemObject *res = SWbemObject::create(out_co, svc_);
            out_co->Release();
            return wb_poke_com(out, res);
        }
        if (out_co) out_co->Release();
        return hr;
    }
    HRESULT WINAPI ExecMethodAsync(IDispatch *sink, BSTR path, BSTR method, IDispatch *in, LONG flags, IDispatch *nvs, IDispatch *ctx_d) override
    {
        tt::SelfPin<SWbemServices> self_pin(this);
        std::u16string sp, sm;
        if (!sink || !tt_probe_com_iface(sink, 7, true) || !path || !method ||
            !probe_bstr_copy(path, &sp) || !probe_bstr_copy(method, &sm))
            return WBEM_E_INVALID_PARAMETER;
        BSTR p_safe = tt_alloc_bstr(sp);
        BSTR m_safe = tt_alloc_bstr(sm);
        if (!p_safe || !m_safe) { tt_SysFreeString(p_safe); tt_SysFreeString(m_safe); return E_OUTOFMEMORY; }
        auto *br = new (std::nothrow) SWbemSinkBridge(sink, ctx_d, svc_);
        if (!br) { tt_SysFreeString(p_safe); tt_SysFreeString(m_safe); return E_OUTOFMEMORY; }
        CtxGuard ctx(nvs);
        IWbemClassObject *in_co = nullptr;
        tt::ComPtr<SWbemObject> in_obj = SWbemObject::acquire(in);
        if (in_obj) in_co = in_obj->inner();
        HRESULT hr = svc_->ExecMethodAsync(p_safe, m_safe, flags, ctx.p, in_co, br);
        tt_SysFreeString(p_safe);
        tt_SysFreeString(m_safe);
        br->Release();
        return hr;
    }
    HRESULT WINAPI get_Security_(ISWbemSecurity **sec) override
    {
        if (!sec || !tt_poke_zero(sec, sizeof(*sec))) return E_POINTER;
        return wb_poke_com(sec, static_cast<ISWbemSecurity *>(new (std::nothrow) SWbemSecurity()));
    }
};

class SWbemEventSource final : public tt::Com<SWbemEventSource, ISWbemEventSource> {
    LONG own_refs_ = 1;
    IEnumWbemClassObject *en_;
    IWbemServices *svc_;
    static const disp_entry *disp_tab(size_t *n)
    {
        static const disp_entry t[] = { { "NextEvent", 1 }, { "Security_", 2 } };
        *n = 2; return t;
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SWbemEventSource *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        if (IEnumWbemClassObject *e = self->en_) {
            self->en_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(e);
        }
        if (IWbemServices *s = self->svc_) {
            self->svc_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(s);
        }
        retry.end();
        delete self;
    }
public:
    SWbemEventSource(IEnumWbemClassObject *en, IWbemServices *svc) : en_(en), svc_(svc)
    {
        if (en_) en_->AddRef();
        if (svc_) svc_->AddRef();
    }
    ~SWbemEventSource() = default;
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ISWbemEventSource, &IID_IDispatch_ }); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override { size_t n = 0; const auto *t = disp_tab(&n); return make_wbem_typeinfo(i, IID_ISWbemEventSource, "ISWbemEventSource", t, n, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override { size_t cnt = 0; const auto *t = disp_tab(&cnt); return lookup_dispid(t, cnt, names, n, ids); }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        tt::SelfPin<SWbemEventSource> self_pin(this);
        DispSnap dp; HRESULT phr = S_OK;
        if (!dp.init(p, res, ei, argerr, &phr)) return phr;
        if (id == 1) {
            ISWbemObject *o = nullptr;
            HRESULT hr = NextEvent(disp_arg_long(dp, 0, -1), &o);
            if (SUCCEEDED(hr) && o) hr = set_result_disp(res, o);
            return hr;
        }
        if (id == 2) { ISWbemSecurity *s = nullptr; HRESULT hr = get_Security_(&s); if (SUCCEEDED(hr)) hr = set_result_disp(res, s); return hr; }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI NextEvent(LONG timeout_ms, ISWbemObject **obj) override
    {
        if (!obj || !tt_mem_writable(obj, sizeof(void *))) return E_POINTER;
        *obj = nullptr;
        if (!en_) return WBEM_S_TIMEDOUT_;
        IWbemClassObject *co = nullptr;
        ULONG got = 0;
        HRESULT hr = en_->Next(timeout_ms, 1, &co, &got);
        if (FAILED(hr)) return hr;
        if (got == 0 || !co) return WBEM_S_TIMEDOUT_;
        ISWbemObject *o = SWbemObject::create(co, svc_);
        co->Release();
        return wb_poke_com(obj, o);
    }
    HRESULT WINAPI get_Security_(ISWbemSecurity **sec) override
    {
        if (!sec || !tt_mem_writable(sec, sizeof(void *))) return E_POINTER;
        return wb_poke_com(sec, static_cast<ISWbemSecurity *>(new (std::nothrow) SWbemSecurity()));
    }
};

HRESULT WINAPI SWbemServices::ExecNotificationQuery(BSTR q, BSTR lang, LONG flags, IDispatch *nvs, ISWbemEventSource **es)
{
    tt::SelfPin<SWbemServices> self_pin(this);
    if (!es) return (HRESULT)0x800706F4u; /* HRESULT_FROM_WIN32(RPC_X_NULL_REF_POINTER) */
    if (!tt_poke_zero(es, sizeof(*es))) return E_POINTER;
    std::u16string sq, sl;
    if ((q && !probe_bstr_copy(q, &sq)) || !probe_bstr_copy(lang, &sl))
        return WBEM_E_INVALID_PARAMETER;
    if (!q || sq.empty())
        return (HRESULT)0x80041058u; /* WBEM_E_UNPARSABLE_QUERY */
    BSTR q_safe = tt_alloc_bstr(sq);
    BSTR wql = sl.empty() ? tt_SysAllocString((const WCHAR *)u"WQL")
                          : tt_alloc_bstr(sl);
    if (!q_safe || !wql) { tt_SysFreeString(q_safe); tt_SysFreeString(wql); return E_OUTOFMEMORY; }
    CtxGuard ctx(nvs);
    IEnumWbemClassObject *en = nullptr;
    HRESULT hr = svc_->ExecNotificationQuery(wql, q_safe, flags, ctx.p, &en);
    tt_SysFreeString(wql);
    tt_SysFreeString(q_safe);
    if (hr == (HRESULT)0x80041017u /* WBEM_E_INVALID_QUERY */) return (HRESULT)0x80041058u; /* WBEM_E_UNPARSABLE_QUERY */
    if (FAILED(hr) && hr != E_NOTIMPL) return hr;
    ISWbemEventSource *res = new (std::nothrow) SWbemEventSource(en, svc_);
    if (en) en->Release();
    return wb_poke_com(es, res);
}

HRESULT WINAPI SWbemSinkBridge::Indicate(LONG count, IWbemClassObject **objs)
{
    if (!sink_ || count <= 0 || !objs || !tt_probe_com_iface(sink_, 7, true)) return S_OK;
    if (!tt_probe_read_array(objs, (size_t)count, sizeof(void *))) return WBEM_E_INVALID_PARAMETER;
    AddRef();
    tt::ComPtr<SWbemSinkBridge> pin(this);
    for (LONG i = 0; i < count; i++) {
        if (!objs[i]) continue;
        ISWbemObject *so = SWbemObject::create(objs[i], svc_);
        if (!so) return E_OUTOFMEMORY;
        VARIANT args[2];
        tt_VariantInit(&args[0]);
        tt_VariantInit(&args[1]);
        if (ctx_) { args[0].vt = VT_DISPATCH; args[0].pdispVal = ctx_; }
        args[1].vt = VT_DISPATCH; args[1].pdispVal = so;
        DISPPARAMS dp = { args, nullptr, 2, 0 };
        bool ok = invoke_disp_guarded(sink_, 1 /* OnObjectReady */, &dp);
        so->Release();
        if (!ok) return WBEM_E_FAILED;
    }
    return S_OK;
}

HRESULT WINAPI SWbemSinkBridge::SetStatus(LONG flags, HRESULT hr_res, BSTR, IWbemClassObject *obj_param)
{
    if (!sink_ || flags != 0 || !tt_probe_com_iface(sink_, 7, true)) return S_OK;
    AddRef();
    tt::ComPtr<SWbemSinkBridge> pin(this);
    ISWbemObject *err_obj = obj_param ? SWbemObject::create(obj_param, svc_) : nullptr;
    VARIANT args[3];
    tt_VariantInit(&args[0]);
    tt_VariantInit(&args[1]);
    tt_VariantInit(&args[2]);
    if (ctx_) { args[0].vt = VT_DISPATCH; args[0].pdispVal = ctx_; }
    if (err_obj) { args[1].vt = VT_DISPATCH; args[1].pdispVal = err_obj; }
    args[2].vt = VT_I4; args[2].lVal = (LONG)hr_res;
    DISPPARAMS dp = { args, nullptr, 3, 0 };
    invoke_disp_guarded(sink_, 2 /* OnCompleted */, &dp);
    if (err_obj) err_obj->Release();
    return S_OK;
}

HRESULT WINAPI SWbemObject::PutAsync_(IDispatch *sink, LONG flags, IDispatch *nvs, IDispatch *ctx_d)
{
    tt::SelfPin<SWbemObject> self_pin(this);
    if (!sink || !tt_probe_com_iface(sink, 7, true)) return WBEM_E_INVALID_PARAMETER;
    if (!svc_) return WBEM_E_ACCESS_DENIED;
    auto *br = new (std::nothrow) SWbemSinkBridge(sink, ctx_d, svc_);
    if (!br) return E_OUTOFMEMORY;
    CtxGuard ctx(nvs);
    HRESULT hr = svc_->PutInstanceAsync(obj_, flags, ctx.p, br);
    br->Release();
    return hr;
}

HRESULT WINAPI SWbemObject::DeleteAsync_(IDispatch *sink, LONG flags, IDispatch *nvs, IDispatch *ctx_d)
{
    tt::SelfPin<SWbemObject> self_pin(this);
    if (!sink || !tt_probe_com_iface(sink, 7, true)) return WBEM_E_INVALID_PARAMETER;
    if (!svc_) return WBEM_E_ACCESS_DENIED;
    BSTR p = self_path_or_class();
    if (!p) return WBEM_E_FAILED;
    auto *br = new (std::nothrow) SWbemSinkBridge(sink, ctx_d, svc_);
    if (!br) { tt_SysFreeString(p); return E_OUTOFMEMORY; }
    CtxGuard ctx(nvs);
    HRESULT hr = svc_->DeleteInstanceAsync(p, flags, ctx.p, br);
    br->Release();
    tt_SysFreeString(p);
    return hr;
}

HRESULT WINAPI SWbemObject::Instances_(LONG flags, IDispatch *nvs, ISWbemObjectSet **set)
{
    tt::SelfPin<SWbemObject> self_pin(this);
    if (!set || !tt_poke_zero(set, sizeof(*set))) return E_POINTER;
    if (!svc_) return WBEM_E_FAILED;
    BSTR cls = self_path_or_class();
    if (!cls) return WBEM_E_FAILED;
    CtxGuard ctx(nvs);
    IEnumWbemClassObject *en = nullptr;
    HRESULT hr = svc_->CreateInstanceEnum(cls, flags, ctx.p, &en);
    tt_SysFreeString(cls);
    if (FAILED(hr) || !en) return FAILED(hr) ? hr : WBEM_E_FAILED;
    ISWbemObjectSet *res = new (std::nothrow) SWbemObjectSet(en, svc_);
    en->Release();
    return wb_poke_com(set, res);
}

HRESULT WINAPI SWbemObject::InstancesAsync_(IDispatch *sink, LONG flags, IDispatch *nvs, IDispatch *ctx_d)
{
    tt::SelfPin<SWbemObject> self_pin(this);
    if (!sink || !tt_probe_com_iface(sink, 7, true)) return WBEM_E_INVALID_PARAMETER;
    if (!svc_) return WBEM_E_FAILED;
    BSTR cls = self_path_or_class();
    if (!cls) return WBEM_E_FAILED;
    auto *br = new (std::nothrow) SWbemSinkBridge(sink, ctx_d, svc_);
    if (!br) { tt_SysFreeString(cls); return E_OUTOFMEMORY; }
    CtxGuard ctx(nvs);
    HRESULT hr = svc_->CreateInstanceEnumAsync(cls, flags, ctx.p, br);
    br->Release();
    tt_SysFreeString(cls);
    return hr;
}

HRESULT WINAPI SWbemObject::Subclasses_(LONG flags, IDispatch *nvs, ISWbemObjectSet **set)
{
    tt::SelfPin<SWbemObject> self_pin(this);
    if (!set || !tt_poke_zero(set, sizeof(*set))) return E_POINTER;
    if (!svc_) return WBEM_E_FAILED;
    BSTR cls = self_path_or_class();
    if (!cls) return WBEM_E_FAILED;
    CtxGuard ctx(nvs);
    IEnumWbemClassObject *en = nullptr;
    HRESULT hr = svc_->CreateClassEnum(cls, flags, ctx.p, &en);
    tt_SysFreeString(cls);
    if (FAILED(hr) && hr != E_NOTIMPL) return hr;
    ISWbemObjectSet *res = new (std::nothrow) SWbemObjectSet(en, svc_);
    if (en) en->Release();
    return wb_poke_com(set, res);
}

HRESULT WINAPI SWbemObject::SubclassesAsync_(IDispatch *sink, LONG flags, IDispatch *nvs, IDispatch *ctx_d)
{
    tt::SelfPin<SWbemObject> self_pin(this);
    if (!sink || !tt_probe_com_iface(sink, 7, true)) return WBEM_E_INVALID_PARAMETER;
    if (!svc_) return WBEM_E_FAILED;
    BSTR cls = self_path_or_class();
    if (!cls) return WBEM_E_FAILED;
    auto *br = new (std::nothrow) SWbemSinkBridge(sink, ctx_d, svc_);
    if (!br) { tt_SysFreeString(cls); return E_OUTOFMEMORY; }
    CtxGuard ctx(nvs);
    HRESULT hr = svc_->CreateClassEnumAsync(cls, flags, ctx.p, br);
    if (hr == E_NOTIMPL) { br->SetStatus(0, S_OK, nullptr, nullptr); hr = S_OK; }
    br->Release();
    tt_SysFreeString(cls);
    return hr;
}

HRESULT WINAPI SWbemObject::Associators_(BSTR a, BSTR rc, BSTR rr, BSTR r, VARIANT_BOOL co, VARIANT_BOOL so,
                                         BSTR raq, BSTR rq, LONG flags, IDispatch *nvs, ISWbemObjectSet **set)
{
    tt::SelfPin<SWbemObject> self_pin(this);
    if (!set || !tt_poke_zero(set, sizeof(*set))) return E_POINTER;
    if (!svc_) return WBEM_E_FAILED;
    BSTR p = self_path_or_class();
    if (!p) return WBEM_E_FAILED;
    BSTR q = nullptr;
    HRESULT hr = build_assoc_wql(p, a, rc, rr, r, co, so, raq, rq, &q);
    tt_SysFreeString(p);
    if (FAILED(hr)) return hr;
    BSTR wql = tt_SysAllocString((const WCHAR *)u"WQL");
    if (!wql) { tt_SysFreeString(q); return E_OUTOFMEMORY; }
    CtxGuard ctx(nvs);
    IEnumWbemClassObject *en = nullptr;
    hr = svc_->ExecQuery(wql, q, flags, ctx.p, &en);
    tt_SysFreeString(wql);
    tt_SysFreeString(q);
    if (FAILED(hr) || !en) return FAILED(hr) ? hr : WBEM_E_FAILED;
    ISWbemObjectSet *res = new (std::nothrow) SWbemObjectSet(en, svc_);
    en->Release();
    return wb_poke_com(set, res);
}

HRESULT WINAPI SWbemObject::AssociatorsAsync_(IDispatch *sink, BSTR a, BSTR rc, BSTR rr, BSTR r, VARIANT_BOOL co, VARIANT_BOOL so,
                                              BSTR raq, BSTR rq, LONG flags, IDispatch *nvs, IDispatch *ctx_d)
{
    tt::SelfPin<SWbemObject> self_pin(this);
    if (!sink || !tt_probe_com_iface(sink, 7, true)) return WBEM_E_INVALID_PARAMETER;
    if (!svc_) return WBEM_E_FAILED;
    BSTR p = self_path_or_class();
    if (!p) return WBEM_E_FAILED;
    BSTR q = nullptr;
    HRESULT hr = build_assoc_wql(p, a, rc, rr, r, co, so, raq, rq, &q);
    tt_SysFreeString(p);
    if (FAILED(hr)) return hr;
    auto *br = new (std::nothrow) SWbemSinkBridge(sink, ctx_d, svc_);
    if (!br) { tt_SysFreeString(q); return E_OUTOFMEMORY; }
    BSTR wql = tt_SysAllocString((const WCHAR *)u"WQL");
    if (!wql) { br->Release(); tt_SysFreeString(q); return E_OUTOFMEMORY; }
    CtxGuard ctx(nvs);
    hr = svc_->ExecQueryAsync(wql, q, flags, ctx.p, br);
    tt_SysFreeString(wql);
    tt_SysFreeString(q);
    br->Release();
    return hr;
}

HRESULT WINAPI SWbemObject::References_(BSTR rc, BSTR r, VARIANT_BOOL co, VARIANT_BOOL so,
                                        BSTR rq, LONG flags, IDispatch *nvs, ISWbemObjectSet **set)
{
    tt::SelfPin<SWbemObject> self_pin(this);
    if (!set || !tt_poke_zero(set, sizeof(*set))) return E_POINTER;
    if (!svc_) return WBEM_E_FAILED;
    BSTR p = self_path_or_class();
    if (!p) return WBEM_E_FAILED;
    BSTR q = nullptr;
    HRESULT hr = build_refs_wql(p, rc, r, co, so, rq, &q);
    tt_SysFreeString(p);
    if (FAILED(hr)) return hr;
    BSTR wql = tt_SysAllocString((const WCHAR *)u"WQL");
    if (!wql) { tt_SysFreeString(q); return E_OUTOFMEMORY; }
    CtxGuard ctx(nvs);
    IEnumWbemClassObject *en = nullptr;
    hr = svc_->ExecQuery(wql, q, flags, ctx.p, &en);
    tt_SysFreeString(wql);
    tt_SysFreeString(q);
    if (FAILED(hr) || !en) return FAILED(hr) ? hr : WBEM_E_FAILED;
    ISWbemObjectSet *res = new (std::nothrow) SWbemObjectSet(en, svc_);
    en->Release();
    return wb_poke_com(set, res);
}

HRESULT WINAPI SWbemObject::ReferencesAsync_(IDispatch *sink, BSTR rc, BSTR r, VARIANT_BOOL co, VARIANT_BOOL so,
                                             BSTR rq, LONG flags, IDispatch *nvs, IDispatch *ctx_d)
{
    tt::SelfPin<SWbemObject> self_pin(this);
    if (!sink || !tt_probe_com_iface(sink, 7, true)) return WBEM_E_INVALID_PARAMETER;
    if (!svc_) return WBEM_E_FAILED;
    BSTR p = self_path_or_class();
    if (!p) return WBEM_E_FAILED;
    BSTR q = nullptr;
    HRESULT hr = build_refs_wql(p, rc, r, co, so, rq, &q);
    tt_SysFreeString(p);
    if (FAILED(hr)) return hr;
    auto *br = new (std::nothrow) SWbemSinkBridge(sink, ctx_d, svc_);
    if (!br) { tt_SysFreeString(q); return E_OUTOFMEMORY; }
    BSTR wql = tt_SysAllocString((const WCHAR *)u"WQL");
    if (!wql) { br->Release(); tt_SysFreeString(q); return E_OUTOFMEMORY; }
    CtxGuard ctx(nvs);
    hr = svc_->ExecQueryAsync(wql, q, flags, ctx.p, br);
    tt_SysFreeString(wql);
    tt_SysFreeString(q);
    br->Release();
    return hr;
}

HRESULT WINAPI SWbemObject::ExecMethod_(BSTR method, IDispatch *in, LONG flags, IDispatch *nvs, ISWbemObject **out)
{
    tt::SelfPin<SWbemObject> self_pin(this);
    if (out && !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
    std::u16string sm;
    if (!method || !probe_bstr_copy(method, &sm) || sm.empty()) return WBEM_E_INVALID_PARAMETER;
    if (!svc_) return WBEM_E_METHOD_NOT_IMPLEMENTED;
    BSTR p = self_path_or_class();
    if (!p) return WBEM_E_FAILED;
    BSTR m_safe = tt_alloc_bstr(sm);
    if (!m_safe) { tt_SysFreeString(p); return E_OUTOFMEMORY; }
    CtxGuard ctx(nvs);
    IWbemClassObject *in_co = nullptr;
    tt::ComPtr<SWbemObject> in_obj = SWbemObject::acquire(in);
    if (in_obj) in_co = in_obj->inner();
    IWbemClassObject *out_co = nullptr;
    HRESULT hr = svc_->ExecMethod(p, m_safe, flags, ctx.p, in_co, out ? &out_co : nullptr, nullptr);
    tt_SysFreeString(m_safe);
    tt_SysFreeString(p);
    if (SUCCEEDED(hr) && out && out_co) {
        ISWbemObject *res = SWbemObject::create(out_co, svc_);
        out_co->Release();
        return wb_poke_com(out, res);
    }
    if (out_co) out_co->Release();
    return hr;
}

HRESULT WINAPI SWbemObject::ExecMethodAsync_(IDispatch *sink, BSTR method, IDispatch *in, LONG flags, IDispatch *nvs, IDispatch *ctx_d)
{
    tt::SelfPin<SWbemObject> self_pin(this);
    std::u16string sm;
    if (!sink || !tt_probe_com_iface(sink, 7, true) || !method || !probe_bstr_copy(method, &sm))
        return WBEM_E_INVALID_PARAMETER;
    if (!svc_) return WBEM_E_METHOD_NOT_IMPLEMENTED;
    BSTR p = self_path_or_class();
    if (!p) return WBEM_E_FAILED;
    BSTR m_safe = tt_alloc_bstr(sm);
    if (!m_safe) { tt_SysFreeString(p); return E_OUTOFMEMORY; }
    auto *br = new (std::nothrow) SWbemSinkBridge(sink, ctx_d, svc_);
    if (!br) { tt_SysFreeString(m_safe); tt_SysFreeString(p); return E_OUTOFMEMORY; }
    CtxGuard ctx(nvs);
    IWbemClassObject *in_co = nullptr;
    tt::ComPtr<SWbemObject> in_obj = SWbemObject::acquire(in);
    if (in_obj) in_co = in_obj->inner();
    HRESULT hr = svc_->ExecMethodAsync(p, m_safe, flags, ctx.p, in_co, br);
    tt_SysFreeString(m_safe);
    br->Release();
    tt_SysFreeString(p);
    return hr;
}

/* ------------------------------------------------------------------ ISWbemLocator */

class SWbemLocator final : public tt::Com<SWbemLocator, ISWbemLocator> {
    struct SafetyTearOff final : IObjectSafety_ {
        SWbemLocator *owner_;
        DWORD opts_ = 0;
        explicit SafetyTearOff(SWbemLocator *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetInterfaceSafetyOptions(const GUID &riid, DWORD *supported, DWORD *enabled) override
        {
            if (!supported || !enabled || !tt_mem_writable(supported, sizeof(DWORD)) || !tt_mem_writable(enabled, sizeof(DWORD)))
                return E_POINTER;
            const GUID *p = tt_refiid_ptr(riid);
            if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
            if (!(*p == IID_IUnknown) && !(*p == IID_IDispatch_) && !(*p == IID_ISWbemLocator)) {
                *supported = 0; *enabled = 0;
                return E_NOINTERFACE;
            }
            *supported = 0x3u; /* INTERFACESAFE_FOR_UNTRUSTED_CALLER | INTERFACESAFE_FOR_UNTRUSTED_DATA */
            *enabled = opts_;
            return S_OK;
        }
        HRESULT WINAPI SetInterfaceSafetyOptions(const GUID &riid, DWORD mask, DWORD enabled) override
        {
            const GUID *p = tt_refiid_ptr(riid);
            if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
            if (!(*p == IID_IUnknown) && !(*p == IID_IDispatch_) && !(*p == IID_ISWbemLocator))
                return E_NOINTERFACE;
            if (mask & ~0x3u) return E_FAIL;
            opts_ = (opts_ & ~mask) | (enabled & mask);
            return S_OK;
        }
    } safety_{ this };
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        const GUID *riid = tt_refiid_ptr(iid);
        GUID g{};
        if (!riid || !tt_probe_peek_copy(&g, riid, sizeof g)) return E_INVALIDARG;
        if (g == IID_IObjectSafety_) {
            void *res = static_cast<IObjectSafety_ *>(&safety_);
            AddRef();
            if (!tt_probe_poke_copy(out, &res, sizeof res)) { Release(); return E_POINTER; }
            return S_OK;
        }
        void *res = nullptr;
        HRESULT hr = qi(g, &res, { &IID_ISWbemLocator, &IID_IDispatch_ });
        if (SUCCEEDED(hr) && !tt_probe_poke_copy(out, &res, sizeof res)) {
            static_cast<tt::IUnknown *>(res)->Release();
            return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        static const disp_entry tab[] = { { "ConnectServer", 1 }, { "Security_", 2 } };
        return make_wbem_typeinfo(i, IID_ISWbemLocator, "ISWbemLocator", tab, 2, ti);
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const disp_entry tab[] = { { "ConnectServer", 1 }, { "Security_", 2 } };
        return lookup_dispid(tab, 2, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        tt::SelfPin<SWbemLocator> self_pin(this);
        DispSnap dp; HRESULT phr = S_OK;
        if (!dp.init(p, res, ei, argerr, &phr)) return phr;
        if (id == 1) {
            DispBstr srv(dp, 0), ns(dp, 1), usr(dp, 2), pw(dp, 3), loc(dp, 4), auth(dp, 5);
            if (!srv.ok || !ns.ok || !usr.ok || !pw.ok || !loc.ok || !auth.ok) return DISP_E_TYPEMISMATCH;
            ISWbemServices *svc = nullptr;
            HRESULT hr = ConnectServer(srv, ns, usr, pw, loc, auth, disp_arg_long(dp, 6, 0), disp_arg_disp(dp, 7), &svc);
            if (SUCCEEDED(hr)) hr = set_result_disp(res, svc);
            return hr;
        }
        if (id == 2) { ISWbemSecurity *s = nullptr; HRESULT hr = get_Security_(&s); if (SUCCEEDED(hr)) hr = set_result_disp(res, s); return hr; }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI ConnectServer(BSTR server, BSTR ns, BSTR user, BSTR pw, BSTR locale, BSTR auth, LONG flags, IDispatch *nvs, ISWbemServices **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        std::u16string s_srv, s_ns, s_user, s_pw, s_loc, s_auth;
        if (!probe_bstr_copy(server, &s_srv) || !probe_bstr_copy(ns, &s_ns) ||
            !probe_bstr_copy(user, &s_user) || !probe_bstr_copy(pw, &s_pw) ||
            !probe_bstr_copy(locale, &s_loc) || !probe_bstr_copy(auth, &s_auth))
            return WBEM_E_INVALID_PARAMETER;
        IWbemLocator *loc = nullptr;
        HRESULT hr = tt_com_create(CLSID_WbemLocator, IID_IWbemLocator, (void **)&loc);
        if (FAILED(hr) || !loc) return FAILED(hr) ? hr : WBEM_E_FAILED;
        if (s_srv.empty()) s_srv = u".";
        if (s_ns.empty()) s_ns = u"root\\cimv2";
        std::u16string full;
        if (s_ns.size() >= 2 && ((s_ns[0] == u'\\' && s_ns[1] == u'\\') || (s_ns[0] == u'/' && s_ns[1] == u'/'))) {
            full = std::move(s_ns);
        } else {
            size_t t1 = 0, need = 0;
            if (!tt::checked_add(s_srv.size(), (size_t)3, &t1) || !tt::checked_add(t1, s_ns.size(), &need) ||
                !tt::try_str_reserve(full, need)) {
                loc->Release();
                return E_OUTOFMEMORY;
            }
            full.append(u"\\\\", 2);
            full.append(s_srv);
            full.push_back(u'\\');
            full.append(s_ns);
        }
        BSTR bfull = bstr(full);
        BSTR bu = user ? bstr(s_user) : nullptr;
        BSTR bp = pw ? bstr(s_pw) : nullptr;
        BSTR bl = locale ? bstr(s_loc) : nullptr;
        BSTR ba = auth ? bstr(s_auth) : nullptr;
        if (!bfull || (user && !bu) || (pw && !bp) || (locale && !bl) || (auth && !ba)) {
            tt_SysFreeString(ba); tt_SysFreeString(bl); tt_SysFreeString(bp); tt_SysFreeString(bu);
            tt_SysFreeString(bfull);
            loc->Release();
            return E_OUTOFMEMORY;
        }
        CtxGuard ctx(nvs);
        IWbemServices *svc = nullptr;
        hr = loc->ConnectServer(bfull, bu, bp, bl, flags, ba, ctx.p, &svc);
        tt_SysFreeString(ba); tt_SysFreeString(bl); tt_SysFreeString(bp); tt_SysFreeString(bu);
        tt_SysFreeString(bfull);
        loc->Release();
        if (FAILED(hr) || !svc) return FAILED(hr) ? hr : WBEM_E_FAILED;
        ISWbemServices *res = new (std::nothrow) SWbemServices(svc);
        svc->Release();
        return wb_poke_com(out, res);
    }
    HRESULT WINAPI get_Security_(ISWbemSecurity **sec) override
    {
        if (!sec || !tt_poke_zero(sec, sizeof(*sec))) return E_POINTER;
        return wb_poke_com(sec, static_cast<ISWbemSecurity *>(new (std::nothrow) SWbemSecurity(false, 0)));
    }
};

/* ------------------------------------------------------------------ CLSID_WinMGMTS (IParseDisplayName for "winmgmts:") */

class WinMGMTS final : public tt::Com<WinMGMTS, ttcom::IParseDisplayName> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &ttcom::IID_IParseDisplayName }); }
    HRESULT WINAPI ParseDisplayName(ttcom::IBindCtx *, WCHAR *display_name, ULONG *eaten, ttcom::IMoniker **out) override
    {
        if (!display_name || !eaten || !out) return E_INVALIDARG;
        if (!tt_poke_zero(out, sizeof(*out)) || !tt_poke_zero(eaten, sizeof(*eaten))) return E_POINTER;
        std::u16string s;
        if (!probe_bstr_copy(display_name, &s)) return E_INVALIDARG;
        if (s.size() < 9 || !ieq_u16(s.substr(0, 9), u"winmgmts:")) return (HRESULT)0x800401E4;   /* MK_E_SYNTAX */
        size_t pos = 9;
        /* optional security "{...}" and/or locale "[...]" blocks, followed by optional '!' */
        while (pos < s.size() && (s[pos] == u'{' || s[pos] == u'[')) {
            char16_t endch = (s[pos] == u'{') ? u'}' : u']';
            size_t close = s.find(endch, pos);
            if (close == std::u16string::npos) return (HRESULT)0x800401E4;
            pos = close + 1;
        }
        if (pos < s.size() && s[pos] == u'!') pos++;
        std::u16string rest = s.substr(pos);

        std::u16string srv, ns, rel;
        if (!rest.empty()) {
            IWbemPath *wp = nullptr;
            HRESULT hr = tt_com_create(CLSID_WbemDefPath, IID_IWbemPath, (void **)&wp);
            if (FAILED(hr) || !wp) return FAILED(hr) ? hr : E_FAIL;
            hr = wp->SetText(WBEMPATH_CREATE_ACCEPT_ALL, (LPCWSTR)rest.c_str());
            if (FAILED(hr)) { wp->Release(); return hr; }
            auto rd_text = [&](LONG fl) -> std::u16string {
                ULONG len = 0;
                if (wp->GetText(fl, &len, nullptr) != S_OK || len <= 1) return u"";
                std::u16string buf(len - 1, 0);
                if (wp->GetText(fl, &len, (LPWSTR)buf.data()) != S_OK) return u"";
                return buf;
            };
            ULONG slen = 0;
            if (wp->GetServer(&slen, nullptr) == S_OK && slen > 1) {
                srv.resize(slen - 1);
                wp->GetServer(&slen, (LPWSTR)srv.data());
            }
            ns = rd_text(WBEMPATH_GET_NAMESPACE_ONLY);
            rel = rd_text(WBEMPATH_GET_RELATIVE_ONLY);
            wp->Release();
        }

        SWbemLocator *loc = new (std::nothrow) SWbemLocator();
        if (!loc) return E_OUTOFMEMORY;
        BSTR bsrv = srv.empty() ? nullptr : bstr(srv);
        BSTR bns = ns.empty() ? nullptr : bstr(ns);
        ISWbemServices *svc = nullptr;
        HRESULT hr = loc->ConnectServer(bsrv, bns, nullptr, nullptr, nullptr, nullptr, 0, nullptr, &svc);
        tt_SysFreeString(bsrv);
        tt_SysFreeString(bns);
        loc->Release();
        if (FAILED(hr) || !svc) return FAILED(hr) ? hr : E_FAIL;

        typedef HRESULT (WINAPI *cpm_t)(tt::IUnknown *, ttcom::IMoniker **);
        static void *cpm_slot;
        auto cpm = (cpm_t)tt_cached_builtin(&cpm_slot, "ole32", "CreatePointerMoniker");
        if (!cpm) { svc->Release(); return E_FAIL; }

        ttcom::IMoniker *mk = nullptr;
        if (rel.empty()) {
            hr = cpm(svc, &mk);
        } else {
            BSTR brel = bstr(rel);
            if (!brel) { svc->Release(); return E_OUTOFMEMORY; }
            ISWbemObject *obj = nullptr;
            hr = svc->Get(brel, 0, nullptr, &obj);
            tt_SysFreeString(brel);
            if (SUCCEEDED(hr) && obj) {
                hr = cpm(obj, &mk);
                obj->Release();
            }
        }
        svc->Release();
        if (SUCCEEDED(hr)) {
            ULONG len = (ULONG)s.size();
            if (!tt_probe_poke_copy(out, &mk, sizeof mk)) { if (mk) mk->Release(); return E_POINTER; }
            if (!tt_probe_poke_copy(eaten, &len, sizeof len)) {
                (void)tt_poke_zero(out, sizeof(*out));
                if (mk) mk->Release();
                return E_POINTER;
            }
        } else if (mk) {
            mk->Release();
        }
        return hr;
    }
};

template <class T>
HRESULT create_wbemdisp(const GUID &iid, void **out)
{
    if (!out || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
    T *o = new (std::nothrow) T();
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}
static HRESULT create_wbemdisp_nvs(const GUID &iid, void **out)
{
    if (!out || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
    SWbemNamedValueSet *o = SWbemNamedValueSet::create();
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}
} // anonymous namespace

TT_COM_CLASS(SWbemLocator, CLSID_SWbemLocator, create_wbemdisp<SWbemLocator>)
TT_COM_CLASS(SWbemNamedValueSet, CLSID_SWbemNamedValueSet, create_wbemdisp_nvs)
TT_COM_CLASS(SWbemObjectPath, CLSID_SWbemObjectPath, create_wbemdisp<SWbemObjectPath>)
TT_COM_CLASS(WinMGMTS, CLSID_WinMGMTS, create_wbemdisp<WinMGMTS>)

extern void tt_com_register_progid(const char *progid, const GUID *clsid);   /* misc.cpp */
__attribute__((constructor)) static void wbemdisp_progids(void)
{
    tt_com_register_progid("WbemScripting.SWbemLocator", &CLSID_SWbemLocator);
    tt_com_register_progid("WbemScripting.SWbemLocator.1", &CLSID_SWbemLocator);
    tt_com_register_progid("WbemScripting.SWbemNamedValueSet", &CLSID_SWbemNamedValueSet);
    tt_com_register_progid("WbemScripting.SWbemNamedValueSet.1", &CLSID_SWbemNamedValueSet);
    tt_com_register_progid("WbemScripting.SWbemObjectPath", &CLSID_SWbemObjectPath);
    tt_com_register_progid("WbemScripting.SWbemObjectPath.1", &CLSID_SWbemObjectPath);
    tt_com_register_progid("WINMGMTS", &CLSID_WinMGMTS);
    tt_com_register_progid("WINMGMTS.1", &CLSID_WinMGMTS);
}

WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
static WINAPI HRESULT tt_wbemdisp_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (!clsid || !iid || !tt_mem_readable(clsid, sizeof(GUID)) || !tt_mem_readable(iid, sizeof(GUID)))
        return E_INVALIDARG;
    GUID c, i;
    memcpy(&c, clsid, sizeof(GUID));
    memcpy(&i, iid, sizeof(GUID));
    if (!(c == CLSID_SWbemLocator) && !(c == CLSID_SWbemNamedValueSet) &&
        !(c == CLSID_SWbemObjectPath) && !(c == CLSID_WinMGMTS))
        return (HRESULT)0x80040111;   /* CLASS_E_CLASSNOTAVAILABLE */
    return tt_com_builtin_class_object(c, i, out);
}
static WINAPI HRESULT tt_wbemdisp_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_wbemdisp_DllRegisterServer(void) { return S_OK; }

TT_EXPORTS("wbemdisp", wbemdisp,
    { "DllGetClassObject", (void *)tt_wbemdisp_DllGetClassObject },
    { "DllCanUnloadNow", (void *)tt_wbemdisp_DllCanUnloadNow },
    { "DllRegisterServer", (void *)tt_wbemdisp_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_wbemdisp_DllRegisterServer })
