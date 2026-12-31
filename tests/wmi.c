/*
 * WMI completeness tests (topic 314):
 *   - wbemprox: IWbemContext, IWbemQualifierSet, IWbemObjectAccess, IWbemClassObject mutation,
 *     IWbemCallResult, async queries (ExecQueryAsync, CreateInstanceEnumAsync, GetObjectAsync,
 *     NextAsync, CancelAsyncCall), IUnsecuredApartment / IWbemUnsecuredApartment,
 *     IWbemRefresher / IWbemConfigureRefresher / IWbemHiPerfEnum, DllGetClassObject
 *   - wmiutils: IWbemPath, IWbemPathKeyList, IWbemStatusCodeText, DllGetClassObject
 *   - wbemdisp: SWbemLocator, SWbemServices, SWbemObjectSet, SWbemObject (dual + dynamic IDispatch),
 *     SWbemPropertySet / SWbemProperty, SWbemNamedValueSet, WinMGMTS (CoGetObject "winmgmts:")
 *   - wmi.dll + advapi32.dll: ETW trace APIs (with i386 64-bit TRACEHANDLE stack-cleanup audit)
 *     and legacy Wmi* data-block APIs
 */
#define COBJMACROS
#define INITGUID
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>
#include <wmiutils.h>
#include <wbemdisp.h>
#include <evntrace.h>
#include "abi32.h"

static volatile LONG fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); InterlockedIncrement(&fails); } } while (0)

/* GUIDs not always defined by mingw-w64 headers */
static const CLSID CLSID_WbemContext_t = { 0x674b6698, 0xee92, 0x11d0, { 0xad, 0x71, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } };
static const CLSID CLSID_WbemRefresher_t = { 0xc71566f2, 0x561e, 0x11d1, { 0xad, 0x87, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } };
static const CLSID CLSID_UnsecuredApartment_t = { 0x49bd2028, 0x1523, 0x11d1, { 0xad, 0x79, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } };
static const CLSID CLSID_WbemClassObject_t = { 0x9a653086, 0x174f, 0x11d2, { 0xb5, 0xf9, 0x00, 0x10, 0x4b, 0x70, 0x3e, 0xfd } };
static const CLSID CLSID_WbemDefPath_t = { 0xcf4cc405, 0xe2c5, 0x4ddd, { 0xb3, 0xce, 0x5e, 0x75, 0x82, 0xd8, 0xc9, 0xfa } };
static const CLSID CLSID_WbemStatusCode_t = { 0xeb87e1bd, 0x3233, 0x11d2, { 0xae, 0xc9, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20 } };
static const CLSID CLSID_SWbemLocator_t = { 0x76a64158, 0xcb41, 0x11d1, { 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
static const CLSID CLSID_SWbemNamedValueSet_t = { 0x9aed384e, 0xce8b, 0x11d1, { 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
static const CLSID CLSID_WinMGMTS_t = { 0x172bddf8, 0xceea, 0x11d1, { 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
static const IID IID_IWbemPath_t = { 0x3bc15af2, 0x736c, 0x477e, { 0x9e, 0x51, 0x23, 0x8a, 0xf8, 0x66, 0x7d, 0xcc } };
static const GUID IID_NULL_t = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };

/* ------------------------------------------------------------------ test sink */

typedef struct {
    IWbemObjectSink iface;
    LONG refs;
    int indicated;
    int progress_count;
    int completed;
    HRESULT final_hr;
    HANDLE done_ev;
    IWbemServices *cancel_svc;   /* if non-NULL, CancelAsyncCall on first Indicate */
    IWbemServices *release_svc;  /* if non-NULL, Release on first Indicate (tests H4 self-hold) */
} TestSink;

static HRESULT WINAPI sink_qi(IWbemObjectSink *iface, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWbemObjectSink)) {
        *out = iface;
        IWbemObjectSink_AddRef(iface);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sink_addref(IWbemObjectSink *iface)
{
    TestSink *s = (TestSink *)iface;
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI sink_release(IWbemObjectSink *iface)
{
    TestSink *s = (TestSink *)iface;
    LONG r = InterlockedDecrement(&s->refs);
    if (!r) {
        if (s->done_ev) CloseHandle(s->done_ev);
        free(s);
    }
    return (ULONG)r;
}
static HRESULT WINAPI sink_indicate(IWbemObjectSink *iface, LONG count, IWbemClassObject **objs)
{
    TestSink *s = (TestSink *)iface;
    s->indicated += count;
    if (count > 0 && objs && objs[0]) {
        VARIANT v; VariantInit(&v);
        if (SUCCEEDED(IWbemClassObject_Get(objs[0], L"__CLASS", 0, &v, NULL, NULL))) {
            CHECK(V_VT(&v) == VT_BSTR && SysStringLen(V_BSTR(&v)) > 0);
            VariantClear(&v);
        }
    }
    if (s->cancel_svc) {
        IWbemServices *svc = s->cancel_svc;
        s->cancel_svc = NULL;
        CHECK(IWbemServices_CancelAsyncCall(svc, iface) == S_OK);
    }
    if (s->release_svc) {
        IWbemServices *svc = s->release_svc;
        s->release_svc = NULL;
        IWbemServices_Release(svc);
    }
    return S_OK;
}
static HRESULT WINAPI sink_set_status(IWbemObjectSink *iface, LONG flags, HRESULT hr, BSTR param, IWbemClassObject *obj)
{
    TestSink *s = (TestSink *)iface;
    (void)param; (void)obj;
    if (flags == WBEM_STATUS_PROGRESS) s->progress_count++;
    if (flags == WBEM_STATUS_COMPLETE) {
        s->completed++;
        s->final_hr = hr;
        if (s->done_ev) SetEvent(s->done_ev);
    }
    return S_OK;
}
static IWbemObjectSinkVtbl sink_vtbl = {
    sink_qi, sink_addref, sink_release, sink_indicate, sink_set_status
};
static TestSink *sink_new(void)
{
    TestSink *s = (TestSink *)calloc(1, sizeof *s);
    s->iface.lpVtbl = &sink_vtbl;
    s->refs = 1;
    s->final_hr = E_FAIL;
    s->done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    return s;
}
static void sink_wait(TestSink *s)
{
    CHECK(s && s->done_ev && WaitForSingleObject(s->done_ev, 5000) == WAIT_OBJECT_0);
}

/* ------------------------------------------------------------------ 1. IWbemContext */

static void test_context(void)
{
    HMODULE hm = LoadLibraryA("wbemprox.dll");
    CHECK(hm != NULL);
    if (hm) {
        typedef HRESULT (WINAPI *dgco_t)(REFCLSID, REFIID, void **);
        dgco_t dgco = (dgco_t)(void *)GetProcAddress(hm, "DllGetClassObject");
        CHECK(dgco != NULL);
        if (dgco) {
            IClassFactory *cf = NULL;
            CHECK(dgco(&CLSID_WbemContext_t, &IID_IClassFactory, (void **)&cf) == S_OK && cf);
            if (cf) IClassFactory_Release(cf);
            CHECK(dgco(&CLSID_SWbemLocator_t, &IID_IClassFactory, (void **)&cf) == CLASS_E_CLASSNOTAVAILABLE);
        }
        FreeLibrary(hm);
    }

    IWbemContext *ctx = NULL;
    CHECK(CoCreateInstance(&CLSID_WbemContext_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemContext, (void **)&ctx) == S_OK && ctx);
    if (!ctx) return;

    VARIANT v; VariantInit(&v);
    V_VT(&v) = VT_I4; V_I4(&v) = 42;
    CHECK(IWbemContext_SetValue(ctx, NULL, 0, &v) == WBEM_E_INVALID_PARAMETER);
    CHECK(IWbemContext_SetValue(ctx, L"Num", 1, &v) == WBEM_E_INVALID_PARAMETER);
    CHECK(IWbemContext_SetValue(ctx, L"Num", 0, &v) == S_OK);

    V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(L"hello");
    CHECK(IWbemContext_SetValue(ctx, L"Greeting", 0, &v) == S_OK);
    VariantClear(&v);

    /* Case-insensitive get + overwrite */
    VARIANT got; VariantInit(&got);
    CHECK(IWbemContext_GetValue(ctx, L"greeting", 0, &got) == S_OK && V_VT(&got) == VT_BSTR && !wcscmp(V_BSTR(&got), L"hello"));
    VariantClear(&got);
    CHECK(IWbemContext_GetValue(ctx, L"Missing", 0, &got) == WBEM_E_NOT_FOUND);

    V_VT(&v) = VT_I4; V_I4(&v) = 99;
    CHECK(IWbemContext_SetValue(ctx, L"num", 0, &v) == S_OK);
    CHECK(IWbemContext_GetValue(ctx, L"NUM", 0, &got) == S_OK && V_VT(&got) == VT_I4 && V_I4(&got) == 99);

    /* GetNames */
    SAFEARRAY *names = NULL;
    CHECK(IWbemContext_GetNames(ctx, 0, &names) == S_OK && names);
    if (names) {
        LONG lb = 0, ub = -1;
        SafeArrayGetLBound(names, 1, &lb); SafeArrayGetUBound(names, 1, &ub);
        CHECK(ub - lb + 1 == 2);
        SafeArrayDestroy(names);
    }

    /* Clone is independent */
    IWbemContext *copy = NULL;
    CHECK(IWbemContext_Clone(ctx, &copy) == S_OK && copy);
    CHECK(IWbemContext_DeleteValue(ctx, L"NUM", 0) == S_OK);
    CHECK(IWbemContext_DeleteValue(ctx, L"NUM", 0) == WBEM_S_FALSE);
    CHECK(IWbemContext_GetValue(ctx, L"Num", 0, &got) == WBEM_E_NOT_FOUND);
    if (copy) {
        CHECK(IWbemContext_GetValue(copy, L"Num", 0, &got) == S_OK && V_I4(&got) == 99);
        /* Enumeration */
        BSTR en_name = NULL;
        CHECK(IWbemContext_Next(copy, 0, &en_name, &got) == WBEM_E_UNEXPECTED);
        CHECK(IWbemContext_BeginEnumeration(copy, 0) == S_OK);
        int count = 0;
        while (IWbemContext_Next(copy, 0, &en_name, &got) == S_OK) {
            CHECK(en_name != NULL);
            SysFreeString(en_name); en_name = NULL;
            VariantClear(&got);
            count++;
        }
        CHECK(count == 2);
        CHECK(IWbemContext_EndEnumeration(copy) == S_OK);
        CHECK(IWbemContext_DeleteAll(copy) == S_OK);
        CHECK(IWbemContext_GetValue(copy, L"Num", 0, &got) == WBEM_E_NOT_FOUND);
        IWbemContext_Release(copy);
    }

    /* M5: VT_BYREF stored via Context::SetValue must be deep-copied (not dangling) */
    {
        BSTR local_bstr = SysAllocString(L"byref-ctx-val");
        VARIANT vbref; VariantInit(&vbref);
        V_VT(&vbref) = VT_BSTR | VT_BYREF; V_BSTRREF(&vbref) = &local_bstr;
        CHECK(IWbemContext_SetValue(ctx, L"ByRefKey", 0, &vbref) == S_OK);
        SysFreeString(local_bstr); local_bstr = NULL;
        CHECK(IWbemContext_GetValue(ctx, L"ByRefKey", 0, &got) == S_OK && V_VT(&got) == VT_BSTR && !wcscmp(V_BSTR(&got), L"byref-ctx-val"));
        VariantClear(&got);
        CHECK(IWbemContext_DeleteValue(ctx, L"ByRefKey", 0) == S_OK);
    }

    IWbemContext_Release(ctx);
}

/* ------------------------------------------------------------------ 2. QualifierSet, ObjectAccess, Put/Spawn */

static void test_qualifiers_and_object_access(IWbemServices *svc)
{
    BSTR path = SysAllocString(L"Win32_LogicalDisk.DeviceID=\"C:\"");
    IWbemClassObject *disk = NULL;
    CHECK(IWbemServices_GetObject(svc, path, 0, NULL, &disk, NULL) == S_OK && disk);
    SysFreeString(path);
    if (!disk) return;

    /* System properties: __RELPATH, __PATH, __PROPERTY_COUNT */
    VARIANT v; VariantInit(&v);
    CHECK(IWbemClassObject_Get(disk, L"__RELPATH", 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_BSTR && wcsstr(V_BSTR(&v), L"Win32_LogicalDisk.DeviceID=\"C:\""));
    VariantClear(&v);
    CHECK(IWbemClassObject_Get(disk, L"__PROPERTY_COUNT", 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_I4 && V_I4(&v) >= 5);

    /* H2: full WMI paths with '.' in server name, implied single key, and malformed key rejection */
    {
        BSTR fp1 = SysAllocString(L"\\\\.\\root\\cimv2:Win32_LogicalDisk.DeviceID=\"C:\"");
        BSTR fp2 = SysAllocString(L"\\\\host.domain\\root\\cimv2:Win32_LogicalDisk.DeviceID=\"C:\"");
        BSTR imp_ok = SysAllocString(L"Win32_LogicalDisk=\"C:\"");
        BSTR imp_miss = SysAllocString(L"Win32_LogicalDisk=\"Z:\"");
        BSTR bad_key = SysAllocString(L"Win32_LogicalDisk.NoEqualsHere");
        IWbemClassObject *o = NULL;
        CHECK(IWbemServices_GetObject(svc, fp1, 0, NULL, &o, NULL) == S_OK && o);
        if (o) IWbemClassObject_Release(o);
        o = NULL;
        CHECK(IWbemServices_GetObject(svc, fp2, 0, NULL, &o, NULL) == S_OK && o);
        if (o) IWbemClassObject_Release(o);
        o = NULL;
        CHECK(IWbemServices_GetObject(svc, imp_ok, 0, NULL, &o, NULL) == S_OK && o);
        if (o) IWbemClassObject_Release(o);
        o = NULL;
        CHECK(IWbemServices_GetObject(svc, imp_miss, 0, NULL, &o, NULL) == WBEM_E_NOT_FOUND && !o);
        CHECK(IWbemServices_GetObject(svc, bad_key, 0, NULL, &o, NULL) == WBEM_E_INVALID_OBJECT_PATH && !o);
        SysFreeString(fp1); SysFreeString(fp2); SysFreeString(imp_ok); SysFreeString(imp_miss); SysFreeString(bad_key);
    }

    /* GetQualifierSet + M1 (WBEM_FLAG_LOCAL_ONLY) + L4 (persistence) + M5 (VT_BYREF) */
    IWbemQualifierSet *qs = NULL;
    CHECK(IWbemClassObject_GetQualifierSet(disk, &qs) == S_OK && qs);
    if (qs) {
        CHECK(IWbemQualifierSet_Get(qs, L"dynamic", 0, &v, NULL) == S_OK && V_VT(&v) == VT_BOOL && V_BOOL(&v) == VARIANT_TRUE);
        V_VT(&v) = VT_I4; V_I4(&v) = 7;
        CHECK(IWbemQualifierSet_Put(qs, L"CustomQual", &v, WBEM_FLAVOR_ORIGIN_LOCAL) == S_OK);
        BSTR q_local = SysAllocString(L"byref-qual");
        VARIANT qref; VariantInit(&qref);
        V_VT(&qref) = VT_BSTR | VT_BYREF; V_BSTRREF(&qref) = &q_local;
        CHECK(IWbemQualifierSet_Put(qs, L"ByRefQual", &qref, WBEM_FLAVOR_ORIGIN_LOCAL) == S_OK);
        SysFreeString(q_local); q_local = NULL;
        IWbemQualifierSet_Release(qs);

        /* Re-fetch QualifierSet: mutations must persist (L4) and WBEM_FLAG_LOCAL_ONLY must filter (M1) */
        qs = NULL;
        CHECK(IWbemClassObject_GetQualifierSet(disk, &qs) == S_OK && qs);
        if (qs) {
            VariantInit(&v);
            CHECK(IWbemQualifierSet_Get(qs, L"customqual", 0, &v, NULL) == S_OK && V_I4(&v) == 7);
            CHECK(IWbemQualifierSet_Get(qs, L"ByRefQual", 0, &v, NULL) == S_OK && V_VT(&v) == VT_BSTR && !wcscmp(V_BSTR(&v), L"byref-qual"));
            VariantClear(&v);
            SAFEARRAY *lnames = NULL;
            CHECK(IWbemQualifierSet_GetNames(qs, WBEM_FLAG_LOCAL_ONLY, &lnames) == S_OK && lnames);
            if (lnames) {
                LONG lb = 0, ub = -1;
                SafeArrayGetLBound(lnames, 1, &lb); SafeArrayGetUBound(lnames, 1, &ub);
                CHECK(ub - lb + 1 == 2); /* only CustomQual + ByRefQual, NOT propagated dynamic/provider */
                SafeArrayDestroy(lnames);
            }
            CHECK(IWbemQualifierSet_BeginEnumeration(qs, WBEM_FLAG_LOCAL_ONLY) == S_OK);
            BSTR qn = NULL; int lcnt = 0;
            while (IWbemQualifierSet_Next(qs, 0, &qn, &v, NULL) == S_OK) { SysFreeString(qn); VariantClear(&v); lcnt++; }
            CHECK(lcnt == 2);
            CHECK(IWbemQualifierSet_EndEnumeration(qs) == S_OK);
            CHECK(IWbemQualifierSet_Delete(qs, L"CustomQual") == S_OK);
            CHECK(IWbemQualifierSet_Delete(qs, L"ByRefQual") == S_OK);
            CHECK(IWbemQualifierSet_Get(qs, L"CustomQual", 0, &v, NULL) == WBEM_E_NOT_FOUND);
            IWbemQualifierSet_Release(qs);
        }
    }

    /* GetPropertyQualifierSet: CIMTYPE + key */
    IWbemQualifierSet *pqs = NULL;
    CHECK(IWbemClassObject_GetPropertyQualifierSet(disk, L"__CLASS", &pqs) == WBEM_E_SYSTEM_PROPERTY);
    CHECK(IWbemClassObject_GetPropertyQualifierSet(disk, L"NoSuchProp", &pqs) == WBEM_E_NOT_FOUND);
    CHECK(IWbemClassObject_GetPropertyQualifierSet(disk, L"DeviceID", &pqs) == S_OK && pqs);
    if (pqs) {
        CHECK(IWbemQualifierSet_Get(pqs, L"CIMTYPE", 0, &v, NULL) == S_OK && V_VT(&v) == VT_BSTR && !wcscmp(V_BSTR(&v), L"string"));
        VariantClear(&v);
        CHECK(IWbemQualifierSet_Get(pqs, L"key", 0, &v, NULL) == S_OK && V_VT(&v) == VT_BOOL && V_BOOL(&v) == VARIANT_TRUE);
        SAFEARRAY *qnames = NULL;
        CHECK(IWbemQualifierSet_GetNames(pqs, 0, &qnames) == S_OK && qnames);
        if (qnames) SafeArrayDestroy(qnames);
        CHECK(IWbemQualifierSet_BeginEnumeration(pqs, 0) == S_OK);
        BSTR qn = NULL; int qcnt = 0;
        while (IWbemQualifierSet_Next(pqs, 0, &qn, &v, NULL) == S_OK) { SysFreeString(qn); VariantClear(&v); qcnt++; }
        CHECK(qcnt >= 2);
        CHECK(IWbemQualifierSet_EndEnumeration(pqs) == S_OK);
        IWbemQualifierSet_Release(pqs);
    }

    /* IWbemObjectAccess */
    IWbemObjectAccess *acc = NULL;
    CHECK(IWbemClassObject_QueryInterface(disk, &IID_IWbemObjectAccess, (void **)&acc) == S_OK && acc);
    if (acc) {
        CIMTYPE ct = 0; LONG h_dev = 0, h_dt = 0, h_sz = 0;
        CHECK(IWbemObjectAccess_GetPropertyHandle(acc, L"DeviceID", &ct, &h_dev) == S_OK && ct == CIM_STRING && h_dev > 0);
        CHECK(IWbemObjectAccess_GetPropertyHandle(acc, L"DriveType", &ct, &h_dt) == S_OK && ct == CIM_UINT32 && h_dt > 0);
        CHECK(IWbemObjectAccess_GetPropertyHandle(acc, L"Size", &ct, &h_sz) == S_OK && ct == CIM_UINT64 && h_sz > 0);
        LONG h_bad = 0;
        CHECK(IWbemObjectAccess_GetPropertyHandle(acc, L"NoSuch", &ct, &h_bad) == WBEM_E_NOT_FOUND);

        BSTR info_name = NULL; CIMTYPE info_ct = 0;
        CHECK(IWbemObjectAccess_GetPropertyInfoByHandle(acc, h_dt, &info_name, &info_ct) == S_OK && info_ct == CIM_UINT32 && !wcscmp(info_name, L"DriveType"));
        SysFreeString(info_name);
        CHECK(IWbemObjectAccess_GetPropertyInfoByHandle(acc, 99999, &info_name, &info_ct) == WBEM_E_INVALID_HANDLE_REQUEST);

        /* ReadPropertyValue: buffer-too-small then exact read */
        LONG need = 0;
        CHECK(IWbemObjectAccess_ReadPropertyValue(acc, h_dev, 0, &need, NULL) == WBEM_E_BUFFER_TOO_SMALL && need == 6);
        WCHAR buf[16] = { 0 };
        CHECK(IWbemObjectAccess_ReadPropertyValue(acc, h_dev, 2, &need, (BYTE *)buf) == WBEM_E_BUFFER_TOO_SMALL && need == 6);
        CHECK(IWbemObjectAccess_ReadPropertyValue(acc, h_dev, sizeof buf, &need, (BYTE *)buf) == S_OK && need == 6 && !wcscmp(buf, L"C:"));

        /* ReadDWORD / WriteDWORD (including unaligned output buffer!) */
        BYTE unaligned_dw[8] = { 0 };
        CHECK(IWbemObjectAccess_ReadDWORD(acc, h_dt, (DWORD *)(unaligned_dw + 1)) == S_OK);
        DWORD dt = 0; memcpy(&dt, unaligned_dw + 1, 4);
        CHECK(dt == 3);
        CHECK(IWbemObjectAccess_WriteDWORD(acc, h_dt, 5) == S_OK);
        CHECK(IWbemObjectAccess_ReadDWORD(acc, h_dt, &dt) == S_OK && dt == 5);

        /* ReadQWORD / WriteQWORD */
        unsigned __int64 qw = 0;
        CHECK(IWbemObjectAccess_ReadQWORD(acc, h_sz, &qw) == S_OK);
        CHECK(IWbemObjectAccess_WriteQWORD(acc, h_sz, 0x123456789abcdef0ULL) == S_OK);
        CHECK(IWbemObjectAccess_ReadQWORD(acc, h_sz, &qw) == S_OK && qw == 0x123456789abcdef0ULL);
        /* Verify IWbemClassObject::Get sees updated uint64 string */
        CHECK(IWbemClassObject_Get(disk, L"Size", 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_BSTR && !wcscmp(V_BSTR(&v), L"1311768467463790320"));
        VariantClear(&v);

        /* Lock / Unlock */
        CHECK(IWbemObjectAccess_Lock(acc, 0) == S_OK);
        CHECK(IWbemObjectAccess_Unlock(acc, 0) == S_OK);
        CHECK(IWbemObjectAccess_Unlock(acc, 0) == WBEM_E_FAILED);
        CHECK(IWbemObjectAccess_Lock(acc, 1) == WBEM_E_INVALID_PARAMETER);

        IWbemObjectAccess_Release(acc);
    }

    /* Put, Delete, SpawnInstance, SpawnDerivedClass, CompareTo */
    IWbemClassObject *inst = NULL, *derived = NULL;
    CHECK(IWbemClassObject_SpawnInstance(disk, 0, &inst) == S_OK && inst);
    if (inst) {
        CHECK(IWbemClassObject_CompareTo(disk, 0, inst) == WBEM_S_SAME);
        /* M3: CIM_REAL32 ReadDWORD/WriteDWORD, type-mismatch rejection, Delete handle stability */
        V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(L"not-a-uint32");
        CHECK(IWbemClassObject_Put(inst, L"DriveType", 0, &v, 0) == WBEM_E_TYPE_MISMATCH);
        VariantClear(&v);
        CHECK(IWbemClassObject_Get(inst, L"DriveType", 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_I4 && V_I4(&v) == 5);

        V_VT(&v) = VT_R4; V_R4(&v) = 3.5f;
        CHECK(IWbemClassObject_Put(inst, L"TempF", 0, &v, CIM_REAL32) == S_OK);
        V_VT(&v) = VT_I4; V_I4(&v) = 111;
        CHECK(IWbemClassObject_Put(inst, L"PropA", 0, &v, CIM_UINT32) == S_OK);
        V_VT(&v) = VT_I4; V_I4(&v) = 777;
        CHECK(IWbemClassObject_Put(inst, L"PropB", 0, &v, CIM_UINT32) == S_OK);

        IWbemObjectAccess *iacc = NULL;
        CHECK(IWbemClassObject_QueryInterface(inst, &IID_IWbemObjectAccess, (void **)&iacc) == S_OK && iacc);
        if (iacc) {
            LONG h_f = 0, h_a = 0, h_b = 0; CIMTYPE f_ct = 0;
            CHECK(IWbemObjectAccess_GetPropertyHandle(iacc, L"TempF", &f_ct, &h_f) == S_OK && f_ct == CIM_REAL32);
            CHECK(IWbemObjectAccess_GetPropertyHandle(iacc, L"PropA", NULL, &h_a) == S_OK);
            CHECK(IWbemObjectAccess_GetPropertyHandle(iacc, L"PropB", NULL, &h_b) == S_OK);

            DWORD fbits = 0, expect_bits = 0;
            float f_in = 3.5f, f_new = 7.25f;
            memcpy(&expect_bits, &f_in, 4);
            CHECK(IWbemObjectAccess_ReadDWORD(iacc, h_f, &fbits) == S_OK && fbits == expect_bits);
            memcpy(&fbits, &f_new, 4);
            CHECK(IWbemObjectAccess_WriteDWORD(iacc, h_f, fbits) == S_OK);
            CHECK(IWbemClassObject_Get(inst, L"TempF", 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_R4 && V_R4(&v) == 7.25f);

            /* L4: GetObjectText prints float properly */
            BSTR otxt = NULL;
            CHECK(IWbemClassObject_GetObjectText(inst, 0, &otxt) == S_OK && otxt && wcsstr(otxt, L"TempF = 7.25;") != NULL);
            if (otxt) SysFreeString(otxt);

            /* M3: Delete(PropA) must NOT shift h_b and must invalidate h_a */
            CHECK(IWbemClassObject_Delete(inst, L"PropA") == S_OK);
            DWORD vb = 0;
            CHECK(IWbemObjectAccess_ReadDWORD(iacc, h_a, &vb) == WBEM_E_INVALID_HANDLE_REQUEST);
            CHECK(IWbemObjectAccess_ReadDWORD(iacc, h_b, &vb) == S_OK && vb == 777);
            CHECK(IWbemClassObject_Delete(inst, L"PropB") == S_OK);
            CHECK(IWbemClassObject_Delete(inst, L"TempF") == S_OK);
            IWbemObjectAccess_Release(iacc);
        }

        /* L3: CompareTo checks extra properties on other and float/byte differences */
        V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(L"CustomVal");
        CHECK(IWbemClassObject_Put(inst, L"ExtraProp", 0, &v, CIM_STRING) == S_OK);
        VariantClear(&v);
        CHECK(IWbemClassObject_CompareTo(disk, 0, inst) == WBEM_S_DIFFERENT);
        CHECK(IWbemClassObject_Get(inst, L"ExtraProp", 0, &v, NULL, NULL) == S_OK && !wcscmp(V_BSTR(&v), L"CustomVal"));
        VariantClear(&v);
        CHECK(IWbemClassObject_Get(disk, L"ExtraProp", 0, &v, NULL, NULL) == WBEM_E_NOT_FOUND); /* parent unchanged */
        CHECK(IWbemClassObject_Delete(inst, L"ExtraProp") == S_OK);
        CHECK(IWbemClassObject_Delete(inst, L"ExtraProp") == WBEM_E_NOT_FOUND);
        CHECK(IWbemClassObject_Delete(inst, L"__CLASS") == WBEM_E_SYSTEM_PROPERTY);

        /* L4: BeginEnumeration(WBEM_FLAG_SYSTEM_ONLY) enumerates system properties */
        CHECK(IWbemClassObject_BeginEnumeration(inst, WBEM_FLAG_SYSTEM_ONLY) == S_OK);
        BSTR sname = NULL; int scnt = 0;
        while (IWbemClassObject_Next(inst, 0, &sname, &v, NULL, NULL) == S_OK) {
            CHECK(sname && sname[0] == L'_' && sname[1] == L'_');
            SysFreeString(sname); sname = NULL;
            VariantClear(&v);
            scnt++;
        }
        CHECK(scnt == 10);
        CHECK(IWbemClassObject_EndEnumeration(inst) == S_OK);
        IWbemClassObject_Release(inst);
    }
    CHECK(IWbemClassObject_SpawnDerivedClass(disk, 0, &derived) == S_OK && derived);
    if (derived) {
        CHECK(IWbemClassObject_Get(derived, L"__GENUS", 0, &v, NULL, NULL) == S_OK && V_I4(&v) == WBEM_GENUS_CLASS);
        CHECK(IWbemClassObject_InheritsFrom(derived, L"Win32_LogicalDisk") == S_OK);
        BSTR dtxt = NULL;
        CHECK(IWbemClassObject_GetObjectText(derived, 0, &dtxt) == S_OK && dtxt && wcsstr(dtxt, L"class Win32_LogicalDisk") != NULL);
        if (dtxt) SysFreeString(dtxt);
        IWbemClassObject_Release(derived);
    }

    /* Standalone CLSID_WbemClassObject */
    IWbemClassObject *empty = NULL;
    CHECK(CoCreateInstance(&CLSID_WbemClassObject_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemClassObject, (void **)&empty) == S_OK && empty);
    if (empty) {
        V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(L"MyCustomClass");
        CHECK(IWbemClassObject_Put(empty, L"__CLASS", 0, &v, 0) == S_OK);
        VariantClear(&v);
        CHECK(IWbemClassObject_Get(empty, L"__CLASS", 0, &v, NULL, NULL) == S_OK && !wcscmp(V_BSTR(&v), L"MyCustomClass"));
        VariantClear(&v);
        IWbemClassObject_Release(empty);
    }

    IWbemClassObject_Release(disk);
}

/* ------------------------------------------------------------------ 3. Async queries, CallResult, UnsecuredApartment */

static void test_async_and_call_result(IWbemServices *svc)
{
    BSTR wql = SysAllocString(L"WQL");
    BSTR q = SysAllocString(L"SELECT * FROM Win32_Processor");

    /* Null sink -> WBEM_E_INVALID_PARAMETER */
    CHECK(IWbemServices_ExecQueryAsync(svc, wql, q, 0, NULL, NULL) == WBEM_E_INVALID_PARAMETER);
    CHECK(IWbemServices_CreateInstanceEnumAsync(svc, q, 0, NULL, NULL) == WBEM_E_INVALID_PARAMETER);
    CHECK(IWbemServices_GetObjectAsync(svc, q, 0, NULL, NULL) == WBEM_E_INVALID_PARAMETER);
    CHECK(IWbemServices_CancelAsyncCall(svc, NULL) == WBEM_E_INVALID_PARAMETER);

    /* ExecQueryAsync with WBEM_FLAG_SEND_STATUS */
    TestSink *s1 = sink_new();
    CHECK(IWbemServices_ExecQueryAsync(svc, wql, q, WBEM_FLAG_SEND_STATUS, NULL, &s1->iface) == S_OK);
    sink_wait(s1);
    CHECK(s1->indicated >= 1 && s1->progress_count >= 1 && s1->completed == 1 && s1->final_hr == S_OK);
    IWbemObjectSink_Release(&s1->iface);

    /* CreateInstanceEnumAsync */
    BSTR cls = SysAllocString(L"Win32_OperatingSystem");
    TestSink *s2 = sink_new();
    CHECK(IWbemServices_CreateInstanceEnumAsync(svc, cls, 0, NULL, &s2->iface) == S_OK);
    sink_wait(s2);
    CHECK(s2->indicated == 1 && s2->completed == 1 && s2->final_hr == S_OK);
    IWbemObjectSink_Release(&s2->iface);

    /* GetObjectAsync (success + not found) */
    BSTR dpath = SysAllocString(L"Win32_LogicalDisk.DeviceID=\"C:\"");
    TestSink *s3 = sink_new();
    CHECK(IWbemServices_GetObjectAsync(svc, dpath, 0, NULL, &s3->iface) == S_OK);
    CHECK(s3->indicated == 1 && s3->completed == 1 && s3->final_hr == S_OK);
    IWbemObjectSink_Release(&s3->iface);

    BSTR badpath = SysAllocString(L"Win32_LogicalDisk.DeviceID=\"Z:\"");
    TestSink *s4 = sink_new();
    CHECK(IWbemServices_GetObjectAsync(svc, badpath, WBEM_FLAG_SEND_STATUS, NULL, &s4->iface) == S_OK);
    CHECK(s4->indicated == 0 && s4->progress_count == 0 && s4->completed == 1 && s4->final_hr == WBEM_E_NOT_FOUND);
    IWbemObjectSink_Release(&s4->iface);

    /* L4: failed semisync GetObject -> GetResultString returns failure, not S_OK */
    {
        IWbemCallResult *cr_fail = NULL;
        CHECK(IWbemServices_GetObject(svc, badpath, WBEM_FLAG_RETURN_IMMEDIATELY, NULL, NULL, &cr_fail) == S_OK && cr_fail);
        if (cr_fail) {
            BSTR rs = (BSTR)1;
            CHECK(IWbemCallResult_GetResultString(cr_fail, WBEM_INFINITE, &rs) == WBEM_E_NOT_FOUND && rs == NULL);
            IWbemCallResult_Release(cr_fail);
        }
    }
    SysFreeString(badpath);

    /* H4: sink releasing caller's last ref to IWbemServices inside Indicate must not UAF */
    {
        IWbemServices *ephemeral = NULL;
        BSTR c2ns = SysAllocString(L"root\\cimv2");
        CHECK(IWbemServices_OpenNamespace(svc, c2ns, 0, NULL, &ephemeral, NULL) == S_OK && ephemeral);
        SysFreeString(c2ns);
        if (ephemeral) {
            TestSink *srel = sink_new();
            srel->release_svc = ephemeral;
            CHECK(IWbemServices_ExecQueryAsync(ephemeral, wql, q, 0, NULL, &srel->iface) == S_OK);
            sink_wait(srel);
            CHECK(srel->indicated >= 1 && srel->completed == 1 && srel->final_hr == S_OK);
            IWbemObjectSink_Release(&srel->iface);
        }
    }

    /* L4: OpenNamespace validation */
    {
        IWbemServices *bad_ns_svc = NULL;
        BSTR empty_ns = SysAllocString(L"");
        BSTR nope_ns = SysAllocString(L"root\\NoSuchNamespace");
        CHECK(IWbemServices_OpenNamespace(svc, NULL, 0, NULL, &bad_ns_svc, NULL) == WBEM_E_INVALID_PARAMETER);
        CHECK(IWbemServices_OpenNamespace(svc, empty_ns, 0, NULL, &bad_ns_svc, NULL) == WBEM_E_INVALID_PARAMETER);
        CHECK(IWbemServices_OpenNamespace(svc, nope_ns, 0, NULL, &bad_ns_svc, NULL) == WBEM_E_INVALID_NAMESPACE && !bad_ns_svc);
        SysFreeString(empty_ns); SysFreeString(nope_ns);
    }

    /* CancelAsyncCall from inside Indicate */
    TestSink *s5 = sink_new();
    s5->cancel_svc = svc;
    CHECK(IWbemServices_ExecQueryAsync(svc, wql, q, 0, NULL, &s5->iface) == S_OK);
    sink_wait(s5);
    CHECK(s5->indicated == 1 && s5->completed == 1 && s5->final_hr == WBEM_E_CALL_CANCELLED);
    IWbemObjectSink_Release(&s5->iface);

    /* IEnumWbemClassObject::NextAsync */
    IEnumWbemClassObject *en = NULL;
    CHECK(IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en) == S_OK && en);
    if (en) {
        TestSink *s6 = sink_new();
        CHECK(IEnumWbemClassObject_NextAsync(en, 1, &s6->iface) == S_OK);
        CHECK(s6->indicated == 1 && s6->completed == 1 && s6->final_hr == S_OK);
        IWbemObjectSink_Release(&s6->iface);
        CHECK(IEnumWbemClassObject_NextAsync(en, 1, NULL) == WBEM_E_INVALID_PARAMETER);
        IEnumWbemClassObject_Release(en);
    }

    /* IWbemCallResult: GetObject semisync (ppObject = NULL) + OpenNamespace semisync */
    IWbemCallResult *cr = NULL;
    CHECK(IWbemServices_GetObject(svc, dpath, WBEM_FLAG_RETURN_IMMEDIATELY, NULL, NULL, &cr) == S_OK && cr);
    if (cr) {
        LONG st = -1;
        CHECK(IWbemCallResult_GetCallStatus(cr, WBEM_INFINITE, &st) == S_OK && st == S_OK);
        IWbemClassObject *ro = NULL;
        CHECK(IWbemCallResult_GetResultObject(cr, WBEM_INFINITE, &ro) == S_OK && ro);
        if (ro) IWbemClassObject_Release(ro);
        BSTR rs = NULL;
        CHECK(IWbemCallResult_GetResultString(cr, WBEM_INFINITE, &rs) == S_OK && rs && !wcscmp(rs, dpath));
        SysFreeString(rs);
        IWbemCallResult_Release(cr);
    }
    BSTR ns = SysAllocString(L"root\\cimv2");
    cr = NULL;
    CHECK(IWbemServices_OpenNamespace(svc, ns, WBEM_FLAG_RETURN_IMMEDIATELY, NULL, NULL, &cr) == S_OK && cr);
    if (cr) {
        IWbemServices *rs = NULL;
        CHECK(IWbemCallResult_GetResultServices(cr, WBEM_INFINITE, &rs) == S_OK && rs);
        if (rs) IWbemServices_Release(rs);
        IWbemCallResult_Release(cr);
    }
    SysFreeString(ns);

    /* IUnsecuredApartment / IWbemUnsecuredApartment */
    IWbemUnsecuredApartment *ua = NULL;
    CHECK(CoCreateInstance(&CLSID_UnsecuredApartment_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemUnsecuredApartment, (void **)&ua) == REGDB_E_CLASSNOTREG && !ua);   /* sweep209 q1440.classes.* */
    CHECK(CoCreateInstance(&CLSID_UnsecuredApartment_t, NULL, CLSCTX_LOCAL_SERVER, &IID_IWbemUnsecuredApartment, (void **)&ua) == S_OK && ua);
    if (ua) {
        TestSink *inner = sink_new();
        IWbemObjectSink *stub = NULL;
        CHECK(IWbemUnsecuredApartment_CreateSinkStub(ua, &inner->iface, WBEM_FLAG_UNSECAPP_DEFAULT_CHECK_ACCESS, L"nonnull", &stub) == WBEM_E_INVALID_PARAMETER);
        CHECK(IWbemUnsecuredApartment_CreateSinkStub(ua, &inner->iface, WBEM_FLAG_UNSECAPP_DEFAULT_CHECK_ACCESS, NULL, &stub) == S_OK && stub);
        if (stub) {
            CHECK(IWbemServices_ExecQueryAsync(svc, wql, q, 0, NULL, stub) == S_OK);
            sink_wait(inner);
            CHECK(inner->indicated >= 1 && inner->completed == 1 && inner->final_hr == S_OK);
            IWbemObjectSink_Release(stub);
        }
        IUnknown *obj_stub = NULL;
        CHECK(IWbemUnsecuredApartment_CreateObjectStub(ua, (IUnknown *)&inner->iface, &obj_stub) == S_OK && obj_stub);
        if (obj_stub) IUnknown_Release(obj_stub);
        IWbemObjectSink_Release(&inner->iface);
        IWbemUnsecuredApartment_Release(ua);
    }

    SysFreeString(dpath); SysFreeString(cls); SysFreeString(q); SysFreeString(wql);
}

/* ------------------------------------------------------------------ 4. IWbemRefresher / ConfigureRefresher / HiPerfEnum */

static void test_refresher(IWbemServices *svc)
{
    IWbemRefresher *ref = NULL;
    CHECK(CoCreateInstance(&CLSID_WbemRefresher_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemRefresher, (void **)&ref) == S_OK && ref);
    if (!ref) return;

    IWbemConfigureRefresher *cfg = NULL;
    CHECK(IWbemRefresher_QueryInterface(ref, &IID_IWbemConfigureRefresher, (void **)&cfg) == S_OK && cfg);
    if (cfg) {
        /* COM identity rule: QI(IUnknown) from both interfaces must be identical */
        IUnknown *u1 = NULL, *u2 = NULL;
        CHECK(IWbemRefresher_QueryInterface(ref, &IID_IUnknown, (void **)&u1) == S_OK);
        CHECK(IWbemConfigureRefresher_QueryInterface(cfg, &IID_IUnknown, (void **)&u2) == S_OK);
        CHECK(u1 && u1 == u2);
        if (u1) IUnknown_Release(u1);
        if (u2) IUnknown_Release(u2);

        IWbemClassObject *disk = NULL; LONG id_obj = 0;
        CHECK(IWbemConfigureRefresher_AddObjectByPath(cfg, svc, L"Win32_LogicalDisk.DeviceID=\"C:\"", 0, NULL, &disk, &id_obj) == S_OK && disk && id_obj > 0);

        IWbemClassObject *tmpl_out = NULL; LONG id_tmpl = 0;
        if (disk) {
            CHECK(IWbemConfigureRefresher_AddObjectByTemplate(cfg, svc, disk, 0, NULL, &tmpl_out, &id_tmpl) == S_OK && tmpl_out && id_tmpl > 0);
        }

        IWbemHiPerfEnum *he = NULL, *bad_he = NULL; LONG id_enum = 0, bad_id = 0;
        CHECK(IWbemConfigureRefresher_AddEnum(cfg, svc, L"Win32_Processor", 0, NULL, &he, &id_enum) == S_OK && he && id_enum > 0);
        CHECK(IWbemConfigureRefresher_AddEnum(cfg, svc, L"Win32_NoSuchClass", 0, NULL, &bad_he, &bad_id) == WBEM_E_INVALID_CLASS && !bad_he);

        /* Nested refresher + direct & indirect cycle safety (H4) */
        CHECK(IWbemConfigureRefresher_AddRefresher(cfg, ref, 0, &bad_id) == WBEM_E_INVALID_PARAMETER);
        IWbemRefresher *child = NULL; LONG id_child = 0;
        CHECK(CoCreateInstance(&CLSID_WbemRefresher_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemRefresher, (void **)&child) == S_OK && child);
        if (child) {
            CHECK(IWbemConfigureRefresher_AddRefresher(cfg, child, 0, &id_child) == S_OK && id_child > 0);
            IWbemConfigureRefresher *child_cfg = NULL; LONG id_back = 0;
            CHECK(IWbemRefresher_QueryInterface(child, &IID_IWbemConfigureRefresher, (void **)&child_cfg) == S_OK && child_cfg);
            if (child_cfg) {
                CHECK(IWbemConfigureRefresher_AddRefresher(child_cfg, ref, 0, &id_back) == S_OK && id_back > 0);
                CHECK(IWbemRefresher_Refresh(ref, WBEM_FLAG_REFRESH_AUTO_RECONNECT) == S_OK); /* must not recurse infinitely */
                CHECK(IWbemConfigureRefresher_Remove(child_cfg, id_back, 0) == S_OK);
                IWbemConfigureRefresher_Release(child_cfg);
            }
        }

        CHECK(IWbemRefresher_Refresh(ref, 99) == WBEM_E_INVALID_PARAMETER);
        CHECK(IWbemRefresher_Refresh(ref, WBEM_FLAG_REFRESH_AUTO_RECONNECT) == S_OK);

        if (he) {
            ULONG ret = 0;
            CHECK(IWbemHiPerfEnum_GetObjects(he, 0, 0, NULL, &ret) == WBEM_E_BUFFER_TOO_SMALL && ret >= 1);
            IWbemObjectAccess *objs[8] = { 0 };
            CHECK(IWbemHiPerfEnum_GetObjects(he, 0, 8, objs, &ret) == S_OK && ret >= 1 && objs[0]);
            if (ret >= 1 && objs[0]) {
                LONG h = 0; DWORD ncpus = 0;
                CHECK(IWbemObjectAccess_GetPropertyHandle(objs[0], L"NumberOfLogicalProcessors", NULL, &h) == S_OK);
                CHECK(IWbemObjectAccess_ReadDWORD(objs[0], h, &ncpus) == S_OK && ncpus >= 1);
            }
            for (ULONG i = 0; i < ret && i < 8; i++) if (objs[i]) IWbemObjectAccess_Release(objs[i]);
            IWbemHiPerfEnum_Release(he);
        }

        CHECK(IWbemConfigureRefresher_Remove(cfg, id_obj, 0) == S_OK);
        CHECK(IWbemConfigureRefresher_Remove(cfg, id_obj, 0) == WBEM_S_FALSE);
        if (child) IWbemRefresher_Release(child);
        if (tmpl_out) IWbemClassObject_Release(tmpl_out);
        if (disk) IWbemClassObject_Release(disk);
        IWbemConfigureRefresher_Release(cfg);
    }
    IWbemRefresher_Release(ref);
}

/* ------------------------------------------------------------------ 5. wmiutils (IWbemPath + IWbemStatusCodeText) */

static void test_wmiutils(void)
{
    HMODULE hm = LoadLibraryA("wmiutils.dll");
    CHECK(hm != NULL);
    if (hm) {
        typedef HRESULT (WINAPI *dgco_t)(REFCLSID, REFIID, void **);
        dgco_t dgco = (dgco_t)(void *)GetProcAddress(hm, "DllGetClassObject");
        CHECK(dgco != NULL);
        if (dgco) {
            IClassFactory *cf = NULL;
            CHECK(dgco(&CLSID_WbemDefPath_t, &IID_IClassFactory, (void **)&cf) == S_OK && cf);
            if (cf) IClassFactory_Release(cf);
            CHECK(dgco(&CLSID_WbemStatusCode_t, &IID_IClassFactory, (void **)&cf) == S_OK && cf);
            if (cf) IClassFactory_Release(cf);
        }
        FreeLibrary(hm);
    }

    IWbemPath *path = NULL;
    CHECK(CoCreateInstance(&CLSID_WbemDefPath_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemPath_t, (void **)&path) == S_OK && path);
    if (path) {
        CHECK(IWbemPath_SetText(path, 0, L"Win32_BIOS") == WBEM_E_INVALID_PARAMETER);
        CHECK(IWbemPath_SetText(path, WBEMPATH_CREATE_ACCEPT_ALL, NULL) == WBEM_E_INVALID_PARAMETER);
        CHECK(IWbemPath_SetText(path, WBEMPATH_CREATE_ACCEPT_ALL, L"\\\\myhost\\root\\cimv2:Win32_LogicalDisk.DeviceID=\"C:\",DriveType=3") == S_OK);

        ULONGLONG info = 0;
        CHECK(IWbemPath_GetInfo(path, 0, &info) == S_OK);
        CHECK((info & WBEMPATH_INFO_HAS_MACHINE_NAME) && (info & WBEMPATH_INFO_IS_INST_REF) && (info & WBEMPATH_INFO_PATH_HAD_SERVER));

        WCHAR buf[256]; ULONG len = 0;
        CHECK(IWbemPath_GetServer(path, &len, NULL) == S_OK && len == 7);
        len = 256; CHECK(IWbemPath_GetServer(path, &len, buf) == S_OK && !wcscmp(buf, L"myhost"));

        ULONG nsc = 0;
        CHECK(IWbemPath_GetNamespaceCount(path, &nsc) == S_OK && nsc == 2);
        len = 256; CHECK(IWbemPath_GetNamespaceAt(path, 0, &len, buf) == S_OK && !wcscmp(buf, L"root"));
        len = 256; CHECK(IWbemPath_GetNamespaceAt(path, 1, &len, buf) == S_OK && !wcscmp(buf, L"cimv2"));

        len = 256; CHECK(IWbemPath_GetClassName(path, &len, buf) == S_OK && !wcscmp(buf, L"Win32_LogicalDisk"));
        CHECK(IWbemPath_IsSameClassName(path, L"win32_logicaldisk") == TRUE);
        CHECK(IWbemPath_IsSameClassName(path, L"Win32_BIOS") == FALSE);
        CHECK(IWbemPath_IsLocal(path, L".") == TRUE);
        CHECK(IWbemPath_IsLocal(path, L"nonexistent-remote-host-xyz") == FALSE);
        CHECK(IWbemPath_IsRelative(path, L"myhost", L"root\\cimv2") == TRUE);
        CHECK(IWbemPath_IsRelativeOrChild(path, L"myhost", L"root", 0) == TRUE);

        len = 256; CHECK(IWbemPath_GetText(path, WBEMPATH_GET_NAMESPACE_ONLY, &len, buf) == S_OK && !wcscmp(buf, L"root\\cimv2"));
        len = 256; CHECK(IWbemPath_GetText(path, WBEMPATH_GET_RELATIVE_ONLY, &len, buf) == S_OK && !wcscmp(buf, L"Win32_LogicalDisk.DeviceID=\"C:\",DriveType=3"));
        len = 256; CHECK(IWbemPath_GetText(path, WBEMPATH_GET_SERVER_AND_NAMESPACE_ONLY, &len, buf) == S_OK && !wcscmp(buf, L"\\\\myhost\\root\\cimv2"));
        len = 256; CHECK(IWbemPath_GetText(path, WBEMPATH_GET_SERVER_TOO, &len, buf) == S_OK && !wcscmp(buf, L"\\\\myhost\\root\\cimv2:Win32_LogicalDisk.DeviceID=\"C:\",DriveType=3"));

        /* IWbemPathKeyList */
        IWbemPathKeyList *kl = NULL;
        CHECK(IWbemPath_GetKeyList(path, &kl) == S_OK && kl);
        if (kl) {
            ULONG kc = 0;
            CHECK(IWbemPathKeyList_GetCount(kl, &kc) == S_OK && kc == 2);
            WCHAR kn[64], kv[64]; ULONG knl = 64, kvl = sizeof kv, cim = 0;
            CHECK(IWbemPathKeyList_GetKey(kl, 0, 0, &knl, kn, &kvl, kv, &cim) == S_OK && !wcscmp(kn, L"DeviceID") && !wcscmp(kv, L"C:") && cim == CIM_STRING);
            VARIANT var; VariantInit(&var);
            knl = 64;
            CHECK(IWbemPathKeyList_GetKey2(kl, 1, 0, &knl, kn, &var, &cim) == S_OK && !wcscmp(kn, L"DriveType") && V_VT(&var) == VT_I4 && V_I4(&var) == 3);
            CHECK(IWbemPathKeyList_RemoveKey(kl, L"DriveType", 0) == S_OK);
            CHECK(IWbemPathKeyList_GetCount(kl, &kc) == S_OK && kc == 1);
            CHECK(IWbemPathKeyList_MakeSingleton(kl, TRUE) == S_OK);
            ULONGLONG kinfo = 0;
            CHECK(IWbemPathKeyList_GetInfo(kl, 0, &kinfo) == S_OK && (kinfo & WBEMPATH_INFO_IS_SINGLETON));
            len = 256; CHECK(IWbemPath_GetText(path, WBEMPATH_GET_RELATIVE_ONLY, &len, buf) == S_OK && !wcscmp(buf, L"Win32_LogicalDisk=@"));
            CHECK(IWbemPathKeyList_SetKey(kl, L"DeviceID", 0, CIM_STRING, (void *)L"D:") == S_OK);
            len = 256; CHECK(IWbemPathKeyList_GetText(kl, 0, &len, buf) == S_OK && !wcscmp(buf, L"DeviceID=\"D:\""));
            IWbemPathKeyList_Release(kl);
        }

        /* Namespace & class mutation */
        CHECK(IWbemPath_RemoveAllNamespaces(path) == S_OK);
        CHECK(IWbemPath_SetNamespaceAt(path, 0, L"root") == S_OK);
        CHECK(IWbemPath_SetNamespaceAt(path, 1, L"wmi") == S_OK);
        CHECK(IWbemPath_CreateClassPart(path, 0, L"Win32_BIOS") == S_OK);
        CHECK(IWbemPath_SetServer(path, L".") == S_OK);
        len = 256; CHECK(IWbemPath_GetText(path, WBEMPATH_GET_SERVER_TOO, &len, buf) == S_OK && !wcscmp(buf, L"\\\\.\\root\\wmi:Win32_BIOS"));
        CHECK(IWbemPath_DeleteClassPart(path, 0) == S_OK);
        len = 256; CHECK(IWbemPath_GetText(path, WBEMPATH_GET_SERVER_TOO, &len, buf) == S_OK && !wcscmp(buf, L"\\\\.\\root\\wmi"));
        /* H3: relative instance paths with backslashes inside quoted key values */
        CHECK(IWbemPath_SetText(path, WBEMPATH_CREATE_ACCEPT_ALL, L"Win32_DiskDrive.DeviceID=\"\\\\\\\\.\\\\PHYSICALDRIVE0\"") == S_OK);
        nsc = 99; CHECK(IWbemPath_GetNamespaceCount(path, &nsc) == S_OK && nsc == 0);
        len = 256; CHECK(IWbemPath_GetClassName(path, &len, buf) == S_OK && !wcscmp(buf, L"Win32_DiskDrive"));
        {
            IWbemPathKeyList *dkl = NULL;
            CHECK(IWbemPath_GetKeyList(path, &dkl) == S_OK && dkl);
            if (dkl) {
                WCHAR kn[64], kv[64]; ULONG knl = 64, kvl = sizeof kv, cim = 0;
                CHECK(IWbemPathKeyList_GetKey(dkl, 0, 0, &knl, kn, &kvl, kv, &cim) == S_OK && !wcscmp(kn, L"DeviceID") && !wcscmp(kv, L"\\\\.\\PHYSICALDRIVE0"));
                IWbemPathKeyList_Release(dkl);
            }
        }
        CHECK(IWbemPath_SetText(path, WBEMPATH_CREATE_ACCEPT_ALL, L"\\\\server:Win32_Foo") == WBEM_E_INVALID_PARAMETER);

        /* M6 + N4 + N5: invalid numeric keys, 64-bit & signed keys, 1B/2B GetKey, empty GetClassName */
        CHECK(IWbemPath_SetText(path, WBEMPATH_CREATE_ACCEPT_ALL, L"Win32_Disk.Id=abc") == WBEM_E_INVALID_PARAMETER);
        CHECK(IWbemPath_SetText(path, WBEMPATH_CREATE_ACCEPT_ALL, L"Win32_Disk.DeviceID=C:") == WBEM_E_INVALID_PARAMETER);
        CHECK(IWbemPath_SetScopeFromText(path, 0, L".k=1") == WBEM_E_INVALID_PARAMETER);
        CHECK(IWbemPath_SetText(path, WBEMPATH_CREATE_ACCEPT_ALL, L"Win32_Test.Big=5000000000,Neg=-42") == S_OK);
        len = 256; CHECK(IWbemPath_GetText(path, WBEMPATH_GET_RELATIVE_ONLY, &len, buf) == S_OK && !wcscmp(buf, L"Win32_Test.Big=5000000000,Neg=-42"));
        {
            IWbemPathKeyList *nkl = NULL;
            CHECK(IWbemPath_GetKeyList(path, &nkl) == S_OK && nkl);
            if (nkl) {
                ULONGLONG big = 0; LONG neg = 0; ULONG vlen = 8, cim = 0;
                CHECK(IWbemPathKeyList_GetKey(nkl, 0, 0, NULL, NULL, &vlen, &big, &cim) == S_OK && vlen == 8 && cim == CIM_UINT64 && big == 5000000000ULL);
                vlen = 4;
                CHECK(IWbemPathKeyList_GetKey(nkl, 1, 0, NULL, NULL, &vlen, &neg, &cim) == S_OK && vlen == 4 && cim == CIM_SINT32 && neg == -42);
                signed char s8 = -5, s8_out = 0; SHORT s16 = -300, s16_out = 0;
                CHECK(IWbemPathKeyList_SetKey(nkl, L"B8", 0, CIM_SINT8, &s8) == S_OK);
                CHECK(IWbemPathKeyList_SetKey(nkl, L"S16", 0, CIM_SINT16, &s16) == S_OK);
                vlen = 1; CHECK(IWbemPathKeyList_GetKey(nkl, 2, 0, NULL, NULL, &vlen, &s8_out, &cim) == S_OK && vlen == 1 && s8_out == -5);
                vlen = 2; CHECK(IWbemPathKeyList_GetKey(nkl, 3, 0, NULL, NULL, &vlen, &s16_out, &cim) == S_OK && vlen == 2 && s16_out == -300);
                IWbemPathKeyList_Release(nkl);
            }
        }
        CHECK(IWbemPath_DeleteClassPart(path, 0) == S_OK);
        len = 256; CHECK(IWbemPath_GetClassName(path, &len, buf) == WBEM_E_INVALID_OBJECT_PATH);
        CHECK(IWbemPath_SetServer(path, NULL) == S_OK);
        len = 16; CHECK(IWbemPath_GetServer(path, &len, NULL) == WBEM_E_INVALID_PARAMETER);

        IWbemPath_Release(path);
    }

    /* IWbemStatusCodeText */
    IWbemStatusCodeText *sct = NULL;
    CHECK(CoCreateInstance(&CLSID_WbemStatusCode_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemStatusCodeText, (void **)&sct) == S_OK && sct);
    if (sct) {
        BSTR msg = NULL, fac = NULL;
        CHECK(IWbemStatusCodeText_GetErrorCodeText(sct, WBEM_E_INVALID_CLASS, 0, 0, NULL) == WBEM_E_INVALID_PARAMETER);
        CHECK(IWbemStatusCodeText_GetErrorCodeText(sct, WBEM_E_INVALID_CLASS, 0, 0, &msg) == S_OK && msg && SysStringLen(msg) > 0);
        CHECK(IWbemStatusCodeText_GetFacilityCodeText(sct, WBEM_E_INVALID_CLASS, 0, 0, &fac) == S_OK && fac && !wcscmp(fac, L"WMI"));
        SysFreeString(msg); SysFreeString(fac);
        IWbemStatusCodeText_Release(sct);
    }
}

/* ------------------------------------------------------------------ 6. wbemdisp (SWbemLocator, IDispatch, WinMGMTS) */

typedef struct { ISWbemObject iface; LONG refs; } ForeignSWbemObj;
static HRESULT WINAPI fso_qi(ISWbemObject *iface, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDispatch) || IsEqualIID(iid, &IID_ISWbemObject)) {
        *out = iface;
        ISWbemObject_AddRef(iface);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fso_addref(ISWbemObject *iface) { return (ULONG)InterlockedIncrement(&((ForeignSWbemObj *)iface)->refs); }
static ULONG WINAPI fso_release(ISWbemObject *iface) { return (ULONG)InterlockedDecrement(&((ForeignSWbemObj *)iface)->refs); }

static void test_wbemdisp(void)
{
    HMODULE hm = LoadLibraryA("wbemdisp.dll");
    CHECK(hm != NULL);
    if (hm) {
        typedef HRESULT (WINAPI *dgco_t)(REFCLSID, REFIID, void **);
        dgco_t dgco = (dgco_t)(void *)GetProcAddress(hm, "DllGetClassObject");
        CHECK(dgco != NULL);
        if (dgco) {
            IClassFactory *cf = NULL;
            CHECK(dgco(&CLSID_SWbemLocator_t, &IID_IClassFactory, (void **)&cf) == S_OK && cf);
            if (cf) IClassFactory_Release(cf);
            CHECK(dgco(&CLSID_SWbemNamedValueSet_t, &IID_IClassFactory, (void **)&cf) == S_OK && cf);
            if (cf) IClassFactory_Release(cf);
            CHECK(dgco(&CLSID_WinMGMTS_t, &IID_IClassFactory, (void **)&cf) == S_OK && cf);
            if (cf) IClassFactory_Release(cf);
        }
        FreeLibrary(hm);
    }

    CLSID cid = { 0 };
    CHECK(CLSIDFromProgID(L"WbemScripting.SWbemLocator", &cid) == S_OK && IsEqualCLSID(&cid, &CLSID_SWbemLocator_t));
    CHECK(CLSIDFromProgID(L"WbemScripting.SWbemNamedValueSet", &cid) == S_OK && IsEqualCLSID(&cid, &CLSID_SWbemNamedValueSet_t));
    CHECK(CLSIDFromProgID(L"winmgmts", &cid) == S_OK && IsEqualCLSID(&cid, &CLSID_WinMGMTS_t));

    /* SWbemNamedValueSet */
    ISWbemNamedValueSet *nvs = NULL;
    CHECK(CoCreateInstance(&CLSID_SWbemNamedValueSet_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISWbemNamedValueSet, (void **)&nvs) == S_OK && nvs);
    if (nvs) {
        VARIANT v; VariantInit(&v); V_VT(&v) = VT_I4; V_I4(&v) = 123;
        BSTR k = SysAllocString(L"Foo");
        ISWbemNamedValue *nv = NULL;
        CHECK(ISWbemNamedValueSet_Add(nvs, k, &v, 0, &nv) == S_OK && nv);
        if (nv) {
            VARIANT got; VariantInit(&got);
            CHECK(ISWbemNamedValue_get_Value(nv, &got) == S_OK && V_I4(&got) == 123);
            BSTR nm = NULL;
            CHECK(ISWbemNamedValue_get_Name(nv, &nm) == S_OK && !wcscmp(nm, L"Foo"));
            SysFreeString(nm);
            ISWbemNamedValue_Release(nv);
        }
        LONG cnt = 0;
        CHECK(ISWbemNamedValueSet_get_Count(nvs, &cnt) == S_OK && cnt == 1);
        ISWbemNamedValueSet *clone = NULL;
        CHECK(ISWbemNamedValueSet_Clone(nvs, &clone) == S_OK && clone);
        CHECK(ISWbemNamedValueSet_Remove(nvs, k, 0) == S_OK);
        CHECK(ISWbemNamedValueSet_get_Count(nvs, &cnt) == S_OK && cnt == 0);
        if (clone) {
            CHECK(ISWbemNamedValueSet_get_Count(clone, &cnt) == S_OK && cnt == 1);
            ISWbemNamedValueSet_Release(clone);
        }
        SysFreeString(k);
        ISWbemNamedValueSet_Release(nvs);
    }

    /* SWbemLocator -> ConnectServer -> ExecQuery -> ObjectSet -> PropertySet + dynamic IDispatch */
    ISWbemLocator *loc = NULL;
    CHECK(CoCreateInstance(&CLSID_SWbemLocator_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISWbemLocator, (void **)&loc) == S_OK && loc);
    if (loc) {
        ISWbemServices *svc = NULL;
        BSTR srv = SysAllocString(L"."), ns = SysAllocString(L"root\\cimv2");
        CHECK(ISWbemLocator_ConnectServer(loc, srv, ns, NULL, NULL, NULL, NULL, 0, NULL, &svc) == S_OK && svc);
        SysFreeString(srv); SysFreeString(ns);
        if (svc) {
            BSTR q = SysAllocString(L"SELECT * FROM Win32_Processor");
            ISWbemObjectSet *set = NULL;
            CHECK(ISWbemServices_ExecQuery(svc, q, NULL, WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &set) == S_OK && set);
            SysFreeString(q);
            if (set) {
                LONG cnt = 0;
                CHECK(ISWbemObjectSet_get_Count(set, &cnt) == S_OK && cnt >= 1);
                IUnknown *eunk = NULL;
                CHECK(ISWbemObjectSet_get__NewEnum(set, &eunk) == S_OK && eunk);
                if (eunk) {
                    IEnumVARIANT *ev = NULL;
                    CHECK(IUnknown_QueryInterface(eunk, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev);
                    if (ev) {
                        VARIANT item; VariantInit(&item); ULONG got = 0;
                        CHECK(IEnumVARIANT_Next(ev, 1, &item, &got) == S_OK && got == 1 && V_VT(&item) == VT_DISPATCH && V_DISPATCH(&item));
                        if (V_VT(&item) == VT_DISPATCH && V_DISPATCH(&item)) {
                            IDispatch *disp = V_DISPATCH(&item);
                            /* Dynamic WMI property access via IDispatch::GetIDsOfNames + Invoke! */
                            LPOLESTR pname = L"NumberOfLogicalProcessors";
                            DISPID did = -1;
                            CHECK(IDispatch_GetIDsOfNames(disp, &IID_NULL_t, &pname, 1, 0, &did) == S_OK && did != -1);
                            DISPPARAMS dp = { NULL, NULL, 0, 0 };
                            VARIANT res; VariantInit(&res);
                            CHECK(IDispatch_Invoke(disp, did, &IID_NULL_t, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL) == S_OK);
                            CHECK(V_VT(&res) == VT_I4 && (DWORD)V_I4(&res) == GetActiveProcessorCount(ALL_PROCESSOR_GROUPS));

                            /* Dual vtable ISWbemObject::get_Properties_ -> ISWbemProperty */
                            ISWbemObject *so = NULL;
                            CHECK(IDispatch_QueryInterface(disp, &IID_ISWbemObject, (void **)&so) == S_OK && so);
                            if (so) {
                                ISWbemPropertySet *ps = NULL;
                                CHECK(ISWbemObject_get_Properties_(so, &ps) == S_OK && ps);
                                if (ps) {
                                    LONG pcnt = 0;
                                    CHECK(ISWbemPropertySet_get_Count(ps, &pcnt) == S_OK && pcnt >= 5);
                                    BSTR pn = SysAllocString(L"DeviceID");
                                    ISWbemProperty *prop = NULL;
                                    CHECK(ISWbemPropertySet_Item(ps, pn, 0, &prop) == S_OK && prop);
                                    SysFreeString(pn);
                                    if (prop) {
                                        VARIANT pv; VariantInit(&pv);
                                        CHECK(ISWbemProperty_get_Value(prop, &pv) == S_OK && V_VT(&pv) == VT_BSTR && !wcscmp(V_BSTR(&pv), L"CPU0"));
                                        VariantClear(&pv);
                                        BSTR pnm = NULL;
                                        CHECK(ISWbemProperty_get_Name(prop, &pnm) == S_OK && !wcscmp(pnm, L"DeviceID"));
                                        SysFreeString(pnm);
                                        ISWbemProperty_Release(prop);
                                    }
                                    ISWbemPropertySet_Release(ps);
                                }
                                ISWbemObject_Release(so);
                            }
                        }
                        VariantClear(&item);
                        IEnumVARIANT_Release(ev);
                    }
                    IUnknown_Release(eunk);
                }
                ISWbemObjectSet_Release(set);
            }
            ISWbemServices_Release(svc);
        }

        /* Late-bound IDispatch::Invoke on SWbemLocator::ConnectServer (multi-arg reversed rgvarg, L6) */
        LPOLESTR cs_name = L"ConnectServer";
        DISPID cs_id = -1;
        CHECK(ISWbemLocator_GetIDsOfNames(loc, &IID_NULL_t, &cs_name, 1, 0, &cs_id) == S_OK && cs_id == 1);
        DISPPARAMS dp = { NULL, NULL, 0, 0 };
        VARIANT svcv; VariantInit(&svcv);
        CHECK(ISWbemLocator_Invoke(loc, cs_id, &IID_NULL_t, 0, DISPATCH_METHOD, &dp, &svcv, NULL, NULL) == S_OK);
        CHECK(V_VT(&svcv) == VT_DISPATCH && V_DISPATCH(&svcv) != NULL);
        VariantClear(&svcv);

        /* Multi-arg ConnectServer(".", "root\\cimv2") in reverse rgvarg order */
        VARIANT cs_args[2];
        VariantInit(&cs_args[0]); VariantInit(&cs_args[1]);
        V_VT(&cs_args[0]) = VT_BSTR; V_BSTR(&cs_args[0]) = SysAllocString(L"root\\cimv2");
        V_VT(&cs_args[1]) = VT_BSTR; V_BSTR(&cs_args[1]) = SysAllocString(L".");
        DISPPARAMS cs_dp = { cs_args, NULL, 2, 0 };
        CHECK(ISWbemLocator_Invoke(loc, cs_id, &IID_NULL_t, 0, DISPATCH_METHOD, &cs_dp, &svcv, NULL, NULL) == S_OK);
        CHECK(V_VT(&svcv) == VT_DISPATCH && V_DISPATCH(&svcv) != NULL);
        VariantClear(&cs_args[0]); VariantClear(&cs_args[1]);
        VariantClear(&svcv);

        /* L2: SWbemNamedValueSet COM identity (must NOT hand out inner IWbemContext directly) + M5 PROPERTYPUT VT_BYREF & NULL rgvarg */
        {
            ISWbemNamedValueSet *nvs2 = NULL;
            CHECK(CoCreateInstance(&CLSID_SWbemNamedValueSet_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISWbemNamedValueSet, (void **)&nvs2) == S_OK && nvs2);
            if (nvs2) {
                IWbemContext *inner_ctx = NULL;
                CHECK(ISWbemNamedValueSet_QueryInterface(nvs2, &IID_IWbemContext, (void **)&inner_ctx) == E_NOINTERFACE && !inner_ctx);
                BSTR kn = SysAllocString(L"TestNV");
                VARIANT initv; VariantInit(&initv); V_VT(&initv) = VT_I4; V_I4(&initv) = 1;
                ISWbemNamedValue *nv = NULL;
                CHECK(ISWbemNamedValueSet_Add(nvs2, kn, &initv, 0, &nv) == S_OK && nv);
                if (nv) {
                    DISPPARAMS bad_put = { NULL, NULL, 1, 0 };
                    CHECK(ISWbemNamedValue_Invoke(nv, DISPID_VALUE, &IID_NULL_t, 0, DISPATCH_PROPERTYPUT, &bad_put, NULL, NULL, NULL) == E_INVALIDARG);
                    BSTR local_s = SysAllocString(L"nv-byref");
                    VARIANT bref; VariantInit(&bref); V_VT(&bref) = VT_BSTR | VT_BYREF; V_BSTRREF(&bref) = &local_s;
                    DISPPARAMS put_dp = { &bref, NULL, 1, 0 };
                    CHECK(ISWbemNamedValue_Invoke(nv, DISPID_VALUE, &IID_NULL_t, 0, DISPATCH_PROPERTYPUT, &put_dp, NULL, NULL, NULL) == S_OK);
                    SysFreeString(local_s); local_s = NULL;
                    VARIANT got; VariantInit(&got);
                    CHECK(ISWbemNamedValue_get_Value(nv, &got) == S_OK && V_VT(&got) == VT_BSTR && !wcscmp(V_BSTR(&got), L"nv-byref"));
                    VariantClear(&got);
                    ISWbemNamedValue_Release(nv);
                }
                /* Passing SWbemNamedValueSet as IDispatch context to ConnectServer still unwraps safely */
                ISWbemServices *svc_ctx = NULL;
                BSTR bns = SysAllocString(L"root\\cimv2");
                CHECK(ISWbemLocator_ConnectServer(loc, NULL, bns, NULL, NULL, NULL, NULL, 0, (IDispatch *)nvs2, &svc_ctx) == S_OK && svc_ctx);
                if (svc_ctx) ISWbemServices_Release(svc_ctx);
                SysFreeString(bns);
                SysFreeString(kn);
                ISWbemNamedValueSet_Release(nvs2);
            }
        }

        ISWbemLocator_Release(loc);
    }

    /* WinMGMTS moniker via CoGetObject (+ L5 [locale=...] and leading '!' + H3 backslash in quoted key) */
    ISWbemServices *msvc = NULL;
    CHECK(CoGetObject(L"winmgmts:\\\\.\\root\\cimv2", NULL, &IID_ISWbemServices, (void **)&msvc) == S_OK && msvc);
    if (msvc) {
        BSTR cls = SysAllocString(L"Win32_LogicalDisk");
        ISWbemObjectSet *oset = NULL;
        CHECK(ISWbemServices_InstancesOf(msvc, cls, WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &oset) == S_OK && oset);
        if (oset) {
            LONG c = 0;
            CHECK(ISWbemObjectSet_get_Count(oset, &c) == S_OK && c >= 1);
            ISWbemObjectSet_Release(oset);
        }
        SysFreeString(cls);
        ISWbemServices_Release(msvc);
    }
    msvc = NULL;
    CHECK(CoGetObject(L"winmgmts:[locale=ms_409]!\\\\.\\root\\cimv2", NULL, &IID_ISWbemServices, (void **)&msvc) == S_OK && msvc);
    if (msvc) ISWbemServices_Release(msvc);
    msvc = NULL;
    CHECK(CoGetObject(L"winmgmts:!\\\\.\\root\\cimv2", NULL, &IID_ISWbemServices, (void **)&msvc) == S_OK && msvc);
    if (msvc) ISWbemServices_Release(msvc);

    IDispatch *mdisk = NULL;
    CHECK(CoGetObject(L"winmgmts:{impersonationLevel=impersonate}!\\\\.\\root\\cimv2:Win32_LogicalDisk.DeviceID=\"C:\"", NULL, &IID_IDispatch, (void **)&mdisk) == S_OK && mdisk);
    if (mdisk) {
        LPOLESTR fn = L"DeviceID"; DISPID did = -1;
        CHECK(IDispatch_GetIDsOfNames(mdisk, &IID_NULL_t, &fn, 1, 0, &did) == S_OK);
        DISPPARAMS dp = { NULL, NULL, 0, 0 }; VARIANT res; VariantInit(&res);
        CHECK(IDispatch_Invoke(mdisk, did, &IID_NULL_t, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL) == S_OK);
        CHECK(V_VT(&res) == VT_BSTR && !wcscmp(V_BSTR(&res), L"C:"));
        VariantClear(&res);

        /* M5: dynamic property PROPERTYPUT with NULL rgvarg + VT_BYREF */
        DISPPARAMS bad_put = { NULL, NULL, 1, 0 };
        CHECK(IDispatch_Invoke(mdisk, did, &IID_NULL_t, 0, DISPATCH_PROPERTYPUT, &bad_put, NULL, NULL, NULL) == E_INVALIDARG);
        BSTR new_dev = SysAllocString(L"D:");
        VARIANT dev_ref; VariantInit(&dev_ref); V_VT(&dev_ref) = VT_BSTR | VT_BYREF; V_BSTRREF(&dev_ref) = &new_dev;
        DISPPARAMS put_dp = { &dev_ref, NULL, 1, 0 };
        CHECK(IDispatch_Invoke(mdisk, did, &IID_NULL_t, 0, DISPATCH_PROPERTYPUT, &put_dp, NULL, NULL, NULL) == S_OK);
        SysFreeString(new_dev); new_dev = NULL;
        CHECK(IDispatch_Invoke(mdisk, did, &IID_NULL_t, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL) == S_OK);
        CHECK(V_VT(&res) == VT_BSTR && !wcscmp(V_BSTR(&res), L"D:"));
        VariantClear(&res);

        /* H5: foreign COM object answering QI(IID_ISWbemObject) passed to SWbemObject::CompareTo_ must fail cleanly */
        ISWbemObject *so = NULL;
        CHECK(IDispatch_QueryInterface(mdisk, &IID_ISWbemObject, (void **)&so) == S_OK && so);
        if (so) {
            ISWbemObjectVtbl fvt;
            memset(&fvt, 0, sizeof fvt);
            fvt.QueryInterface = fso_qi;
            fvt.AddRef = fso_addref;
            fvt.Release = fso_release;
            ForeignSWbemObj foreign_so = { { &fvt }, 1 };
            VARIANT_BOOL same = VARIANT_TRUE;
            CHECK(ISWbemObject_CompareTo_(so, (IDispatch *)&foreign_so.iface, 0, &same) == E_INVALIDARG);
            CHECK(foreign_so.refs == 1);

            /* L6: SWbemObject::CompareTo_ via Invoke */
            LPOLESTR cmp_name = L"CompareTo_"; DISPID cmp_id = -1;
            CHECK(ISWbemObject_GetIDsOfNames(so, &IID_NULL_t, &cmp_name, 1, 0, &cmp_id) == S_OK && cmp_id == 19);
            VARIANT cmp_arg; VariantInit(&cmp_arg); V_VT(&cmp_arg) = VT_DISPATCH; V_DISPATCH(&cmp_arg) = mdisk;
            DISPPARAMS cmp_dp = { &cmp_arg, NULL, 1, 0 };
            CHECK(ISWbemObject_Invoke(so, cmp_id, &IID_NULL_t, 0, DISPATCH_METHOD, &cmp_dp, &res, NULL, NULL) == S_OK);
            CHECK(V_VT(&res) == VT_BOOL && V_BOOL(&res) == VARIANT_TRUE);
            VariantClear(&res);

            /* L6: SWbemQualifierSet Add + Remove via Invoke */
            ISWbemQualifierSet *sqs = NULL;
            CHECK(ISWbemObject_get_Qualifiers_(so, &sqs) == S_OK && sqs);
            if (sqs) {
                LPOLESTR add_n = L"Add", rem_n = L"Remove"; DISPID add_id = -1, rem_id = -1;
                CHECK(ISWbemQualifierSet_GetIDsOfNames(sqs, &IID_NULL_t, &add_n, 1, 0, &add_id) == S_OK && add_id == 2);
                CHECK(ISWbemQualifierSet_GetIDsOfNames(sqs, &IID_NULL_t, &rem_n, 1, 0, &rem_id) == S_OK && rem_id == 3);
                VARIANT qargs[2]; VariantInit(&qargs[0]); VariantInit(&qargs[1]);
                V_VT(&qargs[0]) = VT_I4; V_I4(&qargs[0]) = 55;
                V_VT(&qargs[1]) = VT_BSTR; V_BSTR(&qargs[1]) = SysAllocString(L"DispQual");
                DISPPARAMS add_dp = { qargs, NULL, 2, 0 };
                CHECK(ISWbemQualifierSet_Invoke(sqs, add_id, &IID_NULL_t, 0, DISPATCH_METHOD, &add_dp, &res, NULL, NULL) == S_OK);
                CHECK(V_VT(&res) == VT_DISPATCH && V_DISPATCH(&res) != NULL);
                VariantClear(&res);
                DISPPARAMS rem_dp = { &qargs[1], NULL, 1, 0 };
                CHECK(ISWbemQualifierSet_Invoke(sqs, rem_id, &IID_NULL_t, 0, DISPATCH_METHOD, &rem_dp, NULL, NULL, NULL) == S_OK);
                VariantClear(&qargs[1]);
                ISWbemQualifierSet_Release(sqs);
            }

            /* L6: SWbemObjectPath Invoke Locale/Authority PROPERTYPUT + PROPERTYGET */
            ISWbemObjectPath *op = NULL;
            CHECK(ISWbemObject_get_Path_(so, &op) == S_OK && op);
            if (op) {
                LPOLESTR loc_n = L"Locale"; DISPID loc_id = -1;
                CHECK(ISWbemObjectPath_GetIDsOfNames(op, &IID_NULL_t, &loc_n, 1, 0, &loc_id) == S_OK && loc_id == 13);
                VARIANT lv; VariantInit(&lv); V_VT(&lv) = VT_BSTR; V_BSTR(&lv) = SysAllocString(L"MS_409");
                DISPPARAMS lput = { &lv, NULL, 1, 0 };
                CHECK(ISWbemObjectPath_Invoke(op, loc_id, &IID_NULL_t, 0, DISPATCH_PROPERTYPUT, &lput, NULL, NULL, NULL) == S_OK);
                VariantClear(&lv);
                CHECK(ISWbemObjectPath_Invoke(op, loc_id, &IID_NULL_t, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL) == S_OK);
                CHECK(V_VT(&res) == VT_BSTR && !wcscmp(V_BSTR(&res), L"MS_409"));
                VariantClear(&res);
                ISWbemObjectPath_Release(op);
            }
            ISWbemObject_Release(so);
        }
        IDispatch_Release(mdisk);
    }
}

/* ------------------------------------------------------------------ 7. wmi.dll + advapi32 ETW & legacy WMI exports */

static ULONG WINAPI dummy_etw_cb(WMIDPREQUESTCODE code, PVOID ctx, ULONG *len, PVOID buf)
{ (void)code; (void)ctx; (void)len; (void)buf; return 0; }
static void WINAPI dummy_event_cb(PEVENT_TRACE ev) { (void)ev; }

static void test_wmi_dll(void)
{
    HMODULE wmi = LoadLibraryA("wmi.dll");
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    CHECK(wmi != NULL && adv != NULL);
    if (!wmi || !adv) return;

    static const char *const exports[] = {
        "CloseTrace", "ControlTraceA", "ControlTraceW", "CreateTraceInstanceId", "EnableTrace",
        "GetTraceEnableFlags", "GetTraceEnableLevel", "GetTraceLoggerHandle", "OpenTraceA", "OpenTraceW",
        "ProcessTrace", "QueryAllTracesA", "QueryAllTracesW", "RegisterTraceGuidsA", "RegisterTraceGuidsW",
        "RemoveTraceCallback", "SetTraceCallback", "StartTraceA", "StartTraceW", "TraceEvent",
        "TraceEventInstance", "UnregisterTraceGuids",
        "WmiCloseBlock", "WmiDevInstToInstanceNameA", "WmiDevInstToInstanceNameW", "WmiEnumerateGuids",
        "WmiExecuteMethodA", "WmiExecuteMethodW", "WmiFileHandleToInstanceNameA", "WmiFileHandleToInstanceNameW",
        "WmiFreeBuffer", "WmiMofEnumerateResourcesA", "WmiMofEnumerateResourcesW",
        "WmiNotificationRegistrationA", "WmiNotificationRegistrationW", "WmiOpenBlock",
        "WmiQueryAllDataA", "WmiQueryAllDataW", "WmiQueryGuidInformation",
        "WmiQuerySingleInstanceA", "WmiQuerySingleInstanceW",
        "WmiSetSingleInstanceA", "WmiSetSingleInstanceW", "WmiSetSingleItemA", "WmiSetSingleItemW"
    };
    for (unsigned i = 0; i < sizeof exports / sizeof *exports; i++) {
        if (!GetProcAddress(wmi, exports[i])) { printf("FAIL: wmi.dll lacks %s\n", exports[i]); fails++; }
        if (!GetProcAddress(adv, exports[i])) { printf("FAIL: advapi32.dll lacks %s\n", exports[i]); fails++; }
    }

    /* Exercise ETW exports through wmi.dll */
    typedef ULONG (WINAPI *regw_t)(WMIDPREQUEST, PVOID, LPCGUID, ULONG, PTRACE_GUID_REGISTRATION, LPCWSTR, LPCWSTR, PTRACEHANDLE);
    typedef ULONG (WINAPI *unreg_t)(TRACEHANDLE);
    typedef ULONG (WINAPI *ctid_t)(HANDLE, PEVENT_INSTANCE_INFO);
    typedef ULONG (WINAPI *stc_t)(LPCGUID, PEVENT_CALLBACK);
    typedef ULONG (WINAPI *rtc_t)(LPCGUID);
    typedef ULONG (WINAPI *tei_t)(TRACEHANDLE, PEVENT_INSTANCE_HEADER, PEVENT_INSTANCE_INFO, PEVENT_INSTANCE_INFO);
    typedef ULONG (WINAPI *ct_t)(TRACEHANDLE);
    typedef ULONG (WINAPI *et_t)(ULONG, ULONG, ULONG, LPCGUID, TRACEHANDLE);

    regw_t pRegW = (regw_t)(void *)GetProcAddress(wmi, "RegisterTraceGuidsW");
    unreg_t pUnreg = (unreg_t)(void *)GetProcAddress(wmi, "UnregisterTraceGuids");
    ctid_t pCtid = (ctid_t)(void *)GetProcAddress(wmi, "CreateTraceInstanceId");
    stc_t pStc = (stc_t)(void *)GetProcAddress(wmi, "SetTraceCallback");
    rtc_t pRtc = (rtc_t)(void *)GetProcAddress(wmi, "RemoveTraceCallback");
    tei_t pTei = (tei_t)(void *)GetProcAddress(wmi, "TraceEventInstance");
    ct_t pCloseTrace = (ct_t)(void *)GetProcAddress(wmi, "CloseTrace");
    et_t pEnableTrace = (et_t)(void *)GetProcAddress(wmi, "EnableTrace");

    GUID g = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    TRACE_GUID_REGISTRATION tgr = { &g, NULL };
    TRACEHANDLE th = 0;
    CHECK(pRegW(dummy_etw_cb, NULL, &g, 1, &tgr, NULL, NULL, &th) == ERROR_SUCCESS && th && tgr.RegHandle);
    EVENT_INSTANCE_INFO einfo = { 0 };
    CHECK(pCtid(NULL, &einfo) == ERROR_INVALID_PARAMETER);
    CHECK(pCtid(tgr.RegHandle, &einfo) == ERROR_SUCCESS && einfo.RegHandle == tgr.RegHandle && einfo.InstanceId > 0);
    EVENT_INSTANCE_HEADER ehdr; memset(&ehdr, 0, sizeof ehdr); ehdr.Size = sizeof ehdr;
    CHECK(pTei(th, NULL, &einfo, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pTei(th, &ehdr, &einfo, NULL) == ERROR_INVALID_HANDLE);
    CHECK(pStc(&g, dummy_event_cb) == ERROR_SUCCESS);
    CHECK(pRtc(&g) == ERROR_SUCCESS);
    CHECK(pRtc(&g) == ERROR_WMI_GUID_NOT_FOUND);
    CHECK(pCloseTrace(th) == ERROR_INVALID_HANDLE);
    CHECK(pEnableTrace(1, 0, 0, &g, th) == ERROR_INVALID_HANDLE);
    CHECK(pUnreg(th) == ERROR_SUCCESS);

    /* Legacy WmiOpenBlock / WmiQueryGuidInformation / WmiMofEnumerateResources / WmiCloseBlock */
    typedef ULONG (WINAPI *openb_t)(GUID *, ULONG, HANDLE *);
    typedef ULONG (WINAPI *closeb_t)(HANDLE);
    typedef ULONG (WINAPI *qall_t)(HANDLE, ULONG *, void *);
    typedef ULONG (WINAPI *qgi_t)(HANDLE, void *);
    typedef ULONG (WINAPI *mof_t)(HANDLE, ULONG *, void **);
    typedef ULONG (WINAPI *enumg_t)(GUID *, ULONG *);
    typedef ULONG (WINAPI *dev_a_t)(char *, ULONG, char *, ULONG);
    typedef ULONG (WINAPI *dev_t)(WCHAR *, ULONG, WCHAR *, ULONG);
    typedef void (WINAPI *freeb_t)(void *);

    openb_t pOpenBlock = (openb_t)(void *)GetProcAddress(wmi, "WmiOpenBlock");
    closeb_t pCloseBlock = (closeb_t)(void *)GetProcAddress(wmi, "WmiCloseBlock");
    qall_t pQueryAll = (qall_t)(void *)GetProcAddress(wmi, "WmiQueryAllDataW");
    qgi_t pQueryGuidInfo = (qgi_t)(void *)GetProcAddress(wmi, "WmiQueryGuidInformation");
    mof_t pMofEnum = (mof_t)(void *)GetProcAddress(wmi, "WmiMofEnumerateResourcesW");
    enumg_t pEnumGuids = (enumg_t)(void *)GetProcAddress(wmi, "WmiEnumerateGuids");
    dev_a_t pDevInstA = (dev_a_t)(void *)GetProcAddress(wmi, "WmiDevInstToInstanceNameA");
    dev_t pDevInstW = (dev_t)(void *)GetProcAddress(wmi, "WmiDevInstToInstanceNameW");
    freeb_t pFreeBuf = (freeb_t)(void *)GetProcAddress(wmi, "WmiFreeBuffer");

    /* H1: consecutive WmiOpenBlock handles (both odd & even tags), validation, close, reopen */
    HANDLE bh = NULL;
    CHECK(pOpenBlock(NULL, 0, &bh) == ERROR_INVALID_PARAMETER);
    HANDLE bhs[6] = { 0 };
    struct { ULONG size; BOOLEAN exp; BOOLEAN evonly; } gi = { 0 };
    for (int i = 0; i < 6; i++) {
        CHECK(pOpenBlock(&g, 0, &bhs[i]) == ERROR_SUCCESS && bhs[i] != NULL);
        memset(&gi, 0, sizeof gi);
        CHECK(pQueryGuidInfo(bhs[i], &gi) == ERROR_SUCCESS && gi.size == sizeof gi);
    }
    bh = bhs[0];
    ULONG sz = 0;
    CHECK(pQueryAll(bhs[1], &sz, NULL) == ERROR_WMI_INSTANCE_NOT_FOUND);
#ifdef _WIN64
    /* High-bit fabricated handle must be rejected on x64 */
    CHECK(pQueryGuidInfo((HANDLE)((uintptr_t)bhs[0] | (1ULL << 40)), &gi) == ERROR_INVALID_HANDLE);
    CHECK(pCloseBlock((HANDLE)((uintptr_t)bhs[0] | (1ULL << 40))) == ERROR_INVALID_HANDLE);
#endif
    for (int i = 0; i < 6; i++) {
        CHECK(pCloseBlock(bhs[i]) == ERROR_SUCCESS);
        CHECK(pCloseBlock(bhs[i]) == ERROR_INVALID_HANDLE);
    }
    /* Reopen after closing to confirm slots were freed cleanly */
    for (int i = 0; i < 4; i++) {
        CHECK(pOpenBlock(&g, 0, &bhs[i]) == ERROR_SUCCESS && bhs[i] != NULL);
        CHECK(pQueryGuidInfo(bhs[i], &gi) == ERROR_SUCCESS);
        CHECK(pCloseBlock(bhs[i]) == ERROR_SUCCESS);
    }

    ULONG mcnt = 99; void *mres = (void *)(uintptr_t)1;
    CHECK(pMofEnum(NULL, &mcnt, &mres) == ERROR_SUCCESS && mcnt == 0 && mres == NULL);
    ULONG gcnt = 99;
    CHECK(pEnumGuids(NULL, &gcnt) == ERROR_SUCCESS && gcnt == 0);

    /* M7: WmiDevInstToInstanceNameA/W sizing query + insufficient buffer + NULL devinst */
    SetLastError(0);
    CHECK(pDevInstW(NULL, 0, L"PCI\\VEN_8086", 0) == 15 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    WCHAR inst_out[64] = L"UNTOUCHED";
    SetLastError(0);
    CHECK(pDevInstW(inst_out, 5, L"PCI\\VEN_8086", 0) == 15 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && !wcscmp(inst_out, L"UNTOUCHED"));
    SetLastError(0);
    CHECK(pDevInstW(inst_out, 64, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(pDevInstW(inst_out, 64, L"PCI\\VEN_8086", 0) == 15 && !wcscmp(inst_out, L"PCI\\VEN_8086_0"));

    char inst_a[64] = "UNTOUCHED";
    SetLastError(0);
    CHECK(pDevInstA(NULL, 0, "PCI\\VEN_8086", 2) == 15 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    SetLastError(0);
    CHECK(pDevInstA(inst_a, 4, "PCI\\VEN_8086", 2) == 15 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && !strcmp(inst_a, "UNTOUCHED"));
    SetLastError(0);
    CHECK(pDevInstA(inst_a, 64, NULL, 2) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(pDevInstA(inst_a, 64, "PCI\\VEN_8086", 2) == 15 && !strcmp(inst_a, "PCI\\VEN_8086_2"));
    pFreeBuf(NULL);

#ifdef __i386__
    /* Verify exact stdcall stack cleanup on i386 for 64-bit TRACEHANDLE functions in wmi.dll! */
    {
        unsigned eax = 0;
        unsigned a_close[2] = { 0x11, 0x22 };
        CHECK(abi32_esp_drift((const void *)pCloseTrace, a_close, 2, 0, &eax) == 0 && eax == ERROR_INVALID_HANDLE);

        unsigned a_en[6] = { 1, 0, 0, (unsigned)(uintptr_t)&g, 0x11, 0x22 };
        CHECK(abi32_esp_drift((const void *)pEnableTrace, a_en, 6, 0, &eax) == 0 && eax == ERROR_INVALID_HANDLE);

        void *pGetFlags = (void *)GetProcAddress(wmi, "GetTraceEnableFlags");
        CHECK(abi32_esp_drift(pGetFlags, a_close, 2, 0, &eax) == 0 && eax == 0);

        void *pGetLevel = (void *)GetProcAddress(wmi, "GetTraceEnableLevel");
        CHECK(abi32_esp_drift(pGetLevel, a_close, 2, 0, &eax) == 0);

        unsigned a_tei[5] = { 0x11, 0x22, (unsigned)(uintptr_t)&ehdr, (unsigned)(uintptr_t)&einfo, 0 };
        CHECK(abi32_esp_drift((const void *)pTei, a_tei, 5, 0, &eax) == 0 && eax == ERROR_INVALID_HANDLE);

        unsigned a_unreg[2] = { 0, 0 };
        CHECK(abi32_esp_drift((const void *)pUnreg, a_unreg, 2, 0, &eax) == 0 && eax == ERROR_INVALID_PARAMETER);

        unsigned a_openb[3] = { 0, 0, (unsigned)(uintptr_t)&bh };
        CHECK(abi32_esp_drift((const void *)pOpenBlock, a_openb, 3, 0, &eax) == 0 && eax == ERROR_INVALID_PARAMETER);
    }
#endif

    FreeLibrary(wmi);
}

static void test_namespace_class_scoping(IWbemLocator *loc)
{
    BSTR wql = SysAllocString(L"WQL");
    struct { const WCHAR *ns; const WCHAR *ok_cls; const WCHAR *bad_cls[3]; } cases[] = {
        { L"ROOT\\SecurityCenter",  L"AntiVirusProduct",             { L"MSAcpi_ThermalZoneTemperature", L"Win32_OperatingSystem", NULL } },
        { L"ROOT\\SecurityCenter2", L"FirewallProduct",              { L"MSAcpi_ThermalZoneTemperature", L"Win32_OperatingSystem", NULL } },
        { L"ROOT\\SecurityCenter2", L"AntiSpywareProduct",           { L"MSAcpi_ThermalZoneTemperature", NULL, NULL } },
        { L"ROOT\\WMI",             L"MSAcpi_ThermalZoneTemperature",{ L"AntiVirusProduct", L"FirewallProduct", L"AntiSpywareProduct" } },
        { L"ROOT",                  NULL,                            { L"AntiVirusProduct", L"MSAcpi_ThermalZoneTemperature", L"Win32_OperatingSystem" } },
        { L"ROOT\\CIMV2",           L"Win32_OperatingSystem",        { L"AntiVirusProduct", L"MSAcpi_ThermalZoneTemperature", NULL } },
    };
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        IWbemServices *s = NULL;
        BSTR bns = SysAllocString(cases[i].ns);
        CHECK(IWbemLocator_ConnectServer(loc, bns, NULL, NULL, NULL, 0, NULL, NULL, &s) == S_OK && s);
        SysFreeString(bns);
        if (!s) continue;
        if (cases[i].ok_cls) {
            WCHAR qbuf[128]; swprintf(qbuf, 128, L"SELECT * FROM %ls", cases[i].ok_cls);
            BSTR bq = SysAllocString(qbuf);
            IEnumWbemClassObject *en = NULL;
            CHECK(IWbemServices_ExecQuery(s, wql, bq, 0, NULL, &en) == S_OK && en);
            if (en) IEnumWbemClassObject_Release(en);
            SysFreeString(bq);
        }
        for (int j = 0; j < 3 && cases[i].bad_cls[j]; j++) {
            WCHAR qbuf[128]; swprintf(qbuf, 128, L"SELECT * FROM %ls", cases[i].bad_cls[j]);
            BSTR bq = SysAllocString(qbuf);
            IEnumWbemClassObject *en = NULL;
            CHECK(IWbemServices_ExecQuery(s, wql, bq, 0, NULL, &en) == WBEM_E_INVALID_CLASS && !en);
            if (en) IEnumWbemClassObject_Release(en);
            SysFreeString(bq);
        }
        IWbemServices_Release(s);
    }
    SysFreeString(wql);
}

static void test_sibling_454(IWbemLocator *loc, IWbemServices *svc)
{
    BSTR wql = SysAllocString(L"WQL");

    /* H1: CIM_BOOLEAN = 1 / 0 / TRUE / FALSE */
    {
        BSTR q1 = SysAllocString(L"SELECT Name, Started FROM Win32_SystemDriver WHERE Started = 1");
        IEnumWbemClassObject *en = NULL;
        CHECK(IWbemServices_ExecQuery(svc, wql, q1, 0, NULL, &en) == S_OK && en);
        int cnt1 = 0;
        if (en) {
            IWbemClassObject *o = NULL; ULONG ret = 0;
            while (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &ret) == S_OK && ret == 1) {
                cnt1++;
                IWbemClassObject_Release(o);
            }
            IEnumWbemClassObject_Release(en);
        }
        CHECK(cnt1 >= 5);
        SysFreeString(q1);

        BSTR q0 = SysAllocString(L"SELECT Name, Started FROM Win32_SystemDriver WHERE Started = 0");
        en = NULL;
        CHECK(IWbemServices_ExecQuery(svc, wql, q0, 0, NULL, &en) == S_OK && en);
        int cnt0 = 0;
        if (en) {
            IWbemClassObject *o = NULL; ULONG ret = 0;
            while (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &ret) == S_OK && ret == 1) {
                VARIANT v; VariantInit(&v);
                CHECK(IWbemClassObject_Get(o, L"Started", 0, &v, NULL, NULL) == S_OK && v.vt == VT_BOOL && v.boolVal == VARIANT_FALSE);
                VariantClear(&v);
                cnt0++;
                IWbemClassObject_Release(o);
            }
            IEnumWbemClassObject_Release(en);
        }
        CHECK(cnt0 >= 1 && cnt0 < cnt1);
        SysFreeString(q0);

        /* NULL vs "" and LIKE '%' */
        BSTR qn1 = SysAllocString(L"SELECT Name FROM Win32_LogicalDisk WHERE NonExistent454 = ''");
        en = NULL;
        CHECK(IWbemServices_ExecQuery(svc, wql, qn1, 0, NULL, &en) == S_OK && en);
        IWbemClassObject *o = NULL; ULONG ret = 0;
        CHECK(en && IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &ret) == WBEM_S_FALSE && ret == 0);
        if (en) IEnumWbemClassObject_Release(en);
        SysFreeString(qn1);

        BSTR qn2 = SysAllocString(L"SELECT Name FROM Win32_LogicalDisk WHERE NonExistent454 LIKE '%'");
        en = NULL;
        CHECK(IWbemServices_ExecQuery(svc, wql, qn2, 0, NULL, &en) == S_OK && en);
        ret = 0;
        CHECK(en && IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &ret) == WBEM_S_FALSE && ret == 0);
        if (en) IEnumWbemClassObject_Release(en);
        SysFreeString(qn2);

        BSTR qn3 = SysAllocString(L"SELECT Name FROM Win32_LogicalDisk WHERE NonExistent454 <> ''");
        en = NULL;
        CHECK(IWbemServices_ExecQuery(svc, wql, qn3, 0, NULL, &en) == S_OK && en);
        ret = 0;
        CHECK(en && IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &ret) == S_OK && ret == 1);
        if (o) IWbemClassObject_Release(o);
        if (en) IEnumWbemClassObject_Release(en);
        SysFreeString(qn3);
    }

    /* H2: OR, NOT, (...), <, >, <=, >=, negative literals, string unescaping, unterminated quote rejection */
    {
        BSTR q = SysAllocString(L"SELECT DeviceID FROM Win32_LogicalDisk WHERE (DriveType = 2 OR DriveType = 3) AND FreeSpace >= 0 AND DriveType > -1 AND NOT DriveType = 99;");
        IEnumWbemClassObject *en = NULL;
        CHECK(IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en) == S_OK && en);
        IWbemClassObject *o = NULL; ULONG ret = 0;
        CHECK(en && IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &ret) == S_OK && ret == 1);
        if (o) IWbemClassObject_Release(o);
        if (en) IEnumWbemClassObject_Release(en);
        SysFreeString(q);

        /* WQL backslash unescaping */
        BSTR qesc = SysAllocString(L"SELECT Name, PathName FROM Win32_SystemDriver WHERE PathName LIKE 'C:\\\\Windows\\\\System32\\\\drivers\\\\%' AND Name = 'ACPI'");
        en = NULL;
        CHECK(IWbemServices_ExecQuery(svc, wql, qesc, 0, NULL, &en) == S_OK && en);
        o = NULL; ret = 0;
        CHECK(en && IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &ret) == S_OK && ret == 1);
        if (o) IWbemClassObject_Release(o);
        if (en) IEnumWbemClassObject_Release(en);
        SysFreeString(qesc);

        /* Unterminated quote rejected */
        BSTR qbad = SysAllocString(L"SELECT Name FROM Win32_SystemDriver WHERE Name = 'ACPI");
        en = NULL;
        CHECK(IWbemServices_ExecQuery(svc, wql, qbad, 0, NULL, &en) == WBEM_E_INVALID_QUERY && !en);
        SysFreeString(qbad);

        /* Round 1 H1: numeric coercion edge cases (empty string, NaN, array props, leading-zero decimal, ERANGE) */
        {
            const WCHAR *zero_row_queries[] = {
                L"SELECT Name FROM Win32_SystemDriver WHERE ExitCode = ''",
                L"SELECT Name FROM Win32_SystemDriver WHERE ExitCode = 'nan'",
                L"SELECT Name FROM Win32_SystemDriver WHERE ExitCode <= 'nan'",
                L"SELECT Name FROM Win32_SystemDriver WHERE ExitCode >= 'nan'",
                L"SELECT Name FROM Win32_LogicalDisk WHERE Size = ''",
                L"SELECT Name FROM Win32_SystemEnclosure WHERE ChassisTypes = 0",
                L"SELECT Name FROM Win32_SystemDriver WHERE ExitCode = 99999999999999999999999999999",
            };
            for (unsigned i = 0; i < sizeof zero_row_queries / sizeof zero_row_queries[0]; i++) {
                BSTR bq = SysAllocString(zero_row_queries[i]);
                IEnumWbemClassObject *ze = NULL;
                CHECK(IWbemServices_ExecQuery(svc, wql, bq, 0, NULL, &ze) == S_OK && ze);
                if (ze) {
                    IWbemClassObject *zo = NULL; ULONG zr = 0;
                    CHECK(IEnumWbemClassObject_Next(ze, WBEM_INFINITE, 1, &zo, &zr) == WBEM_S_FALSE && zr == 0);
                    if (zo) IWbemClassObject_Release(zo);
                    IEnumWbemClassObject_Release(ze);
                }
                SysFreeString(bq);
            }
            /* Leading-zero decimal ('03' == 3, '018' == 18 — not octal!) */
            BSTR qdec = SysAllocString(L"SELECT DeviceID FROM Win32_LogicalDisk WHERE DriveType = '03'");
            IEnumWbemClassObject *de = NULL;
            CHECK(IWbemServices_ExecQuery(svc, wql, qdec, 0, NULL, &de) == S_OK && de);
            if (de) {
                IWbemClassObject *do_ = NULL; ULONG dr = 0;
                CHECK(IEnumWbemClassObject_Next(de, WBEM_INFINITE, 1, &do_, &dr) == S_OK && dr == 1);
                if (do_) IWbemClassObject_Release(do_);
                IEnumWbemClassObject_Release(de);
            }
            SysFreeString(qdec);
            BSTR qdec8 = SysAllocString(L"SELECT Caption FROM Win32_OperatingSystem WHERE OSType = '018'");
            de = NULL;
            CHECK(IWbemServices_ExecQuery(svc, wql, qdec8, 0, NULL, &de) == S_OK && de);
            if (de) {
                IWbemClassObject *do_ = NULL; ULONG dr = 0;
                CHECK(IEnumWbemClassObject_Next(de, WBEM_INFINITE, 1, &do_, &dr) == S_OK && dr == 1);
                if (do_) IWbemClassObject_Release(do_);
                IEnumWbemClassObject_Release(de);
            }
            SysFreeString(qdec8);
            /* L1: GetObjectText renders array properties as {...} rather than 0 */
            BSTR qenc = SysAllocString(L"SELECT * FROM Win32_SystemEnclosure");
            de = NULL;
            CHECK(IWbemServices_ExecQuery(svc, wql, qenc, 0, NULL, &de) == S_OK && de);
            if (de) {
                IWbemClassObject *do_ = NULL; ULONG dr = 0;
                if (IEnumWbemClassObject_Next(de, WBEM_INFINITE, 1, &do_, &dr) == S_OK && dr == 1) {
                    BSTR mof = NULL;
                    CHECK(IWbemClassObject_GetObjectText(do_, 0, &mof) == S_OK && mof != NULL);
                    if (mof) {
                        CHECK(wcsstr(mof, L"ChassisTypes = {") != NULL);
                        SysFreeString(mof);
                    }
                    IWbemClassObject_Release(do_);
                }
                IEnumWbemClassObject_Release(de);
            }
            SysFreeString(qenc);
        }
    }

    /* H6: Win32_NetworkAdapter.NetConnectionID uses Windows names (Ethernet / Wi-Fi), never Linux names */
    {
        BSTR q = SysAllocString(L"SELECT NetConnectionID FROM Win32_NetworkAdapter");
        IEnumWbemClassObject *en = NULL;
        CHECK(IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en) == S_OK && en);
        if (en) {
            IWbemClassObject *o = NULL; ULONG ret = 0;
            while (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &ret) == S_OK && ret == 1) {
                VARIANT v; VariantInit(&v);
                CHECK(IWbemClassObject_Get(o, L"NetConnectionID", 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_BSTR);
                if (V_VT(&v) == VT_BSTR && V_BSTR(&v)) {
                    CHECK(wcsncmp(V_BSTR(&v), L"Ethernet", 8) == 0 || wcsncmp(V_BSTR(&v), L"Wi-Fi", 5) == 0);
                }
                VariantClear(&v);
                IWbemClassObject_Release(o);
            }
            IEnumWbemClassObject_Release(en);
        }
        SysFreeString(q);
    }

    /* M1 & L4: primary_key_prop / is_key_prop, Win32_PhysicalMemory.Tag, Win32_Process.Handle BSTR, SELECT __RELPATH */
    {
        IWbemClassObject *drv = NULL;
        BSTR dp = SysAllocString(L"Win32_SystemDriver='ACPI'");
        CHECK(IWbemServices_GetObject(svc, dp, 0, NULL, &drv, NULL) == S_OK && drv);
        if (drv) {
            VARIANT v; VariantInit(&v);
            CHECK(IWbemClassObject_Get(drv, L"__RELPATH", 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_BSTR &&
                  !wcscmp(V_BSTR(&v), L"Win32_SystemDriver.Name=\"ACPI\""));
            VariantClear(&v);
            IWbemClassObject_Release(drv);
        }
        SysFreeString(dp);

        IWbemClassObject *mem = NULL;
        BSTR mp = SysAllocString(L"Win32_PhysicalMemory='Physical Memory 0'");
        CHECK(IWbemServices_GetObject(svc, mp, 0, NULL, &mem, NULL) == S_OK && mem);
        if (mem) IWbemClassObject_Release(mem);
        SysFreeString(mp);

        BSTR qp = SysAllocString(L"SELECT Handle, ProcessId FROM Win32_Process");
        IEnumWbemClassObject *en = NULL;
        CHECK(IWbemServices_ExecQuery(svc, wql, qp, 0, NULL, &en) == S_OK && en);
        if (en) {
            IWbemClassObject *o = NULL; ULONG ret = 0;
            if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &ret) == S_OK && ret == 1) {
                VARIANT v; VariantInit(&v);
                CHECK(IWbemClassObject_Get(o, L"Handle", 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_BSTR);
                VariantClear(&v);
                IWbemClassObject_Release(o);
            }
            IEnumWbemClassObject_Release(en);
        }
        SysFreeString(qp);

        /* L4: SELECT __RELPATH, Name preserves system __RELPATH */
        BSTR qr = SysAllocString(L"SELECT __RELPATH, Name FROM Win32_LogicalDisk");
        en = NULL;
        CHECK(IWbemServices_ExecQuery(svc, wql, qr, 0, NULL, &en) == S_OK && en);
        if (en) {
            IWbemClassObject *o = NULL; ULONG ret = 0;
            CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &ret) == S_OK && ret == 1);
            if (o) {
                VARIANT v; VariantInit(&v);
                CHECK(IWbemClassObject_Get(o, L"__RELPATH", 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_BSTR &&
                      wcsstr(V_BSTR(&v), L"Win32_LogicalDisk.DeviceID=\"C:\"") != NULL);
                VariantClear(&v);
                IWbemClassObject_Release(o);
            }
            IEnumWbemClassObject_Release(en);
        }
        SysFreeString(qr);
    }

    /* M7: New CIMV2 + ROOT\WMI classes and new namespaces */
    {
        const WCHAR *cim_classes[] = { L"Win32_Keyboard", L"Win32_SystemEnclosure", L"Win32_DesktopMonitor", L"Win32_Volume" };
        for (unsigned i = 0; i < sizeof cim_classes / sizeof cim_classes[0]; i++) {
            WCHAR qb[128]; swprintf(qb, 128, L"SELECT * FROM %ls", cim_classes[i]);
            BSTR bq = SysAllocString(qb);
            IEnumWbemClassObject *en = NULL;
            CHECK(IWbemServices_ExecQuery(svc, wql, bq, 0, NULL, &en) == S_OK && en);
            if (en) {
                IWbemClassObject *o = NULL; ULONG ret = 0;
                CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &ret) == S_OK && ret == 1);
                if (o) IWbemClassObject_Release(o);
                IEnumWbemClassObject_Release(en);
            }
            SysFreeString(bq);
        }

        /* ROOT\WMI: MSSmBios_RawSMBiosTables + WmiMonitorID */
        IWbemServices *wmisvc = NULL;
        BSTR bns = SysAllocString(L"ROOT\\WMI");
        CHECK(IWbemLocator_ConnectServer(loc, bns, NULL, NULL, NULL, 0, NULL, NULL, &wmisvc) == S_OK && wmisvc);
        SysFreeString(bns);
        if (wmisvc) {
            BSTR bq1 = SysAllocString(L"SELECT * FROM MSSmBios_RawSMBiosTables");
            IEnumWbemClassObject *en = NULL;
            CHECK(IWbemServices_ExecQuery(wmisvc, wql, bq1, 0, NULL, &en) == S_OK && en);
            if (en) {
                IWbemClassObject *o = NULL; ULONG ret = 0;
                CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &ret) == S_OK && ret == 1);
                if (o) {
                    VARIANT v; VariantInit(&v);
                    CHECK(IWbemClassObject_Get(o, L"SMBiosData", 0, &v, NULL, NULL) == S_OK &&
                          V_VT(&v) == (VT_ARRAY | VT_UI1) && V_ARRAY(&v) != NULL);
                    VariantClear(&v);
                    IWbemClassObject_Release(o);
                }
                IEnumWbemClassObject_Release(en);
            }
            SysFreeString(bq1);

            BSTR bq2 = SysAllocString(L"SELECT * FROM WmiMonitorID");
            en = NULL;
            CHECK(IWbemServices_ExecQuery(wmisvc, wql, bq2, 0, NULL, &en) == S_OK && en);
            if (en) {
                IWbemClassObject *o = NULL; ULONG ret = 0;
                CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &ret) == S_OK && ret == 1);
                if (o) {
                    VARIANT v; VariantInit(&v);
                    CHECK(IWbemClassObject_Get(o, L"UserFriendlyName", 0, &v, NULL, NULL) == S_OK &&
                          V_VT(&v) == (VT_ARRAY | VT_I4) && V_ARRAY(&v) != NULL);
                    VariantClear(&v);
                    IWbemClassObject_Release(o);
                }
                IEnumWbemClassObject_Release(en);
            }
            SysFreeString(bq2);
            IWbemServices_Release(wmisvc);
        }

        /* New namespaces */
        struct { const WCHAR *ns; const WCHAR *cls; } ns_cases[] = {
            { L"ROOT\\CIMV2\\Security\\MicrosoftTpm", L"Win32_Tpm" },
            { L"ROOT\\StandardCimv2", L"MSFT_NetAdapter" },
            { L"ROOT\\Microsoft\\Windows\\Defender", L"MSFT_MpComputerStatus" },
        };
        for (unsigned i = 0; i < sizeof ns_cases / sizeof ns_cases[0]; i++) {
            IWbemServices *s = NULL;
            BSTR bn = SysAllocString(ns_cases[i].ns);
            CHECK(IWbemLocator_ConnectServer(loc, bn, NULL, NULL, NULL, 0, NULL, NULL, &s) == S_OK && s);
            SysFreeString(bn);
            if (s) {
                WCHAR qb[128]; swprintf(qb, 128, L"SELECT * FROM %ls", ns_cases[i].cls);
                BSTR bq = SysAllocString(qb);
                IEnumWbemClassObject *en = NULL;
                CHECK(IWbemServices_ExecQuery(s, wql, bq, 0, NULL, &en) == S_OK && en);
                if (en) IEnumWbemClassObject_Release(en);
                SysFreeString(bq);
                IWbemServices_Release(s);
            }
        }
    }

    SysFreeString(wql);
}

/* Topic 523: Win32_VideoController.{CurrentNumberOfColors,MaxRefreshRate,MinRefreshRate},
 * Win32_NetworkAdapterConfiguration.IPAddress, and projected SELECT schema parity */
static void test_topic_523(IWbemServices *svc)
{
    BSTR wql = SysAllocString(L"WQL");

    /* 1. Win32_VideoController: CurrentNumberOfColors (CIM_UINT64) & MaxRefreshRate/MinRefreshRate (CIM_UINT32) */
    {
        BSTR q = SysAllocString(L"SELECT * FROM Win32_VideoController");
        IEnumWbemClassObject *en = NULL;
        CHECK(IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en) == S_OK && en);
        if (en) {
            IWbemClassObject *o = NULL; ULONG ret = 0;
            while (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &ret) == S_OK && ret == 1 && o) {
                VARIANT v; CIMTYPE ct = 0;
                VariantInit(&v);
                CHECK(IWbemClassObject_Get(o, L"CurrentNumberOfColors", 0, &v, &ct, NULL) == S_OK &&
                      V_VT(&v) == VT_BSTR && ct == CIM_UINT64 && !wcscmp(V_BSTR(&v), L"4294967296"));
                VariantClear(&v);

                LONG cur_hz = 0, max_hz = 0, min_hz = 0;
                CHECK(IWbemClassObject_Get(o, L"CurrentRefreshRate", 0, &v, &ct, NULL) == S_OK &&
                      V_VT(&v) == VT_I4 && ct == CIM_UINT32 && V_I4(&v) > 0);
                cur_hz = V_I4(&v);
                VariantClear(&v);

                CHECK(IWbemClassObject_Get(o, L"MaxRefreshRate", 0, &v, &ct, NULL) == S_OK &&
                      V_VT(&v) == VT_I4 && ct == CIM_UINT32 && V_I4(&v) == cur_hz);
                max_hz = V_I4(&v);
                VariantClear(&v);

                CHECK(IWbemClassObject_Get(o, L"MinRefreshRate", 0, &v, &ct, NULL) == S_OK &&
                      V_VT(&v) == VT_I4 && ct == CIM_UINT32 && V_I4(&v) > 0 && V_I4(&v) <= max_hz);
                min_hz = V_I4(&v);
                (void)min_hz;
                VariantClear(&v);

                IWbemClassObject_Release(o);
            }
            IEnumWbemClassObject_Release(en);
        }
        SysFreeString(q);
    }

    /* 2. Win32_NetworkAdapterConfiguration: IPAddress (CIM_STRING | CIM_FLAG_ARRAY -> VT_ARRAY|VT_BSTR or VT_NULL) */
    {
        BSTR q = SysAllocString(L"SELECT * FROM Win32_NetworkAdapterConfiguration");
        IEnumWbemClassObject *en = NULL;
        CHECK(IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en) == S_OK && en);
        if (en) {
            IWbemClassObject *o = NULL; ULONG ret = 0;
            while (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &ret) == S_OK && ret == 1 && o) {
                VARIANT v; CIMTYPE ct = 0;
                VariantInit(&v);
                CHECK(IWbemClassObject_Get(o, L"IPAddress", 0, &v, &ct, NULL) == S_OK &&
                      ct == (CIM_STRING | CIM_FLAG_ARRAY) &&
                      (V_VT(&v) == VT_NULL || (V_VT(&v) == (VT_ARRAY | VT_BSTR) && V_ARRAY(&v) != NULL)));
                if (V_VT(&v) == (VT_ARRAY | VT_BSTR) && V_ARRAY(&v)) {
                    LONG lb = 0, ub = -1;
                    CHECK(SafeArrayGetLBound(V_ARRAY(&v), 1, &lb) == S_OK &&
                          SafeArrayGetUBound(V_ARRAY(&v), 1, &ub) == S_OK && ub >= lb);
                    for (LONG i = lb; i <= ub; i++) {
                        BSTR ip = NULL;
                        CHECK(SafeArrayGetElement(V_ARRAY(&v), &i, &ip) == S_OK && ip && SysStringLen(ip) > 0);
                        if (ip) SysFreeString(ip);
                    }
                }
                VariantClear(&v);
                IWbemClassObject_Release(o);
            }
            IEnumWbemClassObject_Release(en);
        }
        SysFreeString(q);
    }

    /* 3. Projected SELECT: omitted schema properties return S_OK + VT_NULL + CIMTYPE; unknown return WBEM_E_NOT_FOUND */
    {
        BSTR q = SysAllocString(L"SELECT Name FROM Win32_Process");
        IEnumWbemClassObject *en = NULL;
        CHECK(IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en) == S_OK && en);
        if (en) {
            IWbemClassObject *o = NULL; ULONG ret = 0;
            CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &ret) == S_OK && ret == 1 && o);
            if (o) {
                VARIANT v; CIMTYPE ct = 0;
                VariantInit(&v);
                CHECK(IWbemClassObject_Get(o, L"Name", 0, &v, &ct, NULL) == S_OK && V_VT(&v) == VT_BSTR && ct == CIM_STRING);
                VariantClear(&v);

                CHECK(IWbemClassObject_Get(o, L"CreationDate", 0, &v, &ct, NULL) == S_OK &&
                      V_VT(&v) == VT_NULL && ct == CIM_DATETIME);
                VariantClear(&v);

                CHECK(IWbemClassObject_Get(o, L"ProcessId", 0, &v, &ct, NULL) == S_OK &&
                      V_VT(&v) == VT_NULL && ct == CIM_UINT32);
                VariantClear(&v);

                CHECK(IWbemClassObject_Get(o, L"NoSuchProp523", 0, &v, NULL, NULL) == WBEM_E_NOT_FOUND);
                IWbemClassObject_Release(o);
            }
            IEnumWbemClassObject_Release(en);
        }
        SysFreeString(q);

        BSTR q2 = SysAllocString(L"SELECT DeviceID FROM Win32_LogicalDisk");
        en = NULL;
        CHECK(IWbemServices_ExecQuery(svc, wql, q2, 0, NULL, &en) == S_OK && en);
        if (en) {
            IWbemClassObject *o = NULL; ULONG ret = 0;
            CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &ret) == S_OK && ret == 1 && o);
            if (o) {
                VARIANT v; CIMTYPE ct = 0;
                VariantInit(&v);
                CHECK(IWbemClassObject_Get(o, L"FileSystem", 0, &v, &ct, NULL) == S_OK &&
                      V_VT(&v) == VT_NULL && ct == CIM_STRING);
                VariantClear(&v);
                CHECK(IWbemClassObject_Get(o, L"NoSuchProp523", 0, &v, NULL, NULL) == WBEM_E_NOT_FOUND);
                IWbemClassObject_Release(o);
            }
            IEnumWbemClassObject_Release(en);
        }
        SysFreeString(q2);
    }

    SysFreeString(wql);
}

int main(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    test_context();

    IWbemLocator *loc = NULL;
    CHECK(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc) == S_OK && loc);
    if (loc) {
        IWbemServices *svc = NULL;
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        CHECK(IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc) == S_OK && svc);
        SysFreeString(ns);
        if (svc) {
            test_qualifiers_and_object_access(svc);
            test_async_and_call_result(svc);
            test_refresher(svc);
            test_sibling_454(loc, svc);
            test_topic_523(svc);
            IWbemServices_Release(svc);
        }
        test_namespace_class_scoping(loc);
        IWbemLocator_Release(loc);
    }

    test_wmiutils();
    test_wbemdisp();
    test_wmi_dll();

    CoUninitialize();
    if (fails) { printf("WMI FAILED (%d)\n", fails); return 1; }
    printf("WMI OK\n");
    return 0;
}
