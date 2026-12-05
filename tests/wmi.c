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

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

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
    IWbemServices *cancel_svc;   /* if non-NULL, CancelAsyncCall on first Indicate */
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
    if (!r) free(s);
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
    return S_OK;
}
static HRESULT WINAPI sink_set_status(IWbemObjectSink *iface, LONG flags, HRESULT hr, BSTR param, IWbemClassObject *obj)
{
    TestSink *s = (TestSink *)iface;
    (void)param; (void)obj;
    if (flags == WBEM_STATUS_PROGRESS) s->progress_count++;
    if (flags == WBEM_STATUS_COMPLETE) { s->completed++; s->final_hr = hr; }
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
    return s;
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

    /* GetQualifierSet */
    IWbemQualifierSet *qs = NULL;
    CHECK(IWbemClassObject_GetQualifierSet(disk, &qs) == S_OK && qs);
    if (qs) {
        CHECK(IWbemQualifierSet_Get(qs, L"dynamic", 0, &v, NULL) == S_OK && V_VT(&v) == VT_BOOL && V_BOOL(&v) == VARIANT_TRUE);
        V_VT(&v) = VT_I4; V_I4(&v) = 7;
        CHECK(IWbemQualifierSet_Put(qs, L"CustomQual", &v, 0) == S_OK);
        VariantInit(&v);
        CHECK(IWbemQualifierSet_Get(qs, L"customqual", 0, &v, NULL) == S_OK && V_I4(&v) == 7);
        CHECK(IWbemQualifierSet_Delete(qs, L"CustomQual") == S_OK);
        CHECK(IWbemQualifierSet_Get(qs, L"CustomQual", 0, &v, NULL) == WBEM_E_NOT_FOUND);
        IWbemQualifierSet_Release(qs);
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
        CHECK(IWbemObjectAccess_GetPropertyHandle(acc, L"NoSuch", &ct, &h_dev) == WBEM_E_NOT_FOUND);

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
        V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(L"CustomVal");
        CHECK(IWbemClassObject_Put(inst, L"ExtraProp", 0, &v, CIM_STRING) == S_OK);
        VariantClear(&v);
        CHECK(IWbemClassObject_Get(inst, L"ExtraProp", 0, &v, NULL, NULL) == S_OK && !wcscmp(V_BSTR(&v), L"CustomVal"));
        VariantClear(&v);
        CHECK(IWbemClassObject_Get(disk, L"ExtraProp", 0, &v, NULL, NULL) == WBEM_E_NOT_FOUND); /* parent unchanged */
        CHECK(IWbemClassObject_Delete(inst, L"ExtraProp") == S_OK);
        CHECK(IWbemClassObject_Delete(inst, L"ExtraProp") == WBEM_E_NOT_FOUND);
        CHECK(IWbemClassObject_Delete(inst, L"__CLASS") == WBEM_E_SYSTEM_PROPERTY);
        IWbemClassObject_Release(inst);
    }
    CHECK(IWbemClassObject_SpawnDerivedClass(disk, 0, &derived) == S_OK && derived);
    if (derived) {
        CHECK(IWbemClassObject_Get(derived, L"__GENUS", 0, &v, NULL, NULL) == S_OK && V_I4(&v) == WBEM_GENUS_CLASS);
        CHECK(IWbemClassObject_InheritsFrom(derived, L"Win32_LogicalDisk") == S_OK);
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
    CHECK(s1->indicated >= 1 && s1->progress_count >= 1 && s1->completed == 1 && s1->final_hr == S_OK);
    IWbemObjectSink_Release(&s1->iface);

    /* CreateInstanceEnumAsync */
    BSTR cls = SysAllocString(L"Win32_OperatingSystem");
    TestSink *s2 = sink_new();
    CHECK(IWbemServices_CreateInstanceEnumAsync(svc, cls, 0, NULL, &s2->iface) == S_OK);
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
    CHECK(IWbemServices_GetObjectAsync(svc, badpath, 0, NULL, &s4->iface) == S_OK);
    CHECK(s4->indicated == 0 && s4->completed == 1 && s4->final_hr == WBEM_E_NOT_FOUND);
    IWbemObjectSink_Release(&s4->iface);
    SysFreeString(badpath);

    /* CancelAsyncCall from inside Indicate */
    TestSink *s5 = sink_new();
    s5->cancel_svc = svc;
    CHECK(IWbemServices_ExecQueryAsync(svc, wql, q, 0, NULL, &s5->iface) == S_OK);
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
    BSTR ns = SysAllocString(L"cimv2");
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
    CHECK(CoCreateInstance(&CLSID_UnsecuredApartment_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemUnsecuredApartment, (void **)&ua) == S_OK && ua);
    if (ua) {
        TestSink *inner = sink_new();
        IWbemObjectSink *stub = NULL;
        CHECK(IWbemUnsecuredApartment_CreateSinkStub(ua, &inner->iface, WBEM_FLAG_UNSECAPP_DEFAULT_CHECK_ACCESS, L"nonnull", &stub) == WBEM_E_INVALID_PARAMETER);
        CHECK(IWbemUnsecuredApartment_CreateSinkStub(ua, &inner->iface, WBEM_FLAG_UNSECAPP_DEFAULT_CHECK_ACCESS, NULL, &stub) == S_OK && stub);
        if (stub) {
            CHECK(IWbemServices_ExecQueryAsync(svc, wql, q, 0, NULL, stub) == S_OK);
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

        IWbemHiPerfEnum *he = NULL; LONG id_enum = 0;
        CHECK(IWbemConfigureRefresher_AddEnum(cfg, svc, L"Win32_Processor", 0, NULL, &he, &id_enum) == S_OK && he && id_enum > 0);
        CHECK(IWbemConfigureRefresher_AddEnum(cfg, svc, L"Win32_NoSuchClass", 0, NULL, &he, &id_enum) == WBEM_E_INVALID_CLASS);

        /* Nested refresher + self-cycle rejection */
        CHECK(IWbemConfigureRefresher_AddRefresher(cfg, ref, 0, &id_enum) == WBEM_E_INVALID_PARAMETER);
        IWbemRefresher *child = NULL; LONG id_child = 0;
        CHECK(CoCreateInstance(&CLSID_WbemRefresher_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemRefresher, (void **)&child) == S_OK && child);
        if (child) {
            CHECK(IWbemConfigureRefresher_AddRefresher(cfg, child, 0, &id_child) == S_OK && id_child > 0);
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

        /* Late-bound IDispatch::Invoke on SWbemLocator::ConnectServer */
        LPOLESTR cs_name = L"ConnectServer";
        DISPID cs_id = -1;
        CHECK(ISWbemLocator_GetIDsOfNames(loc, &IID_NULL_t, &cs_name, 1, 0, &cs_id) == S_OK && cs_id == 1);
        DISPPARAMS dp = { NULL, NULL, 0, 0 };
        VARIANT svcv; VariantInit(&svcv);
        CHECK(ISWbemLocator_Invoke(loc, cs_id, &IID_NULL_t, 0, DISPATCH_METHOD, &dp, &svcv, NULL, NULL) == S_OK);
        CHECK(V_VT(&svcv) == VT_DISPATCH && V_DISPATCH(&svcv) != NULL);
        VariantClear(&svcv);

        ISWbemLocator_Release(loc);
    }

    /* WinMGMTS moniker via CoGetObject */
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

    IDispatch *mdisk = NULL;
    CHECK(CoGetObject(L"winmgmts:{impersonationLevel=impersonate}!\\\\.\\root\\cimv2:Win32_LogicalDisk.DeviceID=\"C:\"", NULL, &IID_IDispatch, (void **)&mdisk) == S_OK && mdisk);
    if (mdisk) {
        LPOLESTR fn = L"DeviceID"; DISPID did = -1;
        CHECK(IDispatch_GetIDsOfNames(mdisk, &IID_NULL_t, &fn, 1, 0, &did) == S_OK);
        DISPPARAMS dp = { NULL, NULL, 0, 0 }; VARIANT res; VariantInit(&res);
        CHECK(IDispatch_Invoke(mdisk, did, &IID_NULL_t, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL) == S_OK);
        CHECK(V_VT(&res) == VT_BSTR && !wcscmp(V_BSTR(&res), L"C:"));
        VariantClear(&res);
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
    typedef ULONG (WINAPI *dev_t)(WCHAR *, ULONG, WCHAR *, ULONG);
    typedef void (WINAPI *freeb_t)(void *);

    openb_t pOpenBlock = (openb_t)(void *)GetProcAddress(wmi, "WmiOpenBlock");
    closeb_t pCloseBlock = (closeb_t)(void *)GetProcAddress(wmi, "WmiCloseBlock");
    qall_t pQueryAll = (qall_t)(void *)GetProcAddress(wmi, "WmiQueryAllDataW");
    qgi_t pQueryGuidInfo = (qgi_t)(void *)GetProcAddress(wmi, "WmiQueryGuidInformation");
    mof_t pMofEnum = (mof_t)(void *)GetProcAddress(wmi, "WmiMofEnumerateResourcesW");
    enumg_t pEnumGuids = (enumg_t)(void *)GetProcAddress(wmi, "WmiEnumerateGuids");
    dev_t pDevInstW = (dev_t)(void *)GetProcAddress(wmi, "WmiDevInstToInstanceNameW");
    freeb_t pFreeBuf = (freeb_t)(void *)GetProcAddress(wmi, "WmiFreeBuffer");

    HANDLE bh = NULL;
    CHECK(pOpenBlock(NULL, 0, &bh) == ERROR_INVALID_PARAMETER);
    CHECK(pOpenBlock(&g, 0, &bh) == ERROR_SUCCESS && bh != NULL);
    struct { ULONG size; BOOLEAN exp; BOOLEAN evonly; } gi = { 0 };
    CHECK(pQueryGuidInfo(bh, &gi) == ERROR_SUCCESS && gi.size == sizeof gi);
    ULONG sz = 0;
    CHECK(pQueryAll(bh, &sz, NULL) == ERROR_WMI_INSTANCE_NOT_FOUND);
    ULONG mcnt = 99; void *mres = (void *)(uintptr_t)1;
    CHECK(pMofEnum(NULL, &mcnt, &mres) == ERROR_SUCCESS && mcnt == 0 && mres == NULL);
    ULONG gcnt = 99;
    CHECK(pEnumGuids(NULL, &gcnt) == ERROR_SUCCESS && gcnt == 0);
    WCHAR inst_out[64] = { 0 };
    CHECK(pDevInstW(inst_out, 64, L"PCI\\VEN_8086", 0) == 15 && !wcscmp(inst_out, L"PCI\\VEN_8086_0"));
    pFreeBuf(NULL);
    CHECK(pCloseBlock(bh) == ERROR_SUCCESS);
    CHECK(pCloseBlock(bh) == ERROR_INVALID_HANDLE);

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
            IWbemServices_Release(svc);
        }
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
