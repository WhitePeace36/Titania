/*
 * Wave 1220: P3 no-builtin Batch 3 regression test (final 2 isolated DLLs):
 *   - chakra.dll   (156 + 4 plumbing = 160 exports)
 *   - npptools.dll (60 exports)
 * Verifies every export resolves, x86 stdcall/cdecl ABIs, stateful JSRT engine +
 * guest callbacks + MemProtectHeap + RecyclerNativeHeap, and hierarchical NPP Blobs +
 * filters + marshaling/file/registry + COM INPP + NmHeap + events + reg helpers.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); } \
} while (0)

/* ---- JSRT types ---- */
typedef uint32_t JsErrorCode;
typedef uint32_t JsValueType;
typedef uint32_t JsTypedArrayType;
typedef uint32_t JsPropertyIdType;
typedef void *JsRuntimeHandle;
typedef void *JsRef;
typedef JsRef JsContextRef;
typedef JsRef JsValueRef;
typedef JsRef JsPropertyIdRef;
typedef uintptr_t JsSourceContext;

typedef JsValueRef (CALLBACK *JsNativeFunction)(JsValueRef, bool, JsValueRef *, uint16_t, void *);
typedef void (CALLBACK *JsFinalizeCallback)(void *);
typedef void (CALLBACK *JsBeforeCollectCallback)(void *);
typedef void (CALLBACK *JsObjectBeforeCollectCallback)(JsRef, void *);
typedef bool (CALLBACK *JsMemoryAllocationCallback)(void *, uint32_t, size_t);
typedef bool (CALLBACK *JsSerializedScriptLoadSourceCallback)(JsSourceContext, const WCHAR **);
typedef void (CALLBACK *JsSerializedScriptUnloadCallback)(JsSourceContext);

/* Globals for callback verification */
static int g_native_calls = 0;
static int g_finalize_calls = 0;
static int g_rt_gc_calls = 0;
static int g_obj_gc_calls = 0;
static int g_rnh_fin_calls = 0;
static int g_ser_load_calls = 0;

typedef JsErrorCode (WINAPI *pfn_JsNumberToInt)(JsValueRef, int *);
typedef JsErrorCode (WINAPI *pfn_JsIntToNumber)(int, JsValueRef *);
static pfn_JsNumberToInt g_pJsNumberToInt = NULL;
static pfn_JsIntToNumber g_pJsIntToNumber = NULL;

static JsValueRef CALLBACK test_native_add(JsValueRef callee, bool isConstruct, JsValueRef *args, uint16_t argc, void *state)
{
    (void)callee; (void)isConstruct;
    g_native_calls++;
    int bias = state ? *(int *)state : 0;
    int a = 0, b = 0;
    if (argc >= 2 && g_pJsNumberToInt) g_pJsNumberToInt(args[1], &a);
    if (argc >= 3 && g_pJsNumberToInt) g_pJsNumberToInt(args[2], &b);
    JsValueRef res = NULL;
    if (g_pJsIntToNumber) g_pJsIntToNumber(a + b + bias, &res);
    return res;
}

static void CALLBACK test_finalize_cb(void *data)
{
    if (data && *(int *)data == 0x1220) g_finalize_calls++;
}

static void CALLBACK test_rt_before_collect(void *state)
{
    if (state && *(int *)state == 0x777) g_rt_gc_calls++;
}

static void CALLBACK test_obj_before_collect(JsRef ref, void *state)
{
    if (ref && state && *(int *)state == 0x888) g_obj_gc_calls++;
}

static void WINAPI test_rnh_finalizer(void *ptr)
{
    if (ptr) g_rnh_fin_calls++;
}

static const WCHAR g_fallback_script[] = L"10 + 32";
static bool CALLBACK test_ser_load_cb(JsSourceContext sc, const WCHAR **out)
{
    (void)sc;
    g_ser_load_calls++;
    *out = g_fallback_script;
    return true;
}

static void test_chakra(void)
{
    HMODULE h = LoadLibraryA("chakra.dll");
    CHECK(h != NULL, "LoadLibraryA(chakra.dll)");
    if (!h) return;

    static const char *const kChakraExports[] = {
        "CreateChakraEngine", "DllCanUnloadNow", "DllGetClassObject", "DllRegisterServer", "DllUnregisterServer",
        "DumpDiagInfo", "JsAddRef", "JsBoolToBoolean", "JsBooleanToBool", "JsCallFunction", "JsCollectGarbage",
        "JsConstructObject", "JsConvertValueToBoolean", "JsConvertValueToNumber", "JsConvertValueToObject",
        "JsConvertValueToString", "JsCreateArray", "JsCreateArrayBuffer", "JsCreateContext", "JsCreateDataView",
        "JsCreateError", "JsCreateExternalArrayBuffer", "JsCreateExternalObject", "JsCreateFunction",
        "JsCreateNamedFunction", "JsCreateObject", "JsCreateRangeError", "JsCreateReferenceError",
        "JsCreateRuntime", "JsCreateSymbol", "JsCreateSyntaxError", "JsCreateThreadService", "JsCreateTypeError",
        "JsCreateTypedArray", "JsCreateURIError", "JsDefineProperty", "JsDeleteIndexedProperty", "JsDeleteProperty",
        "JsDisableRuntimeExecution", "JsDiscardBackgroundParse", "JsDisposeRuntime", "JsDoubleToNumber",
        "JsEnableRuntimeExecution", "JsEnumerateHeap", "JsEquals", "JsGetAndClearException",
        "JsGetArrayBufferStorage", "JsGetContextData", "JsGetContextOfObject", "JsGetCurrentContext",
        "JsGetDataViewStorage", "JsGetExtensionAllowed", "JsGetExternalData", "JsGetFalseValue",
        "JsGetGlobalObject", "JsGetIndexedPropertiesExternalData", "JsGetIndexedProperty", "JsGetNullValue",
        "JsGetOwnPropertyDescriptor", "JsGetOwnPropertyNames", "JsGetOwnPropertySymbols", "JsGetProperty",
        "JsGetPropertyIdFromName", "JsGetPropertyIdFromSymbol", "JsGetPropertyIdType", "JsGetPropertyNameFromId",
        "JsGetPrototype", "JsGetRuntime", "JsGetRuntimeMemoryLimit", "JsGetRuntimeMemoryUsage",
        "JsGetStringLength", "JsGetSymbolFromPropertyId", "JsGetTrueValue", "JsGetTypedArrayInfo",
        "JsGetTypedArrayStorage", "JsGetUndefinedValue", "JsGetValueType", "JsHasException", "JsHasExternalData",
        "JsHasIndexedPropertiesExternalData", "JsHasIndexedProperty", "JsHasProperty", "JsIdle",
        "JsInitializeJITServer", "JsInspectableToObject", "JsInstanceOf", "JsIntToNumber",
        "JsIsEnumeratingHeap", "JsIsRuntimeExecutionDisabled", "JsNumberToDouble", "JsNumberToInt",
        "JsObjectToInspectable", "JsParseScript", "JsParseScriptWithAttributes", "JsParseSerializedScript",
        "JsParseSerializedScriptWithCallback", "JsPointerToString", "JsPreventExtension",
        "JsProjectWinRTNamespace", "JsQueueBackgroundParse", "JsRelease", "JsRunScript",
        "JsRunSerializedScript", "JsRunSerializedScriptWithCallback", "JsSerializeScript", "JsSetContextData",
        "JsSetCurrentContext", "JsSetException", "JsSetExternalData", "JsSetIndexedPropertiesToExternalData",
        "JsSetIndexedProperty", "JsSetObjectBeforeCollectCallback", "JsSetProjectionEnqueueCallback",
        "JsSetPromiseContinuationCallback", "JsSetProperty", "JsSetPrototype",
        "JsSetRuntimeBeforeCollectCallback", "JsSetRuntimeMemoryAllocationCallback", "JsSetRuntimeMemoryLimit",
        "JsStartDebugging", "JsStartProfiling", "JsStopProfiling", "JsStrictEquals", "JsStringToPointer",
        "JsValueToVariant", "JsVarAddRef", "JsVarRelease", "JsVarToExtension", "JsVarToScriptDirect",
        "JsVariantToValue", "MemProtectHeapAddRootSection", "MemProtectHeapCollect", "MemProtectHeapCreate",
        "MemProtectHeapDestroy", "MemProtectHeapDisableCollection", "MemProtectHeapIsValidObject",
        "MemProtectHeapMemSize", "MemProtectHeapNotifyCurrentThreadDetach",
        "MemProtectHeapProtectCurrentThread", "MemProtectHeapRemoveRootSection", "MemProtectHeapReportHeapSize",
        "MemProtectHeapRootAlloc", "MemProtectHeapRootAllocLeaf", "MemProtectHeapRootRealloc",
        "MemProtectHeapRootReallocLeaf", "MemProtectHeapSynchronizeWithCollector",
        "MemProtectHeapUnprotectCurrentThread", "MemProtectHeapUnrootAndZero",
        "RecyclerNativeHeapAddExternalMemoryUsage", "RecyclerNativeHeapAllocLeaf",
        "RecyclerNativeHeapAllocLeafFinalized", "RecyclerNativeHeapAllocTraced",
        "RecyclerNativeHeapAllocTracedFinalized", "RecyclerNativeHeapCollectGarbageInThread",
        "RecyclerNativeHeapCreateWeakReference", "RecyclerNativeHeapGetRealAddressFromInterior",
        "RecyclerNativeHeapGetStrongReference", "RecyclerNativeHeapHasWeakReferenceCleanupOccurred",
        "RecyclerNativeHeapRootAddRef", "RecyclerNativeHeapRootRelease"
    };
    int resolved = 0;
    for (size_t i = 0; i < sizeof(kChakraExports) / sizeof(kChakraExports[0]); i++) {
        if (GetProcAddress(h, kChakraExports[i])) resolved++;
        else printf("MISSING chakra export: %s\n", kChakraExports[i]);
    }
    CHECK(resolved == 160, "all 160 chakra.dll exports resolve");

    #define LOAD(ret, name, args) ret (WINAPI *p_##name) args = (ret (WINAPI *) args)GetProcAddress(h, #name)
    LOAD(JsErrorCode, JsCreateRuntime, (uint32_t, void *, JsRuntimeHandle *));
    LOAD(JsErrorCode, JsDisposeRuntime, (JsRuntimeHandle));
    LOAD(JsErrorCode, JsCreateContext, (JsRuntimeHandle, JsContextRef *));
    LOAD(JsErrorCode, JsSetCurrentContext, (JsContextRef));
    LOAD(JsErrorCode, JsGetCurrentContext, (JsContextRef *));
    LOAD(JsErrorCode, JsGetRuntime, (JsContextRef, JsRuntimeHandle *));
    LOAD(JsErrorCode, JsSetContextData, (JsContextRef, void *));
    LOAD(JsErrorCode, JsGetContextData, (JsContextRef, void **));
    LOAD(JsErrorCode, JsAddRef, (JsRef, uint32_t *));
    LOAD(JsErrorCode, JsRelease, (JsRef, uint32_t *));
    LOAD(JsErrorCode, JsGetUndefinedValue, (JsValueRef *));
    LOAD(JsErrorCode, JsGetNullValue, (JsValueRef *));
    LOAD(JsErrorCode, JsGetTrueValue, (JsValueRef *));
    LOAD(JsErrorCode, JsGetFalseValue, (JsValueRef *));
    LOAD(JsErrorCode, JsBoolToBoolean, (bool, JsValueRef *));
    LOAD(JsErrorCode, JsBooleanToBool, (JsValueRef, bool *));
    LOAD(JsErrorCode, JsIntToNumber, (int, JsValueRef *));
    LOAD(JsErrorCode, JsDoubleToNumber, (double, JsValueRef *));
    LOAD(JsErrorCode, JsNumberToInt, (JsValueRef, int *));
    LOAD(JsErrorCode, JsNumberToDouble, (JsValueRef, double *));
    LOAD(JsErrorCode, JsPointerToString, (const WCHAR *, size_t, JsValueRef *));
    LOAD(JsErrorCode, JsStringToPointer, (JsValueRef, const WCHAR **, size_t *));
    LOAD(JsErrorCode, JsGetStringLength, (JsValueRef, int *));
    LOAD(JsErrorCode, JsGetValueType, (JsValueRef, JsValueType *));
    LOAD(JsErrorCode, JsEquals, (JsValueRef, JsValueRef, bool *));
    LOAD(JsErrorCode, JsStrictEquals, (JsValueRef, JsValueRef, bool *));
    LOAD(JsErrorCode, JsCreateObject, (JsValueRef *));
    LOAD(JsErrorCode, JsCreateArray, (uint32_t, JsValueRef *));
    LOAD(JsErrorCode, JsCreateSymbol, (JsValueRef, JsValueRef *));
    LOAD(JsErrorCode, JsGetPropertyIdFromName, (const WCHAR *, JsPropertyIdRef *));
    LOAD(JsErrorCode, JsGetPropertyNameFromId, (JsPropertyIdRef, const WCHAR **));
    LOAD(JsErrorCode, JsGetPropertyIdFromSymbol, (JsValueRef, JsPropertyIdRef *));
    LOAD(JsErrorCode, JsGetPropertyIdType, (JsPropertyIdRef, JsPropertyIdType *));
    LOAD(JsErrorCode, JsSetProperty, (JsValueRef, JsPropertyIdRef, JsValueRef, bool));
    LOAD(JsErrorCode, JsGetProperty, (JsValueRef, JsPropertyIdRef, JsValueRef *));
    LOAD(JsErrorCode, JsHasProperty, (JsValueRef, JsPropertyIdRef, bool *));
    LOAD(JsErrorCode, JsDeleteProperty, (JsValueRef, JsPropertyIdRef, bool, JsValueRef *));
    LOAD(JsErrorCode, JsGetOwnPropertyNames, (JsValueRef, JsValueRef *));
    LOAD(JsErrorCode, JsGetGlobalObject, (JsValueRef *));
    LOAD(JsErrorCode, JsCreateFunction, (JsNativeFunction, void *, JsValueRef *));
    LOAD(JsErrorCode, JsCallFunction, (JsValueRef, JsValueRef *, uint16_t, JsValueRef *));
    LOAD(JsErrorCode, JsRunScript, (const WCHAR *, JsSourceContext, const WCHAR *, JsValueRef *));
    LOAD(JsErrorCode, JsParseScript, (const WCHAR *, JsSourceContext, const WCHAR *, JsValueRef *));
    LOAD(JsErrorCode, JsSerializeScript, (const WCHAR *, uint8_t *, uint32_t *));
    LOAD(JsErrorCode, JsRunSerializedScript, (const WCHAR *, uint8_t *, JsSourceContext, const WCHAR *, JsValueRef *));
    LOAD(JsErrorCode, JsRunSerializedScriptWithCallback, (JsSerializedScriptLoadSourceCallback, JsSerializedScriptUnloadCallback, uint8_t *, JsSourceContext, const WCHAR *, JsValueRef *));
    LOAD(JsErrorCode, JsCreateArrayBuffer, (uint32_t, JsValueRef *));
    LOAD(JsErrorCode, JsGetArrayBufferStorage, (JsValueRef, uint8_t **, uint32_t *));
    LOAD(JsErrorCode, JsCreateTypedArray, (JsTypedArrayType, JsValueRef, uint32_t, uint32_t, JsValueRef *));
    LOAD(JsErrorCode, JsGetTypedArrayStorage, (JsValueRef, uint8_t **, uint32_t *, JsTypedArrayType *, int *));
    LOAD(JsErrorCode, JsCreateDataView, (JsValueRef, uint32_t, uint32_t, JsValueRef *));
    LOAD(JsErrorCode, JsGetDataViewStorage, (JsValueRef, uint8_t **, uint32_t *));
    LOAD(JsErrorCode, JsCreateExternalObject, (void *, JsFinalizeCallback, JsValueRef *));
    LOAD(JsErrorCode, JsGetExternalData, (JsValueRef, void **));
    LOAD(JsErrorCode, JsHasException, (bool *));
    LOAD(JsErrorCode, JsGetAndClearException, (JsValueRef *));
    LOAD(JsErrorCode, JsSetException, (JsValueRef));
    LOAD(JsErrorCode, JsCreateTypeError, (JsValueRef, JsValueRef *));
    LOAD(JsErrorCode, JsValueToVariant, (JsValueRef, VARIANT *));
    LOAD(JsErrorCode, JsVariantToValue, (VARIANT *, JsValueRef *));
    LOAD(JsErrorCode, JsSetRuntimeBeforeCollectCallback, (JsRuntimeHandle, void *, JsBeforeCollectCallback));
    LOAD(JsErrorCode, JsSetObjectBeforeCollectCallback, (JsRef, void *, JsObjectBeforeCollectCallback));
    LOAD(JsErrorCode, JsCollectGarbage, (JsRuntimeHandle));
    LOAD(JsErrorCode, JsGetRuntimeMemoryUsage, (JsRuntimeHandle, size_t *));
    LOAD(JsErrorCode, JsDisableRuntimeExecution, (JsRuntimeHandle));
    LOAD(JsErrorCode, JsEnableRuntimeExecution, (JsRuntimeHandle));
    LOAD(JsErrorCode, JsIsRuntimeExecutionDisabled, (JsRuntimeHandle, bool *));
    LOAD(JsErrorCode, JsIdle, (uint32_t *));
    LOAD(JsErrorCode, JsProjectWinRTNamespace, (const WCHAR *));
    LOAD(JsErrorCode, JsEnumerateHeap, (void **));
    LOAD(JsErrorCode, JsIsEnumeratingHeap, (bool *));
    LOAD(JsErrorCode, JsQueueBackgroundParse, (void *, void *, DWORD *));
    LOAD(JsErrorCode, JsDiscardBackgroundParse, (DWORD, void *));
    LOAD(JsErrorCode, JsInitializeJITServer, (HANDLE, void *, void *));
    LOAD(HRESULT, CreateChakraEngine, (const GUID *, void **));
    LOAD(HRESULT, DumpDiagInfo, (void *, DWORD));
    LOAD(HRESULT, MemProtectHeapCreate, (HANDLE *, DWORD));
    LOAD(BOOL, MemProtectHeapDestroy, (HANDLE));
    LOAD(void *, MemProtectHeapRootAlloc, (HANDLE, size_t));
    LOAD(void *, MemProtectHeapRootRealloc, (HANDLE, void *, size_t));
    LOAD(BOOL, MemProtectHeapIsValidObject, (HANDLE, void *));
    LOAD(size_t, MemProtectHeapMemSize, (HANDLE, void *));
    LOAD(BOOL, MemProtectHeapReportHeapSize, (HANDLE, size_t *));
    LOAD(BOOL, MemProtectHeapUnrootAndZero, (HANDLE, void *));
    LOAD(void *, RecyclerNativeHeapAllocLeafFinalized, (void *, size_t, void (WINAPI *)(void *)));
    LOAD(void *, RecyclerNativeHeapGetRealAddressFromInterior, (void *, void *));
    LOAD(void *, RecyclerNativeHeapCreateWeakReference, (void *, void *));
    LOAD(void *, RecyclerNativeHeapGetStrongReference, (void *));
    LOAD(BOOL, RecyclerNativeHeapHasWeakReferenceCleanupOccurred, (void *));
    LOAD(BOOL, RecyclerNativeHeapRootRelease, (void *, void *));
    LOAD(BOOL, RecyclerNativeHeapCollectGarbageInThread, (void *));
    #undef LOAD

    g_pJsNumberToInt = p_JsNumberToInt;
    g_pJsIntToNumber = p_JsIntToNumber;

    /* Runtime & Context lifecycle */
    JsRuntimeHandle rt = NULL;
    CHECK(p_JsCreateRuntime(0x2 | 0x4 /* AllowInterrupt | EnableIdle */, NULL, &rt) == 0 && rt != NULL, "JsCreateRuntime");
    JsContextRef ctx = NULL;
    CHECK(p_JsCreateContext(rt, &ctx) == 0 && ctx != NULL, "JsCreateContext");
    CHECK(p_JsSetCurrentContext(ctx) == 0, "JsSetCurrentContext");

    JsContextRef cur = NULL;
    CHECK(p_JsGetCurrentContext(&cur) == 0 && cur == ctx, "JsGetCurrentContext matches");
    JsRuntimeHandle rt2 = NULL;
    CHECK(p_JsGetRuntime(ctx, &rt2) == 0 && rt2 == rt, "JsGetRuntime matches");
    CHECK(p_JsDisposeRuntime(rt) == 0x10007u /* JsErrorRuntimeInUse */, "JsDisposeRuntime rejects active context");

    int ctx_tag = 42;
    void *ctx_out = NULL;
    CHECK(p_JsSetContextData(ctx, &ctx_tag) == 0 && p_JsGetContextData(ctx, &ctx_out) == 0 && ctx_out == &ctx_tag, "ContextData roundtrip");

    /* Primitives, Numbers, Strings, Equality */
    JsValueRef v_u = NULL, v_n = NULL, v_t = NULL, v_f = NULL;
    CHECK(p_JsGetUndefinedValue(&v_u) == 0 && p_JsGetNullValue(&v_n) == 0 &&
          p_JsGetTrueValue(&v_t) == 0 && p_JsGetFalseValue(&v_f) == 0, "Singleton values");
    bool eq = false, seq = true;
    CHECK(p_JsEquals(v_u, v_n, &eq) == 0 && eq == true, "undefined == null");
    CHECK(p_JsStrictEquals(v_u, v_n, &seq) == 0 && seq == false, "undefined !== null");

    JsValueRef v_num = NULL, v_dbl = NULL;
    int iv = 0; double dv = 0.0;
    CHECK(p_JsIntToNumber(1234, &v_num) == 0 && p_JsNumberToInt(v_num, &iv) == 0 && iv == 1234, "IntToNumber/NumberToInt");
    CHECK(p_JsDoubleToNumber(3.5, &v_dbl) == 0 && p_JsNumberToDouble(v_dbl, &dv) == 0 && dv == 3.5, "DoubleToNumber/NumberToDouble");

    JsValueRef v_str = NULL;
    const WCHAR *sp = NULL; size_t slen = 0; int slen2 = 0;
    CHECK(p_JsPointerToString(L"hello chakra", 12, &v_str) == 0, "JsPointerToString");
    CHECK(p_JsStringToPointer(v_str, &sp, &slen) == 0 && slen == 12 && memcmp(sp, L"hello chakra", 24) == 0, "JsStringToPointer");
    CHECK(p_JsGetStringLength(v_str, &slen2) == 0 && slen2 == 12, "JsGetStringLength");

    /* Properties, Symbols, Objects */
    JsValueRef obj = NULL;
    JsPropertyIdRef pid = NULL;
    const WCHAR *pname = NULL;
    CHECK(p_JsCreateObject(&obj) == 0 && p_JsGetPropertyIdFromName(L"answer", &pid) == 0, "CreateObject + GetPropertyId");
    CHECK(p_JsGetPropertyNameFromId(pid, &pname) == 0 && wcscmp(pname, L"answer") == 0, "GetPropertyNameFromId");
    CHECK(p_JsSetProperty(obj, pid, v_num, true) == 0, "SetProperty");
    bool hasp = false; JsValueRef got = NULL;
    CHECK(p_JsHasProperty(obj, pid, &hasp) == 0 && hasp, "HasProperty");
    CHECK(p_JsGetProperty(obj, pid, &got) == 0 && p_JsNumberToInt(got, &iv) == 0 && iv == 1234, "GetProperty");
    JsValueRef sym = NULL; JsPropertyIdRef spid = NULL; JsPropertyIdType pidt = 0;
    CHECK(p_JsCreateSymbol(v_str, &sym) == 0 && p_JsGetPropertyIdFromSymbol(sym, &spid) == 0 &&
          p_JsGetPropertyIdType(spid, &pidt) == 0 && pidt == 1, "Symbol property id");

    /* Native Function + JsRunScript calling back into native C! */
    JsValueRef global = NULL, fn = NULL;
    int bias = 100;
    CHECK(p_JsGetGlobalObject(&global) == 0, "JsGetGlobalObject");
    CHECK(p_JsCreateFunction(test_native_add, &bias, &fn) == 0, "JsCreateFunction");
    JsPropertyIdRef add_id = NULL;
    CHECK(p_JsGetPropertyIdFromName(L"nativeAdd", &add_id) == 0 && p_JsSetProperty(global, add_id, fn, true) == 0, "Register nativeAdd on global");

    JsValueRef sres = NULL;
    CHECK(p_JsRunScript(L"var x = 15; var y = 27; nativeAdd(x, y) + 8;", 1, L"test.js", &sres) == 0, "JsRunScript calling nativeAdd");
    iv = 0;
    CHECK(p_JsNumberToInt(sres, &iv) == 0 && iv == 150 && g_native_calls == 1, "JsRunScript result == 150 & callback fired");

    /* Script Serialization roundtrip + corrupt buffer callback */
    uint32_t ser_sz = 0;
    CHECK(p_JsSerializeScript(L"6 * 7", NULL, &ser_sz) == 0 && ser_sz >= 16, "JsSerializeScript size query");
    uint8_t *ser_buf = (uint8_t *)malloc(ser_sz);
    CHECK(p_JsSerializeScript(L"6 * 7", ser_buf, &ser_sz) == 0, "JsSerializeScript fill");
    JsValueRef sres2 = NULL;
    CHECK(p_JsRunSerializedScript(NULL, ser_buf, 2, L"ser.js", &sres2) == 0 &&
          p_JsNumberToInt(sres2, &iv) == 0 && iv == 42, "JsRunSerializedScript == 42");
    ser_buf[0] ^= 0xFF; /* corrupt magic */
    CHECK(p_JsRunSerializedScript(NULL, ser_buf, 2, L"bad.js", &sres2) == 0x10008u /* JsErrorBadSerializedScript */, "Corrupt serialized script rejected");
    CHECK(p_JsRunSerializedScriptWithCallback(test_ser_load_cb, NULL, ser_buf, 3, L"cb.js", &sres2) == 0 &&
          p_JsNumberToInt(sres2, &iv) == 0 && iv == 42 && g_ser_load_calls == 1, "SerializedScriptWithCallback fallback");
    free(ser_buf);

    /* Exceptions */
    JsValueRef ex_res = NULL;
    CHECK(p_JsRunScript(L"throw new Error('boom');", 4, L"err.js", &ex_res) == 0x30001u /* JsErrorScriptException */, "throw -> JsErrorScriptException");
    bool has_ex = false;
    JsValueRef ex_obj = NULL;
    CHECK(p_JsHasException(&has_ex) == 0 && has_ex, "JsHasException true");
    CHECK(p_JsGetAndClearException(&ex_obj) == 0 && ex_obj != NULL, "JsGetAndClearException");
    CHECK(p_JsHasException(&has_ex) == 0 && !has_ex, "JsHasException cleared");

    /* ArrayBuffer / TypedArray / DataView */
    JsValueRef ab = NULL, ta = NULL, dv_obj = NULL;
    uint8_t *ab_p = NULL, *ta_p = NULL, *dv_p = NULL;
    uint32_t ab_l = 0, ta_l = 0, dv_l = 0;
    JsTypedArrayType tat = 0; int esz = 0;
    CHECK(p_JsCreateArrayBuffer(16, &ab) == 0 && p_JsGetArrayBufferStorage(ab, &ab_p, &ab_l) == 0 && ab_l == 16, "ArrayBuffer");
    CHECK(p_JsCreateTypedArray(5 /* Int32 */, ab, 4, 3, &ta) == 0 &&
          p_JsGetTypedArrayStorage(ta, &ta_p, &ta_l, &tat, &esz) == 0 &&
          ta_p == ab_p + 4 && ta_l == 12 && tat == 5 && esz == 4, "TypedArray Int32 view");
    CHECK(p_JsCreateDataView(ab, 8, 8, &dv_obj) == 0 &&
          p_JsGetDataViewStorage(dv_obj, &dv_p, &dv_l) == 0 && dv_p == ab_p + 8 && dv_l == 8, "DataView");

    /* VARIANT roundtrip */
    VARIANT var;
    VariantInit(&var);
    CHECK(p_JsValueToVariant(v_str, &var) == 0 && var.vt == VT_BSTR && wcscmp(var.bstrVal, L"hello chakra") == 0, "JsValueToVariant BSTR");
    JsValueRef v_back = NULL;
    CHECK(p_JsVariantToValue(&var, &v_back) == 0 && p_JsStringToPointer(v_back, &sp, &slen) == 0 && slen == 12, "JsVariantToValue BSTR");
    VariantClear(&var);

    /* External object + GC callbacks + WinRT projection + HeapEnum + Diagnostics */
    int fin_magic = 0x1220, rt_tag = 0x777, obj_tag = 0x888;
    JsValueRef ext = NULL; void *ext_out = NULL;
    CHECK(p_JsCreateExternalObject(&fin_magic, test_finalize_cb, &ext) == 0 &&
          p_JsGetExternalData(ext, &ext_out) == 0 && ext_out == &fin_magic, "ExternalObject");
    CHECK(p_JsSetRuntimeBeforeCollectCallback(rt, &rt_tag, test_rt_before_collect) == 0 &&
          p_JsSetObjectBeforeCollectCallback(ext, &obj_tag, test_obj_before_collect) == 0 &&
          p_JsCollectGarbage(rt) == 0 && g_rt_gc_calls == 1 && g_obj_gc_calls == 1, "CollectGarbage callbacks");

    size_t mem_u = 0; uint32_t idle_tick = 0;
    CHECK(p_JsGetRuntimeMemoryUsage(rt, &mem_u) == 0 && mem_u > 0, "MemoryUsage > 0");
    CHECK(p_JsIdle(&idle_tick) == 0, "JsIdle");
    bool dis = false;
    CHECK(p_JsDisableRuntimeExecution(rt) == 0 && p_JsIsRuntimeExecutionDisabled(rt, &dis) == 0 && dis, "DisableRuntimeExecution");
    CHECK(p_JsEnableRuntimeExecution(rt) == 0 && p_JsIsRuntimeExecutionDisabled(rt, &dis) == 0 && !dis, "EnableRuntimeExecution");
    CHECK(p_JsProjectWinRTNamespace(L"Windows.Foundation") == 0, "JsProjectWinRTNamespace");

    IUnknown *he = NULL; bool is_he = false;
    CHECK(p_JsEnumerateHeap((void **)&he) == 0 && he != NULL &&
          p_JsIsEnumeratingHeap(&is_he) == 0 && is_he, "JsEnumerateHeap");
    he->lpVtbl->Release(he);
    CHECK(p_JsIsEnumeratingHeap(&is_he) == 0 && !is_he, "JsEnumerateHeap released");

    DWORD bg_cookie = 0;
    CHECK(p_JsQueueBackgroundParse(ctx, NULL, &bg_cookie) == 0 && bg_cookie != 0 &&
          p_JsDiscardBackgroundParse(bg_cookie, NULL) == 0, "BackgroundParse queue/discard");
    CHECK(p_JsInitializeJITServer(GetCurrentProcess(), NULL, NULL) == 0, "JsInitializeJITServer");
    uint32_t rt_cnt = 0;
    CHECK(p_DumpDiagInfo(&rt_cnt, 0) == S_OK && rt_cnt >= 1, "DumpDiagInfo");
    IUnknown *eng = NULL;
    CHECK(p_CreateChakraEngine(&IID_IUnknown, (void **)&eng) == S_OK && eng != NULL, "CreateChakraEngine");
    if (eng) eng->lpVtbl->Release(eng);

    /* Dispose runtime (must fire ExternalObject finalizer!) */
    CHECK(p_JsSetCurrentContext(NULL) == 0, "Clear current context");
    CHECK(p_JsDisposeRuntime(rt) == 0 && g_finalize_calls == 1, "JsDisposeRuntime fires finalizer");

    /* MemProtectHeap */
    HANDLE mph = NULL;
    CHECK(p_MemProtectHeapCreate(&mph, 0) == S_OK && mph != NULL, "MemProtectHeapCreate");
    void *mp1 = p_MemProtectHeapRootAlloc(mph, 64);
    CHECK(mp1 != NULL && p_MemProtectHeapIsValidObject(mph, mp1) && p_MemProtectHeapMemSize(mph, mp1) == 64, "MemProtectHeapRootAlloc");
    size_t mph_sz = 0;
    CHECK(p_MemProtectHeapReportHeapSize(mph, &mph_sz) && mph_sz == 64, "MemProtectHeapReportHeapSize");
    void *mp2 = p_MemProtectHeapRootRealloc(mph, mp1, 128);
    CHECK(mp2 != NULL && p_MemProtectHeapMemSize(mph, mp2) == 128, "MemProtectHeapRootRealloc");
    CHECK(p_MemProtectHeapUnrootAndZero(mph, mp2) && !p_MemProtectHeapIsValidObject(mph, mp2), "MemProtectHeapUnrootAndZero");
    CHECK(p_MemProtectHeapDestroy(mph), "MemProtectHeapDestroy");

    /* RecyclerNativeHeap */
    void *ro = p_RecyclerNativeHeapAllocLeafFinalized(NULL, 48, test_rnh_finalizer);
    CHECK(ro != NULL, "RecyclerNativeHeapAllocLeafFinalized");
    CHECK(p_RecyclerNativeHeapGetRealAddressFromInterior(NULL, (char *)ro + 20) == ro, "Recycler interior pointer");
    void *wr = p_RecyclerNativeHeapCreateWeakReference(NULL, ro);
    CHECK(wr != NULL && p_RecyclerNativeHeapGetStrongReference(wr) == ro &&
          !p_RecyclerNativeHeapHasWeakReferenceCleanupOccurred(wr), "Recycler weak ref alive");
    CHECK(p_RecyclerNativeHeapRootRelease(NULL, ro) && p_RecyclerNativeHeapCollectGarbageInThread(NULL), "Recycler GC");
    CHECK(g_rnh_fin_calls == 1 && p_RecyclerNativeHeapGetStrongReference(wr) == NULL &&
          p_RecyclerNativeHeapHasWeakReferenceCleanupOccurred(wr), "Recycler finalizer + weak cleanup");

    FreeLibrary(h);
}

/* ---- npptools.dll structs ---- */
#pragma pack(push, 1)
typedef struct {
    DWORD dwNumBlobs;
    void *hBlobs[1];
} TEST_BLOB_TABLE;

typedef struct {
    BYTE  PermanentAddr[6];
    BYTE  CurrentAddr[6];
    BYTE  OtherAddress[6];
    DWORD LinkSpeed;
    DWORD MacType;
    DWORD MaxFrameSize;
    DWORD Flags;
    DWORD TimestampScaleFactor;
    BYTE  NodeName[32];
    BOOL  PModeSupported;
    BYTE  Comment[32];
} TEST_NETWORKINFO;

typedef struct {
    DWORD Flags;
    BYTE  OffsetBasis;
    BYTE  Reserved[3];
    WORD  Offset;
    WORD  Length;
    BYTE  PatternToMatch[16];
} TEST_PATTERNMATCH;

typedef struct {
    BOOL            TriggerActive;
    BYTE            TriggerType;
    BYTE            TriggerAction;
    DWORD           TriggerFlags;
    TEST_PATTERNMATCH TriggerPatternMatch;
    DWORD           TriggerBufferSize;
    DWORD           Reserved;
    char            TriggerCommandLine[260];
} TEST_TRIGGER;
#pragma pack(pop)

static void test_npptools(void)
{
    HMODULE h = LoadLibraryA("npptools.dll");
    CHECK(h != NULL, "LoadLibraryA(npptools.dll)");
    if (!h) return;

    static const char *const kNppExports[] = {
        "ClearEventData", "CreateBlob", "CreateNPPInterface", "DestroyBlob", "DestroyNPPBlobTable",
        "DuplicateBlob", "FilterNPPBlob", "FindOneOf", "FindUnknownBlobCategories", "FindUnknownBlobTags",
        "GetBoolFromBlob", "GetClassIDFromBlob", "GetDwordFromBlob", "GetMacAddressFromBlob",
        "GetNPPAddressFilterFromBlob", "GetNPPBlobFromUI", "GetNPPBlobTable", "GetNPPEtypeSapFilter",
        "GetNPPMacTypeAsNumber", "GetNPPPatternFilterFromBlob", "GetNPPTriggerFromBlob",
        "GetNetworkInfoFromBlob", "GetStringFromBlob", "GetStringsFromBlob", "IsRemoteNPP", "LockBlob",
        "MarshalBlob", "MergeBlob", "NmAddUsedEntry", "NmHeapAllocate", "NmHeapFree", "NmHeapReallocate",
        "NmHeapSetMaxSize", "NmHeapSize", "NmRemoveUsedEntry", "RaiseNMEvent", "ReadBlobFromFile",
        "RegCreateBlobKey", "RegOpenBlobKey", "ReleaseEventSystem", "RemoveFromBlob",
        "SelectNPPBlobFromTable", "SendEvent", "SetBoolInBlob", "SetClassIDInBlob", "SetDwordInBlob",
        "SetMacAddressInBlob", "SetNPPAddressFilterInBlob", "SetNPPEtypeSapFilter",
        "SetNPPPatternFilterInBlob", "SetNPPTriggerInBlob", "SetNetworkInfoInBlob", "SetStringInBlob",
        "SubkeyExists", "UnMarshalBlob", "UnlockBlob", "WriteBlobToFile", "WriteCrackedBlobToFile",
        "recursiveDeleteKey", "setKeyAndValue"
    };
    int resolved = 0;
    for (size_t i = 0; i < sizeof(kNppExports) / sizeof(kNppExports[0]); i++) {
        if (GetProcAddress(h, kNppExports[i])) resolved++;
        else printf("MISSING npptools export: %s\n", kNppExports[i]);
    }
    CHECK(resolved == 60, "all 60 npptools.dll exports resolve");

    #define LOAD(ret, name, args) ret (WINAPI *p_##name) args = (ret (WINAPI *) args)GetProcAddress(h, #name)
    LOAD(DWORD, CreateBlob, (void **));
    LOAD(DWORD, DestroyBlob, (void *));
    LOAD(DWORD, DuplicateBlob, (void *, void **));
    LOAD(DWORD, LockBlob, (void *));
    LOAD(DWORD, UnlockBlob, (void *));
    LOAD(DWORD, MergeBlob, (void *, void *));
    LOAD(DWORD, RemoveFromBlob, (void *, const char *, const char *, const char *));
    LOAD(DWORD, SetStringInBlob, (void *, const char *, const char *, const char *, const char *));
    LOAD(DWORD, GetStringFromBlob, (void *, const char *, const char *, const char *, const char **));
    LOAD(DWORD, GetStringsFromBlob, (void *, const char *, const char *, const char *, WORD *, const char ***));
    LOAD(DWORD, SetBoolInBlob, (void *, const char *, const char *, const char *, BOOL));
    LOAD(DWORD, GetBoolFromBlob, (void *, const char *, const char *, const char *, BOOL *));
    LOAD(DWORD, SetDwordInBlob, (void *, const char *, const char *, const char *, DWORD));
    LOAD(DWORD, GetDwordFromBlob, (void *, const char *, const char *, const char *, DWORD *));
    LOAD(DWORD, SetMacAddressInBlob, (void *, const char *, const char *, const char *, const BYTE *));
    LOAD(DWORD, GetMacAddressFromBlob, (void *, const char *, const char *, const char *, BYTE *));
    LOAD(DWORD, SetClassIDInBlob, (void *, const char *, const char *, const char *, const GUID *));
    LOAD(DWORD, GetClassIDFromBlob, (void *, const char *, const char *, const char *, GUID *));
    LOAD(DWORD, SetNetworkInfoInBlob, (void *, const TEST_NETWORKINFO *));
    LOAD(DWORD, GetNetworkInfoFromBlob, (void *, TEST_NETWORKINFO *));
    LOAD(DWORD, GetNPPMacTypeAsNumber, (void *, DWORD *));
    LOAD(DWORD, SetNPPEtypeSapFilter, (void *, WORD, WORD, const BYTE *, const WORD *, DWORD, void *));
    LOAD(DWORD, GetNPPEtypeSapFilter, (void *, WORD *, WORD *, BYTE **, WORD **, DWORD *, void *));
    LOAD(DWORD, SetNPPTriggerInBlob, (void *, const TEST_TRIGGER *));
    LOAD(DWORD, GetNPPTriggerFromBlob, (void *, TEST_TRIGGER *, void *));
    LOAD(DWORD, MarshalBlob, (void *, DWORD *, BYTE **));
    LOAD(DWORD, UnMarshalBlob, (void **, DWORD, const BYTE *));
    LOAD(DWORD, WriteBlobToFile, (void *, const char *));
    LOAD(DWORD, ReadBlobFromFile, (void **, const char *));
    LOAD(DWORD, WriteCrackedBlobToFile, (void *, const char *));
    LOAD(DWORD, RegCreateBlobKey, (HKEY, const char *, void *));
    LOAD(DWORD, RegOpenBlobKey, (HKEY, const char *, void **));
    LOAD(DWORD, FindUnknownBlobCategories, (void *, const char *, const char *, void *));
    LOAD(DWORD, FindUnknownBlobTags, (void *, const char *, const char *, const char *, void *));
    LOAD(DWORD, FilterNPPBlob, (void *, void *));
    LOAD(BOOL,  IsRemoteNPP, (void *));
    LOAD(DWORD, GetNPPBlobTable, (void *, TEST_BLOB_TABLE **));
    LOAD(DWORD, DestroyNPPBlobTable, (TEST_BLOB_TABLE *));
    LOAD(DWORD, GetNPPBlobFromUI, (HWND, void *, void **));
    LOAD(DWORD, SelectNPPBlobFromTable, (HWND, TEST_BLOB_TABLE *, void **));
    LOAD(DWORD, CreateNPPInterface, (void *, const GUID *, void **));
    LOAD(void *, NmHeapAllocate, (DWORD));
    LOAD(BOOL,   NmHeapFree, (void *));
    LOAD(void *, NmHeapReallocate, (void *, DWORD));
    LOAD(DWORD,  NmHeapSize, (void *));
    LOAD(DWORD,  NmHeapSetMaxSize, (DWORD));
    LOAD(BOOL,   NmAddUsedEntry, (void *));
    LOAD(BOOL,   NmRemoveUsedEntry, (void *));
    LOAD(BOOL,   SendEvent, (void *));
    LOAD(void,   ClearEventData, (void *));
    LOAD(void,   ReleaseEventSystem, (void));
    LOAD(const char *, FindOneOf, (const char *, const char *));
    LOAD(BOOL,   SubkeyExists, (HKEY, const char *));
    LOAD(LONG,   recursiveDeleteKey, (HKEY, const char *));
    LOAD(BOOL,   setKeyAndValue, (const char *, const char *, const char *));
    BOOL (__cdecl *p_RaiseNMEvent)(HMODULE, WORD, DWORD, WORD, const char **, void *, DWORD) =
        (BOOL (__cdecl *)(HMODULE, WORD, DWORD, WORD, const char **, void *, DWORD))GetProcAddress(h, "RaiseNMEvent");
    #undef LOAD

    /* Hierarchical blob store + typed roundtrips */
    void *b = NULL;
    CHECK(p_CreateBlob(&b) == 0 && b != NULL, "CreateBlob");
    CHECK(p_UnlockBlob(b) == 23u /* NMERR_NOT_LOCKED */, "UnlockBlob when unlocked -> NMERR_NOT_LOCKED");
    CHECK(p_LockBlob(b) == 0 && p_UnlockBlob(b) == 0, "LockBlob/UnlockBlob");

    const char *sval = NULL;
    CHECK(p_SetStringInBlob(b, "NPP", "Config", "Name", "eth0") == 0, "SetStringInBlob");
    CHECK(p_GetStringFromBlob(b, "npp", "config", "name", &sval) == 0 && sval && strcmp(sval, "eth0") == 0, "GetStringFromBlob case-insensitive");
    WORD scnt = 0; const char **sarr = NULL;
    CHECK(p_GetStringsFromBlob(b, "NPP", "Config", "Name", &scnt, &sarr) == 0 && scnt == 1 && strcmp(sarr[0], "eth0") == 0, "GetStringsFromBlob");

    BOOL bv = FALSE;
    CHECK(p_SetBoolInBlob(b, "NPP", "Config", "Promisc", TRUE) == 0 &&
          p_GetBoolFromBlob(b, "NPP", "Config", "Promisc", &bv) == 0 && bv == TRUE, "Set/GetBoolInBlob");

    DWORD dw = 0;
    CHECK(p_SetDwordInBlob(b, "NPP", "Config", "BufferSize", 65536) == 0 &&
          p_GetDwordFromBlob(b, "NPP", "Config", "BufferSize", &dw) == 0 && dw == 65536, "Set/GetDwordInBlob");

    const BYTE mac_in[6] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x12, 0x20 };
    BYTE mac_out[6] = {0};
    CHECK(p_SetMacAddressInBlob(b, "NPP", "Config", "Mac", mac_in) == 0 &&
          p_GetMacAddressFromBlob(b, "NPP", "Config", "Mac", mac_out) == 0 && memcmp(mac_in, mac_out, 6) == 0, "Set/GetMacAddressInBlob");

    GUID g_in = { 0x12345678, 0x1234, 0x5678, { 0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44 } };
    GUID g_out = {0};
    CHECK(p_SetClassIDInBlob(b, "NPP", "Config", "CLSID", &g_in) == 0 &&
          p_GetClassIDFromBlob(b, "NPP", "Config", "CLSID", &g_out) == 0 && memcmp(&g_in, &g_out, sizeof(GUID)) == 0, "Set/GetClassIDInBlob");

    /* NetworkInfo, MacType, EtypeSap, Trigger */
    TEST_NETWORKINFO ni_in = {0}, ni_out = {0};
    memcpy(ni_in.CurrentAddr, mac_in, 6);
    ni_in.LinkSpeed = 1000000000u;
    ni_in.MacType = 1u; /* Ethernet */
    ni_in.Flags = 0x4u; /* Remote NAL */
    CHECK(p_SetNetworkInfoInBlob(b, &ni_in) == 0 && p_GetNetworkInfoFromBlob(b, &ni_out) == 0 &&
          ni_out.LinkSpeed == 1000000000u && memcmp(ni_out.CurrentAddr, mac_in, 6) == 0, "Set/GetNetworkInfoInBlob");
    DWORD mac_type = 0;
    CHECK(p_GetNPPMacTypeAsNumber(b, &mac_type) == 0 && mac_type == 1u, "GetNPPMacTypeAsNumber");
    CHECK(p_IsRemoteNPP(b) == TRUE, "IsRemoteNPP true when REMOTE_NAL flag set");

    BYTE saps[2] = { 0xAA, 0xBB }; WORD etypes[2] = { 0x0800, 0x86DD };
    WORD osaps = 0, oetypes = 0; BYTE *osap_p = NULL; WORD *oet_p = NULL; DWORD oflags = 0;
    CHECK(p_SetNPPEtypeSapFilter(b, 2, 2, saps, etypes, 0x3, NULL) == 0 &&
          p_GetNPPEtypeSapFilter(b, &osaps, &oetypes, &osap_p, &oet_p, &oflags, NULL) == 0 &&
          osaps == 2 && oetypes == 2 && osap_p[1] == 0xBB && oet_p[1] == 0x86DD && oflags == 0x3, "EtypeSapFilter roundtrip");

    TEST_TRIGGER tr_in = {0}, tr_out = {0};
    tr_in.TriggerActive = TRUE; tr_in.TriggerType = 2; tr_in.TriggerBufferSize = 4096;
    CHECK(p_SetNPPTriggerInBlob(b, &tr_in) == 0 && p_GetNPPTriggerFromBlob(b, &tr_out, NULL) == 0 &&
          tr_out.TriggerActive && tr_out.TriggerBufferSize == 4096, "Trigger roundtrip");

    /* Duplicate, Merge, Remove, Marshal/UnMarshal, File, Registry */
    void *b2 = NULL;
    CHECK(p_DuplicateBlob(b, &b2) == 0 && b2 != NULL, "DuplicateBlob");
    CHECK(p_SetStringInBlob(b2, "NPP", "Extra", "Key", "Val") == 0 && p_MergeBlob(b, b2) == 0, "MergeBlob");
    CHECK(p_GetStringFromBlob(b, "NPP", "Extra", "Key", &sval) == 0 && strcmp(sval, "Val") == 0, "Merged entry visible");
    CHECK(p_FindUnknownBlobCategories(b, "NPP", "Config", NULL) == 1008u /* NMERR_UNKNOWN_CATEGORY */, "FindUnknownBlobCategories");
    CHECK(p_FindUnknownBlobTags(b, "NPP", "Extra", "Other", NULL) == 1009u /* NMERR_UNKNOWN_TAG */, "FindUnknownBlobTags");
    CHECK(p_RemoveFromBlob(b, "NPP", "Extra", "Key") == 0 &&
          p_GetStringFromBlob(b, "NPP", "Extra", "Key", &sval) == 1004u, "RemoveFromBlob");

    DWORD msz = 0; BYTE *mbuf = NULL; void *b3 = NULL;
    CHECK(p_MarshalBlob(b, &msz, &mbuf) == 0 && msz > 16 && mbuf != NULL, "MarshalBlob");
    CHECK(p_UnMarshalBlob(&b3, msz, mbuf) == 0 && b3 != NULL &&
          p_GetDwordFromBlob(b3, "NPP", "Config", "BufferSize", &dw) == 0 && dw == 65536, "UnMarshalBlob roundtrip");
    mbuf[0] ^= 0xFF;
    void *bad_b = NULL;
    CHECK(p_UnMarshalBlob(&bad_b, msz, mbuf) != 0 && bad_b == NULL, "UnMarshalBlob rejects corrupt buffer");
    p_DestroyBlob(b3);

    char tmp_dir[MAX_PATH] = {0}, f1[MAX_PATH], f2[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp_dir);
    snprintf(f1, sizeof(f1), "%sw1220_blob.bin", tmp_dir);
    snprintf(f2, sizeof(f2), "%sw1220_blob.txt", tmp_dir);
    void *bf = NULL;
    CHECK(p_WriteBlobToFile(b, f1) == 0 && p_ReadBlobFromFile(&bf, f1) == 0 && bf != NULL &&
          p_GetStringFromBlob(bf, "NPP", "Config", "Name", &sval) == 0 && strcmp(sval, "eth0") == 0, "Write/ReadBlobFromFile");
    CHECK(p_WriteCrackedBlobToFile(b, f2) == 0, "WriteCrackedBlobToFile");
    DeleteFileA(f1); DeleteFileA(f2);
    p_DestroyBlob(bf);

    /* Registry blob + helpers */
    void *br = NULL;
    CHECK(p_RegCreateBlobKey(HKEY_CURRENT_USER, "Software\\TitaniaW1220Blob", b) == 0 &&
          p_SubkeyExists(HKEY_CURRENT_USER, "Software\\TitaniaW1220Blob") == TRUE &&
          p_RegOpenBlobKey(HKEY_CURRENT_USER, "Software\\TitaniaW1220Blob", &br) == 0 && br != NULL &&
          p_GetDwordFromBlob(br, "NPP", "Config", "BufferSize", &dw) == 0 && dw == 65536, "RegCreate/OpenBlobKey + SubkeyExists");
    p_DestroyBlob(br);
    CHECK(p_recursiveDeleteKey(HKEY_CURRENT_USER, "Software\\TitaniaW1220Blob") == 0 &&
          p_SubkeyExists(HKEY_CURRENT_USER, "Software\\TitaniaW1220Blob") == FALSE, "recursiveDeleteKey");
    CHECK(p_setKeyAndValue("TitaniaW1220Key", "Sub", "Hello") == TRUE &&
          p_SubkeyExists(HKEY_CLASSES_ROOT, "TitaniaW1220Key\\Sub") == TRUE, "setKeyAndValue");
    p_recursiveDeleteKey(HKEY_CLASSES_ROOT, "TitaniaW1220Key");

    /* NPP Blob Table + Filter + UI + COM Interface */
    TEST_BLOB_TABLE *tbl = NULL;
    CHECK(p_GetNPPBlobTable(NULL, &tbl) == 0 && tbl != NULL && tbl->dwNumBlobs >= 1, "GetNPPBlobTable");
    void *sel = NULL, *ui_b = NULL;
    CHECK(p_SelectNPPBlobFromTable(NULL, tbl, &sel) == 0 && sel != NULL, "SelectNPPBlobFromTable");
    CHECK(p_FilterNPPBlob(sel, NULL) == 0, "FilterNPPBlob");
    CHECK(p_GetNPPBlobFromUI(NULL, NULL, &ui_b) == 0 && ui_b != NULL, "GetNPPBlobFromUI");
    IUnknown *npp_if = NULL;
    CHECK(p_CreateNPPInterface(sel, &IID_IUnknown, (void **)&npp_if) == 0 && npp_if != NULL, "CreateNPPInterface");
    if (npp_if) npp_if->lpVtbl->Release(npp_if);
    p_DestroyBlob(sel);
    p_DestroyBlob(ui_b);
    CHECK(p_DestroyNPPBlobTable(tbl) == 0, "DestroyNPPBlobTable");

    /* NmHeap + UsedEntry */
    DWORD old_max = p_NmHeapSetMaxSize(4096);
    void *hp = p_NmHeapAllocate(128);
    CHECK(hp != NULL && p_NmHeapSize(hp) == 128, "NmHeapAllocate/Size");
    CHECK(p_NmHeapAllocate(8192) == NULL, "NmHeapAllocate enforces max size");
    hp = p_NmHeapReallocate(hp, 256);
    CHECK(hp != NULL && p_NmHeapSize(hp) == 256, "NmHeapReallocate");
    CHECK(p_NmAddUsedEntry(hp) && !p_NmAddUsedEntry(hp) && p_NmRemoveUsedEntry(hp), "NmAdd/RemoveUsedEntry");
    CHECK(p_NmHeapFree(hp), "NmHeapFree");
    p_NmHeapSetMaxSize(old_max);

    /* Events + FindOneOf */
    const char *ins[1] = { "packet-ok" };
    DWORD ev_id = 0x55;
    CHECK(p_RaiseNMEvent(h, 1, 100, 1, ins, &ev_id, sizeof(ev_id)) == TRUE, "RaiseNMEvent (__cdecl)");
    CHECK(p_SendEvent(&ev_id) == TRUE, "SendEvent");
    p_ClearEventData(&ev_id);
    CHECK(ev_id == 0, "ClearEventData");
    p_ReleaseEventSystem();
    const char *fo = p_FindOneOf("abcdef", "xd");
    CHECK(fo != NULL && *fo == 'd', "FindOneOf");

    p_DestroyBlob(b2);
    p_DestroyBlob(b);
    FreeLibrary(h);
}

int main(void)
{
    test_chakra();
    test_npptools();
    printf("wave_1220: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("WAVE_1220 OK\n");
        return 0;
    }
    return 1;
}
