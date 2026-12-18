/*
 * sweep107_oracle.c - Wave #24 Sweep Pack 107:
 *                     Newly Implemented P3 DLLs (Batch 1 + Batch 3)
 *                     (5 domains x 200 steps = 1,000 stateful Win11 26100 probes)
 *
 * Five stateful domains (200 x 5 = 1,000 steps), headless, offline, deterministic:
 *   1. fuzz.s107_chakra      (200 steps): chakra.dll JSRT runtime/context/value/object/array/
 *                                         typed-array/script/error/serialization/export surface.
 *   2. fuzz.s107_npptools    (200 steps): npptools.dll NPP Blob create/destroy/typed props/
 *                                         filters/marshal/unmarshal/file/NmHeap/invalid-arg.
 *   3. fuzz.s107_wdscore     (200 steps): wdscore.dll setup log, partial msg, CurrentIP,
 *                                         tasks, data/collections/pack, blackboards, seq alloc.
 *   4. fuzz.s107_regapi      (200 steps): regapi.dll read-only server/version/policy/WinStation/
 *                                         UserConfig/DefaultUserConfig/utility cmd/invalid-arg.
 *   5. fuzz.s107_fe_drm_bcp  (200 steps): feclient.dll (EFS/EDP read-only/invalid-arg) +
 *                                         drmclien.dll (missing/valid checks) +
 *                                         odbcbcp.dll (dbprtype + bcp_* NULL-HDBC semantics).
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress).
 * Compiles cleanly with MSVC (/O2 /std:c11) and MinGW-w64 (x64 & x86, -O2 -Wall -Wextra -Werror).
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#if defined(_MSC_VER) && defined(_M_IX86)
#pragma optimize("y", off)
#endif

#ifdef _MSC_VER
#define SW_NOINLINE __declspec(noinline)
#else
#define SW_NOINLINE __attribute__((noinline))
#endif

static uint64_t g_rng = 1;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static void step_seed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
    (void)rng_next();
    (void)rng_next();
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static int step_catch(DWORD c)
{
    if (c == EXCEPTION_STACK_OVERFLOW || c == EXCEPTION_BREAKPOINT ||
        c == EXCEPTION_SINGLE_STEP || c == EXCEPTION_GUARD_PAGE)
        return 0;
    if ((c & 0xE0000000u) == 0xC0000000u) return 1;
    if ((c & 0xF0000000u) == 0x80000000u) return 1;
    if (c >= 1u && c <= 0xFFFFu) return 1;
    return 0;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#define GUARD_TRY __try { for (int gonce_ = 1; gonce_; gonce_ = 0) {
#define GUARD_END } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static DWORD g_main_tid;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c) || GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#define GUARD_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int gonce_ = 1; gonce_; gonce_ = 0) {
#define GUARD_END } g_step_armed = 0; }
#endif

#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)
#define LOAD_AS(mod, name, var) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), (name)) : NULL; \
                                     memcpy(&(var), &fp_, sizeof(fp_)); } while (0)
#define H(x) ((unsigned long)(x))

static const GUID G_BOGUS = { 0xDEADBEEF, 0x4242, 0x1070, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };
static const GUID G_IID_IClassFactory = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

static WCHAR   g_tmp[MAX_PATH];
static WCHAR   g_scratch[MAX_PATH];
static char    g_scratch_a[MAX_PATH];
static WCHAR   g_temp_file[MAX_PATH];
static HMODULE g_ole32;
static HMODULE g_oleaut32;

static HRESULT (WINAPI *p_CoInitializeEx)(LPVOID, DWORD);
static void    (WINAPI *p_CoUninitialize)(void);
static void    (WINAPI *p_VariantInit)(VARIANTARG *);
static HRESULT (WINAPI *p_VariantClear)(VARIANTARG *);
static BSTR    (WINAPI *p_SysAllocString)(const OLECHAR *);
static void    (WINAPI *p_SysFreeString)(BSTR);

static unsigned long probe_exports_mask(HMODULE m, const char *const *names, int count)
{
    unsigned long mask = 0;
    int i;
    if (!m) return 0;
    for (i = 0; i < count && i < 31; i++) {
        if (GetProcAddress(m, names[i]) != NULL) mask |= (1UL << i);
    }
    return mask;
}

static void delete_dir_files(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE hf;
    if (!dir || !dir[0]) return;
    _snwprintf(pat, MAX_PATH, L"%s*", dir);
    pat[MAX_PATH - 1] = 0;
    hf = FindFirstFileW(pat, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0) {
                WCHAR full[MAX_PATH];
                _snwprintf(full, MAX_PATH, L"%s%s", dir, fd.cFileName);
                full[MAX_PATH - 1] = 0;
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) RemoveDirectoryW(full);
                else DeleteFileW(full);
            }
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    RemoveDirectoryW(dir);
}

static void common_init(void)
{
    DWORD n = GetTempPathW(MAX_PATH, g_tmp);
    if (!n || n >= MAX_PATH - 64) {
        g_tmp[0] = 0;
        g_scratch[0] = 0;
        g_scratch_a[0] = 0;
        g_temp_file[0] = 0;
    } else {
        HANDLE hf;
        if (g_tmp[n - 1] != L'\\') { g_tmp[n] = L'\\'; g_tmp[n + 1] = 0; }
        _snwprintf(g_scratch, MAX_PATH, L"%ssw107_%lu\\", g_tmp, (unsigned long)GetCurrentProcessId());
        g_scratch[MAX_PATH - 1] = 0;
        CreateDirectoryW(g_scratch, NULL);
        WideCharToMultiByte(CP_ACP, 0, g_scratch, -1, g_scratch_a, MAX_PATH, NULL, NULL);
        _snwprintf(g_temp_file, MAX_PATH, L"%sprobe.dat", g_scratch);
        g_temp_file[MAX_PATH - 1] = 0;
        hf = CreateFileW(g_temp_file, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, "SW107_DATA", 10, &wr, NULL);
            CloseHandle(hf);
        }
    }

    g_ole32    = LoadLibraryA("ole32.dll");
    g_oleaut32 = LoadLibraryA("oleaut32.dll");
    LOAD(g_ole32,    CoInitializeEx);
    LOAD(g_ole32,    CoUninitialize);
    LOAD(g_oleaut32, VariantInit);
    LOAD(g_oleaut32, VariantClear);
    LOAD(g_oleaut32, SysAllocString);
    LOAD(g_oleaut32, SysFreeString);
    if (p_CoInitializeEx) p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
}

static void common_cleanup(void)
{
    if (g_temp_file[0]) DeleteFileW(g_temp_file);
    if (g_scratch[0]) delete_dir_files(g_scratch);
    if (p_CoUninitialize) p_CoUninitialize();
}

typedef void (*SW_STEPFN)(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap);

static void run_domain(const char *dom, uint64_t seed, uint32_t nops, int ok, const char *stage, SW_STEPFN fn)
{
    volatile int step;
    for (step = 0; step < 200; step++) {
        char k[64], v[360];
        snprintf(k, sizeof(k), "fuzz.%s.%03d", dom, step);
        step_seed(seed, step);
        {
            volatile uint32_t op = rng_u32(nops), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
            STEP_TRY
            if (!ok) { emit(k, stage, "0", "-"); continue; }
            v[0] = 0;
            fn(op, a, b, c, d, v, sizeof(v));
            emit(k, v, "0", "-");
            STEP_END(k)
        }
    }
}

/* ============================================================================
 * DOMAIN 1: fuzz.s107_chakra (200 steps) - chakra.dll JSRT engine
 * ============================================================================ */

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

static HMODULE g_chakra;
static JsRuntimeHandle g_js_rt;
static JsContextRef g_js_ctx;

static JsErrorCode (WINAPI *p_JsCreateRuntime)(uint32_t, void *, JsRuntimeHandle *);
static JsErrorCode (WINAPI *p_JsDisposeRuntime)(JsRuntimeHandle);
static JsErrorCode (WINAPI *p_JsCreateContext)(JsRuntimeHandle, JsContextRef *);
static JsErrorCode (WINAPI *p_JsSetCurrentContext)(JsContextRef);
static JsErrorCode (WINAPI *p_JsGetCurrentContext)(JsContextRef *);
static JsErrorCode (WINAPI *p_JsGetRuntime)(JsContextRef, JsRuntimeHandle *);
static JsErrorCode (WINAPI *p_JsSetContextData)(JsContextRef, void *);
static JsErrorCode (WINAPI *p_JsGetContextData)(JsContextRef, void **);
static JsErrorCode (WINAPI *p_JsAddRef)(JsRef, uint32_t *);
static JsErrorCode (WINAPI *p_JsRelease)(JsRef, uint32_t *);
static JsErrorCode (WINAPI *p_JsGetUndefinedValue)(JsValueRef *);
static JsErrorCode (WINAPI *p_JsGetNullValue)(JsValueRef *);
static JsErrorCode (WINAPI *p_JsGetTrueValue)(JsValueRef *);
static JsErrorCode (WINAPI *p_JsGetFalseValue)(JsValueRef *);
static JsErrorCode (WINAPI *p_JsBoolToBoolean)(bool, JsValueRef *);
static JsErrorCode (WINAPI *p_JsBooleanToBool)(JsValueRef, bool *);
static JsErrorCode (WINAPI *p_JsIntToNumber)(int, JsValueRef *);
static JsErrorCode (WINAPI *p_JsDoubleToNumber)(double, JsValueRef *);
static JsErrorCode (WINAPI *p_JsNumberToInt)(JsValueRef, int *);
static JsErrorCode (WINAPI *p_JsNumberToDouble)(JsValueRef, double *);
static JsErrorCode (WINAPI *p_JsPointerToString)(const WCHAR *, size_t, JsValueRef *);
static JsErrorCode (WINAPI *p_JsStringToPointer)(JsValueRef, const WCHAR **, size_t *);
static JsErrorCode (WINAPI *p_JsGetStringLength)(JsValueRef, int *);
static JsErrorCode (WINAPI *p_JsGetValueType)(JsValueRef, JsValueType *);
static JsErrorCode (WINAPI *p_JsEquals)(JsValueRef, JsValueRef, bool *);
static JsErrorCode (WINAPI *p_JsStrictEquals)(JsValueRef, JsValueRef, bool *);
static JsErrorCode (WINAPI *p_JsConvertValueToBoolean)(JsValueRef, JsValueRef *);
static JsErrorCode (WINAPI *p_JsConvertValueToNumber)(JsValueRef, JsValueRef *);
static JsErrorCode (WINAPI *p_JsConvertValueToString)(JsValueRef, JsValueRef *);
static JsErrorCode (WINAPI *p_JsConvertValueToObject)(JsValueRef, JsValueRef *);
static JsErrorCode (WINAPI *p_JsCreateObject)(JsValueRef *);
static JsErrorCode (WINAPI *p_JsCreateArray)(uint32_t, JsValueRef *);
static JsErrorCode (WINAPI *p_JsCreateSymbol)(JsValueRef, JsValueRef *);
static JsErrorCode (WINAPI *p_JsGetPropertyIdFromName)(const WCHAR *, JsPropertyIdRef *);
static JsErrorCode (WINAPI *p_JsGetPropertyNameFromId)(JsPropertyIdRef, const WCHAR **);
static JsErrorCode (WINAPI *p_JsGetPropertyIdFromSymbol)(JsValueRef, JsPropertyIdRef *);
static JsErrorCode (WINAPI *p_JsGetPropertyIdType)(JsPropertyIdRef, JsPropertyIdType *);
static JsErrorCode (WINAPI *p_JsGetSymbolFromPropertyId)(JsPropertyIdRef, JsValueRef *);
static JsErrorCode (WINAPI *p_JsSetProperty)(JsValueRef, JsPropertyIdRef, JsValueRef, bool);
static JsErrorCode (WINAPI *p_JsGetProperty)(JsValueRef, JsPropertyIdRef, JsValueRef *);
static JsErrorCode (WINAPI *p_JsHasProperty)(JsValueRef, JsPropertyIdRef, bool *);
static JsErrorCode (WINAPI *p_JsDeleteProperty)(JsValueRef, JsPropertyIdRef, bool, JsValueRef *);
static JsErrorCode (WINAPI *p_JsGetOwnPropertyNames)(JsValueRef, JsValueRef *);
static JsErrorCode (WINAPI *p_JsGetPrototype)(JsValueRef, JsValueRef *);
static JsErrorCode (WINAPI *p_JsSetPrototype)(JsValueRef, JsValueRef);
static JsErrorCode (WINAPI *p_JsPreventExtension)(JsValueRef);
static JsErrorCode (WINAPI *p_JsGetExtensionAllowed)(JsValueRef, bool *);
static JsErrorCode (WINAPI *p_JsSetIndexedProperty)(JsValueRef, JsValueRef, JsValueRef);
static JsErrorCode (WINAPI *p_JsGetIndexedProperty)(JsValueRef, JsValueRef, JsValueRef *);
static JsErrorCode (WINAPI *p_JsHasIndexedProperty)(JsValueRef, JsValueRef, bool *);
static JsErrorCode (WINAPI *p_JsDeleteIndexedProperty)(JsValueRef, JsValueRef);
static JsErrorCode (WINAPI *p_JsCreateArrayBuffer)(uint32_t, JsValueRef *);
static JsErrorCode (WINAPI *p_JsGetArrayBufferStorage)(JsValueRef, uint8_t **, uint32_t *);
static JsErrorCode (WINAPI *p_JsCreateTypedArray)(JsTypedArrayType, JsValueRef, uint32_t, uint32_t, JsValueRef *);
static JsErrorCode (WINAPI *p_JsGetTypedArrayStorage)(JsValueRef, uint8_t **, uint32_t *, JsTypedArrayType *, int *);
static JsErrorCode (WINAPI *p_JsGetTypedArrayInfo)(JsValueRef, JsTypedArrayType *, JsValueRef *, uint32_t *, uint32_t *);
static JsErrorCode (WINAPI *p_JsCreateDataView)(JsValueRef, uint32_t, uint32_t, JsValueRef *);
static JsErrorCode (WINAPI *p_JsGetDataViewStorage)(JsValueRef, uint8_t **, uint32_t *);
static JsErrorCode (WINAPI *p_JsCreateError)(JsValueRef, JsValueRef *);
static JsErrorCode (WINAPI *p_JsCreateTypeError)(JsValueRef, JsValueRef *);
static JsErrorCode (WINAPI *p_JsCreateRangeError)(JsValueRef, JsValueRef *);
static JsErrorCode (WINAPI *p_JsCreateReferenceError)(JsValueRef, JsValueRef *);
static JsErrorCode (WINAPI *p_JsCreateSyntaxError)(JsValueRef, JsValueRef *);
static JsErrorCode (WINAPI *p_JsCreateURIError)(JsValueRef, JsValueRef *);
static JsErrorCode (WINAPI *p_JsHasException)(bool *);
static JsErrorCode (WINAPI *p_JsGetAndClearException)(JsValueRef *);
static JsErrorCode (WINAPI *p_JsSetException)(JsValueRef);
static JsErrorCode (WINAPI *p_JsRunScript)(const WCHAR *, JsSourceContext, const WCHAR *, JsValueRef *);
static JsErrorCode (WINAPI *p_JsParseScript)(const WCHAR *, JsSourceContext, const WCHAR *, JsValueRef *);
static JsErrorCode (WINAPI *p_JsSerializeScript)(const WCHAR *, uint8_t *, uint32_t *);
static JsErrorCode (WINAPI *p_JsRunSerializedScript)(const WCHAR *, uint8_t *, JsSourceContext, const WCHAR *, JsValueRef *);
static JsErrorCode (WINAPI *p_JsCreateFunction)(JsNativeFunction, void *, JsValueRef *);
static JsErrorCode (WINAPI *p_JsCreateNamedFunction)(JsValueRef, JsNativeFunction, void *, JsValueRef *);
static JsErrorCode (WINAPI *p_JsCallFunction)(JsValueRef, JsValueRef *, uint16_t, JsValueRef *);
static JsErrorCode (WINAPI *p_JsConstructObject)(JsValueRef, JsValueRef *, uint16_t, JsValueRef *);
static JsErrorCode (WINAPI *p_JsGetGlobalObject)(JsValueRef *);
static JsErrorCode (WINAPI *p_JsCreateExternalObject)(void *, JsFinalizeCallback, JsValueRef *);
static JsErrorCode (WINAPI *p_JsGetExternalData)(JsValueRef, void **);
static JsErrorCode (WINAPI *p_JsSetExternalData)(JsValueRef, void *);
static JsErrorCode (WINAPI *p_JsHasExternalData)(JsValueRef, bool *);
static JsErrorCode (WINAPI *p_JsValueToVariant)(JsValueRef, VARIANT *);
static JsErrorCode (WINAPI *p_JsVariantToValue)(VARIANT *, JsValueRef *);
static JsErrorCode (WINAPI *p_JsCollectGarbage)(JsRuntimeHandle);
static JsErrorCode (WINAPI *p_JsGetRuntimeMemoryUsage)(JsRuntimeHandle, size_t *);
static JsErrorCode (WINAPI *p_JsGetRuntimeMemoryLimit)(JsRuntimeHandle, size_t *);
static JsErrorCode (WINAPI *p_JsSetRuntimeMemoryLimit)(JsRuntimeHandle, size_t);
static JsErrorCode (WINAPI *p_JsDisableRuntimeExecution)(JsRuntimeHandle);
static JsErrorCode (WINAPI *p_JsEnableRuntimeExecution)(JsRuntimeHandle);
static JsErrorCode (WINAPI *p_JsIsRuntimeExecutionDisabled)(JsRuntimeHandle, bool *);
static JsErrorCode (WINAPI *p_JsIdle)(uint32_t *);
static HRESULT     (WINAPI *p_chakra_DCO)(const GUID *, const GUID *, void **);
static HRESULT     (WINAPI *p_chakra_DCU)(void);

static int g_js_cb_hits;

static JsValueRef CALLBACK s107_js_add_cb(JsValueRef callee, bool is_ctor, JsValueRef *args, uint16_t argc, void *state)
{
    int x = 0, y = 0, bias = state ? *(int *)state : 0;
    JsValueRef res = NULL;
    (void)callee; (void)is_ctor;
    g_js_cb_hits++;
    if (argc >= 2 && p_JsNumberToInt) p_JsNumberToInt(args[1], &x);
    if (argc >= 3 && p_JsNumberToInt) p_JsNumberToInt(args[2], &y);
    if (p_JsIntToNumber) p_JsIntToNumber(x + y + bias, &res);
    return res;
}

static void js_clear_exc(void)
{
    bool has = false;
    JsValueRef ex = NULL;
    if (p_JsHasException && p_JsHasException(&has) == 0 && has && p_JsGetAndClearException)
        p_JsGetAndClearException(&ex);
}

static void d1_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)c; (void)d;
    if (g_js_ctx && p_JsSetCurrentContext) {
        p_JsSetCurrentContext(g_js_ctx);
        js_clear_exc();
    }
    switch (op) {
    case 0: { /* Runtime & Context lifecycle + invalid arg error codes */
        JsRuntimeHandle rt = NULL, rt_out = NULL;
        JsContextRef ctx = NULL, cur = NULL;
        JsErrorCode e_null = p_JsCreateRuntime ? p_JsCreateRuntime(0, NULL, NULL) : 0xFFFFu;
        JsErrorCode e_ctx_null = p_JsCreateContext ? p_JsCreateContext(NULL, &ctx) : 0xFFFFu;
        JsErrorCode e_rt = p_JsCreateRuntime ? p_JsCreateRuntime(1 /* DisableBackgroundWork */, NULL, &rt) : 0xFFFFu;
        JsErrorCode e_ctx = (e_rt == 0 && p_JsCreateContext) ? p_JsCreateContext(rt, &ctx) : 0xFFFFu;
        JsErrorCode e_set = (e_ctx == 0 && p_JsSetCurrentContext) ? p_JsSetCurrentContext(ctx) : 0xFFFFu;
        JsErrorCode e_get = (e_set == 0 && p_JsGetCurrentContext) ? p_JsGetCurrentContext(&cur) : 0xFFFFu;
        JsErrorCode e_grt = (e_set == 0 && p_JsGetRuntime) ? p_JsGetRuntime(ctx, &rt_out) : 0xFFFFu;
        JsErrorCode e_inuse = (e_set == 0 && p_JsDisposeRuntime) ? p_JsDisposeRuntime(rt) : 0xFFFFu;
        int tag = (int)(a & 0xFFu);
        void *dout = NULL;
        JsErrorCode e_sd = (e_set == 0 && p_JsSetContextData) ? p_JsSetContextData(ctx, &tag) : 0xFFFFu;
        JsErrorCode e_gd = (e_sd == 0 && p_JsGetContextData) ? p_JsGetContextData(ctx, &dout) : 0xFFFFu;
        if (p_JsSetCurrentContext) p_JsSetCurrentContext(NULL);
        JsErrorCode e_disp = (rt && p_JsDisposeRuntime) ? p_JsDisposeRuntime(rt) : 0xFFFFu;
        if (g_js_ctx && p_JsSetCurrentContext) p_JsSetCurrentContext(g_js_ctx);
        snprintf(out, cap, "jsrt:%lX:%lX:%lX:%lX:%lX:%d:%lX:%d:%lX:%lX:%d:%lX",
                 H(e_null), H(e_ctx_null), H(e_rt), H(e_ctx), H(e_get), cur == ctx, H(e_grt), rt_out == rt,
                 H(e_inuse), H(e_gd), dout == &tag, H(e_disp));
        return;
    }
    case 1: { /* Primitives, numbers, booleans, types, equality */
        JsValueRef vu = NULL, vn = NULL, vt = NULL, vf = NULL, vi = NULL, vd = NULL, vb = NULL;
        JsErrorCode e1 = p_JsGetUndefinedValue ? p_JsGetUndefinedValue(&vu) : 0xFFFFu;
        JsErrorCode e2 = p_JsGetNullValue ? p_JsGetNullValue(&vn) : 0xFFFFu;
        JsErrorCode e3 = p_JsGetTrueValue ? p_JsGetTrueValue(&vt) : 0xFFFFu;
        JsErrorCode e4 = p_JsGetFalseValue ? p_JsGetFalseValue(&vf) : 0xFFFFu;
        int iv_in = (int)(a % 10000u) - 5000, iv_out = 0;
        double dv_out = 0.0;
        bool bv_out = false, eq1 = false, seq1 = true;
        JsValueType tu = 99, tn = 99, ti = 99, tb = 99;
        JsErrorCode e5 = p_JsIntToNumber ? p_JsIntToNumber(iv_in, &vi) : 0xFFFFu;
        JsErrorCode e6 = (e5 == 0 && p_JsNumberToInt) ? p_JsNumberToInt(vi, &iv_out) : 0xFFFFu;
        JsErrorCode e7 = p_JsDoubleToNumber ? p_JsDoubleToNumber(2.5, &vd) : 0xFFFFu;
        JsErrorCode e8 = (e7 == 0 && p_JsNumberToDouble) ? p_JsNumberToDouble(vd, &dv_out) : 0xFFFFu;
        JsErrorCode e9 = p_JsBoolToBoolean ? p_JsBoolToBoolean((b & 1) != 0, &vb) : 0xFFFFu;
        JsErrorCode e10 = (e9 == 0 && p_JsBooleanToBool) ? p_JsBooleanToBool(vb, &bv_out) : 0xFFFFu;
        if (p_JsGetValueType && vu && vn && vi && vb) {
            p_JsGetValueType(vu, &tu); p_JsGetValueType(vn, &tn);
            p_JsGetValueType(vi, &ti); p_JsGetValueType(vb, &tb);
        }
        if (p_JsEquals && vu && vn) p_JsEquals(vu, vn, &eq1);
        if (p_JsStrictEquals && vu && vn) p_JsStrictEquals(vu, vn, &seq1);
        JsErrorCode e_bad = p_JsNumberToInt ? p_JsNumberToInt(NULL, &iv_out) : 0xFFFFu;
        snprintf(out, cap, "prim:%lX:%lX:%lX:%lX:%lX:%d:%lX:%d:%lX:%d:%lu:%lu:%lu:%lu:%d:%d:%lX",
                 H(e1), H(e2), H(e3), H(e4), H(e6), iv_out == iv_in, H(e8), dv_out == 2.5,
                 H(e10), (int)bv_out == (int)((b & 1) != 0), H(tu), H(tn), H(ti), H(tb),
                 (int)eq1, (int)seq1, H(e_bad));
        return;
    }
    case 2: { /* Strings & type conversions */
        static const WCHAR *const strs[4] = { L"", L"chakra", L"12345", L"hello\x00E9" };
        const WCHAR *s = strs[a & 3u];
        size_t sl = wcslen(s), gotl = 0;
        const WCHAR *gotp = NULL;
        int leni = -1, numi = 0;
        JsValueRef vs = NULL, vn = NULL, vb = NULL, vo = NULL;
        bool bval = false;
        JsErrorCode e1 = p_JsPointerToString ? p_JsPointerToString(s, sl, &vs) : 0xFFFFu;
        JsErrorCode e2 = (e1 == 0 && p_JsStringToPointer) ? p_JsStringToPointer(vs, &gotp, &gotl) : 0xFFFFu;
        JsErrorCode e3 = (e1 == 0 && p_JsGetStringLength) ? p_JsGetStringLength(vs, &leni) : 0xFFFFu;
        int match = (e2 == 0 && gotp && gotl == sl && (sl == 0 || memcmp(gotp, s, sl * sizeof(WCHAR)) == 0));
        JsErrorCode e4 = (e1 == 0 && p_JsConvertValueToBoolean) ? p_JsConvertValueToBoolean(vs, &vb) : 0xFFFFu;
        if (e4 == 0 && p_JsBooleanToBool) p_JsBooleanToBool(vb, &bval);
        JsErrorCode e5 = (e1 == 0 && p_JsConvertValueToNumber) ? p_JsConvertValueToNumber(vs, &vn) : 0xFFFFu;
        if (e5 == 0 && p_JsNumberToInt) p_JsNumberToInt(vn, &numi);
        JsErrorCode e6 = (e1 == 0 && p_JsConvertValueToObject) ? p_JsConvertValueToObject(vs, &vo) : 0xFFFFu;
        JsErrorCode e7 = p_JsPointerToString ? p_JsPointerToString(NULL, 5, &vs) : 0xFFFFu;
        snprintf(out, cap, "str:%lX:%lX:%lX:%d:%d:%lX:%d:%lX:%d:%lX:%lX",
                 H(e1), H(e2), H(e3), match, leni, H(e4), (int)bval, H(e5), numi, H(e6), H(e7));
        return;
    }
    case 3: { /* Objects, PropertyIds, Symbols, Prototype, PreventExtension */
        JsValueRef obj = NULL, val = NULL, got = NULL, delr = NULL, sym = NULL, sdesc = NULL, proto = NULL, names = NULL;
        JsPropertyIdRef pid = NULL, spid = NULL;
        JsPropertyIdType pidt = 99, spidt = 99;
        const WCHAR *pname = NULL;
        bool has1 = false, has2 = true, ext1 = false, ext2 = true;
        int iv = 0;
        JsErrorCode e1 = p_JsCreateObject ? p_JsCreateObject(&obj) : 0xFFFFu;
        JsErrorCode e2 = p_JsGetPropertyIdFromName ? p_JsGetPropertyIdFromName(L"propKey", &pid) : 0xFFFFu;
        JsErrorCode e3 = (e2 == 0 && p_JsGetPropertyNameFromId) ? p_JsGetPropertyNameFromId(pid, &pname) : 0xFFFFu;
        if (e2 == 0 && p_JsGetPropertyIdType) p_JsGetPropertyIdType(pid, &pidt);
        if (p_JsIntToNumber) p_JsIntToNumber((int)(a & 0x3FFu), &val);
        JsErrorCode e4 = (e1 == 0 && e2 == 0 && p_JsSetProperty) ? p_JsSetProperty(obj, pid, val, true) : 0xFFFFu;
        if (e4 == 0 && p_JsHasProperty) p_JsHasProperty(obj, pid, &has1);
        JsErrorCode e5 = (e4 == 0 && p_JsGetProperty) ? p_JsGetProperty(obj, pid, &got) : 0xFFFFu;
        if (e5 == 0 && p_JsNumberToInt) p_JsNumberToInt(got, &iv);
        JsErrorCode e6 = (e1 == 0 && p_JsGetOwnPropertyNames) ? p_JsGetOwnPropertyNames(obj, &names) : 0xFFFFu;
        JsErrorCode e7 = (e4 == 0 && p_JsDeleteProperty) ? p_JsDeleteProperty(obj, pid, false, &delr) : 0xFFFFu;
        if (e7 == 0 && p_JsHasProperty) p_JsHasProperty(obj, pid, &has2);
        if (p_JsPointerToString) p_JsPointerToString(L"sym", 3, &sdesc);
        JsErrorCode e8 = (p_JsCreateSymbol && sdesc) ? p_JsCreateSymbol(sdesc, &sym) : 0xFFFFu;
        JsErrorCode e9 = (e8 == 0 && p_JsGetPropertyIdFromSymbol) ? p_JsGetPropertyIdFromSymbol(sym, &spid) : 0xFFFFu;
        if (e9 == 0 && p_JsGetPropertyIdType) p_JsGetPropertyIdType(spid, &spidt);
        JsErrorCode e10 = (e1 == 0 && p_JsGetExtensionAllowed) ? p_JsGetExtensionAllowed(obj, &ext1) : 0xFFFFu;
        JsErrorCode e11 = (e1 == 0 && p_JsPreventExtension) ? p_JsPreventExtension(obj) : 0xFFFFu;
        if (e11 == 0 && p_JsGetExtensionAllowed) p_JsGetExtensionAllowed(obj, &ext2);
        JsErrorCode e12 = (e1 == 0 && p_JsGetPrototype) ? p_JsGetPrototype(obj, &proto) : 0xFFFFu;
        snprintf(out, cap, "obj:%lX:%lX:%d:%lu:%lX:%d:%d:%lX:%d:%lX:%lu:%lX:%d:%d:%lX",
                 H(e1), H(e3), (pname && wcscmp(pname, L"propKey") == 0), H(pidt),
                 H(e4), (int)has1, iv == (int)(a & 0x3FFu), H(e6), (int)has2,
                 H(e9), H(spidt), H(e10), (int)ext1, (int)ext2, H(e12));
        return;
    }
    case 4: { /* Arrays, ArrayBuffer, TypedArray, DataView */
        JsValueRef arr = NULL, idx = NULL, v = NULL, gv = NULL, ab = NULL, ta = NULL, dv = NULL, info_ab = NULL;
        bool has1 = false, has2 = true;
        int iv = 0, esz = 0;
        uint8_t *abp = NULL, *tap = NULL, *dvp = NULL;
        uint32_t abl = 0, tal = 0, dvl = 0, ioff = 0, ilen = 0;
        JsTypedArrayType tat = 99, itat = 99;
        uint32_t req_tat = (a % 8u); /* 0..7: Int8..Float64 */
        JsErrorCode e1 = p_JsCreateArray ? p_JsCreateArray(4, &arr) : 0xFFFFu;
        if (p_JsIntToNumber) { p_JsIntToNumber(2, &idx); p_JsIntToNumber(77, &v); }
        JsErrorCode e2 = (e1 == 0 && p_JsSetIndexedProperty) ? p_JsSetIndexedProperty(arr, idx, v) : 0xFFFFu;
        if (e2 == 0 && p_JsHasIndexedProperty) p_JsHasIndexedProperty(arr, idx, &has1);
        if (e2 == 0 && p_JsGetIndexedProperty) p_JsGetIndexedProperty(arr, idx, &gv);
        if (gv && p_JsNumberToInt) p_JsNumberToInt(gv, &iv);
        if (e2 == 0 && p_JsDeleteIndexedProperty) p_JsDeleteIndexedProperty(arr, idx);
        if (e2 == 0 && p_JsHasIndexedProperty) p_JsHasIndexedProperty(arr, idx, &has2);
        JsErrorCode e3 = p_JsCreateArrayBuffer ? p_JsCreateArrayBuffer(32, &ab) : 0xFFFFu;
        JsErrorCode e4 = (e3 == 0 && p_JsGetArrayBufferStorage) ? p_JsGetArrayBufferStorage(ab, &abp, &abl) : 0xFFFFu;
        JsErrorCode e5 = (e3 == 0 && p_JsCreateTypedArray) ? p_JsCreateTypedArray(req_tat, ab, 8, 2, &ta) : 0xFFFFu;
        JsErrorCode e6 = (e5 == 0 && p_JsGetTypedArrayStorage) ? p_JsGetTypedArrayStorage(ta, &tap, &tal, &tat, &esz) : 0xFFFFu;
        JsErrorCode e7 = (e5 == 0 && p_JsGetTypedArrayInfo) ? p_JsGetTypedArrayInfo(ta, &itat, &info_ab, &ioff, &ilen) : 0xFFFFu;
        JsErrorCode e8 = (e3 == 0 && p_JsCreateDataView) ? p_JsCreateDataView(ab, 4, 12, &dv) : 0xFFFFu;
        JsErrorCode e9 = (e8 == 0 && p_JsGetDataViewStorage) ? p_JsGetDataViewStorage(dv, &dvp, &dvl) : 0xFFFFu;
        JsErrorCode e_oob = (e3 == 0 && p_JsCreateDataView) ? p_JsCreateDataView(ab, 28, 16, &dv) : 0xFFFFu;
        js_clear_exc();
        snprintf(out, cap, "arr:%lX:%d:%d:%d:%lX:%lu:%lX:%lX:%lu:%d:%d:%lX:%lu:%lu:%lX:%lu:%lX",
                 H(e1), (int)has1, iv, (int)has2, H(e4), H(abl), H(e5), H(e6), H(tal), esz,
                 (tap && abp && tap == abp + 8), H(e7), H(ioff), H(ilen), H(e9), H(dvl), H(e_oob));
        return;
    }
    case 5: { /* Script eval & parse */
        static const WCHAR *const scripts[5] = {
            L"1 + 2 * 3 + 4",
            L"(function(x){ return x * x + 1; })(7)",
            L"var o = {a: 10, b: 32}; o.a + o.b",
            L"'ab' + 'cd'",
            L"function broken( {"
        };
        uint32_t idx = a % 5u;
        JsValueRef res = NULL, parsed = NULL, glob = NULL, callr = NULL;
        JsErrorCode e1 = p_JsRunScript ? p_JsRunScript(scripts[idx], 100 + idx, L"s107.js", &res) : 0xFFFFu;
        int iv = -999;
        JsValueType vt = 99;
        if (e1 == 0 && res) {
            if (p_JsGetValueType) p_JsGetValueType(res, &vt);
            if (vt == 3 && p_JsNumberToInt) p_JsNumberToInt(res, &iv);
        }
        js_clear_exc();
        JsErrorCode e2 = p_JsParseScript ? p_JsParseScript(L"21 + 21", 200, L"p107.js", &parsed) : 0xFFFFu;
        JsErrorCode e3 = 0xFFFFu;
        int iv2 = -1;
        if (e2 == 0 && parsed && p_JsGetGlobalObject && p_JsCallFunction) {
            p_JsGetGlobalObject(&glob);
            e3 = p_JsCallFunction(parsed, &glob, 1, &callr);
            if (e3 == 0 && callr && p_JsNumberToInt) p_JsNumberToInt(callr, &iv2);
        }
        JsErrorCode e_null = p_JsRunScript ? p_JsRunScript(NULL, 0, L"n.js", &res) : 0xFFFFu;
        js_clear_exc();
        snprintf(out, cap, "eval:%lu:%lX:%lu:%d:%lX:%lX:%d:%lX",
                 H(idx), H(e1), H(vt), iv, H(e2), H(e3), iv2, H(e_null));
        return;
    }
    case 6: { /* Error objects & exceptions */
        JsValueRef msg = NULL, err = NULL, ex_out = NULL, r = NULL;
        bool has1 = false, has2 = true;
        if (p_JsPointerToString) p_JsPointerToString(L"err107", 6, &msg);
        JsErrorCode ec = 0xFFFFu;
        switch (a % 6u) {
        case 0: ec = p_JsCreateError ? p_JsCreateError(msg, &err) : 0xFFFFu; break;
        case 1: ec = p_JsCreateTypeError ? p_JsCreateTypeError(msg, &err) : 0xFFFFu; break;
        case 2: ec = p_JsCreateRangeError ? p_JsCreateRangeError(msg, &err) : 0xFFFFu; break;
        case 3: ec = p_JsCreateReferenceError ? p_JsCreateReferenceError(msg, &err) : 0xFFFFu; break;
        case 4: ec = p_JsCreateSyntaxError ? p_JsCreateSyntaxError(msg, &err) : 0xFFFFu; break;
        default: ec = p_JsCreateURIError ? p_JsCreateURIError(msg, &err) : 0xFFFFu; break;
        }
        JsErrorCode es = (ec == 0 && p_JsSetException) ? p_JsSetException(err) : 0xFFFFu;
        if (p_JsHasException) p_JsHasException(&has1);
        JsErrorCode e_inex = p_JsCreateObject ? p_JsCreateObject(&r) : 0xFFFFu;
        JsErrorCode e_clr = p_JsGetAndClearException ? p_JsGetAndClearException(&ex_out) : 0xFFFFu;
        if (p_JsHasException) p_JsHasException(&has2);
        JsErrorCode e_throw = p_JsRunScript ? p_JsRunScript(L"throw new TypeError('x');", 300, L"t.js", &r) : 0xFFFFu;
        js_clear_exc();
        snprintf(out, cap, "err:%lu:%lX:%lX:%d:%lX:%lX:%d:%d:%lX",
                 H(a % 6u), H(ec), H(es), (int)has1, H(e_inex), H(e_clr), ex_out != NULL, (int)has2, H(e_throw));
        return;
    }
    case 7: { /* Serialization & native functions */
        const WCHAR *src = L"6 * 7";
        uint32_t sz = 0;
        JsErrorCode e1 = p_JsSerializeScript ? p_JsSerializeScript(src, NULL, &sz) : 0xFFFFu;
        JsErrorCode e2 = 0xFFFFu, e3 = 0xFFFFu, e4 = 0xFFFFu;
        int iv = -1;
        if (e1 == 0 && sz > 0 && sz < 65536) {
            uint8_t *buf = (uint8_t *)malloc(sz);
            if (buf) {
                e2 = p_JsSerializeScript(src, buf, &sz);
                JsValueRef sr = NULL;
                if (e2 == 0 && p_JsRunSerializedScript) {
                    e3 = p_JsRunSerializedScript(src, buf, 400, L"ser.js", &sr);
                    if (e3 == 0 && sr && p_JsNumberToInt) p_JsNumberToInt(sr, &iv);
                }
                buf[0] ^= 0xFFu;
                if (p_JsRunSerializedScript) e4 = p_JsRunSerializedScript(NULL, buf, 401, L"bad.js", &sr);
                js_clear_exc();
                free(buf);
            }
        }
        int bias = (int)(b & 0x1Fu);
        JsValueRef fn = NULL, glob = NULL, a1 = NULL, a2 = NULL, cres = NULL;
        g_js_cb_hits = 0;
        JsErrorCode ef = p_JsCreateFunction ? p_JsCreateFunction(s107_js_add_cb, &bias, &fn) : 0xFFFFu;
        JsErrorCode ec = 0xFFFFu;
        int cv = -1;
        if (ef == 0 && p_JsGetGlobalObject && p_JsCallFunction && p_JsIntToNumber) {
            JsValueRef argv[3];
            p_JsGetGlobalObject(&glob);
            p_JsIntToNumber(10, &a1);
            p_JsIntToNumber(20, &a2);
            argv[0] = glob; argv[1] = a1; argv[2] = a2;
            ec = p_JsCallFunction(fn, argv, 3, &cres);
            if (ec == 0 && cres && p_JsNumberToInt) p_JsNumberToInt(cres, &cv);
        }
        snprintf(out, cap, "ser:%lX:%d:%lX:%lX:%d:%lX:%lX:%lX:%d:%d",
                 H(e1), sz > 0, H(e2), H(e3), iv, H(e4), H(ef), H(ec), cv == (30 + bias), g_js_cb_hits);
        return;
    }
    case 8: { /* External object, AddRef/Release, VARIANT interop, runtime controls */
        int tag = 0x1078, tag2 = 0x1079;
        JsValueRef ext = NULL, vs = NULL, vb = NULL;
        void *got = NULL;
        bool hasext = false, dis1 = false, dis2 = true;
        uint32_t rc1 = 99, rc2 = 99, idle = 0;
        size_t mem = 0, lim = 0;
        JsErrorCode e1 = p_JsCreateExternalObject ? p_JsCreateExternalObject(&tag, NULL, &ext) : 0xFFFFu;
        JsErrorCode e2 = (e1 == 0 && p_JsHasExternalData) ? p_JsHasExternalData(ext, &hasext) : 0xFFFFu;
        JsErrorCode e3 = (e1 == 0 && p_JsGetExternalData) ? p_JsGetExternalData(ext, &got) : 0xFFFFu;
        JsErrorCode e4 = (e1 == 0 && p_JsSetExternalData) ? p_JsSetExternalData(ext, &tag2) : 0xFFFFu;
        JsErrorCode e5 = (e1 == 0 && p_JsAddRef) ? p_JsAddRef(ext, &rc1) : 0xFFFFu;
        JsErrorCode e6 = (e5 == 0 && p_JsRelease) ? p_JsRelease(ext, &rc2) : 0xFFFFu;
        JsErrorCode e7 = 0xFFFFu, e8 = 0xFFFFu;
        int vmatch = 0;
        if (p_VariantInit && p_VariantClear && p_JsPointerToString && p_JsValueToVariant && p_JsVariantToValue) {
            VARIANT var;
            p_VariantInit(&var);
            p_JsPointerToString(L"v107", 4, &vs);
            e7 = p_JsValueToVariant(vs, &var);
            if (e7 == 0) {
                e8 = p_JsVariantToValue(&var, &vb);
                vmatch = (var.vt == VT_BSTR && var.bstrVal && wcscmp(var.bstrVal, L"v107") == 0);
            }
            p_VariantClear(&var);
        }
        JsErrorCode e9 = (g_js_rt && p_JsGetRuntimeMemoryUsage) ? p_JsGetRuntimeMemoryUsage(g_js_rt, &mem) : 0xFFFFu;
        JsErrorCode e10 = (g_js_rt && p_JsGetRuntimeMemoryLimit) ? p_JsGetRuntimeMemoryLimit(g_js_rt, &lim) : 0xFFFFu;
        JsErrorCode e11 = (g_js_rt && p_JsDisableRuntimeExecution) ? p_JsDisableRuntimeExecution(g_js_rt) : 0xFFFFu;
        if (g_js_rt && p_JsIsRuntimeExecutionDisabled) p_JsIsRuntimeExecutionDisabled(g_js_rt, &dis1);
        JsErrorCode e12 = (g_js_rt && p_JsEnableRuntimeExecution) ? p_JsEnableRuntimeExecution(g_js_rt) : 0xFFFFu;
        if (g_js_rt && p_JsIsRuntimeExecutionDisabled) p_JsIsRuntimeExecutionDisabled(g_js_rt, &dis2);
        JsErrorCode e13 = p_JsIdle ? p_JsIdle(&idle) : 0xFFFFu;
        snprintf(out, cap, "ext:%lX:%lX:%d:%lX:%d:%lX:%lX:%lX:%lu:%lu:%lX:%lX:%d:%lX:%d:%lX:%lX:%d:%lX:%d:%lX",
                 H(e1), H(e2), (int)hasext, H(e3), got == &tag, H(e4), H(e5), H(e6), H(rc1), H(rc2),
                 H(e7), H(e8), vmatch, H(e9), mem > 0, H(e10), H(e11), (int)dis1, H(e12), (int)dis2, H(e13));
        return;
    }
    case 9: { /* Export surface + DllGetClassObject + NoCurrentContext error */
        static const char *const exps[16] = {
            "JsCreateRuntime", "JsCreateContext", "JsRunScript", "JsSerializeScript",
            "JsCreateTypedArray", "JsCreateDataView", "JsCreateSymbol", "JsValueToVariant",
            "MemProtectHeapCreate", "MemProtectHeapDestroy", "MemProtectHeapRootAlloc", "MemProtectHeapIsValidObject",
            "RecyclerNativeHeapAllocLeaf", "RecyclerNativeHeapCreateWeakReference", "CreateChakraEngine", "DumpDiagInfo"
        };
        unsigned long mask = probe_exports_mask(g_chakra, exps, 16);
        void *cf = (void *)(uintptr_t)0x1;
        HRESULT hd = p_chakra_DCO ? p_chakra_DCO(&G_BOGUS, &G_IID_IClassFactory, &cf) : E_NOTIMPL;
        HRESULT hu = p_chakra_DCU ? p_chakra_DCU() : E_NOTIMPL;
        JsValueRef obj = NULL;
        JsErrorCode e_noctx = 0xFFFFu;
        if (p_JsSetCurrentContext && p_JsCreateObject) {
            p_JsSetCurrentContext(NULL);
            e_noctx = p_JsCreateObject(&obj);
            if (g_js_ctx) p_JsSetCurrentContext(g_js_ctx);
        }
        snprintf(out, cap, "exp:%04lX:%08lX:%d:%08lX:%lX", mask, H(hd), cf == NULL, H(hu), H(e_noctx));
        return;
    }
    }
}

static void fuzz_s107_chakra(void)
{
    volatile int ok = 0;
    GUARD_TRY
    g_chakra = LoadLibraryA("chakra.dll");
    if (g_chakra) {
        LOAD(g_chakra, JsCreateRuntime);
        LOAD(g_chakra, JsDisposeRuntime);
        LOAD(g_chakra, JsCreateContext);
        LOAD(g_chakra, JsSetCurrentContext);
        LOAD(g_chakra, JsGetCurrentContext);
        LOAD(g_chakra, JsGetRuntime);
        LOAD(g_chakra, JsSetContextData);
        LOAD(g_chakra, JsGetContextData);
        LOAD(g_chakra, JsAddRef);
        LOAD(g_chakra, JsRelease);
        LOAD(g_chakra, JsGetUndefinedValue);
        LOAD(g_chakra, JsGetNullValue);
        LOAD(g_chakra, JsGetTrueValue);
        LOAD(g_chakra, JsGetFalseValue);
        LOAD(g_chakra, JsBoolToBoolean);
        LOAD(g_chakra, JsBooleanToBool);
        LOAD(g_chakra, JsIntToNumber);
        LOAD(g_chakra, JsDoubleToNumber);
        LOAD(g_chakra, JsNumberToInt);
        LOAD(g_chakra, JsNumberToDouble);
        LOAD(g_chakra, JsPointerToString);
        LOAD(g_chakra, JsStringToPointer);
        LOAD(g_chakra, JsGetStringLength);
        LOAD(g_chakra, JsGetValueType);
        LOAD(g_chakra, JsEquals);
        LOAD(g_chakra, JsStrictEquals);
        LOAD(g_chakra, JsConvertValueToBoolean);
        LOAD(g_chakra, JsConvertValueToNumber);
        LOAD(g_chakra, JsConvertValueToString);
        LOAD(g_chakra, JsConvertValueToObject);
        LOAD(g_chakra, JsCreateObject);
        LOAD(g_chakra, JsCreateArray);
        LOAD(g_chakra, JsCreateSymbol);
        LOAD(g_chakra, JsGetPropertyIdFromName);
        LOAD(g_chakra, JsGetPropertyNameFromId);
        LOAD(g_chakra, JsGetPropertyIdFromSymbol);
        LOAD(g_chakra, JsGetPropertyIdType);
        LOAD(g_chakra, JsGetSymbolFromPropertyId);
        LOAD(g_chakra, JsSetProperty);
        LOAD(g_chakra, JsGetProperty);
        LOAD(g_chakra, JsHasProperty);
        LOAD(g_chakra, JsDeleteProperty);
        LOAD(g_chakra, JsGetOwnPropertyNames);
        LOAD(g_chakra, JsGetPrototype);
        LOAD(g_chakra, JsSetPrototype);
        LOAD(g_chakra, JsPreventExtension);
        LOAD(g_chakra, JsGetExtensionAllowed);
        LOAD(g_chakra, JsSetIndexedProperty);
        LOAD(g_chakra, JsGetIndexedProperty);
        LOAD(g_chakra, JsHasIndexedProperty);
        LOAD(g_chakra, JsDeleteIndexedProperty);
        LOAD(g_chakra, JsCreateArrayBuffer);
        LOAD(g_chakra, JsGetArrayBufferStorage);
        LOAD(g_chakra, JsCreateTypedArray);
        LOAD(g_chakra, JsGetTypedArrayStorage);
        LOAD(g_chakra, JsGetTypedArrayInfo);
        LOAD(g_chakra, JsCreateDataView);
        LOAD(g_chakra, JsGetDataViewStorage);
        LOAD(g_chakra, JsCreateError);
        LOAD(g_chakra, JsCreateTypeError);
        LOAD(g_chakra, JsCreateRangeError);
        LOAD(g_chakra, JsCreateReferenceError);
        LOAD(g_chakra, JsCreateSyntaxError);
        LOAD(g_chakra, JsCreateURIError);
        LOAD(g_chakra, JsHasException);
        LOAD(g_chakra, JsGetAndClearException);
        LOAD(g_chakra, JsSetException);
        LOAD(g_chakra, JsRunScript);
        LOAD(g_chakra, JsParseScript);
        LOAD(g_chakra, JsSerializeScript);
        LOAD(g_chakra, JsRunSerializedScript);
        LOAD(g_chakra, JsCreateFunction);
        LOAD(g_chakra, JsCreateNamedFunction);
        LOAD(g_chakra, JsCallFunction);
        LOAD(g_chakra, JsConstructObject);
        LOAD(g_chakra, JsGetGlobalObject);
        LOAD(g_chakra, JsCreateExternalObject);
        LOAD(g_chakra, JsGetExternalData);
        LOAD(g_chakra, JsSetExternalData);
        LOAD(g_chakra, JsHasExternalData);
        LOAD(g_chakra, JsValueToVariant);
        LOAD(g_chakra, JsVariantToValue);
        LOAD(g_chakra, JsCollectGarbage);
        LOAD(g_chakra, JsGetRuntimeMemoryUsage);
        LOAD(g_chakra, JsGetRuntimeMemoryLimit);
        LOAD(g_chakra, JsSetRuntimeMemoryLimit);
        LOAD(g_chakra, JsDisableRuntimeExecution);
        LOAD(g_chakra, JsEnableRuntimeExecution);
        LOAD(g_chakra, JsIsRuntimeExecutionDisabled);
        LOAD(g_chakra, JsIdle);
        LOAD_AS(g_chakra, "DllGetClassObject", p_chakra_DCO);
        LOAD_AS(g_chakra, "DllCanUnloadNow", p_chakra_DCU);
        if (p_JsCreateRuntime && p_JsCreateContext && p_JsSetCurrentContext) {
            if (p_JsCreateRuntime(1, NULL, &g_js_rt) == 0 && g_js_rt) {
                if (p_JsCreateContext(g_js_rt, &g_js_ctx) == 0 && g_js_ctx)
                    p_JsSetCurrentContext(g_js_ctx);
            }
        }
        ok = 1;
    }
    GUARD_END

    run_domain("s107_chakra", 0x1070101ULL, 10, ok, "MISSING_DLL", d1_step);

    GUARD_TRY
    if (g_js_rt) {
        if (p_JsSetCurrentContext) p_JsSetCurrentContext(NULL);
        if (p_JsDisposeRuntime) p_JsDisposeRuntime(g_js_rt);
        g_js_rt = NULL;
        g_js_ctx = NULL;
    }
    GUARD_END
}

/* ============================================================================
 * DOMAIN 2: fuzz.s107_npptools (200 steps) - npptools.dll
 * ============================================================================ */

#pragma pack(push, 1)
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
} S107_NETWORKINFO;

typedef struct {
    DWORD Flags;
    BYTE  OffsetBasis;
    BYTE  Reserved[3];
    WORD  Offset;
    WORD  Length;
    BYTE  PatternToMatch[16];
} S107_PATTERNMATCH;

typedef struct {
    BOOL              TriggerActive;
    BYTE              TriggerType;
    BYTE              TriggerAction;
    DWORD             TriggerFlags;
    S107_PATTERNMATCH TriggerPatternMatch;
    DWORD             TriggerBufferSize;
    DWORD             Reserved;
    char              TriggerCommandLine[260];
} S107_TRIGGER;
#pragma pack(pop)

static HMODULE g_npptools;
static DWORD (WINAPI *p_CreateBlob)(void **);
static DWORD (WINAPI *p_DestroyBlob)(void *);
static DWORD (WINAPI *p_DuplicateBlob)(void *, void **);
static DWORD (WINAPI *p_LockBlob)(void *);
static DWORD (WINAPI *p_UnlockBlob)(void *);
static DWORD (WINAPI *p_MergeBlob)(void *, void *);
static DWORD (WINAPI *p_RemoveFromBlob)(void *, const char *, const char *, const char *);
static DWORD (WINAPI *p_SetStringInBlob)(void *, const char *, const char *, const char *, const char *);
static DWORD (WINAPI *p_GetStringFromBlob)(void *, const char *, const char *, const char *, const char **);
static DWORD (WINAPI *p_GetStringsFromBlob)(void *, const char *, const char *, const char *, WORD *, const char ***);
static DWORD (WINAPI *p_SetBoolInBlob)(void *, const char *, const char *, const char *, BOOL);
static DWORD (WINAPI *p_GetBoolFromBlob)(void *, const char *, const char *, const char *, BOOL *);
static DWORD (WINAPI *p_SetDwordInBlob)(void *, const char *, const char *, const char *, DWORD);
static DWORD (WINAPI *p_GetDwordFromBlob)(void *, const char *, const char *, const char *, DWORD *);
static DWORD (WINAPI *p_SetMacAddressInBlob)(void *, const char *, const char *, const char *, const BYTE *);
static DWORD (WINAPI *p_GetMacAddressFromBlob)(void *, const char *, const char *, const char *, BYTE *);
static DWORD (WINAPI *p_SetClassIDInBlob)(void *, const char *, const char *, const char *, const GUID *);
static DWORD (WINAPI *p_GetClassIDFromBlob)(void *, const char *, const char *, const char *, GUID *);
static DWORD (WINAPI *p_SetNetworkInfoInBlob)(void *, const S107_NETWORKINFO *);
static DWORD (WINAPI *p_GetNetworkInfoFromBlob)(void *, S107_NETWORKINFO *);
static DWORD (WINAPI *p_GetNPPMacTypeAsNumber)(void *, DWORD *);
static BOOL  (WINAPI *p_IsRemoteNPP)(void *);
static DWORD (WINAPI *p_SetNPPEtypeSapFilter)(void *, WORD, WORD, const BYTE *, const WORD *, DWORD, void *);
static DWORD (WINAPI *p_GetNPPEtypeSapFilter)(void *, WORD *, WORD *, BYTE **, WORD **, DWORD *, void *);
static DWORD (WINAPI *p_SetNPPTriggerInBlob)(void *, const S107_TRIGGER *);
static DWORD (WINAPI *p_GetNPPTriggerFromBlob)(void *, S107_TRIGGER *, void *);
static DWORD (WINAPI *p_MarshalBlob)(void *, DWORD *, BYTE **);
static DWORD (WINAPI *p_UnMarshalBlob)(void **, DWORD, const BYTE *);
static DWORD (WINAPI *p_WriteBlobToFile)(void *, const char *);
static DWORD (WINAPI *p_ReadBlobFromFile)(void **, const char *);
static DWORD (WINAPI *p_WriteCrackedBlobToFile)(void *, const char *);
static DWORD (WINAPI *p_FindUnknownBlobCategories)(void *, const char *, const char *, void *);
static DWORD (WINAPI *p_FindUnknownBlobTags)(void *, const char *, const char *, const char *, void *);
static DWORD (WINAPI *p_FilterNPPBlob)(void *, void *);
static const char *(WINAPI *p_FindOneOf)(const char *, const char *);
static void *(WINAPI *p_NmHeapAllocate)(DWORD);
static BOOL  (WINAPI *p_NmHeapFree)(void *);
static void *(WINAPI *p_NmHeapReallocate)(void *, DWORD);
static DWORD (WINAPI *p_NmHeapSize)(void *);
static DWORD (WINAPI *p_NmHeapSetMaxSize)(DWORD);
static BOOL  (WINAPI *p_NmAddUsedEntry)(void *);
static BOOL  (WINAPI *p_NmRemoveUsedEntry)(void *);

static void d2_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* Export mask + Create/Destroy/Lock/Unlock + NULL checks */
        static const char *const exps[16] = {
            "CreateBlob", "DestroyBlob", "DuplicateBlob", "LockBlob", "UnlockBlob",
            "SetStringInBlob", "GetStringFromBlob", "SetDwordInBlob", "GetDwordFromBlob",
            "MarshalBlob", "UnMarshalBlob", "NmHeapAllocate", "NmHeapFree",
            "CreateNPPInterface", "RaiseNMEvent", "FindOneOf"
        };
        unsigned long mask = probe_exports_mask(g_npptools, exps, 16);
        void *bl = NULL;
        DWORD r0 = p_CreateBlob ? p_CreateBlob(NULL) : 0xFFFFu;
        DWORD r1 = p_CreateBlob ? p_CreateBlob(&bl) : 0xFFFFu;
        DWORD r2 = (bl && p_UnlockBlob) ? p_UnlockBlob(bl) : 0xFFFFu;
        DWORD r3 = (bl && p_LockBlob) ? p_LockBlob(bl) : 0xFFFFu;
        DWORD r4 = (bl && p_UnlockBlob) ? p_UnlockBlob(bl) : 0xFFFFu;
        DWORD r5 = (bl && p_DestroyBlob) ? p_DestroyBlob(bl) : 0xFFFFu;
        DWORD r6 = p_DestroyBlob ? p_DestroyBlob(NULL) : 0xFFFFu;
        snprintf(out, cap, "npp0:%04lX:%lu:%lu:%lu:%lu:%lu:%lu:%lu", mask, H(r0), H(r1), H(r2), H(r3), H(r4), H(r5), H(r6));
        return;
    }
    case 1: { /* SetStringInBlob / GetStringFromBlob / GetStringsFromBlob */
        void *bl = NULL;
        if (!p_CreateBlob || p_CreateBlob(&bl) != 0 || !bl) { snprintf(out, cap, "npp1:nocreate"); return; }
        const char *sv = NULL, **sarr = NULL;
        WORD scnt = 0;
        DWORD r1 = p_SetStringInBlob ? p_SetStringInBlob(bl, "NPP", "Cfg", "Name", "eth0") : 0xFFFFu;
        DWORD r2 = p_GetStringFromBlob ? p_GetStringFromBlob(bl, "npp", "cfg", "name", &sv) : 0xFFFFu;
        int eq = (r2 == 0 && sv && strcmp(sv, "eth0") == 0);
        DWORD r3 = p_GetStringsFromBlob ? p_GetStringsFromBlob(bl, "NPP", "Cfg", "Name", &scnt, &sarr) : 0xFFFFu;
        DWORD r4 = p_GetStringFromBlob ? p_GetStringFromBlob(bl, "NPP", "Cfg", "NoSuch", &sv) : 0xFFFFu;
        DWORD r5 = p_SetStringInBlob ? p_SetStringInBlob(NULL, "NPP", "Cfg", "K", "V") : 0xFFFFu;
        if (p_DestroyBlob) p_DestroyBlob(bl);
        snprintf(out, cap, "npp1:%lu:%lu:%d:%lu:%u:%lu:%lu", H(r1), H(r2), eq, H(r3), (unsigned)scnt, H(r4), H(r5));
        return;
    }
    case 2: { /* Bool + Dword in Blob */
        void *bl = NULL;
        if (!p_CreateBlob || p_CreateBlob(&bl) != 0 || !bl) { snprintf(out, cap, "npp2:nocreate"); return; }
        BOOL bv = FALSE, bin = (a & 1) ? TRUE : FALSE;
        DWORD dw = 0, din = (b & 0xFFFFu) + 1u;
        DWORD r1 = p_SetBoolInBlob ? p_SetBoolInBlob(bl, "NPP", "Cfg", "Flag", bin) : 0xFFFFu;
        DWORD r2 = p_GetBoolFromBlob ? p_GetBoolFromBlob(bl, "NPP", "Cfg", "Flag", &bv) : 0xFFFFu;
        DWORD r3 = p_SetDwordInBlob ? p_SetDwordInBlob(bl, "NPP", "Cfg", "Buf", din) : 0xFFFFu;
        DWORD r4 = p_GetDwordFromBlob ? p_GetDwordFromBlob(bl, "NPP", "Cfg", "Buf", &dw) : 0xFFFFu;
        DWORD r5 = p_GetDwordFromBlob ? p_GetDwordFromBlob(bl, "NPP", "Cfg", "Missing", &dw) : 0xFFFFu;
        DWORD r6 = p_GetBoolFromBlob ? p_GetBoolFromBlob(NULL, "NPP", "Cfg", "Flag", &bv) : 0xFFFFu;
        if (p_DestroyBlob) p_DestroyBlob(bl);
        snprintf(out, cap, "npp2:%lu:%lu:%d:%lu:%lu:%d:%lu:%lu", H(r1), H(r2), bv == bin, H(r3), H(r4), dw == din, H(r5), H(r6));
        return;
    }
    case 3: { /* MacAddress + ClassID in Blob */
        void *bl = NULL;
        if (!p_CreateBlob || p_CreateBlob(&bl) != 0 || !bl) { snprintf(out, cap, "npp3:nocreate"); return; }
        BYTE mi[6] = { 0x02, 0x10, 0x73, (BYTE)(a & 0xFFu), 0xAA, 0x55 }, mo[6] = {0};
        GUID go; memset(&go, 0, sizeof(go));
        DWORD r1 = p_SetMacAddressInBlob ? p_SetMacAddressInBlob(bl, "NPP", "Net", "Mac", mi) : 0xFFFFu;
        DWORD r2 = p_GetMacAddressFromBlob ? p_GetMacAddressFromBlob(bl, "NPP", "Net", "Mac", mo) : 0xFFFFu;
        DWORD r3 = p_SetClassIDInBlob ? p_SetClassIDInBlob(bl, "NPP", "Net", "Cls", &G_BOGUS) : 0xFFFFu;
        DWORD r4 = p_GetClassIDFromBlob ? p_GetClassIDFromBlob(bl, "NPP", "Net", "Cls", &go) : 0xFFFFu;
        DWORD r5 = p_SetClassIDInBlob ? p_SetClassIDInBlob(bl, "NPP", "Net", "Cls", NULL) : 0xFFFFu;
        if (p_DestroyBlob) p_DestroyBlob(bl);
        snprintf(out, cap, "npp3:%lu:%lu:%d:%lu:%lu:%d:%lu",
                 H(r1), H(r2), memcmp(mi, mo, 6) == 0, H(r3), H(r4), memcmp(&G_BOGUS, &go, sizeof(GUID)) == 0, H(r5));
        return;
    }
    case 4: { /* NetworkInfo + MacType + IsRemoteNPP */
        void *bl = NULL;
        if (!p_CreateBlob || p_CreateBlob(&bl) != 0 || !bl) { snprintf(out, cap, "npp4:nocreate"); return; }
        S107_NETWORKINFO ni, no;
        memset(&ni, 0, sizeof(ni)); memset(&no, 0, sizeof(no));
        ni.LinkSpeed = 100000000u;
        ni.MacType = (a & 1) ? 1u : 2u;
        ni.Flags = (b & 1) ? 4u : 0u;
        DWORD r1 = p_SetNetworkInfoInBlob ? p_SetNetworkInfoInBlob(bl, &ni) : 0xFFFFu;
        DWORD r2 = p_GetNetworkInfoFromBlob ? p_GetNetworkInfoFromBlob(bl, &no) : 0xFFFFu;
        DWORD mt = 99;
        DWORD r3 = p_GetNPPMacTypeAsNumber ? p_GetNPPMacTypeAsNumber(bl, &mt) : 0xFFFFu;
        BOOL rem = p_IsRemoteNPP ? p_IsRemoteNPP(bl) : FALSE;
        DWORD r4 = p_SetNetworkInfoInBlob ? p_SetNetworkInfoInBlob(bl, NULL) : 0xFFFFu;
        if (p_DestroyBlob) p_DestroyBlob(bl);
        snprintf(out, cap, "npp4:%lu:%lu:%d:%lu:%lu:%d:%lu",
                 H(r1), H(r2), no.LinkSpeed == ni.LinkSpeed, H(r3), H(mt), rem ? 1 : 0, H(r4));
        return;
    }
    case 5: { /* EtypeSapFilter + Trigger */
        void *bl = NULL;
        if (!p_CreateBlob || p_CreateBlob(&bl) != 0 || !bl) { snprintf(out, cap, "npp5:nocreate"); return; }
        BYTE saps[2] = { 0xAA, 0xBB };
        WORD ets[2] = { 0x0800, 0x86DD };
        WORD os = 0, oe = 0; BYTE *osp = NULL; WORD *oep = NULL; DWORD of = 0;
        DWORD r1 = p_SetNPPEtypeSapFilter ? p_SetNPPEtypeSapFilter(bl, 2, 2, saps, ets, 3, NULL) : 0xFFFFu;
        DWORD r2 = p_GetNPPEtypeSapFilter ? p_GetNPPEtypeSapFilter(bl, &os, &oe, &osp, &oep, &of, NULL) : 0xFFFFu;
        S107_TRIGGER ti, to;
        memset(&ti, 0, sizeof(ti)); memset(&to, 0, sizeof(to));
        ti.TriggerActive = TRUE; ti.TriggerType = 2; ti.TriggerBufferSize = 4096;
        DWORD r3 = p_SetNPPTriggerInBlob ? p_SetNPPTriggerInBlob(bl, &ti) : 0xFFFFu;
        DWORD r4 = p_GetNPPTriggerFromBlob ? p_GetNPPTriggerFromBlob(bl, &to, NULL) : 0xFFFFu;
        if (p_DestroyBlob) p_DestroyBlob(bl);
        snprintf(out, cap, "npp5:%lu:%lu:%u:%u:%lu:%lu:%lu:%d:%lu",
                 H(r1), H(r2), (unsigned)os, (unsigned)oe, H(of), H(r3), H(r4), to.TriggerActive ? 1 : 0, H(to.TriggerBufferSize));
        return;
    }
    case 6: { /* Duplicate, Merge, Remove, FindUnknown, FilterNPPBlob */
        void *b1 = NULL, *b2 = NULL;
        if (!p_CreateBlob || p_CreateBlob(&b1) != 0 || !b1) { snprintf(out, cap, "npp6:nocreate"); return; }
        if (p_SetStringInBlob) p_SetStringInBlob(b1, "NPP", "Cat1", "T1", "V1");
        DWORD r1 = p_DuplicateBlob ? p_DuplicateBlob(b1, &b2) : 0xFFFFu;
        if (b2 && p_SetStringInBlob) p_SetStringInBlob(b2, "NPP", "Cat2", "T2", "V2");
        DWORD r2 = (b2 && p_MergeBlob) ? p_MergeBlob(b1, b2) : 0xFFFFu;
        DWORD r3 = p_FindUnknownBlobCategories ? p_FindUnknownBlobCategories(b1, "NPP", "Cat1", NULL) : 0xFFFFu;
        DWORD r4 = p_FindUnknownBlobTags ? p_FindUnknownBlobTags(b1, "NPP", "Cat2", "Other", NULL) : 0xFFFFu;
        DWORD r5 = p_RemoveFromBlob ? p_RemoveFromBlob(b1, "NPP", "Cat2", "T2") : 0xFFFFu;
        const char *sv = NULL;
        DWORD r6 = p_GetStringFromBlob ? p_GetStringFromBlob(b1, "NPP", "Cat2", "T2", &sv) : 0xFFFFu;
        DWORD r7 = p_FilterNPPBlob ? p_FilterNPPBlob(b1, NULL) : 0xFFFFu;
        if (b2 && p_DestroyBlob) p_DestroyBlob(b2);
        if (p_DestroyBlob) p_DestroyBlob(b1);
        snprintf(out, cap, "npp6:%lu:%lu:%lu:%lu:%lu:%lu:%lu", H(r1), H(r2), H(r3), H(r4), H(r5), H(r6), H(r7));
        return;
    }
    case 7: { /* MarshalBlob / UnMarshalBlob */
        void *b1 = NULL, *b2 = NULL, *b3 = NULL;
        if (!p_CreateBlob || p_CreateBlob(&b1) != 0 || !b1) { snprintf(out, cap, "npp7:nocreate"); return; }
        if (p_SetDwordInBlob) p_SetDwordInBlob(b1, "NPP", "Cfg", "Val", 0x1077u);
        DWORD msz = 0, dw = 0;
        BYTE *mbuf = NULL;
        DWORD r1 = p_MarshalBlob ? p_MarshalBlob(b1, &msz, &mbuf) : 0xFFFFu;
        DWORD r2 = (r1 == 0 && mbuf && p_UnMarshalBlob) ? p_UnMarshalBlob(&b2, msz, mbuf) : 0xFFFFu;
        DWORD r3 = (b2 && p_GetDwordFromBlob) ? p_GetDwordFromBlob(b2, "NPP", "Cfg", "Val", &dw) : 0xFFFFu;
        DWORD r4 = 0xFFFFu;
        if (mbuf && msz > 0 && p_UnMarshalBlob) {
            mbuf[0] ^= 0xFFu;
            r4 = p_UnMarshalBlob(&b3, msz, mbuf);
        }
        DWORD r5 = p_MarshalBlob ? p_MarshalBlob(NULL, &msz, &mbuf) : 0xFFFFu;
        if (b3 && p_DestroyBlob) p_DestroyBlob(b3);
        if (b2 && p_DestroyBlob) p_DestroyBlob(b2);
        if (p_DestroyBlob) p_DestroyBlob(b1);
        snprintf(out, cap, "npp7:%lu:%d:%lu:%lu:%d:%lu:%lu", H(r1), msz > 0, H(r2), H(r3), dw == 0x1077u, H(r4), H(r5));
        return;
    }
    case 8: { /* File roundtrip in scratch + FindOneOf */
        void *b1 = NULL, *b2 = NULL;
        if (!p_CreateBlob || p_CreateBlob(&b1) != 0 || !b1) { snprintf(out, cap, "npp8:nocreate"); return; }
        if (p_SetStringInBlob) p_SetStringInBlob(b1, "NPP", "File", "Tag", "hello");
        char f1[MAX_PATH + 32], f2[MAX_PATH + 32];
        snprintf(f1, sizeof(f1), "%snpp_%u.bin", g_scratch_a, (unsigned)(a & 7u));
        snprintf(f2, sizeof(f2), "%snpp_%u.txt", g_scratch_a, (unsigned)(a & 7u));
        DWORD r1 = p_WriteBlobToFile ? p_WriteBlobToFile(b1, f1) : 0xFFFFu;
        DWORD r2 = p_ReadBlobFromFile ? p_ReadBlobFromFile(&b2, f1) : 0xFFFFu;
        const char *sv = NULL;
        DWORD r3 = (b2 && p_GetStringFromBlob) ? p_GetStringFromBlob(b2, "NPP", "File", "Tag", &sv) : 0xFFFFu;
        DWORD r4 = p_WriteCrackedBlobToFile ? p_WriteCrackedBlobToFile(b1, f2) : 0xFFFFu;
        DeleteFileA(f1); DeleteFileA(f2);
        const char *fo = p_FindOneOf ? p_FindOneOf("abcdef", "xd") : NULL;
        if (b2 && p_DestroyBlob) p_DestroyBlob(b2);
        if (p_DestroyBlob) p_DestroyBlob(b1);
        snprintf(out, cap, "npp8:%lu:%lu:%lu:%d:%lu:%d", H(r1), H(r2), H(r3), (sv && strcmp(sv, "hello") == 0), H(r4), fo ? (int)*fo : -1);
        return;
    }
    case 9: { /* NmHeapAllocate / Size / Reallocate / Free / UsedEntry */
        DWORD sz1 = 64u + (a & 63u), sz2 = sz1 * 2u;
        void *p = p_NmHeapAllocate ? p_NmHeapAllocate(sz1) : NULL;
        DWORD gs1 = (p && p_NmHeapSize) ? p_NmHeapSize(p) : 0u;
        void *p2 = (p && p_NmHeapReallocate) ? p_NmHeapReallocate(p, sz2) : NULL;
        if (p2) p = p2;
        DWORD gs2 = (p && p_NmHeapSize) ? p_NmHeapSize(p) : 0u;
        BOOL add1 = (p && p_NmAddUsedEntry) ? p_NmAddUsedEntry(p) : FALSE;
        BOOL rem1 = (p && p_NmRemoveUsedEntry) ? p_NmRemoveUsedEntry(p) : FALSE;
        BOOL fr = (p && p_NmHeapFree) ? p_NmHeapFree(p) : FALSE;
        BOOL fr_null = p_NmHeapFree ? p_NmHeapFree(NULL) : FALSE;
        snprintf(out, cap, "npp9:%d:%d:%d:%d:%d:%d:%d:%d",
                 p != NULL, gs1 == sz1, p2 != NULL, gs2 == sz2, add1 ? 1 : 0, rem1 ? 1 : 0, fr ? 1 : 0, fr_null ? 1 : 0);
        return;
    }
    }
}

static void fuzz_s107_npptools(void)
{
    volatile int ok = 0;
    GUARD_TRY
    g_npptools = LoadLibraryA("npptools.dll");
    if (g_npptools) {
        LOAD(g_npptools, CreateBlob);
        LOAD(g_npptools, DestroyBlob);
        LOAD(g_npptools, DuplicateBlob);
        LOAD(g_npptools, LockBlob);
        LOAD(g_npptools, UnlockBlob);
        LOAD(g_npptools, MergeBlob);
        LOAD(g_npptools, RemoveFromBlob);
        LOAD(g_npptools, SetStringInBlob);
        LOAD(g_npptools, GetStringFromBlob);
        LOAD(g_npptools, GetStringsFromBlob);
        LOAD(g_npptools, SetBoolInBlob);
        LOAD(g_npptools, GetBoolFromBlob);
        LOAD(g_npptools, SetDwordInBlob);
        LOAD(g_npptools, GetDwordFromBlob);
        LOAD(g_npptools, SetMacAddressInBlob);
        LOAD(g_npptools, GetMacAddressFromBlob);
        LOAD(g_npptools, SetClassIDInBlob);
        LOAD(g_npptools, GetClassIDFromBlob);
        LOAD(g_npptools, SetNetworkInfoInBlob);
        LOAD(g_npptools, GetNetworkInfoFromBlob);
        LOAD(g_npptools, GetNPPMacTypeAsNumber);
        LOAD(g_npptools, IsRemoteNPP);
        LOAD(g_npptools, SetNPPEtypeSapFilter);
        LOAD(g_npptools, GetNPPEtypeSapFilter);
        LOAD(g_npptools, SetNPPTriggerInBlob);
        LOAD(g_npptools, GetNPPTriggerFromBlob);
        LOAD(g_npptools, MarshalBlob);
        LOAD(g_npptools, UnMarshalBlob);
        LOAD(g_npptools, WriteBlobToFile);
        LOAD(g_npptools, ReadBlobFromFile);
        LOAD(g_npptools, WriteCrackedBlobToFile);
        LOAD(g_npptools, FindUnknownBlobCategories);
        LOAD(g_npptools, FindUnknownBlobTags);
        LOAD(g_npptools, FilterNPPBlob);
        LOAD(g_npptools, FindOneOf);
        LOAD(g_npptools, NmHeapAllocate);
        LOAD(g_npptools, NmHeapFree);
        LOAD(g_npptools, NmHeapReallocate);
        LOAD(g_npptools, NmHeapSize);
        LOAD(g_npptools, NmHeapSetMaxSize);
        LOAD(g_npptools, NmAddUsedEntry);
        LOAD(g_npptools, NmRemoveUsedEntry);
        ok = 1;
    }
    GUARD_END

    run_domain("s107_npptools", 0x1070202ULL, 10, ok, "MISSING_DLL", d2_step);
}

/* ============================================================================
 * DOMAIN 3: fuzz.s107_wdscore (200 steps) - wdscore.dll
 * ============================================================================ */

typedef struct {
    DWORD dwType;
    DWORD cbSize;
    union {
        DWORD dwVal;
        ULONGLONG ullVal;
        void *pvData;
    } u;
    BYTE _pad[48];
} S107_WDS_DATA;

static HMODULE g_wdscore;
static void *(WINAPI *p_CurrentIP)(void);
static BOOL  (WINAPI *p_WdsEnableDiagnosticMode)(BOOL);
static BOOL  (WINAPI *p_WdsIsDiagnosticModeEnabled)(void);
static DWORD (WINAPI *p_WdsGetAssertFlags)(void);
static DWORD (WINAPI *p_WdsSetAssertFlags)(DWORD);
static void *(WINAPI *p_WdsGetPointer)(DWORD);
static BOOL  (WINAPI *p_StartMajorTask)(const WCHAR *);
static BOOL  (WINAPI *p_EndMajorTask)(void);
static const WCHAR *(WINAPI *p_GetMajorTask)(void);
static const char  *(WINAPI *p_GetMajorTaskA)(void);
static BOOL  (WINAPI *p_StartMinorTask)(const WCHAR *);
static BOOL  (WINAPI *p_EndMinorTask)(void);
static const WCHAR *(WINAPI *p_GetMinorTask)(void);
static const char  *(WINAPI *p_GetMinorTaskA)(void);
static BOOL  (WINAPI *p_WdsInitializeDataUInt32)(void *, DWORD);
static BOOL  (WINAPI *p_WdsInitializeDataUInt64)(void *, ULONGLONG);
static BOOL  (WINAPI *p_WdsInitializeDataStringA)(void *, const char *);
static BOOL  (WINAPI *p_WdsInitializeDataStringW)(void *, const WCHAR *);
static BOOL  (WINAPI *p_WdsInitializeDataBinary)(void *, const void *, DWORD);
static BOOL  (WINAPI *p_WdsDuplicateData)(const void *, void *);
static BOOL  (WINAPI *p_WdsFreeData)(void *);
static void *(WINAPI *p_WdsAllocCollection)(void);
static BOOL  (WINAPI *p_WdsFreeCollection)(void *);
static BOOL  (WINAPI *p_WdsCollectionAddValue)(void *, const void *, DWORD);
static BOOL  (WINAPI *p_WdsCollectionGetValue)(void *, DWORD, void *);
static BOOL  (WINAPI *p_WdsPackCollection)(void *, void *);
static void *(WINAPI *p_WdsUnpackCollection)(const void *);
static void *(WINAPI *p_WdsCreateBlackboard)(const WCHAR *, DWORD, DWORD);
static BOOL  (WINAPI *p_WdsDestroyBlackboard)(void *);
static BOOL  (WINAPI *p_WdsValidBlackboard)(void *);
static BOOL  (WINAPI *p_WdsSetBlackboardValue)(void *, const WCHAR *, const WCHAR *, const void *);
static BOOL  (WINAPI *p_WdsGetBlackboardValue)(void *, const WCHAR *, const WCHAR *, void *);
static BOOL  (WINAPI *p_WdsGetBlackboardStringA)(void *, const WCHAR *, const WCHAR *, char *, DWORD);
static BOOL  (WINAPI *p_WdsGetBlackboardStringW)(void *, const WCHAR *, const WCHAR *, WCHAR *, DWORD);
static BOOL  (WINAPI *p_WdsGetBlackboardUintPtr)(void *, const WCHAR *, const WCHAR *, ULONG_PTR *);
static BOOL  (WINAPI *p_WdsDeleteBlackboardValue)(void *, const WCHAR *, const WCHAR *);
static BOOL  (WINAPI *p_WdsLockBlackboardValue)(void *, const WCHAR *, const WCHAR *, DWORD);
static BOOL  (WINAPI *p_WdsCopyBlackboardItems)(void *, void *, const WCHAR *, DWORD);
static void *(__cdecl *p_ConstructPartialMsgIfA)(BOOL, DWORD, const char *, ...);
static void *(__cdecl *p_ConstructPartialMsgIfW)(BOOL, DWORD, const WCHAR *, ...);
static void *(WINAPI *p_ConstructPartialMsgVA)(DWORD, const char *, va_list);
static void *(WINAPI *p_ConstructPartialMsgVW)(DWORD, const WCHAR *, va_list);
static void *(WINAPI *p_WdsGetSetupLog)(void);
static BOOL  (WINAPI *p_WdsSetupLogInit)(HMODULE, DWORD, const WCHAR *);
static BOOL  (WINAPI *p_WdsSetupLogDestroy)(void);
static HRESULT (WINAPI *p_WdsLogCreate)(const WCHAR *, DWORD, void **);
static HRESULT (WINAPI *p_WdsLogDestroy)(void *);
static void *(WINAPI *p_WdsSeqAlloc)(SIZE_T, DWORD);
static BOOL  (WINAPI *p_WdsSeqFree)(void *);
static BOOL  (WINAPI *p_WdsGetCurrentExecutionGroup)(DWORD *, DWORD *);
static void  (WINAPI *p_WdsLockExecutionGroup)(void);
static void  (WINAPI *p_WdsUnlockExecutionGroup)(void);

static SW_NOINLINE void *call_wds_va(DWORD sev, const char *fmt, ...)
{
    va_list ap;
    void *r;
    va_start(ap, fmt);
    r = p_ConstructPartialMsgVA(sev, fmt, ap);
    va_end(ap);
    return r;
}

static SW_NOINLINE void *call_wds_vw(DWORD sev, const WCHAR *fmt, ...)
{
    va_list ap;
    void *r;
    va_start(ap, fmt);
    r = p_ConstructPartialMsgVW(sev, fmt, ap);
    va_end(ap);
    return r;
}

static void d3_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* Export presence + CurrentIP + exported globals */
        static const char *const exps[18] = {
            "WdsSetupLogInit", "WdsSetupLogDestroy", "WdsGenericSetupLogInit", "WdsGetSetupLog",
            "WdsSetupLogMessageA", "WdsSetupLogMessageW", "WdsSetLogMessageA", "WdsSetLogMessageW",
            "ConstructPartialMsgVA", "ConstructPartialMsgVW", "ConstructPartialMsgIfA", "ConstructPartialMsgIfW",
            "CurrentIP", "WdsTempDir", "WdsGetTempDir", "WdsAllocCollection", "g_Kernel32", "g_bEnableDiagnosticMode"
        };
        unsigned long mask = probe_exports_mask(g_wdscore, exps, 18);
        void *ip = p_CurrentIP ? p_CurrentIP() : NULL;
        HMODULE *pk32 = (HMODULE *)GetProcAddress(g_wdscore, "g_Kernel32");
        int k32_eq = (pk32 && *pk32 == GetModuleHandleA("kernel32.dll"));
        snprintf(out, cap, "wds0:%05lX:%d:%d", mask, ip != NULL, k32_eq);
        return;
    }
    case 1: { /* DiagnosticMode + AssertFlags + WdsGetPointer */
        BOOL orig = p_WdsIsDiagnosticModeEnabled ? p_WdsIsDiagnosticModeEnabled() : FALSE;
        BOOL s1 = p_WdsEnableDiagnosticMode ? p_WdsEnableDiagnosticMode(TRUE) : FALSE;
        BOOL d1 = p_WdsIsDiagnosticModeEnabled ? p_WdsIsDiagnosticModeEnabled() : FALSE;
        BOOL s2 = p_WdsEnableDiagnosticMode ? p_WdsEnableDiagnosticMode(orig) : FALSE;
        DWORD af0 = p_WdsGetAssertFlags ? p_WdsGetAssertFlags() : 0u;
        DWORD af_prev = p_WdsSetAssertFlags ? p_WdsSetAssertFlags(0x5u) : 0u;
        DWORD af1 = p_WdsGetAssertFlags ? p_WdsGetAssertFlags() : 0u;
        if (p_WdsSetAssertFlags) p_WdsSetAssertFlags(af0);
        void *pt = p_WdsGetPointer ? p_WdsGetPointer(0xFFFFu) : NULL;
        snprintf(out, cap, "wds1:%d:%d:%d:%d:%d:%lX:%d",
                 orig ? 1 : 0, s1 ? 1 : 0, d1 ? 1 : 0, s2 ? 1 : 0, af_prev == af0, H(af1), pt != NULL);
        return;
    }
    case 2: { /* Major/Minor task stack */
        BOOL sm = p_StartMajorTask ? p_StartMajorTask(L"Major107") : FALSE;
        const WCHAR *gmw = p_GetMajorTask ? p_GetMajorTask() : NULL;
        const char  *gma = p_GetMajorTaskA ? p_GetMajorTaskA() : NULL;
        BOOL sn = p_StartMinorTask ? p_StartMinorTask(L"Minor107") : FALSE;
        const WCHAR *gnw = p_GetMinorTask ? p_GetMinorTask() : NULL;
        const char  *gna = p_GetMinorTaskA ? p_GetMinorTaskA() : NULL;
        BOOL en1 = p_EndMinorTask ? p_EndMinorTask() : FALSE;
        BOOL en2 = p_EndMinorTask ? p_EndMinorTask() : FALSE;
        BOOL em1 = p_EndMajorTask ? p_EndMajorTask() : FALSE;
        BOOL em2 = p_EndMajorTask ? p_EndMajorTask() : FALSE;
        snprintf(out, cap, "wds2:%d:%d:%d:%d:%d:%d:%d:%d:%d:%d",
                 sm ? 1 : 0, (gmw && wcscmp(gmw, L"Major107") == 0), (gma && strcmp(gma, "Major107") == 0),
                 sn ? 1 : 0, (gnw && wcscmp(gnw, L"Minor107") == 0), (gna && strcmp(gna, "Minor107") == 0),
                 en1 ? 1 : 0, en2 ? 1 : 0, em1 ? 1 : 0, em2 ? 1 : 0);
        return;
    }
    case 3: { /* WdsInitializeData* / WdsDuplicateData / WdsFreeData */
        S107_WDS_DATA d1, d2, d3, d4, dup;
        memset(&d1, 0, sizeof(d1)); memset(&d2, 0, sizeof(d2));
        memset(&d3, 0, sizeof(d3)); memset(&d4, 0, sizeof(d4)); memset(&dup, 0, sizeof(dup));
        BYTE bin[4] = { 1, 2, 3, 4 };
        BOOL r1 = p_WdsInitializeDataUInt32 ? p_WdsInitializeDataUInt32(&d1, 0x1073u) : FALSE;
        BOOL r2 = p_WdsInitializeDataUInt64 ? p_WdsInitializeDataUInt64(&d2, 0x107300002222ULL) : FALSE;
        BOOL r3 = p_WdsInitializeDataStringW ? p_WdsInitializeDataStringW(&d3, L"WdsVal") : FALSE;
        BOOL r4 = p_WdsInitializeDataBinary ? p_WdsInitializeDataBinary(&d4, bin, 4) : FALSE;
        BOOL r5 = (r3 && p_WdsDuplicateData) ? p_WdsDuplicateData(&d3, &dup) : FALSE;
        BOOL f1 = p_WdsFreeData ? p_WdsFreeData(&d3) : FALSE;
        BOOL f2 = p_WdsFreeData ? p_WdsFreeData(&d4) : FALSE;
        int smatch = 0;
        if (r5 && dup.dwType == 5 && (uintptr_t)dup.u.pvData >= 0x10000u)
            smatch = (wcscmp((const WCHAR *)dup.u.pvData, L"WdsVal") == 0);
        BOOL f3 = p_WdsFreeData ? p_WdsFreeData(&dup) : FALSE;
        BOOL r_null = p_WdsInitializeDataUInt32 ? p_WdsInitializeDataUInt32(NULL, 1) : FALSE;
        snprintf(out, cap, "wds3:%d:%lu:%d:%d:%d:%d:%d:%d:%d:%d:%d",
                 r1 ? 1 : 0, H(d1.dwType), r2 ? 1 : 0, r3 ? 1 : 0, r4 ? 1 : 0, r5 ? 1 : 0,
                 smatch, f1 ? 1 : 0, f2 ? 1 : 0, f3 ? 1 : 0, r_null ? 1 : 0);
        return;
    }
    case 4: { /* WdsAllocCollection / AddValue / GetValue / FreeCollection */
        void *col = p_WdsAllocCollection ? p_WdsAllocCollection() : NULL;
        S107_WDS_DATA d1, dout;
        memset(&d1, 0, sizeof(d1)); memset(&dout, 0, sizeof(dout));
        if (p_WdsInitializeDataUInt32) p_WdsInitializeDataUInt32(&d1, (DWORD)(a & 0xFFFFu));
        BOOL r1 = (col && p_WdsCollectionAddValue) ? p_WdsCollectionAddValue(col, &d1, 0) : FALSE;
        BOOL r2 = (col && p_WdsCollectionGetValue) ? p_WdsCollectionGetValue(col, 0, &dout) : FALSE;
        BOOL r3 = (col && p_WdsCollectionGetValue) ? p_WdsCollectionGetValue(col, 99, &dout) : FALSE;
        BOOL r4 = (col && p_WdsFreeCollection) ? p_WdsFreeCollection(col) : FALSE;
        BOOL r5 = p_WdsFreeCollection ? p_WdsFreeCollection(NULL) : FALSE;
        snprintf(out, cap, "wds4:%d:%d:%d:%d:%d:%d:%d",
                 col != NULL, r1 ? 1 : 0, r2 ? 1 : 0, dout.u.dwVal == (DWORD)(a & 0xFFFFu),
                 r3 ? 1 : 0, r4 ? 1 : 0, r5 ? 1 : 0);
        return;
    }
    case 5: { /* WdsPackCollection / WdsUnpackCollection */
        void *col = p_WdsAllocCollection ? p_WdsAllocCollection() : NULL;
        S107_WDS_DATA d1, dpack, dout;
        memset(&d1, 0, sizeof(d1)); memset(&dpack, 0, sizeof(dpack)); memset(&dout, 0, sizeof(dout));
        if (p_WdsInitializeDataUInt32) p_WdsInitializeDataUInt32(&d1, 0xCAFE1075u);
        if (col && p_WdsCollectionAddValue) p_WdsCollectionAddValue(col, &d1, 0);
        BOOL pk = (col && p_WdsPackCollection) ? p_WdsPackCollection(col, &dpack) : FALSE;
        void *col2 = (pk && p_WdsUnpackCollection) ? p_WdsUnpackCollection(&dpack) : NULL;
        BOOL g0 = (col2 && p_WdsCollectionGetValue) ? p_WdsCollectionGetValue(col2, 0, &dout) : FALSE;
        void *bad = p_WdsUnpackCollection ? p_WdsUnpackCollection(NULL) : NULL;
        if (pk && p_WdsFreeData) p_WdsFreeData(&dpack);
        if (col2 && p_WdsFreeCollection) p_WdsFreeCollection(col2);
        if (col && p_WdsFreeCollection) p_WdsFreeCollection(col);
        snprintf(out, cap, "wds5:%d:%d:%d:%d:%d", pk ? 1 : 0, col2 != NULL, g0 ? 1 : 0, dout.u.dwVal == 0xCAFE1075u, bad != NULL);
        return;
    }
    case 6: { /* Blackboard create/set/get/destroy */
        void *bb = p_WdsCreateBlackboard ? p_WdsCreateBlackboard(NULL, 0, 0) : NULL;
        BOOL v1 = (bb && p_WdsValidBlackboard) ? p_WdsValidBlackboard(bb) : FALSE;
        S107_WDS_DATA ds, du;
        memset(&ds, 0, sizeof(ds)); memset(&du, 0, sizeof(du));
        if (p_WdsInitializeDataStringW) p_WdsInitializeDataStringW(&ds, L"Val107");
        if (p_WdsInitializeDataUInt32) p_WdsInitializeDataUInt32(&du, 0xBEEF1076u);
        BOOL s1 = (bb && p_WdsSetBlackboardValue) ? p_WdsSetBlackboardValue(bb, L"NS", L"SKey", &ds) : FALSE;
        BOOL s2 = (bb && p_WdsSetBlackboardValue) ? p_WdsSetBlackboardValue(bb, L"NS", L"NKey", &du) : FALSE;
        char sa[32] = {0}; WCHAR sw[32] = {0}; ULONG_PTR up = 0;
        BOOL g1 = (bb && p_WdsGetBlackboardStringA) ? p_WdsGetBlackboardStringA(bb, L"ns", L"skey", sa, 32) : FALSE;
        BOOL g2 = (bb && p_WdsGetBlackboardStringW) ? p_WdsGetBlackboardStringW(bb, L"NS", L"SKey", sw, 32) : FALSE;
        BOOL g3 = (bb && p_WdsGetBlackboardUintPtr) ? p_WdsGetBlackboardUintPtr(bb, L"NS", L"NKey", &up) : FALSE;
        if (p_WdsFreeData) p_WdsFreeData(&ds);
        BOOL d1 = (bb && p_WdsDestroyBlackboard) ? p_WdsDestroyBlackboard(bb) : FALSE;
        BOOL vnull = p_WdsValidBlackboard ? p_WdsValidBlackboard(NULL) : FALSE;
        snprintf(out, cap, "wds6:%d:%d:%d:%d:%d:%d:%d:%d:%d:%d",
                 v1 ? 1 : 0, s1 ? 1 : 0, s2 ? 1 : 0,
                 (g1 && strcmp(sa, "Val107") == 0), (g2 && wcscmp(sw, L"Val107") == 0),
                 (g3 && up == 0xBEEF1076u), d1 ? 1 : 0, vnull ? 1 : 0, bb != NULL, 0);
        return;
    }
    case 7: { /* Blackboard lock/delete/copy */
        void *bb1 = p_WdsCreateBlackboard ? p_WdsCreateBlackboard(NULL, 0, 0) : NULL;
        void *bb2 = p_WdsCreateBlackboard ? p_WdsCreateBlackboard(NULL, 0, 0) : NULL;
        S107_WDS_DATA du;
        memset(&du, 0, sizeof(du));
        if (p_WdsInitializeDataUInt32) p_WdsInitializeDataUInt32(&du, 0x4242u);
        if (bb1 && p_WdsSetBlackboardValue) {
            p_WdsSetBlackboardValue(bb1, L"NS", L"K1", &du);
            p_WdsSetBlackboardValue(bb1, L"NS", L"K2", &du);
        }
        BOOL lk = (bb1 && p_WdsLockBlackboardValue) ? p_WdsLockBlackboardValue(bb1, L"NS", L"K1", 0) : FALSE;
        BOOL dl1 = (bb1 && p_WdsDeleteBlackboardValue) ? p_WdsDeleteBlackboardValue(bb1, L"NS", L"K1") : FALSE;
        BOOL dl2 = (bb1 && p_WdsDeleteBlackboardValue) ? p_WdsDeleteBlackboardValue(bb1, L"NS", L"K2") : FALSE;
        BOOL cp = (bb1 && bb2 && p_WdsCopyBlackboardItems) ? p_WdsCopyBlackboardItems(bb1, bb2, L"NS", 0) : FALSE;
        ULONG_PTR up = 0;
        BOOL g1 = (bb2 && p_WdsGetBlackboardUintPtr) ? p_WdsGetBlackboardUintPtr(bb2, L"NS", L"K1", &up) : FALSE;
        if (bb1 && p_WdsDestroyBlackboard) p_WdsDestroyBlackboard(bb1);
        if (bb2 && p_WdsDestroyBlackboard) p_WdsDestroyBlackboard(bb2);
        snprintf(out, cap, "wds7:%d:%d:%d:%d:%d:%d", lk ? 1 : 0, dl1 ? 1 : 0, dl2 ? 1 : 0, cp ? 1 : 0, g1 ? 1 : 0, up == 0x4242u);
        return;
    }
    case 8: { /* ConstructPartialMsgIf(FALSE) + WdsGetSetupLog + WdsLogCreate/Destroy in scratch */
        void *m1 = p_ConstructPartialMsgIfA ? p_ConstructPartialMsgIfA(FALSE, 1, "skip %d", 1) : (void *)(uintptr_t)1;
        void *m2 = p_ConstructPartialMsgIfW ? p_ConstructPartialMsgIfW(FALSE, 1, L"skip %d", 1) : (void *)(uintptr_t)1;
        void *sl = p_WdsGetSetupLog ? p_WdsGetSetupLog() : NULL;
        WCHAR lf[MAX_PATH];
        _snwprintf(lf, MAX_PATH, L"%swds_%u.log", g_scratch, (unsigned)(a & 3u));
        lf[MAX_PATH - 1] = 0;
        void *hlog = NULL;
        HRESULT hr1 = p_WdsLogCreate ? p_WdsLogCreate(lf, 0, &hlog) : E_NOTIMPL;
        HRESULT hr2 = (SUCCEEDED(hr1) && hlog && p_WdsLogDestroy) ? p_WdsLogDestroy(hlog) : E_NOTIMPL;
        HRESULT hr_null = p_WdsLogCreate ? p_WdsLogCreate(NULL, 0, NULL) : E_NOTIMPL;
        DeleteFileW(lf);
        void *va = ((b & 1) && p_ConstructPartialMsgVA) ? call_wds_va(0x04000000u, "n=%d", 7) : NULL;
        void *vw = (!(b & 1) && p_ConstructPartialMsgVW) ? call_wds_vw(0x04000000u, L"w=%d", 9) : NULL;
        snprintf(out, cap, "wds8:%d:%d:%d:%08lX:%08lX:%08lX:%d:%d",
                 m1 == NULL, m2 == NULL, sl != NULL, H(hr1), H(hr2), H(hr_null), va != NULL, vw != NULL);
        return;
    }
    case 9: { /* WdsSeqAlloc/Free + ExecutionGroup lock/unlock + NULL checks */
        void *sq = p_WdsSeqAlloc ? p_WdsSeqAlloc(64u + (a & 63u), 0) : NULL;
        BOOL sf = (sq && p_WdsSeqFree) ? p_WdsSeqFree(sq) : FALSE;
        BOOL sf_null = p_WdsSeqFree ? p_WdsSeqFree(NULL) : FALSE;
        DWORD grp = 99, fl = 99;
        BOOL eg = p_WdsGetCurrentExecutionGroup ? p_WdsGetCurrentExecutionGroup(&grp, &fl) : FALSE;
        int has_lk = (p_WdsLockExecutionGroup != NULL && p_WdsUnlockExecutionGroup != NULL);
        if (has_lk) {
            p_WdsLockExecutionGroup();
            p_WdsUnlockExecutionGroup();
        }
        snprintf(out, cap, "wds9:%d:%d:%d:%d:%d", sq != NULL, sf ? 1 : 0, sf_null ? 1 : 0, eg ? 1 : 0, has_lk);
        return;
    }
    }
}

static void fuzz_s107_wdscore(void)
{
    volatile int ok = 0;
    GUARD_TRY
    g_wdscore = LoadLibraryA("wdscore.dll");
    if (g_wdscore) {
        LOAD(g_wdscore, CurrentIP);
        LOAD(g_wdscore, WdsEnableDiagnosticMode);
        LOAD(g_wdscore, WdsIsDiagnosticModeEnabled);
        LOAD(g_wdscore, WdsGetAssertFlags);
        LOAD(g_wdscore, WdsSetAssertFlags);
        LOAD(g_wdscore, WdsGetPointer);
        LOAD(g_wdscore, StartMajorTask);
        LOAD(g_wdscore, EndMajorTask);
        LOAD(g_wdscore, GetMajorTask);
        LOAD(g_wdscore, GetMajorTaskA);
        LOAD(g_wdscore, StartMinorTask);
        LOAD(g_wdscore, EndMinorTask);
        LOAD(g_wdscore, GetMinorTask);
        LOAD(g_wdscore, GetMinorTaskA);
        LOAD(g_wdscore, WdsInitializeDataUInt32);
        LOAD(g_wdscore, WdsInitializeDataUInt64);
        LOAD(g_wdscore, WdsInitializeDataStringA);
        LOAD(g_wdscore, WdsInitializeDataStringW);
        LOAD(g_wdscore, WdsInitializeDataBinary);
        LOAD(g_wdscore, WdsDuplicateData);
        LOAD(g_wdscore, WdsFreeData);
        LOAD(g_wdscore, WdsAllocCollection);
        LOAD(g_wdscore, WdsFreeCollection);
        LOAD(g_wdscore, WdsCollectionAddValue);
        LOAD(g_wdscore, WdsCollectionGetValue);
        LOAD(g_wdscore, WdsPackCollection);
        LOAD(g_wdscore, WdsUnpackCollection);
        LOAD(g_wdscore, WdsCreateBlackboard);
        LOAD(g_wdscore, WdsDestroyBlackboard);
        LOAD(g_wdscore, WdsValidBlackboard);
        LOAD(g_wdscore, WdsSetBlackboardValue);
        LOAD(g_wdscore, WdsGetBlackboardValue);
        LOAD(g_wdscore, WdsGetBlackboardStringA);
        LOAD(g_wdscore, WdsGetBlackboardStringW);
        LOAD(g_wdscore, WdsGetBlackboardUintPtr);
        LOAD(g_wdscore, WdsDeleteBlackboardValue);
        LOAD(g_wdscore, WdsLockBlackboardValue);
        LOAD(g_wdscore, WdsCopyBlackboardItems);
        LOAD(g_wdscore, ConstructPartialMsgIfA);
        LOAD(g_wdscore, ConstructPartialMsgIfW);
        LOAD(g_wdscore, ConstructPartialMsgVA);
        LOAD(g_wdscore, ConstructPartialMsgVW);
        LOAD(g_wdscore, WdsGetSetupLog);
        LOAD(g_wdscore, WdsSetupLogInit);
        LOAD(g_wdscore, WdsSetupLogDestroy);
        LOAD(g_wdscore, WdsLogCreate);
        LOAD(g_wdscore, WdsLogDestroy);
        LOAD(g_wdscore, WdsSeqAlloc);
        LOAD(g_wdscore, WdsSeqFree);
        LOAD(g_wdscore, WdsGetCurrentExecutionGroup);
        LOAD(g_wdscore, WdsLockExecutionGroup);
        LOAD(g_wdscore, WdsUnlockExecutionGroup);
        ok = 1;
    }
    GUARD_END

    run_domain("s107_wdscore", 0x1070303ULL, 10, ok, "MISSING_DLL", d3_step);
}

/* ============================================================================
 * DOMAIN 4: fuzz.s107_regapi (200 steps) - regapi.dll (READ-ONLY + INVALID-ARG)
 * ============================================================================ */

static HMODULE g_regapi;
static HANDLE (WINAPI *p_RegOpenServerW)(const WCHAR *);
static HANDLE (WINAPI *p_RegOpenServerA)(const char *);
static BOOL   (WINAPI *p_RegCloseServer)(HANDLE);
static DWORD  (WINAPI *p_RegBuildNumberQuery)(HANDLE, DWORD *);
static DWORD  (WINAPI *p_RegGetTServerVersion)(HANDLE, DWORD *);
static BOOL   (WINAPI *p_RegIsTServer)(const WCHAR *);
static BOOL   (WINAPI *p_RegIsMachineInHelpMode)(void);
static BOOL   (WINAPI *p_RegDenyTSConnectionsPolicy)(void);
static DWORD  (WINAPI *p_RegIsMachinePolicyAllowHelp)(DWORD *);
static DWORD  (WINAPI *p_RegQueryOEMId)(WCHAR *, DWORD);
static DWORD  (WINAPI *p_RegQueryUtilityCommandList)(DWORD *, WCHAR ***);
static DWORD  (WINAPI *p_RegFreeUtilityCommandList)(WCHAR **);
static DWORD  (WINAPI *p_RegWinStationEnumerateW)(HANDLE, DWORD *, DWORD *, WCHAR *, DWORD *);
static DWORD  (WINAPI *p_RegWinStationEnumerateA)(HANDLE, DWORD *, DWORD *, char *, DWORD *);
static DWORD  (WINAPI *p_RegWinStationQueryW)(HANDLE, const WCHAR *, void *, DWORD, DWORD *);
static DWORD  (WINAPI *p_RegWinStationQueryA)(HANDLE, const char *, void *, DWORD, DWORD *);
static DWORD  (WINAPI *p_RegWinStationQueryEx)(HANDLE, const WCHAR *, void *, DWORD, DWORD *, BOOL);
static DWORD  (WINAPI *p_RegWinStationQueryNumValueW)(HANDLE, const WCHAR *, const WCHAR *, DWORD *);
static DWORD  (WINAPI *p_RegWinStationQueryValueW)(HANDLE, const WCHAR *, const WCHAR *, WCHAR *, DWORD, DWORD *);
static DWORD  (WINAPI *p_RegWinStationQueryDefaultSecurity)(void *, DWORD, DWORD *);
static DWORD  (WINAPI *p_RegConsoleShadowQueryW)(HANDLE, const WCHAR *, DWORD *);
static DWORD  (WINAPI *p_RegDefaultUserConfigQueryW)(const WCHAR *, void *, DWORD, DWORD *);
static DWORD  (WINAPI *p_RegDefaultUserConfigQueryA)(const char *, void *, DWORD, DWORD *);
static DWORD  (WINAPI *p_RegUserConfigQuery)(const WCHAR *, const WCHAR *, void *, DWORD, DWORD *);
static DWORD  (WINAPI *p_RegCdEnumerateW)(HANDLE, DWORD *, DWORD *, WCHAR *, DWORD *);
static DWORD  (WINAPI *p_RegPdEnumerateW)(HANDLE, DWORD *, DWORD *, WCHAR *, DWORD *);
static DWORD  (WINAPI *p_RegWdEnumerateW)(HANDLE, DWORD *, DWORD *, WCHAR *, DWORD *);

/* Isolate each undocumented regapi call in its own frame-pointer-guarded helper. */
static SW_NOINLINE HANDLE r_open_w(const WCHAR *s) { return p_RegOpenServerW ? p_RegOpenServerW(s) : NULL; }
static SW_NOINLINE HANDLE r_open_a(const char *s)  { return p_RegOpenServerA ? p_RegOpenServerA(s) : NULL; }
static SW_NOINLINE BOOL   r_close(HANDLE h)        { return p_RegCloseServer ? p_RegCloseServer(h) : FALSE; }
static SW_NOINLINE DWORD  r_build(HANDLE h, DWORD *b) { return p_RegBuildNumberQuery ? p_RegBuildNumberQuery(h, b) : 0xFFFFu; }
static SW_NOINLINE DWORD  r_ver(HANDLE h, DWORD *v)   { return p_RegGetTServerVersion ? p_RegGetTServerVersion(h, v) : 0xFFFFu; }
static SW_NOINLINE BOOL   r_ists(const WCHAR *s)      { return p_RegIsTServer ? p_RegIsTServer(s) : FALSE; }
static SW_NOINLINE BOOL   r_help(void)                { return p_RegIsMachineInHelpMode ? p_RegIsMachineInHelpMode() : FALSE; }
static SW_NOINLINE BOOL   r_deny(void)                { return p_RegDenyTSConnectionsPolicy ? p_RegDenyTSConnectionsPolicy() : FALSE; }
static SW_NOINLINE DWORD  r_allow(DWORD *p)           { return p_RegIsMachinePolicyAllowHelp ? p_RegIsMachinePolicyAllowHelp(p) : 0xFFFFu; }
static SW_NOINLINE DWORD  r_ws_enum_w(HANDLE h, DWORD *i, DWORD *e, WCHAR *b, DWORD *cb) { return p_RegWinStationEnumerateW ? p_RegWinStationEnumerateW(h, i, e, b, cb) : 0xFFFFu; }
static SW_NOINLINE DWORD  r_ws_enum_a(HANDLE h, DWORD *i, DWORD *e, char *b, DWORD *cb)  { return p_RegWinStationEnumerateA ? p_RegWinStationEnumerateA(h, i, e, b, cb) : 0xFFFFu; }
static SW_NOINLINE DWORD  r_ws_qry_w(HANDLE h, const WCHAR *n, void *p, DWORD cb, DWORD *r) { return p_RegWinStationQueryW ? p_RegWinStationQueryW(h, n, p, cb, r) : 0xFFFFu; }
static SW_NOINLINE DWORD  r_ws_qry_a(HANDLE h, const char *n, void *p, DWORD cb, DWORD *r)  { return p_RegWinStationQueryA ? p_RegWinStationQueryA(h, n, p, cb, r) : 0xFFFFu; }
static SW_NOINLINE DWORD  r_ws_qnum(HANDLE h, const WCHAR *n, const WCHAR *v, DWORD *o)     { return p_RegWinStationQueryNumValueW ? p_RegWinStationQueryNumValueW(h, n, v, o) : 0xFFFFu; }
static SW_NOINLINE DWORD  r_ws_qval(HANDLE h, const WCHAR *n, const WCHAR *v, WCHAR *b, DWORD cb, DWORD *r) { return p_RegWinStationQueryValueW ? p_RegWinStationQueryValueW(h, n, v, b, cb, r) : 0xFFFFu; }
static SW_NOINLINE DWORD  r_shadow_w(HANDLE h, const WCHAR *n, DWORD *o)                    { return p_RegConsoleShadowQueryW ? p_RegConsoleShadowQueryW(h, n, o) : 0xFFFFu; }
static SW_NOINLINE DWORD  r_def_uc_w(const WCHAR *s, void *p, DWORD cb, DWORD *r)           { return p_RegDefaultUserConfigQueryW ? p_RegDefaultUserConfigQueryW(s, p, cb, r) : 0xFFFFu; }
static SW_NOINLINE DWORD  r_def_uc_a(const char *s, void *p, DWORD cb, DWORD *r)            { return p_RegDefaultUserConfigQueryA ? p_RegDefaultUserConfigQueryA(s, p, cb, r) : 0xFFFFu; }
static SW_NOINLINE DWORD  r_uc_qry(const WCHAR *s, const WCHAR *u, void *p, DWORD cb, DWORD *r) { return p_RegUserConfigQuery ? p_RegUserConfigQuery(s, u, p, cb, r) : 0xFFFFu; }
static SW_NOINLINE DWORD  r_def_sec(void *p, DWORD cb, DWORD *r)                            { return p_RegWinStationQueryDefaultSecurity ? p_RegWinStationQueryDefaultSecurity(p, cb, r) : 0xFFFFu; }
static SW_NOINLINE DWORD  r_qry_cmd(DWORD *c, WCHAR ***l)                                   { return p_RegQueryUtilityCommandList ? p_RegQueryUtilityCommandList(c, l) : 0xFFFFu; }
static SW_NOINLINE DWORD  r_free_cmd(WCHAR **l)                                             { return p_RegFreeUtilityCommandList ? p_RegFreeUtilityCommandList(l) : 0xFFFFu; }
static SW_NOINLINE DWORD  r_oem(WCHAR *b, DWORD c)                                          { return p_RegQueryOEMId ? p_RegQueryOEMId(b, c) : 0xFFFFu; }

static void d4_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)b; (void)c; (void)d;
    switch (op) {
    case 0: { /* Export presence mask */
        static const char *const exps[20] = {
            "RegOpenServerW", "RegOpenServerA", "RegCloseServer", "RegBuildNumberQuery",
            "RegGetTServerVersion", "RegIsTServer", "RegQueryOEMId", "RegDenyTSConnectionsPolicy",
            "RegIsMachineInHelpMode", "RegIsMachinePolicyAllowHelp", "RegQueryUtilityCommandList",
            "RegFreeUtilityCommandList", "RegUserConfigQuery", "RegDefaultUserConfigQueryW",
            "RegDefaultUserConfigQueryA", "RegWinStationEnumerateW", "RegWinStationQueryW",
            "RegWinStationQueryNumValueW", "RegWinStationQueryDefaultSecurity", "RegOpenUserConfig"
        };
        unsigned long mask = probe_exports_mask(g_regapi, exps, 20);
        snprintf(out, cap, "reg0:%05lX", mask);
        return;
    }
    case 1: { /* RegOpenServerW/A + RegCloseServer */
        HANDLE h = (a & 1) ? r_open_w(NULL) : r_open_a(NULL);
        BOOL c1 = h ? r_close(h) : FALSE;
        BOOL c_null = r_close(NULL);
        snprintf(out, cap, "reg1:%d:%d:%d", h != NULL, c1 ? 1 : 0, c_null ? 1 : 0);
        return;
    }
    case 2: { /* RegBuildNumberQuery + RegGetTServerVersion (valid vs NULL) */
        HANDLE h = r_open_w(NULL);
        DWORD bld = 0, ver = 0;
        DWORD r1 = h ? r_build(h, &bld) : 0xFFFFu;
        DWORD r2 = h ? r_ver(h, &ver) : 0xFFFFu;
        DWORD r3 = r_build(NULL, &bld);
        DWORD r4 = r_ver(NULL, &ver);
        if (h) r_close(h);
        snprintf(out, cap, "reg2:%lu:%d:%lu:%lX:%lu:%lu", H(r1), bld > 0, H(r2), H(ver), H(r3), H(r4));
        return;
    }
    case 3: { /* Read-only policy/machine queries */
        BOOL ts = r_ists(NULL);
        BOOL hm = r_help();
        BOOL dn = r_deny();
        DWORD al = 99;
        DWORD ra = r_allow(&al);
        snprintf(out, cap, "reg3:%d:%d:%d:%lu:%d", ts ? 1 : 0, hm ? 1 : 0, dn ? 1 : 0, H(ra), al != 99);
        return;
    }
    case 4: { /* RegWinStationEnumerateW/A read-only */
        HANDLE h = r_open_w(NULL);
        DWORD idx = 0, ent = 0;
        WCHAR wbuf[256] = {0};
        char  abuf[256] = {0};
        DWORD cb = (a & 1) ? (DWORD)sizeof(wbuf) : (DWORD)sizeof(abuf);
        DWORD r1 = (a & 1) ? (h ? r_ws_enum_w(h, &idx, &ent, wbuf, &cb) : 0xFFFFu)
                           : (h ? r_ws_enum_a(h, &idx, &ent, abuf, &cb) : 0xFFFFu);
        DWORD r_null = r_ws_enum_w(NULL, NULL, NULL, NULL, NULL);
        if (h) r_close(h);
        snprintf(out, cap, "reg4:%lu:%d:%lu", H(r1), ent > 0, H(r_null));
        return;
    }
    case 5: { /* RegWinStationQueryW/A on nonexistent WinStation + NULL */
        HANDLE h = r_open_w(NULL);
        BYTE buf[64] = {0};
        DWORD ret = 0;
        DWORD r1 = h ? r_ws_qry_w(h, L"NoSuchWS_s107", buf, sizeof(buf), &ret) : 0xFFFFu;
        DWORD r2 = h ? r_ws_qry_a(h, "NoSuchWS_s107", buf, sizeof(buf), &ret) : 0xFFFFu;
        DWORD r3 = r_ws_qry_w(NULL, L"NoSuchWS_s107", buf, sizeof(buf), &ret);
        if (h) r_close(h);
        snprintf(out, cap, "reg5:%lu:%lu:%lu", H(r1), H(r2), H(r3));
        return;
    }
    case 6: { /* RegWinStationQueryNumValueW / QueryValueW / ConsoleShadowQueryW on nonexistent */
        HANDLE h = r_open_w(NULL);
        DWORD num = 0, ret = 0, sh = 0;
        WCHAR vbuf[32] = {0};
        DWORD r1 = h ? r_ws_qnum(h, L"NoSuchWS_s107", L"PortNumber", &num) : 0xFFFFu;
        DWORD r2 = h ? r_ws_qval(h, L"NoSuchWS_s107", L"Comment", vbuf, sizeof(vbuf), &ret) : 0xFFFFu;
        DWORD r3 = h ? r_shadow_w(h, L"NoSuchWS_s107", &sh) : 0xFFFFu;
        DWORD r4 = r_ws_qnum(NULL, NULL, NULL, NULL);
        if (h) r_close(h);
        snprintf(out, cap, "reg6:%lu:%lu:%lu:%lu", H(r1), H(r2), H(r3), H(r4));
        return;
    }
    case 7: { /* RegDefaultUserConfigQueryW/A read-only */
        BYTE buf[2048];
        DWORD ret = 0;
        memset(buf, 0, sizeof(buf));
        DWORD r1 = (a & 1) ? r_def_uc_w(NULL, buf, sizeof(buf), &ret) : r_def_uc_a(NULL, buf, sizeof(buf), &ret);
        DWORD r2 = r_def_uc_w(NULL, NULL, 0, &ret);
        snprintf(out, cap, "reg7:%lu:%d:%lu", H(r1), ret > 0, H(r2));
        return;
    }
    case 8: { /* RegUserConfigQuery nonexistent + RegWinStationQueryDefaultSecurity */
        BYTE buf[2048];
        DWORD ret = 0, sret = 0;
        memset(buf, 0, sizeof(buf));
        DWORD r1 = r_uc_qry(NULL, L"NoSuchUser_s107_xyz", buf, sizeof(buf), &ret);
        DWORD r2 = r_uc_qry(NULL, NULL, NULL, 0, NULL);
        DWORD r3 = r_def_sec(buf, sizeof(buf), &sret);
        DWORD r4 = r_def_sec(NULL, 0, &sret);
        snprintf(out, cap, "reg8:%lu:%lu:%lu:%d:%lu", H(r1), H(r2), H(r3), sret > 0, H(r4));
        return;
    }
    case 9: { /* RegQueryUtilityCommandList + RegQueryOEMId */
        DWORD cnt = 0;
        WCHAR **cmds = NULL;
        DWORD r1 = r_qry_cmd(&cnt, &cmds);
        DWORD r2 = (r1 == 0 && cmds) ? r_free_cmd(cmds) : 0xFFFFu;
        DWORD r3 = r_qry_cmd(NULL, NULL);
        WCHAR oem[64] = {0};
        DWORD r4 = r_oem(oem, 64);
        snprintf(out, cap, "reg9:%lu:%d:%lu:%lu:%lu", H(r1), cnt > 0, H(r2), H(r3), H(r4));
        return;
    }
    }
}

static void fuzz_s107_regapi(void)
{
    volatile int ok = 0;
    GUARD_TRY
    g_regapi = LoadLibraryA("regapi.dll");
    if (g_regapi) {
        LOAD(g_regapi, RegOpenServerW);
        LOAD(g_regapi, RegOpenServerA);
        LOAD(g_regapi, RegCloseServer);
        LOAD(g_regapi, RegBuildNumberQuery);
        LOAD(g_regapi, RegGetTServerVersion);
        LOAD(g_regapi, RegIsTServer);
        LOAD(g_regapi, RegIsMachineInHelpMode);
        LOAD(g_regapi, RegDenyTSConnectionsPolicy);
        LOAD(g_regapi, RegIsMachinePolicyAllowHelp);
        LOAD(g_regapi, RegQueryOEMId);
        LOAD(g_regapi, RegQueryUtilityCommandList);
        LOAD(g_regapi, RegFreeUtilityCommandList);
        LOAD(g_regapi, RegWinStationEnumerateW);
        LOAD(g_regapi, RegWinStationEnumerateA);
        LOAD(g_regapi, RegWinStationQueryW);
        LOAD(g_regapi, RegWinStationQueryA);
        LOAD(g_regapi, RegWinStationQueryEx);
        LOAD(g_regapi, RegWinStationQueryNumValueW);
        LOAD(g_regapi, RegWinStationQueryValueW);
        LOAD(g_regapi, RegWinStationQueryDefaultSecurity);
        LOAD(g_regapi, RegConsoleShadowQueryW);
        LOAD(g_regapi, RegDefaultUserConfigQueryW);
        LOAD(g_regapi, RegDefaultUserConfigQueryA);
        LOAD(g_regapi, RegUserConfigQuery);
        LOAD(g_regapi, RegCdEnumerateW);
        LOAD(g_regapi, RegPdEnumerateW);
        LOAD(g_regapi, RegWdEnumerateW);
        ok = 1;
    }
    GUARD_END

    run_domain("s107_regapi", 0x1070404ULL, 10, ok, "MISSING_DLL", d4_step);
}

/* ============================================================================
 * DOMAIN 5: fuzz.s107_fe_drm_bcp (200 steps) - feclient + drmclien + odbcbcp
 * ============================================================================ */

static HMODULE g_feclient;
static BOOL    (WINAPI *p_FeClientInitialize)(DWORD, void **);
static DWORD   (WINAPI *p_EfsClientEncryptFileEx)(const WCHAR *, const WCHAR *);
static DWORD   (WINAPI *p_EfsClientDecryptFile)(const WCHAR *, DWORD);
static BOOL    (WINAPI *p_EfsClientFileEncryptionStatus)(const WCHAR *, DWORD *);
static DWORD   (WINAPI *p_EfsClientGetEncryptedFileVersion)(const WCHAR *, DWORD *, DWORD *);
static DWORD   (WINAPI *p_EfsClientQueryProtectors)(const WCHAR *, void **);
static DWORD   (WINAPI *p_EfsClientOpenFileRaw)(const WCHAR *, ULONG, void **);
static void    (WINAPI *p_EfsClientCloseFileRaw)(void *);
static void    (WINAPI *p_EfsClientFreeProtectorList)(void *);
static void    (WINAPI *p_EfsClientFreeKeyInfo)(void *);
static HRESULT (WINAPI *p_EdpGetContainerIdentity)(const WCHAR *, WCHAR **);
static HRESULT (WINAPI *p_EdpCredentialExists)(DWORD, const WCHAR *, const WCHAR *, BOOL *);
static void    (WINAPI *p_EdpFree)(void *);
static HRESULT (WINAPI *p_EdpIsConsumerDataProtectionSupported)(BOOL *);
static HRESULT (WINAPI *p_EdpIsConsumerDataProtectionEnforced)(BOOL *);
static HRESULT (WINAPI *p_EdpDplPolicyEnabledForUser)(const WCHAR *, BOOL *);

static HMODULE g_drmclien;
static HRESULT (WINAPI *p_drm_GetVersion)(DWORD *);
static HRESULT (WINAPI *p_drm_GetPMLicenseFileName)(WCHAR *, DWORD *);
static HRESULT (WINAPI *p_drm_GetPMLicenseSize)(const char *, DWORD *);
static HRESULT (WINAPI *p_drm_CanDecrypt)(const char *, BOOL *);
static HRESULT (WINAPI *p_drm_Bind)(const char *, HANDLE *);
static HRESULT (WINAPI *p_drm_Encrypt)(HANDLE, BYTE *, DWORD);
static HRESULT (WINAPI *p_drm_Decrypt)(HANDLE, BYTE *, DWORD);
static HRESULT (WINAPI *p_drm_KeyExchange)(HANDLE, const BYTE *, DWORD, BYTE *, DWORD *);

static HMODULE g_odbcbcp;
static const char  *(WINAPI *p_dbprtypeA)(INT);
static const WCHAR *(WINAPI *p_dbprtypeW)(INT);
static INT   (WINAPI *p_bcp_initA)(HANDLE, const char *, const char *, const char *, INT);
static INT   (WINAPI *p_bcp_initW)(HANDLE, const WCHAR *, const WCHAR *, const WCHAR *, INT);
static INT   (WINAPI *p_bcp_columns)(HANDLE, INT);
static INT   (WINAPI *p_bcp_colfmt)(HANDLE, INT, BYTE, INT, LONG, const BYTE *, INT, INT);
static INT   (WINAPI *p_bcp_getcolfmt)(HANDLE, INT, INT, void *, INT, INT *);
static INT   (WINAPI *p_bcp_setcolfmt)(HANDLE, INT, INT, void *, INT);
static INT   (WINAPI *p_bcp_bind)(HANDLE, const BYTE *, INT, LONG, const BYTE *, INT, INT, INT);
static INT   (WINAPI *p_bcp_collen)(HANDLE, LONG, INT);
static INT   (WINAPI *p_bcp_colptr)(HANDLE, const BYTE *, INT);
static INT   (WINAPI *p_bcp_control)(HANDLE, INT, void *);
static INT   (WINAPI *p_bcp_sendrow)(HANDLE);
static LONG  (WINAPI *p_bcp_batch)(HANDLE);
static LONG  (WINAPI *p_bcp_done)(HANDLE);
static INT   (WINAPI *p_bcp_exec)(HANDLE, LONG *);
static INT   (WINAPI *p_bcp_moretext)(HANDLE, LONG, const BYTE *);
static INT   (WINAPI *p_bcp_readfmtA)(HANDLE, const char *);
static INT   (WINAPI *p_bcp_readfmtW)(HANDLE, const WCHAR *);
static INT   (WINAPI *p_bcp_writefmtA)(HANDLE, const char *);
static INT   (WINAPI *p_bcp_writefmtW)(HANDLE, const WCHAR *);

static void d5_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)b; (void)c; (void)d;
    switch (op) {
    case 0: { /* feclient: export mask + FeClientInitialize */
        if (!g_feclient) { snprintf(out, cap, "fe:MISSING_DLL"); return; }
        static const char *const exps[16] = {
            "FeClientInitialize", "EfsClientEncryptFileEx", "EfsClientDecryptFile",
            "EfsClientFileEncryptionStatus", "EfsClientOpenFileRaw", "EfsClientCloseFileRaw",
            "EfsClientReadFileRaw", "EfsClientWriteFileRaw", "EfsClientQueryProtectors",
            "EfsClientGetEncryptedFileVersion", "EdpCredentialCreate", "EdpCredentialExists",
            "EdpContainerizeFile", "EdpGetContainerIdentity", "EdpFree", "OefsCheckSupport"
        };
        unsigned long mask = probe_exports_mask(g_feclient, exps, 16);
        void *d0 = NULL, *d1 = NULL, *d2 = NULL;
        BOOL r0 = p_FeClientInitialize ? p_FeClientInitialize(0, &d0) : FALSE;
        BOOL r1 = p_FeClientInitialize ? p_FeClientInitialize(1, &d1) : FALSE;
        BOOL r2 = p_FeClientInitialize ? p_FeClientInitialize(0x10000u, &d2) : FALSE;
        BOOL rn = p_FeClientInitialize ? p_FeClientInitialize(1, NULL) : FALSE;
        snprintf(out, cap, "fe0:%04lX:%d:%d:%d:%d:%d:%d",
                 mask, r0 ? 1 : 0, r1 ? 1 : 0, d1 != NULL, r2 ? 1 : 0, d2 != NULL, rn ? 1 : 0);
        return;
    }
    case 1: { /* feclient: EfsClientFileEncryptionStatus + GetEncryptedFileVersion */
        if (!g_feclient) { snprintf(out, cap, "fe:MISSING_DLL"); return; }
        DWORD st1 = 99, st2 = 99, maj = 0, min = 0;
        BOOL r1 = p_EfsClientFileEncryptionStatus ? p_EfsClientFileEncryptionStatus(g_temp_file, &st1) : FALSE;
        BOOL r2 = p_EfsClientFileEncryptionStatus ? p_EfsClientFileEncryptionStatus(L"C:\\no_such_fe_107.bin", &st2) : FALSE;
        BOOL r3 = p_EfsClientFileEncryptionStatus ? p_EfsClientFileEncryptionStatus(NULL, &st2) : FALSE;
        DWORD v1 = p_EfsClientGetEncryptedFileVersion ? p_EfsClientGetEncryptedFileVersion(g_temp_file, &maj, &min) : 0xFFFFu;
        DWORD v2 = p_EfsClientGetEncryptedFileVersion ? p_EfsClientGetEncryptedFileVersion(L"C:\\no_such_fe_107.bin", &maj, &min) : 0xFFFFu;
        snprintf(out, cap, "fe1:%d:%lu:%d:%d:%lu:%lu", r1 ? 1 : 0, H(st1), r2 ? 1 : 0, r3 ? 1 : 0, H(v1), H(v2));
        return;
    }
    case 2: { /* feclient: EncryptFileEx (missing/NULL) + DecryptFile + QueryProtectors */
        if (!g_feclient) { snprintf(out, cap, "fe:MISSING_DLL"); return; }
        DWORD e1 = p_EfsClientEncryptFileEx ? p_EfsClientEncryptFileEx(L"C:\\no_such_fe_107.bin", NULL) : 0xFFFFu;
        DWORD e2 = p_EfsClientEncryptFileEx ? p_EfsClientEncryptFileEx(NULL, NULL) : 0xFFFFu;
        DWORD d1 = p_EfsClientDecryptFile ? p_EfsClientDecryptFile(L"C:\\no_such_fe_107.bin", 0) : 0xFFFFu;
        DWORD d2 = p_EfsClientDecryptFile ? p_EfsClientDecryptFile(g_temp_file, 1) : 0xFFFFu;
        void *prot = NULL;
        DWORD q1 = p_EfsClientQueryProtectors ? p_EfsClientQueryProtectors(g_temp_file, &prot) : 0xFFFFu;
        if (q1 == 0 && prot && p_EfsClientFreeProtectorList) p_EfsClientFreeProtectorList(prot);
        DWORD q2 = p_EfsClientQueryProtectors ? p_EfsClientQueryProtectors(L"C:\\no_such_fe_107.bin", &prot) : 0xFFFFu;
        snprintf(out, cap, "fe2:%lu:%lu:%lu:%lu:%lu:%lu", H(e1), H(e2), H(d1), H(d2), H(q1), H(q2));
        return;
    }
    case 3: { /* feclient: EfsClientOpenFileRaw missing/NULL + Free(NULL) */
        if (!g_feclient) { snprintf(out, cap, "fe:MISSING_DLL"); return; }
        void *ctx = NULL;
        DWORD r1 = p_EfsClientOpenFileRaw ? p_EfsClientOpenFileRaw(L"C:\\no_such_fe_107.bin", 0, &ctx) : 0xFFFFu;
        DWORD r2 = p_EfsClientOpenFileRaw ? p_EfsClientOpenFileRaw(NULL, 0, &ctx) : 0xFFFFu;
        DWORD r3 = p_EfsClientOpenFileRaw ? p_EfsClientOpenFileRaw(g_temp_file, 0, NULL) : 0xFFFFu;
        if (r1 == 0 && ctx && p_EfsClientCloseFileRaw) p_EfsClientCloseFileRaw(ctx);
        if (p_EfsClientFreeProtectorList) p_EfsClientFreeProtectorList(NULL);
        if (p_EfsClientFreeKeyInfo) p_EfsClientFreeKeyInfo(NULL);
        snprintf(out, cap, "fe3:%lu:%lu:%lu", H(r1), H(r2), H(r3));
        return;
    }
    case 4: { /* feclient: EDP read-only + invalid-arg queries */
        if (!g_feclient) { snprintf(out, cap, "fe:MISSING_DLL"); return; }
        BOOL sup = FALSE, enf = FALSE, dpl = FALSE, ex = FALSE;
        WCHAR *id = NULL;
        HRESULT h1 = p_EdpIsConsumerDataProtectionSupported ? p_EdpIsConsumerDataProtectionSupported(&sup) : E_NOTIMPL;
        HRESULT h2 = p_EdpIsConsumerDataProtectionEnforced ? p_EdpIsConsumerDataProtectionEnforced(&enf) : E_NOTIMPL;
        HRESULT h3 = p_EdpDplPolicyEnabledForUser ? p_EdpDplPolicyEnabledForUser(NULL, &dpl) : E_NOTIMPL;
        HRESULT h4 = p_EdpGetContainerIdentity ? p_EdpGetContainerIdentity(g_temp_file, &id) : E_NOTIMPL;
        if (SUCCEEDED(h4) && id && p_EdpFree) p_EdpFree(id);
        HRESULT h5 = p_EdpGetContainerIdentity ? p_EdpGetContainerIdentity(NULL, &id) : E_NOTIMPL;
        HRESULT h6 = p_EdpCredentialExists ? p_EdpCredentialExists(1, L"no_user_107", L"no_dom_107", &ex) : E_NOTIMPL;
        if (p_EdpFree) p_EdpFree(NULL);
        snprintf(out, cap, "fe4:%08lX:%d:%08lX:%d:%08lX:%08lX:%08lX:%08lX:%d",
                 H(h1), sup ? 1 : 0, H(h2), enf ? 1 : 0, H(h3), H(h4), H(h5), H(h6), ex ? 1 : 0);
        return;
    }
    case 5: { /* drmclien: export mask + GetVersion + LicenseFileName/Size */
        if (!g_drmclien) { snprintf(out, cap, "drm:MISSING_DLL"); return; }
        static const char *const exps[14] = {
            "Bind", "BindEx", "CanDecrypt", "CanDecryptEx", "Decrypt", "Encrypt",
            "GenerateNewLicense", "GetPMLicenseFileName", "GetPMLicenseSize",
            "GetVersion", "KeyExchange", "SetLicenseStore",
            "??0CDRMLiteCrypto@@QAE@XZ", "??1CDRMLiteCrypto@@QAE@XZ"
        };
        unsigned long mask = probe_exports_mask(g_drmclien, exps, 14);
        DWORD ver = 0, cch = 64, sz = 0;
        WCHAR fn[64] = {0};
        HRESULT h1 = p_drm_GetVersion ? p_drm_GetVersion(&ver) : E_NOTIMPL;
        HRESULT h2 = p_drm_GetVersion ? p_drm_GetVersion(NULL) : E_NOTIMPL;
        HRESULT h3 = p_drm_GetPMLicenseFileName ? p_drm_GetPMLicenseFileName(fn, &cch) : E_NOTIMPL;
        HRESULT h4 = p_drm_GetPMLicenseSize ? p_drm_GetPMLicenseSize("no_kid_107", &sz) : E_NOTIMPL;
        snprintf(out, cap, "drm0:%04lX:%08lX:%lX:%08lX:%08lX:%08lX", mask, H(h1), H(ver), H(h2), H(h3), H(h4));
        return;
    }
    case 6: { /* drmclien: CanDecrypt/Bind/Encrypt/Decrypt invalid-arg & missing kid */
        if (!g_drmclien) { snprintf(out, cap, "drm:MISSING_DLL"); return; }
        BOOL can = TRUE;
        HANDLE hb = NULL;
        BYTE buf[16] = {0};
        DWORD cb = 16;
        HRESULT h1 = p_drm_CanDecrypt ? p_drm_CanDecrypt("no_kid_107", &can) : E_NOTIMPL;
        HRESULT h2 = p_drm_CanDecrypt ? p_drm_CanDecrypt(NULL, &can) : E_NOTIMPL;
        HRESULT h3 = p_drm_Bind ? p_drm_Bind("no_kid_107", &hb) : E_NOTIMPL;
        HRESULT h4 = p_drm_Encrypt ? p_drm_Encrypt(NULL, buf, 16) : E_NOTIMPL;
        HRESULT h5 = p_drm_Decrypt ? p_drm_Decrypt(NULL, buf, 16) : E_NOTIMPL;
        HRESULT h6 = p_drm_KeyExchange ? p_drm_KeyExchange(NULL, buf, 8, buf, &cb) : E_NOTIMPL;
        snprintf(out, cap, "drm1:%08lX:%d:%08lX:%08lX:%08lX:%08lX:%08lX",
                 H(h1), can ? 1 : 0, H(h2), H(h3), H(h4), H(h5), H(h6));
        return;
    }
    case 7: { /* odbcbcp: export mask + dbprtypeA/W table */
        if (!g_odbcbcp) { snprintf(out, cap, "bcp:MISSING_DLL"); return; }
        static const char *const exps[16] = {
            "bcp_initA", "bcp_initW", "bcp_bind", "bcp_collen", "bcp_colptr", "bcp_columns",
            "bcp_colfmt", "bcp_getcolfmt", "bcp_setcolfmt", "bcp_control", "bcp_sendrow",
            "bcp_batch", "bcp_done", "bcp_exec", "dbprtypeA", "dbprtypeW"
        };
        static const INT types[16] = { 0, 34, 35, 36, 47, 48, 50, 52, 56, 59, 60, 61, 62, 127, 167, 231 };
        unsigned long mask = probe_exports_mask(g_odbcbcp, exps, 16);
        INT t = types[a & 15u];
        const char  *ta = p_dbprtypeA ? p_dbprtypeA(t) : NULL;
        const WCHAR *tw = p_dbprtypeW ? p_dbprtypeW(t) : NULL;
        char w2a[32] = "-";
        if (tw) {
            WideCharToMultiByte(CP_ACP, 0, tw, -1, w2a, (int)sizeof(w2a), NULL, NULL);
            w2a[sizeof(w2a) - 1] = 0;
        }
        snprintf(out, cap, "bcp0:%04lX:%d:%s:%s", mask, (int)t, ta ? ta : "-", w2a);
        return;
    }
    case 8: { /* odbcbcp: bcp_initA/W + bcp_columns + bcp_colfmt/get/set with NULL HDBC */
        if (!g_odbcbcp) { snprintf(out, cap, "bcp:MISSING_DLL"); return; }
        INT r1 = p_bcp_initA ? p_bcp_initA(NULL, "dbo.T", NULL, NULL, 1) : -99;
        INT r2 = p_bcp_initW ? p_bcp_initW(NULL, L"dbo.T", NULL, NULL, 1) : -99;
        INT r3 = p_bcp_columns ? p_bcp_columns(NULL, 2) : -99;
        INT r4 = p_bcp_colfmt ? p_bcp_colfmt(NULL, 1, 56, 0, 4, NULL, 0, 1) : -99;
        INT val = 0, outl = 0;
        INT r5 = p_bcp_getcolfmt ? p_bcp_getcolfmt(NULL, 1, 1, &val, sizeof(val), &outl) : -99;
        INT r6 = p_bcp_setcolfmt ? p_bcp_setcolfmt(NULL, 1, 5, &val, sizeof(val)) : -99;
        snprintf(out, cap, "bcp1:%d:%d:%d:%d:%d:%d", (int)r1, (int)r2, (int)r3, (int)r4, (int)r5, (int)r6);
        return;
    }
    case 9: { /* odbcbcp: bcp_bind/collen/colptr/control/sendrow/batch/done/exec/fmt with NULL HDBC */
        if (!g_odbcbcp) { snprintf(out, cap, "bcp:MISSING_DLL"); return; }
        DWORD dummy = 42;
        LONG rows = 0;
        INT  r1 = p_bcp_bind ? p_bcp_bind(NULL, (const BYTE *)&dummy, 0, 4, NULL, 0, 56, 1) : -99;
        INT  r2 = p_bcp_collen ? p_bcp_collen(NULL, 4, 1) : -99;
        INT  r3 = p_bcp_colptr ? p_bcp_colptr(NULL, (const BYTE *)&dummy, 1) : -99;
        INT  r4 = p_bcp_control ? p_bcp_control(NULL, 1, (void *)(uintptr_t)10) : -99;
        INT  r5 = p_bcp_sendrow ? p_bcp_sendrow(NULL) : -99;
        LONG r6 = p_bcp_batch ? p_bcp_batch(NULL) : -99;
        LONG r7 = p_bcp_done ? p_bcp_done(NULL) : -99;
        INT  r8 = p_bcp_exec ? p_bcp_exec(NULL, &rows) : -99;
        INT  r9 = p_bcp_moretext ? p_bcp_moretext(NULL, 4, (const BYTE *)&dummy) : -99;
        INT  r10 = p_bcp_readfmtW ? p_bcp_readfmtW(NULL, L"no.fmt") : -99;
        INT  r11 = p_bcp_writefmtW ? p_bcp_writefmtW(NULL, L"no.fmt") : -99;
        snprintf(out, cap, "bcp2:%d:%d:%d:%d:%d:%ld:%ld:%d:%d:%d:%d",
                 (int)r1, (int)r2, (int)r3, (int)r4, (int)r5, (long)r6, (long)r7, (int)r8, (int)r9, (int)r10, (int)r11);
        return;
    }
    }
}

static void fuzz_s107_fe_drm_bcp(void)
{
    GUARD_TRY
    g_feclient = LoadLibraryA("feclient.dll");
    if (g_feclient) {
        LOAD(g_feclient, FeClientInitialize);
        LOAD(g_feclient, EfsClientEncryptFileEx);
        LOAD(g_feclient, EfsClientDecryptFile);
        LOAD(g_feclient, EfsClientFileEncryptionStatus);
        LOAD(g_feclient, EfsClientGetEncryptedFileVersion);
        LOAD(g_feclient, EfsClientQueryProtectors);
        LOAD(g_feclient, EfsClientOpenFileRaw);
        LOAD(g_feclient, EfsClientCloseFileRaw);
        LOAD(g_feclient, EfsClientFreeProtectorList);
        LOAD(g_feclient, EfsClientFreeKeyInfo);
        LOAD(g_feclient, EdpGetContainerIdentity);
        LOAD(g_feclient, EdpCredentialExists);
        LOAD(g_feclient, EdpFree);
        LOAD(g_feclient, EdpIsConsumerDataProtectionSupported);
        LOAD(g_feclient, EdpIsConsumerDataProtectionEnforced);
        LOAD(g_feclient, EdpDplPolicyEnabledForUser);
    }
    g_drmclien = LoadLibraryA("drmclien.dll");
    if (g_drmclien) {
        LOAD_AS(g_drmclien, "GetVersion", p_drm_GetVersion);
        LOAD_AS(g_drmclien, "GetPMLicenseFileName", p_drm_GetPMLicenseFileName);
        LOAD_AS(g_drmclien, "GetPMLicenseSize", p_drm_GetPMLicenseSize);
        LOAD_AS(g_drmclien, "CanDecrypt", p_drm_CanDecrypt);
        LOAD_AS(g_drmclien, "Bind", p_drm_Bind);
        LOAD_AS(g_drmclien, "Encrypt", p_drm_Encrypt);
        LOAD_AS(g_drmclien, "Decrypt", p_drm_Decrypt);
        LOAD_AS(g_drmclien, "KeyExchange", p_drm_KeyExchange);
    }
    g_odbcbcp = LoadLibraryA("odbcbcp.dll");
    if (g_odbcbcp) {
        LOAD(g_odbcbcp, dbprtypeA);
        LOAD(g_odbcbcp, dbprtypeW);
        LOAD(g_odbcbcp, bcp_initA);
        LOAD(g_odbcbcp, bcp_initW);
        LOAD(g_odbcbcp, bcp_columns);
        LOAD(g_odbcbcp, bcp_colfmt);
        LOAD(g_odbcbcp, bcp_getcolfmt);
        LOAD(g_odbcbcp, bcp_setcolfmt);
        LOAD(g_odbcbcp, bcp_bind);
        LOAD(g_odbcbcp, bcp_collen);
        LOAD(g_odbcbcp, bcp_colptr);
        LOAD(g_odbcbcp, bcp_control);
        LOAD(g_odbcbcp, bcp_sendrow);
        LOAD(g_odbcbcp, bcp_batch);
        LOAD(g_odbcbcp, bcp_done);
        LOAD(g_odbcbcp, bcp_exec);
        LOAD(g_odbcbcp, bcp_moretext);
        LOAD(g_odbcbcp, bcp_readfmtA);
        LOAD(g_odbcbcp, bcp_readfmtW);
        LOAD(g_odbcbcp, bcp_writefmtA);
        LOAD(g_odbcbcp, bcp_writefmtW);
    }
    GUARD_END

    run_domain("s107_fe_drm_bcp", 0x1070505ULL, 10, 1, "MISSING_DLL", d5_step);
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    setvbuf(stdout, NULL, _IONBF, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    common_init();
    printf("# sweep107_oracle: 5 stateful Wave #24 domains x 200 steps = 1000 transitions\n");
    fuzz_s107_chakra();
    fuzz_s107_npptools();
    fuzz_s107_wdscore();
    fuzz_s107_regapi();
    fuzz_s107_fe_drm_bcp();
    common_cleanup();
    fflush(stdout);
    return 0;
}
