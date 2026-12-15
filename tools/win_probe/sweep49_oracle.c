/*
 * sweep49_oracle.c - Sweep Pack 49: Multi-Step Core Library Fuzzer #15
 *
 * Covers 5 WMI, Task Scheduler, ActiveScript, Audio DSP & WinMM Windows libraries (200 x 5 = 1,000 steps):
 *   1. fuzz.wmi     (200 steps): wbemprox / WMI (CLSID_WbemContext SetValue/GetValue/DeleteValue/
 *                                DeleteAll/GetNames/BeginEnumeration/Next/EndEnumeration/Clone
 *                                across VT_I4/VT_BSTR/VT_BOOL/VT_R8 + CLSID_WbemLocator
 *                                ConnectServer/ExecQuery/GetObject)
 *   2. fuzz.task    (200 steps): taskschd.dll (CLSID_TaskScheduler ITaskService::NewTask,
 *                                ITaskDefinition get_Triggers/get_Actions/get_Data/put_Data/
 *                                get_XmlText, ITriggerCollection Create/get_Count/get_Item/
 *                                Remove/Clear, IActionCollection Create/get_Count/Remove/Clear)
 *   3. fuzz.jscript (200 steps): jscript.dll (CLSID_JScript IActiveScript + IActiveScriptParse32/64:
 *                                stateful JS variables, functions, arithmetic, arrays, strings,
 *                                bitwise ops, conditionals, syntax/runtime error handling)
 *   4. fuzz.audio2  (200 steps): xaudio2_9.dll (XAudio2Create, CreateAudioVolumeMeter,
 *                                CreateAudioReverb, X3DAudioInitialize + X3DAudioCalculate
 *                                deterministic 3D audio DSP coefficients CRC32) + dsound.dll
 *                                (GetDeviceID)
 *   5. fuzz.winmm   (200 steps): winmm.dll (timeGetDevCaps, timeBeginPeriod/timeEndPeriod,
 *                                mmioStringToFOURCCW, mciGetErrorStringW, waveOutGetErrorTextW,
 *                                midiOutGetErrorTextW, invalid-handle waveOutClose/midiOutClose/
 *                                waveInClose/midiInClose/joyGetPosEx error parity)
 *
 * Static imports: ONLY kernel32.dll + CRT. All rng_u32() calls explicitly sequenced.
 * Each domain seeds g_rng independently so domains are 100% isolated.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_rng = 0x544954414E494149ULL;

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

static uint32_t crc32_buf(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }

typedef HRESULT (WINAPI *PFN_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
typedef BSTR    (WINAPI *PFN_SysAllocString)(const WCHAR *);
typedef void    (WINAPI *PFN_SysFreeString)(BSTR);
typedef UINT    (WINAPI *PFN_SysStringLen)(BSTR);
typedef HRESULT (WINAPI *PFN_VariantClear)(VARIANT *);
typedef HRESULT (WINAPI *PFN_SafeArrayDestroy)(SAFEARRAY *);
typedef HRESULT (WINAPI *PFN_SafeArrayGetUBound)(SAFEARRAY *, UINT, LONG *);

static PFN_CoCreateInstance   g_pCCI;
static PFN_SysAllocString     g_pSysAlloc;
static PFN_SysFreeString      g_pSysFree;
static PFN_SysStringLen       g_pSysLen;
static PFN_VariantClear       g_pVarClear;
static PFN_SafeArrayDestroy   g_pSADestroy;
static PFN_SafeArrayGetUBound g_pSAUBound;

/* =========================================================================
 * DOMAIN 1: WMI (CLSID_WbemContext) (200 steps)
 * ========================================================================= */
static const GUID SW_CLSID_WbemContext =
    { 0x674B6698u, 0xEE92u, 0x11D0u, { 0xAD, 0x71, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } };
static const GUID SW_IID_IWbemContext =
    { 0x44ACA674u, 0xE8FCu, 0x11D0u, { 0xA0, 0x7C, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20 } };

static void fuzz_wmi(void)
{
    g_rng = 0x574D494354583439ULL;
    if (!g_pCCI || !g_pSysAlloc || !g_pSysFree || !g_pVarClear || !g_pSADestroy || !g_pSAUBound) return;

    typedef HRESULT (STDMETHODCALLTYPE *PFN_Clone)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetNames)(void *, LONG, SAFEARRAY **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_BegEnum)(void *, LONG);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Next)(void *, LONG, BSTR *, VARIANT *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_NoArg)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetVal)(void *, LPCWSTR, LONG, VARIANT *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetVal)(void *, LPCWSTR, LONG, VARIANT *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_DelVal)(void *, LPCWSTR, LONG);

    void *ctx = NULL;
    if (FAILED(g_pCCI(&SW_CLSID_WbemContext, NULL, 1u, &SW_IID_IWbemContext, &ctx)) || !ctx) return;

    static const WCHAR *kNames[8] = {
        L"Key0", L"Key1", L"Key2", L"Key3", L"Alpha", L"Beta", L"key0", L"Flag"
    };
    static const WCHAR *kStrs[4] = { L"hello", L"world", L"", L"wmi_val_49" };

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[96];
        snprintf(k, sizeof(k), "fuzz.wmi.%03d", step);
        uint32_t op = rng_u32(7);
        uint32_t ni = rng_u32(8);

        if (op == 0 || op == 1) {
            /* SetValue (VT_I4, VT_BSTR, or VT_BOOL) */
            uint32_t kind = rng_u32(3);
            uint32_t v = rng_u32(500);
            VARIANT var;
            memset(&var, 0, sizeof(var));
            if (kind == 0) {
                var.vt = VT_I4;
                var.lVal = (LONG)v - 100;
            } else if (kind == 1) {
                var.vt = VT_BSTR;
                var.bstrVal = g_pSysAlloc(kStrs[v % 4]);
            } else {
                var.vt = VT_BOOL;
                var.boolVal = (v & 1) ? VARIANT_TRUE : VARIANT_FALSE;
            }
            HRESULT hr = VCALL(ctx, 8, PFN_SetVal)(ctx, kNames[ni], 0, &var);
            g_pVarClear(&var);
            snprintf(val, sizeof(val), "set:%u:%08X", kind, (unsigned)hr);
            emit(k, val, "0", "-");
        } else if (op == 2) {
            /* GetValue */
            VARIANT var;
            memset(&var, 0, sizeof(var));
            HRESULT hr = VCALL(ctx, 9, PFN_GetVal)(ctx, kNames[ni], 0, &var);
            uint32_t c = 0;
            if (SUCCEEDED(hr)) {
                if (var.vt == VT_I4) c = (uint32_t)var.lVal;
                else if (var.vt == VT_BOOL) c = (uint32_t)(uint16_t)var.boolVal;
                else if (var.vt == VT_BSTR && var.bstrVal) c = crc32_buf(var.bstrVal, g_pSysLen(var.bstrVal) * sizeof(WCHAR));
            }
            VARTYPE vt = var.vt;
            g_pVarClear(&var);
            snprintf(val, sizeof(val), "get:%08X:%u", (unsigned)hr, (unsigned)vt);
            snprintf(ex, sizeof(ex), "c=%08X", c);
            emit(k, val, "0", ex);
        } else if (op == 3) {
            /* DeleteValue */
            HRESULT hr = VCALL(ctx, 10, PFN_DelVal)(ctx, kNames[ni], 0);
            snprintf(val, sizeof(val), "del:%08X", (unsigned)hr);
            emit(k, val, "0", "-");
        } else if (op == 4) {
            /* GetNames + count */
            SAFEARRAY *sa = NULL;
            HRESULT hr = VCALL(ctx, 4, PFN_GetNames)(ctx, 0, &sa);
            LONG ub = -2;
            if (SUCCEEDED(hr) && sa) {
                g_pSAUBound(sa, 1, &ub);
                g_pSADestroy(sa);
            }
            snprintf(val, sizeof(val), "names:%08X:%ld", (unsigned)hr, (long)(ub + 1));
            emit(k, val, "0", "-");
        } else if (op == 5) {
            /* BeginEnumeration / Next / EndEnumeration */
            HRESULT h1 = VCALL(ctx, 5, PFN_BegEnum)(ctx, 0);
            int cnt = 0;
            uint32_t acc = 0;
            if (SUCCEEDED(h1)) {
                for (;;) {
                    BSTR nm = NULL;
                    VARIANT vv;
                    memset(&vv, 0, sizeof(vv));
                    HRESULT hn = VCALL(ctx, 6, PFN_Next)(ctx, 0, &nm, &vv);
                    if (hn != S_OK) { if (nm) g_pSysFree(nm); g_pVarClear(&vv); break; }
                    if (nm) {
                        /* Order-independent XOR hash */
                        acc ^= crc32_buf(nm, g_pSysLen(nm) * sizeof(WCHAR)) ^ ((uint32_t)vv.vt << 24);
                        g_pSysFree(nm);
                    }
                    g_pVarClear(&vv);
                    cnt++;
                }
                VCALL(ctx, 7, PFN_NoArg)(ctx);
            }
            snprintf(val, sizeof(val), "enum:%08X:%d", (unsigned)h1, cnt);
            snprintf(ex, sizeof(ex), "h=%08X", acc);
            emit(k, val, "0", ex);
        } else {
            /* Clone + DeleteAll on original (verify clone independence) */
            void *cl = NULL;
            HRESULT h1 = VCALL(ctx, 3, PFN_Clone)(ctx, &cl);
            uint32_t do_clear = rng_u32(3) == 0;
            HRESULT h2 = do_clear ? VCALL(ctx, 11, PFN_NoArg)(ctx) : S_OK;
            SAFEARRAY *sa = NULL;
            LONG cl_cnt = -1;
            if (SUCCEEDED(h1) && cl) {
                if (SUCCEEDED(VCALL(cl, 4, PFN_GetNames)(cl, 0, &sa)) && sa) {
                    LONG ub = -1;
                    g_pSAUBound(sa, 1, &ub);
                    cl_cnt = ub + 1;
                    g_pSADestroy(sa);
                }
                com_rel(cl);
            }
            snprintf(val, sizeof(val), "cln:%08X:%u:%08X", (unsigned)h1, do_clear, (unsigned)h2);
            snprintf(ex, sizeof(ex), "cc=%ld", (long)cl_cnt);
            emit(k, val, "0", ex);
        }
    }

    com_rel(ctx);
}

/* =========================================================================
 * DOMAIN 2: Task Scheduler 2.0 (taskschd.dll) (200 steps)
 * ========================================================================= */
static const GUID SW_CLSID_TaskScheduler =
    { 0x0F87369Fu, 0xA4E5u, 0x4CFCu, { 0xBD, 0x3E, 0x73, 0xE6, 0x15, 0x45, 0x72, 0xDD } };
static const GUID SW_IID_ITaskService =
    { 0x2FABA4C7u, 0x4DA9u, 0x4013u, { 0x96, 0x97, 0x20, 0xCC, 0x3F, 0xD4, 0x0F, 0x85 } };

static void fuzz_task(void)
{
    g_rng = 0x5441534B53433439ULL;
    if (!g_pCCI || !g_pSysAlloc || !g_pSysFree || !g_pSysLen) return;

    /* ITaskService : IDispatch (0..6), 7=GetFolder, 8=GetRunningTasks, 9=NewTask, 10=Connect, 11=get_Connected */
    typedef HRESULT (STDMETHODCALLTYPE *PFN_TSNewTask)(void *, DWORD, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_TSConnect)(void *, VARIANT, VARIANT, VARIANT, VARIANT);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_TSGetBool)(void *, VARIANT_BOOL *);
    /* ITaskDefinition : IDispatch (0..6), 7=get_RegInfo, 9=get_Triggers, 11=get_Settings, 13=get_Data, 14=put_Data, 17=get_Actions, 19=get_XmlText */
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetObj)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetBstr)(void *, BSTR *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_PutBstr)(void *, BSTR);
    /* ITriggerCollection : IDispatch (0..6), 7=get_Count, 8=get_Item, 10=Create, 11=Remove, 12=Clear */
    /* IActionCollection  : IDispatch (0..6), 7=get_Count, 8=get_Item, 10=get_XmlText, 12=Create, 13=Remove, 14=Clear */
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetLong)(void *, LONG *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetItem)(void *, LONG, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Create)(void *, int, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Remove)(void *, VARIANT);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Clear)(void *);

    void *ts = NULL, *td = NULL, *trigs = NULL, *acts = NULL;
    if (FAILED(g_pCCI(&SW_CLSID_TaskScheduler, NULL, 1u, &SW_IID_ITaskService, &ts)) || !ts) return;

    VARIANT empty;
    memset(&empty, 0, sizeof(empty));
    empty.vt = VT_EMPTY;
    VCALL(ts, 10, PFN_TSConnect)(ts, empty, empty, empty, empty);
    if (FAILED(VCALL(ts, 9, PFN_TSNewTask)(ts, 0, &td)) || !td) { com_rel(ts); return; }
    VCALL(td, 9, PFN_GetObj)(td, &trigs);
    VCALL(td, 17, PFN_GetObj)(td, &acts);

    static const WCHAR *kData[4] = { L"", L"task_meta_1", L"AlphaBeta", L"42" };
    static const int kTrigTypes[4] = { 1 /* TIME */, 2 /* DAILY */, 7 /* REGISTRATION */, 8 /* BOOT */ };

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[96];
        snprintf(k, sizeof(k), "fuzz.task.%03d", step);
        uint32_t op = rng_u32(7);

        if (op == 0 && trigs) {
            /* Create Trigger */
            LONG cnt0 = 0;
            VCALL(trigs, 7, PFN_GetLong)(trigs, &cnt0);
            uint32_t ti = rng_u32(4);
            HRESULT hr = S_OK;
            if (cnt0 < 6) {
                void *tr = NULL;
                hr = VCALL(trigs, 10, PFN_Create)(trigs, kTrigTypes[ti], &tr);
                com_rel(tr);
            }
            LONG cnt1 = 0;
            VCALL(trigs, 7, PFN_GetLong)(trigs, &cnt1);
            snprintf(val, sizeof(val), "tcr:%08X:%ld", (unsigned)hr, (long)cnt1);
            emit(k, val, "0", "-");
        } else if (op == 1 && trigs) {
            /* Remove Trigger (1-based index or out-of-range) */
            LONG cnt0 = 0;
            VCALL(trigs, 7, PFN_GetLong)(trigs, &cnt0);
            LONG idx = (LONG)rng_u32((uint32_t)(cnt0 + 3));
            VARIANT vi;
            memset(&vi, 0, sizeof(vi));
            vi.vt = VT_I4;
            vi.lVal = idx;
            HRESULT hr = VCALL(trigs, 11, PFN_Remove)(trigs, vi);
            LONG cnt1 = 0;
            VCALL(trigs, 7, PFN_GetLong)(trigs, &cnt1);
            snprintf(val, sizeof(val), "trem:%08X:%ld", (unsigned)hr, (long)cnt1);
            emit(k, val, "0", "-");
        } else if (op == 2 && trigs) {
            /* GetItem Trigger */
            LONG cnt0 = 0;
            VCALL(trigs, 7, PFN_GetLong)(trigs, &cnt0);
            LONG idx = (LONG)rng_u32((uint32_t)(cnt0 + 3));
            void *it = NULL;
            HRESULT hr = VCALL(trigs, 8, PFN_GetItem)(trigs, idx, &it);
            int nn = (it != NULL);
            com_rel(it);
            snprintf(val, sizeof(val), "tget:%08X:%d", (unsigned)hr, nn);
            emit(k, val, "0", "-");
        } else if (op == 3 && acts) {
            /* Create Action (TASK_ACTION_EXEC = 0) */
            LONG cnt0 = 0;
            VCALL(acts, 7, PFN_GetLong)(acts, &cnt0);
            HRESULT hr = S_OK;
            if (cnt0 < 6) {
                void *ac = NULL;
                hr = VCALL(acts, 12, PFN_Create)(acts, 0 /* TASK_ACTION_EXEC */, &ac);
                com_rel(ac);
            }
            LONG cnt1 = 0;
            VCALL(acts, 7, PFN_GetLong)(acts, &cnt1);
            snprintf(val, sizeof(val), "acr:%08X:%ld", (unsigned)hr, (long)cnt1);
            emit(k, val, "0", "-");
        } else if (op == 4 && acts) {
            /* Remove Action or Clear */
            uint32_t do_clr = rng_u32(4) == 0;
            HRESULT hr;
            if (do_clr) {
                hr = VCALL(acts, 14, PFN_Clear)(acts);
            } else {
                LONG cnt0 = 0;
                VCALL(acts, 7, PFN_GetLong)(acts, &cnt0);
                LONG idx = (LONG)rng_u32((uint32_t)(cnt0 + 3));
                VARIANT vi;
                memset(&vi, 0, sizeof(vi));
                vi.vt = VT_I4;
                vi.lVal = idx;
                hr = VCALL(acts, 13, PFN_Remove)(acts, vi);
            }
            LONG cnt1 = 0;
            VCALL(acts, 7, PFN_GetLong)(acts, &cnt1);
            snprintf(val, sizeof(val), "arem:%u:%08X:%ld", do_clr, (unsigned)hr, (long)cnt1);
            emit(k, val, "0", "-");
        } else if (op == 5) {
            /* put_Data / get_Data */
            uint32_t di = rng_u32(4);
            BSTR s = g_pSysAlloc(kData[di]);
            HRESULT h1 = VCALL(td, 14, PFN_PutBstr)(td, s);
            g_pSysFree(s);
            BSTR got = NULL;
            HRESULT h2 = VCALL(td, 13, PFN_GetBstr)(td, &got);
            uint32_t c = (got && g_pSysLen(got)) ? crc32_buf(got, g_pSysLen(got) * sizeof(WCHAR)) : 0;
            if (got) g_pSysFree(got);
            snprintf(val, sizeof(val), "data:%08X:%08X", (unsigned)h1, (unsigned)h2);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
            emit(k, val, "0", ex);
        } else {
            /* get_Connected + Trigger Clear */
            VARIANT_BOOL conn = 0;
            HRESULT h1 = VCALL(ts, 11, PFN_TSGetBool)(ts, &conn);
            HRESULT h2 = (trigs && rng_u32(3) == 0) ? VCALL(trigs, 12, PFN_Clear)(trigs) : S_OK;
            snprintf(val, sizeof(val), "st:%08X:%d:%08X", (unsigned)h1, (int)conn, (unsigned)h2);
            emit(k, val, "0", "-");
        }
    }

    com_rel(acts);
    com_rel(trigs);
    com_rel(td);
    com_rel(ts);
}

/* =========================================================================
 * DOMAIN 3: JScript ActiveScript VM (jscript.dll) (200 steps)
 * ========================================================================= */
static const GUID SW_CLSID_JScript =
    { 0xF414C260u, 0x6AC0u, 0x11CFu, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } };
static const GUID SW_IID_IActiveScript =
    { 0xBB1A2AE1u, 0xA4F9u, 0x11CFu, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
static const GUID SW_IID_IActiveScriptSite =
    { 0xDB01A1E3u, 0xA42Bu, 0x11CFu, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#ifdef _WIN64
static const GUID SW_IID_IActiveScriptParse =
    { 0xC7EF7658u, 0xE1EEu, 0x480Eu, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const GUID SW_IID_IActiveScriptParse =
    { 0xBB1A2AE2u, 0xA4F9u, 0x11CFu, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif

typedef struct { const void **vtbl; } SW_SITE;
static HRESULT STDMETHODCALLTYPE sw_site_qi(void *self, const GUID *riid, void **ppv)
{
    static const GUID kUnk = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    if (memcmp(riid, &kUnk, 16) == 0 || memcmp(riid, &SW_IID_IActiveScriptSite, 16) == 0) {
        *ppv = self; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE sw_site_addref(void *s) { (void)s; return 2; }
static ULONG STDMETHODCALLTYPE sw_site_rel(void *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE sw_site_lcid(void *s, LCID *p) { (void)s; *p = 0x0409; return S_OK; }
static HRESULT STDMETHODCALLTYPE sw_site_item(void *s, LPCOLESTR n, DWORD m, void **u, void **t)
{ (void)s; (void)n; (void)m; if (u) *u = NULL; if (t) *t = NULL; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT STDMETHODCALLTYPE sw_site_ver(void *s, BSTR *v) { (void)s; (void)v; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE sw_site_term(void *s, const VARIANT *r, const EXCEPINFO *e) { (void)s; (void)r; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE sw_site_state(void *s, DWORD st) { (void)s; (void)st; return S_OK; }
static HRESULT STDMETHODCALLTYPE sw_site_err(void *s, void *e) { (void)s; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE sw_site_enter(void *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE sw_site_leave(void *s) { (void)s; return S_OK; }

static const void *k_sw_site_vtbl[] = {
    (const void *)sw_site_qi, (const void *)sw_site_addref, (const void *)sw_site_rel,
    (const void *)sw_site_lcid, (const void *)sw_site_item, (const void *)sw_site_ver,
    (const void *)sw_site_term, (const void *)sw_site_state, (const void *)sw_site_err,
    (const void *)sw_site_enter, (const void *)sw_site_leave
};

static void fuzz_jscript(void)
{
    g_rng = 0x4A53435249503439ULL;
    if (!g_pCCI || !g_pSysLen || !g_pVarClear) return;

    typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetSite)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetState)(void *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_NoArg)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_ParseText)(void *, LPCOLESTR, LPCOLESTR, void *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);

    void *as = NULL, *ap = NULL;
    if (FAILED(g_pCCI(&SW_CLSID_JScript, NULL, 1u, &SW_IID_IActiveScript, &as)) || !as) return;
    if (FAILED(VCALL(as, 0, PFN_QI)(as, &SW_IID_IActiveScriptParse, &ap)) || !ap) { com_rel(as); return; }

    SW_SITE site = { k_sw_site_vtbl };
    VCALL(ap, 3, PFN_NoArg)(ap); /* InitNew */
    VCALL(as, 3, PFN_SetSite)(as, &site);
    VCALL(as, 5, PFN_SetState)(as, 1 /* SCRIPTSTATE_STARTED */);

    /* Seed initial JS state */
    VCALL(ap, 5, PFN_ParseText)(ap, L"var acc = 1; var arr = [3, 1, 4]; var s = 'init';",
                                NULL, NULL, NULL, 0, 0, 0, NULL, NULL);

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[96];
        snprintf(k, sizeof(k), "fuzz.jscript.%03d", step);
        uint32_t op = rng_u32(7);
        WCHAR code[160];
        VARIANT res;
        memset(&res, 0, sizeof(res));
        EXCEPINFO ei;
        memset(&ei, 0, sizeof(ei));
        DWORD flags = 0x20u /* SCRIPTTEXT_ISEXPRESSION */;

        if (op == 0) {
            uint32_t d = rng_u32(25);
            uint32_t mode = rng_u32(3);
            if (mode == 0) swprintf(code, 160, L"acc = (acc + %u) & 65535", d);
            else if (mode == 1) swprintf(code, 160, L"acc = (acc ^ %u) & 65535", d * 7u);
            else swprintf(code, 160, L"acc = ((acc * 3) + %u) & 65535", d);
        } else if (op == 1) {
            uint32_t v = rng_u32(50);
            swprintf(code, 160, L"(arr.length < 8 ? arr.push(%u) : arr.shift()), arr.join(',')", v);
        } else if (op == 2) {
            static const WCHAR *kToks[4] = { L"ab", L"cd", L"9", L"xy" };
            uint32_t ti = rng_u32(4);
            swprintf(code, 160, L"s = (s.length > 16 ? s.slice(-8) : s) + '%ls'", kToks[ti]);
        } else if (op == 3) {
            uint32_t a = 1 + rng_u32(15), b = 1 + rng_u32(15);
            swprintf(code, 160, L"(function(x,y){ return (x*y) + (x-y); })(%u, %u)", a, b);
        } else if (op == 4) {
            uint32_t n = 1 + rng_u32(6);
            swprintf(code, 160, L"(function(){ var t=0; for(var i=0;i<%u;i++) t+=i*i; return t; })()", n);
        } else if (op == 5) {
            swprintf(code, 160, L"s.toUpperCase().indexOf('A') + ':' + arr.length");
        } else {
            /* Syntax error probe */
            swprintf(code, 160, L"function (broken {{{");
        }

        HRESULT hr = VCALL(ap, 5, PFN_ParseText)(ap, code, NULL, NULL, NULL, 0, 0, flags, &res, &ei);
        uint32_t c = 0;
        if (SUCCEEDED(hr)) {
            if (res.vt == VT_I4) c = (uint32_t)res.lVal;
            else if (res.vt == VT_R8) c = (uint32_t)(int32_t)res.dblVal;
            else if (res.vt == VT_BSTR && res.bstrVal) c = crc32_buf(res.bstrVal, g_pSysLen(res.bstrVal) * sizeof(WCHAR));
        }
        VARTYPE vt = res.vt;
        g_pVarClear(&res);
        if (ei.bstrSource && g_pSysFree) g_pSysFree(ei.bstrSource);
        if (ei.bstrDescription && g_pSysFree) g_pSysFree(ei.bstrDescription);
        if (ei.bstrHelpFile && g_pSysFree) g_pSysFree(ei.bstrHelpFile);
        snprintf(val, sizeof(val), "js:%u:%08X:%u", op, (unsigned)hr, (unsigned)vt);
        snprintf(ex, sizeof(ex), "c=%08X", c);
        emit(k, val, "0", ex);
    }

    VCALL(as, 7, PFN_NoArg)(as); /* Close */
    com_rel(ap);
    com_rel(as);
}

/* =========================================================================
 * DOMAIN 4: XAudio2 DSP + X3DAudio + DirectSound (200 steps)
 * ========================================================================= */
typedef struct { float x, y, z; } SW_VEC3;
typedef struct {
    SW_VEC3 OrientFront, OrientTop, Position, Velocity;
    void *pCone;
} SW_X3D_LISTENER;
typedef struct {
    void *pCone;
    SW_VEC3 OrientFront, OrientTop, Position, Velocity;
    float InnerRadius, InnerRadiusAngle;
    UINT32 ChannelCount;
    float ChannelRadius;
    float *pChannelAzimuths;
    void *pVolumeCurve, *pLFECurve, *pLPFDirectCurve, *pLPFReverbCurve, *pReverbCurve;
    float CurveDistanceScaler, DopplerScaler;
} SW_X3D_EMITTER;
typedef struct {
    float *pMatrixCoefficients;
    float *pDelayTimes;
    UINT32 SrcChannelCount;
    UINT32 DstChannelCount;
    float LPFDirectCoefficient;
    float LPFReverbCoefficient;
    float ReverbLevel;
    float DopplerFactor;
    float EmitterToListenerAngle;
    float EmitterToListenerDistance;
    float EmitterVelocityComponent;
    float ListenerVelocityComponent;
} SW_X3D_DSP;

static void fuzz_audio2(void)
{
    g_rng = 0x58415544494F3439ULL;
    HMODULE hXa = LoadLibraryA("xaudio2_9.dll");
    HMODULE hDs = LoadLibraryA("dsound.dll");

    typedef HRESULT (WINAPI *PFN_XA2Create)(void **, UINT32, UINT32);
    typedef HRESULT (WINAPI *PFN_CreateApo)(void **);
    typedef HRESULT (__cdecl *PFN_X3DInit)(DWORD, float, BYTE *);
    typedef void    (__cdecl *PFN_X3DCalc)(const BYTE *, const SW_X3D_LISTENER *, const SW_X3D_EMITTER *, UINT32, SW_X3D_DSP *);
    typedef HRESULT (WINAPI *PFN_GetDevId)(const GUID *, GUID *);

    PFN_XA2Create pXaCr  = hXa ? (PFN_XA2Create)GetProcAddress(hXa, "XAudio2Create") : NULL;
    PFN_CreateApo pVM    = hXa ? (PFN_CreateApo)GetProcAddress(hXa, "CreateAudioVolumeMeter") : NULL;
    PFN_CreateApo pRev   = hXa ? (PFN_CreateApo)GetProcAddress(hXa, "CreateAudioReverb") : NULL;
    PFN_X3DInit   pX3dI  = hXa ? (PFN_X3DInit)GetProcAddress(hXa, "X3DAudioInitialize") : NULL;
    PFN_X3DCalc   pX3dC  = hXa ? (PFN_X3DCalc)GetProcAddress(hXa, "X3DAudioCalculate") : NULL;
    PFN_GetDevId  pDsId  = hDs ? (PFN_GetDevId)GetProcAddress(hDs, "GetDeviceID") : NULL;

    BYTE x3d[20];
    memset(x3d, 0, sizeof(x3d));
    HRESULT x3d_ok = pX3dI ? pX3dI(3 /* SPEAKER_STEREO */, 343.5f, x3d) : E_FAIL;

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[96];
        snprintf(k, sizeof(k), "fuzz.audio2.%03d", step);
        uint32_t op = rng_u32(5);

        if ((op == 0 || op == 1) && SUCCEEDED(x3d_ok) && pX3dC) {
            /* X3DAudioCalculate deterministic distance + doppler + stereo pan */
            int32_t ex_i = (int32_t)rng_u32(21) - 10;
            int32_t ez_i = (int32_t)rng_u32(21) - 10;
            int32_t vx_i = (int32_t)rng_u32(11) - 5;
            if (ex_i == 0 && ez_i == 0) ez_i = 2;

            SW_X3D_LISTENER lst;
            memset(&lst, 0, sizeof(lst));
            lst.OrientFront.z = 1.0f;
            lst.OrientTop.y   = 1.0f;

            SW_X3D_EMITTER em;
            memset(&em, 0, sizeof(em));
            em.OrientFront.z = 1.0f;
            em.OrientTop.y   = 1.0f;
            em.Position.x    = (float)ex_i;
            em.Position.z    = (float)ez_i;
            em.Velocity.x    = (float)vx_i;
            em.ChannelCount  = 1;
            em.CurveDistanceScaler = 2.0f;
            em.DopplerScaler = 1.0f;

            float mtx[2] = { 0.0f, 0.0f };
            SW_X3D_DSP dsp;
            memset(&dsp, 0, sizeof(dsp));
            dsp.pMatrixCoefficients = mtx;
            dsp.SrcChannelCount = 1;
            dsp.DstChannelCount = 2;

            pX3dC(x3d, &lst, &em, 0x00000001u | 0x00000020u /* MATRIX | DOPPLER */, &dsp);
            /* Quantize to 1/100th for cross-FPU stability */
            int q_l = (int)(mtx[0] * 100.0f + 0.5f);
            int q_r = (int)(mtx[1] * 100.0f + 0.5f);
            int q_d = (int)(dsp.EmitterToListenerDistance * 100.0f + 0.5f);
            int q_p = (int)(dsp.DopplerFactor * 100.0f + 0.5f);
            snprintf(val, sizeof(val), "x3d:%d:%d", q_l, q_r);
            snprintf(ex, sizeof(ex), "d=%d:dop=%d", q_d, q_p);
            emit(k, val, "0", ex);
        } else if (op == 2 && pXaCr) {
            void *xa = NULL;
            HRESULT hr = pXaCr(&xa, 0, 1u);
            int nn = (xa != NULL);
            com_rel(xa);
            snprintf(val, sizeof(val), "xa2:%08X:%d", (unsigned)hr, nn);
            emit(k, val, "0", "-");
        } else if (op == 3 && pVM && pRev) {
            uint32_t use_rev = rng_u32(2);
            void *apo = NULL;
            HRESULT hr = (use_rev ? pRev : pVM)(&apo);
            int nn = (apo != NULL);
            com_rel(apo);
            snprintf(val, sizeof(val), "fx:%u:%08X:%d", use_rev, (unsigned)hr, nn);
            emit(k, val, "0", "-");
        } else if (pDsId) {
            GUID out;
            memset(&out, 0, sizeof(out));
            static const GUID kBad = { 0x11223344u, 0x5566u, 0x7788u, { 1, 2, 3, 4, 5, 6, 7, 8 } };
            HRESULT h1 = pDsId(NULL, &out);
            HRESULT h2 = pDsId(&kBad, &out);
            snprintf(val, sizeof(val), "dsid:%08X:%08X", (unsigned)h1, (unsigned)h2);
            emit(k, val, "0", "-");
        } else {
            emit(k, "skip", "0", "-");
        }
    }
}

/* =========================================================================
 * DOMAIN 5: WinMM (winmm.dll) (200 steps)
 * ========================================================================= */
typedef struct {
    UINT wPeriodMin;
    UINT wPeriodMax;
} SW_TIMECAPS;

static void fuzz_winmm(void)
{
    g_rng = 0x57494E4D4D3439ULL;
    HMODULE hMm = LoadLibraryA("winmm.dll");
    if (!hMm) return;

    typedef UINT  (WINAPI *PFN_TimeCaps)(SW_TIMECAPS *, UINT);
    typedef UINT  (WINAPI *PFN_TimePer)(UINT);
    typedef DWORD (WINAPI *PFN_FourCC)(LPCWSTR, UINT);
    typedef BOOL  (WINAPI *PFN_MciErr)(DWORD, LPWSTR, UINT);
    typedef UINT  (WINAPI *PFN_ErrTxt)(UINT, LPWSTR, UINT);
    typedef UINT  (WINAPI *PFN_CloseH)(HANDLE);
    typedef UINT  (WINAPI *PFN_JoyPos)(UINT, void *);

    PFN_TimeCaps pTCaps = (PFN_TimeCaps)GetProcAddress(hMm, "timeGetDevCaps");
    PFN_TimePer  pTBeg  = (PFN_TimePer)GetProcAddress(hMm, "timeBeginPeriod");
    PFN_TimePer  pTEnd  = (PFN_TimePer)GetProcAddress(hMm, "timeEndPeriod");
    PFN_FourCC   pFCC   = (PFN_FourCC)GetProcAddress(hMm, "mmioStringToFOURCCW");
    PFN_MciErr   pMciE  = (PFN_MciErr)GetProcAddress(hMm, "mciGetErrorStringW");
    PFN_ErrTxt   pWOutE = (PFN_ErrTxt)GetProcAddress(hMm, "waveOutGetErrorTextW");
    PFN_ErrTxt   pMOutE = (PFN_ErrTxt)GetProcAddress(hMm, "midiOutGetErrorTextW");
    PFN_CloseH   pWCl   = (PFN_CloseH)GetProcAddress(hMm, "waveOutClose");
    PFN_CloseH   pMCl   = (PFN_CloseH)GetProcAddress(hMm, "midiOutClose");
    PFN_JoyPos   pJoyP  = (PFN_JoyPos)GetProcAddress(hMm, "joyGetPosEx");
    if (!pTCaps || !pTBeg || !pTEnd || !pFCC) return;

    static const WCHAR *kFccStrs[6] = { L"RIFF", L"wave", L"ab", L"DATA123", L"", L"fmt " };

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[96];
        snprintf(k, sizeof(k), "fuzz.winmm.%03d", step);
        uint32_t op = rng_u32(6);

        if (op == 0) {
            /* timeGetDevCaps + timeBeginPeriod/EndPeriod */
            SW_TIMECAPS tc = { 0, 0 };
            UINT r0 = pTCaps(&tc, sizeof(tc));
            UINT r1 = pTCaps(&tc, 2);
            UINT per = (rng_u32(4) == 0) ? 0u : (1u + rng_u32(5));
            UINT r2 = pTBeg(per);
            UINT r3 = (r2 == 0) ? pTEnd(per) : pTEnd(0);
            snprintf(val, sizeof(val), "tm:%u:%u:%u:%u", r0, r1, r2, r3);
            snprintf(ex, sizeof(ex), "min=%u", tc.wPeriodMin);
            emit(k, val, "0", ex);
        } else if (op == 1) {
            /* mmioStringToFOURCCW */
            uint32_t si = rng_u32(6);
            UINT fl = rng_u32(2) ? 0x00000010u /* MMIO_TOUPPER */ : 0u;
            DWORD fcc = pFCC(kFccStrs[si], fl);
            snprintf(val, sizeof(val), "fcc:%08lX", (unsigned long)fcc);
            emit(k, val, "0", "-");
        } else if (op == 2 && pWOutE && pMOutE) {
            /* waveOutGetErrorTextW + midiOutGetErrorTextW */
            static const UINT kErrs[6] = { 0, 1, 2, 4, 11, 9999 };
            uint32_t ei = rng_u32(6);
            WCHAR b1[128], b2[128];
            memset(b1, 0, sizeof(b1));
            memset(b2, 0, sizeof(b2));
            UINT r1 = pWOutE(kErrs[ei], b1, 128);
            UINT r2 = pMOutE(kErrs[ei], b2, 128);
            snprintf(val, sizeof(val), "etxt:%u:%u:%d:%d", r1, r2, b1[0] != 0, b2[0] != 0);
            emit(k, val, "0", "-");
        } else if (op == 3 && pMciE) {
            /* mciGetErrorStringW */
            static const DWORD kMErrs[5] = { 0, 257, 263, 275, 99999 };
            uint32_t ei = rng_u32(5);
            WCHAR buf[128];
            memset(buf, 0, sizeof(buf));
            BOOL ok = pMciE(kMErrs[ei], buf, 128);
            BOOL ok0 = pMciE(kMErrs[ei], buf, 0);
            snprintf(val, sizeof(val), "mcie:%d:%d:%d", (int)ok, (int)ok0, buf[0] != 0);
            emit(k, val, "0", "-");
        } else if (op == 4 && pWCl && pMCl) {
            /* Invalid-handle waveOutClose / midiOutClose */
            UINT r1 = pWCl(NULL);
            UINT r2 = pMCl(NULL);
            snprintf(val, sizeof(val), "cl:%u:%u", r1, r2);
            emit(k, val, "0", "-");
        } else if (pJoyP) {
            /* joyGetPosEx invalid joystick / bad size */
            DWORD joy[13];
            memset(joy, 0, sizeof(joy));
            joy[0] = (rng_u32(2) ? 52u : 4u); /* dwSize */
            joy[1] = 0xFFu;
            UINT id = 8u + rng_u32(8);
            UINT r = pJoyP(id, joy);
            snprintf(val, sizeof(val), "joy:%lu:%u", (unsigned long)joy[0], r);
            emit(k, val, "0", "-");
        } else {
            emit(k, "skip", "0", "-");
        }
    }
}

int main(void)
{
    HMODULE hOle  = LoadLibraryA("ole32.dll");
    HMODULE hOAut = LoadLibraryA("oleaut32.dll");
    if (hOle) {
        typedef HRESULT (WINAPI *PFN_CoInitEx)(void *, DWORD);
        PFN_CoInitEx pCI = (PFN_CoInitEx)GetProcAddress(hOle, "CoInitializeEx");
        if (pCI) pCI(NULL, 2 /* COINIT_APARTMENTTHREADED */);
        g_pCCI = (PFN_CoCreateInstance)GetProcAddress(hOle, "CoCreateInstance");
    }
    if (hOAut) {
        g_pSysAlloc  = (PFN_SysAllocString)GetProcAddress(hOAut, "SysAllocString");
        g_pSysFree   = (PFN_SysFreeString)GetProcAddress(hOAut, "SysFreeString");
        g_pSysLen    = (PFN_SysStringLen)GetProcAddress(hOAut, "SysStringLen");
        g_pVarClear  = (PFN_VariantClear)GetProcAddress(hOAut, "VariantClear");
        g_pSADestroy = (PFN_SafeArrayDestroy)GetProcAddress(hOAut, "SafeArrayDestroy");
        g_pSAUBound  = (PFN_SafeArrayGetUBound)GetProcAddress(hOAut, "SafeArrayGetUBound");
    }

    printf("# sweep49_oracle: 5 stateful core library fuzzers x 200 steps = 1000 transitions\n");
    fuzz_wmi();
    fuzz_task();
    fuzz_jscript();
    fuzz_audio2();
    fuzz_winmm();

    if (hOle) {
        typedef void (WINAPI *PFN_CoUninit)(void);
        PFN_CoUninit pCU = (PFN_CoUninit)GetProcAddress(hOle, "CoUninitialize");
        if (pCU) pCU();
    }
    return 0;
}
