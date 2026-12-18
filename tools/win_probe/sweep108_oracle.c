/*
 * sweep108_oracle.c - Wave #24 Sweep Pack 108:
 *                     Newly Implemented P3 DLLs (Batch 2: 11 DLLs) +
 *                     RtlRunOnceComplete / InitOnceComplete + PEB/TEB Flags
 *                     (5 domains x 200 steps = 1,000 stateful Win11 26100 probes)
 *
 * Five stateful domains (200 x 5 = 1,000 steps), headless, offline, deterministic:
 *   1. fuzz.s108_smartcard_csp  (200 steps): slbcsp.dll + sccbase.dll + gpkcsp.dll
 *                                            (CPAcquireContext/Release/GetProvParam/Hash/GenRandom).
 *   2. fuzz.s108_netcfg_wu_dxt  (200 steps): netcfgx.dll (COM/INetCfg read-only) +
 *                                            wuaueng.dll (exports/COM/invalid-arg) +
 *                                            dxtrans.dll (COM/DllEnumClassObjects/pixel math).
 *   3. fuzz.s108_wlan_dsq_sas   (200 steps): wlanui.dll (invalid-arg/free, zero UI) +
 *                                            dsquery.dll (COM ICommonQuery + invalid-arg, zero UI) +
 *                                            sas.dll (SendSAS).
 *   4. fuzz.s108_wpc_pwrsh      (200 steps): wpc.dll (COM IWindowsParentalControls/IWPCSettings) +
 *                                            pwrshplugin.dll (WSMan plugin invalid-arg/exports).
 *   5. fuzz.s108_runonce_peb_teb(200 steps): ntdll!RtlRunOnce* & kernel32!InitOnce* (misaligned
 *                                            0x1061/0x1062 Context probes + state machine) +
 *                                            PEB.CrossProcessFlags & TEB.SameTebFlags checks.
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
#include <setjmp.h>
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
#define VSLOT(obj, idx) ((*(void ***)(obj))[(idx)])

static const GUID G_BOGUS = { 0xDEADBEEF, 0x4242, 0x1080, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };
static const GUID G_IID_IUnknown      = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_IID_IClassFactory = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_CLSID_CNetCfg    = { 0x5B035261, 0x40F9, 0x11D1, { 0xAA,0xEC,0x00,0x80,0x5F,0xC1,0x27,0x0E } };
static const GUID G_IID_INetCfg      = { 0xC0E8AE93, 0x306E, 0x11D1, { 0xAA,0xCF,0x00,0x80,0x5F,0xC1,0x27,0x0E } };
static const GUID G_IID_INetCfgLock  = { 0xC0E8AE9F, 0x306E, 0x11D1, { 0xAA,0xCF,0x00,0x80,0x5F,0xC1,0x27,0x0E } };
static const GUID G_CLSID_CommonQry  = { 0x83BC5EC0, 0x6F2A, 0x11D0, { 0xA1,0xC4,0x00,0xAA,0x00,0xC1,0x6E,0x65 } };
static const GUID G_IID_ICommonQuery = { 0xAB50DEC0, 0x6F1D, 0x11D0, { 0xA1,0xC4,0x00,0xAA,0x00,0xC1,0x6E,0x65 } };
static const GUID G_CLSID_WPC        = { 0xE77CC89B, 0x7401, 0x4C04, { 0x8C,0xED,0x14,0x9D,0xB3,0x5A,0xDD,0x04 } };
static const GUID G_IID_IWPC         = { 0x28B4D88B, 0xE072, 0x49E6, { 0x80,0x4D,0x26,0xED,0xBE,0x21,0xA7,0xB9 } };
static const GUID G_IID_IWPCCore     = { 0x4FF40A0F, 0x3F3B, 0x4D7C, { 0xA4,0x1B,0x4F,0x39,0xD7,0xB4,0x4D,0x05 } };
static const GUID G_IID_IWPCSettings = { 0x8FDF6CA1, 0x0189, 0x47E4, { 0xB6,0x70,0x1A,0x8A,0x46,0x36,0xE3,0x40 } };

static HMODULE g_ole32;
static HMODULE g_ntdll;
static HMODULE g_kernel32;
static HRESULT (WINAPI *p_CoInitializeEx)(LPVOID, DWORD);
static void    (WINAPI *p_CoUninitialize)(void);
static void    (WINAPI *p_CoTaskMemFree)(LPVOID);
static HRESULT (WINAPI *p_CoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);

static void com_release(void *p)
{
    if (p) IUnknown_Release((IUnknown *)p);
}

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

static void common_init(void)
{
    g_ntdll    = GetModuleHandleA("ntdll.dll");
    g_kernel32 = GetModuleHandleA("kernel32.dll");
    g_ole32    = LoadLibraryA("ole32.dll");
    LOAD(g_ole32, CoInitializeEx);
    LOAD(g_ole32, CoUninitialize);
    LOAD(g_ole32, CoTaskMemFree);
    LOAD(g_ole32, CoCreateInstance);
    if (p_CoInitializeEx) p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
}

static void common_cleanup(void)
{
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
 * DOMAIN 1: fuzz.s108_smartcard_csp (200 steps) - slbcsp + sccbase + gpkcsp
 * ============================================================================ */

typedef struct {
    const char *tag;
    HMODULE mod;
    BOOL (WINAPI *CPAcquireContext)(ULONG_PTR *, const char *, DWORD, const void *);
    BOOL (WINAPI *CPAcquireContextW)(ULONG_PTR *, const WCHAR *, DWORD, const void *);
    BOOL (WINAPI *CPReleaseContext)(ULONG_PTR, DWORD);
    BOOL (WINAPI *CPGetProvParam)(ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD);
    BOOL (WINAPI *CPGenRandom)(ULONG_PTR, DWORD, BYTE *);
    BOOL (WINAPI *CPCreateHash)(ULONG_PTR, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
    BOOL (WINAPI *CPHashData)(ULONG_PTR, ULONG_PTR, const BYTE *, DWORD, DWORD);
    BOOL (WINAPI *CPGetHashParam)(ULONG_PTR, ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD);
    BOOL (WINAPI *CPDestroyHash)(ULONG_PTR, ULONG_PTR);
} S108_CSP;

static S108_CSP g_csps[3];

static void load_csp(S108_CSP *c, const char *tag, const char *dll)
{
    c->tag = tag;
    c->mod = LoadLibraryA(dll);
    if (!c->mod) return;
    LOAD_AS(c->mod, "CPAcquireContext",  c->CPAcquireContext);
    LOAD_AS(c->mod, "CPAcquireContextW", c->CPAcquireContextW);
    LOAD_AS(c->mod, "CPReleaseContext",  c->CPReleaseContext);
    LOAD_AS(c->mod, "CPGetProvParam",    c->CPGetProvParam);
    LOAD_AS(c->mod, "CPGenRandom",       c->CPGenRandom);
    LOAD_AS(c->mod, "CPCreateHash",      c->CPCreateHash);
    LOAD_AS(c->mod, "CPHashData",        c->CPHashData);
    LOAD_AS(c->mod, "CPGetHashParam",    c->CPGetHashParam);
    LOAD_AS(c->mod, "CPDestroyHash",     c->CPDestroyHash);
}

static void probe_one_csp(const S108_CSP *c, uint32_t sub, uint32_t a, char *out, size_t cap)
{
    if (!c->mod) { snprintf(out, cap, "%s:MISSING_DLL", c->tag); return; }
    if (sub == 0) {
        static const char *const exps[16] = {
            "CPAcquireContext", "CPAcquireContextW", "CPReleaseContext", "CPGetProvParam",
            "CPSetProvParam", "CPGenRandom", "CPCreateHash", "CPDestroyHash",
            "CPDuplicateHash", "CPHashData", "CPGetHashParam", "CPSetHashParam",
            "CPGenKey", "CPDeriveKey", "CPEncrypt", "CPSignHash"
        };
        unsigned long mask = probe_exports_mask(c->mod, exps, 16);
        ULONG_PTR prov = 0;
        SetLastError(0);
        BOOL r_null = c->CPAcquireContext ? c->CPAcquireContext(NULL, NULL, 0xF0000040u, NULL) : FALSE;
        DWORD e_null = GetLastError();
        SetLastError(0);
        BOOL r_bad = c->CPAcquireContext ? c->CPAcquireContext(&prov, NULL, 0x12345678u, NULL) : FALSE;
        DWORD e_bad = GetLastError();
        if (r_bad && prov && c->CPReleaseContext) c->CPReleaseContext(prov, 0);
        SetLastError(0);
        BOOL r_rel0 = c->CPReleaseContext ? c->CPReleaseContext(0, 0) : FALSE;
        DWORD e_rel0 = GetLastError();
        snprintf(out, cap, "%s0:%04lX:%d:%08lX:%d:%08lX:%d:%08lX",
                 c->tag, mask, r_null ? 1 : 0, H(e_null), r_bad ? 1 : 0, H(e_bad), r_rel0 ? 1 : 0, H(e_rel0));
    } else if (sub == 1) {
        ULONG_PTR prov = 0;
        SetLastError(0);
        BOOL acq = c->CPAcquireContext ? c->CPAcquireContext(&prov, NULL, 0xF0000040u /* VERIFYCONTEXT|SILENT */, NULL) : FALSE;
        DWORD e_acq = acq ? 0u : GetLastError();
        DWORD nlen = 0, ptype = 0, ptlen = sizeof(ptype);
        BOOL g1 = FALSE, g2 = FALSE, g_bad = FALSE;
        DWORD e_bad = 0;
        if (acq && prov && c->CPGetProvParam) {
            g1 = c->CPGetProvParam(prov, 4 /* PP_NAME */, NULL, &nlen, 0);
            g2 = c->CPGetProvParam(prov, 16 /* PP_PROVTYPE */, (BYTE *)&ptype, &ptlen, 0);
            SetLastError(0);
            g_bad = c->CPGetProvParam(prov, 0xFFFFu, NULL, &nlen, 0);
            e_bad = GetLastError();
        }
        BYTE rnd[16] = {0};
        BOOL gr = (acq && prov && c->CPGenRandom) ? c->CPGenRandom(prov, sizeof(rnd), rnd) : FALSE;
        BOOL rel = (acq && prov && c->CPReleaseContext) ? c->CPReleaseContext(prov, 0) : FALSE;
        snprintf(out, cap, "%s1:%d:%08lX:%d:%d:%d:%lu:%d:%08lX:%d:%d",
                 c->tag, acq ? 1 : 0, H(e_acq), g1 ? 1 : 0, nlen > 0, g2 ? 1 : 0, H(ptype),
                 g_bad ? 1 : 0, H(e_bad), gr ? 1 : 0, rel ? 1 : 0);
    } else {
        ULONG_PTR prov = 0, h = 0;
        BOOL acq = c->CPAcquireContext ? c->CPAcquireContext(&prov, NULL, 0xF0000040u, NULL) : FALSE;
        DWORD alg = (a & 1) ? 0x00008004u /* CALG_SHA1 */ : 0x0000800Cu /* CALG_SHA_256 */;
        SetLastError(0);
        BOOL ch = (acq && prov && c->CPCreateHash) ? c->CPCreateHash(prov, alg, 0, 0, &h) : FALSE;
        DWORD e_ch = ch ? 0u : GetLastError();
        BOOL hd = (ch && h && c->CPHashData) ? c->CPHashData(prov, h, (const BYTE *)"abc", 3, 0) : FALSE;
        BYTE dig[32] = {0};
        DWORD dlen = sizeof(dig);
        BOOL gp = (hd && c->CPGetHashParam) ? c->CPGetHashParam(prov, h, 2 /* HP_HASHVAL */, dig, &dlen, 0) : FALSE;
        BOOL dh = (ch && h && c->CPDestroyHash) ? c->CPDestroyHash(prov, h) : FALSE;
        SetLastError(0);
        BOOL ch_bad = (acq && prov && c->CPCreateHash) ? c->CPCreateHash(prov, 0, 0, 0, &h) : FALSE;
        DWORD e_chb = GetLastError();
        if (acq && prov && c->CPReleaseContext) c->CPReleaseContext(prov, 0);
        snprintf(out, cap, "%s2:%d:%d:%08lX:%d:%d:%lu:%02X%02X:%d:%d:%08lX",
                 c->tag, acq ? 1 : 0, ch ? 1 : 0, H(e_ch), hd ? 1 : 0, gp ? 1 : 0, H(dlen),
                 (unsigned)dig[0], (unsigned)dig[1], dh ? 1 : 0, ch_bad ? 1 : 0, H(e_chb));
    }
}

static void d1_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)b; (void)c; (void)d;
    if (op < 9u) {
        probe_one_csp(&g_csps[op / 3u], op % 3u, a, out, cap);
        return;
    }
    /* op 9: cross-CSP presence summary + zero-handle error matrix */
    int idx = (int)(a % 3u);
    const S108_CSP *p = &g_csps[idx];
    if (!p->mod) {
        snprintf(out, cap, "csp_sum:%d:%d:%d:%s:MISSING_DLL",
                 g_csps[0].mod != NULL, g_csps[1].mod != NULL, g_csps[2].mod != NULL, p->tag);
        return;
    }
    ULONG_PTR h = 0;
    BYTE buf[8] = {0};
    DWORD len = sizeof(buf);
    SetLastError(0);
    BOOL r1 = p->CPGetProvParam ? p->CPGetProvParam(0, 4, buf, &len, 0) : FALSE;
    DWORD e1 = GetLastError();
    SetLastError(0);
    BOOL r2 = p->CPCreateHash ? p->CPCreateHash(0, 0x8004u, 0, 0, &h) : FALSE;
    DWORD e2 = GetLastError();
    SetLastError(0);
    BOOL r3 = p->CPDestroyHash ? p->CPDestroyHash(0, 0) : FALSE;
    DWORD e3 = GetLastError();
    snprintf(out, cap, "csp_bad:%s:%d:%08lX:%d:%08lX:%d:%08lX",
             p->tag, r1 ? 1 : 0, H(e1), r2 ? 1 : 0, H(e2), r3 ? 1 : 0, H(e3));
}

static void fuzz_s108_smartcard_csp(void)
{
    GUARD_TRY
    load_csp(&g_csps[0], "slb", "slbcsp.dll");
    load_csp(&g_csps[1], "scc", "sccbase.dll");
    load_csp(&g_csps[2], "gpk", "gpkcsp.dll");
    GUARD_END

    run_domain("s108_smartcard_csp", 0x1080101ULL, 10, 1, "MISSING_DLL", d1_step);
}

/* ============================================================================
 * DOMAIN 2: fuzz.s108_netcfg_wu_dxt (200 steps) - netcfgx + wuaueng + dxtrans
 * ============================================================================ */

static HMODULE g_netcfgx;
static HRESULT (WINAPI *p_netcfg_DCO)(const GUID *, const GUID *, void **);
static HRESULT (WINAPI *p_netcfg_DCU)(void);
static DWORD   (WINAPI *p_NetClassInstaller)(DWORD, HANDLE, void *);
static DWORD   (WINAPI *p_ModemClassCoInstaller)(DWORD, HANDLE, void *, void *);
static BOOL    (WINAPI *p_NetPropPageProvider)(void *, void *, LPARAM);
static HRESULT (WINAPI *p_SvchostChangeSvchostGroup)(const WCHAR *, const WCHAR *);
static HRESULT (WINAPI *p_UpdateLanaConfigUsingAnswerfile)(const WCHAR *, const WCHAR *);

static HMODULE g_wuaueng;
static HRESULT (WINAPI *p_wu_DCO)(const GUID *, const GUID *, void **);
static HRESULT (WINAPI *p_wu_DCU)(void);
static HRESULT (WINAPI *p_GetAUOptionsEx)(DWORD *, DWORD *, DWORD *);
static HRESULT (WINAPI *p_GetEngineStatusInfo)(DWORD *);
static HRESULT (WINAPI *p_WUCheckForUpdatesAtShutdown)(BOOL *);

static HMODULE g_dxtrans;
typedef struct { BYTE B, G, R, A; } S108_DXS;
typedef struct { S108_DXS *pSamples; ULONG cSamples; ULONG x; ULONG y; DWORD fmt; } S108_DXDITHER;
typedef struct { float frac; unsigned short idx; BYTE weight; BYTE pad; } S108_DXLIMAP;

static HRESULT (WINAPI *p_dxt_DCO)(const GUID *, const GUID *, void **);
static HRESULT (WINAPI *p_dxt_DCU)(void);
static HRESULT (WINAPI *p_DllEnumClassObjects)(ULONG, GUID *, IUnknown **);
static void    (WINAPI *p_DXConstOverArray)(S108_DXS *, const S108_DXS *, ULONG);
static void    (WINAPI *p_DXConstUnderArray)(S108_DXS *, const S108_DXS *, ULONG);
static void    (WINAPI *p_DXOverArray)(S108_DXS *, const S108_DXS *, ULONG);
static void    (WINAPI *p_DXOverArrayMMX)(S108_DXS *, const S108_DXS *, ULONG);
static void    (WINAPI *p_DXLinearInterpolateArray)(const S108_DXS *, S108_DXLIMAP *, S108_DXS *, ULONG);
static void    (WINAPI *p_DXDitherArray)(const S108_DXDITHER *);

static SW_NOINLINE HRESULT call_nc_svchost_null(void) { return p_SvchostChangeSvchostGroup ? p_SvchostChangeSvchostGroup(NULL, NULL) : E_NOTIMPL; }
static SW_NOINLINE HRESULT call_nc_lana_null(void)    { return p_UpdateLanaConfigUsingAnswerfile ? p_UpdateLanaConfigUsingAnswerfile(NULL, NULL) : E_NOTIMPL; }
static SW_NOINLINE HRESULT call_wu_au_null(void)      { return p_GetAUOptionsEx ? p_GetAUOptionsEx(NULL, NULL, NULL) : E_NOTIMPL; }
static SW_NOINLINE HRESULT call_wu_stat_null(void) { return p_GetEngineStatusInfo ? p_GetEngineStatusInfo(NULL) : E_NOTIMPL; }
static SW_NOINLINE HRESULT call_wu_chk_null(void) { return p_WUCheckForUpdatesAtShutdown ? p_WUCheckForUpdatesAtShutdown(NULL) : E_NOTIMPL; }

static void d2_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* netcfgx: exports + DllCanUnloadNow + DllGetClassObject */
        if (!g_netcfgx) { snprintf(out, cap, "netcfg:MISSING_DLL"); return; }
        static const char *const exps[12] = {
            "DllGetClassObject", "DllCanUnloadNow", "HrDiAddComponentToINetCfg",
            "NetClassInstaller", "ModemClassCoInstaller", "NetPropPageProvider",
            "RasCountBindings", "RasAddBindings", "RasRemoveBindings",
            "LanaCfgFromCommandArgs", "SvchostChangeSvchostGroup", "UpdateLanaConfigUsingAnswerfile"
        };
        unsigned long mask = probe_exports_mask(g_netcfgx, exps, 12);
        IClassFactory *cf = NULL;
        void *bad = (void *)(uintptr_t)1;
        HRESULT h1 = p_netcfg_DCO ? p_netcfg_DCO(&G_CLSID_CNetCfg, &G_IID_IClassFactory, (void **)&cf) : E_NOTIMPL;
        HRESULT h2 = p_netcfg_DCO ? p_netcfg_DCO(&G_BOGUS, &G_IID_IClassFactory, &bad) : E_NOTIMPL;
        HRESULT h3 = p_netcfg_DCO ? p_netcfg_DCO(&G_CLSID_CNetCfg, &G_BOGUS, &bad) : E_NOTIMPL;
        HRESULT hu = p_netcfg_DCU ? p_netcfg_DCU() : E_NOTIMPL;
        if (cf) IClassFactory_Release(cf);
        snprintf(out, cap, "nc0:%03lX:%08lX:%d:%08lX:%08lX:%08lX", mask, H(h1), cf != NULL, H(h2), H(h3), H(hu));
        return;
    }
    case 1: { /* netcfgx: CreateInstance + QueryInterface matrix */
        if (!g_netcfgx || !p_netcfg_DCO) { snprintf(out, cap, "netcfg:MISSING_DLL"); return; }
        IClassFactory *cf = NULL;
        HRESULT hf = p_netcfg_DCO(&G_CLSID_CNetCfg, &G_IID_IClassFactory, (void **)&cf);
        void *nc = NULL, *lk = NULL, *unk = NULL, *bg = NULL, *agg = NULL;
        HRESULT h1 = (SUCCEEDED(hf) && cf) ? IClassFactory_CreateInstance(cf, NULL, &G_IID_INetCfg, &nc) : hf;
        HRESULT h_agg = (SUCCEEDED(hf) && cf) ? IClassFactory_CreateInstance(cf, (IUnknown *)(uintptr_t)nc, &G_IID_INetCfg, &agg) : E_FAIL;
        HRESULT q1 = nc ? IUnknown_QueryInterface((IUnknown *)nc, &G_IID_IUnknown, &unk) : E_FAIL;
        HRESULT q2 = nc ? IUnknown_QueryInterface((IUnknown *)nc, &G_IID_INetCfgLock, &lk) : E_FAIL;
        HRESULT q3 = nc ? IUnknown_QueryInterface((IUnknown *)nc, &G_BOGUS, &bg) : E_FAIL;
        com_release(agg); com_release(unk); com_release(lk); com_release(nc);
        if (cf) IClassFactory_Release(cf);
        snprintf(out, cap, "nc1:%08lX:%08lX:%08lX:%08lX:%08lX:%08lX", H(hf), H(h1), H(h_agg), H(q1), H(q2), H(q3));
        return;
    }
    case 2: { /* netcfgx: Read-only INetCfg Initialize/Apply(no-lock)/FindComponent/Uninitialize */
        if (!g_netcfgx || !p_netcfg_DCO) { snprintf(out, cap, "netcfg:MISSING_DLL"); return; }
        typedef HRESULT (STDMETHODCALLTYPE *PFN_Init)(void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *PFN_Uninit)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *PFN_Apply)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *PFN_Find)(void *, const WCHAR *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *PFN_GetId)(void *, WCHAR **);
        IClassFactory *cf = NULL;
        void *nc = NULL, *comp = NULL, *comp2 = NULL;
        HRESULT hf = p_netcfg_DCO(&G_CLSID_CNetCfg, &G_IID_IClassFactory, (void **)&cf);
        HRESULT hc = (SUCCEEDED(hf) && cf) ? IClassFactory_CreateInstance(cf, NULL, &G_IID_INetCfg, &nc) : hf;
        HRESULT hi1 = E_FAIL, hi2 = E_FAIL, hap = E_FAIL, hf1 = E_FAIL, hf2 = E_FAIL, hu = E_FAIL;
        int id_ok = 0;
        if (SUCCEEDED(hc) && nc) {
            hi1 = ((PFN_Init)VSLOT(nc, 3))(nc, NULL);
            hi2 = ((PFN_Init)VSLOT(nc, 3))(nc, NULL);
            hap = ((PFN_Apply)VSLOT(nc, 5))(nc);
            hf1 = ((PFN_Find)VSLOT(nc, 8))(nc, L"ms_tcpip", &comp);
            if (SUCCEEDED(hf1) && comp) {
                WCHAR *id = NULL;
                if (SUCCEEDED(((PFN_GetId)VSLOT(comp, 6))(comp, &id)) && id) {
                    id_ok = (_wcsicmp(id, L"ms_tcpip") == 0);
                    if (p_CoTaskMemFree) p_CoTaskMemFree(id);
                }
                com_release(comp);
            }
            hf2 = ((PFN_Find)VSLOT(nc, 8))(nc, L"ms_no_such_comp_108", &comp2);
            com_release(comp2);
            if (SUCCEEDED(hi1)) hu = ((PFN_Uninit)VSLOT(nc, 4))(nc);
            com_release(nc);
        }
        if (cf) IClassFactory_Release(cf);
        snprintf(out, cap, "nc2:%08lX:%08lX:%08lX:%08lX:%08lX:%d:%08lX:%08lX",
                 H(hc), H(hi1), H(hi2), H(hap), H(hf1), id_ok, H(hf2), H(hu));
        return;
    }
    case 3: { /* netcfgx: invalid/NULL arg validation on helper exports */
        if (!g_netcfgx) { snprintf(out, cap, "netcfg:MISSING_DLL"); return; }
        DWORD r1 = p_NetClassInstaller ? p_NetClassInstaller(1, NULL, NULL) : 0xFFFFu;
        DWORD r2 = p_ModemClassCoInstaller ? p_ModemClassCoInstaller(1, NULL, NULL, NULL) : 0xFFFFu;
        BOOL  r3 = p_NetPropPageProvider ? p_NetPropPageProvider(NULL, NULL, 0) : FALSE;
        HRESULT h4 = call_nc_svchost_null();
        HRESULT h5 = call_nc_lana_null();
        snprintf(out, cap, "nc3:%lu:%lu:%d:%08lX:%08lX", H(r1), H(r2), r3 ? 1 : 0, H(h4), H(h5));
        return;
    }
    case 4: { /* wuaueng: exports + DllGetClassObject + DllCanUnloadNow */
        if (!g_wuaueng) { snprintf(out, cap, "wu:MISSING_DLL"); return; }
        static const char *const exps[13] = {
            "DllGetClassObject", "DllCanUnloadNow", "GetAUOptionsEx", "WUCheckForUpdatesAtShutdown",
            "GetEngineStatusInfo", "RegisterServiceVersion", "ServiceMain", "WUServiceMain",
            "ServiceHandler", "GeneralizeForImaging", "DSRunStoreAsComServer",
            "UHRunRemoteHandlerServer", "WUAutoUpdateAtShutdown"
        };
        unsigned long mask = probe_exports_mask(g_wuaueng, exps, 13);
        void *cf = (void *)(uintptr_t)1;
        HRESULT h1 = p_wu_DCO ? p_wu_DCO(&G_BOGUS, &G_IID_IClassFactory, &cf) : E_NOTIMPL;
        HRESULT h2 = p_wu_DCU ? p_wu_DCU() : E_NOTIMPL;
        snprintf(out, cap, "wu0:%04lX:%08lX:%d:%08lX", mask, H(h1), cf == NULL, H(h2));
        return;
    }
    case 5: { /* wuaueng: safe NULL-arg validation ONLY */
        if (!g_wuaueng) { snprintf(out, cap, "wu:MISSING_DLL"); return; }
        HRESULT h1 = call_wu_au_null();
        HRESULT h2 = call_wu_stat_null();
        HRESULT h3 = call_wu_chk_null();
        snprintf(out, cap, "wu1:%08lX:%08lX:%08lX", H(h1), H(h2), H(h3));
        return;
    }
    case 6: { /* dxtrans: exports + DllGetClassObject + DllCanUnloadNow + DllEnumClassObjects */
        if (!g_dxtrans) { snprintf(out, cap, "dxt:MISSING_DLL"); return; }
        static const char *const exps[9] = {
            "DllGetClassObject", "DllCanUnloadNow", "DllEnumClassObjects",
#ifdef _WIN64
            "?DXConstOverArray@@YAXPEAVDXPMSAMPLE@@AEBV1@K@Z",
            "?DXConstUnderArray@@YAXPEAVDXPMSAMPLE@@AEBV1@K@Z",
            "?DXDitherArray@@YAXPEBUDXDITHERDESC@@@Z",
            "?DXLinearInterpolateArray@@YAXPEBVDXBASESAMPLE@@PEAUDXLIMAPINFO@@PEAV1@K@Z",
            "?DXOverArray@@YAXPEAVDXPMSAMPLE@@PEBV1@K@Z",
            "?DXOverArrayMMX@@YAXPEAVDXPMSAMPLE@@PEBV1@K@Z"
#else
            "?DXConstOverArray@@YGXPAVDXPMSAMPLE@@ABV1@K@Z",
            "?DXConstUnderArray@@YGXPAVDXPMSAMPLE@@ABV1@K@Z",
            "?DXDitherArray@@YGXPBUDXDITHERDESC@@@Z",
            "?DXLinearInterpolateArray@@YGXPBVDXBASESAMPLE@@PAUDXLIMAPINFO@@PAV1@K@Z",
            "?DXOverArray@@YGXPAVDXPMSAMPLE@@PBV1@K@Z",
            "?DXOverArrayMMX@@YGXPAVDXPMSAMPLE@@PBV1@K@Z"
#endif
        };
        unsigned long mask = probe_exports_mask(g_dxtrans, exps, 9);
        void *cf = (void *)(uintptr_t)1;
        HRESULT h1 = p_dxt_DCO ? p_dxt_DCO(&G_BOGUS, &G_IID_IClassFactory, &cf) : E_NOTIMPL;
        HRESULT h2 = p_dxt_DCU ? p_dxt_DCU() : E_NOTIMPL;
        GUID g0; memset(&g0, 0, sizeof(g0));
        IUnknown *u0 = NULL, *u9 = NULL;
        HRESULT he0 = p_DllEnumClassObjects ? p_DllEnumClassObjects(0, &g0, &u0) : E_NOTIMPL;
        if (SUCCEEDED(he0) && u0) IUnknown_Release(u0);
        HRESULT he9 = p_DllEnumClassObjects ? p_DllEnumClassObjects(9999u, &g0, &u9) : E_NOTIMPL;
        if (SUCCEEDED(he9) && u9) IUnknown_Release(u9);
        snprintf(out, cap, "dxt0:%03lX:%08lX:%d:%08lX:%08lX:%08lX", mask, H(h1), cf == NULL, H(h2), H(he0), H(he9));
        return;
    }
    case 7: { /* dxtrans: DXConstOverArray & DXConstUnderArray */
        if (!g_dxtrans) { snprintf(out, cap, "dxt:MISSING_DLL"); return; }
        BYTE al = (BYTE)((a % 3u == 0) ? 0 : ((a % 3u == 1) ? 128 : 255));
        S108_DXS dst1[2] = { { 255, 0, 0, 255 }, { 0, 255, 0, 255 } };
        S108_DXS val1    = { 0, 0, (BYTE)(al / 2), al };
        if (p_DXConstOverArray) p_DXConstOverArray(dst1, &val1, 2);
        S108_DXS dst2[1] = { { 0, 0, (BYTE)(al / 2), al } };
        S108_DXS val2    = { 255, 0, 0, 255 };
        if (p_DXConstUnderArray) p_DXConstUnderArray(dst2, &val2, 1);
        snprintf(out, cap, "dxt1:%u:%u:%u:%u:%u:%u:%u:%u:%u",
                 (unsigned)al,
                 (unsigned)dst1[0].B, (unsigned)dst1[0].G, (unsigned)dst1[0].R, (unsigned)dst1[0].A,
                 (unsigned)dst2[0].B, (unsigned)dst2[0].G, (unsigned)dst2[0].R, (unsigned)dst2[0].A);
        return;
    }
    case 8: { /* dxtrans: DXOverArray & DXOverArrayMMX */
        if (!g_dxtrans) { snprintf(out, cap, "dxt:MISSING_DLL"); return; }
        BYTE al = (BYTE)((b & 1) ? 255 : 128);
        S108_DXS d1[2] = { { 200, 10, 20, 255 }, { 50, 100, 150, 255 } };
        S108_DXS d2[2] = { { 200, 10, 20, 255 }, { 50, 100, 150, 255 } };
        S108_DXS s[2]  = { { 0, (BYTE)(al / 2), 0, al }, { (BYTE)(al / 2), 0, (BYTE)(al / 2), al } };
        if (p_DXOverArray) p_DXOverArray(d1, s, 2);
        if (p_DXOverArrayMMX) p_DXOverArrayMMX(d2, s, 2);
        int eq = (memcmp(d1, d2, sizeof(d1)) == 0);
        snprintf(out, cap, "dxt2:%u:%d:%u:%u:%u:%u",
                 (unsigned)al, eq, (unsigned)d1[0].B, (unsigned)d1[0].G, (unsigned)d1[0].R, (unsigned)d1[0].A);
        return;
    }
    case 9: { /* dxtrans: DXLinearInterpolateArray & DXDitherArray */
        if (!g_dxtrans) { snprintf(out, cap, "dxt:MISSING_DLL"); return; }
        S108_DXS lsrc[2] = { { 0, 100, 200, 255 }, { 200, 100, 0, 255 } };
        S108_DXLIMAP map[1] = { { 0.5f, 0, 128, 0 } };
        S108_DXS ldst[1] = { { 0, 0, 0, 0 } };
        if (p_DXLinearInterpolateArray) p_DXLinearInterpolateArray(lsrc, map, ldst, 1);
        S108_DXS dpx[4] = { { 123, 123, 123, 255 }, { 123, 123, 123, 255 }, { 123, 123, 123, 255 }, { 123, 123, 123, 255 } };
        S108_DXDITHER dd = { dpx, 4, 0, 0, 0 };
        if (p_DXDitherArray) p_DXDitherArray(&dd);
        snprintf(out, cap, "dxt3:%u:%u:%u:%u:%u:%u:%u",
                 (unsigned)ldst[0].B, (unsigned)ldst[0].G, (unsigned)ldst[0].R, (unsigned)ldst[0].A,
                 (unsigned)dpx[0].B, (unsigned)dpx[0].G, (unsigned)dpx[0].R);
        return;
    }
    }
}

static void fuzz_s108_netcfg_wu_dxt(void)
{
    GUARD_TRY
    g_netcfgx = LoadLibraryA("netcfgx.dll");
    if (g_netcfgx) {
        LOAD_AS(g_netcfgx, "DllGetClassObject", p_netcfg_DCO);
        LOAD_AS(g_netcfgx, "DllCanUnloadNow",   p_netcfg_DCU);
        LOAD(g_netcfgx, NetClassInstaller);
        LOAD(g_netcfgx, ModemClassCoInstaller);
        LOAD(g_netcfgx, NetPropPageProvider);
        LOAD(g_netcfgx, SvchostChangeSvchostGroup);
        LOAD(g_netcfgx, UpdateLanaConfigUsingAnswerfile);
    }
    g_wuaueng = LoadLibraryA("wuaueng.dll");
    if (g_wuaueng) {
        LOAD_AS(g_wuaueng, "DllGetClassObject", p_wu_DCO);
        LOAD_AS(g_wuaueng, "DllCanUnloadNow",   p_wu_DCU);
        LOAD(g_wuaueng, GetAUOptionsEx);
        LOAD(g_wuaueng, GetEngineStatusInfo);
        LOAD(g_wuaueng, WUCheckForUpdatesAtShutdown);
    }
    g_dxtrans = LoadLibraryA("dxtrans.dll");
    if (g_dxtrans) {
        LOAD_AS(g_dxtrans, "DllGetClassObject", p_dxt_DCO);
        LOAD_AS(g_dxtrans, "DllCanUnloadNow",   p_dxt_DCU);
        LOAD(g_dxtrans, DllEnumClassObjects);
#ifdef _WIN64
        LOAD_AS(g_dxtrans, "?DXConstOverArray@@YAXPEAVDXPMSAMPLE@@AEBV1@K@Z",  p_DXConstOverArray);
        LOAD_AS(g_dxtrans, "?DXConstUnderArray@@YAXPEAVDXPMSAMPLE@@AEBV1@K@Z", p_DXConstUnderArray);
        LOAD_AS(g_dxtrans, "?DXOverArray@@YAXPEAVDXPMSAMPLE@@PEBV1@K@Z",       p_DXOverArray);
        LOAD_AS(g_dxtrans, "?DXOverArrayMMX@@YAXPEAVDXPMSAMPLE@@PEBV1@K@Z",    p_DXOverArrayMMX);
        LOAD_AS(g_dxtrans, "?DXLinearInterpolateArray@@YAXPEBVDXBASESAMPLE@@PEAUDXLIMAPINFO@@PEAV1@K@Z", p_DXLinearInterpolateArray);
        LOAD_AS(g_dxtrans, "?DXDitherArray@@YAXPEBUDXDITHERDESC@@@Z",          p_DXDitherArray);
#else
        LOAD_AS(g_dxtrans, "?DXConstOverArray@@YGXPAVDXPMSAMPLE@@ABV1@K@Z",    p_DXConstOverArray);
        LOAD_AS(g_dxtrans, "?DXConstUnderArray@@YGXPAVDXPMSAMPLE@@ABV1@K@Z",   p_DXConstUnderArray);
        LOAD_AS(g_dxtrans, "?DXOverArray@@YGXPAVDXPMSAMPLE@@PBV1@K@Z",         p_DXOverArray);
        LOAD_AS(g_dxtrans, "?DXOverArrayMMX@@YGXPAVDXPMSAMPLE@@PBV1@K@Z",      p_DXOverArrayMMX);
        LOAD_AS(g_dxtrans, "?DXLinearInterpolateArray@@YGXPBVDXBASESAMPLE@@PAUDXLIMAPINFO@@PAV1@K@Z", p_DXLinearInterpolateArray);
        LOAD_AS(g_dxtrans, "?DXDitherArray@@YGXPBUDXDITHERDESC@@@Z",           p_DXDitherArray);
#endif
    }
    GUARD_END

    run_domain("s108_netcfg_wu_dxt", 0x1080202ULL, 10, 1, "MISSING_DLL", d2_step);
}

/* ============================================================================
 * DOMAIN 3: fuzz.s108_wlan_dsq_sas (200 steps) - wlanui + dsquery + sas
 * ============================================================================ */

static HMODULE g_wlanui;
static HRESULT (WINAPI *p_wlan_DCO)(const GUID *, const GUID *, void **);
static HRESULT (WINAPI *p_wlan_DCU)(void);
static DWORD   (WINAPI *p_WlanUIEditProfile)(DWORD, const WCHAR *, const GUID *, HWND, DWORD, void *, DWORD *);
static void    (WINAPI *p_WLFreeProfile)(void *);
static void    (WINAPI *p_WLFreeProfileXml)(void *);
static HRESULT (WINAPI *p_WLInvokeProfileUI)(HWND, const GUID *, const WCHAR *, DWORD, DWORD, void *, void *, DWORD *);
static HRESULT (WINAPI *p_WLInvokeProfileUIFromXMLFile)(HWND, const WCHAR *, DWORD, DWORD, const GUID *, void *, void *, void *, WCHAR **, DWORD *);

static HMODULE g_dsquery;
static HRESULT (WINAPI *p_dsq_DCO)(const GUID *, const GUID *, void **);
static HRESULT (WINAPI *p_dsq_DCU)(void);

typedef struct {
    DWORD cbStruct, dwFlags;
    GUID  clsidHandler;
    void *pHandlerParameters;
    GUID  clsidDefaultForm;
    void *pPersistQuery;
    void *pFormParameters;
} S108_OQW;

static HMODULE g_sas;
static void (WINAPI *p_SendSAS)(BOOL);

static void d3_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)b; (void)c; (void)d;
    switch (op) {
    case 0: { /* wlanui: exports + DllGetClassObject + DllCanUnloadNow */
        if (!g_wlanui) { snprintf(out, cap, "wlan:MISSING_DLL"); return; }
        static const char *const exps[7] = {
            "WlanUIEditProfile", "WLFreeProfile", "WLFreeProfileXml",
            "WLInvokeProfileUI", "WLInvokeProfileUIFromXMLFile",
            "DllGetClassObject", "DllCanUnloadNow"
        };
        unsigned long mask = probe_exports_mask(g_wlanui, exps, 7);
        void *cf = (void *)(uintptr_t)1;
        HRESULT h1 = p_wlan_DCO ? p_wlan_DCO(&G_BOGUS, &G_IID_IClassFactory, &cf) : E_NOTIMPL;
        HRESULT h2 = p_wlan_DCU ? p_wlan_DCU() : E_NOTIMPL;
        snprintf(out, cap, "wl0:%02lX:%08lX:%d:%08lX", mask, H(h1), cf == NULL, H(h2));
        return;
    }
    case 1: { /* wlanui: WlanUIEditProfile invalid-arg ONLY (zero UI!) */
        if (!g_wlanui) { snprintf(out, cap, "wlan:MISSING_DLL"); return; }
        DWORD rsn = 0;
        DWORD r1 = p_WlanUIEditProfile ? p_WlanUIEditProfile(0, L"Prof", &G_BOGUS, NULL, 0, NULL, &rsn) : 0xFFFFu;
        DWORD r2 = p_WlanUIEditProfile ? p_WlanUIEditProfile(1, NULL, &G_BOGUS, NULL, 0, NULL, &rsn) : 0xFFFFu;
        DWORD r3 = p_WlanUIEditProfile ? p_WlanUIEditProfile(1, L"Prof", NULL, NULL, 0, NULL, &rsn) : 0xFFFFu;
        DWORD r4 = p_WlanUIEditProfile ? p_WlanUIEditProfile(1, L"Prof", &G_BOGUS, NULL, 0, (void *)(uintptr_t)1, &rsn) : 0xFFFFu;
        snprintf(out, cap, "wl1:%lu:%lu:%lu:%lu", H(r1), H(r2), H(r3), H(r4));
        return;
    }
    case 2: { /* wlanui: WLInvokeProfileUI invalid-arg ONLY + WLFreeProfile(NULL) */
        if (!g_wlanui) { snprintf(out, cap, "wlan:MISSING_DLL"); return; }
        DWORD rsn = 0;
        HRESULT h1 = p_WLInvokeProfileUI ? p_WLInvokeProfileUI(NULL, NULL, L"Prof", 0, 0, NULL, NULL, &rsn) : E_NOTIMPL;
        HRESULT h2 = p_WLInvokeProfileUI ? p_WLInvokeProfileUI(NULL, &G_BOGUS, NULL, 0, 0, NULL, NULL, &rsn) : E_NOTIMPL;
        if (p_WLFreeProfile) p_WLFreeProfile(NULL);
        if (p_WLFreeProfileXml) p_WLFreeProfileXml(NULL);
        snprintf(out, cap, "wl2:%08lX:%08lX", H(h1), H(h2));
        return;
    }
    case 3: { /* wlanui: WLInvokeProfileUIFromXMLFile invalid-arg ONLY (zero UI!) */
        if (!g_wlanui) { snprintf(out, cap, "wlan:MISSING_DLL"); return; }
        WCHAR *xml = NULL;
        DWORD rsn = 0;
        HRESULT h1 = p_WLInvokeProfileUIFromXMLFile ? p_WLInvokeProfileUIFromXMLFile(NULL, NULL, 0, 0, &G_BOGUS, NULL, NULL, NULL, &xml, &rsn) : E_NOTIMPL;
        if (xml && p_WLFreeProfileXml) { p_WLFreeProfileXml(xml); xml = NULL; }
        HRESULT h2 = p_WLInvokeProfileUIFromXMLFile ? p_WLInvokeProfileUIFromXMLFile(NULL, NULL, 0, 0, NULL, NULL, NULL, NULL, NULL, NULL) : E_NOTIMPL;
        snprintf(out, cap, "wl3:%08lX:%08lX:%d", H(h1), H(h2), xml == NULL);
        return;
    }
    case 4: { /* dsquery: exports + DllCanUnloadNow + DllGetClassObject */
        if (!g_dsquery) { snprintf(out, cap, "dsq:MISSING_DLL"); return; }
        static const char *const exps[5] = {
            "DllGetClassObject", "DllCanUnloadNow", "OpenQueryWindow",
            "OpenSavedDsQuery", "OpenSavedDsQueryW"
        };
        unsigned long mask = probe_exports_mask(g_dsquery, exps, 5);
        IClassFactory *cf = NULL;
        void *bad = (void *)(uintptr_t)1;
        HRESULT h1 = p_dsq_DCO ? p_dsq_DCO(&G_CLSID_CommonQry, &G_IID_IClassFactory, (void **)&cf) : E_NOTIMPL;
        HRESULT h2 = p_dsq_DCO ? p_dsq_DCO(&G_BOGUS, &G_IID_IClassFactory, &bad) : E_NOTIMPL;
        HRESULT h3 = p_dsq_DCO ? p_dsq_DCO(&G_CLSID_CommonQry, &G_BOGUS, &bad) : E_NOTIMPL;
        HRESULT hu = p_dsq_DCU ? p_dsq_DCU() : E_NOTIMPL;
        if (cf) IClassFactory_Release(cf);
        snprintf(out, cap, "dsq0:%02lX:%08lX:%d:%08lX:%08lX:%08lX", mask, H(h1), cf != NULL, H(h2), H(h3), H(hu));
        return;
    }
    case 5: { /* dsquery: IClassFactory::CreateInstance + QI matrix */
        if (!g_dsquery || !p_dsq_DCO) { snprintf(out, cap, "dsq:MISSING_DLL"); return; }
        IClassFactory *cf = NULL;
        HRESULT hf = p_dsq_DCO(&G_CLSID_CommonQry, &G_IID_IClassFactory, (void **)&cf);
        void *cq = NULL, *unk = NULL, *bg = NULL, *agg = NULL;
        HRESULT h1 = (SUCCEEDED(hf) && cf) ? IClassFactory_CreateInstance(cf, NULL, &G_IID_ICommonQuery, &cq) : hf;
        HRESULT h_agg = (SUCCEEDED(hf) && cf) ? IClassFactory_CreateInstance(cf, (IUnknown *)cq, &G_IID_ICommonQuery, &agg) : E_FAIL;
        HRESULT q1 = cq ? IUnknown_QueryInterface((IUnknown *)cq, &G_IID_IUnknown, &unk) : E_FAIL;
        HRESULT q2 = cq ? IUnknown_QueryInterface((IUnknown *)cq, &G_BOGUS, &bg) : E_FAIL;
        com_release(agg); com_release(unk); com_release(cq);
        if (cf) IClassFactory_Release(cf);
        snprintf(out, cap, "dsq1:%08lX:%08lX:%08lX:%08lX:%08lX", H(hf), H(h1), H(h_agg), H(q1), H(q2));
        return;
    }
    case 6: { /* dsquery: ICommonQuery::OpenQueryWindow INVALID-ARG ONLY (zero UI!) */
        if (!g_dsquery || !p_dsq_DCO) { snprintf(out, cap, "dsq:MISSING_DLL"); return; }
        typedef HRESULT (STDMETHODCALLTYPE *PFN_OQW)(void *, HWND, S108_OQW *, void **);
        IClassFactory *cf = NULL;
        void *cq = NULL;
        HRESULT hf = p_dsq_DCO(&G_CLSID_CommonQry, &G_IID_IClassFactory, (void **)&cf);
        HRESULT hc = (SUCCEEDED(hf) && cf) ? IClassFactory_CreateInstance(cf, NULL, &G_IID_ICommonQuery, &cq) : hf;
        HRESULT h1 = E_FAIL, h2 = E_FAIL, h3 = E_FAIL;
        if (SUCCEEDED(hc) && cq) {
            S108_OQW bad;
            memset(&bad, 0, sizeof(bad));
            bad.cbStruct = 0;
            h1 = ((PFN_OQW)VSLOT(cq, 3))(cq, NULL, NULL, NULL);
            h2 = ((PFN_OQW)VSLOT(cq, 3))(cq, NULL, &bad, NULL);
            bad.cbStruct = 4;
            h3 = ((PFN_OQW)VSLOT(cq, 3))(cq, NULL, &bad, NULL);
            com_release(cq);
        }
        if (cf) IClassFactory_Release(cf);
        snprintf(out, cap, "dsq2:%08lX:%08lX:%08lX:%08lX", H(hc), H(h1), H(h2), H(h3));
        return;
    }
    case 7: { /* sas.dll: SendSAS(TRUE) */
        if (!g_sas) { snprintf(out, cap, "sas:MISSING_DLL"); return; }
        SetLastError(0x1234u);
        if (p_SendSAS) p_SendSAS(TRUE);
        DWORD e1 = GetLastError();
        snprintf(out, cap, "sasT:%d:%lu", p_SendSAS != NULL, H(e1));
        return;
    }
    case 8: { /* sas.dll: SendSAS(FALSE) */
        if (!g_sas) { snprintf(out, cap, "sas:MISSING_DLL"); return; }
        SetLastError(0x5678u);
        if (p_SendSAS) p_SendSAS(FALSE);
        DWORD e1 = GetLastError();
        snprintf(out, cap, "sasF:%d:%lu", p_SendSAS != NULL, H(e1));
        return;
    }
    case 9: { /* CoCreateInstance registration check for CLSID_CommonQuery & CLSID_CNetCfg */
        if (!p_CoCreateInstance) { snprintf(out, cap, "cci:noole"); return; }
        void *p1 = NULL, *p2 = NULL;
        HRESULT h1 = p_CoCreateInstance(&G_CLSID_CommonQry, NULL, CLSCTX_INPROC_SERVER,
                                        (a & 1) ? &G_IID_ICommonQuery : &G_BOGUS, &p1);
        HRESULT h2 = p_CoCreateInstance(&G_CLSID_CNetCfg, NULL, CLSCTX_INPROC_SERVER,
                                        (a & 2) ? &G_IID_INetCfg : &G_BOGUS, &p2);
        com_release(p1); com_release(p2);
        snprintf(out, cap, "cci:%u:%08lX:%08lX", (unsigned)(a & 3u), H(h1), H(h2));
        return;
    }
    }
}

static void fuzz_s108_wlan_dsq_sas(void)
{
    GUARD_TRY
    g_wlanui = LoadLibraryA("wlanui.dll");
    if (g_wlanui) {
        LOAD_AS(g_wlanui, "DllGetClassObject", p_wlan_DCO);
        LOAD_AS(g_wlanui, "DllCanUnloadNow",   p_wlan_DCU);
        LOAD(g_wlanui, WlanUIEditProfile);
        LOAD(g_wlanui, WLFreeProfile);
        LOAD(g_wlanui, WLFreeProfileXml);
        LOAD(g_wlanui, WLInvokeProfileUI);
        LOAD(g_wlanui, WLInvokeProfileUIFromXMLFile);
    }
    g_dsquery = LoadLibraryA("dsquery.dll");
    if (g_dsquery) {
        LOAD_AS(g_dsquery, "DllGetClassObject", p_dsq_DCO);
        LOAD_AS(g_dsquery, "DllCanUnloadNow",   p_dsq_DCU);
    }
    g_sas = LoadLibraryA("sas.dll");
    if (g_sas) {
        LOAD(g_sas, SendSAS);
    }
    GUARD_END

    run_domain("s108_wlan_dsq_sas", 0x1080303ULL, 10, 1, "MISSING_DLL", d3_step);
}

/* ============================================================================
 * DOMAIN 4: fuzz.s108_wpc_pwrsh (200 steps) - wpc.dll + pwrshplugin.dll
 * ============================================================================ */

static HMODULE g_wpc;
static HRESULT (WINAPI *p_wpc_DCO)(const GUID *, const GUID *, void **);
static HRESULT (WINAPI *p_wpc_DCU)(void);

static HMODULE g_pwrsh;
static DWORD (WINAPI *p_GetCLRVersionForPSVersion)(const WCHAR *, WCHAR *, DWORD *);
static DWORD (WINAPI *p_PerformWSManPluginReportCompletion)(void *, DWORD, DWORD, const WCHAR *);
static DWORD (WINAPI *p_WSManPluginStartup)(DWORD, const WCHAR *, const WCHAR *, void **);
static DWORD (WINAPI *p_WSManPluginShutdown)(void *, DWORD, DWORD);
static void  (WINAPI *p_WSManPluginReleaseShellContext)(void *);
static void  (WINAPI *p_WSManPluginReleaseCommandContext)(void *, void *);
static void  (WINAPI *p_WSManPluginShell)(void *, void *, DWORD, void *, void *);
static void  (WINAPI *p_WSManPluginCommand)(void *, DWORD, void *, const WCHAR *, void *);
static void  (WINAPI *p_WSManPluginSend)(void *, DWORD, void *, void *, const WCHAR *, void *);
static void  (WINAPI *p_WSManPluginReceive)(void *, DWORD, void *, void *, void *);
static void  (WINAPI *p_WSManPluginSignal)(void *, DWORD, void *, void *, const WCHAR *);
static void  (WINAPI *p_WSManPluginConnect)(void *, DWORD, void *, void *, void *);

static SW_NOINLINE DWORD call_ps_clr_null(void) { return p_GetCLRVersionForPSVersion ? p_GetCLRVersionForPSVersion(NULL, NULL, NULL) : 0xFFFFu; }
static SW_NOINLINE DWORD call_ps_startup_bad(DWORD fl) { return p_WSManPluginStartup ? p_WSManPluginStartup(fl, NULL, NULL, NULL) : 0xFFFFu; }
static SW_NOINLINE DWORD call_ps_shutdown_null(void) { return p_WSManPluginShutdown ? p_WSManPluginShutdown(NULL, 0, 0) : 0xFFFFu; }
static SW_NOINLINE DWORD call_ps_rep_null(void) { return p_PerformWSManPluginReportCompletion ? p_PerformWSManPluginReportCompletion(NULL, 0, 0, NULL) : 0xFFFFu; }

static void d4_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)b; (void)c; (void)d;
    switch (op) {
    case 0: { /* wpc: exports + DllCanUnloadNow + DllGetClassObject */
        if (!g_wpc) { snprintf(out, cap, "wpc:MISSING_DLL"); return; }
        static const char *const exps[3] = { "DllGetClassObject", "DllCanUnloadNow", "ApplyParentalControlsW" };
        unsigned long mask = probe_exports_mask(g_wpc, exps, 3);
        IClassFactory *cf = NULL;
        void *bad = (void *)(uintptr_t)1;
        HRESULT h1 = p_wpc_DCO ? p_wpc_DCO(&G_CLSID_WPC, &G_IID_IClassFactory, (void **)&cf) : E_NOTIMPL;
        HRESULT h2 = p_wpc_DCO ? p_wpc_DCO(&G_BOGUS, &G_IID_IClassFactory, &bad) : E_NOTIMPL;
        HRESULT h3 = p_wpc_DCO ? p_wpc_DCO(&G_CLSID_WPC, &G_BOGUS, &bad) : E_NOTIMPL;
        HRESULT hu = p_wpc_DCU ? p_wpc_DCU() : E_NOTIMPL;
        if (cf) IClassFactory_Release(cf);
        snprintf(out, cap, "wpc0:%02lX:%08lX:%d:%08lX:%08lX:%08lX", mask, H(h1), cf != NULL, H(h2), H(h3), H(hu));
        return;
    }
    case 1: { /* wpc: CreateInstance + CoCreateInstance + QI matrix */
        if (!g_wpc || !p_wpc_DCO) { snprintf(out, cap, "wpc:MISSING_DLL"); return; }
        IClassFactory *cf = NULL;
        HRESULT hf = p_wpc_DCO(&G_CLSID_WPC, &G_IID_IClassFactory, (void **)&cf);
        void *wpc = NULL, *core = NULL, *unk = NULL, *bg = NULL, *cci = NULL;
        HRESULT h1 = (SUCCEEDED(hf) && cf) ? IClassFactory_CreateInstance(cf, NULL, &G_IID_IWPC, &wpc) : hf;
        HRESULT q1 = wpc ? IUnknown_QueryInterface((IUnknown *)wpc, &G_IID_IUnknown, &unk) : E_FAIL;
        HRESULT q2 = wpc ? IUnknown_QueryInterface((IUnknown *)wpc, &G_IID_IWPCCore, &core) : E_FAIL;
        HRESULT q3 = wpc ? IUnknown_QueryInterface((IUnknown *)wpc, &G_BOGUS, &bg) : E_FAIL;
        HRESULT hc = p_CoCreateInstance ? p_CoCreateInstance(&G_CLSID_WPC, NULL, CLSCTX_INPROC_SERVER, &G_IID_IWPC, &cci) : E_NOTIMPL;
        com_release(cci); com_release(core); com_release(unk); com_release(wpc);
        if (cf) IClassFactory_Release(cf);
        snprintf(out, cap, "wpc1:%08lX:%08lX:%08lX:%08lX:%08lX:%08lX", H(hf), H(h1), H(q1), H(q2), H(q3), H(hc));
        return;
    }
    case 2: { /* wpc: GetVisibility + GetWebFilterInfo (read-only + NULL) */
        if (!g_wpc || !p_wpc_DCO) { snprintf(out, cap, "wpc:MISSING_DLL"); return; }
        typedef HRESULT (STDMETHODCALLTYPE *PFN_Vis)(void *, DWORD *);
        typedef HRESULT (STDMETHODCALLTYPE *PFN_Wfi)(void *, GUID *, WCHAR **);
        IClassFactory *cf = NULL;
        void *wpc = NULL;
        HRESULT hf = p_wpc_DCO(&G_CLSID_WPC, &G_IID_IClassFactory, (void **)&cf);
        HRESULT hc = (SUCCEEDED(hf) && cf) ? IClassFactory_CreateInstance(cf, NULL, &G_IID_IWPC, &wpc) : hf;
        DWORD vis = 99;
        GUID fid; memset(&fid, 0, sizeof(fid));
        WCHAR *fname = NULL;
        HRESULT h1 = (SUCCEEDED(hc) && wpc) ? ((PFN_Vis)VSLOT(wpc, 3))(wpc, &vis) : E_FAIL;
        HRESULT h2 = (SUCCEEDED(hc) && wpc) ? ((PFN_Vis)VSLOT(wpc, 3))(wpc, NULL) : E_FAIL;
        HRESULT h3 = (SUCCEEDED(hc) && wpc) ? ((PFN_Wfi)VSLOT(wpc, 6))(wpc, &fid, &fname) : E_FAIL;
        if (fname && p_CoTaskMemFree) p_CoTaskMemFree(fname);
        HRESULT h4 = (SUCCEEDED(hc) && wpc) ? ((PFN_Wfi)VSLOT(wpc, 6))(wpc, NULL, NULL) : E_FAIL;
        com_release(wpc);
        if (cf) IClassFactory_Release(cf);
        snprintf(out, cap, "wpc2:%08lX:%lu:%08lX:%08lX:%08lX", H(h1), H(vis), H(h2), H(h3), H(h4));
        return;
    }
    case 3: { /* wpc: GetUserSettings + IWPCSettings read-only */
        if (!g_wpc || !p_wpc_DCO) { snprintf(out, cap, "wpc:MISSING_DLL"); return; }
        typedef HRESULT (STDMETHODCALLTYPE *PFN_GetUser)(void *, const WCHAR *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *PFN_LogReq)(void *, BOOL *);
        typedef HRESULT (STDMETHODCALLTYPE *PFN_Rest)(void *, DWORD *);
        IClassFactory *cf = NULL;
        void *wpc = NULL, *uset = NULL;
        HRESULT hf = p_wpc_DCO(&G_CLSID_WPC, &G_IID_IClassFactory, (void **)&cf);
        HRESULT hc = (SUCCEEDED(hf) && cf) ? IClassFactory_CreateInstance(cf, NULL, &G_IID_IWPC, &wpc) : hf;
        const WCHAR *sid = (a % 3u == 0) ? NULL : ((a % 3u == 1) ? L"not-a-sid" : L"S-1-5-21-0-0-0-99999");
        HRESULT h1 = (SUCCEEDED(hc) && wpc) ? ((PFN_GetUser)VSLOT(wpc, 4))(wpc, sid, &uset) : E_FAIL;
        HRESULT h2 = (SUCCEEDED(hc) && wpc) ? ((PFN_GetUser)VSLOT(wpc, 4))(wpc, NULL, NULL) : E_FAIL;
        BOOL lr = FALSE; DWORD rest = 0;
        HRESULT hl = E_FAIL, hr = E_FAIL, hln = E_FAIL, hqi = E_FAIL;
        if (SUCCEEDED(h1) && uset) {
            void *qset = NULL;
            hqi = IUnknown_QueryInterface((IUnknown *)uset, &G_IID_IWPCSettings, &qset);
            com_release(qset);
            hl = ((PFN_LogReq)VSLOT(uset, 3))(uset, &lr);
            hln = ((PFN_LogReq)VSLOT(uset, 3))(uset, NULL);
            hr = ((PFN_Rest)VSLOT(uset, 5))(uset, &rest);
            com_release(uset);
        }
        com_release(wpc);
        if (cf) IClassFactory_Release(cf);
        snprintf(out, cap, "wpc3:%u:%08lX:%08lX:%08lX:%08lX:%d:%08lX:%08lX:%lX",
                 (unsigned)(a % 3u), H(h1), H(h2), H(hqi), H(hl), lr ? 1 : 0, H(hln), H(hr), H(rest));
        return;
    }
    case 4: { /* wpc: GetGamesSettings + GetWebSettings read-only */
        if (!g_wpc || !p_wpc_DCO) { snprintf(out, cap, "wpc:MISSING_DLL"); return; }
        typedef HRESULT (STDMETHODCALLTYPE *PFN_GetSub)(void *, const WCHAR *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *PFN_IsBlk)(void *, GUID, DWORD *);
        IClassFactory *cf = NULL;
        void *wpc = NULL, *gset = NULL, *wset = NULL;
        HRESULT hf = p_wpc_DCO(&G_CLSID_WPC, &G_IID_IClassFactory, (void **)&cf);
        HRESULT hc = (SUCCEEDED(hf) && cf) ? IClassFactory_CreateInstance(cf, NULL, &G_IID_IWPC, &wpc) : hf;
        HRESULT h1 = (SUCCEEDED(hc) && wpc) ? ((PFN_GetSub)VSLOT(wpc, 7))(wpc, NULL, &gset) : E_FAIL;
        HRESULT h2 = (SUCCEEDED(hc) && wpc) ? ((PFN_GetSub)VSLOT(wpc, 5))(wpc, NULL, &wset) : E_FAIL;
        HRESULT h3 = (SUCCEEDED(hc) && wpc) ? ((PFN_GetSub)VSLOT(wpc, 7))(wpc, NULL, NULL) : E_FAIL;
        DWORD rsn = 0;
        HRESULT hb = E_FAIL;
        if (SUCCEEDED(h1) && gset) {
            hb = ((PFN_IsBlk)VSLOT(gset, 6))(gset, G_BOGUS, &rsn);
            com_release(gset);
        }
        com_release(wset);
        com_release(wpc);
        if (cf) IClassFactory_Release(cf);
        snprintf(out, cap, "wpc4:%08lX:%08lX:%08lX:%08lX:%lu", H(h1), H(h2), H(h3), H(hb), H(rsn));
        return;
    }
    case 5: { /* pwrshplugin: export mask */
        if (!g_pwrsh) { snprintf(out, cap, "ps:MISSING_DLL"); return; }
        static const char *const exps[12] = {
            "GetCLRVersionForPSVersion", "PerformWSManPluginReportCompletion",
            "WSManPluginStartup", "WSManPluginShutdown",
            "WSManPluginShell", "WSManPluginReleaseShellContext",
            "WSManPluginCommand", "WSManPluginReleaseCommandContext",
            "WSManPluginSend", "WSManPluginReceive",
            "WSManPluginSignal", "WSManPluginConnect"
        };
        unsigned long mask = probe_exports_mask(g_pwrsh, exps, 12);
        snprintf(out, cap, "ps0:%03lX", mask);
        return;
    }
    case 6: { /* pwrshplugin: GetCLRVersionForPSVersion(NULL, NULL, NULL) */
        if (!g_pwrsh) { snprintf(out, cap, "ps:MISSING_DLL"); return; }
        DWORD r1 = call_ps_clr_null();
        snprintf(out, cap, "ps1:%08lX", H(r1));
        return;
    }
    case 7: { /* pwrshplugin: WSManPluginStartup/Shutdown invalid-arg */
        if (!g_pwrsh) { snprintf(out, cap, "ps:MISSING_DLL"); return; }
        DWORD r1 = call_ps_startup_bad((a & 1) ? 0u : 1u);
        DWORD r2 = call_ps_shutdown_null();
        snprintf(out, cap, "ps2:%u:%08lX:%08lX", (unsigned)(a & 1u), H(r1), H(r2));
        return;
    }
    case 8: { /* pwrshplugin: PerformWSManPluginReportCompletion(NULL) + Release*(NULL) */
        if (!g_pwrsh) { snprintf(out, cap, "ps:MISSING_DLL"); return; }
        DWORD r1 = call_ps_rep_null();
        if (p_WSManPluginReleaseShellContext) p_WSManPluginReleaseShellContext(NULL);
        if (p_WSManPluginReleaseCommandContext) p_WSManPluginReleaseCommandContext(NULL, NULL);
        snprintf(out, cap, "ps3:%08lX", H(r1));
        return;
    }
    case 9: { /* pwrshplugin: WSManPluginShell/Command/Send/Receive/Signal/Connect NULL args */
        if (!g_pwrsh) { snprintf(out, cap, "ps:MISSING_DLL"); return; }
        SetLastError(0);
        switch (a % 6u) {
        case 0: if (p_WSManPluginShell) p_WSManPluginShell(NULL, NULL, 0, NULL, NULL); break;
        case 1: if (p_WSManPluginCommand) p_WSManPluginCommand(NULL, 0, NULL, NULL, NULL); break;
        case 2: if (p_WSManPluginSend) p_WSManPluginSend(NULL, 0, NULL, NULL, NULL, NULL); break;
        case 3: if (p_WSManPluginReceive) p_WSManPluginReceive(NULL, 0, NULL, NULL, NULL); break;
        case 4: if (p_WSManPluginSignal) p_WSManPluginSignal(NULL, 0, NULL, NULL, NULL); break;
        default: if (p_WSManPluginConnect) p_WSManPluginConnect(NULL, 0, NULL, NULL, NULL); break;
        }
        snprintf(out, cap, "ps4:%u:%lu", (unsigned)(a % 6u), H(GetLastError()));
        return;
    }
    }
}

static void fuzz_s108_wpc_pwrsh(void)
{
    GUARD_TRY
    g_wpc = LoadLibraryA("wpc.dll");
    if (g_wpc) {
        LOAD_AS(g_wpc, "DllGetClassObject", p_wpc_DCO);
        LOAD_AS(g_wpc, "DllCanUnloadNow",   p_wpc_DCU);
    }
    g_pwrsh = LoadLibraryA("pwrshplugin.dll");
    if (g_pwrsh) {
        LOAD(g_pwrsh, GetCLRVersionForPSVersion);
        LOAD(g_pwrsh, PerformWSManPluginReportCompletion);
        LOAD(g_pwrsh, WSManPluginStartup);
        LOAD(g_pwrsh, WSManPluginShutdown);
        LOAD(g_pwrsh, WSManPluginReleaseShellContext);
        LOAD(g_pwrsh, WSManPluginReleaseCommandContext);
        LOAD(g_pwrsh, WSManPluginShell);
        LOAD(g_pwrsh, WSManPluginCommand);
        LOAD(g_pwrsh, WSManPluginSend);
        LOAD(g_pwrsh, WSManPluginReceive);
        LOAD(g_pwrsh, WSManPluginSignal);
        LOAD(g_pwrsh, WSManPluginConnect);
    }
    GUARD_END

    run_domain("s108_wpc_pwrsh", 0x1080404ULL, 10, 1, "MISSING_DLL", d4_step);
}

/* ============================================================================
 * DOMAIN 5: fuzz.s108_runonce_peb_teb (200 steps)
 *           RtlRunOnceComplete / InitOnceComplete + PEB.CrossProcessFlags / TEB.SameTebFlags
 * ============================================================================ */

typedef LONG NTSTATUS;
typedef ULONG (WINAPI *PFN_RunOnceCb)(void *, PVOID, PVOID *);

static void     (WINAPI *p_RtlRunOnceInitialize)(void *);
static NTSTATUS (WINAPI *p_RtlRunOnceBeginInitialize)(void *, ULONG, PVOID *);
static NTSTATUS (WINAPI *p_RtlRunOnceComplete)(void *, ULONG, PVOID);
static NTSTATUS (WINAPI *p_RtlRunOnceExecuteOnce)(void *, PFN_RunOnceCb, PVOID, PVOID *);
static NTSTATUS (WINAPI *p_NtCreateThreadEx)(PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
static PVOID    (WINAPI *p_AddVectoredContinueHandler)(ULONG, PVECTORED_EXCEPTION_HANDLER);
static ULONG    (WINAPI *p_RemoveVectoredContinueHandler)(PVOID);
static BOOL     (WINAPI *p_IsThreadAFiber)(void);

static ULONG read_peb_cross_process_flags(void)
{
    BYTE *teb = (BYTE *)NtCurrentTeb();
#ifdef _WIN64
    BYTE *peb = *(BYTE **)(teb + 0x60);
    return *(ULONG *)(peb + 0x50);
#else
    BYTE *peb = *(BYTE **)(teb + 0x30);
    return *(ULONG *)(peb + 0x28);
#endif
}

static USHORT read_teb_same_teb_flags(void)
{
    BYTE *teb = (BYTE *)NtCurrentTeb();
#ifdef _WIN64
    return *(USHORT *)(teb + 0x17EE);
#else
    return *(USHORT *)(teb + 0x0FCA);
#endif
}

static ULONG WINAPI s108_rtl_ro_cb(void *ro, PVOID param, PVOID *ctx)
{
    uintptr_t mode = (uintptr_t)param;
    (void)ro;
    if (mode == 0) return 0; /* fail */
    if (ctx) {
        if (mode == 1) *ctx = (PVOID)(uintptr_t)0x1060u;
        else if (mode == 2) *ctx = (PVOID)(uintptr_t)0x1061u;
        else if (mode == 3) *ctx = (PVOID)(uintptr_t)0x1062u;
        else *ctx = NULL;
    }
    return 1;
}

static BOOL CALLBACK s108_io_cb(PINIT_ONCE io, PVOID param, PVOID *ctx)
{
    uintptr_t mode = (uintptr_t)param;
    (void)io;
    if (mode == 0) return FALSE;
    if (ctx) {
        if (mode == 1) *ctx = (PVOID)(uintptr_t)0x1060u;
        else if (mode == 2) *ctx = (PVOID)(uintptr_t)0x1061u;
        else if (mode == 3) *ctx = (PVOID)(uintptr_t)0x1062u;
        else *ctx = NULL;
    }
    return TRUE;
}

static LONG CALLBACK s108_dummy_vch(EXCEPTION_POINTERS *ep)
{
    (void)ep;
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct {
    USHORT stf_start;
    USHORT stf_fiber;
    USHORT stf_after;
    int    is_fib0;
    int    is_fib1;
    int    is_fib2;
} S108_FIBER_RES;

static DWORD WINAPI s108_fiber_thr(LPVOID arg)
{
    S108_FIBER_RES *r = (S108_FIBER_RES *)arg;
    r->stf_start = read_teb_same_teb_flags();
    r->is_fib0 = p_IsThreadAFiber ? (p_IsThreadAFiber() ? 1 : 0) : -1;
    if (ConvertThreadToFiber(NULL)) {
        r->stf_fiber = read_teb_same_teb_flags();
        r->is_fib1 = p_IsThreadAFiber ? (p_IsThreadAFiber() ? 1 : 0) : -1;
        ConvertFiberToThread();
    }
    r->stf_after = read_teb_same_teb_flags();
    r->is_fib2 = p_IsThreadAFiber ? (p_IsThreadAFiber() ? 1 : 0) : -1;
    return 0;
}

static DWORD WINAPI s108_ntthr_entry(LPVOID arg)
{
    *(USHORT *)arg = read_teb_same_teb_flags();
    return 0;
}

static void d5_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)c; (void)d;
    static const uintptr_t ctx_vals[9] = { 0x1060u, 0x1061u, 0x1062u, 0x1063u, 0x1064u, 0x1u, 0x2u, 0x3u, 0u };
    switch (op) {
    case 0: { /* RtlRunOnceComplete with aligned & misaligned Context pointers */
        if (!p_RtlRunOnceInitialize || !p_RtlRunOnceBeginInitialize || !p_RtlRunOnceComplete) {
            snprintf(out, cap, "rro:missing"); return;
        }
        INIT_ONCE ro;
        p_RtlRunOnceInitialize(&ro);
        ULONG fl = (b & 1) ? 0x2u /* RTL_RUN_ONCE_ASYNC */ : 0u;
        uintptr_t cv = ctx_vals[a % 9u];
        PVOID out_ctx = NULL, chk_ctx = (PVOID)(uintptr_t)0x1234u;
        NTSTATUS s1 = p_RtlRunOnceBeginInitialize(&ro, fl, &out_ctx);
        NTSTATUS s2 = p_RtlRunOnceComplete(&ro, fl, (PVOID)cv);
        NTSTATUS s3 = p_RtlRunOnceBeginInitialize(&ro, 0x1u /* CHECK_ONLY */, &chk_ctx);
        /* If sync complete failed, abort cleanly so stack object isn't left pending. */
        if (s2 != 0 && fl == 0) p_RtlRunOnceComplete(&ro, 0x4u /* INIT_FAILED */, NULL);
        snprintf(out, cap, "rroc:%lu:%lX:%08lX:%08lX:%08lX:%lX",
                 H(fl), (unsigned long)cv, H(s1), H(s2), H(s3), (unsigned long)(uintptr_t)chk_ctx);
        return;
    }
    case 1: { /* InitOnceComplete with aligned & misaligned Context pointers */
        INIT_ONCE io;
        InitOnceInitialize(&io);
        DWORD fl = (b & 1) ? INIT_ONCE_ASYNC : 0u;
        uintptr_t cv = ctx_vals[a % 9u];
        BOOL pend = FALSE, pend2 = FALSE;
        PVOID chk_ctx = (PVOID)(uintptr_t)0x1234u;
        SetLastError(0);
        BOOL r1 = InitOnceBeginInitialize(&io, fl, &pend, NULL);
        SetLastError(0);
        BOOL r2 = InitOnceComplete(&io, fl, (PVOID)cv);
        DWORD e2 = r2 ? 0u : GetLastError();
        SetLastError(0);
        BOOL r3 = InitOnceBeginInitialize(&io, INIT_ONCE_CHECK_ONLY, &pend2, &chk_ctx);
        DWORD e3 = r3 ? 0u : GetLastError();
        if (!r2 && fl == 0) InitOnceComplete(&io, INIT_ONCE_INIT_FAILED, NULL);
        snprintf(out, cap, "ioc:%lu:%lX:%d:%d:%d:%lu:%d:%d:%lu:%lX",
                 H(fl), (unsigned long)cv, r1 ? 1 : 0, pend ? 1 : 0,
                 r2 ? 1 : 0, H(e2), r3 ? 1 : 0, pend2 ? 1 : 0, H(e3), (unsigned long)(uintptr_t)chk_ctx);
        return;
    }
    case 2: { /* RtlRunOnceExecuteOnce & InitOnceExecuteOnce with aligned/misaligned/fail callbacks */
        uintptr_t mode = (uintptr_t)(a % 5u);
        INIT_ONCE ro, io;
        InitOnceInitialize(&io);
        PVOID rctx = (PVOID)(uintptr_t)0x5555u, ictx = (PVOID)(uintptr_t)0x5555u;
        NTSTATUS rs = 0x7FFFFFFF;
        if (p_RtlRunOnceInitialize && p_RtlRunOnceExecuteOnce) {
            p_RtlRunOnceInitialize(&ro);
            rs = p_RtlRunOnceExecuteOnce(&ro, s108_rtl_ro_cb, (PVOID)mode, &rctx);
        }
        SetLastError(0);
        BOOL ir = InitOnceExecuteOnce(&io, s108_io_cb, (PVOID)mode, &ictx);
        DWORD ie = ir ? 0u : GetLastError();
        /* If mode == 0 (failed), retry with mode == 1 to prove retryability */
        BOOL ir2 = FALSE; PVOID ictx2 = NULL;
        if (mode == 0) ir2 = InitOnceExecuteOnce(&io, s108_io_cb, (PVOID)(uintptr_t)1u, &ictx2);
        snprintf(out, cap, "eo:%lu:%08lX:%lX:%d:%lu:%lX:%d:%lX",
                 (unsigned long)mode, H(rs), (unsigned long)(uintptr_t)rctx,
                 ir ? 1 : 0, H(ie), (unsigned long)(uintptr_t)ictx, ir2 ? 1 : 0, (unsigned long)(uintptr_t)ictx2);
        return;
    }
    case 3: { /* RtlRunOnce flag combinations & state machine edge cases */
        if (!p_RtlRunOnceInitialize || !p_RtlRunOnceBeginInitialize || !p_RtlRunOnceComplete) {
            snprintf(out, cap, "rro3:missing"); return;
        }
        INIT_ONCE ro;
        p_RtlRunOnceInitialize(&ro);
        PVOID ctx = NULL;
        NTSTATUS s_chk_fresh = p_RtlRunOnceBeginInitialize(&ro, 0x1u, &ctx);
        NTSTATUS s_chk_async = p_RtlRunOnceBeginInitialize(&ro, 0x3u, &ctx);
        NTSTATUS s_comp_fresh = p_RtlRunOnceComplete(&ro, 0u, (PVOID)(uintptr_t)0x1060u);
        NTSTATUS s_beg = p_RtlRunOnceBeginInitialize(&ro, 0u, &ctx);
        NTSTATUS s_bad_fail_ctx = p_RtlRunOnceComplete(&ro, 0x4u, (PVOID)(uintptr_t)0x1060u);
        NTSTATUS s_bad_both = p_RtlRunOnceComplete(&ro, 0x6u, NULL);
        NTSTATUS s_mis_async = p_RtlRunOnceComplete(&ro, 0x2u, (PVOID)(uintptr_t)0x1060u);
        NTSTATUS s_ok = p_RtlRunOnceComplete(&ro, 0u, (PVOID)(uintptr_t)0x1060u);
        NTSTATUS s_dup = p_RtlRunOnceComplete(&ro, 0u, (PVOID)(uintptr_t)0x1064u);
        snprintf(out, cap, "rsm:%08lX:%08lX:%08lX:%08lX:%08lX:%08lX:%08lX:%08lX:%08lX",
                 H(s_chk_fresh), H(s_chk_async), H(s_comp_fresh), H(s_beg),
                 H(s_bad_fail_ctx), H(s_bad_both), H(s_mis_async), H(s_ok), H(s_dup));
        return;
    }
    case 4: { /* InitOnce Win32 flag combinations & GLE parity */
        INIT_ONCE io;
        InitOnceInitialize(&io);
        BOOL pend = FALSE; PVOID ctx = NULL;
        SetLastError(0); BOOL r1 = InitOnceBeginInitialize(&io, INIT_ONCE_CHECK_ONLY, &pend, &ctx); DWORD e1 = GetLastError();
        SetLastError(0); BOOL r2 = InitOnceBeginInitialize(&io, INIT_ONCE_CHECK_ONLY | INIT_ONCE_ASYNC, &pend, &ctx); DWORD e2 = GetLastError();
        SetLastError(0); BOOL r3 = InitOnceComplete(&io, 0, NULL); DWORD e3 = GetLastError();
        SetLastError(0); BOOL r4 = InitOnceBeginInitialize(&io, 0, &pend, NULL);
        SetLastError(0); BOOL r5 = InitOnceComplete(&io, INIT_ONCE_INIT_FAILED, NULL);
        SetLastError(0); BOOL r6 = InitOnceBeginInitialize(&io, INIT_ONCE_ASYNC, &pend, NULL);
        SetLastError(0); BOOL r7 = InitOnceComplete(&io, INIT_ONCE_ASYNC, (PVOID)(uintptr_t)0x1064u);
        SetLastError(0); BOOL r8 = InitOnceBeginInitialize(&io, INIT_ONCE_CHECK_ONLY, &pend, &ctx);
        snprintf(out, cap, "ism:%d:%lu:%d:%lu:%d:%lu:%d:%d:%d:%d:%d:%lX",
                 r1 ? 1 : 0, H(e1), r2 ? 1 : 0, H(e2), r3 ? 1 : 0, H(e3),
                 r4 ? 1 : 0, r5 ? 1 : 0, r6 ? 1 : 0, r7 ? 1 : 0, r8 ? 1 : 0, (unsigned long)(uintptr_t)ctx);
        return;
    }
    case 5: { /* InitOnce/RtlRunOnce invalid flag & NULL pending validation */
        INIT_ONCE io;
        InitOnceInitialize(&io);
        BOOL pend = FALSE;
        SetLastError(0);
        BOOL r1 = InitOnceBeginInitialize(&io, 0x100u, &pend, NULL);
        DWORD e1 = GetLastError();
        SetLastError(0);
        BOOL r2 = InitOnceBeginInitialize(&io, 0, NULL, NULL);
        DWORD e2 = GetLastError();
        NTSTATUS s3 = p_RtlRunOnceBeginInitialize ? p_RtlRunOnceBeginInitialize(&io, 0x100u, NULL) : 0x7FFFFFFF;
        snprintf(out, cap, "inv:%d:%lu:%d:%lu:%08lX:%d",
                 r1 ? 1 : 0, H(e1), r2 ? 1 : 0, H(e2), H(s3), io.Ptr == NULL);
        return;
    }
    case 6: { /* PEB.CrossProcessFlags read-only bits + VEH/VCH live bit toggles */
        ULONG cpf0 = read_peb_cross_process_flags();
        ULONG veh_dur = 0, veh_aft = 0, vch_dur = 0, vch_aft = 0;
        {
            PVOID hv = AddVectoredExceptionHandler(0, s108_dummy_vch);
            veh_dur = (read_peb_cross_process_flags() >> 2) & 1u;
            if (hv) RemoveVectoredExceptionHandler(hv);
            veh_aft = (read_peb_cross_process_flags() >> 2) & 1u;
        }
        if (p_AddVectoredContinueHandler && p_RemoveVectoredContinueHandler) {
            PVOID h = p_AddVectoredContinueHandler(0, s108_dummy_vch);
            vch_dur = (read_peb_cross_process_flags() >> 3) & 1u;
            if (h) p_RemoveVectoredContinueHandler(h);
            vch_aft = (read_peb_cross_process_flags() >> 3) & 1u;
        }
        snprintf(out, cap, "peb:init=%lu:veh=%lu:%lu:%lu:vch=%lu:%lu:%lu:thr=%lu",
                 H((cpf0 >> 1) & 1u), H((cpf0 >> 2) & 1u), H(veh_dur), H(veh_aft),
                 H((cpf0 >> 3) & 1u), H(vch_dur), H(vch_aft), H((cpf0 >> 6) & 1u));
        return;
    }
    case 7: { /* TEB.SameTebFlags read-only bits on main thread */
        USHORT stf = read_teb_same_teb_flags();
        snprintf(out, cap, "teb:safe=%u:dbg=%u:fib=%u:skipA=%u:ranInit=%u:clone=%u:loadW=%u:skipL=%u",
                 (unsigned)((stf >> 0) & 1u), (unsigned)((stf >> 1) & 1u),
                 (unsigned)((stf >> 2) & 1u), (unsigned)((stf >> 3) & 1u),
                 (unsigned)((stf >> 4) & 1u), (unsigned)((stf >> 5) & 1u),
                 (unsigned)((stf >> 13) & 1u), (unsigned)((stf >> 14) & 1u));
        return;
    }
    case 8: { /* Worker thread TEB.SameTebFlags + HasFiberData (bit 2) live transition */
        S108_FIBER_RES fr;
        memset(&fr, 0, sizeof(fr));
        HANDLE ht = CreateThread(NULL, 0, s108_fiber_thr, &fr, 0, NULL);
        if (ht) { WaitForSingleObject(ht, 5000); CloseHandle(ht); }
        snprintf(out, cap, "fib:%u:%u:%u:%d:%d:%d:%u",
                 (unsigned)((fr.stf_start >> 2) & 1u),
                 (unsigned)((fr.stf_fiber >> 2) & 1u),
                 (unsigned)((fr.stf_after >> 2) & 1u),
                 fr.is_fib0, fr.is_fib1, fr.is_fib2,
                 (unsigned)((fr.stf_start >> 4) & 1u));
        return;
    }
    case 9: { /* NtCreateThreadEx SKIP_THREAD_ATTACH -> TEB.SameTebFlags bit 3 */
        if (!p_NtCreateThreadEx) { snprintf(out, cap, "ntthr:missing"); return; }
        ULONG fl = (a & 1) ? 0x02u /* THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH */ : 0u;
        USHORT stf = 0;
        HANDLE ht = NULL;
        NTSTATUS st = p_NtCreateThreadEx(&ht, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(),
                                         (PVOID)s108_ntthr_entry, &stf, fl, 0, 0, 0, NULL);
        if (st == 0 && ht) { WaitForSingleObject(ht, 5000); CloseHandle(ht); }
        snprintf(out, cap, "ntthr:%lX:%08lX:skipA=%u:ranInit=%u:fib=%u",
                 H(fl), H(st), (unsigned)((stf >> 3) & 1u), (unsigned)((stf >> 4) & 1u), (unsigned)((stf >> 2) & 1u));
        return;
    }
    }
}

static void fuzz_s108_runonce_peb_teb(void)
{
    GUARD_TRY
    LOAD(g_ntdll, RtlRunOnceInitialize);
    LOAD(g_ntdll, RtlRunOnceBeginInitialize);
    LOAD(g_ntdll, RtlRunOnceComplete);
    LOAD(g_ntdll, RtlRunOnceExecuteOnce);
    LOAD(g_ntdll, NtCreateThreadEx);
    LOAD(g_kernel32, AddVectoredContinueHandler);
    LOAD(g_kernel32, RemoveVectoredContinueHandler);
    LOAD(g_kernel32, IsThreadAFiber);
    GUARD_END

    run_domain("s108_runonce_peb_teb", 0x1080505ULL, 10, 1, "MISSING_DLL", d5_step);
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
    printf("# sweep108_oracle: 5 stateful Wave #24 domains x 200 steps = 1000 transitions\n");
    fuzz_s108_smartcard_csp();
    fuzz_s108_netcfg_wu_dxt();
    fuzz_s108_wlan_dsq_sas();
    fuzz_s108_wpc_pwrsh();
    fuzz_s108_runonce_peb_teb();
    common_cleanup();
    fflush(stdout);
    return 0;
}
