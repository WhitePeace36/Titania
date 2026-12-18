/*
 * sweep100_oracle.c - Wave #20 Sweep Pack 100:
 *                     P2 WFP, AppCompat SDB, INF/Hyperlink/URI, P1 Power/CfgMgr & PE/SxS/GLU Oracle
 *                     (5 domains x 200 steps = 1,000 stateful transitions)
 *
 * Five stateful domains (200 x 5 = 1,000 steps), headless, offline, deterministic:
 *   1. fuzz.s100_fwpuclnt_wfp       (200 steps): fwpuclnt.dll (~54 exports, strictly
 *                                    FWPM_SESSION_FLAG_DYNAMIC + TransactionAbort / explicit Delete).
 *   2. fuzz.s100_apphelp_sdb        (200 steps): apphelp.dll (~45 exports, temp-file SDB
 *                                    write/read/traverse/query round-trip + GUID/tag/layer helpers).
 *   3. fuzz.s100_advpack_hlink_iert (200 steps): advpack.dll (26 headless exports, ZERO UI/reboot),
 *                                    hlink.dll (17 exports, ZERO HlinkNavigate*),
 *                                    iertutil.dll (URI/builder/parse/combine + property/export probes).
 *   4. fuzz.s100_powrprof_cfgmgr    (200 steps): powrprof.dll (36 read-only exports, ZERO sleep/write),
 *                                    cfgmgr32.dll (31 read-only CM_* + Dev* exports).
 *   5. fuzz.s100_image_sxs_net_misc (200 steps): imagehlp.dll (17 temp-PE exports), sxs.dll (4/4),
 *                                    faultrep.dll (4 safe invalid-arg/minidump exports, ZERO Report*),
 *                                    sensapi.dll (3/3 loopback/invalid), mscoree.dll (2 non-CLR PE),
 *                                    glu32.dll (28 pure-CPU math/quadric/tess/NURBS exports).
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
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winreg.h>
#include <rpc.h>
#include <ole2.h>
#include <objidl.h>
#include <fwpmu.h>
#include <powrprof.h>
#include <cfgmgr32.h>
#include <wintrust.h>
#include <imagehlp.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#if defined(_MSC_VER) && defined(_M_IX86)
/* Keep frame pointers on x86 so any undocumented stdcall delta cannot corrupt caller ESP on return. */
#pragma optimize("y", off)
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

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    size_t i;
    for (i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

static uint32_t afnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }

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
#define H(x) ((unsigned long)(x))

/* ---- Shared globals, COM helpers, & anti-UI CBT guard ---- */
static WCHAR g_tmp[MAX_PATH];
static char  g_tmpA[MAX_PATH];
static HMODULE g_user32;
static HMODULE g_ole32;

static HHOOK   (WINAPI *p_SetWindowsHookExW)(int, HOOKPROC, HINSTANCE, DWORD);
static BOOL    (WINAPI *p_UnhookWindowsHookEx)(HHOOK);
static LRESULT (WINAPI *p_CallNextHookEx)(HHOOK, int, WPARAM, LPARAM);
static HRESULT (WINAPI *p_CoInitializeEx)(LPVOID, DWORD);
static void    (WINAPI *p_CoUninitialize)(void);
static void    (WINAPI *p_CoTaskMemFree)(LPVOID);
static HRESULT (WINAPI *p_CreateStreamOnHGlobal)(HGLOBAL, BOOL, LPSTREAM *);
static HRESULT (WINAPI *p_CreateBindCtx)(DWORD, LPBC *);

static HHOOK g_cbt_hook;

static LRESULT CALLBACK sw100_cbt_block(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND) return 1;
    return p_CallNextHookEx ? p_CallNextHookEx(g_cbt_hook, code, wp, lp) : 0;
}

static void cbt_arm(void)
{
    if (!g_cbt_hook && p_SetWindowsHookExW)
        g_cbt_hook = p_SetWindowsHookExW(WH_CBT, sw100_cbt_block, NULL, GetCurrentThreadId());
}

static void cbt_disarm(void)
{
    if (g_cbt_hook && p_UnhookWindowsHookEx) {
        p_UnhookWindowsHookEx(g_cbt_hook);
        g_cbt_hook = NULL;
    }
}

static void tmp_pathW(WCHAR *o, size_t on, const WCHAR *name)
{
    if (!g_tmp[0]) { o[0] = 0; return; }
    _snwprintf(o, on, L"%ls%ls", g_tmp, name);
    o[on - 1] = 0;
}

static void tmp_pathA(char *o, size_t on, const char *name)
{
    size_t n1, n2;
    if (!g_tmpA[0] || !on) { if (on) o[0] = 0; return; }
    n1 = strlen(g_tmpA);
    n2 = strlen(name);
    if (n1 + n2 + 1 > on) { o[0] = 0; return; }
    memcpy(o, g_tmpA, n1);
    memcpy(o + n1, name, n2 + 1);
}

static int write_temp_fileW(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    BOOL ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(h, data, len, &wr, NULL);
    CloseHandle(h);
    return ok && wr == len;
}

static int copy_self_peW(const WCHAR *dst)
{
    WCHAR self[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, self, MAX_PATH);
    if (!n || n >= MAX_PATH) return 0;
    return CopyFileW(self, dst, FALSE) ? 1 : 0;
}

static void common_init(void)
{
    DWORD n = GetTempPathW(MAX_PATH, g_tmp);
    if (!n || n >= MAX_PATH - 64) g_tmp[0] = 0;
    else if (g_tmp[n - 1] != L'\\') { g_tmp[n] = L'\\'; g_tmp[n + 1] = 0; }

    DWORD na = GetTempPathA(MAX_PATH, g_tmpA);
    if (!na || na >= MAX_PATH - 64) g_tmpA[0] = 0;
    else if (g_tmpA[na - 1] != '\\') { g_tmpA[na] = '\\'; g_tmpA[na + 1] = 0; }

    g_user32 = LoadLibraryA("user32.dll");
    g_ole32  = LoadLibraryA("ole32.dll");
    LOAD(g_user32, SetWindowsHookExW);
    LOAD(g_user32, UnhookWindowsHookEx);
    LOAD(g_user32, CallNextHookEx);
    LOAD(g_ole32,  CoInitializeEx);
    LOAD(g_ole32,  CoUninitialize);
    LOAD(g_ole32,  CoTaskMemFree);
    LOAD(g_ole32,  CreateStreamOnHGlobal);
    LOAD(g_ole32,  CreateBindCtx);
}

static void common_cleanup(void)
{
    cbt_disarm();
}

typedef void (*SW_STEPFN)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, char *, size_t);

static void run_domain(const char *dom, uint64_t seed, uint32_t nops, int ok, const char *stage, SW_STEPFN fn)
{
    volatile int step;
    for (step = 0; step < 200; step++) {
        char k[56], v[360];
        snprintf(k, sizeof(k), "fuzz.%s.%03d", dom, step);
        step_seed(seed, step);
        {
            volatile uint32_t op = rng_u32(nops), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
            STEP_TRY
            if (!ok) { emit(k, stage, "0", "-"); continue; }
            fn(op, a, b, c, d, v, sizeof(v));
            emit(k, v, "0", "-");
            STEP_END(k)
            cbt_disarm();
        }
    }
}

/* =========================================================================
 * Domain 1: fuzz.s100_fwpuclnt_wfp (200 steps)
 *   fwpuclnt.dll (~54 exports), strictly FWPM_SESSION_FLAG_DYNAMIC +
 *   explicit Delete + TransactionAbort so ZERO WFP state leaks.
 * ========================================================================= */

#ifndef FWPM_SESSION_FLAG_DYNAMIC
#define FWPM_SESSION_FLAG_DYNAMIC 0x00000001u
#endif
#ifndef FWPM_TXN_READ_ONLY
#define FWPM_TXN_READ_ONLY 0x00000001u
#endif
#ifndef DEVICE_NOTIFY_CALLBACK
#define DEVICE_NOTIFY_CALLBACK 2u
#endif

static DWORD (WINAPI *p_FwpmEngineOpen0)(const wchar_t *, UINT32, SEC_WINNT_AUTH_IDENTITY_W *, const FWPM_SESSION0 *, HANDLE *);
static DWORD (WINAPI *p_FwpmEngineClose0)(HANDLE);
static void  (WINAPI *p_FwpmFreeMemory0)(void **);
static DWORD (WINAPI *p_FwpmTransactionBegin0)(HANDLE, UINT32);
static DWORD (WINAPI *p_FwpmTransactionAbort0)(HANDLE);
static DWORD (WINAPI *p_FwpmTransactionCommit0)(HANDLE);
static DWORD (WINAPI *p_FwpmEngineGetOption0)(HANDLE, FWPM_ENGINE_OPTION, FWP_VALUE0 **);
static DWORD (WINAPI *p_FwpmEngineGetSecurityInfo0)(HANDLE, SECURITY_INFORMATION, PSID *, PSID *, PACL *, PACL *, PSECURITY_DESCRIPTOR *);

static DWORD (WINAPI *p_FwpmLayerCreateEnumHandle0)(HANDLE, const FWPM_LAYER_ENUM_TEMPLATE0 *, HANDLE *);
static DWORD (WINAPI *p_FwpmLayerEnum0)(HANDLE, HANDLE, UINT32, FWPM_LAYER0 ***, UINT32 *);
static DWORD (WINAPI *p_FwpmLayerDestroyEnumHandle0)(HANDLE, HANDLE);
static DWORD (WINAPI *p_FwpmLayerGetByKey0)(HANDLE, const GUID *, FWPM_LAYER0 **);
static DWORD (WINAPI *p_FwpmLayerGetById0)(HANDLE, UINT16, FWPM_LAYER0 **);
static DWORD (WINAPI *p_FwpmSessionCreateEnumHandle0)(HANDLE, const FWPM_SESSION_ENUM_TEMPLATE0 *, HANDLE *);
static DWORD (WINAPI *p_FwpmSessionEnum0)(HANDLE, HANDLE, UINT32, FWPM_SESSION0 ***, UINT32 *);
static DWORD (WINAPI *p_FwpmSessionDestroyEnumHandle0)(HANDLE, HANDLE);

static DWORD (WINAPI *p_FwpmProviderAdd0)(HANDLE, const FWPM_PROVIDER0 *, PSECURITY_DESCRIPTOR);
static DWORD (WINAPI *p_FwpmProviderGetByKey0)(HANDLE, const GUID *, FWPM_PROVIDER0 **);
static DWORD (WINAPI *p_FwpmProviderDeleteByKey0)(HANDLE, const GUID *);
static DWORD (WINAPI *p_FwpmProviderCreateEnumHandle0)(HANDLE, const FWPM_PROVIDER_ENUM_TEMPLATE0 *, HANDLE *);
static DWORD (WINAPI *p_FwpmProviderEnum0)(HANDLE, HANDLE, UINT32, FWPM_PROVIDER0 ***, UINT32 *);
static DWORD (WINAPI *p_FwpmProviderDestroyEnumHandle0)(HANDLE, HANDLE);
static DWORD (WINAPI *p_FwpmProviderContextCreateEnumHandle0)(HANDLE, const FWPM_PROVIDER_CONTEXT_ENUM_TEMPLATE0 *, HANDLE *);
static DWORD (WINAPI *p_FwpmProviderContextEnum0)(HANDLE, HANDLE, UINT32, FWPM_PROVIDER_CONTEXT0 ***, UINT32 *);
static DWORD (WINAPI *p_FwpmProviderContextDestroyEnumHandle0)(HANDLE, HANDLE);

static DWORD (WINAPI *p_FwpmSubLayerAdd0)(HANDLE, const FWPM_SUBLAYER0 *, PSECURITY_DESCRIPTOR);
static DWORD (WINAPI *p_FwpmSubLayerGetByKey0)(HANDLE, const GUID *, FWPM_SUBLAYER0 **);
static DWORD (WINAPI *p_FwpmSubLayerDeleteByKey0)(HANDLE, const GUID *);
static DWORD (WINAPI *p_FwpmSubLayerCreateEnumHandle0)(HANDLE, const FWPM_SUBLAYER_ENUM_TEMPLATE0 *, HANDLE *);
static DWORD (WINAPI *p_FwpmSubLayerEnum0)(HANDLE, HANDLE, UINT32, FWPM_SUBLAYER0 ***, UINT32 *);
static DWORD (WINAPI *p_FwpmSubLayerDestroyEnumHandle0)(HANDLE, HANDLE);

static DWORD (WINAPI *p_FwpmFilterAdd0)(HANDLE, const FWPM_FILTER0 *, PSECURITY_DESCRIPTOR, UINT64 *);
static DWORD (WINAPI *p_FwpmFilterGetByKey0)(HANDLE, const GUID *, FWPM_FILTER0 **);
static DWORD (WINAPI *p_FwpmFilterGetById0)(HANDLE, UINT64, FWPM_FILTER0 **);
static DWORD (WINAPI *p_FwpmFilterDeleteByKey0)(HANDLE, const GUID *);
static DWORD (WINAPI *p_FwpmFilterDeleteById0)(HANDLE, UINT64);
static DWORD (WINAPI *p_FwpmFilterCreateEnumHandle0)(HANDLE, const FWPM_FILTER_ENUM_TEMPLATE0 *, HANDLE *);
static DWORD (WINAPI *p_FwpmFilterEnum0)(HANDLE, HANDLE, UINT32, FWPM_FILTER0 ***, UINT32 *);
static DWORD (WINAPI *p_FwpmFilterDestroyEnumHandle0)(HANDLE, HANDLE);

static DWORD (WINAPI *p_FwpmCalloutCreateEnumHandle0)(HANDLE, const FWPM_CALLOUT_ENUM_TEMPLATE0 *, HANDLE *);
static DWORD (WINAPI *p_FwpmCalloutEnum0)(HANDLE, HANDLE, UINT32, FWPM_CALLOUT0 ***, UINT32 *);
static DWORD (WINAPI *p_FwpmCalloutDestroyEnumHandle0)(HANDLE, HANDLE);
static DWORD (WINAPI *p_FwpmCalloutGetByKey0)(HANDLE, const GUID *, FWPM_CALLOUT0 **);
static DWORD (WINAPI *p_FwpmCalloutGetById0)(HANDLE, UINT32, FWPM_CALLOUT0 **);
static DWORD (WINAPI *p_FwpmNetEventCreateEnumHandle0)(HANDLE, const void *, HANDLE *);
static DWORD (WINAPI *p_FwpmNetEventEnum0)(HANDLE, HANDLE, UINT32, void ***, UINT32 *);
static DWORD (WINAPI *p_FwpmNetEventDestroyEnumHandle0)(HANDLE, HANDLE);
static DWORD (WINAPI *p_FwpsAleEndpointCreateEnumHandle0)(HANDLE, const void *, HANDLE *);
static DWORD (WINAPI *p_FwpsAleEndpointEnum0)(HANDLE, HANDLE, UINT32, void ***, UINT32 *);
static DWORD (WINAPI *p_FwpsAleEndpointDestroyEnumHandle0)(HANDLE, HANDLE);
static DWORD (WINAPI *p_FwpmConnectionCreateEnumHandle0)(HANDLE, const void *, HANDLE *);
static DWORD (WINAPI *p_FwpmConnectionEnum0)(HANDLE, HANDLE, UINT32, void ***, UINT32 *);
static DWORD (WINAPI *p_FwpmConnectionDestroyEnumHandle0)(HANDLE, HANDLE);

/* Well-known WFP layer: FWPM_LAYER_ALE_AUTH_CONNECT_V4 */
static const GUID kLayerAleAuthConnectV4 =
    { 0xc38d57d1, 0x05a7, 0x4c33, { 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82 } };
static const GUID kW20ProvGuid =
    { 0x7a102030, 0x4050, 0x4670, { 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0x01 } };
static const GUID kW20SubGuid =
    { 0x7a102030, 0x4050, 0x4670, { 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0x02 } };
static const GUID kW20FiltGuid =
    { 0x7a102030, 0x4050, 0x4670, { 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0x03 } };
static const GUID kW20MissingGuid =
    { 0x7a102030, 0x4050, 0x4670, { 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xff, 0xff } };

static struct {
    HMODULE m_fwp;
    HANDLE  eng;
} D1;

static int wfp_norm(DWORD r)
{
    /* Normalize elevation-dependent access-denied (5 / 0x8032000D) vs success (0) vs other error */
    if (r == 0) return 0;
    if (r == 5u || r == 0x8032000Du) return 1; /* access denied */
    return 2;
}

static void d1_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t on)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* EngineOpen(DYNAMIC)/Close + TransactionBegin/Abort/Commit + EngineGetOption + GetSecurityInfo */
        HANDLE h = NULL;
        FWPM_SESSION0 sess;
        memset(&sess, 0, sizeof(sess));
        sess.flags = FWPM_SESSION_FLAG_DYNAMIC;
        sess.displayData.name = (wchar_t *)L"w20_dyn";
        sess.txnWaitTimeoutInMSec = 1000;
        DWORD r_op = p_FwpmEngineOpen0 ? p_FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &sess, (a & 7u) ? &h : NULL) : 1u;
        DWORD r_tb = 1u, r_ta = 1u, r_tc = 1u, r_go = 1u, r_gs = 1u, r_cl = 1u;
        if (r_op == 0 && h) {
            if (p_FwpmTransactionBegin0 && p_FwpmTransactionAbort0) {
                r_tb = p_FwpmTransactionBegin0(h, 0);
                if (r_tb == 0) r_ta = p_FwpmTransactionAbort0(h);
            }
            if (p_FwpmTransactionBegin0 && p_FwpmTransactionCommit0) {
                if (p_FwpmTransactionBegin0(h, FWPM_TXN_READ_ONLY) == 0)
                    r_tc = p_FwpmTransactionCommit0(h);
            }
            if (p_FwpmEngineGetOption0) {
                FWP_VALUE0 *val = NULL;
                r_go = p_FwpmEngineGetOption0(h, FWPM_ENGINE_COLLECT_NET_EVENTS, &val);
                if (val && p_FwpmFreeMemory0) p_FwpmFreeMemory0((void **)&val);
            }
            if (p_FwpmEngineGetSecurityInfo0) {
                PSECURITY_DESCRIPTOR sd = NULL;
                r_gs = p_FwpmEngineGetSecurityInfo0(h, OWNER_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &sd);
                if (sd && p_FwpmFreeMemory0) p_FwpmFreeMemory0((void **)&sd);
            }
            if (p_FwpmEngineClose0) r_cl = p_FwpmEngineClose0(h);
        }
        snprintf(out, on, "wfp_eng:op=%d,tb=%d,ta=%d,tc=%d,go=%d,gs=%d,cl=%d",
                 wfp_norm(r_op), wfp_norm(r_tb), wfp_norm(r_ta), wfp_norm(r_tc),
                 wfp_norm(r_go), wfp_norm(r_gs), wfp_norm(r_cl));
        break;
    }
    case 1: { /* Layer enum + LayerGetByKey + LayerGetById */
        if (!D1.eng) { snprintf(out, on, "wfp_lay:noeng"); break; }
        HANDLE eh = NULL;
        FWPM_LAYER0 **ents = NULL, *l1 = NULL, *l2 = NULL;
        UINT32 ret = 0;
        DWORD r_c = p_FwpmLayerCreateEnumHandle0 ? p_FwpmLayerCreateEnumHandle0(D1.eng, NULL, &eh) : 1u;
        DWORD r_e = (r_c == 0 && eh && p_FwpmLayerEnum0) ? p_FwpmLayerEnum0(D1.eng, eh, 4, &ents, &ret) : 1u;
        UINT16 first_id = (r_e == 0 && ents && ret > 0) ? ents[0]->layerId : 0u;
        if (ents && p_FwpmFreeMemory0) p_FwpmFreeMemory0((void **)&ents);
        DWORD r_d = (eh && p_FwpmLayerDestroyEnumHandle0) ? p_FwpmLayerDestroyEnumHandle0(D1.eng, eh) : 1u;
        DWORD r_gk = p_FwpmLayerGetByKey0 ? p_FwpmLayerGetByKey0(D1.eng, (a & 1u) ? &kLayerAleAuthConnectV4 : &kW20MissingGuid, &l1) : 1u;
        if (l1 && p_FwpmFreeMemory0) p_FwpmFreeMemory0((void **)&l1);
        DWORD r_gi = p_FwpmLayerGetById0 ? p_FwpmLayerGetById0(D1.eng, (b & 1u) ? first_id : 0xFFFFu, &l2) : 1u;
        if (l2 && p_FwpmFreeMemory0) p_FwpmFreeMemory0((void **)&l2);
        snprintf(out, on, "wfp_lay:c=%d,e=%d,n=%d,d=%d,gk=%08lX,gi=%08lX",
                 wfp_norm(r_c), wfp_norm(r_e), ret > 0, wfp_norm(r_d), H(r_gk), H(r_gi));
        break;
    }
    case 2: { /* Session enum */
        if (!D1.eng) { snprintf(out, on, "wfp_ses:noeng"); break; }
        HANDLE eh = NULL;
        FWPM_SESSION0 **ents = NULL;
        UINT32 ret = 0;
        DWORD r_c = p_FwpmSessionCreateEnumHandle0 ? p_FwpmSessionCreateEnumHandle0(D1.eng, NULL, &eh) : 1u;
        DWORD r_e = (r_c == 0 && eh && p_FwpmSessionEnum0) ? p_FwpmSessionEnum0(D1.eng, eh, 4, &ents, &ret) : 1u;
        if (ents && p_FwpmFreeMemory0) p_FwpmFreeMemory0((void **)&ents);
        DWORD r_d = (eh && p_FwpmSessionDestroyEnumHandle0) ? p_FwpmSessionDestroyEnumHandle0(D1.eng, eh) : 1u;
        snprintf(out, on, "wfp_ses:c=%d,e=%d,n=%d,d=%d", wfp_norm(r_c), wfp_norm(r_e), ret > 0, wfp_norm(r_d));
        break;
    }
    case 3: { /* Provider Add/GetByKey/DeleteByKey inside TransactionAbort + ProviderEnum */
        if (!D1.eng) { snprintf(out, on, "wfp_prv:noeng"); break; }
        DWORD r_tb = 1u, r_add = 1u, r_get = 1u, r_del = 1u, r_ab = 1u;
        if (p_FwpmTransactionBegin0 && p_FwpmTransactionAbort0) {
            r_tb = p_FwpmTransactionBegin0(D1.eng, 0);
            if (r_tb == 0) {
                FWPM_PROVIDER0 pr;
                memset(&pr, 0, sizeof(pr));
                pr.providerKey = kW20ProvGuid;
                pr.displayData.name = (wchar_t *)L"w20_prov";
                if (p_FwpmProviderAdd0) r_add = p_FwpmProviderAdd0(D1.eng, &pr, NULL);
                if (p_FwpmProviderGetByKey0) {
                    FWPM_PROVIDER0 *outp = NULL;
                    r_get = p_FwpmProviderGetByKey0(D1.eng, &kW20ProvGuid, &outp);
                    if (outp && p_FwpmFreeMemory0) p_FwpmFreeMemory0((void **)&outp);
                }
                if (r_add == 0 && p_FwpmProviderDeleteByKey0) r_del = p_FwpmProviderDeleteByKey0(D1.eng, &kW20ProvGuid);
                r_ab = p_FwpmTransactionAbort0(D1.eng);
            }
        }
        HANDLE eh = NULL; FWPM_PROVIDER0 **ents = NULL; UINT32 ret = 0;
        DWORD r_ce = p_FwpmProviderCreateEnumHandle0 ? p_FwpmProviderCreateEnumHandle0(D1.eng, NULL, &eh) : 1u;
        DWORD r_en = (r_ce == 0 && eh && p_FwpmProviderEnum0) ? p_FwpmProviderEnum0(D1.eng, eh, 4, &ents, &ret) : 1u;
        if (ents && p_FwpmFreeMemory0) p_FwpmFreeMemory0((void **)&ents);
        if (eh && p_FwpmProviderDestroyEnumHandle0) p_FwpmProviderDestroyEnumHandle0(D1.eng, eh);
        snprintf(out, on, "wfp_prv:tb=%d,a=%d,g=%d,d=%d,ab=%d,en=%d/%d",
                 wfp_norm(r_tb), wfp_norm(r_add), wfp_norm(r_get), wfp_norm(r_del), wfp_norm(r_ab), wfp_norm(r_en), ret > 0);
        break;
    }
    case 4: { /* ProviderContext enum */
        if (!D1.eng) { snprintf(out, on, "wfp_pcx:noeng"); break; }
        HANDLE eh = NULL; FWPM_PROVIDER_CONTEXT0 **ents = NULL; UINT32 ret = 0;
        DWORD r_c = p_FwpmProviderContextCreateEnumHandle0 ? p_FwpmProviderContextCreateEnumHandle0(D1.eng, NULL, &eh) : 1u;
        DWORD r_e = (r_c == 0 && eh && p_FwpmProviderContextEnum0) ? p_FwpmProviderContextEnum0(D1.eng, eh, 4, &ents, &ret) : 1u;
        if (ents && p_FwpmFreeMemory0) p_FwpmFreeMemory0((void **)&ents);
        DWORD r_d = (eh && p_FwpmProviderContextDestroyEnumHandle0) ? p_FwpmProviderContextDestroyEnumHandle0(D1.eng, eh) : 1u;
        snprintf(out, on, "wfp_pcx:c=%d,e=%d,d=%d", wfp_norm(r_c), wfp_norm(r_e), wfp_norm(r_d));
        break;
    }
    case 5: { /* SubLayer Add/GetByKey/DeleteByKey inside TransactionAbort + SubLayerEnum */
        if (!D1.eng) { snprintf(out, on, "wfp_sub:noeng"); break; }
        DWORD r_tb = 1u, r_add = 1u, r_get = 1u, r_del = 1u, r_ab = 1u;
        if (p_FwpmTransactionBegin0 && p_FwpmTransactionAbort0) {
            r_tb = p_FwpmTransactionBegin0(D1.eng, 0);
            if (r_tb == 0) {
                FWPM_SUBLAYER0 sl;
                memset(&sl, 0, sizeof(sl));
                sl.subLayerKey = kW20SubGuid;
                sl.displayData.name = (wchar_t *)L"w20_sub";
                sl.weight = 100;
                if (p_FwpmSubLayerAdd0) r_add = p_FwpmSubLayerAdd0(D1.eng, &sl, NULL);
                if (p_FwpmSubLayerGetByKey0) {
                    FWPM_SUBLAYER0 *outs = NULL;
                    r_get = p_FwpmSubLayerGetByKey0(D1.eng, &kW20SubGuid, &outs);
                    if (outs && p_FwpmFreeMemory0) p_FwpmFreeMemory0((void **)&outs);
                }
                if (r_add == 0 && p_FwpmSubLayerDeleteByKey0) r_del = p_FwpmSubLayerDeleteByKey0(D1.eng, &kW20SubGuid);
                r_ab = p_FwpmTransactionAbort0(D1.eng);
            }
        }
        HANDLE eh = NULL; FWPM_SUBLAYER0 **ents = NULL; UINT32 ret = 0;
        DWORD r_ce = p_FwpmSubLayerCreateEnumHandle0 ? p_FwpmSubLayerCreateEnumHandle0(D1.eng, NULL, &eh) : 1u;
        DWORD r_en = (r_ce == 0 && eh && p_FwpmSubLayerEnum0) ? p_FwpmSubLayerEnum0(D1.eng, eh, 4, &ents, &ret) : 1u;
        if (ents && p_FwpmFreeMemory0) p_FwpmFreeMemory0((void **)&ents);
        if (eh && p_FwpmSubLayerDestroyEnumHandle0) p_FwpmSubLayerDestroyEnumHandle0(D1.eng, eh);
        snprintf(out, on, "wfp_sub:tb=%d,a=%d,g=%d,d=%d,ab=%d,en=%d/%d",
                 wfp_norm(r_tb), wfp_norm(r_add), wfp_norm(r_get), wfp_norm(r_del), wfp_norm(r_ab), wfp_norm(r_en), ret > 0);
        break;
    }
    case 6: { /* Filter Add/GetByKey/GetById/DeleteByKey/DeleteById inside TransactionAbort + FilterEnum */
        if (!D1.eng) { snprintf(out, on, "wfp_flt:noeng"); break; }
        DWORD r_tb = 1u, r_add = 1u, r_gk = 1u, r_gi = 1u, r_del = 1u, r_ab = 1u;
        UINT64 fid = 0;
        if (p_FwpmTransactionBegin0 && p_FwpmTransactionAbort0) {
            r_tb = p_FwpmTransactionBegin0(D1.eng, 0);
            if (r_tb == 0) {
                FWPM_FILTER0 flt;
                memset(&flt, 0, sizeof(flt));
                flt.filterKey = kW20FiltGuid;
                flt.displayData.name = (wchar_t *)L"w20_flt";
                flt.layerKey = kLayerAleAuthConnectV4;
                flt.weight.type = FWP_EMPTY;
                flt.action.type = FWP_ACTION_PERMIT;
                if (p_FwpmFilterAdd0) r_add = p_FwpmFilterAdd0(D1.eng, &flt, NULL, &fid);
                if (p_FwpmFilterGetByKey0) {
                    FWPM_FILTER0 *of = NULL;
                    r_gk = p_FwpmFilterGetByKey0(D1.eng, &kW20FiltGuid, &of);
                    if (of && p_FwpmFreeMemory0) p_FwpmFreeMemory0((void **)&of);
                }
                if (r_add == 0 && fid && p_FwpmFilterGetById0) {
                    FWPM_FILTER0 *of2 = NULL;
                    r_gi = p_FwpmFilterGetById0(D1.eng, fid, &of2);
                    if (of2 && p_FwpmFreeMemory0) p_FwpmFreeMemory0((void **)&of2);
                }
                if (r_add == 0) {
                    if ((a & 1u) && p_FwpmFilterDeleteById0 && fid) r_del = p_FwpmFilterDeleteById0(D1.eng, fid);
                    else if (p_FwpmFilterDeleteByKey0) r_del = p_FwpmFilterDeleteByKey0(D1.eng, &kW20FiltGuid);
                }
                r_ab = p_FwpmTransactionAbort0(D1.eng);
            }
        }
        HANDLE eh = NULL; FWPM_FILTER0 **ents = NULL; UINT32 ret = 0;
        DWORD r_ce = p_FwpmFilterCreateEnumHandle0 ? p_FwpmFilterCreateEnumHandle0(D1.eng, NULL, &eh) : 1u;
        DWORD r_en = (r_ce == 0 && eh && p_FwpmFilterEnum0) ? p_FwpmFilterEnum0(D1.eng, eh, 4, &ents, &ret) : 1u;
        if (ents && p_FwpmFreeMemory0) p_FwpmFreeMemory0((void **)&ents);
        if (eh && p_FwpmFilterDestroyEnumHandle0) p_FwpmFilterDestroyEnumHandle0(D1.eng, eh);
        snprintf(out, on, "wfp_flt:tb=%d,a=%d,gk=%d,gi=%d,d=%d,ab=%d,en=%d",
                 wfp_norm(r_tb), wfp_norm(r_add), wfp_norm(r_gk), wfp_norm(r_gi),
                 wfp_norm(r_del), wfp_norm(r_ab), wfp_norm(r_en));
        break;
    }
    case 7: { /* Callout enum + GetByKey + GetById */
        if (!D1.eng) { snprintf(out, on, "wfp_cal:noeng"); break; }
        HANDLE eh = NULL; FWPM_CALLOUT0 **ents = NULL; UINT32 ret = 0;
        DWORD r_c = p_FwpmCalloutCreateEnumHandle0 ? p_FwpmCalloutCreateEnumHandle0(D1.eng, NULL, &eh) : 1u;
        DWORD r_e = (r_c == 0 && eh && p_FwpmCalloutEnum0) ? p_FwpmCalloutEnum0(D1.eng, eh, 4, &ents, &ret) : 1u;
        if (ents && p_FwpmFreeMemory0) p_FwpmFreeMemory0((void **)&ents);
        DWORD r_d = (eh && p_FwpmCalloutDestroyEnumHandle0) ? p_FwpmCalloutDestroyEnumHandle0(D1.eng, eh) : 1u;
        FWPM_CALLOUT0 *c1 = NULL, *c2 = NULL;
        DWORD r_gk = p_FwpmCalloutGetByKey0 ? p_FwpmCalloutGetByKey0(D1.eng, &kW20MissingGuid, &c1) : 1u;
        if (c1 && p_FwpmFreeMemory0) p_FwpmFreeMemory0((void **)&c1);
        DWORD r_gi = p_FwpmCalloutGetById0 ? p_FwpmCalloutGetById0(D1.eng, 0xFFFFFFFFu, &c2) : 1u;
        if (c2 && p_FwpmFreeMemory0) p_FwpmFreeMemory0((void **)&c2);
        snprintf(out, on, "wfp_cal:c=%d,e=%d,d=%d,gk=%08lX,gi=%08lX",
                 wfp_norm(r_c), wfp_norm(r_e), wfp_norm(r_d), H(r_gk), H(r_gi));
        break;
    }
    case 8: { /* NetEvent + ALE Endpoint + Connection enums */
        if (!D1.eng) { snprintf(out, on, "wfp_ev:noeng"); break; }
        HANDLE e1 = NULL, e2 = NULL, e3 = NULL;
        void **p1 = NULL, **p2 = NULL, **p3 = NULL;
        UINT32 n1 = 0, n2 = 0, n3 = 0;
        DWORD r1 = p_FwpmNetEventCreateEnumHandle0 ? p_FwpmNetEventCreateEnumHandle0(D1.eng, NULL, &e1) : 1u;
        DWORD r1e = (r1 == 0 && e1 && p_FwpmNetEventEnum0) ? p_FwpmNetEventEnum0(D1.eng, e1, 2, &p1, &n1) : 1u;
        if (p1 && p_FwpmFreeMemory0) p_FwpmFreeMemory0((void **)&p1);
        if (e1 && p_FwpmNetEventDestroyEnumHandle0) p_FwpmNetEventDestroyEnumHandle0(D1.eng, e1);

        DWORD r2 = p_FwpsAleEndpointCreateEnumHandle0 ? p_FwpsAleEndpointCreateEnumHandle0(D1.eng, NULL, &e2) : 1u;
        DWORD r2e = (r2 == 0 && e2 && p_FwpsAleEndpointEnum0) ? p_FwpsAleEndpointEnum0(D1.eng, e2, 2, &p2, &n2) : 1u;
        if (p2 && p_FwpmFreeMemory0) p_FwpmFreeMemory0((void **)&p2);
        if (e2 && p_FwpsAleEndpointDestroyEnumHandle0) p_FwpsAleEndpointDestroyEnumHandle0(D1.eng, e2);

        DWORD r3 = p_FwpmConnectionCreateEnumHandle0 ? p_FwpmConnectionCreateEnumHandle0(D1.eng, NULL, &e3) : 1u;
        DWORD r3e = (r3 == 0 && e3 && p_FwpmConnectionEnum0) ? p_FwpmConnectionEnum0(D1.eng, e3, 2, &p3, &n3) : 1u;
        if (p3 && p_FwpmFreeMemory0) p_FwpmFreeMemory0((void **)&p3);
        if (e3 && p_FwpmConnectionDestroyEnumHandle0) p_FwpmConnectionDestroyEnumHandle0(D1.eng, e3);
        snprintf(out, on, "wfp_ev:ne=%d/%d,ale=%d/%d,cn=%d/%d",
                 wfp_norm(r1), wfp_norm(r1e), wfp_norm(r2), wfp_norm(r2e), wfp_norm(r3), wfp_norm(r3e));
        break;
    }
    default: { /* Null/invalid-arg checks across WFP APIs */
        void *np = NULL;
        if (p_FwpmFreeMemory0) p_FwpmFreeMemory0(&np);
        DWORD r1 = p_FwpmEngineClose0 ? p_FwpmEngineClose0(NULL) : 1u;
        DWORD r2 = p_FwpmTransactionAbort0 ? p_FwpmTransactionAbort0(NULL) : 1u;
        DWORD r3 = p_FwpmProviderDeleteByKey0 ? p_FwpmProviderDeleteByKey0(NULL, &kW20MissingGuid) : 1u;
        DWORD r4 = p_FwpmFilterDeleteById0 ? p_FwpmFilterDeleteById0(NULL, 0) : 1u;
        snprintf(out, on, "wfp_inv:%08lX,%08lX,%08lX,%08lX", H(r1), H(r2), H(r3), H(r4));
        break;
    }
    }
}

static void fuzz_s100_fwpuclnt_wfp(void)
{
    int ok = 0;
    memset(&D1, 0, sizeof(D1));

    GUARD_TRY
    D1.m_fwp = LoadLibraryA("fwpuclnt.dll");
    LOAD(D1.m_fwp, FwpmEngineOpen0);
    LOAD(D1.m_fwp, FwpmEngineClose0);
    LOAD(D1.m_fwp, FwpmFreeMemory0);
    LOAD(D1.m_fwp, FwpmTransactionBegin0);
    LOAD(D1.m_fwp, FwpmTransactionAbort0);
    LOAD(D1.m_fwp, FwpmTransactionCommit0);
    LOAD(D1.m_fwp, FwpmEngineGetOption0);
    LOAD(D1.m_fwp, FwpmEngineGetSecurityInfo0);
    LOAD(D1.m_fwp, FwpmLayerCreateEnumHandle0);
    LOAD(D1.m_fwp, FwpmLayerEnum0);
    LOAD(D1.m_fwp, FwpmLayerDestroyEnumHandle0);
    LOAD(D1.m_fwp, FwpmLayerGetByKey0);
    LOAD(D1.m_fwp, FwpmLayerGetById0);
    LOAD(D1.m_fwp, FwpmSessionCreateEnumHandle0);
    LOAD(D1.m_fwp, FwpmSessionEnum0);
    LOAD(D1.m_fwp, FwpmSessionDestroyEnumHandle0);
    LOAD(D1.m_fwp, FwpmProviderAdd0);
    LOAD(D1.m_fwp, FwpmProviderGetByKey0);
    LOAD(D1.m_fwp, FwpmProviderDeleteByKey0);
    LOAD(D1.m_fwp, FwpmProviderCreateEnumHandle0);
    LOAD(D1.m_fwp, FwpmProviderEnum0);
    LOAD(D1.m_fwp, FwpmProviderDestroyEnumHandle0);
    LOAD(D1.m_fwp, FwpmProviderContextCreateEnumHandle0);
    LOAD(D1.m_fwp, FwpmProviderContextEnum0);
    LOAD(D1.m_fwp, FwpmProviderContextDestroyEnumHandle0);
    LOAD(D1.m_fwp, FwpmSubLayerAdd0);
    LOAD(D1.m_fwp, FwpmSubLayerGetByKey0);
    LOAD(D1.m_fwp, FwpmSubLayerDeleteByKey0);
    LOAD(D1.m_fwp, FwpmSubLayerCreateEnumHandle0);
    LOAD(D1.m_fwp, FwpmSubLayerEnum0);
    LOAD(D1.m_fwp, FwpmSubLayerDestroyEnumHandle0);
    LOAD(D1.m_fwp, FwpmFilterAdd0);
    LOAD(D1.m_fwp, FwpmFilterGetByKey0);
    LOAD(D1.m_fwp, FwpmFilterGetById0);
    LOAD(D1.m_fwp, FwpmFilterDeleteByKey0);
    LOAD(D1.m_fwp, FwpmFilterDeleteById0);
    LOAD(D1.m_fwp, FwpmFilterCreateEnumHandle0);
    LOAD(D1.m_fwp, FwpmFilterEnum0);
    LOAD(D1.m_fwp, FwpmFilterDestroyEnumHandle0);
    LOAD(D1.m_fwp, FwpmCalloutCreateEnumHandle0);
    LOAD(D1.m_fwp, FwpmCalloutEnum0);
    LOAD(D1.m_fwp, FwpmCalloutDestroyEnumHandle0);
    LOAD(D1.m_fwp, FwpmCalloutGetByKey0);
    LOAD(D1.m_fwp, FwpmCalloutGetById0);
    LOAD(D1.m_fwp, FwpmNetEventCreateEnumHandle0);
    LOAD(D1.m_fwp, FwpmNetEventEnum0);
    LOAD(D1.m_fwp, FwpmNetEventDestroyEnumHandle0);
    LOAD(D1.m_fwp, FwpsAleEndpointCreateEnumHandle0);
    LOAD(D1.m_fwp, FwpsAleEndpointEnum0);
    LOAD(D1.m_fwp, FwpsAleEndpointDestroyEnumHandle0);
    LOAD(D1.m_fwp, FwpmConnectionCreateEnumHandle0);
    LOAD(D1.m_fwp, FwpmConnectionEnum0);
    LOAD(D1.m_fwp, FwpmConnectionDestroyEnumHandle0);

    if (p_FwpmEngineOpen0) {
        FWPM_SESSION0 sess;
        memset(&sess, 0, sizeof(sess));
        sess.flags = FWPM_SESSION_FLAG_DYNAMIC;
        sess.displayData.name = (wchar_t *)L"w20_main_dyn";
        sess.txnWaitTimeoutInMSec = 1000;
        p_FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &sess, &D1.eng);
    }
    GUARD_END

    ok = (D1.m_fwp != NULL);
    run_domain("s100_fwpuclnt_wfp", 0xA0010101ULL, 10, ok, "nodll", d1_step);

    GUARD_TRY
    if (D1.eng && p_FwpmEngineClose0) p_FwpmEngineClose0(D1.eng);
    GUARD_END
}

/* =========================================================================
 * Domain 2: fuzz.s100_apphelp_sdb (200 steps)
 *   apphelp.dll (~45 exports), temp-file SDB create/write/read/query + helpers.
 * ========================================================================= */

typedef void *SW_PDB;
typedef void *SW_HSDB;
typedef DWORD SW_TAGID;
typedef DWORD SW_TAGREF;
typedef WORD  SW_TAG;

/* SDB tag constants (type high nibble: 1=NULL, 2=BYTE, 3=WORD, 4=DWORD, 5=QWORD, 6=STRINGREF, 7=LIST, 9=BINARY) */
#define SDB_TAG_DATABASE       0x7001u
#define SDB_TAG_LIBRARY        0x7002u
#define SDB_TAG_EXE            0x7007u
#define SDB_TAG_NAME           0x6001u
#define SDB_TAG_DATABASE_ID    0x9007u
#define SDB_TAG_OS_PLATFORM    0x4023u
#define SDB_TAG_TIME           0x5001u
#define SDB_TAG_MATCH_MODE     0x3001u
#define SDB_TAG_BYTE_TEST      0x2001u
#define SDB_TAG_INCLUDE        0x1001u

static SW_PDB    (WINAPI *p_SdbCreateDatabase)(LPCWSTR, DWORD);
static SW_TAGID  (WINAPI *p_SdbBeginWriteListTag)(SW_PDB, SW_TAG);
static BOOL      (WINAPI *p_SdbEndWriteListTag)(SW_PDB, SW_TAGID);
static BOOL      (WINAPI *p_SdbWriteStringTag)(SW_PDB, SW_TAG, LPCWSTR);
static BOOL      (WINAPI *p_SdbWriteDWORDTag)(SW_PDB, SW_TAG, DWORD);
static BOOL      (WINAPI *p_SdbWriteQWORDTag)(SW_PDB, SW_TAG, ULONGLONG);
static BOOL      (WINAPI *p_SdbWriteWORDTag)(SW_PDB, SW_TAG, WORD);
static BOOL      (WINAPI *p_SdbWriteBYTETag)(SW_PDB, SW_TAG, BYTE);
static BOOL      (WINAPI *p_SdbWriteNULLTag)(SW_PDB, SW_TAG);
static BOOL      (WINAPI *p_SdbWriteBinaryTag)(SW_PDB, SW_TAG, const BYTE *, DWORD);
static void      (WINAPI *p_SdbCloseDatabaseWrite)(SW_PDB);

static SW_PDB    (WINAPI *p_SdbOpenDatabase)(LPCWSTR, DWORD);
static void      (WINAPI *p_SdbCloseDatabase)(SW_PDB);
static SW_TAGID  (WINAPI *p_SdbGetFirstChild)(SW_PDB, SW_TAGID);
static SW_TAGID  (WINAPI *p_SdbGetNextChild)(SW_PDB, SW_TAGID, SW_TAGID);
static SW_TAGID  (WINAPI *p_SdbFindFirstTag)(SW_PDB, SW_TAGID, SW_TAG);
static SW_TAGID  (WINAPI *p_SdbFindNextTag)(SW_PDB, SW_TAGID, SW_TAGID);
static SW_TAGID  (WINAPI *p_SdbFindFirstNamedTag)(SW_PDB, SW_TAGID, SW_TAG, SW_TAG, LPCWSTR);
static SW_TAG    (WINAPI *p_SdbGetTagFromTagID)(SW_PDB, SW_TAGID);
static DWORD     (WINAPI *p_SdbGetTagDataSize)(SW_PDB, SW_TAGID);
static BOOL      (WINAPI *p_SdbReadStringTag)(SW_PDB, SW_TAGID, LPWSTR, DWORD);
static DWORD     (WINAPI *p_SdbReadDWORDTag)(SW_PDB, SW_TAGID, DWORD);
static ULONGLONG (WINAPI *p_SdbReadQWORDTag)(SW_PDB, SW_TAGID, ULONGLONG);
static WORD      (WINAPI *p_SdbReadWORDTag)(SW_PDB, SW_TAGID, WORD);
static BYTE      (WINAPI *p_SdbReadBYTETag)(SW_PDB, SW_TAGID, BYTE);
static BOOL      (WINAPI *p_SdbReadBinaryTag)(SW_PDB, SW_TAGID, BYTE *, DWORD);
static LPWSTR    (WINAPI *p_SdbGetStringTagPtr)(SW_PDB, SW_TAGID);
static void     *(WINAPI *p_SdbGetBinaryTagData)(SW_PDB, SW_TAGID);
static LPCWSTR   (WINAPI *p_SdbTagToString)(SW_TAG);
static BOOL      (WINAPI *p_SdbTagIDToTagRef)(SW_HSDB, SW_PDB, SW_TAGID, SW_TAGREF *);
static BOOL      (WINAPI *p_SdbTagRefToTagID)(SW_HSDB, SW_TAGREF, SW_PDB *, SW_TAGID *);
static BOOL      (WINAPI *p_SdbIsNullGUID)(const GUID *);
static BOOL      (WINAPI *p_SdbIsStandardDatabase)(GUID);
static BOOL      (WINAPI *p_SdbGetDatabaseID)(SW_PDB, GUID *);
static BOOL      (WINAPI *p_SdbGetDatabaseVersion)(LPCWSTR, DWORD *, DWORD *);
static BOOL      (WINAPI *p_SdbGetDatabaseInformation)(SW_PDB, void *);
static void      (WINAPI *p_SdbFreeDatabaseInformation)(void *);
static void      (WINAPI *p_SdbGetAppPatchDir)(SW_HSDB, LPWSTR, DWORD);
static LPWSTR    (WINAPI *p_SdbStringDuplicate)(LPCWSTR);
static SW_HSDB   (WINAPI *p_SdbInitDatabase)(DWORD, LPCWSTR);
static void      (WINAPI *p_SdbReleaseDatabase)(SW_HSDB);
static BOOL      (WINAPI *p_SdbGetFileAttributes)(LPCWSTR, void **, DWORD *);
static BOOL      (WINAPI *p_SdbFreeFileAttributes)(void *);
static BOOL      (WINAPI *p_ApphelpCheckShellObject)(const GUID *, BOOL, ULONGLONG *);
static BOOL      (WINAPI *p_GetPermLayers)(LPCWSTR, LPWSTR, DWORD *, DWORD);
static BOOL      (WINAPI *p_AllowPermLayer)(LPCWSTR);

static const GUID kSdbDbGuid =
    { 0x51a2b3c4, 0xd5e6, 0x4789, { 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89 } };

static struct {
    HMODULE m_app;
    WCHAR sdb_path[MAX_PATH];
    WCHAR pe_path[MAX_PATH];
    SW_PDB pdb;
    SW_HSDB hsdb;
    SW_TAGID ti_db;
} D2;

static int build_temp_sdb(const WCHAR *path)
{
    SW_PDB wdb;
    SW_TAGID ti_db, ti_exe;
    if (!p_SdbCreateDatabase || !p_SdbBeginWriteListTag || !p_SdbEndWriteListTag || !p_SdbCloseDatabaseWrite)
        return 0;
    wdb = p_SdbCreateDatabase(path, 0 /* DOS_PATH */);
    if (!wdb) return 0;
    ti_db = p_SdbBeginWriteListTag(wdb, SDB_TAG_DATABASE);
    if (p_SdbWriteStringTag) p_SdbWriteStringTag(wdb, SDB_TAG_NAME, L"W20OracleDB");
    if (p_SdbWriteBinaryTag) p_SdbWriteBinaryTag(wdb, SDB_TAG_DATABASE_ID, (const BYTE *)&kSdbDbGuid, sizeof(kSdbDbGuid));
    if (p_SdbWriteDWORDTag)  p_SdbWriteDWORDTag(wdb, SDB_TAG_OS_PLATFORM, 0x12345678u);
    if (p_SdbWriteQWORDTag)  p_SdbWriteQWORDTag(wdb, SDB_TAG_TIME, 0x01D0123456789ABCULL);
    if (p_SdbWriteWORDTag)   p_SdbWriteWORDTag(wdb, SDB_TAG_MATCH_MODE, 0x4321u);
    if (p_SdbWriteBYTETag)   p_SdbWriteBYTETag(wdb, SDB_TAG_BYTE_TEST, 0x5Au);
    if (p_SdbWriteNULLTag)   p_SdbWriteNULLTag(wdb, SDB_TAG_INCLUDE);
    ti_exe = p_SdbBeginWriteListTag(wdb, SDB_TAG_EXE);
    if (p_SdbWriteStringTag) p_SdbWriteStringTag(wdb, SDB_TAG_NAME, L"probe_app.exe");
    p_SdbEndWriteListTag(wdb, ti_exe);
    p_SdbEndWriteListTag(wdb, ti_db);
    p_SdbCloseDatabaseWrite(wdb);
    return 1;
}

static void d2_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t on)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* SDB write->open->close round-trip on a per-step temp file */
        WCHAR p2[MAX_PATH];
        tmp_pathW(p2, MAX_PATH, L"sw100_rt.sdb");
        int w_ok = p2[0] ? build_temp_sdb(p2) : 0;
        SW_PDB rd = (w_ok && p_SdbOpenDatabase) ? p_SdbOpenDatabase(p2, 0) : NULL;
        SW_TAGID fc = (rd && p_SdbGetFirstChild) ? p_SdbGetFirstChild(rd, 0) : 0;
        SW_TAG tg = (rd && fc && p_SdbGetTagFromTagID) ? p_SdbGetTagFromTagID(rd, fc) : 0;
        if (rd && p_SdbCloseDatabase) p_SdbCloseDatabase(rd);
        if (p2[0]) DeleteFileW(p2);
        snprintf(out, on, "sdb_rt:w=%d,o=%d,tg=%04X", w_ok, rd != NULL, (unsigned)tg);
        break;
    }
    case 1: { /* Traverse children + FindFirstTag / FindNextTag / FindFirstNamedTag */
        if (!D2.pdb || !D2.ti_db) { snprintf(out, on, "sdb_tr:nopdb"); break; }
        int cnt = 0;
        SW_TAGID ch = p_SdbGetFirstChild ? p_SdbGetFirstChild(D2.pdb, D2.ti_db) : 0;
        while (ch && cnt < 32 && p_SdbGetNextChild) { cnt++; ch = p_SdbGetNextChild(D2.pdb, D2.ti_db, ch); }
        SW_TAGID t_exe = p_SdbFindFirstTag ? p_SdbFindFirstTag(D2.pdb, D2.ti_db, SDB_TAG_EXE) : 0;
        SW_TAGID t_nx  = (t_exe && p_SdbFindNextTag) ? p_SdbFindNextTag(D2.pdb, D2.ti_db, t_exe) : 0;
        SW_TAGID t_nm  = p_SdbFindFirstNamedTag ?
            p_SdbFindFirstNamedTag(D2.pdb, D2.ti_db, SDB_TAG_EXE, SDB_TAG_NAME, (a & 1u) ? L"probe_app.exe" : L"no_such.exe") : 0;
        snprintf(out, on, "sdb_tr:cnt=%d,exe=%d,nx=%d,nm=%d", cnt, t_exe != 0, t_nx != 0, t_nm != 0);
        break;
    }
    case 2: { /* Read DWORD / QWORD / WORD / BYTE / NULL / DataSize */
        if (!D2.pdb || !D2.ti_db) { snprintf(out, on, "sdb_num:nopdb"); break; }
        SW_TAGID t_dw = p_SdbFindFirstTag ? p_SdbFindFirstTag(D2.pdb, D2.ti_db, SDB_TAG_OS_PLATFORM) : 0;
        SW_TAGID t_qw = p_SdbFindFirstTag ? p_SdbFindFirstTag(D2.pdb, D2.ti_db, SDB_TAG_TIME) : 0;
        SW_TAGID t_wd = p_SdbFindFirstTag ? p_SdbFindFirstTag(D2.pdb, D2.ti_db, SDB_TAG_MATCH_MODE) : 0;
        SW_TAGID t_by = p_SdbFindFirstTag ? p_SdbFindFirstTag(D2.pdb, D2.ti_db, SDB_TAG_BYTE_TEST) : 0;
        DWORD dw = (t_dw && p_SdbReadDWORDTag) ? p_SdbReadDWORDTag(D2.pdb, t_dw, 0) : 0;
        ULONGLONG qw = (t_qw && p_SdbReadQWORDTag) ? p_SdbReadQWORDTag(D2.pdb, t_qw, 0) : 0;
        WORD wd = (t_wd && p_SdbReadWORDTag) ? p_SdbReadWORDTag(D2.pdb, t_wd, 0) : 0;
        BYTE by = (t_by && p_SdbReadBYTETag) ? p_SdbReadBYTETag(D2.pdb, t_by, 0) : 0;
        DWORD sz = (t_dw && p_SdbGetTagDataSize) ? p_SdbGetTagDataSize(D2.pdb, t_dw) : 0;
        snprintf(out, on, "sdb_num:dw=%08lX,qw=%08lX,wd=%04X,by=%02X,sz=%lu",
                 H(dw), H((DWORD)(qw & 0xFFFFFFFFULL)), (unsigned)wd, (unsigned)by, H(sz));
        break;
    }
    case 3: { /* ReadStringTag, GetStringTagPtr, ReadBinaryTag, GetBinaryTagData */
        if (!D2.pdb || !D2.ti_db) { snprintf(out, on, "sdb_sb:nopdb"); break; }
        SW_TAGID t_nm = p_SdbFindFirstTag ? p_SdbFindFirstTag(D2.pdb, D2.ti_db, SDB_TAG_NAME) : 0;
        SW_TAGID t_id = p_SdbFindFirstTag ? p_SdbFindFirstTag(D2.pdb, D2.ti_db, SDB_TAG_DATABASE_ID) : 0;
        WCHAR sbuf[64];
        memset(sbuf, 0, sizeof(sbuf));
        BOOL rs = (t_nm && p_SdbReadStringTag) ? p_SdbReadStringTag(D2.pdb, t_nm, sbuf, 64) : FALSE;
        LPWSTR sp = (t_nm && p_SdbGetStringTagPtr) ? p_SdbGetStringTagPtr(D2.pdb, t_nm) : NULL;
        BYTE bbuf[16];
        memset(bbuf, 0, sizeof(bbuf));
        BOOL rb = (t_id && p_SdbReadBinaryTag) ? p_SdbReadBinaryTag(D2.pdb, t_id, bbuf, sizeof(bbuf)) : FALSE;
        void *bp = (t_id && p_SdbGetBinaryTagData) ? p_SdbGetBinaryTagData(D2.pdb, t_id) : NULL;
        int sm = (rs && sp && wcscmp(sbuf, sp) == 0 && wcscmp(sbuf, L"W20OracleDB") == 0);
        int bm = (rb && bp && memcmp(bbuf, bp, 16) == 0 && memcmp(bbuf, &kSdbDbGuid, 16) == 0);
        snprintf(out, on, "sdb_sb:rs=%d,sm=%d,rb=%d,bm=%d", rs != 0, sm, rb != 0, bm);
        break;
    }
    case 4: { /* SdbTagToString + SdbIsNullGUID + SdbIsStandardDatabase + SdbGetDatabaseID + SdbGetDatabaseVersion */
        static const SW_TAG tags[] = { SDB_TAG_DATABASE, SDB_TAG_NAME, SDB_TAG_EXE, SDB_TAG_OS_PLATFORM, 0xFFFFu };
        LPCWSTR ts = p_SdbTagToString ? p_SdbTagToString(tags[a % 5u]) : NULL;
        GUID z = { 0 };
        BOOL n1 = p_SdbIsNullGUID ? p_SdbIsNullGUID(&z) : -1;
        BOOL n2 = p_SdbIsNullGUID ? p_SdbIsNullGUID(&kSdbDbGuid) : -1;
        BOOL std = p_SdbIsStandardDatabase ? p_SdbIsStandardDatabase((b & 1u) ? z : kSdbDbGuid) : -1;
        GUID outg;
        memset(&outg, 0, sizeof(outg));
        BOOL gid = (D2.pdb && p_SdbGetDatabaseID) ? p_SdbGetDatabaseID(D2.pdb, &outg) : FALSE;
        DWORD maj = 0, min = 0;
        BOOL ver = (D2.sdb_path[0] && p_SdbGetDatabaseVersion) ? p_SdbGetDatabaseVersion(D2.sdb_path, &maj, &min) : FALSE;
        snprintf(out, on, "sdb_id:ts=%08X,n=%d/%d,st=%d,g=%d/%d,v=%d,%lu.%lu",
                 ts ? afnv(ts, wcslen(ts) * sizeof(WCHAR)) : 0u, n1 != 0, n2 != 0, std != 0,
                 gid != 0, memcmp(&outg, &kSdbDbGuid, 16) == 0, ver != 0, H(maj), H(min));
        break;
    }
    case 5: { /* SdbTagIDToTagRef / SdbTagRefToTagID + SdbInitDatabase / SdbReleaseDatabase */
        SW_TAGREF tr = 0;
        SW_PDB opdb = NULL;
        SW_TAGID oti = 0;
        BOOL r1 = (D2.hsdb && D2.pdb && D2.ti_db && p_SdbTagIDToTagRef) ?
            p_SdbTagIDToTagRef(D2.hsdb, D2.pdb, D2.ti_db, &tr) : FALSE;
        BOOL r2 = (r1 && p_SdbTagRefToTagID) ?
            p_SdbTagRefToTagID(D2.hsdb, tr, &opdb, &oti) : FALSE;
        snprintf(out, on, "sdb_ref:hs=%d,r1=%d,r2=%d,eq=%d", D2.hsdb != NULL, r1 != 0, r2 != 0, oti == D2.ti_db);
        break;
    }
    case 6: { /* SdbGetDatabaseInformation (NULL-safe) + SdbFreeDatabaseInformation(NULL) */
        BOOL r1 = p_SdbGetDatabaseInformation ? p_SdbGetDatabaseInformation(NULL, NULL) : -1;
        BOOL r2 = (D2.pdb && p_SdbGetDatabaseInformation) ? p_SdbGetDatabaseInformation(D2.pdb, NULL) : -1;
        if (p_SdbFreeDatabaseInformation) p_SdbFreeDatabaseInformation(NULL);
        snprintf(out, on, "sdb_inf:%d,%d", r1 != 0, r2 != 0);
        break;
    }
    case 7: { /* SdbGetAppPatchDir + SdbStringDuplicate */
        WCHAR dir[MAX_PATH];
        memset(dir, 0, sizeof(dir));
        if (p_SdbGetAppPatchDir) p_SdbGetAppPatchDir(NULL, dir, MAX_PATH);
        int has_dir = (dir[0] != 0);
        LPWSTR dup = ((a & 3u) == 0 && p_SdbStringDuplicate) ? p_SdbStringDuplicate(L"W20Dup") : NULL;
        int dup_ok = (dup && wcscmp(dup, L"W20Dup") == 0);
        snprintf(out, on, "sdb_hlp:dir=%d,dup=%d", has_dir, dup_ok);
        break;
    }
    case 8: { /* SdbGetFileAttributes + SdbFreeFileAttributes on temp PE copy */
        void *attrs = NULL;
        DWORD acnt = 0;
        BOOL r1 = (D2.pe_path[0] && p_SdbGetFileAttributes) ?
            p_SdbGetFileAttributes((a & 1u) ? D2.pe_path : L"Z:\\no_such_w20.exe", &attrs, &acnt) : -1;
        BOOL r2 = (r1 == TRUE && attrs && p_SdbFreeFileAttributes) ? p_SdbFreeFileAttributes(attrs) : -1;
        snprintf(out, on, "sdb_fa:%d,c=%d,fr=%d", r1 != 0, acnt > 0, r2 != 0);
        break;
    }
    default: { /* ApphelpCheckShellObject + GetPermLayers + AllowPermLayer (read-only/invalid-path) */
        ULONGLONG flg = 0;
        BOOL r_sh = p_ApphelpCheckShellObject ? p_ApphelpCheckShellObject((a & 1u) ? &kSdbDbGuid : NULL, FALSE, &flg) : -1;
        WCHAR lbuf[64];
        DWORD lsz = 64;
        memset(lbuf, 0, sizeof(lbuf));
        BOOL r_gp = p_GetPermLayers ? p_GetPermLayers((b & 1u) ? L"C:\\nonexistent_w20.exe" : NULL, lbuf, &lsz, 1) : -1;
        BOOL r_al = p_AllowPermLayer ? p_AllowPermLayer((b & 2u) ? L"C:\\nonexistent_w20.exe" : NULL) : -1;
        snprintf(out, on, "sdb_lay:sh=%d,gp=%d,al=%d", r_sh != 0, r_gp != 0, r_al != 0);
        break;
    }
    }
}

static void fuzz_s100_apphelp_sdb(void)
{
    int ok = 0;
    memset(&D2, 0, sizeof(D2));

    GUARD_TRY
    D2.m_app = LoadLibraryA("apphelp.dll");
    LOAD(D2.m_app, SdbCreateDatabase);
    LOAD(D2.m_app, SdbBeginWriteListTag);
    LOAD(D2.m_app, SdbEndWriteListTag);
    LOAD(D2.m_app, SdbWriteStringTag);
    LOAD(D2.m_app, SdbWriteDWORDTag);
    LOAD(D2.m_app, SdbWriteQWORDTag);
    LOAD(D2.m_app, SdbWriteWORDTag);
    LOAD(D2.m_app, SdbWriteBYTETag);
    LOAD(D2.m_app, SdbWriteNULLTag);
    LOAD(D2.m_app, SdbWriteBinaryTag);
    LOAD(D2.m_app, SdbCloseDatabaseWrite);
    LOAD(D2.m_app, SdbOpenDatabase);
    LOAD(D2.m_app, SdbCloseDatabase);
    LOAD(D2.m_app, SdbGetFirstChild);
    LOAD(D2.m_app, SdbGetNextChild);
    LOAD(D2.m_app, SdbFindFirstTag);
    LOAD(D2.m_app, SdbFindNextTag);
    LOAD(D2.m_app, SdbFindFirstNamedTag);
    LOAD(D2.m_app, SdbGetTagFromTagID);
    LOAD(D2.m_app, SdbGetTagDataSize);
    LOAD(D2.m_app, SdbReadStringTag);
    LOAD(D2.m_app, SdbReadDWORDTag);
    LOAD(D2.m_app, SdbReadQWORDTag);
    LOAD(D2.m_app, SdbReadWORDTag);
    LOAD(D2.m_app, SdbReadBYTETag);
    LOAD(D2.m_app, SdbReadBinaryTag);
    LOAD(D2.m_app, SdbGetStringTagPtr);
    LOAD(D2.m_app, SdbGetBinaryTagData);
    LOAD(D2.m_app, SdbTagToString);
    LOAD(D2.m_app, SdbTagIDToTagRef);
    LOAD(D2.m_app, SdbTagRefToTagID);
    LOAD(D2.m_app, SdbIsNullGUID);
    LOAD(D2.m_app, SdbIsStandardDatabase);
    LOAD(D2.m_app, SdbGetDatabaseID);
    LOAD(D2.m_app, SdbGetDatabaseVersion);
    LOAD(D2.m_app, SdbGetDatabaseInformation);
    LOAD(D2.m_app, SdbFreeDatabaseInformation);
    LOAD(D2.m_app, SdbGetAppPatchDir);
    LOAD(D2.m_app, SdbStringDuplicate);
    LOAD(D2.m_app, SdbInitDatabase);
    LOAD(D2.m_app, SdbReleaseDatabase);
    LOAD(D2.m_app, SdbGetFileAttributes);
    LOAD(D2.m_app, SdbFreeFileAttributes);
    LOAD(D2.m_app, ApphelpCheckShellObject);
    LOAD(D2.m_app, GetPermLayers);
    LOAD(D2.m_app, AllowPermLayer);

    tmp_pathW(D2.sdb_path, MAX_PATH, L"sw100_main.sdb");
    if (D2.sdb_path[0] && build_temp_sdb(D2.sdb_path)) {
        if (p_SdbOpenDatabase) D2.pdb = p_SdbOpenDatabase(D2.sdb_path, 0);
        if (D2.pdb && p_SdbFindFirstTag) D2.ti_db = p_SdbFindFirstTag(D2.pdb, 0, SDB_TAG_DATABASE);
        if (p_SdbInitDatabase) D2.hsdb = p_SdbInitDatabase(0x00020000u /* SDB_DATABASE_MAIN_SHIM */, NULL);
    }
    tmp_pathW(D2.pe_path, MAX_PATH, L"sw100_sdb_pe.exe");
    if (D2.pe_path[0]) copy_self_peW(D2.pe_path);
    GUARD_END

    ok = (D2.m_app != NULL);
    run_domain("s100_apphelp_sdb", 0xA0020202ULL, 10, ok, "nodll", d2_step);

    GUARD_TRY
    if (D2.hsdb && p_SdbReleaseDatabase) p_SdbReleaseDatabase(D2.hsdb);
    if (D2.pdb && p_SdbCloseDatabase) p_SdbCloseDatabase(D2.pdb);
    if (D2.sdb_path[0]) DeleteFileW(D2.sdb_path);
    if (D2.pe_path[0]) DeleteFileW(D2.pe_path);
    GUARD_END
}

/* =========================================================================
 * Domain 3: fuzz.s100_advpack_hlink_iert (200 steps)
 *   advpack.dll (26 headless), hlink.dll (17, NO HlinkNavigate*), iertutil.dll.
 * ========================================================================= */

/* advpack.dll (26 headless exports) */
static HRESULT (WINAPI *p_OpenINFEngineA)(LPCSTR, LPCSTR, DWORD, void **, void *);
static HRESULT (WINAPI *p_OpenINFEngineW)(LPCWSTR, LPCWSTR, DWORD, void **, void *);
static HRESULT (WINAPI *p_CloseINFEngine)(void *);
static HRESULT (WINAPI *p_TranslateInfStringA)(LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPSTR, DWORD, DWORD *, void *);
static HRESULT (WINAPI *p_TranslateInfStringW)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, DWORD, DWORD *, void *);
static HRESULT (WINAPI *p_TranslateInfStringExA)(void *, LPCSTR, LPCSTR, LPCSTR, LPSTR, DWORD, DWORD *, void *);
static HRESULT (WINAPI *p_TranslateInfStringExW)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, DWORD, DWORD *, void *);
static HRESULT (WINAPI *p_GetVersionFromFileA)(LPSTR, DWORD *, DWORD *, BOOL);
static HRESULT (WINAPI *p_GetVersionFromFileW)(LPWSTR, DWORD *, DWORD *, BOOL);
static HRESULT (WINAPI *p_GetVersionFromFileExA)(LPSTR, DWORD *, DWORD *, BOOL);
static HRESULT (WINAPI *p_GetVersionFromFileExW)(LPWSTR, DWORD *, DWORD *, BOOL);
static BOOL    (WINAPI *p_IsNTAdmin)(DWORD, DWORD *);
static DWORD   (WINAPI *p_NeedRebootInit)(void);
static BOOL    (WINAPI *p_NeedReboot)(DWORD);
static HRESULT (WINAPI *p_AddDelBackupEntryA)(LPCSTR, LPCSTR, LPCSTR, DWORD);
static HRESULT (WINAPI *p_AddDelBackupEntryW)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
static HRESULT (WINAPI *p_FileSaveMarkNotExistA)(LPSTR, LPSTR, LPSTR);
static HRESULT (WINAPI *p_FileSaveMarkNotExistW)(LPWSTR, LPWSTR, LPWSTR);
static HRESULT (WINAPI *p_FileSaveRestoreA)(HWND, LPSTR, LPSTR, LPSTR, DWORD);
static HRESULT (WINAPI *p_FileSaveRestoreW)(HWND, LPWSTR, LPWSTR, LPWSTR, DWORD);
static HRESULT (WINAPI *p_DelNodeA)(LPCSTR, DWORD);
static HRESULT (WINAPI *p_DelNodeW)(LPCWSTR, DWORD);
static HRESULT (WINAPI *p_ExtractFilesA)(LPCSTR, LPCSTR, DWORD, LPCSTR, void *, DWORD);
static HRESULT (WINAPI *p_ExtractFilesW)(LPCWSTR, LPCWSTR, DWORD, LPCWSTR, void *, DWORD);
static HRESULT (WINAPI *p_SetPerUserSecValuesA)(void *);
static HRESULT (WINAPI *p_SetPerUserSecValuesW)(void *);

/* hlink.dll (17 safe exports, ZERO HlinkNavigate*) */
static const GUID kIID_IUnknown =
    { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IHlink =
    { 0x79eac9c3, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } };
static const GUID kIID_IHlinkBrowseContext =
    { 0x79eac9c7, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } };

static HRESULT (WINAPI *p_HlinkCreateFromString)(LPCWSTR, LPCWSTR, LPCWSTR, void *, DWORD, IUnknown *, REFIID, void **);
static HRESULT (WINAPI *p_HlinkCreateFromMoniker)(IMoniker *, LPCWSTR, LPCWSTR, void *, DWORD, IUnknown *, REFIID, void **);
static HRESULT (WINAPI *p_HlinkCreateBrowseContext)(IUnknown *, REFIID, void **);
static HRESULT (WINAPI *p_HlinkClone)(void *, REFIID, void *, DWORD, void **);
static HRESULT (WINAPI *p_HlinkParseDisplayName)(IBindCtx *, LPCWSTR, BOOL, ULONG *, IMoniker **);
static HRESULT (WINAPI *p_HlinkTranslateURL)(LPCWSTR, DWORD, LPWSTR *);
static HRESULT (WINAPI *p_HlinkIsShortcut)(LPCWSTR);
static HRESULT (WINAPI *p_HlinkGetValueFromParams)(LPCWSTR, LPCWSTR, LPWSTR *);
static HRESULT (WINAPI *p_HlinkGetSpecialReference)(ULONG, LPWSTR *);
static HRESULT (WINAPI *p_HlinkSetSpecialReference)(ULONG, LPCWSTR);
static HRESULT (WINAPI *p_HlinkCreateExtensionServices)(LPCWSTR, HWND, LPCWSTR, LPCWSTR, IUnknown *, REFIID, void **);
static HRESULT (WINAPI *p_HlinkResolveStringForData)(LPCWSTR, DWORD, IBindCtx *, ULONG, void *, void *, IMoniker *);
static HRESULT (WINAPI *p_HlinkResolveMonikerForData)(IMoniker *, DWORD, IBindCtx *, ULONG, void *, void *, IMoniker *);
static HRESULT (WINAPI *p_HlinkQueryCreateFromData)(IDataObject *);
static HRESULT (WINAPI *p_HlinkCreateShortcutFromString)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR *, DWORD);
static HRESULT (WINAPI *p_HlinkResolveShortcutToString)(LPCWSTR, LPWSTR *, LPWSTR *);
static HRESULT (WINAPI *p_OleSaveToStreamEx)(IUnknown *, IStream *, BOOL);

/* iertutil.dll (documented/verified calls + internal export surface) */
static HRESULT (WINAPI *p_CreateUri)(LPCWSTR, DWORD, DWORD_PTR, void **);
static HRESULT (WINAPI *p_CreateUriWithFragment)(LPCWSTR, LPCWSTR, DWORD, DWORD_PTR, void **);
static HRESULT (WINAPI *p_CreateUriFromMultiByteString)(LPCSTR, DWORD, DWORD, DWORD, DWORD_PTR, void **);
static HRESULT (WINAPI *p_CreateIUriBuilder)(void *, DWORD, DWORD_PTR, void **);
static HRESULT (WINAPI *p_PrivateCoInternetParseIUri)(void *, DWORD, DWORD, LPWSTR, DWORD, DWORD *, DWORD_PTR);
static HRESULT (WINAPI *p_PrivateCoInternetCombineIUri)(void *, void *, DWORD, void **, DWORD_PTR);
static BOOL    (WINAPI *p_IsDWORDProperty)(DWORD);
static BOOL    (WINAPI *p_IsStringProperty)(DWORD);
static BOOL    (WINAPI *p_FastMimeGetIsMimeFilterEnabled)(void);

static struct {
    HMODULE m_adv, m_hl, m_iert;
    int com_inited;
    WCHAR inf_w[MAX_PATH];
    char  inf_a[MAX_PATH];
    WCHAR bak_dir_w[MAX_PATH];
    char  bak_dir_a[MAX_PATH];
    WCHAR url_dir_w[MAX_PATH];
    uint32_t iert_exp_mask;
} D3;

static void d3_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t on)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* advpack: OpenINFEngineA/W + TranslateInfStringExA/W + TranslateInfStringA/W + CloseINFEngine */
        void *hinf = NULL;
        HRESULT h_op = E_NOTIMPL, h_ex = E_NOTIMPL, h_tr = E_NOTIMPL, h_cl = E_NOTIMPL;
        DWORD req1 = 0, req2 = 0;
        uint32_t fnv = 0;
        cbt_arm();
        if ((a & 1u) == 0) {
            WCHAR b1[64], b2[64];
            memset(b1, 0, sizeof(b1)); memset(b2, 0, sizeof(b2));
            if (p_OpenINFEngineW && D3.inf_w[0]) h_op = p_OpenINFEngineW(D3.inf_w, L"DefaultInstall", 0, &hinf, NULL);
            if (SUCCEEDED(h_op) && hinf && p_TranslateInfStringExW)
                h_ex = p_TranslateInfStringExW(hinf, D3.inf_w, L"Strings", L"Greeting", b1, 64, &req1, NULL);
            if (hinf && p_CloseINFEngine) h_cl = p_CloseINFEngine(hinf);
            if (p_TranslateInfStringW && D3.inf_w[0])
                h_tr = p_TranslateInfStringW(D3.inf_w, L"DefaultInstall", L"Strings", L"Greeting", b2, 64, &req2, NULL);
            fnv = afnv(b2, wcslen(b2) * sizeof(WCHAR));
        } else {
            char b1[64], b2[64];
            memset(b1, 0, sizeof(b1)); memset(b2, 0, sizeof(b2));
            if (p_OpenINFEngineA && D3.inf_a[0]) h_op = p_OpenINFEngineA(D3.inf_a, "DefaultInstall", 0, &hinf, NULL);
            if (SUCCEEDED(h_op) && hinf && p_TranslateInfStringExA)
                h_ex = p_TranslateInfStringExA(hinf, D3.inf_a, "Strings", "Greeting", b1, 64, &req1, NULL);
            if (hinf && p_CloseINFEngine) h_cl = p_CloseINFEngine(hinf);
            if (p_TranslateInfStringA && D3.inf_a[0])
                h_tr = p_TranslateInfStringA(D3.inf_a, "DefaultInstall", "Strings", "Greeting", b2, 64, &req2, NULL);
            fnv = afnv(b2, strlen(b2));
        }
        cbt_disarm();
        snprintf(out, on, "adv_inf:w=%u,%08lX,%08lX,%08lX,%08lX,%08X", a & 1u, H(h_op), H(h_ex), H(h_tr), H(h_cl), fnv);
        break;
    }
    case 1: { /* advpack: GetVersionFromFile(Ex)A/W + IsNTAdmin + NeedRebootInit + NeedReboot */
        DWORD ms = 0, ls = 0, ms2 = 0, ls2 = 0;
        HRESULT h1 = E_NOTIMPL, h2 = E_NOTIMPL;
        if ((a & 1u) == 0) {
            WCHAR fn[MAX_PATH];
            wcscpy(fn, L"kernel32.dll");
            if (p_GetVersionFromFileW) h1 = p_GetVersionFromFileW(fn, &ms, &ls, TRUE);
            if (p_GetVersionFromFileExW) h2 = p_GetVersionFromFileExW(fn, &ms2, &ls2, TRUE);
        } else {
            char fn[MAX_PATH];
            strcpy(fn, "kernel32.dll");
            if (p_GetVersionFromFileA) h1 = p_GetVersionFromFileA(fn, &ms, &ls, TRUE);
            if (p_GetVersionFromFileExA) h2 = p_GetVersionFromFileExA(fn, &ms2, &ls2, TRUE);
        }
        BOOL adm = p_IsNTAdmin ? p_IsNTAdmin(0, NULL) : -1;
        DWORD rbc = p_NeedRebootInit ? p_NeedRebootInit() : 0;
        BOOL nr = p_NeedReboot ? p_NeedReboot(rbc) : -1;
        snprintf(out, on, "adv_ver:%08lX,%08lX,nz=%d,adm=%d,nr=%d", H(h1), H(h2), (ms != 0 || ls != 0), adm >= 0, nr != 0);
        break;
    }
    case 2: { /* advpack: AddDelBackupEntryA/W, FileSaveMarkNotExistA/W, FileSaveRestoreA/W, DelNodeA/W (temp subdir only!) */
        HRESULT h_bk = E_NOTIMPL, h_mk = E_NOTIMPL, h_sr = E_NOTIMPL, h_dn = E_NOTIMPL;
        cbt_arm();
        if ((a & 1u) == 0 && D3.bak_dir_w[0]) {
            WCHAR sub[MAX_PATH], f[MAX_PATH];
            tmp_pathW(sub, MAX_PATH, L"sw100_del_w");
            CreateDirectoryW(sub, NULL);
            _snwprintf(f, MAX_PATH, L"%ls\\x.txt", sub); f[MAX_PATH - 1] = 0;
            write_temp_fileW(f, "hi", 2);
            if (p_AddDelBackupEntryW) h_bk = p_AddDelBackupEntryW(NULL, D3.bak_dir_w, L"w20b", 0);
            if (p_FileSaveMarkNotExistW) h_mk = p_FileSaveMarkNotExistW(NULL, D3.bak_dir_w, L"w20b");
            if (p_FileSaveRestoreW) h_sr = p_FileSaveRestoreW(NULL, NULL, D3.bak_dir_w, L"w20b", 0);
            if (p_DelNodeW) h_dn = p_DelNodeW(sub, 0);
        } else if (D3.bak_dir_a[0]) {
            char sub[MAX_PATH];
            tmp_pathA(sub, MAX_PATH, "sw100_del_a");
            CreateDirectoryA(sub, NULL);
            if (p_AddDelBackupEntryA) h_bk = p_AddDelBackupEntryA(NULL, D3.bak_dir_a, "w20b", 0);
            if (p_FileSaveMarkNotExistA) h_mk = p_FileSaveMarkNotExistA(NULL, D3.bak_dir_a, "w20b");
            if (p_FileSaveRestoreA) h_sr = p_FileSaveRestoreA(NULL, NULL, D3.bak_dir_a, "w20b", 0);
            if (p_DelNodeA) h_dn = p_DelNodeA(sub, 0);
        }
        cbt_disarm();
        snprintf(out, on, "adv_fs:%08lX,%08lX,%08lX,%08lX", H(h_bk), H(h_mk), H(h_sr), H(h_dn));
        break;
    }
    case 3: { /* advpack: ExtractFilesA/W (missing CAB) + SetPerUserSecValuesA/W (NULL) */
        cbt_arm();
        HRESULT h1 = p_ExtractFilesA ? p_ExtractFilesA("C:\\no_such_w20.cab", D3.bak_dir_a, 0, NULL, NULL, 0) : E_NOTIMPL;
        HRESULT h2 = p_ExtractFilesW ? p_ExtractFilesW(L"C:\\no_such_w20.cab", D3.bak_dir_w, 0, NULL, NULL, 0) : E_NOTIMPL;
        HRESULT h3 = p_SetPerUserSecValuesA ? p_SetPerUserSecValuesA(NULL) : E_NOTIMPL;
        HRESULT h4 = p_SetPerUserSecValuesW ? p_SetPerUserSecValuesW(NULL) : E_NOTIMPL;
        cbt_disarm();
        snprintf(out, on, "adv_ex:%08lX,%08lX,%08lX,%08lX", H(h1), H(h2), H(h3), H(h4));
        break;
    }
    case 4: { /* hlink: HlinkCreateFromString, HlinkClone, HlinkCreateBrowseContext, HlinkCreateFromMoniker */
        void *hl = NULL, *hl2 = NULL, *bc = NULL, *hlm = NULL;
        HRESULT h_s = E_NOTIMPL, h_cl = E_NOTIMPL, h_bc = E_NOTIMPL, h_m = E_NOTIMPL;
        if (p_HlinkCreateFromString) {
            h_s = p_HlinkCreateFromString(L"https://example.invalid/w20", L"sec1", L"Wave20", NULL, 0, NULL, &kIID_IHlink, &hl);
            if (SUCCEEDED(h_s) && hl) {
                if (p_HlinkClone) {
                    h_cl = p_HlinkClone(hl, &kIID_IHlink, NULL, 0, &hl2);
                    if (SUCCEEDED(h_cl) && hl2) IUnknown_Release((IUnknown *)hl2);
                }
                IUnknown_Release((IUnknown *)hl);
            }
        }
        if (p_HlinkCreateBrowseContext) {
            h_bc = p_HlinkCreateBrowseContext(NULL, &kIID_IHlinkBrowseContext, &bc);
            if (SUCCEEDED(h_bc) && bc) IUnknown_Release((IUnknown *)bc);
        }
        if (p_HlinkCreateFromMoniker) {
            h_m = p_HlinkCreateFromMoniker(NULL, L"loc", L"name", NULL, 0, NULL, &kIID_IHlink, &hlm);
            if (SUCCEEDED(h_m) && hlm) IUnknown_Release((IUnknown *)hlm);
        }
        snprintf(out, on, "hl_cr:%08lX,%08lX,%08lX,%08lX", H(h_s), H(h_cl), H(h_bc), H(h_m));
        break;
    }
    case 5: { /* hlink: ParseDisplayName, TranslateURL, IsShortcut, GetValueFromParams, SpecialReference */
        IBindCtx *bctx = NULL;
        IMoniker *mk = NULL;
        ULONG eaten = 0;
        HRESULT h_pd = E_NOTIMPL, h_tu = E_NOTIMPL, h_is = E_NOTIMPL, h_gv = E_NOTIMPL, h_gs = E_NOTIMPL, h_ss = E_NOTIMPL;
        if (p_CreateBindCtx && SUCCEEDED(p_CreateBindCtx(0, &bctx)) && bctx) {
            if (p_HlinkParseDisplayName) {
                h_pd = p_HlinkParseDisplayName(bctx, L"https://example.invalid/path", FALSE, &eaten, &mk);
                if (SUCCEEDED(h_pd) && mk) IMoniker_Release(mk);
            }
            IBindCtx_Release(bctx);
        }
        LPWSTR tr = NULL, pv = NULL, sr = NULL;
        if (p_HlinkTranslateURL) {
            h_tu = p_HlinkTranslateURL(L"www.example.invalid", 1 /* HLUTURL_DEFAULT */, &tr);
            if (tr && p_CoTaskMemFree) p_CoTaskMemFree(tr);
        }
        if (p_HlinkIsShortcut) h_is = p_HlinkIsShortcut((a & 1u) ? L"test.url" : L"test.txt");
        if (p_HlinkGetValueFromParams) {
            h_gv = p_HlinkGetValueFromParams(L"foo=bar&baz=42", (b & 1u) ? L"baz" : L"missing", &pv);
            if (pv && p_CoTaskMemFree) p_CoTaskMemFree(pv);
        }
        if (p_HlinkGetSpecialReference) {
            h_gs = p_HlinkGetSpecialReference(999u /* invalid ref */, &sr);
            if (sr && p_CoTaskMemFree) p_CoTaskMemFree(sr);
        }
        if (p_HlinkSetSpecialReference) h_ss = p_HlinkSetSpecialReference(999u /* invalid ref */, L"");
        snprintf(out, on, "hl_ut:%08lX,ea=%lu,%08lX,%08lX,%08lX,%08lX,%08lX",
                 H(h_pd), H(eaten), H(h_tu), H(h_is), H(h_gv), H(h_gs), H(h_ss));
        break;
    }
    case 6: { /* hlink: ExtensionServices, ResolveString/MonikerForData, QueryCreateFromData, Shortcut round-trip, OleSaveToStreamEx */
        void *es = NULL;
        HRESULT h_es = p_HlinkCreateExtensionServices ?
            p_HlinkCreateExtensionServices(L"X-W20: 1", NULL, NULL, NULL, NULL, &kIID_IUnknown, &es) : E_NOTIMPL;
        if (SUCCEEDED(h_es) && es) IUnknown_Release((IUnknown *)es);
        HRESULT h_rs = p_HlinkResolveStringForData ? p_HlinkResolveStringForData(NULL, 0, NULL, 0, NULL, NULL, NULL) : E_NOTIMPL;
        HRESULT h_rm = p_HlinkResolveMonikerForData ? p_HlinkResolveMonikerForData(NULL, 0, NULL, 0, NULL, NULL, NULL) : E_NOTIMPL;
        HRESULT h_qc = p_HlinkQueryCreateFromData ? p_HlinkQueryCreateFromData(NULL) : E_NOTIMPL;
        HRESULT h_cs = E_NOTIMPL, h_rs2 = E_NOTIMPL, h_os = E_NOTIMPL;
        if (D3.url_dir_w[0] && p_HlinkCreateShortcutFromString) {
            LPWSTR sc = NULL, tgt = NULL, loc = NULL;
            h_cs = p_HlinkCreateShortcutFromString(0, L"https://example.invalid/sc", L"top", D3.url_dir_w, L"w20sc", &sc, 0);
            if (SUCCEEDED(h_cs) && sc) {
                if (p_HlinkResolveShortcutToString) {
                    h_rs2 = p_HlinkResolveShortcutToString(sc, &tgt, &loc);
                    if (tgt && p_CoTaskMemFree) p_CoTaskMemFree(tgt);
                    if (loc && p_CoTaskMemFree) p_CoTaskMemFree(loc);
                }
                DeleteFileW(sc);
                if (p_CoTaskMemFree) p_CoTaskMemFree(sc);
            }
        }
        IStream *stm = NULL;
        if (p_OleSaveToStreamEx && p_CreateStreamOnHGlobal && SUCCEEDED(p_CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm) {
            h_os = p_OleSaveToStreamEx(NULL, stm, FALSE);
            IStream_Release(stm);
        }
        snprintf(out, on, "hl_ex:%08lX,%08lX,%08lX,%08lX,%08lX,%08lX,%08lX",
                 H(h_es), H(h_rs), H(h_rm), H(h_qc), H(h_cs), H(h_rs2), H(h_os));
        break;
    }
    case 7: { /* iertutil: CreateUri + CreateUriWithFragment + CreateUriFromMultiByteString + CreateIUriBuilder */
        void *u1 = NULL, *u2 = NULL, *u3 = NULL, *ub = NULL;
        HRESULT h1 = p_CreateUri ? p_CreateUri((a & 1u) ? L"https://example.invalid:8443/a/b?k=v" : L"", 0, 0, &u1) : E_NOTIMPL;
        HRESULT h2 = p_CreateUriWithFragment ? p_CreateUriWithFragment(L"https://example.invalid/a", L"#frag", 0, 0, &u2) : E_NOTIMPL;
        HRESULT h3 = p_CreateUriFromMultiByteString ?
            p_CreateUriFromMultiByteString("http://example.invalid/mb", 0, CP_UTF8, 0, 0, &u3) : E_NOTIMPL;
        HRESULT h4 = (SUCCEEDED(h1) && u1 && p_CreateIUriBuilder) ? p_CreateIUriBuilder(u1, 0, 0, &ub) : E_NOTIMPL;
        if (ub) IUnknown_Release((IUnknown *)ub);
        if (u3) IUnknown_Release((IUnknown *)u3);
        if (u2) IUnknown_Release((IUnknown *)u2);
        if (u1) IUnknown_Release((IUnknown *)u1);
        snprintf(out, on, "iert_u:%08lX,%08lX,%08lX,%08lX", H(h1), H(h2), H(h3), H(h4));
        break;
    }
    case 8: { /* iertutil: PrivateCoInternetParseIUri + PrivateCoInternetCombineIUri */
        void *base = NULL, *rel = NULL, *comb = NULL;
        HRESULT h_p = E_NOTIMPL, h_c = E_NOTIMPL;
        WCHAR pbuf[128];
        DWORD pcch = 0;
        memset(pbuf, 0, sizeof(pbuf));
        if (p_CreateUri) {
            if (SUCCEEDED(p_CreateUri(L"https://example.invalid/dir/page.html", 0, 0, &base)) && base) {
                if (p_PrivateCoInternetParseIUri)
                    h_p = p_PrivateCoInternetParseIUri(base, 1 /* PARSE_CANONICALIZE */, 0, pbuf, 128, &pcch, 0);
                if (SUCCEEDED(p_CreateUri(L"../other.html", 0x00000001u /* Uri_CREATE_ALLOW_RELATIVE */, 0, &rel)) && rel) {
                    if (p_PrivateCoInternetCombineIUri) {
                        h_c = p_PrivateCoInternetCombineIUri(base, rel, 0, &comb, 0);
                        if (SUCCEEDED(h_c) && comb) IUnknown_Release((IUnknown *)comb);
                    }
                    IUnknown_Release((IUnknown *)rel);
                }
                IUnknown_Release((IUnknown *)base);
            }
        }
        snprintf(out, on, "iert_pc:%08lX,n=%lu,%08X,%08lX",
                 H(h_p), H(pcch), afnv(pbuf, wcslen(pbuf) * sizeof(WCHAR)), H(h_c));
        break;
    }
    default: { /* iertutil: IsDWORDProperty, IsStringProperty, FastMimeGetIsMimeFilterEnabled + internal export presence */
        DWORD prop = a % 24u;
        int is_dw = p_IsDWORDProperty ? (p_IsDWORDProperty(prop) != 0) : -1;
        int is_st = p_IsStringProperty ? (p_IsStringProperty(prop) != 0) : -1;
        int fm = p_FastMimeGetIsMimeFilterEnabled ? (p_FastMimeGetIsMimeFilterEnabled() != 0) : -1;
        snprintf(out, on, "iert_pr:p=%lu,dw=%d,st=%d,fm=%d,m=%04X",
                 H(prop), is_dw, is_st, fm, (unsigned)D3.iert_exp_mask);
        break;
    }
    }
}

static void fuzz_s100_advpack_hlink_iert(void)
{
    int ok = 0;
    memset(&D3, 0, sizeof(D3));

    GUARD_TRY
    if (p_CoInitializeEx) {
        HRESULT hci = p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        if (SUCCEEDED(hci)) D3.com_inited = 1;
    }
    D3.m_adv  = LoadLibraryA("advpack.dll");
    D3.m_hl   = LoadLibraryA("hlink.dll");
    D3.m_iert = LoadLibraryA("iertutil.dll");

    LOAD(D3.m_adv, OpenINFEngineA);
    LOAD(D3.m_adv, OpenINFEngineW);
    LOAD(D3.m_adv, CloseINFEngine);
    LOAD(D3.m_adv, TranslateInfStringA);
    LOAD(D3.m_adv, TranslateInfStringW);
    LOAD(D3.m_adv, TranslateInfStringExA);
    LOAD(D3.m_adv, TranslateInfStringExW);
    LOAD(D3.m_adv, GetVersionFromFileA);
    LOAD(D3.m_adv, GetVersionFromFileW);
    LOAD(D3.m_adv, GetVersionFromFileExA);
    LOAD(D3.m_adv, GetVersionFromFileExW);
    LOAD(D3.m_adv, IsNTAdmin);
    LOAD(D3.m_adv, NeedRebootInit);
    LOAD(D3.m_adv, NeedReboot);
    LOAD(D3.m_adv, AddDelBackupEntryA);
    LOAD(D3.m_adv, AddDelBackupEntryW);
    LOAD(D3.m_adv, FileSaveMarkNotExistA);
    LOAD(D3.m_adv, FileSaveMarkNotExistW);
    LOAD(D3.m_adv, FileSaveRestoreA);
    LOAD(D3.m_adv, FileSaveRestoreW);
    LOAD(D3.m_adv, DelNodeA);
    LOAD(D3.m_adv, DelNodeW);
    LOAD(D3.m_adv, ExtractFilesA);
    LOAD(D3.m_adv, ExtractFilesW);
    LOAD(D3.m_adv, SetPerUserSecValuesA);
    LOAD(D3.m_adv, SetPerUserSecValuesW);

    LOAD(D3.m_hl, HlinkCreateFromString);
    LOAD(D3.m_hl, HlinkCreateFromMoniker);
    LOAD(D3.m_hl, HlinkCreateBrowseContext);
    LOAD(D3.m_hl, HlinkClone);
    LOAD(D3.m_hl, HlinkParseDisplayName);
    LOAD(D3.m_hl, HlinkTranslateURL);
    LOAD(D3.m_hl, HlinkIsShortcut);
    LOAD(D3.m_hl, HlinkGetValueFromParams);
    LOAD(D3.m_hl, HlinkGetSpecialReference);
    LOAD(D3.m_hl, HlinkSetSpecialReference);
    LOAD(D3.m_hl, HlinkCreateExtensionServices);
    LOAD(D3.m_hl, HlinkResolveStringForData);
    LOAD(D3.m_hl, HlinkResolveMonikerForData);
    LOAD(D3.m_hl, HlinkQueryCreateFromData);
    LOAD(D3.m_hl, HlinkCreateShortcutFromString);
    LOAD(D3.m_hl, HlinkResolveShortcutToString);
    LOAD(D3.m_hl, OleSaveToStreamEx);

    LOAD(D3.m_iert, CreateUri);
    LOAD(D3.m_iert, CreateUriWithFragment);
    LOAD(D3.m_iert, CreateUriFromMultiByteString);
    LOAD(D3.m_iert, CreateIUriBuilder);
    LOAD(D3.m_iert, PrivateCoInternetParseIUri);
    LOAD(D3.m_iert, PrivateCoInternetCombineIUri);
    LOAD(D3.m_iert, IsDWORDProperty);
    LOAD(D3.m_iert, IsStringProperty);
    LOAD(D3.m_iert, FastMimeGetIsMimeFilterEnabled);
    if (D3.m_iert) {
        static const char *const exps[] = {
            "CreateUriPriv", "PrivateCoInternetCanonicalizeIUri", "GetPortFromUrlScheme",
            "GetPropertyName", "GetPropertyFromName", "IsDriveAndNotIPv6",
            "FastMimeLookupKnownType", "FastMimeGetFileExtension", "IntlPercentEncodeNormalize",
            "CreateStringHashN", "UriFromHostAndScheme"
        };
        for (uint32_t i = 0; i < 11u; i++)
            if (GetProcAddress(D3.m_iert, exps[i])) D3.iert_exp_mask |= (1u << i);
    }

    tmp_pathW(D3.inf_w, MAX_PATH, L"sw100_test.inf");
    tmp_pathA(D3.inf_a, MAX_PATH, "sw100_test.inf");
    if (D3.inf_w[0]) {
        const char *inf = "[Version]\r\nSignature=\"$CHICAGO$\"\r\n[DefaultInstall]\r\n[Strings]\r\nGreeting=\"HelloW20\"\r\n";
        write_temp_fileW(D3.inf_w, inf, (DWORD)strlen(inf));
    }
    tmp_pathW(D3.bak_dir_w, MAX_PATH, L"sw100_bak");
    tmp_pathA(D3.bak_dir_a, MAX_PATH, "sw100_bak");
    if (D3.bak_dir_w[0]) CreateDirectoryW(D3.bak_dir_w, NULL);
    tmp_pathW(D3.url_dir_w, MAX_PATH, L"sw100_url");
    if (D3.url_dir_w[0]) CreateDirectoryW(D3.url_dir_w, NULL);
    GUARD_END

    ok = (D3.m_adv || D3.m_hl || D3.m_iert);
    run_domain("s100_advpack_hlink_iert", 0xA0030303ULL, 10, ok, "nodll", d3_step);

    GUARD_TRY
    if (D3.inf_w[0]) DeleteFileW(D3.inf_w);
    if (D3.bak_dir_w[0]) RemoveDirectoryW(D3.bak_dir_w);
    if (D3.url_dir_w[0]) RemoveDirectoryW(D3.url_dir_w);
    if (D3.com_inited && p_CoUninitialize) p_CoUninitialize();
    GUARD_END
}

/* =========================================================================
 * Domain 4: fuzz.s100_powrprof_cfgmgr (200 steps)
 *   powrprof.dll (36 read-only, ZERO sleep/write), cfgmgr32.dll (31 read-only).
 * ========================================================================= */

static BOOLEAN (WINAPI *p_GetPwrCapabilities)(PSYSTEM_POWER_CAPABILITIES);
static BOOLEAN (WINAPI *p_IsPwrSuspendAllowed)(void);
static BOOLEAN (WINAPI *p_IsPwrHibernateAllowed)(void);
static BOOLEAN (WINAPI *p_IsPwrShutdownAllowed)(void);
static BOOLEAN (WINAPI *p_CanUserWritePwrScheme)(void);
static BOOLEAN (WINAPI *p_GetPwrDiskSpindownRange)(PUINT, PUINT);
static BOOLEAN (WINAPI *p_GetActivePwrScheme)(PUINT);
static BOOLEAN (WINAPI *p_GetCurrentPowerPolicies)(PGLOBAL_POWER_POLICY, PPOWER_POLICY);
static BOOLEAN (WINAPI *p_ReadGlobalPwrPolicy)(PGLOBAL_POWER_POLICY);
static BOOLEAN (WINAPI *p_ReadPwrScheme)(UINT, PPOWER_POLICY);
typedef BOOLEAN (CALLBACK *sw100_pwr_enum_fn)(UINT, DWORD, LPWSTR, DWORD, LPWSTR, PPOWER_POLICY, LPARAM);
typedef struct sw100_dnsp_ {
    ULONG (CALLBACK *Callback)(void *, ULONG, void *);
    void *Context;
} sw100_dnsp;

static BOOLEAN (WINAPI *p_EnumPwrSchemes)(sw100_pwr_enum_fn, LPARAM);
static DWORD   (WINAPI *p_PowerGetActiveScheme)(HKEY, GUID **);
static int     (WINAPI *p_PowerDeterminePlatformRole)(void);
static int     (WINAPI *p_PowerDeterminePlatformRoleEx)(ULONG);
static DWORD   (WINAPI *p_PowerEnumerate)(HKEY, const GUID *, const GUID *, DWORD, ULONG, UCHAR *, DWORD *);
static DWORD   (WINAPI *p_PowerReadFriendlyName)(HKEY, const GUID *, const GUID *, const GUID *, UCHAR *, DWORD *);
static DWORD   (WINAPI *p_PowerReadDescription)(HKEY, const GUID *, const GUID *, const GUID *, UCHAR *, DWORD *);
static DWORD   (WINAPI *p_PowerReadACValue)(HKEY, const GUID *, const GUID *, const GUID *, LPDWORD, LPBYTE, LPDWORD);
static DWORD   (WINAPI *p_PowerReadDCValue)(HKEY, const GUID *, const GUID *, const GUID *, LPDWORD, LPBYTE, LPDWORD);
static DWORD   (WINAPI *p_PowerReadACValueIndex)(HKEY, const GUID *, const GUID *, const GUID *, LPDWORD);
static DWORD   (WINAPI *p_PowerReadDCValueIndex)(HKEY, const GUID *, const GUID *, const GUID *, LPDWORD);
static DWORD   (WINAPI *p_PowerReadACDefaultIndex)(HKEY, const GUID *, const GUID *, const GUID *, LPDWORD);
static DWORD   (WINAPI *p_PowerReadDCDefaultIndex)(HKEY, const GUID *, const GUID *, const GUID *, LPDWORD);
static DWORD   (WINAPI *p_PowerReadValueMin)(HKEY, const GUID *, const GUID *, LPDWORD);
static DWORD   (WINAPI *p_PowerReadValueMax)(HKEY, const GUID *, const GUID *, LPDWORD);
static DWORD   (WINAPI *p_PowerReadValueIncrement)(HKEY, const GUID *, const GUID *, LPDWORD);
static DWORD   (WINAPI *p_PowerReadValueUnitsSpecifier)(HKEY, const GUID *, const GUID *, UCHAR *, LPDWORD);
static DWORD   (WINAPI *p_PowerSettingAccessCheck)(DWORD, const GUID *);
static DWORD   (WINAPI *p_PowerSettingAccessCheckEx)(DWORD, const GUID *, REGSAM);
static DWORD   (WINAPI *p_PowerRegisterSuspendResumeNotification)(DWORD, HANDLE, HANDLE *);
static DWORD   (WINAPI *p_PowerUnregisterSuspendResumeNotification)(HANDLE);
static HRESULT (WINAPI *p_PowerRegisterForEffectivePowerModeNotifications)(ULONG, void (CALLBACK *)(DWORD, void *), void *, void **);
static HRESULT (WINAPI *p_PowerUnregisterFromEffectivePowerModeNotifications)(void *);
static BOOLEAN (WINAPI *p_DevicePowerOpen)(ULONG);
static BOOLEAN (WINAPI *p_DevicePowerEnumDevices)(ULONG, ULONG, ULONG, PBYTE, PULONG);
static BOOLEAN (WINAPI *p_DevicePowerClose)(void);

/* cfgmgr32.dll (31 read-only exports) */
static DWORD    (WINAPI *p_CM_MapCrToWin32Err)(CONFIGRET, DWORD);
static DWORD    (WINAPI *p_CM_MapCrToSpErr)(CONFIGRET, DWORD);
static CONFIGRET (WINAPI *p_CM_Locate_DevNodeA)(PDEVINST, DEVINSTID_A, ULONG);
static CONFIGRET (WINAPI *p_CM_Locate_DevNodeW)(PDEVINST, DEVINSTID_W, ULONG);
static CONFIGRET (WINAPI *p_CM_Get_Device_ID_List_SizeA)(PULONG, PCSTR, ULONG);
static CONFIGRET (WINAPI *p_CM_Get_Device_ID_List_SizeW)(PULONG, PCWSTR, ULONG);
static CONFIGRET (WINAPI *p_CM_Get_Device_ID_ListA)(PCSTR, PZZSTR, ULONG, ULONG);
static CONFIGRET (WINAPI *p_CM_Get_Device_ID_ListW)(PCWSTR, PZZWSTR, ULONG, ULONG);
static CONFIGRET (WINAPI *p_CM_Get_Device_IDA)(DEVINST, PSTR, ULONG, ULONG);
static CONFIGRET (WINAPI *p_CM_Get_Device_IDW)(DEVINST, PWSTR, ULONG, ULONG);
static CONFIGRET (WINAPI *p_CM_Get_Device_ID_Size)(PULONG, DEVINST, ULONG);
static CONFIGRET (WINAPI *p_CM_Get_Parent)(PDEVINST, DEVINST, ULONG);
static CONFIGRET (WINAPI *p_CM_Get_Child)(PDEVINST, DEVINST, ULONG);
static CONFIGRET (WINAPI *p_CM_Get_Sibling)(PDEVINST, DEVINST, ULONG);
static CONFIGRET (WINAPI *p_CM_Get_DevNode_Status)(PULONG, PULONG, DEVINST, ULONG);
static CONFIGRET (WINAPI *p_CM_Get_DevNode_PropertyW)(DEVINST, const DEVPROPKEY *, DEVPROPTYPE *, PBYTE, PULONG, ULONG);
static CONFIGRET (WINAPI *p_CM_Get_DevNode_Property_Keys)(DEVINST, DEVPROPKEY *, PULONG, ULONG);
static CONFIGRET (WINAPI *p_CM_Get_Class_PropertyW)(LPCGUID, const DEVPROPKEY *, DEVPROPTYPE *, PBYTE, PULONG, ULONG);
static CONFIGRET (WINAPI *p_CM_Get_Class_Property_Keys)(LPCGUID, DEVPROPKEY *, PULONG, ULONG);
static CONFIGRET (WINAPI *p_CM_Enumerate_Classes)(ULONG, LPGUID, ULONG);
static CONFIGRET (WINAPI *p_CM_Get_Class_NameA)(LPGUID, PSTR, PULONG, ULONG);
static CONFIGRET (WINAPI *p_CM_Get_Class_NameW)(LPGUID, PWSTR, PULONG, ULONG);
static CONFIGRET (WINAPI *p_CM_Get_Device_Interface_List_SizeA)(PULONG, LPGUID, DEVINSTID_A, ULONG);
static CONFIGRET (WINAPI *p_CM_Get_Device_Interface_List_SizeW)(PULONG, LPGUID, DEVINSTID_W, ULONG);

typedef struct sw100_dev_prop_ {
    DEVPROPKEY key;
    ULONG      store;
    PCWSTR     locale;
    DEVPROPTYPE type;
    ULONG      buf_size;
    void      *buf;
} sw100_dev_prop;

static HRESULT (WINAPI *p_DevGetObjects)(DWORD, ULONG, ULONG, const void *, ULONG, const void *, ULONG *, const void **);
static void    (WINAPI *p_DevFreeObjects)(ULONG, const void *);
static HRESULT (WINAPI *p_DevGetObjectProperties)(DWORD, PCWSTR, ULONG, ULONG, const void *, ULONG *, const void **);
static void    (WINAPI *p_DevFreeObjectProperties)(ULONG, const void *);
static const void *(WINAPI *p_DevFindProperty)(const DEVPROPKEY *, DWORD, PCWSTR, ULONG, const void *);
static HRESULT (WINAPI *p_DevCreateObjectQuery)(DWORD, ULONG, ULONG, const void *, ULONG, const void *, void *, void *, HANDLE *);
static void    (WINAPI *p_DevCloseObjectQuery)(HANDLE);

/* Well-known power GUIDs: SUB_PROCESSOR + PROCTHROTTLEMIN */
static const GUID kSubProc =
    { 0x54533251, 0x82be, 0x4824, { 0x96, 0xc1, 0x47, 0xb6, 0x0b, 0x74, 0x0d, 0x00 } };
static const GUID kProcMin =
    { 0x893dee8e, 0x2bef, 0x41e0, { 0x89, 0xc6, 0xb5, 0x5d, 0x09, 0x29, 0x96, 0x4c } };
static const DEVPROPKEY kDevPKeyName =
    { { 0xb725f130, 0x47ef, 0x101a, { 0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac } }, 10 };

static BOOLEAN CALLBACK sw100_pwr_enum_cb(UINT idx, DWORD ns, LPWSTR n, DWORD ds, LPWSTR d, PPOWER_POLICY pp, LPARAM lp)
{
    (void)idx; (void)ns; (void)n; (void)ds; (void)d; (void)pp;
    if (lp) (*(int *)lp)++;
    return TRUE;
}

static ULONG CALLBACK sw100_suspend_cb(void *ctx, ULONG type, void *setting)
{
    (void)ctx; (void)type; (void)setting;
    return 0;
}

static void CALLBACK sw100_epm_cb(DWORD mode, void *ctx)
{
    (void)mode; (void)ctx;
}

static struct {
    HMODULE m_pwr, m_cfg;
    GUID active_scheme;
    int has_scheme;
    DEVINST root_dev;
    GUID cls0;
    int has_cls0;
} D4;

static void d4_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t on)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* powrprof: legacy read-only caps/policies/schemes */
        SYSTEM_POWER_CAPABILITIES cap;
        GLOBAL_POWER_POLICY gpp;
        POWER_POLICY pp;
        UINT mx = 0, mn = 0, act = 0;
        int ecnt = 0;
        memset(&cap, 0, sizeof(cap));
        memset(&gpp, 0, sizeof(gpp));
        memset(&pp, 0, sizeof(pp));
        BOOLEAN r_cap = p_GetPwrCapabilities ? p_GetPwrCapabilities(&cap) : 0;
        BOOLEAN r_sus = p_IsPwrSuspendAllowed ? p_IsPwrSuspendAllowed() : 0;
        BOOLEAN r_hib = p_IsPwrHibernateAllowed ? p_IsPwrHibernateAllowed() : 0;
        BOOLEAN r_shd = p_IsPwrShutdownAllowed ? p_IsPwrShutdownAllowed() : 0;
        BOOLEAN r_wr  = p_CanUserWritePwrScheme ? p_CanUserWritePwrScheme() : 0;
        BOOLEAN r_ds  = p_GetPwrDiskSpindownRange ? p_GetPwrDiskSpindownRange(&mx, &mn) : 0;
        BOOLEAN r_act = p_GetActivePwrScheme ? p_GetActivePwrScheme(&act) : 0;
        BOOLEAN r_gp  = p_ReadGlobalPwrPolicy ? p_ReadGlobalPwrPolicy(&gpp) : 0;
        BOOLEAN r_cp  = p_GetCurrentPowerPolicies ? p_GetCurrentPowerPolicies(&gpp, &pp) : 0;
        BOOLEAN r_rp  = (r_act && p_ReadPwrScheme) ? p_ReadPwrScheme(act, &pp) : 0;
        BOOLEAN r_en  = p_EnumPwrSchemes ? p_EnumPwrSchemes(sw100_pwr_enum_cb, (LPARAM)&ecnt) : 0;
        snprintf(out, on, "pwr_leg:%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,ec=%d",
                 r_cap != 0, r_sus != 0, r_hib != 0, r_shd != 0, r_wr != 0,
                 r_ds != 0, r_act != 0, r_gp != 0, r_cp != 0, r_rp != 0, r_en != 0, ecnt > 0);
        break;
    }
    case 1: { /* powrprof: PowerGetActiveScheme, PlatformRole(+Ex), PowerEnumerate, FriendlyName, Description */
        GUID *sch = NULL;
        DWORD r_as = p_PowerGetActiveScheme ? p_PowerGetActiveScheme(NULL, &sch) : 1u;
        int has_s = (r_as == 0 && sch != NULL);
        if (sch) LocalFree(sch);
        int pr1 = p_PowerDeterminePlatformRole ? p_PowerDeterminePlatformRole() : -1;
        int pr2 = p_PowerDeterminePlatformRoleEx ? p_PowerDeterminePlatformRoleEx(2) : -1;
        GUID eg;
        DWORD egsz = sizeof(eg);
        DWORD r_en = p_PowerEnumerate ? p_PowerEnumerate(NULL, NULL, NULL, 16 /* ACCESS_SCHEME */, 0, (UCHAR *)&eg, &egsz) : 1u;
        UCHAR nbuf[128];
        DWORD nsz = sizeof(nbuf), dsz = sizeof(nbuf);
        const GUID *sg = D4.has_scheme ? &D4.active_scheme : NULL;
        DWORD r_fn = (sg && p_PowerReadFriendlyName) ? p_PowerReadFriendlyName(NULL, sg, NULL, NULL, nbuf, &nsz) : 1u;
        DWORD r_ds = (sg && p_PowerReadDescription) ? p_PowerReadDescription(NULL, sg, NULL, NULL, nbuf, &dsz) : 1u;
        snprintf(out, on, "pwr_sch:%d/%d,pr=%d/%d,en=%d,fn=%d,ds=%d",
                 r_as == 0, has_s, pr1 >= 0, pr2 >= 0, r_en == 0, r_fn == 0, r_ds == 0);
        break;
    }
    case 2: { /* powrprof: PowerReadAC/DCValue, Index, DefaultIndex, Min/Max/Increment/Units */
        const GUID *sg = D4.has_scheme ? &D4.active_scheme : NULL;
        DWORD ty = 0, val = 0, bsz = sizeof(val), v1 = 0, v2 = 0, v3 = 0, v4 = 0;
        DWORD vmin = 0, vmax = 0, vinc = 0, usz = 64;
        UCHAR ubuf[64];
        DWORD r_ac  = (sg && p_PowerReadACValue) ? p_PowerReadACValue(NULL, sg, &kSubProc, &kProcMin, &ty, (LPBYTE)&val, &bsz) : 1u;
        bsz = sizeof(val);
        DWORD r_dc  = (sg && p_PowerReadDCValue) ? p_PowerReadDCValue(NULL, sg, &kSubProc, &kProcMin, &ty, (LPBYTE)&val, &bsz) : 1u;
        DWORD r_ai  = (sg && p_PowerReadACValueIndex) ? p_PowerReadACValueIndex(NULL, sg, &kSubProc, &kProcMin, &v1) : 1u;
        DWORD r_di  = (sg && p_PowerReadDCValueIndex) ? p_PowerReadDCValueIndex(NULL, sg, &kSubProc, &kProcMin, &v2) : 1u;
        DWORD r_ad  = (sg && p_PowerReadACDefaultIndex) ? p_PowerReadACDefaultIndex(NULL, sg, &kSubProc, &kProcMin, &v3) : 1u;
        DWORD r_dd  = (sg && p_PowerReadDCDefaultIndex) ? p_PowerReadDCDefaultIndex(NULL, sg, &kSubProc, &kProcMin, &v4) : 1u;
        DWORD r_mn  = p_PowerReadValueMin ? p_PowerReadValueMin(NULL, &kSubProc, &kProcMin, &vmin) : 1u;
        DWORD r_mx  = p_PowerReadValueMax ? p_PowerReadValueMax(NULL, &kSubProc, &kProcMin, &vmax) : 1u;
        DWORD r_in  = p_PowerReadValueIncrement ? p_PowerReadValueIncrement(NULL, &kSubProc, &kProcMin, &vinc) : 1u;
        DWORD r_un  = p_PowerReadValueUnitsSpecifier ? p_PowerReadValueUnitsSpecifier(NULL, &kSubProc, &kProcMin, ubuf, &usz) : 1u;
        snprintf(out, on, "pwr_val:%d,%d,%d,%d,%d,%d,rng=%d/%d/%d/%d",
                 r_ac == 0, r_dc == 0, r_ai == 0, r_di == 0, r_ad == 0, r_dd == 0,
                 r_mn == 0, r_mx == 0, r_in == 0, r_un == 0);
        break;
    }
    case 3: { /* powrprof: AccessCheck(+Ex), SuspendResumeNotification, EffectivePowerModeNotifications, DevicePower* */
        DWORD r_ac1 = p_PowerSettingAccessCheck ? p_PowerSettingAccessCheck(0, NULL) : 1u;
        DWORD r_ac2 = p_PowerSettingAccessCheckEx ? p_PowerSettingAccessCheckEx(0, NULL, KEY_READ) : 1u;
        sw100_dnsp dnsp;
        memset(&dnsp, 0, sizeof(dnsp));
        dnsp.Callback = sw100_suspend_cb;
        HANDLE hreg = NULL;
        DWORD r_sr = 1u, r_su = 1u;
        if (p_PowerRegisterSuspendResumeNotification && p_PowerUnregisterSuspendResumeNotification) {
            r_sr = p_PowerRegisterSuspendResumeNotification(DEVICE_NOTIFY_CALLBACK, (HANDLE)&dnsp, &hreg);
            if (r_sr == 0 && hreg) r_su = p_PowerUnregisterSuspendResumeNotification(hreg);
        }
        void *ereg = NULL;
        HRESULT h_er = E_NOTIMPL, h_eu = E_NOTIMPL;
        if (p_PowerRegisterForEffectivePowerModeNotifications && p_PowerUnregisterFromEffectivePowerModeNotifications) {
            h_er = p_PowerRegisterForEffectivePowerModeNotifications(2, sw100_epm_cb, NULL, &ereg);
            if (SUCCEEDED(h_er) && ereg) h_eu = p_PowerUnregisterFromEffectivePowerModeNotifications(ereg);
        }
        BOOLEAN dp_o = p_DevicePowerOpen ? p_DevicePowerOpen(0) : 0;
        BYTE dbuf[256]; ULONG dsz = sizeof(dbuf);
        BOOLEAN dp_e = (dp_o && p_DevicePowerEnumDevices) ? p_DevicePowerEnumDevices(0, 0x00000001u, 0, dbuf, &dsz) : 0;
        BOOLEAN dp_c = (dp_o && p_DevicePowerClose) ? p_DevicePowerClose() : 0;
        snprintf(out, on, "pwr_ntf:ac=%d/%d,sr=%d/%d,ep=%08lX/%08lX,dp=%d/%d/%d",
                 r_ac1 == 0, r_ac2 == 0, r_sr == 0, r_su == 0, H(h_er), H(h_eu), dp_o != 0, dp_e != 0, dp_c != 0);
        break;
    }
    case 4: { /* cfgmgr32: CM_MapCrToWin32Err, CM_MapCrToSpErr, CM_Locate_DevNodeA/W */
        static const CONFIGRET crs[] = { CR_SUCCESS, CR_INVALID_DEVNODE, CR_NO_SUCH_DEVNODE, CR_BUFFER_SMALL, CR_INVALID_POINTER, CR_OUT_OF_MEMORY };
        CONFIGRET cr = crs[a % 6u];
        DWORD w32 = p_CM_MapCrToWin32Err ? p_CM_MapCrToWin32Err(cr, 9999) : 0;
        DWORD spe = p_CM_MapCrToSpErr ? p_CM_MapCrToSpErr(cr, 9999) : 0;
        DEVINST dn1 = 0, dn2 = 0;
        CONFIGRET l1 = p_CM_Locate_DevNodeA ? p_CM_Locate_DevNodeA(&dn1, (b & 1u) ? NULL : "NO_SUCH_DEV\\W20", 0) : CR_FAILURE;
        CONFIGRET l2 = p_CM_Locate_DevNodeW ? p_CM_Locate_DevNodeW(&dn2, (b & 1u) ? NULL : L"NO_SUCH_DEV\\W20", 0) : CR_FAILURE;
        snprintf(out, on, "cm_map:w32=%lu,sp=%lu,la=%lu/%d,lw=%lu/%d",
                 H(w32), H(spe), H(l1), dn1 != 0, H(l2), dn2 != 0);
        break;
    }
    case 5: { /* cfgmgr32: Device_ID_List_Size/List A/W + Device_ID A/W + Size */
        ULONG szA = 0, szW = 0, idsz = 0;
        CONFIGRET r1 = p_CM_Get_Device_ID_List_SizeA ? p_CM_Get_Device_ID_List_SizeA(&szA, NULL, 0) : CR_FAILURE;
        CONFIGRET r2 = p_CM_Get_Device_ID_List_SizeW ? p_CM_Get_Device_ID_List_SizeW(&szW, NULL, 0) : CR_FAILURE;
        char bA[16]; WCHAR bW[16];
        CONFIGRET r3 = p_CM_Get_Device_ID_ListA ? p_CM_Get_Device_ID_ListA(NULL, bA, sizeof(bA), 0) : CR_FAILURE;
        CONFIGRET r4 = p_CM_Get_Device_ID_ListW ? p_CM_Get_Device_ID_ListW(NULL, bW, 16, 0) : CR_FAILURE;
        char idA[128]; WCHAR idW[128];
        memset(idA, 0, sizeof(idA)); memset(idW, 0, sizeof(idW));
        CONFIGRET r5 = (D4.root_dev && p_CM_Get_Device_IDA) ? p_CM_Get_Device_IDA(D4.root_dev, idA, sizeof(idA), 0) : CR_FAILURE;
        CONFIGRET r6 = (D4.root_dev && p_CM_Get_Device_IDW) ? p_CM_Get_Device_IDW(D4.root_dev, idW, 128, 0) : CR_FAILURE;
        CONFIGRET r7 = (D4.root_dev && p_CM_Get_Device_ID_Size) ? p_CM_Get_Device_ID_Size(&idsz, D4.root_dev, 0) : CR_FAILURE;
        snprintf(out, on, "cm_id:%lu/%d,%lu/%d,%lu,%lu,%lu,%lu,%lu/%d",
                 H(r1), szA > 0, H(r2), szW > 0, H(r3), H(r4), H(r5), H(r6), H(r7), idsz > 0);
        break;
    }
    case 6: { /* cfgmgr32: Parent/Child/Sibling + DevNode_Status */
        DEVINST par = 0, ch = 0, sib = 0;
        ULONG st = 0, prob = 0;
        CONFIGRET r_p = (D4.root_dev && p_CM_Get_Parent) ? p_CM_Get_Parent(&par, D4.root_dev, 0) : CR_FAILURE;
        CONFIGRET r_c = (D4.root_dev && p_CM_Get_Child) ? p_CM_Get_Child(&ch, D4.root_dev, 0) : CR_FAILURE;
        CONFIGRET r_s = (ch && p_CM_Get_Sibling) ? p_CM_Get_Sibling(&sib, ch, 0) : CR_FAILURE;
        CONFIGRET r_st = (D4.root_dev && p_CM_Get_DevNode_Status) ? p_CM_Get_DevNode_Status(&st, &prob, D4.root_dev, 0) : CR_FAILURE;
        snprintf(out, on, "cm_tr:p=%lu,c=%lu/%d,s=%lu,st=%lu/%d",
                 H(r_p), H(r_c), ch != 0, H(r_s), H(r_st), prob == 0);
        break;
    }
    case 7: { /* cfgmgr32: DevNode/Class Property & Keys + Enumerate_Classes + Get_Class_NameA/W + Device_Interface_List_SizeA/W */
        DEVPROPTYPE pt = 0;
        BYTE pbuf[64]; ULONG psz = sizeof(pbuf), kcnt = 0;
        CONFIGRET r_dp = (D4.root_dev && p_CM_Get_DevNode_PropertyW) ?
            p_CM_Get_DevNode_PropertyW(D4.root_dev, &kDevPKeyName, &pt, pbuf, &psz, 0) : CR_FAILURE;
        CONFIGRET r_dk = (D4.root_dev && p_CM_Get_DevNode_Property_Keys) ?
            p_CM_Get_DevNode_Property_Keys(D4.root_dev, NULL, &kcnt, 0) : CR_FAILURE;
        GUID cg;
        CONFIGRET r_ec = p_CM_Enumerate_Classes ? p_CM_Enumerate_Classes(0, &cg, 0) : CR_FAILURE;
        ULONG csz1 = 64, csz2 = 64, ckcnt = 0, cpsz = sizeof(pbuf);
        char cnA[64]; WCHAR cnW[64];
        GUID g0 = D4.has_cls0 ? D4.cls0 : kSubProc;
        CONFIGRET r_na = p_CM_Get_Class_NameA ? p_CM_Get_Class_NameA(&g0, cnA, &csz1, 0) : CR_FAILURE;
        CONFIGRET r_nw = p_CM_Get_Class_NameW ? p_CM_Get_Class_NameW(&g0, cnW, &csz2, 0) : CR_FAILURE;
        CONFIGRET r_cp = p_CM_Get_Class_PropertyW ? p_CM_Get_Class_PropertyW(&g0, &kDevPKeyName, &pt, pbuf, &cpsz, 0) : CR_FAILURE;
        CONFIGRET r_ck = p_CM_Get_Class_Property_Keys ? p_CM_Get_Class_Property_Keys(&g0, NULL, &ckcnt, 0) : CR_FAILURE;
        ULONG ilA = 0, ilW = 0;
        CONFIGRET r_ia = p_CM_Get_Device_Interface_List_SizeA ? p_CM_Get_Device_Interface_List_SizeA(&ilA, &g0, NULL, 0) : CR_FAILURE;
        CONFIGRET r_iw = p_CM_Get_Device_Interface_List_SizeW ? p_CM_Get_Device_Interface_List_SizeW(&ilW, &g0, NULL, 0) : CR_FAILURE;
        snprintf(out, on, "cm_pr:%lu,%lu,%lu,%lu,%lu,%lu,%lu,%lu,%lu",
                 H(r_dp), H(r_dk), H(r_ec), H(r_na), H(r_nw), H(r_cp), H(r_ck), H(r_ia), H(r_iw));
        break;
    }
    case 8: { /* cfgmgr32: DevGetObjects / DevFreeObjects / DevGetObjectProperties / DevFreeObjectProperties / DevFindProperty */
        ULONG ocnt = 0, pcnt = 0;
        const void *objs = NULL, *props = NULL;
        HRESULT h_go = p_DevGetObjects ? p_DevGetObjects(3 /* DevObjectTypeDevice */, 0, 0, NULL, 0, NULL, &ocnt, &objs) : E_NOTIMPL;
        if (SUCCEEDED(h_go) && objs && p_DevFreeObjects) p_DevFreeObjects(ocnt, objs);
        HRESULT h_gp = p_DevGetObjectProperties ?
            p_DevGetObjectProperties(3, (a & 1u) ? L"HTREE\\ROOT\\0" : L"NO_SUCH_W20_OBJ", 0, 0, NULL, &pcnt, &props) : E_NOTIMPL;
        if (SUCCEEDED(h_gp) && props && p_DevFreeObjectProperties) p_DevFreeObjectProperties(pcnt, props);
        sw100_dev_prop arr[1];
        memset(arr, 0, sizeof(arr));
        arr[0].key = kDevPKeyName;
        arr[0].store = 1; /* DevPropStoreSystem */
        const void *found = p_DevFindProperty ? p_DevFindProperty(&kDevPKeyName, 1, NULL, 1, arr) : NULL;
        snprintf(out, on, "cm_dev:go=%08lX/%d,gp=%08lX,fp=%d", H(h_go), ocnt > 0, H(h_gp), found == (const void *)&arr[0]);
        break;
    }
    default: { /* cfgmgr32: DevCreateObjectQuery / DevCloseObjectQuery (invalid/NULL callback check) */
        HANDLE qh = NULL;
        HRESULT h_q = p_DevCreateObjectQuery ? p_DevCreateObjectQuery(3, 0, 0, NULL, 0, NULL, NULL, NULL, &qh) : E_NOTIMPL;
        if (SUCCEEDED(h_q) && qh && p_DevCloseObjectQuery) p_DevCloseObjectQuery(qh);
        snprintf(out, on, "cm_dq:%08lX,h=%d", H(h_q), qh != NULL);
        break;
    }
    }
}

static void fuzz_s100_powrprof_cfgmgr(void)
{
    int ok = 0;
    memset(&D4, 0, sizeof(D4));

    GUARD_TRY
    D4.m_pwr = LoadLibraryA("powrprof.dll");
    D4.m_cfg = LoadLibraryA("cfgmgr32.dll");

    LOAD(D4.m_pwr, GetPwrCapabilities);
    LOAD(D4.m_pwr, IsPwrSuspendAllowed);
    LOAD(D4.m_pwr, IsPwrHibernateAllowed);
    LOAD(D4.m_pwr, IsPwrShutdownAllowed);
    LOAD(D4.m_pwr, CanUserWritePwrScheme);
    LOAD(D4.m_pwr, GetPwrDiskSpindownRange);
    LOAD(D4.m_pwr, GetActivePwrScheme);
    LOAD(D4.m_pwr, GetCurrentPowerPolicies);
    LOAD(D4.m_pwr, ReadGlobalPwrPolicy);
    LOAD(D4.m_pwr, ReadPwrScheme);
    LOAD(D4.m_pwr, EnumPwrSchemes);
    LOAD(D4.m_pwr, PowerGetActiveScheme);
    LOAD(D4.m_pwr, PowerDeterminePlatformRole);
    LOAD(D4.m_pwr, PowerDeterminePlatformRoleEx);
    LOAD(D4.m_pwr, PowerEnumerate);
    LOAD(D4.m_pwr, PowerReadFriendlyName);
    LOAD(D4.m_pwr, PowerReadDescription);
    LOAD(D4.m_pwr, PowerReadACValue);
    LOAD(D4.m_pwr, PowerReadDCValue);
    LOAD(D4.m_pwr, PowerReadACValueIndex);
    LOAD(D4.m_pwr, PowerReadDCValueIndex);
    LOAD(D4.m_pwr, PowerReadACDefaultIndex);
    LOAD(D4.m_pwr, PowerReadDCDefaultIndex);
    LOAD(D4.m_pwr, PowerReadValueMin);
    LOAD(D4.m_pwr, PowerReadValueMax);
    LOAD(D4.m_pwr, PowerReadValueIncrement);
    LOAD(D4.m_pwr, PowerReadValueUnitsSpecifier);
    LOAD(D4.m_pwr, PowerSettingAccessCheck);
    LOAD(D4.m_pwr, PowerSettingAccessCheckEx);
    LOAD(D4.m_pwr, PowerRegisterSuspendResumeNotification);
    LOAD(D4.m_pwr, PowerUnregisterSuspendResumeNotification);
    LOAD(D4.m_pwr, PowerRegisterForEffectivePowerModeNotifications);
    LOAD(D4.m_pwr, PowerUnregisterFromEffectivePowerModeNotifications);
    LOAD(D4.m_pwr, DevicePowerOpen);
    LOAD(D4.m_pwr, DevicePowerEnumDevices);
    LOAD(D4.m_pwr, DevicePowerClose);

    LOAD(D4.m_cfg, CM_MapCrToWin32Err);
    LOAD(D4.m_cfg, CM_MapCrToSpErr);
    LOAD(D4.m_cfg, CM_Locate_DevNodeA);
    LOAD(D4.m_cfg, CM_Locate_DevNodeW);
    LOAD(D4.m_cfg, CM_Get_Device_ID_List_SizeA);
    LOAD(D4.m_cfg, CM_Get_Device_ID_List_SizeW);
    LOAD(D4.m_cfg, CM_Get_Device_ID_ListA);
    LOAD(D4.m_cfg, CM_Get_Device_ID_ListW);
    LOAD(D4.m_cfg, CM_Get_Device_IDA);
    LOAD(D4.m_cfg, CM_Get_Device_IDW);
    LOAD(D4.m_cfg, CM_Get_Device_ID_Size);
    LOAD(D4.m_cfg, CM_Get_Parent);
    LOAD(D4.m_cfg, CM_Get_Child);
    LOAD(D4.m_cfg, CM_Get_Sibling);
    LOAD(D4.m_cfg, CM_Get_DevNode_Status);
    LOAD(D4.m_cfg, CM_Get_DevNode_PropertyW);
    LOAD(D4.m_cfg, CM_Get_DevNode_Property_Keys);
    LOAD(D4.m_cfg, CM_Get_Class_PropertyW);
    LOAD(D4.m_cfg, CM_Get_Class_Property_Keys);
    LOAD(D4.m_cfg, CM_Enumerate_Classes);
    LOAD(D4.m_cfg, CM_Get_Class_NameA);
    LOAD(D4.m_cfg, CM_Get_Class_NameW);
    LOAD(D4.m_cfg, CM_Get_Device_Interface_List_SizeA);
    LOAD(D4.m_cfg, CM_Get_Device_Interface_List_SizeW);
    LOAD(D4.m_cfg, DevGetObjects);
    LOAD(D4.m_cfg, DevFreeObjects);
    LOAD(D4.m_cfg, DevGetObjectProperties);
    LOAD(D4.m_cfg, DevFreeObjectProperties);
    LOAD(D4.m_cfg, DevFindProperty);
    LOAD(D4.m_cfg, DevCreateObjectQuery);
    LOAD(D4.m_cfg, DevCloseObjectQuery);

    if (p_PowerGetActiveScheme) {
        GUID *sch = NULL;
        if (p_PowerGetActiveScheme(NULL, &sch) == 0 && sch) {
            D4.active_scheme = *sch;
            D4.has_scheme = 1;
            LocalFree(sch);
        }
    }
    if (p_CM_Locate_DevNodeW) p_CM_Locate_DevNodeW(&D4.root_dev, NULL, 0);
    if (p_CM_Enumerate_Classes && p_CM_Enumerate_Classes(0, &D4.cls0, 0) == CR_SUCCESS) D4.has_cls0 = 1;
    GUARD_END

    ok = (D4.m_pwr || D4.m_cfg);
    run_domain("s100_powrprof_cfgmgr", 0xA0040404ULL, 10, ok, "nodll", d4_step);
}

/* =========================================================================
 * Domain 5: fuzz.s100_image_sxs_net_misc (200 steps)
 *   imagehlp.dll (17), sxs.dll (4/4), faultrep.dll (4 safe), sensapi.dll (3/3),
 *   mscoree.dll (2 non-CLR), glu32.dll (28 pure-CPU).
 * ========================================================================= */

/* imagehlp.dll (17 exports) */
static DWORD (WINAPI *p_MapFileAndCheckSumA)(PCSTR, PDWORD, PDWORD);
static DWORD (WINAPI *p_MapFileAndCheckSumW)(PCWSTR, PDWORD, PDWORD);
static BOOL  (WINAPI *p_MapAndLoad)(PCSTR, PCSTR, PLOADED_IMAGE, BOOL, BOOL);
static BOOL  (WINAPI *p_UnMapAndLoad)(PLOADED_IMAGE);
static PLOADED_IMAGE (WINAPI *p_ImageLoad)(PCSTR, PCSTR);
static BOOL  (WINAPI *p_ImageUnload)(PLOADED_IMAGE);
static DWORD (WINAPI *p_GetImageUnusedHeaderBytes)(PLOADED_IMAGE, PDWORD);
static BOOL  (WINAPI *p_GetImageConfigInformation)(PLOADED_IMAGE, PIMAGE_LOAD_CONFIG_DIRECTORY);
static BOOL  (WINAPI *p_ImageEnumerateCertificates)(HANDLE, WORD, PDWORD, PDWORD, DWORD);
static BOOL  (WINAPI *p_ImageGetCertificateHeader)(HANDLE, DWORD, LPWIN_CERTIFICATE);
static BOOL  (WINAPI *p_ImageGetCertificateData)(HANDLE, DWORD, LPWIN_CERTIFICATE, PDWORD);
static BOOL  (WINAPI *p_ImageGetCertificateDataEx)(HANDLE, DWORD, LPWIN_CERTIFICATE, PDWORD, PDWORD);
static BOOL  (WINAPI *p_ImageGetDigestStream)(HANDLE, DWORD, DIGEST_FUNCTION, DIGEST_HANDLE);
static BOOL  (WINAPI *p_ImageAddCertificate)(HANDLE, LPWIN_CERTIFICATE, PDWORD);
static BOOL  (WINAPI *p_ImageRemoveCertificate)(HANDLE, DWORD);
static BOOL  (WINAPI *p_TouchFileTimes)(HANDLE, PSYSTEMTIME);
static BOOL  (WINAPI *p_IsBufferCleanOfInvalidMarkers)(const void *, DWORD);

/* sxs.dll (4/4) */
static HRESULT (WINAPI *p_CreateAssemblyNameObject)(void **, LPCWSTR, DWORD, void *);
static HRESULT (WINAPI *p_CreateAssemblyCache)(void **, DWORD);
static BOOL    (WINAPI *p_SxsLookupClrGuid)(DWORD, const GUID *, HANDLE, void *, SIZE_T, SIZE_T *);
static BOOL    (WINAPI *p_SxspGenerateManifestPathOnAssemblyIdentity)(const WCHAR *, WCHAR *, DWORD *, void *);

/* faultrep.dll (4 safe exports ONLY — ZERO ReportFault/ReportHang/ReportEREvent!) */
static BOOL (WINAPI *p_AddERExcludedApplicationA)(LPCSTR);
static BOOL (WINAPI *p_AddERExcludedApplicationW)(LPCWSTR);
static BOOL (WINAPI *p_CreateMinidumpA)(DWORD, LPCSTR, void *);
static BOOL (WINAPI *p_CreateMinidumpW)(DWORD, LPCWSTR, void *);

/* sensapi.dll (3/3) */
typedef struct sw100_qoc_ { DWORD dwSize, dwFlags, dwInSpeed, dwOutSpeed; } sw100_qoc;
static BOOL (WINAPI *p_IsNetworkAlive)(LPDWORD);
static BOOL (WINAPI *p_IsDestinationReachableA)(LPCSTR, sw100_qoc *);
static BOOL (WINAPI *p_IsDestinationReachableW)(LPCWSTR, sw100_qoc *);

/* mscoree.dll (2 non-CLR exports ONLY — ZERO CLR boot!) */
static HRESULT (WINAPI *p__CorValidateImage)(PVOID *, LPCWSTR);
static void    (WINAPI *p__CorImageUnloading)(PVOID);

/* glu32.dll (28 pure-CPU exports, zero GL context!) */
static const unsigned char *(WINAPI *p_gluErrorString)(unsigned int);
static const WCHAR         *(WINAPI *p_gluErrorUnicodeStringEXT)(unsigned int);
static const unsigned char *(WINAPI *p_gluGetString)(unsigned int);
static unsigned char        (WINAPI *p_gluCheckExtension)(const unsigned char *, const unsigned char *);
static void *(WINAPI *p_gluNewQuadric)(void);
static void  (WINAPI *p_gluQuadricDrawStyle)(void *, unsigned int);
static void  (WINAPI *p_gluQuadricNormals)(void *, unsigned int);
static void  (WINAPI *p_gluQuadricOrientation)(void *, unsigned int);
static void  (WINAPI *p_gluQuadricTexture)(void *, unsigned char);
static void  (WINAPI *p_gluQuadricCallback)(void *, unsigned int, void *);
static void  (WINAPI *p_gluDeleteQuadric)(void *);
static void *(WINAPI *p_gluNewTess)(void);
static void  (WINAPI *p_gluTessProperty)(void *, unsigned int, double);
static void  (WINAPI *p_gluGetTessProperty)(void *, unsigned int, double *);
static void  (WINAPI *p_gluTessNormal)(void *, double, double, double);
static void  (WINAPI *p_gluTessCallback)(void *, unsigned int, void *);
static void  (WINAPI *p_gluTessBeginPolygon)(void *, void *);
static void  (WINAPI *p_gluTessBeginContour)(void *);
static void  (WINAPI *p_gluTessVertex)(void *, double *, void *);
static void  (WINAPI *p_gluTessEndContour)(void *);
static void  (WINAPI *p_gluTessEndPolygon)(void *);
static void  (WINAPI *p_gluDeleteTess)(void *);
static void *(WINAPI *p_gluNewNurbsRenderer)(void);
static void  (WINAPI *p_gluNurbsProperty)(void *, unsigned int, float);
static void  (WINAPI *p_gluGetNurbsProperty)(void *, unsigned int, float *);
static void  (WINAPI *p_gluDeleteNurbsRenderer)(void *);
static int   (WINAPI *p_gluProject)(double, double, double, const double *, const double *, const int *, double *, double *, double *);
static int   (WINAPI *p_gluUnProject)(double, double, double, const double *, const double *, const int *, double *, double *, double *);

static BOOL WINAPI sw100_digest_cb(DIGEST_HANDLE h, PBYTE data, DWORD len)
{
    uint32_t *acc = (uint32_t *)h;
    if (acc && data && len) *acc = fnv_acc(*acc, data, len);
    return TRUE;
}

static volatile int g_tess_verts;
static void CALLBACK sw100_tess_vertex_cb(void *vdata) { (void)vdata; g_tess_verts++; }
static void CALLBACK sw100_tess_begin_cb(unsigned int type) { (void)type; }
static void CALLBACK sw100_tess_end_cb(void) {}
static void CALLBACK sw100_glu_err_cb(unsigned int err) { (void)err; }

static struct {
    HMODULE m_img, m_sxs, m_fr, m_sens, m_msc, m_glu;
    WCHAR pe_w[MAX_PATH];
    char  pe_a[MAX_PATH];
} D5;

static void d5_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t on)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* imagehlp: MapFileAndCheckSumA/W + MapAndLoad/UnMapAndLoad + GetImageUnusedHeaderBytes + GetImageConfigInformation */
        DWORD hs1 = 0, cs1 = 0, hs2 = 0, cs2 = 0, unu = 0, unu_sz = 0;
        DWORD r1 = (D5.pe_a[0] && p_MapFileAndCheckSumA) ? p_MapFileAndCheckSumA(D5.pe_a, &hs1, &cs1) : 99u;
        DWORD r2 = (D5.pe_w[0] && p_MapFileAndCheckSumW) ? p_MapFileAndCheckSumW(D5.pe_w, &hs2, &cs2) : 99u;
        LOADED_IMAGE li;
        memset(&li, 0, sizeof(li));
        BOOL ml = (D5.pe_a[0] && p_MapAndLoad) ? p_MapAndLoad(D5.pe_a, NULL, &li, FALSE, TRUE) : FALSE;
        BOOL cfg = FALSE, unm = FALSE;
        if (ml) {
            if (p_GetImageUnusedHeaderBytes) unu = p_GetImageUnusedHeaderBytes(&li, &unu_sz);
            IMAGE_LOAD_CONFIG_DIRECTORY lcfg;
            memset(&lcfg, 0, sizeof(lcfg));
            if (p_GetImageConfigInformation) cfg = p_GetImageConfigInformation(&li, &lcfg);
            if (p_UnMapAndLoad) unm = p_UnMapAndLoad(&li);
        }
        snprintf(out, on, "img_map:%lu,%lu,eq=%d,ml=%d,u=%d,cfg=%d,unm=%d",
                 H(r1), H(r2), cs1 == cs2 && cs1 != 0, ml != 0, unu > 0, cfg >= 0, unm != 0);
        break;
    }
    case 1: { /* imagehlp: ImageLoad/ImageUnload + TouchFileTimes + IsBufferCleanOfInvalidMarkers */
        PLOADED_IMAGE li = (D5.pe_a[0] && p_ImageLoad) ? p_ImageLoad(D5.pe_a, NULL) : NULL;
        BOOL ul = (li && p_ImageUnload) ? p_ImageUnload(li) : FALSE;
        BOOL tf = FALSE;
        if (D5.pe_w[0] && p_TouchFileTimes) {
            HANDLE fh = CreateFileW(D5.pe_w, FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            if (fh != INVALID_HANDLE_VALUE) {
                SYSTEMTIME st;
                memset(&st, 0, sizeof(st));
                st.wYear = 2025; st.wMonth = 1; st.wDay = 15; st.wHour = 12;
                tf = p_TouchFileTimes(fh, &st);
                CloseHandle(fh);
            }
        }
        BYTE buf[32];
        memset(buf, 0x41, sizeof(buf));
        BOOL cln = p_IsBufferCleanOfInvalidMarkers ? p_IsBufferCleanOfInvalidMarkers(buf, sizeof(buf)) : -1;
        snprintf(out, on, "img_lu:ld=%d,ul=%d,tf=%d,cln=%d", li != NULL, ul != 0, tf != 0, cln != 0);
        break;
    }
    case 2: { /* imagehlp: Certificate enum/header/data/dataEx/add/remove + ImageGetDigestStream */
        WCHAR cpe[MAX_PATH];
        tmp_pathW(cpe, MAX_PATH, L"sw100_cert_pe.exe");
        int copied = (cpe[0] && copy_self_peW(cpe));
        BOOL r_en = FALSE, r_dg = FALSE, r_ad = FALSE, r_hd = FALSE, r_dt = FALSE, r_dx = FALSE, r_rm = FALSE;
        DWORD cnt = 0, idx = 0, req = 0, flg = 0;
        uint32_t dhash = 2166136261u;
        if (copied) {
            HANDLE fh = CreateFileW(cpe, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (fh != INVALID_HANDLE_VALUE) {
                if (p_ImageEnumerateCertificates)
                    r_en = p_ImageEnumerateCertificates(fh, CERT_SECTION_TYPE_ANY, &cnt, NULL, 0);
                if (p_ImageGetDigestStream)
                    r_dg = p_ImageGetDigestStream(fh, CERT_PE_IMAGE_DIGEST_ALL_IMPORT_INFO, sw100_digest_cb, &dhash);
                BYTE cert_raw[32];
                memset(cert_raw, 0, sizeof(cert_raw));
                LPWIN_CERTIFICATE wc = (LPWIN_CERTIFICATE)cert_raw;
                wc->dwLength = 24;
                wc->wRevision = WIN_CERT_REVISION_2_0;
                wc->wCertificateType = WIN_CERT_TYPE_PKCS_SIGNED_DATA;
                if (p_ImageAddCertificate) r_ad = p_ImageAddCertificate(fh, wc, &idx);
                if (r_ad) {
                    WIN_CERTIFICATE hdr;
                    memset(&hdr, 0, sizeof(hdr));
                    if (p_ImageGetCertificateHeader) r_hd = p_ImageGetCertificateHeader(fh, idx, &hdr);
                    BYTE outc[64]; req = sizeof(outc);
                    if (p_ImageGetCertificateData) r_dt = p_ImageGetCertificateData(fh, idx, (LPWIN_CERTIFICATE)outc, &req);
                    req = sizeof(outc);
                    if (p_ImageGetCertificateDataEx) r_dx = p_ImageGetCertificateDataEx(fh, idx, (LPWIN_CERTIFICATE)outc, &req, &flg);
                    if (p_ImageRemoveCertificate) r_rm = p_ImageRemoveCertificate(fh, idx);
                }
                CloseHandle(fh);
            }
            DeleteFileW(cpe);
        }
        snprintf(out, on, "img_cert:en=%d,dg=%d/%d,ad=%d,hd=%d,dt=%d,dx=%d,rm=%d",
                 r_en != 0, r_dg != 0, dhash != 2166136261u, r_ad != 0, r_hd != 0, r_dt != 0, r_dx != 0, r_rm != 0);
        break;
    }
    case 3: { /* sxs.dll (4/4): CreateAssemblyNameObject, CreateAssemblyCache, SxsLookupClrGuid, SxspGenerateManifestPathOnAssemblyIdentity */
        void *an = NULL, *ac = NULL;
        HRESULT h1 = p_CreateAssemblyNameObject ?
            p_CreateAssemblyNameObject(&an, (a & 1u) ? L"Microsoft.Windows.Common-Controls, version=\"6.0.0.0\"" : L"SimpleAsm", 1, NULL) : E_NOTIMPL;
        if (SUCCEEDED(h1) && an) IUnknown_Release((IUnknown *)an);
        HRESULT h2 = p_CreateAssemblyCache ? p_CreateAssemblyCache(&ac, 0) : E_NOTIMPL;
        if (SUCCEEDED(h2) && ac) IUnknown_Release((IUnknown *)ac);
        SIZE_T req = 0;
        GUID g = { 0x12345678, 0x1111, 0x2222, { 0,1,2,3,4,5,6,7 } };
        BOOL r3 = p_SxsLookupClrGuid ? p_SxsLookupClrGuid(0, &g, NULL, NULL, 0, &req) : -1;
        WCHAR mbuf[64]; DWORD msz = 64;
        BOOL r4 = p_SxspGenerateManifestPathOnAssemblyIdentity ?
            p_SxspGenerateManifestPathOnAssemblyIdentity(NULL, mbuf, &msz, NULL) : -1;
        snprintf(out, on, "sxs:%08lX,%08lX,lk=%d,mp=%d", H(h1), H(h2), r3 != 0, r4 != 0);
        break;
    }
    case 4: { /* faultrep.dll (4 safe invalid-arg exports ONLY!) + sensapi.dll (3/3 loopback/invalid) */
        BOOL f1 = p_AddERExcludedApplicationA ? p_AddERExcludedApplicationA((a & 1u) ? NULL : "") : -1;
        BOOL f2 = p_AddERExcludedApplicationW ? p_AddERExcludedApplicationW((a & 1u) ? NULL : L"") : -1;
        BOOL f3 = p_CreateMinidumpA ? p_CreateMinidumpA(0, NULL, NULL) : -1;
        BOOL f4 = p_CreateMinidumpW ? p_CreateMinidumpW(0, NULL, NULL) : -1;
        DWORD nflg = 0;
        BOOL s1 = p_IsNetworkAlive ? p_IsNetworkAlive((b & 1u) ? &nflg : NULL) : -1;
        sw100_qoc q;
        memset(&q, 0, sizeof(q)); q.dwSize = sizeof(q);
        BOOL s2 = p_IsDestinationReachableA ? p_IsDestinationReachableA((b & 2u) ? "127.0.0.1" : "", &q) : -1;
        memset(&q, 0, sizeof(q)); q.dwSize = sizeof(q);
        BOOL s3 = p_IsDestinationReachableW ? p_IsDestinationReachableW((b & 2u) ? L"127.0.0.1" : L"", &q) : -1;
        snprintf(out, on, "fr_sens:f=%d,%d,%d,%d,s=%d,%d,%d",
                 f1 != 0, f2 != 0, f3 != 0, f4 != 0, s1 >= 0, s2 >= 0, s3 >= 0);
        break;
    }
    case 5: { /* mscoree.dll: ONLY _CorValidateImage / _CorImageUnloading (valid mapped temp PE + NULL, ZERO CLR boot!) */
        HRESULT h_null = p__CorValidateImage ? p__CorValidateImage(NULL, NULL) : E_NOTIMPL;
        HRESULT h_pe = E_NOTIMPL;
        if (D5.pe_w[0] && p__CorValidateImage) {
            HANDLE fh = CreateFileW(D5.pe_w, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            if (fh != INVALID_HANDLE_VALUE) {
                HANDLE fm = CreateFileMappingW(fh, NULL, PAGE_READONLY, 0, 0, NULL);
                if (fm) {
                    void *base = MapViewOfFile(fm, FILE_MAP_READ, 0, 0, 0);
                    if (base) {
                        void *img = base;
                        h_pe = p__CorValidateImage(&img, D5.pe_w);
                        if (p__CorImageUnloading) p__CorImageUnloading(base);
                        UnmapViewOfFile(base);
                    }
                    CloseHandle(fm);
                }
                CloseHandle(fh);
            }
        }
        if (p__CorImageUnloading) p__CorImageUnloading(NULL);
        snprintf(out, on, "mscoree:n=%08lX,pe=%08lX", H(h_null), H(h_pe));
        break;
    }
    case 6: { /* glu32: gluErrorString, gluErrorUnicodeStringEXT, gluGetString, gluCheckExtension */
        static const unsigned int errs[] = { 0, 0x0500, 0x0501, 0x0502, 100900, 999999 };
        unsigned int ec = errs[a % 6u];
        const unsigned char *es = p_gluErrorString ? p_gluErrorString(ec) : NULL;
        const WCHAR *ew = p_gluErrorUnicodeStringEXT ? p_gluErrorUnicodeStringEXT(ec) : NULL;
        const unsigned char *gs = p_gluGetString ? p_gluGetString((b & 1u) ? 100800u /* GLU_VERSION */ : 100801u /* GLU_EXTENSIONS */) : NULL;
        unsigned char ce1 = p_gluCheckExtension ?
            p_gluCheckExtension((const unsigned char *)"GL_EXT_foo", (const unsigned char *)"GL_EXT_bar GL_EXT_foo GL_EXT_baz") : 2;
        unsigned char ce2 = p_gluCheckExtension ?
            p_gluCheckExtension((const unsigned char *)"GL_EXT_fo", (const unsigned char *)"GL_EXT_foo") : 2;
        snprintf(out, on, "glu_str:es=%08X,ew=%08X,gs=%d,ce=%u/%u",
                 es ? afnv(es, strlen((const char *)es)) : 0u,
                 ew ? afnv(ew, wcslen(ew) * sizeof(WCHAR)) : 0u,
                 gs != NULL, (unsigned)ce1, (unsigned)ce2);
        break;
    }
    case 7: { /* glu32: Quadric lifecycle (New, DrawStyle, Normals, Orientation, Texture, Callback, Delete) */
        void *q = p_gluNewQuadric ? p_gluNewQuadric() : NULL;
        if (q) {
            if (p_gluQuadricDrawStyle)   p_gluQuadricDrawStyle(q, 100010u + (a % 4u));
            if (p_gluQuadricNormals)     p_gluQuadricNormals(q, 100000u + (b % 3u));
            if (p_gluQuadricOrientation) p_gluQuadricOrientation(q, (a & 1u) ? 100020u : 100021u);
            if (p_gluQuadricTexture)     p_gluQuadricTexture(q, (unsigned char)(b & 1u));
            if (p_gluQuadricCallback)    p_gluQuadricCallback(q, 100103u /* GLU_ERROR */, (void *)(uintptr_t)sw100_glu_err_cb);
            if (p_gluDeleteQuadric)      p_gluDeleteQuadric(q);
        }
        snprintf(out, on, "glu_q:ok=%d", q != NULL);
        break;
    }
    case 8: { /* glu32: Tessellator pure-CPU polygon triangulation + NURBS renderer property round-trip */
        void *t = p_gluNewTess ? p_gluNewTess() : NULL;
        double wrule = 0.0;
        g_tess_verts = 0;
        if (t) {
            if (p_gluTessProperty) p_gluTessProperty(t, 100140u /* GLU_TESS_WINDING_RULE */, 100130.0 /* ODD */);
            if (p_gluGetTessProperty) p_gluGetTessProperty(t, 100140u, &wrule);
            if (p_gluTessNormal) p_gluTessNormal(t, 0.0, 0.0, 1.0);
            if (p_gluTessCallback) {
                p_gluTessCallback(t, 100100u /* BEGIN */, (void *)(uintptr_t)sw100_tess_begin_cb);
                p_gluTessCallback(t, 100101u /* VERTEX */, (void *)(uintptr_t)sw100_tess_vertex_cb);
                p_gluTessCallback(t, 100102u /* END */, (void *)(uintptr_t)sw100_tess_end_cb);
            }
            if (p_gluTessBeginPolygon && p_gluTessBeginContour && p_gluTessVertex && p_gluTessEndContour && p_gluTessEndPolygon) {
                double v[4][3] = { {0,0,0}, {10,0,0}, {10,10,0}, {0,10,0} };
                p_gluTessBeginPolygon(t, NULL);
                p_gluTessBeginContour(t);
                for (int i = 0; i < 4; i++) p_gluTessVertex(t, v[i], v[i]);
                p_gluTessEndContour(t);
                p_gluTessEndPolygon(t);
            }
            if (p_gluDeleteTess) p_gluDeleteTess(t);
        }
        void *n = p_gluNewNurbsRenderer ? p_gluNewNurbsRenderer() : NULL;
        float tol = 0.0f;
        if (n) {
            if (p_gluNurbsProperty) p_gluNurbsProperty(n, 100203u /* GLU_SAMPLING_TOLERANCE */, 25.0f);
            if (p_gluGetNurbsProperty) p_gluGetNurbsProperty(n, 100203u, &tol);
            if (p_gluDeleteNurbsRenderer) p_gluDeleteNurbsRenderer(n);
        }
        snprintf(out, on, "glu_tn:t=%d,wr=%d,tv=%d,n=%d,tol=%d",
                 t != NULL, (int)wrule, g_tess_verts, n != NULL, (int)tol);
        break;
    }
    default: { /* glu32: gluProject / gluUnProject round-trip */
        static const double id[16] = { 1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1 };
        int vp[4] = { 0, 0, 800, 600 };
        double ox = ((double)(a % 100u) - 50.0) / 100.0;
        double oy = ((double)(b % 100u) - 50.0) / 100.0;
        double oz = 0.25;
        double wx = 0, wy = 0, wz = 0, rx = 0, ry = 0, rz = 0;
        int p1 = p_gluProject ? p_gluProject(ox, oy, oz, id, id, vp, &wx, &wy, &wz) : 0;
        int p2 = (p1 && p_gluUnProject) ? p_gluUnProject(wx, wy, wz, id, id, vp, &rx, &ry, &rz) : 0;
        int close = p2 && (rx - ox > -1e-6 && rx - ox < 1e-6) &&
                          (ry - oy > -1e-6 && ry - oy < 1e-6) &&
                          (rz - oz > -1e-6 && rz - oz < 1e-6);
        snprintf(out, on, "glu_prj:%d,%d,ok=%d,wx=%d,wy=%d", p1, p2, close, (int)wx, (int)wy);
        break;
    }
    }
}

static void fuzz_s100_image_sxs_net_misc(void)
{
    int ok = 0;
    memset(&D5, 0, sizeof(D5));

    GUARD_TRY
    D5.m_img  = LoadLibraryA("imagehlp.dll");
    D5.m_sxs  = LoadLibraryA("sxs.dll");
    D5.m_fr   = LoadLibraryA("faultrep.dll");
    D5.m_sens = LoadLibraryA("sensapi.dll");
    D5.m_msc  = LoadLibraryA("mscoree.dll");
    D5.m_glu  = LoadLibraryA("glu32.dll");

    LOAD(D5.m_img, MapFileAndCheckSumA);
    LOAD(D5.m_img, MapFileAndCheckSumW);
    LOAD(D5.m_img, MapAndLoad);
    LOAD(D5.m_img, UnMapAndLoad);
    LOAD(D5.m_img, ImageLoad);
    LOAD(D5.m_img, ImageUnload);
    LOAD(D5.m_img, GetImageUnusedHeaderBytes);
    LOAD(D5.m_img, GetImageConfigInformation);
    LOAD(D5.m_img, ImageEnumerateCertificates);
    LOAD(D5.m_img, ImageGetCertificateHeader);
    LOAD(D5.m_img, ImageGetCertificateData);
    LOAD(D5.m_img, ImageGetCertificateDataEx);
    LOAD(D5.m_img, ImageGetDigestStream);
    LOAD(D5.m_img, ImageAddCertificate);
    LOAD(D5.m_img, ImageRemoveCertificate);
    LOAD(D5.m_img, TouchFileTimes);
    LOAD(D5.m_img, IsBufferCleanOfInvalidMarkers);

    LOAD(D5.m_sxs, CreateAssemblyNameObject);
    LOAD(D5.m_sxs, CreateAssemblyCache);
    LOAD(D5.m_sxs, SxsLookupClrGuid);
    LOAD(D5.m_sxs, SxspGenerateManifestPathOnAssemblyIdentity);

    LOAD(D5.m_fr, AddERExcludedApplicationA);
    LOAD(D5.m_fr, AddERExcludedApplicationW);
    LOAD(D5.m_fr, CreateMinidumpA);
    LOAD(D5.m_fr, CreateMinidumpW);

    LOAD(D5.m_sens, IsNetworkAlive);
    LOAD(D5.m_sens, IsDestinationReachableA);
    LOAD(D5.m_sens, IsDestinationReachableW);

    LOAD(D5.m_msc, _CorValidateImage);
    LOAD(D5.m_msc, _CorImageUnloading);

    LOAD(D5.m_glu, gluErrorString);
    LOAD(D5.m_glu, gluErrorUnicodeStringEXT);
    LOAD(D5.m_glu, gluGetString);
    LOAD(D5.m_glu, gluCheckExtension);
    LOAD(D5.m_glu, gluNewQuadric);
    LOAD(D5.m_glu, gluQuadricDrawStyle);
    LOAD(D5.m_glu, gluQuadricNormals);
    LOAD(D5.m_glu, gluQuadricOrientation);
    LOAD(D5.m_glu, gluQuadricTexture);
    LOAD(D5.m_glu, gluQuadricCallback);
    LOAD(D5.m_glu, gluDeleteQuadric);
    LOAD(D5.m_glu, gluNewTess);
    LOAD(D5.m_glu, gluTessProperty);
    LOAD(D5.m_glu, gluGetTessProperty);
    LOAD(D5.m_glu, gluTessNormal);
    LOAD(D5.m_glu, gluTessCallback);
    LOAD(D5.m_glu, gluTessBeginPolygon);
    LOAD(D5.m_glu, gluTessBeginContour);
    LOAD(D5.m_glu, gluTessVertex);
    LOAD(D5.m_glu, gluTessEndContour);
    LOAD(D5.m_glu, gluTessEndPolygon);
    LOAD(D5.m_glu, gluDeleteTess);
    LOAD(D5.m_glu, gluNewNurbsRenderer);
    LOAD(D5.m_glu, gluNurbsProperty);
    LOAD(D5.m_glu, gluGetNurbsProperty);
    LOAD(D5.m_glu, gluDeleteNurbsRenderer);
    LOAD(D5.m_glu, gluProject);
    LOAD(D5.m_glu, gluUnProject);

    tmp_pathW(D5.pe_w, MAX_PATH, L"sw100_img_pe.exe");
    tmp_pathA(D5.pe_a, MAX_PATH, "sw100_img_pe.exe");
    if (D5.pe_w[0]) copy_self_peW(D5.pe_w);
    GUARD_END

    ok = (D5.m_img || D5.m_sxs || D5.m_fr || D5.m_sens || D5.m_msc || D5.m_glu);
    run_domain("s100_image_sxs_net_misc", 0xA0050505ULL, 10, ok, "nodll", d5_step);

    GUARD_TRY
    if (D5.pe_w[0]) DeleteFileW(D5.pe_w);
    GUARD_END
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
    printf("# sweep100_oracle: 5 stateful Wave #20 P1/P2 domains x 200 steps = 1000 transitions\n");
    fuzz_s100_fwpuclnt_wfp();
    fuzz_s100_apphelp_sdb();
    fuzz_s100_advpack_hlink_iert();
    fuzz_s100_powrprof_cfgmgr();
    fuzz_s100_image_sxs_net_misc();
    common_cleanup();
    fflush(stdout);
    return 0;
}
