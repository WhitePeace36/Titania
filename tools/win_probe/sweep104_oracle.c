/*
 * sweep104_oracle.c - Wave #22 Sweep Pack 104:
 *                     Remaining P3 Documented DLLs & Satellites
 *                     (Net/Sec, Shell/MSI, UI/GDI/Text, CRT/ICU/Core, COM/URL/XML/Satellites)
 *                     (5 domains x 200 steps = 1,000 stateful transitions)
 *
 * Five stateful domains (200 x 5 = 1,000 steps), headless, offline, deterministic:
 *   6.  fuzz.s104_p3_net_sec      (200 steps): netapi32, wldap32, dhcpcsvc, dnsapi, httpapi,
 *                                              webservices, websocket, wlanapi, iphlpapi,
 *                                              secur32/sspicli, credui, winscard, authz,
 *                                              cryptsp, cryptui.
 *   7.  fuzz.s104_p3_shell_msi    (200 steps): msi, cabinet (Compression + FDI), newdev,
 *                                              wevtapi, wtsapi32, mpr, sfc, sfc_os, rstrtmgr,
 *                                              ktmw32, tdh, pdh.
 *   8.  fuzz.s104_p3_ui_gdi_text  (200 steps): comdlg32, uxtheme, dwmapi, usp10, imm32,
 *                                              oleacc, riched20, msftedit, winspool.drv, ninput.
 *   9.  fuzz.s104_p3_crt_icu_core (200 steps): icu/icuuc/icuin, ucrtbase, msvcrt, normaliz,
 *                                              version, psapi, userenv, wer, dbghelp, dbgeng,
 *                                              esent.
 *   10. fuzz.s104_p3_com_misc     (200 steps): urlmon, winhttp, wininet, shlwapi, propsys,
 *                                              rpcrt4, xmllite, mapi32, inetcomm, msdrm,
 *                                              rtutils, feclient, winbrand, cryptext, acledit,
 *                                              mscat32, connect, winmm.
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
#include <objidl.h>
#include <oaidl.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#if defined(_MSC_VER) && defined(_M_IX86)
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

static const GUID G_BOGUS         = { 0xDEADBEEF, 0x4242, 0x1040, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };
static const GUID G_IID_PropStore = { 0x886D8EEB, 0x8CF2, 0x4446, { 0x8D,0x02,0xCD,0xBA,0x1D,0xBD,0xCF,0x99 } };
static const GUID G_IID_XmlReader = { 0x7279FC81, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };
static const GUID G_IID_XmlWriter = { 0x7279FC88, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };
static const GUID G_IID_DbgClient = { 0x27FE5639, 0x8407, 0x4F47, { 0x83,0x64,0xEE,0x11,0x8F,0xB0,0x8A,0xC8 } };
static const GUID G_IID_IAcc      = { 0x618736E0, 0x3C3D, 0x11CF, { 0x81,0x0C,0x00,0xAA,0x00,0x38,0x9B,0x71 } };

/* ---- Shared dynamic imports ---- */
static WCHAR   g_tmp[MAX_PATH];
static HMODULE g_user32;
static HMODULE g_gdi32;
static HMODULE g_ole32;
static HMODULE g_oleaut32;
static HMODULE g_advapi32;

static HHOOK   (WINAPI *p_SetWindowsHookExW)(int, HOOKPROC, HINSTANCE, DWORD);
static BOOL    (WINAPI *p_UnhookWindowsHookEx)(HHOOK);
static LRESULT (WINAPI *p_CallNextHookEx)(HHOOK, int, WPARAM, LPARAM);
static HWND    (WINAPI *p_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static BOOL    (WINAPI *p_DestroyWindow)(HWND);
static LRESULT (WINAPI *p_SendMessageW)(HWND, UINT, WPARAM, LPARAM);
static HDC     (WINAPI *p_CreateCompatibleDC)(HDC);
static BOOL    (WINAPI *p_DeleteDC)(HDC);
static HGDIOBJ (WINAPI *p_GetStockObject)(int);
static HGDIOBJ (WINAPI *p_SelectObject)(HDC, HGDIOBJ);
static HRESULT (WINAPI *p_CoInitializeEx)(LPVOID, DWORD);
static void    (WINAPI *p_CoUninitialize)(void);
static void    (WINAPI *p_CoTaskMemFree)(LPVOID);
static void    (WINAPI *p_SysFreeString)(BSTR);
static UINT    (WINAPI *p_SysStringLen)(BSTR);
static BOOL    (WINAPI *p_AllocateAndInitializeSid)(PSID_IDENTIFIER_AUTHORITY, BYTE, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, PSID *);
static PVOID   (WINAPI *p_FreeSid)(PSID);

static HHOOK g_cbt_hook;

static LRESULT CALLBACK sw104_cbt_block(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND) return 1;
    return p_CallNextHookEx ? p_CallNextHookEx(g_cbt_hook, code, wp, lp) : 0;
}

static void cbt_arm(void)
{
    if (!g_cbt_hook && p_SetWindowsHookExW)
        g_cbt_hook = p_SetWindowsHookExW(WH_CBT, sw104_cbt_block, NULL, GetCurrentThreadId());
}

static void cbt_disarm(void)
{
    if (g_cbt_hook && p_UnhookWindowsHookEx) {
        p_UnhookWindowsHookEx(g_cbt_hook);
        g_cbt_hook = NULL;
    }
}

static void com_release(void *p)
{
    if (p) IUnknown_Release((IUnknown *)p);
}

static void common_init(void)
{
    DWORD n = GetTempPathW(MAX_PATH, g_tmp);
    if (!n || n >= MAX_PATH - 64) g_tmp[0] = 0;
    else if (g_tmp[n - 1] != L'\\') { g_tmp[n] = L'\\'; g_tmp[n + 1] = 0; }

    g_user32   = LoadLibraryA("user32.dll");
    g_gdi32    = LoadLibraryA("gdi32.dll");
    g_ole32    = LoadLibraryA("ole32.dll");
    g_oleaut32 = LoadLibraryA("oleaut32.dll");
    g_advapi32 = LoadLibraryA("advapi32.dll");

    LOAD(g_user32,   SetWindowsHookExW);
    LOAD(g_user32,   UnhookWindowsHookEx);
    LOAD(g_user32,   CallNextHookEx);
    LOAD(g_user32,   CreateWindowExW);
    LOAD(g_user32,   DestroyWindow);
    LOAD(g_user32,   SendMessageW);
    LOAD(g_gdi32,    CreateCompatibleDC);
    LOAD(g_gdi32,    DeleteDC);
    LOAD(g_gdi32,    GetStockObject);
    LOAD(g_gdi32,    SelectObject);
    LOAD(g_ole32,    CoInitializeEx);
    LOAD(g_ole32,    CoUninitialize);
    LOAD(g_ole32,    CoTaskMemFree);
    LOAD(g_oleaut32, SysFreeString);
    LOAD(g_oleaut32, SysStringLen);
    LOAD(g_advapi32, AllocateAndInitializeSid);
    LOAD(g_advapi32, FreeSid);

    if (p_CoInitializeEx) p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
}

static void common_cleanup(void)
{
    cbt_disarm();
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
            fn(op, a, b, c, d, v, sizeof(v));
            emit(k, v, "0", "-");
            STEP_END(k)
            cbt_disarm();
        }
    }
}

/* ============================================================================
 * DOMAIN 6: fuzz.s104_p3_net_sec (200 steps)
 * netapi32, wldap32, dhcpcsvc, dnsapi, httpapi, webservices, websocket,
 * wlanapi, iphlpapi, secur32, credui, winscard, authz, cryptsp, cryptui
 * ============================================================================ */

typedef struct {
    USHORT Major;
    USHORT Minor;
} S104_HTTPAPI_VER;

typedef struct {
    ULONG  bv_len;
    char  *bv_val;
} S104_BERVAL;

typedef struct {
    ULONG  length;
    WCHAR *chars;
} S104_WS_STRING;

typedef struct {
    DWORD          scheme;
    S104_WS_STRING host;
    USHORT         port;
    S104_WS_STRING portAsString;
    S104_WS_STRING path;
    S104_WS_STRING query;
    S104_WS_STRING fragment;
} S104_WS_HTTP_URL;

static struct {
    HMODULE m_net;
    HMODULE m_ldap;
    HMODULE m_dhcp;
    HMODULE m_dns;
    HMODULE m_http;
    HMODULE m_ws;
    HMODULE m_wsk;
    HMODULE m_wlan;
    HMODULE m_iphlp;
    HMODULE m_sec;
    HMODULE m_cred;
    HMODULE m_scard;
    HMODULE m_authz;
    HMODULE m_csp;
    HMODULE m_cui;
    int     http_ok;
} D6;

/* netapi32 */
static DWORD (WINAPI *p_NetApiBufferAllocate)(DWORD, LPVOID *);
static DWORD (WINAPI *p_NetApiBufferSize)(LPVOID, LPDWORD);
static DWORD (WINAPI *p_NetApiBufferReallocate)(LPVOID, DWORD, LPVOID *);
static DWORD (WINAPI *p_NetApiBufferFree)(LPVOID);
static DWORD (WINAPI *p_NetValidateName)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
static DWORD (WINAPI *p_NetWkstaGetInfo)(LPWSTR, DWORD, LPBYTE *);
static DWORD (WINAPI *p_NetServerGetInfo)(LPWSTR, DWORD, LPBYTE *);
static DWORD (WINAPI *p_NetGetJoinInformation)(LPCWSTR, LPWSTR *, DWORD *);

/* wldap32 (__cdecl!) */
static ULONG  (__cdecl *p_LdapMapErrorToWin32)(ULONG);
static PWCHAR (__cdecl *p_ldap_err2stringW)(ULONG);
static void  *(__cdecl *p_ber_alloc_t)(int);
static void   (__cdecl *p_ber_free)(void *, int);
static int    (__cdecl *p_ber_printf)(void *, PSTR, ...);
static int    (__cdecl *p_ber_flatten)(void *, S104_BERVAL **);
static void   (__cdecl *p_ber_bvfree)(S104_BERVAL *);
static PWCHAR (__cdecl *p_ldap_dn2ufnW)(const PWCHAR);
static PWCHAR *(__cdecl *p_ldap_explode_dnW)(const PWCHAR, ULONG);
static ULONG  (__cdecl *p_ldap_value_freeW)(PWCHAR *);
static void   (__cdecl *p_ldap_memfreeW)(PWCHAR);

/* dhcpcsvc */
static DWORD (WINAPI *p_DhcpCApiInitialize)(LPDWORD);
static void  (WINAPI *p_DhcpCApiCleanup)(void);

/* dnsapi */
static DWORD (WINAPI *p_DnsValidateName_W)(LPCWSTR, int);
static DWORD (WINAPI *p_DnsValidateName_A)(LPCSTR, int);
static BOOL  (WINAPI *p_DnsNameCompare_W)(LPCWSTR, LPCWSTR);
static DWORD (WINAPI *p_DnsQueryConfig)(int, DWORD, LPCWSTR, PVOID, PVOID, PDWORD);

/* httpapi */
static ULONG (WINAPI *p_HttpInitialize)(S104_HTTPAPI_VER, ULONG, PVOID);
static ULONG (WINAPI *p_HttpTerminate)(ULONG, PVOID);
static ULONG (WINAPI *p_HttpCreateServerSession)(S104_HTTPAPI_VER, uint64_t *, ULONG);
static ULONG (WINAPI *p_HttpCloseServerSession)(uint64_t);
static ULONG (WINAPI *p_HttpCreateUrlGroup)(uint64_t, uint64_t *, ULONG);
static ULONG (WINAPI *p_HttpCloseUrlGroup)(uint64_t);

/* webservices */
static HRESULT (WINAPI *p_WsCreateHeap)(SIZE_T, SIZE_T, const void *, ULONG, void **, void *);
static HRESULT (WINAPI *p_WsResetHeap)(void *, void *);
static void    (WINAPI *p_WsFreeHeap)(void *);
static HRESULT (WINAPI *p_WsCreateError)(const void *, ULONG, void **);
static HRESULT (WINAPI *p_WsResetError)(void *);
static void    (WINAPI *p_WsFreeError)(void *);
static HRESULT (WINAPI *p_WsCreateReader)(const void *, ULONG, void **, void *);
static void    (WINAPI *p_WsFreeReader)(void *);
static HRESULT (WINAPI *p_WsCreateWriter)(const void *, ULONG, void **, void *);
static void    (WINAPI *p_WsFreeWriter)(void *);
static HRESULT (WINAPI *p_WsEncodeUrl)(const void *, ULONG, void *, S104_WS_STRING *, void *);
static HRESULT (WINAPI *p_WsDecodeUrl)(const S104_WS_STRING *, ULONG, void *, void **, void *);

/* websocket */
static HRESULT (WINAPI *p_WebSocketCreateClientHandle)(const void *, ULONG, void **);
static HRESULT (WINAPI *p_WebSocketCreateServerHandle)(const void *, ULONG, void **);
static void    (WINAPI *p_WebSocketAbortHandle)(void *);
static void    (WINAPI *p_WebSocketDeleteHandle)(void *);

/* wlanapi */
static DWORD (WINAPI *p_WlanOpenHandle)(DWORD, PVOID, PDWORD, PHANDLE);
static DWORD (WINAPI *p_WlanCloseHandle)(HANDLE, PVOID);
static DWORD (WINAPI *p_WlanEnumInterfaces)(HANDLE, PVOID, PVOID *);
static void  (WINAPI *p_WlanFreeMemory)(PVOID);

/* iphlpapi */
static DWORD (WINAPI *p_ConvertLengthToIpv4Mask)(ULONG, PULONG);
static DWORD (WINAPI *p_ConvertIpv4MaskToLength)(ULONG, PUINT8);
static DWORD (WINAPI *p_ConvertInterfaceIndexToLuid)(ULONG, uint64_t *);
static DWORD (WINAPI *p_ConvertInterfaceLuidToNameW)(const uint64_t *, LPWSTR, SIZE_T);

/* secur32 / credui / winscard / authz / cryptsp / cryptui */
static LONG  (WINAPI *p_EnumerateSecurityPackagesW)(PULONG, PVOID *);
static LONG  (WINAPI *p_QuerySecurityPackageInfoW)(LPWSTR, PVOID *);
static LONG  (WINAPI *p_FreeContextBuffer)(PVOID);
static DWORD (WINAPI *p_CredUIParseUserNameW)(LPCWSTR, LPWSTR, ULONG, LPWSTR, ULONG);
static BOOL  (WINAPI *p_CredPackAuthenticationBufferW)(DWORD, LPWSTR, LPWSTR, PBYTE, DWORD *);
static BOOL  (WINAPI *p_CredUnPackAuthenticationBufferW)(DWORD, PVOID, DWORD, LPWSTR, DWORD *, LPWSTR, DWORD *, LPWSTR, DWORD *);
static LONG  (WINAPI *p_SCardEstablishContext)(DWORD, LPCVOID, LPCVOID, ULONG_PTR *);
static LONG  (WINAPI *p_SCardIsValidContext)(ULONG_PTR);
static LONG  (WINAPI *p_SCardReleaseContext)(ULONG_PTR);
static BOOL  (WINAPI *p_AuthzInitializeResourceManager)(DWORD, void *, void *, void *, LPCWSTR, HANDLE *);
static BOOL  (WINAPI *p_AuthzFreeResourceManager)(HANDLE);
static BOOL  (WINAPI *p_AuthzInitializeContextFromSid)(DWORD, PSID, HANDLE, PLARGE_INTEGER, LUID, PVOID, HANDLE *);
static BOOL  (WINAPI *p_AuthzFreeContext)(HANDLE);
static BOOL  (WINAPI *p_CryptAcquireContextW)(ULONG_PTR *, LPCWSTR, LPCWSTR, DWORD, DWORD);
static BOOL  (WINAPI *p_CryptReleaseContext)(ULONG_PTR, DWORD);
static BOOL  (WINAPI *p_CryptCreateHash)(ULONG_PTR, UINT, ULONG_PTR, DWORD, ULONG_PTR *);
static BOOL  (WINAPI *p_CryptHashData)(ULONG_PTR, const BYTE *, DWORD, DWORD);
static BOOL  (WINAPI *p_CryptGetHashParam)(ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD);
static BOOL  (WINAPI *p_CryptDestroyHash)(ULONG_PTR);
static BOOL  (WINAPI *p_CryptUIDlgViewContext)(DWORD, const void *, HWND, LPCWSTR, DWORD, void *);

static void d6_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)d;
    switch (op) {
    case 0: { /* netapi32: Buffer + ValidateName + Wksta/Server/Join */
        if (!p_NetApiBufferAllocate || !p_NetApiBufferFree) { snprintf(out, cap, "noexport"); return; }
        void *p = NULL, *p2 = NULL;
        DWORD sz = 0;
        DWORD r1 = p_NetApiBufferAllocate(64 + (a % 128), &p);
        DWORD r2 = (p && p_NetApiBufferSize) ? p_NetApiBufferSize(p, &sz) : 999;
        DWORD r3 = (p && p_NetApiBufferReallocate) ? p_NetApiBufferReallocate(p, 256, &p2) : 999;
        if (p2) p_NetApiBufferFree(p2); else if (p) p_NetApiBufferFree(p);
        static const WCHAR *nms[] = { L"WORKSTATION1", L"", L"bad/name", L"host.example.com" };
        static const DWORD valid_tys[] = { 5u /* NetSetupDnsMachine */, 0u, 99u };
        DWORD nidx = b % 4;
        /* Only pass syntax-only (5) or invalid types for valid names; never trigger live NetBIOS/DC queries (1..4). */
        DWORD nty = (nidx == 1 || nidx == 2) ? (1u + (c % 5u)) : valid_tys[c % 3u];
        DWORD r4 = p_NetValidateName ? p_NetValidateName(NULL, nms[nidx], NULL, NULL, nty) : 999;
        LPBYTE wi = NULL;
        DWORD r5 = p_NetWkstaGetInfo ? p_NetWkstaGetInfo(NULL, (a & 1) ? 100 : 999, &wi) : 999;
        if (wi) p_NetApiBufferFree(wi);
        LPWSTR jn = NULL; DWORD jt = 0;
        DWORD r6 = p_NetGetJoinInformation ? p_NetGetJoinInformation(NULL, &jn, &jt) : 999;
        if (jn) p_NetApiBufferFree(jn);
        snprintf(out, cap, "net:%lu:%lu:%lu:%lu:%lu:%lu:%lu", H(r1), H(r2), H(sz), H(r3), H(r4), H(r5), H(r6));
        return;
    }
    case 1: { /* wldap32 (__cdecl): MapError + err2string + BER + dn2ufn + explode_dn */
        if (!p_LdapMapErrorToWin32 || !p_ber_alloc_t) { snprintf(out, cap, "noexport"); return; }
        ULONG ec = a % 90;
        ULONG w32 = p_LdapMapErrorToWin32(ec);
        PWCHAR es = p_ldap_err2stringW ? p_ldap_err2stringW(ec) : NULL;
        void *ber = p_ber_alloc_t(1 /* LBER_USE_DER */);
        int bp = -1, bf = -1;
        ULONG blen = 0;
        if (ber && p_ber_printf && p_ber_flatten) {
            bp = p_ber_printf(ber, "{is}", (int)(b % 100), "titania");
            S104_BERVAL *bv = NULL;
            bf = p_ber_flatten(ber, &bv);
            if (bv) { blen = bv->bv_len; if (p_ber_bvfree) p_ber_bvfree(bv); }
            p_ber_free(ber, 1);
        }
        static WCHAR dn[] = L"cn=Alice,ou=Eng,dc=example,dc=com";
        PWCHAR ufn = p_ldap_dn2ufnW ? p_ldap_dn2ufnW(dn) : NULL;
        int uok = (ufn != NULL && ufn[0] != 0);
        if (ufn && p_ldap_memfreeW) p_ldap_memfreeW(ufn);
        PWCHAR *ex = p_ldap_explode_dnW ? p_ldap_explode_dnW(dn, c & 1) : NULL;
        int excnt = 0;
        if (ex) { while (ex[excnt]) excnt++; if (p_ldap_value_freeW) p_ldap_value_freeW(ex); }
        snprintf(out, cap, "ldap:%lu:%d:%d:%d:%lu:%d:%d", H(w32), es != NULL, bp >= 0, bf, H(blen), uok, excnt);
        return;
    }
    case 2: { /* dhcpcsvc + dnsapi */
        DWORD dver = 0;
        DWORD r_dh = p_DhcpCApiInitialize ? p_DhcpCApiInitialize(&dver) : 999;
        if (r_dh == 0 && p_DhcpCApiCleanup) p_DhcpCApiCleanup();
        static const WCHAR *hosts[] = { L"example.com", L"bad host!", L"sub_1.test.local", L"", L"127.0.0.1" };
        DWORD r_dv = p_DnsValidateName_W ? p_DnsValidateName_W(hosts[a % 5], (int)(b % 4)) : 999;
        BOOL  r_dc = p_DnsNameCompare_W ? p_DnsNameCompare_W(L"Example.COM.", L"example.com") : -1;
        DWORD cb = 0;
        DWORD r_dq = p_DnsQueryConfig ? p_DnsQueryConfig((c & 1) ? 0 : 999, 0, NULL, NULL, NULL, &cb) : 999;
        snprintf(out, cap, "dns:%lu:%lu:%lu:%d:%lu:%d", H(r_dh), H(dver), H(r_dv), r_dc ? 1 : 0, H(r_dq), cb > 0);
        return;
    }
    case 3: { /* httpapi: ServerSession + UrlGroup */
        if (!D6.http_ok || !p_HttpCreateServerSession || !p_HttpCloseServerSession) { snprintf(out, cap, "nohttp"); return; }
        S104_HTTPAPI_VER v = { (USHORT)((a % 3 == 0) ? 9 : 2), 0 };
        uint64_t sid = 0, ugid = 0;
        ULONG r1 = p_HttpCreateServerSession(v, &sid, 0);
        ULONG r2 = (r1 == NO_ERROR && p_HttpCreateUrlGroup) ? p_HttpCreateUrlGroup(sid, &ugid, 0) : 999;
        ULONG r3 = (ugid && p_HttpCloseUrlGroup) ? p_HttpCloseUrlGroup(ugid) : (p_HttpCloseUrlGroup ? p_HttpCloseUrlGroup(0) : 999);
        ULONG r4 = sid ? p_HttpCloseServerSession(sid) : p_HttpCloseServerSession(0);
        snprintf(out, cap, "http:%lu:%lu:%lu:%lu", H(r1), H(r2), H(r3), H(r4));
        return;
    }
    case 4: { /* webservices: Heap + Error + Reader/Writer + EncodeUrl/DecodeUrl */
        if (!p_WsCreateHeap || !p_WsCreateError || !p_WsFreeHeap || !p_WsFreeError) { snprintf(out, cap, "noexport"); return; }
        void *err = NULL, *heap = NULL, *rdr = NULL, *wtr = NULL;
        HRESULT h1 = p_WsCreateError(NULL, 0, &err);
        HRESULT h2 = p_WsCreateHeap(65536, 4096, NULL, 0, &heap, err);
        HRESULT h3 = p_WsCreateReader ? p_WsCreateReader(NULL, 0, &rdr, err) : E_NOTIMPL;
        HRESULT h4 = p_WsCreateWriter ? p_WsCreateWriter(NULL, 0, &wtr, err) : E_NOTIMPL;
        HRESULT h5 = E_NOTIMPL, h6 = E_NOTIMPL;
        if (heap && p_WsEncodeUrl && p_WsDecodeUrl) {
            static WCHAR hostw[] = L"example.com", pathw[] = L"/api/v1";
            S104_WS_HTTP_URL u;
            memset(&u, 0, sizeof(u));
            u.scheme = (a & 1) ? 0 /* HTTP */ : 1 /* HTTPS */;
            u.host.chars = hostw; u.host.length = 11;
            u.port = (a & 1) ? 80 : 443;
            u.path.chars = pathw; u.path.length = 7;
            S104_WS_STRING enc = { 0, NULL };
            h5 = p_WsEncodeUrl(&u, 0, heap, &enc, err);
            void *dec = NULL;
            if (SUCCEEDED(h5) && enc.chars) h6 = p_WsDecodeUrl(&enc, 0, heap, &dec, err);
        }
        if (wtr && p_WsFreeWriter) p_WsFreeWriter(wtr);
        if (rdr && p_WsFreeReader) p_WsFreeReader(rdr);
        if (heap) { if (p_WsResetHeap) p_WsResetHeap(heap, err); p_WsFreeHeap(heap); }
        if (err)  { if (p_WsResetError) p_WsResetError(err); p_WsFreeError(err); }
        snprintf(out, cap, "ws:%08lX:%08lX:%08lX:%08lX:%08lX:%08lX", H(h1), H(h2), H(h3), H(h4), H(h5), H(h6));
        return;
    }
    case 5: { /* websocket + wlanapi */
        void *hc = NULL, *hs = NULL;
        HRESULT r1 = p_WebSocketCreateClientHandle ? p_WebSocketCreateClientHandle(NULL, 0, (a % 5 == 0) ? NULL : &hc) : E_NOTIMPL;
        HRESULT r2 = p_WebSocketCreateServerHandle ? p_WebSocketCreateServerHandle(NULL, 0, (a % 5 == 1) ? NULL : &hs) : E_NOTIMPL;
        if (hc) { if (p_WebSocketAbortHandle) p_WebSocketAbortHandle(hc); if (p_WebSocketDeleteHandle) p_WebSocketDeleteHandle(hc); }
        if (hs) { if (p_WebSocketAbortHandle) p_WebSocketAbortHandle(hs); if (p_WebSocketDeleteHandle) p_WebSocketDeleteHandle(hs); }
        DWORD neg = 0, r3 = 999, r4 = 999;
        HANDLE hw = NULL;
        if (p_WlanOpenHandle) {
            r3 = p_WlanOpenHandle(2, NULL, &neg, &hw);
            if (r3 == ERROR_SUCCESS && hw) {
                PVOID il = NULL;
                r4 = p_WlanEnumInterfaces ? p_WlanEnumInterfaces(hw, NULL, &il) : 999;
                if (il && p_WlanFreeMemory) p_WlanFreeMemory(il);
                if (p_WlanCloseHandle) p_WlanCloseHandle(hw, NULL);
            }
        }
        snprintf(out, cap, "wskw:%08lX:%08lX:%lu:%lu", H(r1), H(r2), H(r3), H(r4));
        return;
    }
    case 6: { /* iphlpapi extra: Mask + Luid conversions */
        ULONG mask = 0;
        UINT8 len = 255;
        ULONG inlen = a % 35; /* 0..32 valid, 33..34 invalid */
        DWORD r1 = p_ConvertLengthToIpv4Mask ? p_ConvertLengthToIpv4Mask(inlen, &mask) : 999;
        DWORD r2 = p_ConvertIpv4MaskToLength ? p_ConvertIpv4MaskToLength(r1 == 0 ? mask : 0x12345678u, &len) : 999;
        uint64_t luid = 0;
        DWORD r3 = p_ConvertInterfaceIndexToLuid ? p_ConvertInterfaceIndexToLuid((b & 1) ? 1u : 99999u, &luid) : 999;
        WCHAR nm[128] = L"";
        DWORD r4 = (r3 == 0 && p_ConvertInterfaceLuidToNameW) ? p_ConvertInterfaceLuidToNameW(&luid, nm, 128) : 999;
        snprintf(out, cap, "iphlp:%lu:%lu:%08lX:%lu:%u:%lu:%lu", H(inlen), H(r1), H(mask), H(r2), (unsigned)len, H(r3), H(r4));
        return;
    }
    case 7: { /* secur32 + credui */
        ULONG npkg = 0;
        PVOID pkgs = NULL;
        LONG r1 = p_EnumerateSecurityPackagesW ? p_EnumerateSecurityPackagesW(&npkg, &pkgs) : -1;
        if (pkgs && p_FreeContextBuffer) p_FreeContextBuffer(pkgs);
        static WCHAR pk0[] = L"NTLM", pk1[] = L"Negotiate", pk2[] = L"NoSuchPkg104";
        PVOID pinfo = NULL;
        LONG r2 = p_QuerySecurityPackageInfoW ? p_QuerySecurityPackageInfoW((a % 3 == 0) ? pk0 : ((a % 3 == 1) ? pk1 : pk2), &pinfo) : -1;
        if (pinfo && p_FreeContextBuffer) p_FreeContextBuffer(pinfo);
        WCHAR usr[64] = L"", dom[64] = L"";
        DWORD r3 = p_CredUIParseUserNameW ? p_CredUIParseUserNameW((b & 1) ? L"CORP\\alice" : L"bob@corp.local", usr, 64, dom, 64) : 999;
        BYTE pbuf[256];
        DWORD pcb = sizeof(pbuf);
        BOOL r4 = p_CredPackAuthenticationBufferW ? p_CredPackAuthenticationBufferW(0, L"alice", L"pw123", pbuf, &pcb) : -1;
        WCHAR u2[64] = L"", d2[64] = L"", pw2[64] = L"";
        DWORD u2l = 64, d2l = 64, p2l = 64;
        BOOL r5 = (r4 && p_CredUnPackAuthenticationBufferW) ? p_CredUnPackAuthenticationBufferW(0, pbuf, pcb, u2, &u2l, d2, &d2l, pw2, &p2l) : -1;
        snprintf(out, cap, "secc:%08lX:%d:%08lX:%lu:%d:%d:%d", H(r1), npkg > 0, H(r2), H(r3), r4 ? 1 : 0, r5 ? 1 : 0, wcscmp(u2, L"alice") == 0);
        return;
    }
    case 8: { /* winscard + authz */
        ULONG_PTR sc = 0;
        LONG r1 = p_SCardEstablishContext ? p_SCardEstablishContext((a & 1) ? 0 /* USER */ : 99, NULL, NULL, &sc) : -1;
        LONG r2 = (r1 == 0 && p_SCardIsValidContext) ? p_SCardIsValidContext(sc) : -1;
        LONG r3 = (r1 == 0 && p_SCardReleaseContext) ? p_SCardReleaseContext(sc) : -1;
        HANDLE rm = NULL, ac = NULL;
        BOOL b1 = p_AuthzInitializeResourceManager ? p_AuthzInitializeResourceManager(1 /* NO_AUDIT */, NULL, NULL, NULL, L"Titania104", &rm) : -1;
        BOOL b2 = FALSE;
        if (b1 && rm && p_AuthzInitializeContextFromSid && p_AllocateAndInitializeSid && p_FreeSid) {
            SID_IDENTIFIER_AUTHORITY world = { { 0, 0, 0, 0, 0, 1 } };
            PSID sid = NULL;
            if (p_AllocateAndInitializeSid(&world, 1, 0, 0, 0, 0, 0, 0, 0, 0, &sid) && sid) {
                LUID luid = { 0, 0 };
                b2 = p_AuthzInitializeContextFromSid(0, sid, rm, NULL, luid, NULL, &ac);
                p_FreeSid(sid);
            }
        }
        if (ac && p_AuthzFreeContext) p_AuthzFreeContext(ac);
        if (rm && p_AuthzFreeResourceManager) p_AuthzFreeResourceManager(rm);
        snprintf(out, cap, "scaz:%08lX:%08lX:%08lX:%d:%d", H(r1), H(r2), H(r3), b1 ? 1 : 0, b2 ? 1 : 0);
        return;
    }
    case 9: { /* cryptsp + cryptui (invalid context with CBT hook -> zero UI) */
        cbt_arm();
        ULONG_PTR prov = 0, hash = 0;
        BOOL r1 = p_CryptAcquireContextW ? p_CryptAcquireContextW(&prov, NULL, NULL, 24 /* PROV_RSA_AES */, 0xF0000000u /* VERIFYCONTEXT */) : -1;
        BOOL r2 = (r1 && p_CryptCreateHash) ? p_CryptCreateHash(prov, 0x800Cu /* CALG_SHA_256 */, 0, 0, &hash) : FALSE;
        BYTE msg[] = "titania-wave22";
        BOOL r3 = (r2 && p_CryptHashData) ? p_CryptHashData(hash, msg, 14, 0) : FALSE;
        BYTE dig[32];
        DWORD dlen = sizeof(dig);
        memset(dig, 0, sizeof(dig));
        BOOL r4 = (r3 && p_CryptGetHashParam) ? p_CryptGetHashParam(hash, 2 /* HP_HASHVAL */, dig, &dlen, 0) : FALSE;
        if (hash && p_CryptDestroyHash) p_CryptDestroyHash(hash);
        if (prov && p_CryptReleaseContext) p_CryptReleaseContext(prov, 0);
        BOOL r5 = p_CryptUIDlgViewContext ? p_CryptUIDlgViewContext(0, NULL, NULL, NULL, 0, NULL) : -1;
        snprintf(out, cap, "csp:%d:%d:%d:%d:%02X%02X:%d", r1 ? 1 : 0, r2 ? 1 : 0, r3 ? 1 : 0, r4 ? 1 : 0, dig[0], dig[1], r5 ? 1 : 0);
        return;
    }
    }
}

static void fuzz_s104_p3_net_sec(void)
{
    int ok;
    memset(&D6, 0, sizeof(D6));
    GUARD_TRY
    D6.m_net   = LoadLibraryA("netapi32.dll");
    D6.m_ldap  = LoadLibraryA("wldap32.dll");
    D6.m_dhcp  = LoadLibraryA("dhcpcsvc.dll");
    D6.m_dns   = LoadLibraryA("dnsapi.dll");
    D6.m_http  = LoadLibraryA("httpapi.dll");
    D6.m_ws    = LoadLibraryA("webservices.dll");
    D6.m_wsk   = LoadLibraryA("websocket.dll");
    D6.m_wlan  = LoadLibraryA("wlanapi.dll");
    D6.m_iphlp = LoadLibraryA("iphlpapi.dll");
    D6.m_sec   = LoadLibraryA("secur32.dll");
    D6.m_cred  = LoadLibraryA("credui.dll");
    D6.m_scard = LoadLibraryA("winscard.dll");
    D6.m_authz = LoadLibraryA("authz.dll");
    D6.m_csp   = LoadLibraryA("cryptsp.dll");
    D6.m_cui   = LoadLibraryA("cryptui.dll");

    LOAD(D6.m_net, NetApiBufferAllocate);
    LOAD(D6.m_net, NetApiBufferSize);
    LOAD(D6.m_net, NetApiBufferReallocate);
    LOAD(D6.m_net, NetApiBufferFree);
    LOAD(D6.m_net, NetValidateName);
    LOAD(D6.m_net, NetWkstaGetInfo);
    LOAD(D6.m_net, NetServerGetInfo);
    LOAD(D6.m_net, NetGetJoinInformation);

    LOAD(D6.m_ldap, LdapMapErrorToWin32);
    LOAD(D6.m_ldap, ldap_err2stringW);
    LOAD(D6.m_ldap, ber_alloc_t);
    LOAD(D6.m_ldap, ber_free);
    LOAD(D6.m_ldap, ber_printf);
    LOAD(D6.m_ldap, ber_flatten);
    LOAD(D6.m_ldap, ber_bvfree);
    LOAD(D6.m_ldap, ldap_dn2ufnW);
    LOAD(D6.m_ldap, ldap_explode_dnW);
    LOAD(D6.m_ldap, ldap_value_freeW);
    LOAD(D6.m_ldap, ldap_memfreeW);

    LOAD(D6.m_dhcp, DhcpCApiInitialize);
    LOAD(D6.m_dhcp, DhcpCApiCleanup);

    LOAD(D6.m_dns, DnsValidateName_W);
    LOAD(D6.m_dns, DnsValidateName_A);
    LOAD(D6.m_dns, DnsNameCompare_W);
    LOAD(D6.m_dns, DnsQueryConfig);

    LOAD(D6.m_http, HttpInitialize);
    LOAD(D6.m_http, HttpTerminate);
    LOAD(D6.m_http, HttpCreateServerSession);
    LOAD(D6.m_http, HttpCloseServerSession);
    LOAD(D6.m_http, HttpCreateUrlGroup);
    LOAD(D6.m_http, HttpCloseUrlGroup);

    LOAD(D6.m_ws, WsCreateHeap);
    LOAD(D6.m_ws, WsResetHeap);
    LOAD(D6.m_ws, WsFreeHeap);
    LOAD(D6.m_ws, WsCreateError);
    LOAD(D6.m_ws, WsResetError);
    LOAD(D6.m_ws, WsFreeError);
    LOAD(D6.m_ws, WsCreateReader);
    LOAD(D6.m_ws, WsFreeReader);
    LOAD(D6.m_ws, WsCreateWriter);
    LOAD(D6.m_ws, WsFreeWriter);
    LOAD(D6.m_ws, WsEncodeUrl);
    LOAD(D6.m_ws, WsDecodeUrl);

    LOAD(D6.m_wsk, WebSocketCreateClientHandle);
    LOAD(D6.m_wsk, WebSocketCreateServerHandle);
    LOAD(D6.m_wsk, WebSocketAbortHandle);
    LOAD(D6.m_wsk, WebSocketDeleteHandle);

    LOAD(D6.m_wlan, WlanOpenHandle);
    LOAD(D6.m_wlan, WlanCloseHandle);
    LOAD(D6.m_wlan, WlanEnumInterfaces);
    LOAD(D6.m_wlan, WlanFreeMemory);

    LOAD(D6.m_iphlp, ConvertLengthToIpv4Mask);
    LOAD(D6.m_iphlp, ConvertIpv4MaskToLength);
    LOAD(D6.m_iphlp, ConvertInterfaceIndexToLuid);
    LOAD(D6.m_iphlp, ConvertInterfaceLuidToNameW);

    LOAD(D6.m_sec, EnumerateSecurityPackagesW);
    LOAD(D6.m_sec, QuerySecurityPackageInfoW);
    LOAD(D6.m_sec, FreeContextBuffer);
    LOAD(D6.m_cred, CredUIParseUserNameW);
    LOAD(D6.m_cred, CredPackAuthenticationBufferW);
    LOAD(D6.m_cred, CredUnPackAuthenticationBufferW);
    LOAD(D6.m_scard, SCardEstablishContext);
    LOAD(D6.m_scard, SCardIsValidContext);
    LOAD(D6.m_scard, SCardReleaseContext);
    LOAD(D6.m_authz, AuthzInitializeResourceManager);
    LOAD(D6.m_authz, AuthzFreeResourceManager);
    LOAD(D6.m_authz, AuthzInitializeContextFromSid);
    LOAD(D6.m_authz, AuthzFreeContext);
    LOAD(D6.m_csp, CryptAcquireContextW);
    LOAD(D6.m_csp, CryptReleaseContext);
    LOAD(D6.m_csp, CryptCreateHash);
    LOAD(D6.m_csp, CryptHashData);
    LOAD(D6.m_csp, CryptGetHashParam);
    LOAD(D6.m_csp, CryptDestroyHash);
    LOAD(D6.m_cui, CryptUIDlgViewContext);

    if (p_HttpInitialize) {
        S104_HTTPAPI_VER v = { 2, 0 };
        if (p_HttpInitialize(v, 1 /* HTTP_INITIALIZE_SERVER */, NULL) == NO_ERROR)
            D6.http_ok = 1;
    }
    GUARD_END

    ok = (D6.m_net || D6.m_ldap || D6.m_dns || D6.m_ws || D6.m_sec);
    run_domain("s104_p3_net_sec", 0x1040606ULL, 10, ok, "nodll", d6_step);

    GUARD_TRY
    if (D6.http_ok && p_HttpTerminate) p_HttpTerminate(1, NULL);
    GUARD_END
}

/* ============================================================================
 * DOMAIN 7: fuzz.s104_p3_shell_msi (200 steps)
 * msi, cabinet, newdev, wevtapi, wtsapi32, mpr, sfc/sfc_os, rstrtmgr, ktmw32, tdh, pdh
 * ============================================================================ */

typedef struct {
    LPWSTR szMachineName;
    LPWSTR szObjectName;
    LPWSTR szInstanceName;
    LPWSTR szParentInstance;
    DWORD  dwInstanceIndex;
    LPWSTR szCounterName;
} S104_PDH_ELEMSW;

_Static_assert(sizeof(S104_PDH_ELEMSW) == (sizeof(void *) == 8 ? 48 : 24), "PDH_ELEMS size");

static void * __cdecl s104_fdi_alloc(ULONG cb) { return malloc(cb); }
static void   __cdecl s104_fdi_free(void *p) { free(p); }
static INT_PTR __cdecl s104_fdi_open(LPSTR p, int f, int m) { (void)p; (void)f; (void)m; return -1; }
static UINT   __cdecl s104_fdi_read(INT_PTR h, void *b, UINT cb) { (void)h; (void)b; (void)cb; return 0; }
static UINT   __cdecl s104_fdi_write(INT_PTR h, void *b, UINT cb) { (void)h; (void)b; (void)cb; return 0; }
static int    __cdecl s104_fdi_close(INT_PTR h) { (void)h; return 0; }
static LONG   __cdecl s104_fdi_seek(INT_PTR h, LONG d, int w) { (void)h; (void)d; (void)w; return -1; }

static struct {
    HMODULE m_msi;
    HMODULE m_cab;
    HMODULE m_ndev;
    HMODULE m_wevt;
    HMODULE m_wts;
    HMODULE m_mpr;
    HMODULE m_sfc;
    HMODULE m_sfcos;
    HMODULE m_rm;
    HMODULE m_ktm;
    HMODULE m_tdh;
    HMODULE m_pdh;
} D7;

/* msi */
static int    (WINAPI *p_MsiSetInternalUI)(int, HWND *);
static DWORD  (WINAPI *p_MsiCreateRecord)(UINT);
static UINT   (WINAPI *p_MsiCloseHandle)(DWORD);
static UINT   (WINAPI *p_MsiRecordSetStringW)(DWORD, UINT, LPCWSTR);
static UINT   (WINAPI *p_MsiRecordGetStringW)(DWORD, UINT, LPWSTR, LPDWORD);
static UINT   (WINAPI *p_MsiRecordSetInteger)(DWORD, UINT, int);
static int    (WINAPI *p_MsiRecordGetInteger)(DWORD, UINT);
static UINT   (WINAPI *p_MsiRecordGetFieldCount)(DWORD);
static UINT   (WINAPI *p_MsiRecordDataSize)(DWORD, UINT);
static UINT   (WINAPI *p_MsiFormatRecordW)(DWORD, DWORD, LPWSTR, LPDWORD);
static UINT   (WINAPI *p_MsiGetProductInfoW)(LPCWSTR, LPCWSTR, LPWSTR, LPDWORD);
static UINT   (WINAPI *p_MsiOpenDatabaseW)(LPCWSTR, LPCWSTR, DWORD *);

/* cabinet */
static BOOL   (WINAPI *p_CreateCompressor)(DWORD, void *, HANDLE *);
static BOOL   (WINAPI *p_Compress)(HANDLE, LPCVOID, SIZE_T, PVOID, SIZE_T, PSIZE_T);
static BOOL   (WINAPI *p_CloseCompressor)(HANDLE);
static BOOL   (WINAPI *p_CreateDecompressor)(DWORD, void *, HANDLE *);
static BOOL   (WINAPI *p_Decompress)(HANDLE, LPCVOID, SIZE_T, PVOID, SIZE_T, PSIZE_T);
static BOOL   (WINAPI *p_CloseDecompressor)(HANDLE);
static void  *(__cdecl *p_FDICreate)(void *, void *, void *, void *, void *, void *, void *, int, void *);
static BOOL   (__cdecl *p_FDIDestroy)(void *);

/* newdev */
static BOOL   (WINAPI *p_UpdateDriverForPlugAndPlayDevicesW)(HWND, LPCWSTR, LPCWSTR, DWORD, PBOOL);

/* wevtapi */
static HANDLE (WINAPI *p_EvtCreateBookmark)(LPCWSTR);
static HANDLE (WINAPI *p_EvtOpenChannelEnum)(HANDLE, DWORD);
static BOOL   (WINAPI *p_EvtNextChannelPath)(HANDLE, DWORD, LPWSTR, PDWORD);
static HANDLE (WINAPI *p_EvtCreateRenderContext)(DWORD, LPCWSTR *, DWORD);
static BOOL   (WINAPI *p_EvtClose)(HANDLE);

/* wtsapi32 */
static BOOL   (WINAPI *p_WTSEnumerateSessionsW)(HANDLE, DWORD, DWORD, void **, DWORD *);
static BOOL   (WINAPI *p_WTSQuerySessionInformationW)(HANDLE, DWORD, int, LPWSTR *, DWORD *);
static void   (WINAPI *p_WTSFreeMemory)(PVOID);

/* mpr */
static DWORD  (WINAPI *p_WNetGetConnectionW)(LPCWSTR, LPWSTR, LPDWORD);
static DWORD  (WINAPI *p_WNetGetProviderNameW)(DWORD, LPWSTR, LPDWORD);
static DWORD  (WINAPI *p_WNetGetLastErrorW)(LPDWORD, LPWSTR, DWORD, LPWSTR, DWORD);

/* sfc / sfc_os */
static BOOL   (WINAPI *p_SfcIsFileProtected)(HANDLE, LPCWSTR);
static BOOL   (WINAPI *p_SfcIsKeyProtected)(HKEY, LPCWSTR, REGSAM);

/* rstrtmgr */
static DWORD  (WINAPI *p_RmStartSession)(DWORD *, DWORD, WCHAR *);
static DWORD  (WINAPI *p_RmRegisterResources)(DWORD, UINT, LPCWSTR *, UINT, void *, UINT, LPCWSTR *);
static DWORD  (WINAPI *p_RmGetList)(DWORD, UINT *, UINT *, void *, LPDWORD);
static DWORD  (WINAPI *p_RmEndSession)(DWORD);

/* ktmw32 */
static HANDLE (WINAPI *p_CreateTransaction)(LPSECURITY_ATTRIBUTES, LPGUID, DWORD, DWORD, DWORD, DWORD, LPWSTR);
static BOOL   (WINAPI *p_GetTransactionId)(HANDLE, LPGUID);
static BOOL   (WINAPI *p_CommitTransaction)(HANDLE);
static BOOL   (WINAPI *p_RollbackTransaction)(HANDLE);

/* tdh */
static ULONG  (WINAPI *p_TdhEnumerateProviders)(void *, ULONG *);
static ULONG  (WINAPI *p_TdhLoadManifest)(LPWSTR);

/* pdh */
static LONG   (WINAPI *p_PdhOpenQueryW)(LPCWSTR, DWORD_PTR, HANDLE *);
static LONG   (WINAPI *p_PdhCloseQuery)(HANDLE);
static LONG   (WINAPI *p_PdhValidatePathW)(LPCWSTR);
static LONG   (WINAPI *p_PdhParseCounterPathW)(LPCWSTR, S104_PDH_ELEMSW *, LPDWORD, DWORD);
static LONG   (WINAPI *p_PdhMakeCounterPathW)(S104_PDH_ELEMSW *, LPWSTR, LPDWORD, DWORD);
static LONG   (WINAPI *p_PdhLookupPerfNameByIndexW)(LPCWSTR, DWORD, LPWSTR, LPDWORD);

static void d7_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)d;
    switch (op) {
    case 0: { /* msi: Record + FormatRecord + GetProductInfo + OpenDatabase invalid */
        if (!p_MsiCreateRecord || !p_MsiCloseHandle) { snprintf(out, cap, "noexport"); return; }
        DWORD h = p_MsiCreateRecord(3);
        UINT r1 = p_MsiRecordSetStringW ? p_MsiRecordSetStringW(h, 0, L"K=[1],N=[2]") : 999;
        UINT r2 = p_MsiRecordSetStringW ? p_MsiRecordSetStringW(h, 1, L"Alpha") : 999;
        UINT r3 = p_MsiRecordSetInteger ? p_MsiRecordSetInteger(h, 2, (int)(a % 1000)) : 999;
        int iv  = p_MsiRecordGetInteger ? p_MsiRecordGetInteger(h, 2) : -1;
        UINT fc = p_MsiRecordGetFieldCount ? p_MsiRecordGetFieldCount(h) : 0;
        UINT ds = p_MsiRecordDataSize ? p_MsiRecordDataSize(h, 1) : 0;
        WCHAR fb[64] = L"";
        DWORD fsz = (b % 3 == 0) ? 0u : 64u;
        UINT rf = p_MsiFormatRecordW ? p_MsiFormatRecordW(0, h, (b % 3 == 0) ? NULL : fb, &fsz) : 999;
        p_MsiCloseHandle(h);
        DWORD db = 0;
        UINT ro = p_MsiOpenDatabaseW ? p_MsiOpenDatabaseW(L"Z:\\no_such_104.msi", (LPCWSTR)(uintptr_t)0, &db) : 999;
        if (db) p_MsiCloseHandle(db);
        WCHAR pb[32] = L""; DWORD pbs = 32;
        UINT rp = p_MsiGetProductInfoW ? p_MsiGetProductInfoW(L"{00000000-0000-0000-0000-000000000104}", L"InstalledProductName", pb, &pbs) : 999;
        snprintf(out, cap, "msi:%u:%u:%u:%d:%u:%u:%u:%lu:%u:%u", r1, r2, r3, iv, fc, ds, rf, H(fsz), ro, rp);
        return;
    }
    case 1: { /* cabinet: Compressor + Decompressor round-trip + FDI (__cdecl) */
        static const DWORD algos[] = { 2 /* MSZIP */, 3 /* XPRESS */, 4 /* XPRESS_HUFF */, 5 /* LZMS */, 99 };
        DWORD alg = algos[a % 5];
        HANDLE hc = NULL, hd = NULL;
        BOOL r1 = p_CreateCompressor ? p_CreateCompressor(alg, NULL, &hc) : -1;
        BYTE src[128], cmp[512], dst[128];
        SIZE_T i, clen = 0, dlen = 0;
        for (i = 0; i < sizeof(src); i++) src[i] = (BYTE)((i % 16) + 'A');
        BOOL r2 = (r1 && hc && p_Compress) ? p_Compress(hc, src, sizeof(src), cmp, sizeof(cmp), &clen) : FALSE;
        BOOL r3 = p_CreateDecompressor ? p_CreateDecompressor(alg, NULL, &hd) : -1;
        BOOL r4 = (r2 && r3 && hd && p_Decompress) ? p_Decompress(hd, cmp, clen, dst, sizeof(dst), &dlen) : FALSE;
        int eq = (r4 && dlen == sizeof(src) && memcmp(src, dst, sizeof(src)) == 0);
        if (hc && p_CloseCompressor) p_CloseCompressor(hc);
        if (hd && p_CloseDecompressor) p_CloseDecompressor(hd);
        int fdi_ok = -1;
        if (p_FDICreate && p_FDIDestroy) {
            int erf[4] = { 0, 0, 0, 0 };
            void *hf = p_FDICreate((void *)s104_fdi_alloc, (void *)s104_fdi_free, (void *)s104_fdi_open,
                                   (void *)s104_fdi_read, (void *)s104_fdi_write, (void *)s104_fdi_close,
                                   (void *)s104_fdi_seek, 1 /* cpu80386 */, erf);
            fdi_ok = (hf != NULL);
            if (hf) p_FDIDestroy(hf);
        }
        snprintf(out, cap, "cab:%lu:%d:%d:%d:%d:%d:%d", H(alg), r1 ? 1 : 0, r2 ? 1 : 0, r3 ? 1 : 0, r4 ? 1 : 0, eq, fdi_ok);
        return;
    }
    case 2: { /* newdev + sfc + sfc_os */
        SetLastError(0);
        BOOL r1 = p_UpdateDriverForPlugAndPlayDevicesW ? p_UpdateDriverForPlugAndPlayDevicesW(NULL, NULL, NULL, 0, NULL) : -1;
        DWORD e1 = GetLastError();
        BOOL r2 = p_SfcIsFileProtected ? p_SfcIsFileProtected(NULL, (a & 1) ? L"C:\\Windows\\System32\\kernel32.dll" : L"Z:\\no_such_104.dll") : -1;
        BOOL r3 = p_SfcIsKeyProtected ? p_SfcIsKeyProtected(HKEY_LOCAL_MACHINE, (b & 1) ? L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion" : L"SOFTWARE\\NoSuchKey104", 0) : -1;
        snprintf(out, cap, "ndsfc:%d:%lu:%d:%d", r1 ? 1 : 0, H(e1), r2 ? 1 : 0, r3 ? 1 : 0);
        return;
    }
    case 3: { /* wevtapi: Bookmark + ChannelEnum + RenderContext */
        if (!p_EvtClose) { snprintf(out, cap, "noexport"); return; }
        SetLastError(0);
        HANDLE bm = p_EvtCreateBookmark ? p_EvtCreateBookmark((a & 1) ? NULL : L"<badxml") : NULL;
        DWORD e1 = GetLastError();
        if (bm) p_EvtClose(bm);
        HANDLE ce = p_EvtOpenChannelEnum ? p_EvtOpenChannelEnum(NULL, 0) : NULL;
        WCHAR ch[128] = L"";
        DWORD used = 0;
        BOOL rnext = (ce && p_EvtNextChannelPath) ? p_EvtNextChannelPath(ce, (b & 1) ? 0u : 128u, (b & 1) ? NULL : ch, &used) : FALSE;
        if (ce) p_EvtClose(ce);
        HANDLE rc = p_EvtCreateRenderContext ? p_EvtCreateRenderContext(0, NULL, (c & 1) ? 1 /* EvtRenderContextSystem */ : 99u) : NULL;
        if (rc) p_EvtClose(rc);
        snprintf(out, cap, "wevt:%d:%lu:%d:%d:%d:%d", bm != NULL, H(e1), ce != NULL, rnext ? 1 : 0, used > 0, rc != NULL);
        return;
    }
    case 4: { /* wtsapi32: EnumerateSessions + QuerySessionInformation */
        if (!p_WTSEnumerateSessionsW || !p_WTSQuerySessionInformationW || !p_WTSFreeMemory) { snprintf(out, cap, "noexport"); return; }
        void *sess = NULL;
        DWORD cnt = 0;
        BOOL r1 = p_WTSEnumerateSessionsW(NULL, 0, (a % 3 == 0) ? 99u : 1u, &sess, &cnt);
        if (sess) p_WTSFreeMemory(sess);
        LPWSTR pbuf = NULL;
        DWORD cbb = 0;
        int cls = (b % 3 == 0) ? 8 /* WTSConnectState */ : ((b % 3 == 1) ? 16 /* WTSClientProtocolType */ : 999);
        BOOL r2 = p_WTSQuerySessionInformationW(NULL, (DWORD)-1 /* WTS_CURRENT_SESSION */, cls, &pbuf, &cbb);
        if (pbuf) p_WTSFreeMemory(pbuf);
        snprintf(out, cap, "wts:%d:%d:%d:%d", r1 ? 1 : 0, cnt > 0, r2 ? 1 : 0, cbb > 0);
        return;
    }
    case 5: { /* mpr: WNetGetConnectionW + WNetGetProviderNameW + WNetGetLastErrorW */
        WCHAR buf[128] = L"";
        DWORD cch = (a % 3 == 0) ? 0u : 128u;
        DWORD r1 = p_WNetGetConnectionW ? p_WNetGetConnectionW((b & 1) ? L"Q:" : NULL, buf, &cch) : 999;
        DWORD cch2 = (a % 3 == 0) ? 0u : 128u;
        DWORD r2 = p_WNetGetProviderNameW ? p_WNetGetProviderNameW((c & 1) ? 0x00020000u /* WNNC_NET_LANMAN */ : 0xDEAD0000u, buf, &cch2) : 999;
        DWORD ec = 0;
        WCHAR eb[64] = L"", nb[64] = L"";
        DWORD r3 = p_WNetGetLastErrorW ? p_WNetGetLastErrorW(&ec, eb, 64, nb, 64) : 999;
        snprintf(out, cap, "mpr:%lu:%lu:%d:%lu", H(r1), H(r2), cch2 > 0, H(r3));
        return;
    }
    case 6: { /* rstrtmgr: RmStartSession / RegisterResources / GetList / EndSession */
        if (!p_RmStartSession || !p_RmEndSession) { snprintf(out, cap, "noexport"); return; }
        DWORD sh = 0xFFFFFFFFu;
        WCHAR key[64];
        memset(key, 0, sizeof(key));
        DWORD r1 = p_RmStartSession((a % 5 == 0) ? NULL : &sh, 0, key);
        DWORD r2 = 999, r3 = 999, r4 = 999;
        UINT need = 0, got = 0;
        DWORD reas = 0;
        if (r1 == ERROR_SUCCESS) {
            WCHAR tf[MAX_PATH];
            _snwprintf(tf, MAX_PATH, L"%stit_rm_104.tmp", g_tmp);
            LPCWSTR files[1] = { tf };
            if (p_RmRegisterResources) r2 = p_RmRegisterResources(sh, 1, files, 0, NULL, 0, NULL);
            if (p_RmGetList) r3 = p_RmGetList(sh, &need, &got, NULL, &reas);
            r4 = p_RmEndSession(sh);
        } else {
            r4 = p_RmEndSession(0xDEAD104u);
        }
        snprintf(out, cap, "rm:%lu:%lu:%lu:%lu", H(r1), H(r2), H(r3), H(r4));
        return;
    }
    case 7: { /* ktmw32: CreateTransaction / GetTransactionId / Commit / Rollback */
        if (!p_CreateTransaction || !p_CommitTransaction || !p_RollbackTransaction) { snprintf(out, cap, "noexport"); return; }
        SetLastError(0);
        HANDLE ht = p_CreateTransaction(NULL, NULL, 0, 0, 0, 0, L"Titania104Tx");
        DWORD e1 = GetLastError();
        GUID tid;
        memset(&tid, 0, sizeof(tid));
        BOOL rg = (ht != INVALID_HANDLE_VALUE && ht && p_GetTransactionId) ? p_GetTransactionId(ht, &tid) : FALSE;
        BOOL rf = FALSE;
        if (ht != INVALID_HANDLE_VALUE && ht) {
            rf = (a & 1) ? p_CommitTransaction(ht) : p_RollbackTransaction(ht);
            CloseHandle(ht);
        }
        snprintf(out, cap, "ktm:%d:%lu:%d:%d", ht != INVALID_HANDLE_VALUE && ht != NULL, H(e1), rg ? 1 : 0, rf ? 1 : 0);
        return;
    }
    case 8: { /* tdh: TdhEnumerateProviders size query + TdhLoadManifest invalid */
        ULONG sz = 0;
        ULONG r1 = p_TdhEnumerateProviders ? p_TdhEnumerateProviders(NULL, &sz) : 999;
        ULONG r2 = p_TdhLoadManifest ? p_TdhLoadManifest((a & 1) ? L"Z:\\no_such_104.man" : NULL) : 999;
        snprintf(out, cap, "tdh:%lu:%d:%lu", H(r1), sz > 0, H(r2));
        return;
    }
    case 9: { /* pdh: OpenQuery / ValidatePath / ParseCounterPath / MakeCounterPath / LookupPerfName */
        if (!p_PdhOpenQueryW || !p_PdhCloseQuery) { snprintf(out, cap, "noexport"); return; }
        HANDLE hq = NULL;
        LONG r1 = p_PdhOpenQueryW(NULL, 0, &hq);
        static const WCHAR *paths[] = { L"\\System\\System Up Time", L"\\Processor(_Total)\\% Processor Time", L"not_a_path", L"" };
        LONG r2 = p_PdhValidatePathW ? p_PdhValidatePathW(paths[a % 4]) : -1;
        BYTE pbuf[512];
        DWORD psz = (b % 3 == 0) ? 0u : (DWORD)sizeof(pbuf);
        LONG r3 = p_PdhParseCounterPathW ? p_PdhParseCounterPathW(paths[a % 2], (b % 3 == 0) ? NULL : (S104_PDH_ELEMSW *)pbuf, &psz, 0) : -1;
        WCHAR mbuf[256] = L"";
        DWORD msz = 256;
        LONG r4 = (r3 == 0 && p_PdhMakeCounterPathW) ? p_PdhMakeCounterPathW((S104_PDH_ELEMSW *)pbuf, mbuf, &msz, 0) : -1;
        WCHAR pnm[64] = L"";
        DWORD pnsz = (c & 1) ? 0u : 64u;
        LONG r5 = p_PdhLookupPerfNameByIndexW ? p_PdhLookupPerfNameByIndexW(NULL, 2, (c & 1) ? NULL : pnm, &pnsz) : -1;
        LONG r6 = hq ? p_PdhCloseQuery(hq) : p_PdhCloseQuery(NULL);
        snprintf(out, cap, "pdh:%08lX:%08lX:%08lX:%08lX:%08lX:%d:%08lX", H(r1), H(r2), H(r3), H(r4), H(r5), pnsz > 0, H(r6));
        return;
    }
    }
}

static void fuzz_s104_p3_shell_msi(void)
{
    int ok;
    memset(&D7, 0, sizeof(D7));
    GUARD_TRY
    D7.m_msi   = LoadLibraryA("msi.dll");
    D7.m_cab   = LoadLibraryA("cabinet.dll");
    D7.m_ndev  = LoadLibraryA("newdev.dll");
    D7.m_wevt  = LoadLibraryA("wevtapi.dll");
    D7.m_wts   = LoadLibraryA("wtsapi32.dll");
    D7.m_mpr   = LoadLibraryA("mpr.dll");
    D7.m_sfc   = LoadLibraryA("sfc.dll");
    D7.m_sfcos = LoadLibraryA("sfc_os.dll");
    D7.m_rm    = LoadLibraryA("rstrtmgr.dll");
    D7.m_ktm   = LoadLibraryA("ktmw32.dll");
    D7.m_tdh   = LoadLibraryA("tdh.dll");
    D7.m_pdh   = LoadLibraryA("pdh.dll");

    LOAD(D7.m_msi, MsiSetInternalUI);
    LOAD(D7.m_msi, MsiCreateRecord);
    LOAD(D7.m_msi, MsiCloseHandle);
    LOAD(D7.m_msi, MsiRecordSetStringW);
    LOAD(D7.m_msi, MsiRecordGetStringW);
    LOAD(D7.m_msi, MsiRecordSetInteger);
    LOAD(D7.m_msi, MsiRecordGetInteger);
    LOAD(D7.m_msi, MsiRecordGetFieldCount);
    LOAD(D7.m_msi, MsiRecordDataSize);
    LOAD(D7.m_msi, MsiFormatRecordW);
    LOAD(D7.m_msi, MsiGetProductInfoW);
    LOAD(D7.m_msi, MsiOpenDatabaseW);
    if (p_MsiSetInternalUI) p_MsiSetInternalUI(2 /* INSTALLUILEVEL_NONE */, NULL);

    LOAD(D7.m_cab, CreateCompressor);
    LOAD(D7.m_cab, Compress);
    LOAD(D7.m_cab, CloseCompressor);
    LOAD(D7.m_cab, CreateDecompressor);
    LOAD(D7.m_cab, Decompress);
    LOAD(D7.m_cab, CloseDecompressor);
    LOAD(D7.m_cab, FDICreate);
    LOAD(D7.m_cab, FDIDestroy);

    LOAD(D7.m_ndev, UpdateDriverForPlugAndPlayDevicesW);

    LOAD(D7.m_wevt, EvtCreateBookmark);
    LOAD(D7.m_wevt, EvtOpenChannelEnum);
    LOAD(D7.m_wevt, EvtNextChannelPath);
    LOAD(D7.m_wevt, EvtCreateRenderContext);
    LOAD(D7.m_wevt, EvtClose);

    LOAD(D7.m_wts, WTSEnumerateSessionsW);
    LOAD(D7.m_wts, WTSQuerySessionInformationW);
    LOAD(D7.m_wts, WTSFreeMemory);

    LOAD(D7.m_mpr, WNetGetConnectionW);
    LOAD(D7.m_mpr, WNetGetProviderNameW);
    LOAD(D7.m_mpr, WNetGetLastErrorW);

    LOAD(D7.m_sfc, SfcIsFileProtected);
    LOAD(D7.m_sfc, SfcIsKeyProtected);
    if (!p_SfcIsFileProtected) LOAD(D7.m_sfcos, SfcIsFileProtected);

    LOAD(D7.m_rm, RmStartSession);
    LOAD(D7.m_rm, RmRegisterResources);
    LOAD(D7.m_rm, RmGetList);
    LOAD(D7.m_rm, RmEndSession);

    LOAD(D7.m_ktm, CreateTransaction);
    LOAD(D7.m_ktm, GetTransactionId);
    LOAD(D7.m_ktm, CommitTransaction);
    LOAD(D7.m_ktm, RollbackTransaction);

    LOAD(D7.m_tdh, TdhEnumerateProviders);
    LOAD(D7.m_tdh, TdhLoadManifest);

    LOAD(D7.m_pdh, PdhOpenQueryW);
    LOAD(D7.m_pdh, PdhCloseQuery);
    LOAD(D7.m_pdh, PdhValidatePathW);
    LOAD(D7.m_pdh, PdhParseCounterPathW);
    LOAD(D7.m_pdh, PdhMakeCounterPathW);
    LOAD(D7.m_pdh, PdhLookupPerfNameByIndexW);
    GUARD_END

    ok = (D7.m_msi || D7.m_cab || D7.m_wevt || D7.m_pdh);
    run_domain("s104_p3_shell_msi", 0x1040707ULL, 10, ok, "nodll", d7_step);
}

/* ============================================================================
 * DOMAIN 8: fuzz.s104_p3_ui_gdi_text (200 steps)
 * comdlg32, uxtheme, dwmapi, usp10, imm32, oleacc, riched20, msftedit, winspool.drv, ninput
 * ============================================================================ */

typedef struct {
    int   iCharPos;
    DWORD a; /* SCRIPT_ANALYSIS (4 bytes) */
} S104_SCRIPT_ITEM;

_Static_assert(sizeof(S104_SCRIPT_ITEM) == 8, "SCRIPT_ITEM size");

static struct {
    HMODULE m_cdlg;
    HMODULE m_uxt;
    HMODULE m_dwm;
    HMODULE m_usp;
    HMODULE m_imm;
    HMODULE m_acc;
    HMODULE m_re20;
    HMODULE m_msft;
    HMODULE m_spool;
    HMODULE m_ninp;
    HWND    hwnd;
} D8;

/* comdlg32 */
static DWORD (WINAPI *p_CommDlgExtendedError)(void);
static short (WINAPI *p_GetFileTitleW)(LPCWSTR, LPWSTR, WORD);
static short (WINAPI *p_GetFileTitleA)(LPCSTR, LPSTR, WORD);

/* uxtheme */
static BOOL   (WINAPI *p_IsThemeActive)(void);
static BOOL   (WINAPI *p_IsAppThemed)(void);
static DWORD  (WINAPI *p_GetThemeAppProperties)(void);
static HANDLE (WINAPI *p_OpenThemeData)(HWND, LPCWSTR);
static HRESULT (WINAPI *p_CloseThemeData)(HANDLE);
static COLORREF (WINAPI *p_GetThemeSysColor)(HANDLE, int);
static int    (WINAPI *p_GetThemeSysSize)(HANDLE, int);
static BOOL   (WINAPI *p_GetThemeSysBool)(HANDLE, int);

/* dwmapi */
static HRESULT (WINAPI *p_DwmIsCompositionEnabled)(BOOL *);
static HRESULT (WINAPI *p_DwmGetColorizationColor)(DWORD *, BOOL *);
static HRESULT (WINAPI *p_DwmGetWindowAttribute)(HWND, DWORD, PVOID, DWORD);
static HRESULT (WINAPI *p_DwmSetWindowAttribute)(HWND, DWORD, LPCVOID, DWORD);
static BOOL    (WINAPI *p_DwmDefWindowProc)(HWND, UINT, WPARAM, LPARAM, LRESULT *);

/* usp10 */
static HRESULT (WINAPI *p_ScriptGetProperties)(const void ***, int *);
static HRESULT (WINAPI *p_ScriptIsComplex)(const WCHAR *, int, DWORD);
static HRESULT (WINAPI *p_ScriptItemize)(const WCHAR *, int, int, const void *, const void *, S104_SCRIPT_ITEM *, int *);
static HRESULT (WINAPI *p_ScriptBreak)(const WCHAR *, int, const DWORD *, BYTE *);
static HRESULT (WINAPI *p_ScriptLayout)(int, const BYTE *, int *, int *);
static HRESULT (WINAPI *p_ScriptFreeCache)(void **);

/* imm32 */
static HANDLE (WINAPI *p_ImmCreateContext)(void);
static BOOL   (WINAPI *p_ImmDestroyContext)(HANDLE);
static BOOL   (WINAPI *p_ImmGetOpenStatus)(HANDLE);
static BOOL   (WINAPI *p_ImmSetOpenStatus)(HANDLE, BOOL);
static BOOL   (WINAPI *p_ImmGetConversionStatus)(HANDLE, LPDWORD, LPDWORD);
static BOOL   (WINAPI *p_ImmSetConversionStatus)(HANDLE, DWORD, DWORD);
static LONG   (WINAPI *p_ImmGetCompositionStringW)(HANDLE, DWORD, LPVOID, DWORD);
static BOOL   (WINAPI *p_ImmIsIME)(HKL);

/* oleacc */
static void    (WINAPI *p_GetOleaccVersionInfo)(DWORD *, DWORD *);
static UINT    (WINAPI *p_GetRoleTextW)(DWORD, LPWSTR, UINT);
static UINT    (WINAPI *p_GetStateTextW)(DWORD, LPWSTR, UINT);
static HRESULT (WINAPI *p_CreateStdAccessibleObject)(HWND, LONG, REFIID, void **);

/* winspool.drv */
static BOOL (WINAPI *p_EnumPrintersW)(DWORD, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
static BOOL (WINAPI *p_GetPrinterDriverDirectoryW)(LPWSTR, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD);
static BOOL (WINAPI *p_GetDefaultPrinterW)(LPWSTR, LPDWORD);
static BOOL (WINAPI *p_OpenPrinterW)(LPWSTR, LPHANDLE, void *);
static BOOL (WINAPI *p_ClosePrinter)(HANDLE);

/* ninput */
static HRESULT (WINAPI *p_CreateInteractionContext)(void **);
static HRESULT (WINAPI *p_DestroyInteractionContext)(void *);
static HRESULT (WINAPI *p_GetPropertyInteractionContext)(void *, int, UINT32 *);
static HRESULT (WINAPI *p_SetPropertyInteractionContext)(void *, int, UINT32);
static HRESULT (WINAPI *p_ResetInteractionContext)(void *);

static void d8_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)d;
    switch (op) {
    case 0: { /* comdlg32: CommDlgExtendedError + GetFileTitleW/A */
        DWORD ee = p_CommDlgExtendedError ? p_CommDlgExtendedError() : 0xFFFFFFFFu;
        static const WCHAR *wfs[] = { L"C:\\dir\\hello.txt", L"plain.dat", L"", L"C:\\dir\\" };
        static const char  *afs[] = { "C:\\dir\\hello.txt", "plain.dat", "", "C:\\dir\\" };
        WCHAR wb[64] = L"";
        char  ab[64] = "";
        WORD cch = (b % 3 == 0) ? 0u : ((b % 3 == 1) ? 4u : 64u);
        short rw = p_GetFileTitleW ? p_GetFileTitleW(wfs[a % 4], cch ? wb : NULL, cch) : -99;
        short ra = p_GetFileTitleA ? p_GetFileTitleA(afs[a % 4], cch ? ab : NULL, cch) : -99;
        snprintf(out, cap, "cdlg:%lu:%d:%d:%s", H(ee), rw, ra, (ra == 0 && ab[0]) ? ab : "-");
        return;
    }
    case 1: { /* uxtheme */
        BOOL ta = p_IsThemeActive ? p_IsThemeActive() : -1;
        BOOL at = p_IsAppThemed ? p_IsAppThemed() : -1;
        DWORD ap = p_GetThemeAppProperties ? p_GetThemeAppProperties() : 0xFFFFFFFFu;
        HANDLE ht = (p_OpenThemeData && D8.hwnd) ? p_OpenThemeData(D8.hwnd, (a & 1) ? L"Button" : L"NoSuchClass104") : NULL;
        int sz = p_GetThemeSysSize ? p_GetThemeSysSize(ht, 2 /* SM_CXVSCROLL */) : -1;
        BOOL sb = p_GetThemeSysBool ? p_GetThemeSysBool(ht, 1000 /* TMT_FLATMENUS */) : -1;
        HRESULT hc = ht && p_CloseThemeData ? p_CloseThemeData(ht) : (p_CloseThemeData ? p_CloseThemeData(NULL) : E_NOTIMPL);
        snprintf(out, cap, "uxt:%d:%d:%lu:%d:%d:%d:%08lX", ta ? 1 : 0, at ? 1 : 0, H(ap), ht != NULL, sz > 0, sb ? 1 : 0, H(hc));
        return;
    }
    case 2: { /* dwmapi */
        BOOL comp = -1;
        HRESULT h1 = p_DwmIsCompositionEnabled ? p_DwmIsCompositionEnabled((a % 5 == 0) ? NULL : &comp) : E_NOTIMPL;
        DWORD col = 0; BOOL opq = 0;
        HRESULT h2 = p_DwmGetColorizationColor ? p_DwmGetColorizationColor(&col, &opq) : E_NOTIMPL;
        DWORD val = 0;
        DWORD attr = (b % 3 == 0) ? 1 /* NCRENDERING_ENABLED */ : ((b % 3 == 1) ? 14 /* CLOAKED */ : 9999u);
        HRESULT h3 = (D8.hwnd && p_DwmGetWindowAttribute) ? p_DwmGetWindowAttribute(D8.hwnd, attr, &val, (c & 1) ? sizeof(val) : 1) : E_NOTIMPL;
        BOOL dis = 1;
        HRESULT h4 = (D8.hwnd && p_DwmSetWindowAttribute) ? p_DwmSetWindowAttribute(D8.hwnd, (b & 1) ? 3 /* TRANSITIONS_FORCEDISABLED */ : 9999u, &dis, sizeof(dis)) : E_NOTIMPL;
        LRESULT lr = 0;
        BOOL h5 = (D8.hwnd && p_DwmDefWindowProc) ? p_DwmDefWindowProc(D8.hwnd, WM_NULL, 0, 0, &lr) : -1;
        snprintf(out, cap, "dwm:%08lX:%d:%08lX:%08lX:%08lX:%d", H(h1), comp, H(h2), H(h3), H(h4), h5 ? 1 : 0);
        return;
    }
    case 3: { /* usp10: Properties + IsComplex + Itemize + Break + Layout */
        if (!p_ScriptItemize || !p_ScriptIsComplex) { snprintf(out, cap, "noexport"); return; }
        const void **props = NULL;
        int nprops = 0;
        HRESULT h1 = p_ScriptGetProperties ? p_ScriptGetProperties(&props, &nprops) : E_NOTIMPL;
        static const WCHAR s0[] = L"Hello world 123";
        static const WCHAR s1[] = { 0x0645, 0x0631, 0x062D, 0x0628, 0x0627, L' ', L'1', L'2', 0 }; /* Arabic */
        static const WCHAR s2[] = { 0x05E9, 0x05DC, 0x05D5, 0x05DD, 0 }; /* Hebrew */
        const WCHAR *s = (a % 3 == 0) ? s0 : ((a % 3 == 1) ? s1 : s2);
        int slen = (int)wcslen(s);
        HRESULT h2 = p_ScriptIsComplex(s, slen, 1 /* SIC_COMPLEX */);
        S104_SCRIPT_ITEM items[16];
        int nitems = 0;
        HRESULT h3 = p_ScriptItemize(s, slen, (b % 4 == 0) ? 1 : 15, NULL, NULL, items, &nitems);
        BYTE loga[32];
        HRESULT h4 = (SUCCEEDED(h3) && p_ScriptBreak) ? p_ScriptBreak(s, slen, &items[0].a, loga) : E_FAIL;
        BYTE lvls[4] = { 0, 1, 1, 0 };
        int v2l[4] = { 0 }, l2v[4] = { 0 };
        HRESULT h5 = p_ScriptLayout ? p_ScriptLayout(4, lvls, v2l, l2v) : E_NOTIMPL;
        snprintf(out, cap, "usp:%08lX:%d:%08lX:%08lX:%d:%08lX:%08lX:%d%d",
                 H(h1), nprops > 0, H(h2), H(h3), nitems, H(h4), H(h5), v2l[0], v2l[1]);
        return;
    }
    case 4: { /* imm32 */
        if (!p_ImmCreateContext || !p_ImmDestroyContext) { snprintf(out, cap, "noexport"); return; }
        HANDLE himc = p_ImmCreateContext();
        BOOL r1 = (himc && p_ImmSetOpenStatus) ? p_ImmSetOpenStatus(himc, (a & 1) ? TRUE : FALSE) : FALSE;
        BOOL r2 = (himc && p_ImmGetOpenStatus) ? p_ImmGetOpenStatus(himc) : FALSE;
        DWORD conv = 0, sent = 0;
        BOOL r3 = (himc && p_ImmSetConversionStatus) ? p_ImmSetConversionStatus(himc, b & 3, 0) : FALSE;
        BOOL r4 = (himc && p_ImmGetConversionStatus) ? p_ImmGetConversionStatus(himc, &conv, &sent) : FALSE;
        LONG r5 = (himc && p_ImmGetCompositionStringW) ? p_ImmGetCompositionStringW(himc, 8 /* GCS_COMPSTR */, NULL, 0) : -99;
        BOOL r6 = himc ? p_ImmDestroyContext(himc) : FALSE;
        BOOL r7 = p_ImmIsIME ? p_ImmIsIME(NULL) : -1;
        snprintf(out, cap, "imm:%d:%d:%d:%d:%d:%ld:%d:%d", himc != NULL, r1 ? 1 : 0, r2 ? 1 : 0, r3 ? 1 : 0, r4 ? 1 : 0, (long)r5, r6 ? 1 : 0, r7 ? 1 : 0);
        return;
    }
    case 5: { /* oleacc: Version + RoleText + StateText + CreateStdAccessibleObject */
        DWORD ver = 0, bld = 0;
        if (p_GetOleaccVersionInfo) p_GetOleaccVersionInfo(&ver, &bld);
        WCHAR rb[64] = L"", sb[64] = L"";
        DWORD role = (a % 5 == 0) ? 0u : ((a % 5 == 4) ? 9999u : (1u + (a % 40u)));
        UINT r1 = p_GetRoleTextW ? p_GetRoleTextW(role, (b & 1) ? rb : NULL, (b & 1) ? 64u : 0u) : 0;
        UINT r2 = p_GetStateTextW ? p_GetStateTextW(1u << (c % 8), sb, 64) : 0;
        void *acc = NULL;
        HRESULT h3 = (D8.hwnd && p_CreateStdAccessibleObject) ? p_CreateStdAccessibleObject(D8.hwnd, -4 /* OBJID_CLIENT */, &G_IID_IAcc, &acc) : E_NOTIMPL;
        if (acc) com_release(acc);
        snprintf(out, cap, "acc:%d:%u:%u:%08lX:%d", ver > 0, r1 > 0, r2 > 0, H(h3), acc != NULL);
        return;
    }
    case 6: { /* riched20 / msftedit hidden control editing */
        if (!p_CreateWindowExW || !p_SendMessageW || !p_DestroyWindow) { snprintf(out, cap, "nouser"); return; }
        LPCWSTR cls = (a & 1) ? L"RichEdit20W" : L"RICHEDIT50W";
        HWND hw = p_CreateWindowExW(0, cls, L"", WS_POPUP | 0x0004 /* ES_MULTILINE */, 0, 0, 100, 50, NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (!hw) { snprintf(out, cap, "re:nocreate:%d", (int)(a & 1)); return; }
        p_SendMessageW(hw, WM_SETTEXT, 0, (LPARAM)L"Line1\r\nLine2");
        LRESULT tlen = p_SendMessageW(hw, WM_GETTEXTLENGTH, 0, 0);
        LRESULT lcnt = p_SendMessageW(hw, 0x00BA /* EM_GETLINECOUNT */, 0, 0);
        p_SendMessageW(hw, 0x00B1 /* EM_SETSEL */, 0, 5);
        p_SendMessageW(hw, 0x00C2 /* EM_REPLACESEL */, 0, (LPARAM)L"Head");
        DWORD s0 = 0, s1 = 0;
        p_SendMessageW(hw, 0x00B0 /* EM_GETSEL */, (WPARAM)&s0, (LPARAM)&s1);
        WCHAR got[32] = L"";
        p_SendMessageW(hw, WM_GETTEXT, 32, (LPARAM)got);
        p_DestroyWindow(hw);
        snprintf(out, cap, "re:%d:%ld:%ld:%lu:%lu:%d", (int)(a & 1), (long)tlen, (long)lcnt, H(s0), H(s1), wcsncmp(got, L"Head", 4) == 0);
        return;
    }
    case 7: { /* winspool.drv: EnumPrinters / GetPrinterDriverDirectory / GetDefaultPrinter / OpenPrinter invalid */
        DWORD need = 0, ret = 0;
        SetLastError(0);
        BOOL r1 = p_EnumPrintersW ? p_EnumPrintersW(2 /* LOCAL */, NULL, (a & 1) ? 1u : 99u, NULL, 0, &need, &ret) : -1;
        DWORD e1 = GetLastError();
        DWORD dneed = 0;
        BOOL r2 = p_GetPrinterDriverDirectoryW ? p_GetPrinterDriverDirectoryW(NULL, NULL, 1, NULL, 0, &dneed) : -1;
        DWORD dp = 0;
        BOOL r3 = p_GetDefaultPrinterW ? p_GetDefaultPrinterW(NULL, &dp) : -1;
        HANDLE hp = NULL;
        SetLastError(0);
        BOOL r4 = p_OpenPrinterW ? p_OpenPrinterW(L"NoSuchPrinter104", &hp, NULL) : -1;
        DWORD e4 = GetLastError();
        if (hp && p_ClosePrinter) p_ClosePrinter(hp);
        snprintf(out, cap, "spl:%d:%lu:%d:%d:%d:%d:%lu", r1 ? 1 : 0, H(e1), r2 ? 1 : 0, dneed > 0, r3 ? 1 : 0, r4 ? 1 : 0, H(e4));
        return;
    }
    case 8: { /* ninput: CreateInteractionContext / Get/SetProperty / Reset / Destroy */
        if (!p_CreateInteractionContext || !p_DestroyInteractionContext) { snprintf(out, cap, "noexport"); return; }
        void *ctx = NULL;
        HRESULT h1 = p_CreateInteractionContext((a % 6 == 0) ? NULL : &ctx);
        UINT32 pv = 0;
        HRESULT h2 = (ctx && p_GetPropertyInteractionContext) ? p_GetPropertyInteractionContext(ctx, 1 /* MEASUREMENT_UNITS */, &pv) : E_FAIL;
        HRESULT h3 = (ctx && p_SetPropertyInteractionContext) ? p_SetPropertyInteractionContext(ctx, 1, (b & 1) ? 0 : 1) : E_FAIL;
        HRESULT h4 = (ctx && p_ResetInteractionContext) ? p_ResetInteractionContext(ctx) : E_FAIL;
        HRESULT h5 = ctx ? p_DestroyInteractionContext(ctx) : p_DestroyInteractionContext(NULL);
        snprintf(out, cap, "ninp:%08lX:%08lX:%u:%08lX:%08lX:%08lX", H(h1), H(h2), pv, H(h3), H(h4), H(h5));
        return;
    }
    case 9: { /* usp10 ScriptFreeCache + uxtheme GetThemeSysColor + oleacc invalid */
        void *cache = NULL;
        HRESULT h1 = p_ScriptFreeCache ? p_ScriptFreeCache(&cache) : E_NOTIMPL;
        COLORREF c1 = p_GetThemeSysColor ? p_GetThemeSysColor(NULL, (int)(a % 20)) : 0xFFFFFFFFu;
        void *acc = NULL;
        HRESULT h2 = p_CreateStdAccessibleObject ? p_CreateStdAccessibleObject(NULL, -4, &G_IID_IAcc, &acc) : E_NOTIMPL;
        if (acc) com_release(acc);
        snprintf(out, cap, "ui_m:%08lX:%d:%08lX", H(h1), c1 != 0xFFFFFFFFu, H(h2));
        return;
    }
    }
}

static void fuzz_s104_p3_ui_gdi_text(void)
{
    int ok;
    memset(&D8, 0, sizeof(D8));
    GUARD_TRY
    D8.m_cdlg  = LoadLibraryA("comdlg32.dll");
    D8.m_uxt   = LoadLibraryA("uxtheme.dll");
    D8.m_dwm   = LoadLibraryA("dwmapi.dll");
    D8.m_usp   = LoadLibraryA("usp10.dll");
    D8.m_imm   = LoadLibraryA("imm32.dll");
    D8.m_acc   = LoadLibraryA("oleacc.dll");
    D8.m_re20  = LoadLibraryA("riched20.dll");
    D8.m_msft  = LoadLibraryA("msftedit.dll");
    D8.m_spool = LoadLibraryA("winspool.drv");
    D8.m_ninp  = LoadLibraryA("ninput.dll");

    LOAD(D8.m_cdlg, CommDlgExtendedError);
    LOAD(D8.m_cdlg, GetFileTitleW);
    LOAD(D8.m_cdlg, GetFileTitleA);

    LOAD(D8.m_uxt, IsThemeActive);
    LOAD(D8.m_uxt, IsAppThemed);
    LOAD(D8.m_uxt, GetThemeAppProperties);
    LOAD(D8.m_uxt, OpenThemeData);
    LOAD(D8.m_uxt, CloseThemeData);
    LOAD(D8.m_uxt, GetThemeSysColor);
    LOAD(D8.m_uxt, GetThemeSysSize);
    LOAD(D8.m_uxt, GetThemeSysBool);

    LOAD(D8.m_dwm, DwmIsCompositionEnabled);
    LOAD(D8.m_dwm, DwmGetColorizationColor);
    LOAD(D8.m_dwm, DwmGetWindowAttribute);
    LOAD(D8.m_dwm, DwmSetWindowAttribute);
    LOAD(D8.m_dwm, DwmDefWindowProc);

    LOAD(D8.m_usp, ScriptGetProperties);
    LOAD(D8.m_usp, ScriptIsComplex);
    LOAD(D8.m_usp, ScriptItemize);
    LOAD(D8.m_usp, ScriptBreak);
    LOAD(D8.m_usp, ScriptLayout);
    LOAD(D8.m_usp, ScriptFreeCache);

    LOAD(D8.m_imm, ImmCreateContext);
    LOAD(D8.m_imm, ImmDestroyContext);
    LOAD(D8.m_imm, ImmGetOpenStatus);
    LOAD(D8.m_imm, ImmSetOpenStatus);
    LOAD(D8.m_imm, ImmGetConversionStatus);
    LOAD(D8.m_imm, ImmSetConversionStatus);
    LOAD(D8.m_imm, ImmGetCompositionStringW);
    LOAD(D8.m_imm, ImmIsIME);

    LOAD(D8.m_acc, GetOleaccVersionInfo);
    LOAD(D8.m_acc, GetRoleTextW);
    LOAD(D8.m_acc, GetStateTextW);
    LOAD(D8.m_acc, CreateStdAccessibleObject);

    LOAD(D8.m_spool, EnumPrintersW);
    LOAD(D8.m_spool, GetPrinterDriverDirectoryW);
    LOAD(D8.m_spool, GetDefaultPrinterW);
    LOAD(D8.m_spool, OpenPrinterW);
    LOAD(D8.m_spool, ClosePrinter);

    LOAD(D8.m_ninp, CreateInteractionContext);
    LOAD(D8.m_ninp, DestroyInteractionContext);
    LOAD(D8.m_ninp, GetPropertyInteractionContext);
    LOAD(D8.m_ninp, SetPropertyInteractionContext);
    LOAD(D8.m_ninp, ResetInteractionContext);

    if (p_CreateWindowExW)
        D8.hwnd = p_CreateWindowExW(0, L"STATIC", L"s104", WS_POPUP, 0, 0, 64, 32, NULL, NULL, GetModuleHandleW(NULL), NULL);
    GUARD_END

    ok = (D8.m_cdlg || D8.m_uxt || D8.m_usp || D8.m_imm || D8.m_acc);
    run_domain("s104_p3_ui_gdi_text", 0x1040808ULL, 10, ok, "nodll", d8_step);

    GUARD_TRY
    if (D8.hwnd && p_DestroyWindow) p_DestroyWindow(D8.hwnd);
    GUARD_END
}

/* ============================================================================
 * DOMAIN 9: fuzz.s104_p3_crt_icu_core (200 steps)
 * icu/icuuc/icuin, ucrtbase, msvcrt, normaliz, version, psapi, userenv,
 * wer, dbghelp, dbgeng, esent
 * ============================================================================ */

typedef struct {
    LPVOID lpBaseOfDll;
    DWORD  SizeOfImage;
    LPVOID EntryPoint;
} S104_MODINFO;

_Static_assert(sizeof(S104_MODINFO) == (sizeof(void *) == 8 ? 24 : 12), "MODINFO size");

static struct {
    HMODULE m_icu;
    HMODULE m_icuuc;
    HMODULE m_icuin;
    HMODULE m_ucrt;
    HMODULE m_msvcrt;
    HMODULE m_norm;
    HMODULE m_ver;
    HMODULE m_psapi;
    HMODULE m_uenv;
    HMODULE m_wer;
    HMODULE m_dbgh;
    HMODULE m_dbge;
    HMODULE m_esent;
} D9;

/* icu (__cdecl!) */
static void    (__cdecl *p_u_getVersion)(uint8_t[4]);
static int32_t (__cdecl *p_u_tolower)(int32_t);
static int32_t (__cdecl *p_u_toupper)(int32_t);
static int8_t  (__cdecl *p_u_charType)(int32_t);
static const char *(__cdecl *p_u_errorName)(int32_t);
static int32_t (__cdecl *p_uloc_canonicalize)(const char *, char *, int32_t, int32_t *);
static void   *(__cdecl *p_ucol_open)(const char *, int32_t *);
static int32_t (__cdecl *p_ucol_strcoll)(const void *, const uint16_t *, int32_t, const uint16_t *, int32_t);
static void    (__cdecl *p_ucol_close)(void *);

/* ucrtbase / msvcrt (__cdecl!) */
static double    (__cdecl *p_u_strtod)(const char *, char **);
static long long (__cdecl *p_u_strtoll)(const char *, char **, int);
static int       (__cdecl *p_m_stricmp)(const char *, const char *);
static int       (__cdecl *p_m_wcsicmp)(const wchar_t *, const wchar_t *);

/* normaliz */
static int  (WINAPI *p_NormalizeString)(int, LPCWSTR, int, LPWSTR, int);
static BOOL (WINAPI *p_IsNormalizedString)(int, LPCWSTR, int);
static int  (WINAPI *p_IdnToAscii)(DWORD, LPCWSTR, int, LPWSTR, int);
static int  (WINAPI *p_IdnToUnicode)(DWORD, LPCWSTR, int, LPWSTR, int);

/* version */
static DWORD (WINAPI *p_GetFileVersionInfoSizeW)(LPCWSTR, LPDWORD);
static BOOL  (WINAPI *p_GetFileVersionInfoW)(LPCWSTR, DWORD, DWORD, LPVOID);
static BOOL  (WINAPI *p_VerQueryValueW)(LPCVOID, LPCWSTR, LPVOID *, PUINT);
static DWORD (WINAPI *p_VerLanguageNameW)(DWORD, LPWSTR, DWORD);

/* psapi */
static BOOL  (WINAPI *p_GetModuleInformation)(HANDLE, HMODULE, S104_MODINFO *, DWORD);
static DWORD (WINAPI *p_GetModuleBaseNameW)(HANDLE, HMODULE, LPWSTR, DWORD);
static BOOL  (WINAPI *p_GetProcessMemoryInfo)(HANDLE, void *, DWORD);
static BOOL  (WINAPI *p_GetPerformanceInfo)(void *, DWORD);
static BOOL  (WINAPI *p_EnumProcessModules)(HANDLE, HMODULE *, DWORD, LPDWORD);

/* userenv */
static BOOL (WINAPI *p_GetProfilesDirectoryW)(LPWSTR, LPDWORD);
static BOOL (WINAPI *p_GetAllUsersProfileDirectoryW)(LPWSTR, LPDWORD);
static BOOL (WINAPI *p_GetProfileType)(DWORD *);
static BOOL (WINAPI *p_CreateEnvironmentBlock)(LPVOID *, HANDLE, BOOL);
static BOOL (WINAPI *p_DestroyEnvironmentBlock)(LPVOID);

/* wer */
static HRESULT (WINAPI *p_WerRegisterMemoryBlock)(PVOID, DWORD);
static HRESULT (WINAPI *p_WerUnregisterMemoryBlock)(PVOID);
static HRESULT (WINAPI *p_WerReportCloseHandle)(HANDLE);

/* dbghelp + dbgeng */
static DWORD   (WINAPI *p_SymGetOptions)(void);
static DWORD   (WINAPI *p_SymSetOptions)(DWORD);
static DWORD   (WINAPI *p_UnDecorateSymbolName)(LPCSTR, LPSTR, DWORD, DWORD);
static PIMAGE_NT_HEADERS (WINAPI *p_ImageNtHeader)(PVOID);
static BOOL    (WINAPI *p_SymMatchStringA)(LPCSTR, LPCSTR, BOOL);
static HRESULT (WINAPI *p_DebugCreate)(REFIID, PVOID *);

/* esent */
static LONG (WINAPI *p_JetCreateInstanceW)(ULONG_PTR *, LPCWSTR);
static LONG (WINAPI *p_JetSetSystemParameterW)(ULONG_PTR *, ULONG_PTR, ULONG, ULONG_PTR, LPCWSTR);
static LONG (WINAPI *p_JetGetSystemParameterW)(ULONG_PTR, ULONG_PTR, ULONG, ULONG_PTR *, LPWSTR, ULONG);
static LONG (WINAPI *p_JetTerm2)(ULONG_PTR, DWORD);

static void d9_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)d;
    switch (op) {
    case 0: { /* icu: version, tolower/toupper/charType, errorName, uloc_canonicalize, ucol_strcoll */
        if (!p_u_tolower || !p_u_toupper) { snprintf(out, cap, "noicu"); return; }
        uint8_t ver[4] = { 0, 0, 0, 0 };
        if (p_u_getVersion) p_u_getVersion(ver);
        static const int32_t cps[] = { 'A', 'z', 0x00C4, 0x03A9, 0x0416, '5' };
        int32_t cp = cps[a % 6];
        int32_t lo = p_u_tolower(cp);
        int32_t up = p_u_toupper(cp);
        int8_t  ty = p_u_charType ? p_u_charType(cp) : -1;
        const char *en = p_u_errorName ? p_u_errorName(b % 10) : "-";
        char loc[32] = "";
        int32_t err = 0;
        int32_t ll = p_uloc_canonicalize ? p_uloc_canonicalize("en-US", loc, sizeof(loc), &err) : -1;
        int32_t cr = 99;
        if (p_ucol_open && p_ucol_strcoll && p_ucol_close) {
            int32_t cerr = 0;
            void *col = p_ucol_open("en_US", &cerr);
            if (col) {
                static const uint16_t s1[] = { 'a', 'b', 0 }, s2[] = { 'a', 'c', 0 };
                cr = p_ucol_strcoll(col, s1, 2, s2, 2);
                p_ucol_close(col);
            }
        }
        snprintf(out, cap, "icu:%d:%X:%X:%d:%s:%d:%s:%d", ver[0] > 0, (unsigned)lo, (unsigned)up, (int)ty, en ? en : "-", (int)ll, loc[0] ? loc : "-", (int)cr);
        return;
    }
    case 1: { /* ucrtbase + msvcrt (__cdecl) */
        static const char *nums[] = { "3.14159", "0x1.8p1", "-0.0", "1e400", "nan", "abc" };
        char *ep = NULL;
        double dv = p_u_strtod ? p_u_strtod(nums[a % 6], &ep) : 0.0;
        int off = ep ? (int)(ep - nums[a % 6]) : -1;
        char *ep2 = NULL;
        long long lv = p_u_strtoll ? p_u_strtoll((b & 1) ? "0x7FFF" : "-12345", &ep2, (b & 1) ? 0 : 10) : 0;
        int c1 = p_m_stricmp ? p_m_stricmp("Titania", "TITANIA") : -99;
        int c2 = p_m_wcsicmp ? p_m_wcsicmp(L"Alpha", L"beta") : -99;
        int cls = (dv != dv) ? 3 : ((dv > 1e300) ? 2 : ((dv > 0.0) ? 1 : 0));
        snprintf(out, cap, "crt:%d:%d:%lld:%d:%d", cls, off, lv, (c1 > 0) - (c1 < 0), (c2 > 0) - (c2 < 0));
        return;
    }
    case 2: { /* normaliz: NormalizeString + IsNormalizedString + IdnToAscii / IdnToUnicode */
        if (!p_NormalizeString || !p_IdnToAscii || !p_IdnToUnicode) { snprintf(out, cap, "noexport"); return; }
        static const WCHAR decomp[] = { L'e', 0x0301, 0 }; /* e + combining acute */
        static const WCHAR precomp[] = { 0x00E9, 0 };
        static const int forms[] = { 1, 2, 5, 6, 99 };
        int form = forms[a % 5];
        WCHAR nb[32] = L"";
        int r1 = p_NormalizeString(form, decomp, -1, nb, 32);
        BOOL r2 = p_IsNormalizedString ? p_IsNormalizedString(1, precomp, -1) : -1;
        static const WCHAR idn[] = { L'm', 0x00FC, L'n', L'c', L'h', L'e', L'n', L'.', L'd', L'e', 0 };
        WCHAR asc[64] = L"", uni[64] = L"";
        int r3 = p_IdnToAscii(0, idn, -1, asc, 64);
        int r4 = (r3 > 0) ? p_IdnToUnicode(0, asc, -1, uni, 64) : 0;
        int eq = (r4 > 0 && wcscmp(uni, idn) == 0);
        snprintf(out, cap, "norm:%d:%d:%04X:%d:%d:%d:%d", form, r1, (unsigned)nb[0], r2 ? 1 : 0, r3, r4, eq);
        return;
    }
    case 3: { /* version: GetFileVersionInfoSizeW / GetFileVersionInfoW / VerQueryValueW / VerLanguageNameW */
        if (!p_GetFileVersionInfoSizeW || !p_VerLanguageNameW) { snprintf(out, cap, "noexport"); return; }
        DWORD h = 0;
        LPCWSTR path = (a & 1) ? L"C:\\Windows\\System32\\kernel32.dll" : L"Z:\\no_such_104.dll";
        DWORD sz = p_GetFileVersionInfoSizeW(path, &h);
        int qok = 0;
        if (sz > 0 && sz < 131072 && p_GetFileVersionInfoW && p_VerQueryValueW) {
            BYTE *vb = (BYTE *)malloc(sz);
            if (vb) {
                if (p_GetFileVersionInfoW(path, 0, sz, vb)) {
                    LPVOID vp = NULL; UINT vl = 0;
                    qok = p_VerQueryValueW(vb, L"\\", &vp, &vl) && vl >= 52;
                }
                free(vb);
            }
        }
        static const DWORD langs[] = { 0x0409, 0x0407, 0x0411, 0 };
        WCHAR lb[64] = L"";
        DWORD rl = p_VerLanguageNameW(langs[b % 4], lb, (c % 4 == 0) ? 0u : 64u);
        snprintf(out, cap, "ver:%d:%d:%d", sz > 0, qok, rl > 0);
        return;
    }
    case 4: { /* psapi */
        S104_MODINFO mi;
        memset(&mi, 0, sizeof(mi));
        BOOL r1 = p_GetModuleInformation ? p_GetModuleInformation(GetCurrentProcess(), GetModuleHandleW(NULL), &mi, (a & 1) ? (DWORD)sizeof(mi) : 4u) : -1;
        WCHAR bn[64] = L"";
        DWORD r2 = p_GetModuleBaseNameW ? p_GetModuleBaseNameW(GetCurrentProcess(), GetModuleHandleW(NULL), bn, 64) : 0;
        BYTE pmc[72];
        memset(pmc, 0, sizeof(pmc));
        DWORD pmcsz = (DWORD)(sizeof(void *) == 8 ? 72u : 40u);
        *(DWORD *)pmc = pmcsz;
        BOOL r3 = p_GetProcessMemoryInfo ? p_GetProcessMemoryInfo(GetCurrentProcess(), pmc, (b & 1) ? pmcsz : 8u) : -1;
        BYTE pi[104];
        memset(pi, 0, sizeof(pi));
        DWORD pisz = (DWORD)(sizeof(void *) == 8 ? 104u : 56u);
        *(DWORD *)pi = pisz;
        BOOL r4 = p_GetPerformanceInfo ? p_GetPerformanceInfo(pi, (c & 1) ? pisz : 8u) : -1;
        DWORD need = 0;
        BOOL r5 = p_EnumProcessModules ? p_EnumProcessModules(GetCurrentProcess(), NULL, 0, &need) : -1;
        snprintf(out, cap, "psapi:%d:%d:%d:%d:%d:%d:%d", r1 ? 1 : 0, mi.SizeOfImage > 0, r2 > 0, r3 ? 1 : 0, r4 ? 1 : 0, r5 ? 1 : 0, need > 0);
        return;
    }
    case 5: { /* userenv */
        WCHAR buf[MAX_PATH] = L"";
        DWORD cch = (a % 3 == 0) ? 0u : MAX_PATH;
        BOOL r1 = p_GetProfilesDirectoryW ? p_GetProfilesDirectoryW((a % 3 == 0) ? NULL : buf, &cch) : -1;
        DWORD cch2 = MAX_PATH;
        BOOL r2 = p_GetAllUsersProfileDirectoryW ? p_GetAllUsersProfileDirectoryW(buf, &cch2) : -1;
        DWORD pt = 0xFFFFFFFFu;
        BOOL r3 = p_GetProfileType ? p_GetProfileType((b % 5 == 0) ? NULL : &pt) : -1;
        LPVOID env = NULL;
        BOOL r4 = p_CreateEnvironmentBlock ? p_CreateEnvironmentBlock(&env, NULL, FALSE) : -1;
        BOOL r5 = (env && p_DestroyEnvironmentBlock) ? p_DestroyEnvironmentBlock(env) : -1;
        snprintf(out, cap, "uenv:%d:%d:%d:%d:%d:%d", r1 ? 1 : 0, cch > 0, r2 ? 1 : 0, r3 ? 1 : 0, r4 ? 1 : 0, r5 ? 1 : 0);
        return;
    }
    case 6: { /* wer: RegisterMemoryBlock / UnregisterMemoryBlock / ReportCloseHandle(NULL) */
        static BYTE mem[64];
        HRESULT h1 = p_WerRegisterMemoryBlock ? p_WerRegisterMemoryBlock((a % 4 == 0) ? NULL : mem, (a % 4 == 1) ? 0u : 64u) : E_NOTIMPL;
        HRESULT h2 = p_WerUnregisterMemoryBlock ? p_WerUnregisterMemoryBlock((a % 4 == 0) ? NULL : mem) : E_NOTIMPL;
        HRESULT h3 = p_WerReportCloseHandle ? p_WerReportCloseHandle(NULL) : E_NOTIMPL;
        snprintf(out, cap, "wer:%08lX:%08lX:%08lX", H(h1), H(h2), H(h3));
        return;
    }
    case 7: { /* dbghelp */
        DWORD o1 = p_SymGetOptions ? p_SymGetOptions() : 0;
        if (p_SymSetOptions) p_SymSetOptions(o1);
        static const char *syms[] = { "?foo@Bar@@QAEHH@Z", "??0Foo@@QEAA@XZ", "plain_c_sym", "" };
        char ub[128] = "";
        DWORD r1 = p_UnDecorateSymbolName ? p_UnDecorateSymbolName(syms[a % 4], ub, (b % 4 == 0) ? 4u : sizeof(ub), 0) : 0;
        PIMAGE_NT_HEADERS nth = p_ImageNtHeader ? p_ImageNtHeader((c & 1) ? (PVOID)GetModuleHandleW(NULL) : (PVOID)ub) : NULL;
        BOOL r2 = p_SymMatchStringA ? p_SymMatchStringA("Foo123Bar", "Foo*Bar", FALSE) : -1;
        BOOL r3 = p_SymMatchStringA ? p_SymMatchStringA("Foo123Bar", "Baz*", FALSE) : -1;
        snprintf(out, cap, "dbgh:%d:%s:%d:%d:%d", r1 > 0, (r1 > 0 && r1 < 40) ? ub : "-", nth != NULL, r2 ? 1 : 0, r3 ? 1 : 0);
        return;
    }
    case 8: { /* dbgeng: DebugCreate */
        if (!p_DebugCreate) { snprintf(out, cap, "nodbgeng"); return; }
        void *cli = NULL;
        HRESULT h1 = p_DebugCreate((a % 3 == 0) ? &G_BOGUS : &G_IID_DbgClient, (b % 5 == 0) ? NULL : &cli);
        if (cli) com_release(cli);
        snprintf(out, cap, "dbge:%08lX:%d", H(h1), cli != NULL);
        return;
    }
    case 9: { /* esent: JetCreateInstanceW / SetSystemParameterW / GetSystemParameterW / JetTerm2 */
        if (!p_JetCreateInstanceW || !p_JetTerm2) { snprintf(out, cap, "noesent"); return; }
        ULONG_PTR inst = 0;
        WCHAR nm[32];
        _snwprintf(nm, 32, L"TitS104_%u", a % 16);
        LONG r1 = p_JetCreateInstanceW(&inst, nm);
        LONG r2 = -999, r3 = -999, r4 = -999;
        ULONG_PTR val = 0;
        if (r1 == 0 && inst) {
            if (p_JetSetSystemParameterW) r2 = p_JetSetSystemParameterW(&inst, 0, (b & 1) ? 12 /* MaxSessions */ : 99999u, 32, NULL);
            if (p_JetGetSystemParameterW) r3 = p_JetGetSystemParameterW(inst, 0, 12, &val, NULL, 0);
            r4 = p_JetTerm2(inst, 0);
        }
        snprintf(out, cap, "ese:%ld:%ld:%ld:%lu:%ld", (long)r1, (long)r2, (long)r3, H(val), (long)r4);
        return;
    }
    }
}

static void fuzz_s104_p3_crt_icu_core(void)
{
    int ok;
    memset(&D9, 0, sizeof(D9));
    GUARD_TRY
    D9.m_icu    = LoadLibraryA("icu.dll");
    if (!D9.m_icu) { D9.m_icuuc = LoadLibraryA("icuuc.dll"); D9.m_icuin = LoadLibraryA("icuin.dll"); }
    D9.m_ucrt   = LoadLibraryA("ucrtbase.dll");
    D9.m_msvcrt = LoadLibraryA("msvcrt.dll");
    D9.m_norm   = LoadLibraryA("normaliz.dll");
    D9.m_ver    = LoadLibraryA("version.dll");
    D9.m_psapi  = LoadLibraryA("psapi.dll");
    D9.m_uenv   = LoadLibraryA("userenv.dll");
    D9.m_wer    = LoadLibraryA("wer.dll");
    D9.m_dbgh   = LoadLibraryA("dbghelp.dll");
    D9.m_dbge   = LoadLibraryA("dbgeng.dll");
    D9.m_esent  = LoadLibraryA("esent.dll");

    HMODULE micu_c = D9.m_icu ? D9.m_icu : D9.m_icuuc;
    HMODULE micu_i = D9.m_icu ? D9.m_icu : D9.m_icuin;
    LOAD(micu_c, u_getVersion);
    LOAD(micu_c, u_tolower);
    LOAD(micu_c, u_toupper);
    LOAD(micu_c, u_charType);
    LOAD(micu_c, u_errorName);
    LOAD(micu_c, uloc_canonicalize);
    LOAD(micu_i, ucol_open);
    LOAD(micu_i, ucol_strcoll);
    LOAD(micu_i, ucol_close);

    LOAD_AS(D9.m_ucrt, "strtod", p_u_strtod);
    LOAD_AS(D9.m_ucrt, "strtoll", p_u_strtoll);
    LOAD_AS(D9.m_msvcrt, "_stricmp", p_m_stricmp);
    LOAD_AS(D9.m_msvcrt, "_wcsicmp", p_m_wcsicmp);

    LOAD(D9.m_norm, NormalizeString);
    LOAD(D9.m_norm, IsNormalizedString);
    LOAD(D9.m_norm, IdnToAscii);
    LOAD(D9.m_norm, IdnToUnicode);

    LOAD(D9.m_ver, GetFileVersionInfoSizeW);
    LOAD(D9.m_ver, GetFileVersionInfoW);
    LOAD(D9.m_ver, VerQueryValueW);
    LOAD(D9.m_ver, VerLanguageNameW);

    LOAD(D9.m_psapi, GetModuleInformation);
    LOAD(D9.m_psapi, GetModuleBaseNameW);
    LOAD(D9.m_psapi, GetProcessMemoryInfo);
    LOAD(D9.m_psapi, GetPerformanceInfo);
    LOAD(D9.m_psapi, EnumProcessModules);

    LOAD(D9.m_uenv, GetProfilesDirectoryW);
    LOAD(D9.m_uenv, GetAllUsersProfileDirectoryW);
    LOAD(D9.m_uenv, GetProfileType);
    LOAD(D9.m_uenv, CreateEnvironmentBlock);
    LOAD(D9.m_uenv, DestroyEnvironmentBlock);

    LOAD(D9.m_wer, WerRegisterMemoryBlock);
    LOAD(D9.m_wer, WerUnregisterMemoryBlock);
    LOAD(D9.m_wer, WerReportCloseHandle);

    LOAD(D9.m_dbgh, SymGetOptions);
    LOAD(D9.m_dbgh, SymSetOptions);
    LOAD(D9.m_dbgh, UnDecorateSymbolName);
    LOAD(D9.m_dbgh, ImageNtHeader);
    LOAD(D9.m_dbgh, SymMatchStringA);
    LOAD(D9.m_dbge, DebugCreate);

    LOAD(D9.m_esent, JetCreateInstanceW);
    LOAD(D9.m_esent, JetSetSystemParameterW);
    LOAD(D9.m_esent, JetGetSystemParameterW);
    LOAD(D9.m_esent, JetTerm2);
    GUARD_END

    ok = (D9.m_ucrt || D9.m_msvcrt || D9.m_norm || D9.m_ver || D9.m_psapi);
    run_domain("s104_p3_crt_icu_core", 0x1040909ULL, 10, ok, "nodll", d9_step);
}

/* ============================================================================
 * DOMAIN 10: fuzz.s104_p3_com_misc (200 steps)
 * urlmon, winhttp, wininet, shlwapi, propsys, rpcrt4, xmllite,
 * mapi32, inetcomm, msdrm, rtutils, feclient, winbrand, cryptext, acledit,
 * mscat32, connect, winmm
 * ============================================================================ */

typedef struct {
    DWORD  dwStructSize;
    LPWSTR lpszScheme;
    DWORD  dwSchemeLength;
    int    nScheme;
    LPWSTR lpszHostName;
    DWORD  dwHostNameLength;
    WORD   nPort;
    LPWSTR lpszUserName;
    DWORD  dwUserNameLength;
    LPWSTR lpszPassword;
    DWORD  dwPasswordLength;
    LPWSTR lpszUrlPath;
    DWORD  dwUrlPathLength;
    LPWSTR lpszExtraInfo;
    DWORD  dwExtraInfoLength;
} S104_URLCOMPW;

typedef struct {
    GUID  fmtid;
    DWORD pid;
} S104_PROPKEY;

typedef struct {
    WORD  vt;
    WORD  r1, r2, r3;
    union {
        int32_t lVal;
        LPWSTR  pwszVal;
        uint64_t u64;
    } u;
    void *pad_ptr; /* ensure >= 24 on x64 */
} S104_PROPVAR;

typedef struct {
    UINT wPeriodMin;
    UINT wPeriodMax;
} S104_TIMECAPS;

_Static_assert(sizeof(S104_URLCOMPW) == (sizeof(void *) == 8 ? 104 : 60), "URLCOMPW size");
_Static_assert(sizeof(S104_PROPKEY) == 20, "PROPKEY size");
_Static_assert(sizeof(S104_TIMECAPS) == 8, "TIMECAPS size");

static struct {
    HMODULE m_url;
    HMODULE m_wh;
    HMODULE m_wi;
    HMODULE m_shlw;
    HMODULE m_prop;
    HMODULE m_rpc;
    HMODULE m_xml;
    HMODULE m_mapi;
    HMODULE m_inetc;
    HMODULE m_drm;
    HMODULE m_rtu;
    HMODULE m_fe;
    HMODULE m_brand;
    HMODULE m_cext;
    HMODULE m_acl;
    HMODULE m_cat;
    HMODULE m_conn;
    HMODULE m_winmm;
} D10;

/* urlmon */
static HRESULT (WINAPI *p_CreateUri)(LPCWSTR, DWORD, DWORD_PTR, void **);
static HRESULT (WINAPI *p_CoInternetParseUrl)(LPCWSTR, int, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
static HRESULT (WINAPI *p_CoInternetCombineUrl)(LPCWSTR, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
static HRESULT (WINAPI *p_FindMimeFromData)(void *, LPCWSTR, LPVOID, DWORD, LPCWSTR, DWORD, LPWSTR *, DWORD);
static HRESULT (WINAPI *p_IsValidURL)(void *, LPCWSTR, DWORD);

/* winhttp */
static BOOL   (WINAPI *p_WinHttpCheckPlatform)(void);
static HANDLE (WINAPI *p_WinHttpOpen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
static BOOL   (WINAPI *p_WinHttpCloseHandle)(HANDLE);
static BOOL   (WINAPI *p_WinHttpCrackUrl)(LPCWSTR, DWORD, DWORD, S104_URLCOMPW *);
static BOOL   (WINAPI *p_WinHttpCreateUrl)(S104_URLCOMPW *, DWORD, LPWSTR, LPDWORD);
static BOOL   (WINAPI *p_WinHttpTimeFromSystemTime)(const SYSTEMTIME *, LPWSTR);
static BOOL   (WINAPI *p_WinHttpTimeToSystemTime)(LPCWSTR, SYSTEMTIME *);

/* wininet */
static HANDLE (WINAPI *p_InternetOpenW)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
static BOOL   (WINAPI *p_InternetCloseHandle)(HANDLE);
static BOOL   (WINAPI *p_InternetCrackUrlW)(LPCWSTR, DWORD, DWORD, S104_URLCOMPW *);
static BOOL   (WINAPI *p_InternetCanonicalizeUrlW)(LPCWSTR, LPWSTR, LPDWORD, DWORD);
static BOOL   (WINAPI *p_InternetTimeFromSystemTimeW)(const SYSTEMTIME *, DWORD, LPWSTR, DWORD);

/* shlwapi */
static BOOL    (WINAPI *p_PathCanonicalizeW)(LPWSTR, LPCWSTR);
static LPWSTR  (WINAPI *p_PathCombineW)(LPWSTR, LPCWSTR, LPCWSTR);
static BOOL    (WINAPI *p_PathMatchSpecW)(LPCWSTR, LPCWSTR);
static HRESULT (WINAPI *p_UrlCanonicalizeW)(LPCWSTR, LPWSTR, LPDWORD, DWORD);
static HRESULT (WINAPI *p_UrlEscapeW)(LPCWSTR, LPWSTR, LPDWORD, DWORD);
static HRESULT (WINAPI *p_UrlUnescapeW)(LPWSTR, LPWSTR, LPDWORD, DWORD);
static HRESULT (WINAPI *p_HashData)(const BYTE *, DWORD, BYTE *, DWORD);
static IStream *(WINAPI *p_SHCreateMemStream)(const BYTE *, UINT);

/* propsys */
static HRESULT (WINAPI *p_PSPropertyKeyFromString)(LPCWSTR, S104_PROPKEY *);
static HRESULT (WINAPI *p_PSStringFromPropertyKey)(const S104_PROPKEY *, LPWSTR, UINT);
static HRESULT (WINAPI *p_PSGetPropertyKeyFromName)(LPCWSTR, S104_PROPKEY *);
static HRESULT (WINAPI *p_PSGetNameFromPropertyKey)(const S104_PROPKEY *, LPWSTR *);
static HRESULT (WINAPI *p_PropVariantToInt32)(const void *, LONG *);
static HRESULT (WINAPI *p_PSCreateMemoryPropertyStore)(REFIID, void **);

/* rpcrt4 */
static LONG (WINAPI *p_UuidFromStringW)(LPWSTR, GUID *);
static LONG (WINAPI *p_UuidToStringW)(const GUID *, LPWSTR *);
static LONG (WINAPI *p_RpcStringFreeW)(LPWSTR *);
static int  (WINAPI *p_UuidCompare)(GUID *, GUID *, LONG *);
static LONG (WINAPI *p_RpcStringBindingComposeW)(LPWSTR, LPWSTR, LPWSTR, LPWSTR, LPWSTR, LPWSTR *);
static LONG (WINAPI *p_RpcStringBindingParseW)(LPWSTR, LPWSTR *, LPWSTR *, LPWSTR *, LPWSTR *, LPWSTR *);
static LONG (WINAPI *p_RpcNetworkIsProtseqValidW)(LPWSTR);

/* xmllite */
static HRESULT (WINAPI *p_CreateXmlReader)(REFIID, void **, void *);
static HRESULT (WINAPI *p_CreateXmlWriter)(REFIID, void **, void *);

/* P3 satellites */
static LONG    (WINAPI *p_MAPIAllocateBuffer)(ULONG, LPVOID *);
static LONG    (WINAPI *p_MAPIAllocateMore)(ULONG, LPVOID, LPVOID *);
static ULONG   (WINAPI *p_MAPIFreeBuffer)(LPVOID);
static HRESULT (WINAPI *p_DRMGetClientVersion)(void *);
static DWORD   (WINAPI *p_TraceRegisterExW)(LPCWSTR, DWORD);
static DWORD   (WINAPI *p_TracePutsExW)(DWORD, DWORD, LPCWSTR);
static DWORD   (WINAPI *p_TraceDeregisterW)(DWORD);
static DWORD   (WINAPI *p_RouterGetErrorStringW)(DWORD, LPWSTR *);
static LPWSTR  (WINAPI *p_BrandingFormatString)(LPCWSTR);
static BOOL    (WINAPI *p_IsCatalogFile)(HANDLE, WCHAR *);
static BOOL    (WINAPI *p_CryptCATAdminAcquireContext)(HANDLE *, const GUID *, DWORD);
static BOOL    (WINAPI *p_CryptCATAdminReleaseContext)(HANDLE, DWORD);
static DWORD   (WINAPI *p_mmioStringToFOURCCA)(LPCSTR, UINT);
static UINT    (WINAPI *p_timeGetDevCaps)(S104_TIMECAPS *, UINT);
static UINT    (WINAPI *p_timeBeginPeriod)(UINT);
static UINT    (WINAPI *p_timeEndPeriod)(UINT);
static UINT    (WINAPI *p_waveOutGetNumDevs)(void);

static void d10_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)d;
    switch (op) {
    case 0: { /* urlmon: CreateUri + IUri + CoInternetParseUrl + FindMimeFromData */
        static const WCHAR *uris[] = { L"https://example.com:8443/a/b?k=1#f", L"http://[::1]:8080/", L"file:///C:/test.txt", L"not a uri" };
        void *uri = NULL;
        HRESULT h1 = p_CreateUri ? p_CreateUri(uris[a % 4], 0, 0, &uri) : E_NOTIMPL;
        DWORD port = 0, scheme = 0;
        if (uri) {
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetDw)(void *, DWORD *);
            ((PFN_GetDw)VSLOT(uri, 23))(uri, &port);
            ((PFN_GetDw)VSLOT(uri, 24))(uri, &scheme);
            com_release(uri);
        }
        WCHAR pbuf[128] = L""; DWORD pc = 0;
        HRESULT h2 = p_CoInternetParseUrl ? p_CoInternetParseUrl(uris[a % 3], (b & 1) ? 1 /* CANONICALIZE */ : 8 /* DOMAIN */, 0, pbuf, 128, &pc, 0) : E_NOTIMPL;
        static const BYTE html[] = "<html><body>hi</body></html>";
        static const BYTE png[]  = { 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A };
        LPWSTR mime = NULL;
        HRESULT h3 = p_FindMimeFromData ? p_FindMimeFromData(NULL, NULL, (c & 1) ? (LPVOID)html : (LPVOID)png, (c & 1) ? 28 : 8, NULL, 0, &mime, 0) : E_NOTIMPL;
        int mok = (mime != NULL && mime[0] != 0);
        if (mime && p_CoTaskMemFree) p_CoTaskMemFree(mime);
        snprintf(out, cap, "urlm:%08lX:%lu:%lu:%08lX:%08lX:%d", H(h1), H(scheme), H(port), H(h2), H(h3), mok);
        return;
    }
    case 1: { /* winhttp: Open/Close + CrackUrl/CreateUrl + TimeFrom/ToSystemTime */
        BOOL plat = p_WinHttpCheckPlatform ? p_WinHttpCheckPlatform() : -1;
        HANDLE h = p_WinHttpOpen ? p_WinHttpOpen(L"Titania/1.0", 1 /* NO_PROXY */, NULL, NULL, 0) : NULL;
        if (h && p_WinHttpCloseHandle) p_WinHttpCloseHandle(h);
        S104_URLCOMPW uc;
        WCHAR sch[16] = L"", hst[64] = L"", pth[64] = L"", ext[64] = L"";
        memset(&uc, 0, sizeof(uc));
        uc.dwStructSize = sizeof(uc);
        uc.lpszScheme = sch; uc.dwSchemeLength = 16;
        uc.lpszHostName = hst; uc.dwHostNameLength = 64;
        uc.lpszUrlPath = pth; uc.dwUrlPathLength = 64;
        uc.lpszExtraInfo = ext; uc.dwExtraInfoLength = 64;
        BOOL r1 = p_WinHttpCrackUrl ? p_WinHttpCrackUrl((a & 1) ? L"https://example.com:8443/p?q=1" : L"bad://", 0, 0, &uc) : -1;
        WCHAR rebuilt[160] = L""; DWORD rlen = 160;
        BOOL r2 = (r1 && p_WinHttpCreateUrl) ? p_WinHttpCreateUrl(&uc, 0, rebuilt, &rlen) : FALSE;
        SYSTEMTIME st = { 2025, 1, 3, 15, 12, 30, 0, 0 }, st2;
        memset(&st2, 0, sizeof(st2));
        WCHAR tbuf[64] = L"";
        BOOL r3 = p_WinHttpTimeFromSystemTime ? p_WinHttpTimeFromSystemTime(&st, tbuf) : -1;
        BOOL r4 = (r3 && p_WinHttpTimeToSystemTime) ? p_WinHttpTimeToSystemTime(tbuf, &st2) : FALSE;
        snprintf(out, cap, "whttp:%d:%d:%d:%u:%d:%d:%d:%u", plat ? 1 : 0, h != NULL, r1 ? 1 : 0, (unsigned)uc.nPort, r2 ? 1 : 0, r3 ? 1 : 0, r4 ? 1 : 0, (unsigned)st2.wYear);
        return;
    }
    case 2: { /* wininet: Open/Close + CrackUrl + CanonicalizeUrl + Time */
        HANDLE h = p_InternetOpenW ? p_InternetOpenW(L"Titania/1.0", 1 /* DIRECT */, NULL, NULL, 0) : NULL;
        if (h && p_InternetCloseHandle) p_InternetCloseHandle(h);
        S104_URLCOMPW uc;
        WCHAR hst[64] = L"", pth[64] = L"";
        memset(&uc, 0, sizeof(uc));
        uc.dwStructSize = sizeof(uc);
        uc.lpszHostName = hst; uc.dwHostNameLength = 64;
        uc.lpszUrlPath = pth; uc.dwUrlPathLength = 64;
        BOOL r1 = p_InternetCrackUrlW ? p_InternetCrackUrlW(L"http://example.org/a/b", 0, 0, &uc) : -1;
        WCHAR cb[128] = L""; DWORD cl = 128;
        BOOL r2 = p_InternetCanonicalizeUrlW ? p_InternetCanonicalizeUrlW(L"http://example.org/a b/c/../d", cb, &cl, 0) : -1;
        SYSTEMTIME st = { 2025, 6, 0, 1, 8, 0, 0, 0 };
        WCHAR tb[64] = L"";
        BOOL r3 = p_InternetTimeFromSystemTimeW ? p_InternetTimeFromSystemTimeW(&st, 0, tb, sizeof(tb)) : -1;
        snprintf(out, cap, "winet:%d:%d:%u:%d:%lu:%d", h != NULL, r1 ? 1 : 0, (unsigned)uc.nPort, r2 ? 1 : 0, H(cl), r3 ? 1 : 0);
        return;
    }
    case 3: { /* shlwapi: Path* + Url* + HashData + SHCreateMemStream */
        WCHAR p1[MAX_PATH] = L"", p2[MAX_PATH] = L"";
        BOOL r1 = p_PathCanonicalizeW ? p_PathCanonicalizeW(p1, L"C:\\a\\b\\..\\c\\file.txt") : -1;
        LPWSTR r2 = p_PathCombineW ? p_PathCombineW(p2, L"C:\\dir", L"sub\\x.dat") : NULL;
        BOOL r3 = p_PathMatchSpecW ? p_PathMatchSpecW(L"test.cpp", (a & 1) ? L"*.cpp;*.h" : L"*.rs") : -1;
        WCHAR u1[128] = L"", u2[128] = L""; DWORD l1 = 128, l2 = 128;
        HRESULT h1 = p_UrlEscapeW ? p_UrlEscapeW(L"http://e.com/a b?x=1", u1, &l1, 0) : E_NOTIMPL;
        HRESULT h2 = (SUCCEEDED(h1) && p_UrlUnescapeW) ? p_UrlUnescapeW(u1, u2, &l2, 0) : E_NOTIMPL;
        BYTE dig[8] = { 0 };
        HRESULT h3 = p_HashData ? p_HashData((const BYTE *)"titania", 7, dig, 8) : E_NOTIMPL;
        IStream *stm = p_SHCreateMemStream ? p_SHCreateMemStream((const BYTE *)"hello", 5) : NULL;
        BYTE rb[8] = { 0 }; ULONG nr = 0;
        if (stm) { IStream_Read(stm, rb, 5, &nr); IStream_Release(stm); }
        snprintf(out, cap, "shlw:%d:%d:%d:%08lX:%08lX:%08lX:%02X:%lu", r1 ? 1 : 0, r2 != NULL, r3 ? 1 : 0, H(h1), H(h2), H(h3), dig[0], H(nr));
        return;
    }
    case 4: { /* propsys: PropertyKey + MemoryPropertyStore + PropVariantToInt32 */
        S104_PROPKEY pk;
        memset(&pk, 0, sizeof(pk));
        HRESULT h1 = p_PSGetPropertyKeyFromName ? p_PSGetPropertyKeyFromName((a & 1) ? L"System.Title" : L"System.NoSuchProp104", &pk) : E_NOTIMPL;
        WCHAR kstr[64] = L"";
        HRESULT h2 = (SUCCEEDED(h1) && p_PSStringFromPropertyKey) ? p_PSStringFromPropertyKey(&pk, kstr, 64) : E_NOTIMPL;
        LPWSTR nm = NULL;
        HRESULT h3 = (SUCCEEDED(h1) && p_PSGetNameFromPropertyKey) ? p_PSGetNameFromPropertyKey(&pk, &nm) : E_NOTIMPL;
        if (nm && p_CoTaskMemFree) p_CoTaskMemFree(nm);
        void *store = NULL;
        HRESULT h4 = p_PSCreateMemoryPropertyStore ? p_PSCreateMemoryPropertyStore(&G_IID_PropStore, &store) : E_NOTIMPL;
        DWORD cnt = 0;
        LONG outi = 0;
        if (store) {
            S104_PROPVAR pv, pv2;
            memset(&pv, 0, sizeof(pv)); memset(&pv2, 0, sizeof(pv2));
            pv.vt = VT_I4; pv.u.lVal = (int32_t)(b % 1000);
            S104_PROPKEY k2 = { { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } }, 2 };
            typedef HRESULT (STDMETHODCALLTYPE *PFN_SetVal)(void *, const S104_PROPKEY *, const void *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetVal)(void *, const S104_PROPKEY *, void *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetCnt)(void *, DWORD *);
            ((PFN_SetVal)VSLOT(store, 6))(store, &k2, &pv);
            ((PFN_GetCnt)VSLOT(store, 3))(store, &cnt);
            ((PFN_GetVal)VSLOT(store, 5))(store, &k2, &pv2);
            if (p_PropVariantToInt32) p_PropVariantToInt32(&pv2, &outi);
            com_release(store);
        }
        snprintf(out, cap, "prop:%08lX:%08lX:%08lX:%08lX:%lu:%ld", H(h1), H(h2), H(h3), H(h4), H(cnt), (long)outi);
        return;
    }
    case 5: { /* rpcrt4: Uuid + StringBindingCompose/Parse + ProtseqValid */
        GUID g1, g2;
        memset(&g1, 0, sizeof(g1)); memset(&g2, 0, sizeof(g2));
        static WCHAR ustr[] = L"12345678-1234-5678-9abc-def012345678";
        LONG r1 = p_UuidFromStringW ? p_UuidFromStringW((a & 1) ? ustr : L"not-a-uuid", &g1) : -1;
        LPWSTR s1 = NULL;
        LONG r2 = (r1 == 0 && p_UuidToStringW) ? p_UuidToStringW(&g1, &s1) : -1;
        int eq = (s1 && _wcsicmp(s1, ustr) == 0);
        if (s1 && p_RpcStringFreeW) p_RpcStringFreeW(&s1);
        LPWSTR sb = NULL, ps = NULL, na = NULL, ep = NULL;
        LONG r3 = p_RpcStringBindingComposeW ? p_RpcStringBindingComposeW(NULL, L"ncalrpc", NULL, L"ep104", NULL, &sb) : -1;
        LONG r4 = (r3 == 0 && sb && p_RpcStringBindingParseW) ? p_RpcStringBindingParseW(sb, NULL, &ps, &na, &ep, NULL) : -1;
        if (ps && p_RpcStringFreeW) p_RpcStringFreeW(&ps);
        if (na && p_RpcStringFreeW) p_RpcStringFreeW(&na);
        if (ep && p_RpcStringFreeW) p_RpcStringFreeW(&ep);
        if (sb && p_RpcStringFreeW) p_RpcStringFreeW(&sb);
        static WCHAR seq0[] = L"ncalrpc", seq1[] = L"ncacn_ip_tcp", seq2[] = L"bogus_seq";
        LONG r5 = p_RpcNetworkIsProtseqValidW ? p_RpcNetworkIsProtseqValidW((b % 3 == 0) ? seq0 : ((b % 3 == 1) ? seq1 : seq2)) : -1;
        snprintf(out, cap, "rpc:%ld:%ld:%d:%ld:%ld:%ld", (long)r1, (long)r2, eq, (long)r3, (long)r4, (long)r5);
        return;
    }
    case 6: { /* xmllite: Reader + Writer round-trip via SHCreateMemStream */
        if (!p_CreateXmlReader || !p_CreateXmlWriter || !p_SHCreateMemStream) { snprintf(out, cap, "noxml"); return; }
        void *wtr = NULL, *rdr = NULL;
        HRESULT h1 = p_CreateXmlWriter(&G_IID_XmlWriter, &wtr, NULL);
        IStream *stm = p_SHCreateMemStream(NULL, 0);
        HRESULT h2 = E_FAIL;
        int nodes = 0;
        if (SUCCEEDED(h1) && wtr && stm) {
            typedef HRESULT (STDMETHODCALLTYPE *PFN_SetIO)(void *, IUnknown *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_StartDoc)(void *, int);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_StartEl)(void *, LPCWSTR, LPCWSTR, LPCWSTR);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_Attr)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_Str)(void *, LPCWSTR);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_Void)(void *);
            ((PFN_SetIO)VSLOT(wtr, 3))(wtr, (IUnknown *)stm);
            ((PFN_StartDoc)VSLOT(wtr, 26))(wtr, 0);
            ((PFN_StartEl)VSLOT(wtr, 27))(wtr, NULL, L"root", NULL);
            ((PFN_Attr)VSLOT(wtr, 7))(wtr, NULL, L"k", NULL, L"1");
            ((PFN_Str)VSLOT(wtr, 28))(wtr, L"hello");
            ((PFN_Void)VSLOT(wtr, 15))(wtr); /* WriteEndElement */
            ((PFN_Void)VSLOT(wtr, 14))(wtr); /* WriteEndDocument */
            ((PFN_Void)VSLOT(wtr, 31))(wtr); /* Flush */
            LARGE_INTEGER z = { { 0, 0 } };
            IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
            h2 = p_CreateXmlReader(&G_IID_XmlReader, &rdr, NULL);
            if (SUCCEEDED(h2) && rdr) {
                typedef HRESULT (STDMETHODCALLTYPE *PFN_Read)(void *, int *);
                ((PFN_SetIO)VSLOT(rdr, 3))(rdr, (IUnknown *)stm);
                int nt = 0;
                while (((PFN_Read)VSLOT(rdr, 6))(rdr, &nt) == S_OK && nodes < 32) nodes++;
                com_release(rdr);
            }
        }
        if (wtr) com_release(wtr);
        if (stm) IStream_Release(stm);
        snprintf(out, cap, "xml:%08lX:%08lX:%d", H(h1), H(h2), nodes);
        return;
    }
    case 7: { /* Satellites 1: mapi32 + rtutils + winbrand */
        LPVOID mb1 = NULL, mb2 = NULL;
        LONG r1 = p_MAPIAllocateBuffer ? p_MAPIAllocateBuffer(64, &mb1) : -1;
        LONG r2 = (r1 == 0 && mb1 && p_MAPIAllocateMore) ? p_MAPIAllocateMore(32, mb1, &mb2) : -1;
        ULONG r3 = (mb1 && p_MAPIFreeBuffer) ? p_MAPIFreeBuffer(mb1) : 999;
        DWORD tid = p_TraceRegisterExW ? p_TraceRegisterExW(L"Titania104", 0) : 0xFFFFFFFFu;
        if (tid != 0xFFFFFFFFu && p_TracePutsExW) p_TracePutsExW(tid, 0, L"probe");
        DWORD td = (tid != 0xFFFFFFFFu && p_TraceDeregisterW) ? p_TraceDeregisterW(tid) : 999;
        LPWSTR rerr = NULL;
        DWORD r4 = p_RouterGetErrorStringW ? p_RouterGetErrorStringW((a & 1) ? 600u : 99999u, &rerr) : 999;
        int rel = (r4 == NO_ERROR && rerr && rerr[0] != 0);
        if (rerr) LocalFree(rerr);
        LPWSTR br = p_BrandingFormatString ? p_BrandingFormatString((b & 1) ? L"%WINDOWS_SHORT%" : L"PlainText") : NULL;
        int brok = (br != NULL && br[0] != 0);
        if (br) GlobalFree(br);
        snprintf(out, cap, "sat1:%ld:%ld:%lu:%d:%lu:%lu:%d:%d", (long)r1, (long)r2, H(r3), tid != 0xFFFFFFFFu, H(td), H(r4), rel, brok);
        return;
    }
    case 8: { /* Satellites 2: mscat32 + msdrm + DLL load/DllCanUnloadNow on inetcomm/feclient/cryptext/acledit/connect */
        BOOL icf = p_IsCatalogFile ? p_IsCatalogFile(NULL, L"C:\\Windows\\System32\\kernel32.dll") : -1;
        HANDLE cat = NULL;
        BOOL c1 = p_CryptCATAdminAcquireContext ? p_CryptCATAdminAcquireContext(&cat, NULL, 0) : -1;
        if (cat && p_CryptCATAdminReleaseContext) p_CryptCATAdminReleaseContext(cat, 0);
        BYTE dver[1556];
        memset(dver, 0, sizeof(dver));
        *(UINT *)dver = 1; /* DRM_CLIENT_VERSION_INFO.uStructVersion */
        HRESULT hdrm = p_DRMGetClientVersion ? p_DRMGetClientVersion(dver) : E_NOTIMPL;
        int m = (D10.m_inetc != NULL) | ((D10.m_fe != NULL) << 1) | ((D10.m_cext != NULL) << 2) |
                ((D10.m_acl != NULL) << 3) | ((D10.m_conn != NULL) << 4);
        snprintf(out, cap, "sat2:%d:%d:%08lX:%x", icf ? 1 : 0, c1 ? 1 : 0, H(hdrm), m);
        return;
    }
    case 9: { /* winmm extra: mmioStringToFOURCC + timeGetDevCaps + timeBegin/EndPeriod */
        DWORD f1 = p_mmioStringToFOURCCA ? p_mmioStringToFOURCCA((a & 1) ? "wave" : "RIFF", (b & 1) ? 0x10 /* TOUPPER */ : 0) : 0;
        S104_TIMECAPS tc = { 0, 0 };
        UINT r1 = p_timeGetDevCaps ? p_timeGetDevCaps(&tc, (c % 3 == 0) ? 2u : (UINT)sizeof(tc)) : 999;
        UINT per = (a % 3 == 0) ? 1u : ((a % 3 == 1) ? 0u : 99999u);
        UINT r2 = p_timeBeginPeriod ? p_timeBeginPeriod(per) : 999;
        UINT r3 = (r2 == 0 && p_timeEndPeriod) ? p_timeEndPeriod(per) : (p_timeEndPeriod ? p_timeEndPeriod(per) : 999);
        UINT nd = p_waveOutGetNumDevs ? p_waveOutGetNumDevs() : 0;
        snprintf(out, cap, "mm:%08lX:%u:%d:%u:%u:%d", H(f1), r1, tc.wPeriodMin > 0, r2, r3, nd > 0);
        return;
    }
    }
}

static void fuzz_s104_p3_com_misc(void)
{
    int ok;
    memset(&D10, 0, sizeof(D10));
    GUARD_TRY
    D10.m_url   = LoadLibraryA("urlmon.dll");
    D10.m_wh    = LoadLibraryA("winhttp.dll");
    D10.m_wi    = LoadLibraryA("wininet.dll");
    D10.m_shlw  = LoadLibraryA("shlwapi.dll");
    D10.m_prop  = LoadLibraryA("propsys.dll");
    D10.m_rpc   = LoadLibraryA("rpcrt4.dll");
    D10.m_xml   = LoadLibraryA("xmllite.dll");
    D10.m_mapi  = LoadLibraryA("mapi32.dll");
    D10.m_inetc = LoadLibraryA("inetcomm.dll");
    D10.m_drm   = LoadLibraryA("msdrm.dll");
    D10.m_rtu   = LoadLibraryA("rtutils.dll");
    D10.m_fe    = LoadLibraryA("feclient.dll");
    D10.m_brand = LoadLibraryA("winbrand.dll");
    D10.m_cext  = LoadLibraryA("cryptext.dll");
    D10.m_acl   = LoadLibraryA("acledit.dll");
    D10.m_cat   = LoadLibraryA("mscat32.dll");
    D10.m_conn  = LoadLibraryA("connect.dll");
    D10.m_winmm = LoadLibraryA("winmm.dll");

    LOAD(D10.m_url, CreateUri);
    LOAD(D10.m_url, CoInternetParseUrl);
    LOAD(D10.m_url, CoInternetCombineUrl);
    LOAD(D10.m_url, FindMimeFromData);
    LOAD(D10.m_url, IsValidURL);

    LOAD(D10.m_wh, WinHttpCheckPlatform);
    LOAD(D10.m_wh, WinHttpOpen);
    LOAD(D10.m_wh, WinHttpCloseHandle);
    LOAD(D10.m_wh, WinHttpCrackUrl);
    LOAD(D10.m_wh, WinHttpCreateUrl);
    LOAD(D10.m_wh, WinHttpTimeFromSystemTime);
    LOAD(D10.m_wh, WinHttpTimeToSystemTime);

    LOAD(D10.m_wi, InternetOpenW);
    LOAD(D10.m_wi, InternetCloseHandle);
    LOAD(D10.m_wi, InternetCrackUrlW);
    LOAD(D10.m_wi, InternetCanonicalizeUrlW);
    LOAD(D10.m_wi, InternetTimeFromSystemTimeW);

    LOAD(D10.m_shlw, PathCanonicalizeW);
    LOAD(D10.m_shlw, PathCombineW);
    LOAD(D10.m_shlw, PathMatchSpecW);
    LOAD(D10.m_shlw, UrlCanonicalizeW);
    LOAD(D10.m_shlw, UrlEscapeW);
    LOAD(D10.m_shlw, UrlUnescapeW);
    LOAD(D10.m_shlw, HashData);
    LOAD(D10.m_shlw, SHCreateMemStream);

    LOAD(D10.m_prop, PSPropertyKeyFromString);
    LOAD(D10.m_prop, PSStringFromPropertyKey);
    LOAD(D10.m_prop, PSGetPropertyKeyFromName);
    LOAD(D10.m_prop, PSGetNameFromPropertyKey);
    LOAD(D10.m_prop, PropVariantToInt32);
    LOAD(D10.m_prop, PSCreateMemoryPropertyStore);

    LOAD(D10.m_rpc, UuidFromStringW);
    LOAD(D10.m_rpc, UuidToStringW);
    LOAD(D10.m_rpc, RpcStringFreeW);
    LOAD(D10.m_rpc, UuidCompare);
    LOAD(D10.m_rpc, RpcStringBindingComposeW);
    LOAD(D10.m_rpc, RpcStringBindingParseW);
    LOAD(D10.m_rpc, RpcNetworkIsProtseqValidW);

    LOAD(D10.m_xml, CreateXmlReader);
    LOAD(D10.m_xml, CreateXmlWriter);

    LOAD(D10.m_mapi,  MAPIAllocateBuffer);
    LOAD(D10.m_mapi,  MAPIAllocateMore);
    LOAD(D10.m_mapi,  MAPIFreeBuffer);
    LOAD(D10.m_drm,   DRMGetClientVersion);
    LOAD(D10.m_rtu,   TraceRegisterExW);
    LOAD(D10.m_rtu,   TracePutsExW);
    LOAD(D10.m_rtu,   TraceDeregisterW);
    LOAD(D10.m_rtu,   RouterGetErrorStringW);
    LOAD(D10.m_brand, BrandingFormatString);
    LOAD(D10.m_cat,   IsCatalogFile);
    LOAD(D10.m_cat,   CryptCATAdminAcquireContext);
    LOAD(D10.m_cat,   CryptCATAdminReleaseContext);
    LOAD(D10.m_winmm, mmioStringToFOURCCA);
    LOAD(D10.m_winmm, timeGetDevCaps);
    LOAD(D10.m_winmm, timeBeginPeriod);
    LOAD(D10.m_winmm, timeEndPeriod);
    LOAD(D10.m_winmm, waveOutGetNumDevs);
    GUARD_END

    ok = (D10.m_url || D10.m_wh || D10.m_shlw || D10.m_rpc || D10.m_xml);
    run_domain("s104_p3_com_misc", 0x1041010ULL, 10, ok, "nodll", d10_step);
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
    printf("# sweep104_oracle: 5 stateful Wave #22 P3 domains x 200 steps = 1000 transitions\n");
    fuzz_s104_p3_net_sec();
    fuzz_s104_p3_shell_msi();
    fuzz_s104_p3_ui_gdi_text();
    fuzz_s104_p3_crt_icu_core();
    fuzz_s104_p3_com_misc();
    common_cleanup();
    fflush(stdout);
    return 0;
}
