/*
 * sweep18_oracle.c - Sweep Pack 18: Offline DNS/IPHlpApi, WinHTTP/WinINet
 *                    URL/Header/Option Matrices, SSPI/Schannel Package Info,
 *                    Services, EventLog, WTS, Power & Volume/Drive
 *
 * Strictly OFFLINE & CI-safe (ZERO external network calls, ZERO DNS lookups,
 * ZERO remote SMB/RPC host connects, ZERO blocking waits).
 *
 * Covers 6 deterministic Windows 11 10.0.26100 matrices:
 *   1. DNS Offline (dnsapi.dll): DnsValidateName_W/A full format matrix,
 *      DnsNameCompare_W/A, DnsRecordListFree
 *   2. IPHlpApi Offline (iphlpapi.dll): GetAdaptersInfo/Addresses,
 *      GetIpForward/If/Tcp/Udp/IpAddrTable, GetNetworkParams, GetIfEntry,
 *      GetBestInterface, ConvertInterface*Luid*, ParseNetworkString matrix
 *   3. WinHTTP Offline (winhttp.dll): Open/Connect/OpenRequest/AddRequestHeaders,
 *      SetTimeouts, Query/SetOption, CrackUrl/CreateUrl, TimeFrom/ToSystemTime
 *   4. WinINet Offline (wininet.dll): Open/Connect(HTTP only), Query/SetOption,
 *      CrackUrl/CreateUrl, CanonicalizeUrl, CombineUrl, TimeFrom/ToSystemTime,
 *      SetCookieEx/GetCookieEx
 *   5. SSPI / Schannel (secur32.dll): EnumerateSecurityPackagesW,
 *      QuerySecurityPackageInfoW, AcquireCredentialsHandleW,
 *      FreeCredentialsHandle, DeleteSecurityContext, GetUserNameExW
 *   6. Services, EventLog, WTS, Power & Volume/Drive (advapi32/wtsapi32/
 *      powrprof/kernel32): local SCM/Service/Status, local EventLog, WTS,
 *      CallNtPowerInformation, DriveType/LogicalDrives/DosDevice/VolumePath
 *
 * Imports ONLY KERNEL32.dll + CRT; compiles cleanly with both MSVC (cl /O2 /std:c11)
 * and MinGW GCC (-O2 -std=c11 -Wall -Wextra -Werror).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef _MSC_VER
#include <setjmp.h>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wclobbered"
#endif
#endif

#define CNT(a)       (sizeof(a) / sizeof((a)[0]))
#define GLE_SENTINEL 0x55AA1234u
#define FILL_BYTE    0xA5u
#define BOGUS_HANDLE ((HANDLE)(uintptr_t)0xDEADBEE0u)

/* =========================================================================
 * Manual ABI types & constants (zero extra headers or import libraries)
 * ========================================================================= */
typedef LONG SW_NTSTATUS;

/* IPHlpApi ParseNetworkString */
typedef struct {
    DWORD Format;
    union {
        BYTE  Raw[544];
    } u;
} SW_NET_ADDRESS_INFO;

/* WinHTTP / WinINet URL_COMPONENTSW (identical layout on x86/x64) */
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
} SW_URL_COMPONENTSW;

/* SSPI SecHandle & SecPkgInfoW */
typedef struct {
    ULONG_PTR dwLower;
    ULONG_PTR dwUpper;
} SW_SECHANDLE;

typedef struct {
    ULONG  fCapabilities;
    USHORT wVersion;
    USHORT wRPCID;
    ULONG  cbMaxToken;
    LPWSTR Name;
    LPWSTR Comment;
} SW_SECPKGINFO_W;

_Static_assert(sizeof(SW_NET_ADDRESS_INFO) >= 528u, "NET_ADDRESS_INFO ABI");
_Static_assert(sizeof(SW_SECHANDLE) == 2u * sizeof(ULONG_PTR), "SecHandle ABI");
_Static_assert(sizeof(SW_URL_COMPONENTSW) == (sizeof(void *) == 8 ? 104u : 60u), "URL_COMPONENTSW ABI");
_Static_assert(sizeof(SW_SECPKGINFO_W) == (sizeof(void *) == 8 ? 32u : 20u), "SecPkgInfoW ABI");

/* =========================================================================
 * Harness: dynamic loader, SEH/VEH guard, TSV emission, privilege drop
 * ========================================================================= */
static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void __cdecl noop_iph(const wchar_t *e, const wchar_t *f, const wchar_t *fi, unsigned int l, uintptr_t r)
{
    (void)e; (void)f; (void)fi; (void)l; (void)r;
}

static void install_noop_iph(void)
{
    typedef void (__cdecl *fn_iph_t)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
    typedef fn_iph_t (__cdecl *fn_set_iph_t)(fn_iph_t);
    typedef unsigned int (__cdecl *fn_set_abort_t)(unsigned int, unsigned int);
    fn_set_iph_t p_uiph = (fn_set_iph_t)gpa(L"ucrtbase.dll", "_set_invalid_parameter_handler");
    fn_set_iph_t p_miph = (fn_set_iph_t)gpa(L"msvcrt.dll", "_set_invalid_parameter_handler");
    fn_set_abort_t p_uab = (fn_set_abort_t)gpa(L"ucrtbase.dll", "_set_abort_behavior");
    fn_set_abort_t p_mab = (fn_set_abort_t)gpa(L"msvcrt.dll", "_set_abort_behavior");
    if (p_uiph) p_uiph(noop_iph);
    if (p_miph) p_miph(noop_iph);
    if (p_uab) p_uab(0, 3u);
    if (p_mab) p_mab(0, 3u);
#ifdef _MSC_VER
    _set_invalid_parameter_handler(noop_iph);
    _set_abort_behavior(0, 3u);
#endif
}

#ifndef _MSC_VER
static volatile int   g_veh_armed = 0;
static jmp_buf        g_veh_jmp;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK probe_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c != 0x40010006u && c != 0x4001000Au && c != 0x406D1388u &&
            c != EXCEPTION_STACK_OVERFLOW) {
            g_veh_armed = 0;
            g_veh_code = c;
            longjmp(g_veh_jmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

#ifdef _MSC_VER
#define probe_try_begin() do { int _exc = 0; DWORD _exc_code = 0; __try {
#define probe_try_end()   } __except (EXCEPTION_EXECUTE_HANDLER) { _exc = 1; _exc_code = GetExceptionCode(); }
#define probe_try_done()  (void)_exc; (void)_exc_code; } while (0)
#else
#define probe_try_begin() do { volatile int _exc = 0; volatile DWORD _exc_code = 0; \
                               if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1;
#define probe_try_end()   g_veh_armed = 0; } else { _exc = 1; _exc_code = g_veh_code; }
#define probe_try_done()  (void)_exc; (void)_exc_code; } while (0)
#endif

static void drop_dangerous_privileges(void)
{
    typedef BOOL (WINAPI *fn_OPT)(HANDLE, DWORD, PHANDLE);
    typedef BOOL (WINAPI *fn_LPV)(LPCWSTR, LPCWSTR, PLUID);
    typedef BOOL (WINAPI *fn_ATP)(HANDLE, BOOL, PTOKEN_PRIVILEGES, DWORD, PTOKEN_PRIVILEGES, PDWORD);
    static const WCHAR *const privs[] = {
        L"SeDebugPrivilege", L"SeSystemEnvironmentPrivilege", L"SeSystemtimePrivilege",
        L"SeLoadDriverPrivilege", L"SeShutdownPrivilege", L"SeTcbPrivilege",
        L"SeIncreaseBasePriorityPrivilege", L"SeProfileSingleProcessPrivilege",
        L"SeIncreaseQuotaPrivilege", L"SeSystemProfilePrivilege", L"SeSecurityPrivilege",
        L"SeTakeOwnershipPrivilege", L"SeManageVolumePrivilege", L"SeBackupPrivilege",
        L"SeRestorePrivilege", L"SeTimeZonePrivilege", L"SeRemoteShutdownPrivilege",
        L"SeAuditPrivilege", L"SeImpersonatePrivilege", L"SeAssignPrimaryTokenPrivilege",
        L"SeCreateTokenPrivilege", L"SeIncreaseWorkingSetPrivilege", L"SeLockMemoryPrivilege"
    };
    fn_OPT pOPT = (fn_OPT)gpa(L"advapi32.dll", "OpenProcessToken");
    fn_LPV pLPV = (fn_LPV)gpa(L"advapi32.dll", "LookupPrivilegeValueW");
    fn_ATP pATP = (fn_ATP)gpa(L"advapi32.dll", "AdjustTokenPrivileges");
    HANDLE tok = NULL;
    if (!pOPT || !pLPV || !pATP) return;
    if (!pOPT(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    for (size_t i = 0; i < CNT(privs); i++) {
        TOKEN_PRIVILEGES tp;
        memset(&tp, 0, sizeof(tp));
        if (pLPV(NULL, privs[i], &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            pATP(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
        }
    }
    CloseHandle(tok);
}

static int buf_mutated(const void *p, size_t n)
{
    const BYTE *b = (const BYTE *)p;
    for (size_t i = 0; i < n; i++)
        if (b[i] != FILL_BYTE) return 1;
    return 0;
}

static size_t safe_wcsnlen(const WCHAR *s, size_t maxn)
{
    size_t i = 0;
    while (i < maxn && s[i] != 0) i++;
    return i;
}

static void esc_wstr(const WCHAR *s, size_t n, char *dst, size_t cap)
{
    size_t o = 0;
    if (!cap) return;
    if (!s) { snprintf(dst, cap, "<NULL>"); return; }
    for (size_t i = 0; i < n && o + 7 < cap; i++) {
        unsigned c = (unsigned)s[i];
        if (c == '\r') { dst[o++] = '\\'; dst[o++] = 'r'; }
        else if (c == '\n') { dst[o++] = '\\'; dst[o++] = 'n'; }
        else if (c == '\t') { dst[o++] = '\\'; dst[o++] = 't'; }
        else if (c == '\\') { dst[o++] = '\\'; dst[o++] = '\\'; }
        else if (c >= 0x20u && c <= 0x7Eu) { dst[o++] = (char)c; }
        else {
            int r = snprintf(dst + o, cap - o, "\\u%04x", c & 0xFFFFu);
            if (r > 0) o += (size_t)r;
        }
    }
    dst[o] = '\0';
}

static void fmt_gle(char *dst, size_t cap, DWORD gle)
{
    if (gle == GLE_SENTINEL) snprintf(dst, cap, "UNCHANGED");
    else snprintf(dst, cap, "0x%08lx", (unsigned long)gle);
}

static void emit(const char *key, const char *ret, const char *gle, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, ret, gle, (extra && extra[0]) ? extra : "-");
}

static void emit_exc(const char *key, DWORD code)
{
    char rb[32];
    snprintf(rb, sizeof(rb), "EXC:0x%08lx", (unsigned long)code);
    emit(key, rb, "-", "-");
}

static void emit_bool_fn(const char *key, BOOL ok, DWORD gle, const char *extra)
{
    char gb[24];
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, ok ? "1" : "0", gb, extra);
}

static void emit_u32_fn(const char *key, DWORD v, DWORD gle, const char *extra)
{
    char rb[24], gb[24];
    snprintf(rb, sizeof(rb), "0x%08lx", (unsigned long)v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

static void emit_int_fn(const char *key, long long v, DWORD gle, const char *extra)
{
    char rb[32], gb[24];
    snprintf(rb, sizeof(rb), "%lld", v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

static void emit_ptr_fn(const char *key, const void *p, DWORD gle, const char *extra)
{
    char gb[24];
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, p ? "NONNULL" : "NULL", gb, extra);
}

static void emit_nt_fn(const char *key, SW_NTSTATUS st, DWORD gle, const char *extra)
{
    char rb[24], gb[24];
    snprintf(rb, sizeof(rb), "0x%08lx", (unsigned long)st);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

/* Sequence ret before GetLastError() across MSVC right-to-left arg eval */
#define emit_bool(k_, v_, gle_, ex_) do { const char *_ek = (k_); BOOL _ev = (v_); DWORD _eg = (gle_); const char *_ex = (ex_); emit_bool_fn(_ek, _ev, _eg, _ex); } while (0)
#define emit_u32(k_, v_, gle_, ex_)  do { const char *_ek = (k_); DWORD _ev = (v_); DWORD _eg = (gle_); const char *_ex = (ex_); emit_u32_fn(_ek, _ev, _eg, _ex); } while (0)
#define emit_int(k_, v_, gle_, ex_)  do { const char *_ek = (k_); long long _ev = (v_); DWORD _eg = (gle_); const char *_ex = (ex_); emit_int_fn(_ek, _ev, _eg, _ex); } while (0)
#define emit_ptr(k_, v_, gle_, ex_)  do { const char *_ek = (k_); const void *_ev = (v_); DWORD _eg = (gle_); const char *_ex = (ex_); emit_ptr_fn(_ek, _ev, _eg, _ex); } while (0)
#define emit_nt(k_, v_, gle_, ex_)   do { const char *_ek = (k_); SW_NTSTATUS _ev = (v_); DWORD _eg = (gle_); const char *_ex = (ex_); emit_nt_fn(_ek, _ev, _eg, _ex); } while (0)

#define TRY_BOOL(k_, expr_) do { volatile BOOL _tb = FALSE; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _tb = (expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_bool_fn((k_), _tb, _tg, "-"); probe_try_done(); } while (0)
#define TRY_U32(k_, expr_) do { volatile DWORD _tu = 0; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _tu = (expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_u32_fn((k_), _tu, _tg, "-"); probe_try_done(); } while (0)
#define TRY_NT(k_, expr_) do { volatile SW_NTSTATUS _tn = 0; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _tn = (expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_nt_fn((k_), _tn, _tg, "-"); probe_try_done(); } while (0)

/* =========================================================================
 * Section 1: DNS Offline Validation & Comparison (dnsapi.dll)
 * ========================================================================= */
static void probe_sec1_dns(void)
{
    typedef LONG (WINAPI *fn_DVNW)(PCWSTR, int);
    typedef LONG (WINAPI *fn_DVNA)(PCSTR, int);
    typedef BOOL (WINAPI *fn_DNCW)(PCWSTR, PCWSTR);
    typedef BOOL (WINAPI *fn_DNCA)(PCSTR, PCSTR);
    typedef void (WINAPI *fn_DRLF)(PVOID, int);
    fn_DVNW pDVNW = (fn_DVNW)gpa(L"dnsapi.dll", "DnsValidateName_W");
    fn_DVNA pDVNA = (fn_DVNA)gpa(L"dnsapi.dll", "DnsValidateName_A");
    fn_DNCW pDNCW = (fn_DNCW)gpa(L"dnsapi.dll", "DnsNameCompare_W");
    fn_DNCA pDNCA = (fn_DNCA)gpa(L"dnsapi.dll", "DnsNameCompare_A");
    fn_DRLF pDRLF = (fn_DRLF)gpa(L"dnsapi.dll", "DnsRecordListFree");
    char k[128];

    /* 64-char label (exceeds 63-byte DNS label limit) */
    WCHAR lbl64[72];
    for (int i = 0; i < 64; i++) lbl64[i] = L'a';
    lbl64[64] = L'.'; lbl64[65] = L'c'; lbl64[66] = L'o'; lbl64[67] = L'm'; lbl64[68] = 0;

    static const struct { const char *name; int fmt; } fmts[] = {
        { "dom",      0 }, /* DnsNameDomain */
        { "domlbl",   1 }, /* DnsNameDomainLabel */
        { "host",     2 }, /* DnsNameHostnameFull */
        { "hostlbl",  3 }, /* DnsNameHostnameLabel */
        { "wild",     4 }, /* DnsNameWildcard */
        { "srv",      5 }  /* DnsNameSrvRecord */
    };
    struct { const char *name; PCWSTR s; } names[] = {
        { "ex_com",     L"example.com" },
        { "ex_dot",     L"example.com." },
        { "single",     L"host1" },
        { "hyphen",     L"my-host.ex-ample.com" },
        { "numonly",    L"12345" },
        { "num_dom",    L"123.456" },
        { "srv_rec",    L"_http._tcp.example.com" },
        { "wild1",      L"*.example.com" },
        { "wild2",      L"*.*.example.com" },
        { "empty",      L"" },
        { "root_dot",   L"." },
        { "dbl_dot",    L"a..b.com" },
        { "lead_hyph",  L"-bad.com" },
        { "space",      L"bad host.com" },
        { "under",      L"bad_host.com" },
        { "lbl64",      lbl64 },
        { "null",       NULL }
    };

    for (size_t f = 0; f < CNT(fmts); f++) {
        for (size_t n = 0; n < CNT(names); n++) {
            snprintf(k, sizeof(k), "dns.valw.%s.%s", fmts[f].name, names[n].name);
            if (!pDVNW) { emit(k, "SKIP", "-", "-"); continue; }
            volatile LONG r = 0; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            r = pDVNW(names[n].s, fmts[f].fmt);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code); else emit_u32(k, (DWORD)r, g, "-");
            probe_try_done();
        }
    }

    /* Invalid format values */
    if (pDVNW) {
        static const int badf[] = { 6, 99, -1 };
        for (size_t i = 0; i < CNT(badf); i++) {
            snprintf(k, sizeof(k), "dns.valw.badfmt_%d", badf[i]);
            SetLastError(GLE_SENTINEL);
            emit_u32(k, (DWORD)pDVNW(L"example.com", badf[i]), GetLastError(), "-");
        }
    }

    /* DnsValidateName_A parity */
    {
        static const struct { const char *name; PCSTR s; int fmt; } acases[] = {
            { "dom_ok",    "example.com",            0 },
            { "dom_num",   "12345",                  0 },
            { "dom_under", "a_b.com",                0 },
            { "host_under","a_b.com",                2 },
            { "host_num",  "12345",                  2 },
            { "wild_ok",   "*.example.com",          4 },
            { "srv_ok",    "_http._tcp.example.com", 5 },
            { "empty",     "",                       0 },
            { "null",      NULL,                     0 },
            { "badfmt",    "example.com",            99 }
        };
        for (size_t i = 0; i < CNT(acases); i++) {
            snprintf(k, sizeof(k), "dns.vala.%s", acases[i].name);
            if (!pDVNA) { emit(k, "SKIP", "-", "-"); continue; }
            volatile LONG r = 0; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); r = pDVNA(acases[i].s, acases[i].fmt); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code); else emit_u32(k, (DWORD)r, g, "-");
            probe_try_done();
        }
    }

    /* DnsNameCompare_W & A */
    {
        static const struct { const char *name; PCWSTR a; PCWSTR b; } cw[] = {
            { "eq",         L"example.com",  L"example.com" },
            { "case",       L"Example.COM",  L"example.com" },
            { "trail_dot",  L"example.com",  L"example.com." },
            { "both_dot",   L"example.com.", L"EXAMPLE.COM." },
            { "diff",       L"a.com",        L"b.com" },
            { "empty_eq",   L"",             L"" },
            { "null_both",  NULL,            NULL },
            { "null_left",  NULL,            L"a.com" },
            { "null_right", L"a.com",        NULL }
        };
        for (size_t i = 0; i < CNT(cw); i++) {
            snprintf(k, sizeof(k), "dns.cmpw.%s", cw[i].name);
            if (!pDNCW) { emit(k, "SKIP", "-", "-"); continue; }
            volatile BOOL r = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); r = pDNCW(cw[i].a, cw[i].b); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code); else emit_bool(k, r, g, "-");
            probe_try_done();
        }

        if (pDNCA) {
            SetLastError(GLE_SENTINEL); emit_bool("dns.cmpa.case_dot", pDNCA("Example.COM", "example.com."), GetLastError(), "-");
            SetLastError(GLE_SENTINEL); emit_bool("dns.cmpa.diff", pDNCA("a.com", "b.com"), GetLastError(), "-");
            SetLastError(GLE_SENTINEL); emit_bool("dns.cmpa.null_both", pDNCA(NULL, NULL), GetLastError(), "-");
        }
        if (pDRLF) {
            SetLastError(GLE_SENTINEL); pDRLF(NULL, 1); emit_int("dns.recfree.null", 1, GetLastError(), "-");
        }
    }
}

/* =========================================================================
 * Section 2: IPHlpApi Offline Tables, Interface LUIDs & ParseNetworkString
 * ========================================================================= */
static void probe_sec2_iphlpapi(void)
{
    typedef DWORD (WINAPI *fn_GAI)(PVOID, PULONG);
    typedef ULONG (WINAPI *fn_GAA)(ULONG, ULONG, PVOID, PVOID, PULONG);
    typedef DWORD (WINAPI *fn_GTBL)(PVOID, PULONG, BOOL);
    typedef DWORD (WINAPI *fn_GIE)(PVOID);
    typedef DWORD (WINAPI *fn_GBI)(DWORD, PDWORD);
    typedef DWORD (WINAPI *fn_CIITL)(DWORD, uint64_t *);
    typedef DWORD (WINAPI *fn_CILTN)(const uint64_t *, PWSTR, SIZE_T);
    typedef DWORD (WINAPI *fn_CINTL)(PCWSTR, uint64_t *);
    typedef DWORD (WINAPI *fn_PNS)(PCWSTR, DWORD, SW_NET_ADDRESS_INFO *, USHORT *, BYTE *);

    fn_GAI   pGAI   = (fn_GAI)gpa(L"iphlpapi.dll", "GetAdaptersInfo");
    fn_GAA   pGAA   = (fn_GAA)gpa(L"iphlpapi.dll", "GetAdaptersAddresses");
    fn_GTBL  pGFwd  = (fn_GTBL)gpa(L"iphlpapi.dll", "GetIpForwardTable");
    fn_GTBL  pGIf   = (fn_GTBL)gpa(L"iphlpapi.dll", "GetIfTable");
    fn_GTBL  pGTcp  = (fn_GTBL)gpa(L"iphlpapi.dll", "GetTcpTable");
    fn_GTBL  pGUdp  = (fn_GTBL)gpa(L"iphlpapi.dll", "GetUdpTable");
    fn_GTBL  pGAddr = (fn_GTBL)gpa(L"iphlpapi.dll", "GetIpAddrTable");
    fn_GAI   pGNP   = (fn_GAI)gpa(L"iphlpapi.dll", "GetNetworkParams");
    fn_GIE   pGIE   = (fn_GIE)gpa(L"iphlpapi.dll", "GetIfEntry");
    fn_GBI   pGBI   = (fn_GBI)gpa(L"iphlpapi.dll", "GetBestInterface");
    fn_CIITL pCIITL = (fn_CIITL)gpa(L"iphlpapi.dll", "ConvertInterfaceIndexToLuid");
    fn_CILTN pCILTN = (fn_CILTN)gpa(L"iphlpapi.dll", "ConvertInterfaceLuidToNameW");
    fn_CINTL pCINTL = (fn_CINTL)gpa(L"iphlpapi.dll", "ConvertInterfaceNameToLuidW");
    fn_PNS   pPNS   = (fn_PNS)gpa(L"iphlpapi.dll", "ParseNetworkString");
    char k[128], ex[256];

    /* --- 2A. Buffer-size query matrices for table APIs --- */
    {
        BYTE smallbuf[4];
        BYTE bigbuf[65536];

        /* GetAdaptersInfo & GetNetworkParams */
        struct { const char *tag; fn_GAI fn; } g2[2] = {
            { "adapters_info", pGAI },
            { "net_params",    pGNP }
        };
        for (int t = 0; t < 2; t++) {
            for (int m = 0; m < 4; m++) {
                const char *mn = m == 0 ? "null_sz0" : (m == 1 ? "short4" : (m == 2 ? "null_szptr" : "full"));
                snprintf(k, sizeof(k), "ip.%s.%s", g2[t].tag, mn);
                if (!g2[t].fn) { emit(k, "SKIP", "-", "-"); continue; }
                ULONG sz = (m == 0) ? 0 : (m == 1 ? 4 : sizeof(bigbuf));
                PVOID bp = (m == 0) ? NULL : (m == 1 ? (PVOID)smallbuf : (PVOID)bigbuf);
                volatile DWORD r = 0; volatile DWORD g = 0;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                r = g2[t].fn(bp, m == 2 ? NULL : &sz);
                g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    snprintf(ex, sizeof(ex), "sz_gt0=%d", sz > 0 ? 1 : 0);
                    emit_u32(k, r, g, m == 2 ? "-" : ex);
                }
                probe_try_done();
            }
        }

        /* GetAdaptersAddresses family & size matrix */
        {
            static const struct { const char *name; ULONG fam; ULONG sz; int null_sz; } gaac[] = {
                { "unspec_sz0",  0,             0,             0 },
                { "unspec_sh4",  0,             4,             0 },
                { "unspec_full", 0,             sizeof(bigbuf), 0 },
                { "inet_sz0",    2,             0,             0 },
                { "inet_full",   2,             sizeof(bigbuf), 0 },
                { "inet6_sz0",   23,            0,             0 },
                { "inet6_full",  23,            sizeof(bigbuf), 0 },
                { "badfam_99",   99,            sizeof(bigbuf), 0 },
                { "null_szptr",  0,             0,             1 }
            };
            for (size_t i = 0; i < CNT(gaac); i++) {
                snprintf(k, sizeof(k), "ip.adapters_addr.%s", gaac[i].name);
                if (!pGAA) { emit(k, "SKIP", "-", "-"); continue; }
                ULONG sz = gaac[i].sz;
                PVOID bp = (sz == 0) ? NULL : (sz == 4 ? (PVOID)smallbuf : (PVOID)bigbuf);
                volatile ULONG r = 0; volatile DWORD g = 0;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                r = pGAA(gaac[i].fam, 0, NULL, bp, gaac[i].null_sz ? NULL : &sz);
                g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    snprintf(ex, sizeof(ex), "sz_gt0=%d", sz > 0 ? 1 : 0);
                    emit_u32(k, r, g, gaac[i].null_sz ? "-" : ex);
                }
                probe_try_done();
            }
        }

        /* 5 Get*Table(buf, &sz, bOrder) APIs */
        struct { const char *tag; fn_GTBL fn; } tbls[5] = {
            { "ipfwd",  pGFwd  },
            { "iftbl",  pGIf   },
            { "tcptbl", pGTcp  },
            { "udptbl", pGUdp  },
            { "ipaddr", pGAddr }
        };
        for (int t = 0; t < 5; t++) {
            for (int m = 0; m < 4; m++) {
                const char *mn = m == 0 ? "null_sz0" : (m == 1 ? "short4" : (m == 2 ? "null_szptr" : "full"));
                snprintf(k, sizeof(k), "ip.%s.%s", tbls[t].tag, mn);
                if (!tbls[t].fn) { emit(k, "SKIP", "-", "-"); continue; }
                ULONG sz = (m == 0) ? 0 : (m == 1 ? 4 : sizeof(bigbuf));
                PVOID bp = (m == 0) ? NULL : (m == 1 ? (PVOID)smallbuf : (PVOID)bigbuf);
                volatile DWORD r = 0; volatile DWORD g = 0;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                r = tbls[t].fn(bp, m == 2 ? NULL : &sz, TRUE);
                g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    snprintf(ex, sizeof(ex), "sz_gt0=%d", sz > 0 ? 1 : 0);
                    emit_u32(k, r, g, m == 2 ? "-" : ex);
                }
                probe_try_done();
            }
        }
    }

    /* --- 2B. GetIfEntry, GetBestInterface, ConvertInterface* --- */
    {
        if (pGIE) {
            volatile DWORD r = 0; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); r = pGIE(NULL); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc("ip.ifentry.null", _exc_code); else emit_u32("ip.ifentry.null", r, g, "-");
            probe_try_done();

            BYTE mib[1024];
            memset(mib, 0, sizeof(mib));
            /* dwIndex is at offset 512 (after WCHAR wszName[256]) in MIB_IFROW */
            DWORD badidx = 0xFFFFFFFFu;
            memcpy(mib + 512, &badidx, 4);
            SetLastError(GLE_SENTINEL);
            emit_u32("ip.ifentry.bad_idx", pGIE(mib), GetLastError(), "-");
        }

        if (pGBI) {
            DWORD idx = 0xDEADBEEFu;
            SetLastError(GLE_SENTINEL);
            DWORD r1 = pGBI(0x0100007Fu /* 127.0.0.1 */, &idx);
            snprintf(ex, sizeof(ex), "idx_nz=%d", (idx != 0 && idx != 0xDEADBEEFu) ? 1 : 0);
            emit_u32("ip.bestif.loopback", r1, GetLastError(), ex);

            TRY_U32("ip.bestif.null_out", pGBI(0x0100007Fu, NULL));
        }

        if (pCIITL && pCILTN && pCINTL) {
            uint64_t luid = 0;
            TRY_U32("ip.idx2luid.0", pCIITL(0, &luid));
            TRY_U32("ip.idx2luid.bad", pCIITL(0xFFFFFFFFu, &luid));
            TRY_U32("ip.idx2luid.null_out", pCIITL(1, NULL));

            WCHAR nbuf[256];
            uint64_t zluid = 0;
            TRY_U32("ip.luid2name.zero", pCILTN(&zluid, nbuf, CNT(nbuf)));
            TRY_U32("ip.luid2name.null_luid", pCILTN(NULL, nbuf, CNT(nbuf)));
            TRY_U32("ip.luid2name.null_buf", pCILTN(&zluid, NULL, 0));

            TRY_U32("ip.name2luid.bogus", pCINTL(L"bogus_if_sw18", &luid));
            TRY_U32("ip.name2luid.empty", pCINTL(L"", &luid));
            TRY_U32("ip.name2luid.null_name", pCINTL(NULL, &luid));
            TRY_U32("ip.name2luid.null_out", pCINTL(L"loopback_0", NULL));
        }
    }

    /* --- 2C. ParseNetworkString comprehensive offline parser matrix --- */
    {
        static const struct { const char *name; PCWSTR s; DWORD types; } pnsc[] = {
            { "v4_addr_all",      L"127.0.0.1",          0x3FFu },
            { "v4_addr_v4only",   L"127.0.0.1",          0x001u },
            { "v4_addr_v6only",   L"127.0.0.1",          0x008u },
            { "v4_svc_all",       L"127.0.0.1:8080",     0x3FFu },
            { "v4_svc_addr",      L"127.0.0.1:8080",     0x001u },
            { "v4_svc_badport",   L"127.0.0.1:99999",    0x3FFu },
            { "v4_net_all",       L"192.168.1.0/24",     0x3FFu },
            { "v4_net_badpfx",    L"192.168.1.0/33",     0x3FFu },
            { "v4_bad_oct",       L"256.0.0.1",          0x3FFu },
            { "v4_short",         L"10.1",               0x3FFu },
            { "v6_loop_all",      L"::1",                0x3FFu },
            { "v6_loop_v4only",   L"::1",                0x001u },
            { "v6_brack_svc",     L"[::1]:443",          0x3FFu },
            { "v6_scope_all",     L"fe80::1%5",          0x3FFu },
            { "v6_scope_noscope", L"fe80::1%5",          0x010u },
            { "v6_net_all",       L"2001:db8::/32",      0x3FFu },
            { "v6_net_badpfx",    L"2001:db8::/129",     0x3FFu },
            { "v6_bad",           L":::1",               0x3FFu },
            { "dns_addr_all",     L"example.com",        0x3FFu },
            { "dns_addr_iponly",  L"example.com",        0x009u },
            { "dns_svc_all",      L"example.com:80",     0x3FFu },
            { "dns_svc_addr",     L"example.com:80",     0x100u },
            { "empty_all",        L"",                   0x3FFu },
            { "null_str",         NULL,                  0x3FFu },
            { "types_zero",       L"127.0.0.1",          0x000u },
            { "types_bad_hi",     L"127.0.0.1",          0x80000000u }
        };
        for (size_t i = 0; i < CNT(pnsc); i++) {
            SW_NET_ADDRESS_INFO info;
            USHORT port = 0xFFFFu;
            BYTE pfx = 0xFFu;
            memset(&info, 0, sizeof(info));
            snprintf(k, sizeof(k), "ip.parsenet.%s", pnsc[i].name);
            if (!pPNS) { emit(k, "SKIP", "-", "-"); continue; }
            volatile DWORD r = 0; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            r = pPNS(pnsc[i].s, pnsc[i].types, &info, &port, &pfx);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "fmt=%lu,port=%u,pfx=%u",
                         (unsigned long)info.Format, (unsigned)port, (unsigned)pfx);
                emit_u32(k, r, g, ex);
            }
            probe_try_done();
        }
    }
}

/* =========================================================================
 * Section 3: WinHTTP Offline Matrix (winhttp.dll)
 * ========================================================================= */
static void probe_sec3_winhttp(void)
{
    typedef PVOID (WINAPI *fn_WHO)(PCWSTR, DWORD, PCWSTR, PCWSTR, DWORD);
    typedef PVOID (WINAPI *fn_WHC)(PVOID, PCWSTR, WORD, DWORD);
    typedef PVOID (WINAPI *fn_WHOR)(PVOID, PCWSTR, PCWSTR, PCWSTR, PCWSTR, PCWSTR *, DWORD);
    typedef BOOL  (WINAPI *fn_WHARH)(PVOID, PCWSTR, DWORD, DWORD);
    typedef BOOL  (WINAPI *fn_WHST)(PVOID, int, int, int, int);
    typedef BOOL  (WINAPI *fn_WHQO)(PVOID, DWORD, LPVOID, LPDWORD);
    typedef BOOL  (WINAPI *fn_WHSO)(PVOID, DWORD, LPVOID, DWORD);
    typedef BOOL  (WINAPI *fn_WHCH)(PVOID);
    typedef BOOL  (WINAPI *fn_WHCRACK)(PCWSTR, DWORD, DWORD, SW_URL_COMPONENTSW *);
    typedef BOOL  (WINAPI *fn_WHCREATE)(SW_URL_COMPONENTSW *, DWORD, LPWSTR, LPDWORD);
    typedef BOOL  (WINAPI *fn_WHTFS)(const SYSTEMTIME *, LPWSTR);
    typedef BOOL  (WINAPI *fn_WHTTS)(PCWSTR, SYSTEMTIME *);

    fn_WHO      pOpen  = (fn_WHO)gpa(L"winhttp.dll", "WinHttpOpen");
    fn_WHC      pConn  = (fn_WHC)gpa(L"winhttp.dll", "WinHttpConnect");
    fn_WHOR     pReq   = (fn_WHOR)gpa(L"winhttp.dll", "WinHttpOpenRequest");
    fn_WHARH    pAddH  = (fn_WHARH)gpa(L"winhttp.dll", "WinHttpAddRequestHeaders");
    fn_WHST     pTimeo = (fn_WHST)gpa(L"winhttp.dll", "WinHttpSetTimeouts");
    fn_WHQO     pQOpt  = (fn_WHQO)gpa(L"winhttp.dll", "WinHttpQueryOption");
    fn_WHSO     pSOpt  = (fn_WHSO)gpa(L"winhttp.dll", "WinHttpSetOption");
    fn_WHCH     pClose = (fn_WHCH)gpa(L"winhttp.dll", "WinHttpCloseHandle");
    fn_WHCRACK  pCrack = (fn_WHCRACK)gpa(L"winhttp.dll", "WinHttpCrackUrl");
    fn_WHCREATE pCreat = (fn_WHCREATE)gpa(L"winhttp.dll", "WinHttpCreateUrl");
    fn_WHTFS    pTFS   = (fn_WHTFS)gpa(L"winhttp.dll", "WinHttpTimeFromSystemTime");
    fn_WHTTS    pTTS   = (fn_WHTTS)gpa(L"winhttp.dll", "WinHttpTimeToSystemTime");
    char k[128], ex[256], esc[128];

    /* WinHttpOpen */
    {
        static const struct { const char *name; PCWSTR ua; DWORD acc; PCWSTR prx; DWORD fl; } oc[] = {
            { "noproxy",       L"Sweep18/1.0", 1, NULL,         0 },
            { "defproxy",      L"Sweep18/1.0", 0, NULL,         0 },
            { "named_proxy",   L"Sweep18/1.0", 3, L"http://127.0.0.1:8888", 0 },
            { "named_nullprx", L"Sweep18/1.0", 3, NULL,         0 },
            { "auto_proxy",    L"Sweep18/1.0", 4, NULL,         0 },
            { "bad_acc99",     L"Sweep18/1.0", 99, NULL,        0 },
            { "null_ua",       NULL,           1, NULL,         0 },
            { "empty_ua",      L"",            1, NULL,         0 },
            { "async",         L"Sweep18/1.0", 1, NULL,         0x10000000u },
            { "bad_flags",     L"Sweep18/1.0", 1, NULL,         0xFFFFFFFFu }
        };
        for (size_t i = 0; i < CNT(oc); i++) {
            snprintf(k, sizeof(k), "wh.open.%s", oc[i].name);
            if (!pOpen || !pClose) { emit(k, "SKIP", "-", "-"); continue; }
            SetLastError(GLE_SENTINEL);
            PVOID h = pOpen(oc[i].ua, oc[i].acc, oc[i].prx, NULL, oc[i].fl);
            emit_ptr(k, h, GetLastError(), "-");
            if (h) pClose(h);
        }
    }

    /* Session -> Connect -> OpenRequest -> Headers / Timeouts / Options */
    PVOID hSess = pOpen ? pOpen(L"Sweep18/1.0", 1, NULL, NULL, 0) : NULL;
    if (hSess && pConn && pReq && pAddH && pTimeo && pQOpt && pSOpt && pClose) {
        /* Connect matrix */
        static const struct { const char *name; int use_sess; PCWSTR host; WORD port; DWORD res; } cc[] = {
            { "valid_80",   1, L"example.invalid", 80,  0 },
            { "valid_443",  1, L"example.invalid", 443, 0 },
            { "port0",      1, L"example.invalid", 0,   0 },
            { "bad_res1",   1, L"example.invalid", 80,  1 },
            { "null_host",  1, NULL,               80,  0 },
            { "empty_host", 1, L"",                80,  0 },
            { "null_sess",  0, L"example.invalid", 80,  0 }
        };
        for (size_t i = 0; i < CNT(cc); i++) {
            snprintf(k, sizeof(k), "wh.conn.%s", cc[i].name);
            SetLastError(GLE_SENTINEL);
            PVOID c = pConn(cc[i].use_sess ? hSess : NULL, cc[i].host, cc[i].port, cc[i].res);
            emit_ptr(k, c, GetLastError(), "-");
            if (c) pClose(c);
        }

        PVOID hConn = pConn(hSess, L"example.invalid", 80, 0);
        if (hConn) {
            /* OpenRequest matrix */
            static const struct { const char *name; int use_c; PCWSTR verb; PCWSTR obj; PCWSTR ver; DWORD fl; } rc[] = {
                { "get_basic",  1, L"GET",  L"/path", L"HTTP/1.1", 0 },
                { "null_verb",  1, NULL,    L"/path", NULL,        0 },
                { "null_obj",   1, L"POST", NULL,     NULL,        0 },
                { "secure",     1, L"GET",  L"/",     NULL,        0x00800000u },
                { "bad_flags",  1, L"GET",  L"/",     NULL,        0xFFFFFFFFu },
                { "null_conn",  0, L"GET",  L"/",     NULL,        0 }
            };
            for (size_t i = 0; i < CNT(rc); i++) {
                snprintf(k, sizeof(k), "wh.req.%s", rc[i].name);
                SetLastError(GLE_SENTINEL);
                PVOID r = pReq(rc[i].use_c ? hConn : NULL, rc[i].verb, rc[i].obj, rc[i].ver, NULL, NULL, rc[i].fl);
                emit_ptr(k, r, GetLastError(), "-");
                if (r) pClose(r);
            }

            PVOID hReq = pReq(hConn, L"GET", L"/test", L"HTTP/1.1", NULL, NULL, 0);
            if (hReq) {
                /* WinHttpAddRequestHeaders matrix */
                static const struct { const char *name; int use_r; PCWSTR hdr; DWORD len; DWORD mod; } hc[] = {
                    { "add_basic",    1, L"X-Sw18: one\r\n",         (DWORD)-1, 0x20000000u /* ADD */ },
                    { "add_if_new",   1, L"X-Sw18: two\r\n",         (DWORD)-1, 0x10000000u /* ADD_IF_NEW */ },
                    { "replace",      1, L"X-Sw18: rep\r\n",         (DWORD)-1, 0x80000000u /* REPLACE */ },
                    { "coalesce",     1, L"X-Sw18: co\r\n",          (DWORD)-1, 0x40000000u /* COALESCE */ },
                    { "explicit_len", 1, L"X-Len: 123\r\n",          12,        0x20000000u },
                    { "no_colon",     1, L"InvalidHeaderNoColon\r\n",(DWORD)-1, 0x20000000u },
                    { "empty_hdr",    1, L"",                        (DWORD)-1, 0x20000000u },
                    { "null_hdr",     1, NULL,                       (DWORD)-1, 0x20000000u },
                    { "null_req",     0, L"X-A: 1\r\n",              (DWORD)-1, 0x20000000u }
                };
                for (size_t i = 0; i < CNT(hc); i++) {
                    snprintf(k, sizeof(k), "wh.addhdr.%s", hc[i].name);
                    SetLastError(GLE_SENTINEL);
                    emit_bool(k, pAddH(hc[i].use_r ? hReq : NULL, hc[i].hdr, hc[i].len, hc[i].mod), GetLastError(), "-");
                }

                /* WinHttpSetTimeouts */
                SetLastError(GLE_SENTINEL); emit_bool("wh.timeouts.valid", pTimeo(hReq, 0, 5000, 5000, 5000), GetLastError(), "-");
                SetLastError(GLE_SENTINEL); emit_bool("wh.timeouts.neg2", pTimeo(hReq, -2, 5000, 5000, 5000), GetLastError(), "-");
                SetLastError(GLE_SENTINEL); emit_bool("wh.timeouts.neg1", pTimeo(hReq, -1, -1, -1, -1), GetLastError(), "-");
                SetLastError(GLE_SENTINEL); emit_bool("wh.timeouts.null_hdl", pTimeo(NULL, 0, 5000, 5000, 5000), GetLastError(), "-");

                /* WinHttpQueryOption / SetOption */
                {
                    DWORD val = 0, blen = sizeof(val);
                    SetLastError(GLE_SENTINEL);
                    BOOL q1 = pQOpt(hReq, 3 /* CONNECT_TIMEOUT */, &val, &blen);
                    snprintf(ex, sizeof(ex), "v=%lu,len=%lu", (unsigned long)val, (unsigned long)blen);
                    emit_bool("wh.qopt.conn_to", q1, GetLastError(), ex);

                    blen = 2; /* too short */
                    SetLastError(GLE_SENTINEL);
                    BOOL q2 = pQOpt(hReq, 3, &val, &blen);
                    snprintf(ex, sizeof(ex), "req=%lu", (unsigned long)blen);
                    emit_bool("wh.qopt.conn_to_short", q2, GetLastError(), ex);

                    blen = sizeof(val);
                    SetLastError(GLE_SENTINEL);
                    emit_bool("wh.qopt.bad_opt", pQOpt(hReq, 99999u, &val, &blen), GetLastError(), "-");

                    blen = sizeof(val);
                    SetLastError(GLE_SENTINEL);
                    emit_bool("wh.qopt.null_hdl_opt3", pQOpt(NULL, 3, &val, &blen), GetLastError(), "-");

                    val = 12345u;
                    SetLastError(GLE_SENTINEL);
                    emit_bool("wh.sopt.conn_to_ok", pSOpt(hReq, 3, &val, sizeof(val)), GetLastError(), "-");
                    SetLastError(GLE_SENTINEL);
                    emit_bool("wh.sopt.conn_to_short", pSOpt(hReq, 3, &val, 2), GetLastError(), "-");
                    SetLastError(GLE_SENTINEL);
                    emit_bool("wh.sopt.bad_opt", pSOpt(hReq, 99999u, &val, sizeof(val)), GetLastError(), "-");
                    SetLastError(GLE_SENTINEL);
                    emit_bool("wh.sopt.null_val", pSOpt(hReq, 3, NULL, sizeof(val)), GetLastError(), "-");

                    /* Query User-Agent on session */
                    WCHAR uab[64];
                    blen = sizeof(uab);
                    SetLastError(GLE_SENTINEL);
                    BOOL qua = pQOpt(hSess, 41 /* USER_AGENT */, uab, &blen);
                    emit_bool("wh.qopt.sess_ua", qua, GetLastError(), "-");
                }

                pClose(hReq);
            }
            pClose(hConn);
        }
        pClose(hSess);
    }

    if (pClose) {
        TRY_BOOL("wh.close.null", pClose(NULL));
        TRY_BOOL("wh.close.bogus", pClose(BOGUS_HANDLE));
    }

    /* WinHttpCrackUrl & WinHttpCreateUrl */
    if (pCrack && pCreat) {
        static const struct { const char *name; PCWSTR url; DWORD flags; } cur[] = {
            { "http_basic",   L"http://example.com/a/b?q=1",         0 },
            { "https_full",   L"https://u:p@host.test:8443/p#f",     0 },
            { "ipv6",         L"http://[::1]:8080/v6",               0 },
            { "ftp_scheme",   L"ftp://host.test/file",               0 },
            { "no_scheme",    L"example.com/path",                   0 },
            { "empty",        L"",                                   0 },
            { "null_url",     NULL,                                  0 },
            { "bad_flags",    L"http://example.com/",                0xFFFFFFFFu }
        };
        for (size_t i = 0; i < CNT(cur); i++) {
            SW_URL_COMPONENTSW uc;
            memset(&uc, 0, sizeof(uc));
            uc.dwStructSize = sizeof(uc);
            uc.dwSchemeLength = (DWORD)-1;
            uc.dwHostNameLength = (DWORD)-1;
            uc.dwUserNameLength = (DWORD)-1;
            uc.dwPasswordLength = (DWORD)-1;
            uc.dwUrlPathLength = (DWORD)-1;
            uc.dwExtraInfoLength = (DWORD)-1;
            snprintf(k, sizeof(k), "wh.crack.%s", cur[i].name);
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            ok = pCrack(cur[i].url, 0, cur[i].flags, &uc);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "sch=%d,port=%u,hl=%lu,pl=%lu,el=%lu",
                         uc.nScheme, (unsigned)uc.nPort, (unsigned long)uc.dwHostNameLength,
                         (unsigned long)uc.dwUrlPathLength, (unsigned long)uc.dwExtraInfoLength);
                emit_bool(k, ok, g, ok ? ex : "-");
            }
            probe_try_done();
        }

        /* WinHttpCreateUrl */
        {
            SW_URL_COMPONENTSW uc;
            WCHAR out[256];
            DWORD olen;

            memset(&uc, 0, sizeof(uc));
            uc.dwStructSize = sizeof(uc);
            uc.nScheme = 1; /* HTTP */
            uc.lpszHostName = (LPWSTR)L"example.com";
            uc.dwHostNameLength = 11;
            uc.nPort = 80;
            uc.lpszUrlPath = (LPWSTR)L"/x";
            uc.dwUrlPathLength = 2;
            olen = CNT(out);
            SetLastError(GLE_SENTINEL);
            BOOL ok1 = pCreat(&uc, 0, out, &olen);
            esc_wstr(out, ok1 ? safe_wcsnlen(out, CNT(out)) : 0, esc, sizeof(esc));
            snprintf(ex, sizeof(ex), "len=%lu,s=%s", (unsigned long)olen, ok1 ? esc : "-");
            emit_bool("wh.createurl.http80", ok1, GetLastError(), ex);

            uc.nPort = 8080;
            olen = CNT(out);
            SetLastError(GLE_SENTINEL);
            BOOL ok2 = pCreat(&uc, 0, out, &olen);
            esc_wstr(out, ok2 ? safe_wcsnlen(out, CNT(out)) : 0, esc, sizeof(esc));
            snprintf(ex, sizeof(ex), "len=%lu,s=%s", (unsigned long)olen, ok2 ? esc : "-");
            emit_bool("wh.createurl.http8080", ok2, GetLastError(), ex);

            olen = 4; /* short buffer */
            SetLastError(GLE_SENTINEL);
            BOOL ok3 = pCreat(&uc, 0, out, &olen);
            snprintf(ex, sizeof(ex), "req=%lu", (unsigned long)olen);
            emit_bool("wh.createurl.short4", ok3, GetLastError(), ex);

            uc.dwStructSize = 4; /* bad struct size */
            olen = CNT(out);
            SetLastError(GLE_SENTINEL);
            emit_bool("wh.createurl.bad_size", pCreat(&uc, 0, out, &olen), GetLastError(), "-");
        }
    }

    /* WinHttpTimeFromSystemTime & WinHttpTimeToSystemTime */
    if (pTFS && pTTS) {
        SYSTEMTIME st = { 2026, 12, 1, 14, 2, 30, 45, 0 };
        SYSTEMTIME bad_st = { 2026, 13, 0, 32, 25, 0, 0, 0 };
        WCHAR tbuf[64];
        memset(tbuf, 0, sizeof(tbuf));
        SetLastError(GLE_SENTINEL);
        BOOL ok1 = pTFS(&st, tbuf);
        esc_wstr(tbuf, ok1 ? safe_wcsnlen(tbuf, CNT(tbuf)) : 0, esc, sizeof(esc));
        emit_bool("wh.time.from_st.valid", ok1, GetLastError(), ok1 ? esc : "-");

        SetLastError(GLE_SENTINEL);
        emit_bool("wh.time.from_st.bad_date", pTFS(&bad_st, tbuf), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_bool("wh.time.from_st.null_st", pTFS(NULL, tbuf), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_bool("wh.time.from_st.null_buf", pTFS(&st, NULL), GetLastError(), "-");

        static const struct { const char *name; PCWSTR s; } tpars[] = {
            { "rfc1123", L"Mon, 14 Dec 2026 02:30:45 GMT" },
            { "rfc850",  L"Monday, 14-Dec-26 02:30:45 GMT" },
            { "asctime", L"Mon Dec 14 02:30:45 2026" },
            { "garbage", L"not a valid date" },
            { "empty",   L"" },
            { "null",    NULL }
        };
        for (size_t i = 0; i < CNT(tpars); i++) {
            SYSTEMTIME out_st;
            memset(&out_st, 0, sizeof(out_st));
            snprintf(k, sizeof(k), "wh.time.to_st.%s", tpars[i].name);
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = pTTS(tpars[i].s, &out_st); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "%04u-%02u-%02uT%02u:%02u:%02u",
                         out_st.wYear, out_st.wMonth, out_st.wDay, out_st.wHour, out_st.wMinute, out_st.wSecond);
                emit_bool(k, ok, g, ok ? ex : "-");
            }
            probe_try_done();
        }
    }
}

/* =========================================================================
 * Section 4: WinINet Offline URL/Option/Time/Cookie Matrix (wininet.dll)
 * ========================================================================= */
static void probe_sec4_wininet(void)
{
    typedef PVOID (WINAPI *fn_IO)(PCWSTR, DWORD, PCWSTR, PCWSTR, DWORD);
    typedef PVOID (WINAPI *fn_IC)(PVOID, PCWSTR, WORD, PCWSTR, PCWSTR, DWORD, DWORD, DWORD_PTR);
    typedef BOOL  (WINAPI *fn_ICH)(PVOID);
    typedef BOOL  (WINAPI *fn_IQO)(PVOID, DWORD, LPVOID, LPDWORD);
    typedef BOOL  (WINAPI *fn_ISO)(PVOID, DWORD, LPVOID, DWORD);
    typedef BOOL  (WINAPI *fn_ICRU)(PCWSTR, DWORD, DWORD, SW_URL_COMPONENTSW *);
    typedef BOOL  (WINAPI *fn_ICREU)(SW_URL_COMPONENTSW *, DWORD, LPWSTR, LPDWORD);
    typedef BOOL  (WINAPI *fn_ICANU)(PCWSTR, LPWSTR, LPDWORD, DWORD);
    typedef BOOL  (WINAPI *fn_ICMB)(PCWSTR, PCWSTR, LPWSTR, LPDWORD, DWORD);
    typedef BOOL  (WINAPI *fn_ITFS)(const SYSTEMTIME *, DWORD, LPWSTR, DWORD);
    typedef BOOL  (WINAPI *fn_ITTS)(PCWSTR, SYSTEMTIME *, DWORD);
    typedef DWORD (WINAPI *fn_ISCE)(PCWSTR, PCWSTR, PCWSTR, DWORD, DWORD_PTR);
    typedef BOOL  (WINAPI *fn_IGCE)(PCWSTR, PCWSTR, LPWSTR, LPDWORD, DWORD, LPVOID);

    fn_IO    pOpen   = (fn_IO)gpa(L"wininet.dll", "InternetOpenW");
    fn_IC    pConn   = (fn_IC)gpa(L"wininet.dll", "InternetConnectW");
    fn_ICH   pClose  = (fn_ICH)gpa(L"wininet.dll", "InternetCloseHandle");
    fn_IQO   pQOpt   = (fn_IQO)gpa(L"wininet.dll", "InternetQueryOptionW");
    fn_ISO   pSOpt   = (fn_ISO)gpa(L"wininet.dll", "InternetSetOptionW");
    fn_ICRU  pCrack  = (fn_ICRU)gpa(L"wininet.dll", "InternetCrackUrlW");
    fn_ICREU pCreat  = (fn_ICREU)gpa(L"wininet.dll", "InternetCreateUrlW");
    fn_ICANU pCanon  = (fn_ICANU)gpa(L"wininet.dll", "InternetCanonicalizeUrlW");
    fn_ICMB  pComb   = (fn_ICMB)gpa(L"wininet.dll", "InternetCombineUrlW");
    fn_ITFS  pTFS    = (fn_ITFS)gpa(L"wininet.dll", "InternetTimeFromSystemTimeW");
    fn_ITTS  pTTS    = (fn_ITTS)gpa(L"wininet.dll", "InternetTimeToSystemTimeW");
    fn_ISCE  pSetCk  = (fn_ISCE)gpa(L"wininet.dll", "InternetSetCookieExW");
    fn_IGCE  pGetCk  = (fn_IGCE)gpa(L"wininet.dll", "InternetGetCookieExW");
    char k[128], ex[256], esc[128];

    /* InternetOpenW */
    {
        static const struct { const char *name; PCWSTR ua; DWORD acc; DWORD fl; } ioc[] = {
            { "direct",    L"Sweep18/1.0", 1, 0 },
            { "preconfig", L"Sweep18/1.0", 0, 0 },
            { "proxy",     L"Sweep18/1.0", 3, 0 },
            { "bad_acc99", L"Sweep18/1.0", 99, 0 },
            { "null_ua",   NULL,           1, 0 },
            { "empty_ua",  L"",            1, 0 }
        };
        for (size_t i = 0; i < CNT(ioc); i++) {
            snprintf(k, sizeof(k), "wi.open.%s", ioc[i].name);
            if (!pOpen || !pClose) { emit(k, "SKIP", "-", "-"); continue; }
            SetLastError(GLE_SENTINEL);
            PVOID h = pOpen(ioc[i].ua, ioc[i].acc, ioc[i].acc == 3 ? L"http://127.0.0.1:8888" : NULL, NULL, ioc[i].fl);
            emit_ptr(k, h, GetLastError(), "-");
            if (h) pClose(h);
        }
    }

    /* InternetConnectW (HTTP ONLY + invalid service IDs — never FTP!) & Options */
    PVOID hInet = pOpen ? pOpen(L"Sweep18/1.0", 1, NULL, NULL, 0) : NULL;
    if (hInet && pConn && pQOpt && pSOpt && pClose) {
        static const struct { const char *name; int use_h; PCWSTR srv; WORD port; DWORD svc; } icc[] = {
            { "http_80",   1, L"example.invalid", 80,  3 /* HTTP */ },
            { "http_443",  1, L"example.invalid", 443, 3 },
            { "http_0",    1, L"example.invalid", 0,   3 },
            { "svc_0",     1, L"example.invalid", 80,  0 },
            { "svc_99",    1, L"example.invalid", 80,  99 },
            { "null_srv",  1, NULL,               80,  3 },
            { "empty_srv", 1, L"",                80,  3 },
            { "null_hdl",  0, L"example.invalid", 80,  3 }
        };
        for (size_t i = 0; i < CNT(icc); i++) {
            snprintf(k, sizeof(k), "wi.conn.%s", icc[i].name);
            SetLastError(GLE_SENTINEL);
            PVOID c = pConn(icc[i].use_h ? hInet : NULL, icc[i].srv, icc[i].port, NULL, NULL, icc[i].svc, 0, 0);
            emit_ptr(k, c, GetLastError(), "-");
            if (c) pClose(c);
        }

        /* Query/SetOption */
        DWORD val = 0, blen = sizeof(val);
        SetLastError(GLE_SENTINEL);
        BOOL q1 = pQOpt(hInet, 9 /* HANDLE_TYPE */, &val, &blen);
        snprintf(ex, sizeof(ex), "type=%lu", (unsigned long)val);
        emit_bool("wi.qopt.hdl_type", q1, GetLastError(), ex);

        blen = sizeof(val);
        SetLastError(GLE_SENTINEL);
        emit_bool("wi.qopt.conn_to", pQOpt(hInet, 2 /* CONNECT_TIMEOUT */, &val, &blen), GetLastError(), "-");

        blen = 2;
        SetLastError(GLE_SENTINEL);
        BOOL qs = pQOpt(hInet, 2, &val, &blen);
        snprintf(ex, sizeof(ex), "req=%lu", (unsigned long)blen);
        emit_bool("wi.qopt.conn_to_short", qs, GetLastError(), ex);

        blen = sizeof(val);
        SetLastError(GLE_SENTINEL);
        emit_bool("wi.qopt.bad_opt", pQOpt(hInet, 99999u, &val, &blen), GetLastError(), "-");

        val = 7777u;
        SetLastError(GLE_SENTINEL);
        emit_bool("wi.sopt.conn_to_ok", pSOpt(hInet, 2, &val, sizeof(val)), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_bool("wi.sopt.conn_to_short", pSOpt(hInet, 2, &val, 2), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_bool("wi.sopt.bad_opt", pSOpt(hInet, 99999u, &val, sizeof(val)), GetLastError(), "-");

        pClose(hInet);
    }

    if (pClose) {
        TRY_BOOL("wi.close.null", pClose(NULL));
        TRY_BOOL("wi.close.bogus", pClose(BOGUS_HANDLE));
    }

    /* InternetCrackUrlW & InternetCreateUrlW */
    if (pCrack && pCreat) {
        static const struct { const char *name; PCWSTR url; } icr[] = {
            { "http_basic", L"http://example.com/a/b?q=1" },
            { "https_full", L"https://u:p@host.test:8443/p#f" },
            { "ftp_basic",  L"ftp://host.test/dir/f" },
            { "file_url",   L"file:///C:/Windows/win.ini" },
            { "no_scheme",  L"example.com/path" },
            { "empty",      L"" },
            { "null_url",   NULL }
        };
        for (size_t i = 0; i < CNT(icr); i++) {
            SW_URL_COMPONENTSW uc;
            memset(&uc, 0, sizeof(uc));
            uc.dwStructSize = sizeof(uc);
            uc.dwSchemeLength = (DWORD)-1;
            uc.dwHostNameLength = (DWORD)-1;
            uc.dwUserNameLength = (DWORD)-1;
            uc.dwPasswordLength = (DWORD)-1;
            uc.dwUrlPathLength = (DWORD)-1;
            uc.dwExtraInfoLength = (DWORD)-1;
            snprintf(k, sizeof(k), "wi.crack.%s", icr[i].name);
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = pCrack(icr[i].url, 0, 0, &uc); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "sch=%d,port=%u,hl=%lu,pl=%lu",
                         uc.nScheme, (unsigned)uc.nPort, (unsigned long)uc.dwHostNameLength, (unsigned long)uc.dwUrlPathLength);
                emit_bool(k, ok, g, ok ? ex : "-");
            }
            probe_try_done();
        }

        SW_URL_COMPONENTSW uc;
        WCHAR out[256];
        DWORD olen = CNT(out);
        memset(&uc, 0, sizeof(uc));
        uc.dwStructSize = sizeof(uc);
        uc.nScheme = 3; /* INTERNET_SCHEME_HTTP */
        uc.lpszHostName = (LPWSTR)L"example.com";
        uc.dwHostNameLength = 11;
        uc.nPort = 80;
        uc.lpszUrlPath = (LPWSTR)L"/x";
        uc.dwUrlPathLength = 2;
        SetLastError(GLE_SENTINEL);
        BOOL c1 = pCreat(&uc, 0, out, &olen);
        esc_wstr(out, c1 ? safe_wcsnlen(out, CNT(out)) : 0, esc, sizeof(esc));
        emit_bool("wi.createurl.http80", c1, GetLastError(), c1 ? esc : "-");

        olen = 4;
        SetLastError(GLE_SENTINEL);
        BOOL c2 = pCreat(&uc, 0, out, &olen);
        snprintf(ex, sizeof(ex), "req=%lu", (unsigned long)olen);
        emit_bool("wi.createurl.short4", c2, GetLastError(), ex);

        uc.dwStructSize = 4;
        olen = CNT(out);
        SetLastError(GLE_SENTINEL);
        emit_bool("wi.createurl.bad_size", pCreat(&uc, 0, out, &olen), GetLastError(), "-");
    }

    /* InternetCanonicalizeUrlW */
    if (pCanon) {
        static const struct { const char *name; PCWSTR url; DWORD fl; DWORD cap; } cnc[] = {
            { "spaces_def",    L"http://a.test/hello world",     0,          256 },
            { "spaces_encsp",  L"http://a.test/a b%20c",         0x04000000u /* ENCODE_SPACES_ONLY */, 256 },
            { "spaces_noenc",  L"http://a.test/a b",             0x20000000u /* NO_ENCODE */, 256 },
            { "dots_norm",     L"http://a.test/x/y/../z/./w",    0,          256 },
            { "decode",        L"http://a.test/%41%42%20C",      0x10000000u /* DECODE */, 256 },
            { "short4",        L"http://a.test/hello",           0,          4 },
            { "cap0",          L"http://a.test/hello",           0,          0 },
            { "empty",         L"",                              0,          256 },
            { "null_url",      NULL,                             0,          256 }
        };
        for (size_t i = 0; i < CNT(cnc); i++) {
            WCHAR out[256];
            DWORD len = cnc[i].cap;
            memset(out, 0, sizeof(out));
            snprintf(k, sizeof(k), "wi.canon.%s", cnc[i].name);
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = pCanon(cnc[i].url, len ? out : NULL, &len, cnc[i].fl); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                if (ok) { esc_wstr(out, safe_wcsnlen(out, CNT(out)), esc, sizeof(esc)); snprintf(ex, sizeof(ex), "len=%lu,s=%s", (unsigned long)len, esc); }
                else snprintf(ex, sizeof(ex), "len=%lu", (unsigned long)len);
                emit_bool(k, ok, g, ex);
            }
            probe_try_done();
        }
    }

    /* InternetCombineUrlW */
    if (pComb) {
        static const struct { const char *name; PCWSTR base; PCWSTR rel; DWORD cap; } cmbc[] = {
            { "rel_sub",   L"http://a.test/dir/page.html", L"sub/x",        256 },
            { "rel_root",  L"http://a.test/dir/page.html", L"/root",        256 },
            { "rel_dotdot",L"http://a.test/a/b/c",         L"../d",         256 },
            { "rel_query", L"http://a.test/a/b?old=1",     L"?new=2",       256 },
            { "rel_abs",   L"http://a.test/a/b",           L"https://b.test/z", 256 },
            { "rel_empty", L"http://a.test/a/b",           L"",             256 },
            { "short4",    L"http://a.test/a/b",           L"c",            4 },
            { "null_base", NULL,                           L"c",            256 },
            { "null_rel",  L"http://a.test/a/b",           NULL,            256 }
        };
        for (size_t i = 0; i < CNT(cmbc); i++) {
            WCHAR out[256];
            DWORD len = cmbc[i].cap;
            memset(out, 0, sizeof(out));
            snprintf(k, sizeof(k), "wi.combine.%s", cmbc[i].name);
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = pComb(cmbc[i].base, cmbc[i].rel, len ? out : NULL, &len, 0); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                if (ok) { esc_wstr(out, safe_wcsnlen(out, CNT(out)), esc, sizeof(esc)); snprintf(ex, sizeof(ex), "len=%lu,s=%s", (unsigned long)len, esc); }
                else snprintf(ex, sizeof(ex), "len=%lu", (unsigned long)len);
                emit_bool(k, ok, g, ex);
            }
            probe_try_done();
        }
    }

    /* InternetTimeFromSystemTimeW & InternetTimeToSystemTimeW */
    if (pTFS && pTTS) {
        SYSTEMTIME st = { 2026, 12, 1, 14, 2, 30, 45, 0 };
        WCHAR tbuf[64];
        memset(tbuf, 0, sizeof(tbuf));
        SetLastError(GLE_SENTINEL);
        BOOL t1 = pTFS(&st, 0 /* RFC1123 */, tbuf, sizeof(tbuf));
        esc_wstr(tbuf, t1 ? safe_wcsnlen(tbuf, CNT(tbuf)) : 0, esc, sizeof(esc));
        emit_bool("wi.time.from_st.ok", t1, GetLastError(), t1 ? esc : "-");

        SetLastError(GLE_SENTINEL); emit_bool("wi.time.from_st.bad_fmt", pTFS(&st, 99, tbuf, sizeof(tbuf)), GetLastError(), "-");
        SetLastError(GLE_SENTINEL); emit_bool("wi.time.from_st.short8", pTFS(&st, 0, tbuf, 8), GetLastError(), "-");
        TRY_BOOL("wi.time.from_st.null_st", pTFS(NULL, 0, tbuf, sizeof(tbuf)));

        SYSTEMTIME out_st;
        memset(&out_st, 0, sizeof(out_st));
        SetLastError(GLE_SENTINEL);
        BOOL p1 = pTTS(L"Mon, 14 Dec 2026 02:30:45 GMT", &out_st, 0);
        snprintf(ex, sizeof(ex), "%04u-%02u-%02uT%02u:%02u:%02u",
                 out_st.wYear, out_st.wMonth, out_st.wDay, out_st.wHour, out_st.wMinute, out_st.wSecond);
        emit_bool("wi.time.to_st.rfc1123", p1, GetLastError(), p1 ? ex : "-");

        SetLastError(GLE_SENTINEL); emit_bool("wi.time.to_st.garbage", pTTS(L"not-a-date", &out_st, 0), GetLastError(), "-");
        SetLastError(GLE_SENTINEL); emit_bool("wi.time.to_st.bad_res", pTTS(L"Mon, 14 Dec 2026 02:30:45 GMT", &out_st, 1), GetLastError(), "-");
        TRY_BOOL("wi.time.to_st.null", pTTS(NULL, &out_st, 0));
    }

    /* InternetSetCookieExW & InternetGetCookieExW (in-memory session cookie on .invalid) */
    if (pSetCk && pGetCk) {
        SetLastError(GLE_SENTINEL);
        emit_u32("wi.cookie.set_valid", pSetCk(L"http://sweep18.invalid/", L"sw18", L"val1", 0, 0), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_u32("wi.cookie.set_badurl", pSetCk(L"not-a-url", L"sw18", L"val1", 0, 0), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_u32("wi.cookie.set_nullurl", pSetCk(NULL, L"sw18", L"val1", 0, 0), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_u32("wi.cookie.set_nulldata", pSetCk(L"http://sweep18.invalid/", L"sw18", NULL, 0, 0), GetLastError(), "-");

        WCHAR cbuf[128];
        DWORD clen = 0;
        SetLastError(GLE_SENTINEL);
        BOOL g0 = pGetCk(L"http://sweep18.invalid/", NULL, NULL, &clen, 0, NULL);
        snprintf(ex, sizeof(ex), "sz=%lu", (unsigned long)clen);
        emit_bool("wi.cookie.get_size", g0, GetLastError(), ex);

        clen = CNT(cbuf);
        memset(cbuf, 0, sizeof(cbuf));
        SetLastError(GLE_SENTINEL);
        BOOL g1 = pGetCk(L"http://sweep18.invalid/", NULL, cbuf, &clen, 0, NULL);
        esc_wstr(cbuf, g1 ? safe_wcsnlen(cbuf, CNT(cbuf)) : 0, esc, sizeof(esc));
        emit_bool("wi.cookie.get_val", g1, GetLastError(), g1 ? esc : "-");

        clen = 2;
        SetLastError(GLE_SENTINEL);
        emit_bool("wi.cookie.get_short2", pGetCk(L"http://sweep18.invalid/", NULL, cbuf, &clen, 0, NULL), GetLastError(), "-");

        clen = CNT(cbuf);
        SetLastError(GLE_SENTINEL);
        emit_bool("wi.cookie.get_miss", pGetCk(L"http://no-such-cookie-sw18.invalid/", NULL, cbuf, &clen, 0, NULL), GetLastError(), "-");

        clen = CNT(cbuf);
        SetLastError(GLE_SENTINEL);
        emit_bool("wi.cookie.get_badurl", pGetCk(L"not-a-url", NULL, cbuf, &clen, 0, NULL), GetLastError(), "-");
    }
}

/* =========================================================================
 * Section 5: SSPI / Schannel Package Info & Credentials (secur32.dll)
 * ========================================================================= */
static void probe_sec5_sspi(void)
{
    typedef LONG (WINAPI *fn_ESP)(PULONG, SW_SECPKGINFO_W **);
    typedef LONG (WINAPI *fn_QSPI)(LPWSTR, SW_SECPKGINFO_W **);
    typedef LONG (WINAPI *fn_FCB)(PVOID);
    typedef LONG (WINAPI *fn_ACH)(LPWSTR, LPWSTR, ULONG, PLUID, PVOID, PVOID, PVOID, SW_SECHANDLE *, PLARGE_INTEGER);
    typedef LONG (WINAPI *fn_FCH)(SW_SECHANDLE *);
    typedef LONG (WINAPI *fn_DSC)(SW_SECHANDLE *);
    typedef BOOLEAN (WINAPI *fn_GUNE)(int, LPWSTR, PULONG);

    fn_ESP  pESP  = (fn_ESP)gpa(L"secur32.dll", "EnumerateSecurityPackagesW");
    fn_QSPI pQSPI = (fn_QSPI)gpa(L"secur32.dll", "QuerySecurityPackageInfoW");
    fn_FCB  pFCB  = (fn_FCB)gpa(L"secur32.dll", "FreeContextBuffer");
    fn_ACH  pACH  = (fn_ACH)gpa(L"secur32.dll", "AcquireCredentialsHandleW");
    fn_FCH  pFCH  = (fn_FCH)gpa(L"secur32.dll", "FreeCredentialsHandle");
    fn_DSC  pDSC  = (fn_DSC)gpa(L"secur32.dll", "DeleteSecurityContext");
    fn_GUNE pGUNE = (fn_GUNE)gpa(L"secur32.dll", "GetUserNameExW");
    char k[128], ex[256];

    /* EnumerateSecurityPackagesW */
    if (pESP && pFCB) {
        ULONG cnt = 0;
        SW_SECPKGINFO_W *pkgs = NULL;
        SetLastError(GLE_SENTINEL);
        LONG st = pESP(&cnt, &pkgs);
        snprintf(ex, sizeof(ex), "cnt_gt0=%d", cnt > 0 ? 1 : 0);
        emit_nt("sspi.enum.valid", st, GetLastError(), ex);
        if (st == 0 && pkgs) pFCB(pkgs);

        volatile LONG st2 = 0; volatile DWORD g = 0;
        probe_try_begin(); SetLastError(GLE_SENTINEL); st2 = pESP(NULL, &pkgs); g = GetLastError(); probe_try_end();
        if (_exc) emit_exc("sspi.enum.null_cnt", _exc_code); else emit_nt("sspi.enum.null_cnt", st2, g, "-");
        probe_try_done();

        probe_try_begin(); SetLastError(GLE_SENTINEL); st2 = pESP(&cnt, NULL); g = GetLastError(); probe_try_end();
        if (_exc) emit_exc("sspi.enum.null_out", _exc_code); else emit_nt("sspi.enum.null_out", st2, g, "-");
        probe_try_done();
    }

    /* QuerySecurityPackageInfoW */
    if (pQSPI && pFCB) {
        static const struct { const char *name; LPWSTR pkg; int null_out; } qpc[] = {
            { "ntlm",      (LPWSTR)L"NTLM",             0 },
            { "negotiate", (LPWSTR)L"Negotiate",        0 },
            { "kerberos",  (LPWSTR)L"Kerberos",         0 },
            { "schannel",  (LPWSTR)L"Schannel",         0 },
            { "wdigest",   (LPWSTR)L"WDigest",          0 },
            { "credssp",   (LPWSTR)L"CredSSP",          0 },
            { "bogus",     (LPWSTR)L"__NoSuchPkg_18__", 0 },
            { "empty",     (LPWSTR)L"",                 0 },
            { "null_pkg",  NULL,                        0 },
            { "null_out",  (LPWSTR)L"NTLM",             1 }
        };
        for (size_t i = 0; i < CNT(qpc); i++) {
            SW_SECPKGINFO_W *info = NULL;
            snprintf(k, sizeof(k), "sspi.qpkg.%s", qpc[i].name);
            volatile LONG st = 0; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            st = pQSPI(qpc[i].pkg, qpc[i].null_out ? NULL : &info);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                if (st == 0 && info) {
                    snprintf(ex, sizeof(ex), "ver=%u,maxtok_gt0=%d", (unsigned)info->wVersion, info->cbMaxToken > 0 ? 1 : 0);
                    emit_nt(k, st, g, ex);
                    pFCB(info);
                } else {
                    emit_nt(k, st, g, "-");
                }
            }
            probe_try_done();
        }
    }

    /* AcquireCredentialsHandleW / FreeCredentialsHandle / DeleteSecurityContext */
    if (pACH && pFCH && pDSC) {
        static const struct { const char *name; LPWSTR pkg; ULONG use; int null_out; } achc[] = {
            { "ntlm_out",     (LPWSTR)L"NTLM",             2 /* OUTBOUND */, 0 },
            { "neg_out",      (LPWSTR)L"Negotiate",        2,                0 },
            { "sch_out",      (LPWSTR)L"Schannel",         2,                0 },
            { "ntlm_use0",    (LPWSTR)L"NTLM",             0,                0 },
            { "ntlm_baduse",  (LPWSTR)L"NTLM",             0xFFFFFFFFu,      0 },
            { "bogus_pkg",    (LPWSTR)L"__NoSuchPkg_18__", 2,                0 },
            { "empty_pkg",    (LPWSTR)L"",                 2,                0 },
            { "null_pkg",     NULL,                        2,                0 },
            { "null_out",     (LPWSTR)L"NTLM",             2,                1 }
        };
        for (size_t i = 0; i < CNT(achc); i++) {
            SW_SECHANDLE ch = { (ULONG_PTR)-1, (ULONG_PTR)-1 };
            LARGE_INTEGER exp = { .QuadPart = 0 };
            snprintf(k, sizeof(k), "sspi.acqcred.%s", achc[i].name);
            volatile LONG st = 0; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            st = pACH(NULL, achc[i].pkg, achc[i].use, NULL, NULL, NULL, NULL,
                      achc[i].null_out ? NULL : &ch, &exp);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                emit_nt(k, st, g, "-");
                if (st == 0 && !achc[i].null_out) pFCH(&ch);
            }
            probe_try_done();
        }

        SW_SECHANDLE inv = { (ULONG_PTR)-1, (ULONG_PTR)-1 };
        SW_SECHANDLE zero = { 0, 0 };
        TRY_NT("sspi.freecred.inv", pFCH(&inv));
        TRY_NT("sspi.freecred.zero", pFCH(&zero));
        TRY_NT("sspi.freecred.null", pFCH(NULL));
        TRY_NT("sspi.delctx.inv", pDSC(&inv));
        TRY_NT("sspi.delctx.zero", pDSC(&zero));
        TRY_NT("sspi.delctx.null", pDSC(NULL));
    }

    /* GetUserNameExW (local formats + invalid + short buffers) */
    if (pGUNE) {
        static const struct { const char *name; int fmt; ULONG cap; int null_buf; int null_sz; } gun[] = {
            { "unknown0",    0,          256, 0, 0 },
            { "sam_full",    2,          256, 0, 0 },
            { "sam_cap0",    2,          0,   0, 0 },
            { "sam_cap1",    2,          1,   0, 0 },
            { "sam_cap2",    2,          2,   0, 0 },
            { "sam_nullbuf", 2,          0,   1, 0 },
            { "sam_nullsz",  2,          256, 0, 1 },
            { "bad_13",      13,         256, 0, 0 },
            { "bad_99",      99,         256, 0, 0 },
            { "bad_neg1",    -1,         256, 0, 0 }
        };
        for (size_t i = 0; i < CNT(gun); i++) {
            WCHAR ubuf[256];
            ULONG sz = gun[i].cap;
            memset(ubuf, FILL_BYTE, sizeof(ubuf));
            snprintf(k, sizeof(k), "sspi.getuserex.%s", gun[i].name);
            volatile BOOLEAN ok = FALSE; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            ok = pGUNE(gun[i].fmt, gun[i].null_buf ? NULL : ubuf, gun[i].null_sz ? NULL : &sz);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "sz_gt0=%d", sz > 0 ? 1 : 0);
                emit_bool(k, ok, g, gun[i].null_sz ? "-" : ex);
            }
            probe_try_done();
        }
    }
}

/* =========================================================================
 * Section 6: Services, EventLog, WTS, Power & Volume/Drive
 * ========================================================================= */
static void probe_sec6_sys_volume(void)
{
    char k[128], ex[256];

    /* --- 6A. Services (LOCAL ONLY: lpMachineName = NULL always!) --- */
    {
        typedef PVOID (WINAPI *fn_OSCM)(PCWSTR, PCWSTR, DWORD);
        typedef PVOID (WINAPI *fn_OSVC)(PVOID, PCWSTR, DWORD);
        typedef BOOL  (WINAPI *fn_QSSX)(PVOID, int, LPBYTE, DWORD, LPDWORD);
        typedef BOOL  (WINAPI *fn_CSH)(PVOID);

        fn_OSCM pOSCM = (fn_OSCM)gpa(L"advapi32.dll", "OpenSCManagerW");
        fn_OSVC pOSVC = (fn_OSVC)gpa(L"advapi32.dll", "OpenServiceW");
        fn_QSSX pQSSX = (fn_QSSX)gpa(L"advapi32.dll", "QueryServiceStatusEx");
        fn_CSH  pCSH  = (fn_CSH)gpa(L"advapi32.dll", "CloseServiceHandle");

        if (pOSCM && pOSVC && pQSSX && pCSH) {
            static const struct { const char *name; PCWSTR db; DWORD acc; } scmc[] = {
                { "def_conn",     NULL,                 0x0001u /* SC_MANAGER_CONNECT */ },
                { "active_enum",  L"ServicesActive",    0x0004u /* ENUMERATE_SERVICE */ },
                { "acc_zero",     NULL,                 0 },
                { "bad_db",       L"__NoSuchDb_Sw18__", 0x0001u }
            };
            for (size_t i = 0; i < CNT(scmc); i++) {
                snprintf(k, sizeof(k), "svc.openscm.%s", scmc[i].name);
                SetLastError(GLE_SENTINEL);
                PVOID h = pOSCM(NULL, scmc[i].db, scmc[i].acc);
                emit_ptr(k, h, GetLastError(), "-");
                if (h) pCSH(h);
            }

            PVOID scm = pOSCM(NULL, NULL, 0x0001u);
            if (scm) {
                static const struct { const char *name; int use_scm; PCWSTR svc; DWORD acc; } svcc[] = {
                    { "eventlog_qs", 1, L"EventLog",          0x0004u /* SERVICE_QUERY_STATUS */ },
                    { "missing",     1, L"__NoSuchSvc_Sw18__", 0x0004u },
                    { "empty",       1, L"",                  0x0004u },
                    { "null_name",   1, NULL,                 0x0004u },
                    { "bad_slash",   1, L"a/b\\c",            0x0004u },
                    { "acc_zero",    1, L"EventLog",          0 },
                    { "null_scm",    0, L"EventLog",          0x0004u }
                };
                for (size_t i = 0; i < CNT(svcc); i++) {
                    snprintf(k, sizeof(k), "svc.open.%s", svcc[i].name);
                    volatile PVOID hs = NULL; volatile DWORD g = 0;
                    probe_try_begin(); SetLastError(GLE_SENTINEL); hs = pOSVC(svcc[i].use_scm ? scm : NULL, svcc[i].svc, svcc[i].acc); g = GetLastError(); probe_try_end();
                    if (_exc) emit_exc(k, _exc_code);
                    else { emit_ptr(k, hs, g, "-"); if (hs) pCSH(hs); }
                    probe_try_done();
                }

                PVOID hEvLog = pOSVC(scm, L"EventLog", 0x0004u);
                if (hEvLog) {
                    BYTE sbuf[64];
                    DWORD need = 0;
                    SetLastError(GLE_SENTINEL);
                    BOOL q1 = pQSSX(hEvLog, 0 /* SC_STATUS_PROCESS_INFO */, sbuf, sizeof(sbuf), &need);
                    snprintf(ex, sizeof(ex), "need=%lu", (unsigned long)need);
                    emit_bool("svc.qstat.ok", q1, GetLastError(), ex);

                    need = 0;
                    SetLastError(GLE_SENTINEL);
                    BOOL q2 = pQSSX(hEvLog, 0, sbuf, 4, &need);
                    snprintf(ex, sizeof(ex), "need=%lu", (unsigned long)need);
                    emit_bool("svc.qstat.short4", q2, GetLastError(), ex);

                    need = 0;
                    SetLastError(GLE_SENTINEL);
                    emit_bool("svc.qstat.bad_lvl1", pQSSX(hEvLog, 1, sbuf, sizeof(sbuf), &need), GetLastError(), "-");

                    need = 0;
                    SetLastError(GLE_SENTINEL);
                    emit_bool("svc.qstat.bad_lvl99", pQSSX(hEvLog, 99, sbuf, sizeof(sbuf), &need), GetLastError(), "-");

                    need = 0;
                    SetLastError(GLE_SENTINEL);
                    emit_bool("svc.qstat.null_hdl", pQSSX(NULL, 0, sbuf, sizeof(sbuf), &need), GetLastError(), "-");

                    pCSH(hEvLog);
                }
                pCSH(scm);
            }

            TRY_BOOL("svc.close.null", pCSH(NULL));
            TRY_BOOL("svc.close.bogus", pCSH(BOGUS_HANDLE));
        }
    }

    /* --- 6B. EventLog (LOCAL ONLY: lpUNCServerName = NULL always!) --- */
    {
        typedef HANDLE (WINAPI *fn_OEL)(PCWSTR, PCWSTR);
        typedef BOOL   (WINAPI *fn_GNELR)(HANDLE, PDWORD);
        typedef BOOL   (WINAPI *fn_CEL)(HANDLE);
        typedef HANDLE (WINAPI *fn_RES)(PCWSTR, PCWSTR);
        typedef BOOL   (WINAPI *fn_DES)(HANDLE);

        fn_OEL   pOEL = (fn_OEL)gpa(L"advapi32.dll", "OpenEventLogW");
        fn_GNELR pGN  = (fn_GNELR)gpa(L"advapi32.dll", "GetNumberOfEventLogRecords");
        fn_GNELR pGO  = (fn_GNELR)gpa(L"advapi32.dll", "GetOldestEventLogRecord");
        fn_CEL   pCEL = (fn_CEL)gpa(L"advapi32.dll", "CloseEventLog");
        fn_RES   pRES = (fn_RES)gpa(L"advapi32.dll", "RegisterEventSourceW");
        fn_DES   pDES = (fn_DES)gpa(L"advapi32.dll", "DeregisterEventSource");

        if (pOEL && pGN && pGO && pCEL) {
            static const struct { const char *name; PCWSTR src; } elc[] = {
                { "application", L"Application" },
                { "empty",       L"" },
                { "null_src",    NULL }
            };
            for (size_t i = 0; i < CNT(elc); i++) {
                snprintf(k, sizeof(k), "evlog.open.%s", elc[i].name);
                SetLastError(GLE_SENTINEL);
                HANDLE h = pOEL(NULL, elc[i].src);
                emit_ptr(k, h, GetLastError(), "-");
                if (h) {
                    if (i == 0) {
                        DWORD nrec = 0xDEADBEEFu, oldr = 0xDEADBEEFu;
                        SetLastError(GLE_SENTINEL); emit_bool("evlog.numrec.ok", pGN(h, &nrec), GetLastError(), "-");
                        TRY_BOOL("evlog.numrec.null_out", pGN(h, NULL));
                        SetLastError(GLE_SENTINEL); emit_bool("evlog.oldest.ok", pGO(h, &oldr), GetLastError(), "-");
                        TRY_BOOL("evlog.oldest.null_out", pGO(h, NULL));
                    }
                    pCEL(h);
                }
            }
            DWORD tmp = 0;
            SetLastError(GLE_SENTINEL); emit_bool("evlog.numrec.null_hdl", pGN(NULL, &tmp), GetLastError(), "-");
            SetLastError(GLE_SENTINEL); emit_bool("evlog.close.null", pCEL(NULL), GetLastError(), "-");
        }
        if (pRES && pDES) {
            SetLastError(GLE_SENTINEL);
            HANDLE hr = pRES(NULL, L"Sweep18TestSource");
            emit_ptr("evlog.regsrc.valid", hr, GetLastError(), "-");
            if (hr) { SetLastError(GLE_SENTINEL); emit_bool("evlog.dereg.valid", pDES(hr), GetLastError(), "-"); }
            SetLastError(GLE_SENTINEL);
            HANDLE hrn = pRES(NULL, NULL);
            emit_ptr("evlog.regsrc.null", hrn, GetLastError(), "-");
            if (hrn) pDES(hrn);
            SetLastError(GLE_SENTINEL); emit_bool("evlog.dereg.null", pDES(NULL), GetLastError(), "-");
        }
    }

    /* --- 6C. WTS (wtsapi32.dll) --- */
    {
        typedef BOOL (WINAPI *fn_WES)(HANDLE, DWORD, DWORD, PVOID *, DWORD *);
        typedef BOOL (WINAPI *fn_WQSI)(HANDLE, DWORD, int, LPWSTR *, DWORD *);
        typedef void (WINAPI *fn_WFM)(PVOID);
        fn_WES  pWES  = (fn_WES)gpa(L"wtsapi32.dll", "WTSEnumerateSessionsW");
        fn_WQSI pWQSI = (fn_WQSI)gpa(L"wtsapi32.dll", "WTSQuerySessionInformationW");
        fn_WFM  pWFM  = (fn_WFM)gpa(L"wtsapi32.dll", "WTSFreeMemory");

        if (pWES && pWFM) {
            PVOID info = NULL;
            DWORD cnt = 0;
            SetLastError(GLE_SENTINEL);
            BOOL ok1 = pWES(NULL, 0, 1, &info, &cnt);
            snprintf(ex, sizeof(ex), "cnt_gt0=%d", cnt > 0 ? 1 : 0);
            emit_bool("wts.enum.valid", ok1, GetLastError(), ex);
            if (ok1 && info) pWFM(info);

            info = NULL; cnt = 0;
            SetLastError(GLE_SENTINEL);
            emit_bool("wts.enum.bad_res1", pWES(NULL, 1, 1, &info, &cnt), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_bool("wts.enum.bad_ver0", pWES(NULL, 0, 0, &info, &cnt), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_bool("wts.enum.bad_ver2", pWES(NULL, 0, 2, &info, &cnt), GetLastError(), "-");
            TRY_BOOL("wts.enum.null_out", pWES(NULL, 0, 1, NULL, &cnt));
        }

        if (pWQSI && pWFM) {
            static const struct { const char *name; DWORD sid; int cls; } wtsc[] = {
                { "cur_sessid",     (DWORD)-1, 4  /* WTSSessionId */ },
                { "cur_user",       (DWORD)-1, 5  /* WTSUserName */ },
                { "cur_winstat",    (DWORD)-1, 6  /* WTSWinStationName */ },
                { "cur_domain",     (DWORD)-1, 7  /* WTSDomainName */ },
                { "cur_connstate",  (DWORD)-1, 8  /* WTSConnectState */ },
                { "cur_proto",      (DWORD)-1, 14 /* WTSClientProtocolType */ },
                { "cur_badcls_99",  (DWORD)-1, 99 },
                { "cur_badcls_neg", (DWORD)-1, -1 },
                { "bad_sid",        0xFFFFFFFEu, 4 }
            };
            for (size_t i = 0; i < CNT(wtsc); i++) {
                LPWSTR buf = NULL;
                DWORD bytes = 0;
                snprintf(k, sizeof(k), "wts.qinfo.%s", wtsc[i].name);
                SetLastError(GLE_SENTINEL);
                BOOL ok = pWQSI(NULL, wtsc[i].sid, wtsc[i].cls, &buf, &bytes);
                DWORD g = GetLastError();
                snprintf(ex, sizeof(ex), "b_gt0=%d", bytes > 0 ? 1 : 0);
                emit_bool(k, ok, g, ok ? ex : "-");
                if (ok && buf) pWFM(buf);
            }
        }
    }

    /* --- 6D. Power (powrprof.dll: CallNtPowerInformation) --- */
    {
        typedef SW_NTSTATUS (WINAPI *fn_CNPI)(int, PVOID, ULONG, PVOID, ULONG);
        fn_CNPI pCNPI = (fn_CNPI)gpa(L"powrprof.dll", "CallNtPowerInformation");
        if (pCNPI) {
            static const struct { const char *name; int lvl; ULONG osz; int null_out; } pwc[] = {
                { "sys_cap_ok",     4  /* SystemPowerCapabilities */, 128, 0 },
                { "sys_cap_sh4",    4,                                4,   0 },
                { "sys_cap_sz0",    4,                                0,   0 },
                { "sys_cap_null",   4,                                128, 1 },
                { "batt_ok",        5  /* SystemBatteryState */,      64,  0 },
                { "batt_sh4",       5,                                4,   0 },
                { "proc_info_ok",   11 /* ProcessorInformation */,    1024, 0 },
                { "proc_info_sh4",  11,                               4,   0 },
                { "last_wake_ok",   14 /* LastWakeTime */,            8,   0 },
                { "last_sleep_ok",  15 /* LastSleepTime */,           8,   0 },
                { "exec_state_ok",  16 /* SystemExecutionState */,    4,   0 },
                { "exec_state_sh2", 16,                               2,   0 },
                { "bad_lvl_99",     99,                               64,  0 },
                { "bad_lvl_neg1",   -1,                               64,  0 }
            };
            BYTE obuf[1024];
            for (size_t i = 0; i < CNT(pwc); i++) {
                memset(obuf, FILL_BYTE, sizeof(obuf));
                snprintf(k, sizeof(k), "pwr.callnt.%s", pwc[i].name);
                volatile SW_NTSTATUS st = 0; volatile DWORD g = 0;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                st = pCNPI(pwc[i].lvl, NULL, 0, pwc[i].null_out ? NULL : obuf, pwc[i].osz);
                g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    snprintf(ex, sizeof(ex), "mut=%d", (!pwc[i].null_out && pwc[i].osz) ? buf_mutated(obuf, pwc[i].osz) : 0);
                    emit_nt(k, st, g, ex);
                }
                probe_try_done();
            }
        }
    }

    /* --- 6E. Volume & Drive APIs (kernel32.dll) --- */
    {
        /* GetDriveTypeW */
        static const struct { const char *name; PCWSTR p; } dtc[] = {
            { "null",       NULL },
            { "empty",      L"" },
            { "c_bs",       L"C:\\" },
            { "c_colon",    L"C:" },
            { "c_windows",  L"C:\\Windows" },
            { "ext_c",      L"\\\\?\\C:\\" },
            { "bad_num",    L"1:\\" },
            { "not_drive",  L"not_a_drive" }
        };
        for (size_t i = 0; i < CNT(dtc); i++) {
            snprintf(k, sizeof(k), "vol.drivetype.%s", dtc[i].name);
            SetLastError(GLE_SENTINEL);
            emit_u32(k, GetDriveTypeW(dtc[i].p), GetLastError(), "-");
        }

        /* GetLogicalDriveStringsW */
        static const DWORD ldc[] = { 0, 1, 2, 4, 256 };
        WCHAR ldbuf[256];
        for (size_t i = 0; i < CNT(ldc); i++) {
            memset(ldbuf, FILL_BYTE, sizeof(ldbuf));
            snprintf(k, sizeof(k), "vol.logdrives.cap%lu", (unsigned long)ldc[i]);
            SetLastError(GLE_SENTINEL);
            DWORD r = GetLogicalDriveStringsW(ldc[i], ldc[i] ? ldbuf : NULL);
            DWORD g = GetLastError();
            snprintf(ex, sizeof(ex), "gt0=%d,gtcap=%d", r > 0 ? 1 : 0, r > ldc[i] ? 1 : 0);
            emit_bool(k, r > 0, g, ex);
        }

        /* QueryDosDeviceW */
        static const struct { const char *name; PCWSTR dev; DWORD cap; } qdc[] = {
            { "c_full",     L"C:",                   256 },
            { "c_cap0",     L"C:",                   0   },
            { "c_cap1",     L"C:",                   1   },
            { "c_cap4",     L"C:",                   4   },
            { "nul_full",   L"NUL",                  256 },
            { "missing",    L"__NoSuchDev_Sw18__",   256 },
            { "empty",      L"",                     256 },
            { "all_cap4",   NULL,                    4   }
        };
        for (size_t i = 0; i < CNT(qdc); i++) {
            WCHAR qbuf[256];
            memset(qbuf, FILL_BYTE, sizeof(qbuf));
            snprintf(k, sizeof(k), "vol.qdosdev.%s", qdc[i].name);
            SetLastError(GLE_SENTINEL);
            DWORD r = QueryDosDeviceW(qdc[i].dev, qdc[i].cap ? qbuf : NULL, qdc[i].cap);
            DWORD g = GetLastError();
            snprintf(ex, sizeof(ex), "gt0=%d", r > 0 ? 1 : 0);
            emit_bool(k, r > 0, g, ex);
        }

        /* GetVolumePathNameW */
        static const struct { const char *name; PCWSTR p; DWORD cap; } vpn[] = {
            { "k32_full",   L"C:\\Windows\\System32\\kernel32.dll", MAX_PATH },
            { "c_full",     L"C:\\",                 MAX_PATH },
            { "c_cap0",     L"C:\\",                 0 },
            { "c_cap1",     L"C:\\",                 1 },
            { "c_cap3",     L"C:\\",                 3 },
            { "c_cap4",     L"C:\\",                 4 },
            { "empty",      L"",                     MAX_PATH },
            { "null_path",  NULL,                    MAX_PATH }
        };
        for (size_t i = 0; i < CNT(vpn); i++) {
            WCHAR vbuf[MAX_PATH];
            memset(vbuf, FILL_BYTE, sizeof(vbuf));
            snprintf(k, sizeof(k), "vol.pathname.%s", vpn[i].name);
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = GetVolumePathNameW(vpn[i].p, vpn[i].cap ? vbuf : NULL, vpn[i].cap); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "eq_c=%d", (ok && _wcsicmp(vbuf, L"C:\\") == 0) ? 1 : 0);
                emit_bool(k, ok, g, ok ? ex : "-");
            }
            probe_try_done();
        }

        /* GetVolumeNameForVolumeMountPointW & GetVolumePathNamesForVolumeNameW */
        WCHAR volname[MAX_PATH];
        memset(volname, 0, sizeof(volname));
        static const struct { const char *name; PCWSTR mp; DWORD cap; } vmp[] = {
            { "c_bs_full",  L"C:\\",                 MAX_PATH },
            { "c_bs_cap10", L"C:\\",                 10 },
            { "c_bs_cap0",  L"C:\\",                 0 },
            { "c_nobs",     L"C:",                   MAX_PATH },
            { "missing",    L"C:\\__no_such_18__\\", MAX_PATH },
            { "empty",      L"",                     MAX_PATH },
            { "null_mp",    NULL,                    MAX_PATH }
        };
        int got_vol = 0;
        for (size_t i = 0; i < CNT(vmp); i++) {
            WCHAR vbuf[MAX_PATH];
            memset(vbuf, 0, sizeof(vbuf));
            snprintf(k, sizeof(k), "vol.name4mp.%s", vmp[i].name);
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = GetVolumeNameForVolumeMountPointW(vmp[i].mp, vmp[i].cap ? vbuf : NULL, vmp[i].cap); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                if (i == 0 && ok) { wcsncpy(volname, vbuf, CNT(volname) - 1); got_vol = 1; }
                snprintf(ex, sizeof(ex), "pfx_ok=%d", (ok && wcsncmp(vbuf, L"\\\\?\\Volume{", 11) == 0) ? 1 : 0);
                emit_bool(k, ok, g, ok ? ex : "-");
            }
            probe_try_done();
        }

        {
            WCHAR pbuf[MAX_PATH];
            DWORD rlen = 0;
            if (got_vol) {
                SetLastError(GLE_SENTINEL);
                BOOL ok1 = GetVolumePathNamesForVolumeNameW(volname, pbuf, CNT(pbuf), &rlen);
                emit_bool("vol.pathnames4vol.valid", ok1, GetLastError(), "-");
                rlen = 0;
                SetLastError(GLE_SENTINEL);
                BOOL ok2 = GetVolumePathNamesForVolumeNameW(volname, pbuf, 2, &rlen);
                snprintf(ex, sizeof(ex), "rlen_gt0=%d", rlen > 0 ? 1 : 0);
                emit_bool("vol.pathnames4vol.short2", ok2, GetLastError(), ex);
            } else {
                emit("vol.pathnames4vol.valid", "SKIP", "-", "-");
                emit("vol.pathnames4vol.short2", "SKIP", "-", "-");
            }
            rlen = 0;
            SetLastError(GLE_SENTINEL);
            emit_bool("vol.pathnames4vol.bogus", GetVolumePathNamesForVolumeNameW(L"not_a_vol", pbuf, CNT(pbuf), &rlen), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_bool("vol.pathnames4vol.empty", GetVolumePathNamesForVolumeNameW(L"", pbuf, CNT(pbuf), &rlen), GetLastError(), "-");
            TRY_BOOL("vol.pathnames4vol.null", GetVolumePathNamesForVolumeNameW(NULL, pbuf, CNT(pbuf), &rlen));
        }
    }
}

/* =========================================================================
 * Section 7: Extra Offline IPHlpApi Stats, WinHTTP Proxy/Crack, WinINet/SSPI/Vol ANSI
 * ========================================================================= */
typedef struct {
    DWORD  dwStructSize;
    LPSTR  lpszScheme;
    DWORD  dwSchemeLength;
    int    nScheme;
    LPSTR  lpszHostName;
    DWORD  dwHostNameLength;
    WORD   nPort;
    LPSTR  lpszUserName;
    DWORD  dwUserNameLength;
    LPSTR  lpszPassword;
    DWORD  dwPasswordLength;
    LPSTR  lpszUrlPath;
    DWORD  dwUrlPathLength;
    LPSTR  lpszExtraInfo;
    DWORD  dwExtraInfoLength;
} SW_URL_COMPONENTSA;

typedef struct {
    BOOL   fAutoDetect;
    LPWSTR lpszAutoConfigUrl;
    LPWSTR lpszProxy;
    LPWSTR lpszProxyBypass;
} SW_WINHTTP_IE_PROXY;

typedef struct {
    DWORD  dwAccessType;
    LPWSTR lpszProxy;
    LPWSTR lpszProxyBypass;
} SW_WINHTTP_PROXY_INFO;

_Static_assert(sizeof(SW_URL_COMPONENTSA) == sizeof(SW_URL_COMPONENTSW), "URL_COMPONENTSA ABI");

static void probe_sec7_extra_offline(void)
{
    char k[128], ex[256];

    /* --- 7A. IPHlpApi Statistics, Interface Count & BestRoute --- */
    {
        typedef DWORD (WINAPI *fn_STAT)(PVOID);
        typedef DWORD (WINAPI *fn_STATEX)(PVOID, ULONG);
        typedef DWORD (WINAPI *fn_GNOI)(PDWORD);
        typedef DWORD (WINAPI *fn_GBR)(DWORD, DWORD, PVOID);

        fn_STAT   pIpS   = (fn_STAT)gpa(L"iphlpapi.dll", "GetIpStatistics");
        fn_STAT   pTcpS  = (fn_STAT)gpa(L"iphlpapi.dll", "GetTcpStatistics");
        fn_STAT   pUdpS  = (fn_STAT)gpa(L"iphlpapi.dll", "GetUdpStatistics");
        fn_STAT   pIcmpS = (fn_STAT)gpa(L"iphlpapi.dll", "GetIcmpStatistics");
        fn_STATEX pIpSX  = (fn_STATEX)gpa(L"iphlpapi.dll", "GetIpStatisticsEx");
        fn_STATEX pTcpSX = (fn_STATEX)gpa(L"iphlpapi.dll", "GetTcpStatisticsEx");
        fn_STATEX pUdpSX = (fn_STATEX)gpa(L"iphlpapi.dll", "GetUdpStatisticsEx");
        fn_GNOI   pGNOI  = (fn_GNOI)gpa(L"iphlpapi.dll", "GetNumberOfInterfaces");
        fn_GBR    pGBR   = (fn_GBR)gpa(L"iphlpapi.dll", "GetBestRoute");

        BYTE sbuf[256];
        struct { const char *tag; fn_STAT fn; } st4[4] = {
            { "ipstat", pIpS }, { "tcpstat", pTcpS }, { "udpstat", pUdpS }, { "icmpstat", pIcmpS }
        };
        for (int i = 0; i < 4; i++) {
            snprintf(k, sizeof(k), "ip.%s.valid", st4[i].tag);
            if (!st4[i].fn) { emit(k, "SKIP", "-", "-"); }
            else { memset(sbuf, FILL_BYTE, sizeof(sbuf)); SetLastError(GLE_SENTINEL); emit_u32(k, st4[i].fn(sbuf), GetLastError(), "-"); }

            snprintf(k, sizeof(k), "ip.%s.null", st4[i].tag);
            if (!st4[i].fn) { emit(k, "SKIP", "-", "-"); }
            else {
                volatile DWORD r = 0; volatile DWORD g = 0;
                probe_try_begin(); SetLastError(GLE_SENTINEL); r = st4[i].fn(NULL); g = GetLastError(); probe_try_end();
                if (_exc) emit_exc(k, _exc_code); else emit_u32(k, r, g, "-");
                probe_try_done();
            }
        }

        struct { const char *tag; fn_STATEX fn; } stx[3] = {
            { "ipstatx", pIpSX }, { "tcpstatx", pTcpSX }, { "udpstatx", pUdpSX }
        };
        static const struct { const char *name; ULONG fam; } fams[3] = {
            { "v4", 2 }, { "v6", 23 }, { "bad99", 99 }
        };
        for (int i = 0; i < 3; i++) {
            for (int f = 0; f < 3; f++) {
                snprintf(k, sizeof(k), "ip.%s.%s", stx[i].tag, fams[f].name);
                if (!stx[i].fn) { emit(k, "SKIP", "-", "-"); continue; }
                memset(sbuf, FILL_BYTE, sizeof(sbuf));
                SetLastError(GLE_SENTINEL);
                emit_u32(k, stx[i].fn(sbuf, fams[f].fam), GetLastError(), "-");
            }
        }

        if (pGNOI) {
            DWORD nif = 0;
            SetLastError(GLE_SENTINEL);
            DWORD r = pGNOI(&nif);
            snprintf(ex, sizeof(ex), "gt0=%d", nif > 0 ? 1 : 0);
            emit_u32("ip.numif.valid", r, GetLastError(), ex);
            TRY_U32("ip.numif.null", pGNOI(NULL));
        }
        if (pGBR) {
            memset(sbuf, 0, sizeof(sbuf));
            SetLastError(GLE_SENTINEL);
            emit_u32("ip.bestroute.loopback", pGBR(0x0100007Fu, 0, sbuf), GetLastError(), "-");
            TRY_U32("ip.bestroute.null", pGBR(0x0100007Fu, 0, NULL));
        }
    }

    /* --- 7B. WinHTTP Extra Offline Checks --- */
    {
        typedef BOOL (WINAPI *fn_WHCP)(void);
        typedef BOOL (WINAPI *fn_WHIE)(SW_WINHTTP_IE_PROXY *);
        typedef BOOL (WINAPI *fn_WHDP)(SW_WINHTTP_PROXY_INFO *);
        typedef BOOL (WINAPI *fn_WHCRACK)(PCWSTR, DWORD, DWORD, SW_URL_COMPONENTSW *);
        fn_WHCP    pCP    = (fn_WHCP)gpa(L"winhttp.dll", "WinHttpCheckPlatform");
        fn_WHIE    pIE    = (fn_WHIE)gpa(L"winhttp.dll", "WinHttpGetIEProxyConfigForCurrentUser");
        fn_WHDP    pDP    = (fn_WHDP)gpa(L"winhttp.dll", "WinHttpGetDefaultProxyConfiguration");
        fn_WHCRACK pCrack = (fn_WHCRACK)gpa(L"winhttp.dll", "WinHttpCrackUrl");

        if (pCP) { SetLastError(GLE_SENTINEL); emit_bool("wh.check_platform", pCP(), GetLastError(), "-"); }
        if (pIE) {
            SW_WINHTTP_IE_PROXY ie; memset(&ie, 0, sizeof(ie));
            SetLastError(GLE_SENTINEL);
            BOOL ok = pIE(&ie);
            emit_bool("wh.ieproxy.valid", ok, GetLastError(), "-");
            if (ie.lpszAutoConfigUrl) GlobalFree(ie.lpszAutoConfigUrl);
            if (ie.lpszProxy) GlobalFree(ie.lpszProxy);
            if (ie.lpszProxyBypass) GlobalFree(ie.lpszProxyBypass);
            TRY_BOOL("wh.ieproxy.null", pIE(NULL));
        }
        if (pDP) {
            SW_WINHTTP_PROXY_INFO pi; memset(&pi, 0, sizeof(pi));
            SetLastError(GLE_SENTINEL);
            BOOL ok = pDP(&pi);
            emit_bool("wh.defproxy.valid", ok, GetLastError(), "-");
            if (pi.lpszProxy) GlobalFree(pi.lpszProxy);
            if (pi.lpszProxyBypass) GlobalFree(pi.lpszProxyBypass);
            TRY_BOOL("wh.defproxy.null", pDP(NULL));
        }
        if (pCrack) {
            /* Copy-to-buffer mode + short host buffer + decode/escape */
            WCHAR hbuf[4], pbuf[32];
            SW_URL_COMPONENTSW uc;
            memset(&uc, 0, sizeof(uc));
            uc.dwStructSize = sizeof(uc);
            uc.lpszHostName = hbuf; uc.dwHostNameLength = CNT(hbuf);
            uc.lpszUrlPath = pbuf;  uc.dwUrlPathLength = CNT(pbuf);
            SetLastError(GLE_SENTINEL);
            emit_bool("wh.crack.short_host", pCrack(L"http://verylonghost.example.com/a", 0, 0, &uc), GetLastError(), "-");

            WCHAR hbuf2[64];
            memset(&uc, 0, sizeof(uc));
            uc.dwStructSize = sizeof(uc);
            uc.lpszHostName = hbuf2; uc.dwHostNameLength = CNT(hbuf2);
            uc.lpszUrlPath = pbuf;   uc.dwUrlPathLength = CNT(pbuf);
            SetLastError(GLE_SENTINEL);
            BOOL d1 = pCrack(L"http://a.test/%41%42", 0, 0x10000000u /* ICU_DECODE */, &uc);
            snprintf(ex, sizeof(ex), "eq_ab=%d", (d1 && wcscmp(pbuf, L"/AB") == 0) ? 1 : 0);
            emit_bool("wh.crack.decode_path", d1, GetLastError(), ex);

            memset(&uc, 0, sizeof(uc));
            uc.dwStructSize = sizeof(uc);
            uc.lpszHostName = hbuf2; uc.dwHostNameLength = CNT(hbuf2);
            uc.lpszUrlPath = pbuf;   uc.dwUrlPathLength = CNT(pbuf);
            SetLastError(GLE_SENTINEL);
            BOOL e1 = pCrack(L"http://a.test/a b", 0, 0x80000000u /* ICU_ESCAPE */, &uc);
            snprintf(ex, sizeof(ex), "eq_esc=%d", (e1 && wcscmp(pbuf, L"/a%20b") == 0) ? 1 : 0);
            emit_bool("wh.crack.escape_path", e1, GetLastError(), ex);

            memset(&uc, 0, sizeof(uc));
            uc.dwStructSize = 4; /* bad size */
            SetLastError(GLE_SENTINEL);
            emit_bool("wh.crack.bad_size", pCrack(L"http://a.test/", 0, 0, &uc), GetLastError(), "-");
        }
    }

    /* --- 7C. WinINet ANSI URL/Time Parity --- */
    {
        typedef BOOL (WINAPI *fn_ICRA)(PCSTR, DWORD, DWORD, SW_URL_COMPONENTSA *);
        typedef BOOL (WINAPI *fn_ICREA)(SW_URL_COMPONENTSA *, DWORD, LPSTR, LPDWORD);
        typedef BOOL (WINAPI *fn_ICANA)(PCSTR, LPSTR, LPDWORD, DWORD);
        typedef BOOL (WINAPI *fn_ICMBA)(PCSTR, PCSTR, LPSTR, LPDWORD, DWORD);
        typedef BOOL (WINAPI *fn_ITFSA)(const SYSTEMTIME *, DWORD, LPSTR, DWORD);
        typedef BOOL (WINAPI *fn_ITTSA)(PCSTR, SYSTEMTIME *, DWORD);

        fn_ICRA  pCrackA = (fn_ICRA)gpa(L"wininet.dll", "InternetCrackUrlA");
        fn_ICREA pCreatA = (fn_ICREA)gpa(L"wininet.dll", "InternetCreateUrlA");
        fn_ICANA pCanonA = (fn_ICANA)gpa(L"wininet.dll", "InternetCanonicalizeUrlA");
        fn_ICMBA pCombA  = (fn_ICMBA)gpa(L"wininet.dll", "InternetCombineUrlA");
        fn_ITFSA pTFSA   = (fn_ITFSA)gpa(L"wininet.dll", "InternetTimeFromSystemTimeA");
        fn_ITTSA pTTSA   = (fn_ITTSA)gpa(L"wininet.dll", "InternetTimeToSystemTimeA");

        if (pCrackA) {
            static const struct { const char *name; PCSTR url; } cra[] = {
                { "http",     "http://example.com:8080/p?q=1" },
                { "https",    "https://example.com/" },
                { "no_sch",   "example.com/p" },
                { "empty",    "" },
                { "null",     NULL }
            };
            for (size_t i = 0; i < CNT(cra); i++) {
                SW_URL_COMPONENTSA uc;
                memset(&uc, 0, sizeof(uc));
                uc.dwStructSize = sizeof(uc);
                uc.dwSchemeLength = (DWORD)-1;
                uc.dwHostNameLength = (DWORD)-1;
                uc.dwUrlPathLength = (DWORD)-1;
                uc.dwExtraInfoLength = (DWORD)-1;
                snprintf(k, sizeof(k), "wi.cracka.%s", cra[i].name);
                volatile BOOL ok = FALSE; volatile DWORD g = 0;
                probe_try_begin(); SetLastError(GLE_SENTINEL); ok = pCrackA(cra[i].url, 0, 0, &uc); g = GetLastError(); probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    snprintf(ex, sizeof(ex), "sch=%d,port=%u,hl=%lu", uc.nScheme, (unsigned)uc.nPort, (unsigned long)uc.dwHostNameLength);
                    emit_bool(k, ok, g, ok ? ex : "-");
                }
                probe_try_done();
            }
        }
        if (pCreatA) {
            SW_URL_COMPONENTSA uc;
            char out[128];
            DWORD len = sizeof(out);
            memset(&uc, 0, sizeof(uc));
            uc.dwStructSize = sizeof(uc);
            uc.nScheme = 3;
            uc.lpszHostName = (LPSTR)"example.com"; uc.dwHostNameLength = 11;
            uc.nPort = 80;
            uc.lpszUrlPath = (LPSTR)"/a"; uc.dwUrlPathLength = 2;
            SetLastError(GLE_SENTINEL);
            BOOL ok = pCreatA(&uc, 0, out, &len);
            emit_bool("wi.createurla.ok", ok, GetLastError(), ok ? out : "-");
            len = 4;
            SetLastError(GLE_SENTINEL);
            emit_bool("wi.createurla.short4", pCreatA(&uc, 0, out, &len), GetLastError(), "-");
        }
        if (pCanonA) {
            char out[128]; DWORD len = sizeof(out);
            SetLastError(GLE_SENTINEL);
            BOOL ok = pCanonA("http://a.test/x y", out, &len, 0);
            emit_bool("wi.canona.space", ok, GetLastError(), ok ? out : "-");
            len = 4;
            SetLastError(GLE_SENTINEL);
            emit_bool("wi.canona.short4", pCanonA("http://a.test/x", out, &len, 0), GetLastError(), "-");
            len = sizeof(out);
            SetLastError(GLE_SENTINEL);
            emit_bool("wi.canona.empty", pCanonA("", out, &len, 0), GetLastError(), "-");
        }
        if (pCombA) {
            char out[128]; DWORD len = sizeof(out);
            SetLastError(GLE_SENTINEL);
            BOOL ok = pCombA("http://a.test/dir/p", "../z", out, &len, 0);
            emit_bool("wi.combinea.dotdot", ok, GetLastError(), ok ? out : "-");
            len = 4;
            SetLastError(GLE_SENTINEL);
            emit_bool("wi.combinea.short4", pCombA("http://a.test/dir/p", "z", out, &len, 0), GetLastError(), "-");
        }
        if (pTFSA && pTTSA) {
            SYSTEMTIME st = { 2026, 12, 1, 14, 2, 30, 45, 0 }, out_st;
            char tbuf[64];
            SetLastError(GLE_SENTINEL);
            BOOL t1 = pTFSA(&st, 0, tbuf, sizeof(tbuf));
            emit_bool("wi.timea.from_st", t1, GetLastError(), t1 ? tbuf : "-");
            memset(&out_st, 0, sizeof(out_st));
            SetLastError(GLE_SENTINEL);
            BOOL t2 = pTTSA("Mon, 14 Dec 2026 02:30:45 GMT", &out_st, 0);
            snprintf(ex, sizeof(ex), "%04u-%02u-%02u", out_st.wYear, out_st.wMonth, out_st.wDay);
            emit_bool("wi.timea.to_st", t2, GetLastError(), t2 ? ex : "-");
            SetLastError(GLE_SENTINEL);
            emit_bool("wi.timea.to_st_bad", pTTSA("bad", &out_st, 0), GetLastError(), "-");
        }
    }

    /* --- 7D. SSPI ANSI Parity (secur32.dll) --- */
    {
        typedef LONG (WINAPI *fn_ESPA)(PULONG, PVOID *);
        typedef LONG (WINAPI *fn_QSPIA)(LPSTR, PVOID *);
        typedef LONG (WINAPI *fn_FCB)(PVOID);
        typedef LONG (WINAPI *fn_ACHA)(LPSTR, LPSTR, ULONG, PLUID, PVOID, PVOID, PVOID, SW_SECHANDLE *, PLARGE_INTEGER);
        typedef LONG (WINAPI *fn_FCH)(SW_SECHANDLE *);
        typedef BOOLEAN (WINAPI *fn_GUNEA)(int, LPSTR, PULONG);

        fn_ESPA  pESPA  = (fn_ESPA)gpa(L"secur32.dll", "EnumerateSecurityPackagesA");
        fn_QSPIA pQSPIA = (fn_QSPIA)gpa(L"secur32.dll", "QuerySecurityPackageInfoA");
        fn_FCB   pFCB   = (fn_FCB)gpa(L"secur32.dll", "FreeContextBuffer");
        fn_ACHA  pACHA  = (fn_ACHA)gpa(L"secur32.dll", "AcquireCredentialsHandleA");
        fn_FCH   pFCH   = (fn_FCH)gpa(L"secur32.dll", "FreeCredentialsHandle");
        fn_GUNEA pGUNEA = (fn_GUNEA)gpa(L"secur32.dll", "GetUserNameExA");

        if (pESPA && pFCB) {
            ULONG cnt = 0; PVOID pkgs = NULL;
            SetLastError(GLE_SENTINEL);
            LONG st = pESPA(&cnt, &pkgs);
            snprintf(ex, sizeof(ex), "cnt_gt0=%d", cnt > 0 ? 1 : 0);
            emit_nt("sspi.enuma.valid", st, GetLastError(), ex);
            if (st == 0 && pkgs) pFCB(pkgs);
        }
        if (pQSPIA && pFCB) {
            static const struct { const char *name; LPSTR pkg; } qa[] = {
                { "ntlm",     (LPSTR)"NTLM" },
                { "neg",      (LPSTR)"Negotiate" },
                { "schannel", (LPSTR)"Schannel" },
                { "bogus",    (LPSTR)"__NoSuchPkg_18__" },
                { "empty",    (LPSTR)"" },
                { "null",     NULL }
            };
            for (size_t i = 0; i < CNT(qa); i++) {
                PVOID info = NULL;
                snprintf(k, sizeof(k), "sspi.qpkga.%s", qa[i].name);
                volatile LONG st = 0; volatile DWORD g = 0;
                probe_try_begin(); SetLastError(GLE_SENTINEL); st = pQSPIA(qa[i].pkg, &info); g = GetLastError(); probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else { emit_nt(k, st, g, "-"); if (st == 0 && info) pFCB(info); }
                probe_try_done();
            }
        }
        if (pACHA && pFCH) {
            static const struct { const char *name; LPSTR pkg; ULONG use; } aa[] = {
                { "ntlm_out",  (LPSTR)"NTLM", 2 },
                { "sch_out",   (LPSTR)"Schannel", 2 },
                { "bogus",     (LPSTR)"__NoSuchPkg_18__", 2 },
                { "use0",      (LPSTR)"NTLM", 0 }
            };
            for (size_t i = 0; i < CNT(aa); i++) {
                SW_SECHANDLE ch = { (ULONG_PTR)-1, (ULONG_PTR)-1 };
                LARGE_INTEGER exp = { .QuadPart = 0 };
                snprintf(k, sizeof(k), "sspi.acqcreda.%s", aa[i].name);
                SetLastError(GLE_SENTINEL);
                LONG st = pACHA(NULL, aa[i].pkg, aa[i].use, NULL, NULL, NULL, NULL, &ch, &exp);
                emit_nt(k, st, GetLastError(), "-");
                if (st == 0) pFCH(&ch);
            }
        }
        if (pGUNEA) {
            char abuf[256]; ULONG sz = sizeof(abuf);
            SetLastError(GLE_SENTINEL); emit_bool("sspi.getuserexa.sam", pGUNEA(2, abuf, &sz), GetLastError(), "-");
            sz = 1;
            SetLastError(GLE_SENTINEL); emit_bool("sspi.getuserexa.short1", pGUNEA(2, abuf, &sz), GetLastError(), "-");
            sz = sizeof(abuf);
            SetLastError(GLE_SENTINEL); emit_bool("sspi.getuserexa.bad99", pGUNEA(99, abuf, &sz), GetLastError(), "-");
        }
    }

    /* --- 7E. Volume / Drive ANSI & GetVolumeInformationW --- */
    {
        SetLastError(GLE_SENTINEL); emit_u32("vol.drivetypea.c_bs", GetDriveTypeA("C:\\"), GetLastError(), "-");
        SetLastError(GLE_SENTINEL); emit_u32("vol.drivetypea.null", GetDriveTypeA(NULL), GetLastError(), "-");
        SetLastError(GLE_SENTINEL); emit_u32("vol.drivetypea.bad", GetDriveTypeA("not_a_drive"), GetLastError(), "-");

        char lbuf[256];
        SetLastError(GLE_SENTINEL); emit_bool("vol.logdrivesa.cap0", GetLogicalDriveStringsA(0, NULL) > 0, GetLastError(), "-");
        SetLastError(GLE_SENTINEL); emit_bool("vol.logdrivesa.cap2", GetLogicalDriveStringsA(2, lbuf) > 2, GetLastError(), "-");
        SetLastError(GLE_SENTINEL); emit_bool("vol.logdrivesa.full", GetLogicalDriveStringsA(sizeof(lbuf), lbuf) > 0, GetLastError(), "-");

        SetLastError(GLE_SENTINEL); emit_bool("vol.qdosdeva.c", QueryDosDeviceA("C:", lbuf, sizeof(lbuf)) > 0, GetLastError(), "-");
        SetLastError(GLE_SENTINEL); emit_bool("vol.qdosdeva.miss", QueryDosDeviceA("__NoSuchDev_18__", lbuf, sizeof(lbuf)) > 0, GetLastError(), "-");
        SetLastError(GLE_SENTINEL); emit_bool("vol.qdosdeva.short2", QueryDosDeviceA("C:", lbuf, 2) > 0, GetLastError(), "-");

        static const struct { const char *name; PCWSTR root; } vic[] = {
            { "c_bs",     L"C:\\" },
            { "c_nobs",   L"C:" },
            { "null",     NULL },
            { "empty",    L"" },
            { "missing",  L"C:\\__no_such_18__\\" }
        };
        for (size_t i = 0; i < CNT(vic); i++) {
            WCHAR vn[128], fs[128];
            DWORD ser = 0, mcl = 0, flg = 0;
            memset(vn, 0, sizeof(vn)); memset(fs, 0, sizeof(fs));
            snprintf(k, sizeof(k), "vol.getinfo.%s", vic[i].name);
            SetLastError(GLE_SENTINEL);
            BOOL ok = GetVolumeInformationW(vic[i].root, vn, CNT(vn), &ser, &mcl, &flg, fs, CNT(fs));
            DWORD g = GetLastError();
            snprintf(ex, sizeof(ex), "mcl=%lu,fs_nz=%d", (unsigned long)mcl, fs[0] != 0 ? 1 : 0);
            emit_bool(k, ok, g, ok ? ex : "-");
        }
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    install_noop_iph();
    drop_dangerous_privileges();
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, probe_veh);
#endif

    printf("key\tret\tgle\textra\n");

    probe_sec1_dns();
    probe_sec2_iphlpapi();
    probe_sec3_winhttp();
    probe_sec4_wininet();
    probe_sec5_sspi();
    probe_sec6_sys_volume();
    probe_sec7_extra_offline();

    fflush(stdout);
    return 0;
}
