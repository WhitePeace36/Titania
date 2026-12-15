/*
 * sweep6_oracle.c — Sweep Pack 6: Auth / Security / LSA / ACL / SID / NetAPI /
 *                   NCrypt / CryptoAPI / SSPI / RPC Deterministic Oracle
 *
 * Compiles identically with MSVC (cl /nologo /O2 /std:c11, x64 & x86) and
 * MinGW GCC (x86_64/i686-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra -Werror)
 * with zero extra import libraries (every non-kernel32 API loaded dynamically).
 *
 * 100% read-only, non-destructive, SEH/VEH-guarded, CI-safe even under elevated
 * Administrator tokens (disables all 23 dangerous privileges at startup, uses
 * CRYPT_VERIFYCONTEXT only, never modifies system policy/accounts/ACLs), and
 * 100% deterministic across runs & hosts (zero hostnames, usernames, domain
 * SIDs, machine counts, PIDs, or raw pointers).
 *
 * 4-column TSV output:
 *   <key>\t<status_or_ret>\t<aux>\tmutated=<0|1>
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _MSC_VER
#include <setjmp.h>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wclobbered"
#endif
#endif

typedef LONG NTSTATUS;
typedef LONG SECURITY_STATUS;
typedef DWORD NET_API_STATUS;
typedef LONG RPC_STATUS;
typedef ULONG_PTR SW_NCRYPT_HANDLE;
typedef ULONG_PTR SW_HCRYPTPROV;
typedef ULONG_PTR SW_HCRYPTHASH;

#define SW_RPC_ENTRY WINAPI

#define RL_SENTINEL  0xDEADBEEFu
#define GLE_SENTINEL 0x55AA1234u
#define FILL_BYTE    0xA5u

#define SW_BAD_PTR    ((void *)(uintptr_t)0xBAD01234u)
#define SW_BAD_HANDLE ((HANDLE)(uintptr_t)0xBAD01234u)
#define SW_BAD_UH     ((ULONG_PTR)0xBAD01234u)

#define SW_CRYPT_VERIFYCONTEXT 0xF0000000u
#define SW_CRYPT_FIRST         0x00000001u

/* Manual Windows ABI structs with exact x86/x64 layout verification. */
typedef struct _SW_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} SW_UNICODE_STRING;

typedef struct _SW_LSA_OBJECT_ATTRIBUTES {
    ULONG  Length;
    HANDLE RootDirectory;
    SW_UNICODE_STRING *ObjectName;
    ULONG  Attributes;
    PVOID  SecurityDescriptor;
    PVOID  SecurityQualityOfService;
} SW_LSA_OBJECT_ATTRIBUTES;

typedef struct _SW_SEC_HANDLE {
    ULONG_PTR dwLower;
    ULONG_PTR dwUpper;
} SW_SEC_HANDLE;

typedef struct _SW_SEC_PKG_INFO_W {
    DWORD  fCapabilities;
    WORD   wVersion;
    WORD   wRPCID;
    DWORD  cbMaxToken;
    WCHAR *Name;
    WCHAR *Comment;
} SW_SEC_PKG_INFO_W;

_Static_assert(sizeof(SW_UNICODE_STRING) == (sizeof(void *) == 8 ? 16u : 8u),
               "SW_UNICODE_STRING ABI size mismatch");
_Static_assert(sizeof(SW_LSA_OBJECT_ATTRIBUTES) == (sizeof(void *) == 8 ? 48u : 24u),
               "SW_LSA_OBJECT_ATTRIBUTES ABI size mismatch");
_Static_assert(sizeof(SW_SEC_HANDLE) == (sizeof(void *) == 8 ? 16u : 8u),
               "SW_SEC_HANDLE ABI size mismatch");
_Static_assert(sizeof(SW_SEC_PKG_INFO_W) == (sizeof(void *) == 8 ? 32u : 20u),
               "SW_SEC_PKG_INFO_W ABI size mismatch");
_Static_assert(sizeof(GUID) == 16u, "GUID ABI size mismatch");

static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    if (!m) return NULL;
    return (void *)(uintptr_t)GetProcAddress(m, fn);
}

#ifndef _MSC_VER
static volatile int   g_veh_armed = 0;
static jmp_buf        g_veh_jmp;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK sweep6_veh(EXCEPTION_POINTERS *ep)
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
#define SW_TRY_BEGIN() do { int _exc = 0; DWORD _exc_code = 0; __try {
#define SW_TRY_END()   } __except (EXCEPTION_EXECUTE_HANDLER) { _exc = 1; _exc_code = GetExceptionCode(); }
#define SW_TRY_DONE()  (void)_exc; (void)_exc_code; } while (0)
#else
#define SW_TRY_BEGIN() do { volatile int _exc = 0; volatile DWORD _exc_code = 0; if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1;
#define SW_TRY_END()   g_veh_armed = 0; } else { _exc = 1; _exc_code = g_veh_code; }
#define SW_TRY_DONE()  (void)_exc; (void)_exc_code; } while (0)
#endif

static int buf_mutated(const unsigned char *buf, size_t len, unsigned char fill)
{
    if (!buf || !len) return 0;
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != fill) return 1;
    }
    return 0;
}

static void fmt_len(char *dst, size_t cap, ULONG_PTR v, int var_size)
{
    if (v == (ULONG_PTR)RL_SENTINEL) {
        snprintf(dst, cap, "UNCHANGED");
    } else if (v == 0) {
        snprintf(dst, cap, "0");
    } else if (var_size || v > 4096u) {
        snprintf(dst, cap, ">0");
    } else {
        snprintf(dst, cap, "%lu", (unsigned long)v);
    }
}

static void fmt_gle(char *dst, size_t cap, DWORD gle)
{
    if (gle == GLE_SENTINEL) snprintf(dst, cap, "UNCHANGED");
    else snprintf(dst, cap, "%lu", (unsigned long)gle);
}

static const char *ptr_state(const void *p)
{
    if (p == NULL) return "NULL";
    if (p == (const void *)(uintptr_t)RL_SENTINEL) return "UNCHANGED";
    return "VALID";
}

/* Uniform 4-column TSV emitters: key \t status_or_ret \t aux \t mutated=N */
static void emit_st(const char *key, int exc, DWORD exc_code, uint32_t st,
                    const char *aux, int mut)
{
    if (exc) {
        printf("%s\tstatus=EXC:0x%08lx\t-\tmutated=%d\n",
               key, (unsigned long)exc_code, mut);
    } else {
        printf("%s\tstatus=0x%08lx\t%s\tmutated=%d\n",
               key, (unsigned long)st, (aux && aux[0]) ? aux : "-", mut);
    }
}

static void emit_bool(const char *key, int exc, DWORD exc_code, int ret,
                      DWORD gle, const char *aux, int mut)
{
    if (exc) {
        printf("%s\tstatus=EXC:0x%08lx\t-\tmutated=%d\n",
               key, (unsigned long)exc_code, mut);
    } else {
        char gles[24];
        fmt_gle(gles, sizeof(gles), gle);
        printf("%s\tret=%d:gle=%s\t%s\tmutated=%d\n",
               key, ret ? 1 : 0, gles, (aux && aux[0]) ? aux : "-", mut);
    }
}

static void emit_u32(const char *key, int exc, DWORD exc_code, DWORD ret,
                     DWORD gle, const char *aux, int mut)
{
    if (exc) {
        printf("%s\tstatus=EXC:0x%08lx\t-\tmutated=%d\n",
               key, (unsigned long)exc_code, mut);
    } else {
        char gles[24];
        fmt_gle(gles, sizeof(gles), gle);
        printf("%s\tret=%lu:gle=%s\t%s\tmutated=%d\n",
               key, (unsigned long)ret, gles, (aux && aux[0]) ? aux : "-", mut);
    }
}

static void emit_missing(const char *key)
{
    printf("%s\tstatus=MISSING\t-\tmutated=0\n", key);
}

/* Disable all 23 dangerous privileges on elevated CI runners before any probe runs. */
static void disable_dangerous_privileges(void)
{
    typedef BOOL (WINAPI *fn_OPT)(HANDLE, DWORD, PHANDLE);
    typedef BOOL (WINAPI *fn_LPV)(LPCWSTR, LPCWSTR, PLUID);
    typedef BOOL (WINAPI *fn_ATP)(HANDLE, BOOL, PTOKEN_PRIVILEGES, DWORD, PTOKEN_PRIVILEGES, PDWORD);
    static const WCHAR *const privs[] = {
        L"SeDebugPrivilege",
        L"SeSystemEnvironmentPrivilege",
        L"SeSystemtimePrivilege",
        L"SeLoadDriverPrivilege",
        L"SeShutdownPrivilege",
        L"SeTcbPrivilege",
        L"SeIncreaseBasePriorityPrivilege",
        L"SeProfileSingleProcessPrivilege",
        L"SeIncreaseQuotaPrivilege",
        L"SeSystemProfilePrivilege",
        L"SeSecurityPrivilege",
        L"SeTakeOwnershipPrivilege",
        L"SeManageVolumePrivilege",
        L"SeBackupPrivilege",
        L"SeRestorePrivilege",
        L"SeTimeZonePrivilege",
        L"SeRemoteShutdownPrivilege",
        L"SeAuditPrivilege",
        L"SeImpersonatePrivilege",
        L"SeAssignPrimaryTokenPrivilege",
        L"SeCreateTokenPrivilege",
        L"SeIncreaseWorkingSetPrivilege",
        L"SeLockMemoryPrivilege"
    };
    fn_OPT pOPT = (fn_OPT)gpa("advapi32.dll", "OpenProcessToken");
    fn_LPV pLPV = (fn_LPV)gpa("advapi32.dll", "LookupPrivilegeValueW");
    fn_ATP pATP = (fn_ATP)gpa("advapi32.dll", "AdjustTokenPrivileges");
    HANDLE tok = NULL;
    if (!pOPT || !pLPV || !pATP) return;
    if (!pOPT(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    for (size_t i = 0; i < sizeof(privs) / sizeof(privs[0]); i++) {
        TOKEN_PRIVILEGES tp;
        memset(&tp, 0, sizeof(tp));
        if (pLPV(NULL, privs[i], &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Attributes = 0;
            pATP(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
        }
    }
    CloseHandle(tok);
}

/* =========================================================================
 * Section 1: LSA Policy (advapi32.dll)
 * ========================================================================= */
static void run_sec1_lsa(void)
{
    typedef NTSTATUS (NTAPI *fn_LsaOpenPolicy)(SW_UNICODE_STRING *, SW_LSA_OBJECT_ATTRIBUTES *, ACCESS_MASK, PVOID *);
    typedef NTSTATUS (NTAPI *fn_LsaQueryInfo)(PVOID, ULONG, PVOID *);
    typedef NTSTATUS (NTAPI *fn_LsaFreeMemory)(PVOID);
    typedef NTSTATUS (NTAPI *fn_LsaClose)(PVOID);

    fn_LsaOpenPolicy pOpen  = (fn_LsaOpenPolicy)gpa("advapi32.dll", "LsaOpenPolicy");
    fn_LsaQueryInfo  pQuery = (fn_LsaQueryInfo)gpa("advapi32.dll", "LsaQueryInformationPolicy");
    fn_LsaFreeMemory pFree  = (fn_LsaFreeMemory)gpa("advapi32.dll", "LsaFreeMemory");
    fn_LsaClose      pClose = (fn_LsaClose)gpa("advapi32.dll", "LsaClose");

    if (!pOpen || !pQuery || !pFree || !pClose) {
        emit_missing("sec1.lsa.missing_api");
        return;
    }

    static const struct {
        const char *tag;
        DWORD access;
    } masks[] = {
        { "zero",        0x00000000u },
        { "view_local",  0x00000001u },
        { "view_audit",  0x00000002u },
        { "get_priv",    0x00000004u },
        { "trust_admin", 0x00000008u },
        { "lookup",      0x00000800u },
        { "generic_r",   0x80000000u },
        { "max_allowed", 0x02000000u },
        { "all_bits",    0xFFFFFFFFu }
    };

    for (size_t i = 0; i < sizeof(masks) / sizeof(masks[0]); i++) {
        SW_LSA_OBJECT_ATTRIBUTES oa;
        memset(&oa, 0, sizeof(oa));
        oa.Length = (ULONG)sizeof(oa);
        PVOID h = (PVOID)(uintptr_t)RL_SENTINEL;
        volatile NTSTATUS st = 0;
        char key[96], aux[48];
        snprintf(key, sizeof(key), "sec1.lsa.open.mask_%s", masks[i].tag);
        SW_TRY_BEGIN()
            st = pOpen(NULL, &oa, masks[i].access, &h);
        SW_TRY_END()
        int nonnull = (h != NULL && h != (PVOID)(uintptr_t)RL_SENTINEL);
        snprintf(aux, sizeof(aux), "handle=%s", ptr_state(h));
        emit_st(key, _exc, _exc_code, (uint32_t)st, aux,
                h != (PVOID)(uintptr_t)RL_SENTINEL);
        if (!_exc && st >= 0 && nonnull) pClose(h);
        SW_TRY_DONE();
    }

    /* Local-only edge cases for SystemName / ObjectAttributes / PolicyHandle (no remote RPC). */
    WCHAR w_empty[] = L"";
    WCHAR w_ab[]    = L"ab";
    WCHAR w_abcd[]  = L"abcd";
    SW_UNICODE_STRING us_empty_null = { 0, 0, NULL };
    SW_UNICODE_STRING us_empty_str  = { 0, 2, w_empty };
    SW_UNICODE_STRING us_odd_len    = { 3, 6, w_ab };
    SW_UNICODE_STRING us_len_gt_max = { 8, 4, w_abcd };
    SW_UNICODE_STRING us_nullbuf_nz = { 4, 4, NULL };

    struct {
        const char *tag;
        SW_UNICODE_STRING *sys;
        int oa_mode; /* 0=ok, 1=null, 2=bad_root */
        int out_null;
    } edge_cases[] = {
        { "sys_empty_null", &us_empty_null, 0, 0 },
        { "sys_empty_str",  &us_empty_str,  0, 0 },
        { "sys_odd_len",    &us_odd_len,    0, 0 },
        { "sys_len_gt_max", &us_len_gt_max, 0, 0 },
        { "sys_nullbuf_nz", &us_nullbuf_nz, 0, 0 },
        { "oa_null",        NULL,           1, 0 },
        { "oa_bad_root",    NULL,           2, 0 },
        { "out_null",       NULL,           0, 1 }
    };

    for (size_t i = 0; i < sizeof(edge_cases) / sizeof(edge_cases[0]); i++) {
        SW_LSA_OBJECT_ATTRIBUTES oa;
        memset(&oa, 0, sizeof(oa));
        oa.Length = (ULONG)sizeof(oa);
        if (edge_cases[i].oa_mode == 2) oa.RootDirectory = SW_BAD_HANDLE;
        SW_LSA_OBJECT_ATTRIBUTES *poa = (edge_cases[i].oa_mode == 1) ? NULL : &oa;
        PVOID h = (PVOID)(uintptr_t)RL_SENTINEL;
        PVOID *ph = edge_cases[i].out_null ? NULL : &h;
        volatile NTSTATUS st = 0;
        char key[96], aux[48];
        snprintf(key, sizeof(key), "sec1.lsa.open.edge_%s", edge_cases[i].tag);
        SW_TRY_BEGIN()
            st = pOpen(edge_cases[i].sys, poa, 0x00000001u, ph);
        SW_TRY_END()
        int nonnull = (!edge_cases[i].out_null && h != NULL && h != (PVOID)(uintptr_t)RL_SENTINEL);
        snprintf(aux, sizeof(aux), "handle=%s",
                 edge_cases[i].out_null ? "-" : ptr_state(h));
        emit_st(key, _exc, _exc_code, (uint32_t)st, aux,
                !edge_cases[i].out_null && h != (PVOID)(uintptr_t)RL_SENTINEL);
        if (!_exc && st >= 0 && nonnull) pClose(h);
        SW_TRY_DONE();
    }

    /* Open read-only local policy handle (POLICY_VIEW_LOCAL_INFORMATION = 0x1). */
    SW_LSA_OBJECT_ATTRIBUTES oa_ro;
    memset(&oa_ro, 0, sizeof(oa_ro));
    oa_ro.Length = (ULONG)sizeof(oa_ro);
    PVOID h_pol = NULL;
    NTSTATUS st_open = pOpen(NULL, &oa_ro, 0x00000001u, &h_pol);
    if (st_open < 0) h_pol = NULL;

    for (ULONG cls = 0; cls <= 20; cls++) {
        for (int hi = 0; hi < 2; hi++) {
            PVOID huse = (hi == 0) ? h_pol : SW_BAD_PTR;
            const char *htag = (hi == 0) ? "ro" : "bad";
            PVOID buf = (PVOID)(uintptr_t)RL_SENTINEL;
            volatile NTSTATUS st = 0;
            char key[96], aux[48];
            snprintf(key, sizeof(key), "sec1.lsa.qinfo.cls%lu.%s", (unsigned long)cls, htag);
            SW_TRY_BEGIN()
                st = pQuery(huse, cls, &buf);
            SW_TRY_END()
            int valid = (buf != NULL && buf != (PVOID)(uintptr_t)RL_SENTINEL);
            snprintf(aux, sizeof(aux), "nonnull=%d:buf=%s", valid ? 1 : 0, ptr_state(buf));
            emit_st(key, _exc, _exc_code, (uint32_t)st, aux,
                    buf != (PVOID)(uintptr_t)RL_SENTINEL);
            if (!_exc && st >= 0 && valid) pFree(buf);
            SW_TRY_DONE();
        }
    }

    /* NULL policy handle spot-check on classes 3 (PrimaryDomain) and 5 (AccountDomain). */
    static const ULONG null_cls[] = { 3, 5 };
    for (size_t i = 0; i < sizeof(null_cls) / sizeof(null_cls[0]); i++) {
        PVOID buf = (PVOID)(uintptr_t)RL_SENTINEL;
        volatile NTSTATUS st = 0;
        char key[96], aux[48];
        snprintf(key, sizeof(key), "sec1.lsa.qinfo.cls%lu.null", (unsigned long)null_cls[i]);
        SW_TRY_BEGIN()
            st = pQuery(NULL, null_cls[i], &buf);
        SW_TRY_END()
        int valid = (buf != NULL && buf != (PVOID)(uintptr_t)RL_SENTINEL);
        snprintf(aux, sizeof(aux), "nonnull=%d:buf=%s", valid ? 1 : 0, ptr_state(buf));
        emit_st(key, _exc, _exc_code, (uint32_t)st, aux,
                buf != (PVOID)(uintptr_t)RL_SENTINEL);
        if (!_exc && st >= 0 && valid) pFree(buf);
        SW_TRY_DONE();
    }

    if (h_pol) pClose(h_pol);
}

/* =========================================================================
 * Section 2: SID / Privilege / Account Lookups (advapi32.dll)
 * ========================================================================= */
static void run_sec2_sid_priv_acct(void)
{
    typedef BOOL   (WINAPI *fn_StrToSid)(LPCWSTR, PSID *);
    typedef BOOL   (WINAPI *fn_SidToStr)(PSID, LPWSTR *);
    typedef BOOL   (WINAPI *fn_LPV)(LPCWSTR, LPCWSTR, PLUID);
    typedef BOOL   (WINAPI *fn_LPN)(LPCWSTR, PLUID, LPWSTR, LPDWORD);
    typedef BOOL   (WINAPI *fn_LAS)(LPCWSTR, PSID, LPWSTR, LPDWORD, LPWSTR, LPDWORD, PSID_NAME_USE);
    typedef BOOL   (WINAPI *fn_IsValidSid)(PSID);
    typedef BOOL   (WINAPI *fn_EqualSid)(PSID, PSID);
    typedef DWORD  (WINAPI *fn_GetLenSid)(PSID);
    typedef PUCHAR (WINAPI *fn_GetSubAuthCnt)(PSID);
    typedef BOOL   (WINAPI *fn_CreateWK)(int, PSID, PSID, DWORD *);

    fn_StrToSid     pStrToSid   = (fn_StrToSid)gpa("advapi32.dll", "ConvertStringSidToSidW");
    fn_SidToStr     pSidToStr   = (fn_SidToStr)gpa("advapi32.dll", "ConvertSidToStringSidW");
    fn_LPV          pLPV        = (fn_LPV)gpa("advapi32.dll", "LookupPrivilegeValueW");
    fn_LPN          pLPN        = (fn_LPN)gpa("advapi32.dll", "LookupPrivilegeNameW");
    fn_LAS          pLAS        = (fn_LAS)gpa("advapi32.dll", "LookupAccountSidW");
    fn_IsValidSid   pIsValid    = (fn_IsValidSid)gpa("advapi32.dll", "IsValidSid");
    fn_EqualSid     pEqual      = (fn_EqualSid)gpa("advapi32.dll", "EqualSid");
    fn_GetLenSid    pGetLen     = (fn_GetLenSid)gpa("advapi32.dll", "GetLengthSid");
    fn_GetSubAuthCnt pGetSubCnt = (fn_GetSubAuthCnt)gpa("advapi32.dll", "GetSidSubAuthorityCount");
    fn_CreateWK     pCreateWK   = (fn_CreateWK)gpa("advapi32.dll", "CreateWellKnownSid");

    /* 2a. ConvertStringSidToSidW + ConvertSidToStringSidW */
    if (!pStrToSid || !pSidToStr) {
        emit_missing("sec2.sddl.missing_api");
    } else {
        static const struct {
            const char  *tag;
            const WCHAR *str;
        } sddl_cases[] = {
            { "s_1_1_0",        L"S-1-1-0" },
            { "s_1_5_18",       L"S-1-5-18" },
            { "s_1_5_19",       L"S-1-5-19" },
            { "s_1_5_20",       L"S-1-5-20" },
            { "s_1_5_32_544",   L"S-1-5-32-544" },
            { "s_1_5_32_545",   L"S-1-5-32-545" },
            { "s_1_16_8192",    L"S-1-16-8192" },
            { "s_1_16_12288",   L"S-1-16-12288" },
            { "s_1_0_0",        L"S-1-0-0" },
            { "s_1_2_0",        L"S-1-2-0" },
            { "s_1_3_0",        L"S-1-3-0" },
            { "s_1_5_11",       L"S-1-5-11" },
            /* Machine-independent SDDL 2-char aliases only (no domain-relative aliases). */
            { "alias_SY",       L"SY" },
            { "alias_BA",       L"BA" },
            { "alias_WD",       L"WD" },
            { "alias_AU",       L"AU" },
            { "alias_IU",       L"IU" },
            { "alias_LW",       L"LW" },
            { "alias_ME",       L"ME" },
            { "alias_HI",       L"HI" },
            { "alias_LS",       L"LS" },
            { "alias_NS",       L"NS" },
            { "alias_BU",       L"BU" },
            { "alias_BG",       L"BG" },
            { "alias_CO",       L"CO" },
            { "alias_CG",       L"CG" },
            { "alias_PS",       L"PS" },
            { "alias_AN",       L"AN" },
            { "alias_SU",       L"SU" },
            /* Invalid inputs */
            { "inv_empty",      L"" },
            { "inv_prefix",     L"S-" },
            { "inv_no_auth",    L"S-1" },
            { "inv_rev2",       L"S-2-1-0" },
            { "inv_overflow",   L"S-1-1-99999999999999999" },
            { "inv_alias_ZZ",   L"ZZ" },
            { "inv_garbage",    L"not-a-sid" },
            { "inv_null",       NULL }
        };

        for (size_t i = 0; i < sizeof(sddl_cases) / sizeof(sddl_cases[0]); i++) {
            PSID sid = (PSID)(uintptr_t)RL_SENTINEL;
            volatile BOOL ok = FALSE;
            volatile DWORD gle = GLE_SENTINEL;
            char key[96], aux[96];
            snprintf(key, sizeof(key), "sec2.str2sid.%s", sddl_cases[i].tag);
            SW_TRY_BEGIN()
                SetLastError(GLE_SENTINEL);
                ok = pStrToSid(sddl_cases[i].str, &sid);
                gle = GetLastError();
            SW_TRY_END()
            int valid = (sid != NULL && sid != (PSID)(uintptr_t)RL_SENTINEL);
            int rt_ok = 0;
            size_t rt_len = 0;
            DWORD sid_len = 0;
            if (!_exc && ok && valid) {
                if (pGetLen) sid_len = pGetLen(sid);
                LPWSTR s_out = NULL;
                if (pSidToStr(sid, &s_out) && s_out) {
                    rt_ok = 1;
                    rt_len = wcslen(s_out);
                    LocalFree(s_out);
                }
            }
            snprintf(aux, sizeof(aux), "sid=%s:sidlen=%lu:rt=%d:rtlen=%zu",
                     ptr_state(sid), (unsigned long)sid_len, rt_ok, rt_len);
            emit_bool(key, _exc, _exc_code, ok, gle, aux,
                      sid != (PSID)(uintptr_t)RL_SENTINEL);
            if (!_exc && ok && valid) LocalFree(sid);
            SW_TRY_DONE();
        }

        /* ConvertSidToStringSidW error edge cases */
        _Alignas(8) unsigned char bad_sid[12];
        memset(bad_sid, 0, sizeof(bad_sid));
        bad_sid[0] = 2; /* bad revision */
        bad_sid[1] = 1;
        PSID valid_sid = NULL;
        pStrToSid(L"S-1-1-0", &valid_sid);

        struct {
            const char *tag;
            PSID sid;
            int out_null;
        } s2s_edges[] = {
            { "null_sid",   NULL,      0 },
            { "bad_rev",    bad_sid,   0 },
            { "valid_ok",   valid_sid, 0 },
            { "out_null",   valid_sid, 1 }
        };
        for (size_t i = 0; i < sizeof(s2s_edges) / sizeof(s2s_edges[0]); i++) {
            LPWSTR out = (LPWSTR)(uintptr_t)RL_SENTINEL;
            LPWSTR *pout = s2s_edges[i].out_null ? NULL : &out;
            volatile BOOL ok = FALSE;
            volatile DWORD gle = GLE_SENTINEL;
            char key[96], aux[48];
            snprintf(key, sizeof(key), "sec2.sid2str.%s", s2s_edges[i].tag);
            SW_TRY_BEGIN()
                SetLastError(GLE_SENTINEL);
                ok = pSidToStr(s2s_edges[i].sid, pout);
                gle = GetLastError();
            SW_TRY_END()
            int got = (!s2s_edges[i].out_null && out != NULL && out != (LPWSTR)(uintptr_t)RL_SENTINEL);
            snprintf(aux, sizeof(aux), "out=%s:len=%zu",
                     s2s_edges[i].out_null ? "-" : ptr_state(out),
                     (!_exc && ok && got) ? wcslen(out) : (size_t)0);
            emit_bool(key, _exc, _exc_code, ok, gle, aux,
                      !s2s_edges[i].out_null && out != (LPWSTR)(uintptr_t)RL_SENTINEL);
            if (!_exc && ok && got) LocalFree(out);
            SW_TRY_DONE();
        }
        if (valid_sid) LocalFree(valid_sid);
    }

    /* 2b. LookupPrivilegeValueW (25 standard + 3 invalid) */
    if (!pLPV) {
        emit_missing("sec2.lpv.missing_api");
    } else {
        static const struct {
            const char  *tag;
            const WCHAR *name;
        } priv_names[] = {
            { "CreateToken",          L"SeCreateTokenPrivilege" },
            { "AssignPrimaryToken",   L"SeAssignPrimaryTokenPrivilege" },
            { "LockMemory",           L"SeLockMemoryPrivilege" },
            { "IncreaseQuota",        L"SeIncreaseQuotaPrivilege" },
            { "MachineAccount",       L"SeMachineAccountPrivilege" },
            { "Tcb",                  L"SeTcbPrivilege" },
            { "Security",             L"SeSecurityPrivilege" },
            { "TakeOwnership",        L"SeTakeOwnershipPrivilege" },
            { "LoadDriver",           L"SeLoadDriverPrivilege" },
            { "SystemProfile",        L"SeSystemProfilePrivilege" },
            { "Systemtime",           L"SeSystemtimePrivilege" },
            { "ProfileSingleProcess", L"SeProfileSingleProcessPrivilege" },
            { "IncreaseBasePriority", L"SeIncreaseBasePriorityPrivilege" },
            { "CreatePagefile",       L"SeCreatePagefilePrivilege" },
            { "CreatePermanent",      L"SeCreatePermanentPrivilege" },
            { "Backup",               L"SeBackupPrivilege" },
            { "Restore",              L"SeRestorePrivilege" },
            { "Shutdown",             L"SeShutdownPrivilege" },
            { "Debug",                L"SeDebugPrivilege" },
            { "Audit",                L"SeAuditPrivilege" },
            { "SystemEnvironment",    L"SeSystemEnvironmentPrivilege" },
            { "ChangeNotify",         L"SeChangeNotifyPrivilege" },
            { "RemoteShutdown",       L"SeRemoteShutdownPrivilege" },
            { "Undock",               L"SeUndockPrivilege" },
            { "Impersonate",          L"SeImpersonatePrivilege" },
            { "inv_bogus",            L"SeTitaniaBogusPrivilege" },
            { "inv_empty",            L"" },
            { "inv_null",             NULL }
        };
        for (size_t i = 0; i < sizeof(priv_names) / sizeof(priv_names[0]); i++) {
            LUID luid;
            memset(&luid, (int)FILL_BYTE, sizeof(luid));
            volatile BOOL ok = FALSE;
            volatile DWORD gle = GLE_SENTINEL;
            char key[96], aux[48];
            snprintf(key, sizeof(key), "sec2.lpv.%s", priv_names[i].tag);
            SW_TRY_BEGIN()
                SetLastError(GLE_SENTINEL);
                ok = pLPV(NULL, priv_names[i].name, &luid);
                gle = GetLastError();
            SW_TRY_END()
            int mut = buf_mutated((const unsigned char *)&luid, sizeof(luid), FILL_BYTE);
            if (!_exc && ok) {
                snprintf(aux, sizeof(aux), "luid=%lu:%ld",
                         (unsigned long)luid.LowPart, (long)luid.HighPart);
            } else {
                snprintf(aux, sizeof(aux), "luid=-");
            }
            emit_bool(key, _exc, _exc_code, ok, gle, aux, mut);
            SW_TRY_DONE();
        }
    }

    /* 2c. LookupPrivilegeNameW (LUIDs 0..40 x {null0, buf4, buf128}) */
    if (!pLPN) {
        emit_missing("sec2.lpn.missing_api");
    } else {
        static const struct {
            const char *tag;
            DWORD cch;
            int is_null;
        } modes[] = {
            { "null0",  0,   1 },
            { "buf4",   4,   0 },
            { "buf128", 128, 0 }
        };
        for (DWORD id = 0; id <= 40; id++) {
            for (size_t mi = 0; mi < 3; mi++) {
                LUID luid = { id, 0 };
                WCHAR wbuf[128];
                memset(wbuf, (int)FILL_BYTE, sizeof(wbuf));
                DWORD cch = modes[mi].cch;
                LPWSTR pbuf = modes[mi].is_null ? NULL : wbuf;
                volatile BOOL ok = FALSE;
                volatile DWORD gle = GLE_SENTINEL;
                char key[96], aux[48];
                snprintf(key, sizeof(key), "sec2.lpn.id%lu.%s", (unsigned long)id, modes[mi].tag);
                SW_TRY_BEGIN()
                    SetLastError(GLE_SENTINEL);
                    ok = pLPN(NULL, &luid, pbuf, &cch);
                    gle = GetLastError();
                SW_TRY_END()
                int mut = modes[mi].is_null
                          ? (cch != modes[mi].cch)
                          : buf_mutated((const unsigned char *)wbuf, sizeof(wbuf), FILL_BYTE);
                snprintf(aux, sizeof(aux), "cch=%lu", (unsigned long)cch);
                emit_bool(key, _exc, _exc_code, ok, gle, aux, mut);
                SW_TRY_DONE();
            }
        }
    }

    /* 2d. LookupAccountSidW (well-known SIDs + invalid SID x {null0, buf2, buf128}) */
    if (!pLAS || !pStrToSid) {
        emit_missing("sec2.las.missing_api");
    } else {
        static const struct {
            const char  *tag;
            const WCHAR *sddl;
        } acct_sids[] = {
            { "s_1_1_0",      L"S-1-1-0" },
            { "s_1_5_18",     L"S-1-5-18" },
            { "s_1_5_19",     L"S-1-5-19" },
            { "s_1_5_20",     L"S-1-5-20" },
            { "s_1_5_32_544", L"S-1-5-32-544" },
            { "s_1_5_32_545", L"S-1-5-32-545" },
            { "inv_sid",      NULL }
        };
        static const struct {
            const char *tag;
            DWORD cch;
            int is_null;
        } modes[] = {
            { "null0",  0,   1 },
            { "buf2",   2,   0 },
            { "buf128", 128, 0 }
        };
        _Alignas(8) unsigned char inv_sid[12];
        memset(inv_sid, 0, sizeof(inv_sid)); /* rev=0 invalid */

        for (size_t si = 0; si < sizeof(acct_sids) / sizeof(acct_sids[0]); si++) {
            PSID sid = NULL;
            if (acct_sids[si].sddl) pStrToSid(acct_sids[si].sddl, &sid);
            PSID use_sid = acct_sids[si].sddl ? sid : (PSID)inv_sid;

            for (size_t mi = 0; mi < 3; mi++) {
                WCHAR nbuf[128], dbuf[128];
                memset(nbuf, (int)FILL_BYTE, sizeof(nbuf));
                memset(dbuf, (int)FILL_BYTE, sizeof(dbuf));
                DWORD cn = modes[mi].cch;
                DWORD cd = modes[mi].cch;
                SID_NAME_USE use = (SID_NAME_USE)RL_SENTINEL;
                LPWSTR pn = modes[mi].is_null ? NULL : nbuf;
                LPWSTR pd = modes[mi].is_null ? NULL : dbuf;
                volatile BOOL ok = FALSE;
                volatile DWORD gle = GLE_SENTINEL;
                char key[96], aux[96], nlen_s[24], dlen_s[24], use_s[24];
                snprintf(key, sizeof(key), "sec2.las.%s.%s", acct_sids[si].tag, modes[mi].tag);
                SW_TRY_BEGIN()
                    SetLastError(GLE_SENTINEL);
                    ok = pLAS(NULL, use_sid, pn, &cn, pd, &cd, &use);
                    gle = GetLastError();
                SW_TRY_END()
                int mut = modes[mi].is_null
                          ? (cn != modes[mi].cch || cd != modes[mi].cch)
                          : (buf_mutated((const unsigned char *)nbuf, sizeof(nbuf), FILL_BYTE) ||
                             buf_mutated((const unsigned char *)dbuf, sizeof(dbuf), FILL_BYTE));
                /* Bucket lengths as 0/>0 (never emit localized account/domain string lengths). */
                fmt_len(nlen_s, sizeof(nlen_s), (cn == modes[mi].cch && !ok && gle != ERROR_INSUFFICIENT_BUFFER) ? RL_SENTINEL : cn, 1);
                fmt_len(dlen_s, sizeof(dlen_s), (cd == modes[mi].cch && !ok && gle != ERROR_INSUFFICIENT_BUFFER) ? RL_SENTINEL : cd, 1);
                if ((DWORD)use == RL_SENTINEL) snprintf(use_s, sizeof(use_s), "UNCHANGED");
                else snprintf(use_s, sizeof(use_s), "%lu", (unsigned long)use);
                snprintf(aux, sizeof(aux), "use=%s:nlen=%s:dlen=%s", use_s, nlen_s, dlen_s);
                emit_bool(key, _exc, _exc_code, ok, gle, aux, mut);
                SW_TRY_DONE();
            }
            if (sid) LocalFree(sid);
        }
    }

    /* 2e. IsValidSid / EqualSid / GetLengthSid / GetSidSubAuthorityCount */
    if (!pIsValid || !pEqual || !pGetLen || !pGetSubCnt || !pStrToSid) {
        emit_missing("sec2.sidops.missing_api");
    } else {
        PSID s_ev = NULL, s_sys = NULL, s_ls = NULL, s_adm = NULL, s_dom = NULL;
        pStrToSid(L"S-1-1-0", &s_ev);
        pStrToSid(L"S-1-5-18", &s_sys);
        pStrToSid(L"S-1-5-19", &s_ls);
        pStrToSid(L"S-1-5-32-544", &s_adm);
        pStrToSid(L"S-1-5-21-1-2-3-4", &s_dom);

        _Alignas(8) unsigned char bad_rev0[12] = { 0, 1, 0,0,0,0,0,1, 0,0,0,0 };
        _Alignas(8) unsigned char bad_rev2[12] = { 2, 1, 0,0,0,0,0,1, 0,0,0,0 };
        _Alignas(8) unsigned char bad_cnt16[76];
        memset(bad_cnt16, 0, sizeof(bad_cnt16));
        bad_cnt16[0] = 1;
        bad_cnt16[1] = 16; /* > SID_MAX_SUB_AUTHORITIES (15) */

        struct {
            const char *tag;
            PSID sid;
        } valid_cases[] = {
            { "s_1_1_0",      s_ev },
            { "s_1_5_32_544", s_adm },
            { "bad_rev0",     bad_rev0 },
            { "bad_rev2",     bad_rev2 },
            { "bad_cnt16",    bad_cnt16 },
            { "null",         NULL }
        };
        for (size_t i = 0; i < sizeof(valid_cases) / sizeof(valid_cases[0]); i++) {
            volatile BOOL ok = FALSE;
            volatile DWORD gle = GLE_SENTINEL;
            char key[96];
            snprintf(key, sizeof(key), "sec2.is_valid_sid.%s", valid_cases[i].tag);
            SW_TRY_BEGIN()
                SetLastError(GLE_SENTINEL);
                ok = pIsValid(valid_cases[i].sid);
                gle = GetLastError();
            SW_TRY_END()
            emit_bool(key, _exc, _exc_code, ok, gle, "-", 0);
            SW_TRY_DONE();
        }

        struct {
            const char *tag;
            PSID a;
            PSID b;
        } eq_cases[] = {
            { "same_ev",      s_ev,  s_ev },
            { "diff_auth",    s_ev,  s_sys },
            { "diff_sub",     s_sys, s_ls },
            { "diff_cnt",     s_sys, s_adm }
        };
        for (size_t i = 0; i < sizeof(eq_cases) / sizeof(eq_cases[0]); i++) {
            volatile BOOL ok = FALSE;
            volatile DWORD gle = GLE_SENTINEL;
            char key[96];
            snprintf(key, sizeof(key), "sec2.equal_sid.%s", eq_cases[i].tag);
            SW_TRY_BEGIN()
                SetLastError(GLE_SENTINEL);
                ok = pEqual(eq_cases[i].a, eq_cases[i].b);
                gle = GetLastError();
            SW_TRY_END()
            emit_bool(key, _exc, _exc_code, ok, gle, "-", 0);
            SW_TRY_DONE();
        }

        struct {
            const char *tag;
            PSID sid;
        } len_cases[] = {
            { "s_1_1_0",        s_ev },
            { "s_1_5_18",       s_sys },
            { "s_1_5_32_544",   s_adm },
            { "s_1_5_21_5sub",  s_dom }
        };
        for (size_t i = 0; i < sizeof(len_cases) / sizeof(len_cases[0]); i++) {
            volatile DWORD len = 0;
            volatile DWORD gle = GLE_SENTINEL;
            volatile UCHAR cnt = 0xFF;
            char key[96], aux[48];
            snprintf(key, sizeof(key), "sec2.len_subcnt.%s", len_cases[i].tag);
            SW_TRY_BEGIN()
                SetLastError(GLE_SENTINEL);
                len = pGetLen(len_cases[i].sid);
                PUCHAR pc = pGetSubCnt(len_cases[i].sid);
                if (pc) cnt = *pc;
                gle = GetLastError();
            SW_TRY_END()
            snprintf(aux, sizeof(aux), "subcnt=%u", (unsigned)cnt);
            emit_u32(key, _exc, _exc_code, len, gle, aux, 0);
            SW_TRY_DONE();
        }

        if (s_ev)  LocalFree(s_ev);
        if (s_sys) LocalFree(s_sys);
        if (s_ls)  LocalFree(s_ls);
        if (s_adm) LocalFree(s_adm);
        if (s_dom) LocalFree(s_dom);
    }

    /* 2f. CreateWellKnownSid (types 0..80 x {null0, buf4, buf68}) */
    if (!pCreateWK) {
        emit_missing("sec2.create_wksid.missing_api");
    } else {
        static const struct {
            const char *tag;
            DWORD cb;
            int is_null;
        } modes[] = {
            { "null0", 0,  1 },
            { "buf4",  4,  0 },
            { "buf68", 68, 0 }
        };
        for (int t = 0; t <= 80; t++) {
            for (size_t mi = 0; mi < 3; mi++) {
                _Alignas(8) unsigned char buf[68];
                memset(buf, (int)FILL_BYTE, sizeof(buf));
                DWORD cb = modes[mi].cb;
                PSID pbuf = modes[mi].is_null ? NULL : (PSID)buf;
                volatile BOOL ok = FALSE;
                volatile DWORD gle = GLE_SENTINEL;
                char key[96], aux[48];
                snprintf(key, sizeof(key), "sec2.create_wksid.t%d.%s", t, modes[mi].tag);
                SW_TRY_BEGIN()
                    SetLastError(GLE_SENTINEL);
                    ok = pCreateWK(t, NULL, pbuf, &cb);
                    gle = GetLastError();
                SW_TRY_END()
                int mut = modes[mi].is_null
                          ? (cb != modes[mi].cb)
                          : buf_mutated(buf, sizeof(buf), FILL_BYTE);
                snprintf(aux, sizeof(aux), "cb=%lu", (unsigned long)cb);
                emit_bool(key, _exc, _exc_code, ok, gle, aux, mut);
                SW_TRY_DONE();
            }
        }
    }
}

/* =========================================================================
 * Section 3: ACL / Security Descriptor / AccessCheck (advapi32.dll, in-memory)
 * ========================================================================= */
static void run_sec3_acl_sd_access(void)
{
    typedef BOOL  (WINAPI *fn_InitSD)(PSECURITY_DESCRIPTOR, DWORD);
    typedef BOOL  (WINAPI *fn_IsValidSD)(PSECURITY_DESCRIPTOR);
    typedef DWORD (WINAPI *fn_GetSDLen)(PSECURITY_DESCRIPTOR);
    typedef BOOL  (WINAPI *fn_GetSDCtrl)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR_CONTROL, LPDWORD);
    typedef BOOL  (WINAPI *fn_SetSDDacl)(PSECURITY_DESCRIPTOR, BOOL, PACL, BOOL);
    typedef BOOL  (WINAPI *fn_GetSDDacl)(PSECURITY_DESCRIPTOR, LPBOOL, PACL *, LPBOOL);
    typedef BOOL  (WINAPI *fn_SetSDOwner)(PSECURITY_DESCRIPTOR, PSID, BOOL);
    typedef BOOL  (WINAPI *fn_SetSDGroup)(PSECURITY_DESCRIPTOR, PSID, BOOL);
    typedef BOOL  (WINAPI *fn_InitAcl)(PACL, DWORD, DWORD);
    typedef BOOL  (WINAPI *fn_AddAllow)(PACL, DWORD, DWORD, PSID);
    typedef BOOL  (WINAPI *fn_AddAllowEx)(PACL, DWORD, DWORD, DWORD, PSID);
    typedef BOOL  (WINAPI *fn_AddDeny)(PACL, DWORD, DWORD, PSID);
    typedef BOOL  (WINAPI *fn_GetAclInfo)(PACL, LPVOID, DWORD, ACL_INFORMATION_CLASS);
    typedef BOOL  (WINAPI *fn_GetAce)(PACL, DWORD, LPVOID *);
    typedef BOOL  (WINAPI *fn_AccessCheck)(PSECURITY_DESCRIPTOR, HANDLE, DWORD, PGENERIC_MAPPING,
                                           PPRIVILEGE_SET, LPDWORD, LPDWORD, LPBOOL);
    typedef BOOL  (WINAPI *fn_OPT)(HANDLE, DWORD, PHANDLE);
    typedef BOOL  (WINAPI *fn_DupTok)(HANDLE, SECURITY_IMPERSONATION_LEVEL, PHANDLE);
    typedef BOOL  (WINAPI *fn_StrToSid)(LPCWSTR, PSID *);

    fn_InitSD      pInitSD     = (fn_InitSD)gpa("advapi32.dll", "InitializeSecurityDescriptor");
    fn_IsValidSD   pIsValidSD  = (fn_IsValidSD)gpa("advapi32.dll", "IsValidSecurityDescriptor");
    fn_GetSDLen    pGetSDLen   = (fn_GetSDLen)gpa("advapi32.dll", "GetSecurityDescriptorLength");
    fn_GetSDCtrl   pGetSDCtrl  = (fn_GetSDCtrl)gpa("advapi32.dll", "GetSecurityDescriptorControl");
    fn_SetSDDacl   pSetSDDacl  = (fn_SetSDDacl)gpa("advapi32.dll", "SetSecurityDescriptorDacl");
    fn_GetSDDacl   pGetSDDacl  = (fn_GetSDDacl)gpa("advapi32.dll", "GetSecurityDescriptorDacl");
    fn_SetSDOwner  pSetSDOwner = (fn_SetSDOwner)gpa("advapi32.dll", "SetSecurityDescriptorOwner");
    fn_SetSDGroup  pSetSDGroup = (fn_SetSDGroup)gpa("advapi32.dll", "SetSecurityDescriptorGroup");
    fn_InitAcl     pInitAcl    = (fn_InitAcl)gpa("advapi32.dll", "InitializeAcl");
    fn_AddAllow    pAddAllow   = (fn_AddAllow)gpa("advapi32.dll", "AddAccessAllowedAce");
    fn_AddAllowEx  pAddAllowEx = (fn_AddAllowEx)gpa("advapi32.dll", "AddAccessAllowedAceEx");
    fn_AddDeny     pAddDeny    = (fn_AddDeny)gpa("advapi32.dll", "AddAccessDeniedAce");
    fn_GetAclInfo  pGetAclInfo = (fn_GetAclInfo)gpa("advapi32.dll", "GetAclInformation");
    fn_GetAce      pGetAce     = (fn_GetAce)gpa("advapi32.dll", "GetAce");
    fn_AccessCheck pAccChk     = (fn_AccessCheck)gpa("advapi32.dll", "AccessCheck");
    fn_OPT         pOPT        = (fn_OPT)gpa("advapi32.dll", "OpenProcessToken");
    fn_DupTok      pDupTok     = (fn_DupTok)gpa("advapi32.dll", "DuplicateToken");
    fn_StrToSid    pStrToSid   = (fn_StrToSid)gpa("advapi32.dll", "ConvertStringSidToSidW");

    if (!pInitSD || !pIsValidSD || !pGetSDLen || !pGetSDCtrl || !pSetSDDacl || !pGetSDDacl ||
        !pSetSDOwner || !pSetSDGroup || !pInitAcl || !pAddAllow || !pAddAllowEx || !pAddDeny ||
        !pGetAclInfo || !pGetAce || !pAccChk || !pOPT || !pDupTok || !pStrToSid) {
        emit_missing("sec3.acl_sd.missing_api");
        return;
    }

    PSID sid_ev = NULL, sid_sys = NULL, sid_adm = NULL;
    pStrToSid(L"S-1-1-0", &sid_ev);
    pStrToSid(L"S-1-5-18", &sid_sys);
    pStrToSid(L"S-1-5-32-544", &sid_adm);
    _Alignas(8) unsigned char bad_sid[12] = { 2, 1, 0,0,0,0,0,1, 0,0,0,0 };

    /* 3a. InitializeSecurityDescriptor */
    static const DWORD sd_revs[] = { 0, 1, 2, 0xFFFFu };
    for (size_t i = 0; i < sizeof(sd_revs) / sizeof(sd_revs[0]); i++) {
        SECURITY_DESCRIPTOR sd;
        memset(&sd, (int)FILL_BYTE, sizeof(sd));
        volatile BOOL ok = FALSE;
        volatile DWORD gle = GLE_SENTINEL;
        char key[96];
        snprintf(key, sizeof(key), "sec3.sd.init.rev%lu", (unsigned long)sd_revs[i]);
        SW_TRY_BEGIN()
            SetLastError(GLE_SENTINEL);
            ok = pInitSD(&sd, sd_revs[i]);
            gle = GetLastError();
        SW_TRY_END()
        emit_bool(key, _exc, _exc_code, ok, gle, "-",
                  buf_mutated((const unsigned char *)&sd, sizeof(sd), FILL_BYTE));
        SW_TRY_DONE();
    }

    /* 3b. IsValidSecurityDescriptor / GetSecurityDescriptorLength / Control / Dacl / Owner / Group */
    SECURITY_DESCRIPTOR sd_init, sd_zero, sd_rev2, sd_full;
    pInitSD(&sd_init, SECURITY_DESCRIPTOR_REVISION);
    memset(&sd_zero, 0, sizeof(sd_zero));
    memset(&sd_rev2, 0, sizeof(sd_rev2));
    sd_rev2.Revision = 2;

    _Alignas(8) unsigned char acl_buf[128];
    pInitAcl((PACL)acl_buf, sizeof(acl_buf), ACL_REVISION);
    pAddAllow((PACL)acl_buf, ACL_REVISION, 0x00000001u, sid_ev);

    pInitSD(&sd_full, SECURITY_DESCRIPTOR_REVISION);
    pSetSDOwner(&sd_full, sid_sys, FALSE);
    pSetSDGroup(&sd_full, sid_adm, FALSE);
    pSetSDDacl(&sd_full, TRUE, (PACL)acl_buf, FALSE);

    struct {
        const char *tag;
        PSECURITY_DESCRIPTOR sd;
    } sd_val_cases[] = {
        { "init",  &sd_init },
        { "full",  &sd_full },
        { "zero",  &sd_zero },
        { "rev2",  &sd_rev2 },
        { "null",  NULL }
    };
    for (size_t i = 0; i < sizeof(sd_val_cases) / sizeof(sd_val_cases[0]); i++) {
        volatile BOOL ok = FALSE;
        volatile DWORD gle = GLE_SENTINEL;
        char key[96];
        snprintf(key, sizeof(key), "sec3.sd.is_valid.%s", sd_val_cases[i].tag);
        SW_TRY_BEGIN()
            SetLastError(GLE_SENTINEL);
            ok = pIsValidSD(sd_val_cases[i].sd);
            gle = GetLastError();
        SW_TRY_END()
        emit_bool(key, _exc, _exc_code, ok, gle, "-", 0);
        SW_TRY_DONE();
    }

    for (int i = 0; i < 2; i++) {
        PSECURITY_DESCRIPTOR sd = (i == 0) ? &sd_init : &sd_full;
        volatile DWORD len = 0;
        volatile DWORD gle = GLE_SENTINEL;
        char key[96];
        snprintf(key, sizeof(key), "sec3.sd.len.%s", i == 0 ? "init" : "full");
        SW_TRY_BEGIN()
            SetLastError(GLE_SENTINEL);
            len = pGetSDLen(sd);
            gle = GetLastError();
        SW_TRY_END()
        emit_u32(key, _exc, _exc_code, len, gle, "-", 0);
        SW_TRY_DONE();
    }

    /* Control & DACL set/get state machine */
    {
        SECURITY_DESCRIPTOR sd;
        pInitSD(&sd, SECURITY_DESCRIPTOR_REVISION);

        for (int step = 0; step < 4; step++) {
            const char *tag = NULL;
            if (step == 0) {
                tag = "initial";
            } else if (step == 1) {
                tag = "null_dacl";
                pSetSDDacl(&sd, TRUE, NULL, TRUE);
            } else if (step == 2) {
                tag = "real_dacl";
                pSetSDDacl(&sd, TRUE, (PACL)acl_buf, FALSE);
            } else {
                tag = "cleared_dacl";
                pSetSDDacl(&sd, FALSE, NULL, FALSE);
            }

            SECURITY_DESCRIPTOR_CONTROL ctrl = 0xFFFFu;
            DWORD rev = RL_SENTINEL;
            volatile BOOL ok_c = FALSE;
            volatile DWORD gle_c = GLE_SENTINEL;
            char key[96], aux[96];
            snprintf(key, sizeof(key), "sec3.sd.ctrl.%s", tag);
            SW_TRY_BEGIN()
                SetLastError(GLE_SENTINEL);
                ok_c = pGetSDCtrl(&sd, &ctrl, &rev);
                gle_c = GetLastError();
            SW_TRY_END()
            snprintf(aux, sizeof(aux), "ctrl=0x%04x:rev=%lu", (unsigned)ctrl, (unsigned long)rev);
            emit_bool(key, _exc, _exc_code, ok_c, gle_c, aux, rev != RL_SENTINEL);
            SW_TRY_DONE();

            BOOL present = (BOOL)RL_SENTINEL;
            BOOL defaulted = (BOOL)RL_SENTINEL;
            PACL dacl = (PACL)(uintptr_t)RL_SENTINEL;
            volatile BOOL ok_d = FALSE;
            volatile DWORD gle_d = GLE_SENTINEL;
            snprintf(key, sizeof(key), "sec3.sd.get_dacl.%s", tag);
            SW_TRY_BEGIN()
                SetLastError(GLE_SENTINEL);
                ok_d = pGetSDDacl(&sd, &present, &dacl, &defaulted);
                gle_d = GetLastError();
            SW_TRY_END()
            const char *pres_s = (present == (BOOL)RL_SENTINEL) ? "UNCHANGED" : (present ? "1" : "0");
            const char *def_s  = (defaulted == (BOOL)RL_SENTINEL) ? "UNCHANGED" : (defaulted ? "1" : "0");
            snprintf(aux, sizeof(aux), "pres=%s:def=%s:acl=%s", pres_s, def_s, ptr_state(dacl));
            emit_bool(key, _exc, _exc_code, ok_d, gle_d, aux,
                      present != (BOOL)RL_SENTINEL);
            SW_TRY_DONE();
        }

        /* Owner & Group set edge cases */
        struct {
            const char *tag;
            int is_group;
            PSID sid;
            BOOL def;
        } og_cases[] = {
            { "owner_valid", 0, sid_sys, FALSE },
            { "owner_null",  0, NULL,    TRUE },
            { "owner_bad",   0, bad_sid, FALSE },
            { "group_valid", 1, sid_adm, FALSE },
            { "group_null",  1, NULL,    TRUE },
            { "group_bad",   1, bad_sid, FALSE }
        };
        for (size_t i = 0; i < sizeof(og_cases) / sizeof(og_cases[0]); i++) {
            volatile BOOL ok = FALSE;
            volatile DWORD gle = GLE_SENTINEL;
            char key[96];
            snprintf(key, sizeof(key), "sec3.sd.set_%s", og_cases[i].tag);
            SW_TRY_BEGIN()
                SetLastError(GLE_SENTINEL);
                ok = og_cases[i].is_group
                     ? pSetSDGroup(&sd, og_cases[i].sid, og_cases[i].def)
                     : pSetSDOwner(&sd, og_cases[i].sid, og_cases[i].def);
                gle = GetLastError();
            SW_TRY_END()
            emit_bool(key, _exc, _exc_code, ok, gle, "-", 0);
            SW_TRY_DONE();
        }
    }

    /* 3c. InitializeAcl (sizes x revisions) */
    {
        unsigned char *big_acl = (unsigned char *)malloc(65536);
        if (big_acl) {
            static const DWORD sizes[] = { 0, 4, 8, 9, 64, 0xFFFCu };
            static const DWORD revs[]  = { 1, 2, 3, 4, 5 };
            for (size_t si = 0; si < sizeof(sizes) / sizeof(sizes[0]); si++) {
                for (size_t ri = 0; ri < sizeof(revs) / sizeof(revs[0]); ri++) {
                    size_t chk = sizes[si] > 0 && sizes[si] <= 64 ? sizes[si] : 64;
                    memset(big_acl, (int)FILL_BYTE, chk);
                    volatile BOOL ok = FALSE;
                    volatile DWORD gle = GLE_SENTINEL;
                    char key[96];
                    snprintf(key, sizeof(key), "sec3.acl.init.sz%lu.rev%lu",
                             (unsigned long)sizes[si], (unsigned long)revs[ri]);
                    SW_TRY_BEGIN()
                        SetLastError(GLE_SENTINEL);
                        ok = pInitAcl((PACL)big_acl, sizes[si], revs[ri]);
                        gle = GetLastError();
                    SW_TRY_END()
                    emit_bool(key, _exc, _exc_code, ok, gle, "-",
                              buf_mutated(big_acl, chk, FILL_BYTE));
                    SW_TRY_DONE();
                }
            }
            free(big_acl);
        }
    }

    /* 3d. AddAccessAllowedAce / AddAccessAllowedAceEx / AddAccessDeniedAce */
    {
        _Alignas(8) unsigned char a64[64];
        _Alignas(8) unsigned char a8[8];
        struct {
            const char *tag;
            int fn_kind; /* 0=Allow, 1=AllowEx, 2=Deny */
            DWORD acl_sz;
            DWORD rev;
            DWORD flags;
            PSID sid;
        } ace_cases[] = {
            { "allow_ok",         0, 64, ACL_REVISION,    0, sid_ev },
            { "allow_rev0",       0, 64, 0,               0, sid_ev },
            { "allow_rev1",       0, 64, 1,               0, sid_ev },
            { "allow_rev5",       0, 64, 5,               0, sid_ev },
            { "allow_overflow",   0, 8,  ACL_REVISION,    0, sid_ev },
            { "allow_bad_sid",    0, 64, ACL_REVISION,    0, bad_sid },
            { "allowex_ok",       1, 64, ACL_REVISION,    OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, sid_ev },
            { "allowex_rev4",     1, 64, ACL_REVISION_DS, 0, sid_ev },
            { "deny_ok",          2, 64, ACL_REVISION,    0, sid_ev },
            { "deny_overflow",    2, 8,  ACL_REVISION,    0, sid_ev }
        };
        for (size_t i = 0; i < sizeof(ace_cases) / sizeof(ace_cases[0]); i++) {
            PACL pa = (ace_cases[i].acl_sz == 8) ? (PACL)a8 : (PACL)a64;
            pInitAcl(pa, ace_cases[i].acl_sz, ACL_REVISION);
            volatile BOOL ok = FALSE;
            volatile DWORD gle = GLE_SENTINEL;
            char key[96];
            snprintf(key, sizeof(key), "sec3.ace.add.%s", ace_cases[i].tag);
            SW_TRY_BEGIN()
                SetLastError(GLE_SENTINEL);
                if (ace_cases[i].fn_kind == 0)
                    ok = pAddAllow(pa, ace_cases[i].rev, GENERIC_READ, ace_cases[i].sid);
                else if (ace_cases[i].fn_kind == 1)
                    ok = pAddAllowEx(pa, ace_cases[i].rev, ace_cases[i].flags, GENERIC_READ, ace_cases[i].sid);
                else
                    ok = pAddDeny(pa, ace_cases[i].rev, GENERIC_READ, ace_cases[i].sid);
                gle = GetLastError();
            SW_TRY_END()
            emit_bool(key, _exc, _exc_code, ok, gle, "-", 0);
            SW_TRY_DONE();
        }
    }

    /* 3e. GetAclInformation (classes 1, 2, 3, 99 x {null0, buf4, buf16}) + GetAce */
    {
        _Alignas(8) unsigned char a_one[64];
        _Alignas(8) unsigned char a_empty[64];
        pInitAcl((PACL)a_one, sizeof(a_one), ACL_REVISION);
        pAddAllow((PACL)a_one, ACL_REVISION, 0x00000001u, sid_ev);
        pInitAcl((PACL)a_empty, sizeof(a_empty), ACL_REVISION);

        static const DWORD classes[] = { 1, 2, 3, 99 };
        static const struct {
            const char *tag;
            DWORD sz;
            int is_null;
        } modes[] = {
            { "null0", 0,  1 },
            { "buf4",  4,  0 },
            { "buf16", 16, 0 }
        };
        for (size_t ci = 0; ci < sizeof(classes) / sizeof(classes[0]); ci++) {
            for (size_t mi = 0; mi < 3; mi++) {
                _Alignas(8) unsigned char out[16];
                memset(out, (int)FILL_BYTE, sizeof(out));
                void *pout = modes[mi].is_null ? NULL : out;
                volatile BOOL ok = FALSE;
                volatile DWORD gle = GLE_SENTINEL;
                char key[96], aux[64];
                snprintf(key, sizeof(key), "sec3.acl.info.cls%lu.%s",
                         (unsigned long)classes[ci], modes[mi].tag);
                SW_TRY_BEGIN()
                    SetLastError(GLE_SENTINEL);
                    ok = pGetAclInfo((PACL)a_one, pout, modes[mi].sz,
                                     (ACL_INFORMATION_CLASS)classes[ci]);
                    gle = GetLastError();
                SW_TRY_END()
                int mut = modes[mi].is_null ? 0 : buf_mutated(out, sizeof(out), FILL_BYTE);
                if (!_exc && ok && classes[ci] == 1 && modes[mi].sz >= sizeof(ACL_REVISION_INFORMATION)) {
                    ACL_REVISION_INFORMATION ri;
                    memcpy(&ri, out, sizeof(ri));
                    snprintf(aux, sizeof(aux), "rev=%lu", (unsigned long)ri.AclRevision);
                } else if (!_exc && ok && classes[ci] == 2 && modes[mi].sz >= sizeof(ACL_SIZE_INFORMATION)) {
                    ACL_SIZE_INFORMATION si;
                    memcpy(&si, out, sizeof(si));
                    snprintf(aux, sizeof(aux), "cnt=%lu:used=%lu:free=%lu",
                             (unsigned long)si.AceCount,
                             (unsigned long)si.AclBytesInUse,
                             (unsigned long)si.AclBytesFree);
                } else {
                    snprintf(aux, sizeof(aux), "-");
                }
                emit_bool(key, _exc, _exc_code, ok, gle, aux, mut);
                SW_TRY_DONE();
            }
        }

        static const DWORD idxs[] = { 0, 1, 99 };
        for (int which = 0; which < 2; which++) {
            PACL pa = (which == 0) ? (PACL)a_one : (PACL)a_empty;
            const char *wtag = (which == 0) ? "one" : "empty";
            for (size_t ii = 0; ii < sizeof(idxs) / sizeof(idxs[0]); ii++) {
                LPVOID ace = (LPVOID)(uintptr_t)RL_SENTINEL;
                volatile BOOL ok = FALSE;
                volatile DWORD gle = GLE_SENTINEL;
                char key[96], aux[48];
                snprintf(key, sizeof(key), "sec3.ace.get.%s.idx%lu", wtag, (unsigned long)idxs[ii]);
                SW_TRY_BEGIN()
                    SetLastError(GLE_SENTINEL);
                    ok = pGetAce(pa, idxs[ii], &ace);
                    gle = GetLastError();
                SW_TRY_END()
                int got = (ace != NULL && ace != (LPVOID)(uintptr_t)RL_SENTINEL);
                if (!_exc && ok && got) {
                    ACE_HEADER hdr;
                    memcpy(&hdr, ace, sizeof(hdr));
                    snprintf(aux, sizeof(aux), "type=%u:sz=%u", (unsigned)hdr.AceType, (unsigned)hdr.AceSize);
                } else {
                    snprintf(aux, sizeof(aux), "ace=%s", ptr_state(ace));
                }
                emit_bool(key, _exc, _exc_code, ok, gle, aux,
                          ace != (LPVOID)(uintptr_t)RL_SENTINEL);
                SW_TRY_DONE();
            }
        }
    }

    /* 3f. AccessCheck (in-memory SDs + duplicated impersonation token) */
    {
        HANDLE h_prim = NULL, h_imp = NULL, h_ident = NULL;
        if (pOPT(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &h_prim)) {
            pDupTok(h_prim, SecurityImpersonation, &h_imp);
            pDupTok(h_prim, SecurityIdentification, &h_ident);
        }

        _Alignas(8) unsigned char acl_allow[64];
        _Alignas(8) unsigned char acl_deny[128];
        _Alignas(8) unsigned char acl_empty[64];
        pInitAcl((PACL)acl_allow, sizeof(acl_allow), ACL_REVISION);
        pAddAllow((PACL)acl_allow, ACL_REVISION, 0x00000001u, sid_ev);

        pInitAcl((PACL)acl_deny, sizeof(acl_deny), ACL_REVISION);
        pAddDeny((PACL)acl_deny, ACL_REVISION, 0x00000001u, sid_ev);
        pAddAllow((PACL)acl_deny, ACL_REVISION, 0x00000003u, sid_ev);

        pInitAcl((PACL)acl_empty, sizeof(acl_empty), ACL_REVISION);

        SECURITY_DESCRIPTOR sd_allow, sd_deny, sd_nulldacl, sd_emptydacl, sd_noown, sd_nogrp;
        pInitSD(&sd_allow, SECURITY_DESCRIPTOR_REVISION);
        pSetSDOwner(&sd_allow, sid_sys, FALSE);
        pSetSDGroup(&sd_allow, sid_sys, FALSE);
        pSetSDDacl(&sd_allow, TRUE, (PACL)acl_allow, FALSE);

        pInitSD(&sd_deny, SECURITY_DESCRIPTOR_REVISION);
        pSetSDOwner(&sd_deny, sid_sys, FALSE);
        pSetSDGroup(&sd_deny, sid_sys, FALSE);
        pSetSDDacl(&sd_deny, TRUE, (PACL)acl_deny, FALSE);

        pInitSD(&sd_nulldacl, SECURITY_DESCRIPTOR_REVISION);
        pSetSDOwner(&sd_nulldacl, sid_sys, FALSE);
        pSetSDGroup(&sd_nulldacl, sid_sys, FALSE);
        pSetSDDacl(&sd_nulldacl, TRUE, NULL, FALSE);

        pInitSD(&sd_emptydacl, SECURITY_DESCRIPTOR_REVISION);
        pSetSDOwner(&sd_emptydacl, sid_sys, FALSE);
        pSetSDGroup(&sd_emptydacl, sid_sys, FALSE);
        pSetSDDacl(&sd_emptydacl, TRUE, (PACL)acl_empty, FALSE);

        pInitSD(&sd_noown, SECURITY_DESCRIPTOR_REVISION);
        pSetSDGroup(&sd_noown, sid_sys, FALSE);
        pSetSDDacl(&sd_noown, TRUE, (PACL)acl_allow, FALSE);

        pInitSD(&sd_nogrp, SECURITY_DESCRIPTOR_REVISION);
        pSetSDOwner(&sd_nogrp, sid_sys, FALSE);
        pSetSDDacl(&sd_nogrp, TRUE, (PACL)acl_allow, FALSE);

        GENERIC_MAPPING gm = { 0x00000001u, 0x00000002u, 0x00000004u, 0x0000000Fu };

        struct {
            const char *tag;
            PSECURITY_DESCRIPTOR sd;
            HANDLE tok;
            DWORD desired;
            DWORD priv_sz;
        } ac_cases[] = {
            { "allow_read",         &sd_allow,     h_imp,         0x00000001u, 256 },
            { "allow_write_denied", &sd_allow,     h_imp,         0x00000002u, 256 },
            { "allow_generic_r",    &sd_allow,     h_imp,         GENERIC_READ, 256 },
            { "allow_max_allowed",  &sd_allow,     h_imp,         MAXIMUM_ALLOWED, 256 },
            { "allow_zero",         &sd_allow,     h_imp,         0x00000000u, 256 },
            { "deny_bit0",          &sd_deny,      h_imp,         0x00000001u, 256 },
            { "deny_bit1_ok",       &sd_deny,      h_imp,         0x00000002u, 256 },
            { "deny_both",          &sd_deny,      h_imp,         0x00000003u, 256 },
            { "nulldacl_rw",        &sd_nulldacl,  h_imp,         0x00000003u, 256 },
            { "nulldacl_gen_all",   &sd_nulldacl,  h_imp,         GENERIC_ALL, 256 },
            { "emptydacl_read",     &sd_emptydacl, h_imp,         0x00000001u, 256 },
            { "no_owner",           &sd_noown,     h_imp,         0x00000001u, 256 },
            { "no_group",           &sd_nogrp,     h_imp,         0x00000001u, 256 },
            { "primary_tok",        &sd_allow,     h_prim,        0x00000001u, 256 },
            { "ident_tok",          &sd_allow,     h_ident,       0x00000001u, 256 },
            { "priv_buf0",          &sd_allow,     h_imp,         0x00000001u, 0   },
            { "bad_tok",            &sd_allow,     SW_BAD_HANDLE, 0x00000001u, 256 }
        };

        for (size_t i = 0; i < sizeof(ac_cases) / sizeof(ac_cases[0]); i++) {
            _Alignas(8) unsigned char pbuf[256];
            memset(pbuf, (int)FILL_BYTE, sizeof(pbuf));
            DWORD psz = ac_cases[i].priv_sz;
            DWORD granted = RL_SENTINEL;
            BOOL status = (BOOL)RL_SENTINEL;
            volatile BOOL ok = FALSE;
            volatile DWORD gle = GLE_SENTINEL;
            char key[96], aux[96], gr_s[24], st_s[24];
            snprintf(key, sizeof(key), "sec3.access_check.%s", ac_cases[i].tag);
            SW_TRY_BEGIN()
                SetLastError(GLE_SENTINEL);
                ok = pAccChk(ac_cases[i].sd, ac_cases[i].tok, ac_cases[i].desired,
                             &gm, (PPRIVILEGE_SET)pbuf, &psz, &granted, &status);
                gle = GetLastError();
            SW_TRY_END()
            if (granted == RL_SENTINEL) snprintf(gr_s, sizeof(gr_s), "UNCHANGED");
            else snprintf(gr_s, sizeof(gr_s), "0x%08lx", (unsigned long)granted);
            if (status == (BOOL)RL_SENTINEL) snprintf(st_s, sizeof(st_s), "UNCHANGED");
            else snprintf(st_s, sizeof(st_s), "%d", status ? 1 : 0);
            snprintf(aux, sizeof(aux), "access=%s:granted=%s", st_s, gr_s);
            emit_bool(key, _exc, _exc_code, ok, gle, aux,
                      (granted != RL_SENTINEL) || (status != (BOOL)RL_SENTINEL));
            SW_TRY_DONE();
        }

        if (h_ident) CloseHandle(h_ident);
        if (h_imp)   CloseHandle(h_imp);
        if (h_prim)  CloseHandle(h_prim);
    }

    if (sid_ev)  LocalFree(sid_ev);
    if (sid_sys) LocalFree(sid_sys);
    if (sid_adm) LocalFree(sid_adm);
}

/* =========================================================================
 * Section 4: NetAPI (netapi32.dll, strictly local read-only level validation)
 * ========================================================================= */
static void run_sec4_netapi(void)
{
    typedef NET_API_STATUS (WINAPI *fn_BufAlloc)(DWORD, LPVOID *);
    typedef NET_API_STATUS (WINAPI *fn_BufSize)(LPVOID, LPDWORD);
    typedef NET_API_STATUS (WINAPI *fn_BufFree)(LPVOID);
    typedef NET_API_STATUS (WINAPI *fn_SrvGet)(LPCWSTR, DWORD, LPBYTE *);
    typedef NET_API_STATUS (WINAPI *fn_WkstaGet)(LPCWSTR, DWORD, LPBYTE *);
    typedef NET_API_STATUS (WINAPI *fn_UserEnum)(LPCWSTR, DWORD, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, LPDWORD);
    typedef NET_API_STATUS (WINAPI *fn_GrpEnum)(LPCWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, PDWORD_PTR);
    typedef NET_API_STATUS (WINAPI *fn_ShrEnum)(LPCWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, LPDWORD);

    fn_BufAlloc pAlloc = (fn_BufAlloc)gpa("netapi32.dll", "NetApiBufferAllocate");
    fn_BufSize  pSize  = (fn_BufSize)gpa("netapi32.dll", "NetApiBufferSize");
    fn_BufFree  pFree  = (fn_BufFree)gpa("netapi32.dll", "NetApiBufferFree");
    fn_SrvGet   pSrv   = (fn_SrvGet)gpa("netapi32.dll", "NetServerGetInfo");
    fn_WkstaGet pWksta = (fn_WkstaGet)gpa("netapi32.dll", "NetWkstaGetInfo");
    fn_UserEnum pUser  = (fn_UserEnum)gpa("netapi32.dll", "NetUserEnum");
    fn_GrpEnum  pGrp   = (fn_GrpEnum)gpa("netapi32.dll", "NetLocalGroupEnum");
    fn_ShrEnum  pShr   = (fn_ShrEnum)gpa("netapi32.dll", "NetShareEnum");

    if (!pAlloc || !pSize || !pFree) {
        emit_missing("sec4.netbuf.missing_api");
    } else {
        static const DWORD req_sz[] = { 0, 1, 64, 4096 };
        for (size_t i = 0; i < sizeof(req_sz) / sizeof(req_sz[0]); i++) {
            LPVOID buf = (LPVOID)(uintptr_t)RL_SENTINEL;
            volatile NET_API_STATUS st_a = 0;
            char key[96], aux[64];
            snprintf(key, sizeof(key), "sec4.netbuf.alloc.sz%lu", (unsigned long)req_sz[i]);
            SW_TRY_BEGIN()
                st_a = pAlloc(req_sz[i], &buf);
            SW_TRY_END()
            int valid = (buf != NULL && buf != (LPVOID)(uintptr_t)RL_SENTINEL);
            snprintf(aux, sizeof(aux), "buf=%s", ptr_state(buf));
            emit_st(key, _exc, _exc_code, (uint32_t)st_a, aux,
                    buf != (LPVOID)(uintptr_t)RL_SENTINEL);

            if (!_exc && st_a == 0 && valid) {
                DWORD sz = RL_SENTINEL;
                volatile NET_API_STATUS st_s = 0;
                snprintf(key, sizeof(key), "sec4.netbuf.size.sz%lu", (unsigned long)req_sz[i]);
                SW_TRY_BEGIN()
                    st_s = pSize(buf, &sz);
                SW_TRY_END()
                /* Heap allocator may round up; check deterministic ge_req bucket only. */
                int ge_req = (sz != RL_SENTINEL && sz >= req_sz[i]);
                snprintf(aux, sizeof(aux), "ge_req=%d", ge_req);
                emit_st(key, _exc, _exc_code, (uint32_t)st_s, aux, sz != RL_SENTINEL);
                SW_TRY_DONE();

                volatile NET_API_STATUS st_f = 0;
                snprintf(key, sizeof(key), "sec4.netbuf.free.sz%lu", (unsigned long)req_sz[i]);
                SW_TRY_BEGIN()
                    st_f = pFree(buf);
                SW_TRY_END()
                emit_st(key, _exc, _exc_code, (uint32_t)st_f, "-", 0);
                SW_TRY_DONE();
            }
            SW_TRY_DONE();
        }

        /* Null edge cases */
        {
            volatile NET_API_STATUS st = 0;
            SW_TRY_BEGIN()
                st = pAlloc(64, NULL);
            SW_TRY_END()
            emit_st("sec4.netbuf.alloc.out_null", _exc, _exc_code, (uint32_t)st, "-", 0);
            SW_TRY_DONE();
        }
        {
            DWORD sz = RL_SENTINEL;
            volatile NET_API_STATUS st = 0;
            SW_TRY_BEGIN()
                st = pSize(NULL, &sz);
            SW_TRY_END()
            emit_st("sec4.netbuf.size.buf_null", _exc, _exc_code, (uint32_t)st, "-", sz != RL_SENTINEL);
            SW_TRY_DONE();
        }
        {
            volatile NET_API_STATUS st = 0;
            SW_TRY_BEGIN()
                st = pFree(NULL);
            SW_TRY_END()
            emit_st("sec4.netbuf.free.buf_null", _exc, _exc_code, (uint32_t)st, "-", 0);
            SW_TRY_DONE();
        }
    }

    if (!pSrv || !pFree) {
        emit_missing("sec4.netsrv.missing_api");
    } else {
        static const DWORD srv_lvls[] = { 0, 100, 101, 102, 103, 402, 403, 502, 503, 599, 999 };
        for (size_t i = 0; i < sizeof(srv_lvls) / sizeof(srv_lvls[0]); i++) {
            LPBYTE buf = (LPBYTE)(uintptr_t)RL_SENTINEL;
            volatile NET_API_STATUS st = 0;
            char key[96], aux[48];
            snprintf(key, sizeof(key), "sec4.netsrv.lvl%lu", (unsigned long)srv_lvls[i]);
            SW_TRY_BEGIN()
                st = pSrv(NULL, srv_lvls[i], &buf);
            SW_TRY_END()
            int valid = (buf != NULL && buf != (LPBYTE)(uintptr_t)RL_SENTINEL);
            snprintf(aux, sizeof(aux), "nonnull=%d:buf=%s", valid ? 1 : 0, ptr_state(buf));
            emit_st(key, _exc, _exc_code, (uint32_t)st, aux,
                    buf != (LPBYTE)(uintptr_t)RL_SENTINEL);
            if (!_exc && st == 0 && valid) pFree(buf);
            SW_TRY_DONE();
        }
    }

    if (!pWksta || !pFree) {
        emit_missing("sec4.netwksta.missing_api");
    } else {
        static const DWORD wk_lvls[] = { 0, 100, 101, 102, 502, 999 };
        for (size_t i = 0; i < sizeof(wk_lvls) / sizeof(wk_lvls[0]); i++) {
            LPBYTE buf = (LPBYTE)(uintptr_t)RL_SENTINEL;
            volatile NET_API_STATUS st = 0;
            char key[96], aux[48];
            snprintf(key, sizeof(key), "sec4.netwksta.lvl%lu", (unsigned long)wk_lvls[i]);
            SW_TRY_BEGIN()
                st = pWksta(NULL, wk_lvls[i], &buf);
            SW_TRY_END()
            int valid = (buf != NULL && buf != (LPBYTE)(uintptr_t)RL_SENTINEL);
            snprintf(aux, sizeof(aux), "nonnull=%d:buf=%s", valid ? 1 : 0, ptr_state(buf));
            emit_st(key, _exc, _exc_code, (uint32_t)st, aux,
                    buf != (LPBYTE)(uintptr_t)RL_SENTINEL);
            if (!_exc && st == 0 && valid) pFree(buf);
            SW_TRY_DONE();
        }
    }

    static const DWORD enum_lvls[] = { 0, 1, 2, 3, 10, 11, 20, 502, 999 };
    if (!pUser || !pFree) {
        emit_missing("sec4.netuser.missing_api");
    } else {
        for (size_t i = 0; i < sizeof(enum_lvls) / sizeof(enum_lvls[0]); i++) {
            LPBYTE buf = (LPBYTE)(uintptr_t)RL_SENTINEL;
            DWORD rd = RL_SENTINEL, tot = RL_SENTINEL;
            volatile NET_API_STATUS st = 0;
            char key[96], aux[64], rds[24];
            snprintf(key, sizeof(key), "sec4.netuser.lvl%lu", (unsigned long)enum_lvls[i]);
            SW_TRY_BEGIN()
                st = pUser(NULL, enum_lvls[i], 0, &buf, 0xFFFFFFFFu, &rd, &tot, NULL);
            SW_TRY_END()
            int valid = (buf != NULL && buf != (LPBYTE)(uintptr_t)RL_SENTINEL);
            fmt_len(rds, sizeof(rds), rd, 1); /* bucket as 0/>0/UNCHANGED only */
            snprintf(aux, sizeof(aux), "nonnull=%d:entries=%s", valid ? 1 : 0, rds);
            emit_st(key, _exc, _exc_code, (uint32_t)st, aux,
                    buf != (LPBYTE)(uintptr_t)RL_SENTINEL);
            if (!_exc && (st == 0 || st == 234) && valid) pFree(buf);
            SW_TRY_DONE();
        }
    }

    if (!pGrp || !pFree) {
        emit_missing("sec4.netgrp.missing_api");
    } else {
        for (size_t i = 0; i < sizeof(enum_lvls) / sizeof(enum_lvls[0]); i++) {
            LPBYTE buf = (LPBYTE)(uintptr_t)RL_SENTINEL;
            DWORD rd = RL_SENTINEL, tot = RL_SENTINEL;
            volatile NET_API_STATUS st = 0;
            char key[96], aux[64], rds[24];
            snprintf(key, sizeof(key), "sec4.netgrp.lvl%lu", (unsigned long)enum_lvls[i]);
            SW_TRY_BEGIN()
                st = pGrp(NULL, enum_lvls[i], &buf, 0xFFFFFFFFu, &rd, &tot, NULL);
            SW_TRY_END()
            int valid = (buf != NULL && buf != (LPBYTE)(uintptr_t)RL_SENTINEL);
            fmt_len(rds, sizeof(rds), rd, 1);
            snprintf(aux, sizeof(aux), "nonnull=%d:entries=%s", valid ? 1 : 0, rds);
            emit_st(key, _exc, _exc_code, (uint32_t)st, aux,
                    buf != (LPBYTE)(uintptr_t)RL_SENTINEL);
            if (!_exc && (st == 0 || st == 234) && valid) pFree(buf);
            SW_TRY_DONE();
        }
    }

    if (!pShr || !pFree) {
        emit_missing("sec4.netshr.missing_api");
    } else {
        for (size_t i = 0; i < sizeof(enum_lvls) / sizeof(enum_lvls[0]); i++) {
            LPBYTE buf = (LPBYTE)(uintptr_t)RL_SENTINEL;
            DWORD rd = RL_SENTINEL, tot = RL_SENTINEL;
            volatile NET_API_STATUS st = 0;
            char key[96], aux[64], rds[24];
            snprintf(key, sizeof(key), "sec4.netshr.lvl%lu", (unsigned long)enum_lvls[i]);
            SW_TRY_BEGIN()
                st = pShr(NULL, enum_lvls[i], &buf, 0xFFFFFFFFu, &rd, &tot, NULL);
            SW_TRY_END()
            int valid = (buf != NULL && buf != (LPBYTE)(uintptr_t)RL_SENTINEL);
            fmt_len(rds, sizeof(rds), rd, 1);
            snprintf(aux, sizeof(aux), "nonnull=%d:entries=%s", valid ? 1 : 0, rds);
            emit_st(key, _exc, _exc_code, (uint32_t)st, aux,
                    buf != (LPBYTE)(uintptr_t)RL_SENTINEL);
            if (!_exc && (st == 0 || st == 234) && valid) pFree(buf);
            SW_TRY_DONE();
        }
    }
}

/* =========================================================================
 * Section 5: NCrypt (ncrypt.dll, read-only MS KSP)
 * ========================================================================= */
static void run_sec5_ncrypt(void)
{
    typedef SECURITY_STATUS (WINAPI *fn_OpenProv)(SW_NCRYPT_HANDLE *, LPCWSTR, DWORD);
    typedef SECURITY_STATUS (WINAPI *fn_GetProp)(SW_NCRYPT_HANDLE, LPCWSTR, PBYTE, DWORD, DWORD *, DWORD);
    typedef SECURITY_STATUS (WINAPI *fn_SetProp)(SW_NCRYPT_HANDLE, LPCWSTR, PBYTE, DWORD, DWORD);
    typedef SECURITY_STATUS (WINAPI *fn_FreeObj)(SW_NCRYPT_HANDLE);

    fn_OpenProv pOpen = (fn_OpenProv)gpa("ncrypt.dll", "NCryptOpenStorageProvider");
    fn_GetProp  pGet  = (fn_GetProp)gpa("ncrypt.dll", "NCryptGetProperty");
    fn_SetProp  pSet  = (fn_SetProp)gpa("ncrypt.dll", "NCryptSetProperty");
    fn_FreeObj  pFree = (fn_FreeObj)gpa("ncrypt.dll", "NCryptFreeObject");

    if (!pOpen || !pGet || !pSet || !pFree) {
        emit_missing("sec5.ncrypt.missing_api");
        return;
    }

#define SW_KSP_MS L"Microsoft Software Key Storage Provider"
    static const struct {
        const char  *tag;
        const WCHAR *name;
        DWORD flags;
        int out_null;
    } open_cases[] = {
        { "ms_ksp",      SW_KSP_MS,                  0,           0 },
        { "ms_ksp_badf", SW_KSP_MS,                  0xFFFFFFFFu, 0 },
        { "bogus",       L"TitaniaBogusKspProvider", 0,           0 },
        { "empty",       L"",                        0,           0 },
        { "name_null",   NULL,                       0,           0 },
        { "out_null",    SW_KSP_MS,                  0,           1 }
    };

    SW_NCRYPT_HANDLE h_prov = 0;
    for (size_t i = 0; i < sizeof(open_cases) / sizeof(open_cases[0]); i++) {
        SW_NCRYPT_HANDLE h = (SW_NCRYPT_HANDLE)RL_SENTINEL;
        SW_NCRYPT_HANDLE *ph = open_cases[i].out_null ? NULL : &h;
        volatile SECURITY_STATUS st = 0;
        char key[96], aux[48];
        snprintf(key, sizeof(key), "sec5.ncrypt.open.%s", open_cases[i].tag);
        SW_TRY_BEGIN()
            st = pOpen(ph, open_cases[i].name, open_cases[i].flags);
        SW_TRY_END()
        int valid = (!open_cases[i].out_null && h != 0 && h != (SW_NCRYPT_HANDLE)RL_SENTINEL);
        snprintf(aux, sizeof(aux), "handle=%s",
                 open_cases[i].out_null ? "-" : (h == 0 ? "NULL" : (h == (SW_NCRYPT_HANDLE)RL_SENTINEL ? "UNCHANGED" : "VALID")));
        emit_st(key, _exc, _exc_code, (uint32_t)st, aux,
                !open_cases[i].out_null && h != (SW_NCRYPT_HANDLE)RL_SENTINEL);
        if (!_exc && st == 0 && valid) {
            if (i == 0) h_prov = h;
            else pFree(h);
        }
        SW_TRY_DONE();
    }

    static const struct {
        const char  *tag;
        const WCHAR *prop;
    } props[] = {
        { "Name",               L"Name" },
        { "UniqueName",         L"Unique Name" },
        { "AlgorithmName",      L"Algorithm Name" },
        { "Length",             L"Length" },
        { "Lengths",            L"Lengths" },
        { "BlockLength",        L"Block Length" },
        { "ChainingMode",       L"Chaining Mode" },
        { "UIPolicy",           L"UI Policy" },
        { "ExportPolicy",       L"Export Policy" },
        { "HWNDHandle",         L"HWND Handle" },
        { "UseContext",         L"Use Context" },
        { "ImplType",           L"Impl Type" },
        { "KeyUsage",           L"Key Usage" },
        { "KeyType",            L"Key Type" },
        { "Version",            L"Version" },
        { "SecDescrSupport",    L"Security Descr Support" },
        { "SecDescr",           L"Security Descr" },
        { "EnabledUseCount",    L"Enabled Use Count" },
        { "UseCount",           L"Use Count" },
        { "Modified",           L"Modified" },
        { "MaxNameLength",      L"Max Name Length" },
        { "AlgorithmGroup",     L"Algorithm Group" },
        { "ProviderHandle",     L"Provider Handle" },
        { "SmartCardPin",       L"SmartCardPin" },
        { "SmartCardReader",    L"SmartCardReader" },
        { "SmartCardGuid",      L"SmartCardGuid" },
        { "PcpPlatformType",    L"PCP_PLATFORM_TYPE" },
        { "BogusProp",          L"TitaniaBogusProp" }
    };

    static const struct {
        const char *tag;
        DWORD cb;
        int is_null;
    } modes[] = {
        { "null0", 0,  1 },
        { "buf4",  4,  0 },
        { "buf64", 64, 0 }
    };

    for (size_t pi = 0; pi < sizeof(props) / sizeof(props[0]); pi++) {
        for (int hi = 0; hi < 2; hi++) {
            SW_NCRYPT_HANDLE huse = (hi == 0) ? h_prov : SW_BAD_UH;
            const char *htag = (hi == 0) ? "prov" : "bad";
            for (size_t mi = 0; mi < 3; mi++) {
                _Alignas(8) unsigned char buf[64];
                memset(buf, (int)FILL_BYTE, sizeof(buf));
                DWORD res = RL_SENTINEL;
                PBYTE pbuf = modes[mi].is_null ? NULL : buf;
                volatile SECURITY_STATUS st = 0;
                char key[96], aux[48], rls[24];
                snprintf(key, sizeof(key), "sec5.ncrypt.get.%s.%s.%s",
                         props[pi].tag, htag, modes[mi].tag);
                SW_TRY_BEGIN()
                    st = pGet(huse, props[pi].prop, pbuf, modes[mi].cb, &res, 0);
                SW_TRY_END()
                int mut = modes[mi].is_null ? 0 : buf_mutated(buf, sizeof(buf), FILL_BYTE);
                fmt_len(rls, sizeof(rls), res, res > 256u && res != RL_SENTINEL);
                snprintf(aux, sizeof(aux), "res=%s", rls);
                emit_st(key, _exc, _exc_code, (uint32_t)st, aux, mut);
                SW_TRY_DONE();
            }
        }
    }

    /* Extra NCryptGetProperty NULL argument checks */
    {
        DWORD res = RL_SENTINEL;
        volatile SECURITY_STATUS st = 0;
        SW_TRY_BEGIN()
            st = pGet(h_prov, NULL, NULL, 0, &res, 0);
        SW_TRY_END()
        char rls[24], aux[48];
        fmt_len(rls, sizeof(rls), res, 0);
        snprintf(aux, sizeof(aux), "res=%s", rls);
        emit_st("sec5.ncrypt.get.prop_null", _exc, _exc_code, (uint32_t)st, aux, res != RL_SENTINEL);
        SW_TRY_DONE();
    }
    {
        _Alignas(8) unsigned char buf[64];
        memset(buf, (int)FILL_BYTE, sizeof(buf));
        volatile SECURITY_STATUS st = 0;
        SW_TRY_BEGIN()
            st = pGet(h_prov, L"Impl Type", buf, sizeof(buf), NULL, 0);
        SW_TRY_END()
        emit_st("sec5.ncrypt.get.pcb_null", _exc, _exc_code, (uint32_t)st, "-",
                buf_mutated(buf, sizeof(buf), FILL_BYTE));
        SW_TRY_DONE();
    }

    /* NCryptSetProperty: strictly non-mutating / failing probes */
    {
        DWORD dummy = 0;
        struct {
            const char *tag;
            SW_NCRYPT_HANDLE h;
            const WCHAR *prop;
            PBYTE pb;
            DWORD cb;
        } set_cases[] = {
            { "bad_handle",  SW_BAD_UH, L"Name",             (PBYTE)&dummy, 4 },
            { "null_handle", 0,         L"Name",             (PBYTE)&dummy, 4 },
            { "null_prop",   h_prov,    NULL,                (PBYTE)&dummy, 4 },
            { "bogus_prop",  h_prov,    L"TitaniaBogusProp", (PBYTE)&dummy, 4 },
            { "ro_impl",     h_prov,    L"Impl Type",        (PBYTE)&dummy, 4 },
            { "ro_name",     h_prov,    L"Name",             (PBYTE)&dummy, 4 },
            { "ro_version",  h_prov,    L"Version",          (PBYTE)&dummy, 4 }
        };
        for (size_t i = 0; i < sizeof(set_cases) / sizeof(set_cases[0]); i++) {
            volatile SECURITY_STATUS st = 0;
            char key[96];
            snprintf(key, sizeof(key), "sec5.ncrypt.set.%s", set_cases[i].tag);
            SW_TRY_BEGIN()
                st = pSet(set_cases[i].h, set_cases[i].prop, set_cases[i].pb, set_cases[i].cb, 0);
            SW_TRY_END()
            emit_st(key, _exc, _exc_code, (uint32_t)st, "-", 0);
            SW_TRY_DONE();
        }
    }

    if (h_prov) pFree(h_prov);
}

/* =========================================================================
 * Section 6: Legacy CryptoAPI (advapi32.dll, CRYPT_VERIFYCONTEXT only)
 * ========================================================================= */
static void run_sec6_capi(void)
{
    typedef BOOL (WINAPI *fn_AcqCtx)(SW_HCRYPTPROV *, LPCWSTR, LPCWSTR, DWORD, DWORD);
    typedef BOOL (WINAPI *fn_RelCtx)(SW_HCRYPTPROV, DWORD);
    typedef BOOL (WINAPI *fn_GetProvP)(SW_HCRYPTPROV, DWORD, BYTE *, DWORD *, DWORD);
    typedef BOOL (WINAPI *fn_CreateH)(SW_HCRYPTPROV, unsigned int, ULONG_PTR, DWORD, SW_HCRYPTHASH *);
    typedef BOOL (WINAPI *fn_GetHashP)(SW_HCRYPTHASH, DWORD, BYTE *, DWORD *, DWORD);
    typedef BOOL (WINAPI *fn_DestroyH)(SW_HCRYPTHASH);

    fn_AcqCtx   pAcq = (fn_AcqCtx)gpa("advapi32.dll", "CryptAcquireContextW");
    fn_RelCtx   pRel = (fn_RelCtx)gpa("advapi32.dll", "CryptReleaseContext");
    fn_GetProvP pGPP = (fn_GetProvP)gpa("advapi32.dll", "CryptGetProvParam");
    fn_CreateH  pCH  = (fn_CreateH)gpa("advapi32.dll", "CryptCreateHash");
    fn_GetHashP pGHP = (fn_GetHashP)gpa("advapi32.dll", "CryptGetHashParam");
    fn_DestroyH pDH  = (fn_DestroyH)gpa("advapi32.dll", "CryptDestroyHash");

    if (!pAcq || !pRel || !pGPP || !pCH || !pGHP || !pDH) {
        emit_missing("sec6.capi.missing_api");
        return;
    }

    static const struct {
        const char  *tag;
        const WCHAR *prov_name;
        DWORD prov_type;
        int out_null;
    } acq_cases[] = {
        { "rsa_full_1",  NULL,                 1,   0 },
        { "rsa_sig_2",   NULL,                 2,   0 },
        { "dss_3",       NULL,                 3,   0 },
        { "dss_dh_13",   NULL,                 13,  0 },
        { "rsa_aes_24",  NULL,                 24,  0 },
        { "inv_0",       NULL,                 0,   0 },
        { "inv_99",      NULL,                 99,  0 },
        { "inv_999",     NULL,                 999, 0 },
        { "bogus_name",  L"TitaniaBogusCSP",   24,  0 },
        { "out_null",    NULL,                 24,  1 }
    };

    SW_HCRYPTPROV h_aes = 0;
    for (size_t i = 0; i < sizeof(acq_cases) / sizeof(acq_cases[0]); i++) {
        SW_HCRYPTPROV h = (SW_HCRYPTPROV)RL_SENTINEL;
        SW_HCRYPTPROV *ph = acq_cases[i].out_null ? NULL : &h;
        volatile BOOL ok = FALSE;
        volatile DWORD gle = GLE_SENTINEL;
        char key[96], aux[48];
        snprintf(key, sizeof(key), "sec6.capi.acq.%s", acq_cases[i].tag);
        SW_TRY_BEGIN()
            SetLastError(GLE_SENTINEL);
            ok = pAcq(ph, NULL, acq_cases[i].prov_name, acq_cases[i].prov_type, SW_CRYPT_VERIFYCONTEXT);
            gle = GetLastError();
        SW_TRY_END()
        int valid = (!acq_cases[i].out_null && h != 0 && h != (SW_HCRYPTPROV)RL_SENTINEL);
        snprintf(aux, sizeof(aux), "prov=%s",
                 acq_cases[i].out_null ? "-" : (h == 0 ? "NULL" : (h == (SW_HCRYPTPROV)RL_SENTINEL ? "UNCHANGED" : "VALID")));
        emit_bool(key, _exc, _exc_code, ok, gle, aux,
                  !acq_cases[i].out_null && h != (SW_HCRYPTPROV)RL_SENTINEL);
        if (!_exc && ok && valid) {
            if (acq_cases[i].prov_type == 24 && !acq_cases[i].prov_name && !h_aes) h_aes = h;
            else pRel(h, 0);
        }
        SW_TRY_DONE();
    }

    static const struct {
        const char *tag;
        DWORD cb;
        int is_null;
    } modes[] = {
        { "null0", 0,  1 },
        { "buf4",  4,  0 },
        { "buf64", 64, 0 }
    };

    /* CryptGetProvParam (PP_* 1..50 x {prov_aes, bad} x {null0, buf4, buf64}) */
    for (DWORD pp = 1; pp <= 50; pp++) {
        for (int hi = 0; hi < 2; hi++) {
            /* Skip PP_ENUMCONTAINERS (2) on live provider: host container count is non-deterministic. */
            if (hi == 0 && pp == 2) continue;
            SW_HCRYPTPROV huse = (hi == 0) ? h_aes : SW_BAD_UH;
            const char *htag = (hi == 0) ? "aes" : "bad";
            /* Reset stateful enum cursor on enum params so modes don't drift. */
            DWORD flags = (pp == 1 || pp == 22 || pp == 25 || pp == 26) ? SW_CRYPT_FIRST : 0;
            int var_sz = (pp == 1 || pp == 2 || pp == 6 || pp == 8 || pp == 22 || pp == 36);
            for (size_t mi = 0; mi < 3; mi++) {
                _Alignas(8) unsigned char buf[64];
                memset(buf, (int)FILL_BYTE, sizeof(buf));
                DWORD len = modes[mi].cb;
                BYTE *pbuf = modes[mi].is_null ? NULL : buf;
                volatile BOOL ok = FALSE;
                volatile DWORD gle = GLE_SENTINEL;
                char key[96], aux[48], lstr[24];
                snprintf(key, sizeof(key), "sec6.capi.gpp.pp%lu.%s.%s",
                         (unsigned long)pp, htag, modes[mi].tag);
                SW_TRY_BEGIN()
                    SetLastError(GLE_SENTINEL);
                    ok = pGPP(huse, pp, pbuf, &len, flags);
                    gle = GetLastError();
                SW_TRY_END()
                int mut = modes[mi].is_null
                          ? (len != modes[mi].cb)
                          : buf_mutated(buf, sizeof(buf), FILL_BYTE);
                fmt_len(lstr, sizeof(lstr), len, var_sz);
                snprintf(aux, sizeof(aux), "len=%s", lstr);
                emit_bool(key, _exc, _exc_code, ok, gle, aux, mut);
                SW_TRY_DONE();
            }
        }
    }

    /* CryptCreateHash */
    static const struct {
        const char  *tag;
        unsigned int alg;
    } hash_algs[] = {
        { "md5",      0x00008003u },
        { "sha1",     0x00008004u },
        { "sha256",   0x0000800Cu },
        { "sha384",   0x0000800Du },
        { "sha512",   0x0000800Eu },
        { "inv_0",    0x00000000u },
        { "inv_bogus",0x12345678u },
        { "inv_aes",  0x0000660Eu }
    };
    for (size_t i = 0; i < sizeof(hash_algs) / sizeof(hash_algs[0]); i++) {
        SW_HCRYPTHASH hh = (SW_HCRYPTHASH)RL_SENTINEL;
        volatile BOOL ok = FALSE;
        volatile DWORD gle = GLE_SENTINEL;
        char key[96], aux[48];
        snprintf(key, sizeof(key), "sec6.capi.chash.%s", hash_algs[i].tag);
        SW_TRY_BEGIN()
            SetLastError(GLE_SENTINEL);
            ok = pCH(h_aes, hash_algs[i].alg, 0, 0, &hh);
            gle = GetLastError();
        SW_TRY_END()
        int valid = (hh != 0 && hh != (SW_HCRYPTHASH)RL_SENTINEL);
        snprintf(aux, sizeof(aux), "hash=%s",
                 hh == 0 ? "NULL" : (hh == (SW_HCRYPTHASH)RL_SENTINEL ? "UNCHANGED" : "VALID"));
        emit_bool(key, _exc, _exc_code, ok, gle, aux, hh != (SW_HCRYPTHASH)RL_SENTINEL);
        if (!_exc && ok && valid) pDH(hh);
        SW_TRY_DONE();
    }

    /* CryptGetHashParam (HP_* 1..10 x {hash, bad} x {null0, buf4, buf64}) */
    for (DWORD hp = 1; hp <= 10; hp++) {
        for (int hi = 0; hi < 2; hi++) {
            for (size_t mi = 0; mi < 3; mi++) {
                SW_HCRYPTHASH hh = 0;
                if (hi == 0 && h_aes) {
                    /* Fresh SHA-256 hash per probe prevents HP_HASHVAL finalization drift. */
                    pCH(h_aes, 0x0000800Cu, 0, 0, &hh);
                }
                SW_HCRYPTHASH huse = (hi == 0) ? hh : SW_BAD_UH;
                const char *htag = (hi == 0) ? "sha256" : "bad";
                _Alignas(8) unsigned char buf[64];
                memset(buf, (int)FILL_BYTE, sizeof(buf));
                DWORD len = modes[mi].cb;
                BYTE *pbuf = modes[mi].is_null ? NULL : buf;
                volatile BOOL ok = FALSE;
                volatile DWORD gle = GLE_SENTINEL;
                char key[96], aux[48], lstr[24];
                snprintf(key, sizeof(key), "sec6.capi.ghp.hp%lu.%s.%s",
                         (unsigned long)hp, htag, modes[mi].tag);
                SW_TRY_BEGIN()
                    SetLastError(GLE_SENTINEL);
                    ok = pGHP(huse, hp, pbuf, &len, 0);
                    gle = GetLastError();
                SW_TRY_END()
                int mut = modes[mi].is_null
                          ? (len != modes[mi].cb)
                          : buf_mutated(buf, sizeof(buf), FILL_BYTE);
                fmt_len(lstr, sizeof(lstr), len, 0);
                snprintf(aux, sizeof(aux), "len=%s", lstr);
                emit_bool(key, _exc, _exc_code, ok, gle, aux, mut);
                if (hh) pDH(hh);
                SW_TRY_DONE();
            }
        }
    }

    if (h_aes) pRel(h_aes, 0);
}

/* =========================================================================
 * Section 7: SSPI / Security Packages (secur32.dll, zero network I/O)
 * ========================================================================= */
static void run_sec7_sspi(void)
{
    typedef SECURITY_STATUS (WINAPI *fn_QryPkg)(const WCHAR *, SW_SEC_PKG_INFO_W **);
    typedef SECURITY_STATUS (WINAPI *fn_FreeBuf)(void *);
    typedef SECURITY_STATUS (WINAPI *fn_QryCtx)(SW_SEC_HANDLE *, ULONG, void *);

    fn_QryPkg  pQryPkg  = (fn_QryPkg)gpa("secur32.dll", "QuerySecurityPackageInfoW");
    fn_FreeBuf pFreeBuf = (fn_FreeBuf)gpa("secur32.dll", "FreeContextBuffer");
    fn_QryCtx  pQryCtx  = (fn_QryCtx)gpa("secur32.dll", "QueryContextAttributesW");

    if (!pQryPkg || !pFreeBuf) {
        emit_missing("sec7.sspi.pkg.missing_api");
    } else {
        static const struct {
            const char  *tag;
            const WCHAR *name;
            int out_null;
        } pkgs[] = {
            { "Schannel",  L"Schannel",  0 },
            { "Negotiate", L"Negotiate", 0 },
            { "NTLM",      L"NTLM",      0 },
            { "Kerberos",  L"Kerberos",  0 },
            { "WDigest",   L"WDigest",   0 },
            { "CredSSP",   L"CredSSP",   0 },
            { "TSSSP",     L"TSSSP",     0 },
            { "Unified",   L"Microsoft Unified Security Protocol Provider", 0 },
            { "BogusPkg",  L"TitaniaBogusPkg", 0 },
            { "Empty",     L"",          0 },
            { "NullName",  NULL,         0 },
            { "OutNull",   L"NTLM",      1 }
        };

        for (size_t i = 0; i < sizeof(pkgs) / sizeof(pkgs[0]); i++) {
            SW_SEC_PKG_INFO_W *info = (SW_SEC_PKG_INFO_W *)(uintptr_t)RL_SENTINEL;
            SW_SEC_PKG_INFO_W **pinfo = pkgs[i].out_null ? NULL : &info;
            volatile SECURITY_STATUS st = 0;
            char key[96], aux[96];
            snprintf(key, sizeof(key), "sec7.sspi.pkg.%s", pkgs[i].tag);
            SW_TRY_BEGIN()
                st = pQryPkg(pkgs[i].name, pinfo);
            SW_TRY_END()
            int valid = (!pkgs[i].out_null && info != NULL &&
                         info != (SW_SEC_PKG_INFO_W *)(uintptr_t)RL_SENTINEL);
            if (!_exc && st == 0 && valid) {
                snprintf(aux, sizeof(aux), "caps=0x%08lx:ver=%u:rpc=%u:maxtok=%s",
                         (unsigned long)info->fCapabilities,
                         (unsigned)info->wVersion,
                         (unsigned)info->wRPCID,
                         info->cbMaxToken > 0 ? ">0" : "0");
            } else {
                snprintf(aux, sizeof(aux), "info=%s",
                         pkgs[i].out_null ? "-" : ptr_state(info));
            }
            emit_st(key, _exc, _exc_code, (uint32_t)st, aux,
                    !pkgs[i].out_null && info != (SW_SEC_PKG_INFO_W *)(uintptr_t)RL_SENTINEL);
            if (!_exc && st == 0 && valid) pFreeBuf(info);
            SW_TRY_DONE();
        }
    }

    if (!pQryCtx) {
        emit_missing("sec7.sspi.ctx.missing_api");
    } else {
        SW_SEC_HANDLE bad_ctx  = { (ULONG_PTR)0xBAD01234u, (ULONG_PTR)0xBAD05678u };
        SW_SEC_HANDLE zero_ctx = { 0, 0 };

        for (ULONG attr = 0; attr <= 120; attr++) {
            for (int ci = 0; ci < 2; ci++) {
                SW_SEC_HANDLE *ctx = (ci == 0) ? &bad_ctx : &zero_ctx;
                const char *ctag = (ci == 0) ? "bad" : "zero";
                _Alignas(8) unsigned char out[512];
                memset(out, (int)FILL_BYTE, sizeof(out));
                volatile SECURITY_STATUS st = 0;
                char key[96];
                snprintf(key, sizeof(key), "sec7.sspi.qca.a%lu.%s", (unsigned long)attr, ctag);
                SW_TRY_BEGIN()
                    st = pQryCtx(ctx, attr, out);
                SW_TRY_END()
                emit_st(key, _exc, _exc_code, (uint32_t)st, "-",
                        buf_mutated(out, sizeof(out), FILL_BYTE));
                SW_TRY_DONE();
            }
        }

        /* NULL context & NULL buffer spot-checks */
        {
            _Alignas(8) unsigned char out[64];
            memset(out, (int)FILL_BYTE, sizeof(out));
            volatile SECURITY_STATUS st = 0;
            SW_TRY_BEGIN()
                st = pQryCtx(NULL, 0, out);
            SW_TRY_END()
            emit_st("sec7.sspi.qca.ctx_null", _exc, _exc_code, (uint32_t)st, "-",
                    buf_mutated(out, sizeof(out), FILL_BYTE));
            SW_TRY_DONE();
        }
        {
            volatile SECURITY_STATUS st = 0;
            SW_TRY_BEGIN()
                st = pQryCtx(&zero_ctx, 0, NULL);
            SW_TRY_END()
            emit_st("sec7.sspi.qca.buf_null", _exc, _exc_code, (uint32_t)st, "-", 0);
            SW_TRY_DONE();
        }
    }
}

/* =========================================================================
 * Section 8: RPC String & UUID Utilities (rpcrt4.dll)
 * ========================================================================= */
static void run_sec8_rpc(void)
{
    typedef RPC_STATUS (SW_RPC_ENTRY *fn_UuidFromStr)(const WCHAR *, GUID *);
    typedef RPC_STATUS (SW_RPC_ENTRY *fn_UuidToStr)(const GUID *, WCHAR **);
    typedef RPC_STATUS (SW_RPC_ENTRY *fn_StrFree)(WCHAR **);
    typedef int        (SW_RPC_ENTRY *fn_UuidIsNil)(GUID *, RPC_STATUS *);
    typedef int        (SW_RPC_ENTRY *fn_UuidEqual)(GUID *, GUID *, RPC_STATUS *);
    typedef RPC_STATUS (SW_RPC_ENTRY *fn_Compose)(const WCHAR *, const WCHAR *, const WCHAR *,
                                                  const WCHAR *, const WCHAR *, WCHAR **);
    typedef RPC_STATUS (SW_RPC_ENTRY *fn_Parse)(const WCHAR *, WCHAR **, WCHAR **,
                                                WCHAR **, WCHAR **, WCHAR **);

    fn_UuidFromStr pFromStr = (fn_UuidFromStr)gpa("rpcrt4.dll", "UuidFromStringW");
    fn_UuidToStr   pToStr   = (fn_UuidToStr)gpa("rpcrt4.dll", "UuidToStringW");
    fn_StrFree     pFree    = (fn_StrFree)gpa("rpcrt4.dll", "RpcStringFreeW");
    fn_UuidIsNil   pIsNil   = (fn_UuidIsNil)gpa("rpcrt4.dll", "UuidIsNil");
    fn_UuidEqual   pEqual   = (fn_UuidEqual)gpa("rpcrt4.dll", "UuidEqual");
    fn_Compose     pCompose = (fn_Compose)gpa("rpcrt4.dll", "RpcStringBindingComposeW");
    fn_Parse       pParse   = (fn_Parse)gpa("rpcrt4.dll", "RpcStringBindingParseW");

    if (!pFromStr || !pToStr || !pFree || !pIsNil || !pEqual || !pCompose || !pParse) {
        emit_missing("sec8.rpc.missing_api");
        return;
    }

    /* 8a. UuidFromStringW */
    static const struct {
        const char  *tag;
        const WCHAR *str;
        int out_null;
    } uuid_cases[] = {
        { "lower",      L"12345678-9abc-def0-1234-56789abcdef0",   0 },
        { "upper",      L"12345678-9ABC-DEF0-1234-56789ABCDEF0",   0 },
        { "nil",        L"00000000-0000-0000-0000-000000000000",   0 },
        { "all_f",      L"ffffffff-ffff-ffff-ffff-ffffffffffff",   0 },
        { "braces",     L"{12345678-9abc-def0-1234-56789abcdef0}", 0 },
        { "too_short",  L"12345678-9abc-def0-1234-56789abcdef",    0 },
        { "too_long",   L"12345678-9abc-def0-1234-56789abcdef00",  0 },
        { "bad_hex",    L"12345678-9abc-def0-1234-56789abcdefg",   0 },
        { "no_dashes",  L"123456789abcdef0123456789abcdef0",       0 },
        { "empty",      L"",                                       0 },
        { "str_null",   NULL,                                      0 },
        { "out_null",   L"12345678-9abc-def0-1234-56789abcdef0",   1 }
    };

    GUID u_sample, u_nil, u_allf;
    memset(&u_sample, 0, sizeof(u_sample));
    memset(&u_nil, 0, sizeof(u_nil));
    memset(&u_allf, 0xFF, sizeof(u_allf));

    for (size_t i = 0; i < sizeof(uuid_cases) / sizeof(uuid_cases[0]); i++) {
        GUID g;
        memset(&g, (int)FILL_BYTE, sizeof(g));
        GUID *pg = uuid_cases[i].out_null ? NULL : &g;
        volatile RPC_STATUS st = 0;
        char key[96], aux[48];
        snprintf(key, sizeof(key), "sec8.rpc.uuid_from_str.%s", uuid_cases[i].tag);
        SW_TRY_BEGIN()
            st = pFromStr(uuid_cases[i].str, pg);
        SW_TRY_END()
        int mut = uuid_cases[i].out_null ? 0 : buf_mutated((const unsigned char *)&g, sizeof(g), FILL_BYTE);
        if (!_exc && st == 0 && !uuid_cases[i].out_null) {
            snprintf(aux, sizeof(aux), "d1=0x%08lx", (unsigned long)g.Data1);
            if (i == 0) u_sample = g;
        } else {
            snprintf(aux, sizeof(aux), "-");
        }
        emit_st(key, _exc, _exc_code, (uint32_t)st, aux, mut);
        SW_TRY_DONE();
    }

    /* 8b. UuidToStringW + RpcStringFreeW */
    {
        struct {
            const char *tag;
            const GUID *g;
            const WCHAR *expect;
        } t2s_cases[] = {
            { "sample", &u_sample, L"12345678-9abc-def0-1234-56789abcdef0" },
            { "nil",    &u_nil,    L"00000000-0000-0000-0000-000000000000" },
            { "all_f",  &u_allf,   L"ffffffff-ffff-ffff-ffff-ffffffffffff" },
            { "null_g", NULL,      L"00000000-0000-0000-0000-000000000000" }
        };
        for (size_t i = 0; i < sizeof(t2s_cases) / sizeof(t2s_cases[0]); i++) {
            WCHAR *s = (WCHAR *)(uintptr_t)RL_SENTINEL;
            volatile RPC_STATUS st = 0;
            char key[96], aux[64];
            snprintf(key, sizeof(key), "sec8.rpc.uuid_to_str.%s", t2s_cases[i].tag);
            SW_TRY_BEGIN()
                st = pToStr(t2s_cases[i].g, &s);
            SW_TRY_END()
            int valid = (s != NULL && s != (WCHAR *)(uintptr_t)RL_SENTINEL);
            if (!_exc && st == 0 && valid) {
                int eq = (t2s_cases[i].expect && wcscmp(s, t2s_cases[i].expect) == 0);
                RPC_STATUS fst = pFree(&s);
                snprintf(aux, sizeof(aux), "match=%d:free=0x%lx:clr=%d",
                         eq, (unsigned long)(uint32_t)fst, s == NULL ? 1 : 0);
            } else {
                snprintf(aux, sizeof(aux), "str=%s", ptr_state(s));
            }
            emit_st(key, _exc, _exc_code, (uint32_t)st, aux,
                    s != (WCHAR *)(uintptr_t)RL_SENTINEL);
            SW_TRY_DONE();
        }

        WCHAR *pnull = NULL;
        volatile RPC_STATUS st = 0;
        SW_TRY_BEGIN()
            st = pFree(&pnull);
        SW_TRY_END()
        emit_st("sec8.rpc.str_free.null_ptr", _exc, _exc_code, (uint32_t)st, "-", 0);
        SW_TRY_DONE();
    }

    /* 8c. UuidIsNil */
    {
        struct {
            const char *tag;
            GUID *g;
        } nil_cases[] = {
            { "nil",    &u_nil },
            { "sample", &u_sample },
            { "null",   NULL }
        };
        for (size_t i = 0; i < sizeof(nil_cases) / sizeof(nil_cases[0]); i++) {
            RPC_STATUS st = (RPC_STATUS)RL_SENTINEL;
            volatile int r = 0;
            char key[96], aux[48];
            snprintf(key, sizeof(key), "sec8.rpc.uuid_is_nil.%s", nil_cases[i].tag);
            SW_TRY_BEGIN()
                r = pIsNil(nil_cases[i].g, &st);
            SW_TRY_END()
            snprintf(aux, sizeof(aux), "res=%d", r ? 1 : 0);
            emit_st(key, _exc, _exc_code, (uint32_t)st, aux, st != (RPC_STATUS)RL_SENTINEL);
            SW_TRY_DONE();
        }
    }

    /* 8d. UuidEqual */
    {
        GUID u_sample2 = u_sample;
        struct {
            const char *tag;
            GUID *a;
            GUID *b;
        } eq_cases[] = {
            { "same",      &u_sample, &u_sample2 },
            { "diff",      &u_sample, &u_allf },
            { "nil_nil",   &u_nil,    &u_nil },
            { "null_nil",  NULL,      &u_nil },
            { "null_samp", NULL,      &u_sample },
            { "null_null", NULL,      NULL }
        };
        for (size_t i = 0; i < sizeof(eq_cases) / sizeof(eq_cases[0]); i++) {
            RPC_STATUS st = (RPC_STATUS)RL_SENTINEL;
            volatile int r = 0;
            char key[96], aux[48];
            snprintf(key, sizeof(key), "sec8.rpc.uuid_equal.%s", eq_cases[i].tag);
            SW_TRY_BEGIN()
                r = pEqual(eq_cases[i].a, eq_cases[i].b, &st);
            SW_TRY_END()
            snprintf(aux, sizeof(aux), "res=%d", r ? 1 : 0);
            emit_st(key, _exc, _exc_code, (uint32_t)st, aux, st != (RPC_STATUS)RL_SENTINEL);
            SW_TRY_DONE();
        }
    }

    /* 8e. RpcStringBindingComposeW */
    {
        static const struct {
            const char  *tag;
            const WCHAR *obj;
            const WCHAR *prot;
            const WCHAR *addr;
            const WCHAR *ep;
            const WCHAR *opt;
            int out_null;
        } cmp_cases[] = {
            { "full",     L"12345678-9abc-def0-1234-56789abcdef0", L"ncalrpc", L"localhost", L"ep0", L"Security=Impersonation", 0 },
            { "prot_only",NULL, L"ncalrpc",  NULL,       NULL,          NULL, 0 },
            { "namedpipe",NULL, L"ncacn_np", L"\\\\.",   L"\\pipe\\tt", NULL, 0 },
            { "all_null", NULL, NULL,        NULL,       NULL,          NULL, 0 },
            { "all_empty",L"",  L"",         L"",        L"",           L"",  0 },
            { "out_null", NULL, L"ncalrpc",  NULL,       NULL,          NULL, 1 }
        };
        for (size_t i = 0; i < sizeof(cmp_cases) / sizeof(cmp_cases[0]); i++) {
            WCHAR *out = (WCHAR *)(uintptr_t)RL_SENTINEL;
            WCHAR **pout = cmp_cases[i].out_null ? NULL : &out;
            volatile RPC_STATUS st = 0;
            char key[96], aux[64];
            snprintf(key, sizeof(key), "sec8.rpc.compose.%s", cmp_cases[i].tag);
            SW_TRY_BEGIN()
                st = pCompose(cmp_cases[i].obj, cmp_cases[i].prot, cmp_cases[i].addr,
                              cmp_cases[i].ep, cmp_cases[i].opt, pout);
            SW_TRY_END()
            int valid = (!cmp_cases[i].out_null && out != NULL &&
                         out != (WCHAR *)(uintptr_t)RL_SENTINEL);
            if (!_exc && st == 0 && valid) {
                size_t len = wcslen(out);
                pFree(&out);
                snprintf(aux, sizeof(aux), "len=%zu", len);
            } else {
                snprintf(aux, sizeof(aux), "out=%s",
                         cmp_cases[i].out_null ? "-" : ptr_state(out));
            }
            emit_st(key, _exc, _exc_code, (uint32_t)st, aux,
                    !cmp_cases[i].out_null && out != (WCHAR *)(uintptr_t)RL_SENTINEL);
            SW_TRY_DONE();
        }
    }

    /* 8f. RpcStringBindingParseW */
    {
        static const struct {
            const char  *tag;
            const WCHAR *binding;
            int partial_out; /* 1 = request only prot & ep */
        } prs_cases[] = {
            { "full",        L"12345678-9abc-def0-1234-56789abcdef0@ncalrpc:localhost[ep0,Security=Impersonation]", 0 },
            { "tcp_ep",      L"ncacn_ip_tcp:127.0.0.1[135]", 0 },
            { "prot_only",   L"ncalrpc:", 0 },
            { "partial_out", L"ncacn_ip_tcp:127.0.0.1[135]", 1 },
            { "empty",       L"", 0 },
            { "invalid",     L"not_a_valid_binding", 0 },
            { "unclosed",    L"ncalrpc:[ep0", 0 },
            { "str_null",    NULL, 0 }
        };
        for (size_t i = 0; i < sizeof(prs_cases) / sizeof(prs_cases[0]); i++) {
            WCHAR *o = NULL, *p = NULL, *a = NULL, *e = NULL, *opt = NULL;
            volatile RPC_STATUS st = 0;
            char key[96], aux[96];
            snprintf(key, sizeof(key), "sec8.rpc.parse.%s", prs_cases[i].tag);
            SW_TRY_BEGIN()
                if (prs_cases[i].partial_out)
                    st = pParse(prs_cases[i].binding, NULL, &p, NULL, &e, NULL);
                else
                    st = pParse(prs_cases[i].binding, &o, &p, &a, &e, &opt);
            SW_TRY_END()
            unsigned mask = (o ? 1u : 0u) | (p ? 2u : 0u) | (a ? 4u : 0u) |
                            (e ? 8u : 0u) | (opt ? 16u : 0u);
            size_t total_len = (o ? wcslen(o) : 0) + (p ? wcslen(p) : 0) +
                               (a ? wcslen(a) : 0) + (e ? wcslen(e) : 0) +
                               (opt ? wcslen(opt) : 0);
            snprintf(aux, sizeof(aux), "mask=0x%02x:tlen=%zu", mask, total_len);
            emit_st(key, _exc, _exc_code, (uint32_t)st, aux, mask != 0);
            if (!_exc) {
                if (o)   pFree(&o);
                if (p)   pFree(&p);
                if (a)   pFree(&a);
                if (e)   pFree(&e);
                if (opt) pFree(&opt);
            }
            SW_TRY_DONE();
        }
    }
}

int main(void)
{
    disable_dangerous_privileges();
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, sweep6_veh);
#endif
    printf("# sweep6_oracle arch=%s ptr=%zu\n",
           sizeof(void *) == 8 ? "x64" : "x86", sizeof(void *));

    run_sec1_lsa();
    run_sec2_sid_priv_acct();
    run_sec3_acl_sd_access();
    run_sec4_netapi();
    run_sec5_ncrypt();
    run_sec6_capi();
    run_sec7_sspi();
    run_sec8_rpc();

    fflush(stdout);
    return 0;
}
