/*
 * sweep3_oracle.c — Sweep Pack 3: HTTP/TLS/Schannel, SetupAPI/CfgMgr32,
 * NLS/KnownFolders/Registry, COM Variant/PropVariant, NTSTATUS/Heap, and
 * Extra Anti-Cheat Surfaces (Mitigation, TCP/UDP, QSIEx, DirObj, WinVerifyTrust, AppModel).
 *
 * Compiles identically with MSVC (cl /nologo /O2 /std:c11, x64 & x86) and
 * MinGW GCC (x86_64/i686-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra) with no
 * extra import libraries required (all non-kernel32 DLLs loaded via GetProcAddress).
 *
 * 100% non-destructive, SEH/VEH-guarded, CI-safe even under elevated
 * Administrator tokens, and 100% deterministic across runs & machines.
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oleauto.h>
#include <propidl.h>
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

typedef struct _SW_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} SW_UNICODE_STRING;

typedef struct _SW_OBJECT_ATTRIBUTES {
    ULONG Length;
    HANDLE RootDirectory;
    SW_UNICODE_STRING *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} SW_OBJECT_ATTRIBUTES;

typedef struct _SW_SEC_HANDLE {
    ULONG_PTR dwLower;
    ULONG_PTR dwUpper;
} SW_SEC_HANDLE;

typedef struct _SW_SCHANNEL_CRED {
    DWORD  dwVersion;
    DWORD  cCreds;
    void  *paCred;
    void  *hRootStore;
    DWORD  cMappers;
    void  *aphMappers;
    DWORD  cSupportedAlgs;
    DWORD *palgSupportedAlgs;
    DWORD  grbitEnabledProtocols;
    DWORD  dwMinimumCipherStrength;
    DWORD  dwMaximumCipherStrength;
    DWORD  dwSessionLifespan;
    DWORD  dwFlags;
    DWORD  dwCredFormat;
} SW_SCHANNEL_CRED;

typedef struct _SW_SP_DEVINFO_DATA {
    DWORD     cbSize;
    GUID      ClassGuid;
    DWORD     DevInst;
    ULONG_PTR Reserved;
} SW_SP_DEVINFO_DATA;

typedef struct _SW_DEVPROPKEY {
    GUID  fmtid;
    ULONG pid;
} SW_DEVPROPKEY;

typedef struct _SW_WINTRUST_FILE_INFO {
    DWORD   cbStruct;
    LPCWSTR pcwszFilePath;
    HANDLE  hFile;
    GUID   *pgKnownSubject;
} SW_WINTRUST_FILE_INFO;

typedef struct _SW_WINTRUST_DATA {
    DWORD   cbStruct;
    LPVOID  pPolicyCallbackData;
    LPVOID  pSIPClientData;
    DWORD   dwUIChoice;
    DWORD   fdwRevocationChecks;
    DWORD   dwUnionChoice;
    union {
        SW_WINTRUST_FILE_INFO *pFile;
        void *pOther;
    } u;
    DWORD   dwStateAction;
    HANDLE  hWVTStateData;
    WCHAR  *pwszURLReference;
    DWORD   dwProvFlags;
    DWORD   dwUIContext;
    void   *pSignatureSettings;
} SW_WINTRUST_DATA;

_Static_assert(sizeof(SW_SP_DEVINFO_DATA) == (sizeof(void *) == 8 ? 32u : 28u),
               "SW_SP_DEVINFO_DATA ABI size mismatch");
_Static_assert(sizeof(SW_WINTRUST_FILE_INFO) == (sizeof(void *) == 8 ? 32u : 16u),
               "SW_WINTRUST_FILE_INFO ABI size mismatch");
_Static_assert(sizeof(SW_WINTRUST_DATA) == (sizeof(void *) == 8 ? 88u : 52u),
               "SW_WINTRUST_DATA ABI size mismatch");

#define RL_SENTINEL  0xDEADBEEFu
#define GLE_SENTINEL 0x55AA1234u
#define FILL_BYTE    0xA5u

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

static LONG CALLBACK sweep_veh(EXCEPTION_POINTERS *ep)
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

static void fmt_rl(char *dst, size_t cap, ULONG_PTR rl, int var_size)
{
    if (rl == (ULONG_PTR)RL_SENTINEL) {
        snprintf(dst, cap, "UNCHANGED");
    } else if (rl == 0) {
        snprintf(dst, cap, "0");
    } else if (var_size || rl > 4096u) {
        snprintf(dst, cap, ">0");
    } else {
        snprintf(dst, cap, "%lu", (unsigned long)rl);
    }
}

static void fmt_gle(char *dst, size_t cap, DWORD gle)
{
    if (gle == GLE_SENTINEL) {
        snprintf(dst, cap, "UNCHANGED");
    } else {
        snprintf(dst, cap, "0x%08lx", (unsigned long)gle);
    }
}

static void emit_nt(const char *key, int exc, DWORD exc_code, NTSTATUS st,
                    ULONG_PTR rl, int var_size, int mut)
{
    if (exc) {
        printf("%s\tstatus=EXC:0x%08lx\tretlen=-\tmutated=%d\n",
               key, (unsigned long)exc_code, mut);
    } else {
        char rls[32];
        fmt_rl(rls, sizeof(rls), rl, var_size);
        printf("%s\tstatus=0x%08lx\tretlen=%s\tmutated=%d\n",
               key, (unsigned long)(uint32_t)st, rls, mut);
    }
}

static void emit_w32(const char *key, int exc, DWORD exc_code, int ok, DWORD gle,
                     ULONG_PTR rl, int var_size, int mut)
{
    if (exc) {
        printf("%s\tstatus=EXC:0x%08lx\tretlen=-\tmutated=%d\n",
               key, (unsigned long)exc_code, mut);
    } else {
        char gs[24], rls[32];
        fmt_gle(gs, sizeof(gs), gle);
        fmt_rl(rls, sizeof(rls), rl, var_size);
        printf("%s\tok=%d,gle=%s\tretlen=%s\tmutated=%d\n",
               key, ok ? 1 : 0, gs, rls, mut);
    }
}

/* Disable dangerous privileges on elevated CI runners so probes cannot mutate state. */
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
 * Section 1: HTTP / TLS / Schannel Option Sweep (winhttp, wininet, secur32)
 * ========================================================================= */
static void run_sec1_http_tls(void)
{
    static unsigned char buf[1024];
    char key[128];

    /* 1a. WinHTTP */
    {
        typedef void * (WINAPI *fn_WHOpen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef void * (WINAPI *fn_WHConn)(void *, LPCWSTR, WORD, DWORD);
        typedef BOOL   (WINAPI *fn_WHClose)(void *);
        typedef BOOL   (WINAPI *fn_WHQOpt)(void *, DWORD, LPVOID, LPDWORD);
        typedef BOOL   (WINAPI *fn_WHSOpt)(void *, DWORD, LPVOID, DWORD);

        fn_WHOpen  pOpen  = (fn_WHOpen)gpa("winhttp.dll", "WinHttpOpen");
        fn_WHConn  pConn  = (fn_WHConn)gpa("winhttp.dll", "WinHttpConnect");
        fn_WHClose pClose = (fn_WHClose)gpa("winhttp.dll", "WinHttpCloseHandle");
        fn_WHQOpt  pQOpt  = (fn_WHQOpt)gpa("winhttp.dll", "WinHttpQueryOption");
        fn_WHSOpt  pSOpt  = (fn_WHSOpt)gpa("winhttp.dll", "WinHttpSetOption");

        void *h_sess = NULL;
        void *h_conn = NULL;
        void *h_bad  = (void *)(uintptr_t)0xdeadbeefULL;

        if (pOpen) {
            SW_TRY_BEGIN();
                h_sess = pOpen(L"TitaniaSweep3/1.0", 1 /*NO_PROXY*/, NULL, NULL, 0);
            SW_TRY_END();
            SW_TRY_DONE();
        }
        if (h_sess && pConn) {
            SW_TRY_BEGIN();
                h_conn = pConn(h_sess, L"localhost", 80, 0);
            SW_TRY_END();
            SW_TRY_DONE();
        }

        if (pQOpt) {
            const char *hnames[3] = { "sess", "conn", "null" };
            void *hs[3] = { h_sess, h_conn, NULL };
            const char *vnames[3] = { "null0", "buf4", "buf64" };
            void *ptrs[3] = { NULL, buf, buf };
            DWORD lens[3] = { 0, 4, 64 };

            for (DWORD opt = 0; opt <= 150; opt++) {
                for (int h = 0; h < 3; h++) {
                    for (int v = 0; v < 3; v++) {
                        snprintf(key, sizeof(key), "WinHttpQueryOption.%lu.%s.%s",
                                 (unsigned long)opt, hnames[h], vnames[v]);
                        if (h < 2 && !hs[h]) {
                            printf("%s\tstatus=SKIP_NO_HANDLE\tretlen=-\tmutated=0\n", key);
                            continue;
                        }
                        DWORD len = lens[v];
                        BOOL ok = FALSE;
                        DWORD gle = GLE_SENTINEL;
                        int check_mut = (v > 0);
                        if (check_mut) memset(buf, FILL_BYTE, lens[v]);
                        SetLastError(GLE_SENTINEL);
                        SW_TRY_BEGIN();
                            ok = pQOpt(hs[h], opt, ptrs[v], &len);
                            gle = GetLastError();
                        SW_TRY_END();
                        int mut = check_mut ? buf_mutated(buf, lens[v], FILL_BYTE) : 0;
                        /* Collapse lengths > 16 to >0 to avoid machine-dependent string lengths. */
                        int var = (len > 16u);
                        ULONG_PTR rl = (!ok && len == lens[v]) ? (ULONG_PTR)RL_SENTINEL : (ULONG_PTR)len;
                        emit_w32(key, _exc, _exc_code, ok, gle, rl, var, mut);
                        SW_TRY_DONE();
                    }
                }
            }
        }

        if (pSOpt) {
            /* Non-mutating only: disposable session with null0, and bad handle with buf4. */
            for (DWORD opt = 0; opt <= 150; opt++) {
                const char *vnames[2] = { "sess.null0", "bad.buf4" };
                void *hs[2] = { h_sess, h_bad };
                void *ptrs[2] = { NULL, buf };
                DWORD lens[2] = { 0, 4 };
                for (int v = 0; v < 2; v++) {
                    snprintf(key, sizeof(key), "WinHttpSetOption.%lu.%s",
                             (unsigned long)opt, vnames[v]);
                    if (v == 0 && !hs[0]) {
                        printf("%s\tstatus=SKIP_NO_HANDLE\tretlen=-\tmutated=0\n", key);
                        continue;
                    }
                    if (v == 1) memset(buf, 0, 4);
                    BOOL ok = FALSE;
                    DWORD gle = GLE_SENTINEL;
                    SetLastError(GLE_SENTINEL);
                    SW_TRY_BEGIN();
                        ok = pSOpt(hs[v], opt, ptrs[v], lens[v]);
                        gle = GetLastError();
                    SW_TRY_END();
                    emit_w32(key, _exc, _exc_code, ok, gle, (ULONG_PTR)RL_SENTINEL, 0, 0);
                    SW_TRY_DONE();
                }
            }
        }

        if (pClose) {
            if (h_conn) pClose(h_conn);
            if (h_sess) pClose(h_sess);
        }
    }

    /* 1b. WinINet */
    {
        typedef void * (WINAPI *fn_IOpenW)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef BOOL   (WINAPI *fn_IClose)(void *);
        typedef BOOL   (WINAPI *fn_IQOptW)(void *, DWORD, LPVOID, LPDWORD);

        fn_IOpenW pOpen  = (fn_IOpenW)gpa("wininet.dll", "InternetOpenW");
        fn_IClose pClose = (fn_IClose)gpa("wininet.dll", "InternetCloseHandle");
        fn_IQOptW pQOpt  = (fn_IQOptW)gpa("wininet.dll", "InternetQueryOptionW");

        void *h_inet = NULL;
        if (pOpen) {
            SW_TRY_BEGIN();
                h_inet = pOpen(L"TitaniaSweep3/1.0", 1 /*INTERNET_OPEN_TYPE_DIRECT*/, NULL, NULL, 0);
            SW_TRY_END();
            SW_TRY_DONE();
        }

        if (pQOpt) {
            const char *hnames[2] = { "inet", "null" };
            void *hs[2] = { h_inet, NULL };
            const char *vnames[3] = { "null0", "buf4", "buf64" };
            void *ptrs[3] = { NULL, buf, buf };
            DWORD lens[3] = { 0, 4, 64 };

            for (DWORD opt = 0; opt <= 160; opt++) {
                for (int h = 0; h < 2; h++) {
                    for (int v = 0; v < 3; v++) {
                        snprintf(key, sizeof(key), "InternetQueryOptionW.%lu.%s.%s",
                                 (unsigned long)opt, hnames[h], vnames[v]);
                        if (h == 0 && !hs[0]) {
                            printf("%s\tstatus=SKIP_NO_HANDLE\tretlen=-\tmutated=0\n", key);
                            continue;
                        }
                        DWORD len = lens[v];
                        BOOL ok = FALSE;
                        DWORD gle = GLE_SENTINEL;
                        int check_mut = (v > 0);
                        /* Zero-fill opt 75 (PER_CONNECTION_OPTION) so input pointers stay NULL. */
                        unsigned char fill = (opt == 75u) ? 0u : FILL_BYTE;
                        if (check_mut) memset(buf, fill, lens[v]);
                        SetLastError(GLE_SENTINEL);
                        SW_TRY_BEGIN();
                            ok = pQOpt(hs[h], opt, ptrs[v], &len);
                            gle = GetLastError();
                        SW_TRY_END();
                        int mut = check_mut ? buf_mutated(buf, lens[v], fill) : 0;
                        int var = (len > 16u);
                        ULONG_PTR rl = (!ok && len == lens[v]) ? (ULONG_PTR)RL_SENTINEL : (ULONG_PTR)len;
                        emit_w32(key, _exc, _exc_code, ok, gle, rl, var, mut);
                        SW_TRY_DONE();
                    }
                }
            }
        }

        if (pClose && h_inet) pClose(h_inet);
    }

    /* 1c. Secur32 / Schannel & NTLM QueryCredentialsAttributesW */
    {
        typedef SECURITY_STATUS (WINAPI *fn_ACW)(
            LPWSTR, LPWSTR, ULONG, void *, void *, void *, void *,
            SW_SEC_HANDLE *, LARGE_INTEGER *);
        typedef SECURITY_STATUS (WINAPI *fn_QCAW)(SW_SEC_HANDLE *, ULONG, PVOID);
        typedef SECURITY_STATUS (WINAPI *fn_FCH)(SW_SEC_HANDLE *);

        fn_ACW  pACW  = (fn_ACW)gpa("secur32.dll", "AcquireCredentialsHandleW");
        fn_QCAW pQCAW = (fn_QCAW)gpa("secur32.dll", "QueryCredentialsAttributesW");
        fn_FCH  pFCH  = (fn_FCH)gpa("secur32.dll", "FreeCredentialsHandle");

        SW_SEC_HANDLE h_sch = { 0, 0 };
        SW_SEC_HANDLE h_ntlm = { 0, 0 };
        SW_SEC_HANDLE h_bad = { (ULONG_PTR)0xdeadbeefULL, (ULONG_PTR)0xdeadbeefULL };
        int have_sch = 0, have_ntlm = 0;
        LARGE_INTEGER exp;

        if (pACW) {
            SW_SCHANNEL_CRED scred;
            memset(&scred, 0, sizeof(scred));
            scred.dwVersion = 4; /* SCHANNEL_CRED_VERSION */
            WCHAR pkg_sch[] = L"Microsoft Unified Security Protocol Provider";
            WCHAR pkg_ntlm[] = L"NTLM";

            SECURITY_STATUS st = -1;
            SW_TRY_BEGIN();
                st = pACW(NULL, pkg_sch, 2 /*SECPKG_CRED_OUTBOUND*/, NULL, &scred, NULL, NULL, &h_sch, &exp);
            SW_TRY_END();
            if (!_exc && st == 0) have_sch = 1;
            SW_TRY_DONE();

            st = -1;
            SW_TRY_BEGIN();
                st = pACW(NULL, pkg_ntlm, 2 /*SECPKG_CRED_OUTBOUND*/, NULL, NULL, NULL, NULL, &h_ntlm, &exp);
            SW_TRY_END();
            if (!_exc && st == 0) have_ntlm = 1;
            SW_TRY_DONE();
        }

        if (pQCAW) {
            const char *hnames[3] = { "schannel", "ntlm", "bad" };
            SW_SEC_HANDLE *hs[3] = { &h_sch, &h_ntlm, &h_bad };
            int valid[3] = { have_sch, have_ntlm, 1 };

            for (ULONG attr = 0; attr <= 120; attr++) {
                for (int h = 0; h < 3; h++) {
                    snprintf(key, sizeof(key), "QueryCredentialsAttributesW.%lu.%s",
                             (unsigned long)attr, hnames[h]);
                    if (!valid[h]) {
                        printf("%s\tstatus=SKIP_NO_HANDLE\tretlen=-\tmutated=0\n", key);
                        continue;
                    }
                    /* Zero-fill buffer because some SECPKG_ATTR_* read optional input pointers. */
                    memset(buf, 0, sizeof(buf));
                    SECURITY_STATUS st = 0;
                    SW_TRY_BEGIN();
                        st = pQCAW(hs[h], attr, buf);
                    SW_TRY_END();
                    int mut = buf_mutated(buf, sizeof(buf), 0);
                    emit_nt(key, _exc, _exc_code, (NTSTATUS)st, (ULONG_PTR)RL_SENTINEL, 0, mut);
                    SW_TRY_DONE();
                }
            }
        }

        if (pFCH) {
            if (have_sch)  pFCH(&h_sch);
            if (have_ntlm) pFCH(&h_ntlm);
        }
    }
}

/* =========================================================================
 * Section 2: SetupAPI / CfgMgr32 Device-Property Sweep
 * ========================================================================= */
static void run_sec2_setupapi(void)
{
    static unsigned char buf[512];
    char key[128];

    static const GUID guid_system = {
        0x4d36e97du, 0xe325u, 0x11ceu, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 }
    };
    static const GUID guid_zero = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };

    static const struct { const char *name; SW_DEVPROPKEY pk; } devpkeys[] = {
        { "NAME",          { { 0xb725f130u, 0x47efu, 0x101au, { 0xa5,0xf1,0x02,0x60,0x8c,0x9e,0xeb,0xac } }, 10  } },
        { "DeviceDesc",    { { 0xa45c254eu, 0xdf1cu, 0x4efdu, { 0x80,0x20,0x67,0xd1,0x46,0xa8,0x50,0xe0 } }, 2   } },
        { "HardwareIds",   { { 0xa45c254eu, 0xdf1cu, 0x4efdu, { 0x80,0x20,0x67,0xd1,0x46,0xa8,0x50,0xe0 } }, 3   } },
        { "CompatibleIds", { { 0xa45c254eu, 0xdf1cu, 0x4efdu, { 0x80,0x20,0x67,0xd1,0x46,0xa8,0x50,0xe0 } }, 4   } },
        { "Service",       { { 0xa45c254eu, 0xdf1cu, 0x4efdu, { 0x80,0x20,0x67,0xd1,0x46,0xa8,0x50,0xe0 } }, 6   } },
        { "Class",         { { 0xa45c254eu, 0xdf1cu, 0x4efdu, { 0x80,0x20,0x67,0xd1,0x46,0xa8,0x50,0xe0 } }, 9   } },
        { "ClassGuid",     { { 0xa45c254eu, 0xdf1cu, 0x4efdu, { 0x80,0x20,0x67,0xd1,0x46,0xa8,0x50,0xe0 } }, 10  } },
        { "Driver",        { { 0xa45c254eu, 0xdf1cu, 0x4efdu, { 0x80,0x20,0x67,0xd1,0x46,0xa8,0x50,0xe0 } }, 11  } },
        { "Manufacturer",  { { 0xa45c254eu, 0xdf1cu, 0x4efdu, { 0x80,0x20,0x67,0xd1,0x46,0xa8,0x50,0xe0 } }, 13  } },
        { "FriendlyName",  { { 0xa45c254eu, 0xdf1cu, 0x4efdu, { 0x80,0x20,0x67,0xd1,0x46,0xa8,0x50,0xe0 } }, 14  } },
        { "LocationInfo",  { { 0xa45c254eu, 0xdf1cu, 0x4efdu, { 0x80,0x20,0x67,0xd1,0x46,0xa8,0x50,0xe0 } }, 15  } },
        { "PDOName",       { { 0xa45c254eu, 0xdf1cu, 0x4efdu, { 0x80,0x20,0x67,0xd1,0x46,0xa8,0x50,0xe0 } }, 16  } },
        { "Enumerator",    { { 0xa45c254eu, 0xdf1cu, 0x4efdu, { 0x80,0x20,0x67,0xd1,0x46,0xa8,0x50,0xe0 } }, 24  } },
        { "InstanceId",    { { 0x78c34fc8u, 0x104au, 0x4acau, { 0x9e,0xa4,0x52,0x4d,0x52,0x99,0x6e,0x57 } }, 256 } },
        { "Parent",        { { 0x4340a6c5u, 0x93fau, 0x4706u, { 0x97,0x2c,0x7b,0x64,0x80,0x08,0xa5,0xa7 } }, 8   } },
        { "DriverDate",    { { 0xa8b865ddu, 0x2e3du, 0x4094u, { 0xad,0x97,0xe5,0x93,0xa7,0x0c,0x75,0xd6 } }, 2   } },
        { "DriverVersion", { { 0xa8b865ddu, 0x2e3du, 0x4094u, { 0xad,0x97,0xe5,0x93,0xa7,0x0c,0x75,0xd6 } }, 3   } },
        { "DriverDesc",    { { 0xa8b865ddu, 0x2e3du, 0x4094u, { 0xad,0x97,0xe5,0x93,0xa7,0x0c,0x75,0xd6 } }, 4   } },
        { "Zero",          { { 0, 0, 0, { 0,0,0,0,0,0,0,0 } }, 0 } },
        { "Unknown",       { { 0x11223344u, 0x5566u, 0x7788u, { 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x03 } }, 999 } }
    };

    typedef BOOL  (WINAPI *fn_GCRP)(const GUID *, DWORD, PDWORD, PBYTE, DWORD, PDWORD, PCWSTR, PVOID);
    typedef void *(WINAPI *fn_CDIL)(const GUID *, HWND);
    typedef BOOL  (WINAPI *fn_CDI)(void *, PCWSTR, const GUID *, PCWSTR, HWND, DWORD, SW_SP_DEVINFO_DATA *);
    typedef BOOL  (WINAPI *fn_GDRP)(void *, SW_SP_DEVINFO_DATA *, DWORD, PDWORD, PBYTE, DWORD, PDWORD);
    typedef BOOL  (WINAPI *fn_GDP)(void *, SW_SP_DEVINFO_DATA *, const SW_DEVPROPKEY *, ULONG *, PBYTE, DWORD, PDWORD, DWORD);
    typedef BOOL  (WINAPI *fn_DDIL)(void *);
    typedef DWORD (WINAPI *fn_CMDNP)(DWORD, const SW_DEVPROPKEY *, ULONG *, PBYTE, PULONG, ULONG);

    fn_GCRP  pGCRP  = (fn_GCRP)gpa("setupapi.dll", "SetupDiGetClassRegistryPropertyW");
    fn_CDIL  pCDIL  = (fn_CDIL)gpa("setupapi.dll", "SetupDiCreateDeviceInfoList");
    fn_CDI   pCDI   = (fn_CDI)gpa("setupapi.dll", "SetupDiCreateDeviceInfoW");
    fn_GDRP  pGDRP  = (fn_GDRP)gpa("setupapi.dll", "SetupDiGetDeviceRegistryPropertyW");
    fn_GDP   pGDP   = (fn_GDP)gpa("setupapi.dll", "SetupDiGetDevicePropertyW");
    fn_DDIL  pDDIL  = (fn_DDIL)gpa("setupapi.dll", "SetupDiDestroyDeviceInfoList");
    fn_CMDNP pCMDNP = (fn_CMDNP)gpa("cfgmgr32.dll", "CM_Get_DevNode_PropertyW");

    /* 2a. SetupDiGetClassRegistryPropertyW: SPCRP 0..45 x {system, zero} x {null0, buf4, buf256} */
    if (pGCRP) {
        const char *gnames[2] = { "system", "zero" };
        const GUID *guids[2]  = { &guid_system, &guid_zero };
        const char *vnames[3] = { "null0", "buf4", "buf256" };
        PBYTE ptrs[3] = { NULL, buf, buf };
        DWORD lens[3] = { 0, 4, 256 };

        for (DWORD prop = 0; prop <= 45; prop++) {
            for (int g = 0; g < 2; g++) {
                for (int v = 0; v < 3; v++) {
                    DWORD rtype = 0, req = RL_SENTINEL;
                    BOOL ok = FALSE;
                    DWORD gle = GLE_SENTINEL;
                    int check_mut = (v > 0);
                    if (check_mut) memset(buf, FILL_BYTE, lens[v]);
                    snprintf(key, sizeof(key), "SetupDiGetClassRegistryPropertyW.%lu.%s.%s",
                             (unsigned long)prop, gnames[g], vnames[v]);
                    SetLastError(GLE_SENTINEL);
                    SW_TRY_BEGIN();
                        ok = pGCRP(guids[g], prop, &rtype, ptrs[v], lens[v], &req, NULL, NULL);
                        gle = GetLastError();
                    SW_TRY_END();
                    int mut = check_mut ? buf_mutated(buf, lens[v], FILL_BYTE) : 0;
                    emit_w32(key, _exc, _exc_code, ok, gle, (ULONG_PTR)req, 1, mut);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* Create in-memory dummy devinfo set + dummy device (never registered, touches no host HW). */
    void *hdev = INVALID_HANDLE_VALUE;
    SW_SP_DEVINFO_DATA did;
    memset(&did, 0, sizeof(did));
    did.cbSize = (DWORD)sizeof(did);
    int have_dummy = 0;
    if (pCDIL && pCDI) {
        SW_TRY_BEGIN();
            hdev = pCDIL(NULL, NULL);
            if (hdev && hdev != INVALID_HANDLE_VALUE) {
                if (pCDI(hdev, L"TitaniaDummy", &guid_system, L"Dummy", NULL, 1 /*DICD_GENERATE_ID*/, &did)) {
                    have_dummy = 1;
                }
            }
        SW_TRY_END();
        SW_TRY_DONE();
    }

    /* 2b. SetupDiGetDeviceRegistryPropertyW: SPDRP 0..45 on dummy x {null0, buf4, buf256} */
    if (pGDRP) {
        const char *vnames[3] = { "null0", "buf4", "buf256" };
        PBYTE ptrs[3] = { NULL, buf, buf };
        DWORD lens[3] = { 0, 4, 256 };

        for (DWORD prop = 0; prop <= 45; prop++) {
            for (int v = 0; v < 3; v++) {
                snprintf(key, sizeof(key), "SetupDiGetDeviceRegistryPropertyW.%lu.dummy.%s",
                         (unsigned long)prop, vnames[v]);
                if (!have_dummy) {
                    printf("%s\tstatus=SKIP_NO_HANDLE\tretlen=-\tmutated=0\n", key);
                    continue;
                }
                DWORD rtype = 0, req = RL_SENTINEL;
                BOOL ok = FALSE;
                DWORD gle = GLE_SENTINEL;
                int check_mut = (v > 0);
                if (check_mut) memset(buf, FILL_BYTE, lens[v]);
                SetLastError(GLE_SENTINEL);
                SW_TRY_BEGIN();
                    ok = pGDRP(hdev, &did, prop, &rtype, ptrs[v], lens[v], &req);
                    gle = GetLastError();
                SW_TRY_END();
                int mut = check_mut ? buf_mutated(buf, lens[v], FILL_BYTE) : 0;
                emit_w32(key, _exc, _exc_code, ok, gle, (ULONG_PTR)req, 1, mut);
                SW_TRY_DONE();
            }
        }
    }

    /* 2c. SetupDiGetDevicePropertyW across standard DEVPKEYs on {dummy, bad} x {null0, buf256} */
    if (pGDP) {
        SW_SP_DEVINFO_DATA bad_did;
        memset(&bad_did, 0, sizeof(bad_did));
        bad_did.cbSize = (DWORD)sizeof(bad_did);
        const char *hnames[2] = { "dummy", "bad" };
        const char *vnames[2] = { "null0", "buf256" };
        PBYTE ptrs[2] = { NULL, buf };
        DWORD lens[2] = { 0, 256 };

        for (size_t k = 0; k < sizeof(devpkeys) / sizeof(devpkeys[0]); k++) {
            for (int h = 0; h < 2; h++) {
                for (int v = 0; v < 2; v++) {
                    snprintf(key, sizeof(key), "SetupDiGetDevicePropertyW.%s.%s.%s",
                             devpkeys[k].name, hnames[h], vnames[v]);
                    if (h == 0 && !have_dummy) {
                        printf("%s\tstatus=SKIP_NO_HANDLE\tretlen=-\tmutated=0\n", key);
                        continue;
                    }
                    ULONG ptype = 0;
                    DWORD req = RL_SENTINEL;
                    BOOL ok = FALSE;
                    DWORD gle = GLE_SENTINEL;
                    int check_mut = (v > 0);
                    if (check_mut) memset(buf, FILL_BYTE, lens[v]);
                    SetLastError(GLE_SENTINEL);
                    SW_TRY_BEGIN();
                        ok = pGDP(h == 0 ? hdev : INVALID_HANDLE_VALUE,
                                  h == 0 ? &did : &bad_did,
                                  &devpkeys[k].pk, &ptype, ptrs[v], lens[v], &req, 0);
                        gle = GetLastError();
                    SW_TRY_END();
                    int mut = check_mut ? buf_mutated(buf, lens[v], FILL_BYTE) : 0;
                    emit_w32(key, _exc, _exc_code, ok, gle, (ULONG_PTR)req, 1, mut);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* 2d. CM_Get_DevNode_PropertyW across standard DEVPKEYs on {dummy, zero, bad} x {null0, buf256} */
    if (pCMDNP) {
        const char *hnames[3] = { "dummy", "zero", "bad" };
        DWORD insts[3] = { did.DevInst, 0u, 0xDEADBEEFu };
        const char *vnames[2] = { "null0", "buf256" };
        PBYTE ptrs[2] = { NULL, buf };
        ULONG lens[2] = { 0, 256 };

        for (size_t k = 0; k < sizeof(devpkeys) / sizeof(devpkeys[0]); k++) {
            for (int h = 0; h < 3; h++) {
                for (int v = 0; v < 2; v++) {
                    snprintf(key, sizeof(key), "CM_Get_DevNode_PropertyW.%s.%s.%s",
                             devpkeys[k].name, hnames[h], vnames[v]);
                    if (h == 0 && !have_dummy) {
                        printf("%s\tstatus=SKIP_NO_HANDLE\tretlen=-\tmutated=0\n", key);
                        continue;
                    }
                    ULONG ptype = 0;
                    ULONG sz = lens[v];
                    DWORD cr = 0;
                    DWORD gle = GLE_SENTINEL;
                    int check_mut = (v > 0);
                    if (check_mut) memset(buf, FILL_BYTE, lens[v]);
                    SetLastError(GLE_SENTINEL);
                    SW_TRY_BEGIN();
                        cr = pCMDNP(insts[h], &devpkeys[k].pk, &ptype, ptrs[v], &sz, 0);
                        gle = GetLastError();
                    SW_TRY_END();
                    int mut = check_mut ? buf_mutated(buf, lens[v], FILL_BYTE) : 0;
                    if (_exc) {
                        printf("%s\tstatus=EXC:0x%08lx\tretlen=-\tmutated=%d\n",
                               key, (unsigned long)_exc_code, mut);
                    } else {
                        char gs[24], rls[32];
                        fmt_gle(gs, sizeof(gs), gle);
                        ULONG_PTR rl = (cr != 0 && sz == lens[v]) ? (ULONG_PTR)RL_SENTINEL : (ULONG_PTR)sz;
                        fmt_rl(rls, sizeof(rls), rl, 1);
                        printf("%s\tcr=0x%08lx,gle=%s\tretlen=%s\tmutated=%d\n",
                               key, (unsigned long)cr, gs, rls, mut);
                    }
                    SW_TRY_DONE();
                }
            }
        }
    }

    if (pDDIL && hdev && hdev != INVALID_HANDLE_VALUE) {
        pDDIL(hdev);
    }
}

/* =========================================================================
 * Section 3: NLS / Locale / Codepage / Known Folders / Registry Wrappers
 * ========================================================================= */
static void run_sec3_nls_folders_reg(void)
{
    char key[128];

    /* 3a. GetLocaleInfoEx: en-US & xx-INVALID x lctype 0x01..0x78 x {null0, buf4, buf64} */
    {
        typedef int (WINAPI *fn_GLIE)(LPCWSTR, LCTYPE, LPWSTR, int);
        fn_GLIE pGLIE = (fn_GLIE)gpa("kernel32.dll", "GetLocaleInfoEx");
        if (pGLIE) {
            static WCHAR wbuf[128];
            const char  *lnames[2] = { "en-US", "xx-INVALID" };
            const WCHAR *locs[2]   = { L"en-US", L"xx-INVALID" };
            const char  *vnames[3] = { "null0", "buf4", "buf64" };
            LPWSTR ptrs[3] = { NULL, wbuf, wbuf };
            int    lens[3] = { 0, 4, 64 };

            for (LCTYPE lc = 0x01; lc <= 0x78; lc++) {
                for (int l = 0; l < 2; l++) {
                    for (int v = 0; v < 3; v++) {
                        int ret = 0;
                        DWORD gle = GLE_SENTINEL;
                        int check_mut = (v > 0);
                        if (check_mut) memset(wbuf, FILL_BYTE, (size_t)lens[v] * sizeof(WCHAR));
                        snprintf(key, sizeof(key), "GetLocaleInfoEx.%s.0x%02lx.%s",
                                 lnames[l], (unsigned long)lc, vnames[v]);
                        SetLastError(GLE_SENTINEL);
                        SW_TRY_BEGIN();
                            ret = pGLIE(locs[l], lc, ptrs[v], lens[v]);
                            gle = GetLastError();
                        SW_TRY_END();
                        int mut = check_mut ? buf_mutated((const unsigned char *)wbuf,
                                                          (size_t)lens[v] * sizeof(WCHAR), FILL_BYTE) : 0;
                        if (_exc) {
                            printf("%s\tstatus=EXC:0x%08lx\tretlen=-\tmutated=%d\n",
                                   key, (unsigned long)_exc_code, mut);
                        } else {
                            char gs[24];
                            fmt_gle(gs, sizeof(gs), gle);
                            printf("%s\tret=%d,gle=%s\tretlen=-\tmutated=%d\n",
                                   key, ret, gs, mut);
                        }
                        SW_TRY_DONE();
                    }
                }
            }
        }
    }

    /* 3b. GetCPInfoExW */
    {
        static const UINT cps[] = {
            0, 1, 2, 3, 42, 437, 850, 932, 936, 949, 950,
            1250, 1251, 1252, 1253, 1254, 1255, 1256, 1257, 1258,
            20127, 28591, 65000, 65001, 99999
        };
        for (size_t i = 0; i < sizeof(cps) / sizeof(cps[0]); i++) {
            CPINFOEXW info;
            memset(&info, 0, sizeof(info));
            BOOL ok = FALSE;
            DWORD gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "GetCPInfoExW.%u", cps[i]);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                ok = GetCPInfoExW(cps[i], 0, &info);
                gle = GetLastError();
            SW_TRY_END();
            if (_exc) {
                printf("%s\tstatus=EXC:0x%08lx\tretlen=-\tmutated=0\n",
                       key, (unsigned long)_exc_code);
            } else {
                char gs[24];
                fmt_gle(gs, sizeof(gs), gle);
                printf("%s\tok=%d,gle=%s\tmaxchar=%lu\tmutated=0\n",
                       key, ok ? 1 : 0, gs, ok ? (unsigned long)info.MaxCharSize : 0ul);
            }
            SW_TRY_DONE();
        }
    }

    /* 3c. SHGetKnownFolderPath across 46 standard + zero + random FOLDERIDs */
    {
        typedef HRESULT (WINAPI *fn_SHGKFP)(const GUID *, DWORD, HANDLE, PWSTR *);
        typedef void    (WINAPI *fn_CTMF)(LPVOID);
        fn_SHGKFP pSHGKFP = (fn_SHGKFP)gpa("shell32.dll", "SHGetKnownFolderPath");
        fn_CTMF   pCTMF   = (fn_CTMF)gpa("ole32.dll", "CoTaskMemFree");

        static const struct { const char *name; GUID id; } folders[] = {
            { "Windows",               { 0xf38bf404u,0x1d43u,0x42f2u,{0x93,0x05,0x67,0xde,0x0b,0x28,0xfc,0x23} } },
            { "System",                { 0x1ac14e77u,0x02e7u,0x4e5du,{0xb7,0x44,0x2e,0xb1,0xae,0x51,0x98,0xb7} } },
            { "SystemX86",             { 0xd65231b0u,0xb2f1u,0x4857u,{0xa4,0xce,0xa8,0xe7,0xc6,0xea,0x7d,0x27} } },
            { "ProgramFiles",          { 0x905e63b6u,0xc1bfu,0x494eu,{0xb2,0x9c,0x65,0xb7,0x32,0xd3,0xd2,0x1a} } },
            { "ProgramFilesX86",       { 0x7c5a40efu,0xa0fbu,0x4bfcu,{0x87,0x4a,0xc0,0xf2,0xe0,0xb9,0xfa,0x8e} } },
            { "ProgramFilesCommon",    { 0xf7f1ed05u,0x9f6du,0x47a2u,{0xaa,0xae,0x29,0xd3,0x17,0xc6,0xf0,0x66} } },
            { "ProgramFilesCommonX86", { 0xde974d24u,0xd9c6u,0x4d3eu,{0xbf,0x91,0xf4,0x45,0x51,0x20,0xb9,0x17} } },
            { "ProgramData",           { 0x62ab5d82u,0xfdc1u,0x4dc3u,{0xa9,0xdd,0x07,0x0d,0x1d,0x49,0x5d,0x97} } },
            { "LocalAppData",          { 0xf1b32785u,0x6fbau,0x4fcfu,{0x9d,0x55,0x7b,0x8e,0x7f,0x15,0x70,0x91} } },
            { "LocalAppDataLow",       { 0xa520a1a4u,0x1780u,0x4ff6u,{0xbd,0x18,0x16,0x73,0x43,0xc5,0xaf,0x16} } },
            { "RoamingAppData",        { 0x3eb685dbu,0x65f9u,0x4cf6u,{0xa0,0x3a,0xe3,0xef,0x65,0x72,0x9f,0x3d} } },
            { "Desktop",               { 0xb4bfcc3au,0xdb2cu,0x424cu,{0xb0,0x29,0x7f,0xe9,0x9a,0x87,0xc6,0x41} } },
            { "Documents",             { 0xfdd39ad0u,0x238fu,0x46afu,{0xad,0xb4,0x6c,0x85,0x48,0x03,0x69,0xc7} } },
            { "Downloads",             { 0x374de290u,0x123fu,0x4565u,{0x91,0x64,0x39,0xc4,0x92,0x5e,0x46,0x7b} } },
            { "Music",                 { 0x4bd8d571u,0x6d19u,0x48d3u,{0xbe,0x97,0x42,0x22,0x20,0x08,0x0e,0x43} } },
            { "Pictures",              { 0x33e28130u,0x4e1eu,0x4676u,{0x83,0x5a,0x98,0x39,0x5c,0x3b,0xc3,0xbb} } },
            { "Videos",                { 0x18989b1du,0x99b5u,0x455bu,{0x84,0x1c,0xab,0x7c,0x74,0xe4,0xdd,0xfc} } },
            { "Public",                { 0xdfdf76a2u,0xc82au,0x4d63u,{0x90,0x6a,0x56,0x44,0xac,0x45,0x73,0x85} } },
            { "PublicDesktop",         { 0xc4aa340du,0xf20fu,0x4863u,{0xaf,0xef,0xf8,0x7e,0xf2,0xe6,0xba,0x25} } },
            { "PublicDocuments",       { 0xed4824afu,0xdce4u,0x45a8u,{0x81,0xe2,0xfc,0x79,0x65,0x08,0x36,0x34} } },
            { "PublicDownloads",       { 0x3d644c9bu,0x1fb8u,0x4f30u,{0x9b,0x45,0xf6,0x70,0x23,0x5f,0x79,0xc0} } },
            { "PublicMusic",           { 0x3214fab5u,0x9757u,0x4298u,{0xbb,0x61,0x92,0xa9,0xde,0xaa,0x44,0xff} } },
            { "PublicPictures",        { 0xb6ebfb86u,0x6907u,0x413cu,{0x9a,0xf7,0x4f,0xc2,0xab,0xf0,0x7c,0xc5} } },
            { "PublicVideos",          { 0x2400183au,0x6185u,0x49fbu,{0xa2,0xd8,0x4a,0x39,0x2a,0x60,0x2b,0xa3} } },
            { "Fonts",                 { 0xfd228cb7u,0xae11u,0x4ae3u,{0x86,0x4c,0x16,0xf3,0x91,0x0a,0xb8,0xfe} } },
            { "Profile",               { 0x5e6c858fu,0x0e22u,0x4760u,{0x9a,0xfe,0xea,0x33,0x17,0xb6,0x71,0x73} } },
            { "Startup",               { 0xb97d20bbu,0xf46au,0x4c97u,{0xba,0x10,0x5e,0x36,0x08,0x43,0x08,0x54} } },
            { "StartMenu",             { 0x625b53c3u,0xab48u,0x4ec1u,{0xba,0x1f,0xa1,0xef,0x41,0x46,0xfc,0x19} } },
            { "Programs",              { 0xa77f5d77u,0x2e2bu,0x44c3u,{0xa6,0xa2,0xab,0xa6,0x01,0x05,0x4a,0x51} } },
            { "AdminTools",            { 0x724ef170u,0xa42du,0x4fefu,{0x9f,0x26,0xb6,0x0e,0x84,0x6f,0xba,0x4f} } },
            { "SendTo",                { 0x8983036cu,0x27c0u,0x404bu,{0x8f,0x08,0x10,0x2d,0x10,0xdc,0xfd,0x74} } },
            { "Recent",                { 0xae50c081u,0xebd2u,0x438au,{0x86,0x55,0x8a,0x09,0x2e,0x34,0x98,0x7a} } },
            { "Favorites",             { 0x1777f761u,0x68adu,0x4d8au,{0x87,0xbd,0x30,0xb7,0x59,0xfa,0x33,0xdd} } },
            { "Cookies",               { 0x2b0f765du,0xc0e9u,0x4171u,{0x90,0x8e,0x08,0xa6,0x11,0xb8,0x4f,0xf6} } },
            { "History",               { 0xd9dc8a3bu,0xb784u,0x432eu,{0xa7,0x81,0x5a,0x11,0x30,0xa7,0x59,0x63} } },
            { "InternetCache",         { 0x352481e8u,0x33beu,0x4251u,{0xba,0x85,0x60,0x07,0xca,0xed,0xcf,0x9d} } },
            { "CDBurning",             { 0x9e52ab10u,0xf80du,0x49dfu,{0xac,0xb8,0x43,0x30,0xf5,0x68,0x78,0x55} } },
            { "SavedGames",            { 0x4c5c32ffu,0xbb9du,0x43b0u,{0xb5,0xb4,0x2d,0x72,0xe5,0x4e,0xaa,0xa4} } },
            { "UserProfiles",          { 0x0762d272u,0xc50au,0x4bb0u,{0xa3,0x82,0x69,0x7d,0xcd,0x72,0x9b,0x80} } },
            { "CommonStartup",         { 0x82a5ea35u,0xd9cdu,0x47c5u,{0x96,0x29,0xe1,0x5d,0x2f,0x71,0x4e,0x6e} } },
            { "CommonStartMenu",       { 0xa4115719u,0xd62eu,0x491du,{0xaa,0x7c,0xe7,0x4b,0x8b,0xe3,0xb0,0x67} } },
            { "CommonPrograms",        { 0x0139d44eu,0x6afeu,0x49f2u,{0x86,0x90,0x3d,0xaf,0xca,0xe6,0xff,0xb8} } },
            { "CommonAdminTools",      { 0xd0384e7du,0xbac3u,0x4797u,{0x8f,0x14,0xcb,0xa2,0x29,0xb3,0x92,0xb5} } },
            { "ResourceDir",           { 0x8ad10c31u,0x2adbu,0x4296u,{0xa8,0xf7,0xe4,0x70,0x12,0x32,0xc9,0x72} } },
            { "Zero",                  { 0, 0, 0, {0,0,0,0,0,0,0,0} } },
            { "Random",                { 0x11223344u,0x5566u,0x7788u,{0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x02} } }
        };

        if (pSHGKFP) {
            for (size_t i = 0; i < sizeof(folders) / sizeof(folders[0]); i++) {
                PWSTR path = NULL;
                HRESULT hr = 0;
                snprintf(key, sizeof(key), "SHGetKnownFolderPath.%s", folders[i].name);
                SW_TRY_BEGIN();
                    hr = pSHGKFP(&folders[i].id, 0, NULL, &path);
                SW_TRY_END();
                int nonempty = (path && path[0] != 0) ? 1 : 0;
                if (path && pCTMF) pCTMF(path);
                if (_exc) {
                    printf("%s\tstatus=EXC:0x%08lx\tretlen=-\tmutated=0\n",
                           key, (unsigned long)_exc_code);
                } else {
                    printf("%s\thr=0x%08lx\tnonempty=%d\tmutated=0\n",
                           key, (unsigned long)(uint32_t)hr, nonempty);
                }
                SW_TRY_DONE();
            }
        }
    }

    /* 3d. RegGetValueW RRF_RT_* type-filter matrix against disposable HKCU\Software\TitaniaSweep3Tmp */
    {
        typedef LONG (WINAPI *fn_RCK)(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, REGSAM, LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD);
        typedef LONG (WINAPI *fn_RSV)(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
        typedef LONG (WINAPI *fn_RGV)(HKEY, LPCWSTR, LPCWSTR, DWORD, LPDWORD, PVOID, LPDWORD);
        typedef LONG (WINAPI *fn_RC)(HKEY);
        typedef LONG (WINAPI *fn_RDT)(HKEY, LPCWSTR);
        typedef LONG (WINAPI *fn_RDK)(HKEY, LPCWSTR);

        fn_RCK pRCK = (fn_RCK)gpa("advapi32.dll", "RegCreateKeyExW");
        fn_RSV pRSV = (fn_RSV)gpa("advapi32.dll", "RegSetValueExW");
        fn_RGV pRGV = (fn_RGV)gpa("advapi32.dll", "RegGetValueW");
        fn_RC  pRC  = (fn_RC)gpa("advapi32.dll", "RegCloseKey");
        fn_RDT pRDT = (fn_RDT)gpa("advapi32.dll", "RegDeleteTreeW");
        fn_RDK pRDK = (fn_RDK)gpa("advapi32.dll", "RegDeleteKeyW");

        static const WCHAR subkey[] = L"Software\\TitaniaSweep3Tmp";
        HKEY hk = NULL;

        if (pRDT) pRDT(HKEY_CURRENT_USER, subkey);
        else if (pRDK) pRDK(HKEY_CURRENT_USER, subkey);

        if (pRCK && pRSV && pRGV) {
            LONG rc = pRCK(HKEY_CURRENT_USER, subkey, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
            if (rc == 0 && hk) {
                static const WCHAR v_sz[]    = L"hello";
                /* Unset env var keeps expanded length 100% deterministic across machines. */
                static const WCHAR v_expsz[] = L"%TT_UNSET_SWEEP3_VAR%\\x";
                static const DWORD v_dw      = 0x12345678u;
                static const uint64_t v_qw   = 0x1122334455667788ULL;
                static const BYTE  v_bin[6]  = { 1, 2, 3, 4, 5, 6 };
                static const WCHAR v_msz[]   = L"aa\0bb\0";
                static const BYTE  v_none[4] = { 9, 8, 7, 6 };

                pRSV(hk, L"v_sz",    0, REG_SZ,        (const BYTE *)v_sz,    (DWORD)sizeof(v_sz));
                pRSV(hk, L"v_expsz", 0, REG_EXPAND_SZ, (const BYTE *)v_expsz, (DWORD)sizeof(v_expsz));
                pRSV(hk, L"v_dword", 0, REG_DWORD,     (const BYTE *)&v_dw,   (DWORD)sizeof(v_dw));
                pRSV(hk, L"v_qword", 0, REG_QWORD,     (const BYTE *)&v_qw,   (DWORD)sizeof(v_qw));
                pRSV(hk, L"v_bin",   0, REG_BINARY,    v_bin,                 (DWORD)sizeof(v_bin));
                pRSV(hk, L"v_msz",   0, REG_MULTI_SZ,  (const BYTE *)v_msz,   (DWORD)sizeof(v_msz));
                pRSV(hk, L"v_none",  0, REG_NONE,      v_none,                (DWORD)sizeof(v_none));
            }

            static const struct { const char *name; DWORD flags; } filters[] = {
                { "NONE",            0x00000001u },
                { "SZ",              0x00000002u },
                { "EXPAND_SZ",       0x00000004u },
                { "BINARY",          0x00000008u },
                { "DWORD",           0x00000010u },
                { "MULTI_SZ",        0x00000020u },
                { "QWORD",           0x00000040u },
                { "ANY",             0x0000FFFFu },
                { "SZ_NOEXP",        0x10000002u },
                { "EXPSZ_NOEXP",     0x10000004u },
                { "ANY_NOEXP",       0x1000FFFFu },
                { "DWORD_ZEROFAIL",  0x20000010u },
                { "ZERO",            0x00000000u }
            };
            static const struct { const char *name; const WCHAR *wname; } vals[] = {
                { "sz",      L"v_sz" },
                { "expsz",   L"v_expsz" },
                { "dword",   L"v_dword" },
                { "qword",   L"v_qword" },
                { "bin",     L"v_bin" },
                { "msz",     L"v_msz" },
                { "none",    L"v_none" },
                { "missing", L"v_missing" }
            };
            static unsigned char rbuf[128];
            const char *vnames[3] = { "null0", "buf2", "buf64" };
            void *ptrs[3] = { NULL, rbuf, rbuf };
            DWORD lens[3] = { 0, 2, 64 };

            for (size_t f = 0; f < sizeof(filters) / sizeof(filters[0]); f++) {
                for (size_t i = 0; i < sizeof(vals) / sizeof(vals[0]); i++) {
                    for (int v = 0; v < 3; v++) {
                        snprintf(key, sizeof(key), "RegGetValueW.%s.%s.%s",
                                 filters[f].name, vals[i].name, vnames[v]);
                        if (!hk) {
                            printf("%s\tstatus=SKIP_NO_HANDLE\tretlen=-\tmutated=0\n", key);
                            continue;
                        }
                        DWORD typ = RL_SENTINEL;
                        DWORD cb = lens[v];
                        LONG rc = 0;
                        int check_mut = (v > 0);
                        if (check_mut) memset(rbuf, FILL_BYTE, lens[v]);
                        SW_TRY_BEGIN();
                            rc = pRGV(hk, NULL, vals[i].wname, filters[f].flags, &typ, ptrs[v], &cb);
                        SW_TRY_END();
                        int mut = check_mut ? buf_mutated(rbuf, lens[v], FILL_BYTE) : 0;
                        if (_exc) {
                            printf("%s\tstatus=EXC:0x%08lx\tretlen=-\tmutated=%d\n",
                                   key, (unsigned long)_exc_code, mut);
                        } else {
                            char ts[24];
                            if (typ == RL_SENTINEL) snprintf(ts, sizeof(ts), "UNCHANGED");
                            else snprintf(ts, sizeof(ts), "%lu", (unsigned long)typ);
                            printf("%s\trc=0x%08lx\ttype=%s,cb=%lu\tmutated=%d\n",
                                   key, (unsigned long)(uint32_t)rc, ts, (unsigned long)cb, mut);
                        }
                        SW_TRY_DONE();
                    }
                }
            }

            if (hk && pRC) pRC(hk);
            if (pRDT) pRDT(HKEY_CURRENT_USER, subkey);
            else if (pRDK) pRDK(HKEY_CURRENT_USER, subkey);
        }
    }
}

/* =========================================================================
 * Section 4: COM / Variant / Property-Conversion Matrices (oleaut32, propsys)
 * ========================================================================= */
static void run_sec4_com_variants(void)
{
    char key[128];

    typedef HRESULT (WINAPI *fn_CoInitEx)(LPVOID, DWORD);
    typedef void    (WINAPI *fn_CoUninit)(void);
    typedef void    (WINAPI *fn_VarInit)(VARIANT *);
    typedef HRESULT (WINAPI *fn_VarClear)(VARIANT *);
    typedef HRESULT (WINAPI *fn_VarChgEx)(VARIANT *, const VARIANT *, LCID, USHORT, VARTYPE);
    typedef BSTR    (WINAPI *fn_SysAlloc)(const OLECHAR *);
    typedef void    (WINAPI *fn_SysFree)(BSTR);
    typedef HRESULT (WINAPI *fn_PVClear)(PROPVARIANT *);
    typedef HRESULT (WINAPI *fn_PVChg)(PROPVARIANT *, const PROPVARIANT *, int, VARTYPE);

    fn_CoInitEx pCoInit   = (fn_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
    fn_CoUninit pCoUninit = (fn_CoUninit)gpa("ole32.dll", "CoUninitialize");
    fn_VarInit  pVarInit  = (fn_VarInit)gpa("oleaut32.dll", "VariantInit");
    fn_VarClear pVarClear = (fn_VarClear)gpa("oleaut32.dll", "VariantClear");
    fn_VarChgEx pVarChgEx = (fn_VarChgEx)gpa("oleaut32.dll", "VariantChangeTypeEx");
    fn_SysAlloc pSysAlloc = (fn_SysAlloc)gpa("oleaut32.dll", "SysAllocString");
    fn_SysFree  pSysFree  = (fn_SysFree)gpa("oleaut32.dll", "SysFreeString");
    fn_PVClear  pPVClear  = (fn_PVClear)gpa("ole32.dll", "PropVariantClear");
    fn_PVChg    pPVChg    = (fn_PVChg)gpa("propsys.dll", "PropVariantChangeType");

    int com_ok = 0;
    if (pCoInit) {
        HRESULT hr = pCoInit(NULL, 0 /*COINIT_MULTITHREADED*/);
        if (SUCCEEDED(hr)) com_ok = 1;
    }

    /* 4a. VariantChangeTypeEx 18x18 matrix */
    if (pVarInit && pVarClear && pVarChgEx && pSysAlloc && pSysFree) {
        static const char *const src_names[18] = {
            "EMPTY", "NULL", "I2", "I4", "R4", "R8", "CY", "DATE",
            "BSTR_42", "BSTR_bad", "BOOL", "DECIMAL", "I1", "UI1",
            "UI2", "UI4", "I8", "UI8"
        };
        static const struct { const char *name; VARTYPE vt; } dst_vts[18] = {
            { "EMPTY",   VT_EMPTY },
            { "NULL",    VT_NULL },
            { "I2",      VT_I2 },
            { "I4",      VT_I4 },
            { "R4",      VT_R4 },
            { "R8",      VT_R8 },
            { "CY",      VT_CY },
            { "DATE",    VT_DATE },
            { "BSTR",    VT_BSTR },
            { "ERROR",   VT_ERROR },
            { "BOOL",    VT_BOOL },
            { "DECIMAL", VT_DECIMAL },
            { "I1",      VT_I1 },
            { "UI1",     VT_UI1 },
            { "UI2",     VT_UI2 },
            { "UI4",     VT_UI4 },
            { "I8",      VT_I8 },
            { "UI8",     VT_UI8 }
        };

        VARIANT srcs[18];
        for (int i = 0; i < 18; i++) pVarInit(&srcs[i]);

        V_VT(&srcs[0])  = VT_EMPTY;
        V_VT(&srcs[1])  = VT_NULL;
        V_VT(&srcs[2])  = VT_I2;   V_I2(&srcs[2])  = -42;
        V_VT(&srcs[3])  = VT_I4;   V_I4(&srcs[3])  = 42;
        V_VT(&srcs[4])  = VT_R4;   V_R4(&srcs[4])  = 3.5f;
        V_VT(&srcs[5])  = VT_R8;   V_R8(&srcs[5])  = 3.5;
        V_VT(&srcs[6])  = VT_CY;   V_CY(&srcs[6]).int64 = 420000LL;
        V_VT(&srcs[7])  = VT_DATE; V_DATE(&srcs[7]) = 45000.5;
        BSTR b42  = pSysAlloc(L"42");
        BSTR bbad = pSysAlloc(L"bad");
        V_VT(&srcs[8])  = VT_BSTR; V_BSTR(&srcs[8])  = b42;
        V_VT(&srcs[9])  = VT_BSTR; V_BSTR(&srcs[9])  = bbad;
        V_VT(&srcs[10]) = VT_BOOL; V_BOOL(&srcs[10]) = VARIANT_TRUE;
        {
            DECIMAL dec;
            memset(&dec, 0, sizeof(dec));
            dec.Lo64 = 42ULL;
            /* Set DECIMAL payload before V_VT because DECIMAL overlays vt at offset 0. */
            V_DECIMAL(&srcs[11]) = dec;
            V_VT(&srcs[11]) = VT_DECIMAL;
        }
        V_VT(&srcs[12]) = VT_I1;   V_I1(&srcs[12])  = -7;
        V_VT(&srcs[13]) = VT_UI1;  V_UI1(&srcs[13]) = 7u;
        V_VT(&srcs[14]) = VT_UI2;  V_UI2(&srcs[14]) = 42u;
        V_VT(&srcs[15]) = VT_UI4;  V_UI4(&srcs[15]) = 42u;
        V_VT(&srcs[16]) = VT_I8;   V_I8(&srcs[16])  = 42LL;
        V_VT(&srcs[17]) = VT_UI8;  V_UI8(&srcs[17]) = 42ULL;

        for (int s = 0; s < 18; s++) {
            for (int d = 0; d < 18; d++) {
                VARIANT dst;
                pVarInit(&dst);
                HRESULT hr = 0;
                snprintf(key, sizeof(key), "VariantChangeTypeEx.%s.%s",
                         src_names[s], dst_vts[d].name);
                SW_TRY_BEGIN();
                    hr = pVarChgEx(&dst, &srcs[s], 0x0409u, 0, dst_vts[d].vt);
                SW_TRY_END();
                unsigned out_vt = (unsigned)V_VT(&dst);
                if (!_exc) {
                    SW_TRY_BEGIN();
                        pVarClear(&dst);
                    SW_TRY_END();
                    SW_TRY_DONE();
                    printf("%s\thr=0x%08lx\tvt=%u\tmutated=0\n",
                           key, (unsigned long)(uint32_t)hr, out_vt);
                } else {
                    printf("%s\tstatus=EXC:0x%08lx\tretlen=-\tmutated=0\n",
                           key, (unsigned long)_exc_code);
                }
                SW_TRY_DONE();
            }
        }

        if (b42)  pSysFree(b42);
        if (bbad) pSysFree(bbad);
    }

    /* 4b. PropVariantChangeType 10x10 core matrix */
    if (pPVChg && pPVClear) {
        static WCHAR pw_42[]  = L"42";
        static WCHAR pw_bad[] = L"bad";
        static const char *const psrc_names[10] = {
            "EMPTY", "NULL", "I2", "I4", "R8", "BOOL", "UI4", "I8", "LPWSTR_42", "LPWSTR_bad"
        };
        static const struct { const char *name; VARTYPE vt; } pdst_vts[10] = {
            { "EMPTY",  VT_EMPTY },
            { "NULL",   VT_NULL },
            { "I2",     VT_I2 },
            { "I4",     VT_I4 },
            { "R8",     VT_R8 },
            { "BOOL",   VT_BOOL },
            { "UI4",    VT_UI4 },
            { "I8",     VT_I8 },
            { "LPWSTR", VT_LPWSTR },
            { "BSTR",   VT_BSTR }
        };

        PROPVARIANT psrcs[10];
        memset(psrcs, 0, sizeof(psrcs));
        psrcs[0].vt = VT_EMPTY;
        psrcs[1].vt = VT_NULL;
        psrcs[2].vt = VT_I2;     psrcs[2].iVal = -42;
        psrcs[3].vt = VT_I4;     psrcs[3].lVal = 42;
        psrcs[4].vt = VT_R8;     psrcs[4].dblVal = 3.5;
        psrcs[5].vt = VT_BOOL;   psrcs[5].boolVal = VARIANT_TRUE;
        psrcs[6].vt = VT_UI4;    psrcs[6].ulVal = 42u;
        psrcs[7].vt = VT_I8;     psrcs[7].hVal.QuadPart = 42LL;
        psrcs[8].vt = VT_LPWSTR; psrcs[8].pwszVal = pw_42;
        psrcs[9].vt = VT_LPWSTR; psrcs[9].pwszVal = pw_bad;

        for (int s = 0; s < 10; s++) {
            for (int d = 0; d < 10; d++) {
                PROPVARIANT dst;
                memset(&dst, 0, sizeof(dst));
                HRESULT hr = 0;
                snprintf(key, sizeof(key), "PropVariantChangeType.%s.%s",
                         psrc_names[s], pdst_vts[d].name);
                SW_TRY_BEGIN();
                    hr = pPVChg(&dst, &psrcs[s], 0, pdst_vts[d].vt);
                SW_TRY_END();
                unsigned out_vt = (unsigned)dst.vt;
                if (!_exc) {
                    SW_TRY_BEGIN();
                        pPVClear(&dst);
                    SW_TRY_END();
                    SW_TRY_DONE();
                    printf("%s\thr=0x%08lx\tvt=%u\tmutated=0\n",
                           key, (unsigned long)(uint32_t)hr, out_vt);
                } else {
                    printf("%s\tstatus=EXC:0x%08lx\tretlen=-\tmutated=0\n",
                           key, (unsigned long)_exc_code);
                }
                SW_TRY_DONE();
            }
        }
    }

    if (com_ok && pCoUninit) pCoUninit();
}

/* =========================================================================
 * Section 5: RtlNtStatusToDosError & HeapQueryInformation
 * ========================================================================= */
static void run_sec5_ntstatus_heap(void)
{
    char key[128];

    /* 5a. ntdll!RtlNtStatusToDosError */
    {
        typedef ULONG (NTAPI *fn_NTD)(NTSTATUS);
        fn_NTD pNTD = (fn_NTD)gpa("ntdll.dll", "RtlNtStatusToDosError");
        if (pNTD) {
            static const uint32_t extras[] = {
                0xC0000135u, 0xC0000138u, 0xC0000139u, 0xC0000142u, 0xC000014Bu,
                0xC0000185u, 0xC0000194u, 0xC0000202u, 0xC0000205u, 0xC0000207u,
                0xC000020Cu, 0xC0000225u, 0xC0000236u, 0xC000023Cu, 0xC0000241u,
                0xC0000275u, 0xC00002EAu, 0xC0000353u, 0xC0000354u, 0xC0000374u,
                0xC0000409u, 0xC0000428u, 0xC000042Cu, 0xC0000602u, 0xC0000603u,
                0xC0000604u, 0xC0000709u, 0xC0000719u, 0xC0000909u, 0xC0000988u,
                0xC015000Fu, 0xC0190001u, 0xC0220001u, 0xFFFFFFFFu
            };
            static const struct { uint32_t lo, hi; } ranges[] = {
                { 0x00000000u, 0x00000120u },
                { 0x80000001u, 0x80000030u },
                { 0xC0000001u, 0xC0000120u }
            };
            for (size_t r = 0; r < sizeof(ranges) / sizeof(ranges[0]); r++) {
                for (uint32_t s = ranges[r].lo; s <= ranges[r].hi; s++) {
                    ULONG dos = pNTD((NTSTATUS)s);
                    printf("RtlNtStatusToDosError.0x%08lx\tdos=0x%08lx\tretlen=-\tmutated=0\n",
                           (unsigned long)s, (unsigned long)dos);
                }
            }
            for (size_t i = 0; i < sizeof(extras) / sizeof(extras[0]); i++) {
                ULONG dos = pNTD((NTSTATUS)extras[i]);
                printf("RtlNtStatusToDosError.0x%08lx\tdos=0x%08lx\tretlen=-\tmutated=0\n",
                       (unsigned long)extras[i], (unsigned long)dos);
            }
        }
    }

    /* 5b. HeapQueryInformation: cls 0..10 x {priv, proc, null} x {null0, buf4, buf64} */
    {
        typedef BOOL (WINAPI *fn_HQI)(HANDLE, int, PVOID, SIZE_T, PSIZE_T);
        fn_HQI pHQI = (fn_HQI)gpa("kernel32.dll", "HeapQueryInformation");
        HANDLE h_priv = HeapCreate(0, 0, 0);
        if (pHQI) {
            static unsigned char hbuf[64];
            const char *hnames[3] = { "priv", "proc", "null" };
            HANDLE hs[3] = { h_priv, GetProcessHeap(), NULL };
            const char *vnames[3] = { "null0", "buf4", "buf64" };
            void *ptrs[3] = { NULL, hbuf, hbuf };
            SIZE_T lens[3] = { 0, 4, 64 };

            for (int cls = 0; cls <= 10; cls++) {
                for (int h = 0; h < 3; h++) {
                    for (int v = 0; v < 3; v++) {
                        snprintf(key, sizeof(key), "HeapQueryInformation.%d.%s.%s",
                                 cls, hnames[h], vnames[v]);
                        if (h == 0 && !h_priv) {
                            printf("%s\tstatus=SKIP_NO_HANDLE\tretlen=-\tmutated=0\n", key);
                            continue;
                        }
                        SIZE_T rl = (SIZE_T)RL_SENTINEL;
                        BOOL ok = FALSE;
                        DWORD gle = GLE_SENTINEL;
                        int check_mut = (v > 0);
                        /* Zero-fill cls >= 2 so IN/OUT classes (e.g. 2, 5) never see 0xA5 pointers. */
                        unsigned char fill = (cls >= 2) ? 0u : FILL_BYTE;
                        if (check_mut) memset(hbuf, fill, lens[v]);
                        SetLastError(GLE_SENTINEL);
                        SW_TRY_BEGIN();
                            ok = pHQI(hs[h], cls, ptrs[v], lens[v], &rl);
                            gle = GetLastError();
                        SW_TRY_END();
                        int mut = check_mut ? buf_mutated(hbuf, lens[v], fill) : 0;
                        emit_w32(key, _exc, _exc_code, ok, gle, (ULONG_PTR)rl, 0, mut);
                        SW_TRY_DONE();
                    }
                }
            }
        }
        if (h_priv) HeapDestroy(h_priv);
    }
}

/* =========================================================================
 * Section 6: Extra Anti-Cheat Surfaces
 * ========================================================================= */
static void run_sec6_anticheat(void)
{
    static unsigned char buf[256];
    char key[128];
    HANDLE h_bad = (HANDLE)(uintptr_t)0xdeadbeefULL;

    /* 6a. GetProcessMitigationPolicy: cls 0..25 x {self, bad} x {null0, buf4, buf16} */
    {
        typedef BOOL (WINAPI *fn_GPMP)(HANDLE, int, PVOID, SIZE_T);
        fn_GPMP pGPMP = (fn_GPMP)gpa("kernelbase.dll", "GetProcessMitigationPolicy");
        if (!pGPMP) pGPMP = (fn_GPMP)gpa("kernel32.dll", "GetProcessMitigationPolicy");
        if (pGPMP) {
            const char *hnames[2] = { "self", "bad" };
            HANDLE hs[2] = { GetCurrentProcess(), h_bad };
            const char *vnames[3] = { "null0", "buf4", "buf16" };
            void *ptrs[3] = { NULL, buf, buf };
            SIZE_T lens[3] = { 0, 4, 16 };

            for (int cls = 0; cls <= 25; cls++) {
                for (int h = 0; h < 2; h++) {
                    for (int v = 0; v < 3; v++) {
                        BOOL ok = FALSE;
                        DWORD gle = GLE_SENTINEL;
                        int check_mut = (v > 0);
                        if (check_mut) memset(buf, FILL_BYTE, lens[v]);
                        snprintf(key, sizeof(key), "GetProcessMitigationPolicy.%d.%s.%s",
                                 cls, hnames[h], vnames[v]);
                        SetLastError(GLE_SENTINEL);
                        SW_TRY_BEGIN();
                            ok = pGPMP(hs[h], cls, ptrs[v], lens[v]);
                            gle = GetLastError();
                        SW_TRY_END();
                        int mut = check_mut ? buf_mutated(buf, lens[v], FILL_BYTE) : 0;
                        emit_w32(key, _exc, _exc_code, ok, gle, (ULONG_PTR)RL_SENTINEL, 0, mut);
                        SW_TRY_DONE();
                    }
                }
            }
        }
    }

    /* 6b. GetExtendedTcpTable & GetExtendedUdpTable: cls 0..10 x {AF_INET, AF_INET6, AF_BAD} x {null0, buf2} */
    {
        typedef DWORD (WINAPI *fn_GETT)(PVOID, PDWORD, BOOL, ULONG, ULONG, ULONG);
        fn_GETT pTCP = (fn_GETT)gpa("iphlpapi.dll", "GetExtendedTcpTable");
        fn_GETT pUDP = (fn_GETT)gpa("iphlpapi.dll", "GetExtendedUdpTable");
        const char *fnames[2] = { "GetExtendedTcpTable", "GetExtendedUdpTable" };
        fn_GETT fns[2] = { pTCP, pUDP };
        const char *afnames[3] = { "af4", "af6", "af99" };
        ULONG afs[3] = { 2u, 23u, 99u };
        const char *vnames[2] = { "null0", "buf2" };
        void *ptrs[2] = { NULL, buf };
        DWORD lens[2] = { 0, 2 };

        for (int f = 0; f < 2; f++) {
            if (!fns[f]) continue;
            for (ULONG cls = 0; cls <= 10; cls++) {
                for (int a = 0; a < 3; a++) {
                    for (int v = 0; v < 2; v++) {
                        DWORD sz = lens[v];
                        DWORD rc = 0;
                        int check_mut = (v > 0);
                        if (check_mut) memset(buf, FILL_BYTE, lens[v]);
                        snprintf(key, sizeof(key), "%s.%lu.%s.%s",
                                 fnames[f], (unsigned long)cls, afnames[a], vnames[v]);
                        SW_TRY_BEGIN();
                            rc = fns[f](ptrs[v], &sz, FALSE, afs[a], cls, 0);
                        SW_TRY_END();
                        int mut = check_mut ? buf_mutated(buf, lens[v], FILL_BYTE) : 0;
                        if (_exc) {
                            printf("%s\tstatus=EXC:0x%08lx\tretlen=-\tmutated=%d\n",
                                   key, (unsigned long)_exc_code, mut);
                        } else {
                            /* Never emit live socket table byte sizes; collapse to UNCHANGED / 0 / >0. */
                            const char *szs = (rc != 0 && sz == lens[v]) ? "UNCHANGED"
                                            : (sz > 0 ? ">0" : "0");
                            printf("%s\trc=0x%08lx\tsize=%s\tmutated=%d\n",
                                   key, (unsigned long)rc, szs, mut);
                        }
                        SW_TRY_DONE();
                    }
                }
            }
        }
    }

    /* 6c. NtQuerySystemInformationEx: cls 0..255 with NULL/0 + buf4 on {107, 148, 201} x {null0, buf4} */
    {
        typedef NTSTATUS (NTAPI *fn_QSIEx)(ULONG, PVOID, ULONG, PVOID, ULONG, PULONG);
        fn_QSIEx pQSIEx = (fn_QSIEx)gpa("ntdll.dll", "NtQuerySystemInformationEx");
        if (pQSIEx) {
            const char *vnames[2] = { "null0", "buf4" };
            void *ptrs[2] = { NULL, buf };
            ULONG lens[2] = { 0, 4 };

            for (ULONG cls = 0; cls <= 255; cls++) {
                for (int v = 0; v < 2; v++) {
                    ULONG rl = RL_SENTINEL;
                    NTSTATUS st = 0;
                    int check_mut = (v > 0);
                    if (check_mut) memset(buf, FILL_BYTE, lens[v]);
                    snprintf(key, sizeof(key), "NtQuerySystemInformationEx.%lu.in0.%s",
                             (unsigned long)cls, vnames[v]);
                    SW_TRY_BEGIN();
                        st = pQSIEx(cls, NULL, 0, ptrs[v], lens[v], &rl);
                    SW_TRY_END();
                    int mut = check_mut ? buf_mutated(buf, lens[v], FILL_BYTE) : 0;
                    emit_nt(key, _exc, _exc_code, st, (ULONG_PTR)rl, 1, mut);
                    SW_TRY_DONE();
                }
            }

            static const ULONG qclss[3] = { 107u, 148u, 201u };
            ULONG in4 = 0;
            for (int c = 0; c < 3; c++) {
                for (int v = 0; v < 2; v++) {
                    ULONG rl = RL_SENTINEL;
                    NTSTATUS st = 0;
                    int check_mut = (v > 0);
                    if (check_mut) memset(buf, FILL_BYTE, lens[v]);
                    snprintf(key, sizeof(key), "NtQuerySystemInformationEx.%lu.in4.%s",
                             (unsigned long)qclss[c], vnames[v]);
                    SW_TRY_BEGIN();
                        st = pQSIEx(qclss[c], &in4, sizeof(in4), ptrs[v], lens[v], &rl);
                    SW_TRY_END();
                    int mut = check_mut ? buf_mutated(buf, lens[v], FILL_BYTE) : 0;
                    emit_nt(key, _exc, _exc_code, st, (ULONG_PTR)rl, 1, mut);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* 6d. NtQueryDirectoryObject on \Device, \Driver, \BaseNamedObjects, invalid x {null0, buf4, buf16} */
    {
        typedef NTSTATUS (NTAPI *fn_ODO)(PHANDLE, ACCESS_MASK, SW_OBJECT_ATTRIBUTES *);
        typedef NTSTATUS (NTAPI *fn_QDO)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, PULONG, PULONG);
        typedef NTSTATUS (NTAPI *fn_Close)(HANDLE);

        fn_ODO   pODO   = (fn_ODO)gpa("ntdll.dll", "NtOpenDirectoryObject");
        fn_QDO   pQDO   = (fn_QDO)gpa("ntdll.dll", "NtQueryDirectoryObject");
        fn_Close pClose = (fn_Close)gpa("ntdll.dll", "NtClose");

        if (pODO && pQDO) {
            static WCHAR p_dev[] = L"\\Device";
            static WCHAR p_drv[] = L"\\Driver";
            static WCHAR p_bno[] = L"\\BaseNamedObjects";
            const char *dnames[4] = { "Device", "Driver", "BaseNamedObjects", "bad" };
            WCHAR *dpaths[3] = { p_dev, p_drv, p_bno };
            HANDLE dhs[4] = { NULL, NULL, NULL, h_bad };

            for (int d = 0; d < 3; d++) {
                SW_UNICODE_STRING us;
                us.Length = (USHORT)(wcslen(dpaths[d]) * sizeof(WCHAR));
                us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
                us.Buffer = dpaths[d];
                SW_OBJECT_ATTRIBUTES oa;
                memset(&oa, 0, sizeof(oa));
                oa.Length = (ULONG)sizeof(oa);
                oa.ObjectName = &us;
                oa.Attributes = 0x40u; /* OBJ_CASE_INSENSITIVE */
                SW_TRY_BEGIN();
                    pODO(&dhs[d], 0x0001u /*DIRECTORY_QUERY*/, &oa);
                SW_TRY_END();
                SW_TRY_DONE();
            }

            const char *vnames[3] = { "null0", "buf4", "buf16" };
            void *ptrs[3] = { NULL, buf, buf };
            ULONG lens[3] = { 0, 4, 16 };

            for (int d = 0; d < 4; d++) {
                for (int v = 0; v < 3; v++) {
                    snprintf(key, sizeof(key), "NtQueryDirectoryObject.%s.%s", dnames[d], vnames[v]);
                    if (d < 3 && !dhs[d]) {
                        printf("%s\tstatus=SKIP_NO_HANDLE\tretlen=-\tmutated=0\n", key);
                        continue;
                    }
                    ULONG ctx = 0, rl = RL_SENTINEL;
                    NTSTATUS st = 0;
                    int check_mut = (v > 0);
                    if (check_mut) memset(buf, FILL_BYTE, lens[v]);
                    SW_TRY_BEGIN();
                        st = pQDO(dhs[d], ptrs[v], lens[v], TRUE, TRUE, &ctx, &rl);
                    SW_TRY_END();
                    int mut = check_mut ? buf_mutated(buf, lens[v], FILL_BYTE) : 0;
                    emit_nt(key, _exc, _exc_code, st, (ULONG_PTR)rl, 1, mut);
                    SW_TRY_DONE();
                }
            }

            for (int d = 0; d < 3; d++) {
                if (dhs[d]) {
                    if (pClose) pClose(dhs[d]);
                    else CloseHandle(dhs[d]);
                }
            }
        }
    }

    /* 6e. WinVerifyTrust error/action-GUID matrix */
    {
        typedef LONG (WINAPI *fn_WVT)(HWND, GUID *, LPVOID);
        fn_WVT pWVT = (fn_WVT)gpa("wintrust.dll", "WinVerifyTrust");
        if (pWVT) {
            GUID act_v2  = { 0x00aac56bu,0xcd44u,0x11d0u,{0x8c,0xc2,0x00,0xc0,0x4f,0xc2,0x95,0xee} };
            GUID act_bad = { 0x11223344u,0x5566u,0x7788u,{0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x04} };
            HWND no_ui = (HWND)(uintptr_t)-1;

            WCHAR tmp_dir[MAX_PATH];
            WCHAR tmp_file[MAX_PATH];
            int created_tmp = 0;
            tmp_file[0] = 0;
            if (GetTempPathW(MAX_PATH, tmp_dir) > 0) {
                size_t tl = wcslen(tmp_dir);
                if (tl > 0 && tmp_dir[tl - 1] == L'\\') tmp_dir[tl - 1] = 0;
                swprintf(tmp_file, MAX_PATH, L"%ls\\tt_sweep3_wvt_%lu.bin",
                         tmp_dir, (unsigned long)GetCurrentProcessId());
                HANDLE hw = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                        FILE_ATTRIBUTE_NORMAL, NULL);
                if (hw != INVALID_HANDLE_VALUE) {
                    DWORD w = 0;
                    WriteFile(hw, "unsigned_probe_data", 19, &w, NULL);
                    CloseHandle(hw);
                    created_tmp = 1;
                }
            }

            static const WCHAR missing_file[] = L"C:\\TitaniaSweep3NonExistent_00000000.bin";
            const char *cnames[9] = {
                "v2.null_data",
                "bad_guid.unsigned",
                "bad_guid.null_data",
                "null_guid.null_data",
                "v2.missing_file",
                "v2.unsigned_ignore",
                "v2.unsigned_verify",
                "v2.close_no_open",
                "v2.zero_cb"
            };

            for (int c = 0; c < 9; c++) {
                SW_WINTRUST_FILE_INFO fi;
                SW_WINTRUST_DATA wd;
                memset(&fi, 0, sizeof(fi));
                memset(&wd, 0, sizeof(wd));
                fi.cbStruct = (DWORD)sizeof(fi);
                fi.pcwszFilePath = (c == 4) ? missing_file : tmp_file;
                wd.cbStruct = (c == 8) ? 0u : (DWORD)sizeof(wd);
                wd.dwUIChoice = 2u;            /* WTD_UI_NONE */
                wd.fdwRevocationChecks = 0u;   /* WTD_REVOKE_NONE */
                wd.dwUnionChoice = 1u;         /* WTD_CHOICE_FILE */
                wd.u.pFile = &fi;
                wd.dwStateAction = (c == 6) ? 1u /*VERIFY*/ : (c == 7) ? 2u /*CLOSE*/ : 0u /*IGNORE*/;
                wd.dwProvFlags = 0x00001010u;  /* WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE */

                GUID *pg = (c == 1 || c == 2) ? &act_bad : (c == 3) ? NULL : &act_v2;
                void *pd = (c == 0 || c == 2 || c == 3) ? NULL : &wd;

                snprintf(key, sizeof(key), "WinVerifyTrust.%s", cnames[c]);
                if ((c == 1 || c == 5 || c == 6) && !created_tmp) {
                    printf("%s\tstatus=SKIP_NO_FILE\tretlen=-\tmutated=0\n", key);
                    continue;
                }

                LONG st = 0;
                SW_TRY_BEGIN();
                    st = pWVT(no_ui, pg, pd);
                SW_TRY_END();
                emit_nt(key, _exc, _exc_code, (NTSTATUS)st, (ULONG_PTR)RL_SENTINEL, 0, 0);
                if (!_exc && c == 6 && wd.hWVTStateData) {
                    wd.dwStateAction = 2u; /* WTD_STATEACTION_CLOSE */
                    SW_TRY_BEGIN();
                        pWVT(no_ui, &act_v2, &wd);
                    SW_TRY_END();
                    SW_TRY_DONE();
                }
                SW_TRY_DONE();
            }

            if (created_tmp) DeleteFileW(tmp_file);
        }
    }

    /* 6f. AppModel / WinRT (kernelbase) */
    {
        typedef LONG (WINAPI *fn_GCPFN)(UINT32 *, PWSTR);
        typedef LONG (WINAPI *fn_GPFN)(HANDLE, UINT32 *, PWSTR);
        typedef LONG (WINAPI *fn_AppPol)(HANDLE, UINT32 *);

        fn_GCPFN pGCPFN = (fn_GCPFN)gpa("kernelbase.dll", "GetCurrentPackageFullName");
        fn_GPFN  pGPFN  = (fn_GPFN)gpa("kernelbase.dll", "GetPackageFamilyName");

        static WCHAR pbuf[128];
        if (pGCPFN) {
            const char *vnames[2] = { "null0", "buf64" };
            PWSTR ptrs[2] = { NULL, pbuf };
            UINT32 lens[2] = { 0, 64 };
            for (int v = 0; v < 2; v++) {
                UINT32 len = lens[v];
                LONG rc = 0;
                snprintf(key, sizeof(key), "GetCurrentPackageFullName.%s", vnames[v]);
                SW_TRY_BEGIN();
                    rc = pGCPFN(&len, ptrs[v]);
                SW_TRY_END();
                if (_exc) {
                    printf("%s\tstatus=EXC:0x%08lx\tretlen=-\tmutated=0\n",
                           key, (unsigned long)_exc_code);
                } else {
                    printf("%s\trc=0x%08lx\tval=%u\tmutated=0\n",
                           key, (unsigned long)(uint32_t)rc, (unsigned)len);
                }
                SW_TRY_DONE();
            }
        }

        if (pGPFN) {
            const char *cnames[4] = { "self.null0", "self.buf64", "null.null0", "bad.null0" };
            HANDLE hs[4]   = { GetCurrentProcess(), GetCurrentProcess(), NULL, h_bad };
            PWSTR ptrs[4]  = { NULL, pbuf, NULL, NULL };
            UINT32 lens[4] = { 0, 64, 0, 0 };
            for (int c = 0; c < 4; c++) {
                UINT32 len = lens[c];
                LONG rc = 0;
                snprintf(key, sizeof(key), "GetPackageFamilyName.%s", cnames[c]);
                SW_TRY_BEGIN();
                    rc = pGPFN(hs[c], &len, ptrs[c]);
                SW_TRY_END();
                if (_exc) {
                    printf("%s\tstatus=EXC:0x%08lx\tretlen=-\tmutated=0\n",
                           key, (unsigned long)_exc_code);
                } else {
                    printf("%s\trc=0x%08lx\tval=%u\tmutated=0\n",
                           key, (unsigned long)(uint32_t)rc, (unsigned)len);
                }
                SW_TRY_DONE();
            }
        }

        HANDLE h_tok = NULL;
        {
            typedef BOOL (WINAPI *fn_OPT)(HANDLE, DWORD, PHANDLE);
            fn_OPT pOPT = (fn_OPT)gpa("advapi32.dll", "OpenProcessToken");
            if (pOPT) pOPT(GetCurrentProcess(), TOKEN_QUERY, &h_tok);
        }

        static const char *const pol_names[4] = {
            "AppPolicyGetProcessTerminationMethod",
            "AppPolicyGetThreadInitializationType",
            "AppPolicyGetShowDeveloperDiagnostic",
            "AppPolicyGetWindowingModel"
        };
        const char *hnames[4] = { "pseudo_tok", "real_tok", "null", "bad" };
        HANDLE ths[4] = { (HANDLE)(LONG_PTR)-4, h_tok, NULL, h_bad };

        for (int p = 0; p < 4; p++) {
            fn_AppPol pPol = (fn_AppPol)gpa("kernelbase.dll", pol_names[p]);
            if (!pPol) continue;
            for (int h = 0; h < 4; h++) {
                snprintf(key, sizeof(key), "%s.%s", pol_names[p], hnames[h]);
                if (h == 1 && !h_tok) {
                    printf("%s\tstatus=SKIP_NO_HANDLE\tretlen=-\tmutated=0\n", key);
                    continue;
                }
                UINT32 val = RL_SENTINEL;
                LONG rc = 0;
                SW_TRY_BEGIN();
                    rc = pPol(ths[h], &val);
                SW_TRY_END();
                if (_exc) {
                    printf("%s\tstatus=EXC:0x%08lx\tretlen=-\tmutated=0\n",
                           key, (unsigned long)_exc_code);
                } else if (val == RL_SENTINEL) {
                    printf("%s\trc=0x%08lx\tval=UNCHANGED\tmutated=0\n",
                           key, (unsigned long)(uint32_t)rc);
                } else {
                    printf("%s\trc=0x%08lx\tval=%u\tmutated=0\n",
                           key, (unsigned long)(uint32_t)rc, (unsigned)val);
                }
                SW_TRY_DONE();
            }
        }

        if (h_tok) CloseHandle(h_tok);
    }
}

int main(void)
{
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, sweep_veh);
#endif
    disable_dangerous_privileges();

    printf("# sweep3_oracle arch=%s ptr=%zu\n",
           sizeof(void *) == 8 ? "x64" : "x86", sizeof(void *));

    run_sec1_http_tls();
    run_sec2_setupapi();
    run_sec3_nls_folders_reg();
    run_sec4_com_variants();
    run_sec5_ntstatus_heap();
    run_sec6_anticheat();

    fflush(stdout);
    return 0;
}
