/*
 * sweep2_oracle.c — Sweep Pack 2 Deterministic Multi-Domain Oracle
 *
 * Compiles identically with MSVC (cl /nologo /O2 /std:c11, x64 & x86) and
 * MinGW GCC (x86_64/i686-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra).
 *
 * 100% non-destructive, SEH/VEH-guarded, CI-safe even under elevated
 * Administrator tokens (explicitly disables dangerous privileges and only
 * issues failing/non-mutating inputs to Set* APIs).
 *
 * Domains:
 *   1. NT Kernel & Object Syscalls — Part 2 (Registry, Job, Section, Sync,
 *      NtSetInformationFile, NtQuerySecurityObject, NtDuplicate/OpenProc/Thr)
 *   2. Win32 Modern Info-Class Wrappers (File/Process/Thread/Token/CPU/Firmware)
 *   3. Networking (ws2_32 getsockopt/setsockopt/WSAIoctl/ioctlsocket)
 *   4. Windowing / GDI / DWM (Dwm*WindowAttribute, GetWindow/ClassLongPtr,
 *      GetSystemMetrics, SystemParametersInfoW, GetDeviceCaps, RawInput)
 *   5. Crypto (BCrypt/Cert/CryptMsg) & WMI Schema (wbemprox CIMTYPEs)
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

typedef struct _SW_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} SW_UNICODE_STRING;

typedef struct _SW_IO_STATUS_BLOCK {
    union {
        NTSTATUS Status;
        PVOID Pointer;
    } u;
    ULONG_PTR Information;
} SW_IO_STATUS_BLOCK;

typedef struct _SW_OBJECT_ATTRIBUTES {
    ULONG Length;
    HANDLE RootDirectory;
    SW_UNICODE_STRING *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} SW_OBJECT_ATTRIBUTES;

typedef struct _SW_CLIENT_ID {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} SW_CLIENT_ID;

typedef struct _SW_VARIANT {
    WORD vt;
    WORD r1;
    WORD r2;
    WORD r3;
    ULONGLONG d1;
    ULONGLONG d2;
    ULONGLONG d3;
} SW_VARIANT;

#define RL_SENTINEL  0xDEADBEEFu
#define GLE_SENTINEL 0x55AA1234u
#define FILL_BYTE    0xA5u
#define SW_BAD_SOCK  (~(uintptr_t)0)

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

static LONG CALLBACK sweep2_veh(EXCEPTION_POINTERS *ep)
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
#define SW_TRY_DONE()  } while (0)
#else
#define SW_TRY_BEGIN() do { volatile int _exc = 0; volatile DWORD _exc_code = 0; if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1;
#define SW_TRY_END()   g_veh_armed = 0; } else { _exc = 1; _exc_code = g_veh_code; }
#define SW_TRY_DONE()  } while (0)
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
    if (gle == GLE_SENTINEL) snprintf(dst, cap, "UNCHANGED");
    else snprintf(dst, cap, "%lu", (unsigned long)gle);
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

static void emit_w32(const char *key, int exc, DWORD exc_code, const char *st_str,
                     DWORD gle, ULONG_PTR rl, int has_rl, int var_size, int mut, int has_mut)
{
    if (exc) {
        printf("%s\tstatus=EXC:0x%08lx\tgle=-\n", key, (unsigned long)exc_code);
        return;
    }
    char gles[32];
    fmt_gle(gles, sizeof(gles), gle);
    if (has_rl && has_mut) {
        char rls[32];
        fmt_rl(rls, sizeof(rls), rl, var_size);
        printf("%s\tstatus=%s\tgle=%s\tretlen=%s\tmutated=%d\n", key, st_str, gles, rls, mut);
    } else if (has_rl) {
        char rls[32];
        fmt_rl(rls, sizeof(rls), rl, var_size);
        printf("%s\tstatus=%s\tgle=%s\tretlen=%s\n", key, st_str, gles, rls);
    } else if (has_mut) {
        printf("%s\tstatus=%s\tgle=%s\tmutated=%d\n", key, st_str, gles, mut);
    } else {
        printf("%s\tstatus=%s\tgle=%s\n", key, st_str, gles);
    }
}

static void emit_wsa(const char *key, int exc, DWORD exc_code, int rc, int wsa_err,
                     ULONG_PTR optlen, int has_optlen, int var_size)
{
    if (exc) {
        printf("%s\tstatus=EXC:0x%08lx\twsa=-\n", key, (unsigned long)exc_code);
        return;
    }
    char wsas[32];
    if ((DWORD)wsa_err == GLE_SENTINEL) snprintf(wsas, sizeof(wsas), "UNCHANGED");
    else snprintf(wsas, sizeof(wsas), "%d", wsa_err);
    if (has_optlen) {
        char rls[32];
        fmt_rl(rls, sizeof(rls), optlen, var_size);
        printf("%s\tstatus=rc:%d\twsa=%s\tretlen=%s\n", key, rc, wsas, rls);
    } else {
        printf("%s\tstatus=rc:%d\twsa=%s\n", key, rc, wsas);
    }
}

static void emit_hr(const char *key, int exc, DWORD exc_code, HRESULT hr, const char *extra)
{
    if (exc) {
        printf("%s\tstatus=EXC:0x%08lx\n", key, (unsigned long)exc_code);
    } else if (extra && extra[0]) {
        printf("%s\tstatus=0x%08lx\t%s\n", key, (unsigned long)(uint32_t)hr, extra);
    } else {
        printf("%s\tstatus=0x%08lx\n", key, (unsigned long)(uint32_t)hr);
    }
}

/* Disable all 23 dangerous privileges on elevated CI runners so Set* probes cannot mutate state. */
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

static int qtok_is_fixed(ULONG cls)
{
    switch (cls) {
    case 7: case 8: case 9: case 10: case 12: case 14: case 15: case 17:
    case 18: case 19: case 20: case 21: case 23: case 24: case 26: case 27:
    case 29: case 32: case 40: case 42: case 45: case 46: case 47: case 48:
        return 1;
    default:
        return 0;
    }
}

/* Self-contained static X.509 v3 DER certificate (CN=TitaniaSweep2) — zero disk/CSP/time state. */
static const unsigned char k_test_cert_der[] = {
    0x30, 0x82, 0x01, 0xed, 0x30, 0x82, 0x01, 0x56, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x5e,
    0xb0, 0x8a, 0x8d, 0x08, 0x31, 0xf0, 0x76, 0xcc, 0xc6, 0xd1, 0xbb, 0xf0, 0x38, 0xc6, 0x22, 0x1a,
    0x06, 0x5e, 0x73, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
    0x05, 0x00, 0x30, 0x18, 0x31, 0x16, 0x30, 0x14, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0d, 0x54,
    0x69, 0x74, 0x61, 0x6e, 0x69, 0x61, 0x53, 0x77, 0x65, 0x65, 0x70, 0x32, 0x30, 0x20, 0x17, 0x0d,
    0x32, 0x36, 0x31, 0x32, 0x31, 0x33, 0x32, 0x30, 0x31, 0x34, 0x31, 0x39, 0x5a, 0x18, 0x0f, 0x32,
    0x31, 0x32, 0x36, 0x31, 0x31, 0x31, 0x39, 0x32, 0x30, 0x31, 0x34, 0x31, 0x39, 0x5a, 0x30, 0x18,
    0x31, 0x16, 0x30, 0x14, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0d, 0x54, 0x69, 0x74, 0x61, 0x6e,
    0x69, 0x61, 0x53, 0x77, 0x65, 0x65, 0x70, 0x32, 0x30, 0x81, 0x9f, 0x30, 0x0d, 0x06, 0x09, 0x2a,
    0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x81, 0x8d, 0x00, 0x30, 0x81,
    0x89, 0x02, 0x81, 0x81, 0x00, 0xa4, 0x9f, 0x5e, 0x3e, 0xef, 0xa2, 0xbe, 0x03, 0xce, 0x16, 0xa3,
    0x94, 0x8d, 0x16, 0xa9, 0x64, 0x34, 0x53, 0x53, 0xb1, 0x46, 0x87, 0x37, 0x71, 0x75, 0xaa, 0xb0,
    0xbb, 0x75, 0xf2, 0xb6, 0xa8, 0x07, 0x01, 0x92, 0x30, 0x90, 0xea, 0xec, 0xe3, 0x80, 0xfc, 0x1c,
    0xf1, 0x54, 0x7d, 0x23, 0xa8, 0x57, 0xb5, 0xc2, 0xaa, 0xba, 0xc6, 0x41, 0x1c, 0xe7, 0x34, 0x63,
    0xb9, 0x39, 0x94, 0xbf, 0x3e, 0x03, 0xd9, 0x2f, 0xb5, 0x84, 0xed, 0xe8, 0x6a, 0xdd, 0x66, 0x5f,
    0xf9, 0x35, 0x59, 0x9c, 0x7d, 0xf7, 0x12, 0x28, 0x3e, 0x65, 0xcd, 0x94, 0xf3, 0x4c, 0x99, 0x78,
    0x35, 0x70, 0x70, 0x2b, 0x9d, 0xbb, 0x44, 0xa9, 0xfd, 0x18, 0xc6, 0xba, 0x08, 0xf9, 0x61, 0xec,
    0xc1, 0x68, 0x93, 0x31, 0x3a, 0x14, 0xd2, 0xde, 0x41, 0x56, 0xa2, 0x68, 0xdc, 0x83, 0x03, 0x83,
    0x99, 0x2c, 0x9c, 0xed, 0x5d, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x32, 0x30, 0x30, 0x30, 0x1d,
    0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x47, 0x04, 0x3b, 0xd7, 0x41, 0x62, 0xab,
    0xac, 0x9a, 0xdd, 0xae, 0x9f, 0xd5, 0x06, 0x71, 0x13, 0xbc, 0x30, 0x62, 0x55, 0x30, 0x0f, 0x06,
    0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0d,
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x03, 0x81, 0x81,
    0x00, 0x27, 0xa1, 0x82, 0x01, 0x41, 0x16, 0x10, 0x8d, 0xc3, 0xd1, 0xf2, 0x12, 0x9c, 0x6b, 0xe3,
    0xd6, 0x3c, 0xbf, 0xdc, 0x07, 0x2b, 0xae, 0x55, 0x3b, 0x36, 0x39, 0xd0, 0x56, 0x4e, 0xe3, 0x91,
    0x81, 0x73, 0x31, 0x9c, 0x90, 0x18, 0xc3, 0x8b, 0xf9, 0x6c, 0xa7, 0x08, 0xcd, 0x8b, 0xf8, 0xed,
    0x2f, 0x01, 0xcc, 0xc4, 0xf3, 0xe4, 0x30, 0xa9, 0x14, 0x0c, 0xca, 0xa5, 0x78, 0x1d, 0x32, 0x3b,
    0x7b, 0x08, 0xb6, 0xc4, 0xa6, 0xad, 0x3d, 0x66, 0xd9, 0x61, 0x16, 0x7a, 0x3b, 0x6d, 0xed, 0xe9,
    0x47, 0xea, 0x83, 0x0f, 0x59, 0x36, 0xfe, 0xa9, 0xab, 0x07, 0x63, 0xe0, 0x15, 0x19, 0x1f, 0x76,
    0x5a, 0xc0, 0x4b, 0x87, 0x99, 0xb9, 0xb3, 0x00, 0xf3, 0x73, 0x16, 0x5c, 0x2f, 0x17, 0x85, 0x97,
    0x31, 0x1b, 0xf9, 0x09, 0x54, 0x06, 0x18, 0x58, 0x61, 0xe8, 0xc5, 0x53, 0x01, 0xad, 0x70, 0x24,
    0x8d
};

static unsigned char g_buf[512];

/* =========================================================================
 * Section 1: NT Kernel & Object Syscalls — Part 2
 * ========================================================================= */
static void run_sec1_nt(void *unmapped, HANDLE h_file, HANDLE h_ev, HANDLE h_key,
                        HANDLE h_child, DWORD child_pid, DWORD child_tid, const WCHAR *exe_path)
{
    typedef NTSTATUS (NTAPI *fn_QK)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_EK)(HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_QVK)(HANDLE, SW_UNICODE_STRING *, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_EVK)(HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_SIK)(HANDLE, ULONG, PVOID, ULONG);
    typedef NTSTATUS (NTAPI *fn_QJO)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_SJO)(HANDLE, ULONG, PVOID, ULONG);
    typedef NTSTATUS (NTAPI *fn_CSec)(PHANDLE, ACCESS_MASK, SW_OBJECT_ATTRIBUTES *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
    typedef NTSTATUS (NTAPI *fn_QSec)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);
    typedef NTSTATUS (NTAPI *fn_Q5)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_OSym)(PHANDLE, ACCESS_MASK, SW_OBJECT_ATTRIBUTES *);
    typedef NTSTATUS (NTAPI *fn_QSym)(HANDLE, SW_UNICODE_STRING *, PULONG);
    typedef NTSTATUS (NTAPI *fn_SIF)(HANDLE, SW_IO_STATUS_BLOCK *, PVOID, ULONG, ULONG);
    typedef NTSTATUS (NTAPI *fn_QSO)(HANDLE, SECURITY_INFORMATION, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_Dup)(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
    typedef NTSTATUS (NTAPI *fn_OP)(PHANDLE, ACCESS_MASK, SW_OBJECT_ATTRIBUTES *, SW_CLIENT_ID *);

    fn_QK   pQK   = (fn_QK)gpa("ntdll.dll", "NtQueryKey");
    fn_EK   pEK   = (fn_EK)gpa("ntdll.dll", "NtEnumerateKey");
    fn_QVK  pQVK  = (fn_QVK)gpa("ntdll.dll", "NtQueryValueKey");
    fn_EVK  pEVK  = (fn_EVK)gpa("ntdll.dll", "NtEnumerateValueKey");
    fn_SIK  pSIK  = (fn_SIK)gpa("ntdll.dll", "NtSetInformationKey");
    fn_QJO  pQJO  = (fn_QJO)gpa("ntdll.dll", "NtQueryInformationJobObject");
    fn_SJO  pSJO  = (fn_SJO)gpa("ntdll.dll", "NtSetInformationJobObject");
    fn_CSec pCSec = (fn_CSec)gpa("ntdll.dll", "NtCreateSection");
    fn_QSec pQSec = (fn_QSec)gpa("ntdll.dll", "NtQuerySection");
    fn_Q5   pQEv  = (fn_Q5)gpa("ntdll.dll", "NtQueryEvent");
    fn_Q5   pQMut = (fn_Q5)gpa("ntdll.dll", "NtQueryMutant");
    fn_Q5   pQSem = (fn_Q5)gpa("ntdll.dll", "NtQuerySemaphore");
    fn_Q5   pQTmr = (fn_Q5)gpa("ntdll.dll", "NtQueryTimer");
    fn_Q5   pQIoc = (fn_Q5)gpa("ntdll.dll", "NtQueryIoCompletion");
    fn_OSym pOSym = (fn_OSym)gpa("ntdll.dll", "NtOpenSymbolicLinkObject");
    fn_QSym pQSym = (fn_QSym)gpa("ntdll.dll", "NtQuerySymbolicLinkObject");
    fn_SIF  pSIF  = (fn_SIF)gpa("ntdll.dll", "NtSetInformationFile");
    fn_QSO  pQSO  = (fn_QSO)gpa("ntdll.dll", "NtQuerySecurityObject");
    fn_Dup  pDup  = (fn_Dup)gpa("ntdll.dll", "NtDuplicateObject");
    fn_OP   pOP   = (fn_OP)gpa("ntdll.dll", "NtOpenProcess");
    fn_OP   pOT   = (fn_OP)gpa("ntdll.dll", "NtOpenThread");

    HANDLE h_bad = (HANDLE)(uintptr_t)0xdeadbeefULL;
    HANDLE h_job = CreateJobObjectW(NULL, NULL);
    HANDLE h_sec_data = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
    HANDLE h_sec_img = NULL;
    {
        WCHAR img_path[MAX_PATH];
        HMODULE hnt = GetModuleHandleW(L"ntdll.dll");
        if (!hnt || GetModuleFileNameW(hnt, img_path, MAX_PATH) == 0) {
            wcsncpy(img_path, exe_path, MAX_PATH - 1);
            img_path[MAX_PATH - 1] = 0;
        }
        HANDLE hf = CreateFileW(img_path, FILE_READ_DATA | FILE_EXECUTE | SYNCHRONIZE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            if (pCSec) {
                pCSec(&h_sec_img, SECTION_QUERY | SECTION_MAP_READ, NULL, NULL,
                      PAGE_READONLY, SEC_IMAGE, hf);
            }
            if (!h_sec_img) {
                h_sec_img = CreateFileMappingW(hf, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
            }
            CloseHandle(hf);
        }
    }
    HANDLE h_mut  = CreateMutexW(NULL, FALSE, NULL);
    HANDLE h_sem  = CreateSemaphoreW(NULL, 1, 10, NULL);
    HANDLE h_tmr  = CreateWaitableTimerW(NULL, TRUE, NULL);
    HANDLE h_iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    HANDLE h_sym  = NULL;
    if (pOSym) {
        static WCHAR sym1[] = L"\\GLOBAL??\\C:";
        static WCHAR sym2[] = L"\\??\\C:";
        SW_UNICODE_STRING us;
        SW_OBJECT_ATTRIBUTES oa;
        us.Length = (USHORT)(wcslen(sym1) * sizeof(WCHAR));
        us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
        us.Buffer = sym1;
        memset(&oa, 0, sizeof(oa));
        oa.Length = sizeof(oa);
        oa.ObjectName = &us;
        oa.Attributes = 0x40u; /* OBJ_CASE_INSENSITIVE */
        if (pOSym(&h_sym, 1u /* SYMBOLIC_LINK_QUERY */, &oa) != 0) {
            us.Length = (USHORT)(wcslen(sym2) * sizeof(WCHAR));
            us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
            us.Buffer = sym2;
            pOSym(&h_sym, 1u, &oa);
        }
    }

    char key[112];

    /* 1a. Registry syscalls */
    if (pQK) {
        const char *hnames[2] = { "key", "bad" };
        HANDLE hs[2] = { h_key, h_bad };
        const char *vnames[3] = { "null0", "buf4", "buf256" };
        void *ptrs[3] = { NULL, g_buf, g_buf };
        ULONG lens[3] = { 0, 4, 256 };
        for (ULONG cls = 0; cls <= 12; cls++) {
            int var = (cls == 3); /* KeyNameInformation includes user SID */
            for (int h = 0; h < 2; h++) {
                if (!hs[h]) continue;
                for (int v = 0; v < 3; v++) {
                    ULONG rl = RL_SENTINEL;
                    NTSTATUS st = 0;
                    int cm = (v > 0);
                    if (cm) memset(g_buf, FILL_BYTE, lens[v]);
                    snprintf(key, sizeof(key), "NtQueryKey.%lu.%s.%s", (unsigned long)cls, hnames[h], vnames[v]);
                    SW_TRY_BEGIN();
                        st = pQK(hs[h], cls, ptrs[v], lens[v], &rl);
                    SW_TRY_END();
                    emit_nt(key, _exc, _exc_code, st, (ULONG_PTR)rl, var, cm ? buf_mutated(g_buf, lens[v], FILL_BYTE) : 0);
                    SW_TRY_DONE();
                }
            }
        }
    }

    if (pEK) {
        const char *hnames[2] = { "key", "bad" };
        HANDLE hs[2] = { h_key, h_bad };
        const char *vnames[3] = { "null0", "buf4", "buf256" };
        void *ptrs[3] = { NULL, g_buf, g_buf };
        ULONG lens[3] = { 0, 4, 256 };
        for (ULONG cls = 0; cls <= 10; cls++) {
            int var = (cls == 3);
            for (int h = 0; h < 2; h++) {
                if (!hs[h]) continue;
                for (int v = 0; v < 3; v++) {
                    ULONG rl = RL_SENTINEL;
                    NTSTATUS st = 0;
                    int cm = (v > 0);
                    if (cm) memset(g_buf, FILL_BYTE, lens[v]);
                    snprintf(key, sizeof(key), "NtEnumerateKey.%lu.%s.%s", (unsigned long)cls, hnames[h], vnames[v]);
                    SW_TRY_BEGIN();
                        st = pEK(hs[h], 0, cls, ptrs[v], lens[v], &rl);
                    SW_TRY_END();
                    emit_nt(key, _exc, _exc_code, st, (ULONG_PTR)rl, var, cm ? buf_mutated(g_buf, lens[v], FILL_BYTE) : 0);
                    SW_TRY_DONE();
                }
            }
        }
    }

    if (pQVK) {
        static WCHAR vname_w[] = L"Val";
        SW_UNICODE_STRING uval = { 6, 8, vname_w };
        const char *hnames[2] = { "key", "bad" };
        HANDLE hs[2] = { h_key, h_bad };
        const char *vnames[3] = { "null0", "buf4", "buf256" };
        void *ptrs[3] = { NULL, g_buf, g_buf };
        ULONG lens[3] = { 0, 4, 256 };
        for (ULONG cls = 0; cls <= 10; cls++) {
            for (int h = 0; h < 2; h++) {
                if (!hs[h]) continue;
                for (int v = 0; v < 3; v++) {
                    ULONG rl = RL_SENTINEL;
                    NTSTATUS st = 0;
                    int cm = (v > 0);
                    if (cm) memset(g_buf, FILL_BYTE, lens[v]);
                    snprintf(key, sizeof(key), "NtQueryValueKey.%lu.%s.%s", (unsigned long)cls, hnames[h], vnames[v]);
                    SW_TRY_BEGIN();
                        st = pQVK(hs[h], &uval, cls, ptrs[v], lens[v], &rl);
                    SW_TRY_END();
                    emit_nt(key, _exc, _exc_code, st, (ULONG_PTR)rl, 0, cm ? buf_mutated(g_buf, lens[v], FILL_BYTE) : 0);
                    SW_TRY_DONE();
                }
            }
        }
    }

    if (pEVK) {
        const char *hnames[2] = { "key", "bad" };
        HANDLE hs[2] = { h_key, h_bad };
        const char *vnames[3] = { "null0", "buf4", "buf256" };
        void *ptrs[3] = { NULL, g_buf, g_buf };
        ULONG lens[3] = { 0, 4, 256 };
        for (ULONG cls = 0; cls <= 10; cls++) {
            for (int h = 0; h < 2; h++) {
                if (!hs[h]) continue;
                for (int v = 0; v < 3; v++) {
                    ULONG rl = RL_SENTINEL;
                    NTSTATUS st = 0;
                    int cm = (v > 0);
                    if (cm) memset(g_buf, FILL_BYTE, lens[v]);
                    snprintf(key, sizeof(key), "NtEnumerateValueKey.%lu.%s.%s", (unsigned long)cls, hnames[h], vnames[v]);
                    SW_TRY_BEGIN();
                        st = pEVK(hs[h], 0, cls, ptrs[v], lens[v], &rl);
                    SW_TRY_END();
                    emit_nt(key, _exc, _exc_code, st, (ULONG_PTR)rl, 0, cm ? buf_mutated(g_buf, lens[v], FILL_BYTE) : 0);
                    SW_TRY_DONE();
                }
            }
        }
    }

    if (pSIK) {
        const char *vnames[3] = { "key.null0", "key.unmapped1", "bad.buf4" };
        HANDLE hs[3] = { h_key, h_key, h_bad };
        void *ptrs[3] = { NULL, unmapped, g_buf };
        ULONG lens[3] = { 0, 1, 4 };
        for (ULONG cls = 0; cls <= 10; cls++) {
            for (int v = 0; v < 3; v++) {
                if (!hs[v]) continue;
                NTSTATUS st = 0;
                if (v == 2) memset(g_buf, 0, 4);
                snprintf(key, sizeof(key), "NtSetInformationKey.%lu.%s", (unsigned long)cls, vnames[v]);
                SW_TRY_BEGIN();
                    st = pSIK(hs[v], cls, ptrs[v], lens[v]);
                SW_TRY_END();
                emit_nt(key, _exc, _exc_code, st, (ULONG_PTR)RL_SENTINEL, 0, 0);
                SW_TRY_DONE();
            }
        }
    }

    /* 1b. Job Object syscalls */
    if (pQJO) {
        const char *hnames[2] = { "job", "bad" };
        HANDLE hs[2] = { h_job, h_bad };
        const char *vnames[3] = { "null0", "buf4", "buf64" };
        void *ptrs[3] = { NULL, g_buf, g_buf };
        ULONG lens[3] = { 0, 4, 64 };
        for (ULONG cls = 1; cls <= 45; cls++) {
            int var = (cls == 3 || cls == 11 || cls == 14 || cls >= 25);
            for (int h = 0; h < 2; h++) {
                if (!hs[h]) continue;
                for (int v = 0; v < 3; v++) {
                    ULONG rl = RL_SENTINEL;
                    NTSTATUS st = 0;
                    int cm = (v > 0);
                    if (cm) memset(g_buf, FILL_BYTE, lens[v]);
                    snprintf(key, sizeof(key), "NtQueryInformationJobObject.%lu.%s.%s",
                             (unsigned long)cls, hnames[h], vnames[v]);
                    SW_TRY_BEGIN();
                        st = pQJO(hs[h], cls, ptrs[v], lens[v], &rl);
                    SW_TRY_END();
                    emit_nt(key, _exc, _exc_code, st, (ULONG_PTR)rl, var, cm ? buf_mutated(g_buf, lens[v], FILL_BYTE) : 0);
                    SW_TRY_DONE();
                }
            }
        }
    }

    if (pSJO) {
        const char *vnames[3] = { "job.null0", "job.unmapped1", "bad.buf4" };
        HANDLE hs[3] = { h_job, h_job, h_bad };
        void *ptrs[3] = { NULL, unmapped, g_buf };
        ULONG lens[3] = { 0, 1, 4 };
        for (ULONG cls = 1; cls <= 45; cls++) {
            for (int v = 0; v < 3; v++) {
                if (!hs[v]) continue;
                NTSTATUS st = 0;
                if (v == 2) memset(g_buf, 0, 4);
                snprintf(key, sizeof(key), "NtSetInformationJobObject.%lu.%s", (unsigned long)cls, vnames[v]);
                SW_TRY_BEGIN();
                    st = pSJO(hs[v], cls, ptrs[v], lens[v]);
                SW_TRY_END();
                emit_nt(key, _exc, _exc_code, st, (ULONG_PTR)RL_SENTINEL, 0, 0);
                SW_TRY_DONE();
            }
        }
    }

    /* 1c. Section syscalls */
    if (pQSec) {
        const char *hnames[3] = { "data", "img", "bad" };
        HANDLE hs[3] = { h_sec_data, h_sec_img, h_bad };
        const char *vnames[3] = { "null0", "buf4", "buf128" };
        void *ptrs[3] = { NULL, g_buf, g_buf };
        SIZE_T lens[3] = { 0, 4, 128 };
        for (ULONG cls = 0; cls <= 6; cls++) {
            for (int h = 0; h < 3; h++) {
                if (!hs[h]) continue;
                for (int v = 0; v < 3; v++) {
                    SIZE_T rl = (SIZE_T)RL_SENTINEL;
                    NTSTATUS st = 0;
                    int cm = (v > 0);
                    if (cm) memset(g_buf, FILL_BYTE, lens[v]);
                    snprintf(key, sizeof(key), "NtQuerySection.%lu.%s.%s", (unsigned long)cls, hnames[h], vnames[v]);
                    SW_TRY_BEGIN();
                        st = pQSec(hs[h], cls, ptrs[v], lens[v], &rl);
                    SW_TRY_END();
                    emit_nt(key, _exc, _exc_code, st, (ULONG_PTR)rl, 0, cm ? buf_mutated(g_buf, lens[v], FILL_BYTE) : 0);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* 1d. Sync & Object Query syscalls */
    {
        struct { const char *name; fn_Q5 fn; HANDLE h; const char *hname; } syncs[5];
        syncs[0].name = "NtQueryEvent";        syncs[0].fn = pQEv;  syncs[0].h = h_ev;   syncs[0].hname = "ev";
        syncs[1].name = "NtQueryMutant";       syncs[1].fn = pQMut; syncs[1].h = h_mut;  syncs[1].hname = "mut";
        syncs[2].name = "NtQuerySemaphore";    syncs[2].fn = pQSem; syncs[2].h = h_sem;  syncs[2].hname = "sem";
        syncs[3].name = "NtQueryTimer";        syncs[3].fn = pQTmr; syncs[3].h = h_tmr;  syncs[3].hname = "tmr";
        syncs[4].name = "NtQueryIoCompletion"; syncs[4].fn = pQIoc; syncs[4].h = h_iocp; syncs[4].hname = "iocp";
        const char *vnames[3] = { "null0", "buf4", "buf64" };
        void *ptrs[3] = { NULL, g_buf, g_buf };
        ULONG lens[3] = { 0, 4, 64 };
        for (int s = 0; s < 5; s++) {
            if (!syncs[s].fn) continue;
            const char *hnames[2] = { syncs[s].hname, "bad" };
            HANDLE hs[2] = { syncs[s].h, h_bad };
            for (ULONG cls = 0; cls <= 4; cls++) {
                for (int h = 0; h < 2; h++) {
                    if (!hs[h]) continue;
                    for (int v = 0; v < 3; v++) {
                        ULONG rl = RL_SENTINEL;
                        NTSTATUS st = 0;
                        int cm = (v > 0);
                        if (cm) memset(g_buf, FILL_BYTE, lens[v]);
                        snprintf(key, sizeof(key), "%s.%lu.%s.%s",
                                 syncs[s].name, (unsigned long)cls, hnames[h], vnames[v]);
                        SW_TRY_BEGIN();
                            st = syncs[s].fn(hs[h], cls, ptrs[v], lens[v], &rl);
                        SW_TRY_END();
                        emit_nt(key, _exc, _exc_code, st, (ULONG_PTR)rl, 0, cm ? buf_mutated(g_buf, lens[v], FILL_BYTE) : 0);
                        SW_TRY_DONE();
                    }
                }
            }
        }
    }

    if (pQSym) {
        const char *hnames[2] = { "sym", "bad" };
        HANDLE hs[2] = { h_sym, h_bad };
        const char *vnames[3] = { "null0", "buf4", "buf64" };
        USHORT maxlens[3] = { 0, 4, 64 };
        for (int h = 0; h < 2; h++) {
            if (!hs[h]) continue;
            for (int v = 0; v < 3; v++) {
                ULONG rl = RL_SENTINEL;
                NTSTATUS st = 0;
                SW_UNICODE_STRING tgt;
                tgt.Length = 0;
                tgt.MaximumLength = maxlens[v];
                tgt.Buffer = (v == 0) ? NULL : (PWSTR)g_buf;
                int cm = (v > 0);
                if (cm) memset(g_buf, FILL_BYTE, maxlens[v]);
                snprintf(key, sizeof(key), "NtQuerySymbolicLinkObject.%s.%s", hnames[h], vnames[v]);
                SW_TRY_BEGIN();
                    st = pQSym(hs[h], &tgt, &rl);
                SW_TRY_END();
                emit_nt(key, _exc, _exc_code, st, (ULONG_PTR)rl, 1, cm ? buf_mutated(g_buf, maxlens[v], FILL_BYTE) : 0);
                SW_TRY_DONE();
            }
        }
    }

    /* 1e. NtSetInformationFile (non-mutating / failing sizes & bad handle only) */
    if (pSIF) {
        const char *vnames[3] = { "file.null0", "file.unmapped1", "bad.buf4" };
        HANDLE hs[3] = { h_file, h_file, h_bad };
        void *ptrs[3] = { NULL, unmapped, g_buf };
        ULONG lens[3] = { 0, 1, 4 };
        for (ULONG cls = 0; cls <= 75; cls++) {
            for (int v = 0; v < 3; v++) {
                if (!hs[v] || hs[v] == INVALID_HANDLE_VALUE) continue;
                SW_IO_STATUS_BLOCK iosb;
                iosb.u.Status = (NTSTATUS)RL_SENTINEL;
                iosb.Information = (ULONG_PTR)RL_SENTINEL;
                NTSTATUS st = 0;
                if (v == 2) memset(g_buf, 0, 4);
                snprintf(key, sizeof(key), "NtSetInformationFile.%lu.%s", (unsigned long)cls, vnames[v]);
                SW_TRY_BEGIN();
                    st = pSIF(hs[v], &iosb, ptrs[v], lens[v], cls);
                SW_TRY_END();
                emit_nt(key, _exc, _exc_code, st, iosb.Information, 0, 0);
                SW_TRY_DONE();
            }
        }
    }

    /* 1f. NtQuerySecurityObject */
    if (pQSO) {
        static const DWORD masks[9] = { 0u, 1u, 2u, 4u, 7u, 8u, 0x10u, 0x1Fu, 0xFFFFFFFFu };
        const char *hnames[5] = { "ev", "file", "key", "self", "bad" };
        HANDLE hs[5] = { h_ev, h_file, h_key, GetCurrentProcess(), h_bad };
        const char *vnames[3] = { "null0", "buf4", "buf512" };
        void *ptrs[3] = { NULL, g_buf, g_buf };
        ULONG lens[3] = { 0, 4, 512 };
        for (int m = 0; m < 9; m++) {
            for (int h = 0; h < 5; h++) {
                if (h != 3 && (!hs[h] || hs[h] == INVALID_HANDLE_VALUE)) continue;
                for (int v = 0; v < 3; v++) {
                    ULONG rl = RL_SENTINEL;
                    NTSTATUS st = 0;
                    int cm = (v > 0);
                    if (cm) memset(g_buf, FILL_BYTE, lens[v]);
                    snprintf(key, sizeof(key), "NtQuerySecurityObject.0x%lx.%s.%s",
                             (unsigned long)masks[m], hnames[h], vnames[v]);
                    SW_TRY_BEGIN();
                        st = pQSO(hs[h], masks[m], ptrs[v], lens[v], &rl);
                    SW_TRY_END();
                    emit_nt(key, _exc, _exc_code, st, (ULONG_PTR)rl, 1, cm ? buf_mutated(g_buf, lens[v], FILL_BYTE) : 0);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* 1g. NtOpenProcess / NtOpenThread / NtDuplicateObject access-mask & pseudo-handle matrix */
    {
        static const DWORD pmasks[7] = { 0x0400u, 0x1000u, 0x0010u, 0x001FFFFFu, 0x02000000u, 0u, 0x80000000u };
        static const DWORD tmasks[7] = { 0x0040u, 0x0800u, 0x0008u, 0x001FFFFFu, 0x02000000u, 0u, 0x80000000u };
        DWORD self_pid = GetCurrentProcessId();
        DWORD self_tid = GetCurrentThreadId();

        if (pOP) {
            const char *tnames[4] = { "self", "child", "bad", "zero" };
            DWORD pids[4] = { self_pid, child_pid, 0xdeadbeefu, 0u };
            for (int t = 0; t < 4; t++) {
                if (t == 1 && child_pid == 0) continue;
                for (int m = 0; m < 7; m++) {
                    HANDLE hout = NULL;
                    SW_OBJECT_ATTRIBUTES oa;
                    SW_CLIENT_ID cid;
                    memset(&oa, 0, sizeof(oa));
                    oa.Length = sizeof(oa);
                    cid.UniqueProcess = (HANDLE)(uintptr_t)pids[t];
                    cid.UniqueThread = NULL;
                    NTSTATUS st = 0;
                    snprintf(key, sizeof(key), "NtOpenProcess.%s.0x%lx", tnames[t], (unsigned long)pmasks[m]);
                    SW_TRY_BEGIN();
                        st = pOP(&hout, pmasks[m], &oa, &cid);
                    SW_TRY_END();
                    int got = (st >= 0 && hout != NULL) ? 1 : 0;
                    if (st >= 0 && hout) CloseHandle(hout);
                    emit_nt(key, _exc, _exc_code, st, (ULONG_PTR)RL_SENTINEL, 0, got);
                    SW_TRY_DONE();
                }
            }
        }

        if (pOT) {
            const char *tnames[4] = { "self", "child", "bad", "zero" };
            DWORD tids[4] = { self_tid, child_tid, 0xdeadbeefu, 0u };
            for (int t = 0; t < 4; t++) {
                if (t == 1 && child_tid == 0) continue;
                for (int m = 0; m < 7; m++) {
                    HANDLE hout = NULL;
                    SW_OBJECT_ATTRIBUTES oa;
                    SW_CLIENT_ID cid;
                    memset(&oa, 0, sizeof(oa));
                    oa.Length = sizeof(oa);
                    cid.UniqueProcess = NULL;
                    cid.UniqueThread = (HANDLE)(uintptr_t)tids[t];
                    NTSTATUS st = 0;
                    snprintf(key, sizeof(key), "NtOpenThread.%s.0x%lx", tnames[t], (unsigned long)tmasks[m]);
                    SW_TRY_BEGIN();
                        st = pOT(&hout, tmasks[m], &oa, &cid);
                    SW_TRY_END();
                    int got = (st >= 0 && hout != NULL) ? 1 : 0;
                    if (st >= 0 && hout) CloseHandle(hout);
                    emit_nt(key, _exc, _exc_code, st, (ULONG_PTR)RL_SENTINEL, 0, got);
                    SW_TRY_DONE();
                }
            }
        }

        if (pDup) {
            struct { const char *name; HANDLE sp; HANDLE sh; } cases[6];
            cases[0].name = "self.ev";        cases[0].sp = GetCurrentProcess(); cases[0].sh = h_ev;
            cases[1].name = "self.self_proc"; cases[1].sp = GetCurrentProcess(); cases[1].sh = GetCurrentProcess();
            cases[2].name = "self.self_thr";  cases[2].sp = GetCurrentProcess(); cases[2].sh = GetCurrentThread();
            cases[3].name = "self.child";     cases[3].sp = GetCurrentProcess(); cases[3].sh = h_child;
            cases[4].name = "self.bad";       cases[4].sp = GetCurrentProcess(); cases[4].sh = h_bad;
            cases[5].name = "bad.ev";         cases[5].sp = h_bad;               cases[5].sh = h_ev;
            for (int c = 0; c < 6; c++) {
                if (!cases[c].sh) continue;
                for (int m = 0; m < 7; m++) {
                    HANDLE hout = NULL;
                    NTSTATUS st = 0;
                    snprintf(key, sizeof(key), "NtDuplicateObject.%s.0x%lx",
                             cases[c].name, (unsigned long)pmasks[m]);
                    SW_TRY_BEGIN();
                        st = pDup(cases[c].sp, cases[c].sh, GetCurrentProcess(), &hout, pmasks[m], 0, 0);
                    SW_TRY_END();
                    int got = (st >= 0 && hout != NULL) ? 1 : 0;
                    if (st >= 0 && hout && hout != GetCurrentProcess() && hout != GetCurrentThread()) CloseHandle(hout);
                    emit_nt(key, _exc, _exc_code, st, (ULONG_PTR)RL_SENTINEL, 0, got);
                    SW_TRY_DONE();
                }
            }
        }
    }

    if (h_sym) CloseHandle(h_sym);
    if (h_iocp) CloseHandle(h_iocp);
    if (h_tmr) CloseHandle(h_tmr);
    if (h_sem) CloseHandle(h_sem);
    if (h_mut) CloseHandle(h_mut);
    if (h_sec_img) CloseHandle(h_sec_img);
    if (h_sec_data) CloseHandle(h_sec_data);
    if (h_job) CloseHandle(h_job);
}

/* =========================================================================
 * Section 2: Win32 Modern Info-Class Wrappers (kernel32 / kernelbase)
 * ========================================================================= */
static void run_sec2_win32(HANDLE h_file, HANDLE h_pipe, HANDLE h_dir, HANDLE h_tok)
{
    typedef BOOL (WINAPI *fn_GFIBHE)(HANDLE, ULONG, LPVOID, DWORD);
    typedef BOOL (WINAPI *fn_GPI)(HANDLE, ULONG, LPVOID, DWORD);
    typedef BOOL (WINAPI *fn_GTI)(HANDLE, ULONG, LPVOID, DWORD);
    typedef BOOL (WINAPI *fn_GTok)(HANDLE, ULONG, LPVOID, DWORD, PDWORD);
    typedef BOOL (WINAPI *fn_GLPIE)(ULONG, PVOID, PDWORD);
    typedef UINT (WINAPI *fn_GSFT)(DWORD, DWORD, PVOID, DWORD);

    fn_GFIBHE pGFIBHE = (fn_GFIBHE)gpa("kernel32.dll", "GetFileInformationByHandleEx");
    fn_GPI    pGPI    = (fn_GPI)gpa("kernel32.dll", "GetProcessInformation");
    fn_GTI    pGTI    = (fn_GTI)gpa("kernel32.dll", "GetThreadInformation");
    fn_GTok   pGTok   = (fn_GTok)gpa("advapi32.dll", "GetTokenInformation");
    fn_GLPIE  pGLPIE  = (fn_GLPIE)gpa("kernel32.dll", "GetLogicalProcessorInformationEx");
    fn_GSFT   pGSFT   = (fn_GSFT)gpa("kernel32.dll", "GetSystemFirmwareTable");

    HANDLE h_bad = (HANDLE)(uintptr_t)0xdeadbeefULL;
    char key[112];

    /* 2a. GetFileInformationByHandleEx: cls = 0..25 x {file, pipe, dir, bad} x {null0, buf4, buf256} */
    if (pGFIBHE) {
        const char *hnames[4] = { "file", "pipe", "dir", "bad" };
        HANDLE hs[4] = { h_file, h_pipe, h_dir, h_bad };
        const char *vnames[3] = { "null0", "buf4", "buf256" };
        void *ptrs[3] = { NULL, g_buf, g_buf };
        DWORD lens[3] = { 0, 4, 256 };
        for (ULONG cls = 0; cls <= 25; cls++) {
            for (int h = 0; h < 4; h++) {
                if (!hs[h] || hs[h] == INVALID_HANDLE_VALUE) continue;
                for (int v = 0; v < 3; v++) {
                    BOOL ok = FALSE;
                    DWORD gle = GLE_SENTINEL;
                    int cm = (v > 0);
                    if (cm) memset(g_buf, FILL_BYTE, lens[v]);
                    snprintf(key, sizeof(key), "GetFileInformationByHandleEx.%lu.%s.%s",
                             (unsigned long)cls, hnames[h], vnames[v]);
                    SetLastError(GLE_SENTINEL);
                    SW_TRY_BEGIN();
                        ok = pGFIBHE(hs[h], cls, ptrs[v], lens[v]);
                        gle = GetLastError();
                    SW_TRY_END();
                    emit_w32(key, _exc, _exc_code, ok ? "ok:1" : "ok:0", gle,
                             0, 0, 0, cm ? buf_mutated(g_buf, lens[v], FILL_BYTE) : 0, 1);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* 2b. GetProcessInformation: cls = 0..15 x {self, bad} x {null0, buf4, buf64} */
    if (pGPI) {
        const char *hnames[2] = { "self", "bad" };
        HANDLE hs[2] = { GetCurrentProcess(), h_bad };
        const char *vnames[3] = { "null0", "buf4", "buf64" };
        void *ptrs[3] = { NULL, g_buf, g_buf };
        DWORD lens[3] = { 0, 4, 64 };
        for (ULONG cls = 0; cls <= 15; cls++) {
            for (int h = 0; h < 2; h++) {
                for (int v = 0; v < 3; v++) {
                    BOOL ok = FALSE;
                    DWORD gle = GLE_SENTINEL;
                    int cm = (v > 0);
                    if (cm) memset(g_buf, FILL_BYTE, lens[v]);
                    snprintf(key, sizeof(key), "GetProcessInformation.%lu.%s.%s",
                             (unsigned long)cls, hnames[h], vnames[v]);
                    SetLastError(GLE_SENTINEL);
                    SW_TRY_BEGIN();
                        ok = pGPI(hs[h], cls, ptrs[v], lens[v]);
                        gle = GetLastError();
                    SW_TRY_END();
                    emit_w32(key, _exc, _exc_code, ok ? "ok:1" : "ok:0", gle,
                             0, 0, 0, cm ? buf_mutated(g_buf, lens[v], FILL_BYTE) : 0, 1);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* 2c. GetThreadInformation: cls = 0..10 x {self, bad} x {null0, buf4, buf64} */
    if (pGTI) {
        const char *hnames[2] = { "self", "bad" };
        HANDLE hs[2] = { GetCurrentThread(), h_bad };
        const char *vnames[3] = { "null0", "buf4", "buf64" };
        void *ptrs[3] = { NULL, g_buf, g_buf };
        DWORD lens[3] = { 0, 4, 64 };
        for (ULONG cls = 0; cls <= 10; cls++) {
            for (int h = 0; h < 2; h++) {
                for (int v = 0; v < 3; v++) {
                    BOOL ok = FALSE;
                    DWORD gle = GLE_SENTINEL;
                    int cm = (v > 0);
                    if (cm) memset(g_buf, FILL_BYTE, lens[v]);
                    snprintf(key, sizeof(key), "GetThreadInformation.%lu.%s.%s",
                             (unsigned long)cls, hnames[h], vnames[v]);
                    SetLastError(GLE_SENTINEL);
                    SW_TRY_BEGIN();
                        ok = pGTI(hs[h], cls, ptrs[v], lens[v]);
                        gle = GetLastError();
                    SW_TRY_END();
                    emit_w32(key, _exc, _exc_code, ok ? "ok:1" : "ok:0", gle,
                             0, 0, 0, cm ? buf_mutated(g_buf, lens[v], FILL_BYTE) : 0, 1);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* 2d. GetTokenInformation: cls = 0..55 x {tok, bad} x {null0, buf4, buf256} */
    if (pGTok) {
        const char *hnames[2] = { "tok", "bad" };
        HANDLE hs[2] = { h_tok, h_bad };
        const char *vnames[3] = { "null0", "buf4", "buf256" };
        void *ptrs[3] = { NULL, g_buf, g_buf };
        DWORD lens[3] = { 0, 4, 256 };
        for (ULONG cls = 0; cls <= 55; cls++) {
            int var = !qtok_is_fixed(cls);
            for (int h = 0; h < 2; h++) {
                if (!hs[h]) continue;
                for (int v = 0; v < 3; v++) {
                    BOOL ok = FALSE;
                    DWORD gle = GLE_SENTINEL;
                    DWORD rl = RL_SENTINEL;
                    int cm = (v > 0);
                    if (cm) memset(g_buf, FILL_BYTE, lens[v]);
                    snprintf(key, sizeof(key), "GetTokenInformation.%lu.%s.%s",
                             (unsigned long)cls, hnames[h], vnames[v]);
                    SetLastError(GLE_SENTINEL);
                    SW_TRY_BEGIN();
                        ok = pGTok(hs[h], cls, ptrs[v], lens[v], &rl);
                        gle = GetLastError();
                    SW_TRY_END();
                    emit_w32(key, _exc, _exc_code, ok ? "ok:1" : "ok:0", gle,
                             (ULONG_PTR)rl, 1, var, cm ? buf_mutated(g_buf, lens[v], FILL_BYTE) : 0, 1);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* 2e. GetLogicalProcessorInformationEx: Relation = 0..6, 0xFFFF x {null0, buf4} */
    if (pGLPIE) {
        static const ULONG rels[8] = { 0u, 1u, 2u, 3u, 4u, 5u, 6u, 0xFFFFu };
        const char *vnames[2] = { "null0", "buf4" };
        for (int r = 0; r < 8; r++) {
            for (int v = 0; v < 2; v++) {
                BOOL ok = FALSE;
                DWORD gle = GLE_SENTINEL;
                DWORD rl = (v == 0) ? 0u : 4u;
                snprintf(key, sizeof(key), "GetLogicalProcessorInformationEx.%lu.%s",
                         (unsigned long)rels[r], vnames[v]);
                SetLastError(GLE_SENTINEL);
                SW_TRY_BEGIN();
                    ok = pGLPIE(rels[r], (v == 0) ? NULL : g_buf, &rl);
                    gle = GetLastError();
                SW_TRY_END();
                emit_w32(key, _exc, _exc_code, ok ? "ok:1" : "ok:0", gle, (ULONG_PTR)rl, 1, 1, 0, 0);
                SW_TRY_DONE();
            }
        }
    }

    /* 2f. GetSystemFirmwareTable: {'ACPI','RSMB','FIRM','XXXX'} x {0, 0x12345678} x {null0, buf4} */
    if (pGSFT) {
        static const DWORD provs[4] = { 0x41435049u, 0x52534D42u, 0x4649524Du, 0x58585858u };
        static const char *const pnames[4] = { "ACPI", "RSMB", "FIRM", "XXXX" };
        static const DWORD tids[2] = { 0u, 0x12345678u };
        static const char *const tnames[2] = { "0", "0x12345678" };
        const char *vnames[2] = { "null0", "buf4" };
        for (int p = 0; p < 4; p++) {
            for (int t = 0; t < 2; t++) {
                for (int v = 0; v < 2; v++) {
                    UINT ret = 0;
                    DWORD gle = GLE_SENTINEL;
                    snprintf(key, sizeof(key), "GetSystemFirmwareTable.%s.%s.%s",
                             pnames[p], tnames[t], vnames[v]);
                    SetLastError(GLE_SENTINEL);
                    SW_TRY_BEGIN();
                        ret = pGSFT(provs[p], tids[t], (v == 0) ? NULL : g_buf, (v == 0) ? 0u : 4u);
                        gle = GetLastError();
                    SW_TRY_END();
                    emit_w32(key, _exc, _exc_code, ret > 0 ? "ret:>0" : "ret:0", gle, 0, 0, 0, 0, 0);
                    SW_TRY_DONE();
                }
            }
        }
    }
}

/* =========================================================================
 * Section 3: Networking (ws2_32) Socket Option & IOCTL Sweep
 * ========================================================================= */
typedef struct _SW_SOCKOPT_SPEC {
    int level;
    const char *lname;
    int lo;
    int hi;
} SW_SOCKOPT_SPEC;

static void run_sec3_ws2(void *unmapped)
{
    typedef int (WINAPI *fn_WSAStartup)(WORD, void *);
    typedef int (WINAPI *fn_WSACleanup)(void);
    typedef int (WINAPI *fn_WSAGetLastError)(void);
    typedef void (WINAPI *fn_WSASetLastError)(int);
    typedef uintptr_t (WINAPI *fn_socket)(int, int, int);
    typedef int (WINAPI *fn_closesocket)(uintptr_t);
    typedef int (WINAPI *fn_getsockopt)(uintptr_t, int, int, char *, int *);
    typedef int (WINAPI *fn_setsockopt)(uintptr_t, int, int, const char *, int);
    typedef int (WINAPI *fn_ioctlsocket)(uintptr_t, LONG, ULONG *);
    typedef int (WINAPI *fn_WSAIoctl)(uintptr_t, DWORD, PVOID, DWORD, PVOID, DWORD, LPDWORD, PVOID, PVOID);

    fn_WSAStartup      pStart   = (fn_WSAStartup)gpa("ws2_32.dll", "WSAStartup");
    fn_WSACleanup      pClean   = (fn_WSACleanup)gpa("ws2_32.dll", "WSACleanup");
    fn_WSAGetLastError pGetErr  = (fn_WSAGetLastError)gpa("ws2_32.dll", "WSAGetLastError");
    fn_WSASetLastError pSetErr  = (fn_WSASetLastError)gpa("ws2_32.dll", "WSASetLastError");
    fn_socket          pSock    = (fn_socket)gpa("ws2_32.dll", "socket");
    fn_closesocket     pClose   = (fn_closesocket)gpa("ws2_32.dll", "closesocket");
    fn_getsockopt      pGetOpt  = (fn_getsockopt)gpa("ws2_32.dll", "getsockopt");
    fn_setsockopt      pSetOpt  = (fn_setsockopt)gpa("ws2_32.dll", "setsockopt");
    fn_ioctlsocket     pIoctl   = (fn_ioctlsocket)gpa("ws2_32.dll", "ioctlsocket");
    fn_WSAIoctl        pWSAIoct = (fn_WSAIoctl)gpa("ws2_32.dll", "WSAIoctl");

    if (!pStart || !pSock || !pClose || !pGetErr || !pSetErr) return;

    unsigned char wsa[512];
    memset(wsa, 0, sizeof(wsa));
    if (pStart(0x0202u, wsa) != 0) return;

    uintptr_t s_tcp = pSock(2 /* AF_INET */, 1 /* SOCK_STREAM */, 6 /* IPPROTO_TCP */);
    uintptr_t s_udp = pSock(2 /* AF_INET */, 2 /* SOCK_DGRAM */, 17 /* IPPROTO_UDP */);
    uintptr_t socks[3] = { s_tcp, s_udp, SW_BAD_SOCK };
    const char *snames[3] = { "tcp", "udp", "bad" };

    static const SW_SOCKOPT_SPEC specs[] = {
        { 0xFFFF, "SOL_SOCKET",   0x0000, 0x0040 },
        { 0xFFFF, "SOL_SOCKET",   0x1001, 0x1008 },
        { 0xFFFF, "SOL_SOCKET",   0x2000, 0x2006 },
        { 0xFFFF, "SOL_SOCKET",   0x3000, 0x3010 },
        { 0xFFFF, "SOL_SOCKET",   0x7000, 0x7010 },
        { 0,      "IPPROTO_IP",   0,      40     },
        { 6,      "IPPROTO_TCP",  0,      25     },
        { 17,     "IPPROTO_UDP",  0,      15     },
        { 41,     "IPPROTO_IPV6", 0,      40     }
    };
    const size_t n_specs = sizeof(specs) / sizeof(specs[0]);
    char key[112];

    /* 3a. getsockopt FIRST (pure read-only, zero socket mutation) */
    if (pGetOpt) {
        const char *vnames[3] = { "null0", "buf1", "buf64" };
        char *ptrs[3] = { NULL, (char *)g_buf, (char *)g_buf };
        int lens[3] = { 0, 1, 64 };
        for (size_t sp = 0; sp < n_specs; sp++) {
            for (int opt = specs[sp].lo; opt <= specs[sp].hi; opt++) {
                for (int s = 0; s < 3; s++) {
                    if (s < 2 && socks[s] == SW_BAD_SOCK) continue;
                    for (int v = 0; v < 3; v++) {
                        int olen = lens[v];
                        int rc = -99, err = (int)GLE_SENTINEL;
                        if (v > 0) memset(g_buf, 0, (size_t)lens[v]);
                        snprintf(key, sizeof(key), "getsockopt.%s.0x%x.%s.%s",
                                 specs[sp].lname, (unsigned)opt, snames[s], vnames[v]);
                        pSetErr((int)GLE_SENTINEL);
                        SW_TRY_BEGIN();
                            rc = pGetOpt(socks[s], specs[sp].level, opt, ptrs[v], &olen);
                            err = pGetErr();
                        SW_TRY_END();
                        emit_wsa(key, _exc, _exc_code, rc, err,
                                 (olen >= 0) ? (ULONG_PTR)(unsigned)olen : (ULONG_PTR)RL_SENTINEL,
                                 1, (olen > 64));
                        SW_TRY_DONE();
                    }
                }
            }
        }
    }

    /* 3b. setsockopt (failing/non-mutating sizes only: null0, buf1(zero), unmapped4) */
    if (pSetOpt) {
        const char *vnames[3] = { "null0", "buf1", "unmapped4" };
        const char *ptrs[3] = { NULL, (const char *)g_buf, (const char *)unmapped };
        int lens[3] = { 0, 1, 4 };
        for (size_t sp = 0; sp < n_specs; sp++) {
            for (int opt = specs[sp].lo; opt <= specs[sp].hi; opt++) {
                for (int s = 0; s < 3; s++) {
                    if (s < 2 && socks[s] == SW_BAD_SOCK) continue;
                    for (int v = 0; v < 3; v++) {
                        int rc = -99, err = (int)GLE_SENTINEL;
                        if (v == 1) g_buf[0] = 0;
                        snprintf(key, sizeof(key), "setsockopt.%s.0x%x.%s.%s",
                                 specs[sp].lname, (unsigned)opt, snames[s], vnames[v]);
                        pSetErr((int)GLE_SENTINEL);
                        SW_TRY_BEGIN();
                            rc = pSetOpt(socks[s], specs[sp].level, opt, ptrs[v], lens[v]);
                            err = pGetErr();
                        SW_TRY_END();
                        emit_wsa(key, _exc, _exc_code, rc, err, 0, 0, 0);
                        SW_TRY_DONE();
                    }
                }
            }
        }
    }

    /* 3c. WSAIoctl */
    if (pWSAIoct) {
        static const DWORD codes[9] = {
            0x4004667Fu, /* FIONREAD */
            0x8004667Eu, /* FIONBIO */
            0xC8000006u, /* SIO_GET_EXTENSION_FUNCTION_POINTER */
            0x4004747Fu, /* SIO_GET_INTERFACE_LIST */
            0x48000016u, /* SIO_ADDRESS_LIST_QUERY */
            0x9800000Cu, /* SIO_UDP_CONNRESET */
            0x98000004u, /* SIO_KEEPALIVE_VALS */
            0xC8000014u, /* SIO_ROUTING_INTERFACE_QUERY */
            0xdeadbeefu
        };
        static const char *const cnames[9] = {
            "FIONREAD", "FIONBIO", "SIO_GET_EXT_FN", "SIO_GET_IF_LIST",
            "SIO_ADDR_LIST_Q", "SIO_UDP_CONNRESET", "SIO_KEEPALIVE", "SIO_ROUTING_IF_Q", "0xdeadbeef"
        };
        const char *vnames[2] = { "null0", "buf4" };
        for (int c = 0; c < 9; c++) {
            for (int s = 0; s < 3; s++) {
                if (s < 2 && socks[s] == SW_BAD_SOCK) continue;
                for (int v = 0; v < 2; v++) {
                    DWORD cb = RL_SENTINEL;
                    int rc = -99, err = (int)GLE_SENTINEL;
                    if (v == 1) memset(g_buf, 0, 8);
                    snprintf(key, sizeof(key), "WSAIoctl.%s.%s.%s", cnames[c], snames[s], vnames[v]);
                    pSetErr((int)GLE_SENTINEL);
                    SW_TRY_BEGIN();
                        rc = pWSAIoct(socks[s], codes[c],
                                      (v == 0) ? NULL : g_buf, (v == 0) ? 0u : 4u,
                                      (v == 0) ? NULL : (g_buf + 4), (v == 0) ? 0u : 4u,
                                      &cb, NULL, NULL);
                        err = pGetErr();
                    SW_TRY_END();
                    emit_wsa(key, _exc, _exc_code, rc, err, (ULONG_PTR)cb, 1, 1);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* 3d. ioctlsocket */
    if (pIoctl) {
        static const LONG icodes[3] = { (LONG)0x4004667Fu, (LONG)0x8004667Eu, (LONG)0xdeadbeefu };
        static const char *const inames[3] = { "FIONREAD", "FIONBIO", "0xdeadbeef" };
        const char *vnames[2] = { "null", "val0" };
        for (int c = 0; c < 3; c++) {
            for (int s = 0; s < 3; s++) {
                if (s < 2 && socks[s] == SW_BAD_SOCK) continue;
                for (int v = 0; v < 2; v++) {
                    ULONG arg = 0;
                    int rc = -99, err = (int)GLE_SENTINEL;
                    snprintf(key, sizeof(key), "ioctlsocket.%s.%s.%s", inames[c], snames[s], vnames[v]);
                    pSetErr((int)GLE_SENTINEL);
                    SW_TRY_BEGIN();
                        rc = pIoctl(socks[s], icodes[c], (v == 0) ? NULL : &arg);
                        err = pGetErr();
                    SW_TRY_END();
                    emit_wsa(key, _exc, _exc_code, rc, err, 0, 0, 0);
                    SW_TRY_DONE();
                }
            }
        }
    }

    if (s_udp != SW_BAD_SOCK) pClose(s_udp);
    if (s_tcp != SW_BAD_SOCK) pClose(s_tcp);
    if (pClean) pClean();
}

/* =========================================================================
 * Section 4: Windowing / GDI / DWM (user32 / gdi32 / dwmapi)
 * ========================================================================= */
static void run_sec4_win_gdi_dwm(void)
{
    typedef HWND     (WINAPI *fn_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
    typedef BOOL     (WINAPI *fn_DestroyWindow)(HWND);
    typedef HRESULT  (WINAPI *fn_DwmGet)(HWND, DWORD, PVOID, DWORD);
    typedef HRESULT  (WINAPI *fn_DwmSet)(HWND, DWORD, LPCVOID, DWORD);
    typedef LONG_PTR (WINAPI *fn_GetLongPtr)(HWND, int);
    typedef ULONG_PTR (WINAPI *fn_GetClassPtr)(HWND, int);
    typedef int      (WINAPI *fn_GetSysMetrics)(int);
    typedef BOOL     (WINAPI *fn_SPIW)(UINT, UINT, PVOID, UINT);
    typedef HDC      (WINAPI *fn_GetDC)(HWND);
    typedef int      (WINAPI *fn_ReleaseDC)(HWND, HDC);
    typedef int      (WINAPI *fn_GetDevCaps)(HDC, int);
    typedef UINT     (WINAPI *fn_GetRawInfo)(HANDLE, UINT, LPVOID, PUINT);

    fn_CreateWindowExW pCW    = (fn_CreateWindowExW)gpa("user32.dll", "CreateWindowExW");
    fn_DestroyWindow   pDW    = (fn_DestroyWindow)gpa("user32.dll", "DestroyWindow");
    fn_DwmGet          pDwmG  = (fn_DwmGet)gpa("dwmapi.dll", "DwmGetWindowAttribute");
    fn_DwmSet          pDwmS  = (fn_DwmSet)gpa("dwmapi.dll", "DwmSetWindowAttribute");
    fn_GetLongPtr      pGWLP  = (fn_GetLongPtr)gpa("user32.dll",
                                    sizeof(void *) == 8 ? "GetWindowLongPtrW" : "GetWindowLongW");
    fn_GetClassPtr     pGCLP  = (fn_GetClassPtr)gpa("user32.dll",
                                    sizeof(void *) == 8 ? "GetClassLongPtrW" : "GetClassLongW");
    fn_GetSysMetrics   pGSM   = (fn_GetSysMetrics)gpa("user32.dll", "GetSystemMetrics");
    fn_SPIW            pSPI   = (fn_SPIW)gpa("user32.dll", "SystemParametersInfoW");
    fn_GetDC           pGDC   = (fn_GetDC)gpa("user32.dll", "GetDC");
    fn_ReleaseDC       pRDC   = (fn_ReleaseDC)gpa("user32.dll", "ReleaseDC");
    fn_GetDevCaps      pGDCap = (fn_GetDevCaps)gpa("gdi32.dll", "GetDeviceCaps");
    fn_GetRawInfo      pGRaw  = (fn_GetRawInfo)gpa("user32.dll", "GetRawInputDeviceInfoW");

    HWND hwnd = pCW ? pCW(0, L"STATIC", L"TitaniaSweep2", 0x80000000u /* WS_POPUP */,
                          0, 0, 16, 16, NULL, NULL, GetModuleHandleW(NULL), NULL) : NULL;
    HWND hbad = (HWND)(uintptr_t)0xdeadbeefULL;
    char key[112];
    char extra[48];

    /* 4a. DwmGetWindowAttribute & DwmSetWindowAttribute (attr = 0..64) */
    if (pDwmG) {
        const char *hnames[3] = { "hwnd", "null", "bad" };
        HWND hs[3] = { hwnd, NULL, hbad };
        const char *vnames[3] = { "null0", "buf4", "buf16" };
        void *ptrs[3] = { NULL, g_buf, g_buf };
        DWORD lens[3] = { 0, 4, 16 };
        for (DWORD attr = 0; attr <= 64; attr++) {
            for (int h = 0; h < 3; h++) {
                if (h == 0 && !hs[0]) continue;
                for (int v = 0; v < 3; v++) {
                    HRESULT hr = 0;
                    int cm = (v > 0);
                    if (cm) memset(g_buf, FILL_BYTE, lens[v]);
                    snprintf(key, sizeof(key), "DwmGetWindowAttribute.%lu.%s.%s",
                             (unsigned long)attr, hnames[h], vnames[v]);
                    SW_TRY_BEGIN();
                        hr = pDwmG(hs[h], attr, ptrs[v], lens[v]);
                    SW_TRY_END();
                    snprintf(extra, sizeof(extra), "mutated=%d", cm ? buf_mutated(g_buf, lens[v], FILL_BYTE) : 0);
                    emit_hr(key, _exc, _exc_code, hr, extra);
                    SW_TRY_DONE();
                }
            }
        }
    }

    if (pDwmS) {
        const char *vnames[3] = { "hwnd.null0", "hwnd.buf1", "null.buf4" };
        HWND hs[3] = { hwnd, hwnd, NULL };
        void *ptrs[3] = { NULL, g_buf, g_buf };
        DWORD lens[3] = { 0, 1, 4 };
        for (DWORD attr = 0; attr <= 64; attr++) {
            for (int v = 0; v < 3; v++) {
                if (v < 2 && !hwnd) continue;
                HRESULT hr = 0;
                if (v > 0) memset(g_buf, 0, lens[v]);
                snprintf(key, sizeof(key), "DwmSetWindowAttribute.%lu.%s", (unsigned long)attr, vnames[v]);
                SW_TRY_BEGIN();
                    hr = pDwmS(hs[v], attr, ptrs[v], lens[v]);
                SW_TRY_END();
                emit_hr(key, _exc, _exc_code, hr, NULL);
                SW_TRY_DONE();
            }
        }
    }

    /* 4b. GetWindowLongPtrW (-32..+16) & GetClassLongPtrW (-36..+16) x {hwnd, null} */
    if (pGWLP) {
        const char *hnames[2] = { "hwnd", "null" };
        HWND hs[2] = { hwnd, NULL };
        for (int idx = -32; idx <= 16; idx++) {
            for (int h = 0; h < 2; h++) {
                if (h == 0 && !hwnd) continue;
                LONG_PTR val = 0;
                DWORD gle = GLE_SENTINEL;
                snprintf(key, sizeof(key), "GetWindowLongPtrW.%d.%s", idx, hnames[h]);
                SetLastError(GLE_SENTINEL);
                SW_TRY_BEGIN();
                    val = pGWLP(hs[h], idx);
                    gle = GetLastError();
                SW_TRY_END();
                emit_w32(key, _exc, _exc_code, val != 0 ? "nz:1" : "nz:0", gle, 0, 0, 0, 0, 0);
                SW_TRY_DONE();
            }
        }
    }

    if (pGCLP) {
        const char *hnames[2] = { "hwnd", "null" };
        HWND hs[2] = { hwnd, NULL };
        for (int idx = -36; idx <= 16; idx++) {
            for (int h = 0; h < 2; h++) {
                if (h == 0 && !hwnd) continue;
                ULONG_PTR val = 0;
                DWORD gle = GLE_SENTINEL;
                snprintf(key, sizeof(key), "GetClassLongPtrW.%d.%s", idx, hnames[h]);
                SetLastError(GLE_SENTINEL);
                SW_TRY_BEGIN();
                    val = pGCLP(hs[h], idx);
                    gle = GetLastError();
                SW_TRY_END();
                emit_w32(key, _exc, _exc_code, val != 0 ? "nz:1" : "nz:0", gle, 0, 0, 0, 0, 0);
                SW_TRY_DONE();
            }
        }
    }

    /* 4c. GetSystemMetrics (0..105) — nz:0/1 + gle (resolution-independent) */
    if (pGSM) {
        for (int idx = 0; idx <= 105; idx++) {
            int val = 0;
            DWORD gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "GetSystemMetrics.%d", idx);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                val = pGSM(idx);
                gle = GetLastError();
            SW_TRY_END();
            emit_w32(key, _exc, _exc_code, val != 0 ? "nz:1" : "nz:0", gle, 0, 0, 0, 0, 0);
            SW_TRY_DONE();
        }
    }

    /* 4d. SystemParametersInfoW — verified read-only SPI_GET* + invalid actions ONLY */
    if (pSPI) {
        static const UINT actions[] = {
            0x0001u, /* SPI_GETBEEP */
            0x0003u, /* SPI_GETMOUSE */
            0x0005u, /* SPI_GETBORDER */
            0x000Au, /* SPI_GETKEYBOARDSPEED */
            0x000Eu, /* SPI_GETSCREENSAVETIMEOUT */
            0x0010u, /* SPI_GETSCREENSAVEACTIVE */
            0x0012u, /* SPI_GETGRIDGRANULARITY */
            0x0016u, /* SPI_GETKEYBOARDDELAY */
            0x0019u, /* SPI_GETICONTITLEWRAP */
            0x001Bu, /* SPI_GETMENUDROPALIGNMENT */
            0x001Fu, /* SPI_GETICONTITLELOGFONT */
            0x0023u, /* SPI_GETFASTTASKSWITCH */
            0x0026u, /* SPI_GETDRAGFULLWINDOWS */
            0x0029u, /* SPI_GETNONCLIENTMETRICS */
            0x002Bu, /* SPI_GETMINIMIZEDMETRICS */
            0x002Du, /* SPI_GETICONMETRICS */
            0x0030u, /* SPI_GETWORKAREA */
            0x0032u, /* SPI_GETFILTERKEYS */
            0x0034u, /* SPI_GETTOGGLEKEYS */
            0x0036u, /* SPI_GETMOUSEKEYS */
            0x0038u, /* SPI_GETSHOWSOUNDS */
            0x003Au, /* SPI_GETSTICKYKEYS */
            0x003Cu, /* SPI_GETACCESSTIMEOUT */
            0x0040u, /* SPI_GETSOUNDSENTRY */
            0x0042u, /* SPI_GETHIGHCONTRAST */
            0x0044u, /* SPI_GETKEYBOARDPREF */
            0x0046u, /* SPI_GETSCREENREADER */
            0x0048u, /* SPI_GETANIMATION */
            0x004Au, /* SPI_GETFONTSMOOTHING */
            0x0059u, /* SPI_GETDEFAULTINPUTLANG */
            0x005Eu, /* SPI_GETMOUSETRAILS */
            0x005Fu, /* SPI_GETSNAPTODEFBUTTON */
            0x0066u, /* SPI_GETMOUSEHOVERTIME */
            0x0068u, /* SPI_GETWHEELSCROLLLINES */
            0x006Au, /* SPI_GETMENUSHOWDELAY */
            0x0070u, /* SPI_GETMOUSESPEED */
            0x0072u, /* SPI_GETSCREENSAVERRUNNING */
            0x0078u, /* SPI_GETHUNGAPPTIMEOUT */
            0x0000u, /* invalid 0 */
            0x9999u  /* invalid 0x9999 */
        };
        const char *vnames[2] = { "null0", "buf4" };
        for (size_t i = 0; i < sizeof(actions) / sizeof(actions[0]); i++) {
            for (int v = 0; v < 2; v++) {
                BOOL ok = FALSE;
                DWORD gle = GLE_SENTINEL;
                /* g_buf has 512 bytes so struct-writing SPI_GET* actions cannot overflow. */
                if (v == 1) memset(g_buf, FILL_BYTE, sizeof(g_buf));
                snprintf(key, sizeof(key), "SystemParametersInfoW.0x%04x.%s", (unsigned)actions[i], vnames[v]);
                SetLastError(GLE_SENTINEL);
                SW_TRY_BEGIN();
                    ok = pSPI(actions[i], (v == 0) ? 0u : 4u, (v == 0) ? NULL : g_buf, 0u);
                    gle = GetLastError();
                SW_TRY_END();
                emit_w32(key, _exc, _exc_code, ok ? "ok:1" : "ok:0", gle,
                         0, 0, 0, (v == 1) ? buf_mutated(g_buf, 64, FILL_BYTE) : 0, 1);
                SW_TRY_DONE();
            }
        }
    }

    /* 4e. GetDeviceCaps (idx = 0..130 on GetDC(NULL) vs NULL HDC) */
    if (pGDCap) {
        HDC hdc = pGDC ? pGDC(NULL) : NULL;
        const char *hnames[2] = { "screen", "null" };
        HDC hdcs[2] = { hdc, NULL };
        for (int idx = 0; idx <= 130; idx++) {
            for (int h = 0; h < 2; h++) {
                if (h == 0 && !hdc) continue;
                int val = 0;
                DWORD gle = GLE_SENTINEL;
                snprintf(key, sizeof(key), "GetDeviceCaps.%d.%s", idx, hnames[h]);
                SetLastError(GLE_SENTINEL);
                SW_TRY_BEGIN();
                    val = pGDCap(hdcs[h], idx);
                    gle = GetLastError();
                SW_TRY_END();
                char st_s[32];
                if (h == 1 || val == 0 || idx == 2 /* TECHNOLOGY */ ||
                    idx == 12 /* BITSPIXEL */ || idx == 14 /* PLANES */) {
                    snprintf(st_s, sizeof(st_s), "val:%d", val);
                } else {
                    snprintf(st_s, sizeof(st_s), val > 0 ? "nz:1" : "nz:-1");
                }
                emit_w32(key, _exc, _exc_code, st_s, gle, 0, 0, 0, 0, 0);
                SW_TRY_DONE();
            }
        }
        if (hdc && pRDC) pRDC(NULL, hdc);
    }

    /* 4f. GetRawInputDeviceInfoW */
    if (pGRaw) {
        static const UINT cmds[4] = { 0x20000005u, 0x20000007u, 0x2000000Bu, 0xdeadbeefu };
        static const char *const cnames[4] = { "PREPARSEDDATA", "DEVICENAME", "DEVICEINFO", "0xdeadbeef" };
        const char *hnames[2] = { "null", "bad" };
        HANDLE hs[2] = { NULL, (HANDLE)(uintptr_t)0xdeadbeefULL };
        const char *vnames[2] = { "null0", "buf4" };
        for (int c = 0; c < 4; c++) {
            for (int h = 0; h < 2; h++) {
                for (int v = 0; v < 2; v++) {
                    UINT cb = (v == 0) ? 0u : 4u;
                    UINT ret = 0;
                    DWORD gle = GLE_SENTINEL;
                    snprintf(key, sizeof(key), "GetRawInputDeviceInfoW.%s.%s.%s",
                             cnames[c], hnames[h], vnames[v]);
                    SetLastError(GLE_SENTINEL);
                    SW_TRY_BEGIN();
                        ret = pGRaw(hs[h], cmds[c], (v == 0) ? NULL : g_buf, &cb);
                        gle = GetLastError();
                    SW_TRY_END();
                    char st_s[32];
                    snprintf(st_s, sizeof(st_s), "ret:0x%08x", (unsigned)ret);
                    emit_w32(key, _exc, _exc_code, st_s, gle, (ULONG_PTR)cb, 1, 0, 0, 0);
                    SW_TRY_DONE();
                }
            }
        }
    }

    if (hwnd && pDW) pDW(hwnd);
}

/* =========================================================================
 * Section 5: Crypto (bcrypt / crypt32) & WMI Schema (wbemprox)
 * ========================================================================= */
static void run_sec5_crypto_wmi(void)
{
    char key[128];
    char extra[64];

    /* 5a. BCryptGetProperty */
    {
        typedef NTSTATUS (WINAPI *fn_BOpen)(PVOID *, LPCWSTR, LPCWSTR, ULONG);
        typedef NTSTATUS (WINAPI *fn_BClose)(PVOID, ULONG);
        typedef NTSTATUS (WINAPI *fn_BGetP)(PVOID, LPCWSTR, PUCHAR, ULONG, PULONG, ULONG);

        fn_BOpen  pBOpen  = (fn_BOpen)gpa("bcrypt.dll", "BCryptOpenAlgorithmProvider");
        fn_BClose pBClose = (fn_BClose)gpa("bcrypt.dll", "BCryptCloseAlgorithmProvider");
        fn_BGetP  pBGetP  = (fn_BGetP)gpa("bcrypt.dll", "BCryptGetProperty");

        if (pBOpen && pBClose && pBGetP) {
            static const WCHAR *const alg_w[5] = { L"SHA256", L"AES", L"RSA", L"ECDSA_P256", L"RNG" };
            static const char  *const alg_n[6] = { "SHA256", "AES", "RSA", "ECDSA_P256", "RNG", "NULL" };
            static const WCHAR *const prop_w[15] = {
                L"ObjectLength", L"HashDigestLength", L"BlockLength", L"KeyLength",
                L"KeyLengths", L"ChainingMode", L"ChainingModeCBC", L"AlgorithmName",
                L"PaddingSchemes", L"SignatureLength", L"HashBlockLength", L"AuthTagLength",
                L"PrimitiveType", L"ProviderHandle", L"InvalidProp"
            };
            static const char *const prop_n[15] = {
                "ObjectLength", "HashDigestLength", "BlockLength", "KeyLength",
                "KeyLengths", "ChainingMode", "ChainingModeCBC", "AlgorithmName",
                "PaddingSchemes", "SignatureLength", "HashBlockLength", "AuthTagLength",
                "PrimitiveType", "ProviderHandle", "InvalidProp"
            };
            PVOID algs[6] = { NULL, NULL, NULL, NULL, NULL, NULL };
            for (int a = 0; a < 5; a++) {
                pBOpen(&algs[a], alg_w[a], NULL, 0);
            }
            const char *vnames[3] = { "null0", "buf4", "buf128" };
            PUCHAR ptrs[3] = { NULL, g_buf, g_buf };
            ULONG lens[3] = { 0, 4, 128 };
            for (int p = 0; p < 15; p++) {
                for (int a = 0; a < 6; a++) {
                    if (a < 5 && !algs[a]) continue;
                    for (int v = 0; v < 3; v++) {
                        ULONG rl = RL_SENTINEL;
                        NTSTATUS st = 0;
                        int cm = (v > 0);
                        if (cm) memset(g_buf, FILL_BYTE, lens[v]);
                        snprintf(key, sizeof(key), "BCryptGetProperty.%s.%s.%s", prop_n[p], alg_n[a], vnames[v]);
                        SW_TRY_BEGIN();
                            st = pBGetP(algs[a], prop_w[p], ptrs[v], lens[v], &rl, 0);
                        SW_TRY_END();
                        emit_nt(key, _exc, _exc_code, st, (ULONG_PTR)rl, 0, cm ? buf_mutated(g_buf, lens[v], FILL_BYTE) : 0);
                        SW_TRY_DONE();
                    }
                }
            }
            for (int a = 0; a < 5; a++) {
                if (algs[a]) pBClose(algs[a], 0);
            }
        }
    }

    /* 5b. CertGetCertificateContextProperty (prop_id = 0..140) */
    {
        typedef const void *(WINAPI *fn_CertCreate)(DWORD, const BYTE *, DWORD);
        typedef BOOL        (WINAPI *fn_CertFree)(const void *);
        typedef BOOL        (WINAPI *fn_CertGetProp)(const void *, DWORD, void *, DWORD *);

        fn_CertCreate  pCCreate = (fn_CertCreate)gpa("crypt32.dll", "CertCreateCertificateContext");
        fn_CertFree    pCFree   = (fn_CertFree)gpa("crypt32.dll", "CertFreeCertificateContext");
        fn_CertGetProp pCGetP   = (fn_CertGetProp)gpa("crypt32.dll", "CertGetCertificateContextProperty");

        if (pCGetP) {
            const void *pcert = pCCreate ? pCCreate(0x10001u, k_test_cert_der, (DWORD)sizeof(k_test_cert_der)) : NULL;
            const char *hnames[2] = { "cert", "null" };
            const void *hs[2] = { pcert, NULL };
            const char *vnames[3] = { "null0", "buf4", "buf64" };
            void *ptrs[3] = { NULL, g_buf, g_buf };
            DWORD lens[3] = { 0, 4, 64 };
            for (DWORD pid = 0; pid <= 140; pid++) {
                for (int h = 0; h < 2; h++) {
                    if (h == 0 && !pcert) continue;
                    for (int v = 0; v < 3; v++) {
                        DWORD cb = lens[v];
                        BOOL ok = FALSE;
                        DWORD gle = GLE_SENTINEL;
                        if (v > 0) memset(g_buf, FILL_BYTE, lens[v]);
                        snprintf(key, sizeof(key), "CertGetCertificateContextProperty.%lu.%s.%s",
                                 (unsigned long)pid, hnames[h], vnames[v]);
                        SetLastError(GLE_SENTINEL);
                        SW_TRY_BEGIN();
                            ok = pCGetP(hs[h], pid, ptrs[v], &cb);
                            gle = GetLastError();
                        SW_TRY_END();
                        emit_w32(key, _exc, _exc_code, ok ? "ok:1" : "ok:0", gle,
                                 (ULONG_PTR)cb, 1, 0, 0, 0);
                        SW_TRY_DONE();
                    }
                }
            }
            if (pcert && pCFree) pCFree(pcert);
        }
    }

    /* 5c. CryptMsgGetParam (param = 0..40) */
    {
        typedef void *(WINAPI *fn_MsgOpen)(DWORD, DWORD, DWORD, const void *, LPCSTR, void *);
        typedef BOOL  (WINAPI *fn_MsgUpd)(void *, const BYTE *, DWORD, BOOL);
        typedef BOOL  (WINAPI *fn_MsgGetP)(void *, DWORD, DWORD, void *, DWORD *);
        typedef BOOL  (WINAPI *fn_MsgClose)(void *);

        fn_MsgOpen  pMOpen  = (fn_MsgOpen)gpa("crypt32.dll", "CryptMsgOpenToEncode");
        fn_MsgUpd   pMUpd   = (fn_MsgUpd)gpa("crypt32.dll", "CryptMsgUpdate");
        fn_MsgGetP  pMGetP  = (fn_MsgGetP)gpa("crypt32.dll", "CryptMsgGetParam");
        fn_MsgClose pMClose = (fn_MsgClose)gpa("crypt32.dll", "CryptMsgClose");

        if (pMGetP) {
            void *hmsg = pMOpen ? pMOpen(0x10001u, 0, 1u /* CMSG_DATA */, NULL, NULL, NULL) : NULL;
            if (hmsg && pMUpd) pMUpd(hmsg, (const BYTE *)"Titania", 7, TRUE);
            const char *hnames[2] = { "msg", "null" };
            void *hs[2] = { hmsg, NULL };
            const char *vnames[2] = { "null0", "buf4" };
            void *ptrs[2] = { NULL, g_buf };
            DWORD lens[2] = { 0, 4 };
            for (DWORD prm = 0; prm <= 40; prm++) {
                for (int h = 0; h < 2; h++) {
                    if (h == 0 && !hmsg) continue;
                    for (int v = 0; v < 2; v++) {
                        DWORD cb = lens[v];
                        BOOL ok = FALSE;
                        DWORD gle = GLE_SENTINEL;
                        snprintf(key, sizeof(key), "CryptMsgGetParam.%lu.%s.%s",
                                 (unsigned long)prm, hnames[h], vnames[v]);
                        SetLastError(GLE_SENTINEL);
                        SW_TRY_BEGIN();
                            ok = pMGetP(hs[h], prm, 0, ptrs[v], &cb);
                            gle = GetLastError();
                        SW_TRY_END();
                        emit_w32(key, _exc, _exc_code, ok ? "ok:1" : "ok:0", gle,
                                 (ULONG_PTR)cb, 1, 0, 0, 0);
                        SW_TRY_DONE();
                    }
                }
            }
            if (hmsg && pMClose) pMClose(hmsg);
        }
    }

    /* 5d. WMI Schema (wbemprox): 18 core classes x GetObject / GetNames / 27 properties CIMTYPE */
    {
        typedef HRESULT (WINAPI *fn_CoInitEx)(void *, DWORD);
        typedef void    (WINAPI *fn_CoUninit)(void);
        typedef HRESULT (WINAPI *fn_CoCI)(const GUID *, void *, DWORD, const GUID *, void **);
        typedef HRESULT (WINAPI *fn_CoProxy)(void *, DWORD, DWORD, WCHAR *, DWORD, DWORD, void *, DWORD);
        typedef WCHAR  *(WINAPI *fn_SysAlloc)(const WCHAR *);
        typedef void    (WINAPI *fn_SysFree)(WCHAR *);
        typedef HRESULT (WINAPI *fn_VarClear)(SW_VARIANT *);
        typedef HRESULT (WINAPI *fn_SaBound)(void *, UINT, LONG *);
        typedef HRESULT (WINAPI *fn_SaDestroy)(void *);
        typedef ULONG   (WINAPI *fn_Release)(void *);
        typedef HRESULT (WINAPI *fn_WbemConnect)(void *, WCHAR *, WCHAR *, WCHAR *, WCHAR *, LONG, WCHAR *, void *, void **);
        typedef HRESULT (WINAPI *fn_WbemGetObj)(void *, WCHAR *, LONG, void *, void **, void **);
        typedef HRESULT (WINAPI *fn_WbemObjGet)(void *, LPCWSTR, LONG, SW_VARIANT *, LONG *, LONG *);
        typedef HRESULT (WINAPI *fn_WbemGetNames)(void *, LPCWSTR, LONG, SW_VARIANT *, void **);

        static const GUID k_clsid_wbem = { 0x4590f811u, 0x1d3au, 0x11d0u, {0x89,0x1f,0x00,0xaa,0x00,0x4b,0x2e,0x24} };
        static const GUID k_iid_wbem   = { 0xdc12a687u, 0x737fu, 0x11cfu, {0x88,0x4d,0x00,0xaa,0x00,0x4b,0x2e,0x24} };

        fn_CoInitEx   pCoInit   = (fn_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
        fn_CoUninit   pCoUninit = (fn_CoUninit)gpa("ole32.dll", "CoUninitialize");
        fn_CoCI       pCoCI     = (fn_CoCI)gpa("ole32.dll", "CoCreateInstance");
        fn_CoProxy    pProxy    = (fn_CoProxy)gpa("ole32.dll", "CoSetProxyBlanket");
        fn_SysAlloc   pSysAlloc = (fn_SysAlloc)gpa("oleaut32.dll", "SysAllocString");
        fn_SysFree    pSysFree  = (fn_SysFree)gpa("oleaut32.dll", "SysFreeString");
        fn_VarClear   pVC       = (fn_VarClear)gpa("oleaut32.dll", "VariantClear");
        fn_SaBound    pSaLB     = (fn_SaBound)gpa("oleaut32.dll", "SafeArrayGetLBound");
        fn_SaBound    pSaUB     = (fn_SaBound)gpa("oleaut32.dll", "SafeArrayGetUBound");
        fn_SaDestroy  pSaDest   = (fn_SaDestroy)gpa("oleaut32.dll", "SafeArrayDestroy");

        if (pCoInit && pCoCI && pSysAlloc && pSysFree) {
            HRESULT co = pCoInit(NULL, 2u /* COINIT_MULTITHREADED */);
            if (co == (HRESULT)0x80010106u /* RPC_E_CHANGED_MODE */) {
                co = S_FALSE;
            }
            void *loc = NULL;
            void *svc = NULL;
            HRESULT hr_c = E_FAIL;
            WCHAR *ns = pSysAlloc(L"ROOT\\CIMV2");
            SW_TRY_BEGIN();
                hr_c = pCoCI(&k_clsid_wbem, NULL, 1u, &k_iid_wbem, &loc);
                if (SUCCEEDED(hr_c) && loc) {
                    void **vt = *(void ***)loc;
                    hr_c = ((fn_WbemConnect)vt[3])(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
                    if (SUCCEEDED(hr_c) && svc && pProxy) {
                        pProxy(svc, 10u, 0u, NULL, 3u, 3u, NULL, 0u);
                    }
                }
            SW_TRY_END();
            pSysFree(ns);
            emit_hr("WMI.Connect.ROOT_CIMV2", _exc, _exc_code, hr_c, NULL);
            SW_TRY_DONE();

            static const char *const cls_a[18] = {
                "Win32_Process", "Win32_Service", "Win32_SystemDriver", "Win32_OperatingSystem",
                "Win32_ComputerSystem", "Win32_BIOS", "Win32_BaseBoard", "Win32_Processor",
                "Win32_DiskDrive", "Win32_PhysicalMemory", "Win32_VideoController",
                "Win32_NetworkAdapterConfiguration", "Win32_PnPEntity", "Win32_LogicalDisk",
                "Win32_DesktopMonitor", "Win32_SoundDevice", "Win32_ComputerSystemProduct",
                "Win32_TimeZone"
            };
            static const WCHAR *const cls_w[18] = {
                L"Win32_Process", L"Win32_Service", L"Win32_SystemDriver", L"Win32_OperatingSystem",
                L"Win32_ComputerSystem", L"Win32_BIOS", L"Win32_BaseBoard", L"Win32_Processor",
                L"Win32_DiskDrive", L"Win32_PhysicalMemory", L"Win32_VideoController",
                L"Win32_NetworkAdapterConfiguration", L"Win32_PnPEntity", L"Win32_LogicalDisk",
                L"Win32_DesktopMonitor", L"Win32_SoundDevice", L"Win32_ComputerSystemProduct",
                L"Win32_TimeZone"
            };
            static const char *const prp_a[27] = {
                "Name", "Caption", "Description", "ProcessId", "ParentProcessId",
                "ExecutablePath", "CommandLine", "CreationDate", "PathName", "State",
                "StartMode", "Status", "SerialNumber", "Manufacturer", "Product",
                "Version", "BuildNumber", "UUID", "AdapterRAM", "MACAddress",
                "Size", "Capacity", "NumberOfCores", "PNPDeviceID", "DeviceID",
                "SystemDirectory", "OSArchitecture"
            };
            static const WCHAR *const prp_w[27] = {
                L"Name", L"Caption", L"Description", L"ProcessId", L"ParentProcessId",
                L"ExecutablePath", L"CommandLine", L"CreationDate", L"PathName", L"State",
                L"StartMode", L"Status", L"SerialNumber", L"Manufacturer", L"Product",
                L"Version", L"BuildNumber", L"UUID", L"AdapterRAM", L"MACAddress",
                L"Size", L"Capacity", L"NumberOfCores", L"PNPDeviceID", L"DeviceID",
                L"SystemDirectory", L"OSArchitecture"
            };

            if (svc) {
                void **svt = *(void ***)svc;
                for (int c = 0; c < 18; c++) {
                    void *obj = NULL;
                    HRESULT hro = E_FAIL;
                    WCHAR *bc = pSysAlloc(cls_w[c]);
                    snprintf(key, sizeof(key), "WMI.GetObject.%s", cls_a[c]);
                    SW_TRY_BEGIN();
                        hro = ((fn_WbemGetObj)svt[6])(svc, bc, 0, NULL, &obj, NULL);
                    SW_TRY_END();
                    pSysFree(bc);
                    emit_hr(key, _exc, _exc_code, hro, NULL);
                    SW_TRY_DONE();

                    if (SUCCEEDED(hro) && obj) {
                        void **ovt = *(void ***)obj;
                        /* GetNames(NULL, WBEM_FLAG_ALWAYS=0, NULL, &sa) */
                        void *sa = NULL;
                        HRESULT hrn = E_FAIL;
                        int has_names = 0;
                        snprintf(key, sizeof(key), "WMI.GetNames.%s", cls_a[c]);
                        SW_TRY_BEGIN();
                            hrn = ((fn_WbemGetNames)ovt[7])(obj, NULL, 0, NULL, &sa);
                            if (SUCCEEDED(hrn) && sa && pSaLB && pSaUB) {
                                LONG lb = 0, ub = -1;
                                if (SUCCEEDED(pSaLB(sa, 1, &lb)) && SUCCEEDED(pSaUB(sa, 1, &ub)) && ub >= lb) {
                                    has_names = 1;
                                }
                            }
                            if (sa && pSaDest) pSaDest(sa);
                        SW_TRY_END();
                        snprintf(extra, sizeof(extra), "names=%s", has_names ? ">0" : "0");
                        emit_hr(key, _exc, _exc_code, hrn, extra);
                        SW_TRY_DONE();

                        for (int p = 0; p < 27; p++) {
                            SW_VARIANT var;
                            LONG cim = 0;
                            HRESULT hrp = E_FAIL;
                            memset(&var, 0, sizeof(var));
                            snprintf(key, sizeof(key), "WMI.Schema.%s.%s", cls_a[c], prp_a[p]);
                            SW_TRY_BEGIN();
                                hrp = ((fn_WbemObjGet)ovt[4])(obj, prp_w[p], 0, &var, &cim, NULL);
                                if (pVC) pVC(&var);
                            SW_TRY_END();
                            snprintf(extra, sizeof(extra), "cim=0x%08lx",
                                     SUCCEEDED(hrp) ? (unsigned long)(uint32_t)cim : 0UL);
                            emit_hr(key, _exc, _exc_code, hrp, extra);
                            SW_TRY_DONE();
                        }
                        ((fn_Release)ovt[2])(obj);
                    }
                }
                ((fn_Release)svt[2])(svc);
            }
            if (loc) {
                void **lvt = *(void ***)loc;
                ((fn_Release)lvt[2])(loc);
            }
            if (co == S_OK && pCoUninit) pCoUninit();
        }
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--sweep2-child") == 0) {
        return 0;
    }
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, sweep2_veh);
#endif
    disable_dangerous_privileges();

    void *unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    if (!unmapped) unmapped = (void *)(uintptr_t)0x10000ULL;

    /* Spawn disposable suspended child process for NtOpenProcess/NtOpenThread/NtDuplicateObject. */
    WCHAR exe_path[MAX_PATH];
    WCHAR cmd_line[MAX_PATH + 32];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    exe_path[0] = 0;
    HANDLE h_child = NULL;
    DWORD child_pid = 0, child_tid = 0;
    if (GetModuleFileNameW(NULL, exe_path, MAX_PATH) > 0) {
        swprintf(cmd_line, sizeof(cmd_line) / sizeof(cmd_line[0]), L"\"%ls\" --sweep2-child", exe_path);
        if (CreateProcessW(exe_path, cmd_line, NULL, NULL, FALSE,
                           CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
            h_child = pi.hProcess;
            child_pid = pi.dwProcessId;
            child_tid = pi.dwThreadId;
        }
    }

    /* Create disposable HKCU\Software\TitaniaSweep2Tmp with 1 subkey & 1 DWORD value. */
    typedef LONG (WINAPI *fn_RegCreateW)(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, REGSAM, LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD);
    typedef LONG (WINAPI *fn_RegSetW)(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *fn_RegClose)(HKEY);
    typedef LONG (WINAPI *fn_RegDelW)(HKEY, LPCWSTR);
    fn_RegCreateW pRCW = (fn_RegCreateW)gpa("advapi32.dll", "RegCreateKeyExW");
    fn_RegSetW    pRSW = (fn_RegSetW)gpa("advapi32.dll", "RegSetValueExW");
    fn_RegClose   pRCl = (fn_RegClose)gpa("advapi32.dll", "RegCloseKey");
    fn_RegDelW    pRDW = (fn_RegDelW)gpa("advapi32.dll", "RegDeleteKeyW");

    HKEY h_key = NULL;
    int created_reg = 0;
    if (pRCW && pRSW && pRCl && pRDW) {
        pRDW(HKEY_CURRENT_USER, L"Software\\TitaniaSweep2Tmp\\Sub");
        pRDW(HKEY_CURRENT_USER, L"Software\\TitaniaSweep2Tmp");
        if (pRCW(HKEY_CURRENT_USER, L"Software\\TitaniaSweep2Tmp", 0, NULL, 0,
                 KEY_ALL_ACCESS, NULL, &h_key, NULL) == 0 && h_key) {
            HKEY h_sub = NULL;
            DWORD dw = 0x12345678u;
            created_reg = 1;
            if (pRCW(h_key, L"Sub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &h_sub, NULL) == 0 && h_sub) {
                pRCl(h_sub);
            }
            pRSW(h_key, L"Val", 0, REG_DWORD, (const BYTE *)&dw, sizeof(dw));
        }
    }

    /* Create disposable event, temp file, temp dir, named pipe, and process token handles. */
    HANDLE h_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    WCHAR tmp_dir[MAX_PATH];
    WCHAR tmp_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    size_t tl = wcslen(tmp_dir);
    if (tl > 0 && tmp_dir[tl - 1] == L'\\') tmp_dir[tl - 1] = 0;
    swprintf(tmp_file, MAX_PATH, L"%ls\\tt_sweep2_tmp_%lu.txt", tmp_dir, (unsigned long)GetCurrentProcessId());
    int created_tmp_file = 0;
    {
        HANDLE hw = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hw != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(hw, "sweep2", 6, &w, NULL);
            CloseHandle(hw);
            created_tmp_file = 1;
        }
    }
    HANDLE h_file = created_tmp_file
                    ? CreateFileW(tmp_file,
                                  FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES |
                                  FILE_WRITE_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL)
                    : INVALID_HANDLE_VALUE;
    WCHAR tmp_sub[MAX_PATH];
    swprintf(tmp_sub, MAX_PATH, L"%ls\\tt_sweep2_dir_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
    int created_tmp_dir = CreateDirectoryW(tmp_sub, NULL) ? 1 : 0;
    HANDLE h_dir  = created_tmp_dir
                    ? CreateFileW(tmp_sub, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                                  OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL)
                    : INVALID_HANDLE_VALUE;
    WCHAR pipe_name[128];
    swprintf(pipe_name, sizeof(pipe_name) / sizeof(pipe_name[0]),
             L"\\\\.\\pipe\\tt_sweep2_pipe_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE h_pipe = CreateNamedPipeW(pipe_name, PIPE_ACCESS_DUPLEX,
                                     PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT,
                                     1, 4096, 4096, 0, NULL);
    HANDLE h_tok = NULL;
    {
        typedef BOOL (WINAPI *fn_OPT)(HANDLE, DWORD, PHANDLE);
        fn_OPT pOPT = (fn_OPT)gpa("advapi32.dll", "OpenProcessToken");
        if (pOPT) pOPT(GetCurrentProcess(), TOKEN_QUERY, &h_tok);
    }

    printf("# sweep2_oracle arch=%s ptr=%zu\n", sizeof(void *) == 8 ? "x64" : "x86", sizeof(void *));

    run_sec1_nt(unmapped, h_file, h_ev, (HANDLE)h_key, h_child, child_pid, child_tid, exe_path);
    run_sec2_win32(h_file, h_pipe, h_dir, h_tok);
    run_sec3_ws2(unmapped);
    run_sec4_win_gdi_dwm();
    run_sec5_crypto_wmi();

    fflush(stdout);

    /* Clean up all disposable resources cleanly. */
    if (h_tok) CloseHandle(h_tok);
    if (h_pipe && h_pipe != INVALID_HANDLE_VALUE) CloseHandle(h_pipe);
    if (h_dir && h_dir != INVALID_HANDLE_VALUE) CloseHandle(h_dir);
    if (created_tmp_dir) RemoveDirectoryW(tmp_sub);
    if (h_file && h_file != INVALID_HANDLE_VALUE) CloseHandle(h_file);
    if (created_tmp_file) DeleteFileW(tmp_file);
    if (h_ev) CloseHandle(h_ev);
    if (h_key && pRCl) pRCl(h_key);
    if (created_reg && pRDW) {
        pRDW(HKEY_CURRENT_USER, L"Software\\TitaniaSweep2Tmp\\Sub");
        pRDW(HKEY_CURRENT_USER, L"Software\\TitaniaSweep2Tmp");
    }
    if (h_child) {
        TerminateProcess(h_child, 0);
        WaitForSingleObject(h_child, 2000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (unmapped && unmapped != (void *)(uintptr_t)0x10000ULL) VirtualFree(unmapped, 0, MEM_RELEASE);
    return 0;
}
