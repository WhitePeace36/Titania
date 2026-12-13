/*
 * sweep5_oracle.c — Stateful NT Creation / I/O / Memory / Thread / Wait / File-Attributes Oracle
 *
 * Covers 8 stateful NT & Win32 matrices:
 *   1. NtCreateFile / NtOpenFile (access x share x disposition x options x targets)
 *   2. NtCreateSection / NtMapViewOfSection / NtUnmapViewOfSection
 *   3. NtReadVirtualMemory / NtWriteVirtualMemory (regions x cross-page x lengths x handles)
 *   4. NtCreateThreadEx (flags x start_addr x AttributeList x handles)
 *   5. NtWaitForSingleObject / NtWaitForMultipleObjects
 *   6. NtCreateKey / NtOpenKey / NtOpenKeyEx (under HKCU\Software\TitaniaSweep5Tmp)
 *   7. NtCreateEvent / NtCreateMutant / NtCreateSemaphore / NtCreateTimer / NtCreateIoCompletion
 *   8. CreateFileW / GetFileAttributesW / GetFileAttributesExW
 *
 * Compiles identically with MSVC (cl /nologo /O2 /std:c11, x64 & x86) and
 * MinGW GCC (x86_64/i686-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra -Werror),
 * with zero extra link libraries beyond default kernel32.
 *
 * 100% deterministic 4-column TSV (<key>\t<status_or_ret>\t<aux>\tmutated=<0|1>),
 * SEH/VEH-guarded, CI-safe (disables 23 dangerous privileges at startup),
 * and cleans up every created file, directory, registry key, thread, and handle.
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

#define RL_SENTINEL  0xDEADBEEFu
#define GLE_SENTINEL 0xCAFEBABEu
#define FILL_BYTE    0xA5u

#define SW_OBJ_CASE_INSENSITIVE 0x00000040u

/* Explicit NT file dispositions & options to avoid MinGW/MSVC header drift. */
#define SW_FILE_SUPERSEDE                0u
#define SW_FILE_OPEN                     1u
#define SW_FILE_CREATE                   2u
#define SW_FILE_OPEN_IF                  3u
#define SW_FILE_OVERWRITE                4u
#define SW_FILE_OVERWRITE_IF             5u

#define SW_FILE_DIRECTORY_FILE           0x00000001u
#define SW_FILE_SYNCHRONOUS_IO_ALERT     0x00000010u
#define SW_FILE_SYNCHRONOUS_IO_NONALERT  0x00000020u
#define SW_FILE_NON_DIRECTORY_FILE       0x00000040u
#define SW_FILE_DELETE_ON_CLOSE          0x00001000u
#define SW_FILE_OPEN_REPARSE_POINT       0x00200000u

/* Explicit section & thread constants. */
#define SW_SEC_IMAGE                     0x01000000u
#define SW_SEC_RESERVE                   0x04000000u
#define SW_SEC_COMMIT                    0x08000000u
#define SW_SEC_NO_CHANGE                 0x00400000u

#define SW_THREAD_CREATE_SUSPENDED       0x00000001u
#define SW_THREAD_SKIP_THREAD_ATTACH     0x00000002u
#define SW_THREAD_HIDE_FROM_DEBUGGER     0x00000004u

#define SW_PS_ATTRIBUTE_CLIENT_ID        0x00010003u

/* Explicit registry constants (avoid winreg.h dependency under LEAN_AND_MEAN). */
#define SW_HKEY_CURRENT_USER             ((HANDLE)(ULONG_PTR)(LONG)0x80000001)
#define SW_KEY_QUERY_VALUE               0x0001u
#define SW_KEY_READ                      0x20019u
#define SW_KEY_WRITE                     0x20006u
#define SW_KEY_CREATE_SUB_KEY            0x0004u
#define SW_KEY_ALL_ACCESS                0xF003Fu
#define SW_REG_OPTION_VOLATILE           0x00000001u
#define SW_REG_OPTION_CREATE_LINK        0x00000002u
#define SW_REG_OPTION_BACKUP_RESTORE     0x00000004u
#define SW_REG_OPTION_OPEN_LINK          0x00000008u

/* Manual NT ABI structs with compile-time layout assertions. */
typedef struct _SW_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} SW_UNICODE_STRING;

typedef struct _SW_OBJECT_ATTRIBUTES {
    ULONG              Length;
    HANDLE             RootDirectory;
    SW_UNICODE_STRING *ObjectName;
    ULONG              Attributes;
    PVOID              SecurityDescriptor;
    PVOID              SecurityQualityOfService;
} SW_OBJECT_ATTRIBUTES;

typedef struct _SW_IO_STATUS_BLOCK {
    union {
        NTSTATUS Status;
        PVOID    Pointer;
    } u;
    ULONG_PTR Information;
} SW_IO_STATUS_BLOCK;

typedef struct _SW_CLIENT_ID {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} SW_CLIENT_ID;

typedef struct _SW_PS_ATTRIBUTE {
    ULONG_PTR Attribute;
    SIZE_T    Size;
    union {
        ULONG_PTR Value;
        PVOID     ValuePtr;
    } u;
    PSIZE_T   ReturnLength;
} SW_PS_ATTRIBUTE;

typedef struct _SW_PS_ATTRIBUTE_LIST_1 {
    SIZE_T          TotalLength;
    SW_PS_ATTRIBUTE Attributes[1];
} SW_PS_ATTRIBUTE_LIST_1;

_Static_assert(sizeof(SW_UNICODE_STRING) == (sizeof(void *) == 8 ? 16u : 8u), "SW_UNICODE_STRING size");
_Static_assert(offsetof(SW_UNICODE_STRING, Buffer) == (sizeof(void *) == 8 ? 8u : 4u), "SW_UNICODE_STRING.Buffer");
_Static_assert(sizeof(SW_OBJECT_ATTRIBUTES) == (sizeof(void *) == 8 ? 48u : 24u), "SW_OBJECT_ATTRIBUTES size");
_Static_assert(offsetof(SW_OBJECT_ATTRIBUTES, ObjectName) == (sizeof(void *) == 8 ? 16u : 8u), "SW_OBJECT_ATTRIBUTES.ObjectName");
_Static_assert(sizeof(SW_IO_STATUS_BLOCK) == (sizeof(void *) == 8 ? 16u : 8u), "SW_IO_STATUS_BLOCK size");
_Static_assert(offsetof(SW_IO_STATUS_BLOCK, Information) == (sizeof(void *) == 8 ? 8u : 4u), "SW_IO_STATUS_BLOCK.Information");
_Static_assert(sizeof(SW_CLIENT_ID) == (sizeof(void *) == 8 ? 16u : 8u), "SW_CLIENT_ID size");
_Static_assert(sizeof(SW_PS_ATTRIBUTE) == (sizeof(void *) == 8 ? 32u : 16u), "SW_PS_ATTRIBUTE size");
_Static_assert(sizeof(SW_PS_ATTRIBUTE_LIST_1) == (sizeof(void *) == 8 ? 40u : 20u), "SW_PS_ATTRIBUTE_LIST_1 size");

/* Dynamic API typedefs (explicit NTAPI/WINAPI for x86 stdcall parity). */
typedef NTSTATUS (NTAPI *fn_NtClose)(HANDLE);
typedef NTSTATUS (NTAPI *fn_NtCreateFile)(PHANDLE, ACCESS_MASK, SW_OBJECT_ATTRIBUTES *,
                                          SW_IO_STATUS_BLOCK *, PLARGE_INTEGER, ULONG,
                                          ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *fn_NtOpenFile)(PHANDLE, ACCESS_MASK, SW_OBJECT_ATTRIBUTES *,
                                        SW_IO_STATUS_BLOCK *, ULONG, ULONG);
typedef NTSTATUS (NTAPI *fn_NtCreateSection)(PHANDLE, ACCESS_MASK, SW_OBJECT_ATTRIBUTES *,
                                             PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS (NTAPI *fn_NtMapViewOfSection)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T,
                                                PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
typedef NTSTATUS (NTAPI *fn_NtUnmapViewOfSection)(HANDLE, PVOID);
typedef NTSTATUS (NTAPI *fn_NtReadVirtualMemory)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (NTAPI *fn_NtWriteVirtualMemory)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (NTAPI *fn_NtCreateThreadEx)(PHANDLE, ACCESS_MASK, SW_OBJECT_ATTRIBUTES *,
                                              HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T,
                                              SIZE_T, PVOID);
typedef NTSTATUS (NTAPI *fn_NtTerminateThread)(HANDLE, NTSTATUS);
typedef NTSTATUS (NTAPI *fn_NtWaitForSingleObject)(HANDLE, BOOLEAN, PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *fn_NtWaitForMultipleObjects)(ULONG, HANDLE *, ULONG, BOOLEAN, PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *fn_NtCreateKey)(PHANDLE, ACCESS_MASK, SW_OBJECT_ATTRIBUTES *, ULONG,
                                         SW_UNICODE_STRING *, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_NtOpenKey)(PHANDLE, ACCESS_MASK, SW_OBJECT_ATTRIBUTES *);
typedef NTSTATUS (NTAPI *fn_NtOpenKeyEx)(PHANDLE, ACCESS_MASK, SW_OBJECT_ATTRIBUTES *, ULONG);
typedef NTSTATUS (NTAPI *fn_NtDeleteKey)(HANDLE);
typedef NTSTATUS (NTAPI *fn_NtCreateEvent)(PHANDLE, ACCESS_MASK, SW_OBJECT_ATTRIBUTES *, ULONG, BOOLEAN);
typedef NTSTATUS (NTAPI *fn_NtCreateMutant)(PHANDLE, ACCESS_MASK, SW_OBJECT_ATTRIBUTES *, BOOLEAN);
typedef NTSTATUS (NTAPI *fn_NtCreateSemaphore)(PHANDLE, ACCESS_MASK, SW_OBJECT_ATTRIBUTES *, LONG, LONG);
typedef NTSTATUS (NTAPI *fn_NtCreateTimer)(PHANDLE, ACCESS_MASK, SW_OBJECT_ATTRIBUTES *, ULONG);
typedef NTSTATUS (NTAPI *fn_NtCreateIoCompletion)(PHANDLE, ACCESS_MASK, SW_OBJECT_ATTRIBUTES *, ULONG);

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

static void fmt_uptr(char *dst, size_t cap, ULONG_PTR v, int exact)
{
    if (v == (ULONG_PTR)RL_SENTINEL) {
        snprintf(dst, cap, "UNCHANGED");
    } else if (v == 0) {
        snprintf(dst, cap, "0");
    } else if (!exact && v > 65536u) {
        snprintf(dst, cap, ">0");
    } else {
        snprintf(dst, cap, "%lu", (unsigned long)v);
    }
}

static void emit_nt_val(const char *key, int exc, DWORD exc_code, NTSTATUS st,
                        const char *aux_name, ULONG_PTR aux_val, int exact, int mut)
{
    if (exc) {
        printf("%s\tstatus=EXC:0x%08lx\t%s=-\tmutated=%d\n",
               key, (unsigned long)exc_code, aux_name, mut);
    } else {
        char val[32];
        fmt_uptr(val, sizeof(val), aux_val, exact);
        printf("%s\tstatus=0x%08lx\t%s=%s\tmutated=%d\n",
               key, (unsigned long)(uint32_t)st, aux_name, val, mut);
    }
}

static void emit_nt_aux(const char *key, int exc, DWORD exc_code, NTSTATUS st,
                        const char *aux, int mut)
{
    if (exc) {
        printf("%s\tstatus=EXC:0x%08lx\taux=-\tmutated=%d\n",
               key, (unsigned long)exc_code, mut);
    } else {
        printf("%s\tstatus=0x%08lx\t%s\tmutated=%d\n",
               key, (unsigned long)(uint32_t)st, (aux && aux[0]) ? aux : "aux=-", mut);
    }
}

static void emit_w32(const char *key, int exc, DWORD exc_code, const char *ret_str,
                     DWORD gle, int mut)
{
    if (exc) {
        printf("%s\tstatus=EXC:0x%08lx\tgle=-\tmutated=%d\n",
               key, (unsigned long)exc_code, mut);
    } else if (gle == GLE_SENTINEL) {
        printf("%s\tret=%s\tgle=UNCHANGED\tmutated=%d\n", key, ret_str, mut);
    } else {
        printf("%s\tret=%s\tgle=%lu\tmutated=%d\n",
               key, ret_str, (unsigned long)gle, mut);
    }
}

static void init_ustr(SW_UNICODE_STRING *u, WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = s;
}

static void init_oa(SW_OBJECT_ATTRIBUTES *oa, HANDLE root, SW_UNICODE_STRING *name, ULONG attrs)
{
    oa->Length = (ULONG)sizeof(*oa);
    oa->RootDirectory = root;
    oa->ObjectName = name;
    oa->Attributes = attrs;
    oa->SecurityDescriptor = NULL;
    oa->SecurityQualityOfService = NULL;
}

static void make_nt_path(WCHAR *dst, size_t cap, const WCHAR *win_path)
{
    if (win_path[0] == L'\\' && win_path[1] == L'\\' && win_path[2] == L'?' && win_path[3] == L'\\') {
        swprintf(dst, cap, L"\\??\\%ls", win_path + 4);
    } else {
        swprintf(dst, cap, L"\\??\\%ls", win_path);
    }
}

static void remove_path_any(const WCHAR *path)
{
    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
    if (!DeleteFileW(path)) {
        RemoveDirectoryW(path);
    }
}

static int write_pattern_file(const WCHAR *path, size_t nbytes, unsigned char fill)
{
    static unsigned char page[4096];
    memset(page, fill, sizeof(page));
    remove_path_any(path);
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    size_t rem = nbytes;
    while (rem > 0) {
        DWORD chunk = (rem > sizeof(page)) ? (DWORD)sizeof(page) : (DWORD)rem;
        DWORD nw = 0;
        if (!WriteFile(h, page, chunk, &nw, NULL) || nw != chunk) {
            CloseHandle(h);
            return 0;
        }
        rem -= chunk;
    }
    CloseHandle(h);
    return 1;
}

/* Disable dangerous privileges on elevated CI runners so probes stay non-destructive. */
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

static DWORD WINAPI noop_thread_proc(PVOID arg)
{
    (void)arg;
    return 0;
}

/* =========================================================================
 * Section 1: NtCreateFile / NtOpenFile
 * ========================================================================= */
static void probe_nt_file(const WCHAR *work_dir, const WCHAR *exist_dir,
                          void *unmapped, HANDLE h_bad)
{
    fn_NtCreateFile pCF = (fn_NtCreateFile)gpa("ntdll.dll", "NtCreateFile");
    fn_NtOpenFile   pOF = (fn_NtOpenFile)gpa("ntdll.dll", "NtOpenFile");
    fn_NtClose      pCl = (fn_NtClose)gpa("ntdll.dll", "NtClose");
    if (!pCF || !pOF || !pCl) return;

    WCHAR tmp_f[MAX_PATH], miss_f[MAX_PATH];
    WCHAR nt_tmp[MAX_PATH + 16], nt_miss[MAX_PATH + 16], nt_dir[MAX_PATH + 16];
    swprintf(tmp_f, MAX_PATH, L"%ls\\ntf_ex.dat", work_dir);
    swprintf(miss_f, MAX_PATH, L"%ls\\ntf_ms.dat", work_dir);
    make_nt_path(nt_tmp, MAX_PATH + 16, tmp_f);
    make_nt_path(nt_miss, MAX_PATH + 16, miss_f);
    make_nt_path(nt_dir, MAX_PATH + 16, exist_dir);

    char key[128];

    /* 1a. NtCreateFile disposition x target matrix. */
    {
        struct disp_e { const char *name; ULONG val; };
        static const struct disp_e disps[] = {
            { "SUPERSEDE",    SW_FILE_SUPERSEDE },
            { "OPEN",         SW_FILE_OPEN },
            { "CREATE",       SW_FILE_CREATE },
            { "OPEN_IF",      SW_FILE_OPEN_IF },
            { "OVERWRITE",    SW_FILE_OVERWRITE },
            { "OVERWRITE_IF", SW_FILE_OVERWRITE_IF },
            { "INVALID6",     6u },
            { "INVALID99",    99u }
        };
        const char *tnames[4] = { "exist_file", "missing_file", "exist_dir", "exist_dir_opt" };

        for (int t = 0; t < 4; t++) {
            for (size_t d = 0; d < sizeof(disps) / sizeof(disps[0]); d++) {
                if (t == 0) write_pattern_file(tmp_f, 64, 0x42);
                else if (t == 1) remove_path_any(miss_f);

                WCHAR *nt_p = (t == 0) ? nt_tmp : (t == 1) ? nt_miss : nt_dir;
                ULONG opts = (t == 3) ? SW_FILE_DIRECTORY_FILE : 0u;
                SW_UNICODE_STRING us;
                SW_OBJECT_ATTRIBUTES oa;
                SW_IO_STATUS_BLOCK iosb;
                init_ustr(&us, nt_p);
                init_oa(&oa, NULL, &us, SW_OBJ_CASE_INSENSITIVE);
                iosb.u.Status = (NTSTATUS)RL_SENTINEL;
                iosb.Information = (ULONG_PTR)RL_SENTINEL;

                HANDLE fh = NULL;
                NTSTATUS st = 0;
                snprintf(key, sizeof(key), "ntfile.create.disp.%s.%s", tnames[t], disps[d].name);
                SW_TRY_BEGIN();
                    st = pCF(&fh, FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE,
                             &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             disps[d].val, opts, NULL, 0);
                SW_TRY_END();
                int got = (fh != NULL && fh != INVALID_HANDLE_VALUE) ? 1 : 0;
                if (got) pCl(fh);
                if (t == 0) remove_path_any(tmp_f);
                else if (t == 1) remove_path_any(miss_f);
                emit_nt_val(key, _exc, _exc_code, st, "info", iosb.Information, 1, got);
                SW_TRY_DONE();
            }
        }
    }

    /* 1b. NtCreateFile create-options x target matrix. */
    {
        struct opt_e { const char *name; ULONG opts; ACCESS_MASK acc; };
        static const struct opt_e opt_tbl[] = {
            { "none",           0u,                                                            FILE_GENERIC_READ | FILE_GENERIC_WRITE },
            { "dir",            SW_FILE_DIRECTORY_FILE,                                        FILE_GENERIC_READ | FILE_GENERIC_WRITE },
            { "nondir",         SW_FILE_NON_DIRECTORY_FILE,                                    FILE_GENERIC_READ | FILE_GENERIC_WRITE },
            { "sync_nonalert",  SW_FILE_SYNCHRONOUS_IO_NONALERT,                               FILE_GENERIC_READ | SYNCHRONIZE },
            { "sync_alert",     SW_FILE_SYNCHRONOUS_IO_ALERT,                                  FILE_GENERIC_READ | SYNCHRONIZE },
            { "dir_nondir",     SW_FILE_DIRECTORY_FILE | SW_FILE_NON_DIRECTORY_FILE,           FILE_GENERIC_READ | SYNCHRONIZE },
            { "sync_both",      SW_FILE_SYNCHRONOUS_IO_ALERT | SW_FILE_SYNCHRONOUS_IO_NONALERT,FILE_GENERIC_READ | SYNCHRONIZE },
            { "nondir_sync",    SW_FILE_NON_DIRECTORY_FILE | SW_FILE_SYNCHRONOUS_IO_NONALERT,  FILE_GENERIC_READ | SYNCHRONIZE },
            { "del_no_acc",     SW_FILE_DELETE_ON_CLOSE,                                       FILE_GENERIC_READ },
            { "del_with_acc",   SW_FILE_DELETE_ON_CLOSE,                                       FILE_GENERIC_READ | DELETE },
            { "open_reparse",   SW_FILE_OPEN_REPARSE_POINT,                                    FILE_GENERIC_READ },
            { "invalid_hi",     0x80000000u,                                                   FILE_GENERIC_READ }
        };
        const char *tnames[3] = { "exist_file", "exist_dir", "missing_open_if" };

        for (int t = 0; t < 3; t++) {
            for (size_t i = 0; i < sizeof(opt_tbl) / sizeof(opt_tbl[0]); i++) {
                /* Do not delete exist_dir via FILE_DELETE_ON_CLOSE. */
                if (t == 1 && (opt_tbl[i].opts & SW_FILE_DELETE_ON_CLOSE)) continue;
                if (t == 0) write_pattern_file(tmp_f, 64, 0x42);
                else if (t == 2) remove_path_any(miss_f);

                WCHAR *nt_p = (t == 0) ? nt_tmp : (t == 1) ? nt_dir : nt_miss;
                ULONG disp = (t == 2) ? SW_FILE_OPEN_IF : SW_FILE_OPEN;
                SW_UNICODE_STRING us;
                SW_OBJECT_ATTRIBUTES oa;
                SW_IO_STATUS_BLOCK iosb;
                init_ustr(&us, nt_p);
                init_oa(&oa, NULL, &us, SW_OBJ_CASE_INSENSITIVE);
                iosb.u.Status = (NTSTATUS)RL_SENTINEL;
                iosb.Information = (ULONG_PTR)RL_SENTINEL;

                HANDLE fh = NULL;
                NTSTATUS st = 0;
                snprintf(key, sizeof(key), "ntfile.create.opt.%s.%s", tnames[t], opt_tbl[i].name);
                SW_TRY_BEGIN();
                    st = pCF(&fh, opt_tbl[i].acc, &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             disp, opt_tbl[i].opts, NULL, 0);
                SW_TRY_END();
                int got = (fh != NULL && fh != INVALID_HANDLE_VALUE) ? 1 : 0;
                if (got) pCl(fh);
                if (t == 0) remove_path_any(tmp_f);
                else if (t == 2) remove_path_any(miss_f);
                emit_nt_val(key, _exc, _exc_code, st, "info", iosb.Information, 1, got);
                SW_TRY_DONE();
            }
        }
    }

    /* 1c. NtCreateFile access x share conflict matrix & access/share edge cases. */
    {
        struct named_u { const char *name; ULONG val; };
        static const struct named_u shares[] = {
            { "none", 0u },
            { "R",    FILE_SHARE_READ },
            { "W",    FILE_SHARE_WRITE },
            { "RW",   FILE_SHARE_READ | FILE_SHARE_WRITE },
            { "RWD",  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE }
        };
        static const struct named_u accs[] = {
            { "RD",   FILE_READ_DATA },
            { "WD",   FILE_WRITE_DATA },
            { "RA",   FILE_READ_ATTRIBUTES },
            { "DEL",  DELETE },
            { "ZERO", 0u }
        };

        write_pattern_file(tmp_f, 64, 0x42);
        SW_UNICODE_STRING us;
        SW_OBJECT_ATTRIBUTES oa;
        init_ustr(&us, nt_tmp);
        init_oa(&oa, NULL, &us, SW_OBJ_CASE_INSENSITIVE);

        for (size_t s = 0; s < sizeof(shares) / sizeof(shares[0]); s++) {
            SW_IO_STATUS_BLOCK iosb1;
            HANDLE h1 = NULL;
            NTSTATUS st1 = pCF(&h1, FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE,
                               &oa, &iosb1, NULL, FILE_ATTRIBUTE_NORMAL,
                               shares[s].val, SW_FILE_OPEN, 0, NULL, 0);
            for (size_t a = 0; a < sizeof(accs) / sizeof(accs[0]); a++) {
                SW_IO_STATUS_BLOCK iosb2;
                iosb2.u.Status = (NTSTATUS)RL_SENTINEL;
                iosb2.Information = (ULONG_PTR)RL_SENTINEL;
                HANDLE h2 = NULL;
                NTSTATUS st2 = 0;
                snprintf(key, sizeof(key), "ntfile.create.share.hold_%s.open_%s",
                         shares[s].name, accs[a].name);
                SW_TRY_BEGIN();
                    st2 = (st1 >= 0 && h1)
                        ? pCF(&h2, accs[a].val, &oa, &iosb2, NULL, FILE_ATTRIBUTE_NORMAL,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              SW_FILE_OPEN, 0, NULL, 0)
                        : st1;
                SW_TRY_END();
                int got = (h2 != NULL && h2 != INVALID_HANDLE_VALUE) ? 1 : 0;
                if (got) pCl(h2);
                emit_nt_val(key, _exc, _exc_code, st2, "info", iosb2.Information, 1, got);
                SW_TRY_DONE();
            }
            if (st1 >= 0 && h1) pCl(h1);
        }

        /* Standalone access & share edge cases on existing file. */
        struct edge_e { const char *name; ACCESS_MASK acc; ULONG share; ULONG opts; };
        static const struct edge_e edges[] = {
            { "acc_zero",         0u,                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0u },
            { "acc_sync_only",    SYNCHRONIZE,                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0u },
            { "acc_read_attr",    FILE_READ_ATTRIBUTES,            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0u },
            { "acc_generic_r",    GENERIC_READ,                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0u },
            { "acc_generic_all",  GENERIC_ALL,                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0u },
            { "acc_allbits",      0xFFFFFFFFu,                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0u },
            { "sync_no_acc",      FILE_READ_DATA,                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, SW_FILE_SYNCHRONOUS_IO_NONALERT },
            { "sync_with_acc",    FILE_READ_DATA | SYNCHRONIZE,    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, SW_FILE_SYNCHRONOUS_IO_NONALERT },
            { "share_invalid8",   FILE_READ_DATA,                  0x8u,                                                   0u },
            { "share_allbits",    FILE_READ_DATA,                  0xFFFFFFFFu,                                            0u }
        };
        for (size_t i = 0; i < sizeof(edges) / sizeof(edges[0]); i++) {
            SW_IO_STATUS_BLOCK iosb;
            iosb.u.Status = (NTSTATUS)RL_SENTINEL;
            iosb.Information = (ULONG_PTR)RL_SENTINEL;
            HANDLE fh = NULL;
            NTSTATUS st = 0;
            snprintf(key, sizeof(key), "ntfile.create.edge.%s", edges[i].name);
            SW_TRY_BEGIN();
                st = pCF(&fh, edges[i].acc, &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
                         edges[i].share, SW_FILE_OPEN, edges[i].opts, NULL, 0);
            SW_TRY_END();
            int got = (fh != NULL && fh != INVALID_HANDLE_VALUE) ? 1 : 0;
            if (got) pCl(fh);
            emit_nt_val(key, _exc, _exc_code, st, "info", iosb.Information, 1, got);
            SW_TRY_DONE();
        }
        remove_path_any(tmp_f);
    }

    /* 1d. NtCreateFile special devices, invalid paths & NULL/unmapped pointers. */
    {
        WCHAR p_null[]   = L"\\Device\\Null";
        WCHAR p_pipe[]   = L"\\Device\\NamedPipe\\";
        WCHAR p_empty[]  = L"";
        WCHAR p_rel[]    = L"relative_no_root.txt";
        WCHAR p_baddrv[] = L"\\??\\NonExistentDrive9:\\foo";
        WCHAR p_baddev[] = L"\\Device\\TitaniaNoSuchDevice";
        WCHAR p_embnul[] = L"\\??\\C:\\badXnull";

        struct spec_e {
            const char *name;
            WCHAR      *path;
            int         emb_nul;
            ULONG       disp;
            ULONG       opts;
            ACCESS_MASK acc;
            int         mode; /* 0=normal, 1=null_oa, 2=null_iosb, 3=null_fh, 4=bad_oa_len, 5=oa_null_name, 6=unmapped_iosb, 7=bad_root */
        };
        struct spec_e specs[] = {
            { "dev_null_open",     p_null,   0, SW_FILE_OPEN,    0u,                     FILE_GENERIC_READ | FILE_GENERIC_WRITE, 0 },
            { "dev_null_open_if",  p_null,   0, SW_FILE_OPEN_IF, 0u,                     FILE_GENERIC_READ,                      0 },
            { "dev_null_create",   p_null,   0, SW_FILE_CREATE,  0u,                     FILE_GENERIC_READ,                      0 },
            { "dev_null_dir",      p_null,   0, SW_FILE_OPEN,    SW_FILE_DIRECTORY_FILE, FILE_GENERIC_READ,                      0 },
            { "dev_pipe_root",     p_pipe,   0, SW_FILE_OPEN,    0u,                     FILE_READ_ATTRIBUTES | SYNCHRONIZE,     0 },
            { "dev_pipe_generic",  p_pipe,   0, SW_FILE_OPEN,    0u,                     GENERIC_READ,                           0 },
            { "empty_path",        p_empty,  0, SW_FILE_OPEN,    0u,                     FILE_READ_DATA,                         0 },
            { "relative_no_root",  p_rel,    0, SW_FILE_OPEN,    0u,                     FILE_READ_DATA,                         0 },
            { "bad_drive",         p_baddrv, 0, SW_FILE_OPEN,    0u,                     FILE_READ_DATA,                         0 },
            { "bad_device",        p_baddev, 0, SW_FILE_OPEN,    0u,                     FILE_READ_DATA,                         0 },
            { "embedded_nul",      p_embnul, 1, SW_FILE_OPEN,    0u,                     FILE_READ_DATA,                         0 },
            { "null_oa",           p_null,   0, SW_FILE_OPEN,    0u,                     FILE_READ_DATA,                         1 },
            { "null_iosb",         p_null,   0, SW_FILE_OPEN,    0u,                     FILE_READ_DATA,                         2 },
            { "null_handle",       p_null,   0, SW_FILE_OPEN,    0u,                     FILE_READ_DATA,                         3 },
            { "bad_oa_len",        p_null,   0, SW_FILE_OPEN,    0u,                     FILE_READ_DATA,                         4 },
            { "oa_null_name",      p_null,   0, SW_FILE_OPEN,    0u,                     FILE_READ_DATA,                         5 },
            { "unmapped_iosb",     p_null,   0, SW_FILE_OPEN,    0u,                     FILE_READ_DATA,                         6 },
            { "bad_root",          p_rel,    0, SW_FILE_OPEN,    0u,                     FILE_READ_DATA,                         7 }
        };

        for (size_t i = 0; i < sizeof(specs) / sizeof(specs[0]); i++) {
            SW_UNICODE_STRING us;
            SW_OBJECT_ATTRIBUTES oa;
            SW_IO_STATUS_BLOCK iosb;
            init_ustr(&us, specs[i].path);
            if (specs[i].emb_nul) {
                specs[i].path[10] = L'\0';
                /* Keep Length spanning across embedded NUL. */
            }
            init_oa(&oa, (specs[i].mode == 7) ? h_bad : NULL,
                    (specs[i].mode == 5) ? NULL : &us, SW_OBJ_CASE_INSENSITIVE);
            if (specs[i].mode == 4) oa.Length = 4u;
            iosb.u.Status = (NTSTATUS)RL_SENTINEL;
            iosb.Information = (ULONG_PTR)RL_SENTINEL;

            HANDLE fh = NULL;
            NTSTATUS st = 0;
            SW_OBJECT_ATTRIBUTES *poa = (specs[i].mode == 1) ? NULL : &oa;
            SW_IO_STATUS_BLOCK *piosb = (specs[i].mode == 2) ? NULL
                                      : (specs[i].mode == 6) ? (SW_IO_STATUS_BLOCK *)unmapped
                                      : &iosb;
            PHANDLE pfh = (specs[i].mode == 3) ? NULL : &fh;

            snprintf(key, sizeof(key), "ntfile.create.spec.%s", specs[i].name);
            SW_TRY_BEGIN();
                st = pCF(pfh, specs[i].acc, poa, piosb, NULL, FILE_ATTRIBUTE_NORMAL,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         specs[i].disp, specs[i].opts, NULL, 0);
            SW_TRY_END();
            int got = (fh != NULL && fh != INVALID_HANDLE_VALUE) ? 1 : 0;
            if (got) pCl(fh);
            if (specs[i].emb_nul) specs[i].path[10] = L'X';
            emit_nt_val(key, _exc, _exc_code, st, "info", iosb.Information, 1, got);
            SW_TRY_DONE();
        }
    }

    /* 1e. NtOpenFile matrix. */
    {
        write_pattern_file(tmp_f, 64, 0x42);
        remove_path_any(miss_f);
        WCHAR p_null[]  = L"\\Device\\Null";
        WCHAR p_pipe[]  = L"\\Device\\NamedPipe\\";
        WCHAR p_empty[] = L"";
        WCHAR p_rel[]   = L"rel.dat";

        struct of_e {
            const char *name;
            WCHAR      *path;
            ACCESS_MASK acc;
            ULONG       share;
            ULONG       opts;
            int         mode; /* 0=normal, 1=null_oa, 2=null_iosb, 3=null_fh, 4=bad_root */
        };
        struct of_e ofs[] = {
            { "exist_file",          nt_tmp,  FILE_READ_DATA | SYNCHRONIZE,      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0u,                                                  0 },
            { "exist_file_nondir",   nt_tmp,  FILE_READ_DATA | SYNCHRONIZE,      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, SW_FILE_NON_DIRECTORY_FILE,                          0 },
            { "exist_file_dir_opt",  nt_tmp,  FILE_READ_DATA | SYNCHRONIZE,      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, SW_FILE_DIRECTORY_FILE,                              0 },
            { "exist_file_sync_no",  nt_tmp,  FILE_READ_DATA,                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, SW_FILE_SYNCHRONOUS_IO_NONALERT,                     0 },
            { "exist_file_sync_ok",  nt_tmp,  FILE_READ_DATA | SYNCHRONIZE,      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, SW_FILE_SYNCHRONOUS_IO_NONALERT,                     0 },
            { "exist_file_dirnondir",nt_tmp,  FILE_READ_DATA | SYNCHRONIZE,      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, SW_FILE_DIRECTORY_FILE | SW_FILE_NON_DIRECTORY_FILE, 0 },
            { "exist_file_badopt",   nt_tmp,  FILE_READ_DATA | SYNCHRONIZE,      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0x80000000u,                                         0 },
            { "exist_file_acc0",     nt_tmp,  0u,                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0u,                                                  0 },
            { "exist_file_acc_ra",   nt_tmp,  FILE_READ_ATTRIBUTES,              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0u,                                                  0 },
            { "exist_file_acc_all",  nt_tmp,  0xFFFFFFFFu,                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0u,                                                  0 },
            { "exist_file_badshare", nt_tmp,  FILE_READ_DATA,                    0x8u,                                                   0u,                                                  0 },
            { "missing_file",        nt_miss, FILE_READ_DATA | SYNCHRONIZE,      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0u,                                                  0 },
            { "exist_dir_opt0",      nt_dir,  FILE_LIST_DIRECTORY | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0u,                                                  0 },
            { "exist_dir_diropt",    nt_dir,  FILE_LIST_DIRECTORY | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, SW_FILE_DIRECTORY_FILE,                              0 },
            { "exist_dir_nondir",    nt_dir,  FILE_LIST_DIRECTORY | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, SW_FILE_NON_DIRECTORY_FILE,                          0 },
            { "dev_null",            p_null,  FILE_GENERIC_READ,                 FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0u,                                                  0 },
            { "dev_pipe_root",       p_pipe,  FILE_READ_ATTRIBUTES | SYNCHRONIZE,FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0u,                                                  0 },
            { "empty_path",          p_empty, FILE_READ_DATA,                    FILE_SHARE_READ,                                        0u,                                                  0 },
            { "null_oa",             nt_tmp,  FILE_READ_DATA,                    FILE_SHARE_READ,                                        0u,                                                  1 },
            { "null_iosb",           nt_tmp,  FILE_READ_DATA,                    FILE_SHARE_READ,                                        0u,                                                  2 },
            { "null_handle",         nt_tmp,  FILE_READ_DATA,                    FILE_SHARE_READ,                                        0u,                                                  3 },
            { "bad_root",            p_rel,   FILE_READ_DATA,                    FILE_SHARE_READ,                                        0u,                                                  4 }
        };

        for (size_t i = 0; i < sizeof(ofs) / sizeof(ofs[0]); i++) {
            SW_UNICODE_STRING us;
            SW_OBJECT_ATTRIBUTES oa;
            SW_IO_STATUS_BLOCK iosb;
            init_ustr(&us, ofs[i].path);
            init_oa(&oa, (ofs[i].mode == 4) ? h_bad : NULL, &us, SW_OBJ_CASE_INSENSITIVE);
            iosb.u.Status = (NTSTATUS)RL_SENTINEL;
            iosb.Information = (ULONG_PTR)RL_SENTINEL;

            HANDLE fh = NULL;
            NTSTATUS st = 0;
            snprintf(key, sizeof(key), "ntfile.open.%s", ofs[i].name);
            SW_TRY_BEGIN();
                st = pOF((ofs[i].mode == 3) ? NULL : &fh, ofs[i].acc,
                         (ofs[i].mode == 1) ? NULL : &oa,
                         (ofs[i].mode == 2) ? NULL : &iosb,
                         ofs[i].share, ofs[i].opts);
            SW_TRY_END();
            int got = (fh != NULL && fh != INVALID_HANDLE_VALUE) ? 1 : 0;
            if (got) pCl(fh);
            emit_nt_val(key, _exc, _exc_code, st, "info", iosb.Information, 1, got);
            SW_TRY_DONE();
        }

        /* NtOpenFile share conflict: hold share=0, probe READ_DATA vs READ_ATTRIBUTES. */
        SW_UNICODE_STRING us;
        SW_OBJECT_ATTRIBUTES oa;
        SW_IO_STATUS_BLOCK iosb1;
        init_ustr(&us, nt_tmp);
        init_oa(&oa, NULL, &us, SW_OBJ_CASE_INSENSITIVE);
        HANDLE h1 = NULL;
        NTSTATUS st1 = pOF(&h1, FILE_READ_DATA | FILE_WRITE_DATA, &oa, &iosb1, 0u, 0u);
        for (int k = 0; k < 2; k++) {
            SW_IO_STATUS_BLOCK iosb2;
            iosb2.u.Status = (NTSTATUS)RL_SENTINEL;
            iosb2.Information = (ULONG_PTR)RL_SENTINEL;
            HANDLE h2 = NULL;
            NTSTATUS st2 = 0;
            ACCESS_MASK acc = (k == 0) ? FILE_READ_DATA : FILE_READ_ATTRIBUTES;
            snprintf(key, sizeof(key), "ntfile.open.share0.%s", k == 0 ? "RD" : "RA");
            SW_TRY_BEGIN();
                st2 = (st1 >= 0 && h1) ? pOF(&h2, acc, &oa, &iosb2, FILE_SHARE_READ | FILE_SHARE_WRITE, 0u) : st1;
            SW_TRY_END();
            int got = (h2 != NULL && h2 != INVALID_HANDLE_VALUE) ? 1 : 0;
            if (got) pCl(h2);
            emit_nt_val(key, _exc, _exc_code, st2, "info", iosb2.Information, 1, got);
            SW_TRY_DONE();
        }
        if (st1 >= 0 && h1) pCl(h1);
        remove_path_any(tmp_f);
    }
}

/* =========================================================================
 * Section 2: NtCreateSection / NtMapViewOfSection / NtUnmapViewOfSection
 * ========================================================================= */
static void probe_nt_section(const WCHAR *work_dir, void *unmapped, HANDLE h_bad)
{
    fn_NtCreateSection      pCS  = (fn_NtCreateSection)gpa("ntdll.dll", "NtCreateSection");
    fn_NtMapViewOfSection   pMV  = (fn_NtMapViewOfSection)gpa("ntdll.dll", "NtMapViewOfSection");
    fn_NtUnmapViewOfSection pUV  = (fn_NtUnmapViewOfSection)gpa("ntdll.dll", "NtUnmapViewOfSection");
    fn_NtClose              pCl  = (fn_NtClose)gpa("ntdll.dll", "NtClose");
    if (!pCS || !pMV || !pUV || !pCl) return;

    WCHAR sec_f[MAX_PATH], zero_f[MAX_PATH];
    swprintf(sec_f, MAX_PATH, L"%ls\\sec_128k.bin", work_dir);
    swprintf(zero_f, MAX_PATH, L"%ls\\sec_0.bin", work_dir);
    write_pattern_file(sec_f, 131072, 0x24);
    write_pattern_file(zero_f, 0, 0x00);

    HANDLE h_rwxf = CreateFileW(sec_f, GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h_rof  = CreateFileW(sec_f, GENERIC_READ,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h_zf   = CreateFileW(zero_f, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

    char key[128];

    struct named_u { const char *name; ULONG val; };
    static const struct named_u prots[] = {
        { "NA",    PAGE_NOACCESS },
        { "RO",    PAGE_READONLY },
        { "RW",    PAGE_READWRITE },
        { "WC",    PAGE_WRITECOPY },
        { "RX",    PAGE_EXECUTE_READ },
        { "RWX",   PAGE_EXECUTE_READWRITE },
        { "GUARD", PAGE_GUARD | PAGE_READWRITE },
        { "ZERO",  0u },
        { "INV",   0xFFu }
    };
    static const struct named_u attrs[] = {
        { "COMMIT",    SW_SEC_COMMIT },
        { "RESERVE",   SW_SEC_RESERVE },
        { "NO_CHANGE", SW_SEC_COMMIT | SW_SEC_NO_CHANGE },
        { "IMAGE",     SW_SEC_IMAGE },
        { "ZERO",      0u },
        { "INV",       0x00000001u }
    };

    /* 2a. NtCreateSection: prot x attr x {pagefile, file}. */
    for (int bk = 0; bk < 2; bk++) {
        HANDLE fh = (bk == 0) ? NULL : h_rwxf;
        LARGE_INTEGER maxsz;
        maxsz.QuadPart = 65536;
        for (size_t p = 0; p < sizeof(prots) / sizeof(prots[0]); p++) {
            for (size_t a = 0; a < sizeof(attrs) / sizeof(attrs[0]); a++) {
                HANDLE hs = NULL;
                NTSTATUS st = 0;
                snprintf(key, sizeof(key), "ntsec.create.%s.%s.%s",
                         bk == 0 ? "pagefile" : "file", prots[p].name, attrs[a].name);
                SW_TRY_BEGIN();
                    st = pCS(&hs, SECTION_ALL_ACCESS, NULL,
                             (bk == 0) ? &maxsz : NULL,
                             prots[p].val, attrs[a].val, fh);
                SW_TRY_END();
                int got = (hs != NULL) ? 1 : 0;
                if (got) pCl(hs);
                emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
                SW_TRY_DONE();
            }
        }
    }

    /* 2b. NtCreateSection max-size, access & handle edge cases. */
    {
        struct cs_edge {
            const char *name;
            ACCESS_MASK acc;
            int         use_sz;
            LONGLONG    sz;
            ULONG       prot;
            ULONG       attr;
            int         fh_mode; /* 0=NULL, 1=bad, 2=zero_file, 3=ro_file */
            int         null_out;
        };
        static const struct cs_edge cs_edges[] = {
            { "pf_null_maxsz",     SECTION_ALL_ACCESS, 0,  0,     PAGE_READWRITE, SW_SEC_COMMIT, 0, 0 },
            { "pf_zero_maxsz",     SECTION_ALL_ACCESS, 1,  0,     PAGE_READWRITE, SW_SEC_COMMIT, 0, 0 },
            { "pf_unaligned_123",  SECTION_ALL_ACCESS, 1,  123,   PAGE_READWRITE, SW_SEC_COMMIT, 0, 0 },
            { "pf_neg_maxsz",      SECTION_ALL_ACCESS, 1, -1,     PAGE_READWRITE, SW_SEC_COMMIT, 0, 0 },
            { "pf_bad_fh",         SECTION_ALL_ACCESS, 1,  4096,  PAGE_READWRITE, SW_SEC_COMMIT, 1, 0 },
            { "pf_null_out",       SECTION_ALL_ACCESS, 1,  4096,  PAGE_READWRITE, SW_SEC_COMMIT, 0, 1 },
            { "pf_acc_zero",       0u,                 1,  4096,  PAGE_READWRITE, SW_SEC_COMMIT, 0, 0 },
            { "pf_acc_ro_rwprot",  SECTION_MAP_READ,   1,  4096,  PAGE_READWRITE, SW_SEC_COMMIT, 0, 0 },
            { "zfile_null_maxsz",  SECTION_ALL_ACCESS, 0,  0,     PAGE_READWRITE, SW_SEC_COMMIT, 2, 0 },
            { "zfile_4096_maxsz",  SECTION_ALL_ACCESS, 1,  4096,  PAGE_READWRITE, SW_SEC_COMMIT, 2, 0 },
            { "rofile_rw_prot",    SECTION_ALL_ACCESS, 0,  0,     PAGE_READWRITE, SW_SEC_COMMIT, 3, 0 },
            { "rofile_ro_prot",    SECTION_MAP_READ,   0,  0,     PAGE_READONLY,  SW_SEC_COMMIT, 3, 0 },
            { "rofile_wc_prot",    SECTION_MAP_READ,   0,  0,     PAGE_WRITECOPY, SW_SEC_COMMIT, 3, 0 }
        };
        for (size_t i = 0; i < sizeof(cs_edges) / sizeof(cs_edges[0]); i++) {
            LARGE_INTEGER maxsz;
            maxsz.QuadPart = cs_edges[i].sz;
            HANDLE fh = (cs_edges[i].fh_mode == 0) ? NULL
                      : (cs_edges[i].fh_mode == 1) ? h_bad
                      : (cs_edges[i].fh_mode == 2) ? h_zf
                      : h_rof;
            HANDLE hs = NULL;
            NTSTATUS st = 0;
            snprintf(key, sizeof(key), "ntsec.create.edge.%s", cs_edges[i].name);
            SW_TRY_BEGIN();
                st = pCS(cs_edges[i].null_out ? NULL : &hs, cs_edges[i].acc, NULL,
                         cs_edges[i].use_sz ? &maxsz : NULL,
                         cs_edges[i].prot, cs_edges[i].attr, fh);
            SW_TRY_END();
            int got = (hs != NULL) ? 1 : 0;
            if (got) pCl(hs);
            emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
            SW_TRY_DONE();
        }
    }

    /* 2c. NtMapViewOfSection matrix (prot x backing, inherit disp, offsets/sizes). */
    {
        LARGE_INTEGER sz128;
        sz128.QuadPart = 131072;
        HANDLE h_pf_rw = NULL, h_pf_rwx = NULL, h_fl_ro = NULL, h_fl_rw = NULL;
        pCS(&h_pf_rw,  SECTION_ALL_ACCESS, NULL, &sz128, PAGE_READWRITE,         SW_SEC_COMMIT, NULL);
        pCS(&h_pf_rwx, SECTION_ALL_ACCESS, NULL, &sz128, PAGE_EXECUTE_READWRITE, SW_SEC_COMMIT, NULL);
        pCS(&h_fl_ro,  SECTION_MAP_READ,   NULL, NULL,   PAGE_READONLY,          SW_SEC_COMMIT, h_rof);
        pCS(&h_fl_rw,  SECTION_ALL_ACCESS, NULL, NULL,   PAGE_READWRITE,         SW_SEC_COMMIT, h_rwxf);

        const char *snames[4] = { "pf_rw", "pf_rwx", "file_ro", "file_rw" };
        HANDLE secs[4] = { h_pf_rw, h_pf_rwx, h_fl_ro, h_fl_rw };

        for (int s = 0; s < 4; s++) {
            for (size_t p = 0; p < sizeof(prots) / sizeof(prots[0]); p++) {
                PVOID base = NULL;
                SIZE_T vs = 4096;
                NTSTATUS st = 0;
                snprintf(key, sizeof(key), "ntsec.map.prot.%s.%s", snames[s], prots[p].name);
                SW_TRY_BEGIN();
                    st = secs[s] ? pMV(secs[s], GetCurrentProcess(), &base, 0, 0, NULL, &vs, 2u, 0u, prots[p].val)
                                 : (NTSTATUS)0xC0000008L;
                SW_TRY_END();
                int mapped = (base != NULL) ? 1 : 0;
                if (mapped) pUV(GetCurrentProcess(), base);
                emit_nt_val(key, _exc, _exc_code, st, "vs", (ULONG_PTR)vs, 0, mapped);
                SW_TRY_DONE();
            }
        }

        /* InheritDisposition matrix: 0, 1 (ViewShare), 2 (ViewUnmap), 3, 99. */
        static const ULONG inhs[] = { 0u, 1u, 2u, 3u, 99u };
        for (size_t i = 0; i < sizeof(inhs) / sizeof(inhs[0]); i++) {
            PVOID base = NULL;
            SIZE_T vs = 4096;
            NTSTATUS st = 0;
            snprintf(key, sizeof(key), "ntsec.map.inherit.%lu", (unsigned long)inhs[i]);
            SW_TRY_BEGIN();
                st = h_pf_rw ? pMV(h_pf_rw, GetCurrentProcess(), &base, 0, 0, NULL, &vs, inhs[i], 0u, PAGE_READWRITE)
                             : (NTSTATUS)0xC0000008L;
            SW_TRY_END();
            int mapped = (base != NULL) ? 1 : 0;
            if (mapped) pUV(GetCurrentProcess(), base);
            emit_nt_val(key, _exc, _exc_code, st, "vs", (ULONG_PTR)vs, 0, mapped);
            SW_TRY_DONE();
        }

        /* Offset, ViewSize, CommitSize, AllocationType & handle edge cases. */
        struct mv_edge {
            const char *name;
            int         use_off;
            LONGLONG    off;
            SIZE_T      commit;
            SIZE_T      vs;
            ULONG       alloc;
            int         mode; /* 0=ok, 1=bad_sec, 2=bad_proc, 3=null_base, 4=null_vs */
        };
        static const struct mv_edge mv_edges[] = {
            { "off0_vs0",        1,  0,      0,     0,      0u,            0 },
            { "off4096_unalign", 1,  4096,   0,     4096,   0u,            0 },
            { "off65536_align",  1,  65536,  0,     65536,  0u,            0 },
            { "off_past_end",    1,  262144, 0,     4096,   0u,            0 },
            { "off_neg",         1, -65536,  0,     4096,   0u,            0 },
            { "vs_unalign_123",  0,  0,      0,     123,    0u,            0 },
            { "vs_past_end",     0,  0,      0,     262144, 0u,            0 },
            { "commit_gt_vs",    0,  0,      16384, 4096,   0u,            0 },
            { "alloc_reserve",   0,  0,      0,     4096,   MEM_RESERVE,   0 },
            { "alloc_topdown",   0,  0,      0,     4096,   MEM_TOP_DOWN,  0 },
            { "alloc_invalid",   0,  0,      0,     4096,   0x00000001u,   0 },
            { "bad_sec",         0,  0,      0,     4096,   0u,            1 },
            { "bad_proc",        0,  0,      0,     4096,   0u,            2 },
            { "null_base_ptr",   0,  0,      0,     4096,   0u,            3 },
            { "null_vs_ptr",     0,  0,      0,     4096,   0u,            4 }
        };
        for (size_t i = 0; i < sizeof(mv_edges) / sizeof(mv_edges[0]); i++) {
            LARGE_INTEGER off;
            off.QuadPart = mv_edges[i].off;
            PVOID base = NULL;
            SIZE_T vs = mv_edges[i].vs;
            NTSTATUS st = 0;
            HANDLE hs = (mv_edges[i].mode == 1) ? h_bad : h_pf_rw;
            HANDLE hp = (mv_edges[i].mode == 2) ? h_bad : GetCurrentProcess();
            snprintf(key, sizeof(key), "ntsec.map.edge.%s", mv_edges[i].name);
            SW_TRY_BEGIN();
                st = hs ? pMV(hs, hp,
                              (mv_edges[i].mode == 3) ? NULL : &base,
                              0, mv_edges[i].commit,
                              mv_edges[i].use_off ? &off : NULL,
                              (mv_edges[i].mode == 4) ? NULL : &vs,
                              2u, mv_edges[i].alloc, PAGE_READWRITE)
                        : (NTSTATUS)0xC0000008L;
            SW_TRY_END();
            int mapped = (base != NULL) ? 1 : 0;
            if (mapped) pUV(GetCurrentProcess(), base);
            emit_nt_val(key, _exc, _exc_code, st, "vs",
                        (mv_edges[i].mode == 4) ? (ULONG_PTR)RL_SENTINEL : (ULONG_PTR)vs, 0, mapped);
            SW_TRY_DONE();
        }

        /* 2d. NtUnmapViewOfSection edge cases. */
        {
            PVOID v1 = NULL, v2 = NULL;
            SIZE_T vs1 = 65536, vs2 = 65536;
            if (h_pf_rw) {
                pMV(h_pf_rw, GetCurrentProcess(), &v1, 0, 0, NULL, &vs1, 2u, 0u, PAGE_READWRITE);
                pMV(h_pf_rw, GetCurrentProcess(), &v2, 0, 0, NULL, &vs2, 2u, 0u, PAGE_READWRITE);
            }
            void *priv_va = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);

            struct uv_e { const char *name; HANDLE hp; PVOID addr; };
            struct uv_e uvs[] = {
                { "valid_view",    GetCurrentProcess(), v1 },
                { "unmap_twice",   GetCurrentProcess(), v1 },
                { "interior_addr", GetCurrentProcess(), v2 ? (PVOID)((unsigned char *)v2 + 0x123) : NULL },
                { "private_va",    GetCurrentProcess(), priv_va },
                { "null_base",     GetCurrentProcess(), NULL },
                { "unmapped_base", GetCurrentProcess(), unmapped },
                { "bad_proc",      h_bad,               priv_va }
            };
            for (size_t i = 0; i < sizeof(uvs) / sizeof(uvs[0]); i++) {
                NTSTATUS st = 0;
                snprintf(key, sizeof(key), "ntsec.unmap.%s", uvs[i].name);
                SW_TRY_BEGIN();
                    st = pUV(uvs[i].hp, uvs[i].addr);
                SW_TRY_END();
                emit_nt_aux(key, _exc, _exc_code, st, "aux=-", 0);
                SW_TRY_DONE();
            }
            if (v2) pUV(GetCurrentProcess(), v2);
            if (priv_va) VirtualFree(priv_va, 0, MEM_RELEASE);
        }

        if (h_pf_rw) pCl(h_pf_rw);
        if (h_pf_rwx) pCl(h_pf_rwx);
        if (h_fl_ro) pCl(h_fl_ro);
        if (h_fl_rw) pCl(h_fl_rw);
    }

    if (h_rwxf != INVALID_HANDLE_VALUE) CloseHandle(h_rwxf);
    if (h_rof  != INVALID_HANDLE_VALUE) CloseHandle(h_rof);
    if (h_zf   != INVALID_HANDLE_VALUE) CloseHandle(h_zf);
    remove_path_any(sec_f);
    remove_path_any(zero_f);
}

/* =========================================================================
 * Section 3: NtReadVirtualMemory / NtWriteVirtualMemory
 * ========================================================================= */
static void probe_nt_rwvm(void *unmapped, HANDLE h_bad)
{
    fn_NtReadVirtualMemory  pRVM = (fn_NtReadVirtualMemory)gpa("ntdll.dll", "NtReadVirtualMemory");
    fn_NtWriteVirtualMemory pWVM = (fn_NtWriteVirtualMemory)gpa("ntdll.dll", "NtWriteVirtualMemory");
    if (!pRVM || !pWVM) return;

    unsigned char *p_rw    = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    unsigned char *p_ro    = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    unsigned char *p_na    = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    unsigned char *p_guard = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    unsigned char *x_rwna  = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    unsigned char *x_rwro  = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    unsigned char *x_rwrw  = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p_rw || !p_ro || !p_na || !p_guard || !x_rwna || !x_rwro || !x_rwrw) goto cleanup;

    DWORD oldp = 0;
    memset(p_rw,   0x33, 4096);
    memset(p_ro,   0x33, 4096);
    memset(p_na,   0x33, 4096);
    memset(x_rwna, 0x33, 8192);
    memset(x_rwro, 0x33, 8192);
    memset(x_rwrw, 0x33, 8192);
    VirtualProtect(p_ro,        4096, PAGE_READONLY, &oldp);
    VirtualProtect(p_na,        4096, PAGE_NOACCESS, &oldp);
    VirtualProtect(x_rwna + 4096, 4096, PAGE_NOACCESS, &oldp);
    VirtualProtect(x_rwro + 4096, 4096, PAGE_READONLY, &oldp);

    static unsigned char io_buf[4096];
    char key[128];

    struct reg_e {
        const char    *name;
        unsigned char *addr;
        int            kind; /* 0=rw, 1=ro, 2=na/unmapped/null, 3=guard, 4=x_rwna, 5=x_rwro, 6=x_rwrw */
    };
    struct reg_e regs[9] = {
        { "rw",       p_rw,                        0 },
        { "ro",       p_ro,                        1 },
        { "noaccess", p_na,                        2 },
        { "guard",    p_guard,                     3 },
        { "unmapped", (unsigned char *)unmapped,   2 },
        { "null",     NULL,                        2 },
        { "x_rw_na",  x_rwna + 4088,               4 },
        { "x_rw_ro",  x_rwro + 4088,               5 },
        { "x_rw_rw",  x_rwrw + 4088,               6 }
    };
    static const SIZE_T lens[3] = { 0u, 16u, 4096u };
    const char *hnames[2] = { "self", "bad" };
    HANDLE hs[2] = { GetCurrentProcess(), h_bad };

    /* 3a. NtReadVirtualMemory matrix. */
    for (int r = 0; r < 9; r++) {
        for (size_t l = 0; l < 3; l++) {
            for (int h = 0; h < 2; h++) {
                if (regs[r].kind == 3) {
                    /* Re-arm PAGE_GUARD fresh before every guard probe. */
                    VirtualProtect(p_guard, 4096, PAGE_READWRITE, &oldp);
                    memset(p_guard, 0x33, 4096);
                    VirtualProtect(p_guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
                }
                memset(io_buf, FILL_BYTE, sizeof(io_buf));
                SIZE_T nread = (SIZE_T)RL_SENTINEL;
                NTSTATUS st = 0;
                snprintf(key, sizeof(key), "ntvm.read.%s.len%lu.%s",
                         regs[r].name, (unsigned long)lens[l], hnames[h]);
                SW_TRY_BEGIN();
                    st = pRVM(hs[h], regs[r].addr, io_buf, lens[l], &nread);
                SW_TRY_END();
                int mut = buf_mutated(io_buf, lens[l] ? lens[l] : 16u, FILL_BYTE);
                emit_nt_val(key, _exc, _exc_code, st, "bytes", (ULONG_PTR)nread, 1, mut);
                SW_TRY_DONE();
            }
        }
    }

    /* 3b. NtWriteVirtualMemory matrix. */
    for (int r = 0; r < 9; r++) {
        for (size_t l = 0; l < 3; l++) {
            for (int h = 0; h < 2; h++) {
                if (regs[r].kind == 0) memset(p_rw, 0x33, 4096);
                else if (regs[r].kind == 3) {
                    VirtualProtect(p_guard, 4096, PAGE_READWRITE, &oldp);
                    memset(p_guard, 0x33, 4096);
                    VirtualProtect(p_guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
                } else if (regs[r].kind == 4) memset(x_rwna, 0x33, 4096);
                else if (regs[r].kind == 5) memset(x_rwro, 0x33, 4096);
                else if (regs[r].kind == 6) memset(x_rwrw, 0x33, 8192);

                memset(io_buf, 0x55, sizeof(io_buf));
                SIZE_T nwritten = (SIZE_T)RL_SENTINEL;
                NTSTATUS st = 0;
                snprintf(key, sizeof(key), "ntvm.write.%s.len%lu.%s",
                         regs[r].name, (unsigned long)lens[l], hnames[h]);
                SW_TRY_BEGIN();
                    st = pWVM(hs[h], regs[r].addr, io_buf, lens[l], &nwritten);
                SW_TRY_END();
                int mut = 0;
                if (regs[r].kind == 0) {
                    mut = buf_mutated(p_rw, lens[l] ? lens[l] : 16u, 0x33);
                } else if (regs[r].kind == 1) {
                    mut = buf_mutated(p_ro, lens[l] ? lens[l] : 16u, 0x33);
                } else if (regs[r].kind == 3) {
                    VirtualProtect(p_guard, 4096, PAGE_READWRITE, &oldp);
                    mut = buf_mutated(p_guard, lens[l] ? lens[l] : 16u, 0x33);
                } else if (regs[r].kind == 4) {
                    mut = buf_mutated(x_rwna + 4088, 8u, 0x33);
                } else if (regs[r].kind == 5) {
                    mut = buf_mutated(x_rwro + 4088, 8u, 0x33);
                } else if (regs[r].kind == 6) {
                    mut = buf_mutated(x_rwrw + 4088, lens[l] ? lens[l] : 16u, 0x33);
                }
                emit_nt_val(key, _exc, _exc_code, st, "bytes", (ULONG_PTR)nwritten, 1, mut);
                SW_TRY_DONE();
            }
        }
    }

    /* 3c. Extra edge cases: NULL out-bytes and unmapped local buffers. */
    {
        NTSTATUS st = 0;
        memset(p_rw, 0x33, 4096);
        memset(io_buf, FILL_BYTE, 16);
        SW_TRY_BEGIN();
            st = pRVM(GetCurrentProcess(), p_rw, io_buf, 16, NULL);
        SW_TRY_END();
        emit_nt_aux("ntvm.read.edge.null_bytes_out", _exc, _exc_code, st, "aux=-",
                    buf_mutated(io_buf, 16, FILL_BYTE));
        SW_TRY_DONE();

        memset(p_rw, 0x33, 4096);
        memset(io_buf, 0x55, 16);
        SW_TRY_BEGIN();
            st = pWVM(GetCurrentProcess(), p_rw, io_buf, 16, NULL);
        SW_TRY_END();
        emit_nt_aux("ntvm.write.edge.null_bytes_out", _exc, _exc_code, st, "aux=-",
                    buf_mutated(p_rw, 16, 0x33));
        SW_TRY_DONE();

        SIZE_T nb = (SIZE_T)RL_SENTINEL;
        SW_TRY_BEGIN();
            st = pRVM(GetCurrentProcess(), p_rw, unmapped, 16, &nb);
        SW_TRY_END();
        emit_nt_val("ntvm.read.edge.unmapped_dst", _exc, _exc_code, st, "bytes", (ULONG_PTR)nb, 1, 0);
        SW_TRY_DONE();

        nb = (SIZE_T)RL_SENTINEL;
        memset(p_rw, 0x33, 4096);
        SW_TRY_BEGIN();
            st = pWVM(GetCurrentProcess(), p_rw, unmapped, 16, &nb);
        SW_TRY_END();
        emit_nt_val("ntvm.write.edge.unmapped_src", _exc, _exc_code, st, "bytes", (ULONG_PTR)nb, 1,
                    buf_mutated(p_rw, 16, 0x33));
        SW_TRY_DONE();
    }

cleanup:
    if (p_rw)    VirtualFree(p_rw, 0, MEM_RELEASE);
    if (p_ro)    VirtualFree(p_ro, 0, MEM_RELEASE);
    if (p_na)    VirtualFree(p_na, 0, MEM_RELEASE);
    if (p_guard) VirtualFree(p_guard, 0, MEM_RELEASE);
    if (x_rwna)  VirtualFree(x_rwna, 0, MEM_RELEASE);
    if (x_rwro)  VirtualFree(x_rwro, 0, MEM_RELEASE);
    if (x_rwrw)  VirtualFree(x_rwrw, 0, MEM_RELEASE);
}

/* =========================================================================
 * Section 4: NtCreateThreadEx
 * ========================================================================= */
static void cleanup_created_thread(fn_NtTerminateThread pTT, fn_NtClose pCl,
                                   HANDLE ht, HANDLE tid_val, int suspended)
{
    if (!ht) return;
    if (suspended) {
        NTSTATUS tst = pTT ? pTT(ht, 0) : -1;
        if (tst < 0 && tid_val != NULL) {
            HANDLE ht2 = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, (DWORD)(uintptr_t)tid_val);
            if (ht2) {
                if (pTT) pTT(ht2, 0);
                WaitForSingleObject(ht2, 2000);
                CloseHandle(ht2);
            }
            pCl(ht);
            return;
        }
    }
    WaitForSingleObject(ht, 2000);
    pCl(ht);
}

static void probe_nt_thread(void *unmapped, HANDLE h_bad)
{
    fn_NtCreateThreadEx pCTE = (fn_NtCreateThreadEx)gpa("ntdll.dll", "NtCreateThreadEx");
    fn_NtTerminateThread pTT = (fn_NtTerminateThread)gpa("ntdll.dll", "NtTerminateThread");
    fn_NtClose          pCl  = (fn_NtClose)gpa("ntdll.dll", "NtClose");
    if (!pCTE || !pCl) return;

    char key[128];

    /* 4a. Flags matrix with CREATE_SUSPENDED on valid start_addr (self) + raw flags on bad_handle. */
    {
        struct fl_e { const char *name; ULONG flags; };
        static const struct fl_e self_flags[] = {
            { "suspended",      SW_THREAD_CREATE_SUSPENDED },
            { "susp_skip_att",  SW_THREAD_CREATE_SUSPENDED | SW_THREAD_SKIP_THREAD_ATTACH },
            { "susp_hide_dbg",  SW_THREAD_CREATE_SUSPENDED | SW_THREAD_HIDE_FROM_DEBUGGER },
            { "susp_std_all",   SW_THREAD_CREATE_SUSPENDED | SW_THREAD_SKIP_THREAD_ATTACH | SW_THREAD_HIDE_FROM_DEBUGGER },
            { "susp_0x08",      SW_THREAD_CREATE_SUSPENDED | 0x08u },
            { "susp_0x10",      SW_THREAD_CREATE_SUSPENDED | 0x10u },
            { "susp_0x20",      SW_THREAD_CREATE_SUSPENDED | 0x20u },
            { "susp_0x40",      SW_THREAD_CREATE_SUSPENDED | 0x40u },
            { "susp_0x80",      SW_THREAD_CREATE_SUSPENDED | 0x80u },
            { "susp_0x100",     SW_THREAD_CREATE_SUSPENDED | 0x100u },
            { "susp_0x200",     SW_THREAD_CREATE_SUSPENDED | 0x200u },
            { "susp_0x400",     SW_THREAD_CREATE_SUSPENDED | 0x400u },
            { "susp_hi",        SW_THREAD_CREATE_SUSPENDED | 0x80000000u },
            { "allbits",        0xFFFFFFFFu }
        };
        for (size_t i = 0; i < sizeof(self_flags) / sizeof(self_flags[0]); i++) {
            HANDLE ht = NULL;
            NTSTATUS st = 0;
            snprintf(key, sizeof(key), "ntthr.create.self.%s", self_flags[i].name);
            SW_TRY_BEGIN();
                st = pCTE(&ht, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(),
                          (PVOID)(uintptr_t)noop_thread_proc, NULL,
                          self_flags[i].flags, 0, 0, 0, NULL);
            SW_TRY_END();
            int got = (ht != NULL) ? 1 : 0;
            cleanup_created_thread(pTT, pCl, ht, NULL, 1);
            emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
            SW_TRY_DONE();
        }

        /* Non-suspended flags=0 on self with immediate-return noop_thread_proc (waited to exit). */
        {
            HANDLE ht = NULL;
            NTSTATUS st = 0;
            SW_TRY_BEGIN();
                st = pCTE(&ht, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(),
                          (PVOID)(uintptr_t)noop_thread_proc, NULL, 0u, 0, 0, 0, NULL);
            SW_TRY_END();
            int got = (ht != NULL) ? 1 : 0;
            cleanup_created_thread(pTT, pCl, ht, NULL, 0);
            emit_nt_aux("ntthr.create.self.flags0_noop", _exc, _exc_code, st,
                        got ? "handle=1" : "handle=0", got);
            SW_TRY_DONE();
        }

        /* NULL start_addr (ALWAYS suspended so thread never executes RIP=0 on Windows!). */
        static const struct fl_e null_flags[] = {
            { "susp",      SW_THREAD_CREATE_SUSPENDED },
            { "susp_hide", SW_THREAD_CREATE_SUSPENDED | SW_THREAD_HIDE_FROM_DEBUGGER },
            { "susp_0x80", SW_THREAD_CREATE_SUSPENDED | 0x80u },
            { "allbits",   0xFFFFFFFFu }
        };
        for (size_t i = 0; i < sizeof(null_flags) / sizeof(null_flags[0]); i++) {
            HANDLE ht = NULL;
            NTSTATUS st = 0;
            snprintf(key, sizeof(key), "ntthr.create.null_start.%s", null_flags[i].name);
            SW_TRY_BEGIN();
                st = pCTE(&ht, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(),
                          NULL, NULL, null_flags[i].flags, 0, 0, 0, NULL);
            SW_TRY_END();
            int got = (ht != NULL) ? 1 : 0;
            cleanup_created_thread(pTT, pCl, ht, NULL, 1);
            emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
            SW_TRY_DONE();
        }

        /* Bad process handle across flags (checks handle vs flag validation order). */
        static const struct fl_e bad_flags[] = {
            { "zero",      0u },
            { "suspended", SW_THREAD_CREATE_SUSPENDED },
            { "skip_att",  SW_THREAD_SKIP_THREAD_ATTACH },
            { "hide_dbg",  SW_THREAD_HIDE_FROM_DEBUGGER },
            { "0x80",      0x80u },
            { "0x100",     0x100u },
            { "allbits",   0xFFFFFFFFu }
        };
        for (size_t i = 0; i < sizeof(bad_flags) / sizeof(bad_flags[0]); i++) {
            HANDLE ht = NULL;
            NTSTATUS st = 0;
            snprintf(key, sizeof(key), "ntthr.create.bad_proc.%s", bad_flags[i].name);
            SW_TRY_BEGIN();
                st = pCTE(&ht, THREAD_ALL_ACCESS, NULL, h_bad,
                          (PVOID)(uintptr_t)noop_thread_proc, NULL,
                          bad_flags[i].flags, 0, 0, 0, NULL);
            SW_TRY_END();
            int got = (ht != NULL) ? 1 : 0;
            cleanup_created_thread(pTT, pCl, ht, NULL, 1);
            emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
            SW_TRY_DONE();
        }
    }

    /* 4b. AttributeList & parameter edge cases (all CREATE_SUSPENDED). */
    {
        struct attr_case { const char *name; int kind; };
        static const struct attr_case acases[] = {
            { "attr_size0",             0 },
            { "attr_too_small",         1 },
            { "attr_hdr_only",          2 },
            { "attr_short_entry",       3 },
            { "attr_misaligned_len",    4 },
            { "attr_valid_cid",         5 },
            { "attr_cid_bad_size",      6 },
            { "attr_invalid_id",        7 },
            { "attr_invalid_id_hi",     8 },
            { "attr_bad_ptr",           9 },
            { "attr_cid_bad_valptr",   10 },
            { "bad_proc_bad_attrptr",  11 },
            { "null_handle_out",       12 },
            { "zero_access",           13 },
            { "stack_commit_gt_max",   14 }
        };

        for (size_t i = 0; i < sizeof(acases) / sizeof(acases[0]); i++) {
            SW_PS_ATTRIBUTE_LIST_1 al;
            SW_CLIENT_ID cid;
            memset(&al, 0, sizeof(al));
            memset(&cid, 0, sizeof(cid));
            PVOID pal = &al;
            HANDLE hp = GetCurrentProcess();
            HANDLE ht = NULL;
            PHANDLE pht = &ht;
            ACCESS_MASK acc = THREAD_ALL_ACCESS;
            SIZE_T stk_commit = 0, stk_max = 0;

            switch (acases[i].kind) {
            case 0: al.TotalLength = 0; break;
            case 1: al.TotalLength = sizeof(SIZE_T) - 1u; break;
            case 2: al.TotalLength = sizeof(SIZE_T); break;
            case 3: al.TotalLength = sizeof(SIZE_T) + 8u; break;
            case 4:
                al.TotalLength = sizeof(al) + 3u;
                al.Attributes[0].Attribute = SW_PS_ATTRIBUTE_CLIENT_ID;
                al.Attributes[0].Size = sizeof(cid);
                al.Attributes[0].u.ValuePtr = &cid;
                break;
            case 5:
                al.TotalLength = sizeof(al);
                al.Attributes[0].Attribute = SW_PS_ATTRIBUTE_CLIENT_ID;
                al.Attributes[0].Size = sizeof(cid);
                al.Attributes[0].u.ValuePtr = &cid;
                break;
            case 6:
                al.TotalLength = sizeof(al);
                al.Attributes[0].Attribute = SW_PS_ATTRIBUTE_CLIENT_ID;
                al.Attributes[0].Size = 4u;
                al.Attributes[0].u.ValuePtr = &cid;
                break;
            case 7:
                al.TotalLength = sizeof(al);
                al.Attributes[0].Attribute = 0x0000FFFFu;
                al.Attributes[0].Size = sizeof(cid);
                al.Attributes[0].u.ValuePtr = &cid;
                break;
            case 8:
                al.TotalLength = sizeof(al);
                al.Attributes[0].Attribute = 0xFFFFFFFFu;
                al.Attributes[0].Size = sizeof(cid);
                al.Attributes[0].u.ValuePtr = &cid;
                break;
            case 9:
                pal = unmapped;
                break;
            case 10:
                al.TotalLength = sizeof(al);
                al.Attributes[0].Attribute = SW_PS_ATTRIBUTE_CLIENT_ID;
                al.Attributes[0].Size = sizeof(cid);
                al.Attributes[0].u.ValuePtr = unmapped;
                break;
            case 11:
                hp = h_bad;
                pal = unmapped;
                break;
            case 12:
                pal = NULL;
                pht = NULL;
                break;
            case 13:
                /* Capture CLIENT_ID so zero-access suspended thread can be terminated via OpenThread. */
                al.TotalLength = sizeof(al);
                al.Attributes[0].Attribute = SW_PS_ATTRIBUTE_CLIENT_ID;
                al.Attributes[0].Size = sizeof(cid);
                al.Attributes[0].u.ValuePtr = &cid;
                acc = 0u;
                break;
            case 14:
                pal = NULL;
                stk_commit = 131072u;
                stk_max = 65536u;
                break;
            default:
                break;
            }

            NTSTATUS st = 0;
            snprintf(key, sizeof(key), "ntthr.create.edge.%s", acases[i].name);
            SW_TRY_BEGIN();
                st = pCTE(pht, acc, NULL, hp, (PVOID)(uintptr_t)noop_thread_proc, NULL,
                          SW_THREAD_CREATE_SUSPENDED, 0, stk_commit, stk_max, pal);
            SW_TRY_END();
            int got = (ht != NULL) ? 1 : 0;
            int mut = (acases[i].kind == 5)
                    ? ((cid.UniqueProcess != NULL || cid.UniqueThread != NULL) ? 1 : 0)
                    : got;
            cleanup_created_thread(pTT, pCl, ht, cid.UniqueThread, 1);
            emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", mut);
            SW_TRY_DONE();
        }
    }
}

/* =========================================================================
 * Section 5: NtWaitForSingleObject / NtWaitForMultipleObjects
 * ========================================================================= */
static void probe_nt_wait(void *unmapped, HANDLE h_bad)
{
    fn_NtWaitForSingleObject   pWSO = (fn_NtWaitForSingleObject)gpa("ntdll.dll", "NtWaitForSingleObject");
    fn_NtWaitForMultipleObjects pWMO = (fn_NtWaitForMultipleObjects)gpa("ntdll.dll", "NtWaitForMultipleObjects");
    if (!pWSO || !pWMO) return;

    HANDLE h_sig    = CreateEventW(NULL, TRUE, TRUE, NULL);
    HANDLE h_sig2   = CreateEventW(NULL, TRUE, TRUE, NULL);
    HANDLE h_unsig  = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE h_unsig2 = CreateEventW(NULL, TRUE, FALSE, NULL);
    LARGE_INTEGER zto;
    zto.QuadPart = 0;

    char key[128];

    /* 5a. NtWaitForSingleObject. */
    {
        const char *hnames[4] = { "sig", "unsig", "bad", "null" };
        HANDLE hs[4] = { h_sig, h_unsig, h_bad, NULL };

        for (int h = 0; h < 4; h++) {
            for (int al = 0; al < 2; al++) {
                NTSTATUS st = 0;
                snprintf(key, sizeof(key), "ntwait.single.%s.to0.a%d", hnames[h], al);
                SW_TRY_BEGIN();
                    st = pWSO(hs[h], (BOOLEAN)al, &zto);
                SW_TRY_END();
                emit_nt_aux(key, _exc, _exc_code, st, "aux=-", 0);
                SW_TRY_DONE();

                /* NULL timeout only on non-blocking handles (never unsig). */
                if (h != 1) {
                    st = 0;
                    snprintf(key, sizeof(key), "ntwait.single.%s.tonull.a%d", hnames[h], al);
                    SW_TRY_BEGIN();
                        st = pWSO(hs[h], (BOOLEAN)al, NULL);
                    SW_TRY_END();
                    emit_nt_aux(key, _exc, _exc_code, st, "aux=-", 0);
                    SW_TRY_DONE();
                }
            }
        }
        for (int k = 0; k < 2; k++) {
            NTSTATUS st = 0;
            snprintf(key, sizeof(key), "ntwait.single.%s.to_unmapped", k == 0 ? "sig" : "bad");
            SW_TRY_BEGIN();
                st = pWSO(k == 0 ? h_sig : h_bad, FALSE, (PLARGE_INTEGER)unmapped);
            SW_TRY_END();
            emit_nt_aux(key, _exc, _exc_code, st, "aux=-", 0);
            SW_TRY_DONE();
        }
    }

    /* 5b. NtWaitForMultipleObjects: count=1, count=2, duplicates, count=0/64/65 & bad pointers. */
    {
        const char *hnames[4] = { "sig", "unsig", "bad", "null" };
        HANDLE hs[4] = { h_sig, h_unsig, h_bad, NULL };
        const char *wtnames[3] = { "all", "any", "inv2" };

        /* count=1 x {sig, unsig, bad, null} x {WaitAll, WaitAny, inv2} x {alert=0, 1} @ 0ms */
        for (int h = 0; h < 4; h++) {
            for (ULONG wt = 0; wt < 3; wt++) {
                for (int al = 0; al < 2; al++) {
                    HANDLE arr[1];
                    arr[0] = hs[h];
                    NTSTATUS st = 0;
                    snprintf(key, sizeof(key), "ntwait.multi1.%s.%s.to0.a%d", hnames[h], wtnames[wt], al);
                    SW_TRY_BEGIN();
                        st = pWMO(1u, arr, wt, (BOOLEAN)al, &zto);
                    SW_TRY_END();
                    emit_nt_aux(key, _exc, _exc_code, st, "aux=-", 0);
                    SW_TRY_DONE();
                }
                if (h != 1 && wt < 2) {
                    HANDLE arr[1];
                    arr[0] = hs[h];
                    NTSTATUS st = 0;
                    snprintf(key, sizeof(key), "ntwait.multi1.%s.%s.tonull.a0", hnames[h], wtnames[wt]);
                    SW_TRY_BEGIN();
                        st = pWMO(1u, arr, wt, FALSE, NULL);
                    SW_TRY_END();
                    emit_nt_aux(key, _exc, _exc_code, st, "aux=-", 0);
                    SW_TRY_DONE();
                }
            }
        }

        /* count=2 pairs including duplicates. */
        struct pair_e { const char *name; HANDLE a; HANDLE b; };
        struct pair_e pairs[] = {
            { "sig_sig2",    h_sig,   h_sig2 },
            { "sig_unsig",   h_sig,   h_unsig },
            { "unsig_sig",   h_unsig, h_sig },
            { "unsig_unsig", h_unsig, h_unsig2 },
            { "sig_bad",     h_sig,   h_bad },
            { "dup_sig",     h_sig,   h_sig },
            { "dup_unsig",   h_unsig, h_unsig }
        };
        for (size_t p = 0; p < sizeof(pairs) / sizeof(pairs[0]); p++) {
            HANDLE arr[2];
            arr[0] = pairs[p].a;
            arr[1] = pairs[p].b;
            for (ULONG wt = 0; wt < 2; wt++) {
                for (int al = 0; al < 2; al++) {
                    NTSTATUS st = 0;
                    snprintf(key, sizeof(key), "ntwait.multi2.%s.%s.to0.a%d",
                             pairs[p].name, wtnames[wt], al);
                    SW_TRY_BEGIN();
                        st = pWMO(2u, arr, wt, (BOOLEAN)al, &zto);
                    SW_TRY_END();
                    emit_nt_aux(key, _exc, _exc_code, st, "aux=-", 0);
                    SW_TRY_DONE();
                }
            }
        }
        /* NULL timeout on guaranteed-signaled 2-handle waits. */
        {
            HANDLE a_ss[2] = { h_sig, h_sig2 };
            HANDLE a_su[2] = { h_sig, h_unsig };
            NTSTATUS st = 0;
            SW_TRY_BEGIN(); st = pWMO(2u, a_ss, 0u, FALSE, NULL); SW_TRY_END();
            emit_nt_aux("ntwait.multi2.sig_sig2.all.tonull", _exc, _exc_code, st, "aux=-", 0);
            SW_TRY_DONE();
            SW_TRY_BEGIN(); st = pWMO(2u, a_ss, 1u, FALSE, NULL); SW_TRY_END();
            emit_nt_aux("ntwait.multi2.sig_sig2.any.tonull", _exc, _exc_code, st, "aux=-", 0);
            SW_TRY_DONE();
            SW_TRY_BEGIN(); st = pWMO(2u, a_su, 1u, FALSE, NULL); SW_TRY_END();
            emit_nt_aux("ntwait.multi2.sig_unsig.any.tonull", _exc, _exc_code, st, "aux=-", 0);
            SW_TRY_DONE();
        }

        /* Count & pointer edge cases (0, 64, 65, NULL, unmapped, wt=99). */
        {
            HANDLE arr65[65];
            for (int i = 0; i < 65; i++) arr65[i] = h_sig;
            for (ULONG wt = 0; wt < 3; wt++) {
                NTSTATUS st = 0;
                snprintf(key, sizeof(key), "ntwait.multi.cnt0_arr.%s", wtnames[wt]);
                SW_TRY_BEGIN(); st = pWMO(0u, arr65, wt, FALSE, &zto); SW_TRY_END();
                emit_nt_aux(key, _exc, _exc_code, st, "aux=-", 0);
                SW_TRY_DONE();

                snprintf(key, sizeof(key), "ntwait.multi.cnt0_null.%s", wtnames[wt]);
                SW_TRY_BEGIN(); st = pWMO(0u, NULL, wt, FALSE, &zto); SW_TRY_END();
                emit_nt_aux(key, _exc, _exc_code, st, "aux=-", 0);
                SW_TRY_DONE();
            }

            NTSTATUS st = 0;
            SW_TRY_BEGIN(); st = pWMO(64u, arr65, 1u, FALSE, &zto); SW_TRY_END();
            emit_nt_aux("ntwait.multi.cnt64_any", _exc, _exc_code, st, "aux=-", 0);
            SW_TRY_DONE();

            SW_TRY_BEGIN(); st = pWMO(65u, arr65, 0u, FALSE, &zto); SW_TRY_END();
            emit_nt_aux("ntwait.multi.cnt65_all", _exc, _exc_code, st, "aux=-", 0);
            SW_TRY_DONE();

            SW_TRY_BEGIN(); st = pWMO(65u, arr65, 1u, FALSE, &zto); SW_TRY_END();
            emit_nt_aux("ntwait.multi.cnt65_any", _exc, _exc_code, st, "aux=-", 0);
            SW_TRY_DONE();

            SW_TRY_BEGIN(); st = pWMO(1u, NULL, 1u, FALSE, &zto); SW_TRY_END();
            emit_nt_aux("ntwait.multi.null_handles", _exc, _exc_code, st, "aux=-", 0);
            SW_TRY_DONE();

            SW_TRY_BEGIN(); st = pWMO(1u, (HANDLE *)unmapped, 1u, FALSE, &zto); SW_TRY_END();
            emit_nt_aux("ntwait.multi.unmapped_handles", _exc, _exc_code, st, "aux=-", 0);
            SW_TRY_DONE();

            SW_TRY_BEGIN(); st = pWMO(1u, arr65, 1u, FALSE, (PLARGE_INTEGER)unmapped); SW_TRY_END();
            emit_nt_aux("ntwait.multi.unmapped_timeout", _exc, _exc_code, st, "aux=-", 0);
            SW_TRY_DONE();

            SW_TRY_BEGIN(); st = pWMO(1u, arr65, 99u, FALSE, &zto); SW_TRY_END();
            emit_nt_aux("ntwait.multi.wt99", _exc, _exc_code, st, "aux=-", 0);
            SW_TRY_DONE();
        }
    }

    if (h_sig)    CloseHandle(h_sig);
    if (h_sig2)   CloseHandle(h_sig2);
    if (h_unsig)  CloseHandle(h_unsig);
    if (h_unsig2) CloseHandle(h_unsig2);
}

/* =========================================================================
 * Section 6: NtCreateKey / NtOpenKey / NtOpenKeyEx (HKCU\Software\TitaniaSweep5Tmp)
 * ========================================================================= */
static void probe_nt_key(HANDLE h_dir, HANDLE h_bad)
{
    typedef LONG (WINAPI *fn_RegOpenKeyExW)(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *fn_RegCloseKey)(HANDLE);
    typedef LONG (WINAPI *fn_RegDeleteTreeW)(HANDLE, LPCWSTR);

    fn_NtCreateKey   pCK   = (fn_NtCreateKey)gpa("ntdll.dll", "NtCreateKey");
    fn_NtOpenKey     pOK   = (fn_NtOpenKey)gpa("ntdll.dll", "NtOpenKey");
    fn_NtOpenKeyEx   pOKE  = (fn_NtOpenKeyEx)gpa("ntdll.dll", "NtOpenKeyEx");
    fn_NtDeleteKey   pDK   = (fn_NtDeleteKey)gpa("ntdll.dll", "NtDeleteKey");
    fn_NtClose       pCl   = (fn_NtClose)gpa("ntdll.dll", "NtClose");
    fn_RegOpenKeyExW pROK  = (fn_RegOpenKeyExW)gpa("advapi32.dll", "RegOpenKeyExW");
    fn_RegCloseKey   pRCK  = (fn_RegCloseKey)gpa("advapi32.dll", "RegCloseKey");
    fn_RegDeleteTreeW pRDT = (fn_RegDeleteTreeW)gpa("advapi32.dll", "RegDeleteTreeW");
    if (!pCK || !pOK || !pDK || !pCl || !pROK || !pRCK) return;

    HANDLE h_sw = NULL;
    if (pROK(SW_HKEY_CURRENT_USER, L"Software", 0, SW_KEY_READ | SW_KEY_CREATE_SUB_KEY, &h_sw) != 0 || !h_sw) {
        return;
    }

    /* Clean any stale leftover tree and create fresh HKCU\Software\TitaniaSweep5Tmp. */
    if (pRDT) pRDT(h_sw, L"TitaniaSweep5Tmp");

    WCHAR root_nm[]  = L"TitaniaSweep5Tmp";
    WCHAR exist_nm[] = L"exist";
    WCHAR vol_nm[]   = L"vol_parent";
    WCHAR new_nm[]   = L"sub_new";
    SW_UNICODE_STRING u_root, u_exist, u_vol, u_new;
    init_ustr(&u_root, root_nm);
    init_ustr(&u_exist, exist_nm);
    init_ustr(&u_vol, vol_nm);
    init_ustr(&u_new, new_nm);

    SW_OBJECT_ATTRIBUTES oa;
    HANDLE h_tmp = NULL, h_exist = NULL, h_vol = NULL;
    ULONG disp = 0;
    init_oa(&oa, h_sw, &u_root, SW_OBJ_CASE_INSENSITIVE);
    if (pCK(&h_tmp, SW_KEY_ALL_ACCESS, &oa, 0, NULL, 0u, &disp) < 0 || !h_tmp) {
        pRCK(h_sw);
        return;
    }
    init_oa(&oa, h_tmp, &u_exist, SW_OBJ_CASE_INSENSITIVE);
    pCK(&h_exist, SW_KEY_ALL_ACCESS, &oa, 0, NULL, 0u, &disp);
    init_oa(&oa, h_tmp, &u_vol, SW_OBJ_CASE_INSENSITIVE);
    pCK(&h_vol, SW_KEY_ALL_ACCESS, &oa, 0, NULL, SW_REG_OPTION_VOLATILE, &disp);

    char key[128];

    /* 6a. NtCreateKey options x {new_sub, exist_sub} + volatile-parent rules. */
    {
        struct kopt_e { const char *name; ULONG opts; };
        static const struct kopt_e kopts[] = {
            { "nonvol",    0u },
            { "volatile",  SW_REG_OPTION_VOLATILE },
            { "createlink",SW_REG_OPTION_CREATE_LINK },
            { "backup",    SW_REG_OPTION_BACKUP_RESTORE },
            { "openlink",  SW_REG_OPTION_OPEN_LINK },
            { "invalid10", 0x10u },
            { "allbits",   0xFFFFFFFFu }
        };
        for (int is_ex = 0; is_ex < 2; is_ex++) {
            for (size_t i = 0; i < sizeof(kopts) / sizeof(kopts[0]); i++) {
                init_oa(&oa, h_tmp, is_ex ? &u_exist : &u_new, SW_OBJ_CASE_INSENSITIVE);
                HANDLE hk = NULL;
                ULONG d = RL_SENTINEL;
                NTSTATUS st = 0;
                snprintf(key, sizeof(key), "ntkey.create.opt.%s.%s",
                         is_ex ? "exist" : "new", kopts[i].name);
                SW_TRY_BEGIN();
                    st = pCK(&hk, SW_KEY_ALL_ACCESS, &oa, 0, NULL, kopts[i].opts, &d);
                SW_TRY_END();
                int got = (hk != NULL) ? 1 : 0;
                if (got) {
                    if (!is_ex) pDK(hk);
                    pCl(hk);
                }
                emit_nt_val(key, _exc, _exc_code, st, "disp", (ULONG_PTR)d, 1, got);
                SW_TRY_DONE();
            }
        }

        /* Non-volatile vs volatile child under volatile parent. */
        for (int v = 0; v < 2; v++) {
            init_oa(&oa, h_vol, &u_new, SW_OBJ_CASE_INSENSITIVE);
            HANDLE hk = NULL;
            ULONG d = RL_SENTINEL;
            NTSTATUS st = 0;
            snprintf(key, sizeof(key), "ntkey.create.under_vol.%s", v == 0 ? "nonvol" : "volatile");
            SW_TRY_BEGIN();
                st = h_vol ? pCK(&hk, SW_KEY_ALL_ACCESS, &oa, 0, NULL,
                                 v == 0 ? 0u : SW_REG_OPTION_VOLATILE, &d)
                           : (NTSTATUS)0xC0000008L;
            SW_TRY_END();
            int got = (hk != NULL) ? 1 : 0;
            if (got) { pDK(hk); pCl(hk); }
            emit_nt_val(key, _exc, _exc_code, st, "disp", (ULONG_PTR)d, 1, got);
            SW_TRY_DONE();
        }
    }

    /* 6b. NtCreateKey access masks & invalid paths/roots/pointers. */
    {
        struct kacc_e { const char *name; ACCESS_MASK acc; };
        static const struct kacc_e kaccs[] = {
            { "zero",        0u },
            { "query_val",   SW_KEY_QUERY_VALUE },
            { "read",        SW_KEY_READ },
            { "write",       SW_KEY_WRITE },
            { "all",         SW_KEY_ALL_ACCESS },
            { "max_allowed", MAXIMUM_ALLOWED },
            { "generic_r",   GENERIC_READ },
            { "allbits",     0xFFFFFFFFu }
        };
        for (size_t i = 0; i < sizeof(kaccs) / sizeof(kaccs[0]); i++) {
            init_oa(&oa, h_tmp, &u_exist, SW_OBJ_CASE_INSENSITIVE);
            HANDLE hk = NULL;
            ULONG d = RL_SENTINEL;
            NTSTATUS st = 0;
            snprintf(key, sizeof(key), "ntkey.create.acc.%s", kaccs[i].name);
            SW_TRY_BEGIN();
                st = pCK(&hk, kaccs[i].acc, &oa, 0, NULL, 0u, &d);
            SW_TRY_END();
            int got = (hk != NULL) ? 1 : 0;
            if (got) pCl(hk);
            emit_nt_val(key, _exc, _exc_code, st, "disp", (ULONG_PTR)d, 1, got);
            SW_TRY_DONE();
        }

        WCHAR p_mpar[]  = L"no_such_parent\\child";
        WCHAR p_empty[] = L"";
        WCHAR p_lead[]  = L"\\bad_leading";
        WCHAR p_rel[]   = L"relative_no_root";

        struct kinv_e { const char *name; WCHAR *path; int mode; };
        struct kinv_e kinvs[] = {
            { "missing_parent", p_mpar,   0 },
            { "empty_name",     p_empty,  0 },
            { "leading_slash",  p_lead,   0 },
            { "bad_root",       exist_nm, 1 },
            { "file_root",      exist_nm, 2 },
            { "null_root_rel",  p_rel,    3 },
            { "null_oa",        exist_nm, 4 },
            { "null_handle",    exist_nm, 5 },
            { "null_disp",      exist_nm, 6 },
            { "bad_oa_len",     exist_nm, 7 }
        };
        for (size_t i = 0; i < sizeof(kinvs) / sizeof(kinvs[0]); i++) {
            SW_UNICODE_STRING us;
            init_ustr(&us, kinvs[i].path);
            HANDLE root = (kinvs[i].mode == 1) ? h_bad
                        : (kinvs[i].mode == 2) ? h_dir
                        : (kinvs[i].mode == 3) ? NULL
                        : h_tmp;
            init_oa(&oa, root, &us, SW_OBJ_CASE_INSENSITIVE);
            if (kinvs[i].mode == 7) oa.Length = 4u;
            HANDLE hk = NULL;
            ULONG d = RL_SENTINEL;
            NTSTATUS st = 0;
            snprintf(key, sizeof(key), "ntkey.create.inv.%s", kinvs[i].name);
            SW_TRY_BEGIN();
                st = pCK((kinvs[i].mode == 5) ? NULL : &hk, SW_KEY_READ,
                         (kinvs[i].mode == 4) ? NULL : &oa,
                         0, NULL, 0u, (kinvs[i].mode == 6) ? NULL : &d);
            SW_TRY_END();
            int got = (hk != NULL) ? 1 : 0;
            if (got) pCl(hk);
            emit_nt_val(key, _exc, _exc_code, st, "disp", (ULONG_PTR)d, 1, got);
            SW_TRY_DONE();
        }
    }

    /* 6c. NtOpenKey & NtOpenKeyEx matrix. */
    {
        struct kacc_e { const char *name; ACCESS_MASK acc; };
        static const struct kacc_e oaccs[] = {
            { "zero",        0u },
            { "read",        SW_KEY_READ },
            { "write",       SW_KEY_WRITE },
            { "all",         SW_KEY_ALL_ACCESS },
            { "max_allowed", MAXIMUM_ALLOWED },
            { "allbits",     0xFFFFFFFFu }
        };
        for (size_t i = 0; i < sizeof(oaccs) / sizeof(oaccs[0]); i++) {
            init_oa(&oa, h_tmp, &u_exist, SW_OBJ_CASE_INSENSITIVE);
            HANDLE hk = NULL;
            NTSTATUS st = 0;
            snprintf(key, sizeof(key), "ntkey.open.acc.%s", oaccs[i].name);
            SW_TRY_BEGIN();
                st = pOK(&hk, oaccs[i].acc, &oa);
            SW_TRY_END();
            int got = (hk != NULL) ? 1 : 0;
            if (got) pCl(hk);
            emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
            SW_TRY_DONE();
        }

        WCHAR p_miss[]  = L"no_such_key";
        WCHAR p_empty[] = L"";
        WCHAR p_rel[]   = L"relative_no_root";
        struct kinv_e { const char *name; WCHAR *path; int mode; };
        struct kinv_e oinvs[] = {
            { "missing",       p_miss,   0 },
            { "empty",         p_empty,  0 },
            { "bad_root",      exist_nm, 1 },
            { "file_root",     exist_nm, 2 },
            { "null_root_rel", p_rel,    3 },
            { "null_oa",       exist_nm, 4 },
            { "null_handle",   exist_nm, 5 },
            { "bad_oa_len",    exist_nm, 6 }
        };
        for (size_t i = 0; i < sizeof(oinvs) / sizeof(oinvs[0]); i++) {
            SW_UNICODE_STRING us;
            init_ustr(&us, oinvs[i].path);
            HANDLE root = (oinvs[i].mode == 1) ? h_bad
                        : (oinvs[i].mode == 2) ? h_dir
                        : (oinvs[i].mode == 3) ? NULL
                        : h_tmp;
            init_oa(&oa, root, &us, SW_OBJ_CASE_INSENSITIVE);
            if (oinvs[i].mode == 6) oa.Length = 4u;
            HANDLE hk = NULL;
            NTSTATUS st = 0;
            snprintf(key, sizeof(key), "ntkey.open.inv.%s", oinvs[i].name);
            SW_TRY_BEGIN();
                st = pOK((oinvs[i].mode == 5) ? NULL : &hk, SW_KEY_READ,
                         (oinvs[i].mode == 4) ? NULL : &oa);
            SW_TRY_END();
            int got = (hk != NULL) ? 1 : 0;
            if (got) pCl(hk);
            emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
            SW_TRY_DONE();
        }

        if (pOKE) {
            struct kopt_e { const char *name; ULONG opts; };
            static const struct kopt_e exopts[] = {
                { "none",      0u },
                { "volatile",  SW_REG_OPTION_VOLATILE },
                { "backup",    SW_REG_OPTION_BACKUP_RESTORE },
                { "openlink",  SW_REG_OPTION_OPEN_LINK },
                { "invalid10", 0x10u },
                { "allbits",   0xFFFFFFFFu }
            };
            SW_UNICODE_STRING u_miss;
            init_ustr(&u_miss, p_miss);
            for (int is_ex = 0; is_ex < 2; is_ex++) {
                for (size_t i = 0; i < sizeof(exopts) / sizeof(exopts[0]); i++) {
                    init_oa(&oa, h_tmp, is_ex ? &u_exist : &u_miss, SW_OBJ_CASE_INSENSITIVE);
                    HANDLE hk = NULL;
                    NTSTATUS st = 0;
                    snprintf(key, sizeof(key), "ntkey.openex.opt.%s.%s",
                             is_ex ? "exist" : "missing", exopts[i].name);
                    SW_TRY_BEGIN();
                        st = pOKE(&hk, SW_KEY_READ, &oa, exopts[i].opts);
                    SW_TRY_END();
                    int got = (hk != NULL) ? 1 : 0;
                    if (got) pCl(hk);
                    emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
                    SW_TRY_DONE();
                }
            }
            static const struct kacc_e exaccs[] = {
                { "zero",        0u },
                { "read",        SW_KEY_READ },
                { "max_allowed", MAXIMUM_ALLOWED },
                { "allbits",     0xFFFFFFFFu }
            };
            for (size_t i = 0; i < sizeof(exaccs) / sizeof(exaccs[0]); i++) {
                init_oa(&oa, h_tmp, &u_exist, SW_OBJ_CASE_INSENSITIVE);
                HANDLE hk = NULL;
                NTSTATUS st = 0;
                snprintf(key, sizeof(key), "ntkey.openex.acc.%s", exaccs[i].name);
                SW_TRY_BEGIN();
                    st = pOKE(&hk, exaccs[i].acc, &oa, 0u);
                SW_TRY_END();
                int got = (hk != NULL) ? 1 : 0;
                if (got) pCl(hk);
                emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
                SW_TRY_DONE();
            }
            for (int m = 0; m < 3; m++) {
                const char *mnames[3] = { "bad_root", "null_oa", "null_handle" };
                init_oa(&oa, (m == 0) ? h_bad : h_tmp, &u_exist, SW_OBJ_CASE_INSENSITIVE);
                HANDLE hk = NULL;
                NTSTATUS st = 0;
                snprintf(key, sizeof(key), "ntkey.openex.inv.%s", mnames[m]);
                SW_TRY_BEGIN();
                    st = pOKE((m == 2) ? NULL : &hk, SW_KEY_READ,
                              (m == 1) ? NULL : &oa, 0u);
                SW_TRY_END();
                int got = (hk != NULL) ? 1 : 0;
                if (got) pCl(hk);
                emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
                SW_TRY_DONE();
            }
        }
    }

    /* Clean up disposable registry subtree completely. */
    if (h_vol)   { pDK(h_vol);   pCl(h_vol); }
    if (h_exist) { pDK(h_exist); pCl(h_exist); }
    if (h_tmp)   { pDK(h_tmp);   pCl(h_tmp); }
    if (pRDT)    pRDT(h_sw, L"TitaniaSweep5Tmp");
    pRCK(h_sw);
}

/* =========================================================================
 * Section 7: NtCreateEvent / Mutant / Semaphore / Timer / IoCompletion
 * ========================================================================= */
static void probe_nt_sync(void *unmapped, HANDLE h_bad)
{
    fn_NtCreateEvent        pCE  = (fn_NtCreateEvent)gpa("ntdll.dll", "NtCreateEvent");
    fn_NtCreateMutant       pCM  = (fn_NtCreateMutant)gpa("ntdll.dll", "NtCreateMutant");
    fn_NtCreateSemaphore    pCS  = (fn_NtCreateSemaphore)gpa("ntdll.dll", "NtCreateSemaphore");
    fn_NtCreateTimer        pCT  = (fn_NtCreateTimer)gpa("ntdll.dll", "NtCreateTimer");
    fn_NtCreateIoCompletion pCIO = (fn_NtCreateIoCompletion)gpa("ntdll.dll", "NtCreateIoCompletion");
    fn_NtClose              pCl  = (fn_NtClose)gpa("ntdll.dll", "NtClose");
    if (!pCl) return;

    char key[128];
    SW_OBJECT_ATTRIBUTES oa_badlen, oa_badroot;
    WCHAR dummy_nm[] = L"tt_bad_root_obj";
    SW_UNICODE_STRING u_dummy;
    init_ustr(&u_dummy, dummy_nm);
    init_oa(&oa_badlen, NULL, NULL, 0u);
    oa_badlen.Length = 4u;
    init_oa(&oa_badroot, h_bad, &u_dummy, 0u);

    /* 7a. NtCreateEvent */
    if (pCE) {
        static const ULONG ev_types[4] = { 0u, 1u, 2u, 99u };
        for (size_t t = 0; t < 4; t++) {
            for (int init = 0; init < 2; init++) {
                HANDLE h = NULL;
                NTSTATUS st = 0;
                snprintf(key, sizeof(key), "ntsync.event.t%lu.i%d", (unsigned long)ev_types[t], init);
                SW_TRY_BEGIN();
                    st = pCE(&h, EVENT_ALL_ACCESS, NULL, ev_types[t], (BOOLEAN)init);
                SW_TRY_END();
                int got = (h != NULL) ? 1 : 0;
                if (got) pCl(h);
                emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
                SW_TRY_DONE();
            }
        }
        struct acc_e { const char *name; ACCESS_MASK acc; };
        static const struct acc_e accs[] = {
            { "zero", 0u }, { "all", EVENT_ALL_ACCESS }, { "gen_all", GENERIC_ALL }, { "allbits", 0xFFFFFFFFu }
        };
        for (size_t i = 0; i < 4; i++) {
            HANDLE h = NULL;
            NTSTATUS st = 0;
            snprintf(key, sizeof(key), "ntsync.event.acc.%s", accs[i].name);
            SW_TRY_BEGIN();
                st = pCE(&h, accs[i].acc, NULL, 0u, FALSE);
            SW_TRY_END();
            int got = (h != NULL) ? 1 : 0;
            if (got) pCl(h);
            emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
            SW_TRY_DONE();
        }
        const char *enames[4] = { "null_handle", "bad_oa_len", "oa_unmapped", "oa_bad_root" };
        for (int e = 0; e < 4; e++) {
            HANDLE h = NULL;
            NTSTATUS st = 0;
            SW_OBJECT_ATTRIBUTES *poa = (e == 1) ? &oa_badlen
                                      : (e == 2) ? (SW_OBJECT_ATTRIBUTES *)unmapped
                                      : (e == 3) ? &oa_badroot : NULL;
            snprintf(key, sizeof(key), "ntsync.event.edge.%s", enames[e]);
            SW_TRY_BEGIN();
                st = pCE(e == 0 ? NULL : &h, EVENT_ALL_ACCESS, poa, 0u, FALSE);
            SW_TRY_END();
            int got = (h != NULL) ? 1 : 0;
            if (got) pCl(h);
            emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
            SW_TRY_DONE();
        }
    }

    /* 7b. NtCreateMutant */
    if (pCM) {
        struct acc_e { const char *name; ACCESS_MASK acc; };
        static const struct acc_e accs[] = {
            { "zero", 0u }, { "all", MUTANT_ALL_ACCESS }, { "sync", SYNCHRONIZE }, { "allbits", 0xFFFFFFFFu }
        };
        for (int own = 0; own < 2; own++) {
            for (size_t i = 0; i < 4; i++) {
                HANDLE h = NULL;
                NTSTATUS st = 0;
                snprintf(key, sizeof(key), "ntsync.mutant.own%d.%s", own, accs[i].name);
                SW_TRY_BEGIN();
                    st = pCM(&h, accs[i].acc, NULL, (BOOLEAN)own);
                SW_TRY_END();
                int got = (h != NULL) ? 1 : 0;
                if (got) pCl(h);
                emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
                SW_TRY_DONE();
            }
        }
        const char *enames[4] = { "null_handle", "bad_oa_len", "oa_unmapped", "oa_bad_root" };
        for (int e = 0; e < 4; e++) {
            HANDLE h = NULL;
            NTSTATUS st = 0;
            SW_OBJECT_ATTRIBUTES *poa = (e == 1) ? &oa_badlen
                                      : (e == 2) ? (SW_OBJECT_ATTRIBUTES *)unmapped
                                      : (e == 3) ? &oa_badroot : NULL;
            snprintf(key, sizeof(key), "ntsync.mutant.edge.%s", enames[e]);
            SW_TRY_BEGIN();
                st = pCM(e == 0 ? NULL : &h, MUTANT_ALL_ACCESS, poa, FALSE);
            SW_TRY_END();
            int got = (h != NULL) ? 1 : 0;
            if (got) pCl(h);
            emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
            SW_TRY_DONE();
        }
    }

    /* 7c. NtCreateSemaphore */
    if (pCS) {
        struct sem_e { const char *name; LONG init; LONG maxc; };
        static const struct sem_e sems[] = {
            { "0_1",      0,          1 },
            { "1_1",      1,          1 },
            { "0_10",     0,          10 },
            { "5_10",     5,          10 },
            { "2_1",      2,          1 },
            { "0_0",      0,          0 },
            { "m1_1",    -1,          1 },
            { "0_m1",     0,         -1 },
            { "m1_m1",   -1,         -1 },
            { "max_max",  0x7FFFFFFF, 0x7FFFFFFF }
        };
        for (size_t i = 0; i < sizeof(sems) / sizeof(sems[0]); i++) {
            HANDLE h = NULL;
            NTSTATUS st = 0;
            snprintf(key, sizeof(key), "ntsync.sem.cnt.%s", sems[i].name);
            SW_TRY_BEGIN();
                st = pCS(&h, SEMAPHORE_ALL_ACCESS, NULL, sems[i].init, sems[i].maxc);
            SW_TRY_END();
            int got = (h != NULL) ? 1 : 0;
            if (got) pCl(h);
            emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
            SW_TRY_DONE();
        }
        struct acc_e { const char *name; ACCESS_MASK acc; };
        static const struct acc_e accs[] = {
            { "zero", 0u }, { "all", SEMAPHORE_ALL_ACCESS }, { "gen_r", GENERIC_READ }, { "allbits", 0xFFFFFFFFu }
        };
        for (size_t i = 0; i < 4; i++) {
            HANDLE h = NULL;
            NTSTATUS st = 0;
            snprintf(key, sizeof(key), "ntsync.sem.acc.%s", accs[i].name);
            SW_TRY_BEGIN();
                st = pCS(&h, accs[i].acc, NULL, 0, 1);
            SW_TRY_END();
            int got = (h != NULL) ? 1 : 0;
            if (got) pCl(h);
            emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
            SW_TRY_DONE();
        }
        const char *enames[4] = { "null_handle", "bad_oa_len", "oa_unmapped", "oa_bad_root" };
        for (int e = 0; e < 4; e++) {
            HANDLE h = NULL;
            NTSTATUS st = 0;
            SW_OBJECT_ATTRIBUTES *poa = (e == 1) ? &oa_badlen
                                      : (e == 2) ? (SW_OBJECT_ATTRIBUTES *)unmapped
                                      : (e == 3) ? &oa_badroot : NULL;
            snprintf(key, sizeof(key), "ntsync.sem.edge.%s", enames[e]);
            SW_TRY_BEGIN();
                st = pCS(e == 0 ? NULL : &h, SEMAPHORE_ALL_ACCESS, poa, 0, 1);
            SW_TRY_END();
            int got = (h != NULL) ? 1 : 0;
            if (got) pCl(h);
            emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
            SW_TRY_DONE();
        }
    }

    /* 7d. NtCreateTimer */
    if (pCT) {
        static const ULONG ttypes[4] = { 0u, 1u, 2u, 99u };
        for (size_t t = 0; t < 4; t++) {
            HANDLE h = NULL;
            NTSTATUS st = 0;
            snprintf(key, sizeof(key), "ntsync.timer.t%lu", (unsigned long)ttypes[t]);
            SW_TRY_BEGIN();
                st = pCT(&h, TIMER_ALL_ACCESS, NULL, ttypes[t]);
            SW_TRY_END();
            int got = (h != NULL) ? 1 : 0;
            if (got) pCl(h);
            emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
            SW_TRY_DONE();
        }
        struct acc_e { const char *name; ACCESS_MASK acc; };
        static const struct acc_e accs[] = {
            { "zero", 0u }, { "all", TIMER_ALL_ACCESS }, { "gen_all", GENERIC_ALL }, { "allbits", 0xFFFFFFFFu }
        };
        for (size_t i = 0; i < 4; i++) {
            HANDLE h = NULL;
            NTSTATUS st = 0;
            snprintf(key, sizeof(key), "ntsync.timer.acc.%s", accs[i].name);
            SW_TRY_BEGIN();
                st = pCT(&h, accs[i].acc, NULL, 0u);
            SW_TRY_END();
            int got = (h != NULL) ? 1 : 0;
            if (got) pCl(h);
            emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
            SW_TRY_DONE();
        }
        const char *enames[4] = { "null_handle", "bad_oa_len", "oa_unmapped", "oa_bad_root" };
        for (int e = 0; e < 4; e++) {
            HANDLE h = NULL;
            NTSTATUS st = 0;
            SW_OBJECT_ATTRIBUTES *poa = (e == 1) ? &oa_badlen
                                      : (e == 2) ? (SW_OBJECT_ATTRIBUTES *)unmapped
                                      : (e == 3) ? &oa_badroot : NULL;
            snprintf(key, sizeof(key), "ntsync.timer.edge.%s", enames[e]);
            SW_TRY_BEGIN();
                st = pCT(e == 0 ? NULL : &h, TIMER_ALL_ACCESS, poa, 0u);
            SW_TRY_END();
            int got = (h != NULL) ? 1 : 0;
            if (got) pCl(h);
            emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
            SW_TRY_DONE();
        }
    }

    /* 7e. NtCreateIoCompletion */
    if (pCIO) {
        static const ULONG concs[4] = { 0u, 1u, 4u, 0xFFFFFFFFu };
        for (size_t c = 0; c < 4; c++) {
            HANDLE h = NULL;
            NTSTATUS st = 0;
            snprintf(key, sizeof(key), "ntsync.iocp.c%lu", (unsigned long)concs[c]);
            SW_TRY_BEGIN();
                st = pCIO(&h, 0x1F0003u, NULL, concs[c]);
            SW_TRY_END();
            int got = (h != NULL) ? 1 : 0;
            if (got) pCl(h);
            emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
            SW_TRY_DONE();
        }
        struct acc_e { const char *name; ACCESS_MASK acc; };
        static const struct acc_e accs[] = {
            { "zero", 0u }, { "all", 0x1F0003u }, { "gen_all", GENERIC_ALL }, { "allbits", 0xFFFFFFFFu }
        };
        for (size_t i = 0; i < 4; i++) {
            HANDLE h = NULL;
            NTSTATUS st = 0;
            snprintf(key, sizeof(key), "ntsync.iocp.acc.%s", accs[i].name);
            SW_TRY_BEGIN();
                st = pCIO(&h, accs[i].acc, NULL, 0u);
            SW_TRY_END();
            int got = (h != NULL) ? 1 : 0;
            if (got) pCl(h);
            emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
            SW_TRY_DONE();
        }
        const char *enames[4] = { "null_handle", "bad_oa_len", "oa_unmapped", "oa_bad_root" };
        for (int e = 0; e < 4; e++) {
            HANDLE h = NULL;
            NTSTATUS st = 0;
            SW_OBJECT_ATTRIBUTES *poa = (e == 1) ? &oa_badlen
                                      : (e == 2) ? (SW_OBJECT_ATTRIBUTES *)unmapped
                                      : (e == 3) ? &oa_badroot : NULL;
            snprintf(key, sizeof(key), "ntsync.iocp.edge.%s", enames[e]);
            SW_TRY_BEGIN();
                st = pCIO(e == 0 ? NULL : &h, 0x1F0003u, poa, 0u);
            SW_TRY_END();
            int got = (h != NULL) ? 1 : 0;
            if (got) pCl(h);
            emit_nt_aux(key, _exc, _exc_code, st, got ? "handle=1" : "handle=0", got);
            SW_TRY_DONE();
        }
    }
}

/* =========================================================================
 * Section 8: CreateFileW / GetFileAttributesW / GetFileAttributesExW
 * ========================================================================= */
static void probe_w32_file(const WCHAR *work_dir, const WCHAR *exist_file,
                           const WCHAR *exist_dir)
{
    WCHAR tmp_f[MAX_PATH], miss_f[MAX_PATH];
    swprintf(tmp_f, MAX_PATH, L"%ls\\w32_ex.dat", work_dir);
    swprintf(miss_f, MAX_PATH, L"%ls\\w32_ms.dat", work_dir);

    char key[128];
    char rbuf[32];

    /* 8a. CreateFileW creation-disposition x target matrix. */
    {
        struct disp_e { const char *name; DWORD val; };
        static const struct disp_e disps[] = {
            { "INV0",              0u },
            { "CREATE_NEW",        CREATE_NEW },
            { "CREATE_ALWAYS",     CREATE_ALWAYS },
            { "OPEN_EXISTING",     OPEN_EXISTING },
            { "OPEN_ALWAYS",       OPEN_ALWAYS },
            { "TRUNCATE_EXISTING", TRUNCATE_EXISTING },
            { "INV6",              6u },
            { "INV99",             99u }
        };
        const char *tnames[4] = { "exist_file", "missing_file", "exist_dir", "exist_dir_bk" };

        for (int t = 0; t < 4; t++) {
            for (size_t d = 0; d < sizeof(disps) / sizeof(disps[0]); d++) {
                if (t == 0) write_pattern_file(tmp_f, 64, 0x42);
                else if (t == 1) remove_path_any(miss_f);

                const WCHAR *p = (t == 0) ? tmp_f : (t == 1) ? miss_f : exist_dir;
                DWORD fl = (t == 3) ? FILE_FLAG_BACKUP_SEMANTICS : FILE_ATTRIBUTE_NORMAL;
                HANDLE fh = INVALID_HANDLE_VALUE;
                DWORD gle = 0;
                snprintf(key, sizeof(key), "w32file.create.disp.%s.%s", tnames[t], disps[d].name);
                SW_TRY_BEGIN();
                    SetLastError(GLE_SENTINEL);
                    fh = CreateFileW(p, GENERIC_READ | GENERIC_WRITE,
                                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                     NULL, disps[d].val, fl, NULL);
                    gle = GetLastError();
                SW_TRY_END();
                int got = (fh != INVALID_HANDLE_VALUE && fh != NULL) ? 1 : 0;
                if (got) CloseHandle(fh);
                if (t == 0) remove_path_any(tmp_f);
                else if (t == 1) remove_path_any(miss_f);
                emit_w32(key, _exc, _exc_code, got ? "1" : "0", gle, got);
                SW_TRY_DONE();
            }
        }
    }

    /* 8b. CreateFileW share-mode conflict matrix + invalid share bits. */
    {
        struct named_dw { const char *name; DWORD val; };
        static const struct named_dw shares[] = {
            { "none", 0u },
            { "R",    FILE_SHARE_READ },
            { "W",    FILE_SHARE_WRITE },
            { "RW",   FILE_SHARE_READ | FILE_SHARE_WRITE },
            { "RWD",  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE }
        };
        static const struct named_dw accs[] = {
            { "R",    GENERIC_READ },
            { "W",    GENERIC_WRITE },
            { "ZERO", 0u }
        };

        write_pattern_file(tmp_f, 64, 0x42);
        for (size_t s = 0; s < sizeof(shares) / sizeof(shares[0]); s++) {
            HANDLE h1 = CreateFileW(tmp_f, GENERIC_READ | GENERIC_WRITE, shares[s].val,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            for (size_t a = 0; a < sizeof(accs) / sizeof(accs[0]); a++) {
                HANDLE h2 = INVALID_HANDLE_VALUE;
                DWORD gle = 0;
                snprintf(key, sizeof(key), "w32file.create.share.hold_%s.open_%s",
                         shares[s].name, accs[a].name);
                SW_TRY_BEGIN();
                    SetLastError(GLE_SENTINEL);
                    if (h1 != INVALID_HANDLE_VALUE) {
                        h2 = CreateFileW(tmp_f, accs[a].val,
                                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                         NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                        gle = GetLastError();
                    } else {
                        gle = ERROR_INVALID_HANDLE;
                    }
                SW_TRY_END();
                int got = (h2 != INVALID_HANDLE_VALUE && h2 != NULL) ? 1 : 0;
                if (got) CloseHandle(h2);
                emit_w32(key, _exc, _exc_code, got ? "1" : "0", gle, got);
                SW_TRY_DONE();
            }
            if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        }

        static const struct named_dw badsh[] = { { "invalid8", 0x8u }, { "allbits", 0xFFFFFFFFu } };
        for (size_t i = 0; i < 2; i++) {
            HANDLE fh = INVALID_HANDLE_VALUE;
            DWORD gle = 0;
            snprintf(key, sizeof(key), "w32file.create.badshare.%s", badsh[i].name);
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                fh = CreateFileW(tmp_f, GENERIC_READ, badsh[i].val, NULL,
                                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                gle = GetLastError();
            SW_TRY_END();
            int got = (fh != INVALID_HANDLE_VALUE && fh != NULL) ? 1 : 0;
            if (got) CloseHandle(fh);
            emit_w32(key, _exc, _exc_code, got ? "1" : "0", gle, got);
            SW_TRY_DONE();
        }
        remove_path_any(tmp_f);
    }

    /* 8c. CreateFileW flags/attributes & special targets. */
    {
        struct cf_spec { const char *name; const WCHAR *path; DWORD acc; DWORD disp; DWORD fl; int clean; };
        struct cf_spec cspecs[] = {
            { "flag_normal",     miss_f,             GENERIC_READ | GENERIC_WRITE, CREATE_NEW,    FILE_ATTRIBUTE_NORMAL,     1 },
            { "flag_readonly",   miss_f,             GENERIC_READ | GENERIC_WRITE, CREATE_NEW,    FILE_ATTRIBUTE_READONLY,   1 },
            { "flag_overlapped", exist_file,         GENERIC_READ,                 OPEN_EXISTING, FILE_FLAG_OVERLAPPED,      0 },
            { "flag_delclose",   miss_f,             GENERIC_READ | GENERIC_WRITE | DELETE, CREATE_NEW, FILE_FLAG_DELETE_ON_CLOSE, 1 },
            { "flag_bk_file",    exist_file,         GENERIC_READ,                 OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS,0 },
            { "flag_bk_dir",     exist_dir,          GENERIC_READ,                 OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS,0 },
            { "flag_nobuf",      exist_file,         GENERIC_READ,                 OPEN_EXISTING, FILE_FLAG_NO_BUFFERING,    0 },
            { "flag_zero",       exist_file,         GENERIC_READ,                 OPEN_EXISTING, 0u,                        0 },
            { "target_nul",      L"NUL",             GENERIC_READ | GENERIC_WRITE, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,     0 },
            { "target_dev_nul",  L"\\\\.\\NUL",      GENERIC_READ | GENERIC_WRITE, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,     0 },
            { "target_empty",    L"",                GENERIC_READ,                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,     0 },
            { "target_badchars", L"C:\\bad<|>path",  GENERIC_READ,                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,     0 },
            { "target_null",     NULL,               GENERIC_READ,                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,     0 }
        };
        for (size_t i = 0; i < sizeof(cspecs) / sizeof(cspecs[0]); i++) {
            if (cspecs[i].clean) remove_path_any(miss_f);
            HANDLE fh = INVALID_HANDLE_VALUE;
            DWORD gle = 0;
            snprintf(key, sizeof(key), "w32file.create.spec.%s", cspecs[i].name);
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                fh = CreateFileW(cspecs[i].path, cspecs[i].acc,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 NULL, cspecs[i].disp, cspecs[i].fl, NULL);
                gle = GetLastError();
            SW_TRY_END();
            int got = (fh != INVALID_HANDLE_VALUE && fh != NULL) ? 1 : 0;
            if (got) CloseHandle(fh);
            if (cspecs[i].clean) remove_path_any(miss_f);
            emit_w32(key, _exc, _exc_code, got ? "1" : "0", gle, got);
            SW_TRY_DONE();
        }
    }

    /* 8d. GetFileAttributesW & GetFileAttributesExW across target & info-level matrix. */
    {
        remove_path_any(miss_f);
        struct tgt_e { const char *name; const WCHAR *path; };
        struct tgt_e tgts[] = {
            { "exist_file", exist_file },
            { "exist_dir",  exist_dir },
            { "missing",    miss_f },
            { "nul",        L"NUL" },
            { "dev_nul",    L"\\\\.\\NUL" },
            { "empty",      L"" },
            { "badchars",   L"C:\\bad<|>path" },
            { "null",       NULL }
        };

        for (size_t t = 0; t < sizeof(tgts) / sizeof(tgts[0]); t++) {
            DWORD a = INVALID_FILE_ATTRIBUTES;
            DWORD gle = 0;
            snprintf(key, sizeof(key), "w32file.getattr.%s", tgts[t].name);
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                a = GetFileAttributesW(tgts[t].path);
                gle = GetLastError();
            SW_TRY_END();
            if (a == INVALID_FILE_ATTRIBUTES) {
                snprintf(rbuf, sizeof(rbuf), "0xffffffff");
            } else {
                /* Mask volume-dependent indexing/compression bits so NTFS & tmpfs stay deterministic. */
                DWORD norm = a & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN |
                                  FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_DIRECTORY |
                                  FILE_ATTRIBUTE_NORMAL);
                snprintf(rbuf, sizeof(rbuf), "ok:0x%02lx", (unsigned long)norm);
            }
            emit_w32(key, _exc, _exc_code, rbuf, gle, 0);
            SW_TRY_DONE();
        }

        struct lvl_e { const char *name; GET_FILEEX_INFO_LEVELS lvl; };
        static const struct lvl_e lvls[] = {
            { "0",  GetFileExInfoStandard },
            { "1",  GetFileExMaxInfoLevel },
            { "m1", (GET_FILEEX_INFO_LEVELS)-1 }
        };
        for (size_t l = 0; l < sizeof(lvls) / sizeof(lvls[0]); l++) {
            for (size_t t = 0; t < sizeof(tgts) / sizeof(tgts[0]); t++) {
                WIN32_FILE_ATTRIBUTE_DATA fad;
                memset(&fad, FILL_BYTE, sizeof(fad));
                BOOL ok = FALSE;
                DWORD gle = 0;
                snprintf(key, sizeof(key), "w32file.getattrex.l%s.%s", lvls[l].name, tgts[t].name);
                SW_TRY_BEGIN();
                    SetLastError(GLE_SENTINEL);
                    ok = GetFileAttributesExW(tgts[t].path, lvls[l].lvl, &fad);
                    gle = GetLastError();
                SW_TRY_END();
                int mut = buf_mutated((const unsigned char *)&fad, sizeof(fad), FILL_BYTE);
                emit_w32(key, _exc, _exc_code, ok ? "1" : "0", gle, mut);
                SW_TRY_DONE();
            }
        }

        /* GetFileAttributesExW NULL info pointer on existing & missing file. */
        for (int k = 0; k < 2; k++) {
            BOOL ok = FALSE;
            DWORD gle = 0;
            snprintf(key, sizeof(key), "w32file.getattrex.null_info.%s", k == 0 ? "exist" : "missing");
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                ok = GetFileAttributesExW(k == 0 ? exist_file : miss_f, GetFileExInfoStandard, NULL);
                gle = GetLastError();
            SW_TRY_END();
            emit_w32(key, _exc, _exc_code, ok ? "1" : "0", gle, 0);
            SW_TRY_DONE();
        }
    }
}

int main(void)
{
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, sweep_veh);
#endif
    disable_dangerous_privileges();

    /* Reserved-only unmapped page for guaranteed-faulting pointer probes. */
    void *unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    if (!unmapped) unmapped = (void *)(uintptr_t)0x10000ULL;

    /* Create dedicated disposable working directory inside %TEMP% (fallback Z:\tmp for ro sandbox). */
    WCHAR tmp_base[MAX_PATH];
    WCHAR work_dir[MAX_PATH];
    WCHAR exist_dir[MAX_PATH];
    WCHAR exist_file[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    GetTempPathW(MAX_PATH, tmp_base);
    size_t tl = wcslen(tmp_base);
    if (tl > 0 && tmp_base[tl - 1] == L'\\') tmp_base[tl - 1] = 0;
    swprintf(work_dir, MAX_PATH, L"%ls\\tt_sweep5_%lu", tmp_base, (unsigned long)pid);
    if (!CreateDirectoryW(work_dir, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
        wcscpy(tmp_base, L"Z:\\tmp");
        swprintf(work_dir, MAX_PATH, L"%ls\\tt_sweep5_%lu", tmp_base, (unsigned long)pid);
        CreateDirectoryW(work_dir, NULL);
    }

    swprintf(exist_dir, MAX_PATH, L"%ls\\sub", work_dir);
    swprintf(exist_file, MAX_PATH, L"%ls\\exist.dat", work_dir);
    CreateDirectoryW(exist_dir, NULL);
    write_pattern_file(exist_file, 4096, 0x42);

    HANDLE h_dir = CreateFileW(exist_dir, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                               OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    HANDLE h_bad = (HANDLE)(uintptr_t)0xdeadbeefULL;

    printf("# sweep5_oracle arch=%s ptr=%zu\n", sizeof(void *) == 8 ? "x64" : "x86", sizeof(void *));

    probe_nt_file(work_dir, exist_dir, unmapped, h_bad);
    probe_nt_section(work_dir, unmapped, h_bad);
    probe_nt_rwvm(unmapped, h_bad);
    probe_nt_thread(unmapped, h_bad);
    probe_nt_wait(unmapped, h_bad);
    probe_nt_key(h_dir, h_bad);
    probe_nt_sync(unmapped, h_bad);
    probe_w32_file(work_dir, exist_file, exist_dir);

    fflush(stdout);

    /* 100% cleanup of handles, temp files, temp directories, and allocations. */
    if (h_dir && h_dir != INVALID_HANDLE_VALUE) CloseHandle(h_dir);
    remove_path_any(exist_file);
    RemoveDirectoryW(exist_dir);
    RemoveDirectoryW(work_dir);
    if (unmapped && unmapped != (void *)(uintptr_t)0x10000ULL) VirtualFree(unmapped, 0, MEM_RELEASE);
    return 0;
}
