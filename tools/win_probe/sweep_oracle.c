/*
 * sweep_oracle.c — Exhaustive Anti-Cheat NT Syscall & Info-Class Sweep Oracle
 *
 * Compiles identically with MSVC (cl /nologo /O2 /std:c11, x64 & x86) and
 * MinGW GCC (x86_64/i686-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra).
 *
 * 100% non-destructive, SEH/VEH-guarded, CI-safe even under elevated
 * Administrator tokens (explicitly disables dangerous privileges and only
 * issues failing/non-mutating inputs to NtSet* syscalls).
 *
 * TSV output (deterministic across runs & machines — no raw PIDs/timestamps/addrs):
 *   <key>\tstatus=0x<hex>\tretlen=<0|N|>0|UNCHANGED|->\tmutated=<0|1>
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

typedef struct _SW_PROCESS_BASIC_INFO {
    NTSTATUS ExitStatus;
    PVOID PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} SW_PROCESS_BASIC_INFO;

#define RL_SENTINEL 0xDEADBEEFu
#define FILL_BYTE   0xA5u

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

static void emit_row(const char *key, int exc, DWORD exc_code, NTSTATUS st,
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

/* Disable dangerous privileges on elevated CI runners so Set* probes cannot mutate state. */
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

/* Whitelist of fixed-size NtQuerySystemInformation classes (independent of CPU/proc/handle count). */
static int qsi_is_fixed(ULONG cls)
{
    switch (cls) {
    case 0:   /* SystemBasicInformation */
    case 1:   /* SystemProcessorInformation */
    case 2:   /* SystemPerformanceInformation */
    case 3:   /* SystemTimeOfDayInformation */
    case 7:   /* SystemDeviceInformation */
    case 21:  /* SystemFileCacheInformation */
    case 33:  /* SystemExceptionInformation */
    case 35:  /* SystemKernelDebuggerInformation */
    case 36:  /* SystemContextSwitchInformation */
    case 37:  /* SystemRegistryQuotaInformation */
    case 44:  /* SystemCurrentTimeZoneInformation */
    case 90:  /* SystemBootEnvironmentInformation */
    case 103: /* SystemCodeIntegrityInformation */
    case 145: /* SystemSecureBootInformation */
    case 149: /* SystemKernelDebuggerInformationEx */
    case 159: /* SystemHypervisorDetailInformation */
    case 163: /* SystemKernelDebuggerFlags */
    case 165: /* SystemIsolatedUserModeInformation */
    case 196: /* SystemKernelVaShadowInformation */
        return 1;
    default:
        return 0;
    }
}

static int qip_is_var(ULONG cls)
{
    switch (cls) {
    case 15: /* ProcessWorkingSetWatch */
    case 27: /* ProcessImageFileName */
    case 32: /* ProcessHandleTracing */
    case 42: /* ProcessWorkingSetWatchEx */
    case 43: /* ProcessImageFileNameWin32 */
    case 47: /* ProcessTelemetryCoverage / variable */
    case 51: /* ProcessHandleInformation */
    case 53: /* ProcessDynamicFunctionTableInformation */
    case 58: /* ProcessHandleTable */
    case 60: /* ProcessCommandLineInformation */
    case 66: /* ProcessSubsystemProcess / variable */
    case 67: /* ProcessWin32kSyscallFilter / variable */
    case 85: /* ProcessActivityThrottlePolicy / variable */
    case 117: /* ProcessVariableInfo */
        return 1;
    default:
        return 0;
    }
}

static int qit_is_var(ULONG cls)
{
    return (cls == 38); /* ThreadNameInformation */
}

static int qobj_is_var(ULONG cls)
{
    return (cls == 1 || cls == 3); /* ObjectNameInformation, ObjectTypesInformation */
}

static int qvm_is_var(ULONG cls)
{
    return (cls == 1 || cls == 2); /* MemoryWorkingSetInformation, MemoryMappedFilenameInformation */
}

static int qfile_is_var(ULONG cls)
{
    switch (cls) {
    case 9:  /* FileNameInformation */
    case 18: /* FileAllInformation */
    case 21: /* FileAlternateNameInformation */
    case 22: /* FileStreamInformation */
    case 46: /* FileHardLinkInformation */
    case 47: /* FileProcessIdsUsingFileInformation */
    case 48: /* FileNormalizedNameInformation */
    case 49: /* FileNetworkPhysicalNameInformation */
    case 58: /* FileVolumeNameInformation */
    case 62: /* FileHardLinkFullIdInformation */
        return 1;
    default:
        return 0;
    }
}

static int qvol_is_var(ULONG cls)
{
    return (cls == 1 || cls == 5 || cls == 9); /* Volume, Attribute, DriverPath */
}

/* Whitelist of fixed-size NtQueryInformationToken classes (independent of SID/group/priv count). */
static int qtok_is_fixed(ULONG cls)
{
    switch (cls) {
    case 7:  /* TokenSource */
    case 8:  /* TokenType */
    case 9:  /* TokenImpersonationLevel */
    case 10: /* TokenStatistics */
    case 12: /* TokenSessionId */
    case 14: /* TokenSessionReference */
    case 15: /* TokenSandBoxInert */
    case 17: /* TokenOrigin */
    case 18: /* TokenElevationType */
    case 19: /* TokenLinkedToken */
    case 20: /* TokenElevation */
    case 21: /* TokenHasRestrictions */
    case 23: /* TokenVirtualizationAllowed */
    case 24: /* TokenVirtualizationEnabled */
    case 26: /* TokenUIAccess */
    case 27: /* TokenMandatoryPolicy */
    case 29: /* TokenIsAppContainer */
    case 32: /* TokenAppContainerNumber */
    case 40: /* TokenIsRestricted */
    case 42: /* TokenPrivateNameSpace */
    case 45: /* TokenChildProcessFlags */
    case 46: /* TokenIsLessPrivilegedAppContainer */
    case 47: /* TokenIsSandboxed */
    case 48: /* TokenIsAppSilo */
        return 1;
    default:
        return 0;
    }
}

static DWORD WINAPI suspended_worker_proc(void *arg)
{
    HANDLE ev = (HANDLE)arg;
    if (ev) WaitForSingleObject(ev, 5000);
    return 0;
}

static void *read_child_image_base(HANDLE hProc, void *fallback)
{
    typedef NTSTATUS (NTAPI *fn_QIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    fn_QIP pQIP = (fn_QIP)gpa("ntdll.dll", "NtQueryInformationProcess");
    if (!pQIP || !hProc) return fallback;
    SW_PROCESS_BASIC_INFO pbi;
    ULONG rl = 0;
    memset(&pbi, 0, sizeof(pbi));
    if (pQIP(hProc, 0, &pbi, sizeof(pbi), &rl) != 0 || !pbi.PebBaseAddress) return fallback;
    /* PEB::ImageBaseAddress is at offset 0x10 on x64 and 0x08 on x86. */
    size_t img_off = (sizeof(void *) == 8) ? 0x10u : 0x08u;
    void *img = NULL;
    SIZE_T got = 0;
    if (ReadProcessMemory(hProc, (const char *)pbi.PebBaseAddress + img_off, &img, sizeof(img), &got) &&
        got == sizeof(img) && img != NULL) {
        return img;
    }
    return fallback;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--sweep-child") == 0) {
        return 0;
    }
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, sweep_veh);
#endif
    disable_dangerous_privileges();

    /* Allocate reserved-only unmapped page for guaranteed-faulting pointer probes. */
    void *unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    if (!unmapped) unmapped = (void *)(uintptr_t)0x10000ULL;

    /* Allocate real private RW page in self for NtQueryVirtualMemory. */
    void *self_priv = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *self_img  = (void *)GetModuleHandleW(NULL);

    /* Spawn real suspended child process (self --sweep-child), terminated at exit. */
    WCHAR exe_path[MAX_PATH];
    WCHAR cmd_line[MAX_PATH + 32];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    HANDLE h_child = NULL;
    void *child_img = self_img;
    void *child_priv = NULL;
    if (GetModuleFileNameW(NULL, exe_path, MAX_PATH) > 0) {
        swprintf(cmd_line, sizeof(cmd_line) / sizeof(cmd_line[0]), L"\"%ls\" --sweep-child", exe_path);
        if (CreateProcessW(exe_path, cmd_line, NULL, NULL, FALSE,
                           CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
            h_child = pi.hProcess;
            child_img = read_child_image_base(h_child, self_img);
            child_priv = VirtualAllocEx(h_child, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        }
    }

    /* Create disposable suspended worker thread (exited cleanly at end). */
    HANDLE h_wthr_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE h_wthr = CreateThread(NULL, 0, suspended_worker_proc, h_wthr_ev, CREATE_SUSPENDED, NULL);

    /* Create event, temp file, temp dir, named pipe, and process token handles. */
    HANDLE h_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    WCHAR tmp_dir[MAX_PATH];
    WCHAR tmp_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    size_t tl = wcslen(tmp_dir);
    if (tl > 0 && tmp_dir[tl - 1] == L'\\') tmp_dir[tl - 1] = 0;
    swprintf(tmp_file, MAX_PATH, L"%ls\\tt_sweep_tmp_%lu.txt", tmp_dir, (unsigned long)GetCurrentProcessId());
    int created_tmp_file = 0;
    {
        HANDLE hw = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hw != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(hw, "sweep", 5, &w, NULL);
            CloseHandle(hw);
            created_tmp_file = 1;
        }
    }
    HANDLE h_file = created_tmp_file
                    ? CreateFileW(tmp_file, FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL)
                    : CreateFileW(exe_path, FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h_dir  = CreateFileW(tmp_dir, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                                OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    WCHAR pipe_name[128];
    swprintf(pipe_name, sizeof(pipe_name) / sizeof(pipe_name[0]),
             L"\\\\.\\pipe\\tt_sweep_pipe_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE h_pipe = CreateNamedPipeW(pipe_name, PIPE_ACCESS_DUPLEX,
                                     PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT,
                                     1, 4096, 4096, 0, NULL);
    HANDLE h_tok = NULL;
    {
        typedef BOOL (WINAPI *fn_OPT)(HANDLE, DWORD, PHANDLE);
        fn_OPT pOPT = (fn_OPT)gpa("advapi32.dll", "OpenProcessToken");
        if (pOPT) pOPT(GetCurrentProcess(), TOKEN_QUERY, &h_tok);
    }
    HANDLE h_bad = (HANDLE)(uintptr_t)0xdeadbeefULL;

    /* Resolve NT syscalls. */
    typedef NTSTATUS (NTAPI *fn_SDC)(ULONG, PVOID, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_QSI)(ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_SSI)(ULONG, PVOID, ULONG);
    typedef NTSTATUS (NTAPI *fn_QIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_SIP)(HANDLE, ULONG, PVOID, ULONG);
    typedef NTSTATUS (NTAPI *fn_QIT)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_SIT)(HANDLE, ULONG, PVOID, ULONG);
    typedef NTSTATUS (NTAPI *fn_QO)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_QVM)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
    typedef NTSTATUS (NTAPI *fn_QIF)(HANDLE, SW_IO_STATUS_BLOCK *, PVOID, ULONG, ULONG);
    typedef NTSTATUS (NTAPI *fn_QVIF)(HANDLE, SW_IO_STATUS_BLOCK *, PVOID, ULONG, ULONG);
    typedef NTSTATUS (NTAPI *fn_QITok)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_QSEV)(SW_UNICODE_STRING *, PWSTR, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_QSEVX)(SW_UNICODE_STRING *, GUID *, PVOID, PULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_ESEVX)(ULONG, PVOID, PULONG);
    typedef NTSTATUS (NTAPI *fn_SSEVX)(SW_UNICODE_STRING *, GUID *, PVOID, ULONG, ULONG);

    fn_SDC   pSDC   = (fn_SDC)gpa("ntdll.dll", "NtSystemDebugControl");
    fn_QSI   pQSI   = (fn_QSI)gpa("ntdll.dll", "NtQuerySystemInformation");
    fn_SSI   pSSI   = (fn_SSI)gpa("ntdll.dll", "NtSetSystemInformation");
    fn_QIP   pQIP   = (fn_QIP)gpa("ntdll.dll", "NtQueryInformationProcess");
    fn_SIP   pSIP   = (fn_SIP)gpa("ntdll.dll", "NtSetInformationProcess");
    fn_QIT   pQIT   = (fn_QIT)gpa("ntdll.dll", "NtQueryInformationThread");
    fn_SIT   pSIT   = (fn_SIT)gpa("ntdll.dll", "NtSetInformationThread");
    fn_QO    pQO    = (fn_QO)gpa("ntdll.dll", "NtQueryObject");
    fn_QVM   pQVM   = (fn_QVM)gpa("ntdll.dll", "NtQueryVirtualMemory");
    fn_QIF   pQIF   = (fn_QIF)gpa("ntdll.dll", "NtQueryInformationFile");
    fn_QVIF  pQVIF  = (fn_QVIF)gpa("ntdll.dll", "NtQueryVolumeInformationFile");
    fn_QITok pQITok = (fn_QITok)gpa("ntdll.dll", "NtQueryInformationToken");
    fn_QSEV  pQSEV  = (fn_QSEV)gpa("ntdll.dll", "NtQuerySystemEnvironmentValue");
    fn_QSEVX pQSEVX = (fn_QSEVX)gpa("ntdll.dll", "NtQuerySystemEnvironmentValueEx");
    fn_ESEVX pESEVX = (fn_ESEVX)gpa("ntdll.dll", "NtEnumerateSystemEnvironmentValuesEx");
    fn_SSEVX pSSEVX = (fn_SSEVX)gpa("ntdll.dll", "NtSetSystemEnvironmentValueEx");

    static unsigned char buf[512];
    char key[96];

    printf("# sweep_oracle arch=%s ptr=%zu\n", sizeof(void *) == 8 ? "x64" : "x86", sizeof(void *));

    /* 1. NtSystemDebugControl: cmd = 0..64 x {null0, buf48, unmapped48} */
    if (pSDC) {
        for (ULONG cmd = 0; cmd <= 64; cmd++) {
            const char *vnames[3] = { "null0", "buf48", "unmapped48" };
            void *ptrs[3] = { NULL, buf, unmapped };
            ULONG lens[3] = { 0, 48, 48 };
            for (int v = 0; v < 3; v++) {
                ULONG rl = RL_SENTINEL;
                NTSTATUS st = 0;
                if (v == 1) memset(buf, 0, 48);
                snprintf(key, sizeof(key), "NtSystemDebugControl.%lu.%s", (unsigned long)cmd, vnames[v]);
                SW_TRY_BEGIN();
                    st = pSDC(cmd, ptrs[v], lens[v], NULL, 0, &rl);
                SW_TRY_END();
                int mut = (v == 1) ? buf_mutated(buf, 48, 0) : 0;
                emit_row(key, _exc, _exc_code, st, (ULONG_PTR)rl, 0, mut);
                SW_TRY_DONE();
            }
        }
    }

    /* 2. NtQuerySystemInformation: cls = 0..255 x {null0, buf4, buf64, unmapped64} */
    if (pQSI) {
        const char *vnames[4] = { "null0", "buf4", "buf64", "unmapped64" };
        void *ptrs[4] = { NULL, buf, buf, unmapped };
        ULONG lens[4] = { 0, 4, 64, 64 };
        for (ULONG cls = 0; cls <= 255; cls++) {
            int var = !qsi_is_fixed(cls);
            for (int v = 0; v < 4; v++) {
                ULONG rl = RL_SENTINEL;
                NTSTATUS st = 0;
                int check_mut = (v == 1 || v == 2);
                if (check_mut) memset(buf, FILL_BYTE, lens[v]);
                snprintf(key, sizeof(key), "NtQuerySystemInformation.%lu.%s", (unsigned long)cls, vnames[v]);
                SW_TRY_BEGIN();
                    st = pQSI(cls, ptrs[v], lens[v], &rl);
                SW_TRY_END();
                int mut = check_mut ? buf_mutated(buf, lens[v], FILL_BYTE) : 0;
                emit_row(key, _exc, _exc_code, st, (ULONG_PTR)rl, var, mut);
                SW_TRY_DONE();
            }
        }
    }

    /* 3. NtSetSystemInformation: cls = 0..255 x {null0, unmapped1, unmapped4} (non-mutating) */
    if (pSSI) {
        const char *vnames[3] = { "null0", "unmapped1", "unmapped4" };
        void *ptrs[3] = { NULL, unmapped, unmapped };
        ULONG lens[3] = { 0, 1, 4 };
        for (ULONG cls = 0; cls <= 255; cls++) {
            for (int v = 0; v < 3; v++) {
                NTSTATUS st = 0;
                snprintf(key, sizeof(key), "NtSetSystemInformation.%lu.%s", (unsigned long)cls, vnames[v]);
                SW_TRY_BEGIN();
                    st = pSSI(cls, ptrs[v], lens[v]);
                SW_TRY_END();
                emit_row(key, _exc, _exc_code, st, (ULONG_PTR)RL_SENTINEL, 0, 0);
                SW_TRY_DONE();
            }
        }
    }

    /* 4. NtQueryInformationProcess: cls = 0..120 x {self, child, bad} x {null0, buf4, buf64, unmapped64} */
    if (pQIP) {
        const char *hnames[3] = { "self", "child", "bad" };
        HANDLE hs[3] = { GetCurrentProcess(), h_child, h_bad };
        const char *vnames[4] = { "null0", "buf4", "buf64", "unmapped64" };
        void *ptrs[4] = { NULL, buf, buf, unmapped };
        ULONG lens[4] = { 0, 4, 64, 64 };
        for (ULONG cls = 0; cls <= 120; cls++) {
            int var = qip_is_var(cls);
            for (int h = 0; h < 3; h++) {
                if (!hs[h]) continue;
                for (int v = 0; v < 4; v++) {
                    ULONG rl = RL_SENTINEL;
                    NTSTATUS st = 0;
                    int check_mut = (v == 1 || v == 2);
                    if (check_mut) memset(buf, FILL_BYTE, lens[v]);
                    snprintf(key, sizeof(key), "NtQueryInformationProcess.%lu.%s.%s",
                             (unsigned long)cls, hnames[h], vnames[v]);
                    SW_TRY_BEGIN();
                        st = pQIP(hs[h], cls, ptrs[v], lens[v], &rl);
                    SW_TRY_END();
                    int mut = check_mut ? buf_mutated(buf, lens[v], FILL_BYTE) : 0;
                    emit_row(key, _exc, _exc_code, st, (ULONG_PTR)rl, var, mut);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* 5. NtSetInformationProcess: cls = 0..120 x {self.null0, self.unmapped1, bad.buf4} (non-mutating) */
    if (pSIP) {
        for (ULONG cls = 0; cls <= 120; cls++) {
            const char *vnames[3] = { "self.null0", "self.unmapped1", "bad.buf4" };
            HANDLE hs[3] = { GetCurrentProcess(), GetCurrentProcess(), h_bad };
            void *ptrs[3] = { NULL, unmapped, buf };
            ULONG lens[3] = { 0, 1, 4 };
            for (int v = 0; v < 3; v++) {
                NTSTATUS st = 0;
                if (v == 2) memset(buf, 0, 4);
                snprintf(key, sizeof(key), "NtSetInformationProcess.%lu.%s", (unsigned long)cls, vnames[v]);
                SW_TRY_BEGIN();
                    st = pSIP(hs[v], cls, ptrs[v], lens[v]);
                SW_TRY_END();
                emit_row(key, _exc, _exc_code, st, (ULONG_PTR)RL_SENTINEL, 0, 0);
                SW_TRY_DONE();
            }
        }
    }

    /* 6. NtQueryInformationThread: cls = 0..80 x {self, wthr, bad} x {null0, buf4, buf64, unmapped64} */
    if (pQIT) {
        const char *hnames[3] = { "self", "wthr", "bad" };
        HANDLE hs[3] = { GetCurrentThread(), h_wthr, h_bad };
        const char *vnames[4] = { "null0", "buf4", "buf64", "unmapped64" };
        void *ptrs[4] = { NULL, buf, buf, unmapped };
        ULONG lens[4] = { 0, 4, 64, 64 };
        for (ULONG cls = 0; cls <= 80; cls++) {
            int var = qit_is_var(cls);
            for (int h = 0; h < 3; h++) {
                if (!hs[h]) continue;
                for (int v = 0; v < 4; v++) {
                    ULONG rl = RL_SENTINEL;
                    NTSTATUS st = 0;
                    int check_mut = (v == 1 || v == 2);
                    if (check_mut) memset(buf, FILL_BYTE, lens[v]);
                    snprintf(key, sizeof(key), "NtQueryInformationThread.%lu.%s.%s",
                             (unsigned long)cls, hnames[h], vnames[v]);
                    SW_TRY_BEGIN();
                        st = pQIT(hs[h], cls, ptrs[v], lens[v], &rl);
                    SW_TRY_END();
                    int mut = check_mut ? buf_mutated(buf, lens[v], FILL_BYTE) : 0;
                    emit_row(key, _exc, _exc_code, st, (ULONG_PTR)rl, var, mut);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* 7. NtSetInformationThread: cls = 0..80 x {wthr.null0, wthr.unmapped1, bad.buf4} */
    if (pSIT) {
        for (ULONG cls = 0; cls <= 80; cls++) {
            const char *vnames[3] = { "wthr.null0", "wthr.unmapped1", "bad.buf4" };
            HANDLE hs[3] = { h_wthr, h_wthr, h_bad };
            void *ptrs[3] = { NULL, unmapped, buf };
            ULONG lens[3] = { 0, 1, 4 };
            for (int v = 0; v < 3; v++) {
                if (!hs[v]) continue;
                NTSTATUS st = 0;
                if (v == 2) memset(buf, 0, 4);
                snprintf(key, sizeof(key), "NtSetInformationThread.%lu.%s", (unsigned long)cls, vnames[v]);
                SW_TRY_BEGIN();
                    st = pSIT(hs[v], cls, ptrs[v], lens[v]);
                SW_TRY_END();
                emit_row(key, _exc, _exc_code, st, (ULONG_PTR)RL_SENTINEL, 0, 0);
                SW_TRY_DONE();
            }
        }
    }

    /* 8. NtQueryObject: cls = 0..15 x {ev, file, bad} x {null0, buf4, buf256, unmapped64} */
    if (pQO) {
        const char *hnames[3] = { "ev", "file", "bad" };
        HANDLE hs[3] = { h_ev, h_file, h_bad };
        const char *vnames[4] = { "null0", "buf4", "buf256", "unmapped64" };
        void *ptrs[4] = { NULL, buf, buf, unmapped };
        ULONG lens[4] = { 0, 4, 256, 64 };
        for (ULONG cls = 0; cls <= 15; cls++) {
            int var = qobj_is_var(cls);
            for (int h = 0; h < 3; h++) {
                if (!hs[h] || hs[h] == INVALID_HANDLE_VALUE) continue;
                for (int v = 0; v < 4; v++) {
                    ULONG rl = RL_SENTINEL;
                    NTSTATUS st = 0;
                    int check_mut = (v == 1 || v == 2);
                    if (check_mut) memset(buf, FILL_BYTE, lens[v]);
                    snprintf(key, sizeof(key), "NtQueryObject.%lu.%s.%s",
                             (unsigned long)cls, hnames[h], vnames[v]);
                    SW_TRY_BEGIN();
                        st = pQO(hs[h], cls, ptrs[v], lens[v], &rl);
                    SW_TRY_END();
                    int mut = check_mut ? buf_mutated(buf, lens[v], FILL_BYTE) : 0;
                    emit_row(key, _exc, _exc_code, st, (ULONG_PTR)rl, var, mut);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* 9. NtQueryVirtualMemory: cls = 0..15 x {self, child, bad} x {img, priv, null} x {null0, buf4, buf512} */
    if (pQVM) {
        const char *hnames[3] = { "self", "child", "bad" };
        HANDLE hs[3] = { GetCurrentProcess(), h_child, h_bad };
        const char *anames[3] = { "img", "priv", "null" };
        const char *vnames[3] = { "null0", "buf4", "buf512" };
        void *ptrs[3] = { NULL, buf, buf };
        SIZE_T lens[3] = { 0, 4, 512 };
        for (ULONG cls = 0; cls <= 15; cls++) {
            int var = qvm_is_var(cls);
            for (int h = 0; h < 3; h++) {
                if (!hs[h]) continue;
                void *addrs[3];
                addrs[0] = (h == 1) ? child_img : self_img;
                addrs[1] = (h == 1 && child_priv) ? child_priv : self_priv;
                addrs[2] = NULL;
                for (int a = 0; a < 3; a++) {
                    for (int v = 0; v < 3; v++) {
                        SIZE_T rl = (SIZE_T)RL_SENTINEL;
                        NTSTATUS st = 0;
                        int check_mut = (v == 1 || v == 2);
                        if (check_mut) memset(buf, FILL_BYTE, lens[v]);
                        snprintf(key, sizeof(key), "NtQueryVirtualMemory.%lu.%s.%s.%s",
                                 (unsigned long)cls, hnames[h], anames[a], vnames[v]);
                        SW_TRY_BEGIN();
                            st = pQVM(hs[h], addrs[a], cls, ptrs[v], lens[v], &rl);
                        SW_TRY_END();
                        int mut = check_mut ? buf_mutated(buf, lens[v], FILL_BYTE) : 0;
                        emit_row(key, _exc, _exc_code, st, (ULONG_PTR)rl, var, mut);
                        SW_TRY_DONE();
                    }
                }
            }
        }
    }

    /* 10a. NtQueryInformationFile: cls = 0..75 x {file, pipe, dir} x {null0, buf4, buf256} */
    if (pQIF) {
        const char *hnames[3] = { "file", "pipe", "dir" };
        HANDLE hs[3] = { h_file, h_pipe, h_dir };
        const char *vnames[3] = { "null0", "buf4", "buf256" };
        void *ptrs[3] = { NULL, buf, buf };
        ULONG lens[3] = { 0, 4, 256 };
        for (ULONG cls = 0; cls <= 75; cls++) {
            int var = qfile_is_var(cls);
            for (int h = 0; h < 3; h++) {
                if (!hs[h] || hs[h] == INVALID_HANDLE_VALUE) continue;
                for (int v = 0; v < 3; v++) {
                    SW_IO_STATUS_BLOCK iosb;
                    iosb.u.Status = (NTSTATUS)RL_SENTINEL;
                    iosb.Information = (ULONG_PTR)RL_SENTINEL;
                    NTSTATUS st = 0;
                    int check_mut = (v == 1 || v == 2);
                    if (check_mut) memset(buf, FILL_BYTE, lens[v]);
                    snprintf(key, sizeof(key), "NtQueryInformationFile.%lu.%s.%s",
                             (unsigned long)cls, hnames[h], vnames[v]);
                    SW_TRY_BEGIN();
                        st = pQIF(hs[h], &iosb, ptrs[v], lens[v], cls);
                    SW_TRY_END();
                    int mut = check_mut ? buf_mutated(buf, lens[v], FILL_BYTE) : 0;
                    emit_row(key, _exc, _exc_code, st, iosb.Information, var, mut);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* 10b. NtQueryVolumeInformationFile: cls = 0..15 x {file, pipe, dir} x {null0, buf4, buf256} */
    if (pQVIF) {
        const char *hnames[3] = { "file", "pipe", "dir" };
        HANDLE hs[3] = { h_file, h_pipe, h_dir };
        const char *vnames[3] = { "null0", "buf4", "buf256" };
        void *ptrs[3] = { NULL, buf, buf };
        ULONG lens[3] = { 0, 4, 256 };
        for (ULONG cls = 0; cls <= 15; cls++) {
            int var = qvol_is_var(cls);
            for (int h = 0; h < 3; h++) {
                if (!hs[h] || hs[h] == INVALID_HANDLE_VALUE) continue;
                for (int v = 0; v < 3; v++) {
                    SW_IO_STATUS_BLOCK iosb;
                    iosb.u.Status = (NTSTATUS)RL_SENTINEL;
                    iosb.Information = (ULONG_PTR)RL_SENTINEL;
                    NTSTATUS st = 0;
                    int check_mut = (v == 1 || v == 2);
                    if (check_mut) memset(buf, FILL_BYTE, lens[v]);
                    snprintf(key, sizeof(key), "NtQueryVolumeInformationFile.%lu.%s.%s",
                             (unsigned long)cls, hnames[h], vnames[v]);
                    SW_TRY_BEGIN();
                        st = pQVIF(hs[h], &iosb, ptrs[v], lens[v], cls);
                    SW_TRY_END();
                    int mut = check_mut ? buf_mutated(buf, lens[v], FILL_BYTE) : 0;
                    emit_row(key, _exc, _exc_code, st, iosb.Information, var, mut);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* 11. NtQueryInformationToken: cls = 0..60 x {tok, bad} x {null0, buf4, buf256} */
    if (pQITok) {
        const char *hnames[2] = { "tok", "bad" };
        HANDLE hs[2] = { h_tok, h_bad };
        const char *vnames[3] = { "null0", "buf4", "buf256" };
        void *ptrs[3] = { NULL, buf, buf };
        ULONG lens[3] = { 0, 4, 256 };
        for (ULONG cls = 0; cls <= 60; cls++) {
            int var = !qtok_is_fixed(cls);
            for (int h = 0; h < 2; h++) {
                if (!hs[h]) continue;
                for (int v = 0; v < 3; v++) {
                    ULONG rl = RL_SENTINEL;
                    NTSTATUS st = 0;
                    int check_mut = (v == 1 || v == 2);
                    if (check_mut) memset(buf, FILL_BYTE, lens[v]);
                    snprintf(key, sizeof(key), "NtQueryInformationToken.%lu.%s.%s",
                             (unsigned long)cls, hnames[h], vnames[v]);
                    SW_TRY_BEGIN();
                        st = pQITok(hs[h], cls, ptrs[v], lens[v], &rl);
                    SW_TRY_END();
                    int mut = check_mut ? buf_mutated(buf, lens[v], FILL_BYTE) : 0;
                    emit_row(key, _exc, _exc_code, st, (ULONG_PTR)rl, var, mut);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* 12. System Environment / UEFI / Boot syscalls (dummy nonexistent name+GUID, non-mutating) */
    {
        static WCHAR dummy_wname[] = L"TitaniaNonExistentProbeVar";
        SW_UNICODE_STRING uname;
        uname.Length = (USHORT)(wcslen(dummy_wname) * sizeof(WCHAR));
        uname.MaximumLength = (USHORT)((wcslen(dummy_wname) + 1) * sizeof(WCHAR));
        uname.Buffer = dummy_wname;
        GUID dummy_guid = { 0x11223344u, 0x5566u, 0x7788u, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };

        if (pQSEV) {
            const char *vnames[4] = { "null_name", "null0", "buf64", "unmapped64" };
            for (int v = 0; v < 4; v++) {
                ULONG rl = RL_SENTINEL;
                NTSTATUS st = 0;
                if (v == 2) memset(buf, FILL_BYTE, 64);
                snprintf(key, sizeof(key), "NtQuerySystemEnvironmentValue.%s", vnames[v]);
                SW_TRY_BEGIN();
                    if (v == 0) st = pQSEV(NULL, (PWSTR)buf, 64, &rl);
                    else if (v == 1) st = pQSEV(&uname, NULL, 0, &rl);
                    else if (v == 2) st = pQSEV(&uname, (PWSTR)buf, 64, &rl);
                    else st = pQSEV(&uname, (PWSTR)unmapped, 64, &rl);
                SW_TRY_END();
                int mut = (v == 2) ? buf_mutated(buf, 64, FILL_BYTE) : 0;
                emit_row(key, _exc, _exc_code, st, (ULONG_PTR)rl, 0, mut);
                SW_TRY_DONE();
            }
        }

        if (pQSEVX) {
            const char *vnames[5] = { "null_name", "null_guid", "null0", "buf64", "unmapped64" };
            for (int v = 0; v < 5; v++) {
                ULONG len = (v == 2) ? 0u : 64u;
                ULONG attr = 0;
                NTSTATUS st = 0;
                if (v == 3) memset(buf, FILL_BYTE, 64);
                snprintf(key, sizeof(key), "NtQuerySystemEnvironmentValueEx.%s", vnames[v]);
                SW_TRY_BEGIN();
                    if (v == 0) st = pQSEVX(NULL, &dummy_guid, buf, &len, &attr);
                    else if (v == 1) st = pQSEVX(&uname, NULL, buf, &len, &attr);
                    else if (v == 2) st = pQSEVX(&uname, &dummy_guid, NULL, &len, &attr);
                    else if (v == 3) st = pQSEVX(&uname, &dummy_guid, buf, &len, &attr);
                    else st = pQSEVX(&uname, &dummy_guid, unmapped, &len, &attr);
                SW_TRY_END();
                int mut = (v == 3) ? buf_mutated(buf, 64, FILL_BYTE) : 0;
                emit_row(key, _exc, _exc_code, st, (ULONG_PTR)len, 0, mut);
                SW_TRY_DONE();
            }
        }

        if (pESEVX) {
            ULONG clss[3] = { 1, 2, 99 };
            for (int c = 0; c < 3; c++) {
                const char *vnames[2] = { "null0", "buf64" };
                for (int v = 0; v < 2; v++) {
                    ULONG len = (v == 0) ? 0u : 64u;
                    NTSTATUS st = 0;
                    if (v == 1) memset(buf, FILL_BYTE, 64);
                    snprintf(key, sizeof(key), "NtEnumerateSystemEnvironmentValuesEx.%lu.%s",
                             (unsigned long)clss[c], vnames[v]);
                    SW_TRY_BEGIN();
                        st = pESEVX(clss[c], (v == 0) ? NULL : buf, &len);
                    SW_TRY_END();
                    int mut = (v == 1) ? buf_mutated(buf, 64, FILL_BYTE) : 0;
                    emit_row(key, _exc, _exc_code, st, (ULONG_PTR)len, 1, mut);
                    SW_TRY_DONE();
                }
            }
        }

        if (pSSEVX) {
            const char *vnames[4] = { "null_name", "null_guid", "null0", "unmapped4" };
            for (int v = 0; v < 4; v++) {
                NTSTATUS st = 0;
                snprintf(key, sizeof(key), "NtSetSystemEnvironmentValueEx.%s", vnames[v]);
                SW_TRY_BEGIN();
                    if (v == 0) st = pSSEVX(NULL, &dummy_guid, NULL, 0, 0);
                    else if (v == 1) st = pSSEVX(&uname, NULL, NULL, 0, 0);
                    else if (v == 2) st = pSSEVX(&uname, &dummy_guid, NULL, 0, 0);
                    else st = pSSEVX(&uname, &dummy_guid, unmapped, 4, 0);
                SW_TRY_END();
                emit_row(key, _exc, _exc_code, st, (ULONG_PTR)RL_SENTINEL, 0, 0);
                SW_TRY_DONE();
            }
        }
    }

    fflush(stdout);

    /* Clean up all handles, threads, child process, temp file, and allocations. */
    if (h_tok) CloseHandle(h_tok);
    if (h_pipe && h_pipe != INVALID_HANDLE_VALUE) CloseHandle(h_pipe);
    if (h_dir && h_dir != INVALID_HANDLE_VALUE) CloseHandle(h_dir);
    if (h_file && h_file != INVALID_HANDLE_VALUE) CloseHandle(h_file);
    if (created_tmp_file) DeleteFileW(tmp_file);
    if (h_ev) CloseHandle(h_ev);
    if (h_wthr) {
        if (h_wthr_ev) SetEvent(h_wthr_ev);
        ResumeThread(h_wthr);
        WaitForSingleObject(h_wthr, 2000);
        CloseHandle(h_wthr);
    }
    if (h_wthr_ev) CloseHandle(h_wthr_ev);
    if (h_child) {
        TerminateProcess(h_child, 0);
        WaitForSingleObject(h_child, 2000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (self_priv) VirtualFree(self_priv, 0, MEM_RELEASE);
    if (unmapped && unmapped != (void *)(uintptr_t)0x10000ULL) VirtualFree(unmapped, 0, MEM_RELEASE);
    return 0;
}
