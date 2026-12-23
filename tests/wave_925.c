/* Wave 925 regression test:
 *   1. THE FINALS NtSystemDebugControl x64/WoW64 Win11 26100 parity (cmd != 29 && cmd != 37 -> STATUS_DEBUGGER_INACTIVE)
 *   2. NtSetSystemInformation class/length/privilege validation
 *   3. NtQuerySystemEnvironmentValue(Ex) privilege & UEFI checks
 *   4. Privilege-check siblings: NtSetInformationProcess(40) WoW64 precedence,
 *      NtSetInformationThread(2, 18), NtLockVirtualMemory / NtUnlockVirtualMemory(MAP_SYSTEM)
 *   5. Remote-process NtQueryInformationProcess self-data leak siblings (cls 4, 26, 36, 64, 88)
 *   6. BO4 diagnostics (--diag-vp for VirtualProtect RW->RWX caller-RVA, --diag-offteb for tt_trace_exit real TEB scan,
 *      --diag-vq for VirtualQuery(Ex) results and a #UD's code bytes at TITANIA_DEBUG=2)
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define CHECKX(e, want) do { ULONG v_ = (ULONG)(ULONG_PTR)(e), w_ = (ULONG)(ULONG_PTR)(want); if (v_ != w_) { fprintf(stderr, "FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, v_, w_); fails++; } } while (0)

#define ST_SUCCESS              ((NTSTATUS)0x00000000)
#define ST_NOT_IMPLEMENTED      ((NTSTATUS)0xC0000002)
#define ST_INVALID_INFO_CLASS   ((NTSTATUS)0xC0000003)
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004)
#define ST_INVALID_PARAMETER    ((NTSTATUS)0xC000000D)
#define ST_ACCESS_DENIED        ((NTSTATUS)0xC0000022)
#define ST_PRIVILEGE_NOT_HELD   ((NTSTATUS)0xC0000061)
#define ST_VARIABLE_NOT_FOUND   ((NTSTATUS)0xC0000100)
#define ST_DEBUGGER_INACTIVE    ((NTSTATUS)0xC0000354)

typedef NTSTATUS (WINAPI *adj_t)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *);
typedef NTSTATUS (WINAPI *sdc_t)(ULONG, void *, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *ssi_t)(ULONG, const void *, ULONG);
typedef NTSTATUS (WINAPI *qsev_t)(const UNICODE_STRING *, WCHAR *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *qsevx_t)(const UNICODE_STRING *, const GUID *, void *, ULONG *, ULONG *);
typedef NTSTATUS (WINAPI *qip_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *sip_t)(HANDLE, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *sit_t)(HANDLE, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *lvm_t)(HANDLE, void **, SIZE_T *, ULONG);

static HMODULE nt;
static adj_t pAdj;

static BOOL set_priv(ULONG luid, BOOL on)
{
    BOOLEAN was = FALSE;
    return pAdj && pAdj(luid, on ? TRUE : FALSE, FALSE, &was) == ST_SUCCESS;
}

static void init_us(UNICODE_STRING *u, const WCHAR *s)
{
    USHORT n = (USHORT)(wcslen(s) * sizeof(WCHAR));
    u->Length = n;
    u->MaximumLength = (USHORT)(n + sizeof(WCHAR));
    u->Buffer = (WCHAR *)s;
}

static void test_system_debug_control(void)
{
    sdc_t pSDC = (sdc_t)(void *)GetProcAddress(nt, "NtSystemDebugControl");
    CHECK(pSDC != NULL);
    if (!pSDC) return;
    set_priv(20 /* SeDebugPrivilege */, FALSE);

    BYTE buf48[48] = { 0 };
    for (ULONG cmd = 0; cmd < 40; cmd++) {
        NTSTATUS st = pSDC(cmd, NULL, 0, NULL, 0, NULL);
#ifdef _WIN64
        if (cmd == 29 || cmd == 37) CHECKX(st, ST_ACCESS_DENIED);
        else CHECKX(st, ST_DEBUGGER_INACTIVE);
#else
        if (cmd == 29) CHECKX(st, ST_INFO_LENGTH_MISMATCH);
        else if (cmd == 6 || (cmd >= 21 && cmd <= 36)) CHECKX(st, ST_DEBUGGER_INACTIVE);
        else CHECKX(st, ST_NOT_IMPLEMENTED);
#endif
    }
    /* Explicit THE FINALS cmd=5 (SysDbgQuerySpecialCalls) and cmd=29 with valid buffer length */
#ifdef _WIN64
    CHECKX(pSDC(5, NULL, 0, NULL, 0, NULL), ST_DEBUGGER_INACTIVE);
    CHECKX(pSDC(29, buf48, 48, NULL, 0, NULL), ST_ACCESS_DENIED);
#else
    CHECKX(pSDC(5, NULL, 0, NULL, 0, NULL), ST_NOT_IMPLEMENTED);
    CHECKX(pSDC(29, buf48, 28, NULL, 0, NULL), ST_ACCESS_DENIED);
#endif
}

static void test_set_system_info(void)
{
    ssi_t pSSI = (ssi_t)(void *)GetProcAddress(nt, "NtSetSystemInformation");
    CHECK(pSSI != NULL);
    if (!pSSI) return;

    BYTE buf[16] = { 0 };
    CHECKX(pSSI(0, buf, sizeof buf), ST_INVALID_INFO_CLASS);
    CHECKX(pSSI(9999, buf, sizeof buf), ST_INVALID_INFO_CLASS);

    set_priv(12 /* SeSystemtimePrivilege */, FALSE);
    CHECKX(pSSI(28, buf, 7), ST_INFO_LENGTH_MISMATCH);
    CHECKX(pSSI(28, buf, 9), ST_INFO_LENGTH_MISMATCH);
    CHECKX(pSSI(28, buf, 8), ST_PRIVILEGE_NOT_HELD);
    if (set_priv(12, TRUE)) {
        CHECKX(pSSI(28, buf, 8), ST_SUCCESS);
        set_priv(12, FALSE);
    }

    set_priv(13 /* SeProfileSingleProcessPrivilege */, FALSE);
    CHECKX(pSSI(80, buf, 2), ST_INFO_LENGTH_MISMATCH);
    CHECKX(pSSI(80, buf, 4), ST_PRIVILEGE_NOT_HELD);
}

static void test_sys_env_privs(void)
{
    qsev_t pQSEV = (qsev_t)(void *)GetProcAddress(nt, "NtQuerySystemEnvironmentValue");
    qsevx_t pQSEVX = (qsevx_t)(void *)GetProcAddress(nt, "NtQuerySystemEnvironmentValueEx");
    CHECK(pQSEV && pQSEVX);
    if (!pQSEV || !pQSEVX) return;

    set_priv(22 /* SeSystemEnvironmentPrivilege */, FALSE);
    UNICODE_STRING nm, trav;
    init_us(&nm, L"NonExistentWave925Var");
    init_us(&trav, L"../etc/passwd");
    WCHAR wbuf[32] = { 0 };
    GUID g = { 0 };
    ULONG rlen = 0, elen = sizeof wbuf;

    CHECKX(pQSEV(&nm, wbuf, sizeof wbuf, &rlen), ST_PRIVILEGE_NOT_HELD);
    CHECKX(pQSEVX(&nm, &g, wbuf, &elen, NULL), ST_PRIVILEGE_NOT_HELD);
    CHECKX(pQSEVX(&trav, &g, wbuf, &elen, NULL), ST_PRIVILEGE_NOT_HELD);

    if (set_priv(22, TRUE)) {
        CHECKX(pQSEVX(&trav, &g, wbuf, &elen, NULL), ST_INVALID_PARAMETER);
        NTSTATUS st1 = pQSEV(&nm, wbuf, sizeof wbuf, &rlen);
        NTSTATUS st2 = pQSEVX(&nm, &g, wbuf, &elen, NULL);
        CHECK(st1 == ST_VARIABLE_NOT_FOUND || st1 == ST_NOT_IMPLEMENTED);
        CHECK(st2 == ST_VARIABLE_NOT_FOUND || st2 == ST_NOT_IMPLEMENTED);
        set_priv(22, FALSE);
    }
}

static void test_priv_siblings(HANDLE child)
{
    sip_t pSIP = (sip_t)(void *)GetProcAddress(nt, "NtSetInformationProcess");
    sit_t pSIT = (sit_t)(void *)GetProcAddress(nt, "NtSetInformationThread");
    lvm_t pLock = (lvm_t)(void *)GetProcAddress(nt, "NtLockVirtualMemory");
    lvm_t pUnlock = (lvm_t)(void *)GetProcAddress(nt, "NtUnlockVirtualMemory");
    CHECK(pSIP && pSIT && pLock && pUnlock);
    if (!pSIP || !pSIT || !pLock || !pUnlock) return;

#ifndef _WIN64
    /* WoW64 cls=40: the first DWORD is the callback, 0 here: only SeDebugPrivilege is missing (Windows 11 26100 x86:
     * own-tests of this line, c0000061) */
    set_priv(20 /* SeDebugPrivilege */, FALSE);
    struct { ULONG ver, res; void *cb; } icb = { 0, 0, (void *)(uintptr_t)0x12340000u };
    CHECKX(pSIP(child, 40, &icb, sizeof icb), ST_PRIVILEGE_NOT_HELD);
#else
    (void)child;
#endif

    /* NtSetInformationThread cls=2 (ThreadPriority) realtime band consults SeIncreaseBasePriorityPrivilege (14) */
    set_priv(14, FALSE);
    LONG prio = 16;
    CHECKX(pSIT(GetCurrentThread(), 2, &prio, sizeof prio), ST_PRIVILEGE_NOT_HELD);
    if (set_priv(14, TRUE)) {
        CHECKX(pSIT(GetCurrentThread(), 2, &prio, sizeof prio), ST_SUCCESS);
        prio = 8;
        CHECKX(pSIT(GetCurrentThread(), 2, &prio, sizeof prio), ST_SUCCESS);
        set_priv(14, FALSE);
    }

    /* NtSetInformationThread cls=18 (ThreadBreakOnTermination) requires SeDebugPrivilege (20) */
    set_priv(20, FALSE);
    ULONG brk = 1;
    CHECKX(pSIT(GetCurrentThread(), 18, &brk, sizeof brk), ST_PRIVILEGE_NOT_HELD);
    if (set_priv(20, TRUE)) {
        CHECKX(pSIT(GetCurrentThread(), 18, &brk, sizeof brk), ST_SUCCESS);
        brk = 0;
        CHECKX(pSIT(GetCurrentThread(), 18, &brk, sizeof brk), ST_SUCCESS);
        set_priv(20, FALSE);
    }

    /* NtLockVirtualMemory / NtUnlockVirtualMemory MAP_SYSTEM (2) consults SeLockMemoryPrivilege (4) */
    void *pg = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pg != NULL);
    if (pg) {
        set_priv(4, FALSE);
        void *b = pg; SIZE_T sz = 4096;
        CHECKX(pLock(GetCurrentProcess(), &b, &sz, 2), ST_PRIVILEGE_NOT_HELD);
        b = pg; sz = 4096;
        CHECKX(pUnlock(GetCurrentProcess(), &b, &sz, 2), ST_PRIVILEGE_NOT_HELD);
        if (set_priv(4, TRUE)) {
            b = pg; sz = 4096;
            NTSTATUS lst = pLock(GetCurrentProcess(), &b, &sz, 2);
            CHECK(lst != ST_PRIVILEGE_NOT_HELD);
            b = pg; sz = 4096;
            NTSTATUS ust = pUnlock(GetCurrentProcess(), &b, &sz, 2);
            CHECK(ust != ST_PRIVILEGE_NOT_HELD);
            set_priv(4, FALSE);
        }
        VirtualFree(pg, 0, MEM_RELEASE);
    }
}

static void test_remote_qip(HANDLE child, DWORD child_pid)
{
    qip_t pQIP = (qip_t)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
    CHECK(pQIP != NULL);
    if (!pQIP) return;

    HANDLE self = GetCurrentProcess();

    /* cls=4 (ProcessTimes): self CreateTime is stable across Sleep, child CreateTime > self */
    uint64_t pt_self1[4] = { 0 }, pt_self2[4] = { 0 }, pt_child[4] = { 0 };
    ULONG rl = 0;
    CHECKX(pQIP(self, 4, pt_self1, sizeof pt_self1, &rl), ST_SUCCESS);
    CHECK(rl == 32 && pt_self1[0] > 0);
    Sleep(50);
    CHECKX(pQIP(self, 4, pt_self2, sizeof pt_self2, &rl), ST_SUCCESS);
    int64_t drift = (int64_t)(pt_self2[0] - pt_self1[0]);
    if (drift < 0) drift = -drift;
    CHECK(drift < 200000LL); /* < 20ms (no wall-time drift like old now - clock()) */

    CHECKX(pQIP(child, 4, pt_child, sizeof pt_child, &rl), ST_SUCCESS);
    CHECK(rl == 32 && pt_child[0] > pt_self1[0]);

    /* cls=64 (ProcessTelemetryIdInformation): remote child timestamps differ from self */
    typedef struct {
        ULONG HeaderSize, ProcessId;
        uint64_t ProcessStartKey, CreateTime, CreateInterruptTime, CreateUnbiasedInterruptTime;
        uint64_t ProcessSequenceNumber, SessionCreateTime;
        ULONG SessionId, BootId, ImageChecksum, ImageTimeDateStamp;
        ULONG UserSidOffset, ImagePathOffset, PackageNameOffset, RelativeAppNameOffset, CommandLineOffset, Pad;
    } PTI_;
    PTI_ pti_self = { 0 }, pti_child = { 0 };
    CHECKX(pQIP(self, 64, &pti_self, sizeof pti_self, &rl), ST_SUCCESS);
    CHECKX(pQIP(child, 64, &pti_child, sizeof pti_child, &rl), ST_SUCCESS);
    CHECK(pti_child.ProcessId == child_pid);
    CHECK(pti_child.CreateTime > pti_self.CreateTime);
    CHECK(pti_child.CreateInterruptTime > pti_self.CreateInterruptTime);
    CHECK(pti_child.CreateUnbiasedInterruptTime > pti_self.CreateUnbiasedInterruptTime);

    /* cls=88 (ProcessUptimeInformation): remote child uptime < self uptime */
    typedef struct {
        uint64_t QueryInterruptTime, QueryUnbiasedTime, EndInterruptTime;
        uint64_t TimeSinceCreation, Uptime, SuspendedTime;
        ULONG Flags, Pad;
    } PUI_;
    PUI_ pui_self = { 0 }, pui_child = { 0 };
    CHECKX(pQIP(self, 88, &pui_self, sizeof pui_self, &rl), ST_SUCCESS);
    CHECKX(pQIP(child, 88, &pui_child, sizeof pui_child, &rl), ST_SUCCESS);
    CHECK(pui_child.TimeSinceCreation < pui_self.TimeSinceCreation);
    CHECK(pui_child.Uptime < pui_self.Uptime);

    /* cls=36 (ProcessCookie): Win11 10.0.26100 (p30.nt.process_cookie_remote) succeeds on remote handle with PROCESS_ALL_ACCESS,
     * returning a distinct non-zero per-process cookie (never leaking self's cookie) */
    ULONG cookie = 0;
    CHECKX(pQIP(self, 36, &cookie, sizeof cookie, &rl), ST_SUCCESS);
    CHECK(cookie != 0 && rl == 4);
    ULONG rcookie = 0;
    rl = 0xDEADu;
    CHECKX(pQIP(child, 36, &rcookie, sizeof rcookie, &rl), ST_SUCCESS);
    CHECK(rcookie != 0 && rcookie != cookie && rl == 4);

    /* cls=26 (ProcessWow64Information): OpenProcess(self) matches pseudo-handle; remote 32-bit child returns real PEB */
    HANDLE hself = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(hself != NULL);
    if (hself) {
        ULONG_PTR w1 = 0xDEAD, w2 = 0xBEEF;
        CHECKX(pQIP(self, 26, &w1, sizeof w1, &rl), ST_SUCCESS);
        CHECKX(pQIP(hself, 26, &w2, sizeof w2, &rl), ST_SUCCESS);
        CHECK(w1 == w2);
#ifdef _WIN64
        CHECK(w1 == 0);
#else
        CHECK(w1 != 0 && w1 != (ULONG_PTR)0x7FFDE000u);
#endif
        CloseHandle(hself);
    }
    ULONG_PTR wchild = 0xDEAD;
    CHECKX(pQIP(child, 26, &wchild, sizeof wchild, &rl), ST_SUCCESS);
#ifdef _WIN64
    CHECK(wchild == 0);
#else
    struct { LONG ExitStatus; void *PebBaseAddress; ULONG_PTR Aff; LONG BasePrio; ULONG_PTR Pid, Ppid; } pbi = { 0 };
    CHECKX(pQIP(child, 0, &pbi, sizeof pbi, &rl), ST_SUCCESS);
    CHECK(wchild != 0 && (!pbi.PebBaseAddress || wchild == (ULONG_PTR)pbi.PebBaseAddress));
#endif
}

static void __attribute__((noinline)) run_diag_vp(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old = 0;
    if (p) {
        VirtualProtect(p, 4096, PAGE_EXECUTE_READWRITE, &old);
        VirtualFree(p, 0, MEM_RELEASE);
    }
}

/* an anti-tamper trap: a vectored handler steps over ud2 */
static LONG WINAPI skip_ud2(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ILLEGAL_INSTRUCTION) return EXCEPTION_CONTINUE_SEARCH;
#ifdef _WIN64
    e->ContextRecord->Rip += 2;
#else
    e->ContextRecord->Eip += 2;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void __attribute__((noinline)) run_diag_vq(void)
{
    MEMORY_BASIC_INFORMATION m;
    CHECK(VirtualQuery((void *)run_diag_vq, &m, sizeof m) == sizeof m && m.Type == MEM_IMAGE);
    CHECK(VirtualQueryEx(GetCurrentProcess(), (void *)run_diag_vq, &m, sizeof m) == sizeof m && m.Type == MEM_IMAGE);
    void *h = AddVectoredExceptionHandler(1, skip_ud2);
    CHECK(h != NULL);
    __asm__ volatile("ud2");
    RemoveVectoredExceptionHandler(h);
}

static void __attribute__((noinline)) run_diag_offteb(void)
{
    BYTE *hstk = (BYTE *)VirtualAlloc(NULL, 16384, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!hstk) ExitProcess(1);
    void *top = hstk + 12288;
    void (WINAPI *pExit)(UINT) = ExitProcess;
#ifdef _WIN64
    __asm__ volatile(
        "movq %%rsp, %%r10\n\t"
        "movq %0, %%rsp\n\t"
        "pushq %%r10\n\t"
        "subq $40, %%rsp\n\t"
        "xorl %%ecx, %%ecx\n\t"
        "call *%1\n\t"
        :: "r"(top), "r"(pExit) : "rcx", "r10", "memory");
#else
    __asm__ volatile(
        "movl %%esp, %%edx\n\t"
        "movl %0, %%esp\n\t"
        "pushl %%edx\n\t"
        "pushl $0\n\t"
        "call *%1\n\t"
        :: "r"(top), "r"(pExit) : "edx", "memory");
#endif
    ExitProcess(1);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child") == 0) {
        Sleep(10000);
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--diag-vp") == 0) {
        run_diag_vp();
        printf("DIAG_VP OK\n");
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--diag-vq") == 0) {
        run_diag_vq();
        if (!fails) printf("DIAG_VQ OK\n");
        return fails != 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--diag-offteb") == 0) {
        run_diag_offteb();
        return 1;
    }

    nt = GetModuleHandleA("ntdll.dll");
    pAdj = (adj_t)(void *)GetProcAddress(nt, "RtlAdjustPrivilege");
    CHECK(nt && pAdj);

    test_system_debug_control();
    test_set_system_info();
    test_sys_env_privs();

    /* Ensure child starts at a strictly later kernel tick than parent */
    Sleep(150);
    char exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" --child", exe);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    if (pi.hProcess) {
        Sleep(50);
        test_priv_siblings(pi.hProcess);
        test_remote_qip(pi.hProcess, pi.dwProcessId);
        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    if (fails) { printf("WAVE_925 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_925 OK\n");
    return 0;
}
