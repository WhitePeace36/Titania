/* Regression test for P2 OWN-1 Win11 26100 process/thread/env parity rows:
 *   1. threads:651-655 (OWN-TESTS-ON-WINDOWS.md L84): medium-IL process holding/enabling
 *      SeIncreaseBasePriorityPrivilege can set REALTIME_PRIORITY_CLASS and IoPriorityHigh (3)
 *      on another process; ProcessIoPriority value 4 (IoPriorityCritical) returns
 *      STATUS_INVALID_PARAMETER (0xC000000D) even with the privilege enabled.
 *   2. threads:734, 739 (OWN-TESTS-ON-WINDOWS.md L118): NtSetInformationProcess(ProcessPriorityClass=18)
 *      accepts PriorityClass 0 (PROCESS_PRIORITY_CLASS_UNKNOWN) and sets NORMAL_PRIORITY_CLASS (0x20).
 *   3. threads:1083, 1086: SetThreadInformation(ThreadMemoryPriority) rejects 0 (valid 1..5) and
 *      validates the value before rejecting a non-thread handle (ERROR_INVALID_PARAMETER).
 *   4. threads:1091 & wave_939:118: GetThreadInformation(ThreadPowerThrottling) checks size != 12
 *      first (ERROR_BAD_LENGTH for size=4), and fails with ERROR_INVALID_PARAMETER for size=12
 *      on both x64 and i386.
 *   5. threads:1110-1145: ThreadAbsoluteCpuPriority stores exact absolute base priority 1..31 without
 *      clamping to class range or collapsing endpoints to IDLE/TIME_CRITICAL, updates thread increment
 *      when SetPriorityClass clamps on class change, and returns ERROR_NOACCESS on NULL info.
 *   6. threads:1255: SetThreadInformation(other_thread, ThreadDynamicCodePolicy) returns
 *      ERROR_INVALID_PARAMETER (not ERROR_INVALID_HANDLE).
 *   7. export_parity:676-677: SetEnvironmentStringsA("\0") returns FALSE with ERROR_INVALID_PARAMETER
 *      and leaves the environment intact. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG (WINAPI *sip_fn)(HANDLE, int, void *, ULONG);
typedef LONG (WINAPI *qip_fn)(HANDLE, int, void *, ULONG, ULONG *);
typedef LONG (WINAPI *sit_fn)(HANDLE, int, void *, ULONG);
typedef BOOL (WINAPI *set_ti_fn)(HANDLE, int, void *, DWORD);
typedef BOOL (WINAPI *get_ti_fn)(HANDLE, int, void *, DWORD);

static int fails;
#define CHECK(c, ...) do { if (!(c)) { \
    printf("FAIL [%s:%d]: %s (gle=%lu) ", __FILE__, __LINE__, #c, (unsigned long)GetLastError()); \
    printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static BOOL enable_priv(const char *name, BOOL enable)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return FALSE;
    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
    BOOL ok = LookupPrivilegeValueA(NULL, name, &tp.Privileges[0].Luid)
              && AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL)
              && GetLastError() == ERROR_SUCCESS;
    CloseHandle(tok);
    return ok;
}

static DWORD WINAPI wait_ev_thread(void *p)
{
    WaitForSingleObject((HANDLE)p, 10000);
    return 0;
}

/* Child mode for review #1650 finding #1: cross-process SetPriorityClass clamping target's abs_prio thread */
static int child_remote_clamp(const char *ev_ready_name, const char *ev_go1_name, const char *ev_go2_name)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    set_ti_fn pSetTI = (set_ti_fn)GetProcAddress(k32, "SetThreadInformation");
    get_ti_fn pGetTI = (get_ti_fn)GetProcAddress(k32, "GetThreadInformation");
    HANDLE ev_ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_ready_name);
    HANDLE ev_go1 = OpenEventA(SYNCHRONIZE, FALSE, ev_go1_name);
    HANDLE ev_go2 = OpenEventA(SYNCHRONIZE, FALSE, ev_go2_name);
    CHECK(pSetTI && pGetTI && ev_ready && ev_go1 && ev_go2, "remote-clamp child handles");
    if (!pSetTI || !pGetTI || !ev_ready || !ev_go1 || !ev_go2) return 1;

    HANDLE cur = GetCurrentThread();
    ULONG ap = 12; /* NORMAL (8) + 4 = 12 */
    CHECK(pSetTI(cur, 1 /* ThreadAbsoluteCpuPriority */, &ap, sizeof ap) && GetThreadPriority(cur) == 4,
          "child set ap=12");
    SetEvent(ev_ready);

    /* Wait for parent to call SetPriorityClass(child, HIGH_PRIORITY_CLASS) */
    CHECK(WaitForSingleObject(ev_go1, 10000) == WAIT_OBJECT_0, "wait ev_go1");
    ap = 0;
    CHECK(pGetTI(cur, 1, &ap, sizeof ap) && ap == 15,
          "child after remote HIGH: ap=%lu (want 15)", (unsigned long)ap);
    CHECK(GetThreadPriority(cur) == 2,
          "child after remote HIGH: GetThreadPriority=%d (want 2)", GetThreadPriority(cur));
    SetEvent(ev_ready);

    /* Wait for parent to call SetPriorityClass(child, NORMAL_PRIORITY_CLASS) */
    CHECK(WaitForSingleObject(ev_go2, 10000) == WAIT_OBJECT_0, "wait ev_go2");
    ap = 0;
    CHECK(pGetTI(cur, 1, &ap, sizeof ap) && ap == 10,
          "child after remote NORMAL: ap=%lu (want 10)", (unsigned long)ap);
    CHECK(GetThreadPriority(cur) == 2,
          "child after remote NORMAL: GetThreadPriority=%d (want 2)", GetThreadPriority(cur));

    CloseHandle(ev_ready); CloseHandle(ev_go1); CloseHandle(ev_go2);
    return fails ? 1 : 0;
}

/* Racer for review #1650 finding #2: concurrent SetPriorityClass vs SetThreadPriority / ThreadAbsoluteCpuPriority */
struct prio_race_ctx {
    volatile LONG stop;
    HANDLE self;
};
static DWORD WINAPI prio_class_racer(void *p)
{
    struct prio_race_ctx *rc = (struct prio_race_ctx *)p;
    while (!InterlockedCompareExchange(&rc->stop, 0, 0)) {
        SetPriorityClass(rc->self, HIGH_PRIORITY_CLASS);
        SetPriorityClass(rc->self, NORMAL_PRIORITY_CLASS);
    }
    return 0;
}

/* Medium-IL child targeting another process (threads:651-655) */
static int child_med_il(DWORD pid)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    sip_fn sip = (sip_fn)GetProcAddress(nt, "NtSetInformationProcess");
    qip_fn qip = (qip_fn)GetProcAddress(nt, "NtQueryInformationProcess");
    if (!enable_priv("SeIncreaseBasePriorityPrivilege", TRUE)) return 2;
    HANDLE c = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_INFORMATION, FALSE, pid);
    CHECK(c != NULL, "OpenProcess target pid=%lu", (unsigned long)pid);
    if (!c) return 1;

    CHECK(SetPriorityClass(c, BELOW_NORMAL_PRIORITY_CLASS) && GetPriorityClass(c) == BELOW_NORMAL_PRIORITY_CLASS,
          "med-IL BELOW_NORMAL got %#lx", (unsigned long)GetPriorityClass(c));
    CHECK(SetPriorityClass(c, REALTIME_PRIORITY_CLASS) && GetPriorityClass(c) == REALTIME_PRIORITY_CLASS,
          "med-IL SetPriorityClass(REALTIME) got %#lx", (unsigned long)GetPriorityClass(c));

    /* Reset to BELOW_NORMAL then test NtSetInformationProcess(18, {0, 4}) */
    CHECK(SetPriorityClass(c, BELOW_NORMAL_PRIORITY_CLASS), "reset BELOW_NORMAL");
    BYTE pc[2] = { 0, 4 };
    LONG st = sip(c, 18, pc, 2);
    CHECK(st == 0 && GetPriorityClass(c) == REALTIME_PRIORITY_CLASS,
          "med-IL sip(18, REALTIME) st=%#lx cls=%#lx", (unsigned long)st, (unsigned long)GetPriorityClass(c));

    /* ProcessPriorityClass = 0 on remote process resets to NORMAL_PRIORITY_CLASS */
    pc[0] = 0; pc[1] = 0;
    st = sip(c, 18, pc, 2);
    CHECK(st == 0 && GetPriorityClass(c) == NORMAL_PRIORITY_CLASS,
          "remote sip(18, 0) st=%#lx cls=%#lx", (unsigned long)st, (unsigned long)GetPriorityClass(c));

    /* ProcessIoPriority: 3 (High) succeeds with privilege; 4 (Critical) -> STATUS_INVALID_PARAMETER */
    ULONG v = 3;
    st = sip(c, 33, &v, 4);
    CHECK(st == 0, "med-IL sip(33, 3) st=%#lx", (unsigned long)st);
    v = 4;
    st = sip(c, 33, &v, 4);
    CHECK(st == (LONG)0xC000000D, "med-IL sip(33, 4) st=%#lx", (unsigned long)st);
    v = 9;
    st = qip(c, 33, &v, 4, NULL);
    CHECK(st == 0 && v == 3, "med-IL qip(33) st=%#lx v=%lu", (unsigned long)st, (unsigned long)v);

    /* Negative: disabling privilege must still refuse REALTIME / IoPriorityHigh */
    enable_priv("SeIncreaseBasePriorityPrivilege", FALSE);
    v = 3;
    st = sip(c, 33, &v, 4);
    CHECK(st == (LONG)0xC0000061, "disabled priv sip(33, 3) st=%#lx", (unsigned long)st);
    v = 4;
    st = sip(c, 33, &v, 4);
    CHECK(st == (LONG)0xC000000D, "disabled priv sip(33, 4) st=%#lx", (unsigned long)st);
    pc[0] = 0; pc[1] = 4;
    st = sip(c, 18, pc, 2);
    CHECK(st == (LONG)0xC0000061, "disabled priv sip(18, 4) st=%#lx", (unsigned long)st);

    CloseHandle(c);
    return fails ? 1 : 0;
}

static void test_process_priority_and_io(sip_fn sip, qip_fn qip)
{
    HANDLE self = GetCurrentProcess();
    DWORD orig_cls = GetPriorityClass(self);

    /* 1. NtSetInformationProcess(18, {0, 0}, 2) succeeds and sets NORMAL_PRIORITY_CLASS (threads:734, 739) */
    BYTE pc[2] = { 0, 5 }; /* BELOW_NORMAL */
    CHECK(sip(self, 18, pc, 2) == 0 && GetPriorityClass(self) == BELOW_NORMAL_PRIORITY_CLASS, "set BELOW_NORMAL");
    pc[0] = 0; pc[1] = 0;
    LONG st = sip(self, 18, pc, 2);
    CHECK(st == 0, "sip(18, cls=0) st=%#lx", (unsigned long)st);
    CHECK(GetPriorityClass(self) == NORMAL_PRIORITY_CLASS, "GetPriorityClass after cls=0 got %#lx", (unsigned long)GetPriorityClass(self));
    memset(pc, 0xaa, sizeof pc);
    ULONG rl = 0;
    CHECK(qip(self, 18, pc, 2, &rl) == 0 && rl == 2 && pc[0] == 0 && pc[1] == 2,
          "qip(18) after cls=0 pc={%u,%u} rl=%lu", pc[0], pc[1], (unsigned long)rl);

    /* Out-of-range classes still rejected; SetPriorityClass(self, 0) still rejected */
    pc[1] = 7; CHECK(sip(self, 18, pc, 2) == (LONG)0xC000000D, "sip(18, 7)");
    pc[1] = 255; CHECK(sip(self, 18, pc, 2) == (LONG)0xC000000D, "sip(18, 255)");
    SetLastError(0);
    CHECK(!SetPriorityClass(self, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "SetPriorityClass(0)");

    /* 2. Local ProcessIoPriority = 4 (IoPriorityCritical) -> STATUS_INVALID_PARAMETER with & without priv */
    enable_priv("SeIncreaseBasePriorityPrivilege", FALSE);
    ULONG v = 4;
    CHECK(sip(self, 33, &v, 4) == (LONG)0xC000000D, "local sip(33, 4) no-priv");
    if (enable_priv("SeIncreaseBasePriorityPrivilege", TRUE)) {
        v = 3; CHECK(sip(self, 33, &v, 4) == 0, "local sip(33, 3) with priv");
        v = 4; CHECK(sip(self, 33, &v, 4) == (LONG)0xC000000D, "local sip(33, 4) with priv");
        v = 9; CHECK(qip(self, 33, &v, 4, NULL) == 0 && v == 3, "local qip(33) stays 3 got %lu", (unsigned long)v);
        v = 2; CHECK(sip(self, 33, &v, 4) == 0, "restore io prio 2");
        enable_priv("SeIncreaseBasePriorityPrivilege", FALSE);
    }

    /* 3. Cross-process medium-IL child with SeIncreaseBasePriorityPrivilege (threads:651-655) */
    HANDLE pt = NULL, rt = NULL, mt = NULL;
    BYTE med[SECURITY_MAX_SID_SIZE]; DWORD ml = sizeof med;
    TOKEN_MANDATORY_LABEL tml = { { NULL, SE_GROUP_INTEGRITY } };
    CHECK(OpenProcessToken(self, TOKEN_ALL_ACCESS, &pt), "OpenProcessToken");
    CHECK(CreateRestrictedToken(pt, 0, 0, NULL, 0, NULL, 0, NULL, &rt), "CreateRestrictedToken");
    CHECK(CreateWellKnownSid(WinMediumLabelSid, NULL, med, &ml), "CreateWellKnownSid");
    tml.Label.Sid = med;
    CHECK(SetTokenInformation(rt, TokenIntegrityLevel, &tml, sizeof tml), "SetTokenInformation");
    CHECK(DuplicateTokenEx(rt, TOKEN_ALL_ACCESS, NULL, SecurityAnonymous, TokenPrimary, &mt), "DuplicateTokenEx");

    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 48];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 48, L"\"%ls\"", exe);
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION tp = { 0 }, pi = { 0 };
    CHECK(CreateProcessAsUserW(mt, NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &tp), "spawn target");
    if (tp.hProcess) {
        swprintf(cmd, MAX_PATH + 48, L"\"%ls\" med-il %lu", exe, (unsigned long)tp.dwProcessId);
        CHECK(CreateProcessAsUserW(mt, NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn med-il child");
        if (pi.hProcess) {
            DWORD code = 99;
            CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code),
                  "wait med-il child");
            CHECK(code == 0 || code == 2, "med-il child rc=%lu", (unsigned long)code);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        /* Also test remote ThreadMemoryPriority=0 rejection & remote ThreadAbsoluteCpuPriority=1 */
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        set_ti_fn pSetTI = (set_ti_fn)GetProcAddress(k32, "SetThreadInformation");
        get_ti_fn pGetTI = (get_ti_fn)GetProcAddress(k32, "GetThreadInformation");
        if (pSetTI && pGetTI) {
            DWORD mp0 = 0;
            SetLastError(0);
            CHECK(!pSetTI(tp.hThread, 0 /* ThreadMemoryPriority */, &mp0, sizeof mp0)
                  && GetLastError() == ERROR_INVALID_PARAMETER, "remote ThreadMemoryPriority=0");
            ULONG ap = 1;
            CHECK(pSetTI(tp.hThread, 1 /* ThreadAbsoluteCpuPriority */, &ap, sizeof ap), "remote abs prio=1");
            CHECK(GetThreadPriority(tp.hThread) == -7, "remote abs prio=1 GetThreadPriority=%d", GetThreadPriority(tp.hThread));
            ap = 0;
            CHECK(pGetTI(tp.hThread, 1, &ap, sizeof ap) && ap == 1, "remote abs prio read=%lu", (unsigned long)ap);
        }
        TerminateProcess(tp.hProcess, 0);
        WaitForSingleObject(tp.hProcess, 5000);
        CloseHandle(tp.hThread); CloseHandle(tp.hProcess);
    }
    if (mt) CloseHandle(mt);
    if (rt) CloseHandle(rt);
    if (pt) CloseHandle(pt);

    SetPriorityClass(self, orig_cls ? orig_cls : NORMAL_PRIORITY_CLASS);
}

static void test_thread_information(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    set_ti_fn pSetTI = (set_ti_fn)GetProcAddress(k32, "SetThreadInformation");
    get_ti_fn pGetTI = (get_ti_fn)GetProcAddress(k32, "GetThreadInformation");
    CHECK(pSetTI && pGetTI, "Set/GetThreadInformation exports");
    if (!pSetTI || !pGetTI) return;

    HANDLE self = GetCurrentProcess();
    HANDLE th = GetCurrentThread();
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ot = CreateThread(NULL, 0, wait_ev_thread, ev, 0, NULL);
    CHECK(ev && ot, "create event and worker thread");

    /* 1. ThreadMemoryPriority: 0 rejected; invalid value validated before non-thread handle (threads:1083, 1086) */
    DWORD mp = 0;
    SetLastError(0);
    CHECK(!pSetTI(ot, 0 /* ThreadMemoryPriority */, &mp, sizeof mp) && GetLastError() == ERROR_INVALID_PARAMETER,
          "ThreadMemoryPriority=0");
    mp = 6;
    SetLastError(0);
    CHECK(!pSetTI(ev, 0, &mp, sizeof mp) && GetLastError() == ERROR_INVALID_PARAMETER,
          "ThreadMemoryPriority=6 on event handle -> ERROR_INVALID_PARAMETER");
    mp = 3;
    SetLastError(0);
    CHECK(!pSetTI(ev, 0, &mp, sizeof mp) && GetLastError() == ERROR_INVALID_HANDLE,
          "ThreadMemoryPriority=3 on event handle -> ERROR_INVALID_HANDLE");
    CHECK(pSetTI(ot, 0, &mp, sizeof mp), "ThreadMemoryPriority=3 valid");
    mp = 0;
    CHECK(pGetTI(ot, 0, &mp, sizeof mp) && mp == 3, "GetThreadInformation(0) got %lu", (unsigned long)mp);

    /* 2. GetThreadInformation(ThreadPowerThrottling=3): size != 12 -> ERROR_BAD_LENGTH (wave_939:118),
     *    size == 12 -> ERROR_INVALID_PARAMETER on both arches (threads:1091) */
    struct { ULONG ver, ctrl, state; } tp = { 1, 1, 0 };
    CHECK(pSetTI(th, 3 /* ThreadPowerThrottling */, &tp, sizeof tp), "SetThreadInformation(PowerThrottling)");
    memset(&tp, 0xcc, sizeof tp);
    SetLastError(0);
    CHECK(!pGetTI(th, 3, &tp, 4) && GetLastError() == ERROR_BAD_LENGTH,
          "GetThreadInformation(PowerThrottling, size=4) -> ERROR_BAD_LENGTH");
    SetLastError(0);
    CHECK(!pGetTI(th, 3, &tp, sizeof tp) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetThreadInformation(PowerThrottling, size=12) -> ERROR_INVALID_PARAMETER");

    /* 3. ThreadAbsoluteCpuPriority (threads:1110-1145) */
    DWORD old_cls = GetPriorityClass(self);
    CHECK(SetPriorityClass(self, NORMAL_PRIORITY_CLASS), "set NORMAL");

    SetLastError(0);
    CHECK(!pSetTI(th, 1 /* ThreadAbsoluteCpuPriority */, NULL, 4) && GetLastError() == ERROR_NOACCESS,
          "SetThreadInformation(AbsCpuPrio, NULL) -> ERROR_NOACCESS");

    ULONG ap = 1;
    CHECK(pSetTI(ot, 1, &ap, sizeof ap) && GetThreadPriority(ot) == -7,
          "ap=1 GetThreadPriority=%d (want -7)", GetThreadPriority(ot));
    ap = 0; CHECK(pGetTI(ot, 1, &ap, sizeof ap) && ap == 1, "ap=1 read=%lu", (unsigned long)ap);

    ap = 15;
    CHECK(pSetTI(ot, 1, &ap, sizeof ap) && GetThreadPriority(ot) == 7,
          "ap=15 GetThreadPriority=%d (want 7)", GetThreadPriority(ot));
    ap = 0; CHECK(pGetTI(ot, 1, &ap, sizeof ap) && ap == 15, "ap=15 read=%lu", (unsigned long)ap);

    /* Class transitions clamp thread increment permanently (NORMAL 12 -> HIGH 15 (inc +2) -> IDLE 6 -> NORMAL 10) */
    ap = 12;
    CHECK(pSetTI(th, 1, &ap, sizeof ap) && GetThreadPriority(th) == 4, "ap=12 inc=4");
    CHECK(SetPriorityClass(self, HIGH_PRIORITY_CLASS), "to HIGH");
    ap = 0; CHECK(pGetTI(th, 1, &ap, sizeof ap) && ap == 15 && GetThreadPriority(th) == 2,
                  "after HIGH ap=%lu inc=%d", (unsigned long)ap, GetThreadPriority(th));
    CHECK(SetPriorityClass(self, IDLE_PRIORITY_CLASS), "to IDLE");
    ap = 0; CHECK(pGetTI(th, 1, &ap, sizeof ap) && ap == 6 && GetThreadPriority(th) == 2,
                  "after IDLE ap=%lu inc=%d", (unsigned long)ap, GetThreadPriority(th));
    CHECK(SetPriorityClass(self, NORMAL_PRIORITY_CLASS), "back to NORMAL");
    ap = 0; CHECK(pGetTI(th, 1, &ap, sizeof ap) && ap == 10 && GetThreadPriority(th) == 2,
                  "back to NORMAL ap=%lu inc=%d", (unsigned long)ap, GetThreadPriority(th));

    /* With SeIncreaseBasePriorityPrivilege: 31 in NORMAL (not clamped to 15) and 3 in REALTIME (not clamped to 16) */
    if (enable_priv("SeIncreaseBasePriorityPrivilege", TRUE)) {
        ap = 31;
        CHECK(pSetTI(th, 1, &ap, sizeof ap) && GetThreadPriority(th) == 23,
              "NORMAL ap=31 GetThreadPriority=%d (want 23)", GetThreadPriority(th));
        ap = 0; CHECK(pGetTI(th, 1, &ap, sizeof ap) && ap == 31, "NORMAL ap=31 read=%lu", (unsigned long)ap);

        /* Edge case: ap=23 in NORMAL has inc=+15 numerically == TIME_CRITICAL, must still read 23 not 15 */
        ap = 23;
        CHECK(pSetTI(th, 1, &ap, sizeof ap) && GetThreadPriority(th) == 15, "NORMAL ap=23 inc=15");
        ap = 0; CHECK(pGetTI(th, 1, &ap, sizeof ap) && ap == 23, "NORMAL ap=23 read=%lu (want 23)", (unsigned long)ap);

        /* SetThreadPriority(TIME_CRITICAL) still saturates to 15 in NORMAL and 31 in REALTIME */
        CHECK(SetThreadPriority(th, THREAD_PRIORITY_TIME_CRITICAL), "SetThreadPriority(TIME_CRITICAL)");
        ap = 0; CHECK(pGetTI(th, 1, &ap, sizeof ap) && ap == 15, "TIME_CRITICAL in NORMAL ap=%lu", (unsigned long)ap);
        if (SetPriorityClass(self, REALTIME_PRIORITY_CLASS) && GetPriorityClass(self) == REALTIME_PRIORITY_CLASS) {
            ap = 0; CHECK(pGetTI(th, 1, &ap, sizeof ap) && ap == 31, "TIME_CRITICAL in REALTIME ap=%lu", (unsigned long)ap);
            ap = 3;
            CHECK(pSetTI(th, 1, &ap, sizeof ap) && GetThreadPriority(th) == -21,
                  "REALTIME ap=3 GetThreadPriority=%d (want -21)", GetThreadPriority(th));
            ap = 0; CHECK(pGetTI(th, 1, &ap, sizeof ap) && ap == 3, "REALTIME ap=3 read=%lu", (unsigned long)ap);
        }
        CHECK(SetPriorityClass(self, NORMAL_PRIORITY_CLASS), "restore NORMAL");
        enable_priv("SeIncreaseBasePriorityPrivilege", FALSE);
    }

    /* 4. ThreadDynamicCodePolicy on another thread -> ERROR_INVALID_PARAMETER (threads:1255) */
    DWORD dcp = 1;
    SetLastError(0);
    CHECK(!pSetTI(ot, 2 /* ThreadDynamicCodePolicy */, &dcp, sizeof dcp) && GetLastError() == ERROR_INVALID_PARAMETER,
          "ThreadDynamicCodePolicy on other thread -> ERROR_INVALID_PARAMETER");
    SetLastError(0);
    CHECK(!pSetTI(ev, 2, &dcp, sizeof dcp) && GetLastError() == ERROR_INVALID_HANDLE,
          "ThreadDynamicCodePolicy on event -> ERROR_INVALID_HANDLE");

    /* 5. Review #1650 finding #4: NtSetInformationThread(ThreadPagePriority=24) passes host stack buffer to SetThreadInformation */
    sit_fn pSit = (sit_fn)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetInformationThread");
    if (pSit) {
        ULONG nt_mp = 3;
        CHECK(pSit(th, 24 /* ThreadPagePriority */, &nt_mp, sizeof nt_mp) == 0,
              "NtSetInformationThread(24, 3) host-stack path");
        nt_mp = 0;
        CHECK(pSit(th, 24, &nt_mp, sizeof nt_mp) == (LONG)0xC000000D,
              "NtSetInformationThread(24, 0) -> STATUS_INVALID_PARAMETER");
        nt_mp = 5;
        CHECK(pSit(th, 24, &nt_mp, sizeof nt_mp) == 0, "restore ThreadPagePriority=5");
    }

    /* 6. Review #1650 finding #2: concurrent SetPriorityClass vs SetThreadPriority(TIME_CRITICAL) / ThreadAbsoluteCpuPriority */
    {
        struct prio_race_ctx rc = { 0, self };
        HANDLE racer = CreateThread(NULL, 0, prio_class_racer, &rc, 0, NULL);
        CHECK(racer != NULL, "spawn prio_class_racer");
        if (racer) {
            for (int i = 0; i < 400; i++) {
                ULONG a = 12;
                CHECK(pSetTI(th, 1, &a, sizeof a), "race set abs=12");
                CHECK(SetThreadPriority(th, THREAD_PRIORITY_TIME_CRITICAL), "race set TIME_CRITICAL");
                int gp = GetThreadPriority(th);
                CHECK(gp == THREAD_PRIORITY_TIME_CRITICAL, "race TIME_CRITICAL clobbered to %d (iter %d)", gp, i);
                if (gp != THREAD_PRIORITY_TIME_CRITICAL) break;
            }
            InterlockedExchange(&rc.stop, 1);
            WaitForSingleObject(racer, 5000);
            CloseHandle(racer);
        }
        SetPriorityClass(self, NORMAL_PRIORITY_CLASS);
        SetThreadPriority(th, THREAD_PRIORITY_NORMAL);
    }

    /* 7. Review #1650 finding #1: cross-process SetPriorityClass(HIGH) clamps target's ThreadAbsoluteCpuPriority thread */
    {
        DWORD pid = GetCurrentProcessId();
        char n_ready[64], n_go1[64], n_go2[64];
        snprintf(n_ready, sizeof n_ready, "Local\\p2_own1_rc_ready_%lu", (unsigned long)pid);
        snprintf(n_go1, sizeof n_go1, "Local\\p2_own1_rc_go1_%lu", (unsigned long)pid);
        snprintf(n_go2, sizeof n_go2, "Local\\p2_own1_rc_go2_%lu", (unsigned long)pid);
        HANDLE ev_r = CreateEventA(NULL, FALSE, FALSE, n_ready);
        HANDLE ev_1 = CreateEventA(NULL, TRUE, FALSE, n_go1);
        HANDLE ev_2 = CreateEventA(NULL, TRUE, FALSE, n_go2);
        char exe_a[MAX_PATH], cmd_a[MAX_PATH + 256];
        GetModuleFileNameA(NULL, exe_a, MAX_PATH);
        snprintf(cmd_a, sizeof cmd_a, "\"%s\" remote-clamp %s %s %s", exe_a, n_ready, n_go1, n_go2);
        STARTUPINFOA sia = { sizeof sia };
        PROCESS_INFORMATION pia = { 0 };
        CHECK(CreateProcessA(NULL, cmd_a, NULL, NULL, FALSE, NORMAL_PRIORITY_CLASS, NULL, NULL, &sia, &pia),
              "spawn remote-clamp child");
        if (pia.hProcess) {
            CHECK(WaitForSingleObject(ev_r, 10000) == WAIT_OBJECT_0, "parent wait child ready");
            CHECK(SetPriorityClass(pia.hProcess, HIGH_PRIORITY_CLASS), "parent remote SetPriorityClass(HIGH)");
            SetEvent(ev_1);
            CHECK(WaitForSingleObject(ev_r, 10000) == WAIT_OBJECT_0, "parent wait child checked HIGH");
            CHECK(SetPriorityClass(pia.hProcess, NORMAL_PRIORITY_CLASS), "parent remote SetPriorityClass(NORMAL)");
            SetEvent(ev_2);
            DWORD rc_code = 99;
            CHECK(WaitForSingleObject(pia.hProcess, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(pia.hProcess, &rc_code),
                  "wait remote-clamp child exit");
            CHECK(rc_code == 0, "remote-clamp child exit=%lu", (unsigned long)rc_code);
            CloseHandle(pia.hThread); CloseHandle(pia.hProcess);
        }
        CloseHandle(ev_r); CloseHandle(ev_1); CloseHandle(ev_2);
    }

    SetThreadPriority(th, THREAD_PRIORITY_NORMAL);
    SetPriorityClass(self, old_cls ? old_cls : NORMAL_PRIORITY_CLASS);
    SetEvent(ev);
    WaitForSingleObject(ot, 5000);
    CloseHandle(ot);
    CloseHandle(ev);
}

static void test_set_env_strings_a_empty(void)
{
    LPWCH saved = GetEnvironmentStringsW();
    CHECK(saved != NULL, "GetEnvironmentStringsW");
    if (!saved) return;
    size_t len = 0;
    while (saved[len]) len += wcslen(saved + len) + 1;
    WCHAR *backup = (WCHAR *)malloc((len + 2) * sizeof(WCHAR));
    CHECK(backup != NULL, "malloc backup");
    if (backup) {
        memcpy(backup, saved, (len + 1) * sizeof(WCHAR));
        backup[len + 1] = 0;

        CHECK(SetEnvironmentVariableA("P2_OWN1_CANARY", "intact"), "set canary");
        char empty_a[] = "\0";
        SetLastError(0);
        CHECK(!SetEnvironmentStringsA(empty_a) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetEnvironmentStringsA(empty) -> ERROR_INVALID_PARAMETER");
        char buf[32] = { 0 };
        CHECK(GetEnvironmentVariableA("P2_OWN1_CANARY", buf, sizeof buf) == 6 && !strcmp(buf, "intact"),
              "env intact after empty SetEnvironmentStringsA: '%s'", buf);

        /* SetEnvironmentStringsW(L"\0") stays accepted */
        WCHAR empty_w[] = L"\0";
        CHECK(SetEnvironmentStringsW(empty_w), "SetEnvironmentStringsW(empty) still succeeds");
        CHECK(SetEnvironmentStringsW(backup), "restore env");
        free(backup);
    }
    FreeEnvironmentStringsW(saved);
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "med-il"))
        return child_med_il((DWORD)strtoul(argv[2], NULL, 10));
    if (argc > 4 && !strcmp(argv[1], "remote-clamp"))
        return child_remote_clamp(argv[2], argv[3], argv[4]);

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    sip_fn sip = (sip_fn)GetProcAddress(nt, "NtSetInformationProcess");
    qip_fn qip = (qip_fn)GetProcAddress(nt, "NtQueryInformationProcess");
    CHECK(sip && qip, "ntdll exports");
    if (sip && qip) test_process_priority_and_io(sip, qip);
    test_thread_information();
    test_set_env_strings_a_empty();

    printf("%s\n", fails ? "TEST_P2_OWN1_PROC_1440 FAIL" : "TEST_P2_OWN1_PROC_1440 OK");
    return fails ? 1 : 0;
}
