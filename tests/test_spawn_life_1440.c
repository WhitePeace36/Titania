#define _WIN32_WINNT 0x0A00
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <tlhelp32.h>
#include <winternl.h>

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " #cond " ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

/* ---- DBG-5 TLS callback ---- */
static void dbg5_log(const char *tag)
{
    char path[MAX_PATH];
    if (!GetEnvironmentVariableA("TT_DBG5_LOG", path, sizeof path)) return;
    HANDLE h = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    char line[128];
    int n = snprintf(line, sizeof line, "%s %lu\n", tag, (unsigned long)GetCurrentThreadId());
    DWORD w = 0;
    if (n > 0) WriteFile(h, line, (DWORD)n, &w, NULL);
    CloseHandle(h);
}

static void WINAPI post_init_exit_thread(void)
{
    ExitThread(0);
}

static void NTAPI tls_cb(PVOID dll, DWORD reason, PVOID reserved)
{
    (void)dll;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        dbg5_log("TLS_PROC_ATTACH");
        char v[8];
        if (GetEnvironmentVariableA("TT_DBG5_EXIT_IN_POSTINIT", v, sizeof v) && v[0] == '1') {
            BYTE *peb = NULL;
#ifdef _WIN64
            __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
            *(void **)(peb + 0x230) = (void *)post_init_exit_thread;
#else
            __asm__ volatile("mov %%fs:0x30, %0" : "=r"(peb));
            *(void **)(peb + 0x14C) = (void *)post_init_exit_thread;
#endif
        }
    } else if (reason == DLL_THREAD_ATTACH) {
        dbg5_log("TLS_THREAD_ATTACH");
    }
}

#ifdef _WIN64
__attribute__((used, section(".CRT$XLB")))
PIMAGE_TLS_CALLBACK p_tls_cb = tls_cb;
#else
__attribute__((used, section(".CRT$XLB")))
PIMAGE_TLS_CALLBACK p_tls_cb = tls_cb;
#endif

/* ---- ntdll & kernel32 dynamic definitions ---- */
typedef LONG NTSTATUS_;
typedef NTSTATUS_ (NTAPI *NtQSI_t)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS_ (NTAPI *NtQIP_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS_ (NTAPI *NtQIT_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS_ (NTAPI *NtSIT_t)(HANDLE, ULONG, PVOID, ULONG);
typedef BOOL (WINAPI *GetPMP_t)(HANDLE, DWORD, PVOID, SIZE_T);
typedef DWORD (WINAPI *PssCapture_t)(HANDLE, DWORD, DWORD, HANDLE *);
typedef DWORD (WINAPI *PssQuery_t)(HANDLE, DWORD, PVOID, DWORD);
typedef DWORD (WINAPI *PssWalkCreate_t)(const void *, HANDLE *);
typedef DWORD (WINAPI *PssWalk_t)(HANDLE, DWORD, HANDLE, PVOID, DWORD);
typedef DWORD (WINAPI *PssWalkFree_t)(HANDLE);
typedef DWORD (WINAPI *PssFree_t)(HANDLE, HANDLE);

typedef struct {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UNICODE_STRING ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
    ULONG_PTR UniqueProcessKey;
    SIZE_T PeakVirtualSize;
    SIZE_T VirtualSize;
    ULONG PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivatePageCount;
    LARGE_INTEGER ReadOperationCount;
    LARGE_INTEGER WriteOperationCount;
    LARGE_INTEGER OtherOperationCount;
    LARGE_INTEGER ReadTransferCount;
    LARGE_INTEGER WriteTransferCount;
    LARGE_INTEGER OtherTransferCount;
} MY_SPI;

typedef struct {
    LARGE_INTEGER KernelTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER CreateTime;
    ULONG WaitTime;
    PVOID StartAddress;
    CLIENT_ID ClientId;
    LONG Priority;
    LONG BasePriority;
    ULONG ContextSwitches;
    ULONG ThreadState;
    ULONG WaitReason;
} MY_STI;

typedef struct {
    MY_STI ThreadInfo;
    PVOID StackBase;
    PVOID StackLimit;
    PVOID Win32StartAddress;
    PVOID TebBase;
    ULONG_PTR Reserved2;
    ULONG_PTR Reserved3;
    ULONG_PTR Reserved4;
} MY_EXT_STI;

typedef struct {
    LONG ExitStatus;
    PVOID TebBaseAddress;
    CLIENT_ID ClientId;
    ULONG_PTR AffinityMask;
    LONG Priority;
    LONG BasePriority;
} MY_TBI;

typedef struct {
    LONG ExitStatus;
    PVOID PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} MY_PBI;

typedef struct {
    DWORD ExitStatus;
    void *PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    DWORD ProcessId;
    DWORD ParentProcessId;
    DWORD Flags;
    FILETIME CreateTime;
    FILETIME ExitTime;
    FILETIME KernelTime;
    FILETIME UserTime;
    DWORD PriorityClass;
    ULONG_PTR PeakVirtualSize;
    ULONG_PTR VirtualSize;
    DWORD PageFaultCount;
    ULONG_PTR PeakWorkingSetSize;
    ULONG_PTR WorkingSetSize;
    ULONG_PTR QuotaPeakPagedPoolUsage;
    ULONG_PTR QuotaPagedPoolUsage;
    ULONG_PTR QuotaPeakNonPagedPoolUsage;
    ULONG_PTR QuotaNonPagedPoolUsage;
    ULONG_PTR PagefileUsage;
    ULONG_PTR PeakPagefileUsage;
    ULONG_PTR PrivateUsage;
    DWORD ExecuteFlags;
    WCHAR ImageFileName[MAX_PATH];
} MY_PSS_PROC;

typedef struct {
    DWORD ExitStatus;
    void *TebBaseAddress;
    DWORD ProcessId;
    DWORD ThreadId;
    ULONG_PTR AffinityMask;
    int Priority;
    int BasePriority;
    void *LastSyscallFirstArgument;
    WORD LastSyscallNumber;
    FILETIME CreateTime;
    FILETIME ExitTime;
    FILETIME KernelTime;
    FILETIME UserTime;
    void *Win32StartAddress;
    FILETIME CaptureTime;
    DWORD Flags;
    WORD SuspendCount;
    WORD SizeOfContextRecord;
    PCONTEXT ContextRecord;
} MY_PSS_THR;

static int query_spi_prio(NtQSI_t pNtQSI, ULONG cls, DWORD pid, DWORD tid, LONG *proc_bp, LONG *thr_bp)
{
    ULONG sz = 256 * 1024;
    BYTE *buf = NULL;
    for (int tries = 0; tries < 5; tries++) {
        buf = (BYTE *)malloc(sz);
        if (!buf) return 0;
        ULONG ret = 0;
        NTSTATUS_ st = pNtQSI(cls, buf, sz, &ret);
        if (st == 0) break;
        free(buf);
        buf = NULL;
        if ((ULONG)st == 0xC0000004u && ret > sz) sz = ret + 65536;
        else return 0;
    }
    if (!buf) return 0;
    int found = 0;
    ULONG off = 0;
    for (;;) {
        MY_SPI *sp = (MY_SPI *)(buf + off);
        if ((DWORD)(ULONG_PTR)sp->UniqueProcessId == pid) {
            if (proc_bp) *proc_bp = sp->BasePriority;
            found = 1;
            if (tid && thr_bp) {
                BYTE *tp = buf + off + sizeof(MY_SPI);
                size_t step = (cls == 57) ? sizeof(MY_EXT_STI) : sizeof(MY_STI);
                for (ULONG i = 0; i < sp->NumberOfThreads; i++) {
                    MY_STI *st = (MY_STI *)(tp + i * step);
                    if ((DWORD)(ULONG_PTR)st->ClientId.UniqueThread == tid) {
                        *thr_bp = st->BasePriority;
                        found = 2;
                        break;
                    }
                }
            }
            break;
        }
        if (!sp->NextEntryOffset) break;
        off += sp->NextEntryOffset;
    }
    free(buf);
    return found;
}

static int query_toolhelp_prio(DWORD pid, DWORD tid, LONG *proc_bp, LONG *thr_bp)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS | TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    int found = 0;
    PROCESSENTRY32W pe = { sizeof pe };
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == pid) {
                if (proc_bp) *proc_bp = pe.pcPriClassBase;
                found |= 1;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    if (tid && thr_bp) {
        THREADENTRY32 te = { sizeof te };
        if (Thread32First(snap, &te)) {
            do {
                if (te.th32OwnerProcessID == pid && te.th32ThreadID == tid) {
                    *thr_bp = te.tpBasePri;
                    found |= 2;
                    break;
                }
            } while (Thread32Next(snap, &te));
        }
    }
    CloseHandle(snap);
    return found;
}

/* ---- Child modes ---- */
static int child_wait_event(const char *ev_name)
{
    HANDLE ev = OpenEventA(SYNCHRONIZE, FALSE, ev_name);
    if (!ev) return 91;
    WaitForSingleObject(ev, 10000);
    CloseHandle(ev);
    return 0;
}

static int child_snu4_check(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    GetPMP_t pGet = (GetPMP_t)GetProcAddress(k32, "GetProcessMitigationPolicy");
    if (!pGet) return 10;
    DWORD f = 0;
    if (!pGet(GetCurrentProcess(), 3 /* StrictHandleCheck */, &f, sizeof f) || (f & 3u) != 3u) {
        printf("snu4 child: strict=%#lx\n", (unsigned long)f);
        return 11;
    }
    f = 0;
    if (!pGet(GetCurrentProcess(), 6 /* ExtensionPointDisable */, &f, sizeof f) || (f & 1u) != 1u) {
        printf("snu4 child: extpt=%#lx\n", (unsigned long)f);
        return 12;
    }
    f = 0;
    if (!pGet(GetCurrentProcess(), 9 /* FontDisable */, &f, sizeof f) || (f & 1u) != 1u) {
        printf("snu4 child: font=%#lx\n", (unsigned long)f);
        return 13;
    }
    f = 0;
    if (!pGet(GetCurrentProcess(), 10 /* ImageLoad */, &f, sizeof f) || (f & 1u) != 1u) {
        printf("snu4 child: imgload=%#lx\n", (unsigned long)f);
        return 14;
    }
    f = 0;
    if (!pGet(GetCurrentProcess(), 2 /* DynamicCode */, &f, sizeof f) || (f & 3u) != 3u) {
        printf("snu4 child: dyncode=%#lx\n", (unsigned long)f);
        return 15;
    }
    f = 0;
    if (!pGet(GetCurrentProcess(), 13 /* ChildProcess */, &f, sizeof f) || (f & 1u) != 1u) {
        printf("snu4 child: childproc=%#lx\n", (unsigned long)f);
        return 16;
    }
    return 0;
}

/* ---- Part 1: prio (ANTI-1, WM-3b, W32-1, SNU-4) ---- */
static void test_anti1_and_wm3b(const WCHAR *self_exe)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    NtQSI_t pNtQSI = (NtQSI_t)GetProcAddress(nt, "NtQuerySystemInformation");
    NtQIP_t pNtQIP = (NtQIP_t)GetProcAddress(nt, "NtQueryInformationProcess");
    NtQIT_t pNtQIT = (NtQIT_t)GetProcAddress(nt, "NtQueryInformationThread");
    NtSIT_t pNtSIT = (NtSIT_t)GetProcAddress(nt, "NtSetInformationThread");
    PssCapture_t pPssCap = (PssCapture_t)GetProcAddress(k32, "PssCaptureSnapshot");
    PssQuery_t pPssQ = (PssQuery_t)GetProcAddress(k32, "PssQuerySnapshot");
    PssWalkCreate_t pPssWC = (PssWalkCreate_t)GetProcAddress(k32, "PssWalkMarkerCreate");
    PssWalk_t pPssW = (PssWalk_t)GetProcAddress(k32, "PssWalkSnapshot");
    PssWalkFree_t pPssWF = (PssWalkFree_t)GetProcAddress(k32, "PssWalkMarkerFree");
    PssFree_t pPssFree = (PssFree_t)GetProcAddress(k32, "PssFreeSnapshot");

    DWORD self_pid = GetCurrentProcessId();
    DWORD self_tid = GetCurrentThreadId();

    /* ANTI-1: SetPriorityClass(HIGH) + SetThreadPriority(ABOVE_NORMAL) */
    CHECK(SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS), "err=%lu", GetLastError());
    CHECK(SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL), "err=%lu", GetLastError());

#ifdef _WIN64
    MY_PBI pbi = {};
    CHECK(pNtQIP(GetCurrentProcess(), 0, &pbi, sizeof pbi, NULL) == 0 && pbi.BasePriority == 13,
          "pbi.BasePriority=%ld", (long)pbi.BasePriority);
#else
    (void)pNtQIP;
#endif

    LONG sp_bp = -1, st_bp = -1;
    CHECK(query_spi_prio(pNtQSI, 5, self_pid, self_tid, &sp_bp, &st_bp) == 2, "spi5 not found");
    CHECK(sp_bp == 13, "spi5 proc BasePriority=%ld expected 13", (long)sp_bp);
    CHECK(st_bp == 14, "spi5 thr BasePriority=%ld expected 14", (long)st_bp);

    sp_bp = -1; st_bp = -1;
    CHECK(query_spi_prio(pNtQSI, 57, self_pid, self_tid, &sp_bp, &st_bp) == 2, "spi57 not found");
    CHECK(sp_bp == 13, "spi57 proc BasePriority=%ld expected 13", (long)sp_bp);
    CHECK(st_bp == 14, "spi57 thr BasePriority=%ld expected 14", (long)st_bp);

    LONG th_pbp = -1, th_tbp = -1;
    CHECK(query_toolhelp_prio(self_pid, self_tid, &th_pbp, &th_tbp) == 3, "toolhelp self not found");
    CHECK(th_pbp == 13, "toolhelp pcPriClassBase=%ld expected 13", (long)th_pbp);
    CHECK(th_tbp == 14, "toolhelp tpBasePri=%ld expected 14", (long)th_tbp);

    if (pPssCap && pPssQ && pPssWC && pPssW && pPssWF && pPssFree) {
        HANDLE snap = NULL;
        DWORD pr = pPssCap(GetCurrentProcess(), 0x00000080 /* PSS_CAPTURE_THREADS */, 0, &snap);
        CHECK(pr == 0 && snap, "PssCaptureSnapshot pr=%lu", (unsigned long)pr);
        if (pr == 0 && snap) {
            MY_PSS_PROC pproc = {};
            CHECK(pPssQ(snap, 0 /* PSS_QUERY_PROCESS_INFORMATION */, &pproc, sizeof pproc) == 0, "PssQuery proc");
            CHECK(pproc.BasePriority == 13, "pss proc BasePriority=%ld expected 13", (long)pproc.BasePriority);
            CHECK(pproc.PriorityClass == HIGH_PRIORITY_CLASS, "pss proc PriorityClass=%#lx", (unsigned long)pproc.PriorityClass);
            HANDLE mk = NULL;
            if (pPssWC(NULL, &mk) == 0 && mk) {
                MY_PSS_THR pthr = {};
                int seen = 0;
                while (pPssW(snap, 3 /* PSS_WALK_THREADS */, mk, &pthr, sizeof pthr) == 0) {
                    if (pthr.ThreadId == self_tid) {
                        CHECK(pthr.BasePriority == 14, "pss thr BasePriority=%d expected 14", pthr.BasePriority);
                        CHECK(pthr.Priority == 14, "pss thr Priority=%d expected 14 (NT KPRIORITY parity)", pthr.Priority);
                        seen = 1;
                        break;
                    }
                }
                CHECK(seen, "pss self thread not found");
                pPssWF(mk);
            }
            pPssFree(GetCurrentProcess(), snap);
        }
    }

    CHECK(SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_NORMAL), "restore thread prio");
    CHECK(SetPriorityClass(GetCurrentProcess(), NORMAL_PRIORITY_CLASS), "restore proc prio");

    /* Spawn a child with BELOW_NORMAL_PRIORITY_CLASS for cross-process ANTI-1 + WM-3b */
    char ev_name[64];
    snprintf(ev_name, sizeof ev_name, "Local\\TitaniaSpawnLife_%lu", (unsigned long)self_pid);
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, ev_name);
    CHECK(ev != NULL, "CreateEvent");

    WCHAR cmd[MAX_PATH + 128];
    swprintf(cmd, sizeof cmd / sizeof cmd[0], L"\"%ls\" child_wait %hs", self_exe, ev_name);
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = {};
    CHECK(CreateProcessW(self_exe, cmd, NULL, NULL, FALSE, BELOW_NORMAL_PRIORITY_CLASS, NULL, NULL, &si, &pi),
          "CreateProcessW child_wait err=%lu", GetLastError());
    if (pi.hProcess) {
        /* ANTI-1 cross-process: child created BELOW_NORMAL -> BasePriority 6 */
        LONG c_bp = -1;
        CHECK(query_spi_prio(pNtQSI, 5, pi.dwProcessId, 0, &c_bp, NULL) >= 1 && c_bp == 6,
              "child spi5 BasePriority=%ld expected 6", (long)c_bp);
        LONG c_th = -1;
        CHECK((query_toolhelp_prio(pi.dwProcessId, 0, &c_th, NULL) & 1) && c_th == 6,
              "child toolhelp pcPriClassBase=%ld expected 6", (long)c_th);

        /* Change child to ABOVE_NORMAL -> BasePriority 10 */
        CHECK(SetPriorityClass(pi.hProcess, ABOVE_NORMAL_PRIORITY_CLASS), "SetPriorityClass child err=%lu", GetLastError());
        c_bp = -1;
        CHECK(query_spi_prio(pNtQSI, 5, pi.dwProcessId, 0, &c_bp, NULL) >= 1 && c_bp == 10,
              "child spi5 after ABOVE BasePriority=%ld expected 10", (long)c_bp);
        c_th = -1;
        CHECK((query_toolhelp_prio(pi.dwProcessId, 0, &c_th, NULL) & 1) && c_th == 10,
              "child toolhelp after ABOVE=%ld expected 10", (long)c_th);

        /* WM-3b: cross-process thread priority, affinity, ideal processor, ThreadMemoryPriority, SuspendCount */
        CHECK(SetThreadPriority(pi.hThread, THREAD_PRIORITY_ABOVE_NORMAL), "SetThreadPriority remote err=%lu", GetLastError());
        int rp = GetThreadPriority(pi.hThread);
        CHECK(rp == THREAD_PRIORITY_ABOVE_NORMAL, "GetThreadPriority remote=%d expected 1 err=%lu", rp, GetLastError());

        MY_TBI tbi = {};
        NTSTATUS_ st = pNtQIT(pi.hThread, 0 /* ThreadBasicInformation */, &tbi, sizeof tbi, NULL);
        CHECK(st == 0 && tbi.BasePriority == 1 && tbi.Priority == 11,
              "remote TBI st=%#lx BasePriority=%ld Priority=%ld", (unsigned long)st, (long)tbi.BasePriority, (long)tbi.Priority);

        CHECK(SetThreadPriority(pi.hThread, THREAD_PRIORITY_TIME_CRITICAL), "SetThreadPriority TC remote");
        CHECK(GetThreadPriority(pi.hThread) == THREAD_PRIORITY_TIME_CRITICAL, "GetThreadPriority TC remote=%d", GetThreadPriority(pi.hThread));
        st = pNtQIT(pi.hThread, 0, &tbi, sizeof tbi, NULL);
        CHECK(st == 0 && tbi.BasePriority == 16 && tbi.Priority == 15,
              "remote TBI TC st=%#lx bp=%ld p=%ld", (unsigned long)st, (long)tbi.BasePriority, (long)tbi.Priority);

        LONG nt_inc = -1;
        st = pNtSIT(pi.hThread, 3 /* ThreadBasePriority */, &nt_inc, sizeof nt_inc);
        CHECK(st == 0 && GetThreadPriority(pi.hThread) == -1, "remote NtSIT(3) st=%#lx p=%d", (unsigned long)st, GetThreadPriority(pi.hThread));

        /* Affinity */
        DWORD_PTR prev_aff = SetThreadAffinityMask(pi.hThread, 1);
        CHECK(prev_aff != 0, "remote SetThreadAffinityMask err=%lu", GetLastError());
        GROUP_AFFINITY ga = {};
        CHECK(GetThreadGroupAffinity(pi.hThread, &ga) && ga.Mask == 1 && ga.Group == 0,
              "remote GetThreadGroupAffinity mask=%#Ix err=%lu", (size_t)ga.Mask, GetLastError());
        st = pNtQIT(pi.hThread, 0, &tbi, sizeof tbi, NULL);
        CHECK(st == 0 && tbi.AffinityMask == 1, "remote TBI AffinityMask=%#Ix", (size_t)tbi.AffinityMask);
        GROUP_AFFINITY ga_prev = {}, ga_new = {};
        ga_new.Mask = prev_aff;
        CHECK(SetThreadGroupAffinity(pi.hThread, &ga_new, &ga_prev) && ga_prev.Mask == 1,
              "remote SetThreadGroupAffinity prev=%#Ix err=%lu", (size_t)ga_prev.Mask, GetLastError());
        CHECK(SetThreadAffinityMask(pi.hThread, ~(DWORD_PTR)0) != 0,
              "remote SetThreadAffinityMask(~0) err=%lu", GetLastError());

        /* Finding 1 (WM-3b): NtSetInformationThread(4) intersects with process mask (unlike SetThreadAffinityMask) */
        if (prev_aff > 1) {
            CHECK(SetProcessAffinityMask(pi.hProcess, 1), "SetProcessAffinityMask(1) err=%lu", GetLastError());
            SetLastError(0);
            CHECK(SetThreadAffinityMask(pi.hThread, 3) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
                  "SetThreadAffinityMask(3) with pm=1 must fail 87, got err=%lu", GetLastError());
            ULONG_PTR m3 = 3;
            st = pNtSIT(pi.hThread, 4 /* ThreadAffinityMask */, &m3, sizeof m3);
            CHECK(st == 0, "remote NtSIT(4, mask=3) with pm=1 must intersect and succeed, st=%#lx", (unsigned long)st);
            st = pNtQIT(pi.hThread, 0, &tbi, sizeof tbi, NULL);
            CHECK(st == 0 && tbi.AffinityMask == 1, "remote NtSIT(4) intersected mask=%#Ix expected 1", (size_t)tbi.AffinityMask);
            CHECK(SetProcessAffinityMask(pi.hProcess, prev_aff), "restore child process affinity");
        }

        /* Ideal processor */
        DWORD prev_ideal = SetThreadIdealProcessor(pi.hThread, 0);
        CHECK(prev_ideal != (DWORD)-1, "remote SetThreadIdealProcessor err=%lu", GetLastError());
        PROCESSOR_NUMBER pn = { 99, 99, 99 };
        CHECK(GetThreadIdealProcessorEx(pi.hThread, &pn) && pn.Group == 0 && pn.Number == 0,
              "remote GetThreadIdealProcessorEx g=%u n=%u err=%lu", pn.Group, pn.Number, GetLastError());

        /* ThreadMemoryPriority via Set/GetThreadInformation and NtQIT(24) */
        typedef BOOL (WINAPI *SetTI_t)(HANDLE, int, void *, DWORD);
        typedef BOOL (WINAPI *GetTI_t)(HANDLE, int, void *, DWORD);
        SetTI_t pSetTI = (SetTI_t)GetProcAddress(k32, "SetThreadInformation");
        GetTI_t pGetTI = (GetTI_t)GetProcAddress(k32, "GetThreadInformation");
        if (pSetTI && pGetTI) {
            DWORD mp_in = 2, mp_out = 0;
            CHECK(pSetTI(pi.hThread, 0 /* ThreadMemoryPriority */, &mp_in, sizeof mp_in),
                  "remote SetThreadInformation(0) err=%lu", GetLastError());
            CHECK(pGetTI(pi.hThread, 0, &mp_out, sizeof mp_out) && mp_out == 2,
                  "remote GetThreadInformation(0)=%lu err=%lu", (unsigned long)mp_out, GetLastError());
            ULONG nt_mp = 0;
            st = pNtQIT(pi.hThread, 24 /* ThreadPagePriority */, &nt_mp, sizeof nt_mp, NULL);
            CHECK(st == 0 && nt_mp == 2, "remote NtQIT(24) st=%#lx v=%lu", (unsigned long)st, (unsigned long)nt_mp);
        }

        /* ThreadSuspendCount (cls=35) */
        ULONG sc = 99;
        st = pNtQIT(pi.hThread, 35, &sc, sizeof sc, NULL);
        CHECK(st == 0 && sc == 0, "remote NtQIT(35) running st=%#lx sc=%lu", (unsigned long)st, (unsigned long)sc);
        CHECK(SuspendThread(pi.hThread) == 0, "SuspendThread remote");
        st = pNtQIT(pi.hThread, 35, &sc, sizeof sc, NULL);
        CHECK(st == 0 && sc == 1, "remote NtQIT(35) suspended st=%#lx sc=%lu", (unsigned long)st, (unsigned long)sc);
        CHECK(ResumeThread(pi.hThread) == 1, "ResumeThread remote");

        /* Access rights check on remote thread */
        HANDLE hq = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, pi.dwThreadId);
        CHECK(hq != NULL, "OpenThread query limited err=%lu", GetLastError());
        if (hq) {
            CHECK(GetThreadPriority(hq) == -1, "limited GetThreadPriority=%d", GetThreadPriority(hq));
            SetLastError(0);
            CHECK(!SetThreadPriority(hq, THREAD_PRIORITY_NORMAL) && GetLastError() == ERROR_ACCESS_DENIED,
                  "limited SetThreadPriority err=%lu", GetLastError());
            SetLastError(0);
            CHECK(SetThreadAffinityMask(hq, 1) == 0 && GetLastError() == ERROR_ACCESS_DENIED,
                  "limited SetThreadAffinityMask err=%lu", GetLastError());
            CloseHandle(hq);
        }

        SetEvent(ev);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(ev);
}

static void test_w32_1(void)
{
#ifndef _WIN64
    /* 32-bit process: C:\windows\regedit.exe must redirect to 32-bit SysWOW64\regedit.exe */
    DWORD bt = 999;
    CHECK(GetBinaryTypeW(L"C:\\windows\\regedit.exe", &bt) && bt == SCS_32BIT_BINARY,
          "W32-1 GetBinaryTypeW(regedit.exe) bt=%lu expected 0 err=%lu", (unsigned long)bt, GetLastError());

    PVOID old_redir = NULL;
    typedef BOOL (WINAPI *DisRedir_t)(PVOID *);
    typedef BOOL (WINAPI *RevRedir_t)(PVOID);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    DisRedir_t pDis = (DisRedir_t)GetProcAddress(k32, "Wow64DisableWow64FsRedirection");
    RevRedir_t pRev = (RevRedir_t)GetProcAddress(k32, "Wow64RevertWow64FsRedirection");
    if (pDis && pRev && pDis(&old_redir)) {
        DWORD bt64 = 999;
        CHECK(GetBinaryTypeW(L"C:\\windows\\regedit.exe", &bt64) && bt64 == SCS_64BIT_BINARY,
              "W32-1 unredirected GetBinaryTypeW(regedit.exe) bt=%lu expected 6 err=%lu", (unsigned long)bt64, GetLastError());
        pRev(old_redir);
    }

    WCHAR tmp_dir[MAX_PATH], reg_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(reg_path, MAX_PATH, L"%lsw32_regedit_%lu.reg", tmp_dir, (unsigned long)GetCurrentProcessId());
    const char *reg_txt = "Windows Registry Editor Version 5.00\r\n\r\n"
                          "[HKEY_LOCAL_MACHINE\\SOFTWARE\\TitaniaW32Regedit1440]\r\n"
                          "\"Val\"=\"wow32\"\r\n";
    HANDLE hf = CreateFileW(reg_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp .reg");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(hf, reg_txt, (DWORD)strlen(reg_txt), &w, NULL);
        CloseHandle(hf);
    }

    RegDeleteKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\TitaniaW32Regedit1440", KEY_WOW64_32KEY, 0);
    RegDeleteKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\TitaniaW32Regedit1440", KEY_WOW64_64KEY, 0);

    WCHAR cmd[MAX_PATH + 64];
    swprintf(cmd, sizeof cmd / sizeof cmd[0], L"C:\\windows\\regedit.exe /s \"%ls\"", reg_path);
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = {};
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
          "W32-1 CreateProcessW(regedit /s) err=%lu", GetLastError());
    if (pi.hProcess) {
        WaitForSingleObject(pi.hProcess, 5000);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "W32-1 regedit exit=%lu", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    HKEY hk32 = NULL, hk64 = NULL;
    LONG r32 = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\TitaniaW32Regedit1440", 0, KEY_READ | KEY_WOW64_32KEY, &hk32);
    LONG r64 = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\TitaniaW32Regedit1440", 0, KEY_READ | KEY_WOW64_64KEY, &hk64);
    CHECK(r32 == ERROR_SUCCESS, "W32-1 32-bit view open=%ld (must exist)", r32);
    CHECK(r64 == ERROR_FILE_NOT_FOUND, "W32-1 64-bit view open=%ld (must NOT exist)", r64);
    if (hk32) RegCloseKey(hk32);
    if (hk64) RegCloseKey(hk64);
    RegDeleteKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\TitaniaW32Regedit1440", KEY_WOW64_32KEY, 0);
    RegDeleteKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\TitaniaW32Regedit1440", KEY_WOW64_64KEY, 0);
    DeleteFileW(reg_path);
#else
    DWORD bt = 999;
    CHECK(GetBinaryTypeW(L"C:\\windows\\regedit.exe", &bt) && bt == SCS_64BIT_BINARY,
          "W32-1 x64 GetBinaryTypeW(regedit.exe) bt=%lu expected 6", (unsigned long)bt);
#endif
}

static void test_snu4(const WCHAR *self_exe)
{
    SIZE_T sz = 0;
    InitializeProcThreadAttributeList(NULL, 2, 0, &sz);
    LPPROC_THREAD_ATTRIBUTE_LIST al = (LPPROC_THREAD_ATTRIBUTE_LIST)calloc(1, sz);
    CHECK(al && InitializeProcThreadAttributeList(al, 2, 0, &sz), "InitAttrList");
    DWORD64 mit = PROCESS_CREATION_MITIGATION_POLICY_STRICT_HANDLE_CHECKS_ALWAYS_ON |
                  PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON |
                  PROCESS_CREATION_MITIGATION_POLICY_FONT_DISABLE_ALWAYS_ON |
                  PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON |
                  PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON_ALLOW_OPT_OUT;
    DWORD child_pol = 1 /* PROCESS_CREATION_CHILD_PROCESS_RESTRICTED */;
    CHECK(UpdateProcThreadAttribute(al, 0, 0x00020007 /* MITIGATION_POLICY */, &mit, sizeof mit, NULL, NULL),
          "UpdateAttr mitigation err=%lu", GetLastError());
    CHECK(UpdateProcThreadAttribute(al, 0, 0x0002000E /* CHILD_PROCESS_POLICY */, &child_pol, sizeof child_pol, NULL, NULL),
          "UpdateAttr child_pol err=%lu", GetLastError());

    STARTUPINFOEXW six = {};
    six.StartupInfo.cb = sizeof six;
    six.lpAttributeList = al;
    WCHAR cmd[MAX_PATH + 64];
    swprintf(cmd, sizeof cmd / sizeof cmd[0], L"\"%ls\" snu4_child", self_exe);
    PROCESS_INFORMATION pi = {};
    CHECK(CreateProcessW(self_exe, cmd, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &six.StartupInfo, &pi),
          "SNU-4 CreateProcessW err=%lu", GetLastError());
    if (pi.hProcess) {
        WaitForSingleObject(pi.hProcess, 5000);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "SNU-4 child mitigation check failed ec=%lu", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    DeleteProcThreadAttributeList(al);
    free(al);
}

/* ---- Part 2: spawn (DBG-5, RH-26, KL-30) ---- */
static void test_dbg5(const WCHAR *self_exe)
{
    WCHAR dll_path[MAX_PATH];
    wcscpy(dll_path, self_exe);
    WCHAR *sl = wcsrchr(dll_path, L'\\');
    if (sl) wcscpy(sl + 1, L"test_spawn_life_dll_1440.dll");
    else wcscpy(dll_path, L"test_spawn_life_dll_1440.dll");

    char tmp_dir[MAX_PATH], log_path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp_dir);
    snprintf(log_path, sizeof log_path, "%sdbg5_%lu.log", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileA(log_path);
    SetEnvironmentVariableA("TT_DBG5_LOG", log_path);

    WCHAR cmd[MAX_PATH + 64];
    swprintf(cmd, sizeof cmd / sizeof cmd[0], L"\"%ls\" dbg5_child", self_exe);
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = {};
    CHECK(CreateProcessW(self_exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi),
          "DBG-5 CreateProcessW err=%lu", GetLastError());
    SetEnvironmentVariableA("TT_DBG5_LOG", NULL);

    DWORD rtid = 0;
    if (pi.hProcess) {
        SIZE_T nbytes = (wcslen(dll_path) + 1) * sizeof(WCHAR);
        void *rbuf = VirtualAllocEx(pi.hProcess, NULL, nbytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(rbuf != NULL, "DBG-5 VirtualAllocEx");
        if (rbuf) {
            SIZE_T wr = 0;
            CHECK(WriteProcessMemory(pi.hProcess, rbuf, dll_path, nbytes, &wr) && wr == nbytes, "DBG-5 WPM");
            LPTHREAD_START_ROUTINE pLoad = (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryW");
            HANDLE ht = CreateRemoteThread(pi.hProcess, NULL, 0, pLoad, rbuf, 0, &rtid);
            CHECK(ht != NULL, "DBG-5 CreateRemoteThread err=%lu", GetLastError());
            if (ht) {
                CHECK(WaitForSingleObject(ht, 5000) == WAIT_OBJECT_0, "DBG-5 wait remote thread");
                CloseHandle(ht);
            }
        }
        CHECK(ResumeThread(pi.hThread) == 1, "DBG-5 ResumeThread");
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "DBG-5 wait child");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    FILE *f = fopen(log_path, "r");
    CHECK(f != NULL, "DBG-5 open log");
    int idx = 0, tls_proc_idx = -1, dll_proc_idx = -1, dll_thr_idx = -1, main_idx = -1;
    DWORD tls_proc_tid = 0, dll_proc_tid = 0, dll_thr_tid = 0, main_tid = 0;
    char line[128];
    while (f && fgets(line, sizeof line, f)) {
        char tag[64];
        unsigned long tid = 0;
        if (sscanf(line, "%63s %lu", tag, &tid) == 2) {
            if (!strcmp(tag, "TLS_PROC_ATTACH") && tls_proc_idx < 0) { tls_proc_idx = idx; tls_proc_tid = (DWORD)tid; }
            else if (!strcmp(tag, "DLL_PROC_ATTACH") && dll_proc_idx < 0) { dll_proc_idx = idx; dll_proc_tid = (DWORD)tid; }
            else if (!strcmp(tag, "DLL_THREAD_ATTACH") && dll_thr_idx < 0) { dll_thr_idx = idx; dll_thr_tid = (DWORD)tid; }
            else if (!strcmp(tag, "MAIN") && main_idx < 0) { main_idx = idx; main_tid = (DWORD)tid; }
            idx++;
        }
    }
    if (f) fclose(f);
    DeleteFileA(log_path);

    CHECK(tls_proc_idx >= 0 && dll_proc_idx >= 0 && tls_proc_idx < dll_proc_idx,
          "DBG-5 order: tls_proc=%d (tid=%lu) must run BEFORE dll_proc=%d (tid=%lu) (rtid=%lu main=%lu)",
          tls_proc_idx, (unsigned long)tls_proc_tid, dll_proc_idx, (unsigned long)dll_proc_tid,
          (unsigned long)rtid, (unsigned long)pi.dwThreadId);
    CHECK(tls_proc_tid == rtid && dll_proc_tid == rtid,
          "DBG-5 both proc attaches on remote thread: tls=%lu dll=%lu rtid=%lu",
          (unsigned long)tls_proc_tid, (unsigned long)dll_proc_tid, (unsigned long)rtid);
    CHECK(dll_thr_idx > dll_proc_idx && dll_thr_tid == pi.dwThreadId,
          "DBG-5 DLL_THREAD_ATTACH on main thread: idx=%d tid=%lu main=%lu",
          dll_thr_idx, (unsigned long)dll_thr_tid, (unsigned long)pi.dwThreadId);
    CHECK(main_idx > dll_thr_idx && main_tid == pi.dwThreadId,
          "DBG-5 MAIN after DLL_THREAD_ATTACH: main_idx=%d dll_thr=%d", main_idx, dll_thr_idx);

    /* Finding 3 (DBG-5): first thread exiting abnormally via ExitThread inside PostProcessInitRoutine must NOT deadlock resumed main */
    SetEnvironmentVariableA("TT_DBG5_EXIT_IN_POSTINIT", "1");
    PROCESS_INFORMATION pi2 = {};
    STARTUPINFOW si2 = { sizeof si2 };
    CHECK(CreateProcessW(self_exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si2, &pi2),
          "DBG-5 postinit CreateProcessW err=%lu", GetLastError());
    SetEnvironmentVariableA("TT_DBG5_EXIT_IN_POSTINIT", NULL);
    if (pi2.hProcess) {
        LPTHREAD_START_ROUTINE pSleep = (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleA("kernel32.dll"), "Sleep");
        HANDLE ht2 = CreateRemoteThread(pi2.hProcess, NULL, 0, pSleep, NULL, 0, NULL);
        CHECK(ht2 != NULL, "DBG-5 postinit CreateRemoteThread err=%lu", GetLastError());
        if (ht2) {
            CHECK(WaitForSingleObject(ht2, 3000) == WAIT_OBJECT_0, "DBG-5 postinit wait remote");
            CloseHandle(ht2);
        }
        CHECK(ResumeThread(pi2.hThread) == 1, "DBG-5 postinit ResumeThread");
        DWORD wr = WaitForSingleObject(pi2.hProcess, 3000);
        CHECK(wr == WAIT_OBJECT_0, "DBG-5 postinit resumed main deadlocked (wr=%lu)", (unsigned long)wr);
        if (wr != WAIT_OBJECT_0) TerminateProcess(pi2.hProcess, 99);
        CloseHandle(pi2.hThread);
        CloseHandle(pi2.hProcess);
    }
}

static void test_rh26(const WCHAR *self_exe)
{
    WCHAR tmp_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    for (int i = 0; i < 4; i++) {
        WCHAR src[MAX_PATH], dst[MAX_PATH], cmd[MAX_PATH + 64];
        swprintf(src, MAX_PATH, L"%lsrh26_%lu_%d_a.exe", tmp_dir, (unsigned long)GetCurrentProcessId(), i);
        swprintf(dst, MAX_PATH, L"%lsrh26_%lu_%d_b.exe", tmp_dir, (unsigned long)GetCurrentProcessId(), i);
        DeleteFileW(src);
        DeleteFileW(dst);
        CHECK(CopyFileW(self_exe, src, FALSE), "RH-26 CopyFileW err=%lu", GetLastError());
        swprintf(cmd, sizeof cmd / sizeof cmd[0], L"\"%ls\" rh26_child", src);
        STARTUPINFOW si = { sizeof si };
        PROCESS_INFORMATION pi = {};
        if (i == 0) SetEnvironmentVariableA("TT_TEST_LOAD_DELAY_MS", "60");
        if (i == 1) SetEnvironmentVariableA("TT_TEST_PRE_STAT_DELAY_MS", "60");
        BOOL ok = CreateProcessW(src, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        if (i == 0) SetEnvironmentVariableA("TT_TEST_LOAD_DELAY_MS", NULL);
        if (i == 1) SetEnvironmentVariableA("TT_TEST_PRE_STAT_DELAY_MS", NULL);
        CHECK(ok, "RH-26 CreateProcessW i=%d err=%lu", i, GetLastError());
        if (ok) {
            /* Rename immediately after CreateProcessW returns, before child loads its image */
            BOOL mv = MoveFileW(src, dst);
            CHECK(mv, "RH-26 MoveFileW i=%d err=%lu", i, GetLastError());
            CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "RH-26 wait i=%d", i);
            DWORD ec = 0;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 42, "RH-26 child i=%d exited %lu expected 42 (rename broke startup)", i, (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        DeleteFileW(src);
        DeleteFileW(dst);
    }
}

static void test_kl30(const WCHAR *self_exe)
{
    /* Put a BattlEye launcher inside a directory whose name ends in a dot (be_dot.):
     * plain Z:\...\be_dot.\be_launcher.exe does NOT round-trip through tt_win_to_unix! */
    WCHAR exe_dir[MAX_PATH];
    wcscpy(exe_dir, self_exe);
    WCHAR *sl = wcsrchr(exe_dir, L'\\');
    if (sl) *sl = 0;

    WCHAR be_src[MAX_PATH];
    swprintf(be_src, MAX_PATH, L"%ls\\anticheat_fix\\anticheat_belauncher.exe", exe_dir);
    if (GetFileAttributesW(be_src) == INVALID_FILE_ATTRIBUTES) {
        CHECK(0, "KL-30 missing fixture %ls", be_src);
        return;
    }

    WCHAR tmp_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    size_t tl = wcslen(tmp_dir);
    while (tl > 0 && tmp_dir[tl - 1] == L'\\') tmp_dir[--tl] = 0;

    WCHAR rt_dir[MAX_PATH], rt_sub1[MAX_PATH], rt_sub2[MAX_PATH], rt_sub3[MAX_PATH], rt_sub4[MAX_PATH], rt_dll64[MAX_PATH], rt_dll32[MAX_PATH];
    swprintf(rt_dir, MAX_PATH, L"%ls\\kl30_rt_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
    swprintf(rt_sub1, MAX_PATH, L"%ls\\v1", rt_dir);
    swprintf(rt_sub2, MAX_PATH, L"%ls\\v1\\lib64", rt_dir);
    swprintf(rt_sub3, MAX_PATH, L"%ls\\v1\\lib64\\wine", rt_dir);
    swprintf(rt_sub4, MAX_PATH, L"%ls\\v1\\lib", rt_dir);
    WCHAR rt_sub5[MAX_PATH];
    swprintf(rt_sub5, MAX_PATH, L"%ls\\v1\\lib\\wine", rt_dir);
    CreateDirectoryW(rt_dir, NULL);
    CreateDirectoryW(rt_sub1, NULL);
    CreateDirectoryW(rt_sub2, NULL);
    CreateDirectoryW(rt_sub3, NULL);
    CreateDirectoryW(rt_sub4, NULL);
    CreateDirectoryW(rt_sub5, NULL);
    swprintf(rt_dll64, MAX_PATH, L"%ls\\beclient_x64.dll", rt_sub3);
    swprintf(rt_dll32, MAX_PATH, L"%ls\\beclient.dll", rt_sub5);
    HANDLE h1 = CreateFileW(rt_dll64, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
    HANDLE h2 = CreateFileW(rt_dll32, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);

    WCHAR dot_dir[MAX_PATH], be_dir[MAX_PATH], bin_dir[MAX_PATH], ini_path[MAX_PATH], lnch_path[MAX_PATH], game_path[MAX_PATH];
    swprintf(dot_dir, MAX_PATH, L"\\\\?\\%ls\\kl30_dot_%lu.", tmp_dir, (unsigned long)GetCurrentProcessId());
    swprintf(be_dir, MAX_PATH, L"%ls\\BattlEye", dot_dir);
    swprintf(bin_dir, MAX_PATH, L"%ls\\bin", dot_dir);
    swprintf(ini_path, MAX_PATH, L"%ls\\BELauncher.ini", be_dir);
    swprintf(lnch_path, MAX_PATH, L"%ls\\kl30_be.exe", dot_dir);
    swprintf(game_path, MAX_PATH, L"%ls\\kl30_game.exe", bin_dir);

    CHECK(CreateDirectoryW(dot_dir, NULL), "KL-30 CreateDirectoryW dot_dir err=%lu", GetLastError());
    CHECK(CreateDirectoryW(be_dir, NULL), "KL-30 CreateDirectoryW BattlEye err=%lu", GetLastError());
    CHECK(CreateDirectoryW(bin_dir, NULL), "KL-30 CreateDirectoryW bin err=%lu", GetLastError());
    CHECK(CopyFileW(be_src, lnch_path, FALSE), "KL-30 copy launcher err=%lu", GetLastError());
    CHECK(CopyFileW(self_exe, game_path, FALSE), "KL-30 copy game err=%lu", GetLastError());

    const char *ini_txt = "32BitExe=BIN\\KL30_GAME.EXE\r\n64BitExe=BIN\\KL30_GAME.EXE\r\nBEArg=kl30_child\r\n";
    HANDLE hi = CreateFileW(ini_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hi != INVALID_HANDLE_VALUE, "KL-30 create ini err=%lu", GetLastError());
    if (hi != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(hi, ini_txt, (DWORD)strlen(ini_txt), &w, NULL);
        CloseHandle(hi);
    }

    SetEnvironmentVariableW(L"PROTON_BATTLEYE_RUNTIME", rt_dir);
    SetEnvironmentVariableA("TITANIA_BATTLEYE", "1");

    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = {};
    WCHAR cmd[MAX_PATH + 32];
    swprintf(cmd, sizeof cmd / sizeof cmd[0], L"\"%ls\"", lnch_path);
    CHECK(CreateProcessW(lnch_path, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
          "KL-30 CreateProcessW err=%lu", GetLastError());
    SetEnvironmentVariableA("PROTON_BATTLEYE_RUNTIME", NULL);
    SetEnvironmentVariableA("TITANIA_BATTLEYE", NULL);

    if (pi.hProcess) {
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "KL-30 wait");
        DWORD ec = 0;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 77, "KL-30 belauncher exit=%lu expected 77 (converted-path reopen failed)", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    DeleteFileW(ini_path);
    RemoveDirectoryW(be_dir);
    DeleteFileW(lnch_path);
    DeleteFileW(game_path);
    RemoveDirectoryW(bin_dir);
    RemoveDirectoryW(dot_dir);
    DeleteFileW(rt_dll64);
    DeleteFileW(rt_dll32);
    RemoveDirectoryW(rt_sub3);
    RemoveDirectoryW(rt_sub2);
    RemoveDirectoryW(rt_sub5);
    RemoveDirectoryW(rt_sub4);
    RemoveDirectoryW(rt_sub1);
    RemoveDirectoryW(rt_dir);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "child_wait")) return child_wait_event(argv[2]);
    if (argc >= 2 && !strcmp(argv[1], "snu4_child")) return child_snu4_check();
    if (argc >= 2 && !strcmp(argv[1], "dbg5_child")) { dbg5_log("MAIN"); return 0; }
    if (argc >= 2 && !strcmp(argv[1], "rh26_child")) return 42;
    if (argc >= 2 && !strcmp(argv[1], "kl30_child")) {
        char leaked[64];
        if (GetEnvironmentVariableA("TITANIA_ORIG_LAUNCHER_HOST", leaked, sizeof leaked) > 0) return 78;
        return 77;
    }

    WCHAR self_exe[MAX_PATH];
    GetModuleFileNameW(NULL, self_exe, MAX_PATH);

    const char *part = argc >= 2 ? argv[1] : "all";
    if (!strcmp(part, "prio") || !strcmp(part, "all")) {
        test_anti1_and_wm3b(self_exe);
        test_w32_1();
        test_snu4(self_exe);
        if (!strcmp(part, "prio")) {
            if (g_fails) { printf("SPAWN LIFE prio FAILED (%d)\n", g_fails); return 1; }
            printf("SPAWN LIFE prio OK\n");
            return 0;
        }
    }
    if (!strcmp(part, "spawn") || !strcmp(part, "all")) {
        test_dbg5(self_exe);
        test_rh26(self_exe);
        test_kl30(self_exe);
        if (!strcmp(part, "spawn")) {
            if (g_fails) { printf("SPAWN LIFE spawn FAILED (%d)\n", g_fails); return 1; }
            printf("SPAWN LIFE spawn OK\n");
            return 0;
        }
    }
    if (g_fails) { printf("SPAWN LIFE FAILED (%d)\n", g_fails); return 1; }
    printf("SPAWN LIFE OK\n");
    return 0;
}
