/*
 * Wave 1359 — Hunt-1 Win11 10.0.26100 Parity: PSAPI, NTDLL, UEFI, Volume,
 * Token, Times, Profile, WMI, TBS & i386 ABI dual-arch regression test.
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OA_;
typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;

typedef NTSTATUS (WINAPI *pNtQSI)(ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtQIP)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtQIT)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtQTok)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtQVol)(HANDLE, IOSB_ *, void *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtOpenFile)(HANDLE *, ACCESS_MASK, OA_ *, IOSB_ *, ULONG, ULONG);
typedef struct { BYTE *Buffer, *StaticBuffer; SIZE_T Size, StaticSize, ReservedForAllocatedSize; void *ReservedForIMalloc; } RTL_BUF_;
typedef struct { US_ String; RTL_BUF_ ByteBuffer; WCHAR MinimumStaticBufferForTerminalNul; } RTL_US_BUF_;
typedef NTSTATUS (WINAPI *pRtlNtToDos)(ULONG, RTL_US_BUF_ *, ULONG *, void *);

static BOOL set_priv(const char *name, BOOL enable)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return FALSE;
    TOKEN_PRIVILEGES tp = { 0 };
    if (!LookupPrivilegeValueA(NULL, name, &tp.Privileges[0].Luid)) { CloseHandle(tok); return FALSE; }
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
    AdjustTokenPrivileges(tok, FALSE, &tp, sizeof tp, NULL, NULL);
    DWORD e = GetLastError();
    CloseHandle(tok);
    return e == ERROR_SUCCESS;
}

/* ---- H1E-1, H1E-2, H1E-7, H1E-8: Remote PSAPI + ProcessHandleInfo + ExtendedBasicInfo + ProcessTimes ---- */
typedef struct { void *lpBaseOfDll; DWORD SizeOfImage; void *EntryPoint; } MODINFO_;
typedef struct {
    ULONG_PTR Size;
    LONG ExitStatus;
    void *PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
    ULONG Flags;
} PEBI_;

static void test_remote_psapi_and_process_info(const char *self_exe)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE nt  = GetModuleHandleA("ntdll.dll");
    BOOL  (WINAPI *pEpmEx)(HANDLE, HMODULE *, DWORD, DWORD *, DWORD) = (void *)GetProcAddress(k32, "K32EnumProcessModulesEx");
    BOOL  (WINAPI *pEpm)(HANDLE, HMODULE *, DWORD, DWORD *) = (void *)GetProcAddress(k32, "K32EnumProcessModules");
    DWORD (WINAPI *pGmbnW)(HANDLE, HMODULE, WCHAR *, DWORD) = (void *)GetProcAddress(k32, "K32GetModuleBaseNameW");
    DWORD (WINAPI *pGmbnA)(HANDLE, HMODULE, char *, DWORD) = (void *)GetProcAddress(k32, "K32GetModuleBaseNameA");
    DWORD (WINAPI *pGmfnW)(HANDLE, HMODULE, WCHAR *, DWORD) = (void *)GetProcAddress(k32, "K32GetModuleFileNameExW");
    DWORD (WINAPI *pGmfnA)(HANDLE, HMODULE, char *, DWORD) = (void *)GetProcAddress(k32, "K32GetModuleFileNameExA");
    BOOL  (WINAPI *pGmi)(HANDLE, HMODULE, MODINFO_ *, DWORD) = (void *)GetProcAddress(k32, "K32GetModuleInformation");
    pNtQIP pQip = (pNtQIP)GetProcAddress(nt, "NtQueryInformationProcess");
    CHECK(pEpmEx && pEpm && pGmbnW && pGmbnA && pGmfnW && pGmfnA && pGmi && pQip, "PSAPI/QIP exports missing");
    if (!pEpmEx || !pQip) return;

    /* Self LIST_MODULES_* rules */
    HMODULE smods[64]; DWORD sneed = 0xdead;
#ifdef _WIN64
    CHECK(pEpmEx(GetCurrentProcess(), smods, sizeof smods, &sneed, 1 /* LIST_MODULES_32BIT */) && sneed == 0,
          "x64 self LIST_MODULES_32BIT need=%lu", (unsigned long)sneed);
#endif
    CHECK(pEpmEx(GetCurrentProcess(), smods, sizeof smods, &sneed, 3 /* LIST_MODULES_ALL */) && sneed >= sizeof(HMODULE),
          "self LIST_MODULES_ALL need=%lu", (unsigned long)sneed);

    /* Self PROCESS_EXTENDED_BASIC_INFORMATION */
    PEBI_ pebi = { 0 }; ULONG rlen = 0;
    CHECK(sizeof(PEBI_) == (sizeof(void *) == 8 ? 64u : 32u), "PEBI_ size=%u", (unsigned)sizeof(PEBI_));
    CHECK(pQip(GetCurrentProcess(), 0, &pebi, sizeof pebi, &rlen) == 0 && rlen == sizeof pebi, "self PEBI query failed");
#ifdef _WIN64
    CHECK((pebi.Flags & 2u) == 0u, "x64 self IsWow64Process flag=%#lx", (unsigned long)pebi.Flags);
#else
    CHECK((pebi.Flags & 2u) == 2u, "i386 self IsWow64Process flag=%#lx", (unsigned long)pebi.Flags);
#endif
    CHECK((pebi.Flags & 4u) == 0u, "live self IsProcessDeleting flag=%#lx", (unsigned long)pebi.Flags);

    /* Spawn child waiting on named event */
    char ev_name[64];
    snprintf(ev_name, sizeof ev_name, "Local\\w1359_child_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hEv = CreateEventA(NULL, TRUE, FALSE, ev_name);
    CHECK(hEv != NULL, "CreateEvent failed");
    char up_name[80];
    snprintf(up_name, sizeof up_name, "%s_up", ev_name);
    HANDLE hUp = CreateEventA(NULL, TRUE, FALSE, up_name);   /* set when the child opens no more handles */
    CHECK(hUp != NULL, "CreateEvent failed");

    char cmd[MAX_PATH + 128];
    snprintf(cmd, sizeof cmd, "\"%s\" --child %s", self_exe, ev_name);
    STARTUPINFOA si = { 0 }; si.cb = sizeof si;
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess failed (%lu)", GetLastError());
    if (!pi.hProcess) { CloseHandle(hUp); CloseHandle(hEv); return; }

    /* Wait until child signals it's loaded (poll EnumProcessModules up to 3s) */
    HMODULE cmods[64] = { 0 }; DWORD cneed = 0;
    for (int i = 0; i < 60; i++) {
        cneed = 0;
        if (pEpm(pi.hProcess, cmods, sizeof cmods, &cneed) && cneed >= 2 * sizeof(HMODULE)) break;
        Sleep(50);
    }
    CHECK(cneed >= 2 * sizeof(HMODULE), "remote K32EnumProcessModules cneed=%lu err=%lu", (unsigned long)cneed, GetLastError());

#ifdef _WIN64
    DWORD cneed32 = 99;
    CHECK(pEpmEx(pi.hProcess, cmods, sizeof cmods, &cneed32, 1 /* LIST_MODULES_32BIT */) && cneed32 == 0,
          "remote x64 LIST_MODULES_32BIT need=%lu", (unsigned long)cneed32);
#endif

    if (cneed >= sizeof(HMODULE)) {
        WCHAR bnw[260] = { 0 }, fnw[512] = { 0 };
        char  bna[260] = { 0 }, fna[512] = { 0 };
        DWORD n1 = pGmbnW(pi.hProcess, cmods[0], bnw, 260);
        DWORD n2 = pGmbnA(pi.hProcess, cmods[0], bna, 260);
        DWORD n3 = pGmfnW(pi.hProcess, cmods[0], fnw, 512);
        DWORD n4 = pGmfnA(pi.hProcess, cmods[0], fna, 512);
        CHECK(n1 > 0 && wcsstr(bnw, L"wave_1359") != NULL, "remote BaseNameW='%ls'", bnw);
        CHECK(n2 > 0 && strstr(bna, "wave_1359") != NULL, "remote BaseNameA='%s'", bna);
        CHECK(n3 > 0 && wcsstr(fnw, L"wave_1359") != NULL, "remote FileNameExW='%ls'", fnw);
        CHECK(n4 > 0 && strstr(fna, "wave_1359") != NULL, "remote FileNameExA='%s'", fna);

        MODINFO_ mi = { 0 };
        CHECK(pGmi(pi.hProcess, cmods[0], &mi, sizeof mi), "remote GetModuleInformation failed (%lu)", GetLastError());
        CHECK(mi.lpBaseOfDll == (void *)cmods[0] && mi.SizeOfImage >= 0x1000u && mi.EntryPoint != NULL,
              "remote MODINFO base=%p size=%#lx ep=%p", mi.lpBaseOfDll, (unsigned long)mi.SizeOfImage, mi.EntryPoint);

        /* Bad module handle in remote process -> ERROR_INVALID_HANDLE */
        SetLastError(0);
        CHECK(!pGmi(pi.hProcess, (HMODULE)(ULONG_PTR)0x12340000u, &mi, sizeof mi) && GetLastError() == ERROR_INVALID_HANDLE,
              "remote bad mod err=%lu", GetLastError());
    }

    /* H1E-2: ProcessHandleInformation=51 on remote process. Recorded on 26100 (sweep238, q1440.process.class_51.ALL_ACCESS.running):
     * all handles of GetProcessHandleCount, exact ReturnLength; 16 bytes C0000004 with the exact length on x64, another on x86 */
    {
        CHECK(WaitForSingleObject(hUp, 5000) == WAIT_OBJECT_0, "the child is up");
        static ULONG_PTR hbuf[8192];
        const ULONG row = sizeof(void *) == 8 ? 40u : 28u;
        DWORD open = 0;
        CHECK(GetProcessHandleCount(pi.hProcess, &open) && open > 0, "GetProcessHandleCount(child)=%lu", (unsigned long)open);
        const ULONG full = (ULONG)(2 * sizeof(ULONG_PTR)) + open * row;
        memset(hbuf, 0xAA, sizeof hbuf);
        ULONG hrl = 0xdead;
        NTSTATUS st = pQip(pi.hProcess, 51, hbuf, sizeof hbuf, &hrl);
        CHECK(st == 0 && hrl == full, "remote cls=51 st=%#lx rl=%lu want=%lu", (unsigned long)st, (unsigned long)hrl, (unsigned long)full);
        CHECK(hbuf[0] == open && hbuf[1] == 0, "remote cls=51 header %lu, %lu want=%lu, 0", (unsigned long)hbuf[0], (unsigned long)hbuf[1], (unsigned long)open);
        for (DWORD i = 0; !st && i < open && i < hbuf[0]; i++) {
            const ULONG_PTR hv = *(ULONG_PTR *)((BYTE *)&hbuf[2] + i * row);
            CHECK(hv != 0 && !(hv & 3), "remote cls=51 row %lu handle=%#lx", (unsigned long)i, (unsigned long)hv);
        }
        hrl = 0xdead;
        st = pQip(pi.hProcess, 51, hbuf, 16, &hrl);
#ifdef _WIN64
        CHECK(st == (NTSTATUS)0xC0000004u && hrl == full, "remote cls=51 16 bytes st=%#lx rl=%lu", (unsigned long)st, (unsigned long)hrl);
        CHECK(pQip(pi.hProcess, 51, hbuf, 8, &hrl) == (NTSTATUS)0xC0000004u && hrl == 16u, "remote cls=51 short len");
        CHECK(pQip(pi.hProcess, 51, (void *)(ULONG_PTR)0x1000u, 16, &hrl) == (NTSTATUS)0xC0000005u, "remote cls=51 bad buf");
#else
        CHECK(st == (NTSTATUS)0xC0000004u && hrl && hrl != 0xdead && hrl != 16u && hrl != full, "i386 remote cls=51 16 bytes st=%#lx rl=%lu", (unsigned long)st, (unsigned long)hrl);
#endif
    }

    /* Release child and wait for exit */
    SetEvent(hEv);
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "child wait timeout");

    /* H1E-8: Exited child PROCESS_EXTENDED_BASIC_INFORMATION has IsProcessDeleting (bit 2 = 4) */
    memset(&pebi, 0, sizeof pebi);
    CHECK(pQip(pi.hProcess, 0, &pebi, sizeof pebi, &rlen) == 0, "exited child PEBI failed");
    CHECK((pebi.Flags & 4u) == 4u, "exited child IsProcessDeleting missing: flags=%#lx exit=%#lx",
          (unsigned long)pebi.Flags, (unsigned long)pebi.ExitStatus);

    /* H1E-7: Exited child GetProcessTimes + NtQueryInformationProcess(4) persist create & exit times */
    FILETIME ftc = { 0 }, fte = { 0 }, ftk = { 0 }, ftu = { 0 };
    CHECK(GetProcessTimes(pi.hProcess, &ftc, &fte, &ftk, &ftu), "GetProcessTimes(exited) failed");
    uint64_t c64 = ((uint64_t)ftc.dwHighDateTime << 32) | ftc.dwLowDateTime;
    uint64_t e64 = ((uint64_t)fte.dwHighDateTime << 32) | fte.dwLowDateTime;
    CHECK(c64 > 0 && e64 >= c64, "GetProcessTimes(exited) c=%llu e=%llu", (unsigned long long)c64, (unsigned long long)e64);

    uint64_t nt_pt[4] = { 0 };
    CHECK(pQip(pi.hProcess, 4, nt_pt, sizeof nt_pt, &rlen) == 0, "NtQIP(ProcessTimes) failed");
    CHECK(nt_pt[0] == c64 && nt_pt[1] == e64, "NtQIP(4) mismatch: (%llu,%llu) vs (%llu,%llu)",
          (unsigned long long)nt_pt[0], (unsigned long long)nt_pt[1], (unsigned long long)c64, (unsigned long long)e64);

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(hUp);
    CloseHandle(hEv);
}

/* ---- H1E-3 & H1E-4: DeviceDrivers + Win11 24H2 KASLR SeDebugPrivilege ---- */
static void test_drivers_and_kaslr(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE nt  = GetModuleHandleA("ntdll.dll");
    BOOL  (WINAPI *pEdd)(void **, DWORD, DWORD *) = (void *)GetProcAddress(k32, "K32EnumDeviceDrivers");
    DWORD (WINAPI *pDdbA)(void *, char *, DWORD) = (void *)GetProcAddress(k32, "K32GetDeviceDriverBaseNameA");
    DWORD (WINAPI *pDdbW)(void *, WCHAR *, DWORD) = (void *)GetProcAddress(k32, "K32GetDeviceDriverBaseNameW");
    DWORD (WINAPI *pDdfA)(void *, char *, DWORD) = (void *)GetProcAddress(k32, "K32GetDeviceDriverFileNameA");
    DWORD (WINAPI *pDdfW)(void *, WCHAR *, DWORD) = (void *)GetProcAddress(k32, "K32GetDeviceDriverFileNameW");
    pNtQSI pQsi = (pNtQSI)GetProcAddress(nt, "NtQuerySystemInformation");
    CHECK(pEdd && pDdbA && pDdbW && pDdfA && pDdfW && pQsi, "driver APIs missing");
    if (!pEdd || !pQsi) return;

    /* Without SeDebugPrivilege: bases are NULL */
    set_priv("SeDebugPrivilege", FALSE);
    void *bases[64] = { (void *)1 };
    DWORD need = 0;
    CHECK(pEdd(bases, sizeof bases, &need) && need >= sizeof(void *), "K32EnumDeviceDrivers need=%lu", (unsigned long)need);
    CHECK(bases[0] == NULL, "bases[0]=%p should be NULL without SeDebugPrivilege", bases[0]);
    char bn[128] = "x";
    CHECK(pDdbA(NULL, bn, sizeof bn) == 0 && bn[0] == 0, "GetDeviceDriverBaseNameA(NULL) should fail");

    /* With SeDebugPrivilege: kernel bases exposed and driver names resolve */
    if (set_priv("SeDebugPrivilege", TRUE)) {
        memset(bases, 0, sizeof bases);
        CHECK(pEdd(bases, sizeof bases, &need) && need >= sizeof(void *), "EnumDeviceDrivers(SeDebug)");
        CHECK(bases[0] != NULL, "bases[0] still NULL with SeDebugPrivilege");
        char fn[260] = { 0 }; WCHAR bnw[128] = { 0 }, fnw[260] = { 0 };
        DWORD r1 = pDdbA(bases[0], bn, sizeof bn);
        DWORD r2 = pDdbW(bases[0], bnw, 128);
        DWORD r3 = pDdfA(bases[0], fn, sizeof fn);
        DWORD r4 = pDdfW(bases[0], fnw, 260);
        CHECK(r1 > 0 && _stricmp(bn, "ntoskrnl.exe") == 0, "DriverBaseNameA='%s'", bn);
        CHECK(r2 > 0 && _wcsicmp(bnw, L"ntoskrnl.exe") == 0, "DriverBaseNameW='%ls'", bnw);
        CHECK(r3 > 0 && strstr(fn, "ntoskrnl.exe") != NULL, "DriverFileNameA='%s'", fn);
        CHECK(r4 > 0 && wcsstr(fnw, L"ntoskrnl.exe") != NULL, "DriverFileNameW='%ls'", fnw);
        set_priv("SeDebugPrivilege", FALSE);
    }
}

/* ---- H1E-13 & H1E-7: ThreadAmILastThread + ThreadTimes ---- */
static DWORD WINAPI dummy_worker(void *param)
{
    HANDLE ev = (HANDLE)param;
    WaitForSingleObject(ev, 5000);
    return 7;
}

static void test_thread_last_and_times(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtQIT pQit = (pNtQIT)GetProcAddress(nt, "NtQueryInformationThread");
    CHECK(pQit != NULL, "NtQueryInformationThread missing");
    if (!pQit) return;

    ULONG last = 99, rl = 0;
    CHECK(pQit(GetCurrentThread(), 12, &last, sizeof last, &rl) == 0 && rl == 4u && last == 1u,
          "single-thread ThreadAmILastThread=%lu", (unsigned long)last);

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, dummy_worker, ev, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    if (th) {
        Sleep(20);
        last = 99;
        CHECK(pQit(GetCurrentThread(), 12, &last, sizeof last, &rl) == 0 && last == 0u,
              "2-thread ThreadAmILastThread=%lu", (unsigned long)last);
        SetEvent(ev);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "worker thread join timeout");
        Sleep(20);
        last = 99;
        CHECK(pQit(GetCurrentThread(), 12, &last, sizeof last, &rl) == 0 && last == 1u,
              "post-join ThreadAmILastThread=%lu", (unsigned long)last);

        FILETIME c1 = { 0 }, e1 = { 0 }, k1 = { 0 }, u1 = { 0 };
        FILETIME c2 = { 0 }, e2 = { 0 }, k2 = { 0 }, u2 = { 0 };
        CHECK(GetThreadTimes(th, &c1, &e1, &k1, &u1), "GetThreadTimes(finished) #1");
        Sleep(15);
        CHECK(GetThreadTimes(th, &c2, &e2, &k2, &u2), "GetThreadTimes(finished) #2");
        uint64_t tc1 = ((uint64_t)c1.dwHighDateTime << 32) | c1.dwLowDateTime;
        uint64_t te1 = ((uint64_t)e1.dwHighDateTime << 32) | e1.dwLowDateTime;
        uint64_t tc2 = ((uint64_t)c2.dwHighDateTime << 32) | c2.dwLowDateTime;
        uint64_t te2 = ((uint64_t)e2.dwHighDateTime << 32) | e2.dwLowDateTime;
        CHECK(tc1 > 0 && te1 >= tc1 && tc1 == tc2 && te1 == te2,
              "finished thread times unstable: (%llu,%llu) vs (%llu,%llu)",
              (unsigned long long)tc1, (unsigned long long)te1, (unsigned long long)tc2, (unsigned long long)te2);

        uint64_t kut[4] = { 0 };
        CHECK(pQit(th, 1, kut, sizeof kut, &rl) == 0 && kut[0] == tc1 && kut[1] == te1,
              "NtQIT(ThreadTimes) mismatch");
        CloseHandle(th);
    }
    CloseHandle(ev);

    /* the times come from GetSystemTimePreciseAsFileTime's clock, so they can lie after GetSystemTimeAsFileTime:
     * Windows Server 2025 10.0.26100.34034, sweep119_win26100_{x64,x86}.tsv 269-274 (q1440.times.*) */
    for (int i = 0; i < 5; i++) {
        th = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)(void *)Sleep, (void *)20, 0, NULL);
        CHECK(th && WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "sleeper thread");
        if (!th) break;
        FILETIME c, e, k, u, now;
        GetSystemTimePreciseAsFileTime(&now);   /* before the first query: it does not make the time */
        CHECK(GetThreadTimes(th, &c, &e, &k, &u), "GetThreadTimes(sleeper)");
        CHECK(CompareFileTime(&e, &now) <= 0, "exit time %lu:%lu after the system time %lu:%lu",
              e.dwHighDateTime, e.dwLowDateTime, now.dwHighDateTime, now.dwLowDateTime);
        CloseHandle(th);
    }
    /* the same when it ended at once; the next thread, often in the same memory, has times of its own */
    int ahead = 0;
    for (int i = 0; i < 40; i++) {
        BOOL sleeps = i & 1;
        th = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)(void *)(sleeps ? (void *)Sleep : (void *)GetCurrentThreadId), (void *)(ULONG_PTR)(sleeps ? 20 : 0), 0, NULL);
        CHECK(th && WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "short thread");
        if (!th) break;
        FILETIME c, e, k, u, now, tick;
        GetSystemTimePreciseAsFileTime(&now);   /* before the first query, as above */
        CHECK(GetThreadTimes(th, &c, &e, &k, &u), "GetThreadTimes(short)");
        GetSystemTimeAsFileTime(&tick);
        ahead += CompareFileTime(&e, &tick) > 0;
        CHECK(CompareFileTime(&c, &now) <= 0 && CompareFileTime(&e, &now) <= 0 && CompareFileTime(&e, &c) >= 0,
              "round %d: created %lu, ended %lu, the precise system time is %lu", i, c.dwLowDateTime, e.dwLowDateTime, now.dwLowDateTime);
        if (sleeps) {
            ULARGE_INTEGER c64 = { .LowPart = c.dwLowDateTime, .HighPart = c.dwHighDateTime }, e64 = { .LowPart = e.dwLowDateTime, .HighPart = e.dwHighDateTime };
            CHECK(e64.QuadPart - c64.QuadPart >= 150000, "round %d: a thread that slept 20 ms ended %llu00 ns after its creation", i, e64.QuadPart - c64.QuadPart);
        }
        CloseHandle(th);
    }
    CHECK(ahead > 0, "no thread ended after the last tick: its time is the tick's");   /* (Windows: 395 of 400) */
    for (int i = 0; i < 5; i++) {   /* a process */
        char exe[MAX_PATH], cmd[MAX_PATH + 32];
        STARTUPINFOA si = { sizeof si };
        PROCESS_INFORMATION pi;
        GetModuleFileNameA(NULL, exe, sizeof exe);
        snprintf(cmd, sizeof cmd, "\"%s\" --child none", exe);
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcess (%lu)", GetLastError());
        if (!ok) break;
        FILETIME c, e, k, u, now;
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "wait");
        GetSystemTimePreciseAsFileTime(&now);
        CHECK(GetProcessTimes(pi.hProcess, &c, &e, &k, &u), "GetProcessTimes(ended)");
        CHECK(CompareFileTime(&e, &now) <= 0, "process exit time %lu:%lu after the system time %lu:%lu",
              e.dwHighDateTime, e.dwLowDateTime, now.dwHighDateTime, now.dwLowDateTime);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
}

/* ---- H1E-15 & H1E-9 & H1C-1: TimeAdjustment, ProcessorFeatures, UEFI ---- */
static void test_sysinfo_features_uefi(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pNtQSI pQsi = (pNtQSI)GetProcAddress(nt, "NtQuerySystemInformation");

    /* H1E-15: SystemTimeAdjustmentInformation=28 matches GetSystemTimeAdjustment */
    DWORD g_adj = 0, g_inc = 0; BOOL g_dis = FALSE;
    CHECK(GetSystemTimeAdjustment(&g_adj, &g_inc, &g_dis), "GetSystemTimeAdjustment failed");
    ULONG sta[3] = { 0 }; ULONG rl = 0;
    CHECK(pQsi(28, sta, sizeof sta, &rl) == 0 && rl == 12u, "NtQSI(28) failed");
    CHECK(sta[0] == g_adj && sta[1] == g_inc && sta[2] == (g_dis ? 1u : 0u),
          "NtQSI(28)=(%lu,%lu,%lu) vs GetSystemTimeAdjustment=(%lu,%lu,%d)",
          (unsigned long)sta[0], (unsigned long)sta[1], (unsigned long)sta[2],
          (unsigned long)g_adj, (unsigned long)g_inc, (int)g_dis);

    /* H1E-9: Win11 24H2 processor feature bits 20, 21, 60 (BMI2), 61 (MOVDIR64B) */
    unsigned a7 = 0, b7 = 0, c7 = 0, d7 = 0;
    unsigned maxleaf = 0;
    __asm__ volatile("cpuid" : "=a"(maxleaf) : "a"(0) : "ebx", "ecx", "edx");
    if (maxleaf >= 7) {
        __asm__ volatile("cpuid" : "=a"(a7), "=b"(b7), "=c"(c7), "=d"(d7) : "a"(7), "c"(0));
        BOOL expect_bmi2 = ((b7 >> 8) & 1u) != 0;
        BOOL expect_movdir = ((c7 >> 28) & 1u) != 0;
        CHECK(IsProcessorFeaturePresent(60) == expect_bmi2, "PF_BMI2(60) mismatch");
        CHECK(IsProcessorFeaturePresent(61) == expect_movdir, "PF_MOVDIR64B(61) mismatch");
    }
    (void)IsProcessorFeaturePresent(20);
    (void)IsProcessorFeaturePresent(21);

    /* H1C-1: GetFirmwareType agrees with NtQuerySystemInformation(90) + UEFI probes */
    BOOL (WINAPI *pGft)(DWORD *) = (void *)GetProcAddress(k32, "GetFirmwareType");
    DWORD (WINAPI *pGfevW)(LPCWSTR, LPCWSTR, void *, DWORD) = (void *)GetProcAddress(k32, "GetFirmwareEnvironmentVariableW");
    BOOL  (WINAPI *pSfevW)(LPCWSTR, LPCWSTR, void *, DWORD) = (void *)GetProcAddress(k32, "SetFirmwareEnvironmentVariableW");
    DWORD ft = 0;
    CHECK(pGft && pGft(&ft) && (ft == 1 || ft == 2), "GetFirmwareType=%lu", (unsigned long)ft);
    BYTE boot_env[32] = { 0 };
    CHECK(pQsi(90, boot_env, sizeof boot_env, &rl) == 0, "NtQSI(90) failed");
    DWORD nt_ft = 0; memcpy(&nt_ft, boot_env + 16, 4);
    CHECK(nt_ft == ft, "GetFirmwareType=%lu vs NtQSI(90)=%lu", (unsigned long)ft, (unsigned long)nt_ft);

    if (ft == 2 && set_priv("SeSystemEnvironmentPrivilege", TRUE)) {
        BYTE tmp[16];
        SetLastError(0);
        CHECK(pGfevW((LPCWSTR)(ULONG_PTR)0x1000u, L"{8be4df61-93ca-11d2-aa0d-00e098032b8c}", tmp, sizeof tmp) == 0 &&
              GetLastError() == ERROR_NOACCESS, "fw_get bad name err=%lu", GetLastError());
        SetLastError(0);
        CHECK(pGfevW(L"SecureBoot", L"{ZZZZZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZZZZZZZZZ}", tmp, sizeof tmp) == 0 &&
              GetLastError() == ERROR_INVALID_PARAMETER, "fw_get non-hex guid err=%lu", GetLastError());
        SetLastError(0);
        CHECK(!pSfevW(L"TestVar", L"{ZZZZZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZZZZZZZZZ}", tmp, 4) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "fw_set non-hex guid err=%lu", GetLastError());
        SetLastError(0);
        CHECK(pGfevW(L"../passwd", L"{8be4df61-93ca-11d2-aa0d-00e098032b8c}", tmp, sizeof tmp) == 0 &&
              GetLastError() == ERROR_ENVVAR_NOT_FOUND, "fw_get traversal err=%lu", GetLastError());
        set_priv("SeSystemEnvironmentPrivilege", FALSE);
    }
}

/* ---- H1C-2: nt_volume_letter unification ---- */
static void test_nt_volume_letter(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pRtlNtToDos pNtToDos = (pRtlNtToDos)GetProcAddress(nt, "RtlNtPathNameToDosPathName");
    pNtOpenFile pOpen = (pNtOpenFile)GetProcAddress(nt, "NtOpenFile");
    CHECK(pNtToDos && pOpen, "ntdll path exports missing");

    /* Valid HarddiskVolume1 -> C:, HarddiskVolume2 -> Z:, Invalid 01, 5, 28 rejected */
    struct { const WCHAR *in; int expect_converted; WCHAR expect_drive; } cases[] = {
        { L"\\Device\\HarddiskVolume1\\Windows",  1, L'C' },
        { L"\\Device\\HarddiskVolume2\\tmp",      1, L'Z' },
        { L"\\Device\\HarddiskVolume01\\Windows", 0, 0    },
        { L"\\Device\\HarddiskVolume5\\Windows",  0, 0    },
        { L"\\Device\\HarddiskVolume28\\Windows", 0, 0    },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        WCHAR buf[128];
        wcscpy(buf, cases[i].in);
        RTL_US_BUF_ pb = { 0 };
        pb.String.Length = (USHORT)(wcslen(buf) * 2);
        pb.String.MaximumLength = sizeof buf;
        pb.String.Buffer = buf;
        pb.ByteBuffer.Buffer = (BYTE *)buf;
        pb.ByteBuffer.StaticBuffer = (BYTE *)buf;
        pb.ByteBuffer.Size = sizeof buf;
        pb.ByteBuffer.StaticSize = sizeof buf;
        ULONG disp = 0;
        NTSTATUS st = pNtToDos(0, &pb, &disp, NULL);
        CHECK(st == 0, "RtlNtPathNameToDosPathName[%u] st=%#lx", (unsigned)i, (unsigned long)st);
        if (cases[i].expect_converted) {
            CHECK(disp == 3 && buf[0] == cases[i].expect_drive && buf[1] == L':',
                  "case[%u] got '%ls' disp=%lu", (unsigned)i, buf, (unsigned long)disp);
        } else {
            CHECK(disp == 4 && wcsncmp(buf, L"\\Device\\HarddiskVolume", 22) == 0,
                  "invalid vol case[%u] unexpectedly converted to '%ls' disp=%lu", (unsigned)i, buf, (unsigned long)disp);
        }
    }

    /* NtOpenFile rejects HarddiskVolume5 and HarddiskVolume01 */
    const WCHAR *bad_vols[] = { L"\\Device\\HarddiskVolume5\\windows", L"\\Device\\HarddiskVolume01\\windows", L"\\Device\\HarddiskVolume28\\windows" };
    for (size_t i = 0; i < 3; i++) {
        US_ us = { (USHORT)(wcslen(bad_vols[i]) * 2), (USHORT)((wcslen(bad_vols[i]) + 1) * 2), (PWSTR)bad_vols[i] };
        OA_ oa = { sizeof(OA_), NULL, &us, 0x40, NULL, NULL };
        IOSB_ iosb = { { 0 }, 0 };
        HANDLE fh = NULL;
        NTSTATUS st = pOpen(&fh, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &iosb, FILE_SHARE_READ | FILE_SHARE_WRITE, 0x20);
        CHECK(st == (NTSTATUS)0xC000003Au && !fh, "NtOpenFile(%ls) st=%#lx", bad_vols[i], (unsigned long)st);
        if (fh) CloseHandle(fh);
    }

    /* fltlib: non-ASCII tail after \Device\HarddiskVolume1 + invalid HarddiskVolume5 */
    HMODULE flt = LoadLibraryA("fltlib.dll");
    if (flt) {
        HRESULT (WINAPI *pDos)(LPCWSTR, LPWSTR, DWORD) = (void *)GetProcAddress(flt, "FilterGetDosName");
        if (pDos) {
            WCHAR out[128] = { 0 };
            HRESULT hr = pDos(L"\\Device\\HarddiskVolume1\\caf\x00e9", out, 128);
            CHECK(hr == S_OK && wcsncmp(out, L"C:\\caf\x00e9", 7) == 0, "FilterGetDosName non-ASCII hr=%#lx out='%ls'", (unsigned long)hr, out);
            CHECK(FAILED(pDos(L"\\Device\\HarddiskVolume5\\foo", out, 128)), "FilterGetDosName(Vol5) should fail");
        }
        FreeLibrary(flt);
    }
}

/* ---- H1E-5: TokenGroupsAndPrivileges(13) & TokenAccessInformation(22) ---- */
typedef struct {
    DWORD SidCount, SidLength; SID_AND_ATTRIBUTES *Sids;
    DWORD RestrictedSidCount, RestrictedSidLength; SID_AND_ATTRIBUTES *RestrictedSids;
    DWORD PrivilegeCount, PrivilegeLength; LUID_AND_ATTRIBUTES *Privileges;
    LUID AuthenticationId;
} TGP_;
typedef struct { DWORD SidCount; SID_AND_ATTRIBUTES *SidAttr; ULONG_PTR Hash[32]; } SID_HASH_;
typedef struct {
    SID_HASH_ *SidHash, *RestrictedSidHash;
    void *Privileges;
    LUID AuthenticationId;
    DWORD TokenType, ImpersonationLevel, MandatoryPolicy, Flags, AppContainerNumber;
    void *PackageSid;
    SID_HASH_ *CapabilitiesHash;
    void *TrustLevelSid, *SecurityAttributes;
} TAI_;

static void test_token_classes(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtQTok pQTok = (pNtQTok)GetProcAddress(nt, "NtQueryInformationToken");
    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &tok), "OpenProcessToken failed");
    if (!tok || !pQTok) return;

    BYTE ubuf[256] = { 0 }, gbuf[4096] = { 0 }, gpbuf[8192] = { 0 }, aibuf[8192] = { 0 };
    DWORD ul = 0, gl = 0, gpl = 0, ail = 0;
    CHECK(GetTokenInformation(tok, TokenUser, ubuf, sizeof ubuf, &ul), "TokenUser");
    CHECK(GetTokenInformation(tok, TokenGroups, gbuf, sizeof gbuf, &gl), "TokenGroups");
    PSID user_sid = ((TOKEN_USER *)ubuf)->User.Sid;
    DWORD ng = ((TOKEN_GROUPS *)gbuf)->GroupCount;

    /* Both GetTokenInformation and NtQueryInformationToken for cls=13 & cls=22 */
    for (int via_nt = 0; via_nt < 2; via_nt++) {
        memset(gpbuf, 0, sizeof gpbuf);
        memset(aibuf, 0, sizeof aibuf);
        if (via_nt == 0) {
            CHECK(GetTokenInformation(tok, 13, gpbuf, sizeof gpbuf, &gpl), "GTI(13)");
            CHECK(GetTokenInformation(tok, 22, aibuf, sizeof aibuf, &ail), "GTI(22)");
        } else {
            ULONG nrl = 0;
            CHECK(pQTok(tok, 13, gpbuf, sizeof gpbuf, &nrl) == 0, "NtQITok(13)");
            CHECK(pQTok(tok, 22, aibuf, sizeof aibuf, &nrl) == 0, "NtQITok(22)");
        }
        TGP_ *gp = (TGP_ *)gpbuf;
        CHECK(gp->SidCount == 1u + ng, "cls=13(%d) SidCount=%lu want %lu", via_nt, (unsigned long)gp->SidCount, (unsigned long)(1u + ng));
        CHECK(gp->Sids && EqualSid(gp->Sids[0].Sid, user_sid) && gp->Sids[0].Attributes == 0,
              "cls=13(%d) Sids[0] not User SID with attr=0", via_nt);

        TAI_ *ai = (TAI_ *)aibuf;
        CHECK(ai->SidHash && ai->SidHash->SidCount == 1u + ng && ai->SidHash->SidAttr,
              "cls=22(%d) SidHash count=%lu", via_nt, ai->SidHash ? (unsigned long)ai->SidHash->SidCount : 0ul);
        if (ai->SidHash && ai->SidHash->SidAttr) {
            CHECK(EqualSid(ai->SidHash->SidAttr[0].Sid, user_sid), "cls=22(%d) SidHash[0] != user_sid", via_nt);
            ULONG_PTR hash_or = 0;
            for (int i = 0; i < 32; i++) hash_or |= ai->SidHash->Hash[i];
            CHECK(hash_or != 0, "cls=22(%d) SidHash->Hash all zero", via_nt);
        }
    }

    /* Impersonation token preserves ImpersonationLevel through NtQueryInformationToken(22) */
    HANDLE imp = NULL;
    if (DuplicateToken(tok, SecurityIdentification, &imp)) {
        ULONG nrl = 0;
        memset(aibuf, 0, sizeof aibuf);
        CHECK(pQTok(imp, 22, aibuf, sizeof aibuf, &nrl) == 0, "NtQITok(22, imp)");
        TAI_ *ai = (TAI_ *)aibuf;
        CHECK(ai->TokenType == TokenImpersonation && ai->ImpersonationLevel == SecurityIdentification,
              "imp cls=22 type=%lu level=%lu", (unsigned long)ai->TokenType, (unsigned long)ai->ImpersonationLevel);
        CloseHandle(imp);
    }
    CloseHandle(tok);
}

/* ---- H1E-6 & H1D-4: Volume info + custom label + profile.cpp hardening ---- */
static void test_volume_and_profile(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtQVol pQVol = (pNtQVol)GetProcAddress(nt, "NtQueryVolumeInformationFile");

    /* Small fs buffer returns ERROR_BAD_LENGTH (24) without touching outputs */
    WCHAR fsw[4] = L"ABC"; char fsa[4] = "ABC";
    DWORD ser = 0x11223344u, maxc = 0x55667788u, flg = 0x99AABBCCu;
    SetLastError(0);
    CHECK(!GetVolumeInformationW(L"C:\\", NULL, 0, &ser, &maxc, &flg, fsw, 4) && GetLastError() == ERROR_BAD_LENGTH,
          "GetVolumeInformationW small fs err=%lu", GetLastError());
    CHECK(ser == 0x11223344u && maxc == 0x55667788u && flg == 0x99AABBCCu, "GetVolumeInformationW clobbered outputs on fail");

    SetLastError(0);
    CHECK(!GetVolumeInformationA("C:\\", NULL, 0, &ser, &maxc, &flg, fsa, 4) && GetLastError() == ERROR_BAD_LENGTH,
          "GetVolumeInformationA small fs err=%lu", GetLastError());
    CHECK(ser == 0x11223344u && maxc == 0x55667788u && flg == 0x99AABBCCu, "GetVolumeInformationA clobbered outputs on fail");

    /* Set custom volume label and verify GetVolumeInformationW/A, ByHandleW, FileFsVolumeInformation */
    if (SetVolumeLabelW(L"C:\\", L"TITANIA1359")) {
        WCHAR nw[32] = { 0 }; char na[32] = { 0 };
        SetLastError(0);
        CHECK(!GetVolumeInformationW(L"C:\\", nw, 5, NULL, NULL, NULL, NULL, 0) && GetLastError() == ERROR_BAD_LENGTH,
              "GetVolumeInformationW small label err=%lu", GetLastError());
        SetLastError(0);
        CHECK(!GetVolumeInformationA("C:\\", na, 5, NULL, NULL, NULL, NULL, 0) && GetLastError() == ERROR_BAD_LENGTH,
              "GetVolumeInformationA small label err=%lu", GetLastError());
        CHECK(GetVolumeInformationW(L"C:\\", nw, 32, NULL, NULL, NULL, NULL, 0) && wcscmp(nw, L"TITANIA1359") == 0,
              "GetVolumeInformationW label='%ls'", nw);
        CHECK(GetVolumeInformationA("C:\\", na, 32, NULL, NULL, NULL, NULL, 0) && strcmp(na, "TITANIA1359") == 0,
              "GetVolumeInformationA label='%s'", na);

        WCHAR tmpdir[MAX_PATH], tmpf[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        GetTempFileNameW(tmpdir, L"v13", 0, tmpf);
        HANDLE hf = CreateFileW(tmpf, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            memset(nw, 0, sizeof nw);
            CHECK(GetVolumeInformationByHandleW(hf, nw, 32, NULL, NULL, NULL, NULL, 0) && wcscmp(nw, L"TITANIA1359") == 0,
                  "GetVolumeInformationByHandleW label='%ls'", nw);
            if (pQVol) {
                BYTE vbuf[128] = { 0 }; IOSB_ iosb = { { 0 }, 0 };
                CHECK(pQVol(hf, &iosb, vbuf, sizeof vbuf, 1 /* FileFsVolumeInformation */) == 0, "NtQVol(1)");
                ULONG lbl_bytes = 0; memcpy(&lbl_bytes, vbuf + 12, 4);
                CHECK(lbl_bytes == 11u * 2u && memcmp(vbuf + 18, L"TITANIA1359", 22) == 0,
                      "FileFsVolumeInformation label bytes=%lu", (unsigned long)lbl_bytes);
            }
            CloseHandle(hf);
        }
        DeleteFileW(tmpf);
        SetVolumeLabelW(L"C:\\", L"");
    }

    /* H1D-4: profile.cpp 32-bit overflow, put_a size<2 underflow, bad guest pointer probes */
    char ini_path[MAX_PATH];
    GetTempPathA(MAX_PATH, ini_path);
    strcat(ini_path, "w1359_prof.ini");
    WritePrivateProfileStringA("SecA", "Key1", "Val1", ini_path);

    BYTE sbuf[16] = { 0 };
    SetLastError(0);
    CHECK(!GetPrivateProfileStructW(L"SecA", L"Key1", sbuf, 0x40000000u, L"C:\\windows\\win.ini") &&
          GetLastError() == ERROR_BAD_LENGTH, "GetPrivateProfileStructW overflow err=%lu", GetLastError());

    char one[2] = { 'X', 'Y' };
    DWORD r_small = GetPrivateProfileStringA(NULL, NULL, "", one, 1, ini_path);
    CHECK(r_small == 0u, "put_a(list, size=1) underflowed to %lu", (unsigned long)r_small);

    SetLastError(0);
    CHECK(!GetPrivateProfileStructW((LPCWSTR)(ULONG_PTR)0x1000u, L"K", sbuf, 4, L"win.ini") &&
          GetLastError() == ERROR_NOACCESS, "GetPrivateProfileStructW bad ptr err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!VerifyVersionInfoA((LPOSVERSIONINFOEXA)(ULONG_PTR)0x1000u, VER_MAJORVERSION, 0) &&
          GetLastError() == ERROR_NOACCESS, "VerifyVersionInfoA bad ptr err=%lu", GetLastError());
    DeleteFileA(ini_path);
}

/* ---- H1D-9: i386 __stdcall signatures (all 8 exports) ---- */
static void test_stdcall_abi(void)
{
    HMODULE nt  = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");

    typedef NTSTATUS (WINAPI *pRtlpCreate)(HANDLE *, DWORD, const OA_ *, ULONG, const US_ *, ULONG *);
    typedef NTSTATUS (WINAPI *pRtlpOpen)(HANDLE *, DWORD, OA_ *, ULONG);
    typedef NTSTATUS (WINAPI *pRtlpEnum)(HANDLE, US_ *, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *pCreateIR)(HANDLE *, void *, ACCESS_MASK);
    typedef DWORD    (WINAPI *pDupEnc)(LPCWSTR, LPCWSTR, DWORD, DWORD, const void *);
    typedef int      (WINAPI *pFmtDA)(LCID, DWORD, const SYSTEMTIME *, LPCSTR, LPSTR, int, DWORD);
    typedef int      (WINAPI *pFmtDW)(LCID, DWORD, const SYSTEMTIME *, LPCWSTR, LPWSTR, int, DWORD);
    typedef int      (WINAPI *pFmtTA)(LCID, DWORD, const SYSTEMTIME *, LPCSTR, LPSTR, int, DWORD);

    pRtlpCreate fCreate = (pRtlpCreate)GetProcAddress(nt, "RtlpNtCreateKey");
    pRtlpOpen   fOpen   = (pRtlpOpen)GetProcAddress(nt, "RtlpNtOpenKey");
    pRtlpEnum   fEnum   = (pRtlpEnum)GetProcAddress(nt, "RtlpNtEnumerateSubKey");
    pCreateIR   fIr     = (pCreateIR)GetProcAddress(nt, "NtCreateIRTimer");
    pCreateIR   fZwIr   = (pCreateIR)GetProcAddress(nt, "ZwCreateIRTimer");
    pDupEnc     fDup    = (pDupEnc)GetProcAddress(k32, "DuplicateEncryptionInfoFileExt");
    pFmtDA      fDA     = (pFmtDA)GetProcAddress(k32, "GetDateFormatAWorker");
    pFmtDW      fDW     = (pFmtDW)GetProcAddress(k32, "GetDateFormatWWorker");
    pFmtTA      fTA     = (pFmtTA)GetProcAddress(k32, "GetTimeFormatAWorker");
    CHECK(fCreate && fOpen && fEnum && fIr && fZwIr && fDup && fDA && fDW && fTA, "H1D-9 exports missing");
    if (!fCreate || !fOpen || !fEnum || !fIr || !fZwIr || !fDup || !fDA || !fDW || !fTA) return;

    /* RtlpNtCreateKey (@24), RtlpNtOpenKey (@16), RtlpNtEnumerateSubKey (@16) */
    HKEY hkRoot = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaW1359Abi", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hkRoot, NULL) == 0,
          "RegCreateKeyExW");
    if (hkRoot) {
        WCHAR sub[] = L"ChildKey";
        US_ us = { (USHORT)(wcslen(sub) * 2), sizeof sub, sub };
        OA_ oa = { sizeof(OA_), hkRoot, &us, 0x40, NULL, NULL };
        HANDLE hk = NULL; ULONG disp = 0;
        CHECK(fCreate(&hk, KEY_ALL_ACCESS, &oa, 0, NULL, &disp) == 0 && hk != NULL, "RtlpNtCreateKey(@24)");
        if (hk) CloseHandle(hk);

        hk = NULL;
        CHECK(fOpen(&hk, KEY_READ, &oa, 0) == 0 && hk != NULL, "RtlpNtOpenKey(@16)");
        if (hk) CloseHandle(hk);

        WCHAR ebuf[64] = { 0 };
        US_ eus = { 0, sizeof ebuf, ebuf };
        CHECK(fEnum(hkRoot, &eus, 0, 0) == 0 && eus.Length == 16 && wcsncmp(ebuf, L"ChildKey", 8) == 0,
              "RtlpNtEnumerateSubKey(@16)");
        RegDeleteKeyW(hkRoot, L"ChildKey");
        CloseHandle(hkRoot);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaW1359Abi");
    }

    /* NtCreateIRTimer / ZwCreateIRTimer (@12; Win11 26100 requires non-NULL TimerId, #7078/#7093) */
    HANDLE hIr1 = NULL, hIr2 = NULL;
    ULONG ir_id = 0;
    CHECK(fIr(&hIr1, NULL, TIMER_ALL_ACCESS) == (NTSTATUS)0xC000000Du, "NtCreateIRTimer(NULL id)");
    CHECK(fIr(&hIr1, &ir_id, TIMER_ALL_ACCESS) == 0 && hIr1 != NULL, "NtCreateIRTimer(@12)");
    CHECK(fZwIr(&hIr2, &ir_id, TIMER_ALL_ACCESS) == 0 && hIr2 != NULL, "ZwCreateIRTimer(@12)");
    if (hIr1) CloseHandle(hIr1);
    if (hIr2) CloseHandle(hIr2);

    /* DuplicateEncryptionInfoFileExt (@20) */
    CHECK(fDup(L"C:\\nonexistent_w1359_src", L"C:\\nonexistent_w1359_dst", CREATE_ALWAYS, 0, NULL) != 0,
          "DuplicateEncryptionInfoFileExt(@20)");

    /* GetDateFormat{A,W}Worker / GetTimeFormatAWorker (@28) */
    SYSTEMTIME st = { 2026, 12, 0, 20, 15, 30, 45, 0 };
    char da[64] = { 0 }, ta[64] = { 0 }; WCHAR dw[64] = { 0 };
    CHECK(fDA(LOCALE_INVARIANT, 0, &st, "yyyy-MM-dd", da, 64, 0) > 0 && strcmp(da, "2026-12-20") == 0, "GetDateFormatAWorker='%s'", da);
    CHECK(fDW(LOCALE_INVARIANT, 0, &st, L"yyyy-MM-dd", dw, 64, 0) > 0 && wcscmp(dw, L"2026-12-20") == 0, "GetDateFormatWWorker='%ls'", dw);
    CHECK(fTA(LOCALE_INVARIANT, 0, &st, "HH:mm:ss", ta, 64, 0) > 0 && strcmp(ta, "15:30:45") == 0, "GetTimeFormatAWorker='%s'", ta);
}

/* ---- H1D-10: FindFirstVolumeW / FindNextVolumeW probe & lock ---- */
static void test_volume_iter(void)
{
    SetLastError(0);
    HANDLE hBad = FindFirstVolumeW((WCHAR *)(ULONG_PTR)0x1000u, 64);
    CHECK(hBad == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS, "FindFirstVolumeW bad ptr err=%lu", GetLastError());

    WCHAR vol[64] = { 0 };
    HANDLE hv = FindFirstVolumeW(vol, 64);
    CHECK(hv != INVALID_HANDLE_VALUE && wcsncmp(vol, L"\\\\?\\Volume{", 11) == 0, "FindFirstVolumeW failed");
    if (hv != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        BOOL r = FindNextVolumeW(hv, (WCHAR *)(ULONG_PTR)0x1000u, 64);
        DWORD e = GetLastError();
        CHECK(!r && (e == ERROR_NOACCESS || e == ERROR_NO_MORE_FILES), "FindNextVolumeW bad ptr err=%lu", e);
        CHECK(FindVolumeClose(hv), "FindVolumeClose");
        CHECK(!FindNextVolumeW(hv, vol, 64) && GetLastError() == ERROR_INVALID_HANDLE, "FindNextVolumeW after close");
    }
}

/* ---- H1D-15: WNF cap & no-insert on mismatch ---- */
static void test_wnf_store(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *pPub)(ULONG64, const void *, const void *, ULONG, const void *);
    typedef NTSTATUS (WINAPI *pTestPub)(ULONG64, const void *, const void *, ULONG, const void *, ULONG);
    pPub fPub = (pPub)GetProcAddress(nt, "RtlPublishWnfStateData");
    pTestPub fTestPub = (pTestPub)GetProcAddress(nt, "RtlTestAndPublishWnfStateData");
    CHECK(fPub && fTestPub, "WNF exports missing");
    if (!fPub || !fTestPub) return;

    DWORD val = 0x1359u;
    /* 5000 mismatched TestAndPublish calls must NOT insert into g_wnf_store */
    for (ULONG64 i = 0; i < 5000; i++) {
        NTSTATUS st = fTestPub(0x41C6000000000000ULL + i, NULL, &val, sizeof val, NULL, 99u);
        if (st != (NTSTATUS)0xC0000001u) {
            CHECK(0, "mismatched WNF[%llu] st=%#lx", (unsigned long long)i, (unsigned long)st);
            break;
        }
    }
    /* Fresh publish still succeeds cleanly because mismatches did not consume store capacity */
    CHECK(fPub(0x41C6999900000001ULL, NULL, &val, sizeof val, NULL) == 0, "RtlPublishWnfStateData after mismatches failed");
    CHECK(fTestPub(0x41C6999900000001ULL, NULL, &val, sizeof val, NULL, 1u) == 0, "RtlTestAndPublishWnfStateData match=1 failed");
}

/* ---- H1E-14: Win32_Tpm.ManufacturerIdTxt & Tbsi_Context_Create consistency ---- */
static void test_tpm_and_tbs(int expect_mfg)
{
    HMODULE tbs = LoadLibraryA("tbs.dll");
    CHECK(tbs != NULL, "LoadLibrary(tbs.dll) failed");
    if (!tbs) return;
    typedef BOOL   (WINAPI *pPres)(void);
    typedef UINT32 (WINAPI *pCr)(const void *, void **);
    typedef UINT32 (WINAPI *pCl)(void *);
    typedef UINT32 (WINAPI *pCan)(void *);
    pPres fPres = (pPres)GetProcAddress(tbs, "Tbsi_Is_Tpm_Present");
    pCr   fCr   = (pCr)GetProcAddress(tbs, "Tbsi_Context_Create");
    pCl   fCl   = (pCl)GetProcAddress(tbs, "Tbsip_Context_Close");
    pCan  fCan  = (pCan)GetProcAddress(tbs, "Tbsip_Cancel_Commands");
    CHECK(fPres && fCr && fCl && fCan, "TBS exports missing");

    BOOL present = fPres();
    struct { UINT32 ver, flags; } p2 = { 2u, 0x6u /* includeTpm12 | includeTpm20 */ };
    void *ctx = (void *)0x1234;
    UINT32 rc = fCr(&p2, &ctx);
    if (present) {
        CHECK(rc == 0u && ctx != NULL, "Tbsi_Context_Create(v2) rc=%#lx ctx=%p", (unsigned long)rc, ctx);
        if (ctx) {
            CHECK(fCan(ctx) == 0u, "Tbsip_Cancel_Commands failed");
            CHECK(fCl(ctx) == 0u, "Tbsip_Context_Close failed");
            CHECK(fCl(ctx) == 0x80284004u, "double Tbsip_Context_Close should fail");
        }
    } else {
        CHECK(rc == 0x8028400Fu && ctx == NULL, "Tbsi_Context_Create(absent) rc=%#lx", (unsigned long)rc);
    }
    FreeLibrary(tbs);

    if (expect_mfg) {
        CHECK(present == TRUE, "fake TPM should be present");
        HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
        CHECK(SUCCEEDED(hr), "CoInitializeEx");
        IWbemLocator *loc = NULL;
        hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
        CHECK(hr == S_OK && loc != NULL, "CoCreateInstance WbemLocator");
        if (loc) {
            IWbemServices *svc = NULL;
            BSTR bns = SysAllocString(L"ROOT\\CIMV2\\Security\\MicrosoftTpm");
            hr = IWbemLocator_ConnectServer(loc, bns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
            SysFreeString(bns);
            CHECK(hr == S_OK && svc != NULL, "ConnectServer MicrosoftTpm");
            if (svc) {
                BSTR wql = SysAllocString(L"WQL"), q = SysAllocString(L"SELECT * FROM Win32_Tpm");
                IEnumWbemClassObject *en = NULL;
                CHECK(IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en) == S_OK && en != NULL, "ExecQuery Win32_Tpm");
                if (en) {
                    IWbemClassObject *o = NULL; ULONG got = 0;
                    CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) == S_OK && got == 1 && o, "Win32_Tpm row");
                    if (o) {
                        VARIANT v; VariantInit(&v);
                        CHECK(IWbemClassObject_Get(o, L"ManufacturerIdTxt", 0, &v, NULL, NULL) == S_OK &&
                              V_VT(&v) == VT_BSTR && V_BSTR(&v) && wcscmp(V_BSTR(&v), L"AMD") == 0,
                              "ManufacturerIdTxt='%ls' want 'AMD'", V_VT(&v) == VT_BSTR && V_BSTR(&v) ? V_BSTR(&v) : L"<non-bstr>");
                        VariantClear(&v);
                        IWbemClassObject_Release(o);
                    }
                    IEnumWbemClassObject_Release(en);
                }
                SysFreeString(q); SysFreeString(wql);
                IWbemServices_Release(svc);
            }
            IWbemLocator_Release(loc);
        }
        CoUninitialize();
    }
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "--child") == 0) {
        HANDLE ev = OpenEventA(SYNCHRONIZE, FALSE, argv[2]);
        if (ev) {
            char up_name[80];
            snprintf(up_name, sizeof up_name, "%s_up", argv[2]);
            HANDLE up = OpenEventA(EVENT_MODIFY_STATE, FALSE, up_name);
            if (up) SetEvent(up);   /* (stays open: the count is final) */
            WaitForSingleObject(ev, 5000);
            CloseHandle(ev);
        }
        return 42;
    }
    if (argc == 2 && strcmp(argv[1], "--tpm-mfg") == 0) {
        test_tpm_and_tbs(1);
        if (g_fail) { printf("WAVE_1359_TPM_MFG FAIL (%d)\n", g_fail); return 1; }
        printf("WAVE_1359_TPM_MFG OK\n");
        return 0;
    }

    test_remote_psapi_and_process_info(argv[0]);
    test_drivers_and_kaslr();
    test_thread_last_and_times();
    test_sysinfo_features_uefi();
    test_nt_volume_letter();
    test_token_classes();
    test_volume_and_profile();
    test_stdcall_abi();
    test_volume_iter();
    test_wnf_store();
    test_tpm_and_tbs(0);

    if (g_fail) {
        printf("WAVE_1359_HUNT1_WIN11_NT_PSAPI FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1359_HUNT1_WIN11_NT_PSAPI OK\n");
    return 0;
}
