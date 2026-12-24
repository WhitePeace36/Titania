/*
 * Wave AP (1439) regression test: WoW64 PEB64/RUPP64/BeingDebugged, DebugActiveProcess
 * attach-time suspend & dead ProcessDebugFlags, and 64->32 SetThreadContext narrowing + DRs.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    ULONG pad;
    uint64_t Buffer;
} USTR64;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    uint32_t Buffer;
} USTR32;

typedef struct {
    ULONG MaximumLength, Length, Flags, DebugFlags;
    uint64_t ConsoleHandle;
    ULONG ConsoleFlags, pad0;
    uint64_t StdInput, StdOutput, StdError;
    USTR64 CurrentDirectoryPath;
    uint64_t CurrentDirectoryHandle;
    USTR64 DllPath, ImagePathName, CommandLine;
    uint64_t Environment;
    ULONG StartingX, StartingY, CountX, CountY;
    ULONG CountCharsX, CountCharsY, FillAttribute, WindowFlags, ShowWindowFlags;
    ULONG pad1;
    USTR64 WindowTitle, DesktopInfo, ShellInfo, RuntimeData;
    BYTE CurrentDirectores[32 * 24];
    uint64_t EnvironmentSize;
    uint64_t EnvironmentVersion;
    uint64_t PackageDependencyData;
    ULONG ProcessGroupId;
    ULONG LoaderThreads;
} RUPP64;

typedef struct {
    ULONG MaximumLength, Length, Flags, DebugFlags;
    uint32_t ConsoleHandle;
    ULONG ConsoleFlags;
    uint32_t StdInput, StdOutput, StdError;
    USTR32 CurrentDirectoryPath;
    uint32_t CurrentDirectoryHandle;
    USTR32 DllPath, ImagePathName, CommandLine;
    uint32_t Environment;
    ULONG StartingX, StartingY, CountX, CountY;
    ULONG CountCharsX, CountCharsY, FillAttribute, WindowFlags, ShowWindowFlags;
    USTR32 WindowTitle, DesktopInfo, ShellInfo, RuntimeData;
    BYTE CurrentDirectores[32 * 16];
    uint32_t EnvironmentSize;
    uint32_t EnvironmentVersion;
    uint32_t PackageDependencyData;
    ULONG ProcessGroupId;
    ULONG LoaderThreads;
} RUPP32;

typedef LONG (WINAPI *fn_NtQueryInformationProcess)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef BOOL (WINAPI *fn_Wow64DisableWow64FsRedirection)(void **);
typedef BOOL (WINAPI *fn_Wow64RevertWow64FsRedirection)(void *);
typedef BOOL (WINAPI *fn_Wow64GetThreadContext)(HANDLE, WOW64_CONTEXT *);
typedef BOOL (WINAPI *fn_Wow64SetThreadContext)(HANDLE, const WOW64_CONTEXT *);

static fn_NtQueryInformationProcess pNtQueryInformationProcess;

#ifndef _WIN64
static DWORD WINAPI env_churn_thread(void *arg)
{
    HANDLE start_ev = (HANDLE)arg;
    WaitForSingleObject(start_ev, 5000);
    char val[1024];
    for (int i = 0; i < 64; i++) {
        size_t len = (i & 1) ? 900 : 16;
        memset(val, 'A' + (i % 26), len);
        val[len] = 0;
        SetEnvironmentVariableA("WAVE_AP_CONC_ENV_1439", val);
    }
    SetEnvironmentVariableA("WAVE_AP_CONC_ENV_1439", NULL);
    return 0;
}

static DWORD WINAPI cwd_churn_thread(void *arg)
{
    HANDLE start_ev = (HANDLE)arg;
    WaitForSingleObject(start_ev, 5000);
    for (int i = 0; i < 64; i++) {
        SetCurrentDirectoryA((i & 1) ? "C:\\windows" : "C:\\windows\\system32");
    }
    return 0;
}
#endif

static void check_ustr64_in_block(const char *name, uint64_t base, ULONG sz, const USTR64 *u)
{
    CHECK(u->Buffer >= base && u->Buffer < base + sz,
          "RUPP64.%s ptr 0x%llx outside [0x%llx, 0x%llx)",
          name, (unsigned long long)u->Buffer,
          (unsigned long long)base, (unsigned long long)(base + sz));
    CHECK(u->MaximumLength >= 2, "RUPP64.%s MaxLen=%u", name, u->MaximumLength);
}

static void check_ustr32_in_block(const char *name, uint32_t base, ULONG sz, const USTR32 *u)
{
    CHECK(u->Buffer >= base && u->Buffer < base + sz,
          "RUPP32.%s ptr 0x%lx outside [0x%lx, 0x%lx)",
          name, (unsigned long)u->Buffer,
          (unsigned long)base, (unsigned long)(base + sz));
    CHECK(u->MaximumLength >= 2, "RUPP32.%s MaxLen=%u", name, u->MaximumLength);
}

/* ---- Case 1: Current process RUPP ShellInfo in-block + i386 PEB64/RUPP64 layout ---- */
static void test_current_peb_rupp(void)
{
#ifdef _WIN64
    const BYTE *peb = (const BYTE *)__readgsqword(0x60);
    uint64_t pp_addr = *(const uint64_t *)(peb + 0x20);
    const RUPP64 *pp = (const RUPP64 *)(uintptr_t)pp_addr;
    CHECK(pp != NULL, "x64 PEB->ProcessParameters is NULL");
    if (pp) {
        check_ustr64_in_block("ImagePathName", pp_addr, pp->Length, &pp->ImagePathName);
        check_ustr64_in_block("CommandLine", pp_addr, pp->Length, &pp->CommandLine);
        check_ustr64_in_block("WindowTitle", pp_addr, pp->Length, &pp->WindowTitle);
        check_ustr64_in_block("DesktopInfo", pp_addr, pp->Length, &pp->DesktopInfo);
        check_ustr64_in_block("ShellInfo", pp_addr, pp->Length, &pp->ShellInfo);
    }
#else
    const BYTE *teb32 = (const BYTE *)__readfsdword(0x18);
    const BYTE *peb32 = (const BYTE *)__readfsdword(0x30);
    uint32_t pp32_addr = *(const uint32_t *)(peb32 + 0x10);
    const RUPP32 *pp32 = (const RUPP32 *)(uintptr_t)pp32_addr;
    CHECK(pp32 != NULL, "i386 PEB32->ProcessParameters is NULL");
    if (pp32) {
        check_ustr32_in_block("ImagePathName", pp32_addr, pp32->Length, &pp32->ImagePathName);
        check_ustr32_in_block("CommandLine", pp32_addr, pp32->Length, &pp32->CommandLine);
        check_ustr32_in_block("WindowTitle", pp32_addr, pp32->Length, &pp32->WindowTitle);
        check_ustr32_in_block("DesktopInfo", pp32_addr, pp32->Length, &pp32->DesktopInfo);
        check_ustr32_in_block("ShellInfo", pp32_addr, pp32->Length, &pp32->ShellInfo);
    }

    int32_t wow_off = *(const int32_t *)(teb32 + 0xFDC);
    CHECK(wow_off == -0x2000, "TEB32.WowTebOffset got %ld exp -0x2000", (long)wow_off);
    const BYTE *teb64 = teb32 + wow_off;
    uint64_t peb64_addr = *(const uint64_t *)(teb64 + 0x60);
    CHECK(peb64_addr != 0, "TEB64.Peb is 0");
    CHECK((uintptr_t)peb32 == (uintptr_t)peb64_addr + 0x1000,
          "PEB32 (%p) != PEB64 (0x%llx) + 0x1000", peb32, (unsigned long long)peb64_addr);

    if (peb64_addr && pp32) {
        const BYTE *peb64 = (const BYTE *)(uintptr_t)peb64_addr;
        uint64_t pp64_addr = *(const uint64_t *)(peb64 + 0x20);
        CHECK(pp64_addr != 0 && pp64_addr != (uint64_t)pp32_addr,
              "PEB64.ProcessParameters=0x%llx vs PEB32=0x%lx",
              (unsigned long long)pp64_addr, (unsigned long)pp32_addr);
        if (pp64_addr) {
            const RUPP64 *pp64 = (const RUPP64 *)(uintptr_t)pp64_addr;
            check_ustr64_in_block("ImagePathName", pp64_addr, pp64->Length, &pp64->ImagePathName);
            check_ustr64_in_block("CommandLine", pp64_addr, pp64->Length, &pp64->CommandLine);
            check_ustr64_in_block("WindowTitle", pp64_addr, pp64->Length, &pp64->WindowTitle);
            check_ustr64_in_block("DesktopInfo", pp64_addr, pp64->Length, &pp64->DesktopInfo);
            check_ustr64_in_block("ShellInfo", pp64_addr, pp64->Length, &pp64->ShellInfo);
            CHECK(pp64->ImagePathName.Length == pp32->ImagePathName.Length,
                  "ImagePathName len %u != %u", pp64->ImagePathName.Length, pp32->ImagePathName.Length);
            CHECK(pp64->CommandLine.Length == pp32->CommandLine.Length,
                  "CommandLine len %u != %u", pp64->CommandLine.Length, pp32->CommandLine.Length);
            CHECK(pp64->WindowTitle.Length == pp32->WindowTitle.Length,
                  "WindowTitle len %u != %u", pp64->WindowTitle.Length, pp32->WindowTitle.Length);
            CHECK(pp64->DesktopInfo.Length == pp32->DesktopInfo.Length,
                  "DesktopInfo len %u != %u", pp64->DesktopInfo.Length, pp32->DesktopInfo.Length);
            CHECK(pp64->ShellInfo.Length == pp32->ShellInfo.Length,
                  "ShellInfo len %u != %u", pp64->ShellInfo.Length, pp32->ShellInfo.Length);
            CHECK(pp64->EnvironmentSize == (uint64_t)pp32->EnvironmentSize,
                  "EnvironmentSize %llu != %lu",
                  (unsigned long long)pp64->EnvironmentSize, (unsigned long)pp32->EnvironmentSize);
            CHECK(pp64->Environment == (uint64_t)pp32->Environment,
                  "Environment 0x%llx != 0x%lx",
                  (unsigned long long)pp64->Environment, (unsigned long)pp32->Environment);

            /* Review Finding 3: runtime env reallocation/in-place update & CWD change stay synced to PEB64 */
            uint64_t old_ver = pp64->EnvironmentVersion;
            char big_val[1024];
            memset(big_val, 'Q', sizeof(big_val) - 1);
            big_val[sizeof(big_val) - 1] = 0;
            CHECK(SetEnvironmentVariableA("WAVE_AP_ENV_SYNC_1439", big_val), "SetEnvironmentVariableA grow failed");
            CHECK(pp64->Environment == (uint64_t)pp32->Environment &&
                  pp64->EnvironmentSize == (uint64_t)pp32->EnvironmentSize &&
                  pp64->EnvironmentVersion == (uint64_t)pp32->EnvironmentVersion &&
                  pp64->EnvironmentVersion > old_ver,
                  "PEB64 env grow desync: ptr=0x%llx/0x%lx sz=%llu/%lu ver=%llu/%lu",
                  (unsigned long long)pp64->Environment, (unsigned long)pp32->Environment,
                  (unsigned long long)pp64->EnvironmentSize, (unsigned long)pp32->EnvironmentSize,
                  (unsigned long long)pp64->EnvironmentVersion, (unsigned long)pp32->EnvironmentVersion);

            uint64_t ver_after_grow = pp64->EnvironmentVersion;
            CHECK(SetEnvironmentVariableA("WAVE_AP_ENV_SYNC_1439", NULL), "SetEnvironmentVariableA unset failed");
            CHECK(pp64->Environment == (uint64_t)pp32->Environment &&
                  pp64->EnvironmentSize == (uint64_t)pp32->EnvironmentSize &&
                  pp64->EnvironmentVersion == (uint64_t)pp32->EnvironmentVersion &&
                  pp64->EnvironmentVersion > ver_after_grow,
                  "PEB64 env unset desync: ver=%llu/%lu",
                  (unsigned long long)pp64->EnvironmentVersion, (unsigned long)pp32->EnvironmentVersion);

            char saved_cwd[MAX_PATH];
            DWORD cwd_len = GetCurrentDirectoryA(sizeof saved_cwd, saved_cwd);
            CHECK(cwd_len > 0 && cwd_len < sizeof saved_cwd, "GetCurrentDirectoryA failed");
            if (cwd_len > 0 && cwd_len < sizeof saved_cwd) {
                CHECK(SetCurrentDirectoryA("C:\\windows"), "SetCurrentDirectoryA(C:\\windows) failed");
                CHECK(pp64->CurrentDirectoryPath.Buffer == (uint64_t)pp32->CurrentDirectoryPath.Buffer &&
                      pp64->CurrentDirectoryPath.Length == pp32->CurrentDirectoryPath.Length &&
                      pp64->CurrentDirectoryPath.MaximumLength == pp32->CurrentDirectoryPath.MaximumLength &&
                      pp64->CurrentDirectoryHandle == (uint64_t)pp32->CurrentDirectoryHandle,
                      "PEB64 CWD desync after chdir: len=%u/%u h=0x%llx/0x%lx",
                      pp64->CurrentDirectoryPath.Length, pp32->CurrentDirectoryPath.Length,
                      (unsigned long long)pp64->CurrentDirectoryHandle, (unsigned long)pp32->CurrentDirectoryHandle);
                CHECK(SetCurrentDirectoryA(saved_cwd), "restore SetCurrentDirectoryA failed");
                CHECK(pp64->CurrentDirectoryPath.Buffer == (uint64_t)pp32->CurrentDirectoryPath.Buffer &&
                      pp64->CurrentDirectoryPath.Length == pp32->CurrentDirectoryPath.Length &&
                      pp64->CurrentDirectoryHandle == (uint64_t)pp32->CurrentDirectoryHandle,
                      "PEB64 CWD desync after restore");

                /* Concurrent 2-thread env + CWD churn must never cross-clobber PEB64 fields */
                HANDLE start_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
                HANDLE th_env = start_ev ? CreateThread(NULL, 0, env_churn_thread, start_ev, 0, NULL) : NULL;
                HANDLE th_cwd = start_ev ? CreateThread(NULL, 0, cwd_churn_thread, start_ev, 0, NULL) : NULL;
                CHECK(start_ev && th_env && th_cwd, "concurrent env+CWD thread creation failed");
                if (start_ev && th_env && th_cwd) {
                    SetEvent(start_ev);
                    HANDLE ths[2] = { th_env, th_cwd };
                    CHECK(WaitForMultipleObjects(2, ths, TRUE, 10000) == WAIT_OBJECT_0,
                          "concurrent env+CWD threads timed out");
                    CHECK(pp64->Environment == (uint64_t)pp32->Environment &&
                          pp64->EnvironmentSize == (uint64_t)pp32->EnvironmentSize &&
                          pp64->EnvironmentVersion == (uint64_t)pp32->EnvironmentVersion,
                          "concurrent env+CWD PEB64 env mismatch: ptr=0x%llx/0x%lx sz=%llu/%lu ver=%llu/%lu",
                          (unsigned long long)pp64->Environment, (unsigned long)pp32->Environment,
                          (unsigned long long)pp64->EnvironmentSize, (unsigned long)pp32->EnvironmentSize,
                          (unsigned long long)pp64->EnvironmentVersion, (unsigned long)pp32->EnvironmentVersion);
                    CHECK(pp64->CurrentDirectoryPath.Buffer == (uint64_t)pp32->CurrentDirectoryPath.Buffer &&
                          pp64->CurrentDirectoryPath.Length == pp32->CurrentDirectoryPath.Length &&
                          pp64->CurrentDirectoryPath.MaximumLength == pp32->CurrentDirectoryPath.MaximumLength &&
                          pp64->CurrentDirectoryHandle == (uint64_t)pp32->CurrentDirectoryHandle,
                          "concurrent env+CWD PEB64 CWD mismatch: len=%u/%u h=0x%llx/0x%lx",
                          pp64->CurrentDirectoryPath.Length, pp32->CurrentDirectoryPath.Length,
                          (unsigned long long)pp64->CurrentDirectoryHandle, (unsigned long)pp32->CurrentDirectoryHandle);
                }
                if (th_env) CloseHandle(th_env);
                if (th_cwd) CloseHandle(th_cwd);
                if (start_ev) CloseHandle(start_ev);
                CHECK(SetCurrentDirectoryA(saved_cwd), "restore SetCurrentDirectoryA #2 failed");
            }
        }
    }
#endif
}

/* ---- Case 2 (x64): Remote WoW64 PEB64/RUPP64 + BeingDebugged sync on attach/detach ---- */
#ifdef _WIN64
static void test_remote_wow64_peb64_and_dbg(void)
{
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    fn_Wow64DisableWow64FsRedirection pDis =
        (fn_Wow64DisableWow64FsRedirection)GetProcAddress(hk32, "Wow64DisableWow64FsRedirection");
    fn_Wow64RevertWow64FsRedirection pRev =
        (fn_Wow64RevertWow64FsRedirection)GetProcAddress(hk32, "Wow64RevertWow64FsRedirection");
    void *redir = NULL;
    if (pDis) pDis(&redir);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA("C:\\windows\\syswow64\\msinfo32.exe", NULL, NULL, NULL,
                             FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA(syswow64\\msinfo32.exe) failed err=%lu", GetLastError());
    if (!ok) {
        if (pRev) pRev(redir);
        return;
    }

    ULONG_PTR peb32_addr = 0;
    LONG st = pNtQueryInformationProcess(pi.hProcess, 26 /* ProcessWow64Information */,
                                         &peb32_addr, sizeof peb32_addr, NULL);
    CHECK(st == 0 && peb32_addr > 0x1000, "ProcessWow64Information st=0x%lx peb32=0x%Ix", st, peb32_addr);

    if (st == 0 && peb32_addr > 0x1000) {
        ULONG_PTR peb64_addr = peb32_addr - 0x1000;
        BYTE peb64_buf[0x130], peb32_buf[0x100];
        SIZE_T n = 0;
        CHECK(ReadProcessMemory(pi.hProcess, (void *)peb64_addr, peb64_buf, sizeof peb64_buf, &n) && n == sizeof peb64_buf,
              "ReadProcessMemory(PEB64) failed err=%lu n=%Iu", GetLastError(), n);
        CHECK(ReadProcessMemory(pi.hProcess, (void *)peb32_addr, peb32_buf, sizeof peb32_buf, &n) && n == sizeof peb32_buf,
              "ReadProcessMemory(PEB32) failed err=%lu n=%Iu", GetLastError(), n);

        CHECK(peb64_buf[2] == 0 && peb32_buf[2] == 0,
              "initial BeingDebugged peb64=%u peb32=%u", peb64_buf[2], peb32_buf[2]);

        uint64_t pp64_addr = 0;
        uint32_t pp32_addr = 0;
        memcpy(&pp64_addr, peb64_buf + 0x20, 8);
        memcpy(&pp32_addr, peb32_buf + 0x10, 4);
        CHECK(pp64_addr != 0 && pp32_addr != 0 && pp64_addr != (uint64_t)pp32_addr,
              "remote ProcessParameters pp64=0x%llx pp32=0x%lx",
              (unsigned long long)pp64_addr, (unsigned long)pp32_addr);

        if (pp64_addr && pp32_addr) {
            RUPP64 p64;
            RUPP32 p32;
            memset(&p64, 0, sizeof p64);
            memset(&p32, 0, sizeof p32);
            CHECK(ReadProcessMemory(pi.hProcess, (void *)(uintptr_t)pp64_addr, &p64, sizeof p64, &n) && n == sizeof p64,
                  "ReadProcessMemory(RUPP64) failed n=%Iu", n);
            CHECK(ReadProcessMemory(pi.hProcess, (void *)(uintptr_t)pp32_addr, &p32, sizeof p32, &n) && n == sizeof p32,
                  "ReadProcessMemory(RUPP32) failed n=%Iu", n);

            check_ustr64_in_block("ImagePathName", pp64_addr, p64.Length, &p64.ImagePathName);
            check_ustr64_in_block("CommandLine", pp64_addr, p64.Length, &p64.CommandLine);
            check_ustr64_in_block("WindowTitle", pp64_addr, p64.Length, &p64.WindowTitle);
            check_ustr64_in_block("DesktopInfo", pp64_addr, p64.Length, &p64.DesktopInfo);
            check_ustr64_in_block("ShellInfo", pp64_addr, p64.Length, &p64.ShellInfo);

            check_ustr32_in_block("ImagePathName", pp32_addr, p32.Length, &p32.ImagePathName);
            check_ustr32_in_block("CommandLine", pp32_addr, p32.Length, &p32.CommandLine);
            check_ustr32_in_block("WindowTitle", pp32_addr, p32.Length, &p32.WindowTitle);
            check_ustr32_in_block("DesktopInfo", pp32_addr, p32.Length, &p32.DesktopInfo);
            check_ustr32_in_block("ShellInfo", pp32_addr, p32.Length, &p32.ShellInfo);

            CHECK(p64.ImagePathName.Length == p32.ImagePathName.Length, "remote ImagePathName len mismatch");
            CHECK(p64.CommandLine.Length == p32.CommandLine.Length, "remote CommandLine len mismatch");
            CHECK(p64.WindowTitle.Length == p32.WindowTitle.Length, "remote WindowTitle len mismatch");
            CHECK(p64.DesktopInfo.Length == p32.DesktopInfo.Length, "remote DesktopInfo len mismatch");
            CHECK(p64.ShellInfo.Length == p32.ShellInfo.Length, "remote ShellInfo len mismatch");
            CHECK(p64.EnvironmentSize == (uint64_t)p32.EnvironmentSize,
                  "remote EnvironmentSize %llu != %lu",
                  (unsigned long long)p64.EnvironmentSize, (unsigned long)p32.EnvironmentSize);
        }

        /* Attach debugger and verify BeingDebugged flips to 1 in BOTH PEB64 and PEB32 */
        CHECK(DebugActiveProcess(pi.dwProcessId), "DebugActiveProcess failed err=%lu", GetLastError());
        BYTE bd64 = 0xAA, bd32 = 0xAA;
        CHECK(ReadProcessMemory(pi.hProcess, (void *)(peb64_addr + 2), &bd64, 1, &n) && n == 1, "read bd64 failed");
        CHECK(ReadProcessMemory(pi.hProcess, (void *)(peb32_addr + 2), &bd32, 1, &n) && n == 1, "read bd32 failed");
        CHECK(bd64 == 1 && bd32 == 1, "attached BeingDebugged peb64=%u peb32=%u (exp 1,1)", bd64, bd32);

        /* Detach debugger and verify BeingDebugged clears to 0 in BOTH PEB64 and PEB32 */
        CHECK(DebugActiveProcessStop(pi.dwProcessId), "DebugActiveProcessStop failed err=%lu", GetLastError());
        for (int i = 0; i < 50; i++) {
            ReadProcessMemory(pi.hProcess, (void *)(peb64_addr + 2), &bd64, 1, &n);
            ReadProcessMemory(pi.hProcess, (void *)(peb32_addr + 2), &bd32, 1, &n);
            if (bd64 == 0 && bd32 == 0) break;
            Sleep(10);
        }
        CHECK(bd64 == 0 && bd32 == 0, "detached BeingDebugged peb64=%u peb32=%u (exp 0,0)", bd64, bd32);
    }

    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 2000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (pRev) pRev(redir);
}
#endif

/* ---- Case 3: DebugActiveProcess attach-time suspend count + dead ProcessDebugFlags ---- */
static void test_attach_suspend_and_dead_debug_flags(const char *self_exe)
{
    const DWORD cases[] = { 0, CREATE_SUSPENDED, DEBUG_PROCESS | CREATE_SUSPENDED, DEBUG_ONLY_THIS_PROCESS | CREATE_SUSPENDED };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char cmd[512];
        snprintf(cmd, sizeof cmd, "\"%s\" child", self_exe);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, cases[i], NULL, NULL, &si, &pi);
        CHECK(ok, "case %zu CreateProcess failed err=%lu", i, GetLastError());
        if (!ok) continue;

        if (!(cases[i] & (DEBUG_PROCESS | DEBUG_ONLY_THIS_PROCESS))) {
            CHECK(DebugActiveProcess(pi.dwProcessId), "case %zu DebugActiveProcess #1 failed err=%lu", i, GetLastError());
        }

        if (!(cases[i] & CREATE_SUSPENDED)) {
            DEBUG_EVENT ev;
            for (int k = 0; k < 50; k++) {
                if (!WaitForDebugEvent(&ev, 2000)) { CHECK(0, "case %zu WaitForDebugEvent #1 failed", i); break; }
                if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) break;
                CHECK(ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE), "case %zu Continue #1 failed", i);
            }
            DWORD prev = SuspendThread(pi.hThread);
            CHECK(prev == 0, "case %zu SuspendThread got %lu exp 0", i, prev);
        }

        /* Detach (must also release any un-continued attach suspension without touching CREATE_SUSPENDED) */
        CHECK(DebugActiveProcessStop(pi.dwProcessId), "case %zu DebugActiveProcessStop failed err=%lu", i, GetLastError());

        /* Re-attach: must suspend existing threads immediately (+1 => total 2) */
        CHECK(DebugActiveProcess(pi.dwProcessId), "case %zu DebugActiveProcess #2 failed err=%lu", i, GetLastError());

        /* ResumeThread BEFORE WaitForDebugEvent must return 2 (info.c:2769) */
        DWORD r = ResumeThread(pi.hThread);
        CHECK(r == 2, "case %zu ResumeThread after DebugActiveProcess got %lu exp 2", i, r);

        /* Drain debug events until EXIT_PROCESS_DEBUG_EVENT (ContinueDebugEvent on CREATE_PROCESS releases the +1) */
        DEBUG_EVENT ev;
        int saw_exit = 0;
        for (int j = 0; j < 100; j++) {
            if (!WaitForDebugEvent(&ev, 2000)) {
                CHECK(0, "case %zu WaitForDebugEvent loop failed err=%lu", i, GetLastError());
                break;
            }
            if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
                saw_exit = 1;
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                break;
            }
            CHECK(ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE), "case %zu Continue loop failed", i);
        }
        CHECK(saw_exit, "case %zu never saw EXIT_PROCESS_DEBUG_EVENT", i);
        WaitForSingleObject(pi.hProcess, 2000);

        /* ProcessDebugFlags after termination must remain FALSE (0) (info.c:2794) */
        ULONG dbg_flags = 0xDEADBEEF;
        LONG st = pNtQueryInformationProcess(pi.hProcess, 31 /* ProcessDebugFlags */, &dbg_flags, sizeof dbg_flags, NULL);
        CHECK(st == 0 && dbg_flags == 0, "case %zu dead ProcessDebugFlags st=0x%lx flags=%lu exp 0", i, st, dbg_flags);

        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* Extra edge case: DebugActiveProcess + immediate DebugActiveProcessStop on CREATE_SUSPENDED
     * leaves suspend count at 1 (not 2) so a single ResumeThread returns 1 and child exits cleanly. */
    {
        char cmd[512];
        snprintf(cmd, sizeof cmd, "\"%s\" child", self_exe);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
        CHECK(ok, "detach-resume CreateProcess failed");
        if (ok) {
            CHECK(DebugActiveProcess(pi.dwProcessId), "detach-resume attach failed");
            CHECK(DebugActiveProcessStop(pi.dwProcessId), "detach-resume detach failed");
            DWORD r = ResumeThread(pi.hThread);
            CHECK(r == 1, "detach-resume ResumeThread got %lu exp 1", r);
            CHECK(WaitForSingleObject(pi.hProcess, 3000) == WAIT_OBJECT_0, "detach-resume child did not exit");
            ULONG dbg_flags = 0xDEADBEEF;
            LONG st = pNtQueryInformationProcess(pi.hProcess, 31, &dbg_flags, sizeof dbg_flags, NULL);
            CHECK(st == 0 && dbg_flags == 0, "detach-resume dead ProcessDebugFlags st=0x%lx flags=%lu exp 0", st, dbg_flags);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    /* Extra edge case: DEBUG_PROCESS child that exits without DebugActiveProcess re-attach preserves ProcessDebugFlags == 1 */
    {
        char cmd[512];
        snprintf(cmd, sizeof cmd, "\"%s\" child", self_exe);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, DEBUG_PROCESS, NULL, NULL, &si, &pi);
        CHECK(ok, "dbg-inherit CreateProcess failed");
        if (ok) {
            DEBUG_EVENT ev;
            for (int j = 0; j < 100; j++) {
                if (!WaitForDebugEvent(&ev, 2000)) break;
                BOOL done = (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT);
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                if (done) break;
            }
            WaitForSingleObject(pi.hProcess, 2000);
            ULONG dbg_flags = 0xDEADBEEF;
            LONG st = pNtQueryInformationProcess(pi.hProcess, 31, &dbg_flags, sizeof dbg_flags, NULL);
            CHECK(st == 0 && dbg_flags == 1, "dbg-inherit dead ProcessDebugFlags st=0x%lx flags=%lu exp 1", st, dbg_flags);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
}

/* ---- Case 4 (x64): SetThreadContext(64->32) + DRs across TT_MAIN_READY, TT_MAIN_RUNNING, and byid ---- */
#ifdef _WIN64
static void test_wow64_set_thread_context(void)
{
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    fn_Wow64DisableWow64FsRedirection pDis =
        (fn_Wow64DisableWow64FsRedirection)GetProcAddress(hk32, "Wow64DisableWow64FsRedirection");
    fn_Wow64RevertWow64FsRedirection pRev =
        (fn_Wow64RevertWow64FsRedirection)GetProcAddress(hk32, "Wow64RevertWow64FsRedirection");
    fn_Wow64GetThreadContext pWGet =
        (fn_Wow64GetThreadContext)GetProcAddress(hk32, "Wow64GetThreadContext");
    fn_Wow64SetThreadContext pWSet =
        (fn_Wow64SetThreadContext)GetProcAddress(hk32, "Wow64SetThreadContext");
    void *redir = NULL;
    if (pDis) pDis(&redir);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA("C:\\windows\\syswow64\\msinfo32.exe", NULL, NULL, NULL,
                             FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA(syswow64\\msinfo32.exe) for ctx test failed err=%lu", GetLastError());
    if (!ok) {
        if (pRev) pRev(redir);
        return;
    }

    /* 4a. TT_MAIN_READY (CREATE_SUSPENDED): 64->32 SetThreadContext + partial group preservation + DR sanitization */
    CONTEXT ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.ContextFlags = CONTEXT_ALL;
    CHECK(GetThreadContext(pi.hThread, &ctx), "TT_MAIN_READY GetThreadContext failed err=%lu", GetLastError());
    DWORD64 orig_rip = ctx.Rip, orig_rsp = ctx.Rsp, orig_rbp = ctx.Rbp;

    ctx.Dr0 = 0x100012340000ULL; /* >4GB: must clamp to 0, NOT wrap mod 2^32 to 0x12340000 (Finding 1) */
    ctx.Dr1 = 0x12340001ULL;
    ctx.Dr2 = 0x12340002ULL;
    ctx.Dr3 = 0x90000000ULL; /* > 0x7FFEFFFF: clamped to 0 */
    ctx.Dr7 = 0x155 | 0x2000; /* GD reserved bit stripped */
    CHECK(SetThreadContext(pi.hThread, &ctx), "TT_MAIN_READY SetThreadContext(64->32) failed err=%lu", GetLastError());

    CONTEXT chk;
    memset(&chk, 0xcc, sizeof chk);
    chk.ContextFlags = CONTEXT_ALL;
    CHECK(GetThreadContext(pi.hThread, &chk), "TT_MAIN_READY GetThreadContext #2 failed");
    CHECK(chk.Dr0 == 0 && chk.Dr1 == 0x12340001 && chk.Dr2 == 0x12340002 && chk.Dr3 == 0 && chk.Dr7 == 0x155,
          "TT_MAIN_READY DRs got %Ix %Ix %Ix %Ix dr7=%Ix", chk.Dr0, chk.Dr1, chk.Dr2, chk.Dr3, chk.Dr7);

    /* Now set valid Dr0 before resuming so TT_MAIN_READY->RUNNING preserves all 3 */
    ctx.Dr0 = 0x12340000ULL;
    CHECK(SetThreadContext(pi.hThread, &ctx), "TT_MAIN_READY SetThreadContext #2 failed");

    /* Partial CONTEXT_INTEGER set must preserve Rip/Rsp while updating Rbp */
    CONTEXT part_int;
    memset(&part_int, 0, sizeof part_int);
    part_int.ContextFlags = CONTEXT_INTEGER;
    part_int.Rbp = 0x00123450;
    part_int.Rax = chk.Rax;
    part_int.Rbx = chk.Rbx;
    CHECK(SetThreadContext(pi.hThread, &part_int), "TT_MAIN_READY partial INTEGER SetThreadContext failed");
    memset(&chk, 0, sizeof chk);
    chk.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    CHECK(GetThreadContext(pi.hThread, &chk), "TT_MAIN_READY GetThreadContext after partial INTEGER failed");
    CHECK(chk.Rip == orig_rip && chk.Rsp == orig_rsp && chk.Rbp == 0x00123450,
          "TT_MAIN_READY partial INTEGER clobbered Rip=0x%Ix/0x%Ix Rsp=0x%Ix/0x%Ix Rbp=0x%Ix",
          chk.Rip, orig_rip, chk.Rsp, orig_rsp, chk.Rbp);

    /* Restore original Rbp before resuming */
    part_int.Rbp = orig_rbp;
    CHECK(SetThreadContext(pi.hThread, &part_int), "TT_MAIN_READY restore Rbp failed");

    /* 4b. TT_MAIN_RUNNING: Resume -> Suspend -> 64->32 SetThreadContext & Wow64SetThreadContext DR sync */
    CHECK(ResumeThread(pi.hThread) == 1, "ResumeThread(msinfo32) failed");
    Sleep(30);
    CHECK(SuspendThread(pi.hThread) != (DWORD)-1, "SuspendThread(msinfo32) failed err=%lu", GetLastError());

    memset(&ctx, 0, sizeof ctx);
    ctx.ContextFlags = CONTEXT_ALL;
    CHECK(GetThreadContext(pi.hThread, &ctx), "TT_MAIN_RUNNING GetThreadContext failed err=%lu", GetLastError());
    /* DRs set during TT_MAIN_READY should also have been applied on resume */
    /* bit 10 of Dr7 is there once the thread has run (own-tests run5 on Windows 11 26100: dr7=555) */
    CHECK(ctx.Dr0 == 0x12340000 && ctx.Dr1 == 0x12340001 && ctx.Dr2 == 0x12340002 && ctx.Dr7 == 0x555,
          "DRs across TT_MAIN_READY->RUNNING got %Ix %Ix %Ix dr7=%Ix", ctx.Dr0, ctx.Dr1, ctx.Dr2, ctx.Dr7);

    ctx.Dr0 = 0x12340000;
    ctx.Dr1 = 0x12340001;
    ctx.Dr2 = 0x12340002;
    ctx.Dr3 = 0x12340003;
    ctx.Dr7 = 0x155;
    CHECK(SetThreadContext(pi.hThread, &ctx), "TT_MAIN_RUNNING SetThreadContext(64->32) failed err=%lu", GetLastError());

    memset(&chk, 0xcc, sizeof chk);
    chk.ContextFlags = CONTEXT_ALL;
    CHECK(GetThreadContext(pi.hThread, &chk), "TT_MAIN_RUNNING GetThreadContext after Set failed");
    CHECK(chk.Dr0 == 0x12340000 && chk.Dr1 == 0x12340001 && chk.Dr2 == 0x12340002 && chk.Dr3 == 0x12340003 && chk.Dr7 == 0x155,
          "TT_MAIN_RUNNING DRs mismatch %Ix %Ix %Ix %Ix dr7=%Ix", chk.Dr0, chk.Dr1, chk.Dr2, chk.Dr3, chk.Dr7);

    if (pWGet && pWSet) {
        WOW64_CONTEXT wctx;
        memset(&wctx, 0xcc, sizeof wctx);
        wctx.ContextFlags = WOW64_CONTEXT_ALL;
        CHECK(pWGet(pi.hThread, &wctx), "Wow64GetThreadContext #1 failed err=%lu", GetLastError());
        CHECK(wctx.Dr0 == 0x12340000 && wctx.Dr1 == 0x12340001 && wctx.Dr2 == 0x12340002 && wctx.Dr3 == 0x12340003 && wctx.Dr7 == 0x155,
              "Wow64GetThreadContext DRs mismatch %lx %lx %lx %lx dr7=%lx", wctx.Dr0, wctx.Dr1, wctx.Dr2, wctx.Dr3, wctx.Dr7);

        wctx.Dr0 = 0x56780000;
        wctx.Dr1 = 0x56780001;
        wctx.Dr2 = 0x56780002;
        wctx.Dr3 = 0x56780003;
        wctx.Dr7 = 0x101;
        CHECK(pWSet(pi.hThread, &wctx), "Wow64SetThreadContext failed err=%lu", GetLastError());

        memset(&chk, 0xcc, sizeof chk);
        chk.ContextFlags = CONTEXT_ALL;
        CHECK(GetThreadContext(pi.hThread, &chk), "GetThreadContext after Wow64Set failed");
        CHECK(chk.Dr0 == 0x56780000 && chk.Dr1 == 0x56780001 && chk.Dr2 == 0x56780002 && chk.Dr3 == 0x56780003 && chk.Dr7 == 0x101,
              "GetThreadContext after Wow64Set DRs mismatch %Ix %Ix %Ix %Ix dr7=%Ix",
              chk.Dr0, chk.Dr1, chk.Dr2, chk.Dr3, chk.Dr7);
    }

    /* 4c. byid (OpenThread): 64->32 SetThreadContext >4GB DR clamp + partial CONTEXT_DEBUG_REGISTERS */
    HANDLE hById = OpenThread(THREAD_ALL_ACCESS, FALSE, pi.dwThreadId);
    CHECK(hById != NULL, "OpenThread(%lu) failed err=%lu", pi.dwThreadId, GetLastError());
    if (hById) {
        CONTEXT dr_only;
        memset(&dr_only, 0, sizeof dr_only);
        dr_only.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        dr_only.Dr0 = 0x100022220000ULL; /* >4GB: must clamp to 0, NOT wrap to 0x22220000 */
        dr_only.Dr1 = 0x22220001ULL;
        dr_only.Dr2 = 0xFFFFFFFF22220002ULL; /* >4GB: must clamp to 0 */
        dr_only.Dr3 = 0;
        dr_only.Dr7 = 0x105;
        CHECK(SetThreadContext(hById, &dr_only), "byid SetThreadContext(64->32) failed err=%lu", GetLastError());

        memset(&chk, 0xcc, sizeof chk);
        chk.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        CHECK(GetThreadContext(hById, &chk), "byid GetThreadContext(64->32) failed err=%lu", GetLastError());
        CHECK(chk.Dr0 == 0 && chk.Dr1 == 0x22220001 && chk.Dr2 == 0 && chk.Dr7 == 0x105,
              "byid >4GB clamp DRs mismatch %Ix %Ix %Ix dr7=%Ix", chk.Dr0, chk.Dr1, chk.Dr2, chk.Dr7);
        CloseHandle(hById);
    }

    ResumeThread(pi.hThread);
    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 2000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (pRev) pRev(redir);
}
#endif

/* ---- Case 5: CREATE_SUSPENDED Dr0-Dr3 across the resume when Dr7 == 0: x64 all 0 (own-tests run5 on Windows 11 26100), i386 preserved ---- */
static void test_suspended_dr_without_dr7(const char *self_exe)
{
    char cmd[512];
    snprintf(cmd, sizeof cmd, "\"%s\" child_sleep", self_exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
    CHECK(ok, "dr_no_dr7 CreateProcess failed err=%lu", GetLastError());
    if (!ok) return;

    CONTEXT ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    ctx.Dr0 = 0x12340000;
    ctx.Dr1 = 0x12340004;
    ctx.Dr2 = 0;
    ctx.Dr3 = 0;
    ctx.Dr6 = 0;
    ctx.Dr7 = 0;
    CHECK(SetThreadContext(pi.hThread, &ctx), "dr_no_dr7 SetThreadContext failed err=%lu", GetLastError());
    CHECK(ResumeThread(pi.hThread) == 1, "dr_no_dr7 ResumeThread failed");
    Sleep(40);
    CHECK(SuspendThread(pi.hThread) != (DWORD)-1, "dr_no_dr7 SuspendThread failed err=%lu", GetLastError());

    CONTEXT chk;
    memset(&chk, 0xcc, sizeof chk);
    chk.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    CHECK(GetThreadContext(pi.hThread, &chk), "dr_no_dr7 GetThreadContext failed err=%lu", GetLastError());
    CHECK(chk.Dr0 == (sizeof(void *) == 8 ? 0 : 0x12340000) && chk.Dr1 == (sizeof(void *) == 8 ? 0 : 0x12340004) && chk.Dr7 == (sizeof(void *) == 8 ? 0 : 0x100),   /* x86: 100h (this line on 26100, own-tests run5) */
          "dr_no_dr7 after resume got Dr0=0x%Ix Dr1=0x%Ix Dr7=0x%Ix",
          (ULONG_PTR)chk.Dr0, (ULONG_PTR)chk.Dr1, (ULONG_PTR)chk.Dr7);

    ResumeThread(pi.hThread);
    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 2000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "child") == 0) {
        Sleep(10);
        return 0;
    }
    if (argc > 1 && strcmp(argv[1], "child_sleep") == 0) {
        Sleep(500);
        return 0;
    }

    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    pNtQueryInformationProcess =
        (fn_NtQueryInformationProcess)GetProcAddress(hnt, "NtQueryInformationProcess");
    CHECK(pNtQueryInformationProcess != NULL, "NtQueryInformationProcess missing");

    test_current_peb_rupp();
#ifdef _WIN64
    test_remote_wow64_peb64_and_dbg();
#endif
    test_attach_suspend_and_dead_debug_flags(argv[0]);
#ifdef _WIN64
    test_wow64_set_thread_context();
#endif
    test_suspended_dr_without_dr7(argv[0]);

    if (g_fail) {
        fprintf(stderr, "TEST_WAVE_AP_WOW64_DBG_1439 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_WAVE_AP_WOW64_DBG_1439 OK\n");
    return 0;
}
