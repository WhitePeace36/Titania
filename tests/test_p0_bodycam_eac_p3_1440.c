/*
 * Dual-arch regression test for BODYCAM-EAC-SUD (w1440-p0-bodycam-eac-p3):
 *  1. --normal (no EAC_LAUNCHERDIR): SUD remains active (x64 direct RWX NtClose
 *     syscall returns STATUS_INVALID_HANDLE; i386 RWX int 0x80 traps as STATUS_ACCESS_VIOLATION).
 *  2. --eos-child (EAC_LAUNCHERDIR set, TITANIA_SYSCALL_DISPATCH unset): SUD is disabled so an
 *     anonymous RWX page executing raw Linux SYS_getpid runs natively as a Linux syscall
 *     returning the host PID (> 0, matching GetCurrentProcessId() / 4 - 1), normal Win32 and
 *     ntdll calls still work cleanly, and a CreateProcessA grandchild inherits the behavior.
 *  3. --eos-force-sud (EAC_LAUNCHERDIR set + explicit TITANIA_SYSCALL_DISPATCH=1): SUD forced on.
 *  4. --eos-eac-off (EAC_LAUNCHERDIR set + TITANIA_EAC=0): not EOS EAC, SUD remains active.
 */
#define WIN32_LEAN_AND_MEAN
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

static unsigned long win_to_linux_pid(DWORD win_pid)
{
    return (win_pid >= 8 && (win_pid & 3u) == 0) ? (unsigned long)((win_pid - 4u) / 4u) : (unsigned long)win_pid;
}

#if defined(__i386__)
static volatile LONG g_veh_hits = 0;
static volatile DWORD g_veh_code = 0;
static volatile uintptr_t g_veh_expect_eip = 0;
static volatile uintptr_t g_veh_resume_eip = 0;

static LONG CALLBACK i386_int80_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord && ep->ContextRecord &&
        (uintptr_t)ep->ContextRecord->Eip == g_veh_expect_eip) {
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        InterlockedIncrement(&g_veh_hits);
        ep->ContextRecord->Eip = (DWORD)g_veh_resume_eip;
        ep->ContextRecord->Eax = 0;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void check_sud_active(const char *tag)
{
    /* mov eax, 20 (SYS_getpid); int 0x80; ret */
    uint8_t *stub = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(stub != NULL, "%s: VirtualAlloc RWX failed", tag);
    if (!stub) return;

    stub[0] = 0xB8; stub[1] = 20; stub[2] = 0; stub[3] = 0; stub[4] = 0;
    stub[5] = 0xCD; stub[6] = 0x80;
    stub[7] = 0xC3;
    FlushInstructionCache(GetCurrentProcess(), stub, 8);

    PVOID h = AddVectoredExceptionHandler(1, i386_int80_veh);
    CHECK(h != NULL, "%s: AddVectoredExceptionHandler failed", tag);
    g_veh_hits = 0;
    g_veh_code = 0;
    g_veh_expect_eip = (uintptr_t)(stub + 5);
    g_veh_resume_eip = (uintptr_t)(stub + 7);

    typedef int (__cdecl *raw_fn_t)(void);
    (void)((raw_fn_t)(void *)stub)();

    CHECK(g_veh_hits == 1, "%s: i386 int 0x80 did not trap under SUD (hits=%ld)", tag, (long)g_veh_hits);
    CHECK(g_veh_code == STATUS_ACCESS_VIOLATION, "%s: wrong exception code 0x%08lx", tag, (unsigned long)g_veh_code);

    RemoveVectoredExceptionHandler(h);
    VirtualFree(stub, 0, MEM_RELEASE);
}

static void check_native_linux_getpid(const char *tag)
{
    /* mov eax, 20 (SYS_getpid); int 0x80; ret */
    uint8_t *stub = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(stub != NULL, "%s: VirtualAlloc RWX failed", tag);
    if (!stub) return;

    stub[0] = 0xB8; stub[1] = 20; stub[2] = 0; stub[3] = 0; stub[4] = 0;
    stub[5] = 0xCD; stub[6] = 0x80;
    stub[7] = 0xC3;
    FlushInstructionCache(GetCurrentProcess(), stub, 8);

    PVOID h = AddVectoredExceptionHandler(1, i386_int80_veh);
    CHECK(h != NULL, "%s: AddVectoredExceptionHandler failed", tag);
    g_veh_hits = 0;
    g_veh_code = 0;
    g_veh_expect_eip = (uintptr_t)(stub + 5);
    g_veh_resume_eip = (uintptr_t)(stub + 7);

    typedef int (__cdecl *raw_fn_t)(void);
    int got = ((raw_fn_t)(void *)stub)();
    unsigned long expect = win_to_linux_pid(GetCurrentProcessId());

    CHECK(g_veh_hits == 0, "%s: i386 int 0x80 unexpectedly trapped (hits=%ld code=0x%08lx)",
          tag, (long)g_veh_hits, (unsigned long)g_veh_code);
    CHECK(got > 0 && (unsigned long)got == expect,
          "%s: raw SYS_getpid returned %d (want host pid %lu)", tag, got, expect);

    RemoveVectoredExceptionHandler(h);
    VirtualFree(stub, 0, MEM_RELEASE);
}
#elif defined(__x86_64__)
static void check_sud_active(const char *tag)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    const uint8_t *ntclose = (const uint8_t *)(void *)GetProcAddress(nt, "NtClose");
    CHECK(ntclose != NULL, "%s: GetProcAddress(ntdll, NtClose) failed", tag);
    if (!ntclose || ntclose[0] != 0x4C || ntclose[1] != 0x8B || ntclose[2] != 0xD1 || ntclose[3] != 0xB8) {
        CHECK(0, "%s: unexpected NtClose prologue", tag);
        return;
    }
    uint32_t ssn = 0;
    memcpy(&ssn, ntclose + 4, 4);

    uint8_t *stub = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(stub != NULL, "%s: VirtualAlloc RWX failed", tag);
    if (!stub) return;

    /* mov r10, rcx; mov eax, ssn; syscall; ret */
    stub[0] = 0x4C; stub[1] = 0x8B; stub[2] = 0xD1;
    stub[3] = 0xB8;
    memcpy(stub + 4, &ssn, 4);
    stub[8] = 0x0F; stub[9] = 0x05;
    stub[10] = 0xC3;
    FlushInstructionCache(GetCurrentProcess(), stub, 11);

    typedef LONG (WINAPI *ntclose_fn_t)(HANDLE);
    LONG st = ((ntclose_fn_t)(void *)stub)((HANDLE)(uintptr_t)0x14401440u);
    CHECK((DWORD)st == 0xC0000008u, "%s: direct RWX NtClose syscall returned 0x%08lx (want STATUS_INVALID_HANDLE)",
          tag, (unsigned long)(DWORD)st);
    VirtualFree(stub, 0, MEM_RELEASE);
}

static void check_native_linux_getpid(const char *tag)
{
    uint8_t *stub = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(stub != NULL, "%s: VirtualAlloc RWX failed", tag);
    if (!stub) return;

    /* mov eax, 39 (x86_64 SYS_getpid); syscall; ret */
    stub[0] = 0xB8; stub[1] = 39; stub[2] = 0; stub[3] = 0; stub[4] = 0;
    stub[5] = 0x0F; stub[6] = 0x05;
    stub[7] = 0xC3;
    FlushInstructionCache(GetCurrentProcess(), stub, 8);

    typedef long (*raw_fn_t)(void);
    long got = ((raw_fn_t)(void *)stub)();
    unsigned long expect = win_to_linux_pid(GetCurrentProcessId());

    CHECK(got > 0 && (unsigned long)got == expect,
          "%s: raw SYS_getpid returned %ld (want host pid %lu)", tag, got, expect);
    VirtualFree(stub, 0, MEM_RELEASE);
}
#endif

static void check_win32_nt_calls_work(const char *tag)
{
    DWORD pid = GetCurrentProcessId();
    CHECK(pid >= 8, "%s: GetCurrentProcessId=%lu", tag, (unsigned long)pid);

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "%s: CreateEventA failed", tag);
    if (ev) {
        CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "%s: unsignaled event wait", tag);
        CHECK(SetEvent(ev) != 0, "%s: SetEvent failed", tag);
        CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0, "%s: signaled event wait", tag);
        CHECK(CloseHandle(ev) != 0, "%s: CloseHandle failed", tag);
    }

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *ntclose_fn_t)(HANDLE);
    ntclose_fn_t pNtClose = nt ? (ntclose_fn_t)(void *)GetProcAddress(nt, "NtClose") : NULL;
    CHECK(pNtClose != NULL, "%s: GetProcAddress(ntdll, NtClose) failed", tag);
    if (pNtClose) {
        LONG st = pNtClose((HANDLE)(uintptr_t)0x14401440u);
        CHECK((DWORD)st == 0xC0000008u, "%s: ntdll!NtClose returned 0x%08lx (want STATUS_INVALID_HANDLE)",
              tag, (unsigned long)(DWORD)st);
    }
}

static void spawn_eos_grandchild(void)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 32];
    CHECK(GetModuleFileNameA(NULL, exe, MAX_PATH) > 0, "GetModuleFileNameA failed");
    if (!exe[0]) return;
    snprintf(cmd, sizeof cmd, "\"%s\" --eos-grandchild", exe);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;

    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA(--eos-grandchild) failed (err=%lu)", (unsigned long)GetLastError());
    if (!ok) return;

    DWORD wr = WaitForSingleObject(pi.hProcess, 15000);
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CHECK(wr == WAIT_OBJECT_0 && ec == 0, "grandchild failed (wait=%lu exit=%lu)",
          (unsigned long)wr, (unsigned long)ec);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *mode = (argc >= 2) ? argv[1] : "--normal";
    if (strcmp(mode, "--normal") == 0) {
        check_sud_active("normal");
        check_win32_nt_calls_work("normal");
    } else if (strcmp(mode, "--eos-child") == 0) {
        check_native_linux_getpid("eos-child");
        check_win32_nt_calls_work("eos-child");
        spawn_eos_grandchild();
    } else if (strcmp(mode, "--eos-grandchild") == 0) {
        check_native_linux_getpid("eos-grandchild");
        check_win32_nt_calls_work("eos-grandchild");
    } else if (strcmp(mode, "--eos-force-sud") == 0) {
        check_sud_active("eos-force-sud");
        check_win32_nt_calls_work("eos-force-sud");
    } else if (strcmp(mode, "--eos-eac-off") == 0) {
        check_sud_active("eos-eac-off");
        check_win32_nt_calls_work("eos-eac-off");
    } else {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 2;
    }

    if (!g_fail && argc < 2) printf("TEST_P0_BODYCAM_EAC_P3_1440 OK\n");
    return g_fail ? 1 : 0;
}
