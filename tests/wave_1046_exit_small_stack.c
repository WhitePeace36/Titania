/* Wave 1046 regression test (Black Ops 4 exit crash): NtTerminateProcess(-1, 42) called on a 16 KiB stack the program
 * made itself (as BO4's kill stub on a heap block). The runtime's teardown (CRT flush, registry save, shortcuts) must
 * not run on that stack: the child's stack lies at the top of a shared mapping, a 124 KiB canary zone below it and a
 * PAGE_NOACCESS page below that; the parent checks the exit code, the canary and that the child's registry write
 * persisted. Mode "race": another thread faults on an unmapped page over and over (a VEH continues it) while the
 * process ends: the exit code stays 42 (bug: faults during the exit went through VEH/KUED, a storm of host faults,
 * then a fatal SIGSEGV). */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define MAP_SIZE (144u * 1024u)
#define STACK_SIZE (16u * 1024u)
#define GUARD 4096u
#define CANARY 0xA5
#define KEY "Software\\TitaniaTests\\Wave1046"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static volatile LONG race_faults;
static int race_ok;
static LONG CALLBACK race_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&race_faults);
#ifdef _WIN64
    ep->ContextRecord->Rax = (DWORD64)(ULONG_PTR)&race_ok;   /* the load runs again, from readable memory */
#else
    ep->ContextRecord->Eax = (DWORD)(ULONG_PTR)&race_ok;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
static DWORD WINAPI race_thread(void *bad)
{
    for (;;) {
        void *p = bad;
        int v;
#ifdef _WIN64
        __asm__ volatile("movl (%%rax), %0" : "=r"(v), "+a"(p) : : "memory");
#else
        __asm__ volatile("movl (%%eax), %0" : "=r"(v), "+a"(p) : : "memory");
#endif
        (void)v;
    }
    return 0;
}

static int child(const char *map_name, int race)
{
    HKEY k;
    DWORD pid = GetCurrentProcessId(), old;
    if (RegCreateKeyExA(HKEY_CURRENT_USER, KEY, 0, NULL, 0, KEY_SET_VALUE, NULL, &k, NULL)) return 2;
    LONG e = RegSetValueExA(k, "pid", 0, REG_DWORD, (const BYTE *)&pid, sizeof pid);
    RegCloseKey(k);
    if (e) return 3;
    HANDLE m = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, map_name);
    BYTE *base = m ? (BYTE *)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, MAP_SIZE) : NULL;
    if (!base || !VirtualProtect(base, GUARD, PAGE_NOACCESS, &old)) return 4;
    void *fn = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtTerminateProcess");
    if (!fn) return 5;
    if (race) {
        /* reserved and never freed (bug: a freed range, which the new thread's own memory could take: no fault came, and the
         * loop below never ended) */
        BYTE *bad = (BYTE *)VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
        if (!bad || !AddVectoredExceptionHandler(1, race_veh)) return 6;
        HANDLE t = CreateThread(NULL, 0, race_thread, bad, 0, NULL);
        if (!t) return 7;
        for (ULONGLONG end = GetTickCount64() + 20000; InterlockedCompareExchange(&race_faults, 0, 0) < 16; Sleep(1))
            if (GetTickCount64() > end) return 8;
    }
    void *top = base + MAP_SIZE - 64;
#ifdef _WIN64
    __asm__ volatile("movq %1, %%rsp\n\t"
                     "subq $0x20, %%rsp\n\t"
                     "movq $-1, %%rcx\n\t"
                     "movl $42, %%edx\n\t"
                     "call *%0\n\t"
                     "ud2" :: "a"(fn), "D"(top) : "memory");
#else
    __asm__ volatile("movl %1, %%esp\n\t"
                     "pushl $42\n\t"
                     "pushl $-1\n\t"
                     "call *%0\n\t"
                     "ud2" :: "a"(fn), "D"(top) : "memory");
#endif
    return 1;
}

static void run_child(const char *mode)
{
    char exe[MAX_PATH], name[64], cmd[MAX_PATH + 128];
    snprintf(name, sizeof name, "Local\\wave1046_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, MAP_SIZE, name);
    BYTE *base = m ? (BYTE *)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, MAP_SIZE) : NULL;
    CHECK(base != NULL);
    if (!base) return;
    memset(base, CANARY, MAP_SIZE - STACK_SIZE);
    RegDeleteKeyA(HKEY_CURRENT_USER, KEY);
    DWORD n = GetModuleFileNameA(NULL, exe, sizeof exe);
    CHECK(n > 0 && n < sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" %s %s", exe, mode, name);
    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    BOOL ok = CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok);
    if (ok) {
        DWORD code = 0;
        CHECK(WaitForSingleObject(pi.hProcess, 30000) == WAIT_OBJECT_0);
        CHECK(GetExitCodeProcess(pi.hProcess, &code));
        if (code != 42) printf("  %s: exit code %#lx\n", mode, (unsigned long)code);
        CHECK(code == 42);
        size_t bad = 0;
        for (size_t i = GUARD; i < MAP_SIZE - STACK_SIZE; i++) bad += base[i] != CANARY;
        if (bad) printf("  %s: %zu bytes below the program's stack overwritten\n", mode, bad);
        CHECK(bad == 0);
        HKEY k;
        DWORD v = 0, len = sizeof v, type = 0;
        CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, KEY, 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS);
        CHECK(RegQueryValueExA(k, "pid", NULL, &type, (BYTE *)&v, &len) == ERROR_SUCCESS);
        CHECK(type == REG_DWORD && v == pi.dwProcessId);
        RegCloseKey(k);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    RegDeleteKeyA(HKEY_CURRENT_USER, KEY);
    UnmapViewOfFile(base);
    CloseHandle(m);
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "child")) return child(argv[2], 0);
    if (argc > 2 && !strcmp(argv[1], "race")) return child(argv[2], 1);
    run_child("child");
    run_child("race");
    if (fails) { printf("WAVE_1046 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1046 OK\n");
    return 0;
}
