/* Calls into another process (RM-1), whatever that process is doing: created suspended, starting, every thread of it
 * suspended (NtSuspendProcess), its broker slow to answer, ending. They work, or they fail as on Windows 11; never now and
 * then, never after a time limit, never half and reported as success.
 *   (no argument) all of it; an argument "Z:..." : the child is that program (the other architecture's; memory and threads only)
 *   bases: prints where the system DLLs lie; tests/run_tests.sh compares starts with a different address space
 *   look:  with TITANIA_TEST_LOOK_DELAY set: the child gets on and ends while we look at it
 *   slow:  with TITANIA_TEST_HB_BUSY set: the child's broker serves its first request late
 * Suspend counts: Wine ntdll exception.c test_suspend_process, passes on Windows 11 10.0.26100 (tests/conformance). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

typedef LONG NTSTATUS_;
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

/* shared with the child, 32 or 64 bits */
struct shared {
    volatile LONG count, spin_tid, wait_tid, apc_user, apc_nt, quit, ready;
    LONG pad;
    volatile uint64_t apc_args[3], fn_apc, fn_apc3, page, bases[4];
};
static struct shared *sh;
static char self[MAX_PATH], prog[MAX_PATH], map_name[64];
static const char *const core[4] = { "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll" };

static NTSTATUS_ (WINAPI *pSuspendProcess)(HANDLE), (WINAPI *pResumeProcess)(HANDLE);
static NTSTATUS_ (WINAPI *pSuspendThread)(HANDLE, ULONG *), (WINAPI *pResumeThread)(HANDLE, ULONG *);
static NTSTATUS_ (WINAPI *pQueueApc)(HANDLE, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR);
static NTSTATUS_ (WINAPI *pMapView)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, ULONG);
static NTSTATUS_ (WINAPI *pUnmapView)(HANDLE, void *);
static NTSTATUS_ (WINAPI *pQueryProcess)(HANDLE, ULONG, void *, ULONG, ULONG *);

static void CALLBACK child_apc(ULONG_PTR a) { if (a == 0x1234) InterlockedIncrement(&sh->apc_user); }
static void CALLBACK child_apc3(ULONG_PTR a, ULONG_PTR b, ULONG_PTR c)
{
    sh->apc_args[0] = a; sh->apc_args[1] = b; sh->apc_args[2] = c;
    InterlockedIncrement(&sh->apc_nt);
}
static DWORD WINAPI child_wait(void *arg)
{
    (void)arg;
    sh->wait_tid = (LONG)GetCurrentThreadId();
    while (!sh->quit) SleepEx(50, TRUE);
    return 0;
}
/* the main thread counts, another one waits alertably */
static int child(const char *what)
{
    if (!strcmp(what, "exit")) return 7;
    sh->fn_apc = (uint64_t)(ULONG_PTR)child_apc; sh->fn_apc3 = (uint64_t)(ULONG_PTR)child_apc3;
    sh->page = (uint64_t)(ULONG_PTR)VirtualAlloc(NULL, 0x200000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    for (int i = 0; i < 4; i++) sh->bases[i] = (uint64_t)(ULONG_PTR)LoadLibraryA(core[i]);
    sh->spin_tid = (LONG)GetCurrentThreadId();
    HANDLE t = CreateThread(NULL, 0, child_wait, NULL, 0, NULL);
    while (!sh->wait_tid) Sleep(1);
    sh->ready = 1;
    while (!sh->quit) { InterlockedIncrement(&sh->count); Sleep(1); }
    WaitForSingleObject(t, INFINITE);
    return 7;
}

static BOOL start(const char *program, const char *what, DWORD flags, PROCESS_INFORMATION *pi)
{
    STARTUPINFOA si = { sizeof si };
    char cmd[2 * MAX_PATH + 100];
    snprintf(cmd, sizeof cmd, "\"%s\" child %s %s", program, map_name, what);
    memset(sh, 0, sizeof *sh);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, flags, NULL, NULL, &si, pi);
    CHECK(ok);
    return ok;
}
static void finish(PROCESS_INFORMATION *pi)
{
    DWORD code = 0;
    sh->quit = 1;
    CHECK(WaitForSingleObject(pi->hProcess, 60000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(pi->hProcess, &code) && code == 7);
    CloseHandle(pi->hThread); CloseHandle(pi->hProcess);
}
static BOOL wait_for(volatile LONG *v) { for (int i = 0; i < 60000 && !*v; i++) Sleep(1); return *v != 0; }
static BOOL counting(DWORD ms) { LONG c = sh->count; for (DWORD i = 0; i < ms; i++) { if (sh->count != c) return TRUE; Sleep(1); } return FALSE; }

/* every call on memory; still: nothing in p runs, so what is given back stays free */
static void memory_calls(HANDLE p, BOOL still)
{
    MEMORY_BASIC_INFORMATION m; SIZE_T n; DWORD old = 0, v = 0x11223344, r = 0;
    BYTE *a = VirtualAllocEx(p, NULL, 0x3000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(a != NULL);
    if (!a) return;
    n = 0; CHECK(WriteProcessMemory(p, a + 0xffe, &v, 4, &n) && n == 4);
    n = 0; CHECK(ReadProcessMemory(p, a + 0xffe, &r, 4, &n) && n == 4 && r == v);
    CHECK(VirtualProtectEx(p, a, 0x1000, PAGE_READONLY, &old) && old == PAGE_READWRITE);
    CHECK(VirtualQueryEx(p, a, &m, sizeof m) == sizeof m && m.Protect == PAGE_READONLY && m.RegionSize == 0x1000 && m.State == MEM_COMMIT);
    CHECK(VirtualFreeEx(p, a, 0, MEM_RELEASE));
    CHECK(VirtualQueryEx(p, a, &m, sizeof m) == sizeof m && (!still || m.State == MEM_FREE));
    HANDLE s = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x10000, NULL);
    DWORD *view = MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0);
    CHECK(view != NULL);
    void *rv = NULL; SIZE_T vs = 0; LARGE_INTEGER off = { .QuadPart = 0 };
    CHECK(pMapView(s, p, &rv, 0, 0, &off, &vs, 2 /* ViewUnmap */, 0, PAGE_READWRITE) == 0 && rv && vs == 0x10000);
    if (view && rv) {
        v = 0x55667788; CHECK(WriteProcessMemory(p, (BYTE *)rv + 16, &v, 4, &n) && view[4] == v);
        CHECK(pUnmapView(p, rv) == 0);
        if (still) CHECK(pUnmapView(p, rv) == (NTSTATUS_)0xC0000019);   /* STATUS_NOT_MAPPED_VIEW */
    }
    if (view) UnmapViewOfFile(view);
    CloseHandle(s);
    ULONG_PTR pbi[6] = { 0 }; ULONG len = 0;
    CHECK(pQueryProcess(p, 0 /* ProcessBasicInformation */, pbi, sizeof pbi, &len) == 0 && pbi[4] == GetProcessId(p));
}
/* the system DLLs are where they are here: patches and injectors rely on it */
static void core_calls(HANDLE p)
{
    for (int i = 0; i < 3; i++) {
        BYTE *mine = (BYTE *)GetModuleHandleA(core[i]);
        const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(mine + ((IMAGE_DOS_HEADER *)mine)->e_lfanew);
        const IMAGE_DATA_DIRECTORY *d = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        IMAGE_EXPORT_DIRECTORY e = { 0 }, *own = (IMAGE_EXPORT_DIRECTORY *)(mine + d->VirtualAddress);
        BYTE hdr[2] = { 0 }; SIZE_T n = 0;
        CHECK(ReadProcessMemory(p, mine, hdr, 2, &n) && n == 2 && hdr[0] == 'M' && hdr[1] == 'Z');
        /* bug: ERROR_PARTIAL_COPY for the export directory of a DLL whose exports the child had not looked at yet */
        CHECK(ReadProcessMemory(p, own, &e, sizeof e, &n) && n == sizeof e && e.NumberOfNames == own->NumberOfNames && e.NumberOfNames);
    }
#ifdef _WIN64
    BYTE *nc = (BYTE *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtClose"), b = nc[0], r = 0; DWORD old = 0, old2; SIZE_T n;
    CHECK(VirtualProtectEx(p, nc, 1, PAGE_EXECUTE_READWRITE, &old));
    CHECK(WriteProcessMemory(p, nc, &b, 1, &n) && n == 1);
    CHECK(VirtualProtectEx(p, nc, 1, old, &old2));
    CHECK(ReadProcessMemory(p, nc, &r, 1, &n) && r == b);
#endif
}
static void context_calls(HANDLE t)
{
#ifdef _WIN64
    __attribute__((aligned(16))) CONTEXT c;
    memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    CHECK(GetThreadContext(t, &c) && c.Rip && c.Rsp);
#else
    CONTEXT c;
    memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    CHECK(GetThreadContext(t, &c) && c.Eip && c.Esp);
#endif
    CHECK(SetThreadContext(t, &c));
}

static void test_created_suspended(const char *program, BOOL same_arch)
{
    PROCESS_INFORMATION pi;
    if (!start(program, "idle", CREATE_SUSPENDED, &pi)) return;
    memory_calls(pi.hProcess, TRUE);
    if (same_arch) {
        core_calls(pi.hProcess);
        context_calls(pi.hThread);
        HANDLE t = CreateRemoteThread(pi.hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetCurrentProcessId"), NULL, CREATE_SUSPENDED, NULL);
        CHECK(t != NULL);
        if (t) { CHECK(ResumeThread(t) == 1); CloseHandle(t); }
    }
    CHECK(SuspendThread(pi.hThread) == 1);
    CHECK(ResumeThread(pi.hThread) == 2);
    CHECK(sh->ready == 0);
    /* NtResumeProcess takes one off every thread's count: it starts the child as well */
    CHECK(pResumeProcess(pi.hProcess) == 0);
    CHECK(wait_for(&sh->ready));
    finish(&pi);
}
static void test_starting(const char *program, BOOL same_arch)
{
    PROCESS_INFORMATION pi;
    for (int i = 0; i < 3; i++) {
        if (!start(program, "idle", 0, &pi)) return;
        memory_calls(pi.hProcess, FALSE);
        if (same_arch) core_calls(pi.hProcess);
        DWORD c = SuspendThread(pi.hThread);
        CHECK(c == 0);
        CHECK(ResumeThread(pi.hThread) == 1);
        CHECK(wait_for(&sh->ready));
        finish(&pi);
    }
}
static void test_all_suspended(const char *program, BOOL same_arch)
{
    PROCESS_INFORMATION pi; ULONG c = 99;
    if (!start(program, "idle", 0, &pi)) return;
    CHECK(wait_for(&sh->ready));
    HANDLE w = OpenThread(THREAD_ALL_ACCESS, FALSE, (DWORD)sh->wait_tid);
    CHECK(w != NULL);
    CHECK(pSuspendProcess(NULL) == (NTSTATUS_)0xC0000008);   /* STATUS_INVALID_HANDLE */
    /* a SuspendThread is ended by NtResumeProcess */
    CHECK(pSuspendThread(pi.hThread, &c) == 0 && c == 0);
    CHECK(pResumeProcess(pi.hProcess) == 0);
    CHECK(counting(60000));
    /* bug: the whole process was stopped (SIGSTOP): nothing in it answered, each of these calls waited and failed */
    CHECK(pSuspendProcess(pi.hProcess) == 0);
    CHECK(!counting(100));
    memory_calls(pi.hProcess, TRUE);
    CHECK(pSuspendThread(pi.hThread, &c) == 0 && c == 1);
    CHECK(pResumeThread(pi.hThread, &c) == 0 && c == 2);
    CHECK(pSuspendThread(w, &c) == 0 && c == 1);
    CHECK(pResumeThread(w, &c) == 0 && c == 2);
    if (same_arch) {
        core_calls(pi.hProcess);
        context_calls(pi.hThread); context_calls(w);
        HANDLE d = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), pi.hProcess, &d, 0, FALSE, DUPLICATE_SAME_ACCESS) && d);
        HANDLE t = CreateRemoteThread(pi.hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetCurrentProcessId"), NULL, CREATE_SUSPENDED, NULL);
        DWORD code = 0;
        CHECK(t != NULL);
        /* an APC waits until its thread runs again */
        CHECK(QueueUserAPC((PAPCFUNC)(ULONG_PTR)sh->fn_apc, w, 0x1234) != 0);
        CHECK(pQueueApc(w, (void *)(ULONG_PTR)sh->fn_apc3, 11, 22, 33) == 0);
        Sleep(60);
        CHECK(sh->apc_user == 0 && sh->apc_nt == 0);
        /* the counts nest */
        CHECK(pSuspendProcess(pi.hProcess) == 0);
        CHECK(pResumeProcess(pi.hProcess) == 0);
        CHECK(!counting(100));
        CHECK(pResumeProcess(pi.hProcess) == 0);
        CHECK(counting(60000));
        CHECK(wait_for(&sh->apc_user) && wait_for(&sh->apc_nt));
        CHECK(sh->apc_user == 1 && sh->apc_nt == 1 && sh->apc_args[0] == 11 && sh->apc_args[1] == 22 && sh->apc_args[2] == 33);
        if (t) {   /* (suspended once by us and once by the second NtSuspendProcess, resumed twice by NtResumeProcess) */
            CHECK(WaitForSingleObject(t, 60000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == pi.dwProcessId);
            CloseHandle(t);
        }
        /* bug: ERROR_NOT_SUPPORTED for a thread that runs */
        CHECK(QueueUserAPC((PAPCFUNC)(ULONG_PTR)sh->fn_apc, w, 0x1234) != 0);
        for (int i = 0; i < 60000 && sh->apc_user < 2; i++) Sleep(1);
        CHECK(sh->apc_user == 2);
    } else {
        CHECK(pResumeProcess(pi.hProcess) == 0);
        CHECK(counting(60000));
    }
    finish(&pi);
    /* an ended thread, an ended process */
    SetLastError(0);
    CHECK(QueueUserAPC((PAPCFUNC)(ULONG_PTR)0x1000, w, 0) == 0 && GetLastError() == ERROR_GEN_FAILURE);
    CloseHandle(w);
}
/* a process that ends at that moment: each call works or fails, what it says is true, and none waits for ever */
static void test_ending(void)
{
    static BYTE big[0x200000], back[0x200000];
    memset(big, 0xA5, sizeof big);
    for (int i = 0; i < 6; i++) {
        PROCESS_INFORMATION pi; DWORD code = 0;
        if (!start(self, i & 1 ? "idle" : "exit", 0, &pi)) return;
        if (i & 1) { CHECK(wait_for(&sh->ready)); sh->quit = 1; }
        void *page = (void *)(ULONG_PTR)sh->page;
        for (int k = 0; WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT && k < 100000; k++) {
            SIZE_T n; MEMORY_BASIC_INFORMATION m; DWORD v = 0x01020304, r = 0;
            BYTE *a = VirtualAllocEx(pi.hProcess, NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (a) {
                BOOL wr = WriteProcessMemory(pi.hProcess, a, &v, 4, &n);
                if (wr) CHECK(n == 4);
                if (ReadProcessMemory(pi.hProcess, a, &r, 4, &n)) CHECK(n == 4 && (!wr || r == v));
                VirtualQueryEx(pi.hProcess, a, &m, sizeof m);
                VirtualFreeEx(pi.hProcess, a, 0, MEM_RELEASE);
            }
            if (page) {
                BOOL wr = WriteProcessMemory(pi.hProcess, page, big, sizeof big, &n);
                if (wr) CHECK(n == sizeof big);
                n = 0;
                BOOL rd = ReadProcessMemory(pi.hProcess, page, back, sizeof back, &n);
                if (rd) CHECK(n == sizeof back && (!wr || !memcmp(back, big, sizeof back)));
                else CHECK(n < sizeof back);
            }
            DWORD s = SuspendThread(pi.hThread);
            if (s != (DWORD)-1) CHECK(ResumeThread(pi.hThread) != (DWORD)-1);
            if (!pSuspendProcess(pi.hProcess)) pResumeProcess(pi.hProcess);
        }
        CHECK(WaitForSingleObject(pi.hProcess, 60000) == WAIT_OBJECT_0);
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 7);
        SIZE_T n = 1; BYTE b;
        CHECK(VirtualAllocEx(pi.hProcess, NULL, 0x1000, MEM_COMMIT, PAGE_READWRITE) == NULL);
        CHECK(!ReadProcessMemory(pi.hProcess, GetModuleHandleA("ntdll.dll"), &b, 1, &n));
        CHECK(!WriteProcessMemory(pi.hProcess, page ? page : (void *)0x10000, big, 1, &n));
        CHECK(SuspendThread(pi.hThread) == (DWORD)-1);
        CHECK(pSuspendProcess(pi.hProcess) == (NTSTATUS_)0xC000010A);   /* STATUS_PROCESS_IS_TERMINATING */
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
}
/* bug: an answer that took more than 5 s was ERROR_ACCESS_DENIED, though the child did what was asked */
static void test_slow(void)
{
    PROCESS_INFORMATION pi;
    if (!start(self, "idle", CREATE_SUSPENDED, &pi)) return;
    memory_calls(pi.hProcess, TRUE);
    CHECK(ResumeThread(pi.hThread) == 1);
    CHECK(wait_for(&sh->ready));
    finish(&pi);
}
/* bug: what a child had published was read before it was found dead, not again: CreateProcess gave thread id 0 */
static void test_look(void)
{
    PROCESS_INFORMATION pi; ULONG_PTR pbi[6] = { 0 };
    if (!start(self, "exit", 0, &pi)) return;
    CHECK(pi.dwThreadId != 0 && GetThreadId(pi.hThread) == pi.dwThreadId);
    CHECK(pQueryProcess(pi.hProcess, 0, pbi, sizeof pbi, NULL) == 0 && pbi[1] != 0);   /* PebBaseAddress: kept by an ended process */
    finish(&pi);
}

int main(int argc, char **argv)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "bases")) {
        for (int i = 0; i < 4; i++) printf("%s %p ", core[i], (void *)LoadLibraryA(core[i]));
        printf("\n");
        return 0;
    }
    if (argc > 3 && !strcmp(argv[1], "child")) {
        HANDLE h = OpenFileMappingA(FILE_MAP_WRITE, FALSE, argv[2]);
        sh = MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0);
        return sh ? child(argv[3]) : 99;
    }
    pSuspendProcess = (void *)GetProcAddress(nt, "NtSuspendProcess"); pResumeProcess = (void *)GetProcAddress(nt, "NtResumeProcess");
    pSuspendThread = (void *)GetProcAddress(nt, "NtSuspendThread"); pResumeThread = (void *)GetProcAddress(nt, "NtResumeThread");
    pQueueApc = (void *)GetProcAddress(nt, "NtQueueApcThread"); pQueryProcess = (void *)GetProcAddress(nt, "NtQueryInformationProcess");
    pMapView = (void *)GetProcAddress(nt, "NtMapViewOfSection"); pUnmapView = (void *)GetProcAddress(nt, "NtUnmapViewOfSection");
    snprintf(map_name, sizeof map_name, "Local\\remote_state_1440_%lu", GetCurrentProcessId());
    HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof *sh, map_name);
    sh = MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0);
    if (!sh) { printf("no shared page\n"); return 1; }
    GetModuleFileNameA(NULL, self, sizeof self);
    const char *cross = argc > 1 && strcmp(argv[1], "slow") && strcmp(argv[1], "look") ? argv[1] : NULL;
    snprintf(prog, sizeof prog, "%s", cross ? cross : self);
    if (argc > 1 && !cross) { if (!strcmp(argv[1], "slow")) test_slow(); else test_look(); }
    else {
        test_created_suspended(prog, !cross);
        test_starting(prog, !cross);
        test_all_suspended(prog, !cross);
        if (!cross) test_ending();
    }
    printf(fails ? "REMOTE_STATE_1440 FAIL\n" : "REMOTE_STATE_1440 OK\n");
    return fails != 0;
}
