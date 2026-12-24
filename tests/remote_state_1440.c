/* Calls into another process (RM-1), whatever that process is doing: created suspended, starting, every thread of it
 * suspended (NtSuspendProcess), its broker slow to answer, ending. They work, or they fail as on Windows 11; never now and
 * then, never after a time limit, never half and reported as success.
 *   (no argument) all of it; an argument "Z:..." : the child is that program (the other architecture's; memory and threads only)
 *   bases: prints where the system DLLs lie and what Linux calls the process; tests/run_tests.sh compares starts with a
 *          different address space
 *   quick ["Z:..."]: with TITANIA_TEST_HB_ACCEPT_DELAY=400 set (each answer takes 400 ms): what needs no answer is quick
 *   reads, or its halves reads-guard and reads-noaccess ["Z:..."]: the same for reads that fail
 *   monitor: with TITANIA_TEST_HB_ACCEPT_DELAY=1800 set: a slow process does not keep the end of another one back
 *   look:  with TITANIA_TEST_LOOK_DELAY set: the child gets on and ends while we look at it
 *   slow:  with TITANIA_TEST_HB_BUSY set: the child's broker serves its first request late
 *   dlls:  with TITANIA_TEST_SLOW_DLL=<a DLL>: what another process reads of a DLL while and after the child loads it
 *   early: with TITANIA_TEST_DIR_RACE=win32u: a process's broker still builds an export directory for another one when its program begins
 *   late-stopped, -threads, -process, -debugger, -new, -memory: with TITANIA_TEST_HB_WORK_DELAY=200, its STOPME/CONTME lines obeyed (tests/run_tests.sh): a call that failed because
 *          the child was stopped from Linux for 350 ms is not done afterwards
 *   gen:   its STOPME/CONTME lines obeyed: a failed read is not remembered longer than it is true
 *   keep:  with TITANIA_TEST_HB_ACCEPT_DELAY=40: queries do not connect to the child each time
 *   ended: with TITANIA_TEST_HB_WORK_DELAY=200: calls that end the process they are made on, before it can answer
 *   closed: with TITANIA_TEST_HB_SENT_DELAY=30: what DuplicateHandle took out of a process or put into it is not held there after
 *          the call
 *   foreign: with TITANIA_TEST_HB_FOREIGN=1 (every other process counts as another Titania's; 2: found out only after its request was taken): a refusal
 *          is not asked again and is no success
 * Suspend counts: Wine ntdll exception.c test_suspend_process, passes on Windows 11 10.0.26100 (tests/conformance). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include "linux_id.h"

typedef LONG NTSTATUS_;
static volatile LONG fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); InterlockedIncrement(&fails); } } while (0)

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
static NTSTATUS_ (WINAPI *pCreateThreadEx)(HANDLE *, ACCESS_MASK, void *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, void *);
static NTSTATUS_ (WINAPI *pCreateUserThread)(HANDLE, void *, BOOLEAN, ULONG, SIZE_T, SIZE_T, void *, void *, HANDLE *, void *);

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
static NTSTATUS_ (WINAPI *pSetProcess)(HANDLE, ULONG, void *, ULONG);
/* the settings another process may set, on p: v is what they should be (first: those the parent sets, then the child) */
struct settings { DWORD cls, boost_off, io, page, ctl, state, ws_flags; SIZE_T mn, mx; };
static const struct settings by_parent = { HIGH_PRIORITY_CLASS, TRUE, 1, 2, 1, 1, QUOTA_LIMITS_HARDWS_MIN_ENABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE, 1 << 20, 4 << 20 },
                             by_child = { BELOW_NORMAL_PRIORITY_CLASS, FALSE, 0, 3, 1, 0, QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_ENABLE, 2 << 20, 8 << 20 };
#define QUICK(c) do { ULONGLONG t0_ = GetTickCount64(); CHECK(c); t0_ = GetTickCount64() - t0_; \
    if (t0_ >= 300) { printf("FAIL line %d: %llu ms: %s\n", __LINE__, t0_, #c); fails++; } } while (0)
static void set_settings(HANDLE p, const struct settings *v)
{
    PROCESS_POWER_THROTTLING_STATE t = { PROCESS_POWER_THROTTLING_CURRENT_VERSION, v->ctl, v->state };
    ULONG io = v->io, page = v->page;
    QUICK(SetPriorityClass(p, v->cls));
    QUICK(SetProcessPriorityBoost(p, (BOOL)v->boost_off));
    QUICK(pSetProcess(p, 33 /* ProcessIoPriority */, &io, 4) == 0);
    QUICK(pSetProcess(p, 39 /* ProcessPagePriority */, &page, 4) == 0);
    QUICK(pSetProcess(p, 77 /* ProcessPowerThrottlingState */, &t, sizeof t) == 0);
    QUICK(SetProcessWorkingSetSizeEx(p, v->mn, v->mx, v->ws_flags));
}
/* ProcessExtendedBasicInformation (a 32-bit program gets no BasePriority in the short one) */
static LONG base_priority(HANDLE p)
{
    ULONG_PTR e[8] = { sizeof e };
    CHECK(pQueryProcess(p, 0, e, sizeof e, NULL) == 0);
    return (LONG)e[4];
}
static void check_settings(HANDLE p, const struct settings *v)
{
    PROCESS_POWER_THROTTLING_STATE t = { 0 };
    ULONG io = 9, page = 9; BOOL b = 9; SIZE_T mn = 0, mx = 0; DWORD f = 0;
    QUICK(GetPriorityClass(p) == v->cls);
    CHECK(base_priority(p) == (v->cls == HIGH_PRIORITY_CLASS ? 13 : 6));   /* bug: that of the process that asks (its affinity is asked for: not quick) */
    QUICK(GetProcessPriorityBoost(p, &b) && (DWORD)b == v->boost_off);
    QUICK(pQueryProcess(p, 33, &io, 4, NULL) == 0 && io == v->io);
    QUICK(pQueryProcess(p, 39, &page, 4, NULL) == 0 && page == v->page);
    QUICK(pQueryProcess(p, 77, &t, sizeof t, NULL) == 0 && t.ControlMask == v->ctl && t.StateMask == v->state);
    QUICK(GetProcessWorkingSetSizeEx(p, &mn, &mx, &f) && mn == v->mn && mx == v->mx && f == v->ws_flags);
}
static DWORD WINAPI child_77(void *arg) { (void)arg; while (!sh->count) Sleep(1); return 77; }
static int images(HANDLE p, ULONG_PTR *out, int max);
/* win32u's export directory of the process sh->pad, read while that process starts: the same bytes as ours */
static int read_early(void)
{
    static unsigned char d[1 << 20];
    static ULONG_PTR img[1000];
    SIZE_T n; HANDLE p; int got = 0;
    LoadLibraryA("user32.dll");
    const unsigned char *w = (const unsigned char *)GetModuleHandleA("win32u.dll");
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(w + ((const IMAGE_DOS_HEADER *)w)->e_lfanew);
    const IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (dir.Size < 10000 || dir.Size > sizeof d) return 8;
    sh->ready = 1;
    while (!sh->pad) if (sh->quit) return 8; else Sleep(1);
    if (!(p = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | SYNCHRONIZE, FALSE, (DWORD)sh->pad))) return 9;
    while (!got && WaitForSingleObject(p, 1) == WAIT_TIMEOUT)
        for (int i = images(p, img, 1000); i-- && !got; ) {
            IMAGE_NT_HEADERS h;   /* win32u may stand elsewhere there: known by its size and directory */
            got = ReadProcessMemory(p, (void *)(img[i] + ((const IMAGE_DOS_HEADER *)w)->e_lfanew), &h, sizeof h, &n) && h.Signature == IMAGE_NT_SIGNATURE &&
                  h.OptionalHeader.SizeOfImage == nt->OptionalHeader.SizeOfImage && !memcmp(&h.OptionalHeader.DataDirectory[0], &dir, sizeof dir) &&
                  ReadProcessMemory(p, (void *)(img[i] + dir.VirtualAddress), d, dir.Size, &n) && n == dir.Size;
        }
    CloseHandle(p);
    return !got ? 10 : memcmp(d, w + dir.VirtualAddress, dir.Size) ? 11 : 7;
}
/* the main thread counts, another one waits alertably */
static int child(const char *what)
{
    if (!strcmp(what, "exit")) return 7;
    if (!strcmp(what, "nap")) { sh->spin_tid = 1; while (!sh->pad) Sleep(1); return 7; }
    if (!strcmp(what, "end77")) {
        HANDLE e = CreateThread(NULL, 0, child_77, NULL, 0, (DWORD *)&sh->wait_tid);
        sh->ready = e != NULL;
        while (!sh->quit) Sleep(1);
        return 7;
    }
    if (!strcmp(what, "boost")) {   /* as recorded (sweep157 suspended_child): the class, and 1 for the boost of process and thread */
        BOOL a = 9, b = 9;
        GetProcessPriorityBoost(GetCurrentProcess(), &a); GetThreadPriorityBoost(GetCurrentThread(), &b);
        return (int)(GetPriorityClass(GetCurrentProcess()) | (a == 1 && b == 1));
    }
    if (!strncmp(what, "load:", 5)) {   /* the exports of these DLLs are not looked at here */
        char list[200]; snprintf(list, sizeof list, "%s", what + 5);
        sh->ready = 1;
        while (!sh->count) Sleep(1);
        int n = 0;
        for (char *d = strtok(list, ","); d && n < 4; d = strtok(NULL, ",")) sh->bases[n++] = (uint64_t)(ULONG_PTR)LoadLibraryA(d);
        sh->wait_tid = 1;
        while (!sh->quit) Sleep(1);
        return 7;
    }
    if (!strcmp(what, "open")) {   /* reserves; later: committed without access, then opened, never touched */
        void *a = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_NOACCESS); DWORD old;
        sh->page = (uint64_t)(ULONG_PTR)a;
        sh->ready = 1;
        while (!sh->count) Sleep(1);
        sh->pad = VirtualAlloc(a, 0x10000, MEM_COMMIT, PAGE_NOACCESS) && VirtualProtect(a, 0x10000, PAGE_READWRITE, &old);
        sh->wait_tid = 1;
        while (!sh->quit) Sleep(1);
        return 7;
    }
    if (!strcmp(what, "close")) {   /* closes the handle that page names */
        sh->ready = 1;
        while (!sh->quit) if (sh->page) { sh->pad = CloseHandle((HANDLE)(ULONG_PTR)sh->page); sh->page = 0; } else Sleep(0);
        return 7;
    }
    if (!strcmp(what, "ask")) {   /* many calls into the test process */
        HANDLE p = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, (DWORD)sh->pad);
        MEMORY_BASIC_INFORMATION m; int bad = !p;
        InterlockedIncrement(&sh->ready);
        while (!sh->quit) if (VirtualQueryEx(p, (void *)0x10000, &m, sizeof m) != sizeof m) bad++; else InterlockedIncrement(&sh->count);
        CloseHandle(p);
        return bad ? 8 : 7;
    }
    if (!strcmp(what, "early")) return read_early();
    if (!strcmp(what, "settings")) {
        check_settings(GetCurrentProcess(), &by_parent);
        set_settings(GetCurrentProcess(), &by_child);
        sh->ready = 1;
        while (!sh->quit) Sleep(1);
        return fails ? 8 : 7;
    }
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

static BOOL start_on(struct shared *sh, const char *map_name, const char *program, const char *what, DWORD flags, PROCESS_INFORMATION *pi)
{
    STARTUPINFOA si = { sizeof si };
    char cmd[2 * MAX_PATH + 100];
    snprintf(cmd, sizeof cmd, "\"%s\" child %s %s", program, map_name, what);
    memset(sh, 0, sizeof *sh);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, flags, NULL, NULL, &si, pi);
    CHECK(ok);
    return ok;
}
static BOOL start(const char *program, const char *what, DWORD flags, PROCESS_INFORMATION *pi) { return start_on(sh, map_name, program, what, flags, pi); }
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

/* bug: NtResumeProcess right after CREATE_SUSPENDED returned 0 and the process never ran. As recorded on Windows 11 (sweep192
 * resume.*): it takes one off the count of every thread, NtSuspendProcess adds one */
static void test_resume_new(const char *program)
{
    for (int i = 0; i < 3; i++) {
        PROCESS_INFORMATION pi; DWORD code = 0;
        if (!start(program, "exit", CREATE_SUSPENDED, &pi)) return;
        if (i == 1) CHECK(SuspendThread(pi.hThread) == 1);
        if (i == 2) CHECK(pSuspendProcess(pi.hProcess) == 0);
        CHECK(pResumeProcess(pi.hProcess) == 0);
        if (i) CHECK(WaitForSingleObject(pi.hProcess, 50) == WAIT_TIMEOUT && ResumeThread(pi.hThread) == 1);
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 7);
        TerminateProcess(pi.hProcess, 1);   /* (if it did not run) */
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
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
    /* bug: 10 s, then ERROR_INVALID_PARAMETER: a crash reporter opens every thread of the process it has stopped */
    ULONGLONG t0 = GetTickCount64();
    HANDLE w2 = OpenThread(THREAD_ALL_ACCESS, FALSE, (DWORD)sh->wait_tid);
    CHECK(w2 && GetTickCount64() - t0 < 3000);
    CHECK(w2 && pSuspendThread(w2, &c) == 0 && c == 1 && pResumeThread(w2, &c) == 0 && c == 2);
    CloseHandle(w2);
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

/* bug: every one of these calls waited for the child's one listener, for a suspended child as well */
static void test_quick(const char *program)
{
    PROCESS_INFORMATION pi;
    if (!start(program, "settings", CREATE_SUSPENDED, &pi)) return;
    CHECK(GetPriorityClass(pi.hProcess) == NORMAL_PRIORITY_CLASS);   /* (the first one asks, once) */
    LONG bp = 10, mine = base_priority(GetCurrentProcess());
    QUICK(pSetProcess(pi.hProcess, 5 /* ProcessBasePriority */, &bp, 4) == 0);
    CHECK(base_priority(pi.hProcess) == 10 && base_priority(GetCurrentProcess()) == mine);
    set_settings(pi.hProcess, &by_parent);
    check_settings(pi.hProcess, &by_parent);
    CHECK(ResumeThread(pi.hThread) == 1);
    CHECK(wait_for(&sh->ready));
    check_settings(pi.hProcess, &by_child);
    /* bug: the limits lost their low 12 bits; 5 GiB on a 32-bit process is an invalid parameter */
    SIZE_T mn = 0, mx = 0; DWORD wf = 0;
    CHECK(SetProcessWorkingSetSize(pi.hProcess, 1234567, 7654321) && GetProcessWorkingSetSizeEx(pi.hProcess, &mn, &mx, &wf) && mn == 1234567 && mx == 7654321);
#ifdef _WIN64
    BOOL wow = FALSE; CHECK(IsWow64Process(pi.hProcess, &wow));
    const SIZE_T big = 5ull << 30;
    SetLastError(0);
    if (wow) CHECK(!SetProcessWorkingSetSize(pi.hProcess, 1234567, big + 5) && GetLastError() == ERROR_INVALID_PARAMETER && GetProcessWorkingSetSize(pi.hProcess, &mn, &mx) && mx == 7654321);
    else CHECK(SetProcessWorkingSetSize(pi.hProcess, 1234567, big + 5) && GetProcessWorkingSetSize(pi.hProcess, &mn, &mx) && mn == 1234567 && mx == big + 5);
#endif
    finish(&pi);
}
static void test_reads(const char *program, int from, int to)
{
    PROCESS_INFORMATION pi;
    if (!start(program, "idle", DETACHED_PROCESS, &pi)) return;   /* (without a console it asks us for nothing) */
    CHECK(wait_for(&sh->ready));
    /* bug: a failed read of memory that is there but not to be read asked the child each time */
    static const DWORD prot[2] = { PAGE_READWRITE | PAGE_GUARD, PAGE_NOACCESS };
    BYTE *a = VirtualAllocEx(pi.hProcess, NULL, 0x4000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE), b[0x2000];
    CHECK(a != NULL);
    for (int i = from; a && i < to; i++) {
        DWORD old; SIZE_T n;
        CHECK(VirtualProtectEx(pi.hProcess, a, 0x4000, prot[i], &old));
        CHECK(!ReadProcessMemory(pi.hProcess, a + 0x10, b, sizeof b, &n));
        for (int k = 0; k < 3; k++) QUICK(!ReadProcessMemory(pi.hProcess, a + 0x10 + k * 0x800, b, sizeof b / 2, &n) && GetLastError() == ERROR_PARTIAL_COPY && n == 0);
        CHECK(VirtualProtectEx(pi.hProcess, a, 0x4000, PAGE_READWRITE, &old) && old == prot[i]);
        CHECK(ReadProcessMemory(pi.hProcess, a + 0x10, b, sizeof b, &n) && n == sizeof b);
    }
    finish(&pi);
}
/* bug: the one thread that sees all children end asked a slow process for the exit code of its thread first */
static void test_monitor(void)
{
    PROCESS_INFORMATION pi, own; DWORD code = 0; STARTUPINFOA si = { sizeof si };
    char cmd[2 * MAX_PATH + 100];
    if (!start(self, "end77", DETACHED_PROCESS, &pi)) return;   /* (a child with a console asks us for it, and we are slow too) */
    CHECK(wait_for(&sh->ready));
    HANDLE t = OpenThread(SYNCHRONIZE | THREAD_QUERY_INFORMATION, FALSE, (DWORD)sh->wait_tid);
    CHECK(t != NULL);
    snprintf(cmd, sizeof cmd, "\"%s\" child %s nap", self, map_name);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, DETACHED_PROCESS, NULL, NULL, &si, &own));
    CHECK(wait_for(&sh->spin_tid));
    FILETIME before, after, ft[4];
    GetSystemTimeAsFileTime(&before);
    sh->count = 1;                      /* the thread ends, */
    Sleep(200);
    sh->pad = 1;                        /* then our child */
    CHECK(WaitForSingleObject(own.hProcess, 2000) == WAIT_OBJECT_0);
    /* the thread too, however slow its process is to answer (recorded: RUN30 KN, sweep468 *.idle.return_77: signaled, 77 after 200 ms) */
    CHECK(WaitForSingleObject(t, 0) == WAIT_OBJECT_0);
    GetSystemTimeAsFileTime(&after);
    CHECK(GetExitCodeProcess(own.hProcess, &code) && code == 7);
    CHECK(WaitForSingleObject(t, 60000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeThread(t, &code) && code == 77);
    /* it ended then, not when its slow process told us the exit code */
    CHECK(GetThreadTimes(t, &ft[0], &ft[1], &ft[2], &ft[3]) && CompareFileTime(&ft[1], &before) >= 0 && CompareFileTime(&ft[1], &after) <= 0);
    CloseHandle(t); CloseHandle(own.hThread); CloseHandle(own.hProcess);
    finish(&pi);
}

/* recorded on Windows 11 10.0.26100 (sweep157 child.suspended_child.*, x64 and x86): the class of the creation flags is there
 * at once, none: IDLE and BELOW_NORMAL are inherited; bug: always NORMAL, and no thread of another process had a boost */
static void test_creation_class(const char *program)
{
    static const DWORD cls[5] = { 0, IDLE_PRIORITY_CLASS, BELOW_NORMAL_PRIORITY_CLASS, HIGH_PRIORITY_CLASS, REALTIME_PRIORITY_CLASS };
    HANDLE me = GetCurrentProcess(); PROCESS_INFORMATION pi;
    CHECK(SetPriorityClass(me, REALTIME_PRIORITY_CLASS));
    const DWORD real = GetPriorityClass(me);   /* (HIGH without the privilege; the recorded one had it) */
    CHECK(SetPriorityClass(me, HIGH_PRIORITY_CLASS));
    if (start(program, "exit", CREATE_SUSPENDED, &pi)) { CHECK(GetPriorityClass(pi.hProcess) == NORMAL_PRIORITY_CLASS); ResumeThread(pi.hThread); finish(&pi); }
    CHECK(SetPriorityClass(me, BELOW_NORMAL_PRIORITY_CLASS));
    for (int i = 0; i < 5; i++) {
        BOOL b1 = 9, b2 = 9, b3 = 9; DWORD code = 0;
        if (!start(program, "boost", CREATE_SUSPENDED | cls[i], &pi)) continue;
        CHECK(GetPriorityClass(pi.hProcess) == (i == 0 ? BELOW_NORMAL_PRIORITY_CLASS : i == 4 ? real : cls[i]));
        CHECK(GetProcessPriorityBoost(pi.hProcess, &b1) && b1 == 0);
        CHECK(SetProcessPriorityBoost(pi.hProcess, TRUE) && GetProcessPriorityBoost(pi.hProcess, &b2) && b2 == 1);
        CHECK(SetPriorityClass(pi.hProcess, IDLE_PRIORITY_CLASS) && GetPriorityClass(pi.hProcess) == IDLE_PRIORITY_CLASS);
        CHECK(GetThreadPriorityBoost(pi.hThread, &b3) && b3 == 1);
        CHECK(ResumeThread(pi.hThread) == 1);
        CHECK(WaitForSingleObject(pi.hProcess, 60000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 0x41);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    CHECK(SetPriorityClass(me, NORMAL_PRIORITY_CLASS));
}
/* the export directory of the DLL at b in p; 0: no DLL there yet */
static ULONG_PTR export_dir(HANDLE p, ULONG_PTR b)
{
    IMAGE_DOS_HEADER d; IMAGE_NT_HEADERS nt; SIZE_T n;
    if (!ReadProcessMemory(p, (void *)b, &d, sizeof d, &n) || d.e_magic != IMAGE_DOS_SIGNATURE) return 0;
    if (!ReadProcessMemory(p, (void *)(b + (ULONG_PTR)d.e_lfanew), &nt, sizeof nt, &n) || nt.Signature != IMAGE_NT_SIGNATURE) return 0;
    const DWORD at = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    return at ? b + at : 0;
}
static int images(HANDLE p, ULONG_PTR *out, int max)
{
    MEMORY_BASIC_INFORMATION m; int n = 0;
    for (ULONG_PTR a = 0x10000; VirtualQueryEx(p, (void *)a, &m, sizeof m) == sizeof m && n < max; ) {
        if (m.Type == MEM_IMAGE && m.AllocationBase == m.BaseAddress) out[n++] = (ULONG_PTR)m.BaseAddress;
        if ((ULONG_PTR)m.BaseAddress + m.RegionSize <= a) break;
        a = (ULONG_PTR)m.BaseAddress + m.RegionSize;
    }
    return n;
}
static HANDLE read_go; static volatile ULONG_PTR read_at;
static DWORD WINAPI read_dir(void *p)
{
    IMAGE_EXPORT_DIRECTORY e; SIZE_T n;
    WaitForSingleObject(read_go, INFINITE);
    return ReadProcessMemory(p, (void *)read_at, &e, sizeof e, &n) && n == sizeof e && e.NumberOfFunctions;
}
/* bug: the main thread of a starting process freed what its broker built win32u's export directory from, for a process other
 * than the one that started it (that one waits for the start): it crashed (32 bits; a 64-bit one has built it before that).
 * The starting process is a program that has user32, so win32u too */
static void test_early(void)
{
    static struct shared none;
    PROCESS_INFORMATION r, pi; DWORD code = 1; char go[64];
    snprintf(go, sizeof go, "remote_state_1440_go_%lu", GetCurrentProcessId());
    HANDLE e = CreateEventA(NULL, TRUE, FALSE, go);
    if (!start(self, "early", 0, &r)) return;
    CHECK(wait_for(&sh->ready));
    snprintf(prog, sizeof prog, "%s", self);
    snprintf(strrchr(prog, '\\') + 1, 40, "test_start_files_1440.exe");
    if (start_on(&none, go, prog, "hold", 0, &pi)) {
        sh->pad = (LONG)pi.dwProcessId;
        CHECK(WaitForSingleObject(r.hProcess, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(r.hProcess, &code) && code == 7);
        SetEvent(e);
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 0);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    sh->quit = 1;
    CloseHandle(r.hThread); CloseHandle(r.hProcess); CloseHandle(e);
}
static void test_dlls(void)
{
    static ULONG_PTR before[1000], now[1000];
    IMAGE_EXPORT_DIRECTORY e; SIZE_T n; PROCESS_INFORMATION pi;
    /* a debugger or an injector polls for a DLL. bug: a read that failed while the DLL was being set up was remembered */
    if (!start(self, "load:version.dll", 0, &pi)) return;
    CHECK(wait_for(&sh->ready));
    const int nb = images(pi.hProcess, before, 1000);
    CHECK(nb > 0);
    sh->count = 1;
    ULONG_PTR dirs[16]; int nd = 0, early = 0;
    for (int t = 0; !nd && t < 2000 && !sh->wait_tid; t++) {
        const int k = images(pi.hProcess, now, 1000);
        for (int i = 0; i < k; i++) {
            int old = 0;
            for (int j = 0; j < nb; j++) old |= before[j] == now[i];
            const ULONG_PTR d = old ? 0 : export_dir(pi.hProcess, now[i]);
            if (d && nd < 16) dirs[nd++] = d;
        }
        Sleep(1);
    }
    CHECK(nd > 0);
    for (; !sh->wait_tid; Sleep(5)) for (int i = 0; i < nd; i++) early += !ReadProcessMemory(pi.hProcess, (void *)dirs[i], &e, sizeof e, &n);
    printf("%d new, %d reads before it was there\n", nd, early);
    CHECK(early > 0);
    for (int i = 0; i < nd; i++) CHECK(ReadProcessMemory(pi.hProcess, (void *)dirs[i], &e, sizeof e, &n) && n == sizeof e && e.NumberOfFunctions);
    finish(&pi);
    /* bug: the first read of an export directory the child never looked at failed, the second worked */
    if (!start(self, "load:winmm.dll,ws2_32.dll,crypt32.dll,dbghelp.dll", 0, &pi)) return;
    sh->count = 1;
    CHECK(wait_for(&sh->wait_tid));
    for (int i = 0; i < 4; i++) {
        const ULONG_PTR d = export_dir(pi.hProcess, (ULONG_PTR)sh->bases[i]);
        CHECK(d != 0);
        CHECK(ReadProcessMemory(pi.hProcess, (void *)d, &e, sizeof e, &n) && n == sizeof e && e.NumberOfFunctions);
    }
    finish(&pi);
    /* bug: of several threads that read it at once only the first was answered */
    for (int k = 0; k < 3; k++) {
        int bad = 0;
        if (!start(self, "load:winmm.dll,ws2_32.dll,crypt32.dll,dbghelp.dll", 0, &pi)) return;
        sh->count = 1;
        CHECK(wait_for(&sh->wait_tid));
        for (int i = 0; i < 4; i++) {
            HANDLE t[4]; DWORD ok;
            read_at = export_dir(pi.hProcess, (ULONG_PTR)sh->bases[i]);
            read_go = CreateEventA(NULL, TRUE, FALSE, NULL);
            for (int j = 0; j < 4; j++) t[j] = CreateThread(NULL, 0, read_dir, pi.hProcess, 0, NULL);
            SetEvent(read_go);
            for (int j = 0; j < 4; j++) { bad += WaitForSingleObject(t[j], 60000) != WAIT_OBJECT_0 || !GetExitCodeThread(t[j], &ok) || !ok; CloseHandle(t[j]); }
            CloseHandle(read_go);
        }
        if (bad) printf("%d of 16 reads failed\n", bad);
        CHECK(!bad);
        finish(&pi);
    }
}
static char linux_state(DWORD pid)
{
    char path[64], buf[512] = ""; snprintf(path, sizeof path, "Z:\\proc\\%lu\\stat", linux_id(pid));
    FILE *f = fopen(path, "r"); if (!f) return 0;
    if (!fgets(buf, sizeof buf, f)) buf[0] = 0;
    fclose(f);
    char *q = strrchr(buf, ')');
    return q && q[1] ? q[2] : 0;
}
static void linux_stop(DWORD pid, BOOL on)
{
    printf("%s %lu\n", on ? "STOPME" : "CONTME", linux_id(pid)); fflush(stdout);
    char s;   /* (0, Z: it is gone) */
    for (int i = 0; i < 30000 && (s = linux_state(pid)) && s != 'Z' && (s == 'T') != on; i++) Sleep(1);
}
static volatile LONG stop_at = 60;
static DWORD WINAPI stop_350(void *pid) { Sleep((DWORD)stop_at); linux_stop((DWORD)(ULONG_PTR)pid, TRUE); Sleep(320); linux_stop((DWORD)(ULONG_PTR)pid, FALSE); return 0; }
/* bug: the child's memory generation began at 0, which also stood for "not known": a read that failed before it was known (the
 * child was stopped as it began) counted as failed ever after */
static DWORD WINAPI go_on(void *pid) { Sleep(100); linux_stop((DWORD)(ULONG_PTR)pid, FALSE); return 0; }
static void test_gen(void)
{
    PROCESS_INFORMATION pi; BYTE b[16]; SIZE_T n;
    if (!start(self, "open", 0, &pi)) return;
    CHECK(wait_for(&sh->ready));
    linux_stop(pi.dwProcessId, TRUE);
    HANDLE t = CreateThread(NULL, 0, go_on, (void *)(ULONG_PTR)pi.dwProcessId, 0, NULL);
    CHECK(!ReadProcessMemory(pi.hProcess, (void *)(ULONG_PTR)sh->page, b, sizeof b, &n));
    WaitForSingleObject(t, INFINITE); CloseHandle(t);
    sh->count = 1;
    CHECK(wait_for(&sh->wait_tid) && sh->pad);
    n = 0; CHECK(ReadProcessMemory(pi.hProcess, (void *)(ULONG_PTR)sh->page, b, sizeof b, &n) && n == sizeof b);
    finish(&pi);
}
/* call (its result in ok) while the child is stopped for 350 ms between the work and the answer, until it fails once; a call
 * that worked is undone with back */
#define STOPPED(ok, call, back) do { ok = TRUE; for (int k_ = 0; k_ < 6 && ok; k_++) { \
    HANDLE t_ = CreateThread(NULL, 0, stop_350, (void *)(ULONG_PTR)pi.dwProcessId, 0, NULL); \
    ok = (call); WaitForSingleObject(t_, INFINITE); CloseHandle(t_); if (ok) { back; } } CHECK(!ok); } while (0)
static int threads_of(DWORD pid)
{
    THREADENTRY32 e = { sizeof e }; int n = 0; HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    for (BOOL k = Thread32First(s, &e); k; k = Thread32Next(s, &e)) n += e.th32OwnerProcessID == pid;
    CloseHandle(s);
    return n;
}
static volatile LONG poke_end;
static DWORD WINAPI poke(void *t) { for (int i = 0; i < 80 && !poke_end; i++) { SuspendThread(t); ResumeThread(t); Sleep(50); } return 0; }
/* bug: a call that had been told it failed was done all the same, when the stop came while the child worked on it. In six parts,
 * each with a child of its own */
#define LATE_BEGIN PROCESS_INFORMATION pi; BOOL ok; if (!start(self, "idle", 0, &pi)) return; CHECK(wait_for(&sh->ready)); \
    HANDLE w = OpenThread(THREAD_ALL_ACCESS, FALSE, (DWORD)sh->wait_tid), p = pi.hProcess, me = GetCurrentProcess(); (void)me; CHECK(w != NULL)
#define LATE_END CloseHandle(w); finish(&pi)
static void late_stopped(void)
{
    LATE_BEGIN; DWORD n0 = 0, n1 = 0; HANDLE d = NULL;
    /* bug: with the child stopped these two said 1 and were not done */
    linux_stop(pi.dwProcessId, TRUE);
    SetLastError(0); CHECK(SuspendThread(w) == (DWORD)-1 && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0); CHECK(ResumeThread(w) == (DWORD)-1 && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0); CHECK(SuspendThread(pi.hThread) == (DWORD)-1 && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0); CHECK(ResumeThread(pi.hThread) == (DWORD)-1 && GetLastError() == ERROR_ACCESS_DENIED);
    /* bug: every signal to the waiting thread began its wait again: it did not give up while they came */
    HANDLE pk = NULL, meth = NULL;
    CHECK(DuplicateHandle(me, GetCurrentThread(), me, &meth, 0, FALSE, DUPLICATE_SAME_ACCESS));
    pk = CreateThread(NULL, 0, poke, meth, 0, NULL);
    ULONGLONG t0 = GetTickCount64();
    CHECK(SuspendThread(w) == (DWORD)-1);
    t0 = GetTickCount64() - t0;
    printf("%llu ms with signals\n", t0);
    CHECK(t0 < 2000);
    poke_end = 1; WaitForSingleObject(pk, INFINITE); CloseHandle(pk); CloseHandle(meth);
    linux_stop(pi.dwProcessId, FALSE);
    CHECK(pResumeProcess(p) == 0);
    CHECK(ResumeThread(w) == 0 && ResumeThread(pi.hThread) == 0);

    CHECK(GetProcessHandleCount(p, &n0));
    STOPPED(ok, DuplicateHandle(me, me, p, &d, 0, FALSE, DUPLICATE_SAME_ACCESS), DuplicateHandle(p, d, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE));
    CHECK(GetProcessHandleCount(p, &n1) && n1 == n0);
    LATE_END;
}
static void late_threads(void)
{
    LATE_BEGIN;
    STOPPED(ok, SuspendThread(w) != (DWORD)-1, ResumeThread(w));
    CHECK(ResumeThread(w) == 0);
    CHECK(SuspendThread(w) == 0);
    STOPPED(ok, ResumeThread(w) != (DWORD)-1, SuspendThread(w));
    CHECK(ResumeThread(w) == 1);
    LATE_END;
}
static void late_process(void)
{
    LATE_BEGIN;
    STOPPED(ok, pSuspendProcess(p) == 0, pResumeProcess(p));
    CHECK(ResumeThread(w) == 0 && counting(60000));
    CHECK(pSuspendProcess(p) == 0);
    STOPPED(ok, pResumeProcess(p) == 0, pSuspendProcess(p));
    CHECK(ResumeThread(w) == 1 && !counting(100) && ResumeThread(pi.hThread) == 1 && counting(60000));
    STOPPED(ok, SuspendThread(pi.hThread) != (DWORD)-1, ResumeThread(pi.hThread));
    CHECK(ResumeThread(pi.hThread) == 0);
    LATE_END;
}
static void new_threads(HANDLE p, DWORD pid, int from)
{
    /* a new thread, stopped while it is made (stop_at 60) and while it is let go (260): none, or one that runs. Bug: there was
     * one, and it stayed suspended for good. Half of the six (from 0 or 3); when that made none, the others too */
    const int nt = threads_of(pid);
    LPTHREAD_START_ROUTINE f = (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleA("kernel32.dll"), "Sleep");
    int made = 0;
    CHECK(nt > 0);
    for (int i = from; i < from + 3 || (!made && i < from + 6); i++) {
        stop_at = i & 1 ? 260 : 60;
        HANDLE st = CreateThread(NULL, 0, stop_350, (void *)(ULONG_PTR)pid, 0, NULL);
        HANDLE t = CreateRemoteThread(p, NULL, 0, f, (void *)1000, 0, NULL);
        WaitForSingleObject(st, INFINITE); CloseHandle(st);
        if (t) { made++; CHECK(WaitForSingleObject(t, 6000) == WAIT_OBJECT_0); CloseHandle(t); }
        int now = threads_of(pid);
        for (int k = 0; k < 500 && now != nt; k++) { Sleep(10); now = threads_of(pid); }
        if (now != nt) printf("%d threads, %d before\n", now, nt);
        CHECK(now == nt);
    }
    CHECK(made);
    stop_at = 60;
}
static void late_debugger(void)
{
    LATE_BEGIN;
    new_threads(p, pi.dwProcessId, 0);
    /* bug: the end of a debugger that had been told it could not attach ended the child */
    STOPPED(ok, DebugActiveProcess(pi.dwProcessId), DebugActiveProcessStop(pi.dwProcessId));
    CHECK(WaitForSingleObject(p, 300) == WAIT_TIMEOUT && counting(60000));
    BOOL dbg = TRUE;
    for (int i = 0; i < 500 && dbg; i++) { CHECK(CheckRemoteDebuggerPresent(p, &dbg)); if (dbg) Sleep(10); }
    CHECK(!dbg);
    LATE_END;
}
static void late_new(void)
{
    LATE_BEGIN; (void)ok;
    new_threads(p, pi.dwProcessId, 3);
    LATE_END;
}
static void late_memory(void)
{
    LATE_BEGIN; MEMORY_BASIC_INFORMATION m; HANDLE d = NULL, d2 = NULL;
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(DuplicateHandle(me, ev, p, &d, EVENT_MODIFY_STATE, TRUE, 0));
    STOPPED(ok, DuplicateHandle(p, d, me, &d2, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE), CloseHandle(d2); DuplicateHandle(me, ev, p, &d, EVENT_MODIFY_STATE, TRUE, 0));
    d2 = NULL; CHECK(DuplicateHandle(p, d, me, &d2, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE) && d2);
    DWORD hf = 0;   /* as it was: its rights, its inherit flag, its object */
    CHECK(SetEvent(d2) && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0 && WaitForSingleObject(d2, 0) == WAIT_FAILED && GetHandleInformation(d2, &hf));
    CloseHandle(d2); CloseHandle(ev);
    void *a = VirtualAllocEx(p, NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(a && VirtualFreeEx(p, a, 0, MEM_RELEASE));
    STOPPED(ok, VirtualAllocEx(p, a, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) != NULL, VirtualFreeEx(p, a, 0, MEM_RELEASE));
    CHECK(VirtualQueryEx(p, a, &m, sizeof m) == sizeof m && m.State == MEM_FREE);
    HANDLE s = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x10000, NULL); void *v; SIZE_T vs;
    STOPPED(ok, (v = a, vs = 0, pMapView(s, p, &v, 0, 0, NULL, &vs, 2 /* ViewUnmap */, 0, PAGE_READWRITE)) == 0, pUnmapView(p, a));
    CHECK(VirtualQueryEx(p, a, &m, sizeof m) == sizeof m && m.State == MEM_FREE);
    CloseHandle(s);
    LATE_END;
}
/* bug: a process that ended because of the call, before it had answered, made the call fail. As recorded on Windows 11 (sweep192
 * remote.*, resume.*, each always so): the three ways to make a thread that ends the process at once, in a process that runs or
 * has never run, give success and a handle to a thread of that process, whose exit code is the process's */
static void ended_new_thread(int i, struct shared *sh, const char *map)
{
    const BOOL new_process = i & 1, end_7 = i & 2;
    PROCESS_INFORMATION pi; HANDLE t = NULL; DWORD pc = STILL_ACTIVE, tc = STILL_ACTIVE; NTSTATUS_ st = 0;
    void *f = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), end_7 ? "ExitProcess" : "TerminateProcess"), *a = (void *)(LONG_PTR)(end_7 ? 7 : -1);
    if (!start_on(sh, map, self, "idle", new_process ? CREATE_SUSPENDED : 0, &pi)) return;
    if (!new_process) CHECK(wait_for(&sh->ready));
    SetLastError(0);
    if (i < 4) t = CreateRemoteThread(pi.hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)f, a, 0, NULL);
    else if (i < 8) st = pCreateUserThread(pi.hProcess, NULL, FALSE, 0, 0, 0, f, a, &t, NULL);
    else st = pCreateThreadEx(&t, THREAD_ALL_ACCESS, NULL, pi.hProcess, f, a, 0, 0, 0, 0, NULL);
    const DWORD e = GetLastError();
    if (!t || st || e) printf("%d: status %08lX, error %lu\n", i, (unsigned long)st, e);
    CHECK(t && st == 0 && e == 0 && GetProcessIdOfThread(t) == pi.dwProcessId);
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &pc) && pc != STILL_ACTIVE);
    CHECK(t && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &tc) && tc == pc && (!end_7 || pc == 7));
    if (pc == STILL_ACTIVE) TerminateProcess(pi.hProcess, 1);
    /* one that has ended */
    CHECK(pResumeProcess(pi.hProcess) == (NTSTATUS_)0xC000010A && pSuspendProcess(pi.hProcess) == (NTSTATUS_)0xC000010A);
    CHECK(ResumeThread(pi.hThread) == 0);
    if (t) CloseHandle(t);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
}
static void ended_call(int i, struct shared *sh, const char *map)
{
    PROCESS_INFORMATION pi; DWORD code; HANDLE t, w;
    HMODULE k = GetModuleHandleA("kernel32.dll");
    LPTHREAD_START_ROUTINE end = (LPTHREAD_START_ROUTINE)GetProcAddress(k, "ExitProcess");
    const BOOL alone = i == 1 || i > 3;   /* its main thread is the only one */
    if (!start_on(sh, map, self, alone ? "nap" : "idle", 0, &pi)) return;
    CHECK(wait_for(alone ? &sh->spin_tid : &sh->ready));
    w = OpenThread(THREAD_ALL_ACCESS, FALSE, i == 5 ? pi.dwThreadId : (DWORD)sh->wait_tid); t = NULL;
    SetLastError(0);
    switch (i) {
    case 1: CHECK(pSuspendProcess(pi.hProcess) == 0); sh->pad = 1; CHECK(pResumeProcess(pi.hProcess) == 0); break;
    case 2: t = CreateRemoteThread(pi.hProcess, NULL, 0, end, (void *)55, CREATE_SUSPENDED, NULL); CHECK(t && ResumeThread(t) == 1); break;
    case 3: CHECK(w && QueueUserAPC((PAPCFUNC)end, w, 55)); break;
    case 4: CHECK(TerminateThread(pi.hThread, 55)); break;
    case 5: CHECK(w && TerminateThread(w, 55)); break;
    case 6: CHECK(SuspendThread(pi.hThread) == 0); sh->pad = 1; CHECK(ResumeThread(pi.hThread) == 1); break;
    }
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == (i == 1 || i == 6 ? 7 : 55));
    if (code == STILL_ACTIVE) TerminateProcess(pi.hProcess, 1);
    if (t) { CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0); CloseHandle(t); }
    if (w) CloseHandle(w);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
}
/* all at once: each waits for its target most of the time */
static DWORD WINAPI ended_case(void *arg)
{
    const int i = (int)(ULONG_PTR)arg; char map[80]; snprintf(map, sizeof map, "%s_%d", map_name, i);
    HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof *sh, map);
    struct shared *own = MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0);
    CHECK(own);
    if (own) { if (i < 12) ended_new_thread(i, own, map); else ended_call(i - 11, own, map); UnmapViewOfFile(own); }
    CloseHandle(h);
    return 0;
}
static void test_ended(void)
{
    HANDLE t[18];
    for (int i = 0; i < 18; i++) CHECK((t[i] = CreateThread(NULL, 0, ended_case, (void *)(ULONG_PTR)i, 0, NULL)) != NULL);
    for (int i = 0; i < 18; i++) { WaitForSingleObject(t[i], INFINITE); CloseHandle(t[i]); }
}
/* bug: DuplicateHandle returned while the other process still held what it had given or got, so a file that was closed since
 * could not be opened alone, and a named object was still there */
static void test_closed(void)
{
    char dir[MAX_PATH], file[MAX_PATH]; PROCESS_INFORMATION pi; HANDLE me = GetCurrentProcess(), h, d;
    GetTempPathA(MAX_PATH, dir); GetTempFileNameA(dir, "rs", 0, file);
    if (!start(self, "close", 0, &pi)) return;
    CHECK(wait_for(&sh->ready));
    for (int i = 0; i < 6; i++) {
        /* its last handle comes to us and is closed here */
        h = CreateFileA(file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        d = NULL; CHECK(DuplicateHandle(me, h, pi.hProcess, &d, 0, FALSE, DUPLICATE_SAME_ACCESS));
        CloseHandle(h); h = NULL;
        CHECK(DuplicateHandle(pi.hProcess, d, me, &h, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE));
        CloseHandle(h);
        h = CreateFileA(file, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); CHECK(h != INVALID_HANDLE_VALUE);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        h = CreateEventA(NULL, FALSE, FALSE, "Local\\remote_state_closed");
        d = NULL; CHECK(DuplicateHandle(me, h, pi.hProcess, &d, 0, FALSE, DUPLICATE_SAME_ACCESS));
        CloseHandle(h); h = NULL;
        CHECK(DuplicateHandle(pi.hProcess, d, me, &h, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE));
        CloseHandle(h);
        h = OpenEventA(SYNCHRONIZE, FALSE, "Local\\remote_state_closed"); CHECK(!h && GetLastError() == ERROR_FILE_NOT_FOUND);
        if (h) CloseHandle(h);
        /* it goes there and is closed there; a copy comes here while it stays, then both are closed */
        for (int back = 0; back < 2; back++) {
            h = CreateFileA(file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            d = NULL; CHECK(DuplicateHandle(me, h, pi.hProcess, &d, 0, FALSE, DUPLICATE_SAME_ACCESS));
            CloseHandle(h); h = NULL;
            if (back) { CHECK(DuplicateHandle(pi.hProcess, d, me, &h, 0, FALSE, DUPLICATE_SAME_ACCESS)); CloseHandle(h); }
            sh->page = (uint64_t)(ULONG_PTR)d;
            while (sh->page) Sleep(0);
            CHECK(sh->pad);
            h = CreateFileA(file, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); CHECK(h != INVALID_HANDLE_VALUE);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        }
    }
    finish(&pi);
    DeleteFileA(file);
}
/* bug: a process that refuses every request (its Titania is another installation) was asked 50 times a call, 1 ms apart */
static void test_foreign(void)
{
    PROCESS_INFORMATION pi; MEMORY_BASIC_INFORMATION m; DWORD n;
    if (!start(self, "idle", 0, &pi)) return;
    CHECK(wait_for(&sh->ready));
    ULONGLONG t0 = GetTickCount64();
    for (int i = 0; i < 40; i++) { CHECK(!VirtualQueryEx(pi.hProcess, (void *)0x10000, &m, sizeof m)); CHECK(!GetProcessHandleCount(pi.hProcess, &n)); }
    t0 = GetTickCount64() - t0;
    printf("%llu ms for 80 refused queries\n", t0);
    CHECK(t0 < 1500);
    CHECK(pResumeProcess(pi.hProcess) != 0);   /* (refused is not done, although it ends without an answer too) */
    /* bug: a thread whose process refuses was "no such thread" (87), although Toolhelp lists it (PB-7) */
    SetLastError(0);
    HANDLE t = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, pi.dwThreadId);
    CHECK(!t && GetLastError() == ERROR_ACCESS_DENIED);
    if (t) CloseHandle(t);
    finish(&pi);
    SetLastError(0);
    CHECK(!OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, pi.dwThreadId) && GetLastError() == ERROR_INVALID_PARAMETER);   /* ended: gone */
}
static int linux_fds(DWORD pid)
{
    char path[64]; snprintf(path, sizeof path, "Z:\\proc\\%lu\\fd\\*", linux_id(pid));
    WIN32_FIND_DATAA f; int n = 0; HANDLE h = FindFirstFileA(path, &f);
    if (h == INVALID_HANDLE_VALUE) return -1;
    do n++; while (FindNextFileA(h, &f));
    FindClose(h);
    return n;
}
static DWORD WINAPI ask_child(void *p)
{
    MEMORY_BASIC_INFORMATION m; DWORD bad = 0;
    for (int i = 0; i < 20; i++) bad += VirtualQueryEx(p, (void *)0x10000, &m, sizeof m) != sizeof m;
    return bad;
}
/* bug: each query was a connection of its own: a crash reporter's 40,607 VirtualQueryEx calls took seconds */
static void test_keep(void)
{
    static NTSTATUS_ (WINAPI *pQueryVm)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);
    pQueryVm = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryVirtualMemory");
    PROCESS_INFORMATION pi; MEMORY_BASIC_INFORMATION m; BYTE b[16]; SIZE_T n; int bad = 0;
    if (!start(self, "idle", 0, &pi)) return;
    CHECK(wait_for(&sh->ready));
    CHECK(!ReadProcessMemory(pi.hProcess, (void *)0x10, b, 16, &n));   /* (asks for the child's page, once) */
    CHECK(VirtualQueryEx(pi.hProcess, (void *)0x10000, &m, sizeof m) == sizeof m);
    ULONGLONG t0 = GetTickCount64();
    for (int i = 0; i < 40; i++) {
        bad += VirtualQueryEx(pi.hProcess, (void *)(ULONG_PTR)sh->page, &m, sizeof m) != sizeof m || m.State != MEM_COMMIT;
        bad += pQueryVm(pi.hProcess, (void *)(ULONG_PTR)sh->page, 0, &m, sizeof m, &n) != 0 || m.State != MEM_COMMIT;
        bad += pQueryVm(pi.hProcess, (void *)(ULONG_PTR)sh->page, 3 /* MemoryRegionInformation */, b, 0, &n) == 0;
    }
    t0 = GetTickCount64() - t0;
    printf("%llu ms for 80 queries\n", t0);
    CHECK(bad == 0 && t0 < 1000);
    /* it is kept for a while only, and asked for again */
    const int kept = linux_fds(pi.dwProcessId);
    Sleep(1300);
    CHECK(linux_fds(pi.dwProcessId) < kept);
    CHECK(VirtualQueryEx(pi.hProcess, (void *)0x10000, &m, sizeof m) == sizeof m);
    /* many at a time; nothing stays here with the last handle */
    HANDLE t[16]; DWORD code;
    for (int i = 0; i < 16; i++) t[i] = CreateThread(NULL, 0, ask_child, pi.hProcess, 0, NULL);
    for (int i = 0; i < 16; i++) { CHECK(WaitForSingleObject(t[i], 60000) == WAIT_OBJECT_0 && GetExitCodeThread(t[i], &code) && code == 0); CloseHandle(t[i]); }
    HANDLE o = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pi.dwProcessId);
    const DWORD id = pi.dwProcessId;
    finish(&pi);
    CHECK(!VirtualQueryEx(o, (void *)0x10000, &m, sizeof m));
    CloseHandle(o);
    const int none = linux_fds(GetCurrentProcessId());
    for (int i = 0; i < 3; i++) {   /* each next child: as many descriptors as before */
        if (!start(self, "idle", 0, &pi)) return;
        CHECK(wait_for(&sh->ready) && pi.dwProcessId != id);
        CHECK(VirtualQueryEx(pi.hProcess, (void *)0x10000, &m, sizeof m) == sizeof m);
        finish(&pi);
    }
    int now = linux_fds(GetCurrentProcessId());
    for (int i = 0; i < 200 && now > none; i++) { Sleep(10); now = linux_fds(GetCurrentProcessId()); }   /* (the thread that watches the children closes its own a little later) */
    if (now > none) printf("%d descriptors, %d before\n", now, none);
    CHECK(now <= none);
}
/* more askers than connections are kept (TITANIA_TEST_HB_CLIENTS=2): all are answered */
static void test_askers(void)
{
    PROCESS_INFORMATION pi[5]; STARTUPINFOA si = { sizeof si }; char cmd[2 * MAX_PATH + 100];
    memset(sh, 0, sizeof *sh); sh->pad = (LONG)GetCurrentProcessId();
    snprintf(cmd, sizeof cmd, "\"%s\" child %s ask", self, map_name);
    for (int i = 0; i < 5; i++) CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi[i]));
    for (int i = 0; i < 60000 && sh->ready < 5; i++) Sleep(1);
    Sleep(200);
    sh->quit = 1;
    printf("%ld answers\n", sh->count);
    CHECK(sh->count > 20);
    for (int i = 0; i < 5; i++) finish(&pi[i]);
}

int main(int argc, char **argv)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "bases")) {
        for (int i = 0; i < 4; i++) printf("%s %p ", core[i], (void *)LoadLibraryA(core[i]));
        char comm[64] = ""; FILE *f = fopen("Z:\\proc\\self\\comm", "r");
        if (f) { if (!fgets(comm, sizeof comm, f)) comm[0] = 0; fclose(f); }
        printf("%s\n", comm);
        return 0;
    }
    pQueryProcess = (void *)GetProcAddress(nt, "NtQueryInformationProcess"); pSetProcess = (void *)GetProcAddress(nt, "NtSetInformationProcess");
    if (argc > 3 && !strcmp(argv[1], "child")) {
        HANDLE h = OpenFileMappingA(FILE_MAP_WRITE, FALSE, argv[2]);
        sh = MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0);
        return sh ? child(argv[3]) : 99;
    }
    pSuspendProcess = (void *)GetProcAddress(nt, "NtSuspendProcess"); pResumeProcess = (void *)GetProcAddress(nt, "NtResumeProcess");
    pSuspendThread = (void *)GetProcAddress(nt, "NtSuspendThread"); pResumeThread = (void *)GetProcAddress(nt, "NtResumeThread");
    pQueueApc = (void *)GetProcAddress(nt, "NtQueueApcThread");
    pCreateThreadEx = (void *)GetProcAddress(nt, "NtCreateThreadEx"); pCreateUserThread = (void *)GetProcAddress(nt, "RtlCreateUserThread");
    pMapView = (void *)GetProcAddress(nt, "NtMapViewOfSection"); pUnmapView = (void *)GetProcAddress(nt, "NtUnmapViewOfSection");
    snprintf(map_name, sizeof map_name, "Local\\remote_state_1440_%lu", GetCurrentProcessId());
    HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof *sh, map_name);
    sh = MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0);
    if (!sh) { printf("no shared page\n"); return 1; }
    GetModuleFileNameA(NULL, self, sizeof self);
    const char *mode = argc > 1 && strncmp(argv[1], "Z:", 2) ? argv[1] : "", *cross = argc > 1 && !strncmp(argv[argc - 1], "Z:", 2) ? argv[argc - 1] : NULL;
    snprintf(prog, sizeof prog, "%s", cross ? cross : self);
    if (!strcmp(mode, "slow")) test_slow();
    else if (!strcmp(mode, "look")) test_look();
    else if (!strcmp(mode, "quick")) test_quick(prog);
    else if (!strcmp(mode, "reads")) test_reads(prog, 0, 2);
    else if (!strcmp(mode, "reads-guard")) test_reads(prog, 0, 1);
    else if (!strcmp(mode, "reads-noaccess")) test_reads(prog, 1, 2);
    else if (!strcmp(mode, "monitor")) test_monitor();
    else if (!strcmp(mode, "dlls")) test_dlls();
    else if (!strcmp(mode, "early")) test_early();
    else if (!strcmp(mode, "gen")) test_gen();
    else if (!strcmp(mode, "late-stopped")) late_stopped();
    else if (!strcmp(mode, "late-threads")) late_threads();
    else if (!strcmp(mode, "late-process")) late_process();
    else if (!strcmp(mode, "late-debugger")) late_debugger();
    else if (!strcmp(mode, "late-new")) late_new();
    else if (!strcmp(mode, "late-memory")) late_memory();
    else if (!strcmp(mode, "keep")) test_keep();
    else if (!strcmp(mode, "askers")) test_askers();
    else if (!strcmp(mode, "closed")) test_closed();
    else if (!strcmp(mode, "foreign")) test_foreign();
    else if (!strcmp(mode, "ended")) test_ended();
    else {
        test_resume_new(prog);
        test_creation_class(prog);
        test_created_suspended(prog, !cross);
        test_starting(prog, !cross);
        test_all_suspended(prog, !cross);
        if (!cross) test_ending();
    }
    printf(fails ? "REMOTE_STATE_1440 FAIL\n" : "REMOTE_STATE_1440 OK\n");
    return fails != 0;
}
