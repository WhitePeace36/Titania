#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include "linux_id.h"
#ifdef _WIN64
#define PC Rip
#define SP Rsp
#else
#define PC Eip
#define SP Esp
#endif
static CRITICAL_SECTION cs; static SRWLOCK srw = SRWLOCK_INIT; static CONDITION_VARIABLE cv = CONDITION_VARIABLE_INIT;
static volatile LONG counter = 0; static long plain = 0, srw_plain = 0; static int ready = 0; static DWORD tls;
static __thread int tl_var = 5;
static HANDLE ev;
static DWORD WINAPI worker(LPVOID arg) {
    TlsSetValue(tls, arg); tl_var += (int)(INT_PTR)arg;
    for (int i = 0; i < 100000; i++) { InterlockedIncrement(&counter); EnterCriticalSection(&cs); plain++; LeaveCriticalSection(&cs);
        AcquireSRWLockExclusive(&srw); srw_plain++; ReleaseSRWLockExclusive(&srw); }
    if (TlsGetValue(tls) != arg) return 99;
    AcquireSRWLockExclusive(&srw); while (!ready) SleepConditionVariableSRW(&cv, &srw, INFINITE, 0); ReleaseSRWLockExclusive(&srw);
    WaitForSingleObject(ev, INFINITE);
    return (DWORD)(INT_PTR)arg + (tl_var == 5 + (int)(INT_PTR)arg ? 0 : 1000);
}
/* SuspendThread / GetThreadContext / SetThreadContext */
static volatile LONG64 spins; static volatile LONG redirected; static volatile LONG stop_spin;
static DWORD WINAPI ideal_thread(void *p) { (void)p; return 0; }
static DWORD WINAPI spinner(LPVOID arg) { (void)arg; while (!stop_spin) spins++; return 7; }
static DWORD WINAPI waiter(LPVOID arg) { return WaitForSingleObject((HANDLE)arg, 10000) == WAIT_OBJECT_0 ? 11 : 12; }
static void __attribute__((noreturn)) landing(void) { InterlockedExchange(&redirected, 1); ExitThread(9); }
static int suspend_tests(void)
{
    int ok = 1;
#define T(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); ok = 0; } } while (0)
    /* the current thread's own context: only the parts asked for are written, through the pseudo handle, a real
     * handle and NtGetContextThread (bug: the whole CONTEXT was replaced, with the runtime's own registers) */
    {
#ifdef _WIN64
#define AX Rax
#define BX Rbx
#define SI_ Rsi
#else
#define AX Eax
#define BX Ebx
#define SI_ Esi
#endif
        const ULONG_PTR mark = (ULONG_PTR)0x5A5A5A5A5A5A5A5Aull;
        typedef LONG (WINAPI *gct_t)(HANDLE, CONTEXT *);
        gct_t ngct = (gct_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtGetContextThread");
        HANDLE real = NULL;
        T(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &real, 0, FALSE, DUPLICATE_SAME_ACCESS));
        for (int how = 0; how < 3; how++) {
            HANDLE h = how == 1 ? real : GetCurrentThread();
            CONTEXT sc;
            memset(&sc, 0x5A, sizeof sc); sc.ContextFlags = CONTEXT_INTEGER;
            T(how == 2 ? ngct && ngct(h, &sc) == 0 : GetThreadContext(h, &sc));
            T(sc.ContextFlags == CONTEXT_INTEGER && sc.PC == mark && sc.SP == mark && sc.Dr0 == mark && sc.Dr7 == mark);
            T(((unsigned char *)&sc)[sizeof sc - 1] == 0x5A);
            T(sc.AX != mark || sc.BX != mark || sc.SI_ != mark);   /* the integer part is the thread's */
            memset(&sc, 0x5A, sizeof sc); sc.ContextFlags = CONTEXT_DEBUG_REGISTERS;
            T(how == 2 ? ngct && ngct(h, &sc) == 0 : GetThreadContext(h, &sc));
            T(sc.ContextFlags == CONTEXT_DEBUG_REGISTERS && sc.PC == mark && sc.SP == mark && sc.AX == mark && sc.BX == mark);
            T(sc.Dr0 == 0 && sc.Dr7 == 0);   /* no hardware breakpoint set */
        }
        if (real) CloseHandle(real);
    }
    HANDLE t = CreateThread(NULL, 0, spinner, NULL, 0, NULL);
    while (spins < 1000) Sleep(1);
    T(SuspendThread(t) == 0);
    LONG64 a = spins; Sleep(50);
    T(spins == a);                                     /* really stopped */
    T(SuspendThread(t) == 1);                          /* nested */
    CONTEXT c = { 0 }; c.ContextFlags = CONTEXT_FULL;
    T(GetThreadContext(t, &c) && c.PC && c.SP);
    T(ResumeThread(t) == 2);
    Sleep(20); T(spins == a);                          /* still suspended once */
    T(ResumeThread(t) == 1);
    Sleep(20); T(spins != a);                          /* running again */
    T(ResumeThread(t) == 0);                           /* not suspended */
    /* redirect the thread: a call-like stack (16-byte aligned minus the return address) */
    T(SuspendThread(t) == 0);
    c.ContextFlags = CONTEXT_FULL; T(GetThreadContext(t, &c));
    c.PC = (ULONG_PTR)landing; c.SP = ((c.SP - 256) & ~(ULONG_PTR)15) - sizeof(void *);
    T(SetThreadContext(t, &c));
    T(ResumeThread(t) == 1);
    DWORD code = 0;
    T(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && redirected && GetExitCodeThread(t, &code) && code == 9);
    CloseHandle(t);
    /* a thread blocked in a wait survives suspension and still sees its event */
    HANDLE ev2 = CreateEventA(NULL, TRUE, FALSE, NULL);
    t = CreateThread(NULL, 0, waiter, ev2, 0, NULL);
    Sleep(50);
    T(SuspendThread(t) == 0);
    SetEvent(ev2);
    Sleep(50);
    T(WaitForSingleObject(t, 0) == WAIT_TIMEOUT);      /* cannot finish while suspended */
    T(ResumeThread(t) == 1);
    T(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 11);
    CloseHandle(t); CloseHandle(ev2);
    /* a sampling profiler: back-to-back suspend/resume must never lose an acknowledgement */
    stop_spin = 0;
    t = CreateThread(NULL, 0, spinner, NULL, 0, NULL);
    int cycles = 0;
    for (; cycles < 20000; cycles++) {
        if (SuspendThread(t) != 0) break;
        c.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(t, &c) || !c.PC) break;
        if (ResumeThread(t) != 1) break;
    }
    T(cycles == 20000);
    stop_spin = 1;
    T(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
    CloseHandle(t);
#undef T
    return ok;
}

/* priorities and affinity: at least one successful and one failing case each */
static int pfails;
#define PCHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); pfails++; } } while (0)
static DWORD WINAPI idle_thread(void *p) { WaitForSingleObject((HANDLE)p, INFINITE); return 0; }
/* the CPUs Linux lets a task of this process run on ("0-13", "3"): /proc/self/task/<tid>/status */
static int task_affinity(DWORD tid /* Linux' */, char list[64])
{
    char path[64], line[256]; int ok = 0;
    snprintf(path, sizeof path, "/proc/self/task/%lu/status", (unsigned long)tid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    while (fgets(line, sizeof line, f))
        if (sscanf(line, "Cpus_allowed_list: %63s", list) == 1) { ok = 1; break; }
    fclose(f);
    return ok;
}
/* the tasks of the process; *differ: those whose CPU list is not `list` */
static int tasks_not_on(const char *list, int *differ)
{
    WIN32_FIND_DATAA fd; int n = 0; char l[64];
    HANDLE h = FindFirstFileA("Z:\\proc\\self\\task\\*", &fd);
    *differ = 0;
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (fd.cFileName[0] < '0' || fd.cFileName[0] > '9') continue;
        if (!task_affinity(strtoul(fd.cFileName, NULL, 10), l)) continue;   /* ended meanwhile */
        n++;
        if (strcmp(l, list)) { (*differ)++; printf("task %s runs on %s, not %s\n", fd.cFileName, l, list); }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return n;
}

/* Read Linux thread nice value (field 19) from /proc/self/task/<tid>/stat via Z: drive */
static int read_linux_nice(DWORD tid, int *out)
{
    char path[128], buf[1024];
    snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%lu\\stat", linux_id(tid));
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    DWORD got = 0, total = 0;
    while (total < sizeof(buf) - 1 && ReadFile(f, buf + total, (DWORD)(sizeof(buf) - 1 - total), &got, NULL) && got)
        total += got;
    CloseHandle(f);
    buf[total] = 0;
    char *p = strrchr(buf, ')');
    if (!p) return 0;
    int field = 2;
    for (char *t = strtok(p + 1, " "); t; t = strtok(NULL, " ")) {
        if (++field == 19) { *out = atoi(t); return 1; }
    }
    return 0;
}

static int test_priority_affinity(void)
{
    HANDLE me = GetCurrentThread(), bad = (HANDLE)(ULONG_PTR)0xdead0;
    int base_nice = 0, cur_nice = 0;
    int have_nice = read_linux_nice(GetCurrentThreadId(), &base_nice);
    PCHECK(have_nice);
    SetLastError(0);
    PCHECK(!SetThreadPriority(bad, THREAD_PRIORITY_LOWEST) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    PCHECK(!SetThreadPriority(me, 7) && GetLastError() == ERROR_INVALID_PARAMETER);
    PCHECK(SetThreadPriority(me, THREAD_PRIORITY_BELOW_NORMAL) && GetThreadPriority(me) == THREAD_PRIORITY_BELOW_NORMAL);
    if (have_nice) PCHECK(read_linux_nice(GetCurrentThreadId(), &cur_nice) && cur_nice == base_nice);
    SetLastError(0);
    PCHECK(GetThreadPriority(bad) == THREAD_PRIORITY_ERROR_RETURN && GetLastError() == ERROR_INVALID_HANDLE);
    PCHECK(SetThreadPriority(me, THREAD_MODE_BACKGROUND_BEGIN));
    if (have_nice) PCHECK(read_linux_nice(GetCurrentThreadId(), &cur_nice) && cur_nice == base_nice);
    SetLastError(0);
    PCHECK(!SetThreadPriority(me, THREAD_MODE_BACKGROUND_BEGIN) && GetLastError() == ERROR_THREAD_MODE_ALREADY_BACKGROUND);
    PCHECK(SetThreadPriority(me, THREAD_MODE_BACKGROUND_END));
    SetLastError(0);
    PCHECK(!SetThreadPriority(me, THREAD_MODE_BACKGROUND_END) && GetLastError() == ERROR_THREAD_MODE_NOT_BACKGROUND);
    /* a suspended thread: the priority waits for it to start */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, idle_thread, ev, CREATE_SUSPENDED, NULL);
    PCHECK(t && SetThreadPriority(t, THREAD_PRIORITY_IDLE) && GetThreadPriority(t) == THREAD_PRIORITY_IDLE);
    ResumeThread(t);
    PCHECK(GetThreadPriority(t) == THREAD_PRIORITY_IDLE);
    SetEvent(ev); WaitForSingleObject(t, 5000); CloseHandle(t); CloseHandle(ev);
    PCHECK(SetThreadPriority(me, THREAD_PRIORITY_IDLE) && GetThreadPriority(me) == THREAD_PRIORITY_IDLE);
    if (have_nice) PCHECK(read_linux_nice(GetCurrentThreadId(), &cur_nice) && cur_nice == base_nice);
    PCHECK(SetThreadPriority(me, THREAD_PRIORITY_NORMAL) && GetThreadPriority(me) == THREAD_PRIORITY_NORMAL);
    if (have_nice) PCHECK(read_linux_nice(GetCurrentThreadId(), &cur_nice) && cur_nice == base_nice);
    /* priority classes */
    SetLastError(0);
    PCHECK(!SetPriorityClass(GetCurrentProcess(), 0x1200) && GetLastError() == ERROR_INVALID_PARAMETER);
    PCHECK(SetPriorityClass(GetCurrentProcess(), 0x12345678u) && GetPriorityClass(GetCurrentProcess()) == IDLE_PRIORITY_CLASS);
    PCHECK(SetPriorityClass(GetCurrentProcess(), IDLE_PRIORITY_CLASS) && GetPriorityClass(GetCurrentProcess()) == IDLE_PRIORITY_CLASS);
    if (have_nice) PCHECK(read_linux_nice(GetCurrentThreadId(), &cur_nice) && cur_nice == base_nice);
    PCHECK(SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS) && GetPriorityClass(GetCurrentProcess()) == BELOW_NORMAL_PRIORITY_CLASS);
    if (have_nice) PCHECK(read_linux_nice(GetCurrentThreadId(), &cur_nice) && cur_nice == base_nice);
    PCHECK(SetPriorityClass(GetCurrentProcess(), NORMAL_PRIORITY_CLASS) && GetPriorityClass(GetCurrentProcess()) == NORMAL_PRIORITY_CLASS);
    if (have_nice) PCHECK(read_linux_nice(GetCurrentThreadId(), &cur_nice) && cur_nice == base_nice);
    /* REALTIME_PRIORITY_CLASS: kept only when the token holds SeIncreaseBasePriorityPrivilege, else silently HIGH
     * (Windows); checked under a token without any privilege (impersonated), then the process's own */
    {
        HANDLE pt = NULL, rt = NULL, imp = NULL;
        int made = OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &pt)
                   && CreateRestrictedToken(pt, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &rt)
                   && DuplicateToken(rt, SecurityImpersonation, &imp);
        PCHECK(made);
        if (made && SetThreadToken(NULL, imp)) {
            SetLastError(0xdead);
            PCHECK(SetPriorityClass(GetCurrentProcess(), REALTIME_PRIORITY_CLASS) && GetPriorityClass(GetCurrentProcess()) == HIGH_PRIORITY_CLASS);
            PCHECK(GetLastError() == 0xdead);
            PCHECK(RevertToSelf());
        } else PCHECK(!"SetThreadToken");
        BOOL held = FALSE; LUID ib; DWORD n = 0; BYTE tpb[4096]; TOKEN_PRIVILEGES *tp = (TOKEN_PRIVILEGES *)tpb;
        if (pt && LookupPrivilegeValueA(NULL, "SeIncreaseBasePriorityPrivilege", &ib) && GetTokenInformation(pt, TokenPrivileges, tp, sizeof tpb, &n))
            for (DWORD i = 0; i < tp->PrivilegeCount; i++) if (!memcmp(&tp->Privileges[i].Luid, &ib, sizeof ib)) held = TRUE;
        PCHECK(SetPriorityClass(GetCurrentProcess(), REALTIME_PRIORITY_CLASS));
        PCHECK(GetPriorityClass(GetCurrentProcess()) == (held ? REALTIME_PRIORITY_CLASS : HIGH_PRIORITY_CLASS));
        PCHECK(SetPriorityClass(GetCurrentProcess(), NORMAL_PRIORITY_CLASS) && GetPriorityClass(GetCurrentProcess()) == NORMAL_PRIORITY_CLASS);
        if (imp) CloseHandle(imp);
        if (rt) CloseHandle(rt);
        if (pt) CloseHandle(pt);
    }
    SetLastError(0);
    PCHECK(!GetPriorityClass(bad) && GetLastError() == ERROR_INVALID_HANDLE);
    /* affinity (Win11 26100 sweep110: NULL out-ptr raises 0xC0000005 AV; invalid handle -> ERROR_INVALID_HANDLE) */
    DWORD_PTR pm = 0, sm = 0;
    SetLastError(0);
    PCHECK(!GetProcessAffinityMask(NULL, &pm, &sm) && GetLastError() == ERROR_INVALID_HANDLE);
    PCHECK(GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm) && pm && pm == sm);
    SetLastError(0);
    PCHECK(!SetThreadAffinityMask(me, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    PCHECK(SetThreadAffinityMask(me, 1) == pm);                                   /* returns the previous mask */
    PCHECK(SetThreadAffinityMask(me, pm) == 1);
    SetLastError(0);
    PCHECK(!SetProcessAffinityMask(GetCurrentProcess(), 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    PCHECK(SetProcessAffinityMask(GetCurrentProcess(), 1) && GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm) && pm == 1);
    SetLastError(0);
    PCHECK(!SetThreadAffinityMask(me, 2) && GetLastError() == ERROR_INVALID_PARAMETER || sm == 1);   /* outside the process mask */
    PCHECK(SetProcessAffinityMask(GetCurrentProcess(), sm));
    /* ideal processor. Audit 5.5: SetThreadIdealProcessor returned 0 for any handle and processor */
    {
        DWORD ncpu = GetActiveProcessorCount(0), maxp = MAXIMUM_PROCESSORS;
        PROCESSOR_NUMBER pn, prev;
        PCHECK(SetThreadIdealProcessor(me, 0) != (DWORD)-1);
        PCHECK(SetThreadIdealProcessor(me, maxp) == 0);                               /* MAXIMUM_PROCESSORS: query only */
        PCHECK(SetThreadIdealProcessor(me, ncpu - 1) == 0 && SetThreadIdealProcessor(me, maxp) == ncpu - 1);
        if (ncpu < 64 && ncpu != maxp)   /* a processor this machine lacks: accepted, nothing changes (Win11) */
            PCHECK(SetThreadIdealProcessor(me, ncpu) == ncpu - 1);
        DWORD bad_cpu[] = { 65, 0x80, 0x7FFFFFFF, 0xFFFFFFFF };
        for (int i = 0; i < 4; i++) {
            SetLastError(0);
            PCHECK(SetThreadIdealProcessor(me, bad_cpu[i]) == (DWORD)-1 && GetLastError() == ERROR_INVALID_PARAMETER);
        }
        PCHECK(SetThreadIdealProcessor(me, maxp) == ncpu - 1);                        /* failures change nothing */
        SetLastError(0);
        PCHECK(SetThreadIdealProcessor(bad, 0) == (DWORD)-1 && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        PCHECK(SetThreadIdealProcessor(NULL, 0) == (DWORD)-1 && GetLastError() == ERROR_INVALID_HANDLE);
        /* the Ex functions share it */
        memset(&pn, 0x5a, sizeof pn);
        PCHECK(GetThreadIdealProcessorEx(me, &pn) && pn.Group == 0 && pn.Number == ncpu - 1 && pn.Reserved == 0);
        pn.Group = 0; pn.Number = 0; pn.Reserved = 0; memset(&prev, 0x5a, sizeof prev);
        PCHECK(SetThreadIdealProcessorEx(me, &pn, &prev) && prev.Group == 0 && prev.Number == ncpu - 1 && prev.Reserved == 0);
        PCHECK(SetThreadIdealProcessorEx(me, &pn, NULL) && SetThreadIdealProcessor(me, maxp) == 0);
        pn.Group = 1; memset(&prev, 0x5a, sizeof prev); SetLastError(0);
        PCHECK(!SetThreadIdealProcessorEx(me, &pn, &prev) && GetLastError() == ERROR_INVALID_PARAMETER && prev.Group == 0x5a5a);
        pn.Group = 0; pn.Number = (BYTE)(ncpu < 255 ? ncpu : 255); SetLastError(0);
        PCHECK(ncpu > 255 || (!SetThreadIdealProcessorEx(me, &pn, NULL) && GetLastError() == ERROR_INVALID_PARAMETER));
        SetLastError(0);
        PCHECK(!SetThreadIdealProcessorEx(me, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        pn.Number = 0; SetLastError(0);
        PCHECK(!SetThreadIdealProcessorEx(bad, &pn, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        PCHECK(!GetThreadIdealProcessorEx(bad, &pn) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        PCHECK(!GetThreadIdealProcessorEx(me, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        pn.Number = 0; pn.Reserved = 1; SetLastError(0);
        PCHECK(!SetThreadIdealProcessorEx(me, &pn, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);   /* Reserved must be 0 */
        pn.Reserved = 0;
        /* group affinity: one group; a bad handle, another group or Reserved bits fail like Windows */
        GROUP_AFFINITY ga, ga2;
        PCHECK(GetThreadGroupAffinity(me, &ga) && ga.Mask && ga.Group == 0 && !ga.Reserved[0]);
        SetLastError(0);
        PCHECK(!GetThreadGroupAffinity(bad, &ga2) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        PCHECK(!SetThreadGroupAffinity(bad, &ga, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        PCHECK(!SetThreadGroupAffinity(me, NULL, NULL) && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        PCHECK(!SetThreadGroupAffinity(me, (GROUP_AFFINITY *)0x1234, NULL) && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        PCHECK(!SetThreadGroupAffinity(me, &ga, (GROUP_AFFINITY *)0x1234) && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        PCHECK(!GetThreadGroupAffinity(me, (GROUP_AFFINITY *)0x1234) && GetLastError() == ERROR_NOACCESS);
        ga2 = ga; ga2.Group = 99; SetLastError(0);
        PCHECK(!SetThreadGroupAffinity(me, &ga2, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        ga2 = ga; ga2.Reserved[1] = 1; SetLastError(0);
        PCHECK(!SetThreadGroupAffinity(me, &ga2, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        ga2 = ga; ga2.Mask = ga.Mask & (~ga.Mask + 1);   /* the lowest CPU: set, read back, restore */
        GROUP_AFFINITY old;
        PCHECK(SetThreadGroupAffinity(me, &ga2, &old) && old.Mask == ga.Mask);
        PCHECK(GetThreadGroupAffinity(me, &ga2) && ga2.Mask == (ga.Mask & (~ga.Mask + 1)));
        ga2.Mask = 0;   /* zero: the whole group */
        PCHECK(SetThreadGroupAffinity(me, &ga2, NULL) && GetThreadGroupAffinity(me, &ga2) && ga2.Mask == ga.Mask);
        /* per thread: another thread's does not move ours */
        HANDLE t = CreateThread(NULL, 0, ideal_thread, NULL, CREATE_SUSPENDED, NULL);
        PCHECK(t != NULL);
        if (t) {
            PCHECK(SetThreadIdealProcessor(t, ncpu - 1) != (DWORD)-1 && SetThreadIdealProcessor(t, maxp) == ncpu - 1);
            PCHECK(SetThreadIdealProcessor(me, maxp) == 0);
            ResumeThread(t); WaitForSingleObject(t, 5000); CloseHandle(t);
        }
    }
    /* The process mask reaches every Linux thread of the process, not only the Windows threads. Bug: the
     * process's original thread (the pid: what taskset -p and /proc/<pid>/status show) and Titania's own
     * threads stayed on every CPU. */
    if (sm != 1) {
        char before[64], list[64], now[64]; int n, differ;
        PCHECK(task_affinity(linux_id(GetCurrentProcessId()), before) && (strchr(before, '-') || strchr(before, ',')));
        PCHECK(SetProcessAffinityMask(GetCurrentProcess(), 1));
        PCHECK(task_affinity(linux_id(GetCurrentProcessId()), list) && !strchr(list, '-') && !strchr(list, ','));   /* one CPU */
        n = tasks_not_on(list, &differ);
        PCHECK(n >= 2 && differ == 0);                                            /* every task, this thread and the original one among them */
        PCHECK(GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm) && pm == 1);
        PCHECK(SetProcessAffinityMask(GetCurrentProcess(), 3));                       /* two CPUs: the thread mask stays inside */
        PCHECK(SetThreadAffinityMask(me, 2) != 0);
        PCHECK(task_affinity(linux_id(GetCurrentProcessId()), now) && (strchr(now, '-') || strchr(now, ',')));   /* the original thread: the process mask */
        PCHECK(task_affinity(linux_id(GetCurrentThreadId()), list) && !strchr(list, '-') && !strchr(list, ','));   /* this thread: its own */
        PCHECK(SetThreadAffinityMask(me, 3) == 2);
        PCHECK(task_affinity(linux_id(GetCurrentThreadId()), list) && !strcmp(list, now));
        PCHECK(SetProcessAffinityMask(GetCurrentProcess(), sm));
        PCHECK(SetThreadAffinityMask(me, sm) == sm);   /* SetProcessAffinityMask gave every thread its mask (Windows; Wine's thread.c) */
        PCHECK(task_affinity(linux_id(GetCurrentProcessId()), now) && !strcmp(now, before));     /* back on what it had */
        PCHECK(tasks_not_on(before, &differ) >= 2 && differ == 0);
    }
    return pfails;
}
/* TlsAlloc/TlsFree (Wine's kernel32/tests/thread.c values) */
static int tls_free_tests(void)
{
    int ok = 1;
#define T(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); ok = 0; } } while (0)
    DWORD i = TlsAlloc();
    T(i != TLS_OUT_OF_INDEXES);
    T(TlsGetValue(i) == NULL);
    SetLastError(0xCAFEF00D);
    T(TlsFree(i) && GetLastError() == 0xCAFEF00D);
    /* bug: freeing an index twice, out of range or never allocated did not fail with
     * ERROR_INVALID_PARAMETER (TRUE for an unallocated one, no error code otherwise) */
    SetLastError(0xCAFEF00D);
    T(!TlsFree(i) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xCAFEF00D);
    T(!TlsFree(TLS_OUT_OF_INDEXES) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xCAFEF00D);
    T(!TlsFree(1087) && GetLastError() == ERROR_INVALID_PARAMETER);   /* the last expansion slot, never allocated */
#undef T
    return ok;
}

/* SetThreadDescription / GetThreadDescription (Wine's kernel32/tests/thread.c values) */
static DWORD WINAPI quick_thread(void *p) { (void)p; return 0; }
static DWORD WINAPI own_id_thread(void *p) { (void)p; return GetCurrentThreadId(); }
static int thread_description_tests(void)
{
    int ok = 1;
#define T(c) do { if (!(c)) { printf("description FAIL line %d: %s\n", __LINE__, #c); ok = 0; } } while (0)
    /* Windows returns HRESULT_FROM_NT(STATUS_SUCCESS), not S_OK (Wine's test checks the same) */
#define HR_NT_OK ((HRESULT)0x10000000)
    WCHAR *d = NULL;
    T(GetThreadDescription(GetCurrentThread(), &d) == HR_NT_OK && d && !wcscmp(d, L"")); LocalFree(d);
    T(SetThreadDescription(GetCurrentThread(), L"main thread") == HR_NT_OK);
    T(GetThreadDescription(GetCurrentThread(), &d) == HR_NT_OK && d && !wcscmp(d, L"main thread")); LocalFree(d);
    /* bug: a NULL description failed with E_HANDLE; Windows clears the description */
    T(SetThreadDescription(GetCurrentThread(), NULL) == HR_NT_OK);
    T(GetThreadDescription(GetCurrentThread(), &d) == HR_NT_OK && d && !wcscmp(d, L"")); LocalFree(d);
    /* bug: an invalid handle gave HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE); Windows returns
     * HRESULT_FROM_NT(STATUS_INVALID_HANDLE) */
    T(SetThreadDescription((HANDLE)(ULONG_PTR)0xdead0, L"x") == (HRESULT)0xD0000008);
    d = (WCHAR *)1;
    T(GetThreadDescription((HANDLE)(ULONG_PTR)0xdead0, &d) == (HRESULT)0xD0000008 && d == NULL);
    T(SetThreadDescription(CreateEventA(NULL, FALSE, FALSE, NULL), L"x") == (HRESULT)0xC0000024 + 0x10000000);   /* STATUS_OBJECT_TYPE_MISMATCH */
    T(SetThreadDescription(GetCurrentProcess(), L"x") == (HRESULT)0xD0000024);   /* the process pseudo-handle too */
    /* bug: naming a thread that had ended renamed whichever Linux thread had since been given the
     * ended thread's pthread descriptor (glibc reuses them); the name stays with the thread object */
    HANDLE a = CreateThread(NULL, 0, quick_thread, NULL, 0, NULL);
    T(WaitForSingleObject(a, 5000) == WAIT_OBJECT_0);
    Sleep(50);   /* let the ended thread give its stack back */
    HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE b = CreateThread(NULL, 0, idle_thread, go, 0, NULL);
    T(SetThreadDescription(b, L"other") == HR_NT_OK);
    T(SetThreadDescription(a, L"stale") == HR_NT_OK);
    T(GetThreadDescription(a, &d) == HR_NT_OK && d && !wcscmp(d, L"stale")); LocalFree(d);
    /* bug: GetThreadId gave 0 for a thread that had not run yet (the ID was only known once it
     * started); Windows assigns it at creation, and the comm check below read task/0 */
    for (int i = 0; i < 20; i++) {
        HANDLE s = CreateThread(NULL, 0, own_id_thread, NULL, CREATE_SUSPENDED, NULL);
        DWORD id = GetThreadId(s), code = 0;
        HANDLE o = OpenThread(THREAD_QUERY_INFORMATION, FALSE, id);
        T(id != 0 && o != NULL);
        T(GetThreadId((HANDLE)(ULONG_PTR)0xdead0) == 0 && GetThreadId(GetCurrentThread()) == GetCurrentThreadId());
        if (o) { T(GetThreadId(o) == id); CloseHandle(o); }
        ResumeThread(s);
        T(WaitForSingleObject(s, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(s, &code) && code == id);
        CloseHandle(s);
    }
    char path[96], comm[32] = ""; DWORD n = 0;
    snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%lu\\comm", linux_id(GetThreadId(b)));
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) { ReadFile(f, comm, sizeof comm - 1, &n, NULL); CloseHandle(f); comm[n] = 0; }
    T(!strncmp(comm, "other", 5));
    SetEvent(go); WaitForSingleObject(b, 5000);
    CloseHandle(a); CloseHandle(b); CloseHandle(go);
#undef T
    return ok;
}

/* ---- NtYieldExecution / SwitchToThread / Sleep(0) / NtSetTimerResolution ---- */
static volatile LONG64 sib_spins; static volatile LONG sib_stop;
static DWORD WINAPI sibling(void *p) { (void)p; while (!sib_stop) sib_spins++; return 0; }
typedef LONG (WINAPI *NtYield_t)(void);
typedef LONG (WINAPI *NtSetRes_t)(ULONG, BOOLEAN, ULONG *);
typedef LONG (WINAPI *NtQueryRes_t)(ULONG *, ULONG *, ULONG *);
/* the smallest step of KUSER_SHARED_DATA's TickCount seen in ~100 ms: the clock period. The page,
 * not GetTickCount: that reads the clock itself and has 1 ms steps whatever the period is. */
static DWORD page_tick(void) { return *(const volatile DWORD *)(ULONG_PTR)0x7FFE0320; }
static DWORD tick_step(void)
{
    DWORD best = 1000, last = page_tick(), t0 = GetTickCount();
    while (GetTickCount() - t0 < 100) {
        DWORD t = page_tick();
        if (t != last) { if (t - last < best) best = t - last; last = t; }
    }
    return best;
}
/* tick_step() over up to five windows: a loaded machine can keep this thread off the CPU for most of
 * a window and so miss every short step. Fine: a majority (3) of the windows saw a step of at most
 * 2 ms (one late updater step of a coarse page cannot fake that); coarse: one window in range. */
static int tick_fine(void) { int n = 0; for (int i = 0; i < 5 && n < 3; i++) n += tick_step() <= 2; return n >= 3; }   /* a majority */
static DWORD tick_coarse(void)
{
    DWORD s = 0;
    for (int i = 0; i < 5; i++) { s = tick_step(); if (s >= 10 && s <= 16) break; }
    return s;
}
static DWORD WINAPI res_thread(void *p)
{
    NtSetRes_t set = (NtSetRes_t)p; ULONG cur;
    for (int i = 0; i < 200; i++) { set(10000 + i, TRUE, &cur); set(0, FALSE, &cur); SwitchToThread(); }
    return 0;
}
static int yield_tests(void)
{
    int fails = 0;
#define Y(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NtYield_t pNtYieldExecution = (NtYield_t)GetProcAddress(nt, "NtYieldExecution");
    NtSetRes_t pNtSetTimerResolution = (NtSetRes_t)GetProcAddress(nt, "NtSetTimerResolution");
    NtQueryRes_t pNtQueryTimerResolution = (NtQueryRes_t)GetProcAddress(nt, "NtQueryTimerResolution");
    Y(pNtYieldExecution && pNtSetTimerResolution && pNtQueryTimerResolution);
    if (!pNtYieldExecution || !pNtSetTimerResolution || !pNtQueryTimerResolution) return fails;

    /* A ready thread on this processor: yielding hands it the CPU and reports STATUS_SUCCESS.
     * bug: NtYieldExecution returned STATUS_NO_YIELD_PERFORMED exactly when sched_yield succeeded. */
    DWORD_PTR pm, sm; GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm);
    DWORD_PTR cpu = pm & -pm;
    DWORD_PTR old = SetThreadAffinityMask(GetCurrentThread(), cpu);
    HANDLE t = CreateThread(NULL, 0, sibling, NULL, CREATE_SUSPENDED, NULL);
    SetThreadAffinityMask(t, cpu); ResumeThread(t);
    while (!sib_spins) Sleep(1);
    int yielded = 0, switched = 0, progressed = 0;
    for (int i = 0; i < 50; i++) {
        LONG64 a = sib_spins;
        if (pNtYieldExecution() == 0) yielded++;
        if (sib_spins != a) progressed++;
        if (SwitchToThread()) switched++;
    }
    LONG64 a = sib_spins; Sleep(0); int sleep0_ran = sib_spins != a;   /* Sleep(0) yields to ready threads too */
    sib_stop = 1;
    Y(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0); CloseHandle(t);
    /* the scheduler may decline a yield while the sibling is not eligible yet (EEVDF, other load on
     * the CPU), so only "some of them did" is certain; the bug made every one report no yield */
    if (!yielded || !switched || !progressed)
        printf("yield with a ready sibling: NtYieldExecution success %d/50, SwitchToThread TRUE %d/50, sibling ran %d/50, Sleep(0) %d\n",
               yielded, switched, progressed, sleep0_ran);
    Y(yielded >= 1 && switched >= 1 && progressed >= 1);
    /* Alone on the processor there is usually nobody to yield to: STATUS_NO_YIELD_PERFORMED and
     * SwitchToThread FALSE. Other processes may own this CPU at any moment, so only the values are pinned. */
    int noyield = 0, falses = 0;
    for (int i = 0; i < 2000; i++) {
        LONG r = pNtYieldExecution();
        Y(r == 0 || r == 0x40000024);
        if (r == 0x40000024) noyield++;
        BOOL b = SwitchToThread();
        Y(b == TRUE || b == FALSE);
        if (!b) falses++;
    }
    if (!noyield || !falses) printf("note: no idle processor seen (NO_YIELD %d, FALSE %d of 2000)\n", noyield, falses);
    SetThreadAffinityMask(GetCurrentThread(), old);

    /* NtSetTimerResolution drives the clock period like timeBeginPeriod (winmm calls it on Windows).
     * bug: it only echoed the value; the tick count in KUSER_SHARED_DATA kept ticking at 15.6 ms.
     * run_tests.sh runs this with TITANIA_TICK_MS=15.625 (the default period is 1 ms;
     * tests/kernelext.c covers that). */
    ULONG mn = 0, mx = 0, cur = 0;
    Y(pNtQueryTimerResolution(&mn, &mx, &cur) == 0 && mn == 156250 && mx <= 10000 && cur >= mx && cur <= mn);
    Y(pNtSetTimerResolution(10000, FALSE, &cur) == (LONG)0xC0000245);   /* STATUS_TIMER_RESOLUTION_NOT_SET */
    DWORD coarse = tick_coarse();
    Y(coarse >= 10 && coarse <= 16);   /* 15.625 ms ticks (a late wake-up under load shortens one step) */
    Y(pNtSetTimerResolution(10000, TRUE, &cur) == 0 && cur <= 10000 && cur >= mx);
    Y(tick_fine());
    Y(pNtQueryTimerResolution(&mn, &mx, &cur) == 0 && cur <= 10000);
    Y(pNtSetTimerResolution(1, TRUE, &cur) == 0 && cur == mx);            /* clamped to the finest */
    Y(pNtSetTimerResolution(0, FALSE, &cur) == 0);                        /* releases the process's request */
    Y(pNtSetTimerResolution(0, FALSE, &cur) == (LONG)0xC0000245);
    /* misuse: NULL outputs fail with STATUS_ACCESS_VIOLATION and change nothing; a huge request is
     * the coarsest, not a wrapped-around fine one (bug: (want + 9999) overflowed to a 1 ms period) */
    Y(pNtQueryTimerResolution(NULL, &mx, &cur) == (LONG)0xC0000005);
    Y(pNtQueryTimerResolution(&mn, &mx, NULL) == (LONG)0xC0000005);
    Y(pNtSetTimerResolution(10000, TRUE, NULL) == (LONG)0xC0000005);
    Y(pNtSetTimerResolution(0, FALSE, &cur) == (LONG)0xC0000245);         /* the NULL call set nothing */
    Y(pNtSetTimerResolution(0xFFFFFFFF, TRUE, &cur) == 0 && cur >= mx && cur <= mn);
    Sleep(40);
    { DWORD s = tick_coarse(); if (s < 10) printf("tick step after a huge request: %lu\n", s); Y(s >= 10 && s <= 16); }
    Y(pNtSetTimerResolution(10000, TRUE, &cur) == 0);                     /* a second Set replaces the first */
    Y(tick_fine());
    Y(pNtSetTimerResolution(0, FALSE, &cur) == 0);
    /* threads requesting and releasing at once: the lock keeps the request consistent */
    { HANDLE th[4]; for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, res_thread, (void *)pNtSetTimerResolution, 0, NULL);
      WaitForMultipleObjects(4, th, TRUE, 10000); for (int i = 0; i < 4; i++) CloseHandle(th[i]); }
    Y(pNtSetTimerResolution(0, FALSE, &cur) == 0 || pNtSetTimerResolution(0, FALSE, &cur) == (LONG)0xC0000245);
    Sleep(40);   /* the first coarse tick after a fine one is a partial step */
    DWORD back = tick_coarse();
    if (back < 10 || back > 16) printf("tick step after release: %lu (coarse %lu)\n", back, coarse);
    Y(back >= 10 && back <= 16);
    /* timeBeginPeriod(1): Sleep(1) sleeps about a millisecond, never less than the request rounded to ticks */
    Y(timeBeginPeriod(1) == TIMERR_NOERROR);
    LARGE_INTEGER f, q0, q1; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&q0);
    for (int i = 0; i < 20; i++) Sleep(1);
    QueryPerformanceCounter(&q1);
    double ms = (double)(q1.QuadPart - q0.QuadPart) * 1000.0 / (double)f.QuadPart;
    Y(ms >= 10.0 && ms < 200.0);
    Y(timeEndPeriod(1) == TIMERR_NOERROR);
    Y(timeEndPeriod(1) == TIMERR_NOCANDO);
#undef Y
    return fails;
}

/* The stack at a thread's start routine, as Wine lays it out (x86: RtlUserThreadStart aligns to 16, BaseThreadInitThunk
 * pushes five values and calls: esp = 4 mod 16 at the entry; x64: rsp = 8 mod 16, any call). Bug: x86 entered it with
 * esp = 12 mod 16; Easy Anti-Cheat's 32-bit EOS bootstrapper runs its Linux module on such a thread, whose fork() in a
 * host libc using movaps on the stack took a general protection fault (BattleBit Remastered on CachyOS). */
DWORD WINAPI start_sp_probe(void *arg);
#ifdef _WIN64
__asm__(".globl start_sp_probe\nstart_sp_probe:\n    movq %rsp, %rax\n    andl $15, %eax\n    ret\n");
#else
__asm__(".globl _start_sp_probe@4\n_start_sp_probe@4:\n    movl %esp, %eax\n    andl $15, %eax\n    ret $4\n");
#endif
static int start_stack_tests(void)
{
    DWORD want = sizeof(void *) == 8 ? 8 : 4, code[3] = { 99, 99, 99 };
    for (int i = 0; i < 3; i++) {   /* the same on every thread, whatever the host stack */
        HANDLE t = CreateThread(NULL, i ? 65536u * i : 0, start_sp_probe, NULL, 0, NULL);
        PCHECK(t && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code[i]));
        if (t) CloseHandle(t);
        PCHECK(code[i] == want);
    }
    printf("start routine stack: %lu %lu %lu mod 16\n", code[0], code[1], code[2]);
    return pfails;
}
/* NtSetInformationProcess and the kernel32 calls on it (bug: every class reported success, these calls too):
 * real effect and read-back, or an NT status for what Titania cannot do */
typedef LONG (WINAPI *sip_fn)(HANDLE, int, void *, ULONG);
typedef LONG (WINAPI *qip_fn)(HANDLE, int, void *, ULONG, ULONG *);
static int enable_privilege(const char *name, BOOL on)
{
    HANDLE tok; TOKEN_PRIVILEGES tp = { 1, { { { 0, 0 }, on ? SE_PRIVILEGE_ENABLED : 0 } } };
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &tok)) return 0;
    int ok = LookupPrivilegeValueA(NULL, name, &tp.Privileges[0].Luid) && AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL)
             && GetLastError() == ERROR_SUCCESS;
    CloseHandle(tok);
    return ok;
}
/* another process that cannot answer for its settings (review 248 H1: a host process, with no handle broker, cost 5 s
 * per call, a stopped Titania one 5 s too; a process walk took minutes): each call < 300 ms, with the defaults.
 * set_class: SetPriorityClass(NORMAL) too (it renices a host process's main thread: only where that changes nothing) */
static double pinfo_ms(LARGE_INTEGER t0)
{
    LARGE_INTEGER f, t; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t);
    return (double)(t.QuadPart - t0.QuadPart) * 1000.0 / (double)f.QuadPart;
}
#define PFAST(what, c) do { LARGE_INTEGER t0_; QueryPerformanceCounter(&t0_); int ok_ = (c); double ms_ = pinfo_ms(t0_); \
    if (!ok_ || ms_ >= 300) { printf("FAIL line %d (%s, %.0f ms): %s\n", __LINE__, what, ms_, #c); pfails++; } } while (0)
static void pinfo_fast_checks(HANDLE p, sip_fn sip, qip_fn qip, const char *what, int set_class)
{
    DWORD_PTR opm, osm, pm = 0, sm = 0;
    GetProcessAffinityMask(GetCurrentProcess(), &opm, &osm);
    PFAST(what, GetPriorityClass(p) == NORMAL_PRIORITY_CLASS);
    PFAST(what, GetProcessAffinityMask(p, &pm, &sm) && sm == osm && pm == osm);
    BOOL b = 7; PFAST(what, GetProcessPriorityBoost(p, &b) && b == FALSE);
    SIZE_T mn = 0, mx = 0; DWORD fl = 0;
    PFAST(what, GetProcessWorkingSetSizeEx(p, &mn, &mx, &fl) && mn == 200 * 1024 && mx == 1380 * 1024);
    /* NtQueryInformationProcess: no Win32 last error from it (review 248 N2) */
    BYTE pc[2] = { 9, 9 }; SetLastError(0xdead);
    PFAST(what, qip(p, 18, pc, 2, NULL) == 0 && pc[0] == 0 && pc[1] == 2 && GetLastError() == 0xdead);
    ULONG v = 9; PFAST(what, qip(p, 22, &v, 4, NULL) == 0 && v == 0);
    v = 9; PFAST(what, qip(p, 33, &v, 4, NULL) == 0 && v == 2);
    v = 9; PFAST(what, qip(p, 39, &v, 4, NULL) == 0 && v == 5);
    PROCESS_POWER_THROTTLING_STATE pt; memset(&pt, 0xcc, sizeof pt);
    PFAST(what, qip(p, 77, &pt, sizeof pt, NULL) == 0 && pt.Version == 1 && pt.ControlMask == 0 && pt.StateMask == 0);
    ULONG ls[2] = { 7, 7 }; PFAST(what, qip(p, 97, ls, 8, NULL) == (LONG)0xC000000D && ls[0] == 7 && ls[1] == 7);   /* (its own process only) */
    /* sets: hints succeed (nothing to keep), the others ACCESS_DENIED, the priority class renices */
    v = 1; PFAST(what, sip(p, 39, &v, 4) == 0);
    ULONG cl[2] = { 1, 0 }; PFAST(what, sip(p, 97, cl, 8) == (LONG)0xC000000D);
    SetLastError(0); PFAST(what, !SetProcessAffinityMask(p, osm) && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0); PFAST(what, !SetProcessPriorityBoost(p, TRUE) && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0); PFAST(what, !SetProcessWorkingSetSize(p, 1 << 20, 4 << 20) && GetLastError() == ERROR_ACCESS_DENIED);
    v = 1; PFAST(what, sip(p, 33, &v, 4) == (LONG)0xC0000022);
    if (set_class) PFAST(what, SetPriorityClass(p, NORMAL_PRIORITY_CLASS));
}
/* a child suspended as a whole (NtSuspendProcess): its settings are read and set as those of a running one (recorded on
 * Windows 11 10.0.26100, own-tests run, x64 and x86; the defaults and ACCESS_DENIED came from the SIGSTOP this used to
 * be). pt0: its throttling state read before the stop; the other values are what process_info_tests set */
static void pinfo_suspended_checks(HANDLE p, sip_fn sip, qip_fn qip, const PROCESS_POWER_THROTTLING_STATE *pt0)
{
    const char *what = "stopped";
    DWORD_PTR opm, osm, pm = 0, sm = 0;
    GetProcessAffinityMask(GetCurrentProcess(), &opm, &osm);
    PFAST(what, GetPriorityClass(p) == IDLE_PRIORITY_CLASS);
    PFAST(what, GetProcessAffinityMask(p, &pm, &sm) && sm == osm && pm == osm);
    BOOL b = 7; PFAST(what, GetProcessPriorityBoost(p, &b) && b == FALSE);
    SIZE_T mn = 0, mx = 0; DWORD fl = 0;
    PFAST(what, GetProcessWorkingSetSizeEx(p, &mn, &mx, &fl) && mn == 2 << 20 && mx == 4 << 20);
    BYTE pc[2] = { 9, 9 }; SetLastError(0xdead);
    PFAST(what, qip(p, 18, pc, 2, NULL) == 0 && pc[0] == 0 && pc[1] == 1 && GetLastError() == 0xdead);
    ULONG v = 9; PFAST(what, qip(p, 22, &v, 4, NULL) == 0 && v == 0);
    v = 9; PFAST(what, qip(p, 33, &v, 4, NULL) == 0 && v == 1);
    v = 9; PFAST(what, qip(p, 39, &v, 4, NULL) == 0 && v == 1);
    PROCESS_POWER_THROTTLING_STATE pt; memset(&pt, 0xcc, sizeof pt);
    PFAST(what, qip(p, 77, &pt, sizeof pt, NULL) == 0 && pt.Version == 1 && pt.ControlMask != 0 && !memcmp(&pt, pt0, sizeof pt));
    ULONG ls[2] = { 7, 7 }; PFAST(what, qip(p, 97, ls, 8, NULL) == (LONG)0xC000000D && ls[0] == 7 && ls[1] == 7);
    v = 1; PFAST(what, sip(p, 39, &v, 4) == 0);
    ULONG cl[2] = { 1, 0 }; PFAST(what, sip(p, 97, cl, 8) == (LONG)0xC000000D);
    PFAST(what, SetProcessAffinityMask(p, osm));
    PFAST(what, SetProcessPriorityBoost(p, TRUE));
    PFAST(what, SetProcessWorkingSetSize(p, 1 << 20, 4 << 20));
    v = 1; PFAST(what, sip(p, 33, &v, 4) == 0);
    PFAST(what, SetPriorityClass(p, NORMAL_PRIORITY_CLASS));
}
/* the target's own check (review 248 L1): REALTIME and I/O priority high from a sender below high integrity are refused
 * there (SeIncreaseBasePriorityPrivilege belongs to an elevated token), even when the sender says it holds the privilege.
 * Run as a medium-integrity process on another one (pid): 0 passed, 2 skipped (no privilege in the token), 1 failed */
static int pinfo_il_child(DWORD pid)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    sip_fn sip = (sip_fn)GetProcAddress(nt, "NtSetInformationProcess");
    qip_fn qip = (qip_fn)GetProcAddress(nt, "NtQueryInformationProcess");
    if (!enable_privilege("SeIncreaseBasePriorityPrivilege", TRUE)) return 2;
    HANDLE c = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_INFORMATION, FALSE, pid);
    if (!c) return 1;
    PCHECK(SetPriorityClass(c, BELOW_NORMAL_PRIORITY_CLASS) && GetPriorityClass(c) == BELOW_NORMAL_PRIORITY_CLASS);   /* reached */
    /* Win11 26100 (threads:651-655): SeIncreaseBasePriorityPrivilege grants REALTIME & IoPriorityHigh even at medium IL; IoPriorityCritical (4) -> STATUS_INVALID_PARAMETER */
    PCHECK(SetPriorityClass(c, REALTIME_PRIORITY_CLASS) && GetPriorityClass(c) == REALTIME_PRIORITY_CLASS);
    BYTE pc[2] = { 0, 4 }; PCHECK(sip(c, 18, pc, 2) == 0 && GetPriorityClass(c) == REALTIME_PRIORITY_CLASS);
    ULONG v = 3; PCHECK(sip(c, 33, &v, 4) == 0);
    v = 4; PCHECK(sip(c, 33, &v, 4) == (LONG)0xC000000D);
    v = 9; PCHECK(qip(c, 33, &v, 4, NULL) == 0 && v == 3);
    v = 1; PCHECK(sip(c, 33, &v, 4) == 0);
    v = 9; PCHECK(qip(c, 33, &v, 4, NULL) == 0 && v == 1);
    CloseHandle(c);
    return pfails ? 1 : 0;
}
/* a live target whose one broker listener is busy (run with TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_ACCEPT_DELAY=400, which the
 * child inherits: each request waits 400 ms there): its settings are still set and read back (review 248 R-M1: the
 * caller gave up after 200 ms and the target dropped the late request; SetPriorityClass reported TRUE all the same).
 * Suspended as a whole it is still answered, with its own values, and at once (300 ms each: Windows needs no help of the
 * target for them) */
static int pinfo_busy_tests(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    sip_fn sip = (sip_fn)GetProcAddress(nt, "NtSetInformationProcess");
    qip_fn qip = (qip_fn)GetProcAddress(nt, "NtQueryInformationProcess");
    LONG (WINAPI *nsus)(HANDLE) = (void *)GetProcAddress(nt, "NtSuspendProcess");
    LONG (WINAPI *nres)(HANDLE) = (void *)GetProcAddress(nt, "NtResumeProcess");
    char exe[MAX_PATH], cmd[MAX_PATH + 8];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\"", exe);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    PCHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi));
    if (!pi.hProcess) return 1;
    HANDLE c = pi.hProcess;
    DWORD_PTR pm = 0, sm = 0, cpm = 0, csm = 0;
    GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm);
    PCHECK(SetPriorityClass(c, HIGH_PRIORITY_CLASS) && GetPriorityClass(c) == HIGH_PRIORITY_CLASS);
    BYTE pc[2] = { 9, 9 }; PCHECK(qip(c, 18, pc, 2, NULL) == 0 && pc[1] == 3 /* PROCESS_PRIORITY_CLASS_HIGH */);
    DWORD_PTR one = sm & (~sm + 1);
    PCHECK(SetProcessAffinityMask(c, one) && GetProcessAffinityMask(c, &cpm, &csm) && cpm == one && csm == sm);
    BOOL b = FALSE; PCHECK(SetProcessPriorityBoost(c, TRUE) && GetProcessPriorityBoost(c, &b) && b);
    SIZE_T mn = 0, mx = 0; PCHECK(SetProcessWorkingSetSize(c, 1 << 20, 4 << 20) && GetProcessWorkingSetSize(c, &mn, &mx) && mn == 1 << 20 && mx == 4 << 20);
    ULONG v = 1; PCHECK(sip(c, 39, &v, 4) == 0);
    v = 9; PCHECK(qip(c, 39, &v, 4, NULL) == 0 && v == 1);
    v = 1; PCHECK(sip(c, 33, &v, 4) == 0);
    v = 9; PCHECK(qip(c, 33, &v, 4, NULL) == 0 && v == 1);
    if (nsus && nres && nsus(c) == 0) {
        PFAST("busy, stopped", GetPriorityClass(c) == HIGH_PRIORITY_CLASS);
        PFAST("busy, stopped", SetProcessPriorityBoost(c, FALSE));
        v = 1; PFAST("busy, stopped", sip(c, 39, &v, 4) == 0);
        PCHECK(nres(c) == 0);
        PCHECK(GetPriorityClass(c) == HIGH_PRIORITY_CLASS && GetProcessPriorityBoost(c, &b) && !b);
    } else PCHECK(0);
    TerminateProcess(c, 0); WaitForSingleObject(c, 5000);
    CloseHandle(pi.hThread); CloseHandle(c);
    printf("%s\n", pfails ? "PINFO BUSY FAIL" : "PINFO BUSY OK");
    return pfails ? 1 : 0;
}
/* a child stopped from Linux (SIGSTOP, job control, a debugger): nothing in it runs, its broker neither, and what needs it
 * fails soon (review 248 H1). tests/run_tests.sh sends the signals our STOPME and CONTME lines ask for */
static char linux_state(DWORD pid)
{
    char path[64], buf[512] = ""; snprintf(path, sizeof path, "Z:\\proc\\%lu\\stat", linux_id(pid));
    FILE *f = fopen(path, "r"); if (!f) return 0;
    if (!fgets(buf, sizeof buf, f)) buf[0] = 0;
    fclose(f);
    char *q = strrchr(buf, ')');
    return q && q[1] ? q[2] : 0;
}
#define PSOON(c) do { ULONGLONG t0_ = GetTickCount64(); SetLastError(0); PCHECK(c); PCHECK(GetTickCount64() - t0_ < 2000); } while (0)
static int linux_stopped_tests(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    sip_fn sip = (sip_fn)GetProcAddress(nt, "NtSetInformationProcess");
    qip_fn qip = (qip_fn)GetProcAddress(nt, "NtQueryInformationProcess");
    LONG (WINAPI *nsus)(HANDLE) = (void *)GetProcAddress(nt, "NtSuspendProcess");
    char exe[MAX_PATH], cmd[MAX_PATH + 8];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\"", exe);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    PCHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi));
    HANDLE c = pi.hProcess;
    if (!c) return 1;
    DWORD *a = VirtualAllocEx(c, NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE), v = 0x12345678, r = 0; SIZE_T n = 0;
    HANDLE d = NULL; DWORD handles = 0, now = 1;
    PCHECK(a != NULL && GetProcessHandleCount(c, &handles));
    printf("STOPME %lu\n", linux_id(pi.dwProcessId)); fflush(stdout);
    for (int i = 0; i < 30000 && linux_state(pi.dwProcessId) != 'T'; i++) Sleep(1);
    PCHECK(linux_state(pi.dwProcessId) == 'T');
    pinfo_fast_checks(c, sip, qip, "stopped from Linux", 1);
    PSOON(!VirtualAllocEx(c, NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) && GetLastError() == ERROR_ACCESS_DENIED);
    PSOON(!CreateRemoteThread(c, NULL, 0, (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetCurrentProcessId"), NULL, 0, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    PSOON(nsus(c) == (LONG)0xC0000022);
    PSOON(!DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), c, &d, 0, FALSE, DUPLICATE_SAME_ACCESS));
    PSOON(WriteProcessMemory(c, a, &v, 4, &n) && n == 4);
    PSOON(ReadProcessMemory(c, a, &r, 4, &n) && n == 4 && r == v);
    printf("CONTME %lu\n", linux_id(pi.dwProcessId)); fflush(stdout);
    for (int i = 0; i < 30000 && linux_state(pi.dwProcessId) == 'T'; i++) Sleep(1);
    PCHECK(linux_state(pi.dwProcessId) != 'T');
    /* what could not be set is not set late */
    BOOL b = 7; SIZE_T mn = 0, mx = 0; ULONG u = 9;
    PCHECK(GetPriorityClass(c) == NORMAL_PRIORITY_CLASS);
    PCHECK(GetProcessPriorityBoost(c, &b) && !b);
    PCHECK(GetProcessWorkingSetSize(c, &mn, &mx) && mn == 200 * 1024 && mx == 1380 * 1024);
    PCHECK(qip(c, 33, &u, 4, NULL) == 0 && u == 2);
    u = 9; PCHECK(qip(c, 39, &u, 4, NULL) == 0 && u == 5);
    PCHECK(SetProcessPriorityBoost(c, TRUE) && GetProcessPriorityBoost(c, &b) && b);   /* reached again */
    /* bug: the NtSuspendProcess and the DuplicateHandle that had failed were done now */
    PCHECK(SuspendThread(pi.hThread) == 1 && ResumeThread(pi.hThread) == 2);
    PCHECK(GetProcessHandleCount(c, &now) && now == handles);
    PCHECK(ResumeThread(pi.hThread) == 1);
    TerminateProcess(c, 0); WaitForSingleObject(c, 5000);
    CloseHandle(pi.hThread); CloseHandle(c);
    printf("%s\n", pfails ? "LINUX STOPPED FAIL" : "LINUX STOPPED OK");
    return pfails ? 1 : 0;
}
static int process_info_tests(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    sip_fn sip = (sip_fn)GetProcAddress(nt, "NtSetInformationProcess");
    qip_fn qip = (qip_fn)GetProcAddress(nt, "NtQueryInformationProcess");
    HANDLE self = GetCurrentProcess(), ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE qonly = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    HANDLE full = OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId());
    ULONG v = 0, ret = 0; ULONG_PTR mask; BYTE pc[2]; LONG st;
    PCHECK(sip && qip && qonly && full);
    if (!sip || !qip) return pfails;
    /* handles: none, not a process, no PROCESS_SET_INFORMATION */
    v = 1;
    PCHECK(sip(NULL, 22, &v, 4) == (LONG)0xC0000008);
    PCHECK(sip((HANDLE)(ULONG_PTR)0xdead0, 22, &v, 4) == (LONG)0xC0000008);
    PCHECK(sip(ev, 22, &v, 4) == (LONG)0xC0000024);
    PCHECK(sip(qonly, 22, &v, 4) == (LONG)0xC0000022);
    /* query-only, unknown and negative classes */
    PCHECK(sip(self, 0, &v, 4) == (LONG)0xC0000003);
    PCHECK(sip(self, 27, &v, 4) == (LONG)0xC0000003);
    PCHECK(sip(self, 1000, &v, 4) == (LONG)0xC0000003);
    PCHECK(sip(self, -1, &v, 4) == (LONG)0xC0000003);
    /* ProcessPriorityClass: PROCESS_PRIORITY_CLASS, 2 bytes */
    pc[0] = 0; pc[1] = 5;                                                       /* below normal */
    PCHECK(sip(self, 18, pc, 2) == 0);
    PCHECK(GetPriorityClass(self) == BELOW_NORMAL_PRIORITY_CLASS);
    memset(pc, 0xcc, 2);
    PCHECK(qip(self, 18, pc, 2, &ret) == 0 && pc[1] == 5 && pc[0] == 0 && ret == 2);
    PCHECK(qip(self, 18, pc, 1, &ret) == (LONG)0xC0000004 && ret == 2);
    PCHECK(sip(self, 18, pc, 1) == (LONG)0xC0000004);
    PCHECK(sip(self, 18, pc, 4) == (LONG)0xC0000004);
    /* Win11 26100 (threads:734, 739): class 0 is accepted and sets NORMAL_PRIORITY_CLASS */
    pc[1] = 0; PCHECK(sip(self, 18, pc, 2) == 0);
    pc[1] = 7; PCHECK(sip(self, 18, pc, 2) == (LONG)0xC000000D);
    pc[1] = 255; PCHECK(sip(self, 18, pc, 2) == (LONG)0xC000000D);
    enable_privilege("SeIncreaseBasePriorityPrivilege", FALSE);
    pc[1] = 4; PCHECK(sip(self, 18, pc, 2) == (LONG)0xC0000061);             /* realtime needs the privilege */
    PCHECK(GetPriorityClass(self) == NORMAL_PRIORITY_CLASS);
    pc[1] = 2; PCHECK(sip(full, 18, pc, 2) == 0);
    PCHECK(GetPriorityClass(self) == NORMAL_PRIORITY_CLASS);
    /* ProcessAffinityMask: a subset of the system's, never 0, exactly a pointer's size */
    DWORD_PTR pm, sm;
    PCHECK(GetProcessAffinityMask(self, &pm, &sm));
    mask = sm & (~sm + 1);                                                      /* the lowest CPU */
    PCHECK(sip(self, 21, &mask, sizeof mask) == 0);
    PCHECK(GetProcessAffinityMask(self, &pm, &sm) && pm == mask);
    mask = 0; PCHECK(sip(self, 21, &mask, sizeof mask) == (LONG)0xC000000D);
    mask = (ULONG_PTR)-1;
    if (sm != (ULONG_PTR)-1) PCHECK(sip(self, 21, &mask, sizeof mask) == (LONG)0xC000000D);
    PCHECK(sip(self, 21, &mask, 2) == (LONG)0xC0000004);
    PCHECK(sip(self, 21, &mask, sizeof mask + 4) == (LONG)0xC0000004);
    mask = sm; PCHECK(sip(self, 21, &mask, sizeof mask) == 0);
    PCHECK(GetProcessAffinityMask(self, &pm, &sm) && pm == sm);
    /* ProcessPriorityBoost, and Get/SetProcessPriorityBoost on it */
    BOOL dis = 7;
    PCHECK(GetProcessPriorityBoost(self, &dis) && dis == FALSE);
    v = 0xffffffff; PCHECK(sip(self, 22, &v, 4) == 0);                         /* any nonzero disables */
    PCHECK(GetProcessPriorityBoost(self, &dis) && dis == TRUE);
    v = 9; PCHECK(qip(self, 22, &v, 4, NULL) == 0 && v == 1);
    PCHECK(SetProcessPriorityBoost(self, FALSE));
    PCHECK(GetProcessPriorityBoost(full, &dis) && dis == FALSE);
    PCHECK(sip(self, 22, &v, 8) == (LONG)0xC0000004);
    SetLastError(0); PCHECK(!SetProcessPriorityBoost(ev, TRUE) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0); PCHECK(!GetProcessPriorityBoost(NULL, &dis) && GetLastError() == ERROR_INVALID_HANDLE);
    /* ProcessIoPriority: very low .. normal; high and critical need the privilege; 5+ invalid */
    v = 0; PCHECK(sip(self, 33, &v, 4) == 0);
    v = 9; PCHECK(qip(self, 33, &v, 4, NULL) == 0 && v == 0);
    v = 1; PCHECK(sip(self, 33, &v, 4) == 0);
    v = 9; PCHECK(qip(self, 33, &v, 4, NULL) == 0 && v == 1);
    v = 3; PCHECK(sip(self, 33, &v, 4) == (LONG)0xC0000061);
    v = 5; PCHECK(sip(self, 33, &v, 4) == (LONG)0xC000000D);
    v = 0xffffffff; PCHECK(sip(self, 33, &v, 4) == (LONG)0xC000000D);
    v = 2; PCHECK(sip(self, 33, &v, 2) == (LONG)0xC0000004);
    PCHECK(sip(self, 33, &v, 4) == 0);
    v = 9; PCHECK(qip(self, 33, &v, 4, NULL) == 0 && v == 2);
    /* ProcessDefaultHardErrorMode: the error mode with SEM_FAILCRITICALERRORS (bit 0) inverted, both ways (kernelbase) */
    UINT em = GetErrorMode();
    v = SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS; PCHECK(sip(self, 12, &v, 4) == 0);
    PCHECK(GetErrorMode() == SEM_NOGPFAULTERRORBOX);
    v = 0; PCHECK(qip(self, 12, &v, 4, NULL) == 0 && v == (SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS));
    v = 0; PCHECK(sip(self, 12, &v, 4) == 0 && GetErrorMode() == SEM_FAILCRITICALERRORS);
    SetErrorMode(0);
    v = 0; PCHECK(qip(self, 12, &v, 4, NULL) == 0 && v == SEM_FAILCRITICALERRORS);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
    v = 9; PCHECK(qip(self, 12, &v, 4, NULL) == 0 && v == SEM_NOOPENFILEERRORBOX);
    PCHECK(sip(self, 12, &v, 2) == (LONG)0xC0000004 && sip(self, 12, NULL, 4) == (LONG)0xC0000004);
    SetErrorMode(em);
    v = 7; PCHECK(qip(self, 12, &v, 4, NULL) == 0 && v == (em ^ SEM_FAILCRITICALERRORS));
    /* ProcessExecuteFlags: DEP permanently on (Win11 x64 also sets DISABLE_THUNK_EMULATION = 0x4 -> 0xD) */
#ifdef _WIN64
    v = 0; PCHECK(qip(self, 34, &v, 4, NULL) == 0 && v == 0xDu);
#else
    v = 0; PCHECK(qip(self, 34, &v, 4, NULL) == 0 && v == 0x9u);
#endif
    v = 2;                                                                      /* MEM_EXECUTE_OPTION_ENABLE */
#ifdef _WIN64
    PCHECK(sip(self, 34, &v, 4) == (LONG)0xC000000D);
#else
    PCHECK(sip(self, 34, &v, 4) == (LONG)0xC0000022);
    PCHECK(sip(self, 34, &v, 8) == (LONG)0xC0000004);
#endif
    DWORD depf = 5; BOOL perm = 5;
    /* x86, linked with NXCOMPAT: 3 (recorded: sweep441 x86 q1440.table.*, "dep=3,1"); x64 was not asked */
    PCHECK(GetProcessDEPPolicy(self, &depf, &perm) && depf == (sizeof(void *) == 8 ? 1u : 3u) && perm == TRUE);
    PCHECK(GetSystemDEPPolicy() == 1 /* AlwaysOn */);
    SetLastError(0); PCHECK(!SetProcessDEPPolicy(0));
#ifdef _WIN64
    PCHECK(GetLastError() == ERROR_NOT_SUPPORTED);
#else
    PCHECK(GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0); PCHECK(!SetProcessDEPPolicy(PROCESS_DEP_ENABLE) && GetLastError() == ERROR_ACCESS_DENIED);   /* permanent already */
    SetLastError(0); PCHECK(!SetProcessDEPPolicy(4) && GetLastError() == ERROR_INVALID_PARAMETER);
#endif
    /* ProcessInstrumentationCallback (tests/instrcb.c calls one): NULL takes it away, a success on both architectures;
     * setting one is STATUS_NOT_SUPPORTED on 32-bit, where it would never be called (a success would hide system calls
     * from anti-cheat); another process needs SeDebugPrivilege first (Windows) */
    struct { ULONG version, reserved; void *cb; } icb = { 0, 0, NULL };
#ifdef _WIN64
    const LONG icb_odd = (LONG)0xC0000004;   /* only 8 and 16 */
#else
    const LONG icb_odd = 0;   /* any length from 4 on */
#endif
    BYTE icb_big[32] = { 0 };
    /* clearing (a NULL callback, as the struct or a bare pointer) succeeds on 32-bit too (golden x86
       p7.exc.instr_cb.clear_null / x86_ptr_null; 8dcde694) */
    PCHECK(sip(self, 40, &icb, sizeof icb) == 0);
    PCHECK(sip(self, 40, &icb.cb, sizeof icb.cb) == 0);
    PCHECK(sip(full, 40, &icb.cb, sizeof icb.cb) == 0);
    PCHECK(sip(self, 40, &icb, 2) == (LONG)0xC0000004);
    PCHECK(sip(self, 40, &icb, sizeof(void *) - 1) == (LONG)0xC0000004);
    PCHECK(sip(self, 40, icb_big, sizeof icb + 1) == icb_odd);   /* Windows 11 26100: own-tests of these three lines, x64 and x86 */
    PCHECK(sip(self, 40, &icb, sizeof icb - 1) == icb_odd);
    PCHECK(sip(self, 40, NULL, sizeof icb) == (LONG)0xC0000005);
    PCHECK(sip(qonly, 40, &icb, sizeof icb) == (LONG)0xC0000022);
    /* another process (this test, started suspended and never run) */
    char exe[MAX_PATH], cmd[MAX_PATH + 8];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\"", exe);
    STARTUPINFOA csi = { sizeof csi }; PROCESS_INFORMATION cpi = { 0 };
    PCHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &csi, &cpi));
    HANDLE child = cpi.hProcess;
    if (child) {
        enable_privilege("SeDebugPrivilege", FALSE);
        PCHECK(sip(child, 40, &icb, sizeof icb) == (LONG)0xC0000061);
        PCHECK(sip(child, 40, &icb, 3) == (LONG)0xC0000004);
        if (enable_privilege("SeDebugPrivilege", TRUE)) {
            PCHECK(sip(child, 40, &icb, sizeof icb) == 0);   /* clearing, as above */
            enable_privilege("SeDebugPrivilege", FALSE);
        }
        /* another process's settings are kept there and read back, ours stay (bug: its hints were dropped and read as
         * the defaults; its affinity, priority boost, I/O priority and working-set limits were ACCESS_DENIED) */
        v = 1; PCHECK(sip(child, 39, &v, 4) == 0);
        v = 9; PCHECK(qip(child, 39, &v, 4, NULL) == 0 && v == 1);
        v = 9; PCHECK(sip(child, 39, &v, 4) == (LONG)0xC000000D);
        v = 0xffffffff; PCHECK(sip(child, 39, &v, 4) == (LONG)0xC000000D);
        v = 0; PCHECK(sip(child, 39, &v, 2) == (LONG)0xC0000004 && sip(child, 39, NULL, 4) == (LONG)0xC0000004);
        v = 9; PCHECK(qip(child, 39, &v, 4, NULL) == 0 && v == 1);
        v = 9; PCHECK(qip(self, 39, &v, 4, NULL) == 0 && v == 5);
        PROCESS_POWER_THROTTLING_STATE cpt = { PROCESS_POWER_THROTTLING_CURRENT_VERSION, 1, 1 };
        PCHECK(sip(child, 77, &cpt, sizeof cpt) == 0);
        memset(&cpt, 0xcc, sizeof cpt);
        PCHECK(GetProcessInformation(child, ProcessPowerThrottling, &cpt, sizeof cpt) && cpt.Version == 1 && cpt.ControlMask == 1 && cpt.StateMask == 1);
        cpt.ControlMask = 4; cpt.StateMask = 0;
        PCHECK(SetProcessInformation(child, ProcessPowerThrottling, &cpt, sizeof cpt));
        memset(&cpt, 0xcc, sizeof cpt);
        PCHECK(qip(child, 77, &cpt, sizeof cpt, NULL) == 0 && cpt.Version == 1 && cpt.ControlMask == 4 && cpt.StateMask == 0);
        cpt.ControlMask = 2; PCHECK(sip(child, 77, &cpt, sizeof cpt) == (LONG)0xC000000D);
        memset(&cpt, 0xcc, sizeof cpt);
        PCHECK(qip(self, 77, &cpt, sizeof cpt, NULL) == 0 && cpt.ControlMask == 0 && cpt.StateMask == 0);
        ULONG cl[2] = { 1, 0 }; PCHECK(sip(child, 97, cl, 8) == (LONG)0xC000000D);   /* leap seconds: its own process only */
        cl[0] = 7; cl[1] = 7; PCHECK(qip(child, 97, cl, 8, NULL) == (LONG)0xC000000D && cl[0] == 7 && cl[1] == 7);
        cl[0] = 2; PCHECK(sip(child, 97, cl, 8) == (LONG)0xC000000D);
        cl[0] = 7; PCHECK(qip(self, 97, cl, 8, NULL) == 0 && cl[0] == 0);
        /* priority class, affinity, priority boost, I/O priority, working-set limits */
        DWORD ourcls = GetPriorityClass(self);
        PCHECK(GetPriorityClass(child) == NORMAL_PRIORITY_CLASS);
        PCHECK(SetPriorityClass(child, BELOW_NORMAL_PRIORITY_CLASS) && GetPriorityClass(child) == BELOW_NORMAL_PRIORITY_CLASS);
        PCHECK(GetPriorityClass(self) == ourcls);
        BYTE pc[2] = { 9, 9 }; PCHECK(qip(child, 18, pc, 2, NULL) == 0 && pc[1] == 5 /* PROCESS_PRIORITY_CLASS_BELOW_NORMAL */);
        pc[0] = 0; pc[1] = 1; PCHECK(sip(child, 18, pc, 2) == 0 && GetPriorityClass(child) == IDLE_PRIORITY_CLASS);
        SetLastError(0); PCHECK(!SetPriorityClass(child, 0x12205) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0); PCHECK(!SetPriorityClass(child, PROCESS_MODE_BACKGROUND_BEGIN) && GetLastError() == ERROR_INVALID_PARAMETER);
        PCHECK(GetPriorityClass(child) == IDLE_PRIORITY_CLASS);
        DWORD_PTR cpm = 0, csm = 0, opm, osm;
        PCHECK(GetProcessAffinityMask(self, &opm, &osm));
        PCHECK(GetProcessAffinityMask(child, &cpm, &csm) && csm == osm && cpm == csm);
        if (csm != 1) {
            PCHECK(SetProcessAffinityMask(child, 1) && GetProcessAffinityMask(child, &cpm, &csm) && cpm == 1);
            DWORD_PTR m2 = 0; PCHECK(GetProcessAffinityMask(self, &m2, &csm) && m2 == opm);
        }
        SetLastError(0); PCHECK(!SetProcessAffinityMask(child, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
        if (~csm) { SetLastError(0); PCHECK(!SetProcessAffinityMask(child, ~csm) && GetLastError() == ERROR_INVALID_PARAMETER); }
        ULONG_PTR am = csm; PCHECK(sip(child, 21, &am, sizeof am) == 0 && GetProcessAffinityMask(child, &cpm, &csm) && cpm == csm);
        am = 0; PCHECK(sip(child, 21, &am, sizeof am) == (LONG)0xC000000D);
        BOOL boost = TRUE, ourboost = TRUE;
        PCHECK(GetProcessPriorityBoost(self, &ourboost));
        PCHECK(GetProcessPriorityBoost(child, &boost) && !boost);
        PCHECK(SetProcessPriorityBoost(child, TRUE) && GetProcessPriorityBoost(child, &boost) && boost);
        v = 9; PCHECK(qip(child, 22, &v, 4, NULL) == 0 && v == 1);
        v = 0; PCHECK(sip(child, 22, &v, 4) == 0 && GetProcessPriorityBoost(child, &boost) && !boost);
        BOOL ob2 = 7; PCHECK(GetProcessPriorityBoost(self, &ob2) && ob2 == ourboost);
        v = 9; PCHECK(qip(child, 33, &v, 4, NULL) == 0 && v == 2);
        v = 1; PCHECK(sip(child, 33, &v, 4) == 0);
        v = 9; PCHECK(qip(child, 33, &v, 4, NULL) == 0 && v == 1);
        v = 5; PCHECK(sip(child, 33, &v, 4) == (LONG)0xC000000D);
        v = 9; PCHECK(qip(child, 33, &v, 4, NULL) == 0 && v == 1);
        v = 9; PCHECK(qip(self, 33, &v, 4, NULL) == 0 && v == 2);
        SIZE_T wmn, wmx; DWORD wfl;
        PCHECK(GetProcessWorkingSetSizeEx(child, &wmn, &wmx, &wfl) && wmn == 200 * 1024 && wmx == 1380 * 1024 && wfl == (QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE));
        PCHECK(SetProcessWorkingSetSizeEx(child, 1 << 20, 8 << 20, QUOTA_LIMITS_HARDWS_MIN_ENABLE));
        PCHECK(GetProcessWorkingSetSizeEx(child, &wmn, &wmx, &wfl) && wmn == 1 << 20 && wmx == 8 << 20 && wfl == (QUOTA_LIMITS_HARDWS_MIN_ENABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE));
        PCHECK(SetProcessWorkingSetSize(child, (SIZE_T)-1, (SIZE_T)-1));
        SetLastError(0); PCHECK(!SetProcessWorkingSetSize(child, 2 << 20, 1 << 20) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0); PCHECK(!SetProcessWorkingSetSizeEx(child, 1 << 20, 2 << 20, 0x10) && GetLastError() == ERROR_INVALID_PARAMETER);
        PCHECK(GetProcessWorkingSetSize(child, &wmn, &wmx) && wmn == 1 << 20 && wmx == 8 << 20);
        PCHECK(GetProcessWorkingSetSizeEx(self, &wmn, &wmx, &wfl) && wmn == 200 * 1024 && wmx == 1380 * 1024);
        /* the rights Windows asks for: PROCESS_SET_INFORMATION, PROCESS_SET_QUOTA for the working set, a query right */
        HANDLE lim = NULL, quota = NULL, syn = NULL;
        PCHECK(DuplicateHandle(self, child, self, &lim, PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0));
        PCHECK(DuplicateHandle(self, child, self, &quota, PROCESS_SET_QUOTA, FALSE, 0));
        PCHECK(DuplicateHandle(self, child, self, &syn, SYNCHRONIZE, FALSE, 0));
        PCHECK(GetPriorityClass(lim) == IDLE_PRIORITY_CLASS);
        SetLastError(0); PCHECK(!SetPriorityClass(lim, NORMAL_PRIORITY_CLASS) && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0); PCHECK(!SetProcessAffinityMask(lim, csm) && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0); PCHECK(!SetProcessPriorityBoost(lim, TRUE) && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0); PCHECK(!SetProcessWorkingSetSize(lim, 1 << 20, 4 << 20) && GetLastError() == ERROR_ACCESS_DENIED);
        v = 1; PCHECK(sip(lim, 39, &v, 4) == (LONG)0xC0000022);
        PCHECK(SetProcessWorkingSetSize(quota, 2 << 20, 4 << 20));
        PCHECK(GetProcessWorkingSetSize(lim, &wmn, &wmx) && wmn == 2 << 20 && wmx == 4 << 20);
        SetLastError(0); PCHECK(!SetPriorityClass(quota, NORMAL_PRIORITY_CLASS) && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0); PCHECK(GetPriorityClass(syn) == 0 && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0); PCHECK(!GetProcessPriorityBoost(syn, &boost) && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0); PCHECK(!GetProcessAffinityMask(syn, &cpm, &csm) && GetLastError() == ERROR_ACCESS_DENIED);
        CloseHandle(lim); CloseHandle(quota); CloseHandle(syn);
        /* suspended as a whole (NtSuspendProcess): settings are read and set all the same, and stay (Windows 11
         * 10.0.26100: class 0x20, boost 1, minimum 0x100000 after the resume) */
        LONG (WINAPI *nsus)(HANDLE) = (void *)GetProcAddress(nt, "NtSuspendProcess");
        LONG (WINAPI *nres)(HANDLE) = (void *)GetProcAddress(nt, "NtResumeProcess");
        PCHECK(nsus && nres);
        PCHECK(qip(child, 77, &cpt, sizeof cpt, NULL) == 0);
        if (nsus && nres && nsus(child) == 0) {
            pinfo_suspended_checks(child, sip, qip, &cpt);
            PCHECK(nres(child) == 0);
            PCHECK(GetPriorityClass(child) == NORMAL_PRIORITY_CLASS);
            PCHECK(GetProcessPriorityBoost(child, &boost) && boost);
            v = 9; PCHECK(qip(child, 39, &v, 4, NULL) == 0 && v == 1);
            PCHECK(GetProcessWorkingSetSize(child, &wmn, &wmx) && wmn == 1 << 20 && wmx == 4 << 20);
        }
        /* mitigations and debug flags of another process: not set, read as none */
        ULONG cm[2] = { 6, 1 };
        PCHECK(sip(child, 52, cm, 8) == (LONG)0xC0000022);
        cm[1] = 7; PCHECK(qip(child, 52, cm, 8, NULL) == 0 && cm[0] == 6 && cm[1] == 0);
        PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY cep = { 7 };
        PCHECK(GetProcessMitigationPolicy(child, ProcessExtensionPointDisablePolicy, &cep, sizeof cep) && cep.Flags == 0);
        v = 0; PCHECK(sip(child, 31, &v, 4) == (LONG)0xC0000022);
        TerminateProcess(child, 0); WaitForSingleObject(child, 5000);
        /* ended: a setting is set, to no effect, as on Windows while a handle keeps the process object (review 248 L2:
         * the priority class succeeded and reniced whatever has its pid now, the others were ACCESS_DENIED); read as the
         * defaults. The affinity mask is refused (Wine's kernel32 loader test: STATUS_PROCESS_IS_TERMINATING) */
        PFAST("ended", SetPriorityClass(child, IDLE_PRIORITY_CLASS));
        SetLastError(0); PFAST("ended", !SetProcessAffinityMask(child, csm) && GetLastError() == ERROR_ACCESS_DENIED);
        PFAST("ended", sip(child, 21, &csm, sizeof csm) == (LONG)0xC000010A);
        PFAST("ended", SetProcessPriorityBoost(child, TRUE));
        PFAST("ended", SetProcessWorkingSetSize(child, 1 << 20, 4 << 20));
        v = 1; PFAST("ended", sip(child, 33, &v, 4) == 0);
        v = 1; PFAST("ended", sip(child, 39, &v, 4) == 0);
        SetLastError(0); PFAST("ended", !SetPriorityClass(child, 0x12205) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0); PFAST("ended", !SetProcessAffinityMask(child, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
        PFAST("ended", GetPriorityClass(child) == NORMAL_PRIORITY_CLASS);
        PFAST("ended", GetProcessPriorityBoost(child, &boost) && !boost);
        CloseHandle(cpi.hThread); CloseHandle(child);
    }
    /* a host process (no Titania, no handle broker; Toolhelp and OpenProcess list them): our parent, the runner's
     * shell. Its class is set only where that changes nothing: NORMAL is nice 0 */
    {
        struct { LONG e; void *peb; ULONG_PTR am; LONG bp; ULONG_PTR id, parent; } pbi = { 0 };
        PCHECK(qip(self, 0, &pbi, sizeof pbi, NULL) == 0);
        if (pbi.parent) {
            char path[64], buf[512] = ""; int nice = 99, titania = 1;
            snprintf(path, sizeof path, "Z:\\proc\\%lu\\comm", linux_id((unsigned long)pbi.parent));
            FILE *f = fopen(path, "r"); if (f) { if (fgets(buf, sizeof buf, f)) titania = !strncmp(buf, "titania", 7); fclose(f); }
            snprintf(path, sizeof path, "Z:\\proc\\%lu\\stat", linux_id((unsigned long)pbi.parent));
            f = fopen(path, "r");
            if (f) {
                if (fgets(buf, sizeof buf, f)) {
                    char *q = strrchr(buf, ')');
                    for (int i = 0; q && i < 17; i++) q = strchr(q + 1, ' ');   /* field 19: nice */
                    if (q) nice = atoi(q + 1);
                }
                fclose(f);
            }
            HANDLE host = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_INFORMATION | PROCESS_SET_QUOTA, FALSE, (DWORD)pbi.parent);
            if (host && !titania) pinfo_fast_checks(host, sip, qip, "host", nice == 0);
            else printf("parent %lu is %s: host process checks skipped\n", (unsigned long)pbi.parent, host ? "Titania" : "not openable");
            if (host) CloseHandle(host);
        } else {
            printf("parent hidden (0): host process checks skipped\n");
        }
    }
    /* the target's integrity check (review 248 L1): a medium-integrity process on another (two children of ours) */
    {
        HANDLE pt = NULL, rt = NULL, mt = NULL; TOKEN_MANDATORY_LABEL l = { { NULL, SE_GROUP_INTEGRITY } };
        BYTE med[SECURITY_MAX_SID_SIZE]; DWORD ml = sizeof med;
        PCHECK(OpenProcessToken(self, TOKEN_ALL_ACCESS, &pt));
        PCHECK(CreateRestrictedToken(pt, 0, 0, NULL, 0, NULL, 0, NULL, &rt));
        PCHECK(CreateWellKnownSid(WinMediumLabelSid, NULL, med, &ml));
        l.Label.Sid = med;
        PCHECK(SetTokenInformation(rt, TokenIntegrityLevel, &l, sizeof l));
        PCHECK(DuplicateTokenEx(rt, TOKEN_ALL_ACCESS, NULL, SecurityAnonymous, TokenPrimary, &mt));
        WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        swprintf(cmd, MAX_PATH + 32, L"\"%ls\"", exe);
        STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION tp = { 0 }, pi = { 0 }; DWORD code = 99;
        PCHECK(CreateProcessAsUserW(mt, NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &tp));
        swprintf(cmd, MAX_PATH + 32, L"\"%ls\" pinfo-il %lu", exe, tp.dwProcessId);
        PCHECK(CreateProcessAsUserW(mt, NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
        PCHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code));
        PCHECK(code == 0 || code == 2);
        if (code == 2) printf("no SeIncreaseBasePriorityPrivilege in the token: target integrity check skipped\n");
        TerminateProcess(tp.hProcess, 0); WaitForSingleObject(tp.hProcess, 5000);
        CloseHandle(tp.hThread); CloseHandle(tp.hProcess); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        CloseHandle(mt); CloseHandle(rt); CloseHandle(pt);
    }
    /* ProcessDebugFlags: PROCESS_DEBUG_INHERIT (1) or 0, read back; anything else invalid */
    v = 9; PCHECK(qip(self, 31, &v, 4, NULL) == 0 && v == 1);
    v = 0; PCHECK(sip(self, 31, &v, 4) == 0);
    v = 9; PCHECK(qip(self, 31, &v, 4, NULL) == 0 && v == 0);
    v = 1; PCHECK(sip(full, 31, &v, 4) == 0);
    v = 9; PCHECK(qip(self, 31, &v, 4, NULL) == 0 && v == 1);
    v = 2; PCHECK(sip(self, 31, &v, 4) == (LONG)0xC000000D);
    v = 0xffffffff; PCHECK(sip(self, 31, &v, 4) == (LONG)0xC000000D);
    v = 0; PCHECK(sip(self, 31, &v, 2) == (LONG)0xC0000004 && sip(self, 31, &v, 8) == (LONG)0xC0000004);
    PCHECK(sip(self, 31, NULL, 4) == (LONG)0xC0000004);
    v = 9; PCHECK(qip(self, 31, &v, 4, NULL) == 0 && v == 1);
    /* ProcessBreakOnTermination: SeDebugPrivilege */
    enable_privilege("SeDebugPrivilege", FALSE);
    v = 1; PCHECK(sip(self, 29, &v, 4) == (LONG)0xC0000061);
    v = 9; PCHECK(qip(self, 29, &v, 4, NULL) == 0 && v == 0);
    if (enable_privilege("SeDebugPrivilege", TRUE)) {
        v = 1; PCHECK(sip(self, 29, &v, 4) == 0);
        v = 9; PCHECK(qip(self, 29, &v, 4, NULL) == 0 && v == 1);
        v = 0; PCHECK(sip(self, 29, &v, 4) == 0);
        v = 9; PCHECK(qip(self, 29, &v, 4, NULL) == 0 && v == 0);
        PCHECK(sip(self, 29, &v, 1) == (LONG)0xC0000004);
        enable_privilege("SeDebugPrivilege", FALSE);
    } else printf("no SeDebugPrivilege in the token: break-on-termination set skipped\n");
    /* Get/SetProcessInformation: memory priority, power throttling, leap seconds read back */
    MEMORY_PRIORITY_INFORMATION mp = { 9 };
    PCHECK(GetProcessInformation(self, ProcessMemoryPriority, &mp, sizeof mp) && mp.MemoryPriority == MEMORY_PRIORITY_NORMAL);
    mp.MemoryPriority = MEMORY_PRIORITY_LOW;
    PCHECK(SetProcessInformation(self, ProcessMemoryPriority, &mp, sizeof mp));
    mp.MemoryPriority = 9;
    PCHECK(GetProcessInformation(self, ProcessMemoryPriority, &mp, sizeof mp) && mp.MemoryPriority == MEMORY_PRIORITY_LOW);
    mp.MemoryPriority = 6;
    SetLastError(0); PCHECK(!SetProcessInformation(self, ProcessMemoryPriority, &mp, sizeof mp) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0); PCHECK(!SetProcessInformation(self, ProcessMemoryPriority, &mp, 8) && GetLastError() == ERROR_BAD_LENGTH);
    SetLastError(0); PCHECK(!SetProcessInformation(self, ProcessMemoryPriority, NULL, 4) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0); PCHECK(!SetProcessInformation(self, (PROCESS_INFORMATION_CLASS)1000, &mp, 4) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0); PCHECK(!SetProcessInformation(qonly, ProcessMemoryPriority, &mp, 4) && GetLastError() == ERROR_INVALID_PARAMETER);
    mp.MemoryPriority = 3;
    SetLastError(0); PCHECK(!SetProcessInformation(qonly, ProcessMemoryPriority, &mp, 4) && GetLastError() == ERROR_ACCESS_DENIED);
    mp.MemoryPriority = MEMORY_PRIORITY_NORMAL; PCHECK(SetProcessInformation(self, ProcessMemoryPriority, &mp, sizeof mp));
    PROCESS_POWER_THROTTLING_STATE pt = { PROCESS_POWER_THROTTLING_CURRENT_VERSION, PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_EXECUTION_SPEED };
    PCHECK(SetProcessInformation(self, ProcessPowerThrottling, &pt, sizeof pt));
    memset(&pt, 0xcc, sizeof pt);
    PCHECK(GetProcessInformation(self, ProcessPowerThrottling, &pt, sizeof pt) && pt.Version == 1 && pt.ControlMask == 1 && pt.StateMask == 1);
    pt.Version = 2; SetLastError(0); PCHECK(!SetProcessInformation(self, ProcessPowerThrottling, &pt, sizeof pt) && GetLastError() == ERROR_INVALID_PARAMETER);
    pt.Version = 1; pt.ControlMask = 0; pt.StateMask = 1;                       /* state outside the control mask */
    PCHECK(!SetProcessInformation(self, ProcessPowerThrottling, &pt, sizeof pt));
    pt.ControlMask = 0x80000000; pt.StateMask = 0; PCHECK(!SetProcessInformation(self, ProcessPowerThrottling, &pt, sizeof pt));
    pt.ControlMask = 0; PCHECK(SetProcessInformation(self, ProcessPowerThrottling, &pt, sizeof pt));
    PROCESS_LEAP_SECOND_INFO ls = { PROCESS_LEAP_SECOND_INFO_FLAG_ENABLE_SIXTY_SECOND, 0 };
    PCHECK(SetProcessInformation(self, ProcessLeapSecondInfo, &ls, sizeof ls));
    ls.Flags = 0; PCHECK(GetProcessInformation(self, ProcessLeapSecondInfo, &ls, sizeof ls) && ls.Flags == 1);
    ls.Flags = 2; PCHECK(!SetProcessInformation(self, ProcessLeapSecondInfo, &ls, sizeof ls));
    ls.Flags = 0; PCHECK(SetProcessInformation(self, ProcessLeapSecondInfo, &ls, sizeof ls));
    /* Get/SetThreadInformation: per thread, read back */
    HANDLE th = GetCurrentThread();
    mp.MemoryPriority = MEMORY_PRIORITY_VERY_LOW;
    PCHECK(SetThreadInformation(th, ThreadMemoryPriority, &mp, sizeof mp));
    mp.MemoryPriority = 9; PCHECK(GetThreadInformation(th, ThreadMemoryPriority, &mp, sizeof mp) && mp.MemoryPriority == MEMORY_PRIORITY_VERY_LOW);
    HANDLE other = CreateThread(NULL, 0, idle_thread, ev, 0, NULL);
    mp.MemoryPriority = 9; PCHECK(GetThreadInformation(other, ThreadMemoryPriority, &mp, sizeof mp) && mp.MemoryPriority == MEMORY_PRIORITY_NORMAL);
    /* Win11 26100 (threads:1083, 1086): MemoryPriority 0 is rejected (valid 1..5); value checked before handle type */
    mp.MemoryPriority = 0; SetLastError(0); PCHECK(!SetThreadInformation(other, ThreadMemoryPriority, &mp, sizeof mp) && GetLastError() == ERROR_INVALID_PARAMETER);
    mp.MemoryPriority = 6; PCHECK(!SetThreadInformation(th, ThreadMemoryPriority, &mp, sizeof mp));
    SetLastError(0); PCHECK(!SetThreadInformation(th, ThreadMemoryPriority, &mp, 2) && GetLastError() == ERROR_BAD_LENGTH);
    SetLastError(0); PCHECK(!SetThreadInformation(ev, ThreadMemoryPriority, &mp, 4) && GetLastError() == ERROR_INVALID_PARAMETER);
    mp.MemoryPriority = 3; SetLastError(0); PCHECK(!SetThreadInformation(ev, ThreadMemoryPriority, &mp, 4) && GetLastError() == ERROR_INVALID_HANDLE);
    THREAD_POWER_THROTTLING_STATE tp = { THREAD_POWER_THROTTLING_CURRENT_VERSION, THREAD_POWER_THROTTLING_EXECUTION_SPEED, 0 };
    PCHECK(SetThreadInformation(th, ThreadPowerThrottling, &tp, sizeof tp));
    memset(&tp, 0xcc, sizeof tp);
    /* Win11 26100 (threads:1091): GetThreadInformation(ThreadPowerThrottling) returns ERROR_INVALID_PARAMETER on both arches */
    SetLastError(0); PCHECK(!GetThreadInformation(th, ThreadPowerThrottling, &tp, sizeof tp) && GetLastError() == ERROR_INVALID_PARAMETER);
    tp.Version = 1; tp.StateMask = 0;
    SetLastError(0); PCHECK(!SetThreadInformation(th, ThreadPowerThrottling, &tp, 4) && GetLastError() == ERROR_INVALID_PARAMETER);
    tp.ControlMask = 4; PCHECK(!SetThreadInformation(th, ThreadPowerThrottling, &tp, sizeof tp));   /* process-only flag */
    DWORD dc = 1;                                                              /* THREAD_DYNAMIC_CODE_ALLOW */
    SetLastError(0); PCHECK(!SetThreadInformation(th, ThreadDynamicCodePolicy, &dc, 4) && GetLastError() == ERROR_ACCESS_DENIED);
    dc = 2; PCHECK(!SetThreadInformation(th, ThreadDynamicCodePolicy, &dc, 4));
    /* ThreadAbsoluteCpuPriority: an absolute base priority within the class's range, read back, and GetThreadPriority
     * returns its increment over the class base (it used to fail with ERROR_NOT_SUPPORTED) */
    DWORD oldcls = GetPriorityClass(self);
    PCHECK(SetPriorityClass(self, NORMAL_PRIORITY_CLASS));
    ULONG ap = 10;
    PCHECK(SetThreadInformation(other, ThreadAbsoluteCpuPriority, &ap, sizeof ap));
    PCHECK(GetThreadPriority(other) == THREAD_PRIORITY_HIGHEST);
    ap = 0; PCHECK(GetThreadInformation(other, ThreadAbsoluteCpuPriority, &ap, sizeof ap) && ap == 10);
    ap = 6; PCHECK(SetThreadInformation(other, ThreadAbsoluteCpuPriority, &ap, sizeof ap) && GetThreadPriority(other) == THREAD_PRIORITY_LOWEST);
    /* Win11 26100 (threads:1110-1145): exact base - class_base increment; class transition clamps increment permanently */
    ap = 1; PCHECK(SetThreadInformation(other, ThreadAbsoluteCpuPriority, &ap, sizeof ap) && GetThreadPriority(other) == -7);
    ap = 15; PCHECK(SetThreadInformation(other, ThreadAbsoluteCpuPriority, &ap, sizeof ap) && GetThreadPriority(other) == 7);
    ap = 0; PCHECK(GetThreadInformation(other, ThreadAbsoluteCpuPriority, &ap, sizeof ap) && ap == 15);
    ap = 12; PCHECK(SetThreadInformation(th, ThreadAbsoluteCpuPriority, &ap, sizeof ap) && GetThreadPriority(th) == 4);
    ap = 0; PCHECK(GetThreadInformation(th, ThreadAbsoluteCpuPriority, &ap, sizeof ap) && ap == 12);
    /* class transition to HIGH clamps 13+4=17 -> 15 (increment becomes +2) */
    PCHECK(SetPriorityClass(self, HIGH_PRIORITY_CLASS));
    ap = 0; PCHECK(GetThreadInformation(th, ThreadAbsoluteCpuPriority, &ap, sizeof ap) && ap == 15);
    PCHECK(SetPriorityClass(self, IDLE_PRIORITY_CLASS));
    ap = 0; PCHECK(GetThreadInformation(th, ThreadAbsoluteCpuPriority, &ap, sizeof ap) && ap == 6);
    PCHECK(SetPriorityClass(self, NORMAL_PRIORITY_CLASS));
    ap = 0; PCHECK(GetThreadInformation(th, ThreadAbsoluteCpuPriority, &ap, sizeof ap) && ap == 10);
    /* out of 1..31, wrong sizes, NULL, a non-thread handle: rejected, nothing changes */
    ULONG bad[] = { 0, 32, 0xFFFFFFFF, 0x80000000 };
    for (int i = 0; i < 4; i++) {
        SetLastError(0); PCHECK(!SetThreadInformation(th, ThreadAbsoluteCpuPriority, &bad[i], 4) && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    ap = 9;
    SetLastError(0); PCHECK(!SetThreadInformation(th, ThreadAbsoluteCpuPriority, &ap, 2) && GetLastError() == ERROR_BAD_LENGTH);
    SetLastError(0); PCHECK(!SetThreadInformation(th, ThreadAbsoluteCpuPriority, &ap, 8) && GetLastError() == ERROR_BAD_LENGTH);
    SetLastError(0); PCHECK(!SetThreadInformation(th, ThreadAbsoluteCpuPriority, NULL, 4) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0); PCHECK(!SetThreadInformation(ev, ThreadAbsoluteCpuPriority, &ap, 4) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0); PCHECK(!GetThreadInformation(th, ThreadAbsoluteCpuPriority, &ap, 2) && GetLastError() == ERROR_BAD_LENGTH);
    PCHECK(GetThreadPriority(th) == 2);
    /* 16..31 need SeIncreaseBasePriorityPrivilege enabled; not clamped to class range on Win11 26100 */
    enable_privilege(SE_INC_BASE_PRIORITY_NAME, FALSE);
    ap = 20; SetLastError(0); PCHECK(!SetThreadInformation(th, ThreadAbsoluteCpuPriority, &ap, 4) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD);
    PCHECK(GetThreadPriority(th) == 2);
    if (enable_privilege(SE_INC_BASE_PRIORITY_NAME, TRUE)) {
        ap = 31; PCHECK(SetThreadInformation(th, ThreadAbsoluteCpuPriority, &ap, 4) && GetThreadPriority(th) == 23);
        ap = 0; PCHECK(GetThreadInformation(th, ThreadAbsoluteCpuPriority, &ap, sizeof ap) && ap == 31);
        if (SetPriorityClass(self, REALTIME_PRIORITY_CLASS) && GetPriorityClass(self) == REALTIME_PRIORITY_CLASS) {
            ap = 0; PCHECK(GetThreadInformation(th, ThreadAbsoluteCpuPriority, &ap, sizeof ap) && ap == 31);
            ap = 20; PCHECK(SetThreadInformation(th, ThreadAbsoluteCpuPriority, &ap, 4) && GetThreadPriority(th) == -4);
            ap = 3; PCHECK(SetThreadInformation(th, ThreadAbsoluteCpuPriority, &ap, 4) && GetThreadPriority(th) == -21);
            ap = 0; PCHECK(GetThreadInformation(th, ThreadAbsoluteCpuPriority, &ap, sizeof ap) && ap == 3);
        }
        PCHECK(SetPriorityClass(self, NORMAL_PRIORITY_CLASS));
        enable_privilege(SE_INC_BASE_PRIORITY_NAME, FALSE);
    }
    PCHECK(SetThreadPriority(th, THREAD_PRIORITY_NORMAL) && SetThreadPriority(other, THREAD_PRIORITY_NORMAL));
    PCHECK(SetPriorityClass(self, oldcls));
    mp.MemoryPriority = MEMORY_PRIORITY_NORMAL; PCHECK(SetThreadInformation(th, ThreadMemoryPriority, &mp, sizeof mp));
    SetEvent(ev); WaitForSingleObject(other, 5000); CloseHandle(other);
    /* working-set limits: kept and read back; trimming (-1, -1); one -1 or min > max invalid */
    SIZE_T mn, mx; DWORD wf;
    PCHECK(GetProcessWorkingSetSizeEx(self, &mn, &mx, &wf) && mn == 200 * 1024 && mx == 1380 * 1024 && wf == (QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE));
    PCHECK(SetProcessWorkingSetSize(self, 1 << 20, 64 << 20));
    PCHECK(GetProcessWorkingSetSize(self, &mn, &mx) && mn == 1 << 20 && mx == 64 << 20);
    PCHECK(SetProcessWorkingSetSize(self, (SIZE_T)-1, (SIZE_T)-1));
    PCHECK(GetProcessWorkingSetSize(self, &mn, &mx) && mn == 1 << 20 && mx == 64 << 20);
    SetLastError(0); PCHECK(!SetProcessWorkingSetSize(self, (SIZE_T)-1, 1 << 20) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0); PCHECK(!SetProcessWorkingSetSize(self, 2 << 20, 1 << 20) && GetLastError() == ERROR_INVALID_PARAMETER);
    PCHECK(!SetProcessWorkingSetSizeEx(self, 1 << 20, 2 << 20, QUOTA_LIMITS_HARDWS_MIN_ENABLE | QUOTA_LIMITS_HARDWS_MIN_DISABLE));
    PCHECK(!SetProcessWorkingSetSizeEx(self, 1 << 20, 2 << 20, 0x10));
    PCHECK(SetProcessWorkingSetSizeEx(self, 1 << 20, 2 << 20, QUOTA_LIMITS_HARDWS_MAX_ENABLE));
    PCHECK(GetProcessWorkingSetSizeEx(self, &mn, &mx, &wf) && wf == (QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_ENABLE));
    SetLastError(0); PCHECK(!SetProcessWorkingSetSize(ev, 1 << 20, 2 << 20) && GetLastError() == ERROR_INVALID_HANDLE);
    PCHECK(SetProcessWorkingSetSizeEx(self, 200 * 1024, 1380 * 1024, QUOTA_LIMITS_HARDWS_MAX_DISABLE));
    /* EmptyWorkingSet trims (limits stay); it and InitializeProcessForWsWatch check the handle and its access */
    PCHECK(K32EmptyWorkingSet(self) && GetProcessWorkingSetSize(self, &mn, &mx) && mn == 200 * 1024 && mx == 1380 * 1024);
    PCHECK(K32InitializeProcessForWsWatch(self));
    SetLastError(0); PCHECK(!K32EmptyWorkingSet(ev) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0); PCHECK(!K32InitializeProcessForWsWatch(ev) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0); PCHECK(!K32InitializeProcessForWsWatch(NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    HANDLE qp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    PCHECK(qp != NULL);
    SetLastError(0); PCHECK(!K32EmptyWorkingSet(qp) && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0); PCHECK(!K32InitializeProcessForWsWatch(qp) && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(qp);
    qp = OpenProcess(PROCESS_SET_QUOTA | PROCESS_SET_INFORMATION, FALSE, GetCurrentProcessId());
    PCHECK(qp && K32EmptyWorkingSet(qp) && K32InitializeProcessForWsWatch(qp));
    CloseHandle(qp);
    /* mitigation policies: DEP fixed on; others validated and recorded, never turned off again */
    PROCESS_MITIGATION_DEP_POLICY dep; memset(&dep, 0xcc, sizeof dep);
    PCHECK(GetProcessMitigationPolicy(self, ProcessDEPPolicy, &dep, sizeof dep) && dep.Flags == 3 && dep.Permanent == TRUE);   /* + DisableAtlThunkEmulation */
    {   /* ProcessUserPointerAuthPolicy (17) is ARM64-only; SEHOP (18) on by default (Windows 10.0.26100) */
        DWORD pf = 0x55;
        SetLastError(0); PCHECK(!GetProcessMitigationPolicy(self, (PROCESS_MITIGATION_POLICY)17, &pf, 4) && GetLastError() == ERROR_NOT_SUPPORTED);
        SetLastError(0); PCHECK(!SetProcessMitigationPolicy((PROCESS_MITIGATION_POLICY)17, &pf, 4) && GetLastError() == ERROR_INVALID_PARAMETER);   /* own-tests, sweep240 UserPointerAuth.* */
        PCHECK(GetProcessMitigationPolicy(self, (PROCESS_MITIGATION_POLICY)18, &pf, 4) && (pf & 1));
    }
    SetLastError(0); PCHECK(!SetProcessMitigationPolicy(ProcessDEPPolicy, &dep, sizeof dep));
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY ep = { 0 };
    PCHECK(GetProcessMitigationPolicy(self, ProcessExtensionPointDisablePolicy, &ep, sizeof ep) && ep.Flags == 0);
    ep.DisableExtensionPoints = 1;
    PCHECK(SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, &ep, sizeof ep));
    ep.Flags = 0; PCHECK(GetProcessMitigationPolicy(self, ProcessExtensionPointDisablePolicy, &ep, sizeof ep) && ep.DisableExtensionPoints == 1);
    ep.Flags = 0; SetLastError(0);
    PCHECK(!SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, &ep, sizeof ep) && GetLastError() == ERROR_ACCESS_DENIED);
    PCHECK(!SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, &ep, 8));
    PCHECK(!SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, NULL, 4));
    PCHECK(!SetProcessMitigationPolicy((PROCESS_MITIGATION_POLICY)1000, &ep, 4));
    PCHECK(!SetProcessMitigationPolicy((PROCESS_MITIGATION_POLICY)-1, &ep, 4));
    PCHECK(!GetProcessMitigationPolicy(self, ProcessExtensionPointDisablePolicy, &ep, 2));
    PCHECK(!GetProcessMitigationPolicy(ev, ProcessExtensionPointDisablePolicy, &ep, 4));
    ULONG64 om[2] = { 5, 5 };
    PCHECK(GetProcessMitigationPolicy(self, ProcessMitigationOptionsMask, om, sizeof om) && om[0] == 0x3333333333333303ull && om[1] == 0x0333333333333330ull);   /* own-tests, sweep240 get.OptionsMask */
    PCHECK(GetProcessMitigationPolicy(self, ProcessMitigationOptionsMask, om, 8));
    /* one state: kernel32's view is ProcessMitigationPolicy (52), {Policy, Flags} */
    ULONG mi[2] = { ProcessExtensionPointDisablePolicy, 0 };
    PCHECK(qip(self, 52, mi, 8, &ret) == 0 && mi[0] == ProcessExtensionPointDisablePolicy && mi[1] == 1);
    mi[0] = ProcessFontDisablePolicy; mi[1] = 0xcc;
    PCHECK(qip(self, 52, mi, 8, NULL) == 0 && mi[1] == 0);
    mi[1] = 1; PCHECK(sip(self, 52, mi, 8) == 0);                              /* DisableNonSystemFonts */
    PROCESS_MITIGATION_FONT_DISABLE_POLICY fd = { 0 };
    PCHECK(GetProcessMitigationPolicy(self, ProcessFontDisablePolicy, &fd, sizeof fd) && fd.DisableNonSystemFonts == 1);
    mi[1] = 3; PCHECK(sip(full, 52, mi, 8) == 0);                              /* adds AuditNonSystemFontLoading */
    PCHECK(GetProcessMitigationPolicy(self, ProcessFontDisablePolicy, &fd, sizeof fd) && fd.Flags == 1);   /* on: no audit bit (own-tests, sweep240 set.FontDisable.flags_3) */
    mi[1] = 2; PCHECK(sip(self, 52, mi, 8) == (LONG)0xC0000022);              /* would clear bit 0 */
    mi[1] = 0; PCHECK(sip(self, 52, mi, 8) == (LONG)0xC0000022);
    mi[1] = 0; PCHECK(qip(self, 52, mi, 8, NULL) == 0 && mi[1] == 1);
    fd.Flags = 1; SetLastError(0);
    PCHECK(SetProcessMitigationPolicy(ProcessFontDisablePolicy, &fd, sizeof fd));   /* what it is (own-tests) */
    fd.Flags = 0; SetLastError(0);
    PCHECK(!SetProcessMitigationPolicy(ProcessFontDisablePolicy, &fd, sizeof fd) && GetLastError() == ERROR_ACCESS_DENIED);
    fd.Flags = 3; PCHECK(SetProcessMitigationPolicy(ProcessFontDisablePolicy, &fd, sizeof fd));   /* the same again */
    static const int bad_pol[] = { ProcessDEPPolicy, ProcessMitigationOptionsMask, 19, 1000, -1, (int)0x80000000 };
    for (unsigned i = 0; i < sizeof bad_pol / sizeof bad_pol[0]; i++) {
        mi[0] = (ULONG)bad_pol[i]; mi[1] = 1;
        PCHECK(sip(self, 52, mi, 8) == (LONG)0xC000000D);
        PCHECK(qip(self, 52, mi, 8, NULL) == (LONG)(bad_pol[i] == ProcessDEPPolicy ? 0xC00000BB : 0xC000000D));
    }
    mi[0] = 18; mi[1] = 0;                                                      /* the last policy (ProcessSEHOPPolicy) */
    PCHECK(sip(self, 52, mi, 8) == (LONG)0xC00000BB && qip(self, 52, mi, 8, NULL) == 0 && mi[1] == 0);   /* (the set: own-tests) */
    mi[0] = ProcessFontDisablePolicy;
    PCHECK(sip(self, 52, mi, 4) == (LONG)0xC0000004 && sip(self, 52, mi, 12) == (LONG)0xC0000004);
    PCHECK(sip(self, 52, NULL, 8) == (LONG)0xC0000004);
    PCHECK(qip(self, 52, mi, 4, &ret) == (LONG)0xC0000004 && ret == 8);
    PCHECK(qip(qonly, 52, mi, 8, NULL) == 0 && mi[1] == 1);   /* own-tests */
    PCHECK(sip(qonly, 52, mi, 8) == (LONG)0xC0000022);
    /* ThreadDynamicCodePolicy: the ACG opt-out works once ProcessDynamicCodePolicy allows it, and reads back */
    DWORD odc = 1; HANDLE cur = GetCurrentThread();
    SetLastError(0); PCHECK(!SetThreadInformation(cur, ThreadDynamicCodePolicy, &odc, 4) && GetLastError() == ERROR_ACCESS_DENIED);
    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY dcp = { 0 };
    dcp.ProhibitDynamicCode = 1;
    PCHECK(SetProcessMitigationPolicy(ProcessDynamicCodePolicy, &dcp, sizeof dcp));
    SetLastError(0); PCHECK(!SetThreadInformation(cur, ThreadDynamicCodePolicy, &odc, 4) && GetLastError() == ERROR_ACCESS_DENIED);
    dcp.AllowThreadOptOut = 1;
    PCHECK(SetProcessMitigationPolicy(ProcessDynamicCodePolicy, &dcp, sizeof dcp));
    odc = 9; PCHECK(GetThreadInformation(cur, ThreadDynamicCodePolicy, &odc, 4) && odc == 0);
    odc = 1; PCHECK(SetThreadInformation(cur, ThreadDynamicCodePolicy, &odc, 4));
    odc = 9; PCHECK(GetThreadInformation(cur, ThreadDynamicCodePolicy, &odc, 4) && odc == 1);
    odc = 2; PCHECK(!SetThreadInformation(cur, ThreadDynamicCodePolicy, &odc, 4));
    odc = 1; SetLastError(0); PCHECK(!SetThreadInformation(cur, ThreadDynamicCodePolicy, &odc, 8) && GetLastError() == ERROR_BAD_LENGTH);
    {   /* another thread cannot be opted out from here */
        HANDLE ot = CreateThread(NULL, 0, idle_thread, ev, 0, NULL);
        /* Win11 26100 (threads:1255): ThreadDynamicCodePolicy on another thread returns ERROR_INVALID_PARAMETER */
        odc = 1; SetLastError(0); PCHECK(!SetThreadInformation(ot, ThreadDynamicCodePolicy, &odc, 4) && GetLastError() == ERROR_INVALID_PARAMETER);
        odc = 9; PCHECK(GetThreadInformation(ot, ThreadDynamicCodePolicy, &odc, 4) && odc == 0);
        SetEvent(ev); WaitForSingleObject(ot, 5000); CloseHandle(ot);
    }
    odc = 0; PCHECK(SetThreadInformation(cur, ThreadDynamicCodePolicy, &odc, 4));
    odc = 9; PCHECK(GetThreadInformation(cur, ThreadDynamicCodePolicy, &odc, 4) && odc == 0);
    CloseHandle(qonly); CloseHandle(full); CloseHandle(ev);
    return pfails;
}
/* _beginthread: the CRT closes the thread's handle when it ends, by returning or by _endthread (review 264 L4: it leaked) */
static void (__cdecl *bt_endthread)(void);
static void __cdecl bt_return(void *e) { SetEvent((HANDLE)e); }
static void __cdecl bt_end(void *e) { SetEvent((HANDLE)e); bt_endthread(); }
static int beginthread_tests(void)
{
    HMODULE crt = LoadLibraryA("ucrtbase.dll");
    uintptr_t (__cdecl *bt)(void (__cdecl *)(void *), unsigned, void *) = (void *)GetProcAddress(crt, "_beginthread");
    bt_endthread = (void *)GetProcAddress(crt, "_endthread");
    if (!bt || !bt_endthread) { printf("FAIL: no _beginthread\n"); return 1; }
    int fails = 0;
    for (int i = 0; i < 2; i++) {
        HANDLE e = CreateEventA(NULL, FALSE, FALSE, NULL);
        HANDLE h = (HANDLE)bt(i ? bt_end : bt_return, 0, e);
        DWORD f; int gone = 0;
        if (h != INVALID_HANDLE_VALUE && !WaitForSingleObject(e, 5000))
            for (int n = 0; n < 500 && !(gone = !GetHandleInformation(h, &f)); n++) Sleep(10);
        if (!gone) { printf("FAIL: _beginthread %d: handle %p stays open\n", i, h); fails++; }
        CloseHandle(e);
    }
    /* no routine: -1 / 0 with errno EINVAL (review 277 L2: a thread called NULL) */
    uintptr_t (__cdecl *btx)(void *, unsigned, void *, void *, unsigned, unsigned *) = (void *)GetProcAddress(crt, "_beginthreadex");
    int *(__cdecl *crt_errno)(void) = (void *)GetProcAddress(crt, "_errno");
    if (!btx || !crt_errno) { printf("FAIL: no _beginthreadex/_errno\n"); return fails + 1; }
    *crt_errno() = 0;
    if (bt(NULL, 0, NULL) != (uintptr_t)-1 || *crt_errno() != EINVAL) { printf("FAIL: _beginthread(NULL)\n"); fails++; }
    *crt_errno() = 0;
    if (btx(NULL, 0, NULL, NULL, 0, NULL) != 0 || *crt_errno() != EINVAL) { printf("FAIL: _beginthreadex(NULL)\n"); fails++; }
    return fails;
}
/* Topic 329: Threadpool workers' ThreadQuerySetWin32StartAddress (ntdll!TppWorkerThread) and
 * ntdll!RtlUserThreadStart must reside inside ntdll.dll (MEM_IMAGE, PAGE_EXECUTE_READ, RtlPcToFileHeader == ntdll). */
struct tp_start_probe {
    LONG st;
    void *start_addr;
    MEMORY_BASIC_INFORMATION mbi;
    SIZE_T vq_ret;
    void *pc_hdr;
    void *pc_ret;
};
static void CALLBACK tp_start_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)work;
    struct tp_start_probe *pr = (struct tp_start_probe *)ctx;
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    LONG (WINAPI *qit)(HANDLE, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtQueryInformationThread");
    PVOID (WINAPI *pc2fh)(PVOID, PVOID *) = (void *)GetProcAddress(nt, "RtlPcToFileHeader");
    pr->st = qit ? qit(GetCurrentThread(), 9 /* ThreadQuerySetWin32StartAddress */, &pr->start_addr, sizeof pr->start_addr, NULL) : -1;
    if (pr->start_addr) {
        pr->vq_ret = VirtualQuery(pr->start_addr, &pr->mbi, sizeof pr->mbi);
        if (pc2fh) pr->pc_ret = pc2fh(pr->start_addr, &pr->pc_hdr);
    }
}
static void CALLBACK tp_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT wait, TP_WAIT_RESULT res)
{
    (void)inst; (void)wait; (void)res;
    SetEvent((HANDLE)ctx);
}
static int snapshot_proc_tids(DWORD *out, int cap)
{
    int n = 0;
    DWORD pid = GetCurrentProcessId();
    HANDLE sn = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (sn == INVALID_HANDLE_VALUE) return 0;
    THREADENTRY32 te; te.dwSize = sizeof te;
    if (Thread32First(sn, &te)) {
        do {
            if (te.th32OwnerProcessID == pid && n < cap) out[n++] = te.th32ThreadID;
        } while (Thread32Next(sn, &te));
    }
    CloseHandle(sn);
    return n;
}
static int ntdll_thread_start_tests(void)
{
    int tfails = 0;
#define NCHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); tfails++; } } while (0)
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    NCHECK(nt != NULL);
    if (!nt) return tfails;
    const IMAGE_NT_HEADERS *nth = (const IMAGE_NT_HEADERS *)((const unsigned char *)nt + ((const IMAGE_DOS_HEADER *)nt)->e_lfanew);
    SIZE_T nt_sz = nth->OptionalHeader.SizeOfImage;
    PVOID (WINAPI *pc2fh)(PVOID, PVOID *) = (void *)GetProcAddress(nt, "RtlPcToFileHeader");

    /* RtlUserThreadStart inside ntdll.dll */
    void *uts = (void *)GetProcAddress(nt, "RtlUserThreadStart");
    NCHECK(uts != NULL);
    NCHECK((ULONG_PTR)uts >= (ULONG_PTR)nt && (ULONG_PTR)uts < (ULONG_PTR)nt + nt_sz);
    MEMORY_BASIC_INFORMATION umbi = { 0 };
    NCHECK(VirtualQuery(uts, &umbi, sizeof umbi) == sizeof umbi);
    NCHECK(umbi.AllocationBase == nt && umbi.Type == MEM_IMAGE && umbi.Protect == PAGE_EXECUTE_READ);
    if (pc2fh) {
        void *hdr = NULL;
        NCHECK(pc2fh(uts, &hdr) == nt && hdr == nt);
    }

    /* Threadpool worker ThreadQuerySetWin32StartAddress inside ntdll.dll */
    struct tp_start_probe pr;
    memset(&pr, 0, sizeof pr);
    pr.st = -1;
    PTP_WORK w = CreateThreadpoolWork(tp_start_cb, &pr, NULL);
    NCHECK(w != NULL);
    if (w) {
        SubmitThreadpoolWork(w);
        WaitForThreadpoolWorkCallbacks(w, FALSE);
        CloseThreadpoolWork(w);
    }
    NCHECK(pr.st == 0 && pr.start_addr != NULL);
    NCHECK((ULONG_PTR)pr.start_addr >= (ULONG_PTR)nt && (ULONG_PTR)pr.start_addr < (ULONG_PTR)nt + nt_sz);
    NCHECK(pr.vq_ret == sizeof pr.mbi && pr.mbi.AllocationBase == nt && pr.mbi.Type == MEM_IMAGE && pr.mbi.Protect == PAGE_EXECUTE_READ);
    if (pc2fh) NCHECK(pr.pc_ret == nt && pr.pc_hdr == nt);

    /* M4: Threadpool waiter thread (CreateThreadpoolWait) start address must also lie inside ntdll.dll */
    LONG (WINAPI *qit)(HANDLE, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtQueryInformationThread");
    DWORD before[128], after[128];
    int nbefore = snapshot_proc_tids(before, 128);
    HANDLE wev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    PTP_WAIT pw = CreateThreadpoolWait(tp_wait_cb, done_ev, NULL);
    NCHECK(wev && done_ev && pw && qit);
    if (wev && done_ev && pw && qit) {
        SetThreadpoolWait(pw, wev, NULL);
        DWORD waiter_tid = 0;
        for (int tries = 0; tries < 50 && !waiter_tid; tries++) {
            int nafter = snapshot_proc_tids(after, 128);
            for (int i = 0; i < nafter; i++) {
                int seen = 0;
                for (int j = 0; j < nbefore; j++) if (before[j] == after[i]) { seen = 1; break; }
                if (!seen) { waiter_tid = after[i]; break; }
            }
            if (!waiter_tid) Sleep(5);
        }
        NCHECK(waiter_tid != 0);
        if (waiter_tid) {
            HANDLE ht_lim = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, waiter_tid);
            NCHECK(ht_lim != NULL);
            if (ht_lim) {
                void *wstart = NULL;
                NCHECK(qit(ht_lim, 9 /* ThreadQuerySetWin32StartAddress */, &wstart, sizeof wstart, NULL) == (LONG)0xC0000022);
                CloseHandle(ht_lim);
            }
            HANDLE ht = OpenThread(THREAD_QUERY_INFORMATION, FALSE, waiter_tid);
            NCHECK(ht != NULL);
            if (ht) {
                void *wstart = NULL;
                NCHECK(qit(ht, 9 /* ThreadQuerySetWin32StartAddress */, &wstart, sizeof wstart, NULL) == 0 && wstart != NULL);
                NCHECK((ULONG_PTR)wstart >= (ULONG_PTR)nt && (ULONG_PTR)wstart < (ULONG_PTR)nt + nt_sz);
                MEMORY_BASIC_INFORMATION wmbi = { 0 };
                NCHECK(VirtualQuery(wstart, &wmbi, sizeof wmbi) == sizeof wmbi);
                NCHECK(wmbi.AllocationBase == nt && wmbi.Type == MEM_IMAGE && wmbi.Protect == PAGE_EXECUTE_READ);
                if (pc2fh) {
                    void *whdr = NULL;
                    NCHECK(pc2fh(wstart, &whdr) == nt && whdr == nt);
                }
                CloseHandle(ht);
            }
        }
        SetEvent(wev);
        NCHECK(WaitForSingleObject(done_ev, 5000) == WAIT_OBJECT_0);
        WaitForThreadpoolWaitCallbacks(pw, FALSE);
        CloseThreadpoolWait(pw);
    }
    if (wev) CloseHandle(wev);
    if (done_ev) CloseHandle(done_ev);
#undef NCHECK
    return tfails;
}

/* Topic 373: Batch 3 parity for ntdll_thread (A13, A23, A24, B4, C11), process_suspend (B13), misc (B14). */
static DWORD WINAPI t373_noop_thread(void *arg) { return (DWORD)(ULONG_PTR)arg; }
static void WINAPI t373_dummy_apc(ULONG_PTR a, ULONG_PTR b, ULONG_PTR c) { (void)a; (void)b; (void)c; }
static int topic373_nt_thread_parity_tests(void)
{
    int tfails = 0;
#define NCHECK(c) do { if (!(c)) { printf("FAIL topic373 line %d: %s\n", __LINE__, #c); tfails++; } } while (0)
    typedef struct { ULONG Length; HANDLE RootDirectory; void *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OA373;
    typedef struct { HANDLE UniqueProcess, UniqueThread; } CID373;
    typedef struct { ULONG_PTR Attribute; SIZE_T Size; void *ValuePtr; SIZE_T *ReturnLength; } PSATTR373;
    typedef struct { SIZE_T TotalLength; PSATTR373 Attributes[1]; } PSALIST373;
    typedef LONG (WINAPI *ncte_t)(HANDLE *, DWORD, const OA373 *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, PSALIST373 *);
    typedef LONG (WINAPI *not_t)(HANDLE *, DWORD, const OA373 *, const CID373 *);
    typedef LONG (WINAPI *nsus_t)(HANDLE, ULONG *);
    typedef LONG (WINAPI *nres_t)(HANDLE, ULONG *);
    typedef LONG (WINAPI *ngnt_t)(HANDLE, HANDLE, DWORD, ULONG, ULONG, HANDLE *);
    typedef LONG (WINAPI *ngnp_t)(HANDLE, DWORD, ULONG, ULONG, HANDLE *);
    typedef LONG (WINAPI *nterm_t)(HANDLE, LONG);
    typedef LONG (WINAPI *ngc_t)(HANDLE, void *);
    typedef LONG (WINAPI *nsc_t)(HANDLE, const void *);
    typedef LONG (WINAPI *nqapc_t)(HANDLE, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    typedef LONG (WINAPI *nqo_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef LONG (WINAPI *nqit_t)(HANDLE, ULONG, void *, ULONG, ULONG *);

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    ncte_t pNtCreateThreadEx = (ncte_t)GetProcAddress(nt, "NtCreateThreadEx");
    not_t pNtOpenThread = (not_t)GetProcAddress(nt, "NtOpenThread");
    nsus_t pNtSuspendThread = (nsus_t)GetProcAddress(nt, "NtSuspendThread");
    nres_t pNtResumeThread = (nres_t)GetProcAddress(nt, "NtResumeThread");
    nres_t pNtAlertResumeThread = (nres_t)GetProcAddress(nt, "NtAlertResumeThread");
    ngnt_t pNtGetNextThread = (ngnt_t)GetProcAddress(nt, "NtGetNextThread");
    ngnp_t pNtGetNextProcess = (ngnp_t)GetProcAddress(nt, "NtGetNextProcess");
    nterm_t pNtTerminateThread = (nterm_t)GetProcAddress(nt, "NtTerminateThread");
    nterm_t pNtTerminateProcess = (nterm_t)GetProcAddress(nt, "NtTerminateProcess");
    ngc_t pNtGetContextThread = (ngc_t)GetProcAddress(nt, "NtGetContextThread");
    nsc_t pNtSetContextThread = (nsc_t)GetProcAddress(nt, "NtSetContextThread");
    nqapc_t pNtQueueApcThread = (nqapc_t)GetProcAddress(nt, "NtQueueApcThread");
    nqo_t pNtQueryObject = (nqo_t)GetProcAddress(nt, "NtQueryObject");
    nqit_t pNtQueryInformationThread = (nqit_t)GetProcAddress(nt, "NtQueryInformationThread");
    NCHECK(pNtCreateThreadEx && pNtOpenThread && pNtSuspendThread && pNtResumeThread && pNtAlertResumeThread &&
           pNtGetNextThread && pNtGetNextProcess && pNtTerminateThread && pNtTerminateProcess &&
           pNtGetContextThread && pNtSetContextThread && pNtQueueApcThread && pNtQueryObject && pNtQueryInformationThread);
    if (tfails) return tfails;

    const LONG ST_AV = (LONG)0xC0000005, ST_GUARD = (LONG)0x80000001,
               ST_DENIED = (LONG)0xC0000022, ST_TYPE = (LONG)0xC0000024;
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *gp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    NCHECK(ro && gp);
    if (!ro || !gp) return tfails;

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE pq = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    NCHECK(ev && pq);

    /* B4: NtCreateThreadEx honors PROCESS_CREATE_THREAD, access, OBJ_INHERIT, HIDE_FROM_DEBUGGER */
    {
        HANDLE h = NULL;
        NCHECK(pNtCreateThreadEx(&h, THREAD_ALL_ACCESS, NULL, pq, (void *)t373_noop_thread, (void *)1, 0, 0, 0, 0, NULL) == ST_DENIED && !h);
        OA373 oa = { sizeof oa, NULL, NULL, 2 /* OBJ_INHERIT */, NULL, NULL };
        NCHECK(pNtCreateThreadEx(&h, THREAD_QUERY_INFORMATION | SYNCHRONIZE, &oa, GetCurrentProcess(),
                                 (void *)t373_noop_thread, (void *)77, 4 /* HIDE_FROM_DEBUGGER */, 0, 0, 0, NULL) == 0 && h);
        if (h) {
            DWORD hflags = 0;
            NCHECK(GetHandleInformation(h, &hflags) && (hflags & HANDLE_FLAG_INHERIT));
            ULONG ob[14] = { 0 }, ol = 0;
            NCHECK(pNtQueryObject(h, 0, ob, sizeof ob, &ol) == 0 &&
                   (ob[1] & (THREAD_QUERY_INFORMATION | SYNCHRONIZE)) == (THREAD_QUERY_INFORMATION | SYNCHRONIZE) &&
                   !(ob[1] & THREAD_SUSPEND_RESUME));
            NCHECK(pNtSuspendThread(h, NULL) == ST_DENIED);
            BYTE hidden = 0;
            NCHECK(pNtQueryInformationThread(h, 17 /* ThreadHideFromDebugger */, &hidden, 1, NULL) == 0 && hidden == 1);
            DWORD ec = 0;
            NCHECK(WaitForSingleObject(h, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(h, &ec) && ec == 77);
            CloseHandle(h);
        }
    }

    /* A13, A23, A24: Zero-syscall probes (unmapped, RO, PAGE_GUARD) */
    {
        HANDLE h = NULL;
        CID373 cid = { (HANDLE)(ULONG_PTR)GetCurrentProcessId(), (HANDLE)(ULONG_PTR)GetCurrentThreadId() };
        NCHECK(pNtCreateThreadEx((HANDLE *)ro, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(), (void *)t373_noop_thread, NULL, 0, 0, 0, 0, NULL) == ST_AV);
        NCHECK(pNtCreateThreadEx(&h, THREAD_ALL_ACCESS, (const OA373 *)(ULONG_PTR)0x1000, GetCurrentProcess(), (void *)t373_noop_thread, NULL, 0, 0, 0, 0, NULL) == ST_AV);
        PSALIST373 bad_list = { sizeof bad_list, { { 0x10003, sizeof(CID373), ro, NULL } } };
        NCHECK(pNtCreateThreadEx(&h, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(), (void *)t373_noop_thread, NULL, 0, 0, 0, 0, &bad_list) == ST_AV);
        NCHECK(pNtOpenThread((HANDLE *)ro, THREAD_QUERY_INFORMATION, NULL, &cid) == ST_AV);
        NCHECK(pNtOpenThread(&h, THREAD_QUERY_INFORMATION, NULL, (const CID373 *)(ULONG_PTR)0x1000) == ST_AV);
        NCHECK(pNtResumeThread(GetCurrentThread(), (ULONG *)ro) == ST_AV);
        NCHECK(pNtAlertResumeThread(GetCurrentThread(), (ULONG *)ro) == ST_AV);
        NCHECK(pNtGetNextThread(GetCurrentProcess(), NULL, THREAD_QUERY_INFORMATION, 0, 0, (HANDLE *)ro) == ST_AV);
        NCHECK(pNtGetNextProcess(NULL, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0, (HANDLE *)ro) == ST_AV);
        NCHECK(pNtGetContextThread(GetCurrentThread(), ro) == ST_AV);
        NCHECK(pNtGetContextThread(GetCurrentThread(), (void *)(ULONG_PTR)0x1000) == ST_AV);
        NCHECK(pNtSetContextThread(GetCurrentThread(), (const void *)(ULONG_PTR)0x1000) == ST_AV);

        NCHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
        NCHECK(pNtResumeThread(GetCurrentThread(), (ULONG *)gp) == ST_GUARD);
        NCHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
        NCHECK(pNtAlertResumeThread(GetCurrentThread(), (ULONG *)gp) == ST_GUARD);
        NCHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
        NCHECK(pNtGetNextThread(GetCurrentProcess(), NULL, THREAD_QUERY_INFORMATION, 0, 0, (HANDLE *)gp) == ST_GUARD);
        NCHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
        NCHECK(pNtGetContextThread(GetCurrentThread(), gp) == ST_GUARD);
    }

    /* C11: Pseudo-handles & wrong-type handles -> STATUS_OBJECT_TYPE_MISMATCH */
    {
        HANDLE bad_th[] = { (HANDLE)(LONG_PTR)-1, (HANDLE)(LONG_PTR)-4, (HANDLE)(LONG_PTR)-5, (HANDLE)(LONG_PTR)-6, ev };
        CONTEXT ctx; memset(&ctx, 0, sizeof ctx); ctx.ContextFlags = CONTEXT_CONTROL;
        for (unsigned i = 0; i < sizeof bad_th / sizeof bad_th[0]; i++) {
            HANDLE bh = bad_th[i];
            NCHECK(pNtSuspendThread(bh, NULL) == ST_TYPE);
            NCHECK(pNtResumeThread(bh, NULL) == ST_TYPE);
            NCHECK(pNtAlertResumeThread(bh, NULL) == ST_TYPE);
            NCHECK(pNtTerminateThread(bh, 0) == ST_TYPE);
            NCHECK(pNtGetContextThread(bh, &ctx) == ST_TYPE);
            NCHECK(pNtSetContextThread(bh, &ctx) == ST_TYPE);
            NCHECK(pNtQueueApcThread(bh, (void *)t373_dummy_apc, 0, 0, 0) == ST_TYPE);
        }
        HANDLE bad_pr[] = { (HANDLE)(LONG_PTR)-2, (HANDLE)(LONG_PTR)-4, (HANDLE)(LONG_PTR)-5, (HANDLE)(LONG_PTR)-6, ev };
        HANDLE out = NULL;
        for (unsigned i = 0; i < sizeof bad_pr / sizeof bad_pr[0]; i++) {
            HANDLE bp = bad_pr[i];
            NCHECK(pNtCreateThreadEx(&out, THREAD_ALL_ACCESS, NULL, bp, (void *)t373_noop_thread, NULL, 0, 0, 0, 0, NULL) == ST_TYPE);
            NCHECK(pNtGetNextThread(bp, NULL, THREAD_QUERY_INFORMATION, 0, 0, &out) == ST_TYPE);
            NCHECK(pNtGetNextProcess(bp, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0, &out) == ST_TYPE);
            NCHECK(pNtTerminateProcess(bp, 1) == ST_TYPE);
        }
    }

    /* B13: GetExitCodeThread & GetThreadId enforce THREAD_QUERY_(LIMITED_)INFORMATION & ERROR_INVALID_HANDLE */
    {
        HANDLE ts = OpenThread(SYNCHRONIZE, FALSE, GetCurrentThreadId());
        HANDLE tql = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
        NCHECK(ts && tql);
        if (ts && tql) {
            DWORD ec = 0;
            SetLastError(0xdeadbeef); NCHECK(!GetExitCodeThread(ts, &ec) && GetLastError() == ERROR_ACCESS_DENIED);
            SetLastError(0xdeadbeef); NCHECK(GetThreadId(ts) == 0 && GetLastError() == ERROR_ACCESS_DENIED);
            NCHECK(GetExitCodeThread(tql, &ec) && ec == STILL_ACTIVE);
            NCHECK(GetThreadId(tql) == GetCurrentThreadId());
        }
        if (ts) CloseHandle(ts);
        if (tql) CloseHandle(tql);
        SetLastError(0xdeadbeef);
        NCHECK(GetThreadId((HANDLE)(ULONG_PTR)0xdead0) == 0 && GetLastError() == ERROR_INVALID_HANDLE);
    }

    /* B14: OpenProcess rejects 0 access with ACCESS_DENIED and invalid/negative PIDs with INVALID_PARAMETER */
    {
        SetLastError(0xdeadbeef);
        NCHECK(OpenProcess(0, FALSE, GetCurrentProcessId()) == NULL && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0xdeadbeef);
        NCHECK(OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        NCHECK(OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, (DWORD)-1) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    }

    if (pq) CloseHandle(pq);
    if (ev) CloseHandle(ev);
    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(gp, 0, MEM_RELEASE);
#undef NCHECK
    return tfails;
}
/* Topic 438 (P2-4): _beginthreadex/_beginthread Win32StartAddress parity (in-image, never host ELF)
 * and CreateThread -> NtCreateThreadEx call layering. */
static unsigned __stdcall t438_crt_worker(void *arg)
{
    HANDLE ev = (HANDLE)arg;
    WaitForSingleObject(ev, 5000);
    return 0x438u;
}
static void __cdecl t438_bt_worker(void *arg)
{
    HANDLE ev = (HANDLE)arg;
    WaitForSingleObject(ev, 5000);
}
static DWORD WINAPI t438_ct_worker(void *arg) { return (DWORD)(ULONG_PTR)arg + 1; }
static volatile LONG t438_ntcte_hits;
static BYTE t438_orig_bytes[16];
static void *t438_ntcte_addr;
typedef LONG (WINAPI *t438_ntcte_t)(HANDLE *, DWORD, void *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, void *);
static LONG WINAPI t438_ntcte_hook(HANDLE *out, DWORD access, void *oa, HANDLE proc, void *start, void *arg,
                                   ULONG flags, SIZE_T zb, SIZE_T stack, SIZE_T max_stack, void *attrs)
{
    InterlockedIncrement(&t438_ntcte_hits);
    /* Temporarily restore original bytes to call through (single-threaded test section) */
    DWORD op = 0;
    VirtualProtect(t438_ntcte_addr, 16, PAGE_EXECUTE_READWRITE, &op);
    memcpy(t438_ntcte_addr, t438_orig_bytes, 16);
    FlushInstructionCache(GetCurrentProcess(), t438_ntcte_addr, 16);
    LONG st = ((t438_ntcte_t)t438_ntcte_addr)(out, access, oa, proc, start, arg, flags, zb, stack, max_stack, attrs);
    VirtualProtect(t438_ntcte_addr, 16, op, &op);
    return st;
}
static int topic438_thread_parity_tests(void)
{
    int tfails = 0;
#define T4CHECK(c) do { if (!(c)) { printf("FAIL topic438 line %d: %s\n", __LINE__, #c); tfails++; } } while (0)
    typedef LONG (WINAPI *ntqit_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    ntqit_t pNtQIT = (ntqit_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationThread");
    HMODULE crt = LoadLibraryA("ucrtbase.dll");
    uintptr_t (__cdecl *p_btex)(void *, unsigned, unsigned (__stdcall *)(void *), void *, unsigned, unsigned *) =
        (void *)GetProcAddress(crt, "_beginthreadex");
    uintptr_t (__cdecl *p_bt)(void (__cdecl *)(void *), unsigned, void *) =
        (void *)GetProcAddress(crt, "_beginthread");
    T4CHECK(pNtQIT != NULL && p_btex != NULL && p_bt != NULL);
    HMODULE self_mod = GetModuleHandleA(NULL);
    HANDLE hold = CreateEventA(NULL, TRUE, FALSE, NULL);
    T4CHECK(self_mod && hold);
    if (pNtQIT && p_btex && p_bt && hold) {
        /* 1. _beginthreadex: ThreadQuerySetWin32StartAddress must equal t438_crt_worker (in-image MEM_IMAGE) */
        unsigned tid = 0;
        HANDLE h = (HANDLE)p_btex(NULL, 0, t438_crt_worker, hold, 0, &tid);
        T4CHECK(h != NULL && tid != 0);
        if (h) {
            void *sa = NULL; ULONG ret = 0;
            T4CHECK(pNtQIT(h, 9 /* ThreadQuerySetWin32StartAddress */, &sa, sizeof sa, &ret) == 0);
            T4CHECK(sa == (void *)t438_crt_worker);
            MEMORY_BASIC_INFORMATION mbi = { 0 };
            T4CHECK(VirtualQuery(sa, &mbi, sizeof mbi) == sizeof mbi && mbi.Type == MEM_IMAGE && mbi.AllocationBase == (void *)self_mod);
            SetEvent(hold);
            T4CHECK(WaitForSingleObject(h, 5000) == WAIT_OBJECT_0);
            DWORD ec = 0; T4CHECK(GetExitCodeThread(h, &ec) && ec == 0x438u);
            CloseHandle(h);
        }
        /* 2. _beginthread: ThreadQuerySetWin32StartAddress must equal t438_bt_worker (in-image) */
        ResetEvent(hold);
        uintptr_t bh = p_bt(t438_bt_worker, 0, hold);
        T4CHECK(bh != (uintptr_t)-1 && bh != 0);
        if (bh && bh != (uintptr_t)-1) {
            void *sa = NULL; ULONG ret = 0;
            T4CHECK(pNtQIT((HANDLE)bh, 9, &sa, sizeof sa, &ret) == 0);
            T4CHECK(sa == (void *)t438_bt_worker);
            SetEvent(hold);
            Sleep(50);
        }
    }
    if (hold) CloseHandle(hold);

    /* 3. CreateThread -> CreateRemoteThreadEx -> ntdll!NtCreateThreadEx layering:
     * patching ntdll!NtCreateThreadEx must intercept CreateThread calls */
    t438_ntcte_addr = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateThreadEx");
    T4CHECK(t438_ntcte_addr != NULL);
    if (t438_ntcte_addr) {
        memcpy(t438_orig_bytes, t438_ntcte_addr, 16);
        DWORD op = 0;
        T4CHECK(VirtualProtect(t438_ntcte_addr, 16, PAGE_EXECUTE_READWRITE, &op));
        BYTE patch[16];
        memset(patch, 0x90, sizeof patch);
#ifdef _WIN64
        /* mov rax, imm64 ; jmp rax */
        patch[0] = 0x48; patch[1] = 0xB8;
        ULONG_PTR dst = (ULONG_PTR)(void *)t438_ntcte_hook;
        memcpy(patch + 2, &dst, 8);
        patch[10] = 0xFF; patch[11] = 0xE0;
#else
        /* mov eax, imm32 ; jmp eax */
        patch[0] = 0xB8;
        ULONG_PTR dst = (ULONG_PTR)(void *)t438_ntcte_hook;
        memcpy(patch + 1, &dst, 4);
        patch[5] = 0xFF; patch[6] = 0xE0;
#endif
        t438_ntcte_hits = 0;
        memcpy(t438_ntcte_addr, patch, 16);
        FlushInstructionCache(GetCurrentProcess(), t438_ntcte_addr, 16);
        VirtualProtect(t438_ntcte_addr, 16, op, &op);

        DWORD tid = 0;
        HANDLE ct = CreateThread(NULL, 0, t438_ct_worker, (void *)(ULONG_PTR)99, 0, &tid);
        /* Ensure original bytes are restored even if hook wasn't hit */
        if (t438_ntcte_hits == 0) {
            VirtualProtect(t438_ntcte_addr, 16, PAGE_EXECUTE_READWRITE, &op);
            memcpy(t438_ntcte_addr, t438_orig_bytes, 16);
            FlushInstructionCache(GetCurrentProcess(), t438_ntcte_addr, 16);
            VirtualProtect(t438_ntcte_addr, 16, op, &op);
        }
        T4CHECK(t438_ntcte_hits == 1);
        T4CHECK(ct != NULL && tid != 0);
        if (ct) {
            T4CHECK(WaitForSingleObject(ct, 5000) == WAIT_OBJECT_0);
            DWORD ec = 0; T4CHECK(GetExitCodeThread(ct, &ec) && ec == 100);
            CloseHandle(ct);
        }
    }
#undef T4CHECK
    return tfails;
}
int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "pinfo-busy")) return pinfo_busy_tests();
    if (argc > 1 && !strcmp(argv[1], "linux-stopped")) return linux_stopped_tests();
    if (argc > 2 && !strcmp(argv[1], "pinfo-il")) return pinfo_il_child((DWORD)strtoul(argv[2], NULL, 10));
    int sus_ok = suspend_tests() & tls_free_tests() & thread_description_tests();
    InitializeCriticalSection(&cs); tls = TlsAlloc();
    ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, worker, (LPVOID)(INT_PTR)(i + 1), 0, NULL);
    Sleep(50);
    AcquireSRWLockExclusive(&srw); ready = 1; WakeAllConditionVariable(&cv); ReleaseSRWLockExclusive(&srw);
    DWORD r = WaitForMultipleObjects(4, th, TRUE, 50); printf("wait-all before event: %s\n", r == WAIT_TIMEOUT ? "timeout(ok)" : "BAD");
    SetEvent(ev);
    r = WaitForMultipleObjects(4, th, TRUE, 5000); printf("wait-all after event: %lu\n", r);
    int ok = 1;
    for (int i = 0; i < 4; i++) { DWORD code; GetExitCodeThread(th[i], &code); printf("thread %d exit=%lu\n", i, code); if (code != (DWORD)i + 1) ok = 0; CloseHandle(th[i]); }
    printf("counter=%ld plain=%ld srw=%ld tl_var(main)=%d\n", counter, plain, srw_plain, tl_var);
    HANDLE sem = CreateSemaphoreA(NULL, 2, 2, NULL);
    printf("sem: %lu %lu %lu\n", WaitForSingleObject(sem, 0), WaitForSingleObject(sem, 0), WaitForSingleObject(sem, 0));
    HANDLE mtx = CreateMutexA(NULL, FALSE, NULL);
    printf("mutex recursive: %lu %lu\n", WaitForSingleObject(mtx, 0), WaitForSingleObject(mtx, 0));
    ReleaseMutex(mtx); ReleaseMutex(mtx);
    HANDLE evs[2] = { CreateEventA(NULL, FALSE, FALSE, NULL), CreateEventA(NULL, FALSE, TRUE, NULL) };
    printf("wait-any idx: %lu\n", WaitForMultipleObjects(2, evs, FALSE, 0));
    volatile LONG addr = 0;
    LONG cmp = 0; printf("WaitOnAddress timeout: %d\n", WaitOnAddress(&addr, &cmp, sizeof addr, 10));
    ok = ok && sus_ok && counter == 400000 && plain == 400000 && srw_plain == 400000;
    if (test_priority_affinity()) ok = 0;
    if (yield_tests()) ok = 0;
    if (start_stack_tests()) ok = 0;
    if (process_info_tests()) ok = 0;
    if (beginthread_tests()) ok = 0;
    if (ntdll_thread_start_tests()) ok = 0;
    if (topic373_nt_thread_parity_tests()) ok = 0;
    if (topic438_thread_parity_tests()) ok = 0;
    printf("%s\n", ok ? "THREADS OK" : "THREADS FAIL");
    return ok ? 0 : 1;
}
