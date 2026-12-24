/* A processor mask of the program and what it must not reach (CPU2-3, 4, 5, 18, 19; Linux hands the mask of a thread to every thread and
 * process it starts, Windows does not):
 *   threads   Titania's own threads and new threads that a pinned thread is the first to need run on all processors
 *   programs  a program started by a pinned thread or process sees the whole computer and inherits only the process mask
 *   creator   (with affinity_faults.so, which names each time a thread sets its own processors) CreateThread by a pinned thread, and by one
 *             that another thread pins meanwhile
 *   refused   (with affinity_faults.so) the kernel refuses a mask: threads start all the same
 *   spin      (under step_count.py) a wait of a process on one processor, for an object or a completion port, does not spin
 * With one processor there is nothing to tell apart: the same calls, equal masks. */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

static int fails;
#define CK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
static char all[256];        /* the processors this process may use, as Linux writes them ("0-13") */
static DWORD_PTR sys_mask;
static int processors;

static void on_list(DWORD tid, char list[256])   /* the processors Linux lets a thread run on; "" when it has ended */
{
    char path[64], line[512];
    list[0] = 0;
    snprintf(path, sizeof path, "/proc/self/task/%lu/status", linux_id(tid));
    FILE *f = fopen(path, "r");
    if (!f) return;
    while (fgets(line, sizeof line, f)) if (sscanf(line, "Cpus_allowed_list: %255s", list) == 1) break;
    fclose(f);
}
static void name_of(DWORD tid, char name[32])
{
    char path[64];
    snprintf(path, sizeof path, "/proc/self/task/%lu/comm", linux_id(tid));
    FILE *f = fopen(path, "r");
    if (!f || !fgets(name, 32, f)) name[0] = 0;
    if (f) fclose(f);
    name[strcspn(name, "\r\n")] = 0;
}
static int tasks_on(const char *list, int *wrong)   /* the threads of this process but the calling one; *wrong: those not on list */
{
    WIN32_FIND_DATAA fd; int n = 0; char l[256], name[32];
    HANDLE h = FindFirstFileA("Z:\\proc\\self\\task\\*", &fd);
    *wrong = 0;
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        DWORD tid = windows_id(strtoul(fd.cFileName, NULL, 10));
        if (!tid || tid == GetCurrentThreadId()) continue;
        on_list(tid, l);
        if (!l[0]) continue;
        n++;
        if (strcmp(l, list)) { ++*wrong; name_of(tid, name); printf("thread %lu (%s) runs on %s, not on %s\n", tid, name, l, list); }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return n;
}
static void list_of(DWORD_PTR mask, char list[256])   /* what Linux calls the processors of a mask */
{
    DWORD_PTR old = SetThreadAffinityMask(GetCurrentThread(), mask);
    on_list(GetCurrentThreadId(), list);
    CK(old && SetThreadAffinityMask(GetCurrentThread(), old) == mask);
}
static void start(void)
{
    DWORD_PTR pm;
    SYSTEM_INFO si;
    CK(GetProcessAffinityMask(GetCurrentProcess(), &pm, &sys_mask));
    GetSystemInfo(&si);
    processors = (int)si.dwNumberOfProcessors;
}
static DWORD_PTR one(void) { return processors > 1 ? 2 : 1; }

static LONG running;
static HANDLE go;
static VOID CALLBACK pool_item(PTP_CALLBACK_INSTANCE i, PVOID p, PTP_WORK w) { (void)i; (void)p; (void)w; InterlockedIncrement(&running); WaitForSingleObject(go, 10000); }
static VOID CALLBACK queue_timer(PVOID p, BOOLEAN b) { (void)b; SetEvent(p); }
static HANDLE runs;   /* set by a new thread: it has its processors by then */
static DWORD WINAPI waits(void *p) { SetEvent(runs); WaitForSingleObject(p, 10000); return 0; }
static void host_thread(void)   /* the first timer of a queue needs a thread of Titania's own */
{
    HANDLE queued = CreateEventA(NULL, FALSE, FALSE, NULL), qt = NULL;
    CK(CreateTimerQueueTimer(&qt, NULL, queue_timer, queued, 1, 0, 0) && !WaitForSingleObject(queued, 5000));
}
static DWORD WINAPI returns7(void *p) { (void)p; return 7; }

/* everything here needs a thread of Titania's own, or is one of the program's */
static void threads(void)
{
    char mine[256], pinned[256], self[MAX_PATH];
    int wrong, before = tasks_on(all, &wrong);
    CK(before >= 1 && !wrong);
    go = CreateEventA(NULL, TRUE, FALSE, NULL);
    list_of(one(), pinned);
    CK(SetThreadAffinityMask(GetCurrentThread(), one()) == sys_mask);

    HANDLE timer = CreateWaitableTimerA(NULL, FALSE, NULL), queued = CreateEventA(NULL, FALSE, FALSE, NULL), qt = NULL;
    LARGE_INTEGER due; due.QuadPart = -10000;
    CK(SetWaitableTimer(timer, &due, 0, NULL, NULL, FALSE) && !WaitForSingleObject(timer, 5000));
    CK(CreateTimerQueueTimer(&qt, NULL, queue_timer, queued, 1, 0, 0) && !WaitForSingleObject(queued, 5000));

    PTP_WORK work = CreateThreadpoolWork(pool_item, NULL, NULL);
    const int items = processors + 6;   /* the last ones get their workers from the thread that watches the pool */
    for (int i = 0; i < items; i++) SubmitThreadpoolWork(work);
    for (int i = 0; i < 4000 && InterlockedCompareExchange(&running, 0, 0) < items; i++) Sleep(1);
    CK(running == items);

    char dir[MAX_PATH];
    GetTempPathA(sizeof dir, dir);
    HANDLE change = FindFirstChangeNotificationA(dir, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);
    CK(change != INVALID_HANDLE_VALUE);

    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
    static char quiet[1920 * 4];
    WAVEHDR wh = { 0 };
    HWAVEOUT wo = NULL;
    HANDLE played = CreateEventA(NULL, FALSE, FALSE, NULL);
    CK(!waveOutOpen(&wo, WAVE_MAPPER, &wf, (DWORD_PTR)played, 0, CALLBACK_EVENT));
    wh.lpData = quiet; wh.dwBufferLength = sizeof quiet;
    CK(!waveOutPrepareHeader(wo, &wh, sizeof wh) && !waveOutWrite(wo, &wh, sizeof wh));
    for (int i = 0; i < 100 && !(*(volatile DWORD *)&wh.dwFlags & WHDR_DONE); i++) WaitForSingleObject(played, 50);
    CK(wh.dwFlags & WHDR_DONE);

    WSADATA wd;
    CK(!WSAStartup(MAKEWORD(2, 2), &wd));
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in at = { 0 };
    at.sin_family = AF_INET; at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    WSAEVENT ready = WSACreateEvent();
    CK(s != INVALID_SOCKET && !bind(s, (struct sockaddr *)&at, sizeof at));
    CK(!WSAEventSelect(s, ready, FD_WRITE | FD_READ) && !WaitForSingleObject(ready, 5000));

    GetModuleFileNameA(NULL, self, sizeof self);
    HANDLE f = CreateFileA(self, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    OVERLAPPED ov = { 0 };
    DWORD got = 0;
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    CK((ReadFile(f, quiet, 512, NULL, &ov) || GetLastError() == ERROR_IO_PENDING) && GetOverlappedResult(f, &ov, &got, TRUE) && got == 512);

    HANDLE th = CreateThread(NULL, 0, waits, go, 0, NULL);
    CK(th && !WaitForSingleObject(runs, 5000));
    int now = tasks_on(all, &wrong);
    CK(now >= before + items + 1 + 3 && !wrong);   /* the workers, the thread, and at least timers, pool and sound */
    on_list(GetCurrentThreadId(), mine);
    CK(!strcmp(mine, pinned));   /* and this one is where the program put it */
    if (processors > 1) CK(GetCurrentProcessorNumber() == 1);
    CK(SetThreadAffinityMask(GetCurrentThread(), sys_mask) == one());
    on_list(GetCurrentThreadId(), mine);
    CK(!strcmp(mine, all));

    SetEvent(go);
    WaitForSingleObject(th, 5000);
    WaitForThreadpoolWorkCallbacks(work, FALSE);
    CloseThreadpoolWork(work);
    CK(DeleteTimerQueueTimer(NULL, qt, INVALID_HANDLE_VALUE));
    waveOutReset(wo); waveOutUnprepareHeader(wo, &wh, sizeof wh); waveOutClose(wo);
    closesocket(s); WSACleanup(); FindCloseChangeNotification(change); CloseHandle(f);
}

/* a child that looks at itself: its process mask must be pm, its threads on the processors `list` */
static HANDLE run(const char *mode, DWORD_PTR pm, const char *list, HANDLE parent, HANDLE inherit)
{
    char self[MAX_PATH], cmd[2048];
    STARTUPINFOEXA si;
    PROCESS_INFORMATION pi;
    BYTE attrs[256];
    SIZE_T size = sizeof attrs;
    memset(&si, 0, sizeof si);
    si.StartupInfo.cb = sizeof si;
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" %s %d %I64x %I64x %s %s %I64x", self, mode, processors, (unsigned long long)sys_mask,
             (unsigned long long)pm, list, all, (unsigned long long)(ULONG_PTR)inherit);
    if (parent) {
        si.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)attrs;
        CK(InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &size) &&
           UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &parent, sizeof parent, NULL, NULL));
    }
    fflush(stdout);
    if (!CreateProcessA(self, cmd, NULL, NULL, !parent, parent ? EXTENDED_STARTUPINFO_PRESENT : 0, NULL, NULL, &si.StartupInfo, &pi)) {
        printf("FAIL: CreateProcess %s: %lu\n", mode, GetLastError()); fails++;
        return NULL;
    }
    CloseHandle(pi.hThread);
    return pi.hProcess;
}
static void child_ok(HANDLE p, int line)
{
    DWORD code = 999;
    if (p && (WaitForSingleObject(p, 20000) || !GetExitCodeProcess(p, &code) || code)) { printf("FAIL line %d: the child says %lu\n", line, code); fails++; }
    if (p) CloseHandle(p);
}
static void look(DWORD_PTR want, const char *list)
{
    DWORD_PTR pm = 0, sm = 0;
    char mine[256], env[16] = "";
    int wrong;
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    GetEnvironmentVariableA("NUMBER_OF_PROCESSORS", env, sizeof env);
    CK(GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm));
    if ((int)si.dwNumberOfProcessors != processors || atoi(env) != processors || si.dwActiveProcessorMask != sys_mask || sm != sys_mask || pm != want) {
        printf("FAIL: %lu processors (NUMBER_OF_PROCESSORS=%s), masks: active %I64x, system %I64x, process %I64x; it should be %d, system %I64x, process %I64x\n",
               si.dwNumberOfProcessors, env, (unsigned long long)si.dwActiveProcessorMask, (unsigned long long)sm, (unsigned long long)pm, processors,
               (unsigned long long)sys_mask, (unsigned long long)want);
        fails++;
    }
    on_list(GetCurrentThreadId(), mine);
    CK(!strcmp(mine, list));
    CK(tasks_on(list, &wrong) >= 1 && !wrong);
}
static void programs(void)
{
    DWORD_PTR two = processors > 2 ? 6 : one();
    char l1[256], l2[256];
    list_of(one(), l1);
    list_of(two, l2);
    CK(SetThreadAffinityMask(GetCurrentThread(), one()) == sys_mask);
    child_ok(run("child", sys_mask, all, NULL, NULL), __LINE__);   /* of a pinned thread */
    CK(SetThreadAffinityMask(GetCurrentThread(), sys_mask) == one());
    CK(SetProcessAffinityMask(GetCurrentProcess(), two));
    child_ok(run("narrow", two, l2, NULL, NULL), __LINE__);        /* of a process with a mask */
    CK(SetProcessAffinityMask(GetCurrentProcess(), sys_mask));
    child_ok(run("child", sys_mask, all, NULL, NULL), __LINE__);

    /* PROC_THREAD_ATTRIBUTE_PARENT_PROCESS: documented to give its processor affinity, not the creator's */
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE ready = CreateEventA(&sa, FALSE, FALSE, NULL);
    HANDLE other = run("holds", one(), l1, NULL, ready);
    CK(other && !WaitForSingleObject(ready, 10000));
    child_ok(run("child", one(), l1, other, NULL), __LINE__);
    if (other) { TerminateProcess(other, 0); CloseHandle(other); }
}
/* started with a process mask of up to two processors */
static void narrow(DWORD_PTR pm, const char *list)
{
    int wrong;
    char mine[256];
    look(pm, list);
    DWORD_PTR low = pm & (~pm + 1);
    CK(SetThreadAffinityMask(GetCurrentThread(), low) == pm);
    HANDLE stop = CreateEventA(NULL, TRUE, FALSE, NULL), timer = CreateWaitableTimerA(NULL, FALSE, NULL);
    LARGE_INTEGER due; due.QuadPart = -10000;
    CK(SetWaitableTimer(timer, &due, 0, NULL, NULL, FALSE) && !WaitForSingleObject(timer, 5000));
    HANDLE th = CreateThread(NULL, 0, waits, stop, 0, NULL);
    CK(th && !WaitForSingleObject(runs, 5000));
    host_thread();
    CK(tasks_on(list, &wrong) >= 3 && !wrong);   /* the mask of the process, not that of its creator */
    child_ok(run("child", pm, list, NULL, NULL), __LINE__);
    CK(SetProcessAffinityMask(GetCurrentProcess(), sys_mask));
    CK(tasks_on(all, &wrong) >= 3 && !wrong);
    on_list(GetCurrentThreadId(), mine);
    CK(!strcmp(mine, all));
    child_ok(run("child", sys_mask, all, NULL, NULL), __LINE__);
    SetEvent(stop);
    WaitForSingleObject(th, 5000);
}
static HANDLE main_thread, begin;
static DWORD WINAPI pins_main(void *p)
{
    (void)p;
    WaitForSingleObject(begin, 5000);
    Sleep(100);
    CK(SetThreadAffinityMask(main_thread, one()) == sys_mask);
    return 0;
}
static void creator(void)
{
    LONG (WINAPI *region)(int, DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    HANDLE th, stop = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD tid;
    char l[256];
    if (processors < 2) puts("one processor");
    CK(SetThreadAffinityMask(GetCurrentThread(), one()) == sys_mask);
    puts("TEN THREADS");
    for (int i = 0; i < 10; i++) {
        th = CreateThread(NULL, 0, returns7, NULL, 0, NULL);
        CK(th && !WaitForSingleObject(th, 5000));
        CloseHandle(th);
    }
    puts("TEN DONE");
    host_thread();   /* here this one does set its own */
    puts("TIMER DONE");
    CK(SetThreadAffinityMask(GetCurrentThread(), sys_mask) == one());

    CK(region != NULL);
    begin = CreateEventA(NULL, TRUE, FALSE, NULL);
    CK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &main_thread, 0, FALSE, DUPLICATE_SAME_ACCESS));
    HANDLE pins = CreateThread(NULL, 0, pins_main, NULL, 0, NULL);
    if (!region || !pins) return;
    region(21, 400);   /* the next CreateThread stops for 400 ms before the start */
    SetEvent(begin);
    th = CreateThread(NULL, 0, waits, stop, 0, &tid);
    CK(!WaitForSingleObject(pins, 5000) && th && !WaitForSingleObject(runs, 5000));
    on_list(tid, l);
    if (strcmp(l, all)) { printf("FAIL: pinned during its CreateThread: the new thread runs on %s, not on %s\n", l, all); fails++; }
    on_list(GetCurrentThreadId(), l);
    CK(processors < 2 || strcmp(l, all));
    SetEvent(stop);
    WaitForSingleObject(th, 5000);
}
static void refused(void)   /* affinity_faults.so: the kernel takes masks with one processor only */
{
    DWORD code = 0;
    CK(SetThreadAffinityMask(GetCurrentThread(), one()) == sys_mask);
    HANDLE th = CreateThread(NULL, 0, returns7, NULL, 0, NULL);
    CK(th && !WaitForSingleObject(th, 5000) && GetExitCodeThread(th, &code) && code == 7);
    HANDLE timer = CreateWaitableTimerA(NULL, FALSE, NULL);
    LARGE_INTEGER due; due.QuadPart = -10000;
    CK(SetWaitableTimer(timer, &due, 0, NULL, NULL, FALSE) && !WaitForSingleObject(timer, 5000));
    if (processors < 3) { puts("Linux refuses is not to be seen with so few processors"); return; }
    CK(SetThreadAffinityMask(GetCurrentThread(), 3) == one());
    CK(SetThreadAffinityMask(GetCurrentThread(), 1) == 3);
}

static int steps;
static HANDLE port;   /* wait for a packet of it instead */
static DWORD WINAPI wait_counted(void *ev)
{
    int n;
    DWORD bytes; ULONG_PTR key; OVERLAPPED *o;
    __asm__ volatile ("int3; jmp 1f; .ascii \"STEP\"; 1:" ::: "memory");
    if (port) GetQueuedCompletionStatus(port, &bytes, &key, &o, INFINITE);
    else WaitForSingleObject(ev, INFINITE);   /* (a time limit reads the clock, and that never ends one instruction at a time) */
    __asm__ volatile ("int3; jmp 1f; .ascii \"DONE\"; 1:" : "=a"(n) :: "edx", "memory");
    steps = n;
    return 0;
}
static DWORD WINAPI wait_once(void *ev) { WaitForSingleObject(ev, 1); return 0; }
static int sleeps(DWORD tid)   /* in Linux: not between two counted instructions */
{
    char path[64], line[256], state = 0;
    snprintf(path, sizeof path, "/proc/self/task/%lu/status", linux_id(tid));
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    while (fgets(line, sizeof line, f)) if (sscanf(line, "State: %c", &state) == 1) break;
    fclose(f);
    return state == 'S';
}
static int wait_steps(void)   /* instructions of the first long wait of a thread; another one has measured the time to spin before */
{
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL), th;
    LPTHREAD_START_ROUTINE fn[2] = { wait_once, wait_counted };
    for (int i = 0; i < 2; i++) {
        DWORD tid;
        th = CreateThread(NULL, 0, fn[i], ev, 0, &tid);
        if (i) {
            for (int seen = 0, n = 0; seen < 5 && n < 1000; n++) { Sleep(5); seen = sleeps(tid) ? seen + 1 : 0; }
            if (port) PostQueuedCompletionStatus(port, 1, 1, NULL);
            SetEvent(ev);
        }
        CK(th && !WaitForSingleObject(th, 10000));
        CloseHandle(th);
    }
    CloseHandle(ev);
    return steps;
}
static void spin_of(const char *what)
{
    int before = wait_steps();
    CK(SetProcessAffinityMask(GetCurrentProcess(), one()));
    int alone = wait_steps();
    CK(SetProcessAffinityMask(GetCurrentProcess(), sys_mask));
    int after = wait_steps();
    printf("instructions of a wait for %s: %d, on one processor %d, on all again %d\n", what, before, alone, after);
    if (processors > 1) CK(alone < before / 2 && alone < after / 2);
}
static void spin(void)
{
    spin_of("an event");
    port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    spin_of("a completion port");
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    runs = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (argc == 8) {   /* a child of ours: mode, processors, system mask, process mask, its list, the list of all, a handle */
        DWORD_PTR pm = (DWORD_PTR)_strtoui64(argv[4], NULL, 16);
        processors = atoi(argv[2]);
        sys_mask = (DWORD_PTR)_strtoui64(argv[3], NULL, 16);
        strcpy(all, argv[6]);
        if (!strcmp(mode, "child")) look(pm, argv[5]);
        else if (!strcmp(mode, "narrow")) narrow(pm, argv[5]);
        else {
            CK(SetProcessAffinityMask(GetCurrentProcess(), pm));
            SetEvent((HANDLE)(ULONG_PTR)_strtoui64(argv[7], NULL, 16));
            Sleep(20000);
        }
        return fails;
    }
    on_list(GetCurrentThreadId(), all);
    start();
    CK(all[0] && processors > 0);
    if (!strcmp(mode, "threads")) threads();
    else if (!strcmp(mode, "programs")) programs();
    else if (!strcmp(mode, "creator")) creator();
    else if (!strcmp(mode, "refused")) refused();
    else if (!strcmp(mode, "spin")) spin();
    else { puts("threads, programs, creator, refused or spin"); return 2; }
    printf(fails ? "AFFINITY %s: %d failures\n" : "AFFINITY %s OK\n", mode, fails);
    return fails != 0;
}
