/* Wave 1440, NCD-1: a process that ends on two threads at once ends at once, with the code of the end that came first (bug: ExitProcess
 * stopped the thread that was ending the process by TerminateProcess or a crash and then waited for it: 5 s until the watchdog).
 *   terminate, crash   two ends 0, 200 us and 1 ms apart
 *   order              test hooks hold an end at a known place, so that the order is certain
 *   others             ... beside another process's TerminateProcess, a held stream and loader lock, a thread that cannot be stopped
 * Recorded on Windows 11 26100, both arches (q1440.end2.*, sweep372, 100 rounds each): never longer than 32 ms; TerminateProcess wins from
 * 100 us before ExitProcess on, an access violation and a first ExitProcess from 400 us on. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { TERMINATE, CRASH, CRASH2, EXIT, RETURN, THREAD_ENDS, NOTHING, OTHERS_GONE, FIRST_GONE };
static const char *const names[] = { "TerminateProcess", "access violation", "illegal instruction", "ExitProcess", "main returns", "ExitThread", "nothing", "NtTerminateProcess(NULL), ExitProcess", "TerminateThread of the first, ExitProcess" };
/* tt_exit_hold: where an end waits. ENDING and EXITING: a thread ends the process, a thread is in ExitProcess (no hold) */
enum { REPORT = 1, FLUSHED = 2, DETACHING = 3, ENDING = 4, EXITING = 5 };
#define BIT(n) (1 << (n))
enum { LOCKS = 1, REGION = 2 };
typedef struct { volatile LONG detached, certain; } shared_t;

static shared_t *sh;
static HANDLE begun;
static LONGLONG (WINAPI *hook)(int, DWORD);
static LONG places(void) { return hook ? (LONG)hook(19, 0) : -1; }
static LONGLONG now_us(void) { LARGE_INTEGER c, f; QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f); return c.QuadPart / f.QuadPart * 1000000 + c.QuadPart % f.QuadPart * 1000000 / f.QuadPart; }

static void NTAPI tls_cb(void *h, DWORD why, void *end) { (void)h; (void)end; if (why == DLL_PROCESS_DETACH && sh) InterlockedIncrement(&sh->detached); }
__attribute__((section(".CRT$XLB"), used)) PIMAGE_TLS_CALLBACK exit_twice_tls = tls_cb;

/* ---- the child ---- */
static struct { int a, b, us, wait, what; } c;   /* wait: the places the second end waits for (< 0: the first one), else us */
static volatile LONG go, a_there;
static volatile LONGLONG begin;
static HANDLE first_thread;
static volatile int *volatile nowhere = (int *)16;
static int end_it(int how, int code)
{
    switch (how) {
    case TERMINATE: TerminateProcess(GetCurrentProcess(), code); break;
    case CRASH: *nowhere = 1; break;
    case CRASH2: __asm__ volatile("ud2"); break;
    case OTHERS_GONE: ((LONG (NTAPI *)(HANDLE, LONG))(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtTerminateProcess"))(NULL, 9); ExitProcess(code);
    case FIRST_GONE: TerminateThread(first_thread, 9); ExitProcess(code);
    case EXIT: ExitProcess(code);
    case THREAD_ENDS: ExitThread(code);
    }
    return code;   /* RETURN: main's */
}
static DWORD WINAPI first(void *p)
{
    (void)p;
    a_there = 1;
    while (!go) YieldProcessor();
    begin = now_us();
    if (c.wait < 0 && hook) while (!(places() & -c.wait)) YieldProcessor();
    end_it(c.a, 3);
    return 0;
}
static DWORD WINAPI region(void *p) { (void)p; hook(0, 2500); return 0; }
static int child(char **v)
{
    ULONG_PTR cookie;
    HANDLE m = OpenFileMappingA(FILE_MAP_WRITE, FALSE, v[7]);
    sh = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    begun = OpenEventA(EVENT_MODIFY_STATE, FALSE, v[8]);
    if (!sh || !begun) return 98;
    c.a = atoi(v[2]); c.b = atoi(v[3]); c.us = atoi(v[4]); c.wait = atoi(v[5]); c.what = atoi(v[6]) & 0xFF;
    hook = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    if (hook && hook(19, 0) < 0) hook = NULL;
    for (int i = 9; v[i]; i++) if (hook) hook(18, strtoul(v[i], NULL, 10));   /* place << 16 | ms */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    if ((c.what & REGION) && hook) { CreateThread(NULL, 0, region, NULL, 0, NULL); Sleep(20); }
    first_thread = CreateThread(NULL, 0, first, NULL, 0, NULL);
    while (!a_there) Sleep(1);
    if (c.what & LOCKS) {   /* the second end holds what the first one's way out asks for */
        LONG (NTAPI *lock)(ULONG, ULONG *, ULONG_PTR *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrLockLoaderLock");
        printf("a line that nobody flushed\n");
        _lock_file(stdout);
        lock(0, NULL, &cookie);
    }
    SetEvent(begun);
    go = 1;
    while (!begin) YieldProcessor();
    if (c.b == NOTHING) Sleep(INFINITE);
    if (c.wait > 0 && hook) while (!(places() & c.wait)) YieldProcessor();
    else while (now_us() - begin < c.us) YieldProcessor();
    /* the first end is under way: its code counts, however the two threads were scheduled. (No hooks: from 400 us on, as recorded) */
    if (c.wait >= 0 && hook ? places() & (c.a == EXIT ? BIT(EXITING) : BIT(ENDING) | BIT(REPORT)) : c.us >= 400) sh->certain = 1;
    return end_it(c.b, 7);
}

/* ---- the parent ---- */
static int fails;
static char self[MAX_PATH];
static DWORD code_of(int how, DWORD code) { return how == CRASH ? 0xC0000005 : how == CRASH2 ? 0xC000001D : code; }
/* holds: numbers "place << 16 | ms"; remote: this process terminates it with 5 after us; detached: how often DLL_PROCESS_DETACH, -1: by the code */
static void two(const char *file, int line, int a, int b, int us, int wait, int what, const char *holds, int remote, LONG detached)
{
    char cmd[600], map[40], ev[40];
    static int n;
    STARTUPINFOA si = { .cb = sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = 0, w, w2;
    snprintf(map, sizeof map, "exit_twice_%lu_%d", GetCurrentProcessId(), ++n);
    snprintf(ev, sizeof ev, "%s_ev", map);
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(shared_t), map), e = CreateEventA(NULL, TRUE, FALSE, ev);
    shared_t *s = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    snprintf(cmd, sizeof cmd, "\"%s\" child %d %d %d %d %d %s %s %s", self, a, b, us, wait, what, map, ev, holds);
    if (!s || !e || !CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { fails++; printf("FAIL %s:%d: no child: %lu\n", file, line, GetLastError()); return; }
    HANDLE both[2] = { e, pi.hProcess };
    WaitForMultipleObjects(2, both, FALSE, 20000);   /* (the event came first; which of the two is told is not looked at here: EXT-1) */
    if (WaitForSingleObject(e, 0) != WAIT_OBJECT_0) { fails++; printf("FAIL %s:%d: the child did not start\n", file, line); return; }
    LONGLONG t = now_us();
    if (remote) { while (now_us() - t < us) YieldProcessor(); TerminateProcess(pi.hProcess, 5); }
    w = WaitForSingleObject(pi.hProcess, 1000);
    double ms = (now_us() - t) / 1000.0;
    w2 = w ? WaitForSingleObject(pi.hProcess, 7000) : 0;
    GetExitCodeProcess(pi.hProcess, &code);
    DWORD ca = b == OTHERS_GONE || b == FIRST_GONE ? 7 : code_of(a, 3), cb = remote ? 5 : code_of(b, 7);
    LONG certain = s->certain || wait || b == THREAD_ENDS;   /* (a thread that ends beside another one gives the process no code) */
    BOOL right = code == ca || (!certain && code == cb);
    /* DLL_PROCESS_DETACH: once in ExitProcess, never when the process was terminated */
    BOOL calls = detached >= 0 ? s->detached == detached : s->detached <= 1 && (s->detached == 0 || (code != 0xC0000005 && code != 0xC000001D && !(a == TERMINATE && code == 3)));
    BOOL ok = !w && !w2 && right && calls;
    printf("%s %s | %s%s, %d us, place %d%s%s: code %#lx%s after %.1f ms, DLL_PROCESS_DETACH %ld times\n", ok ? "    " : "FAIL", names[a], remote ? "TerminateProcess(5) of its creator | " : "", names[b], us, wait,
           *holds ? ", holds " : "", holds, code, certain ? " (the first end was under way)" : "", ms, s->detached);
    if (!ok) fails++;
    fflush(stdout);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); UnmapViewOfFile(s); CloseHandle(m); CloseHandle(e);
}
#define TWO(...) two("line", __LINE__, __VA_ARGS__)
#define HOLD(place, ms) ((place) << 16 | (ms))
static const char *holds(int one, int other) { static char b[40]; if (other) snprintf(b, sizeof b, "%d %d", one, other); else snprintf(b, sizeof b, "%d", one); return b; }

int main(int argc, char **argv)
{
    if (argc > 8 && !strcmp(argv[1], "child")) return child(argv);
    const char *part = argc > 1 ? argv[1] : "";
    static const int us[] = { 0, 200, 1000 };
    GetModuleFileNameA(NULL, self, sizeof self);
    hook = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    if (!hook || hook(19, 0) < 0) printf("    (no test hooks for the order)\n");
    if (!strcmp(part, "terminate")) for (int i = 0; i < 3; i++) {
        TWO(TERMINATE, EXIT, us[i], 0, 0, "", 0, -1);
        TWO(TERMINATE, RETURN, us[i], 0, 0, "", 0, -1);
        TWO(TERMINATE, TERMINATE, us[i], 0, 0, "", 0, 0);
        TWO(TERMINATE, THREAD_ENDS, us[i], 0, 0, "", 0, 0);
    } else if (!strcmp(part, "crash")) for (int i = 0; i < 3; i++) {
        TWO(CRASH, EXIT, us[i], 0, 0, "", 0, -1);
        TWO(CRASH, RETURN, us[i], 0, 0, "", 0, -1);
        TWO(CRASH, CRASH2, us[i], 0, 0, "", 0, 0);
        TWO(EXIT, EXIT, us[i], 0, 0, "", 0, 1);
    } else if (!strcmp(part, "order")) {
        TWO(TERMINATE, EXIT, 200, BIT(FLUSHED), 0, holds(HOLD(FLUSHED, 100), 0), 0, 0);
        TWO(TERMINATE, RETURN, 200, BIT(FLUSHED), 0, holds(HOLD(FLUSHED, 100), 0), 0, 0);
        TWO(TERMINATE, TERMINATE, 200, BIT(FLUSHED), 0, holds(HOLD(FLUSHED, 100), 0), 0, 0);
        TWO(TERMINATE, THREAD_ENDS, 200, BIT(FLUSHED), 0, holds(HOLD(FLUSHED, 100), 0), 0, 0);
        TWO(CRASH, EXIT, 1000, BIT(REPORT), 0, holds(HOLD(REPORT, 50), 0), 0, 0);   /* the crash is being reported */
        TWO(CRASH, RETURN, 1000, BIT(REPORT), 0, holds(HOLD(REPORT, 50), 0), 0, 0);
        TWO(CRASH, CRASH2, 1000, BIT(FLUSHED), 0, holds(HOLD(FLUSHED, 100), 0), 0, 0);
        TWO(EXIT, EXIT, 1000, BIT(DETACHING), 0, holds(HOLD(DETACHING, 50), 0), 0, 1);
    } else if (!strcmp(part, "others")) {
        /* ExitProcess is about to stop the others when one of them ends the process, and takes longer than ExitProcess waits for it */
        TWO(TERMINATE, EXIT, 0, -BIT(DETACHING), 0, holds(HOLD(DETACHING, 50), HOLD(FLUSHED, 500)), 0, 0);
        TWO(TERMINATE, EXIT, 200, BIT(FLUSHED), LOCKS, holds(HOLD(FLUSHED, 50), 0), 0, 0);
        TWO(CRASH, RETURN, 1000, BIT(REPORT), LOCKS, holds(HOLD(REPORT, 50), 0), 0, 0);
        TWO(TERMINATE, EXIT, 200, BIT(FLUSHED), REGION, holds(HOLD(FLUSHED, 100), 0), 0, 0);
        TWO(CRASH, EXIT, 1000, BIT(REPORT), REGION, holds(HOLD(REPORT, 50), 0), 0, 0);
        /* the thread in ExitProcess is ended before it has stopped the others: the next one ends the process */
        TWO(EXIT, OTHERS_GONE, 0, BIT(DETACHING), 0, holds(HOLD(DETACHING, 50), 0), 0, 1);
        TWO(EXIT, FIRST_GONE, 0, BIT(DETACHING), 0, holds(HOLD(DETACHING, 50), 0), 0, 1);
        for (int i = 0; i < 3; i++) TWO(EXIT, NOTHING, us[i], 0, 0, "", 1, -1);
        TWO(EXIT, NOTHING, 20000, 0, 0, holds(HOLD(DETACHING, 100), 0), 1, -1);
    } else { printf("which part?\n"); return 2; }
    if (!fails) printf("EXIT TWICE %s OK\n", part);
    return fails != 0;
}
