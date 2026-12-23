/*
 * Host code that runs with every signal blocked must not be the first to touch a page of the program's stack.
 *
 * A thread's stack grows by the fault of its guard page, which the runtime's signal handler answers. glibc blocks every
 * signal while it starts a thread or a process, and graphics drivers and the runtime did so around their thread starts:
 * with one of those frames the first below the guard, nobody handled the fault and the kernel ended the process, without
 * an exception and without a word (found as one of ten runs of a test that writes to a pipe).
 *  - WriteFile on a pipe that waits behind another process' write starts a thread as its deepest call: from each of 64
 *    positions in a page, from the top of the stack and at its end;
 *  - each host function with such a moment, called by a test hook, from every position in a page of a new stack; also
 *    those that give the kernel a buffer in their own frame: there the guard page was EFAULT, a console was none;
 *  - int 0x80 (x64), whose access violation the runtime builds on the program's stack in a handler with every signal
 *    blocked;
 *  - the host functions at the end of the stack: the program gets STATUS_STACK_OVERFLOW or the call works, the process lives.
 */
#include <windows.h>
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)

#define OVERFLOWED 0xFD
#ifdef _WIN64
static __thread int violations;
#endif
static LONG CALLBACK on_exception(EXCEPTION_POINTERS *e)
{
#ifdef _WIN64
    if (e->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION && *(WORD *)e->ContextRecord->Rip == 0x80CD) {
        violations++;
        e->ContextRecord->Rip += 2;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
#endif
    if (e->ExceptionRecord->ExceptionCode == STATUS_STACK_OVERFLOW) ExitThread(OVERFLOWED);
    return EXCEPTION_CONTINUE_SEARCH;
}
/* the lowest address a thread can use without an overflow */
static SIZE_T stack_end(void)
{
    /* DeallocationStack, and what the runtime keeps for the handlers (x86, too: StackLimit is only the committed part there as
     * well, recorded on Windows 11 26100: q1440.place.*) */
    return *(SIZE_T *)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x1478 : 0xE0C)) + 0x8000;
}
/* what(arg) with the stack pointer `depth` bytes lower than now, or as many above the end of the stack */
struct place { DWORD (*what)(int); int arg; SIZE_T depth; BOOL from_end; };
static DWORD WINAPI at_depth(void *p)
{
    struct place *at = p;
    char here;
    volatile char *room = _alloca((at->from_end ? (SIZE_T)&here - stack_end() - at->depth : at->depth) + 16);
    DWORD r = at->what(at->arg);
    room[0] = 1;
    return r;
}
/* a new thread has two pages (x86: one): from here on the next one is always the guard */
#define FROM_TOP 4096
static DWORD call_at(DWORD (*what)(int), int arg, SIZE_T depth, BOOL from_end)
{
    struct place at = { what, arg, depth, from_end };
    DWORD r = 99;
    HANDLE t = CreateThread(NULL, 0x20000, at_depth, &at, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(t && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &r), "a call at %u does not return", (unsigned)depth);
    CloseHandle(t);
    return r;
}

/* ---- WriteFile. The parent's large writes wait in the pipes, so those of the "writer", which has the same handles,
 * wait behind them: a thread that starts for each pipe */
#define PIPES 128   /* the first half from the top of the stack, the other at its end */
static HANDLE pipes[PIPES];
static OVERLAPPED ov[PIPES];
static char data[8192];
static DWORD write_pipe(int i) { return WriteFile(pipes[i], data, sizeof data, NULL, &ov[i]) || GetLastError() != ERROR_IO_PENDING; }
static HANDLE start(const char *args, BOOL inherit)
{
    char me[MAX_PATH], cmd[2000];
    GetModuleFileNameA(NULL, me, sizeof me);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", me, args);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, inherit, 0, NULL, NULL, &si, &pi), "CreateProcess: %lu", GetLastError());
    CloseHandle(pi.hThread);
    return pi.hProcess;
}
static void pipe_name(char *n, int i) { sprintf(n, "\\\\.\\pipe\\tt_stack_%d", i); }
static int writer(char **handles)
{
    for (int i = 0; i < PIPES; i++) pipes[i] = (HANDLE)(SIZE_T)strtoul(handles[i], NULL, 0);
    for (int i = 0; i < PIPES; i++) {
        const BOOL end = i >= PIPES / 2;
        const int at = i % (PIPES / 2) * 64;
        DWORD r = call_at(write_pipe, i, (end ? 8192 /* WriteFile's own frames */ : FROM_TOP) + at, end);
        CHECK(!r || r == OVERFLOWED, "WriteFile at %d%s: %lu", at, end ? " above the end" : "", r);
    }
    TerminateProcess(GetCurrentProcess(), fails);   /* (its writes wait) */
    return 0;
}
static void test_write(void)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    char n[64], args[1500];
    DWORD code = 99, x;
    for (int i = 0; i < PIPES; i++) {
        pipe_name(n, i);
        pipes[i] = CreateNamedPipeA(n, PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED, 0, 1, 4096, 4096, 0, &sa);
        CHECK(pipes[i] != INVALID_HANDLE_VALUE, "pipe %d: %lu", i, GetLastError());
    }
    HANDLE readers = start("clients", FALSE);
    int k = sprintf(args, "writer");
    for (int i = 0; i < PIPES; i++) {
        OVERLAPPED o = { 0 };
        o.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(ConnectNamedPipe(pipes[i], &o) || GetLastError() == ERROR_PIPE_CONNECTED || (GetLastError() == ERROR_IO_PENDING && GetOverlappedResult(pipes[i], &o, &x, TRUE)), "connect %d: %lu", i, GetLastError());
        CloseHandle(o.hEvent);
        CHECK(!write_pipe(i), "the first write to pipe %d does not wait: %lu", i, GetLastError());
        k += sprintf(args + k, " %lu", (ULONG)(SIZE_T)pipes[i]);
    }
    HANDLE w = start(args, TRUE);
    CHECK(WaitForSingleObject(w, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(w, &code) && code == 0, "WriteFile from every position: exit code %lx", code);
    TerminateProcess(w, 9); TerminateProcess(readers, 0);
    CloseHandle(w); CloseHandle(readers);
}

#ifdef _WIN64
static DWORD int80(int unused)
{
    int eax = 20;   /* (Linux: getpid) */
    __asm__ volatile("int $0x80" : "+a"(eax) : : "memory");
    return violations != 1;
}
static void test_int80(void)
{
    for (int d = FROM_TOP; d < FROM_TOP + 4096; d += 64) CHECK(!call_at(int80, 0, d, FALSE), "int 0x80 at %d: no access violation", d);
}
#else
static void test_int80(void) { }
#endif

/* ---- the host functions, through TitaniaRegionTest(52, which) */
static LONGLONG (WINAPI *hook)(int, DWORD);
static DWORD host_call(int which) { return (DWORD)hook(52, (DWORD)which); }
enum { CANCEL = 6, TARGET = 100, LIBC_KILL = 101 };
static DWORD host_call_at(int which, SIZE_T depth, BOOL from_end)
{
    if (which == CANCEL) CHECK(!hook(52, TARGET), "no thread to cancel");
    return call_at(host_call, which, depth, from_end);
}
static const char *const name[] = { "pthread_create", "posix_spawn", "posix_spawnp", "fork", "popen", "system", "pthread_cancel", "pthread_sigmask", "sigprocmask", "getrandom", "readlink",
    "thrd_create", "pthread_kill", "isatty", "tcgetattr", "tcsetattr" };
enum { CALLS = sizeof name / sizeof *name, SMALL = 12 /* and later: frames of less than 64 bytes */ };
static DWORD WINAPI test_host_function(void *p)
{
    int f = (int)(SIZE_T)p;
    for (int d = FROM_TOP; d < FROM_TOP + 4096; d += f < SMALL ? 64 : 16) {
        DWORD r = host_call_at(f, d, FALSE);
        CHECK(!r, "%s at %d: %ld", name[f], d, r);
    }
    /* between a distance from the end that is too small and one that is enough: each position where a frame of the
     * call lies across the end */
    SIZE_T little = 0, enough = 65536;
    CHECK(host_call_at(f, little, TRUE) == OVERFLOWED && !host_call_at(f, enough, TRUE), "%s: the end of the stack", name[f]);
    while (enough - little > 64) {
        SIZE_T d = (little + enough) / 128 * 64;
        DWORD r = host_call_at(f, d, TRUE);
        CHECK(!r || r == OVERFLOWED, "%s at %u above the end: %ld", name[f], (unsigned)d, r);
        if (r) little = d; else enough = d;
    }
    for (SIZE_T d = enough > 1024 ? enough - 1024 : 0; d < enough; d += 64) {
        DWORD r = host_call_at(f, d, TRUE);
        CHECK(!r || r == OVERFLOWED, "%s at %u above the end: %ld", name[f], (unsigned)d, r);
    }
    return 0;
}

int main(int argc, char **argv)
{
    AddVectoredExceptionHandler(1, on_exception);
    if (argc == 2 && !strcmp(argv[1], "clients")) {
        for (int i = 0; i < PIPES; i++) { char n[64]; pipe_name(n, i); if (CreateFileA(n, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE) return 1; }
        Sleep(30000);
        return 0;
    }
    if (argc == 2 + PIPES) return writer(argv + 2);
    hook = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    CHECK(hook, "run with TITANIA_TEST_HOOKS=1");
    HANDLE t[CALLS];
    for (int f = 0; hook && f < CALLS; f++) t[f] = CreateThread(NULL, 0, test_host_function, (void *)(SIZE_T)f, 0, NULL);
    /* Steam's libraries ask pthread_kill(thread, 0) whether a thread still runs, of the version that says no when it has
     * ended: a function of the runtime in front of it has no versions, and answered as the new one does */
    CHECK(!hook || !hook(52, LIBC_KILL), "the host's libraries do not get libc's pthread_kill");
    test_write();
    test_int80();
    CHECK(!hook || WaitForMultipleObjects(CALLS, t, TRUE, 30000) == WAIT_OBJECT_0, "the host functions");
    fflush(stdout);
    if (fails) { printf("%d failures\n", fails); fflush(stdout); }
    else { printf("STACK GROWTH 1440 OK\n"); fflush(stdout); }
    TerminateProcess(GetCurrentProcess(), fails != 0);   /* (writes wait in the pipes) */
    return 1;
}
