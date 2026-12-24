/* DB-1: a debugger of several processes does not wait for one that answers slowly. The debugger starts a ticker, which sends a string
 * again and again, and a parent, whose child is debugged with it (DEBUG_PROCESS). Each of them answers each question of another process
 * SLOW ms late (started with TITANIA_TEST_HB_ACCEPT_DELAY=600). Bug: for a new child and for each new thread WaitForDebugEvent asked the
 * process, holding the lock of the debug object: the ticker's strings waited, and WaitForDebugEvent(100) came back after the answer. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf(" (error %lu)\n", GetLastError()); fails++; } } while (0)
enum { SLOW = 600, CHILD_CODE = 7, PARENT_CODE = 9 };
static char self[MAX_PATH];

static BOOL start(const char *args, DWORD flags, PROCESS_INFORMATION *pi)
{
    char cmd[MAX_PATH + 32];
    STARTUPINFOA si = { sizeof si };
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, args);
    return CreateProcessA(NULL, cmd, NULL, NULL, FALSE, flags, NULL, NULL, &si, pi);
}
static DWORD WINAPI nothing(void *p) { return (DWORD)(ULONG_PTR)p; }
static int child(void)
{
    HANDLE t = CreateThread(NULL, 0, nothing, (void *)3, 0, NULL);
    return t && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 ? CHILD_CODE : 1;
}
static int parent(void)
{
    PROCESS_INFORMATION pi; DWORD code = 0;
    if (!start("child", 0, &pi)) return 1;
    return WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == CHILD_CODE ? PARENT_CODE : 2;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    GetModuleFileNameA(NULL, self, sizeof self);
    if (argc > 1 && !strcmp(argv[1], "tick")) for (;;) { OutputDebugStringA("tick"); Sleep(10); }
    if (argc > 1) return !strcmp(argv[1], "child") ? child() : parent();

    PROCESS_INFORMATION tick, par;
    DWORD t0 = GetTickCount();
    CHECK(start("tick", DEBUG_PROCESS, &tick), "ticker");
    CHECK(GetTickCount() - t0 >= SLOW - 20, "started without TITANIA_TEST_HB_ACCEPT_DELAY=%d: CreateProcess asks the new process", SLOW);
    CHECK(start("parent", DEBUG_PROCESS, &par), "parent");
    DWORD kid = 0, threads = 0, longest = 0, ticks = 0;
    BOOL parent_over = FALSE, kid_over = FALSE, tick_over = FALSE;
    t0 = GetTickCount();
    while (!tick_over && GetTickCount() - t0 < 20000) {
        DEBUG_EVENT e;
        const DWORD at = GetTickCount();
        const BOOL got = WaitForDebugEvent(&e, 100);
        const DWORD took = GetTickCount() - at;
        if (took > longest) longest = took;
        if (!got) { CHECK(GetLastError() == ERROR_SEM_TIMEOUT, "WaitForDebugEvent"); continue; }
        const BOOL known = e.dwProcessId == tick.dwProcessId || e.dwProcessId == par.dwProcessId;
        if (e.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && !known) {
            CHECK(!kid, "a second child");
            kid = e.dwProcessId;
            CHECK(GetProcessId(e.u.CreateProcessInfo.hProcess) == kid && GetThreadId(e.u.CreateProcessInfo.hThread) == e.dwThreadId, "the child's handles");
        } else if (e.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT && e.dwProcessId == kid) {
            threads++;
            CHECK(GetThreadId(e.u.CreateThread.hThread) == e.dwThreadId, "the handle of the child's thread");
        } else if (e.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT && e.dwProcessId == tick.dwProcessId) ticks++;
        else if (e.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            const DWORD code = e.u.ExitProcess.dwExitCode;
            if (e.dwProcessId == kid) { kid_over = TRUE; CHECK(code == CHILD_CODE, "the child's exit code %lu", code); }
            if (e.dwProcessId == par.dwProcessId) { parent_over = TRUE; CHECK(code == PARENT_CODE, "the parent's exit code %lu", code); TerminateProcess(tick.hProcess, 0); }
            if (e.dwProcessId == tick.dwProcessId) tick_over = TRUE;
        }
        CHECK(ContinueDebugEvent(e.dwProcessId, e.dwThreadId, e.dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
              e.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_BREAKPOINT ? DBG_EXCEPTION_NOT_HANDLED : DBG_CONTINUE), "ContinueDebugEvent");
    }
    CHECK(kid && kid_over && parent_over && tick_over, "child %lu, ended %d, parent %d, ticker %d", kid, kid_over, parent_over, tick_over);
    CHECK(threads >= 1 && ticks > 5, "%lu threads of the child, %lu strings", threads, ticks);
    printf("longest WaitForDebugEvent(100): %lu ms, %lu strings, %lu ms in all\n", longest, ticks, GetTickCount() - t0);
    CHECK(longest < SLOW / 2, "WaitForDebugEvent(100) took %lu ms: it waited for the slow child", longest);
    if (!tick_over) TerminateProcess(tick.hProcess, 0);
    if (fails) printf("TEST_DEBUG_SLOW_1440 FAILED (%d)\n", fails);
    else printf("TEST_DEBUG_SLOW_1440 OK\n");
    return fails != 0;
}
