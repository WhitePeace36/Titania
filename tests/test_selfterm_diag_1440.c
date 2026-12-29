/* Regression test for unconditional self-TerminateProcess / NtTerminateProcess diagnostics
 * and stashed unhandled exception logging across SetUnhandledExceptionFilter (without TITANIA_DEBUG). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err %lu)\n", __LINE__, #c, (unsigned long)GetLastError()); fails++; } } while (0)

typedef LONG (WINAPI *nt_terminate_process_t)(HANDLE, LONG);

static LONG WINAPI uef_terminate(EXCEPTION_POINTERS *ep)
{
    (void)ep;
    TerminateProcess(GetCurrentProcess(), 0);
    return EXCEPTION_EXECUTE_HANDLER;
}

static LONG WINAPI uef_exit(EXCEPTION_POINTERS *ep)
{
    (void)ep;
    ExitProcess(0);
    return EXCEPTION_EXECUTE_HANDLER;
}

static volatile int uef_cont_hits;
static LONG WINAPI uef_continue(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == 0xE0001440u) {
        uef_cont_hits++;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static jmp_buf g_uef_jmp;
static LONG WINAPI uef_longjmp(EXCEPTION_POINTERS *ep)
{
    (void)ep;
    longjmp(g_uef_jmp, 1);
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG WINAPI uef_exitthread(EXCEPTION_POINTERS *ep)
{
    (void)ep;
    ExitThread(0x33);
    return EXCEPTION_CONTINUE_SEARCH;
}

static __attribute__((noinline)) void trigger_av(void)
{
    volatile int *p = (volatile int *)(uintptr_t)0x10;
    *p = 1;
}

static DWORD WINAPI exitthread_worker(void *arg)
{
    (void)arg;
    trigger_av();
    return 99;
}

static int run_child_mode(const char *mode)
{
    if (!strcmp(mode, "self_term")) {
        TerminateProcess(GetCurrentProcess(), 0);
        return 99;
    }
    if (!strcmp(mode, "self_term_handle")) {
        HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, GetCurrentProcessId());
        if (!h) return 98;
        TerminateProcess(h, 0x2a);
        CloseHandle(h);
        return 97;
    }
    if (!strcmp(mode, "self_ntterm")) {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        nt_terminate_process_t fn = nt ? (nt_terminate_process_t)(void *)GetProcAddress(nt, "NtTerminateProcess") : NULL;
        if (!fn) return 96;
        fn((HANDLE)(LONG_PTR)-1, 0x77);
        return 95;
    }
    if (!strcmp(mode, "filter_term")) {
        SetUnhandledExceptionFilter(uef_terminate);
        trigger_av();
        return 94;
    }
    if (!strcmp(mode, "filter_exit")) {
        SetUnhandledExceptionFilter(uef_exit);
        trigger_av();
        return 93;
    }
    if (!strcmp(mode, "filter_continue")) {
        SetUnhandledExceptionFilter(uef_continue);
        RaiseException(0xE0001440u, 0, 0, NULL);
        ExitProcess(uef_cont_hits == 1 ? 0 : 92);
    }
    if (!strcmp(mode, "filter_longjmp")) {
        SetUnhandledExceptionFilter(uef_longjmp);
        if (setjmp(g_uef_jmp) == 0) {
            trigger_av();
            return 89;
        }
        ExitProcess(0);
    }
    if (!strcmp(mode, "filter_exitthread")) {
        SetUnhandledExceptionFilter(uef_exitthread);
        HANDLE th = CreateThread(NULL, 0, exitthread_worker, NULL, 0, NULL);
        if (!th) return 88;
        DWORD w = WaitForSingleObject(th, 5000);
        DWORD tc = 0;
        BOOL ok = GetExitCodeThread(th, &tc);
        CloseHandle(th);
        ExitProcess((w == WAIT_OBJECT_0 && ok && tc == 0x33) ? 0 : 87);
    }
    if (!strcmp(mode, "filter_longjmp_then_term")) {
        SetUnhandledExceptionFilter(uef_longjmp);
        if (setjmp(g_uef_jmp) == 0) {
            trigger_av();
            return 86;
        }
        SetUnhandledExceptionFilter(uef_terminate);
        RaiseException(0xE000BEEFu, 0, 0, NULL);
        return 85;
    }
    if (!strcmp(mode, "normal_exit")) {
        ExitProcess(0);
    }
    return 91;
}

static char *spawn_and_capture(const char *self, const char *mode, DWORD want_code)
{
    char tdir[MAX_PATH], tfile[MAX_PATH], cmd[MAX_PATH + 64];
    CHECK(GetTempPathA(sizeof tdir, tdir) > 0);
    CHECK(GetTempFileNameA(tdir, "std", 0, tfile) != 0);

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE hLog = CreateFileA(tfile, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hLog != INVALID_HANDLE_VALUE);

    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = hLog;
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, mode);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(hLog);
    CHECK(ok);
    if (ok) {
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
        DWORD code = 0xDEADBEEFu;
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == want_code);
        if (code != want_code) printf("  mode %s exit=%#lx want=%#lx\n", mode, (unsigned long)code, (unsigned long)want_code);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }

    char *buf = NULL;
    HANDLE fh = CreateFileA(tfile, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE);
    if (fh != INVALID_HANDLE_VALUE) {
        DWORD sz = GetFileSize(fh, NULL);
        buf = (char *)malloc(sz + 1);
        CHECK(buf != NULL);
        if (buf) {
            DWORD rd = 0;
            if (sz > 0) CHECK(ReadFile(fh, buf, sz, &rd, NULL) && rd == sz);
            buf[sz] = '\0';
        }
        CloseHandle(fh);
    }
    DeleteFileA(tfile);
    return buf;
}

int main(int argc, char **argv)
{
    if (argc >= 2) return run_child_mode(argv[1]);

    char self[MAX_PATH];
    CHECK(GetModuleFileNameA(NULL, self, sizeof self) > 0);

    /* 1. TerminateProcess(GetCurrentProcess(), 0) */
    char *log = spawn_and_capture(self, "self_term", 0);
    if (log) {
        CHECK(strstr(log, "self-TerminateProcess(code=0x0) from test_selfterm_diag_1440.exe+0x") != NULL);
        if (!strstr(log, "self-TerminateProcess(code=0x0) from test_selfterm_diag_1440.exe+0x"))
            printf("  self_term log: [%s]\n", log);
        free(log);
    }

    /* 2. TerminateProcess(OpenProcess(getpid()), 0x2a) */
    log = spawn_and_capture(self, "self_term_handle", 0x2a);
    if (log) {
        CHECK(strstr(log, "self-TerminateProcess(code=0x2a) from test_selfterm_diag_1440.exe+0x") != NULL);
        if (!strstr(log, "self-TerminateProcess(code=0x2a) from test_selfterm_diag_1440.exe+0x"))
            printf("  self_term_handle log: [%s]\n", log);
        free(log);
    }

    /* 3. NtTerminateProcess(-1, 0x77) without double-logging TerminateProcess */
    log = spawn_and_capture(self, "self_ntterm", 0x77);
    if (log) {
        CHECK(strstr(log, "self-NtTerminateProcess(code=0x77) from test_selfterm_diag_1440.exe+0x") != NULL);
        CHECK(strstr(log, "self-TerminateProcess") == NULL);
        if (!strstr(log, "self-NtTerminateProcess(code=0x77) from test_selfterm_diag_1440.exe+0x"))
            printf("  self_ntterm log: [%s]\n", log);
        free(log);
    }

    /* 4. SetUnhandledExceptionFilter -> TerminateProcess(GetCurrentProcess(), 0) on AV */
    log = spawn_and_capture(self, "filter_term", 0);
    if (log) {
        CHECK(strstr(log, "unhandled exception 0xc0000005") != NULL);
        CHECK(strstr(log, "(test_selfterm_diag_1440.exe+0x") != NULL);
        CHECK(strstr(log, "during top-level filter") != NULL);
        CHECK(strstr(log, "self-TerminateProcess(code=0x0) from test_selfterm_diag_1440.exe+0x") != NULL);
        if (!strstr(log, "unhandled exception 0xc0000005") || !strstr(log, "self-TerminateProcess"))
            printf("  filter_term log: [%s]\n", log);
        free(log);
    }

    /* 5. SetUnhandledExceptionFilter -> ExitProcess(0) on AV */
    log = spawn_and_capture(self, "filter_exit", 0);
    if (log) {
        CHECK(strstr(log, "unhandled exception 0xc0000005") != NULL);
        CHECK(strstr(log, "(test_selfterm_diag_1440.exe+0x") != NULL);
        CHECK(strstr(log, "during top-level filter") != NULL);
        CHECK(strstr(log, "self-TerminateProcess") == NULL);
        if (!strstr(log, "unhandled exception 0xc0000005"))
            printf("  filter_exit log: [%s]\n", log);
        free(log);
    }

    /* 6. SetUnhandledExceptionFilter -> EXCEPTION_CONTINUE_EXECUTION clears stash */
    log = spawn_and_capture(self, "filter_continue", 0);
    if (log) {
        CHECK(strstr(log, "unhandled exception") == NULL);
        CHECK(strstr(log, "self-TerminateProcess") == NULL);
        if (strstr(log, "unhandled exception") || strstr(log, "self-TerminateProcess"))
            printf("  filter_continue log: [%s]\n", log);
        free(log);
    }

    /* 7. Normal ExitProcess(0) stays silent */
    log = spawn_and_capture(self, "normal_exit", 0);
    if (log) {
        CHECK(strstr(log, "self-TerminateProcess") == NULL);
        CHECK(strstr(log, "self-NtTerminateProcess") == NULL);
        CHECK(strstr(log, "unhandled exception") == NULL);
        if (strstr(log, "self-TerminateProcess") || strstr(log, "unhandled exception"))
            printf("  normal_exit log: [%s]\n", log);
        free(log);
    }

    /* 8. longjmp out of SetUnhandledExceptionFilter clears stash -> silent ExitProcess(0) */
    log = spawn_and_capture(self, "filter_longjmp", 0);
    if (log) {
        CHECK(strstr(log, "unhandled exception") == NULL);
        CHECK(strstr(log, "self-TerminateProcess") == NULL);
        if (strstr(log, "unhandled exception") || strstr(log, "self-TerminateProcess"))
            printf("  filter_longjmp log: [%s]\n", log);
        free(log);
    }

    /* 9. ExitThread out of SetUnhandledExceptionFilter clears stash -> silent ExitProcess(0) */
    log = spawn_and_capture(self, "filter_exitthread", 0);
    if (log) {
        CHECK(strstr(log, "unhandled exception") == NULL);
        CHECK(strstr(log, "self-TerminateProcess") == NULL);
        if (strstr(log, "unhandled exception") || strstr(log, "self-TerminateProcess"))
            printf("  filter_exitthread log: [%s]\n", log);
        free(log);
    }

    /* 10. Recovered longjmp does not poison stash for a subsequent real fatal filter termination */
    log = spawn_and_capture(self, "filter_longjmp_then_term", 0);
    if (log) {
        CHECK(strstr(log, "unhandled exception 0xe000beef") != NULL);
        CHECK(strstr(log, "0xc0000005") == NULL);
        CHECK(strstr(log, "during top-level filter") != NULL);
        CHECK(strstr(log, "self-TerminateProcess(code=0x0) from test_selfterm_diag_1440.exe+0x") != NULL);
        if (!strstr(log, "unhandled exception 0xe000beef") || strstr(log, "0xc0000005"))
            printf("  filter_longjmp_then_term log: [%s]\n", log);
        free(log);
    }

    if (fails) {
        printf("TEST_SELFTERM_DIAG_1440 FAIL (%d)\n", fails);
        return 1;
    }
    printf("TEST_SELFTERM_DIAG_1440 OK\n");
    return 0;
}
