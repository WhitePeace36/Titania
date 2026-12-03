/* Shared by tests/regedit.c, tests/regexe.c, tests/cmdexe.c: runs a command line the way installers and scripts run
 * the builtin console programs (CreateProcess, standard output and error on pipes) and keeps what they wrote. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
static char out[65536], err[16384];
/* a failure shows what the program wrote last */
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n  out: [%.600s]\n  err: [%.300s]\n", __LINE__, #c, out, err); fails++; } } while (0)
static char *read_all(HANDLE rd, char *buf, DWORD size)
{
    DWORD n, total = 0;
    while (total < size - 1 && ReadFile(rd, buf + total, size - 1 - total, &n, NULL) && n) total += n;
    buf[total] = 0;
    CloseHandle(rd);
    return buf;
}
/* runs cmd (stdin: input, or nothing), returns the exit code (-1: CreateProcess failed) */
static int run_in(const char *cmd, const char *input)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE ord, owr, erd, ewr, ird = INVALID_HANDLE_VALUE, iwr;
    CreatePipe(&ord, &owr, &sa, 0); SetHandleInformation(ord, HANDLE_FLAG_INHERIT, 0);
    CreatePipe(&erd, &ewr, &sa, 0); SetHandleInformation(erd, HANDLE_FLAG_INHERIT, 0);
    if (input) {
        CreatePipe(&ird, &iwr, &sa, 0); SetHandleInformation(iwr, HANDLE_FLAG_INHERIT, 0);
        DWORD n; WriteFile(iwr, input, (DWORD)strlen(input), &n, NULL);
        CloseHandle(iwr);
    } else ird = CreateFileA("NUL", GENERIC_READ, 3, &sa, OPEN_EXISTING, 0, NULL);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = owr; si.hStdError = ewr; si.hStdInput = ird;
    char c[4096];
    snprintf(c, sizeof c, "%s", cmd);
    if (GetEnvironmentVariableA("CLI_TEST_TRACE", NULL, 0)) printf("> %s\n", c);
    out[0] = err[0] = 0;
    BOOL ok = CreateProcessA(NULL, c, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(owr); CloseHandle(ewr); CloseHandle(ird);
    if (!ok) { CloseHandle(ord); CloseHandle(erd); return -1; }
    read_all(ord, out, sizeof out);
    read_all(erd, err, sizeof err);
    WaitForSingleObject(pi.hProcess, 60000);
    DWORD code = 99; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return (int)code;
}
static int run(const char *cmd) { return run_in(cmd, NULL); }

static void write_file(const char *path, const void *data, size_t n)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w; WriteFile(h, data, (DWORD)n, &w, NULL);
    CloseHandle(h);
}
static size_t read_file(const char *path, char *buf, size_t size)
{
    HANDLE h = CreateFileA(path, GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD n = 0; ReadFile(h, buf, (DWORD)size - 2, &n, NULL);
    buf[n] = buf[n + 1] = 0;
    CloseHandle(h);
    return n;
}
