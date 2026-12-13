/* Wave 839 regression test (Battle.net's CEF ended in int3 at startup): Chromium's mojo TransferHandle pulls a handle
 * out of a child with DuplicateHandle(child, h, self, ..., DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS) and lets
 * a failure pass only as ERROR_ACCESS_DENIED with RtlGetLastNtStatus() == STATUS_PROCESS_IS_TERMINATING; otherwise
 * PLOG(FATAL). Another thread had just called TerminateProcess on the child through another handle. Bug: kernel32
 * DuplicateHandle set the error code but not the TEB's LastStatusValue (Windows' BaseSetLastNTError sets both).
 * Covered: TerminateProcess(h1) then DuplicateHandle through h2 (a DuplicateHandle copy and an OpenProcess handle),
 * h2 signalled with the exit code right after, a dead target, NtDuplicateObject's status, a live child's bad handle. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

#define ST_PROCESS_IS_TERMINATING ((LONG)0xC000010A)
#define ST_INVALID_HANDLE ((LONG)0xC0000008)
#define ST_ACCESS_VIOLATION ((LONG)0xC0000005)
#define ST_ACCESS_DENIED ((LONG)0xC0000022)
#define ST_NO_TOKEN ((LONG)0xC000007C)
#define NHANDLES 8

static LONG (WINAPI *pRtlGetLastNtStatus)(void);
static LONG (WINAPI *pNtDuplicateObject)(HANDLE, HANDLE, HANDLE, HANDLE *, ACCESS_MASK, ULONG, ULONG);

/* the child: NHANDLES events, their values on stdout, then it waits to be terminated */
static int child(void)
{
    char line[NHANDLES * 20] = "";
    for (int i = 0; i < NHANDLES; i++) {
        HANDLE e = CreateEventW(NULL, TRUE, FALSE, NULL);
        sprintf(line + strlen(line), "%lx ", (unsigned long)(ULONG_PTR)e);
    }
    strcat(line, "\n");
    DWORD n;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), line, (DWORD)strlen(line), &n, NULL);
    Sleep(INFINITE);
    return 0;
}

static BOOL spawn(PROCESS_INFORMATION *pi, ULONG_PTR *vals)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd, wr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return FALSE;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 16];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    _snwprintf(cmd, MAX_PATH + 16, L"\"%ls\" child", exe);
    STARTUPINFOW si = { sizeof si };
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr; si.hStdError = GetStdHandle(STD_ERROR_HANDLE); si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, pi);
    CloseHandle(wr);
    char buf[NHANDLES * 20 + 1] = "";
    DWORD got = 0, n;
    while (ok && got < sizeof buf - 1 && !strchr(buf, '\n') && ReadFile(rd, buf + got, (DWORD)(sizeof buf - 1 - got), &n, NULL) && n) { got += n; buf[got] = 0; }
    CloseHandle(rd);
    char *p = buf;
    for (int i = 0; i < NHANDLES; i++) vals[i] = strtoul(p, &p, 16);
    return ok && vals[NHANDLES - 1];
}

/* h1 terminates the child; h2 (another handle to it) pulls its handles, as Battle.net's two threads did */
static void race(BOOL use_open)
{
    PROCESS_INFORMATION pi;
    ULONG_PTR v[NHANDLES];
    if (!spawn(&pi, v)) { CHECK(!"spawn"); return; }
    HANDLE h2 = NULL;
    if (use_open) h2 = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pi.dwProcessId);
    else DuplicateHandle(GetCurrentProcess(), pi.hProcess, GetCurrentProcess(), &h2, 0, FALSE, DUPLICATE_SAME_ACCESS);
    CHECK(h2 != NULL);
    /* a live child, a handle it does not have: ERROR_INVALID_HANDLE with STATUS_INVALID_HANDLE (not a dead peer) */
    HANDLE out = (HANDLE)1;
    SetLastError(0);
    CHECK(!DuplicateHandle(h2, (HANDLE)(ULONG_PTR)0xBAD0, GetCurrentProcess(), &out, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(GetLastError() == ERROR_INVALID_HANDLE && pRtlGetLastNtStatus() == ST_INVALID_HANDLE && out == NULL);

    CHECK(TerminateProcess(pi.hProcess, 42));
    BOOL failed = FALSE;
    for (int i = 0; i < NHANDLES && !failed; i++) {
        out = NULL;
        SetLastError(0);
        if (DuplicateHandle(h2, (HANDLE)v[i], GetCurrentProcess(), &out, 0, FALSE, DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS)) {
            CloseHandle(out);   /* (the kill had not landed yet) */
            continue;
        }
        failed = TRUE;
        DWORD err = GetLastError();
        LONG st = pRtlGetLastNtStatus();
        DWORD w = WaitForSingleObject(h2, 0), ec = 0;
        BOOL got = GetExitCodeProcess(h2, &ec);
        if (err != ERROR_ACCESS_DENIED || st != ST_PROCESS_IS_TERMINATING || w != WAIT_OBJECT_0 || !got || ec != 42)
            fprintf(stderr, "open=%d: err %lu status %#lx wait %lu exit %d/%lu\n", use_open, err, (unsigned long)st, w, got, ec);
        CHECK(err == ERROR_ACCESS_DENIED && st == ST_PROCESS_IS_TERMINATING);
        CHECK(w == WAIT_OBJECT_0 && got && ec == 42);
        CHECK(WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0);
    }
    CHECK(failed);
    CHECK(WaitForSingleObject(h2, 5000) == WAIT_OBJECT_0);

    /* the dead process as the target, and NtDuplicateObject's own status */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    SetLastError(0);
    CHECK(!DuplicateHandle(GetCurrentProcess(), ev, h2, &out, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(GetLastError() == ERROR_ACCESS_DENIED && pRtlGetLastNtStatus() == ST_PROCESS_IS_TERMINATING);
    CHECK(pNtDuplicateObject(h2, (HANDLE)v[NHANDLES - 1], GetCurrentProcess(), &out, 0, 0, 2) == ST_PROCESS_IS_TERMINATING);
    CloseHandle(ev);
    CloseHandle(h2);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* rev-839: the status next to the other error codes, and a success leaves it alone */
static void statuses(void)
{
    HANDLE self = GetCurrentProcess(), ev = CreateEventW(NULL, TRUE, FALSE, NULL), h = NULL;
    SetLastError(0);
    CHECK(!DuplicateHandle(self, ev, self, (HANDLE *)(ULONG_PTR)1, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(GetLastError() == ERROR_NOACCESS && pRtlGetLastNtStatus() == ST_ACCESS_VIOLATION);
    /* the current-thread-token pseudo handle on a thread that is not impersonating (Win 10.0.26100: ERROR_INVALID_HANDLE / STATUS_INVALID_HANDLE) */
    SetLastError(0);
    CHECK(!DuplicateHandle(self, (HANDLE)(LONG_PTR)-5, self, &h, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(GetLastError() == ERROR_INVALID_HANDLE && pRtlGetLastNtStatus() == (LONG)0xC0000008 && h == NULL);
    CHECK(DuplicateHandle(self, ev, self, &h, 0, FALSE, DUPLICATE_SAME_ACCESS) && h);
    CHECK(pRtlGetLastNtStatus() == (LONG)0xC0000008);
    CloseHandle(h);
    /* a live process handle without PROCESS_DUP_HANDLE: plain access denied, not a dying peer */
    PROCESS_INFORMATION pi;
    ULONG_PTR v[NHANDLES];
    if (!spawn(&pi, v)) { CHECK(!"spawn"); CloseHandle(ev); return; }
    HANDLE lim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
    CHECK(lim != NULL);
    h = NULL;
    SetLastError(0);
    CHECK(!DuplicateHandle(lim, (HANDLE)v[0], self, &h, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(GetLastError() == ERROR_ACCESS_DENIED && pRtlGetLastNtStatus() == ST_ACCESS_DENIED && h == NULL);
    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(lim);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(ev);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "child")) return child();
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pRtlGetLastNtStatus = (LONG (WINAPI *)(void))GetProcAddress(nt, "RtlGetLastNtStatus");
    pNtDuplicateObject = (LONG (WINAPI *)(HANDLE, HANDLE, HANDLE, HANDLE *, ACCESS_MASK, ULONG, ULONG))GetProcAddress(nt, "NtDuplicateObject");
    if (!pRtlGetLastNtStatus || !pNtDuplicateObject) { fprintf(stderr, "FAIL: ntdll exports\n"); return 1; }
    statuses();
    for (int i = 0; i < 4; i++) { race(FALSE); race(TRUE); }
    if (fails) { fprintf(stderr, "WAVE_839 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_839 OK\n");
    return 0;
}
