/* CreateProcess, process handles and job objects. The test starts itself as the child. */
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static WCHAR self[MAX_PATH];

static void out(const char *s) { DWORD n; WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, lstrlenA(s), &n, NULL); }
static DWORD WINAPI chatter(void *p) { (void)p; for (;;) { out("W"); Sleep(2); } }
static DWORD WINAPI fill_stderr(void *p) { (void)p; static char b[4096]; DWORD n; memset(b, 'e', sizeof b); for (;;) WriteFile(GetStdHandle(STD_ERROR_HANDLE), b, sizeof b, &n, NULL); }
static DWORD WINAPI late_worker(void *p) { (void)p; Sleep(300); out("[worker done]"); return 42; }

static int child(int argc, wchar_t **argv)
{
    const wchar_t *mode = argv[2];
    if (!wcscmp(mode, L"echo")) {
        /* the command line arrives exactly; argv follows the MSVC quoting rules */
        WCHAR env[64] = L"";
        GetEnvironmentVariableW(L"TT_SPAWN_TEST", env, 64);
        WCHAR cwd[MAX_PATH]; GetCurrentDirectoryW(MAX_PATH, cwd);
        const WCHAR *leaf = wcsrchr(cwd, L'\\');
        printf("argc=%d a3=[%ls] a4=[%ls] a5=[%ls] env=[%ls] path=%d cwd=%ls\n", argc, argv[3], argv[4], argv[5], env,
               GetEnvironmentVariableW(L"PATH", NULL, 0) > 0, leaf ? leaf + 1 : cwd);
        fflush(stdout);
        return 0x12345678;
    }
    if (!wcscmp(mode, L"touch")) { CloseHandle(CreateFileW(argv[3], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL)); return 5; }
    if (!wcscmp(mode, L"sleep")) { Sleep(30000); return 1; }
    if (!wcscmp(mode, L"stdio")) {
        DWORD n;
        WriteFile(GetStdHandle(STD_ERROR_HANDLE), "E", 1, &n, NULL);
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "O", 1, &n, NULL);
        return 3;
    }
    if (!wcscmp(mode, L"detach")) {   /* ExitProcess with a DLL loaded and a busy second thread */
        SetEnvironmentVariableA("TT_UNLOAD_REPORT", "1");
        if (!LoadLibraryA("unload_dll.dll")) return 98;
        HANDLE w = CreateThread(NULL, 0, chatter, NULL, 0, NULL);
        Sleep(50);
        (void)w;
        BOOLEAN (WINAPI *sdip)(void) = (BOOLEAN (WINAPI *)(void))GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlDllShutdownInProgress");
        out(sdip && !sdip() ? "[running 0]" : "[running ?]");
        ExitProcess(9);
    }
    if (!wcscmp(mode, L"detachjoin")) {   /* DLL_PROCESS_DETACH joins a thread ExitProcess stopped */
        SetEnvironmentVariableA("TT_UNLOAD_REPORT", "1");
        SetEnvironmentVariableA("TT_UNLOAD_JOIN", "1");
        HMODULE m = LoadLibraryA("unload_dll.dll");
        if (!m) return 98;
        ((void (*)(void))GetProcAddress(m, "start_worker"))();
        ExitProcess(10);
    }
    if (!wcscmp(mode, L"detachhang")) {   /* a detach that never returns, with stderr a full pipe */
        SetEnvironmentVariableA("TT_UNLOAD_REPORT", "1");
        SetEnvironmentVariableA("TT_UNLOAD_HANG", "1");
        if (!LoadLibraryA("unload_dll.dll")) return 98;
        CreateThread(NULL, 0, fill_stderr, NULL, 0, NULL);
        Sleep(500);   /* the pipe (64 KiB) is full by now: further writes to stderr block */
        ExitProcess(11);
    }
    if (!wcscmp(mode, L"mainexit")) {   /* ExitThread on the main thread while another thread runs */
        CreateThread(NULL, 0, late_worker, NULL, 0, NULL);
        ExitThread(5);
    }
    if (!wcscmp(mode, L"envcheck")) { WCHAR v[64] = L""; GetEnvironmentVariableW(L"TT_SPAWN_TEST", v, 64); return !wcscmp(v, L"wide") ? 7 : 8; }
    return 99;
}

static BOOL spawn(const WCHAR *args, DWORD flags, void *env, const WCHAR *dir, STARTUPINFOW *si, PROCESS_INFORMATION *pi)
{
    WCHAR cmd[1024]; swprintf(cmd, 1024, L"\"%ls\" child %ls", self, args);
    STARTUPINFOW def = { sizeof def };
    return CreateProcessW(NULL, cmd, NULL, NULL, si != NULL, flags, env, dir, si ? si : &def, pi);
}

/* runs a child mode with stdout and stderr in a pipe: its output and exit code */
static BOOL run_child(const WCHAR *args, char *buf, DWORD n, DWORD *code)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd, wr; PROCESS_INFORMATION pi;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return FALSE;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si = { sizeof si }; si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); si.hStdOutput = wr; si.hStdError = wr;
    BOOL ok = spawn(args, 0, NULL, NULL, &si, &pi);
    CloseHandle(wr);
    DWORD got = 0, r;
    while (ok && got < n - 1 && ReadFile(rd, buf + got, n - 1 - got, &r, NULL) && r) got += r;
    buf[got] = 0;
    CloseHandle(rd);
    if (!ok) return FALSE;
    ok = WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return ok;
}

int wmain(int argc, wchar_t **argv)
{
    if (argc > 2 && !wcscmp(argv[1], L"child")) return child(argc, argv);
    GetModuleFileNameW(NULL, self, MAX_PATH);
    PROCESS_INFORMATION pi; DWORD code = 0;

    /* stdout through a pipe, an explicit environment block, a working directory, a 32-bit exit code */
    {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        HANDLE rd, wr; CHECK(CreatePipe(&rd, &wr, &sa, 0));
        SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
        STARTUPINFOW si = { sizeof si }; si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); si.hStdOutput = wr; si.hStdError = wr;
        static const WCHAR env[] = L"TT_SPAWN_TEST=hello world\0PATH=C:\\windows\\system32\0\0";
        CreateDirectoryW(L"spawn_dir", NULL);
        CHECK(spawn(L"echo \"a b\" c\\\"d \"e\\\\\"", CREATE_UNICODE_ENVIRONMENT, (void *)env, L"spawn_dir", &si, &pi));
        CloseHandle(wr);
        char out[512] = ""; DWORD got = 0, n;
        while (got < sizeof out - 1 && ReadFile(rd, out + got, sizeof out - 1 - got, &n, NULL) && n) got += n;
        out[got] = 0;
        CloseHandle(rd);
        CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0x12345678);
        CHECK(GetProcessId(pi.hProcess) == pi.dwProcessId && pi.dwProcessId != GetCurrentProcessId());
        CHECK(strstr(out, "argc=6 a3=[a b] a4=[c\"d] a5=[e\\] env=[hello world] path=1 cwd=spawn_dir") != NULL);
        if (fails) printf("child said: %s", out);
        /* bug: when the handle broker could not reach the target (it has exited), DuplicateHandle
         * closed an uninitialised reply fd: whatever fd number the stack held, possibly one of ours */
        {
            HANDLE f = CreateFileW(self, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL), d = NULL;
            CHECK(f != INVALID_HANDLE_VALUE);
            for (int i = 0; i < 20; i++) CHECK(!DuplicateHandle(GetCurrentProcess(), f, pi.hProcess, &d, 0, FALSE, DUPLICATE_SAME_ACCESS));
            char mz[2] = ""; DWORD n2 = 0;
            CHECK(SetFilePointer(f, 0, NULL, FILE_BEGIN) == 0 && ReadFile(f, mz, 2, &n2, NULL) && n2 == 2 && mz[0] == 'M' && mz[1] == 'Z');
            CloseHandle(f);
        }
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        RemoveDirectoryW(L"spawn_dir");
    }

    /* bug: ExitProcess ended the process on the spot. Windows stops the other threads, then every
     * attached DLL gets its TLS callbacks and DllMain(DLL_PROCESS_DETACH, lpReserved != NULL), in
     * reverse initialisation order (the DLL before the DLL it imports) */
    {
        char o[8192]; DWORD c = 0;
        CHECK(run_child(L"detach", o, sizeof o, &c) && c == 9);
        const char *tls = strstr(o, "[tls detach]"), *d = strstr(o, "[dll detach exit]"), *e = strstr(o, "[dll detach end]"), *dep = strstr(o, "[dep detach exit]");
        CHECK(tls && d && e && dep && tls < d && d < e && e < dep);
        int during = 0;
        if (d && e) for (const char *p = d; p < e; p++) if (*p == 'W') during++;
        CHECK(during == 0);   /* the busy thread no longer runs */
        /* bug: RtlDllShutdownInProgress was always FALSE, so DXVK's dxgi.dll (DxvkDevice's destructor)
         * waited at process exit for its submission threads, which ExitProcess had stopped */
        CHECK(strstr(o, "[running 0]") != NULL);
        CHECK(d && strstr(d, "[shutdown 1]") != NULL);
        if (!(tls && d && e && dep) || during) printf("detach child said: %s\n", o);
    }
    /* bug (4Classic's TClient.exe kept running after its in-game quit): the threads ExitProcess stops
     * never ended for the program, so a DLL_PROCESS_DETACH that joins one (DXVK, VKD3D-Proton) blocked.
     * Windows terminates them: the wait returns at once, the exit code is the process's, mutexes they
     * owned are abandoned */
    {
        char o[512]; DWORD c = 0, t0 = GetTickCount();
        CHECK(run_child(L"detachjoin", o, sizeof o, &c) && c == 10);
        DWORD took = GetTickCount() - t0;
        CHECK(strstr(o, "[join 0 code 10 mutex 0x80]") != NULL);
        CHECK(took < 4000);   /* not the 5 s watchdog */
        if (!strstr(o, "[join 0 code 10 mutex 0x80]") || took >= 4000) printf("detachjoin child (%lu ms, code %lu) said: %s\n", took, c, o);
    }
    /* bug (same game): when DLL_PROCESS_DETACH never returns, the 5 s watchdog must end the process
     * whatever the stopped threads hold; it wrote its message to stderr first and so hung for good
     * when stderr was a pipe nobody reads (a launcher's) */
    {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        HANDLE ord, owr, erd, ewr; PROCESS_INFORMATION hp;
        CHECK(CreatePipe(&ord, &owr, &sa, 0) && CreatePipe(&erd, &ewr, &sa, 0));
        SetHandleInformation(ord, HANDLE_FLAG_INHERIT, 0); SetHandleInformation(erd, HANDLE_FLAG_INHERIT, 0);
        STARTUPINFOW si = { sizeof si }; si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); si.hStdOutput = owr; si.hStdError = ewr;
        DWORD t0 = GetTickCount();
        CHECK(spawn(L"detachhang", 0, NULL, NULL, &si, &hp));
        CloseHandle(owr); CloseHandle(ewr);
        DWORD w = WaitForSingleObject(hp.hProcess, 15000), took = GetTickCount() - t0, c = 0;
        CHECK(w == WAIT_OBJECT_0);
        CHECK(took < 9000);
        CHECK(GetExitCodeProcess(hp.hProcess, &c) && c == 11);
        char o[256]; DWORD got = 0, r;
        while (got < sizeof o - 1 && PeekNamedPipe(ord, NULL, 0, NULL, &r, NULL) && r && ReadFile(ord, o + got, sizeof o - 1 - got, &r, NULL) && r) got += r;
        o[got] = 0;
        CHECK(strstr(o, "[dll detach hang]") != NULL);
        if (w != WAIT_OBJECT_0 || c != 11) { printf("detachhang child: wait %lu after %lu ms, code %lu, said: %s\n", w, took, c, o); TerminateProcess(hp.hProcess, 1); }
        CloseHandle(hp.hThread); CloseHandle(hp.hProcess); CloseHandle(ord); CloseHandle(erd);
    }
    /* bug: ExitThread on the main thread ended the process. Windows: the process lives on until its
     * last thread ends and takes that thread's exit code */
    {
        char o[256]; DWORD c = 0;
        CHECK(run_child(L"mainexit", o, sizeof o, &c) && c == 42 && strstr(o, "[worker done]"));
        if (c != 42) printf("mainexit child: exit code %lu, said: %s\n", c, o);
    }

    /* CREATE_SUSPENDED: nothing runs before ResumeThread */
    {
        DeleteFileW(L"spawn_touched");
        CHECK(spawn(L"touch spawn_touched", CREATE_SUSPENDED, NULL, NULL, NULL, &pi));
        CHECK(WaitForSingleObject(pi.hProcess, 500) == WAIT_TIMEOUT);
        CHECK(GetFileAttributesW(L"spawn_touched") == INVALID_FILE_ATTRIBUTES);
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == STILL_ACTIVE);
        CHECK(ResumeThread(pi.hThread) == 1);
        CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 5);
        CHECK(DeleteFileW(L"spawn_touched"));
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }

    /* TerminateProcess sets the exit code; OpenProcess on the child waits too */
    {
        CHECK(spawn(L"sleep", 0, NULL, NULL, NULL, &pi));
        HANDLE again = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
        CHECK(again != NULL);
        CHECK(TerminateProcess(pi.hProcess, 77));
        CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 77);
        CHECK(again && WaitForSingleObject(again, 5000) == WAIT_OBJECT_0);
        if (again) CloseHandle(again);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    /* bug: TerminateProcess on a child that had just ended by itself (its pipes closed, its end not yet
     * noticed) overwrote the exit code the child had published: the first end must win */
    {
        int wrong = 0;
        for (int i = 0; i < 10; i++) {
            SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
            HANDLE rd, wr; CHECK(CreatePipe(&rd, &wr, &sa, 0));
            SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
            STARTUPINFOW si = { sizeof si }; si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); si.hStdOutput = wr; si.hStdError = wr;
            CHECK(spawn(L"stdio", 0, NULL, NULL, &si, &pi));
            CloseHandle(wr);
            char b[8]; DWORD n;
            while (ReadFile(rd, b, sizeof b, &n, NULL) && n) {}   /* EOF: the child has exited */
            CloseHandle(rd);
            TerminateProcess(pi.hProcess, 77);
            CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
            if (!GetExitCodeProcess(pi.hProcess, &code) || code != 3) wrong++;
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (wrong) printf("TerminateProcess after the child's own exit: %d of 10 exit codes overwritten\n", wrong);
        CHECK(wrong == 0);
    }

    /* bug: a job kept counting (and holding) members that had exited: ActiveProcesses and the process
     * id list included them. Windows (Wine's server): ActiveProcesses drops, TotalProcesses stays, the
     * id list skips ended processes, IsProcessInJob still names the job */
    {
        HANDLE job = CreateJobObjectW(NULL, NULL);
        CHECK(spawn(L"envcheck", CREATE_SUSPENDED, NULL, NULL, NULL, &pi));
        CHECK(AssignProcessToJobObject(job, pi.hProcess));
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION acc; DWORD rl = 0;
        CHECK(QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &acc, sizeof acc, &rl) && acc.TotalProcesses == 1 && acc.ActiveProcesses == 1);
        struct { DWORD n, listed; ULONG_PTR pid[4]; } ids;
        CHECK(QueryInformationJobObject(job, JobObjectBasicProcessIdList, &ids, sizeof ids, &rl) && ids.n == 1 && ids.listed == 1 && ids.pid[0] == pi.dwProcessId);
        ResumeThread(pi.hThread);
        CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
        Sleep(100);   /* the exit is reported to the job right after the process is signalled */
        CHECK(QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &acc, sizeof acc, &rl) && acc.TotalProcesses == 1 && acc.ActiveProcesses == 0);
        CHECK(QueryInformationJobObject(job, JobObjectBasicProcessIdList, &ids, sizeof ids, &rl) && ids.n == 0 && ids.listed == 0);
        BOOL in = FALSE; CHECK(IsProcessInJob(pi.hProcess, job, &in) && in);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        CloseHandle(job);
    }

    /* bug: pulling a pseudo handle (GetCurrentThread(), GetCurrentProcess()) out of another process
     * made that process's handle broker look it up on its own native listener thread, which has no
     * TEB: the 32-bit child crashed (the 64-bit one saw a plain invalid value). Pseudo handles name the
     * caller's own thread and process whatever the source process is (Windows, Wine's server) */
    {
        CHECK(spawn(L"sleep", 0, NULL, NULL, NULL, &pi));
        HANDLE h = NULL;
        CHECK(DuplicateHandle(pi.hProcess, (HANDLE)(LONG_PTR)-2, GetCurrentProcess(), &h, 0, FALSE, DUPLICATE_SAME_ACCESS));
        CHECK(h && GetThreadId(h) == GetCurrentThreadId());
        if (h) CloseHandle(h);
        h = NULL;
        CHECK(DuplicateHandle(pi.hProcess, (HANDLE)(LONG_PTR)-1, GetCurrentProcess(), &h, 0, FALSE, DUPLICATE_SAME_ACCESS));
        CHECK(h && GetProcessId(h) == GetCurrentProcessId());
        if (h) CloseHandle(h);
        CHECK(WaitForSingleObject(pi.hProcess, 300) == WAIT_TIMEOUT);   /* still running */
        CHECK(TerminateProcess(pi.hProcess, 1));
        WaitForSingleObject(pi.hProcess, 20000);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }

    /* a kill-on-close job ends its members when the last handle closes */
    {
        HANDLE job = CreateJobObjectW(NULL, NULL);
        CHECK(job != NULL);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 };
        li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        CHECK(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li));
        CHECK(spawn(L"sleep", 0, NULL, NULL, NULL, &pi));
        CHECK(AssignProcessToJobObject(job, pi.hProcess));
        BOOL in = FALSE; CHECK(IsProcessInJob(pi.hProcess, job, &in) && in);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION q; DWORD rl = 0;
        CHECK(QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &q, sizeof q, &rl) &&
              q.BasicLimitInformation.LimitFlags == JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE);
        CloseHandle(job);
        CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }

    /* SECURITY_ATTRIBUTES.bInheritHandle counts whatever nLength says (bug: { 0, NULL, TRUE }, as WiX
     * Burn passes for the file handle its clean-room child reads, made a non-inheritable handle) */
    {
        SECURITY_ATTRIBUTES sa0 = { 0, NULL, TRUE }, saf = { sizeof saf, NULL, FALSE };
        DWORD fl = 0;
        HANDLE f = CreateFileW(self, GENERIC_READ, FILE_SHARE_READ, &sa0, OPEN_EXISTING, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE && GetHandleInformation(f, &fl) && (fl & HANDLE_FLAG_INHERIT));
        CloseHandle(f);
        f = CreateFileW(self, GENERIC_READ, FILE_SHARE_READ, &saf, OPEN_EXISTING, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE && GetHandleInformation(f, &fl) && !(fl & HANDLE_FLAG_INHERIT));
        CloseHandle(f);
        HANDLE e = CreateEventW(&sa0, TRUE, FALSE, NULL);
        CHECK(e && GetHandleInformation(e, &fl) && (fl & HANDLE_FLAG_INHERIT));
        CloseHandle(e);
    }

    /* bug: CreateProcessA dropped CREATE_UNICODE_ENVIRONMENT and parsed a UTF-16 block as ANSI:
     * the child got an empty environment */
    {
        char cmd[1024]; snprintf(cmd, sizeof cmd, "\"%ls\" child envcheck", self);
        STARTUPINFOA sia = { sizeof sia };
        static const WCHAR wenv[] = L"TT_SPAWN_TEST=wide\0OTHER=1\0";
        PROCESS_INFORMATION pia;
        DWORD code = 0;
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_UNICODE_ENVIRONMENT, (void *)wenv, NULL, &sia, &pia));
        CHECK(WaitForSingleObject(pia.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pia.hProcess, &code) && code == 7);
        CloseHandle(pia.hProcess); CloseHandle(pia.hThread);
    }

    /* standard handles of a child */
    {
        SECURITY_ATTRIBUTES sai = { sizeof sai, NULL, TRUE };
        WCHAR cmd[1024]; swprintf(cmd, 1024, L"\"%ls\" child stdio", self);
        char got[16]; DWORD n, code = 0;
        PROCESS_INFORMATION pis;
        /* bug: without STARTF_USESTDHANDLES the child always got the host's fds 0-2, not the parent's
         * current (inheritable) std handles: the SetStdHandle redirection pattern lost the output */
        HANDLE r, w, old_out = GetStdHandle(STD_OUTPUT_HANDLE);
        CHECK(CreatePipe(&r, &w, &sai, 0));
        CHECK(SetStdHandle(STD_OUTPUT_HANDLE, w));
        STARTUPINFOW s1 = { sizeof s1 };
        CHECK(CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &s1, &pis));
        SetStdHandle(STD_OUTPUT_HANDLE, old_out);
        CloseHandle(w);
        CHECK(WaitForSingleObject(pis.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pis.hProcess, &code) && code == 3);
        memset(got, 0, sizeof got);
        CHECK(ReadFile(r, got, sizeof got - 1, &n, NULL) && !strcmp(got, "O"));
        CloseHandle(r); CloseHandle(pis.hProcess); CloseHandle(pis.hThread);
        /* bug: the std dup2s ran in order, so hStdError = the parent's stdout (fd 1) read fd 1 after
         * hStdOutput had replaced it: stderr went into the pipe too */
        CHECK(CreatePipe(&r, &w, &sai, 0));
        STARTUPINFOW s2 = { sizeof s2 };
        s2.dwFlags = STARTF_USESTDHANDLES;
        s2.hStdInput = GetStdHandle(STD_INPUT_HANDLE); s2.hStdOutput = w; s2.hStdError = old_out;
        CHECK(CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &s2, &pis));
        CloseHandle(w);
        CHECK(WaitForSingleObject(pis.hProcess, 20000) == WAIT_OBJECT_0);
        memset(got, 0, sizeof got);
        CHECK(ReadFile(r, got, sizeof got - 1, &n, NULL) && !strcmp(got, "O"));
        CloseHandle(r); CloseHandle(pis.hProcess); CloseHandle(pis.hThread);
    }

    /* ExpandEnvironmentStrings */
    {
        char buf[256];
        SetEnvironmentVariableA("TT_EXPAND", "val");
        CHECK(ExpandEnvironmentStringsA("a%TT_EXPAND%b", buf, sizeof buf) == 6 && !strcmp(buf, "avalb"));
        /* bug: an unknown %NAME% kept only its first '%' and the scan restarted inside it, so its
         * closing '%' opened a new variable: Windows copies %NAME% verbatim */
        CHECK(ExpandEnvironmentStringsA("%TT_NOPE%TT_EXPAND%", buf, sizeof buf) == 20 && !strcmp(buf, "%TT_NOPE%TT_EXPAND%"));
        CHECK(ExpandEnvironmentStringsA("%TT_NOPE%%TT_EXPAND%", buf, sizeof buf) == 13 && !strcmp(buf, "%TT_NOPE%val"));
        CHECK(ExpandEnvironmentStringsA("50% off", buf, sizeof buf) == 8 && !strcmp(buf, "50% off"));   /* unfinished name */
        WCHAR wb[64];
        CHECK(ExpandEnvironmentStringsW(L"%TT_NOPE%TT_EXPAND%", wb, 64) == 20 && !wcscmp(wb, L"%TT_NOPE%TT_EXPAND%"));
        SetEnvironmentVariableA("TT_EXPAND", NULL);
    }
    /* bug: a buffer too small got nothing at all and the A function returned the plain size. Windows
     * (Wine's kernel32/tests/environ.c tables): the W function copies what fits (a variable's value
     * whole or not at all, a NUL right after it or where it would start) and returns the size needed;
     * the A function needs one byte more than the result, writes only a NUL and returns size + 1
     * when that is missing. The last error stays. */
    {
        static const struct { const WCHAR *in, *out; int count, ret; } tw[] = {
            { L"Long long value", L"abcdefghijklmnopqrstuv", 0, 16 }, { L"Long long value", L"abcdefghijklmnopqrstuv", 1, 16 },
            { L"Long long value", L"Lbcdefghijklmnopqrstuv", 2, 16 }, { L"Long long value", L"Long long valuopqrstuv", 15, 16 },
            { L"Long long value", L"Long long value", 16, 16 }, { L"Long long value", L"Long long value", 17, 16 },
            { L"%TVAR% long long", L"abcdefghijklmnopqrstuv", 0, 15 }, { L"%TVAR% long long", L"", 1, 15 },
            { L"%TVAR% long long", L"", 4, 15 }, { L"%TVAR% long long", L"WINE", 5, 15 },
            { L"%TVAR% long long", L"WINE fghijklmnopqrstuv", 6, 15 }, { L"%TVAR% long long", L"WINE long long", 15, 15 },
            { L"%TVAR%%TVAR% long", L"WINE", 8, 14 }, { L"%TVAR%%TVAR% long", L"WINEWINE", 9, 14 },
            { L"%TVAR%%TVAR% long", L"WINEWINE jklmnopqrstuv", 10, 14 }, { L"%TVAR% %TVAR% long", L"WINE ", 9, 15 },
            { L"%TVAR% %TVAR% long", L"WINE WINE lonnopqrstuv", 14, 15 }, { L"%TVAR2% long long", L"%bcdefghijklmnopqrstuv", 2, 18 },
            { L"%TVAR2% long long", L"%TVAR2ghijklmnopqrstuv", 7, 18 }, { L"%TVAR2% long long", L"%TVAR2% ijklmnopqrstuv", 9, 18 },
            { L"%TVAR2% long long", L"%TVAR2% long long", 18, 18 }, { L"%TVAR long long", L"%Tcdefghijklmnopqrstuv", 3, 16 },
            { L"%TVAR long long", L"%TVAR long long", 16, 16 },
        };
        static const struct { const char *in, *out; int count, ret; } ta[] = {
            { "Long long value", "", 0, 17 }, { "Long long value", "", 2, 17 }, { "Long long value", "", 16, 17 },
            { "Long long value", "Long long value", 17, 16 }, { "%TVAR% long long", "", 5, 16 }, { "%TVAR% long long", "", 15, 16 },
            { "%TVAR% long long", "WINE long long", 16, 15 }, { "%TVAR%%TVAR% long", "", 14, 15 }, { "%TVAR%%TVAR% long", "WINEWINE long", 15, 14 },
            { "%TVAR2% long long", "", 18, 19 }, { "%TVAR2% long long", "%TVAR2% long long", 19, 18 },
            { "%TVAR long long", "", 16, 17 }, { "%TVAR long long", "%TVAR long long", 17, 16 },
        };
        WCHAR wb[64]; char ab[64];
        SetEnvironmentVariableA("TVAR", "WINE");
        SetEnvironmentVariableA("TVAR2", NULL);
        SetLastError(0xdeadbeef);
        CHECK(ExpandEnvironmentStringsW(L"Long long value", NULL, 0) == 16 && GetLastError() == 0xdeadbeef);
        for (int i = 0; i < (int)(sizeof tw / sizeof tw[0]); i++) {
            wcscpy(wb, L"abcdefghijklmnopqrstuv");
            SetLastError(0xdeadbeef);
            DWORD r = ExpandEnvironmentStringsW(tw[i].in, wb, tw[i].count);
            if (r != (DWORD)tw[i].ret || wcscmp(wb, tw[i].out) || GetLastError() != 0xdeadbeef) { printf("W %d: %lu [%ls] %lu\n", i, r, wb, GetLastError()); fails++; }
        }
        for (int i = 0; i < (int)(sizeof ta / sizeof ta[0]); i++) {
            strcpy(ab, "abcdefghijklmnopqrstuv");
            SetLastError(0xdeadbeef);
            DWORD r = ExpandEnvironmentStringsA(ta[i].in, ab, ta[i].count);
            if (r != (DWORD)ta[i].ret || strcmp(ab, ta[i].out) || GetLastError() != 0xdeadbeef) { printf("A %d: %lu [%s] %lu\n", i, r, ab, GetLastError()); fails++; }
        }
        CHECK(ExpandEnvironmentStringsA(NULL, ab, sizeof ab) == 1 && !ab[0]);   /* NULL source: empty */
        SetEnvironmentVariableA("TVAR", NULL);
    }
    /* bug: a NULL name crashed Get/SetEnvironmentVariable (strlen(NULL)) */
    {
        char buf[64]; WCHAR wb[64];
        SetLastError(0xdeadbeef); CHECK(GetEnvironmentVariableA(NULL, NULL, 0) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
        SetLastError(0xdeadbeef); CHECK(GetEnvironmentVariableA(NULL, buf, sizeof buf) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
        SetLastError(0xdeadbeef); CHECK(GetEnvironmentVariableW(NULL, wb, 64) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
        SetLastError(0xdeadbeef); CHECK(GetEnvironmentVariableA("", buf, sizeof buf) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
        SetLastError(0xdeadbeef); CHECK(!SetEnvironmentVariableA(NULL, "x") && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
        SetLastError(0xdeadbeef); CHECK(!SetEnvironmentVariableW(NULL, L"x") && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
        CHECK(SetEnvironmentVariableA("TT_ENV_OK", "1") && GetEnvironmentVariableA("TT_ENV_OK", buf, sizeof buf) == 1 && !strcmp(buf, "1"));
        CHECK(GetEnvironmentVariableA("TT_ENV_OK", buf, 1) == 2);   /* too small: the size with the terminator */
        CHECK(SetEnvironmentVariableA("TT_ENV_OK", NULL));
    }

    /* errors */
    WCHAR bad[] = L"C:\\no\\such\\program.exe";
    STARTUPINFOW si = { sizeof si };
    CHECK(!CreateProcessW(NULL, bad, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(OpenProcess(SYNCHRONIZE, FALSE, 0x7FFFFFF0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);

    /* GetProcessTimes/GetThreadTimes: creation times are real (bug: 0, i.e. 1601, so 4Classic logged its
     * login screen "13440522713044 ms after process start"), CPU time counts, bad handles fail */
    {
        FILETIME c, e, k, u, now; ULARGE_INTEGER cn, nn, kn, un;
        volatile unsigned spin = 0; DWORD t0 = GetTickCount();
        while (GetTickCount() - t0 < 120) spin++;
        GetSystemTimeAsFileTime(&now);
        CHECK(GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u));
        cn.LowPart = c.dwLowDateTime; cn.HighPart = c.dwHighDateTime; nn.LowPart = now.dwLowDateTime; nn.HighPart = now.dwHighDateTime;
        kn.LowPart = k.dwLowDateTime; kn.HighPart = k.dwHighDateTime; un.LowPart = u.dwLowDateTime; un.HighPart = u.dwHighDateTime;
        CHECK(cn.QuadPart <= nn.QuadPart + 10000000ull && nn.QuadPart - cn.QuadPart < 3600ull * 10000000ull);
        CHECK(!e.dwLowDateTime && !e.dwHighDateTime);
        CHECK(kn.QuadPart + un.QuadPart >= 500000);   /* >= 50 ms of the 120 ms spin */
        ULARGE_INTEGER pc = cn;
        CHECK(GetThreadTimes(GetCurrentThread(), &c, &e, &k, &u));
        cn.LowPart = c.dwLowDateTime; cn.HighPart = c.dwHighDateTime; un.LowPart = u.dwLowDateTime; un.HighPart = u.dwHighDateTime;
        kn.LowPart = k.dwLowDateTime; kn.HighPart = k.dwHighDateTime;
        CHECK(cn.QuadPart + 10000000ull >= pc.QuadPart && cn.QuadPart <= nn.QuadPart + 10000000ull && kn.QuadPart + un.QuadPart >= 500000);
        HANDLE th = CreateThread(NULL, 0, late_worker, NULL, 0, NULL);
        CHECK(GetThreadTimes(th, &c, &e, &k, &u));
        ULARGE_INTEGER tc; tc.LowPart = c.dwLowDateTime; tc.HighPart = c.dwHighDateTime;
        CHECK(tc.QuadPart + 10000000ull >= nn.QuadPart && tc.QuadPart <= nn.QuadPart + 600000000ull);   /* created after "now" */
        WaitForSingleObject(th, INFINITE); CloseHandle(th);
        SetLastError(0xdeadbeef); CHECK(!GetProcessTimes((HANDLE)(UINT_PTR)0x1234, &c, &e, &k, &u) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0xdeadbeef); CHECK(!GetThreadTimes((HANDLE)(UINT_PTR)0x1234, &c, &e, &k, &u) && GetLastError() == ERROR_INVALID_HANDLE);
    }

    if (!fails) printf("PROCESS OK\n");
    return fails;
}
