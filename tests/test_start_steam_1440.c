/* test_start_steam_1440: work repeated or waited for by asking again.
 *   scan        the loader's import scan resolves a DLL's manifest once, not per import, and again when a file changed
 *   boot, game  (below titania --builtin steam) Steam's launcher sleeps while a game runs that outlives its first program
 *   rm          RmShutdown sleeps until the program ends
 * Counted are the read system calls (/proc/PID/io) and how often the launcher's thread went to sleep (/proc/PID/task/TID/status). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

#ifdef SCAN_DLL   /* imports a function of each of 24 DLLs that do not exist */
#define EACH(X) X(10) X(11) X(12) X(13) X(14) X(15) X(16) X(17) X(18) X(19) X(20) X(21) X(22) X(23) X(24) X(25) X(26) X(27) X(28) X(29) X(30) X(31) X(32) X(33)
#define DECL(n) __declspec(dllimport) int ssnone##n(void);
#define CALL(n) + ssnone##n()
EACH(DECL)
__declspec(dllexport) int ss_all(void) { return 0 EACH(CALL); }
#else

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static long number_in(const char *file, const char *key)   /* -1: not there */
{
    char line[256];
    long v = -1;
    FILE *f = fopen(file, "r");
    if (!f) return -1;
    while (fgets(line, sizeof line, f)) if (!strncmp(line, key, strlen(key))) { v = atol(line + strlen(key)); break; }
    fclose(f);
    return v;
}
static long reads(void)
{
    char p[64];
    snprintf(p, sizeof p, "Z:\\proc\\%lu\\io", linux_id(GetCurrentProcessId()));
    return number_in(p, "syscr:");
}
static long sleeps_of_thread(DWORD pid, DWORD tid)
{
    char p[96];
    snprintf(p, sizeof p, "Z:\\proc\\%lu\\task\\%lu\\status", linux_id(pid), tid);
    return number_in(p, "voluntary_ctxt_switches:");
}
static int clock_thread(DWORD pid, DWORD tid)   /* it sets the clock of the shared page, up to every ms */
{
    char p[96], line[64] = "";
    snprintf(p, sizeof p, "Z:\\proc\\%lu\\task\\%lu\\status", linux_id(pid), tid);
    FILE *f = fopen(p, "r");
    if (f) { if (!fgets(line, sizeof line, f)) line[0] = 0; fclose(f); }
    return !strncmp(line, "Name:\ttt-kuser", 14);
}
static void write_file(const char *path, const char *text)
{
    FILE *f = fopen(path, "wb");
    if (f) { fputs(text, f); fclose(f); }
    else CHECK(0, "%s: error %lu", path, GetLastError());
}

/* ---- the import scan ---- */
#ifdef _WIN64
#define ARCH "amd64"
#else
#define ARCH "x86"
#endif
#define KEY "C:\\windows\\winsxs\\Manifests\\" ARCH "_titania.test.scan_0123456789abcdef_1.0.0.0_none_deadbeefdeadbeef.manifest"
static const char manifest[] = "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><assemblyIdentity type=\"win32\" name=\"Titania.Test.Scan\" "
    "version=\"1.0.0.0\" processorArchitecture=\"" ARCH "\" publicKeyToken=\"0123456789abcdef\"/><file name=\"ssother.dll\"/></assembly>\n";
static long load_reads(void)
{
    long a = reads();
    HMODULE m = LoadLibraryA("ss_fix\\ss_scan.dll");
    DWORD err = GetLastError();
    long b = reads();
    CHECK(!m && err == ERROR_MOD_NOT_FOUND, "loaded %p, error %lu", (void *)m, err);
    CHECK(a > 0 && b > 0, "no counts: %ld %ld", a, b);
    return b - a;
}
static void scan(void)
{
    char dir[] = "C:\\windows\\winsxs\\" ARCH "_titania.test.scan_0123456789abcdef_1.0.0.0_none_deadbeefdeadbeef";
    CreateDirectoryA(dir, NULL);
    write_file(KEY, manifest);
    Sleep(100);   /* a file written just now may change again without a new time */
    load_reads();   /* what only the first load does */
    long same = load_reads(), again = load_reads();
    printf("reads of a load with 24 imports: %ld, %ld\n", same, again);
    CHECK(same < 100, "%ld reads: the manifest is read again for every import", same);   /* 76, and 4 each time: 172 */
    write_file(KEY, manifest);
    Sleep(100);
    long changed = load_reads();
    printf("after the assembly's manifest was written again: %ld\n", changed);
    CHECK(changed > again, "%ld reads, %ld before: the scan did not read the new manifest", changed, again);
    DeleteFileA(KEY);
    RemoveDirectoryA(dir);
}

/* ---- Steam's launcher ---- */
static DWORD parent_of(DWORD pid)
{
    char p[64];
    snprintf(p, sizeof p, "Z:\\proc\\%lu\\status", linux_id(pid));
    return windows_id(number_in(p, "PPid:"));
}
static int start(const char *args, PROCESS_INFORMATION *pi)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    STARTUPINFOA si = { sizeof si };
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);
    return CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, pi);
}
static void game(DWORD boot)
{
    DWORD launcher = 0;
    for (int i = 0; i < 300 && ((launcher = parent_of(GetCurrentProcessId())) == boot || !launcher); i++) Sleep(10);
    CHECK(launcher && launcher != boot, "the first program did not end");
    Sleep(250);
    DWORD tid[64];
    long before[64], sum = 0;
    int n = 0;
    char dir[64];
    WIN32_FIND_DATAA fd;
    snprintf(dir, sizeof dir, "Z:\\proc\\%lu\\task\\*", linux_id(launcher));
    HANDLE h = FindFirstFileA(dir, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do if (n < 64 && (tid[n] = (DWORD)atoi(fd.cFileName))) { before[n] = sleeps_of_thread(launcher, tid[n]); n++; } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    CHECK(n > 0, "no threads of %lu", launcher);
    Sleep(700);
    for (int i = 0; i < n; i++) {
        long d = sleeps_of_thread(launcher, tid[i]) - before[i];
        if (d) printf("launcher thread %lu: %ld sleeps in 700 ms\n", tid[i], d);
        if (d > 0 && !clock_thread(launcher, tid[i])) sum += d;
    }
    CHECK(sum <= 2, "%ld sleeps: it asks again and again", sum);
}

/* ---- RmShutdown ---- */
static LRESULT CALLBACK deaf(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_CLOSE) { HANDLE e = OpenEventA(EVENT_MODIFY_STATE, FALSE, "ss1440asked"); SetEvent(e); CloseHandle(e); }
    return m == WM_CLOSE || m == WM_QUERYENDSESSION || m == WM_ENDSESSION ? 0 : DefWindowProcA(h, m, w, l);
}
static void hold(void)   /* a program that does not close: RmShutdown waits its whole time, then ends it */
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = deaf; wc.lpszClassName = "ss1440deaf";
    RegisterClassA(&wc);
    HWND w = CreateWindowA("ss1440deaf", "", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    HANDLE ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, "ss1440ready");
    if (w && ready) SetEvent(ready);
    MSG m;
    while (GetMessageA(&m, NULL, 0, 0) > 0) DispatchMessageA(&m);
}
static DWORD waits_tid;
static long waits = -1;
static DWORD WINAPI watch(void *asked)   /* the program was asked to close: for 150 ms the main thread waits for its end */
{
    if (WaitForSingleObject(asked, 10000)) return 1;
    Sleep(15);
    long a = sleeps_of_thread(GetCurrentProcessId(), waits_tid);
    Sleep(90);
    waits = sleeps_of_thread(GetCurrentProcessId(), waits_tid) - a;
    return 0;
}
static void rm(void)
{
    struct unique { DWORD pid; FILETIME start; } up;
    HMODULE dll = LoadLibraryA("rstrtmgr.dll");
    DWORD (WINAPI *begin)(DWORD *, DWORD, WCHAR *) = (void *)GetProcAddress(dll, "RmStartSession");
    DWORD (WINAPI *reg)(DWORD, UINT, const WCHAR **, UINT, struct unique *, UINT, const WCHAR **) = (void *)GetProcAddress(dll, "RmRegisterResources");
    DWORD (WINAPI *shut)(DWORD, ULONG, void *) = (void *)GetProcAddress(dll, "RmShutdown");
    DWORD (WINAPI *end)(DWORD) = (void *)GetProcAddress(dll, "RmEndSession");
    HANDLE ready = CreateEventA(NULL, TRUE, FALSE, "ss1440ready");
    HANDLE asked = CreateEventA(NULL, TRUE, FALSE, "ss1440asked"), t1;
    PROCESS_INFORMATION pi = { 0 };
    WCHAR key[64];
    DWORD s = 0;
    FILETIME t;
    CHECK(start("hold", &pi), "error %lu", GetLastError());
    CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "the program has no window");
    up.pid = pi.dwProcessId;
    GetProcessTimes(pi.hProcess, &up.start, &t, &t, &t);
    CHECK(!begin(&s, 0, key) && !reg(s, 0, NULL, 1, &up, 0, NULL), "no session");
    waits_tid = GetCurrentThreadId();
    t1 = CreateThread(NULL, 0, watch, asked, 0, NULL);
    DWORD t0 = GetTickCount(), r = shut(s, 0, NULL), ms = GetTickCount() - t0;
    WaitForSingleObject(t1, 12000);
    printf("RmShutdown: %lu, %lu ms, %ld sleeps in 90 ms of it\n", r, ms, waits);
    CHECK(r == 0 && ms >= 140, "it did not wait for the program to close");
    CHECK(WaitForSingleObject(pi.hProcess, 2000) == WAIT_OBJECT_0, "the program still runs");
    CHECK(waits >= 0 && waits <= 3, "%ld sleeps: it asks again and again", waits);
    end(s);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(ready); CloseHandle(asked); CloseHandle(t1);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    if (!strcmp(mode, "hold")) { hold(); return 0; }
    if (!strcmp(mode, "boot")) {
        char args[32];
        PROCESS_INFORMATION pi;
        snprintf(args, sizeof args, "game %lu", GetCurrentProcessId());
        return start(args, &pi) ? 7 : 1;
    }
    if (!strcmp(mode, "game") && argc > 2) {
        freopen("C:\\ss1440.txt", "w", stdout);
        game((DWORD)atol(argv[2]));
    }
    else if (!strcmp(mode, "scan")) scan();
    else if (!strcmp(mode, "rm")) rm();
    else return 2;
    printf(fails ? "%s: %d failed\n" : "%s: OK\n", mode, fails);
    return fails != 0;
}
#endif
