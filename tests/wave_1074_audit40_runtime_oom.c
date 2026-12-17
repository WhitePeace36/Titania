/* Wave 1074 (Deep Audit #40): the runtime-internal paths whose allocations are now checked, on their normal and edge
 * paths (an allocation failure itself cannot be forced from a program; these runs pin the behaviour the checks keep):
 *   - GetProcAddress's per-module cache and the builtin lookup memo: a name or a missing name twice gives the same
 *     answer, many distinct names fill the cache without changing any answer, a missing one ERROR_PROC_NOT_FOUND
 *   - image mapping: a copy of this program loaded as a library maps (twice, freed in between), a text file and a
 *     truncated file fail with ERROR_BAD_EXE_FORMAT, a missing one with ERROR_MOD_NOT_FOUND
 *   - path resolution: a file found through wrongly cased components, a missing leaf ERROR_FILE_NOT_FOUND, a missing
 *     directory ERROR_PATH_NOT_FOUND, a \\?\ path longer than the host's PATH_MAX fails with an error
 *   - WOW64 redirection (32-bit only), now rewritten in place: system32 is SysWOW64 unless redirection is off,
 *     Sysnative is the real system32 either way; a 64-bit process has no Sysnative
 *   - kernel objects: events, mutexes, semaphores, waitable timers and threads made and closed many times (the
 *     object free list), the name clash and invalid-argument errors
 * Prints WAVE_1074 OK. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int failures;
#define CHECK(cond, fmt, ...) do { if (!(cond)) { printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); failures++; } } while (0)

static void test_getprocaddress(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(k32 != NULL, "kernel32 not loaded");
    if (!k32) return;
    static const char *const names[] = {
        "GetTickCount", "GetLastError", "SetLastError", "CreateEventA", "CloseHandle", "Sleep", "GetCurrentProcessId",
        "GetCurrentThreadId", "VirtualAlloc", "VirtualFree", "HeapAlloc", "HeapFree", "GetProcessHeap", "LoadLibraryA",
        "FreeLibrary", "GetModuleHandleW", "CreateFileW", "ReadFile", "WriteFile", "GetFileAttributesW", "lstrlenA",
        "MultiByteToWideChar", "WideCharToMultiByte", "QueryPerformanceCounter", "GetSystemInfo", "TlsAlloc",
        "InitializeCriticalSection", "EnterCriticalSection", "LeaveCriticalSection", "WaitForSingleObject",
    };
    FARPROC first[sizeof names / sizeof *names];
    for (int round = 0; round < 3; round++)
        for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
            FARPROC p = GetProcAddress(k32, names[i]);
            CHECK(p != NULL, "GetProcAddress(kernel32, %s) round %d: NULL, error %lu", names[i], round, GetLastError());
            if (!round) first[i] = p;
            else CHECK(p == first[i], "GetProcAddress(kernel32, %s) changed: %p then %p", names[i], (void *)first[i], (void *)p);
        }
    char miss[48];
    for (int i = 0; i < 64; i++) {   /* misses are cached too: each answer stays NULL with the error */
        snprintf(miss, sizeof miss, "Audit40NoSuchExport%d", i % 16);
        SetLastError(0xdeadbeef);
        FARPROC p = GetProcAddress(k32, miss);
        CHECK(!p && GetLastError() == ERROR_PROC_NOT_FOUND, "GetProcAddress(kernel32, %s): %p, error %lu", miss, (void *)p, GetLastError());
    }
    SetLastError(0xdeadbeef);
    CHECK(!GetProcAddress(k32, "") && GetLastError() == ERROR_PROC_NOT_FOUND, "GetProcAddress(kernel32, \"\"): error %lu", GetLastError());
}

static void temp_file(char *out, const char *name)
{
    char dir[MAX_PATH];
    GetTempPathA(MAX_PATH, dir);
    snprintf(out, MAX_PATH, "%s%s", dir, name);
}
static BOOL write_file(const char *path, const void *data, DWORD n)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD w = 0;
    BOOL ok = WriteFile(h, data, n, &w, NULL) && w == n;
    CloseHandle(h);
    return ok;
}

static void test_image_mapping(void)
{
    char self[MAX_PATH], copy[MAX_PATH], text[MAX_PATH], tiny[MAX_PATH], missing[MAX_PATH];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    temp_file(copy, "a40_copy.exe");
    temp_file(text, "a40_text.dll");
    temp_file(tiny, "a40_tiny.dll");
    temp_file(missing, "a40_missing.dll");
    CHECK(CopyFileA(self, copy, FALSE), "CopyFile(self): %lu", GetLastError());
    for (int i = 0; i < 2; i++) {   /* mapped, freed, mapped again: no state left over */
        SetLastError(0xdeadbeef);
        HMODULE m = LoadLibraryA(copy);
        CHECK(m != NULL && m != GetModuleHandleA(NULL), "LoadLibrary(copy of self) round %d: %p, error %lu", i, (void *)m, GetLastError());
        if (m) {
            CHECK(((IMAGE_DOS_HEADER *)m)->e_magic == IMAGE_DOS_SIGNATURE, "the copy's DOS header is not mapped");
            CHECK(FreeLibrary(m), "FreeLibrary(copy) round %d: %lu", i, GetLastError());
        }
    }
    static const char words[] = "not a portable executable, just some words that fill more than the minimum size. "
                                "not a portable executable, just some words that fill more than the minimum size. "
                                "not a portable executable, just some words that fill more than the minimum size. "
                                "not a portable executable, just some words that fill more than the minimum size. "
                                "not a portable executable, just some words that fill more than the minimum size. "
                                "not a portable executable, just some words that fill more than the minimum size. "
                                "not a portable executable, just some words that fill more than the minimum size. ";
    CHECK(write_file(text, words, sizeof words - 1), "writing %s: %lu", text, GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!LoadLibraryA(text) && GetLastError() == ERROR_BAD_EXE_FORMAT, "LoadLibrary(text file): error %lu", GetLastError());
    CHECK(write_file(tiny, "MZ", 2), "writing %s: %lu", tiny, GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!LoadLibraryA(tiny) && GetLastError() == ERROR_BAD_EXE_FORMAT, "LoadLibrary(2-byte MZ file): error %lu", GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!LoadLibraryA(missing) && GetLastError() == ERROR_MOD_NOT_FOUND, "LoadLibrary(missing): error %lu", GetLastError());
    DeleteFileA(copy); DeleteFileA(text); DeleteFileA(tiny);
}

static void test_path_resolution(void)
{
    char dir[MAX_PATH], file[2 * MAX_PATH], p[2 * MAX_PATH];
    temp_file(dir, "A40Dir");
    CreateDirectoryA(dir, NULL);
    snprintf(file, sizeof file, "%s\\MixedCase.txt", dir);
    CHECK(write_file(file, "x", 1), "writing %s: %lu", file, GetLastError());
    char lower[MAX_PATH];
    snprintf(lower, sizeof lower, "%s", dir);
    CharLowerA(strrchr(lower, '\\') + 1);   /* "a40dir": the directory's own component in the wrong case */
    snprintf(p, sizeof p, "%s\\MIXEDCASE.TXT", lower);
    DWORD a = GetFileAttributesA(p);
    CHECK(a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY), "%s: attributes %#lx, error %lu", p, a, GetLastError());
    HANDLE h = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFile(%s): %lu", p, GetLastError());
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    snprintf(p, sizeof p, "%s\\NoSuchLeaf.txt", lower);
    SetLastError(0xdeadbeef);
    CHECK(GetFileAttributesA(p) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND, "missing leaf: error %lu", GetLastError());
    snprintf(p, sizeof p, "%s\\NoSuchDir\\x.txt", lower);
    SetLastError(0xdeadbeef);
    CHECK(GetFileAttributesA(p) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_PATH_NOT_FOUND, "missing directory: error %lu", GetLastError());
    /* longer than the host's PATH_MAX (4096): every buffer on the way is a heap one */
    static WCHAR lp[6000];
    wcscpy(lp, L"\\\\?\\C:\\Audit40Long");
    int n = (int)wcslen(lp);
    for (int i = 0; i < 25; i++) {
        lp[n++] = L'\\';
        for (int k = 0; k < 200; k++) lp[n++] = (WCHAR)(L'a' + i % 26);
    }
    lp[n] = 0;
    SetLastError(0xdeadbeef);
    a = GetFileAttributesW(lp);
    DWORD e = GetLastError();
    CHECK(a == INVALID_FILE_ATTRIBUTES && (e == ERROR_PATH_NOT_FOUND || e == ERROR_FILE_NOT_FOUND || e == ERROR_FILENAME_EXCED_RANGE),
          "%d-character path: attributes %#lx, error %lu", n, a, e);
    DeleteFileA(file);
    RemoveDirectoryA(dir);
}

static BOOL exists(const char *p) { return GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES; }
static void test_wow64_redirection(void)
{
    if (sizeof(void *) == 8) {   /* a 64-bit process: no Sysnative, system32 is system32 */
        SetLastError(0xdeadbeef);
        CHECK(!exists("C:\\windows\\Sysnative") && GetLastError() == ERROR_FILE_NOT_FOUND, "64-bit: Sysnative is there (error %lu)", GetLastError());
        return;
    }
    if (!exists("C:\\windows\\SysWOW64") || !exists("C:\\windows\\Sysnative")) { printf("skip: no SysWOW64/Sysnative in this prefix\n"); return; }
    CHECK(GetFileAttributesA("C:\\windows\\SYSNATIVE") & FILE_ATTRIBUTE_DIRECTORY, "Sysnative is no directory");
    const char *wow = "C:\\windows\\SysWOW64\\a40_wow.txt", *nat = "C:\\windows\\Sysnative\\a40_native.txt";
    CHECK(write_file(wow, "w", 1), "writing %s: %lu", wow, GetLastError());
    CHECK(write_file(nat, "n", 1), "writing %s: %lu", nat, GetLastError());
    /* redirection on: system32 is SysWOW64 */
    CHECK(exists("C:\\windows\\system32\\a40_wow.txt"), "system32 not redirected to SysWOW64");
    CHECK(exists("c:\\WINDOWS\\SYSTEM32\\a40_wow.txt"), "upper-case system32 not redirected");
    CHECK(!exists("C:\\windows\\system32\\a40_native.txt"), "system32 reached the real system32 under redirection");
    CHECK(exists("C:\\windows\\Sysnative\\a40_native.txt") && !exists("C:\\windows\\Sysnative\\a40_wow.txt"), "Sysnative is not the real system32");
    void *old = NULL;
    CHECK(Wow64DisableWow64FsRedirection(&old), "Wow64DisableWow64FsRedirection: %lu", GetLastError());
    /* off: system32 is the real one, Sysnative still is */
    CHECK(exists("C:\\windows\\system32\\a40_native.txt") && !exists("C:\\windows\\system32\\a40_wow.txt"), "redirection off: system32 still redirected");
    CHECK(exists("C:\\windows\\Sysnative\\a40_native.txt"), "redirection off: Sysnative gone");
    CHECK(Wow64RevertWow64FsRedirection(old), "Wow64RevertWow64FsRedirection: %lu", GetLastError());
    CHECK(exists("C:\\windows\\system32\\a40_wow.txt"), "redirection not back on");
    CHECK(DeleteFileA(wow) && DeleteFileA(nat), "cleanup: %lu", GetLastError());
}

static DWORD WINAPI nop_thread(void *p) { (void)p; return 7; }
static void test_kernel_objects(void)
{
    for (int i = 0; i < 2000; i++) {   /* freed objects are reused: each one comes back clean */
        HANDLE e = CreateEventA(NULL, TRUE, (i & 1) != 0, NULL);
        HANDLE m = CreateMutexA(NULL, TRUE, NULL);
        HANDLE s = CreateSemaphoreA(NULL, 1, 2, NULL);
        HANDLE t = CreateWaitableTimerA(NULL, TRUE, NULL);
        if (!e || !m || !s || !t) { CHECK(0, "round %d: %p %p %p %p, error %lu", i, e, m, s, t, GetLastError()); break; }
        if (!(i % 500)) {
            CHECK(WaitForSingleObject(e, 0) == ((i & 1) ? WAIT_OBJECT_0 : WAIT_TIMEOUT), "a reused event kept old state");
            CHECK(ReleaseMutex(m), "ReleaseMutex of an owned new mutex: %lu", GetLastError());
            LONG prev = -1;
            CHECK(ReleaseSemaphore(s, 1, &prev) && prev == 1, "ReleaseSemaphore: prev %ld", prev);
            CHECK(WaitForSingleObject(t, 0) == WAIT_TIMEOUT, "a new timer is signaled");
        }
        CloseHandle(e); CloseHandle(m); CloseHandle(s); CloseHandle(t);
    }
    char name[64];
    snprintf(name, sizeof name, "Audit40Event%lu", GetCurrentProcessId());
    HANDLE e1 = CreateEventA(NULL, FALSE, FALSE, name);
    CHECK(e1 && GetLastError() == 0, "named CreateEvent: %p, error %lu", e1, GetLastError());
    HANDLE e2 = CreateEventA(NULL, FALSE, FALSE, name);
    CHECK(e2 && GetLastError() == ERROR_ALREADY_EXISTS, "second named CreateEvent: %p, error %lu", e2, GetLastError());
    SetLastError(0xdeadbeef);
    HANDLE mx = CreateMutexA(NULL, FALSE, name);
    CHECK(!mx && GetLastError() == ERROR_INVALID_HANDLE, "CreateMutex over an event's name: %p, error %lu", mx, GetLastError());
    SetLastError(0xdeadbeef);
    HANDLE tm = CreateWaitableTimerA(NULL, FALSE, name);
    CHECK(!tm && GetLastError() == ERROR_INVALID_HANDLE, "CreateWaitableTimer over an event's name: %p, error %lu", tm, GetLastError());
    if (e1) CloseHandle(e1);
    if (e2) CloseHandle(e2);
    SetLastError(0xdeadbeef);
    HANDLE s = CreateSemaphoreA(NULL, 2, 1, NULL);
    CHECK(!s && GetLastError() == ERROR_INVALID_PARAMETER, "CreateSemaphore(2 of max 1): %p, error %lu", s, GetLastError());
    SetLastError(0xdeadbeef);
    s = CreateSemaphoreA(NULL, 0, 0, NULL);
    CHECK(!s && GetLastError() == ERROR_INVALID_PARAMETER, "CreateSemaphore(max 0): %p, error %lu", s, GetLastError());
    HANDLE t = CreateWaitableTimerA(NULL, TRUE, NULL);
    LARGE_INTEGER due; due.QuadPart = -10000;   /* 1 ms */
    CHECK(t && SetWaitableTimer(t, &due, 0, NULL, NULL, FALSE), "SetWaitableTimer: %lu", GetLastError());
    CHECK(t && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "a 1 ms timer did not fire");
    if (t) CloseHandle(t);
    for (int i = 0; i < 64; i++) {   /* thread objects come from the same free list */
        HANDLE th = CreateThread(NULL, 0, nop_thread, NULL, 0, NULL);
        CHECK(th != NULL, "CreateThread %d: %lu", i, GetLastError());
        if (!th) break;
        DWORD code = 0;
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == 7, "thread %d: exit code %lu", i, code);
        CloseHandle(th);
    }
}

static void test_process_start_state(void)
{
    const WCHAR *w = GetCommandLineW();
    const char *a = GetCommandLineA();
    CHECK(w && *w && a && *a, "empty command line");
    char self[MAX_PATH] = "";
    GetModuleFileNameA(NULL, self, MAX_PATH);
    const char *base = strrchr(self, '\\') ? strrchr(self, '\\') + 1 : self;
    CHECK(a && *base && strstr(a, base), "the command line does not name the program %s: %s", base, a ? a : "(null)");
    char v[32];
    CHECK(GetEnvironmentVariableA("PROCESSOR_ARCHITECTURE", v, sizeof v) && !strcmp(v, sizeof(void *) == 8 ? "AMD64" : "x86"),
          "PROCESSOR_ARCHITECTURE %s", v);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_process_start_state();
    test_getprocaddress();
    test_image_mapping();
    test_path_resolution();
    test_wow64_redirection();
    test_kernel_objects();
    if (failures) { printf("WAVE_1074 FAILED (%d)\n", failures); return 1; }
    printf("WAVE_1074 OK\n");
    return 0;
}
