/* Wave 1023: Go 1.27.5 stdlib test suite parity, wave 2 (Blueprint #6, live Win11 26100):
 *   a thread start routine or fiber procedure that returns with ebx/esi/edi/ebp (x64: rbx/rbp/rsi/rdi/r12-r15)
 *     clobbered ends its thread with its return value (Go's 32-bit tstart_stdcall; i386 jumped into Go's heap),
 *   "//./nul" is the NUL device (CreateFile, GetFileAttributes as "\\.\nul"),
 *   "C:" is drive C:'s current directory, FindFirstFile("C:name") and FindFirstFile("\name") (Go's os.Open of a
 *     volume name, filepath.toNorm),
 *   a child that closes its inherited stdout pipe ends the pipe for the reader (Go's os TestKill*, os/exec WaitDelay),
 *   cmd.exe: a quoted switch (`cmd "/c exit 88"`, Go's SysProcAttr tests) and quoted PATH entries (`"a;b"`, `a";"b`).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static WCHAR g_dir[MAX_PATH];   /* the test's own directory under %TEMP% */

/* ------------------------------------------------------------------ start routines that clobber callee-saved registers */
extern DWORD WINAPI clobber_ret(void *) __asm__("tt1023_clobber_ret");
#ifdef _WIN64
__asm__(".text\n.globl tt1023_clobber_ret\ntt1023_clobber_ret:\n"
        "    movabsq $0x1111111111111111, %rbx\n    movabsq $0x2222222222222222, %rbp\n"
        "    movabsq $0x3333333333333333, %rsi\n    movabsq $0x4444444444444444, %rdi\n"
        "    movabsq $0x5555555555555555, %r12\n    movabsq $0x6666666666666666, %r13\n"
        "    movabsq $0x7777777777777777, %r14\n    movabsq $0x0888888888888888, %r15\n"
        "    movl $77, %eax\n    ret\n");
#else
/* stdcall (pops its argument) and a mis-declared cdecl one (leaves it): Windows' thread start relies on neither */
extern DWORD WINAPI clobber_ret_cdecl(void *) __asm__("tt1023_clobber_ret_cdecl");
__asm__(".text\n.globl tt1023_clobber_ret\ntt1023_clobber_ret:\n"
        "    movl $0x11111111, %ebx\n    movl $0x22222222, %esi\n    movl $0x33333333, %edi\n    movl $0x44444444, %ebp\n"
        "    movl $77, %eax\n    ret $4\n"
        ".globl tt1023_clobber_ret_cdecl\ntt1023_clobber_ret_cdecl:\n"
        "    movl $0x11111111, %ebx\n    movl $0x22222222, %esi\n    movl $0x33333333, %edi\n    movl $0x44444444, %ebp\n"
        "    movl $78, %eax\n    ret\n");
#endif

static void expect_thread_code(LPTHREAD_START_ROUTINE fn, DWORD want, const char *what)
{
    HANDLE t = CreateThread(NULL, 0, fn, (void *)0x1234, 0, NULL);
    CHECK(t != NULL, "%s: CreateThread %lu", what, GetLastError());
    if (!t) return;
    DWORD w = WaitForSingleObject(t, 10000), code = 0xDEAD;
    CHECK(w == WAIT_OBJECT_0, "%s: wait %lu", what, w);
    CHECK(GetExitCodeThread(t, &code) && code == want, "%s: exit code %lu, want %lu", what, code, want);
    CloseHandle(t);
}
static DWORD WINAPI fiber_thread(void *p)
{
    (void)p;
    if (!ConvertThreadToFiber(NULL)) return 1;
    void *f = CreateFiber(0, (LPFIBER_START_ROUTINE)(void *)clobber_ret, NULL);
    if (!f) return 2;
    SwitchToFiber(f);   /* the procedure returns: the thread ends there */
    return 3;
}
static void test_clobbering_start(void)
{
    expect_thread_code(clobber_ret, 77, "stdcall");
#ifndef _WIN64
    expect_thread_code(clobber_ret_cdecl, 78, "cdecl");
#endif
    /* several at once: Go's TestProgWideChdir ended a handful of threads together */
    HANDLE t[6];
    for (int i = 0; i < 6; i++) t[i] = CreateThread(NULL, 0, clobber_ret, NULL, 0, NULL);
    CHECK(WaitForMultipleObjects(6, t, TRUE, 10000) == WAIT_OBJECT_0, "parallel clobbering threads");
    for (int i = 0; i < 6; i++) { DWORD c = 0; GetExitCodeThread(t[i], &c); CHECK(c == 77, "thread %d code %lu", i, c); CloseHandle(t[i]); }
    /* a fiber procedure that returns ends the thread */
    HANDLE ft = CreateThread(NULL, 0, fiber_thread, NULL, 0, NULL);
    CHECK(ft && WaitForSingleObject(ft, 10000) == WAIT_OBJECT_0, "fiber thread did not end");
    DWORD c = 0xDEAD;
    CHECK(GetExitCodeThread(ft, &c) && c != STILL_ACTIVE && c != 1 && c != 2 && c != 3, "fiber thread code %lu", c);
    if (ft) CloseHandle(ft);
}

/* ------------------------------------------------------------------ "//./nul" */
static void test_slash_device(void)
{
    static const WCHAR *names[] = { L"//./nul", L"\\/./NUL", L"/\\.\\nul" };
    for (int i = 0; i < 3; i++) {
        HANDLE h = CreateFileW(names[i], GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "CreateFile(%ls) %lu", names[i], GetLastError());
        if (h == INVALID_HANDLE_VALUE) continue;
        DWORD n = 0; char b[4];
        CHECK(WriteFile(h, "abc", 3, &n, NULL) && n == 3, "write %ls: %lu", names[i], n);
        CHECK(ReadFile(h, b, sizeof b, &n, NULL) && n == 0, "read %ls: %lu", names[i], n);
        CHECK(GetFileType(h) == FILE_TYPE_CHAR, "type %ls %lu", names[i], GetFileType(h));
        CloseHandle(h);
    }
    SetLastError(0xBEEF);
    DWORD a1 = GetFileAttributesW(L"\\\\.\\nul"), e1 = GetLastError();
    SetLastError(0xBEEF);
    DWORD a2 = GetFileAttributesW(L"//./nul"), e2 = GetLastError();
    CHECK(a1 == a2 && (a1 != INVALID_FILE_ATTRIBUTES || e1 == e2), "GetFileAttributes //./nul %#lx/%lu vs %#lx/%lu", a2, e2, a1, e1);
    WIN32_FILE_ATTRIBUTE_DATA d1, d2;
    SetLastError(0xBEEF);
    BOOL r1 = GetFileAttributesExW(L"\\\\.\\nul", GetFileExInfoStandard, &d1); e1 = GetLastError();
    SetLastError(0xBEEF);
    BOOL r2 = GetFileAttributesExW(L"//./nul", GetFileExInfoStandard, &d2); e2 = GetLastError();
    CHECK(r1 == r2 && (r1 || e1 == e2), "GetFileAttributesEx //./nul %d/%lu vs %d/%lu", r2, e2, r1, e1);
    /* no such device: the error a "\\.\" name gets */
    SetLastError(0);
    HANDLE h = CreateFileW(L"//./tt1023nodevice", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND, "//./nodevice: %p %lu", h, GetLastError());
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}

/* ------------------------------------------------------------------ "C:", "C:name", "\name" */
static BOOL same_file(HANDLE a, HANDLE b)
{
    BY_HANDLE_FILE_INFORMATION x, y;
    return GetFileInformationByHandle(a, &x) && GetFileInformationByHandle(b, &y) && x.dwVolumeSerialNumber == y.dwVolumeSerialNumber &&
           x.nFileIndexHigh == y.nFileIndexHigh && x.nFileIndexLow == y.nFileIndexLow;
}
static HANDLE open_dir(const WCHAR *p)
{
    return CreateFileW(p, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
}
static void test_drive_relative(void)
{
    WCHAR old[MAX_PATH], p[MAX_PATH], drv[3] = { g_dir[0], ':', 0 };
    GetCurrentDirectoryW(MAX_PATH, old);
    CHECK(SetCurrentDirectoryW(g_dir), "chdir %lu", GetLastError());
    swprintf(p, MAX_PATH, L"%ls\\zz1023.txt", g_dir);
    HANDLE f = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create %lu", GetLastError());
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);

    HANDLE a = open_dir(drv), b = open_dir(g_dir);
    CHECK(a != INVALID_HANDLE_VALUE && b != INVALID_HANDLE_VALUE, "open %ls %lu", drv, GetLastError());
    if (a != INVALID_HANDLE_VALUE && b != INVALID_HANDLE_VALUE) CHECK(same_file(a, b), "%ls is not the current directory", drv);
    if (a != INVALID_HANDLE_VALUE) CloseHandle(a);
    if (b != INVALID_HANDLE_VALUE) CloseHandle(b);
    DWORD at = GetFileAttributesW(drv);
    CHECK(at != INVALID_FILE_ATTRIBUTES && (at & FILE_ATTRIBUTE_DIRECTORY), "GetFileAttributes(%ls) %#lx", drv, at);

    WIN32_FIND_DATAW fd;
    swprintf(p, MAX_PATH, L"%lszz1023.txt", drv);
    HANDLE h = FindFirstFileW(p, &fd);
    CHECK(h != INVALID_HANDLE_VALUE && !wcscmp(fd.cFileName, L"zz1023.txt"), "FindFirstFile(%ls) %lu", p, GetLastError());
    if (h != INVALID_HANDLE_VALUE) FindClose(h);
    swprintf(p, MAX_PATH, L"%lszz1023*", drv);
    h = FindFirstFileW(p, &fd);
    CHECK(h != INVALID_HANDLE_VALUE && !wcscmp(fd.cFileName, L"zz1023.txt"), "FindFirstFile(%ls) %lu", p, GetLastError());
    if (h != INVALID_HANDLE_VALUE) FindClose(h);
    swprintf(p, MAX_PATH, L"%lstt1023_none", drv);
    SetLastError(0);
    h = FindFirstFileW(p, &fd);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND, "FindFirstFile(%ls) %lu", p, GetLastError());
    if (h != INVALID_HANDLE_VALUE) FindClose(h);

    /* "\users": the first directory of the test's path, in the current drive's root */
    WCHAR first[MAX_PATH];
    const WCHAR *s = g_dir + 3, *e = wcschr(s, L'\\');
    size_t n = e ? (size_t)(e - s) : wcslen(s);
    swprintf(first, MAX_PATH, L"\\%.*ls", (int)n, s);
    h = FindFirstFileW(first, &fd);
    CHECK(h != INVALID_HANDLE_VALUE && !_wcsnicmp(fd.cFileName, s, n) && fd.cFileName[n] == 0 && (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY),
          "FindFirstFile(%ls) %lu", first, GetLastError());
    if (h != INVALID_HANDLE_VALUE) FindClose(h);

    swprintf(p, MAX_PATH, L"%ls\\zz1023.txt", g_dir);
    DeleteFileW(p);
    SetCurrentDirectoryW(old);
}

/* ------------------------------------------------------------------ a child closes its inherited stdout pipe */
static HANDLE g_rd;
static DWORD g_read_err;
static DWORD WINAPI reader(void *p)
{
    (void)p;
    char b[16]; DWORD n = 0;
    while (ReadFile(g_rd, b, sizeof b, &n, NULL) && n) {}
    g_read_err = GetLastError();
    return 0;
}
static void test_child_closes_stdout(void)
{
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" closeout", exe);
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE w;
    if (!CreatePipe(&g_rd, &w, &sa, 0)) { CHECK(0, "CreatePipe %lu", GetLastError()); return; }
    SetHandleInformation(g_rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si = { sizeof si };
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = w;
    PROCESS_INFORMATION pi;
    BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess %lu", GetLastError());
    CloseHandle(w);
    if (ok) {
        HANDLE t = CreateThread(NULL, 0, reader, NULL, 0, NULL);
        /* the child sleeps 20 s after closing stdout: the read ends long before */
        DWORD r = t ? WaitForSingleObject(t, 8000) : WAIT_FAILED;
        CHECK(r == WAIT_OBJECT_0, "the pipe did not end when the child closed its stdout (%lu)", r);
        CHECK(r != WAIT_OBJECT_0 || g_read_err == ERROR_BROKEN_PIPE, "read error %lu", g_read_err);
        CHECK(WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT, "the child ended early");
        TerminateProcess(pi.hProcess, 9);
        WaitForSingleObject(pi.hProcess, 10000);
        if (t) { CancelSynchronousIo(t); WaitForSingleObject(t, 5000); CloseHandle(t); }
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    CloseHandle(g_rd);
}

/* ------------------------------------------------------------------ cmd.exe: quoted switch, quoted PATH entries */
static DWORD run(const WCHAR *line)
{
    WCHAR cmd[2048];
    wcsncpy(cmd, line, 2047); cmd[2047] = 0;
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi;
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, g_dir, &si, &pi)) return 0xFFFFFFFF;
    DWORD code = 0xFFFFFFFE;
    if (WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return code;
}
static void test_cmd(void)
{
    WCHAR sys[MAX_PATH], line[2048], p[MAX_PATH];
    GetSystemDirectoryW(sys, MAX_PATH);
    swprintf(line, 2048, L"\"%ls\\cmd.exe\" \"/c exit 88\"", sys);
    DWORD c = run(line);
    CHECK(c == 88, "cmd \"/c exit 88\": %lu", c);
    swprintf(line, 2048, L"\"%ls\\cmd.exe\" /c exit 89", sys);
    c = run(line);
    CHECK(c == 89, "cmd /c exit 89: %lu", c);

    swprintf(p, MAX_PATH, L"%ls\\a;b", g_dir);
    CHECK(CreateDirectoryW(p, NULL), "mkdir a;b %lu", GetLastError());
    swprintf(p, MAX_PATH, L"%ls\\a;b\\p1023.cmd", g_dir);
    HANDLE f = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n;
    if (f != INVALID_HANDLE_VALUE) { WriteFile(f, "@exit 42\r\n", 10, &n, NULL); CloseHandle(f); }
    static WCHAR old[32768];
    DWORD ol = GetEnvironmentVariableW(L"PATH", old, 32768);
    static const WCHAR *forms[] = { L"\"%ls\\a;b\";%ls", L"%ls\\a\";\"b;%ls", L"\"%ls\\a;b" };   /* (an unclosed quote runs to the end) */
    for (int i = 0; i < 3; i++) {
        static WCHAR np[40000];
        swprintf(np, 40000, forms[i], g_dir, sys);
        SetEnvironmentVariableW(L"PATH", np);
        swprintf(line, 2048, L"\"%ls\\cmd.exe\" /c p1023.cmd", sys);
        c = run(line);
        CHECK(c == 42, "PATH form %d: %lu", i, c);
    }
    SetEnvironmentVariableW(L"PATH", ol && ol < 32768 ? old : NULL);
    /* a ';' outside quotes still separates: "a" and "b" do not exist */
    {
        static WCHAR np[40000];
        swprintf(np, 40000, L"%ls\\a;b;%ls", g_dir, sys);
        SetEnvironmentVariableW(L"PATH", np);
        swprintf(line, 2048, L"\"%ls\\cmd.exe\" /c p1023.cmd", sys);
        c = run(line);
        CHECK(c == 9009, "unquoted a;b: %lu", c);
        SetEnvironmentVariableW(L"PATH", ol && ol < 32768 ? old : NULL);
    }
    DeleteFileW(p);
    swprintf(p, MAX_PATH, L"%ls\\a;b", g_dir);
    RemoveDirectoryW(p);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "closeout")) {
        CloseHandle(GetStdHandle(STD_OUTPUT_HANDLE));
        Sleep(20000);
        return 0;
    }
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(g_dir, MAX_PATH, L"%lstt_wave1023_%lu", tmp, GetCurrentProcessId());
    if (!CreateDirectoryW(g_dir, NULL)) { printf("FAIL: CreateDirectory %lu\n", GetLastError()); return 1; }

    test_clobbering_start();
    test_slash_device();
    test_drive_relative();
    test_child_closes_stdout();
    test_cmd();

    RemoveDirectoryW(g_dir);
    if (g_fail) { printf("WAVE_1023 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1023 OK\n");
    return 0;
}
