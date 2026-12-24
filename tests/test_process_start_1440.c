/*
 * What the start of a process and the host calls below it get wrong. One group per run line (process_start_1440.sh starts it):
 *  child             returns 42;
 *  late DIR          TIME-1: files dated after January 2038: this program itself, a DLL, an ini file, a mapping, a copy (i386: EOVERFLOW);
 *  syspid            PID-1: the program is Linux' process 4; 4 is System's id on Windows;
 *  half              DUP-15: half a surrogate pair in names and environment values, from every function that hands them back;
 *  stack             SGW-3: host functions on a stack in the program's .bss, whose pages are read-only until the first write;
 *  calls             SGW-1 (i386), SGW-2: sigaction(SIGABRT) and the number of processors from every position of a stack
 *                    (/sys and /proc/stat must not be readable).
 */
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <malloc.h>
#include <direct.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "linux_id.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)

static DWORD start(const WCHAR *exe, const WCHAR *args)
{
    WCHAR cmd[2 * MAX_PATH];
    swprintf(cmd, 2 * MAX_PATH, L"\"%ls\" %ls", exe, args);
    STARTUPINFOW si = { .cb = sizeof si }; PROCESS_INFORMATION pi = { 0 };
    DWORD code = 0xDEAD;
    if (!CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0x10000 | GetLastError();
    WaitForSingleObject(pi.hProcess, 10000); GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return code;
}

/* ---- late: DIR holds late.exe and late.dll (this program), late.ini "[a] b=5", all dated 2040 */
static void late(const char *dir)
{
    char p[MAX_PATH], q[MAX_PATH];
    WCHAR w[MAX_PATH];
    snprintf(p, sizeof p, "%s\\late.exe", dir); MultiByteToWideChar(CP_ACP, 0, p, -1, w, MAX_PATH);
    DWORD r = start(w, L"child");
    CHECK(r == 42, "%lx", r);
    snprintf(p, sizeof p, "%s\\late.dll", dir);
    HMODULE m = LoadLibraryA(p);
    CHECK(m, "LoadLibrary: %lu", GetLastError());
    snprintf(p, sizeof p, "%s\\late.ini", dir);
    CHECK(GetPrivateProfileIntA("a", "b", 0, p) == 5, "GetPrivateProfileInt");
    snprintf(q, sizeof q, "%s\\copy.ini", dir);
    CHECK(CopyFileA(p, q, FALSE), "CopyFile: %lu", GetLastError());
    HANDLE f = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFile: %lu", GetLastError());
    DWORD size = GetFileSize(f, NULL);
    CHECK(size == 8, "GetFileSize: %lx", size);
    HANDLE s = CreateFileMappingA(f, NULL, PAGE_READONLY, 0, 0, NULL);
    CHECK(s, "CreateFileMapping: %lu", GetLastError());
    const char *v = s ? MapViewOfFile(s, FILE_MAP_READ, 0, 0, 0) : NULL;
    CHECK(v && !memcmp(v, "[a]\nb=5\n", 8), "MapViewOfFile: %lu", GetLastError());
    CloseHandle(f);
    CHECK(WritePrivateProfileStringA("a", "b", "6", p) && GetPrivateProfileIntA("a", "b", 0, p) == 6, "WritePrivateProfileString: %lu", GetLastError());
    snprintf(q, sizeof q, "%s\\none.ini", dir);
    CHECK(GetFileAttributesA(q) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND, "a missing file: %lu", GetLastError());
}

/* ---- syspid */
static void syspid(void)
{
    CHECK(GetCurrentProcessId() == 20, "the program is process %lu, not Linux' 4", GetCurrentProcessId());
    SetLastError(0);
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 4);
    CHECK(!h && GetLastError() == ERROR_ACCESS_DENIED, "OpenProcess(4): %p %lu", h, GetLastError());
    PROCESSENTRY32W e = { .dwSize = sizeof e };
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    int system = 0, self = 0;
    for (BOOL ok = Process32FirstW(s, &e); ok; ok = Process32NextW(s, &e)) {
        system += e.th32ProcessID == 4 && !wcscmp(e.szExeFile, L"System");
        self += e.th32ProcessID == GetCurrentProcessId();
    }
    CloseHandle(s);
    CHECK(system == 1 && self == 1, "System %d times, the program %d times", system, self);
}

/* ---- half */
#define HALF L"half" L"\xD800" L"x\xDC01"
static void same(const char *what, const WCHAR *got, const WCHAR *want)
{
    if (got && !wcscmp(got, want)) return;
    printf("FAIL: %s:", what); fails++;
    for (; got && *got; got++) printf(*got >= 32 && *got < 127 ? "%c" : "<%04x>", *got);
    printf("\n"); fflush(stdout);
}
static const WCHAR *last(const WCHAR *path) { const WCHAR *s = wcsrchr(path, L'\\'); return s ? s + 1 : path; }
static int half_child(void)
{
    WCHAR b[MAX_PATH] = L""; DWORD n = MAX_PATH;
    GetModuleFileNameW(NULL, b, MAX_PATH); same("GetModuleFileName", last(b), HALF L".exe");
    QueryFullProcessImageNameW(GetCurrentProcess(), 0, b, &n); same("QueryFullProcessImageName", last(b), HALF L".exe");
    b[0] = 0; GetEnvironmentVariableW(HALF, b, MAX_PATH); same("the parent's environment variable", b, HALF);
    same("the command line", wcsstr(GetCommandLineW(), L"half-child"), L"half-child " HALF);
    return fails ? 1 : 42;
}
static void half(void)
{
    WCHAR dir[MAX_PATH], exe[MAX_PATH], me[MAX_PATH], b[MAX_PATH] = L"";
    GetTempPathW(MAX_PATH, dir); wcscat(dir, HALF);
    CHECK(CreateDirectoryW(dir, NULL), "CreateDirectory: %lu", GetLastError());
    HANDLE h = CreateFileW(dir, 0, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(GetFinalPathNameByHandleW(h, b, MAX_PATH, 0), "%lu", GetLastError()); same("GetFinalPathNameByHandle", last(b), HALF);
    struct { DWORD len; WCHAR name[MAX_PATH]; } info = { 0 };
    CHECK(GetFileInformationByHandleEx(h, FileNameInfo, &info, sizeof info), "%lu", GetLastError()); same("FileNameInfo", last(info.name), HALF);
    CloseHandle(h);
    WIN32_FIND_DATAW fd;
    GetTempPathW(MAX_PATH, b); wcscat(b, L"half" L"\xD801" L"*");
    h = FindFirstFileW(b, &fd);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND, "FindFirstFile finds another name");
    CHECK(GetLongPathNameW(dir, b, MAX_PATH), "%lu", GetLastError()); same("GetLongPathName", last(b), HALF);
    CHECK(SetCurrentDirectoryW(dir), "%lu", GetLastError());
    GetCurrentDirectoryW(MAX_PATH, b); same("GetCurrentDirectory", last(b), HALF);
    WCHAR *c = _wgetcwd(NULL, 0); same("_wgetcwd", c ? last(c) : NULL, HALF); free(c);
    SetCurrentDirectoryW(L"C:\\");
    CHECK(SetEnvironmentVariableW(HALF, HALF), "%lu", GetLastError());
    b[0] = 0; GetEnvironmentVariableW(HALF, b, MAX_PATH); same("GetEnvironmentVariable", b, HALF);
    CHECK(!_wputenv(L"HALF_CRT=" HALF), "_wputenv"); same("_wgetenv", _wgetenv(L"HALF_CRT"), HALF);
    GetModuleFileNameW(NULL, me, MAX_PATH);
    swprintf(exe, MAX_PATH, L"%ls\\" HALF L".exe", dir);
    CHECK(CopyFileW(me, exe, FALSE), "CopyFile: %lu", GetLastError());
    DWORD r = start(exe, L"half-child " HALF);
    CHECK(r == 42, "the child: %lx", r);
    HMODULE m = LoadLibraryExW(exe, NULL, 0);
    CHECK(m && GetModuleFileNameW(m, b, MAX_PATH), "%lu", GetLastError()); same("GetModuleFileName of a DLL", last(b), HALF L".exe");
    /* text of a program's or a server's is no name of ours: only U+FFFD */
    int n = MultiByteToWideChar(CP_UTF8, 0, "\xED\xA0\x80", 3, b, MAX_PATH);
    CHECK(n > 1, "CP_UTF8: %d", n);
    while (n > 0) CHECK(b[--n] == 0xFFFD, "CP_UTF8: %x at %d", b[n], n);
}

/* ---- stack, calls */
typedef LONG (WINAPI *stack_call_fn)(DWORD);
static LONGLONG (WINAPI *region_test)(int, DWORD);
static LONG WINAPI host_call(DWORD which) { return (LONG)region_test(52, which); }
LONG on_stack(void *sp, stack_call_fn fn, DWORD arg);   /* fn(arg) with the stack pointer sp */
#ifdef _WIN64
__asm__(".globl on_stack\non_stack:\n    pushq %rbp\n    movq %rsp, %rbp\n    movq %rcx, %rsp\n    movq %r8, %rcx\n    subq $32, %rsp\n    call *%rdx\n"
        "    movq %rbp, %rsp\n    popq %rbp\n    ret\n");
#else
__asm__(".globl _on_stack\n_on_stack:\n    pushl %ebp\n    movl %esp, %ebp\n    movl 12(%ebp), %eax\n    movl 16(%ebp), %ecx\n    movl 8(%ebp), %esp\n"
        "    pushl %ecx\n    call *%eax\n    movl %ebp, %esp\n    popl %ebp\n    ret\n");
#endif
enum { POSITIONS = 64, ROOM = 0x8000 };
static __attribute__((aligned(4096))) BYTE stacks[2][POSITIONS][ROOM];   /* untouched: PAGE_WRITECOPY */
static void stack(void)
{
    static const struct { DWORD which; const char *name; } calls[2] = { { 0, "pthread_create" }, { 13, "isatty" } };
    region_test = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    CHECK(region_test, "run with TITANIA_TEST_HOOKS=1");
    for (int c = 0; region_test && c < 2; c++)
        for (int i = 0; i < POSITIONS; i++) {
            LONG r = on_stack(stacks[c][i] + ROOM - 4096 - i * 64, host_call, calls[c].which);
            CHECK(!r, "%s at %d on a static stack: %ld", calls[c].name, i * 64, r);
        }
}
static stack_call_fn stack_call;
struct place { DWORD which; SIZE_T depth; LONG r; };
static DWORD WINAPI at_depth(void *p)
{
    struct place *at = p;
    volatile char *room = _alloca(at->depth + 16);
    at->r = stack_call(at->which);
    room[0] = 1;
    return 0;
}
static LONG call_at(DWORD which, SIZE_T depth)
{
    struct place at = { which, depth, -99 };
    HANDLE t = CreateThread(NULL, 0x20000, at_depth, &at, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(t && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "a call at %u does not return", (unsigned)depth);
    CloseHandle(t);
    return at.r;
}
static void calls(void)
{
    static const char *const name[] = { "sigaction(SIGABRT)", "signal(SIGABRT)", "get_nprocs", "sysconf(_SC_NPROCESSORS_ONLN)" };
    stack_call = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaStackCallTest");
    CHECK(stack_call, "run with TITANIA_TEST_HOOKS=1");
    for (DWORD f = sizeof(void *) == 8 ? 2 : 0; stack_call && f < 4; f++) {   /* (x64: syscall.cpp has its own sigaction) */
        memset((void *)_alloca(0x10000), 0, 0x10000);
        const LONG right = stack_call(f);
        CHECK(f < 2 ? right == 0 : right > 0, "%s: %ld", name[f], right);
        for (SIZE_T d = 4096; d < 8192; d += 16) {
            LONG r = call_at(f, d);
            CHECK(r == right, "%s at %u: %ld, not %ld", name[f], (unsigned)d, r, right);
        }
    }
}

int main(int argc, char **argv)
{
    const char *g = argc > 1 ? argv[1] : "";
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    if (!strcmp(g, "child")) return 42;
    if (!strcmp(g, "sleep")) {   /* (its id into a file, then until a signal) */
        FILE *f = fopen(argv[2], "w");
        if (!f) return 1;
        fprintf(f, "%lu", linux_id(GetCurrentProcessId())); fclose(f);
        Sleep(20000);
        return 0;
    }
    if (!strcmp(g, "half-child")) return half_child();
    if (!strcmp(g, "late")) late(argv[2]);
    else if (!strcmp(g, "syspid")) syspid();
    else if (!strcmp(g, "half")) half();
    else if (!strcmp(g, "stack")) stack();
    else if (!strcmp(g, "calls")) calls();
    else { printf("no such group: %s\n", g); return 2; }
    if (fails) printf("%d failures\n", fails);
    else printf("PROCESS START 1440 OK\n");
    return fails != 0;
}
