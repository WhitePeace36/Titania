/* W11-23: a file that a section or a view of ANOTHER process holds is not made shorter: ERROR_USER_MAPPED_FILE (recorded: RUN4-ANSWERS Q46), whatever
 * process ends first (src/share.cpp, bytes 10 and 11 of a file in the lock files).
 * argv: cut [EXE]  a section, a view, both, a named, an inherited and a duplicated section in another process (EXE: of the other architecture); the
 *                  file is written, extended, locked and deleted as before, and made shorter once they are gone or their process was killed
 *       during     what others do in the middle of a call (tests/view_cut_hooks.c): a program start while a file is made shorter, a parent that is
 *                  killed while its child is before the exec, an inherited section whose process has not run yet
 *       between    a reader makes its section, or another process cuts the file too, while the file is being cut
 *       child ... the other process */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { DWORD gle_ = GetLastError(); if (!(cond)) { if (g_fail++ < 30) \
    fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)gle_); } } while (0)
static WCHAR g_dir[MAX_PATH], g_self[MAX_PATH];
static HANDLE g_up, g_go;
static const WCHAR *in_dir(WCHAR *p, const WCHAR *n) { swprintf(p, MAX_PATH, L"%ls\\%ls", g_dir, n); return p; }
static HANDLE opened(const WCHAR *p) { return CreateFileW(p, GENERIC_READ | GENERIC_WRITE | DELETE, 7, NULL, OPEN_EXISTING, 0, NULL); }
static BOOL put(const WCHAR *p)
{
    static char b[16384];
    DWORD w = 0;
    HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    BOOL ok = h != INVALID_HANDLE_VALUE && WriteFile(h, b, sizeof b, &w, NULL);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return ok;
}
static int there(const WCHAR *p) { return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES; }
static HANDLE start(const WCHAR *args, BOOL inherit)
{
    WCHAR cmd[3 * MAX_PATH];
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    swprintf(cmd, 3 * MAX_PATH, L"\"%ls\" child %lu %ls", g_self, GetCurrentProcessId(), args);
    CHECK(CreateProcessW(g_self, cmd, NULL, NULL, inherit, 0, NULL, NULL, &si, &pi), "%ls", args);
    CloseHandle(pi.hThread);
    return pi.hProcess;
}
static BOOL came(HANDLE process)
{
    HANDLE h[2] = { g_up, process };
    return WaitForMultipleObjects(2, h, FALSE, 20000) == WAIT_OBJECT_0;
}
static DWORD ended(HANDLE p)
{
    DWORD code = 0xDEAD;
    CHECK(WaitForSingleObject(p, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(p, &code), "a child does not end");
    ResetEvent(g_go);   /* one that was ended from outside may not have taken it: the next child would go on at once */
    CloseHandle(p);
    return code;
}
static void events(DWORD pid)
{
    WCHAR n[64];
    swprintf(n, 64, L"Local\\tt_view_cut_up_%lu", pid); g_up = CreateEventW(NULL, FALSE, FALSE, n);
    swprintf(n, 64, L"Local\\tt_view_cut_go_%lu", pid); g_go = CreateEventW(NULL, FALSE, FALSE, n);
}

static DWORD cut_by(HANDLE f, const WCHAR *p, int how, LONGLONG n)
{
    LARGE_INTEGER to = { { 0 } };
    BOOL ok;
    to.QuadPart = n;
    SetLastError(0);
    if (how == 0) ok = SetFilePointerEx(f, to, NULL, FILE_BEGIN) && SetEndOfFile(f);
    else if (how < 3) ok = SetFileInformationByHandle(f, how == 1 ? FileEndOfFileInfo : FileAllocationInfo, &to, sizeof to);
    else {
        HANDLE h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 7, NULL, how == 3 ? CREATE_ALWAYS : TRUNCATE_EXISTING, 0, NULL);
        ok = h != INVALID_HANDLE_VALUE;
        if (ok) CloseHandle(h);
    }
    return ok ? 0 : GetLastError();
}
static LONGLONG size_of(HANDLE f) { LARGE_INTEGER s; return GetFileSizeEx(f, &s) ? s.QuadPart : -1; }
enum { SECTION, VIEW, BOTH, NAMED, INHERITED, DUPLICATED, KINDS };   /* what the child has */
static void cut(void)
{
    static const char *const by[5] = { "SetEndOfFile", "FileEndOfFileInfo", "FileAllocationInfo", "CREATE_ALWAYS", "TRUNCATE_EXISTING" };
    WCHAR p[MAX_PATH], args[2 * MAX_PATH], n[64];
    LONGLONG (WINAPI *hook)(int, DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    CHECK(hook && hook(0, 0) == 0, "TITANIA_TEST_HOOKS=1");   /* (0, 0): how many no-suspend regions this thread is in */
    swprintf(n, 64, L"Local\\tt_view_cut_named_%lu", GetCurrentProcessId());
    for (int has = 0; has < KINDS; has++) {
        swprintf(args, MAX_PATH, L"m%d", has);
        CHECK(put(in_dir(p, args)), "%ls", p);
        HANDLE f = opened(p), m = NULL;
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, has != DUPLICATED };
        if (has >= NAMED) { m = CreateFileMappingW(f, &sa, PAGE_READONLY, 0, 0, has == NAMED ? n : NULL); CHECK(m, "a section"); }
        swprintf(args, 2 * MAX_PATH, L"map %d %lu \"%ls\"", has, (unsigned long)(ULONG_PTR)m, p);
        HANDLE c = start(args, has == INHERITED);
        CHECK(came(c), "the child has mapped the file");
        if (m) CloseHandle(m);
        /* a lock over the whole file and beyond it, as Java, Go and Rust take it */
        OVERLAPPED o = { 0 };
        CHECK(LockFileEx(f, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, ~0u, ~0u, &o), "the child has %d: a lock over the whole file", has);
        for (int k = 0; k < 5; k++) for (int less = 0; less < 2; less++) {
            DWORD e = cut_by(f, p, k, less ? 16000 : 0);
            CHECK(e == ERROR_USER_MAPPED_FILE && size_of(f) == 16384, "the child has %d: %s gives %lu", has, by[k], e);
            CHECK(hook && hook(0, 0) == 0, "%s: %ld regions are left (RMR-4)", by[k], hook ? (long)hook(0, 0) : 0);
        }
        CHECK(UnlockFileEx(f, 0, ~0u, ~0u, &o), "unlocked");
        DWORD w;
        CHECK(!cut_by(f, p, 0, 20000), "longer");
        CHECK(SetFilePointer(f, 0, NULL, FILE_BEGIN) == 0 && WriteFile(f, "new", 3, &w, NULL), "written");
        SetEvent(g_go);
        CHECK(came(c), "the child has read its view and let go of it");
        CHECK(!cut_by(f, p, 1, 5) && size_of(f) == 5, "the child has nothing any more");
        SetEvent(g_go);
        CHECK(ended(c) == 0, "the child");
        CloseHandle(f);
    }
    /* a process that is killed leaves no mark; a mapped file can be deleted */
    CHECK(put(in_dir(p, L"killed")), "%ls", p);
    HANDLE c = start((swprintf(args, 2 * MAX_PATH, L"map 1 0 \"%ls\"", p), args), FALSE);
    CHECK(came(c), "the child has mapped the file");
    TerminateProcess(c, 0); ended(c);
    HANDLE f = opened(p);
    CHECK(!cut_by(f, p, 0, 0), "after the end of the process that had it mapped");
    CloseHandle(f);
    CHECK(put(p), "%ls", p);
    c = start((swprintf(args, 2 * MAX_PATH, L"map 1 0 \"%ls\"", p), args), FALSE);
    CHECK(came(c), "the child has mapped the file");
    CHECK(DeleteFileW(p) && !there(p), "a mapped file deleted");
    TerminateProcess(c, 0); ended(c);
}

/* the hooks: their files are in a folder of their own */
static WCHAR g_marks[MAX_PATH];
static const WCHAR *in_marks(WCHAR *p, const WCHAR *n) { swprintf(p, MAX_PATH, L"%ls\\%ls", g_marks, n); return p; }
static BOOL mark(const WCHAR *n) { WCHAR p[MAX_PATH]; return put(in_marks(p, n)); }
static BOOL marked(const WCHAR *n)   /* the call is in the middle: its mark is taken away */
{
    WCHAR p[MAX_PATH];
    in_marks(p, n);
    for (int i = 0; i < 3000; i++, Sleep(1)) if (DeleteFileW(p)) return TRUE;
    return FALSE;
}
static BOOL hooks(void)
{
    WCHAR own[MAX_PATH];
    const DWORD n = GetEnvironmentVariableW(L"TT_DURING", own, MAX_PATH);
    CHECK(n, "TT_DURING and LD_PRELOAD=view_cut_hooks.so");
    swprintf(g_marks, MAX_PATH, L"Z:%ls", own);
    return n != 0;
}
static DWORD WINAPI starts_one(void *x) { return ended(start(L"nothing 0", FALSE)); }
static BOOL over(HANDLE thread, DWORD ms) { BOOL r = WaitForSingleObject(thread, ms) == WAIT_OBJECT_0; if (r) CloseHandle(thread); return r; }
static WCHAR g_args[2 * MAX_PATH];
static HANDLE g_child;
static DWORD WINAPI starts_heir(void *x) { g_child = start(g_args, TRUE); return 0; }
static void during(void)
{
    WCHAR p[MAX_PATH], args[2 * MAX_PATH], n[64];
    if (!hooks()) return;
    /* MPR-1: section and view are closed, a child that is being started has their descriptors still */
    for (int how = 0; how < 5; how++) {
        CHECK(put(in_dir(p, L"cut")), "%ls", p);
        HANDLE f = opened(p), m = CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 0, NULL);
        const void *v = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0);
        CHECK(v && mark(L"spawn.hold"), "a view");
        HANDLE t = CreateThread(NULL, 0, starts_one, NULL, 0, NULL);
        CHECK(marked(L"spawn.in"), "a child is being started");
        UnmapViewOfFile(v); CloseHandle(m);
        DWORD e = cut_by(f, p, how, 0);
        CHECK(!e && !size_of(f), "way %d to make a file shorter that nobody has mapped any more, during CreateProcess: %lu", how, e);
        CHECK(over(t, 20000), "CreateProcess");
        CloseHandle(f);
    }
    /* the program that has the file mapped is killed inside CreateProcess: its child has the descriptors until the exec, no longer */
    CHECK(put(in_dir(p, L"parent")), "%ls", p);
    HANDLE f = opened(p), c = start((swprintf(args, 2 * MAX_PATH, L"parent 0 \"%ls\"", p), args), FALSE);
    CHECK(came(c), "the program has mapped the file");
    DWORD e = cut_by(f, p, 0, 16000);
    CHECK(e == ERROR_USER_MAPPED_FILE, "a view in another process: %lu", e);
    CHECK(mark(L"spawn.hold") && SetEvent(g_go) && marked(L"spawn.in"), "it starts a child");
    TerminateProcess(c, 0); ended(c);
    int ms = 0;
    while ((e = cut_by(f, p, 0, 0)) == ERROR_USER_MAPPED_FILE && ms < 3000) { Sleep(10); ms += 10; }
    CHECK(!e && !size_of(f), "the file of a program that was killed inside CreateProcess, after %d ms: %lu", ms, e);
    CloseHandle(f);
    /* an inherited section, closed here before the new process has run a line */
    for (int named = 0; named < 2; named++) {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        CHECK(put(in_dir(p, named ? L"heir1" : L"heir0")), "%ls", p);
        swprintf(n, 64, L"Local\\tt_view_cut_heir_%lu", GetCurrentProcessId());
        f = opened(p);
        HANDLE m = CreateFileMappingW(f, &sa, PAGE_READONLY, 0, 0, named ? n : NULL);
        swprintf(g_args, 2 * MAX_PATH, L"map %d %lu \"%ls\"", INHERITED, (unsigned long)(ULONG_PTR)m, p);
        CHECK(m && mark(L"start.hold"), "a section");
        HANDLE t = CreateThread(NULL, 0, starts_heir, NULL, 0, NULL);
        CHECK(marked(L"start.in"), "the child is there");
        CloseHandle(m);
        e = cut_by(f, p, 0, 0);
        CHECK(e == ERROR_USER_MAPPED_FILE && size_of(f) == 16384, "named %d: an inherited section whose process has not run yet: %lu", named, e);
        CHECK(mark(L"start.go") && over(t, 20000) && came(g_child), "the child has mapped the file");
        SetEvent(g_go);
        CHECK(came(g_child), "the child has read its view and let go of it");
        CHECK(!cut_by(f, p, 0, 5) && size_of(f) == 5, "named %d: the child has nothing any more", named);
        SetEvent(g_go);
        CHECK(ended(g_child) == 0, "the child");
        DeleteFileW(in_marks(args, L"start.go"));
        CloseHandle(f);
    }
}

static struct { WCHAR path[MAX_PATH]; HANDLE file; int how; LONGLONG to; DWORD error; } g_cut;
static DWORD WINAPI cuts(void *x) { g_cut.error = cut_by(g_cut.file, g_cut.path, g_cut.how, g_cut.to); return 0; }
static void between(void)
{
    WCHAR args[2 * MAX_PATH];
    if (!hooks()) return;
    in_dir(g_cut.path, L"between");
    for (int how = 0; how < 6; how++) {   /* 5: the other process cuts the file as well */
        CHECK(put(g_cut.path), "%ls", g_cut.path);
        g_cut.file = opened(g_cut.path); g_cut.how = how % 5; g_cut.to = how == 3 || how == 4 ? 0 : 4096;
        swprintf(args, 2 * MAX_PATH, L"%ls %d \"%ls\"", how == 5 ? L"cuts" : L"late", (int)g_cut.to, g_cut.path);
        HANDLE c = start(args, FALSE);
        CHECK(came(c) && mark(L"trunc.hold"), "the other process");
        HANDLE t = CreateThread(NULL, 0, cuts, NULL, 0, NULL);
        CHECK(marked(L"trunc.in"), "the file is being cut");
        SetEvent(g_go);
        if (how < 5) CHECK(WaitForSingleObject(g_up, 150) == WAIT_TIMEOUT, "way %d: a section of the old size is made while the file is cut", how);
        CHECK(mark(L"trunc.go") && over(t, 20000), "cut");
        CHECK(!g_cut.error, "way %d: %lu", how, g_cut.error);
        const DWORD code = ended(c);
        CHECK(!code, "way %d: the other process: %lx", how, code);
        WCHAR p[MAX_PATH];
        DeleteFileW(in_marks(p, L"trunc.go"));
        ResetEvent(g_up);
        CloseHandle(g_cut.file);
    }
}

static int child(int argc, WCHAR **argv)
{
    const DWORD parent = wcstoul(argv[2], NULL, 10);
    events(parent);
    const int what = _wtoi(argv[4]);
    if (!wcscmp(argv[3], L"map")) {
        HANDLE m = (HANDLE)(ULONG_PTR)wcstoul(argv[5], NULL, 10), f;
        const volatile char *v = NULL;
        char sum = 0;
        if (what < NAMED) {
            f = CreateFileW(argv[6], GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
            m = CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 0, NULL);
            CloseHandle(f);
        } else if (what == NAMED) {
            WCHAR n[64];
            swprintf(n, 64, L"Local\\tt_view_cut_named_%ls", argv[2]);
            m = OpenFileMappingW(FILE_MAP_READ, FALSE, n);
        } else if (what == DUPLICATED) {
            HANDLE from = OpenProcess(PROCESS_DUP_HANDLE, FALSE, parent), own = NULL;
            if (!DuplicateHandle(from, m, GetCurrentProcess(), &own, 0, FALSE, DUPLICATE_SAME_ACCESS)) return 93;
            CloseHandle(from);
            m = own;
        }
        if (!m) return 94;
        if (what != SECTION && !(v = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0))) return 95;
        if (what == VIEW || what == NAMED) CloseHandle(m);
        SetEvent(g_up); WaitForSingleObject(g_go, 20000);
        for (int i = 0; v && i < 16384; i += 4096) sum += v[i];   /* (the crash) */
        if (v) UnmapViewOfFile((const void *)v);
        if (what != VIEW && what != NAMED) CloseHandle(m);
        SetEvent(g_up); WaitForSingleObject(g_go, 20000);
        return 0;
    }
    if (!wcscmp(argv[3], L"parent")) {
        HANDLE f = CreateFileW(argv[5], GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL), m = CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 0, NULL);
        if (!MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0)) return 95;
        CloseHandle(m); CloseHandle(f);
        SetEvent(g_up); WaitForSingleObject(g_go, 20000);
        start(L"nothing 0", FALSE);
        Sleep(20000);
        return 98;
    }
    if (!wcscmp(argv[3], L"late") || !wcscmp(argv[3], L"cuts")) {
        HANDLE f = opened(argv[5]);
        MEMORY_BASIC_INFORMATION i;
        char sum = 0;
        if (f == INVALID_HANDLE_VALUE) return 90;
        SetEvent(g_up); WaitForSingleObject(g_go, 20000);
        if (argv[3][0] == L'c') return (int)cut_by(f, argv[5], 0, 5);
        HANDLE m = CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 0, NULL);
        if (!m) return what ? 94 : GetLastError() == ERROR_FILE_INVALID ? 0 : 92;   /* (an empty file has no section) */
        const volatile char *v = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0);
        SetEvent(g_up);
        for (int ms = 0; ms < 3000 && size_of(f) == 16384; ms++) Sleep(1);
        if (!v || !VirtualQuery((const void *)v, &i, sizeof i)) return 95;
        for (SIZE_T k = 0; k < i.RegionSize; k += 4096) sum += v[k];   /* (the crash) */
        return i.RegionSize == (SIZE_T)what ? 0 : 91;
    }
    return 99;
}

int wmain(int argc, WCHAR **argv)
{
    static const struct { const WCHAR *name; void (*run)(void); } PARTS[] = { { L"cut", cut }, { L"during", during }, { L"between", between } };
    WCHAR t[MAX_PATH], p[MAX_PATH];
    SetErrorMode(3);
    GetModuleFileNameW(NULL, g_self, MAX_PATH);
    if (argc > 4 && !wcscmp(argv[1], L"child")) return child(argc, argv);
    events(GetCurrentProcessId());
    if (argc > 2) wcscpy(g_self, argv[2]);
    GetTempPathW(MAX_PATH, t);
    swprintf(g_dir, MAX_PATH, L"%lstt_view_cut_%lu", t, GetCurrentProcessId());
    if (!CreateDirectoryW(g_dir, NULL)) return 2;
    int ran = 0;
    for (size_t i = 0; i < sizeof PARTS / sizeof *PARTS; i++)
        if (argc > 1 && !wcscmp(argv[1], PARTS[i].name)) { PARTS[i].run(); ran = 1; }
    WIN32_FIND_DATAW f;
    HANDLE d = FindFirstFileW(in_dir(p, L"*"), &f);
    if (d != INVALID_HANDLE_VALUE) {
        do if (!(f.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) DeleteFileW(in_dir(p, f.cFileName)); while (FindNextFileW(d, &f));
        FindClose(d);
    }
    CHECK(RemoveDirectoryW(g_dir), "%ls", g_dir);
    if (ran && !g_fail) printf("VIEW CUT %ls OK\n", argv[1]);
    return ran && !g_fail ? 0 : 1;
}
