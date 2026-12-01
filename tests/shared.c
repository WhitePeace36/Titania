/* Kernel objects shared between processes: inherited handles (events, semaphores, pipes),
 * handle lists, named mutexes/events/sections, abandoned mutexes, handle flags. The test starts
 * itself as the child. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <stdint.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static HANDLE H(const char *s) { return (HANDLE)(ULONG_PTR)strtoull(s, NULL, 16); }

static int child(int argc, char **argv)
{
    const char *mode = argv[2];
    if (!strcmp(mode, "mutex")) {   /* the parent owns the named mutex */
        HANDLE m = CreateMutexW(NULL, TRUE, L"Local\\TitaniaSharedTest");
        if (!m || GetLastError() != ERROR_ALREADY_EXISTS) return 10;
        if (WaitForSingleObject(m, 0) != WAIT_TIMEOUT) return 11;
        return 0;
    }
    if (!strcmp(mode, "events") && argc >= 6) {   /* ready (child sets), go (parent sets), sem, pipe */
        HANDLE ready = H(argv[3]), go = H(argv[4]), sem = H(argv[5]), pipe = H(argv[6]);
        if (!SetEvent(ready)) return 20;
        if (WaitForSingleObject(go, 10000) != WAIT_OBJECT_0) return 21;
        if (!ReleaseSemaphore(sem, 2, NULL)) return 22;
        DWORD n; if (!WriteFile(pipe, "via-pipe", 8, &n, NULL) || n != 8) return 23;
        return 0;
    }
    if (!strcmp(mode, "section")) {
        HANDLE s = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, L"TitaniaSharedSection");
        if (!s) return 30;
        char *p = (char *)MapViewOfFile(s, FILE_MAP_ALL_ACCESS, 0, 0, 0);
        if (!p || strcmp(p, "hello")) return 31;
        strcpy(p + 64, "world");
        UnmapViewOfFile(p); CloseHandle(s);
        return 0;
    }
    if (!strcmp(mode, "list") && argc >= 5) {   /* only the listed handle arrives */
        DWORD f;
        if (!GetHandleInformation(H(argv[3]), &f) || !(f & HANDLE_FLAG_INHERIT)) return 40;
        if (GetHandleInformation(H(argv[4]), &f) && (f & HANDLE_FLAG_INHERIT)) return 41;   /* the value may hold one of our own handles, never the unlisted one */
        return 0;
    }
    if (!strcmp(mode, "pipeserver") && argc >= 4) {   /* serve an inherited pipe instance (crashpad's handler does this) */
        HANDLE ps = H(argv[3]);
        BOOL ok = ConnectNamedPipe(ps, NULL);
        if (!ok && GetLastError() != ERROR_PIPE_CONNECTED) return 60;
        char b[16] = { 0 }; DWORD n;
        if (!ReadFile(ps, b, sizeof b - 1, &n, NULL) || strcmp(b, "register")) return 61;
        if (!WriteFile(ps, "ok", 2, &n, NULL)) return 62;
        return 0;
    }
    if (!strcmp(mode, "readparent") && argc >= 5) {   /* read the parent's memory through an inherited handle */
        HANDLE parent = H(argv[3]); const void *addr = (const void *)(ULONG_PTR)strtoull(argv[4], NULL, 16);
        char b[32] = { 0 }; SIZE_T got = 0;
        if (!ReadProcessMemory(parent, addr, b, 16, &got) || got != 16) return 70;
        if (strcmp(b, "parent's secret")) return 71;
        char bad[8];
        if (ReadProcessMemory(parent, (void *)16, bad, 8, &got)) return 72;   /* unmapped: fails, no crash */
        return 0;
    }
    if (!strcmp(mode, "rosection") && argc >= 4) {   /* an inherited read-only section stays read-only */
        HANDLE ro = H(argv[3]), w = NULL;
        if (DuplicateHandle(GetCurrentProcess(), ro, GetCurrentProcess(), &w, FILE_MAP_WRITE, FALSE, 0)) return 90;
        if (MapViewOfFile(ro, FILE_MAP_WRITE, 0, 0, 0)) return 91;
        const char *p = (const char *)MapViewOfFile(ro, FILE_MAP_READ, 0, 0, 0);
        if (!p || strcmp(p, "read only")) return 92;
        return 0;
    }
    if (!strcmp(mode, "dupin") && argc >= 5) {   /* the parent pushes handles into us; it pulls one back */
        HANDLE pipe = H(argv[3]), parent = H(argv[4]);
        uint64_t vals[3]; DWORD n;
        if (!ReadFile(pipe, vals, sizeof vals, &n, NULL) || n != sizeof vals) return 100;
        HANDLE map = (HANDLE)(ULONG_PTR)vals[0], ev = (HANDLE)(ULONG_PTR)vals[1], ro = (HANDLE)(ULONG_PTR)vals[2];
        char *p = (char *)MapViewOfFile(map, FILE_MAP_WRITE, 0, 0, 0);
        if (!p || strcmp(p, "pushed")) return 101;
        strcpy(p + 32, "seen by child");
        HANDLE w = NULL;
        if (DuplicateHandle(GetCurrentProcess(), ro, GetCurrentProcess(), &w, FILE_MAP_WRITE, FALSE, 0)) return 102;   /* still read-only */
        /* pull the parent's event out of it, closing its copy, and signal ours */
        uint64_t pev = vals[1] >> 32;
        HANDLE mine = NULL;
        if (!DuplicateHandle(parent, (HANDLE)(ULONG_PTR)pev, GetCurrentProcess(), &mine, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE)) return 103;
        (void)ev;
        if (!SetEvent(mine)) return 104;
        return 0;
    }
    if (!strcmp(mode, "count")) {   /* count forever in a shared section */
        HANDLE s = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, L"TitaniaCounter");
        volatile LONG *c = s ? (volatile LONG *)MapViewOfFile(s, FILE_MAP_ALL_ACCESS, 0, 0, 0) : NULL;
        if (!c) return 80;
        for (;;) { InterlockedIncrement(c); Sleep(1); }
    }
    if (!strcmp(mode, "abandon")) {   /* take the mutex and die holding it */
        HANDLE m = CreateMutexW(NULL, FALSE, L"TitaniaAbandonTest");
        if (!m || WaitForSingleObject(m, 5000) != WAIT_OBJECT_0) return 50;
        ExitProcess(0);
    }
    return 99;
}

static DWORD run(const char *args, BOOL inherit, STARTUPINFOEXA *six, DWORD flags)
{
    char self[MAX_PATH], cmd[1024]; GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" child %s", self, args);
    STARTUPINFOEXA def = { 0 }; def.StartupInfo.cb = sizeof def.StartupInfo;
    PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, inherit, flags, NULL, NULL, six ? &six->StartupInfo : &def.StartupInfo, &pi)) return 0xDEAD;
    CloseHandle(pi.hThread);
    return (DWORD)(ULONG_PTR)pi.hProcess;   /* the caller waits */
}
static DWORD finish(DWORD h)
{
    HANDLE p = (HANDLE)(ULONG_PTR)h; DWORD code = 0xDEAD;
    if (h == 0xDEAD) return h;
    if (WaitForSingleObject(p, 20000) == WAIT_OBJECT_0) GetExitCodeProcess(p, &code);
    CloseHandle(p);
    return code;
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "child")) return child(argc, argv);
    SECURITY_ATTRIBUTES inh = { sizeof inh, NULL, TRUE };

    /* a named mutex owned here is seen as existing and owned by the other process */
    HANDLE m = CreateMutexW(NULL, TRUE, L"Local\\TitaniaSharedTest");
    CHECK(m && GetLastError() == ERROR_SUCCESS);
    CHECK(finish(run("mutex", FALSE, NULL, 0)) == 0);
    CHECK(CreateEventW(NULL, TRUE, FALSE, L"Local\\TitaniaSharedTest") == NULL && GetLastError() == ERROR_INVALID_HANDLE);   /* one name, one type */
    ReleaseMutex(m); CloseHandle(m);

    /* inherited events, semaphore and pipe, signalled in both directions */
    HANDLE ready = CreateEventW(&inh, FALSE, FALSE, NULL), go = CreateEventW(&inh, TRUE, FALSE, NULL);
    HANDLE sem = CreateSemaphoreW(&inh, 0, 5, NULL), rd, wr;
    CHECK(CreatePipe(&rd, &wr, &inh, 0));
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    char args[256]; snprintf(args, sizeof args, "events %p %p %p %p", ready, go, sem, wr);
    DWORD ph = run(args, TRUE, NULL, 0);
    CloseHandle(wr);
    CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0);   /* set by the child */
    CHECK(WaitForSingleObject(ready, 0) == WAIT_TIMEOUT);        /* auto-reset across processes */
    CHECK(SetEvent(go));
    CHECK(WaitForSingleObject(sem, 10000) == WAIT_OBJECT_0 && WaitForSingleObject(sem, 10000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(sem, 50) == WAIT_TIMEOUT);
    char buf[16] = { 0 }; DWORD n = 0;
    CHECK(ReadFile(rd, buf, sizeof buf - 1, &n, NULL) && n == 8 && !strcmp(buf, "via-pipe"));
    CHECK(finish(ph) == 0);
    CloseHandle(ready); CloseHandle(go); CloseHandle(sem); CloseHandle(rd);

    /* a named section written by both processes */
    HANDLE s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, L"TitaniaSharedSection");
    CHECK(s && GetLastError() == ERROR_SUCCESS);
    HANDLE s2 = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, L"TitaniaSharedSection");
    CHECK(s2 && GetLastError() == ERROR_ALREADY_EXISTS);
    CloseHandle(s2);
    char *p = (char *)MapViewOfFile(s, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    CHECK(p != NULL);
    if (p) {
        strcpy(p, "hello");
        CHECK(finish(run("section", FALSE, NULL, 0)) == 0);
        CHECK(!strcmp(p + 64, "world"));
        UnmapViewOfFile(p);
    }
    CloseHandle(s);
    CHECK(OpenFileMappingW(FILE_MAP_READ, FALSE, L"TitaniaSharedSection") == NULL && GetLastError() == ERROR_FILE_NOT_FOUND);   /* gone with its last handle */

    /* PROC_THREAD_ATTRIBUTE_HANDLE_LIST: only listed handles are inherited */
    HANDLE a = CreateEventW(&inh, TRUE, FALSE, NULL), b = CreateEventW(&inh, TRUE, FALSE, NULL);
    SIZE_T sz = 0; InitializeProcThreadAttributeList(NULL, 1, 0, &sz);
    LPPROC_THREAD_ATTRIBUTE_LIST al = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, sz);
    CHECK(InitializeProcThreadAttributeList(al, 1, 0, &sz));
    /* (the handle is listed with a tag bit set: bug, such a handle was skipped and the child did not get it) */
    HANDLE a_tagged = (HANDLE)((ULONG_PTR)a | 1);
    CHECK(UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &a_tagged, sizeof a_tagged, NULL, NULL));
    STARTUPINFOEXA six = { 0 }; six.StartupInfo.cb = sizeof six; six.lpAttributeList = al;
    snprintf(args, sizeof args, "list %p %p", a, b);
    DWORD lc = finish(run(args, TRUE, &six, EXTENDED_STARTUPINFO_PRESENT));
    if (lc) printf("handle-list child exit %lu\n", lc);
    CHECK(lc == 0);
    DeleteProcThreadAttributeList(al); HeapFree(GetProcessHeap(), 0, al);
    CloseHandle(a); CloseHandle(b);

    /* a pipe instance handed to a child keeps working after the parent closes its copy */
    HANDLE inst = CreateNamedPipeW(L"\\\\.\\pipe\\titania_shared_handoff", PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 0, 0, 0, &inh);
    CHECK(inst != INVALID_HANDLE_VALUE);
    snprintf(args, sizeof args, "pipeserver %p", inst);
    ph = run(args, TRUE, NULL, 0);
    CloseHandle(inst);
    HANDLE cl = INVALID_HANDLE_VALUE;
    for (int i = 0; i < 200 && cl == INVALID_HANDLE_VALUE; i++) {
        cl = CreateFileW(L"\\\\.\\pipe\\titania_shared_handoff", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (cl == INVALID_HANDLE_VALUE) Sleep(10);
    }
    CHECK(cl != INVALID_HANDLE_VALUE);
    if (cl != INVALID_HANDLE_VALUE) {
        DWORD mode = PIPE_READMODE_MESSAGE; SetNamedPipeHandleState(cl, &mode, NULL, NULL);
        memset(buf, 0, sizeof buf);
        CHECK(WriteFile(cl, "register", 8, &n, NULL) && ReadFile(cl, buf, sizeof buf - 1, &n, NULL) && !strcmp(buf, "ok"));
        CloseHandle(cl);
    }
    DWORD pc = finish(ph);
    if (pc) printf("pipe server child exit %lu\n", pc);
    CHECK(pc == 0);

    /* a read-only duplicate of a section, inherited: still read-only in the child */
    {
        HANDLE rw = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL), ro = NULL;
        char *v = rw ? (char *)MapViewOfFile(rw, FILE_MAP_WRITE, 0, 0, 0) : NULL;
        CHECK(v != NULL);
        if (v) strcpy(v, "read only");
        CHECK(DuplicateHandle(GetCurrentProcess(), rw, GetCurrentProcess(), &ro, FILE_MAP_READ, TRUE, 0));
        snprintf(args, sizeof args, "rosection %p", ro);
        DWORD rc = finish(run(args, TRUE, NULL, 0));
        if (rc) printf("rosection child exit %lu\n", rc);
        CHECK(rc == 0);
        if (v) UnmapViewOfFile(v);
        CloseHandle(ro); CloseHandle(rw);
    }

    /* DuplicateHandle into a running child, and out of us by the child */
    {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        HANDLE rd, wr; CHECK(CreatePipe(&rd, &wr, &sa, 0));
        SetHandleInformation(wr, HANDLE_FLAG_INHERIT, 0);
        HANDLE self = OpenProcess(PROCESS_DUP_HANDLE, TRUE, GetCurrentProcessId());
        snprintf(args, sizeof args, "dupin %p %p", rd, self);
        DWORD ph = run(args, TRUE, NULL, 0);
        HANDLE child = (HANDLE)(ULONG_PTR)ph;
        HANDLE map = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
        char *v = (char *)MapViewOfFile(map, FILE_MAP_WRITE, 0, 0, 0);
        strcpy(v, "pushed");
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE rmap = NULL, rro = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), map, child, &rmap, 0, FALSE, DUPLICATE_SAME_ACCESS));
        CHECK(DuplicateHandle(GetCurrentProcess(), map, child, &rro, FILE_MAP_READ, FALSE, 0));
        HANDLE evcopy = NULL;   /* the child pulls this one out of us and closes it here */
        CHECK(DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &evcopy, 0, FALSE, DUPLICATE_SAME_ACCESS));
        uint64_t vals[3] = { (uint64_t)(ULONG_PTR)rmap, (uint64_t)(ULONG_PTR)evcopy << 32, (uint64_t)(ULONG_PTR)rro };
        DWORD n; CHECK(WriteFile(wr, vals, sizeof vals, &n, NULL));
        CHECK(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0);   /* signalled through the pulled handle */
        DWORD rc = finish(ph);
        if (rc) printf("dupin child exit %lu\n", rc);
        CHECK(rc == 0 && !strcmp(v + 32, "seen by child"));
        DWORD fl; CHECK(!GetHandleInformation(evcopy, &fl));   /* DUPLICATE_CLOSE_SOURCE closed it here */
        UnmapViewOfFile(v); CloseHandle(map); CloseHandle(ev); CloseHandle(rd); CloseHandle(wr); CloseHandle(self);
    }

    /* the child reads our memory through an inherited real handle to ourselves */
    {
        static char secret[32] = "parent's secret";
        HANDLE self = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, TRUE, GetCurrentProcessId());
        CHECK(self && self != GetCurrentProcess() && GetProcessId(self) == GetCurrentProcessId());
        DWORD code = 1; CHECK(GetExitCodeProcess(self, &code) && code == STILL_ACTIVE);
        snprintf(args, sizeof args, "readparent %p %p", self, secret);
        DWORD rc = finish(run(args, TRUE, NULL, 0));
        if (rc) printf("readparent child exit %lu\n", rc);
        CHECK(rc == 0);
        CloseHandle(self);
        HANDLE dup = NULL;   /* DuplicateHandle of the pseudo handle gives a real one too */
        CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS) &&
              dup != GetCurrentProcess() && GetProcessId(dup) == GetCurrentProcessId());
        CloseHandle(dup);
    }

    /* NtSuspendProcess / NtResumeProcess on a child */
    {
        typedef LONG (WINAPI *proc_fn)(HANDLE);
        proc_fn suspend = (proc_fn)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSuspendProcess");
        proc_fn resume = (proc_fn)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtResumeProcess");
        HANDLE cs = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, L"TitaniaCounter");
        volatile LONG *cnt = (volatile LONG *)MapViewOfFile(cs, FILE_MAP_ALL_ACCESS, 0, 0, 0);
        HANDLE cp = (HANDLE)(ULONG_PTR)run("count", FALSE, NULL, 0);
        for (int i = 0; i < 500 && *cnt < 5; i++) Sleep(10);
        CHECK(suspend && resume && *cnt >= 5);
        if (suspend && resume) {
            CHECK(suspend(cp) == 0);
            Sleep(50); LONG a = *cnt; Sleep(100);
            CHECK(*cnt == a);                      /* stopped */
            CHECK(resume(cp) == 0);
            for (int i = 0; i < 100 && *cnt == a; i++) Sleep(10);
            CHECK(*cnt != a);                      /* running again */
        }
        TerminateProcess(cp, 0); WaitForSingleObject(cp, 5000); CloseHandle(cp);
        UnmapViewOfFile((void *)cnt); CloseHandle(cs);
    }

    /* a child dies holding a named mutex: the next owner gets WAIT_ABANDONED */
    HANDLE am = CreateMutexW(NULL, FALSE, L"TitaniaAbandonTest");
    CHECK(finish(run("abandon", FALSE, NULL, 0)) == 0);
    CHECK(WaitForSingleObject(am, 5000) == WAIT_ABANDONED);
    CHECK(ReleaseMutex(am));
    CloseHandle(am);
    CHECK(OpenMutexW(SYNCHRONIZE, FALSE, L"TitaniaAbandonTest") == NULL && GetLastError() == ERROR_FILE_NOT_FOUND);

    /* handle flags */
    HANDLE e = CreateEventW(NULL, TRUE, FALSE, NULL), d = NULL; DWORD f = 9;
    CHECK(GetHandleInformation(e, &f) && f == 0);
    CHECK(SetHandleInformation(e, HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE));
    CHECK(GetHandleInformation(e, &f) && f == (HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE));
    CHECK(!CloseHandle(e));                                      /* protected */
    CHECK(DuplicateHandle(GetCurrentProcess(), e, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(GetHandleInformation(d, &f) && f == 0 && CloseHandle(d));
    SetHandleInformation(e, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
    CHECK(CloseHandle(e));

    if (!fails) printf("SHARED OK\n");
    return fails;
}
