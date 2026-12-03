/* Kernel objects shared between processes: inherited handles (events, semaphores, pipes),
 * handle lists, named mutexes/events/sections, abandoned mutexes, handle flags. The test starts
 * itself as the child; "shared.exe xarch" starts the other architecture's shared.exe instead. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <stdint.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static HANDLE H(const char *s) { return (HANDLE)(ULONG_PTR)strtoull(s, NULL, 16); }

static int relay_child(HANDLE shm, HANDLE go, HANDLE ack, DWORD parent);
static DWORD run(const char *args, BOOL inherit, STARTUPINFOEXA *six, DWORD flags);
static DWORD finish(DWORD h);

/* ---- named objects between two processes, used by "shared.exe xarch" with the other architecture's shared.exe ----
 * A creates an auto-reset event E, a mutex M it owns, a semaphore S (0 of 3), a reply event R and a section X;
 * B opens them (E with CreateEvent: ERROR_ALREADY_EXISTS) and both sides signal and wait in turn.
 * Bug (topic 158): a named event a 64-bit process set never woke a 32-bit waiter. The shared page of an event,
 * mutex or semaphore held a process-shared pthread mutex: 40 bytes on x86-64 and 24 on i386, its fields in
 * another order, so the two runtimes took different locks and read the state at different offsets. */
static void xa_name(char *b, size_t n, const char *pfx, char kind) { snprintf(b, n, "%sTitaniaXArch_%c", pfx, kind); }
static int xa_a(const char *pfx, BOOL spawn_b)
{
    char ne[80], nm[80], ns[80], nr[80], nx[80];
    xa_name(ne, sizeof ne, pfx, 'E'); xa_name(nm, sizeof nm, pfx, 'M'); xa_name(ns, sizeof ns, pfx, 'S'); xa_name(nr, sizeof nr, pfx, 'R'); xa_name(nx, sizeof nx, pfx, 'X');
    HANDLE e = CreateEventA(NULL, FALSE, FALSE, ne); if (!e || GetLastError()) return 200;
    HANDLE m = CreateMutexA(NULL, TRUE, nm); if (!m || GetLastError()) return 201;
    HANDLE s = CreateSemaphoreA(NULL, 0, 3, ns); if (!s || GetLastError()) return 202;
    HANDLE r = CreateEventA(NULL, FALSE, FALSE, nr); if (!r || GetLastError()) return 203;
    HANDLE x = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, nx); if (!x || GetLastError()) return 204;
    char *v = (char *)MapViewOfFile(x, FILE_MAP_ALL_ACCESS, 0, 0, 0); if (!v) return 205;
    strcpy(v, "from A");
    DWORD ph = 0;
    if (spawn_b) { char args[100]; snprintf(args, sizeof args, "xa b %s", *pfx ? pfx : "-"); ph = run(args, FALSE, NULL, 0); if (ph == 0xDEAD) return 206; }
    int rc = 0;
    if (WaitForSingleObject(r, 10000) != WAIT_OBJECT_0) rc = 207;                 /* B opened everything */
    else if (!SetEvent(e)) rc = 208;
    else if (WaitForSingleObject(r, 10000) != WAIT_OBJECT_0) rc = 209;            /* B woke, found M owned, released S by 2, wrote X */
    else if (WaitForSingleObject(s, 0) != WAIT_OBJECT_0 || WaitForSingleObject(s, 0) != WAIT_OBJECT_0) rc = 210;
    else if (WaitForSingleObject(s, 0) != WAIT_TIMEOUT) rc = 211;
    else if (strcmp(v + 64, "from B")) rc = 212;
    else if (WaitForSingleObject(e, 0) != WAIT_TIMEOUT) rc = 213;                 /* auto-reset: B's wait took it */
    else if (!ReleaseMutex(m)) rc = 214;
    else if (WaitForSingleObject(r, 10000) != WAIT_OBJECT_0) rc = 215;            /* B owned M and released it */
    else if (WaitForSingleObject(m, 0) != WAIT_OBJECT_0 || !ReleaseMutex(m)) rc = 216;
    if (spawn_b) { DWORD c = finish(ph); if (!rc && c) rc = (int)c; }
    UnmapViewOfFile(v);
    CloseHandle(e); CloseHandle(m); CloseHandle(s); CloseHandle(r); CloseHandle(x);
    return rc;
}
static int xa_b(const char *pfx)
{
    char ne[80], nm[80], ns[80], nr[80], nx[80];
    xa_name(ne, sizeof ne, pfx, 'E'); xa_name(nm, sizeof nm, pfx, 'M'); xa_name(ns, sizeof ns, pfx, 'S'); xa_name(nr, sizeof nr, pfx, 'R'); xa_name(nx, sizeof nx, pfx, 'X');
    HANDLE r = NULL;
    for (int i = 0; i < 1000 && !r; i++) if (!(r = OpenEventA(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, nr))) Sleep(10);   /* A may start later */
    if (!r) return 220;
    HANDLE e = CreateEventA(NULL, FALSE, TRUE, ne); if (!e || GetLastError() != ERROR_ALREADY_EXISTS) return 221;   /* A's: initial state ignored */
    HANDLE m = OpenMutexA(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, nm); if (!m) return 222;
    HANDLE s = OpenSemaphoreA(SEMAPHORE_ALL_ACCESS, FALSE, ns); if (!s) return 223;
    HANDLE x = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, nx); if (!x) return 224;
    char *v = (char *)MapViewOfFile(x, FILE_MAP_ALL_ACCESS, 0, 0, 0); if (!v || strcmp(v, "from A")) return 225;
    if (OpenSemaphoreA(SYNCHRONIZE, FALSE, ne) || GetLastError() != ERROR_INVALID_HANDLE) return 226;   /* one name, one type */
    if (WaitForSingleObject(e, 0) != WAIT_TIMEOUT) return 227;
    if (!SetEvent(r)) return 228;
    if (WaitForSingleObject(e, 10000) != WAIT_OBJECT_0) return 229;               /* A's SetEvent */
    if (WaitForSingleObject(m, 0) != WAIT_TIMEOUT) return 230;                    /* A owns it */
    LONG prev = -1;
    if (!ReleaseSemaphore(s, 2, &prev) || prev != 0) return 231;
    if (ReleaseSemaphore(s, 2, &prev) || GetLastError() != ERROR_TOO_MANY_POSTS) return 232;   /* 2 + 2 > 3 */
    strcpy(v + 64, "from B");
    if (!SetEvent(r)) return 233;
    if (WaitForSingleObject(m, 10000) != WAIT_OBJECT_0) return 234;               /* A's ReleaseMutex */
    if (!ReleaseMutex(m)) return 235;
    if (!SetEvent(r)) return 236;
    UnmapViewOfFile(v);
    CloseHandle(e); CloseHandle(m); CloseHandle(s); CloseHandle(r); CloseHandle(x);
    return 0;
}

/* ---- a process dies holding a page lock (TITANIA_TEST_HOOKS=1: src/shobj.cpp, "TitaniaDieLocked<ms>") ----
 * The child takes the page lock of a named mutex and exits 1 s later; meanwhile a thread here and two more
 * processes (in "xarch" one of each architecture) wait for it, take it over after the death and then count
 * under the mutex in a shared section. Bug (review 158): after a dead owner, two lockers could both take the
 * page lock over (the second re-read the first one's word and took it again): counts got lost. */
#define DIE_ROUNDS 300
static int die_hammer(void)
{
    HANDLE m = CreateMutexW(NULL, FALSE, L"TitaniaDieLocked1000");   /* (created, not opened: no hook here) */
    HANDLE s = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, L"TitaniaDieCount");
    volatile LONG *c = s ? (volatile LONG *)MapViewOfFile(s, FILE_MAP_ALL_ACCESS, 0, 0, 0) : NULL;
    if (!m || !c) return 130;
    for (int i = 0; i < DIE_ROUNDS; i++) {
        if (WaitForSingleObject(m, 20000) != WAIT_OBJECT_0) return 131;
        LONG v = c[0]; if (i % 16 == 0) Sleep(0); c[0] = v + 1;   /* not atomic: only the mutex keeps it whole */
        if (!ReleaseMutex(m)) return 132;
    }
    UnmapViewOfFile((void *)c); CloseHandle(s); CloseHandle(m);
    return 0;
}
static DWORD WINAPI die_hammer_thread(void *p) { (void)p; return (DWORD)die_hammer(); }
static DWORD run(const char *args, BOOL inherit, STARTUPINFOEXA *six, DWORD flags);
static char run_exe[MAX_PATH + 40];
static void test_die_locked(void)
{
    HANDLE m = CreateMutexW(NULL, FALSE, L"TitaniaDieLocked1000"), ready = CreateEventW(NULL, FALSE, FALSE, L"TitaniaDieReady");
    HANDLE s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, L"TitaniaDieCount");
    volatile LONG *c = s ? (volatile LONG *)MapViewOfFile(s, FILE_MAP_ALL_ACCESS, 0, 0, 0) : NULL;
    CHECK(m && ready && c);
    if (!m || !ready || !c) return;
    HANDLE d = (HANDLE)(ULONG_PTR)run("dielocked", FALSE, NULL, 0);
    CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0);
    HANDLE t = CreateThread(NULL, 0, die_hammer_thread, NULL, 0, NULL);   /* waits while the child holds the lock */
    char saved[sizeof run_exe]; strcpy(saved, run_exe);
    HANDLE h1 = (HANDLE)(ULONG_PTR)run("hammer", FALSE, NULL, 0);        /* run_exe: the other architecture in "xarch" */
    run_exe[0] = 0;
    HANDLE h2 = (HANDLE)(ULONG_PTR)run("hammer", FALSE, NULL, 0);        /* this one */
    strcpy(run_exe, saved);
    DWORD dc = 0, tc = 1, c1 = 1, c2 = 1;
    CHECK(WaitForSingleObject(d, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(d, &dc));
    if (dc != 3) printf("dielocked child exit %lu (3: died in the hook; TITANIA_TEST_HOOKS=1?)\n", dc);
    CHECK(dc == 3);
    CHECK(WaitForSingleObject(t, 30000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &tc));
    CHECK(WaitForSingleObject(h1, 30000) == WAIT_OBJECT_0 && GetExitCodeProcess(h1, &c1));
    CHECK(WaitForSingleObject(h2, 30000) == WAIT_OBJECT_0 && GetExitCodeProcess(h2, &c2));
    if (tc || c1 || c2 || c[0] != 3 * DIE_ROUNDS) printf("die-locked: thread %lu, hammers %lu %lu, count %ld of %d\n", tc, c1, c2, (long)c[0], 3 * DIE_ROUNDS);
    CHECK(tc == 0 && c1 == 0 && c2 == 0 && c[0] == 3 * DIE_ROUNDS);
    CloseHandle(d); CloseHandle(t); CloseHandle(h1); CloseHandle(h2);
    UnmapViewOfFile((void *)c); CloseHandle(s); CloseHandle(m); CloseHandle(ready);
}

static DWORD WINAPI xa_toggle(void *p) { for (;;) { SetEvent((HANDLE)p); ResetEvent((HANDLE)p); } }
static DWORD WINAPI xa_setreset(void *p)
{
    return !(SetEvent((HANDLE)p) && WaitForSingleObject((HANDLE)p, 0) == WAIT_OBJECT_0 && ResetEvent((HANDLE)p) && WaitForSingleObject((HANDLE)p, 0) == WAIT_TIMEOUT);
}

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
    if (!strcmp(mode, "toggle")) {   /* two threads change a named event until the parent kills us */
        HANDLE ev = OpenEventW(EVENT_ALL_ACCESS, FALSE, L"TitaniaXArchToggle");
        if (!ev) return 110;
        CreateThread(NULL, 0, xa_toggle, ev, 0, NULL);
        xa_toggle(ev);
    }
    if (!strcmp(mode, "dielocked")) {   /* hold the mutex's page lock 1 s and exit (the runtime's test hook) */
        HANDLE m = OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, L"TitaniaDieLocked1000");
        HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"TitaniaDieReady");
        if (!m || !ready || !SetEvent(ready)) return 120;
        WaitForSingleObject(m, 0);
        return 121;   /* not reached with TITANIA_TEST_HOOKS=1 (exit code 3) */
    }
    if (!strcmp(mode, "hammer")) { int r = die_hammer(); return r; }
    if (!strcmp(mode, "xa") && argc >= 5) return !strcmp(argv[3], "a") ? xa_a(argv[4][0] == '-' ? "" : argv[4], FALSE) : xa_b(argv[4][0] == '-' ? "" : argv[4]);
    if (!strcmp(mode, "relay") && argc >= 7) return relay_child(H(argv[3]), H(argv[4]), H(argv[5]), (DWORD)strtoul(argv[6], NULL, 10));
    return 99;
}

/* run_exe (above): the child's program: empty, this one; "xarch": the other architecture's shared.exe */
static DWORD run(const char *args, BOOL inherit, STARTUPINFOEXA *six, DWORD flags)
{
    char self[MAX_PATH], cmd[1024]; GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" child %s", *run_exe ? run_exe : self, args);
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

/* ---- many shared objects in one process (src/shobj.cpp, the relay threads) ----
 * The child holds n shared events (named, or named and inherited alternately) and RL_EXTRA more; it waits on the one
 * the parent names; the parent signals it and the child reports the wake latency (QPC, comparable across
 * processes). Bug: one relay thread waited on at most 127 objects with one futex_waitv; the others were
 * only looked at every 10 ms, so a waiter on the 128th and later objects woke up to 10 ms late. */
#define RL_MAX 10000
#define RL_EXTRA 40
typedef struct {
    LONG n, mixed;                    /* n objects; mixed: odd ones inherited (their handle values below), even ones named */
    volatile LONG relay_threads;      /* the child's relay threads at the end */
    ULONG64 inh[RL_MAX];
    volatile LONG churn;              /* the child re-opens its extra objects in a loop */
    volatile LONG64 t0, lat;          /* QPC: the parent's SetEvent, the child's wake - t0 (-1: timed out) */
    volatile LONG64 relay_ns[4], idle_ns;   /* relay CPU per target (in order), -1: unreadable */
} relay_shm;
static void rl_name(char *b, size_t n, DWORD pid, const char *kind, int i) { snprintf(b, n, "tt_relay_%lu_%s%d", (unsigned long)pid, kind, i); }
/* CPU time of this process's relay threads (schedstat: ns on the CPU), -1 if unreadable */
static LONG64 relay_cpu_ns(LONG64 *threads)
{
    WIN32_FIND_DATAA fd; LONG64 sum = 0; *threads = 0;
    HANDLE h = FindFirstFileA("Z:\\proc\\self\\task\\*", &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    do {
        char path[96], comm[64] = ""; unsigned long long ns = 0;
        if (fd.cFileName[0] < '0' || fd.cFileName[0] > '9') continue;
        snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%s\\comm", fd.cFileName);
        FILE *f = fopen(path, "r"); if (!f) continue;
        if (!fgets(comm, sizeof comm, f)) comm[0] = 0;
        fclose(f);
        if (strncmp(comm, "tt-shobj-relay", 14)) continue;
        snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%s\\schedstat", fd.cFileName);
        if (!(f = fopen(path, "r"))) continue;
        if (fscanf(f, "%llu", &ns) == 1) { sum += (LONG64)ns; (*threads)++; }
        fclose(f);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return sum;
}
static relay_shm *rl_shm; static HANDLE rl_extra[RL_EXTRA]; static DWORD rl_parent;
static DWORD WINAPI rl_churn(void *p)
{
    (void)p; char n[64];
    for (unsigned j = 0; rl_shm->churn; j++) {   /* drop and re-take registrations while the parent signals them */
        int k = (int)(j % RL_EXTRA);
        WaitForSingleObject(rl_extra[k], 0);
        CloseHandle(rl_extra[k]);
        rl_name(n, sizeof n, rl_parent, "x", k);
        rl_extra[k] = OpenEventA(EVENT_ALL_ACCESS, FALSE, n);
        if (!rl_extra[k]) return 1;
        rl_name(n, sizeof n, rl_parent, "t", (int)(j % 7));   /* and a short-lived one the parent creates and deletes too */
        HANDLE t = CreateEventA(NULL, FALSE, FALSE, n);
        if (t) { WaitForSingleObject(t, 0); CloseHandle(t); }
    }
    return 0;
}
static int relay_child(HANDLE shm, HANDLE go, HANDLE ack, DWORD parent)
{
    relay_shm *s = (relay_shm *)MapViewOfFile(shm, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    static HANDLE h[RL_MAX]; char n[64];
    if (!s || s->n > RL_MAX) return 110;
    rl_shm = s; rl_parent = parent;
    for (int i = 0; i < s->n; i++) {
        if (s->mixed && (i & 1)) { h[i] = (HANDLE)(ULONG_PTR)s->inh[i]; continue; }
        rl_name(n, sizeof n, parent, "e", i);
        if (!(h[i] = OpenEventA(EVENT_ALL_ACCESS, FALSE, n))) return 111;
    }
    for (int i = 0; i < RL_EXTRA; i++) { rl_name(n, sizeof n, parent, "x", i); if (!(rl_extra[i] = OpenEventA(EVENT_ALL_ACCESS, FALSE, n))) return 112; }
    HANDLE churn = NULL; LARGE_INTEGER f, t1; QueryPerformanceFrequency(&f);
    LONG64 cpu0 = 0, thr; LONG last = -1; int seg = -1;
    for (;;) {
        LONG target; DWORD got;
        if (!ReadFile(go, &target, sizeof target, &got, NULL) || got != sizeof target) return 113;
        if (target == -2) {   /* idle: the relay CPU over 500 ms with nothing signalled */
            LONG64 a = relay_cpu_ns(&thr); Sleep(500); LONG64 b = relay_cpu_ns(&thr);
            s->idle_ns = a < 0 || b < 0 ? -1 : (b - a) * 2;
            if (!WriteFile(ack, "i", 1, &got, NULL)) return 118;
            continue;
        }
        if (target != last) {   /* a new target: the relay CPU of the last one */
            LONG64 c = relay_cpu_ns(&thr);
            if (seg >= 0 && seg < 4) s->relay_ns[seg] = cpu0 < 0 || c < 0 ? -1 : c - cpu0;
            cpu0 = c; last = target; seg++;
        }
        if (target < 0) { s->relay_threads = (LONG)thr; break; }
        if (s->churn && !churn) churn = CreateThread(NULL, 0, rl_churn, NULL, 0, NULL);
        if (!WriteFile(ack, "r", 1, &got, NULL)) return 114;   /* about to wait */
        DWORD r = WaitForSingleObject(h[target], 5000);
        QueryPerformanceCounter(&t1);
        s->lat = r == WAIT_OBJECT_0 ? (t1.QuadPart - s->t0) * 1000000 / f.QuadPart : -1;
        if (!WriteFile(ack, "a", 1, &got, NULL)) return 115;
    }
    if (churn) { s->churn = 0; if (WaitForSingleObject(churn, 10000) != WAIT_OBJECT_0) return 116; DWORD c = 1; GetExitCodeThread(churn, &c); if (c) return 117; }
    return 0;
}
static volatile LONG rl_stop;
static HANDLE rl_ev[RL_MAX], rl_x[RL_EXTRA];
static DWORD WINAPI rl_signaller(void *p)
{
    (void)p; char n[64];
    for (unsigned j = 0; !rl_stop; j++) {
        SetEvent(rl_x[j % RL_EXTRA]);
        rl_name(n, sizeof n, GetCurrentProcessId(), "t", (int)(j % 7));
        HANDLE t = CreateEventA(NULL, FALSE, FALSE, n);
        SetEvent(t); CloseHandle(t);
        if (!(j & 63)) Sleep(0);
    }
    return 0;
}
static int cmp_ll(const void *a, const void *b) { LONG64 x = *(const LONG64 *)a, y = *(const LONG64 *)b; return x < y ? -1 : x > y; }
/* one child: the median wake latency (us) of each target over `rounds`; churn: with the create/delete stress */
static void relay_run(BOOL mixed, const int *targets, int nt, int rounds, BOOL churn, LONG64 *median, LONG64 *worst, LONG64 *relay_ns_per_wake /* per target */, LONG64 *idle_ns_per_s, int nobj, LONG *threads)
{
    SECURITY_ATTRIBUTES inh = { sizeof inh, NULL, TRUE };
    HANDLE map = CreateFileMappingW(INVALID_HANDLE_VALUE, &inh, PAGE_READWRITE, 0, sizeof(relay_shm), NULL);
    relay_shm *s = map ? (relay_shm *)MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, 0) : NULL;
    HANDLE go_r, go_w, ack_r, ack_w; char n[64];
    CHECK(s && CreatePipe(&go_r, &go_w, &inh, 0) && CreatePipe(&ack_r, &ack_w, &inh, 0));
    if (!s) return;
    SetHandleInformation(go_w, HANDLE_FLAG_INHERIT, 0); SetHandleInformation(ack_r, HANDLE_FLAG_INHERIT, 0);
    s->mixed = mixed; s->n = nobj;
    for (int i = 0; i < nobj; i++) {
        if (mixed && (i & 1)) { rl_ev[i] = CreateEventW(&inh, FALSE, FALSE, NULL); s->inh[i] = (ULONG64)(ULONG_PTR)rl_ev[i]; }
        else { rl_name(n, sizeof n, GetCurrentProcessId(), "e", i); rl_ev[i] = CreateEventA(NULL, FALSE, FALSE, n); }
        CHECK(rl_ev[i] != NULL);
    }
    for (int i = 0; i < RL_EXTRA; i++) { rl_name(n, sizeof n, GetCurrentProcessId(), "x", i); rl_x[i] = CreateEventA(NULL, FALSE, FALSE, n); CHECK(rl_x[i] != NULL); }
    char args[128]; snprintf(args, sizeof args, "relay %p %p %p %lu", map, go_r, ack_w, (unsigned long)GetCurrentProcessId());
    DWORD ph = run(args, TRUE, NULL, 0);
    CloseHandle(go_r); CloseHandle(ack_w);
    HANDLE sig = NULL;
    if (churn) { s->churn = 1; rl_stop = 0; sig = CreateThread(NULL, 0, rl_signaller, NULL, 0, NULL); }
    LARGE_INTEGER t0; DWORD got; char c;
    if (idle_ns_per_s) {
        LONG idle = -2;
        if (!WriteFile(go_w, &idle, sizeof idle, &got, NULL) || !ReadFile(ack_r, &c, 1, &got, NULL) || c != 'i') { CHECK(!"relay child gone"); goto out; }
        *idle_ns_per_s = s->idle_ns;
    }
    static LONG64 lat[64];
    for (int k = 0; k < nt; k++) {
        int lost = 0;
        for (int r = 0; r < rounds && r < 64; r++) {
            LONG target = targets[k];
            if (!WriteFile(go_w, &target, sizeof target, &got, NULL) || !ReadFile(ack_r, &c, 1, &got, NULL) || c != 'r') { CHECK(!"relay child gone"); goto out; }
            Sleep(2);   /* the child is asleep in its wait by now */
            QueryPerformanceCounter(&t0); s->t0 = t0.QuadPart;
            SetEvent(rl_ev[target]);
            if (!ReadFile(ack_r, &c, 1, &got, NULL) || c != 'a') { CHECK(!"relay child gone"); goto out; }
            lat[r] = s->lat;
            if (s->lat < 0) lost++;
        }
        CHECK(lost == 0);   /* no lost wake-up */
        qsort(lat, rounds, sizeof *lat, cmp_ll);
        median[k] = lat[rounds / 2]; worst[k] = lat[rounds - 1];
    }
out:;
    LONG end = -1;
    WriteFile(go_w, &end, sizeof end, &got, NULL);
    if (sig) { rl_stop = 1; WaitForSingleObject(sig, INFINITE); CloseHandle(sig); }
    DWORD rc = finish(ph);
    if (rc) printf("relay child exit %lu\n", rc);
    CHECK(rc == 0);
    if (threads) *threads = s->relay_threads;
    for (int k = 0; k < nt && k < 4; k++) relay_ns_per_wake[k] = s->relay_ns[k] < 0 ? -1 : s->relay_ns[k] / rounds;
    CloseHandle(go_w); CloseHandle(ack_r);
    for (int i = 0; i < nobj; i++) CloseHandle(rl_ev[i]);
    for (int i = 0; i < RL_EXTRA; i++) CloseHandle(rl_x[i]);
    UnmapViewOfFile(s); CloseHandle(map);
}
/* relay threads that cannot start (run with TITANIA_TEST_HOOKS=1 TT_TEST_RELAY_STARTS=1: only the first one
 * does): the objects share the running relay up to its hard limit (127). Bug: they went into a group nobody
 * watched and their waiters never woke. */
static void test_relay_start_fails(void)
{
    LONG64 med[2], worst[2], cpu[2]; LONG thr = -1;
    static const int few[2] = { 40, 79 };
    relay_run(FALSE, few, 2, 9, FALSE, med, worst, cpu, NULL, 80, &thr);
    printf("relay wake latency, one relay thread allowed (median/worst us) 41st: %lld/%lld, 80th: %lld/%lld; %ld relay threads\n", med[0], worst[0], med[1], worst[1], (long)thr);
    CHECK(med[0] >= 0 && med[0] < 1000 && med[1] >= 0 && med[1] < 1000);
    CHECK(thr == 1);
}
/* no liveness token (run with TITANIA_TEST_HOOKS=1 TT_TEST_NO_TOKEN=5: the first five opens of the namespace's
 * "alive" file fail with EMFILE; each use tries twice). Bug: such a process still took page locks, and every other
 * process judged its live owner dead after one 50 ms wait (two holders). Now a named object fails cleanly and
 * leaves no name behind; the retry gets the token once the open works again. */
static void test_no_token(void)
{
    HANDLE l = CreateEventW(NULL, TRUE, FALSE, NULL);   /* unnamed: no page, no token needed */
    CHECK(l && SetEvent(l) && WaitForSingleObject(l, 0) == WAIT_OBJECT_0);
    SetLastError(0);
    HANDLE c = CreateEventW(NULL, TRUE, FALSE, L"TitaniaNoToken");
    DWORD ce = GetLastError();
    SetLastError(0);
    HANDLE o = OpenEventW(EVENT_ALL_ACCESS, FALSE, L"TitaniaNoToken");
    DWORD oe = GetLastError();
    SetLastError(0xDEAD);
    HANDLE n = CreateEventW(NULL, TRUE, FALSE, L"TitaniaNoToken");   /* one failed open, then the retry works */
    DWORD ne = GetLastError();
    printf("no token: create %p/%lu, open %p/%lu; then create %p/%lu\n", c, ce, o, oe, n, ne);
    CHECK(!c && ce == ERROR_TOO_MANY_OPEN_FILES);
    CHECK(!o && oe == ERROR_TOO_MANY_OPEN_FILES);
    CHECK(n && ne == 0);   /* 0, not ERROR_ALREADY_EXISTS: the failed create left nothing */
    CHECK(n && SetEvent(n) && WaitForSingleObject(n, 0) == WAIT_OBJECT_0);
    if (n) CloseHandle(n);
    CloseHandle(l);
}
static void test_many_shared(void)
{
    LONG64 med[4], worst[4], cpu[4], idle = -1;
    /* all named, opened in order: the child's relay holds them at positions 1, 127, 128 and 500 */
    static const int pos[4] = { 0, 126, 127, 499 };
    relay_run(FALSE, pos, 4, 15, FALSE, med, worst, cpu, &idle, 500, NULL);
    printf("relay wake latency (median/worst us) pos 1: %lld/%lld, 127: %lld/%lld, 128: %lld/%lld, 500: %lld/%lld; relay CPU per wake %lld/%lld/%lld/%lld ns, idle %lld ns/s\n",
           med[0], worst[0], med[1], worst[1], med[2], worst[2], med[3], worst[3], cpu[0], cpu[1], cpu[2], cpu[3], idle);
    for (int k = 0; k < 4; k++) CHECK(med[k] >= 0 && med[k] < 1000);
    /* bug (32-bit): the relay passed a 32-bit timespec where futex_waitv reads a 64-bit one, the wait failed at once
     * and the relay spun, walking all objects (2 ms of CPU per wake) */
    for (int k = 0; k < 4; k++) CHECK(cpu[k] < 500000);
    CHECK(idle < 100000);   /* bug: with more than 127 objects the relay walked them all every 10 ms */
    /* named and inherited: the 300th and the 500th */
    static const int t[2] = { 299, 499 };
    relay_run(TRUE, t, 2, 15, FALSE, med, worst, cpu, NULL, 500, NULL);
    printf("relay wake latency, named+inherited (median/worst us) 300th: %lld/%lld, 500th: %lld/%lld\n", med[0], worst[0], med[1], worst[1]);
    CHECK(med[0] >= 0 && med[0] < 1000 && med[1] >= 0 && med[1] < 1000);
    /* the same while both processes create, delete and signal other shared objects: no lost wake-ups */
    relay_run(TRUE, t, 2, 15, TRUE, med, worst, cpu, NULL, 500, NULL);
    printf("relay wake latency under create/delete churn (median/worst us) 300th: %lld/%lld, 500th: %lld/%lld\n", med[0], worst[0], med[1], worst[1]);
    /* 10000 objects: groups of 31 up to 32 relays, then up to 127 each: 80 relays, not 323 */
    static const int big[2] = { 4999, 9999 };
    LONG thr = -1;
    relay_run(FALSE, big, 2, 9, FALSE, med, worst, cpu, NULL, 10000, &thr);
    printf("relay wake latency with 10040 objects (median/worst us) 5000th: %lld/%lld, 10000th: %lld/%lld; %ld relay threads\n", med[0], worst[0], med[1], worst[1], (long)thr);
    CHECK(med[0] >= 0 && med[0] < 1000 && med[1] >= 0 && med[1] < 1000);
    CHECK(thr > 0 && thr <= 80);
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "child")) return child(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "relayfail")) {
        test_relay_start_fails();
        if (!fails) printf("SHARED RELAYFAIL OK\n");
        return fails;
    }
    if (argc > 1 && !strcmp(argv[1], "notoken")) {
        test_no_token();
        if (!fails) printf("SHARED NOTOKEN OK\n");
        return fails;
    }
    if (argc > 1 && !strcmp(argv[1], "xarch")) {   /* the child is the other architecture's shared.exe */
        char dir[MAX_PATH]; GetModuleFileNameA(NULL, dir, MAX_PATH); *strrchr(dir, '\\') = 0;
        snprintf(run_exe, sizeof run_exe, "%s\\..\\..\\%s\\tests\\shared.exe", dir, sizeof(void *) == 8 ? "build32" : "build");
        if (GetFileAttributesA(run_exe) == INVALID_FILE_ATTRIBUTES) { printf("FAIL: no %s\n", run_exe); return 1; }
    }
    SECURITY_ATTRIBUTES inh = { sizeof inh, NULL, TRUE };

    test_die_locked();

    if (*run_exe) {   /* named objects in both directions and creation orders, plain and under Global\ and Local\ */
        static const char *const pfx[] = { "", "Global\\", "Local\\" };
        for (int i = 0; i < 3; i++) {
            int rc = xa_a(pfx[i], TRUE);   /* we create, the other architecture opens */
            if (rc) printf("xarch '%s' created here: %d\n", pfx[i], rc);
            CHECK(rc == 0);
            char args[100]; snprintf(args, sizeof args, "xa a %s", *pfx[i] ? pfx[i] : "-");
            DWORD ph = run(args, FALSE, NULL, 0);
            rc = xa_b(pfx[i]);             /* the other architecture creates, we open */
            DWORD c = finish(ph);
            if (rc || c) printf("xarch '%s' created there: %d, child %lu\n", pfx[i], rc, c);
            CHECK(rc == 0 && c == 0);
        }
        /* the other architecture is killed while it changes a named event (holding its page lock, now and then):
         * the lock goes to the next locker, here */
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, L"TitaniaXArchToggle");
        unsigned seed = GetTickCount();
        for (int i = 0; i < 10 && ev; i++) {
            HANDLE cp = (HANDLE)(ULONG_PTR)run("toggle", FALSE, NULL, 0);
            seed = seed * 1103515245 + 12345;
            Sleep(150 + ((seed >> 16) & 31));
            CHECK(TerminateProcess(cp, 7) && WaitForSingleObject(cp, 10000) == WAIT_OBJECT_0);
            CloseHandle(cp);
            HANDLE t = CreateThread(NULL, 0, xa_setreset, ev, 0, NULL);
            DWORD tc = 1;
            CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &tc) && tc == 0);   /* never hangs */
            if (tc) { printf("xarch: the named event of a killed process hangs (round %d)\n", i); break; }
            CloseHandle(t);
        }
        CHECK(ev != NULL);
        CloseHandle(ev);
    }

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

    /* the child reads our memory through an inherited real handle to ourselves (a 32-bit reader cannot name a
     * 64-bit program's address) */
    if (!*run_exe) {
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

    if (!*run_exe) test_many_shared();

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

    if (!fails) printf(*run_exe ? "SHARED XARCH OK\n" : "SHARED OK\n");
    return fails;
}
