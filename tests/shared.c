/* Kernel objects shared between processes: inherited handles (events, semaphores, pipes),
 * handle lists, named mutexes/events/sections, abandoned mutexes, handle flags. The test starts
 * itself as the child; "shared.exe xarch" starts the other architecture's shared.exe instead. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <stdint.h>
#include <winternl.h>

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

/* ---- waitable timers and a private namespace between two processes (same or other architecture) ----
 * A creates a manual timer TM, an auto-reset timer TA, events R (B -> A) and Q (A -> B), an inheritable unnamed
 * timer TI, and a private namespace (alias "xa") holding the event "xa\Inst". B (child) opens them and checks the
 * names; A sets TM, TA (periodic, with a completion routine) and TI, B sees them fire; B sets TM, A sees it; A
 * cancels TA, B sees it stop; B sets TM and exits, A sees it fire after the setter ended.
 * Named timers were process-local (a SetWaitableTimer never woke another process: topic 161). */
static void xt_name(char *b, size_t n, const char *pfx, const char *kind) { snprintf(b, n, "%sTitaniaXTimer_%s", pfx, kind); }
static HANDLE xt_boundary(void)
{
    HANDLE bd = CreateBoundaryDescriptorW(L"TitaniaXBoundary", 0);
    BYTE sid[SECURITY_MAX_SID_SIZE]; DWORD sl = sizeof sid;
    if (!bd || !CreateWellKnownSid(WinWorldSid, NULL, sid, &sl) || !AddSIDToBoundaryDescriptor(&bd, sid)) return NULL;
    return bd;
}
static volatile LONG xt_apcs;
static void CALLBACK xt_apc(void *arg, DWORD lo, DWORD hi) { (void)lo; (void)hi; InterlockedIncrement((volatile LONG *)arg); }
static BOOL xt_due(HANDLE t, LONG ms, LONG period, PTIMERAPCROUTINE f, void *arg)
{
    LARGE_INTEGER d; d.QuadPart = -(LONGLONG)ms * 10000;
    return SetWaitableTimer(t, &d, period, f, arg, FALSE);
}
static int xt_a(const char *pfx, BOOL spawn_b)
{
    char nm[80], na[80], nr[80], nq[80];
    xt_name(nm, sizeof nm, pfx, "M"); xt_name(na, sizeof na, pfx, "A"); xt_name(nr, sizeof nr, pfx, "R"); xt_name(nq, sizeof nq, pfx, "Q");
    SECURITY_ATTRIBUTES inh = { sizeof inh, NULL, TRUE };
    HANDLE tm = CreateWaitableTimerA(NULL, TRUE, nm); if (!tm || GetLastError()) return 300;
    HANDLE ta = CreateWaitableTimerExA(NULL, na, 0, TIMER_ALL_ACCESS); if (!ta || GetLastError()) return 301;
    HANDLE r = CreateEventA(NULL, FALSE, FALSE, nr), q = CreateEventA(NULL, FALSE, FALSE, nq);
    if (!r || !q) return 302;
    HANDLE ti = CreateWaitableTimerW(&inh, FALSE, NULL); if (!ti) return 303;
    HANDLE bd = xt_boundary(); if (!bd) return 304;
    HANDLE ns = CreatePrivateNamespaceW(NULL, bd, L"xa"); if (!ns) return 305;
    HANDLE inst = CreateEventW(NULL, TRUE, TRUE, L"xa\\Inst"); if (!inst || GetLastError()) return 306;
    DWORD ph = 0;
    if (spawn_b) { char args[120]; snprintf(args, sizeof args, "xt b %s %p", *pfx ? pfx : "-", ti); ph = run(args, TRUE, NULL, 0); if (ph == 0xDEAD) return 307; }
    int rc = 0;
    xt_apcs = 0;
    if (WaitForSingleObject(r, 10000) != WAIT_OBJECT_0) rc = 308;                 /* B opened everything */
    else if (!xt_due(tm, 50, 0, NULL, NULL) || !xt_due(ta, 30, 30, xt_apc, (void *)&xt_apcs) || !xt_due(ti, 50, 0, NULL, NULL) || !SetEvent(q)) rc = 309;
    else {
        for (int i = 0; i < 300 && xt_apcs < 3; i++) SleepEx(10, TRUE);            /* our routine, whoever fires TA */
        if (xt_apcs < 3) rc = 310;
        else if (WaitForSingleObject(r, 10000) != WAIT_OBJECT_0) rc = 311;        /* B saw TM, 3 x TA and TI; set TM again */
        else if (WaitForSingleObject(tm, 0) != WAIT_TIMEOUT) rc = 312;            /* B's set reset it */
        else if (WaitForSingleObject(tm, 5000) != WAIT_OBJECT_0) rc = 313;        /* B's set fired here */
        else if (!CancelWaitableTimer(ta) || !SetEvent(q)) rc = 314;
        else if (WaitForSingleObject(r, 10000) != WAIT_OBJECT_0) rc = 315;        /* TA stayed quiet there; B set TM and ends */
    }
    if (spawn_b) { DWORD c = finish(ph); if (!rc && c) rc = (int)c; }
    if (!rc && WaitForSingleObject(tm, 5000) != WAIT_OBJECT_0) rc = 316;          /* set by a process that has ended */
    while (SleepEx(0, TRUE) == WAIT_IO_COMPLETION) {}
    CloseHandle(tm); CloseHandle(ta); CloseHandle(r); CloseHandle(q); CloseHandle(ti); CloseHandle(inst);
    ClosePrivateNamespace(ns, 0);
    DeleteBoundaryDescriptor(bd);
    return rc;
}
static int xt_b(const char *pfx, HANDLE ti)
{
    char nm[80], na[80], nr[80], nq[80], bad[80];
    xt_name(nm, sizeof nm, pfx, "M"); xt_name(na, sizeof na, pfx, "A"); xt_name(nr, sizeof nr, pfx, "R"); xt_name(nq, sizeof nq, pfx, "Q"); xt_name(bad, sizeof bad, pfx, "None");
    HANDLE r = NULL;
    for (int i = 0; i < 1000 && !r; i++) if (!(r = OpenEventA(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, nr))) Sleep(10);   /* A may start later */
    if (!r) return 320;
    HANDLE q = OpenEventA(SYNCHRONIZE, FALSE, nq); if (!q) return 321;
    HANDLE tm = OpenWaitableTimerA(TIMER_ALL_ACCESS, FALSE, nm); if (!tm) return 322;
    HANDLE ta = CreateWaitableTimerA(NULL, TRUE, na); if (!ta || GetLastError() != ERROR_ALREADY_EXISTS) return 323;   /* A's: still auto-reset */
    if (CreateEventA(NULL, FALSE, FALSE, nm) || GetLastError() != ERROR_INVALID_HANDLE) return 324;              /* one name, one type */
    if (OpenWaitableTimerA(TIMER_ALL_ACCESS, FALSE, nr) || GetLastError() != ERROR_INVALID_HANDLE) return 325;
    if (OpenWaitableTimerA(TIMER_ALL_ACCESS, FALSE, bad) || GetLastError() != ERROR_FILE_NOT_FOUND) return 326;
    if (WaitForSingleObject(tm, 0) != WAIT_TIMEOUT || WaitForSingleObject(ti, 0) != WAIT_TIMEOUT) return 327;
    /* A's private namespace: one creator; opened under our own alias */
    HANDLE bd = xt_boundary(); if (!bd) return 328;
    if (CreatePrivateNamespaceW(NULL, bd, L"nb") || GetLastError() != ERROR_ALREADY_EXISTS) return 329;
    HANDLE ns = OpenPrivateNamespaceW(bd, L"nb"); if (!ns) return 330;
    HANDLE inst = OpenEventW(SYNCHRONIZE, FALSE, L"nb\\Inst"); if (!inst || WaitForSingleObject(inst, 0) != WAIT_OBJECT_0) return 331;
    HANDLE i2 = CreateEventW(NULL, TRUE, FALSE, L"nb\\Inst"); if (!i2 || GetLastError() != ERROR_ALREADY_EXISTS) return 332;
    if (OpenEventW(SYNCHRONIZE, FALSE, L"Inst") || GetLastError() != ERROR_FILE_NOT_FOUND) return 333;          /* not in the plain namespace */
    if (CreateMutexW(NULL, FALSE, L"nb\\Inst") || GetLastError() != ERROR_INVALID_HANDLE) return 334;
    if (!SetEvent(r)) return 335;
    if (WaitForSingleObject(q, 10000) != WAIT_OBJECT_0) return 336;              /* A set TM, TA and TI */
    if (WaitForSingleObject(tm, 5000) != WAIT_OBJECT_0 || WaitForSingleObject(tm, 0) != WAIT_OBJECT_0) return 337;   /* manual: stays */
    for (int i = 0; i < 3; i++) if (WaitForSingleObject(ta, 5000) != WAIT_OBJECT_0) return 338;                     /* periodic */
    if (WaitForSingleObject(ti, 5000) != WAIT_OBJECT_0) return 339;              /* inherited */
    if (!xt_due(tm, 400, 0, NULL, NULL) || WaitForSingleObject(tm, 0) != WAIT_TIMEOUT) return 340;
    if (!SetEvent(r)) return 341;
    if (WaitForSingleObject(q, 10000) != WAIT_OBJECT_0) return 342;              /* A cancelled TA */
    WaitForSingleObject(ta, 0);                                                  /* an expiry before the cancel */
    if (WaitForSingleObject(ta, 300) != WAIT_TIMEOUT) return 343;
    if (!xt_due(tm, 300, 0, NULL, NULL)) return 344;
    if (!SetEvent(r)) return 345;
    CloseHandle(inst); CloseHandle(i2); ClosePrivateNamespace(ns, 0); DeleteBoundaryDescriptor(bd);
    return 0;   /* (the other handles end with the process) */
}

/* ---- boundary descriptors and private namespaces in one process ---- */
static void test_private_namespaces(void)
{
    BYTE sid[SECURITY_MAX_SID_SIZE], il[SECURITY_MAX_SID_SIZE]; DWORD sl = sizeof sid, ill = sizeof il;
    CHECK(CreateWellKnownSid(WinWorldSid, NULL, sid, &sl) && CreateWellKnownSid(WinMediumLabelSid, NULL, il, &ill));
    SetLastError(0);
    CHECK(CreateBoundaryDescriptorW(NULL, 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(CreateBoundaryDescriptorW(L"x", 0x10) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);   /* unknown flag */
    HANDLE bd = CreateBoundaryDescriptorW(L"TitaniaNsTest", 0), bd2 = CreateBoundaryDescriptorA("TitaniaNsTest", 0);
    CHECK(bd && bd2);
    BYTE badsid[12] = { 9, 1 };
    CHECK(!AddSIDToBoundaryDescriptor(&bd, badsid) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!AddSIDToBoundaryDescriptor(NULL, sid) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(AddSIDToBoundaryDescriptor(&bd, sid) && AddSIDToBoundaryDescriptor(&bd2, sid));
    CHECK(!AddIntegrityLabelToBoundaryDescriptor(&bd, sid) && GetLastError() == ERROR_INVALID_PARAMETER);    /* not a label */
    CHECK(CreatePrivateNamespaceW(NULL, NULL, L"p") == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(CreatePrivateNamespaceW(NULL, bd, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(OpenPrivateNamespaceW(bd, L"p") == NULL && GetLastError() == ERROR_FILE_NOT_FOUND);              /* none yet */
    HANDLE ns = CreatePrivateNamespaceW(NULL, bd, L"p");
    CHECK(ns && GetLastError() == 0);
    CHECK(CreatePrivateNamespaceA(NULL, bd2, "q") == NULL && GetLastError() == ERROR_ALREADY_EXISTS);    /* the same boundary */
    HANDLE e = CreateEventW(NULL, TRUE, FALSE, L"p\\obj"), plain = CreateEventW(NULL, TRUE, FALSE, L"obj");
    CHECK(e && plain && plain != e && GetLastError() == 0);   /* "obj" is another object */
    CHECK(SetEvent(e) && WaitForSingleObject(plain, 0) == WAIT_TIMEOUT);
    SetLastError(0xdeadbeef);   /* "alias\": no object name, as "Local\" (review 265b L2) */
    CHECK(!CreateEventW(NULL, TRUE, FALSE, L"p\\") && GetLastError() == ERROR_INVALID_NAME);
    HANDLE ns2 = OpenPrivateNamespaceA(bd2, "q");             /* a second alias in this process */
    CHECK(ns2 != NULL);
    HANDLE e2 = OpenEventW(SYNCHRONIZE, FALSE, L"q\\obj");
    CHECK(e2 && WaitForSingleObject(e2, 0) == WAIT_OBJECT_0);
    HANDLE s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, L"p\\sec");
    CHECK(s && GetLastError() == 0);
    HANDLE s2 = OpenFileMappingW(FILE_MAP_READ, FALSE, L"q\\sec"), s3 = OpenFileMappingW(FILE_MAP_READ, FALSE, L"sec");
    CHECK(s2 && !s3 && GetLastError() == ERROR_FILE_NOT_FOUND);
    /* another boundary (one more SID) is another namespace */
    HANDLE bd3 = CreateBoundaryDescriptorW(L"TitaniaNsTest", 0);
    CHECK(AddSIDToBoundaryDescriptor(&bd3, sid) && AddIntegrityLabelToBoundaryDescriptor(&bd3, il));
    CHECK(!AddIntegrityLabelToBoundaryDescriptor(&bd3, il) && GetLastError() == ERROR_INVALID_PARAMETER);   /* one label */
    HANDLE ns3 = CreatePrivateNamespaceW(NULL, bd3, L"r");
    CHECK(ns3 != NULL);
    CHECK(OpenEventW(SYNCHRONIZE, FALSE, L"r\\obj") == NULL && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(ClosePrivateNamespace(ns3, 0));
    CHECK(!ClosePrivateNamespace(ns3, 0) && GetLastError() == ERROR_INVALID_HANDLE);   /* closed */
    CHECK(!ClosePrivateNamespace(e, 0) && GetLastError() == ERROR_INVALID_HANDLE);     /* not a namespace */
    CHECK(!ClosePrivateNamespace(NULL, 0) && GetLastError() == ERROR_INVALID_HANDLE);
    /* PRIVATE_NAMESPACE_FLAG_DESTROY: nobody opens it any more, a new one can be made; its objects stay */
    CHECK(ClosePrivateNamespace(ns, PRIVATE_NAMESPACE_FLAG_DESTROY));
    CHECK(OpenPrivateNamespaceW(bd, L"p") == NULL && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(WaitForSingleObject(e, 0) == WAIT_OBJECT_0);
    HANDLE e3 = OpenEventW(SYNCHRONIZE, FALSE, L"q\\obj");   /* q: still open here */
    CHECK(e3 != NULL); CloseHandle(e3);
    HANDLE ns4 = CreatePrivateNamespaceW(NULL, bd, L"p");
    CHECK(ns4 != NULL);
    /* the new namespace starts empty (bug: it showed the destroyed one's objects); q is still the old one */
    SetLastError(0);
    CHECK(OpenEventW(SYNCHRONIZE, FALSE, L"p\\obj") == NULL && GetLastError() == ERROR_FILE_NOT_FOUND);
    HANDLE e4 = CreateEventW(NULL, TRUE, FALSE, L"p\\obj");
    CHECK(e4 && GetLastError() == 0 && WaitForSingleObject(e4, 0) == WAIT_TIMEOUT);
    e3 = OpenEventW(SYNCHRONIZE, FALSE, L"q\\obj");
    CHECK(e3 && WaitForSingleObject(e3, 0) == WAIT_OBJECT_0); CloseHandle(e3);
    /* ntdll: a namespace handle as RootDirectory */
    NTSTATUS (WINAPI *pNtCreateEvent)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, int, BOOLEAN) =
        (NTSTATUS (WINAPI *)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, int, BOOLEAN))(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateEvent");
    WCHAR ntn[] = L"nt"; UNICODE_STRING us = { 4, 6, ntn };
    OBJECT_ATTRIBUTES oa = { 0 }; oa.Length = sizeof oa; oa.RootDirectory = ns4; oa.ObjectName = &us;
    HANDLE ne = NULL;
    CHECK(pNtCreateEvent && pNtCreateEvent(&ne, EVENT_ALL_ACCESS, &oa, 0, TRUE) == 0 && ne);
    HANDLE ne2 = OpenEventW(SYNCHRONIZE, FALSE, L"p\\nt");
    CHECK(ne2 && WaitForSingleObject(ne2, 0) == WAIT_OBJECT_0);
    CloseHandle(ne); CloseHandle(ne2); CloseHandle(e4);
    CHECK(ClosePrivateNamespace(ns4, 0) && ClosePrivateNamespace(ns2, 0));
    /* no subdirectories but Global\, Local\, Session\<n>\: an unknown or closed alias is a missing path */
    static const WCHAR *const badn[] = { L"zz\\obj", L"q\\obj", L"Global\\zz\\obj" };
    for (int i = 0; i < 3; i++) {
        SetLastError(0);
        CHECK(OpenEventW(SYNCHRONIZE, FALSE, badn[i]) == NULL && GetLastError() == ERROR_PATH_NOT_FOUND);
        CHECK(CreateEventW(NULL, TRUE, FALSE, badn[i]) == NULL && GetLastError() == ERROR_PATH_NOT_FOUND);
        CHECK(CreateWaitableTimerW(NULL, TRUE, badn[i]) == NULL && GetLastError() == ERROR_PATH_NOT_FOUND);
        CHECK(CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, badn[i]) == NULL && GetLastError() == ERROR_PATH_NOT_FOUND);
        CHECK(OpenFileMappingW(FILE_MAP_READ, FALSE, badn[i]) == NULL && GetLastError() == ERROR_PATH_NOT_FOUND);
    }
    HANDLE gl = CreateEventW(NULL, TRUE, FALSE, L"Global\\TitaniaNsPlain");
    CHECK(gl != NULL); CloseHandle(gl);
    /* closed with CloseHandle: the hold goes too, the name is free again */
    HANDLE ns5 = CreatePrivateNamespaceW(NULL, bd, L"p");
    CHECK(ns5 && CloseHandle(ns5));
    HANDLE ns6 = CreatePrivateNamespaceW(NULL, bd, L"p");
    CHECK(ns6 && ClosePrivateNamespace(ns6, 0));
    CloseHandle(e); CloseHandle(e2); CloseHandle(plain); CloseHandle(s); CloseHandle(s2);
    DeleteBoundaryDescriptor(bd); DeleteBoundaryDescriptor(bd2); DeleteBoundaryDescriptor(bd3);
}

/* ---- ExTimerRundown: a timer whose completion routine targets a thread that ends is cancelled ---- */
static volatile LONG rd_apcs;
static DWORD WINAPI rd_setter(void *p) { return !xt_due((HANDLE)p, 40, 40, xt_apc, (void *)&rd_apcs); }
static DWORD WINAPI rd_setter_noapc(void *p) { return !xt_due((HANDLE)p, 40, 40, NULL, NULL); }
static void test_timer_rundown(void)
{
    HANDLE t = CreateWaitableTimerW(NULL, FALSE, L"TitaniaRundownA"), u = CreateWaitableTimerW(NULL, FALSE, NULL);
    HANDLE v = CreateWaitableTimerW(NULL, FALSE, L"TitaniaRundownB");
    CHECK(t && u && v);
    for (int i = 0; i < 3; i++) {
        HANDLE th = CreateThread(NULL, 0, i < 2 ? rd_setter : rd_setter_noapc, i == 1 ? u : i ? v : t, 0, NULL);
        DWORD c = 1;
        CHECK(th && WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &c) && c == 0);
        CloseHandle(th);
    }
    CHECK(WaitForSingleObject(t, 300) == WAIT_TIMEOUT);    /* named (shared) */
    CHECK(WaitForSingleObject(u, 300) == WAIT_TIMEOUT);    /* unnamed */
    CHECK(WaitForSingleObject(v, 300) == WAIT_OBJECT_0);   /* no routine: it runs on */
    CHECK(rd_apcs == 0);
    /* the process that set it ends: it stops here as well */
    CHECK(finish(run("rundown", FALSE, NULL, 0)) == 0);
    WaitForSingleObject(t, 0);
    CHECK(WaitForSingleObject(t, 300) == WAIT_TIMEOUT);
    CloseHandle(t); CloseHandle(u); CloseHandle(v);
}

/* ---- a late periodic timer (TITANIA_TEST_TIMER_LAG_MS in both holders): the next expiry one period after the
 * late one, no burst of back-to-back expiries (bug: due = now, which every holder saw due at once again) ---- */
#define LAG_PERIOD 40
typedef struct { volatile LONG n; LONG pad; LONGLONG start, freq, t[512]; } lag_shm;
static int lag_child(BOOL setter)
{
    HANDLE m = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, L"TitaniaLagShm");
    HANDLE go = OpenEventW(SYNCHRONIZE | EVENT_MODIFY_STATE, FALSE, L"TitaniaLagGo"), t;
    lag_shm *sh = m ? (lag_shm *)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0) : NULL;
    if (!sh || !go) return 130;
    if (setter) {   /* (the test process does not hold the timer: its timer thread is not late) */
        if (!(t = CreateWaitableTimerW(NULL, FALSE, L"TitaniaLagTimer"))) return 131;
        LARGE_INTEGER q; QueryPerformanceCounter(&q); sh->start = q.QuadPart;
        if (!xt_due(t, 20, LAG_PERIOD, NULL, NULL) || !SetEvent(go)) return 131;
    } else if (WaitForSingleObject(go, 10000) != WAIT_OBJECT_0 || !(t = OpenWaitableTimerW(TIMER_ALL_ACCESS, FALSE, L"TitaniaLagTimer"))) return 132;
    for (;;) {
        DWORD w = WaitForSingleObject(t, 20);
        LARGE_INTEGER q; QueryPerformanceCounter(&q);
        if (w == WAIT_OBJECT_0) { LONG i = InterlockedIncrement(&sh->n) - 1; if (i < 512) sh->t[i] = q.QuadPart; }
        if ((q.QuadPart - sh->start) * 1000 / sh->freq > 800) break;
    }
    if (setter) CancelWaitableTimer(t);
    return 0;
}
static int cmp_ll(const void *a, const void *b);
static void test_timer_lag(void)
{
    HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(lag_shm), L"TitaniaLagShm");
    HANDLE go = CreateEventW(NULL, TRUE, FALSE, L"TitaniaLagGo");
    lag_shm *sh = m ? (lag_shm *)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0) : NULL;
    CHECK(sh && go);
    if (!sh || !go) return;
    LARGE_INTEGER f; QueryPerformanceFrequency(&f); sh->freq = f.QuadPart;
    SetEnvironmentVariableA("TITANIA_TEST_TIMER_LAG_MS", "150");
    DWORD hold = run("lag hold", FALSE, NULL, 0), set = run("lag set", FALSE, NULL, 0);
    SetEnvironmentVariableA("TITANIA_TEST_TIMER_LAG_MS", NULL);
    CHECK(finish(set) == 0 && finish(hold) == 0);
    LONG n = sh->n < 512 ? sh->n : 512;
    qsort(sh->t, n, sizeof sh->t[0], cmp_ll);
    LONGLONG mingap = 1000;
    for (LONG i = 1; i < n; i++) { LONGLONG g = (sh->t[i] - sh->t[i - 1]) * 1000 / f.QuadPart; if (g < mingap) mingap = g; }
    /* 150 ms late at first, then every 40 ms until 800 ms: about 16 */
    if (n < 8 || n > 20 || mingap < LAG_PERIOD / 4) printf("late periodic timer: %ld expiries, closest %lld ms apart\n", (long)n, mingap);
    CHECK(n >= 8 && n <= 20 && mingap >= LAG_PERIOD / 4);
    UnmapViewOfFile(sh); CloseHandle(m); CloseHandle(go);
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
    if (!strcmp(mode, "lowfd") && argc >= 6) {   /* an inherited file (read from its start), event and pipe */
        char b[2]; DWORD n;
        if (!ReadFile(H(argv[3]), b, 2, &n, NULL) || n != 2 || memcmp(b, "MZ", 2)) return 70;
        if (!SetEvent(H(argv[4]))) return 71;
        if (!WriteFile(H(argv[5]), "lowfd", 5, &n, NULL) || n != 5) return 72;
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
    if (!strcmp(mode, "heir")) {   /* holds its inherited handles until the parent says quit */
        HANDLE q = OpenEventW(SYNCHRONIZE, FALSE, L"TitaniaHeirQuit");
        return q && WaitForSingleObject(q, 20000) == WAIT_OBJECT_0 ? 0 : 150;
    }
    if (!strcmp(mode, "heirprobe")) {   /* a third process: both names still there */
        HANDLE o = OpenMutexW(SYNCHRONIZE, FALSE, L"TitaniaHeirMutex");
        if (!o) return 151;
        SetLastError(0);
        HANDLE c = CreateMutexW(NULL, FALSE, L"TitaniaHeirMutex");
        if (!c || GetLastError() != ERROR_ALREADY_EXISTS) return 152;
        HANDLE x = OpenFileMappingW(FILE_MAP_READ, FALSE, L"TitaniaHeirSection");
        if (!x) return 153;
        HANDLE fx = OpenFileMappingW(FILE_MAP_READ, FALSE, L"TitaniaHeirFileSection");   /* only the heir holds it */
        const char *fp = fx ? (const char *)MapViewOfFile(fx, FILE_MAP_READ, 0, 0, 0) : NULL;
        if (!fp) return 154;
        if (strcmp(fp, "heir")) return 155;
        UnmapViewOfFile(fp);
        CloseHandle(o); CloseHandle(c); CloseHandle(x); CloseHandle(fx);
        return 0;
    }
    if (!strcmp(mode, "fsec")) {   /* the parent's named section of a file: same data both ways (test_file_sections) */
        HANDLE s = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, L"Local\\TitaniaFileSection");
        if (!s) return 160;
        volatile char *p = (volatile char *)MapViewOfFile(s, FILE_MAP_ALL_ACCESS, 0, 0, 0);
        if (!p || strcmp((const char *)p, "hello")) return 161;
        memcpy((char *)p + 64, "world", 6);
        for (int i = 0; i < 1000 && p[128] != '!'; i++) Sleep(10);   /* the parent's answer */
        if (p[128] != '!') return 162;
        SetLastError(0xdeadbeef);   /* Session\1\ and Local\ are one namespace (session 1); a second creator gets the section: the
                                     * file's, the creator's protection (PAGE_READWRITE: FILE_MAP_WRITE maps) */
        HANDLE g = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READONLY, 0, 0x1000, L"Session\\1\\TitaniaFileSection");
        if (!g || GetLastError() != ERROR_ALREADY_EXISTS) return 163;
        char *w = (char *)MapViewOfFile(g, FILE_MAP_WRITE, 0, 0, 0x1000);
        if (!w || strcmp(w + 64, "world")) return 164;
        w[200] = 'w';
        HANDLE r = OpenFileMappingW(FILE_MAP_READ, FALSE, L"TitaniaFileSection");   /* a read-only handle maps only for reading */
        SetLastError(0xdeadbeef);
        if (!r || MapViewOfFile(r, FILE_MAP_WRITE, 0, 0, 0) || GetLastError() != ERROR_ACCESS_DENIED) return 165;
        SetLastError(0xdeadbeef);   /* past the section */
        if (MapViewOfFile(s, FILE_MAP_READ, 0, 0x10000, 0) || GetLastError() != ERROR_ACCESS_DENIED) return 166;
        UnmapViewOfFile(w); UnmapViewOfFile((void *)p);
        CloseHandle(g); CloseHandle(r); CloseHandle(s);
        return 0;
    }
    if (!strcmp(mode, "fsecro")) {   /* a PAGE_READONLY section of a read-only file: no writable or executable views */
        HANDLE s = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, L"TitaniaFileSectionRO");
        if (!s) return 170;
        const char *p = (const char *)MapViewOfFile(s, FILE_MAP_READ, 0, 0, 0);
        if (!p || strcmp(p, "readonly")) return 171;
        SetLastError(0xdeadbeef);
        if (MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0) || GetLastError() != ERROR_ACCESS_DENIED) return 172;
        SetLastError(0xdeadbeef);
        if (MapViewOfFile(s, FILE_MAP_READ | FILE_MAP_EXECUTE, 0, 0, 0) || GetLastError() != ERROR_ACCESS_DENIED) return 173;
        char *c = (char *)MapViewOfFile(s, FILE_MAP_COPY, 0, 0, 0);   /* copy-on-write: ours only */
        if (!c) return 174;
        c[0] = 'R';
        if (p[0] != 'r') return 175;
        UnmapViewOfFile(c); UnmapViewOfFile(p); CloseHandle(s);
        return 0;
    }
    if (!strcmp(mode, "fsecx")) {   /* the parent's PAGE_EXECUTE_READWRITE pagefile section: its protection here (review 240 M1) */
        HANDLE s = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, L"TitaniaExecSection");
        if (!s) return 180;
        void *x = MapViewOfFile(s, FILE_MAP_READ | FILE_MAP_EXECUTE, 0, 0, 0);
        if (!x) return 181;
        HANDLE c = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READONLY, 0, 4096, L"TitaniaExecSection");
        if (!c || GetLastError() != ERROR_ALREADY_EXISTS) return 182;
        char *w = (char *)MapViewOfFile(c, FILE_MAP_WRITE, 0, 0, 0);
        if (!w) return 183;
        w[0] = 'X';
        UnmapViewOfFile(w); UnmapViewOfFile(x); CloseHandle(c); CloseHandle(s);
        return 0;
    }
    if (!strcmp(mode, "fsectype")) {   /* the parent's event and file section: one name, one type, across processes */
        SetLastError(0xdeadbeef);
        if (OpenFileMappingW(FILE_MAP_READ, FALSE, L"TitaniaFsecEvent") || GetLastError() != ERROR_INVALID_HANDLE) return 190;
        SetLastError(0xdeadbeef);
        if (CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, L"TitaniaFsecEvent") || GetLastError() != ERROR_INVALID_HANDLE) return 191;
        SetLastError(0xdeadbeef);
        if (OpenEventW(SYNCHRONIZE, FALSE, L"TitaniaFileSection") || GetLastError() != ERROR_INVALID_HANDLE) return 192;
        SetLastError(0xdeadbeef);
        if (CreateEventW(NULL, TRUE, FALSE, L"TitaniaFileSection") || GetLastError() != ERROR_INVALID_HANDLE) return 193;
        return 0;
    }
    /* ---- test_file_section_holders: who holds a file's named section, and who reaches the file through whom ---- */
    if (!strcmp(mode, "fsecdeadA") && argc >= 4) {   /* the creator: killed by the parent while B holds the name */
        HANDLE s = CreateFileMappingW(H(argv[3]), NULL, PAGE_READWRITE, 0, 0x1000, L"TitaniaFsecDead");
        if (!s || GetLastError()) return 200;
        char *p = (char *)MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0);
        if (!p) return 201;
        strcpy(p, "alive");
        HANDLE e = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"TitaniaFsecDeadA");
        if (!e || !SetEvent(e)) return 202;
        Sleep(INFINITE);
    }
    if (!strcmp(mode, "fsecdeadB")) {   /* a second holder: outlives the creator, sees the others' writes */
        HANDLE s = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, L"TitaniaFsecDead");
        if (!s) return 210;
        volatile char *p = (volatile char *)MapViewOfFile(s, FILE_MAP_ALL_ACCESS, 0, 0, 0);
        if (!p || strcmp((const char *)p, "alive")) return 211;
        strcpy((char *)p + 100, "B");
        HANDLE e = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"TitaniaFsecDeadB"), go = OpenEventW(SYNCHRONIZE, FALSE, L"TitaniaFsecDeadGo");
        if (!e || !go || !SetEvent(e)) return 212;
        if (WaitForSingleObject(go, 20000)) return 213;
        if (strcmp((const char *)p + 200, "C") || strcmp((const char *)p + 300, "parent")) return 214;
        return 0;
    }
    if (!strcmp(mode, "fsecthird")) {   /* a third process after the creator died: the file through B */
        HANDLE s = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, L"Session\\1\\TitaniaFsecDead");
        if (!s) return 220 + (GetLastError() == ERROR_FILE_NOT_FOUND);
        char *p = (char *)MapViewOfFile(s, FILE_MAP_ALL_ACCESS, 0, 0, 0);
        if (!p || strcmp(p, "alive") || strcmp(p + 100, "B")) return 222;
        strcpy(p + 200, "C");
        return 0;
    }
    if (!strcmp(mode, "fsecdup")) {   /* gets a file section by DuplicateHandle; the parent closes its handle first */
        HANDLE box = OpenFileMappingW(FILE_MAP_READ, FALSE, L"TitaniaFsecDupBox"), go = OpenEventW(SYNCHRONIZE, FALSE, L"TitaniaFsecDupGo");
        const volatile ULONG64 *b = box ? (const volatile ULONG64 *)MapViewOfFile(box, FILE_MAP_READ, 0, 0, 0) : NULL;
        if (!b || !go) return 230;
        if (WaitForSingleObject(go, 20000)) return 231;
        HANDLE s = (HANDLE)(ULONG_PTR)b[0];
        char *p = (char *)MapViewOfFile(s, FILE_MAP_ALL_ACCESS, 0, 0, 0);
        if (!p || strcmp(p, "dup")) return 232;
        strcpy(p + 64, "child");
        HANDLE o = OpenFileMappingW(FILE_MAP_READ, FALSE, L"TitaniaFsecDup");   /* the name: held by our duplicate */
        const char *q = o ? (const char *)MapViewOfFile(o, FILE_MAP_READ, 0, 0, 0) : NULL;
        if (!q || strcmp(q + 64, "child")) return 233;
        UnmapViewOfFile(q); UnmapViewOfFile(p); CloseHandle(o); CloseHandle(s);
        return 0;
    }
    if (!strcmp(mode, "fsecdieinit") && argc >= 4) {   /* dies in the creation (test hook): exit 77 */
        CreateFileMappingW(H(argv[3]), NULL, PAGE_READWRITE, 0, 0x1000, L"TitaniaDieFsecInit");
        return 240;
    }
    if (!strcmp(mode, "hammer")) { int r = die_hammer(); return r; }
    if (!strcmp(mode, "lag") && argc >= 4) return lag_child(!strcmp(argv[3], "set"));
    if (!strcmp(mode, "rundown")) {   /* sets the parent's timer with a routine, and ends */
        HANDLE t = OpenWaitableTimerW(TIMER_ALL_ACCESS, FALSE, L"TitaniaRundownA");
        return t && xt_due(t, 40, 40, xt_apc, (void *)&rd_apcs) ? 0 : 140;
    }
    if (!strcmp(mode, "xt") && argc >= 6) return xt_b(argv[4][0] == '-' ? "" : argv[4], H(argv[5]));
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
/* two creators of one name while the first is still initialising it (run with TITANIA_TEST_HOOKS=1
 * TT_TEST_NS_CREATE_DELAY=300: a creator waits 300 ms with its new name visible). The second gets the first's
 * object and ERROR_ALREADY_EXISTS. Bug: the name appeared before its creator locked it; the second creator took
 * the unlocked file for a dead process's leftover and initialised it too (both "created"), and the first waited
 * for its lock until the object was gone (tests/ntdll.c test_named_create_race: a NULL handle now and then). */
typedef struct { int kind; const WCHAR *name; HANDLE h; DWORD err; } nsr_slot;
static HANDLE nsr_create(int kind, const WCHAR *n)
{
    switch (kind) {
    case 0: return CreateWaitableTimerW(NULL, TRUE, n);
    case 1: return CreateEventW(NULL, TRUE, FALSE, n);
    case 2: return CreateMutexW(NULL, FALSE, n);
    case 3: return CreateSemaphoreW(NULL, 0, 4, n);
    default: return CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, n);
    }
}
static DWORD WINAPI nsr_thread(void *p)
{
    nsr_slot *r = p;
    SetLastError(99);
    r->h = nsr_create(r->kind, r->name);
    r->err = GetLastError();
    return 0;
}
static void test_ns_create_race(void)
{
    static const WCHAR *const names[] = { L"TitaniaNsRaceTimer", L"TitaniaNsRaceEvent", L"TitaniaNsRaceMutex", L"TitaniaNsRaceSem", L"TitaniaNsRaceSection" };
    for (int k = 0; k < 5; k++) {
        nsr_slot r[2] = { { k, names[k], NULL, 99 }, { k, names[k], NULL, 99 } };
        HANDLE t0 = CreateThread(NULL, 0, nsr_thread, &r[0], 0, NULL);
        Sleep(100);   /* the first creator now waits with its name visible */
        HANDLE t1 = CreateThread(NULL, 0, nsr_thread, &r[1], 0, NULL);
        DWORD w0 = WaitForSingleObject(t0, 3000), w1 = WaitForSingleObject(t1, 3000);
        printf("ns create race %d: first %p/%lu, second %p/%lu\n", k, r[0].h, r[0].err, r[1].h, r[1].err);
        CHECK(w0 == WAIT_OBJECT_0 && w1 == WAIT_OBJECT_0);   /* never hangs */
        CHECK(r[0].h && r[0].err == 0);
        CHECK(r[1].h && r[1].err == ERROR_ALREADY_EXISTS);
        if (r[0].h && r[1].h) {   /* one object */
            if (k == 0) {
                LARGE_INTEGER due; due.QuadPart = -1;
                CHECK(SetWaitableTimer(r[1].h, &due, 0, NULL, NULL, FALSE) && WaitForSingleObject(r[0].h, 2000) == WAIT_OBJECT_0);
            } else if (k == 1) CHECK(SetEvent(r[1].h) && WaitForSingleObject(r[0].h, 0) == WAIT_OBJECT_0);
            else if (k == 2) CHECK(WaitForSingleObject(r[1].h, 0) == WAIT_OBJECT_0 && ReleaseMutex(r[0].h));   /* owned through one, released through the other */
            else if (k == 3) CHECK(ReleaseSemaphore(r[1].h, 1, NULL) && WaitForSingleObject(r[0].h, 0) == WAIT_OBJECT_0);
            else {
                volatile LONG *a = MapViewOfFile(r[0].h, FILE_MAP_ALL_ACCESS, 0, 0, 0), *b = MapViewOfFile(r[1].h, FILE_MAP_ALL_ACCESS, 0, 0, 0);
                CHECK(a && b);
                if (a && b) { a[0] = 0x5EC7; CHECK(b[0] == 0x5EC7); }
                if (a) UnmapViewOfFile((void *)a);
                if (b) UnmapViewOfFile((void *)b);
            }
        }
        for (int i = 0; i < 2; i++) if (r[i].h) CloseHandle(r[i].h);
        CloseHandle(t0); CloseHandle(t1);
    }
}
/* an inherited handle keeps the name: a launcher creates an inheritable named mutex and section, starts the game
 * and closes its handles (exits); a third process still opens both by name and CreateMutex reports
 * ERROR_ALREADY_EXISTS. Bug: the child's handle shared the parent's open file description, so the parent's close
 * dropped the child's hold too and removed the name. */
static void test_inherited_name(void)
{
    SECURITY_ATTRIBUTES inh = { sizeof inh, NULL, TRUE };
    HANDLE quit = CreateEventW(NULL, TRUE, FALSE, L"TitaniaHeirQuit");
    HANDLE m = CreateMutexW(&inh, FALSE, L"TitaniaHeirMutex");
    HANDLE x = CreateFileMappingW(INVALID_HANDLE_VALUE, &inh, PAGE_READWRITE, 0, 4096, L"TitaniaHeirSection");
    /* a file-backed one too: the heir gets the file and a hold on the name of its own (bug: file-backed sections kept
     * their name process-private) */
    WCHAR tmp[MAX_PATH], fn[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp); GetTempFileNameW(tmp, L"fsh", 0, fn);
    HANDLE f = CreateFileW(fn, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    DWORD n = 0;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, "heir", 5, &n, NULL) && n == 5);
    HANDLE fx = CreateFileMappingW(f, &inh, PAGE_READWRITE, 0, 0, L"TitaniaHeirFileSection");
    CloseHandle(f);   /* (deleted now: reached by its inode, not its path) */
    CHECK(quit && m && x && fx);
    if (!quit || !m || !x || !fx) return;
    DWORD heir = run("heir", TRUE, NULL, 0);
    CHECK(heir != 0xDEAD);
    CloseHandle(m); CloseHandle(x); CloseHandle(fx);   /* our last handles: the heir's keep the names */
    DWORD probe = finish(run("heirprobe", FALSE, NULL, 0));
    printf("inherited name: probe %lu\n", probe);
    CHECK(probe == 0);
    SetEvent(quit);
    CHECK(finish(heir) == 0);
    SetLastError(0);   /* now nobody holds them: the names are gone */
    CHECK(!OpenMutexW(SYNCHRONIZE, FALSE, L"TitaniaHeirMutex") && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(!OpenFileMappingW(FILE_MAP_READ, FALSE, L"TitaniaHeirSection") && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0);
    CHECK(!OpenFileMappingW(FILE_MAP_READ, FALSE, L"TitaniaHeirFileSection") && GetLastError() == ERROR_FILE_NOT_FOUND);
    CloseHandle(quit);
}
/* ---- named sections of files (topic 244) ----
 * Bug: CreateFileMapping(file, ..., name) made a section private to its process: OpenFileMapping failed even there, and
 * another process could not open it. Now the name is in the shared namespace like a pagefile section's; the other
 * process maps the same file (its page cache: views see each other's writes). Titania's namespace holds are flocks on
 * its own files, never on the program's: /proc/locks shows no lock on the file. */
static BOOL inode_locked(HANDLE f)
{
    BY_HANDLE_FILE_INFORMATION fi;
    if (!GetFileInformationByHandle(f, &fi)) return TRUE;
    unsigned long long ino = ((unsigned long long)fi.nFileIndexHigh << 32) | fi.nFileIndexLow;
    HANDLE l = CreateFileA("Z:\\proc\\locks", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (l == INVALID_HANDLE_VALUE) { printf("no /proc/locks (%lu)\n", GetLastError()); return TRUE; }
    static char buf[1 << 18];
    DWORD n = 0, tot = 0;
    while (tot < sizeof buf - 1 && ReadFile(l, buf + tot, sizeof buf - 1 - tot, &n, NULL) && n) tot += n;
    buf[tot] = 0; CloseHandle(l);
    for (char *line = buf; line && *line;) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = 0;
        /* "1: FLOCK  ADVISORY  WRITE 4242 00:1f:12345 0 EOF": the inode is the device token's third part */
        for (char *t = strtok(line, " "); t; t = strtok(NULL, " ")) {
            char *c1 = strchr(t, ':'), *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
            if (c1 && c2 && c1 != t && !strchr(c2 + 1, ':') && c2[1] && strtoull(c2 + 1, NULL, 10) == ino) return TRUE;
        }
        line = nl ? nl + 1 : NULL;
    }
    return FALSE;
}
static void test_file_sections(void)
{
    WCHAR tmp[MAX_PATH], fn[MAX_PATH], fro[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp); GetTempFileNameW(tmp, L"fsc", 0, fn); GetTempFileNameW(tmp, L"fsr", 0, fro);
    HANDLE f = CreateFileW(fn, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f == INVALID_HANDLE_VALUE) return;
    SetFilePointer(f, 0x2000, NULL, FILE_BEGIN); SetEndOfFile(f);
    /* bad names: no section */
    SetLastError(0xdeadbeef);
    CHECK(!OpenFileMappingW(FILE_MAP_READ, FALSE, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!OpenFileMappingW(FILE_MAP_READ, FALSE, L"") && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!OpenFileMappingW(FILE_MAP_READ, FALSE, L"TitaniaFileSection") && GetLastError() == ERROR_FILE_NOT_FOUND);
    /* a size past the file grows it (PAGE_READWRITE): 0x3000 */
    SetLastError(0xdeadbeef);
    HANDLE s = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 0x3000, L"Local\\TitaniaFileSection");
    CHECK(s && GetLastError() == ERROR_SUCCESS);
    if (!s) { CloseHandle(f); return; }
    CHECK(GetFileSize(f, NULL) == 0x3000);
    char *p = (char *)MapViewOfFile(s, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    CHECK(p != NULL);
    if (!p) { CloseHandle(s); CloseHandle(f); return; }
    strcpy(p, "hello");
    /* the same process: OpenFileMapping finds it (the same data); a second creator gets it, whatever its file and size */
    HANDLE o = OpenFileMappingW(FILE_MAP_READ, FALSE, L"TitaniaFileSection");
    const char *q = o ? (const char *)MapViewOfFile(o, FILE_MAP_READ, 0, 0, 0) : NULL;
    CHECK(q && q != p && !strcmp(q, "hello"));
    p[0x2FFF] = 'e';
    CHECK(q && q[0x2FFF] == 'e');   /* the last byte of the section, written through the other view */
    SetLastError(0xdeadbeef);
    HANDLE s2 = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x1000, L"Session\\1\\TitaniaFileSection");
    CHECK(s2 && GetLastError() == ERROR_ALREADY_EXISTS);
    char *p2 = s2 ? (char *)MapViewOfFile(s2, FILE_MAP_WRITE, 0, 0, 0x3000) : NULL;   /* its size is the section's */
    CHECK(p2 && !strcmp(p2, "hello"));
    if (p2) UnmapViewOfFile(p2);
    CloseHandle(s2);
    /* one name, one type (in this process) */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, L"TitaniaFsecEvent");
    CHECK(ev != NULL);
    SetLastError(0xdeadbeef);
    CHECK(!CreateEventW(NULL, TRUE, FALSE, L"TitaniaFileSection") && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 0, L"TitaniaFsecEvent") && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!OpenFileMappingW(FILE_MAP_READ, FALSE, L"TitaniaFsecEvent") && GetLastError() == ERROR_INVALID_HANDLE);
    /* ... and across processes */
    DWORD c = finish(run("fsectype", FALSE, NULL, 0));
    if (c) printf("fsectype child exit %lu\n", c);
    CHECK(c == 0);
    CloseHandle(ev);
    /* another process: our data there, its writes here, both ways while both map it */
    HANDLE ch = (HANDLE)(ULONG_PTR)run("fsec", FALSE, NULL, 0);
    CHECK(ch != (HANDLE)0xDEAD);
    for (int i = 0; i < 1000 && strcmp(p + 64, "world"); i++) Sleep(10);
    CHECK(!strcmp(p + 64, "world"));
    CHECK(!inode_locked(f));   /* the file of a section another process holds: no lock of ours on it */
    p[128] = '!';
    c = finish((DWORD)(ULONG_PTR)ch);
    if (c) printf("fsec child exit %lu\n", c);
    CHECK(c == 0);
    CHECK(p[200] == 'w');   /* its second creator's writable view */
    /* the file has the data (the page cache of the one inode) */
    char rb[8] = { 0 }; DWORD n = 0;
    SetFilePointer(f, 64, NULL, FILE_BEGIN);
    CHECK(ReadFile(f, rb, 6, &n, NULL) && n == 6 && !strcmp(rb, "world"));
    /* the name goes with the last handle, the views stay (Windows; Wine's virtual.c tests) */
    UnmapViewOfFile(q); CloseHandle(o);
    CloseHandle(s);
    SetLastError(0xdeadbeef);
    CHECK(!OpenFileMappingW(FILE_MAP_READ, FALSE, L"TitaniaFileSection") && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(!strcmp(p, "hello") && p[0x2FFF] == 'e');
    SetLastError(0xdeadbeef);   /* a new section of the name (bug check: no leftover of the old one) */
    s = CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 0x1000, L"TitaniaFileSection");
    CHECK(s && GetLastError() == ERROR_SUCCESS);
    SetLastError(0xdeadbeef);
    CHECK(s && !MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0) && GetLastError() == ERROR_ACCESS_DENIED);   /* its own protection */
    CloseHandle(s);
    UnmapViewOfFile(p);
    CHECK(!inode_locked(f));
    CloseHandle(f);
    /* a read-only file and section in another process: no writable or executable views, copy-on-write ones stay private */
    HANDLE w = CreateFileW(fro, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(w != INVALID_HANDLE_VALUE && WriteFile(w, "readonly", 9, &n, NULL));
    CloseHandle(w);
    HANDLE r = CreateFileW(fro, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    SetLastError(0xdeadbeef);
    CHECK(!CreateFileMappingW(r, NULL, PAGE_READWRITE, 0, 0, L"TitaniaFileSectionRO") && GetLastError() == ERROR_ACCESS_DENIED);   /* (and no name left behind) */
    SetLastError(0xdeadbeef);
    CHECK(!OpenFileMappingW(FILE_MAP_READ, FALSE, L"TitaniaFileSectionRO") && GetLastError() == ERROR_FILE_NOT_FOUND);
    HANDLE rs = CreateFileMappingW(r, NULL, PAGE_READONLY, 0, 0, L"TitaniaFileSectionRO");
    CHECK(rs != NULL);
    CloseHandle(r);
    c = finish(run("fsecro", FALSE, NULL, 0));
    if (c) printf("fsecro child exit %lu\n", c);
    CHECK(c == 0);
    CloseHandle(rs);
    DeleteFileW(fro);
    /* a long name (hashed in the namespace) with spaces and slashes */
    WCHAR longn[300];
    for (int i = 0; i < 299; i++) longn[i] = i % 7 == 3 ? L' ' : i % 11 == 5 ? L'/' : L'a' + i % 26;
    longn[299] = 0;
    GetTempFileNameW(tmp, L"fsl", 0, fn);
    f = CreateFileW(fn, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    SetLastError(0xdeadbeef);   /* an empty file without a size: ERROR_FILE_INVALID, the name stays free */
    CHECK(!CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 0, longn) && GetLastError() == ERROR_FILE_INVALID);
    SetLastError(0xdeadbeef);
    CHECK(!OpenFileMappingW(FILE_MAP_READ, FALSE, longn) && GetLastError() == ERROR_FILE_NOT_FOUND);
    s = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 1, longn);   /* one byte */
    o = OpenFileMappingW(FILE_MAP_WRITE, FALSE, longn);
    CHECK(s && o);
    p = o ? (char *)MapViewOfFile(o, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    CHECK(p != NULL);
    if (p) { p[0] = 'z'; UnmapViewOfFile(p); }
    CloseHandle(o); CloseHandle(s); CloseHandle(f);
    /* PAGE_EXECUTE_READWRITE pagefile section: another process maps it executable, and a second creator with
     * PAGE_READONLY gets it writable (review 240 M1: the opener's and the second creator's protections were taken) */
    HANDLE xs = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 0, 4096, L"TitaniaExecSection");
    CHECK(xs != NULL);
    c = finish(run("fsecx", FALSE, NULL, 0));
    if (c) printf("fsecx child exit %lu\n", c);
    CHECK(c == 0);
    p = xs ? (char *)MapViewOfFile(xs, FILE_MAP_READ, 0, 0, 0) : NULL;
    CHECK(p && p[0] == 'X');
    if (p) UnmapViewOfFile(p);
    CloseHandle(xs);
}
/* review 244 L2/L4: a creator killed with TerminateProcess while another process holds the name, a third process that
 * reaches the file through that non-creator holder, a cross-process DuplicateHandle, and a creator that dies while it
 * initialises the record */
static void test_file_section_holders(void)
{
    WCHAR tmp[MAX_PATH], fn[MAX_PATH];
    char a[96];
    GetTempPathW(MAX_PATH, tmp); GetTempFileNameW(tmp, L"fsd", 0, fn);
    SECURITY_ATTRIBUTES inh = { sizeof inh, NULL, TRUE };
    HANDLE f = CreateFileW(fn, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, &inh, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f == INVALID_HANDLE_VALUE) return;
    HANDLE ea = CreateEventW(NULL, TRUE, FALSE, L"TitaniaFsecDeadA"), eb = CreateEventW(NULL, TRUE, FALSE, L"TitaniaFsecDeadB"), go = CreateEventW(NULL, TRUE, FALSE, L"TitaniaFsecDeadGo");
    snprintf(a, sizeof a, "fsecdeadA %p", (void *)f);
    HANDLE pa = (HANDLE)(ULONG_PTR)run(a, TRUE, NULL, 0);
    CHECK(pa != (HANDLE)0xDEAD && WaitForSingleObject(ea, 20000) == WAIT_OBJECT_0);
    HANDLE pb = (HANDLE)(ULONG_PTR)run("fsecdeadB", FALSE, NULL, 0);
    CHECK(pb != (HANDLE)0xDEAD && WaitForSingleObject(eb, 20000) == WAIT_OBJECT_0);
    /* the creator dies without closing anything: its entry in the holder list stays, stale */
    CHECK(TerminateProcess(pa, 9) && WaitForSingleObject(pa, 20000) == WAIT_OBJECT_0);
    CloseHandle(pa);
    /* (b) a third process reaches the file through B, the only live holder (bug class: only /proc/self was tried) */
    DWORD c = finish(run("fsecthird", FALSE, NULL, 0));
    if (c) printf("fsecthird child exit %lu\n", c);
    CHECK(c == 0);
    /* (a) and this process: past two dead entries (A killed, the third process exited) to B */
    HANDLE s = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, L"TitaniaFsecDead");
    char *p = s ? (char *)MapViewOfFile(s, FILE_MAP_ALL_ACCESS, 0, 0, 0) : NULL;
    CHECK(p && !strcmp(p, "alive") && !strcmp(p + 100, "B") && !strcmp(p + 200, "C"));
    if (p) strcpy(p + 300, "parent");
    SetEvent(go);
    c = finish((DWORD)(ULONG_PTR)pb);
    if (c) printf("fsecdeadB child exit %lu\n", c);
    CHECK(c == 0);
    /* B gone: we are the last holder; with our handle the name goes, a new creator gets a fresh section */
    if (p) UnmapViewOfFile(p);
    if (s) CloseHandle(s);
    SetLastError(0xdeadbeef);
    CHECK(!OpenFileMappingW(FILE_MAP_READ, FALSE, L"TitaniaFsecDead") && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0xdeadbeef);
    s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x1000, L"TitaniaFsecDead");
    CHECK(s && GetLastError() == ERROR_SUCCESS);
    p = s ? (char *)MapViewOfFile(s, FILE_MAP_READ, 0, 0, 0) : NULL;
    CHECK(p && !p[0] && !p[100]);   /* zero-filled: not the old file's data */
    if (p) UnmapViewOfFile(p);
    CloseHandle(s);
    CloseHandle(ea); CloseHandle(eb); CloseHandle(go);

    /* (c) DuplicateHandle of a file section into another process: the source closes, the duplicate keeps the
     * section and its name (hbroker's export of the file and a hold of its own) */
    SetFilePointer(f, 0, NULL, FILE_BEGIN);
    DWORD n; CHECK(WriteFile(f, "dup", 4, &n, NULL));
    s = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 0x1000, L"TitaniaFsecDup");
    p = s ? (char *)MapViewOfFile(s, FILE_MAP_READ, 0, 0, 0) : NULL;
    CHECK(p && !strcmp(p, "dup"));
    HANDLE box = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, L"TitaniaFsecDupBox");
    ULONG64 *b = box ? (ULONG64 *)MapViewOfFile(box, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    HANDLE dgo = CreateEventW(NULL, TRUE, FALSE, L"TitaniaFsecDupGo");
    CHECK(b && dgo);
    HANDLE pd = (HANDLE)(ULONG_PTR)run("fsecdup", FALSE, NULL, 0), hc = NULL;
    CHECK(pd != (HANDLE)0xDEAD && DuplicateHandle(GetCurrentProcess(), s, pd, &hc, 0, FALSE, DUPLICATE_SAME_ACCESS) && hc);
    if (b) b[0] = (ULONG64)(ULONG_PTR)hc;
    CloseHandle(s);   /* before the child uses its duplicate */
    SetEvent(dgo);
    c = finish((DWORD)(ULONG_PTR)pd);
    if (c) printf("fsecdup child exit %lu\n", c);
    CHECK(c == 0);
    CHECK(p && !strcmp(p + 64, "child"));   /* its write, through our view of the one file */
    SetLastError(0xdeadbeef);
    CHECK(!OpenFileMappingW(FILE_MAP_READ, FALSE, L"TitaniaFsecDup") && GetLastError() == ERROR_FILE_NOT_FOUND);   /* every handle closed */
    if (p) UnmapViewOfFile(p);
    if (b) UnmapViewOfFile(b);
    CloseHandle(box); CloseHandle(dgo);

    /* a creator that dies while it initialises the record (L2: an opener blocked on the creator's lock then took the
     * resized record without its mode or magic for a 4 KiB zero-filled pagefile section): every open fails with
     * ERROR_FILE_NOT_FOUND, also the ones that waited for the dead creator, and the name is free afterwards */
    snprintf(a, sizeof a, "fsecdieinit %p", (void *)f);
    HANDLE pi = (HANDLE)(ULONG_PTR)run(a, TRUE, NULL, 0);
    CHECK(pi != (HANDLE)0xDEAD);
    BOOL blocked = FALSE, wrong = FALSE;
    for (DWORD t0 = GetTickCount(); pi != (HANDLE)0xDEAD && GetTickCount() - t0 < 20000;) {
        BOOL dead = WaitForSingleObject(pi, 0) == WAIT_OBJECT_0;
        DWORD t1 = GetTickCount();
        SetLastError(0xdeadbeef);
        HANDLE o = OpenFileMappingW(FILE_MAP_READ, FALSE, L"TitaniaDieFsecInit");
        if (GetTickCount() - t1 >= 200) blocked = TRUE;   /* waited for the creator */
        if (o || GetLastError() != ERROR_FILE_NOT_FOUND) { wrong = TRUE; if (o) CloseHandle(o); break; }
        if (dead) break;
    }
    CHECK(!wrong);
    if (!blocked) printf("fsecdieinit: no open waited for the creator (slow start), the L2 race was not exercised\n");
    c = finish((DWORD)(ULONG_PTR)pi);
    CHECK(c == 77);
    SetLastError(0xdeadbeef);
    CHECK(!OpenFileMappingW(FILE_MAP_READ, FALSE, L"TitaniaDieFsecInit") && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0xdeadbeef);
    s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x2000, L"TitaniaDieFsecInit");
    CHECK(s && GetLastError() == ERROR_SUCCESS);
    p = s ? (char *)MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0x2000) : NULL;   /* its own size, not the dead record's */
    CHECK(p != NULL);
    if (p) UnmapViewOfFile(p);
    CloseHandle(s);
    CloseHandle(f);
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

/* run with a descriptor limit of 1024 (ulimit -n: soft and hard, so the runtime cannot raise it): bug 269, every
 * inherited handle was lost there (the copies passed to the child wanted descriptors from 1024 up), and WiX Burn's
 * clean-room child, reading the file handle it inherits, failed with ERROR_INVALID_HANDLE */
static void test_low_fd_limit(void)
{
    SECURITY_ATTRIBUTES inh = { sizeof inh, NULL, TRUE };
    WCHAR self[MAX_PATH]; GetModuleFileNameW(NULL, self, MAX_PATH);
    HANDLE f = CreateFileW(self, GENERIC_READ, FILE_SHARE_READ, &inh, OPEN_EXISTING, 0, NULL), e = CreateEventW(&inh, TRUE, FALSE, NULL), rd, wr;
    CHECK(f != INVALID_HANDLE_VALUE && e && CreatePipe(&rd, &wr, &inh, 0));
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    char args[128]; snprintf(args, sizeof args, "lowfd %p %p %p", f, e, wr);
    DWORD rc = finish(run(args, TRUE, NULL, 0));
    if (rc) printf("lowfd child exit %lu\n", rc);
    CHECK(rc == 0);
    CloseHandle(wr);
    char b[8] = { 0 }; DWORD n = 0;
    CHECK(WaitForSingleObject(e, 0) == WAIT_OBJECT_0);
    CHECK(ReadFile(rd, b, sizeof b - 1, &n, NULL) && n == 5 && !strcmp(b, "lowfd"));
    CloseHandle(f); CloseHandle(e); CloseHandle(rd);
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "child")) return child(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "relayfail")) {
        test_relay_start_fails();
        if (!fails) printf("SHARED RELAYFAIL OK\n");
        return fails;
    }
    if (argc > 1 && !strcmp(argv[1], "nsrace")) {
        test_ns_create_race();
        if (!fails) printf("SHARED NSRACE OK\n");
        return fails;
    }
    if (argc > 1 && !strcmp(argv[1], "lowfd")) {
        test_low_fd_limit();
        if (!fails) printf("SHARED LOWFD OK\n");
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
        for (int i = 0; i < 3; i++) {   /* timers and a private namespace: we create, the other architecture opens */
            int rc = xt_a(pfx[i], TRUE);
            if (rc) printf("xarch timers '%s': %d\n", pfx[i], rc);
            CHECK(rc == 0);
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

    if (!*run_exe) {
        test_private_namespaces();
        test_timer_rundown();
        test_timer_lag();
        test_inherited_name();
        test_file_sections();
        test_file_section_holders();
        int rc = xt_a("", TRUE);   /* timers and a private namespace with a child of this architecture */
        if (rc) printf("timers: %d\n", rc);
        CHECK(rc == 0);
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
