/* A program with many handles (H-1). Windows 11 10.0.26100 gives a process 16.7 million of them (sweep117 q1440.handles.setup:
 * 16711557); Titania's table was full after 65513: CreateEvent NULL, error 8. A handle beyond the first 65536 is one like any other.
 *   (no argument)  a quarter of a million events, the handles at the edges of the table's blocks, closing and opening again,
 *                  a child that inherits, lists and duplicates handles beyond the first 65536, WSACleanup
 *   threads        eight threads open and close beyond the first 65536, a ninth looks at all of them meanwhile
 *   full N         the table ends at N handles (TT_TEST_HANDLE_BLOCKS, tests/run_tests.sh)
 *   inherit        more than 4096 inheritable handles reach a child, and a grandchild through PROC_THREAD_ATTRIBUTE_PARENT_PROCESS
 *   lookup         a loop of the calls that look a handle up, for measuring (no test) */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS_;
static volatile LONG fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); InterlockedIncrement(&fails); } } while (0)
#define IDX(h) ((ULONG)((ULONG_PTR)(h) / 4))
enum { BLOCK = 65536, STRIPES = 64 };

static NTSTATUS_ (WINAPI *pQSI)(ULONG, void *, ULONG, ULONG *);
static NTSTATUS_ (WINAPI *pQIP)(HANDLE, ULONG, void *, ULONG, ULONG *);
static NTSTATUS_ (WINAPI *pQueryObject)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef struct { void *Object; ULONG_PTR Pid, Handle; ULONG Access; USHORT Trace, Type; ULONG Attributes, Reserved; } ENTRY64;
typedef struct { ULONG_PTR Count, Reserved; ENTRY64 e[1]; } LIST64;
typedef struct { ULONG_PTR Handle, Handles, Pointers; ULONG Access, Type, Attributes, Reserved; } ENTRY51;
typedef struct { ULONG_PTR Count, Reserved; ENTRY51 e[1]; } LIST51;

static HANDLE event(void) { return CreateEventW(NULL, TRUE, FALSE, NULL); }
static BOOL is_set(HANDLE h) { return WaitForSingleObject(h, 0) == WAIT_OBJECT_0; }
static BOOL invalid(HANDLE h) { DWORD f; SetLastError(0); return !GetHandleInformation(h, &f) && GetLastError() == ERROR_INVALID_HANDLE; }
static ULONG handle_count(HANDLE process) { ULONG n[2] = { 0 }; CHECK(pQIP(process, 20 /* ProcessHandleCount */, n, 4, NULL) == 0); return n[0]; }
/* attributes and granted access as NtQueryObject has them */
static void basic_of(HANDLE h, ULONG *attrs, ULONG *access)
{
    ULONG b[14] = { 0 };
    CHECK(pQueryObject(h, 0, b, sizeof b, NULL) == 0);
    *attrs = b[0]; *access = b[1];
}

/* everything a program does with a handle, of an event nobody else uses */
static void use(HANDLE h)
{
    DWORD f = 77; ULONG attrs, access;
    CHECK(!is_set(h)); CHECK(SetEvent(h)); CHECK(is_set(h)); CHECK(ResetEvent(h)); CHECK(!is_set(h));
    CHECK(SetEvent((HANDLE)((ULONG_PTR)h | 1))); CHECK(is_set((HANDLE)((ULONG_PTR)h | 3))); CHECK(ResetEvent(h));
    HANDLE two[2] = { h, GetCurrentThread() };
    CHECK(WaitForMultipleObjects(1, two, FALSE, 0) == WAIT_TIMEOUT);
    CHECK(GetHandleInformation(h, &f) && f == 0);
    CHECK(SetHandleInformation(h, 3, 3)); CHECK(GetHandleInformation(h, &f) && f == 3);
    basic_of(h, &attrs, &access); CHECK(attrs == 3 && access == EVENT_ALL_ACCESS);
    SetLastError(0);
    CHECK(!CloseHandle(h) && GetLastError() == ERROR_INVALID_HANDLE);   /* protected */
    CHECK(SetHandleInformation(h, 3, 0)); CHECK(GetHandleInformation(h, &f) && f == 0);
    /* a duplicate with fewer rights: they are its own */
    HANDLE d = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &d, SYNCHRONIZE, FALSE, 0));
    CHECK(d && d != h); CHECK(!is_set(d));
    SetLastError(0);
    CHECK(!SetEvent(d) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(SetEvent(h)); CHECK(is_set(d));
    HANDLE e = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &e, 0, TRUE, DUPLICATE_SAME_ACCESS));
    CHECK(GetHandleInformation(e, &f) && f == HANDLE_FLAG_INHERIT); CHECK(ResetEvent(e)); CHECK(!is_set(h));
    CHECK(CloseHandle(e)); CHECK(CloseHandle(d)); CHECK(!is_set(h));
    /* the handle moves: the source is gone, its object is not */
    HANDLE m = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &m, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(DuplicateHandle(GetCurrentProcess(), m, GetCurrentProcess(), &m, SYNCHRONIZE, FALSE, DUPLICATE_CLOSE_SOURCE));
    SetLastError(0);
    CHECK(!SetEvent(m) && GetLastError() == ERROR_ACCESS_DENIED); CHECK(SetEvent(h)); CHECK(is_set(m)); CHECK(CloseHandle(m)); CHECK(ResetEvent(h));
}

/* the calls that look a handle up themselves (sync.cpp has a second copy of them for handles beyond the first 65536), with
 * all rights, without the right they need, and through the value of a standard handle */
static HANDLE with(HANDLE h, DWORD access) { HANDLE d = NULL; CHECK(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &d, access, FALSE, 0)); return d; }
#define DENIED(call, failure) do { SetLastError(0); CHECK((call) == (failure) && GetLastError() == ERROR_ACCESS_DENIED); } while (0)
static void calls(BOOL beyond)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NTSTATUS_ (WINAPI *nt_wait)(HANDLE, BOOLEAN, LARGE_INTEGER *), (WINAPI *nt_waits)(ULONG, HANDLE *, ULONG, BOOLEAN, LARGE_INTEGER *);
    NTSTATUS_ (WINAPI *nt_set)(HANDLE, LONG *), (WINAPI *nt_mutant)(HANDLE, LONG *), (WINAPI *nt_sem)(HANDLE, LONG, LONG *);
    *(void **)&nt_wait = (void *)GetProcAddress(nt, "NtWaitForSingleObject"); *(void **)&nt_waits = (void *)GetProcAddress(nt, "NtWaitForMultipleObjects");
    *(void **)&nt_set = (void *)GetProcAddress(nt, "NtSetEvent"); *(void **)&nt_mutant = (void *)GetProcAddress(nt, "NtReleaseMutant");
    *(void **)&nt_sem = (void *)GetProcAddress(nt, "NtReleaseSemaphore");
    const NTSTATUS_ denied = (NTSTATUS_)0xC0000022;
    LARGE_INTEGER now = { { 0 } }; LONG was = 9; char b[4]; DWORD n;
    HANDLE e = event(), sem = CreateSemaphoreW(NULL, 0, 2, NULL), mutex = CreateMutexW(NULL, FALSE, NULL);
    HANDLE e_set = with(e, EVENT_MODIFY_STATE), e_wait = with(e, SYNCHRONIZE), sem_wait = with(sem, SYNCHRONIZE);
    CHECK((IDX(e) >= BLOCK) == beyond && (IDX(sem_wait) >= BLOCK) == beyond);
    CHECK(ReleaseSemaphore(sem, 1, &was) && was == 0); CHECK(nt_sem(sem, 1, &was) == 0 && was == 1);
    SetLastError(0); CHECK(!ReleaseSemaphore(sem, 1, NULL) && GetLastError() == ERROR_TOO_MANY_POSTS);
    CHECK(is_set(sem)); CHECK(nt_wait(sem_wait, FALSE, &now) == 0); CHECK(!is_set(sem));
    DENIED(ReleaseSemaphore(sem_wait, 1, NULL), FALSE); CHECK(nt_sem(sem_wait, 1, NULL) == denied);
    CHECK(is_set(mutex)); CHECK(nt_wait(mutex, FALSE, &now) == 0); CHECK(ReleaseMutex(mutex)); CHECK(nt_mutant(mutex, &was) == 0 && was == 0);
    SetLastError(0); CHECK(!ReleaseMutex(mutex) && GetLastError() == ERROR_NOT_OWNER);
    CHECK(nt_set(e, &was) == 0 && was == 0); CHECK(nt_set(e_wait, NULL) == denied); CHECK(PulseEvent(e)); CHECK(!is_set(e));
    DENIED(PulseEvent(e_wait), FALSE); DENIED(ResetEvent(e_wait), FALSE);
    CHECK(SignalObjectAndWait(e_set, e_wait, 0, FALSE) == WAIT_OBJECT_0);
    DENIED(SignalObjectAndWait(e_wait, e, 0, FALSE), WAIT_FAILED); DENIED(SignalObjectAndWait(e, e_set, 0, FALSE), WAIT_FAILED);
    DENIED(WaitForSingleObject(e_set, 0), WAIT_FAILED); DENIED(WaitForSingleObjectEx(e_set, 0, TRUE), WAIT_FAILED); CHECK(nt_wait(e_set, FALSE, &now) == denied);
    HANDLE two[2] = { sem, e_wait };
    CHECK(WaitForMultipleObjects(2, two, FALSE, 0) == WAIT_OBJECT_0 + 1); CHECK(nt_waits(2, two, 1, FALSE, &now) == 1);
    two[1] = e_set; DENIED(WaitForMultipleObjects(2, two, FALSE, 0), WAIT_FAILED); CHECK(nt_waits(2, two, 1, FALSE, &now) == denied);
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE), std = (HANDLE)(LONG_PTR)-10;
    CHECK(SetStdHandle(STD_INPUT_HANDLE, e_wait)); two[1] = std;
    CHECK(WaitForMultipleObjects(2, two, FALSE, 0) == WAIT_OBJECT_0 + 1); CHECK(is_set(std)); CHECK(SignalObjectAndWait(e, std, 0, FALSE) == WAIT_OBJECT_0);
    CHECK(SetStdHandle(STD_INPUT_HANDLE, e_set));
    DENIED(WaitForMultipleObjects(2, two, FALSE, 0), WAIT_FAILED); DENIED(WaitForSingleObject(std, 0), WAIT_FAILED); DENIED(SignalObjectAndWait(e, std, 0, FALSE), WAIT_FAILED);
    CHECK(SetStdHandle(STD_INPUT_HANDLE, in));
    HANDLE nul = CreateFileW(L"NUL", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK((IDX(nul) >= BLOCK) == beyond); CHECK(WriteFile(nul, "x", 1, &n, NULL) && n == 1); DENIED(ReadFile(nul, b, 1, &n, NULL), FALSE);
    HANDLE all[] = { e, sem, mutex, e_set, e_wait, sem_wait, nul };
    for (int i = 0; i < 7; i++) CHECK(CloseHandle(all[i]));
}

/* how often process pid is in class 64, and handle h of it */
static void listed(DWORD pid, HANDLE h, ULONG *rows, ULONG *of_h, ULONG *access)
{
    ULONG len = 4u << 20, ret; LIST64 *l = NULL; NTSTATUS_ st;
    *rows = *of_h = *access = 0;
    do { if (l) VirtualFree(l, 0, MEM_RELEASE); l = VirtualAlloc(NULL, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); st = l ? pQSI(64, l, len, &ret) : -1; }
    while (st == (NTSTATUS_)0xC0000004 && (len *= 2) <= (64u << 20));
    CHECK(st == 0);
    if (st == 0) for (ULONG_PTR i = 0; i < l->Count; i++) if (l->e[i].Pid == pid) { ++*rows; if (l->e[i].Handle == (ULONG_PTR)h) { ++*of_h; *access = l->e[i].Access; } }
    if (l) VirtualFree(l, 0, MEM_RELEASE);
}
static DWORD run(WCHAR *cmd, BOOL inherit, STARTUPINFOEXW *ex)
{
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 99;
    if (!CreateProcessW(NULL, cmd, NULL, NULL, inherit, ex ? EXTENDED_STARTUPINFO_PRESENT : 0, NULL, NULL, ex ? &ex->StartupInfo : &si, &pi)) { CHECK(!"CreateProcess"); return code; }
    CHECK(WaitForSingleObject(pi.hProcess, 30000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(pi.hProcess, &code));
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return code;
}
static WCHAR self[MAX_PATH];

/* the child: h came with it, take and move are its parent's, which has at least n handles */
static int child(DWORD pid, HANDLE h, HANDLE take, HANDLE move, ULONG n)
{
    HANDLE p = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid), d = NULL; DWORD f = 0; ULONG rows, of_h, access;
    CHECK(p != NULL);
    CHECK(GetHandleInformation(h, &f) && f == HANDLE_FLAG_INHERIT); CHECK(!is_set(h)); CHECK(SetEvent(h));
    CHECK(DuplicateHandle(p, take, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS)); CHECK(SetEvent(d)); CloseHandle(d);
    CHECK(DuplicateHandle(p, move, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE)); CHECK(SetEvent(d)); CloseHandle(d);
    /* (the parent waits for us: its table does not change now) */
    const ULONG count = handle_count(p);
    CHECK(count >= n);
    listed(pid, h, &rows, &of_h, &access);
    if (rows != count) printf("class 64 has %lu handles of the parent, its count is %lu\n", rows, count);
    CHECK(rows == count); CHECK(of_h == 1 && access == EVENT_ALL_ACCESS);
    listed(pid, take, &rows, &of_h, &access); CHECK(of_h == 1);
    listed(pid, move, &rows, &of_h, &access); CHECK(of_h == 0);
    const ULONG len = 16 + (count + 64) * sizeof(ENTRY51); ULONG ret = 0;
    LIST51 *l = VirtualAlloc(NULL, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(l && pQIP(p, 51 /* ProcessHandleInformation */, l, len, &ret) == 0 && l->Count == count);
    CloseHandle(p);
    return fails != 0;
}

static HANDLE *open_events(ULONG n)
{
    HANDLE *h = calloc(n, sizeof *h);
    ULONG got = 0;
    while (h && got < n && (h[got] = event())) got++;
    if (got < n) { printf("FAIL: %lu handles, then error %lu\n", got, GetLastError()); fails++; }
    return got < n ? NULL : h;
}
static void test_many(void)
{
    /* near the end of the fourth block, so that the last handles are in the last stripes (sync.cpp), where a list that ends early ends */
    enum { N = 4 * BLOCK - 2000 };
    static BYTE seen[8 * BLOCK]; static HANDLE at[5 * BLOCK];
    const ULONG before = handle_count(GetCurrentProcess());
    calls(FALSE);
    CHECK(handle_count(GetCurrentProcess()) == before);
    HANDLE *h = open_events(N);
    if (!h) return;
    calls(TRUE);
    ULONG twice = 0, odd = 0;
    for (ULONG i = 0; i < N; i++) {
        const ULONG x = IDX(h[i]);
        if (((ULONG_PTR)h[i] & 3) || x >= 5 * BLOCK) { odd++; continue; }   /* (as many as were asked for, and not much further) */
        twice += seen[x]++; at[x] = h[i];
    }
    CHECK(!twice); CHECK(!odd);
    CHECK(handle_count(GetCurrentProcess()) == before + N);
    /* no two are one object */
    ULONG wrong = 0;
    for (ULONG i = 0; i < N; i += 97) wrong += !SetEvent(h[i]);
    for (ULONG i = 0; i < N; i++) wrong += is_set(h[i]) != (i % 97 == 0);
    for (ULONG i = 0; i < N; i += 97) wrong += !ResetEvent(h[i]);
    CHECK(!wrong);
    for (ULONG b = 1; b < 4; b++) for (int d = -2; d < 3; d++) { HANDLE e = at[b * BLOCK + d]; CHECK(e != NULL); if (e) use(e); }
    /* values without a block, and the pseudo handles */
    CHECK(invalid((HANDLE)(ULONG_PTR)(200u * BLOCK * 4))); CHECK(invalid((HANDLE)(ULONG_PTR)(255u * BLOCK * 4 - 4)));
    CHECK(invalid((HANDLE)(ULONG_PTR)(255u * BLOCK * 4))); CHECK(invalid((HANDLE)(ULONG_PTR)0x7FFFFFFC)); CHECK(invalid((HANDLE)(ULONG_PTR)0x4000000));
    SetLastError(0); CHECK(!SetEvent((HANDLE)(ULONG_PTR)(200u * BLOCK * 4)) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0); CHECK(!CloseHandle((HANDLE)(ULONG_PTR)(200u * BLOCK * 4)) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(WaitForSingleObject(GetCurrentThread(), 0) == WAIT_TIMEOUT); CHECK(WaitForSingleObject(GetCurrentProcess(), 0) == WAIT_TIMEOUT);

    ULONG rows, of_h, access;
    const HANDLE last = at[3 * BLOCK];
    listed(GetCurrentProcessId(), last, &rows, &of_h, &access);
    CHECK(rows == handle_count(GetCurrentProcess())); CHECK(of_h == 1 && access == EVENT_ALL_ACCESS);

    /* closed ones are invalid and come back, the others stay: the table does not grow by opening and closing */
    ULONG bad = 0, high = 0;
    for (ULONG i = 5; i < N; i += 11) bad += !CloseHandle(h[i]) + 2 * !invalid(h[i]);
    CHECK(!bad);
    for (ULONG round = 0; round < 3; round++) {
        for (ULONG i = 5; i < N; i += 11) { h[i] = event(); if (!h[i]) bad++; if (IDX(h[i]) > high) high = IDX(h[i]); }
        for (ULONG i = 5; i < N; i += 11) bad += !CloseHandle(h[i]);
    }
    for (int i = 0; i < 100000; i++) { HANDLE e = event(); if (IDX(e) > high) high = IDX(e); if (!e || !CloseHandle(e)) bad++; }
    for (ULONG i = 5; i < N; i += 11) { h[i] = event(); if (!h[i]) bad++; }
    CHECK(!bad); CHECK(high < 5 * BLOCK);
    if (high >= 5 * BLOCK) printf("highest index %lu\n", high);
    CHECK(handle_count(GetCurrentProcess()) == before + N);

    /* another process: inherits one, lists all, takes two */
    HANDLE inh = at[2 * BLOCK + 1], take = at[2 * BLOCK + 2], move = at[3 * BLOCK + 3];
    if (IDX(inh) >= BLOCK && (invalid(inh) || invalid(take) || invalid(move))) CHECK(!"the three are open");
    CHECK(ResetEvent(inh)); CHECK(ResetEvent(take));
    CHECK(SetHandleInformation(inh, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT));
    WCHAR cmd[600];
    swprintf(cmd, 600, L"\"%ls\" child %lu %lu %lu %lu %lu", self, GetCurrentProcessId(), (ULONG)(ULONG_PTR)inh, (ULONG)(ULONG_PTR)take, (ULONG)(ULONG_PTR)move, (ULONG)N);
    CHECK(run(cmd, TRUE, NULL) == 0);
    CHECK(is_set(inh)); CHECK(is_set(take)); CHECK(invalid(move));

    /* the last WSACleanup closes every socket: one in the last stripes, where a list of 65536 handles does not come to */
    WSADATA wd; CHECK(WSAStartup(0x202, &wd) == 0);
    SOCKET s[STRIPES * 2]; int far_ones = 0, open_ones = 0;
    for (int i = 0; i < STRIPES * 2; i++) {   /* (a handful of events between them: the sockets of many slots) */
        s[i] = socket(AF_INET, SOCK_DGRAM, 0); CHECK(s[i] != INVALID_SOCKET);
        far_ones += IDX(s[i]) >= BLOCK;
        for (int k = 0; k < 31; k++) event();
    }
    CHECK(far_ones > 0);
    CHECK(WSACleanup() == 0);
    for (int i = 0; i < STRIPES * 2; i++) open_ones += !invalid((HANDLE)s[i]);
    if (open_ones) printf("%d of %d sockets outlived WSACleanup\n", open_ones, STRIPES * 2);
    CHECK(!open_ones);
}

static volatile LONG owner[16 * BLOCK]; static volatile LONG stop, far_opened;
static DWORD WINAPI opener(void *arg)
{
    const LONG me = (LONG)(ULONG_PTR)arg + 1;
    HANDLE h[64]; ULONG bad = 0;
    for (int round = 0; round < 1500; round++) {
        for (int i = 0; i < 64; i++) {
            h[i] = event();
            if (!h[i] || IDX(h[i]) >= 16 * BLOCK || InterlockedExchange(&owner[IDX(h[i])], me)) { bad++; continue; }
            if (IDX(h[i]) >= BLOCK) InterlockedIncrement(&far_opened);
        }
        const int k = round % 64;
        bad += !SetEvent(h[k]);
        for (int i = 0; i < 64; i++) bad += is_set(h[i]) != (i == k);
        for (int i = 0; i < 64; i++) { if (InterlockedExchange(&owner[IDX(h[i])], 0) != me) bad++; bad += !CloseHandle(h[i]); }
    }
    CHECK(!bad);
    return 0;
}
static DWORD WINAPI looker(void *arg)
{
    (void)arg;
    while (!stop) for (ULONG i = BLOCK - 512; i < 3 * BLOCK && !stop; i += 3) {
        HANDLE h = (HANDLE)(ULONG_PTR)(i * 4), d; DWORD f;
        GetHandleInformation(h, &f); WaitForSingleObject(h, 0);
        if (DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
            if (IDX(d) < 16 * BLOCK && owner[IDX(d)]) { printf("FAIL: a duplicate has another thread's value %p\n", d); InterlockedIncrement(&fails); }
            CloseHandle(d);
        }
    }
    return 0;
}
static void test_threads(void)
{
    /* a full first block: the threads meet at the edge and make the second one at the same moment */
    HANDLE *h = open_events(BLOCK - 200), t[9];
    if (!h) return;
    const ULONG before = handle_count(GetCurrentProcess());
    for (int i = 0; i < 8; i++) t[i] = CreateThread(NULL, 0, opener, (void *)(ULONG_PTR)i, 0, NULL);
    t[8] = CreateThread(NULL, 0, looker, NULL, 0, NULL);
    CHECK(WaitForMultipleObjects(8, t, TRUE, 60000) == WAIT_OBJECT_0);
    stop = 1; CHECK(WaitForSingleObject(t[8], 60000) == WAIT_OBJECT_0);
    for (int i = 0; i < 9; i++) CloseHandle(t[i]);
    CHECK(far_opened > 0); CHECK(handle_count(GetCurrentProcess()) == before);
    ULONG bad = 0;
    for (ULONG i = 0; i < BLOCK - 200; i++) bad += is_set(h[i]) || !CloseHandle(h[i]);
    CHECK(!bad);
}

/* the end of the table. Error: Windows says 1450 (q1440.handles.CreateEvent); Titania's 8 is the row H-1b in the list of bugs */
static void test_full(ULONG limit)
{
    HANDLE *h = calloc(limit + 1, sizeof *h); ULONG n = 0;
    while (n <= limit && (h[n] = event())) n++;
    const DWORD err = GetLastError();
    printf("full after %lu handles, error %lu\n", n, err);
    CHECK(n > limit - 200 && n < limit); CHECK(err == ERROR_NOT_ENOUGH_MEMORY);
    HANDLE d = (HANDLE)(ULONG_PTR)0x55;
    CHECK(!DuplicateHandle(GetCurrentProcess(), h[n - 1], GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS)); CHECK(d == NULL);   /* q1440.handles.DuplicateHandle: out=null */
    CHECK(SetEvent(h[n - 1])); CHECK(is_set(h[n - 1])); CHECK(!is_set(h[0]));
    /* one that is closed can be had again, whichever block it is in, and only that one */
    for (ULONG i = 0; i < n; i += n / 40) {
        const HANDLE was = h[i];
        CHECK(CloseHandle(h[i])); h[i] = event(); CHECK(h[i] == was); CHECK(event() == NULL);
    }
    ULONG bad = 0;
    for (ULONG i = 0; i < n; i++) bad += !CloseHandle(h[i]);
    for (ULONG i = 0; i < n; i++) bad += !(h[i] = event());
    CHECK(!bad); CHECK(event() == NULL);
}

enum { MANY_KEYS = 4300 };
/* argument "inherited N": we have that many handles that came from another process */
static int inherited(ULONG n)
{
    ULONG got = 0;
    for (ULONG i = 1; i < 2 * BLOCK; i++) { DWORD f = 0; if (GetHandleInformation((HANDLE)(ULONG_PTR)(i * 4), &f) && (f & HANDLE_FLAG_INHERIT)) got++; }
    if (got < n) { printf("FAIL: %lu inherited handles of %lu\n", got, n); return 1; }
    return 0;
}
/* argument "parent PID N": starts a child of PID, which gets PID's handles */
static int for_parent(DWORD pid, ULONG n)
{
    HANDLE p = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    STARTUPINFOEXW ex = { { sizeof ex } }; SIZE_T size = 0; WCHAR cmd[600];
    InitializeProcThreadAttributeList(NULL, 1, 0, &size);
    ex.lpAttributeList = malloc(size);
    CHECK(p && InitializeProcThreadAttributeList(ex.lpAttributeList, 1, 0, &size));
    CHECK(UpdateProcThreadAttribute(ex.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &p, sizeof p, NULL, NULL));
    swprintf(cmd, 600, L"\"%ls\" inherited %lu", self, n);
    CHECK(run(cmd, TRUE, &ex) == 0);
    return fails != 0;
}
static void test_inherit(void)
{
    HKEY k; WCHAR cmd[600];   /* (keys: a child needs no descriptor for each) */
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &k) == 0);
    for (int i = 0; i < MANY_KEYS; i++) { HANDLE d; if (!DuplicateHandle(GetCurrentProcess(), k, GetCurrentProcess(), &d, 0, TRUE, DUPLICATE_SAME_ACCESS)) { CHECK(!"DuplicateHandle"); return; } }
    swprintf(cmd, 600, L"\"%ls\" inherited %d", self, MANY_KEYS);
    CHECK(run(cmd, TRUE, NULL) == 0);
    swprintf(cmd, 600, L"\"%ls\" parent %lu %d", self, GetCurrentProcessId(), MANY_KEYS);
    CHECK(run(cmd, FALSE, NULL) == 0);
}

static void lookup(int what)
{
    HANDLE h = event(), f = CreateFileW(L"NUL", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); char b[4]; DWORD n;
    HANDLE off = event(), sem = CreateSemaphoreW(NULL, 0, 1000, NULL), mutex = CreateMutexW(NULL, FALSE, NULL), many[3] = { off, off, h };
    many[1] = event(); LARGE_INTEGER now = { { 0 } };
    NTSTATUS_ (WINAPI *pWait)(HANDLE, BOOLEAN, LARGE_INTEGER *), (WINAPI *pSet)(HANDLE, LONG *);
    *(void **)&pWait = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtWaitForSingleObject");
    *(void **)&pSet = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetEvent");
    SetEvent(h);
    for (int i = 0; i < 1000000; i++) switch (what) {
        case 1: WaitForSingleObject(h, 0); break;
        case 2: SetEvent(h); break;
        case 3: CloseHandle(event()); break;
        case 4: ReadFile(f, b, 0, &n, NULL); break;
        case 5: { HANDLE d; DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS); CloseHandle(d); break; }
        case 6: WaitForMultipleObjects(3, many, FALSE, 0); break;
        case 7: ReleaseSemaphore(sem, 1, NULL); WaitForSingleObject(sem, 0); break;
        case 8: WaitForSingleObject(mutex, 0); ReleaseMutex(mutex); break;
        case 9: SignalObjectAndWait(h, sem, 0, FALSE); break;
        case 10: pWait(h, FALSE, &now); break;
        case 11: pSet(h, NULL); break;
    }
}

int main(int argc, char **argv)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    setvbuf(stdout, NULL, _IONBF, 0);
    *(void **)&pQSI = (void *)GetProcAddress(nt, "NtQuerySystemInformation");
    *(void **)&pQIP = (void *)GetProcAddress(nt, "NtQueryInformationProcess");
    *(void **)&pQueryObject = (void *)GetProcAddress(nt, "NtQueryObject");
    GetModuleFileNameW(NULL, self, MAX_PATH);
    const char *mode = argc > 1 ? argv[1] : "many";
#define ARG(i) (argc > (i) ? strtoul(argv[i], NULL, 10) : 0)
    if (!strcmp(mode, "child")) return child(ARG(2), (HANDLE)(ULONG_PTR)ARG(3), (HANDLE)(ULONG_PTR)ARG(4), (HANDLE)(ULONG_PTR)ARG(5), ARG(6));
    if (!strcmp(mode, "inherited")) return inherited(ARG(2));
    if (!strcmp(mode, "parent")) return for_parent(ARG(2), ARG(3));
    if (!strcmp(mode, "lookup")) { lookup((int)ARG(2)); return 0; }
    if (!strcmp(mode, "many")) test_many();
    else if (!strcmp(mode, "threads")) test_threads();
    else if (!strcmp(mode, "full")) test_full(ARG(2));
    else if (!strcmp(mode, "inherit")) test_inherit();
    else CHECK(!"a mode that is known");
    printf(fails ? "MANY HANDLES %s: %ld failed\n" : "MANY HANDLES %s OK\n", mode, fails);
    return fails != 0;
}
