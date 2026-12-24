/* The handles of the whole system (SY-1): NtQuerySystemInformation classes 64 and 16 list those of every process, not only the
 * caller's own, and agree with HandleCount in class 5, GetProcessHandleCount, NtQueryObject and DuplicateHandle.
 * Recorded on Windows 11 10.0.26100 (sweep160, rows handles.class64.*): every process that has handles is there, the sum is
 * that of HandleCount, Object is NULL without SeDebugPrivilege and never NULL with it, class 16 as many, ReturnLength exact,
 * both architectures alike; and sweep238 (rows q1440.handles2, who, process): who is refused, the rights of classes 51 and 58.
 *   (no argument) all of it; an argument "Z:..." : the other process is that program (the other architecture's)
 *   stopped ["Z:..."]: its STOPME/CONTME lines obeyed (tests/run_tests.sh): the other process stopped from Linux
 *   steam PID (tests/run_tests.sh): the Linux Steam client that a game is shown, a process that has no list to read
 *   cost [N [M]]: what a call costs with N more processes that have M more handles each (no test) */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

typedef LONG NTSTATUS_;
#define ST_MISMATCH ((NTSTATUS_)0xC0000004)
#define ST_DENIED ((NTSTATUS_)0xC0000022)
static volatile LONG fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); InterlockedIncrement(&fails); } } while (0)

static NTSTATUS_ (WINAPI *pQSI)(ULONG, void *, ULONG, ULONG *);
static NTSTATUS_ (WINAPI *pQIP)(HANDLE, ULONG, void *, ULONG, ULONG *);
static NTSTATUS_ (WINAPI *pQueryObject)(HANDLE, ULONG, void *, ULONG, ULONG *);
static NTSTATUS_ (WINAPI *pSuspendProcess)(HANDLE), (WINAPI *pResumeProcess)(HANDLE);

typedef struct { void *Object; ULONG_PTR Pid, Handle; ULONG Access; USHORT Trace, Type; ULONG Attributes, Reserved; } ENTRY64;
typedef struct { ULONG_PTR Count, Reserved; ENTRY64 e[1]; } LIST64;
typedef struct { ULONG Pid; BYTE Type, Attributes; USHORT Handle; void *Object; ULONG Access; } ENTRY16;
typedef struct { ULONG Count; ENTRY16 e[1]; } LIST16;
typedef struct { ULONG_PTR Handle, Handles, Pointers; ULONG Access, Type, Attributes, Reserved; } ENTRY51;

/* shared with the other process, 32 or 64 bits */
enum { EV, EV_SYNC, FILE_R, SECTION, MUTEX, SEM, TIMER, KEY, PORT, JOB, TOKEN, PARENT, THREAD, KINDS };
static const char *const names[KINDS] = { "event", "event, SYNCHRONIZE", "file", "section", "mutex", "semaphore", "timer", "key", "completion port", "job", "token", "process (us)", "thread" };
struct shared {
    volatile LONG ready, storm, storms, quit, fails, more;
    uint32_t h[KINDS], access[KINDS], type[KINDS], attrs[KINDS];
};
static struct shared *sh;
static char self[MAX_PATH], map_name[64];
static int more_handles;

/* what NtQueryObject says about a handle of the calling process */
static ULONG type_of(HANDLE h)
{
    static __thread ULONG64 b[128]; ULONG n;
    if (pQueryObject(h, 2, b, sizeof b, &n)) return 0;
    return ((BYTE *)b)[sizeof(void *) == 8 ? 90 : 82];   /* OBJECT_TYPE_INFORMATION.TypeIndex */
}
static void basic_of(HANDLE h, uint32_t *access, uint32_t *attrs)
{
    ULONG b[14] = { 0 };
    CHECK(pQueryObject(h, 0, b, sizeof b, NULL) == 0);
    *attrs = b[0]; *access = b[1];
}
/* the list of class cls with a buffer that is large enough; *st, *ret of the call that worked */
static void *list(ULONG cls, ULONG *ret)
{
    ULONG n = 0;
    NTSTATUS_ st = pQSI(cls, NULL, 0, &n);
    CHECK(st == ST_MISMATCH && n);
    for (int k = 0; k < 20; k++) {   /* (others open handles meanwhile) */
        const ULONG len = n + 0x2000;
        void *b = malloc(len);
        *ret = 0;
        st = pQSI(cls, b, len, ret);
        if (!st) return b;
        free(b);
        CHECK(st == ST_MISMATCH && *ret > len);
        if (st != ST_MISMATCH) return NULL;
        n = *ret;
    }
    CHECK(!"a buffer of the size that was asked for is large enough");
    return NULL;
}
static ENTRY64 *find(LIST64 *l, DWORD pid, ULONG_PTR h, int *n)
{
    ENTRY64 *r = NULL; *n = 0;
    for (ULONG_PTR i = 0; i < l->Count; i++) if (l->e[i].Pid == pid && l->e[i].Handle == h) { r = &l->e[i]; ++*n; }
    return r;
}
/* HandleCount of a process in class 5; *sum: of all but System's (its handles are the kernel's: Titania has none to show) */
static ULONG count5(DWORD pid, ULONG *sum)
{
    const int at_pid = sizeof(void *) == 8 ? 0x50 : 0x44, at_count = sizeof(void *) == 8 ? 0x60 : 0x4C;
    ULONG n = 0, r = 0; BYTE *b = NULL; NTSTATUS_ st;
    *sum = 0;
    do { n += 0x20000; free(b); b = malloc(n); st = pQSI(5, b, n, NULL); } while (st == ST_MISMATCH);
    CHECK(!st);
    for (BYTE *p = b; !st; p += *(ULONG *)p) {
        const DWORD id = (DWORD)*(ULONG_PTR *)(p + at_pid);
        if (id != 4) *sum += *(ULONG *)(p + at_count);
        if (id == pid) r = *(ULONG *)(p + at_count);
        if (!*(ULONG *)p) break;
    }
    free(b);
    return r;
}

/* the rows of a process in both lists */
static BOOL rows(const LIST64 *l, const LIST16 *s, DWORD pid, ULONG count)
{
    ULONG a = 0, b = 0;
    for (ULONG_PTR i = 0; i < l->Count; i++) a += l->e[i].Pid == pid;
    for (ULONG i = 0; i < s->Count; i++) b += s->e[i].Pid == pid;
    if (a != count || b != count) printf("process %lu: %lu rows in class 64, %lu in class 16, not %lu\n", pid, a, b, count);
    return a == count && b == count;
}

/* ------------------------------------------------------------------ the other process */
static DWORD WINAPI storm(void *arg)   /* its table grows and shrinks */
{
    static HANDLE h[4][3000];
    HANDLE *a = h[(ULONG_PTR)arg];
    while (!sh->quit) {
        if (!sh->storm) { Sleep(1); continue; }
        for (int i = 0; i < 3000; i++) a[i] = i & 1 ? CreateEventA(NULL, FALSE, FALSE, NULL) : CreateSemaphoreA(NULL, 0, 1, NULL);
        for (int i = 0; i < 3000; i++) CloseHandle(a[i]);
        InterlockedIncrement(&sh->storms);
    }
    return 0;
}
static DWORD WINAPI lists_too(void *arg)   /* two processes that ask at the same time */
{
    const DWORD parent = (DWORD)(ULONG_PTR)arg;
    while (!sh->quit) {
        ULONG ret; int mine = 0, theirs = 0;
        if (!sh->storm) { Sleep(1); continue; }
        LIST64 *l = list(64, &ret);
        for (ULONG_PTR i = 0; l && i < l->Count; i++) { mine += l->e[i].Pid == GetCurrentProcessId(); theirs += l->e[i].Pid == parent; }
        if (mine < KINDS || theirs < 3) InterlockedIncrement(&sh->fails);
        free(l);
    }
    return 0;
}
static int child(DWORD parent)
{
    SECURITY_ATTRIBUTES inherit = { sizeof inherit, NULL, TRUE };
    HANDLE h[KINDS], me = GetCurrentProcess();
    h[EV] = CreateEventA(&inherit, TRUE, FALSE, NULL);
    CHECK(SetHandleInformation(h[EV], HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE));
    CHECK(DuplicateHandle(me, h[EV], me, &h[EV_SYNC], SYNCHRONIZE, FALSE, 0));
    h[FILE_R] = CreateFileA(self, GENERIC_READ, FILE_SHARE_READ, &inherit, OPEN_EXISTING, 0, NULL);
    h[SECTION] = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READONLY, 0, 4096, NULL);
    h[MUTEX] = CreateMutexA(NULL, FALSE, NULL);
    h[SEM] = CreateSemaphoreA(NULL, 1, 1, NULL);
    h[TIMER] = CreateWaitableTimerA(NULL, TRUE, NULL);
    CHECK(!RegOpenKeyExA(HKEY_CURRENT_USER, "Software", 0, KEY_READ, (HKEY *)&h[KEY]));
    h[PORT] = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    h[JOB] = CreateJobObjectA(NULL, NULL);
    CHECK(OpenProcessToken(me, TOKEN_QUERY, &h[TOKEN]));
    h[PARENT] = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, parent);
    CHECK(DuplicateHandle(me, GetCurrentThread(), me, &h[THREAD], 0, FALSE, DUPLICATE_SAME_ACCESS));
    for (int i = 0; i < sh->more; i += 2) {   /* (two handles each: test_many) */
        HANDLE s = CreateSemaphoreA(NULL, 0, 1, NULL), d;
        CHECK(DuplicateHandle(me, s, me, &d, 0, FALSE, DUPLICATE_SAME_ACCESS));
    }
    HANDLE t[4];
    for (int i = 0; i < 3; i++) t[i] = CreateThread(NULL, 0, storm, (void *)(ULONG_PTR)i, 0, NULL);
    t[3] = CreateThread(NULL, 0, lists_too, (void *)(ULONG_PTR)parent, 0, NULL);
    for (int i = 0; i < KINDS; i++) {
        CHECK(h[i] != NULL && h[i] != INVALID_HANDLE_VALUE);
        sh->h[i] = (uint32_t)(ULONG_PTR)h[i];
        sh->type[i] = type_of(h[i]);
        basic_of(h[i], &sh->access[i], &sh->attrs[i]);
    }
    sh->fails = fails;
    fflush(stdout);
    sh->ready = 1;
    while (!sh->quit) Sleep(1);
    WaitForMultipleObjects(4, t, TRUE, INFINITE);
    return 0;
}
static BOOL start(const char *prog, PROCESS_INFORMATION *pi)
{
    char cmd[2 * MAX_PATH + 100];
    STARTUPINFOA si = { sizeof si };
    memset((void *)sh, 0, sizeof *sh);
    sh->more = more_handles;
    snprintf(cmd, sizeof cmd, "\"%s\" child %s %lu", prog, map_name, GetCurrentProcessId());
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, pi);
    CHECK(ok);
    while (ok && !sh->ready) if (WaitForSingleObject(pi->hProcess, 1) == WAIT_OBJECT_0) { CHECK(!"the other process is ready"); return FALSE; }
    CHECK(!sh->fails);
    return ok;
}
static void finish(PROCESS_INFORMATION *pi)
{
    sh->quit = 1;
    CHECK(WaitForSingleObject(pi->hProcess, 10000) == WAIT_OBJECT_0);
    CloseHandle(pi->hThread);
    CloseHandle(pi->hProcess);
}

/* ------------------------------------------------------------------ the checks */
/* the other process's known handles are in class 64 as it sees them itself; returns how many it has */
static ULONG check64(LIST64 *l, DWORD pid, BOOL objects)
{
    ULONG all = 0; int n;
    if (!l) return 0;
    for (int i = 0; i < KINDS; i++) {
        const ENTRY64 *e = find(l, pid, sh->h[i], &n);
        if (n == 1 && e->Type == sh->type[i] && e->Access == sh->access[i] && e->Attributes == sh->attrs[i] && !e->Object == !objects) continue;
        printf("FAIL: %s %#x: %d entries", names[i], sh->h[i], n);
        if (n) printf(", type %u (%u), access %#lx (%#x), attributes %lu (%u), object %p", e->Type, sh->type[i], e->Access, sh->access[i], e->Attributes, sh->attrs[i], e->Object);
        printf("\n");
        InterlockedIncrement(&fails);
    }
    for (ULONG_PTR i = 0; i < l->Count; i++) all += l->e[i].Pid == pid;
    return all;
}
static void test_rows(const PROCESS_INFORMATION *pi)
{
    const DWORD pid = pi->dwProcessId;
    ULONG ret, sum, open5; DWORD open = 0; int n;
    /* what the other process has, by its own word, is what Windows gives */
    CHECK(sh->access[EV] == EVENT_ALL_ACCESS && sh->attrs[EV] == 3 && sh->access[EV_SYNC] == SYNCHRONIZE && !sh->attrs[EV_SYNC]);
    CHECK(sh->access[FILE_R] == FILE_GENERIC_READ && sh->attrs[FILE_R] == 2 && sh->access[KEY] == KEY_READ && sh->access[TOKEN] == TOKEN_QUERY);
    CHECK(sh->access[MUTEX] == MUTEX_ALL_ACCESS && sh->access[SEM] == SEMAPHORE_ALL_ACCESS && sh->access[TIMER] == TIMER_ALL_ACCESS);
    CHECK(sh->access[PARENT] == (PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE) && sh->access[THREAD] == THREAD_ALL_ACCESS);
    for (int i = 0; i < KINDS; i++) for (int j = 0; j < i; j++) CHECK((sh->type[i] == sh->type[j]) == (i == EV_SYNC && j == EV));

    /* the lists hold the handles of every process: when another one opened or closed some meanwhile, by its own count (class 5), all of
     * them are taken again (bug, HTR3-3: red by chance; a list that differs while nobody did stays an error). Never for this process and its
     * child: they open and close nothing here, every round has to say so (RER-1) */
    const DWORD me = GetCurrentProcessId();
    ULONG ret16, before, after, need[4], x; NTSTATUS_ got[4]; LIST64 *l; LIST16 *s;
    const ULONG mine = count5(me, &x), its = count5(pid, &x);
    for (int tries = 0;; tries++) {
        count5(0, &before);
        l = list(64, &ret);
        CHECK(GetProcessHandleCount(pi->hProcess, &open));
        open5 = count5(pid, &sum);
        s = list(16, &ret16);
        memset(need, 0, sizeof need);
        memset(got, 0xFF, sizeof got);
        if (l && s) {
            void *b = malloc(ret);
            got[0] = pQSI(64, b, ret - 1, &need[0]);
            got[1] = pQSI(64, b, ret, &need[1]);
            got[2] = pQSI(16, b, ret16 - 1, &need[2]);
            got[3] = pQSI(16, b, 0, &need[3]);
            free(b);
        }
        CHECK(l && s && rows(l, s, me, mine) && rows(l, s, pid, its));
        CHECK(open == its && open5 == its && count5(pid, &x) == its);
        CHECK(count5(me, &after) == mine);
        if (before == after || tries == 100) break;
        free(l); free(s);
    }
    CHECK(before == after);
    const ULONG all = check64(l, pid, FALSE);
    printf("class 64: %lu handles, %lu of the other process; GetProcessHandleCount %lu; class 5: %lu, of all %lu\n", l ? (ULONG)l->Count : 0, all, open, open5, sum);
    CHECK(all == open && all == open5);
    CHECK(l && l->Count == sum);
    CHECK(l && ret == offsetof(LIST64, e) + l->Count * sizeof(ENTRY64) && !l->Reserved);
    for (ULONG_PTR i = 0; l && i < l->Count; i++) if (l->e[i].Object || l->e[i].Reserved) { CHECK(!"no object without SeDebugPrivilege"); break; }

    /* class 16: the same handles */
    CHECK(s && l && s->Count == l->Count && ret16 == offsetof(LIST16, e) + s->Count * sizeof(ENTRY16));
    for (int i = 0; s && i < KINDS; i++) {
        n = 0;
        for (ULONG k = 0; k < s->Count; k++) {
            const ENTRY16 *e = &s->e[k];
            n += e->Pid == pid && e->Handle == (USHORT)sh->h[i] && e->Type == sh->type[i] && e->Access == sh->access[i] && e->Attributes == sh->attrs[i];
        }
        CHECK(n == 1);
    }
    for (ULONG k = 0; s && k < s->Count; k++) if (s->e[k].Object) { CHECK(!"class 16: no object without SeDebugPrivilege"); break; }
    free(s);

    /* one byte too few: the length that is needed */
    if (l) {
        CHECK(got[0] == ST_MISMATCH && need[0] == ret);
        CHECK(got[1] == 0 && need[1] == ret);
        CHECK(got[2] == ST_MISMATCH && need[2] == ret16);
        CHECK(got[3] == ST_MISMATCH && need[3] == ret16);
    }
    free(l);

    /* every listed handle can be duplicated, and is what the list says */
    for (int i = 0; i < KINDS; i++) {
        HANDLE d = NULL; uint32_t access = 0, attrs = 0;
        BOOL ok = DuplicateHandle(pi->hProcess, (HANDLE)(ULONG_PTR)sh->h[i], GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS);
        if (ok) basic_of(d, &access, &attrs);
        if (!ok || type_of(d) != sh->type[i] || access != sh->access[i])
            { printf("FAIL: duplicate of %s: %d, type %lu (%u), access %#x (%#x)\n", names[i], ok, ok ? type_of(d) : 0, sh->type[i], access, sh->access[i]); fails++; }
        if (ok) CloseHandle(d);
    }

    /* the same handles by process: ProcessHandleInformation and ProcessHandleTable */
    static __attribute__((aligned(16))) BYTE b[65536]; ULONG r = 0;
    NTSTATUS_ st = pQIP(pi->hProcess, 51, b, sizeof b, &r);
    const ENTRY51 *e = (const ENTRY51 *)((ULONG_PTR *)b + 2);
    const ULONG_PTR c = st ? 0 : *(ULONG_PTR *)b;
    CHECK(!st && c == open && r == 2 * sizeof(ULONG_PTR) + c * sizeof *e);
    for (int i = 0; i < KINDS; i++) {
        n = 0;
        for (ULONG_PTR k = 0; k < c; k++) n += e[k].Handle == sh->h[i] && e[k].Type == sh->type[i] && e[k].Access == sh->access[i] && e[k].Attributes == sh->attrs[i] && e[k].Handles && e[k].Pointers;
        CHECK(n == 1);
    }
    r = 0; CHECK(pQIP(pi->hProcess, 58, b, sizeof b, &r) == 0 && r == 4 * open);
    for (int i = 0; i < KINDS; i++) { n = 0; for (ULONG k = 0; k < r / 4; k++) n += ((ULONG *)b)[k] == sh->h[i]; CHECK(n == 1); }
}
static void debug_privilege(BOOL on)
{
    HANDLE t; TOKEN_PRIVILEGES p = { 1, { { { 0 }, on ? SE_PRIVILEGE_ENABLED : 0 } } };
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t));
    CHECK(LookupPrivilegeValueA(NULL, "SeDebugPrivilege", &p.Privileges[0].Luid));
    CHECK(AdjustTokenPrivileges(t, FALSE, &p, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS);
    CloseHandle(t);
}
/* with SeDebugPrivilege Object says which object it is: one address for all handles of it, whoever has them */
static void test_objects(const PROCESS_INFORMATION *pi)
{
    ULONG ret; int n; HANDLE dup = NULL, us = NULL, me = GetCurrentProcess();
    CHECK(DuplicateHandle(pi->hProcess, (HANDLE)(ULONG_PTR)sh->h[EV], me, &dup, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(DuplicateHandle(me, me, me, &us, 0, FALSE, DUPLICATE_SAME_ACCESS));
    debug_privilege(TRUE);
    LIST64 *l = list(64, &ret);
    LIST16 *s16 = list(16, &ret);
    debug_privilege(FALSE);
    for (int i = 0; s16 && l && i < KINDS; i++) {   /* class 16: the same address */
        const ENTRY64 *e = find(l, pi->dwProcessId, sh->h[i], &n); int same = 0;
        for (ULONG k = 0; k < s16->Count; k++) same += s16->e[k].Pid == pi->dwProcessId && s16->e[k].Handle == (USHORT)sh->h[i] && n == 1 && s16->e[k].Object == e->Object;
        CHECK(same == 1);
    }
    free(s16);
    if (l) {
        check64(l, pi->dwProcessId, TRUE);
        for (ULONG_PTR i = 0; i < l->Count; i++) if (!l->e[i].Object) { CHECK(!"every object with SeDebugPrivilege"); break; }
        void *o[KINDS];
        for (int i = 0; i < KINDS; i++) { const ENTRY64 *e = find(l, pi->dwProcessId, sh->h[i], &n); o[i] = n ? e->Object : NULL; }
        for (int i = 0; i < KINDS; i++) for (int j = 0; j < i; j++) CHECK((o[i] == o[j]) == (i == EV_SYNC && j == EV));
        const ENTRY64 *e = find(l, GetCurrentProcessId(), (ULONG_PTR)dup, &n);
        CHECK(n == 1 && e->Object == o[EV]);
        e = find(l, GetCurrentProcessId(), (ULONG_PTR)us, &n);
        CHECK(n == 1 && e->Object == o[PARENT]);   /* who has a handle to us */
        e = find(l, GetCurrentProcessId(), (ULONG_PTR)pi->hThread, &n);
        CHECK(n == 1 && e->Object == o[THREAD]);
        free(l);
    }
    CloseHandle(dup); CloseHandle(us);
}
/* who may ask (sweep238, rows q1440.who.*): low and untrusted integrity, identification and anonymous level, the anonymous
 * logon; medium integrity and we ourselves get everything */
static void test_refused(void)
{
    enum { ITSELF, MEDIUM, LOW, UNTRUSTED, IDENTIFICATION, ANONYMOUS_LEVEL, ANONYMOUS_LOGON, WHO };
    static const char *const who[WHO] = { "itself", "medium integrity", "low integrity", "untrusted integrity", "identification level", "anonymous level", "anonymous logon" };
    static const ULONG classes[] = { 5, 11, 16, 22, 64, 66, 77, 57, 148 };
    const BOOL x64 = sizeof(void *) == 8;
    const ULONG big = 16u << 20, unset = 0x1440;
    BYTE *b = VirtualAlloc(NULL, big, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    for (int w = 0; w < WHO; w++) for (int c = 0; c < (int)(sizeof classes / sizeof *classes); c++) {
        const ULONG cls = classes[c];
        HANDLE t, d = NULL;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &t));
        if (w == ANONYMOUS_LOGON) CHECK(ImpersonateAnonymousToken(GetCurrentThread()));
        else if (w) {
            CHECK(DuplicateTokenEx(t, TOKEN_ALL_ACCESS, NULL, w == IDENTIFICATION ? SecurityIdentification : w == ANONYMOUS_LEVEL ? SecurityAnonymous : SecurityImpersonation, TokenImpersonation, &d));
            if (w <= UNTRUSTED) {
                struct { TOKEN_MANDATORY_LABEL l; SID s; } m = { { { &m.s, SE_GROUP_INTEGRITY } }, { SID_REVISION, 1, SECURITY_MANDATORY_LABEL_AUTHORITY, { w == MEDIUM ? 0x2000 : w == LOW ? 0x1000 : 0 } } };
                CHECK(SetTokenInformation(d, TokenIntegrityLevel, &m, sizeof m));
            }
            CHECK(SetThreadToken(NULL, d));
        }
        ULONG r0 = unset, r1 = unset, r4 = unset;
        b[0] = b[1] = 0xCC;
        const NTSTATUS_ s0 = pQSI(cls, NULL, 0, &r0), s1 = pQSI(cls, b, big, &r1);
        const BOOL written = b[0] != 0xCC || b[1] != 0xCC;
        const NTSTATUS_ s4 = pQSI(cls, b, 4, &r4);
        CHECK(RevertToSelf());
        CloseHandle(t); if (d) CloseHandle(d);
        const BOOL weak = w > MEDIUM, ret66 = x64 || cls != 66;   /* (WoW64 leaves ReturnLength of class 66 alone) */
        BOOL ok;
        if (cls == 148) {   /* SystemFullProcessInformation: x64 only; who gets it is not checked here (Titania has none) */
            const NTSTATUS_ no = w == ANONYMOUS_LOGON ? ST_DENIED : (NTSTATUS_)0xC00000A5;
            if (!x64) ok = s0 == (NTSTATUS_)0xC0000003 && s1 == s0 && s4 == s0 && r0 == unset && r1 == unset && r4 == unset && !written;
            else ok = w < IDENTIFICATION || (s0 == no && s1 == no && s4 == no && !r0 && !r1 && !r4 && !written);
        } else if (weak && (cls == 11 || cls == 77)) ok = s0 == ST_DENIED && s1 == ST_DENIED && s4 == ST_DENIED && r0 == unset && r1 == unset && r4 == unset && !written;
        else {
            ok = s0 == ST_MISMATCH && s4 == ST_MISMATCH && (ret66 ? r0 && r0 != unset && r4 && r4 != unset : r0 == unset && r4 == unset);   /* the length first */
            if (!weak || cls == 5 || cls == 22 || cls == 57) ok = ok && !s1 && r1 && r1 != unset && written;
            else ok = ok && s1 == ST_DENIED && (ret66 ? r1 == unset && !written : !r1 && written);
        }
        if (!ok) { printf("FAIL: class %lu, %s: large buffer %#lx (%#lx, %s), NULL %#lx (%#lx), 4 bytes %#lx (%#lx)\n", cls, who[w], s1, r1, written ? "written" : "untouched", s0, r0, s4, r4); fails++; }
    }
    VirtualFree(b, 0, MEM_RELEASE);
}
/* the rights that classes 51 and 58 want of the handle (sweep238, rows q1440.process.*) */
static void test_rights(const PROCESS_INFORMATION *pi, const char *state)
{
    static const struct { const char *name; DWORD access; } r[] = { { "QUERY_INFORMATION", 0x400 }, { "QUERY_LIMITED_INFORMATION", 0x1000 }, { "DUP_HANDLE", 0x40 },
                                                                   { "QUERY_LIMITED and DUP_HANDLE", 0x1040 }, { "ALL_ACCESS", 0x1FFFFF }, { "SYNCHRONIZE", 0x100000 } };
    const BOOL x64 = sizeof(void *) == 8; const ULONG unset = 0x1440;
    static __attribute__((aligned(16))) BYTE b[65536]; DWORD open = 0;
    CHECK(GetProcessHandleCount(pi->hProcess, &open) && open > KINDS);
    const ULONG full51 = (ULONG)(2 * sizeof(ULONG_PTR) + open * sizeof(ENTRY51));
    for (int i = 0; i < 6; i++) {
        HANDLE h = OpenProcess(r[i].access, FALSE, pi->dwProcessId);
        CHECK(h != NULL);
        ULONG big = unset, null = unset, small = unset;
        const BOOL can51 = r[i].access & 0x400, can58 = r[i].access == 0x1FFFFF;
        NTSTATUS_ s = pQIP(h, 51, b, sizeof b, &big);
        const ULONG_PTR rows = s ? 0 : *(ULONG_PTR *)b;
        NTSTATUS_ s0 = pQIP(h, 51, NULL, 0, &null), s16 = pQIP(h, 51, b, 16, &small);
        BOOL ok = can51 ? !s && rows == open && big == full51 : s == (x64 ? ST_DENIED : (NTSTATUS_)0xC0000231) && big == unset;
        ok = ok && s0 == ST_MISMATCH && null && null != unset;
        ok = ok && (x64 && !can51 ? s16 == ST_DENIED && small == unset : s16 == ST_MISMATCH && small && small != unset && (x64 ? small == full51 : small != 16 && small != full51));
        if (!ok) { printf("FAIL: class 51, %s, %s: %#lx, %lu of %lu rows, %lu; NULL %#lx %lu; 16 bytes %#lx %lu\n", r[i].name, state, s, (ULONG)rows, open, big, s0, null, s16, small); fails++; }
        big = null = small = unset;
        s = pQIP(h, 58, b, sizeof b, &big); s0 = pQIP(h, 58, NULL, 0, &null); s16 = pQIP(h, 58, b, 4, &small);
        ok = s0 == ST_MISMATCH && null == unset && (can58 ? !s && big == 4 * open && !s16 && small == 4 : s == ST_DENIED && big == unset && s16 == ST_DENIED && small == unset);
        if (!ok) { printf("FAIL: class 58, %s, %s: %#lx %lu; NULL %#lx %lu; 4 bytes %#lx %lu\n", r[i].name, state, s, big, s0, null, s16, small); fails++; }
        CloseHandle(h);
    }
}
static double ms(void) { LARGE_INTEGER c, f; QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f); return (double)c.QuadPart * 1000 / (double)f.QuadPart; }
/* the other process opens and closes thousands of handles and lists all of them itself, both at the same time */
static void test_storm(const PROCESS_INFORMATION *pi)
{
    int rounds = 0; ULONG most = 0; double worst = 0;
    sh->storm = 1;
    while (sh->storms < 3) Sleep(1);
    for (const double end = ms() + 400; rounds < 5 || ms() < end; rounds++) {
        ULONG ret; static BYTE seen[65536];
        const double t = ms();
        LIST64 *l = list(64, &ret);
        if (ms() - t > worst) worst = ms() - t;
        const ULONG all = check64(l, pi->dwProcessId, FALSE);
        if (all > most) most = all;
        memset(seen, 0, sizeof seen);
        for (ULONG_PTR i = 0; l && i < l->Count; i++) {
            const ENTRY64 *e = &l->e[i];
            if (e->Pid != pi->dwProcessId) continue;
            const BOOL ok = e->Type && e->Access && !(e->Handle & 3) && e->Handle / 4 < sizeof seen && !seen[e->Handle / 4]++;
            if (!ok) { printf("handle %#x type %u access %#lx\n", (unsigned)e->Handle, e->Type, e->Access); CHECK(!"each handle once, with its type and access"); break; }
        }
        free(l);
        if (fails) break;
    }
    sh->storm = 0;
    CHECK(!sh->fails && most > KINDS + 100);
    printf("%d lists, up to %lu handles of the other process, %.1f ms at most\n", rounds, most, worst);
}
/* a process that does not run is listed like any other, and nobody waits for it */
static void check_quick(const PROCESS_INFORMATION *pi)
{
    ULONG ret, sum, open5 = count5(pi->dwProcessId, &sum); DWORD open = 0;
    double t = ms();
    LIST64 *l = list(64, &ret);
    t = ms() - t;
    const ULONG all = check64(l, pi->dwProcessId, FALSE);
    printf("%lu handles in %.1f ms, class 5: %lu\n", all, t, open5);
    CHECK(t < 200 && all > KINDS && all == open5);
    CHECK(GetProcessHandleCount(pi->hProcess, &open) && open == all);
    free(l);
}
/* the Linux Steam client, shown as steam.exe: it is no process of ours, has no rows, and nobody waits for it (bug: 5 s) */
static void test_steam(DWORD pid)
{
    HKEY k; ULONG ret = 0, r = 0; static __attribute__((aligned(16))) BYTE b[65536];
    CHECK(!RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\Valve\\Steam\\ActiveProcess", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL));
    CHECK(!RegSetValueExA(k, "pid", 0, REG_DWORD, (BYTE *)&pid, sizeof pid));
    RegCloseKey(k);
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
    CHECK(h != NULL);
    double t = ms();
    const NTSTATUS_ st = pQIP(h, 51, b, sizeof b, &r);
    LIST64 *l = list(64, &ret);
    t = ms() - t;
    printf("steam.exe %lu: %#lx, %lu rows, %.1f ms\n", pid, st, (ULONG)*(ULONG_PTR *)b, t);
    CHECK(!st && !*(ULONG_PTR *)b && r == 2 * sizeof(ULONG_PTR) && t < 1000);
    for (ULONG_PTR i = 0; l && i < l->Count; i++) if (l->e[i].Pid == pid) { CHECK(!"no rows of a process that is not ours"); break; }
    free(l); CloseHandle(h);
}
static void linux_stop(DWORD pid, BOOL on)
{
    printf("%s %lu\n", on ? "STOPME" : "CONTME", linux_id(pid)); fflush(stdout);
    for (char s = 0; s != 'Z'; Sleep(1)) {
        char path[64], buf[512] = ""; snprintf(path, sizeof path, "Z:\\proc\\%lu\\stat", linux_id(pid));
        FILE *f = fopen(path, "r"); if (!f) return;
        if (!fgets(buf, sizeof buf, f)) buf[0] = 0;
        fclose(f);
        const char *q = strrchr(buf, ')');
        s = q && q[1] ? q[2] : 0;
        if ((s == 'T') == on) return;
    }
}
/* a process that has not run yet: it has the handles it inherited (bug: none until its program was loaded) */
static void test_starting(void)
{
    SECURITY_ATTRIBUTES inherit = { sizeof inherit, NULL, TRUE };
    HANDLE ev = CreateEventA(&inherit, TRUE, FALSE, NULL);
    PROCESS_INFORMATION pi; STARTUPINFOA si = { sizeof si }; char cmd[MAX_PATH + 40]; int n = 0; ULONG ret, sum;
    snprintf(cmd, sizeof cmd, "\"%s\" nothing", self);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) { CHECK(!"CreateProcess"); return; }
    static __attribute__((aligned(16))) BYTE b[65536];
    ULONG r = 0; DWORD open = 0;
    CHECK(pQIP(pi.hProcess, 58, b, sizeof b, &r) == 0 && r);
    for (ULONG i = 0; i < r / 4; i++) n += ((ULONG *)b)[i] == (ULONG)(ULONG_PTR)ev;
    CHECK(n == 1);
    LIST64 *l = list(64, &ret);
    const ENTRY64 *e = l ? find(l, pi.dwProcessId, (ULONG_PTR)ev, &n) : NULL;
    CHECK(e && n == 1 && e->Type == type_of(ev) && e->Access == EVENT_ALL_ACCESS && e->Attributes == 2);
    CHECK(GetProcessHandleCount(pi.hProcess, &open) && open == r / 4 && count5(pi.dwProcessId, &sum) == open);
    free(l);
    TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, 10000);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(ev);
}
/* Every handle is listed, wherever its object lies: on 32 bit 10000 objects fill several pieces of memory to the last page,
 * with nothing mapped behind some (bug: when the read of two pages began at such a page, it failed and the handles there were
 * left out). A part of the list, 1024 handles, has the objects of 16 handles in a row: with two handles each that is half a
 * page, so some read begins at the last page */
static void test_many(const char *prog)
{
    PROCESS_INFORMATION pi; ULONG ret; DWORD open = 0;
    more_handles = 20000;
    if (!start(prog, &pi)) return;
    CHECK(GetProcessHandleCount(pi.hProcess, &open) && open > 20000);
    LIST64 *l = list(64, &ret);
    const ULONG all = check64(l, pi.dwProcessId, FALSE);
    printf("%lu of %lu handles\n", all, open);
    CHECK(all == open);
    free(l);
    finish(&pi);
}
static void test_ended(DWORD pid)
{
    ULONG ret; LIST64 *l = list(64, &ret);
    for (ULONG_PTR i = 0; l && i < l->Count; i++) if (l->e[i].Pid == pid) { CHECK(!"nothing of a process that has ended"); break; }
    free(l);
}
static void cost(int more)
{
    enum { MAX = 40 };
    PROCESS_INFORMATION pi[MAX]; ULONG ret; int n = 0;
    for (; n < more && n < MAX; n++) if (!start(self, &pi[n])) return;
    Sleep(200);
    for (int k = 0; k < 3; k++) {
        double t0 = ms(); LIST64 *l = NULL;
        for (int i = 0; i < 50; i++) { free(l); l = list(64, &ret); }
        const double t64 = (ms() - t0) / 50;
        ULONG sum; t0 = ms();
        for (int i = 0; i < 50; i++) count5(0, &sum);
        const double t5 = (ms() - t0) / 50;
        HANDLE e = NULL; t0 = ms();
        for (int i = 0; i < 500000; i++) { e = CreateEventA(NULL, FALSE, FALSE, NULL); CloseHandle(e); }
        printf("%d processes more: class 64 (size, then list) %.3f ms, %lu handles; class 5 %.3f ms; CreateEvent + CloseHandle %.1f ns\n",
               more, t64, l ? (ULONG)l->Count : 0, t5, (ms() - t0) * 2);
        free(l);
    }
    for (int i = 0; i < n; i++) { TerminateProcess(pi[i].hProcess, 0); }
}
int main(int argc, char **argv)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pQSI = (void *)GetProcAddress(nt, "NtQuerySystemInformation");
    pQIP = (void *)GetProcAddress(nt, "NtQueryInformationProcess");
    pQueryObject = (void *)GetProcAddress(nt, "NtQueryObject");
    pSuspendProcess = (void *)GetProcAddress(nt, "NtSuspendProcess");
    pResumeProcess = (void *)GetProcAddress(nt, "NtResumeProcess");
    _Static_assert(sizeof(ENTRY64) == (sizeof(void *) == 8 ? 40 : 28) && sizeof(ENTRY16) == (sizeof(void *) == 8 ? 24 : 16) &&
                   sizeof(ENTRY51) == (sizeof(void *) == 8 ? 40 : 28), "the structures of Windows");
    GetModuleFileNameA(NULL, self, sizeof self);
    const BOOL is_child = argc > 3 && !strcmp(argv[1], "child");
    if (is_child) snprintf(map_name, sizeof map_name, "%s", argv[2]);
    else snprintf(map_name, sizeof map_name, "handle_list_1440_%lu", GetCurrentProcessId());
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof *sh, map_name);
    sh = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    if (!sh) { printf("no shared memory: %lu\n", GetLastError()); return 1; }
    if (is_child) return child((DWORD)strtoul(argv[3], NULL, 10));
    if (argc > 1 && !strcmp(argv[1], "cost")) { more_handles = argc > 3 ? atoi(argv[3]) : 0; cost(argc > 2 ? atoi(argv[2]) : 4); return 0; }
    if (argc > 2 && !strcmp(argv[1], "steam")) {
        test_steam(windows_id(strtoul(argv[2], NULL, 10)));
        printf(fails ? "%ld FAILURES\n" : "HANDLE_LIST_1440 OK\n", fails);
        return fails != 0;
    }
    const BOOL stopped = argc > 1 && !strcmp(argv[1], "stopped");
    const char *other = argc > 1 + stopped ? argv[1 + stopped] : self;

    PROCESS_INFORMATION pi;
    if (start(other, &pi)) {
        if (stopped) {
            linux_stop(pi.dwProcessId, TRUE);
            check_quick(&pi);
            linux_stop(pi.dwProcessId, FALSE);
        } else {
            test_rows(&pi);
            test_objects(&pi);
            test_refused();
            test_rights(&pi, "running");
            CHECK(pSuspendProcess(pi.hProcess) == 0);
            check_quick(&pi);
            test_rights(&pi, "suspended");
            CHECK(pResumeProcess(pi.hProcess) == 0);
            test_storm(&pi);
        }
        finish(&pi);
        test_ended(pi.dwProcessId);
        if (!stopped) { test_starting(); test_many(other); }
    }
    printf(fails ? "%ld FAILURES\n" : "HANDLE_LIST_1440 OK\n", fails);
    return fails != 0;
}
