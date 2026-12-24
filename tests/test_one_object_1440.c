/* One object, seen by several threads at the same moment. One part per run:
 *   names    five threads make and open one new name at once, for each kind of object: they hold one object, exactly one of those who
 *            made it is told that it is new (bug: two objects that CompareObjectHandles calls different; nobody was told that the job
 *            is new, so nobody would set its limits)
 *   rights   a handle that is closed while a call looks at it: the call has never more rights than the handle (bug: the object and
 *            its rights came from two look-ups, a handle that is gone had them all), and it does not change its mind about which
 *            process the handle is
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define OK(c, ...) do { if (!(c)) { if (fails++ < 20) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } } while (0)
static void *nt(const char *n) { return (void *)GetProcAddress(GetModuleHandleA("ntdll"), n); }

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US;
typedef struct { ULONG Length; HANDLE Root; US *Name; ULONG Attributes; void *Sd, *Qos; } OA;
typedef struct { ULONG Attributes, Access, HandleCount, PointerCount, rest[10]; } OBI;

/* ---- names */
enum { MAKERS = 4, ALL = MAKERS + 1, ROUNDS = 80 };
static HANDLE file;
static HANDLE m_event(const char *n) { return CreateEventA(NULL, TRUE, FALSE, n); }
static HANDLE o_event(const char *n) { return OpenEventA(SYNCHRONIZE, FALSE, n); }
static HANDLE m_mutex(const char *n) { return CreateMutexA(NULL, TRUE, n); }
static HANDLE o_mutex(const char *n) { return OpenMutexA(SYNCHRONIZE, FALSE, n); }
static HANDLE m_sem(const char *n) { return CreateSemaphoreA(NULL, 1, 9, n); }
static HANDLE o_sem(const char *n) { return OpenSemaphoreA(SYNCHRONIZE, FALSE, n); }
static HANDLE m_timer(const char *n) { return CreateWaitableTimerA(NULL, TRUE, n); }
static HANDLE o_timer(const char *n) { return OpenWaitableTimerA(SYNCHRONIZE, FALSE, n); }
static HANDLE m_section(const char *n) { return CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 8192, n); }
static HANDLE m_filesec(const char *n) { return CreateFileMappingA(file, NULL, PAGE_READWRITE, 0, 0, n); }
static HANDLE o_section(const char *n) { return OpenFileMappingA(FILE_MAP_READ, FALSE, n); }
static HANDLE m_job(const char *n) { return CreateJobObjectA(NULL, n); }
static HANDLE o_job(const char *n) { return OpenJobObjectA(JOB_OBJECT_QUERY, FALSE, n); }
/* without OBJ_OPENIF: one gets it, the others STATUS_OBJECT_NAME_COLLISION (told apart here as the Win32 calls do) */
static HANDLE m_nt(const char *n, const char *fn, int job)
{
    static HANDLE base; WCHAR w[80]; US u; OA oa = { sizeof oa, NULL, &u, 0, NULL, NULL }; HANDLE h = NULL; LONG st;
    if (!base) {
        HANDLE d = NULL; DWORD s = 0;
        ProcessIdToSessionId(GetCurrentProcessId(), &s);
        u.Buffer = w; u.Length = (USHORT)(2 * wsprintfW(w, L"\\Sessions\\%lu\\BaseNamedObjects", s)); u.MaximumLength = sizeof w;
        if (((LONG (WINAPI *)(HANDLE *, DWORD, OA *))nt("NtOpenDirectoryObject"))(&d, 0xF, &oa)) return NULL;
        if (InterlockedCompareExchangePointer(&base, d, NULL)) CloseHandle(d);
    }
    u.Buffer = w; u.Length = (USHORT)(2 * wsprintfW(w, L"%hs", n)); u.MaximumLength = sizeof w; oa.Root = base;
    if (job) st = ((LONG (WINAPI *)(HANDLE *, DWORD, OA *))nt(fn))(&h, 0x1F003F, &oa);
    else st = ((LONG (WINAPI *)(HANDLE *, DWORD, OA *, int, BOOLEAN))nt(fn))(&h, EVENT_ALL_ACCESS, &oa, 0, FALSE);
    SetLastError(!st ? 0 : st == (LONG)0xC0000035 ? ERROR_ALREADY_EXISTS : (DWORD)st);
    return h;
}
static HANDLE m_ntevent(const char *n) { return m_nt(n, "NtCreateEvent", 0); }
static HANDLE m_ntjob(const char *n) { return m_nt(n, "NtCreateJobObject", 1); }
static const struct { const char *what; HANDLE (*make)(const char *), (*open)(const char *); int nt; } kinds[] = {
    { "event", m_event, o_event }, { "mutex", m_mutex, o_mutex }, { "semaphore", m_sem, o_sem }, { "timer", m_timer, o_timer },
    { "section", m_section, o_section }, { "section of a file", m_filesec, o_section }, { "job", m_job, o_job },
    { "NtCreateEvent", m_ntevent, o_event, 1 }, { "NtCreateJobObject", m_ntjob, o_job, 1 } };
static int kind; static char name[60];
static volatile LONG round_no, done;
static struct { HANDLE h; DWORD err; BOOL freed; } got[ALL];
static void turn(int i)
{
    HANDLE h; DWORD e = 0;
    if (i < MAKERS) { SetLastError(0xBAD); h = kinds[kind].make(name); e = GetLastError(); }
    else { const DWORD t = GetTickCount(); while (!(h = kinds[kind].open(name)) && GetLastError() == ERROR_FILE_NOT_FOUND && GetTickCount() - t < 5000) YieldProcessor(); if (!h) e = GetLastError(); }
    got[i].h = h; got[i].err = e;
    got[i].freed = kinds[kind].make != m_mutex || i == MAKERS || e || ReleaseMutex(h);   /* the maker owns the one mutex */
}
static DWORD WINAPI maker(void *a)
{
    for (LONG r = 1; r <= ROUNDS * (LONG)(sizeof kinds / sizeof *kinds); r++) {
        for (int spin = 0; round_no != r; spin++) if (spin < 4000) YieldProcessor(); else SwitchToThread();
        turn((int)(INT_PTR)a);
        InterlockedIncrement(&done);
    }
    return 0;
}
/* the maker of a job is stopped at every point of its call in turn while another thread makes the same job: one of them is told new */
static volatile LONG at;
static DWORD WINAPI job_maker(void *a)
{
    (void)a;
    for (LONG r = 1; r <= 600; r++) {
        while (at != r * 2 - 1) YieldProcessor();
        at = r * 2;
        SetLastError(0xBAD); got[0].h = m_job(name); got[0].err = GetLastError();
        InterlockedIncrement(&done);
    }
    return 0;
}
static void stopped_maker(void)
{
    HANDLE t = CreateThread(NULL, 0, job_maker, NULL, 0, NULL); int none = 0, more = 0, other = 0;
    done = 0;
    for (LONG r = 1; r <= 600; r++) {
        int made; HANDLE h; DWORD e;
        wsprintfA(name, "tt-one-stop-%ld", r);
        at = r * 2 - 1; while (at != r * 2) YieldProcessor();
        for (int k = r % 100 * 20; k; k--) YieldProcessor();
        SuspendThread(t);
        SetLastError(0xBAD); h = m_job(name); e = GetLastError();
        ResumeThread(t); while (done != r) YieldProcessor();
        made = !e + !got[0].err; none += !made; more += made > 1;
        other += !h || !got[0].h || (e && e != ERROR_ALREADY_EXISTS) || (got[0].err && got[0].err != ERROR_ALREADY_EXISTS);
        CloseHandle(h); CloseHandle(got[0].h);
    }
    WaitForSingleObject(t, INFINITE); CloseHandle(t);
    OK(!none && !more && !other, "job, its maker stopped: of 600 rounds, nobody told new %d, more than one told new %d, other %d", none, more, other);
}
static void names(void)
{
    BOOL (WINAPI *same)(HANDLE, HANDLE) = (void *)GetProcAddress(GetModuleHandleA("kernelbase"), "CompareObjectHandles");
    LONG (WINAPI *query)(HANDLE, int, void *, ULONG, ULONG *) = nt("NtQueryObject");
    HANDLE t[ALL]; char dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, dir); GetTempFileNameA(dir, "one", 0, path);
    file = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    SetFilePointer(file, 8192, NULL, FILE_BEGIN); OK(SetEndOfFile(file), "the file: %lu", GetLastError());
    for (int i = 1; i < ALL; i++) t[i] = CreateThread(NULL, 0, maker, (void *)(INT_PTR)i, 0, NULL);
    for (kind = 0; kind < (int)(sizeof kinds / sizeof *kinds); kind++) {
        int split = 0, none = 0, more = 0, count = 0, other = 0;
        for (int r = 0; r < ROUNDS; r++) {
            int made = 0, held = 0; OBI o = { 0 }; HANDLE first = NULL, left;
            wsprintfA(name, "tt-one-%d-%d", kind, r);
            done = 0; InterlockedIncrement(&round_no); turn(0);
            for (int spin = 0; done != ALL - 1; spin++) if (spin < 4000) YieldProcessor(); else SwitchToThread();
            for (int i = 0; i < ALL; i++) {
                if (i < MAKERS) made += got[i].h && !got[i].err;
                if (i < MAKERS ? got[i].err && got[i].err != ERROR_ALREADY_EXISTS : !got[i].h) { if (!other++) printf("%s: error %lx\n", kinds[kind].what, got[i].err); }
                if (!got[i].h) { other += !kinds[kind].nt; continue; }
                other += !got[i].freed;
                held++;
                if (!first) first = got[i].h; else if (!same(first, got[i].h)) split++;
            }
            none += !made; more += made > 1;
            count += !first || query(first, 0, &o, 56, NULL) || o.HandleCount != (ULONG)held;
            for (int i = 0; i < ALL; i++) if (got[i].h) CloseHandle(got[i].h);
            left = kinds[kind].open(name);
            if (left || GetLastError() != ERROR_FILE_NOT_FOUND) { other++; printf("%s: the name is left behind (%lu)\n", kinds[kind].what, GetLastError()); CloseHandle(left); }
        }
        OK(!split && !none && !more && !count && !other, "%s: of %d rounds, handles of another object %d, nobody told new %d, more than one told new %d, handle count wrong %d, other %d",
           kinds[kind].what, ROUNDS, split, none, more, count, other);
    }
    for (int i = 1; i < ALL; i++) { WaitForSingleObject(t[i], INFINITE); CloseHandle(t[i]); }
    CloseHandle(file);
    stopped_maker();
}

/* ---- rights: 0 allowed, 1 refused, 2 the handle is gone, 3 anything else */
#define DENIED ((LONG)0xC0000022)
#define GONE ((LONG)0xC0000008)
static int by_status(LONG st) { return !st ? 0 : st == DENIED ? 1 : st == GONE ? 2 : 3; }
static int by_error(BOOL ok) { return ok ? 0 : GetLastError() == ERROR_ACCESS_DENIED ? 1 : GetLastError() == ERROR_INVALID_HANDLE ? 2 : 3; }
static LONG (WINAPI *map)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, int, ULONG, ULONG);
static LONG (WINAPI *extend)(HANDLE, LARGE_INTEGER *);
static LONG (WINAPI *qtoken)(HANDLE, int, void *, ULONG, ULONG *);
static LONG (WINAPI *qevent)(HANDLE, int, void *, ULONG, ULONG *);
static LONG (WINAPI *ctimer)(HANDLE, BOOLEAN *);
static LONG (WINAPI *setproc)(HANDLE, int, void *, ULONG);
static int c_view(HANDLE h) { void *p = MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0); int r = by_error(p != NULL); if (p) UnmapViewOfFile(p); return r; }
static int c_ntview(HANDLE h)
{
    void *p = NULL; SIZE_T n = 0; LONG st = map(h, GetCurrentProcess(), &p, 0, 0, NULL, &n, 2, 0, PAGE_READWRITE);
    if (!st) UnmapViewOfFile(p);
    return by_status(st);
}
static int c_extend(HANDLE h) { LARGE_INTEGER n; n.QuadPart = 1; return by_status(extend(h, &n)); }
static int c_section(HANDLE h) { HANDLE s = CreateFileMappingA(h, NULL, PAGE_READWRITE, 0, 0, NULL); int r = by_error(s != NULL); if (s) CloseHandle(s); return r; }
/* past the check of the rights it is the privilege that is missing */
static int c_valid(HANDLE h) { BOOL ok = SetFileValidData(h, 4096); return !ok && GetLastError() == ERROR_PRIVILEGE_NOT_HELD ? 0 : by_error(ok); }
static int c_token(HANDLE h) { ULONG v, n; return by_status(qtoken(h, 15 /* TokenSandBoxInert: answered after the one check */, &v, 4, &n)); }
static int c_job(HANDLE h) { JOBOBJECT_BASIC_LIMIT_INFORMATION l; memset(&l, 0, sizeof l); return by_error(SetInformationJobObject(h, JobObjectBasicLimitInformation, &l, sizeof l)); }
static int c_event(HANDLE h) { LONG v[2]; return by_status(qevent(h, 0, v, 8, NULL)); }
static int c_timer(HANDLE h) { return by_status(ctimer(h, NULL)); }
static int c_times(HANDLE h) { FILETIME a, b, c, d; return by_error(GetProcessTimes(h, &a, &b, &c, &d)); }
static int c_query(HANDLE h) { MEMORY_BASIC_INFORMATION m; return by_error(VirtualQueryEx(h, (void *)c_query, &m, sizeof m) != 0); }
static int c_mode(HANDLE h) { ULONG v = 1; return by_status(setproc(h, 12 /* ProcessDefaultHardErrorMode */, &v, 4)); }
static int (*call)(HANDLE), never;
static HANDLE volatile cur; static volatile LONG stop, hits, asked;
static DWORD WINAPI asker(void *a)
{
    (void)a;
    while (!stop) { if (call(cur) == never) InterlockedIncrement(&hits); InterlockedIncrement(&asked); }
    return 0;
}
static void race(const char *what, HANDLE h, DWORD access, int (*fn)(HANDLE), int bad)
{
    HANDLE me = GetCurrentProcess(), d = NULL, t[3]; DWORD start = GetTickCount();
    OK(h && DuplicateHandle(me, h, me, &d, access, FALSE, 0), "%s: no handle, %lu", what, GetLastError());
    OK(fn(d) == 1 - bad, "%s: the call itself: %d", what, fn(d));
    cur = d; call = fn; never = bad; stop = hits = asked = 0;
    for (int i = 0; i < 3; i++) t[i] = CreateThread(NULL, 0, asker, NULL, 0, NULL);
    while ((GetTickCount() - start < 130 || (!asked && GetTickCount() - start < 2000)) && !hits) for (int i = 0; i < 50; i++) {
        HANDLE n = NULL;
        DuplicateHandle(me, h, me, &n, access, FALSE, 0);
        cur = n; CloseHandle(d); d = n;
        for (int k = i; k; k--) YieldProcessor();
    }
    stop = 1; WaitForMultipleObjects(3, t, TRUE, INFINITE);
    for (int i = 0; i < 3; i++) CloseHandle(t[i]);
    CloseHandle(d); CloseHandle(h);
    OK(!hits, "%s: %s", what, bad ? "refused, though the handle has all rights" : "allowed without the right");
    OK(asked, "%s: never asked", what);
}
static void rights(void)
{
    char dir[MAX_PATH], path[MAX_PATH]; HANDLE f, s, tok = NULL, me = GetCurrentProcess(), p = NULL;
    map = nt("NtMapViewOfSection"); extend = nt("NtExtendSection"); qtoken = nt("NtQueryInformationToken"); qevent = nt("NtQueryEvent");
    ctimer = nt("NtCancelTimer"); setproc = nt("NtSetInformationProcess");
    GetTempPathA(MAX_PATH, dir); GetTempFileNameA(dir, "one", 0, path);
    f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    SetFilePointer(f, 4096, NULL, FILE_BEGIN); SetEndOfFile(f);
    s = CreateFileMappingA(f, NULL, PAGE_READWRITE, 0, 0, NULL);
    race("NtExtendSection", s, SECTION_MAP_READ, c_extend, 0);
    DuplicateHandle(me, f, me, &p, 0, FALSE, DUPLICATE_SAME_ACCESS); race("SetFileValidData", p, GENERIC_READ, c_valid, 0);
    race("CreateFileMapping", f, GENERIC_READ, c_section, 0);
    race("MapViewOfFile", CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL), SECTION_MAP_READ, c_view, 0);
    race("NtMapViewOfSection", CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL), SECTION_MAP_READ, c_ntview, 0);
    OpenProcessToken(me, TOKEN_ALL_ACCESS, &tok); race("NtQueryInformationToken", tok, TOKEN_DUPLICATE, c_token, 0);
    race("SetInformationJobObject", CreateJobObjectA(NULL, NULL), JOB_OBJECT_QUERY, c_job, 0);
    race("NtQueryEvent", CreateEventA(NULL, TRUE, FALSE, NULL), SYNCHRONIZE, c_event, 0);
    race("NtCancelTimer", CreateWaitableTimerA(NULL, TRUE, NULL), TIMER_QUERY_STATE, c_timer, 0);
    DuplicateHandle(me, me, me, &p, 0, FALSE, DUPLICATE_SAME_ACCESS); race("GetProcessTimes", p, SYNCHRONIZE, c_times, 0);
    DuplicateHandle(me, me, me, &p, 0, FALSE, DUPLICATE_SAME_ACCESS); race("VirtualQueryEx", p, SYNCHRONIZE, c_query, 0);
    DuplicateHandle(me, me, me, &p, 0, FALSE, DUPLICATE_SAME_ACCESS); race("NtSetInformationProcess", p, PROCESS_ALL_ACCESS, c_mode, 1);
}
int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : "";
    const DWORD start = GetTickCount();
    if (!strcmp(part, "names")) names();
    else if (!strcmp(part, "rights")) rights();
    else { printf("names or rights\n"); return 2; }
    printf("%s: %lu ms\n", part, GetTickCount() - start);
    if (fails) printf("ONE OBJECT %s: %d failed\n", part, fails); else printf("ONE OBJECT %s OK\n", part);
    return fails != 0;
}
