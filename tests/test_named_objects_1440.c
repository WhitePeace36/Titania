/* Named objects and what a program's start and its first sorted list cost; tests/named_objects_1440.sh starts it.
 * It answers commands from its input, one line each: "= <command> <last error or result>".
 *   open N, create N, close, miss N   an event by name (create and mutex N keep the handle, close closes the last one kept);
 *                                     miss: the name does not exist, asked 100 times between two events that mark it
 *   pairs N                           100 events created and closed, between the same marks
 *   section N                         a named section of 64 KB
 *   pns N, ntpns N                    a private namespace by CreatePrivateNamespace, NtCreatePrivateNamespace (its status)
 *   service N                         a service installed and deleted
 *   launch                            CoCreateInstance of a LocalServer32
 * start | script | sort | locales N   nothing; the script of the user's locale; sort keys of a table; N EnumSystemLocales
 * race                                two processes with eight threads each make, take and close one named mutex: it is always one
 * gap, ways                           a thread between a name and its handle (TitaniaTestNamedGap); calls that end without a handle
 * export                              a thread ended in the AddRef of an object that is exported */
#define COBJMACROS
#include <windows.h>
#include <winternl.h>
#include <aclapi.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

static const GUID CLSID_None = { 0x5d1b7a10, 0x1440, 0x4c8e, { 0x9f, 0x61, 0x0d, 0x2b, 0x3a, 0x4c, 0x5e, 0x13 } };
static HANDLE kept[64];
static int nkept;

static void marks(const char *n) { CloseHandle(CreateEventA(NULL, FALSE, FALSE, n)); }
static DWORD command(char *c, char *arg)
{
    SetLastError(0);
    if (!strcmp(c, "open")) { HANDLE h = OpenEventA(SYNCHRONIZE, FALSE, arg); DWORD e = h ? 0 : GetLastError(); if (h) CloseHandle(h); return e; }
    if (!strcmp(c, "create")) { HANDLE h = CreateEventA(NULL, FALSE, FALSE, arg); DWORD e = GetLastError(); if (h && nkept < 64) kept[nkept++] = h; return e; }
    if (!strcmp(c, "mutex")) { HANDLE h = CreateMutexA(NULL, FALSE, arg); DWORD e = GetLastError(); if (h && nkept < 64) kept[nkept++] = h; return h || e ? e : 0xFFFFFFFF; }
    if (!strcmp(c, "section")) { HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 65536, arg); DWORD e = GetLastError(); if (h && nkept < 64) kept[nkept++] = h; return e; }
    if (!strcmp(c, "close")) return nkept && CloseHandle(kept[--nkept]) ? 0 : 1;
    if (!strcmp(c, "miss") || !strcmp(c, "pairs")) {
        DWORD bad = 0;
        marks("tt-mark-begin");
        for (int i = 0; i < 100; i++) {
            if (*c == 'm') bad += OpenEventA(SYNCHRONIZE, FALSE, arg) || GetLastError() != ERROR_FILE_NOT_FOUND;
            else { HANDLE h = CreateEventA(NULL, FALSE, FALSE, arg); bad += !h || GetLastError(); CloseHandle(h); }
        }
        marks("tt-mark-end");
        return bad;
    }
    if (!strcmp(c, "pns") || !strcmp(c, "ntpns")) {
        struct { ULONG len; HANDLE root; void *name; ULONG attr; void *sd, *qos; } oa = { sizeof oa };
        typedef LONG (WINAPI *create_t)(HANDLE *, ACCESS_MASK, void *, void *);
        HANDLE bd = CreateBoundaryDescriptorA(arg, 0), h = NULL; DWORD e = 0;
        if (*c == 'n') e = (DWORD)((create_t)(void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtCreatePrivateNamespace"))(&h, 0xF000F, &oa, bd);
        else if (!(h = CreatePrivateNamespaceA(NULL, bd, arg))) e = GetLastError();
        if (h) ClosePrivateNamespace(h, PRIVATE_NAMESPACE_FLAG_DESTROY);
        DeleteBoundaryDescriptor(bd);
        return e;
    }
    if (!strcmp(c, "service")) {   /* installed and deleted */
        SC_HANDLE m = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS);
        SC_HANDLE s = CreateServiceA(m, arg, arg, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, "C:\\none.exe", NULL, NULL, NULL, NULL, NULL);
        DWORD e = s ? 0 : GetLastError();
        if (s && !DeleteService(s)) e = GetLastError();
        CloseServiceHandle(s); CloseServiceHandle(m);
        return e;
    }
    if (!strcmp(c, "launch")) {
        void *p = NULL;
        DWORD hr = (DWORD)CoCreateInstance(&CLSID_None, NULL, CLSCTX_LOCAL_SERVER, &IID_IUnknown, &p);
        if (p) IUnknown_Release((IUnknown *)p);
        return hr;
    }
    return 0xFFFFFFFF;
}

/* ---- sort: what CompareString and LCMAP_SORTKEY say of every pair of a table, in several locales, in one number */
static unsigned long long h64 = 0xcbf29ce484222325ull;
static void add(const void *p, size_t n) { for (size_t i = 0; i < n; i++) h64 = (h64 ^ ((const BYTE *)p)[i]) * 0x100000001b3ull; }
static int sort_all(void)
{
    static const WCHAR *const loc[] = { NULL, L"", L"en-US", L"de-DE", L"de-DE_phoneb", L"sv-SE", L"tr-TR", L"rm-CH", L"fr-FR", L"es-ES_tradnl", L"cs-CZ" };
    static const DWORD flag[] = { 0, NORM_IGNORECASE, NORM_IGNORENONSPACE, NORM_IGNORESYMBOLS, 0x1000 /* SORT_STRINGSORT */, 8 /* SORT_DIGITSASNUMBERS */, 0x08000000 /* NORM_LINGUISTIC_CASING */ };
    static const WCHAR *const w[] = {
        L"coop", L"co-op", L"co'op", L"Coop", L"\u00c4rger", L"Arger", L"Aerger", L"\u00e4", L"ae", L"\u00e6", L"stra\u00dfe", L"strasse", L"ch", L"cz", L"d", L"\u010d",
        L"\u0131", L"i", L"I", L"\u0130", L"\u00e8", L"e", L"f", L"$", L"@", L"|", L"+", L"<", L"2", L"10", L"\uff04", L"\u30ab", L"\u304b", L"\uff76", L"\u4e2d", L"\u03b1",
        L"\u0436", L"\u05d0", L"cot\u00e9", L"c\u00f4te", L"", L"a b", L"a_b", L"z", L"\u00e5", L"\u00f6", L"\u00fc", L"y" };
    enum { N = sizeof w / sizeof *w };
    int bad = 0;
    for (unsigned l = 0; l < sizeof loc / sizeof *loc; l++) for (unsigned f = 0; f < sizeof flag / sizeof *flag; f++) {
        for (int i = 0; i < N; i++) {
            BYTE key[400];
            int k = LCMapStringEx(loc[l], LCMAP_SORTKEY | flag[f], w[i], -1, (WCHAR *)key, sizeof key, NULL, NULL, 0);
            bad += k <= 0;
            add(key, k > 0 ? (size_t)k : 0);
            for (int j = 0; j < N; j++) { char r = (char)CompareStringEx(loc[l], flag[f], w[i], -1, w[j], -1, NULL, NULL, 0); bad += !r; add(&r, 1); }
        }
    }
    printf("= sort %016llx %d\n", h64, bad);
    return bad;
}

/* ---- locales: the order and the number of what the three functions list */
static int count, stop_at;
static BOOL CALLBACK on_w(LPWSTR s) { count++; add(s, wcslen(s) * 2); return count != stop_at; }
static BOOL CALLBACK on_a(LPSTR s) { count++; add(s, strlen(s)); return TRUE; }
static BOOL CALLBACK on_ex(LPWSTR s, DWORD fl, LPARAM lp) { count++; add(s, wcslen(s) * 2); add(&fl, 4); return count != stop_at; }

/* ---- race: the name comes and goes all the time. Whoever has a handle holds the one object of the name: two objects at once
 * would let two threads into the locked part. No wait may miss a release of the other process either. */
static volatile LONG *inside, race_bad;
static DWORD WINAPI racer(void *a)
{
    int found = 0;
    for (int i = 0; i < 400; i++) {
        SetLastError(0);
        HANDLE h = CreateMutexA(NULL, FALSE, "tt-race"), o;
        const DWORD e = GetLastError();
        found += e == ERROR_ALREADY_EXISTS;
        if (!h || (e && e != ERROR_ALREADY_EXISTS)) { printf("FAIL: CreateMutex: %p, error %lu\n", h, e); InterlockedIncrement(&race_bad); continue; }
        if (WaitForSingleObject(h, 3000)) { printf("FAIL: nobody releases the mutex\n"); InterlockedIncrement(&race_bad); }
        else {
            if (InterlockedIncrement(inside) != 1) { printf("FAIL: two threads in the locked part\n"); InterlockedIncrement(&race_bad); }
            if (!(o = OpenMutexA(SYNCHRONIZE, FALSE, "tt-race"))) { printf("FAIL: OpenMutex of a name in use: error %lu\n", GetLastError()); InterlockedIncrement(&race_bad); }
            else CloseHandle(o);
            InterlockedDecrement(inside);
            ReleaseMutex(h);
        }
        CloseHandle(h);
    }
    InterlockedExchangeAdd(inside + 1, found);
    for (int i = 0; i < 8000; i++) {   /* and nothing between: the name goes and comes under everybody's hands */
        SetLastError(0);
        HANDLE h = CreateMutexA(NULL, FALSE, "tt-race-2");
        if (h) CloseHandle(h);
        else { printf("FAIL: CreateMutex of a name that comes and goes: error %lu\n", GetLastError()); InterlockedIncrement(&race_bad); }
    }
    return 0;
}
static int race(int child)
{
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, "tt-race-page"), t[8], go = CreateEventA(NULL, TRUE, FALSE, "tt-race-go");
    PROCESS_INFORMATION pi = { 0 }; STARTUPINFOA si = { sizeof si }; char cmd[MAX_PATH + 30] = "\""; DWORD code = 0;
    inside = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    if (child) SetEvent(go);
    else {
        GetModuleFileNameA(NULL, cmd + 1, MAX_PATH); strcat(cmd, "\" race child");
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) || WaitForSingleObject(go, 10000)) { printf("FAIL: the second process\n"); return 1; }
    }
    for (int i = 0; i < 8; i++) t[i] = CreateThread(NULL, 0, racer, NULL, 0, NULL);
    WaitForMultipleObjects(8, t, TRUE, INFINITE);
    if (child) return race_bad != 0;
    WaitForSingleObject(pi.hProcess, INFINITE); GetExitCodeProcess(pi.hProcess, &code);
    if (OpenMutexA(SYNCHRONIZE, FALSE, "tt-race") || GetLastError() != ERROR_FILE_NOT_FOUND) { printf("FAIL: the name is still there\n"); race_bad++; }
    printf("the name was there %ld times of 6400\n", inside[1]);
    if (!inside[1] || inside[1] >= 6400) { printf("FAIL: the name did not come and go\n"); race_bad++; }
    if (!race_bad && !code) printf("= race 0\n");
    return race_bad || code;
}

/* ---- gap: a name can be found before the handle of the thread that makes or opens the object is there. Whoever finds it then,
 * opens it and closes it again is not the last one, and the name stays that of the one object. ways: a call that ends without a
 * handle leaves no handle counted: the name goes with the last one there is. */
enum { MUTEX, EVENT, SEMAPHORE, TIMER, SECTION, JOB, KEYED, TRANSACTION, KINDS };
static const char *const kind_name[] = { "mutex", "event", "semaphore", "timer", "section", "job", "keyed event", "transaction" };
struct oa { ULONG len; HANDLE root; UNICODE_STRING *name; ULONG attr; void *sd, *qos; };
typedef LONG (WINAPI *keyed_create_t)(HANDLE *, ACCESS_MASK, struct oa *, ULONG);
typedef LONG (WINAPI *keyed_open_t)(HANDLE *, ACCESS_MASK, struct oa *);
typedef LONG (WINAPI *tx_create_t)(HANDLE *, ACCESS_MASK, struct oa *, GUID *, HANDLE, ULONG, ULONG, ULONG, LARGE_INTEGER *, UNICODE_STRING *);
typedef LONG (WINAPI *tx_open_t)(HANDLE *, ACCESS_MASK, struct oa *, GUID *, HANDLE);
typedef LONG (WINAPI *mutant_create_t)(HANDLE *, ACCESS_MASK, struct oa *, BOOLEAN);
static int gap_bad;
static void *nt(const char *n) { return (void *)GetProcAddress(GetModuleHandleA("ntdll"), n); }
static HANDLE by_name(int k, const char *n, BOOL make, SECURITY_ATTRIBUTES *sa)   /* the handle, or NULL and the last error */
{
    SetLastError(0);
    switch (k) {
    case MUTEX: return make ? CreateMutexA(sa, FALSE, n) : OpenMutexA(MUTEX_ALL_ACCESS, FALSE, n);
    case EVENT: return make ? CreateEventA(sa, TRUE, FALSE, n) : OpenEventA(EVENT_ALL_ACCESS, FALSE, n);
    case SEMAPHORE: return make ? CreateSemaphoreA(sa, 1, 1, n) : OpenSemaphoreA(SEMAPHORE_ALL_ACCESS, FALSE, n);
    case TIMER: return make ? CreateWaitableTimerA(sa, TRUE, n) : OpenWaitableTimerA(TIMER_ALL_ACCESS, FALSE, n);
    case SECTION: return make ? CreateFileMappingA(INVALID_HANDLE_VALUE, sa, PAGE_READWRITE, 0, 4096, n) : OpenFileMappingA(FILE_MAP_WRITE, FALSE, n);
    case JOB: return make ? CreateJobObjectA(sa, n) : OpenJobObjectA(JOB_OBJECT_ALL_ACCESS, FALSE, n);
    }
    WCHAR w[100]; UNICODE_STRING u; HANDLE h = NULL; LONG st;
    swprintf(w, 100, L"\\BaseNamedObjects\\%hs", n);
    u.Buffer = w; u.Length = (USHORT)(wcslen(w) * 2); u.MaximumLength = u.Length + 2;
    struct oa oa = { sizeof oa, NULL, &u, make ? OBJ_OPENIF : 0, sa ? sa->lpSecurityDescriptor : NULL };
    if (k == KEYED) st = make ? ((keyed_create_t)nt("NtCreateKeyedEvent"))(&h, 0xF0003, &oa, 0) : ((keyed_open_t)nt("NtOpenKeyedEvent"))(&h, 0xF0003, &oa);
    else st = make ? ((tx_create_t)nt("NtCreateTransaction"))(&h, 0x1F003F, &oa, NULL, NULL, 0, 0, 0, NULL, NULL) : ((tx_open_t)nt("NtOpenTransaction"))(&h, 0x1F003F, &oa, NULL, NULL);
    SetLastError(st == 0x40000000 ? ERROR_ALREADY_EXISTS : st ? ((ULONG (WINAPI *)(LONG))nt("RtlNtStatusToDosError"))(st) : 0);
    return st < 0 ? NULL : h;
}
#define GAP(ok, ...) ((ok) ? 1 : (printf("FAIL: "), printf(__VA_ARGS__), printf(" (error %lu)\n", GetLastError()), gap_bad++, 0))
static BOOL same(HANDLE a, HANDLE b)
{
    typedef BOOL (WINAPI *compare_t)(HANDLE, HANDLE);
    return ((compare_t)(void *)GetProcAddress(GetModuleHandleA("kernelbase"), "CompareObjectHandles"))(a, b);
}
static void gone(int k, const char *n, const char *what)
{
    HANDLE h = by_name(k, n, FALSE, NULL);
    GAP(!h && GetLastError() == ERROR_FILE_NOT_FOUND, "%s, %s: the name is still there", kind_name[k], what);
    if (h) CloseHandle(h);
}
static SECURITY_ATTRIBUTES *nobody(void)   /* a descriptor that allows nothing */
{
    static BYTE acl[sizeof(ACL)]; static SECURITY_DESCRIPTOR sd; static SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };
    InitializeAcl((ACL *)acl, sizeof acl, ACL_REVISION);
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION); SetSecurityDescriptorDacl(&sd, TRUE, (ACL *)acl, FALSE);
    return &sa;
}
static void refused(int k, const char *n)   /* the name exists: opened and created again without a right to it */
{
    HANDLE o = by_name(k, n, FALSE, NULL);
    GAP(!o && GetLastError() == ERROR_ACCESS_DENIED, "%s: opened without the right to", kind_name[k]);
    o = by_name(k, n, TRUE, NULL);
    GAP(!o && GetLastError() == ERROR_ACCESS_DENIED, "%s: created again without the right to", kind_name[k]);
}
static void collision(const WCHAR *w)
{
    UNICODE_STRING u = { (USHORT)(wcslen(w) * 2), (USHORT)(wcslen(w) * 2), (WCHAR *)w }; struct oa oa = { sizeof oa, NULL, &u }; HANDLE c = NULL;
    LONG st = ((mutant_create_t)nt("NtCreateMutant"))(&c, MUTEX_ALL_ACCESS, &oa, FALSE);
    GAP((DWORD)st == 0xC0000035, "NtCreateMutant of a name that exists: %08lx", st);
}
static void security(int k, const char *n)   /* looks at the object by its name */
{
    PSECURITY_DESCRIPTOR sd = NULL;
    DWORD e = GetNamedSecurityInfoA((char *)n, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &sd);
    GAP(!e, "%s: GetNamedSecurityInfo: %lu", kind_name[k], e); LocalFree(sd);
}
/* the second process: does what the page says for the first one */
static struct page { int kind, op; char name[40]; DWORD error; } *page;
static HANDLE ask, answer;
enum { P_MAKE = 1, P_NOBODY, P_CLOSE, P_TOUCH, P_END };
static int gap_child(void)
{
    HANDLE h = NULL;
    while (!WaitForSingleObject(ask, 10000)) {
        const int op = page->op;
        if (op == P_MAKE || op == P_NOBODY) h = by_name(page->kind, page->name, TRUE, op == P_MAKE ? NULL : nobody());
        else if (op == P_CLOSE) { CloseHandle(h); h = NULL; }
        else if (op == P_TOUCH) { HANDLE o = by_name(page->kind, page->name, FALSE, NULL); page->error = o ? 0 : GetLastError(); if (o) CloseHandle(o); }
        if (op == P_MAKE || op == P_NOBODY) page->error = h ? GetLastError() : 1;
        SetEvent(answer);
        if (op == P_END) return 0;
    }
    return 1;
}
static DWORD other(int op, int k, const char *n)
{
    page->op = op; page->kind = k; strcpy(page->name, n); page->error = 0;
    SetEvent(ask);
    return WaitForSingleObject(answer, 5000) ? 0xFFFF : page->error;
}
static struct { int kind; const char *name; BOOL make; HANDLE h; DWORD error; } job;
static DWORD WINAPI gap_thread(void *a) { job.h = by_name(job.kind, job.name, job.make, NULL); job.error = GetLastError(); return 0; }
static BOOL (WINAPI *arm)(volatile LONG *);
static volatile LONG gap_state;
/* starts the call in a second thread and returns when it stands between the name and the handle */
static HANDLE into_gap(int k, const char *n, BOOL make, const char *what)
{
    gap_state = 0; job.kind = k; job.name = n; job.make = make; job.h = NULL;
    arm(&gap_state);
    HANDLE t = CreateThread(NULL, 0, gap_thread, NULL, 0, NULL);
    while (gap_state != 1 && WaitForSingleObject(t, 1)) {}
    GAP(gap_state == 1, "%s, %s: the thread never was in the gap", kind_name[k], what);
    return t;
}
static void out_of_gap(HANDLE t)
{
    gap_state = 2;
    if (WaitForSingleObject(t, 5000)) printf("FAIL: the thread does not come back\n"), gap_bad++;
    CloseHandle(t); arm(NULL);
}
/* the handle the thread got is one to the object of the name, and the last one */
static void one_object(int k, const char *n, const char *what)
{
    if (!GAP(job.h != NULL, "%s, %s: no handle", kind_name[k], what)) return;
    HANDLE o = by_name(k, n, FALSE, NULL);
    if (GAP(o != NULL, "%s, %s: a handle is open, the name is gone", kind_name[k], what)) {
        GAP(same(o, job.h), "%s, %s: the name is another object", kind_name[k], what);
        CloseHandle(o);
    } else {
        o = by_name(k, n, TRUE, NULL);
        GAP(o && GetLastError() == ERROR_ALREADY_EXISTS, "%s, %s: a second object of that name", kind_name[k], what);
        CloseHandle(o);
    }
    CloseHandle(job.h);
    gone(k, n, what);
}
static void touch(int k, const char *n, const char *what)
{
    HANDLE o = by_name(k, n, FALSE, NULL);
    if (GAP(o != NULL, "%s, %s: not found", kind_name[k], what)) CloseHandle(o);
}
static int gap(int child)
{
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, "tt-gap-page"), bd, ns, t, h;
    PROCESS_INFORMATION pi = { 0 }; STARTUPINFOA si = { sizeof si }; char cmd[MAX_PATH + 30] = "\"";
    page = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    ask = CreateEventA(NULL, FALSE, FALSE, "tt-gap-ask"); answer = CreateEventA(NULL, FALSE, FALSE, "tt-gap-answer");
    if (child) return gap_child();
    arm = (void *)GetProcAddress(GetModuleHandleA("kernel32"), "TitaniaTestNamedGap");
    if (!arm || !arm(NULL)) { printf("FAIL: no TitaniaTestNamedGap\n"); return 1; }
    GetModuleFileNameA(NULL, cmd + 1, MAX_PATH); strcat(cmd, "\" gap child");
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { printf("FAIL: the second process\n"); return 1; }
    for (int k = 0; k < KINDS; k++) {
        const char *w = "create, another thread opens and closes";
        t = into_gap(k, "tt-gap-a", TRUE, w); touch(k, "tt-gap-a", w); out_of_gap(t);
        one_object(k, "tt-gap-a", w);
        if (k >= SECTION && k != TRANSACTION) {   /* (the first four count the handle where they find the name) */
            w = "open while the last handle closes";
            h = by_name(k, "tt-gap-b", TRUE, NULL);
            t = into_gap(k, "tt-gap-b", FALSE, w); CloseHandle(h); out_of_gap(t);
            one_object(k, "tt-gap-b", w);
            w = "create of a name that exists while the last handle closes";
            h = by_name(k, "tt-gap-c", TRUE, NULL);
            t = into_gap(k, "tt-gap-c", TRUE, w); CloseHandle(h); out_of_gap(t);
            GAP(job.error == ERROR_ALREADY_EXISTS, "%s, %s: error %lu", kind_name[k], w, job.error);
            one_object(k, "tt-gap-c", w);
        }
        if (k > JOB) continue;   /* names of this process only */
        w = "create, another process opens and closes";
        t = into_gap(k, "tt-gap-d", TRUE, w); GAP(!other(P_TOUCH, k, "tt-gap-d"), "%s, %s: not found there", kind_name[k], w); out_of_gap(t);
        one_object(k, "tt-gap-d", w);
        for (int make = 0; make < 2; make++) {
            w = make ? "create of another process's name, a thread opens and closes" : "open of another process's name, a thread opens and closes";
            GAP(!other(P_MAKE, k, "tt-gap-e"), "%s, %s: not made there", kind_name[k], w);
            t = into_gap(k, "tt-gap-e", make, w); touch(k, "tt-gap-e", w); other(P_CLOSE, k, ""); out_of_gap(t);
            one_object(k, "tt-gap-e", w);
        }
        GAP(!other(P_NOBODY, k, "tt-gap-f"), "%s: not made there", kind_name[k]);
        refused(k, "tt-gap-f"); other(P_CLOSE, k, ""); gone(k, "tt-gap-f", "after a refused open of another process's object");
        if (k == JOB) continue;
        GAP(!other(P_MAKE, k, "tt-gap-g"), "%s: not made there", kind_name[k]);
        if (k == MUTEX) collision(L"\\Sessions\\1\\BaseNamedObjects\\tt-gap-g");
        security(k, "tt-gap-g"); other(P_CLOSE, k, ""); gone(k, "tt-gap-g", "after a look at another process's object");
    }
    bd = CreateBoundaryDescriptorA("tt-gap", 0); ns = CreatePrivateNamespaceA(NULL, bd, "ttgap");
    GAP(ns != NULL, "the private namespace");
    for (int k = 0; k <= JOB; k++) {
        t = into_gap(k, "ttgap\\a", TRUE, "in a private namespace"); touch(k, "ttgap\\a", "in a private namespace"); out_of_gap(t);
        one_object(k, "ttgap\\a", "in a private namespace");
    }
    ClosePrivateNamespace(ns, PRIVATE_NAMESPACE_FLAG_DESTROY); DeleteBoundaryDescriptor(bd);
    other(P_END, 0, ""); WaitForSingleObject(pi.hProcess, 5000);
    if (!gap_bad) printf("= gap 0\n");
    return gap_bad != 0;
}
static int ways(void)
{
    static HANDLE full[70000]; int n = 0;
    for (int k = 0; k < KINDS; k++) {
        HANDLE o, h = by_name(k, "tt-way-a", TRUE, nobody());
        GAP(h != NULL, "%s: not made", kind_name[k]); refused(k, "tt-way-a");
        CloseHandle(h); gone(k, "tt-way-a", "after a refused open");
        h = by_name(k, "tt-way-b", TRUE, NULL);
        const int x = k == MUTEX || k == KEYED ? EVENT : k == TRANSACTION ? KEYED : k == EVENT ? SECTION : MUTEX;   /* another type */
        const char *g = k >= KEYED && x < KEYED ? "Global\\tt-way-b" : "tt-way-b";
        o = by_name(x, g, TRUE, NULL); GAP(!o && GetLastError() == ERROR_INVALID_HANDLE, "%s: made with the name of a %s", kind_name[x], kind_name[k]);
        o = by_name(x, g, FALSE, NULL); GAP(!o && GetLastError() == ERROR_INVALID_HANDLE, "%s: opened with the name of a %s", kind_name[x], kind_name[k]);
        if (k <= SECTION) security(k, "tt-way-b");
        CloseHandle(h); gone(k, "tt-way-b", "after a call for another type");
    }
    HANDLE h = by_name(MUTEX, "tt-way-c", TRUE, NULL);
    collision(L"\\Sessions\\1\\BaseNamedObjects\\tt-way-c");
    CloseHandle(h); gone(MUTEX, "tt-way-c", "after a collision");
    /* the handle table is full */
    static const char *const there[] = { "tt-way-0", "tt-way-1", "tt-way-2", "tt-way-3", "tt-way-4", "tt-way-5", "tt-way-6", "tt-way-7" };
    static const char *const fresh[] = { "tt-new-0", "tt-new-1", "tt-new-2", "tt-new-3", "tt-new-4", "tt-new-5", "tt-new-6", "tt-new-7" };
    HANDLE had[KINDS], src = CreateEventA(NULL, FALSE, FALSE, NULL);
    for (int k = 0; k < KINDS; k++) GAP((had[k] = by_name(k, there[k], TRUE, NULL)) != NULL, "%s: not made", kind_name[k]);
    while (n < 70000 && DuplicateHandle(GetCurrentProcess(), src, GetCurrentProcess(), &full[n], 0, FALSE, DUPLICATE_SAME_ACCESS)) n++;
    GAP(n < 70000, "the handle table is not full");
    for (int k = 0; k < KINDS; k++) {
        GAP(!by_name(k, fresh[k], TRUE, NULL), "%s: made with a full table", kind_name[k]);
        GAP(!by_name(k, there[k], FALSE, NULL), "%s: opened with a full table", kind_name[k]);
        GAP(!by_name(k, there[k], TRUE, NULL), "%s: created again with a full table", kind_name[k]);
    }
    while (n) CloseHandle(full[--n]);
    for (int k = 0; k < KINDS; k++) {
        gone(k, fresh[k], "made with a full table");
        touch(k, there[k], "after the full table");
        CloseHandle(had[k]); gone(k, there[k], "after the full table");
    }
    if (!gap_bad) printf("= ways 0\n");
    return gap_bad != 0;
}

/* ---- export: an object whose AddRef stops one thread */
static DWORD stops; static HANDLE in_addref;
static LONG refs = 1;
static HRESULT WINAPI ob_qi(IUnknown *i, REFIID iid, void **out) {
    if (!IsEqualIID(iid, &IID_IUnknown) && !IsEqualIID(iid, &IID_IDispatch)) { *out = NULL; return E_NOINTERFACE; }
    InterlockedIncrement(&refs); *out = i; return S_OK;
}
static ULONG WINAPI ob_addref(IUnknown *i)
{
    static LONG nth;   /* the export's AddRef (src/orpc.cpp; 8c797f5d4 switched CoMarshalInterface to stack StdMarshal(nullptr)) */
    if (GetCurrentThreadId() == stops && InterlockedIncrement(&nth) == 1) { SetEvent(in_addref); Sleep(INFINITE); }
    return InterlockedIncrement(&refs);
}
static ULONG WINAPI ob_release(IUnknown *i) { return InterlockedDecrement(&refs); }
static IUnknownVtbl ob_vt = { ob_qi, ob_addref, ob_release };
static IUnknown ob = { &ob_vt };
static HRESULT marshal(REFIID iid)
{
    IStream *s = NULL;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &s);
    if (SUCCEEDED(hr)) { hr = CoMarshalInterface(s, iid, &ob, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL); IStream_Release(s); }
    return hr;
}
static DWORD WINAPI exporter(void *a) { CoInitializeEx(NULL, COINIT_MULTITHREADED); stops = GetCurrentThreadId(); marshal(&IID_IDispatch); return 0; }
static DWORD WINAPI watchdog(void *a) { Sleep(3000); printf("FAIL: CoUninitialize waits for a thread that was terminated\n"); fflush(stdout); ExitProcess(1); }

/* ---- server slow: a LocalServer32 that registers its class after 400 ms and ends 2 s later */
static HRESULT WINAPI cf_qi(IClassFactory *i, REFIID iid, void **out)
{
    if (!IsEqualIID(iid, &IID_IUnknown) && !IsEqualIID(iid, &IID_IClassFactory)) { *out = NULL; return E_NOINTERFACE; }
    *out = i; return S_OK;
}
static ULONG WINAPI cf_addref(IClassFactory *i) { return 2; }
static ULONG WINAPI cf_release(IClassFactory *i) { return 1; }
static HRESULT WINAPI cf_create(IClassFactory *i, IUnknown *outer, REFIID iid, void **out) { return cf_qi(i, iid, out); }
static HRESULT WINAPI cf_lock(IClassFactory *i, BOOL on) { return S_OK; }
static IClassFactoryVtbl cf_vt = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };
static IClassFactory cf = { &cf_vt };
static int slow_server(void)
{
    DWORD cookie;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    Sleep(400);
    if (FAILED(CoRegisterClassObject(&CLSID_None, (IUnknown *)&cf, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &cookie))) return 1;
    Sleep(2000);
    CoRevokeClassObject(cookie); CoUninitialize();
    return 0;
}

int main(int argc, char **argv)
{
    const char *m = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!strcmp(m, "start")) { printf("= start\n"); return 0; }
    if (!strcmp(m, "race")) return race(argc > 2);
    if (!strcmp(m, "gap")) return gap(argc > 2);
    if (!strcmp(m, "ways")) return ways();
    if (!strcmp(m, "script")) {
        WCHAR s[64] = L"", p[86] = L"";
        int a = GetLocaleInfoEx(NULL, LOCALE_SSCRIPTS, s, 64), b = GetLocaleInfoEx(NULL, LOCALE_SPARENT, p, 86);
        printf("= script %d %ls %d %ls\n", a, s, b, p); return 0;
    }
    if (!strcmp(m, "sort")) return sort_all() != 0;
    if (!strcmp(m, "compare")) { printf("= compare %d\n", CompareStringW(LOCALE_USER_DEFAULT, NORM_IGNORECASE, L"co-op", -1, L"Coop", -1)); return 0; }
    if (!strcmp(m, "locales")) {
        int n = argc > 2 ? atoi(argv[2]) : 1, all[7] = { 0 };
        unsigned long long first = 0;
        for (int i = 0; i < n; i++) {
            h64 = 0xcbf29ce484222325ull;
            stop_at = 5; count = 0; EnumSystemLocalesEx(on_ex, 0, 0, NULL); all[0] = count;
            stop_at = 0;
            count = 0; EnumSystemLocalesW(on_w, LCID_SUPPORTED); all[1] = count;
            count = 0; EnumSystemLocalesA(on_a, LCID_INSTALLED | LCID_ALTERNATE_SORTS); all[2] = count;
            count = 0; EnumSystemLocalesEx(on_ex, LOCALE_ALL, 0, NULL); all[3] = count;
            count = 0; EnumSystemLocalesEx(on_ex, LOCALE_NEUTRALDATA, 0, NULL); all[4] = count;
            count = 0; EnumSystemLocalesEx(on_ex, LOCALE_SPECIFICDATA, 0, NULL); all[5] = count;
            if (!i) first = h64; else if (h64 != first) { printf("FAIL: the list of round %d is another one\n", i); return 1; }
        }
        printf("= locales %016llx %d %d %d %d %d %d\n", first, all[0], all[1], all[2], all[3], all[4], all[5]);
        return 0;
    }
    if (!strcmp(m, "export")) {
        HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        in_addref = CreateEventA(NULL, TRUE, FALSE, NULL);
        if (SUCCEEDED(hr)) hr = marshal(&IID_IUnknown);
        HANDLE t = CreateThread(NULL, 0, exporter, NULL, 0, NULL);
        if (FAILED(hr) || WaitForSingleObject(in_addref, 3000)) { printf("FAIL: the object is not exported (%08lx)\n", hr); return 1; }
        TerminateThread(t, 0); WaitForSingleObject(t, 3000);
        CreateThread(NULL, 0, watchdog, NULL, 0, NULL);
        CoUninitialize();
        printf("= export 0\n");
        return 0;
    }
    if (!strcmp(m, "server")) return argc > 2 && !strcmp(argv[2], "slow") ? slow_server() : 0;   /* the LocalServer32: ends without registering a class, or slow */
    char line[300], self[MAX_PATH + 30] = "\"", key[200]; WCHAR g[40]; HKEY k;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (!strcmp(m, "class") || !strcmp(m, "slow")) {
        GetModuleFileNameA(NULL, self + 1, MAX_PATH); strcat(self, *m == 's' ? "\" server slow" : "\" server");
        StringFromGUID2(&CLSID_None, g, 40); snprintf(key, sizeof key, "Software\\Classes\\CLSID\\%ls\\LocalServer32", g);
        for (int v = 0; v < 2; v++) if (!RegCreateKeyExA(HKEY_CURRENT_USER, key, 0, NULL, 0, KEY_ALL_ACCESS | (v ? KEY_WOW64_32KEY : KEY_WOW64_64KEY), NULL, &k, NULL)) {
            RegSetValueExA(k, NULL, 0, REG_SZ, (BYTE *)self, (DWORD)strlen(self) + 1); RegCloseKey(k);
        }
    }
    printf("= ready %lu\n", linux_id(GetCurrentProcessId()));
    while (fgets(line, sizeof line, stdin)) {
        char *c = strtok(line, " \r\n"), *arg = strtok(NULL, " \r\n");
        if (c) { DWORD r = command(c, arg ? arg : ""); printf("= %s %s %lu\n", c, arg ? arg : "", r); }
    }
    return 0;
}
