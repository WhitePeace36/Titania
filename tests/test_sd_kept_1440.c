/* A security descriptor of any length stays with its object: a second process gets what the descriptor gives it and not
 * one right more. (Bug: one that did not fit its store was left out, and the object was open to everybody: named events,
 * mutexes, semaphores and timers over 2044 bytes, sections, pipes and private namespaces over 16384, named jobs always.)
 * Each descriptor is N entries for a stranger and, as the last one, the rights that everybody has. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { DWORD e_ = GetLastError(); if (!(c)) { fails++; printf("FAIL line %d (error %lu): ", __LINE__, (unsigned long)e_); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

enum { EVENT, MUTEX, SEMAPHORE, TIMER, SECTION, FILE_SECTION, PIPE, JOB, KINDS };
static const struct { const char *name; DWORD has, lacks; } kind[KINDS] = {
    { "event", SYNCHRONIZE, EVENT_MODIFY_STATE }, { "mutex", SYNCHRONIZE, MUTEX_MODIFY_STATE },
    { "semaphore", SYNCHRONIZE, SEMAPHORE_MODIFY_STATE }, { "timer", SYNCHRONIZE, TIMER_MODIFY_STATE },
    { "section", FILE_MAP_READ, FILE_MAP_WRITE }, { "file section", FILE_MAP_READ, FILE_MAP_WRITE },
    { "pipe", FILE_GENERIC_READ, FILE_WRITE_DATA }, { "job", JOB_OBJECT_QUERY, JOB_OBJECT_TERMINATE } };
/* strangers: a descriptor of about 1 KiB, 4 KiB, 20 KiB and the longest DACL there is (64 KiB) */
static const int count[] = { 40, 170, 830, 2728 };
#define SIZES (int)(sizeof count / sizeof *count)
#define SECTION_BYTES 0x5000

static struct { SID_IDENTIFIER_AUTHORITY a; } nt = { SECURITY_NT_AUTHORITY }, world = { SECURITY_WORLD_SID_AUTHORITY };
static SECURITY_ATTRIBUTES *with(int strangers, DWORD everybody)
{
    static SECURITY_ATTRIBUTES sa;
    static SECURITY_DESCRIPTOR sd;
    static DWORD acl[65536 / 4];
    PSID stranger = NULL, all = NULL;
    AllocateAndInitializeSid(&nt.a, 2, 32, 9999, 0, 0, 0, 0, 0, 0, &stranger);
    AllocateAndInitializeSid(&world.a, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &all);
    BOOL ok = InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) && InitializeAcl((ACL *)acl, 65532, ACL_REVISION);
    for (int i = 0; ok && i < strangers; i++) ok = AddAccessAllowedAce((ACL *)acl, ACL_REVISION, GENERIC_ALL, stranger);
    if (ok && everybody) ok = AddAccessAllowedAce((ACL *)acl, ACL_REVISION, everybody | READ_CONTROL, all);
    CHECK(ok && SetSecurityDescriptorDacl(&sd, TRUE, (ACL *)acl, FALSE), "making a descriptor with %d strangers", strangers);
    FreeSid(stranger); FreeSid(all);
    sa.nLength = sizeof sa; sa.lpSecurityDescriptor = &sd; sa.bInheritHandle = FALSE;
    return &sa;
}
static int entries(HANDLE h)   /* of its DACL; -1: it has none, -2: it cannot be read */
{
    DWORD n = 0;
    BOOL present = FALSE, def;
    ACL *acl = NULL;
    GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, NULL, 0, &n);
    if (!n) return -2;
    void *sd = malloc(n);
    int r = -2;
    if (GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, sd, n, &n) && GetSecurityDescriptorDacl(sd, &present, &acl, &def))
        r = present && acl ? acl->AceCount : -1;
    free(sd);
    return r;
}
static const WCHAR *name(int k, int s, DWORD owner)
{
    static WCHAR b[80];
    wsprintfW(b, k == PIPE ? L"\\\\.\\pipe\\sdkept-%u-%d-%d" : L"Local\\sdkept-%u-%d-%d", owner, k, s);
    return b;
}
static HANDLE make(int k, int s, DWORD owner, SECURITY_ATTRIBUTES *sa, HANDLE file)
{
    const WCHAR *n = s < 0 ? NULL : name(k, s, owner);
    HANDLE h;
    switch (k) {
    case EVENT: return CreateEventW(sa, TRUE, FALSE, n);
    case MUTEX: return CreateMutexW(sa, FALSE, n);
    case SEMAPHORE: return CreateSemaphoreW(sa, 1, 5, n);
    case TIMER: return CreateWaitableTimerW(sa, TRUE, n);
    case SECTION: return CreateFileMappingW(INVALID_HANDLE_VALUE, sa, PAGE_READWRITE, 0, SECTION_BYTES, n);
    case FILE_SECTION: return CreateFileMappingW(file, sa, PAGE_READWRITE, 0, SECTION_BYTES, n);
    case PIPE:
        h = CreateNamedPipeW(n, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | WRITE_DAC, PIPE_TYPE_BYTE, 3, 512, 512, 0, sa);
        return h == INVALID_HANDLE_VALUE ? NULL : h;
    default: return CreateJobObjectW(sa, n);
    }
}
static HANDLE open_it(int k, int s, DWORD owner, DWORD access)
{
    const WCHAR *n = name(k, s, owner);
    HANDLE h;
    switch (k) {
    case EVENT: return OpenEventW(access, FALSE, n);
    case MUTEX: return OpenMutexW(access, FALSE, n);
    case SEMAPHORE: return OpenSemaphoreW(access, FALSE, n);
    case TIMER: return OpenWaitableTimerW(access, FALSE, n);
    case SECTION: case FILE_SECTION: return OpenFileMappingW(access, FALSE, n);
    case PIPE:
        h = CreateFileW(n, access, 0, NULL, OPEN_EXISTING, 0, NULL);
        return h == INVALID_HANDLE_VALUE ? NULL : h;
    default: return OpenJobObjectW(access, FALSE, n);
    }
}
static HANDLE boundary(DWORD owner)
{
    WCHAR b[40];
    PSID all = NULL;
    wsprintfW(b, L"sdkept-%u", owner);
    HANDLE h = CreateBoundaryDescriptorW(b, 0);
    AllocateAndInitializeSid(&world.a, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &all);
    AddSIDToBoundaryDescriptor(&h, all);
    FreeSid(all);
    return h;
}

/* the second process; changed: the first one has given each object of the last size another descriptor since */
static int second(DWORD owner, HANDLE inherited, int changed)
{
    HANDLE file = CreateFileW(L"sdkept.dat", GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    for (int k = 0; k < KINDS; k++) for (int s = changed ? SIZES : 0; s < SIZES + changed; s++) {
        int want = s < SIZES ? count[s] + 1 : 301;
        SetLastError(0xdead);
        HANDLE h = open_it(k, s, owner, kind[k].has | kind[k].lacks);
        CHECK(!h && GetLastError() == ERROR_ACCESS_DENIED, "%s, %d entries: open for a right it does not give: %p", kind[k].name, want, h);
        if (h) { CloseHandle(h); continue; }
        SetLastError(0xdead);
        h = make(k, s, owner, NULL, file);
        CHECK(!h && GetLastError() == ERROR_ACCESS_DENIED, "%s, %d entries: Create of the existing one: %p", kind[k].name, want, h);
        if (h) CloseHandle(h);
        h = open_it(k, s, owner, kind[k].has | READ_CONTROL);
        CHECK(h != NULL, "%s, %d entries: open for the right it gives", kind[k].name, want);
        if (!h) continue;
        int n = entries(h);
        CHECK(n == want, "%s: %d entries, not %d", kind[k].name, n, want);
        if (k == SECTION || k == FILE_SECTION) {
            const char *v = (const char *)MapViewOfFile(h, FILE_MAP_READ, 0, 0, 0);
            int last = k == SECTION ? s : SIZES;   /* the file's sections are one file */
            CHECK(v && v[0] == 'a' + last && v[SECTION_BYTES - 1] == 'A' + last, "%s, %d entries: what the first process wrote", kind[k].name, want);
            if (v) UnmapViewOfFile(v);
        }
        CloseHandle(h);
    }
    if (changed) return fails;
    HANDLE bd = boundary(owner), ns;
    SetLastError(0xdead);
    ns = OpenPrivateNamespaceW(bd, L"theirs");
    CHECK(!ns && GetLastError() == ERROR_ACCESS_DENIED, "private namespace: %p", ns);
    DeleteBoundaryDescriptor(bd);
    int n = entries(inherited);
    CHECK(n == 2729, "the inherited event: %d entries, not 2729", n);
    HANDLE dup = NULL;
    SetLastError(0xdead);
    CHECK(!DuplicateHandle(GetCurrentProcess(), inherited, GetCurrentProcess(), &dup, EVENT_MODIFY_STATE, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
          "the inherited event: a duplicate with a right that nobody gave");
    n = entries(GetCurrentProcess());
    CHECK(n == 2729, "this process: %d entries, not 2729", n);
    n = entries(GetCurrentThread());
    CHECK(n == 831, "this thread: %d entries, not 831", n);
    return fails;
}
static int run_second(HANDLE inherited, int changed, SECURITY_ATTRIBUTES *psa, SECURITY_ATTRIBUTES *tsa)
{
    char self[MAX_PATH], cmd[MAX_PATH + 80];
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    DWORD code = 99;
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" second %lu %lu %d", self, GetCurrentProcessId(), (unsigned long)(ULONG_PTR)inherited, changed);
    BOOL ok = CreateProcessA(self, cmd, psa, tsa, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess");
    if (!ok) return 1;
    CHECK(WaitForSingleObject(pi.hProcess, 60000) == WAIT_OBJECT_0, "the second process does not end");
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return (int)code;
}
/* Run by itself with TITANIA_TEST_HOOKS=1 TT_TEST_SD_NO_MEMORY=1: there is no memory for an object's descriptor. It is
 * then one that nobody else can use, and a change says that it failed */
static int no_memory(void)
{
    HANDLE h = CreateEventW(with(1, SYNCHRONIZE | EVENT_MODIFY_STATE), TRUE, FALSE, NULL), only = NULL, dup = NULL;
    CHECK(h && SetEvent(h), "its creator has the rights it asked for");
    int n = entries(h);
    CHECK(n == 0, "without memory: %d entries, not an empty DACL", n);
    CHECK(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &only, READ_CONTROL, FALSE, 0), "fewer rights");
    SetLastError(0xdead);
    CHECK(!DuplicateHandle(GetCurrentProcess(), only, GetCurrentProcess(), &dup, SYNCHRONIZE, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED, "more rights");
    HANDLE plain = CreateEventW(NULL, TRUE, FALSE, L"Local\\tt_sdkept_nomem_ev");
    int before = entries(plain);
    SetLastError(0xdead);
    CHECK(!SetKernelObjectSecurity(plain, DACL_SECURITY_INFORMATION, with(0, SYNCHRONIZE)->lpSecurityDescriptor) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "a change that cannot be kept");
    n = entries(plain);
    CHECK(n == before, "it changed the descriptor all the same: %d, not %d", n, before);
    return fails;
}
static DWORD WINAPI nothing(void *p) { return p != NULL; }
static DWORD WINAPI until(void *p) { return WaitForSingleObject((HANDLE)p, 60000); }

int main(int argc, char **argv)
{
    if (argc == 5 && !strcmp(argv[1], "second")) return second(strtoul(argv[2], NULL, 10), (HANDLE)(ULONG_PTR)strtoul(argv[3], NULL, 10), atoi(argv[4]));
    if (argc == 2 && !strcmp(argv[1], "nomemory")) {
        no_memory();
        printf(fails ? "TEST_SD_KEPT_1440 NOMEMORY FAILED: %d\n" : "TEST_SD_KEPT_1440 NOMEMORY OK\n", fails);
        return fails != 0;
    }

    static HANDLE h[KINDS][SIZES + 1], file;
    DWORD me = GetCurrentProcessId();
    file = CreateFileW(L"sdkept.dat", GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(file != INVALID_HANDLE_VALUE, "the section's file");
    for (int k = 0; k < KINDS; k++) for (int s = 0; s <= SIZES; s++) {
        h[k][s] = make(k, s, me, s < SIZES ? with(count[s], kind[k].has) : NULL, file);
        CHECK(h[k][s] != NULL, "%s %d: not created", kind[k].name, s);
        if (s < SIZES) { int n = entries(h[k][s]); CHECK(n == count[s] + 1, "%s: %d entries at its creator, not %d", kind[k].name, n, count[s] + 1); }
        if (k != SECTION && k != FILE_SECTION) continue;
        char *v = (char *)MapViewOfFile(h[k][s], FILE_MAP_WRITE, 0, 0, 0);
        CHECK(v != NULL, "%s %d: no view", kind[k].name, s);
        if (v) { v[0] = (char)('a' + s); v[SECTION_BYTES - 1] = (char)('A' + s); UnmapViewOfFile(v); }
    }
    HANDLE bd = boundary(me), ns = CreatePrivateNamespaceW(with(2728, 1), bd, L"ours");
    CHECK(ns != NULL, "private namespace");
    SECURITY_ATTRIBUTES *sa = with(2728, SYNCHRONIZE);
    sa->bInheritHandle = TRUE;
    HANDLE ev = CreateEventW(sa, TRUE, FALSE, NULL), few = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &few, SYNCHRONIZE | READ_CONTROL, TRUE, 0), "a handle for the second process");
    {   /* process and thread: two descriptors at once */
        SECURITY_DESCRIPTOR_CONTROL c; DWORD rev, n = 0;
        with(830, THREAD_QUERY_INFORMATION);
        MakeSelfRelativeSD(sa->lpSecurityDescriptor, NULL, &n);
        SECURITY_ATTRIBUTES tsa = { sizeof tsa, malloc(n), FALSE };
        CHECK(MakeSelfRelativeSD(sa->lpSecurityDescriptor, tsa.lpSecurityDescriptor, &n) && GetSecurityDescriptorControl(tsa.lpSecurityDescriptor, &c, &rev), "the thread's descriptor");
        int bad = run_second(few, 0, with(2728, PROCESS_QUERY_INFORMATION), &tsa);
        CHECK(!bad, "the second process: %d failures", bad);
        free(tsa.lpSecurityDescriptor);
    }
    /* a descriptor that an object gets later is as good */
    for (int k = 0; k < KINDS; k++)
        CHECK(SetKernelObjectSecurity(h[k][SIZES], DACL_SECURITY_INFORMATION, with(300, kind[k].has)->lpSecurityDescriptor), "%s: SetKernelObjectSecurity", kind[k].name);
    int bad = run_second(few, 1, NULL, NULL);
    CHECK(!bad, "the second process, after a change: %d failures", bad);

    /* a thread's: until the thread is gone, however many others there are */
    HANDLE go = CreateEventW(NULL, TRUE, FALSE, NULL), first = CreateThread(NULL, 0x10000, until, go, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(SetKernelObjectSecurity(first, DACL_SECURITY_INFORMATION, with(7, SYNCHRONIZE)->lpSecurityDescriptor) && entries(first) == 8, "a thread's descriptor");
    for (int i = 0; i < 1100; i++) {
        HANDLE t = CreateThread(NULL, 0x10000, nothing, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        if (!t || !SetKernelObjectSecurity(t, DACL_SECURITY_INFORMATION, with(1, SYNCHRONIZE)->lpSecurityDescriptor)) { CHECK(0, "thread %d", i); break; }
        WaitForSingleObject(t, 60000);
        CloseHandle(t);
    }
    int n = entries(first);
    CHECK(n == 8, "a thread's descriptor after 1100 others: %d entries, not 8", n);
    SetEvent(go);
    WaitForSingleObject(first, 60000);

    for (int k = 0; k < KINDS; k++) for (int s = 0; s <= SIZES; s++) CloseHandle(h[k][s]);
    ClosePrivateNamespace(ns, 0); DeleteBoundaryDescriptor(bd);
    CloseHandle(file);
    DeleteFileW(L"sdkept.dat");
    printf(fails ? "TEST_SD_KEPT_1440 FAILED: %d\n" : "TEST_SD_KEPT_1440 OK\n", fails);
    return fails != 0;
}
