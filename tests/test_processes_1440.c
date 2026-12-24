/* Start and end of processes and threads:
 *   listed         RD5-1: the handles a new process inherited are in every list when CreateProcess returns
 *   starting CLASS PCR-2: a list of all processes does not wait for one that starts, NtQuerySystemInformation CLASS not for long
 *                  (TITANIA_TEST_HANDLES_DELAY: a child is slow to start)
 *   image [OTHER]  CXR-5: what CreateProcess says of a program file that cannot start, as recorded on Windows 11 10.0.26100 (sweep113,
 *                  q1440.load.CreateProcess.*); OTHER: a program of the other architecture, which starts
 *   descriptors    OOM-15, BRK-11: without a free descriptor (run_tests.sh sets the limit) it says so or works
 *   length         BRK-2: a command line arrives whole or is refused
 *   peb LONG       PCR-7: started from a Linux shell with more than 32766 characters: the PEB has the first 32766 of them
 *   code           PIDA-1: the exit code of a thread whose process ends right behind it (run_tests.sh obeys the STOPME line)
 *   job            BRK-3: a program runs only once it is in its jobs (TITANIA_TEST_LOOK_DELAY: its creator is late)
 *   parent         BRK-4: PROC_THREAD_ATTRIBUTE_HANDLE_LIST names handles of the process of PROC_THREAD_ATTRIBUTE_PARENT_PROCESS */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { DWORD e_ = GetLastError(); printf("FAIL line %d: %s (error %lu) ", __LINE__, #c, e_); printf(__VA_ARGS__); puts(""); fails++; } } while (0)
typedef LONG (WINAPI *query_t)(ULONG, void *, ULONG, ULONG *);
typedef LONG (WINAPI *pquery_t)(HANDLE, ULONG, void *, ULONG, ULONG *);

static WCHAR self[MAX_PATH], dir[MAX_PATH];
static char cmd8[MAX_PATH * 3 + 64];

static BOOL start(const char *args, DWORD flags, void *attrs, PROCESS_INFORMATION *pi)
{
    STARTUPINFOEXA si = { { attrs ? sizeof si : sizeof si.StartupInfo }, attrs };
    snprintf(cmd8, sizeof cmd8, "\"%ls\" %s", self, args);
    return CreateProcessA(NULL, cmd8, NULL, NULL, TRUE, flags | (attrs ? EXTENDED_STARTUPINFO_PRESENT : 0), NULL, NULL, &si.StartupInfo, pi);
}
static DWORD end_of(PROCESS_INFORMATION *pi)
{
    DWORD code = 0xDEAD;
    if (WaitForSingleObject(pi->hProcess, 8000)) TerminateProcess(pi->hProcess, 0xDEAD);
    else GetExitCodeProcess(pi->hProcess, &code);
    CloseHandle(pi->hThread); CloseHandle(pi->hProcess);
    return code;
}

/* ---- listed */
static int listed_in(ULONG cls, DWORD pid, HANDLE process, HANDLE h)
{
    static ULONG_PTR b[1 << 19];
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    query_t qsi = (query_t)(void *)GetProcAddress(nt, "NtQuerySystemInformation");
    pquery_t qip = (pquery_t)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
    ULONG r = 0, n = 0;
    if (cls == 58) {
        if (qip(process, 58, b, sizeof b, &r)) return -1;
        for (ULONG i = 0; i < r / 4; i++) n += ((ULONG *)b)[i] == (ULONG)(ULONG_PTR)h;
    } else if (cls == 51) {
        struct { HANDLE h; ULONG_PTR handles, pointers; ULONG access, type, attributes, reserved; } *e = (void *)(b + 2);
        if (qip(process, 51, b, sizeof b, &r)) return -1;
        for (ULONG_PTR i = 0; i < b[0]; i++) n += e[i].h == h;
    } else if (cls == 64) {
        struct { void *object; ULONG_PTR pid, h; ULONG access; USHORT trace, type; ULONG attributes, reserved; } *e = (void *)(b + 2);
        if (qsi(64, b, sizeof b, &r)) return -1;
        for (ULONG_PTR i = 0; i < b[0]; i++) n += e[i].pid == pid && e[i].h == (ULONG_PTR)h;
    } else if (cls == 16) {
        struct { ULONG pid; BYTE type, attributes; USHORT h; void *object; ULONG access; } *e = (void *)(b + 1);
        if (qsi(16, b, sizeof b, &r)) return -1;
        for (ULONG i = 0; i < *(ULONG *)b; i++) n += e[i].pid == pid && e[i].h == (USHORT)(ULONG_PTR)h;
    } else {
        if (qsi(5, b, sizeof b, &r)) return -1;
        for (BYTE *p = (BYTE *)b;; p += *(ULONG *)p) {
            DWORD real = 0;
            if (*(ULONG_PTR *)(p + (sizeof(void *) == 8 ? 0x50 : 0x44)) == pid && !process) return *(ULONG *)(p + (sizeof(void *) == 8 ? 0x60 : 0x4C)) != 0;
            if (*(ULONG_PTR *)(p + (sizeof(void *) == 8 ? 0x50 : 0x44)) == pid) return GetProcessHandleCount(process, &real) && real && *(ULONG *)(p + (sizeof(void *) == 8 ? 0x60 : 0x4C)) == real;
            if (!*(ULONG *)p) return -2;
        }
    }
    return (int)n;
}
static void listed(void)
{
    static const ULONG cls[] = { 58, 51, 64, 16, 5 };
    SECURITY_ATTRIBUTES inherit = { sizeof inherit, NULL, TRUE };
    HANDLE ev = CreateEventA(&inherit, TRUE, FALSE, NULL);
    for (int i = 0; i < 5; i++) {
        PROCESS_INFORMATION pi;
        if (!start("nothing", CREATE_SUSPENDED, NULL, &pi)) { CHECK(0, "class %lu", cls[i]); continue; }
        if (cls[i] == 5) {   /* it goes on opening handles of its own until its set-up is over: GetThreadContext waits for that */
            CONTEXT c = { .ContextFlags = CONTEXT_CONTROL };
            CHECK(listed_in(5, pi.dwProcessId, NULL, ev) == 1, "class 5 at once: no handles");
            CHECK(GetThreadContext(pi.hThread, &c), "GetThreadContext");
        }
        const int n = listed_in(cls[i], pi.dwProcessId, pi.hProcess, ev);
        CHECK(n == 1, "class %lu: %d", cls[i], n);
        TerminateProcess(pi.hProcess, 0); end_of(&pi);
    }
}

/* ---- starting */
static void starting(ULONG cls)
{
    static ULONG_PTR b[1 << 19]; ULONG r; PROCESS_INFORMATION pi[2]; PERFORMANCE_INFORMATION info; PROCESSENTRY32 e = { sizeof e }; int found = 0;
    for (int i = 0; i < 2; i++) if (!start("nothing", CREATE_SUSPENDED, NULL, &pi[i])) { CHECK(0, "start"); return; }
    ULONGLONG t = GetTickCount64();
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPALL, 0);
    for (BOOL ok = Process32First(s, &e); ok; ok = Process32Next(s, &e)) found += e.th32ProcessID == pi[0].dwProcessId || e.th32ProcessID == pi[1].dwProcessId;
    CHECK(found == 2 && GetTickCount64() - t < 1000, "Toolhelp: %d of 2 after %lu ms", found, (ULONG)(GetTickCount64() - t));
    t = GetTickCount64();
    CHECK(K32GetPerformanceInfo(&info, sizeof info) && GetTickCount64() - t < 1000, "GetPerformanceInfo after %lu ms", (ULONG)(GetTickCount64() - t));
    t = GetTickCount64();
    query_t qsi = (query_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    CHECK(!qsi(cls, b, sizeof b, &r) && GetTickCount64() - t < 3500, "class %lu after %lu ms", cls, (ULONG)(GetTickCount64() - t));
    for (int i = 0; i < 2; i++) { TerminateProcess(pi[i].hProcess, 0); end_of(&pi[i]); }
}

/* ---- peb */
static void peb(void)
{
    const BYTE *p = (const BYTE *)NtCurrentTeb()->ProcessEnvironmentBlock; const int ptr = sizeof(void *) == 8;
    const UNICODE_STRING *c = (const void *)(*(const BYTE *const *)(p + (ptr ? 0x20 : 0x10)) + (ptr ? 0x70 : 0x40));
    CHECK(wcslen(GetCommandLineW()) == 32766, "GetCommandLineW: %u characters", (unsigned)wcslen(GetCommandLineW()));
    CHECK(c->Length == 65532 && c->MaximumLength == 65534 && !c->Buffer[32766] && c->Buffer[32765] == L'0', "Length %u, MaximumLength %u", c->Length, c->MaximumLength);
}

/* ---- image */
static WCHAR *in_dir(const WCHAR *name) { static WCHAR p[4][MAX_PATH]; static int k; k = (k + 1) & 3; swprintf(p[k], MAX_PATH, L"%ls\\%ls", dir, name); return p[k]; }
static void put(const WCHAR *path, const void *d, DWORD n, SECURITY_ATTRIBUTES *sa)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 7, sa, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, d, n, &n, NULL), "%ls", path);
    CloseHandle(h);
}
/* as the application and as the command line; want: the error, 0: it starts */
static void starts(int line, const WCHAR *path, DWORD want)
{
    for (int i = 0; i < 2; i++) {
        WCHAR cmd[MAX_PATH + 4]; STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
        swprintf(cmd, MAX_PATH + 4, L"\"%ls\"", path);
        memset(&pi, 0x55, sizeof pi); SetLastError(0xBEEF);
        const BOOL ok = CreateProcessW(i ? NULL : path, i ? cmd : NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
        const DWORD e = GetLastError();
        if (ok ? want != 0 : e != want) { printf("FAIL line %d: %ls as the %s: %d, error %lu instead of %lu\n", line, path, i ? "command line" : "application", ok, ok ? 0 : e, want); fails++; }
        if (ok) { TerminateProcess(pi.hProcess, 0); end_of(&pi); }
    }
}
#define STARTS(p, want) starts(__LINE__, p, want)
static void image(const char *other)
{
    static const char text[] = "this is only text, long enough to be more than a DOS header needs it to be......";
    HANDLE h = CreateFileW(self, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    DWORD size = GetFileSize(h, NULL), n = 0, pe;
    BYTE *f = malloc(size);
    CHECK(f && ReadFile(h, f, size, &n, NULL) && n == size, "%ls", self);
    CloseHandle(h);
    memcpy(&pe, f + 0x3C, 4);

    put(in_dir(L"whole.exe"), f, size, NULL); STARTS(in_dir(L"whole.exe"), 0);
    static const DWORD cut[] = { 0x20, 0x90, 0x400 };   /* (without its whole DOS header: q1440.dos.32_bytes.exe) */
    for (int i = 0; i < 3; i++) { put(in_dir(L"cut.exe"), f, cut[i], NULL); STARTS(in_dir(L"cut.exe"), i ? ERROR_BAD_EXE_FORMAT : ERROR_EXE_MACHINE_TYPE_MISMATCH); }
    put(in_dir(L"cut.exe"), f, size / 2, NULL); STARTS(in_dir(L"cut.exe"), ERROR_BAD_EXE_FORMAT);
    static const WORD machine[] = { IMAGE_FILE_MACHINE_ARMNT, IMAGE_FILE_MACHINE_ARM64 };
    const WORD own = *(WORD *)(f + pe + 4);
    for (int i = 0; i < 2; i++) {
        memcpy(f + pe + 4, &machine[i], 2);
        put(in_dir(L"machine.exe"), f, size, NULL); STARTS(in_dir(L"machine.exe"), (sizeof(void *) == 8) == !i ? ERROR_BAD_EXE_FORMAT : ERROR_EXE_MACHINE_TYPE_MISMATCH);   /* (q1440.kinds.PE_ARM, PE_ARM64) */
    }
    memcpy(f + pe + 4, &own, 2);
    h = CreateFileW(in_dir(L"whole.exe"), GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "without sharing");
    STARTS(in_dir(L"whole.exe"), ERROR_SHARING_VIOLATION);
    CloseHandle(h);
    h = CreateFileW(in_dir(L"whole.exe"), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    STARTS(in_dir(L"whole.exe"), 0);
    CloseHandle(h);
    SECURITY_DESCRIPTOR sd; ACL acl; SECURITY_ATTRIBUTES nobody = { sizeof nobody, &sd, FALSE };
    InitializeSecurityDescriptor(&sd, 1); InitializeAcl(&acl, sizeof acl, ACL_REVISION); SetSecurityDescriptorDacl(&sd, TRUE, &acl, FALSE);
    put(in_dir(L"unreadable.dll"), "MZ", 2, &nobody); STARTS(in_dir(L"unreadable.dll"), ERROR_ACCESS_DENIED);
    put(in_dir(L"unreadable.exe"), f, size, &nobody); STARTS(in_dir(L"unreadable.exe"), ERROR_ACCESS_DENIED);
    /* FILE_EXECUTE is needed, FILE_READ_DATA is not (q1440.rights.read, q1440.rights.execute) */
    SID everyone = { SID_REVISION, 1, SECURITY_WORLD_SID_AUTHORITY, { SECURITY_WORLD_RID } }; BYTE aces[128];
    static const DWORD right[] = { FILE_READ_DATA, FILE_EXECUTE };
    for (int i = 0; i < 2; i++) {
        CHECK(InitializeAcl((ACL *)aces, sizeof aces, ACL_REVISION) && AddAccessAllowedAce((ACL *)aces, ACL_REVISION, right[i] | READ_CONTROL | SYNCHRONIZE | FILE_READ_ATTRIBUTES | DELETE, &everyone), "ACL");
        SetSecurityDescriptorDacl(&sd, TRUE, (ACL *)aces, FALSE);
        put(in_dir(i ? L"execute.exe" : L"read.exe"), f, size, &nobody); STARTS(in_dir(i ? L"execute.exe" : L"read.exe"), i ? 0 : ERROR_ACCESS_DENIED);
    }
    CHECK(CreateDirectoryW(in_dir(L"folder"), NULL), "folder"); STARTS(in_dir(L"folder"), ERROR_ACCESS_DENIED);

    /* a program for DOS: the bytes at 0x3C are its own (q1440.dos, q1440.kinds.MZ_e_lfanew_behind_the_end); what was right before */
    BYTE dos[0x60] = "MZ"; memset(dos + 0x3C, 0x7F, 4);
    put(in_dir(L"dos.exe"), dos, sizeof dos, NULL); STARTS(in_dir(L"dos.exe"), ERROR_EXE_MACHINE_TYPE_MISMATCH);
    put(in_dir(L"text.dll"), text, 80, NULL); STARTS(in_dir(L"text.dll"), ERROR_BAD_EXE_FORMAT);
    put(in_dir(L"empty.dll"), text, 0, NULL); STARTS(in_dir(L"empty.dll"), ERROR_BAD_EXE_FORMAT);
    STARTS(in_dir(L"missing.exe"), ERROR_FILE_NOT_FOUND);
    if (other && *other) { WCHAR w[MAX_PATH]; swprintf(w, MAX_PATH, L"%hs", other); STARTS(w, 0); }
    /* a folder does not hide the program beside it */
    put(in_dir(L"folder.exe"), f, size, NULL);
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi; WCHAR cmd[MAX_PATH + 4];
    swprintf(cmd, MAX_PATH + 4, L"\"%ls\"", in_dir(L"folder"));
    const BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
    CHECK(ok, "folder.exe beside folder");
    if (ok) { TerminateProcess(pi.hProcess, 0); end_of(&pi); }
    free(f);
}

/* ---- descriptors */
static void descriptors(void)
{
    static HANDLE h[4096]; int n = 0, started = 0;
    PROCESS_INFORMATION pi;
    CHECK(start("nothing", 0, NULL, &pi) && end_of(&pi) == 42, "with descriptors");   /* (what is made once is there) */
    while (n < 4096 && (h[n] = CreateFileW(self, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE) n++;
    CHECK(n > 16 && n < 4096 && GetLastError() == ERROR_TOO_MANY_OPEN_FILES, "%d files", n);
    for (int freed = 0; !started && freed < 16 && n; freed++) {
        const DWORD t = GetTickCount();
        const BOOL ok = start("nothing", 0, NULL, &pi);
        const DWORD e = GetLastError();
        if (ok) { CHECK(pi.dwThreadId && GetTickCount() - t < 5000, "%d free: thread %lu after %lu ms", freed, pi.dwThreadId, GetTickCount() - t); CHECK(end_of(&pi) == 42, "%d free", freed); started = 1; }
        else CHECK((SetLastError(e), e == ERROR_TOO_MANY_OPEN_FILES), "%d free", freed);
        CloseHandle(h[--n]);
    }
    CHECK(started, "never");
    while (n) CloseHandle(h[--n]);
}

/* ---- length: the child's exit code is the length of its command line; as recorded (sweep413, q1440.length) */
static void length(void)
{
    static WCHAR w[70100]; static char a[70100];
    static const struct { int n; DWORD want, want_a; } row[] = { { 1000, 0, 0 }, { 32766, 0, 0 }, { 32767, ERROR_FILENAME_EXCED_RANGE, ERROR_INVALID_PARAMETER }, { 32768, ERROR_FILENAME_EXCED_RANGE, ERROR_INVALID_PARAMETER },
        { 40000, ERROR_FILENAME_EXCED_RANGE, ERROR_INVALID_PARAMETER }, { 65535, ERROR_FILENAME_EXCED_RANGE, ERROR_FILENAME_EXCED_RANGE }, { 70000, ERROR_FILENAME_EXCED_RANGE, ERROR_FILENAME_EXCED_RANGE } };
    SetEnvironmentVariableA("TPROC_LENGTH", "1");
    for (int i = 0; i < 14; i++) {
        const int n = row[i / 2].n; const DWORD want = i & 1 ? row[i / 2].want_a : row[i / 2].want;
        STARTUPINFOW si = { sizeof si }; STARTUPINFOA sa = { sizeof sa }; PROCESS_INFORMATION pi = { 0 };
        int k = swprintf(w, 70100, L"\"%ls\" ", self);
        while (k < n - 1) { w[k] = L'a' + k % 26; k++; }
        w[k++] = L'Z'; w[k] = 0;
        for (int j = 0; j <= k; j++) a[j] = (char)w[j];
        const BOOL ok = i & 1 ? CreateProcessA(NULL, a, NULL, NULL, FALSE, 0, NULL, NULL, &sa, &pi) : CreateProcessW(NULL, w, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        const DWORD e = GetLastError(), code = ok ? end_of(&pi) : 0;
        CHECK(want ? !ok && e == want : ok && code == (DWORD)n, "%d characters, %c: %d, error %lu, %lu arrived", n, i & 1 ? 'A' : 'W', ok, e, code);
    }
    /* a batch file: cmd.exe /c goes in front */
    static const char bat[] = "@exit 7\r\n";
    put(in_dir(L"long.bat"), bat, sizeof bat - 1, NULL);
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    int k = swprintf(w, 70100, L"\"%ls\" ", in_dir(L"long.bat"));
    while (k < 32766) w[k++] = L'b';
    w[k] = 0;
    const BOOL ok = CreateProcessW(NULL, w, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(!ok && GetLastError() == ERROR_FILENAME_EXCED_RANGE, "batch: %d, code %lu", ok, ok ? end_of(&pi) : 0);
}

/* ---- a page shared with the other processes of a mode */
struct page { volatile LONG tid, go, value; };
static struct page *shared_page(DWORD owner)
{
    char name[64]; snprintf(name, sizeof name, "tproc_%lu", owner);
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(struct page), name);
    return MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);
}

/* ---- code */
static DWORD WINAPI returns_77(void *p) { while (!((struct page *)p)->go) Sleep(1); return 77; }
static char linux_state(DWORD pid)
{
    char path[64], b[512] = ""; snprintf(path, sizeof path, "Z:\\proc\\%lu\\stat", linux_id(pid));
    FILE *f = fopen(path, "r"); if (!f) return 0;
    if (!fgets(b, sizeof b, f)) b[0] = 0;
    fclose(f);
    const char *q = strrchr(b, ')'); return q && q[1] ? q[2] : 0;
}
static int code_child(DWORD owner)
{
    struct page *p = shared_page(owner);
    DWORD tid; HANDLE t = CreateThread(NULL, 0, returns_77, p, 0, &tid);
    p->tid = (LONG)tid;
    for (int i = 0; i < 5000 && linux_state(owner) != 'T'; i++) Sleep(1);
    p->go = 1;
    WaitForSingleObject(t, INFINITE);
    TerminateProcess(GetCurrentProcess(), 5);
    return 1;
}
static void code(void)
{
    struct page *p = shared_page(GetCurrentProcessId()); PROCESS_INFORMATION pi; char args[64]; DWORD c = 0;
    snprintf(args, sizeof args, "code_child %lu", GetCurrentProcessId());
    if (!start(args, 0, NULL, &pi)) { CHECK(0, "start"); return; }
    for (int i = 0; i < 5000 && !p->tid; i++) Sleep(1);
    HANDLE t = OpenThread(THREAD_ALL_ACCESS, FALSE, (DWORD)p->tid);
    CHECK(t, "OpenThread");
    printf("STOPME %lu %lu\n", linux_id(GetCurrentProcessId()), linux_id(pi.dwProcessId)); fflush(stdout);
    CHECK(WaitForSingleObject(t, 8000) == 0 && GetExitCodeThread(t, &c) && c == 77, "thread: %lu", c);
    c = end_of(&pi);
    CHECK(c == 5, "process: %lu", c);
    CloseHandle(t);
}

/* ---- job */
static int job_child(void) { BOOL in = FALSE; return IsProcessInJob(GetCurrentProcess(), NULL, &in) ? 10 + in : 1; }
static int job_creator(void)   /* ended while it starts one */
{
    PROCESS_INFORMATION pi; HANDLE j = CreateJobObjectA(NULL, NULL), e = OpenEventA(EVENT_ALL_ACCESS, FALSE, "tproc_creates");
    if (!AssignProcessToJobObject(j, GetCurrentProcess())) return 1;
    SetEvent(e);
    start("job_orphan", 0, NULL, &pi);
    return 2;
}
static void job(void)
{
    PROCESS_INFORMATION pi; HANDLE j = CreateJobObjectA(NULL, NULL); BYTE buf[256]; SIZE_T n = sizeof buf;
    LPPROC_THREAD_ATTRIBUTE_LIST l = (void *)buf;
    HANDLE creates = CreateEventA(NULL, TRUE, FALSE, "tproc_creates"), ran = CreateEventA(NULL, TRUE, FALSE, "tproc_ran");
    CHECK(start("job_creator", 0, NULL, &pi) && !WaitForSingleObject(creates, 5000), "creator");
    Sleep(200);
    TerminateProcess(pi.hProcess, 9); end_of(&pi);
    CHECK(!WaitForSingleObject(ran, 3000), "a program whose creator has ended before it was in the job does not run");

    CHECK(InitializeProcThreadAttributeList(l, 1, 0, &n) && UpdateProcThreadAttribute(l, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST, &j, sizeof j, NULL, NULL), "list");
    BOOL ok = start("job_child", 0, l, &pi); DWORD c = ok ? end_of(&pi) : 0;
    CHECK(c == 11, "JOB_LIST: %d, %lu", ok, c);
    CHECK(AssignProcessToJobObject(j, GetCurrentProcess()), "Assign");
    ok = start("job_child", 0, NULL, &pi); c = ok ? end_of(&pi) : 0;
    CHECK(c == 11, "the creator's job: %d, %lu", ok, c);
    ok = start("job_child", CREATE_SUSPENDED, NULL, &pi);
    CHECK(ok && WaitForSingleObject(pi.hProcess, 100) == WAIT_TIMEOUT && ResumeThread(pi.hThread) == 1, "suspended");
    c = ok ? end_of(&pi) : 0;
    CHECK(c == 11, "suspended: %lu", c);
}

/* ---- parent: as recorded (sweep413, q1440.parent.with_a_handle_list) */
static int parent_helper(DWORD owner)
{
    struct page *p = shared_page(owner); SECURITY_ATTRIBUTES inherit = { sizeof inherit, NULL, TRUE }; char name[64];
    for (int i = 0; i < 300; i++) CreateEventA(NULL, TRUE, FALSE, NULL);   /* (a value the caller does not have) */
    snprintf(name, sizeof name, "tproc_ev_%lu", owner);
    HANDLE h = CreateEventA(&inherit, TRUE, FALSE, name);
    p->value = (LONG)(ULONG_PTR)h;
    for (;; Sleep(1)) switch (p->go) {
        case 1: return 0;
        case 2: SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0); p->go = 0; break;
        case 3: CloseHandle(h); p->go = 0; break;
    }
}
static void parent(void)
{
    struct page *p = shared_page(GetCurrentProcessId()); PROCESS_INFORMATION helper, pi; char args[64]; BYTE buf[256]; SIZE_T n = sizeof buf;
    SECURITY_ATTRIBUTES inherit = { sizeof inherit, NULL, TRUE };
    snprintf(args, sizeof args, "tproc_ev_%lu", GetCurrentProcessId());
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, args), mine = NULL;
    snprintf(args, sizeof args, "parent_helper %lu", GetCurrentProcessId());
    if (!start(args, 0, NULL, &helper)) { CHECK(0, "helper"); return; }
    for (int i = 0; i < 5000 && !p->value; i++) Sleep(1);
    HANDLE v = (HANDLE)(ULONG_PTR)(DWORD)p->value;
    static const struct { const char *name; int here, inheritable, tell; BOOL ok; } row[] = {
        { "only in the parent", 0, 0, 0, TRUE }, { "in both", 1, 1, 0, TRUE }, { "in both, not inheritable here", 1, 0, 0, TRUE },
        { "in both, not inheritable in the parent", 1, 1, 2, FALSE }, { "only here", 1, 1, 3, FALSE } };
    for (int i = 0; i < 5; i++) {
        LPPROC_THREAD_ATTRIBUTE_LIST l = (void *)buf; DWORD flags;
        if (row[i].here) for (int k = 0; k < 2000 && mine != v; k++) mine = CreateEventA(&inherit, TRUE, FALSE, NULL);
        CHECK(row[i].here ? mine == v && SetHandleInformation(v, HANDLE_FLAG_INHERIT, row[i].inheritable) : !GetHandleInformation(v, &flags), "the value %p here", v);
        if (row[i].tell) { p->go = row[i].tell; for (int k = 0; k < 5000 && p->go; k++) Sleep(1); CHECK(!p->go, "the helper does not answer"); }
        ResetEvent(ev); n = sizeof buf;
        CHECK(InitializeProcThreadAttributeList(l, 2, 0, &n) && UpdateProcThreadAttribute(l, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &v, sizeof v, NULL, NULL)
              && UpdateProcThreadAttribute(l, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &helper.hProcess, sizeof(HANDLE), NULL, NULL), "list");
        snprintf(args, sizeof args, "parent_child %lu", (DWORD)p->value);
        const BOOL ok = start(args, 0, l, &pi); const DWORD e = GetLastError(), c = ok ? end_of(&pi) : 0, set = !WaitForSingleObject(ev, 0);
        CHECK(row[i].ok ? c == 42 && set : !ok && e == ERROR_INVALID_PARAMETER, "%s: %d, error %lu, code %lu, the parent's event %sset", row[i].name, ok, e, c, set ? "" : "not ");
        CHECK(!row[i].here || WaitForSingleObject(mine, 0) == WAIT_TIMEOUT, "our event was given to it");
    }
    p->go = 1; end_of(&helper);
}

int main(int argc, char **argv)
{
    if (GetEnvironmentVariableA("TPROC_LENGTH", NULL, 0)) {
        const WCHAR *c = GetCommandLineW(); const size_t n = wcslen(c);
        return n && c[n - 1] == L'Z' ? (int)n : -1;
    }
    const char *mode = argc > 1 ? argv[1] : "";
    const DWORD arg = argc > 2 ? strtoul(argv[2], NULL, 10) : 0;
    GetModuleFileNameW(NULL, self, MAX_PATH);
    if (!strcmp(mode, "nothing")) return 42;
    if (!strcmp(mode, "code_child")) return code_child(arg);
    if (!strcmp(mode, "job_child")) return job_child();
    if (!strcmp(mode, "job_creator")) return job_creator();
    if (!strcmp(mode, "job_orphan")) return !SetEvent(OpenEventA(EVENT_ALL_ACCESS, FALSE, "tproc_ran"));
    if (!strcmp(mode, "parent_helper")) return parent_helper(arg);
    if (!strcmp(mode, "parent_child")) return SetEvent((HANDLE)(ULONG_PTR)arg) ? 42 : 1;
    WCHAR tmp[MAX_PATH]; GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%lstproc_%lu", tmp, GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    if (!strcmp(mode, "listed")) listed();
    else if (!strcmp(mode, "starting")) starting(arg);
    else if (!strcmp(mode, "peb")) peb();
    else if (!strcmp(mode, "image")) image(argc > 2 ? argv[2] : NULL);
    else if (!strcmp(mode, "descriptors")) descriptors();
    else if (!strcmp(mode, "length")) length();
    else if (!strcmp(mode, "code")) code();
    else if (!strcmp(mode, "job")) job();
    else if (!strcmp(mode, "parent")) parent();
    else { printf("no such mode\n"); return 2; }
    if (fails) printf("PROCESSES %s: %d FAILURES\n", mode, fails);
    else printf("PROCESSES %s OK\n", mode);
    return fails != 0;
}
