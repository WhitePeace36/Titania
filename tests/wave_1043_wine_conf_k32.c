/* wave_1043_wine_conf_k32: the fixes from Wine's kernel32:thread, kernel32:process and kernel32:pipe units on
 * Windows 11 10.0.26100 (each check names the Wine test line it comes from):
 *   thread:  NtQueryInformationThread ThreadAmILastThread / ThreadPerformanceCount rights (thread.c:2482/2502),
 *            GetCurrentThreadStackLimits = TEB DeallocationStack (1163), SetThreadIdealProcessor bound (953),
 *            i386 GetThreadSelectorEntry / ThreadDescriptorTableEntry (1382-1392, 2487),
 *            RegisterWaitForSingleObject WT_EXECUTEINWAITTHREAD runs serially on the wait thread (1527)
 *   process: GetStartupInfoA empty desktop/title and its cached copy (793-904, 5591), TEB RealClientId (4140),
 *            ProcessDebugPort / class 15 rights (4393/4402), GetSystemCpuSetInformation probes (4469-4476),
 *            SystemSupportedProcessorArchitectures2 (5694), job objects not signaled until TerminateJobObject
 *            (3097-3164), a NULL completion port ends the association (3019), ReadProcessMemory count (1869),
 *            CloseHandle(STD_ERROR_HANDLE) (2216), DuplicateHandle SAME_ATTRIBUTES of a pseudo handle (2645),
 *            i386 initial FXSAVE control word (4070)
 *   pipe:    GetNamedPipeClient/ServerProcessId without a buffer (3469/3484), a client connects to the instance
 *            listening longest (3798-3827) */
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>

#ifndef DUPLICATE_SAME_ATTRIBUTES
#define DUPLICATE_SAME_ATTRIBUTES 4
#endif

static int failures, checks;
#define ok(c, ...) do { checks++; if (!(c)) { failures++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

typedef LONG (WINAPI *qit_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef LONG (WINAPI *qip_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef LONG (WINAPI *qsiex_t)(ULONG, void *, ULONG, void *, ULONG, ULONG *);
static qit_t pNtQueryInformationThread;
static qip_t pNtQueryInformationProcess;
static qsiex_t pNtQuerySystemInformationEx;
#define ST_ACCESS_DENIED ((LONG)0xC0000022)

static void test_thread_info_rights(void)
{
    HANDLE lim = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
    ULONG v = 0xdead, rl = 0; LARGE_INTEGER pc;
    ok(lim != NULL, "OpenThread %lu", GetLastError());
    if (!lim) return;
    /* ThreadAmILastThread never looks at the handle: a limited one is enough (thread.c:2482) */
    ok(pNtQueryInformationThread(lim, 12, &v, sizeof v, &rl) == 0 && rl == 4, "AmILastThread limited rl %lu", rl);
    /* ThreadPerformanceCount needs THREAD_QUERY_INFORMATION (thread.c:2502) */
    ok(pNtQueryInformationThread(lim, 11, &pc, sizeof pc, &rl) == ST_ACCESS_DENIED, "PerformanceCount limited");
    ok(pNtQueryInformationThread(GetCurrentThread(), 11, &pc, sizeof pc, &rl) == 0, "PerformanceCount full");
    CloseHandle(lim);
}

static void test_stack_limits(void)
{
    ULONG_PTR lo = 0, hi = 0;
    BYTE *teb = (BYTE *)NtCurrentTeb();
    ULONG_PTR dealloc = *(ULONG_PTR *)(teb + (sizeof(void *) == 8 ? 0x1478 : 0xE0C));
    GetCurrentThreadStackLimits(&lo, &hi);
    ok(lo == dealloc, "low %#llx, DeallocationStack %#llx", (unsigned long long)lo, (unsigned long long)dealloc);
    ok(hi == (ULONG_PTR)((NT_TIB *)teb)->StackBase, "high %#llx", (unsigned long long)hi);
    ok(lo < (ULONG_PTR)&lo && (ULONG_PTR)&lo < hi, "stack range");
}

static void test_ideal_processor(void)
{
    HANDLE me = GetCurrentThread();
    DWORD ncpu = GetActiveProcessorCount(0), maxp = sizeof(void *) == 8 ? 64 : 32, prev = SetThreadIdealProcessor(me, maxp);
    ok(prev != (DWORD)-1, "query");
    SetLastError(0xdeadbeef);
    ok(SetThreadIdealProcessor(me, 65) == (DWORD)-1 && GetLastError() == ERROR_INVALID_PARAMETER, "65: %lu", GetLastError());
    SetLastError(0xdeadbeef);
    ok(SetThreadIdealProcessor(me, 0xFFFFFFFF) == (DWORD)-1 && GetLastError() == ERROR_INVALID_PARAMETER, "-1");
    /* one past MAXIMUM_PROCESSORS of a 32-bit program, and a processor this machine lacks: accepted (thread.c:953) */
    if (maxp == 32) ok(SetThreadIdealProcessor(me, 33) != (DWORD)-1, "33 from a WOW64 program: %lu", GetLastError());
    if (ncpu < 64) ok(SetThreadIdealProcessor(me, ncpu) != (DWORD)-1, "ncpu %lu: %lu", ncpu, GetLastError());
    ok(SetThreadIdealProcessor(me, 64) != (DWORD)-1, "64");
    SetThreadIdealProcessor(me, prev);
}

static void test_selector_entry(void)
{
    LDT_ENTRY e;
    SetLastError(0xdeadbeef);
#ifdef _WIN64
    ok(!GetThreadSelectorEntry(GetCurrentThread(), 0x2B, &e) && GetLastError() == ERROR_NOT_SUPPORTED, "x64: %lu", GetLastError());
#else
    CONTEXT ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.ContextFlags = CONTEXT_SEGMENTS | CONTEXT_CONTROL;   /* (SegCs belongs to CONTROL: thread.c:1367) */
    ok(GetThreadContext(GetCurrentThread(), &ctx), "GetThreadContext %lu", GetLastError());
    /* the null selector, with or without RPL (thread.c:1382/1384) */
    ok(GetThreadSelectorEntry(GetCurrentThread(), 0, &e), "0: %lu", GetLastError());
    ok(GetThreadSelectorEntry(GetCurrentThread(), 3, &e), "3: %lu", GetLastError());
    ok(GetThreadSelectorEntry(GetCurrentThread(), ctx.SegDs, &e), "ds: %lu", GetLastError());
    /* unknown: ERROR_GEN_FAILURE (STATUS_UNSUCCESSFUL), an LDT one too (thread.c:1388/1392) */
    SetLastError(0xdeadbeef);
    ok(!GetThreadSelectorEntry(GetCurrentThread(), 0xdeadbeef, &e) && GetLastError() == ERROR_GEN_FAILURE, "ldt: %lu", GetLastError());
    SetLastError(0xdeadbeef);
    ok(!GetThreadSelectorEntry(GetCurrentThread(), ctx.SegDs + 0x100, &e) && GetLastError() == ERROR_GEN_FAILURE, "gdt: %lu", GetLastError());
    memset(&e, 0x11, sizeof e);
    ok(GetThreadSelectorEntry(GetCurrentThread(), ctx.SegFs, &e), "fs: %lu", GetLastError());
    void *base = (void *)(ULONG_PTR)((e.HighWord.Bits.BaseHi << 24) | (e.HighWord.Bits.BaseMid << 16) | e.BaseLow);
    ok(base == NtCurrentTeb() && (e.HighWord.Bits.Type & ~1) == 0x12 && e.HighWord.Bits.Default_Big, "fs base %p", base);
    /* the class it comes from, with a limited handle (thread.c:2487) */
    struct { DWORD sel; LDT_ENTRY e; } tdi = { ctx.SegCs, {0} };
    HANDLE lim = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
    ULONG rl = 0;
    ok(pNtQueryInformationThread(lim, 6, &tdi, sizeof tdi, &rl) == 0 && tdi.e.LimitLow == 0xFFFF, "class 6");
    memset(&tdi, 0, sizeof tdi);   /* the null selector: success, an empty entry (own-tests wave_1043:104, x86) */
    ok(pNtQueryInformationThread(lim, 6, &tdi, sizeof tdi, &rl) == 0 && tdi.e.LimitLow == 0, "class 6, selector 0");
    CloseHandle(lim);
#endif
}

/* thread.c:1527: two WT_EXECUTEINWAITTHREAD waits run one after the other on their wait thread */
static HANDLE wt_trigger, wt_wait, wt_done, wt_peer;
static volatile LONG wt_timed_out;
static void CALLBACK wt_signal(void *ctx, BOOLEAN fired) { SetEvent((HANDLE)ctx); }
static void CALLBACK wt_first(void *ctx, BOOLEAN fired)
{
    SetEvent(wt_trigger);
    wt_timed_out = WaitForSingleObject(wt_wait, 100) == WAIT_TIMEOUT;
    SetEvent(wt_done);
}
static void CALLBACK wt_unreg_peer(void *ctx, BOOLEAN fired)
{
    UnregisterWaitEx(wt_peer, INVALID_HANDLE_VALUE);   /* its fire may be queued on this thread: must not deadlock */
    SetEvent(wt_done);
}
static void test_wait_thread(void)
{
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL), w1 = NULL, w2 = NULL;
    wt_trigger = CreateEventW(NULL, FALSE, FALSE, NULL);
    wt_wait = CreateEventW(NULL, FALSE, FALSE, NULL);
    wt_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    ok(RegisterWaitForSingleObject(&w2, wt_trigger, wt_signal, wt_wait, INFINITE, WT_EXECUTEONLYONCE | WT_EXECUTEINWAITTHREAD), "reg2");
    ok(RegisterWaitForSingleObject(&w1, ev, wt_first, NULL, INFINITE, WT_EXECUTEONLYONCE | WT_EXECUTEINWAITTHREAD), "reg1");
    SetEvent(ev);
    ok(WaitForSingleObject(wt_done, 5000) == WAIT_OBJECT_0, "first callback");
    ok(wt_timed_out, "the second callback ran during the first");
    ok(WaitForSingleObject(wt_wait, 5000) == WAIT_OBJECT_0, "second callback after the first");
    ok(UnregisterWaitEx(w1, INVALID_HANDLE_VALUE) && UnregisterWaitEx(w2, INVALID_HANDLE_VALUE), "unregister");
    /* a callback unregisters (blocking) another in-wait-thread wait fired in the same round */
    HANDLE a = CreateEventW(NULL, TRUE, FALSE, NULL), b = CreateEventW(NULL, TRUE, FALSE, NULL), wa = NULL;
    ok(RegisterWaitForSingleObject(&wt_peer, b, wt_signal, wt_wait, INFINITE, WT_EXECUTEONLYONCE | WT_EXECUTEINWAITTHREAD), "reg b");
    ok(RegisterWaitForSingleObject(&wa, a, wt_unreg_peer, NULL, INFINITE, WT_EXECUTEONLYONCE | WT_EXECUTEINWAITTHREAD), "reg a");
    SetEvent(b); SetEvent(a);
    ok(WaitForSingleObject(wt_done, 5000) == WAIT_OBJECT_0, "peer unregister hung");
    ok(UnregisterWaitEx(wa, INVALID_HANDLE_VALUE), "unregister a");
    CloseHandle(a); CloseHandle(b); CloseHandle(ev); CloseHandle(wt_trigger); CloseHandle(wt_wait); CloseHandle(wt_done);
}

static int child_startup(void)
{
    STARTUPINFOA si;
    GetStartupInfoA(&si);
    /* given empty by the parent: "" (process.c:793-904) */
    return si.lpDesktop && !*si.lpDesktop && si.lpTitle && !*si.lpTitle ? 0 : 7;
}
static void test_startup_info(const char *self)
{
    char cmd[MAX_PATH + 32], empty[] = "";
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = 99;
    si.lpDesktop = empty; si.lpTitle = empty;
    snprintf(cmd, sizeof cmd, "\"%s\" child_startup", self);
    ok(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess %lu", GetLastError());
    if (pi.hProcess) {
        WaitForSingleObject(pi.hProcess, 10000);
        GetExitCodeProcess(pi.hProcess, &code);
        ok(code == 0, "child saw desktop/title %lu", code);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    /* the ANSI copy is made once, the wide one reads the parameters (process.c:5591) */
    STARTUPINFOA a1, a2; STARTUPINFOW w1, w2;
    GetStartupInfoA(&a1); GetStartupInfoW(&w1);
    BYTE *pp = (BYTE *)NtCurrentTeb()->ProcessEnvironmentBlock->ProcessParameters;
    DWORD *dwx = (DWORD *)(pp + (sizeof(void *) == 8 ? 0x88 : 0x4C));
    ok(*dwx == w1.dwX, "StartingX offset");
    *dwx = ~*dwx;
    GetStartupInfoA(&a2); GetStartupInfoW(&w2);
    ok(a2.dwX == a1.dwX, "ANSI dwX changed");
    ok(w2.dwX == ~w1.dwX, "wide dwX unchanged");
    *dwx = ~*dwx;
}

static void test_real_client_id(void)
{
    BYTE *teb = (BYTE *)NtCurrentTeb();
    ULONG_PTR *rc = (ULONG_PTR *)(teb + (sizeof(void *) == 8 ? 0x7D8 : 0x6B4));
    ok(rc[0] == GetCurrentProcessId() && rc[1] == GetCurrentThreadId(), "RealClientId %llu/%llu", (unsigned long long)rc[0], (unsigned long long)rc[1]);
}

static void test_process_info_rights(void)
{
    HANDLE lim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    HANDLE port = (HANDLE)1; ULONG rl = 0;
    ok(lim != NULL, "OpenProcess %lu", GetLastError());
    /* process.c:4393/4402 */
    ok(pNtQueryInformationProcess(lim, 7, &port, sizeof port, &rl) == ST_ACCESS_DENIED, "DebugPort limited");
    ok(pNtQueryInformationProcess(GetCurrentProcess(), 7, &port, sizeof port, &rl) == 0 && !port, "DebugPort full");
    ok(pNtQueryInformationProcess(lim, 15, NULL, 0, &rl) == ST_ACCESS_DENIED, "class 15 limited");
    PROCESS_BASIC_INFORMATION pbi;
    ok(pNtQueryInformationProcess(lim, 0, &pbi, sizeof pbi, &rl) == 0, "basic limited");
    CloseHandle(lim);
}

typedef BOOL (WINAPI *gcs_t)(void *, ULONG, ULONG *, HANDLE, ULONG);
static void test_cpu_sets(void)
{
    gcs_t GetSystemCpuSetInformation = (gcs_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetSystemCpuSetInformation");
    ULONG size = 0xdeadbeef;
    SetLastError(0xdeadbeef);
    ok(!GetSystemCpuSetInformation(NULL, 0xdeadbeef, &size, GetCurrentProcess(), 0) && GetLastError() == ERROR_NOACCESS, "noaccess %lu", GetLastError());
    ok(!size, "size %lu", size);
    size = 0xdeadbeef;
    SetLastError(0xdeadbeef);
    ok(!GetSystemCpuSetInformation(NULL, 0, &size, (HANDLE)0xdeadbeef, 0) && GetLastError() == ERROR_INVALID_HANDLE, "handle %lu", GetLastError());
    ok(!size, "size %lu", size);
    ok(!GetSystemCpuSetInformation(NULL, 0, &size, GetCurrentProcess(), 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && size, "size query");
    /* SystemSupportedProcessorArchitectures2 = the same list on x86/x64 (process.c:5694) */
    HANDLE proc = GetCurrentProcess();
    ULONG a[16] = {0}, b[16] = {0}, la = 0, lb = 0;
    ok(pNtQuerySystemInformationEx(181, &proc, sizeof proc, a, sizeof a, &la) == 0, "181");
    ok(pNtQuerySystemInformationEx(230, &proc, sizeof proc, b, sizeof b, &lb) == 0, "230");
    ok(la == lb && !memcmp(a, b, la), "230 differs");
}

static void test_jobs(void)
{
    HANDLE job = CreateJobObjectW(NULL, NULL), port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT cp = { job, NULL };
    ok(job != NULL, "CreateJobObject");
    /* not signaled until TerminateJobObject (process.c:3097) */
    ok(WaitForSingleObject(job, 0) == WAIT_TIMEOUT, "new job signaled");
    /* no port ends the association (Win8+), so another one can follow (process.c:3019) */
    ok(SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &cp, sizeof cp), "null port %lu", GetLastError());
    cp.CompletionPort = port;
    ok(SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &cp, sizeof cp), "port %lu", GetLastError());
    SetLastError(0xdeadbeef);
    ok(!SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &cp, sizeof cp) && GetLastError() == ERROR_INVALID_PARAMETER, "second port");
    cp.CompletionPort = NULL;
    ok(SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &cp, sizeof cp), "clear %lu", GetLastError());
    cp.CompletionPort = port;
    ok(SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &cp, sizeof cp), "again %lu", GetLastError());
    ok(TerminateJobObject(job, 123), "TerminateJobObject %lu", GetLastError());
    ok(WaitForSingleObject(job, 1000) == WAIT_OBJECT_0, "terminated job not signaled");
    CloseHandle(job); CloseHandle(port);
}

static void test_vm_counts(void)
{
    HANDLE h = OpenProcess(PROCESS_VM_OPERATION, FALSE, GetCurrentProcessId());
    char buf[4] = {0}; SIZE_T n = 0xdeadbeef;
    SetLastError(0xdeadbeef);
    /* process.c:1869: the count is 0 when the rights fail */
    ok(!ReadProcessMemory(h, buf, buf + 1, 1, &n) && GetLastError() == ERROR_ACCESS_DENIED && n == 0, "read %lu n %llu", GetLastError(), (unsigned long long)n);
    CloseHandle(h);
    h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    n = 0xdeadbeef;
    /* Win11 WriteProcessMemory calls NtProtectVirtualMemory first and leaves *done untouched on access failure */
    ok(!WriteProcessMemory(h, buf, buf + 1, 1, &n) && GetLastError() == ERROR_ACCESS_DENIED && n == 0xdeadbeef,
       "write err %lu n %llu", GetLastError(), (unsigned long long)n);
    CloseHandle(h);
}

static void test_handles(void)
{
    /* process.c:2216: CloseHandle(STD_ERROR_HANDLE) closes it and leaves it NULL */
    HANDLE orig = GetStdHandle(STD_ERROR_HANDLE), dup = NULL, out = NULL;
    DWORD flags = 0xdeadbeef;
    ok(DuplicateHandle(GetCurrentProcess(), orig, GetCurrentProcess(), &dup, 0, TRUE, DUPLICATE_SAME_ACCESS), "dup");
    SetStdHandle(STD_ERROR_HANDLE, dup);
    ok(CloseHandle((HANDLE)(LONG_PTR)STD_ERROR_HANDLE), "close std %lu", GetLastError());
    ok(GetStdHandle(STD_ERROR_HANDLE) == NULL, "std handle %p", GetStdHandle(STD_ERROR_HANDLE));
    ok(!GetHandleInformation(dup, &flags), "dup still open");
    SetStdHandle(STD_ERROR_HANDLE, orig);
    /* process.c:2645: a pseudo handle has no attributes to keep */
    ok(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &out, 0, TRUE,
                       DUPLICATE_SAME_ACCESS | DUPLICATE_SAME_ATTRIBUTES), "dup self");
    ok(GetHandleInformation(out, &flags) && flags == 0, "flags %lx", flags);
    CloseHandle(out);
    ok(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &out, 0, TRUE, DUPLICATE_SAME_ACCESS), "dup self inherit");
    ok(GetHandleInformation(out, &flags) && flags == HANDLE_FLAG_INHERIT, "flags %lx", flags);
    CloseHandle(out);
}

static void test_initial_fxsave(void)
{
#ifndef _WIN64
    HANDLE t = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)GetCurrentThreadId, NULL, CREATE_SUSPENDED, NULL);
    CONTEXT ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.ContextFlags = CONTEXT_EXTENDED_REGISTERS;
    ok(GetThreadContext(t, &ctx), "GetThreadContext %lu", GetLastError());
    ok(*(WORD *)ctx.ExtendedRegisters == 0x27F, "fcw %#x", *(WORD *)ctx.ExtendedRegisters);   /* process.c:4070 */
    ok(*(DWORD *)(ctx.ExtendedRegisters + 24) == 0x1F80, "mxcsr %#lx", *(DWORD *)(ctx.ExtendedRegisters + 24));
    ResumeThread(t); WaitForSingleObject(t, 5000); CloseHandle(t);
#endif
}

static void test_pipes(void)
{
    char name[64];
    HANDLE server[3], client, ev[3];
    OVERLAPPED ov[3];
    ULONG pid = 0;
    int i;
    snprintf(name, sizeof name, "\\\\.\\pipe\\wave1043_%lu", GetCurrentProcessId());
    for (i = 0; i < 3; i++) {
        server[i] = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_WAIT, 3, 1024, 1024, 0, NULL);
        ok(server[i] != INVALID_HANDLE_VALUE, "CreateNamedPipe %d", i);
        ev[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        memset(&ov[i], 0, sizeof ov[i]); ov[i].hEvent = ev[i];
    }
    client = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    ok(client != INVALID_HANDLE_VALUE, "client");
    /* process.c / pipe.c:3469/3484: no buffer is ERROR_INSUFFICIENT_BUFFER */
    SetLastError(0xdeadbeef);
    ok(!GetNamedPipeClientProcessId(server[0], NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "client pid %lu", GetLastError());
    SetLastError(0xdeadbeef);
    ok(!GetNamedPipeServerProcessId(server[0], NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "server pid %lu", GetLastError());
    ok(GetNamedPipeClientProcessId(server[0], &pid) && pid == GetCurrentProcessId(), "client pid");
    /* pipe.c:3798-3827: the instance that listens longest takes the next client */
    SetLastError(0xdeadbeef);
    ok(!ConnectNamedPipe(server[0], &ov[0]) && GetLastError() == ERROR_PIPE_CONNECTED, "first to 0: %lu", GetLastError());
    CloseHandle(client);
    DisconnectNamedPipe(server[0]);
    SetLastError(0xdeadbeef);
    ok(!ConnectNamedPipe(server[0], &ov[0]) && GetLastError() == ERROR_IO_PENDING, "0 listens again: %lu", GetLastError());
    client = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    SetLastError(0xdeadbeef);
    ok(!ConnectNamedPipe(server[1], &ov[1]) && GetLastError() == ERROR_PIPE_CONNECTED, "second to 1: %lu", GetLastError());
    ok(WaitForSingleObject(ev[0], 0) == WAIT_TIMEOUT, "0 connected out of turn");
    CloseHandle(client);
    client = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    SetLastError(0xdeadbeef);
    ok(!ConnectNamedPipe(server[2], &ov[2]) && GetLastError() == ERROR_PIPE_CONNECTED, "third to 2: %lu", GetLastError());
    CloseHandle(client);
    client = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    ok(WaitForSingleObject(ev[0], 5000) == WAIT_OBJECT_0, "fourth to 0");
    CloseHandle(client);
    for (i = 0; i < 3; i++) { CloseHandle(server[i]); CloseHandle(ev[i]); }
}

int main(int argc, char **argv)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (argc > 1 && !strcmp(argv[1], "child_startup")) return child_startup();
    pNtQueryInformationThread = (qit_t)GetProcAddress(nt, "NtQueryInformationThread");
    pNtQueryInformationProcess = (qip_t)GetProcAddress(nt, "NtQueryInformationProcess");
    pNtQuerySystemInformationEx = (qsiex_t)GetProcAddress(nt, "NtQuerySystemInformationEx");
    test_thread_info_rights();
    test_stack_limits();
    test_ideal_processor();
    test_selector_entry();
    test_wait_thread();
    test_startup_info(argv[0]);
    test_real_client_id();
    test_process_info_rights();
    test_cpu_sets();
    test_jobs();
    test_vm_counts();
    test_handles();
    test_initial_fxsave();
    test_pipes();
    printf("%d checks, %d failures\n", checks, failures);
    if (!failures) printf("WAVE_1043 OK\n");
    return failures != 0;
}
