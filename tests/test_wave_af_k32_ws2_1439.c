/*
 * Wave AF (1439) regression test: kernel32 heap/pipe/debugapi/process/locale Win11 parity.
 *
 * Covers:
 *   1. x64 8-byte xchunk header parity (0x7e8/0x3f4 spacing, full user-tail write, debug alloc flags,
 *      HeapValidate/HeapWalk fence & vblk cleanup, HEAP_NO_SERIALIZE immediate coalescing).
 *   2. Cross-process IOCP relay on duplicated overlapped pipe handles (child exit aborts pending
 *      ReadFile with ERROR_OPERATION_ABORTED to parent IOCP; normal completion also relays).
 *   3. Debug loop parity: non-blocking EXIT_PROCESS_DEBUG_EVENT (process exits before ContinueDebugEvent)
 *      and non-intertwined EXCEPTION_DEBUG_EVENT vs EXIT_THREAD_DEBUG_EVENT ordering under 10ms pacing.
 *   4. PROC_THREAD_ATTRIBUTE_PARENT_PROCESS handle inheritance from spoofed parent + InheritedFromUniqueProcessId.
 *   5. Cross-process named Job objects (OpenJobObjectA), nested job hierarchy persistence across processes,
 *      and inner-to-outer JOB_OBJECT_MSG_NEW_PROCESS completion order.
 *   6. NLS collation parity: unassigned/U+FFFD unsortable, NORM_IGNORENONSPACE small katakana,
 *      control char < apostrophe in word sort, and U+05F0 == U+05D5 U+05D5 expansion.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    ULONG_PTR ExitStatus;
    void *PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} MY_PBI;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} MY_UNICODE_STRING;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    MY_UNICODE_STRING *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} MY_OBJECT_ATTRIBUTES;

typedef LONG (WINAPI *fn_NtQueryInformationProcess)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef LONG (WINAPI *fn_NtCreateJobObject)(HANDLE *, ACCESS_MASK, MY_OBJECT_ATTRIBUTES *);
typedef int (WINAPI *fn_CompareStringEx)(LPCWSTR, DWORD, LPCWCH, int, LPCWCH, int, void *, void *, LPARAM);
typedef int (WINAPI *fn_LCMapStringEx)(LPCWSTR, DWORD, LPCWSTR, int, LPWSTR, int, void *, void *, LPARAM);

/* ---- Case 1: Heap 8B header, debug alloc flags, fence/vblk HeapValidate & HeapWalk ---- */
static void test_heap_layout(void)
{
    HANDLE h = HeapCreate(HEAP_NO_SERIALIZE, 0, 0);
    CHECK(h != NULL, "HeapCreate failed err=%lu", GetLastError());
    if (!h) return;

    const SIZE_T sizes[] = { 0x7e8, 0x3f4 };
    for (int i = 0; i < 2; i++) {
        SIZE_T sz = sizes[i];
        unsigned char *p0 = (unsigned char *)HeapAlloc(h, HEAP_ZERO_MEMORY, sz);
        unsigned char *p1 = (unsigned char *)HeapAlloc(h, HEAP_ZERO_MEMORY, sz);
        unsigned char *p2 = (unsigned char *)HeapAlloc(h, HEAP_ZERO_MEMORY, sz);
        CHECK(p0 && p1 && p2, "HeapAlloc(%#Ix) failed", sz);
        if (p0 && p1 && p2) {
            CHECK((((UINT_PTR)p0 | (UINT_PTR)p1 | (UINT_PTR)p2) & (2 * sizeof(void *) - 1)) == 0,
                  "bad align %p %p %p", p0, p1, p2);
            CHECK(HeapSize(h, 0, p0) == sz && HeapSize(h, 0, p1) == sz && HeapSize(h, 0, p2) == sz,
                  "HeapSize mismatch %Ix", HeapSize(h, 0, p0));
#ifdef _WIN64
            SIZE_T d1 = (SIZE_T)(p1 > p0 ? p1 - p0 : p0 - p1);
            SIZE_T d2 = (SIZE_T)(p2 > p1 ? p2 - p1 : p1 - p2);
            SIZE_T diff = d1 < d2 ? d1 : d2;
            SIZE_T exp = (sz + 8 + 15) & ~(SIZE_T)15;
            CHECK(diff == exp, "x64 diff(%#Ix) got %#Ix exp %#Ix", sz, diff, exp);
#endif
            /* Verify writing the full requested range (including last 8B) does not corrupt adjacent chunk. */
            memset(p0, 0xA5, sz);
            memset(p1, 0x5A, sz);
            memset(p2, 0x3C, sz);
            CHECK(HeapValidate(h, 0, NULL), "HeapValidate(NULL) after tail write failed");
            CHECK(HeapValidate(h, 0, p0) && HeapValidate(h, 0, p1) && HeapValidate(h, 0, p2),
                  "HeapValidate(ptr) after tail write failed");
            CHECK(HeapFree(h, 0, p2) && HeapFree(h, 0, p1) && HeapFree(h, 0, p0), "HeapFree failed");
        }
    }

    /* Debug alloc flags add 8B header padding on x64 (extra_size = 16 -> 0x7e8 spacing 0x800). */
    unsigned char *d0 = (unsigned char *)HeapAlloc(h, 0x20 | 0x40 | HEAP_ZERO_MEMORY, 0x7e8);
    unsigned char *d1 = (unsigned char *)HeapAlloc(h, 0x20 | 0x40 | HEAP_ZERO_MEMORY, 0x7e8);
    unsigned char *d2 = (unsigned char *)HeapAlloc(h, 0x20 | 0x40 | HEAP_ZERO_MEMORY, 0x7e8);
    CHECK(d0 && d1 && d2, "debug HeapAlloc failed");
    if (d0 && d1 && d2) {
        CHECK(HeapSize(h, 0, d0) == 0x7e8, "debug HeapSize got %Ix", HeapSize(h, 0, d0));
#ifdef _WIN64
        SIZE_T dd1 = (SIZE_T)(d1 > d0 ? d1 - d0 : d0 - d1);
        SIZE_T dd2 = (SIZE_T)(d2 > d1 ? d2 - d1 : d1 - d2);
        SIZE_T ddiff = dd1 < dd2 ? dd1 : dd2;
        CHECK(ddiff == 0x800, "x64 debug alloc diff got %#Ix exp 0x800", ddiff);
#endif
        CHECK(HeapFree(h, 0, d2) && HeapFree(h, 0, d1) && HeapFree(h, 0, d0), "debug HeapFree failed");
    }

    /* Large vblk allocation + free must unlink cleanly on HeapValidate & HeapWalk. */
    void *big = HeapAlloc(h, HEAP_ZERO_MEMORY, 0x140000);
    CHECK(big != NULL, "large HeapAlloc failed");
    if (big) {
        CHECK(HeapValidate(h, 0, NULL), "HeapValidate with vblk failed");
        CHECK(HeapFree(h, 0, big), "large HeapFree failed");
    }
    CHECK(HeapValidate(h, 0, NULL), "HeapValidate after vblk free failed");

    PROCESS_HEAP_ENTRY e;
    memset(&e, 0, sizeof e);
    int count = 0;
    while (HeapWalk(h, &e)) count++;
    CHECK(GetLastError() == ERROR_NO_MORE_ITEMS, "HeapWalk err=%lu", GetLastError());
    CHECK(count == 3, "HeapWalk coalesced count=%d exp 3", count);
    CHECK(HeapDestroy(h), "HeapDestroy failed");
}

/* ---- Case 2: Cross-process IOCP relay on duplicated overlapped pipe handles ---- */
static int child_pipe_exit(DWORD parent_pid, HANDLE parent_pipe, int mode, const char *ready_name, const char *done_name)
{
    HANDLE parent = OpenProcess(PROCESS_DUP_HANDLE, FALSE, parent_pid);
    if (!parent) return 10;
    HANDLE pipe = NULL;
    if (!DuplicateHandle(parent, parent_pipe, GetCurrentProcess(), &pipe, 0, FALSE,
                         DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE))
        return 11;
    CloseHandle(parent);

    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    static char buf[8];
    BOOL r = ReadFile(pipe, buf, mode == 0 ? 1 : 4, NULL, &ov);
    if (mode == 0) {
        if (r || GetLastError() != ERROR_IO_PENDING) return 12;
        /* Exit immediately without closing pipe so kernel EOF triggers STATUS_CANCELLED on parent IOCP. */
        ExitProcess(0);
    } else {
        /* Must pend asynchronously with ov.hEvent != NULL, then stay alive until parent dequeues GQCS. */
        if (r || GetLastError() != ERROR_IO_PENDING) return 13;
        HANDLE ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ready_name);
        HANDLE done = OpenEventA(SYNCHRONIZE, FALSE, done_name);
        if (!ready || !done) return 14;
        SetEvent(ready);
        if (WaitForSingleObject(ov.hEvent, 5000) != WAIT_OBJECT_0) return 15;
        if (memcmp(buf, "ABCD", 4) != 0) return 16;
        if (WaitForSingleObject(done, 5000) != WAIT_OBJECT_0) return 17;
        CloseHandle(ready);
        CloseHandle(done);
        CloseHandle(ov.hEvent);
        CloseHandle(pipe);
        return 0;
    }
}

static void test_pipe_xproc_iocp(const char *self)
{
    for (int mode = 0; mode < 2; mode++) {
        char pname[128], rname[128], dname[128];
        snprintf(pname, sizeof pname, "\\\\.\\pipe\\wave_af_rioc_%lu_%d", GetCurrentProcessId(), mode);
        snprintf(rname, sizeof rname, "wave_af_rioc_rdy_%lu_%d", GetCurrentProcessId(), mode);
        snprintf(dname, sizeof dname, "wave_af_rioc_done_%lu_%d", GetCurrentProcessId(), mode);
        HANDLE ready_ev = mode == 1 ? CreateEventA(NULL, TRUE, FALSE, rname) : NULL;
        HANDLE done_ev = mode == 1 ? CreateEventA(NULL, TRUE, FALSE, dname) : NULL;
        HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                      PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                      1, 4096, 4096, 1000, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA mode=%d err=%lu", mode, GetLastError());
        HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                                 FILE_FLAG_OVERLAPPED, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileA pipe mode=%d err=%lu", mode, GetLastError());
        HANDLE port = CreateIoCompletionPort(cli, NULL, (ULONG_PTR)0x1234, 0);
        CHECK(port != NULL, "CreateIoCompletionPort mode=%d err=%lu", mode, GetLastError());

        char cmd[512];
        snprintf(cmd, sizeof cmd, "\"%s\" --child-pipe-exit %lx %p %d %s %s",
                 self, (unsigned long)GetCurrentProcessId(), cli, mode, rname, dname);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcess pipe child mode=%d err=%lu", mode, GetLastError());
        if (ok) {
            if (mode == 1) {
                /* Wait until child's ReadFile(&ov) with ov.hEvent != NULL has returned ERROR_IO_PENDING. */
                CHECK(WaitForSingleObject(ready_ev, 5000) == WAIT_OBJECT_0, "mode 1 ready timeout");
                DWORD wr = 0;
                OVERLAPPED wov;
                memset(&wov, 0, sizeof wov);
                wov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                if (!WriteFile(srv, "ABCD", 4, &wr, &wov) && GetLastError() == ERROR_IO_PENDING)
                    GetOverlappedResult(srv, &wov, &wr, TRUE);
                CloseHandle(wov.hEvent);

                /* Dequeue completion while child is STILL ALIVE (proves real async relay, not exit-EOF). */
                DWORD bytes = 0xdeadbeef;
                ULONG_PTR key = 0xdeadbeef;
                OVERLAPPED *ovp = NULL;
                SetLastError(0);
                BOOL gq = GetQueuedCompletionStatus(port, &bytes, &key, &ovp, 3000);
                CHECK(gq, "mode 1 live async GQCS failed err=%lu", GetLastError());
                CHECK(bytes == 4 && key == 0x1234 && ovp != NULL, "mode 1 bytes=%lu key=%Ix ov=%p", bytes, key, ovp);
                SetEvent(done_ev);
                CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "pipe child mode 1 exit timeout");
                DWORD ec = 99;
                GetExitCodeProcess(pi.hProcess, &ec);
                CHECK(ec == 0, "pipe child mode 1 ec=%lu", ec);
            } else {
                CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "pipe child mode 0 timeout");
                DWORD ec = 99;
                GetExitCodeProcess(pi.hProcess, &ec);
                CHECK(ec == 0, "pipe child mode 0 ec=%lu", ec);

                DWORD bytes = 0xdeadbeef;
                ULONG_PTR key = 0xdeadbeef;
                OVERLAPPED *ovp = NULL;
                SetLastError(0);
                BOOL gq = GetQueuedCompletionStatus(port, &bytes, &key, &ovp, 3000);
                CHECK(!gq, "mode 0 GQCS should fail with ABORTED");
                CHECK(GetLastError() == ERROR_OPERATION_ABORTED, "mode 0 err=%lu exp 995", GetLastError());
                CHECK(bytes == 0 && key == 0x1234 && ovp != NULL, "mode 0 bytes=%lu key=%Ix ov=%p", bytes, key, ovp);
            }
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        if (ready_ev) CloseHandle(ready_ev);
        if (done_ev) CloseHandle(done_ev);
        CloseHandle(port);
        CloseHandle(srv);
    }
}

/* ---- Case 3: Debugger EXIT_PROCESS non-blocking & EXCEPTION before EXIT_THREAD ordering ---- */
static volatile LONG g_dbg_ready = 0;
static HANDLE g_dbg_go_ev = NULL;
static HANDLE g_dbg_all_ready_ev = NULL;
static DWORD WINAPI dbg_worker(void *arg)
{
    (void)arg;
    if (InterlockedIncrement(&g_dbg_ready) == 12) SetEvent(g_dbg_all_ready_ev);
    WaitForSingleObject(g_dbg_go_ev, INFINITE);
    __asm__ volatile("int3");
    return 7;
}

static int child_dbg_mode(int mode)
{
    if (mode == 0) return 0x42;
    const int N = 12;
    HANDLE th[12];
    g_dbg_go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_dbg_all_ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < N; i++) th[i] = CreateThread(NULL, 0, dbg_worker, NULL, 0, NULL);
    WaitForSingleObject(g_dbg_all_ready_ev, 10000);
    SetEvent(g_dbg_go_ev);
    WaitForMultipleObjects(N, th, TRUE, 10000);
    for (int i = 0; i < N; i++) CloseHandle(th[i]);
    CloseHandle(g_dbg_all_ready_ev);
    CloseHandle(g_dbg_go_ev);
    return 0;
}

static void test_debugger_parity(const char *self)
{
    /* 3a: EXIT_PROCESS_DEBUG_EVENT must allow process exit before ContinueDebugEvent. */
    char cmd[512];
    snprintf(cmd, sizeof cmd, "\"%s\" --child-dbg 0", self);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess dbg 0 err=%lu", GetLastError());
    if (ok) {
        DEBUG_EVENT ev;
        BOOL got_exit = FALSE;
        DWORD exit_pid = 0, exit_tid = 0;
        while (WaitForDebugEvent(&ev, 5000)) {
            if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && ev.u.CreateProcessInfo.hFile)
                CloseHandle(ev.u.CreateProcessInfo.hFile);
            if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile)
                CloseHandle(ev.u.LoadDll.hFile);
            if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
                got_exit = TRUE;
                exit_pid = ev.dwProcessId;
                exit_tid = ev.dwThreadId;
                break; /* intentionally do NOT call ContinueDebugEvent yet */
            }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
        }
        CHECK(got_exit, "did not receive EXIT_PROCESS_DEBUG_EVENT");
        CHECK(WaitForSingleObject(pi.hProcess, 3000) == WAIT_OBJECT_0,
              "hProcess stayed active after EXIT_PROCESS_DEBUG_EVENT without ContinueDebugEvent");
        DWORD ec = STILL_ACTIVE;
        CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 0x42, "exit code=%#lx exp 0x42", ec);
        if (got_exit) CHECK(ContinueDebugEvent(exit_pid, exit_tid, DBG_CONTINUE), "late ContinueDebugEvent failed");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* 3b: 12 threads hitting DebugBreak() concurrently with 10ms debugger pacing must not intertwine EXIT_THREAD. */
    snprintf(cmd, sizeof cmd, "\"%s\" --child-dbg 1", self);
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess dbg 1 err=%lu", GetLastError());
    if (ok) {
        DEBUG_EVENT ev;
        int bp_seen = 0, exit_th_seen = 0, order_state = 0;
        while (WaitForDebugEvent(&ev, 5000)) {
            if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && ev.u.CreateProcessInfo.hFile)
                CloseHandle(ev.u.CreateProcessInfo.hFile);
            if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile)
                CloseHandle(ev.u.LoadDll.hFile);
            if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
                ev.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT) {
                bp_seen++;
                if (bp_seen > 1) { /* ignore initial loader breakpoint */
                    if (order_state == 1) order_state = 2;
                    Sleep(10);
                }
            } else if (ev.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT) {
                exit_th_seen++;
                if (order_state == 0) order_state = 1;
            }
            BOOL is_exit = (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT);
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            if (is_exit) break;
        }
        CHECK(bp_seen >= 13, "expected >=13 breakpoints, got %d", bp_seen);
        CHECK(exit_th_seen >= 12, "expected >=12 exit thread events, got %d", exit_th_seen);
        CHECK(order_state == 1, "intertwined EXIT_THREAD and EXCEPTION debug events (state=%d)", order_state);
        WaitForSingleObject(pi.hProcess, 3000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

/* ---- Case 4: PROC_THREAD_ATTRIBUTE_PARENT_PROCESS handle inheritance ---- */
typedef struct {
    DWORD pid0;
    DWORD magic;
} parent_msg;

static int child_parent_attr(const char *self, int level, HANDLE read_pipe, HANDLE noinh_ev)
{
    fn_NtQueryInformationProcess pNtQIP = (fn_NtQueryInformationProcess)
        GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
    MY_PBI pbi;
    memset(&pbi, 0, sizeof pbi);
    if (!pNtQIP || pNtQIP(GetCurrentProcess(), 0, &pbi, sizeof pbi, NULL) != 0) return 20;
    DWORD ppid = (DWORD)pbi.InheritedFromUniqueProcessId;

    if (level == 2) {
        parent_msg msg = { 0, 0 };
        DWORD got = 0;
        if (!ReadFile(read_pipe, &msg, sizeof msg, &got, NULL) || got != sizeof msg) return 21;
        if (msg.magic != 0xCAFEBABEu) return 22;
        if (ppid != msg.pid0) return 23;
        /* Non-inheritable handle from spoofed parent must NOT have been inherited. */
        SetLastError(0);
        if (WaitForSingleObject(noinh_ev, 0) != WAIT_FAILED || GetLastError() != ERROR_INVALID_HANDLE) return 29;
        return 0;
    }

    /* level == 1: read_pipe must NOT be inherited from level 0; spoof level 0 as parent for level 2. */
    parent_msg tmp;
    DWORD got = 0;
    if (ReadFile(read_pipe, &tmp, sizeof tmp, &got, NULL)) return 24;

    HANDLE parent = OpenProcess(PROCESS_CREATE_PROCESS, FALSE, ppid);
    if (!parent) return 25;

    SIZE_T sz = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &sz);
    LPPROC_THREAD_ATTRIBUTE_LIST al = (LPPROC_THREAD_ATTRIBUTE_LIST)malloc(sz);
    if (!al || !InitializeProcThreadAttributeList(al, 1, 0, &sz)) return 26;
    if (!UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &parent, sizeof parent, NULL, NULL))
        return 27;

    STARTUPINFOEXA si;
    memset(&si, 0, sizeof si);
    si.StartupInfo.cb = sizeof si;
    si.lpAttributeList = al;

    char cmd[512];
    snprintf(cmd, sizeof cmd, "\"%s\" --child-parent 2 %p %p", self, read_pipe, noinh_ev);
    PROCESS_INFORMATION pi;
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, EXTENDED_STARTUPINFO_PRESENT,
                             NULL, NULL, &si.StartupInfo, &pi);
    DeleteProcThreadAttributeList(al);
    free(al);
    CloseHandle(parent);
    if (!ok) return 28;
    WaitForSingleObject(pi.hProcess, 5000);
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)ec;
}

static void test_parent_process_inherit(const char *self)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rp = NULL, wp = NULL;
    CHECK(CreatePipe(&rp, &wp, &sa, 0), "CreatePipe err=%lu", GetLastError());
    HANDLE noinh_ev = CreateEventA(NULL, TRUE, TRUE, NULL);
    CHECK(noinh_ev != NULL, "CreateEventA non-inheritable err=%lu", GetLastError());
    parent_msg msg = { GetCurrentProcessId(), 0xCAFEBABEu };
    DWORD wr = 0;
    CHECK(WriteFile(wp, &msg, sizeof msg, &wr, NULL) && wr == sizeof msg, "WriteFile pipe failed");

    char cmd[512];
    snprintf(cmd, sizeof cmd, "\"%s\" --child-parent 1 %p %p", self, rp, noinh_ev);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess level 1 err=%lu", GetLastError());
    if (ok) {
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "level 1 timeout");
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "PROC_THREAD_ATTRIBUTE_PARENT_PROCESS child ec=%lu", ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(noinh_ev);
    CloseHandle(rp);
    CloseHandle(wp);
}

/* ---- Case 5: Cross-process named Jobs, nested hierarchy, inner->outer NEW_PROCESS order ---- */
static int child_nested_jobs(const char *self, const char *jname0, const char *jname1, int idx)
{
    const char *mine = idx == 0 ? jname0 : jname1;
    const char *other = idx == 0 ? jname1 : jname0;
    if (idx == 0) {
        /* Cross-process NtCreateJobObject without OBJ_OPENIF must fail with STATUS_OBJECT_NAME_COLLISION
         * BEFORE opening locally (and must not publish a half-initialized object into the local table). */
        fn_NtCreateJobObject pNtCreateJob = (fn_NtCreateJobObject)
            GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateJobObject");
        if (!pNtCreateJob) return 29;
        DWORD sid = 1;
        ProcessIdToSessionId(GetCurrentProcessId(), &sid);
        char ntpath[160];
        snprintf(ntpath, sizeof ntpath, "\\Sessions\\%lu\\BaseNamedObjects\\%s", (unsigned long)sid, mine);
        WCHAR wname[160];
        int wlen = MultiByteToWideChar(CP_ACP, 0, ntpath, -1, wname, 160);
        if (wlen <= 1) return 29;
        MY_UNICODE_STRING us;
        us.Length = (USHORT)((wlen - 1) * sizeof(WCHAR));
        us.MaximumLength = (USHORT)(wlen * sizeof(WCHAR));
        us.Buffer = wname;
        MY_OBJECT_ATTRIBUTES oa = { sizeof oa, NULL, &us, 0 /* !OBJ_OPENIF */, NULL, NULL };
        HANDLE col = (HANDLE)(UINT_PTR)0xdeadbeef;
        LONG st = pNtCreateJob(&col, JOB_OBJECT_ALL_ACCESS, &oa);
        if (st != (LONG)0xC0000035L) return 62;
        /* CreateJobObjectA (OBJ_OPENIF) on the parent-created job must return ERROR_ALREADY_EXISTS. */
        SetLastError(0);
        HANDLE dup_j = CreateJobObjectA(NULL, mine);
        if (!dup_j || GetLastError() != ERROR_ALREADY_EXISTS) return 63;
        CloseHandle(dup_j);
    }
    DWORD acc = JOB_OBJECT_ASSIGN_PROCESS | JOB_OBJECT_SET_ATTRIBUTES | JOB_OBJECT_QUERY | JOB_OBJECT_TERMINATE;
    HANDLE job = OpenJobObjectA(acc, FALSE, mine);
    HANDLE job_other = OpenJobObjectA(acc, FALSE, other);
    if (!job || !job_other) return 30;

    HANDLE job_parent = CreateJobObjectW(NULL, NULL);
    if (!job_parent) return 31;
    if (!AssignProcessToJobObject(job_parent, GetCurrentProcess())) return 32;

    char cmd[512];
    snprintf(cmd, sizeof cmd, "\"%s\" --child-wait", self);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 33;

    if (!AssignProcessToJobObject(job_parent, pi.hProcess)) return 34;
    if (!AssignProcessToJobObject(job, pi.hProcess)) return 35;

    BOOL in_job = TRUE;
    if (!IsProcessInJob(GetCurrentProcess(), job, &in_job) || in_job) return 36;
    if (!AssignProcessToJobObject(job, GetCurrentProcess())) return 37;

    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 3000);
    DWORD dead_pid = pi.dwProcessId;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    if (!port) return 38;
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT jp;
    jp.CompletionPort = port;
    jp.CompletionKey = job;
    if (!SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &jp, sizeof jp)) return 39;
    jp.CompletionKey = job_parent;
    if (!SetInformationJobObject(job_parent, JobObjectAssociateCompletionPortInformation, &jp, sizeof jp)) return 40;

    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 41;

    DWORD msg = 0;
    ULONG_PTR key = 0;
    OVERLAPPED *ov = NULL;
    HANDLE exp_keys[4] = { job, job_parent, job, job_parent };
    DWORD exp_pids[4] = { GetCurrentProcessId(), GetCurrentProcessId(), pi.dwProcessId, pi.dwProcessId };
    for (int i = 0; i < 4; i++) {
        do {
            if (!GetQueuedCompletionStatus(port, &msg, &key, &ov, 2000)) return 42 + i;
        } while ((ULONG_PTR)ov == (ULONG_PTR)dead_pid);
        if (msg != JOB_OBJECT_MSG_NEW_PROCESS || (HANDLE)key != exp_keys[i] || (DWORD)(ULONG_PTR)ov != exp_pids[i])
            return 50 + i;
    }

    if (idx == 1) {
        if (AssignProcessToJobObject(job_other, GetCurrentProcess())) return 60;
        if (GetLastError() != ERROR_ACCESS_DENIED) return 61;
    }

    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 3000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(port);
    CloseHandle(job_parent);
    CloseHandle(job);
    CloseHandle(job_other);
    return 0;
}

static void test_xproc_nested_jobs(const char *self)
{
    char n0[64], n1[64];
    snprintf(n0, sizeof n0, "wave_af_job0_%lu", GetCurrentProcessId());
    snprintf(n1, sizeof n1, "wave_af_job1_%lu", GetCurrentProcessId());
    HANDLE j0 = CreateJobObjectA(NULL, n0);
    HANDLE j1 = CreateJobObjectA(NULL, n1);
    CHECK(j0 && j1, "CreateJobObjectA failed err=%lu", GetLastError());
    for (int idx = 0; idx < 2; idx++) {
        char cmd[512];
        snprintf(cmd, sizeof cmd, "\"%s\" --child-jobs %s %s %d", self, n0, n1, idx);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcess jobs child %d err=%lu", idx, GetLastError());
        if (ok) {
            CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "jobs child %d timeout", idx);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 0, "jobs child %d failed ec=%lu", idx, ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
    CloseHandle(j0);
    CloseHandle(j1);
    /* After all holders close, OpenJobObjectA must fail with ERROR_FILE_NOT_FOUND. */
    SetLastError(0);
    HANDLE gone = OpenJobObjectA(JOB_OBJECT_QUERY, FALSE, n0);
    CHECK(!gone && GetLastError() == ERROR_FILE_NOT_FOUND, "stale job open=%p err=%lu", gone, GetLastError());
    if (gone) CloseHandle(gone);
}

/* ---- Case 6: NLS collation parity ---- */
static void test_nls_collation(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    fn_CompareStringEx pCmp = (fn_CompareStringEx)GetProcAddress(k32, "CompareStringEx");
    fn_LCMapStringEx pMap = (fn_LCMapStringEx)GetProcAddress(k32, "LCMapStringEx");
    CHECK(pCmp && pMap, "CompareStringEx/LCMapStringEx missing");
    if (!pCmp || !pMap) return;

    struct {
        DWORD flags;
        const WCHAR *a;
        const WCHAR *b;
        int exp_cmp;
        const char *desc;
    } cases[] = {
        { 0, L"a \xfff0 b", L"a  b", CSTR_EQUAL, "unassigned U+FFF0" },
        { 0, L"a\x139f a", L"a a", CSTR_EQUAL, "unassigned U+139F eq" },
        { 0, L"a\x139f a", L"a b", CSTR_LESS_THAN, "unassigned U+139F lt" },
        { 0, L"X\x0337\x0337", L"X\x0337\xfffd\x0337", CSTR_EQUAL, "replacement U+FFFD" },
        { NORM_IGNORENONSPACE, L"\x31fb", L"\x30e9", CSTR_EQUAL, "small katakana ra" },
        { NORM_IGNORENONSPACE, L"\x30db", L"\x31f9", CSTR_EQUAL, "small katakana ho" },
        { NORM_IGNORENONSPACE, L"\xff6d", L"\xff95", CSTR_EQUAL, "hw small katakana yu" },
        { 0, L"'", L"\x007f", CSTR_GREATER_THAN, "apostrophe > DEL" },
        { 0, L"\x05f0", L"\x05d5\x05d5", CSTR_EQUAL, "Yiddish double vav" },
    };
    for (int i = 0; i < (int)(sizeof(cases) / sizeof(cases[0])); i++) {
        int c = pCmp(L"en-US", cases[i].flags, cases[i].a, -1, cases[i].b, -1, NULL, NULL, 0);
        CHECK(c == cases[i].exp_cmp, "CompareStringEx(%s) got %d exp %d", cases[i].desc, c, cases[i].exp_cmp);
        BYTE k1[256], k2[256];
        int l1 = pMap(L"en-US", LCMAP_SORTKEY | cases[i].flags, cases[i].a, -1, (WCHAR *)k1, sizeof k1, NULL, NULL, 0);
        int l2 = pMap(L"en-US", LCMAP_SORTKEY | cases[i].flags, cases[i].b, -1, (WCHAR *)k2, sizeof k2, NULL, NULL, 0);
        int r = memcmp(k1, k2, l1 < l2 ? l1 : l2);
        if (r == 0) r = l1 < l2 ? -1 : (l1 > l2 ? 1 : 0);
        int s = r < 0 ? CSTR_LESS_THAN : (r > 0 ? CSTR_GREATER_THAN : CSTR_EQUAL);
        CHECK(s == cases[i].exp_cmp, "SORTKEY(%s) got %d exp %d", cases[i].desc, s, cases[i].exp_cmp);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 7 && strcmp(argv[1], "--child-pipe-exit") == 0) {
        DWORD pid = (DWORD)strtoul(argv[2], NULL, 16);
        HANDLE ph = (HANDLE)(UINT_PTR)strtoull(argv[3], NULL, 16);
        return child_pipe_exit(pid, ph, atoi(argv[4]), argv[5], argv[6]);
    }
    if (argc >= 3 && strcmp(argv[1], "--child-dbg") == 0) {
        return child_dbg_mode(atoi(argv[2]));
    }
    if (argc >= 5 && strcmp(argv[1], "--child-parent") == 0) {
        HANDLE rp = (HANDLE)(UINT_PTR)strtoull(argv[3], NULL, 16);
        HANDLE ev = (HANDLE)(UINT_PTR)strtoull(argv[4], NULL, 16);
        return child_parent_attr(argv[0], atoi(argv[2]), rp, ev);
    }
    if (argc >= 5 && strcmp(argv[1], "--child-jobs") == 0) {
        return child_nested_jobs(argv[0], argv[2], argv[3], atoi(argv[4]));
    }
    if (argc >= 2 && strcmp(argv[1], "--child-wait") == 0) {
        Sleep(10000);
        return 0;
    }

    char self[MAX_PATH];
    GetModuleFileNameA(NULL, self, MAX_PATH);

    const char *part = argc >= 2 ? argv[1] : NULL;
    if (!part || strcmp(part, "core") == 0) {
        test_heap_layout();
        test_pipe_xproc_iocp(self);
        test_nls_collation();
    }
    if (!part || strcmp(part, "dbg") == 0) {
        test_debugger_parity(self);
    }
    if (!part || strcmp(part, "jobs") == 0) {
        test_parent_process_inherit(self);
        test_xproc_nested_jobs(self);
    }
    if (part && strcmp(part, "core") != 0 && strcmp(part, "dbg") != 0 && strcmp(part, "jobs") != 0) {
        CHECK(0, "unknown part '%s'", part);
    }

    if (g_fail == 0) {
        printf("TEST_WAVE_AF_K32_WS2_1439 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_WAVE_AF_K32_WS2_1439 FAILED (%d failures)\n", g_fail);
    return 1;
}
