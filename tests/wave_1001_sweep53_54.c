/* Wave 1001: Win11 10.0.26100 Sweep Pack 53/54 parity (tools/win_probe/sweep5{3,4}_oracle.c goldens):
 * WinHTTP handle/option/URL errors, pipe APC and IOCP completions, TransactNamedPipe refusals, RaiseException
 * record flags, DuplicateHandle without a target process, job limits/CPU rate/port, SEC_COMMIT file-section views,
 * delete-pending file queries. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fprintf(stderr, "FAIL line %d: ", __LINE__); fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); fails++; } } while (0)

/* ---- cb_http: WinHTTP (loaded late: the not-initialised checks must run before any WinHttpOpen) ---- */
typedef struct {
    DWORD dwStructSize; LPWSTR lpszScheme; DWORD dwSchemeLength; int nScheme; LPWSTR lpszHostName; DWORD dwHostNameLength;
    WORD nPort; LPWSTR lpszUserName; DWORD dwUserNameLength; LPWSTR lpszPassword; DWORD dwPasswordLength;
    LPWSTR lpszUrlPath; DWORD dwUrlPathLength; LPWSTR lpszExtraInfo; DWORD dwExtraInfoLength;
} UCW_;
static void test_http(void)
{
    HMODULE m = LoadLibraryA("winhttp.dll");
    CHECK(m != NULL, "winhttp.dll");
    if (!m) return;
    void *(WINAPI *pOpen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD) = (void *(WINAPI *)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD))GetProcAddress(m, "WinHttpOpen");
    BOOL (WINAPI *pClose)(void *) = (BOOL (WINAPI *)(void *))GetProcAddress(m, "WinHttpCloseHandle");
    void *(WINAPI *pConn)(void *, LPCWSTR, WORD, DWORD) = (void *(WINAPI *)(void *, LPCWSTR, WORD, DWORD))GetProcAddress(m, "WinHttpConnect");
    void *(WINAPI *pOReq)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD) =
        (void *(WINAPI *)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD))GetProcAddress(m, "WinHttpOpenRequest");
    BOOL (WINAPI *pSOpt)(void *, DWORD, void *, DWORD) = (BOOL (WINAPI *)(void *, DWORD, void *, DWORD))GetProcAddress(m, "WinHttpSetOption");
    BOOL (WINAPI *pAddH)(void *, LPCWSTR, DWORD, DWORD) = (BOOL (WINAPI *)(void *, LPCWSTR, DWORD, DWORD))GetProcAddress(m, "WinHttpAddRequestHeaders");
    BOOL (WINAPI *pQHdr)(void *, DWORD, LPCWSTR, void *, DWORD *, DWORD *) =
        (BOOL (WINAPI *)(void *, DWORD, LPCWSTR, void *, DWORD *, DWORD *))GetProcAddress(m, "WinHttpQueryHeaders");
    BOOL (WINAPI *pCrack)(LPCWSTR, DWORD, DWORD, UCW_ *) = (BOOL (WINAPI *)(LPCWSTR, DWORD, DWORD, UCW_ *))GetProcAddress(m, "WinHttpCrackUrl");
    BOOL (WINAPI *pCUrl)(UCW_ *, DWORD, LPWSTR, DWORD *) = (BOOL (WINAPI *)(UCW_ *, DWORD, LPWSTR, DWORD *))GetProcAddress(m, "WinHttpCreateUrl");
    CHECK(pOpen && pClose && pConn && pOReq && pSOpt && pAddH && pQHdr && pCrack && pCUrl, "winhttp exports");
    if (!(pOpen && pClose && pConn && pOReq && pSOpt && pAddH && pQHdr && pCrack && pCUrl)) return;

    /* no session yet: a handle call is ERROR_WINHTTP_NOT_INITIALIZED (12172), not ERROR_INVALID_HANDLE */
    SetLastError(0);
    CHECK(!pAddH(NULL, L"X-A: 1", (DWORD)-1, 0x20000000) && GetLastError() == 12172, "addhdr before open: %lu", GetLastError());

    void *s = pOpen(L"W1001/1.0", 1, NULL, NULL, 0);
    CHECK(s != NULL, "WinHttpOpen %lu", GetLastError());
    if (!s) return;
    DWORD dv = 3000;
    /* a value with length 0 is ERROR_INVALID_PARAMETER before the handle is looked at */
    SetLastError(0);
    CHECK(!pSOpt(NULL, 5, &dv, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "setopt NULL len0: %lu", GetLastError());
    /* an unknown option on no handle: ERROR_WINHTTP_INVALID_OPTION (12009) */
    SetLastError(0);
    CHECK(!pSOpt(NULL, 9999, &dv, 2) && GetLastError() == 12009, "setopt 9999: %lu", GetLastError());
    SetLastError(0);
    CHECK(!pSOpt(s, 5, &dv, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "setopt session len0: %lu", GetLastError());
    /* option 31 (WINHTTP_OPTION_SECURITY_FLAGS) is request-only: 12018 even for a bad value */
    SetLastError(0);
    CHECK(!pSOpt(s, 31, &dv, sizeof dv) && GetLastError() == 12018, "setopt 31 on session: %lu", GetLastError());

    /* WINHTTP_FLAG_REFRESH: the no-cache headers are added when the request is sent, not at open */
    void *c = pConn(s, L"127.0.0.1", 80, 0);
    void *r = c ? pOReq(c, L"GET", L"/a", NULL, NULL, NULL, 0x100) : NULL;
    CHECK(r != NULL, "open request %lu", GetLastError());
    if (r) {
        WCHAR out[64]; DWORD len = sizeof out;
        SetLastError(0);
        CHECK(!pQHdr(r, 0xFFFF /* CUSTOM */ | 0x80000000, L"Pragma", out, &len, NULL) && GetLastError() == 12150,
              "refresh Pragma before send: %lu", GetLastError());
        pClose(r);
    }
    if (c) pClose(c);
    pClose(s);

    /* ICU_ESCAPE with a component length but no buffer (pointer mode): ERROR_INVALID_PARAMETER */
    UCW_ uc;
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.dwSchemeLength = uc.dwHostNameLength = uc.dwUserNameLength = uc.dwPasswordLength = uc.dwUrlPathLength = uc.dwExtraInfoLength = (DWORD)-1;
    SetLastError(0);
    CHECK(!pCrack(L"https://x/", 0, 0x80000000, &uc) && GetLastError() == ERROR_INVALID_PARAMETER, "crack escape: %lu", GetLastError());
    CHECK(uc.dwUrlPathLength == (DWORD)-1, "crack escape left the struct: %lu", uc.dwUrlPathLength);
    SetLastError(0);
    CHECK(!pCrack(L"notaurl", 0, 0x80000000, &uc) && GetLastError() == ERROR_INVALID_PARAMETER, "crack escape bad url: %lu", GetLastError());

    /* nPort 0 without a scheme string: the URL carries ":0" */
    WCHAR url[128];
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.nScheme = 1;
    uc.lpszHostName = (LPWSTR)L"h.example";
    uc.lpszUrlPath = (LPWSTR)L"/p";
    DWORD need = 0;
    SetLastError(0);
    CHECK(!pCUrl(&uc, 0, NULL, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == 21, "createurl need %lu", need);
    DWORD ul = 128;
    CHECK(pCUrl(&uc, 0, url, &ul) && ul == 20 && !lstrcmpW(url, L"http://h.example:0/p"), "createurl %lu", ul);
}

/* ---- cb_apc / cb_pipe_iocp: named pipes ---- */
static WCHAR pname[64];
static HANDLE mk_server(DWORD type, int n)
{
    wsprintfW(pname, L"\\\\.\\pipe\\w1001_%lu_%d", GetCurrentProcessId(), n);
    return CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, type | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
}
static HANDLE mk_client(void)
{
    return CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
}
static DWORD apc_err = 0xFFFF, apc_bytes = 0xFFFF;
static void WINAPI apc_done(DWORD e, DWORD n, OVERLAPPED *o) { (void)o; apc_err = e; apc_bytes = n; }

static void test_pipe_apc(void)
{
    /* ReadFileEx on a server end whose client connected but was never accepted (no ConnectNamedPipe): it pends,
     * CancelIoEx runs the routine with ERROR_OPERATION_ABORTED */
    HANDLE s = mk_server(PIPE_TYPE_BYTE, 1), c = mk_client();
    CHECK(s != INVALID_HANDLE_VALUE && c != INVALID_HANDLE_VALUE, "apc pipe");
    char buf[16];
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    BOOL ok = ReadFileEx(s, buf, sizeof buf, &ov, apc_done);
    CHECK(ok, "ReadFileEx unaccepted: %lu", GetLastError());
    if (ok) {
        CHECK(CancelIoEx(s, &ov), "CancelIoEx %lu", GetLastError());
        CHECK(SleepEx(2000, TRUE) == WAIT_IO_COMPLETION && apc_err == ERROR_OPERATION_ABORTED && apc_bytes == 0,
              "apc err=%lu n=%lu", apc_err, apc_bytes);
    }
    CloseHandle(c); CloseHandle(s);
}

static void test_pipe_transact(void)
{
    /* overlapped TransactNamedPipe refuses a byte-mode pipe through the completion: FALSE/997, then ERROR_BAD_PIPE */
    HANDLE s = mk_server(PIPE_TYPE_BYTE, 2), c = mk_client();
    CHECK(s != INVALID_HANDLE_VALUE && c != INVALID_HANDLE_VALUE, "transact pipe");
    char in[8] = "abc", out[8];
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD n = 77;
    SetLastError(0);
    BOOL ok = TransactNamedPipe(c, in, 3, out, sizeof out, NULL, &ov);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "transact byte: %d %lu", ok, GetLastError());
    SetLastError(0);
    CHECK(!GetOverlappedResult(c, &ov, &n, TRUE) && GetLastError() == ERROR_BAD_PIPE && n == 0, "transact result %lu n=%lu", GetLastError(), n);
    /* nothing was written to the server */
    DWORD avail = 99;
    CHECK(PeekNamedPipe(s, NULL, 0, NULL, &avail, NULL) && avail == 0, "server got %lu bytes", avail);
    CloseHandle(ov.hEvent);
    CloseHandle(c); CloseHandle(s);
}

static void test_pipe_iocp(void)
{
    /* a pending read on a port-bound server end: the end's last close completes it with ERROR_BROKEN_PIPE */
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    HANDLE s = mk_server(PIPE_TYPE_BYTE, 3);
    CHECK(port && s != INVALID_HANDLE_VALUE, "iocp pipe");
    CHECK(CreateIoCompletionPort(s, port, 0x5301, 0) == port, "bind");
    OVERLAPPED ov, ov2, *po;
    memset(&ov, 0, sizeof ov);
    BOOL ok = ConnectNamedPipe(s, &ov);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "connect %lu", GetLastError());
    HANDLE c = mk_client();
    DWORD by; ULONG_PTR key;
    CHECK(GetQueuedCompletionStatus(port, &by, &key, &po, 2000) && po == &ov && key == 0x5301, "connect packet %lu", GetLastError());
    char buf[16];
    memset(&ov2, 0, sizeof ov2);
    CHECK(!ReadFile(s, buf, 16, NULL, &ov2) && GetLastError() == ERROR_IO_PENDING, "read pend %lu", GetLastError());
    CloseHandle(s);
    SetLastError(0);
    po = NULL;
    CHECK(!GetQueuedCompletionStatus(port, &by, &key, &po, 2000) && GetLastError() == ERROR_BROKEN_PIPE && po == &ov2,
          "close packet %lu", GetLastError());
    CloseHandle(c);

    /* a message larger than the read on a port-bound handle: ERROR_IO_PENDING, the packet carries ERROR_MORE_DATA */
    s = mk_server(PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 4);
    CHECK(s != INVALID_HANDLE_VALUE, "msg pipe");
    CHECK(CreateIoCompletionPort(s, port, 0x5302, 0) == port, "bind msg");
    memset(&ov, 0, sizeof ov);
    ConnectNamedPipe(s, &ov);
    c = mk_client();
    CHECK(GetQueuedCompletionStatus(port, &by, &key, &po, 2000) && po == &ov, "msg connect packet");
    char msg[40];
    memset(msg, 'm', sizeof msg);
    OVERLAPPED cw;
    memset(&cw, 0, sizeof cw);
    cw.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD w = 0;
    if (!WriteFile(c, msg, sizeof msg, NULL, &cw)) GetOverlappedResult(c, &cw, &w, TRUE);
    memset(&ov2, 0, sizeof ov2);
    SetLastError(0);
    ok = ReadFile(s, buf, 16, NULL, &ov2);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "partial msg read: %d %lu", ok, GetLastError());
    SetLastError(0);
    po = NULL;
    BOOL g = GetQueuedCompletionStatus(port, &by, &key, &po, 2000);
    CHECK(!g && GetLastError() == ERROR_MORE_DATA && po == &ov2 && by == 16, "partial packet %d %lu by=%lu", g, GetLastError(), by);
    CloseHandle(cw.hEvent);
    CloseHandle(c); CloseHandle(s);
    CloseHandle(port);
}

/* ---- xproc_dbg: RaiseException record ---- */
static DWORD veh_code, veh_flags;
static LONG WINAPI veh(EXCEPTION_POINTERS *e)
{
    if ((e->ExceptionRecord->ExceptionCode & 0xEFFF0000u) != 0xE0540000u) return EXCEPTION_CONTINUE_SEARCH;
    veh_code = e->ExceptionRecord->ExceptionCode;
    veh_flags = e->ExceptionRecord->ExceptionFlags;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void test_raise(void)
{
    void *v = AddVectoredExceptionHandler(1, veh);
    RaiseException(0xF0548001u, 0, 0, NULL);
#ifdef _WIN64
    /* x64: the code keeps reserved bit 28, EXCEPTION_SOFTWARE_ORIGINATE (0x80) is set */
    CHECK(veh_code == 0xF0548001u && veh_flags == 0x80, "x64 raise code=%lX flags=%lX", veh_code, veh_flags);
#else
    /* x86: reserved bit 28 is cleared, no 0x80 flag */
    CHECK(veh_code == 0xE0548001u && veh_flags == 0, "x86 raise code=%lX flags=%lX", veh_code, veh_flags);
#endif
    RemoveVectoredExceptionHandler(v);
}

/* ---- xproc_ipc: DuplicateHandle without a target process ---- */
static void test_dup(void)
{
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL), out = (HANDLE)0x55;
    SetLastError(0);
    CHECK(!DuplicateHandle(GetCurrentProcess(), ev, NULL, &out, 0, FALSE, DUPLICATE_SAME_ACCESS) && GetLastError() == ERROR_INVALID_PARAMETER,
          "dup NULL target: %lu", GetLastError());
    SetLastError(0);
    CHECK(!DuplicateHandle(GetCurrentProcess(), ev, NULL, NULL, 0, FALSE, DUPLICATE_SAME_ACCESS) && GetLastError() == ERROR_INVALID_PARAMETER,
          "dup NULL target, no out: %lu", GetLastError());
    CloseHandle(ev);
}

/* ---- xproc_job: limits, CPU rate, completion port ---- */
typedef struct { DWORD ControlFlags; DWORD Rate; } CPU_RATE_;
static void test_job(void)
{
    HANDLE job = CreateJobObjectW(NULL, NULL);
    CHECK(job != NULL, "job");
    if (!job) return;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION xi, q;
    JOBOBJECT_BASIC_LIMIT_INFORMATION bi;
    memset(&bi, 0, sizeof bi);
    bi.LimitFlags = JOB_OBJECT_LIMIT_PRIORITY_CLASS;
    bi.PriorityClass = NORMAL_PRIORITY_CLASS;
    CHECK(SetInformationJobObject(job, JobObjectBasicLimitInformation, &bi, sizeof bi), "set pc %lu", GetLastError());
    memset(&q, 0, sizeof q);
    CHECK(QueryInformationJobObject(job, JobObjectBasicLimitInformation, &q, sizeof q.BasicLimitInformation, NULL) &&
          q.BasicLimitInformation.LimitFlags == 0x20 && q.BasicLimitInformation.PriorityClass == NORMAL_PRIORITY_CLASS,
          "pc %lX", q.BasicLimitInformation.PriorityClass);
    /* an extended set replaces the flags, resets the priority class to NORMAL (no flag), stores the process memory limit (the job one only with its flag) */
    memset(&xi, 0, sizeof xi);
    xi.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
    xi.JobMemoryLimit = (SIZE_T)1 << 31;
    xi.ProcessMemoryLimit = (SIZE_T)1 << 30;
    CHECK(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &xi, sizeof xi), "set ext %lu", GetLastError());
    memset(&q, 0, sizeof q);
    CHECK(QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &q, sizeof q, NULL) &&
          q.BasicLimitInformation.LimitFlags == 0x1100 && q.BasicLimitInformation.PriorityClass == NORMAL_PRIORITY_CLASS && q.ProcessMemoryLimit == ((SIZE_T)1 << 30) && q.JobMemoryLimit == 0,
          "ext fl=%lX pm=%llu jm=%llu", q.BasicLimitInformation.LimitFlags, (unsigned long long)q.ProcessMemoryLimit, (unsigned long long)q.JobMemoryLimit);
    /* a basic set keeps the extended flags and stores the priority class */
    memset(&bi, 0, sizeof bi);
    bi.LimitFlags = JOB_OBJECT_LIMIT_PRIORITY_CLASS | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    bi.ActiveProcessLimit = 2;
    bi.PriorityClass = BELOW_NORMAL_PRIORITY_CLASS;
    CHECK(SetInformationJobObject(job, JobObjectBasicLimitInformation, &bi, sizeof bi), "set basic %lu", GetLastError());
    memset(&q, 0, sizeof q);
    CHECK(QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &q, sizeof q, NULL) &&
          q.BasicLimitInformation.LimitFlags == 0x1128 && q.BasicLimitInformation.PriorityClass == BELOW_NORMAL_PRIORITY_CLASS &&
          q.BasicLimitInformation.ActiveProcessLimit == 2, "basic fl=%lX pc=%lX", q.BasicLimitInformation.LimitFlags, q.BasicLimitInformation.PriorityClass);

    /* JobObjectCpuRateControlInformation (15) */
    CPU_RATE_ cr, cq;
    cr.ControlFlags = 0x1 | 0x4; cr.Rate = 5000;
    CHECK(SetInformationJobObject(job, (JOBOBJECTINFOCLASS)15, &cr, sizeof cr), "cpu hard cap %lu", GetLastError());
    memset(&cq, 0, sizeof cq);
    CHECK(QueryInformationJobObject(job, (JOBOBJECTINFOCLASS)15, &cq, sizeof cq, NULL) && cq.ControlFlags == 5 && cq.Rate == 5000,
          "cpu q %lX %lu", cq.ControlFlags, cq.Rate);
    cr.ControlFlags = 0x1 | 0x10; cr.Rate = 2000u | (8000u << 16);
    CHECK(SetInformationJobObject(job, (JOBOBJECTINFOCLASS)15, &cr, sizeof cr), "cpu min/max %lu", GetLastError());
    cr.ControlFlags = 0x1 | 0x2; cr.Rate = 0;
    SetLastError(0);
    CHECK(!SetInformationJobObject(job, (JOBOBJECTINFOCLASS)15, &cr, sizeof cr) && GetLastError() == ERROR_INVALID_PARAMETER, "weight 0: %lu", GetLastError());
    cr.Rate = 10;
    SetLastError(0);
    CHECK(!SetInformationJobObject(job, (JOBOBJECTINFOCLASS)15, &cr, sizeof cr) && GetLastError() == ERROR_INVALID_PARAMETER, "weight 10: %lu", GetLastError());
    memset(&cq, 0, sizeof cq);
    CHECK(QueryInformationJobObject(job, (JOBOBJECTINFOCLASS)15, &cq, sizeof cq, NULL) && cq.ControlFlags == 0x11 && cq.Rate == 524290000u,
          "cpu kept %lX %lu", cq.ControlFlags, cq.Rate);
    cr.Rate = 2;
    CHECK(SetInformationJobObject(job, (JOBOBJECTINFOCLASS)15, &cr, sizeof cr), "weight 2 %lu", GetLastError());
    memset(&cq, 0, sizeof cq);
    CHECK(QueryInformationJobObject(job, (JOBOBJECTINFOCLASS)15, &cq, sizeof cq, NULL) && cq.ControlFlags == 3 && cq.Rate == 2,
          "weight q %lX %lu", cq.ControlFlags, cq.Rate);
    cr.ControlFlags = 0x2; cr.Rate = 0;   /* not enabled: stored as off */
    CHECK(SetInformationJobObject(job, (JOBOBJECTINFOCLASS)15, &cr, sizeof cr), "cpu off %lu", GetLastError());
    memset(&cq, 0xFF, sizeof cq);
    CHECK(QueryInformationJobObject(job, (JOBOBJECTINFOCLASS)15, &cq, sizeof cq, NULL) && cq.ControlFlags == 0 && cq.Rate == 0,
          "cpu off q %lX %lu", cq.ControlFlags, cq.Rate);

    /* a NULL completion port is accepted */
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT acp;
    acp.CompletionKey = (PVOID)(ULONG_PTR)0x54;
    acp.CompletionPort = NULL;
    CHECK(SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &acp, sizeof acp), "NULL port %lu", GetLastError());
    CloseHandle(job);
}

/* a port associated later reports the members already in the job (NEW_PROCESS); a member TerminateJobObject ends,
 * also twice before its end is seen, posts no EXIT_PROCESS, only ACTIVE_PROCESS_ZERO, once */
static void test_job_port_terminate(void)
{
    HANDLE job = CreateJobObjectW(NULL, NULL), port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    char self[MAX_PATH], cmd[MAX_PATH + 16];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" child", self);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    if (!job || !port || !CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
        CHECK(0, "job/port/child %lu", GetLastError());
        return;
    }
    CHECK(AssignProcessToJobObject(job, pi.hProcess), "assign %lu", GetLastError());
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT acp = { (PVOID)(ULONG_PTR)0x77, port };
    CHECK(SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &acp, sizeof acp), "port %lu", GetLastError());
    DWORD bytes; ULONG_PTR key; OVERLAPPED *ov;
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &ov, 5000) && key == 0x77 && bytes == JOB_OBJECT_MSG_NEW_PROCESS &&
          (DWORD)(ULONG_PTR)ov == pi.dwProcessId, "new process: %lu key %lx pid %lu", bytes, (unsigned long)key, (DWORD)(ULONG_PTR)ov);
    CHECK(TerminateJobObject(job, 7) && TerminateJobObject(job, 8), "terminate twice %lu", GetLastError());
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "member end");
    DWORD code = 0;
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 7, "exit code %lu", code);
    int zero = 0, other = 0;
    while (GetQueuedCompletionStatus(port, &bytes, &key, &ov, zero ? 200 : 5000)) {   /* 200 ms drain after ACTIVE_PROCESS_ZERO */
        if (bytes == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO) zero++;
        else { other++; fprintf(stderr, "unexpected job message %lu pid %lu\n", bytes, (DWORD)(ULONG_PTR)ov); }
    }
    CHECK(zero == 1 && other == 0, "zero %d other %d", zero, other);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(job); CloseHandle(port);
}

/* ---- xproc_sec: SEC_COMMIT file section, MEM_RESERVE view larger than the section ---- */
typedef LONG (WINAPI *create_sec_t)(HANDLE *, ACCESS_MASK, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef LONG (WINAPI *map_t)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, DWORD, ULONG, ULONG);
typedef LONG (WINAPI *unmap_t)(HANDLE, void *);
typedef LONG (WINAPI *extend_t)(HANDLE, LARGE_INTEGER *);
static void test_fsec(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    create_sec_t pCreate = (create_sec_t)GetProcAddress(nt, "NtCreateSection");
    map_t pMap = (map_t)GetProcAddress(nt, "NtMapViewOfSection");
    unmap_t pUnmap = (unmap_t)GetProcAddress(nt, "NtUnmapViewOfSection");
    extend_t pExtend = (extend_t)GetProcAddress(nt, "NtExtendSection");
    CHECK(pCreate && pMap && pUnmap && pExtend, "nt section exports");
    if (!(pCreate && pMap && pUnmap && pExtend)) return;
    HANDLE f = CreateFileW(L"w1001_fsec.bin", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "fsec file");
    static char page[4096];
    DWORD w;
    WriteFile(f, page, sizeof page, &w, NULL);
    HANDLE sec = NULL;
    LARGE_INTEGER mx; mx.QuadPart = 4096;
    LONG st = pCreate(&sec, SECTION_ALL_ACCESS, NULL, &mx, PAGE_READWRITE, SEC_COMMIT, f);
    CHECK(st == 0, "create section %lX", st);
    void *base = NULL;
    SIZE_T vs = 0x40000;
    st = st ? st : pMap(sec, GetCurrentProcess(), &base, 0, 0, NULL, &vs, 2, MEM_RESERVE, PAGE_READWRITE);
    CHECK(st == 0 && vs == 0x40000, "map %lX %lu", st, (unsigned long)vs);
    if (st == 0) {
        MEMORY_BASIC_INFORMATION mi;
        /* the whole reserved view reads committed while the section is unchanged */
        CHECK(VirtualQuery(base, &mi, sizeof mi) && mi.State == MEM_COMMIT && mi.Protect == PAGE_READWRITE &&
              mi.Type == MEM_MAPPED && mi.RegionSize == 0x40000, "view st=%lX pr=%lX size=%lX", mi.State, mi.Protect, (unsigned long)mi.RegionSize);
        CHECK(VirtualQuery((char *)base + 0x10000, &mi, sizeof mi) && mi.State == MEM_COMMIT && mi.RegionSize == 0x30000,
              "tail st=%lX size=%lX", mi.State, (unsigned long)mi.RegionSize);
        /* after NtExtendSection the extended pages are committed, the rest of the view reserved */
        LARGE_INTEGER ns; ns.QuadPart = 0x8000;
        CHECK(pExtend(sec, &ns) == 0, "extend");
        CHECK(VirtualQuery((char *)base + 0x2000, &mi, sizeof mi) && mi.State == MEM_COMMIT && mi.Protect == PAGE_READWRITE &&
              mi.RegionSize == 0x6000, "extended st=%lX size=%lX", mi.State, (unsigned long)mi.RegionSize);
        CHECK(VirtualQuery((char *)base + 0x8000, &mi, sizeof mi) && mi.State == MEM_RESERVE, "beyond st=%lX", mi.State);
        pUnmap(GetCurrentProcess(), base);
    }
    if (sec) CloseHandle(sec);
    CloseHandle(f);
}

/* ---- xproc_share: delete-pending files ---- */
typedef struct { DWORD Flags; } DISP_EX_;
static void test_share(void)
{
    const WCHAR *p = L"w1001_share.bin";
    DeleteFileW(p);
    HANDLE a = CreateFileW(p, DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
    CHECK(a != INVALID_HANDLE_VALUE, "open a");
    DISP_EX_ dx = { 1 | 2 };   /* DELETE | POSIX_SEMANTICS: the name goes when this handle closes */
    CHECK(SetFileInformationByHandle(a, (FILE_INFO_BY_HANDLE_CLASS)21, &dx, sizeof dx), "dispex %lu", GetLastError());
    /* the name is there, but delete-pending: path queries fail with ERROR_ACCESS_DENIED */
    SetLastError(0);
    CHECK(GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_ACCESS_DENIED, "attrs: %lu", GetLastError());
    WIN32_FILE_ATTRIBUTE_DATA ad;
    SetLastError(0);
    CHECK(!GetFileAttributesExW(p, GetFileExInfoStandard, &ad) && GetLastError() == ERROR_ACCESS_DENIED, "attrs ex: %lu", GetLastError());
    SetLastError(0);
    CHECK(!DeleteFileW(p) && GetLastError() == ERROR_ACCESS_DENIED, "delete: %lu", GetLastError());
    SetLastError(0);
    CHECK(GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_ACCESS_DENIED, "attrs after delete: %lu", GetLastError());
    /* the pending name no longer counts as a link */
    BY_HANDLE_FILE_INFORMATION fi;
    FILE_STANDARD_INFO si;
    CHECK(GetFileInformationByHandle(a, &fi) && fi.nNumberOfLinks == 0, "links %lu", fi.nNumberOfLinks);
    CHECK(GetFileInformationByHandleEx(a, FileStandardInfo, &si, sizeof si) && si.DeletePending && si.NumberOfLinks == 0,
          "std links %lu dp %d", si.NumberOfLinks, si.DeletePending);
    CloseHandle(a);
    SetLastError(0);
    CHECK(GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND, "posix gone: %lu", GetLastError());

    /* a handle whose name another open deleted (POSIX DeleteFile): the disposition cannot be cleared */
    HANDLE o = CreateFileW(p, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(o != INVALID_HANDLE_VALUE, "open doc %lu", GetLastError());
    CHECK(DeleteFileW(p), "delete shared %lu", GetLastError());
    SetLastError(0);
    CHECK(GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND, "gone: %lu", GetLastError());
    FILE_DISPOSITION_INFO di = { FALSE };
    SetLastError(0);
    CHECK(!SetFileInformationByHandle(o, FileDispositionInfo, &di, sizeof di) && GetLastError() == ERROR_ACCESS_DENIED,
          "undo orphan: %lu", GetLastError());
    CHECK(GetFileInformationByHandleEx(o, FileStandardInfo, &si, sizeof si) && si.DeletePending && si.NumberOfLinks == 0,
          "orphan links %lu dp %d", si.NumberOfLinks, si.DeletePending);
    CloseHandle(o);
    DeleteFileW(p);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "child")) return 0;   /* test_job_port_terminate's member (stays suspended) */
    test_http();
    test_pipe_apc();
    test_pipe_transact();
    test_pipe_iocp();
    test_raise();
    test_dup();
    test_job();
    test_job_port_terminate();
    test_fsec();
    test_share();
    if (fails) { printf("WAVE_1001 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1001 OK\n");
    return 0;
}
